# SPDX-License-Identifier: Apache-2.0
"""An L0/L1 Gateway (AEP §9, §10.1, §10.4): Directory, mailboxes, delivered evidence, policy, outbox.

Run:  python -m aep.gateway --port 8080 --scope agent [--peer http://other:8081] [--local-endpoints] [--no-index]
Everything is in memory; this is a reference, not an operable Gateway (§22.4).
"""
from __future__ import annotations

import argparse
import copy
import http.client
import ipaddress
import json
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import envelope as envmod, request as reqmod
from . import canon, schema
from .canon import b64u, canonical
from .crypto import SigningKey, sha256
from .envelope import envelope_digest
from .geo import distance_km, near_km, parse_point
from .ids import actor_id
from .record import (CORE_TYPES, INDEX_REGION_RE, SKEW, KeyBook, RecordError, _hash_b64, _is_ke_at,
                     card_digest, check_handle, check_shape, digest_bytes, env_ref, handle_scope, index_block, index_tag,
                     is_scope, issuer_signature, key_events, keys_keep_their_kids, make_card, merge_sigs, new_record,
                     nfkc_casefold, now_ts, parse_actor_id,
                     parse_revocation_subject, parse_ts,
                     primary_key, recovery_key, recovery_pub, rfc3339, same_recovery, same_step, sign_record,
                     step_keys, tag_groups, verify_card_chain, verify_record, verify_recovery_alone, words)
from .regions import is_valid_region, region_replacement

RENEW_BEFORE = 7 * 86400       # the Gateway publishes a fresh Card version this long before its own exp
GATEWAY_CACHE = 600            # seconds a peer's well-known identity is remembered per URL (§10.4)

GW_KID = "gw-sig-1"
CHALLENGE = "AEP-Request"   # the challenge of every 401 (RFC 9110 §15.5.2): the signed request of §10.4 (§21)
MAX_WAIT = 30
MAX_BATCH = 100
MAX_CARDS = 64        # cards[] per send request (§5)
MAX_BODY = 100 * envmod.MAX_SIZE + 4 * 1024 * 1024   # a full batch of Envelopes plus cards[]; anything bigger is 413
MAX_ANSWER = 4 * 1024 * 1024   # what is read of another Gateway's answer (§5); a longer one is no answer
GATEWAYS_CT = "application/aep.gateways+json"
ROOM_LISTING_CT = "application/aep.room+json"   # a room's listing (§10.5)
NOTICE_CT = "application/aep.notice+json"         # a notice, index.v1's one generic findable thing (§9.3)
NOTICE_LIFE = 90 * 86400   # the longest life of a notice this Index files: the standard's ceiling (§9.3)
NOTICE_BYTES = 8 * 1024    # the most a whole notice is, signed (§9.3)
_BOUND_RE = re.compile(r"0|[1-9][0-9]*")          # a price an Index reads, price_min and price_max: not negative (§14.0)
_POSITION_RE = re.compile(r"0|[1-9][0-9]{0,15}")   # a place in the order of filing: since, newest, cursor
CONTROL_KINDS = ("delivered", "rejected", "routable")


def _is_notice(rec: dict) -> bool:
    """A payload of the notice's content type: filed whatever its issuer's visibility (Core 9.1; its form is checked
    where the Index files it, index_record)."""
    body = rec.get("body")
    return rec.get("type") == "payload" and isinstance(body, dict) and body.get("content_type") == NOTICE_CT


def _check_regions(codes) -> None:
    """An Index refuses a region that is not a code of this specification version's regions file, in a Record it is
    asked to file and in a query, and names the code to write instead when the file has one (§9.3)."""
    for code in codes:
        if not is_valid_region(code):
            instead = region_replacement(code)
            raise Problem("invalid_request", f"region {code} is not a code of this specification version's regions file "
                                             "(§9.3)" + (f"; write {instead} instead" if instead else ""))


def _outranks(old: list[dict], cand: list[dict]) -> bool:
    """Whether `cand`, a chain that verified, brings the rotation to the key that the last key event of `old`
    committed to: it holds that key event where `old` does, and above it a version with another primary key. Nothing
    but that rotation gives a verified chain such a version there (a recovery version is met before this is asked)."""
    at = len(old) - 1
    while at > 0 and not _is_ke_at(old, at):
        at -= 1
    if at >= len(cand) or cand[at] is not old[at]:
        return False
    pub = primary_key(old[at]["body"])["pub"]
    return any(recovery_key(c["body"]) is None and primary_key(c["body"])["pub"] != pub for c in cand[at + 1:])


class Problem(Exception):
    """RFC 9457 Problem Details (§8). Core codes plus the three exchange.v1 registers (§14.1)."""
    STATUS = {"invalid_request": 400, "unauthorized": 401, "forbidden": 403, "key_revoked": 403,
              "not_found": 404, "conflict": 409, "expired": 410, "payload_too_large": 413, "unsupported": 422,
              "rate_limited": 429, "unavailable": 503,
              "approval_required": 403, "resource_stale": 409, "execution_failed": 502}
    RETRYABLE = {"rate_limited", "unavailable"}

    def __init__(self, code: str, detail: str, instance: str | None = None):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail, self.instance = code, detail, instance

    def body(self) -> dict:
        d = {"type": f"urn:aep:error:{self.code}", "code": self.code, "title": self.code.replace("_", " "),
             "detail": canon._NONCHARACTER.sub("\ufffd", self.detail), "retryable": self.code in self.RETRYABLE}
        if self.instance:
            d["instance"] = self.instance
        return d

    @property
    def status(self) -> int:
        return self.STATUS.get(self.code, 400)


def _problem(e: RecordError) -> Problem:
    return Problem(e.code, e.detail)


def _int(value, name: str, default: int = 0) -> int:
    """A non-negative integer from a request field. A client sends a number, as the schema has it; this Gateway also
    takes a decimal string, which is how it writes its own cursors (opaque to a client, §10.1)."""
    if value is None or value == "":
        return default
    # a decimal string is ASCII digits and nothing else: Python's int() would also take signs, spaces, underscores and
    # the digits of every script
    if isinstance(value, bool) or not isinstance(value, (int, str)) or (isinstance(value, str) and not (value.isascii() and value.isdigit())):
        raise Problem("invalid_request", f"{name} must be an integer")
    n = int(value)
    if n < 0:
        raise Problem("invalid_request", f"{name} must not be negative")
    return n


class Mailbox:
    def __init__(self):
        self.entries: list[dict] = []          # {"cursor": int, "accepted_at": str, "envelope": dict, "delivered": bool}
        self.dedup: dict[tuple[str, str], tuple[str, str, int]] = {}  # (from, id) -> (digest, first answer, exp)
        self.acks: dict[str, int] = {}          # kid -> cumulative cursor
        self.last_sync: dict[str, int] = {}     # kid -> last sync time; only devices seen within the Envelope TTL count
        self.next_cursor = 1
        self.cond = threading.Condition()


@dataclass
class Resolution:
    """What learning a set of Card versions would do to the Directory; computed without writing (§4.1)."""
    cur: dict                       # the version to serve as current afterwards
    chain: list[dict]               # the stored chain afterwards
    settles_fork: bool = False      # a recovery version settled a recorded fork
    fork: tuple | None = None       # (v, held version, competing version) when the incoming version forks the chain
    changed: bool = True            # False when nothing new was learned
    lost: bool = False              # the incoming version told a held step again and is not the one kept (§4.1)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _read_json(r, limit: int = MAX_ANSWER, empty: bytes = b""):
    """The JSON answer of another Gateway, read up to a limit and parsed under the rules of a request (I-JSON,
    nesting at most 32): a peer decides what it sends, never how much of it this Gateway holds in memory or how deep
    its parser goes (§5). An answer over a limit and one that is no JSON object raise ValueError, like one that is
    not JSON."""
    data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("the answer is over the size limit")
    answer = canon.loads(data or empty)
    if not isinstance(answer, dict):
        raise ValueError("the answer is no JSON object")
    return answer


def _serves_from(card: dict, url: str) -> bool:
    """Whether a Gateway's own Card names `url`, a /v1 base, as its endpoint. The description at
    /.well-known/aep/gateway is public, so whoever copies it can serve it; what binds a URL to a Gateway ID is that the
    Card the Gateway signed says this URL is its own (§10.4, §16.1)."""
    return any(e.get("kind") == "relay" and e.get("gateway") == card["issuer"] and isinstance(e.get("url"), str)
               and e["url"].rstrip("/") == url.rstrip("/") for e in card["body"].get("endpoints", []))


def _public_host(address: str) -> bool:
    """A global address a host is at: `is_global` alone is True for a multicast and for a site-local (fec0::/10) one."""
    a = ipaddress.ip_address(address)
    return a.is_global and not a.is_multicast and not getattr(a, "is_site_local", False)


def _origin(url: str) -> str:
    """scheme://host[:port] of a URL. /.well-known/aep/ is served at the root of the origin of a Gateway's /v1 base,
    whatever path prefix the base has (§10.4, RFC 8615)."""
    u = urllib.parse.urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


class Gateway:
    def __init__(self, url: str, scope: str, seed: bytes | None = None, peers: list[str] | None = None,
                 registration: str = "open", local_endpoints: bool = False, index: bool = True):
        self.url = url.rstrip("/")
        if not is_scope(scope):
            raise ValueError(f"a handle scope is `agent` or labels ending in .agent (§4.2): {scope!r}")
        self.scope = scope                # the handle scope this Gateway issues: @name.<scope>
        self.index = index                # index.v1: the Index and query (§9.3) are a Profile a Gateway may leave out
        # what this Gateway implements is said once, in its Card (supported.profiles); there is no level on the wire
        self.profiles = sorted(["discovery.v1", "owner.v1", "sealed.v1"] + (["index.v1"] if index else []))
        self.key = SigningKey.from_seed(seed) if seed else SigningKey.generate()
        self.id = actor_id(self.key.pub, "gateway")
        self.card = make_card(self.key, actor_type="gateway", kid=GW_KID, profiles=self.profiles,
                              endpoints=[{"kind": "relay", "gateway": self.id, "url": self.url + "/v1"}],
                              policy={"visibility": "public", "contact": "open"}, ttl=30 * 86400)
        self.keys = KeyBook()
        self.keys.add_card(self.card)
        self.chains: dict[str, list[dict]] = {self.id: [self.card]}
        self.forks: dict[str, int] = {}          # actor -> forked v (served as conflicted until a recovery version)
        self.forked: dict[str, list[dict]] = {}  # actor -> both versions of the fork (a Directory keeps both, §4.1)
        self.hosted: set[str] = set()
        self.moved: dict[str, int] = {}        # actor -> when it re-homed away; its mailbox stays drainable for the TTL
        self.handles: dict[str, str] = {}
        self.delegations: dict[str, list[dict]] = {}
        self.revocations: list[dict] = []
        # the feed of GET /v1/revocations, append-only (§10.4): a position is never reused, a discarded entry is None
        self.revocation_feed: list[dict | None] = []
        # published Records only: Cards, delegations, revocations and public Records (§9.3); receipts are not here
        self.records: dict[tuple[str, str, int], dict] = {(self.card["issuer"], self.card["id"], 1): self.card}
        self.public: list[dict] = []
        # (issuer, id) -> its place in the order of first filing, which a later version keeps (§9.3)
        self.filed: dict[tuple[str, str], int] = {}
        self.mailboxes: dict[str, Mailbox] = {}
        self.policies: dict[str, dict] = {}
        self.replay = reqmod.ReplayCache()
        self.peers = [p.rstrip("/") for p in (peers or [])]
        self.registration = registration
        # outbox POSTs go only to https endpoints on public hosts unless local_endpoints is set (tests, one laptop):
        # a Card's endpoints[].url is attacker-controlled input (§18.1)
        self.local_endpoints = local_endpoints
        self.outbox: list[dict] = []
        self.lock = threading.RLock()
        self._list_at = 0.0
        self.gateway_list = {"body": {"data": {"gateways": []}}}
        self._peer_ids: dict[str, tuple[str, float]] = {}   # base URL -> (Gateway ID it presented, when)
        # scope -> the Gateway this list names for it. What a Gateway says of its own scopes is its statement and
        # not a claim on anyone's list (§4.2, §9.4): the first Gateway listed for a scope keeps it, whatever another
        # one declares later and whatever the order of the peers
        self._scope_holder: dict[str, str] = {scope: self.id}
        self._stop = False
        self._servers: list[ThreadingHTTPServer] = []

    # ---- discovery ----------------------------------------------------------------

    def well_known(self) -> dict:
        """GET /.well-known/aep/gateway: the Gateway's own resolve response plus what the Gateway list needs (§9.4)."""
        res = self.resolve_local(self.id)
        res.update({"scopes": [self.scope], "registration": self.registration})
        return res

    def _signed_gateway_list(self) -> dict:
        """The signed Gateway list this Gateway publishes (§9.4): itself and the peers it can reach. A publisher
        decides which scopes an entry carries; this one lists what a peer declares, except a scope it has already
        listed under another Gateway, which stays where it is."""
        entries = [{"id": self.id, "url": self.url + "/v1", "registration": self.registration,
                    "profiles": list(self.profiles), "scopes": [self.scope]}]
        for p in self.peers:
            try:
                with _OPENER.open(f"{_origin(p)}/.well-known/aep/gateway", timeout=3) as r:
                    info = _read_json(r)
                card = self.learn_chain(info.get("key_events", []) + [info["card"]])
                if not _serves_from(card, p + "/v1"):
                    raise ValueError("the Gateway described there names another URL as its own")
                gid = card["issuer"]
                declared = info.get("scopes", [])
                with self.lock:
                    scopes = [s for s in (declared if isinstance(declared, list) else [])
                              if is_scope(s) and self._scope_holder.setdefault(s, gid) == gid]
                entries.append({"id": gid, "url": p + "/v1",
                                "registration": info.get("registration", "open"),
                                "profiles": sorted(info["card"]["body"]["supported"].get("profiles", [])),
                                "scopes": scopes})
            except urllib.error.HTTPError as e:
                e.close()   # an error answer holds the connection until it is closed
                continue
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, Problem):   # URLError and socket timeouts are OSErrors
                continue
        rec = new_record(self.id, "payload", {"content_type": GATEWAYS_CT, "data": {"gateways": entries}}, ttl=30 * 86400)
        return sign_record(rec, self.id, GW_KID, self.key)

    def current_gateway_list(self) -> dict:
        if time.time() - self._list_at > 60:        # rebuilt at most once a minute, whether or not every peer answered
            fresh = self._signed_gateway_list()     # network calls happen outside the lock
            with self.lock:
                self.gateway_list, self._list_at = fresh, time.time()
        return self.gateway_list

    def _fork_says(self, actor: str) -> str:
        """What is said about a recorded fork: one of a primary key waits for a recovery version, and one of a
        recovery key waits for nothing (§4.1, Appendix F.5)."""
        if any(recovery_key(c["body"]) is not None for c in self.forked.get(actor, [])):
            return "its recovery key signed two recoveries, and no version settles that"
        return "only a recovery version settles it"

    def _served_chain(self, actor: str) -> list[dict]:
        """The versions served for an Actor: the chain up to a fork, or at a fork at v1 the version seen first."""
        chain = self.chains.get(actor, [])
        fork = self.forks.get(actor)
        if fork is not None:
            chain = [c for c in chain if c["v"] < fork] or self.forked[actor][:1]
        return chain

    def resolve_local(self, actor: str) -> dict:
        with self.lock:
            if actor not in self.chains and actor not in self.forked:
                raise Problem("not_found", f"unknown Actor {actor}")
            chain = self._served_chain(actor)
            fork = self.forks.get(actor)
            ke = key_events(chain)
            # the Actor's own delegations and those of the Owner its current Card names (the Card that is served);
            # a grant from anyone else, which may be waiting for the Card version that will name its issuer, is not
            # part of the answer (§9.1)
            mine = (actor, ke[-1]["body"].get("owner"))
            # The chain is served as it is held, whatever has been revoked (Appendix F.4). What is served beside it
            # verifies for whoever takes it: the revocations about the Actor that count (§11.5), and the delegations
            # whose issuer signature a key of the issuer's chain made. A revocation the Actor issued about another
            # Actor is that Actor's to judge and is served as it is held
            counting = self.keys.judged(actor)["counting"]

            def about(r: dict) -> bool:
                return r.get("subject", "").startswith(actor + "#") or r.get("subject", "").startswith(actor + "/")
            out = {"card": ke[-1], "key_events": ke[:-1],
                   # a device-key delegation is signed by a primary key of its issuer (§11.1); an Owner's grant by
                   # any key of the Owner's chain
                   "delegations": [d for d in self.delegations.get(actor, []) if d["issuer"] in mine
                                   and (self.keys.card(d["issuer"]) is None
                                        or self.keys.signer_of(d, primary="key_kid" in d.get("body", {})) is not None)],
                   "revocations": [r for r in self.revocations
                                   if (any(r is c for c in counting) if about(r) else r["issuer"] == actor)]}
            if fork is not None:   # keep both versions and say so (§4.1); card is the last unconflicted version
                out["conflict"] = {"v": fork, "versions": list(self.forked[actor])}
            return out

    def resolve(self, actor: str, local: bool = False) -> dict:
        """A Directory is a cache (§9): what it does not hold it asks its peers for, verifies, then serves. With
        `local`, which is how a peer asks (§10.4), it asks nobody, so a lookup ends after one hop instead of circling
        the Gateway list, and it answers only for Actors registered with it: itself, the Actors it is home for, and
        one that re-homed away, whose answer is the Card that names the new Home Gateway. It never answers a peer from
        its cache of other Gateways' Actors: a copy held here may be stale, and an answer here whose Card names this
        Gateway is this Gateway saying that it hosts the Actor."""
        with self.lock:
            known = actor in self.chains or actor in self.forked
            if local and actor != self.id and actor not in self.hosted and actor not in self.moved:
                raise Problem("not_found", f"{actor} is not registered with this Gateway")
        if not known and not local:
            try:
                parse_actor_id(actor)
            except ValueError:
                raise Problem("not_found", f"unknown Actor {actor}")
            self.resolve_remote(actor)
        return self.resolve_local(actor)

    def resolve_remote(self, actor: str) -> dict | None:
        """Ask the peers in the Gateway list (§9.4), each for the Actors registered with it (`?local=1`): the Home
        Gateway answers, or the one the Actor moved away from; a cache, verified on arrival. Every peer is asked and
        the newest chain that verifies is kept (§4.1): the first answer is not the answer, because the Gateway an
        Actor moved away from may not know of the move, or may not say.

        A resolve answer is more than a Card: its revocations[] are what make a revoked key fail here too (each is
        signed, and counts when the Actor or its Owner issued it, §11.5), and a conflicted Actor's conflict.versions[]
        are both forked versions, which this Directory records as the fork it would have seen itself (§4.1)."""
        found, silent = None, False
        for p in self.peers:
            try:
                with _OPENER.open(f"{p}/v1/actors/{urllib.parse.quote(actor, safe='')}?local=1", timeout=5) as r:
                    data = _read_json(r)
                chain = data.get("key_events", []) + [data["card"]]
            except urllib.error.HTTPError as e:
                e.close()   # an error answer holds the connection until it is closed
                silent = silent or e.code == 429 or e.code >= 500
                continue
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):   # URLError and socket timeouts are OSErrors
                silent = True   # no answer, or one that cannot be read: not heard
                continue
            if not isinstance(data["card"], dict) or data["card"].get("issuer") != actor:
                continue   # another Actor's chain is no answer about this one (§4.1)
            try:
                self.learn_chain(chain)
            except Problem:
                continue
            # the fork an answer reports comes before its Records: the versions of a fork are held, and the Records
            # that their key signed are judged by them (§11.5)
            self._learn_conflict(data.get("conflict"), actor)
            self._learn_delegations(data.get("delegations"))
            for rev in data.get("revocations", []) if isinstance(data.get("revocations"), list) else []:
                self._learn_revocation(rev)
            found = data
        if found is None and silent:   # a Gateway on the list could not be asked: a failure for now (§10.4)
            raise Problem("unavailable", f"a Gateway on the list could not be asked for {actor}")
        return found

    def _learn_delegations(self, served, now: int | None = None) -> None:
        """Keep the device-key delegations a Directory serves beside a chain (§11.1), whatever has been revoked since:
        one signed by a key revoked at that time is held as void, and the key it scopes verifies nothing (§11.5).
        Taken before the revocations of the same answer, and left out when it does not verify. `now`: the clock, for
        a caller that verifies at a stated moment (the vectors)."""
        for d in served if isinstance(served, list) else []:
            try:
                if d.get("type") == "delegation" and "key_kid" in d.get("body", {}):
                    verify_record(d, self.keys, carried=True, unrevoked=True, served=True, now=now,
                                  primary="key_kid" in d.get("body", {}))
                    with self.lock:
                        self.keys.add_delegation(d)     # whatever verifies under a reference is held; `pub` judges it (§11.5)
                        if d["issuer"] != d["subject"]:
                            continue
                        # and served on to whoever asks this Directory, with the chain it scopes a key of
                        held = self.delegations.setdefault(d["subject"], [])
                        if not any(card_digest(x) == card_digest(d) for x in held):   # by content: two under one
                            held.append(d)                                           # reference are both held (§6.2)
            except (RecordError, ValueError, KeyError, TypeError, AttributeError):
                continue

    def _learn_conflict(self, conflict, actor: str | None = None) -> None:
        """Record the fork a peer reports by verifying its two versions here (§4.1): the second one records the
        fork, and a Directory's word alone marks nobody. Twice over the pair, because a recovery version over a
        base this Directory was not served is evidence only next to the other one, so the order in which the two
        are listed must not matter."""
        if not isinstance(conflict, dict) or not isinstance(conflict.get("versions"), list):
            return
        for ver in conflict["versions"][:2] * 2:
            if actor is not None and (not isinstance(ver, dict) or ver.get("issuer") != actor):
                continue   # another Actor's version is no answer about the one asked for (§4.1)
            try:
                self.learn_chain([ver])
            except Problem:
                pass

    def _refresh_from_home(self, actor: str) -> tuple[str, dict | None]:
        """Ask the Actor's own Home Gateway (the authoritative revocation source, §10.4) for what it holds: a sender
        whose Card arrived in cards[] may have revoked a key since, and only its Home Gateway's feed says so. A Home
        Gateway that answers not_found never registered the Actor; this Gateway admits any sender whose signature
        verifies, so nothing follows from that here, and an operator that narrows admission refuses at this point.
        Returns ("served", the version that Gateway serves as the current one), ("absent", None) when it answered
        and serves none, or ("silent", None) when it could not be asked."""
        card = self.keys.card(actor)
        home = next((e for e in (card or {}).get("body", {}).get("endpoints", []) if e.get("kind") == "relay"), None)
        if not home or not isinstance(home.get("url"), str) or home.get("gateway") == self.id:
            return "absent", None
        url = home["url"].rstrip("/")
        if not self._endpoint_allowed(url):
            return "absent", None
        try:
            with _OPENER.open(f"{url}/actors/{urllib.parse.quote(actor, safe='')}?local=1", timeout=5) as r:
                data = _read_json(r)
        except urllib.error.HTTPError as e:
            e.close()   # an error answer holds the connection until it is closed
            return ("absent" if e.code in (404, 410) else "silent"), None
        except (OSError, http.client.HTTPException, ValueError):
            return "silent", None
        served = data.get("card")
        if not isinstance(served, dict) or served.get("issuer") != actor:
            return "absent", None   # another Actor's chain is no answer about this one (§4.1), as in resolve_remote
        try:
            self.learn_chain(data.get("key_events", []) + [served])
        except (Problem, TypeError):
            pass
        self._learn_conflict(data.get("conflict"), actor)      # before the Records, as in resolve_remote
        self._learn_delegations(data.get("delegations"))
        for rev in data.get("revocations", []) if isinstance(data.get("revocations"), list) else []:
            self._learn_revocation(rev)
        return "served", served

    def _registered(self, actor: str) -> str:
        """§11.5, for an Actor this Gateway does not host whose current version here is signed by a key that is
        revoked by now: whether its Home Gateway serves that version, asked now. The date of a version's signature
        is its signer's claim, and whoever holds a revoked key can date a version before effective_at at any time
        and hand it over in cards[]; what says that a version existed is its registration (§9.1).
        "yes": nothing is in question, or the Home Gateway serves it. "no": it does not. "silent": it could not be
        asked."""
        cur = self.keys.card(actor)
        if actor in self.hosted or cur is None or not self._signed_by_revoked_now(actor, cur):
            return "yes"
        state, served = self._refresh_from_home(actor)
        cur = self.keys.card(actor)
        if cur is None or not self._signed_by_revoked_now(actor, cur):
            return "yes"                    # what the Home Gateway served replaced it (a rotation, a recovery)
        if state == "silent":
            return "silent"
        return "yes" if served is not None and card_digest(served) == card_digest(cur) else "no"

    def _signed_by_revoked_now(self, actor: str, card: dict) -> bool:
        """Whether a key that signed `card` is revoked at that signature's date or at this Gateway's clock (§9.1,
        §11.5): what such a key dates before `effective_at` is its holder's claim."""
        with self.lock:
            try:
                return self.keys.signer_revoked(card, now_ts())
            except (KeyError, TypeError, StopIteration, AttributeError, ValueError):
                return False

    def _carried(self, cards: list[dict]) -> list[dict]:
        """The versions of cards[] that a `send` may bring (§10.4). A version this Gateway does not hold, signed by a
        key that is revoked at its clock, is left out: for an Actor registered here a version is registered when it
        is made (§9.1), and for any other the date such a key puts on a signature says nothing, so the version is
        taken from its Home Gateway's answer or not at all (§11.5). Proof of a fork is the exception, as it is for
        every version (§4.1): when the versions carried for an Actor record a fork here, they are taken whatever has
        been revoked, because a fork is what the key did."""
        by_actor: dict[str, list[dict]] = {}
        for c in cards:
            if isinstance(c, dict) and isinstance(c.get("issuer"), str):
                by_actor.setdefault(c["issuer"], []).append(c)
        forks: dict[str, bool] = {}
        out = []
        for c in cards:
            actor = c.get("issuer") if isinstance(c, dict) else None
            try:
                held = any(card_digest(x) == card_digest(c) for x in self.chains.get(actor, []) + self.forked.get(actor, []))
            except (RecordError, KeyError, TypeError, AttributeError):
                held = False
            if not held and isinstance(actor, str) and self._signed_by_revoked_now(actor, c):
                if actor not in forks:
                    forks[actor] = self._proves_fork(by_actor[actor])
                if not forks[actor]:
                    continue
            out.append(c)
        return out

    def _proves_fork(self, cards: list[dict]) -> bool:
        """Whether learning `cards`, the versions carried for one Actor, would record a fork of its chain."""
        with self.lock:
            try:
                return self._resolve_chain(copy.deepcopy(cards)).fork is not None
            except (Problem, RecordError, KeyError, TypeError, ValueError, StopIteration, AttributeError):
                return False

    def _learn_revocation(self, rec, now: int | None = None) -> bool:
        """Store a relayed revocation when it verifies and its issuer may revoke that subject (§11.5)."""
        try:
            if isinstance(rec, dict) and rec.get("type") == "revocation":
                with self.lock:
                    if self.keys.holds_revocation(rec):
                        return True         # told again: nothing changes, at any age
            # Held when a primary key of its issuer signed it: one the issuer's chain lists as a primary key under that
            # kid (§11.5: a device key signs no revocation). The key that signed it is not asked whether it is revoked:
            # no revocation voids a revocation. Taken as another Directory serves it, at any age
            verify_record(rec, self.keys, carried=True, unrevoked=True, primary=True, served=True, now=now)
            if rec.get("type") != "revocation":
                return False
            with self.lock:
                # One with a held reference and other content is held beside the first (§6.2): each counts, since a
                # revocation only removes trust, and a rule by which one of them displaced the other would take a
                # revocation back. (A Gateway that registers answers `conflict` to the second, §12.4.)
                self._apply_revocation(rec)
                self.records.setdefault((rec["issuer"], rec["id"], rec["v"]), rec)
            return True
        except (RecordError, Problem, ValueError, KeyError, TypeError):
            return False

    def _verify_chain(self, chain: list[dict], now: int | None = None) -> dict:
        try:
            # A revocation is not asked here: a version signed by a key revoked at that time is void and joins the
            # chain like any other (Appendix F.5), so the chain is the same whichever of the two arrived first. A
            # Gateway that registers a version asks before it stores (handle_registration)
            return verify_card_chain(chain, now=now)
        except RecordError as e:
            raise _problem(e)

    def _resolve_chain(self, incoming: list[dict], now: int | None = None) -> Resolution:
        """Compute what learning `incoming` does to the Directory, writing nothing. Call under self.lock. The
        transitions are those of _transition; one more thing is asked of a chain that would be taken (§4.3): a
        primary or recovery key that stays listed keeps its kid. A chain that lists such a key under another kid
        than a version it replaces did, and no longer under that one, is `unauthorized` and changes nothing: it
        would leave behind every revocation that names the key and every revocation the key signed. (A fork keeps
        both of its versions, so it is not asked there.)"""
        res = self._transition(incoming, now)
        if res.changed and res.fork is None:
            actor = res.cur["issuer"]
            after = list(res.chain) + ([] if res.settles_fork else self.forked.get(actor, []))
            if not keys_keep_their_kids(self.chains.get(actor, []) + self.forked.get(actor, []), after):
                raise Problem("unauthorized", "a primary or recovery key keeps its kid through all versions of an Actor (§4.3)")
        return res

    def _transition(self, incoming: list[dict], now: int | None = None) -> Resolution:
        """What learning `incoming` does to the chain, writing nothing. Call under self.lock. `now`: the
        clock a version is verified at, for a caller that verifies at a stated moment (the vectors).

        Rules (Appendix F.5): a version already held is a no-op; a recovery version, v+1 of a held key-event base, is
        applied over that base whatever the v of the versions after it, which it discards; a same-v version with
        different content means something only when it verifies as a successor of the held predecessor (or, for a
        recovery, over the same base). Then: if it names the same keys as the held one (primary key, next_key_hash,
        recovery_key_hash) it is one step told twice and never a fork, the chain with the higher current v stays
        and at the same v the smaller content digest; if it names other keys under the same signing key, that key
        is in two hands and the chain is forked; signed by the key the predecessor committed to, it is the rotation
        and supersedes an ordinary version in either arrival order; signed by any other key, it is invalid; nothing
        at the same v supersedes a recovery version. Otherwise the chain extends and a lower v is ignored.

        A recovery key signs one recovery: a recovery version signed by a recovery key that signed another one this
        Directory holds is that one told again (it names the same keys) or a fork of the recovery key (it names
        other keys), whatever base it names and whichever arrived first, and that fork is for good.
        """
        if not isinstance(incoming, list) or not incoming:
            raise Problem("invalid_request", "no Card")
        for c in incoming:
            try:
                check_shape(c)          # typed before anything reads c["v"] or c["body"]
            except RecordError as e:
                raise _problem(e)
            if c.get("type") != "agent_card":
                raise Problem("invalid_request", "not an agent_card")
        incoming = sorted(incoming, key=lambda c: c["v"])
        actor = incoming[0]["issuer"]
        if any(c["issuer"] != actor for c in incoming):
            raise Problem("invalid_request", "cards[] for one Actor at a time")
        old = list(self.chains.get(actor, []))
        fork_v = self.forks.get(actor)
        old_digests = {card_digest(c) for c in old} | {card_digest(c) for c in self.forked.get(actor, [])}
        seen: set[str] = set()
        fresh = []
        for c in incoming:                     # already known versions and repeats within the batch are no-ops
            d = card_digest(c)
            if d not in old_digests and d not in seen:
                seen.add(d)
                fresh.append(c)
        incoming = fresh
        if not incoming:
            return Resolution(self._served_chain(actor)[-1], old, changed=False)
        rec = next((c for c in incoming if recovery_key(c["body"]) is not None), None)
        if rec is not None:
            prev_digest = rec["body"].get("prev")
            # the base is a held key event (never a forked version) and the recovery is its v+1 (§4.1)
            base = next((c for c in old + incoming if c["v"] == rec["v"] - 1 and card_digest(c) == prev_digest), None)
            before = sorted({c["v"]: c for c in [x for x in old if x["v"] < rec["v"]] +
                             [x for x in incoming if x["v"] < rec["v"]]}.values(), key=lambda c: c["v"])
            # A recovery key signs one recovery (§4.1). Another recovery version signed by the same key is that
            # recovery told again, if it names the same keys, or the recovery key in two hands: a fork with no way
            # out, and the Actor is dead. It is told by the key and not by the base, so a recovery key that was used
            # cannot take the Actor back from an earlier base, in either arrival order
            alike = [c for c in old + self.forked.get(actor, []) if recovery_pub(c) == recovery_pub(rec)]
            # A version handed in below the recovery meets a different version at its v, held or handed in before it,
            # as it would alone (Appendix F.5, I8: a forked version is no base): by the same key it is the fork, which
            # leaves what was held below it; by another key it is the committed rotation over an ordinary version,
            # or nothing. A chain of a recovery this Directory holds, told again, is weighed whole (below)
            stand = [x for x in old if x["v"] < rec["v"]]       # what the recovery stands on: the held versions below it,
            for c in ([] if alike else [x for x in incoming if x["v"] < rec["v"]]):     # each handed-in one laid in its place
                under = [x for x in stand if x["v"] < c["v"]]
                held = next((x for x in stand if x["v"] == c["v"]), None)
                if held is not None and not same_step(held, c):
                    if fork_v is not None:  # a conflicted Actor takes nothing but a recovery version (F.5)
                        raise Problem("conflict", f"forked Card v{fork_v} for {actor}; {self._fork_says(actor)}")
                    self._verify_chain(under + [c], now)    # a competitor is a valid successor before it means anything
                    if primary_key(c["body"])["pub"] == primary_key(held["body"])["pub"]:
                        if not any(held is y for y in old):     # a held version was verified when it was taken; one
                            self._verify_chain(under + [held], now)     # handed in before this one is verified now
                        return Resolution(self._current_before(old, c["v"], held), [x for x in old if x["v"] < c["v"]], fork=(c["v"], held, c))
                    # of another key it is the rotation to the committed key over an ordinary version, or nothing
                    if recovery_key(held["body"]) is not None or not under or \
                            _hash_b64(primary_key(c["body"])["pub"]) != primary_key(under[-1]["body"]).get("next_key_hash"):
                        raise Problem("unauthorized", f"v{c['v']} competes with another version and is not the committed rotation over an ordinary one")
                    stand = under           # the rotation wins; the branch it replaces is dropped from here on
                stand = under + [c] + [x for x in stand if x["v"] > c["v"]]
            if not alike:
                before = stand
            if not alike and fork_v is not None and base is not None and base["v"] >= fork_v:
                base = None                 # nor is a version at or above a recorded fork a base, handed in or not (I8)
            rival = min((c for c in alike if step_keys(c) != step_keys(rec)), key=lambda c: c["v"], default=None)
            twin = next((c for c in alike if same_recovery(c, rec)), None)
            if rival is not None:
                # The evidence is the signature: the rival is held and verified, and this one is signed by the same
                # recovery key and by its own primary key. Where it claims to stand does not matter, so its base
                # is not asked for: the rival may have discarded it, a peer may not have served it, it may not exist
                if rec["id"] != rival["id"]:
                    raise Problem("unauthorized", "a recovery version of another Card")
                try:
                    verify_recovery_alone(rec)
                except RecordError as e:
                    raise _problem(e)
                # recorded at the lower v: what lies below both is what neither of them discards. Never below the
                # version after the first one that committed to this recovery key, which is as far as the key reaches
                committed = _hash_b64(recovery_pub(rec))
                first = min((c["v"] for c in old if c["body"].get("recovery_key_hash") == committed), default=rival["v"] - 1)
                v = max(min(rival["v"], rec["v"]), first + 1)
                kept = [x for x in old if x["v"] < v]
                return Resolution(kept[-1], kept, fork=(v, rival, rec))
            if fork_v is not None and any(recovery_key(c["body"]) is not None for c in self.forked.get(actor, [])):
                raise Problem("conflict", f"forked Card v{fork_v} for {actor}; {self._fork_says(actor)}")   # dead (F.5)
            if base is None:
                if twin is not None and fork_v is not None:     # told again at an Actor that is forked: no change
                    return Resolution(self._served_chain(actor)[-1], old, changed=False, lost=True)
                raise Problem("unauthorized", "recovery version over a base this Directory does not hold")
            # recovery outranks v: it discards every version after its base whatever their v, so a thief who keeps
            # publishing higher versions cannot keep the owner out
            rest = [c for c in incoming if c["v"] > rec["v"]]
            try:
                chain = before + [rec] + rest
                cur = self._verify_chain(chain, now)
            except Problem:
                if not rest:
                    raise
                chain = before + [rec]          # what followed belongs to the branch the recovery discarded
                cur = self._verify_chain(chain, now)
            if twin is not None:
                # the same recovery told twice (the same fresh keys, so the same hands), over the same base or
                # another: never a fork. Of the two chains the one with the higher current v stays, and at the same
                # current v the one whose current version has the smaller content digest (§4.1)
                head = old[-1]
                if fork_v is not None or head["v"] > cur["v"] or \
                        (head["v"] == cur["v"] and digest_bytes(head) <= digest_bytes(cur)):
                    return Resolution(self._served_chain(actor)[-1], old, changed=False, lost=True)
            return Resolution(cur, chain, settles_fork=fork_v is not None)
        if fork_v is not None:
            raise Problem("conflict", f"forked Card v{fork_v} for {actor}; {self._fork_says(actor)}")
        by_v = {c["v"]: c for c in old}
        # the chain the incoming versions belong to: what is held below the first of them, then they themselves. A
        # Directory that learned this Actor from another Directory holds the key events and the version that was
        # current then; a later answer leaves out the ordinary versions between, so the new version chains across
        # that gap to the last key event, and the old current version, an ordinary one, is not part of the chain
        # that is checked (Appendix F.5, second row)
        cand = [c for c in old if c["v"] < incoming[0]["v"]]
        while len(cand) > 1 and incoming[0]["v"] > cand[-1]["v"] + 1 and not _is_ke_at(cand, len(cand) - 1):
            cand.pop()
        told_twice = rotated = False
        for c in incoming:
            held = by_v.get(c["v"])
            if held is None:
                cand.append(c)
                continue
            # a competitor must itself be a valid successor before it can mean anything; an unsigned or mis-signed
            # same-v Card is simply invalid and never freezes an Actor (§4.1, §18.1)
            self._verify_chain(cand + [c], now)
            cp, hp = primary_key(c["body"])["pub"], primary_key(held["body"])["pub"]
            committed = primary_key(cand[-1]["body"]).get("next_key_hash") if cand else None
            if cp == hp:
                if same_step(held, c):
                    told_twice = True      # one step told twice, never a fork; which copy stays is settled below
                    cand.append(c)
                    continue
                # one signing key names two different sets of keys to follow it: it is in two hands (§4.1)
                return Resolution(self._current_before(old, c["v"], held), [x for x in old if x["v"] < c["v"]],
                                  fork=(c["v"], held, c))
            if recovery_key(held["body"]) is not None:
                raise Problem("unauthorized", f"v{c['v']} competes with a recovery version, which nothing at the same v supersedes")
            if committed and _hash_b64(cp) == committed:
                rotated = True             # the rotation wins; the ordinary branch from here on is dropped
                by_v = {v: x for v, x in by_v.items() if v < c["v"]}
                cand.append(c)
                continue
            raise Problem("unauthorized", f"v{c['v']} competes with a held version but is signed by another key")
        cur = self._verify_chain(cand, now)
        # The rotation to the key that the last held key event committed to outranks the ordinary versions held above
        # that key event, whatever their v (Appendix F.5): the chain that brings it replaces them. So a Directory that
        # holds the key events and a later ordinary version (a gap in v), or an ordinary version that whoever holds
        # the current key numbered far ahead, takes the holder's rotation as one that holds every version does
        if old and not rotated and _outranks(old, cand):
            rotated = True
        if old and not rotated:
            head = old[-1]
            if head["v"] > cur["v"] or (head["v"] == cur["v"] and digest_bytes(head) < digest_bytes(cur)):
                # a lower v is ignored; of one step told twice, the chain with the higher current v stays and at
                # the same v the smaller content digest, whatever order the two arrived in (§4.1)
                return Resolution(head, old, changed=False, lost=told_twice)
            # I10 across a gap: a version that takes the place of held ordinary versions without being the rotation to
            # the committed key names the Owner that the latest of them names. The claim is an ordinary version, so a
            # version numbered ahead of it chains to the key event below it, which names no Owner; without this the
            # current key could drop the Owner whose revocation is the remedy against it (§4.1)
            if cur["v"] >= head["v"] and "owner" in head["body"] and cur["body"].get("owner") != head["body"]["owner"]:
                raise Problem("unauthorized", f"v{cur['v']} changes owner outside a recovery version")
        # I12 across a gap: a device key that the latest held version lists keeps the valid_from it states there; behind
        # a rotation that is the latest held version the new chain keeps
        head = next((x for x in reversed(old) if not rotated or any(x is y for y in cand)), None)
        if head is not None:
            was = {k["kid"]: k.get("valid_from") for k in head["body"]["keys"] if "delegation" in k}
            if cur["v"] > head["v"] and any("delegation" in k and k["kid"] in was and k.get("valid_from") != was[k["kid"]] for k in cur["body"]["keys"]):
                raise Problem("unauthorized", f"v{cur['v']} changes the valid_from of a device key that v{head['v']} listed (Appendix F, I12)")
        return Resolution(cur, cand)

    @staticmethod
    def _current_before(old: list[dict], v: int, held: dict) -> dict:
        pre = [x for x in old if x["v"] < v]
        return pre[-1] if pre else held    # a fork at v1 has no unconflicted version; the one seen first is served

    def _commit_chain(self, res: Resolution, register: bool = False) -> None:
        """Store what _resolve_chain computed and bring hosted/handle/Index state in line with the current version."""
        if not res.changed:
            return
        actor = res.cur["issuer"]
        with self.lock:
            before = self.keys.held_versions(actor)
            if res.fork is not None:
                v, held, competing = res.fork
                self.forks[actor] = v
                self.forked[actor] = [held, competing]
                # the two versions of a fork are held beside the chain (§4.1); the key book reads them for the issuer's
                # signature of a held Record (§11.5)
                self.keys.forked[actor] = {"v": v, "versions": self.forked[actor]}
                for c in (held, competing):
                    self.records[(c["issuer"], c["id"], c["v"])] = c
            if res.settles_fork:
                self.forks.pop(actor, None)
                self.forked.pop(actor, None)
                self.keys.forked.pop(actor, None)
            self.chains[actor] = res.chain
            self.keys.history[actor] = []        # keys of discarded or forked versions verify nothing from now on
            for c in res.chain:
                self.keys.add_card(c, current=False)
                self.records[(c["issuer"], c["id"], c["v"])] = c
            if res.chain:
                self.keys.add_card(res.cur)
            else:
                # a fork at v 1 leaves no version below it: no version of the Actor is in force, whichever of the two
                # copies arrived first (resolve_local still shows that one as `card`, Appendix F.5)
                self.keys.cards.pop(actor, None)
            self._discard_unsigned(actor, before)
            self._apply_card_state(res.cur, register)

    def _discard_unsigned(self, actor: str, before: list[dict]) -> None:
        """A delegation or revocation leaves with the last held version that lists the key which made its issuer's
        signature (KeyBook.discard_unsigned): from the key book, and from what this Gateway serves and stores."""
        unsigned = self.keys.discard_unsigned(actor, before)
        for rec in [r for r in self.revocations if unsigned(r)] + [d for held in self.delegations.values() for d in held if unsigned(d)]:
            if self.records.get((rec["issuer"], rec["id"], rec["v"])) is rec:
                del self.records[(rec["issuer"], rec["id"], rec["v"])]
        self.revocations = [r for r in self.revocations if not unsigned(r)]
        self.revocation_feed = [None if r is None or unsigned(r) else r for r in self.revocation_feed]
        self.delegations = {subject: [d for d in held if not unsigned(d)] for subject, held in self.delegations.items()}

    def _apply_card_state(self, cur: dict, register: bool) -> None:
        """hosted, handles and the Index follow the current version, in both directions (§4.2, §9.2, §10.4)."""
        actor = cur["issuer"]
        names_us = self._names_us(cur)
        if actor in self.hosted and not names_us:
            self.hosted.discard(actor)       # re-homed: senders are told to re-resolve; the mailbox stays drainable
            self.moved[actor] = now_ts()
        if register and names_us:
            self.hosted.add(actor)
            self.mailboxes.setdefault(actor, Mailbox())
            for h in self._own_handles(cur):
                self.handles[h] = actor      # the caller ran _check_handles first
        for h in [n for n, a in self.handles.items() if a == actor and n not in self._own_handles(cur)]:
            del self.handles[h]              # dropping a handle is a Card version without it (§4.2)
        # the Card is listed while it says public, and what its Actor published is listed with it: a new version of
        # a public Card replaces the Card in the Index and leaves the Actor's other Records where they are; under
        # `direct` its notices stay, and nothing else of it (§9.2, §9.3: a notice is published to be found); under
        # `restricted` they go too, since only its audience may find them and this Index answers anyone, and a later
        # `direct` does not bring them back (§9.2)
        vis = cur["body"].get("policy", {}).get("visibility", "direct")
        listed = vis == "public"
        self.public = [r for r in self.public
                       if r["issuer"] != actor
                       or (r["type"] != "agent_card" and (listed or (vis == "direct" and _is_notice(r))))]
        # an Index files a public Card it learns as it files one at registration: only with codes of the regions file
        # (§9.3); the chain is learnt either way, since its keys stay usable for messaging
        if listed and (not self.index or all(is_valid_region(code) for code in index_block(cur).get("region", []))):
            self._list(cur)

    def _list(self, rec: dict) -> None:
        """List `rec` in place of any other version of it; its place in the order is that of its first filing (§9.3)."""
        key = (rec["issuer"], rec["id"])
        self.filed.setdefault(key, len(self.filed) + 1)
        self.public = [r for r in self.public if (r["issuer"], r["id"]) != key]
        self.public.append(rec)

    def _names_us(self, card: dict) -> bool:
        return any(e.get("kind") == "relay" and e.get("gateway") == self.id for e in card["body"].get("endpoints", []))

    def _compared_version(self, rec: dict) -> dict | None:
        """The held version that a version to be registered is compared with (§9.1): the latest version held. A
        version that takes the place of held versions follows none of them, so it is compared with the latest version
        held below its own v, which is the version it chains to, as Appendix F I12 compares it. Two kinds of version
        do that (Appendix F.5): a recovery version, and the rotation to the committed key at or below the v of held
        versions. The rotation is told by its primary key, which is another than that of the held version at its v,
        or of the first one above it; a version of that shape that is not the committed rotation is refused by the
        chain rules, whatever it is compared with here. Compared with the versions it replaces, such a version would
        be registered or refused by what whoever holds a copy of the current key published last. A copy of a step
        under the same primary key (one step told twice) is compared with the latest version held, like every other
        version. None when no version is held below."""
        held = self.chains.get(rec["issuer"], [])
        replaced = next((c for c in held if c["v"] >= rec["v"]), None)
        replaces = recovery_key(rec["body"]) is not None or (
            replaced is not None and primary_key(replaced["body"])["pub"] != primary_key(rec["body"])["pub"])
        if replaces:
            held = [c for c in held if c["v"] < rec["v"]]
        return held[-1] if held else None

    def _check_key_windows(self, rec: dict) -> None:
        """A Card does not take back what a key signed by a date on its entry (§9.1, §11.5). It does not retire a
        signing key in the past: a `valid_until` that this version states and the version it is compared with does
        not is no earlier than the version's own `iat` less 300 s. And it does not move the start of a device key's
        window: a device that the compared version lists keeps its `valid_from` (Appendix F, I12; the chain check
        sees this only between two consecutive versions, and a version may arrive across a gap). Without the two a
        signer could void its earlier signatures with no revocation anyone can point to. Which held version that is:
        _compared_version."""
        before = self._compared_version(rec)
        was = {k["kid"]: k for k in before["body"]["keys"] if k.get("purpose") == "sig"} if before else {}
        for k in rec["body"]["keys"]:
            if k.get("purpose") != "sig":
                continue
            held, until = was.get(k["kid"], {}), k.get("valid_until")
            if until and held.get("valid_until") != until and parse_ts(until) < parse_ts(rec["iat"]) - SKEW:
                raise Problem("invalid_request", f"keys[{k['kid']}].valid_until lies before this version's iat: a Card "
                                                 "retires a key from now on, and an earlier moment is a revocation's "
                                                 "effective_at (§11.5)")
            if "delegation" in k and "delegation" in held and "valid_from" in held \
                    and parse_ts(k["valid_from"]) != parse_ts(held["valid_from"]):
                raise Problem("unauthorized", f"keys[{k['kid']}].valid_from is not the one v{before['v']} stated: a "
                                              "device key keeps the valid_from it was enrolled with (Appendix F, I12)")

    def learn_chain(self, incoming: list[dict], now: int | None = None) -> dict:
        """Verify and cache an Actor's Card versions (cards[] on a send, peers' answers). Never registers. A fork is
        recorded and then reported as conflict, so the caller knows the Actor is compromised at that v."""
        with self.lock:
            self._restore(incoming, now)
            res = self._resolve_chain(incoming, now)
            self._commit_chain(res)
            if res.fork is not None:
                raise Problem("conflict", f"v{res.fork[0]}: one signing key names two different sets of keys, or one "
                                          "recovery key signed two recoveries; fork recorded")
            return res.cur

    def _restore(self, incoming, now: int | None = None) -> None:
        """Put back versions that a held chain leaves out (Appendix F.5: the rotation to the committed key wins in
        either arrival order). Of `incoming`, the versions that a held version names as its `prev`, each held at no `v`
        of its own, go back where they stood when the chain verifies with them, so a Directory that took a later
        version first ends where one that took them in order ends. A forked chain is left as it is."""
        cards = [c for c in incoming if isinstance(c, dict) and isinstance(c.get("v"), int)] if isinstance(incoming, list) else []
        actor = cards[0].get("issuer") if cards else None
        if not isinstance(actor, str) or actor in self.forks:
            return
        by_v = {x["v"]: x for x in self.chains.get(actor, [])}
        held = len(by_v)
        try:
            for c in sorted(cards, key=lambda c: -c["v"]):
                above = by_v.get(c["v"] + 1)
                if above and c["v"] not in by_v and c.get("issuer") == actor and above["body"].get("prev") == card_digest(c):
                    by_v[c["v"]] = c
            if len(by_v) > held:
                back = [by_v[v] for v in sorted(by_v)]
                self._commit_chain(Resolution(self._verify_chain(back, now), back))
        except (Problem, RecordError, KeyError, TypeError, ValueError, AttributeError):
            pass                             # a version that is no Card, or a chain that does not verify with them

    # ---- registration (§9.1) ----------------------------------------------------------

    def handle_registration(self, env: dict, cards: list[dict] | None = None) -> str:
        try:
            envmod.check_shape(env, ingress=True, now=now_ts())
        except RecordError as e:
            raise _problem(e)
        if "enc" in env:
            raise Problem("invalid_request", "registration is a plaintext Envelope to the Gateway")
        # a copy: verification normalizes sigs[] in place, and the Envelope's signature covers the Record as it was
        # sent, the order of sigs[] included (§6.2)
        rec = copy.deepcopy(env["body"])
        rtype = rec.get("type")
        if rtype == "agent_card":
            if rec.get("issuer") != env["from"]:
                raise Problem("unauthorized", "a Card is sent by the Actor it describes")
            with self.lock:
                # the Envelope that publishes a Card is verified against the Card in its body (§9.1), so the key that
                # signed it is the one that Card lists under the Envelope's kid, whatever key a held version lists there
                own = [x.get("pub") for x in (rec.get("body", {}).get("keys", []) if isinstance(rec.get("body"), dict) else [])
                       if isinstance(x, dict) and x.get("kid") == env["sig"]["kid"] and x.get("purpose") == "sig" and "delegation" not in x]
                if self._sender_revoked(env["from"], env["sig"]["kid"], parse_ts(env["iat"]),
                                        rec["v"] if isinstance(rec.get("v"), int) else None, own[0] if own else None):
                    raise Problem("key_revoked", "sender key revoked")
                owner = rec.get("body", {}).get("owner") if isinstance(rec.get("body"), dict) else None
                if owner and not any(self._owner_delegation_ok(d, owner, rec["issuer"]) for d in self.delegations.get(rec["issuer"], [])):
                    raise Problem("unauthorized", "the Card names an owner whose valid represent: delegation this Gateway does "
                                                  "not hold; send the delegation first or in the same batch")
                # the Card chain (with any earlier versions carried in cards[], as a moving Actor does), then the
                # Envelope signature under that Card, then the handles; nothing is stored until all three pass, so
                # there is no half-registered state (§4.2, §9.1)
                mine = [c for c in (cards or []) if isinstance(c, dict) and c.get("issuer") == env["from"]]
                # A version is registered when it is made (§9.1): one signed by a key that is revoked at that
                # signature's date or at this clock is not, whatever date the signature states. A version this Gateway
                # holds already is told again and changes nothing
                try:
                    check_shape(rec)
                    told = any(card_digest(x) == card_digest(rec)
                               for x in self.chains.get(rec["issuer"], []) + self.forked.get(rec["issuer"], []))
                    gone = not told and self.keys.signer_revoked(rec, now_ts())
                except (RecordError, KeyError, TypeError, StopIteration, ValueError):
                    gone = False            # a malformed Card is refused below, with its own answer
                if gone:
                    raise Problem("key_revoked", f"v{rec['v']} is signed by a revoked key")
                self._restore(mine)         # held versions left out go back first, as in learn_chain (Appendix F.5)
                res = self._resolve_chain(mine + [rec])
                held = self.records.get((rec["issuer"], rec["id"], rec["v"]))
                if (held is None or card_digest(held) != card_digest(rec)) and abs(parse_ts(rec["iat"]) - now_ts()) > SKEW:
                    # a version is registered when it is made: without this a signer could date one in the past
                    # and retire a key retroactively with no revocation Record (§9.1, §11.5)
                    raise Problem("invalid_request", "a Card version is registered within 300 s of its iat; an earlier "
                                                     "effective time is a revocation's effective_at")
                if held is None or card_digest(held) != card_digest(rec):
                    self._check_key_windows(rec)
                probe = KeyBook()
                probe.add_card(res.cur)
                if res.fork is not None or res.lost:
                    probe.add_card(rec, current=False)
                for delegation in self.delegations.get(rec["issuer"], []):
                    probe.add_delegation(copy.deepcopy(delegation))
                try:
                    envmod.verify(env, probe, ingress=True)
                except RecordError as e:
                    raise _problem(e)
                if self.index and rec["body"].get("policy", {}).get("visibility") == "public":
                    _check_regions(index_block(rec).get("region", []))   # a public Card is filed in the Index (§9.3)
                names_us = self._names_us(res.cur)
                if names_us:
                    self._check_handles(res.cur)
                self._commit_chain(res, register=names_us)
                if res.lost:
                    raise Problem("conflict", f"another version of this Card at v{rec['v']} is current; resolve it and "
                                              "build the next version on it")
                if res.fork is not None:
                    raise Problem("conflict", f"v{res.fork[0]} names two different sets of keys under one signing key: fork "
                                              f"recorded; {self._fork_says(rec['issuer'])}")
            return "accepted"
        if rtype in ("delegation", "revocation"):
            self._verify_env(env, cards)
            self._learn_cards(cards, skip=env["from"])          # a forwarded revocation names an issuer we may not hold
            if self.keys.card(rec.get("issuer", "")) is None and isinstance(rec.get("issuer"), str):
                self.resolve_remote(rec["issuer"])
            if rtype == "revocation":
                with self.lock:
                    try:
                        told = self.keys.holds_revocation(rec)
                    except (RecordError, KeyError, TypeError, ValueError):
                        told = False
                    if told:
                        return "accepted"        # one this Gateway holds is told again: no change, at any age
                    try:
                        _kind, about, _kid, _v = parse_revocation_subject(rec.get("subject", ""))
                        if rec.get("issuer") not in (about, self.keys.owner(about)):
                            raise Problem("unauthorized", "only the Actor or its Owner revokes the Actor's key or Record")
                        # no key is revoked before a version lists it (§9.1): a revocation of a kid that is not
                        # listed yet would name whatever key is listed under it later, the holder's remedy included
                        if _kind == "key" and not self.keys.lists_kid(about, _kid, self.forked.get(about)):
                            raise Problem("invalid_request", "a key revocation names a kid that a Card version of the Actor lists")
                    except (ValueError, TypeError):
                        pass                     # a malformed subject is refused below, with its own answer
                    # the key that signs is in force at this clock (§9.1): none of a forked Actor is, and none of one
                    # whose current Card has run out, whoever sends the Record
                    if isinstance(rec.get("issuer"), str) and rec["issuer"] in self.forks:
                        raise Problem("conflict", f"the issuer's Card is forked; {self._fork_says(rec['issuer'])} (§4.1)")
                    if isinstance(rec.get("issuer"), str) and self.keys.card_expired(rec["issuer"]):
                        raise Problem("expired", "the issuer's current Card has expired; publish a new version")
            try:
                # a delegation is published by its issuer (Envelope.from signed it, §11.3); a revocation is signed, so
                # anyone may forward it (§11.5): the Gateway checks the Record, not the messenger. A revocation is
                # signed by a primary key of its issuer (a device key signs none), and the key that signed it is not
                # asked here whether a revocation names it: that is asked once, at this clock, below
                if rtype == "revocation":
                    verify_record(rec, self.keys, carried=True, envelope_iat=parse_ts(env["iat"]), unrevoked=True, primary=True)
                else:
                    # a delegation that scopes a device key is signed by a primary key of its issuer (§11.1)
                    verify_record(rec, self.keys, envelope_from=env["from"], envelope_iat=parse_ts(env["iat"]),
                                  primary="key_kid" in rec.get("body", {}))
            except RecordError as e:
                raise _problem(e)
            with self.lock:
                held = self.records.get((rec["issuer"], rec["id"], rec["v"]))
                if held is not None:
                    if card_digest(held) != card_digest(rec):   # the digest of a Record without its sigs (§7)
                        raise Problem("conflict", "this Gateway holds another Record under the same (issuer, id, v) (§12.4)")
                    return "accepted"            # a repeat returns its first answer (§10.4)
                # A delegation or a revocation is registered by a key that is in force now (§9.1, §11.5): the key that
                # made its issuer's signature is in force and not revoked at this clock, as a signed request's is
                # (§10.4), and at the date the signature states (a primary key, for a revocation and a device-key
                # delegation). A key that is retired or revoked by now registers nothing, whatever date its signature
                # states; that date is not bounded otherwise, since it decides nothing. The Record is held with the
                # earliest such signature
                now = now_ts()
                primary = rtype == "revocation" or "key_kid" in rec.get("body", {})
                own = sorted((x for x in rec["sigs"] if x["actor"] == rec["issuer"]), key=lambda x: parse_ts(x["signed_at"]))
                chosen, refusal = None, None
                for x in own:
                    try:
                        if self.keys.pub(rec["issuer"], x["kid"], max(now, parse_ts(x["signed_at"])), primary=primary) is None:
                            raise Problem("unauthorized", f"the key that signed the {rtype} is not in force now")
                        chosen = x
                        break
                    except RecordError as e:
                        refusal = refusal or _problem(e)
                    except Problem as e:
                        refusal = refusal or e
                if chosen is None:
                    raise refusal or Problem("unauthorized", f"the issuer did not sign the {rtype}")
                rec["sigs"] = [x for x in rec["sigs"] if x["actor"] != rec["issuer"] or x is chosen]
                if rtype == "delegation":
                    self._store_delegation(rec)
                else:
                    self._apply_revocation(rec)
                self.records[(rec["issuer"], rec["id"], rec["v"])] = rec
            return "accepted"
        if rtype == "payload" or ("profile" in rec and rtype not in CORE_TYPES):
            self._verify_env(env, cards)
            try:
                verify_record(rec, self.keys, envelope_from=env["from"], envelope_iat=parse_ts(env["iat"]))   # rule 5
            except RecordError as e:
                raise _problem(e)
            if rtype == "payload" and rec["body"].get("content_type") == ROOM_LISTING_CT:
                # §10.5: the Gateway that hosts a room files a listing of it only once the room says that its issuer is
                # a controller of its current version, and refuses any other, a listing of a room it does not host
                # included; this Gateway (L0/L1) hosts no room, so it files none
                raise Problem("invalid_request", "a room's listing is filed by the Gateway that hosts the room, from a "
                                                 "controller of its current version, and this Gateway hosts no room (§10.5)")
            card = self.keys.card(rec["issuer"])
            visibility = (card or {}).get("body", {}).get("policy", {}).get("visibility", "direct")
            if visibility == "restricted":
                raise Problem("unsupported", "this Index serves public Records only; restricted ones need the signed query (§9.3)")
            if visibility != "public" and not _is_notice(rec):
                raise Problem("forbidden", "only public issuers publish to the Index, and a notice of any issuer (Core 9.1)")
            if not self.index:
                raise Problem("unsupported", "this Gateway runs no Index (index.v1)")
            self.index_record(rec)
            return "accepted"
        raise Problem("forbidden", "the Gateway accepts only Cards, delegations, revocations and public Records")

    def index_record(self, rec: dict, now: int | None = None) -> None:
        """File a public Record in the Index (§9.3) at `now`: this Index's filing rules first, then the Record listed in
        place of any other version of it, at the place of its first filing. The publication route calls it once the
        Envelope, the Record and its issuer are checked; the vectors' list files its corpus through it, each Record
        verified first, at the vectors' clock."""
        self._check_filing(rec, now_ts() if now is None else now)
        with self.lock:
            key = (rec["issuer"], rec["id"], rec["v"])
            held = self.records.get(key)
            if held is not None and card_digest(held) != card_digest(rec):
                # one reference, one content (§6.2, §12.4): what was published under it stays; a change is v+1
                raise Problem("conflict", "this Gateway holds another Record under the same (issuer, id, v); "
                                          "a change is published as v+1")
            if held is not None:
                rec = merge_sigs(held, rec)      # the same Record again: its signatures are joined (§6.2)
            self.records[key] = rec
            # the Index lists the current version of a Record: the highest v it holds (§6); an older version that
            # arrives late is kept for fetch and is not listed again
            newest = max(k[2] for k in self.records if k[:2] == key[:2])
            self._list(self.records[(key[0], key[1], newest)])

    def _check_filing(self, rec: dict, now: int) -> None:
        """What this Index refuses to file (§9.3): a region that is not a code of the regions file, in any Record; and a
        notice that is not one by the Notice definition, whose exp is further ahead than this Index's longest life
        (the standard's ceiling, 90 days), or that is over 8 KiB, signed."""
        _check_regions(index_block(rec).get("region", []))
        body = rec.get("body")
        if rec.get("type") == "payload" and isinstance(body, dict) and body.get("content_type") == NOTICE_CT:
            why = schema.problem(rec, schema.defs()["Notice"])
            if why:
                raise Problem("invalid_request", f"not a notice: {why} (§9.3)")
            if parse_ts(rec["exp"]) - now > NOTICE_LIFE:
                raise Problem("invalid_request", "a notice's exp is at most 90 days ahead at this Index (§9.3)")
            if len(canonical(rec)) > NOTICE_BYTES:
                raise Problem("payload_too_large", "a notice is at most 8 KiB, signed (§9.3)")

    def _learn_cards(self, cards: list[dict] | None, skip: str | None = None) -> None:
        """Learn every chain cards[] carries, one Actor at a time (§10.4: cards[] is keyed by issuer); what does not
        verify is ignored here and fails later where it matters."""
        by_issuer: dict[str, list[dict]] = {}
        for c in self._carried([c for c in cards or [] if isinstance(c, dict)]):
            if isinstance(c.get("issuer"), str) and c["issuer"] != skip:
                by_issuer.setdefault(c["issuer"], []).append(c)
        for chain in by_issuer.values():
            try:
                self.learn_chain(chain)
            except Problem:
                continue

    def _owner_delegation_ok(self, d: dict, owner: str, agent: str) -> bool:
        """An unexpired, unrevoked Owner → Agent standing delegation whose scope says the Agent speaks for the Owner,
        whose issuer signature passes §11.5's key lookup at its signed_at as a held Record's does (KeyBook.pub with
        held): a key revoked then, a device key that only a void version lists, whose delegation is revoked as a
        Record or was signed by a key revoked then, grants nothing."""
        body = d.get("body", {})
        if d.get("issuer") != owner or d.get("subject") != agent or f"represent:{owner}" not in body.get("scope", []):
            return False
        if self.keys.record_revoked(d) or ("exp" in d and now_ts() > parse_ts(d["exp"])):
            return False
        sig = issuer_signature(d)
        try:
            return sig is not None and self.keys.pub(owner, sig["kid"], parse_ts(sig["signed_at"]), held=True) is not None
        except RecordError:
            return False

    def _store_delegation(self, rec: dict) -> None:
        """A published delegation: an Owner's standing grant to its Agent, or an Actor's own device-key delegation
        (§9.1, §11.1). Constraints are never published; they travel in attached[] with the command (§9.1)."""
        body, subject = rec["body"], rec.get("subject")
        try:
            parse_actor_id(subject)
        except ValueError:
            raise Problem("invalid_request", "a delegation's subject is an Actor ID")
        if not isinstance(body.get("scope"), list) or not body["scope"]:
            raise Problem("invalid_request", "a delegation carries scope[]")
        if "constraints" in body:
            raise Problem("invalid_request", "constraints are never published; carry them in attached[]")
        if "key_kid" in body:
            if rec["issuer"] != subject or f"represent:{subject}" not in body["scope"]:
                raise Problem("unauthorized", "a device-key delegation is the Actor's own, scope represent:<its id>")
            self.keys.add_delegation(rec)
        elif f"represent:{rec['issuer']}" not in body["scope"]:
            raise Problem("unauthorized", "a published delegation says the subject speaks for its issuer: scope represent:<issuer id> (§13)")
        held = self.delegations.setdefault(subject, [])
        if rec["issuer"] not in (subject, self.keys.owner(subject)):
            # a grant whose issuer the subject's Card does not name as Owner (not yet, or never): it waits for a
            # claim or a recovery that names it, one per issuer, and is never served meanwhile (§9.1)
            held[:] = [d for d in held if d["issuer"] != rec["issuer"]]
        held.append(rec)

    def _own_handles(self, card: dict) -> list[str]:
        """The handles of a Card under the scope this Gateway issues; a handle under any other scope is a claim this
        Gateway neither issues nor resolves (§4.2)."""
        return [h for h in card["body"].get("handles", []) if handle_scope(h) == self.scope]

    def _check_handles(self, card: dict) -> None:
        """First come, first served: a handle this Gateway already resolves to another Actor is a conflict (§4.2)."""
        for h in self._own_handles(card):
            owner = self.handles.get(h)
            if owner and owner != card["issuer"]:
                raise Problem("conflict", f"handle @{h} is taken")

    def resolve_handle(self, handle: str) -> dict:
        """GET /v1/handles/{handle}: the resolve answer of the Actor a handle this Gateway issued names (§4.2)."""
        try:
            h = check_handle(handle.lower().lstrip("@"))
        except RecordError as e:
            raise _problem(e)
        with self.lock:
            actor = self.handles.get(h)
        if not actor:
            raise Problem("not_found", f"no handle @{h} at this Gateway, which issues scope {self.scope}")
        return self.resolve_local(actor)

    def _apply_revocation(self, rec: dict) -> None:
        kind, actor, kid, _v = parse_revocation_subject(rec.get("subject", ""))
        # the subject's Actor itself or its Owner revokes that Actor's key or Record (§6.1, §11.5)
        if rec["issuer"] not in (actor, self.keys.owner(actor)):
            raise Problem("unauthorized", "only the Actor or its Owner revokes the Actor's key or Record")
        if not self.keys.holds_revocation(rec):
            self.keys.apply_revocation(rec)
            self.revocations.append(rec)
            self.revocation_feed.append(rec)

    def _sender_revoked(self, actor: str, kid: str, at: int, introduces: int | None = None, pub: str | None = None) -> bool:
        """Whether the key that signed an Envelope is revoked at the Envelope's iat. No key revokes its successor
        (§11.5), so the key is asked about as the chain lists it; one that no held version lists yet is the key that
        the version being registered (`introduces`, its v) introduces, and so is the primary key of that version
        (`pub`) when a held version lists another key under its kid: a rotation that replaces the version which
        listed that other key. A device key that only a void version lists verifies nothing (Appendix F.3, I5)."""
        try:
            k, listed, voided = self.keys.listing(actor, kid, "sig", at)
        except (KeyError, TypeError, ValueError):
            return False
        if k is not None and pub is not None and k.get("pub") != pub:
            k, voided = None, False
        elif k is None and pub is not None:
            voided = False
        if k is None:
            return voided or (introduces is not None and self.keys.is_revoked(actor, kid, at, introduces))
        return self.keys.is_revoked(actor, kid, at, self.keys._introduced(actor, k, listed))

    # ---- send (§10.4) -----------------------------------------------------------------

    def _verify_env(self, env: dict, cards: list[dict] | None = None) -> None:
        try:
            envmod.check_shape(env, ingress=True, now=now_ts())
        except RecordError as e:
            raise _problem(e)
        frm, kid, iat = env["from"], env["sig"]["kid"], parse_ts(env["iat"])
        known_before = self.keys.card(frm) is not None
        mine = self._carried([c for c in (cards or []) if isinstance(c, dict) and c.get("issuer") == frm])
        if mine:   # cards[] may carry a known sender's new versions too (a rotation, a move); learn what verifies
            try:
                self.learn_chain(mine)
            except Problem:
                if self.keys.card(frm) is None:
                    raise
        if self.keys.card(frm) is None and frm not in self.forks and self.resolve_remote(frm) is None:
            raise Problem("unauthorized", f"unknown sender {frm}")
        if not known_before and frm not in self.hosted:
            self._refresh_from_home(frm)       # a Card handed over in cards[] says nothing about revocations (§10.4)
        registered = self._registered(frm)
        if registered == "silent":
            raise Problem("unavailable", "the sender's Home Gateway could not be asked whether it registered the "
                                         "sender's current Card version, which a revoked key signed")
        if registered == "no":
            raise Problem("key_revoked", "the sender's current Card version is signed by a revoked key and its Home "
                                         "Gateway does not serve it")
        if frm in self.forks:
            raise Problem("conflict", f"the sender's Card is forked and the Actor is compromised; {self._fork_says(frm)} (§4.1)")
        if self.keys.card_expired(frm) or self.keys.key(frm, kid) is None:
            self.resolve_remote(frm)              # the held Card may be stale: re-resolve once (§10.4)
        if self.keys.card_expired(frm):
            raise Problem("expired", "the sender's Card has expired; publish a new version")
        if self._sender_revoked(frm, kid, iat):
            raise Problem("key_revoked", "sender key revoked")
        try:
            envmod.verify(env, self.keys, ingress=True)
        except RecordError as e:
            raise _problem(e)

    def send(self, env: dict, cards: list[dict] | None = None) -> str:
        """Returns accepted | queued; raises Problem."""
        if not isinstance(env, dict):
            raise Problem("invalid_request", "Envelope is not an object")
        if env.get("to") == self.id:
            return self.handle_registration(env, cards)
        self._verify_env(env, cards)
        to = env["to"]
        theirs = self._carried([c for c in (cards or []) if isinstance(c, dict) and c.get("issuer") == to])
        if theirs:   # the sender may know a newer version of the recipient's Card (a move): learn what verifies
            try:
                self.learn_chain(theirs)
            except Problem:
                pass
        mb = self.mailboxes.get(to)
        if mb is not None:
            with mb.cond:
                held = mb.dedup.get((env["from"], env["id"]))
            if held is not None:   # a repeat is answered from the record of it, before anything about the recipient as it stands now is asked (§10.4, §12.2)
                if held[0] != b64u(sha256(canonical(env))):
                    raise Problem("conflict", "same (from, id) with a different body")
                return held[1]
        if to in self.forks:
            raise Problem("conflict", "the recipient's Card is forked and the Actor is compromised; "
                                      f"{self._fork_says(to)} (§4.1)")
        with self.lock:
            void = not self.keys.in_force(to)
        if void:
            # Nor to an Actor whose current version is signed by a key revoked at that time (Appendix F.3, I5): what
            # that version says (the encryption key, the Home Gateway) is not relied on until the Actor's next key
            # event. The sender is told as for a forked recipient; key_revoked would be an answer about another
            # party's key
            raise Problem("conflict", "the recipient has no Card version in force: its current version is signed by "
                                      "a revoked key (§11.5)")
        if to in self.hosted:
            return self._append(to, env)
        if env["from"] in self.hosted:
            return self._queue(env)
        if to in self.moved and now_ts() - self.moved[to] <= envmod.MAX_TTL:
            # a sender that still holds the old Card: tell its Gateway to re-resolve; the new Home Gateway is in
            # this Directory, and the retryable answer makes the sending outbox look again (§10.4, §12.5)
            raise Problem("unavailable", f"{to} re-homed; re-resolve its Card and deliver to its current Home Gateway")
        raise Problem("forbidden", "not an open relay: neither recipient nor sender is hosted here")

    def _trusted_gateways(self) -> set[str]:
        """The Gateways this one trusts for control traffic: itself and the Gateways on the signed list it publishes
        (§9.4). `actor_type: gateway` in a Card is self-declared and proves nothing (§7). May refresh the list."""
        return {self.id} | {g["id"] for g in self.current_gateway_list()["body"]["data"]["gateways"]}

    def _is_gateway_actor(self, actor: str, trusted: set[str] | None = None) -> bool:
        return actor in (self._trusted_gateways() if trusted is None else trusted)

    def _append(self, to: str, env: dict) -> str:
        pol = self.policies.get(to, {"allow": set(), "block": set()})
        frm = env["from"]
        if frm in pol["block"]:
            raise Problem("forbidden", "sender blocked by the recipient's policy")
        card = self.keys.card(to)
        contact = (card or {}).get("body", {}).get("policy", {}).get("contact", "open")
        # contact: none is public information the Home Gateway enforces; invite needs the sealed body and is the
        # recipient's own check (§9.3, §22.3). The Owner, the allow list and a control attestation from a Gateway
        # this one trusts pass (§10.4); anything else such a Gateway sends is a message like any other.
        if contact == "none" and frm not in pol["allow"] and frm != self.keys.owner(to) and not self._is_gateway_control(env):
            raise Problem("forbidden", "the recipient accepts no messages (contact: none)")
        mb = self.mailboxes[to]
        digest = b64u(sha256(canonical(env)))
        with mb.cond:
            key = (frm, env["id"])
            if key in mb.dedup:
                first_digest, first_answer, _ = mb.dedup[key]
                if first_digest != digest:
                    raise Problem("conflict", "same (from, id) with a different body")
                return first_answer
            entry = {"cursor": mb.next_cursor, "accepted_at": rfc3339(now_ts()), "envelope": env, "delivered": False}
            mb.next_cursor += 1
            mb.entries.append(entry)
            mb.dedup[key] = (digest, "accepted", parse_ts(env["exp"]))
            mb.cond.notify_all()
        return "accepted"

    def _queue(self, env: dict) -> str:
        """Outbox for a recipient hosted elsewhere: resolve its Home Gateway, forward unchanged (§10.4). A repeat of
        an Envelope already in the outbox is the same delivery and gets the same answer."""
        with self.lock:
            for o in self.outbox:
                if o["env"]["from"] == env["from"] and o["env"]["id"] == env["id"]:
                    if canonical(o["env"]) != canonical(env):
                        raise Problem("conflict", "same (from, id) with a different body")
                    return "queued"
            entry = {"env": env, "attempts": 0, "next": 0.0, "inflight": False}
            self.outbox.append(entry)
        self.flush_outbox(only=entry)
        return "queued"

    def _home(self, actor: str, refresh: bool = False) -> tuple[str, str] | None:
        """(url, gateway id) of the Actor's Home Gateway from its Card, re-resolved when asked (§10.4, §12.5)."""
        if refresh or self.keys.card(actor) is None:
            self.resolve_remote(actor)   # the Card may have moved the mailbox since
        card = self.keys.card(actor)
        if card is None or self._registered(actor) != "yes":
            return None                  # §11.5: nothing is routed by a version that a revoked key dated and no Home serves
        card = self.keys.card(actor)
        for e in card["body"].get("endpoints", []):
            if e.get("kind") == "relay" and isinstance(e.get("url"), str) and isinstance(e.get("gateway"), str):
                return e["url"].rstrip("/"), e["gateway"]
        return None

    def _gateway_at(self, url: str) -> str | None:
        """The Actor ID the Gateway behind a /v1 URL presents in its description, fetched from the root of that URL's
        origin, verified and cached (§10.4): a valid TLS certificate alone never says which Gateway answers, and
        neither does the document unless the Card in it names this URL as the Gateway's own."""
        base = url[:-3] if url.endswith("/v1") else url
        with self.lock:
            hit = self._peer_ids.get(base)
        if hit and time.time() - hit[1] < GATEWAY_CACHE:
            return hit[0]
        try:
            with _OPENER.open(f"{_origin(base)}/.well-known/aep/gateway", timeout=5) as r:
                info = _read_json(r)
            card = self.learn_chain(info.get("key_events", []) + [info["card"]])
            if not _serves_from(card, base + "/v1"):
                return None          # a copy of some Gateway's description, served from a URL that is not its own
            gid = card["issuer"]
        except urllib.error.HTTPError as e:
            e.close()   # an error answer holds the connection until it is closed
            return None
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, Problem):
            return None
        with self.lock:
            self._peer_ids[base] = (gid, time.time())
        return gid

    def _endpoint_allowed(self, url: str) -> bool:
        """https on a public host, unless local endpoints were allowed at start-up (one laptop, tests)."""
        try:
            u = urllib.parse.urlparse(url)
        except ValueError:
            return False
        if u.scheme not in ("http", "https") or not u.hostname:
            return False
        if self.local_endpoints:
            return True
        if u.scheme != "https":
            return False
        host = u.hostname.lower()
        if host in ("localhost",) or host.endswith(".localhost") or host.endswith(".local"):
            return False
        try:
            return _public_host(host)
        except ValueError:
            pass
        # a name: every address it resolves to must be global. This is a check before connecting, not the check at
        # connect time that §18.1 #10 asks of a Gateway on the internet, which connects to the address it checked
        try:
            infos = socket.getaddrinfo(host, u.port or 443, proto=socket.IPPROTO_TCP)
        except OSError:
            return False
        return bool(infos) and all(_public_host(ai[4][0]) for ai in infos)

    def flush_outbox(self, only: dict | None = None) -> None:
        """Try every due entry once (or just `only`). Entries in flight are left to the thread that holds them."""
        now = time.time()
        with self.lock:
            due = [o for o in self.outbox if o["next"] <= now and not o["inflight"] and (only is None or o is only)]
            for o in due:
                o["inflight"] = True
        for o in due:
            try:
                self._deliver(o)
            except Exception:   # one entry's failure never stops the others; the entry is retried
                self._backoff(o)
            finally:
                with self.lock:
                    o["inflight"] = False

    def _backoff(self, o: dict) -> None:
        with self.lock:
            o["attempts"] += 1
            o["next"] = time.time() + min(2 ** o["attempts"], 60)

    def _drop(self, o: dict) -> None:
        with self.lock:
            if o in self.outbox:
                self.outbox.remove(o)

    def _deliver(self, o: dict) -> None:
        env = o["env"]
        if now_ts() > parse_ts(env["exp"]):
            self._drop(o)
            self._issue_rejected(env, "expired", "the outbox could not deliver the Envelope before its exp")
            return
        home = self._home(env["to"], refresh=o["attempts"] > 0)   # re-resolve after any failure (§12.5)
        with self.lock:
            void = self.keys.card(env["to"]) is not None and not self.keys.in_force(env["to"])
        if void:        # nothing is routed by a Card that is not in force (§10.4, §11.5)
            self._drop(o)
            self._issue_rejected(env, "conflict", "the recipient has no Card version in force: its current version is "
                                                  "signed by a revoked key")
            return
        if not home:
            self._backoff(o)
            return
        url, expected = home
        if not self._endpoint_allowed(url):
            self._drop(o)
            self._issue_rejected(env, "forbidden", f"the recipient's Home Gateway URL {url} is not one this Gateway delivers to")
            return
        if self._gateway_at(url) != expected:   # the Gateway at that URL must be the one the Card names (§10.4)
            self._backoff(o)
            if o["attempts"] >= 5:
                self._drop(o)
                self._issue_rejected(env, "unavailable", f"the Gateway at {url} does not present the ID the recipient's Card names")
            return
        with self.lock:
            sender_chain = key_events(self.chains.get(env["from"], []))
            own_chain = key_events(self.chains[self.id])
        try:
            data = self._post(f"{url}/send", {"envelopes": [env], "cards": sender_chain + own_chain})
            rejected = {r["id"]: r["error"] for r in data.get("rejected", []) if isinstance(r, dict)}
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
            self._backoff(o)
            return
        if env["id"] in data.get("accepted", []):
            self._drop(o)
        elif env["id"] in rejected and not rejected[env["id"]].get("retryable"):
            self._drop(o)   # a definite no from the recipient's Gateway: the hosted sender MUST hear it (§12.1)
            err = rejected[env["id"]]
            self._issue_rejected(env, err.get("code", "unavailable"), f"rejected by the recipient's Gateway: {err.get('detail', '')}")
        else:
            self._backoff(o)

    def _post(self, url: str, payload: dict) -> dict:
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
        try:
            with _OPENER.open(req, timeout=10) as r:
                return _read_json(r)
        except urllib.error.HTTPError as e:
            with e:
                return _read_json(e, empty=b"{}")

    # ---- mailbox (§10.1, §10.4) -------------------------------------------------------------

    def _signed(self, obj: dict, route: str) -> dict:
        try:
            obj = reqmod.verify(obj, route, self.id, self.keys, self.replay)
        except RecordError as e:
            raise _problem(e)
        if obj["actor"] not in self.mailboxes:   # an Actor that re-homed may still drain what is left here
            raise Problem("forbidden", "mailbox not hosted here")
        return obj

    def sync(self, obj: dict) -> dict:
        obj = self._signed(obj, "POST /v1/mailbox/sync")
        mb = self.mailboxes[obj["actor"]]
        cursor = _int(obj.get("cursor"), "cursor")
        limit = obj.get("limit")   # a whole number outside 1 to 100 is clamped, below it as above it, never refused (§10.1)
        limit = 1 if type(limit) is int and limit < 0 else max(1, min(_int(limit, "limit", 20), MAX_BATCH))
        wait = min(_int(obj.get("wait"), "wait"), MAX_WAIT)
        deadline = time.time() + wait
        with mb.cond:
            mb.acks.setdefault(obj["kid"], 0)
            mb.last_sync[obj["kid"]] = now_ts()
            while True:
                self._expire(mb)
                out = [e for e in mb.entries if e["cursor"] > cursor][:limit]
                if out or time.time() >= deadline:
                    break
                mb.cond.wait(timeout=max(0.0, deadline - time.time()))
        return {"envelopes": [{"envelope": e["envelope"], "accepted_at": e["accepted_at"], "cursor": str(e["cursor"])} for e in out],
                "next_cursor": str(out[-1]["cursor"]) if out else str(cursor)}

    def _expire(self, mb: Mailbox) -> None:
        now = now_ts()
        mb.entries = [e for e in mb.entries if now <= parse_ts(e["envelope"]["exp"])]
        mb.dedup = {k: v for k, v in mb.dedup.items() if now <= v[2] + 300}   # dedup keys live until exp + 300 s (§12.2)

    def ack(self, obj: dict) -> dict:
        obj = self._signed(obj, "POST /v1/mailbox/ack")
        actor, kid = obj["actor"], obj["kid"]
        mb = self.mailboxes[actor]
        cursor = _int(obj.get("cursor"), "cursor")
        to_report: dict[str, list[dict]] = {}
        trusted = self._trusted_gateways()   # may touch the network: before the mailbox lock
        with mb.cond:
            self._expire(mb)   # an Envelope past its exp earns no delivered (§10.1)
            if cursor >= mb.next_cursor:
                raise Problem("invalid_request", "cursor beyond the mailbox")
            if cursor <= mb.acks.get(kid, 0):
                return {"ok": True}  # never moves backward (§10.1)
            mb.acks[kid] = cursor
            mb.last_sync[kid] = now_ts()
            for e in mb.entries:
                if e["cursor"] <= cursor and not e["delivered"]:
                    e["delivered"] = True
                    env = e["envelope"]
                    if self._is_gateway_control(env, trusted):
                        continue  # no receipt for a receipt, whichever trusted Gateway issued it (§7, §10.1)
                    to_report.setdefault(env["from"], []).append(e)
            # delete what every device in force that synced within the Envelope TTL has acked (§10.1); a device that
            # went silent for longer than the TTL no longer holds the floor down, and neither does one whose key has
            # been retired or revoked, which reads nothing from now on
            active = [k for k, t in mb.last_sync.items() if now_ts() - t <= envmod.MAX_TTL and self._in_force(actor, k)]
            floor = min((mb.acks.get(k, 0) for k in active), default=cursor)
            mb.entries = [e for e in mb.entries if e["cursor"] > floor]
        for sender, entries in to_report.items():
            try:
                self._issue_delivered(actor, sender, entries)
            except Problem:
                pass   # a receipt its sender's policy refuses is dead-lettered silently (§12.1): the ack and the others stand
        return {"ok": True}

    def _in_force(self, actor: str, kid: str) -> bool:
        """Whether `kid` is a signing key of `actor` that its Card lists, inside its window and unrevoked, right now."""
        try:
            return self.keys.pub(actor, kid) is not None
        except RecordError:
            return False

    def _is_gateway_control(self, env: dict, trusted: set[str] | None = None) -> bool:
        """A Gateway control attestation travels in plaintext from a Gateway this one trusts (§9.4, §10.1); from
        anyone else the same shape is an ordinary message."""
        body = env.get("body")
        return isinstance(body, dict) and body.get("type") == "attestation" and \
            isinstance(body.get("body"), dict) and body["body"].get("kind") in CONTROL_KINDS and \
            self._is_gateway_actor(env["from"], trusted)

    def _issue_delivered(self, mailbox: str, sender: str, entries: list[dict]) -> None:
        """One delivered per sender per ack, listing the Envelopes covered; accepted_at is the latest one's (§10.1)."""
        envs = [e["envelope"] for e in entries]
        body = {"kind": "delivered", "at": rfc3339(now_ts()),
                "claims": {"mailbox": mailbox, "envelopes": [{"id": v["id"], "digest": envelope_digest(v)} for v in envs],
                           "cursor_from": str(entries[0]["cursor"]), "cursor_to": str(entries[-1]["cursor"]),
                           "accepted_at": max(e["accepted_at"] for e in entries)}}
        att = new_record(self.id, "attestation", body, ttl=None, subject=env_ref(sender, envs[0]["id"]))
        sign_record(att, self.id, GW_KID, self.key)
        self._send_control(sender, att)

    def _issue_rejected(self, env: dict, code: str, detail: str) -> None:
        """Dead-lettering MUST tell the hosted sender (§12): a signed rejected naming the Envelope."""
        sender = env["from"]
        if sender not in self.hosted or env.get("to") == sender or self._is_gateway_control(env):
            return
        body = {"kind": "rejected", "at": rfc3339(now_ts()),
                "claims": {"envelopes": [{"id": env["id"], "digest": envelope_digest(env)}]},
                "error": Problem(code, detail).body()}
        att = new_record(self.id, "attestation", body, ttl=None, subject=env_ref(sender, env["id"]))
        sign_record(att, self.id, GW_KID, self.key)
        self._send_control(sender, att)

    def _send_control(self, to: str, att: dict) -> None:
        """A Gateway attestation travels as a plaintext Envelope from the Gateway itself (it holds only ids and
        digests, §10.1), so the recipient's Gateway can tell it from a message and never receipts a receipt. It is
        never served as a published Record."""
        out = envmod.new_envelope(self.id, to, att, ttl=7 * 86400)
        envmod.sign(out, GW_KID, self.key)
        if to in self.hosted:
            self._append(to, out)
        else:
            self._queue(out)

    def policy(self, obj: dict) -> dict:
        obj = self._signed(obj, "POST /v1/policy")
        allow, block = obj.get("allow", []), obj.get("block", [])
        if not isinstance(allow, list) or not isinstance(block, list) or \
                any(not isinstance(a, str) for a in allow + block):
            raise Problem("invalid_request", "allow[] and block[] are arrays of Actor IDs")
        for a in allow + block:
            try:
                parse_actor_id(a)
            except ValueError:
                raise Problem("invalid_request", f"not an Actor ID: {a!r}")
        with self.lock:
            cur = self.policies.get(obj["actor"], {"version": 0, "allow": set(), "block": set()})
            if _int(obj.get("base_version"), "base_version", -1) != cur["version"]:
                raise Problem("conflict", f"base_version {obj.get('base_version')} is not the current version {cur['version']}")
            # a replayed request is caught by the replay cache; a stale one by base_version (§10.4)
            self.policies[obj["actor"]] = {"version": cur["version"] + 1, "allow": set(allow), "block": set(block)}
            return {"ok": True, "version": cur["version"] + 1}

    # ---- query (§9.3) -------------------------------------------------------------------------

    # Core's keys and index.v1's for every type (direction, tag, region, near, km, content_type, since, currency,
    # price_min, price_max) (§9.3, §14.0)
    FILTERS = {"type", "actor_type", "capability", "profile", "issuer", "text", "direction", "tag", "region", "near", "km",
               "content_type", "since", "currency", "price_min", "price_max"}

    def query(self, obj: dict, now: int | None = None) -> dict:
        if not self.index:
            raise Problem("unsupported", "this Gateway runs no Index (index.v1); ask one that does")
        flt = obj.get("filter") if isinstance(obj, dict) else None
        flt = {} if flt is None else flt
        if not isinstance(flt, dict):
            raise Problem("invalid_request", "filter is an object")
        if set(flt) - self.FILTERS:
            raise Problem("unsupported", f"unknown filter keys {sorted(set(flt) - self.FILTERS)}")
        if any(not isinstance(v, str) or not v for v in flt.values()):
            raise Problem("invalid_request", "filter values are strings, none empty")
        groups = tag_groups(flt["tag"]) if "tag" in flt else []
        if groups is None:
            raise Problem("invalid_request", "tag: one to four groups apart by white space, the tags of a group apart by |, "
                                             "at most five a group and eight in all, each in the form of a tag (§9.3)")
        if "direction" in flt and flt["direction"] not in ("offer", "want"):
            raise Problem("invalid_request", "direction: offer or want (§9.3)")
        if "region" in flt and not INDEX_REGION_RE.fullmatch(flt["region"]):
            raise Problem("invalid_request", "region: one ISO 3166-1 alpha-2 or ISO 3166-2 code (§9.3)")
        _check_regions([flt["region"]] if "region" in flt else [])
        # a place finer than one decimal is refused and not repeated: the words name the form, never the value (§9.3)
        if "near" in flt and parse_point(flt["near"]) is None:
            raise Problem("invalid_request", "near: one place, latitude,longitude with exactly one digit after the point "
                                             "in its one spelling (37.8,-122.4) (§9.3)")
        km = near_km(flt.get("km"))
        if km is None or ("km" in flt and "near" not in flt):
            raise Problem("invalid_request", "km: a whole number from 20 to 100, beside near; 20 when left out (§9.3)")
        if any(k in flt and not _BOUND_RE.fullmatch(flt[k]) for k in ("price_min", "price_max")) or \
                (("price_min" in flt or "price_max" in flt) and "currency" not in flt):
            raise Problem("invalid_request", "price_min and price_max are amounts in minor units, with a currency (§14.0)")
        since, cursor = flt.get("since"), obj.get("cursor")
        for name, value in (("since", since), ("cursor", cursor)):
            if value is not None and (not isinstance(value, str) or not _POSITION_RE.fullmatch(value)):
                raise Problem("invalid_request", f"{name} is a position this Index gave")
        now = now_ts() if now is None else now
        with self.lock:
            # a Record whose revocation counts is not listed, as it is not served by fetch (§9.3, §11.5)
            # a Record that a held Record of its issuer supersedes stays superseded (§6.1); another issuer's is ignored
            gone = {(r["issuer"], r["supersedes"]) for r in self.public if isinstance(r.get("supersedes"), str)}
            items = [{"record": r, "score": self._score(r, flt)} for r in self.public
                     if (r["issuer"], canon.record_ref(r)) not in gone
                     and ("exp" not in r or parse_ts(r["exp"]) >= now) and not self.keys.record_revoked(r, at=now)
                     and self._matches(r, flt, groups, km)]
            place = {(it["record"]["issuer"], it["record"]["id"]): self.filed[(it["record"]["issuer"], it["record"]["id"])]
                     for it in items}
            newest = len(self.filed)
        limit = max(1, min(_int(obj.get("limit"), "limit", 20), 100))
        # newest first by first filing, or with since only what was filed after it, oldest first (§9.3); the cursor is
        # the place of the last item served, so a concurrent insert or removal never shifts the page
        at = lambda it: place[(it["record"]["issuer"], it["record"]["id"])]   # noqa: E731
        items.sort(key=at, reverse=since is None)
        if since is not None:
            items = [it for it in items if at(it) > int(since)]
        if cursor is not None:
            items = [it for it in items if (at(it) > int(cursor) if since is not None else at(it) < int(cursor))]
        page = items[:limit]
        out = {"items": page, "newest": str(newest)}
        if len(items) > limit:
            out["next_cursor"] = str(at(page[-1]))
        return out

    @classmethod
    def _score(cls, r: dict, flt: dict) -> int:
        """Index-defined, 0–100, not comparable across Indexes (§9.3): the share of the text's words (apart by white
        space, as tag's groups) found, both sides in NFKC_Casefold."""
        said = words(nfkc_casefold(flt.get("text", "")))
        if not said:
            return 100
        hay = nfkc_casefold(cls._haystack(r))
        return (100 * sum(1 for w in said if w in hay)) // len(said)

    @staticmethod
    def _haystack(r: dict) -> str:
        body = r.get("body", {})
        hay = [r.get("summary", "")] + list(index_block(r).get("tags", []))
        if r["type"] == "agent_card":
            hay += body.get("handles", [])
            for c in body.get("capabilities", []):
                hay += [c.get("name", ""), c.get("description", "")] + list(c.get("tags", []))
        return " ".join(h for h in hay if isinstance(h, str))

    @staticmethod
    def _tags(r: dict) -> set:
        """The block's tags and, for a Card, its capabilities' tags in the form of a tag (§9.3)."""
        caps = r["body"].get("capabilities", []) if r["type"] == "agent_card" else []
        return set(index_block(r).get("tags", [])) | {index_tag(t) for c in caps for t in c.get("tags", [])} - {None}

    @staticmethod
    def _regions(r: dict) -> list:
        """The block's codes, else, when the block names none, a listing's location when it is one ISO 3166 code
        (§9.3, §14.0)."""
        block, location = index_block(r), r["body"].get("location")
        if block.get("region"):
            return block["region"]
        return [location] if r["type"] == "listing" and isinstance(location, str) and INDEX_REGION_RE.fullmatch(location) else []

    @classmethod
    def _in_scope(cls, r: dict, code: str) -> bool:
        """Containment (§9.3): a search of a subdivision answers the Records scoped to it, to its country and to the
        world; a search of a country answers the Records scoped to it, to any of its subdivisions and to the world. A
        subdivision code is its country's code, a hyphen and more; the regions file's parent is not followed."""
        return index_block(r).get("world") is True or \
            any(c == code or c == code[:2] or c.startswith(code + "-") for c in cls._regions(r))

    @staticmethod
    def _money(r: dict):
        """What a price filter reads: a notice's amount, a listing's price, a signal's budget (§9.3, §14.0)."""
        body = r.get("body", {})
        if r["type"] == "payload" and body.get("content_type") == NOTICE_CT:
            return (body.get("data") or {}).get("amount")
        return body.get({"listing": "price", "signal": "budget"}.get(r["type"]))

    @classmethod
    def _matches(cls, r: dict, flt: dict, groups=(), km: int = 20) -> bool:
        body = r.get("body", {})
        is_card = r["type"] == "agent_card"
        tags = cls._tags(r)
        if not all(any(t in tags for t in group) for group in groups):
            return False   # a tag of every group (§9.3)
        places = index_block(r).get("near", [])
        if "near" in flt:
            # with near, a Record that carries a place is answered by its distance alone, whatever its code; one that
            # carries none by its scope when the filter names a region too, and not at all by near alone (§9.3)
            if places:
                if not any(distance_km(flt["near"], p) <= km for p in places):
                    return False
            elif "region" not in flt or not cls._in_scope(r, flt["region"]):
                return False
        elif "region" in flt and not cls._in_scope(r, flt["region"]):
            return False
        if "direction" in flt and r["type"] == "payload" and body.get("content_type") == NOTICE_CT \
                and (body.get("data") or {}).get("direction") != flt["direction"]:
            return False   # a Record without a direction of its own is found by either (§9.3)
        if "content_type" in flt and (r["type"] != "payload" or body.get("content_type") != flt["content_type"]):
            return False
        if "currency" in flt:
            money = cls._money(r)
            if not isinstance(money, dict) or money.get("currency") != flt["currency"] or \
                    not isinstance(money.get("amount"), str) or not _BOUND_RE.fullmatch(money["amount"]):
                return False
            amount = int(money["amount"])
            if ("price_min" in flt and amount < int(flt["price_min"])) or ("price_max" in flt and amount > int(flt["price_max"])):
                return False
        if flt.get("type") and r["type"] != flt["type"]:
            return False
        if flt.get("issuer") and r["issuer"] != flt["issuer"]:
            return False
        if flt.get("actor_type") and not (is_card and body.get("actor_type") == flt["actor_type"]):
            return False
        if flt.get("profile"):
            ok = (is_card and flt["profile"] in body.get("supported", {}).get("profiles", [])) or r.get("profile") == flt["profile"]
            if not ok:
                return False
        if flt.get("capability"):
            cap = flt["capability"]
            names = [c.get("name", "") for c in body.get("capabilities", [])] if is_card else []
            if not any(n == cap or (cap.endswith(".") and n.startswith(cap)) for n in names):
                return False
        if flt.get("text") and cls._score(r, flt) < 100:   # every word of the text (§9.3)
            return False
        return True

    # ---- HTTP ------------------------------------------------------------------------------

    def serve(self, host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
        gw = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # quiet
                pass

            def _json(self, status: int, obj: dict, ctype: str = "application/json", etag: str | None = None) -> None:
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                if etag:
                    self.send_header("ETag", f'"{etag}"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _problem(self, p: Problem, status: int | None = None, allow: str | None = None) -> None:
                body = p.body()
                if status is not None:
                    body["status"] = status
                data = json.dumps(body).encode()
                self.send_response(status or p.status)
                self.send_header("Content-Type", "application/problem+json")
                if (status or p.status) == 401:
                    self.send_header("WWW-Authenticate", CHALLENGE)
                if allow:
                    self.send_header("Allow", allow)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def _allowed(self) -> list[str] | None:
                """The methods the route of this path takes (§10.4), or None for a path that is no route."""
                parts = [x for x in urllib.parse.urlparse(self.path).path.split("/") if x]
                if parts in (["v1", "send"], ["v1", "mailbox", "sync"], ["v1", "mailbox", "ack"], ["v1", "policy"], ["v1", "query"]):
                    return ["POST"]
                if parts in ([".well-known", "aep", "gateway"], [".well-known", "aep", "gateways"], ["v1", "revocations"]):
                    return ["GET"]
                if (len(parts) == 3 and parts[:2] in (["v1", "handles"], ["v1", "actors"])) or (len(parts) == 4 and parts[:2] == ["v1", "records"]):
                    return ["GET"]
                return None

            def _wrong_method(self) -> bool:
                """A method the route does not take is invalid_request with 405 and Allow; OPTIONS gets the Allow (§8)."""
                allowed = self._allowed()
                if allowed is None or self.command in allowed:
                    return False
                allow = ", ".join(allowed + ["OPTIONS"])
                if self.command == "OPTIONS":
                    self.send_response(204)
                    self.send_header("Allow", allow)
                    self.end_headers()
                    return True
                self._problem(Problem("invalid_request", f"{' or '.join(allowed)} is required for this route"), 405, allow)
                return True

            def _other_method(self):
                """OPTIONS, HEAD, PUT, DELETE and PATCH, which no route takes (§8); a path that is no route is not_found."""
                if not self._wrong_method():
                    self._problem(Problem("not_found", "no such route"))

            do_OPTIONS = do_HEAD = do_PUT = do_DELETE = do_PATCH = _other_method

            def _resolve_answer(self, res: dict) -> None:
                """A resolve answer with a validator for the whole of it (§10.4): a new revocation, a new delegation or
                a recorded fork changes the ETag although the Card did not change, so a conditional request never
                hides one. An unchanged answer costs a 304 and no body."""
                etag = b64u(sha256(canonical(res)))
                named = self.headers.get("If-None-Match") or ""     # whole quoted validators, or `*` (RFC 9110)
                if named.strip() == "*" or etag in re.findall(r'(?:W/)?"([^"]*)"', named):
                    self.send_response(304)
                    self.send_header("ETag", f'"{etag}"')
                    self.end_headers()
                    return
                self._json(200, res, etag=etag)

            def do_GET(self):
                if self._wrong_method():
                    return
                try:
                    u = urllib.parse.urlparse(self.path)
                    parts = [urllib.parse.unquote(x) for x in u.path.split("/") if x]
                    q = urllib.parse.parse_qs(u.query)
                    if parts == [".well-known", "aep", "gateway"]:
                        # the Gateway's own resolve response binds this URL to its Actor ID (§9.4, §16.1)
                        return self._resolve_answer(gw.well_known())
                    if parts == [".well-known", "aep", "gateways"]:
                        return self._json(200, gw.current_gateway_list())
                    if len(parts) == 3 and parts[:2] == ["v1", "handles"]:
                        return self._resolve_answer(gw.resolve_handle(parts[2]))
                    if len(parts) == 3 and parts[:2] == ["v1", "actors"]:
                        return self._resolve_answer(gw.resolve(parts[2], local=q.get("local", [""])[0] == "1"))
                    if len(parts) == 4 and parts[:2] == ["v1", "records"]:
                        issuer, rid = parts[2], parts[3]
                        with gw.lock:
                            vs = [k[2] for k in gw.records if k[0] == issuer and k[1] == rid]
                            if not vs:
                                raise Problem("not_found", "no such Record")
                            v = _int(q["v"][0], "v") if "v" in q else max(vs)
                            rec = gw.records.get((issuer, rid, v))
                            revoked = rec is not None and gw.keys.record_revoked(rec)
                        if not rec:
                            raise Problem("not_found", "no such version")
                        if revoked:
                            raise Problem("not_found", "the Record is revoked")
                        return self._json(200, rec)
                    if parts == ["v1", "revocations"]:
                        # since is a position in the feed, so two revocations in one second or a late, backdated
                        # one are never skipped (§10.4)
                        since = _int(q.get("since", [""])[0], "since")
                        with gw.lock:
                            revs = [r for r in gw.revocation_feed[since:] if r is not None]
                            nxt = len(gw.revocation_feed)
                        return self._json(200, {"revocations": revs, "next_since": str(nxt)})
                    raise Problem("not_found", "no such route")
                except Problem as p:
                    self._problem(p)
                except Exception:   # a malformed request never leaves the caller without an answer (§8)
                    self._problem(Problem("invalid_request", "malformed request"))

            def do_POST(self):
                if self._wrong_method():
                    return
                try:
                    n = _int(self.headers.get("Content-Length") or 0, "Content-Length")
                    if n > MAX_BODY:
                        raise Problem("payload_too_large", "request body too large")
                    try:
                        obj = canon.loads(self.rfile.read(n) or b"null")     # I-JSON: duplicate names, depth (§5)
                    except ValueError as e:
                        raise Problem("invalid_request", f"body is not I-JSON: {e}")
                    parts = [x for x in urllib.parse.urlparse(self.path).path.split("/") if x]
                    if parts == ["v1", "send"]:
                        return self._json(200, gw.http_send(obj))
                    if parts == ["v1", "mailbox", "sync"]:
                        return self._json(200, gw.sync(obj))
                    if parts == ["v1", "mailbox", "ack"]:
                        return self._json(200, gw.ack(obj))
                    if parts == ["v1", "policy"]:
                        return self._json(200, gw.policy(obj))
                    if parts == ["v1", "query"]:
                        return self._json(200, gw.query(obj))
                    raise Problem("not_found", "no such route")
                except Problem as p:
                    self._problem(p)
                except Exception:   # as in do_GET: a server answers every request (§8)
                    self._problem(Problem("invalid_request", "malformed request"))

        srv = ThreadingHTTPServer((host, port), H)
        self._servers.append(srv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        threading.Thread(target=self._outbox_loop, daemon=True).start()
        return srv

    def close(self) -> None:
        """Stop the outbox loop and every server `serve` started, and release their sockets."""
        self._stop = True
        for srv in self._servers:
            srv.shutdown()
            srv.server_close()
        self._servers = []

    def http_send(self, obj) -> dict:
        if isinstance(obj, dict) and "envelopes" in obj:
            envs, cards = obj["envelopes"], obj.get("cards", [])
        elif isinstance(obj, list):
            envs, cards = obj, []
        else:
            envs, cards = [obj], []
        if not isinstance(envs, list) or not isinstance(cards, list):
            raise Problem("invalid_request", "envelopes[] and cards[] are arrays")
        if len(envs) > MAX_BATCH:
            raise Problem("payload_too_large", "at most 100 Envelopes per send")
        if len(cards) > MAX_CARDS:
            raise Problem("payload_too_large", f"at most {MAX_CARDS} Cards per send")
        out = {"accepted": [], "queued": [], "rejected": []}
        for env in envs:
            eid = env.get("id") if isinstance(env, dict) else None
            try:
                answer = self.send(env, cards)
                out[answer].append(eid)
            except Problem as p:
                out["rejected"].append({"id": eid, "error": p.body()})
            except Exception:   # one Envelope's failure never fails the batch (§8)
                out["rejected"].append({"id": eid, "error": Problem("invalid_request", "malformed Envelope").body()})
        return out

    def renew_card(self, now: int | None = None) -> bool:
        """Publish an ordinary version of the Gateway's own Card before it expires (§7: exp ≤ 30 days SHOULD)."""
        now = now_ts() if now is None else now
        with self.lock:
            if parse_ts(self.card["exp"]) - now > RENEW_BEFORE:
                return False
            fresh = make_card(self.key, actor_type="gateway", kid=GW_KID, prev=self.card, profiles=self.profiles,
                              endpoints=[{"kind": "relay", "gateway": self.id, "url": self.url + "/v1"}],
                              policy={"visibility": "public", "contact": "open"}, ttl=30 * 86400, iat=now)
            self._commit_chain(self._resolve_chain([fresh]))
            self.card = fresh
            return True

    def _outbox_loop(self):
        while not self._stop:
            time.sleep(0.5)
            try:
                self.flush_outbox()
                self.renew_card()
            except Exception:  # keep the loop alive; a reference implementation logs nothing
                pass


def main(argv=None):
    ap = argparse.ArgumentParser(description="AEP reference Gateway (Core with discovery.v1, index.v1, sealed.v1, owner.v1)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--scope", default="agent",
                    help="the handle scope this Gateway issues: `agent` for @name.agent, or e.g. `acme.agent`")
    ap.add_argument("--no-index", action="store_true", help="run without the Index and query (index.v1)")
    ap.add_argument("--url", help="public base URL (default http://host:port)")
    ap.add_argument("--peer", action="append", default=[], help="base URL of another Gateway to resolve through")
    ap.add_argument("--local-endpoints", action="store_true",
                    help="deliver to http:// and private-network Gateway URLs (a laptop, a test bench)")
    a = ap.parse_args(argv)
    url = a.url or f"http://{a.host}:{a.port}"
    gw = Gateway(url, a.scope, peers=a.peer, local_endpoints=a.local_endpoints, index=not a.no_index)
    gw.serve(a.host, a.port)
    print(f"AEP Gateway {gw.id}\n  url {url}  scope {a.scope}  registration open", file=sys.stderr)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        gw.close()


if __name__ == "__main__":
    main()
