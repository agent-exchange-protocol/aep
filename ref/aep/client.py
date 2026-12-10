# SPDX-License-Identifier: Apache-2.0
"""An Agent client (AEP §9, §10.1, §10.4, §10.7): register, resolve, send, sync, ack, verify what arrives.

It judges by copies of other Actors' Cards and says how old a copy may be: one that does not list the key a signature
names is resolved again before the signature is refused (§11.3), and one resolved more than a day ago is resolved
again before anything is sealed to it (§11.4)."""
from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.parse
import urllib.request

from . import canon, envelope as envmod, request as reqmod
from .crypto import EncKey, SigningKey
from .ids import actor_id
from .envelope import envelope_digest
from .record import (KeyBook, RecordError, _hash_b64, card_digest, chain_supersedes, check_handle, check_shape, env_ref,
                     handle_scope, key_events, keys_keep_their_kids, make_card, merge_sigs, message_payload, new_record,
                     now_ts,
                     parse_revocation_subject, parse_ts, primary_key, recovery_base_digest, recovery_fork,
                     recovery_key, recovery_pub, rfc3339, rotation_replaces, same_step, same_v_fork, sign_record,
                     step_keys, verify_card_chain, verify_record, verify_recovery_alone)


class ClientError(Exception):
    def __init__(self, problem: dict):
        super().__init__(f"{problem.get('code')}: {problem.get('detail')}")
        self.problem = problem


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# A redirect is answered as an error with no Error in its body: Profiles §4.2 allows a resolver at most one, to https,
# and following none keeps within that.
_OPENER = urllib.request.build_opener(_NoRedirect)
MAX_ANSWER = 100 * envmod.MAX_SIZE + 4 * 1024 * 1024   # a full sync page with its Cards; a longer answer is none (§5)


def _http(method: str, url: str, payload: dict | list | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    # The User-Agent is no rule of the specification: the operator's documents ask a client to name itself.
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"User-Agent": "aep-ref-client/1",
                                          **({"Content-Type": "application/json"} if data else {})})
    try:
        with _OPENER.open(req, timeout=40) as r:
            body = r.read(MAX_ANSWER + 1)
        if len(body) > MAX_ANSWER:
            raise ValueError("the answer is over the size limit")
        return canon.loads(body)
    except urllib.error.HTTPError as e:
        try:
            with e:   # an error answer holds the connection until it is closed
                problem = canon.loads(e.read(MAX_ANSWER))
        except (ValueError, http.client.HTTPException):   # no JSON, or cut on the way
            problem = None
        if not isinstance(problem, dict) or not isinstance(problem.get("code"), str):
            # no Error in the body (§8): an empty or foreign answer, from whatever stands before the Gateway, says
            # nothing of the request, so it is a failure for now
            to = e.headers.get("Location") if 300 <= e.code < 400 else None
            to = f" to {to}, which this client does not follow," if to else ""
            problem = {"code": "unavailable", "detail": f"HTTP {e.code}{to} with no Error in its body", "retryable": True}
        raise ClientError(problem)
    except (ValueError, http.client.HTTPException) as e:
        # an answer that is no JSON, too long, or cut on the way says nothing of the request either: a failure for now
        raise ClientError({"code": "unavailable", "detail": f"the answer could not be read ({type(e).__name__})",
                           "retryable": True})


def _origin(url: str) -> str:
    """scheme://host[:port] of a URL: where /.well-known/aep/ is served (§10.4, RFC 8615)."""
    u = urllib.parse.urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


CARD_MAX_AGE = 86400   # a copy of another Actor's Card older than this is resolved again before sealing to it (§11.4)


class Agent:
    """One Actor with one signing key, one encryption key and one Home Gateway."""

    def __init__(self, gateway_url: str, *, seed: bytes | None = None, enc_seed: bytes | None = None,
                 handle: str | None = None, kid: str = "sig-1", enc_kid: str = "enc-1", l1: bool = True,
                 capabilities: list | None = None, card_ttl: int = 30 * 86400):
        self.gw_url = gateway_url.rstrip("/")
        self.sig = SigningKey.from_seed(seed) if seed else SigningKey.generate()
        self.enc = (EncKey.from_seed(enc_seed) if enc_seed else EncKey.generate()) if l1 else None
        self.kid, self.enc_kid = kid, enc_kid
        self.id = actor_id(self.sig.pub)
        self.handle = handle
        # what this Agent implements, said in its Card (supported.profiles, §20, §21)
        self.profiles = ["discovery.v1", "owner.v1", "sealed.v1"] if l1 else ["discovery.v1"]
        self.capabilities = capabilities
        self.card_ttl = card_ttl
        self.keys = KeyBook()
        self.resolved_at: dict[str, int] = {}  # actor -> when this client last resolved its Card (§11.4)
        self.card: dict | None = None
        self.chain: list[dict] = []            # every version of my own Card, ascending by v
        self._connect(gateway_url)
        self.cursor = "0"
        self.seen_envelopes: dict[tuple[str, str], dict] = {}   # (from, id) -> the Record it carried (at-least-once dedup)
        self.seen_digests: dict[tuple[str, str], str] = {}      # (from, id) -> the digest of the Envelope first seen
        self.conflicted: dict[str, int] = {}   # actor -> the v it is forked at, until a recovery version (§4.1, F.5)
        self.dead: set[str] = set()            # actors whose recovery key is in two hands: for good (§4.1)
        self.fork_evidence: dict[str, list[dict]] = {}   # actor -> the two versions that make the fork
        self.records: dict[tuple[str, str, int], dict] = {}
        self.record_heads: dict[tuple[str, str], int] = {}   # (issuer, id) -> the highest v received (§6.2)
        self.delivered: dict[str, dict] = {}   # Envelope id -> delivered attestation
        self.sent: dict[str, dict] = {}        # Envelope id -> the Envelope as sent
        self.sent_state: dict[str, str] = {}   # Envelope id -> "accepted" | "queued" (the synchronous answer, §12.1)
        self.sent_records: dict[str, dict] = {}  # Envelope id -> the Record inside it
        self.sent_v: dict[str, int] = {}       # Envelope id -> the version of the recipient's Card it was sent under (§7)
        self.failed: dict[str, dict] = {}      # Envelope id -> rejected attestation from a Gateway
        self.inbox: list[tuple[dict, dict]] = []  # (Envelope, Record) after verification
        self.scopes: dict[str, str] = {}       # handle scope -> base URL, from the signed Gateway list (§9.4)
        self._learn_scopes()

    def _connect(self, gateway_url: str) -> None:
        """Bind to a Home Gateway: its own resolve response at /.well-known/aep/gateway names its ID (§9.4, §16.1)."""
        self.gw_url = gateway_url.rstrip("/")
        info = _http("GET", f"{_origin(self.gw_url)}/.well-known/aep/gateway")
        self.gw_card = verify_card_chain(info.get("key_events", []) + [info["card"]])
        own = [str(e.get("url", "")).rstrip("/") for e in self.gw_card["body"].get("endpoints", [])
               if e.get("kind") == "relay" and e.get("gateway") == self.gw_card["issuer"]]
        if self.gw_url + "/v1" not in own:
            # the description is public, so a copy of it served from another host proves nothing (§16.1)
            named = " or ".join(u[:-3] if u.endswith("/v1") else u for u in own) or "no URL"
            raise RuntimeError(f"the Gateway described at {self.gw_url} names {named} as its own: "
                               "connect to that URL, or start the Gateway with --url (§16.1)")
        self.keys.add_card(self.gw_card)
        self.gw_id = self.gw_card["issuer"]

    def _learn_scopes(self) -> None:
        glist = _http("GET", f"{_origin(self.gw_url)}/.well-known/aep/gateways")
        if self.keys.card(glist["issuer"]) is None:
            self.resolve(glist["issuer"])       # the list's publisher, as the Gateway we joined serves it (§9.4)
        verify_record(glist, self.keys)
        scopes: dict[str, str] = {}
        for g in glist["body"]["data"]["gateways"]:
            base = g["url"][: -len("/v1")] if g["url"].endswith("/v1") else g["url"]
            for scope in g.get("scopes", []):
                scopes.setdefault(scope, base)          # one scope, one Gateway: the first entry of this list that names it
        # The list of the Gateway joined last is followed for the scopes it names (§9.4). No version is compared: a list
        # is learned only at start and at a move, from the Gateway joined, and the reference issues a new id per list
        self.scopes.update(scopes)

    # ---- registration (§9.1, §20.1) ------------------------------------------------------

    def register(self, visibility: str | None = None, contact: str | None = None) -> dict:
        """Publish the Card: v1 the first time, an ordinary v+1 afterwards (a second v1 would fork the chain, §4.1).
        visibility and contact left out keep what the current Card says (direct and open for a v1), and the policy's
        other members (rate_limit, audience) are kept as the current Card has them.
        A publication that is not accepted is raised, and the Agent goes on from the Card the Gateway serves (§4.1,
        §9.1): the version before when the Gateway stored nothing, the new one when it stored it, the copy it kept when
        it kept another."""
        policy = self.card["body"].get("policy", {}) if self.card else {}
        visibility = visibility or policy.get("visibility", "direct")
        contact = contact or policy.get("contact", "open")
        if contact == "invite":
            # the check of §9.3 is the recipient's own (an introduction by a prior counterparty, read from the opened
            # body), and this client does not have it: it would publish a policy that nothing applies
            raise ValueError("the reference client does not implement contact: invite (§9.3); use open or none")
        card = make_card(self.sig, kid=self.kid, enc=self.enc, enc_kid=self.enc_kid,
                         endpoints=[{"kind": "relay", "gateway": self.gw_id, "url": self.gw_url + "/v1"}],
                         handles=[self.handle] if self.handle else None, capabilities=self.capabilities,
                         profiles=self.profiles,
                         policy={**policy, "visibility": visibility, "contact": contact}, prev=self.card, ttl=self.card_ttl)
        try:
            self._publish_card(self.gw_url, self.gw_id, card)
        except Exception:   # any failure, then re-raised: the rollback hides nothing
            try:
                self.card = self.resolve(self.id)
                self.chain = list(self.keys.history[self.id])
            except (ClientError, OSError, ValueError, KeyError, TypeError):
                pass                         # nothing registered yet, or the Gateway cannot say now: as before
            raise
        self.card = card
        self.chain.append(self.card)
        self.keys.add_card(self.card)
        # registration is complete only when the Agent resolves itself and gets its Card back (§9.1)
        back = _http("GET", f"{self.gw_url}/v1/actors/{urllib.parse.quote(self.id, safe='')}")["card"]
        if canon.canonical(back) != canon.canonical(self.card):
            raise RuntimeError("the Gateway served a different Card than the one registered")
        return self.card

    def _publish_card(self, gw_url: str, gw_id: str, card: dict | None = None) -> None:
        """Send a Card version, the current one unless `card`, to a Gateway with the key-event chain it needs to verify
        it (§9.1, §10.4)."""
        card = card or self.card
        env = envmod.new_envelope(self.id, gw_id, card, ttl=3600)
        envmod.sign(env, self.kid, self.sig)
        chain = [c for c in self.chain if c["v"] < card["v"]] + [card]
        res = _http("POST", f"{gw_url}/v1/send", {"envelopes": [env], "cards": key_events(chain)})
        if res.get("rejected"):
            raise ClientError(res["rejected"][0]["error"])
        if env["id"] not in res.get("accepted", []):   # an answer that does not name the Envelope says nothing of it (§10.4)
            raise ClientError({"code": "unavailable", "detail": "the Gateway's answer does not name this Envelope",
                               "retryable": True})

    def move(self, gateway_url: str, handle: str | None = None, visibility: str | None = None) -> dict:
        """Re-home: publish a version naming the new Home Gateway there, then tell the old one, which stops appending
        and answers new sends with `unavailable` so that senders re-resolve (§10.4, §12.5). Sync and ack before calling
        move(): this client reads one mailbox, and what is left in the old one waits there until its exp. Until the new Gateway has registered the version the
        Agent stays where it was; once it has, the Agent reads the new mailbox from its start, since a cursor is a
        position in one mailbox (§10.1), and then tells the Gateway that the latest earlier version names. When move()
        raises, calling it again finishes the move. If the new Gateway stored the version and answered that it is not
        complete, or the read-back failed, the Agent holds that version, which names the new Gateway, and reads the old
        mailbox until the next call; after the registration only the old Gateway's notice is left. visibility left out
        keeps the current Card's, and the version keeps its contact."""
        old = self.gw_url, self.gw_id, self.gw_card, self.handle, dict(self.scopes)
        try:
            self._connect(gateway_url)
            self._learn_scopes()
            if handle:
                self.handle = handle
            self.register(visibility=visibility)
        except Exception:   # any failure, then re-raised: the rollback hides nothing
            self.gw_url, self.gw_id, self.gw_card, self.handle, self.scopes = old   # a refused move keeps the scopes too
            raise
        self.cursor = "0"
        was = next((e for c in reversed(self.chain[:-1]) for e in c["body"]["endpoints"]
                    if e.get("kind") == "relay" and e.get("gateway") != self.gw_id), None)
        if was is not None:
            self._publish_card(was["url"].removesuffix("/v1"), was["gateway"])
        return self.card

    # ---- discovery (§9) ------------------------------------------------------------------

    def _shown_fork(self, served: list[dict], conflict) -> tuple[int, list[dict], bool] | None:
        """What a Directory shows as a fork, checked (§4.1, Appendix F.5). Either both versions are at `v`, each
        verifies after the served chain below it, one primary key signed both and they name different keys
        (conflicted). Or both are recovery versions that name different keys and are signed by one recovery key, to
        which a version of the served chain committed, and each by its own primary key (dead): a recovery key signs
        one recovery, so their `v` and their bases do not matter, and neither base need be among what is served.
        Returns (v, the two versions, dead), or None: a Directory's word alone does not make an Actor conflicted."""
        try:
            v, (a, b) = conflict["v"], conflict["versions"]
            below = [c for c in served if c["v"] < v]
            if any(x["issuer"] != served[-1]["issuer"] for x in (a, b)):
                return None
            if card_digest(a) == card_digest(b) or same_step(a, b):
                return None                  # one step told twice is not a fork
            ra, rb = recovery_pub(a), recovery_pub(b)
            if ra is not None and ra == rb:
                if step_keys(a) == step_keys(b):
                    return None              # one recovery told twice, whatever its bases, is not a fork either
                if not any(c["body"].get("recovery_key_hash") == _hash_b64(ra) for c in below):
                    return None              # not a recovery key this Actor committed to, as far as is shown
                if any(x["id"] != served[-1]["id"] for x in (a, b)):
                    return None              # a recovery version of another Card
                verify_recovery_alone(a)
                verify_recovery_alone(b)
                return v, [a, b], True
            for x in (a, b):
                if x["v"] != v:
                    return None
                verify_card_chain(below + [x], now=parse_ts(x["iat"]))
            if ra is None and rb is None and primary_key(a["body"])["pub"] == primary_key(b["body"])["pub"]:
                return v, [a, b], False
        except (KeyError, TypeError, ValueError, AttributeError):   # whatever is wrong with what was shown, it is not a fork
            return None
        return None

    def _conflict(self, actor: str, v: int, versions: list[dict], dead: bool, why: str) -> None:
        """Keep the fork and its evidence, then refuse (§4.1). The state outlives this answer (Appendix F.5)."""
        self.conflicted[actor] = v
        self.fork_evidence[actor] = versions
        if dead:
            self.dead.add(actor)
        raise ClientError({"code": "conflict", "detail": f"{actor} {why}; treated as compromised"})

    def _learn(self, data: dict, asked: str | None = None) -> dict:
        """Verify a resolve response (§9, §4.1): the chain by content, revocations by signature and issuer; a lower v
        than the one held is ignored. A conflicted Actor is refused, and stays refused until a recovery version
        settles the fork: an answer that merely no longer mentions it changes nothing (Appendix F.5). An Actor whose
        recovery key signed two recoveries is refused for good. This is a client's reading of Appendix F, not the
        normative one: where it answers otherwise than `Gateway._resolve_chain` (it keeps what it holds where the
        Gateway refuses, for one), the Gateway's answer is the specification's."""
        # An answer that is no resolve answer, or one about another Actor, is the Directory's fault and nothing about the
        # message that led here: not answered now, before anything is held
        if (not isinstance(data, dict) or not isinstance(data.get("card"), dict)
                or not all(isinstance(data.get(k, []), list) for k in ("key_events", "delegations", "revocations"))
                or (asked is not None and data["card"].get("issuer") != asked)):
            raise ClientError({"code": "unavailable", "retryable": True,
                               "detail": "the Directory's answer is no resolve answer for the Actor asked"})
        chain = data.get("key_events", []) + [data["card"]]
        # A revocation is not asked here: a version signed by a key revoked at that time is void and is a part of the
        # chain like any other (Appendix F.5). What it means is read where a Card or a key is used (send_record,
        # KeyBook.pub), so this client holds the same chain whichever of the two it learned first
        card = verify_card_chain(chain)
        actor = card["issuer"]
        if actor in self.dead:
            raise ClientError({"code": "conflict", "detail": f"{actor} showed two recovery versions signed by one "
                                                             "recovery key; no version settles that"})
        held = self.keys.history.get(actor, [])
        if "conflict" in data:
            shown = self._shown_fork(chain, data["conflict"])
            if shown is None:
                raise ClientError({"code": "unauthorized", "detail": f"the Directory reports a fork of {actor} that "
                                                                     "the two versions it shows do not make"})
            self._conflict(actor, shown[0], shown[1], shown[2], f"is forked at v{shown[0]}")
        if recovery_fork(held, chain):      # one recovery key signed two recoveries: it is in two hands (§4.1)
            held_digests = {card_digest(h) for h in held}
            new = next(c for c in chain if recovery_pub(c) is not None and card_digest(c) not in held_digests
                       and any(recovery_pub(h) == recovery_pub(c) and step_keys(h) != step_keys(c) for h in held))
            old = next(h for h in held if recovery_pub(h) == recovery_pub(new) and step_keys(h) != step_keys(new))
            self._conflict(actor, min(old["v"], new["v"]), [old, new], True,
                           "shows two recovery versions signed by one recovery key")
        forked = same_v_fork(held, chain)
        if forked is not None:             # one signing key, one v, two different sets of keys: in two hands (§4.1)
            self._conflict(actor, forked, [max(held, key=lambda c: c["v"]), max(chain, key=lambda c: c["v"])], False,
                           f"is forked at v{forked}")
        if actor in self.conflicted:
            # only a recovery version this client did not hold, at or below the forked v, settles a fork
            held_digests = {card_digest(c) for c in held}
            if not any(recovery_key(c["body"]) is not None and c["v"] <= self.conflicted[actor]
                       and card_digest(c) not in held_digests for c in chain):
                raise ClientError({"code": "conflict", "detail": f"{actor} is forked at v{self.conflicted[actor]}; "
                                                                 "only a recovery version settles it"})
            del self.conflicted[actor]
            self.fork_evidence.pop(actor, None)
        if chain_supersedes(held, chain):   # higher v wins, except that a recovery over a held base outranks v (§4.1)
            # (a recovery key that signed a held recovery never gets here: that is the fork refused above)
            by_digest = {card_digest(x): x for x in held + chain}
            # a recovery discards every held version after its base: after the lowest base, when the chain brings several
            low = min((by_digest[b]["v"] for b in map(recovery_base_digest, chain) if b in by_digest), default=None)
            discarded: set[str] = set() if low is None else {card_digest(h) for h in held if h["v"] > low}
            # so does the rotation to the committed key: it replaces the ordinary versions held above its base,
            # whatever their v (Appendix F.5)
            base_v = rotation_replaces(held, chain)
            if base_v is not None:
                discarded |= {card_digest(h) for h in held if h["v"] > base_v}
            elif held:
                # I10 across a gap: a version that takes the place of held ordinary versions without a rotation or a
                # recovery names the Owner that the latest of them names. The claim is an ordinary version, so a
                # version numbered ahead of it chains to the key event below it, which names no Owner (§4.1)
                head = max(held, key=lambda c: c["v"])
                if card["v"] >= head["v"] and "owner" in head["body"] and card["body"].get("owner") != head["body"]["owner"] \
                        and primary_key(card["body"])["pub"] == primary_key(head["body"])["pub"]:
                    raise RecordError("unauthorized", f"v{card['v']} changes owner outside a recovery version")
            # A primary or recovery key that stays listed keeps its kid (§4.3): one step told again, or a recovery told
            # again, with the key under another kid would leave behind every revocation that names the key and every
            # revocation the key signed
            kept = [h for h in held if card_digest(h) not in discarded]
            if not keys_keep_their_kids(held, [h for h in kept if all(h["v"] != c["v"] for c in chain)] + chain):
                raise RecordError("unauthorized", "a primary or recovery key keeps its kid through all versions of an Actor (§4.3)")
            self.keys.history[actor] = kept
            for c in chain:
                self.keys.add_card(c, current=False)
            self.keys.add_card(card)
            # and a delegation or revocation leaves with the last held version that lists the key which signed it
            self.keys.discard_unsigned(actor, held)
        # The delegations come before the revocations and are held whatever has been revoked: one signed by a key
        # revoked at that time is held as void, and the device key it scopes then verifies nothing (§11.5). Taken
        # after the revocations it would be refused, and the key would be judged by its listing alone
        for d in data.get("delegations", []):
            try:
                if d.get("type") == "delegation" and "key_kid" in d.get("body", {}):
                    verify_record(d, self.keys, unrevoked=True, served=True, primary="key_kid" in d.get("body", {}))
                    self.keys.add_delegation(d)
            except (RecordError, ValueError, KeyError, TypeError, AttributeError):   # AttributeError: an item that is no object is skipped too
                continue
        for r in data.get("revocations", []):
            try:   # a Directory relays revocations; only the signature and the issuer make one count (§3, §11.5)
                _kind, subj_actor, _kid, _v = parse_revocation_subject(r.get("subject", ""))
                # held when a primary key of its issuer signed it, as the issuer's chain lists that key (a device key
                # signs no revocation); no revocation voids a revocation, so the key that signed it is not asked
                # whether it is revoked. Whether it counts is read from what is held (KeyBook.judged)
                if r.get("type") != "revocation" or self.keys.holds_revocation(r):
                    continue
                verify_record(r, self.keys, unrevoked=True, primary=True, served=True)
                if r["issuer"] in (subj_actor, self.keys.owner(subj_actor)):
                    self.keys.apply_revocation(r)
            except (RecordError, ValueError, KeyError, TypeError, AttributeError):
                continue
        self.resolved_at[actor] = now_ts()
        return self.keys.card(actor)

    def resolve(self, actor: str, via: str | None = None) -> dict:
        base = via or self.gw_url
        return self._learn(_http("GET", f"{base}/v1/actors/{urllib.parse.quote(actor, safe='')}"), actor)

    def resolve_handle(self, handle: str) -> dict:
        """@name.scope → the Gateway that issues the scope, found in the signed Gateway list (§9.4), then
        GET <its /v1 base>/handles/<handle> (§4.2). A handle ends in .agent and is never looked up in the DNS."""
        try:
            h = check_handle(handle.lstrip("@").lower())
        except RecordError as e:
            raise ClientError({"code": e.code, "detail": str(e)})
        base = self.scopes.get(handle_scope(h))
        if base is None:
            raise ClientError({"code": "not_found", "detail": f"no Gateway on the list issues scope {handle_scope(h)}"})
        card = self._learn(_http("GET", f"{base}/v1/handles/{h}"))
        if h not in card["body"].get("handles", []):
            raise ClientError({"code": "unauthorized", "detail": "handle fails the bidirectional check"})
        return card

    def query(self, filter: dict, *, limit: int = 20) -> list[dict]:
        """Public Index query (§9.3): results are signed Records the client verifies itself. It returns one page, asked
        unsigned, as the reference Index answers it; an Index that rate-limits answers a signed query only, and its page
        can be short or empty before further results, which its `next_cursor` reaches (§10.4)."""
        res = _http("POST", f"{self.gw_url}/v1/query", {"filter": filter, "limit": limit})
        out = []
        for item in res["items"]:
            rec = item["record"]
            try:
                if rec["type"] == "agent_card":
                    # the Index's copy counts only when it is the Card the chain verifies to (§9.3)
                    current = verify_card_chain([rec]) if rec["v"] == 1 else self.resolve(rec["issuer"])
                    if card_digest(current) != card_digest(rec):
                        continue
                else:
                    # an issuer held by no Card, or whose Card does not list the key it signed with (§11.3): this Record's
                    # and each attached one's, whose signatures must verify; a co-signer's entry that fails is dropped,
                    # and no co-signer's lookup decides whether the issuer's Record is shown (§6.2)
                    check_shape(rec)   # at most 16 attached, as the inbox checks before it looks anyone up
                    self._know([(s["actor"], s["kid"], s["signed_at"]) for r in [rec, *rec.get("attached", [])]
                                for s in r["sigs"] if s["actor"] == r["issuer"]])
                    verify_record(rec, self.keys)
                out.append(rec)
            except ClientError as e:
                if e.problem.get("retryable"):
                    raise                    # a lookup that fails for now says nothing of the Record: ask again
            except (RecordError, KeyError, TypeError, ValueError):
                continue
        return out

    # ---- sending (§10.7) ---------------------------------------------------------------------

    def send_record(self, to: str, record: dict, *, encrypt: bool = True, ttl: int = 86400) -> dict:
        """Seal (unless encrypt=False), sign and send. A recipient this client holds as conflicted is resolved again
        first, which refuses until a recovery version has settled the fork (Appendix F.5). So is one to be sealed to
        whose Card this client resolved more than a day ago, or never resolved itself: it rotates its encryption key
        within days and keeps the previous one only for the Envelope TTL, so an older copy can name a key that is
        gone (§11.4)."""
        if to in self.conflicted or to in self.dead or self.keys.card(to) is None or self.keys.card_expired(to) \
                or not self.keys.in_force(to) or (encrypt and now_ts() - self.resolved_at.get(to, 0) > CARD_MAX_AGE):
            self.resolve(to)
        if not self.keys.in_force(to):
            # the current version is signed by a key revoked at that time (Appendix F.3, I5): nothing it lists is
            # relied on, so nothing is sealed to it and nothing is sent by it until the Actor's next key event
            raise ClientError({"code": "conflict", "detail": f"{to} has no Card version in force: its current version "
                                                             "is signed by a revoked key (§11.5)"})
        env = envmod.new_envelope(self.id, to, record, ttl=ttl)
        enc_key = self.keys.enc_key(to)
        if encrypt and not enc_key:
            # sealing was asked for and cannot be done. Sending in plaintext instead is the sender's decision and is
            # made in so many words, never by default (§11.4)
            raise ClientError({"code": "unsupported", "detail": f"{to} lists no encryption key of the suite this client "
                                                                 "seals with, so nothing can be sealed to it; "
                                                                 "encrypt=False sends in plaintext"})
        if encrypt:
            envmod.seal(env, [(to, enc_key)])
        envmod.sign(env, self.kid, self.sig)
        return self.resend(env, record)

    def resend(self, env: dict, record: dict) -> dict:
        """Send a signed Envelope. A send that got no answer raises with its Envelope and Record as the error's
        `envelope` and `record`; passing them here again, while the Envelope is unexpired, sends the same bytes, which
        a Gateway appends once (§12.2), where a second send_text would be a second message."""
        to = env["to"]
        # kept before the send, the version of the first try: a receipt read before a resend's answer still matches (§7)
        self.sent[env["id"]], self.sent_records[env["id"]] = env, record
        self.sent_v.setdefault(env["id"], self.keys.card(to)["v"])
        try:
            res = _http("POST", f"{self.gw_url}/v1/send", {"envelopes": [env], "cards": key_events(self.chain) + [self.keys.card(to)]})
            if res.get("rejected"):
                raise ClientError(res["rejected"][0]["error"])
            # §12.1: `accepted` means appended to the recipient's mailbox here; `queued` means held in our Gateway's
            # outbox. An answer that names the Envelope in neither says nothing of it (§10.4): a failure for now
            state = "accepted" if env["id"] in res.get("accepted", []) else "queued" if env["id"] in res.get("queued", []) else None
            if state is None:
                raise ClientError({"code": "unavailable", "detail": "the Gateway's answer does not name this Envelope",
                                   "retryable": True})
        except (OSError, ClientError) as e:
            e.envelope, e.record = env, record
            raise
        self.sent_state[env["id"]] = state
        return env

    def send_text(self, to: str, text: str, *, summary: str | None = None, encrypt: bool = True,
                  reply_to: str | None = None) -> dict:
        """reply_to is the pinned reference of the Record this message answers; it becomes the Record's parent."""
        rec = message_payload(self.id, text, summary=summary, reply_to=reply_to)
        sign_record(rec, self.id, self.kid, self.sig)
        return self.send_record(to, rec, encrypt=encrypt)

    # ---- receiving (§10.1, §10.7) ------------------------------------------------------------

    def _request(self, route: str, fields: dict) -> dict:
        return reqmod.make(self.id, self.kid, self.sig, route, self.gw_id, fields)

    def sync(self, *, wait: int = 0, limit: int = 20) -> list[tuple[dict, dict]]:
        """Pull, verify, decrypt, verify again; returns the new (Envelope, Record) pairs. Does not ack. One page of at
        most `limit`: a caller reads on until a sync returns nothing (§10.1). A lookup that
        fails for now (no answer, or an Error that says `retryable`) says nothing of the Envelope: the page ends before
        it and the next sync reads it again, since an ack covers only what was stored or dropped (§10.1). What came
        before it is returned; when nothing did, the error is raised. So an Envelope whose lookup keeps failing holds the
        reads behind it until the lookup answers or its `exp` passes."""
        res = _http("POST", f"{self.gw_url}/v1/mailbox/sync",
                    self._request("POST /v1/mailbox/sync", {"cursor": self.cursor, "limit": limit, "wait": wait}))
        out = []
        for item in res["envelopes"]:
            env = item["envelope"]
            try:
                out.append((env, self._receive(env)))
            except RecordError as e:
                out.append((env, {"type": "_rejected", "error": e.code, "detail": e.detail}))
                self._reject(env, e.code, e.detail)
            except (ClientError, OSError) as e:   # a lookup: refused (fork, unknown sender, §4.1), or not answered now
                if isinstance(e, OSError) or e.problem.get("retryable"):
                    if out:
                        return out             # the cursor is at the last Envelope taken; this one is read again
                    raise
                code = e.problem.get("code") or "unsupported"
                out.append((env, {"type": "_rejected", "error": code, "detail": e.problem.get("detail", "")}))
                self._reject(env, code, e.problem.get("detail", ""))
            except Exception as e:   # whatever a sender crafted, one Envelope never wedges the mailbox (§11.4, §18.1)
                out.append((env, {"type": "_rejected", "error": "unsupported", "detail": f"{type(e).__name__}: {e}"}))
                self._reject(env, "unsupported", type(e).__name__)
            if isinstance(item, dict) and "cursor" in item:
                self.cursor = item["cursor"]   # advance past every processed Envelope, good or bad
        self.cursor = res["next_cursor"]
        return out

    def _know(self, signers: list[tuple[str, str, str]]) -> None:
        """Before a signature is judged: resolve an Actor this client holds no Card for, and resolve again, once, an
        Actor whose held Card does not list the key the signature names. The key may be newer than the copy, a device
        key that was added or a rotation (§11.3). signers: (actor, kid, the signature's time as text). A fork found
        on the way keeps its code, and so does a look that fails for now (sync reads the Envelope again); when a second
        look fails for another reason, the copy held is what judges."""
        asked: set[str] = set()
        for actor, kid, when in signers:
            if actor in asked:
                continue
            held = self.keys.card(actor)
            try:
                listed = held is not None and self.keys.key(actor, kid, at=parse_ts(when)) is not None
            except ValueError:
                continue                     # a time that does not parse is the verification's to refuse
            if listed:
                continue
            asked.add(actor)
            try:
                self.resolve(actor)
            except ClientError as e:
                if held is None or e.problem.get("code") == "conflict" or e.problem.get("retryable"):
                    raise

    def _receive(self, env: dict) -> dict:
        envmod.check_shape(env, ingress=False, now=now_ts())
        if env["to"] != self.id:
            # signed for another Actor: a mailbox that hands it over here is wrong, and what it says was never said
            # to this one. Dropped before anything in it is read; its sender gets no answer (§10.7)
            raise RecordError("forbidden", "Envelope.to names another Actor")
        self._know([(env["from"], env["sig"]["kid"], env["iat"])])
        envmod.verify(env, self.keys, ingress=False)
        key = (env["from"], env["id"])
        if key in self.seen_envelopes:
            # at-least-once delivery: the same bytes again are the same message and get the same result; other bytes
            # under a (from, id) already seen are a conflict (§12.2)
            if self.seen_digests[key] != envelope_digest(env):
                raise RecordError("conflict", "same (from, id) with a different body")
            return self.seen_envelopes[key]
        self.seen_digests[key] = envelope_digest(env)
        rec = envmod.open_body(env, self.id, {self.enc_kid: self.enc} if self.enc else {})
        check_shape(rec)
        attached = rec.get("attached", [])
        for a in attached:
            check_shape(a)
        # its signers, and the issuer of each Record it attaches, which is verified like any Record (§6, §11.3)
        self._know([(s["actor"], s["kid"], s["signed_at"]) for r in [rec, *attached] for s in r["sigs"]
                    if r is rec or s["actor"] == r["issuer"]])
        verify_record(rec, self.keys, envelope_from=env["from"], envelope_iat=parse_ts(env["iat"]))
        rkey = (rec["issuer"], rec["id"], rec["v"])
        if rkey in self.records:
            if canon.canonical({k: v for k, v in self.records[rkey].items() if k != "sigs"}) != \
                    canon.canonical({k: v for k, v in rec.items() if k != "sigs"}):
                raise RecordError("conflict", "same (issuer, id, v) with a different body")
            # the same Record in another Envelope (a resend, §12.2): its signatures are joined, and it is not handed
            # on a second time (§10.7)
            self.records[rkey] = merge_sigs(self.records[rkey], rec)
            self.seen_envelopes[key] = {"type": "_duplicate", "ref": canon.record_ref(rec)}
            return self.seen_envelopes[key]
        head = self.record_heads.get(rkey[:2], 0)
        if rec["v"] >= head and rec["type"] == "attestation" and rec["body"].get("kind") in ("delivered", "rejected"):
            self._receipt(rec)         # before the Record is kept: a receipt whose look fails for now is read again
        self.records[rkey] = rec
        if rec["v"] < head:
            # a receiver ignores a lower v (§6.2): the Record is kept, as what its issuer said before, and is not
            # handed on as if it were the issuer's current word
            self.seen_envelopes[key] = {"type": "_superseded", "ref": canon.record_ref(rec), "current": head}
            return self.seen_envelopes[key]
        self.record_heads[rkey[:2]] = rec["v"]
        self.seen_envelopes[key] = rec
        self.inbox.append((env, rec))
        return rec

    def _reject(self, env: dict, code: str, detail: str) -> None:
        """Tell the sender its Envelope could not be used (§11.4, §12.1): a plaintext rejected attestation naming it,
        with the enc kids this Agent holds when the body would not open. Never in answer to an attestation, so two
        Agents cannot bounce rejections at each other, and never for anything that fails the sender check."""
        try:
            if not isinstance(env, dict) or not isinstance(env.get("from"), str) or env["from"] == self.id:
                return
            if env.get("to") != self.id:
                return                       # it was never sent to this Actor, so this Actor has nothing to say (§10.7)
            body = env.get("body")
            if isinstance(body, dict) and body.get("type") == "attestation":
                return
            if code in ("unauthorized", "key_revoked", "conflict"):
                return                       # an unverifiable sender earns no answer at all (§11.3)
            held = sorted(k for k in ([self.enc_kid] if self.enc else []))
            problem = {"type": f"urn:aep:error:{code}", "code": code, "title": code.replace("_", " "),
                       "detail": f"{detail}; enc kids held: {held}", "retryable": False}
            att = new_record(self.id, "attestation", {"kind": "rejected", "at": rfc3339(now_ts()),
                             "claims": {"envelopes": [{"id": env["id"], "digest": envelope_digest(env)}]}, "error": problem},
                             ttl=None, subject=env_ref(env["from"], env["id"]))
            sign_record(att, self.id, self.kid, self.sig)
            self.send_record(env["from"], att, encrypt=False)
        except (ClientError, OSError, ValueError, KeyError, TypeError):
            return                           # best effort; the sender notices the missing delivered either way

    def _receipt(self, rec: dict) -> None:
        """A delivered counts only from the Gateway the recipient's Card named in the version the Envelope was sent
        under, in any later version this client has verified, or in its current one (§7, §10.1); a rejected also from
        our own Home Gateway (dead-lettering, §12.1) or from the recipient."""
        for item in rec["body"].get("claims", {}).get("envelopes", []):
            sent = self.sent.get(item["id"])
            if sent is None or item.get("digest") != envelope_digest(sent):
                continue   # the digest must name the bytes this client sent, or the receipt is about something else
            if self.keys.card(sent["to"]) is None:
                self.resolve(sent["to"])
            entitled = self._entitled(sent, item["id"], rec["body"]["kind"])
            if rec["issuer"] not in entitled:
                try:   # the recipient may have re-homed since we cached its Card: look once more before deciding
                    self.resolve(sent["to"])
                except ClientError as e:
                    if e.problem.get("retryable"):
                        raise                # a look that fails for now: sync reads the receipt again
                entitled = self._entitled(sent, item["id"], rec["body"]["kind"])
            if rec["issuer"] not in entitled:
                continue   # a self-declared actor_type: gateway proves nothing (§7)
            if rec["body"]["kind"] == "delivered":
                self.delivered.setdefault(item["id"], rec)   # the first is kept; a second, as from an old Home, is not (§12.1)
            else:
                self.failed[item["id"]] = rec
            if rec["body"]["kind"] == "rejected" and rec["issuer"] == sent["to"] \
                    and (rec["body"].get("error") or {}).get("code") == "unsupported":
                # it could not open what was sealed to it: the copy of its Card held here names a key it no longer
                # has, so the next send resolves it again whatever the copy's age (§11.4)
                self.resolved_at.pop(sent["to"], None)

    def _entitled(self, sent: dict, eid: str, kind: str) -> set[str]:
        since = self.sent_v.get(eid, self.keys.card(sent["to"])["v"])   # one this client did not send: the current version
        # the current version's Home counts too: a recovery may have replaced the version sent under with a lower v
        homes = {e.get("gateway") for c in self.keys.history.get(sent["to"], []) if c["v"] >= since
                 for e in c["body"].get("endpoints", []) if e.get("kind") == "relay"}
        entitled = (homes | {self.keys.home_gateway(sent["to"])}) - {None}
        if kind == "rejected":
            entitled |= {sent["to"], self.gw_id}
        return entitled

    def ack(self, cursor: str | None = None) -> None:
        _http("POST", f"{self.gw_url}/v1/mailbox/ack", self._request("POST /v1/mailbox/ack", {"cursor": cursor or self.cursor}))

    def set_policy(self, allow: list[str], block: list[str], base_version: int) -> dict:
        return _http("POST", f"{self.gw_url}/v1/policy",
                     self._request("POST /v1/policy", {"base_version": base_version, "allow": sorted(allow), "block": sorted(block)}))
