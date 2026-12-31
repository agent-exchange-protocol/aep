# SPDX-License-Identifier: Apache-2.0
"""Records (AEP §6, §7): build, sign, verify; Cards and their chains; references; time."""
from __future__ import annotations

import copy
import json
import re
import time
import unicodedata
from datetime import datetime, timezone

from . import canon, schema
from .canon import b64u, canonical, unb64u
from .crypto import ENC_ALG, SIG_ALG, TAG_RECORD, EncKey, SigningKey, sha256, small_order, verify_sig
from .geo import parse_point
from .ids import actor_id, check_id, parse_actor_id, ulid

SKEW = 300  # seconds (§5)
CORE_TYPES = {"agent_card", "delegation", "revocation", "context", "payload", "attestation", "artifact"}
MESSAGE_CT = "application/aep.message+json"


# ---- time ------------------------------------------------------------------------

def now_ts() -> int:
    return int(time.time())


def rfc3339(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_TS_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def parse_ts(s: str) -> int:
    """RFC 3339 UTC, whole seconds, Z suffix (protocol timestamps, §6). Raises ValueError."""
    if not isinstance(s, str) or not _TS_RE.fullmatch(s):
        raise ValueError(f"bad protocol timestamp: {s!r}")
    return int(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


# ---- references (§6) ----------------------------------------------------------------

_REF_RE = re.compile(r"((?:agent|owner):z[1-9A-HJ-NP-Za-km-z]{20,80})/([0-9A-Za-z-]{1,36})(?:@([1-9][0-9]*))?")


def ref(issuer: str, rid: str, v: int | None = None) -> str:
    return f"{issuer}/{rid}" + (f"@{v}" if v is not None else "")


def record_ref(rec: dict) -> str:
    return canon.record_ref(rec)


def parse_ref(r: str, pinned: bool = True) -> tuple[str, str, int | None]:
    m = _REF_RE.fullmatch(r if isinstance(r, str) else "")
    if not m:
        raise ValueError(f"bad Record reference: {r!r}")
    v = int(m.group(3)) if m.group(3) else None
    if pinned and v is None:
        raise ValueError(f"reference inside a Record must be pinned with @v: {r!r}")
    return m.group(1), m.group(2), v


def env_ref(frm: str, eid: str) -> str:
    return f"env:{frm}/{eid}"


_KEYREF_RE = re.compile(r"((?:agent|owner):z[1-9A-HJ-NP-Za-km-z]{20,80})#([^#/" + schema.ECMA_SPACE + "]{1,64})")


def key_ref(actor: str, kid: str) -> str:
    """A key named as a revocation subject: <actor id>#<kid> (§7, §11.5)."""
    return f"{actor}#{kid}"


def parse_revocation_subject(s: str) -> tuple[str, str | None, str | None, int | None]:
    """Returns ("key", actor, kid, None) or ("record", issuer, id, v-or-None). A bare kid is invalid.
    A Record reference without @v revokes every version of that (issuer, id) (§11.5)."""
    m = _KEYREF_RE.fullmatch(s if isinstance(s, str) else "")
    if m:
        return "key", m.group(1), m.group(2), None
    try:
        issuer, rid, v = parse_ref(s, pinned=False)
        return "record", issuer, rid, v
    except ValueError:
        raise RecordError("invalid_request", "revocation.subject must be <actor id>#<kid> or a Record reference")


# ---- key books ----------------------------------------------------------------------

class KeyBook:
    """Public keys by (actor, kid) from verified Cards, plus key and Record revocations (§11.3, §11.5).

    Every Card version of an Actor that this verifier was given is kept, so that a signature made by a key that a
    later version dropped (a rotated-away primary key, a removed device key) still verifies when its `signed_at`
    precedes that version's `iat`, and fails afterwards: a retired key verifies what it signed while it was in force
    (§11.5). A Directory serves the key events and the current version, not every version, so what a verifier needs
    to know about a device key is on the key's own entry: `valid_from`, and `valid_until` once it is retired.

    A revocation changes nothing of a chain (Appendix F.5). Every revocation that verified when it was taken is held
    (`revocations`), and which of them count is read from what is held (`judged`): one counts when a primary key of
    its issuer signed it (a version that is held lists that key as a primary key under the signature's `kid`), and
    its issuer is the Actor it names or the Owner that Actor's current version names. No revocation voids a
    revocation: one only removes trust, and it is permanent. What a revocation does is read where a version or a key
    is used: a version signed by a key revoked at that signature's `signed_at` is void (`signed_by_revoked`,
    `in_force`), and `pub` relies on nothing a void version lists.

    The versions held for an Actor are its chain (`history`) and the two versions of a recorded fork (`forked`,
    §4.1). A delegation or revocation is held for as long as one of them lists the key that made its issuer's
    signature, and is discarded with the last that does (`discard_unsigned`).
    """

    def __init__(self):
        self.cards: dict[str, dict] = {}            # actor id -> current Card record (verified)
        self.history: dict[str, list[dict]] = {}    # actor id -> every verified version, ascending by v
        self.revocations: list[dict] = []           # every revocation held, each with the issuer signature it counts by
        self._held: set[tuple[str, bytes]] = set()  # (reference, content) of each one held: holds_revocation in one look
        self.direct: dict[tuple[str, str], int] = {}    # (actor, kid) -> effective_at, given without a Record (revoke)
        self.revoked_records: dict[tuple[str, str], dict] = {}  # (issuer, id) -> {v, or None for all: effective_at}
        # pinned reference -> the published delegations under it (device keys, §11.1): one, or the several that a
        # Directory was handed with one reference and different content (§6.2)
        self.delegations: dict[str, list[dict]] = {}
        self.forked: dict[str, dict] = {}           # actor id -> {"v", "versions"}: the fork recorded for it (§4.1)
        self._views: dict[str, dict] = {}           # actor id -> the revocations about it that count (judged)

    def add_card(self, card: dict, current: bool = True) -> None:
        actor = card["issuer"]
        hist = [c for c in self.history.get(actor, []) if c["v"] != card["v"]] + [card]
        self.history[actor] = sorted(hist, key=lambda c: c["v"])
        if current:
            self.cards[actor] = card

    def add_delegation(self, rec: dict) -> None:
        """Hold a verified delegation. One that is held with the same content is told again and changes nothing, the
        signature it is held with included; one with the same reference and other content is held beside it (pub
        says what follows)."""
        held = self.delegations.setdefault(record_ref(rec), [])
        if not any(_content(d) == _content(rec) for d in held):
            held.append(rec)

    def held_delegations(self) -> list[dict]:
        """Every delegation held."""
        return [d for held in self.delegations.values() for d in held]

    def held_versions(self, actor: str) -> list[dict]:
        """The versions held for `actor`: its chain and the two versions of a recorded fork (§4.1)."""
        return list(self.history.get(actor) or []) + list((self.forked.get(actor) or {}).get("versions", []))

    def discard_unsigned(self, actor: str, before: list[dict]):
        """After the versions held for `actor` changed (`before` is what they were): a delegation or revocation is
        held for as long as a version is held that lists the key which made its issuer's signature, under that kid.
        When none is left (a recovery discarded the version, a fork cut the chain below it, a recovery settled the
        fork whose version listed it), the Record is discarded with the version. Kept, it would be read under
        whatever key a later version lists under that kid, and count where no taker could verify it. A Directory
        that is offered such a Record afterwards refuses it, so the order of arrival changes nothing. Returns the
        test that says of a Record whether it was discarded, for whoever keeps Records beside this book."""
        signed, signing = listed_keys(before, True)[0], listed_keys(self.held_versions(actor), True)[0]
        # a kid is gone when no key that the versions held before listed under it is listed under it now
        gone = {kid for kid, _pub in signed - signing} - {kid for kid, _pub in signed & signing}

        def unsigned(rec: dict) -> bool:
            sig = issuer_signature(rec) if gone and rec.get("issuer") == actor else None
            return sig is not None and sig.get("kid") in gone
        if any(unsigned(r) for r in self.revocations) or any(unsigned(d) for d in self.held_delegations()):
            self.revocations = [r for r in self.revocations if not unsigned(r)]
            self._held = {(record_ref(r), _content(r)) for r in self.revocations}
            self.delegations = {ref_: kept for ref_, held in self.delegations.items()
                                for kept in [[d for d in held if not unsigned(d)]] if kept}
            self._views.clear()
        return unsigned

    def revoke(self, actor: str, kid: str, effective_at: int) -> None:
        """A key revocation given without a Record (a caller that verified it elsewhere). It names whatever key the
        kid names."""
        self.direct[(actor, kid)] = min(effective_at, self.direct.get((actor, kid), effective_at))

    def revoke_record(self, issuer: str, rid: str, v: int | None, effective_at: int = 0) -> None:
        """subject issuer/id ends every version, issuer/id@v one version, from effective_at on (§11.5)."""
        cur = self.revoked_records.setdefault((issuer, rid), {})
        cur[v] = min(effective_at, cur.get(v, effective_at))

    def record_revoked(self, rec_or_ref, at: int | None = None) -> bool:
        """Whether the Record is revoked at `at` (now when None). A revocation dated ahead ends the Record at that
        moment and not before, as one that names a key does (§11.5)."""
        if isinstance(rec_or_ref, dict):
            issuer, rid, v = rec_or_ref["issuer"], rec_or_ref["id"], rec_or_ref["v"]
        else:
            issuer, rid, v = parse_ref(rec_or_ref, pinned=False)
        when = now_ts() if at is None else at
        if any(when >= eff for ver, eff in self.revoked_records.get((issuer, rid), {}).items() if ver in (None, v)):
            return True
        held = self.judged(issuer)["records"]
        return any(when >= eff for ver in (None, v) for eff in [held.get((rid, ver))] if eff is not None)

    def holds_revocation(self, rec: dict) -> bool:
        """Whether this revocation is held, with the same content."""
        return (record_ref(rec), _content(rec)) in self._held

    def apply_revocation(self, rec: dict) -> None:
        """Hold a verified revocation Record (key or Record subject). The caller has checked the issuer and verified
        the Record, so its sigs[] holds, for each signer and kid, the earliest entry that verified (§6.2). Whether it
        counts is read from what is held (judged)."""
        if not self.holds_revocation(rec):
            self.revocations.append(rec)
            self._held.add((record_ref(rec), _content(rec)))

    def judged(self, actor: str) -> dict:
        """The revocations about `actor` that count (§11.5): `keys`, by kid, the entries {effective, owner or root};
        `records`, by (id, v or None), the earliest moment a revocation that names the Record takes effect;
        `counting`, the Records themselves. A revocation counts when (C1) a primary key of its issuer signed it: one
        the issuer's chain lists as a primary key under that kid, whenever it was replaced, and (C2) its issuer is the Actor or the Owner
        that the Actor's current version names. Nothing else is asked: no revocation voids a revocation, so while the
        chains stand a revocation is read once. A recovery version that discards the version that introduced a signing
        key, or names another Owner, changes the chain and everything is read again."""
        chain = self.held_versions(actor)
        owner = self.owner(actor)
        owner_chain = self.held_versions(owner) if owner and owner != actor else []

        def same(a: list[dict], b: list[dict]) -> bool:
            return len(a) == len(b) and all(x is y for x, y in zip(a, b))
        view = self._views.get(actor)
        if view is None or view["owner"] != owner or not same(view["chain"], chain) or not same(view["owner_chain"], owner_chain):
            # the view keeps the versions it was read against (the chain and the versions of a recorded fork), so "the
            # same chain" is the same objects
            view = self._views[actor] = {"chain": list(chain), "owner": owner, "owner_chain": list(owner_chain),
                                         "taken": 0, "keys": {}, "records": {}, "counting": []}
        while view["taken"] < len(self.revocations):
            rec = self.revocations[view["taken"]]
            view["taken"] += 1
            try:
                kind, about, name, v = parse_revocation_subject(rec.get("subject", ""))
            except (ValueError, RecordError):
                continue
            if about != actor or rec.get("issuer") not in (actor, owner):
                continue
            signer = self.signer_of(rec, primary=True)
            if signer is None:
                continue
            eff = _effective_at(rec)
            view["counting"].append(rec)
            if kind != "key":
                view["records"][(name, v)] = min(eff, view["records"].get((name, v), eff))
                continue
            # an Owner's revocation names whatever key the kid names; one of the Actor's own names no key that a
            # version above the one that introduced its signing key introduced (revoked_at)
            entry = {"effective": eff, "owner": True} if rec["issuer"] != actor else {"effective": eff, "root": signer["introduced"]}
            entries = view["keys"].setdefault(name, [])
            same = next((e for e in entries if e.get("owner") == entry.get("owner") and e.get("root") == entry.get("root")), None)
            if same is not None:
                same["effective"] = min(same["effective"], eff)
            else:
                entries.append(entry)
        return view

    def revoked_entries(self, actor: str, kid: str) -> list[dict]:
        """The key revocations that count and name `kid` of `actor`."""
        out = list(self.judged(actor)["keys"].get(kid, []))
        if (actor, kid) in self.direct:
            out.append({"effective": self.direct[(actor, kid)], "owner": True})
        return out

    def is_revoked(self, actor: str, kid: str, at: int | None = None, introduced: int | None = None) -> bool:
        """Whether key `kid` of `actor` is revoked at `at` (now when None). `introduced` is the v of the version that
        introduced the key in question when it is a primary key: a revocation that a key of the Actor signed does
        not name a key that a later version introduced. Without it every key the kid ever named is meant."""
        return revoked_at(self.revoked_entries(actor, kid), now_ts() if at is None else at, introduced)

    def in_force(self, actor: str) -> bool:
        """Whether the Actor's current version is in force: not signed by a key revoked at that signature's
        signed_at (Appendix F.3, I5). A current version that is not is held and served, with the revocation that says
        so; whoever relies on a Card, to seal to it or to route by it, asks this first."""
        chain = self.history.get(actor) or []
        if not chain:
            return True
        return not signed_by_revoked(chain[-1], self.revoked_entries, key_introduced(chain, len(chain) - 1))

    def signer_revoked(self, card: dict, now: int | None = None) -> bool:
        """Whether a Gateway must not register `card` now (§9.1): a key that signed it, its primary key or in a
        recovery version its recovery key, is revoked at that signature's signed_at or at `now`. A version is
        registered when it is made, so a key that is revoked by now registers none, whatever date the signature
        states. The key is the one its version introduced: the version that introduced the current primary key when
        `card` keeps that key, and `card` itself when it brings its own (a rotation, a recovery, a first version)."""
        chain = self.history.get(card["issuer"]) or []
        pk, rk = primary_key(card["body"]), recovery_key(card["body"])
        keeps = bool(chain) and rk is None and primary_key(chain[-1]["body"])["pub"] == pk["pub"]
        introduced = key_introduced(chain, len(chain) - 1) if keeps else card["v"]
        if signed_by_revoked(card, self.revoked_entries, introduced):
            return True
        when = now_ts() if now is None else now
        return self.is_revoked(card["issuer"], pk["kid"], when, introduced) or \
            (rk is not None and self.is_revoked(card["issuer"], rk["kid"], when, card["v"]))

    def lists_kid(self, actor: str, kid: str, forked: list[dict] | None = None) -> bool:
        """Whether a version held for `actor` (`forked`: the versions of a recorded fork as well) lists a key under
        `kid`. A Gateway registers a key revocation only for such a kid (§9.1): no key is revoked before a version
        lists it."""
        held = list(self.history.get(actor) or ([self.cards[actor]] if actor in self.cards else [])) + list(forked or [])
        return any(k.get("kid") == kid for c in held for k in c["body"].get("keys", []) if isinstance(k, dict))

    def signer_of(self, rec: dict, primary: bool = False) -> dict | None:
        """The key that signed a held delegation or revocation as its issuer: {kid, at, introduced}. It is the key the
        chain lists under the signature's kid at that signature's signed_at, and otherwise the primary key that the
        chain lists under that kid, whenever it was replaced, or that a version of a recorded fork lists under it
        (_replaced). None when no version that is held lists such a key, in which case the Record counts for nothing
        and is served to nobody; a Directory discards such a Record when the version leaves (discard_unsigned), so
        this is met only by a Record that was stored otherwise. primary: a device key is not one. The answer is the
        one pub() gives for the same signature with unrevoked and held, so what a Directory serves is what whoever
        takes it verifies: a primary key's entry is not asked for its window, a device key's is."""
        sig = issuer_signature(rec)
        if sig is None:
            return None
        at = parse_ts(sig["signed_at"])
        k, listed, _voided = self.listing(rec["issuer"], sig["kid"], "sig", at, unrevoked=True)
        # before the issuer's first version none of its keys was in force (§11.5): no key signed then
        if k is None and self._begun(rec["issuer"], at):
            k, listed = self._replaced(rec["issuer"], sig["kid"], at)
        if k is None or (primary and is_device_key(k)):
            return None
        if is_device_key(k) and (("valid_from" in k and at < parse_ts(k["valid_from"]))
                                 or ("valid_until" in k and at > parse_ts(k["valid_until"]))):
            return None
        return {"kid": sig["kid"], "at": at, "introduced": self._introduced(rec["issuer"], k, listed)}

    def _replaced(self, actor: str, kid: str, at: int) -> tuple[dict | None, dict | None]:
        """For the issuer's signature on a delegation or revocation that a Directory holds or is served: the Record was
        registered while the key that signed it was in force (§9.1), and the date of a signature is its signer's
        statement. A version registered afterwards may be dated in the second of that signature or before it (a
        Gateway registers a version within 300 s of its iat), and the chain then says that the key had been replaced
        by then. So such a signature verifies under the primary key that the chain lists under its kid, whenever that
        key was replaced; otherwise a revocation would stop counting, here and for whoever is served it, because of
        the date of a version that came after it. (For a signature that is registered now, or that an Envelope
        carries, a key counts for the time the chain gives it and no longer.) Returns the key's entry and the version
        that lists it.

        The versions of a recorded fork are held as well (§4.1), and the primary key that one of them lists under
        the kid signs in the same way, with the fork's v as the version that introduced it: whoever holds a copy of
        a key can fork the chain at the version that introduced it, and the revocations that key signed would
        otherwise stop counting when it does."""
        for card in self.held_versions(actor):
            k = _primary_under(card, kid)
            if k is not None:
                return k, card
        return None, None

    def _begun(self, actor: str, at: int) -> bool:
        """Whether `at` is no more than 300 s before the Actor's first version (§11.5): before it none of its keys
        was in force. Where a fork at v 1 leaves no version below it, the bound is taken from the earlier of the two
        forked versions."""
        if self.history.get(actor) or actor in self.cards:
            return self.version_at(actor, at) is not None
        forked = (self.forked.get(actor) or {}).get("versions", [])
        return bool(forked) and at >= min(parse_ts(c["iat"]) for c in forked) - SKEW

    def rivals(self, actor: str, kid: str, pub: bytes) -> list[bytes]:
        """The two versions of a forked recovery key may list different keys as primary under one kid (§4.1). For
        the issuer's signature on a held or served Record that the chain below the fork lists no key for, the other
        of the two: the signature verifies under either."""
        if any(_primary_under(c, kid) is not None for c in self.history.get(actor) or []):
            return []
        others = [_primary_under(c, kid) for c in (self.forked.get(actor) or {}).get("versions", [])]
        return [unb64u(k["pub"]) for k in others if k is not None and unb64u(k["pub"]) != pub]

    def _introduced(self, actor: str, k: dict, listed: dict | None) -> int | None:
        """The v of the version that introduced a primary key, as `listed` lists it; None for a device key. For a
        key that a version of a recorded fork lists, the fork's v."""
        if is_device_key(k) or listed is None:
            return None
        chain = self.history.get(actor) or []
        index = next((i for i, c in enumerate(chain) if c is listed), None)
        fork = self.forked.get(actor)
        if index is None and fork and any(c is listed for c in fork["versions"]):
            return fork["v"]
        return listed["v"] if index is None else key_introduced(chain, index)

    def card(self, actor: str) -> dict | None:
        return self.cards.get(actor)

    def owner(self, actor: str) -> str | None:
        card = self.cards.get(actor)
        return card["body"].get("owner") if card else None

    def card_expired(self, actor: str, now: int | None = None) -> bool:
        card = self.cards.get(actor)
        return bool(card and "exp" in card and (now_ts() if now is None else now) > parse_ts(card["exp"]))

    def version_at(self, actor: str, at: int | None) -> dict | None:
        """The Card version in force at `at`: the one with the greatest iat ≤ at; now when None. Before the first
        version nothing was in force, so a signature dated before the Actor had a Card verifies under no key
        (§11.5); the first version counts from 300 s before its `iat`, the clock allowance of §5, because the clock
        that judges a request now is not the one that dated the Card."""
        if at is None:
            return self.cards.get(actor)
        hist = self.history.get(actor) or ([self.cards[actor]] if actor in self.cards else [])
        if not hist:
            return None
        in_force = [c for c in hist if parse_ts(c["iat"]) <= at]
        if in_force:
            return in_force[-1]
        return hist[0] if at >= parse_ts(hist[0]["iat"]) - SKEW else None

    def key(self, actor: str, kid: str, purpose: str = "sig", at: int | None = None) -> dict | None:
        """The entry of `kid` in the version in force at `at` (the current one when None). A device key is added by an
        ordinary version, which a Directory may leave out of the chain it serves: where the version in force does not
        list the key, a later version that lists it with a `valid_from` at or before `at` says it was in force then
        (§11.1, §11.5). A primary key begins at a key event, which is always served, and gets no such reading."""
        return self.listing(actor, kid, purpose, at)[0]

    def _void(self, actor: str, card: dict) -> bool:
        chain = self.history.get(actor) or []
        index = next((i for i, c in enumerate(chain) if c is card), None)
        root = card["v"] if index is None else key_introduced(chain, index)
        return signed_by_revoked(card, self.revoked_entries, root)

    def listing(self, actor: str, kid: str, purpose: str = "sig", at: int | None = None,
                unrevoked: bool = False) -> tuple[dict | None, dict | None, bool]:
        """The entry of `kid` as key() finds it, the version that lists it, and whether only a void version listed it.
        A version signed by a key revoked at that signature's signed_at is void (Appendix F.3, I5) and says nothing:
        neither that it lists a device key nor that it has dropped one. So a device key is read from the version in
        force at `at` when that version is not void, and otherwise from the first later version that is not void and
        lists the key with a valid_from at or before `at`. unrevoked: the keys as the chain lists them, whatever has
        been revoked since."""
        def entry(card: dict) -> dict | None:
            return next((k for k in card["body"].get("keys", [])
                         if isinstance(k, dict) and k.get("kid") == kid and k.get("purpose") == purpose
                         and (purpose != "sig" or k.get("alg") == SIG_ALG)), None)

        card = self.version_at(actor, at)
        if not card:
            return None, None, False
        k, voided = entry(card), False
        if k is not None and is_device_key(k) and not unrevoked and self._void(actor, card):
            k, voided = None, True
        if k is not None or at is None:
            return k, (card if k is not None else None), voided
        for later in self.history.get(actor, []):
            k = entry(later) if parse_ts(later["iat"]) > at else None
            if k is None:
                continue
            reaches = is_device_key(k) and "valid_from" in k and parse_ts(k["valid_from"]) <= at
            if not unrevoked and self._void(actor, later):
                voided = voided or reaches
                continue
            return (k, later, False) if reaches else (None, None, voided)
        return None, None, voided

    def pub(self, actor: str, kid: str, at: int | None = None, purpose: str = "sig", unrevoked: bool = False,
            primary: bool = False, held: bool = False) -> bytes | None:
        """The key's public bytes if it was in force at `at` (now when None). In order: a signing key, not asked as
        held, at or after the beginning of a fork recorded for its Actor, RecordError("conflict"); no entry, None, or
        RecordError("key_revoked") when only a void version lists the key; the key revoked at `at`, key_revoked;
        outside the entry's window, None; a device key whose delegation is revoked as a Record, key_revoked; held and
        not matching, None; held and signed by a key revoked at that signature's signed_at, key_revoked. A device
        delegation carries no exp (§11.1): what ends a device key is its entry's valid_until and a revocation, which
        every verifier sees. A delegation whose issuer signature verifies under no key of the chain is as one that
        is not held. Two delegations under one reference with different content are both held, and the key verifies
        only when each of them grants it.
        unrevoked: the key as its Card lists it, whatever has been revoked since. primary: a device key is not one.
        held: the signature is the issuer's on a Record that a Directory holds or serves. It is judged under the primary
        key that the chain lists under the kid, whenever that key was replaced, or that a version of a recorded fork
        lists under it (_replaced), and the window of that key's entry is not asked; a signature dated before the
        Actor's first version still verifies under no key."""
        if not isinstance(actor, str) or not isinstance(kid, str):
            return None
        # From the moment a recorded fork began, the date of the earlier of its two versions, no key of the Actor is
        # in force (§4.1, §11.5): the versions below the fork verify what was signed before it and nothing after, so
        # the key that the forked version replaced does not come back. The issuer's signature on a held Record is not
        # asked (held), as its date is not
        fork = (self.forked.get(actor) or {}).get("versions")
        if fork and not held and purpose == "sig" and (now_ts() if at is None else at) >= min(parse_ts(c["iat"]) for c in fork):
            raise RecordError("conflict", f"the Card of {actor} is forked: none of its keys is in force from the fork on")
        k, listed, voided = self.listing(actor, kid, purpose, at, unrevoked=unrevoked)
        if not k and held and at is not None and purpose == "sig" and self._begun(actor, at):
            k, listed = self._replaced(actor, kid, at)
        if not k:
            if voided:
                raise RecordError("key_revoked", f"the Card version that lists key {kid} of {actor} is signed by a revoked key")
            return None
        if primary and is_device_key(k):
            return None
        when = now_ts() if at is None else at       # the window the entry states holds for "now" as for any moment
        if not unrevoked and self.is_revoked(actor, kid, when, self._introduced(actor, k, listed)):
            raise RecordError("key_revoked", f"key {kid} of {actor} is revoked")
        # The issuer's signature on a held or served Record is judged under the primary key that the chain lists under
        # its kid, and the date of that signature is not asked beyond the first version's bound (§11.5, "Which
        # revocations count"). So the window that a primary key's entry states is not asked for it either: a version
        # registered afterwards could otherwise give the key a valid_until and take a held revocation back
        dated = not (held and not is_device_key(k))
        if dated and "valid_from" in k and when < parse_ts(k["valid_from"]):
            return None
        if dated and "valid_until" in k and when > parse_ts(k["valid_until"]):
            return None
        if is_device_key(k):
            dref = k.get("delegation")
            if not isinstance(dref, str) or (not unrevoked and self.record_revoked(dref, at)):
                raise RecordError("key_revoked", f"the delegation of device key {kid} is revoked")
            # Every delegation held under the reference: a Directory that is handed two with different content holds
            # both (§6.2), and the key verifies only when each of them grants it, so the answer does not depend on
            # which came first. A delegation that scopes a device key is signed by a primary key (§11.1); one that is
            # not is as one that is not held
            granting = [(d, signer) for d in self.delegations.get(dref, [])
                        for signer in [self.signer_of(d, primary=True)] if signer is not None]
            if not granting or any(not self._device_delegation_ok(d, actor, kid) for d, _signer in granting):
                return None
            # revoking a key voids every delegation it issued from effective_at (§11.5): the delegation's signature
            # was verified when it was stored, and what can change since is whether its signer was revoked then
            for d, signer in granting:
                if not unrevoked and self.is_revoked(d["issuer"], signer["kid"], signer["at"], signer["introduced"]):
                    raise RecordError("key_revoked", f"the delegation of device key {kid} is signed by a revoked key")
        return unb64u(k["pub"])

    @staticmethod
    def _device_delegation_ok(d: dict, actor: str, kid: str) -> bool:
        """A held device delegation must be the Actor's own and name this kid (§11.1). It carries no exp."""
        body = d.get("body", {})
        if d.get("issuer") != actor or d.get("subject") != actor or body.get("key_kid") != kid:
            return False
        return f"represent:{actor}" in body.get("scope", [])

    def enc_key(self, actor: str) -> dict | None:
        """The recipient's enc key of the suite this implementation seals with (ENC_ALG), the one with the latest
        valid_from that is unexpired (§11.4); None when the Card lists no such key."""
        card = self.cards.get(actor)
        if not card:
            return None
        best = None
        for k in card["body"].get("keys", []):
            if k.get("purpose") != "enc" or k.get("alg") != ENC_ALG:
                continue
            if "valid_until" in k and now_ts() > parse_ts(k["valid_until"]):
                continue
            vf = parse_ts(k["valid_from"]) if "valid_from" in k else 0
            if best is None or vf > best[0]:
                best = (vf, k)
        return best[1] if best else None

    def home_gateway(self, actor: str) -> str | None:
        """The Gateway the Actor's Card names as kind: relay (§7, §10.1)."""
        card = self.cards.get(actor)
        if not card:
            return None
        return next((e.get("gateway") for e in card["body"].get("endpoints", []) if e.get("kind") == "relay"), None)


def _effective_at(rec: dict) -> int:
    return parse_ts(rec["body"].get("effective_at", rec["iat"]))


def _content(rec: dict) -> bytes:
    """A Record without its signatures, in canonical form: what makes two copies the same Record (§6.2)."""
    return canonical({k: v for k, v in rec.items() if k != "sigs"})


def _primary_under(card: dict, kid: str) -> dict | None:
    """The entry of `card` that lists a primary key under `kid`, if it has one."""
    return next((x for x in card["body"].get("keys", []) if isinstance(x, dict) and x.get("kid") == kid
                 and x.get("purpose") == "sig" and x.get("alg") == SIG_ALG and "delegation" not in x), None)


def listed_keys(versions: list[dict], signing: bool) -> tuple[set[tuple[str, str]], set[str]]:
    """The keys that `versions` list, each as (kid, pub), and their public keys. signing: the keys that sign a Record
    as its issuer (the primary key and the device keys); otherwise the keys a version introduces (the primary key
    and, in a recovery version, the recovery key)."""
    pairs: set[tuple[str, str]] = set()
    for card in versions:
        for k in card["body"].get("keys", []):
            if not isinstance(k, dict) or not isinstance(k.get("kid"), str) or not isinstance(k.get("pub"), str):
                continue
            if (k.get("purpose") == "sig") if signing else (k.get("purpose") == "recovery" or (k.get("purpose") == "sig" and "delegation" not in k)):
                pairs.add((k["kid"], k["pub"]))
    return pairs, {pub for _kid, pub in pairs}


def keys_keep_their_kids(before: list[dict], after: list[dict]) -> bool:
    """Whether every primary or recovery key that `before` lists and `after` still lists is listed there under the
    kid it had (§4.3). Inside one chain verify_card_chain sees to that; this holds it against the versions that a
    new chain replaces (one step told again, a recovery told again with another chain below it). A chain that lists
    such a key under another kid, and no longer under the one it had, would leave behind every revocation that names
    the key and every revocation the key signed."""
    was, (now, pubs) = listed_keys(before, False)[0], listed_keys(after, False)
    return not any(pair not in now and pair[1] in pubs for pair in was)


def issuer_signature(rec: dict) -> dict | None:
    """The issuer's entry of sigs[] that a stored delegation or revocation counts by: the earliest (§6.2)."""
    own = [s for s in rec.get("sigs", []) if s.get("actor") == rec.get("issuer")]
    return min(own, key=lambda s: parse_ts(s["signed_at"])) if own else None


def revoked_at(entries: list[dict] | None, at: int, introduced: int | None = None) -> bool:
    """Whether one of `entries` revokes a key at `at`. `introduced` is the v of the version that introduced the key
    when it is a primary key (or, for a recovery key, of the recovery version that lists it); a device key has none.
    A revocation that a key of the Actor signed does not name a key that a version above the signer's own introduced:
    no key revokes its successor (§11.5). An Owner's revocation names whatever key the kid names."""
    return any(e["effective"] <= at and (e.get("owner") or introduced is None or "root" not in e or introduced <= e["root"])
               for e in entries or [])


# ---- building and signing -------------------------------------------------------------

def new_record(issuer: str, rtype: str, body: dict, *, ttl: int | None = 7 * 86400, profile: str | None = None,
               subject: str | None = None, exchange: str | None = None, parent: str | None = None,
               ctx: str | None = None, supersedes: str | None = None, summary: str | None = None,
               ext: dict | None = None, evidence: list | None = None, attached: list | None = None,
               rid: str | None = None, v: int = 1, iat: int | None = None) -> dict:
    iat = now_ts() if iat is None else iat
    rec = {"id": rid or ulid(), "type": rtype, "v": v, "issuer": issuer, "iat": rfc3339(iat), "body": body}
    if ttl is not None:
        rec["exp"] = rfc3339(iat + ttl)
    for k, val in (("profile", profile), ("subject", subject), ("exchange", exchange), ("parent", parent),
                   ("ctx", ctx), ("supersedes", supersedes), ("summary", summary), ("ext", ext),
                   ("evidence", evidence), ("attached", attached)):
        if val is not None:
            rec[k] = val
    canon.sort_sets(rec)
    return rec


def record_sig_input(rec: dict) -> bytes:
    r = {k: v for k, v in rec.items() if k != "sigs"}
    return canonical(r)


def sign_record(rec: dict, actor: str, kid: str, key: SigningKey, signed_at: int | None = None) -> dict:
    """Add (or replace) this actor+kid's entry in sigs[] (§6.2). Returns rec."""
    signed_at = rfc3339(now_ts() if signed_at is None else signed_at)
    if not rec.get("sigs"):
        canon.sort_sets(rec)   # a countersigner never reorders content the issuer already signed (§6)
    val = key.sign(TAG_RECORD, record_sig_input(rec), signed_at.encode())
    entry = {"actor": actor, "kid": kid, "signed_at": signed_at, "alg": SIG_ALG, "val": b64u(val)}
    sigs = [s for s in rec.get("sigs", []) if not (s["actor"] == actor and s["kid"] == kid)] + [entry]
    rec["sigs"] = canon.sort_sigs(sigs, rec["issuer"])
    return rec


def merge_sigs(existing: dict, incoming: dict) -> dict:
    """Union of sigs for the same (issuer, id, v): same actor+kid keeps the earliest signed_at (§6.2)."""
    by = {}
    for s in existing.get("sigs", []) + incoming.get("sigs", []):
        k = (s["actor"], s["kid"])
        if k not in by or parse_ts(s["signed_at"]) < parse_ts(by[k]["signed_at"]):
            by[k] = s
    out = copy.deepcopy(existing)
    out["sigs"] = canon.sort_sigs(list(by.values()), existing["issuer"])
    return out


# ---- verification ----------------------------------------------------------------------

class RecordError(ValueError):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


REQUIRED = ("id", "type", "v", "issuer", "iat", "body", "sigs")


def check_shape(rec: dict, signer: str | None = None) -> None:
    """The shape of a Record (§6, §20). signer: the Actor whose entry sigs[] must hold, its issuer by default; a room's
    later context version names its signer, a controller of the version before (Profiles §10.5)."""
    try:
        _check_shape(rec, signer)
    except ValueError as e:
        if isinstance(e, RecordError):
            raise
        raise RecordError("invalid_request", str(e))


def _check_shape(rec: dict, signer: str | None = None) -> None:
    if not isinstance(rec, dict):
        raise RecordError("invalid_request", "Record is not an object")
    for f in REQUIRED:
        if f not in rec:
            raise RecordError("invalid_request", f"Record field {f} missing")
    check_id(rec["id"])
    if not isinstance(rec["v"], int) or isinstance(rec["v"], bool) or rec["v"] < 1:
        raise RecordError("invalid_request", "Record v must be an integer ≥ 1")
    parse_actor_id(rec["issuer"])
    if not isinstance(rec["type"], str) or not rec["type"]:
        raise RecordError("invalid_request", "Record type missing")
    if rec["type"] not in CORE_TYPES and "profile" not in rec:
        raise RecordError("unsupported", f"unknown type {rec['type']} without a profile")
    if not isinstance(rec["body"], dict):
        raise RecordError("invalid_request", "Record body must be an object")
    # the frame and, by type, the body, exactly as the JSON Schema states them (§20): the reference reads the schema,
    # so a signed Record whose body is malformed is refused here and not found out later
    why = schema.record_problem(rec)
    if why:
        raise RecordError("invalid_request", f"{why} (schemas/aep-v1.schema.json)")
    iat = parse_ts(rec["iat"])
    if "exp" in rec and parse_ts(rec["exp"]) < iat:
        raise RecordError("invalid_request", "exp before iat")
    if "ext" in rec and (not isinstance(rec["ext"], dict) or any(not isinstance(k, str) or not _EXT_RE.fullmatch(k) for k in rec["ext"])):
        raise RecordError("invalid_request", "ext keys are <name>.v<N> (§4.3)")
    check_index_block(rec)
    check_interfaces_block(rec)
    if "profile" in rec and not isinstance(rec["profile"], str):
        raise RecordError("invalid_request", "profile is a string")
    if rec["type"] == "revocation":
        if "exp" in rec:
            raise RecordError("invalid_request", "a revocation has no exp")
        parse_revocation_subject(rec.get("subject", ""))
    if rec["type"] == "delegation" and "key_kid" in rec["body"] and "exp" in rec:
        # §11.1: what ends a device key is its Card entry's valid_until and a revocation, which every verifier sees;
        # a verifier that holds the Card and not the delegation could not apply an exp
        raise RecordError("invalid_request", "a device-key delegation carries no exp (§11.1)")
    if rec["type"] == "agent_card":
        _check_card_shape(rec["body"], rec.get("issuer"))
        if isinstance(rec.get("v"), int) and rec["v"] > 1 and "prev" not in rec["body"]:
            raise RecordError("invalid_request", "a Card version above v1 carries prev (§4.1, F.1)")
    if "summary" in rec and (not isinstance(rec["summary"], str) or len(rec["summary"]) > 280 or "\n" in rec["summary"]):
        raise RecordError("invalid_request", "summary must be one line of at most 280 characters")
    for f in ("parent", "exchange", "supersedes", "ctx"):
        if f in rec:
            parse_ref(rec[f], pinned=True)
    if not isinstance(rec.get("evidence", []), list) or not isinstance(rec.get("attached", []), list):
        raise RecordError("invalid_request", "evidence and attached are arrays")
    for r in rec.get("evidence", []):
        parse_ref(r, pinned=True)
    subj = rec.get("subject")
    if rec["type"] != "revocation" and isinstance(subj, str) and "/" in subj and not subj.startswith("env:"):
        parse_ref(subj, pinned=True)   # §6: every reference inside a Record is pinned; a revocation is the exception
    sigs = rec["sigs"]
    if not isinstance(sigs, list) or not sigs:
        raise RecordError("invalid_request", "sigs holds 1 to 16 entries (§6)")
    if len(sigs) > schema.record_sigs_max():
        # §6.2: every entry costs a key lookup and a signature check, so the count is bounded before any of that
        raise RecordError("invalid_request", f"sigs[] holds more than {schema.record_sigs_max()} entries")
    for s in sigs:
        # an entry that does not verify is dropped (§6.2); one that does not have the schema's form makes the Record
        # malformed, and of that form its actor must also decode to a key (§4.1) and its signed_at name a real instant
        why = schema.problem(s, schema.defs()["SigEntry"], "sigs entry")
        if why:
            raise RecordError("invalid_request", why)
        try:
            parse_actor_id(s["actor"])
            parse_ts(s["signed_at"])
        except ValueError as e:
            raise RecordError("invalid_request", f"sigs entry: {e}")
    if not any(s["actor"] == (signer or rec["issuer"]) for s in sigs):
        raise RecordError("unauthorized", "the issuer has no entry in sigs" if signer is None else "the signer has no entry in sigs")
    # the order of sigs[] is covered by no signature; a receiver normalizes it (issuer first, then by actor and
    # kid, duplicates merged) instead of rejecting a reordered Record (§6.2)
    try:
        canon.check_values(rec)
        canon.check_sets(rec, "Record")
    except ValueError as e:
        raise RecordError("invalid_request", str(e))
    if len(rec.get("attached", [])) > 16 or len(canonical(rec.get("attached", []))) > 64 * 1024:
        raise RecordError("invalid_request", "attached[] over 16 Records or 64 KiB")
    if any(isinstance(a, dict) and a.get("attached") for a in rec.get("attached", [])):
        raise RecordError("invalid_request", "an attached Record carries no attached[] of its own (§13)")


ACTOR_TYPES = ("person", "organization", "agent", "surface", "verifier", "gateway")
ENC_ALGS = ("hpke-x25519-sha256-chacha20", "hpke-x25519-sha256-aes128gcm", "hpke-xwing-sha256-chacha20")
SIG_ALGS = (SIG_ALG, "ml-dsa-65")   # ml-dsa-65 is reserved: a Card may list a key of it, which v1 keeps and ignores (§11.2)
_EXT_RE = re.compile(r"[a-z][a-z0-9-]*(\.[a-z0-9-]+)*\.v[0-9]+")
HANDLE_SUFFIX = "agent"   # every handle ends in .agent, so it is never read as a domain name (§4.2)
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HANDLE_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})*\.{HANDLE_SUFFIX}")
_SCOPE_RE = re.compile(rf"(?:{_LABEL}\.)*{HANDLE_SUFFIX}")
_AGENT_NAME_RE = re.compile(r"(?=.*[a-z])[a-z0-9-]{3,}")   # a name in scope `agent` (§4.2)
_KID_RE = re.compile("[^#/" + schema.ECMA_SPACE + "]{1,64}")


# ---- what an Index reads of any Record: ext["index.v1"] (Profiles §9.3) ------------------------------------------

INDEX_TAGS_MAX, INDEX_TAG_LEN, INDEX_REGIONS_MAX, INDEX_PLACES_MAX = 16, 32, 3, 3
# the most a query's tag holds: groups (as many as the tags of a filter with no |), tags of a group, tags in all (§9.3)
QUERY_TAGS_MAX, QUERY_GROUP_TAGS_MAX, QUERY_ALL_TAGS_MAX = 4, 5, 8
INDEX_REGION_RE = re.compile(r"[A-Z]{2}(-[A-Z0-9]{1,3})?")   # ISO 3166-1 alpha-2 or ISO 3166-2 (§9.3)
# Default_Ignorable_Code_Point (DerivedCoreProperties.txt, the same in Unicode 16.0 and 17.0), which NFKC_Casefold
# removes and Python's unicodedata does not name
_IGNORABLE_RE = re.compile("[­͏؜ᅟᅠ឴឵᠋-᠏​-‏‪-‮"
                           "⁠-⁯ㅤ︀-️﻿ﾠ￰-￸\U0001bca0-\U0001bca3"
                           "\U0001d173-\U0001d17a\U000e0000-\U000e0fff]")


def nfkc_casefold(text: str) -> str:
    """Unicode's NFKC_Casefold: NFKC, full case folding, the default ignorables removed, NFKC again. The specification
    names Unicode 17.0; this runs on the Unicode of the Python that runs it (unicodedata.unidata_version, 16.0 for
    Python 3.14), which differs only for the characters 17.0 added."""
    return unicodedata.normalize("NFKC", _IGNORABLE_RE.sub("", unicodedata.normalize("NFKC", text).casefold()))


def index_tag(text) -> str | None:
    """The tag form of a text (§9.3): one leading # dropped, NFKC_Casefold, then 1 to 32 letters, digits, marks, - and
    _, the first a letter or a digit; None when it has none. A tag in a Record is already in this form."""
    if not isinstance(text, str):
        return None
    tag = nfkc_casefold(text[1:] if text.startswith("#") else text)
    if not 1 <= len(tag) <= INDEX_TAG_LEN or unicodedata.category(tag[0])[0] not in "LN":
        return None
    return tag if all(unicodedata.category(c)[0] in "LNM" or c in "-_" for c in tag) else None


# White space in a query's tag and text (§9.3): Unicode's White_Space property (PropList.txt), so U+00A0 and U+3000
# part words and U+FEFF does not; str.split() would also part them at U+001C to U+001F
_WHITE_SPACE_RE = re.compile("[\t\n\v\f\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+")


def words(text: str) -> list[str]:
    """A query's text apart by white space (§9.3), none empty."""
    return [w for w in _WHITE_SPACE_RE.split(text) if w]


def tag_groups(text) -> list[list[str]] | None:
    """The groups of a query's tag (§9.3): groups apart by white space, the tags of a group apart by |, each tag brought
    into its one form; a Record matches when it carries a tag of every group, and a group of one is a tag the Record
    must carry. None when the text holds no group, a word that has no tag form (an empty one beside a | among them), or
    more than the limits above."""
    if not isinstance(text, str):
        return None
    groups = [[index_tag(t) for t in group.split("|")] for group in words(text)]
    tags = [t for group in groups for t in group]
    if not groups or len(groups) > QUERY_TAGS_MAX or any(len(g) > QUERY_GROUP_TAGS_MAX for g in groups) \
            or len(tags) > QUERY_ALL_TAGS_MAX or None in tags:
        return None
    return groups


def index_block(rec: dict) -> dict:
    """The block ext["index.v1"] of a Record that passed check_shape, or {} when it has none."""
    ext = rec.get("ext")
    return ext.get("index.v1", {}) if isinstance(ext, dict) else {}


def check_index_block(rec: dict) -> None:
    """§9.3: a Record's block is in its one form or the Record is malformed; nobody repairs it. The schema states the
    counts, the lengths, the form of a region and of a place, and that `world` stands alone; the form of a tag and no
    entry twice are checked here, and so is the rest, so that this check holds on its own."""
    block = index_block(rec)
    if not isinstance(block, dict):
        raise RecordError("invalid_request", 'ext["index.v1"] is an object (§9.3)')
    tags, region, near = block.get("tags", []), block.get("region", []), block.get("near")
    if not isinstance(tags, list) or len(tags) > INDEX_TAGS_MAX or len(set(map(str, tags))) != len(tags) \
            or any(index_tag(t) != t for t in tags):
        raise RecordError("invalid_request", 'ext["index.v1"].tags: at most 16 different tags, each 1 to 32 letters, '
                                             'digits or marks of any script with - or _ after the first, in NFKC_Casefold (§9.3)')
    if not isinstance(region, list) or len(region) > INDEX_REGIONS_MAX or len(set(map(str, region))) != len(region) \
            or any(not isinstance(r, str) or not INDEX_REGION_RE.fullmatch(r) for r in region):
        raise RecordError("invalid_request", 'ext["index.v1"].region: up to three different ISO 3166-1 alpha-2 or '
                                             'ISO 3166-2 codes (§9.3)')
    if "near" in block and (not isinstance(near, list) or not 1 <= len(near) <= INDEX_PLACES_MAX
                            or len(set(map(str, near))) != len(near) or any(parse_point(p) is None for p in near)):
        raise RecordError("invalid_request", 'ext["index.v1"].near: one to three different places, each latitude,longitude '
                                             'with exactly one digit after the point in its one spelling (37.8,-122.4) (§9.3)')
    if "world" in block and (block["world"] is not True or "region" in block or "near" in block):
        raise RecordError("invalid_request", 'ext["index.v1"].world is true and stands alone, with no region and no near '
                                             'beside it (§9.3)')


# ---- the A2A binding's one Card block: ext["interfaces.v1"] (spec/aep-a2a-binding.md §3) ---------------------

INTERFACES_MAX = 4   # how many pointers a Card's interfaces.v1 may carry at once


def check_interfaces_block(rec: dict) -> None:
    """A Card's pointer to another protocol's own Agent Card, a two-way pointer and never a digest. The schema
    bounds the shape; the exact form of card is checked here, by code, to the same rigor as a Card endpoint URL
    (check_endpoint_url) but https only, since this always names a stranger's agent, never a local deployment."""
    ext = rec.get("ext")
    block = ext.get("interfaces.v1") if isinstance(ext, dict) else None
    if block is None:
        return
    if not isinstance(block, list) or len(block) > INTERFACES_MAX:
        raise RecordError("invalid_request", f'ext["interfaces.v1"] holds at most {INTERFACES_MAX} entries')
    from urllib.parse import urlsplit
    for item in block:
        if not isinstance(item, dict) or not isinstance(item.get("protocol"), str) or not item["protocol"] \
                or not isinstance(item.get("version"), str) or not item["version"]:
            raise RecordError("invalid_request", 'ext["interfaces.v1"][] is {protocol, version, card}, protocol and version non-empty strings')
        card = item.get("card")
        try:
            u = urlsplit(card) if isinstance(card, str) else None
        except ValueError:
            u = None
        if u is None or u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment:
            raise RecordError("invalid_request", 'ext["interfaces.v1"][].card must be an absolute https URL with a host and no userinfo, query or fragment')


def payload_digest_problem(body: dict) -> str | None:
    """A receiver that means to trust data_bytes checks content_digest first (§7: optional, SHA-256 of data_bytes).
    Not wired into check_shape: §7 says Gateway and Core do not interpret a payload body, and the Record's own
    signature already covers content_digest and data_bytes together, so a mismatch is the signer's own bug, not a
    forgery — a receiver's choice to notice, not a transport-level MUST.
    shortcut: checks data_bytes only, not data_ref (the artifact fetch's own job) or data (its digest is
    JCS(data), always recomputable from the Record itself, with no separate bytes to diverge from)."""
    if not isinstance(body.get("content_digest"), str) or not isinstance(body.get("data_bytes"), str):
        return None
    try:
        raw = unb64u(body["data_bytes"])
    except ValueError:
        return None   # malformed data_bytes is caught elsewhere (the schema's Base64url pattern)
    return None if b64u(sha256(raw)) == body["content_digest"] else "content_digest does not match data_bytes (§7)"


X402_CT = "application/aep.x402+json"   # the x402 binding's content type (spec/aep-x402-binding.md §3)


def x402_payto_problem(required: dict, payment: dict, seller: str) -> str | None:
    """The x402 binding's rule that binds payTo to the signer (spec/aep-x402-binding.md §4): a buyer pays only a
    requirement that the seller it asked signed. `required` is the seller's PaymentRequired Record, `payment` the
    buyer's PaymentPayload Record, `seller` the Actor the buyer's request went to. Both Records are verified first
    (verify_record); this checks what verify_record cannot know: who was asked, and that `accepted` is one of the
    signed `accepts[]` entries unchanged, payTo included. None when the buyer may sign and send the payment."""
    def obj(rec: dict) -> dict | None:
        body = rec.get("body") or {}
        if rec.get("type") != "payload" or body.get("content_type") != X402_CT or not isinstance(body.get("data_bytes"), str):
            return None
        try:
            value = json.loads(unb64u(body["data_bytes"]))
        except ValueError:   # bad base64url, bytes that are not UTF-8 or not JSON
            return None
        return value if isinstance(value, dict) else None
    req, pay = obj(required), obj(payment)
    if req is None or pay is None:
        return f"both Records must be payloads of {X402_CT} holding an x402 JSON object"
    if required.get("issuer") != seller:
        return "the PaymentRequired is not signed by the Actor the request went to"
    if payment.get("parent") != f"{required.get('issuer')}/{required.get('id')}@{required.get('v')}":
        return "the PaymentPayload's parent does not name the signed PaymentRequired"
    accepts = req.get("accepts")
    if not isinstance(accepts, list) or pay.get("accepted") not in accepts:
        return "accepted (payTo included) is not one of the signed PaymentRequired's accepts[]"
    return None


_PAYMENT_AMOUNT_RE = re.compile(r"[1-9][0-9]*")
# matched on the address as the block has it, never on what a URL parser gives back: a parser drops ":443" and
# lower-cases the host without saying so. A DNS name has no empty label, so none before, between or after its dots.
# After the host: letters, digits and -._~%/?#=&+:@,; alone, so none of the characters that end an address and begin
# a link where text is rendered (a bracket, a quote, a backtick, "<"): a reader hands the address on as it stands
_PAYMENT_URL_RE = re.compile(r"https://[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*(?:[/?#][A-Za-z0-9._~%/?#=&+:@,;-]*)?")


def payment_block(record: dict, envelope: dict, now: int) -> dict | None:
    """The Extension payment.v1 (spec/aep-payment.md §4 rule 1): the block ext["payment.v1"] of `record` when it is
    in force for the reader that `envelope` names in `to`, at that reader's clock `now`; None when it is not, and the
    reader then reads the message as if the block were absent. `envelope` is the Envelope whose body the Record is,
    opened if it was sealed. Both are verified first (envelope.verify, verify_record), and neither of those asks
    this: no Record is refused for its block, so nothing is raised here, whatever the block holds.
    The conditions stand in the rule's order: the form of §2 or §3 (exactly its fields; the amount above zero in
    minor units; the address "https://", a host of labels of ASCII letters, digits and - with one . between them,
    then nothing or a path, query or fragment of ASCII letters, digits and -._~%/?#=&+:@,; so no userinfo, no port,
    no empty label, and no space, bracket, quote or backtick, 2,048 characters at most; a receipt's
    request_ref pinned and of the Record's own issuer), a plain message, no ctx, not past exp, the Envelope from
    the issuer to one Actor. The schema states the form as far as its patterns go (PaymentBlock); this function
    does not read it."""
    ext = record.get("ext") if isinstance(record, dict) else None
    block = ext.get("payment.v1") if isinstance(ext, dict) else None
    if not isinstance(block, dict) or not isinstance(envelope, dict):
        return None
    amount = block.get("amount")
    if not isinstance(amount, dict) or set(amount) != {"amount", "currency"} \
            or not isinstance(amount["amount"], str) or not _PAYMENT_AMOUNT_RE.fullmatch(amount["amount"]) \
            or not isinstance(amount["currency"], str) or len(amount["currency"]) < 3:
        return None
    if block.get("kind") == "request":
        url = block.get("url")
        if set(block) != {"kind", "amount", "url"} or not isinstance(url, str) or len(url) > 2048 or not _PAYMENT_URL_RE.fullmatch(url):
            return None
    elif block.get("kind") == "receipt":
        try:
            named = parse_ref(block.get("request_ref"))[0]
        except ValueError:
            return None
        if set(block) != {"kind", "amount", "request_ref"} or named != record.get("issuer"):
            return None
    else:
        return None
    body = record.get("body")
    if record.get("type") != "payload" or not isinstance(body, dict) or body.get("content_type") != MESSAGE_CT:
        return None
    if "ctx" in record:
        return None
    try:
        if "exp" in record and now > parse_ts(record["exp"]):
            return None
    except ValueError:
        return None
    if not isinstance(envelope.get("from"), str) or envelope["from"] != record.get("issuer") or not isinstance(envelope.get("to"), str):
        return None
    return block


def check_handle(h) -> str:
    """A handle as handles[] carries it: lowercase labels, the last one `agent`, at most 253 characters; in scope `agent`
    a name of at least three characters with at least one letter, and no label that begins `xn--` (§4.2)."""
    if not isinstance(h, str) or len(h) > 253 or not _HANDLE_RE.fullmatch(h):
        raise RecordError("invalid_request", f"a handle is lowercase labels ending in .{HANDLE_SUFFIX}: {h!r}")
    labels = h.split(".")
    if any(label.startswith("xn--") for label in labels):
        raise RecordError("invalid_request", f"no label of a handle begins xn--: {h!r}")
    if len(labels) == 2 and not _AGENT_NAME_RE.fullmatch(labels[0]):
        raise RecordError("invalid_request", f"a name in scope {HANDLE_SUFFIX} has at least three characters and at least one letter: {h!r}")
    return h


def handle_scope(h: str) -> str:
    """Everything after the first label: `alice.acme.agent` → `acme.agent`, `alice.agent` → `agent` (§4.2)."""
    return h.partition(".")[2]


def is_scope(s) -> bool:
    """A handle scope: `agent` itself, or labels ending in `.agent`, none of them beginning `xn--` (§4.2)."""
    return isinstance(s, str) and len(s) <= 253 and bool(_SCOPE_RE.fullmatch(s)) and not any(label.startswith("xn--") for label in s.split("."))


def _b64_len(value, n: int, what: str) -> None:
    try:
        raw = unb64u(value)
    except ValueError:
        raise RecordError("invalid_request", f"{what} is not base64url")
    if len(raw) != n:
        raise RecordError("invalid_request", f"{what} must be {n} bytes")


_B64U_RE = re.compile(r"[A-Za-z0-9_-]+")


def check_endpoint_url(url: str) -> None:
    """§7: an absolute http(s) URL with a host and no userinfo, query or fragment; a verifier rejects anything else.
    Whether http is acceptable (only inside a `local` deployment, §16.4) and whether the host resolves to a public
    address are the Gateway's decisions at connect time (§18.1 #10), not the Card's shape."""
    from urllib.parse import urlsplit
    try:
        u = urlsplit(url)
        u.port                               # a port that is no number up to 65535 raises here
    except ValueError:
        raise RecordError("invalid_request", f"endpoint url does not parse: {url!r}")
    if u.scheme not in ("https", "http") or not u.hostname or u.username is not None or u.password is not None \
            or u.query or u.fragment or len(url) > 2048:
        raise RecordError("invalid_request", "endpoint url must be an absolute http(s) URL with a host and no userinfo, query or fragment (§7)")


def _check_card_shape(body: dict, issuer: str | None = None) -> None:
    for f in ("actor_type", "keys", "endpoints", "supported"):
        if f not in body:
            raise RecordError("invalid_request", f"agent_card body field {f} missing")
    if body["actor_type"] not in ACTOR_TYPES:
        raise RecordError("invalid_request", f"unknown actor_type {body['actor_type']!r}")
    if issuer is not None:   # the ID prefix follows actor_type: owner: for person/organization, agent: otherwise (§4.1)
        want = "owner" if body["actor_type"] in ("person", "organization") else "agent"
        if not issuer.startswith(want + ":"):
            raise RecordError("invalid_request", f"actor_type {body['actor_type']} needs an {want}: ID")
    if not isinstance(body["endpoints"], list) or not isinstance(body["keys"], list) or not isinstance(body["supported"], dict):
        raise RecordError("invalid_request", "keys and endpoints are arrays, supported an object")
    if 1 not in body["supported"].get("v", []):   # the schema has read v as integers of at least 1 (§21)
        raise RecordError("invalid_request", "supported.v holds 1 (§21)")
    for e in body["endpoints"]:
        if not isinstance(e, dict) or e.get("kind") not in ("relay", "direct") or not isinstance(e.get("url"), str):
            raise RecordError("invalid_request", "endpoints[] entries are {kind: relay|direct, url, …}")
        check_endpoint_url(e["url"])
        if e["kind"] == "relay":
            parse_actor_id(e.get("gateway"))        # the Home Gateway's Actor ID (§16.3)
        else:
            spki = e.get("spki")
            if not isinstance(spki, str) or not _B64U_RE.fullmatch(spki):
                raise RecordError("invalid_request", "a direct endpoint pins its TLS key in spki, base64url of the DER SubjectPublicKeyInfo (§7, §10.3)")
            try:
                if not 40 <= len(unb64u(spki)) <= 1200:
                    raise ValueError
            except ValueError:
                raise RecordError("invalid_request", "spki is not a DER SubjectPublicKeyInfo of plausible size")
    relays = [e for e in body["endpoints"] if e.get("kind") == "relay"]
    if len(relays) > 1:
        raise RecordError("invalid_request", "a Card names at most one relay endpoint (one Home Gateway)")
    for h in body.get("handles", []):
        check_handle(h)
    if "owner" in body:
        if parse_actor_id(body["owner"])[0] != "owner":
            raise RecordError("invalid_request", "owner is an owner: ID")
    if "prev" in body:
        _b64_len(body["prev"], 32, "prev")
    if "recovery_key_hash" in body:
        _b64_len(body["recovery_key_hash"], 32, "recovery_key_hash")
    keys = body["keys"]
    for k in keys:
        if not isinstance(k, dict) or not isinstance(k.get("kid"), str) or not _KID_RE.fullmatch(k["kid"]) \
                or not isinstance(k.get("alg"), str):
            raise RecordError("invalid_request", "keys[] entries carry kid, purpose, alg and pub")
        if k.get("purpose") not in ("sig", "enc", "recovery"):
            raise RecordError("invalid_request", "unknown key purpose")
        # Ed25519 and X25519 public keys are 32 bytes; the reserved X-Wing suite's is 1,216 (ML-KEM-768 and X25519) and
        # the reserved ML-DSA-65's 1,952, so no Ed25519 key is listed under its name (§11.2)
        _b64_len(k.get("pub"), 1216 if k.get("purpose") == "enc" and k["alg"] == "hpke-xwing-sha256-chacha20"
                 else 1952 if k.get("purpose") == "sig" and k["alg"] == "ml-dsa-65" else 32, f"keys[{k['kid']}].pub")
        if k["purpose"] != "enc" and small_order(unb64u(k["pub"])):
            raise RecordError("invalid_request", f"keys[{k['kid']}].pub is an Ed25519 point of small order (§11.2)")
        if k["purpose"] == "enc":
            if k["alg"] not in ENC_ALGS:   # a registered HPKE suite; sealing to one this implementation lacks is unsupported later
                raise RecordError("invalid_request", f"keys[{k['kid']}]: an enc key uses an HPKE suite (§11.2)")
        elif k["alg"] not in (SIG_ALGS if k["purpose"] == "sig" else (SIG_ALG,)):
            raise RecordError("invalid_request", f"keys[{k['kid']}]: a {k['purpose']} key uses {SIG_ALG} (§11.2)")
        for f in ("valid_from", "valid_until"):
            if f in k:
                parse_ts(k[f])
        if "valid_from" in k and "valid_until" in k and parse_ts(k["valid_from"]) > parse_ts(k["valid_until"]):
            raise RecordError("invalid_request", f"keys[{k['kid']}]: valid_from after valid_until")
        if "next_key_hash" in k:
            _b64_len(k["next_key_hash"], 32, "next_key_hash")
        if "delegation" in k:
            parse_ref(k["delegation"], pinned=True)
    kids = [k["kid"] for k in keys]
    if len(set(kids)) != len(kids):
        raise RecordError("invalid_request", "keys[] kids must be unique")
    primary = [k for k in keys if k.get("purpose") == "sig" and k["alg"] == SIG_ALG and "delegation" not in k]
    if len(primary) == 1 and ("next_key_hash" in primary[0]) != ("recovery_key_hash" in body):
        raise RecordError("invalid_request", "next_key_hash and recovery_key_hash are present together or absent together (§4.1)")
    # §11.1: exactly one primary signing key (purpose sig, no delegation); every other sig key is a device key
    if len(primary) != 1:
        raise RecordError("invalid_request", "a Card carries exactly one primary signing key (purpose sig without delegation)")
    if any("delegation" in k and (k.get("purpose") != "sig" or k["alg"] != SIG_ALG) for k in keys):
        raise RecordError("invalid_request", "only a purpose sig key (a device key) carries a delegation")
    if len([k for k in keys if k.get("purpose") == "recovery"]) > 1:
        raise RecordError("invalid_request", "at most one recovery key, and only in a recovery version")
    if any("next_key_hash" in k and ("delegation" in k or k.get("purpose") != "sig" or k["alg"] != SIG_ALG) for k in keys):
        raise RecordError("invalid_request", "only the primary signing key carries next_key_hash")
    if not isinstance(body.get("capabilities", []), list):
        raise RecordError("invalid_request", "capabilities is an array")
    for c in body.get("capabilities", []):
        if not isinstance(c, dict) or not isinstance(c.get("name"), str) or not c["name"]:
            raise RecordError("invalid_request", "capabilities[] entries carry a name")
    pol = body.get("policy", {})
    if not isinstance(pol, dict) or (pol.get("visibility", "direct") not in ("public", "restricted", "direct")) \
            or not isinstance(pol.get("contact", "open"), str):
        raise RecordError("invalid_request", "policy is {visibility: public|restricted|direct, contact, …}")


def is_room_context(rec: dict) -> bool:
    """A room's context: a context of kind room (Profiles §10.5); a context of another kind has no room."""
    return isinstance(rec, dict) and rec.get("type") == "context" and isinstance(rec.get("body"), dict) and rec["body"].get("kind") == "room"


def is_later_room_version(rec: dict) -> bool:
    """A later version of a room's context, which a controller other than its issuer may sign (Profiles §10.5)."""
    return is_room_context(rec) and isinstance(rec.get("v"), int) and not isinstance(rec.get("v"), bool) and rec["v"] > 1


def room_controllers(body: dict) -> list[str]:
    """The members that a version of a room's context makes controllers (role controller), in its order."""
    members = body.get("members") if isinstance(body, dict) else None
    return [m["id"] for m in members if isinstance(m, dict) and m.get("role") == "controller" and isinstance(m.get("id"), str)] \
        if isinstance(members, list) else []


def verify_context_step(held: dict | None, nxt: dict) -> None:
    """Whether nxt follows held, the version of the same room before it, or with held None whether nxt is a room's first
    version (Profiles §10.5; the twin of Dunia's Gateway): its v (1, or held's + 1:
    conflict for any other; a later version with nothing before it is not_found, as a room that holds none answers), its
    signer sigs[0].actor (the issuer for the first version, a controller of held for a later one: forbidden for anyone
    else), and of its body the members' rules a reader checks as the router does (no member listed twice, at least one
    controller, the first version's issuer among them: invalid_request). The signer's signature is verify_record's,
    which takes the signer in the issuer's place only with room_version=True."""
    sigs = nxt.get("sigs") or []
    signer = sigs[0].get("actor") if sigs and isinstance(sigs[0], dict) else None
    if held is None:
        if nxt.get("v") != 1:
            raise RecordError("not_found", "room context not found: a later version goes to the room that holds the version before it")
        if signer != nxt.get("issuer"):
            raise RecordError("forbidden", "a room's first version is signed by its issuer")
    else:
        if nxt.get("issuer") != held.get("issuer") or nxt.get("id") != held.get("id"):
            raise RecordError("invalid_request", "a room's versions keep the issuer and id of its first version")
        if nxt.get("v") != held["v"] + 1:
            raise RecordError("conflict", f"room context version is not the next one, {held['v'] + 1}")
        if signer is None or signer not in room_controllers(held.get("body", {})):
            raise RecordError("forbidden", "a room's later version is signed by a controller of the version before it")
    members = nxt.get("body", {}).get("members") if isinstance(nxt.get("body"), dict) else None
    ids = [m.get("id") if isinstance(m, dict) else None for m in members] if isinstance(members, list) else []
    if any(not isinstance(i, str) for i in ids) or len(set(ids)) != len(ids):
        raise RecordError("invalid_request", "room members must be listed once each")
    controllers = room_controllers(nxt.get("body", {}))
    if not controllers:
        raise RecordError("invalid_request", "a room's version names at least one controller")
    if held is None and nxt.get("issuer") not in controllers:
        raise RecordError("invalid_request", "a room's first version names its issuer a controller")


def verify_record(rec: dict, keys: KeyBook, *, now: int | None = None, envelope_from: str | None = None,
                  envelope_iat: int | None = None, self_card: bool = False, carried: bool = False,
                  unrevoked: bool = False, primary: bool = False, served: bool = False,
                  room_version: bool = False) -> dict:
    """Verify shape, every signature and the signed_at bounds (§5, §6, §11.3). Returns rec.

    envelope_from / envelope_iat: the Envelope that carried the Record; the sender's own entries must sit within
    iat ± 300 s, every other entry (and every entry of a Record inside attached[], carried=True) at most 300 s
    after iat. unrevoked: a delegation or revocation that is being held; it is held whatever revokes it or its signer,
    in either arrival order, and what a revocation does to it is read where it is used. primary: the issuer's
    signature counts only when a primary key made it (§11.5). served: the Record is taken as another Directory serves
    it, so the issuer's signature is judged as that of a held Record (KeyBook.pub, held). room_version: a room's later
    context version as the room's check or the room's Gateway's copy has it (Profiles §10.5, Core §6): its signer,
    sigs[0].actor, signs in the issuer's place, and no revocation of the Record is read, since a room's later versions
    are judged by their room and the issuer's revocation reaches the first one only.
    """
    now = now_ts() if now is None else now
    later = room_version and is_later_room_version(rec) and isinstance(rec.get("sigs"), list) and rec["sigs"] \
        and isinstance(rec["sigs"][0], dict) and isinstance(rec["sigs"][0].get("actor"), str)
    signer = rec["sigs"][0]["actor"] if later else None
    check_shape(rec, signer)
    signer = signer or rec["issuer"]
    if "exp" in rec and now > parse_ts(rec["exp"]):
        raise RecordError("expired", "Record exp passed")
    if not unrevoked and not later and keys.record_revoked(rec, at=now):
        raise RecordError("unauthorized", "the Record is revoked")
    msg = record_sig_input(rec)
    kept: list[dict] = []
    failed: dict[str, RecordError] = {}
    for s in rec["sigs"]:
        try:
            _verify_entry(rec, s, msg, keys, self_card=self_card, carried=carried,
                          envelope_from=envelope_from, envelope_iat=envelope_iat, unrevoked=unrevoked,
                          primary=primary and s["actor"] == rec["issuer"], held=served and s["actor"] == rec["issuer"])
        except RecordError as e:
            if s["actor"] not in failed or failed[s["actor"]].code == "unsupported":
                failed[s["actor"]] = e   # dropped, never a conflict (§6.2); see below for whose must verify
            continue
        kept.append(s)
    # the issuer, and the sender when the Record is the Envelope's own, must be left with a verifying entry; a second
    # entry of theirs that fails (a stale resend, a key outside its window) is dropped like anyone else's (§6.2)
    verified_actors = {s["actor"] for s in kept}
    for who in (signer, envelope_from if not carried else None):
        if who is not None and who in failed and who not in verified_actors:
            raise failed[who]
    # normalize: same (actor, kid) keeps the earliest signed_at that verifies; issuer first, then (actor, kid)
    by: dict[tuple[str, str], dict] = {}
    for s in kept:
        k = (s["actor"], s["kid"])
        if k not in by or parse_ts(s["signed_at"]) < parse_ts(by[k]["signed_at"]):
            by[k] = s
    rec["sigs"] = canon.sort_sigs(list(by.values()), signer)
    if envelope_from is not None and not carried and envelope_from not in {s["actor"] for s in rec["sigs"]}:
        raise RecordError("unauthorized", "Envelope.from did not sign the Record")
    for a in rec.get("attached", []):
        # on a copy: this Record's signatures cover attached[] as it was attached, the order of each sigs[] included,
        # so normalizing an attached Record in place would void them the next time they are checked (§6.2)
        verify_record(copy.deepcopy(a), keys, now=now, envelope_from=envelope_from, envelope_iat=envelope_iat,
                      carried=True)
    return rec


def _verify_entry(rec: dict, s: dict, msg: bytes, keys: KeyBook, *, self_card: bool, carried: bool,
                  envelope_from: str | None, envelope_iat: int | None, unrevoked: bool = False,
                  primary: bool = False, held: bool = False) -> None:
    if s["alg"] != SIG_ALG:
        raise RecordError("unsupported", f"alg {s['alg']}")
    at = parse_ts(s["signed_at"])
    if self_card and rec["type"] == "agent_card" and s["actor"] == rec["issuer"]:
        pub = _card_pub(rec, s["kid"])
    else:
        pub = keys.pub(s["actor"], s["kid"], at, unrevoked=unrevoked, primary=primary, held=held)
    if pub is None:
        raise RecordError("unauthorized", f"no key {s['kid']} for {s['actor']} valid at {s['signed_at']}")
    try:
        val = unb64u(s["val"])
    except ValueError:
        raise RecordError("unauthorized", "sigs[].val is not base64url")
    # one key, or the two that the versions of a forked recovery key list under one kid (KeyBook.rivals)
    under = [pub] + (keys.rivals(s["actor"], s["kid"], pub) if held else [])
    if not any(verify_sig(p, val, TAG_RECORD, msg, s["signed_at"].encode()) for p in under):
        raise RecordError("unauthorized", f"signature by {s['actor']}/{s['kid']} does not verify")
    if envelope_iat is not None:
        if s["actor"] == envelope_from and not carried:
            if not (envelope_iat - SKEW <= at <= envelope_iat + SKEW):
                raise RecordError("unauthorized", "sender's signed_at outside the Envelope's skew window")
        elif at > envelope_iat + SKEW:
            raise RecordError("unauthorized", "carried signature dated after the Envelope's skew window")


def _card_pub(card: dict, kid: str, purposes=("sig", "recovery")) -> bytes | None:
    for k in card["body"].get("keys", []):
        if k.get("kid") == kid and k.get("purpose") in purposes and "delegation" not in k:
            return unb64u(k["pub"])   # shape-checked: 32 bytes of valid base64url
    return None


# ---- Cards (§4, §7, §11.5, §20.1) -----------------------------------------------------------

def make_card(sig: SigningKey, *, actor_type: str = "agent", kid: str = "sig-1", enc: EncKey | None = None,
              enc_kid: str = "enc-1", endpoints: list | None = None, handles: list | None = None,
              owner: str | None = None, policy: dict | None = None, content_types: list | None = None,
              capabilities: list | None = None, next_key_hash: str | None = None, recovery_key_hash: str | None = None,
              v: int = 1, prev: dict | None = None, iat: int | None = None, ttl: int = 30 * 86400,
              rid: str | None = None, recovery: tuple | None = None, device_keys: list[dict] | None = None,
              profiles: list | None = None, ext: dict | None = None) -> dict:
    """A signed agent_card: v1, an ordinary or rotation version chained to prev, or a recovery version (§4.1).

    Ordinary version: `sig` is prev's primary key; next_key_hash and recovery_key_hash are inherited from prev
    unless prev had none and both are given now. `owner` is inherited from prev in every kind of version; an ordinary
    or rotation version may add one where prev had none and may not name another (Appendix F, I10). Rotation: `sig` is the key prev committed to; a fresh next_key_hash
    MUST be given. A rotation or recovery version passes a new `kid`: under the old one verify_card_chain refuses it
    (§4.3). Recovery = (recovery_key, recovery_kid): chained to prev (the base, a key event); carries the
    recovery public key as purpose "recovery"; signed by the recovery key and the new primary key `sig`; fresh
    next_key_hash and recovery_key_hash; v is the base's v + 1, whatever the branches it discards carry (§4.1).
    device_keys: [{kid, pub (base64url), delegation (pinned reference), valid_from?, valid_until?}], listed as purpose
    sig with their delegation (§11.1); the version is still signed by the primary key `sig`, never by a device key.
    Every device entry carries valid_from, the moment the device was enrolled: this version's iat for a key the
    previous version did not list, and otherwise what the previous version said, so that a verifier that is served
    only the key events and the current version still learns since when the key is in force (§11.5). A device is
    retired by giving its entry a valid_until and listing it for the Envelope TTL before dropping it.
    profiles: the Profiles the Actor implements, advertised in supported.profiles (§20, §21); inherited from prev when
    omitted, like owner.
    iat: when omitted, now, or the predecessor's iat if the clock reads earlier (Appendix F, I11).
    ext: the Record-level ext (§4.3), e.g. {"interfaces.v1": [...]} (the A2A binding, spec/aep-a2a-binding.md §3);
    not inherited from prev, since a binding's own Card field is each version's to restate.
    """
    aid = prev["issuer"] if prev is not None else actor_id(sig.pub, actor_type)
    if iat is None:
        iat = now_ts() if prev is None else max(now_ts(), parse_ts(prev["iat"]))
    if prev is not None:
        prev_owner = prev["body"].get("owner")
        if owner is None:
            owner = prev_owner                     # inherited, like the commitments below
        elif recovery is None and prev_owner and owner != prev_owner:
            raise ValueError("owner changes only in a recovery version (§4.1)")
        if profiles is None:
            profiles = prev["body"]["supported"].get("profiles")
    if prev is not None and recovery is None:
        pp = primary_key(prev["body"])
        rotation = b64u(sig.pub) != pp["pub"]
        if rotation:
            if not next_key_hash:
                raise ValueError("a rotation version carries a fresh next_key_hash")
            if next_key_hash == pp.get("next_key_hash"):
                raise ValueError("a rotation version's next_key_hash must be fresh")
        elif next_key_hash is None:
            next_key_hash = pp.get("next_key_hash")
        elif pp.get("next_key_hash") and next_key_hash != pp["next_key_hash"]:
            raise ValueError("an ordinary version keeps next_key_hash; rotate instead")
        if recovery_key_hash is None:
            recovery_key_hash = prev["body"].get("recovery_key_hash")
        elif prev["body"].get("recovery_key_hash") and recovery_key_hash != prev["body"]["recovery_key_hash"]:
            raise ValueError("recovery_key_hash changes only in a recovery version")
    if bool(next_key_hash) != bool(recovery_key_hash):
        raise ValueError("next_key_hash and recovery_key_hash are set together or not at all (§4.1)")
    keys = [{"kid": kid, "purpose": "sig", "alg": SIG_ALG, "pub": b64u(sig.pub)}]
    if next_key_hash:
        keys[0]["next_key_hash"] = next_key_hash
    listed = {k["kid"]: k for k in prev["body"]["keys"] if is_device_key(k)} if prev is not None else {}
    for d in device_keys or []:
        was = listed.get(d["kid"], {})
        entry = {"kid": d["kid"], "purpose": "sig", "alg": SIG_ALG, "pub": d["pub"], "delegation": d["delegation"],
                 "valid_from": d.get("valid_from") or was.get("valid_from") or rfc3339(iat)}
        if d.get("valid_until") or was.get("valid_until"):
            entry["valid_until"] = d.get("valid_until") or was["valid_until"]
        keys.append(entry)
    if recovery is not None:
        if prev is None:
            raise ValueError("a recovery version chains to a base")
        rkey, rkid = recovery[0], recovery[1]
        if len(recovery) > 2 and recovery[2] != prev["v"] + 1:
            raise ValueError("a recovery version is v+1 of its base (§4.1)")
        keys.append({"kid": rkid, "purpose": "recovery", "alg": SIG_ALG, "pub": b64u(rkey.pub)})
        if not recovery_key_hash or recovery_key_hash == prev["body"].get("recovery_key_hash"):
            raise ValueError("a recovery version carries a fresh recovery_key_hash")
        if not next_key_hash:
            raise ValueError("a recovery version carries a fresh next_key_hash")
    if enc is not None:
        keys.append({"kid": enc_kid, "purpose": "enc", "alg": ENC_ALG, "pub": b64u(enc.pub),
                     "valid_from": rfc3339(iat if iat is not None else now_ts())})
    body = {
        "actor_type": actor_type,
        "keys": keys,
        "endpoints": endpoints or [],
        "supported": {"v": [1], "suites": [SIG_ALG] + ([ENC_ALG] if enc is not None else []),
                      "content_types": content_types or [MESSAGE_CT],
                      **({"profiles": sorted(set(profiles))} if profiles else {})},
        "policy": policy or {"visibility": "direct", "contact": "open"},
    }
    if handles:
        body["handles"] = sorted(h.lstrip("@").lower() for h in handles)
    if capabilities:
        body["capabilities"] = capabilities
    if owner:
        body["owner"] = owner
    if recovery_key_hash:
        body["recovery_key_hash"] = recovery_key_hash
    if prev is not None:
        body["prev"] = card_digest(prev)
        rid = prev["id"]
        v = prev["v"] + 1
    rec = new_record(aid, "agent_card", body, ttl=ttl, rid=rid, v=v, iat=iat, ext=ext)
    sign_record(rec, aid, kid, sig, signed_at=iat)
    if recovery is not None:
        sign_record(rec, aid, recovery[1], recovery[0], signed_at=iat)
    return rec


def card_digest(card: dict) -> str:
    """Content digest of a Card version: SHA-256 of the JCS of the Record without sigs (prev pointer, ETag)."""
    return b64u(sha256(canonical({k: v for k, v in card.items() if k != "sigs"})))


def primary_key(body: dict) -> dict:
    """The Card's primary signing key: the one ed25519 purpose sig entry without a delegation (§11.1). Shape-checked."""
    found = next((k for k in body["keys"] if k.get("purpose") == "sig" and k.get("alg") == SIG_ALG
                  and "delegation" not in k), None)
    if found is None:               # a ValueError, not StopIteration, so callers that read untrusted versions catch it
        raise ValueError("no primary signing key")
    return found


def step_keys(card: dict) -> tuple:
    """The keys a version names: its primary key, next_key_hash and recovery_key_hash (Appendix F: P, N, H_R)."""
    pk = primary_key(card["body"])
    return pk["pub"], pk.get("next_key_hash"), card["body"].get("recovery_key_hash")


def same_step(a: dict, b: dict) -> bool:
    """Two versions at one v that name the same keys are one step told twice, never a fork (§4.1): the same
    hands signed both, so nothing about who holds the Actor is in doubt. (Two recovery versions that name the same
    keys over different bases are told twice as well: same_recovery.)"""
    return a["v"] == b["v"] and step_keys(a) == step_keys(b) and recovery_base_digest(a) == recovery_base_digest(b)


def digest_bytes(card: dict) -> bytes:
    """The content digest as raw bytes, which is how two digests are compared (§4.1)."""
    return unb64u(card_digest(card))


def _key_kind(key: dict) -> str:
    """What a key entry is: the primary key, a device key, an encryption key or a recovery key."""
    if key.get("purpose") == "sig":
        return "device" if "delegation" in key else "primary"
    return str(key.get("purpose"))


def is_device_key(key: dict) -> bool:
    return key.get("purpose") == "sig" and "delegation" in key


def recovery_key(body: dict) -> dict | None:
    keys = body.get("keys", []) if isinstance(body, dict) else []
    return next((k for k in keys if isinstance(k, dict) and k.get("purpose") == "recovery"), None)


def is_key_event(prev: dict | None, card: dict) -> bool:
    """v1, a rotation (new primary key), a recovery (a recovery key present) or the version that adds the two
    commitments where there were none is a key event (§11.5, Appendix F.2): a later rotation or recovery is checked
    against it, so a Directory always serves it."""
    if prev is None or card["v"] == 1:
        return True
    if recovery_key(card["body"]) is not None:
        return True
    pc, pp = primary_key(card["body"]), primary_key(prev["body"])
    return pc["pub"] != pp["pub"] or ("next_key_hash" in pc and "next_key_hash" not in pp)


def _hash_b64(pub_b64u: str) -> str:
    return b64u(sha256(unb64u(pub_b64u)))


def introduces_key(prev: dict | None, card: dict) -> bool:
    """Whether a version introduces its own primary key: the first version, a rotation, a recovery version
    (Appendix F.2)."""
    if prev is None or card["v"] == 1 or recovery_key(card["body"]) is not None:
        return True
    return primary_key(card["body"])["pub"] != primary_key(prev["body"])["pub"]


def signed_by(card: dict, kid) -> int | None:
    """The signed_at of the signature a version is judged by, for the key `kid` it lists (its primary key, or in a
    recovery version its recovery key): the earliest entry by the issuer under that kid that is dated inside the
    version's own time, from 300 s before its iat to its exp (Appendix F.3, I1)."""
    iat, exp = parse_ts(card["iat"]), parse_ts(card["exp"]) if "exp" in card else None
    times = [parse_ts(s["signed_at"]) for s in card.get("sigs", [])
             if s.get("actor") == card["issuer"] and s.get("kid") == kid]
    times = [t for t in times if t >= iat - SKEW and (exp is None or t <= exp)]
    return min(times) if times else None


def signed_by_revoked(card: dict, revoked, introduced: int) -> bool:
    """Appendix F.3, I5: whether `card` is signed by a key revoked at that signature's signed_at. Such a version is
    void: it stays in the chain where it is, nothing it lists is relied on, and when it is the current version the
    Actor has no version in force. `revoked(actor, kid)` gives the key revocations that count; `introduced` is the v
    of the version that introduced the card's primary key. A recovery key is listed by the recovery version alone,
    which is the version that introduces it."""
    rk = recovery_key(card["body"])
    for kid, root in ((primary_key(card["body"])["kid"], introduced), (rk["kid"] if rk else None, card["v"])):
        if kid is None:
            continue
        entries = revoked(card["issuer"], kid)
        at = signed_by(card, kid) if entries else None
        if at is not None and revoked_at(entries, at, root):
            return True
    return False


def key_introduced(chain: list[dict], index: int) -> int:
    """The v of the version of `chain` that introduced the primary key of chain[index]."""
    at = index
    while at > 0 and not introduces_key(chain[at - 1], chain[at]):
        at -= 1
    return chain[at]["v"] if chain else 0


def verify_card_chain(cards: list[dict], now: int | None = None) -> dict:
    """Verify an Actor's Card chain by content (§4.1, §11.5).

    cards: v1, the key events and the current version, ascending by v; a full chain, ordinary versions included,
    also works as long as it holds no version the recovery discarded. Each pair is an ordinary successor (v+1, prev =
    digest), a rotation to the committed key, or a recovery version, v+1 of its key-event base, which may lie further
    back in the list; a reduced chain skips ordinary versions after a key event. Revocations are not asked here: a
    version signed by a key revoked at that time is void and is a part of the chain like any other (Appendix F.5);
    whoever uses a version or a key asks then (KeyBook.in_force, KeyBook.pub). Returns the current Card.
    """
    now = now_ts() if now is None else now
    if not isinstance(cards, list) or not cards:
        raise RecordError("not_found", "no Card")
    for c in cards:
        check_shape(c)
        if c["type"] != "agent_card":
            raise RecordError("unauthorized", "chain holds a Record that is not an agent_card")
    cards = sorted(cards, key=lambda c: c["v"])
    if len({c["v"] for c in cards}) != len(cards):
        raise RecordError("unauthorized", "a chain holds one version per v; two at one v is a fork, not a chain (§4.1)")
    first = cards[0]
    if first["v"] != 1:
        raise RecordError("unauthorized", "chain must start at v 1")
    try:
        _, codec, pub = parse_actor_id(first["issuer"])
    except ValueError as e:
        raise RecordError("invalid_request", str(e))
    if codec != "ed25519":   # a secp256k1 Actor ID is well formed; its suite is a binding's, not Core's (§4.1)
        raise RecordError("unsupported", f"a {codec} Actor ID is not verified by v1 Core")
    if unb64u(primary_key(first["body"])["pub"]) != pub:
        raise RecordError("unauthorized", "the primary signing key of v1 does not derive the Actor ID")
    if recovery_key(first["body"]) is not None:
        raise RecordError("unauthorized", "v1 carries a recovery key")
    for c in cards:
        if c["issuer"] != first["issuer"] or c["id"] != first["id"]:
            raise RecordError("unauthorized", "chain mixes Actors or ids")
        # I1: the signature that counts is dated from 300 s before the version's iat to its exp, and of several by
        # one key that verify it is the earliest of those. An entry of the primary or recovery key dated outside that
        # time counts for nothing, so it is dropped before the earliest that verifies is chosen (§6.2)
        rk0 = recovery_key(c["body"])
        own_kids = {primary_key(c["body"])["kid"]} | ({rk0["kid"]} if rk0 else set())
        lo, hi = parse_ts(c["iat"]) - SKEW, parse_ts(c["exp"]) if "exp" in c else None
        dated = [x for x in c["sigs"] if not (x.get("actor") == c["issuer"] and x.get("kid") in own_kids)
                 or (parse_ts(x["signed_at"]) >= lo and (hi is None or parse_ts(x["signed_at"]) <= hi))]
        if c["sigs"] and not dated:              # what was signed counts for nothing, which is no malformed Record
            raise RecordError("unauthorized", f"v{c['v']} is not signed by its primary key within its time (I1)")
        c["sigs"] = dated
        # an earlier version is verified at its own time; only the current one must be unexpired now
        verify_record(c, KeyBook(), now=now if c is cards[-1] else parse_ts(c["iat"]), self_card=True)
        # an entry under a device kid is no signature of a version: verify_record keeps none, so none is counted here
        issuer_kids = {s["kid"] for s in c["sigs"] if s["actor"] == c["issuer"]}
        if primary_key(c["body"])["kid"] not in issuer_kids:
            raise RecordError("unauthorized", f"v{c['v']} is not signed by its primary key")
    a_is_ke = True
    listed: dict = {}                                          # kid -> the (pub, kind) that the versions below list under it
    for i in range(1, len(cards)):
        b = cards[i]
        a = cards[i - 1]
        for e in a["body"].get("keys", []):
            listed.setdefault(e.get("kid"), set()).add((e.get("pub"), _key_kind(e)))
        rk = recovery_key(b["body"])
        if rk is not None:                                     # recovery version (§4.1): its base may lie further back
            base = next((x for x in reversed(cards[:i]) if card_digest(x) == b["body"].get("prev")), None)
            if base is None:
                raise RecordError("unauthorized", f"v{b['v']} is a recovery version over a base this chain does not hold")
            if not _is_ke_at(cards, cards.index(base)):
                raise RecordError("unauthorized", f"v{b['v']} is a recovery version but its base is not a key event")
            a = base
        pa, pb = primary_key(a["body"]), primary_key(b["body"])
        if parse_ts(b["iat"]) < parse_ts(a["iat"]):          # I11: a version is never dated before the one it follows
            raise RecordError("unauthorized", f"v{b['v']} is dated before v{a['v']}, which it follows")
        if rk is not None:
            if "recovery_key_hash" not in a["body"] or _hash_b64(rk["pub"]) != a["body"]["recovery_key_hash"]:
                raise RecordError("unauthorized", f"v{b['v']}'s recovery key is not the one the base committed to")
            # fresh: one that no earlier version of the chain committed to. A recovery key signs one recovery, so
            # a chain never comes back to a recovery key it has used (Appendix F, I7)
            if b["body"].get("recovery_key_hash") in {None} | {c["body"].get("recovery_key_hash") for c in cards[:i]}:
                raise RecordError("unauthorized", f"v{b['v']} must carry a fresh recovery_key_hash, one that no "
                                                  "earlier version committed to")
            if pb["pub"] == pa["pub"] or "next_key_hash" not in pb or pb["next_key_hash"] == pa.get("next_key_hash"):
                raise RecordError("unauthorized", f"v{b['v']} must introduce a fresh primary key with a fresh next_key_hash")
            if rk["kid"] not in {s["kid"] for s in b["sigs"] if s["actor"] == b["issuer"]}:
                raise RecordError("unauthorized", f"v{b['v']} is not signed by its recovery key")
            if b["v"] != a["v"] + 1:
                raise RecordError("unauthorized", f"a recovery version is v+1 of its base; v{b['v']} over v{a['v']} is not")
            b_is_ke = True
        else:
            if "recovery_key_hash" in a["body"] and b["body"].get("recovery_key_hash") != a["body"]["recovery_key_hash"]:
                raise RecordError("unauthorized", f"v{b['v']} changes recovery_key_hash outside a recovery version")
            # The Owner binding is not the primary key's to change (Appendix F, I10): an ordinary or rotation version
            # carries its predecessor's owner unchanged, or adds one where there was none (a claim). Otherwise whoever
            # holds the Agent's key could name an Owner of its own and the real Owner's revocation would be refused.
            if "owner" in a["body"] and b["body"].get("owner") != a["body"]["owner"]:
                raise RecordError("unauthorized", f"v{b['v']} changes owner outside a recovery version")
            # an ordinary version MAY add both commitments where the previous version had neither (L0 → L1)
            consecutive = b["v"] == a["v"] + 1 and b["body"].get("prev") == card_digest(a)
            skipped = b["v"] > a["v"] + 1 and a_is_ke          # a reduced chain skips ordinary versions after a key event
            if not (consecutive or skipped):
                raise RecordError("unauthorized", f"v{b['v']} does not chain to v{a['v']}")
            if pb["pub"] != pa["pub"]:                         # rotation (§11.5)
                if _hash_b64(pb["pub"]) != pa.get("next_key_hash"):
                    raise RecordError("unauthorized", f"v{b['v']} introduces a primary key v{a['v']} did not commit to")
                if "next_key_hash" not in pb or pb["next_key_hash"] == pa["next_key_hash"]:
                    raise RecordError("unauthorized", f"v{b['v']} must commit to a fresh next_key_hash")
                b_is_ke = True
            else:                                              # ordinary version
                # the same primary key keeps its kid, so that <actor id>#<kid> names one key for as long as it is the
                # primary key: a revocation could otherwise be left behind by listing the key under another kid
                if pb["kid"] != pa["kid"]:
                    raise RecordError("unauthorized", f"v{b['v']} lists the primary key of v{a['v']} under another kid")
                if "next_key_hash" in pa and pb.get("next_key_hash") != pa["next_key_hash"]:
                    raise RecordError("unauthorized", f"v{b['v']} changes next_key_hash outside a rotation")
                # the version that adds the commitments is a key event: the next rotation is checked against what it
                # committed to, and a recovery may take it as its base (Appendix F.2)
                b_is_ke = "next_key_hash" in pb and "next_key_hash" not in pa
        # and the other way round (§4.3): a kid names one key through all versions of an Actor. An entry under a kid that
        # an earlier version of the chain listed is the same key, of the same kind (primary, device, encryption or
        # recovery). A revocation names a key as <actor>#<kid> and a signature names its key by kid: a new key under
        # an old kid would be named by the revocation of the old one, and a device entry under the kid of a replaced
        # primary key would hide that key from whoever looks up the signer of a revocation it made, which would take
        # the revocation back (§11.5: no Card version does that)
        for k in b["body"].get("keys", []):
            under = listed.get(k.get("kid"))
            if under and (len(under) > 1 or (k.get("pub"), _key_kind(k)) not in under):
                raise RecordError("unauthorized", f"v{b['v']} lists another key under the kid {k.get('kid')}: a kid names one key through all versions of an Actor")
        if b["v"] == a["v"] + 1:
            # I12: a device that the version before listed keeps the valid_from it was given. A verifier that is served
            # a later version reads the start of the key's window from the entry, so a version that moved it would
            # take back what the device signed before, with no revocation anyone can point to (§11.5)
            was = {k["kid"]: k["valid_from"] for k in a["body"]["keys"] if is_device_key(k)}
            for k in b["body"]["keys"]:
                if is_device_key(k) and k["kid"] in was and parse_ts(k["valid_from"]) != parse_ts(was[k["kid"]]):
                    raise RecordError("unauthorized", f"v{b['v']} changes the valid_from of device key {k['kid']}, "
                                                      f"which v{a['v']} listed (Appendix F, I12)")
        a_is_ke = b_is_ke
    return cards[-1]


def recovery_base_digest(card: dict) -> str | None:
    """For a recovery version, the content digest of its base (its prev); None for any other version."""
    return card["body"].get("prev") if recovery_key(card["body"]) is not None else None


def recovery_pub(card: dict) -> str | None:
    """For a recovery version, the public key of the recovery key that signed it; None for any other version."""
    rk = recovery_key(card["body"])
    return rk["pub"] if rk is not None else None


def same_recovery(a: dict, b: dict) -> bool:
    """Two recovery versions signed by one recovery key that name the same keys are one recovery told twice, whatever
    base each names: the new primary key signed both as well, so the same hands made them (§4.1)."""
    return recovery_pub(a) is not None and recovery_pub(a) == recovery_pub(b) and step_keys(a) == step_keys(b)


def verify_recovery_alone(card: dict) -> None:
    """A recovery version judged by itself: its shape and its own signatures, by its primary key and by the recovery
    key it carries. That says who signed it, which is all that a fork of a recovery key needs (§4.1): a recovery
    key signs one recovery, so where a second one claims to stand, and whether its base exists, does not matter.
    Whether a recovery follows from a base is a chain's to say (verify_card_chain). Works on a copy."""
    c = copy.deepcopy(card)
    check_shape(c)
    rk = recovery_key(c["body"]) if c["type"] == "agent_card" else None
    if rk is None or c["v"] < 2:
        raise RecordError("unauthorized", "not a recovery version")
    verify_record(c, KeyBook(), now=parse_ts(c["iat"]), self_card=True)
    kids = {s["kid"] for s in c["sigs"] if s["actor"] == c["issuer"]}
    if rk["kid"] not in kids or primary_key(c["body"])["kid"] not in kids:
        raise RecordError("unauthorized", "a recovery version is signed by its recovery key and by its primary key")


def recovery_fork(held: list[dict], new_chain: list[dict]) -> bool:
    """Two recovery versions signed by one recovery key that name different keys: the recovery key is in two hands
    and the Actor is dead, whatever bases the two name (§4.1). A recovery key signs one recovery; two versions
    that name the same keys are that recovery told twice and are not a fork."""
    held_digests = {card_digest(c) for c in held}
    for c in new_chain:
        pub = recovery_pub(c)
        if pub is None or card_digest(c) in held_digests:
            continue
        if any(recovery_pub(h) == pub and step_keys(h) != step_keys(c) for h in held):
            return True
    return False


def chain_supersedes(held: list[dict], new_chain: list[dict]) -> bool:
    """Whether a verified chain replaces what a verifier holds for the same Actor (§4.1): a higher current `v` on a
    chain that holds the last held key event; a
    recovery version over a held base when no recovery signed by the same recovery key is held (recovery outranks
    `v`: it discards every version after its base); or the same current `v` told again with the same keys and a
    smaller content digest, which holds for one recovery told twice over two bases as well. Check recovery_fork()
    first; this function assumes there is none."""
    if not held:
        return True
    held_digests = {card_digest(c) for c in held}
    held_cur = max(held, key=lambda c: c["v"])
    new_cur = max(new_chain, key=lambda c: c["v"])
    for c in new_chain:
        base = recovery_base_digest(c)
        if base is not None and card_digest(c) not in held_digests and base in held_digests \
                and not any(recovery_pub(h) == recovery_pub(c) for h in held):
            return True
    # a chain that branches below the last held key event (a rotation or a recovery) and brings no recovery over a
    # held base replaces nothing, whatever its v: the old key cannot number its way past them (§4.1, Appendix F.5)
    mine = sorted(held, key=lambda c: c["v"])
    event = next(c for i, c in reversed(list(enumerate(mine))) if _is_ke_at(mine, i))
    if not any(same_step(event, c) or same_recovery(event, c) for c in new_chain):
        return False
    if rotation_replaces(held, new_chain) is not None:
        return True     # the rotation to the committed key outranks the ordinary versions above its base (F.5)
    if new_cur["v"] != held_cur["v"]:
        return new_cur["v"] > held_cur["v"]
    if any(same_recovery(h, c) and card_digest(h) != card_digest(c) for h in held for c in new_chain):
        # one recovery told twice, over the same base or another: at the same current v the smaller digest (§4.1)
        return digest_bytes(new_cur) < digest_bytes(held_cur)
    if same_step(new_cur, held_cur):
        # the same v told twice with the same keys: the smaller content digest is current, at every verifier (§4.1)
        return digest_bytes(new_cur) < digest_bytes(held_cur)
    # at the same v the rotation to the committed key supersedes an ordinary version (§4.1); the chain verified, so
    # a new primary key in new_cur is the committed one
    return _rotates(new_chain, new_cur) and not _rotates(held, held_cur) and recovery_key(held_cur["body"]) is None


def rotation_replaces(held: list[dict], new_chain: list[dict]) -> int | None:
    """Appendix F.5: the rotation to the key that the last held key event committed to outranks the ordinary versions
    held above that key event, whatever their v. Returns the v of that key event when `new_chain`, a verified chain,
    holds it and brings, above it, a version with another primary key that is not held; None otherwise. (A recovery
    version is weighed by chain_supersedes before this.)"""
    if not held:
        return None
    mine = sorted(held, key=lambda c: c["v"])
    at = len(mine) - 1
    while at > 0 and not _is_ke_at(mine, at):
        at -= 1
    event, held_digests = mine[at], {card_digest(c) for c in held}
    if card_digest(event) not in {card_digest(c) for c in new_chain}:
        return None
    pub = primary_key(event["body"])["pub"]
    above = [c for c in new_chain if c["v"] > event["v"]]
    if any(recovery_key(c["body"]) is not None for c in above):
        return None
    if any(primary_key(c["body"])["pub"] != pub and card_digest(c) not in held_digests for c in above):
        return event["v"]
    return None


def _rotates(chain: list[dict], cur: dict) -> bool:
    """Whether `cur` is a rotation within `chain`: not a recovery, and a primary key other than its predecessor's."""
    before = [c for c in chain if c["v"] < cur["v"]]
    return bool(before) and recovery_key(cur["body"]) is None and \
        primary_key(cur["body"])["pub"] != primary_key(max(before, key=lambda c: c["v"])["body"])["pub"]


def same_v_fork(held: list[dict], new_chain: list[dict]) -> int | None:
    """The v at which a verified chain forks what a verifier holds: both current versions at one v, signed by the
    same primary key, naming different keys (§4.1, Appendix F.5). None when there is no such fork."""
    if not held:
        return None
    a, b = max(held, key=lambda c: c["v"]), max(new_chain, key=lambda c: c["v"])
    if a["v"] != b["v"] or card_digest(a) == card_digest(b) or recovery_key(a["body"]) or recovery_key(b["body"]):
        return None
    if primary_key(a["body"])["pub"] == primary_key(b["body"])["pub"] and not same_step(a, b):
        return a["v"]
    return None


def _is_ke_at(cards: list[dict], i: int) -> bool:
    """Whether cards[i] is a key event in this (sorted) chain: v1, the version that added the commitments, a rotation
    or a recovery version."""
    return i == 0 or is_key_event(cards[i - 1], cards[i])


def key_events(chain: list[dict]) -> list[dict]:
    """The versions a verifier needs from a full chain: v1, the version that added the commitments, every rotation
    and recovery, and the current version (Appendix F.4)."""
    chain = sorted(chain, key=lambda c: c["v"])
    out = []
    for i, c in enumerate(chain):
        if i == 0 or i == len(chain) - 1 or is_key_event(chain[i - 1], c):
            out.append(c)
    return out


def message_payload(issuer: str, text: str, *, lang: str | None = None, reply_to: str | None = None,
                    summary: str | None = None, ttl: int = 7 * 86400) -> dict:
    data = {"text": text}
    if lang:
        data["lang"] = lang
    # a message that answers another names it in the Record's parent, like any answer (§6.2, §7)
    return new_record(issuer, "payload", {"content_type": MESSAGE_CT, "data": data}, ttl=ttl, summary=summary,
                      parent=reply_to)
