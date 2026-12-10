# SPDX-License-Identifier: Apache-2.0
"""Delegation chains (AEP §13): the mechanical evaluator every receiver runs the same way.

A scope is `verb:target`; `*` as target matches any target of that verb and nothing else. A chain is verified from
the leaf upward through `parent` until it reaches a delegation issued by the Owner, with at most 4 links; every
link is narrower than its parent (scope, audience, exp, constraints) and is issued by someone who may narrow it:
the parent's subject, or the parent's own issuer for the same subject. The result is the chain's constraints, the
tightest value of each, or None when nothing authorizes the scope.

A delegation may cover one Record and nothing else: `constraints.record_digest` is that Record's digest. An approval
(§14.2) is such a delegation, and the digest is what makes it an approval of the content the person saw: a reference
`issuer/id@v` names a Record, and only its issuer's honesty keeps two different Records from carrying the same name.
"""
from __future__ import annotations

import copy

from .canon import b64u, canonical
from .crypto import sha256
from .record import KeyBook, RecordError, now_ts, parse_ts, record_ref, verify_record

MAX_LINKS = 4
PINNED_VERBS = ("command", "agree")   # exchange.v1: a grant of one exact reference of these is an approval (§14.2)


def record_digest(rec: dict) -> str:
    """What `constraints.record_digest` pins (§13): SHA-256 of the JCS of the Record without `sigs` and `attached`.
    `attached[]` is left out because that is where the approval itself travels; everything else the Record says
    (type, issuer, id, v, subject, parent, exp, the whole body) is covered."""
    return b64u(sha256(canonical({k: v for k, v in rec.items() if k not in ("sigs", "attached")})))


def split_scope(scope: str) -> tuple[str, str]:
    verb, sep, target = scope.partition(":")
    if not sep or not verb or not target:
        raise ValueError(f"scope is verb:target, got {scope!r}")
    return verb, target


def grants(scope: str, needed: str) -> bool:
    """Does `scope` grant `needed`? Exact match, or the same verb with target `*`."""
    v1, t1 = split_scope(scope)
    v2, t2 = split_scope(needed)
    return v1 == v2 and (t1 == t2 or t1 == "*")


def _amount(m: dict) -> tuple[int, str]:
    if m["amount"].startswith("-"):             # a max_amount carries no minus sign, -0 included (§13): a chain that carries one authorizes nothing
        raise ValueError("max_amount carries a minus sign")
    return int(m["amount"]), m["currency"]


def narrower(child: dict, parent: dict) -> str | None:
    """Return None when `child` only narrows `parent` (§13), else the reason it does not."""
    cb, pb = child["body"], parent["body"]
    # what the parent grants, read once: its scopes as they stand, and the verbs it grants for every target (`verb:*`),
    # so that a child of n scopes under a parent of n costs n lookups and not n * n comparisons
    exact = set(pb.get("scope", []))
    every = {verb for verb, target in map(split_scope, exact) if target == "*"}
    for s in cb.get("scope", []):
        if s not in exact and split_scope(s)[0] not in every:
            return f"scope {s} is not granted by the parent"
    pa, ca = pb.get("audience", ["*"]), cb.get("audience", ["*"])
    if "*" not in pa and ("*" in ca or not set(ca) <= set(pa)):
        return "audience is not a subset of the parent's"
    if "exp" in parent and ("exp" not in child or parse_ts(child["exp"]) > parse_ts(parent["exp"])):
        return "exp is later than the parent's"
    pc, cc = pb.get("constraints", {}), cb.get("constraints", {})
    if "max_amount" in pc:
        if "max_amount" not in cc:
            return "parent caps max_amount, child does not"
        (ca_, ccur), (pa_, pcur) = _amount(cc["max_amount"]), _amount(pc["max_amount"])
        if ccur != pcur or ca_ > pa_:
            return "max_amount is not within the parent's"
    if "time_window" in pc:
        pw, cw = pc["time_window"], cc.get("time_window")
        if cw is None:
            return "parent bounds time_window, child does not"
        if ("from" in pw and ("from" not in cw or parse_ts(cw["from"]) < parse_ts(pw["from"]))) or \
           ("until" in pw and ("until" not in cw or parse_ts(cw["until"]) > parse_ts(pw["until"]))):
            return "time_window is not within the parent's"
    if pc.get("target") not in (None, "*") and cc.get("target") != pc["target"]:
        return "target differs from the parent's"
    if "record_digest" in pc and cc.get("record_digest") != pc["record_digest"]:
        return "record_digest differs from the parent's"
    return None


def _merge(acc: dict, c: dict) -> dict:
    out = dict(acc)
    if "max_amount" in c:
        cap = _amount(c["max_amount"])           # read in every link, the first one taken included
        if "max_amount" not in out or cap < _amount(out["max_amount"]):
            out["max_amount"] = c["max_amount"]
    if "time_window" in c:
        w = dict(out.get("time_window", {}))
        for k, pick in (("from", max), ("until", min)):
            if k in c["time_window"]:
                w[k] = c["time_window"][k] if k not in w else pick(w[k], c["time_window"][k], key=parse_ts)
        out["time_window"] = w
    if c.get("target") not in (None, "*"):
        out["target"] = c["target"]
    if "record_digest" in c:
        out["record_digest"] = c["record_digest"]
    return out


def authorize(needed: str, *, agent: str, owner: str, counterparty: str, delegations: list[dict], keys: KeyBook,
              now: int | None = None, record: dict | None = None) -> dict | None:
    """Find a valid chain in `delegations` (normally the Record's attached[]) that lets `agent` exercise `needed`
    toward `counterparty` under `owner`. Returns the chain's constraints, or None. Never raises on bad input: an
    unverifiable delegation is simply not a link.

    record: the Record being authorized (the command, or the agreement). A chain whose constraints carry
    `record_digest` authorizes that Record and no other, and a chain whose leaf grants one exact `command:` or
    `agree:` reference, an approval, authorizes nothing unless it carries the digest and `record` matches it: without
    `record` such a chain is not usable, because the evaluator cannot tell what was approved (§13, §14.2).

    The result says that a valid chain grants `needed`, and with what constraints. It does not say that a person
    approved anything: where §14.2 asks for an approval, the executor also checks the delegation that carries the
    digest itself, that the Owner issued it, with `human: true` and an `exp` at most 24 h after its `iat`."""
    now = now_ts() if now is None else now
    try:
        needed_verb = split_scope(needed)[0]
        have = record_digest(record) if isinstance(record, dict) else None
    except (KeyError, TypeError, ValueError, AttributeError):   # RecordError is a ValueError
        return None
    by_ref = {}
    for d in delegations:
        try:
            if isinstance(d, dict) and d.get("type") == "delegation" and isinstance(d.get("body"), dict):
                by_ref[record_ref(d)] = d
        except (KeyError, TypeError):
            continue

    def valid(d: dict) -> bool:
        try:
            # includes the Record-revocation check (§6.1, §11.5); on a copy, because the delegation normally sits in
            # attached[], which the carrying Record's signatures cover as it was attached (§6.2)
            verify_record(copy.deepcopy(d), keys, now=now)
        except (KeyError, TypeError, ValueError, AttributeError):
            return False
        return True

    found: list[tuple[tuple, dict]] = []
    for leaf in by_ref.values():
        if leaf.get("subject") != agent or "key_kid" in leaf["body"] or not valid(leaf):
            continue                             # a device-key delegation is never a link (§11.1, §13)
        try:
            matching = [s for s in leaf["body"].get("scope", []) if grants(s, needed)]
            aud = leaf["body"].get("audience", ["*"])
            if not matching or not isinstance(aud, list) or ("*" not in aud and counterparty not in aud):
                continue
        except (KeyError, TypeError, ValueError, AttributeError):   # a malformed scope or audience is not a link
            continue
        chain, cur, ok = [leaf], leaf, True
        while True:
            pref = cur["body"].get("parent")
            if pref is None:                     # the root: it must be the Owner's own statement
                ok = cur["issuer"] == owner
                break
            parent = by_ref.get(pref)
            if parent is not None and "key_kid" in parent.get("body", {}):
                parent = None                    # a device-key delegation is never a link (§11.1, §13)
            # who may narrow a grant: the one it was made to, handing its authority on (the parent's subject issues
            # the child), or the one who made it, narrowing it for the same subject (an Owner's approval over its
            # own standing delegation). Anyone else's delegation under it is not a link, however narrow (§13)
            hands_down = parent is not None and (
                parent.get("subject") == cur["issuer"]
                or (parent.get("issuer") == cur["issuer"] and parent.get("subject") == cur.get("subject")))
            try:
                narrowing_problem = narrower(cur, parent) if hands_down else "no parent"
            except (KeyError, TypeError, ValueError, AttributeError):   # malformed constraints are not a link
                narrowing_problem = "malformed"
            if parent is None or len(chain) >= MAX_LINKS or not hands_down or not valid(parent) \
                    or narrowing_problem is not None:
                ok = False
                break
            chain.append(parent)
            cur = parent
        if not ok:
            continue
        try:
            constraints: dict = {}
            for d in reversed(chain):
                constraints = _merge(constraints, d["body"].get("constraints", {}))
            exact = any(split_scope(s)[1] != "*" for s in matching)
            pinned = constraints.get("record_digest")
            if (pinned is not None or (exact and needed_verb in PINNED_VERBS)) and (pinned is None or pinned != have):
                continue                         # an approval of other content, or of no stated content at all
            found.append(((0 if exact else 1, -parse_ts(leaf["iat"]), leaf["issuer"], leaf["id"]), constraints))
        except (KeyError, TypeError, ValueError, AttributeError):   # malformed constraints anywhere in the chain: not a link
            continue
    if not found:
        return None
    # when several chains authorize: the leaf naming the target exactly, then the latest iat, then the smallest
    # (issuer, id) by byte order, so that two evaluators pick the same chain (§13)
    return min(found, key=lambda f: f[0])[1]
