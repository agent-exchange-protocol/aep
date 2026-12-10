# SPDX-License-Identifier: Apache-2.0
"""Signed HTTP requests (AEP §10.4): sync, ack, policy, query on a restricted Index."""
from __future__ import annotations

import threading

from .canon import b64u, canonical, unb64u
from .crypto import SIG_ALG, TAG_REQUEST, SigningKey, verify_sig
from .ids import check_id, ulid
from .record import SKEW, KeyBook, RecordError, now_ts, parse_ts, rfc3339

MAX_REQ_LIFE = 300  # exp at most 5 minutes after iat


def _input(obj: dict, route: str, gateway: str) -> tuple[bytes, bytes, bytes]:
    return canonical({k: v for k, v in obj.items() if k != "sig"}), route.encode(), gateway.encode()


def make(actor: str, kid: str, key: SigningKey, route: str, gateway: str, fields: dict, *,
         iat: int | None = None, rid: str | None = None) -> dict:
    """fields: the route's own fields (cursor, limit, wait, allow[], block[], base_version, filter …)."""
    iat = now_ts() if iat is None else iat
    obj = {"actor": actor, "kid": kid, **fields, "rid": rid or ulid(), "iat": rfc3339(iat), "exp": rfc3339(iat + MAX_REQ_LIFE)}
    obj["sig"] = {"actor": actor, "kid": kid, "alg": SIG_ALG, "val": b64u(key.sign(TAG_REQUEST, *_input(obj, route, gateway)))}
    return obj


class ReplayCache:
    """(actor, kid, rid) seen until the request's exp (§10.4)."""

    def __init__(self):
        self.seen: dict[tuple, int] = {}
        self.lock = threading.Lock()

    def check_and_add(self, actor: str, kid: str, rid: str, exp: int, now: int) -> bool:
        with self.lock:   # check-then-act under one lock: two identical requests cannot both pass (§10.4)
            self.seen = {k: e for k, e in self.seen.items() if e >= now}
            k = (actor, kid, rid)
            if k in self.seen:
                return False
            self.seen[k] = exp
            return True


def verify(obj: dict, route: str, gateway: str, keys: KeyBook, replay: ReplayCache, *, now: int | None = None) -> dict:
    """A signed request (§10.4). Its key is judged at `now`, the moment the request is handled, and not at its `iat`:
    a signature on a Record or an Envelope says what was said then, a request asks for something to be done now."""
    now = now_ts() if now is None else now
    if not isinstance(obj, dict):
        raise RecordError("invalid_request", "request is not an object")
    # §8: a sig that is missing or malformed is `unauthorized`, any other field missing `invalid_request`
    sig = obj.get("sig")
    if not isinstance(sig, dict) or not isinstance(sig.get("val"), str):
        raise RecordError("unauthorized", "request sig missing or malformed")
    for f in ("actor", "kid", "rid", "iat", "exp"):
        if not isinstance(obj.get(f), str):
            raise RecordError("invalid_request", f"request field {f} missing or not a string")
    try:
        check_id(obj["rid"])
        iat, exp = parse_ts(obj["iat"]), parse_ts(obj["exp"])
    except ValueError as e:
        raise RecordError("invalid_request", str(e))
    if abs(iat - now) > SKEW:
        raise RecordError("invalid_request", "request iat outside ±300 s")
    if exp < iat:
        raise RecordError("invalid_request", "request exp before iat")
    if exp > iat + MAX_REQ_LIFE:
        raise RecordError("invalid_request", "request exp more than 5 minutes after iat")
    if now > exp:   # outside the request's window like an iat too far off (§8); `expired` is for Envelopes and Records
        raise RecordError("invalid_request", "request exp passed")
    if sig.get("actor") != obj["actor"] or sig.get("kid") != obj["kid"] or sig.get("alg") != SIG_ALG:
        raise RecordError("unauthorized", "request sig does not name the request's actor and kid")
    pub = keys.pub(obj["actor"], obj["kid"], at=now)   # raises key_revoked for a key revoked by now (§11.5)
    if pub is None:
        raise RecordError("unauthorized", "unknown actor or kid, or a key that is not in force now")
    try:
        val = unb64u(sig["val"])
    except ValueError:
        raise RecordError("unauthorized", "request sig.val is not base64url")
    try:
        signed = _input(obj, route, gateway)
    except ValueError as e:   # a member that is no value of the protocol (a float, an integer past 2^53 − 1; §5)
        raise RecordError("invalid_request", str(e))
    if not verify_sig(pub, val, TAG_REQUEST, *signed):
        raise RecordError("unauthorized", "request signature does not verify")
    if not replay.check_and_add(obj["actor"], obj["kid"], obj["rid"], exp, now):
        raise RecordError("conflict", "rid already seen")
    return obj
