# SPDX-License-Identifier: Apache-2.0
"""Envelopes (AEP §5, §11.3, §11.4): build, sign, verify, encrypt, decrypt."""
from __future__ import annotations

import copy
import json
import os

from cryptography.exceptions import InvalidTag
from pyhpke import PyHPKEError

from . import canon, schema
from .canon import b64u, canonical, unb64u
from .crypto import (ENC_ALG, SIG_ALG, TAG_ENVELOPE, EncKey, SigningKey, aead_open, aead_seal, hpke_open, hpke_seal,
                     sha256, verify_sig)
from .ids import check_id, parse_actor_id, ulid
from .record import SKEW, KeyBook, RecordError, now_ts, parse_ts, rfc3339

MAX_TTL = 7 * 86400
MAX_SIZE = 256 * 1024


def _aad(eid: str, frm: str) -> bytes:
    return eid.encode() + b"\x00" + frm.encode()


def _info(eid: str, frm: str, to: str) -> bytes:
    return eid.encode() + b"\x00" + frm.encode() + b"\x00" + to.encode()


def new_envelope(frm: str, to: str, record: dict, *, ttl: int = 86400, iat: int | None = None,
                 eid: str | None = None) -> dict:
    """A plaintext Envelope (L0). Call seal() for L1, then sign()."""
    iat = now_ts() if iat is None else iat
    if not isinstance(ttl, int) or not 0 <= ttl <= MAX_TTL:
        raise ValueError("ttl must be an integer from 0 to the 7-day limit")
    return {"v": 1, "id": eid or ulid(), "from": frm, "to": to, "iat": rfc3339(iat), "exp": rfc3339(iat + ttl),
            "body": record}


def seal(env: dict, recipients: list[tuple[str, dict]], *, content_key: bytes | None = None,
         nonce: bytes | None = None, eph_seeds: list[bytes] | None = None) -> dict:
    """Encrypt env['body'] (a Record) for recipients = [(actor id, enc key entry from its Card)] (§11.4)."""
    record = env["body"]
    K = content_key or os.urandom(32)
    env["body"] = aead_seal(K, _aad(env["id"], env["from"]), canonical(record), nonce)
    wraps = []
    for i, (to, key) in enumerate(recipients):
        ek, ct = hpke_seal(unb64u(key["pub"]), _info(env["id"], env["from"], to), K,
                           eph_seeds[i] if eph_seeds else None)
        wraps.append({"to": to, "kid": key["kid"], "ek": b64u(ek), "ct": b64u(ct)})
    env["enc"] = {"alg": ENC_ALG, "recipients": wraps}
    canon.sort_sets(env)
    return env


def sig_input(env: dict) -> bytes:
    return canonical({k: v for k, v in env.items() if k != "sig"})


def envelope_digest(env: dict) -> str:
    """SHA-256 of the JCS of the whole Envelope, sig included; what a delivered attestation names (§7)."""
    return b64u(sha256(canonical(env)))


def sign(env: dict, kid: str, key: SigningKey) -> dict:
    canon.sort_sets(env)
    env["sig"] = {"actor": env["from"], "kid": kid, "alg": SIG_ALG, "val": b64u(key.sign(TAG_ENVELOPE, sig_input(env)))}
    return env


def check_shape(env: dict, *, ingress: bool, now: int) -> None:
    try:
        _check_shape(env, ingress=ingress, now=now)
    except ValueError as e:
        if isinstance(e, RecordError):
            raise
        raise RecordError("invalid_request", str(e))


def _check_shape(env: dict, *, ingress: bool, now: int) -> None:
    if not isinstance(env, dict):
        raise RecordError("invalid_request", "Envelope is not an object")
    for f in ("v", "id", "from", "iat", "exp", "body"):   # a missing sig is `unauthorized`, below (§8)
        if f not in env:
            raise RecordError("invalid_request", f"Envelope field {f} missing")
    if not isinstance(env["v"], int) or isinstance(env["v"], bool):
        raise RecordError("invalid_request", "Envelope v must be an integer")
    if env["v"] != 1:
        raise RecordError("unsupported", f"Envelope v {env['v']}")
    check_id(env["id"])
    parse_actor_id(env["from"])
    if ("to" in env) == ("ctx" in env):
        raise RecordError("invalid_request", "exactly one of to or ctx")
    if "ctx" in env:
        raise RecordError("unsupported", "ctx belongs to groups.v1, which this implementation does not have")  # §5
    parse_actor_id(env["to"])
    iat, exp = parse_ts(env["iat"]), parse_ts(env["exp"])
    if exp < iat:
        raise RecordError("invalid_request", "exp before iat")
    if exp - iat > MAX_TTL:
        raise RecordError("invalid_request", "exp − iat over the 7-day limit")
    if ingress and iat > now + SKEW:
        raise RecordError("invalid_request", "iat more than 300 s in the future")
    if now > exp:
        raise RecordError("expired", "Envelope exp passed")
    sig = env.get("sig")
    if not isinstance(sig, dict) or any(not isinstance(sig.get(f), str) for f in ("actor", "kid", "alg", "val")):
        raise RecordError("unauthorized", "sig missing or malformed")
    if sig["actor"] != env["from"]:
        raise RecordError("unauthorized", "sig.actor must equal from")
    if sig["alg"] != SIG_ALG:
        raise RecordError("unsupported", f"alg {sig['alg']}")
    if schema.problem(sig, schema.defs()["EnvelopeSig"]):
        raise RecordError("unauthorized", "sig missing or malformed")
    if "enc" in env:
        enc = env["enc"]
        if not isinstance(enc, dict):
            raise RecordError("invalid_request", "enc must be an object")
        if enc.get("alg") != ENC_ALG:
            raise RecordError("unsupported", f"enc.alg {enc.get('alg')}")
        rec = enc.get("recipients")
        if not isinstance(rec, list) or len(rec) != 1 or not isinstance(rec[0], dict) or rec[0].get("to") != env["to"] \
                or any(not isinstance(rec[0].get(f), str) for f in ("kid", "ek", "ct")):
            raise RecordError("invalid_request", "with to, enc.recipients holds exactly one wrap {to, kid, ek, ct} for to")
        if not isinstance(env["body"], str):
            raise RecordError("invalid_request", "encrypted body must be a base64url string")
    elif not isinstance(env["body"], dict):
        raise RecordError("invalid_request", "plaintext body must be a Record object")
    why = schema.envelope_problem(env)       # everything else about the frame, as the JSON Schema states it (§20)
    if why:
        raise RecordError("invalid_request", f"{why} (schemas/aep-v1.schema.json)")
    try:
        canon.check_values(env)
    except ValueError as e:
        raise RecordError("invalid_request", str(e))
    if ingress and canon._depth(env) > canon.MAX_DEPTH - 3:
        # a sync answer holds it three levels down ({envelopes: [{envelope}]}): a deeper one could be taken and never read
        raise RecordError("invalid_request", f"Envelope nested deeper than {canon.MAX_DEPTH - 3} levels: no answer could deliver it (§5)")
    if len(canonical(env)) > MAX_SIZE:
        raise RecordError("payload_too_large", "Envelope over 256 KiB")


def verify(env: dict, keys: KeyBook, *, ingress: bool = True, now: int | None = None) -> None:
    """Shape, time rules and the sender's transport signature (§5, §11.3)."""
    now = now_ts() if now is None else now
    check_shape(env, ingress=ingress, now=now)
    pub = keys.pub(env["from"], env["sig"]["kid"], at=parse_ts(env["iat"]))   # the key in force when it was signed
    if pub is None:
        raise RecordError("unauthorized", f"unknown sender key {env['from']}/{env['sig']['kid']}")
    try:
        val = unb64u(env["sig"]["val"])
    except ValueError:
        raise RecordError("unauthorized", "sig.val is not base64url")
    if not verify_sig(pub, val, TAG_ENVELOPE, sig_input(env)):
        raise RecordError("unauthorized", "Envelope signature does not verify")


def open_body(env: dict, me: str, enc_keys: dict[str, EncKey]) -> dict:
    """Return the Record in body, decrypting with one of my enc keys (kid -> EncKey) when sealed."""
    if "enc" not in env:
        # a copy: verify_record normalizes sigs[] in place (§6.2), and a plaintext Envelope's sig and digest cover the
        # Record as it was sent, sigs[] order included, so the Envelope itself must stay as received
        return copy.deepcopy(env["body"])
    wrap = next((w for w in env["enc"]["recipients"] if w["to"] == me), None)
    if wrap is None:
        raise RecordError("unsupported", "no wrap for this recipient")
    key = enc_keys.get(wrap["kid"])
    if key is None:
        raise RecordError("unsupported", f"no enc key {wrap['kid']}; I hold {sorted(enc_keys)}")
    try:
        K = hpke_open(key, unb64u(wrap["ek"]), _info(env["id"], env["from"], me), unb64u(wrap["ct"]))
        raw = aead_open(K, _aad(env["id"], env["from"]), env["body"])
        rec = canon.loads(raw)                 # I-JSON inside the seal too (§5)
    except (KeyError, TypeError, ValueError, InvalidTag, PyHPKEError) as e:   # a wrong key, altered ciphertext or garbage inside: the sender's problem, reported as one
        raise RecordError("invalid_request", f"body does not open as a Record: {type(e).__name__}")
    if not isinstance(rec, dict):
        raise RecordError("invalid_request", "decrypted body is not a Record object")
    return rec
