# SPDX-License-Identifier: Apache-2.0
"""Identifiers (AEP §4): self-certifying Actor IDs, ULIDs, key encoding."""
from __future__ import annotations

import os
import re
import time

import base58

from .crypto import small_order

# multicodec codes (unsigned varint on the wire): ed25519-pub 0xed, secp256k1-pub 0xe7, x25519-pub 0xec
MULTICODEC = {"ed25519": 0xED, "secp256k1": 0xE7, "x25519": 0xEC}


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def multikey(pub: bytes, codec: str = "ed25519") -> str:
    """multibase base58btc ('z') of varint(multicodec) ‖ raw key, as in did:key."""
    return "z" + base58.b58encode(varint(MULTICODEC[codec]) + pub).decode("ascii")


def actor_id(pub: bytes, actor_type: str = "agent", codec: str = "ed25519") -> str:
    prefix = "owner:" if actor_type in ("person", "organization") else "agent:"
    return prefix + multikey(pub, codec)


_ID_RE = re.compile(r"(agent|owner):z[1-9A-HJ-NP-Za-km-z]{20,80}")


def parse_actor_id(aid: str) -> tuple[str, str, bytes]:
    """Returns (prefix, codec, raw public key). Raises ValueError."""
    if not isinstance(aid, str) or not _ID_RE.fullmatch(aid):
        raise ValueError("malformed Actor ID")
    prefix, mb = aid.split(":", 1)
    raw = base58.b58decode(mb[1:])
    for name, code in MULTICODEC.items():
        p = varint(code)
        if raw.startswith(p):
            key = raw[len(p):]
            if name == "ed25519" and len(key) != 32:
                raise ValueError("bad ed25519 key length in Actor ID")
            if name == "ed25519" and small_order(key):
                raise ValueError("an Ed25519 key of small order is no key (§11.2)")
            if name == "secp256k1" and (len(key) != 33 or key[0] not in (2, 3)):
                raise ValueError("a secp256k1 key in an Actor ID is 33 bytes, compressed")
            if name == "x25519":
                raise ValueError("x25519 keys never appear in an Actor ID")
            return prefix, name, key
    raise ValueError("unknown multicodec in Actor ID")


# ---- ULID (Crockford base32, 48-bit ms time + 80-bit random) -----------------
_C32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def ulid(ts_ms: int | None = None, rand: bytes | None = None) -> str:
    if ts_ms is None:
        ts_ms = int(time.time() * 1000)
    if rand is None:
        rand = os.urandom(10)
    n = (ts_ms << 80) | int.from_bytes(rand, "big")
    out = []
    for _ in range(26):
        out.append(_C32[n & 31])
        n >>= 5
    return "".join(reversed(out))


_ID_TEXT_RE = re.compile(r"[0-9A-Za-z-]{1,36}")


def check_id(s: str) -> None:
    """An id is an opaque string of at most 36 characters (ULID or UUIDv7 text form)."""
    if not isinstance(s, str) or not _ID_TEXT_RE.fullmatch(s):
        raise ValueError("id must be a ULID or UUID text of at most 36 characters")
