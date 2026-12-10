# SPDX-License-Identifier: Apache-2.0
"""Canonical bytes, value rules and set arrays (AEP §6, §11.3).

- JCS (RFC 8785) for every signature input; numbers are integers only (§6 value encoding).
- Fields with no value are omitted, never null.
- Arrays keep the order their writer gave them and a verifier never reorders one; set arrays MUST NOT
  contain two entries with the same key, and a signer MUST write them sorted by that key (§6.2).
- base64url without padding for binary values, canonical form only (§6.2).
"""
from __future__ import annotations

import base64
import json
import re

import jcs

MAX_DEPTH = 32   # JSON nesting a receiver accepts (§5): objects and arrays, a scalar inside the innermost is no level


def _no_duplicates(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate name {k!r} (I-JSON, §5)")
        obj[k] = v
    return obj


def _depth(obj) -> int:
    """The number of objects and arrays nested in one another (0 for a scalar), without recursing on
    attacker-controlled JSON."""
    deepest = 0
    stack = [(obj, 1)]
    while stack:
        value, current = stack.pop()
        if isinstance(value, (dict, list)):
            deepest = max(deepest, current)
        if isinstance(value, dict):
            stack.extend((child, current + 1) for child in value.values())
        elif isinstance(value, list):
            stack.extend((child, current + 1) for child in value)
    return deepest


def loads(data):
    """Parse wire JSON as I-JSON (RFC 7493, §5): UTF-8, no duplicate names, nesting at most MAX_DEPTH. A duplicate
    name is an error, never a silent last-one-wins; integers outside ±(2^53 − 1) are caught by check_values later."""
    if isinstance(data, (bytes, bytearray)):
        # strict: a bad byte raises UnicodeDecodeError (a ValueError); a leading byte order mark is ignored (RFC 8259 8.1)
        data = data.decode("utf-8-sig")
    try:
        obj = json.loads(data, object_pairs_hook=_no_duplicates)
    except RecursionError:           # nested far beyond MAX_DEPTH: the same refusal, not an error nobody catches
        raise ValueError(f"JSON nested deeper than {MAX_DEPTH} levels (§5)")
    if _depth(obj) > MAX_DEPTH:
        raise ValueError(f"JSON nested deeper than {MAX_DEPTH} levels (§5)")
    return obj

# ---- base64url ---------------------------------------------------------------

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(s: str) -> bytes:
    """Strict, canonical base64url without padding (§6.2): any character outside the alphabet is an error, and so is
    a text that is not the one its bytes are written as (a last character whose bits that encode no byte are not
    zero)."""
    if not isinstance(s, str) or not _B64U_RE.fullmatch(s) or len(s) % 4 == 1:
        raise ValueError("base64url without padding expected")
    try:
        decoded = base64.b64decode(s.translate(_B64_TO_STD) + "=" * (-len(s) % 4), validate=True)
    except (ValueError, TypeError) as e:
        raise ValueError(f"invalid base64url: {e}")
    if b64u(decoded) != s:
        raise ValueError("non-canonical base64url")
    return decoded


_B64_TO_STD = str.maketrans("-_", "+/")
_B64U_RE = re.compile(r"[A-Za-z0-9_-]*")


# ---- value rules -------------------------------------------------------------

INT_MAX = 2**53 - 1
# I-JSON (RFC 7493 §2.1): no surrogate code point and no noncharacter in a string or a name
_NONCHARACTER = re.compile("[\ud800-\udfff\ufdd0-\ufdef" + "".join(chr(plane << 16 | 0xFFFE) + chr(plane << 16 | 0xFFFF) for plane in range(17)) + "]")


def _check_text(text: str, path: str) -> None:
    if _NONCHARACTER.search(text):
        raise ValueError(f"{path}: I-JSON string contains a surrogate or noncharacter")


def check_values(obj, path="$", depth=0):
    """Reject floats, nulls, out-of-range integers (§6), surrogates and noncharacters, and nesting deeper than
    MAX_DEPTH (§5); `depth` is the number of objects and arrays that hold obj. Raises ValueError."""
    if obj is None:
        raise ValueError(f"{path}: null is not allowed; omit the field")
    if isinstance(obj, bool):
        return
    if isinstance(obj, float):
        raise ValueError(f"{path}: floating point is not allowed")
    if isinstance(obj, int):
        if abs(obj) > INT_MAX:
            raise ValueError(f"{path}: integer outside ±(2^53 − 1); use a decimal string")
        return
    if isinstance(obj, str):
        _check_text(obj, path)
        return
    if isinstance(obj, (list, dict)) and depth >= MAX_DEPTH:
        raise ValueError(f"{path}: JSON nested deeper than {MAX_DEPTH} levels (§5)")
    if isinstance(obj, list):
        for i, v in enumerate(obj):
            check_values(v, f"{path}[{i}]", depth + 1)
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError(f"{path}: object keys must be strings")
            _check_text(k, path)
            check_values(v, f"{path}.{k}", depth + 1)
        return
    raise ValueError(f"{path}: unsupported type {type(obj).__name__}")


def canonical(obj) -> bytes:
    """JCS bytes of obj after the value rules of §6."""
    check_values(obj)
    return jcs.canonicalize(obj)


# ---- set arrays (§6) ----------------------------------------------------------

def record_ref(rec: dict) -> str:
    """issuer/id@v of a signed Record (the key of attached[])."""
    return f"{rec['issuer']}/{rec['id']}@{rec['v']}"


def _wrap_or_key(e):
    # body.keys[] holds Card keys (keyed by kid) or artifact wraps (keyed by to)
    return e["to"] if "to" in e else e["kid"]


# path -> key function. Paths are relative to the object that holds them.
SET_ARRAYS = {
    ("body", "keys"): _wrap_or_key,
    ("body", "handles"): lambda e: e,
    ("body", "audience"): lambda e: e,
    ("body", "members"): lambda e: e["id"],
    ("body", "parties"): lambda e: e["agent"],
    ("body", "epoch_keys"): lambda e: e["to"],
    ("body", "capabilities"): lambda e: e["name"],
    ("enc", "recipients"): lambda e: e["to"],
    ("evidence",): lambda e: e,
    ("attached",): record_ref,
}


def _get(obj, path):
    cur = obj
    for p in path:
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


def sort_sets(obj: dict) -> dict:
    """Writer side: emit every set array sorted by its key (MUST, §6.2; a receiver never reorders). Returns obj."""
    for path, key in SET_ARRAYS.items():
        arr = _get(obj, path)
        if isinstance(arr, list):
            try:
                arr.sort(key=key)
            except (KeyError, TypeError):
                pass  # a malformed entry is caught by the shape check, not here
    return obj


def check_sets(obj: dict, what: str = "object") -> None:
    """Verifier side: two entries with the same key make the object invalid (§6). Order is never checked."""
    for path, key in SET_ARRAYS.items():
        arr = _get(obj, path)
        if isinstance(arr, list):
            try:
                keys = [key(e) for e in arr]
                if not all(isinstance(k, str) for k in keys):       # the key of a set array's entry is a string (§6.2)
                    raise TypeError
                distinct = len(set(keys))
            except (KeyError, TypeError):
                raise ValueError(f"{what}: malformed entry in set array {'.'.join(path)}")
            if distinct != len(keys):
                raise ValueError(f"{what}: set array {'.'.join(path)} has duplicate keys")


def sort_sigs(sigs: list, issuer: str) -> list:
    """Issuer's entries first (by kid), the rest by (actor, kid), duplicates removed (§6.2)."""
    seen = set()
    out = []
    for s in sigs:
        k = (s["actor"], s["kid"])
        if k in seen:
            continue
        seen.add(k)
        out.append(s)
    issuer_entries = sorted((s for s in out if s["actor"] == issuer), key=lambda s: s["kid"])
    others = sorted((s for s in out if s["actor"] != issuer), key=lambda s: (s["actor"], s["kid"]))
    return issuer_entries + others
