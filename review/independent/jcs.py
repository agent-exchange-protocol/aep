# SPDX-License-Identifier: Apache-2.0
"""Independent RFC 8785 (JCS) canonicalizer, written from the RFC, so that the checks run without the `jcs` package.

Covers what AEP allows on the wire (§6.2): objects, arrays, strings, booleans and integers within ±(2^53 − 1).
Floats and null are rejected by the reference before it gets here; they are refused here too.
"""
import json


def _key(k: str) -> bytes:
    # RFC 8785 §3.2.3: property names are sorted by their UTF-16 code units
    return k.encode("utf-16-be", "surrogatepass")


def _ser(o) -> str:
    if o is True:
        return "true"
    if o is False:
        return "false"
    if isinstance(o, int):
        return str(o)
    if isinstance(o, str):
        # ECMAScript JSON.stringify string rules = json.dumps without ASCII escaping (lowercase \u00xx for controls)
        return json.dumps(o, ensure_ascii=False)
    if isinstance(o, list):
        return "[" + ",".join(_ser(v) for v in o) + "]"
    if isinstance(o, dict):
        return "{" + ",".join(_ser(k) + ":" + _ser(o[k]) for k in sorted(o, key=_key)) + "}"
    raise TypeError(f"JCS shim: unsupported value {type(o).__name__}")


def canonicalize(obj) -> bytes:
    return _ser(obj).encode("utf-8")
