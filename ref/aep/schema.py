# SPDX-License-Identifier: Apache-2.0
"""The structural rules of AEP, read from the published JSON Schema (schemas/aep-v1.schema.json, §20).

The reference reads what the schema says about the shape of a Record, an Envelope and an entry of `sigs[]`, and
applies it. Some of the same rules are also written out in code (the Card body in `record._check_card_shape`, the
Envelope frame in `envelope._check_shape`, the identifier patterns of `ids.py` and `record.py`); where the two differ,
the schema is the rule. This module is the part of JSON Schema 2020-12 that the bundle uses
(type, const, enum, pattern, lengths, bounds, items, contains, required, properties, propertyNames,
additionalProperties, dependentSchemas, allOf, anyOf, oneOf, not, if/then/else and $ref into $defs) and nothing more.
`ref/tools/check_shape.py` compares it, one changed field at a time, with a full JSON Schema validator.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime

_PATH = os.environ.get("AEP_SCHEMA") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "schemas",
                                                      "aep-v1.schema.json")
_defs: dict | None = None


def defs() -> dict:
    """The `$defs` of the bundle, read once."""
    global _defs
    if _defs is None:
        try:
            with open(_PATH, encoding="utf-8") as f:
                _defs = json.load(f)["$defs"]
        except OSError as e:
            raise RuntimeError(f"the JSON Schema bundle was not found at {_PATH} (set AEP_SCHEMA to its path): {e}")
    return _defs


def _is(inst, t: str) -> bool:
    if t == "integer":
        return isinstance(inst, int) and not isinstance(inst, bool)
    if t == "number":
        return isinstance(inst, (int, float)) and not isinstance(inst, bool)
    return isinstance(inst, {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}[t])


def _same(a, b) -> bool:
    """JSON equality: true is not 1 (Python says it is)."""
    return isinstance(a, bool) == isinstance(b, bool) and a == b


ECMA_SPACE = r"\t\n\v\f\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"   # what `\s` is in ECMA-262, for use inside a class


def _search(pattern: str, text: str):
    """A JSON Schema pattern is an ECMA-262 one, where `$` is the end of the string. Python's `$` also matches before
    a final newline, which would let "…@1\\n" pass for a reference; `\\Z` is the end and nothing else. Python's `\\s`
    and `.` also differ from ECMA-262's; the bundle has `\\s` inside a class only and one bare `.`, in a final `:.+$`."""
    if pattern.endswith("$") and not pattern.endswith("\\$"):
        pattern = pattern[:-1] + "\\Z"
    pattern = pattern.replace("\\s", ECMA_SPACE)
    if pattern.endswith(":.+\\Z"):
        pattern = pattern[:-4] + "[^\\n\\r\\u2028\\u2029]+\\Z"
    return re.search(pattern, text)


def problem(inst, schema: dict, path: str = "") -> str | None:
    """The first way `inst` breaks `schema`, in words, or None when it does not."""
    at = path or "the value"
    if "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[1]
        why = problem(inst, defs()[name], path)
        if why:
            return why
        if name == "Timestamp":           # the pattern states the form; the value also names a real instant (§6.2)
            try:
                datetime.strptime(inst, "%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                return f"{at} names no instant of the calendar"
    if "type" in schema and not _is(inst, schema["type"]):
        return f"{at} is not of type {schema['type']}"
    if "const" in schema and not _same(inst, schema["const"]):
        return f"{at} is not {schema['const']!r}"
    if "enum" in schema and not any(_same(inst, e) for e in schema["enum"]):
        return f"{at} is not one of {schema['enum']}"
    if isinstance(inst, str):
        if "pattern" in schema and not _search(schema["pattern"], inst):
            return f"{at} does not match {schema['pattern']}"
        if len(inst) < schema.get("minLength", 0) or len(inst) > schema.get("maxLength", len(inst)):
            return f"{at} is too short or too long"
    if _is(inst, "number"):
        if ("minimum" in schema and inst < schema["minimum"]) or ("maximum" in schema and inst > schema["maximum"]):
            return f"{at} is out of range"
    if isinstance(inst, list):
        if len(inst) < schema.get("minItems", 0) or len(inst) > schema.get("maxItems", len(inst)):
            return f"{at} has too few or too many entries"
        if "items" in schema:
            for i, v in enumerate(inst):
                why = problem(v, schema["items"], f"{path}[{i}]")
                if why:
                    return why
        if "contains" in schema:
            n = sum(1 for v in inst if problem(v, schema["contains"]) is None)
            if n < schema.get("minContains", 1) or n > schema.get("maxContains", n):
                return f"{at} holds {n} entries of the kind it must hold a set number of"
    if isinstance(inst, dict):
        for f in schema.get("required", []):
            if f not in inst:
                return f"{at} lacks {f}"
        props = schema.get("properties", {})
        for k, v in inst.items():
            sub = f"{path}.{k}" if path else k
            if "propertyNames" in schema and problem(k, schema["propertyNames"]):
                return f"{sub} is not a name allowed there"
            rule = props[k] if k in props else schema.get("additionalProperties")
            if rule is False:
                return f"{sub} is not a field allowed there"
            why = problem(v, rule, sub) if isinstance(rule, dict) else None
            if why:
                return why
        for k, rule in schema.get("dependentSchemas", {}).items():
            why = problem(inst, rule, path) if k in inst else None
            if why:
                return why
    for rule in schema.get("allOf", []):
        why = problem(inst, rule, path)
        if why:
            return why
    if "anyOf" in schema and all(problem(inst, rule, path) for rule in schema["anyOf"]):
        return f"{at} fits none of the forms allowed there"
    if "oneOf" in schema and sum(1 for rule in schema["oneOf"] if problem(inst, rule, path) is None) != 1:
        return f"{at} does not fit exactly one of the forms allowed there"
    if "not" in schema and problem(inst, schema["not"], path) is None:
        return f"{at} has a form that is excluded there"
    if "if" in schema:
        branch = schema.get("then") if problem(inst, schema["if"], path) is None else schema.get("else")
        why = problem(inst, branch, path) if isinstance(branch, dict) else None
        if why:
            return why
    return None


_partial: dict[tuple, dict] = {}


def _without(name: str, *fields: str) -> dict:
    """The definition `name` with some of its properties left to the caller's own checks."""
    if (name, fields) not in _partial:
        d = dict(defs()[name])
        d["properties"] = {k: v for k, v in d["properties"].items() if k not in fields}
        d["required"] = [f for f in d.get("required", []) if f not in fields]
        if name == "Envelope":               # what is left out is `body`, and these two keywords only describe it
            d.pop("dependentSchemas", None)
            d.pop("allOf", None)
        _partial[(name, fields)] = d
    return _partial[(name, fields)]


def record_problem(rec: dict) -> str | None:
    """A Record against the schema: its frame and, by `type`, its body. `sigs` and `attached` are the caller's: it
    holds each entry of `sigs[]` to SigEntry, and drops one of that form that a verifier cannot use, which does not make
    the Record malformed (§6.2); every attached Record is checked as a Record of its own (§13)."""
    return problem({k: v for k, v in rec.items() if k not in ("sigs", "attached")}, _without("Record", "sigs", "attached"))


def record_sigs_max() -> int:
    """The most entries a Record carries in `sigs[]` (§6.2), as the schema states it. The caller applies it together
    with its own checks of the entries, before any signature is verified."""
    return defs()["Record"]["properties"]["sigs"]["maxItems"]


def envelope_problem(env: dict) -> str | None:
    """An Envelope against the schema. A plaintext body is a Record, checked as one by whoever reads it."""
    if isinstance(env.get("body"), dict):
        return problem({k: v for k, v in env.items() if k != "body"}, _without("Envelope", "body"))
    return problem(env, defs()["Envelope"])
