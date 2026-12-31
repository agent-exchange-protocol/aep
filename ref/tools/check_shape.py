# SPDX-License-Identifier: Apache-2.0
"""Check that the reference refuses whatever the JSON Schema refuses (AEP §20), on inputs the vectors do not hold.

Run from ref/:  python tools/check_shape.py ../schemas/aep-v1.schema.json ../vectors
Needs the `jsonschema` package (Draft 2020-12). Exit status 0 when both checks pass.

Every object in the vectors is changed in one place at a time: a field is deleted, an array entry is doubled, or a
value is replaced by one of another type or by an empty one. That gives thousands of objects that are well-formed
JSON and mostly malformed AEP, which is what a signer with a bug, or one that means harm, produces and signs.

1. `aep.schema.problem`, the small reading of the schema the reference uses, agrees with a full validator on every
   one of them.
2. Whenever the schema refuses a changed Record or Envelope, the reference's shape check (`aep.record.check_shape`,
   `aep.envelope.check_shape`), which every verification starts with, refuses it too. Changes inside `sigs[]` and
   `sig` are left out: a signature entry that a verifier cannot use is dropped when signatures are verified and does
   not make the Record malformed (§6.2), and the one signature that must verify fails there.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aep import envelope as envmod, schema as mini  # noqa: E402
from aep.record import RecordError, check_shape, parse_ts  # noqa: E402

T0 = parse_ts("2026-11-07T12:00:00Z")
CHANGES = ("delete", "double", {}, [], "", "x", 0, 1, 2, -1, 1.5, True, False, None, ["a"], {"a": 1},
           "agent_card", "payload", "relay", "enc")


def paths(obj, pre=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield pre + (k,)
            yield from paths(v, pre + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield pre + (i,)
            yield from paths(v, pre + (i,))


def changed(obj, path, how):
    out = copy.deepcopy(obj)
    cur = out
    for p in path[:-1]:
        cur = cur[p]
    if how == "delete":
        cur.pop(path[-1])
    elif how == "double":
        if not isinstance(cur, list):
            return None
        cur.append(copy.deepcopy(cur[path[-1]]))
    else:
        cur[path[-1]] = how
    return out


def shape_ok(kind: str, obj) -> bool:
    try:
        if kind == "Record":
            check_shape(obj)
        else:
            envmod.check_shape(obj, ingress=False, now=T0)
            if isinstance(obj.get("body"), dict):
                check_shape(obj["body"])
        return True
    except RecordError:
        return False


def main(schema_path: str, vdir: str) -> int:
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        print("jsonschema is not installed (pip install jsonschema); check skipped")
        return 2
    bundle = json.load(open(schema_path, encoding="utf-8"))
    load = lambda n: json.load(open(os.path.join(vdir, n), encoding="utf-8"))
    full = lambda name: Draft202012Validator({"$ref": "#/$defs/" + name, "$defs": bundle["$defs"], "$schema": bundle["$schema"]})
    c, r, q = load("cards.json"), load("records_envelopes.json"), load("requests_attestations.json")
    records = c["alice_chain"] + c["carol_chain"] + [c["alice_recovery"], c["carol_recovery"], c["gateway_card"], c["bob_card"],
                                                      c["bob_card_interfaces"], c["alice_device_delegation"], r["record"],
                                                      r["record_by_device_key"], r["listing"], r["a2a_request"], r["a2a_status_update"],
                                                      q["delivered_attestation"], q["revocation"], q["gateway_list"]]
    objects = [("Record", x) for x in records] + [("Envelope", x) for x in (r["envelope_l0"], r["envelope_l1"], q["delivered_envelope"])]
    objects += [("SyncRequest", q["sync_request"]), ("RoomRemoveRequest", q["room_remove_request"]), ("GatewayList", q["gateway_list"]),
                ("RoomListing", r["room_listing"]),
                ("ResolveResponse", {"card": c["alice_chain"][2], "key_events": c["alice_chain"][:1],
                                     "delegations": [c["alice_device_delegation"]], "revocations": [q["revocation"]]})]
    objects += [("PaymentBlock", r[name]["body"]["ext"]["payment.v1"]) for name in ("payment_request", "payment_receipt")]
    n = differ = shaped = loose = 0
    for kind, obj in objects:
        validator = full(kind)
        for path in paths(obj):
            for how in CHANGES:
                m = changed(obj, path, how)
                if m is None:
                    continue
                n += 1
                valid = not list(validator.iter_errors(m))
                if valid != (mini.problem(m, {"$ref": "#/$defs/" + kind}) is None):
                    differ += 1
                    print("FAIL  the two readings of the schema differ:", kind, path, repr(how)[:40])
                signature = "sigs" in path or (kind == "Envelope" and path[0] == "sig")
                if kind in ("Record", "Envelope") and not signature:
                    shaped += 1
                    if not valid and shape_ok(kind, m):
                        loose += 1
                        print("FAIL  the schema refuses it and the reference accepts it:", kind, path, repr(how)[:40])
    print(f"{'ok   ' if not differ else 'FAIL '}aep.schema agrees with jsonschema on {n} changed objects")
    print(f"{'ok   ' if not loose else 'FAIL '}what the schema refuses, the reference refuses: {shaped} changed Records and Envelopes")
    print(f"{differ + loose} failure(s)")
    return 1 if differ or loose else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
