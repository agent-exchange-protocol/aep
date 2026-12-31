# SPDX-License-Identifier: Apache-2.0
"""Validate every object in the vectors against the JSON Schema bundle (AEP §20: the structural half of conformance).

Run from ref/:  python tools/check_schema.py ../schemas/aep-v1.schema.json ../vectors
Needs the `jsonschema` package (Draft 2020-12). Exit status 0 when every object validates; the invalid-input vectors
are checked only for being well-formed JSON, since what makes them invalid is semantic (check_vectors.py).
"""
from __future__ import annotations

import json
import os
import sys


def main(schema_path: str, vdir: str) -> int:
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        print("jsonschema is not installed (pip install jsonschema); structural check skipped")
        return 2
    def read(path: str):
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    schema = read(schema_path)
    load = lambda n: read(os.path.join(vdir, n))
    fails = 0

    def val(ref: str, inst, label: str) -> None:
        nonlocal fails
        v = Draft202012Validator({"$ref": ref, "$defs": schema["$defs"], "$schema": schema["$schema"]})
        errs = sorted(v.iter_errors(inst), key=lambda e: list(e.path))
        print(("ok   " if not errs else "FAIL ") + label)
        for e in errs[:3]:
            print("      ", list(e.path), e.message[:160])
        fails += 1 if errs else 0

    c = load("cards.json")
    val("#/$defs/Record", c["gateway_card"], "gateway_card")
    for card in c["alice_chain"]:
        val("#/$defs/Record", card, f"alice_chain v{card['v']}")
    for name in ("alice_device_delegation", "alice_v2_again", "alice_fork_v3", "alice_recovery", "bob_card", "bob_card_digit_first", "carol_recovery"):
        val("#/$defs/Record", c[name], name)
    for card in c["carol_chain"]:
        val("#/$defs/Record", card, f"carol_chain v{card['v']}")
    r = load("records_envelopes.json")
    val("#/$defs/Record", r["record"], "record")
    val("#/$defs/Record", r["record_by_retired_key_in_force"], "record_by_retired_key_in_force")
    val("#/$defs/Record", r["record_by_device_key"], "record_by_device_key")
    val("#/$defs/Record", r["listing"], "listing")
    val("#/$defs/RoomListing", r["room_listing"], "room_listing")
    val("#/$defs/Envelope", r["envelope_l0"], "envelope_l0")
    val("#/$defs/Envelope", r["envelope_l1"], "envelope_l1")
    for name in ("payment_request", "payment_receipt"):
        val("#/$defs/Envelope", r[name], name)
        val("#/$defs/PaymentBlock", r[name]["body"]["ext"]["payment.v1"], f"{name}: its block")
    q = load("requests_attestations.json")
    val("#/$defs/SyncRequest", q["sync_request"], "sync_request")
    val("#/$defs/RoomRemoveRequest", q["room_remove_request"], "room_remove_request")
    val("#/$defs/Record", q["delivered_attestation"], "delivered_attestation")
    val("#/$defs/Envelope", q["delivered_envelope"], "delivered_envelope")
    val("#/$defs/Record", q["revocation"], "revocation")
    val("#/$defs/GatewayList", q["gateway_list"], "gateway_list")
    rv = load("revocations.json")
    for case in rv["cases"]:
        steps = [x for step in case["then"] for x in (step.get("card"), step.get("revocation")) if x is not None]
        for rec in case["chain"] + case.get("owner_chain", []) + case["delegations"] + case["revocations"] + steps:
            val("#/$defs/Record", rec, f"revocations.json {case['name']}: {rec['type']} {rec['id']} v{rec['v']}")
    for case in rv["refused"]:
        for rec in case["chain"] + case["delegations"] + [case.get("revocation") or case["delegation"]]:
            val("#/$defs/Record", rec, f"revocations.json refused, {case['name']}: {rec['type']} {rec['id']} v{rec['v']}")
    inv = load("invalid.json")
    print(f"ok    invalid.json holds {len(inv['cases'])} well-formed cases (semantics: check_vectors.py)")
    print(f"{fails} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
