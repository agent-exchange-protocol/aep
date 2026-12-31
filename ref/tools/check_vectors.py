# SPDX-License-Identifier: Apache-2.0
"""Check an implementation against the reference vectors (AEP §20).

Run from ref/:  python tools/check_vectors.py ../vectors
Exit status 0 when every vector passes. Another implementation ports this file, not gen_vectors.py.
"""
from __future__ import annotations

import copy
import json
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aep import canon, envelope as envmod, request as reqmod  # noqa: E402
from aep.crypto import EncKey, SigningKey  # noqa: E402
from aep.geo import distance_km, format_point, parse_point  # noqa: E402
from aep.ids import actor_id, parse_actor_id  # noqa: E402
from aep.record import (KeyBook, RecordError, card_digest, check_index_block, digest_bytes, index_tag, is_key_event,  # noqa: E402
                        key_events, parse_ts, payload_digest_problem, payment_block, x402_payto_problem, primary_key, record_sig_input, recovery_fork, recovery_key,
                        recovery_pub, same_recovery, same_step, verify_card_chain, verify_context_step, verify_record)

T0 = parse_ts("2026-11-07T12:00:00Z")


def verify_context_chain(chain: list, book: KeyBook) -> None:
    """The versions of a room's context one after the other (Profiles §10.5), as a member checks the next version against
    the one it holds: the first verified alone, as any Record, each later one with its signer in the issuer's place
    (room_version) and against the version before it."""
    for i, version in enumerate(chain):
        verify_record(copy.deepcopy(version), book, now=T0, room_version=i > 0)
        verify_context_step(chain[i - 1] if i else None, version)
LATER = T0 + 1200          # the clock at which the cases of revocations.json are verified
fails = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global fails
    print(("ok   " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        fails += 1


def check_revocations(rv: dict) -> None:
    """vectors/revocations.json (§11.5, Appendix F.3 I5, F.5): a revocation changes nothing of a chain, and what it does
    is read where a version or a key is used. Each case is checked three ways with the same expectations: the chain
    and then the Records; the first version, the Records that can be taken, the other versions one at a time and the
    Records again; and a verifier that takes what the first one serves. The Directory is the reference Gateway's, in
    memory, at the clock LATER."""
    from aep.gateway import Gateway, Problem

    def directory() -> Gateway:
        return Gateway("https://check.example", "check.agent", seed=bytes([0x42] * 32))

    def take(g: Gateway, cards: list) -> str:
        try:
            g.learn_chain(copy.deepcopy(cards), now=LATER)
            return "ok"
        except Problem as e:
            return e.code

    def records(g: Gateway, case: dict, revocations: list) -> None:
        g._learn_delegations(copy.deepcopy(case["delegations"]), now=LATER)
        for r in revocations:
            g._learn_revocation(copy.deepcopy(r), now=LATER)

    def answer(g: Gateway, actor: str, kid: str, at: int) -> str:
        try:
            return "ok" if g.keys.pub(actor, kid, at) is not None else "unauthorized"
        except RecordError as e:
            return e.code

    def compare(label: str, g: Gateway, actor: str, want: dict, served: bool = False) -> None:
        if "chain" in want and not served:
            got = [c["v"] for c in g.chains.get(actor, [])]
            check(f"{label}: versions held {want['chain']}", got == want["chain"], str(got))
        if "served" in want:
            answer_ = g.resolve_local(actor)
            got = [c["v"] for c in answer_["key_events"]] + [answer_["card"]["v"]]
            check(f"{label}: versions served {want['served']}", got == want["served"], str(got))
        if "counting" in want:
            got = sorted(r["id"] for r in g.keys.judged(actor)["counting"])
            check(f"{label}: revocations that count", got == sorted(want["counting"]), str(got))
            if not served:
                got = sorted(r["id"] for r in g.resolve_local(actor)["revocations"])
                check(f"{label}: revocations served", got == sorted(want["counting"]), str(got))
        if "in_force" in want:
            check(f"{label}: in force {want['in_force']}", g.keys.in_force(actor) == want["in_force"])
        if "owner" in want:
            check(f"{label}: owner", g.keys.owner(actor) == want["owner"], str(g.keys.owner(actor)))
        for k in want.get("keys", []):
            expected = k.get("served", k["result"]) if served else k["result"]
            got = answer(g, actor, k["kid"], parse_ts(k["at"]))
            check(f"{label}: {k['kid']} at {k['at']} is {expected}", got == expected, got)

    for case in rv["cases"]:
        actor, name = case["actor"], case["name"]
        # A. the chain, then the delegations, then the revocations
        a = directory()
        if case.get("owner_chain"):
            take(a, case["owner_chain"])
        check(f"{name} / chain first: the chain verifies", take(a, case["chain"]) == "ok")
        records(a, case, case["revocations"])
        compare(f"{name} / chain first", a, actor, case["expect"])
        # B. the first version, the Records that can be taken, the other versions one at a time, the Records again
        b = directory()
        if case.get("owner_chain"):
            take(b, case["owner_chain"])
        take(b, case["chain"][:1])
        records(b, case, case["revocations"])
        for c in case["chain"][1:]:
            take(b, [c])
        records(b, case, case["revocations"])
        compare(f"{name} / Records first", b, actor, case["expect"])
        # C. a verifier that takes what the first Directory serves
        served = a.resolve_local(actor)
        n = directory()
        if case.get("owner_chain"):
            take(n, case["owner_chain"])
        check(f"{name} / as served: the served chain verifies", take(n, served["key_events"] + [served["card"]]) == "ok")
        n._learn_delegations(copy.deepcopy(served["delegations"]), now=LATER)
        for r in served["revocations"]:
            check(f"{name} / as served: revocation {r['id']} is taken", n._learn_revocation(copy.deepcopy(r), now=LATER))
        compare(f"{name} / as served", n, actor, {k: v for k, v in case["expect"].items() if k != "chain"}, served=True)
        # what is offered afterwards, to the first Directory
        for step in case["then"]:
            if "card" in step:
                got = take(a, [step["card"]])
            elif a._learn_revocation(copy.deepcopy(step["revocation"]), now=LATER):
                got = "ok"
            else:
                got = "unauthorized"       # the issuer may not revoke that subject; otherwise the error of the Record
                try:
                    verify_record(copy.deepcopy(step["revocation"]), a.keys, now=LATER, carried=True, unrevoked=True, primary=True, served=True)
                except RecordError as e:
                    got = e.code
            check(f"{name} / then {step['name']}: {step['result']}", got == step["result"], got)
            compare(f"{name} / then {step['name']}", a, actor, step)
    for case in rv["refused"]:
        g = directory()
        take(g, case["chain"])
        g._learn_delegations(copy.deepcopy(case["delegations"]), now=LATER)
        code = None
        try:
            verify_record(copy.deepcopy(case.get("revocation") or case["delegation"]), g.keys, now=LATER, carried=True, unrevoked=True, primary=True, served=True)
        except RecordError as e:
            code = e.code
        check(f"refused: {case['name']}", code == case["expected_error"], f"got {code}")


def check_notices(notices: dict, book: KeyBook) -> None:
    """vectors/notices.json (Profiles §9.3): every valid notice passes the Notice definition and verifies
    under alice's or bob's Card; every refused one fails the Notice definition (never the bare Record check,
    which requires none of this); the worst-case notice stays under the 8 KiB bound."""
    from aep import schema
    notice_def = schema.defs()["Notice"]
    for name, rec in notices["valid"].items():
        check(f"notices: {name} is a well-formed notice", schema.problem(rec, notice_def) is None)
        try:
            verify_record(rec, book, now=T0)
            check(f"notices: {name} verifies", True)
        except Exception as e:   # noqa: BLE001 - any exception here is a failure of the vector or the reference
            check(f"notices: {name} verifies", False, f"{type(e).__name__}: {e}")
    # Each refused vector breaks exactly one MUST (gen_vectors.py's own comment there says so); the reason named here
    # so a vector refused for a different reason than its construction intends is caught, not just "a problem".
    refused_reason = {
        "no_exp": "lacks exp", "no_direction": "lacks direction", "bad_direction": "direction is not one of",
        "empty_region": "region has too few or too many entries", "wrong_content_type": "content_type is not",
        "oversized_description": "description is too short or too long", "no_title": "lacks summary",
        "empty_title": "summary is too short or too long", "no_scope": "lacks region",
    }
    check("notices: a reason is named for every refused vector", sorted(refused_reason) == sorted(notices["refused"]))
    for name, rec in notices["refused"].items():
        problem = schema.problem(rec, notice_def)
        ok = problem is not None and refused_reason.get(name, "") in problem
        check(f"notices: {name} is refused by the Notice definition, for its stated reason", ok, repr(problem))
    from aep import canon
    worst = notices["worst_case"]
    bytes_ = len(canon.canonical(worst))
    check("notices: the worst-case notice's bytes match the recorded count", bytes_ == notices["worst_case_bytes"], f"{bytes_} vs {notices['worst_case_bytes']}")
    check("notices: the worst-case notice stays under the 8 KiB bound", bytes_ < 8192, f"{bytes_} bytes")
    check("notices: the worst-case notice is itself a well-formed notice", schema.problem(worst, notice_def) is None)


def check_query_forms(forms: dict) -> None:
    """vectors/notices.json query.forms (§9.3): tag as groups, near as one place, km beside it, each accepted text read
    as the vector says and each refused one refused."""
    from aep.geo import near_km
    from aep.record import tag_groups
    for text, groups in forms["tag"]["accepted"]:
        check(f"query form: tag {text!r} reads as {groups}", tag_groups(text) == groups, repr(tag_groups(text)))
    for text in forms["tag"]["refused"]:
        check(f"query form: tag {text!r} is refused", tag_groups(text) is None)
    for text in forms["near"]["accepted"]:
        check(f"query form: near {text!r} is a place", parse_point(text) is not None)
    for text in forms["near"]["refused"]:
        check(f"query form: near {text!r} is refused", parse_point(text) is None)
    for text, km in forms["km"]["accepted"]:
        check(f"query form: km {text!r} reads as {km}", near_km(text) == km)
    for text in forms["km"]["refused"]:
        check(f"query form: km {text!r} is refused", near_km(text) is None)


def check_query(query: dict, cards: dict) -> None:
    """vectors/notices.json query (§9.3): this implementation's Index files the corpus in order at T0, answers every
    filter of the list with the ids the vector names after paging it to its end, the same at pages of 1, 2, 3, 7 and
    100 (an Index holds no match back, so the set does not depend on the page size); refuses every refused filter with
    its error, for the key it names (the filter without that key is taken), and every refused filing for its reason."""
    from aep.gateway import Gateway, Problem
    index = Gateway("https://check.example", "check.agent", seed=bytes([0x52] * 32))
    index.learn_chain(copy.deepcopy(cards["alice_chain"]), now=T0)
    index.learn_chain([copy.deepcopy(cards["bob_card"])], now=T0)

    def told(work) -> str:
        try:
            work()
            return "ok"
        except (Problem, RecordError) as e:
            return e.code
    for rec in query["corpus"]:
        if rec["type"] == "agent_card":   # a public Card is listed as the Index learns it (§9.3)
            ok = told(lambda: index.learn_chain([copy.deepcopy(rec)], now=T0))
        else:
            ok = told(lambda: (verify_record(copy.deepcopy(rec), index.keys, now=T0), index.index_record(copy.deepcopy(rec), now=T0)))
        check(f"query corpus: {rec.get('summary', rec['id'])} is filed", ok == "ok", ok)
    check("query corpus: San Francisco's first and Seoul's second",
          [query["corpus"][0]["ext"]["index.v1"]["near"], query["corpus"][1]["ext"]["index.v1"]["near"]] == [["37.8,-122.4"], ["37.6,127.0"]])

    def paged(flt: dict, limit: int) -> list:
        ids, cursor = [], None
        while True:
            page = index.query({"filter": flt, "limit": limit, **({"cursor": cursor} if cursor else {})}, now=T0)
            ids += [it["record"]["id"] for it in page["items"]]
            cursor = page.get("next_cursor")
            if not cursor:
                return ids
    for entry in query["answers"]:
        got = {limit: paged(entry["filter"], limit) for limit in (1, 2, 3, 7, 100)}
        check(f"query: {entry['case']}", all(ids == entry["answer"] for ids in got.values()),
              f"{ {k: len(v) for k, v in got.items()} } against {len(entry['answer'])}")
    for entry in query["refused"]:
        flt, key = entry["filter"], entry["key"]
        try:
            index.query({"filter": flt}, now=T0)
            code, detail = "ok", ""
        except Problem as e:
            code, detail = e.code, e.detail
        ok = code == entry["error"] and entry.get("detail_names", "") in detail
        if key == "near":   # a refused place is not repeated in the words
            ok = ok and flt["near"] not in detail
        rest = {k: v for k, v in flt.items() if k != key and not (key == "near" and k == "km")}
        ok = ok and told(lambda: index.query({"filter": rest}, now=T0)) == "ok"
        check(f"query refused: {flt} for its {key} ({entry['why']})", ok, f"{code}: {detail}")
    for case in query["filing"]:
        try:
            verify_record(copy.deepcopy(case["record"]), index.keys, now=T0)
            index.index_record(copy.deepcopy(case["record"]), now=T0)
            code, detail = "ok", ""
        except (Problem, RecordError) as e:
            code, detail = e.code, e.detail
        # a refused region's words name it, and the code to write instead when the file has one
        check(f"query filing refused: {case['name']}", code == case["error"] and case.get("detail_names", "") in detail
              and case.get("code", "") in detail, f"{code}: {detail}")


def check_bases(bases: dict) -> None:
    """vectors/bases.json: every pairwise distance recomputed by this implementation's own
    haversine (aep.geo), the no_gate marks recomputed from it, every place's point in geo's one canonical spelling,
    and every place's region in the form a Record's block accepts."""
    gate_lines = (20, 50, 90, 100)

    def point_of(base: dict, name: str) -> str:
        for place in base["places"]:
            if place["name"] == name:
                return place["point"]
        if base["named_area"]["name"] == name:
            return base["named_area"]["point"]
        raise KeyError(name)

    for base_key, base in bases["bases"].items():
        for pair in bases["pairs"][base_key]:
            km = distance_km(point_of(base, pair["from"]), point_of(base, pair["to"]))
            check(f"bases {base_key}: {pair['from']}-{pair['to']} distance", abs(km - pair["km"]) < 0.1, f"got {km:.3f}")
            want_gate = [line for line in gate_lines if abs(pair["km"] - line) <= 2]
            check(f"bases {base_key}: {pair['from']}-{pair['to']} no_gate", pair["no_gate"] == want_gate, f"got {pair['no_gate']}")
        for place in base["places"]:
            parsed = parse_point(place["point"])
            check(f"bases {base_key}: {place['name']} point is one canonical spelling", parsed is not None and format_point(*parsed) == place["point"])
            fake = {"ext": {"index.v1": {"region": [place["region"]]}}}
            try:
                check_index_block(fake)
                check(f"bases {base_key}: {place['name']} region {place['region']} is a region a block accepts", True)
            except RecordError as e:
                check(f"bases {base_key}: {place['name']} region {place['region']} is a region a block accepts", False, str(e))
    for edge in bases["edge"]["pairs"]:
        km = distance_km(edge["a"], edge["b"])
        check(f"bases edge: {edge['note']}", abs(km - edge["km"]) < 0.1, f"got {km:.3f}")
    # edge.money (the EUR and the three-decimal currency, KWD) is read here: a Money round-trip is the schema-level
    # assertion (a table of each currency's exponent is an operator's, outside the package).
    from aep import schema
    money_def = schema.defs()["Money"]
    for entry in bases["edge"]["money"]:
        money = {"amount": entry["amount"], "currency": entry["currency"]}
        check(f"bases edge money: {entry['note']}", schema.problem(money, money_def) is None)


def check_a2a_binding(cards: dict, re_: dict, book: KeyBook) -> None:
    """vectors/cards.json's bob_card_interfaces and vectors/records_envelopes.json's a2a_request/a2a_status_update
    (the A2A binding, spec/aep-a2a-binding.md). verify_record already runs check_interfaces_block on the Card (it
    is part of every Record's shape check), so bob_card_interfaces verifying whole is also the ext block's own
    check; the two carried Records verify under the issuing Actor's key, with data_bytes, content_digest and
    foreign carried verbatim, and the second's parent names the first."""
    bob_interfaces = cards["bob_card_interfaces"]
    try:
        verify_record(bob_interfaces, book, now=T0)
        check("a2a: bob_card_interfaces verifies", True)
    except Exception as e:   # noqa: BLE001 - any exception here is a failure of the vector or the reference
        check("a2a: bob_card_interfaces verifies", False, f"{type(e).__name__}: {e}")
    block = bob_interfaces["ext"]["interfaces.v1"][0]
    check("a2a: bob_card_interfaces names the A2A protocol and version", block["protocol"] == "a2a" and block["version"] == "1.0")
    req, status = re_["a2a_request"], re_["a2a_status_update"]
    for name, rec in (("a2a_request", req), ("a2a_status_update", status)):
        try:
            verify_record(rec, book, now=T0)
            check(f"a2a: {name} verifies", True)
        except Exception as e:   # noqa: BLE001
            check(f"a2a: {name} verifies", False, f"{type(e).__name__}: {e}")
        check(f"a2a: {name} carries foreign.protocol a2a", rec["body"]["foreign"]["protocol"] == "a2a")
        check(f"a2a: {name}'s content_digest matches its data_bytes", payload_digest_problem(rec["body"]) is None)
    check("a2a: a2a_status_update's parent names a2a_request", status["parent"] == f"{req['issuer']}/{req['id']}@{req['v']}")
    ext = re_["a2a_extension_request"]
    check("a2a: a2a_extension_request names UCP's A2A extension in foreign.extensions",
          ext["body"]["foreign"].get("extensions") == ["https://ucp.dev/2026-08-25/specification/reference"])


def check_payment_bindings(re_: dict, book: KeyBook) -> None:
    """vectors/records_envelopes.json's UCP, AP2 and x402 Records (spec/aep-ucp-binding.md §8,
    spec/aep-x402-binding.md §8): each verifies, carries its content type and foreign.protocol, its content_digest
    matches its data_bytes, its parent names what it answers, and the x402 payment passes x402_payto_problem."""
    ref = lambda r: f"{r['issuer']}/{r['id']}@{r['v']}"   # noqa: E731
    names = {"a2a_extension_request": ("application/aep.a2a+json", "a2a", None),
             "ucp_complete_checkout": ("application/aep.ucp+json", "ucp", None),
             "ucp_order_event": ("application/aep.ucp+json", "ucp", "ucp_complete_checkout"),
             "ap2_checkout_receipt": ("application/aep.ap2+json", "ap2", "ucp_complete_checkout"),
             "x402_payment_required": ("application/aep.x402+json", "x402", "a2a_request"),
             "x402_payment_payload": ("application/aep.x402+json", "x402", "x402_payment_required"),
             "x402_settlement": ("application/aep.x402+json", "x402", "x402_payment_payload")}
    for name, (ct, proto, parent) in names.items():
        rec = re_[name]
        try:
            verify_record(rec, book, now=T0)
            check(f"payment bindings: {name} verifies", True)
        except Exception as e:   # noqa: BLE001
            check(f"payment bindings: {name} verifies", False, f"{type(e).__name__}: {e}")
        check(f"payment bindings: {name} is {ct} with foreign.protocol {proto}",
              rec["body"]["content_type"] == ct and rec["body"]["foreign"]["protocol"] == proto)
        check(f"payment bindings: {name}'s content_digest matches its data_bytes", payload_digest_problem(rec["body"]) is None)
        if parent:
            check(f"payment bindings: {name}'s parent names {parent}", rec.get("parent") == ref(re_[parent]))
    bob = re_["x402_payment_required"]["issuer"]
    check("payment bindings: x402_payment_payload pays a payTo bob signed",
          x402_payto_problem(re_["x402_payment_required"], re_["x402_payment_payload"], bob) is None)


def check_payment_extension(re_: dict, book: KeyBook) -> None:
    """vectors/records_envelopes.json's payment_request and payment_receipt (spec/aep-payment.md §7): each Envelope
    verifies with the Record it carries, the block of that Record is in force for the Envelope's recipient
    (payment_block), the request's to the last second of its Record's exp, and the receipt names the request and
    repeats its amount."""
    for name in ("payment_request", "payment_receipt"):
        env = re_[name]
        try:
            envmod.verify(env, book, ingress=True, now=T0)
            verify_record(env["body"], book, now=T0, envelope_from=env["from"], envelope_iat=parse_ts(env["iat"]))
            check(f"payment.v1: {name} verifies, Envelope and Record", True)
        except Exception as e:   # noqa: BLE001
            check(f"payment.v1: {name} verifies, Envelope and Record", False, f"{type(e).__name__}: {e}")
        check(f"payment.v1: {name}'s block is in force", payment_block(env["body"], env, T0) == env["body"]["ext"]["payment.v1"])
    request, receipt = (re_[name]["body"] for name in ("payment_request", "payment_receipt"))
    last = parse_ts(request["exp"])
    check("payment.v1: payment_request's block is in force to the last second of its Record's exp, and not after it",
          payment_block(request, re_["payment_request"], last) is not None and payment_block(request, re_["payment_request"], last + 1) is None)
    check("payment.v1: payment_receipt names payment_request and repeats its amount",
          receipt["ext"]["payment.v1"]["request_ref"] == f"{request['issuer']}/{request['id']}@{request['v']}"
          and receipt["ext"]["payment.v1"]["amount"] == request["ext"]["payment.v1"]["amount"])


def main(vdir: str) -> int:
    load = lambda n: json.load(open(os.path.join(vdir, n), encoding="utf-8"))
    keys, jcs, cards, re_, ra, inv = (load(n) for n in ("keys.json", "jcs.json", "cards.json", "records_envelopes.json",
                                                       "requests_attestations.json", "invalid.json"))
    # keys and ids
    for a in keys["actors"]:
        sk = SigningKey.from_seed(bytes.fromhex(a["sig_seed"]))
        check(f"id {a['name']}", actor_id(sk.pub, a["actor_type"]) == a["id"] and parse_actor_id(a["id"])[2] == sk.pub)
        if "enc_seed" in a:
            check(f"enc pub {a['name']}", canon.b64u(EncKey.from_seed(bytes.fromhex(a["enc_seed"])).pub) == a["enc_pub"])
    check("id uses did:key varint prefix", keys["multikey_of_zero_key"].startswith("z6Mk"))
    # JCS
    for c in jcs["valid"]:
        check(f"jcs {c['name']}", canon.canonical(c["object"]).hex() == c["canonical_hex"])
    for c in jcs["invalid"]:
        try:
            canon.canonical(c["object"])
            check(f"jcs rejects {c['name']}", False)
        except ValueError as e:
            check(f"jcs rejects {c['name']}", c["error"] in str(e), str(e))
    for c in jcs["invalid_text"]:
        try:
            canon.check_values(canon.loads(c["text"]))
            check(f"jcs refuses to read {c['name']}", False)
        except ValueError as e:
            check(f"jcs refuses to read {c['name']}", c["error"] in str(e), str(e))
    # Cards
    book = KeyBook()
    gw = verify_card_chain([cards["gateway_card"]], now=T0)
    book.add_card(gw)
    chain = cards["alice_chain"]
    for i, c in enumerate(chain):
        inp = b"aep/1/record" + b"\x00" + record_sig_input(c) + b"\x00" + c["sigs"][0]["signed_at"].encode()
        check(f"card v{c['v']} sig input", inp.hex() == cards["alice_sig_inputs_hex"][i])
        check(f"card v{c['v']} content digest", card_digest(c) == cards["alice_content_digests"][i])
    cur = verify_card_chain(chain, now=T0)
    check("alice full chain", cur["v"] == 3)
    for c in chain:
        book.add_card(c, current=False)   # every version: a retired key verifies what it signed while in force (§11.5)
    reduced = key_events(chain)
    check("alice reduced chain", [c["v"] for c in reduced] == cards["alice_reduced_chain_versions"]
          and verify_card_chain(reduced, now=T0)["v"] == 3)
    book.add_card(cur)
    v1, v2, v3 = chain
    dev = [k for k in v2["body"]["keys"] if k.get("purpose") == "sig" and "delegation" in k]
    check("v2 is an ordinary version: device key dev-1 added, commitments unchanged",
          len(dev) == 1 and dev[0]["kid"] == "dev-1" and not is_key_event(v1, v2)
          and dev[0]["delegation"] == f"{v2['issuer']}/{cards['alice_device_delegation']['id']}@1"
          and v2["body"]["recovery_key_hash"] == v1["body"]["recovery_key_hash"])
    dev3 = [k for k in v3["body"]["keys"] if k.get("purpose") == "sig" and "delegation" in k]
    check("the device key says since when it is in force: valid_from is the iat of v2, and v3 repeats it",
          dev[0].get("valid_from") == v2["iat"] and len(dev3) == 1 and dev3[0].get("valid_from") == v2["iat"])
    nkh = lambda c: next(k for k in c["body"]["keys"] if k["purpose"] == "sig" and "delegation" not in k).get("next_key_hash")
    check("v3 is a rotation: new primary key, fresh next_key_hash, same recovery_key_hash",
          is_key_event(v2, v3) and nkh(v3) != nkh(v2) and v3["body"]["recovery_key_hash"] == v2["body"]["recovery_key_hash"])
    try:
        bk = KeyBook()
        bk.add_card(chain[0])
        verify_record(cards["alice_device_delegation"], bk, now=T0)
        check("device delegation verifies under the primary key", True)
    except RecordError as e:
        check("device delegation verifies under the primary key", False, str(e))
    try:
        again = cards["alice_v2_again"]
        verify_card_chain([chain[0], chain[1]], now=T0)
        verify_card_chain([chain[0], again], now=T0)
        check("v2 told twice: both verify, they name the same keys, and the smaller content digest is the one kept",
              same_step(chain[1], again)
              and card_digest(min(chain[1], again, key=digest_bytes)) == cards["alice_v2_kept_digest"])
    except RecordError as e:
        check("v2 told twice", False, str(e))
    try:
        fork = cards["alice_fork_v3"]
        verify_card_chain([chain[0], chain[1], fork], now=T0)
        check("fork: a second rotation by the committed key that names another next key (a Directory-level fact)",
              fork["v"] == 3 and not same_step(chain[2], fork))
    except RecordError as e:
        check("fork branches", False, str(e))
    try:
        rec = verify_card_chain([chain[0], cards["alice_recovery"]], now=T0)
        check("recovery version verifies over the key-event base v1 and becomes current",
              rec["v"] == 2 and recovery_key(rec["body"]) is not None and len(rec["sigs"]) == 2
              and rec["body"]["recovery_key_hash"] != v1["body"]["recovery_key_hash"])
    except RecordError as e:
        check("recovery version", False, str(e))
    bob = verify_card_chain([cards["bob_card"]], now=T0)
    try:
        check("a name in scope agent may begin with a digit when it holds a letter (bob_card_digit_first, §4.2)",
              verify_card_chain([cards["bob_card_digit_first"]], now=T0)["body"]["handles"] == ["11vask.agent"])
    except RecordError as e:
        check("bob_card_digit_first", False, str(e))
    book.add_card(bob)
    # carol: commitments added by v2, a rotation in v3, an edit in v4
    k1, k2, k3, k4 = cards["carol_chain"]
    try:
        check("carol full chain", verify_card_chain(cards["carol_chain"], now=T0)["v"] == 4)
        kept = key_events(cards["carol_chain"])
        check("the version that adds the commitments is a key event and stays in the reduced chain",
              is_key_event(k1, k2) and not is_key_event(k3, k4)
              and [c["v"] for c in kept] == cards["carol_reduced_chain_versions"] == [1, 2, 3, 4]
              and verify_card_chain(kept, now=T0)["v"] == 4)
        rec = verify_card_chain([k1, k2, cards["carol_recovery"]], now=T0)
        check("a recovery version may take the version that added the commitments as its base",
              rec["v"] == 3 and recovery_key(rec["body"]) is not None)
        one, two = [k1, k2, cards["carol_recovery"]], [k1, k2, k3, cards["carol_recovery_over_v3"]]
        check("one recovery key, two recoveries over different bases: each verifies after its base, and together they "
              "are a fork of the recovery key, recorded at the lower v (a Directory-level fact)",
              verify_card_chain(two, now=T0)["v"] == 4 and recovery_pub(one[-1]) == recovery_pub(two[-1])
              and not same_recovery(one[-1], two[-1]) and recovery_fork(one, two) and recovery_fork(two, one)
              and min(one[-1]["v"], two[-1]["v"]) == cards["carol_recovery_fork_v"] == 3)
    except RecordError as e:
        check("carol chain", False, str(e))
    # Record and Envelopes
    rec = re_["record"]
    inp = b"aep/1/record" + b"\x00" + record_sig_input(rec) + b"\x00" + rec["sigs"][0]["signed_at"].encode()
    check("record sig input", inp.hex() == re_["record_sig_input_hex"])
    check("record canonical", canon.canonical(rec).hex() == re_["record_canonical_hex"])
    try:
        verify_record(rec, book, now=T0)
        check("record verifies under alice's current key", True)
    except RecordError as e:
        check("record verifies under alice's current key", False, str(e))
    try:
        verify_record(re_["record_by_retired_key_in_force"], book, now=T0)
        check("record signed by sig-1 before the v3 rotation still verifies (§11.5)", True)
    except RecordError as e:
        check("record signed by sig-1 before the v3 rotation still verifies (§11.5)", False, str(e))
    try:
        served = KeyBook()               # what a verifier holds that resolved after the rotation: [v1, v3] and no v2
        for c in reduced:
            served.add_card(c, current=False)
        served.add_card(cur)
        served.add_delegation(cards["alice_device_delegation"])
        verify_record(re_["record_by_device_key"], served, now=T0)
        check("record signed by the device key between v2 and v3 verifies from the reduced chain (§11.5)",
              [c["v"] for c in reduced] == [1, 3])
    except RecordError as e:
        check("record signed by the device key between v2 and v3 verifies from the reduced chain (§11.5)", False, str(e))
    # what can be found says how in ext["index.v1"] (§9.3); a room is listed by a payload of its own (§10.5)
    try:
        lst, room = re_["listing"], re_["room_listing"]
        verify_record(lst, book, now=T0)
        verify_record(room, book, now=T0)
        block = lst["ext"]["index.v1"]
        check("listing verifies, its tags in their one form, one of them a search's #자전거, its region KR-26 (§9.3)",
              all(index_tag(t) == t for t in block["tags"]) and index_tag("#자전거") in block["tags"] and block["region"] == ["KR-26"])
        check("room listing names its issuer's room at a version, repeats its settings and has no exp (§10.5)",
              room["body"]["content_type"] == "application/aep.room+json" and room["body"]["data"]["ctx"].endswith("@1")
              and room["body"]["data"]["ctx"].startswith(room["issuer"] + "/")
              and room["body"]["data"]["read"] == "public" and "exp" not in room)
    except RecordError as e:
        check("listing and room listing verify", False, str(e))
    # A room's versions, each signed by a controller of the one before (Profiles §10.5)
    for name in ("context_chain", "context_chain_unread_members"):
        try:
            verify_context_chain(re_[name], book)
            check(f"{name}: each later version follows the one before it, signed by a controller of it (§10.5)", True)
        except RecordError as e:
            check(f"{name} verifies", False, str(e))
    chain = re_["context_chain"]
    check("context_chain keeps its first issuer and id, v 1 to 3, the later ones signed by bob",
          {(v["issuer"], v["id"]) for v in chain} == {(chain[0]["issuer"], chain[0]["id"])} and [v["v"] for v in chain] == [1, 2, 3]
          and [v["sigs"][0]["actor"] for v in chain] == [chain[0]["issuer"], chain[1]["sigs"][0]["actor"], chain[1]["sigs"][0]["actor"]]
          and chain[1]["sigs"][0]["actor"] != chain[0]["issuer"])
    try:
        verify_record(copy.deepcopy(chain[1]), book, now=T0)
        check("a later version alone does not verify: its issuer did not sign it (Core §6)", False)
    except RecordError as e:
        check("a later version alone does not verify: its issuer did not sign it (Core §6)", e.code == "unauthorized", str(e))
    env0 = re_["envelope_l0"]
    check("envelope l0 sig input", (b"aep/1/envelope\x00" + envmod.sig_input(env0)).hex() == re_["envelope_l0_sig_input_hex"])
    try:
        envmod.verify(env0, book, ingress=True, now=T0)
        check("envelope l0 verifies", True)
    except RecordError as e:
        check("envelope l0 verifies", False, str(e))
    try:
        envf = copy.deepcopy(re_["envelope_foreign_cosignature"])
        envmod.verify(envf, book, ingress=True, now=T0)
        kept = verify_record(envf["body"], book, now=T0, envelope_from=envf["from"], envelope_iat=parse_ts(envf["iat"]))
        check("a co-signature in another suite is dropped and the Envelope and its Record verify (§6.2)",
              [s["actor"] for s in kept["sigs"]] == [envf["from"]])
    except RecordError as e:
        check("a co-signature in another suite is dropped and the Envelope and its Record verify (§6.2)", False, str(e))
    # §11.2: a key of the reserved suite ml-dsa-65 is listed and ignored, and its entries are dropped
    try:
        pq = verify_card_chain(copy.deepcopy([cards["bob_card"], cards["bob_card_pq"]]), now=T0)
        check("bob_card_pq verifies, keeps its ml-dsa-65 key, and sig-1 stays its primary key (§11.2)",
              pq["v"] == 2 and primary_key(pq["body"])["kid"] == "sig-1"
              and [k["alg"] for k in pq["body"]["keys"] if k["kid"] == "pq-1"] == ["ml-dsa-65"])
        pq_book = KeyBook()
        pq_book.add_card(cards["bob_card"], current=False)
        pq_book.add_card(pq)
        kept = verify_record(copy.deepcopy(re_["record_pq_cosigned"]), pq_book, now=T0)
        check("record_pq_cosigned verifies on sig-1's entry, and the ml-dsa-65 entry is dropped (§6.2, §11.2)",
              [(s["kid"], s["alg"]) for s in kept["sigs"]] == [("sig-1", "ed25519")])
    except RecordError as e:
        check("bob_card_pq and record_pq_cosigned verify (§11.2)", False, str(e))
    # Profiles §11.4: of a recipient's enc keys, the newest of a suite the sender implements
    try:
        xw_book = KeyBook()
        xw_book.add_card(verify_card_chain(copy.deepcopy([cards["bob_card"], cards["bob_card_xwing"]]), now=T0))
        check("bob_card_xwing verifies, and a sender of the MTI suite alone seals to the key bob_card_xwing_sealed_to names (§11.4)",
              xw_book.enc_key(cards["bob_card"]["issuer"])["kid"] == cards["bob_card_xwing_sealed_to"])
    except RecordError as e:
        check("bob_card_xwing verifies (§11.4)", False, str(e))
    # Profiles §13: the evaluator, each case's delegations alone, under alice's Owner
    from aep.delegation import authorize
    auth_book = KeyBook()
    auth_book.add_card(verify_card_chain([cards["owner_card"]], now=T0))
    auth_book.add_card(cur)
    for case in cards["authorizations"]:
        got = authorize(case["needed"], agent=case["agent"], owner=case["owner"], counterparty=case["counterparty"],
                        delegations=copy.deepcopy(case["delegations"]), keys=auth_book, now=T0)
        check(f"authorization: {case['name']} (Profiles §13)", got == case["expected"], str(got))
    env1 = re_["envelope_l1"]
    try:
        envmod.verify(env1, book, ingress=True, now=T0)
        be = EncKey.from_seed(bytes.fromhex(next(a["enc_seed"] for a in keys["actors"] if a["name"] == "bob")))
        opened = envmod.open_body(env1, env1["to"], {"enc-1": be})
        check("envelope l1 verifies and opens", opened == rec)
        verify_record(opened, book, now=T0, envelope_from=env1["from"], envelope_iat=parse_ts(env1["iat"]))
        check("envelope l1 record passes from ∈ sigs and signed_at bounds", True)
    except RecordError as e:
        check("envelope l1", False, str(e))
    # one Record sealed for three recipients (§11.4 explicit recipients): each opens it with its own key, a fourth cannot
    s3 = re_["sealed_three"]
    held = {a["id"]: EncKey.from_seed(bytes.fromhex(a["enc_seed"])) for a in keys["actors"] if "enc_seed" in a}
    wraps = s3["enc"]["recipients"]
    check("sealed for three: one wrap per recipient, sorted by to", [w["to"] for w in wraps] == sorted({w["to"] for w in wraps}) and len(wraps) == 3)
    check("sealed for three: L1's nonce", canon.unb64u(s3["body"])[:12].hex() == re_["l1_nonce_hex"])
    for w, scalar, info in zip(wraps, re_["sealed_three_ephemeral_scalars_hex"], re_["sealed_three_hpke_info_hex"]):
        check(f"sealed for three: ek and info of {w['to'][:16]}", w["ek"] == canon.b64u(EncKey.from_seed(bytes.fromhex(scalar)).pub)
              and info == (s3["id"] + "\x00" + s3["from"] + "\x00" + w["to"]).encode().hex())
        try:
            check(f"sealed for three: {w['to'][:16]} opens it", envmod.open_body(s3, w["to"], {w["kid"]: held[w["to"]]}) == rec)
        except RecordError as e:
            check(f"sealed for three: {w['to'][:16]} opens it", False, str(e))
    owner = next(a for a in keys["actors"] if a["name"] == "owner")
    try:
        envmod.open_body(s3, owner["id"], {"enc-1": held[s3["from"]]})
        check("sealed for three: a fourth finds no wrap", False)
    except RecordError as e:
        check("sealed for three: a fourth finds no wrap", e.code == "unsupported", str(e))
    # request, delivered, revocation, Gateway list
    req = ra["sync_request"]
    g_id = gw["issuer"]
    inp = b"aep/1/request\x00" + canon.canonical({k: v for k, v in req.items() if k != "sig"}) + b"\x00POST /v1/mailbox/sync\x00" + g_id.encode()
    check("request sig input", inp.hex() == ra["sync_request_sig_input_hex"])
    try:
        reqmod.verify(req, "POST /v1/mailbox/sync", g_id, book, reqmod.ReplayCache(), now=T0 + 60)
        check("request verifies", True)
    except RecordError as e:
        check("request verifies", False, str(e))
    # The controller's removal of an Envelope from a room (§10.4): its route is the path as sent, ctx percent-encoded.
    rm, rm_route = ra["room_remove_request"], ra["room_remove_route"]
    check("room removal route names the room", rm_route == "POST /v1/rooms/" + urllib.parse.quote(rm["actor"] + "/01JC7X0000000000000000RM01@1", safe="") + "/remove")
    rm_inp = b"aep/1/request\x00" + canon.canonical({k: v for k, v in rm.items() if k != "sig"}) + b"\x00" + rm_route.encode() + b"\x00" + g_id.encode()
    check("room removal sig input", rm_inp.hex() == ra["room_remove_request_sig_input_hex"])
    try:
        reqmod.verify(rm, rm_route, g_id, book, reqmod.ReplayCache(), now=T0 + 90)
        check("room removal verifies on its route", True)
    except RecordError as e:
        check("room removal verifies on its route", False, str(e))
    try:
        reqmod.verify(rm, "POST /v1/mailbox/sync", g_id, book, reqmod.ReplayCache(), now=T0 + 90)
        check("room removal verifies on no other route", False)
    except RecordError as e:
        check("room removal verifies on no other route", e.code == "unauthorized", str(e))
    try:
        att = ra["delivered_attestation"]
        verify_record(att, book, now=T0 + 120)
        denv = ra["delivered_envelope"]
        envmod.verify(denv, book, ingress=True, now=T0 + 120)
        verify_record(denv["body"], book, now=T0 + 120, envelope_from=denv["from"], envelope_iat=parse_ts(denv["iat"]))
        check("delivered attestation and envelope verify", "exp" not in att)
        from aep.envelope import envelope_digest
        check("delivered names the L1 Envelope's digest", att["body"]["claims"]["envelopes"][0]["digest"] == envelope_digest(env1) == ra["envelope_l1_digest"])
        check("delivered issuer is the Gateway the recipient's Card names", att["issuer"] == book.home_gateway(att["body"]["claims"]["mailbox"]))
        rev = ra["revocation"]
        verify_record(rev, book, now=T0 + 1200)
        check("revocation verifies and names <actor id>#<kid>", rev["subject"] == f"{rev['issuer']}#dev-1" and "exp" not in rev)
        glist = ra["gateway_list"]
        verify_record(glist, book, now=T0)
        entry = glist["body"]["data"]["gateways"][0]
        check("signed Gateway list verifies and names the Gateway", glist["body"]["content_type"] == "application/aep.gateways+json"
              and entry["id"] == g_id and entry["registration"] in ("open", "gated"))
    except RecordError as e:
        check("delivered attestation / revocation / gateway list", False, str(e))
    # invalid inputs
    for case in inv["cases"]:
        code = None
        try:
            kind, obj = case["kind"], case["object"]
            _ = (kind, obj)
        except Exception as e:
            check(f"invalid: {case.get('name')}", False, f"malformed case: {e}")
            continue
        try:
            kind, obj = case["kind"], case["object"]
            if kind == "record":
                verify_record(obj, book, now=T0)
            elif kind == "envelope":
                envmod.verify(obj, book, ingress=True, now=T0)
            elif kind == "envelope+record":
                envmod.verify(obj, book, ingress=True, now=T0)
                verify_record(obj["body"], book, now=T0, envelope_from=obj["from"], envelope_iat=parse_ts(obj["iat"]))
            elif kind.startswith("request:"):
                reqmod.verify(obj, kind.split(":", 1)[1], g_id, book, reqmod.ReplayCache(), now=T0 + 60)
            elif kind == "chain":
                verify_card_chain(obj["chain"], now=T0)
            elif kind == "context-chain":
                verify_context_chain(obj["chain"], book)
            elif kind == "x402-payto":
                # the x402 binding's rule (spec/aep-x402-binding.md §4): both Records verify, then the binding
                for rec in (obj["required"], obj["payment"]):
                    verify_record(rec, book, now=T0)
                problem = x402_payto_problem(obj["required"], obj["payment"], obj["seller"])
                if problem:
                    raise RecordError("invalid_request", problem)
            elif kind == "payment-block":
                # the Extension payment.v1 (spec/aep-payment.md §4 rule 1): the Envelope and its Record verify, and a
                # refusal of either is no pass here; what is refused is the block, which is not in force
                try:
                    envmod.verify(obj, book, ingress=True, now=T0)
                    verify_record(obj["body"], book, now=T0, envelope_from=obj["from"], envelope_iat=parse_ts(obj["iat"]))
                except RecordError as e:
                    raise AssertionError(f"the message itself is refused: {e}")
                if payment_block(obj["body"], obj, T0) is None:
                    raise RecordError("invalid_request", "the block is not in force")
            elif kind == "payload-digest":
                # the A2A binding's own addition (spec/aep-a2a-binding.md §4): not part of verify_record
                # itself (payload_digest_problem's own docstring says why), so checked here on its own
                problem = payload_digest_problem(obj["body"])
                if problem:
                    raise RecordError("invalid_request", problem)
        except RecordError as e:
            code = e.code
        except Exception as e:   # any other exception is a failure of the implementation, never a pass
            code = f"exception {type(e).__name__}"
        check(f"invalid: {case['name']}", code == case["expected_error"], f"got {code}")
    # revocations and what a Directory holds
    check_revocations(load("revocations.json"))
    # The notice (Profiles §9.3), and the two bases
    notices = load("notices.json")
    check_notices(notices, book)
    check_query_forms(notices["query"]["forms"])
    check_query(notices["query"], cards)
    check_bases(load("bases.json"))
    # The A2A binding (spec/aep-a2a-binding.md)
    check_a2a_binding(cards, re_, book)
    check_payment_bindings(re_, book)
    check_payment_extension(re_, book)
    print(f"\n{fails} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "..", "vectors")))
