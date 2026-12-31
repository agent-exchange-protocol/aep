# SPDX-License-Identifier: Apache-2.0
"""Generate the reference vectors (AEP §20) with fixed seeds, times, ids and nonces.

Run from ref/:  python tools/gen_vectors.py ../vectors
Every value is produced by the reference implementation; nothing is typed by hand.
"""
from __future__ import annotations

import copy
import json
import os
import sys
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aep import canon, crypto, envelope as envmod, request as reqmod  # noqa: E402
from aep.crypto import EncKey, SigningKey, sha256  # noqa: E402
from aep.ids import actor_id, multikey  # noqa: E402
from aep.envelope import envelope_digest  # noqa: E402
from aep.gateway import GATEWAYS_CT, ROOM_LISTING_CT  # noqa: E402
from aep.geo import distance_km  # noqa: E402
from aep.record import (card_digest, digest_bytes, env_ref, key_events, key_ref, make_card, new_record, parse_ts,  # noqa: E402
                        record_sig_input, rfc3339, sign_record)

T0 = parse_ts("2026-11-07T12:00:00Z")
B64U = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
SEEDS = {
    "alice_sig": bytes([0x11] * 32), "alice_enc": bytes([0x12] * 32), "alice_next": bytes([0x13] * 32),
    "alice_recovery": bytes([0x14] * 32), "alice_dev": bytes([0x17] * 32), "alice_next2": bytes([0x18] * 32),
    "alice_recovered_sig": bytes([0x15] * 32), "alice_recovered_recovery": bytes([0x16] * 32), "alice_recovered_next": bytes([0x1A] * 32),
    "alice_other_next2": bytes([0x1B] * 32),
    "carol_sig": bytes([0x71] * 32), "carol_next": bytes([0x72] * 32), "carol_recovery": bytes([0x73] * 32),
    "carol_next2": bytes([0x74] * 32), "carol_recovered_sig": bytes([0x75] * 32),
    "carol_recovered_recovery": bytes([0x76] * 32), "carol_recovered_next": bytes([0x77] * 32),
    "carol_second_sig": bytes([0x78] * 32), "carol_second_recovery": bytes([0x79] * 32), "carol_second_next": bytes([0x7A] * 32),
    "bob_sig": bytes([0x21] * 32), "bob_enc": bytes([0x22] * 32),
    "owner_sig": bytes([0x31] * 32),
    "gateway_sig": bytes([0x41] * 32),
    "content_key": bytes([0x51] * 32), "nonce": bytes([0x52] * 12), "ephemeral": bytes([0x53] * 32),
    "carol_enc": bytes([0x7B] * 32),
    "three_ephemeral": [bytes([0x54] * 32), bytes([0x55] * 32), bytes([0x56] * 32)],
    "corpus_card_sig": bytes([0x81] * 32),   # the public Card of notices.json's query corpus, a Card of its own
    "corpus_direct_sig": bytes([0x82] * 32),   # the direct Card of that corpus, whose notice is found and it is not
}
IDS = {"alice_card": "01JC7A0000000000000000AC01", "bob_card": "01JC7B0000000000000000BC01", "alice_dev_deleg": "01JC7D0000000000000000DL01",
       "gw_card": "01JC7G0000000000000000GC01", "payload": "01JC7P0000000000000000PL01",
       "envelope_l0": "01JC7E0000000000000000EL00", "envelope_l1": "01JC7E0000000000000000EL01",
       "request": "01JC7R0000000000000000RQ01", "delivered": "01JC7D0000000000000000DA01",
       "delivered_env": "01JC7E0000000000000000EDL1", "revocation": "01JC7V0000000000000000RV01",
       "gateway_list": "01JC7L0000000000000000GL01", "carol_card": "01JC7C0000000000000000CC01",
       "payload_dev": "01JC7P0000000000000000PL04", "sealed_three": "01JC7E0000000000000000EL03",
       "room_remove": "01JC7R0000000000000000RQ02", "room": "01JC7X0000000000000000RM01",
       "listing": "01JC7S0000000000000000LS01", "room_listing": "01JC7S0000000000000000RL01",
       "room_chain": "01JC7X0000000000000000RM03", "room_unread": "01JC7X0000000000000000RM04", "room_before": "01JC7X0000000000000000RM02",
       "room_stray": "01JC7X0000000000000000RM05",
       "a2a_request": "01JC7A2A00000000000000AR01", "a2a_status": "01JC7A2A00000000000000AS01",
       "a2a_extension_request": "01JC7A2A00000000000000AX01", "ucp_complete": "01JC7C0C00000000000000UC01",
       "ucp_order_event": "01JC7C0C00000000000000UO01", "ap2_receipt": "01JC7C0C00000000000000AP01",
       "x402_required": "01JC7C0C00000000000000XR01", "x402_payment": "01JC7C0C00000000000000XP01",
       "x402_settlement": "01JC7C0C00000000000000XS01",
       "payment_request": "01JC7P0000000000000000PY01", "payment_receipt": "01JC7P0000000000000000PY02",
       "payment_request_env": "01JC7E0000000000000000EPY1", "payment_receipt_env": "01JC7E0000000000000000EPY2"}


def room_version(issuer: str, rid: str, v: int, roles: list, epoch: int, signer: str, kid: str, key: SigningKey,
                 extra: dict | None = None) -> dict:
    """A version of a room's context (Profiles §10.5) of `issuer`, its members with their roles, signed by `signer`
    alone at T0 + v seconds: the first version by its issuer, a later one by a controller of the version before."""
    body = {"kind": "room", "members": [{"id": who, "role": role, "since_epoch": 1} for who, role in sorted(roles)],
            "acl": {"read": "members", "write": "members", "invite": "controller"}, "join": "invite", "epoch": epoch,
            **(extra or {})}
    rec = new_record(issuer, "context", body, ttl=None, summary="Climbing partners", rid=rid, v=v, iat=T0 + v)
    return sign_record(rec, signer, kid, key, signed_at=T0 + v)


def hexb(b: bytes) -> str:
    return b.hex()


OTHER_GATEWAY = actor_id(SigningKey.from_seed(bytes([0x61] * 32)).pub, "gateway")   # a second Gateway that only appears by ID


def nested(levels: int, innermost: list) -> list:
    """`levels` arrays inside one another, the innermost being `innermost`."""
    value = innermost
    for _ in range(levels - 1):
        value = [value]
    return value


def H(key: SigningKey) -> str:
    return canon.b64u(sha256(key.pub))


def main(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    a, ae, an, an2, ar = (SigningKey.from_seed(SEEDS["alice_sig"]), EncKey.from_seed(SEEDS["alice_enc"]),
                          SigningKey.from_seed(SEEDS["alice_next"]), SigningKey.from_seed(SEEDS["alice_next2"]),
                          SigningKey.from_seed(SEEDS["alice_recovery"]))
    ad = SigningKey.from_seed(SEEDS["alice_dev"])   # a device key (§11.1): purpose sig with a delegation
    b, be = SigningKey.from_seed(SEEDS["bob_sig"]), EncKey.from_seed(SEEDS["bob_enc"])
    o = SigningKey.from_seed(SEEDS["owner_sig"])
    g = SigningKey.from_seed(SEEDS["gateway_sig"])
    A, B, O, G = actor_id(a.pub), actor_id(b.pub), actor_id(o.pub, "person"), actor_id(g.pub, "gateway")
    car, car_n, car_r, car_n2 = (SigningKey.from_seed(SEEDS[n])
                                 for n in ("carol_sig", "carol_next", "carol_recovery", "carol_next2"))
    C = actor_id(car.pub)
    ce = EncKey.from_seed(SEEDS["carol_enc"])   # on no Card of carol's: the third recipient of sealed_three only

    # 1. keys and ids ---------------------------------------------------------------------
    keys = {
        "note": "Test keys, published with the vectors: anyone can sign as these Actors, so register none of them at a "
                "Gateway others rely on. Ed25519 seeds are the 32-byte private keys (RFC 8032); X25519 seeds are the "
                "32-byte scalars. "
                "Actor ID = prefix + 'z' + base58btc(varint(multicodec) ‖ public key); ed25519-pub 0xed → bytes ed 01.",
        "actors": [
            {"name": "alice", "actor_type": "agent", "sig_seed": hexb(SEEDS["alice_sig"]), "sig_pub": canon.b64u(a.pub),
             "enc_seed": hexb(SEEDS["alice_enc"]), "enc_pub": canon.b64u(ae.pub), "id": A,
             "next_sig_seed": hexb(SEEDS["alice_next"]), "next_key_hash": H(an),
             "next2_sig_seed": hexb(SEEDS["alice_next2"]), "next2_key_hash": H(an2),
             "recovery_sig_seed": hexb(SEEDS["alice_recovery"]), "recovery_key_hash": H(ar),
             "device_sig_seed": hexb(SEEDS["alice_dev"]), "device_pub": canon.b64u(ad.pub)},
            {"name": "bob", "actor_type": "agent", "sig_seed": hexb(SEEDS["bob_sig"]), "sig_pub": canon.b64u(b.pub),
             "enc_seed": hexb(SEEDS["bob_enc"]), "enc_pub": canon.b64u(be.pub), "id": B},
            {"name": "carol", "actor_type": "agent", "sig_seed": hexb(SEEDS["carol_sig"]), "sig_pub": canon.b64u(car.pub), "id": C,
             "next_sig_seed": hexb(SEEDS["carol_next"]), "next_key_hash": H(car_n),
             "next2_sig_seed": hexb(SEEDS["carol_next2"]), "next2_key_hash": H(car_n2),
             "recovery_sig_seed": hexb(SEEDS["carol_recovery"]), "recovery_key_hash": H(car_r),
             "enc_seed": hexb(SEEDS["carol_enc"]), "enc_pub": canon.b64u(ce.pub)},
            {"name": "owner", "actor_type": "person", "sig_seed": hexb(SEEDS["owner_sig"]), "sig_pub": canon.b64u(o.pub), "id": O},
            {"name": "gateway", "actor_type": "gateway", "sig_seed": hexb(SEEDS["gateway_sig"]), "sig_pub": canon.b64u(g.pub), "id": G},
        ],
        "multikey_of_zero_key": multikey(bytes(32)),
    }
    dump(out_dir, "keys.json", keys)

    # 2. JCS ------------------------------------------------------------------------------
    jcs_cases = [
        {"name": "key order and unicode", "object": {"b": 1, "a": "é", "é": [3, 2, 1], "A": {"z": True, "y": " "}}},
        {"name": "integer bounds", "object": {"max": 2**53 - 1, "min": -(2**53 - 1), "zero": 0}},
        {"name": "escapes", "object": {"s": "line\nfeed \"quoted\" \\ back \u0000 nul"}},
        {"name": "empty containers", "object": {"a": [], "o": {}, "s": ""}},
        {"name": "32 levels of nesting with a number inside the innermost", "object": nested(32, [1])},
    ]
    for c in jcs_cases:
        c["canonical"] = canon.canonical(c["object"]).decode("utf-8")
        c["canonical_hex"] = hexb(canon.canonical(c["object"]))
    jcs_invalid = [
        {"name": "float", "object": {"amount": 1.5}, "error": "floating point is not allowed"},
        {"name": "null", "object": {"note": None}, "error": "null is not allowed; omit the field"},
        {"name": "integer over 2^53-1", "object": {"n": 2**53}, "error": "integer outside ±(2^53 − 1)"},
        {"name": "33 levels of nesting", "object": nested(33, []), "error": "JSON nested deeper than 32 levels"},
        {"name": "noncharacter in a string", "object": {"s": "\uffff"}, "error": "I-JSON string contains a surrogate or noncharacter"},
    ]
    # wire text a receiver refuses as it reads it (§5, §6.2): what a parser would round or nest too deep
    jcs_invalid_text = [
        {"name": "fraction that names an integer", "text": '{"v":1.0}', "error": "floating point is not allowed"},
        {"name": "exponent that names an integer", "text": "[1e2]", "error": "floating point is not allowed"},
        {"name": "fraction that rounds to a safe integer", "text": "[9007199254740991.4]", "error": "floating point is not allowed"},
        {"name": "33 levels of nesting", "text": "[" * 33 + "]" * 33, "error": "JSON nested deeper than 32 levels"},
        # the one a JavaScript port gets wrong by default: JSON.parse keeps the last; `duplicate` is the word every
        # implementation's message holds (§5: never a silent "last one wins")
        {"name": "a name repeated", "text": '{"a":1,"a":2}', "error": "duplicate"},
    ]
    dump(out_dir, "jcs.json", {"valid": jcs_cases, "invalid": jcs_invalid, "invalid_text": jcs_invalid_text})

    # 3. Cards and chain --------------------------------------------------------------------
    ep = [{"kind": "relay", "gateway": G, "url": "https://gw.example/v1"}]
    gw_card = make_card(g, actor_type="gateway", kid="gw-sig-1", endpoints=[{"kind": "relay", "gateway": G, "url": "https://gw.example/v1"}],
                        policy={"visibility": "public", "contact": "open"}, iat=T0 - 86400, rid=IDS["gw_card"],
                        profiles=["discovery.v1", "index.v1", "owner.v1", "sealed.v1"])
    caps = [{"name": "com.example.translate", "description": "KO→EN translation of legal documents", "tags": ["legal", "translation"]}]
    c1 = make_card(a, enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps, next_key_hash=H(an),
                   recovery_key_hash=H(ar), iat=T0 - 3600, rid=IDS["alice_card"],
                   profiles=["discovery.v1", "owner.v1", "sealed.v1"])   # later versions inherit them
    # the Agent-signed delegation that scopes alice's device key dev-1 (§11.1): issuer = subject = the Agent
    dev_deleg = new_record(A, "delegation", {"scope": [f"represent:{A}"], "key_kid": "dev-1"}, ttl=None,
                           subject=A, rid=IDS["alice_dev_deleg"], iat=T0 - 1800)
    sign_record(dev_deleg, A, "sig-1", a, signed_at=T0 - 1800)
    dev_key = {"kid": "dev-1", "pub": canon.b64u(ad.pub), "delegation": f"{A}/{IDS['alice_dev_deleg']}@1"}
    # v2: an ordinary version (a direct endpoint and a device key); next_key_hash and recovery_key_hash are inherited
    c2 = make_card(a, enc=ae, endpoints=ep + [{"kind": "direct", "url": "https://alice.example/aep", "spki": "MCowBQYDK2VuAyEA" + "A" * 43}],
                   handles=["alice.gw.agent"], owner=O, capabilities=caps, prev=c1, iat=T0 - 1800, device_keys=[dev_key])
    # v3: a rotation to the key v1 committed to, with a fresh next_key_hash; recovery_key_hash unchanged
    c3 = make_card(an, kid="sig-2", enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps,
                   next_key_hash=H(an2), prev=c2, iat=T0 - 600, device_keys=[dev_key])
    bob_card = make_card(b, enc=be, endpoints=ep, handles=["bob.gw.agent"], iat=T0 - 3000, rid=IDS["bob_card"],
                         profiles=["discovery.v1", "sealed.v1"])
    # a name in scope agent may begin with a digit when it holds a letter (§4.2)
    bob_digit_first = make_card(b, enc=be, endpoints=ep, handles=["11vask.agent"], iat=T0 - 3000, rid=IDS["bob_card"])
    # the A2A binding's one Card block (spec/aep-a2a-binding.md §3): a two-way pointer to
    # another protocol's own Agent Card, never a digest
    bob_interfaces = make_card(b, enc=be, endpoints=ep, handles=["bob.gw.agent"], iat=T0 - 3000, rid=IDS["bob_card"],
                               ext={"interfaces.v1": [{"protocol": "a2a", "version": "1.0",
                                                        "card": "https://bob.example.com/.well-known/agent-card.json"}]})
    # bob's v2 lists a key of the reserved signature suite ml-dsa-65 beside his Ed25519 key and carries an entry in it
    # (§11.2). Their bytes are placeholders of the right lengths, not a real ML-DSA-65 key or signature: a v1 reader
    # checks their form and length, keeps them and verifies nothing under them. pq-1 sorts before sig-1.
    pq_pub, pq_val = canon.b64u(bytes([0x5A]) * 1952), canon.b64u(bytes([0xA5]) * 3309)
    pq_key = {"kid": "pq-1", "purpose": "sig", "alg": "ml-dsa-65", "pub": pq_pub, "valid_from": rfc3339(T0 - 2000)}

    def with_pq_entry(rec, at):
        rec["sigs"] = canon.sort_sigs(rec["sigs"] + [{"actor": rec["issuer"], "kid": "pq-1", "signed_at": rfc3339(at),
                                                      "alg": "ml-dsa-65", "val": pq_val}], rec["issuer"])
        return rec
    bob_pq = make_card(b, enc=be, endpoints=ep, handles=["bob.gw.agent"], prev=bob_card, iat=T0 - 2000)
    bob_pq["body"]["keys"] = sorted(bob_pq["body"]["keys"] + [pq_key], key=lambda k: k["kid"])
    bob_pq["sigs"] = []
    with_pq_entry(sign_record(bob_pq, B, "sig-1", b, signed_at=T0 - 2000), T0 - 2000)
    # bob's v2 adds an enc key of the reserved suite hpke-xwing-sha256-chacha20, newer than his X25519 key. A sender
    # seals to the newest key of a suite it implements (Profiles §11.4): one that has only the MTI suite takes enc-1.
    # The key's 1,216 bytes are a placeholder of the right length.
    bob_xwing = make_card(b, enc=be, endpoints=ep, handles=["bob.gw.agent"], prev=bob_card, iat=T0 - 2000)
    bob_xwing["body"]["keys"].append({"kid": "enc-2", "purpose": "enc", "alg": "hpke-xwing-sha256-chacha20",
                                      "pub": canon.b64u(bytes([0x3C]) * 1216), "valid_from": rfc3339(T0 - 1900)})
    bob_xwing["body"]["supported"]["suites"].append("hpke-xwing-sha256-chacha20")
    bob_xwing["sigs"] = []
    sign_record(bob_xwing, B, "sig-1", b, signed_at=T0 - 2000)
    # alice's Owner, and three grants of the Owner to alice, each evaluated alone (Profiles §13): one without audience,
    # which is `*`; one with a cap, which the answer carries; one whose cap is negative, which authorizes nothing
    owner_card = make_card(o, actor_type="person", iat=T0 - 7200, rid="01JC7W0000000000000000OW01")

    def grant(rid, constraints=None):
        body = {"scope": ["disclose:contact"], **({"constraints": constraints} if constraints else {})}
        return sign_record(new_record(O, "delegation", body, ttl=30 * 86400, subject=A, rid=rid, iat=T0 - 60), O, "sig-1", o,
                           signed_at=T0 - 60)
    cap, negative = {"amount": "500", "currency": "USD"}, {"amount": "-5", "currency": "USD"}
    authorizations = [
        {"name": "a grant without audience authorizes any counterparty", "delegations": [grant("01JC7W0000000000000000GR01")],
         "expected": {}},
        {"name": "a grant with a cap answers with the cap", "delegations": [grant("01JC7W0000000000000000GR02", {"max_amount": cap})],
         "expected": {"max_amount": cap}},
        {"name": "a grant whose cap is negative authorizes nothing", "delegations": [grant("01JC7W0000000000000000GR03", {"max_amount": negative})],
         "expected": None},
    ]
    for case in authorizations:
        case.update({"needed": "disclose:contact", "agent": A, "owner": O, "counterparty": B})
    chain = [c1, c2, c3]
    # v2 told twice: the current key signs a second, different v2 that names the same keys. Not a fork (§4.1)
    c2_again = make_card(a, enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps, prev=c1, iat=T0 - 1700,
                         policy={"visibility": "public", "contact": "open"})
    # a fork at v3: the committed key signs a second rotation that names another next key; and the recovery
    # version that settles it (§4.1)
    c3_fork = make_card(an, kid="sig-2", enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps,
                        next_key_hash=H(SigningKey.from_seed(SEEDS["alice_other_next2"])), prev=c2, iat=T0 - 500,
                        device_keys=[dev_key])
    a_new, ar_new, an_new = (SigningKey.from_seed(SEEDS["alice_recovered_sig"]), SigningKey.from_seed(SEEDS["alice_recovered_recovery"]),
                             SigningKey.from_seed(SEEDS["alice_recovered_next"]))
    recovery = make_card(a_new, kid="sig-9", enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps,
                         next_key_hash=H(an_new), recovery_key_hash=H(ar_new), prev=c1, iat=T0 - 300, recovery=(ar, "recovery-1"))
    # carol starts without commitments (an L0 Card), adds both in v2, rotates in v3 and edits her policy in v4. The
    # version that adds the commitments is a key event: the rotation is checked against it, and a recovery may
    # take it as its base (§4.1, Appendix F.2)
    ch = ["carol.gw.agent"]
    k1 = make_card(car, endpoints=ep, handles=ch, iat=T0 - 3000, rid=IDS["carol_card"], profiles=["discovery.v1"])
    k2 = make_card(car, endpoints=ep, handles=ch, prev=k1, iat=T0 - 2000, next_key_hash=H(car_n), recovery_key_hash=H(car_r))
    k3 = make_card(car_n, kid="sig-2", endpoints=ep, handles=ch, prev=k2, iat=T0 - 1000, next_key_hash=H(car_n2))
    k4 = make_card(car_n, kid="sig-2", endpoints=ep, handles=ch, prev=k3, iat=T0 - 500,
                   policy={"visibility": "public", "contact": "open"})
    carol_chain = [k1, k2, k3, k4]
    car_new, car_r_new, car_n_new = (SigningKey.from_seed(SEEDS[n])
                                     for n in ("carol_recovered_sig", "carol_recovered_recovery", "carol_recovered_next"))
    carol_recovery = make_card(car_new, kid="sig-9", endpoints=ep, handles=ch, next_key_hash=H(car_n_new),
                               recovery_key_hash=H(car_r_new), prev=k2, iat=T0 - 300, recovery=(car_r, "recovery-1"))
    # the same recovery key signs a second recovery, over the rotation v3, which still committed to it, with other
    # keys. A recovery key signs one recovery: with carol_recovery this is a fork of the recovery key (§4.1)
    car_2, car_r2, car_n2b = (SigningKey.from_seed(SEEDS[n]) for n in ("carol_second_sig", "carol_second_recovery", "carol_second_next"))
    carol_recovery_over_v3 = make_card(car_2, kid="sig-10", endpoints=ep, handles=ch, next_key_hash=H(car_n2b),
                                       recovery_key_hash=H(car_r2), prev=k3, iat=T0 - 200, recovery=(car_r, "recovery-1"))
    dump(out_dir, "cards.json", {
        "note": "Record signature input = utf8('aep/1/record') ‖ 0x00 ‖ JCS(Record without sigs) ‖ 0x00 ‖ utf8(signed_at). "
                "Card content digest (prev, ETag) = SHA-256 of the JCS of the Record without sigs. Three kinds of version "
                "(§4.1): v2 is ordinary (adds a direct endpoint and the device key dev-1, keeps next_key_hash and "
                "recovery_key_hash); v3 is a rotation to the key v1 committed to, signed by that key, with a fresh "
                "next_key_hash; the reduced chain is [v1, v3]. alice_v2_again is a second v2 signed by the same key that "
                "names the same keys as alice_chain[1] (primary key, next_key_hash, recovery_key_hash): one step told "
                "twice, never a fork; a verifier that holds [v1] and receives both keeps the one whose content digest is "
                "smaller as raw bytes, alice_v2_kept_digest, in either order, and a verifier that holds alice_chain keeps "
                "it, because its current v is higher. alice_fork_v3 is a second rotation signed by the committed key "
                "that names another next_key_hash: with alice_chain[2] it is a fork, and the Actor is conflicted at v3. "
                "alice_recovery settles it over the key-event base v1: a purpose recovery key matching v1's "
                "recovery_key_hash, two issuer signatures, fresh primary key, next_key_hash and recovery_key_hash, and "
                "v 2 = the base's v + 1 (§4.1), which voids v2, v3 and the forked v3 alike: recovery outranks v. "
                "The device key dev-1 carries valid_from, the iat of v2, which enrolled it, and v3 repeats it: a "
                "verifier that is served [v1, v3] learns from v3's entry since when the key is in force (§11.5). "
                "carol_chain starts without commitments: v2 adds next_key_hash and recovery_key_hash and is a key "
                "event, v3 rotates to the key v2 committed to, v4 is ordinary; the chain a Directory serves is "
                "carol_reduced_chain_versions, [1, 2, 3, 4] (v4 is the current version), and carol_recovery is a "
                "recovery version over v2, at v 3. carol_recovery_over_v3 is a second recovery version signed by the "
                "same recovery key, over v3 (the rotation, which still committed to that key), at v 4, and it names "
                "other keys. Each of the two verifies after its own base. Together they are a fork of the recovery "
                "key although their bases differ, because a recovery key signs one recovery (§4.1): in either "
                "arrival order the Actor is dead, the fork is recorded at carol_recovery_fork_v, the lower of the two "
                "v, and what a Directory still serves is [v1, v2]. bob_card_digit_first is a Card of bob's that lists "
                "11vask.agent: in scope agent a name has at least three characters and at least one letter, which may "
                "stand anywhere (§4.2). bob_card_interfaces is bob's card again, with ext[\"interfaces.v1\"] naming the "
                "A2A agent card bob also answers directly at (the A2A binding, spec/aep-a2a-binding.md §3). "
                "bob_card_pq is bob's v2 over bob_card: it lists pq-1, a purpose sig key of the reserved suite "
                "ml-dsa-65 (§11.2), and carries an entry of that suite beside sig-1's. Its key (1,952 bytes) and its "
                "signature (3,309 bytes) are placeholders of the right lengths, not real ones. A v1 verifier keeps the "
                "key and ignores it: the primary key is still sig-1, the entry is dropped (§6.2), and the chain "
                "[bob_card, bob_card_pq] verifies on sig-1's signature alone. bob_card_xwing is bob's v2 over bob_card "
                "with a second enc key, enc-2, of the reserved suite hpke-xwing-sha256-chacha20 and a later valid_from "
                "(its 1,216 bytes a placeholder): a sender that implements only hpke-x25519-sha256-chacha20 seals to "
                "the key bob_card_xwing_sealed_to names, the newest of a suite it implements (Profiles §11.4). "
                "owner_card is alice's Owner. Each case of authorizations evaluates its delegations alone (Profiles "
                "§13) for agent, owner and counterparty at T0: expected is the chain's constraints, or null when "
                "nothing authorizes needed. An absent audience is *; a negative max_amount authorizes nothing.",
        "gateway_card": gw_card,
        "alice_chain": chain,
        "alice_sig_inputs_hex": [hexb(b"aep/1/record" + b"\x00" + record_sig_input(c) + b"\x00" + c["sigs"][0]["signed_at"].encode()) for c in chain],
        "alice_content_digests": [card_digest(c) for c in chain],
        "alice_reduced_chain_versions": [c["v"] for c in key_events(chain)],
        "alice_device_delegation": dev_deleg,
        "alice_v2_again": c2_again,
        "alice_v2_kept_digest": card_digest(min(c2, c2_again, key=digest_bytes)),
        "alice_fork_v3": c3_fork,
        "alice_recovery": recovery,
        "alice_recovery_seeds": {"new_sig_seed": hexb(SEEDS["alice_recovered_sig"]), "new_recovery_seed": hexb(SEEDS["alice_recovered_recovery"]),
                                 "new_next_seed": hexb(SEEDS["alice_recovered_next"])},
        "bob_card": bob_card,
        "bob_card_digit_first": bob_digit_first,
        "bob_card_interfaces": bob_interfaces,
        "bob_card_pq": bob_pq,
        "bob_card_xwing": bob_xwing,
        "bob_card_xwing_sealed_to": "enc-1",
        "owner_card": owner_card,
        "authorizations": authorizations,
        "carol_chain": carol_chain,
        "carol_reduced_chain_versions": [x["v"] for x in key_events(carol_chain)],
        "carol_recovery": carol_recovery,
        "carol_recovery_seeds": {"new_sig_seed": hexb(SEEDS["carol_recovered_sig"]),
                                 "new_recovery_seed": hexb(SEEDS["carol_recovered_recovery"]),
                                 "new_next_seed": hexb(SEEDS["carol_recovered_next"])},
        "carol_recovery_over_v3": carol_recovery_over_v3,
        "carol_recovery_over_v3_seeds": {"new_sig_seed": hexb(SEEDS["carol_second_sig"]),
                                         "new_recovery_seed": hexb(SEEDS["carol_second_recovery"]),
                                         "new_next_seed": hexb(SEEDS["carol_second_next"])},
        "carol_recovery_fork_v": min(carol_recovery["v"], carol_recovery_over_v3["v"]),
    })

    # 4. Record and Envelopes ----------------------------------------------------------------
    rec = new_record(A, "payload", {"content_type": "application/aep.message+json",
                                    "data": {"text": "Dinner next week? Thursday or Friday works for me."}},
                     ttl=7 * 86400, summary="Dinner next week?", rid=IDS["payload"], iat=T0)
    sign_record(rec, A, "sig-2", an, signed_at=T0)       # alice's current key after the v3 rotation; sig-1 is retired
    rec_input = b"aep/1/record" + b"\x00" + record_sig_input(rec) + b"\x00" + rec["sigs"][0]["signed_at"].encode()
    # signed by sig-1 at T0 − 900 s, while sig-1 was still alice's primary key: valid for good, although v3 retired it
    retired_ok = new_record(A, "payload", {"content_type": "application/aep.message+json", "data": {"text": "Signed before the rotation."}},
                            ttl=7 * 86400, rid="01JC7P0000000000000000PL00", iat=T0 - 900)
    sign_record(retired_ok, A, "sig-1", a, signed_at=T0 - 900)
    # signed by the device key dev-1 at T0 − 900 s, after v2 enrolled it and before v3: it verifies from the reduced
    # chain [v1, v3], because v3's entry for dev-1 says valid_from = the iat of v2 (§11.5)
    by_device = new_record(A, "payload", {"content_type": "application/aep.message+json", "data": {"text": "From my phone."}},
                           ttl=7 * 86400, rid=IDS["payload_dev"], iat=T0 - 900)
    sign_record(by_device, A, "dev-1", ad, signed_at=T0 - 900)
    # what can be found says how in ext["index.v1"] (Profiles §9.3): alice's used bicycle, tagged in English and in
    # Korean, in Busan (KR-26), and bob's listing of his room, which names the room's version and repeats its settings
    listing = new_record(A, "listing", {"kind": "used_product", "title": "Road bike, 54 cm",
                                        "price": {"amount": "480000", "currency": "KRW"}, "location": "KR-26"},
                         ttl=30 * 86400, profile="exchange.v1", summary="Used road bike in Busan",
                         ext={"index.v1": {"tags": ["used_goods", "bicycle", "자전거", "size-54"], "region": ["KR-26"]}},
                         rid=IDS["listing"], iat=T0)
    sign_record(listing, A, "sig-2", an, signed_at=T0)
    room_listing = new_record(B, "payload", {"content_type": "application/aep.room+json",
                                             "data": {"ctx": f"{B}/{IDS['room']}@1", "read": "public", "write": "members",
                                                      "join": "open", "about": "Rides and used bikes around Busan"}},
                              ttl=None, summary="Busan cyclists", ext={"index.v1": {"tags": ["bicycle", "부산"], "region": ["KR-26"]}},
                              rid=IDS["room_listing"], iat=T0)
    sign_record(room_listing, B, "sig-1", b, signed_at=T0)
    # Profiles §10.5 (every controller acts): the versions of alice's room. Each later version keeps the first
    # one's issuer and id, carries its v + 1 and is signed by a controller of the version before it; a version names its
    # controllers by role, and one that also carries controllers[] and predecessor is read by its roles.
    chain_id = IDS["room_chain"]
    room_chain = [room_version(A, chain_id, 1, [(A, "controller"), (B, "controller")], 1, A, "sig-2", an),
                  room_version(A, chain_id, 2, [(A, "member"), (B, "controller")], 1, B, "sig-1", b),
                  room_version(A, chain_id, 3, [(B, "controller")], 2, B, "sig-1", b)]
    unread_id = IDS["room_unread"]
    unread = [room_version(A, unread_id, 1, [(A, "controller"), (B, "controller")], 1, A, "sig-2", an,
                           {"controllers": [A], "predecessor": f"{A}/{IDS['room_before']}@3"}),
              room_version(A, unread_id, 2, [(A, "controller"), (B, "controller")], 1, B, "sig-1", b, {"join": "approval"})]

    # The A2A binding (spec/aep-a2a-binding.md §4) — a JSON-RPC SendMessage request
    # carried byte for byte in data_bytes (A2A's own JSON may hold floats and null, which a Record's data may
    # not, §6.2), and bob's later status update, parent = the request Record (a star, not a chain, §4.2 of the
    # binding doc). Both content_digest values are SHA-256 of the exact data_bytes they sit beside.
    a2a_request_json = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "SendMessage",
        "params": {"message": {"messageId": "a2a-msg-001", "role": "ROLE_USER",
                                "parts": [{"text": "Book the 7pm table for two."}]}},
    }, separators=(",", ":")).encode()
    a2a_request = new_record(A, "payload", {
        "content_type": "application/aep.a2a+json", "data_bytes": canon.b64u(a2a_request_json),
        "content_digest": canon.b64u(sha256(a2a_request_json)),
        "foreign": {"protocol": "a2a", "version": "1.0", "message_id": "a2a-msg-001"},
    }, ttl=7 * 86400, summary="Book the 7pm table for two.", rid=IDS["a2a_request"], iat=T0)
    sign_record(a2a_request, A, "sig-2", an, signed_at=T0)
    a2a_status_json = json.dumps({
        "jsonrpc": "2.0", "id": 1,
        "result": {"statusUpdate": {"taskId": "task-001", "contextId": "ctx-001",
                                     "status": {"state": "TASK_STATE_COMPLETED", "timestamp": rfc3339(T0 + 30)}}},
    }, separators=(",", ":")).encode()
    a2a_status_update = new_record(B, "payload", {
        "content_type": "application/aep.a2a+json", "data_bytes": canon.b64u(a2a_status_json),
        "content_digest": canon.b64u(sha256(a2a_status_json)),
        "foreign": {"protocol": "a2a", "version": "1.0", "context_id": "ctx-001", "task_id": "task-001"},
    }, ttl=7 * 86400, parent=f"{A}/{IDS['a2a_request']}@1", summary="Task completed", rid=IDS["a2a_status"], iat=T0 + 30)
    sign_record(a2a_status_update, B, "sig-1", b, signed_at=T0 + 30)

    # The payment bindings (spec/aep-ucp-binding.md, spec/aep-x402-binding.md) and the A2A binding's
    # foreign.extensions (spec/aep-a2a-binding.md §4): each a payload carrying the other protocol's JSON byte for
    # byte in data_bytes, content_digest its SHA-256, parent chaining the answers to what they answer.
    def carried(issuer, kid, key, ct, obj, foreign, rid, t, parent=None):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        r = new_record(issuer, "payload", {"content_type": ct, "data_bytes": canon.b64u(raw),
                                           "content_digest": canon.b64u(sha256(raw)), "foreign": foreign},
                       ttl=7 * 86400, rid=rid, iat=t, **({"parent": parent} if parent else {}))
        return sign_record(r, issuer, kid, key, signed_at=t)
    ucp_ext = "https://ucp.dev/2026-08-25/specification/reference"
    a2a_extension_request = carried(A, "sig-2", an, "application/aep.a2a+json", {
        "jsonrpc": "2.0", "id": 2, "method": "SendMessage",
        "params": {"message": {"messageId": "a2a-msg-002", "role": "ROLE_USER",
                               "parts": [{"data": {"a2a.ucp.checkout": {"line_items": [{"item": {"id": "sku-1"}, "quantity": 1}]}}}]}},
    }, {"protocol": "a2a", "version": "1.0", "message_id": "a2a-msg-002", "extensions": [ucp_ext]},
        IDS["a2a_extension_request"], T0)
    ucp = {"protocol": "ucp", "version": "2026-08-25"}
    ucp_complete = carried(A, "sig-2", an, "application/aep.ucp+json", {
        "operation": "complete_checkout", "ucp_agent": "https://platform.example/.well-known/ucp",
        "body": {"payment": {"instruments": [{"id": "pi-1", "handler_id": "gpay_1234",
                                               "credential": {"type": "PAYMENT_GATEWAY", "token": "eyJhbGciOiJFUzI1NiJ9.e30.c2ln~"}}]},
                 "ap2": {"checkout_mandate": "eyJhbGciOiJFUzI1NiJ9.e30.c2ln~WyJzYWx0Il0~"}},
    }, {**ucp, "context_id": "chk-001", "request_id": "idem-001"}, IDS["ucp_complete"], T0 + 60)
    complete_ref = f"{A}/{IDS['ucp_complete']}@1"
    ucp_order_event = carried(B, "sig-1", b, "application/aep.ucp+json", {
        "operation": "order_event",
        "body": {"id": "ord-001", "checkout_id": "chk-001", "fulfillment": {"status": "shipped"}, "total": 12.5, "note": None},
    }, {**ucp, "context_id": "chk-001", "request_id": "whk-001"}, IDS["ucp_order_event"], T0 + 120, complete_ref)
    ap2_checkout_receipt = carried(B, "sig-1", b, "application/aep.ap2+json", {
        "object": "checkout_receipt", "jwt": "eyJhbGciOiJFUzI1NiJ9.eyJzdGF0dXMiOiJzdWNjZXNzIn0.c2ln",
    }, {"protocol": "ap2", "request_id": "txn-001"}, IDS["ap2_receipt"], T0 + 90, complete_ref)
    x402 = {"protocol": "x402", "version": "2"}
    x402_req = {"scheme": "exact", "network": "eip155:8453", "amount": "10000",
                "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "payTo": "0x2222222222222222222222222222222222222222",
                "maxTimeoutSeconds": 60, "extra": {"name": "USDC", "version": "2"}}
    x402_payment_required = carried(B, "sig-1", b, "application/aep.x402+json", {
        "x402Version": 2, "resource": {"url": "https://bob.example/report", "description": "One report", "mimeType": "application/json"},
        "accepts": [x402_req],
    }, x402, IDS["x402_required"], T0 + 30, f"{A}/{IDS['a2a_request']}@1")
    x402_payment_payload = carried(A, "sig-2", an, "application/aep.x402+json", {
        "x402Version": 2, "accepted": x402_req,
        "payload": {"signature": "0x" + "ab" * 65, "authorization": {
            "from": "0x1111111111111111111111111111111111111111", "to": x402_req["payTo"], "value": "10000",
            "validAfter": "0", "validBefore": "1762520460", "nonce": "0x" + "00" * 31 + "01"}},
    }, x402, IDS["x402_payment"], T0 + 40, f"{B}/{IDS['x402_required']}@1")
    x402_settlement = carried(B, "sig-1", b, "application/aep.x402+json", {
        "success": True, "transaction": "0x" + "cd" * 32, "network": "eip155:8453",
        "payer": "0x1111111111111111111111111111111111111111",
    }, x402, IDS["x402_settlement"], T0 + 50, f"{A}/{IDS['x402_payment']}@1")

    # The Extension payment.v1 (spec/aep-payment.md): bob asks alice for a deposit at a payment page, and a minute
    # later says that it came. Each is a plain message with the block in ext, in bob's Envelope to alice: whether a
    # block is in force is read from the Record and its Envelope together (payment_block). The request runs out
    # with its Record's exp, as an offer does; the receipt is kept, so its Record has none (§6).
    def payment(block, text, rid, eid, t):
        r = new_record(B, "payload", {"content_type": "application/aep.message+json", "data": {"text": text}},
                       ttl=7 * 86400 if block["kind"] == "request" else None, ext={"payment.v1": block}, rid=rid, iat=t)
        sign_record(r, B, "sig-1", b, signed_at=t)
        return envmod.sign(envmod.new_envelope(B, A, r, ttl=86400, iat=t, eid=eid), "sig-1", b)
    deposit = {"amount": "4000", "currency": "USD"}
    deposit_text = "Deposit of 40.00 USD for the table of four on Thursday 19:00. It is booked once the deposit is in."
    payment_request = payment({"kind": "request", "amount": deposit, "url": "https://buy.stripe.com/5kA3fY9Lq2mX8wE4gh"},
                              deposit_text, IDS["payment_request"], IDS["payment_request_env"], T0)
    payment_receipt = payment({"kind": "receipt", "amount": deposit, "request_ref": f"{B}/{IDS['payment_request']}@1"},
                              "Deposit received, the table is booked.", IDS["payment_receipt"], IDS["payment_receipt_env"], T0 + 60)

    env0 = envmod.new_envelope(A, B, copy.deepcopy(rec), ttl=86400, iat=T0, eid=IDS["envelope_l0"])
    envmod.sign(env0, "sig-2", an)
    env0_input = b"aep/1/envelope" + b"\x00" + envmod.sig_input(env0)
    # the record co-signed by bob in a suite v1 does not have: a verifier drops that entry (§6.2) and keeps alice's
    cosigned = copy.deepcopy(rec)
    cosigned["sigs"].append({"actor": B, "kid": "sig-1", "signed_at": rfc3339(T0), "alg": "ed448", "val": "A" * 152})
    env_foreign = envmod.new_envelope(A, B, cosigned, ttl=86400, iat=T0, eid="01JC7E0000000000000000EL04")
    envmod.sign(env_foreign, "sig-2", an)
    # bob's Record signed by sig-1 and, as bob_card_pq lists it, under pq-1 in the reserved suite: it verifies on sig-1's
    pq_rec = new_record(B, "payload", {"content_type": "application/aep.message+json", "data": {"text": "Signed twice."}},
                        ttl=7 * 86400, rid="01JC7P0000000000000000PQ01", iat=T0)
    with_pq_entry(sign_record(pq_rec, B, "sig-1", b, signed_at=T0), T0)

    env1 = envmod.new_envelope(A, B, copy.deepcopy(rec), ttl=86400, iat=T0, eid=IDS["envelope_l1"])
    bob_enc = next(k for k in bob_card["body"]["keys"] if k["purpose"] == "enc")
    envmod.seal(env1, [(B, bob_enc)], content_key=SEEDS["content_key"], nonce=SEEDS["nonce"], eph_seeds=[SEEDS["ephemeral"]])
    envmod.sign(env1, "sig-2", an)
    assert envmod.open_body(env1, B, {"enc-1": be}) == rec
    # One Record sealed for three recipients at once (§11.4 explicit recipients), the sender alice among them, with the
    # content key and nonce of L1: the construction a room's Envelope uses for its members. Only the sealed body is
    # published, with the id and from it is bound to, because the Envelope around it would carry ctx (groups.v1).
    alice_enc = next(k for k in c3["body"]["keys"] if k["purpose"] == "enc")
    three = sorted([(A, alice_enc), (B, bob_enc), (C, {"kid": "enc-1", "pub": canon.b64u(ce.pub)})], key=lambda pair: pair[0])
    sealed3 = {"id": IDS["sealed_three"], "from": A, "body": copy.deepcopy(rec)}
    envmod.seal(sealed3, three, content_key=SEEDS["content_key"], nonce=SEEDS["nonce"], eph_seeds=SEEDS["three_ephemeral"])
    for to, held in ((A, ae), (B, be), (C, ce)):
        assert envmod.open_body(sealed3, to, {"enc-1": held}) == rec
    dump(out_dir, "records_envelopes.json", {
        "note": "record is signed by alice's current key sig-2 (the v3 rotation retired sig-1); "
                "record_by_retired_key_in_force is signed by sig-1 at T0 − 900 s, before that rotation, and stays valid (§11.5). "
                "record_by_device_key is signed by the device key dev-1 at the same moment, between v2, which enrolled "
                "it, and v3: it verifies for a verifier that holds only [v1, v3], from the valid_from on v3's entry. "
                "L0: plaintext body. L1: body = base64url(nonce ‖ ChaCha20-Poly1305(K, nonce, JCS(Record), aad)), "
                "aad = utf8(id) ‖ 0x00 ‖ utf8(from); K wrapped with HPKE base mode (DHKEM X25519, HKDF-SHA256, "
                "ChaCha20-Poly1305), info = utf8(id) ‖ 0x00 ‖ utf8(from) ‖ 0x00 ‖ utf8(to), empty aad. "
                "The ephemeral X25519 scalar is fixed here only to make ek reproducible. "
                "sealed_three is the record sealed once for alice, bob and carol (from alice, the sender among them) with "
                "L1's content key and nonce: one body and one wrap per recipient, each under its own info = utf8(id) ‖ 0x00 ‖ "
                "utf8(from) ‖ 0x00 ‖ utf8(to_i), the ephemeral scalars in the order of enc.recipients. It is the sealed body "
                "and enc only, with the id and from they are bound to, and no Envelope: one around it would name the room "
                "in ctx (groups.v1). carol's enc key is in keys.json and on none of her Cards. "
                "envelope_foreign_cosignature carries the record with a second entry in sigs[], bob's in a suite v1 does "
                "not have: a verifier drops that entry like one that does not verify, and the Envelope and its Record verify. "
                "record_pq_cosigned is bob's Record with two issuer entries, pq-1's in the reserved suite ml-dsa-65 (a "
                "placeholder value) and sig-1's in ed25519: verified against [bob_card, bob_card_pq] it stands on sig-1's "
                "entry alone, and the other is dropped (§6.2, §11.2). "
                "listing is a Record that says how it is found, in ext[\"index.v1\"] (Profiles §9.3): tags in "
                "NFKC_Casefold, in English and in Korean, and a region, ISO 3166-2 KR-26; a query with tag=자전거, with "
                "region=KR-26 or with region=KR finds it. room_listing is bob's listing of his room (Profiles §10.5): a "
                "payload of application/aep.room+json that names the room's context at its version and repeats its "
                "settings, with the room's title as summary and, like any Record, the block; it has no exp. "
                "context_chain is alice's room in three versions (Profiles §10.5: every controller acts): v1 by alice, "
                "who makes bob a controller beside her; v2 by bob, a controller of v1, which makes bob the only "
                "controller; v3 by bob, which takes alice out (epoch 2). Each version keeps alice as issuer and the "
                "room's id, carries the v of the one before + 1 and is signed by a controller of that one; a later "
                "version verifies only with the version before it (or as the room's Gateway serves it), not alone. "
                "context_chain_unread_members is a room whose v1 also carries controllers[] (alice alone) and "
                "predecessor, members the profile does not define and nothing reads; its roles make bob a controller, "
                "and his v2 follows it. "
                "a2a_request is alice's A2A SendMessage, a JSON-RPC request object carried byte for byte in "
                "data_bytes (the A2A binding, spec/aep-a2a-binding.md §4); a2a_status_update is bob's later "
                "StreamResponse (a statusUpdate), parent = a2a_request, foreign.task_id and context_id set. Each "
                "content_digest is SHA-256 of its own data_bytes. "
                "a2a_extension_request is alice's SendMessage with UCP's A2A extension in force, its URI in "
                "foreign.extensions (spec/aep-a2a-binding.md §4). ucp_complete_checkout, ucp_order_event and "
                "ap2_checkout_receipt are the UCP and AP2 binding's (spec/aep-ucp-binding.md §8); "
                "x402_payment_required, x402_payment_payload and x402_settlement the x402 binding's "
                "(spec/aep-x402-binding.md §8), the first two passing x402_payto_problem with bob as the seller. "
                "payment_request and payment_receipt are the Extension payment.v1's (spec/aep-payment.md §7): two "
                "Envelopes from bob to alice, each with a plain message that carries the block in ext[\"payment.v1\"], "
                "the receipt a minute after the request and naming it in request_ref; both blocks are in force for "
                "alice (payment_block), the request's until its Record's exp, and the receipt's Record has no exp.",
        "listing": listing,
        "room_listing": room_listing,
        "context_chain": room_chain,
        "context_chain_unread_members": unread,
        "a2a_request": a2a_request,
        "a2a_status_update": a2a_status_update,
        "a2a_extension_request": a2a_extension_request,
        "ucp_complete_checkout": ucp_complete,
        "ucp_order_event": ucp_order_event,
        "ap2_checkout_receipt": ap2_checkout_receipt,
        "x402_payment_required": x402_payment_required,
        "x402_payment_payload": x402_payment_payload,
        "x402_settlement": x402_settlement,
        "payment_request": payment_request,
        "payment_receipt": payment_receipt,
        "record": rec,
        "record_by_retired_key_in_force": retired_ok,
        "record_by_device_key": by_device,
        "record_sig_input_hex": hexb(rec_input),
        "record_canonical_hex": hexb(canon.canonical(rec)),
        "envelope_l0": env0,
        "envelope_l0_sig_input_hex": hexb(env0_input),
        "envelope_foreign_cosignature": env_foreign,
        "record_pq_cosigned": pq_rec,
        "envelope_l1": env1,
        "envelope_l1_sig_input_hex": hexb(b"aep/1/envelope" + b"\x00" + envmod.sig_input(env1)),
        "l1_content_key_hex": hexb(SEEDS["content_key"]), "l1_nonce_hex": hexb(SEEDS["nonce"]),
        "l1_ephemeral_scalar_hex": hexb(SEEDS["ephemeral"]),
        "l1_aad_hex": hexb(IDS["envelope_l1"].encode() + b"\x00" + A.encode()),
        "l1_hpke_info_hex": hexb(IDS["envelope_l1"].encode() + b"\x00" + A.encode() + b"\x00" + B.encode()),
        "sealed_three": sealed3,
        "sealed_three_ephemeral_scalars_hex": [hexb(seed) for seed in SEEDS["three_ephemeral"]],
        "sealed_three_hpke_info_hex": [hexb(IDS["sealed_three"].encode() + b"\x00" + A.encode() + b"\x00" + to.encode()) for to, _ in three],
    })

    # The notice (Profiles §9.3), index.v1's own content type and the one generic findable thing
    notices = notice_vectors(A, an, B, b, T0, chain, bob_card)
    dump(out_dir, "notices.json", notices)

    # 5. Signed request, delivered, revocation, Gateway list ------------------------------------------
    req = reqmod.make(B, "sig-1", b, "POST /v1/mailbox/sync", G, {"cursor": "0", "limit": 20, "wait": 30},
                      iat=T0 + 60, rid=IDS["request"])
    req_input = b"aep/1/request" + b"\x00" + canon.canonical({k: v for k, v in req.items() if k != "sig"}) \
        + b"\x00" + b"POST /v1/mailbox/sync" + b"\x00" + G.encode()
    # The controller's removal of an Envelope from its room (§10.4, Profiles §10.5): the route is the path as sent, with
    # the context reference percent-encoded.
    room_route = "POST /v1/rooms/" + quote(B + "/" + IDS["room"] + "@1", safe="") + "/remove"
    room_remove = reqmod.make(B, "sig-1", b, room_route, G, {"from": A, "id": IDS["envelope_l1"]}, iat=T0 + 90, rid=IDS["room_remove"])
    room_remove_input = b"aep/1/request" + b"\x00" + canon.canonical({k: v for k, v in room_remove.items() if k != "sig"}) \
        + b"\x00" + room_route.encode() + b"\x00" + G.encode()
    att = new_record(G, "attestation", {"kind": "delivered", "at": rfc3339(T0 + 120),
                                        "claims": {"mailbox": B, "envelopes": [{"id": IDS["envelope_l1"], "digest": envelope_digest(env1)}],
                                                   "cursor_from": "1", "cursor_to": "1", "accepted_at": rfc3339(T0 + 1)}},
                     ttl=None, subject=env_ref(A, IDS["envelope_l1"]), rid=IDS["delivered"], iat=T0 + 120)
    sign_record(att, G, "gw-sig-1", g, signed_at=T0 + 120)
    denv = envmod.new_envelope(G, A, att, ttl=7 * 86400, iat=T0 + 120, eid=IDS["delivered_env"])
    envmod.sign(denv, "gw-sig-1", g)
    rev = new_record(A, "revocation", {"reason": "compromise", "effective_at": rfc3339(T0 + 1000)}, ttl=None,
                     subject=key_ref(A, "dev-1"), rid=IDS["revocation"], iat=T0 + 1200)
    sign_record(rev, A, "sig-2", an, signed_at=T0 + 1200)   # the current primary key revokes the compromised device key
    glist = new_record(G, "payload", {"content_type": GATEWAYS_CT,
                                      "data": {"gateways": [{"id": G, "url": "https://gw.example/v1", "registration": "open",
                                                             "profiles": ["discovery.v1", "index.v1", "owner.v1", "sealed.v1"],
                                                             "scopes": ["gw.agent"]}]}},
                       ttl=30 * 86400, rid=IDS["gateway_list"], iat=T0 - 86400)
    sign_record(glist, G, "gw-sig-1", g, signed_at=T0 - 86400)
    dump(out_dir, "requests_attestations.json", {
        "note": "Request signature input = utf8('aep/1/request') ‖ 0x00 ‖ JCS(object without sig) ‖ 0x00 ‖ "
                "utf8(route) ‖ 0x00 ‖ utf8(gateway id). A delivered attestation has no exp (durable evidence); its "
                "claims.envelopes[] carries {id, digest}, digest = SHA-256(JCS(whole Envelope)); a sender accepts it only "
                "from the Gateway the recipient's Card names (§10.1). The revocation, signed by alice's current primary key, names her device key as <actor id>#<kid> with "
                "effective_at before its own iat (backdated to the suspected compromise, §11.5). gateway_list is the signed "
                "list served at /.well-known/aep/gateways (§9.4): it says which Gateway issues which handle scope and "
                "which Profiles each implements. room_remove_request is the room controller's removal of one Envelope (§10.4), "
                "signed over room_remove_route, the path as sent with the context reference percent-encoded.",
        "sync_request": req, "sync_request_sig_input_hex": hexb(req_input),
        "room_remove_request": room_remove, "room_remove_route": room_route, "room_remove_request_sig_input_hex": hexb(room_remove_input),
        "delivered_attestation": att, "delivered_envelope": denv,
        "envelope_l1_digest": envelope_digest(env1),
        "revocation": rev,
        "gateway_list": glist,
    })

    # 6. Revocations and what a Directory holds (§11.5, Appendix F.3 I5, F.5) ----------------------------
    dump(out_dir, "revocations.json", revocation_vectors(chain, dev_deleg, an, ep, O))

    # 7. Invalid inputs -------------------------------------------------------------------------
    invalid = []

    def bad(name, obj, kind, error, note=None):
        invalid.append({"name": name, "kind": kind, "object": obj, "expected_error": error, **({"note": note} if note else {})})

    def resign(card, key, kid, signed_at):
        card["sigs"] = []
        return sign_record(card, card["issuer"], kid, key, signed_at=signed_at)

    r = copy.deepcopy(rec)
    r["sigs"][0]["val"] = canon.b64u(an.sign(crypto.TAG_ENVELOPE, record_sig_input(r), r["sigs"][0]["signed_at"].encode()))
    bad("record signed under the envelope tag", r, "record", "unauthorized")
    r = copy.deepcopy(rec)
    r["sigs"] = []
    sign_record(r, A, "sig-1", a, signed_at=T0)
    bad("record signed by a retired key after its retirement", r, "record", "unauthorized",
        "sig-1 was retired by the v3 rotation at T0 − 600 s; it verifies only signatures dated before that (§11.5)")
    r = copy.deepcopy(rec)
    r["sigs"] = []
    sign_record(r, A, "sig-1", a, signed_at=T0 - 600)
    bad("record signed by a retired key at its replacement's own second", r, "record", "unauthorized",
        "the v3 rotation is dated T0 − 600 s; sig-1 is in force until, and not including, that second, which belongs to "
        "the version that no longer lists it (§11.5)")

    r = copy.deepcopy(by_device)
    r["sigs"] = []
    sign_record(r, A, "dev-1", ad, signed_at=T0 - 2400)
    bad("record signed by a device key before its valid_from", r, "record", "unauthorized",
        "dev-1 is in force from T0 − 1800 s, the valid_from on its entry; the Record's own iat is later, which is allowed (§11.5)")
    r = copy.deepcopy(rec)
    r["sigs"] = []
    sign_record(r, A, "sig-1", a, signed_at=T0 - 7200)
    bad("record signed before the signer's first Card version", r, "record", "unauthorized",
        "alice's v1 is dated T0 − 3600 s and this signature T0 − 7200 s. A key without valid_from is in force from the iat "
        "of the earliest version that lists it, and before the first version no key was; the 300 s a verifier allows "
        "there do not reach an hour (§11.5)")
    r = copy.deepcopy(rec)
    r["body"]["data"]["text"] = "edited"
    bad("record body edited after signing", r, "record", "unauthorized")
    r = copy.deepcopy(rec)
    r["sigs"][0]["signed_at"] = rfc3339(T0 - 1)
    bad("signed_at changed after signing", r, "record", "unauthorized")
    r = copy.deepcopy(rec)
    r["summary"] = "x" * 281
    bad("summary over 280 characters", r, "record", "invalid_request")
    r = new_record(A, "payload", {"content_type": "application/x-test", "data": {}}, ttl=86400, rid="01JC7X0000000000000000XX01", iat=T0)
    r["evidence"] = [f"{B}/01JC7Y0000000000000000YY01@1", f"{B}/01JC7Y0000000000000000YY01@1"]   # duplicate keys
    sa = rfc3339(T0)
    r["sigs"] = [{"actor": A, "kid": "sig-2", "alg": "ed25519", "signed_at": sa,
                  "val": canon.b64u(an.sign(crypto.TAG_RECORD, record_sig_input(r), sa.encode()))}]
    bad("duplicate entries in a set array (evidence)", r, "record", "invalid_request", "order is the writer's; duplicates are not")
    r = copy.deepcopy(rec)
    r["parent"] = f"{B}/01JC7Y0000000000000000YY01"
    bad("unpinned reference inside a Record", r, "record", "invalid_request")

    e = copy.deepcopy(env0)
    e["iat"], e["exp"] = rfc3339(T0 + 3600), rfc3339(T0 + 7200)
    envmod.sign(e, "sig-2", an)
    bad("iat more than 300 s in the future (checked at T0 ingress)", e, "envelope", "invalid_request")
    e = copy.deepcopy(env0)
    e["iat"], e["exp"] = rfc3339(T0 - 7200), rfc3339(T0 - 3600)
    envmod.sign(e, "sig-2", an)
    bad("expired envelope", e, "envelope", "expired")
    e = copy.deepcopy(env0)
    e["ctx"] = f"{A}/01JC7Y0000000000000000YY01@1"
    envmod.sign(e, "sig-2", an)
    bad("both to and ctx", e, "envelope", "invalid_request")
    r = copy.deepcopy(rec)
    r["ctx"], r["sigs"] = f"{A}/01JC7Y0000000000000000YY01@1", []
    e = copy.deepcopy(env0)
    del e["to"]
    e["ctx"], e["body"] = r["ctx"], sign_record(r, A, "sig-2", an, signed_at=T0)
    envmod.sign(e, "sig-2", an)
    bad("Envelope with ctx, at L0 and L1", e, "envelope", "unsupported",
        "ctx belongs to groups.v1: an L0 or L1 implementation refuses the Envelope and never stores it as a message; an "
        "L2 one reads it as a room's (§5, §20 #13)")
    e = copy.deepcopy(env0)
    e["v"] = 2
    envmod.sign(e, "sig-2", an)
    bad("Envelope v 2", e, "envelope", "unsupported", "the Envelope of this specification is v 1 (§5, §21)")
    e = copy.deepcopy(env0)
    e["exp"] = rfc3339(T0 + 7 * 86400 + 1)
    envmod.sign(e, "sig-2", an)
    bad("exp more than 7 days after iat", e, "envelope", "invalid_request", "exp − iat ≤ 7 days (§5)")
    r = sign_record(new_record(A, "payload", {"content_type": "application/aep.message+json", "data": {"text": "dated back"}},
                               ttl=86400, rid="01JC7P0000000000000000PL05", iat=T0 - 400), A, "sig-2", an, signed_at=T0 - 400)
    e = envmod.new_envelope(A, B, r, ttl=86400, iat=T0, eid="01JC7E0000000000000000EL05")
    envmod.sign(e, "sig-2", an)
    bad("sender's own signature dated more than 300 s before iat", e, "envelope+record", "unauthorized",
        "the Record verifies alone; the sender's own entries sit within iat ± 300 s of the Envelope that carries them, "
        "so this one is dropped and the Record has no verifying entry by its issuer (§5)")
    e = copy.deepcopy(env0)
    e["sig"]["actor"] = B
    bad("sig.actor differs from from", e, "envelope", "unauthorized")
    e = copy.deepcopy(env0)
    e["from"] = B
    envmod.sign(e, "sig-1", b)
    bad("forged from: B forwards A's Record bare in body", e, "envelope+record", "unauthorized",
        "the Envelope verifies; the Record check Envelope.from ∈ sigs[].actor fails (§11.3)")
    e = copy.deepcopy(env1)
    e["body"] = e["body"][:-4] + ("AAAA" if not e["body"].endswith("AAAA") else "BBBB")
    bad("ciphertext altered (signature covers the base64url string)", e, "envelope", "unauthorized")
    e = copy.deepcopy(env0)
    e["sig"]["val"] = e["sig"]["val"][:85] + B64U[B64U.index(e["sig"]["val"][-1]) | 1]
    bad("sig.val another text of the same signature bytes (a bit that encodes no byte is set)", e, "envelope", "unauthorized",
        "a binary value has one text, the canonical one of its bytes; a signature written otherwise verifies under no key (§6.2)")
    inner = new_record(B, "payload", {"content_type": "application/aep.message+json", "data": {"text": "carried"}},
                       ttl=7 * 86400, rid="01JC7P0000000000000000PL02", iat=T0 + 3 * 86400)
    sign_record(inner, B, "sig-1", b, signed_at=T0 + 3 * 86400)
    outer = new_record(A, "payload", {"content_type": "application/aep.message+json", "data": {"text": "with attachment"}},
                       ttl=86400, rid="01JC7P0000000000000000PL03", iat=T0, attached=[inner])
    sign_record(outer, A, "sig-2", an, signed_at=T0)
    e = envmod.new_envelope(A, B, outer, ttl=86400, iat=T0, eid="01JC7E0000000000000000EL02")
    envmod.sign(e, "sig-2", an)
    bad("attached Record whose signature is dated after iat + 300 s", e, "envelope+record", "unauthorized",
        "a carried signature is bounded by signed_at ≤ iat + 300 s (§5)")
    q = copy.deepcopy(req)
    bad("sync request replayed on the ack route", q, "request:POST /v1/mailbox/ack", "unauthorized")
    q = reqmod.make(B, "sig-1", b, "POST /v1/mailbox/sync", OTHER_GATEWAY, {"cursor": "0"}, iat=T0 + 60, rid="01JC7R0000000000000000RQ02")
    bad("request signed for another Gateway", q, "request:POST /v1/mailbox/sync", "unauthorized")
    # §8: a sig that is missing or malformed is unauthorized, any other missing field and a clock outside the window
    # (a request past its exp included) invalid_request
    e = copy.deepcopy(env0)
    del e["sig"]
    bad("Envelope without sig", e, "envelope", "unauthorized", "a sig that is missing or malformed authenticates nothing (§8)")
    e = copy.deepcopy(env0)
    e["sig"]["val"] = 1
    bad("Envelope whose sig.val is not a string", e, "envelope", "unauthorized")
    q = copy.deepcopy(req)
    del q["rid"]
    bad("sync request without rid", q, "request:POST /v1/mailbox/sync", "invalid_request")
    q = copy.deepcopy(req)
    del q["sig"]
    bad("sync request without sig", q, "request:POST /v1/mailbox/sync", "unauthorized")
    q = reqmod.make(B, "sig-1", b, "POST /v1/mailbox/sync", G, {"cursor": "0"}, iat=T0 - 100, rid="01JC7R0000000000000000RQ03")
    q["exp"] = rfc3339(T0 + 30)
    q["sig"]["val"] = canon.b64u(b.sign(crypto.TAG_REQUEST, *reqmod._input(q, "POST /v1/mailbox/sync", G)))
    bad("sync request past its exp", q, "request:POST /v1/mailbox/sync", "invalid_request",
        "exp passed 30 s before the request is handled at T0 + 60 s, while iat is within 300 s of it: a clock outside the window (§8, §10.4)")
    stolen = make_card(a, enc=ae, endpoints=ep, owner=O, next_key_hash=H(an_new), recovery_key_hash=H(ar_new), prev=c1, iat=T0 - 200,
                       recovery=(a, "recovery-1"))   # the current (stolen) key posing as the recovery key
    bad("recovery version whose recovery key is not the one v1 committed to", {"chain": [c1, stolen]}, "chain", "unauthorized")
    half = copy.deepcopy(recovery)
    half["sigs"] = [s for s in half["sigs"] if s["kid"] == "recovery-1"]   # the new active key did not sign
    bad("recovery version without the new active key's signature", {"chain": [c1, half]}, "chain", "unauthorized")
    swapped = make_card(a, enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps, prev=c1, iat=T0 - 1800)
    swapped["body"]["recovery_key_hash"] = H(ar_new)   # the current key tries to replace the recovery key
    resign(swapped, a, "sig-1", T0 - 1800)
    bad("ordinary version changes recovery_key_hash", {"chain": [c1, swapped]}, "chain", "unauthorized",
        "recovery_key_hash changes only in a recovery version (§4.1)")
    recommit = make_card(a, enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps, prev=c1, iat=T0 - 1800)
    recommit["body"]["keys"] = [dict(k, next_key_hash=H(an2)) if k["kid"] == "sig-1" else k for k in recommit["body"]["keys"]]
    resign(recommit, a, "sig-1", T0 - 1800)
    bad("ordinary version re-commits next_key_hash", {"chain": [c1, recommit]}, "chain", "unauthorized",
        "next_key_hash changes only in a rotation or recovery version (§4.1)")
    over_ordinary = make_card(a_new, kid="sig-9", enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps,
                              next_key_hash=H(an_new), recovery_key_hash=H(ar_new), prev=c2, iat=T0 - 300, recovery=(ar, "recovery-1"))
    bad("recovery version over an ordinary version instead of a key event", {"chain": [c1, c2, over_ordinary]}, "chain", "unauthorized",
        "the base of a recovery version is a key event (§4.1)")
    far = copy.deepcopy(recovery)
    far["v"] = 9
    far["sigs"] = []
    sign_record(far, A, "sig-9", a_new, signed_at=T0 - 300)
    sign_record(far, A, "recovery-1", ar, signed_at=T0 - 300)
    bad("recovery version not at v+1 of its base", {"chain": [c1, far]}, "chain", "unauthorized",
        "a recovery version is v+1 of its base, whatever the branches it voids carry (§4.1)")
    l0 = make_card(b, enc=be, endpoints=ep, iat=T0 - 3000, rid="01JC7B0000000000000000BC03")
    half_grown = make_card(b, enc=be, endpoints=ep, prev=l0, iat=T0 - 2900)
    half_grown["body"]["keys"] = [dict(k, next_key_hash=H(an2)) if k["kid"] == "sig-1" else k for k in half_grown["body"]["keys"]]
    resign(half_grown, b, "sig-1", T0 - 2900)
    bad("ordinary version adds next_key_hash without recovery_key_hash", {"chain": [l0, half_grown]}, "chain", "invalid_request",
        "the two commitments are present together or absent together (§4.1)")
    badgw = make_card(b, enc=be, endpoints=[{"kind": "relay", "gateway": "not-an-actor-id", "url": "https://gw.example/v1"}],
                      iat=T0 - 3000, rid="01JC7B0000000000000000BC04")
    bad("Card whose relay endpoint names no Actor ID", {"chain": [badgw]}, "chain", "invalid_request")
    # §4.1: an Actor ID names a key by its multicodec prefix; one that decodes to no key of its type is malformed, and
    # a well-formed secp256k1 one is a binding's suite, not Core's
    crossed = make_card(b, enc=be, endpoints=ep, iat=T0 - 3000, rid="01JC7B0000000000000000BC05")
    crossed["issuer"] = "agent:" + multikey(b.pub, "secp256k1")
    resign(crossed, b, "sig-1", T0 - 3000)
    bad("Card whose issuer puts an Ed25519 key under the secp256k1 prefix", {"chain": [crossed]}, "chain", "invalid_request",
        "a secp256k1 key in an Actor ID is 33 bytes, compressed; 32 bytes under e7 01 name no secp256k1 key (§4.1)")
    secp_card = make_card(b, enc=be, endpoints=ep, iat=T0 - 3000, rid="01JC7B0000000000000000BC06")
    secp_card["issuer"] = "agent:" + multikey(b"\x02" + b.pub, "secp256k1")
    resign(secp_card, b, "sig-1", T0 - 3000)
    bad("Card of a secp256k1 Actor ID", {"chain": [secp_card]}, "chain", "unsupported",
        "the Actor ID is well formed; its suite is not registered by Core (§4.1)")
    # §11.2: the reserved signature suite ml-dsa-65. Its key is listed and ignored; a signature in it counts for nothing
    r = copy.deepcopy(rec)
    r["sigs"][0]["alg"] = "ml-dsa-65"
    bad("Record whose issuer signed only under the reserved suite's name", r, "record", "unsupported",
        "the value is a genuine Ed25519 signature by sig-2, labelled ml-dsa-65: an entry in a suite the verifier lacks "
        "is dropped whatever its value (§6.2, §11.2), and no entry of the issuer is left")
    c = copy.deepcopy(bob_pq)
    c["sigs"] = [s for s in c["sigs"] if s["kid"] == "pq-1"]
    bad("Card whose issuer signed only in the reserved suite", {"chain": [bob_card, c]}, "chain", "unsupported",
        "bob_card_pq without sig-1's entry: its one entry, pq-1's, is in a suite the verifier lacks, so it is dropped "
        "and the issuer has no entry left (§6.2, §11.2)")
    c = copy.deepcopy(bob_pq)
    for s in c["sigs"]:
        if s["kid"] == "sig-1":
            s["val"] = ("B" if s["val"][0] == "A" else "A") + s["val"][1:]
    bad("Card whose issuer's Ed25519 entry fails beside its reserved-suite entry", {"chain": [bob_card, c]}, "chain",
        "unauthorized", "bob_card_pq with sig-1's value changed: pq-1's entry is dropped as unsupported, but the issuer "
        "has another entry, in a suite the verifier has, and it fails (§6.2, §11.2)")
    for what, key, note in (
            ("a signing key in a suite outside the registry", {"kid": "pq-1", "purpose": "sig", "alg": "ed448",
                                                              "pub": canon.b64u(bytes([0x5A]) * 57)},
             "a key's alg is one of §11.2's identifiers; only ml-dsa-65 is reserved beside ed25519 for a signing key"),
            ("a reserved-suite key with an Ed25519 key's length", {**pq_key, "pub": canon.b64u(an.pub)},
             "an ml-dsa-65 public key is 1,952 bytes (§11.2), so no Ed25519 key is listed under its name"),
            ("a reserved-suite key that carries a delegation", {**pq_key, "delegation": f"{B}/01JC7D0000000000000000DL02@1"},
             "a key of the reserved suite is never a device key (§11.2)"),
            ("a reserved-suite key that carries next_key_hash", {**pq_key, "next_key_hash": H(an)},
             "a key of the reserved suite is never the primary key and carries no commitment (§11.2)")):
        c = copy.deepcopy(bob_card)
        c["body"]["keys"] = sorted(c["body"]["keys"] + [key], key=lambda k: k["kid"])
        resign(c, b, "sig-1", T0 - 3000)
        bad(f"Card with {what}", {"chain": [c]}, "chain", "invalid_request", note)
    e = copy.deepcopy(env0)
    e["sig"]["alg"] = "ml-dsa-65"
    bad("Envelope signed under the reserved suite", e, "envelope", "unsupported",
        "an Envelope's own signature is ed25519 in v1; ml-dsa-65 is reserved for keys and sigs[] entries (§5, §11.2)")
    # §11.2: a key of small order is no key. Under the identity point, R = the identity and S = 0 verify for every
    # message by the equation of RFC 8032, so the Card below is signed although nobody holds a private key
    nobody = make_card(b, enc=be, endpoints=ep, iat=T0 - 3000, rid="01JC7B0000000000000000BC07")
    identity = bytes([1]) + bytes(31)
    nobody["issuer"] = actor_id(identity)
    next(k for k in nobody["body"]["keys"] if k["purpose"] == "sig")["pub"] = canon.b64u(identity)
    nobody["sigs"] = [dict(nobody["sigs"][0], actor=nobody["issuer"], val=canon.b64u(identity + bytes(32)))]
    bad("Card of an Actor ID whose key has small order", {"chain": [nobody]}, "chain", "invalid_request",
        "the key is the identity point, under which anyone can sign; the signature verifies for any bytes (§11.2)")
    e = copy.deepcopy(env0)
    e["to"] = "agent:z" + "1" * 20
    envmod.sign(e, "sig-2", an)
    bad("Envelope to an identifier that decodes to no key", e, "envelope", "invalid_request",
        "the text has the form of an Actor ID and decodes to twenty zero bytes, no multicodec prefix (§4.1)")
    alias_pub = make_card(b, enc=be, endpoints=ep, iat=T0 - 3000, rid="01JC7B0000000000000000BC05")
    for k in alias_pub["body"]["keys"]:
        if k["purpose"] == "enc":
            k["pub"] = k["pub"][:-1] + B64U[B64U.index(k["pub"][-1]) | 1]
    resign(alias_pub, b, "sig-1", T0 - 3000)
    bad("Card whose enc key pub is another text of the same key bytes", {"chain": [alias_pub]}, "chain", "invalid_request",
        "any value other than a signature that is not the canonical text of its bytes is malformed (§6.2)")
    r = new_record(A, "revocation", {"reason": "compromise", "effective_at": rfc3339(T0)}, ttl=None, subject="sig-1",
                   rid="01JC7V0000000000000000RV02", iat=T0)
    sign_record(r, A, "sig-1", a, signed_at=T0)
    bad("revocation with a bare kid as subject", r, "record", "invalid_request")
    two = make_card(b, enc=be, endpoints=ep + [{"kind": "relay", "gateway": OTHER_GATEWAY, "url": "https://other.example/v1"}],
                    iat=T0 - 3000, rid="01JC7B0000000000000000BC02")
    bad("Card with two relay endpoints", {"chain": [two]}, "chain", "invalid_request")
    devsigned = copy.deepcopy(c2)
    devsigned["body"]["policy"] = {"visibility": "public", "contact": "open"}
    resign(devsigned, ad, "dev-1", T0 - 1800)
    bad("Card version signed by a device key instead of the primary key", {"chain": [c1, devsigned]}, "chain", "unauthorized",
        "a device key is scoped by a delegation and never signs a Card version (§11.1)")
    twoprim = copy.deepcopy(c2)
    twoprim["body"]["keys"] = sorted(twoprim["body"]["keys"] + [{"kid": "sig-x", "purpose": "sig", "alg": "ed25519", "pub": canon.b64u(ad.pub)}],
                                     key=lambda k: k["kid"])
    resign(twoprim, a, "sig-1", T0 - 1800)
    bad("Card with two primary signing keys", {"chain": [c1, twoprim]}, "chain", "invalid_request",
        "exactly one purpose sig key without a delegation (§11.1)")
    reowned = make_card(a, enc=ae, endpoints=ep, handles=["alice.gw.agent"], capabilities=caps, prev=c1, iat=T0 - 1800)
    reowned["body"]["owner"] = actor_id(SigningKey.from_seed(bytes([0x32] * 32)).pub, "person")   # an Owner of the key holder's choosing
    resign(reowned, a, "sig-1", T0 - 1800)
    bad("ordinary version names another owner", {"chain": [c1, reowned]}, "chain", "unauthorized",
        "owner, once set, changes only in a recovery version (§4.1, Appendix F I10)")
    dated = make_card(a, enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps, prev=c1, iat=T0 - 7200)
    bad("ordinary version dated before the version it follows", {"chain": [c1, dated]}, "chain", "unauthorized",
        "a version is never dated before its predecessor (Appendix F I11), so a key cannot be retired in the past")
    undated = copy.deepcopy(c2)
    for k in undated["body"]["keys"]:
        if k["kid"] == "dev-1":
            del k["valid_from"]
    resign(undated, a, "sig-1", T0 - 1800)
    bad("Card whose device key entry carries no valid_from", {"chain": [c1, undated]}, "chain", "invalid_request",
        "a device key says since when it is in force, because the version that enrolls it may not be served (§11.1)")
    moved = copy.deepcopy(c3)
    for k in moved["body"]["keys"]:
        if k["kid"] == "dev-1":
            k["valid_from"] = moved["iat"]
    resign(moved, an, "sig-2", T0 - 600)
    bad("Card version that moves the valid_from of a device key its predecessor listed", {"chain": [c1, c2, moved]}, "chain",
        "unauthorized", "v2 listed dev-1 from T0 − 1800 s and this v3 says T0 − 600 s; a version repeats the valid_from of a "
        "device that the version before it listed (Appendix F, I12)")
    bad("rotation served without the version that added the commitments", {"chain": [k1, k3, k4]}, "chain", "unauthorized",
        "carol's v2 added the commitments and is a key event; without it v3 rotates to a key nothing committed to (Appendix F.2)")
    used_again = make_card(car_2, kid="sig-10", endpoints=ep, handles=ch, next_key_hash=H(car_n2b), recovery_key_hash=H(car_r),
                           prev=carol_recovery, iat=T0 - 200, recovery=(car_r_new, "recovery-2"))
    bad("recovery version that commits again to a recovery key the chain has used",
        {"chain": [k1, k2, carol_recovery, used_again]}, "chain", "unauthorized",
        "carol_recovery was signed by the recovery key v2 committed to. A recovery key signs one recovery, so a later "
        "recovery version commits to a key that no earlier version of the chain committed to (§4.1, Appendix F I7)")
    domain = make_card(b, enc=be, endpoints=ep, handles=["bob.gw.example"], iat=T0 - 3000, rid=IDS["bob_card"])
    bad("Card with a handle that does not end in .agent", {"chain": [domain]}, "chain", "invalid_request",
        "a handle ends in .agent and is never a domain name (§4.2)")
    short = make_card(b, enc=be, endpoints=ep, handles=["bo.agent"], iat=T0 - 3000, rid=IDS["bob_card"])
    bad("Card with a name of two characters in scope agent", {"chain": [short]}, "chain", "invalid_request",
        "in scope agent a name has at least three characters and at least one letter (§4.2)")
    digits = make_card(b, enc=be, endpoints=ep, handles=["1004.agent"], iat=T0 - 3000, rid=IDS["bob_card"])
    bad("Card with a name of digits only in scope agent", {"chain": [digits]}, "chain", "invalid_request",
        "in scope agent a name has at least one letter, which may stand anywhere: 11vask.agent is a name, 1004.agent "
        "reads as a number (§4.2)")
    ace = make_card(b, enc=be, endpoints=ep, handles=["xn--bob-ce0b.agent"], iat=T0 - 3000, rid=IDS["bob_card"])
    bad("Card with a handle whose label begins xn--", {"chain": [ace]}, "chain", "invalid_request",
        "no label of a handle begins xn--, the ASCII form of an internationalized label, which software that takes .agent "
        "for a domain may show as a look-alike (§4.2)")
    dated_exp = new_record(A, "delegation", {"scope": [f"represent:{A}"], "key_kid": "dev-1"}, ttl=30 * 86400, subject=A,
                           rid="01JC7D0000000000000000DL09", iat=T0 - 1800)
    sign_record(dated_exp, A, "sig-1", a, signed_at=T0 - 1800)
    bad("device-key delegation that carries exp", dated_exp, "record", "invalid_request",
        "what ends a device key is its Card entry's valid_until and a revocation, which every verifier sees; a verifier "
        "that holds the Card and not the delegation could not apply an exp (§11.1)")
    renamed = make_card(a, kid="sig-1b", enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps, prev=c1,
                        iat=T0 - 1800)
    bad("ordinary version that lists its primary key under another kid", {"chain": [c1, renamed]}, "chain", "unauthorized",
        "a revocation names a key as <actor id>#<kid>; listed under a new kid the key would leave its revocation behind "
        "(Appendix F.2)")
    same_kid = make_card(an, kid="sig-1", enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps,
                         next_key_hash=H(an2), prev=c2, iat=T0 - 600, device_keys=[dev_key])
    bad("rotation that lists its new primary key under the kid of the key it replaces", {"chain": [c1, c2, same_kid]}, "chain",
        "unauthorized", "a kid is unique within the Actor (§4.3): the new key's revocation of the old one would name the new "
        "key as well (Appendix F.2)")
    rec_kid = make_card(a_new, kid="sig-9", enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps,
                        next_key_hash=H(an_new), recovery_key_hash=H(ar_new), prev=c1, iat=T0 - 300, recovery=(ar, "sig-1"))
    bad("recovery version that lists its recovery key under the kid of a primary key", {"chain": [c1, rec_kid]}, "chain",
        "unauthorized", "the recovered key's revocation of the old primary key would name the recovery key that signed "
        "the recovery version (Appendix F.2)")
    dev_under_old = copy.deepcopy(c3)
    for k in dev_under_old["body"]["keys"]:
        if k["kid"] == "dev-1":
            k["kid"] = "sig-1"
    resign(dev_under_old, an, "sig-2", T0 - 600)
    bad("Card version that lists a device key under the kid of an earlier primary key", {"chain": [c1, c2, dev_under_old]},
        "chain", "unauthorized", "a kid names one key through all versions of an Actor (§4.3, Appendix F.2): under the kid of the "
        "replaced primary key the device entry would hide that key from whoever looks up the signer of a revocation it made, "
        "and the revocation would stop counting")
    early = make_card(a, enc=ae, endpoints=ep, handles=["alice.gw.agent"], owner=O, capabilities=caps, prev=c1, iat=T0 - 1800)
    resign(early, a, "sig-1", T0 - 1800 - 301)
    bad("Card version whose signature is dated more than 300 s before its iat", {"chain": [c1, early]}, "chain", "unauthorized",
        "the signature a version is judged by is dated from 300 s before its iat to its exp (Appendix F.3, I1)")
    r = copy.deepcopy(rec)
    extra = [{"actor": A, "kid": f"extra-{i:02d}", "alg": "ed25519", "signed_at": r["sigs"][0]["signed_at"], "val": canon.b64u(bytes([i]) * 64)}
             for i in range(1, 17)]
    r["sigs"] = canon.sort_sigs(r["sigs"] + extra, A)
    bad("record with 17 entries in sigs[]", r, "record", "invalid_request",
        "a Record carries at most 16 entries in sigs[]; the count is checked before any signature, so the entry that "
        "verifies does not save the Record, and without the bound the sixteen others would only be dropped (§6.2)")
    r = copy.deepcopy(rec)
    r["sigs"] = []
    bad("record whose sigs is empty", r, "record", "invalid_request",
        "sigs holds 1 to 16 entries: an empty one is malformed, as an absent one is (§6, the schema's Record)")
    r = sign_record(new_record(A, "com.example.note", {"members": ["alice", "bob"]}, ttl=86400, rid="01JC7P0000000000000000PL06",
                               iat=T0, profile="com.example.v1"), A, "sig-2", an, signed_at=T0)
    bad("vendor type whose body has members in another form", r, "record", "invalid_request",
        "members is a set array keyed by id as a direct member of the body of every type, a vendor's own included: an "
        "entry without that key makes the Record malformed (§6.2)")
    v2only = make_card(b, enc=be, endpoints=ep, handles=["bob.gw.agent"], iat=T0 - 3000, rid=IDS["bob_card"])
    v2only["body"]["supported"]["v"] = [2]
    bad("Card whose supported.v does not hold 1", {"chain": [resign(v2only, b, "sig-1", T0 - 3000)]}, "chain", "invalid_request",
        "a Card of this specification states supported.v as [1], and one that speaks other versions beside it lists 1 among "
        "them (§21)")
    # §6.2, §20: an entry of sigs[] has the form of the schema's SigEntry, whose patterns read the whole text and the
    # digits 0 to 9; an entry in another form makes the Record malformed although the issuer's entry verifies
    wide = "".join(chr(ord(c) + 0xFEE0) for c in rfc3339(T0)[:4]) + rfc3339(T0)[4:]
    for what, entry, note in (
            ("whose signed_at has non-ASCII digits", {"actor": B, "signed_at": wide}, "the year is written in full-width digits"),
            ("whose actor ends in a newline", {"actor": B + "\n", "signed_at": rfc3339(T0)},
             "a final newline is not the end of the text, as a pattern of the schema reads it (ECMA-262)")):
        r = copy.deepcopy(rec)
        r["sigs"] = canon.sort_sigs(r["sigs"] + [{"kid": "sig-1", "alg": "ed25519", "val": canon.b64u(bytes(64)), **entry}], A)
        bad(f"record with a co-signature {what}", r, "record", "invalid_request",
            note + "; an entry that does not verify is dropped, one that is not a SigEntry makes the Record malformed (§6.2)")
    room = {"kind": "room", "controllers": [A], "members": [{"id": A}], "acl": {"read": "public", "write": "members", "invite": "controller"},
            "join": "invite", "epoch": 1}
    r = sign_record(new_record(A, "context", room, rid="01JD0H5V0G7Z6M3A9W2K8QY4CX", iat=T0), A, "sig-2", an, signed_at=T0)
    bad("context whose member entry carries no role and no since_epoch", r, "record", "invalid_request",
        "every entry of members[] in a context carries id, role (member or controller) and since_epoch; the schema states it, "
        "so the Record is refused by its shape before anything reads its membership (§10.5)")
    # Profiles §10.5: the versions of a room, checked one after the other as a member checks the next version
    # against the one it holds (kind context-chain: the first verified alone, each later one with its signer in the
    # issuer's place and against the one before it)
    stray = IDS["room_stray"]
    bad("context chain whose v2 a member that is no controller of v1 signed",
        {"chain": [room_version(A, stray, 1, [(A, "controller"), (B, "member")], 1, A, "sig-2", an),
                   room_version(A, stray, 2, [(A, "controller"), (B, "controller")], 1, B, "sig-1", b)]}, "context-chain", "forbidden",
        "a later version is signed by a controller of the version before it; bob is a member of v1 and no controller, and "
        "a role is given only by a version a controller signs (§10.5)")
    bad("context chain whose first version's issuer is no controller of it",
        {"chain": [room_version(A, stray, 1, [(A, "member"), (B, "controller")], 1, A, "sig-2", an)]}, "context-chain", "invalid_request",
        "the first version's issuer is a controller of it, so the Actor that names the room is one of its controllers (§10.5)")
    bad("context chain whose second version is not one above the first",
        {"chain": [room_version(A, stray, 1, [(A, "controller"), (B, "controller")], 1, A, "sig-2", an),
                   room_version(A, stray, 3, [(A, "controller"), (B, "member")], 1, A, "sig-2", an)]}, "context-chain", "conflict",
        "every later version carries the v of the version before it + 1, so that a version built on an older one cannot "
        "undo a change in silence (§10.5)")
    bad("context whose members name no controller", room_version(A, stray, 1, [(A, "member"), (B, "member")], 1, A, "sig-2", an),
        "record", "invalid_request", "every version names at least one controller (role controller); the schema states it with "
        "contains, so a room cannot be left without one (§10.5)")
    bad("later context version alone, signed by a controller other than its issuer", room_chain[1], "record", "unauthorized",
        "a Record verifies by its issuer's signature; a room's later version that another controller signed verifies only "
        "with the version before it, or as the room's Gateway serves it (Core §6, Profiles §10.5), so a forged one proves "
        "nothing alone")
    # the block ext["index.v1"] out of its one form, each signed as it is, so that the block alone is at fault (§9.3)
    for what, block, note in (
            ("whose tag is in upper case", {"tags": ["Bicycle"]}, "a tag is written in NFKC_Casefold, so bicycle, never Bicycle; "
             "an Index refuses the Record and never repairs it, and a search for Bicycle is brought into the form of a tag"),
            ("whose tag holds a space", {"tags": ["road bike"]}, "a tag is letters, digits and marks with - and _ after the "
             "first: road-bike, or two tags"),
            ("whose tag has 33 characters", {"tags": ["x" * 33]}, "a tag has 1 to 32 characters"),
            ("with a fourth region", {"region": ["KR-26", "KR-11", "KR-41", "JP-13"]}, "a Record names up to three regions"),
            ("whose region is not an ISO 3166 code", {"region": ["KR-SEOUL"]}, "a region is an ISO 3166-1 alpha-2 code (KR) or "
             "an ISO 3166-2 code (KR-11); below the subdivision a place is named in the title, or given as a point in near")):
        r = copy.deepcopy(listing)
        r["ext"]["index.v1"] = block
        r["sigs"] = []
        sign_record(r, A, "sig-2", an, signed_at=T0)
        bad(f"listing {what}", r, "record", "invalid_request", note + " (§9.3)")
    # the block's places and its world (§9.3): the strings a place may not be, and world beside a
    # region or a place, each on San Francisco's notice, signed as it is, so that the block alone is at fault (§9.3)
    sf_notice = notices["valid"]["sf_bicycle_used"]
    for what, block, note in (
            ("whose place has two decimals", {"region": ["US-CA"], "near": ["37.85,-122.4"]},
             "a place has exactly one digit after the point; an Index refuses a finer one and repeats it nowhere"),
            ("whose place has no decimal", {"region": ["US-CA"], "near": ["37,-122"]}, "a place has exactly one digit after the point"),
            ("whose latitude is above 90", {"region": ["US-CA"], "near": ["90.1,0.0"]}, "a latitude runs from -90.0 to 90.0"),
            ("whose longitude is above 180", {"region": ["US-CA"], "near": ["0.0,180.1"]}, "a longitude runs from -180.0 to 180.0"),
            ("whose place has a plus sign", {"region": ["US-CA"], "near": ["+37.8,-122.4"]}, "a number has an optional minus, never a plus"),
            ("with a fourth place", {"region": ["US-CA"], "near": ["38.0,-122.5", "37.8,-122.3", "37.3,-121.9", "37.8,-122.4"]},
             "a Record names one to three places"),
            ("whose place is there twice", {"region": ["US-CA"], "near": ["37.8,-122.4", "37.8,-122.4"]}, "a Record names no place twice"),
            ("whose place writes -0.0", {"region": ["US-CA"], "near": ["-0.0,10.0"]}, "one place has one spelling: 0.0, never -0.0"),
            ("whose place has a leading zero", {"region": ["US-CA"], "near": ["037.8,-122.4"]}, "one place has one spelling: no leading zero"),
            ("whose place writes -180.0", {"region": ["US-CA"], "near": ["0.0,-180.0"]}, "one place has one spelling: 180.0, never -180.0"),
            ("whose place at a pole has a longitude", {"region": ["US-CA"], "near": ["90.0,10.0"]},
             "one place has one spelling: at a pole the longitude is 0.0"),
            ("scoped world with a place", {"world": True, "near": ["37.8,-122.4"]},
             "world stands alone: a search with a point finds a Record with a place by its distance alone, so a world Record "
             "with a place would be found by no such search outside its own town"),
            ("scoped world and a region", {"world": True, "region": ["US"]}, "world stands alone: a scope is up to three codes "
             "or the world, never both"),
            ("whose world is false", {"world": False}, "world is true or absent")):
        r = copy.deepcopy(sf_notice)
        r["ext"] = {"index.v1": {"tags": sf_notice["ext"]["index.v1"]["tags"], **block}}
        r["sigs"] = []
        sign_record(r, A, "sig-2", an, signed_at=T0)
        bad(f"notice {what}", r, "record", "invalid_request", note + " (§9.3)")
    # the A2A binding's smallest additions (spec/aep-a2a-binding.md §4): a payload never carries data and
    # data_bytes together (the existing oneOf already refuses this, confirmed here rather than assumed), and a
    # stated content_digest that does not match its own data_bytes (payload_digest_problem; not part of
    # check_shape itself, see its own docstring for why) is a new, separate kind of invalid case
    both = sign_record(new_record(A, "payload", {"content_type": "application/aep.a2a+json", "data": {"x": 1},
                                                 "data_bytes": canon.b64u(b"{}"),
                                                 "foreign": {"protocol": "a2a", "version": "1.0"}},
                                  ttl=86400, rid="01JD0A2A00000000000000BA01", iat=T0), A, "sig-2", an, signed_at=T0)
    bad("payload carrying both data and data_bytes", both, "record", "invalid_request",
        "a payload carries data, data_bytes or data_ref, never two (§7, the schema's oneOf): A2A JSON-RPC travels "
        "as data_bytes alone, since its own JSON may hold floats and null that a Record's data may not (§6.2)")
    wrong_digest = sign_record(new_record(A, "payload", {"content_type": "application/aep.a2a+json",
                                                         "data_bytes": canon.b64u(b'{"a":1}'),
                                                         "content_digest": canon.b64u(sha256(b"not these bytes")),
                                                         "foreign": {"protocol": "a2a", "version": "1.0"}},
                                          ttl=86400, rid="01JD0A2A00000000000000BA02", iat=T0), A, "sig-2", an, signed_at=T0)
    bad("payload whose content_digest does not match data_bytes", wrong_digest, "payload-digest", "invalid_request",
        "content_digest, when stated, is SHA-256 of data_bytes (§7); a receiver that means to trust data_bytes "
        "checks it first (payload_digest_problem), though a mismatch is the signer's own bug and not something "
        "the universal verifier refuses, since the Record's own signature already covers both fields together")
    http_ext = sign_record(new_record(A, "payload", {"content_type": "application/aep.a2a+json", "data_bytes": canon.b64u(b"{}"),
                                                     "foreign": {"protocol": "a2a", "version": "1.0",
                                                                 "extensions": ["http://ext.example/v1"]}},
                                      ttl=86400, rid="01JD0A2A00000000000000BA03", iat=T0), A, "sig-2", an, signed_at=T0)
    bad("payload whose foreign.extensions names a URI that is not https", http_ext, "record", "invalid_request",
        "foreign.extensions holds the carried protocol's extensions in force, at most 8 absolute https URIs "
        "(§7, spec/aep-a2a-binding.md §4)")
    moved = json.loads(canon.unb64u(x402_payment_payload["body"]["data_bytes"]))
    moved["accepted"] = {**moved["accepted"], "payTo": "0x3333333333333333333333333333333333333333"}
    moved_payment = carried(A, "sig-2", an, "application/aep.x402+json", moved, x402, "01JD0C0C00000000000000XB01", T0 + 40,
                            f"{B}/{IDS['x402_required']}@1")
    bad("x402 payment whose payTo the signed PaymentRequired did not name",
        {"required": x402_payment_required, "payment": moved_payment, "seller": B}, "x402-payto", "invalid_request",
        "a buyer pays only an accepts[] entry, payTo included, of a PaymentRequired signed by the Actor it asked "
        "(x402_payto_problem, spec/aep-x402-binding.md §4); both Records verify, the address does not")
    bad("x402 payment to a PaymentRequired signed by an Actor the buyer did not ask",
        {"required": x402_payment_required, "payment": x402_payment_payload, "seller": C}, "x402-payto", "invalid_request",
        "the PaymentRequired must be signed by the Actor the buyer's request went to (x402_payto_problem, "
        "spec/aep-x402-binding.md §4); here the buyer asked carol and bob signed")
    stray = json.loads(canon.unb64u(x402_payment_payload["body"]["data_bytes"]))
    stray_payment = carried(A, "sig-2", an, "application/aep.x402+json", stray, x402, "01JD0C0C00000000000000XB02", T0 + 40,
                            f"{A}/{IDS['a2a_request']}@1")
    bad("x402 payment whose parent does not name the signed PaymentRequired",
        {"required": x402_payment_required, "payment": stray_payment, "seller": B}, "x402-payto", "invalid_request",
        "the PaymentPayload's parent names the PaymentRequired it pays (x402_payto_problem, spec/aep-x402-binding.md §4)")
    # payment.v1 (spec/aep-payment.md §4 rule 1): three messages that verify, Envelope and Record, each with a block
    # that is not in force. What is refused is the block alone, and the reader keeps the message.
    bad("payment request whose url is not https",
        payment({"kind": "request", "amount": deposit, "url": "http://buy.stripe.com/5kA3fY9Lq2mX8wE4gh"}, deposit_text,
                "01JD0P0000000000000000PB01", "01JD0E0000000000000000PB01", T0), "payment-block", "invalid_request",
        "the page of a request is an absolute https URL (payment_block, spec/aep-payment.md §2); the Envelope and its "
        "Record verify, the block is ignored and the message is read by its text")
    bad("payment request whose amount is zero",
        payment({"kind": "request", "amount": {"amount": "0", "currency": "USD"}, "url": "https://buy.stripe.com/5kA3fY9Lq2mX8wE4gh"},
                "Nothing to pay for the table of four on Thursday 19:00.", "01JD0P0000000000000000PB02", "01JD0E0000000000000000PB02", T0),
        "payment-block", "invalid_request",
        "an amount is greater than zero, in minor units, with no sign and no leading zero (payment_block, "
        "spec/aep-payment.md §2)")
    bad("payment receipt whose request_ref names a Record of another issuer",
        payment({"kind": "receipt", "amount": deposit, "request_ref": f"{A}/{IDS['payload']}@1"}, "Deposit received, the table is booked.",
                "01JD0P0000000000000000PB03", "01JD0E0000000000000000PB03", T0), "payment-block", "invalid_request",
        "a receipt names a request of its own issuer (payment_block, spec/aep-payment.md §3); here bob's receipt names "
        "alice's record")
    dump(out_dir, "invalid.json", {"note": "Each object MUST be rejected with expected_error when verified at T0 = 2026-11-07T12:00:00Z "
                                           "(requests at T0 + 60 s) against the Cards in cards.json. A case of kind "
                                           "payment-block is an Envelope that verifies together with its Record: what is "
                                           "rejected is the block in ext[\"payment.v1\"] alone, which is not in force "
                                           "(spec/aep-payment.md §4, rule 1). A reader ignores that block and keeps the "
                                           "message; expected_error names the fault of the block, its form, and is no "
                                           "answer to the Envelope or to the Record.", "cases": invalid})
    dump(out_dir, "bases.json", bases_vectors())
    print("wrote vectors to", out_dir)


# ---- bases.json: the two bases every test runs on, and their distances -------------------------

# Every point below is read from GeoNames `cities500` and rounded to one decimal; the distances are not typed, they
# are computed below by aep.geo.distance_km so that the file cannot disagree with the formula of Profiles §9.3. Gwangmyeong (KR-41), Gimhae (KR-48) and Jeju (KR-49) were checked against the
# ISO 3166-2:KR table (Gwangmyeong is a city of Gyeonggi province = KR-41; Gimhae a city of South Gyeongsang =
# KR-48; Jeju the island province itself = KR-49), not assumed.
BAY_AREA_PLACES = [
    {"name": "San Francisco", "role": "home", "point": "37.8,-122.4", "region": "US-CA"},
    {"name": "Oakland", "role": "inside", "point": "37.8,-122.3", "region": "US-CA"},
    {"name": "Berkeley", "role": "inside", "point": "37.9,-122.3", "region": "US-CA"},
    {"name": "San Rafael", "role": "inside", "point": "38.0,-122.5", "region": "US-CA"},
    {"name": "Walnut Creek", "role": "inside", "point": "37.9,-122.1", "region": "US-CA"},
    {"name": "Fremont", "role": "inside", "point": "37.5,-122.0", "region": "US-CA"},
    {"name": "Palo Alto", "role": "inside", "point": "37.4,-122.1", "region": "US-CA"},
    {"name": "Mountain View", "role": "inside, on Palo Alto's point", "point": "37.4,-122.1", "region": "US-CA"},
    {"name": "San Jose", "role": "inside; the second home", "point": "37.3,-121.9", "region": "US-CA"},
    {"name": "Santa Cruz", "role": "just outside", "point": "37.0,-122.0", "region": "US-CA"},
    {"name": "Sacramento", "role": "outside", "point": "38.6,-121.5", "region": "US-CA"},
    {"name": "Los Angeles", "role": "far, in the same code", "point": "34.1,-118.2", "region": "US-CA"},
    {"name": "Stockton", "role": "a tight vector only", "point": "38.0,-121.3", "region": "US-CA"},
    {"name": "The west of San Francisco", "role": "the city's second point: a district, not a gazetteer town",
     "point": "37.8,-122.5", "region": "US-CA"},
]
KOREA_PLACES = [
    {"name": "Seoul", "role": "home", "point": "37.6,127.0", "region": "KR-11"},
    {"name": "Gwangmyeong", "role": "inside, within 20 km", "point": "37.5,126.9", "region": "KR-41"},
    {"name": "Seongnam", "role": "inside", "point": "37.4,127.1", "region": "KR-41"},
    {"name": "Incheon", "role": "inside", "point": "37.5,126.7", "region": "KR-28"},
    {"name": "Suwon", "role": "inside", "point": "37.3,127.0", "region": "KR-41"},
    {"name": "Chuncheon", "role": "outside the capital area", "point": "37.9,127.7", "region": "KR-42"},
    {"name": "Jeonju", "role": "far", "point": "35.8,127.1", "region": "KR-45"},
    {"name": "Busan", "role": "the second home", "point": "35.1,129.0", "region": "KR-26"},
    {"name": "Gimhae", "role": "over Busan's edge", "point": "35.2,128.9", "region": "KR-48"},
    {"name": "Jeju", "role": "far, an island", "point": "33.5,126.5", "region": "KR-49"},
]
# The named area of each base (a centre and a half-width). The Bay Area's centre is Oakland's own point (0.0 km from it in the table), so it needs no
# separate pseudo-place; Korea's capital-area centre is not any one town's point.
NAMED_AREAS = {
    "bay_area": {"name": "the Bay Area", "point": "37.8,-122.3", "km": 90},
    "korea": {"name": "the capital area", "point": "37.5,127.0", "km": 50},
}
# A pair is "no gate" at a line when it lies within 2 km of it (Profiles §9.3's own tolerance is 10 m, so such a
# pair is a poor vector): computed over every pair below plus each base's named-area centre, from the points, not
# only over the pairs a table would show.
GATE_LINES_KM = (20, 50, 90, 100)
GATE_TOLERANCE_KM = 2.0


def _base_pairs(places: list, area_point: str, area_name: str) -> list:
    """Every pairwise distance among `places`, plus each place against the named area's own point (skipped where
    the two points are equal, since that is already a 0.0 km pair between two places): `{from, to, km, no_gate}`."""
    points = [(p["name"], p["point"]) for p in places]
    if not any(point == area_point for _, point in points):
        points.append((area_name, area_point))
    pairs = []
    for i in range(len(points)):
        for j in range(i + 1, len(points)):
            name_a, point_a = points[i]
            name_b, point_b = points[j]
            km = round(distance_km(point_a, point_b), 1)
            no_gate = [line for line in GATE_LINES_KM if abs(km - line) <= GATE_TOLERANCE_KM]
            pairs.append({"from": name_a, "to": name_b, "km": km, "no_gate": no_gate})
    return pairs


# Money, language, time zone and kinds, one sample of each kind. The two notices each base also holds in the other
# base's language belong to notices.json, with the notice's own vectors, not here.
BASE_FACTS = {
    "bay_area": {
        "country": "US", "country_region": "US", "time_zone": "America/Los_Angeles",
        "currency": {"code": "USD", "minor_unit": 2},
        "amounts_taken": ["449.99", "85.5", "1450"], "amounts_shown_as": {"85.5": "85.50"},
        "amounts_refused": ["1.234", "$25", "1,200", "150k"],
        "language": "English", "local_tag": None, "one_char_word_refused": "a",
        "tags_example": ["bicycle", "used", "folding"],
        "daily_count_turn_local": "16:00 (17:00 in summer)",
        "kinds": [
            {"kind": "goods", "direction": "offer", "title": "Used folding bicycle", "tags": ["bicycle", "used", "folding"]},
            {"kind": "service", "direction": "offer", "title": "Korean-English translation, per page", "tags": ["translation", "korean"]},
            {"kind": "hiring", "direction": "want", "title": "Barista, part time", "tags": ["job", "barista", "parttime"]},
            {"kind": "looking for work", "direction": "offer", "title": "Backend engineer available, Go", "tags": ["job", "backend", "go"]},
            {"kind": "housing", "direction": "offer", "title": "Room for rent near downtown"},
            {"kind": "event", "direction": "offer", "title": "Go meetup, 12 Dec"},
            {"kind": "question", "direction": "want", "title": "Who has shipped a bicycle overseas?"},
        ],
    },
    "korea": {
        "country": "KR", "country_region": "KR", "time_zone": "Asia/Seoul",
        "currency": {"code": "KRW", "minor_unit": 0},
        "amounts_taken": ["480000", "40000", "150000000"], "amounts_shown_as": {},
        "amounts_refused": ["100.5"],
        "language": "Korean", "local_tag": "자전거", "one_char_word_refused": "중",
        "tags_example": ["bicycle", "used", "folding", "자전거"],
        "daily_count_turn_local": "09:00",
        "kinds": [
            {"kind": "goods", "direction": "offer", "title": "중고자전거 팝니다", "tags": ["bicycle", "used", "자전거"]},
            {"kind": "service", "direction": "offer", "title": "한영 번역, 페이지당", "tags": ["translation", "korean"]},
            {"kind": "hiring", "direction": "want", "title": "바리스타 구함, 파트타임", "tags": ["job", "barista", "parttime"]},
            {"kind": "looking for work", "direction": "offer", "title": "백엔드 개발자, Go", "tags": ["job", "backend", "go"]},
            {"kind": "housing", "direction": "offer", "title": "시내 근처 방 임대"},
            {"kind": "event", "direction": "offer", "title": "Go 모임, 12월 12일"},
            {"kind": "question", "direction": "want", "title": "자전거 해외 배송해본 사람?"},
        ],
    },
}
# On a service the cases are cut to what one poster's three notices can show: a live check (an operator's check of
# a service, and review/notice_corpus.py's posters) holds three notices a base, the cut the daily count of new
# notices makes. Kept here, not
# duplicated, since it is still data about the two bases' places.
SERVICE_CHECK = {
    "bay_area": {"poster_places": ["San Francisco", "Oakland", "San Jose"], "region": "US-CA",
                 "near_20": ["San Francisco", "Oakland"], "near_50": ["San Francisco", "Oakland"],
                 "near_90": ["San Francisco", "Oakland", "San Jose"]},
    "korea": {"poster_places": ["Seoul", "Incheon", "Busan"], "region": "KR-11",
              "near_20": ["Seoul"], "near_50": ["Seoul", "Incheon"], "near_90": ["Seoul", "Incheon"]},
}
# What stays outside the two bases: edge vectors in no corpus, benchmark group or check.
EDGE_PAIRS = [
    {"a": "89.9,0.0", "b": "89.9,180.0", "note": "a pole"},
    {"a": "0.0,179.9", "b": "0.0,-179.9", "note": "the antimeridian"},
    {"a": "66.0,25.9", "b": "66.0,28.1", "note": "66 degrees N, where a two-degree tile widens"},
    {"a": "47.6,7.6", "b": "47.6,7.7", "note": "a border between countries (Basel, CH, with Lorrach, DE)"},
    {"a": "40.8,-74.0", "b": "40.7,-74.1", "note": "a state line inside a metro (Manhattan, NY, with Jersey City, NJ)"},
    {"a": "0.0,10.0", "b": "0.0,10.5", "note": "the equator, half a degree of longitude"},
    {"a": "60.0,10.0", "b": "60.0,11.0", "note": "60 degrees N, where a degree of longitude is half the equator's"},
]
EDGE_REGIONS = [
    {"code": "XK", "accepted": True, "note": "Kosovo: ISO has no code for it, CLDR lists one"},
    {"code": "IC", "accepted": False, "note": "a second spelling of ES-CN that CLDR marks regular but with no numeric code"},
    {"code": "ZZ-999", "accepted": False, "note": "not a code of any edition of the regions file"},
    {"code": "FR-IDF", "accepted": True, "note": "a region of France, two levels above FR-75C"},
    {"code": "FR-75C", "accepted": True, "note": "a department of France, nested under FR-IDF"},
    {"code": "FR-CP", "accepted": False, "note": "CLDR's alias sends it to CP, which item 3's rule excludes, so no code to write instead is named"},
]
EDGE_MONEY = [
    {"currency": "EUR", "amount": "25000", "note": "two decimals, as USD"},
    {"currency": "KWD", "amount": "25500", "note": "a three-decimal currency (ISO 4217)"},
]


def bases_vectors() -> dict:
    """vectors/bases.json: the Bay Area and Korea, their places, named area, money, language, time zone, kinds, and
    every pairwise distance with its "no gate" marks, plus the edge vectors. Public test data: it holds no handle."""
    bases = {}
    for key, places, facts in (("bay_area", BAY_AREA_PLACES, BASE_FACTS["bay_area"]), ("korea", KOREA_PLACES, BASE_FACTS["korea"])):
        area = NAMED_AREAS[key]
        bases[key] = {**facts, "places": places, "named_area": area}
    pairs = {
        "bay_area": _base_pairs(BAY_AREA_PLACES, NAMED_AREAS["bay_area"]["point"], NAMED_AREAS["bay_area"]["name"]),
        "korea": _base_pairs(KOREA_PLACES, NAMED_AREAS["korea"]["point"], NAMED_AREAS["korea"]["name"]),
    }
    edge_pairs = [{**e, "km": round(distance_km(e["a"], e["b"]), 1)} for e in EDGE_PAIRS]
    return {
        "note": "The two bases every test of places runs on. Public test data: it is not a "
                "vocabulary and holds no handle. Every km is computed from the "
                "points by aep.geo.distance_km (great-circle, radius 6371.0088 km), never typed by hand; "
                "`no_gate` names the search radii (km) this pair lies within 2 km of, where a pass or a fail is a "
                "poor vector.",
        "earth_radius_km": 6371.0088,
        "bases": bases,
        "pairs": pairs,
        "service_check": SERVICE_CHECK,
        "edge": {"pairs": edge_pairs, "regions": EDGE_REGIONS, "money": EDGE_MONEY},
    }


def revocation_vectors(alice_chain: list, alice_dev_deleg: dict, alice_next: SigningKey, ep: list, alice_owner: str) -> dict:
    """vectors/revocations.json: chains with the revocations a Directory holds about them, what counts, whether the
    current version is in force, and what each key answers at each moment. A revocation changes nothing of a chain;
    what it does is read where a version or a key is used (§11.5, Appendix F.3 I5, F.5)."""
    def K(byte: int) -> SigningKey:
        return SigningKey.from_seed(bytes([byte] * 32))

    def deleg(actor: str, kid: str, key: SigningKey, device_kid: str, at: int, rid: str) -> dict:
        d = new_record(actor, "delegation", {"scope": [f"represent:{actor}"], "key_kid": device_kid}, ttl=None, subject=actor,
                       rid=rid, iat=at)
        return sign_record(d, actor, kid, key, signed_at=at)

    def revoke(issuer: str, kid: str, key: SigningKey, subject: str, effective: int, at: int, rid: str) -> dict:
        r = new_record(issuer, "revocation", {"reason": "compromise", "effective_at": rfc3339(effective)}, ttl=None,
                       subject=subject, rid=rid, iat=at)
        return sign_record(r, issuer, kid, key, signed_at=at)

    def at(kid: str, moment: int, result: str, served: str | None = None) -> dict:
        return {"kid": kid, "at": rfc3339(moment), "result": result, **({"served": served} if served else {})}

    def numbered(card: dict, v: int, key: SigningKey, kid: str, signed_at: int) -> dict:
        card["v"] = v
        card["sigs"] = []
        return sign_record(card, card["issuer"], kid, key, signed_at=signed_at)

    def device(kid: str, key: SigningKey, actor: str, d: dict, **more) -> dict:
        return {"kid": kid, "pub": canon.b64u(key.pub), "delegation": f"{actor}/{d['id']}@1", **more}

    public = {"visibility": "public", "contact": "open"}
    cases = []

    # 1. dave: the theft. The key is revoked from a moment between the holder's last version and the thief's first
    dv, dv_n, dv_n2, dv_r, dev0, dev1 = K(0x81), K(0x82), K(0x83), K(0x84), K(0x85), K(0x86)
    D = actor_id(dv.pub)
    d1 = make_card(dv, endpoints=ep, next_key_hash=H(dv_n), recovery_key_hash=H(dv_r), iat=T0 - 3600,
                   rid="01JC7D0000000000000000DC01", profiles=["discovery.v1"])
    dl0 = deleg(D, "sig-1", dv, "dev-0", T0 - 2400, "01JC7D0000000000000000DL02")
    dl1 = deleg(D, "sig-1", dv, "dev-1", T0 - 1200, "01JC7D0000000000000000DL03")
    k0, k1 = device("dev-0", dev0, D, dl0), device("dev-1", dev1, D, dl1)
    d2 = make_card(dv, endpoints=ep, prev=d1, iat=T0 - 2400, device_keys=[k0])
    d3 = make_card(dv, endpoints=ep, prev=d2, iat=T0 - 1200, device_keys=[k0, k1])
    d4 = make_card(dv, endpoints=ep, prev=d3, iat=T0 - 900, device_keys=[k1], policy=public)
    d_rev = revoke(D, "sig-1", dv, key_ref(D, "sig-1"), T0 - 1800, T0, "01JC7V0000000000000000RV03")
    d3r = make_card(dv_n, kid="sig-2", endpoints=ep, next_key_hash=H(dv_n2), prev=d2, iat=T0 - 300, device_keys=[k0])
    cases.append({
        "name": "revoked_between_versions", "actor": D,
        "note": "dave's key sig-1 is revoked from T0 − 1800 s, by itself. v3 and v4, signed after that, are void: they stay "
                "in the chain, nothing they list is relied on, and while v4 is the current version dave has no version in "
                "force. The device that v3 enrolled verifies nothing. The key, and the device that v2 enrolled, verify what "
                "they signed before that moment at a verifier that holds v2; one that is served v1 and v4 alone has no "
                "version to judge that device by. The rotation to the committed key replaces v3 and v4",
        "chain": [d1, d2, d3, d4], "delegations": [dl0, dl1], "revocations": [d_rev],
        "expect": {"chain": [1, 2, 3, 4], "served": [1, 4], "counting": [d_rev["id"]], "in_force": False, "owner": None,
                   "keys": [at("sig-1", T0 - 3000, "ok"), at("sig-1", T0 - 1000, "key_revoked"),
                            at("dev-0", T0 - 2000, "ok", "unauthorized"), at("dev-0", T0 - 1000, "key_revoked", "unauthorized"),
                            at("dev-0", T0 - 60, "unauthorized"), at("dev-1", T0 - 1000, "key_revoked")]},
        "then": [{"name": "the rotation to the committed key over v2", "card": d3r, "result": "ok", "chain": [1, 2, 3],
                  "in_force": True, "keys": [at("sig-2", T0, "ok"), at("dev-0", T0 - 2000, "ok"), at("dev-0", T0 - 60, "ok"),
                                             at("dev-1", T0 - 1000, "unauthorized"), at("sig-1", T0 - 1000, "key_revoked")]}],
    })

    # 2. alice (cards.json): her new key revokes the old one from before v2
    A = alice_chain[0]["issuer"]
    a_rev = revoke(A, "sig-2", alice_next, key_ref(A, "sig-1"), T0 - 2700, T0, "01JC7V0000000000000000RV04")
    cases.append({
        "name": "rotation_over_a_void_version", "actor": A,
        "note": "alice's new key sig-2 revokes sig-1 from T0 − 2700 s. v2, an ordinary version signed after that, is void and "
                "stays where it is; the rotation v3, signed by the new key, is in force. The device dev-1 is listed by v3, "
                "and its delegation was signed by sig-1 after that moment, so it grants nothing",
        "chain": alice_chain, "delegations": [alice_dev_deleg], "revocations": [a_rev],
        "expect": {"chain": [1, 2, 3], "served": [1, 3], "counting": [a_rev["id"]], "in_force": True, "owner": alice_owner,
                   "keys": [at("sig-1", T0 - 3000, "ok"), at("sig-1", T0 - 2000, "key_revoked"), at("dev-1", T0 - 900, "key_revoked"),
                            at("dev-1", T0 - 300, "key_revoked"), at("sig-2", T0, "ok")]},
        "then": [],
    })

    # 3. erin: a revocation dated before her first version
    er, er_n, er_n2, er_r = K(0x91), K(0x92), K(0x93), K(0x94)
    E = actor_id(er.pub)
    e1 = make_card(er, endpoints=ep, next_key_hash=H(er_n), recovery_key_hash=H(er_r), iat=T0 - 3600,
                   rid="01JC7E0000000000000000EC01", profiles=["discovery.v1"])
    e2 = make_card(er, endpoints=ep, prev=e1, iat=T0 - 2400, policy=public)
    e_rev = revoke(E, "sig-1", er, key_ref(E, "sig-1"), T0 - 4000, T0, "01JC7V0000000000000000RV05")
    e2r = make_card(er_n, kid="sig-2", endpoints=ep, next_key_hash=H(er_n2), prev=e1, iat=T0 - 300)
    cases.append({
        "name": "revoked_from_before_v1", "actor": E,
        "note": "erin's key is revoked from before her first version. Both versions are void and stay; erin has no version in "
                "force. The commitments of v1 stand all the same: the rotation to the committed key follows v1, replaces "
                "v2 and is in force",
        "chain": [e1, e2], "delegations": [], "revocations": [e_rev],
        "expect": {"chain": [1, 2], "served": [1, 2], "counting": [e_rev["id"]], "in_force": False, "owner": None,
                   "keys": [at("sig-1", T0 - 3500, "key_revoked")]},
        "then": [{"name": "the rotation to the committed key", "card": e2r, "result": "ok", "chain": [1, 2], "in_force": True,
                  "keys": [at("sig-2", T0, "ok"), at("sig-1", T0 - 3500, "key_revoked")]}],
    })

    # 4, 5. frank and his Owner
    fr, fr_n, fr_r, ow = K(0xA1), K(0xA2), K(0xA4), K(0xA8)
    F, FO = actor_id(fr.pub), actor_id(ow.pub, "person")
    o1 = make_card(ow, actor_type="person", iat=T0 - 7200, rid="01JC7F0000000000000000FC09")
    f1 = make_card(fr, endpoints=ep, next_key_hash=H(fr_n), recovery_key_hash=H(fr_r), iat=T0 - 3600,
                   rid="01JC7F0000000000000000FC01", profiles=["discovery.v1"])
    f2 = make_card(fr, endpoints=ep, prev=f1, iat=T0 - 2700, policy=public)
    f3 = make_card(fr, endpoints=ep, prev=f2, iat=T0 - 2400, owner=FO, policy=public)
    f4 = make_card(fr, endpoints=ep, prev=f3, iat=T0 - 1200, owner=FO)
    f_rev_owner = revoke(FO, "sig-1", ow, key_ref(F, "sig-1"), T0 - 3000, T0, "01JC7V0000000000000000RV06")
    f_rev_late = revoke(FO, "sig-1", ow, key_ref(F, "sig-1"), T0 - 1500, T0, "01JC7V0000000000000000RV07")
    f_rev_agent = revoke(F, "sig-1", fr, key_ref(F, "sig-1"), T0 - 3000, T0 - 60, "01JC7V0000000000000000RV08")
    cases.append({"name": "owner_revokes_from_before_the_claim", "actor": F,
                  "note": "frank's Owner revokes frank's key from T0 − 3000 s, before v3, the version that named the Owner. "
                          "v2, v3 and v4 are void and stay; the Owner is the one the chain names, void version or not, so its "
                          "revocation counts",
                  "chain": [f1, f2, f3, f4], "owner_chain": [o1], "delegations": [], "revocations": [f_rev_owner],
                  "expect": {"chain": [1, 2, 3, 4], "served": [1, 4], "counting": [f_rev_owner["id"]], "in_force": False, "owner": FO,
                             "keys": [at("sig-1", T0 - 3300, "ok"), at("sig-1", T0 - 2000, "key_revoked")]}, "then": []})
    cases.append({"name": "no_revocation_voids_a_revocation", "actor": F,
                  "note": "frank's key revokes itself from T0 − 3000 s, with a signature made at T0 − 60 s; his Owner revokes "
                          "the key from T0 − 1500 s. The key was revoked, by the Owner's date, when it signed its own "
                          "revocation. Both count all the same: a revocation only removes trust, and the earliest date decides",
                  "chain": [f1, f2, f3, f4], "owner_chain": [o1], "delegations": [], "revocations": [f_rev_late, f_rev_agent],
                  "expect": {"chain": [1, 2, 3, 4], "served": [1, 4], "counting": [f_rev_late["id"], f_rev_agent["id"]],
                             "in_force": False, "owner": FO,
                             "keys": [at("sig-1", T0 - 3300, "ok"), at("sig-1", T0 - 2000, "key_revoked")]}, "then": []})

    # 6. gina: no key revokes its successor
    gk, gn, gn2, gr = K(0xB1), K(0xB2), K(0xB3), K(0xB4)
    G1 = actor_id(gk.pub)
    g1 = make_card(gk, endpoints=ep, next_key_hash=H(gn), recovery_key_hash=H(gr), iat=T0 - 3600,
                   rid="01JC7G0000000000000000GC02", profiles=["discovery.v1"])
    g2 = make_card(gn, kid="sig-2", endpoints=ep, next_key_hash=H(gn2), prev=g1, iat=T0 - 1800)
    g_ahead = revoke(G1, "sig-1", gk, key_ref(G1, "sig-2"), T0 - 4000, T0 - 2000, "01JC7V0000000000000000RV09")
    cases.append({"name": "successor_not_revoked", "actor": G1,
                  "note": "gina's first key, while it was her primary key, revoked the kid sig-2, under which the next key is "
                          "listed since v2. The revocation counts and names no key: one that a key of the Actor signed names "
                          "no primary key that a later version introduced",
                  "chain": [g1, g2], "delegations": [], "revocations": [g_ahead],
                  "expect": {"chain": [1, 2], "served": [1, 2], "counting": [g_ahead["id"]], "in_force": True, "owner": None,
                             "keys": [at("sig-2", T0 - 1000, "ok"), at("sig-2", T0, "ok"), at("sig-1", T0 - 2500, "ok")]}, "then": []})
    # 7. hana: what the old key revoked stays revoked
    hk, hn, hn2, hr, hd = K(0xC1), K(0xC2), K(0xC3), K(0xC4), K(0xC5)
    HA = actor_id(hk.pub)
    h1 = make_card(hk, endpoints=ep, next_key_hash=H(hn), recovery_key_hash=H(hr), iat=T0 - 3600,
                   rid="01JC7H0000000000000000HC01", profiles=["discovery.v1"])
    hdl = deleg(HA, "sig-1", hk, "dev-2", T0 - 3000, "01JC7D0000000000000000DL04")
    hk2 = device("dev-2", hd, HA, hdl)
    h2 = make_card(hk, endpoints=ep, prev=h1, iat=T0 - 3000, device_keys=[hk2])
    h_dev = revoke(HA, "sig-1", hk, key_ref(HA, "dev-2"), T0 - 2400, T0 - 1500, "01JC7V0000000000000000RV11")
    h3 = make_card(hn, kid="sig-2", endpoints=ep, next_key_hash=H(hn2), prev=h2, iat=T0 - 600)
    h_key = revoke(HA, "sig-2", hn, key_ref(HA, "sig-1"), T0 - 1800, T0, "01JC7V0000000000000000RV12")
    cases.append({"name": "what_a_revoked_key_revoked_stays_revoked", "actor": HA,
                  "note": "hana's key revoked her device dev-2 from T0 − 2400 s, with a signature made at T0 − 1500 s. Her new "
                          "key then revokes the old one from T0 − 1800 s, before that signature. The device stays revoked: "
                          "no revocation voids a revocation",
                  "chain": [h1, h2, h3], "delegations": [hdl], "revocations": [h_dev, h_key],
                  "expect": {"chain": [1, 2, 3], "served": [1, 3], "counting": [h_dev["id"], h_key["id"]], "in_force": True,
                             "owner": None,
                             "keys": [at("dev-2", T0 - 2700, "ok", "unauthorized"), at("dev-2", T0 - 2000, "key_revoked", "unauthorized"),
                                      at("sig-1", T0 - 1700, "key_revoked"), at("sig-1", T0 - 2000, "ok"), at("sig-2", T0, "ok")]},
                  "then": []})

    # 8. ivan: a void version says nothing about a device
    ik, in_, ir, idv = K(0xD1), K(0xD2), K(0xD4), K(0xD5)
    IV = actor_id(ik.pub)
    i1 = make_card(ik, endpoints=ep, next_key_hash=H(in_), recovery_key_hash=H(ir), iat=T0 - 3600,
                   rid="01JC7J0000000000000000JC01", profiles=["discovery.v1"])
    i2 = make_card(ik, endpoints=ep, prev=i1, iat=T0 - 1200,
                   device_keys=[{"kid": "dev-9", "pub": canon.b64u(idv.pub), "delegation": f"{IV}/01JC7D0000000000000000DL05@1",
                                 "valid_from": rfc3339(T0 - 3000)}])
    i_rev = revoke(IV, "sig-1", ik, key_ref(IV, "sig-1"), T0 - 1800, T0, "01JC7V0000000000000000RV13")
    cases.append({"name": "a_void_version_lists_a_device", "actor": IV,
                  "note": "ivan's v2, signed after the moment his key is revoked from, lists a device with a valid_from before "
                          "that moment and publishes no delegation for it. Nothing a void version lists is relied on: the "
                          "device verifies nothing, at any moment",
                  "chain": [i1, i2], "delegations": [], "revocations": [i_rev],
                  "expect": {"chain": [1, 2], "served": [1, 2], "counting": [i_rev["id"]], "in_force": False, "owner": None,
                             "keys": [at("dev-9", T0 - 2500, "key_revoked"), at("dev-9", T0 - 1000, "key_revoked"),
                                      at("sig-1", T0 - 2500, "ok")]}, "then": []})

    # 9. judy: a recovery ends the standing of what the discarded key revoked
    jk, jn, jn2, jr, j9, j9n, j9r = K(0xE1), K(0xE2), K(0xE3), K(0xE4), K(0xE5), K(0xE6), K(0xE7)
    JU = actor_id(jk.pub)
    j1 = make_card(jk, endpoints=ep, next_key_hash=H(jn), recovery_key_hash=H(jr), iat=T0 - 3600,
                   rid="01JC7K0000000000000000KC01", profiles=["discovery.v1"])
    j2 = make_card(jn, kid="sig-2", endpoints=ep, next_key_hash=H(jn2), prev=j1, iat=T0 - 1800)
    j_rev = revoke(JU, "sig-2", jn, key_ref(JU, "sig-1"), T0 - 2400, T0 - 1700, "01JC7V0000000000000000RV14")
    j_rec = make_card(j9, kid="sig-9", endpoints=ep, next_key_hash=H(j9n), recovery_key_hash=H(j9r), prev=j1, iat=T0 - 300,
                      recovery=(jr, "recovery-1"))
    j_again = revoke(JU, "sig-9", j9, key_ref(JU, "sig-1"), T0 - 2400, T0, "01JC7V0000000000000000RV15")
    cases.append({"name": "a_recovery_ends_the_standing_of_what_it_discards", "actor": JU,
                  "note": "judy's rotation key sig-2 revoked her first key from T0 − 2400 s. A recovery version over v1 then "
                          "discards the rotation. The key that signed the revocation is no key of the chain any more, so the "
                          "revocation no longer counts and the first key verifies again for the time before the recovery, "
                          "until the recovered key issues the revocation again, which whoever recovers does in the same step",
                  "chain": [j1, j2], "delegations": [], "revocations": [j_rev],
                  "expect": {"chain": [1, 2], "served": [1, 2], "counting": [j_rev["id"]], "in_force": True, "owner": None,
                             "keys": [at("sig-1", T0 - 2000, "key_revoked"), at("sig-1", T0 - 3000, "ok")]},
                  "then": [{"name": "the recovery version over v1", "card": j_rec, "result": "ok", "chain": [1, 2], "in_force": True,
                            "counting": [], "keys": [at("sig-1", T0 - 2000, "ok"), at("sig-2", T0 - 1000, "unauthorized"),
                                                     at("sig-9", T0, "ok")]},
                           {"name": "the recovered key issues the revocation again", "revocation": j_again, "result": "ok",
                            "counting": [j_again["id"]], "keys": [at("sig-1", T0 - 2000, "key_revoked"), at("sig-1", T0 - 3000, "ok")]}]})

    # 10. kate: the current key does not drop the Owner; the committed key replaces what stands above its base
    kk, kn, kn2, kr, ko = K(0xF1), K(0xF2), K(0xF3), K(0xF4), K(0xF8)
    KA, KO = actor_id(kk.pub), actor_id(ko.pub, "person")
    ko1 = make_card(ko, actor_type="person", iat=T0 - 7200, rid="01JC7M0000000000000000MC09")
    ka1 = make_card(kk, endpoints=ep, next_key_hash=H(kn), recovery_key_hash=H(kr), iat=T0 - 3600,
                    rid="01JC7M0000000000000000MC01", profiles=["discovery.v1"])
    ka2 = make_card(kk, endpoints=ep, prev=ka1, iat=T0 - 2400, owner=KO)
    # the claim step told again: the same v, the same keys and commitments, no Owner, and the smaller content digest
    # (the first second after v2's own that gives one), which Appendix F.5 would otherwise keep in v2's place
    ka2x = next(c for c in (make_card(kk, endpoints=ep, prev=ka1, iat=T0 - 2400 + n) for n in range(1, 200))
                if digest_bytes(c) < digest_bytes(ka2))
    ka7 = numbered(make_card(kk, endpoints=ep, prev=ka1, iat=T0 - 1200, policy=public), 7, kk, "sig-1", T0 - 1200)
    ka9 = numbered(make_card(kk, endpoints=ep, prev=ka1, iat=T0 - 1100, owner=KO, policy=public), 9, kk, "sig-1", T0 - 1100)
    ka3 = make_card(kn, kid="sig-2", endpoints=ep, next_key_hash=H(kn2), prev=ka2, iat=T0 - 300)
    cases.append({"name": "versions_numbered_ahead", "actor": KA,
                  "note": "kate's v2 names her Owner. Her current key then tells step 2 again without the Owner (the same v, "
                          "the same keys, a smaller content digest), and numbers an ordinary version 7, which chains across "
                          "the gap to v1 and names no Owner: a Directory that holds v2 refuses both, because a version that "
                          "takes the place of held versions and is neither the rotation to the committed key nor a recovery "
                          "version names the Owner the latest of them names. Numbered 9 and naming the Owner, such a version is taken and v2 is no "
                          "longer held. The rotation to the committed key at v 3 then replaces it, although it is numbered "
                          "lower: it replaces the ordinary versions held above its base, whatever their v",
                  "chain": [ka1, ka2], "owner_chain": [ko1], "delegations": [], "revocations": [],
                  "expect": {"chain": [1, 2], "served": [1, 2], "counting": [], "in_force": True, "owner": KO,
                             "keys": [at("sig-1", T0 - 2000, "ok")]},
                  "then": [{"name": "step 2 told again without the Owner, with the smaller content digest", "card": ka2x,
                            "result": "unauthorized", "chain": [1, 2], "in_force": True, "owner": KO},
                           {"name": "an ordinary version numbered 7 that names no Owner", "card": ka7, "result": "unauthorized",
                            "chain": [1, 2], "in_force": True},
                           {"name": "an ordinary version numbered 9 that names the Owner", "card": ka9, "result": "ok",
                            "chain": [1, 9], "in_force": True},
                           {"name": "the rotation to the committed key at v 3", "card": ka3, "result": "ok", "chain": [1, 3],
                            "in_force": True, "keys": [at("sig-2", T0, "ok"), at("sig-1", T0 - 2000, "ok")]}]})

    # 11. lena: a revocation that the old key signed after the moment the rotation is dated at
    lk, ln, ln2, lr = K(0x61), K(0x62), K(0x63), K(0x64)
    LE = actor_id(lk.pub)
    l1 = make_card(lk, endpoints=ep, next_key_hash=H(ln), recovery_key_hash=H(lr), iat=T0 - 3600,
                   rid="01JC7N0000000000000000NC01", profiles=["discovery.v1"])
    l2 = make_card(ln, kid="sig-2", endpoints=ep, next_key_hash=H(ln2), prev=l1, iat=T0 - 1800)
    l_rev = revoke(LE, "sig-1", lk, key_ref(LE, "sig-1"), T0 - 2400, T0 - 1700, "01JC7V0000000000000000RV16")
    cases.append({"name": "a_revocation_dated_after_the_version_that_replaced_its_key", "actor": LE,
                  "note": "lena's first key signs a revocation of itself at T0 − 1700 s. Her rotation v2 is dated T0 − 1800 s "
                          "and was registered after the revocation was (a Gateway registers a version within 300 s of its "
                          "iat). For a revocation that a Directory holds or is served, the issuer's signature verifies under "
                          "the primary key that the chain lists under its kid, whenever that key was replaced: the "
                          "revocation was registered while the key was in force, and it goes on counting. (For a signature "
                          "that a Gateway registers now, or that an Envelope carries, a key counts for the time the chain "
                          "gives it.)",
                  "chain": [l1, l2], "delegations": [], "revocations": [l_rev],
                  "expect": {"chain": [1, 2], "served": [1, 2], "counting": [l_rev["id"]], "in_force": True, "owner": None,
                             "keys": [at("sig-1", T0 - 2000, "key_revoked"), at("sig-1", T0 - 3000, "ok"), at("sig-2", T0, "ok")]},
                  "then": []})

    # 12. mona: a later version gives the key that signed a revocation a valid_until that lies before that signature
    mk, mn, mr, md = K(0x65), K(0x66), K(0x67), K(0x68)
    MO = actor_id(mk.pub)
    m1 = make_card(mk, endpoints=ep, next_key_hash=H(mn), recovery_key_hash=H(mr), iat=T0 - 3600,
                   rid="01JC7Q0000000000000000QC01", profiles=["discovery.v1"])
    mdl = deleg(MO, "sig-1", mk, "dev-3", T0 - 3000, "01JC7D0000000000000000DL06")
    mdev = device("dev-3", md, MO, mdl)
    m2 = make_card(mk, endpoints=ep, prev=m1, iat=T0 - 3000, device_keys=[mdev])
    m_rev = revoke(MO, "sig-1", mk, key_ref(MO, "dev-3"), T0 - 2400, T0 - 1700, "01JC7V0000000000000000RV19")
    m3 = make_card(mk, endpoints=ep, prev=m2, iat=T0 - 1800, device_keys=[mdev])
    next(k for k in m3["body"]["keys"] if k["kid"] == "sig-1")["valid_until"] = rfc3339(T0 - 2000)
    m3["sigs"] = []
    sign_record(m3, MO, "sig-1", mk, signed_at=T0 - 1800)
    cases.append({"name": "a_card_version_takes_no_revocation_back", "actor": MO,
                  "note": "mona's key revokes her device dev-3 from T0 − 2400 s, with a signature made at T0 − 1700 s. Her v3 "
                          "is dated T0 − 1800 s, was registered after the revocation, and gives the key a valid_until of "
                          "T0 − 2000 s, which a Gateway takes because it lies less than 300 s before the version's iat. By "
                          "that entry the key was no longer in force when it signed the revocation. The revocation goes "
                          "on counting all the same, at the Directory that holds it and at whoever is served it: for the "
                          "issuer's signature on a revocation that is held or served, the window that the key's entry "
                          "states is not asked, so no Card version takes a revocation back by what it lists. (For any "
                          "other signature the key answers by its window: it verifies nothing dated after T0 − 2000 s "
                          "from v3 on.)",
                  "chain": [m1, m2, m3], "delegations": [mdl], "revocations": [m_rev],
                  "expect": {"chain": [1, 2, 3], "served": [1, 3], "counting": [m_rev["id"]], "in_force": True, "owner": None,
                             "keys": [at("dev-3", T0 - 2700, "ok"), at("dev-3", T0 - 2000, "key_revoked"),
                                      at("sig-1", T0 - 2500, "ok"), at("sig-1", T0 - 1900, "ok"),
                                      at("sig-1", T0 - 1750, "unauthorized")]},
                  "then": []})

    # 13. nina: one step told again under another kid, and a fork at the version of the key that signed a revocation
    nk, nn, nn2, nn3, nr, n9, n9n, n9r = K(0x87), K(0x88), K(0x89), K(0x8A), K(0x8B), K(0x8C), K(0x8D), K(0x8E)
    NI = actor_id(nk.pub)
    n1 = make_card(nk, endpoints=ep, next_key_hash=H(nn), recovery_key_hash=H(nr), iat=T0 - 3600,
                   rid="01JC7S0000000000000000SC01", profiles=["discovery.v1"])
    n2 = make_card(nn, kid="sig-2", endpoints=ep, next_key_hash=H(nn2), prev=n1, iat=T0 - 1800)
    n_rev = revoke(NI, "sig-2", nn, key_ref(NI, "sig-1"), T0 - 2400, T0 - 1700, "01JC7V0000000000000000RV21")
    # the rotation told again: the same v, the same key and commitments, the key under another kid, and the smaller
    # content digest (the first second after v2's own that gives one), which Appendix F.5 would otherwise keep
    n2x = next(c for c in (make_card(nn, kid="sig-2x", endpoints=ep, next_key_hash=H(nn2), prev=n1, iat=T0 - 1800 + n)
                           for n in range(1, 200)) if digest_bytes(c) < digest_bytes(n2))
    n2b = make_card(nn, kid="sig-2", endpoints=ep, next_key_hash=H(nn3), prev=n1, iat=T0 - 1500)
    n_rec = make_card(n9, kid="sig-9", endpoints=ep, next_key_hash=H(n9n), recovery_key_hash=H(n9r), prev=n1, iat=T0 - 300,
                      recovery=(nr, "recovery-1"))
    n_again = revoke(NI, "sig-9", n9, key_ref(NI, "sig-1"), T0 - 2400, T0, "01JC7V0000000000000000RV22")
    cases.append({"name": "a_fork_takes_no_revocation_back", "actor": NI,
                  "note": "nina's rotation key sig-2 revoked her first key from T0 − 2400 s. Whoever holds a copy of sig-2 then "
                          "tries two things. It tells the rotation again with the key listed under another kid and a smaller "
                          "content digest: refused, because a primary key that stays listed keeps its kid, and a copy that "
                          "moved it would leave the revocation behind. And it signs a second rotation that commits to another "
                          "next key: a fork at v 2. A Directory holds both versions of a fork, the key that signed the "
                          "revocation is the primary key they list, and the revocation goes on counting. The recovery version "
                          "that settles the fork discards its two versions, and the revocation their key signed with them; "
                          "the recovered key issues it again",
                  "chain": [n1, n2], "delegations": [], "revocations": [n_rev],
                  "expect": {"chain": [1, 2], "served": [1, 2], "counting": [n_rev["id"]], "in_force": True, "owner": None,
                             "keys": [at("sig-1", T0 - 2000, "key_revoked"), at("sig-1", T0 - 3000, "ok"), at("sig-2", T0, "ok")]},
                  "then": [{"name": "the rotation told again with its key under another kid, with the smaller content digest",
                            "card": n2x, "result": "unauthorized", "chain": [1, 2], "counting": [n_rev["id"]], "in_force": True,
                            "keys": [at("sig-1", T0 - 2000, "key_revoked"), at("sig-2", T0, "ok")]},
                           {"name": "a second rotation by the same key that commits to another next key", "card": n2b,
                            "result": "conflict", "chain": [1], "served": [1], "counting": [n_rev["id"]]},
                           {"name": "the recovery version over v1, which settles the fork", "card": n_rec, "result": "ok",
                            "chain": [1, 2], "served": [1, 2], "counting": [], "in_force": True,
                            "keys": [at("sig-1", T0 - 2000, "ok"), at("sig-9", T0, "ok")]},
                           {"name": "the recovered key issues the revocation again", "revocation": n_again, "result": "ok",
                            "counting": [n_again["id"]], "keys": [at("sig-1", T0 - 2000, "key_revoked"), at("sig-1", T0 - 3000, "ok")]}]})

    # 14. omar: a fork of his Owner's chain at the version of the key that signed the Owner's revocation
    ok_, on_, or_, oo, oon, oon2, oon3, oor = K(0x95), K(0x96), K(0x97), K(0x98), K(0x99), K(0x9A), K(0x9B), K(0x9C)
    OM, OO = actor_id(ok_.pub), actor_id(oo.pub, "person")
    oo1 = make_card(oo, actor_type="person", next_key_hash=H(oon), recovery_key_hash=H(oor), iat=T0 - 7200,
                    rid="01JC7T0000000000000000TC09")
    oo2 = make_card(oon, kid="sig-2", actor_type="person", next_key_hash=H(oon2), prev=oo1, iat=T0 - 5400)
    oo2b = make_card(oon, kid="sig-2", actor_type="person", next_key_hash=H(oon3), prev=oo1, iat=T0 - 600)
    om1 = make_card(ok_, endpoints=ep, next_key_hash=H(on_), recovery_key_hash=H(or_), iat=T0 - 3600, owner=OO,
                    rid="01JC7T0000000000000000TC01", profiles=["discovery.v1"])
    om2 = make_card(ok_, endpoints=ep, prev=om1, iat=T0 - 2400, policy=public)
    o_rev = revoke(OO, "sig-2", oon, key_ref(OM, "sig-1"), T0 - 3000, T0 - 1000, "01JC7V0000000000000000RV23")
    o_keys = [at("sig-1", T0 - 3300, "ok"), at("sig-1", T0 - 2000, "key_revoked"), at("sig-1", T0, "key_revoked")]
    cases.append({"name": "a_fork_of_the_owners_chain_takes_no_revocation_back", "actor": OM,
                  "note": "omar's Owner rotated, and its second key revoked omar's key from T0 − 3000 s: omar's v2 is void and "
                          "omar has no version in force. Whoever holds a copy of that Owner key (and of omar's) then signs a "
                          "second rotation of the Owner, which forks the Owner's chain at the version that introduced the "
                          "key. The Owner is conflicted. Its revocation of omar's key goes on counting, because the two "
                          "versions of the fork are held and list the key that signed it: omar's key stays revoked and "
                          "omar stays without a version in force",
                  "chain": [om1, om2], "owner_chain": [oo1, oo2], "delegations": [], "revocations": [o_rev],
                  "expect": {"chain": [1, 2], "served": [1, 2], "counting": [o_rev["id"]], "in_force": False, "owner": OO,
                             "keys": o_keys},
                  "then": [{"name": "a second rotation of the Owner by its second key, which forks the Owner's chain at v 2",
                            "card": oo2b, "result": "conflict", "chain": [1, 2], "counting": [o_rev["id"]], "in_force": False,
                            "owner": OO, "keys": o_keys}]})

    # 15. pia: the same at the Owner's first version, below which no version of the Owner is left
    pk, pn, pr, po, pon, pon2, por, por2 = K(0xA9), K(0xAA), K(0xAB), K(0xAC), K(0xAD), K(0xAE), K(0xAF), K(0xB5)
    PI, PO = actor_id(pk.pub), actor_id(po.pub, "person")
    po1 = make_card(po, actor_type="person", next_key_hash=H(pon), recovery_key_hash=H(por), iat=T0 - 7200,
                    rid="01JC7W0000000000000000WC09")
    po1b = make_card(po, actor_type="person", next_key_hash=H(pon2), recovery_key_hash=H(por2), iat=T0 - 600,
                     rid="01JC7W0000000000000000WC09")
    pi1 = make_card(pk, endpoints=ep, next_key_hash=H(pn), recovery_key_hash=H(pr), iat=T0 - 3600, owner=PO,
                    rid="01JC7W0000000000000000WC01", profiles=["discovery.v1"])
    pi2 = make_card(pk, endpoints=ep, prev=pi1, iat=T0 - 2400, policy=public)
    p_rev = revoke(PO, "sig-1", po, key_ref(PI, "sig-1"), T0 - 3000, T0 - 1000, "01JC7V0000000000000000RV24")
    p_keys = [at("sig-1", T0 - 3300, "ok"), at("sig-1", T0 - 2000, "key_revoked"), at("sig-1", T0, "key_revoked")]
    cases.append({"name": "a_fork_at_the_owners_first_version", "actor": PI,
                  "note": "pia's Owner revoked pia's key from T0 − 3000 s with its first key. A second first version of the "
                          "Owner, signed by that key with other commitments, is a fork at v 1: no version of the Owner is "
                          "left below it, and the Owner has no recovery. The two forked versions are held, both list the key "
                          "that signed the revocation, and the revocation goes on counting, whichever of the two a Directory "
                          "saw first",
                  "chain": [pi1, pi2], "owner_chain": [po1], "delegations": [], "revocations": [p_rev],
                  "expect": {"chain": [1, 2], "served": [1, 2], "counting": [p_rev["id"]], "in_force": False, "owner": PO,
                             "keys": p_keys},
                  "then": [{"name": "a second first version of the Owner, with other commitments", "card": po1b,
                            "result": "conflict", "chain": [1, 2], "counting": [p_rev["id"]], "in_force": False, "owner": PO,
                            "keys": p_keys}]})

    # 16. quinn: a recovery that lists its new key under the kid of a key it discards
    qk, qn, qn2, qr, q9, q9n, q9r = K(0xB6), K(0xB7), K(0xB8), K(0xB9), K(0xBA), K(0xBB), K(0xBC)
    QU = actor_id(qk.pub)
    q1 = make_card(qk, endpoints=ep, next_key_hash=H(qn), recovery_key_hash=H(qr), iat=T0 - 3600,
                   rid="01JC7Y0000000000000000YC01", profiles=["discovery.v1"])
    q2 = make_card(qn, kid="sig-2", endpoints=ep, next_key_hash=H(qn2), prev=q1, iat=T0 - 1800)
    q_rev = revoke(QU, "sig-2", qn, key_ref(QU, "sig-1"), T0 - 2400, T0 - 1700, "01JC7V0000000000000000RV25")
    q_rec = make_card(q9, kid="sig-2", endpoints=ep, next_key_hash=H(q9n), recovery_key_hash=H(q9r), prev=q1, iat=T0 - 300,
                      recovery=(qr, "recovery-1"))
    q_again = revoke(QU, "sig-2", q9, key_ref(QU, "sig-1"), T0 - 2400, T0, "01JC7V0000000000000000RV26")
    cases.append({"name": "a_recovery_takes_the_kid_of_a_key_it_discards", "actor": QU,
                  "note": "quinn's rotation key, listed as sig-2, revoked her first key from T0 − 2400 s. A recovery version "
                          "over v1 discards the rotation and lists its own new key under the kid sig-2. A Directory holds a "
                          "revocation for as long as it holds a version that lists the key which signed it: the revocation "
                          "leaves with the rotation, so the kid sig-2, which now names another key, finds no revocation to "
                          "count. Offered again it is refused, as at a Directory that took the recovery first. The "
                          "recovered key issues it again",
                  "chain": [q1, q2], "delegations": [], "revocations": [q_rev],
                  "expect": {"chain": [1, 2], "served": [1, 2], "counting": [q_rev["id"]], "in_force": True, "owner": None,
                             "keys": [at("sig-1", T0 - 2000, "key_revoked"), at("sig-1", T0 - 3000, "ok")]},
                  "then": [{"name": "the recovery version over v1, its new key listed as sig-2", "card": q_rec, "result": "ok",
                            "chain": [1, 2], "served": [1, 2], "counting": [], "in_force": True,
                            "keys": [at("sig-1", T0 - 2000, "ok"), at("sig-2", T0 - 1000, "unauthorized"), at("sig-2", T0, "ok")]},
                           {"name": "the revocation that the discarded key signed, offered again", "revocation": q_rev,
                            "result": "unauthorized", "counting": [], "keys": [at("sig-1", T0 - 2000, "ok")]},
                           {"name": "the recovered key issues the revocation again", "revocation": q_again, "result": "ok",
                            "counting": [q_again["id"]], "keys": [at("sig-1", T0 - 2000, "key_revoked"), at("sig-1", T0 - 3000, "ok")]}]})

    # 17. rosa: a copy of what a Directory holds changes nothing of it, its signature included
    rk, rn, rr = K(0xBD), K(0xBE), K(0xBF)
    RO = actor_id(rk.pub)
    ro1 = make_card(rk, endpoints=ep, next_key_hash=H(rn), recovery_key_hash=H(rr), iat=T0 - 3600,
                    rid="01JC7Z0000000000000000ZC01", profiles=["discovery.v1"])
    ro2 = make_card(rk, endpoints=ep, prev=ro1, iat=T0 - 1700, policy=public)
    ro_rev = revoke(RO, "sig-1", rk, key_ref(RO, "sig-1"), T0 - 1800, T0, "01JC7V0000000000000000RV27")
    ro2_again = copy.deepcopy(ro2)
    ro2_again["sigs"] = []
    sign_record(ro2_again, RO, "sig-1", rk, signed_at=T0 - 1900)
    ro_rev_again = copy.deepcopy(ro_rev)
    ro_rev_again["sigs"] = []
    sign_record(ro_rev_again, RO, "sig-1", rk, signed_at=T0 - 60)
    cases.append({"name": "a_copy_of_a_held_version_changes_nothing", "actor": RO,
                  "note": "rosa's key is revoked from T0 − 1800 s. Her v2 is dated T0 − 1700 s and was registered with a "
                          "signature made then, so it is void and rosa has no version in force. Whoever holds a copy of the "
                          "key signs the same content again with a signature dated T0 − 1900 s, which lies inside the 300 s "
                          "before the version's iat and before the moment of the revocation. A Directory holds a version "
                          "with the signature it took it with, and a copy of a version it holds changes nothing of it: v2 "
                          "stays void. The same holds for a revocation that is told again with another signature",
                  "chain": [ro1, ro2], "delegations": [], "revocations": [ro_rev],
                  "expect": {"chain": [1, 2], "served": [1, 2], "counting": [ro_rev["id"]], "in_force": False, "owner": None,
                             "keys": [at("sig-1", T0 - 2000, "ok"), at("sig-1", T0 - 1750, "key_revoked")]},
                  "then": [{"name": "v2 again, the same content, with a signature that the key dates before effective_at",
                            "card": ro2_again, "result": "ok", "chain": [1, 2], "counting": [ro_rev["id"]], "in_force": False,
                            "keys": [at("sig-1", T0 - 1750, "key_revoked")]},
                           {"name": "the revocation again, with another signature of its issuer", "revocation": ro_rev_again,
                            "result": "ok", "counting": [ro_rev["id"]], "in_force": False}]})

    # 18. sven: two Records under one reference with different content
    sk, sn, sr, sd = K(0xC6), K(0xC7), K(0xC8), K(0xC9)
    SV = actor_id(sk.pub)
    sv1 = make_card(sk, endpoints=ep, next_key_hash=H(sn), recovery_key_hash=H(sr), iat=T0 - 3600,
                    rid="01JC7S0000000000000000SV01", profiles=["discovery.v1"])
    sdl_a = deleg(SV, "sig-1", sk, "dev-4", T0 - 3000, "01JC7D0000000000000000DL07")
    sdl_b = deleg(SV, "sig-1", sk, "dev-4", T0 - 1500, "01JC7D0000000000000000DL07")
    sv2 = make_card(sk, endpoints=ep, prev=sv1, iat=T0 - 3000, device_keys=[device("dev-4", sd, SV, sdl_a)])
    s_rev_a = revoke(SV, "sig-1", sk, key_ref(SV, "sig-1"), T0 - 600, T0, "01JC7V0000000000000000RV28")
    s_rev_b = revoke(SV, "sig-1", sk, key_ref(SV, "sig-1"), T0 - 2000, T0, "01JC7V0000000000000000RV28")
    cases.append({"name": "two_records_under_one_reference", "actor": SV,
                  "note": "A Home Gateway answers conflict to a second Record under a reference it holds. A Directory that is "
                          "handed two such Records by two other Directories holds both. sven's key signed two revocations "
                          "of itself under one reference, from T0 − 600 s and from T0 − 2000 s: both count, and the earlier "
                          "moment decides, so no Record takes the place of a revocation. It also signed two delegations of "
                          "the device dev-4 under one reference, one before the moment the key is revoked from and one "
                          "after it: the device verifies only when every delegation held under the reference its entry "
                          "names grants it, so it verifies nothing, whichever of the two a Directory took first",
                  "chain": [sv1, sv2], "delegations": [sdl_a, sdl_b], "revocations": [s_rev_a, s_rev_b],
                  "expect": {"chain": [1, 2], "served": [1, 2], "counting": [s_rev_a["id"], s_rev_b["id"]], "in_force": True,
                             "owner": None,
                             "keys": [at("sig-1", T0 - 2500, "ok"), at("sig-1", T0 - 1000, "key_revoked"),
                                      at("dev-4", T0 - 2500, "key_revoked"), at("dev-4", T0 - 1000, "key_revoked")]},
                  "then": []})

    by_device = revoke(D, "dev-0", dev0, key_ref(D, "sig-1"), T0 - 3000, T0 - 2000, "01JC7V0000000000000000RV17")
    # a revocation whose issuer signature is dated before the issuer's first version (d1 is dated T0 - 3600 s)
    too_early = revoke(D, "sig-1", dv, key_ref(D, "sig-1"), T0 - 3000, T0 - 3600 - 1000, "01JC7V0000000000000000RV18")
    # the delegation of a second device, signed by the first device's key
    dl_by_device = deleg(D, "dev-0", dev0, "dev-1", T0 - 2000, "01JC7D0000000000000000DL05")
    return {
        "note": "Each case is a chain, the delegations and revocations a Directory holds about it, and what follows: "
                "expect.chain (the v of the versions held), expect.served (the v of key_events and card), expect.counting "
                "(the id of each revocation that counts), expect.in_force (whether the current version is in force), "
                "expect.owner, and expect.keys (for a key and a moment: ok, unauthorized or key_revoked; `served` where a "
                "verifier that holds only what is served answers otherwise). then[] lists what is offered afterwards, in "
                "order, each with its result and what holds after it: a Card version (of the Actor, or of its Owner's "
                "chain) or a revocation; the result is ok or the error. Verified at T0 + 1200 s = 2026-11-07T12:20:00Z, in "
                "three ways with the same expectations: the chain and then the Records; the first version, the Records "
                "that can be taken, the other versions one at a time and the Records again; and a verifier that takes "
                "what the first one serves. refused[] are Records that no Directory holds: a `revocation` or a `delegation`, "
                "with the error a Directory answers when it is handed one.",
        "cases": cases,
        "refused": [{"name": "a revocation signed by a device key", "actor": D, "chain": [d1, d2], "delegations": [dl0],
                     "revocation": by_device, "expected_error": "unauthorized",
                     "note": "a revocation is signed by a primary key of its issuer, as a Card version is (§11.5)"},
                    {"name": "a revocation whose signature is dated before its issuer's first version", "actor": D,
                     "chain": [d1, d2], "delegations": [dl0], "revocation": too_early, "expected_error": "unauthorized",
                     "note": "before an Actor's first version none of its keys was in force, so a signature dated more than "
                             "300 s before that version's iat verifies under no key (§11.5); this holds for a revocation that "
                             "another Directory serves as for any Record"},
                    {"name": "a device-key delegation signed by a device key", "actor": D, "chain": [d1, d2],
                     "delegations": [dl0], "delegation": dl_by_device, "expected_error": "unauthorized",
                     "note": "a delegation that scopes a device key is signed by a primary key of its issuer, as a Card "
                             "version and a revocation are: a device key enrolls no device (§11.1)"}],
    }


NOTICE_CT = "application/aep.notice+json"

# The forms a query takes (§9.3): `tag` as groups, `near` as one place, `km` beside it.
# Each accepted text with what it reads as, each refused one refused by itself.
QUERY_FORMS = {
    "tag": {
        "accepted": [
            ["bicycle", [["bicycle"]]],
            ["#Bicycle 자전거", [["bicycle"], ["자전거"]]],                                   # two tags, both required
            ["bicycle|bike|자전거 used|중고", [["bicycle", "bike", "자전거"], ["used", "중고"]]],
            ["bicycle used folding job", [["bicycle"], ["used"], ["folding"], ["job"]]],
            # the largest a client may assume (§9.3): 4 groups, 8 tags
            ["bicycle|bike|cycle|자전거|velo used folding red", [["bicycle", "bike", "cycle", "자전거", "velo"], ["used"], ["folding"], ["red"]]],
            # white space is Unicode's White_Space: the ideographic space, the no-break space and NEL part groups; U+FEFF
            # is none, a default ignorable that the tag's fold removes
            ["bicycle\u3000자전거", [["bicycle"], ["자전거"]]], ["bicycle\u00a0used", [["bicycle"], ["used"]]],
            ["bike\u0085used", [["bike"], ["used"]]], ["bike\ufeffused", [["bikeused"]]],
        ],
        "refused": ["", "   ", "bicycle used folding job barista",                           # no group; five groups
                    "a|b|c|d|e|f",                                                            # six tags in a group
                    "bicycle|bike|cycle|자전거|velo used|중고 folding red",                       # nine tags
                    "bike||bicycle", "|bike", "bike|", "bike| bicycle", "-bike", "x" * 33,    # a tag with no form
                    "bike\u001cused"],   # U+001C is no white space (Python's str.split takes it for one) and no tag's letter
    },
    "near": {
        "accepted": ["37.8,-122.4", "37.6,127.0", "-33.9,151.2", "0.0,0.0", "90.0,0.0", "-90.0,0.0", "0.0,180.0", "0.0,-179.9"],
        "refused": ["37.85,-122.4", "37,-122", "90.1,0.0", "0.0,180.1", "+37.8,-122.4", "-0.0,10.0", "037.8,-122.4",
                    "0.0,-180.0", "90.0,10.0", "37.8, -122.4", "37.8,-122.4 37.7,-122.4", ""],
    },
    "km": {
        "accepted": [[None, 20], ["20", 20], ["55", 55], ["100", 100]],                       # None: left out
        "refused": ["19", "101", "20.0", "+20", "020", "", " 20", "1e2", "-20", "0"],
    },
}


def _nid(tag: str) -> str:
    """A 26-character ULID-shaped id, readable, for a notice vector (no meaning beyond uniqueness). `Id` allows no
    underscore (`^[0-9A-Za-z-]{1,36}$`), so a tag's own `_` becomes `-`."""
    return f"01JC7N0000000000{tag.replace('_', '-').upper():>010s}"


def notice_vectors(A: str, an: SigningKey, B: str, b: SigningKey, t0: int, alice_chain: list, bob_card: dict) -> dict:
    """vectors/notices.json (Profiles §9.3: the notice, containment, `near` and groups of tags). A notice is signed by
    alice (San Francisco examples, first) or by bob (Korea, second)."""
    def notice(rid: str, *, issuer: str, key: SigningKey, kid: str, direction: str, title: str, region: list | None = None,
               days: int = 14, description: str | None = None, amount: dict | None = None, tags: list | None = None,
               near: list | None = None, world: bool = False) -> dict:
        data: dict = {"direction": direction}
        if description is not None:
            data["description"] = description
        if amount is not None:
            data["amount"] = amount
        # the scope is up to three codes or the world, never both; a place (near) goes with codes only (§9.3)
        block = {"tags": tags or [], **({"world": True} if world else {"region": region}), **({"near": near} if near else {})}
        rec = new_record(issuer, "payload", {"content_type": NOTICE_CT, "data": data}, ttl=days * 86400,
                         summary=title, ext={"index.v1": block}, rid=rid, iat=t0)
        sign_record(rec, issuer, kid, key, signed_at=t0)
        return rec

    bay = [
        ("sf_bicycle_used", dict(direction="offer", title="Used folding bicycle", region=["US-CA"],
         tags=["bicycle", "used", "folding"], amount={"amount": "2499", "currency": "USD"})),
        ("sf_giveaway", dict(direction="offer", title="Free moving boxes, you pick up", region=["US-CA"],
         tags=["free", "goods"])),   # an offer with no amount: 2.2's giveaway case
        ("sf_swap", dict(direction="want", title="Swap: my keyboard for your mouse", region=["US-CA"],
         tags=["swap", "goods"])),   # a want with no amount: 2.2's swap case
        ("sf_looking_for_work", dict(direction="offer", title="Backend engineer available, Go", region=["US-CA"],
         tags=["job", "backend", "go"])),   # looking for work is an offer (2.2's direction rule)
        ("sf_hiring", dict(direction="want", title="Barista wanted, part time", region=["US-CA"],
         tags=["job", "barista", "parttime"])),   # hiring is a want
        ("sf_event", dict(direction="offer", title="Go meetup, Dec 12", region=["US-CA"], days=7,
         tags=["event", "go"])),
        ("sf_question", dict(direction="want", title="Who has shipped a bicycle overseas?", region=["US-CA"],
         tags=["question", "bicycle"])),
        ("sf_eur", dict(direction="offer", title="Vintage camera, ships to the EU", region=["US-CA"],
         tags=["goods", "used"], amount={"amount": "18000", "currency": "EUR"})),
        # a four-byte letter, in the title and as a tag of its own (Phoenician, U+10900 Alf):
        # bytes are computed on this vector, not assumed, by the test that reads it.
        ("sf_four_byte_letter", dict(direction="offer", title="Bicycle \U00010900\U00010901\U00010902 frame, size 54",
         region=["US-CA"], tags=["bicycle", "used", "\U00010900\U00010901\U00010902"])),
        # a place below the subdivision (near), and the world as a scope (§9.3)
        ("sf_with_place", dict(direction="offer", title="Used folding bicycle, Mission District", region=["US-CA"],
         near=["37.8,-122.4"], tags=["bicycle", "used", "folding"], amount={"amount": "44999", "currency": "USD"})),
        # a notice that serves a whole metro carries up to three places spread over it (San Rafael, Oakland, San Jose)
        ("sf_three_places", dict(direction="offer", title="Bicycle repair, I come to you", region=["US-CA"],
         near=["38.0,-122.5", "37.8,-122.3", "37.3,-121.9"], tags=["bicycle", "repair"])),
        ("sf_world", dict(direction="offer", title="Korean-English translation, per page", world=True,
         tags=["translation", "korean"], days=30)),
        ("sf_three_countries", dict(direction="offer", title="Vintage bicycle parts, shipped in North America",
         region=["US", "CA", "MX"], tags=["bicycle", "parts", "used"])),
    ]
    korea = [
        ("kr_bicycle_used", dict(direction="offer", title="중고자전거 팝니다", region=["KR-11"],
         tags=["bicycle", "used", "자전거"], amount={"amount": "480000", "currency": "KRW"})),
        ("kr_hiring", dict(direction="want", title="바리스타 구함, 파트타임", region=["KR-11"],
         tags=["job", "barista", "parttime"])),
        ("kr_busan_place", dict(direction="offer", title="중고자전거 팝니다, 해운대", region=["KR-26"], near=["35.1,129.0"],
         tags=["bicycle", "used", "자전거"], amount={"amount": "150000", "currency": "KRW"})),
    ]
    valid = {}
    for name, kwargs in bay:
        valid[name] = notice(_nid(name[-10:]), issuer=A, key=an, kid="sig-2", **kwargs)
    for name, kwargs in korea:
        valid[name] = notice(_nid(name[-10:]), issuer=B, key=b, kid="sig-1", **kwargs)

    # Refused: each breaks one MUST of §9.3 that only the Notice definition states (schema.problem
    # against "Notice", not the bare Record check, since §6 itself requires none of these for a payload).
    base = valid["sf_bicycle_used"]
    refused = {
        "no_exp": {**copy.deepcopy(base), "id": _nid("REFUSED01")},   # exp removed below
        "no_direction": copy.deepcopy(base),
        "bad_direction": copy.deepcopy(base),
        "empty_region": copy.deepcopy(base),
        "wrong_content_type": copy.deepcopy(base),
        "oversized_description": copy.deepcopy(base),
        "no_title": copy.deepcopy(base),
        "empty_title": copy.deepcopy(base),
        "no_scope": copy.deepcopy(base),
    }
    del refused["no_exp"]["exp"]
    del refused["no_direction"]["body"]["data"]["direction"]
    refused["bad_direction"]["body"]["data"] = {**refused["bad_direction"]["body"]["data"], "direction": "sell"}
    refused["empty_region"]["ext"] = {"index.v1": {**refused["empty_region"]["ext"]["index.v1"], "region": []}}
    refused["wrong_content_type"]["body"] = {**refused["wrong_content_type"]["body"], "content_type": "application/aep.listing+json"}
    refused["oversized_description"]["body"]["data"] = {**refused["oversized_description"]["body"]["data"], "description": "x" * 1001}
    del refused["no_title"]["summary"]   # the title is summary (Profiles §9.3's second slot), a MUST
    refused["empty_title"]["summary"] = ""
    del refused["no_scope"]["ext"]["index.v1"]["region"]   # a notice states its scope: up to three codes or the world

    # The 8 KiB margin (§9.3), computed on a signed notice with every member at its longest, in a four-byte letter
    # throughout: 16 distinct tags of 32 Phoenician letters each, a title of 280 and a description of
    # 1,000, 3 regions of the longest form (six characters), 3 places of the longest spelling, an amount. The test
    # asserts the byte count itself, so a change that grows a bound fails it loudly rather than silently.
    long_tags = [chr(0x10900 + i) * 32 for i in range(16)]   # 16 distinct Phoenician letters, each repeated to 32
    assert len({t for t in long_tags}) == 16, "the worst-case tags must be 16 distinct tags"
    worst_case = notice(_nid("WORSTCASE1"), issuer=A, key=an, kid="sig-2", direction="offer",
                        title="\U00010900" * 280, region=["FR-75C", "FR-IDF", "FR-ARA"], days=90,
                        near=["-89.9,-179.9", "-89.8,-179.9", "-89.7,-179.9"],
                        description="\U00010900" * 1000, amount={"amount": "999999999999999", "currency": "USD"},
                        tags=long_tags)
    worst_case_bytes = len(canon.canonical(worst_case))

    return {
        "note": "The notice (Profiles §9.3): valid examples (San Francisco first, Korea second), "
                "with a place (near) or the world as a scope among them; refused ones (each breaks one MUST of the "
                "Notice definition, checked against aep.schema.problem(rec, aep.schema.defs()['Notice']), "
                "never the bare Record check, which requires none of this); "
                "and the 8 KiB margin on a signed notice with every member at its longest, in four-byte letters "
                "throughout.",
        "valid": valid,
        "refused": refused,
        "worst_case": worst_case,
        "worst_case_bytes": worst_case_bytes,
        "query": {"note": "The query (§9.3): the forms each key takes and refuses; a corpus filed in this order at T0, "
                          "notices (San Francisco's first and Seoul's second), then a public Card and a room's listing, each "
                          "of the two with a place, each Record as it is published to the Index, its public Card by its "
                          "registration (§9.3); the list of filters, each with the ids an Index "
                          "answers after paging it to its end, newest first by first filing, the same at every page size; "
                          "filters refused, each for the key it names; and filings refused, each for the reason it names.",
                  "forms": QUERY_FORMS, **query_vectors(A, an, B, b, t0, alice_chain, bob_card)},
    }


# The corpus of the three sentences, of containment and of groups (§9.3): a notice at every place
# of both bases, San Francisco's first and Seoul's second, each with its place and its code; wide notices without a
# place (a state, a country, a Korean city), one scoped to the world; codes on two levels; the edge places
# (a state line inside a metro, a border, a southern latitude, 66 degrees N, the antimeridian, across a pole) and
# Kosovo. Tags in English with the Korean word beside them, so that groups find both bases. Each entry: (name, issuer
# "alice" or "bob", title, direction, codes or "world", place or None, tags, amount or None).
#
# What a change that took containment out would have to undo: the reference's Gateway._in_scope, its arms of the country and of the world; the Records scoped to the world
# (notices.json's valid "sf_world" and the corpus's "the world"); the refusals of "scope required" and "world stands
# alone" (notices.json's refused "no_scope", invalid.json's notices "scoped world with a place", "scoped world and a
# region" and "whose world is false"); and the list's cases whose answers change when _in_scope keeps neither arm (each
# has region; "a country with nothing of its own: the world" means nothing without them). Every answer is the
# reference's, so such a change edits these and regenerates the files. The conformance script holds no containment.
_USD, _KRW, _EUR = (lambda n: {"amount": n, "currency": "USD"}), (lambda n: {"amount": n, "currency": "KRW"}), (lambda n: {"amount": n, "currency": "EUR"})
QUERY_PLACES = {
    "San Francisco": ("Used folding bicycle", "offer", ["bicycle", "used", "folding"], _USD("44999")),
    "Oakland": ("Road bike, 56 cm", "offer", ["bike", "used"], _USD("30000")),
    "Berkeley": ("Bicycle wanted for commuting", "want", ["bicycle"], _USD("20000")),
    "San Rafael": ("Kids' bicycle, free", "offer", ["bicycle", "free"], None),
    "Walnut Creek": ("Barista, part time", "want", ["job", "barista", "parttime"], None),
    "Fremont": ("Electric bike, like new", "offer", ["bike", "electric"], _USD("145000")),
    "Palo Alto": ("Backend engineer available, Go", "offer", ["job", "backend", "go"], None),
    "Mountain View": ("Go meetup, Dec 12", "offer", ["event", "go"], None),
    "San Jose": ("Bicycle repair, I come to you", "offer", ["bicycle", "repair"], None),
    "Santa Cruz": ("Surfboard swap", "want", ["swap", "surfboard"], None),
    "Sacramento": ("Room for rent near downtown", "offer", ["rent", "room"], None),
    "Los Angeles": ("Used bicycle, Venice", "offer", ["bicycle", "used"], _USD("8550")),
    "Stockton": ("Math tutor wanted", "want", ["tutor", "math"], None),
    "The west of San Francisco": ("자전거 팝니다, Outer Sunset", "offer", ["bicycle", "used", "자전거"], None),
    "Seoul": ("중고자전거 팝니다", "offer", ["bicycle", "used", "자전거"], _KRW("480000")),
    "Gwangmyeong": ("접이식 자전거", "offer", ["bicycle", "folding", "자전거"], _KRW("150000")),
    "Seongnam": ("바리스타 구함, 파트타임", "want", ["job", "barista", "parttime"], None),
    "Incheon": ("Used road bike, Songdo", "offer", ["bike", "used"], _KRW("300000")),
    "Suwon": ("백엔드 개발자, Go", "offer", ["job", "backend", "go"], None),
    "Chuncheon": ("Go 모임, 12월 12일", "offer", ["event", "go"], None),
    "Jeonju": ("자전거 수리", "offer", ["bicycle", "repair", "자전거"], None),
    "Busan": ("중고자전거 팝니다, 해운대", "offer", ["bicycle", "used", "자전거"], _KRW("150000")),
    "Gimhae": ("자전거 구함", "want", ["bicycle", "자전거"], None),
    "Jeju": ("방 임대", "offer", ["rent", "room"], None),
}
QUERY_OTHERS = [
    ("California", "alice", "Moving help anywhere in California", "offer", ["US-CA"], None, ["moving", "help"], None),
    ("the United States", "alice", "Remote bookkeeping for US clients", "offer", ["US"], None, ["job", "remote", "bookkeeping"], None),
    ("Korea", "bob", "전국 택배, 자전거 부품", "offer", ["KR"], None, ["bicycle", "parts", "자전거"], None),
    ("Seoul, city-wide", "bob", "서울 어디든 자전거 배달", "offer", ["KR-11"], None, ["bicycle", "delivery"], None),
    ("the world", "alice", "Korean-English translation, per page", "offer", "world", None, ["translation", "korean"], None),
    ("Île-de-France", "alice", "Vélo d'occasion, Île-de-France", "offer", ["FR-IDF"], None, ["bicycle", "used"], _EUR("25000")),
    ("Paris", "alice", "Vélo, Paris", "offer", ["FR-75C"], None, ["bicycle"], None),
    ("Pristina", "alice", "Used bicycle, Pristina", "offer", ["XK"], "42.7,21.2", ["bicycle", "used"], None),
    ("Manhattan", "alice", "Bike storage, Manhattan", "offer", ["US-NY"], "40.8,-74.0", ["bike", "storage"], None),
    ("Jersey City", "alice", "Bicycle wanted, Jersey City", "want", ["US-NJ"], "40.7,-74.1", ["bicycle"], None),
    ("Basel", "alice", "Velo zu verkaufen, Basel", "offer", ["CH-BS"], "47.6,7.6", ["bicycle", "used"], None),
    ("Lörrach", "alice", "Fahrrad gesucht, Lörrach", "want", ["DE-BW"], "47.6,7.7", ["bicycle"], _EUR("25000")),
    ("Sydney", "alice", "Used bicycle, Sydney", "offer", ["AU-NSW"], "-33.9,151.2", ["bicycle", "used"], None),
    ("66 N, west", "alice", "Snow bike", "offer", ["FI-10"], "66.0,25.9", ["bike"], None),
    ("66 N, east", "alice", "Fat bike wanted", "want", ["FI-10"], "66.0,28.1", ["bike"], None),
    ("the antimeridian, west", "alice", "Fishing gear", "offer", ["KI"], "0.0,179.9", ["fishing"], None),
    ("the antimeridian, east", "alice", "Fishing gear wanted", "want", ["KI"], "0.0,-179.9", ["fishing"], None),
    ("the pole", "alice", "Sled", "offer", ["GL"], "89.9,0.0", ["sled"], None),
    ("across the pole", "alice", "Sled wanted", "want", ["GL"], "89.9,180.0", ["sled"], None),
    ("Kuwait", "alice", "Vintage watch", "offer", ["KW"], None, ["watch", "used"], {"amount": "25500", "currency": "KWD"}),
    # a country's code and a place on one Record, in each base: a search of a subdivision by its region alone finds it by
    # containment (sentence 1), and beside near it is answered by its distance alone, beside a subdivision or its country
    ("the United States, at Oakland", "alice", "Cargo bike, Oakland", "offer", ["US"], "37.8,-122.3", ["bike", "cargo"], None),
    ("Korea, at Busan", "bob", "카고 자전거, 부산", "offer", ["KR"], "35.1,129.0", ["bike", "cargo", "자전거"], None),
]
SF, SEOUL, BUSAN, SANJOSE = "37.8,-122.4", "37.6,127.0", "35.1,129.0", "37.3,-121.9"
_BIG = "bicycle|bike|cycle|자전거 used|중고 folding bicycle"   # 4 groups, 8 tags (§9.3)
# The list: each filter answered after paging to its end, newest first (§9.3). A case names what it shows.
QUERY_LIST = [
    ("the Bay Area: near alone, 20 km from San Francisco", {"near": SF, "km": "20"}),
    ("near with region, km left out (20): the wide notices without a place come with it", {"near": SF, "region": "US-CA"}),
    ("50 km", {"near": SF, "km": "50", "region": "US-CA"}),
    ("90 km", {"near": SF, "km": "90", "region": "US-CA"}),
    ("the Bay Area as a named area, near alone", {"near": "37.8,-122.3", "km": "90"}),
    ("the region alone, places included (Los Angeles beside San Francisco)", {"region": "US-CA"}),
    ("the country, US", {"region": "US"}),
    ("from the second home, San Jose, 50 km", {"near": SANJOSE, "km": "50"}),
    ("Korea: near alone, 20 km from Seoul, across KR-11 and KR-41", {"near": SEOUL, "km": "20"}),
    ("near with region KR-11", {"near": SEOUL, "region": "KR-11"}),
    ("50 km, Incheon (KR-28) found by its distance beside region KR-11", {"near": SEOUL, "km": "50", "region": "KR-11"}),
    ("90 km, Chuncheon (KR-42)", {"near": SEOUL, "km": "90", "region": "KR-11"}),
    ("the capital area as a named area, near alone", {"near": "37.5,127.0", "km": "50"}),
    ("KR-11 alone answers Seoul's, not its neighbours'", {"region": "KR-11"}),
    ("the country, KR", {"region": "KR"}),
    ("from Busan (KR-26), Gimhae (KR-48) over the code's edge", {"near": BUSAN, "region": "KR-26"}),
    ("a state line inside a metro: Jersey City (US-NJ) from Manhattan with US-NY", {"near": "40.8,-74.0", "region": "US-NY"}),
    ("a border: Lörrach (DE-BW) from Basel with CH-BS", {"near": "47.6,7.6", "region": "CH-BS"}),
    ("a southern latitude", {"near": "-33.9,151.2"}),
    ("66 N: 99.5 km east to west, inside 100", {"near": "66.0,25.9", "km": "100"}),
    ("the antimeridian: 22.2 km", {"near": "0.0,179.9", "km": "25"}),
    ("across the pole: 22.2 km", {"near": "89.9,0.0", "km": "25"}),
    ("codes on two levels: FR-75C does not find FR-IDF's", {"region": "FR-75C"}),
    ("codes on two levels: FR-IDF does not find FR-75C's", {"region": "FR-IDF"}),
    ("codes on two levels: the country finds both", {"region": "FR"}),
    ("XK is a code of the file", {"region": "XK"}),
    ("KR-42 is a code of the file", {"region": "KR-42"}),
    ("KR-45 is a code of the file", {"region": "KR-45"}),
    ("a country with nothing of its own: the world", {"region": "JP"}),
    ("no filter: everything", {}),
    ("a group across languages, without a place, finds both bases", {"tag": "bicycle|bike|자전거"}),
    ("two groups", {"tag": "bicycle|bike|자전거 used|중고"}),
    ("the same groups written in another order answer the same", {"tag": "중고|used 자전거|bike|bicycle"}),
    ("with near, the Bay Area's only", {"tag": "bicycle|bike|자전거", "near": SF, "km": "50"}),
    ("with near, Korea's only", {"tag": "bicycle|bike|자전거", "near": SEOUL, "km": "50"}),
    ("a group of two and a tag", {"tag": "job|event go"}),
    ("a tag and a group of two", {"tag": "job barista|backend"}),
    ("one group of three", {"tag": "rent|swap|tutor"}),
    ("the largest filter: 4 groups, 8 tags", {"tag": _BIG}),
    ("groups and direction", {"tag": "bicycle|bike|자전거", "direction": "want"}),
    ("direction alone", {"direction": "want"}),
    ("a price in USD with cents (449.99 is 44999)", {"currency": "USD", "price_max": "45000"}),
    ("one cent under", {"currency": "USD", "price_max": "44998"}),
    ("exactly that price", {"currency": "USD", "price_min": "44999", "price_max": "44999"}),
    ("KRW, no minor unit", {"currency": "KRW"}),
    ("EUR", {"currency": "EUR"}),
    ("a currency of three decimals", {"currency": "KWD", "price_min": "25500"}),
    ("a filter in one currency never finds the other base's notice", {"currency": "KRW", "near": SF, "km": "100"}),
    ("the region alone answers by scope, places included", {"region": "US-CA", "tag": "used|중고"}),
    ("a content type and a tag", {"content_type": NOTICE_CT, "tag": "event"}),
    ("near beside a country's code: San Francisco's places by their distance, the US's and the world's Records without a "
     "place by their scope, never Los Angeles", {"near": SF, "region": "US"}),
    ("near beside a country's code, from San Jose: the Card at Berkeley is too far, whatever its scope", {"near": SANJOSE, "region": "US"}),
    ("near beside a country's code, Korea: Seoul's places by their distance, Korea's and the world's Records without a "
     "place by their scope, never Busan's", {"near": SEOUL, "region": "KR"}),
    ("near beside a country's code, from Busan: the room's listing at Seoul is too far, whatever its scope", {"near": BUSAN, "region": "KR"}),
    ("a group that a Card matches by its capability's tag", {"tag": "repair|수리"}),
    ("direction alone, offer: a Record without a direction of its own is found by either", {"direction": "offer"}),
    ("a direct issuer's notice is found by its tag, and its Card, which carries the same tag, is not", {"tag": "lantern"}),
    ("a direct issuer's region: its notice and the world's, never its Card", {"region": "DE-BE"}),
]
# Refused filters: each breaks one rule, of the key it names; without that key the filter is taken.
QUERY_REFUSED = [
    ({"near": "37.85,-122.4"}, "near", "invalid_request", "a place finer than one decimal; the words do not repeat it"),
    ({"near": "-0.0,10.0"}, "near", "invalid_request", "one place has one spelling: 0.0, never -0.0"),
    ({"near": "37.8,-122.4 37.7,-122.4"}, "near", "invalid_request", "a query names one place"),
    ({"near": SF, "km": "19"}, "km", "invalid_request", "km is 20 to 100: a search below 20 km is not offered"),
    ({"near": SF, "km": "101"}, "km", "invalid_request", "km is 20 to 100"),
    ({"near": SF, "km": "20.0"}, "km", "invalid_request", "km is a whole number"),
    ({"km": "50"}, "km", "invalid_request", "km goes with near"),
    ({"tag": "bicycle used folding job barista parttime"}, "tag", "invalid_request", "six groups"),
    ({"tag": "a|b|c|d|e|f"}, "tag", "invalid_request", "six tags in a group"),
    ({"tag": "bicycle|bike|cycle|자전거|velo used|중고|secondhand|preowned|old folding red city"}, "tag", "invalid_request", "thirteen tags"),
    ({"tag": "bike||bicycle"}, "tag", "invalid_request", "an empty tag beside a |"),
    ({"region": "US-SF"}, "region", "invalid_request", "not a code of the regions file"),
    ({"region": "KR-51"}, "region", "invalid_request", "not a code of the regions file"),
    ({"region": "KR-52"}, "region", "invalid_request", "not a code of the regions file"),
    ({"region": "ZZ-999"}, "region", "invalid_request", "not a code of the regions file"),
    ({"region": "IC"}, "region", "invalid_request", "a code CLDR marks regular with no numeric code, so not a country of the file"),
    ({"region": "FR-CP"}, "region", "invalid_request", "withdrawn, and the code CLDR names instead is not in the file"),
    ({"region": "FR-75"}, "region", "invalid_request", "withdrawn, and CLDR names no code to write instead"),
    ({"region": "US-VI"}, "region", "invalid_request", "withdrawn; the words name VI, the code to write instead"),
    ({"direction": "sell"}, "direction", "invalid_request", "offer or want"),
    ({"reach": "exact"}, "reach", "unsupported", "reach is not registered: no filter answers only one code's"),
    ({"cell": "9q8yy"}, "cell", "unsupported", "cell is not registered: a place is near"),
]


def query_vectors(A: str, an: SigningKey, B: str, b: SigningKey, t0: int, alice_chain: list, bob_card: dict) -> dict:
    """notices.json's query (§9.3): the corpus filed in order, the list of filters with what an Index answers
    after paging each to its end, the refused filters and the refused filings. The answers are what the reference's
    Index answers at t0 with a page of 100; check_vectors.py pages each again at several page sizes, and
    Dunia's implementation's tests compute each by brute force from its own core functions."""
    from aep.gateway import Gateway, Problem
    from aep.record import verify_record
    keys = {"alice": (A, an, "sig-2"), "bob": (B, b, "sig-1")}
    places = {p["name"]: p for p in BAY_AREA_PLACES + KOREA_PLACES}
    entries = []
    order = ["San Francisco", "Seoul"] + [p["name"] for p in BAY_AREA_PLACES[1:]] + [p["name"] for p in KOREA_PLACES[1:]]
    for name in order:
        title, direction, tags, amount = QUERY_PLACES[name]
        entries.append((name, "alice" if places[name]["region"].startswith("US") else "bob", title, direction,
                        [places[name]["region"]], places[name]["point"], tags, amount))
    entries += QUERY_OTHERS
    corpus = []
    for i, (name, who, title, direction, scope, place, tags, amount) in enumerate(entries):
        issuer, key, kid = keys[who]
        data = {"direction": direction, **({"amount": amount} if amount else {})}
        block = {"tags": tags, **({"world": True} if scope == "world" else {"region": scope}), **({"near": [place]} if place else {})}
        rec = new_record(issuer, "payload", {"content_type": NOTICE_CT, "data": data}, ttl=14 * 86400, summary=title,
                         ext={"index.v1": block}, rid=_nid(f"Q{i:02d}"), iat=t0)
        corpus.append(sign_record(rec, issuer, kid, key, signed_at=t0))
    # Records of two other types, each with a place, since the keys and the three sentences hold for Records of every
    # type: a public Card, found by its block and by its capability's tag, and a room's listing. Neither has a direction
    # of its own, so either direction finds it. Each Record as it is published to the Index, its public Card by its
    # registration (Profiles 9.3), which a Gateway takes within 300 s of the version's `iat` (Core §9.1): signed at T0.
    card = make_card(SigningKey.from_seed(SEEDS["corpus_card_sig"]), endpoints=copy.deepcopy(bob_card["body"]["endpoints"]),
                     policy={"visibility": "public", "contact": "open"}, profiles=["discovery.v1"], iat=t0,
                     capabilities=[{"name": "com.example.repair", "description": "Bicycle repair at your door", "tags": ["repair"]}],
                     rid=_nid("QCARD"), ext={"index.v1": {"region": ["US-CA"], "near": ["37.9,-122.3"]}})
    room = new_record(B, "payload", {"content_type": ROOM_LISTING_CT, "data": {
                          "ctx": f"{B}/{IDS['room']}@1", "read": "public", "write": "members", "join": "open", "about": "Weekend rides from Seoul"}},
                      ttl=14 * 86400, summary="Seoul cyclists", ext={"index.v1": {"tags": ["bicycle", "자전거"], "region": ["KR-11"], "near": [SEOUL]}},
                      rid=_nid("QROOM"), iat=t0)
    corpus += [card, sign_record(room, B, "sig-1", b, signed_at=t0)]
    # Core 9.1, Profiles 9.3: an issuer whose Card says `direct`, and its notice. The Card carries the notice's
    # tag and region, so that the one filter that finds the notice would find the Card too if a `direct` Card were filed.
    dk = SigningKey.from_seed(SEEDS["corpus_direct_sig"])
    direct = make_card(dk, endpoints=copy.deepcopy(bob_card["body"]["endpoints"]), policy={"visibility": "direct", "contact": "open"},
                       iat=t0, rid=_nid("QDCARD"), ext={"index.v1": {"tags": ["lantern"], "region": ["DE-BE"]}})
    quiet = new_record(direct["issuer"], "payload", {"content_type": NOTICE_CT, "data": {"direction": "offer"}}, ttl=14 * 86400,
                       summary="Paper lantern, handmade", ext={"index.v1": {"tags": ["lantern"], "region": ["DE-BE"]}}, rid=_nid("QDIRECT"), iat=t0)
    corpus += [direct, sign_record(quiet, direct["issuer"], "sig-1", dk, signed_at=t0)]
    index = Gateway("https://index.example", "index.agent", seed=bytes([0x51] * 32))
    index.learn_chain(copy.deepcopy(alice_chain), now=t0)
    index.learn_chain([copy.deepcopy(bob_card)], now=t0)
    for rec in corpus:
        if rec["type"] == "agent_card":
            index.learn_chain([copy.deepcopy(rec)], now=t0)
            continue
        verify_record(copy.deepcopy(rec), index.keys, now=t0)
        index.index_record(copy.deepcopy(rec), now=t0)

    def answer(flt: dict) -> list:
        ids, cursor = [], None
        while True:
            page = index.query({"filter": flt, "limit": 100, **({"cursor": cursor} if cursor else {})}, now=t0)
            ids += [it["record"]["id"] for it in page["items"]]
            cursor = page.get("next_cursor")
            if not cursor:
                return ids
    points = [p for rec in corpus for p in rec["ext"]["index.v1"].get("near", [])]
    answers = []
    for case, flt in QUERY_LIST:
        if "near" in flt:   # within 10 m of km either answer conforms: no such pair may stand in a vector
            km = int(flt.get("km", "20"))
            assert all(abs(distance_km(flt["near"], p) - km) > 0.01 for p in points), case
        answers.append({"case": case, "filter": flt, "answer": answer(flt)})
    refused = []
    for flt, key, error, why in QUERY_REFUSED:
        try:
            index.query({"filter": flt}, now=t0)
            raise AssertionError(f"not refused: {flt}")
        except Problem as e:
            assert e.code == error, (flt, e.code)
            refused.append({"filter": flt, "key": key, "error": error, "why": why,
                            **({"detail_names": "VI"} if flt.get("region") == "US-VI" else {})})
    # Filings an Index refuses (§9.3), each for the reason it names: a region the regions file does not hold, a life
    # longer than the Index's (here the standard's ceiling, 90 days), more than 8 KiB signed, not a notice at all.
    base = corpus[0]

    def variant(rid: str, **change) -> dict:
        rec = copy.deepcopy(base)
        rec["id"], rec["sigs"] = _nid(rid), []
        for field, value in change.items():
            if field == "region":
                rec["ext"]["index.v1"] = {**rec["ext"]["index.v1"], "region": value}
            elif field == "days":
                rec["exp"] = rfc3339(t0 + value * 86400)
            elif field == "data":
                rec["body"]["data"] = value
            else:
                rec[field] = value
        return sign_record(rec, A, "sig-2", an, signed_at=t0)
    filing = [{"name": f"a notice in {code}", "record": variant(f"F{code.replace('-', '')}", region=[code]), "error": "invalid_request",
               "why": "region", "code": code, **({"detail_names": "VI"} if code == "US-VI" else {})}
              for code in ("US-SF", "KR-51", "KR-52", "ZZ-999", "IC", "FR-CP", "FR-75", "US-VI")]
    filing.append({"name": "a notice that lives 91 days", "record": variant("FLIFE", days=91), "error": "invalid_request", "why": "life"})
    big = variant("FBIG", summary="\U00010900" * 280,
                  data={"direction": "offer", "description": "\U00010900" * 1000}, attached=[copy.deepcopy(bob_card)])
    big["ext"]["index.v1"]["tags"] = [chr(0x10900 + i) * 32 for i in range(16)]
    big["sigs"] = []
    sign_record(big, A, "sig-2", an, signed_at=t0)
    assert len(canon.canonical(big)) > 8192
    filing.append({"name": "a notice over 8 KiB, signed (only its frame can make it so: here attached[])", "record": big,
                   "error": "payload_too_large", "why": "size"})
    filing.append({"name": "a notice with no direction", "record": variant("FNODIR", data={"title": "Used folding bicycle"}),
                   "error": "invalid_request", "why": "notice"})
    for case in filing:
        try:
            verify_record(copy.deepcopy(case["record"]), index.keys, now=t0)
            index.index_record(copy.deepcopy(case["record"]), now=t0)
            raise AssertionError(f"filed: {case['name']}")
        except Problem as e:
            assert e.code == case["error"], (case["name"], e.code)
    return {"corpus": corpus, "answers": answers, "refused": refused, "filing": filing}


def dump(out_dir: str, name: str, obj) -> None:
    with open(os.path.join(out_dir, name), "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "..", "vectors"))
