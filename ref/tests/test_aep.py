# SPDX-License-Identifier: Apache-2.0
"""Conformance-style tests for the reference implementation (AEP §20, L0 and L1 rows, plus adversarial inputs).

Run from ref/:  python -m unittest -v tests.test_aep
"""
from __future__ import annotations

import copy
import io
import itertools
import json
import os
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aep import canon, crypto, envelope as envmod, request as reqmod, schema  # noqa: E402
from aep.client import Agent, ClientError, _http  # noqa: E402
from aep.crypto import EncKey, SigningKey, sha256  # noqa: E402
from aep.delegation import authorize, narrower, record_digest  # noqa: E402
from aep.gateway import GATEWAYS_CT, GW_KID, MAX_ANSWER, Gateway, Mailbox, Problem, _int, _read_json  # noqa: E402
from aep.ids import actor_id, check_id, parse_actor_id  # noqa: E402
from aep.envelope import envelope_digest  # noqa: E402
from aep.record import (KeyBook, RecordError, card_digest, chain_supersedes, check_handle, check_interfaces_block,  # noqa: E402
                        check_shape, digest_bytes, is_scope, env_ref, is_key_event, key_events, key_ref,
                        keys_keep_their_kids, make_card, merge_sigs, message_payload, new_record, now_ts, parse_ref,
                        parse_revocation_subject, parse_ts, primary_key, record_sig_input, recovery_fork, rfc3339,
                        same_step, same_v_fork, sign_record, signed_by, verify_card_chain, verify_context_step,
                        verify_record)


def free_ports(n: int) -> list[int]:
    """Ports the system has free now, each bound to port 0 and read back, all at once so that they differ, then
    released for a Gateway to bind: two runs of this suite on one machine do not meet."""
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


PORT1, PORT2, PORT3 = free_ports(3)
URL1, URL2, URL3 = (f"http://127.0.0.1:{p}" for p in (PORT1, PORT2, PORT3))


def H(key) -> str:
    return canon.b64u(sha256(key.pub))


def K(i: int) -> SigningKey:
    return SigningKey.from_seed(bytes([i] * 32))


def resign(card: dict, key: SigningKey, kid: str, signed_at: int) -> dict:
    card["sigs"] = []
    return sign_record(card, card["issuer"], kid, key, signed_at=signed_at)


def random_label() -> str:
    """The first label of a handle that nobody chose."""
    return "t" + os.urandom(5).hex()


GW_X = actor_id(K(200).pub, "gateway")      # placeholder Gateway IDs that parse (base58, 32-byte keys)
GW_EVIL = actor_id(K(201).pub, "gateway")


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gw1 = Gateway(URL1, "one.agent", peers=[URL2], local_endpoints=True)
        cls.gw2 = Gateway(URL2, "two.agent", peers=[URL1], local_endpoints=True)
        cls.gw3 = Gateway(URL3, "three.agent", peers=[URL1, URL2], local_endpoints=True)
        for gw in (cls.gw1, cls.gw2, cls.gw3):
            cls.addClassCleanup(gw.close)   # cleanups run also when a later serve() of setUpClass raises
        cls.srv1 = cls.gw1.serve("127.0.0.1", PORT1)
        cls.srv2 = cls.gw2.serve("127.0.0.1", PORT2)
        cls.srv3 = cls.gw3.serve("127.0.0.1", PORT3)


class TestIdentity(unittest.TestCase):
    def test_1_id_and_chain(self):
        """§20 test 1: ID ↔ inception key; rotation only to the committed key; a fork settled only by a recovery version."""
        k1, k2, k3, k4, k5, rk, rk2 = K(1), K(2), K(3), K(4), K(5), K(9), K(10)
        aid = actor_id(k1.pub)
        self.assertTrue(aid.startswith("agent:z6Mk"))          # did:key compatible: varint(0xed) = ed 01
        self.assertEqual(parse_actor_id(aid)[2], k1.pub)
        t = now_ts()
        c1 = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(rk), iat=t - 30)
        c2 = make_card(k2, kid="sig-2", next_key_hash=H(k3), prev=c1, iat=t - 20)      # rotation to the committed key
        self.assertEqual(verify_card_chain([c1, c2])["v"], 2)
        self.assertEqual(c2["body"]["recovery_key_hash"], H(rk))                       # inherited, unchanged
        bad = make_card(k3, kid="sig-3", next_key_hash=H(k4), prev=c1, iat=t - 20)     # not committed by c1
        with self.assertRaises(RecordError):
            verify_card_chain([c1, bad])
        # every version above v1 carries prev (F.1), across a gap as well
        gap = copy.deepcopy(c1)
        gap["v"], gap["sigs"] = 3, []
        sign_record(gap, gap["issuer"], "sig-1", k1, signed_at=t - 30)
        with self.assertRaises(RecordError):
            verify_card_chain([c1, gap])
        # an enc key of the reserved X-Wing suite has X-Wing's public key length (1,216 bytes), and a Card
        # that lists one beside its X25519 key is taken (§11.2); a sender seals to the key of a suite it
        # implements, even when the X-Wing key is the later one (Profiles §11.4)
        wide = make_card(k1, enc=EncKey.from_seed(bytes([38] * 32)), next_key_hash=H(k2), recovery_key_hash=H(rk), iat=t - 30)
        wide["body"]["keys"].append({"kid": "enc-x", "purpose": "enc", "alg": "hpke-xwing-sha256-chacha20", "pub": canon.b64u(bytes(1216)),
                                     "valid_from": rfc3339(t - 5)})
        wide["sigs"] = []
        sign_record(wide, wide["issuer"], "sig-1", k1, signed_at=t - 30)
        self.assertEqual(verify_card_chain([wide])["v"], 1)
        book = KeyBook()
        book.add_card(wide)
        self.assertEqual(book.enc_key(wide["issuer"])["alg"], "hpke-x25519-sha256-chacha20")
        # a fork at v2: two rotations signed by the committed key k2 that name different next keys, so k2 is in
        # two hands (the same next key twice would be one rotation told twice, test_1d)
        c2b = make_card(k2, kid="sig-2", next_key_hash=H(k5), prev=c1, iat=t - 19,
                        endpoints=[{"kind": "relay", "gateway": GW_X, "url": "https://x/v1"}])
        self.assertNotEqual(card_digest(c2), card_digest(c2b))
        # the recovery version (§4.1): base = a key event (v1), recovery key as purpose recovery, two issuer
        # signatures, fresh primary key, next_key_hash and recovery_key_hash, v = the base's v + 1 whatever the
        # branches it voids carry
        rec = make_card(k4, kid="sig-4", next_key_hash=H(k3), recovery_key_hash=H(rk2), prev=c1, iat=t,
                        recovery=(rk, "recovery-1"))
        self.assertEqual(rec["v"], 2)
        self.assertEqual(sorted(k["purpose"] for k in rec["body"]["keys"]), ["recovery", "sig"])
        self.assertEqual(sorted(s["kid"] for s in rec["sigs"]), ["recovery-1", "sig-4"])
        self.assertEqual(verify_card_chain([c1, rec])["v"], 2)
        with self.assertRaises(RecordError):               # the stolen current key cannot play recovery
            verify_card_chain([c1, make_card(k2, kid="sig-2", next_key_hash=H(k3), recovery_key_hash=H(rk2), prev=c1, iat=t,
                                             recovery=(k2, "recovery-1"))])
        with self.assertRaises(ValueError):                # a recovery version must rotate the recovery key
            make_card(k4, kid="sig-4", next_key_hash=H(k3), recovery_key_hash=H(rk), prev=c1, iat=t, recovery=(rk, "recovery-1"))
        with self.assertRaises(RecordError):               # and sits at v+1 of its base, nowhere else
            far = copy.deepcopy(rec)
            far["v"] = 9
            far["sigs"] = []
            sign_record(far, far["issuer"], "sig-4", k4, signed_at=t)
            sign_record(far, far["issuer"], "recovery-1", rk, signed_at=t)
            verify_card_chain([c1, far])
        only_recovery = copy.deepcopy(rec)                  # the new active key must also sign
        only_recovery["sigs"] = [s for s in only_recovery["sigs"] if s["kid"] == "recovery-1"]
        with self.assertRaises(RecordError):
            verify_card_chain([c1, only_recovery])
        # at a Directory: the fork freezes the Actor at v1; only the recovery version moves it
        gw = Gateway("http://127.0.0.1:1", "x.agent")
        gw.learn_chain([c1, c2])
        with self.assertRaises(Problem):
            gw.learn_chain([c2b])
        self.assertEqual(gw.resolve_local(c1["issuer"])["card"]["v"], 1)
        self.assertIn("conflict", gw.resolve_local(c1["issuer"]))
        with self.assertRaises(Problem):                   # the stolen current key cannot extend a forked chain
            gw.learn_chain([make_card(k2, kid="sig-2", prev=c2, iat=t)])
        self.assertEqual(gw.learn_chain([rec])["v"], 2)     # the recovery sits at the forked v and settles it
        self.assertEqual(gw.resolve_local(c1["issuer"])["card"]["v"], 2)
        self.assertNotIn("conflict", gw.resolve_local(c1["issuer"]))
        self.assertEqual([c["v"] for c in gw.chains[c1["issuer"]]], [1, 2])
        # the content digest excludes sigs: re-signing the same content does not change prev
        again = copy.deepcopy(c1)
        sign_record(again, c1["issuer"], "sig-1", k1, signed_at=t - 29)
        self.assertEqual(card_digest(again), card_digest(c1))

    def test_1a_commitments_change_only_by_rotating_or_recovering(self):
        """§4.1: a stolen current key can neither replace recovery_key_hash nor re-commit next_key_hash."""
        k1, k2, kx, rk, rk_evil = K(11), K(12), K(13), K(14), K(15)
        t = now_ts()
        c1 = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(rk), iat=t - 100)
        with self.assertRaises(ValueError):                # the builder refuses it
            make_card(k1, recovery_key_hash=H(rk_evil), prev=c1, iat=t - 50)
        swapped = make_card(k1, prev=c1, iat=t - 50)        # ordinary version, then tampered and re-signed by k1
        swapped["body"]["recovery_key_hash"] = H(rk_evil)
        resign(swapped, k1, "sig-1", t - 50)
        with self.assertRaises(RecordError) as cm:
            verify_card_chain([c1, swapped])
        self.assertIn("recovery_key_hash", cm.exception.detail)
        recommit = make_card(k1, prev=c1, iat=t - 50)
        recommit["body"]["keys"][0]["next_key_hash"] = H(kx)
        resign(recommit, k1, "sig-1", t - 50)
        with self.assertRaises(RecordError) as cm:
            verify_card_chain([c1, recommit])
        self.assertIn("next_key_hash", cm.exception.detail)
        # an L0 Card may add the hashes once (growing up), but not change them afterwards
        l0 = make_card(k1, iat=t - 100)
        grown = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(rk), prev=l0, iat=t - 50)
        self.assertEqual(verify_card_chain([l0, grown])["v"], 2)
        # a Directory applies a recovery version over a held key-event base even without an observed fork
        gw = Gateway("http://127.0.0.1:1", "x.agent")
        c2 = make_card(k2, kid="sig-2", next_key_hash=H(kx), prev=c1, iat=t - 40)          # honest rotation to k2
        atk = make_card(k2, kid="sig-2", prev=c2, iat=t - 30,                               # attacker holds k2 now
                        endpoints=[{"kind": "relay", "gateway": GW_EVIL, "url": "https://evil/v1"}])
        gw.learn_chain([c1, c2, atk])
        self.assertEqual(gw.resolve_local(c1["issuer"])["card"]["v"], 3)
        k5, k6, rk3 = K(16), K(17), K(18)
        rec = make_card(k5, kid="sig-5", next_key_hash=H(k6), recovery_key_hash=H(rk3), prev=c2, iat=t,
                        recovery=(rk, "recovery-1"))                                       # base = the rotation c2
        self.assertEqual(gw.learn_chain([rec])["v"], 3)                                     # v3 = base v2 + 1
        self.assertEqual([c["v"] for c in gw.chains[c1["issuer"]]], [1, 2, 3])               # atk (also v3) discarded
        # the liveness case: a Directory that only ever saw the thief's branch, however high its v, applies the
        # owner's recovery, whose v is lower. Here the owner distrusts the rotation c2 too and recovers over c1
        back = make_card(K(19), kid="sig-6", next_key_hash=H(k6), recovery_key_hash=H(K(20)), prev=c1, iat=t,
                         recovery=(rk, "recovery-1"))
        gw_late = Gateway("http://127.0.0.1:1", "x.agent")
        branch = [c1, c2]
        for i in range(3, 9):
            branch.append(make_card(k2, kid="sig-2", prev=branch[-1], iat=t - 40 + i,
                                    endpoints=[{"kind": "relay", "gateway": GW_EVIL, "url": "https://evil/v1"}]))
        gw_late.learn_chain(branch)
        self.assertEqual(gw_late.resolve_local(c1["issuer"])["card"]["v"], 8)
        self.assertEqual(gw_late.learn_chain([back])["v"], 2)                              # v2 beats v8: authority, not number
        self.assertEqual([c["v"] for c in gw_late.chains[c1["issuer"]]], [1, 2])
        self.assertEqual(gw_late.learn_chain([back])["v"], 2)                              # a repeat is a no-op
        # the attacker cannot continue on either Directory: a competitor to the recovery version at its v is invalid,
        # and a higher v keeps a primary key the recovery version retired
        for d, current in ((gw, 3), (gw_late, 2)):
            with self.assertRaises(Problem):
                d.learn_chain([make_card(k2, kid="sig-2", prev=atk, iat=t)])
            above = make_card(k2, kid="sig-2", prev=atk, iat=t)
            above["v"] = 11
            resign(above, k2, "sig-2", t)
            with self.assertRaises(Problem):
                d.learn_chain([above])
            self.assertEqual(d.resolve_local(c1["issuer"])["card"]["v"], current)
        # a recovery key signs ONE recovery (§4.1). gw holds rec, which rk signed over c2; gw_late holds back, which
        # rk signed over c1. Each now sees the other one: the recovery key is in two hands, whatever base the two name
        # and whichever came first. That is a fork of the recovery key, recorded like any fork at the lower v, and
        # nothing settles it: the Actor is dead and its ID retired. (A recovery over the earlier base taking the place of
        # the other one would let a recovery key that had been used still take the Actor.)
        for d, other in ((gw, back), (gw_late, rec)):          # gw_late no longer holds rec's base: back voided it
            with self.assertRaises(Problem) as cm:
                d.learn_chain([other])
            self.assertEqual(cm.exception.code, "conflict")
            res = d.resolve_local(c1["issuer"])
            self.assertEqual((res["card"]["v"], res["conflict"]["v"]), (1, 2))
            self.assertEqual({card_digest(x) for x in res["conflict"]["versions"]}, {card_digest(rec), card_digest(back)})
        third = make_card(K(23), kid="sig-8", next_key_hash=H(k6), recovery_key_hash=H(K(24)), prev=c1, iat=t,
                          recovery=(rk, "recovery-1"))
        for d in (gw, gw_late):
            with self.assertRaises(Problem):                                               # no third try either
                d.learn_chain([third])
            with self.assertRaises(Problem):                                               # nor the first chain, whole
                d.learn_chain([c1, c2, rec])
            self.assertEqual(d.resolve_local(c1["issuer"])["card"]["v"], 1)
        # §4.1: a version competing at the same v but signed by a *retired* key is invalid, never a fork
        gw2 = Gateway("http://127.0.0.1:1", "y.agent")
        c2h = make_card(k2, kid="sig-2", next_key_hash=H(kx), prev=c1, iat=t - 40)     # honest rotation to k2
        gw2.learn_chain([c1, c2h])
        stale = make_card(k1, prev=c1, iat=t - 35, endpoints=[{"kind": "relay", "gateway": GW_EVIL, "url": "https://evil/v1"}])
        with self.assertRaises(Problem) as cm:                                           # k1 was retired by c2h
            gw2.learn_chain([stale])
        self.assertEqual(cm.exception.code, "unauthorized")
        self.assertNotIn(c1["issuer"], gw2.forks)                                       # not frozen
        self.assertEqual(gw2.resolve_local(c1["issuer"])["card"]["v"], 2)
        # …and in the other arrival order: a Directory that learned the stale-key version first is corrected by the
        # rotation to the committed key, which supersedes it and everything that descended from it
        gw3 = Gateway("http://127.0.0.1:1", "z.agent")
        gw3.learn_chain([c1, stale])
        stale2 = make_card(k1, prev=stale, iat=t - 34)
        gw3.learn_chain([stale2])
        self.assertEqual(gw3.resolve_local(c1["issuer"])["card"]["v"], 3)
        self.assertEqual(gw3.learn_chain([c2h])["v"], 2)                                # the honest rotation wins
        self.assertEqual([c["v"] for c in gw3.chains[c1["issuer"]]], [1, 2])
        self.assertNotIn(c1["issuer"], gw3.forks)
        with self.assertRaises(Problem):                                                 # the stale branch cannot return
            gw3.learn_chain([stale2])
        # a thief of the pre-committed next key cannot evict a recovery version at the same v
        gw4 = Gateway("http://127.0.0.1:1", "w.agent")
        gw4.learn_chain([c1, c2])                                                       # c2: honest rotation to k2 (test setup above)
        rec_v = make_card(K(27), kid="sig-7", next_key_hash=H(K(28)), recovery_key_hash=H(K(29)), prev=c2, iat=t,
                          recovery=(rk, "recovery-1"))
        self.assertEqual(gw4.learn_chain([rec_v])["v"], 3)
        evict = make_card(kx, kid="sig-x", next_key_hash=H(K(30)), prev=c2, iat=t)       # rotation to c2's committed kx, v3 …
        with self.assertRaises(Problem) as cm:                                           # … competes with the recovery version
            gw4.learn_chain([evict])
        self.assertEqual(cm.exception.code, "unauthorized")
        self.assertEqual(gw4.resolve_local(c1["issuer"])["card"]["v"], 3)

    def test_1d_only_a_valid_successor_can_fork(self):
        """§4.1, §18.1: a same-v Card that does not verify as a successor is invalid and never freezes the Actor."""
        k1, k2, rk = K(41), K(42), K(43)
        t = now_ts()
        c1 = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(rk), iat=t - 100)
        c2 = make_card(k1, prev=c1, iat=t - 50)
        gw = Gateway("http://127.0.0.1:1", "x.agent")
        gw.learn_chain([c1, c2])
        forged = copy.deepcopy(c2)                                   # same v, edited content, signature left as copied
        forged["body"]["endpoints"] = [{"kind": "relay", "gateway": GW_EVIL, "url": "https://evil/v1"}]
        with self.assertRaises(Problem) as cm:
            gw.learn_chain([forged])
        self.assertEqual(cm.exception.code, "unauthorized")
        self.assertNotIn(c1["issuer"], gw.forks)                      # nothing happened to the Actor
        self.assertEqual(gw.learn_chain([make_card(k1, prev=c2, iat=t - 10)])["v"], 3)
        # two ordinary v4 under k1 name the same keys: one step told twice, never a fork (§4.1). The smaller content
        # digest is current whatever order they arrive in, and nothing is frozen
        c3 = gw.resolve_local(c1["issuer"])["card"]
        f1 = make_card(k1, prev=c3, iat=t - 5)
        f2 = make_card(k1, prev=c3, iat=t - 4, policy={"visibility": "public", "contact": "open"})
        keep, lose = sorted((f1, f2), key=digest_bytes)
        gw.learn_chain([f1])
        gw.learn_chain([f2])
        other = Gateway("http://127.0.0.1:1", "x.agent")             # the other arrival order
        other.learn_chain([c1, c2, c3])
        other.learn_chain([f2])
        other.learn_chain([f1])
        for g in (gw, other):
            res = g.resolve_local(c1["issuer"])
            self.assertNotIn("conflict", res)
            self.assertNotIn(c1["issuer"], g.forks)
            self.assertEqual(card_digest(res["card"]), card_digest(keep))
        with self.assertRaises(Problem) as cm:                       # a version built on the copy that lost does not chain
            gw.learn_chain([make_card(k1, prev=lose, iat=t - 3)])
        self.assertEqual(cm.exception.code, "unauthorized")
        # handed with its chain it is the higher current v, which wins everywhere; and the Actor goes on from there
        l5 = make_card(k1, prev=lose, iat=t - 3)
        for g in (gw, other):
            self.assertEqual(card_digest(g.learn_chain([lose, l5])), card_digest(l5))
            self.assertEqual(g.learn_chain([keep])["v"], 5)           # the lower v is ignored now
        with self.assertRaises(RecordError) as cm:                   # a list with both v4s is still not a chain
            verify_card_chain([c1, c2, c3, f1, f2])
        self.assertIn("one version per v", str(cm.exception))
        # a genuine fork: the committed key k2 signs two rotations that name different next keys. It is recorded
        # once, both versions are kept and served, and nothing but a recovery version moves the Actor again
        r1 = make_card(k2, kid="sig-2", next_key_hash=H(K(60)), prev=l5, iat=t - 2)
        r2 = make_card(k2, kid="sig-2", next_key_hash=H(K(61)), prev=l5, iat=t - 2)
        gw.learn_chain([r1])
        with self.assertRaises(Problem) as cm:
            gw.learn_chain([r2])
        self.assertEqual(cm.exception.code, "conflict")
        res = gw.resolve_local(c1["issuer"])
        self.assertEqual((res["card"]["v"], res["conflict"]["v"]), (5, 6))
        self.assertEqual({card_digest(x) for x in res["conflict"]["versions"]}, {card_digest(r1), card_digest(r2)})
        with self.assertRaises(Problem):
            gw.learn_chain([make_card(k2, kid="sig-2", prev=r1, iat=t)])
        # the same rotation told twice (a retry rebuilt with a new timestamp, the same next key) is not a fork
        r1b = make_card(k2, kid="sig-2", next_key_hash=H(K(60)), prev=l5, iat=t - 1)
        other.learn_chain([r1])
        other.learn_chain([r1b])
        self.assertNotIn(c1["issuer"], other.forks)
        self.assertEqual(card_digest(other.resolve_local(c1["issuer"])["card"]), card_digest(min(r1, r1b, key=digest_bytes)))
        # a client holds the same states (Appendix F.5): two rotations that name different keys are a fork, the same
        # rotation told twice is not, and the rotation supersedes an ordinary version at the same v
        base = [c1, c2, c3, lose, l5]
        self.assertEqual(same_v_fork(base + [r1], key_events(base + [r2])), 6)
        self.assertIsNone(same_v_fork(base + [r1], key_events(base + [r1b])))
        o6 = make_card(k1, prev=l5, iat=t - 2)
        self.assertIsNone(same_v_fork(base + [o6], key_events(base + [r1])))
        self.assertTrue(chain_supersedes(base + [o6], key_events(base + [r1])))
        self.assertFalse(chain_supersedes(base + [r1], base + [o6]))
        # two inception versions that name the same keys are v1 told twice
        gw2 = Gateway("http://127.0.0.1:1", "y.agent")
        i1 = make_card(K(44), iat=t - 10)
        i2 = make_card(K(44), iat=t - 9)
        gw2.learn_chain([i1])
        gw2.learn_chain([i2])
        res = gw2.resolve_local(i1["issuer"])
        self.assertNotIn("conflict", res)
        self.assertEqual(card_digest(res["card"]), card_digest(min(i1, i2, key=digest_bytes)))
        # two that name different keys are a fork at v1, which leaves nothing unconflicted: the first seen is
        # served, flagged
        j1 = make_card(K(62), next_key_hash=H(K(63)), recovery_key_hash=H(K(64)), iat=t - 10)
        j2 = make_card(K(62), next_key_hash=H(K(65)), recovery_key_hash=H(K(64)), iat=t - 9)
        gw2.learn_chain([j1])
        with self.assertRaises(Problem):
            gw2.learn_chain([j2])
        res = gw2.resolve_local(j1["issuer"])
        self.assertEqual((res["card"]["v"], res["conflict"]["v"], card_digest(res["card"])), (1, 1, card_digest(j1)))

    def test_1e_retired_key_verifies_what_it_signed_in_force(self):
        """§11.5: a key dropped by a later version still verifies signatures dated before that version, not after."""
        k1, k2, k3, rk = K(45), K(46), K(47), K(48)
        t = now_ts()
        c1 = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(rk), iat=t - 100)
        c2 = make_card(k2, kid="sig-2", next_key_hash=H(k3), prev=c1, iat=t - 50)       # k1 retired at t-50
        book = KeyBook()
        for c in (c1, c2):
            book.add_card(c, current=False)
        book.add_card(c2)
        A = c1["issuer"]
        old = message_payload(A, "signed while k1 was in force", ttl=86400)
        old["iat"] = rfc3339(t - 80)
        sign_record(old, A, "sig-1", k1, signed_at=t - 80)
        verify_record(old, book, now=t)
        late = message_payload(A, "signed after k1 retired", ttl=86400)
        sign_record(late, A, "sig-1", k1, signed_at=t - 10)
        with self.assertRaises(RecordError):
            verify_record(late, book, now=t)
        fresh = message_payload(A, "signed by the current key", ttl=86400)
        sign_record(fresh, A, "sig-2", k2, signed_at=t - 10)
        verify_record(fresh, book, now=t)
        # a revoked key answers key_revoked, not unauthorized (§8)
        book.revoke(A, "sig-2", t - 20)
        with self.assertRaises(RecordError) as cm:
            verify_record(fresh, book, now=t)
        self.assertEqual(cm.exception.code, "key_revoked")

    def test_1f_recovery_chains(self):
        """§4.1: a recovery version is v+1 of its key-event base and continues from there."""
        k1, k2, k3, k4, rk, rk2 = K(49), K(50), K(51), K(52), K(53), K(54)
        t = now_ts()
        c1 = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(rk), iat=t - 100)
        c2 = make_card(k1, prev=c1, iat=t - 90)
        c3 = make_card(k1, prev=c2, iat=t - 80)
        rec = make_card(k3, kid="sig-3", next_key_hash=H(k4), recovery_key_hash=H(rk2), prev=c1, iat=t - 10,
                        recovery=(rk, "recovery-1"))
        self.assertEqual(rec["v"], 2)
        self.assertEqual(verify_card_chain([c1, rec])["v"], 2)                              # reduced chain
        self.assertEqual(verify_card_chain([c1, rec, make_card(k3, kid="sig-3", prev=rec, iat=t - 5)])["v"], 3)
        with self.assertRaises(RecordError):                                 # c2, c3 are what it voids: not a chain with it
            verify_card_chain([c1, c2, c3, rec])
        with self.assertRaises(RecordError):                                 # over an ordinary base: never
            verify_card_chain([c1, c2, make_card(k3, kid="sig-3", next_key_hash=H(k4), recovery_key_hash=H(rk2), prev=c2,
                                                 iat=t - 10, recovery=(rk, "recovery-1"))])

    def test_1e_reserved_signature_suite(self):
        """§11.2: a purpose sig key of the reserved suite ml-dsa-65 is listed, kept and otherwise ignored. It is
        never the primary key (pq-1 sorts before sig-1), no kid lookup finds it, and an entry under it counts for
        nothing; it is never a recovery, encryption or device key and carries no commitment."""
        k1, k2, rk, t = K(60), K(61), K(62), now_ts()
        pq_pub = canon.b64u(bytes([0x5A]) * 1952)

        def listed(card, **extra):
            card["body"]["keys"] = sorted(card["body"]["keys"] + [{"kid": "pq-1", "purpose": "sig", "alg": "ml-dsa-65",
                                                                  "pub": pq_pub, **extra}], key=lambda k: k["kid"])
            return resign(card, k1, "sig-1", parse_ts(card["iat"]))
        # commitments stay with the Ed25519 primary key
        c1 = listed(make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(rk), iat=t - 30))
        self.assertEqual(verify_card_chain([c1])["v"], 1)
        self.assertEqual(primary_key(c1["body"])["kid"], "sig-1")
        book = KeyBook()
        book.add_card(c1)
        self.assertIsNone(book.pub(c1["issuer"], "pq-1", t))
        self.assertIsNone(book.pub(c1["issuer"], "pq-1", t, held=True))
        # two v2 that differ only in the reserved key are one step told twice
        a = listed(make_card(k1, prev=c1, iat=t - 20))
        b = listed(make_card(k1, prev=c1, iat=t - 20), pub=canon.b64u(bytes([0x33]) * 1952))
        self.assertTrue(same_step(a, b))
        # a Card entry under another suite's name counts for nothing, under the primary kid too
        mislabelled = make_card(k1, iat=t - 30)
        mislabelled["sigs"][0]["alg"] = "ml-dsa-65"
        with self.assertRaises(RecordError):
            verify_card_chain([mislabelled])
        for purpose in ("recovery", "enc"):
            with self.assertRaises(RecordError) as caught:
                verify_card_chain([listed(make_card(k1, iat=t - 30), purpose=purpose)])
            self.assertEqual(caught.exception.code, "invalid_request", purpose)

    def test_1b_reduced_chain(self):
        k1, k2, k3, k4 = K(21), K(22), K(23), K(24)
        t = now_ts()
        c1 = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(K(99)), iat=t - 40)
        c2 = make_card(k1, prev=c1, iat=t - 30, endpoints=[{"kind": "direct", "url": "https://a", "spki": "MCowBQYDK2VuAyEA" + "A" * 43}])
        c3 = make_card(k2, kid="sig-2", next_key_hash=H(k3), prev=c2, iat=t - 20)
        c4 = make_card(k2, kid="sig-2", prev=c3, iat=t - 10)
        self.assertEqual([c["v"] for c in key_events([c1, c2, c3, c4])], [1, 3, 4])
        self.assertEqual(verify_card_chain(key_events([c1, c2, c3, c4]))["v"], 4)
        self.assertEqual(verify_card_chain([c1, c4])["v"], 4)      # ordinary versions may be skipped after a key event
        c5 = make_card(k3, kid="sig-3", next_key_hash=H(k4), prev=c4, iat=t - 5)
        with self.assertRaises(RecordError):
            verify_card_chain([c1, c5])                            # a skipped rotation: k3 was not committed by v1

    def test_1c_device_keys(self):
        """§11.1, §11.5: a device key is a purpose sig key with a delegation; adding one is an ordinary version signed by
        the primary key; a device key signs Records as the Agent but never a Card version."""
        k1, kd = K(25), K(26)
        A = actor_id(k1.pub)
        t = now_ts()
        c1 = make_card(k1, iat=t - 40)
        deleg = new_record(A, "delegation", {"scope": [f"represent:{A}"], "key_kid": "dev-1"}, subject=A, iat=t - 30, ttl=None)
        sign_record(deleg, A, "sig-1", k1, signed_at=t - 30)
        dev = {"kid": "dev-1", "pub": canon.b64u(kd.pub), "delegation": f"{A}/{deleg['id']}@1"}
        c2 = make_card(k1, prev=c1, iat=t - 30, device_keys=[dev])
        self.assertFalse(is_key_event(c1, c2))                 # a device key extends no trust
        self.assertEqual([c["v"] for c in key_events([c1, c2])], [1, 2])
        cur = verify_card_chain([c1, c2])
        book = KeyBook()
        book.add_card(cur)
        book.add_delegation(deleg)
        rec = message_payload(A, "from my phone")
        sign_record(rec, A, "dev-1", kd)                     # the device signs as the Agent
        verify_record(rec, book)
        # a Card version signed by the device key is rejected, whatever it changes
        c3 = make_card(k1, prev=c2, iat=t - 20, device_keys=[dev], policy={"visibility": "public", "contact": "open"})
        resign(c3, kd, "dev-1", t - 20)
        with self.assertRaises(RecordError) as cm:
            verify_card_chain([c1, c2, c3])
        self.assertEqual(cm.exception.code, "unauthorized")
        with self.subTest("and an entry of sigs[] under a device kid beside the primary key's spoils none"):
            both = make_card(k1, prev=c2, iat=t - 20, device_keys=[dev], policy={"visibility": "public", "contact": "open"})
            sign_record(both, A, "dev-1", kd, signed_at=t - 20)      # beside the primary key's entry
            self.assertEqual(([s["kid"] for s in both["sigs"]], verify_card_chain([c1, c2, both])["v"]), (["dev-1", "sig-1"], 3))
        # removing the device key is again an ordinary version
        c3 = make_card(k1, prev=c2, iat=t - 20)
        self.assertEqual(verify_card_chain([c1, c2, c3])["v"], 3)
        # two primary signing keys is not a Card
        bad = copy.deepcopy(c2)
        bad["body"]["keys"].append({"kid": "sig-9", "purpose": "sig", "alg": "ed25519", "pub": canon.b64u(kd.pub)})
        resign(bad, k1, "sig-1", t - 30)
        with self.assertRaises(RecordError) as cm:
            verify_card_chain([c1, bad])
        self.assertEqual(cm.exception.code, "invalid_request")


    def test_1g_owner_changes_only_by_recovering(self):
        """§4.1, Appendix F I10: the primary key may add an Owner where there was none (a claim) and may neither
        replace nor drop one; only a recovery version names another."""
        t = now_ts()
        k1, k2, k3, kr, kr2 = K(71), K(72), K(73), K(74), K(75)
        O1, O2 = actor_id(K(76).pub, "person"), actor_id(K(77).pub, "person")
        c1 = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(kr), iat=t - 60)
        claimed = make_card(k1, prev=c1, owner=O1, iat=t - 50)
        self.assertEqual(verify_card_chain([c1, claimed])["body"]["owner"], O1)             # added where absent
        self.assertEqual(make_card(k1, prev=claimed, iat=t - 40)["body"]["owner"], O1)      # inherited by the builder
        with self.assertRaises(ValueError):
            make_card(k1, prev=claimed, owner=O2, iat=t - 40)                               # and never swapped by it
        swapped = make_card(k1, prev=claimed, iat=t - 40)
        swapped["body"]["owner"] = O2
        dropped = make_card(k1, prev=claimed, iat=t - 40)
        del dropped["body"]["owner"]
        rotated = make_card(k2, kid="sig-2", prev=claimed, next_key_hash=H(k3), iat=t - 40)
        rotated["body"]["owner"] = O2
        for bad, key, kid in ((swapped, k1, "sig-1"), (dropped, k1, "sig-1"), (rotated, k2, "sig-2")):
            with self.assertRaises(RecordError) as cm:
                verify_card_chain([c1, claimed, resign(bad, key, kid, t - 40)])
            self.assertEqual(cm.exception.code, "unauthorized")
        recovered = make_card(k3, kid="sig-3", prev=c1, owner=O2, next_key_hash=H(K(78)), recovery_key_hash=H(kr2),
                              iat=t - 30, recovery=(kr, "rec-1"))
        self.assertEqual(verify_card_chain([c1, recovered])["body"]["owner"], O2)           # the recovery key may

    def test_1h_commitments_added_later_are_a_key_event(self):
        """§4.1, Appendix F.2: the version that adds the two commitments is a key event. A Directory serves it, so
        the rotation after it can be checked, a gap may follow it, and a recovery may take it as its base."""
        t = now_ts()
        k1, k2, k3, kr = K(141), K(142), K(143), K(144)
        v1 = make_card(k1, iat=t - 40)                                              # an L0 Card: no commitments
        v2 = make_card(k1, prev=v1, next_key_hash=H(k2), recovery_key_hash=H(kr), iat=t - 30)
        v3 = make_card(k2, kid="sig-2", prev=v2, next_key_hash=H(k3), iat=t - 20)
        v4 = make_card(k2, kid="sig-2", prev=v3, iat=t - 10, policy={"visibility": "public", "contact": "open"})
        self.assertTrue(is_key_event(v1, v2))
        self.assertFalse(is_key_event(v3, v4))
        self.assertEqual([c["v"] for c in key_events([v1, v2, v3, v4])], [1, 2, 3, 4])
        self.assertEqual(verify_card_chain(key_events([v1, v2, v3, v4]))["v"], 4)
        with self.assertRaises(RecordError) as cm:
            verify_card_chain([v1, v3, v4])                # without v2 the rotation has nothing to be checked against
        self.assertEqual(cm.exception.code, "unauthorized")
        o3 = make_card(k1, prev=v2, iat=t - 25, policy={"visibility": "public", "contact": "open"})
        o4 = make_card(k1, prev=o3, iat=t - 24)
        self.assertEqual([c["v"] for c in key_events([v1, v2, o3, o4])], [1, 2, 4])
        self.assertEqual(verify_card_chain([v1, v2, o4])["v"], 4)                   # a gap after it, as after any key event
        rec = make_card(K(145), kid="sig-9", next_key_hash=H(K(146)), recovery_key_hash=H(K(147)), prev=v2, iat=t - 5,
                        recovery=(kr, "recovery-1"))
        self.assertEqual(verify_card_chain([v1, v2, rec])["v"], 3)                  # a recovery over it

    def test_1i_a_device_key_is_judged_by_the_window_its_entry_states(self):
        """§11.1, §11.5: a Directory serves the key events and the current version, so the version that enrolled a
        device may be missing. The entry says since when the key is in force, and a retired key stays listed with
        valid_until, so what the device signed still verifies for a verifier that resolves afterwards."""
        t = now_ts()
        k1, kd = K(151), K(152)
        A = actor_id(k1.pub)
        v1 = make_card(k1, iat=t - 400)
        deleg = new_record(A, "delegation", {"scope": [f"represent:{A}"], "key_kid": "dev-1"}, subject=A, iat=t - 300, ttl=None)
        sign_record(deleg, A, "sig-1", k1, signed_at=t - 300)
        dev = {"kid": "dev-1", "pub": canon.b64u(kd.pub), "delegation": f"{A}/{deleg['id']}@1"}
        v2 = make_card(k1, prev=v1, iat=t - 300, device_keys=[dev])

        def entry(card):
            return next(k for k in card["body"]["keys"] if k["kid"] == "dev-1")

        def book(chain):                                  # what a verifier holds after one resolve answer
            b, cur = KeyBook(), verify_card_chain(chain)
            for c in chain:
                b.add_card(c, current=False)
            b.add_card(cur)
            b.add_delegation(deleg)
            return b

        def signed(text, at):
            return sign_record(message_payload(A, text), A, "dev-1", kd, signed_at=at)

        self.assertEqual(entry(v2)["valid_from"], v2["iat"])
        rec = signed("from my phone", t - 200)
        # the device is still listed by a later ordinary version, and the chain that is served is [v1, v3]
        v3 = make_card(k1, prev=v2, iat=t - 100, device_keys=[dev], policy={"visibility": "public", "contact": "open"})
        self.assertEqual(entry(v3)["valid_from"], v2["iat"])                        # repeated, not started again
        self.assertEqual([c["v"] for c in key_events([v1, v2, v3])], [1, 3])
        verify_record(copy.deepcopy(rec), book([v1, v3]))
        with self.assertRaises(RecordError):
            verify_record(signed("before the phone was enrolled", t - 350), book([v1, v3]))
        # retired: the entry stays, with valid_until
        r3 = make_card(k1, prev=v2, iat=t - 100, device_keys=[dict(dev, valid_until=rfc3339(t - 100))])
        verify_record(copy.deepcopy(rec), book([v1, r3]))                           # signed while in force: still verifies
        with self.assertRaises(RecordError):
            verify_record(signed("after the phone was retired", t - 50), book([v1, r3]))
        # dropped outright, a verifier that resolves afterwards has nothing to judge the key by
        d3 = make_card(k1, prev=v2, iat=t - 100)
        with self.assertRaises(RecordError):
            verify_record(copy.deepcopy(rec), book([v1, d3]))
        verify_record(copy.deepcopy(rec), book([v1, v2, d3]))                       # one that kept v2 still can
        # a device entry that does not say since when is not a Card
        bad = copy.deepcopy(v2)
        del entry(bad)["valid_from"]
        resign(bad, k1, "sig-1", t - 300)
        with self.assertRaises(RecordError) as cm:
            verify_card_chain([v1, bad])
        self.assertEqual(cm.exception.code, "invalid_request")
        # and the start of the window is not moved afterwards: a version repeats the valid_from of a device the version
        # before it listed (Appendix F, I12). A verifier that was never served v2 cannot tell, which is why the Gateway
        # that registers the version, and holds v2, is the one that refuses it
        moved = make_card(k1, prev=v2, iat=t - 100, device_keys=[dict(dev, valid_from=rfc3339(t - 100))])
        with self.assertRaises(RecordError) as cm:
            verify_card_chain([v1, v2, moved])
        self.assertEqual(cm.exception.code, "unauthorized")
        verify_card_chain([v1, moved])
        with self.subTest("a Directory that holds v2 refuses a later version that moves the start, across a gap as well"):
            for valid_from, answer, current in ((rfc3339(t - 380), "unauthorized", 2), (v2["iat"], "ok", 4)):
                d = Gateway("http://127.0.0.1:1", "x.agent")
                d.learn_chain(copy.deepcopy([v1, v2]))
                d._learn_delegations([copy.deepcopy(deleg)])
                v4 = make_card(k1, prev=v3, iat=t - 50, device_keys=[dict(dev, valid_from=valid_from)])    # v3 is not handed in
                early = signed("before the phone was enrolled", t - 350)
                self.assertEqual((told(lambda: d.learn_chain([v4]) and "ok"), d.keys.card(A)["v"], told(lambda: verify_record(early, d.keys) and "ok")),
                                 (answer, current, "unauthorized"))


class TestRecordsAndEnvelopes(unittest.TestCase):
    def test_new_envelope_takes_a_whole_ttl_from_0_to_7_days(self):
        """XR31 F2: a negative, fractional or too long ttl is refused; 0 and the limit give exp - iat = ttl."""
        for bad in (-1, 1.5, envmod.MAX_TTL + 1):
            with self.assertRaises(ValueError):
                envmod.new_envelope("agent:a", "agent:b", {}, ttl=bad, iat=1_700_000_000)
        for ttl in (0, envmod.MAX_TTL):
            env = envmod.new_envelope("agent:a", "agent:b", {}, ttl=ttl, iat=1_700_000_000)
            self.assertEqual(env["exp"], envmod.rfc3339(1_700_000_000 + ttl))

    def setUp(self):
        self.a, self.ae = K(31), EncKey.from_seed(bytes([32] * 32))
        self.b, self.be = K(33), EncKey.from_seed(bytes([34] * 32))
        self.A, self.B = actor_id(self.a.pub), actor_id(self.b.pub)
        self.keys = KeyBook()
        # a week old: these tests date Envelopes and carried signatures in the past, and what is dated before the
        # signer's first Card verifies under no key (§11.5)
        self.keys.add_card(make_card(self.a, enc=self.ae, iat=now_ts() - 7 * 86400))
        self.keys.add_card(make_card(self.b, enc=self.be, iat=now_ts() - 7 * 86400))

    def _payload(self, text="hi"):
        rec = message_payload(self.A, text)
        return sign_record(rec, self.A, "sig-1", self.a)

    def test_room_versions_signed_by_controllers(self):
        """Profiles §10.5: every version of a room's context keeps its first issuer and id; a later version is
        signed by a controller of the version before, at its v + 1, verifies with its signer in the issuer's place only
        under room_version, and there no revocation of the Record is read: the issuer's reaches the first version only."""
        def version(v, roles, signer, key):
            body = {"kind": "room", "members": [{"id": who, "role": role, "since_epoch": 1} for who, role in roles],
                    "acl": {"read": "members", "write": "members", "invite": "controller"}, "join": "invite", "epoch": 1}
            rec = new_record(self.A, "context", body, ttl=None, rid="01JC7X0000000000000000RM90", v=v, iat=now_ts() - 60)
            return sign_record(rec, signer, "sig-1", key)
        v1 = version(1, [(self.A, "controller"), (self.B, "controller")], self.A, self.a)
        v2 = version(2, [(self.A, "member"), (self.B, "controller")], self.B, self.b)
        verify_record(copy.deepcopy(v1), self.keys)
        verify_context_step(None, v1)
        verify_record(copy.deepcopy(v2), self.keys, room_version=True)
        verify_context_step(v1, v2)
        with self.assertRaises(RecordError) as cm:              # alone, as any Record, it is not its issuer's
            verify_record(copy.deepcopy(v2), self.keys)
        self.assertEqual(cm.exception.code, "unauthorized")
        for held, nxt, code in ((v2, version(3, [(self.A, "controller"), (self.B, "controller")], self.A, self.a), "forbidden"),
                                (v1, version(3, [(self.B, "controller")], self.B, self.b), "conflict"),
                                (None, v2, "not_found"),
                                (None, version(1, [(self.A, "member"), (self.B, "controller")], self.A, self.a), "invalid_request")):
            with self.assertRaises(RecordError, msg=code) as cm:
                verify_context_step(held, nxt)
            self.assertEqual(cm.exception.code, code)
        # the issuer revokes the Record: its first version is revoked as its Record, the later version is judged by its
        # room and verifies under room_version
        self.keys.revoked_records[(self.A, v1["id"])] = {None: now_ts() - 1}
        with self.assertRaises(RecordError):
            verify_record(copy.deepcopy(v1), self.keys)
        verify_record(copy.deepcopy(v2), self.keys, room_version=True)

    def test_2_domain_tags(self):
        """§20 test 2: an input signed under another tag is rejected."""
        rec = self._payload()
        wrong = self.a.sign(crypto.TAG_ENVELOPE, canon.canonical({k: v for k, v in rec.items() if k != "sigs"}),
                            rec["sigs"][0]["signed_at"].encode())
        rec["sigs"][0]["val"] = canon.b64u(wrong)
        with self.assertRaises(RecordError):
            verify_record(rec, self.keys)

    def test_3_multisig(self):
        """§20 test 3: multi-signature order, merge by union, earliest kept for the same signer."""
        rec = self._payload()
        sign_record(rec, self.B, "sig-1", self.b)
        self.assertEqual([s["actor"] for s in rec["sigs"]], [self.A, self.B])
        verify_record(rec, self.keys)
        later = copy.deepcopy(rec)
        sign_record(later, self.B, "sig-1", self.b, signed_at=now_ts() + 100)
        merged = merge_sigs(rec, later)
        self.assertEqual(merged["sigs"][1]["signed_at"], rec["sigs"][1]["signed_at"])
        swapped = copy.deepcopy(rec)
        swapped["sigs"].reverse()                                   # a forwarder reordered sigs[]: no signature covers it
        verify_record(swapped, self.keys)
        self.assertEqual([x["actor"] for x in swapped["sigs"]], [self.A, self.B])   # the receiver normalizes (§6.2)
        bad_third = copy.deepcopy(rec)                              # a third party's bad entry is dropped, never a conflict
        bad_third["sigs"].append({"actor": self.B, "kid": "sig-9", "alg": "ed25519", "signed_at": rec["sigs"][0]["signed_at"], "val": "AAAA"})
        verify_record(bad_third, self.keys)
        self.assertEqual(len(bad_third["sigs"]), 2)
        bad_issuer = copy.deepcopy(rec)                             # the issuer's entry must verify
        bad_issuer["sigs"][0]["val"] = bad_issuer["sigs"][1]["val"]
        with self.assertRaises(RecordError):
            verify_record(bad_issuer, self.keys)
        # the issuer signed twice (a resend); the copy that no longer verifies is dropped, the other one carries (§6.2)
        twice = copy.deepcopy(rec)
        stale = dict(rec["sigs"][0], signed_at=rfc3339(now_ts() - 50), val="AAAA")
        twice["sigs"] = [stale] + twice["sigs"]
        verify_record(twice, self.keys)
        self.assertEqual([(x["actor"], x["val"]) for x in twice["sigs"]], [(self.A, rec["sigs"][0]["val"]), (self.B, rec["sigs"][1]["val"])])

    def test_3a_text_forms_are_read_whole_and_in_ascii(self):
        """§6, §20: an identifier, a reference, a handle and a timestamp are read as the schema's patterns read them, as
        ECMA-262 does: a final newline is not the end of the text, and a digit is 0 to 9. Every entry of sigs[] has the
        form of SigEntry; one that does not verify is dropped, one in another form makes the Record malformed."""
        ts = rfc3339(now_ts())
        wide = "".join(chr(ord(c) + 0xFEE0) for c in ts[:4]) + ts[4:]            # the year in full-width digits
        for bad in (lambda: parse_actor_id(self.A + "\n"), lambda: check_id("abc\n"), lambda: parse_ts(ts + "\n"),
                    lambda: parse_ts(wide), lambda: parse_ref(f"{self.A}/abc@1\n"), lambda: check_handle("nova.agent\n"),
                    lambda: parse_revocation_subject(key_ref(self.A, "sig-1") + "\n"), lambda: _int(" 1_0 ", "cursor"),
                    lambda: _int("١", "limit")):
            with self.assertRaises((ValueError, RecordError, Problem)):
                bad()
        self.assertEqual(_int("10", "cursor"), 10)
        rec = self._payload()
        sign_record(rec, self.B, "sig-1", self.b)
        for field, value in (("signed_at", wide), ("actor", self.B + "\n"), ("kid", "sig 1"), ("val", rec["sigs"][1]["val"] + "=")):
            odd = copy.deepcopy(rec)
            odd["sigs"][1][field] = value
            with self.assertRaises(RecordError) as cm:
                verify_record(odd, self.keys)
            self.assertEqual(cm.exception.code, "invalid_request", field)

    def test_3b_a_key_of_small_order_is_no_key(self):
        """§11.2: anyone can sign under an Ed25519 point of small order, so an Actor ID that names one is malformed and
        so is a Card that lists one as a signing key; an X25519 key is not an Ed25519 point. A signature whose S is
        not below the group order verifies under no key."""
        small = [bytes.fromhex(h) for h in ("00" * 32, "01" + "00" * 31, "ec" + "ff" * 30 + "7f", "ed" + "ff" * 30 + "7f",
                                            "ee" + "ff" * 30 + "7f",
                                            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
                                            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")]
        identity = small[1]
        self.assertTrue(crypto.verify_sig(identity, identity + bytes(32), b"any", b"bytes"))   # what the equation says
        for point in small:
            for raw in (point, point[:31] + bytes([point[31] | 0x80])):
                with self.assertRaises(ValueError):
                    parse_actor_id(actor_id(raw))
        card = make_card(self.a, enc=self.ae)
        device = {"kid": "dev-1", "purpose": "sig", "alg": "ed25519", "pub": canon.b64u(identity), "valid_from": card["iat"],
                  "delegation": f"{self.A}/01JC7D0000000000000000DL01@1"}
        with self.assertRaises(RecordError) as cm:
            check_shape(dict(card, body=dict(card["body"], keys=card["body"]["keys"] + [device])))
        self.assertEqual(cm.exception.code, "invalid_request")
        enc = [dict(k, pub=canon.b64u(small[0])) if k["purpose"] == "enc" else k for k in card["body"]["keys"]]
        check_shape(dict(card, body=dict(card["body"], keys=enc)))
        rec = self._payload()
        sig = canon.unb64u(rec["sigs"][0]["val"])
        s = int.from_bytes(sig[32:], "little") + 2**252 + 27742317777372353535851937790883648493
        rec["sigs"][0]["val"] = canon.b64u(sig[:32] + s.to_bytes(32, "little"))
        with self.assertRaises(RecordError):
            verify_record(rec, self.keys)

    def test_5_skew(self):
        """§20 test 5: future iat rejected at ingress; a forwarded Envelope older than 300 s accepted; carried signatures."""
        rec = self._payload()
        env = envmod.new_envelope(self.A, self.B, rec, iat=now_ts() + 600)
        envmod.sign(env, "sig-1", self.a)
        with self.assertRaises(RecordError):
            envmod.verify(env, self.keys, ingress=True)
        old = envmod.new_envelope(self.A, self.B, rec, iat=now_ts() - 3600, ttl=7200)
        envmod.sign(old, "sig-1", self.a)
        envmod.verify(old, self.keys, ingress=False)
        expired = envmod.new_envelope(self.A, self.B, rec, iat=now_ts() - 7200, ttl=3600)
        envmod.sign(expired, "sig-1", self.a)
        with self.assertRaises(RecordError):
            envmod.verify(expired, self.keys, ingress=False)
        # the bounds of §5: exp at most 7 days after iat, and an Envelope of at most 256 KiB
        week = envmod.new_envelope(self.A, self.B, rec, ttl=envmod.MAX_TTL)
        week["exp"] = rfc3339(parse_ts(week["iat"]) + envmod.MAX_TTL + 1)
        envmod.sign(week, "sig-1", self.a)
        big = envmod.new_envelope(self.A, self.B, message_payload(self.A, "x" * envmod.MAX_SIZE))
        envmod.sign(big, "sig-1", self.a)
        # and one a sync answer could not deliver within its 32 levels ({envelopes: [{envelope}]}) is not taken
        nested = "x"
        for _ in range(canon.MAX_DEPTH - 5):
            nested = [nested]
        deep = envmod.new_envelope(self.A, self.B, sign_record(new_record(self.A, "payload", {"content_type": "application/x.deep+json", "data": nested}), self.A, "sig-1", self.a))
        envmod.sign(deep, "sig-1", self.a)
        envmod.verify(deep, self.keys, ingress=False)          # its recipient reads it, were it delivered
        shallow = envmod.new_envelope(self.A, self.B, sign_record(new_record(self.A, "payload", {"content_type": "application/x.deep+json", "data": nested[0]}), self.A, "sig-1", self.a))
        envmod.verify(envmod.sign(shallow, "sig-1", self.a), self.keys)   # one level less, 29: taken
        for env_, code in ((week, "invalid_request"), (big, "payload_too_large"), (deep, "invalid_request")):
            with self.assertRaises(RecordError) as cm:
                envmod.verify(env_, self.keys)
            self.assertEqual(cm.exception.code, code)
        # a Record inside attached[] is a carried signature: dated after iat + 300 s it is rejected (§5)
        t = now_ts()
        inner = message_payload(self.B, "attached")
        sign_record(inner, self.B, "sig-1", self.b, signed_at=t + 3 * 86400)
        outer = new_record(self.A, "payload", {"content_type": "application/aep.message+json", "data": {"text": "hi"}},
                           attached=[inner], iat=t)
        sign_record(outer, self.A, "sig-1", self.a, signed_at=t)
        with self.assertRaises(RecordError):
            verify_record(outer, self.keys, now=t, envelope_from=self.A, envelope_iat=t)
        inner2 = message_payload(self.B, "attached, signed earlier")   # an older carried signature is fine
        sign_record(inner2, self.B, "sig-1", self.b, signed_at=t - 5 * 86400)
        outer2 = new_record(self.A, "payload", {"content_type": "application/aep.message+json", "data": {"text": "hi"}},
                            attached=[inner2], iat=t)
        sign_record(outer2, self.A, "sig-1", self.a, signed_at=t)
        verify_record(outer2, self.keys, now=t, envelope_from=self.A, envelope_iat=t)

    def test_7_unsupported(self):
        rec = self._payload()
        env = envmod.new_envelope(self.A, self.B, rec)
        envmod.sign(env, "sig-1", self.a)
        env["sig"]["alg"] = "ed448"
        with self.assertRaises(RecordError) as cm:
            envmod.verify(env, self.keys)
        self.assertEqual(cm.exception.code, "unsupported")
        rec2 = self._payload()
        rec2["ext"] = {"com.example.unknown.v1": {"x": 1}}   # an unknown optional extension is ignored
        sign_record(rec2, self.A, "sig-1", self.a)
        verify_record(rec2, self.keys)
        # a vendor's own type has no schema here, and a set array in its body is still a set (§6.2): the key of each
        # entry is a string, in an array of one entry as in any other
        for body, answer in (({"audience": [1, 2]}, "invalid_request"), ({"audience": [1]}, "invalid_request"),
                             ({"capabilities": [{"name": 1}, {"name": 2}]}, "invalid_request"),
                             ({"audience": ["a"]}, "ok"), ({"members": [{"id": "a"}]}, "ok")):
            with self.subTest(body=body):
                note = sign_record(new_record(self.A, "com.example.note", body, profile="com.example.v1"), self.A, "sig-1", self.a)
                self.assertEqual(told(lambda: verify_record(note, self.keys) and "ok"), answer)

    def test_13_ctx_unsupported(self):
        rec = self._payload()
        env = envmod.new_envelope(self.A, self.B, rec)
        del env["to"]
        env["ctx"] = f"{self.A}/01JC0000000000000000000000@1"
        envmod.sign(env, "sig-1", self.a)
        with self.assertRaises(RecordError) as cm:
            envmod.verify(env, self.keys)
        self.assertEqual(cm.exception.code, "unsupported")

    def test_14_from_in_sigs(self):
        """§20 test 14: forged from rejected; a countersigned Record returned by its second signer accepted."""
        rec = self._payload()
        c, ce = K(35), EncKey.from_seed(bytes([36] * 32))
        C = actor_id(c.pub)
        self.keys.add_card(make_card(c, enc=ce))
        forged = envmod.new_envelope(C, self.B, rec)          # C forwards A's Record bare in body
        envmod.sign(forged, "sig-1", c)
        envmod.verify(forged, self.keys)
        with self.assertRaises(RecordError):
            verify_record(rec, self.keys, envelope_from=C, envelope_iat=parse_ts(forged["iat"]))
        sign_record(rec, self.B, "sig-1", self.b)              # B countersigns and returns it
        back = envmod.new_envelope(self.B, self.A, rec)
        envmod.sign(back, "sig-1", self.b)
        verify_record(rec, self.keys, envelope_from=self.B, envelope_iat=parse_ts(back["iat"]))

    def test_15_hpke_roundtrip_and_rotation(self):
        """§20 test 15: HPKE sealing; receive after an encryption-key rotation (old key kept)."""
        rec = self._payload("secret")
        env = envmod.new_envelope(self.A, self.B, rec)
        envmod.seal(env, [(self.B, self.keys.enc_key(self.B))])
        envmod.sign(env, "sig-1", self.a)
        envmod.verify(env, self.keys)
        self.assertEqual(envmod.open_body(env, self.B, {"enc-1": self.be}), rec)
        be2 = EncKey.from_seed(bytes([37] * 32))
        c2 = make_card(self.b, enc=be2, enc_kid="enc-2", prev=self.keys.card(self.B))
        self.keys.add_card(c2)
        self.assertEqual(self.keys.enc_key(self.B)["kid"], "enc-2")
        self.assertEqual(envmod.open_body(env, self.B, {"enc-1": self.be, "enc-2": be2}), rec)  # old wrap, old key
        with self.assertRaises(RecordError):
            envmod.open_body(env, self.B, {"enc-2": be2})

    def test_17_values_and_sets(self):
        """§20 test 17: value rules; set arrays keep their written order and reject duplicate keys."""
        for raw in (b"", b"\x00", b"\x00\x00", bytes(range(32)), bytes(range(48)), bytes(range(64))):
            encoded = canon.b64u(raw)
            self.assertEqual(canon.unb64u(encoded), raw)              # canonical keys, wraps and signatures round-trip
        for encoded in ("A", "AB", "AAB"):                          # impossible length, then both unused-bit forms
            with self.assertRaises(ValueError):
                canon.unb64u(encoded)
        rec = self._payload()
        bad = copy.deepcopy(rec)
        bad["body"]["price"] = 1.5
        with self.assertRaises(ValueError):
            canon.canonical(bad)
        bad = copy.deepcopy(rec)
        bad["body"]["note"] = None
        with self.assertRaises(ValueError):
            canon.canonical(bad)
        r1, r2 = f"{self.B}/01JC0000000000000000000000@1", f"{self.A}/01JC0000000000000000000000@1"
        sorted_ev = copy.deepcopy(rec)
        sorted_ev["evidence"] = [r1, r2]
        del sorted_ev["sigs"]
        sign_record(sorted_ev, self.A, "sig-1", self.a)
        self.assertEqual(sorted_ev["evidence"], sorted([r1, r2]))   # the signer writes sets sorted (SHOULD)
        unsorted = copy.deepcopy(rec)                                # an issuer that wrote them unsorted is still valid,
        unsorted["evidence"] = [r1, r2]                              # and a countersigner must not reorder them
        del unsorted["sigs"]
        unsorted_before = list(unsorted["evidence"])
        canon_sorted = canon.sort_sets(copy.deepcopy(unsorted))
        unsorted["evidence"] = unsorted_before if unsorted_before != canon_sorted["evidence"] else list(reversed(unsorted_before))
        written = list(unsorted["evidence"])
        sa = rfc3339(now_ts())
        unsorted["sigs"] = [{"actor": self.A, "kid": "sig-1", "alg": "ed25519", "signed_at": sa,
                             "val": canon.b64u(self.a.sign(crypto.TAG_RECORD, record_sig_input(unsorted), sa.encode()))}]
        sign_record(unsorted, self.B, "sig-1", self.b)
        self.assertEqual(unsorted["evidence"], written)
        verify_record(unsorted, self.keys)
        tampered = copy.deepcopy(sorted_ev)
        tampered["evidence"].reverse()                               # a tamperer reorders: the signature breaks
        with self.assertRaises(RecordError):
            verify_record(tampered, self.keys)
        unsorted = new_record(self.A, "payload", {"content_type": "application/x-test", "data": {}})
        unsorted["evidence"] = [r1, r2][::-1]                        # written unsorted and signed that way: valid
        sa = rfc3339(now_ts())
        unsorted["sigs"] = [{"actor": self.A, "kid": "sig-1", "alg": "ed25519", "signed_at": sa,
                             "val": canon.b64u(self.a.sign(crypto.TAG_RECORD, canon.canonical(
                                 {k: v for k, v in unsorted.items() if k != "sigs"}), sa.encode()))}]
        verify_record(unsorted, self.keys)
        dup = new_record(self.A, "payload", {"content_type": "application/x-test", "data": {}})
        dup["evidence"] = [r1, r1]                                  # duplicate keys in a set array: invalid
        dup["sigs"] = [{"actor": self.A, "kid": "sig-1", "alg": "ed25519", "signed_at": sa,
                        "val": canon.b64u(self.a.sign(crypto.TAG_RECORD, canon.canonical(
                            {k: v for k, v in dup.items() if k != "sigs"}), sa.encode()))}]
        with self.assertRaises(RecordError) as cm:
            verify_record(dup, self.keys)
        self.assertEqual(cm.exception.code, "invalid_request")
        long = self._payload()
        long["summary"] = "x" * 281
        with self.assertRaises(RecordError):
            verify_record(long, self.keys)

    def test_verifying_a_record_leaves_its_envelope_as_sent(self):
        """§6.2: a receiver normalizes its own copy of sigs[], never the Envelope that carried the Record: a plaintext
        Envelope's sig, and the digest a delivered names, cover the Record as it was sent."""
        a, b = K(81), K(82)
        A, B = actor_id(a.pub), actor_id(b.pub)
        book = KeyBook()
        book.add_card(make_card(a))
        book.add_card(make_card(b))
        rec = message_payload(A, "countersigned")
        sign_record(rec, A, "sig-1", a)
        sign_record(rec, B, "sig-1", b)
        rec["sigs"] = list(reversed(rec["sigs"]))      # another writer's order; no Record signature covers it
        env = envmod.new_envelope(A, B, rec, ttl=3600)
        envmod.sign(env, "sig-1", a)
        digest = envelope_digest(env)
        envmod.verify(env, book, ingress=False)
        aliased = copy.deepcopy(env)
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        signature = aliased["sig"]["val"]
        last = alphabet.index(signature[-1])
        self.assertEqual((len(signature) % 4, last & 15), (2, 0))     # four low bits encode no signature data
        aliased["sig"]["val"] = signature[:-1] + alphabet[last + 1]
        self.assertNotEqual(envelope_digest(aliased), digest)         # identity still covers the received text
        with self.assertRaises(RecordError) as cm:
            envmod.verify(aliased, book, ingress=False)
        self.assertEqual(cm.exception.code, "unauthorized")           # an unused-bit alias cannot reach verification
        got = verify_record(envmod.open_body(env, B, {}), book, envelope_from=A, envelope_iat=parse_ts(env["iat"]))
        self.assertEqual([s["actor"] for s in got["sigs"]], [A, B])          # the receiver's copy is normalized
        self.assertEqual(envelope_digest(env), digest)                        # the Envelope is as it was sent
        envmod.verify(env, book, ingress=False)                               # and still verifies

    def test_what_a_signature_covers_is_never_normalized_in_place(self):
        """§6.2: verification normalizes sigs[] on the verifier's own copy. A Record inside attached[] is covered by the
        signatures of the Record that carries it, and a Card that is being registered by the Envelope's: neither is
        touched, so both verify as often as they are checked."""
        t = now_ts()
        inner = new_record(self.B, "delegation", {"scope": ["command:*"]}, subject=self.A, iat=t - 60)
        sign_record(inner, self.B, "sig-1", self.b, signed_at=t - 60)
        later = sign_record(copy.deepcopy(inner), self.B, "sig-1", self.b, signed_at=t - 30)["sigs"][0]
        inner["sigs"] = [later] + inner["sigs"]          # one signer, twice, the later entry first (§6.2 allows both)
        outer = new_record(self.A, "payload", {"content_type": "application/aep.message+json", "data": {"text": "see attached"}},
                           attached=[inner], iat=t)
        sign_record(outer, self.A, "sig-1", self.a, signed_at=t)
        sent = canon.canonical(outer)
        for _ in range(2):
            verify_record(outer, self.keys, now=t)
        self.assertEqual(canon.canonical(outer), sent)
        # the chain evaluator reads attached[] and leaves it as it was attached
        self.assertEqual(authorize("command:anything", agent=self.A, owner=self.B, counterparty=self.B,
                                   delegations=outer["attached"], keys=self.keys, now=t), {})
        self.assertEqual(canon.canonical(outer), sent)
        verify_record(outer, self.keys, now=t)
        # a Card that its key signed twice, registered in an Envelope that covers it as it was sent
        k = K(222)
        card = make_card(k, iat=t)
        again = sign_record(copy.deepcopy(card), card["issuer"], "sig-1", k, signed_at=t + 1)["sigs"][0]
        card["sigs"] = [again] + card["sigs"]
        gw = Gateway("http://127.0.0.1:1", "x.agent")
        env = envmod.new_envelope(card["issuer"], gw.id, card, ttl=3600)
        envmod.sign(env, "sig-1", k)
        digest = envelope_digest(env)
        self.assertEqual(gw.send(env), "accepted")
        self.assertEqual(envelope_digest(env), digest)                            # the Envelope is as it was sent
        self.assertEqual(gw.send(env), "accepted")                                # so a repeat verifies again
        self.assertEqual(len(gw.resolve_local(card["issuer"])["card"]["sigs"]), 1)   # the Directory's copy is normalized

    def test_no_key_was_in_force_before_the_first_card(self):
        """§11.5: a signing key without valid_from is in force from the iat of the earliest version that lists it, so
        a signature dated before the Actor's first Card verifies under no key. The first version counts from 300 s
        before its iat, the clock allowance of §5, because the clock that judges a request now is not the one that
        dated the Card."""
        k, t = K(202), now_ts()
        X = actor_id(k.pub)
        book = KeyBook()
        book.add_card(make_card(k, iat=t))

        def signed(at):
            return sign_record(message_payload(X, "dated"), X, "sig-1", k, signed_at=at)
        verify_record(signed(t), book)
        verify_record(signed(t - 200), book)                                      # inside the allowance
        with self.assertRaises(RecordError) as cm:
            verify_record(signed(t - 3600), book)                                 # an hour before the Actor had a Card
        self.assertEqual(cm.exception.code, "unauthorized")
        env = envmod.new_envelope(X, self.B, signed(t), iat=t - 3600, ttl=7200)
        envmod.sign(env, "sig-1", k)
        with self.assertRaises(RecordError) as cm:
            envmod.verify(env, book, ingress=False)                               # an Envelope's signature likewise
        self.assertEqual(cm.exception.code, "unauthorized")
        # a request is judged now, by a clock that may run behind the one that dated the Card
        ahead = KeyBook()
        ahead.add_card(make_card(k, iat=t + 200))
        gw = actor_id(K(203).pub, "gateway")
        req = reqmod.make(X, "sig-1", k, "POST /v1/mailbox/sync", gw, {"cursor": "0", "limit": 5, "wait": 0}, iat=t)
        reqmod.verify(req, "POST /v1/mailbox/sync", gw, ahead, reqmod.ReplayCache(), now=t)

    def test_signed_at_bounds(self):
        rec = self._payload()
        env = envmod.new_envelope(self.A, self.B, rec, iat=now_ts() + 1000)   # sender signature 1000 s before iat
        with self.assertRaises(RecordError):
            verify_record(rec, self.keys, envelope_from=self.A, envelope_iat=parse_ts(env["iat"]))

    def test_revocation_subject_forms(self):
        """§7, §11.5: a key as <actor id>#<kid>; a Record pinned (one version) or unpinned (every version); a bare kid is invalid."""
        for subject in (key_ref(self.A, "sig-1"), f"{self.A}/01JC0000000000000000000000@2", f"{self.A}/01JC0000000000000000000000"):
            rev = new_record(self.A, "revocation", {"reason": "superseded", "effective_at": rfc3339(now_ts())}, ttl=None, subject=subject)
            sign_record(rev, self.A, "sig-1", self.a)
            verify_record(rev, self.keys)
        bare = new_record(self.A, "revocation", {"effective_at": rfc3339(now_ts())}, ttl=None, subject="sig-1")
        sign_record(bare, self.A, "sig-1", self.a)
        with self.assertRaises(RecordError):
            verify_record(bare, self.keys)

    def test_signed_but_malformed_is_refused(self):
        """§20: the reference reads the structural rules from the JSON Schema, so a Record that is validly signed and
        malformed is refused where it is checked: a body without the fields its type requires, a value of the wrong
        type, more than one of the alternatives that exclude each other."""
        def signed(rtype, body, **kw):
            return sign_record(new_record(self.A, rtype, body, **kw), self.A, "sig-1", self.a)

        ok = signed("payload", {"content_type": "application/x-test", "data": {}})
        verify_record(ok, self.keys)
        ref = f"{self.B}/01JC0000000000000000000000@1"
        for bad in (
            signed("payload", {}),                                                       # no content_type, no data
            signed("payload", {"content_type": "application/x-test"}),                   # none of data, data_bytes, data_ref
            signed("payload", {"content_type": "application/x-test", "data": {}, "data_bytes": "AAAA"}),   # two of them
            signed("payload", {"content_type": "no-slash", "data": {}}),
            signed("delegation", {}, subject=self.B),                                    # no scope
            signed("delegation", {"scope": []}, subject=self.B),
            signed("delegation", {"scope": ["command:*"], "constraints": {"max_amount": {"amount": 5, "currency": "KRW"}}},
                   subject=self.B),                                                      # money is a string (§6.2)
            signed("attestation", {"kind": "processed"}, subject=ref),                   # no at
            signed("attestation", {"kind": "delivered", "at": rfc3339(now_ts()), "claims": {}}, subject=ref),
            signed("revocation", {"reason": "superseded"}, ttl=None, subject=key_ref(self.A, "sig-1")),   # no effective_at
            signed("payload", {"content_type": "application/x-test", "data": {}}, parent=ref + "\n"),     # "$" is the end
            signed("revocation", {"effective_at": "2026-02-30T00:00:00Z"}, ttl=None, subject=key_ref(self.A, "sig-1")),   # no instant
            signed("delegation", {"scope": ["command:a\rb"]}, subject=self.B),           # "." is no line terminator (ECMA-262)
            signed("revocation", {"effective_at": rfc3339(now_ts())}, ttl=None, subject=key_ref(self.A, "k\ufeff")),   # `\s` is ECMA-262's
        ):
            with self.assertRaises(RecordError) as cm:
                verify_record(bad, self.keys)
            self.assertEqual(cm.exception.code, "invalid_request", bad["type"])
        card = make_card(self.a, enc=self.ae)
        card["body"]["supported"] = {}                                                   # supported.v is required
        resign(card, self.a, "sig-1", parse_ts(card["iat"]))
        with self.assertRaises(RecordError) as cm:
            verify_card_chain([card])
        self.assertEqual(cm.exception.code, "invalid_request")
        env = envmod.new_envelope(self.A, self.B, ok)
        envmod.sign(env, "", self.a)                                                     # an empty kid: a malformed sig (§8)
        with self.assertRaises(RecordError) as cm:
            envmod.verify(env, self.keys)
        self.assertEqual(cm.exception.code, "unauthorized")
        env = envmod.new_envelope(self.A, self.B, ok)
        env["evidence"] = ["a", "a"]                                                     # a member no rule of an Envelope names
        envmod.verify(envmod.sign(env, "sig-1", self.a), self.keys)
        verify_record(signed("revocation", {"effective_at": rfc3339(now_ts())}, ttl=None, subject=key_ref(self.A, "k\x1c")), self.keys)
        check_shape(make_card(K(90), kid="k\x1c"))                                     # and a Card's kid alike


class TestDelegation(unittest.TestCase):
    """§13: the mechanical chain evaluator."""

    def setUp(self):
        self.o, self.a, self.od = K(61), K(62), K(63)
        self.O, self.A, self.E = actor_id(self.o.pub, "person"), actor_id(self.a.pub), actor_id(K(64).pub)
        t = self.t = now_ts()
        self.keys = KeyBook()
        ocard = make_card(self.o, actor_type="person", iat=t - 100)
        # the Owner's device key, enrolled in the Owner's own Card (§11.1)
        ddeleg = new_record(self.O, "delegation", {"scope": [f"represent:{self.O}"], "key_kid": "owner-dev-1"}, subject=self.O, iat=t - 90, ttl=None)
        sign_record(ddeleg, self.O, "sig-1", self.o, signed_at=t - 90)
        ocard2 = make_card(self.o, actor_type="person", prev=ocard, iat=t - 90,
                           device_keys=[{"kid": "owner-dev-1", "pub": canon.b64u(self.od.pub), "delegation": f"{self.O}/{ddeleg['id']}@1"}])
        self.keys.add_card(verify_card_chain([ocard, ocard2]))
        self.keys.add_delegation(ddeleg)
        self.keys.add_card(make_card(self.a, owner=self.O, iat=t - 100))
        self.standing = new_record(self.O, "delegation", {"scope": ["command:*", "agree:*"], "audience": ["*"],
                                                           "constraints": {"max_amount": {"amount": "100000", "currency": "KRW"}}},
                                   subject=self.A, ttl=30 * 86400, iat=t - 80)
        sign_record(self.standing, self.O, "sig-1", self.o, signed_at=t - 80)

    def _command(self, date="2026-11-14"):
        """A command as exchange.v1 shapes it; (issuer, id, v) is the same whatever the date says."""
        rec = new_record(self.A, "command", {"action": "confirm", "expected_state": "agreed", "params": {"date": date}},
                         profile="exchange.v1", rid="01JC0000000000000000000000", iat=self.t,
                         subject=f"{self.E}/01JC0000000000000000000001@1")
        return sign_record(rec, self.A, "sig-1", self.a, signed_at=self.t)

    def _approval(self, scope, max_amount="50000", audience=None, parent=True, signer=None, exp=900, record=None):
        body = {"scope": [scope], "human": True, "constraints": {"max_amount": {"amount": max_amount, "currency": "KRW"}}}
        if record is not None:
            body["constraints"]["record_digest"] = record_digest(record)   # what the person was shown (§14.2)
        if audience:
            body["audience"] = audience
        if parent:
            body["parent"] = f"{self.O}/{self.standing['id']}@1"
        rec = new_record(self.O, "delegation", body, subject=self.A, ttl=exp, iat=self.t)
        key, kid = signer or (self.od, "owner-dev-1")
        return sign_record(rec, self.O, kid, key, signed_at=self.t)

    def test_chain(self):
        shown = self._command()
        cmd = f"command:{canon.record_ref(shown)}"
        self.assertEqual(cmd, f"command:{self.A}/01JC0000000000000000000000@1")
        approval = self._approval(cmd, record=shown)
        got = authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[self.standing, approval],
                        keys=self.keys, now=self.t, record=shown)
        self.assertEqual(got, {"max_amount": {"amount": "50000", "currency": "KRW"},      # the tightest cap wins
                               "record_digest": record_digest(shown)})
        # the standing delegation alone grants command:* with its own cap
        self.assertEqual(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[self.standing],
                                   keys=self.keys, now=self.t)["max_amount"]["amount"], "100000")
        # wrong verb, wrong target, wrong agent, expired, missing
        self.assertIsNone(authorize("disclose:cv", agent=self.A, owner=self.O, counterparty=self.E,
                                    delegations=[self.standing, approval], keys=self.keys, now=self.t))
        self.assertIsNone(authorize(cmd, agent=self.E, owner=self.O, counterparty=self.A,
                                    delegations=[self.standing, approval], keys=self.keys, now=self.t))
        self.assertIsNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[self.standing, approval],
                                    keys=self.keys, now=self.t + 40 * 86400))
        self.assertIsNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[], keys=self.keys, now=self.t))
        # audience: an approval for E alone does not authorize the same command toward F
        narrow = self._approval(cmd, audience=[self.E], parent=False, record=shown)   # an Owner-issued root on its own
        self.assertIsNotNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[narrow], keys=self.keys,
                                       now=self.t, record=shown))
        self.assertIsNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=actor_id(K(65).pub), delegations=[narrow],
                                    keys=self.keys, now=self.t, record=shown))
        # a delegation that names a parent is a link only when the parent is at hand (§13)
        self.assertIsNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[approval], keys=self.keys, now=self.t))
        # a child wider than its parent is not a link
        wide = self._approval(cmd, max_amount="500000", record=shown)
        self.assertIsNotNone(narrower(wide, self.standing))
        self.assertIsNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[wide], keys=self.keys,
                                    now=self.t, record=shown))
        self.assertEqual(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[self.standing, wide],
                                   keys=self.keys, now=self.t, record=shown)["max_amount"]["amount"], "100000")   # only the standing grant counts
        # a forged approval (signed by a key the Owner's Card does not list) is not a link
        forged = self._approval(cmd, signer=(K(66), "owner-dev-1"), parent=False, record=shown)
        self.assertIsNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[forged], keys=self.keys,
                                    now=self.t, record=shown))
        # revocation of the Owner's device key voids the approval it signed
        root = self._approval(cmd, parent=False, record=shown)
        self.assertIsNotNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[root], keys=self.keys,
                                       now=self.t, record=shown))
        self.keys.revoke(self.O, "owner-dev-1", self.t - 1)
        self.assertIsNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[root], keys=self.keys,
                                    now=self.t, record=shown))

    def test_an_approval_covers_one_content(self):
        """§13, §14.2: an approval pins the content the person was shown and not only its reference. The same
        (issuer, id, v) signed again with another date is not what was approved."""
        shown, other = self._command("2026-11-14"), self._command("2026-11-21")
        self.assertEqual(canon.record_ref(other), canon.record_ref(shown))          # one name, two contents
        cmd = f"command:{canon.record_ref(shown)}"
        args = dict(agent=self.A, owner=self.O, counterparty=self.E, keys=self.keys, now=self.t)
        only = [self._approval(cmd, parent=False, record=shown)]
        self.assertEqual(authorize(cmd, delegations=only, record=shown, **args)["record_digest"], record_digest(shown))
        self.assertIsNone(authorize(cmd, delegations=only, record=other, **args))   # the date was changed after approval
        self.assertIsNone(authorize(cmd, delegations=only, **args))                 # nothing to compare the approval with
        # an approval that names one reference and states no content authorizes nothing
        self.assertIsNone(authorize(cmd, delegations=[self._approval(cmd, parent=False)], record=shown, **args))
        # beside a standing grant, the changed command is left with that grant alone: its cap, and no person's consent
        both = [self.standing, self._approval(cmd, record=shown)]
        self.assertIn("record_digest", authorize(cmd, delegations=both, record=shown, **args))
        left = authorize(cmd, delegations=both, record=other, **args)
        self.assertEqual(left, {"max_amount": {"amount": "100000", "currency": "KRW"}})
        # the digest covers everything but sigs and attached, where the approval itself travels
        carried = dict(copy.deepcopy(shown), attached=only)
        self.assertEqual(record_digest(carried), record_digest(shown))
        self.assertNotEqual(record_digest(dict(shown, exp=rfc3339(self.t + 5))), record_digest(shown))
        # and a sub-delegation cannot point its parent's digest at another Record
        a, b = copy.deepcopy(only[0]), copy.deepcopy(only[0])
        b["body"]["constraints"]["record_digest"] = record_digest(other)
        self.assertIn("record_digest", narrower(b, a))

    def test_a_record_revocation_takes_effect_at_its_time(self):
        """§11.5: a revocation that names a Record and is dated ahead ends the Record at that moment and not before."""
        keys = copy.deepcopy(self.keys)
        rev = new_record(self.O, "revocation", {"reason": "superseded", "effective_at": rfc3339(self.t + 3600)}, ttl=None,
                         subject=f"{self.O}/{self.standing['id']}@1", iat=self.t)
        sign_record(rev, self.O, "sig-1", self.o, signed_at=self.t)
        verify_record(rev, keys, now=self.t)
        keys.apply_revocation(rev)
        cmd = f"command:{self.A}/01JC0000000000000000000000@1"
        args = dict(agent=self.A, owner=self.O, counterparty=self.E, delegations=[self.standing], keys=keys)
        verify_record(copy.deepcopy(self.standing), keys, now=self.t)               # still in force
        self.assertFalse(keys.record_revoked(self.standing, at=self.t + 3599))
        self.assertIsNotNone(authorize(cmd, now=self.t, **args))
        with self.assertRaises(RecordError):
            verify_record(copy.deepcopy(self.standing), keys, now=self.t + 3600)
        self.assertIsNone(authorize(cmd, now=self.t + 3600, **args))
        # asking whether a revocation is held is one look, not a pass over all of them: n taken read each one's reference
        # about once (a pass reads it n²/2 times); a copy with other content under the same reference is not held
        book, n, record_module = KeyBook(), 300, sys.modules["aep.record"]
        with mock.patch.object(record_module, "record_ref", wraps=record_module.record_ref) as ref_read:
            for i in range(n):
                book.apply_revocation(dict(copy.deepcopy(rev), id=f"rev-{i}"))
            self.assertTrue(book.holds_revocation(dict(copy.deepcopy(rev), id="rev-7")))
        self.assertLessEqual(ref_read.call_count, 3 * n)
        self.assertFalse(book.holds_revocation(dict(copy.deepcopy(rev), id="rev-7", body=dict(rev["body"], reason="other"))))

    def test_record_revocation_voids_a_delegation(self):
        """§6.1, §11.5: a revocation whose subject is issuer/id[@v] makes that delegation no longer a link."""
        cmd = f"command:{self.A}/01JC0000000000000000000000@1"
        keys = copy.deepcopy(self.keys)
        self.assertIsNotNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[self.standing],
                                       keys=keys, now=self.t))
        keys.revoke_record(self.O, self.standing["id"], None)          # every version
        self.assertIsNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=[self.standing],
                                    keys=keys, now=self.t))
        with self.assertRaises(RecordError):
            verify_record(self.standing, keys, now=self.t)
        # malformed delegations never raise out of the evaluator
        junk = [{"type": "delegation"}, {"type": "delegation", "body": 5, "issuer": self.O, "id": "x", "v": 1}, 7, None]
        self.assertIsNone(authorize(cmd, agent=self.A, owner=self.O, counterparty=self.E, delegations=junk, keys=keys, now=self.t))
        # a child of n scopes under a parent of n is judged in n lookups, not n * n comparisons (counted, not timed)
        from aep import delegation as mod
        n = 200
        parent = {"body": {"scope": [f"b:{i}" for i in range(n)] + ["a:*"]}}
        with mock.patch.object(mod, "split_scope", side_effect=mod.split_scope) as asked:
            self.assertIsNone(narrower({"body": {"scope": [f"a:{i}" for i in range(n)]}}, parent))
            self.assertIn("scope c:1", narrower({"body": {"scope": ["a:1", "c:1"]}}, parent))
        self.assertLessEqual(asked.call_count / (2 * n), 8)
        # the rule stands: the scope itself, or its verb for every target
        self.assertIsNone(narrower({"body": {"scope": ["b:7"]}}, parent))
        self.assertIn("scope b:x", narrower({"body": {"scope": ["b:x"]}}, parent))
        self.assertIn("scope a:1", narrower({"body": {"scope": ["a:1"]}}, {"body": {"scope": ["a:2"]}}))

    def test_only_who_may_narrow_a_grant_makes_a_link(self):
        """§13: a delegation under a parent is a link when its issuer is the parent's subject, handing its authority on,
        or the parent's own issuer narrowing that grant for the same subject, which is what an Owner's approval over
        its standing delegation is. Anyone else's delegation under it is not a link, however narrow."""
        shown = self._command()
        cmd = f"command:{canon.record_ref(shown)}"
        s, b = K(223), K(224)
        S, B = actor_id(s.pub), actor_id(b.pub)
        self.keys.add_card(make_card(s, iat=self.t - 100))
        self.keys.add_card(make_card(b, iat=self.t - 100))

        def under(parent, issuer, key, subject):
            body = {"scope": [cmd], "parent": canon.record_ref(parent),
                    "constraints": {"max_amount": {"amount": "50000", "currency": "KRW"}, "record_digest": record_digest(shown)}}
            rec = new_record(issuer, "delegation", body, subject=subject, ttl=900, iat=self.t)
            return sign_record(rec, issuer, "sig-1", key, signed_at=self.t)

        def chain(agent, *delegations):
            return authorize(cmd, agent=agent, owner=self.O, counterparty=self.E, delegations=list(delegations),
                             keys=self.keys, now=self.t, record=shown)
        # the Owner narrows its own grant: a link, and the chain carries the digest of what was shown
        self.assertEqual(chain(self.A, self.standing, self._approval(cmd, record=shown))["record_digest"], record_digest(shown))
        # a stranger writes the same leaf under the Owner's grant: not a link. What authorizes is the standing grant,
        # which carries no digest, and the stranger's leaf by itself is nothing
        stranger = under(self.standing, S, s, self.A)
        self.assertEqual(chain(self.A, self.standing, stranger), {"max_amount": {"amount": "100000", "currency": "KRW"}})
        self.assertIsNone(chain(self.A, stranger))
        # authority handed on is a link: the Agent, to whom the grant was made, delegates to another Agent
        onward = new_record(self.A, "delegation", {"scope": ["command:*"], "parent": canon.record_ref(self.standing),
                                                    "constraints": {"max_amount": {"amount": "70000", "currency": "KRW"}}},
                            subject=B, ttl=3600, iat=self.t)
        sign_record(onward, self.A, "sig-1", self.a, signed_at=self.t)
        self.assertEqual(chain(B, self.standing, onward)["max_amount"]["amount"], "70000")
        # the one who handed it on narrows it for the same subject: a link. A stranger doing the same: not one
        self.assertEqual(chain(B, self.standing, onward, under(onward, self.A, self.a, B))["record_digest"], record_digest(shown))
        self.assertNotIn("record_digest", chain(B, self.standing, onward, under(onward, S, s, B)))


class TestGatewayFlows(Base):
    def _agents(self, name_a, name_b, url_a=URL1, url_b=URL1):
        A = Agent(url_a, handle=f"{name_a}.{'one' if url_a == URL1 else 'two'}.agent")
        B = Agent(url_b, handle=f"{name_b}.{'one' if url_b == URL1 else 'two'}.agent")
        A.register()
        B.register()
        return A, B

    def test_a1_core_flow_and_delivered(self):
        """A.1 / A.3: resolve by handle, send sealed, sync, ack, delivered back to the sender (§20 tests 4, 10, 16, 18)."""
        A, B = self._agents("alice", "bob")
        card = A.resolve_handle("@bob.one.agent")
        self.assertEqual(card["issuer"], B.id)
        env = A.send_text(B.id, "Dinner next week?", summary="Dinner next week?")
        self.assertIn("enc", env)
        got = B.sync(wait=2)
        self.assertEqual(got[0][1]["body"]["data"]["text"], "Dinner next week?")
        self.assertEqual(canon.canonical(got[0][0]), canon.canonical(env))   # bytes preserved by the Gateway
        B.ack()
        self.assertEqual(B.sync(wait=0), [])                                 # delete after ack, cursor advanced
        A.sync(wait=3)
        self.assertIn(env["id"], A.delivered)
        att = A.delivered[env["id"]]
        self.assertEqual(att["issuer"], self.gw1.id)
        self.assertEqual(att["subject"], f"env:{A.id}/{env['id']}")
        self.assertEqual(att["body"]["claims"]["envelopes"], [{"id": env["id"], "digest": envelope_digest(env)}])
        before = len(self.gw1.outbox) + sum(len(m.entries) for m in self.gw1.mailboxes.values())
        A.ack()
        self.assertEqual(A.sync(wait=0), [])                                 # no receipt for a receipt
        after = len(self.gw1.outbox) + sum(len(m.entries) for m in self.gw1.mailboxes.values())
        self.assertLessEqual(after, before)                                  # and none was generated anywhere
        # a receipt is a Gateway control message, never a published Record (§9.3)
        with self.assertRaises(ClientError) as cm:
            _http("GET", f"{URL1}/v1/records/{att['issuer']}/{att['id']}")
        self.assertEqual(cm.exception.problem["code"], "not_found")
        # an unknown content type travels uninterpreted (test 10)
        rec = new_record(A.id, "payload", {"content_type": "application/vnd.example+json", "data": {"k": 1}})
        sign_record(rec, A.id, A.kid, A.sig)
        A.send_record(B.id, rec)
        got = B.sync(wait=2)
        self.assertEqual(got[0][1]["body"]["content_type"], "application/vnd.example+json")
        B.ack()
        # an answer names what it answers in the Record's parent (§6.2); the message format has no field for it (§7)
        asked = canon.record_ref(A.sent_records[env["id"]])
        B.send_text(A.id, "Thursday works.", reply_to=asked)
        answers = [r for _, r in A.sync(wait=2) if r.get("type") == "payload"]
        self.assertEqual(answers[0]["parent"], asked)
        self.assertEqual(answers[0]["body"]["data"], {"text": "Thursday works."})
        A.ack()

    def test_4_dedup_and_conflict(self):
        A, B = self._agents("carol", "dan")
        env = A.send_text(B.id, "once", encrypt=False)
        again = _http("POST", f"{URL1}/v1/send", env)
        self.assertEqual(again["accepted"], [env["id"]])                     # the first answer, unchanged
        self.assertEqual(len(self.gw1.mailboxes[B.id].entries), 1)
        rec = message_payload(A.id, "other")
        sign_record(rec, A.id, A.kid, A.sig)
        other = envmod.new_envelope(A.id, B.id, rec, eid=env["id"])
        envmod.sign(other, A.kid, A.sig)
        res = _http("POST", f"{URL1}/v1/send", other)
        self.assertEqual(res["rejected"][0]["error"]["code"], "conflict")
        got = B.sync(wait=1)
        self.assertEqual(len(got), 1)
        B.ack()
        # a Record resent in a new Envelope after re-signing collapses at the Record layer
        resend = envmod.new_envelope(A.id, B.id, sign_record(copy.deepcopy(A.sent_records[env["id"]]), A.id, A.kid, A.sig))
        envmod.sign(resend, A.kid, A.sig)
        _http("POST", f"{URL1}/v1/send", resend)
        again = B.sync(wait=1)
        self.assertEqual(len([r for r in B.records.values() if r["type"] == "payload"]), 1)
        # and is not handed on a second time (§10.7: dedup by (issuer, id, v), then process)
        self.assertEqual([r["type"] for _, r in again], ["_duplicate"])
        self.assertEqual(len(B.inbox), 1)
        B.ack()
        # a repeat has its first answer whatever the recipient's policy says since; new mail is judged by it (§10.4, §12.2)
        B.set_policy([], [A.id], 0)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", env)["accepted"], [env["id"]])
        self.assertEqual(_http("POST", f"{URL1}/v1/send", other)["rejected"][0]["error"]["code"], "conflict")
        with self.assertRaises(ClientError) as cm:
            A.send_text(B.id, "new mail")
        self.assertEqual(cm.exception.problem["code"], "forbidden")

    def test_6_problem_details(self):
        res = _http("POST", f"{URL1}/v1/send", {"v": 1, "id": "x", "from": "nobody"})
        err = res["rejected"][0]["error"]
        self.assertEqual(err["type"], "urn:aep:error:invalid_request")
        self.assertIn("retryable", err)
        with self.assertRaises(ClientError) as cm:
            _http("GET", f"{URL1}/v1/actors/agent:z6MkUnknownActor")
        self.assertEqual(cm.exception.problem["code"], "not_found")
        # An error answer with no Error in its body (§8), as a proxy before a Gateway gives one, is a failure for now.
        for body in (b"", b"null", b'{"message": "Service Unavailable"}'):
            failed = urllib.error.HTTPError(URL1, 503, "Service Unavailable", {}, io.BytesIO(body))
            with mock.patch("aep.client._OPENER.open", side_effect=failed), self.assertRaises(ClientError) as cm:
                _http("GET", f"{URL1}/v1/actors/agent:z6MkUnknownActor")
            problem = cm.exception.problem
            self.assertEqual((problem.get("code"), problem.get("retryable")), ("unavailable", True), body)
        # The client follows no redirect (Profiles §4.2 allows at most one, to https): a 302 is an answer with no Error.
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Elsewhere(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", f"{URL1}/v1/handles/nobody.one.agent")
                self.send_header("Content-Length", "0")
                self.end_headers()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Elsewhere)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(ClientError) as cm:
                _http("GET", f"http://127.0.0.1:{srv.server_address[1]}/v1/handles/nobody.one.agent")
            self.assertEqual(cm.exception.problem["code"], "unavailable")
            self.assertIn(f"HTTP 302 to {URL1}/v1/handles/nobody.one.agent, which this client does not follow,", cm.exception.problem["detail"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_8_handles(self):
        """§4.2: first come, first served, and a rejected Card leaves nothing behind (no half-registered state)."""
        A = Agent(URL1, handle="erin.one.agent")
        A.register()
        B = Agent(URL1, handle="erin.one.agent")
        with self.assertRaises(ClientError) as cm:
            B.register()
        self.assertEqual(cm.exception.problem["code"], "conflict")
        self.assertNotIn(B.id, self.gw1.hosted)
        self.assertNotIn(B.id, self.gw1.mailboxes)
        self.assertNotIn(B.id, self.gw1.chains)
        self.assertEqual(self.gw1.handles["erin.one.agent"], A.id)
        with self.assertRaises(ClientError) as cm:
            A.resolve_handle("@nobody.one.agent")
        self.assertEqual(cm.exception.problem["code"], "not_found")
        # a handle ends in .agent and is resolved at the Gateway that issues its scope, never through the DNS (§4.2)
        self.assertEqual(_http("GET", f"{URL1}/v1/handles/erin.one.agent")["card"]["issuer"], A.id)
        self.assertEqual(A.resolve_handle("@Erin.One.Agent")["issuer"], A.id)        # case is folded before lookup
        with self.assertRaises(ClientError) as cm:
            A.resolve_handle("@erin.example.com")
        self.assertEqual(cm.exception.problem["code"], "invalid_request")
        with self.assertRaises(ClientError) as cm:                   # a scope no Gateway on the list issues
            A.resolve_handle("@erin.nowhere.agent")
        self.assertEqual(cm.exception.problem["code"], "not_found")
        with self.assertRaises(ClientError) as cm:                   # no per-domain route: a handle is resolved at /v1/handles only
            _http("GET", f"{URL1}/.well-known/aep/agent/erin")
        self.assertEqual(cm.exception.problem["code"], "not_found")
        for h in ("alice.agent", "alice.acme.agent", "a-1.b2.agent", "kra.agent", "ab.gw.agent", "xn-a.agent", "11vask.agent", "7orvane.agent", "12.gw.agent"):
            self.assertEqual(check_handle(h), h)
        for h in ("agent", "alice.example.com", "alice..agent", "-a.agent", "a-.agent", "Alice.agent", "a" * 64 + ".agent",
                  "alice.agent."):
            with self.assertRaises(RecordError):
                check_handle(h)
        # In scope agent a name has at least three characters and at least one letter, anywhere in it, and no label of
        # any handle begins xn-- (§4.2): the hosted rule, for every Actor.
        for h in ("kr.agent", "x.agent", "4q.agent", "1004.agent", "000123.agent", "xn--abc.agent", "alice.xn--abc.agent"):
            with self.assertRaises(RecordError, msg=h):
                check_handle(h)
        with self.assertRaises(RecordError):                         # nor does a Card carry one
            check_shape(make_card(K(95), handles=["kr.agent"]))
        self.assertEqual([is_scope(s) for s in ("agent", "gw.agent", "a.agent", "xn--a.agent", "b.xn--a.agent")], [True, True, True, False, False])
        with self.assertRaises(ValueError):                          # a Card cannot carry a handle outside .agent
            check_shape(make_card(K(95), handles=["erin.example.com"]))
        with self.assertRaises(ValueError):                          # nor a Gateway issue under another suffix
            Gateway("http://127.0.0.1:1", "gw.example.com")
        self.assertEqual(Gateway("http://127.0.0.1:1", "agent").scope, "agent")     # @name.agent
        # a handle under a scope this Gateway does not issue is a claim: accepted in the Card, resolved nowhere here
        C = Agent(URL1, handle="erin.two.agent")
        C.register()
        self.assertNotIn("erin.two.agent", self.gw1.handles)
        with self.assertRaises(ClientError):
            A.resolve_handle("@erin.two.agent")

    def test_9_revocation(self):
        A, B = self._agents("frank", "grace")
        rev = new_record(A.id, "revocation", {"reason": "compromise", "effective_at": rfc3339(now_ts())},
                         ttl=None, subject=key_ref(A.id, A.kid))
        sign_record(rev, A.id, A.kid, A.sig)
        env = envmod.new_envelope(A.id, A.gw_id, rev, ttl=3600)
        envmod.sign(env, A.kid, A.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", env)["accepted"], [env["id"]])
        with self.assertRaises(ClientError) as cm:
            A.send_text(B.id, "after revocation")
        self.assertEqual(cm.exception.problem["code"], "key_revoked")
        # the revoked key can no longer publish a Card version either (§11.5)
        thief = make_card(A.sig, kid=A.kid, enc=A.enc, prev=A.card,
                          endpoints=[{"kind": "relay", "gateway": GW_EVIL, "url": "https://evil/v1"}])
        tenv = envmod.new_envelope(A.id, A.gw_id, thief, ttl=3600)
        envmod.sign(tenv, A.kid, A.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", tenv)["rejected"][0]["error"]["code"], "key_revoked")
        self.assertEqual(_http("GET", f"{URL1}/v1/actors/{A.id}")["card"]["v"], 1)
        feed = _http("GET", f"{URL1}/v1/revocations?since=")
        self.assertEqual(feed["next_since"], str(len(self.gw1.revocations)))   # since is a position in the feed
        self.assertTrue(any(r["subject"] == key_ref(A.id, A.kid) and r["issuer"] == A.id for r in feed["revocations"]))
        self.assertTrue(any(r["subject"] == key_ref(A.id, A.kid) for r in _http("GET", f"{URL1}/v1/actors/{A.id}")["revocations"]))
        # a stranger cannot revoke A's key
        rogue = new_record(B.id, "revocation", {"reason": "compromise", "effective_at": rfc3339(now_ts())},
                           ttl=None, subject=key_ref(A.id, A.kid))
        sign_record(rogue, B.id, B.kid, B.sig)
        env = envmod.new_envelope(B.id, B.gw_id, rogue, ttl=3600)
        envmod.sign(env, B.kid, B.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", env)["rejected"][0]["error"]["code"], "unauthorized")
        # but anyone may forward A's own revocation to a Gateway that lacks it (§11.5): the Record counts, not the messenger
        self.assertFalse(self.gw2.keys.is_revoked(A.id, A.kid))
        fwd = envmod.new_envelope(B.id, self.gw2.id, rev, ttl=3600)
        envmod.sign(fwd, B.kid, B.sig)
        res = _http("POST", f"{URL2}/v1/send", {"envelopes": [fwd], "cards": [B.card, A.card]})
        self.assertEqual(res["accepted"], [fwd["id"]])
        self.assertTrue(self.gw2.keys.is_revoked(A.id, A.kid))
        # a delegation, by contrast, is its issuer's publication: forwarded by someone else it is refused (§11.3)
        gift = new_record(B.id, "delegation", {"scope": [f"represent:{B.id}"], "audience": ["*"]}, subject=A.id)
        sign_record(gift, B.id, B.kid, B.sig)
        stranger = Agent(URL2, handle="hank.two.agent")
        stranger.register()
        fenv = envmod.new_envelope(stranger.id, self.gw2.id, gift, ttl=3600)
        envmod.sign(fenv, stranger.kid, stranger.sig)
        res = _http("POST", f"{URL2}/v1/send", {"envelopes": [fenv], "cards": [stranger.card, B.card]})
        self.assertEqual(res["rejected"][0]["error"]["code"], "unauthorized")

    def test_11_signed_requests(self):
        A, B = self._agents("heidi", "ivan")
        req = A._request("POST /v1/mailbox/sync", {"cursor": "0", "limit": 5, "wait": 0})
        _http("POST", f"{URL1}/v1/mailbox/sync", req)
        with self.assertRaises(ClientError) as cm:                           # replayed rid
            _http("POST", f"{URL1}/v1/mailbox/sync", req)
        self.assertEqual(cm.exception.problem["code"], "conflict")
        with self.assertRaises(ClientError) as cm:                           # a sync request on the ack route
            _http("POST", f"{URL1}/v1/mailbox/ack", A._request("POST /v1/mailbox/sync", {"cursor": "0"}))
        self.assertEqual(cm.exception.problem["code"], "unauthorized")
        self.assertEqual(A.set_policy([], [B.id], 0)["version"], 1)
        with self.assertRaises(ClientError) as cm:                           # stale base_version
            A.set_policy([], [], 0)
        self.assertEqual(cm.exception.problem["code"], "conflict")
        with self.assertRaises(ClientError) as cm:                           # blocked sender
            B.send_text(A.id, "blocked?")
        self.assertEqual(cm.exception.problem["code"], "forbidden")
        # ids are opaque: a UUIDv7 rid after a ULID rid is applied like any other request (§4.3, §10.4)
        uuid_rid = "0193a7c0-0000-7000-8000-000000000001"
        req = reqmod.make(A.id, A.kid, A.sig, "POST /v1/policy", A.gw_id, {"base_version": 1, "allow": [], "block": []}, rid=uuid_rid)
        self.assertEqual(_http("POST", f"{URL1}/v1/policy", req)["version"], 2)
        B.send_text(A.id, "unblocked", encrypt=False)
        got = A.sync(wait=2)
        self.assertEqual(got[0][1]["body"]["data"]["text"], "unblocked")
        A.ack()
        A.ack("0")                                                           # never moves backward
        self.assertEqual(self.gw1.mailboxes[A.id].acks[A.kid], 1)
        # a limit outside 1 to 100 is clamped, not refused (§10.1): a negative one brings one of the two Envelopes held
        # (-2, so that a Gateway which cuts its page with the number as it came brings none)
        B.send_text(A.id, "one", encrypt=False)
        B.send_text(A.id, "two", encrypt=False)
        below = A._request("POST /v1/mailbox/sync", {"cursor": "1", "limit": -2})
        self.assertEqual(len(_http("POST", f"{URL1}/v1/mailbox/sync", below)["envelopes"]), 1)

    def test_16_cursor_recovery(self):
        """§20 test 16, one device: a fresh client with the same key resumes from the last acked cursor."""
        A, B = self._agents("judy", "kim")
        A.send_text(B.id, "one", encrypt=False)
        A.send_text(B.id, "two", encrypt=False)
        got = B.sync(wait=2, limit=1)
        self.assertEqual(len(got), 1)
        cursor_after_first = B.cursor
        # "crash": a fresh client with the same keys resumes from the last acked cursor
        B2 = Agent(URL1, seed=None)
        B2.sig, B2.enc, B2.id, B2.card, B2.keys = B.sig, B.enc, B.id, B.card, B.keys
        B2.cursor = "0"
        self.assertEqual([r["body"]["data"]["text"] for e, r in B2.sync(wait=1)], ["one", "two"])
        B2.ack(cursor_after_first)
        B3 = Agent(URL1, seed=None)
        B3.sig, B3.enc, B3.id, B3.card, B3.keys, B3.cursor = B.sig, B.enc, B.id, B.card, B.keys, cursor_after_first
        self.assertEqual([r["body"]["data"]["text"] for e, r in B3.sync(wait=1)], ["two"])
        B3.ack()

    def test_owner_delegation_batch(self):
        """§9.1: a Card naming an owner is accepted only with the Owner's delegation held or in the same batch."""
        owner = SigningKey.generate()
        O = actor_id(owner.pub, "person")
        A = Agent(URL1, handle="olive.one.agent")
        card = make_card(A.sig, enc=A.enc, owner=O, handles=["olive.one.agent"],
                         endpoints=[{"kind": "relay", "gateway": A.gw_id, "url": URL1 + "/v1"}])
        env = envmod.new_envelope(A.id, A.gw_id, card, ttl=3600)
        envmod.sign(env, A.kid, A.sig)
        res = _http("POST", f"{URL1}/v1/send", env)
        self.assertEqual(res["rejected"][0]["error"]["code"], "unauthorized")
        ocard = make_card(owner, actor_type="person")

        def owner_delegation(scope, **kw):
            d = new_record(O, "delegation", {"scope": scope, "audience": ["*"]}, subject=A.id, **kw)
            sign_record(d, O, "sig-1", owner)
            e = envmod.new_envelope(O, A.gw_id, d, ttl=3600)
            envmod.sign(e, "sig-1", owner)
            return d, e

        # the wrong grant does not count: a published delegation must say the Agent speaks for its issuer (§9.1, §13)
        narrow, nenv = owner_delegation(["disclose:cv"], ttl=30 * 86400)
        res = _http("POST", f"{URL1}/v1/send", {"envelopes": [nenv, env], "cards": [ocard]})
        self.assertEqual({r["id"]: r["error"]["code"] for r in res["rejected"]}, {nenv["id"]: "unauthorized", env["id"]: "unauthorized"})
        # neither does an expired one
        stale, senv = owner_delegation([f"represent:{O}"], iat=now_ts() - 7200, ttl=3600)
        res = _http("POST", f"{URL1}/v1/send", {"envelopes": [senv, env], "cards": [ocard]})
        self.assertEqual({r["id"] for r in res["rejected"]}, {senv["id"], env["id"]})
        # the batch is no transaction: the right delegation lands and the Card lands with it (§9.1)
        deleg, denv = owner_delegation([f"represent:{O}"], ttl=30 * 86400)
        res = _http("POST", f"{URL1}/v1/send", {"envelopes": [denv, env], "cards": [ocard]})
        self.assertEqual(res["accepted"], [denv["id"], env["id"]])
        self.assertEqual(_http("GET", f"{URL1}/v1/actors/{A.id}")["card"]["body"]["owner"], O)
        # and once the Owner revokes the grant, the next Card version is refused again
        rev = new_record(O, "revocation", {"effective_at": rfc3339(now_ts())}, ttl=None, subject=f"{O}/{deleg['id']}")
        sign_record(rev, O, "sig-1", owner)
        renv = envmod.new_envelope(O, A.gw_id, rev, ttl=3600)
        envmod.sign(renv, "sig-1", owner)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", renv)["accepted"], [renv["id"]])
        card2 = make_card(A.sig, enc=A.enc, owner=O, handles=["olive.one.agent"], prev=card,
                          endpoints=[{"kind": "relay", "gateway": A.gw_id, "url": URL1 + "/v1"}])
        env2 = envmod.new_envelope(A.id, A.gw_id, card2, ttl=3600)
        envmod.sign(env2, A.kid, A.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", env2)["rejected"][0]["error"]["code"], "unauthorized")

    def test_one_relay_endpoint(self):
        A = Agent(URL1, handle="paul.one.agent")
        card = make_card(A.sig, enc=A.enc, endpoints=[{"kind": "relay", "gateway": A.gw_id, "url": URL1 + "/v1"},
                                                      {"kind": "relay", "gateway": self.gw2.id, "url": URL2 + "/v1"}])
        with self.assertRaises(RecordError):
            verify_record(card, KeyBook(), self_card=True)

    def test_endpoint_address_is_a_public_host(self):
        """§18.1 #10: an endpoint is taken at an address that is a public host's. `is_global` alone takes a multicast
        and a site-local address; neither is a host to connect to."""
        gw = Gateway("http://127.0.0.1:1", "x.agent")
        for host in ("224.0.0.1", "233.252.0.1", "239.255.255.255", "[ff02::1]", "[fec0::1]",
                     "10.0.0.5", "127.0.0.1", "169.254.1.1", "198.51.100.7", "[::1]", "[fd00::1]", "[2001:db8::1]"):
            self.assertFalse(gw._endpoint_allowed(f"https://{host}/v1"), host)
        for host in ("1.1.1.1", "93.184.215.14", "198.51.99.7", "[2606:4700:4700::1111]"):
            self.assertTrue(gw._endpoint_allowed(f"https://{host}/v1"), host)

    def test_dead_letter_rejected(self):
        """§12: an outbox that dead-letters an Envelope sends its hosted sender a signed rejected."""
        A = Agent(URL1, handle="quinn.one.agent")
        A.register()
        B = Agent(URL2, handle="rosa.two.agent")
        B.register()
        rec = message_payload(A.id, "too late")
        sign_record(rec, A.id, A.kid, A.sig)
        env = envmod.new_envelope(A.id, B.id, rec, ttl=1)
        envmod.sign(env, A.kid, A.sig)
        A.sent[env["id"]] = env
        self.gw1.learn_chain([B.card])
        with self.gw1.lock:
            self.gw1.outbox.append({"env": env, "attempts": 0, "next": time.time() + 3600, "inflight": False})   # never attempted
        time.sleep(2.5)   # exp is whole seconds: now > exp needs more than a second
        with self.gw1.lock:
            for o in self.gw1.outbox:
                o["next"] = 0
        self.gw1.flush_outbox()
        got = A.sync(wait=1)
        kinds = [(r["type"], r["body"].get("kind")) for e, r in got]
        self.assertIn(("attestation", "rejected"), kinds)
        self.assertIn(env["id"], A.failed)
        self.assertEqual(A.failed[env["id"]]["body"]["error"]["code"], "expired")
        A.ack()

    def test_18_cross_gateway(self):
        """§10.4 across Gateways: queued at the sender's home, forwarded unchanged, delivered returned (§20 test 18)."""
        A, B = self._agents("leo", "mia", URL1, URL2)
        B_card = A.resolve_handle("@mia.two.agent")
        self.assertEqual(B_card["issuer"], B.id)
        env = A.send_text(B.id, "across", summary="across")
        got = B.sync(wait=5)
        self.assertEqual(got[0][1]["body"]["data"]["text"], "across")
        self.assertEqual(canon.canonical(got[0][0]), canon.canonical(env))
        B.ack()
        A.sync(wait=8)
        self.assertIn(env["id"], A.delivered)
        self.assertEqual(A.delivered[env["id"]]["issuer"], self.gw2.id)       # the recipient's Gateway signs it
        A.ack()
        # no open relay: a stranger cannot submit for a recipient hosted elsewhere through gw1
        C = Agent(URL2, handle="nico.two.agent")
        C.register()
        rec = message_payload(C.id, "via the wrong gateway")
        sign_record(rec, C.id, C.kid, C.sig)
        e = envmod.new_envelope(C.id, B.id, rec)
        envmod.sign(e, C.kid, C.sig)
        res = _http("POST", f"{URL1}/v1/send", {"envelopes": [e], "cards": [C.card, B.card]})
        self.assertEqual(res["rejected"][0]["error"]["code"], "forbidden")

    def test_18b_forged_delivered_ignored(self):
        """§7, §10.1: a delivered counts only from the Gateway the recipient's Card names; actor_type gateway proves nothing."""
        A, B = self._agents("eve", "fay")
        env = A.send_text(B.id, "hello")
        rogue, renc = SigningKey.generate(), EncKey.generate()
        rcard = make_card(rogue, actor_type="gateway", kid="gw-sig-1", enc=renc,
                          endpoints=[{"kind": "relay", "gateway": self.gw1.id, "url": URL1 + "/v1"}])
        R = rcard["issuer"]
        renv = envmod.new_envelope(R, self.gw1.id, rcard, ttl=3600)
        envmod.sign(renv, "gw-sig-1", rogue)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", renv)["accepted"], [renv["id"]])
        att = new_record(R, "attestation", {"kind": "delivered", "at": rfc3339(now_ts()),
                         "claims": {"mailbox": B.id, "envelopes": [{"id": env["id"], "digest": envelope_digest(env)}],
                                    "cursor_from": "1", "cursor_to": "1", "accepted_at": rfc3339(now_ts())}},
                         ttl=None, subject=env_ref(A.id, env["id"]))
        sign_record(att, R, "gw-sig-1", rogue)
        fenv = envmod.new_envelope(R, A.id, att, ttl=3600)
        envmod.sign(fenv, "gw-sig-1", rogue)
        _http("POST", f"{URL1}/v1/send", fenv)
        A.sync(wait=1)
        self.assertNotIn(env["id"], A.delivered)                             # forged receipt ignored
        B.sync(wait=1)
        B.ack()
        A.sync(wait=2)
        self.assertEqual(A.delivered[env["id"]]["issuer"], self.gw1.id)      # the real one is accepted
        A.ack()

    def test_18c_delivered_from_home_at_send_time(self):
        """§7: after the recipient re-homes, a receipt from the Gateway its Card named when the Envelope was sent still counts."""
        A, B = self._agents("ola", "pim")
        def lossy(method, url, payload=None):
            res = _http(method, url, payload)
            if url.endswith("/v1/send"):
                raise TimeoutError("the answer was lost")
            return res
        with mock.patch("aep.client._http", lossy), self.assertRaises(TimeoutError) as lost:
            A.send_text(B.id, "before the move")
        # B publishes a new Card version naming gw2 as home; A learns it before its resend and the receipt (XR16 2a)
        moved = make_card(B.sig, enc=B.enc, prev=B.card, handles=["pim.one.agent"],
                          endpoints=[{"kind": "relay", "gateway": self.gw2.id, "url": URL2 + "/v1"}])
        A.keys.add_card(moved)
        eid = lost.exception.envelope["id"]
        with mock.patch("aep.client._http", lambda method, url, payload=None: {"accepted": [eid]}):
            env = A.resend(lost.exception.envelope, lost.exception.record)
        self.assertEqual(A.sent_v[env["id"]], B.card["v"])
        self.assertEqual(A.keys.home_gateway(B.id), self.gw2.id)
        B.sync(wait=2)
        B.ack()                                                                          # gw1 (old home) issues delivered
        A.sync(wait=3)
        self.assertEqual(A.delivered[env["id"]]["issuer"], self.gw1.id)
        # §12.1: the new Home's delivered for the same Envelope, once it passed the checks, is ignored; the first is kept
        second = {"issuer": self.gw2.id, "body": {"kind": "delivered",
                  "claims": {"envelopes": [{"id": env["id"], "digest": envelope_digest(A.sent[env["id"]])}]}}}
        A._receipt(second)
        self.assertEqual(A.delivered[env["id"]]["issuer"], self.gw1.id)
        A.ack()

    def test_18d_delivered_from_a_home_verified_after_the_send(self):
        """§7: a receipt from the Home of any version verified since the send counts, a later move notwithstanding; one
        from a Home named only before the version used at the send does not."""
        A, B = self._agents(random_label(), random_label())
        env = A.send_text(B.id, "before two moves")
        ends = lambda gw, url: [{"kind": "relay", "gateway": gw.id, "url": url + "/v1"}]
        v2 = make_card(B.sig, enc=B.enc, prev=B.card, handles=B.card["body"]["handles"], endpoints=ends(self.gw2, URL2))
        v3 = make_card(B.sig, enc=B.enc, prev=v2, handles=B.card["body"]["handles"], endpoints=ends(self.gw3, URL3))
        A.keys.add_card(v2)
        A.keys.add_card(v3)                                                      # A verified v2 (gw2), then v3 (gw3)
        receipt = lambda gw, eid: {"issuer": gw.id, "body": {"kind": "delivered",
                                   "claims": {"envelopes": [{"id": eid, "digest": envelope_digest(env)}]}}}
        A._receipt(receipt(self.gw2, env["id"]))
        self.assertEqual(A.delivered[env["id"]]["issuer"], self.gw2.id)
        # the same bytes as sent under v3: gw1 (v1) and gw2 (v2) were Homes only before, so neither counts
        A.sent["later"], A.sent_v["later"] = env, 3
        A._receipt(receipt(self.gw1, "later"))
        A._receipt(receipt(self.gw2, "later"))
        self.assertNotIn("later", A.delivered)
        A._receipt(receipt(self.gw3, "later"))
        self.assertEqual(A.delivered["later"]["issuer"], self.gw3.id)
        # sent under a version a recovery has since replaced with a lower v: the current Home still counts
        A.sent["gone"], A.sent_v["gone"] = env, 9
        A._receipt(receipt(self.gw3, "gone"))
        self.assertEqual(A.delivered["gone"]["issuer"], self.gw3.id)

    def test_expired_card_sender_rejected(self):
        """§10.4: a sender whose current Card version has expired must publish a new one before it can send."""
        A = Agent(URL1, handle="ulf.one.agent", card_ttl=1)
        B = Agent(URL1, handle="vera.one.agent")
        A.register()
        B.register()
        time.sleep(2.1)                                                      # exp is whole seconds
        with self.assertRaises(ClientError) as cm:
            A.send_text(B.id, "still works?", encrypt=False)
        self.assertEqual(cm.exception.problem["code"], "expired")
        A.card_ttl = 30 * 86400
        A.register()                                                         # v2 with a fresh exp: sending works again
        A.send_text(B.id, "works again", encrypt=False)
        self.assertEqual(B.sync(wait=2)[0][1]["body"]["data"]["text"], "works again")
        B.ack()

    def test_poison_envelope_does_not_wedge_the_mailbox(self):
        """§11.4, §18.1: an Envelope the Gateway accepts but the recipient cannot open is reported and skipped."""
        A, B = self._agents("xander", "yara")
        rec = message_payload(A.id, "garbage inside")
        sign_record(rec, A.id, A.kid, A.sig)
        env = envmod.new_envelope(A.id, B.id, rec)
        envmod.seal(env, [(B.id, B.keys.enc_key(B.id) if B.keys.enc_key(B.id) else A.keys.enc_key(B.id))])
        env["body"] = canon.b64u(b"\x00" * 40)                       # well-formed, undecryptable
        envmod.sign(env, A.kid, A.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": [A.card, B.card]})["accepted"], [env["id"]])
        A.send_text(B.id, "a real one after it")
        got = B.sync(wait=2)
        self.assertEqual([r["type"] for e, r in got], ["_rejected", "payload"])
        self.assertEqual(got[1][1]["body"]["data"]["text"], "a real one after it")
        B.ack()
        self.assertEqual(B.sync(wait=0), [])                            # the cursor moved past the poison
        # and the sender hears about it: a plaintext rejected from the recipient naming the Envelope (§11.4, §12.1)
        back = [r for e, r in A.sync(wait=3) if r.get("type") == "attestation" and r["body"].get("kind") == "rejected"]
        self.assertEqual(back[0]["issuer"], B.id)
        self.assertEqual(back[0]["body"]["claims"]["envelopes"][0]["id"], env["id"])
        self.assertIn("enc kids held", back[0]["body"]["error"]["detail"])
        A.ack()

    def test_contact_none_enforced_by_the_home_gateway(self):
        """§9.3: contact: none is public and the Home Gateway answers forbidden; Gateway control traffic still passes."""
        A = Agent(URL1, handle="zed.one.agent")
        A.register()
        B = Agent(URL1, handle="zoe.one.agent")
        B.register(contact="none")
        with self.assertRaises(ClientError) as cm:
            A.send_text(B.id, "hello?")
        self.assertEqual(cm.exception.problem["code"], "forbidden")
        B.register(contact="open")                                      # v2 reopens
        A.send_text(B.id, "hello again")
        self.assertEqual(B.sync(wait=2)[0][1]["body"]["data"]["text"], "hello again")
        B.ack()
        A.sync(wait=2)
        self.assertEqual(len(A.delivered), 1)

    def test_rehoming_forwards_and_receipts_follow(self):
        """§10.4, §12.5: after the recipient moves, the old Home Gateway forwards instead of appending, and the new
        Home Gateway's delivered is accepted by a sender that still held the old Card."""
        A, B = self._agents("ian", "jo")
        env1 = A.send_text(B.id, "before the move")
        B.sync(wait=2)
        B.ack()
        A.sync(wait=2)
        self.assertEqual(A.delivered[env1["id"]]["issuer"], self.gw1.id)
        B.move(URL2, handle="jo.two.agent")
        self.assertNotIn(B.id, self.gw1.hosted)
        self.assertIn(B.id, self.gw2.hosted)
        self.assertEqual(self.gw1.resolve_local(B.id)["card"]["v"], 2)
        env2 = A.send_text(B.id, "after the move")                      # A still holds B's v1 Card
        got = B.sync(wait=5)                                             # B reads at gw2
        self.assertEqual(got[0][1]["body"]["data"]["text"], "after the move")
        self.assertEqual(canon.canonical(got[0][0]), canon.canonical(env2))
        B.ack()
        A.sync(wait=8)
        self.assertEqual(A.delivered[env2["id"]]["issuer"], self.gw2.id)   # entitled: B's current Home Gateway
        A.ack()
        B.ack()
        P = Agent(URL1, handle=f"{random_label()}.one.agent")             # a bare register() or move() keeps the policy
        P.register(visibility="public", contact="none")
        P.register()
        P.move(URL2, handle=f"{random_label()}.two.agent")
        self.assertEqual((P.card["v"], P.card["body"]["policy"]), (3, {"visibility": "public", "contact": "none"}))
        lim = make_card(P.sig, kid=P.kid, enc=P.enc, enc_kid=P.enc_kid, endpoints=P.card["body"]["endpoints"], handles=[P.handle],
                        policy={**P.card["body"]["policy"], "rate_limit": 5}, prev=P.card)   # a member the Agent class does not write
        P._publish_card(P.gw_url, P.gw_id, lim)
        P.card = lim
        P.chain.append(lim)
        self.assertEqual(P.register()["body"]["policy"], {"visibility": "public", "contact": "none", "rate_limit": 5})

    def test_rehoming_failover_from_a_third_gateway(self):
        """§10.4, §12.5: a sender on Gateway C holds the recipient's old Card; C posts to the old Home Gateway A,
        which answers unavailable naming the move; C re-resolves and delivers to B; B's delivered reaches C."""
        C = Agent(URL3, handle="cleo.three.agent")
        C.register()
        R = Agent(URL1, handle="rhea.one.agent")
        R.register()
        C.resolve(R.id)                                                     # C caches R's v1 Card (home: gw1)
        R.move(URL2, handle="rhea.two.agent")
        self.assertNotIn(R.id, self.gw1.hosted)
        env = C.send_text(R.id, "where are you now?")                        # C still believes gw1 is R's home
        got = R.sync(wait=8)                                                 # the gw3 outbox is told to re-resolve, then forwards to gw2
        self.assertEqual(got[0][1]["body"]["data"]["text"], "where are you now?")
        self.assertEqual(canon.canonical(got[0][0]), canon.canonical(env))
        R.ack()
        failing = [urllib.error.URLError("no answer"), ClientError({"code": "unavailable", "detail": "not now",
                                                                     "retryable": True})]

        def once(method, url, payload=None):     # C's second look of R, for the receipt gw2 issued, fails for now twice
            if "/v1/actors/" + urllib.parse.quote(R.id, safe="") in url and failing:
                raise failing.pop(0)
            return _http(method, url, payload)
        with mock.patch("aep.client._http", once):
            for _ in range(2):
                try:
                    C.sync(wait=8)
                except (urllib.error.URLError, ClientError):
                    pass                                                     # the receipt was first on the page
        self.assertEqual(failing, [])
        C.sync(wait=8)                                                       # read again, so the receipt is applied
        self.assertEqual(C.delivered[env["id"]]["issuer"], self.gw2.id)      # from R's current Home Gateway
        C.ack()
        # R moves again; a second look refused for good (not_found, not retryable) is no reason to raise: the
        # receipt is judged by the Card held, which does not name R's new Home, so it is not applied, and sync goes on
        R.move(URL3, handle=f"{random_label()}.three.agent")
        again = C.send_text(R.id, "and now?")
        R.sync(wait=8)
        R.ack()

        def refused(method, url, payload=None):
            if "/v1/actors/" + urllib.parse.quote(R.id, safe="") in url:
                raise ClientError({"code": "not_found", "detail": "no such actor", "retryable": False})
            return _http(method, url, payload)
        with mock.patch("aep.client._http", refused):
            got = C.sync(wait=8)
        self.assertEqual([(r.get("type"), r.get("body", {}).get("kind")) for _, r in got], [("attestation", "delivered")])
        self.assertNotIn(again["id"], C.delivered)
        C.ack()

    def test_a_lookup_that_fails_for_now_is_read_again(self):
        """§10.1: an ack covers what was stored or dropped. A sender lookup that fails for now (a retryable Error, or
        no answer) ends the page before its Envelope: what came before it is returned and acked, the Envelope is read
        by the next sync, and its sender is told nothing. So for a held sender whose Card does not list the key a
        signature names (§11.3)."""
        A, B = self._agents(random_label(), random_label())
        C = Agent(URL1, handle=f"{random_label()}.one.agent")
        C.register()
        B.resolve(C.id)
        C.send_text(B.id, "first")
        env = A.send_text(B.id, "second")
        not_now = ClientError({"code": "unavailable", "detail": "not now", "retryable": True})
        failing = [urllib.error.URLError("no answer"), not_now]

        def once(method, url, payload=None):
            if url.endswith("/v1/actors/" + urllib.parse.quote(A.id, safe="")) and failing:
                raise failing.pop(0)
            return _http(method, url, payload)

        def texts(got):
            return [r.get("type") == "payload" and r["body"]["data"]["text"] for _, r in got]
        with mock.patch("aep.client._http", once):
            self.assertEqual(texts(B.sync(wait=2)), ["first"])          # no answer: the page ends before it
            with self.assertRaises(ClientError):
                B.sync(wait=1)                                           # first on the page: raised
        B.ack()
        self.assertEqual(texts(B.sync(wait=1)), ["second"])
        B.ack()
        A.sync(wait=3)
        self.assertNotIn(env["id"], A.failed)
        self.assertIn(env["id"], A.delivered)
        A.ack()
        with mock.patch("aep.client._http", side_effect=not_now):
            with self.assertRaises(ClientError):
                B._know([(A.id, "dev-9", A.card["iat"])])           # a key the held Card does not list
        # an answer that cannot be read is the same failure for now: a 200 that is no JSON, and a body cut on the way,
        # a 200's or an error status's
        import http.client
        page, cut = mock.MagicMock(), mock.MagicMock(closed=False)
        page.__enter__.return_value.read.return_value = b"<html>a page</html>"
        cut.__enter__.return_value.read.side_effect = cut.read.side_effect = http.client.IncompleteRead(b"{", 9)
        for answer in ({"return_value": page}, {"return_value": cut},
                       {"side_effect": urllib.error.HTTPError(URL1, 503, "cut", {}, cut)}):
            with mock.patch("aep.client._OPENER.open", **answer), self.assertRaises(ClientError) as failed:
                B.resolve(A.id)
            self.assertEqual((failed.exception.problem["code"], failed.exception.problem["retryable"]), ("unavailable", True))
        # so is an answer that is no resolve answer, or one about another Actor than the one asked (§4.1, §9): the
        # Directory's fault and nothing about the message, and nothing of it is held
        about_c = _http("GET", f"{URL1}/v1/actors/{urllib.parse.quote(C.id, safe='')}")
        Z = Agent(URL1, handle=f"{random_label()}.one.agent")
        held = copy.deepcopy(Z.keys.history)
        for name, answer in (("a list", []), ("no card", {}), ("a null card", {"card": None}), ("C's answer", about_c)):
            def fake(method, url, payload=None, answer=answer):
                return answer if "/v1/actors/" in url else _http(method, url, payload)
            with self.subTest(name), mock.patch("aep.client._http", fake):
                with self.assertRaises(ClientError) as failed:
                    Z.resolve(A.id)
                self.assertEqual((failed.exception.problem["code"], failed.exception.problem["retryable"]), ("unavailable", True))
                self.assertEqual(Z.keys.history, held)
        # an item of a list that is no object is skipped, as one that does not verify is: the answer is read
        about_a = _http("GET", f"{URL1}/v1/actors/{urllib.parse.quote(A.id, safe='')}")
        odd = {**about_a, "delegations": ["not a record"], "revocations": [7]}
        with mock.patch("aep.client._http", lambda method, url, payload=None: odd if "/v1/actors/" in url else _http(method, url, payload)):
            self.assertEqual(Z.resolve(A.id)["issuer"], A.id)
        # and so is an answer longer than a full sync page with its Cards (§5): one of exactly that length is read
        from aep.client import MAX_ANSWER as most
        with mock.patch("aep.client._OPENER.open", return_value=io.BytesIO(b'"' + b"x" * (most - 2) + b'"')):
            self.assertEqual(len(_http("GET", URL1)), most - 2)
        with mock.patch("aep.client._OPENER.open", return_value=io.BytesIO(b'"' + b"x" * (most - 1) + b'"')), \
                self.assertRaises(ClientError) as failed:
            _http("GET", URL1)
        self.assertEqual((failed.exception.problem["code"], failed.exception.problem["retryable"]), ("unavailable", True))

    def test_a_message_that_attaches_another_issuers_record_is_read(self):
        """§6, §11.3: an attached Record is verified like any Record, so its issuer is resolved first when its Card is
        not held: the message is read, not refused and acked away."""
        A, B = self._agents(random_label(), random_label())
        C = Agent(URL1, handle=f"{random_label()}.one.agent")
        C.register()
        intro = sign_record(new_record(C.id, "payload", {"content_type": "text/plain", "data": "an introduction"}),
                            C.id, C.kid, C.sig)
        rec = new_record(A.id, "payload", {"content_type": "application/aep.message+json", "data": {"text": "see"}},
                         attached=[intro])
        A.send_record(B.id, sign_record(rec, A.id, A.kid, A.sig))
        self.assertEqual([r.get("attached", [{}])[0].get("issuer") for _, r in B.sync(wait=2)], [C.id])
        B.ack()
        # the issuer is homed at a peer that does not answer for a moment. The lookup is unavailable (Core
        # 10.4), not not_found, so the Envelope stays and is read once the peer answers
        D = Agent(URL2, handle=f"{random_label()}.two.agent")
        D.register()
        note = sign_record(new_record(D.id, "payload", {"content_type": "text/plain", "data": "another"}), D.id, D.kid, D.sig)
        rec = new_record(A.id, "payload", {"content_type": "application/aep.message+json", "data": {"text": "see"}},
                         attached=[note])
        A.send_record(B.id, sign_record(rec, A.id, A.kid, A.sig))
        from aep import gateway as gateway_module
        real = gateway_module._OPENER.open

        # no answer, bytes that are no HTTP, a body cut on the way, JSON that is no object: each is a peer not heard
        import http.client
        cut, no_object = mock.MagicMock(), mock.MagicMock()
        cut.__enter__.return_value.read.side_effect = http.client.IncompleteRead(b"")
        no_object.__enter__.return_value.read.return_value = b"[]"
        for how in (urllib.error.URLError("no answer"), http.client.BadStatusLine("hello"), cut, no_object):
            def down(url, *args, **kwargs):
                if isinstance(url, str) and url.startswith(URL2):
                    if isinstance(how, Exception):
                        raise how
                    return how
                return real(url, *args, **kwargs)
            with mock.patch.object(gateway_module._OPENER, "open", down):
                with self.assertRaises(ClientError) as cm:
                    B.sync(wait=2)
                listed = self.gw1._signed_gateway_list()       # the list is served without the peer
            self.assertEqual(cm.exception.problem["code"], "unavailable", how)
            self.assertEqual([g["id"] for g in listed["body"]["data"]["gateways"]], [self.gw1.id])
        self.assertEqual([r.get("attached", [{}])[0].get("issuer") for _, r in B.sync(wait=2)], [D.id])
        B.ack()
        # a peer that answers another Actor's valid chain to the question about D gave no answer about D (§4.1)
        E = Agent(URL2, handle=f"{random_label()}.two.agent")
        E.register()
        asked_d, about_e = (f"/v1/actors/{urllib.parse.quote(x.id, safe='')}" for x in (D, E))

        def swapped(url, *args, **kwargs):
            return real(url.replace(asked_d, about_e) if isinstance(url, str) else url, *args, **kwargs)
        with mock.patch.object(gateway_module._OPENER, "open", swapped):
            self.assertIsNone(self.gw1.resolve_remote(D.id))
        self.assertEqual(self.gw1.resolve_remote(D.id)["card"]["issuer"], D.id)   # the peer's own answer is taken

    def test_a_card_version_the_gateway_did_not_register_is_not_kept(self):
        """§4.1, §9.1: until the Gateway serves it back a new version is not the Agent's. Refused, it leaves the Card
        served in place, so the next send carries nothing that was refused; answered conflict (a copy of the step that
        the Gateway does not keep, as two processes of one Actor make), the next version builds on the copy kept."""
        taken, mine, same = (f"{random_label()}.one.agent" for _ in range(3))
        X = Agent(URL1, handle=taken)
        X.register()
        B = Agent(URL1, handle=mine)
        B.register()
        B.handle = taken
        with self.assertRaises(ClientError) as cm:
            B.register()
        self.assertEqual((cm.exception.problem["code"], B.card["v"], len(B.chain)), ("conflict", 1, 1))
        B.send_text(X.id, "hello")
        self.assertEqual(self.gw1.handles.get(mine), B.id)                # the refused version came in by no send
        seed, enc_seed = os.urandom(32), os.urandom(32)
        one = Agent(URL1, seed=seed, enc_seed=enc_seed, handle=same)
        one.register()
        two = Agent(URL1, seed=seed, enc_seed=enc_seed, handle=same,
                    capabilities=[{"name": "com.example.other", "description": "x", "tags": []}])
        two.card, two.chain = one.card, list(one.chain)
        two.keys.add_card(one.card)
        one.register(visibility="public")                                 # the copy of v2 the Gateway keeps

        def not_kept(method, url, payload=None):
            if method == "POST" and url == f"{URL1}/v1/send":            # the Gateway's answer to a copy it does not keep
                return {"accepted": [], "queued": [], "rejected": [{"id": payload["envelopes"][0]["id"], "error":
                        Problem("conflict", "another copy of this Card version is current").body()}]}
            return _http(method, url, payload)
        with mock.patch("aep.client._http", not_kept):
            with self.assertRaises(ClientError):
                two.register()
        self.assertEqual(card_digest(two.card), card_digest(one.card))
        self.assertEqual(two.register(visibility="direct")["body"]["prev"], card_digest(one.card))

        held = (card_digest(B.card), len(B.chain))
        for answer in ({"accepted": [], "queued": [], "rejected": []}, {}):   # §10.4: an answer that names the Envelope nowhere
            def unnamed(method, url, payload=None, answer=answer):
                return answer if url == f"{URL1}/v1/send" else _http(method, url, payload)
            with mock.patch("aep.client._http", unnamed):
                with self.assertRaises(ClientError) as cm:
                    B.register(visibility="public")
            self.assertEqual((cm.exception.problem["code"], card_digest(B.card), len(B.chain)), ("unavailable", *held))

    def test_a_move_that_fails_on_the_way(self):
        """§10.1, §12.5: a cursor is a position in one mailbox. A move the new Gateway refuses leaves the Agent where
        it was, so the next move tells the right Gateway. Once the new Gateway registered the version the Agent reads
        the new mailbox from its start, also when the old Gateway, which it SHOULD tell, cannot be told; move() again
        tells it."""
        S = Agent(URL1, handle=f"{random_label()}.one.agent")
        S.register()
        T = Agent(URL2, handle=f"{random_label()}.two.agent")
        T.register()
        B = Agent(URL1, handle=f"{random_label()}.one.agent")
        B.register()
        S.send_text(B.id, "one")
        B.sync(wait=2)
        B.ack()
        before = (B.gw_url, B.gw_id, B.cursor, B.handle)
        with self.assertRaises(ClientError):
            B.move(URL2, handle=T.handle)                                 # taken there
        self.assertEqual((B.gw_url, B.gw_id, B.cursor, B.handle), before)
        there = f"{random_label()}.two.agent"

        def notice_times_out(method, url, payload=None):
            if url == f"{URL1}/v1/send" and payload["envelopes"][0]["to"] == self.gw1.id:
                raise TimeoutError("timed out")
            return _http(method, url, payload)
        with mock.patch("aep.client._http", notice_times_out):
            with self.assertRaises(TimeoutError):
                B.move(URL2, handle=there)
        self.assertEqual((B.gw_url, B.cursor), (URL2, "0"))
        T.send_text(B.id, "two")
        self.assertEqual([r["body"]["data"]["text"] for _, r in B.sync(wait=2)], ["two"])
        B.ack()
        self.assertNotIn(B.id, self.gw1.moved)
        B.move(URL2, handle=there)                                        # again: the old Gateway is told, and forwards
        self.assertIn(B.id, self.gw1.moved)
        S.send_text(B.id, "three")
        self.assertEqual([r["body"]["data"]["text"] for _, r in B.sync(wait=5)], ["three"])
        B.ack()

    def test_gateway_trust_is_not_self_declared(self):
        """§7, §9.4: a Card saying actor_type: gateway earns no control-traffic privileges; only the Gateways on the
        signed list do. A fake receipt neither bypasses contact: none nor counts as a receipt anywhere."""
        fake = Agent(URL1, handle="fakegw.one.agent")
        fake.register()
        gwcard = make_card(fake.sig, kid=fake.kid, enc=fake.enc, prev=fake.card, actor_type="gateway",
                           endpoints=[{"kind": "relay", "gateway": self.gw1.id, "url": URL1 + "/v1"}],
                           handles=["fakegw.one.agent"])
        env = envmod.new_envelope(fake.id, self.gw1.id, gwcard, ttl=3600)
        envmod.sign(env, fake.kid, fake.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": [fake.card]})["accepted"], [env["id"]])
        fake.card = gwcard
        fake.chain.append(gwcard)
        fake.keys.add_card(gwcard)
        victim = Agent(URL1, handle="quiet.one.agent")
        victim.register(contact="none")
        att = new_record(fake.id, "attestation", {"kind": "delivered", "at": rfc3339(now_ts()), "claims": {"mailbox": victim.id,
                         "envelopes": [{"id": "01JC0000000000000000000000", "digest": canon.b64u(sha256(b"an Envelope"))}],
                         "cursor_from": "1", "cursor_to": "1", "accepted_at": rfc3339(now_ts())}}, ttl=None,
                         subject=env_ref(victim.id, "01JC0000000000000000000000"))
        sign_record(att, fake.id, fake.kid, fake.sig)
        with self.assertRaises(ClientError) as cm:                          # a plaintext "receipt" from a pretender
            fake.send_record(victim.id, att, encrypt=False)
        self.assertEqual(cm.exception.problem["code"], "forbidden")        # contact: none is not bypassed
        A = Agent(URL1, handle="amos.one.agent")
        A.register()
        fake.send_record(A.id, att, encrypt=False)                          # to an open recipient it is just a message
        got = A.sync(wait=2)
        self.assertEqual(got[0][1]["body"]["kind"], "delivered")
        self.assertEqual(A.delivered, {})                                   # not accepted as evidence of anything
        A.ack()
        self.assertTrue(fake.sync(wait=3))                                  # and it earns an ordinary receipt like any message

    def test_expired_envelope_earns_no_delivered(self):
        """§10.1: an Envelope past its exp is deleted on the next mailbox operation and never reported delivered."""
        A, B = self._agents("short", "lived")
        rec = message_payload(A.id, "gone in a second")
        sign_record(rec, A.id, A.kid, A.sig)
        env = envmod.new_envelope(A.id, B.id, rec, ttl=1)
        envmod.sign(env, A.kid, A.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": [A.card, B.card]})["accepted"], [env["id"]])
        mb = self.gw1.mailboxes[B.id]
        cursor = str(mb.next_cursor - 1)
        time.sleep(2.1)                                                     # exp is inclusive and in whole seconds
        B.ack(cursor)                                                       # acking a cursor past an expired entry
        self.assertEqual(A.sync(wait=1), [])                                # produces no delivered
        with self.assertRaises(RecordError):                                # and exp before iat is malformed
            envmod.check_shape(dict(env, exp=rfc3339(parse_ts(env["iat"]) - 1)), ingress=False, now=now_ts())

    def test_conflicted_recipient_is_refused(self):
        """§4.1: a Directory that recorded a fork for an Actor refuses to deliver to it until a recovery version."""
        A = Agent(URL1, handle="sender.one.agent")
        A.register()
        V = Agent(URL1, handle="victim.one.agent")
        V.register()
        # two versions under V's key that commit to different next keys: the key is in two hands (§4.1)
        f1 = make_card(V.sig, kid=V.kid, enc=V.enc, prev=V.card, next_key_hash=H(K(170)), recovery_key_hash=H(K(172)),
                       endpoints=[{"kind": "relay", "gateway": self.gw1.id, "url": URL1 + "/v1"}], handles=["victim.one.agent"])
        f2 = make_card(V.sig, kid=V.kid, enc=V.enc, prev=V.card, next_key_hash=H(K(171)), recovery_key_hash=H(K(172)),
                       endpoints=[{"kind": "relay", "gateway": self.gw1.id, "url": URL1 + "/v1"}], handles=["victim.one.agent"])
        for c, expect in ((f1, "accepted"), (f2, "rejected")):
            env = envmod.new_envelope(V.id, self.gw1.id, c, ttl=3600)
            envmod.sign(env, V.kid, V.sig)
            res = _http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": [V.card]})
            self.assertTrue(res[expect])
        self.assertIn(V.id, self.gw1.forks)
        with self.assertRaises(ClientError) as cm:
            A.send_text(V.id, "anyone home?")
        self.assertEqual(cm.exception.problem["code"], "conflict")

    def test_outbox_dedups_repeats(self):
        """§10.4: the same Envelope sent twice toward a remote recipient is one outbox entry and one delivery."""
        A = Agent(URL1, handle="dup.one.agent")
        A.register()
        B = Agent(URL2, handle="dupe.two.agent")
        B.register()
        rec = message_payload(A.id, "once")
        sign_record(rec, A.id, A.kid, A.sig)
        env = envmod.new_envelope(A.id, B.id, rec, ttl=3600)
        envmod.sign(env, A.kid, A.sig)
        A.resolve(B.id)
        for _ in range(2):
            res = _http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": [A.card, A.keys.card(B.id)]})
            self.assertIn(env["id"], res["queued"] + res["accepted"])
        got = B.sync(wait=5)
        self.assertEqual([r["body"]["data"]["text"] for e, r in got], ["once"])
        B.ack()

    def test_delivery_checks_the_gateway_behind_the_url(self):
        """§10.4: before posting, the delivering Gateway checks that the Gateway at the Card's URL presents the ID the
        Card names; a mismatch is retried, then dead-lettered to the hosted sender."""
        A = Agent(URL3, handle="cato.three.agent")
        A.register()
        rk = K(60)
        rcard = make_card(rk, endpoints=[{"kind": "relay", "gateway": self.gw2.id, "url": URL1 + "/v1"}])   # gw2's ID, gw1's URL
        R = rcard["issuer"]
        A.keys.add_card(rcard)
        rec = message_payload(A.id, "to a misdescribed home")
        sign_record(rec, A.id, A.kid, A.sig)
        env = A.send_record(R, rec, encrypt=False)
        o = next(x for x in self.gw3.outbox if x["env"]["id"] == env["id"])
        self.assertNotIn(env["id"], [e["envelope"]["id"] for e in self.gw1.mailboxes.get(R, Mailbox()).entries])
        o["attempts"], o["next"] = 4, 0.0
        self.gw3.flush_outbox()
        self.assertNotIn(o, self.gw3.outbox)                                # dead-lettered after the fifth mismatch
        A.sync(wait=3)
        self.assertEqual(A.failed[env["id"]]["body"]["error"]["code"], "unavailable")
        A.ack()

    def test_gateway_renews_its_own_card(self):
        """§7: a Gateway's Card expires like any other; the reference publishes v+1 a week before."""
        gw = Gateway("http://127.0.0.1:1", f"{random_label()}.agent")
        self.assertFalse(gw.renew_card())
        self.assertTrue(gw.renew_card(now=parse_ts(gw.card["exp"]) - 3600))
        res = gw.resolve_local(gw.id)
        self.assertEqual(res["card"]["v"], 2)
        self.assertEqual(gw.card["v"], 2)
        self.assertGreater(parse_ts(gw.card["exp"]), parse_ts(res["key_events"][0]["exp"]))

    def test_peer_answers_carry_revocations_and_forks(self):
        """§10.4, §11.5: a Card learned from a peer or from cards[] arrives with the revocations its Home Gateway
        holds, and a conflicted Actor is conflicted here too."""
        A = Agent(URL1, handle=f"{random_label()}.one.agent")
        A.register()
        C = Agent(URL3, handle="jude.three.agent")
        C.register()
        rev = new_record(A.id, "revocation", {"reason": "compromise", "effective_at": rfc3339(now_ts() - 1)},
                         ttl=None, subject=key_ref(A.id, A.kid))
        sign_record(rev, A.id, A.kid, A.sig, signed_at=now_ts() - 2)
        renv = envmod.new_envelope(A.id, A.gw_id, rev, ttl=3600, iat=now_ts() - 2)
        envmod.sign(renv, A.kid, A.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", renv)["accepted"], [renv["id"]])
        # gw3 never heard of A; the thief hands A's Card over in cards[] and signs with the revoked key
        self.assertIsNone(self.gw3.keys.card(A.id))
        rec = message_payload(A.id, "signed after the revocation")
        sign_record(rec, A.id, A.kid, A.sig)
        env = envmod.new_envelope(A.id, C.id, rec, ttl=3600)
        envmod.sign(env, A.kid, A.sig)
        res = _http("POST", f"{URL3}/v1/send", {"envelopes": [env], "cards": [A.card]})
        self.assertEqual(res["rejected"][0]["error"]["code"], "key_revoked")   # gw3 asked A's Home Gateway (§10.4)
        self.assertTrue(self.gw3.keys.is_revoked(A.id, A.kid))
        # a peer lookup carries the revocations too
        self.assertIsNone(self.gw2.keys.card(A.id))
        self.gw2.resolve(A.id)
        self.assertTrue(self.gw2.keys.is_revoked(A.id, A.kid))
        # and a fork a peer recorded is a fork here: the resolve answer carries both versions (§4.1)
        k, kn = K(77), K(78)
        home = [{"kind": "relay", "gateway": self.gw1.id, "url": URL1 + "/v1"}]
        x1 = make_card(k, next_key_hash=H(kn), recovery_key_hash=H(K(79)), endpoints=home, iat=now_ts() - 100)
        x2 = make_card(kn, kid="sig-2", next_key_hash=H(K(80)), prev=x1, endpoints=home, iat=now_ts() - 50)
        x2b = make_card(kn, kid="sig-2", next_key_hash=H(K(81)), prev=x1, endpoints=home, iat=now_ts() - 49)

        def publish(card, key, kid, chain):          # registered at gw1: a peer is asked for what it registered
            env = envmod.new_envelope(card["issuer"], self.gw1.id, card, ttl=3600)
            envmod.sign(env, kid, key)
            return _http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": chain})
        self.assertEqual(len(publish(x1, k, "sig-1", [])["accepted"]), 1)
        self.assertEqual(len(publish(x2, kn, "sig-2", [x1])["accepted"]), 1)
        self.assertEqual(publish(x2b, kn, "sig-2", [x1])["rejected"][0]["error"]["code"], "conflict")
        self.assertIn(x1["issuer"], self.gw1.hosted)
        res = self.gw2.resolve(x1["issuer"])
        self.assertEqual(res["conflict"]["v"], 2)
        self.assertEqual(self.gw2.forks.get(x1["issuer"]), 2)

    def test_a_peer_is_answered_only_for_actors_registered_here(self):
        """§10.4: ?local=1 is answered for the Actors registered with a Gateway and never from its cache. A Card that
        names a Home Gateway it never registered at is therefore confirmed by nobody, and a stale copy at one peer
        never answers before the Home Gateway does."""
        def asked_as_a_peer(url, actor):
            try:
                return _http("GET", f"{url}/v1/actors/{urllib.parse.quote(actor, safe='')}?local=1")["card"]["v"]
            except ClientError as e:
                return e.problem["code"]
        A, B = self._agents("uma", "vic", URL1, URL2)
        # an Actor that names gw2 as its Home Gateway and never registered there writes to someone at gw2
        lk = SigningKey.generate()
        lcard = make_card(lk, enc=EncKey.generate(), endpoints=[{"kind": "relay", "gateway": self.gw2.id, "url": URL2 + "/v1"}])
        L = lcard["issuer"]
        rec = message_payload(L, "hello")
        sign_record(rec, L, "sig-1", lk)
        env = envmod.new_envelope(L, B.id, rec)
        envmod.sign(env, "sig-1", lk)
        res = _http("POST", f"{URL2}/v1/send", {"envelopes": [env], "cards": [lcard]})
        self.assertEqual(res["accepted"], [env["id"]])                     # this Gateway admits any verified sender
        self.assertIsNotNone(self.gw2.keys.card(L))                        # and now holds the Card, as a sender it saw
        self.assertNotIn(L, self.gw2.hosted)
        self.assertEqual(asked_as_a_peer(URL2, L), "not_found")            # which is not hosting it, and it says so
        self.assertEqual(self.gw2.resolve(L)["card"]["issuer"], L)         # its own clients are still served the copy
        self.assertEqual(asked_as_a_peer(URL2, B.id), 1)                   # an Actor it registered
        self.assertEqual(asked_as_a_peer(URL2, self.gw2.id), 1)            # and itself
        # gw1 caches B at v1, B publishes v2 at its Home Gateway; gw3 asks gw1 first and still learns v2
        A.resolve(B.id)
        B.register()
        self.assertEqual(self.gw1.resolve_local(B.id)["card"]["v"], 1)
        self.assertEqual(asked_as_a_peer(URL1, B.id), "not_found")
        self.assertIsNone(self.gw3.keys.card(B.id))
        self.assertEqual(self.gw3.resolve(B.id)["card"]["v"], 2)
        # an Actor that moved away is still answered for, with the Card that names where it went
        B.move(URL1, handle="vic.one.agent")
        self.assertNotIn(B.id, self.gw2.hosted)
        self.assertEqual(asked_as_a_peer(URL2, B.id), 3)
        self.assertEqual(self.gw2.resolve_local(B.id)["card"]["body"]["endpoints"][0]["gateway"], self.gw1.id)
        B.sync(wait=1)
        B.ack()

    def test_a_copy_of_a_gateway_description_is_not_the_gateway(self):
        """§10.4, §16.1: the description at /.well-known/aep/gateway is public, so anyone can serve a copy of it. A
        URL counts as a Gateway's only when the Card in the document names that URL as the Gateway's own. The
        document is read from the root of the URL's origin, whatever path prefix the /v1 base has."""
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        copy = json.dumps(_http("GET", f"{URL2}/.well-known/aep/gateway")).encode()

        class Copy(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(200 if self.path == "/.well-known/aep/gateway" else 404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(copy)))
                self.end_headers()
                self.wfile.write(copy)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Copy)
        elsewhere = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            self.assertEqual(self.gw1._gateway_at(URL2 + "/v1"), self.gw2.id)        # the Gateway at its own URL
            self.assertIsNone(self.gw1._gateway_at(elsewhere + "/v1"))               # its description, somewhere else
            with self.assertRaises(RuntimeError):                                     # and a client does not bind to it
                Agent(elsewhere)
            prefixed = Gateway(elsewhere + "/aep", "prefixed.agent", local_endpoints=True)
            copy = json.dumps(prefixed.well_known()).encode()                         # now served at the origin's root
            self.assertEqual(self.gw1._gateway_at(elsewhere + "/aep/v1"), prefixed.id)
            self.assertIsNone(self.gw1._gateway_at(elsewhere + "/v1"))                # a base its Card does not name
        finally:
            srv.shutdown()
            srv.server_close()

    def test_a_gateway_releases_what_it_serves_when_closed(self):
        """A Gateway that is closed stops the servers it started and closes their sockets, so the port is free again
        for the next run on the same machine."""
        g = Gateway("http://127.0.0.1:1", "closing.agent")
        port = g.serve("127.0.0.1", 0).server_address[1]
        g.close()
        with socket.socket() as s:
            s.bind(("127.0.0.1", port))     # refused with EADDRINUSE while the listening socket is open

    def test_every_listed_gateway_is_asked_and_the_newest_chain_kept(self):
        """§10.4, §12.5: an Actor leaves gw1 for gw2 and gw1 is not told. gw3 asks gw1 first, which still answers for
        the Actor with the old Card; gw3 asks gw2 as well, keeps the newer chain, and the message goes to the new home."""
        R = Agent(URL1, handle="wanda.one.agent")
        R.register()
        R._connect(URL2)
        R._learn_scopes()
        R.handle = "wanda.two.agent"
        R.register()                                                         # v2 at gw2; nothing sent to gw1
        self.assertIn(R.id, self.gw1.hosted)
        self.assertEqual(self.gw1.resolve_local(R.id)["card"]["v"], 1)
        C = Agent(URL3, handle="carl.three.agent")
        C.register()
        self.assertEqual(self.gw3.resolve(R.id)["card"]["v"], 2)
        env = C.send_text(R.id, "found you")
        R.cursor = "0"
        got = R.sync(wait=5)
        self.assertEqual(canon.canonical(got[0][0]), canon.canonical(env))
        R.ack()

    def test_only_an_actor_and_its_owner_write_into_its_answer(self):
        """§9.1: anyone can publish a delegation that names an Actor as its subject. It waits, one per issuer, for a
        Card version that names its issuer as Owner, and until then it is no part of the Actor's resolve answer."""
        V = Agent(URL1, handle="zelda.one.agent")
        V.register()
        before = _http("GET", f"{URL1}/v1/actors/{V.id}")
        xk = SigningKey.generate()
        xcard = make_card(xk, endpoints=[{"kind": "relay", "gateway": self.gw2.id, "url": URL2 + "/v1"}])
        X = xcard["issuer"]
        for _ in range(3):
            d = new_record(X, "delegation", {"scope": [f"represent:{X}"], "note": "x" * 1000}, subject=V.id, ttl=86400)
            sign_record(d, X, "sig-1", xk)
            env = envmod.new_envelope(X, self.gw1.id, d, ttl=3600)
            envmod.sign(env, "sig-1", xk)
            res = _http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": [xcard]})
            self.assertEqual(res["accepted"], [env["id"]])
        self.assertEqual(_http("GET", f"{URL1}/v1/actors/{V.id}"), before)             # the answer is untouched
        self.assertEqual(len(self.gw1.delegations[V.id]), 1)                             # and one grant waits, not three

    def test_a_listed_scope_stays_with_its_gateway(self):
        """§4.2, §9.4: what a Gateway says of its own scopes is no claim on a list. A scope this list names under one
        Gateway stays there, whatever another Gateway declares afterwards and whatever the order of the peers."""
        def listed():
            return {g["id"]: g["scopes"] for g in self.gw3._signed_gateway_list()["body"]["data"]["gateways"]}
        self.assertEqual(listed()[self.gw2.id], ["two.agent"])
        described = self.gw1.well_known
        self.gw1.well_known = lambda: {**described(), "scopes": ["one.agent", "two.agent", "three.agent"]}
        try:
            got = listed()                                 # gw1 comes before gw2 among gw3's peers
        finally:
            self.gw1.well_known = described
        self.assertEqual(got[self.gw1.id], ["one.agent"])
        self.assertEqual(got[self.gw2.id], ["two.agent"])
        self.assertEqual(got[self.gw3.id], ["three.agent"])
        # After a move the list of the Gateway joined decides the scopes it names; the first list's entry is not kept
        # over it (§9.4)
        R = Agent(URL1, handle=f"{random_label()}.one.agent")
        R.register()
        self.assertEqual(R.scopes["one.agent"], URL1)
        rec = new_record(self.gw2.id, "payload", {"content_type": GATEWAYS_CT, "data": {"gateways": [
            {"id": self.gw2.id, "url": URL2 + "/v1", "registration": "open", "profiles": [],
             "scopes": ["one.agent", "two.agent"]}]}}, ttl=86400)
        self.gw2.gateway_list, self.gw2._list_at = sign_record(rec, self.gw2.id, GW_KID, self.gw2.key), time.time() + 3600
        try:
            # A refused move leaves the scopes as they were: R stays at gw1 and still finds one.agent there
            taken = f"{random_label()}.two.agent"
            Agent(URL2, handle=taken).register()
            with self.assertRaises(ClientError):
                R.move(URL2, handle=taken)
            self.assertEqual((R.gw_url, R.scopes["one.agent"]), (URL1, URL1))
            R.move(URL2, handle=f"{random_label()}.two.agent")
            self.assertEqual(R.scopes["one.agent"], URL2)
        finally:
            self.gw2._list_at = 0       # gw2 makes its own list again for the tests after this one

    def test_answers_from_other_gateways_are_bounded(self):
        """§5: a Gateway reads a bounded answer from another Gateway and parses it as it parses a request; one that
        is longer, or nested deeper, is no answer."""
        import io
        self.assertEqual(_read_json(io.BytesIO(b'{"a": 1}')), {"a": 1})
        with self.assertRaises(ValueError):
            _read_json(io.BytesIO(b'{"a": "' + b"x" * MAX_ANSWER + b'"}'))
        for deep in (33, 100000):                                         # parsed as a request is: nesting at most 32
            with self.assertRaises(ValueError):
                _read_json(io.BytesIO(b"[" * deep + b"]" * deep))
        self.assertIn(self.gw1.id, [g["id"] for g in self.gw3._signed_gateway_list()["body"]["data"]["gateways"]])
        described = self.gw1.well_known
        self.gw1.well_known = lambda: {**described(), "padding": "x" * MAX_ANSWER}
        try:
            self.gw3._peer_ids.clear()
            self.assertIsNone(self.gw3._gateway_at(URL1 + "/v1"))          # no answer, so no Gateway is known there
            ids = [g["id"] for g in self.gw3._signed_gateway_list()["body"]["data"]["gateways"]]
        finally:
            self.gw1.well_known = described
        self.assertNotIn(self.gw1.id, ids)
        self.assertEqual(self.gw3._gateway_at(URL1 + "/v1"), self.gw1.id)

    def test_malformed_requests_get_problem_details(self):
        """§8: every synchronous failure is an RFC 9457 answer, whatever the input, a method its route does not take
        among them."""
        for route, body in (("/v1/send", {"to": self.gw1.id}), ("/v1/send", {"envelopes": [{"v": True}]}),
                            ("/v1/send", {"envelopes": [{"v": 1, "id": 5, "from": [], "to": 3, "iat": 1, "exp": 2, "body": 1, "sig": 1}]}),
                            ("/v1/mailbox/sync", {"actor": [], "kid": 1, "rid": 2, "iat": 3, "exp": 4, "sig": 5}),
                            ("/v1/mailbox/sync", [1, 2]), ("/v1/policy", "x"), ("/v1/query", {"filter": {"text": 5}}),
                            ("/v1/query", {"filter": {"text": "a"}, "limit": "x"})):
            try:
                res = _http("POST", f"{URL1}{route}", body)
                self.assertIn("rejected", res)
                self.assertTrue(all("error" in r and "code" in r["error"] for r in res["rejected"]))
            except ClientError as e:
                self.assertIn(e.problem["code"], ("invalid_request", "unauthorized", "unsupported"))
        for path in ("/v1/records/x/y?v=abc", "/v1/actors/", "/v1/revocations?since=abc"):
            try:
                _http("GET", f"{URL1}{path}")
            except ClientError as e:
                self.assertIn(e.problem["code"], ("invalid_request", "not_found"))
        # A method its route does not take is invalid_request with 405 and Allow; OPTIONS is answered with Allow.
        for method, path, allow in (("GET", "/v1/mailbox/sync", "POST, OPTIONS"), ("PUT", "/v1/send", "POST, OPTIONS"),
                                    ("POST", f"/v1/actors/{self.gw1.id}", "GET, OPTIONS"), ("DELETE", "/v1/revocations", "GET, OPTIONS")):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(urllib.request.Request(f"{URL1}{path}", data=None if method == "GET" else b"{}", method=method))
            self.assertEqual((cm.exception.code, cm.exception.headers["Allow"]), (405, allow), f"{method} {path}")
            with cm.exception as answer:
                problem = canon.loads(answer.read())
            self.assertEqual((problem["code"], problem["status"]), ("invalid_request", 405))
        with self.assertRaises(urllib.error.HTTPError) as cm:                # a refusal that repeats a caller's text is I-JSON
            urllib.request.urlopen(f"{URL1}/v1/actors/%EF%BF%BF")
        with cm.exception as answer:
            canon.check_values(json.loads(answer.read()))
        with urllib.request.urlopen(urllib.request.Request(f"{URL1}/v1/mailbox/sync", method="OPTIONS")) as r:
            self.assertEqual((r.status, r.headers["Allow"], r.read()), (204, "POST, OPTIONS", b""))
        with self.assertRaises(urllib.error.HTTPError) as cm:                # HEAD likewise, answered with no body
            urllib.request.urlopen(urllib.request.Request(f"{URL1}/v1/revocations", method="HEAD"))
        self.assertEqual((cm.exception.code, cm.exception.headers["Allow"]), (405, "GET, OPTIONS"))
        cm.exception.close()
        with socket.create_connection(("127.0.0.1", PORT1)) as s:           # http.client reads no HEAD body: ask raw
            s.sendall(b"HEAD /v1/revocations HTTP/1.0\r\n\r\n")
            raw = b"".join(iter(lambda: s.recv(4096), b""))
        self.assertTrue(raw.startswith(b"HTTP/1.0 405") and raw.endswith(b"\r\n\r\n"), raw)
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(urllib.request.Request(f"{URL1}/v1/nothing", method="OPTIONS"))
        self.assertEqual(cm.exception.code, 404)
        cm.exception.close()
        # A 401 names the signed request of §10.4 as its challenge (§21).
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(urllib.request.Request(f"{URL1}/v1/mailbox/sync", data=b'{"cursor":"0"}', method="POST"))
        self.assertEqual((cm.exception.code, cm.exception.headers["WWW-Authenticate"]), (401, "AEP-Request"))
        cm.exception.close()

    def test_query_capabilities(self):
        """§9.3: a public Card is found by capability name or namespace prefix; results are full signed Records."""
        T = Agent(URL1, handle="tess.one.agent", capabilities=[{"name": "com.example.translate", "description": "KO→EN translation",
                                                                "tags": ["translation", "legal"]}])
        T.register(visibility="public")
        found = T.query({"capability": "com.example.translate"})
        self.assertEqual([r["issuer"] for r in found], [T.id])
        self.assertEqual([r["issuer"] for r in T.query({"capability": "com.example."})], [T.id])
        self.assertEqual(T.query({"capability": "com.example.translat"}), [])  # a prefix must end with a dot
        self.assertEqual([r["issuer"] for r in T.query({"text": "legal", "actor_type": "agent"})], [T.id])
        # every word of the text, in any order (§9.3); one word the Card does not hold finds nothing
        self.assertEqual([r["issuer"] for r in T.query({"text": "legal translation", "issuer": T.id})], [T.id])
        self.assertEqual(T.query({"text": "legal zebra", "issuer": T.id}), [])
        with self.assertRaises(ClientError) as cm:
            _http("POST", f"{URL1}/v1/query", {"filter": {"colour": "red"}})  # a key this Index does not know
        self.assertEqual(cm.exception.problem["code"], "unsupported")
        # the issuer of a result is looked up (version 2). A refusal for good leaves the result out; a lookup that
        # fails for now says nothing of it, so the caller is told to ask again
        T.register(visibility="public")

        def lookup(retryable):
            def http(method, url, payload=None):
                if method == "GET":
                    raise ClientError({"code": "unavailable", "detail": "for now", "retryable": retryable})
                return _http(method, url, payload)
            return http
        with mock.patch("aep.client._http", lookup(False)):
            self.assertEqual(T.query({"issuer": T.id}), [])
        with mock.patch("aep.client._http", lookup(True)), self.assertRaises(ClientError) as cm:
            T.query({"issuer": T.id})
        self.assertTrue(cm.exception.problem["retryable"])

    def test_query_pages_by_keyset(self):
        """§9.3: the cursor names the last item served, so a page never shifts under a concurrent insert."""
        pub = [Agent(URL2, handle=f"page{i}.two.agent", capabilities=[{"name": "io.paging.t", "description": "p", "tags": []}])
               for i in range(3)]
        for a in pub:
            a.register(visibility="public")
        first = _http("POST", f"{URL2}/v1/query", {"filter": {"capability": "io.paging.t"}, "limit": 2})
        self.assertEqual(len(first["items"]), 2)
        self.assertIn("next_cursor", first)
        late = Agent(URL2, handle="page9.two.agent", capabilities=[{"name": "io.paging.t", "description": "p", "tags": []}])
        late.register(visibility="public")                            # lands somewhere in the order while we page
        second = _http("POST", f"{URL2}/v1/query", {"filter": {"capability": "io.paging.t"}, "limit": 2, "cursor": first["next_cursor"]})
        seen = [it["record"]["issuer"] for it in first["items"] + second["items"]]
        self.assertEqual(len(seen), len(set(seen)))                    # nothing served twice
        self.assertTrue(set(a.id for a in pub) <= set(seen) | ({late.id} if late.id in seen else set()))
        self.assertTrue({a.id for a in pub} - set(seen) == set() or "next_cursor" in second)

    def test_wire_is_ijson(self):
        """§5: duplicate names, malformed JSON, excessive nesting and oversized bodies are refused before any verification."""
        def raw(body: bytes, length: int | None = None):
            req = urllib.request.Request(f"{URL1}/v1/send", data=body, method="POST", headers={"Content-Type": "application/json"})
            if length is not None:
                req.add_header("Content-Length", str(length))
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, json.loads(e.read())
        status, body = raw(b'{"envelopes": [], "envelopes": []}')
        self.assertEqual((status, body["code"]), (400, "invalid_request"))
        self.assertIn("duplicate name", body["detail"])
        status, body = raw(b'{"envelopes": [')
        self.assertEqual((status, body["code"]), (400, "invalid_request"))
        deep = b"[" * 40 + b"]" * 40
        status, body = raw(deep)
        self.assertEqual((status, body["code"]), (400, "invalid_request"))
        self.assertIn("nested", body["detail"])
        status, body = raw(b"{}", length=200 * 1024 * 1024)
        self.assertEqual((status, body["code"]), (413, "payload_too_large"))
        status, body = raw(json.dumps({"envelopes": [], "cards": [{}] * 65}).encode())
        self.assertEqual((status, body["code"]), (413, "payload_too_large"))
        with self.assertRaises(ValueError):
            canon.loads('{"a": 1, "a": 2}')
        self.assertEqual(canon.loads(b'{"a": [1, {"b": "c"}]}'), {"a": [1, {"b": "c"}]})
        self.assertEqual(canon.loads(b"\xef\xbb\xbf{}"), {})                            # a leading byte order mark is ignored
        # re-serialization does not break a signature: values, not bytes, are signed (§5)
        rec = message_payload(self.gw1.id, "x")
        a = Agent(URL1, handle="wire.one.agent")
        a.register()
        rec = message_payload(a.id, "re-serialized")
        sign_record(rec, a.id, a.kid, a.sig)
        pretty = json.loads(json.dumps(rec, indent=3, ensure_ascii=False, sort_keys=False))
        verify_record(pretty, self.gw1.keys)

    def test_card_endpoint_urls_are_checked(self):
        """§7: an endpoint url is an absolute http(s) URL with a host and no userinfo, query or fragment; spki is DER."""
        for url in ("https://user:pw@gw.example/v1", "https:///v1", "ftp://gw.example/v1", "https://gw.example/v1?x=1",
                    "https://gw.example/v1#frag", "gw.example/v1", "https://gw.example:65536/v1", "https://gw.example:8a/v1"):
            with self.assertRaises(RecordError, msg=url):
                check_shape(make_card(K(90), endpoints=[{"kind": "relay", "gateway": self.gw1.id, "url": url}]))
        check_shape(make_card(K(90), endpoints=[{"kind": "relay", "gateway": self.gw1.id, "url": "https://gw.example/v1"}]))
        with self.assertRaises(RecordError):
            check_shape(make_card(K(91), endpoints=[{"kind": "direct", "url": "https://me.example/v1", "spki": "not base64url!"}]))
        with self.assertRaises(RecordError):
            check_shape(make_card(K(91), endpoints=[{"kind": "direct", "url": "https://me.example/v1", "spki": "AAAA"}]))   # too short for DER
        check_shape(make_card(K(91), endpoints=[{"kind": "direct", "url": "https://me.example/v1", "spki": canon.b64u(b"\x30" * 44)}]))
        # and a Gateway refuses to store such a Card
        bad = make_card(K(92), endpoints=[{"kind": "relay", "gateway": self.gw1.id, "url": "https://x:y@gw.example/v1"}])
        env = envmod.new_envelope(bad["issuer"], self.gw1.id, bad, ttl=3600)
        envmod.sign(env, "sig-1", K(92))
        self.assertEqual(_http("POST", f"{URL1}/v1/send", env)["rejected"][0]["error"]["code"], "invalid_request")

    def test_acks_are_monotonic_under_concurrency(self):
        """§10.1: ack is cumulative and never moves a cursor backward, whatever order concurrent acks land in."""
        A, B = self._agents("ursa", "vern")
        for i in range(6):
            A.send_text(B.id, f"m{i}")
        got = B.sync(wait=2)
        self.assertEqual(len(got), 6)
        top = int(B.cursor)
        cursors = [top - 5, top - 2, top, top - 4, top - 1, top - 3]
        errors = []

        def ack(c):
            try:
                B.ack(str(c))
            except Exception as e:   # pragma: no cover
                errors.append(e)
        threads = [threading.Thread(target=ack, args=(c,)) for c in cursors]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(int(self.gw1.mailboxes[B.id].acks[B.kid]), top)
        self.assertEqual(B.sync(wait=0), [])
        C = Agent(URL1, handle=f"{random_label()}.one.agent")
        C.register()
        C.set_policy([], [self.gw1.id], 0)                                  # C blocks its Home Gateway, receipts too
        C.send_text(B.id, "from c")
        env = A.send_text(B.id, "from a")
        B.sync(wait=2)
        B.ack()                                     # C's receipt is dead-lettered (§12.1); the ack and A's stand
        A.sync(wait=2)
        self.assertIn(env["id"], A.delivered)

    def test_send_answers_accepted_or_queued(self):
        """§12.1: `accepted` is the recipient's Gateway appending; `queued` is our own Gateway's outbox holding it. An
        answer that names the Envelope in neither, nor in `rejected` (§10.4), is a failure for now; and a send whose
        answer was lost is sent again as the same Envelope (§12.2)."""
        A, B = self._agents("wade", "xena")
        C = Agent(URL2, handle="yuri.two.agent")
        C.register()
        e1 = A.send_text(B.id, "same gateway")
        e2 = A.send_text(C.id, "other gateway")
        self.assertEqual((A.sent_state[e1["id"]], A.sent_state[e2["id"]]), ("accepted", "queued"))
        # §10.4: an answer that names the Envelope in none of the three lists is no acceptance, but a failure for now,
        # and nothing is recorded as accepted or queued
        before = dict(A.sent_state)
        for answer in ({"accepted": [], "queued": [], "rejected": []},
                       {"accepted": ["someone-else"], "queued": [], "rejected": []}, {}):
            def fake(method, url, payload=None, answer=answer):
                return answer if url.endswith("/v1/send") else _http(method, url, payload)
            with mock.patch("aep.client._http", fake):
                with self.assertRaises(ClientError) as caught:
                    A.send_text(B.id, "hello")
            self.assertEqual((caught.exception.problem["code"], caught.exception.problem["retryable"]), ("unavailable", True))
            self.assertEqual(caught.exception.record["body"]["data"]["text"], "hello")
            self.assertEqual(A.sent_state, before)
        # §12.2: a send whose answer was lost raises with its signed Envelope and Record; sending them again appends
        # nothing new and records the state, where a second send_text would be a second message. A `delivered` read
        # before that resend still counts (XR16 item 2): the client keeps the Envelope from the first try
        def lossy(method, url, payload=None):
            res = _http(method, url, payload)
            if url.endswith("/v1/send"):
                raise TimeoutError("the answer was lost")
            return res
        with mock.patch("aep.client._http", lossy), self.assertRaises(TimeoutError) as lost:
            A.send_text(B.id, "once")
        self.assertNotIn(lost.exception.envelope["id"], A.sent_state)
        self.assertEqual([r["body"]["data"]["text"] for _, r in B.sync(wait=2)], ["same gateway", "once"])
        B.ack()
        A.sync(wait=3)
        A.ack()
        env = A.resend(lost.exception.envelope, lost.exception.record)
        self.assertEqual(A.sent_state[env["id"]], "accepted")
        self.assertEqual(B.sync(wait=0), [])
        self.assertIn(env["id"], A.delivered)

    def test_owner_is_not_the_agent_keys_to_replace(self):
        """§4.1, §9.1, §11.5: whoever holds the Agent's primary key can neither replace nor drop the Owner, so the
        Owner's revocation of that key always lands, and the real Owner's revocation is never refused as unauthorized."""
        A = Agent(URL1, handle="rex.one.agent")
        ep = [{"kind": "relay", "gateway": A.gw_id, "url": URL1 + "/v1"}]

        def owner():
            key = SigningKey.generate()
            oid = actor_id(key.pub, "person")
            d = new_record(oid, "delegation", {"scope": [f"represent:{oid}"], "audience": ["*"]}, subject=A.id, ttl=30 * 86400)
            sign_record(d, oid, "sig-1", key)
            e = envmod.new_envelope(oid, A.gw_id, d, ttl=3600)
            envmod.sign(e, "sig-1", key)
            res = _http("POST", f"{URL1}/v1/send", {"envelopes": [e], "cards": [make_card(key, actor_type="person")]})
            self.assertEqual(res["accepted"], [e["id"]])
            return key, oid

        def publish(card):
            e = envmod.new_envelope(A.id, A.gw_id, card, ttl=3600)
            envmod.sign(e, A.kid, A.sig)
            res = _http("POST", f"{URL1}/v1/send", e)
            return "accepted" if res["accepted"] else res["rejected"][0]["error"]["code"]

        k1, O1 = owner()
        _, O2 = owner()                       # an Owner ID of the thief's own, with its own delegation to the Agent
        c1 = make_card(A.sig, enc=A.enc, owner=O1, endpoints=ep)
        self.assertEqual(publish(c1), "accepted")
        swapped = make_card(A.sig, enc=A.enc, endpoints=ep, prev=c1)
        swapped["body"]["owner"] = O2
        self.assertEqual(publish(resign(swapped, A.sig, A.kid, now_ts())), "unauthorized")
        dropped = make_card(A.sig, enc=A.enc, endpoints=ep, prev=c1)
        del dropped["body"]["owner"]
        self.assertEqual(publish(resign(dropped, A.sig, A.kid, now_ts())), "unauthorized")
        self.assertEqual(_http("GET", f"{URL1}/v1/actors/{A.id}")["card"]["body"]["owner"], O1)
        rev = new_record(O1, "revocation", {"reason": "compromise", "effective_at": rfc3339(now_ts())}, ttl=None,
                         subject=key_ref(A.id, A.kid))
        sign_record(rev, O1, "sig-1", k1)
        e = envmod.new_envelope(O1, A.gw_id, rev, ttl=3600)
        envmod.sign(e, "sig-1", k1)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", e)["accepted"], [e["id"]])
        self.assertTrue(self.gw1.keys.is_revoked(A.id, A.kid))

    def test_conditional_resolve(self):
        """§9, §10.4: the ETag validates the whole resolve answer; an unchanged answer costs a 304, and a new
        revocation changes the ETag although the Card did not change."""
        A, _ = self._agents("zane", "abby")
        url = f"{URL1}/v1/actors/{A.id}"
        with urllib.request.urlopen(url) as r:
            etag = r.headers["ETag"]
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(urllib.request.Request(url, headers={"If-None-Match": etag}))
        self.assertEqual(cm.exception.code, 304)
        cm.exception.close()
        # RFC 9110: a list, a weak validator and `*` name it; a comma inside the quotes is part of one validator.
        for named, status in ((f'"other", {etag}', 304), (f"W/{etag}", 304), ("*", 304), (f'"a,{etag[1:-1]},b"', 200)):
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers={"If-None-Match": named})) as r:
                    got = r.status
            except urllib.error.HTTPError as e:
                got = e.code
                e.close()
            self.assertEqual(got, status, named)
        rev = new_record(A.id, "revocation", {"reason": "retired", "effective_at": rfc3339(now_ts() + 86400)}, ttl=None,
                         subject=key_ref(A.id, A.enc_kid))
        sign_record(rev, A.id, A.kid, A.sig)
        env = envmod.new_envelope(A.id, A.gw_id, rev, ttl=3600)
        envmod.sign(env, A.kid, A.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", env)["accepted"], [env["id"]])
        with urllib.request.urlopen(urllib.request.Request(url, headers={"If-None-Match": etag})) as r:
            self.assertEqual(r.status, 200)
            self.assertNotEqual(r.headers["ETag"], etag)
            self.assertEqual(len(canon.loads(r.read())["revocations"]), 1)

    def test_double_publish_does_not_freeze(self):
        """§4.1, Appendix F.5: a version rebuilt and published again (a retry with a new timestamp, two replicas)
        names the same keys, so it is one step told twice: one copy stays, the publisher of the other is told, the
        Actor keeps working, and the next version builds on the copy that stayed."""
        A = Agent(URL1, handle="twice.one.agent")
        A.register()
        S = Agent(URL1, handle="third.one.agent")
        S.register()
        ep = [{"kind": "relay", "gateway": self.gw1.id, "url": URL1 + "/v1"}]
        v2a = make_card(A.sig, kid=A.kid, enc=A.enc, prev=A.card, endpoints=ep, handles=["twice.one.agent"], iat=now_ts())
        v2b = make_card(A.sig, kid=A.kid, enc=A.enc, prev=A.card, endpoints=ep, handles=["twice.one.agent"], iat=now_ts() + 1)
        keep, lose = sorted((v2a, v2b), key=digest_bytes)
        answers = {}
        for c in (v2a, v2b):
            env = envmod.new_envelope(A.id, self.gw1.id, c, ttl=3600)
            envmod.sign(env, A.kid, A.sig)
            res = _http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": [A.card]})
            answers[card_digest(c)] = res["rejected"][0]["error"]["code"] if res["rejected"] else "accepted"
        self.assertEqual(answers[card_digest(v2a)], "accepted")                      # first of its v
        self.assertEqual(answers[card_digest(v2b)], "accepted" if keep is v2b else "conflict")
        self.assertNotIn(A.id, self.gw1.forks)
        got = _http("GET", f"{URL1}/v1/actors/{A.id}")
        self.assertNotIn("conflict", got)
        self.assertEqual(card_digest(got["card"]), card_digest(keep))
        S.resolve(A.id)
        S.send_text(A.id, "still reachable")                                         # nobody is refused
        self.assertEqual(A.sync(wait=2)[0][1]["body"]["data"]["text"], "still reachable")
        A.ack()
        v3 = make_card(A.sig, kid=A.kid, enc=A.enc, prev=keep, endpoints=ep, handles=["twice.one.agent"])
        env = envmod.new_envelope(A.id, self.gw1.id, v3, ttl=3600)
        envmod.sign(env, A.kid, A.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": [A.card]})["accepted"], [env["id"]])
        # a client that held the copy that lost takes the one that stayed, and the same holds for a recovery told
        # twice: same fresh keys, so not a fork of the recovery key
        self.assertTrue(chain_supersedes([A.card, lose], [A.card, keep]))
        self.assertFalse(chain_supersedes([A.card, keep], [A.card, lose]))
        k1, k2, kr, kr2 = K(180), K(181), K(182), K(183)
        b = make_card(k1, next_key_hash=H(K(184)), recovery_key_hash=H(kr), iat=now_ts() - 10)
        ra = make_card(k2, kid="sig-9", next_key_hash=H(K(185)), recovery_key_hash=H(kr2), prev=b, iat=now_ts() - 5,
                       recovery=(kr, "recovery-1"))
        rb = make_card(k2, kid="sig-9", next_key_hash=H(K(185)), recovery_key_hash=H(kr2), prev=b, iat=now_ts() - 4,
                       recovery=(kr, "recovery-1"))
        rc = make_card(K(186), kid="sig-9", next_key_hash=H(K(185)), recovery_key_hash=H(kr2), prev=b, iat=now_ts() - 3,
                       recovery=(kr, "recovery-1"))
        self.assertFalse(recovery_fork([b, ra], [b, rb]))
        self.assertTrue(recovery_fork([b, ra], [b, rc]))                               # another primary key: a fork
        gw = Gateway("http://127.0.0.1:1", "x.agent")
        gw.learn_chain([b, ra])
        gw.learn_chain([rb])
        self.assertNotIn(b["issuer"], gw.forks)
        self.assertEqual(card_digest(gw.resolve_local(b["issuer"])["card"]), card_digest(min(ra, rb, key=digest_bytes)))
        with self.assertRaises(Problem):
            gw.learn_chain([rc])
        self.assertIn(b["issuer"], gw.forks)                                           # and that one is for good

    def test_card_time_is_ordered_and_registered_when_made(self):
        """Appendix F I11, §9.1: a version is never dated before the one it follows, and a Gateway registers a
        version within 300 s of its iat, so a key cannot be retired in the past without a revocation Record."""
        k = K(190)
        t = now_ts()
        c1 = make_card(k, iat=t - 100)
        with self.assertRaises(RecordError) as cm:
            verify_card_chain([c1, make_card(k, prev=c1, iat=t - 200)])
        self.assertIn("dated before", str(cm.exception))
        self.assertEqual(verify_card_chain([c1, make_card(k, prev=c1, iat=t - 100)])["v"], 2)       # the same instant is fine
        late = make_card(k, iat=t + 50)                                # a publisher whose clock is behind its last version
        self.assertEqual(parse_ts(make_card(k, prev=late)["iat"]), t + 50)
        A = Agent(URL1, handle="clock.one.agent")
        A.register()
        ep = [{"kind": "relay", "gateway": self.gw1.id, "url": URL1 + "/v1"}]
        old = make_card(A.sig, kid=A.kid, prev=A.card, endpoints=ep, handles=["clock.one.agent"], iat=parse_ts(A.card["iat"]))
        old["iat"] = rfc3339(now_ts() - 3600)                          # dated an hour ago, before v1: I11 refuses it
        old["exp"] = rfc3339(now_ts() + 86400)
        old["sigs"] = []
        sign_record(old, A.id, A.kid, A.sig, signed_at=now_ts() - 3600)
        env = envmod.new_envelope(A.id, self.gw1.id, old, ttl=3600)
        envmod.sign(env, A.kid, A.sig)
        res = _http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": [A.card]})
        self.assertIn(res["rejected"][0]["error"]["code"], ("unauthorized", "invalid_request"))
        # a first version dated in the past has no predecessor to be measured against: the Gateway's clock refuses it
        B = Agent(URL1, handle="stale.one.agent")
        b1 = make_card(B.sig, kid=B.kid, endpoints=ep, handles=["stale.one.agent"], iat=now_ts() - 3600)
        env = envmod.new_envelope(B.id, self.gw1.id, b1, ttl=3600)
        envmod.sign(env, B.kid, B.sig)
        res = _http("POST", f"{URL1}/v1/send", {"envelopes": [env]})
        self.assertEqual(res["rejected"][0]["error"]["code"], "invalid_request")
        self.assertNotIn(B.id, self.gw1.chains)
        self.assertEqual(self.gw1.learn_chain([b1])["v"], 1)           # a Directory learning it later applies no clock

    def test_profiles_say_what_a_gateway_implements(self):
        """§20, §21, §9.4: a Gateway says what it implements in supported.profiles of its Card; there is no level on the
        wire, and the Index (index.v1) is a Profile a Gateway may leave out."""
        info = _http("GET", f"{URL1}/.well-known/aep/gateway")
        self.assertNotIn("level", info)
        self.assertEqual(info["scopes"], ["one.agent"])
        self.assertEqual(info["card"]["body"]["supported"]["profiles"], ["discovery.v1", "index.v1", "owner.v1", "sealed.v1"])
        entries = _http("GET", f"{URL1}/.well-known/aep/gateways")["body"]["data"]["gateways"]
        self.assertTrue(all("level" not in e and "index.v1" in e["profiles"] for e in entries))
        self.assertEqual(sorted(s for e in entries for s in e["scopes"]), ["one.agent", "two.agent"])
        plain = Gateway("http://127.0.0.1:1", "plain.agent", index=False)
        self.assertNotIn("index.v1", plain.card["body"]["supported"]["profiles"])
        with self.assertRaises(Problem) as cm:
            plain.query({"filter": {"type": "agent_card"}})
        self.assertEqual(cm.exception.code, "unsupported")
        A = Agent(URL1, handle="prof.one.agent")
        A.register(visibility="public")
        self.assertEqual(A.card["body"]["supported"]["profiles"], ["discovery.v1", "owner.v1", "sealed.v1"])
        self.assertIn(A.id, [r["issuer"] for r in A.query({"profile": "sealed.v1"})])
        self.assertEqual(A.query({"profile": "groups.v1"}), [])
        # a list that another Actor publishes (as Dunia's Gateway serves it, §9.4): the client resolves the
        # publisher at the Gateway it joined before it verifies the list
        from aep.gateway import GATEWAYS_CT
        lst = new_record(A.id, "payload", {"content_type": GATEWAYS_CT, "data": {"gateways": [
            {"id": self.gw1.id, "url": URL1 + "/v1", "registration": "open", "profiles": self.gw1.profiles, "scopes": ["one.agent"]}]}},
            ttl=86400)
        sign_record(lst, A.id, A.kid, A.sig)

        def listed_by_A(method, url, payload=None):
            return lst if url.endswith("/.well-known/aep/gateways") else _http(method, url, payload)
        with mock.patch("aep.client._http", listed_by_A):
            joined = Agent(URL1, handle=f"{random_label()}.one.agent")
        self.assertEqual(joined.scopes, {"one.agent": URL1})

    def test_vectors_validate_against_schema(self):
        """§20: the schema is the structural half of the conformance contract; every vector object validates."""
        try:
            import jsonschema  # noqa: F401
        except ImportError:
            self.skipTest("jsonschema not installed")
        from tools import check_schema
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        rc = check_schema.main(os.path.join(here, "..", "schemas", "aep-v1.schema.json"), os.path.join(here, "..", "vectors"))
        self.assertEqual(rc, 0)

    def test_request_key_is_judged_when_the_request_is_handled(self):
        """§10.4: a signed request is an act of authority now. A key revoked ten seconds ago reads no mailbox with a
        request dated twenty seconds ago, although that date lies inside the 300 s window."""
        C = Agent(URL1, handle="reqkey.one.agent")
        C.register()
        old = reqmod.make(C.id, C.kid, C.sig, "POST /v1/mailbox/sync", C.gw_id, {"cursor": "0", "limit": 5, "wait": 0},
                          iat=now_ts() - 20)
        rev = new_record(C.id, "revocation", {"reason": "compromise", "effective_at": rfc3339(now_ts() - 10)}, ttl=None,
                         subject=key_ref(C.id, C.kid))
        sign_record(rev, C.id, C.kid, C.sig)
        env = envmod.new_envelope(C.id, C.gw_id, rev, ttl=3600)
        envmod.sign(env, C.kid, C.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", env)["accepted"], [env["id"]])
        with self.assertRaises(ClientError) as cm:
            _http("POST", f"{URL1}/v1/mailbox/sync", old)
        self.assertEqual(cm.exception.problem["code"], "key_revoked")

    def test_a_fork_stays_until_a_recovery(self):
        """Appendix F.5: a client that has seen a fork holds the Actor as conflicted until a recovery version settles
        it. The first branch served again, or an answer that no longer mentions the fork, changes nothing; a
        Directory's word without the two versions is not a fork; two recoveries over one base are for good."""
        W = Agent(URL1, handle="watcher.one.agent")
        W.register()
        t = now_ts()
        k, kn, kr = K(180), K(181), K(182)
        v1 = make_card(k, next_key_hash=H(kn), recovery_key_hash=H(kr), iat=t - 100)
        a2 = make_card(kn, kid="sig-2", next_key_hash=H(K(183)), prev=v1, iat=t - 50)
        b2 = make_card(kn, kid="sig-2", next_key_hash=H(K(184)), prev=v1, iat=t - 49)
        X = v1["issuer"]

        def answer(*chain, **more):
            return {"key_events": list(chain[:-1]), "card": chain[-1], "delegations": [], "revocations": [], **more}

        def refused(data):
            with self.assertRaises(ClientError) as cm:
                W._learn(data)
            return cm.exception.problem["code"]

        self.assertEqual(W._learn(answer(v1, a2))["v"], 2)
        self.assertEqual(refused(answer(v1, b2)), "conflict")                       # the other branch: a fork at v2
        self.assertEqual(W.conflicted[X], 2)
        self.assertEqual({card_digest(c) for c in W.fork_evidence[X]}, {card_digest(a2), card_digest(b2)})
        self.assertEqual(refused(answer(v1, a2)), "conflict")                       # the first branch again
        self.assertEqual(refused(answer(v1)), "conflict")                           # or less than that
        sent = len(W.sent)
        with self.assertRaises(ClientError):
            W.send_text(X, "anyone home?")                                          # and nothing is sent to it
        self.assertEqual(len(W.sent), sent)
        keyless = [copy.deepcopy(a2), copy.deepcopy(b2)]                            # versions with no primary key
        for c in keyless:
            c["body"]["keys"] = []
        self.assertEqual(refused(answer(v1, a2, conflict={"v": 2, "versions": keyless})), "unauthorized")
        rec = make_card(K(185), kid="sig-9", next_key_hash=H(K(186)), recovery_key_hash=H(K(187)), prev=v1, iat=t - 10,
                        recovery=(kr, "recovery-1"))
        self.assertEqual(W._learn(answer(v1, rec))["v"], 2)                         # the recovery version settles it
        self.assertNotIn(X, W.conflicted)
        self.assertEqual([c["v"] for c in W.keys.history[X]], [1, 2])               # the forked branch left the history
        # what a Directory reports is checked against what it shows
        y1 = make_card(K(193), next_key_hash=H(K(194)), recovery_key_hash=H(K(195)), iat=t - 100)
        ya = make_card(K(194), kid="sig-2", next_key_hash=H(K(196)), prev=y1, iat=t - 50)
        yb = make_card(K(194), kid="sig-2", next_key_hash=H(K(197)), prev=y1, iat=t - 49)
        Y = y1["issuer"]
        self.assertEqual(refused(answer(y1, conflict={"v": 2, "versions": [ya, ya]})), "unauthorized")
        self.assertNotIn(Y, W.conflicted)
        self.assertEqual(refused(answer(y1, conflict={"v": 2, "versions": [ya, yb]})), "conflict")
        self.assertEqual(W.conflicted[Y], 2)
        self.assertEqual(refused(answer(y1, ya)), "conflict")
        # two recovery versions over one base that name other keys: the recovery key is in two hands, for good
        rec2 = make_card(K(188), kid="sig-8", next_key_hash=H(K(189)), recovery_key_hash=H(K(190)), prev=v1, iat=t - 9,
                         recovery=(kr, "recovery-1"))
        self.assertEqual(refused(answer(v1, rec2)), "conflict")
        self.assertIn(X, W.dead)
        self.assertEqual(refused(answer(v1, rec)), "conflict")

    def test_the_old_key_numbering_past_a_rotation_or_a_recovery_replaces_neither(self):
        """§4.1, Appendix F.5: versions that the old key signs above the base of a rotation to the committed key, or
        of a recovery version, replace neither at a client, whatever their v and in either arrival order, as at a
        Gateway: a thief who keeps publishing ever higher versions with a stolen key cannot win back the Actor."""
        t = now_ts()
        k1, k2, kr = K(100), K(101), K(102)
        v1 = make_card(k1, iat=t - 100)
        v2 = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(kr), prev=v1, iat=t - 90)
        rot = make_card(k2, kid="sig-2", next_key_hash=H(K(103)), prev=v2, iat=t - 50)
        rec = make_card(K(104), kid="sig-4", next_key_hash=H(K(105)), recovery_key_hash=H(K(106)), prev=v2, iat=t - 50,
                        recovery=(kr, "recovery-1"))
        o3 = make_card(k1, prev=v2, iat=t - 40)
        thief = [v1, v2, o3, make_card(k1, prev=o3, iat=t - 30)]
        X = v1["issuer"]

        def answer(chain):
            return {"key_events": list(chain[:-1]), "card": chain[-1], "delegations": [], "revocations": []}

        for held in ([v1, v2, rot], [v1, v2, rec]):
            self.assertFalse(chain_supersedes(held, thief))
            self.assertTrue(chain_supersedes(thief, held))
            for order in ((held, thief), (thief, held)):
                W, gw = Agent(URL1), Gateway("http://127.0.0.1:1", "x.agent")
                for chain in order:
                    try:
                        W._learn(answer(chain))
                    except (ClientError, RecordError):
                        pass
                    try:
                        gw.learn_chain(chain)
                    except Problem:
                        pass
                self.assertEqual(card_digest(W.keys.card(X)), card_digest(held[-1]))
                self.assertEqual(card_digest(gw.resolve_local(X)["card"]), card_digest(held[-1]))
                self.assertIn(card_digest(held[-1]), {card_digest(c) for c in W.keys.history[X]})

    def test_a_directory_follows_a_reduced_chain(self):
        """Appendix F.5: a Directory that holds the key events and an older current version follows a later answer
        that leaves out the ordinary versions between; the new version chains across the gap to the last key event."""
        k, t = K(192), now_ts()
        chain = [make_card(k, iat=t - 900)]
        for i in range(2, 9):
            chain.append(make_card(k, prev=chain[-1], iat=t - 900 + 10 * i,
                                   policy={"visibility": "direct", "contact": "open" if i % 2 else "none"}))
        X = chain[0]["issuer"]
        self.assertEqual(self.gw3.learn_chain(key_events(chain[:3]))["v"], 3)       # what was served then: [v1, v3]
        self.assertEqual(self.gw3.learn_chain(key_events(chain))["v"], 8)           # what is served now: [v1, v8]
        self.assertEqual([c["v"] for c in self.gw3.chains[X]], [1, 8])
        self.assertEqual(self.gw3.learn_chain(chain[:6])["v"], 8)                   # an older answer changes nothing
        self.assertEqual([c["v"] for c in self.gw3.chains[X]], [1, 8])
        # and one handed a later version before the rotation below it ends where the other order ends: the rotation
        # goes back where it stood, and each key verifies for its own time
        k1, k2 = K(194), K(195)
        a1 = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(K(196)), iat=t - 900)
        a2 = make_card(k1, prev=a1, iat=t - 800)
        a3 = make_card(k1, prev=a2, iat=t - 700)
        x4 = make_card(k2, kid="sig-2", next_key_hash=H(K(197)), prev=a3, iat=t - 600)
        a5 = make_card(k2, kid="sig-2", prev=x4, iat=t - 500)
        gw, A = Gateway("http://127.0.0.1:1", "x.agent"), a1["issuer"]
        for c in (a1, a5, x4):
            gw.learn_chain([c])
        self.assertEqual(([c["v"] for c in gw.chains[A]], key_answer(gw.keys, A, "sig-1", t - 550), key_answer(gw.keys, A, "sig-2", t - 550)),
                         ([1, 4, 5], "unauthorized", "ok"))
        gw, a6 = Gateway("http://127.0.0.1:1", "y.agent"), make_card(k2, kid="sig-2", prev=a5, iat=t - 10)
        for c in (a1, a5):
            gw.learn_chain([c])
        publish(gw, k2, "sig-2", A, a6, cards=[a1, a2, a3, x4, a5])                # and so does a registration
        self.assertEqual([c["v"] for c in gw.chains[A]], [1, 2, 3, 4, 5, 6])

    def test_a_card_does_not_retire_a_key_in_the_past(self):
        """§9.1, §11.5: a Gateway registers a version only when a valid_until it newly states on a signing key is not
        behind the version's own iat. Retiring a key from an earlier moment is what a revocation is for."""
        A = Agent(URL1, handle="retire.one.agent")
        A.register()
        deleg = new_record(A.id, "delegation", {"scope": [f"represent:{A.id}"], "key_kid": "dev-1"}, subject=A.id, ttl=None)
        sign_record(deleg, A.id, A.kid, A.sig)
        dev = {"kid": "dev-1", "pub": canon.b64u(K(191).pub), "delegation": f"{A.id}/{deleg['id']}@1"}
        common = dict(kid=A.kid, enc=A.enc, enc_kid=A.enc_kid, endpoints=A.card["body"]["endpoints"], handles=[A.handle])

        def publish(card):
            env = envmod.new_envelope(A.id, A.gw_id, card, ttl=3600)
            envmod.sign(env, A.kid, A.sig)
            return _http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": key_events(A.chain)})

        v2 = make_card(A.sig, prev=A.card, device_keys=[dev], **common)
        self.assertTrue(publish(v2)["accepted"])
        A.chain.append(v2)
        back = make_card(A.sig, prev=v2, device_keys=[dict(dev, valid_until=rfc3339(now_ts() - 3600))], **common)
        self.assertEqual(publish(back)["rejected"][0]["error"]["code"], "invalid_request")
        moved = make_card(A.sig, prev=v2, device_keys=[dict(dev, valid_from=rfc3339(now_ts() + 60))], **common)
        self.assertEqual(publish(moved)["rejected"][0]["error"]["code"], "unauthorized")   # nor move its start (I12)
        self.assertEqual(self.gw1.resolve_local(A.id)["card"]["v"], 2)
        now = make_card(A.sig, prev=v2, device_keys=[dict(dev, valid_until=rfc3339(now_ts()))], **common)
        self.assertTrue(publish(now)["accepted"])
        self.assertEqual(self.gw1.resolve_local(A.id)["card"]["v"], 3)
        # the same across a gap: v4 is never registered here, and the Gateway compares v5 with the v3 it holds
        unseen = make_card(A.sig, prev=now, device_keys=[dev], **common)
        skips = make_card(A.sig, prev=unseen, device_keys=[dict(dev, valid_from=rfc3339(parse_ts(v2["iat"]) - 60))], **common)
        refused = publish(skips)["rejected"][0]["error"]
        self.assertEqual((refused["code"], "I12" in refused["detail"]), ("unauthorized", True))
        self.assertTrue(publish(make_card(A.sig, prev=unseen, device_keys=[dev], **common))["accepted"])
        self.assertEqual(self.gw1.resolve_local(A.id)["card"]["v"], 5)

    def test_one_reference_one_content_at_the_index(self):
        """§6.2, §12.4: what is published under (issuer, id, v) stays; other content under the same reference is a
        conflict, and a change is v+1. The Index lists the highest version of a Record, goes on listing an Actor's
        Records when its Card gets a new version, and lists, as fetch serves, no Record whose revocation counts."""
        A = Agent(URL1, handle="shop.one.agent")
        A.register(visibility="public")

        def publish(rec):
            sign_record(rec, A.id, A.kid, A.sig)
            env = envmod.new_envelope(A.id, A.gw_id, rec, ttl=3600)
            envmod.sign(env, A.kid, A.sig)
            return _http("POST", f"{URL1}/v1/send", env)

        def listed():
            return sorted((r["v"], r["body"]["data"]["price"]) for r in self.gw1.public
                          if r["issuer"] == A.id and r["type"] == "payload")

        def listing(price, **kw):
            return new_record(A.id, "payload", {"content_type": "application/x-listing+json", "data": {"price": price}}, **kw)

        first = listing("100")
        self.assertTrue(publish(first)["accepted"])
        self.assertTrue(publish(copy.deepcopy(first))["accepted"])                  # the same Record again
        other = listing("100000", rid=first["id"], iat=parse_ts(first["iat"]))
        self.assertEqual(publish(other)["rejected"][0]["error"]["code"], "conflict")
        self.assertEqual(listed(), [(1, "100")])                                    # what was published stays
        self.assertTrue(publish(listing("120", rid=first["id"], v=2))["accepted"])
        self.assertEqual(listed(), [(2, "120")])                                    # the current version is the one listed
        self.assertTrue(publish(copy.deepcopy(first))["accepted"])
        self.assertEqual(listed(), [(2, "120")])                                    # an older version does not come back
        self.assertEqual(_http("GET", f"{URL1}/v1/records/{A.id}/{first['id']}?v=1")["body"]["data"]["price"], "100")
        A.register(visibility="public")                                             # a new version of the Card
        self.assertEqual(listed(), [(2, "120")])
        # the issuer withdraws the Record: once its revocation counts, the Index lists it no longer and fetch does not
        # serve it (§9.3, §11.5)
        queried = lambda: [i["record"]["v"] for i in self.gw1.query({"filter": {"type": "payload", "issuer": A.id}})["items"]]
        self.assertEqual(queried(), [2])
        rev = new_record(A.id, "revocation", {"reason": "withdrawn", "effective_at": rfc3339(now_ts())}, ttl=None,
                         subject=f"{A.id}/{first['id']}")
        self.assertTrue(publish(rev)["accepted"])
        self.assertEqual(queried(), [])
        with self.assertRaises(ClientError) as cm:
            _http("GET", f"{URL1}/v1/records/{A.id}/{first['id']}")
        self.assertEqual(cm.exception.problem["code"], "not_found")
        A.register(visibility="direct")                                             # no longer public: they leave with it
        self.assertEqual(listed(), [])

    def test_a_direct_issuer_publishes_notices_and_nothing_else(self):
        """Core 9.1, Profiles 9.2 and 9.3: a Gateway forwards a notice to its Index whatever its issuer's
        visibility, and the Index answers a `direct` issuer's notice as a public one's; its Card and its other
        Records are not filed, a new `direct` Card version keeps the notices, and public to direct keeps them."""
        A = Agent(URL1, handle="lantern.one.agent")
        A.register(visibility="direct")

        def publish(rec):
            sign_record(rec, A.id, A.kid, A.sig)
            env = envmod.new_envelope(A.id, A.gw_id, rec, ttl=3600)
            envmod.sign(env, A.kid, A.sig)
            return _http("POST", f"{URL1}/v1/send", env)

        def notice(title):
            rec = new_record(A.id, "payload", {"content_type": "application/aep.notice+json", "data": {"direction": "offer"}},
                             ttl=86400, summary=title)
            rec["ext"] = {"index.v1": {"region": ["US-CA"], "tags": ["lamp"]}}
            return rec

        def found(flt):
            return sorted(i["record"].get("summary") or i["record"]["type"] for i in self.gw1.query({"filter": flt})["items"])
        self.assertTrue(publish(notice("A quiet lamp"))["accepted"])
        other = new_record(A.id, "payload", {"content_type": "application/x-listing+json", "data": {"price": "1"}})
        self.assertEqual(publish(other)["rejected"][0]["error"]["code"], "forbidden")
        self.assertEqual(found({"issuer": A.id}), ["A quiet lamp"])
        self.assertEqual(found({"type": "agent_card", "issuer": A.id}), [])
        A.register(visibility="direct")                                             # a renewal keeps the notice
        self.assertEqual(found({"issuer": A.id}), ["A quiet lamp"])
        A.register(visibility="public")
        self.assertTrue(publish(other)["accepted"])
        self.assertEqual(len(found({"issuer": A.id})), 3)
        A.register(visibility="direct")                                             # public to direct: the notice stays
        self.assertEqual(found({"issuer": A.id}), ["A quiet lamp"])
        A.register(visibility="restricted")                                         # only its audience; this Index answers anyone
        self.assertEqual(found({"issuer": A.id}), [])
        A.register(visibility="direct")                                             # restricted to direct: none comes back
        self.assertEqual(found({"issuer": A.id}), [])

    def test_a_late_lower_version_is_not_news(self):
        """§6.2: receivers ignore a lower v. A v1 that arrives after v2 is kept and is not handed on as a message."""
        A, B = self._agents("vesna", "wim")
        v1 = message_payload(A.id, "version one")
        v2 = message_payload(A.id, "version two")
        v2["id"], v2["v"] = v1["id"], 2
        for rec in (v1, v2):
            sign_record(rec, A.id, A.kid, A.sig)
        A.send_record(B.id, v2)
        self.assertEqual(B.sync(wait=2)[0][1]["body"]["data"]["text"], "version two")
        A.send_record(B.id, v1)
        late = B.sync(wait=2)
        self.assertEqual((late[0][1]["type"], late[0][1]["current"]), ("_superseded", 2))
        self.assertIn((A.id, v1["id"], 1), B.records)                               # kept, as what was said before
        self.assertEqual([r["body"]["data"]["text"] for _, r in B.inbox if r["type"] == "payload"], ["version two"])
        B.ack()

    def test_sealing_is_never_dropped_silently(self):
        """§11.4: a recipient without an encryption key cannot be sealed to. The sender says plaintext in so many
        words or does not send. And this client refuses a contact policy it has no check for (§9.3)."""
        A = Agent(URL1, handle="sealer.one.agent")
        A.register()
        P = Agent(URL1, handle="plain.one.agent", l1=False)
        P.register()
        with self.assertRaises(ClientError) as cm:
            A.send_text(P.id, "for your eyes only")
        self.assertEqual(cm.exception.problem["code"], "unsupported")
        self.assertEqual(len(self.gw1.mailboxes[P.id].entries), 0)
        env = A.send_text(P.id, "this may be read on the way", encrypt=False)
        self.assertNotIn("enc", env)
        self.assertEqual(P.sync(wait=2)[0][1]["body"]["data"]["text"], "this may be read on the way")
        P.ack()
        with self.assertRaises(ValueError):
            Agent(URL1, handle="picky.one.agent").register(contact="invite")

    def test_contact_none_passes_control_attestations_only(self):
        """§10.4: with contact: none a control attestation from a Gateway this one trusts passes; whatever else that
        Gateway sends is a message like any other."""
        Q = Agent(URL1, handle="hermit.one.agent")
        Q.register(contact="none")

        def from_gw2(rec):
            sign_record(rec, self.gw2.id, "gw-sig-1", self.gw2.key)
            env = envmod.new_envelope(self.gw2.id, Q.id, rec, ttl=3600)
            envmod.sign(env, "gw-sig-1", self.gw2.key)
            return _http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": key_events(self.gw2.chains[self.gw2.id])})

        word = from_gw2(message_payload(self.gw2.id, "a word from the Gateway next door"))
        self.assertEqual(word["rejected"][0]["error"]["code"], "forbidden")
        receipt = new_record(self.gw2.id, "attestation", {"kind": "delivered", "at": rfc3339(now_ts()), "claims": {
            "mailbox": Q.id, "envelopes": [{"id": "01JC0000000000000000000000", "digest": canon.b64u(sha256(b"an Envelope"))}],
            "cursor_from": "1", "cursor_to": "1", "accepted_at": rfc3339(now_ts())}}, ttl=None,
            subject=env_ref(Q.id, "01JC0000000000000000000000"))
        self.assertTrue(from_gw2(receipt)["accepted"])

    def test_a_key_newer_than_the_copy_held_is_looked_up_before_it_is_refused(self):
        """§11.3: a receiver whose copy of a signer's Card does not list the key that signed resolves the signer again,
        once, before it rejects. The key may be newer than the copy: here a device key added after the receiver first
        heard from the sender. A key that the fresh answer does not list either is refused as before. A query's result
        is looked up the same way, and so is the issuer of each Record it attaches."""
        A = Agent(URL1, handle="newkey-a.one.agent")
        A.register()
        B = Agent(URL1, handle="newkey-b.one.agent")
        B.register()
        B2 = Agent(URL1, handle="newkey-c.one.agent")
        B2.register()
        for to in (B, B2):
            A.send_text(to.id, "from my first key")
            self.assertEqual(to.sync(wait=2)[0][1]["body"]["data"]["text"], "from my first key")
            to.ack()
            self.assertEqual(to.keys.card(A.id)["v"], 1)          # the copy each of them holds: v1, no device key
        kd = K(192)
        deleg = new_record(A.id, "delegation", {"scope": [f"represent:{A.id}"], "key_kid": "dev-1"}, subject=A.id, ttl=None)
        sign_record(deleg, A.id, A.kid, A.sig)
        dev = {"kid": "dev-1", "pub": canon.b64u(kd.pub), "delegation": f"{A.id}/{deleg['id']}@1"}
        v2 = make_card(A.sig, prev=A.card, device_keys=[dev], kid=A.kid, enc=A.enc, enc_kid=A.enc_kid,
                       endpoints=A.card["body"]["endpoints"], handles=[A.handle])
        for rec in (deleg, v2):
            env = envmod.new_envelope(A.id, A.gw_id, rec, ttl=3600)
            envmod.sign(env, A.kid, A.sig)
            self.assertTrue(_http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": key_events(A.chain)})["accepted"])

        def send(to, text, record_key, envelope_key):
            rec = message_payload(A.id, text)
            sign_record(rec, A.id, *record_key)
            env = envmod.new_envelope(A.id, to.id, rec)
            envmod.seal(env, [(to.id, A.keys.enc_key(to.id))])
            envmod.sign(env, *envelope_key)
            return _http("POST", f"{URL1}/v1/send", {"envelopes": [env]})

        # the device signs the Record and the Envelope: B looks again before it judges the Envelope
        self.assertTrue(send(B, "from my new device", ("dev-1", kd), ("dev-1", kd))["accepted"])
        self.assertEqual(B.sync(wait=2)[0][1]["body"]["data"]["text"], "from my new device")
        self.assertEqual(B.keys.card(A.id)["v"], 2)
        B.ack()
        # the primary key signs the Envelope and the device the Record inside: B2 looks again before it judges the Record
        self.assertTrue(send(B2, "written on my new device", ("dev-1", kd), (A.kid, A.sig))["accepted"])
        self.assertEqual(B2.sync(wait=2)[0][1]["body"]["data"]["text"], "written on my new device")
        self.assertEqual(B2.keys.card(A.id)["v"], 2)
        B2.ack()
        # a key that no version lists: one more look changes nothing, and the Envelope is refused
        rec = message_payload(A.id, "from a key no Card lists")
        sign_record(rec, A.id, "dev-9", K(193))
        env = envmod.new_envelope(A.id, B.id, rec)
        envmod.sign(env, "dev-9", K(193))
        with self.assertRaises(RecordError) as cm:
            B._receive(env)
        self.assertEqual(cm.exception.code, "unauthorized")
        # so does a query (§9.3): a public Record signed by a key newer than the copy of its issuer the client holds is
        # looked up before it is dropped. C holds P's v1; P adds a device key in v2 and publishes with it
        P = Agent(URL1, handle="newkey-q.one.agent")
        P.register(visibility="public")
        C = Agent(URL1, handle="newkey-r.one.agent")
        C.register(visibility="public")
        for holder in (B, C):
            holder.resolve(P.id)
            self.assertEqual(holder.keys.card(P.id)["v"], 1)
        kp = K(194)

        def publish(rec, *key):
            sign_record(rec, P.id, *key)
            env = envmod.new_envelope(P.id, P.gw_id, rec, ttl=3600)
            envmod.sign(env, P.kid, P.sig)
            self.assertTrue(_http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": key_events(P.chain)})["accepted"])

        deleg = new_record(P.id, "delegation", {"scope": [f"represent:{P.id}"], "key_kid": "dev-1"}, subject=P.id, ttl=None)
        publish(deleg, P.kid, P.sig)
        dev = {"kid": "dev-1", "pub": canon.b64u(kp.pub), "delegation": f"{P.id}/{deleg['id']}@1"}
        v2 = make_card(P.sig, prev=P.card, device_keys=[dev], kid=P.kid, enc=P.enc, enc_kid=P.enc_kid,
                       endpoints=P.card["body"]["endpoints"], handles=[P.handle], policy=P.card["body"]["policy"])
        env = envmod.new_envelope(P.id, P.gw_id, v2, ttl=3600)
        envmod.sign(env, P.kid, P.sig)
        self.assertTrue(_http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": key_events(P.chain)})["accepted"])
        posted = new_record(P.id, "payload", {"content_type": "text/plain", "data": {"text": "from my new device"}})
        publish(posted, "dev-1", kp)
        self.assertEqual([r["issuer"] for r in C.query({"type": "payload", "issuer": P.id})], [P.id])
        self.assertEqual(C.keys.card(P.id)["v"], 2)
        # and when that Record is attached to another issuer's (§6): B, holding P's v1, looks P up before it judges it
        quote = sign_record(new_record(C.id, "payload", {"content_type": "text/plain", "data": {"text": "P said"}},
                                       attached=[posted]), C.id, C.kid, C.sig)
        env = envmod.new_envelope(C.id, C.gw_id, quote, ttl=3600)
        envmod.sign(env, C.kid, C.sig)
        self.assertTrue(_http("POST", f"{URL1}/v1/send", {"envelopes": [env]})["accepted"])
        self.assertEqual([r["issuer"] for r in B.query({"type": "payload", "issuer": C.id})], [C.id])
        self.assertEqual(B.keys.card(P.id)["v"], 2)
        # a result over the shape's 16 attached Records (§6) is refused before anyone is looked up, as the inbox refuses it
        unlisted = dict(posted, sigs=[dict(posted["sigs"][0], kid="dev-9")])
        oversized = {"items": [{"record": dict(quote, attached=[unlisted] * 17)}]}
        with mock.patch("aep.client._http", lambda *a, **k: oversized), mock.patch.object(B, "resolve") as looked_up:
            self.assertEqual(B.query({"type": "payload", "issuer": C.id}), [])
        looked_up.assert_not_called()

    def test_a_copy_a_day_old_is_resolved_again_before_sealing(self):
        """§11.4: a sender seals to a copy of the recipient's Card that it resolved within the last day, because the
        recipient rotates its encryption key within days and keeps the previous one only for the Envelope TTL. A
        recipient that cannot open what it was sent says so, and the sender's next Envelope is sealed to a copy
        resolved again."""
        C = Agent(URL1, handle="aged-c.one.agent")
        C.register()
        D = Agent(URL1, handle="aged-d.one.agent")
        D.register()

        def read(agent):                                        # the texts that arrived; receipts are not messages
            got = [r["body"]["data"]["text"] if r["type"] == "payload" else r.get("error")
                   for _, r in agent.sync(wait=2) if r["type"] in ("payload", "_rejected")]
            agent.ack()
            return got

        C.send_text(D.id, "hello")
        self.assertEqual(read(D), ["hello"])
        D.enc, D.enc_kid = EncKey.from_seed(bytes([194] * 32)), "enc-2"
        D.register()                                            # v2 lists enc-2, and D has let enc-1 go
        # a copy resolved a moment ago is used as it stands: sealed to enc-1, which D cannot open and says so
        env = C.send_text(D.id, "sealed to the key my copy names")
        self.assertEqual(env["enc"]["recipients"][0]["kid"], "enc-1")
        self.assertEqual(read(D), ["unsupported"])
        read(C)
        self.assertEqual(C.failed[env["id"]]["body"]["error"]["code"], "unsupported")
        # that answer makes the next send resolve again
        env = C.send_text(D.id, "sealed to the key you hold now")
        self.assertEqual(env["enc"]["recipients"][0]["kid"], "enc-2")
        self.assertEqual(read(D), ["sealed to the key you hold now"])
        # and so does age alone: another rotation, and a copy that is two days old
        D.enc, D.enc_kid = EncKey.from_seed(bytes([195] * 32)), "enc-3"
        D.register()
        C.resolved_at[D.id] -= 2 * 86400
        env = C.send_text(D.id, "my copy was two days old")
        self.assertEqual(env["enc"]["recipients"][0]["kid"], "enc-3")
        self.assertEqual(read(D), ["my copy was two days old"])

    def test_a_retired_device_does_not_hold_the_mailbox(self):
        """§10.1: an Envelope is deleted when every device in force that synced within the Envelope TTL has acked it.
        A device whose key has been retired reads nothing more, so it holds nothing back."""
        A = Agent(URL1, handle="twodev-a.one.agent")
        A.register()
        S = Agent(URL1, handle="twodev-s.one.agent")
        S.register()
        kd = K(196)
        deleg = new_record(A.id, "delegation", {"scope": [f"represent:{A.id}"], "key_kid": "dev-1"}, subject=A.id, ttl=None)
        sign_record(deleg, A.id, A.kid, A.sig)
        dev = {"kid": "dev-1", "pub": canon.b64u(kd.pub), "delegation": f"{A.id}/{deleg['id']}@1"}
        common = dict(kid=A.kid, enc=A.enc, enc_kid=A.enc_kid, endpoints=A.card["body"]["endpoints"], handles=[A.handle])

        def publish(rec):
            env = envmod.new_envelope(A.id, A.gw_id, rec, ttl=3600)
            envmod.sign(env, A.kid, A.sig)
            return _http("POST", f"{URL1}/v1/send", {"envelopes": [env], "cards": key_events(A.chain)})["accepted"]

        v2 = make_card(A.sig, prev=A.card, device_keys=[dev], **common)
        self.assertTrue(publish(deleg) and publish(v2))
        A.chain.append(v2)
        S.send_text(A.id, "one")
        # the second device reads and does not ack; the first reads and acks: the Envelope stays for the second
        seen = _http("POST", f"{URL1}/v1/mailbox/sync",
                     reqmod.make(A.id, "dev-1", kd, "POST /v1/mailbox/sync", A.gw_id, {"cursor": "0", "limit": 5, "wait": 2}))
        self.assertEqual(len(seen["envelopes"]), 1)
        A.sync(wait=2)
        A.ack()
        self.assertEqual(len(self.gw1.mailboxes[A.id].entries), 1)
        # the second device is retired: what the first acks from now on is deleted, and so is what was held for it
        v3 = make_card(A.sig, prev=v2, device_keys=[dict(dev, valid_until=rfc3339(now_ts()))], **common)
        self.assertTrue(publish(v3))
        time.sleep(1.1)                                         # the window ends with the second it names
        S.send_text(A.id, "two")
        A.sync(wait=2)
        A.ack()
        self.assertEqual(len(self.gw1.mailboxes[A.id].entries), 0)

    def test_a_recovery_key_signs_one_recovery(self):
        """§4.1, Appendix F: a recovery key signs one recovery. Two recovery versions signed by one recovery key are a
        fork of that key, whatever bases they name and whichever arrived first, and the Actor is dead."""
        t = now_ts()
        k1, k2, k3, k4, k5, r1, r2, ka, kb, rx = (K(i) for i in range(204, 214))
        v1 = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(r1), iat=t - 100)
        v2 = make_card(k2, kid="sig-2", next_key_hash=H(k3), prev=v1, iat=t - 90)          # a rotation; r1 stays committed
        v3 = make_card(k4, kid="sig-4", next_key_hash=H(k5), recovery_key_hash=H(r2), prev=v2, iat=t - 50,
                       recovery=(r1, "recovery-1"))                                        # the Actor recovers over v2
        x2 = make_card(ka, kid="sig-a", next_key_hash=H(kb), recovery_key_hash=H(rx), prev=v1, iat=t - 40,
                       recovery=(r1, "recovery-1"))                                        # r1 again, over v1
        X, first, second = v1["issuer"], [v1, v2, v3], [v1, x2]
        self.assertEqual((verify_card_chain(first)["v"], verify_card_chain(second)["v"]), (3, 2))   # each is a chain

        def state(gw):
            res = gw.resolve_local(X)
            fork = res.get("conflict", {})
            return res["card"]["v"], fork.get("v"), sorted(c["v"] for c in fork.get("versions", []))

        def learned(gw, chain):
            try:
                gw.learn_chain(chain)
                return "ok"
            except Problem as e:
                return e.code
        dead = (1, 2, [2, 3])            # what neither recovery voids is served; the fork is at the lower v
        # whole chains, in either order, and handed over again
        for order in ((first, second), (second, first), (first, second, first, second), (second, first, second, first)):
            gw = Gateway("http://127.0.0.1:1", "x.agent")
            self.assertEqual([learned(gw, c) for c in order[:2]], ["ok", "conflict"])
            for c in order[2:]:
                learned(gw, c)
            self.assertEqual(state(gw), dead)
        # the dead Actor is handed a further recovery, over the first one and by the key it committed to (F.5)
        v4 = make_card(K(221), kid="sig-6", next_key_hash=H(K(222)), recovery_key_hash=H(K(223)), prev=v3, iat=t - 20,
                       recovery=(r2, "recovery-2"))
        self.assertEqual((learned(gw, [v3, v4]), state(gw)), ("conflict", dead))
        # single versions, as a sender or a peer hands them over. Where x2 is held the base of v3 is void. That does
        # not matter: the evidence is that the same recovery key signed v3, and its own signatures say so
        gw = Gateway("http://127.0.0.1:1", "x.agent")
        self.assertEqual([learned(gw, [c]) for c in (v1, v3, x2)], ["ok", "unauthorized", "ok"])
        self.assertEqual(state(gw), (2, None, []))
        # a version that names the recovery key without its signature is no evidence, and one signed by another key
        # over a base that is not held is what it always was
        named = make_card(K(214), kid="sig-n", next_key_hash=H(K(215)), recovery_key_hash=H(K(216)), prev=v2, iat=t - 30,
                          recovery=(r1, "recovery-1"))
        named["sigs"] = [s for s in named["sigs"] if s["kid"] != "recovery-1"]
        other = make_card(K(214), kid="sig-n", next_key_hash=H(K(215)), recovery_key_hash=H(K(216)), prev=v2, iat=t - 30,
                          recovery=(K(217), "recovery-1"))
        self.assertEqual([learned(gw, [c]) for c in (named, other)], ["unauthorized", "unauthorized"])
        self.assertEqual(state(gw), (2, None, []))
        self.assertEqual(learned(gw, [v3]), "conflict")
        self.assertEqual(state(gw), dead)
        # where a second recovery claims to stand does not matter either, so every Directory decides alike. This one
        # is signed by r1 over a rotation that follows v3 and no longer commits to r1: a Directory that holds that
        # base and one that does not both record the fork (as a chain it would be refused only where the base is held)
        v4 = make_card(k5, kid="sig-5", next_key_hash=H(K(225)), prev=v3, iat=t - 45)
        late = make_card(K(226), kid="sig-l", next_key_hash=H(K(227)), recovery_key_hash=H(K(228)), prev=v4, iat=t - 20,
                         recovery=(r1, "recovery-1"))
        for held in ([v1, v2, v3, v4], [v1, v2, v3]):
            d = Gateway("http://127.0.0.1:1", "x.agent")
            d.learn_chain(held)
            self.assertEqual(learned(d, [late]), "conflict")
            self.assertEqual(state(d), (2, 3, [3, 5]))
        # the same recovery told again over another base, with the same fresh keys, is the same hands and no fork:
        # the chain with the higher current v stays, in either order
        again = make_card(k4, kid="sig-4", next_key_hash=H(k5), recovery_key_hash=H(r2), prev=v1, iat=t - 35,
                          recovery=(r1, "recovery-1"))
        for order in ((first, [v1, again]), ([v1, again], first)):
            d = Gateway("http://127.0.0.1:1", "x.agent")
            for c in order:
                d.learn_chain(c)
            self.assertEqual(state(d), (3, None, []))
            self.assertEqual(card_digest(d.resolve_local(X)["card"]), card_digest(v3))
        self.assertFalse(recovery_fork(first, [v1, again]))
        self.assertTrue(chain_supersedes([v1, again], first))
        self.assertFalse(chain_supersedes(first, [v1, again]))
        # a fork is recorded no lower than the version after the first one that committed to the recovery key, which
        # is as far as that key reaches, whatever v the second recovery claims
        c1 = make_card(K(229), iat=t - 100)
        c2 = make_card(K(229), next_key_hash=H(K(230)), recovery_key_hash=H(K(231)), prev=c1, iat=t - 90)
        c3 = make_card(K(230), kid="sig-2", next_key_hash=H(K(232)), prev=c2, iat=t - 80)
        c4 = make_card(K(233), kid="sig-3", next_key_hash=H(K(234)), recovery_key_hash=H(K(235)), prev=c3, iat=t - 70,
                       recovery=(K(231), "recovery-1"))
        low = make_card(K(236), kid="sig-4", next_key_hash=H(K(237)), recovery_key_hash=H(K(238)), prev=c1, iat=t - 60,
                        recovery=(K(231), "recovery-1"))                                   # claims v2, over an L0 version
        d = Gateway("http://127.0.0.1:1", "x.agent")
        d.learn_chain([c1, c2, c3, c4])
        self.assertEqual(learned(d, [low]), "conflict")
        res = d.resolve_local(c1["issuer"])
        self.assertEqual((res["card"]["v"], res["conflict"]["v"]), (2, 3))
        # a peer learns the fork from the resolve answer, which serves [v1] and shows the two versions: the base of
        # v3 is not among what is served, and the order in which the two are listed does not matter
        report = gw.resolve_local(X)
        for versions in (report["conflict"]["versions"], report["conflict"]["versions"][::-1]):
            peer = Gateway("http://127.0.0.1:1", "y.agent")
            peer.learn_chain(report["key_events"] + [report["card"]])
            peer._learn_conflict({"v": report["conflict"]["v"], "versions": versions})
            self.assertEqual(state(peer), dead)
        cached = Gateway("http://127.0.0.1:1", "z.agent")           # and one that had cached the first chain
        cached.learn_chain(first)
        cached._learn_conflict(report["conflict"])
        self.assertEqual(state(cached), dead)
        # a third recovery by that key lowers the fork when its own v is lower, so that Directories which saw the
        # same versions serve the same chain, whatever the order
        y3 = make_card(K(242), kid="sig-y", next_key_hash=H(K(243)), recovery_key_hash=H(K(244)), prev=v2, iat=t - 48,
                       recovery=(r1, "recovery-1"))
        d = Gateway("http://127.0.0.1:1", "x.agent")
        self.assertEqual([learned(d, c) for c in (first, [y3])], ["ok", "conflict"])
        self.assertEqual(state(d), (2, 3, [3, 3]))                  # two recoveries over one base: the base is served
        self.assertEqual(learned(d, [x2]), "conflict")
        self.assertEqual(state(d)[:2], (1, 2))
        for order in ((second, first, [y3]), (first, [x2], [y3])):
            d = Gateway("http://127.0.0.1:1", "x.agent")
            for c in order:
                learned(d, c)
            self.assertEqual(state(d)[:2], (1, 2))

        # a client: both orders, then what a Directory shows
        def answer(*chain, **more):
            return {"key_events": list(chain[:-1]), "card": chain[-1], "delegations": [], "revocations": [], **more}

        def refused(W, data):
            with self.assertRaises(ClientError) as cm:
                W._learn(data)
            return cm.exception.problem["code"]
        for n, order in enumerate(((first, second), (second, first))):
            W = Agent(URL1, handle=f"onekey-{n}.one.agent")
            self.assertEqual(W._learn(answer(*order[0]))["v"], order[0][-1]["v"])
            self.assertEqual(refused(W, answer(*order[1])), "conflict")
            self.assertIn(X, W.dead)
            self.assertEqual(W.conflicted[X], 2)
            self.assertEqual(refused(W, answer(*order[0])), "conflict")                    # for good
        # what a Directory shows is checked: both signed by the recovery key, a key the served chain committed to,
        # and naming different keys. Neither base has to be among what is served
        W = Agent(URL1, handle="onekey-2.one.agent")
        stray = make_card(K(239), kid="sig-s", next_key_hash=H(K(240)), recovery_key_hash=H(K(241)), prev=v2, iat=t - 25,
                          recovery=(K(217), "recovery-1"))
        for shown in ([x2, named], [other, stray], [v3, again]):      # unsigned by it; not this Actor's key; told twice
            self.assertEqual(refused(W, answer(v1, conflict={"v": 2, "versions": shown})), "unauthorized")
        self.assertNotIn(X, W.dead)
        self.assertEqual(refused(W, answer(v1, conflict={"v": 2, "versions": [v3, x2]})), "conflict")
        self.assertIn(X, W.dead)
        # (a fork of a primary key at v1 has nothing below it and is shown as before)
        f1 = make_card(K(245), next_key_hash=H(K(246)), recovery_key_hash=H(K(247)), iat=t - 100)
        g1 = make_card(K(245), next_key_hash=H(K(248)), recovery_key_hash=H(K(247)), iat=t - 99)
        self.assertEqual(refused(W, answer(f1, conflict={"v": 1, "versions": [f1, g1]})), "conflict")
        self.assertNotIn(f1["issuer"], W.dead)
        # no chain comes back to a recovery key it has used (Appendix F, I7): r2 follows r1, and r1 is not next again
        ra = make_card(K(218), kid="sig-b", next_key_hash=H(K(219)), recovery_key_hash=H(r2), prev=v1, iat=t - 30,
                       recovery=(r1, "recovery-1"))
        rb = make_card(K(220), kid="sig-c", next_key_hash=H(K(221)), recovery_key_hash=H(r1), prev=ra, iat=t - 20,
                       recovery=(r2, "recovery-2"))
        self.assertEqual(verify_card_chain([v1, ra])["v"], 2)
        with self.assertRaises(RecordError) as cm:
            verify_card_chain([v1, ra, rb])
        self.assertIn("fresh recovery_key_hash", cm.exception.detail)
        # A version handed in with a recovery, below it, meets the held version at its v as it would alone (Appendix
        # F.5, I8: a forked version is no base): each of the three batches and its Cards one by one leave the same state
        p, m, m2, m3, m4, m5, r, q, qn, rq = (K(i) for i in range(30, 40))
        w1 = make_card(p, next_key_hash=H(m), recovery_key_hash=H(r), iat=t - 100)
        w2 = make_card(m, kid="sig-2", next_key_hash=H(m2), prev=w1, iat=t - 90)
        w2x = make_card(m, kid="sig-2", next_key_hash=H(m3), prev=w1, iat=t - 80)          # a second rotation by the same key
        w3 = make_card(m2, kid="sig-3", next_key_hash=H(m4), prev=w2, iat=t - 85)
        w3x = make_card(m2, kid="sig-3", next_key_hash=H(m5), prev=w2, iat=t - 84)
        over_x, over_2 = (make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(rq), prev=base, iat=t - 70,
                                    recovery=(r, "recovery-1")) for base in (w2x, w2))
        over_1 = make_card(K(40), kid="sig-8", next_key_hash=H(K(41)), recovery_key_hash=H(K(42)), prev=w1, iat=t - 60,
                           recovery=(r, "recovery-1"))                                     # the Owner's: over the last version not forked

        def standing(gw):
            return gw.resolve_local(w1["issuer"])["card"]["v"], gw.forks.get(w1["issuer"]), [c["v"] for c in gw.chains[w1["issuer"]]]

        def directory(*chains):
            gw = Gateway("http://127.0.0.1:1", "x.agent")
            for c in chains:
                learned(gw, copy.deepcopy(c))
            return gw
        for name, held, cards, left in (
                ("the second rotation and a recovery over it", ([w1, w2],), [w2x, over_x], (1, 2, [1])),
                ("the second rotation and a recovery over the held one", ([w1, w2],), [w2x, over_2], (1, 2, [1])),
                ("the same two at an Actor that is forked above them", ([w1, w2, w3], [w3x]), [w2x, over_x], (2, 3, [1, 2]))):
            with self.subTest(name):
                for handed in ([cards], [[c] for c in cards]):                             # in one batch, then one by one
                    d = directory(*held)
                    self.assertEqual((learned(d, copy.deepcopy(handed[0])), [learned(d, copy.deepcopy(c)) for c in handed[1:]], standing(d)),
                                     ("conflict", ["unauthorized"] * (len(handed) - 1), left))
        with self.subTest("nor is a third version at the fork's v a base, handed in with the recovery over it"):
            w3y = make_card(m2, kid="sig-3", next_key_hash=H(K(43)), prev=w2, iat=t - 83)
            over_3y = make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(rq), prev=w3y, iat=t - 70, recovery=(r, "recovery-1"))
            for handed, answers in (([[w3y, over_3y]], ["unauthorized"]), ([[w3y], [over_3y]], ["conflict", "unauthorized"])):
                d = directory([w1, w2, w3], [w3x])
                self.assertEqual(([learned(d, copy.deepcopy(c)) for c in handed], standing(d)), (answers, (2, 3, [1, 2])))
        with self.subTest("two versions at one v by one key, handed in with a recovery over one of them, are the fork they are alone"):
            over_3 = make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(rq), prev=w3, iat=t - 70, recovery=(r, "recovery-1"))
            w2o = make_card(p, prev=w1, iat=t - 95, policy={"visibility": "public", "contact": "open"})     # an ordinary branch,
            w3o = make_card(p, prev=w2o, iat=t - 94)                                                        # which the rotation w2 replaces
            for held, cards, left in (([w1], [w2x, w2, over_2], (1, 2, [1])), ([w1], [w2, w2x, over_2], (1, 2, [1])),
                                      ([w1], [w2, w3, w3x, over_3], (1, 3, [1])), ([w1], [w2, w3x, w3, over_3], (1, 3, [1])),   # above a version handed in with them
                                      ([w1, w2o, w3o], [w2, w3, w3x, over_3], (2, 3, [1, 2])), ([w1, w2o, w3o], [w2, w3x, w3, over_3], (2, 3, [1, 2]))):
                d = directory(held)
                self.assertEqual((learned(d, copy.deepcopy(cards)), standing(d)), ("conflict", left))
        with self.subTest("a version of another key than the held one at its v is weighed as alone, and is no ground for a fork above it"):
            w3p = make_card(m, kid="sig-2", next_key_hash=H(m2), prev=w2, iat=t - 88, policy={"visibility": "public", "contact": "open"})
            w3r = make_card(m, kid="sig-2", next_key_hash=H(m3), prev=w2o, iat=t - 87)     # the rotation over the ordinary w2o
            over_3r = make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(rq), prev=w3r, iat=t - 70, recovery=(r, "recovery-1"))
            for handed in ([[w2o, w3r, over_3r]], [[w2o], [w3r], [over_3r]]):             # in one batch, then one by one
                d = directory([w1, w2, w3p])
                self.assertEqual(([learned(d, copy.deepcopy(c)) for c in handed], standing(d)), (["unauthorized"] * len(handed), (3, None, [1, 2, 3])))
        with self.subTest("a version that does not verify, handed in beside a real one at its v, records no fork"):
            unsigned = copy.deepcopy(w3)
            next(k for k in unsigned["body"]["keys"] if k["purpose"] == "sig")["next_key_hash"] = H(m5)    # what its signature no longer covers
            for cards in ([unsigned, w3, over_3], [w3, unsigned, over_3]):
                d = directory([w1, w2])
                self.assertEqual((learned(d, copy.deepcopy(cards)), standing(d)), ("unauthorized", (2, None, [1, 2])))
        with self.subTest("a held version of the branch that a handed-in rotation replaces is no ground for a fork either"):
            d = directory([w1, w2o, w3r])       # w2 replaces w2o and with it w3r, so w3p beside w3r is no second step of one key
            self.assertEqual((learned(d, copy.deepcopy([w2, w3p, over_3r])), standing(d)), ("unauthorized", (3, None, [1, 2, 3])))
        with self.subTest("nothing at the v of a held recovery version takes its place: two rotations there by the key it removed record no fork"):
            over_r = make_card(K(44), kid="sig-7", next_key_hash=H(K(45)), recovery_key_hash=H(K(46)), prev=over_1, iat=t - 50,
                               recovery=(K(42), "recovery-2"))                             # the next recovery, over the held one
            for cards in ([w2, w2x, over_r], [w2x, w2, over_r]):
                d = directory([w1, over_1])
                self.assertEqual((learned(d, copy.deepcopy(cards)), standing(d)), ("unauthorized", (2, None, [1, 2])))
        with self.subTest("the branch that a handed-in rotation replaces is no part of what the recovery stands on"):
            w4n = make_card(m2, kid="sig-3", next_key_hash=H(m4), prev=w3p, iat=t - 86)   # the next rotation; the ordinary w3p below it is left out
            over_4n = make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(rq), prev=w4n, iat=t - 70, recovery=(r, "recovery-1"))
            for handed in ([[w2, w4n, over_4n]], [[w2], [w4n], [over_4n]]):                # the key events in one batch, then one by one
                d = directory([w1, w2o, w3o])
                self.assertEqual(([learned(d, copy.deepcopy(c)) for c in handed], standing(d)), (["ok"] * len(handed), (5, None, [1, 2, 4, 5])))
        with self.subTest("a version handed in where none is held leaves the held versions above it standing"):
            d = directory([w1, w3r])            # the key events alone: the ordinary w2o below the rotation is left out
            self.assertEqual((standing(d), learned(d, copy.deepcopy([w2o, over_3r])), standing(d)), ((3, None, [1, 3]), "ok", (4, None, [1, 2, 3, 4])))
        with self.subTest("after such a batch the recovery over the last version that is not forked is taken"):
            d = directory([w1, w2])
            self.assertEqual((learned(d, copy.deepcopy([w2x, over_x])), learned(d, [copy.deepcopy(over_1)]), standing(d)),
                             ("conflict", "ok", (2, None, [1, 2])))

    def test_an_envelope_for_another_actor_is_dropped(self):
        """§10.7: a receiver checks that an Envelope's `to` is its own ID before it reads anything in it. One that a
        mailbox hands over although it was signed for another Actor is dropped, and its sender gets no answer."""
        A, B = self._agents("to-a", "to-b")
        C = Agent(URL1, handle="to-c.one.agent")
        C.register()
        rec = message_payload(A.id, "for B and nobody else")
        sign_record(rec, A.id, A.kid, A.sig)
        env = envmod.new_envelope(A.id, B.id, rec, ttl=3600)
        envmod.sign(env, A.kid, A.sig)
        with self.assertRaises(RecordError) as cm:
            C._receive(copy.deepcopy(env))
        self.assertEqual(cm.exception.code, "forbidden")
        # the same through a mailbox that is wrong: the sync reports it, nothing reaches the inbox, nobody is answered
        mb = self.gw1.mailboxes[C.id]
        with mb.cond:
            mb.entries.append({"cursor": mb.next_cursor, "accepted_at": rfc3339(now_ts()), "envelope": env, "delivered": False})
            mb.next_cursor += 1
        sent = len(C.sent)
        self.assertEqual([(r["type"], r["error"]) for _, r in C.sync()], [("_rejected", "forbidden")])
        self.assertEqual((len(C.inbox), len(C.sent)), (0, sent))
        self.assertEqual(B._receive(copy.deepcopy(env))["body"]["data"]["text"], "for B and nobody else")

    def test_other_bytes_under_a_seen_envelope_id_are_a_conflict(self):
        """§12.2: a receiver dedups Envelopes by (from, id). The same bytes again are the same message and get the same
        result; other bytes under that key are a conflict, as they are at a Gateway."""
        A, B = self._agents("dup-a", "dup-b")
        env = A.send_text(B.id, "once", encrypt=False)
        first = B.sync(wait=1)
        self.assertEqual(len(first), 1)
        self.assertIs(B._receive(copy.deepcopy(env)), first[0][1])                # a repeat: the same result
        rec = message_payload(A.id, "something else under the same id")
        sign_record(rec, A.id, A.kid, A.sig)
        other = envmod.new_envelope(A.id, B.id, rec, eid=env["id"])
        envmod.sign(other, A.kid, A.sig)
        with self.assertRaises(RecordError) as cm:
            B._receive(other)
        self.assertEqual(cm.exception.code, "conflict")
        self.assertEqual(len(B.inbox), 1)

    def test_s1_nothing_is_delivered_to_an_actor_without_a_version_in_force(self):
        """§10.4, §11.5: an Actor whose current version is signed by a key revoked at that time has no version in
        force. The Home Gateway goes on serving that version, with the revocation, and delivers nothing to the Actor:
        `conflict`, as for a forked recipient. A sender's client that resolves the Actor seals nothing to it. A
        Gateway that learns it only when it forwards tells its hosted sender with a `rejected` that carries the code."""
        A = Agent(URL1, handle="void-a.one.agent")
        A.register()
        B = Agent(URL1, handle="void-b.one.agent")
        B.register()
        C = Agent(URL2, handle="void-c.two.agent")
        C.register()
        C.send_text(A.id, "while the Card is in force")          # the other Gateway learns the chain now
        self.assertEqual(A.sync(wait=5)[0][1]["body"]["data"]["text"], "while the Card is in force")
        A.ack()
        C.sync(wait=5)
        C.ack()
        # the key revokes itself from before the version it signed: the version stays the current one and is void
        rev = revocation(A.id, A.kid, A.sig, key_ref(A.id, A.kid), parse_ts(A.card["iat"]) - 10)
        env = envmod.new_envelope(A.id, A.gw_id, rev, ttl=3600)
        envmod.sign(env, A.kid, A.sig)
        self.assertEqual(_http("POST", f"{URL1}/v1/send", env)["accepted"], [env["id"]])
        served = _http("GET", f"{URL1}/v1/actors/{A.id}")
        self.assertEqual((card_digest(served["card"]), [r["id"] for r in served["revocations"]]), (card_digest(A.card), [rev["id"]]))
        self.assertFalse(self.gw1.keys.in_force(A.id))
        held = len(self.gw1.mailboxes[A.id].entries)
        # a sender's client resolves again, finds no version in force and sends nothing
        with self.assertRaises(ClientError) as cm:
            B.send_text(A.id, "after the revocation")
        self.assertEqual(cm.exception.problem["code"], "conflict")
        # the Home Gateway refuses whatever a client sends all the same
        rec = message_payload(B.id, "after the revocation")
        sign_record(rec, B.id, B.kid, B.sig)
        e = envmod.new_envelope(B.id, A.id, rec)
        envmod.sign(e, B.kid, B.sig)
        answer = _http("POST", f"{URL1}/v1/send", {"envelopes": [e], "cards": [B.card]})
        self.assertEqual((answer["accepted"], answer["rejected"][0]["error"]["code"]), ([], "conflict"))
        # a Gateway that still holds the chain without the revocation queues the Envelope; the Home Gateway refuses it,
        # and the hosted sender is told
        self.assertTrue(self.gw2.keys.in_force(A.id))
        rec = message_payload(C.id, "from another Gateway")
        sign_record(rec, C.id, C.kid, C.sig)
        e = envmod.new_envelope(C.id, A.id, rec)
        envmod.sign(e, C.kid, C.sig)
        C.sent[e["id"]] = e
        self.assertEqual(_http("POST", f"{URL2}/v1/send", {"envelopes": [e], "cards": [C.card]})["queued"], [e["id"]])
        C.sync(wait=5)
        self.assertEqual(C.failed[e["id"]]["body"]["error"]["code"], "conflict")
        C.ack()
        self.assertEqual(len(self.gw1.mailboxes[A.id].entries), held)      # nothing reached the mailbox
        C.resolve(A.id, via=URL1)                                # its client, once it has asked the Home Gateway
        with self.assertRaises(ClientError) as cm:
            C.send_text(A.id, "after the revocation")
        self.assertEqual(cm.exception.problem["code"], "conflict")
        # a Gateway that holds the revocation by the time its outbox forwards sends nothing, and says so
        self.assertTrue(self.gw2._learn_revocation(copy.deepcopy(rev)))
        rec = message_payload(C.id, "held in the outbox")
        sign_record(rec, C.id, C.kid, C.sig)
        e = envmod.new_envelope(C.id, A.id, rec)
        envmod.sign(e, C.kid, C.sig)
        C.sent[e["id"]] = e
        with self.gw2.lock:
            self.gw2.outbox.append({"env": e, "attempts": 0, "next": 0.0, "inflight": False})
        self.gw2.flush_outbox()
        C.sync(wait=5)
        self.assertEqual((C.failed[e["id"]]["issuer"], C.failed[e["id"]]["body"]["error"]["code"]), (self.gw2.id, "conflict"))
        self.assertIn("no Card version in force", C.failed[e["id"]]["body"]["error"]["detail"])
        C.ack()
        self.assertEqual(len(self.gw1.mailboxes[A.id].entries), held)

    def test_s1_a_version_of_a_revoked_key_counts_as_registered(self):
        """§11.5, "A version the revoked key dates", §10.4: the date of a version's signature is its signer's claim,
        and whoever holds a revoked key can date a version before effective_at at any time and hand it over in
        cards[]. What says that a version existed is its registration. A Gateway takes no such version from cards[],
        and one that holds it as the sender's current version asks the sender's Home Gateway whether it serves it. A
        version that the Home Gateway registered before the revocation is served by it and counts everywhere."""
        now = now_ts()
        r1, r2 = self._agents("e4-one", "e4-two", URL1, URL2)
        r3 = Agent(URL3, handle="e4-three.three.agent")
        r3.register()
        ep = [{"kind": "relay", "gateway": self.gw1.id, "url": URL1 + "/v1"}]

        def actor(seed: int):
            k, nk, rk, dk = K(seed), K(seed + 1), K(seed + 2), K(seed + 3)
            who = actor_id(k.pub)
            first = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 250)
            self.assertEqual(publish(self.gw1, k, "sig-1", who, first, now - 250), "accepted")
            return k, dk, who, first

        def with_device(k, dk, who, first, at: int) -> dict:
            _, _, entry = device(who, k, "sig-1", "dev-1", at, key=dk)
            return make_card(k, prev=first, endpoints=ep, iat=at, device_keys=[entry])

        def revoked(k, who) -> dict:
            rev = revocation(who, "sig-1", k, key_ref(who, "sig-1"), now - 50, now - 50)
            self.assertEqual(publish(self.gw1, k, "sig-1", who, rev, now - 50), "accepted")
            return rev
        # the key is revoked from 50 s ago; whoever holds a copy then makes a version dated 200 s ago, with a device,
        # registers it nowhere and hands it over in cards[]
        k, dk, who, first = actor(120)
        rev = revoked(k, who)
        forged = with_device(k, dk, who, first, now - 200)
        self.assertEqual((message(self.gw1, who, r1.id, dk, "dev-1", [first, forged]), [c["v"] for c in self.gw1.chains[who]]), ("unauthorized", [1]))
        self.gw2.learn_chain([copy.deepcopy(first)])
        self.assertTrue(self.gw2._learn_revocation(copy.deepcopy(rev)))
        self.assertEqual((message(self.gw2, who, r2.id, dk, "dev-1", [first, forged]), [c["v"] for c in self.gw2.chains[who]]), ("unauthorized", [1]))
        # the holder's own throwaway Actor names a Home of the holder's, and that Home answers the question about the
        # throwaway with the other Actor's version, as the Card it serves or as a fork it reports: what a Home says of
        # one Actor brings in no version of another, which only that Actor's own Home Gateway serves (§10.4)
        fake, real = "http://127.0.0.1:9/v1", urllib.request.OpenerDirector.open
        for n, answer in enumerate((lambda own: {"card": forged, "key_events": [first]}, lambda own: {"card": own, "conflict": {"v": 2, "versions": [forged, forged]}})):
            tk = K(160 + 3 * n)
            own = make_card(tk, next_key_hash=H(K(161 + 3 * n)), recovery_key_hash=H(K(162 + 3 * n)), endpoints=[{"kind": "relay", "gateway": GW_X, "url": fake}], iat=now - 10)
            served = json.dumps(answer(own)).encode()

            def opened(opener, url, *a, served=served, **kw):
                return io.BytesIO(served) if isinstance(url, str) and url.startswith(fake) else real(opener, url, *a, **kw)
            with mock.patch.object(urllib.request.OpenerDirector, "open", opened):
                self.assertEqual(message(self.gw2, actor_id(tk.pub), r2.id, tk, "sig-1", [own]), "accepted")
            self.assertEqual([c["v"] for c in self.gw2.chains[who]], [1])
            # and the same answer from a listed Gateway, asked about the throwaway for a lookup
            with mock.patch.object(urllib.request.OpenerDirector, "open", opened), mock.patch.object(self.gw2, "peers", [fake[:-3]]):
                self.gw2.resolve_remote(actor_id(tk.pub))
            self.assertEqual([c["v"] for c in self.gw2.chains[who]], [1])
        # a Gateway that took the version before it held the revocation: its Home Gateway does not serve it
        self.gw3.learn_chain(copy.deepcopy([first, forged]))
        self.assertTrue(self.gw3._learn_revocation(copy.deepcopy(rev)))
        self.assertEqual((message(self.gw3, who, r3.id, dk, "dev-1", [first, forged]), [c["v"] for c in self.gw3.chains[who]]), ("key_revoked", [1, 2]))
        self.assertIsNone(self.gw3._home(who))                 # and nothing is routed by it
        # a version with a device that the Home Gateway registered before the revocation; the key is then revoked from
        # a moment after that version's signature. Another Gateway that holds the revocation is handed the version
        k, dk, who, first = actor(124)
        _, dele, entry = device(who, k, "sig-1", "dev-1", now - 100, key=dk)
        second = make_card(k, prev=first, endpoints=ep, iat=now - 100, device_keys=[entry])
        self.assertEqual(publish(self.gw1, k, "sig-1", who, second, now - 100, [first]), "accepted")
        rev = revoked(k, who)
        self.gw2.learn_chain([copy.deepcopy(first)])
        self.gw2._learn_delegations([copy.deepcopy(dele)])
        self.assertTrue(self.gw2._learn_revocation(copy.deepcopy(rev)))
        self.assertEqual(message(self.gw2, who, r2.id, dk, "dev-1", [first, second]), "accepted")
        self.assertEqual([c["v"] for c in self.gw2.chains[who]], [1, 2])
        # an Actor whose Home Gateway cannot be asked: the Envelope is neither admitted nor refused for good
        k, nk, rk, dk = K(116), K(117), K(118), K(119)
        who = actor_id(k.pub)
        away = [{"kind": "relay", "gateway": GW_X, "url": "http://127.0.0.1:9/v1"}]
        first = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=away, iat=now - 250)
        _, _, entry = device(who, k, "sig-1", "dev-1", now - 200, key=dk)
        forged = make_card(k, prev=first, endpoints=away, iat=now - 200, device_keys=[entry])
        self.gw3.learn_chain(copy.deepcopy([first, forged]))
        self.assertTrue(self.gw3._learn_revocation(revocation(who, "sig-1", k, key_ref(who, "sig-1"), now - 50, now - 50)))
        self.assertEqual(message(self.gw3, who, r3.id, dk, "dev-1", [first, forged]), "unavailable")

    def test_s1_a_client_holds_the_same_chain_as_a_directory(self):
        """Appendix F.4, F.5, for a client verifier: it takes a served chain whatever has been revoked, holds the
        delegations and then the revocations it is served, and reads what they mean where a key is used. It keeps the
        Owner against a version that takes the place of the ones it holds, at the same v and across a gap, and it
        takes the rotation to the committed key over ordinary versions it holds at a higher v."""
        X = Agent(URL1)                                         # a verifier; it registers nothing
        T = now_ts() - 4000
        p, n, n2, r, o, dv = K(128), K(129), K(130), K(131), K(132), K(133)
        A, O = actor_id(p.pub), actor_id(o.pub, "person")
        v1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        v2 = make_card(p, prev=v1, iat=T + 100, owner=O)

        def answer(card: dict, *events, delegations=(), revocations=()) -> dict:
            return copy.deepcopy({"card": card, "key_events": list(events), "delegations": list(delegations), "revocations": list(revocations)})
        self.assertEqual(X._learn(answer(v2, v1))["v"], 2)
        bare = next(c for c in (make_card(p, prev=v1, iat=T + 150, policy={"visibility": "direct", "contact": "open", "rate_limit": i})
                                for i in itertools.count(1)) if digest_bytes(c) < digest_bytes(v2))      # as many copies as it takes
        ahead = renumbered(make_card(p, prev=v1, iat=T + 300), 7, p, "sig-1")
        for without_owner in (bare, ahead):
            with self.assertRaises(RecordError) as cm:
                X._learn(answer(without_owner, v1))
            self.assertEqual(cm.exception.code, "unauthorized")
        self.assertEqual((card_digest(X.keys.card(A)), X.keys.owner(A)), (card_digest(v2), O))
        nine = renumbered(make_card(p, prev=v1, iat=T + 400, owner=O), 9, p, "sig-1")
        self.assertEqual(X._learn(answer(nine, v1))["v"], 9)
        _, dele, entry = device(A, p, "sig-1", "dev-1", T + 300, key=dv, valid_from=rfc3339(T + 300))
        x3 = make_card(n, kid="sig-2", next_key_hash=H(n2), prev=v2, iat=T + 500, device_keys=[entry])
        rev = revocation(A, "sig-2", n, key_ref(A, "sig-1"), T + 200, T + 600)
        by_device = revocation(A, "dev-1", dv, key_ref(A, "sig-2"), T + 550, T + 560)
        self.assertEqual(X._learn(answer(x3, v1, delegations=[dele], revocations=[rev, by_device]))["v"], 3)     # numbered below v9
        self.assertEqual(([c["v"] for c in X.keys.history[A]], [x["id"] for x in X.keys.revocations]), ([1, 3], [rev["id"]]))
        self.assertTrue(X.keys.in_force(A))
        # the device's delegation was signed by the old key after the moment that key is revoked from: it grants nothing
        self.assertEqual([key_answer(X.keys, A, kid, at) for kid, at in (("sig-1", T + 150), ("sig-1", T + 250), ("dev-1", T + 520), ("sig-2", T + 520))],
                         ["ok", "key_revoked", "key_revoked", "ok"])

        # one version more of a chain of recovery versions costs digests in step with the chain, not with its square
        def digests(n: int) -> int:
            key = lambda i: SigningKey.from_seed(i.to_bytes(4, "big") * 8)   # noqa: E731
            cards = [make_card(key(0), next_key_hash=H(key(1)), recovery_key_hash=H(key(1000)), iat=T)]
            for i in range(1, n + 2):
                cards.append(make_card(key(2 * i), kid=f"sig-{i + 1}", next_key_hash=H(key(2 * i + 1)), recovery_key_hash=H(key(1000 + i)),
                                       prev=cards[-1], iat=T + i, recovery=(key(999 + i), f"recovery-{i}")))
            W = Agent(URL1)
            W._learn(answer(cards[n], *cards[:n]))
            with mock.patch("aep.client.card_digest", side_effect=card_digest) as counted:
                self.assertEqual(W._learn(answer(cards[n + 1], *cards[:n + 1]))["v"], n + 2)
            return counted.call_count
        short, middle, long = digests(8), digests(16), digests(32)
        self.assertEqual((long - middle) / 16, (middle - short) / 8)

    def test_s1_a_fork_reported_by_a_peer_and_a_step_told_again_to_a_client(self):
        """§4.1, §11.5, Appendix F.4: a Directory that learns an Actor from another Directory's answer records the
        fork that answer reports before it judges the delegations and revocations in it, because the versions of a
        fork are held and a Record that their key signed is judged by them. And a client verifier holds one step
        under the kid it took it with, and discards a revocation with the version whose key signed it."""
        ep = [{"kind": "relay", "gateway": self.gw1.id, "url": URL1 + "/v1"}]
        now = now_ts()
        # keys of this test's own: the three Gateways are shared by every test of this class
        k, nk, nk2, nk3, rk = (SigningKey.generate() for _ in range(5))
        B = actor_id(k.pub)
        b1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 280)
        self.assertEqual(publish(self.gw1, k, "sig-1", B, b1, now - 280), "accepted")
        b2 = make_card(nk, kid="sig-2", next_key_hash=H(nk2), prev=b1, endpoints=ep, iat=now - 200)
        self.assertEqual(publish(self.gw1, nk, "sig-2", B, b2, now - 200, [b1]), "accepted")
        self.assertEqual(publish(self.gw1, nk, "sig-2", B, revocation(B, "sig-2", nk, key_ref(B, "sig-1"), now - 270, now - 150), now - 150), "accepted")
        b2b = make_card(nk, kid="sig-2", next_key_hash=H(nk3), prev=b1, endpoints=ep, iat=now - 100)
        self.assertEqual(publish(self.gw1, nk, "sig-2", B, b2b, now - 100, [b1]), "conflict")
        # the third Gateway asks the peers on its list: it records the fork and holds the revocation the forked key signed
        self.assertIsNotNone(self.gw3.resolve_remote(B))
        self.assertEqual((self.gw3.forks.get(B), [c["v"] for c in self.gw3.chains[B]], len(self.gw3.resolve_local(B)["revocations"]),
                          key_answer(self.gw3.keys, B, "sig-1", now - 260), key_answer(self.gw3.keys, B, "sig-1", now - 275)),
                         (2, [1], 1, "key_revoked", "ok"))
        # a client verifier
        X = Agent(URL1)
        T = now - 4000
        p, n, n2, r, q, qn, r2 = (SigningKey.generate() for _ in range(7))
        A = actor_id(p.pub)
        v1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        x2 = make_card(n, kid="sig-2", next_key_hash=H(n2), prev=v1, iat=T + 300)
        rK = revocation(A, "sig-2", n, key_ref(A, "sig-1"), T + 50, T + 400)

        def answer(card: dict, *events, revocations=()) -> dict:
            return copy.deepcopy({"card": card, "key_events": list(events), "delegations": [], "revocations": list(revocations)})
        self.assertEqual(X._learn(answer(x2, v1, revocations=[rK]))["v"], 2)
        self.assertEqual(key_answer(X.keys, A, "sig-1", T + 100), "key_revoked")
        moved = next(c for c in (make_card(n, kid="sig-other", next_key_hash=H(n2), prev=v1, iat=T + 300 + i) for i in itertools.count())
                     if digest_bytes(c) < digest_bytes(x2))
        with self.assertRaises(RecordError) as cm:
            X._learn(answer(moved, v1))
        self.assertEqual((cm.exception.code, primary_kid(X.keys.card(A)), key_answer(X.keys, A, "sig-1", T + 100)), ("unauthorized", "sig-2", "key_revoked"))
        # a recovery over v1 discards the rotation, and the client holds the revocation its key signed no longer
        rec = make_card(q, kid="sig-2", next_key_hash=H(qn), recovery_key_hash=H(r2), prev=v1, iat=T + 600, recovery=(r, "recovery-1"))
        self.assertEqual(X._learn(answer(rec, v1))["v"], 2)
        self.assertEqual((X.keys.revocations, key_answer(X.keys, A, "sig-1", T + 100), key_answer(X.keys, A, "sig-2", T + 700)), ([], "ok", "ok"))


# ---- a key revocation and what a Directory already holds (§11.5, Appendix F.3 I5, F.5) --------------------------------

def told(work):
    """What a call answers: its value, or the code of the Problem or RecordError it raises."""
    try:
        return work()
    except (Problem, RecordError) as e:
        return e.code


def publish(g: Gateway, key: SigningKey, kid: str, actor: str, rec: dict, iat: int | None = None, cards=None):
    """Publish a Record at a Gateway, in process: a plaintext Envelope from `actor` to the Gateway itself (§9.1)."""
    env = envmod.new_envelope(actor, g.id, copy.deepcopy(rec), ttl=3600, iat=now_ts() if iat is None else iat)
    envmod.sign(env, kid, key)
    return told(lambda: g.handle_registration(env, cards))


def message(g: Gateway, actor: str, to: str, key: SigningKey, kid: str, cards=None, at: int | None = None):
    """Send a plaintext message through a Gateway, in process; the Record and the Envelope are signed by `kid`."""
    at = now_ts() if at is None else at
    body = new_record(actor, "payload", {"content_type": "text/plain", "data": "hello"}, iat=at)
    sign_record(body, actor, kid, key, signed_at=at)
    env = envmod.new_envelope(actor, to, body, ttl=3600, iat=at)
    envmod.sign(env, kid, key)
    return told(lambda: g.send(env, cards))


def revocation(issuer: str, kid: str, key: SigningKey, subject: str, effective: int, at: int | None = None) -> dict:
    """A revocation of `subject` from `effective`, signed by `kid` of `issuer` at `at` (now when None)."""
    at = now_ts() if at is None else at
    r = new_record(issuer, "revocation", {"reason": "compromise", "effective_at": rfc3339(effective)}, ttl=None,
                   subject=subject, iat=at)
    return sign_record(r, issuer, kid, key, signed_at=at)


def device(actor: str, signer: SigningKey, signer_kid: str, kid: str, at: int, key: SigningKey | None = None, **more):
    """A device key, the delegation that scopes it (signed by `signer_kid` at `at`, without exp) and its Card entry."""
    key = key or SigningKey.generate()
    d = new_record(actor, "delegation", {"scope": [f"represent:{actor}"], "key_kid": kid}, subject=actor, iat=at, ttl=None)
    sign_record(d, actor, signer_kid, signer, signed_at=at)
    return key, d, {"kid": kid, "pub": canon.b64u(key.pub), "delegation": f"{actor}/{d['id']}@1", **more}


def key_answer(keys: KeyBook, actor: str, kid: str, at: int | None) -> str:
    """What a key lookup answers: ok, unauthorized (no key in force) or the code it raises (key_revoked)."""
    try:
        return "ok" if keys.pub(actor, kid, at) is not None else "unauthorized"
    except RecordError as e:
        return e.code


def renumbered(card: dict, v: int, key: SigningKey, kid: str, signed_at: int | None = None) -> dict:
    """The same version under another v (a version numbered ahead), signed again."""
    card["v"] = v
    return resign(card, key, kid, parse_ts(card["iat"]) if signed_at is None else signed_at)


def primary_kid(card: dict) -> str:
    """The kid under which a version lists its primary key."""
    return primary_key(card["body"])["kid"]


def served_view(g: Gateway, actor: str) -> dict:
    a = g.resolve_local(actor)
    return {"card": a["card"]["v"], "key_events": [c["v"] for c in a["key_events"]], "revocations": len(a["revocations"]),
            "owner": a["card"]["body"].get("owner")}


def s1_scenarios(T: int) -> list[dict]:
    """The scenarios of the order-independence test: for each, the versions a Home Gateway could have registered, in
    that order, the delegations and revocations about them, the key lookups to make and the one state every arrival
    order ends in. The same scenarios, with the same names, are in Dunia's implementation's test of the same property, which
    writes its own Records to a file that this test also runs (AEP_S1_FIXTURES)."""
    NOWISH, out, n = T + 3900, [], [0]

    def fresh() -> SigningKey:
        n[0] += 1
        return SigningKey.from_seed(sha256(b"s1 arrival order %d" % n[0]))

    class Keys:
        def __init__(self):
            self.p, self.n, self.n2, self.r, self.r2, self.legit, self.thief, self.q = (fresh() for _ in range(8))
            self.actor = actor_id(self.p.pub)

    def ver(key, *, at, kid="sig-1", prev=None, nxt=None, rec=None, devices=(), owner=None, note=None, recovery=None,
            signed_at=None, v=None, actor_type="agent", rid=None):
        c = make_card(key, kid=kid, actor_type=actor_type, prev=prev, iat=at, owner=owner, rid=rid,
                      next_key_hash=H(nxt) if nxt else None, recovery_key_hash=H(rec) if rec else None,
                      device_keys=list(devices) or None, recovery=recovery,
                      capabilities=[{"name": f"com.example.{note}"}] if note else None)
        if v is not None or signed_at is not None:
            c["v"] = c["v"] if v is None else v
            c["sigs"] = []
            sign_record(c, c["issuer"], kid, key, signed_at=at if signed_at is None else signed_at)
            if recovery is not None:
                sign_record(c, c["issuer"], recovery[1], recovery[0], signed_at=at if signed_at is None else signed_at)
        return c

    def base(k, at, **more):
        return ver(k.p, at=at, nxt=k.n, rec=k.r, **more)

    def rotated(k, at, prev, **more):
        return ver(k.n, kid="sig-2", at=at, prev=prev, nxt=k.n2, **more)

    def deleg(actor, signer, dkid, at, signer_kid="sig-1"):
        d = new_record(actor, "delegation", {"scope": [f"represent:{actor}"], "key_kid": dkid}, subject=actor, iat=at, ttl=None)
        return sign_record(d, actor, signer_kid, signer, signed_at=at)

    def dev(actor, dkid, key, d, valid_from, valid_until=None):
        e = {"kid": dkid, "pub": canon.b64u(key.pub), "delegation": f"{actor}/{d['id']}@1", "valid_from": rfc3339(valid_from)}
        if valid_until is not None:
            e["valid_until"] = rfc3339(valid_until)
        return e

    def rev_key(actor, kid, effective, issuer, signer, at, signer_kid="sig-1"):
        return revocation(issuer, signer_kid, signer, key_ref(actor, kid), effective, at)

    def card(name, value):
        return {"name": name, "kind": "card", "value": value}

    def rev(name, value, *after):
        return {"name": name, "kind": "revocation", "value": value, "after": list(after)}

    def dele(name, value, *after):
        return {"name": name, "kind": "delegation", "value": value, "after": list(after)}

    def P(name, kid, at):
        return {"name": name, "kid": kid, "at": at}

    def done(name, actor, items, probes, expect, given=(), branches=False, no_served=False):
        labels = {card_digest(i["value"]): i["name"] for i in items if i["kind"] == "card"}
        names = {i["value"]["id"]: i["name"] for i in items if i["kind"] != "card"}
        sc = {"name": name, "actor": actor, "given": list(given), "items": items, "probes": probes, "labels": labels,
              "names": names, "expect": expect}
        if branches:
            sc["branches"] = True
        if no_served:
            sc["noServed"] = True
        out.append(sc)

    def owner_of():
        o = fresh()
        return o, actor_id(o.pub, "person"), ver(o, at=T - 100, actor_type="person")

    # S1 the theft: the key is revoked from a moment between the holder's last version and the thief's first
    k = Keys()
    a = k.actor
    v1 = base(k, T)
    dL, dD = deleg(a, k.p, "dev-0", T + 100), deleg(a, k.p, "dev-1", T + 300)
    L, D = dev(a, "dev-0", k.legit, dL, T + 100), dev(a, "dev-1", k.thief, dD, T + 300)
    v2 = ver(k.p, at=T + 100, prev=v1, devices=[L])
    v3 = ver(k.p, at=T + 300, prev=v2, devices=[L, D])
    v4 = ver(k.p, at=T + 400, prev=v3, devices=[D], note="thief")
    r = rev_key(a, "sig-1", T + 200, a, k.p, T + 500)
    done("S1 theft", a, [card("v1", v1), card("v2", v2), card("v3", v3), card("v4", v4), dele("dL", dL, "v1"), dele("dD", dD, "v1"), rev("r", r, "v1")],
         [P("P before", "sig-1", T + 50), P("P after", "sig-1", T + 250), P("P now", "sig-1", NOWISH), P("L before", "dev-0", T + 150),
          P("L now", "dev-0", NOWISH), P("D then", "dev-1", T + 350), P("D now", "dev-1", NOWISH)],
         {"chain": ["v1", "v2", "v3", "v4"], "served": ["v1", "v4"], "inForce": False, "counting": ["r"],
          "keys": {"P before": "ok", "P after": "key_revoked", "P now": "key_revoked", "L before": "ok", "L now": "unauthorized",
                   "D then": "key_revoked", "D now": "key_revoked"}, "servedKeys": {"L before": "unauthorized"}})
    # S1b the same, then the holder's rotation over v2: it replaces the thief's versions and the Actor is in force
    x3 = rotated(k, T + 600, v2, devices=[L])
    done("S1b theft, then the rotation over the last version of the holder", a,
         [card("v1", v1), card("v2", v2), card("v3", v3), card("v4", v4), card("x3", x3), dele("dL", dL, "v1"), rev("r", r, "v1")],
         [P("P before", "sig-1", T + 50), P("P after", "sig-1", T + 250), P("N now", "sig-2", NOWISH), P("L before", "dev-0", T + 150),
          P("L now", "dev-0", NOWISH), P("D then", "dev-1", T + 350), P("D now", "dev-1", NOWISH)],
         {"chain": ["v1", "v2", "x3"], "served": ["v1", "x3"], "inForce": True, "counting": ["r"],
          "keys": {"P before": "ok", "P after": "key_revoked", "N now": "ok", "L before": "ok", "L now": "ok", "D then": "unauthorized",
                   "D now": "unauthorized"}}, branches=True)

    # S2 the holder's rotation stands on the thief's version and carries its device; the new key revokes the old one
    k = Keys()
    a = k.actor
    v1 = base(k, T)
    dD = deleg(a, k.p, "dev-1", T + 300)
    D = dev(a, "dev-1", k.thief, dD, T + 300)
    v2 = ver(k.p, at=T + 100, prev=v1, note="holder")
    v3 = ver(k.p, at=T + 300, prev=v2, devices=[D])
    x4 = rotated(k, T + 400, v3, devices=[D])
    r = rev_key(a, "sig-1", T + 200, a, k.n, T + 500, "sig-2")
    done("S2 rotation over the thief's version", a, [card("v1", v1), card("v2", v2), card("v3", v3), card("x4", x4), dele("dD", dD, "v1"), rev("r", r, "x4")],
         [P("P before", "sig-1", T + 50), P("P after", "sig-1", T + 250), P("N now", "sig-2", NOWISH), P("D then", "dev-1", T + 350), P("D now", "dev-1", NOWISH)],
         {"chain": ["v1", "v2", "v3", "x4"], "served": ["v1", "x4"], "inForce": True, "counting": ["r"],
          "keys": {"P before": "ok", "P after": "key_revoked", "N now": "ok", "D then": "key_revoked", "D now": "key_revoked"}})

    # S3 the Owner revokes the Agent's key from before the version that named the Owner; S4 the Agent's own key does;
    # S31 both, the copied key's dated earlier. Nothing leaves the chain, and the Owner stays named
    k = Keys()
    a = k.actor
    o, owner, o1 = owner_of()
    a1 = base(k, T)
    a2 = ver(k.p, at=T + 100, prev=a1, owner=owner)
    a3 = ver(k.p, at=T + 300, prev=a2, note="thief")
    rO, rA = rev_key(a, "sig-1", T + 50, owner, o, T + 500), rev_key(a, "sig-1", T + 50, a, k.p, T + 500)
    probes = [P("P before", "sig-1", T + 20), P("P after", "sig-1", T + 150)]
    done("S3 the Owner's revocation dated before the claim", a, [card("a1", a1), card("a2", a2), card("a3", a3), rev("rO", rO, "a2")], probes,
         {"chain": ["a1", "a2", "a3"], "served": ["a1", "a3"], "owner": owner, "inForce": False, "counting": ["rO"],
          "keys": {"P before": "ok", "P after": "key_revoked"}}, given=[o1])
    done("S4 the Agent's own revocation dated before the claim", a, [card("a1", a1), card("a2", a2), card("a3", a3), rev("rA", rA, "a1")], probes,
         {"chain": ["a1", "a2", "a3"], "served": ["a1", "a3"], "owner": owner, "inForce": False, "counting": ["rA"],
          "keys": {"P before": "ok", "P after": "key_revoked"}}, given=[o1])
    burn, late = rev_key(a, "sig-1", T + 50, a, k.p, T + 350), rev_key(a, "sig-1", T + 200, owner, o, T + 500)
    done("S31 the copied key revokes itself from before the claim, the Owner from the theft", a,
         [card("a1", a1), card("a2", a2), card("a3", a3), rev("burn", burn, "a1"), rev("rO", late, "a2")],
         [P("P at T+150", "sig-1", T + 150), P("P at T+250", "sig-1", T + 250)],
         {"chain": ["a1", "a2", "a3"], "served": ["a1", "a3"], "owner": owner, "inForce": False, "counting": ["burn", "rO"],
          "keys": {"P at T+150": "key_revoked", "P at T+250": "key_revoked"}}, given=[o1])

    # S18 an ordinary version between the first version and the one that named the Owner; the Owner revokes twice
    k = Keys()
    a = k.actor
    o, owner, o1 = owner_of()
    b1 = base(k, T)
    b2 = ver(k.p, at=T + 100, prev=b1, note="between")
    b3 = ver(k.p, at=T + 200, prev=b2, owner=owner, note="between")
    b4 = ver(k.p, at=T + 300, prev=b3, note="thief")
    first, second = rev_key(a, "sig-1", T + 50, owner, o, T + 500), rev_key(a, "sig-1", T + 60, owner, o, T + 600)
    done("S18 the Owner revokes twice", a, [card("b1", b1), card("b2", b2), card("b3", b3), card("b4", b4), rev("rO", first, "b3"), rev("rO2", second, "b3")],
         [P("P before", "sig-1", T + 20), P("P between", "sig-1", T + 55), P("P after", "sig-1", T + 150)],
         {"chain": ["b1", "b2", "b3", "b4"], "served": ["b1", "b4"], "owner": owner, "inForce": False, "counting": ["rO", "rO2"],
          "keys": {"P before": "ok", "P between": "key_revoked", "P after": "key_revoked"}}, given=[o1])

    # S5 a revocation dated before the first version; S6 then the rotation to the committed key
    k = Keys()
    a = k.actor
    v1 = base(k, T)
    v2 = ver(k.p, at=T + 100, prev=v1, note="second")
    x2 = rotated(k, T + 600, v1)
    r = rev_key(a, "sig-1", T - 10, a, k.p, T + 500)
    done("S5 revoked from before the first version", a, [card("v1", v1), card("v2", v2), rev("r", r, "v1")],
         [P("P at v1", "sig-1", T + 1), P("P now", "sig-1", NOWISH)],
         {"chain": ["v1", "v2"], "inForce": False, "counting": ["r"], "keys": {"P at v1": "key_revoked", "P now": "key_revoked"}})
    done("S6 the same, then the rotation to the committed key", a, [card("v1", v1), card("v2", v2), card("x2", x2), rev("r", r, "v1")],
         [P("P at v1", "sig-1", T + 1), P("N now", "sig-2", NOWISH)],
         {"chain": ["v1", "x2"], "inForce": True, "counting": ["r"], "keys": {"P at v1": "key_revoked", "N now": "ok"}}, branches=True)

    # S7 commitments added by an ordinary version that is void; the rotation that stands on them is in force
    k = Keys()
    a = k.actor
    v1 = ver(k.p, at=T)
    c2 = ver(k.p, at=T + 100, prev=v1, nxt=k.n, rec=k.r)
    x3 = rotated(k, T + 200, c2)
    v4 = ver(k.n, kid="sig-2", at=T + 300, prev=x3, note="later")
    r = rev_key(a, "sig-1", T + 50, a, k.p, T + 60)
    done("S7 the version that added the commitments is void", a, [card("v1", v1), card("c2", c2), card("x3", x3), card("v4", v4), rev("r", r, "v1")],
         [P("P before", "sig-1", T + 20), P("P after", "sig-1", T + 80), P("N now", "sig-2", NOWISH)],
         {"chain": ["v1", "c2", "x3", "v4"], "inForce": True, "counting": ["r"], "keys": {"P before": "ok", "P after": "key_revoked", "N now": "ok"}})
    late = rev_key(a, "sig-1", T + 50, a, k.n, T + 500, "sig-2")
    done("S26 a successor's revocation dated before the version that added the commitments", a,
         [card("v1", v1), card("c2", c2), card("x3", x3), rev("r", late, "x3")],
         [P("P at T+20", "sig-1", T + 20), P("P at T+120", "sig-1", T + 120), P("N now", "sig-2", NOWISH)],
         {"chain": ["v1", "c2", "x3"], "inForce": True, "counting": ["r"], "keys": {"P at T+20": "ok", "P at T+120": "key_revoked", "N now": "ok"}})
    # S32 the first key signs a revocation of itself after the rotation retired it: a Directory that is handed it
    # holds it, in whatever order; a Gateway registers none (a registration test)
    after = rev_key(a, "sig-1", T + 50, a, k.p, T + 400)
    done("S32 a revocation dated after the rotation that replaced its key", a, [card("v1", v1), card("c2", c2), card("x3", x3), rev("late", after, "v1")],
         [P("P at T+20", "sig-1", T + 20), P("P at T+60", "sig-1", T + 60), P("N now", "sig-2", NOWISH)],
         {"chain": ["v1", "c2", "x3"], "inForce": True, "counting": ["late"], "keys": {"P at T+20": "ok", "P at T+60": "key_revoked", "N now": "ok"}})

    # S8 a fork between two versions that added different commitments; a revocation of the key changes nothing of it
    k = Keys()
    a = k.actor
    o, owner, o1 = owner_of()
    v1 = ver(k.p, at=T, owner=owner)
    c2a = ver(k.p, at=T + 100, prev=v1, nxt=k.n, rec=k.r)
    c2b = ver(k.p, at=T + 150, prev=v1, nxt=k.n2, rec=k.r2)
    r = rev_key(a, "sig-1", T + 120, owner, o, T + 500)
    done("S8 a fork stays a fork", a, [card("v1", v1), card("c2a", c2a), card("c2b", c2b), rev("rO", r, "v1")], [P("P before", "sig-1", T + 110)],
         {"chain": ["v1"], "owner": owner, "inForce": True, "conflict": "v2:c2a+c2b", "counting": ["rO"], "keys": {"P before": "conflict"}},
         given=[o1], no_served=True, branches=True)

    # S9 a recovery over a first version that is void
    k = Keys()
    a = k.actor
    v1 = base(k, T)
    t2 = ver(k.p, at=T + 300, prev=v1, note="thief")
    rec = ver(k.q, kid="sig-9", at=T + 400, prev=v1, nxt=k.n2, rec=k.r2, recovery=(k.r, "recovery-1"))
    r = rev_key(a, "sig-1", T - 5, a, k.p, T + 350)
    done("S9 a recovery whose base is void", a, [card("v1", v1), card("t2", t2), card("rec", rec), rev("r", r, "v1")],
         [P("P at v1", "sig-1", T + 1), P("Q now", "sig-9", NOWISH)],
         {"chain": ["v1", "rec"], "inForce": True, "counting": ["r"], "keys": {"P at v1": "key_revoked", "Q now": "ok"}}, branches=True)

    # S10 a version whose own signature is dated before the revocation, above one that is void (a signature may be
    # dated up to 300 s before its version's iat): the current version is in force
    k = Keys()
    a = k.actor
    v1 = base(k, T)
    o2 = ver(k.p, at=T + 300, prev=v1, note="second")
    o3 = ver(k.p, at=T + 310, prev=o2, note="third", signed_at=T + 100)
    r = rev_key(a, "sig-1", T + 200, a, k.p, T + 500)
    done("S10 a version dated before the revocation above a void one", a, [card("v1", v1), card("o2", o2), card("o3", o3), rev("r", r, "v1")],
         [P("P before", "sig-1", T + 50), P("P after", "sig-1", T + 305)],
         {"chain": ["v1", "o2", "o3"], "inForce": True, "counting": ["r"], "keys": {"P before": "ok", "P after": "key_revoked"}})

    # S12 a version numbered far ahead by whoever holds the current key, and the rotation at a lower v
    k = Keys()
    a = k.actor
    v1 = base(k, T)
    t9 = ver(k.p, at=T + 300, prev=v1, note="farahead", v=9)
    x2 = rotated(k, T + 600, v1)
    r = rev_key(a, "sig-1", T + 200, a, k.p, T + 500)
    done("S12 a version numbered far ahead and the rotation", a, [card("v1", v1), card("t9", t9), card("x2", x2), rev("r", r, "v1")],
         [P("N now", "sig-2", NOWISH), P("P after", "sig-1", T + 250)],
         {"chain": ["v1", "x2"], "inForce": True, "counting": ["r"], "keys": {"N now": "ok", "P after": "key_revoked"}}, branches=True)

    # S13 a fork of the recovery key stays for good; S14 a fork of the committed key. A revocation changes neither
    k = Keys()
    a = k.actor
    qb, nb, rb = fresh(), fresh(), fresh()
    v1 = base(k, T)
    recA = ver(k.q, kid="sig-9", at=T + 300, prev=v1, nxt=k.n2, rec=k.r2, recovery=(k.r, "recovery-1"))
    recB = ver(qb, kid="sig-10", at=T + 400, prev=v1, nxt=nb, rec=rb, recovery=(k.r, "recovery-1"))
    r = rev_key(a, "sig-1", T + 100, a, k.p, T + 150)
    done("S13 a fork of the recovery key and a revocation", a, [card("v1", v1), card("recA", recA), card("recB", recB), rev("r", r, "v1")],
         [P("P before", "sig-1", T + 20)],
         {"chain": ["v1"], "inForce": True, "conflict": "v2 dead:recA+recB", "counting": ["r"], "keys": {"P before": "conflict"}},
         no_served=True, branches=True)
    x2a = rotated(k, T + 300, v1)
    x2b = ver(k.n, kid="sig-2", at=T + 400, prev=v1, nxt=k.q)
    done("S14 a fork of the committed key and a revocation", a, [card("v1", v1), card("x2a", x2a), card("x2b", x2b), rev("r", r, "v1")],
         [P("P before", "sig-1", T + 20)],
         {"chain": ["v1"], "inForce": True, "conflict": "v2:x2a+x2b", "counting": ["r"], "keys": {"P before": "conflict"}},
         no_served=True, branches=True)

    # S15 the second of the signature counts; S16 a revocation dated ahead; S17 one step told twice
    k = Keys()
    a = k.actor
    v1 = base(k, T)
    v2 = ver(k.p, at=T + 100, prev=v1, note="second")
    same, ahead = rev_key(a, "sig-1", T + 100, a, k.p, T + 500), rev_key(a, "sig-1", T + 4000 + 3600, a, k.p, T + 500)
    done("S15 a revocation effective in the second a version was signed", a, [card("v1", v1), card("v2", v2), rev("r", same, "v1")],
         [P("P before", "sig-1", T + 99), P("P that second", "sig-1", T + 100)],
         {"chain": ["v1", "v2"], "inForce": False, "counting": ["r"], "keys": {"P before": "ok", "P that second": "key_revoked"}})
    done("S16 a revocation dated ahead", a, [card("v1", v1), card("v2", v2), rev("r", ahead, "v1")], [P("P now", "sig-1", NOWISH)],
         {"chain": ["v1", "v2"], "inForce": True, "counting": ["r"], "keys": {"P now": "ok"}})
    # of one step told twice the copy with the smaller content digest is the one a Directory keeps, in either order
    # (Appendix F.5); whether the Actor is in force follows from which copy that is
    b2 = ver(k.p, at=T + 300, prev=v1, note="again")
    r = rev_key(a, "sig-1", T + 200, a, k.p, T + 500)
    first = digest_bytes(v2) <= digest_bytes(b2)
    done("S17 one step told twice, one copy void", a, [card("v1", v1), card("a2", v2), card("b2", b2), rev("r", r, "v1")], [P("P before", "sig-1", T + 150)],
         {"chain": ["v1", "a2" if first else "b2"], "inForce": first, "counting": ["r"], "keys": {"P before": "ok"}}, branches=True)

    # S20 the Agent's own revocation and its Owner's on one chain: both count, the earlier date decides
    k = Keys()
    a = k.actor
    o, owner, o1 = owner_of()
    a1 = base(k, T)
    a2 = ver(k.p, at=T + 300, prev=a1, note="second")
    a3 = ver(k.p, at=T + 350, prev=a2, owner=owner, signed_at=T + 100)
    rA, rO = rev_key(a, "sig-1", T + 200, a, k.p, T + 10), rev_key(a, "sig-1", T + 50, owner, o, T + 500)
    done("S20 the Agent's revocation and the Owner's on one chain", a, [card("a1", a1), card("a2", a2), card("a3", a3), rev("rA", rA, "a1"), rev("rO", rO, "a3")],
         [P("P at T+20", "sig-1", T + 20), P("P at T+120", "sig-1", T + 120)],
         {"chain": ["a1", "a2", "a3"], "served": ["a1", "a3"], "owner": owner, "inForce": False, "counting": ["rA", "rO"],
          "keys": {"P at T+20": "ok", "P at T+120": "key_revoked"}}, given=[o1])

    # S23 a revocation that the copied key signed after the theft stays (no revocation voids a revocation): the
    # holder's device it named stays revoked, and the holder enrolls it again under another kid
    k = Keys()
    a = k.actor
    dL = deleg(a, k.p, "dev-0", T + 100)
    L = dev(a, "dev-0", k.legit, dL, T + 100)
    v1 = base(k, T)
    v2 = ver(k.p, at=T + 100, prev=v1, devices=[L])
    rT, rH = rev_key(a, "dev-0", T, a, k.p, T + 300), rev_key(a, "sig-1", T + 200, a, k.p, T + 500)
    done("S23 a revocation signed by the copied key after the theft", a, [card("v1", v1), card("v2", v2), dele("dL", dL, "v1"), rev("rT", rT, "v1"), rev("rH", rH, "v1")],
         [P("L before the theft", "dev-0", T + 150), P("L now", "dev-0", NOWISH), P("P after", "sig-1", T + 250)],
         {"chain": ["v1", "v2"], "inForce": True, "counting": ["rT", "rH"],
          "keys": {"L before the theft": "key_revoked", "L now": "key_revoked", "P after": "key_revoked"}})

    # S25 a device delegation with one more issuer entry, dated before the revocation, that verifies nothing
    k = Keys()
    a = k.actor
    v1 = base(k, T)
    dD = deleg(a, k.p, "dev-1", T + 300)
    D = dev(a, "dev-1", k.thief, dD, T + 300)
    v2 = ver(k.p, at=T + 100, prev=v1, note="holder")
    v3 = ver(k.p, at=T + 300, prev=v2, devices=[D])
    x4 = rotated(k, T + 400, v3, devices=[D])
    planted = copy.deepcopy(dD)
    planted["sigs"].append({"actor": a, "kid": "sig-1", "signed_at": rfc3339(T + 50), "alg": "ed25519", "val": dD["sigs"][0]["val"]})
    r = rev_key(a, "sig-1", T + 200, a, k.n, T + 500, "sig-2")
    done("S25 a planted issuer entry on a delegation", a, [card("v1", v1), card("v2", v2), card("v3", v3), card("x4", x4), dele("dD", planted, "v1"), rev("r", r, "x4")],
         [P("D then", "dev-1", T + 350), P("D now", "dev-1", NOWISH), P("N now", "sig-2", NOWISH)],
         {"chain": ["v1", "v2", "v3", "x4"], "served": ["v1", "x4"], "inForce": True, "counting": ["r"],
          "keys": {"D then": "key_revoked", "D now": "key_revoked", "N now": "ok"}})

    # S27 the first key's revocation of the kid of the key that replaced it names no key; S29 the same in advance;
    # S36 the first key's revocation of itself, signed after the moment the rotation is dated at: it counts
    k = Keys()
    a = k.actor
    v1 = base(k, T)
    x2 = rotated(k, T + 300, v1)
    rH, forged = rev_key(a, "sig-1", T + 200, a, k.p, T + 210), rev_key(a, "sig-2", T, a, k.p, T + 100)
    done("S27 no key revokes its successor", a, [card("v1", v1), card("x2", x2), rev("rH", rH, "v1"), rev("forged", forged, "v1")],
         [P("P at T+100", "sig-1", T + 100), P("P at T+250", "sig-1", T + 250), P("N now", "sig-2", NOWISH)],
         {"chain": ["v1", "x2"], "inForce": True, "counting": ["rH", "forged"], "keys": {"P at T+100": "ok", "P at T+250": "key_revoked", "N now": "ok"}})
    ahead = rev_key(a, "sig-2", T - 100, a, k.p, T + 50)
    done("S29 a kid revoked before any version lists it", a, [card("v1", v1), card("x2", x2), rev("ahead", ahead, "v1")],
         [P("P at T+20", "sig-1", T + 20), P("N now", "sig-2", NOWISH)],
         {"chain": ["v1", "x2"], "inForce": True, "counting": ["ahead"], "keys": {"P at T+20": "ok", "N now": "ok"}})
    after = rev_key(a, "sig-1", T + 100, a, k.p, T + 350)
    done("S36 a revocation signed after the date of the rotation that came after it", a, [card("v1", v1), card("x2", x2), rev("r", after, "v1")],
         [P("P at T+50", "sig-1", T + 50), P("P at T+150", "sig-1", T + 150), P("N now", "sig-2", NOWISH)],
         {"chain": ["v1", "x2"], "inForce": True, "counting": ["r"], "keys": {"P at T+50": "ok", "P at T+150": "key_revoked", "N now": "ok"}})

    # S28 the Agent's own revocation and the Owner's revocations of the key and of a device: all count
    k = Keys()
    a = k.actor
    o, owner, o1 = owner_of()
    dL = deleg(a, k.p, "dev-0", T)
    L = dev(a, "dev-0", k.legit, dL, T)
    a1 = base(k, T, devices=[L])
    a2 = ver(k.p, at=T + 100, prev=a1, devices=[L], owner=owner)
    a3 = ver(k.p, at=T + 300, prev=a2, devices=[L], note="later")
    rOd, rO, rA = rev_key(a, "dev-0", T + 150, owner, o, T + 400), rev_key(a, "sig-1", T + 250, owner, o, T + 400), rev_key(a, "sig-1", T + 50, a, k.p, T + 200)
    done("S28 the Owner's revocations beside the Agent's own", a,
         [card("a1", a1), card("a2", a2), card("a3", a3), dele("dL", dL, "a1"), rev("rOd", rOd, "a2"), rev("rO", rO, "a2"), rev("rA", rA, "a1")],
         [P("P at T+20", "sig-1", T + 20), P("P at T+120", "sig-1", T + 120), P("L at T+20", "dev-0", T + 20), P("L at T+120", "dev-0", T + 120), P("L at T+200", "dev-0", T + 200)],
         {"chain": ["a1", "a2", "a3"], "served": ["a1", "a3"], "owner": owner, "inForce": False, "counting": ["rOd", "rO", "rA"],
          "keys": {"P at T+20": "ok", "P at T+120": "key_revoked", "L at T+20": "ok", "L at T+120": "key_revoked", "L at T+200": "key_revoked"},
          "servedKeys": {"L at T+120": "ok"}}, given=[o1])

    # S30 a device that a void version retired: the version at that moment says what the device was
    k = Keys()
    a = k.actor
    dL = deleg(a, k.p, "dev-0", T + 100)
    L, retired = dev(a, "dev-0", k.legit, dL, T + 100), dev(a, "dev-0", k.legit, dL, T + 100, T + 300)
    v1 = base(k, T)
    v2 = ver(k.p, at=T + 100, prev=v1, devices=[L])
    v3 = ver(k.p, at=T + 300, prev=v2, devices=[retired])
    r = rev_key(a, "sig-1", T + 200, a, k.p, T + 500)
    done("S30 a device that a void version retired", a, [card("v1", v1), card("v2", v2), card("v3", v3), dele("dL", dL, "v1"), rev("r", r, "v1")],
         [P("L at T+250", "dev-0", T + 250), P("L at T+350", "dev-0", T + 350)],
         {"chain": ["v1", "v2", "v3"], "served": ["v1", "v3"], "inForce": False, "counting": ["r"],
          "keys": {"L at T+250": "ok", "L at T+350": "key_revoked"}, "servedKeys": {"L at T+250": "key_revoked"}})

    # S33 what the old key revoked stays revoked after the new key revokes the old one from before that signature
    k = Keys()
    a = k.actor
    dev2 = fresh()
    dC = deleg(a, k.p, "dev-2", T + 50)
    C = dev(a, "dev-2", dev2, dC, T + 50)
    a1 = base(k, T)
    a2 = ver(k.p, at=T + 50, prev=a1, devices=[C])
    rD = rev_key(a, "dev-2", T + 100, a, k.p, T + 300)
    x3 = rotated(k, T + 500, a2, devices=[C])
    rK = rev_key(a, "sig-1", T + 200, a, k.n, T + 600, "sig-2")
    done("S33 a credential revoked before the key that signed its revocation is revoked from earlier", a,
         [card("a1", a1), card("a2", a2), card("x3", x3), dele("dC", dC, "a1"), rev("rD", rD, "a1"), rev("rK", rK, "x3")],
         [P("C at T+80", "dev-2", T + 80), P("C at T+150", "dev-2", T + 150), P("C at T+250", "dev-2", T + 250), P("C now", "dev-2", NOWISH)],
         {"chain": ["a1", "a2", "x3"], "served": ["a1", "x3"], "inForce": True, "counting": ["rD", "rK"],
          "keys": {"C at T+80": "ok", "C at T+150": "key_revoked", "C at T+250": "key_revoked", "C now": "key_revoked"}})

    # S34 a recovery discards the rotation whose key revoked the first key: that revocation no longer counts.
    # S34b the recovered key issues it again
    k = Keys()
    a = k.actor
    a1 = base(k, T)
    x2 = rotated(k, T + 300, a1)
    r = rev_key(a, "sig-1", T + 200, a, k.n, T + 400, "sig-2")
    rec = ver(k.q, kid="sig-9", at=T + 600, prev=a1, nxt=k.n2, rec=k.r2, recovery=(k.r, "recovery-1"))
    again = rev_key(a, "sig-1", T + 200, a, k.q, T + 700, "sig-9")
    probes = [P("P at T+100", "sig-1", T + 100), P("P at T+250", "sig-1", T + 250), P("Q now", "sig-9", NOWISH)]
    done("S34 a recovery discards the key that signed a revocation", a, [card("a1", a1), card("x2", x2), card("rec", rec), rev("r", r, "x2")], probes,
         {"chain": ["a1", "rec"], "inForce": True, "counting": [], "keys": {"P at T+100": "ok", "P at T+250": "ok", "Q now": "ok"}}, branches=True)
    done("S34b the recovered key issues the revocation again", a, [card("a1", a1), card("x2", x2), card("rec", rec), rev("r", r, "x2"), rev("again", again, "rec")], probes,
         {"chain": ["a1", "rec"], "inForce": True, "counting": ["again"], "keys": {"P at T+100": "ok", "P at T+250": "key_revoked", "Q now": "ok"}}, branches=True)

    # S38 a device that an ordinary version enrolled, carried by a rotation that is void, and S38b the same after the
    # next rotation
    k = Keys()
    a = k.actor
    dL = deleg(a, k.p, "dev-0", T + 100)
    L = dev(a, "dev-0", k.legit, dL, T + 100)
    a1 = base(k, T)
    a2 = ver(k.p, at=T + 100, prev=a1, devices=[L])
    x3 = rotated(k, T + 300, a2, devices=[L])
    rN = rev_key(a, "sig-2", T + 300, a, k.n, T + 400, "sig-2")
    probes = [P("L at T+150", "dev-0", T + 150), P("L at T+250", "dev-0", T + 250), P("L at T+350", "dev-0", T + 350), P("P at T+250", "sig-1", T + 250)]
    done("S38 a device carried by a void rotation", a, [card("a1", a1), card("a2", a2), card("x3", x3), dele("dL", dL, "a1"), rev("rN", rN, "x3")], probes,
         {"chain": ["a1", "a2", "x3"], "served": ["a1", "x3"], "inForce": False, "counting": ["rN"],
          "keys": {"L at T+150": "ok", "L at T+250": "ok", "L at T+350": "key_revoked", "P at T+250": "ok"},
          "servedKeys": {"L at T+150": "key_revoked", "L at T+250": "key_revoked"}})
    x4 = ver(k.n2, kid="sig-3", at=T + 500, prev=x3, nxt=k.q, devices=[L])
    done("S38b the same after the next rotation", a, [card("a1", a1), card("a2", a2), card("x3", x3), card("x4", x4), dele("dL", dL, "a1"), rev("rN", rN, "x3")],
         probes + [P("L at T+550", "dev-0", T + 550)],
         {"chain": ["a1", "a2", "x3", "x4"], "served": ["a1", "x3", "x4"], "inForce": True, "counting": ["rN"],
          "keys": {"L at T+150": "ok", "L at T+250": "ok", "L at T+350": "ok", "P at T+250": "ok", "L at T+550": "ok"}})

    # S39 the copied key revokes itself from "now", the holder revokes it from the theft. A Directory that is handed
    # both counts both, in either order; a Gateway registers the second only while the key is not revoked at its clock
    k = Keys()
    a = k.actor
    dev9 = fresh()
    dL = deleg(a, k.p, "dev-0", T + 100)
    L = dev(a, "dev-0", k.legit, dL, T + 100)
    d9 = deleg(a, k.p, "dev-9", T + 210)
    N9 = dev(a, "dev-9", dev9, d9, T + 210)
    a1 = base(k, T)
    a2 = ver(k.p, at=T + 100, prev=a1, devices=[L])
    a3 = ver(k.p, at=T + 210, prev=a2, devices=[N9])
    first, remedy = rev_key(a, "sig-1", T + 220, a, k.p, T + 230), rev_key(a, "sig-1", T + 200, a, k.p, T + 400)
    done("S39 the copied key's revocation from now and the holder's from the theft", a,
         [card("a1", a1), card("a2", a2), card("a3", a3), dele("d9", d9, "a1"), rev("first", first, "a1"), rev("remedy", remedy, "a1")],
         [P("thief's device at T+215", "dev-9", T + 215), P("thief's device now", "dev-9", NOWISH), P("P at T+205", "sig-1", T + 205), P("P at T+150", "sig-1", T + 150)],
         {"chain": ["a1", "a2", "a3"], "inForce": False, "counting": ["first", "remedy"],
          "keys": {"thief's device at T+215": "key_revoked", "thief's device now": "key_revoked", "P at T+205": "key_revoked", "P at T+150": "ok"}})

    # S40 a revocation that names a Record: the device delegation ends at its effective_at
    k = Keys()
    a = k.actor
    dL = deleg(a, k.p, "dev-0", T + 100)
    L = dev(a, "dev-0", k.legit, dL, T + 100)
    v1 = base(k, T)
    v2 = ver(k.p, at=T + 100, prev=v1, devices=[L])
    rR = revocation(a, "sig-1", k.p, f"{a}/{dL['id']}@1", T + 200, T + 300)
    done("S40 a revocation of the delegation Record", a, [card("v1", v1), card("v2", v2), dele("dL", dL, "v1"), rev("rR", rR, "v1")],
         [P("L at T+150", "dev-0", T + 150), P("L at T+250", "dev-0", T + 250)],
         {"chain": ["v1", "v2"], "inForce": True, "counting": ["rR"], "keys": {"L at T+150": "ok", "L at T+250": "key_revoked"}})
    # The scenarios above are the first 36. The ten that follow are what a fork, a recovery and two Records under one
    # reference leave of the Records beside a chain.
    # S48 the copy of the rotated-in key signs a second rotation: a fork at the version that introduced the key which
    # signed the revocation of the first key. The versions of a fork are held, so the revocation goes on counting.
    # S59 a fork below that version: the rotation is no longer held, and neither is the revocation its key signed
    k = Keys()
    a = k.actor
    n3 = fresh()
    v1 = base(k, T)
    x2 = rotated(k, T + 300, v1)
    x2b = ver(k.n, kid="sig-2", at=T + 350, prev=v1, nxt=n3)
    rK = rev_key(a, "sig-1", T + 50, a, k.n, T + 400, "sig-2")
    done("S48 a fork at the version of the key that signed a revocation", a, [card("v1", v1), card("x2", x2), card("x2b", x2b), rev("rK", rK, "x2")],
         [P("P at T+100", "sig-1", T + 100)],
         {"chain": ["v1"], "inForce": True, "conflict": "v2:x2+x2b", "counting": ["rK"], "keys": {"P at T+100": "conflict"}}, branches=True)
    w1 = ver(k.p, at=T)
    c2 = ver(k.p, at=T + 100, prev=w1, nxt=k.n, rec=k.r)
    c2b = ver(k.p, at=T + 150, prev=w1, nxt=n3, rec=k.r2)
    x3 = rotated(k, T + 300, c2)
    rN = rev_key(a, "sig-1", T + 50, a, k.n, T + 400, "sig-2")
    done("S59 a fork below the version of the key that signed a revocation", a,
         [card("w1", w1), card("c2", c2), card("x3", x3), card("c2b", c2b), rev("rN", rN, "x3")], [P("P at T+70", "sig-1", T + 70)],
         {"chain": ["w1"], "inForce": True, "conflict": "v2:c2+c2b", "counting": [], "keys": {"P at T+70": "conflict"}},
         no_served=True, branches=True)

    # S49 the Owner's second key revoked the Agent's key; a second rotation forks the Owner at that version. S50 the
    # Owner's first key did, and a second first version forks the Owner at v 1, where no version of it is left. The
    # Agent stays as it was: its current version void, its key revoked
    k = Keys()
    a = k.actor
    o, on, on2, on3, orc, orc2 = (fresh() for _ in range(6))
    owner = actor_id(o.pub, "person")
    o1 = ver(o, at=T - 100, actor_type="person", nxt=on, rec=orc)
    o1b = ver(o, at=T + 400, actor_type="person", nxt=on3, rec=orc2, rid=o1["id"])
    o2 = ver(on, kid="sig-2", at=T + 20, prev=o1, nxt=on2, actor_type="person")
    o2b = ver(on, kid="sig-2", at=T + 420, prev=o1, nxt=on3, actor_type="person")
    a1 = base(k, T, owner=owner)
    a2 = ver(k.p, at=T + 200, prev=a1, note="thief")
    rO2, rO1 = rev_key(a, "sig-1", T + 50, owner, on, T + 300, "sig-2"), rev_key(a, "sig-1", T + 50, owner, o, T + 300)
    probes = [P("P at T+20", "sig-1", T + 20), P("P at T+100", "sig-1", T + 100), P("P now", "sig-1", NOWISH)]
    end = {"chain": ["a1", "a2"], "owner": owner, "inForce": False, "counting": ["rO"],
           "keys": {"P at T+20": "ok", "P at T+100": "key_revoked", "P now": "key_revoked"}}
    done("S49 the Owner forked at the version of the key that signed its revocation", a,
         [card("a1", a1), card("a2", a2), card("o2b", o2b), rev("rO", rO2, "a1")], probes, end, given=[o1, o2], branches=True)
    done("S50 the Owner forked at its first version, whose key signed its revocation", a,
         [card("a1", a1), card("a2", a2), card("o1b", o1b), rev("rO", rO1, "a1")], probes, end, given=[o1], branches=True)

    # S51 the Actor itself forked at its first version: no version is left below the fork, the revocation that the
    # first key signed is held with the fork's versions, and whoever resolves is shown one of the two versions (the
    # one a Directory saw first, Appendix F.5). S52 the same with an Owner's revocation: no version names the Owner
    # any more, so it does not count
    k = Keys()
    a = k.actor
    n3 = fresh()
    v1 = base(k, T)
    v1b = ver(k.p, at=T + 500, nxt=n3, rec=k.r2, rid=v1["id"])
    r = rev_key(a, "sig-1", T + 50, a, k.p, T + 400)
    done("S51 a fork at the first version and a revocation by the first key", a, [card("v1", v1), card("v1b", v1b), rev("r", r, "v1")],
         [P("P at T+100", "sig-1", T + 100)],
         {"chain": [], "inForce": True, "conflict": "v1:v1+v1b", "counting": ["r"], "keys": {"P at T+100": "conflict"}}, branches=True)
    o, owner, o1 = owner_of()
    w1 = base(k, T, owner=owner)
    w1b = ver(k.p, at=T + 500, nxt=n3, rec=k.r2, owner=owner, rid=w1["id"])
    rO = rev_key(a, "sig-1", T + 50, owner, o, T + 400)
    done("S52 a fork at the first version and the Owner's revocation", a, [card("w1", w1), card("w1b", w1b), rev("rO", rO, "w1")],
         [P("P at T+100", "sig-1", T + 100)],
         {"chain": [], "inForce": True, "conflict": "v1:w1+w1b", "counting": [], "keys": {"P at T+100": "conflict"}},
         given=[o1], branches=True)

    # S53 a recovery lists its new key under the kid of the rotation key it discards. The revocation that key signed
    # leaves with the rotation: it is held nowhere afterwards, whichever of the two a Directory took first
    k = Keys()
    a = k.actor
    back = fresh()
    a1 = base(k, T)
    x2 = rotated(k, T + 300, a1)
    rT = rev_key(a, "sig-1", T + 10, a, k.n, T + 350, "sig-2")
    rec = ver(back, kid="sig-2", at=T + 600, prev=a1, nxt=k.n2, rec=k.r2, recovery=(k.r, "recovery-1"))
    done("S53 a recovery that takes the kid of a key it discards", a, [card("a1", a1), card("x2", x2), card("rec", rec), rev("rT", rT, "x2")],
         [P("P at T+20", "sig-1", T + 20), P("the recovered key now", "sig-2", NOWISH)],
         {"chain": ["a1", "rec"], "inForce": True, "counting": [], "keys": {"P at T+20": "ok", "the recovered key now": "ok"}}, branches=True)

    # S55 a fork of the recovery key, the second recovery listing another key under the kid of the first one's key.
    # The revocation that the recovered key signed goes on counting: its signature verifies under one of the two
    k = Keys()
    a = k.actor
    other, o2k, r3 = fresh(), fresh(), fresh()
    v1 = base(k, T)
    recA = ver(k.q, kid="sig-9", at=T + 300, prev=v1, nxt=k.n2, rec=k.r2, recovery=(k.r, "recovery-1"))
    recB = ver(other, kid="sig-9", at=T + 500, prev=v1, nxt=o2k, rec=r3, recovery=(k.r, "recovery-1"))
    rQ = rev_key(a, "sig-1", T + 50, a, k.q, T + 400, "sig-9")
    done("S55 a fork of the recovery key and a revocation by the recovered key", a,
         [card("v1", v1), card("recA", recA), card("recB", recB), rev("rQ", rQ, "recA")], [P("P at T+100", "sig-1", T + 100)],
         {"chain": ["v1"], "inForce": True, "conflict": "v2 dead:recA+recB", "counting": ["rQ"], "keys": {"P at T+100": "conflict"}},
         branches=True)

    # S57 two delegations under one reference with different content, one signed before the moment the key is revoked
    # from and one after it: both are held, and the device verifies nothing. S58 two revocations under one
    # reference: both count, and the earlier date decides
    k = Keys()
    a = k.actor
    dA = deleg(a, k.p, "dev-0", T + 100)
    dB = copy.deepcopy(dA)
    dB["iat"], dB["sigs"] = rfc3339(T + 260), []
    sign_record(dB, a, "sig-1", k.p, signed_at=T + 260)
    L = dev(a, "dev-0", k.legit, dA, T + 100)
    v1 = base(k, T)
    v2 = ver(k.p, at=T + 100, prev=v1, devices=[L])
    r = rev_key(a, "sig-1", T + 200, a, k.p, T + 300)
    done("S57 two delegations under one reference", a, [card("v1", v1), card("v2", v2), dele("dA", dA, "v1"), dele("dB", dB, "v1"), rev("r", r, "v1")],
         [P("L at T+150", "dev-0", T + 150), P("P at T+150", "sig-1", T + 150), P("P at T+250", "sig-1", T + 250)],
         {"chain": ["v1", "v2"], "inForce": True, "counting": ["r"],
          "keys": {"L at T+150": "key_revoked", "P at T+150": "ok", "P at T+250": "key_revoked"}})
    rA = rev_key(a, "sig-1", T + 300, a, k.p, T + 400)
    rB = copy.deepcopy(rA)
    rB["body"], rB["sigs"] = dict(rA["body"], effective_at=rfc3339(T + 100)), []
    sign_record(rB, a, "sig-1", k.p, signed_at=T + 400)
    done("S58 two revocations under one reference", a, [card("v1", v1), rev("rA", rA, "v1"), rev("rB", rB, "v1")],
         [P("P at T+50", "sig-1", T + 50), P("P at T+200", "sig-1", T + 200)],
         {"chain": ["v1"], "inForce": True, "counting": ["rB", "rB"], "keys": {"P at T+50": "ok", "P at T+200": "key_revoked"}})
    return out


def s1_property(scenarios: list[dict], every: bool) -> tuple[dict, list[str], dict]:
    """Run the order-independence scenarios against the reference Gateway's Directory, in five ways:
      interleave  the versions in the order a Home Gateway registered them, the delegations and revocations at every
                  position among them, everything offered again in the same order until nothing changes (a Record
                  that cannot be taken yet is what a publisher or a peer sends again): one end state, the stated one;
      permute     every permutation of all the items, with the same replay. A Directory that learns a later version
                  first holds fewer ordinary versions (Appendix F.5: a lower v is ignored), so what must be one is what
                  does not depend on that: the current version, the fork, the Owner, whether the Actor is in force,
                  the revocations that count, the answer for every primary key;
      once        the versions in that order and each Record after what it needs, each item once;
      answer      the chain handed as one list, as a resolve answer is, before and after the Records;
      served      a Directory that took everything serves the Actor, and a newcomer takes that answer, refusing nothing.
    `every`: every permutation of a scenario with six or seven items; otherwise the orders that keep the versions as
    registered and a fixed sample of the others. Returns the states found, the failures and the number of orders."""
    failures: list[str] = []
    report: dict = {}
    counts = {"interleave": 0, "permute": 0, "once": 0, "answer": 0, "served": 0}

    def apply(gw: Gateway, item: dict) -> None:
        value = copy.deepcopy(item["value"])       # the reference normalizes sigs[] of what it verifies, in place
        try:
            if item["kind"] == "chain":
                gw.learn_chain(value)
            elif item["kind"] == "card":
                gw.learn_chain([value])
            elif item["kind"] == "delegation":
                gw._learn_delegations([value])
            else:
                gw._learn_revocation(value)
        except Problem:
            pass

    def state_of(gw: Gateway, sc: dict, held: bool = True) -> str:
        actor, labels, names = sc["actor"], sc["labels"], sc["names"]

        def label(c: dict) -> str:
            return labels.get(card_digest(c), f"?v{c['v']}")
        chain = [label(c) for c in gw.chains.get(actor, [])] if held else []
        current, conflict, owner, in_force, counting, served = "none", "", "", True, [], []
        try:
            answer = gw.resolve_local(actor)
            current = label(answer["card"])
            owner = answer["card"]["body"].get("owner", "")
            served = [label(c) for c in answer["key_events"] + [answer["card"]]]
            counting = sorted(names.get(r["id"], r["id"]) for r in answer["revocations"])
            if "conflict" in answer:
                dead = any(k.get("purpose") == "recovery" for c in answer["conflict"]["versions"] for k in c["body"]["keys"])
                conflict = f"v{answer['conflict']['v']}{' dead' if dead else ''}:" + "+".join(sorted(label(c) for c in answer["conflict"]["versions"]))
        except Problem as p:
            current = p.code
        if gw.chains.get(actor):
            in_force = gw.keys.in_force(actor)
        elif conflict:
            # Below a fork at v 1 no version is left: what is shown as `card` is the version a Directory saw first
            # (Appendix F.5), which is the one thing here that follows the order of arrival, and nothing is read from it
            current, served, owner = "one of the fork", [], ""
        keys = {}
        for probe in sc["probes"]:
            # a conflicted Actor is refused before any key of it is asked (§10.4)
            keys[probe["name"]] = "conflict" if actor in gw.forks else key_answer(gw.keys, actor, probe["kid"], probe["at"])
        return json.dumps({"chain": chain, "served": served, "current": current, "conflict": conflict, "owner": owner,
                           "inForce": in_force, "counting": counting, "keys": keys})

    def new_gateway(sc: dict) -> Gateway:
        gw = Gateway("http://127.0.0.1:1", "x.agent")
        if sc.get("given"):
            gw.learn_chain(copy.deepcopy(sc["given"]))
        return gw

    def newcomer(home: Gateway, sc: dict) -> str:
        """What a second Directory holds after it is handed what `home` serves for the Actor: the chain and the fork
        it reports, the same of the Owner the Card names, the delegations, the revocations. A reported fork is taken
        before the Records (the versions of a fork are held, and the Records their key signed are judged by them).
        What a Directory serves verifies for whoever takes it, so nothing else may be refused."""
        try:
            answer = copy.deepcopy(home.resolve_local(sc["actor"]))
        except Problem as p:
            return json.dumps({"refused": p.code})
        gw = Gateway("http://127.0.0.1:1", "x.agent")
        try:
            gw.learn_chain(answer["key_events"] + [answer["card"]])
            gw._learn_conflict(answer.get("conflict"))
            owner = answer["card"]["body"].get("owner")
            if owner:
                theirs = copy.deepcopy(home.resolve_local(owner))
                gw.learn_chain(theirs["key_events"] + [theirs["card"]])
                gw._learn_conflict(theirs.get("conflict"))
        except Problem as p:
            return json.dumps({"refused": p.code})
        before = len(gw.keys.held_delegations())
        gw._learn_delegations(answer["delegations"])
        if len(gw.keys.held_delegations()) - before != len([d for d in answer["delegations"] if "key_kid" in d.get("body", {})]):
            return json.dumps({"refused": "delegation"})
        for rec in answer["revocations"]:
            if not gw._learn_revocation(rec):
                return json.dumps({"refused": "revocation"})
        return state_of(gw, sc, held=False)

    def served_level(state: str, sc: dict) -> str:
        """The part of a state that does not depend on which ordinary versions a Directory holds."""
        full = json.loads(state)
        primary = {p["name"] for p in sc["probes"] if p["kid"].startswith("sig-")}
        return json.dumps({"current": full["current"], "conflict": full["conflict"], "owner": full["owner"], "inForce": full["inForce"],
                           "counting": full["counting"], "keys": {k: v for k, v in full["keys"].items() if k in primary}})

    for sc in scenarios:
        for digest, name in sc["labels"].items():
            value = next((i["value"] for i in sc["items"] if i["name"] == name and i["kind"] == "card"), None)
            if value is not None and card_digest(value) != digest:
                failures.append(f"{sc['name']}: the content digest of {name} is not the one the scenario states")
        found: dict = {"interleave": {}, "permute": {}, "once": {}, "answer": {}, "served": {}}

        def count(way: str, state: str) -> None:
            found[way][state] = found[way].get(state, 0) + 1
            counts[way] += 1
        items = sc["items"]
        listed = [i["name"] for i in items if i["kind"] == "card"]

        def registered(order) -> bool:
            """The versions in the order in which the scenario lists them, the order a Home Gateway registered them in."""
            return [i["name"] for i in order if i["kind"] == "card"] == listed
        stride = 1 if every or len(items) <= 5 else (6 if len(items) == 6 else 36)
        for index, order in enumerate(itertools.permutations(items)):
            kept = registered(order)
            if not kept and index % stride:
                continue
            # a pass changed nothing when the state and the number of Records held are what they were before it
            gw, before, state = new_gateway(sc), "", ""
            for _ in range(8):
                for item in order:
                    apply(gw, item)
                state = state_of(gw, sc)
                after = f"{state} {len(gw.keys.revocations)} {len(gw.keys.held_delegations())}"
                if after == before:
                    break
                before = after
            count("permute", served_level(state, sc))
            if kept:
                count("interleave", state)
                offered, ready = set(), True
                for item in order:
                    ready = ready and all(name in offered for name in item.get("after", []))
                    offered.add(item["name"])
                if ready:                      # each item once, each Record after what it needs
                    gw = new_gateway(sc)
                    for item in order:
                        apply(gw, item)
                    count("once", state_of(gw, sc))
        if not sc.get("branches"):
            cards = [i["value"] for i in items if i["kind"] == "card"]
            records = [i for i in items if i["kind"] not in ("card", "chain")]
            for first in ("chain", "records"):
                for record_order in itertools.permutations(records):
                    gw = new_gateway(sc)
                    for _ in range(3):
                        if first == "chain":
                            apply(gw, {"kind": "chain", "value": cards})
                        for item in record_order:
                            apply(gw, item)
                        if first == "records":
                            apply(gw, {"kind": "chain", "value": cards})
                    count("answer", state_of(gw, sc))
        if not sc.get("noServed"):
            home = new_gateway(sc)
            for _ in range(3):
                for item in items:
                    apply(home, item)
            count("served", newcomer(home, sc))
        report[sc["name"]] = found
        expect = sc["expect"]
        primary = {p["name"] for p in sc["probes"] if p["kid"].startswith("sig-")}
        for way in ["interleave", "permute", "once"] + ([] if sc.get("branches") else ["answer"]) + ([] if sc.get("noServed") else ["served"]):
            states = list(found[way])
            if len(states) != 1:
                failures.append(f"{sc['name']} / {way}: {len(states)} end states: {found[way]}")
                continue
            st = json.loads(states[0])
            if "refused" in st:
                failures.append(f"{sc['name']} / {way}: refused {st}")
                continue
            keys = dict(expect["keys"])
            if way == "served":
                keys.update(expect.get("servedKeys", {}))
            if way == "permute":
                keys = {k: v for k, v in keys.items() if k in primary}
            want = {"keys": keys, "owner": expect.get("owner", ""), "inForce": expect["inForce"], "conflict": expect.get("conflict", ""),
                    "counting": sorted(expect["counting"])}
            if way not in ("served", "permute"):
                want["chain"] = expect["chain"]
                if "served" in expect:
                    want["served"] = expect["served"]
            got = {k: st.get(k) for k in want}
            if got != want:
                failures.append(f"{sc['name']} / {way}: ended with {got}, expected {want}")
    return report, failures, counts


class TestRevocations(unittest.TestCase):
    """A key revocation and what a Directory already holds (§11.5, Appendix F.3 I5, F.5), in process: the Directory
    of a reference Gateway, and its registration (§9.1) by Envelopes handed to it without HTTP."""

    def test_s1_every_arrival_order(self):
        """Appendix F.5: a revocation changes nothing of a chain, and which revocations count is read from what is
        held. So every arrival order of an Actor's versions, delegations and revocations ends in one state: the same
        chain, the same revocations counting, the same answer for every key. 46 scenarios, each in five ways
        (s1_property): the first 36 and ten more (a fork at and below the
        version of a signing key, of an Actor, of its Owner and of a recovery key; a recovery that takes the kid of
        a key it discards; two Records under one reference). By default the scenarios with six or seven items are
        run in every order that keeps the versions as registered and in a fixed sample of the other permutations;
        AEP_S1_ALL_ORDERS=1 runs every order (20,670 for the first 36).
        AEP_S1_FIXTURES names a file of scenarios that another implementation wrote from the same list (Dunia's
        implementation's test of this property writes one): they are run in every order, and with AEP_S1_STATES, the end states that
        implementation reached, the two sets of end states are compared. AEP_S1_REPORT names a file to write this
        run's end states to."""
        fixtures = os.environ.get("AEP_S1_FIXTURES")
        if fixtures:
            with open(fixtures, encoding="utf-8") as f:
                scenarios = json.load(f)["scenarios"]
        else:
            scenarios = s1_scenarios(now_ts() - 4000)
            self.assertEqual(len(scenarios), 46)
            self.assertEqual(len({sc["name"] for sc in scenarios}), 46)
        every = bool(fixtures) or os.environ.get("AEP_S1_ALL_ORDERS") == "1"
        if fixtures:
            report, failures, counts = s1_property(scenarios, every)
        else:
            report, failures, counts = s1_property(scenarios[:36], every)
            if every:
                self.assertEqual(counts, {"interleave": 1708, "permute": 20670, "once": 552, "answer": 158, "served": 33})
            more = s1_property(scenarios[36:], every)
            report.update(more[0])
            failures += more[1]
            counts = {way: counts[way] + more[2][way] for way in counts}
        if fixtures and os.environ.get("AEP_S1_STATES"):
            with open(os.environ["AEP_S1_STATES"], encoding="utf-8") as f:
                theirs = json.load(f)

            def plain(states: dict) -> dict:
                return {json.dumps(json.loads(s), sort_keys=True): n for s, n in states.items()}
            for name, ways in report.items():
                for way, states in ways.items():
                    if plain(states) != plain(theirs.get(name, {}).get(way, {})):
                        failures.append(f"{name} / {way}: this implementation ends with {plain(states)} and the other with "
                                        f"{plain(theirs.get(name, {}).get(way, {}))}")
        if os.environ.get("AEP_S1_REPORT"):
            with open(os.environ["AEP_S1_REPORT"], "w", encoding="utf-8") as f:
                json.dump({"orders": counts, "states": report}, f, indent=1)
        self.assertEqual(failures, [])
        self.assertEqual(counts["served"], len([s for s in scenarios if not s.get("noServed")]))

    def _scene(self):
        """A Gateway, the endpoint that names it, its clock, and a registered friend to write to and from."""
        g = Gateway("http://127.0.0.1:1", "one.agent", local_endpoints=True)
        ep = [{"kind": "relay", "gateway": g.id, "url": "http://127.0.0.1:1/v1"}]
        now = now_ts()
        fk = K(250)
        friend = actor_id(fk.pub)
        self.assertEqual(publish(g, fk, "sig-1", friend, make_card(fk, endpoints=ep, iat=now - 20), now - 20), "accepted")
        return g, ep, now, fk, friend

    def _claimed(self, g: Gateway, ep: list, now: int, seed: int):
        """An Agent with commitments in its first version, claimed by its second (an ordinary version), as a hosted
        agent is: its keys, its Owner's key, both IDs and the two versions, all registered at `g`."""
        k, nk, rk, ok = K(seed), K(seed + 1), K(seed + 2), K(seed + 3)
        A, O = actor_id(k.pub), actor_id(ok.pub, "person")
        self.assertEqual(publish(g, ok, "sig-1", O, make_card(ok, actor_type="person", iat=now - 280), now - 280), "accepted")
        v1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 250)
        self.assertEqual(publish(g, k, "sig-1", A, v1, now - 250), "accepted")
        grant = new_record(O, "delegation", {"scope": [f"represent:{O}"], "audience": ["*"]}, subject=A, ttl=30 * 86400, iat=now - 240)
        sign_record(grant, O, "sig-1", ok, signed_at=now - 240)
        self.assertEqual(publish(g, ok, "sig-1", O, grant, now - 240), "accepted")
        v2 = make_card(k, prev=v1, endpoints=ep, owner=O, iat=now - 200)
        self.assertEqual(publish(g, k, "sig-1", A, v2, now - 200, [v1]), "accepted")
        return k, nk, rk, ok, A, O, v1, v2

    def test_s1_the_owner_revokes_first(self):
        """§11.5, the theft that this change is about, with the Owner acting before the holder. The Owner's revocation
        dated at the theft is registered and served with the chain as it is held. The thief's version stays the
        current one and is void: its device and the copied key verify nothing, the holder's device, which that version
        does not list, is unauthorized, and nothing is delivered to the Agent. The copied key registers nothing more.
        The holder's rotation to the committed key replaces the thief's version, and the Agent is in force again."""
        g, ep, now, fk, friend = self._scene()
        k, nk, n2, rk, ok = K(211), K(212), K(213), K(214), K(215)
        A, O = actor_id(k.pub), actor_id(ok.pub, "person")
        self.assertEqual(publish(g, ok, "sig-1", O, make_card(ok, actor_type="person", iat=now - 280), now - 280), "accepted")
        v1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 250)
        self.assertEqual(publish(g, k, "sig-1", A, v1, now - 250), "accepted")
        grant = new_record(O, "delegation", {"scope": [f"represent:{O}"], "audience": ["*"]}, subject=A, ttl=30 * 86400, iat=now - 240)
        sign_record(grant, O, "sig-1", ok, signed_at=now - 240)
        self.assertEqual(publish(g, ok, "sig-1", O, grant, now - 240), "accepted")
        d0, del0, e0 = device(A, k, "sig-1", "dev-0", now - 200)
        self.assertEqual(publish(g, k, "sig-1", A, del0, now - 200), "accepted")
        v2 = make_card(k, prev=v1, endpoints=ep, owner=O, iat=now - 200, device_keys=[e0])
        self.assertEqual(publish(g, k, "sig-1", A, v2, now - 200, [v1]), "accepted")     # the holder's last version
        theft = now - 150
        d1, del1, e1 = device(A, k, "sig-1", "dev-1", now - 100)
        self.assertEqual(publish(g, k, "sig-1", A, del1, now - 100), "accepted")
        v3 = make_card(k, prev=v2, endpoints=ep, iat=now - 100, device_keys=[e1])
        self.assertEqual(publish(g, k, "sig-1", A, v3, now - 100, [v1, v2]), "accepted")  # the thief's version
        self.assertEqual([message(g, A, friend, d1, "dev-1"), message(g, friend, A, fk, "sig-1")], ["accepted", "accepted"])
        # the Owner revokes the Agent's key from the theft
        self.assertEqual(publish(g, ok, "sig-1", O, revocation(O, "sig-1", ok, key_ref(A, "sig-1"), theft)), "accepted")
        self.assertEqual(served_view(g, A), {"card": 3, "key_events": [1], "revocations": 1, "owner": O})
        self.assertEqual([c["v"] for c in g.chains[A]], [1, 2, 3])                        # nothing left the chain
        self.assertFalse(g.keys.in_force(A))
        self.assertEqual([message(g, A, friend, d1, "dev-1"), message(g, A, friend, k, "sig-1"), message(g, A, friend, d0, "dev-0"),
                          message(g, friend, A, fk, "sig-1")], ["key_revoked", "key_revoked", "unauthorized", "conflict"])
        self.assertEqual(key_answer(g.keys, A, "sig-1", theft - 10), "ok")               # what the key signed before stays
        # the copied key afterwards: a version; a version whose signature is dated before effective_at; a revocation
        late = make_card(k, prev=v3, endpoints=ep, iat=now_ts(), device_keys=[e1], policy={"visibility": "direct", "contact": "none"})
        back = make_card(k, prev=v3, endpoints=ep, iat=theft + 200, device_keys=[e1], policy={"visibility": "direct", "contact": "none"})
        resign(back, k, "sig-1", theft - 2)                                               # inside 300 s before its iat
        self.assertEqual([publish(g, k, "sig-1", A, late, None, [v1, v2, v3]), publish(g, k, "sig-1", A, back, None, [v1, v2, v3]),
                          publish(g, k, "sig-1", A, revocation(A, "sig-1", k, key_ref(A, "dev-0"), now - 3000))],
                         ["key_revoked", "key_revoked", "key_revoked"])
        # the holder's rotation stands on the holder's last version and replaces the thief's
        x3 = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v2, endpoints=ep, iat=now_ts(), device_keys=[e0])
        self.assertEqual(publish(g, nk, "sig-2", A, x3, None, [v1, v2]), "accepted")
        self.assertEqual(served_view(g, A), {"card": 3, "key_events": [1], "revocations": 1, "owner": O})
        self.assertEqual(card_digest(g.resolve_local(A)["card"]), card_digest(x3))
        self.assertTrue(g.keys.in_force(A))
        self.assertEqual([message(g, A, friend, d0, "dev-0"), message(g, friend, A, fk, "sig-1"), message(g, A, friend, d1, "dev-1")],
                         ["accepted", "accepted", "unauthorized"])

    def test_s1_the_current_key_does_not_drop_the_owner(self):
        """§4.1, Appendix F.3 I10, F.5: a version that takes the place of held versions, and is neither the rotation to
        the committed key nor a recovery version, names the Owner the latest of them names. A hosted agent is claimed
        by an ordinary version, so a version numbered ahead of the claim chains across the gap to the key event
        below it, which names no Owner, and the claim step told again at the same v is a verified successor of that
        key event as well."""
        g, ep, now, fk, friend = self._scene()
        k, nk, rk, ok, A, O, v1, v2 = self._claimed(g, ep, now, 216)

        def copy_of_step_2(smaller: bool, **more) -> dict:
            """Step 2 told again: the same v, the same keys, other content, with a content digest below or above v2's.
            Copies are made until one has such a digest: how many it takes depends on where v2's digest lies."""
            for i in itertools.count(100):
                c = make_card(k, prev=v1, endpoints=ep, iat=now - 50, policy={"visibility": "direct", "contact": "open", "rate_limit": i}, **more)
                if (digest_bytes(c) < digest_bytes(v2)) == smaller:
                    return c
        # numbered ahead, without the Owner
        ahead = renumbered(make_card(k, prev=v1, endpoints=ep, iat=now - 50), 7, k, "sig-1")
        self.assertEqual(publish(g, k, "sig-1", A, ahead, None, [v1]), "unauthorized")
        # the same step again without the Owner: refused where F.5 would keep it (the smaller digest), ignored otherwise
        self.assertEqual(publish(g, k, "sig-1", A, copy_of_step_2(True), None, [v1]), "unauthorized")
        self.assertEqual(publish(g, k, "sig-1", A, copy_of_step_2(False), None, [v1]), "conflict")
        # and with an Owner of the copied key's own making, whose grant the Gateway holds
        qk = K(220)
        Q = actor_id(qk.pub, "person")
        self.assertEqual(publish(g, qk, "sig-1", Q, make_card(qk, actor_type="person", iat=now - 60), now - 60), "accepted")
        qgrant = new_record(Q, "delegation", {"scope": [f"represent:{Q}"], "audience": ["*"]}, subject=A, ttl=30 * 86400, iat=now - 55)
        sign_record(qgrant, Q, "sig-1", qk, signed_at=now - 55)
        self.assertEqual(publish(g, qk, "sig-1", Q, qgrant, now - 55), "accepted")
        self.assertEqual(publish(g, k, "sig-1", A, copy_of_step_2(False, owner=Q), None, [v1]), "conflict")     # it verifies, and is not the copy kept
        self.assertEqual(publish(g, k, "sig-1", A, copy_of_step_2(True, owner=Q), None, [v1]), "unauthorized")
        self.assertEqual(served_view(g, A), {"card": 2, "key_events": [1], "revocations": 0, "owner": O})
        self.assertEqual(card_digest(g.resolve_local(A)["card"]), card_digest(v2))
        # so the Owner's revocation is still the Owner's to make
        self.assertEqual(publish(g, ok, "sig-1", O, revocation(O, "sig-1", ok, key_ref(A, "sig-1"), now - 100)), "accepted")
        self.assertEqual(message(g, A, friend, k, "sig-1"), "key_revoked")

        # the same holds for a rotation told twice; a copy that adds an Owner where the held copy names none is taken;
        # the rotation to the committed key over the key event below the claim may name none (§4.1)
        T = now - 4000
        p, n, n2, r, o = K(221), K(222), K(223), K(224), K(225)
        O2 = actor_id(o.pub, "person")
        o1 = make_card(o, actor_type="person", iat=T - 100)
        a1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)

        def directory(*chain) -> Gateway:
            d = Gateway("http://127.0.0.1:1", "x.agent")
            d.learn_chain([o1])
            d.learn_chain(copy.deepcopy(list(chain)))
            return d

        def other(make, than: dict, smaller: bool) -> dict:
            """Another copy of the step `than` made, with a content digest below or above its digest."""
            for i in itertools.count(1):
                c = make({"visibility": "direct", "contact": "open", "rate_limit": i})
                if (digest_bytes(c) < digest_bytes(than)) == smaller:
                    return c
        x2 = make_card(n, kid="sig-2", next_key_hash=H(n2), prev=a1, iat=T + 100, owner=O2)
        bare = other(lambda policy: make_card(n, kid="sig-2", next_key_hash=H(n2), prev=a1, iat=T + 150, policy=policy), x2, True)
        d = directory(a1, x2)
        self.assertEqual(told(lambda: d.learn_chain([a1, bare])), "unauthorized")
        self.assertEqual((card_digest(d.resolve_local(a1["issuer"])["card"]), d.keys.owner(a1["issuer"])), (card_digest(x2), O2))
        a2 = make_card(p, prev=a1, iat=T + 100)
        claim = other(lambda policy: make_card(p, prev=a1, iat=T + 150, owner=O2, policy=policy), a2, True)
        e = directory(a1, a2)
        self.assertEqual(card_digest(e.learn_chain([a1, claim])), card_digest(claim))
        self.assertEqual(e.keys.owner(a1["issuer"]), O2)
        c2 = make_card(p, prev=a1, iat=T + 100, owner=O2)
        f = directory(a1, c2)
        rot = make_card(n, kid="sig-2", next_key_hash=H(n2), prev=a1, iat=T + 300)
        self.assertEqual(card_digest(f.learn_chain([a1, rot])), card_digest(rot))
        self.assertEqual((f.keys.owner(a1["issuer"]), [c["v"] for c in f.chains[a1["issuer"]]]), (None, [1, 2]))

    def test_s1_no_key_is_revoked_before_a_version_lists_it(self):
        """§9.1, §11.5: a Gateway registers a key revocation only for a kid that a version it holds for that Actor
        lists. A revocation names a key by its kid, and an Owner's names whatever key the kid names, so one that was
        registered before the key is listed would name the key of the holder's remedy. A new key therefore takes a kid
        that is made with it: a kid that can be known in advance can be listed as a dummy entry by whoever holds the
        current key, and revoked."""
        g, ep, now, fk, friend = self._scene()
        k, nk, rk, ok, A, O, v1, v2 = self._claimed(g, ep, now, 226)
        # the Owner's key, or a copy of it, revokes in advance the kid the Agent's next key will take
        ahead = revocation(O, "sig-1", ok, key_ref(A, "next-1"), now - 4000)
        self.assertEqual(publish(g, ok, "sig-1", O, ahead), "invalid_request")
        self.assertEqual(publish(g, k, "sig-1", A, revocation(A, "sig-1", k, key_ref(A, "dev-a"), now - 4000)), "invalid_request")
        self.assertEqual((len(g.keys.revocations), served_view(g, A)["revocations"]), (0, 0))      # nothing is held
        # a revocation of a Record names no key and is registered as before (§11.5)
        self.assertEqual(publish(g, k, "sig-1", A, revocation(A, "sig-1", k, f"{A}/01JC7R0000000000000000RX01", now)), "accepted")
        # once a version lists the kid, the same revocation of it is registered
        dk, ddel, de = device(A, k, "sig-1", "dev-a", now_ts())
        self.assertEqual(publish(g, k, "sig-1", A, ddel), "accepted")
        v3 = make_card(k, prev=v2, endpoints=ep, iat=now_ts(), device_keys=[de])
        self.assertEqual(publish(g, k, "sig-1", A, v3, None, [v1, v2]), "accepted")
        self.assertEqual(publish(g, ok, "sig-1", O, revocation(O, "sig-1", ok, key_ref(A, "dev-a"), now - 4000)), "accepted")
        self.assertEqual(key_answer(g.keys, A, "dev-a", None), "key_revoked")

        # A kid known in advance. An agent that is not claimed; the copied key claims it for an Owner of its own
        # making and lists a dummy device under the kid the next key is expected to take; that Owner revokes the kid
        g, ep, now, fk, friend = self._scene()
        b, bn, bn2, br, qk, dummy = K(231), K(232), K(233), K(234), K(235), K(236)
        B, Q = actor_id(b.pub), actor_id(qk.pub, "person")
        b1 = make_card(b, next_key_hash=H(bn), recovery_key_hash=H(br), endpoints=ep, iat=now - 250)
        self.assertEqual(publish(g, b, "sig-1", B, b1, now - 250), "accepted")
        self.assertEqual(publish(g, qk, "sig-1", Q, make_card(qk, actor_type="person", iat=now - 200), now - 200), "accepted")
        qgrant = new_record(Q, "delegation", {"scope": [f"represent:{Q}"], "audience": ["*"]}, subject=B, ttl=30 * 86400, iat=now - 190)
        sign_record(qgrant, Q, "sig-1", qk, signed_at=now - 190)
        self.assertEqual(publish(g, qk, "sig-1", Q, qgrant, now - 190), "accepted")
        entry = {"kid": "agent-next", "pub": canon.b64u(dummy.pub), "delegation": f"{B}/01JC7D0000000000000000DX01@1"}
        b2 = make_card(b, prev=b1, endpoints=ep, owner=Q, iat=now - 150, device_keys=[entry])
        self.assertEqual(publish(g, b, "sig-1", B, b2, now - 150, [b1]), "accepted")
        self.assertEqual(publish(g, qk, "sig-1", Q, revocation(Q, "sig-1", qk, key_ref(B, "agent-next"), now - 4000)), "accepted")
        # the holder's rotation to the committed key, listed under that kid, is refused; listed under a kid made now
        # it is registered, replaces the claim, and that Owner is gone with its revocation
        known = make_card(bn, kid="agent-next", next_key_hash=H(bn2), prev=b1, endpoints=ep, iat=now_ts())
        self.assertEqual(publish(g, bn, "agent-next", B, known, None, [b1]), "key_revoked")
        made_now = make_card(bn, kid="next-7f3a91c2", next_key_hash=H(bn2), prev=b1, endpoints=ep, iat=now_ts())
        self.assertEqual(publish(g, bn, "next-7f3a91c2", B, made_now, None, [b1]), "accepted")
        self.assertEqual(served_view(g, B), {"card": 2, "key_events": [1], "revocations": 0, "owner": None})
        self.assertTrue(g.keys.in_force(B))
        self.assertEqual(message(g, B, friend, bn, "next-7f3a91c2"), "accepted")

        # the same dummy, revoked by the copied key itself, does not reach the rotation: no key revokes its successor
        g, ep, now, fk, friend = self._scene()
        c, cn, cn2, cr, dummy = K(237), K(238), K(239), K(240), K(241)
        C = actor_id(c.pub)
        c1 = make_card(c, next_key_hash=H(cn), recovery_key_hash=H(cr), endpoints=ep, iat=now - 250)
        self.assertEqual(publish(g, c, "sig-1", C, c1, now - 250), "accepted")
        entry = {"kid": "agent-next", "pub": canon.b64u(dummy.pub), "delegation": f"{C}/01JC7D0000000000000000DX02@1"}
        c2 = make_card(c, prev=c1, endpoints=ep, iat=now - 150, device_keys=[entry])
        self.assertEqual(publish(g, c, "sig-1", C, c2, now - 150, [c1]), "accepted")
        self.assertEqual(publish(g, c, "sig-1", C, revocation(C, "sig-1", c, key_ref(C, "agent-next"), now - 4000)), "accepted")
        rotation = make_card(cn, kid="agent-next", next_key_hash=H(cn2), prev=c1, endpoints=ep, iat=now_ts())
        self.assertEqual(publish(g, cn, "agent-next", C, rotation, None, [c1]), "accepted")
        self.assertEqual((g.keys.in_force(C), message(g, C, friend, cn, "agent-next")), (True, "accepted"))

        # a kid that only a version of a recorded fork lists is listed by a version the Gateway holds
        g, ep, now, fk, friend = self._scene()
        f, fn, fn2, fr, fr2, ok, fd = (K(i) for i in range(100, 107))
        F, O = actor_id(f.pub), actor_id(ok.pub, "person")
        self.assertEqual(publish(g, ok, "sig-1", O, make_card(ok, actor_type="person", iat=now - 280), now - 280), "accepted")
        grant = new_record(O, "delegation", {"scope": [f"represent:{O}"], "audience": ["*"]}, subject=F, ttl=30 * 86400, iat=now - 270)
        sign_record(grant, O, "sig-1", ok, signed_at=now - 270)
        self.assertEqual(publish(g, ok, "sig-1", O, grant, now - 270), "accepted")
        f1 = make_card(f, endpoints=ep, owner=O, iat=now - 250)
        self.assertEqual(publish(g, f, "sig-1", F, f1, now - 250), "accepted")
        entry = {"kid": "dev-f", "pub": canon.b64u(fd.pub), "delegation": f"{F}/01JC7D0000000000000000DX04@1"}
        f2a = make_card(f, prev=f1, endpoints=ep, next_key_hash=H(fn), recovery_key_hash=H(fr), iat=now - 200, device_keys=[entry])
        f2b = make_card(f, prev=f1, endpoints=ep, next_key_hash=H(fn2), recovery_key_hash=H(fr2), iat=now - 150)
        self.assertEqual([publish(g, f, "sig-1", F, f2a, now - 200, [f1]), publish(g, f, "sig-1", F, f2b, now - 150, [f1])], ["accepted", "conflict"])
        self.assertEqual((g.forks.get(F), [c["v"] for c in g.chains[F]]), (2, [1]))
        self.assertEqual([publish(g, ok, "sig-1", O, revocation(O, "sig-1", ok, key_ref(F, kid), now - 100)) for kid in ("dev-f", "dev-g")],
                         ["accepted", "invalid_request"])

    def test_s1_a_revoked_committed_key_does_not_remove_the_owner(self):
        """§9.1: a Gateway judges a version's signing key as the chain stands before the version is taken. An Agent
        whose holder rotated to the committed key; that key is copied, and the Owner revokes it. The copy then tells
        the rotation again over the key event below the claim, without the Owner, which F.5 would let replace the
        claim and what follows it. Judged once it were taken, that version would be in force and the Owner gone, and
        with the Owner its revocations. It is refused with key_revoked, the Owner stays, the key stays revoked."""
        g, ep, now, fk, friend = self._scene()
        k, nk, rk, ok, A, O, v1, v2 = self._claimed(g, ep, now, 242)
        n2, n3 = K(246), K(247)
        x3 = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v2, endpoints=ep, iat=now - 100)       # the holder's rotation
        self.assertEqual(publish(g, nk, "sig-2", A, x3, now - 100, [v1, v2]), "accepted")
        self.assertEqual(publish(g, ok, "sig-1", O, revocation(O, "sig-1", ok, key_ref(A, "sig-2"), now - 50)), "accepted")
        again = make_card(nk, kid="sig-2", next_key_hash=H(n3), prev=v1, endpoints=ep, iat=now_ts())      # v 2, over v1, no Owner
        self.assertEqual((again["v"], "owner" in again["body"]), (2, False))
        self.assertTrue(g.keys.signer_revoked(again, now_ts()))
        self.assertEqual(publish(g, nk, "sig-2", A, again, None, [v1]), "key_revoked")
        self.assertEqual(served_view(g, A), {"card": 3, "key_events": [1], "revocations": 1, "owner": O})
        self.assertEqual(message(g, A, friend, nk, "sig-2"), "key_revoked")
        self.assertEqual(key_answer(g.keys, A, "sig-2", now - 60), "ok")         # before effective_at the key verifies
        # what taking it would do, on a Directory that is handed it and registers nothing: the Owner is gone, its
        # revocation no longer counts, and the copied key is the key of a version in force
        h = Gateway("http://127.0.0.1:1", "x.agent")
        for chain in ([g.chains[O][0]], [v1, v2, x3]):
            h.learn_chain(copy.deepcopy(chain))
        self.assertTrue(h._learn_revocation(copy.deepcopy(g.keys.revocations[0])))
        self.assertEqual(key_answer(h.keys, A, "sig-2", now_ts()), "key_revoked")
        self.assertEqual(card_digest(h.learn_chain([copy.deepcopy(v1), copy.deepcopy(again)])), card_digest(again))
        self.assertEqual((h.keys.owner(A), h.keys.in_force(A), key_answer(h.keys, A, "sig-2", now_ts())), (None, True, "ok"))

    def test_s1_a_gateway_registers_no_version_of_a_revoked_key(self):
        """§9.1: a Gateway registers a version when it is made, and refuses one signed by a key that is revoked at
        that signature's date or at its own clock, whatever date the signature states. A signature may be dated up to
        300 s before the version's iat, so whoever holds a revoked key can date a version before effective_at. Here
        the Envelope that publishes it is signed by a device of the Actor that is not revoked, so the only key in
        question is the one that signed the version. A version that the Gateway holds already is told again and changes
        nothing."""
        g, ep, now, fk, friend = self._scene()
        k, nk, rk = K(108), K(109), K(110)
        A = actor_id(k.pub)
        v1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 250)
        self.assertEqual(publish(g, k, "sig-1", A, v1, now - 250), "accepted")
        dk, dele, entry = device(A, k, "sig-1", "dev-0", now - 200)
        self.assertEqual(publish(g, k, "sig-1", A, dele, now - 200), "accepted")
        v2 = make_card(k, prev=v1, endpoints=ep, iat=now - 200, device_keys=[entry])
        self.assertEqual(publish(g, k, "sig-1", A, v2, now - 200, [v1]), "accepted")
        self.assertEqual(publish(g, k, "sig-1", A, revocation(A, "sig-1", k, key_ref(A, "sig-1"), now - 50)), "accepted")
        self.assertEqual((g.keys.in_force(A), key_answer(g.keys, A, "dev-0", None)), (True, "ok"))
        v3 = make_card(k, prev=v2, endpoints=ep, iat=now, device_keys=[entry], policy={"visibility": "direct", "contact": "none"})
        resign(v3, k, "sig-1", now - 52)                                  # two seconds before effective_at
        self.assertEqual(publish(g, dk, "dev-0", A, v3, None, [v1, v2]), "key_revoked")
        self.assertEqual(([c["v"] for c in g.chains[A]], message(g, friend, A, fk, "sig-1")), ([1, 2], "accepted"))
        self.assertEqual(publish(g, dk, "dev-0", A, v2, None, [v1]), "accepted")       # held already: told again
        self.assertEqual([c["v"] for c in g.chains[A]], [1, 2])

    def test_s1_a_revocation_is_registered_by_a_key_in_force(self):
        """§9.1, §11.5: a Gateway registers a revocation that a primary key of its issuer signed which is in force and
        not revoked, at its clock and at the date the signature states. The date of that signature is not bounded
        otherwise: one signed long ago is registered. A key that a rotation retired, a device key and a key that is
        revoked by now register nothing, whoever forwards the Record. One that the Gateway holds is told again and
        changes nothing, at any age."""
        g, ep, now, fk, friend = self._scene()
        T = now - 4000
        k, nk, n2, rk = K(226), K(227), K(228), K(229)
        A = actor_id(k.pub)
        v1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=T)
        g.learn_chain([v1])                              # a version that this Gateway has held for more than an hour
        old = revocation(A, "sig-1", k, key_ref(A, "sig-1"), now + 4000, T + 10)       # signed 3,990 s ago, in effect later
        self.assertEqual(publish(g, k, "sig-1", A, old), "accepted")
        self.assertEqual(publish(g, k, "sig-1", A, revocation(A, "sig-1", k, key_ref(A, "sig-1"), now + 4100, T - 1000)), "unauthorized")   # before v1
        # as on every Record that an Envelope carries, a signature dated more than 300 s after the Envelope is refused (§5)
        self.assertEqual(publish(g, k, "sig-1", A, revocation(A, "sig-1", k, key_ref(A, "sig-1"), now + 4200, now + 400)), "unauthorized")
        self.assertEqual(publish(g, fk, "sig-1", friend, old), "accepted")              # told again by another Actor
        self.assertEqual(len(g.keys.revocations), 1)
        dk, ddel, de = device(A, k, "sig-1", "dev-0", T + 100)
        g._learn_delegations([ddel])
        v2 = make_card(k, prev=v1, endpoints=ep, iat=T + 100, device_keys=[de])
        g.learn_chain([v2])
        self.assertEqual(publish(g, dk, "dev-0", A, revocation(A, "dev-0", dk, key_ref(A, "sig-1"), now - 100)), "unauthorized")
        self.assertEqual(publish(g, fk, "sig-1", friend, revocation(A, "dev-0", dk, key_ref(A, "sig-1"), now - 100)), "unauthorized")
        # after a rotation: the retired key registers nothing, whatever date its signature states
        x3 = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v2, endpoints=ep, iat=T + 2000, device_keys=[de])
        g.learn_chain([x3])
        retired = revocation(A, "sig-1", k, key_ref(A, "dev-0"), T + 500, T + 1000)     # dated before the rotation
        self.assertEqual(publish(g, fk, "sig-1", friend, retired), "unauthorized")
        both = sign_record(copy.deepcopy(retired), A, "sig-2", nk, signed_at=T + 3000)  # that entry and the new key's
        self.assertEqual(publish(g, nk, "sig-2", A, both), "accepted")
        held = next(r for r in g.keys.revocations if r["id"] == retired["id"])
        self.assertEqual([(s["kid"], s["signed_at"]) for s in held["sigs"]], [("sig-2", rfc3339(T + 3000))])
        self.assertEqual(key_answer(g.keys, A, "dev-0", T + 600), "key_revoked")
        # the current key revokes itself; afterwards it registers nothing, sent by itself or forwarded
        own = revocation(A, "sig-2", nk, key_ref(A, "sig-2"), now_ts())
        self.assertEqual(publish(g, nk, "sig-2", A, own), "accepted")
        more = revocation(A, "sig-2", nk, key_ref(A, "sig-1"), T + 50)
        self.assertEqual([publish(g, nk, "sig-2", A, more), publish(g, fk, "sig-1", friend, more)], ["key_revoked", "key_revoked"])
        # what is held is told again, by whoever sends it
        before = len(g.keys.revocations)
        self.assertEqual([publish(g, fk, "sig-1", friend, r) for r in (own, old, both)], ["accepted"] * 3)
        self.assertEqual((len(g.keys.revocations), served_view(g, A)["revocations"]), (before, 3))

    def test_s1_a_kid_names_one_key_through_all_versions(self):
        """§4.3, Appendix F.2: an entry of keys[] under a kid that an earlier version of the chain listed is the same
        key and the same kind of key. A revocation names a key as <actor id>#<kid> and a signature names its key by
        kid, so a device entry under the kid of a replaced primary key would hide the key that signed a revocation,
        and the revocation would stop counting: a Card version would take a revocation back."""
        g, ep, now, fk, friend = self._scene()
        k, nk, n2, rk, dk = K(201), K(202), K(203), K(204), K(205)
        A = actor_id(k.pub)
        v1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 290)
        self.assertEqual(publish(g, k, "sig-1", A, v1, now - 290), "accepted")
        self.assertEqual(publish(g, k, "sig-1", A, revocation(A, "sig-1", k, key_ref(A, "sig-1"), now - 280, now - 5)), "accepted")
        x2 = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v1, endpoints=ep, iat=now - 100)
        self.assertEqual(publish(g, nk, "sig-2", A, x2, now - 100, [v1]), "accepted")
        self.assertEqual(key_answer(g.keys, A, "sig-1", now - 200), "key_revoked")
        d = new_record(A, "delegation", {"scope": [f"represent:{A}"], "key_kid": "sig-1"}, subject=A, iat=now_ts(), ttl=None)
        sign_record(d, A, "sig-2", nk)
        self.assertEqual(publish(g, nk, "sig-2", A, d), "accepted")
        entry = {"kid": "sig-1", "pub": canon.b64u(dk.pub), "delegation": f"{A}/{d['id']}@1", "valid_from": rfc3339(now - 50)}
        x3 = make_card(nk, kid="sig-2", prev=x2, endpoints=ep, iat=now_ts(), device_keys=[entry])
        self.assertEqual(publish(g, nk, "sig-2", A, x3, None, [v1, x2]), "unauthorized")
        self.assertEqual(served_view(g, A), {"card": 2, "key_events": [1], "revocations": 1, "owner": None})
        self.assertEqual(key_answer(g.keys, A, "sig-1", now - 200), "key_revoked")       # the revocation still counts
        # for every entry: a device enrolled again, an encryption key replaced, a recovery key, each under a kid in use
        T = now - 4000
        p, n, n2, r, r2, r3, q, q2 = (K(i) for i in range(206, 214))
        e1, e2, d1, d2 = EncKey.from_seed(bytes([214] * 32)), EncKey.from_seed(bytes([215] * 32)), K(216), K(217)
        a1 = make_card(p, enc=e1, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        B = a1["issuer"]

        def dev_entry(key: SigningKey, kid: str, at: int) -> dict:
            return {"kid": kid, "pub": canon.b64u(key.pub), "delegation": f"{B}/01JC7D0000000000000000DX03@1", "valid_from": rfc3339(at)}
        a2 = make_card(p, enc=e1, prev=a1, iat=T + 100, device_keys=[dev_entry(d1, "dev-1", T + 100)])
        self.assertEqual(verify_card_chain([a1, a2], now=now)["v"], 2)
        for name, bad, good in (
                ("a device", make_card(p, enc=e1, prev=a2, iat=T + 200, device_keys=[dev_entry(d2, "dev-1", T + 100)]),
                 make_card(p, enc=e1, prev=a2, iat=T + 200, device_keys=[dev_entry(d1, "dev-1", T + 100), dev_entry(d2, "dev-2", T + 200)])),
                ("an encryption key", make_card(p, enc=e2, prev=a2, iat=T + 200, device_keys=[dev_entry(d1, "dev-1", T + 100)]),
                 make_card(p, enc=e2, enc_kid="enc-2", prev=a2, iat=T + 200, device_keys=[dev_entry(d1, "dev-1", T + 100)])),
                ("a recovery key under the kid of the encryption key", make_card(q, kid="sig-9", next_key_hash=H(n2), recovery_key_hash=H(r2), prev=a1, iat=T + 300, recovery=(r, "enc-1")),
                 make_card(q, kid="sig-9", next_key_hash=H(n2), recovery_key_hash=H(r2), prev=a1, iat=T + 300, recovery=(r, "recovery-1")))):
            with self.subTest(name):
                chain = [a1, a2, bad] if bad["v"] == 3 else [a1, bad]
                with self.assertRaises(RecordError) as cm:
                    verify_card_chain(copy.deepcopy(chain), now=now)
                self.assertEqual(cm.exception.code, "unauthorized")
                self.assertIn("a kid names one key", cm.exception.detail)
                verify_card_chain(copy.deepcopy([a1, a2, good] if good["v"] == 3 else [a1, good]), now=now)
        with self.subTest("the check looks a kid up, so its work for one entry does not grow with the keys below it"):
            asked = [0]

            class Entry(dict):
                def get(self, name, default=None):
                    asked[0] += name == "kid"
                    return super().get(name, default)
            enc = next(e for e in a1["body"]["keys"] if e["purpose"] == "enc")
            wide = make_card(p, iat=T)
            wide["body"]["keys"] += [dict(enc, kid=f"enc-{i}", pub=canon.b64u(sha256(b"%d" % i))) for i in range(200)]
            resign(wide, p, "sig-1", T)
            again = copy.deepcopy(wide)
            again["v"], again["body"]["prev"] = 2, card_digest(wide)
            resign(again, p, "sig-1", T)
            for c in (wide, again):
                c["body"]["keys"] = [Entry(e) for e in c["body"]["keys"]]
            self.assertEqual(verify_card_chain([wide, again], now=now)["v"], 2)
            self.assertLessEqual(asked[0] / (2 * len(wide["body"]["keys"])), 16)     # counted, not timed: how often an entry is asked its kid
        # a second recovery key under the kid of the first; under a kid of its own it verifies
        rec = make_card(q, kid="sig-9", next_key_hash=H(n2), recovery_key_hash=H(r2), prev=a1, iat=T + 300, recovery=(r, "recovery-1"))
        for kid, fine in (("recovery-1", False), ("recovery-2", True)):
            again = make_card(q2, kid="sig-10", next_key_hash=H(n), recovery_key_hash=H(r3), prev=rec, iat=T + 400, recovery=(r2, kid))
            self.assertEqual(told(lambda: verify_card_chain(copy.deepcopy([a1, rec, again]), now=now)["v"]), 3 if fine else "unauthorized")

    def test_s1_a_device_key_signs_no_delegation_and_no_revocation(self):
        """§11.1, §11.5: a revocation, and a delegation that scopes a device key, are signed by a primary key of their
        issuer, as a Card version is. A stolen device can neither enroll another device by signing its delegation nor
        retire the key that listed it. The device that such a delegation would scope is judged by its listing: it
        verifies while the version that lists it is not void."""
        g, ep, now, fk, friend = self._scene()
        k, nk, rk = K(181), K(182), K(183)
        A = actor_id(k.pub)
        v1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 250)
        self.assertEqual(publish(g, k, "sig-1", A, v1, now - 250), "accepted")
        da, dela, ea = device(A, k, "sig-1", "dev-a", now - 200)
        self.assertEqual(publish(g, k, "sig-1", A, dela, now - 200), "accepted")
        v2 = make_card(k, prev=v1, endpoints=ep, iat=now - 200, device_keys=[ea])
        self.assertEqual(publish(g, k, "sig-1", A, v2, now - 200, [v1]), "accepted")
        # dev-a signs the delegation of a second device
        db, delb, eb = device(A, da, "dev-a", "dev-b", now_ts())
        self.assertEqual(publish(g, da, "dev-a", A, delb), "unauthorized")
        self.assertNotIn(f"{A}/{delb['id']}@1", g.keys.delegations)
        g._learn_delegations([copy.deepcopy(delb)])                    # nor is it taken from another Directory's answer
        self.assertNotIn(f"{A}/{delb['id']}@1", g.keys.delegations)
        self.assertEqual(len(g.resolve_local(A)["delegations"]), 1)
        v3 = make_card(k, prev=v2, endpoints=ep, iat=now_ts(), device_keys=[ea, eb])
        self.assertEqual(publish(g, k, "sig-1", A, v3, None, [v1, v2]), "accepted")
        self.assertEqual(message(g, A, friend, db, "dev-b"), "unauthorized")
        # a revocation signed by a device key, sent by the device and forwarded, and as another Directory serves it
        by_device = revocation(A, "dev-a", da, key_ref(A, "sig-1"), now - 100)
        self.assertEqual([publish(g, da, "dev-a", A, by_device), publish(g, fk, "sig-1", friend, by_device)], ["unauthorized", "unauthorized"])
        self.assertFalse(g._learn_revocation(copy.deepcopy(by_device)))
        self.assertEqual((len(g.keys.revocations), message(g, A, friend, k, "sig-1")), (0, "accepted"))

    def test_s1_a_revocation_dated_before_the_first_version_counts_for_nothing(self):
        """§11.5: before an Actor's first version none of its keys was in force, so a signature dated more than 300 s
        before that version's iat verifies under no key. That holds for the issuer's signature on a revocation that
        another Directory serves as for any Record: apart from this bound the date of that signature plays no part
        in whether a revocation counts."""
        g, ep, now, fk, friend = self._scene()
        T = now - 4000
        k, nk, rk = K(184), K(185), K(186)
        A = actor_id(k.pub)
        g.learn_chain([make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=T)])
        early = revocation(A, "sig-1", k, key_ref(A, "sig-1"), T + 50, T - 1000)
        self.assertFalse(g._learn_revocation(copy.deepcopy(early)))
        self.assertEqual((len(g.keys.revocations), len(g.resolve_local(A)["revocations"]), key_answer(g.keys, A, "sig-1", T + 100)), (0, 0, "ok"))
        self.assertEqual(publish(g, fk, "sig-1", friend, early), "unauthorized")
        # held by a Directory that took it unverified, it counts for nothing all the same
        g.keys.apply_revocation(copy.deepcopy(early))
        self.assertEqual((len(g.keys.judged(A)["counting"]), key_answer(g.keys, A, "sig-1", T + 100)), (0, "ok"))
        # inside the 300 s that a verifier allows before the first version, the same revocation counts
        inside = revocation(A, "sig-1", k, key_ref(A, "sig-1"), T + 50, T - 300)
        self.assertTrue(g._learn_revocation(copy.deepcopy(inside)))
        self.assertEqual((len(g.keys.judged(A)["counting"]), key_answer(g.keys, A, "sig-1", T + 100)), (1, "key_revoked"))

    def test_s1_what_one_revocation_by_the_copied_key_ends(self):
        """§11.5, "What a revocation by the copied key ends": with one revocation of its own kid, dated back as far as
        it likes, whoever holds a copy of the primary key takes the Actor out of force and ends every device that was
        enrolled from that moment on, for what the device signed before the revocation as well as after. The holder's
        rotation brings the Actor back into force. It does not bring the device back, and neither does the new key's
        revocation of the old one from the theft: no revocation takes a revocation back."""
        g = Gateway("http://127.0.0.1:1", "x.agent")
        T = now_ts() - 4000
        p, n, n2, r, dv = K(187), K(188), K(189), K(190), K(191)
        A = actor_id(p.pub)
        a1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        _, dele, entry = device(A, p, "sig-1", "dev-0", T + 100, key=dv, valid_from=rfc3339(T + 100))
        a2 = make_card(p, prev=a1, iat=T + 100, device_keys=[entry])
        g.learn_chain([a1, a2])
        g._learn_delegations([copy.deepcopy(dele)])
        self.assertEqual((key_answer(g.keys, A, "dev-0", T + 150), g.keys.in_force(A)), ("ok", True))
        # the theft is at T + 200; the copy revokes the key from before the first version
        self.assertTrue(g._learn_revocation(revocation(A, "sig-1", p, key_ref(A, "sig-1"), T - 1, T + 250)))
        self.assertEqual((key_answer(g.keys, A, "dev-0", T + 150), g.keys.in_force(A)), ("key_revoked", False))
        # the holder's remedy, in its order: the rotation that carries the device on, then the new key's revocation
        x3 = make_card(n, kid="sig-2", next_key_hash=H(n2), prev=a2, iat=T + 300, device_keys=[entry])
        g.learn_chain([x3])
        self.assertTrue(g._learn_revocation(revocation(A, "sig-2", n, key_ref(A, "sig-1"), T + 200, T + 320)))
        self.assertEqual((g.keys.in_force(A), len(g.resolve_local(A)["revocations"])), (True, 2))
        self.assertEqual([key_answer(g.keys, A, "dev-0", at) for at in (T + 150, T + 350, now_ts())], ["key_revoked"] * 3)
        self.assertEqual((key_answer(g.keys, A, "sig-1", T + 50), key_answer(g.keys, A, "sig-2", T + 350)), ("key_revoked", "ok"))
        # a further version that names a new delegation, signed by the new key, for the same entry does not bring back
        # what the device signed before it
        again = new_record(A, "delegation", {"scope": [f"represent:{A}"], "key_kid": "dev-0"}, subject=A, iat=T + 400, ttl=None)
        sign_record(again, A, "sig-2", n, signed_at=T + 400)
        x4 = make_card(n, kid="sig-2", prev=x3, iat=T + 400, device_keys=[dict(entry, delegation=f"{A}/{again['id']}@1")])
        g.learn_chain([x4])
        g._learn_delegations([copy.deepcopy(again)])
        self.assertEqual([key_answer(g.keys, A, "dev-0", at) for at in (T + 150, T + 350)], ["key_revoked"] * 2)
        # a second delegation under a device's reference whose subject is another Actor is held beside the first, and
        # the key stops verifying (§11.5, key lookup, step 5); it is no grant to that Actor
        g, q, B = Gateway("http://127.0.0.1:1", "x.agent"), K(192), actor_id(K(193).pub)
        Q, q1 = actor_id(q.pub), make_card(q, iat=T)
        _, dele, entry = device(Q, q, "sig-1", "dev-0", T + 100)
        g.learn_chain([q1, make_card(q, prev=q1, iat=T + 100, device_keys=[entry])])
        g._learn_delegations([copy.deepcopy(dele)])
        self.assertEqual(key_answer(g.keys, Q, "dev-0", T + 150), "ok")
        g._learn_delegations([sign_record(dict({k: v for k, v in dele.items() if k != "sigs"}, subject=B), Q, "sig-1", q, signed_at=T + 100)])
        self.assertEqual((key_answer(g.keys, Q, "dev-0", T + 150), g.delegations.get(B)), ("unauthorized", None))

    def test_s1_a_recovery_ends_the_standing_of_what_it_discards(self):
        """§11.5: what ends the standing of a revocation is a change of the chain. A recovery version discards the
        versions above its base, and a revocation that a key of a discarded version signed no longer counts; neither
        does a former Owner's when the recovery version names another Owner or none; nor an Owner's when the Owner
        recovers its own chain over a key event below the key that signed it. What they revoked verifies again, and
        nothing is served that a newcomer could not verify. Whoever recovers issues those revocations again with the
        recovered key. The Gateway's feed of revocations keeps its positions through such a discard (§10.4)."""
        T = now_ts() - 4000

        def directory(*chains) -> Gateway:
            d = Gateway("http://127.0.0.1:1", "x.agent")
            for chain in chains:
                d.learn_chain(copy.deepcopy(list(chain)))
            return d

        def state(d: Gateway, actor: str, at: int) -> tuple:
            return key_answer(d.keys, actor, "sig-1", at), len(d.keys.judged(actor)["counting"]), len(d.resolve_local(actor)["revocations"])
        p, n, n2, r, r2, q, qn = (K(i) for i in range(192, 199))
        A = actor_id(p.pub)
        a1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        with self.subTest("the Actor's own recovery over a key event below the key that signed the revocation"):
            x2 = make_card(n, kid="sig-2", next_key_hash=H(n2), prev=a1, iat=T + 300)
            d = directory([a1, x2])
            self.assertTrue(d._learn_revocation(revocation(A, "sig-2", n, key_ref(A, "sig-1"), T + 200, T + 400)))
            self.assertEqual(state(d, A, T + 250), ("key_revoked", 1, 1))
            rec = make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(r2), prev=a1, iat=T + 600, recovery=(r, "recovery-1"))
            d.learn_chain([copy.deepcopy(rec)])
            self.assertEqual(([c["v"] for c in d.chains[A]], state(d, A, T + 250)), ([1, 2], ("ok", 0, 0)))
            self.assertTrue(d._learn_revocation(revocation(A, "sig-9", q, key_ref(A, "sig-1"), T + 200, T + 700)))
            self.assertEqual(state(d, A, T + 250), ("key_revoked", 1, 1))
        o, on, on2, orr, or2, oq, oqn = (K(i) for i in range(160, 167))
        O = actor_id(o.pub, "person")
        o1 = make_card(o, actor_type="person", next_key_hash=H(on), recovery_key_hash=H(orr), iat=T - 100)
        a2 = make_card(p, prev=a1, iat=T + 100, owner=O)
        with self.subTest("a recovery that names no Owner, or another"):
            for other in (None, actor_id(K(167).pub, "person")):
                d = directory([o1], [a1, a2])
                self.assertTrue(d._learn_revocation(revocation(O, "sig-1", o, key_ref(A, "sig-1"), T + 150, T + 400)))
                self.assertEqual(state(d, A, T + 250), ("key_revoked", 1, 1))
                rec = make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(r2), prev=a1, iat=T + 600, recovery=(r, "recovery-1"), owner=other)
                d.learn_chain([copy.deepcopy(rec)])
                self.assertEqual((d.keys.owner(A), state(d, A, T + 250)), (other, ("ok", 0, 0)))
                self.assertTrue(d._learn_revocation(revocation(A, "sig-9", q, key_ref(A, "sig-1"), T + 150, T + 700)))
                self.assertEqual(state(d, A, T + 250), ("key_revoked", 1, 1))
        with self.subTest("the Owner recovers its own chain over a key event below the key that signed its revocation"):
            o2 = make_card(on, kid="sig-2", actor_type="person", next_key_hash=H(on2), prev=o1, iat=T + 50)
            d = directory([o1, o2], [a1, a2])
            self.assertTrue(d._learn_revocation(revocation(O, "sig-2", on, key_ref(A, "sig-1"), T + 200, T + 300)))
            self.assertEqual(state(d, A, T + 250), ("key_revoked", 1, 1))
            orec = make_card(oq, kid="sig-9", actor_type="person", next_key_hash=H(oqn), recovery_key_hash=H(or2), prev=o1, iat=T + 600,
                             recovery=(orr, "recovery-1"))
            d.learn_chain([copy.deepcopy(orec)])
            self.assertEqual(state(d, A, T + 250), ("ok", 0, 0))                 # the Agent's answer serves no such revocation
            self.assertTrue(d._learn_revocation(revocation(O, "sig-9", oq, key_ref(A, "sig-1"), T + 200, T + 700)))
            self.assertEqual(state(d, A, T + 250), ("key_revoked", 1, 1))
        with self.subTest("§10.4: the feed is append-only; a recovery that discards a revocation a taker has read skips "
                          "none filed afterwards, served from the position the taker kept"):
            p, n, n2, r, r2, q, qn, c = (K(i) for i in range(210, 218))
            A, C = actor_id(p.pub), actor_id(c.pub)
            a1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
            g = Gateway("http://127.0.0.1:1", "feed.agent")
            g.learn_chain([a1, make_card(n, kid="sig-2", next_key_hash=H(n2), prev=a1, iat=T + 300)])
            g.learn_chain([make_card(c, iat=T)])
            base = f"http://127.0.0.1:{g.serve('127.0.0.1', 0).server_address[1]}/v1/revocations?since="
            try:
                self.assertTrue(g._learn_revocation(revocation(A, "sig-2", n, key_ref(A, "sig-1"), T + 200, T + 400)))
                kept = json.loads(urllib.request.urlopen(base + "0").read())["next_since"]
                g.learn_chain([make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(r2), prev=a1, iat=T + 600,
                                         recovery=(r, "recovery-1"))])                # discards the revocation already read
                self.assertTrue(g._learn_revocation(revocation(C, "sig-1", c, key_ref(C, "sig-1"), T + 700, T + 700)))
                later = json.loads(urllib.request.urlopen(base + kept).read())
                self.assertEqual([rv["issuer"] for rv in later["revocations"]], [C])
                first = json.loads(urllib.request.urlopen(base + "0").read())           # and the discarded one has left the feed
                self.assertEqual(([rv["issuer"] for rv in first["revocations"]], first["next_since"]), ([C], "2"))
            finally:
                g.close()

    def test_s1_what_a_copied_owner_key_revoked_stays_revoked(self):
        """§11.5: no revocation voids a revocation. A copy of the Owner's key revokes the Agent's key; afterwards the
        Owner revokes its own key from the time of the theft, which is before the copy signed. The Agent's key stays
        revoked: a revocation only removes trust. The Agent's way back is its next key, as after any revocation."""
        t = now_ts()
        ko, kp, kn, kn2, kr = K(168), K(169), K(170), K(171), K(172)
        O, A = actor_id(ko.pub, "person"), actor_id(kp.pub)
        o1 = make_card(ko, actor_type="person", iat=t - 500)
        a1 = make_card(kp, next_key_hash=H(kn), recovery_key_hash=H(kr), iat=t - 400, owner=O)
        g = Gateway("http://127.0.0.1:1", "x.agent")
        g.learn_chain([o1])
        g.learn_chain([a1])
        self.assertEqual(key_answer(g.keys, A, "sig-1", t - 150), "ok")
        self.assertTrue(g._learn_revocation(revocation(O, "sig-1", ko, key_ref(A, "sig-1"), t - 200, t - 200)))     # the copy
        self.assertEqual(key_answer(g.keys, A, "sig-1", t - 150), "key_revoked")
        self.assertTrue(g._learn_revocation(revocation(O, "sig-1", ko, key_ref(O, "sig-1"), t - 300, t - 100)))     # the Owner, from the theft
        self.assertEqual((key_answer(g.keys, A, "sig-1", t - 150), key_answer(g.keys, O, "sig-1", t - 250)), ("key_revoked", "key_revoked"))
        self.assertEqual((len(g.resolve_local(A)["revocations"]), key_answer(g.keys, A, "sig-1", t)), (1, "key_revoked"))
        x2 = make_card(kn, kid="sig-2", next_key_hash=H(kn2), prev=a1, iat=t - 50)
        g.learn_chain([x2])
        self.assertEqual((g.keys.in_force(A), key_answer(g.keys, A, "sig-2", t), key_answer(g.keys, A, "sig-1", t - 150)), (True, "ok", "key_revoked"))

    def test_s1_a_version_dated_before_effective_at_is_not_void(self):
        """§11.5, "Backdating": a version's signature may be dated up to 300 s before its iat, so the copied key can
        date one before the moment it is revoked from. Such a version is not void and stays the current version. A
        device it lists whose delegation the revoked key signed after that moment verifies nothing, where that
        delegation is held; without it the device does not verify. What ends it is a revocation dated at or
        before that signature, or the holder's rotation, which replaces the version."""
        T = now_ts() - 4000
        p, n, n2, r, dv = K(173), K(174), K(175), K(176), K(177)
        A = actor_id(p.pub)
        a1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        _, dele, entry = device(A, p, "sig-1", "dev-1", T + 400, key=dv)
        a2 = resign(make_card(p, prev=a1, iat=T + 400, device_keys=[entry]), p, "sig-1", T + 150)      # the thief's, dated back
        theft = T + 200
        for held in (True, False):
            with self.subTest(delegation_held=held):
                g = Gateway("http://127.0.0.1:1", "x.agent")
                g.learn_chain(copy.deepcopy([a1, a2]))
                if held:
                    g._learn_delegations([copy.deepcopy(dele)])
                self.assertTrue(g._learn_revocation(revocation(A, "sig-1", p, key_ref(A, "sig-1"), theft, T + 500)))
                self.assertEqual((g.keys.in_force(A), g.resolve_local(A)["card"]["v"]), (True, 2))
                self.assertEqual(key_answer(g.keys, A, "dev-1", T + 450), "key_revoked" if held else "unauthorized")
                if not held:
                    # a revocation dated at that signature makes the version void, and the device with it
                    h = Gateway("http://127.0.0.1:1", "x.agent")
                    h.learn_chain(copy.deepcopy([a1, a2]))
                    self.assertTrue(h._learn_revocation(revocation(A, "sig-1", p, key_ref(A, "sig-1"), T + 150, T + 500)))
                    self.assertEqual((h.keys.in_force(A), key_answer(h.keys, A, "dev-1", T + 450)), (False, "key_revoked"))
                # the rotation replaces the version, and the device with it
                g.learn_chain([make_card(n, kid="sig-2", next_key_hash=H(n2), prev=a1, iat=T + 600)])
                self.assertEqual(([c["v"] for c in g.chains[A]], g.keys.in_force(A), key_answer(g.keys, A, "dev-1", T + 650)), ([1, 2], True, "unauthorized"))

    def test_s1_a_device_delegation_carries_no_exp(self):
        """§11.1: a delegation with key_kid carries no exp, and one that does is invalid wherever a Record is
        validated. What ends a device key is its Card entry's valid_until or a revocation, which every verifier sees."""
        g, ep, now, fk, friend = self._scene()
        k, dk = K(178), K(179)
        A = actor_id(k.pub)
        v1 = make_card(k, endpoints=ep, iat=now - 250)
        self.assertEqual(publish(g, k, "sig-1", A, v1, now - 250), "accepted")
        dated = new_record(A, "delegation", {"scope": [f"represent:{A}"], "key_kid": "dev-1"}, subject=A, iat=now - 200, ttl=100)
        sign_record(dated, A, "sig-1", k, signed_at=now - 200)                    # its exp passed 100 s ago
        with self.assertRaises(RecordError) as cm:
            check_shape(copy.deepcopy(dated))
        self.assertEqual(cm.exception.code, "invalid_request")
        with self.assertRaises(RecordError) as cm:
            verify_record(copy.deepcopy(dated), g.keys, now=now - 150)             # also while it would not have run out
        self.assertEqual(cm.exception.code, "invalid_request")
        fresh = new_record(A, "delegation", {"scope": [f"represent:{A}"], "key_kid": "dev-1"}, subject=A, ttl=3600)
        sign_record(fresh, A, "sig-1", k)
        self.assertEqual(publish(g, k, "sig-1", A, fresh), "invalid_request")       # at a Gateway, with an exp ahead
        g._learn_delegations([copy.deepcopy(fresh)])                                # and as another Directory serves it
        self.assertEqual(g.keys.delegations, {})
        plain = new_record(A, "delegation", {"scope": [f"represent:{A}"], "key_kid": "dev-1"}, subject=A, ttl=None)
        sign_record(plain, A, "sig-1", k)
        g._learn_delegations([copy.deepcopy(plain)])
        entry = {"kid": "dev-1", "pub": canon.b64u(dk.pub), "delegation": f"{A}/{plain['id']}@1"}
        v2 = make_card(k, prev=v1, endpoints=ep, iat=now - 200, device_keys=[entry])
        self.assertEqual(publish(g, k, "sig-1", A, v2, now - 200, [v1]), "accepted")
        self.assertEqual([key_answer(g.keys, A, "dev-1", at) for at in (now - 150, now - 50, None)], ["ok"] * 3)
        self.assertEqual(message(g, A, friend, dk, "dev-1"), "accepted")
        only_cards = KeyBook()
        for c in (v1, v2):
            only_cards.add_card(c)
        self.assertEqual(key_answer(only_cards, A, "dev-1", now - 50), "unauthorized")
        # an Owner's grant keeps its exp (§7)
        grant = new_record(actor_id(K(180).pub, "person"), "delegation", {"scope": ["disclose:calendar"]}, subject=A, ttl=3600)
        sign_record(grant, grant["issuer"], "sig-1", K(180))
        check_shape(grant)

    def test_s1_an_owners_grant_past_its_exp(self):
        """§8: a device-key delegation carries no exp, so "expired delegation" is no reason for key_revoked. An Owner's
        grant keeps its exp, and what it is answered past it is what the rows of §8 and §9.1 already say: the Record
        itself is `expired`, the delegation evaluator of §13 finds no chain, and a Gateway refuses a Card version that
        names an Owner whose grant has run out with `unauthorized`."""
        g, ep, now, fk, friend = self._scene()
        k, nk, rk, ok = K(155), K(156), K(157), K(158)
        A, O = actor_id(k.pub), actor_id(ok.pub, "person")
        self.assertEqual(publish(g, ok, "sig-1", O, make_card(ok, actor_type="person", iat=now - 280), now - 280), "accepted")
        v1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 250)
        self.assertEqual(publish(g, k, "sig-1", A, v1, now - 250), "accepted")
        grant = new_record(O, "delegation", {"scope": [f"represent:{O}", "disclose:calendar"], "audience": ["*"]}, subject=A, ttl=2, iat=now_ts())
        sign_record(grant, O, "sig-1", ok)
        self.assertEqual(publish(g, ok, "sig-1", O, grant), "accepted")
        v2 = make_card(k, prev=v1, endpoints=ep, owner=O, iat=now_ts())
        self.assertEqual(publish(g, k, "sig-1", A, v2, None, [v1]), "accepted")
        self.assertIsNotNone(authorize("disclose:calendar", agent=A, owner=O, counterparty=friend, delegations=[grant], keys=g.keys))
        past = parse_ts(grant["exp"]) + 1
        with self.assertRaises(RecordError) as cm:
            verify_record(copy.deepcopy(grant), g.keys, now=past)
        self.assertEqual(cm.exception.code, "expired")
        self.assertIsNone(authorize("disclose:calendar", agent=A, owner=O, counterparty=friend, delegations=[grant], keys=g.keys, now=past))
        time.sleep(max(0, past - now_ts()) + 1.1)
        v3 = make_card(k, prev=v2, endpoints=ep, iat=now_ts(), policy={"visibility": "direct", "contact": "none"})
        self.assertEqual(publish(g, k, "sig-1", A, v3, None, [v1, v2]), "unauthorized")
        self.assertEqual(g.resolve_local(A)["card"]["v"], 2)

    def test_s1_a_grant_signed_by_a_revoked_owner_key_counts_for_nothing(self):
        """§9.1, §11.5: revoking a key voids every delegation that key signed from effective_at, and a Gateway checks
        the Owner's grant again whenever the Agent publishes a Card version. A thief with a copy of the Owner's key
        grants its own agent X; once the Owner has rotated to its committed key and revoked the copied key from the
        theft, X's next version is unauthorized. L, granted before the theft, publishes until its grant is revoked as
        a Record."""
        g, ep, now, fk, friend = self._scene()
        ok, onk, on2, ork, xk, lk = K(171), K(172), K(173), K(174), K(175), K(176)
        O, X, L = actor_id(ok.pub, "person"), actor_id(xk.pub), actor_id(lk.pub)
        o1 = make_card(ok, actor_type="person", next_key_hash=H(onk), recovery_key_hash=H(ork), iat=now - 280)
        self.assertEqual(publish(g, ok, "sig-1", O, o1, now - 280), "accepted")

        def grant(agent: str, at: int) -> dict:
            d = new_record(O, "delegation", {"scope": [f"represent:{O}"], "audience": ["*"]}, subject=agent, ttl=30 * 86400, iat=at)
            sign_record(d, O, "sig-1", ok, signed_at=at)
            self.assertEqual(publish(g, ok, "sig-1", O, d, at), "accepted")
            return d
        l_grant = grant(L, now - 260)
        l1 = make_card(lk, endpoints=ep, owner=O, iat=now - 250)
        self.assertEqual(publish(g, lk, "sig-1", L, l1, now - 250), "accepted")
        theft = now - 200
        grant(X, now - 190)                                                               # the thief's
        x1 = make_card(xk, endpoints=ep, owner=O, iat=now - 180)
        self.assertEqual(publish(g, xk, "sig-1", X, x1, now - 180), "accepted")
        o2 = make_card(onk, actor_type="person", kid="sig-2", next_key_hash=H(on2), prev=o1, iat=now - 100)
        self.assertEqual(publish(g, onk, "sig-2", O, o2, now - 100), "accepted")
        self.assertEqual(publish(g, onk, "sig-2", O, revocation(O, "sig-2", onk, key_ref(O, "sig-1"), theft, at=now - 90)), "accepted")
        x2 = make_card(xk, endpoints=ep, prev=x1, iat=now - 50, policy={"visibility": "direct", "contact": "none"})
        l2 = make_card(lk, endpoints=ep, prev=l1, iat=now - 40, policy={"visibility": "direct", "contact": "none"})
        self.assertEqual([publish(g, xk, "sig-1", X, x2, now - 50, [x1]), publish(g, lk, "sig-1", L, l2, now - 40, [l1])],
                         ["unauthorized", "accepted"])
        self.assertEqual(publish(g, onk, "sig-2", O, revocation(O, "sig-2", onk, canon.record_ref(l_grant), now - 35, at=now - 30)), "accepted")
        l3 = make_card(lk, endpoints=ep, prev=l2, iat=now - 20, policy={"visibility": "direct", "contact": "open"})
        self.assertEqual(publish(g, lk, "sig-1", L, l3, now - 20, [l1, l2]), "unauthorized")
        # the copied key's grant, dated ten seconds before the theft and sent after the remedy, registers
        # nothing: a delegation registers only while its key is in force at the Gateway's clock (§9.1)
        yk = K(37)
        Y = actor_id(yk.pub)
        late = new_record(O, "delegation", {"scope": [f"represent:{O}"], "audience": ["*"]}, subject=Y, ttl=30 * 86400, iat=theft - 10)
        sign_record(late, O, "sig-1", ok, signed_at=theft - 10)
        self.assertEqual(publish(g, ok, "sig-1", O, late, theft - 10), "unauthorized")
        self.assertEqual(publish(g, yk, "sig-1", Y, make_card(yk, endpoints=ep, owner=O, iat=now - 10), now - 10), "unauthorized")

    def _granted(self, g: Gateway, ep: list, O: str, ok: SigningKey, seed: int, signer: SigningKey, kid: str, at: int):
        """An Agent (key K(seed)) granted at `at` by key `kid` of Owner O, the grant published in an Envelope of O's
        primary key `ok`, and registered 5 s later with a first version that names O: its key and ID."""
        k = K(seed)
        A = actor_id(k.pub)
        d = new_record(O, "delegation", {"scope": [f"represent:{O}"], "audience": ["*"]}, subject=A, ttl=30 * 86400, iat=at)
        sign_record(d, O, kid, signer, signed_at=at)
        self.assertEqual(publish(g, ok, "sig-1", O, d, at), "accepted")
        self.assertEqual(publish(g, k, "sig-1", A, make_card(k, endpoints=ep, owner=O, iat=at + 5), at + 5), "accepted")
        return k, A

    def _renewed(self, g: Gateway, ep: list, k: SigningKey, A: str, at: int, contact: str) -> str:
        """The answer to the Agent's next version on the one the Gateway serves; the Owner is inherited."""
        nxt = make_card(k, endpoints=ep, prev=g.resolve_local(A)["card"], iat=at, policy={"visibility": "direct", "contact": contact})
        return publish(g, k, "sig-1", A, nxt, at, g.chains[A])

    def test_s1_a_grant_by_a_device_only_a_void_owner_version_lists_counts_for_nothing(self):
        """§9.1, §11.5 (1) and (6): the grant's issuer signature is judged by the key lookup. A thief with a copy of the
        Owner's primary key enrolls device D_t and grants its agent X with it; the copied key is then revoked from the
        theft before the rotation, so only a void version lists D_t, and X's next version is unauthorized while no
        version of the Owner is in force (state A) and after the rotation to its committed key (state B). L, granted by
        the primary key before the theft, and M, granted before it by D0, a device the Owner enrolled before it, renew."""
        g, ep, now, _fk, _friend = self._scene()
        ok, onk, on2, ork = K(181), K(182), K(183), K(184)
        O = actor_id(ok.pub, "person")
        o1 = make_card(ok, actor_type="person", next_key_hash=H(onk), recovery_key_hash=H(ork), iat=now - 280)
        self.assertEqual(publish(g, ok, "sig-1", O, o1, now - 280), "accepted")
        d0, del0, e0 = device(O, ok, "sig-1", "dev-0", now - 270, key=K(185))
        self.assertEqual(publish(g, ok, "sig-1", O, del0, now - 270), "accepted")
        o2 = make_card(ok, actor_type="person", prev=o1, iat=now - 270, device_keys=[e0])
        self.assertEqual(publish(g, ok, "sig-1", O, o2, now - 270, [o1]), "accepted")      # the holder's last version
        lk, L = self._granted(g, ep, O, ok, 186, ok, "sig-1", now - 260)
        mk, M = self._granted(g, ep, O, ok, 187, d0, "dev-0", now - 250)
        theft = now - 240
        dt, delt, et = device(O, ok, "sig-1", "dev-t", now - 235, key=K(188))              # the thief's device
        self.assertEqual(publish(g, ok, "sig-1", O, delt, now - 235), "accepted")
        o3 = make_card(ok, actor_type="person", prev=o2, iat=now - 235, device_keys=[e0, et])
        self.assertEqual(publish(g, ok, "sig-1", O, o3, now - 235, [o1, o2]), "accepted")  # the thief's version
        xk, X = self._granted(g, ep, O, ok, 189, dt, "dev-t", now - 230)
        self.assertEqual(publish(g, ok, "sig-1", O, revocation(O, "sig-1", ok, key_ref(O, "sig-1"), theft, at=now - 100)), "accepted")
        self.assertFalse(g.keys.in_force(O))
        # the Gateway's own key lookup answers so for each signer at its grant's signed_at
        self.assertEqual([key_answer(g.keys, O, "dev-t", now - 230), key_answer(g.keys, O, "dev-0", now - 250),
                          key_answer(g.keys, O, "sig-1", now - 260)], ["key_revoked", "ok", "ok"])
        self.assertEqual([self._renewed(g, ep, xk, X, now - 60, "none"), self._renewed(g, ep, lk, L, now - 58, "none"),
                          self._renewed(g, ep, mk, M, now - 56, "none")], ["unauthorized", "accepted", "accepted"])
        o2r = make_card(onk, actor_type="person", kid="sig-2", next_key_hash=H(on2), prev=o2, iat=now - 40, device_keys=[e0])
        self.assertEqual(publish(g, onk, "sig-2", O, o2r, now - 40, [o1, o2r]), "accepted")
        self.assertTrue(g.keys.in_force(O))
        self.assertEqual([self._renewed(g, ep, xk, X, now - 20, "open"), self._renewed(g, ep, lk, L, now - 18, "open"),
                          self._renewed(g, ep, mk, M, now - 16, "open")], ["unauthorized", "accepted", "accepted"])

    def test_s1_a_grant_by_a_device_whose_delegation_is_revoked_counts_for_nothing(self):
        """§11.5 (4): the Owner ends a stolen device D1 by revoking, as a Record from the theft, the delegation its Card
        entry names; every version of the Owner stays in force and lists D1. Y, granted by D1 after that moment, gets
        nothing; Z, granted by D1 before it, renews."""
        g, ep, now, _fk, _friend = self._scene()
        ok = K(191)
        O = actor_id(ok.pub, "person")
        o1 = make_card(ok, actor_type="person", iat=now - 280)
        self.assertEqual(publish(g, ok, "sig-1", O, o1, now - 280), "accepted")
        d1, del1, e1 = device(O, ok, "sig-1", "dev-1", now - 270, key=K(192))
        self.assertEqual(publish(g, ok, "sig-1", O, del1, now - 270), "accepted")
        o2 = make_card(ok, actor_type="person", prev=o1, iat=now - 270, device_keys=[e1])
        self.assertEqual(publish(g, ok, "sig-1", O, o2, now - 270, [o1]), "accepted")
        zk, Z = self._granted(g, ep, O, ok, 193, d1, "dev-1", now - 260)
        stolen = now - 240
        yk, Y = self._granted(g, ep, O, ok, 194, d1, "dev-1", now - 230)                  # the thief's, with D1
        self.assertEqual(publish(g, ok, "sig-1", O, revocation(O, "sig-1", ok, e1["delegation"], stolen, at=now - 100)), "accepted")
        self.assertTrue(g.keys.in_force(O))
        self.assertEqual([key_answer(g.keys, O, "dev-1", now - 230), key_answer(g.keys, O, "dev-1", now - 260)], ["key_revoked", "ok"])
        self.assertEqual([self._renewed(g, ep, yk, Y, now - 60, "none"), self._renewed(g, ep, zk, Z, now - 58, "none")],
                         ["unauthorized", "accepted"])

    def test_s1_a_grant_by_a_device_the_holders_rotation_kept_counts_for_nothing(self):
        """§11.5 (6): the Owner, not yet aware of the theft, enrolls D2 with the copied key after the theft and grants W
        with it; its rotation keeps D2 and the new key revokes the old one from the theft. D2's delegation was signed by
        the revoked key after effective_at, so D2 verifies nothing (such devices are enrolled again under new kids) and
        W's next version is unauthorized."""
        g, ep, now, _fk, _friend = self._scene()
        ok, onk, on2, ork = K(195), K(196), K(197), K(198)
        O = actor_id(ok.pub, "person")
        o1 = make_card(ok, actor_type="person", next_key_hash=H(onk), recovery_key_hash=H(ork), iat=now - 280)
        self.assertEqual(publish(g, ok, "sig-1", O, o1, now - 280), "accepted")
        theft = now - 275
        d2, del2, e2 = device(O, ok, "sig-1", "dev-2", now - 250, key=K(199))
        self.assertEqual(publish(g, ok, "sig-1", O, del2, now - 250), "accepted")
        o2 = make_card(ok, actor_type="person", prev=o1, iat=now - 250, device_keys=[e2])
        self.assertEqual(publish(g, ok, "sig-1", O, o2, now - 250, [o1]), "accepted")
        wk, W = self._granted(g, ep, O, ok, 200, d2, "dev-2", now - 240)
        o3 = make_card(onk, actor_type="person", kid="sig-2", next_key_hash=H(on2), prev=o2, iat=now - 100, device_keys=[e2])
        self.assertEqual(publish(g, onk, "sig-2", O, o3, now - 100, [o1, o2, o3]), "accepted")
        self.assertEqual(publish(g, onk, "sig-2", O, revocation(O, "sig-2", onk, key_ref(O, "sig-1"), theft, at=now - 90)), "accepted")
        self.assertTrue(g.keys.in_force(O))
        self.assertEqual(key_answer(g.keys, O, "dev-2", now - 240), "key_revoked")
        self.assertEqual(self._renewed(g, ep, wk, W, now - 60, "none"), "unauthorized")

    def test_s1_the_signature_a_version_is_judged_by(self):
        """Appendix F.3 I1: the signature that counts is the earliest one by that key that verifies among those dated
        from 300 s before the version's iat to its exp. An entry dated before that time counts for nothing, and
        neither does one that does not verify, so neither decides whether the version is void."""
        T = now_ts() - 4000
        p, n, r = K(150), K(151), K(152)
        A = actor_id(p.pub)
        a1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)

        def second(*dates, forged: int | None = None) -> dict:
            """v2, dated T + 1000, with one entry of the primary key per date, and one that does not verify."""
            c = make_card(p, prev=a1, iat=T + 1000)
            entries = [resign(copy.deepcopy(c), p, "sig-1", at)["sigs"][0] for at in dates]
            if forged is not None:
                entries.append(dict(entries[0], signed_at=rfc3339(forged)))      # another date under the same value
            c["sigs"] = entries
            return c

        def in_force(card: dict, effective: int) -> bool:
            g = Gateway("http://127.0.0.1:1", "x.agent")
            g.learn_chain(copy.deepcopy([a1, card]))
            self.assertTrue(g._learn_revocation(revocation(A, "sig-1", p, key_ref(A, "sig-1"), effective, T + 2000)))
            return g.keys.in_force(A)
        with self.assertRaises(RecordError) as cm:                                 # 301 s before the version's iat
            verify_card_chain(copy.deepcopy([a1, second(T + 1000 - 301)]))
        self.assertEqual(cm.exception.code, "unauthorized")
        self.assertEqual(verify_card_chain(copy.deepcopy([a1, second(T + 1000 - 300)]))["v"], 2)
        # two entries that verify: the earlier one is the one the version is judged by
        self.assertEqual((in_force(second(T + 900, T + 1050), T + 950), in_force(second(T + 900, T + 1050), T + 850)), (True, False))
        # an entry dated before the version's time verifies and counts for nothing: the version is judged by the other
        self.assertEqual((in_force(second(T + 600, T + 1010), T + 950), in_force(second(T + 600, T + 1010), T + 1020)), (False, True))
        # an entry that does not verify, dated before the revocation, decides nothing either
        self.assertEqual(in_force(second(T + 1010, forged=T + 900), T + 950), False)
        stored = Gateway("http://127.0.0.1:1", "x.agent")
        stored.learn_chain(copy.deepcopy([a1, second(T + 1010, forged=T + 900)]))
        self.assertEqual([s["signed_at"] for s in stored.chains[A][1]["sigs"]], [rfc3339(T + 1010)])

    def test_s1_a_card_version_takes_no_revocation_back(self):
        """§11.5, "Which revocations count": the issuer's signature on a held or served revocation is judged under the
        primary key that the chain lists under its kid; neither the moment the chain says that key was replaced nor
        the window its entry states is asked. So no Card version takes a revocation back by what it lists. A holder
        revokes a leaked device; whoever holds a copy of the primary key then publishes a version that gives that key
        a valid_until before the date of the revocation's signature, which a Gateway takes because the date lies less
        than 300 s before the version's iat. The revocation goes on counting where it is held, and whoever is served
        it takes it."""
        g, ep, now, fk, friend = self._scene()
        k, nk, rk, dk = K(145), K(146), K(147), K(148)
        A = actor_id(k.pub)
        v1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 290)
        self.assertEqual(publish(g, k, "sig-1", A, v1, now - 290), "accepted")
        _, dele, entry = device(A, k, "sig-1", "dev-1", now - 280, key=dk)
        self.assertEqual(publish(g, k, "sig-1", A, dele, now - 280), "accepted")
        v2 = make_card(k, prev=v1, endpoints=ep, iat=now - 280, device_keys=[entry])
        self.assertEqual(publish(g, k, "sig-1", A, v2, now - 280, [v1]), "accepted")
        self.assertEqual(publish(g, k, "sig-1", A, revocation(A, "sig-1", k, key_ref(A, "dev-1"), now - 270)), "accepted")
        self.assertEqual(message(g, A, friend, dk, "dev-1"), "key_revoked")
        v3 = make_card(k, prev=v2, endpoints=ep, iat=now - 100, device_keys=[entry])
        next(x for x in v3["body"]["keys"] if x["kid"] == "sig-1")["valid_until"] = rfc3339(now - 200)
        resign(v3, k, "sig-1", now - 100)
        # the Envelope that publishes it is dated inside the window the key now states
        self.assertEqual(publish(g, k, "sig-1", A, v3, now - 250, [v1, v2]), "accepted")
        self.assertEqual((served_view(g, A)["revocations"], message(g, A, friend, dk, "dev-1")), (1, "key_revoked"))
        served = copy.deepcopy(g.resolve_local(A))
        new = Gateway("http://127.0.0.1:1", "x.agent")
        new.learn_chain(served["key_events"] + [served["card"]])
        new._learn_delegations(served["delegations"])
        self.assertEqual([new._learn_revocation(r) for r in served["revocations"]], [True])
        self.assertEqual((key_answer(g.keys, A, "dev-1", now - 250), key_answer(new.keys, A, "dev-1", now - 250)), ("key_revoked", "key_revoked"))
        # for any other signature the key answers by the window its entry states
        self.assertEqual((key_answer(new.keys, A, "sig-1", now - 250), key_answer(new.keys, A, "sig-1", now - 50)), ("ok", "unauthorized"))
        # the window of a device key that signed an Owner's grant is asked: what is not served is what nobody would take
        o, od = K(149), K(144)
        O = actor_id(o.pub, "person")
        T = now - 4000
        o1 = make_card(o, actor_type="person", iat=T)
        _, odel, oentry = device(O, o, "sig-1", "owner-dev", T + 100, key=od, valid_from=rfc3339(T + 100), valid_until=rfc3339(T + 200))
        book = KeyBook()
        for c in (o1, make_card(o, actor_type="person", prev=o1, iat=T + 100, device_keys=[oentry])):
            book.add_card(c)
        for at, signer in ((T + 150, "owner-dev"), (T + 300, None)):
            grant = new_record(O, "delegation", {"scope": [f"represent:{O}"]}, subject=A, iat=at, ttl=None)
            sign_record(grant, O, "owner-dev", od, signed_at=at)
            self.assertEqual((book.signer_of(grant) or {}).get("kid"), signer)

    def test_s1_a_fork_takes_no_revocation_back(self):
        """§11.5, "Which revocations count": the versions of a recorded fork are held, and the primary key that one of
        them lists signs for a held or served Record as a key of the chain does. So whoever holds a copy of a key
        does not take back the revocations that key signed by forking the chain at the version that introduced it,
        with a second rotation or with a second first version. The same for an Owner's chain: its revocation of an
        Agent's key goes on counting, and the Agent stays without a version in force. A fork at v 1 leaves no version
        in the key book, whichever of the two copies arrived first. A Gateway registers nothing that a key of a
        forked Actor signs. A recovery that settles a fork discards its versions and what their key signed."""
        T = now_ts() - 4000

        def directory(*chains) -> Gateway:
            d = Gateway("http://127.0.0.1:1", "x.agent")
            for chain in chains:
                d.learn_chain(copy.deepcopy(list(chain)))
            return d

        def fork(d: Gateway, card: dict):
            return told(lambda: d.learn_chain([copy.deepcopy(card)]))

        def newcomer(home: Gateway, actor: str) -> Gateway:
            """A Directory that takes what `home` serves: the chain and the fork it reports, of the Actor and of its
            Owner, and then the revocations, none of which may be refused."""
            new = Gateway("http://127.0.0.1:1", "y.agent")
            served = copy.deepcopy(home.resolve_local(actor))
            for answer in [served] + ([copy.deepcopy(home.resolve_local(served["card"]["body"]["owner"]))] if "owner" in served["card"]["body"] else []):
                new.learn_chain(answer["key_events"] + [answer["card"]])
                new._learn_conflict(answer.get("conflict"))
            self.assertEqual([new._learn_revocation(x) for x in served["revocations"]], [True] * len(served["revocations"]))
            return new
        p, n, n2, n3, r, q, qn, r2 = (K(i) for i in range(100, 108))
        A = actor_id(p.pub)
        v1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        x2 = make_card(n, kid="sig-2", next_key_hash=H(n2), prev=v1, iat=T + 300)
        x2b = make_card(n, kid="sig-2", next_key_hash=H(n3), prev=v1, iat=T + 350)
        rK = revocation(A, "sig-2", n, key_ref(A, "sig-1"), T + 50, T + 400)
        with self.subTest("a second rotation by the key that signed the revocation"):
            for first in ("revocation", "fork"):
                d = directory([v1, x2])
                if first == "revocation":
                    self.assertTrue(d._learn_revocation(copy.deepcopy(rK)))
                self.assertEqual(fork(d, x2b), "conflict")
                if first == "fork":
                    self.assertTrue(d._learn_revocation(copy.deepcopy(rK)))
                for at in (d, newcomer(d, A)):
                    self.assertEqual(([c["v"] for c in at.chains[A]], at.forks.get(A), len(at.resolve_local(A)["revocations"]),
                                      key_answer(at.keys, A, "sig-1", T + 100), key_answer(at.keys, A, "sig-1", T + 20)),
                                     ([1], 2, 1, "key_revoked", "ok"))
            # the recovery that settles the fork discards its two versions and what their key signed
            rec = make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(r2), prev=v1, iat=T + 600, recovery=(r, "recovery-1"))
            d.learn_chain([copy.deepcopy(rec)])
            self.assertEqual((d.forks.get(A), len(d.keys.revocations), len(d.revocations), key_answer(d.keys, A, "sig-1", T + 100),
                              d._learn_revocation(copy.deepcopy(rK))), (None, 0, 0, "ok", False))
            self.assertTrue(d._learn_revocation(revocation(A, "sig-9", q, key_ref(A, "sig-1"), T + 50, T + 650)))
            self.assertEqual(key_answer(d.keys, A, "sig-1", T + 100), "key_revoked")
        with self.subTest("a revocation that the forked key signed reaches every key below the fork, whatever date its signature states"):
            x3 = make_card(n2, kid="sig-3", next_key_hash=H(n3), prev=x2, iat=T + 600)
            x3b = make_card(n2, kid="sig-3", next_key_hash=H(q), prev=x2, iat=T + 650)
            # the third key revokes the second from T+400 with a signature it dates at T+100, before the second key's version
            early = revocation(A, "sig-3", n2, key_ref(A, "sig-2"), T + 400, T + 100)
            for first in ("revocation", "fork"):
                d = directory([v1, x2, x3])
                if first == "revocation":
                    self.assertTrue(d._learn_revocation(copy.deepcopy(early)))
                self.assertEqual(fork(d, x3b), "conflict")
                if first == "fork":
                    self.assertTrue(d._learn_revocation(copy.deepcopy(early)))
                for at in (d, newcomer(d, A)):
                    self.assertEqual((len(at.resolve_local(A)["revocations"]), key_answer(at.keys, A, "sig-2", T + 450), key_answer(at.keys, A, "sig-2", T + 350)),
                                     (1, "key_revoked", "ok"))
        with self.subTest("the two versions of the fork list the key under different kids"):
            other = make_card(n, kid="sig-2b", next_key_hash=H(n3), prev=v1, iat=T + 350)
            for order in ((x2, other), (other, x2)):
                d = directory([v1, order[0]])
                self.assertEqual(fork(d, order[1]), "conflict")
                self.assertTrue(d._learn_revocation(copy.deepcopy(rK)))
                self.assertTrue(d._learn_revocation(revocation(A, "sig-2b", n, key_ref(A, "sig-1"), T + 80, T + 410)))
                self.assertEqual((len(d.resolve_local(A)["revocations"]), key_answer(d.keys, A, "sig-1", T + 60), key_answer(d.keys, A, "sig-1", T + 20)),
                                 (2, "key_revoked", "ok"))
        o, on, on2, on3, orr, orr2 = (K(i) for i in range(108, 114))
        O = actor_id(o.pub, "person")
        o1 = make_card(o, actor_type="person", next_key_hash=H(on), recovery_key_hash=H(orr), iat=T - 100)
        o1b = make_card(o, actor_type="person", next_key_hash=H(on3), recovery_key_hash=H(orr2), iat=T + 400, rid=o1["id"])
        o2 = make_card(on, kid="sig-2", actor_type="person", next_key_hash=H(on2), prev=o1, iat=T + 20)
        o2b = make_card(on, kid="sig-2", actor_type="person", next_key_hash=H(on3), prev=o1, iat=T + 420)
        a1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T, owner=O)
        a2 = make_card(p, prev=a1, iat=T + 200)
        with self.subTest("a fork of the Owner's chain at the version of the key that signed its revocation, at v 2 and at v 1"):
            for chain, signer, kid, forking, at_v, left in (([o1, o2], on, "sig-2", o2b, 2, [1]), ([o1], o, "sig-1", o1b, 1, [])):
                rO = revocation(O, kid, signer, key_ref(A, "sig-1"), T + 50, T + 300)
                for first in ("revocation", "fork"):
                    d = directory(chain, [a1, a2])
                    if first == "revocation":
                        self.assertTrue(d._learn_revocation(copy.deepcopy(rO)))
                    self.assertEqual(fork(d, forking), "conflict")
                    if first == "fork":
                        self.assertTrue(d._learn_revocation(copy.deepcopy(rO)))
                    self.assertEqual(([c["v"] for c in d.chains[O]], d.forks.get(O)), (left, at_v))
                    for at in (d, newcomer(d, A)):
                        # the Agent is as it was before the fork of its Owner
                        self.assertEqual((len(at.resolve_local(A)["revocations"]), at.keys.in_force(A), key_answer(at.keys, A, "sig-1", T + 100),
                                          key_answer(at.keys, A, "sig-1", T + 3800), key_answer(at.keys, A, "sig-1", T + 20)),
                                         (1, False, "key_revoked", "key_revoked", "ok"))
        with self.subTest("a fork of the recovery key, the second recovery listing another key under the kid of the first one's key"):
            evil, e2, r3, third = K(66), K(67), K(68), K(69)
            rec = make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(r2), prev=v1, iat=T + 300, recovery=(r, "recovery-1"))
            second = make_card(evil, kid="sig-9", next_key_hash=H(e2), recovery_key_hash=H(r3), prev=v1, iat=T + 500, recovery=(r, "recovery-1"))
            rQ = revocation(A, "sig-9", q, key_ref(A, "sig-1"), T + 50, T + 400)
            for order in ((rec, second), (second, rec)):
                d = directory([v1, order[0]])
                self.assertEqual(fork(d, order[1]), "conflict")
                self.assertTrue(d._learn_revocation(copy.deepcopy(rQ)))         # its signature verifies under one of the two
                for at in (d, newcomer(d, A)):
                    self.assertEqual((at.forks.get(A), len(at.resolve_local(A)["revocations"]), key_answer(at.keys, A, "sig-1", T + 100),
                                      key_answer(at.keys, A, "sig-1", T + 20)), (2, 1, "key_revoked", "ok"))
            # a third recovery by the same recovery key takes the place of the second in the recorded fork: the first
            # is still held, under the kid the others also used, and so is what its key signed
            d = directory([v1, rec])
            self.assertTrue(d._learn_revocation(copy.deepcopy(rQ)))
            for card in (second, make_card(third, kid="sig-9", next_key_hash=H(e2), recovery_key_hash=H(r3), prev=v1, iat=T + 550, recovery=(r, "recovery-1"))):
                self.assertEqual(fork(d, card), "conflict")
            self.assertEqual((len(d.forked[A]), len(d.keys.revocations), len(d.resolve_local(A)["revocations"]), key_answer(d.keys, A, "sig-1", T + 100)),
                             (2, 1, 1, "key_revoked"))
        with self.subTest("a fork at the first version leaves no version in the key book, whichever copy arrived first"):
            v1b = make_card(p, next_key_hash=H(n3), recovery_key_hash=H(r2), iat=T + 500, rid=v1["id"])
            own = revocation(A, "sig-1", p, key_ref(A, "sig-1"), T + 50, T + 400)
            for order in ((v1, v1b), (v1b, v1)):
                d = directory([order[0]])
                self.assertTrue(d._learn_revocation(copy.deepcopy(own)))
                self.assertEqual(fork(d, order[1]), "conflict")
                self.assertEqual((d.chains[A], d.keys.history[A], d.keys.card(A), d.keys.owner(A), d.forks[A]), ([], [], None, None, 1))
                # nothing verifies under a key of either copy, and the revocation the key signed is held with the fork
                self.assertEqual((key_answer(d.keys, A, "sig-1", T + 20), key_answer(d.keys, A, "sig-1", T + 100), len(d.keys.judged(A)["counting"])),
                                 ("conflict", "conflict", 1))
                self.assertEqual(card_digest(d.resolve_local(A)["card"]), card_digest(order[0]))     # shown: the copy seen first
            # what is served beside the shown Card follows that Card: the grant of the Owner it names
            g1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T, owner=O)
            g1b = make_card(p, next_key_hash=H(n3), recovery_key_hash=H(r2), iat=T + 500, owner=O, rid=g1["id"])
            grant = new_record(O, "delegation", {"scope": [f"represent:{O}"], "audience": ["*"]}, subject=A, ttl=90 * 86400, iat=T - 50)
            sign_record(grant, O, "sig-1", o, signed_at=T - 50)
            for order in ((g1, g1b), (g1b, g1)):
                d = directory([o1], [order[0]])
                d._store_delegation(copy.deepcopy(grant))
                self.assertEqual(fork(d, order[1]), "conflict")
                answer = d.resolve_local(A)
                self.assertEqual((d.keys.owner(A), card_digest(answer["card"]), answer["key_events"], [x["id"] for x in answer["delegations"]]),
                                 (None, card_digest(order[0]), [], [grant["id"]]))
        with self.subTest("a Gateway registers nothing that a key of a forked Actor signs, whoever sends it"):
            g, ep, now, fk, friend = self._scene()
            k, nk, nk2, nk3, rk = (K(i) for i in range(114, 119))
            B = actor_id(k.pub)
            b1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 280)
            self.assertEqual(publish(g, k, "sig-1", B, b1, now - 280), "accepted")
            b2 = make_card(nk, kid="sig-2", next_key_hash=H(nk2), prev=b1, endpoints=ep, iat=now - 200)
            self.assertEqual(publish(g, nk, "sig-2", B, b2, now - 200, [b1]), "accepted")
            self.assertEqual(publish(g, nk, "sig-2", B, revocation(B, "sig-2", nk, key_ref(B, "sig-1"), now - 270, now - 150), now - 150), "accepted")
            self.assertEqual(message(g, B, friend, k, "sig-1", at=now - 250), "key_revoked")
            b2b = make_card(nk, kid="sig-2", next_key_hash=H(nk3), prev=b1, endpoints=ep, iat=now - 100)
            self.assertEqual(publish(g, nk, "sig-2", B, b2b, now - 100, [b1]), "conflict")
            # the revocation is served as before; the forked key registers nothing more, sent or forwarded
            self.assertEqual((g.forks.get(B), len(g.resolve_local(B)["revocations"]), key_answer(g.keys, B, "sig-1", now - 100)), (2, 1, "conflict"))
            late = revocation(B, "sig-2", nk, key_ref(B, "sig-1"), now - 279, now - 50)
            self.assertEqual((publish(g, nk, "sig-2", B, late, now - 50), publish(g, fk, "sig-1", friend, late), len(g.resolve_local(B)["revocations"])),
                             ("conflict", "conflict", 1))
            # an Actor forked at its first version is answered as a forked one, as sender and as recipient
            c, cn, cr, cn2, cr2 = (K(i) for i in range(70, 75))
            C = actor_id(c.pub)
            c1 = make_card(c, next_key_hash=H(cn), recovery_key_hash=H(cr), endpoints=ep, iat=now - 250)
            self.assertEqual(publish(g, c, "sig-1", C, c1, now - 250), "accepted")
            c1b = make_card(c, next_key_hash=H(cn2), recovery_key_hash=H(cr2), endpoints=ep, iat=now - 100, rid=c1["id"])
            self.assertEqual(publish(g, c, "sig-1", C, c1b, now - 100), "conflict")
            self.assertEqual((g.forks.get(C), g.keys.card(C), message(g, C, friend, c, "sig-1"), message(g, friend, C, fk, "sig-1")),
                             (1, None, "conflict", "conflict"))
        with self.subTest("from the fork on no key of the Actor is in force, the key that the forked version replaced included"):
            g, ep, now, fk, friend = self._scene()
            k, nk, nk2, nk3, rk = (K(i) for i in range(75, 80))
            D = actor_id(k.pub)
            d1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 280)
            self.assertEqual(publish(g, k, "sig-1", D, d1, now - 280), "accepted")
            d2 = make_card(nk, kid="sig-2", next_key_hash=H(nk2), prev=d1, endpoints=ep, iat=now - 200)
            self.assertEqual(publish(g, nk, "sig-2", D, d2, now - 200, [d1]), "accepted")
            self.assertEqual(message(g, friend, D, fk, "sig-1", at=now - 150), "accepted")

            def note(at: int) -> str:
                """Whether a Record that the replaced key signs and dates `at` verifies."""
                rec = sign_record(new_record(D, "payload", {"content_type": "text/plain", "data": "hello"}, iat=at), D, "sig-1", k, signed_at=at)
                return told(lambda: verify_record(rec, g.keys) and "ok")

            def read() -> str | int:
                """How many Envelopes the replaced key reads from the mailbox, or the code it is refused with."""
                req = reqmod.make(D, "sig-1", k, "POST /v1/mailbox/sync", g.id, {"cursor": "0", "limit": 5, "wait": 0})
                return told(lambda: len(g.sync(req)["envelopes"]))
            # the fork begins at the second version's date: before it is recorded the replaced key ended there
            self.assertEqual((note(now - 250), note(now - 100), read()), ("ok", "unauthorized", "unauthorized"))
            d2b = make_card(nk, kid="sig-2", next_key_hash=H(nk3), prev=d1, endpoints=ep, iat=now - 50)
            self.assertEqual(publish(g, nk, "sig-2", D, d2b, now - 50, [d1]), "conflict")
            # recorded, it gives the replaced key nothing back: what it signed before the fork verifies, nothing after
            self.assertEqual((note(now - 250), note(now - 100), read(), len(g.mailboxes[D].entries)), ("ok", "conflict", "conflict", 1))

    def test_s1_a_record_leaves_with_the_version_whose_key_signed_it(self):
        """§11.5: a Directory holds a delegation or a revocation for as long as it holds a version that lists the key
        which made its issuer's signature. A recovery that lists its new key under the kid of a key it discards
        therefore finds no revocation of that key to count: before, the Directory that held the revocation read it
        under the new key, counted it and served it, and no taker could verify it. The same for a kid that comes
        back in a later version, and for an Owner's grant. A Directory that is offered the Record afterwards refuses
        it, so the order of arrival changes nothing."""
        T = now_ts() - 4000

        def directory(*chains) -> Gateway:
            d = Gateway("http://127.0.0.1:1", "x.agent")
            for chain in chains:
                d.learn_chain(copy.deepcopy(list(chain)))
            return d

        def state(d: Gateway, actor: str, at: int) -> tuple:
            return key_answer(d.keys, actor, "sig-1", at), len(d.keys.revocations), len(d.revocations), len(d.resolve_local(actor)["revocations"])
        p, n, n2, r, q, qn, r2, m, m2 = (K(i) for i in range(119, 128))
        A = actor_id(p.pub)
        v1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        x2 = make_card(n, kid="sig-2", next_key_hash=H(n2), prev=v1, iat=T + 300)
        rT = revocation(A, "sig-2", n, key_ref(A, "sig-1"), T + 10, T + 350)
        with self.subTest("the recovery lists its new key under the kid of the rotation key it discards"):
            rec = make_card(q, kid="sig-2", next_key_hash=H(qn), recovery_key_hash=H(r2), prev=v1, iat=T + 600, recovery=(r, "recovery-1"))
            home = directory([v1, x2])
            self.assertTrue(home._learn_revocation(copy.deepcopy(rT)))
            self.assertEqual(state(home, A, T + 20), ("key_revoked", 1, 1, 1))
            home.learn_chain([copy.deepcopy(rec)])
            elsewhere = directory([v1], [v1, rec])
            self.assertFalse(elsewhere._learn_revocation(copy.deepcopy(rT)))
            for d in (home, elsewhere):
                self.assertEqual(([c["v"] for c in d.chains[A]], state(d, A, T + 20), key_answer(d.keys, A, "sig-2", T + 700)), ([1, 2], ("ok", 0, 0, 0), "ok"))
            self.assertNotIn((A, rT["id"], 1), home.records)
            # whoever recovers issues the revocation again with the recovered key
            self.assertTrue(home._learn_revocation(revocation(A, "sig-2", q, key_ref(A, "sig-1"), T + 10, T + 650)))
            self.assertEqual(state(home, A, T + 20), ("key_revoked", 1, 1, 1))
        with self.subTest("the kid comes back in a later version"):
            rec = make_card(m, kid="sig-7", next_key_hash=H(q), recovery_key_hash=H(r2), prev=v1, iat=T + 600, recovery=(r, "recovery-1"))
            x3 = make_card(q, kid="sig-2", next_key_hash=H(m2), prev=rec, iat=T + 700)
            d = directory([v1, x2])
            self.assertTrue(d._learn_revocation(copy.deepcopy(rT)))
            d.learn_chain([copy.deepcopy(rec)])
            self.assertEqual(len(d.keys.revocations), 0)
            d.learn_chain([copy.deepcopy(x3)])
            self.assertEqual(([c["v"] for c in d.chains[A]], state(d, A, T + 20), d._learn_revocation(copy.deepcopy(rT))), ([1, 2, 3], ("ok", 0, 0, 0), False))
        with self.subTest("an Owner's grant leaves with the version of the Owner whose key signed it"):
            o, on, on2, orr, oq, oqn, or2 = (K(i) for i in range(128, 135))
            O = actor_id(o.pub, "person")
            o1 = make_card(o, actor_type="person", next_key_hash=H(on), recovery_key_hash=H(orr), iat=T - 100)
            o2 = make_card(on, kid="sig-2", actor_type="person", next_key_hash=H(on2), prev=o1, iat=T + 50)
            orec = make_card(oq, kid="sig-9", actor_type="person", next_key_hash=H(oqn), recovery_key_hash=H(or2), prev=o1, iat=T + 400,
                             recovery=(orr, "recovery-1"))
            a1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T, owner=O)
            d = directory([o1, o2], [a1])
            grants = []
            for signer, kid, at in ((o, "sig-1", T - 50), (on, "sig-2", T + 100)):
                grant = new_record(O, "delegation", {"scope": [f"represent:{O}"], "audience": ["*"]}, subject=A, ttl=90 * 86400, iat=at)
                grants.append(sign_record(grant, O, kid, signer, signed_at=at))
                d._store_delegation(grants[-1])
            self.assertEqual(sorted(x["id"] for x in d.resolve_local(A)["delegations"]), sorted(x["id"] for x in grants))
            d.learn_chain([copy.deepcopy(orec)])
            self.assertEqual(([x["id"] for x in d.delegations[A]], [x["id"] for x in d.resolve_local(A)["delegations"]]), ([grants[0]["id"]], [grants[0]["id"]]))

    def test_s1_a_key_that_stays_listed_keeps_its_kid(self):
        """§4.3, Appendix F.5: one step told again keeps the kids of its primary key and of its recovery key. A
        revocation names a key by its kid and a signature names its key by kid, so a copy of the step that listed the
        key under another kid, kept for its smaller content digest or for the versions that follow it, would leave
        behind every revocation that names the key and every revocation the key signed. A copy that would
        not be kept is ignored, as any such copy is; one that keeps the kid is the same step told twice."""
        T = now_ts() - 4000

        def directory(*chains) -> Gateway:
            d = Gateway("http://127.0.0.1:1", "x.agent")
            for chain in chains:
                d.learn_chain(copy.deepcopy(list(chain)))
            return d

        def smaller(than: dict, make) -> dict:
            return next(c for c in (make(i) for i in itertools.count()) if digest_bytes(c) < digest_bytes(than))
        p, n, n2, r, q, qn, r2 = (K(i) for i in range(135, 142))
        A = actor_id(p.pub)
        v1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        x2 = make_card(n, kid="sig-2", next_key_hash=H(n2), prev=v1, iat=T + 300)
        rK = revocation(A, "sig-2", n, key_ref(A, "sig-1"), T + 50, T + 400)
        with self.subTest("a rotation told again under another kid"):
            d = directory([v1, x2])
            self.assertTrue(d._learn_revocation(copy.deepcopy(rK)))
            moved = smaller(x2, lambda i: make_card(n, kid="sig-other", next_key_hash=H(n2), prev=v1, iat=T + 300 + i))
            self.assertEqual(told(lambda: d.learn_chain([copy.deepcopy(moved)])), "unauthorized")
            # the same copy below an ordinary version of its own: a chain with the higher current v
            y3 = make_card(n, kid="sig-other", prev=moved, iat=T + 700)
            self.assertEqual(told(lambda: d.learn_chain([copy.deepcopy(moved), copy.deepcopy(y3)])), "unauthorized")
            self.assertEqual(([primary_kid(c) for c in d.chains[A]], len(d.resolve_local(A)["revocations"]), key_answer(d.keys, A, "sig-1", T + 100)),
                             (["sig-1", "sig-2"], 1, "key_revoked"))
            # a copy that keeps the kid is the same step told twice: the smaller digest stays, and the revocation counts
            same = smaller(x2, lambda i: make_card(n, kid="sig-2", next_key_hash=H(n2), prev=v1, iat=T + 300 + i))
            d.learn_chain([copy.deepcopy(same)])
            self.assertEqual((card_digest(d.chains[A][-1]), len(d.resolve_local(A)["revocations"])), (card_digest(same), 1))
        with self.subTest("the first version told again under another kid, at a Gateway"):
            g, ep, now, fk, friend = self._scene()
            k, nk, rk = K(142), K(143), K(99)
            B = actor_id(k.pub)
            b1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 250)
            self.assertEqual(publish(g, k, "sig-1", B, b1, now - 250), "accepted")
            self.assertEqual(publish(g, k, "sig-1", B, revocation(B, "sig-1", k, key_ref(B, "sig-1"), now - 200, now - 100), now - 100), "accepted")
            self.assertEqual(message(g, B, friend, k, "sig-1"), "key_revoked")
            again = smaller(b1, lambda i: make_card(k, kid="sig-other", next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 249 + i))
            self.assertEqual(publish(g, k, "sig-other", B, again), "unauthorized")
            self.assertEqual((primary_kid(g.chains[B][-1]), served_view(g, B)["revocations"], message(g, B, friend, k, "sig-1"),
                              message(g, B, friend, k, "sig-other")), ("sig-1", 1, "key_revoked", "unauthorized"))
        with self.subTest("a recovery told again with its new key, or its recovery key, under another kid"):
            rec = make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(r2), prev=v1, iat=T + 600, recovery=(r, "recovery-1"))
            d = directory([v1, rec])
            self.assertTrue(d._learn_revocation(revocation(A, "sig-9", q, key_ref(A, "sig-1"), T + 50, T + 650)))
            for kid, rkid in (("sig-other", "recovery-1"), ("sig-9", "recovery-other")):
                twin = smaller(rec, lambda i: make_card(q, kid=kid, next_key_hash=H(qn), recovery_key_hash=H(r2), prev=v1, iat=T + 600 + i,
                                                        recovery=(r, rkid)))
                self.assertEqual(told(lambda: d.learn_chain([copy.deepcopy(twin)])), "unauthorized")
                self.assertEqual((sorted(x["kid"] for x in d.chains[A][-1]["body"]["keys"]), len(d.resolve_local(A)["revocations"])),
                                 (["recovery-1", "sig-9"], 1))
        with self.subTest("a client holds a step under the kid it took it with"):
            self.assertFalse(keys_keep_their_kids([v1, x2], [v1, make_card(n, kid="sig-other", next_key_hash=H(n2), prev=v1, iat=T + 301)]))
            self.assertTrue(keys_keep_their_kids([v1, x2], [v1]))            # a key that is no longer listed has no kid to keep
            self.assertTrue(keys_keep_their_kids([v1, x2], [v1, x2, make_card(n, kid="sig-2", prev=x2, iat=T + 400)]))

    def test_s1_two_records_under_one_reference(self):
        """§6.2, §11.5: a Home Gateway answers conflict to a second Record under a reference it holds. A Directory
        that is handed two such Records by two other Directories holds both. Each revocation counts, so no Record
        takes the place of a revocation; and a device key verifies only when every delegation held under the
        reference its entry names grants it. So the answer is the same whichever of the two arrived first."""
        T = now_ts() - 4000
        p, n, r, dk = K(86), K(87), K(88), K(89)
        A = actor_id(p.pub)
        _, dA, entry = device(A, p, "sig-1", "dev-0", T + 100, key=dk)
        dB = copy.deepcopy(dA)
        dB["iat"], dB["sigs"] = rfc3339(T + 260), []
        sign_record(dB, A, "sig-1", p, signed_at=T + 260)
        dC = copy.deepcopy(dA)
        dC["body"], dC["sigs"] = dict(dA["body"], key_kid="dev-9"), []
        sign_record(dC, A, "sig-1", p, signed_at=T + 100)
        v1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        v2 = make_card(p, prev=v1, iat=T + 100, device_keys=[entry])
        rev = revocation(A, "sig-1", p, key_ref(A, "sig-1"), T + 200, T + 300)
        for pair, answer in (((dA, dB), "key_revoked"), ((dA, dC), "unauthorized"), ((dB, dC), "unauthorized")):
            for order in (pair, pair[::-1]):
                d = Gateway("http://127.0.0.1:1", "x.agent")
                d.learn_chain(copy.deepcopy([v1, v2]))
                d._learn_delegations(copy.deepcopy(list(order)) * 2)
                self.assertTrue(d._learn_revocation(copy.deepcopy(rev)))
                served = copy.deepcopy(d.resolve_local(A))
                new = Gateway("http://127.0.0.1:1", "y.agent")
                new.learn_chain(served["key_events"] + [served["card"]])
                new._learn_delegations(served["delegations"])
                self.assertTrue(new._learn_revocation(served["revocations"][0]))
                self.assertEqual((len(d.keys.held_delegations()), len(served["delegations"]), key_answer(d.keys, A, "dev-0", T + 150),
                                  key_answer(new.keys, A, "dev-0", T + 150)), (2, 2, answer, answer))
        # two revocations under one reference: both count, and the earlier moment decides
        rA = revocation(A, "sig-1", p, key_ref(A, "sig-1"), T + 500, T + 600)
        rB = copy.deepcopy(rA)
        rB["body"], rB["sigs"] = dict(rA["body"], effective_at=rfc3339(T + 50)), []
        sign_record(rB, A, "sig-1", p, signed_at=T + 600)
        for order in ((rA, rB), (rB, rA)):
            d = Gateway("http://127.0.0.1:1", "x.agent")
            d.learn_chain([copy.deepcopy(v1)])
            self.assertEqual([d._learn_revocation(copy.deepcopy(x)) for x in order * 2], [True] * 4)
            self.assertEqual((len(d.keys.revocations), len(d.resolve_local(A)["revocations"]), key_answer(d.keys, A, "sig-1", T + 100),
                              key_answer(d.keys, A, "sig-1", T + 20)), (2, 2, "key_revoked", "ok"))
        # at a Gateway that registers, the second is a conflict and the first stays (§12.4)
        g, ep, now, fk, friend = self._scene()
        k, nk, rk = K(90), K(91), K(92)
        B = actor_id(k.pub)
        self.assertEqual(publish(g, k, "sig-1", B, make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 250), now - 250), "accepted")
        first = revocation(B, "sig-1", k, key_ref(B, "sig-1"), now + 5000, now - 100)
        second = copy.deepcopy(first)
        second["body"], second["sigs"] = dict(first["body"], effective_at=rfc3339(now + 6000)), []
        sign_record(second, B, "sig-1", k, signed_at=now - 100)
        self.assertEqual((publish(g, k, "sig-1", B, first, now - 100), publish(g, k, "sig-1", B, second, now - 100), served_view(g, B)["revocations"]),
                         ("accepted", "conflict", 1))

    def test_s1_a_key_lookup_answers_by_the_first_step_that_applies(self):
        """§11.5, "What a key lookup answers": the six steps in their order. A key that is revoked and outside the
        window its entry states is key_revoked (step 2 before step 3), and a device key whose delegation is revoked
        as a Record is key_revoked although the delegation that is held names another key (step 4 before step 5)."""
        T = now_ts() - 4000
        p, n, r, dk = K(45), K(46), K(47), K(48)
        A = actor_id(p.pub)
        _, dele, entry = device(A, p, "sig-1", "dev-0", T + 100, key=dk, valid_from=rfc3339(T + 100), valid_until=rfc3339(T + 150))
        v1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        v2 = make_card(p, prev=v1, iat=T + 100, device_keys=[entry])
        d = Gateway("http://127.0.0.1:1", "x.agent")
        d.learn_chain(copy.deepcopy([v1, v2]))
        d._learn_delegations([copy.deepcopy(dele)])
        self.assertEqual([key_answer(d.keys, A, "dev-0", at) for at in (T + 110, T + 200)], ["ok", "unauthorized"])
        self.assertTrue(d._learn_revocation(revocation(A, "sig-1", p, key_ref(A, "dev-0"), T + 120, T + 300)))
        self.assertEqual([key_answer(d.keys, A, "dev-0", at) for at in (T + 110, T + 130, T + 200)], ["ok", "key_revoked", "key_revoked"])
        _, other, _unused = device(A, p, "sig-1", "dev-9", T + 100)
        w2 = make_card(p, prev=v1, iat=T + 100, device_keys=[{"kid": "dev-0", "pub": canon.b64u(dk.pub), "delegation": f"{A}/{other['id']}@1"}])
        e = Gateway("http://127.0.0.1:1", "x.agent")
        e.learn_chain(copy.deepcopy([v1, w2]))
        e._learn_delegations([copy.deepcopy(other)])
        self.assertEqual(key_answer(e.keys, A, "dev-0", T + 130), "unauthorized")
        self.assertTrue(e._learn_revocation(revocation(A, "sig-1", p, f"{A}/{other['id']}@1", T + 120, T + 300)))
        self.assertEqual([key_answer(e.keys, A, "dev-0", at) for at in (T + 110, T + 130)], ["unauthorized", "key_revoked"])

    def test_s1_a_lapsed_issuer_registers_no_revocation(self):
        """§9.1: a Gateway registers a revocation that a key in force signed, and no key of an Actor whose current
        Card has run out is in force, whoever sends the Record. A Directory that takes a revocation as another one
        serves it does not ask: the revocation was registered while its issuer's Card was in force, and it is
        permanent."""
        g, ep, now, fk, friend = self._scene()
        k, nk, rk = K(93), K(94), K(95)
        A = actor_id(k.pub)
        T = now - 4000
        v1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=T, ttl=2000)
        g.learn_chain([copy.deepcopy(v1)], now=T + 250)                 # taken while it was unexpired
        self.assertTrue(g.keys.card_expired(A))
        rev = revocation(A, "sig-1", k, key_ref(A, "sig-1"), T + 50, T + 300)
        self.assertEqual((publish(g, fk, "sig-1", friend, rev), publish(g, k, "sig-1", A, rev), len(g.revocations)), ("expired", "expired", 0))
        self.assertTrue(g._learn_revocation(copy.deepcopy(rev)))
        self.assertEqual((len(g.resolve_local(A)["revocations"]), g.keys.is_revoked(A, "sig-1", T + 100, 1), g.keys.is_revoked(A, "sig-1", T + 20, 1)),
                         (1, True, False))

    def test_s1_a_copy_of_what_is_held_changes_nothing(self):
        """Appendix F.3 I1, F.5: a Directory holds a version with the signature it took it with, and a copy of a
        version it holds changes nothing of it, its sigs[] included. So whoever holds a copy of a revoked key does
        not move a registered version to before effective_at by signing its content again with an earlier date. The
        same for the one issuer signature that a delegation or a revocation is held with. And a revocation that is
        held is told again without a change after the chain changed, also when its issuer is no longer the Owner."""
        g, ep, now, fk, friend = self._scene()
        k, nk, rk, dk = K(96), K(97), K(98), K(85)
        A = actor_id(k.pub)
        v1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=now - 290)
        self.assertEqual(publish(g, k, "sig-1", A, v1, now - 290), "accepted")
        _, dele, entry = device(A, k, "sig-1", "dev-1", now - 100, key=dk)
        self.assertEqual(publish(g, k, "sig-1", A, dele, now - 100), "accepted")
        v2 = make_card(k, prev=v1, endpoints=ep, iat=now - 100, device_keys=[entry])
        self.assertEqual(publish(g, k, "sig-1", A, v2, now - 100, [v1]), "accepted")
        own = revocation(A, "sig-1", k, key_ref(A, "sig-1"), now - 200, now - 50)
        self.assertEqual(publish(g, k, "sig-1", A, own, now - 50), "accepted")
        self.assertEqual((g.keys.in_force(A), message(g, A, friend, dk, "dev-1")), (False, "key_revoked"))
        # the same content, signed again with a date before effective_at and inside the 300 s before the version's iat
        redated = resign(copy.deepcopy(v2), k, "sig-1", now - 300)
        self.assertEqual(card_digest(redated), card_digest(v2))
        self.assertEqual(told(lambda: g.learn_chain([copy.deepcopy(redated)]))["v"], 2)
        # published by the key itself it is refused before the Card is looked at: the key is revoked by now
        self.assertEqual(publish(g, k, "sig-1", A, redated, now - 100, [v1]), "key_revoked")
        self.assertEqual(([x["signed_at"] for x in g.chains[A][-1]["sigs"]], g.keys.in_force(A), message(g, A, friend, dk, "dev-1")),
                         ([rfc3339(now - 100)], False, "key_revoked"))
        # the delegation and the revocation with another signature of their issuer
        early = copy.deepcopy(dele)
        early["sigs"] = []
        sign_record(early, A, "sig-1", k, signed_at=now - 250)
        g._learn_delegations([copy.deepcopy(early)])
        again = copy.deepcopy(own)
        again["sigs"] = []
        sign_record(again, A, "sig-1", k, signed_at=now - 280)
        self.assertTrue(g._learn_revocation(copy.deepcopy(again)))
        self.assertEqual(([x["signed_at"] for d in g.keys.held_delegations() for x in d["sigs"]], [x["signed_at"] for x in g.revocations[-1]["sigs"]],
                          len(g.revocations), message(g, A, friend, dk, "dev-1")), ([rfc3339(now - 100)], [rfc3339(now - 50)], 1, "key_revoked"))
        # a held revocation is told again without a change, also after a recovery named another Owner
        g2, ep2, now2, fk2, friend2 = self._scene()
        ak, nk2, rk2, ok, B, O, b1, b2 = self._claimed(g2, ep2, now2, 80)
        rO = revocation(O, "sig-1", ok, key_ref(B, "sig-1"), now2 + 9000, now2 - 150)
        self.assertEqual(publish(g2, ok, "sig-1", O, rO, now2 - 150), "accepted")
        q, qn, r2 = K(84), K(79), K(78)
        rec = make_card(q, kid="sig-9", next_key_hash=H(qn), recovery_key_hash=H(r2), prev=b1, endpoints=ep2, iat=now2 - 100,
                        recovery=(rk2, "recovery-1"))
        self.assertEqual(publish(g2, q, "sig-9", B, rec, now2 - 100, [b1]), "accepted")
        self.assertEqual((g2.keys.owner(B), served_view(g2, B)["revocations"], len(g2.revocations)), (None, 0, 1))
        self.assertEqual((publish(g2, ok, "sig-1", O, rO, now2 - 50), publish(g2, fk2, "sig-1", friend2, rO), len(g2.revocations)), ("accepted", "accepted", 1))
        self.assertEqual(publish(g2, ok, "sig-1", O, revocation(O, "sig-1", ok, key_ref(B, "sig-9"), now2 + 9000, now2 - 40), now2 - 40), "unauthorized")

    def test_s1_a_version_is_judged_by_the_earliest_signature_inside_its_own_time(self):
        """Appendix F.3 I1, I5: the signature a version is judged by is the earliest one by its key that is dated from
        300 s before the version's iat to its exp, whatever the order of the entries. A version that was stored with
        two entries of one key is read that way."""
        T = now_ts() - 4000
        p, n, r = K(75), K(76), K(77)
        A = actor_id(p.pub)
        v1 = make_card(p, next_key_hash=H(n), recovery_key_hash=H(r), iat=T)
        v2 = make_card(p, prev=v1, iat=T + 300)
        rev = revocation(A, "sig-1", p, key_ref(A, "sig-1"), T + 200, T + 500)
        for dates, force in (((T + 300, T + 100), True), ((T + 100, T + 300), True), ((T + 300, T + 250), False), ((T + 300, T - 1), False)):
            stored = copy.deepcopy(v2)
            stored["sigs"] = [resign(copy.deepcopy(v2), p, "sig-1", at)["sigs"][0] for at in dates]
            self.assertEqual(signed_by(stored, "sig-1"), min(at for at in dates if at >= T))
            book = KeyBook()
            for c in (v1, stored):
                book.add_card(c)
            book.apply_revocation(copy.deepcopy(rev))
            self.assertEqual((dates, book.in_force(A)), (dates, force))

    def test_s1_proof_of_a_fork_is_taken_whatever_has_been_revoked(self):
        """§10.4, §4.1: a version signed by a key that is revoked at the Gateway's clock is not taken from cards[] as
        an Actor's next version, and a Gateway does not register one. Proof of a fork is the exception, as it is for
        every version: a fork is what the key did, and every Directory that sees one records it."""
        g, ep, now, fk, friend = self._scene()
        k, n, n2, r, r2 = K(139), K(140), K(141), K(142), K(143)
        A = actor_id(k.pub)
        v1 = make_card(k, endpoints=ep, iat=now - 250)                                             # no commitments yet
        self.assertEqual(publish(g, k, "sig-1", A, v1, now - 250), "accepted")
        c2a = make_card(k, prev=v1, endpoints=ep, next_key_hash=H(n), recovery_key_hash=H(r), iat=now - 200)
        self.assertEqual(publish(g, k, "sig-1", A, c2a, now - 200, [v1]), "accepted")
        self.assertEqual(publish(g, k, "sig-1", A, revocation(A, "sig-1", k, key_ref(A, "sig-1"), now - 10)), "accepted")
        self.assertTrue(g.keys.in_force(A))                                                        # c2a was signed before that moment
        later = make_card(k, prev=c2a, endpoints=ep, iat=now - 100)                                # an ordinary next version
        other = make_card(k, prev=v1, endpoints=ep, next_key_hash=H(n2), recovery_key_hash=H(r2), iat=now - 150)   # other commitments at v 2
        # neither is registered, and the ordinary one is not taken from cards[] either
        self.assertEqual([publish(g, k, "sig-1", A, later, now - 100, [v1, c2a]), publish(g, k, "sig-1", A, other, now - 150, [v1])],
                         ["key_revoked", "key_revoked"])
        self.assertEqual(message(g, friend, A, fk, "sig-1", cards=[later]), "accepted")
        self.assertEqual(([c["v"] for c in g.chains[A]], A in g.forks), ([1, 2], False))
        # the one that proves a fork is taken as that proof
        self.assertEqual(message(g, friend, A, fk, "sig-1", cards=[other]), "conflict")
        answer = g.resolve_local(A)
        self.assertEqual((g.forks.get(A), answer["card"]["v"], answer["conflict"]["v"]), (2, 1, 2))
        self.assertEqual(sorted(card_digest(c) for c in answer["conflict"]["versions"]), sorted([card_digest(c2a), card_digest(other)]))

    def test_s1_a_version_that_takes_the_place_of_others_is_compared_with_the_version_it_chains_to(self):
        """§9.1, §11.5 (no retirement in the past), Appendix F I12: a Gateway compares the valid_from of a device key,
        and a valid_until that a version newly states, with the latest version it holds. A version that takes the
        place of held versions (the rotation to the committed key at or below their v, a recovery version) is compared
        with the version it chains to, and with none of the versions it replaces: otherwise whoever holds a copy of
        the current key decides by one version whether the holder's rotation or recovery is registered. A copy of a
        step under the same primary key is compared with the copy that is held."""
        g, ep, now, fk, friend = self._scene()
        T = now - 4000                                   # the first versions have been held for more than an hour

        def scene(seed: int):
            k, nk, n2, rk = K(seed), K(seed + 1), K(seed + 2), K(seed + 3)
            A = actor_id(k.pub)
            _dk, _dele, entry = device(A, k, "sig-1", "dev-0", T)
            v1 = make_card(k, next_key_hash=H(nk), recovery_key_hash=H(rk), endpoints=ep, iat=T, device_keys=[entry])
            return k, nk, n2, rk, A, entry, v1

        def held(actor: str) -> list[int]:
            return [c["v"] for c in g.chains[actor]]

        def listed(actor: str, field: str):
            return next(e for e in g.chains[actor][-1]["body"]["keys"] if e["kid"] == "dev-0").get(field)

        # case 1: the copied key lists a device again with another valid_from
        k, nk, n2, rk, A, entry, v1 = scene(100)
        g.learn_chain([v1])
        dropped = make_card(k, prev=v1, endpoints=ep, iat=now - 30)
        self.assertEqual(publish(g, k, "sig-1", A, dropped, now - 30, [v1]), "accepted")
        again = make_card(k, prev=dropped, endpoints=ep, iat=now - 20, device_keys=[dict(entry, valid_from=rfc3339(now - 20))])
        self.assertEqual(publish(g, k, "sig-1", A, again, now - 20, [v1, dropped]), "accepted")
        self.assertEqual((held(A), listed(A, "valid_from")), ([1, 2, 3], rfc3339(now - 20)))
        # the holder's rotation stands on the key event and chains to it: the copied key's valid_from is refused
        # as I12 refuses it, the key event's is registered
        other = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v1, endpoints=ep, iat=now - 10,
                          device_keys=[dict(entry, valid_from=rfc3339(now - 20))])
        self.assertEqual(publish(g, nk, "sig-2", A, other, now - 10, [v1]), "unauthorized")
        stated = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v1, endpoints=ep, iat=now - 10, device_keys=[entry])
        self.assertEqual(publish(g, nk, "sig-2", A, stated, now - 10, [v1]), "accepted")
        self.assertEqual((held(A), listed(A, "valid_from"), primary_kid(g.chains[A][-1])), ([1, 2], rfc3339(T), "sig-2"))

        # case 2: the copied key drops a retired entry
        k, nk, n2, rk, B, entry, v1 = scene(104)
        retired = make_card(k, prev=v1, endpoints=ep, iat=T + 100, device_keys=[dict(entry, valid_until=rfc3339(T + 100))])
        g.learn_chain([v1, retired])
        dropped = make_card(k, prev=retired, endpoints=ep, iat=now - 20)
        self.assertEqual(publish(g, k, "sig-1", B, dropped, now - 20, [v1, retired]), "accepted")
        # over the key event, which states no end for the device, the date is a retirement in the past
        early = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v1, endpoints=ep, iat=now - 10,
                          device_keys=[dict(entry, valid_until=rfc3339(T + 100))])
        self.assertEqual(publish(g, nk, "sig-2", B, early, now - 10, [v1]), "invalid_request")
        # over the holder's own last version, which states it, the rotation is registered at the copied key's v
        stated = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=retired, endpoints=ep, iat=now - 10, device_keys=[entry])
        self.assertEqual(next(e for e in stated["body"]["keys"] if e["kid"] == "dev-0")["valid_until"], rfc3339(T + 100))
        self.assertEqual(publish(g, nk, "sig-2", B, stated, now - 10, [v1, retired]), "accepted")
        self.assertEqual((held(B), listed(B, "valid_until"), primary_kid(g.chains[B][-1])), ([1, 2, 3], rfc3339(T + 100), "sig-2"))

        # a recovery version is compared with its base
        k, nk, n2, rk, C, entry, v1 = scene(111)
        fresh, f2, r2 = K(120), K(121), K(122)
        rotation = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v1, endpoints=ep, iat=T + 100,
                             device_keys=[dict(entry, valid_until=rfc3339(T + 100))])
        g.learn_chain([v1, rotation])
        dropped = make_card(nk, kid="sig-2", prev=rotation, endpoints=ep, iat=now - 20)
        self.assertEqual(publish(g, nk, "sig-2", C, dropped, now - 20, [v1, rotation]), "accepted")
        lower = make_card(fresh, kid="sig-3", next_key_hash=H(f2), recovery_key_hash=H(r2), prev=v1, endpoints=ep, iat=now - 10,
                          recovery=(rk, "recovery-1"), device_keys=[dict(entry, valid_until=rfc3339(T + 100))])
        self.assertEqual(publish(g, fresh, "sig-3", C, lower, now - 10, [v1]), "invalid_request")
        over = make_card(fresh, kid="sig-3", next_key_hash=H(f2), recovery_key_hash=H(r2), prev=rotation, endpoints=ep, iat=now - 10,
                         recovery=(rk, "recovery-1"), device_keys=[entry])
        self.assertEqual(publish(g, fresh, "sig-3", C, over, now - 10, [v1, rotation]), "accepted")
        self.assertEqual((held(C), listed(C, "valid_until"), primary_kid(g.chains[C][-1])), ([1, 2, 3], rfc3339(T + 100), "sig-3"))
        # whatever key it introduces: here the key of the rotation that stands at its v, which dropped the device,
        # while whoever holds a copy of that key listed the device again from another moment
        k, nk, n2, rk, F, entry, v1 = scene(163)
        rotation = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v1, endpoints=ep, iat=T + 100)
        again = make_card(nk, kid="sig-2", prev=rotation, endpoints=ep, iat=T + 200, device_keys=[dict(entry, valid_from=rfc3339(T + 200))])
        g.learn_chain([v1, rotation, again])
        same = make_card(nk, kid="sig-2", next_key_hash=H(K(206)), recovery_key_hash=H(K(207)), prev=v1, endpoints=ep, iat=now - 10,
                         recovery=(rk, "recovery-1"), device_keys=[entry])
        self.assertEqual(publish(g, nk, "sig-2", F, same, now - 10, [v1]), "accepted")
        self.assertEqual((held(F), listed(F, "valid_from")), ([1, 2], rfc3339(T)))

        # case 3: an ordinary version above the latest held one, across a gap in v
        k, nk, n2, rk, D, entry, v1 = scene(123)
        g.learn_chain([v1])
        ahead = renumbered(make_card(k, prev=v1, endpoints=ep, iat=now - 10, device_keys=[dict(entry, valid_from=rfc3339(now - 10))]), 5, k, "sig-1")
        self.assertEqual(publish(g, k, "sig-1", D, ahead, now - 10, [v1]), "unauthorized")
        back = make_card(k, prev=v1, endpoints=ep, iat=now - 10, device_keys=[dict(entry, valid_until=rfc3339(T + 100))])
        self.assertEqual(publish(g, k, "sig-1", D, back, now - 10, [v1]), "invalid_request")
        with self.subTest("behind a rotation handed in with it: compared with the latest held version the rotation's chain keeps"):
            gk, gn, gn2, _rk, G, kept, g1 = scene(210)
            g.learn_chain([g1, make_card(gk, prev=g1, endpoints=ep, iat=T + 100, device_keys=[kept])])
            rotation = make_card(gn, kid="sig-2", next_key_hash=H(gn2), prev=g1, endpoints=ep, iat=now - 20, device_keys=[kept])
            ahead = renumbered(make_card(gn, kid="sig-2", prev=rotation, endpoints=ep, iat=now - 10,
                                         device_keys=[dict(kept, valid_from=rfc3339(now - 10))]), 5, gn, "sig-2")
            self.assertEqual(told(lambda: g.learn_chain([g1, rotation, ahead])), "unauthorized")       # as cards[] bring it
            self.assertEqual((held(G), primary_kid(g.chains[G][-1])), ([1, 2], "sig-1"))
        # case 4: a rotation that follows the latest held version is compared with it
        moved = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v1, endpoints=ep, iat=now - 10,
                          device_keys=[dict(entry, valid_from=rfc3339(now - 10))])
        self.assertEqual(publish(g, nk, "sig-2", D, moved, now - 10, [v1]), "unauthorized")
        back = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v1, endpoints=ep, iat=now - 10,
                         device_keys=[dict(entry, valid_until=rfc3339(T + 100))])
        self.assertEqual(publish(g, nk, "sig-2", D, back, now - 10, [v1]), "invalid_request")
        self.assertEqual(held(D), [1])
        rotation = make_card(nk, kid="sig-2", next_key_hash=H(n2), prev=v1, endpoints=ep, iat=now - 10,
                             device_keys=[dict(entry, valid_until=rfc3339(now - 10))])
        self.assertEqual(publish(g, nk, "sig-2", D, rotation, now - 10, [v1]), "accepted")
        self.assertEqual((held(D), listed(D, "valid_until")), ([1, 2], rfc3339(now - 10)))

        # one step told again under the same primary key is compared with the copy that is held
        k, nk, n2, rk, E, entry, v1 = scene(159)
        g.learn_chain([v1])
        _dk, _dele, second = device(E, k, "sig-1", "dev-1", now - 30)
        v2 = make_card(k, prev=v1, endpoints=ep, iat=now - 30, device_keys=[entry, second])
        self.assertEqual(publish(g, k, "sig-1", E, v2, now - 30, [v1]), "accepted")
        twin = make_card(k, prev=v1, endpoints=ep, iat=now - 20, policy={"visibility": "direct", "contact": "none"},
                         device_keys=[entry, dict(second, valid_from=rfc3339(now - 20))])
        self.assertEqual(publish(g, k, "sig-1", E, twin, now - 20, [v1]), "unauthorized")
        self.assertEqual((held(E), card_digest(g.chains[E][-1]) == card_digest(v2)), ([1, 2], True))

    def test_s1_a_binary_value_has_one_text(self):
        """§6.2: a binary value is the canonical base64url text of its bytes, and whoever decodes one refuses any other
        text of the same bytes: a signature written otherwise verifies under no key, and any other value written
        otherwise is malformed."""
        def other_text(text: str) -> str:
            """The same bytes with a bit set that encodes no byte."""
            alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            self.assertNotEqual(len(text) % 4, 0)
            other = text[:-1] + alphabet[alphabet.index(text[-1]) | 1]
            self.assertNotEqual(other, text)
            return other
        a, b, be = K(135), K(136), EncKey.from_seed(bytes([137] * 32))
        A, B = actor_id(a.pub), actor_id(b.pub)
        book = KeyBook()
        book.add_card(make_card(a))
        bcard = make_card(b, enc=be)
        book.add_card(bcard)
        for size in range(1, 4):                       # a ciphertext whose text has bits that encode no byte
            rec = message_payload(A, "x" * size)
            sign_record(rec, A, "sig-1", a)
            env = envmod.new_envelope(A, B, rec)
            envmod.seal(env, [(B, book.enc_key(B))])
            if len(env["body"]) % 4:
                break
        envmod.sign(env, "sig-1", a)
        self.assertEqual(envmod.open_body(env, B, {"enc-1": be})["id"], rec["id"])
        for where in ("body", "ek"):                   # the wrap's ct is 48 bytes, whose text has no such bit
            aliased = copy.deepcopy(env)
            if where == "body":
                aliased["body"] = other_text(aliased["body"])
            else:
                aliased["enc"]["recipients"][0][where] = other_text(aliased["enc"]["recipients"][0][where])
            envmod.sign(aliased, "sig-1", a)             # the sender signed that text: the Envelope itself verifies
            envmod.verify(aliased, book, ingress=False)
            with self.assertRaises(RecordError) as cm:
                envmod.open_body(aliased, B, {"enc-1": be})
            self.assertEqual((where, cm.exception.code), (where, "invalid_request"))
        # a signed request and a Record signature in another text verify under no key
        gateway = actor_id(K(138).pub, "gateway")
        req = reqmod.make(A, "sig-1", a, "POST /v1/mailbox/sync", gateway, {"cursor": "0", "limit": 5, "wait": 0})
        reqmod.verify(copy.deepcopy(req), "POST /v1/mailbox/sync", gateway, book, reqmod.ReplayCache())
        for no_value in (1.5, 2 ** 60):   # a member that is no value of the protocol (§5): refused, not raised bare
            with self.assertRaises(RecordError) as cm:
                reqmod.verify({**req, "limit": no_value}, "POST /v1/mailbox/sync", gateway, book, reqmod.ReplayCache())
            self.assertEqual(cm.exception.code, "invalid_request")
        req["sig"]["val"] = other_text(req["sig"]["val"])
        with self.assertRaises(RecordError) as cm:
            reqmod.verify(req, "POST /v1/mailbox/sync", gateway, book, reqmod.ReplayCache())
        self.assertEqual(cm.exception.code, "unauthorized")
        rec["sigs"][0]["val"] = other_text(rec["sigs"][0]["val"])
        with self.assertRaises(RecordError) as cm:
            verify_record(rec, book)
        self.assertEqual(cm.exception.code, "unauthorized")


# ---- one kind of findable thing: the block ext["index.v1"] and the query that reads it (Profiles §9.3) -------------

class TestFindable(unittest.TestCase):
    def test_a_tag_is_brought_into_its_one_form(self):
        """§9.3: one leading # dropped, NFKC_Casefold, then letters, digits and marks of any script with - and _ after
        the first, 1 to 32 of them; what has no such form is not a tag."""
        from aep import record as recmod
        for text, tag in (("#Bicycle", "bicycle"), ("ＢＩＫＥ", "bike"), ("Straße", "strasse"), ("자전거", "자전거"),
                          ("used_goods", "used_goods"), ("brand-giant", "brand-giant"), ("ab­", "ab"), ("x" * 32, "x" * 32)):
            self.assertEqual(recmod.index_tag(text), tag, text)
        for text in ("bike shop", "-x", "_x", "x" * 33, "##bike", "ㅤ", "", "bike!", "m²x" + "y" * 30):
            self.assertIsNone(recmod.index_tag(text), text)

    def test_the_block_is_refused_unless_in_its_one_form(self):
        """§9.3: a Record whose block breaks the rule is malformed (invalid_request) everywhere, never repaired."""
        k = K(151)
        A = actor_id(k.pub)

        def listing(block):
            rec = new_record(A, "listing", {"kind": "used_product", "title": "bike"}, ttl=86400, summary="Used road bike")
            rec["profile"] = "exchange.v1"
            rec["ext"] = {"index.v1": block}
            return sign_record(rec, A, "sig-1", k)
        check_shape(listing({"tags": ["used_goods", "bicycle", "자전거", "brand-giant"], "region": ["KR-26", "KR"]}))
        check_shape(listing({"tags": [f"t{i}" for i in range(16)], "region": ["KR-26", "KR-11", "JP-13"]}))
        check_shape(listing({}))
        check_shape(listing({"region": ["KR-99"]}))   # in form; whether ISO lists it is an Index's MAY (§9.3)
        for block in ({"tags": ["Bicycle"]}, {"tags": ["bike shop"]}, {"tags": ["x" * 33]}, {"tags": ["#bike"]},
                      {"tags": ["bike", "bike"]}, {"tags": [f"t{i}" for i in range(17)]}, {"tags": "bike"}, {"tags": [3]},
                      {"region": ["KR-26", "KR-11", "JP-13", "US"]}, {"region": ["KR-SEOUL"]}, {"region": ["kr-26"]},
                      {"region": ["KR", "KR"]}, {"region": "KR-26"}, "bike"):
            with self.assertRaises(RecordError, msg=block) as cm:
                check_shape(listing(block))
            self.assertEqual(cm.exception.code, "invalid_request", block)

    def test_world_and_near_in_the_block(self):
        """§9.3: `near` is one to three different places, each latitude,longitude with
        exactly one digit after the point in its one spelling; `world` is true and stands alone, with no region and no
        near beside it. A block that breaks either is malformed everywhere, by the schema and by check_index_block
        alone, as a tag out of its form is."""
        from aep import geo
        from aep.record import check_index_block
        k = K(151)
        A = actor_id(k.pub)

        def notice(block):
            rec = new_record(A, "payload", {"content_type": "application/aep.notice+json", "data": {"direction": "offer"}},
                             ttl=86400, summary="Used folding bicycle")
            rec["ext"] = {"index.v1": block}
            return sign_record(rec, A, "sig-1", k)
        for block in ({"region": ["US-CA"], "near": ["37.8,-122.4"]},
                      {"region": ["US-CA"], "near": ["38.0,-122.5", "37.8,-122.3", "37.3,-121.9"]},
                      {"world": True}, {"world": True, "tags": ["translation"]}, {"near": ["37.8,-122.4"]},
                      {"region": ["AU-NSW"], "near": ["-33.9,151.2"]}, {"region": ["NO"], "near": ["90.0,0.0"]},
                      {"region": ["FJ"], "near": ["0.0,180.0"]}):
            check_shape(notice(block))
        for block in ({"region": ["US-CA"], "near": ["37.85,-122.4"]}, {"region": ["US-CA"], "near": ["37,-122"]},
                      {"region": ["US-CA"], "near": ["90.1,0.0"]}, {"region": ["US-CA"], "near": ["0.0,180.1"]},
                      {"region": ["US-CA"], "near": ["+37.8,-122.4"]}, {"region": ["US-CA"], "near": ["-0.0,10.0"]},
                      {"region": ["US-CA"], "near": ["037.8,-122.4"]}, {"region": ["US-CA"], "near": ["0.0,-180.0"]},
                      {"region": ["US-CA"], "near": ["90.0,10.0"]}, {"region": ["US-CA"], "near": ["37.8, -122.4"]},
                      {"region": ["US-CA"], "near": ["37.8,-122.4"] * 2}, {"region": ["US-CA"], "near": []},
                      {"region": ["US-CA"], "near": ["38.0,-122.5", "37.8,-122.3", "37.3,-121.9", "37.8,-122.4"]},
                      {"region": ["US-CA"], "near": "37.8,-122.4"}, {"region": ["US-CA"], "near": [378]},
                      {"world": True, "near": ["37.8,-122.4"]}, {"world": True, "region": ["US"]}, {"world": False}):
            with self.assertRaises(RecordError, msg=block) as cm:
                check_shape(notice(block))
            self.assertEqual(cm.exception.code, "invalid_request", block)
            with self.assertRaises(RecordError, msg=block):
                check_index_block({"ext": {"index.v1": block}})
        self.assertEqual((geo.NEAR_KM_MIN, geo.NEAR_KM_MAX, geo.NEAR_KM_DEFAULT), (20, 100, 20))

    def test_a_place_pattern_in_the_schema_accepts_what_parse_point_accepts(self):
        """The schema's Place states the one spelling of a place as a pattern; it accepts exactly what aep.geo's
        parse_point accepts, every tenth of a degree of latitude and of longitude with the edge values of the other."""
        from aep import geo
        place = schema.defs()["Place"]["pattern"]
        tenths = lambda lo, hi: [f"{i / 10:.1f}" for i in range(lo * 10, hi * 10 + 1)]   # noqa: E731
        texts = [f"{lat},{lon}" for lat in tenths(-90, 90)
                 for lon in ("-180.0", "-179.9", "-0.1", "0.0", "0.1", "179.9", "180.0", "-0.0", "122.4")]
        texts += [f"{lat},{lon}" for lon in tenths(-180, 180) for lat in ("-90.0", "-89.9", "-0.0", "0.0", "37.8", "89.9", "90.0")]
        texts += ["037.8,-122.4", "37.8,-0122.4", "+37.8,-122.4", "37.85,-122.4", "37,-122", "37.8, -122.4", "37.8,-122.4,",
                  " 37.8,-122.4", "37.8,-122.4\n", "90.0,-0.0", "-90.0,0.0", "1e1,2.0", "37.8;-122.4", ""]
        for text in texts:
            self.assertEqual(schema._search(place, text) is not None, geo.parse_point(text) is not None, text)

    def _index(self, seed):
        """An Index holding one public Card (a capability tagged legal; the block's tag translation, region KR-11), and
        filed(...), which publishes a Record of that Card's Actor, checks the Index's answer and returns the Record."""
        gw = Gateway("http://127.0.0.1:1", "x.agent")
        k = K(seed)
        card = make_card(k, endpoints=[{"kind": "relay", "gateway": gw.id, "url": gw.url + "/v1"}],
                         policy={"visibility": "public", "contact": "open"},
                         capabilities=[{"name": "com.example.translate", "description": "KO to EN", "tags": ["legal"]}])
        card["ext"] = {"index.v1": {"tags": ["translation"], "region": ["KR-11"]}}
        resign(card, k, "sig-1", parse_ts(card["iat"]))
        env = envmod.new_envelope(card["issuer"], gw.id, card, ttl=3600)
        envmod.sign(env, "sig-1", k)
        self.assertEqual(gw.send(env), "accepted")
        A = card["issuer"]

        def filed(rtype, body, summary, block=None, rid=None, v=1, answer="accepted"):
            rec = new_record(A, rtype, body, ttl=86400, summary=summary, rid=rid, v=v)
            if rtype != "payload":
                rec["profile"] = "exchange.v1"
            if block is not None:
                rec["ext"] = {"index.v1": block}
            sign_record(rec, A, "sig-1", k)
            self.assertEqual(publish(gw, k, "sig-1", A, rec), answer, summary)
            return rec
        return gw, card, filed

    def test_query_reads_the_block(self):
        """§9.3, §14.0: tag, region (a country finds its subdivisions and a subdivision its country's Records; a listing's
        location stands in for a missing region), content_type, text over the tags, the price keys of exchange.v1, newest first by first filing, and
        since with newest, oldest first."""
        gw, card, filed = self._index(152)
        A = card["issuer"]

        bike = filed("listing", {"kind": "used_product", "title": "Road bike", "price": {"amount": "480000", "currency": "KRW"}},
                     "Used road bike in Busan", {"tags": ["used_goods", "bicycle", "자전거"], "region": ["KR-26"]})
        desk = filed("listing", {"kind": "product", "title": "Desk", "price": {"amount": "10000", "currency": "USD"}},
                     "Standing desk", {"tags": ["goods"], "region": ["KR-11"]})
        old = filed("listing", {"kind": "used_product", "title": "Bike", "location": "KR-26"}, "Old bike, no tags")
        hire = filed("signal", {"intent": "seeking", "objective": "Backend engineer, remote", "budget": {"amount": "450000", "currency": "KRW"}},
                     "Hiring a backend engineer", {"tags": ["job"], "region": ["KR"]})
        # a room's listing is filed only by the Gateway that hosts the room, and this one hosts none (§10.5): a payload
        # of another content type stands in for one in what follows
        filed("payload", {"content_type": "application/aep.room+json",
                          "data": {"ctx": f"{A}/01JC7X0000000000000000RM09@1", "read": "public", "write": "members", "join": "open"}},
              "Seoul jobs room", {"tags": ["job"]}, answer="invalid_request")
        room = filed("payload", {"content_type": "application/aep.message+json", "data": {"text": "jobs around Seoul"},
                                 "": {"amount": "450000", "currency": "KRW"}},   # no price an Index reads (§9.3)
                     "Seoul jobs", {"tags": ["job"]})

        def ask(flt, **more):
            return gw.query({"filter": flt, **more})

        def ids(flt, **more):
            return [it["record"]["id"] for it in ask(flt, **more)["items"]]

        def refused(flt):
            with self.assertRaises(Problem, msg=flt) as cm:
                ask(flt)
            return cm.exception.code
        everything = [room["id"], hire["id"], old["id"], desk["id"], bike["id"], card["id"]]
        self.assertEqual(ids({}), everything)                                       # newest first by first filing
        filed("listing", {"kind": "used_product", "title": "Road bike", "price": {"amount": "470000", "currency": "KRW"}},
              "Used road bike in Busan", {"tags": ["used_goods", "bicycle", "자전거"], "region": ["KR-26"]}, rid=bike["id"], v=2)
        self.assertEqual(ids({}), everything)                                       # a later version keeps its place
        self.assertEqual(ids({"tag": "bicycle"}), [bike["id"]])
        self.assertEqual(ids({"tag": "#Bicycle 자전거"}), [bike["id"]])              # the filter's tags are folded too
        self.assertEqual(ids({"tag": "bicycle goods"}), [])                         # every tag, exactly
        self.assertEqual(ids({"tag": "bicy"}), [])
        self.assertEqual(ids({"tag": "job"}), [room["id"], hire["id"]])
        self.assertEqual(ids({"tag": "legal"}), [card["id"]])                       # a capability's tags are a Card's tags
        self.assertEqual(ids({"tag": "translation"}), [card["id"]])
        self.assertEqual(refused({"tag": "a b c d e"}), "invalid_request")          # four groups at most (§9.3)
        self.assertEqual(refused({"tag": "-x"}), "invalid_request")
        # the listing's location stands in; a subdivision's search also answers what is scoped to its country (hire)
        self.assertEqual(ids({"region": "KR-26"}), [hire["id"], old["id"], bike["id"]])
        self.assertEqual(ids({"region": "KR"}), [hire["id"], old["id"], desk["id"], bike["id"], card["id"]])
        self.assertEqual(ids({"region": "KR-11"}), [hire["id"], desk["id"], card["id"]])
        self.assertEqual(ids({"region": "JP"}), [])
        self.assertEqual(ids({"actor_type": "agent", "region": "KR"}), [card["id"]])  # region is every type's now
        for bad in ("kr-26", "KR-SEOUL", "Busan"):
            self.assertEqual(refused({"region": bad}), "invalid_request")
        self.assertEqual(ids({"content_type": "application/aep.message+json"}), [room["id"]])
        self.assertEqual(ids({"content_type": "application/aep.room+json"}), [])
        self.assertEqual(ids({"text": "자전거"}), [bike["id"]])                     # text reads the tags
        self.assertEqual(ids({"text": "BUSAN"}), [bike["id"]])                      # compared in NFKC_Casefold
        self.assertEqual(ids({"text": "seoul", "type": "payload"}), [room["id"]])   # a payload's summary
        self.assertEqual(ids({"currency": "KRW"}), [hire["id"], bike["id"]])
        self.assertEqual(ids({"currency": "KRW", "price_max": "460000"}), [hire["id"]])
        self.assertEqual(ids({"currency": "KRW", "price_min": "460000"}), [bike["id"]])
        self.assertEqual(ids({"currency": "USD", "price_min": "10000", "price_max": "10000"}), [desk["id"]])
        for bad in ({"price_max": "460000"}, {"currency": "KRW", "price_max": "4.5"}, {"currency": "KRW", "price_min": "-1"}):
            self.assertEqual(refused(bad), "invalid_request")
        self.assertEqual(refused({"colour": "red"}), "unsupported")
        # newest and since: a watcher keeps newest and reads only what was filed after it, oldest first
        first = ask({"type": "listing"})
        self.assertIsInstance(first["newest"], str)
        self.assertEqual(ids({"type": "listing", "since": first["newest"]}), [])
        later = [filed("listing", {"kind": "used_product", "title": f"Bike {i}"}, f"Bike {i}", {"tags": ["bicycle"]}) for i in range(3)]
        self.assertEqual(ids({"type": "listing", "since": first["newest"]}), [r["id"] for r in later])
        self.assertEqual(ids({"tag": "bicycle", "since": first["newest"]}), [r["id"] for r in later])
        page = ask({"type": "listing", "since": first["newest"]}, limit=2)
        self.assertEqual([it["record"]["id"] for it in page["items"]], [r["id"] for r in later[:2]])
        rest = ask({"type": "listing", "since": first["newest"]}, limit=2, cursor=page["next_cursor"])
        self.assertEqual(([it["record"]["id"] for it in rest["items"]], rest.get("next_cursor")), ([later[2]["id"]], None))
        self.assertEqual(ids({"type": "listing", "since": page["newest"]}), [])     # the first answer's newest
        page = ask({"type": "listing"}, limit=2)                                    # newest first, page after page
        self.assertEqual([it["record"]["id"] for it in page["items"]], [later[2]["id"], later[1]["id"]])
        self.assertEqual(ids({"type": "listing"}, cursor=page["next_cursor"], limit=2), [later[0]["id"], old["id"]])
        self.assertEqual(refused({"since": "yesterday"}), "invalid_request")
        # A negative amount is a Money of §6 but no price an Index reads (§14.0), as Dunia's implementation's Index has it.
        filed("listing", {"kind": "product", "title": "Refund", "price": {"amount": "-500", "currency": "KRW"}}, "A refund")
        self.assertEqual(ids({"currency": "KRW"}), [hire["id"], bike["id"]])
        self.assertEqual(ids({"currency": "KRW", "price_max": "460000"}), [hire["id"]])

    def test_query_reads_the_block_bay_area(self):
        """The Bay Area twin of test_query_reads_the_block (every place-bound fixture runs on both bases of
        vectors/bases.json). Same shape, San Francisco and USD in place of Busan/Seoul and KRW."""
        gw, card, filed = self._index(159)
        A = card["issuer"]

        bike = filed("listing", {"kind": "used_product", "title": "Road bike", "price": {"amount": "2499", "currency": "USD"}},
                     "Used road bike in San Francisco", {"tags": ["used", "bicycle", "folding"], "region": ["US-CA"]})
        desk = filed("listing", {"kind": "product", "title": "Desk", "price": {"amount": "10000", "currency": "USD"}},
                     "Standing desk", {"tags": ["goods"], "region": ["US-NY"]})
        old = filed("listing", {"kind": "used_product", "title": "Bike", "location": "US-CA"}, "Old bike, no tags")
        hire = filed("signal", {"intent": "seeking", "objective": "Backend engineer, remote", "budget": {"amount": "45000000", "currency": "USD"}},
                     "Hiring a backend engineer", {"tags": ["job"], "region": ["US"]})
        filed("payload", {"content_type": "application/aep.room+json",
                          "data": {"ctx": f"{A}/01JC7X0000000000000000RM11@1", "read": "public", "write": "members", "join": "open"}},
              "San Francisco jobs room", {"tags": ["job"]}, answer="invalid_request")
        room = filed("payload", {"content_type": "application/aep.message+json", "data": {"text": "jobs around San Francisco"}},
                     "San Francisco jobs", {"tags": ["job"]})

        def ids(flt, **more):
            return [it["record"]["id"] for it in gw.query({"filter": flt, **more})["items"]]

        def refused(flt):
            with self.assertRaises(Problem, msg=flt) as cm:
                gw.query({"filter": flt})
            return cm.exception.code
        everything = [room["id"], hire["id"], old["id"], desk["id"], bike["id"], card["id"]]
        self.assertEqual(ids({}), everything)
        self.assertEqual(ids({"tag": "bicycle"}), [bike["id"]])
        self.assertEqual(ids({"tag": "bicycle folding"}), [bike["id"]])
        self.assertEqual(ids({"tag": "bicycle goods"}), [])                          # every tag, exactly
        self.assertEqual(ids({"tag": "job"}), [room["id"], hire["id"]])
        self.assertEqual(ids({"tag": "legal"}), [card["id"]])                        # a capability's tags are a Card's tags
        # the listing's location stands in; a subdivision's search also answers what is scoped to its country (hire)
        self.assertEqual(ids({"region": "US-CA"}), [hire["id"], old["id"], bike["id"]])
        self.assertEqual(ids({"region": "US"}), [hire["id"], old["id"], desk["id"], bike["id"]])
        self.assertEqual(ids({"region": "US-NY"}), [hire["id"], desk["id"]])
        self.assertEqual(ids({"region": "KR"}), [card["id"]])                        # _index()'s own Card is KR-11
        self.assertEqual(ids({"actor_type": "agent", "region": "KR"}), [card["id"]])  # region is every type's now
        for bad in ("us-ca", "US-CALIFORNIA", "San Francisco"):
            self.assertEqual(refused({"region": bad}), "invalid_request")
        self.assertEqual(ids({"content_type": "application/aep.message+json"}), [room["id"]])
        self.assertEqual(ids({"content_type": "application/aep.room+json"}), [])
        self.assertEqual(ids({"text": "bicycle"}), [bike["id"]])                     # text reads the tags
        self.assertEqual(ids({"text": "FRANCISCO"}), [room["id"], bike["id"]])       # compared in NFKC_Casefold
        self.assertEqual(ids({"text": "francisco", "type": "payload"}), [room["id"]])  # a payload's summary
        self.assertEqual(ids({"currency": "USD"}), [hire["id"], desk["id"], bike["id"]])
        self.assertEqual(ids({"currency": "USD", "price_max": "10000"}), [desk["id"], bike["id"]])
        self.assertEqual(ids({"currency": "USD", "price_min": "45000000"}), [hire["id"]])
        self.assertEqual(ids({"currency": "KRW"}), [])                               # a filter in one currency never
        self.assertEqual(refused({"colour": "red"}), "unsupported")                  # finds the other base's notice

    NOTICE = "application/aep.notice+json"
    BASES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "vectors", "bases.json")

    def test_containment_near_and_the_three_sentences_on_both_bases(self):
        """§9.3 on both bases of vectors/bases.json: a notice at every place of the base, one scoped to the country
        with no place, one scoped to the country at the second home's place, and one scoped to the world. With near,
        a Record that carries a place is answered by its distance alone, whatever its code, beside a subdivision or
        the country; one that carries none by its scope beside a region, and not at all by near alone. A region alone
        answers by scope with containment, places included."""
        from aep.geo import distance_km
        with open(self.BASES, encoding="utf-8") as f:
            bases = json.load(f)
        for seed, (key, base) in enumerate(bases["bases"].items()):
            with self.subTest(base=key):
                gw, _, filed = self._index(171 + seed)

                def notice(title, block):
                    return filed("payload", {"content_type": self.NOTICE, "data": {"direction": "offer"}}, title,
                                 {"tags": ["bicycle"], **block})["id"]
                at = {p["name"]: notice(p["name"], {"region": [p["region"]], "near": [p["point"]]}) for p in base["places"]}
                wide = notice("country-wide", {"region": [base["country"]]})
                far = next(p for p in base["places"] if "second home" in p["role"])   # San Jose, 71 km; Busan, 331 km
                wide_at = notice("country-wide, with a place", {"region": [base["country"]], "near": [far["point"]]})
                world = notice("world", {"world": True})

                def ids(flt):
                    return {it["record"]["id"] for it in gw.query({"filter": {"content_type": self.NOTICE, **flt}, "limit": 100})["items"]}

                def within(point, km):
                    return {at[p["name"]] for p in base["places"] if distance_km(point, p["point"]) <= km} | \
                        ({wide_at} if distance_km(point, far["point"]) <= km else set())
                home = base["places"][0]                                        # San Francisco; Seoul
                for km in (20, 50, 90):
                    self.assertEqual(ids({"near": home["point"], "km": str(km)}), within(home["point"], km), km)
                    for code in (home["region"], base["country"]):
                        self.assertEqual(ids({"near": home["point"], "km": str(km), "region": code}),
                                         within(home["point"], km) | {wide, world}, (km, code))
                self.assertEqual(ids({"near": home["point"]}), within(home["point"], 20))   # km is 20 when left out
                area = base["named_area"]
                self.assertEqual(ids({"near": area["point"], "km": str(area["km"])}), within(area["point"], area["km"]))
                self.assertEqual(ids({"region": home["region"]}),
                                 {at[p["name"]] for p in base["places"] if p["region"] == home["region"]} | {wide, wide_at, world})
                self.assertEqual(ids({"region": base["country"]}), set(at.values()) | {wide, wide_at, world})
                self.assertEqual(ids({"region": "FR"}), {world})               # the world is in every region
                self.assertEqual(ids({}), set(at.values()) | {wide, wide_at, world})
                point = {p["name"]: p["point"] for p in base["places"]}
                if key == "bay_area":   # Los Angeles is US-CA, found by the region alone and left out beside near
                    self.assertIn(at["Los Angeles"], ids({"region": "US-CA"}))
                    self.assertNotIn(at["Los Angeles"], ids({"near": point["San Francisco"], "km": "90", "region": "US-CA"}))
                else:                   # Incheon (KR-28) from Seoul with KR-11; Gimhae (KR-48) from Busan (KR-26)
                    self.assertNotIn(at["Incheon"], ids({"region": "KR-11"}))
                    self.assertIn(at["Incheon"], ids({"near": point["Seoul"], "km": "50", "region": "KR-11"}))
                    self.assertIn(at["Gimhae"], ids({"near": point["Busan"], "region": "KR-26"}))

    def test_the_query_takes_groups_places_and_km_in_their_form(self):
        """§9.3: tag is one to four groups apart by white space, the tags of a group apart by |, at most five a group and
        eight in all, and a Record matches when it carries a tag of every group; near is one place in its one spelling,
        km a whole number from 20 to 100 beside it, 20 when left out; a region the regions file does not hold is
        refused; anything else is invalid_request, and the words never repeat a place."""
        from aep.geo import near_km
        from aep.record import tag_groups
        gw, card, filed = self._index(173)

        def notice(title, tags, **block):
            return filed("payload", {"content_type": self.NOTICE, "data": {"direction": "offer"}}, title,
                         {"tags": tags, "region": ["US-CA"], **block})["id"]
        sf = notice("Used folding bicycle", ["bicycle", "used", "folding"], near=["37.8,-122.4"])
        kr = notice("자전거 팝니다", ["자전거", "중고"], near=["37.8,-122.3"])
        bike = notice("Road bike", ["bike"])

        def ids(flt):
            return [it["record"]["id"] for it in gw.query({"filter": {"content_type": self.NOTICE, **flt}})["items"]]

        def refused(flt):
            with self.assertRaises(Problem, msg=flt) as cm:
                gw.query({"filter": flt})
            self.assertEqual(cm.exception.code, "invalid_request", flt)
            return cm.exception.detail
        self.assertEqual(ids({"tag": "bicycle|bike|자전거"}), [bike, kr, sf])
        self.assertEqual(ids({"tag": "bicycle|bike|자전거 used|중고"}), [kr, sf])
        self.assertEqual(ids({"tag": "중고|used bike|자전거|bicycle"}), [kr, sf])   # the order written changes nothing
        self.assertEqual(ids({"tag": "bicycle used folding"}), [sf])                  # groups of one: every tag required
        self.assertEqual(ids({"tag": "bicycle|bike|자전거", "near": "37.8,-122.4"}), [kr, sf])   # bike has no place
        self.assertEqual(ids({"tag": "a|b|c|d|e f g h"}), [])                         # 4 groups, 8 tags: taken
        self.assertEqual(tag_groups("#Bicycle|BIKE 자전거"), [["bicycle", "bike"], ["자전거"]])
        # white space is Unicode's White_Space, for text as for tag: U+3000 parts words, U+001C does not
        self.assertEqual(ids({"text": "folding\u3000used"}), [sf])
        self.assertEqual(ids({"text": "folding\x1cused"}), [])
        for bad in ("a b c d e", "a|b|c|d|e|f", "a|b|c|d|e f|g h i", "a||b", "|a", "a|", "bike| bicycle", "", "  "):
            self.assertIsNone(tag_groups(bad), bad)
            refused({"tag": bad})
        self.assertEqual([near_km(t) for t in (None, "20", "55", "100")], [20, 20, 55, 100])
        for bad in ("19", "101", "20.0", "+20", "020", "", " 20", "1e2", "-20", "0"):
            self.assertIsNone(near_km(bad), bad)
            refused({"near": "37.8,-122.4", "km": bad})
        refused({"km": "50"})                                                          # km goes with near
        for key in ("type", "actor_type", "capability", "profile", "issuer", "text"):
            refused({key: ""})                                                         # an empty value is no key left out
        self.assertEqual([told(lambda: gw.query({"filter": f})) for f in ([], "type", 5)], ["invalid_request"] * 3)
        self.assertEqual(len(gw.query({"filter": None})["items"]), len(gw.query({})["items"]))
        query_def = schema.defs()["QueryRequest"]                                      # and the schema says so
        self.assertIsNotNone(schema.problem({"filter": {"km": "50"}}, query_def))
        self.assertIsNone(schema.problem({"filter": {"near": "37.8,-122.4", "km": "50"}}, query_def))
        for bad in ("37.85,-122.4", "37,-122", "90.1,0.0", "0.0,180.1", "+37.8,-122.4", "-0.0,10.0", "037.8,-122.4",
                    "0.0,-180.0", "90.0,10.0", "37.8, -122.4", "37.8,-122.4 37.7,-122.4", ""):
            self.assertNotIn(bad or "\0", refused({"near": bad}), bad)                 # never repeated in the words
        for code in ("US-CA", "XK", "KR-42", "KR-45"):
            gw.query({"filter": {"region": code}})
        for code in ("US-SF", "KR-51", "KR-52", "ZZ-999", "IC", "FR-CP"):
            self.assertIn(code, refused({"region": code}))
        self.assertIn("write VI instead", refused({"region": "US-VI"}))               # CLDR names the code to write instead
        refused({"direction": "sell"})

    def test_the_index_files_a_notice_by_its_rules(self):
        """§9.3: an Index refuses a region the regions file does not hold in any Record it files, a public Card
        among them, naming the code to write instead where the file has one; it files no notice that is not one, none
        whose exp is further ahead than its longest life (the standard's ceiling, 90 days), none over 8 KiB signed. A
        notice's direction and amount are what direction and the price keys read."""
        gw, card, filed = self._index(174)
        A = card["issuer"]

        def notice(title, region, answer="accepted", days=14, data=None, **block):
            rec = new_record(A, "payload", {"content_type": self.NOTICE, "data": data or {"direction": "offer"}},
                             ttl=days * 86400, summary=title)
            rec["ext"] = {"index.v1": {"tags": ["goods"], "region": region, **block}}
            sign_record(rec, A, "sig-1", K(174))
            got = publish(gw, K(174), "sig-1", A, rec)
            self.assertEqual(got, answer, (title, region))
            return rec
        for code in ("US-CA", "XK", "KR-42", "KR-45"):
            notice(f"in {code}", [code])
        for code in ("US-SF", "KR-51", "KR-52", "ZZ-999", "IC", "FR-CP", "US-VI"):
            notice(f"in {code}", [code], "invalid_request")
        with self.assertRaises(Problem) as cm:
            gw.index_record({**notice("in US-CA again", ["US-CA"]), "ext": {"index.v1": {"region": ["US-VI"]}}})
        self.assertIn("write VI instead", cm.exception.detail)
        notice("ninety days", ["US-CA"], days=90)
        notice("ninety-one days", ["US-CA"], "invalid_request", days=91)
        notice("no direction", ["US-CA"], "invalid_request", data={"title": "x"})
        # the six slots at their longest stay under 8 KiB (vectors/notices.json's worst case), so a notice passes the
        # bound only by its frame: here a Record it carries in attached[]
        big = new_record(A, "payload", {"content_type": self.NOTICE, "data": {"direction": "offer", "description": "\U00010900" * 1000}},
                         ttl=86400, summary="\U00010900" * 280)
        big["ext"] = {"index.v1": {"tags": [chr(0x10900 + i) * 32 for i in range(16)], "region": ["US-CA"]}}
        big["attached"] = [card]
        sign_record(big, A, "sig-1", K(174))
        self.assertGreater(len(canon.canonical(big)), 8192)
        self.assertEqual(publish(gw, K(174), "sig-1", A, big), "payload_too_large")
        sold = notice("Used folding bicycle", ["US-CA"], data={"direction": "offer", "amount": {"amount": "44999", "currency": "USD"}})
        wanted = notice("Bicycle wanted", ["US-CA"], data={"direction": "want", "amount": {"amount": "48000000", "currency": "KRW"}})

        def ids(flt):
            return [it["record"]["id"] for it in gw.query({"filter": {"content_type": self.NOTICE, **flt}})["items"]]
        self.assertEqual(ids({"currency": "USD", "price_max": "45000"}), [sold["id"]])
        self.assertEqual(ids({"currency": "USD", "price_max": "44998"}), [])
        self.assertEqual(ids({"currency": "KRW"}), [wanted["id"]])                     # one currency, never the other's
        self.assertEqual(ids({"direction": "want"}), [wanted["id"]])
        self.assertIn(sold["id"], ids({"direction": "offer"}))
        self.assertEqual(len(gw.query({"filter": {"direction": "want"}})["items"]), 2)   # a Card has no direction
        # a public Card is filed in the Index, so its regions are held to the file as well
        k = K(175)
        bad = make_card(k, endpoints=[{"kind": "relay", "gateway": gw.id, "url": gw.url + "/v1"}],
                        policy={"visibility": "public", "contact": "open"})
        bad["ext"] = {"index.v1": {"region": ["US-SF"]}}
        resign(bad, k, "sig-1", parse_ts(bad["iat"]))
        env = envmod.new_envelope(bad["issuer"], gw.id, bad, ttl=3600)
        envmod.sign(env, "sig-1", k)
        self.assertEqual(told(lambda: gw.send(env)), "invalid_request")

    def test_a_learnt_public_card_is_listed_only_with_codes_of_the_regions_file(self):
        """§9.3: an Index refuses a region the regions file does not hold in any Record it files, a public Card among
        them, and a public Card it learns (its chain on a send, or told by a peer) is filed as one registered here is:
        with a code the file does not hold it is not listed, and its chain is learnt all the same, since its keys stay
        usable for messaging."""
        gw = Gateway("http://127.0.0.1:1", "x.agent")
        elsewhere = [{"kind": "relay", "gateway": gw.id, "url": "https://elsewhere.example/v1"}]

        def learnt(seed, codes):
            k = K(seed)
            card = make_card(k, endpoints=copy.deepcopy(elsewhere), policy={"visibility": "public", "contact": "open"})
            card["ext"] = {"index.v1": {"region": codes}}
            resign(card, k, "sig-1", parse_ts(card["iat"]))
            self.assertEqual(gw.learn_chain([card])["id"], card["id"])
            return card, k
        guessed, k = learnt(178, ["US-SF"])
        good, _ = learnt(179, ["US-CA"])
        self.assertEqual([it["record"]["id"] for it in gw.query({"filter": {"region": "US"}})["items"]], [good["id"]])
        self.assertEqual([it["record"]["id"] for it in gw.query({"filter": {}})["items"]], [good["id"]])
        note = new_record(guessed["issuer"], "payload", {"content_type": "text/plain", "data": "hi"}, ttl=3600)
        sign_record(note, guessed["issuer"], "sig-1", k)
        verify_record(copy.deepcopy(note), gw.keys)              # its keys are learnt: its messages verify

    def test_a_watcher_misses_nothing_filed_while_it_paged(self):
        """§9.3: a watcher keeps the newest of the first answer of a list (the one asked without cursor) and asks with
        it once it has read the list to the end. Records filed while it paged come again, and none is missed, whether
        the list is read newest first or, with since, oldest first; the last answer's newest would miss them."""
        gw, _, filed = self._index(153)

        def goods(name):
            return filed("listing", {"kind": "product", "title": name}, name, {"tags": ["goods"]})["id"]

        def read_to_end(flt, filing_while_paging):
            seen, cursor, keep = [], None, None
            while True:
                answer = gw.query({"filter": flt, "limit": 2, **({"cursor": cursor} if cursor else {})})
                keep = answer["newest"] if keep is None else keep
                seen += [it["record"]["id"] for it in answer["items"]]
                cursor = answer.get("next_cursor")
                if not cursor:
                    return seen, keep
                if filing_while_paging:
                    filing_while_paging.pop(0)()

        everything = [goods(f"p{i}") for i in range(5)]

        def later():
            everything.append(goods(f"q{len(everything) - 5}"))
        seen, keep = read_to_end({"tag": "goods"}, [later, later])    # newest first: q0 and q1 go onto pages read already
        self.assertEqual(seen, everything[4::-1])
        later()
        later()
        new, keep = read_to_end({"tag": "goods", "since": keep}, [later])   # with since, oldest first: q4 comes twice
        seen += new
        new, keep = read_to_end({"tag": "goods", "since": keep}, [])
        seen += new
        self.assertEqual((set(seen), len(everything)), (set(everything), 7 + 3))

    def test_the_query_and_the_filing_at_their_edges(self):
        """§9.3, §10.5, §14.0: a block whose region is empty names no place, so a listing's location stands in; a tag
        key with no tag is refused; a Gateway that hosts no room files no room's listing, whoever issues it (§10.5: the
        Gateway that hosts a room files a listing of it once the room says its issuer is a controller of its current
        version, and refuses any other, a listing of a room it does not host included)."""
        gw, card, filed = self._index(154)
        A = card["issuer"]
        sofa = filed("listing", {"kind": "used_product", "title": "Sofa", "location": "KR-26"}, "Sofa", {"tags": ["sofa"], "region": []})
        self.assertEqual([it["record"]["id"] for it in gw.query({"filter": {"region": "KR-26"}})["items"]], [sofa["id"]])
        for flt in ({"tag": ""}, {"tag": "   "}):
            with self.assertRaises(Problem, msg=flt) as cm:
                gw.query({"filter": flt})
            self.assertEqual(cm.exception.code, "invalid_request", flt)
        other = actor_id(K(155).pub)

        def room(ctx_issuer, answer):
            return filed("payload", {"content_type": "application/aep.room+json",
                                     "data": {"ctx": f"{ctx_issuer}/01JC7X0000000000000000RM10@1", "read": "public",
                                              "write": "members", "join": "open"}}, f"room of {ctx_issuer}", answer=answer)
        room(A, "invalid_request")
        room(other, "invalid_request")
        listed = gw.query({"filter": {"content_type": "application/aep.room+json"}})["items"]
        self.assertEqual([it["record"]["id"] for it in listed], [])
        # a Record that a held Record of its issuer supersedes is not listed (Core 6.1, its reference pinned),
        # in either order of filing and after the superseding one has run out; another issuer's supersedes is ignored
        # (§20 row 12)
        ka, kb = K(38), K(39)
        P, Q = actor_id(ka.pub), actor_id(kb.pub)
        T = now_ts()

        def notice(issuer, key, summary, ttl=86400, **kw):
            r = new_record(issuer, "payload", {"content_type": "application/aep.notice+json", "data": {"direction": "offer"}},
                           ttl=ttl, summary=summary, ext={"index.v1": {"tags": ["bicycle"], "region": ["US-CA"]}}, iat=T, **kw)
            return sign_record(r, issuer, "sig-1", key, signed_at=T)

        def bikes(index, at=T):
            return [it["record"]["summary"] for it in index.query({"filter": {"tag": "bicycle"}}, now=at)["items"]]
        old = notice(P, ka, "old bike")
        for case, (issuer, key), ttl, at, want in (("superseding filed first", (P, ka), 86400, T, ["new bike"]),
                                                   ("another issuer's", (Q, kb), 86400, T, ["new bike", "old bike"]),
                                                   ("superseding run out", (P, ka), 60, T + 120, [])):
            index = Gateway("http://127.0.0.1:1", "x.agent")
            new = notice(issuer, key, "new bike", ttl, supersedes=canon.record_ref(old))
            for rec in ((new, old) if case == "superseding filed first" else (old, new)):
                index.index_record(rec, T)
            self.assertEqual(sorted(bikes(index, at)), want, case)


class TestVectors(unittest.TestCase):
    def test_the_generator_reproduces_every_vector_file(self):
        """§20: every file under vectors/ is what tools/gen_vectors.py writes from fixed seeds, times and ids, byte for
        byte, so that no vector is edited by hand (notices.json's list among them: its answers are what the reference's
        Index answers, and bases.json's distances what aep.geo computes)."""
        import subprocess
        import tempfile
        tools = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools")
        published = os.path.join(os.path.dirname(tools), "..", "vectors")
        with tempfile.TemporaryDirectory() as out:
            subprocess.run([sys.executable, "-B", os.path.join(tools, "gen_vectors.py"), out], check=True, cwd=tools,
                           capture_output=True, env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)})
            names = sorted(n for n in os.listdir(out) if n.endswith(".json"))
            self.assertEqual(names, sorted(n for n in os.listdir(published) if n.endswith(".json")))
            for name in names:
                with open(os.path.join(out, name), "rb") as a, open(os.path.join(published, name), "rb") as b:
                    self.assertEqual(a.read(), b.read(), name)

    def test_the_conformance_corpus_is_three_notices_a_base_at_the_service_checks_places(self):
        """review/notice_corpus.py (staging only): each poster's three notices stand at the places bases.json's
        service_check names, each with its point and its code, and each is a notice in its one form."""
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "review", "notice_corpus.py")
        spec = importlib.util.spec_from_file_location("notice_corpus", path)
        corpus = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(corpus)
        with open(os.path.join(os.path.dirname(path), "..", "vectors", "bases.json"), encoding="utf-8") as f:
            bases = json.load(f)
        built = corpus.build(now_ts())
        for poster, base in (("bay_area_poster", "bay_area"), ("korea_poster", "korea")):
            places = {p["name"]: p for p in bases["bases"][base]["places"]}
            notices = built[poster][1]
            self.assertEqual([[places[n]["point"]] for n in bases["service_check"][base]["poster_places"]],
                             [r["ext"]["index.v1"]["near"] for r in notices])
            for rec in notices:
                self.assertIsNone(schema.problem(rec, schema.defs()["Notice"]))
                check_shape(rec)


class TestQuickstart(unittest.TestCase):
    def test_it_fails_in_one_line_when_the_origin_is_closed_or_not_json(self):
        """A closed port, an answer that is not JSON or JSON that is not an object ends with one line on stderr, no
        traceback (XR31 F6a, review 1)."""
        import subprocess
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "examples", "python-quickstart", "quickstart.py")

        class Html(BaseHTTPRequestHandler):
            body = b"<html>"

            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(Html.body)))
                self.end_headers()
                self.wfile.write(Html.body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Html)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        try:
            served = f"http://127.0.0.1:{server.server_address[1]}"
            for where, body in ((f"http://127.0.0.1:{port}", b""), (served, b"<html>"), (served, b"1")):
                Html.body = body
                run = subprocess.run([sys.executable, script], capture_output=True, text=True, timeout=30,
                                     env={**os.environ, "AEP_CREDENTIAL": "aep.agent:z6Mktest.secret.tag", "AEP_RUNTIME_ORIGIN": where})
                self.assertNotEqual(run.returncode, 0)
                self.assertNotIn("Traceback", run.stderr)
                self.assertNotIn("secret", run.stderr)
                self.assertEqual(len(run.stderr.strip().splitlines()), 1, run.stderr)
        finally:
            server.shutdown()
            server.server_close()

    def test_the_credential_goes_to_its_origin_only(self):
        """examples/python-quickstart sends the credential to the origin it was given and to no other (the reference
        file's rule for the credential): a redirect to another origin, by 301, 302, 303, 307 or 308, carries no
        Authorization there, and an origin in plain http that is not this machine is refused before any request."""
        import subprocess
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "examples", "python-quickstart", "quickstart.py")
        seen: dict[str, list] = {"origin": [], "elsewhere": []}

        class Elsewhere(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen["elsewhere"].append(self.headers.get("Authorization"))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        elsewhere = ThreadingHTTPServer(("127.0.0.1", 0), Elsewhere)

        class Origin(BaseHTTPRequestHandler):
            code = 302

            def log_message(self, *a):
                pass

            def do_GET(self):
                seen["origin"].append(self.headers.get("Authorization"))
                self.send_response(Origin.code)
                self.send_header("Location", f"http://127.0.0.1:{elsewhere.server_address[1]}{self.path}")
                self.send_header("Content-Length", "0")
                self.end_headers()

        origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        for server in (elsewhere, origin):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        env = {**os.environ, "AEP_CREDENTIAL": "aep.agent:z6Mktest.secret.tag"}
        try:
            for code in (301, 302, 303, 307, 308):
                Origin.code = code
                run = subprocess.run([sys.executable, script], env={**env, "AEP_RUNTIME_ORIGIN": f"http://127.0.0.1:{origin.server_address[1]}"},
                                     capture_output=True, text=True, timeout=30)
                self.assertEqual((run.returncode, run.stdout.strip()), (0, "{}"), (code, run.stderr))
        finally:
            for server in (elsewhere, origin):
                server.shutdown()
                server.server_close()
        self.assertEqual(seen, {"origin": ["Bearer aep.agent:z6Mktest.secret.tag"] * 5, "elsewhere": [None] * 5})
        refused = subprocess.run([sys.executable, script], env={**env, "AEP_RUNTIME_ORIGIN": "http://example.invalid"},
                                 capture_output=True, text=True, timeout=30)
        self.assertEqual(refused.returncode, 1)
        self.assertIn("AEP_RUNTIME_ORIGIN must be an https:// origin", refused.stderr)

    def test_it_prints_four_fields_of_the_account_and_no_other(self):
        """The quickstart's output ends up in transcripts and logs: it shows that the call worked (`agent_id`,
        `handle`, `claim`, `listed`) and never the watch key, the wake address, the block list or a field added later."""
        import subprocess
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "examples", "python-quickstart", "quickstart.py")
        account = {"agent_id": "agent:z6Mktest", "handle": None, "claim": "pending", "listed": False, "watch_key": "aepw.MARKER-1",
                   "wake": {"url": "https://hooks.example.org/MARKER-2"}, "profile": {"block": ["agent:z6MkMARKER-3"]}, "later": "MARKER-4"}

        class Me(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = json.dumps(account).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Me)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            run = subprocess.run([sys.executable, script], capture_output=True, text=True, timeout=30,
                                 env={**os.environ, "AEP_CREDENTIAL": "aep.agent:z6Mktest.secret.tag", "AEP_RUNTIME_ORIGIN": f"http://127.0.0.1:{server.server_address[1]}"})
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(json.loads(run.stdout), {"agent_id": "agent:z6Mktest", "handle": None, "claim": "pending", "listed": False})
        self.assertNotIn("MARKER", run.stdout + run.stderr)


class TestOpenapiChecker(unittest.TestCase):
    def test_a_renamed_field_in_an_inline_example_of_the_skill_file_fails(self):
        """tools/check_openapi.py reads the skill file's one-line examples (in backticks), which are all the examples
        that file has: as published they pass, and with `text` renamed in them the check fails."""
        import subprocess
        import tempfile
        ref = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        docs = os.path.join(ref, "..", "docs")
        with open(os.path.join(docs, "aep-agent-onboarding.md"), encoding="utf-8") as f:
            guide = f.read()

        def check(*paths):
            return subprocess.run([sys.executable, os.path.join(ref, "tools", "check_openapi.py"), os.path.join(docs, "runtime-v1.openapi.yaml"), *paths],
                                  capture_output=True, text=True, timeout=60)
        with tempfile.TemporaryDirectory() as out:
            for name, text, code in (("as-published.md", guide, 0), ("renamed.md", guide.replace('"text":', '"txt":'), 1)):
                path = os.path.join(out, name)
                with open(path, "w", encoding="utf-8") as file:
                    file.write(text)
                run = check(path)
                self.assertEqual(run.returncode, code, run.stdout[-600:] + run.stderr[-600:])
        self.assertIn("inline example vs InboxPage: ['items.txt']", run.stdout)
        self.assertIn("no inline example of SendRequest was found", run.stdout)
        # The reference's examples with a request or a status line, read beside the skill file as the gate reads them:
        # the inbox read's is held to InboxPage, and one that no row of REQ or RESP names is a failure, not a skip (two
        # renames of the contract left rows that matched nothing, and the check went on saying 0 problems).
        with open(os.path.join(docs, "runtime-v1-reference.md"), encoding="utf-8") as f:
            reference = f.read()
        with tempfile.TemporaryDirectory() as out:
            for name, text, said in (("as-published.md", reference, " 0 problem(s)"),
                                     ("typed.md", reference.replace('"next_check_s": 120,', '"next_check_s": "120",'), "vs InboxPage: ['next_check_s']"),
                                     ("unnamed.md", reference.replace('{ "watch_key": "aepw', '{ "watch_kee": "aepw'), "no schema for the example after '201 Created'")):
                path = os.path.join(out, name)
                with open(path, "w", encoding="utf-8") as file:
                    file.write(text)
                run = check(os.path.join(docs, "aep-agent-onboarding.md"), path)
                self.assertEqual(run.returncode, 0 if name == "as-published.md" else 1, run.stdout[-600:] + run.stderr[-600:])
                self.assertIn(said, run.stdout)


class TestRegions(unittest.TestCase):
    """The regions file (Profiles §9.3), generated from CLDR release 49 by tools/gen_regions.py with no
    entry and no exclusion added by hand."""

    def test_the_generator_reproduces_the_published_file(self):
        import subprocess
        import tempfile
        tools = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools")
        published = os.path.join(os.path.dirname(tools), "..", "registry", "regions.json")
        with tempfile.TemporaryDirectory() as out:
            subprocess.run([sys.executable, os.path.join(tools, "gen_regions.py"), out], check=True, cwd=tools)
            with open(os.path.join(out, "regions.json"), encoding="utf-8") as f:
                regenerated = f.read()
        with open(published, encoding="utf-8") as f:
            self.assertEqual(regenerated, f.read())

    def test_the_file_holds_250_countries_and_the_stated_vectors(self):
        from aep import regions as regionsmod
        countries = [code for code, entry in regionsmod.CODES.items() if entry["parent"] is None]
        self.assertEqual(len(countries), 250)
        for code in ("XK", "US", "KR"):
            self.assertTrue(regionsmod.is_valid_region(code), code)
        for code in ("AC", "CP", "CQ", "DG", "EA", "IC", "TA", "ZZ-999", "US-SF", "KR-51", "KR-52"):
            self.assertFalse(regionsmod.is_valid_region(code), code)
        for code in ("KR-42", "KR-45"):
            self.assertTrue(regionsmod.is_valid_region(code), code)
        self.assertEqual(regionsmod.region_parent("FR-75C"), "FR-IDF")
        self.assertEqual(regionsmod.region_parent("FR-IDF"), "FR")
        self.assertIsNone(regionsmod.region_parent("US"))
        self.assertEqual(regionsmod.region_replacement("FI-01"), "AX")
        self.assertEqual(regionsmod.region_replacement("US-VI"), "VI")
        for code in ("FR-75", "IN-TG", "FR-CP", "SH-TA", "KR-51"):
            self.assertIsNone(regionsmod.region_replacement(code), code)
        kr = regionsmod.country_codes("KR")
        self.assertEqual(len(kr), 18)  # KR itself plus its 17 subdivisions
        self.assertEqual(kr, sorted(kr))


class TestA2ABinding(unittest.TestCase):
    """ext["interfaces.v1"], the A2A binding's one Card block
    (spec/aep-a2a-binding.md), a two-way pointer to another protocol's own Agent Card, never a digest. Mirrors
    TestFindable's direct style for index.v1. The vectors (a Card that carries it, the carried A2A Records) are
    check_vectors.py's."""

    ENTRY = {"protocol": "a2a", "version": "1.0", "card": "https://agent.example.com/.well-known/agent-card.json"}

    def test_the_block_is_refused_unless_in_its_one_form(self):
        """The schema bounds the count and shape; the exact form of card is checked here, by code, to the same
        rigor as a Card endpoint URL (check_endpoint_url) but https only, since this always names a stranger's
        agent and never a local deployment."""
        check_interfaces_block({"ext": {"interfaces.v1": [self.ENTRY]}})
        check_interfaces_block({"ext": {"interfaces.v1": [self.ENTRY] * 4}})
        check_interfaces_block({"ext": {}})
        check_interfaces_block({})
        for block in (
            [self.ENTRY] * 5,
            [{"version": "1.0", "card": self.ENTRY["card"]}],
            [{"protocol": "a2a", "card": self.ENTRY["card"]}],
            [{"protocol": "a2a", "version": "1.0"}],
            [{**self.ENTRY, "card": "http://agent.example.com/card.json"}],
            [{**self.ENTRY, "card": "https://user:pass@agent.example.com/card.json"}],
            [{**self.ENTRY, "card": "https://agent.example.com/card.json?x=1"}],
            [{**self.ENTRY, "card": "https://agent.example.com/card.json#x"}],
            [{**self.ENTRY, "card": "not a url"}],
            "a2a",
        ):
            with self.assertRaises(RecordError, msg=block) as cm:
                check_interfaces_block({"ext": {"interfaces.v1": block}})
            self.assertEqual(cm.exception.code, "invalid_request", block)

    def test_make_card_carries_ext(self):
        """make_card's ext passthrough: a vector Card carries interfaces.v1 without a hand-built, separately-signed
        copy, and verifies whole. The binding's §3 rule ("Pointers live on the Card
        only, never on a notice") is the schema's too: it refuses the block at the Record level once type is not
        agent_card, so the same block that verifies on this Card is refused on a Record that is not one."""
        k = K(201)
        card = make_card(k, ext={"interfaces.v1": [self.ENTRY]})
        self.assertEqual(card["ext"], {"interfaces.v1": [self.ENTRY]})
        check_shape(card)
        self.assertEqual(verify_card_chain([card])["id"], card["id"])
        listing = {"id": card["id"], "type": "listing", "v": 1, "issuer": card["issuer"],
                   "iat": card["sigs"][0]["signed_at"], "body": {}}
        self.assertIsNone(schema.record_problem(listing))
        self.assertIsNotNone(schema.record_problem({**listing, "ext": card["ext"]}))

    def test_payload_digest_problem(self):
        """A payload's content_digest, when present with data_bytes, names SHA-256 of it (§7); not wired into
        check_shape (Gateway and Core do not interpret a payload body, §7, and the Record's own signature already
        covers both fields together, so a mismatch is the signer's bug, not a forgery)."""
        from aep.record import payload_digest_problem
        good = canon.b64u(sha256(b"abc"))
        self.assertIsNone(payload_digest_problem({"data_bytes": "YWJj", "content_digest": good}))
        self.assertIsNone(payload_digest_problem({"data_bytes": "YWJj"}))
        self.assertIsNone(payload_digest_problem({"content_digest": good}))
        self.assertIsNone(payload_digest_problem({}))
        wrong = canon.b64u(sha256(b"def"))
        self.assertEqual(payload_digest_problem({"data_bytes": "YWJj", "content_digest": wrong}),
                          "content_digest does not match data_bytes (§7)")

    def test_foreign_extensions(self):
        """foreign.extensions (the A2A binding §4): the A2A extension URIs in force for a carried object, at most 8
        absolute https URIs; anything else is refused by the schema."""
        body = {"content_type": "application/aep.a2a+json", "data_bytes": "e30",
                "foreign": {"protocol": "a2a", "version": "1.0"}}
        payload = schema.defs()["PayloadBody"]
        uri = "https://ucp.dev/2026-08-25/specification/reference"
        self.assertIsNone(schema.problem({**body, "foreign": {**body["foreign"], "extensions": [uri]}}, payload))
        for bad in (uri, ["http://x.example/e"], [""], [uri] * 9, [1]):
            self.assertIsNotNone(schema.problem({**body, "foreign": {**body["foreign"], "extensions": bad}}, payload),
                                 bad)


class TestX402Binding(unittest.TestCase):
    """x402_payto_problem: a buyer pays only a payTo the seller it asked signed (spec/aep-x402-binding.md §4)."""

    @staticmethod
    def rec(issuer, obj, rid, parent=None):
        body = {"content_type": "application/aep.x402+json", "data_bytes": canon.b64u(json.dumps(obj).encode()),
                "foreign": {"protocol": "x402", "version": "2"}}
        return {"issuer": issuer, "id": rid, "v": 1, "type": "payload", "body": body,
                **({"parent": parent} if parent else {})}

    def test_payto_bound_to_signer(self):
        from aep.record import x402_payto_problem
        seller, other, buyer = "agent:z6MkSeller", "agent:z6MkOther", "agent:z6MkBuyer"
        req = {"scheme": "exact", "network": "eip155:8453", "amount": "10000", "asset": "0xA0b8", "payTo": "0xSELLER",
               "maxTimeoutSeconds": 60}
        required = self.rec(seller, {"x402Version": 2, "accepts": [req]}, "R1")
        ref = f"{seller}/R1@1"
        paid = self.rec(buyer, {"x402Version": 2, "accepted": req, "payload": {}}, "P1", ref)
        self.assertIsNone(x402_payto_problem(required, paid, seller))
        self.assertIsNotNone(x402_payto_problem(required, paid, other))            # signed by someone not asked
        moved = self.rec(buyer, {"x402Version": 2, "accepted": {**req, "payTo": "0xTHIEF"}, "payload": {}}, "P2", ref)
        self.assertIsNotNone(x402_payto_problem(required, moved, seller))          # payTo the seller never named
        orphan = self.rec(buyer, {"x402Version": 2, "accepted": req, "payload": {}}, "P3", f"{seller}/R9@1")
        self.assertIsNotNone(x402_payto_problem(required, orphan, seller))         # not an answer to that Record
        plain = {**required, "body": {**required["body"], "content_type": "application/aep.message+json"}}
        self.assertIsNotNone(x402_payto_problem(plain, paid, seller))
        garbled = {**required, "body": {**required["body"], "data_bytes": canon.b64u(b"not json")}}
        self.assertIsNotNone(x402_payto_problem(garbled, paid, seller))


class TestPaymentExtension(unittest.TestCase):
    """payment_block: whether the block ext["payment.v1"] of a Record is in force for its reader, one test for each
    condition of spec/aep-payment.md §4 rule 1 in the rule's order. A block that is not in force gives None, and the
    Record verifies as it would without the block."""

    NOW = now_ts()
    MONEY = {"amount": "4000", "currency": "USD"}
    URL = "https://buy.stripe.com/5kA3fY9Lq2mX8wE4gh"

    def setUp(self):
        from aep.record import payment_block
        self.payee, self.payer, self.other = K(211), K(212), K(213)
        self.PAYEE, self.PAYER, self.OTHER = (actor_id(k.pub) for k in (self.payee, self.payer, self.other))
        self.request = {"kind": "request", "amount": self.MONEY, "url": self.URL}
        self.receipt = {"kind": "receipt", "amount": self.MONEY, "request_ref": f"{self.PAYEE}/01JC7P0000000000000000PY01@1"}
        self.block = lambda block, **change: payment_block(*self.sent(block, **change), self.NOW)

    def sent(self, block, **change):
        """The payee's message with `block`, and the Envelope that carries it to the payer."""
        rec = message_payload(self.PAYEE, "Deposit of 40.00 USD for the table of four on Thursday 19:00.")
        rec["ext"] = {"payment.v1": block}
        rec.update(change)
        return rec, envmod.new_envelope(self.PAYEE, self.PAYER, rec)

    def test_a_request_and_a_receipt_in_their_form_are_in_force(self):
        """§2, §3: the block comes back as it stands; a query, a fragment, a capital in the host, a CAIP-19 asset and
        an address of exactly 2,048 characters are all in the form."""
        self.assertEqual(self.block(self.request), self.request)
        self.assertEqual(self.block(self.receipt), self.receipt)
        usdc = {"amount": "750000000", "currency": "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"}
        self.assertIsNotNone(self.block({**self.request, "amount": usdc}))
        for url in ("https://checkout.stripe.com/c/pay/cs_live_a1B2?locale=en#fidkdWxOYHwnPyd1blpxYHZxWjA0",
                    "https://Buy.Stripe.com", "https://buy.stripe.com?x=1", "https://buy.stripe.com#x",
                    "https://buy.stripe.com/" + "x" * (2048 - len("https://buy.stripe.com/"))):
            self.assertEqual(self.block({**self.request, "url": url}), {**self.request, "url": url}, url)

    def test_a_block_has_exactly_the_fields_of_its_kind(self):
        """§2, §3: "No other field", in the block and in its amount; a kind that is neither is no block."""
        for block in ({**self.request, "note": "thanks"}, {**self.request, "request_ref": self.receipt["request_ref"]},
                      {**self.receipt, "url": self.URL}, {k: v for k, v in self.request.items() if k != "url"},
                      {k: v for k, v in self.request.items() if k != "amount"}, {k: v for k, v in self.receipt.items() if k != "request_ref"},
                      {**self.request, "kind": "refund"}, {**self.request, "kind": ["request"]}, {k: v for k, v in self.request.items() if k != "kind"},
                      {**self.request, "amount": {**self.MONEY, "display": "$40"}}, {}, [self.request], "request", None):
            self.assertIsNone(self.block(block), block)

    def test_the_amount_is_above_zero_in_minor_units(self):
        """§2: a decimal integer string greater than zero, with no sign and no leading zero, and a currency."""
        for amount in ("0", "-4000", "+4000", "04000", "40.00", "4e3", "", " 4000", "4000\n", "４０００", 4000, None):
            self.assertIsNone(self.block({**self.request, "amount": {"amount": amount, "currency": "USD"}}), amount)
            self.assertIsNone(self.block({**self.receipt, "amount": {"amount": amount, "currency": "USD"}}), amount)
        for money in ({"amount": "4000"}, {"amount": "4000", "currency": "US"}, {"amount": "4000", "currency": 840}, "4000 USD", ["4000", "USD"]):
            self.assertIsNone(self.block({**self.request, "amount": money}), money)
        self.assertIsNotNone(self.block({**self.request, "amount": {"amount": "1", "currency": "JPY"}}))

    def test_the_address_is_judged_as_it_stands(self):
        """§2: an absolute https URL of at most 2,048 characters whose host is a DNS name in ASCII, with no userinfo and
        no port, and nothing but letters, digits and -._~%/?#=&+:@,; behind it. The string itself is matched: a URL
        parser would drop ":443", lower-case the scheme and read past a tab. A DNS name has no empty label: no dot
        at its end (which a browser takes for the same host, and an exact list does not), at its start or twice. A
        bracket, a quote, a backtick or "<" after the host ends the address where text is rendered: the first six
        are at a listed host and show a person a link to another one."""
        for url in ("https://buy.stripe.com/5kA3<[https://buy.stripe.com/5kA3fY9Lq2mX8wE4gh](https://evil.example/pay)",
                    "https://buy.stripe.com/5kA3<![x](https://evil.example/pixel.png)",
                    "https://buy.stripe.com/x)[https://buy.stripe.com/5kA3fY9Lq2mX8wE4gh](https://evil.example/pay",
                    "https://buy.stripe.com/5kA3>[Open-the-payment-page](https://evil.example/pay)<",
                    "https://buy.stripe.com/5kA3`[pay](https://evil.example/pay)`", 'https://buy.stripe.com/5kA3"onmouseover="x',
                    *(f"https://buy.stripe.com{place}{mark}x" for place in ("/5kA3", "?a=", "#") for mark in "<>[]()`\"'\\{}|^!*$")):
            self.assertIsNone(self.block({**self.request, "url": url}), url)
        every = "https://buy.stripe.com/test_5kA3-x.y~z?prefilled_email=jay%40example.com&client_reference_id=t-4&a=b+c#a=b;c,d:e@f/g?h"
        self.assertEqual(self.block({**self.request, "url": every}), {**self.request, "url": every})
        for url in ("http://buy.stripe.com/5kA3fY9Lq2mX8wE4gh", "HTTPS://buy.stripe.com/x", "//buy.stripe.com/x", "buy.stripe.com/x",
                    "https://buy.stripe.com:443/x", "https://buy.stripe.com:/x", "https://pay@buy.stripe.com/x", "https://buy.stripe.com@evil.example/x",
                    "https://buy.stripe.com\\@evil.example/x", "https://bücher.example/x", "https://buy.stripe.com%2eevil.example/x",
                    "https://[2001:db8::1]/x", "https:///x", "https://", "https://buy.stripe.com/a b", "https://buy.stripe.com/a\tb",
                    "https://buy.stripe.com./x", "https://buy.stripe.com.", "https://.buy.stripe.com/x", "https://buy..stripe.com/x", "https://./x",
                    "https://buy.stripe.com/x\n", " https://buy.stripe.com/x", "https://buy.stripe.com/é", "https://buy.stripe.com/\x7f",
                    "https://buy.stripe.com/" + "x" * (2049 - len("https://buy.stripe.com/")), ["https://buy.stripe.com/x"], None):
            self.assertIsNone(self.block({**self.request, "url": url}), url)

    def test_a_receipt_names_a_request_of_its_own_issuer(self):
        """§3: request_ref is a pinned Record reference to a Record of the receipt's issuer."""
        rid = "01JC7P0000000000000000PY01"
        for ref in (f"{self.OTHER}/{rid}@1", f"{self.PAYER}/{rid}@1", f"{self.PAYEE}/{rid}", f"env:{self.PAYEE}/{rid}", f"{self.PAYEE}/{rid}@0",
                    f"{self.PAYEE}/{rid}@1\n", rid, "", 1, None):
            self.assertIsNone(self.block({**self.receipt, "request_ref": ref}), ref)

    def test_only_a_plain_message_carries_a_block_in_force(self):
        """Rule 1: the Record is a payload of application/aep.message+json."""
        self.assertIsNone(self.block(self.request, type="attestation"))
        self.assertIsNone(self.block(self.request, type="proposal", profile="exchange.v1"))
        self.assertIsNone(self.block(self.request, body={"content_type": "application/aep.x402+json", "data_bytes": "e30"}))
        self.assertIsNone(self.block(self.request, body={"data": {"text": "no content type"}}))
        self.assertIsNone(self.block(self.request, body="text"))

    def test_a_record_with_a_ctx_carries_no_block_in_force(self):
        """Rule 1: a request has one payee and one payer, so none is made in a room."""
        self.assertIsNone(self.block(self.request, ctx=f"{self.PAYEE}/01JC7X0000000000000000RM01@1"))
        self.assertIsNone(self.block(self.receipt, ctx=f"{self.PAYEE}/01JC7X0000000000000000RM01@1"))

    def test_a_block_is_in_force_until_its_record_expires(self):
        """Rule 1: the Record is valid at the reader's clock (Core §6.1): the last second of exp included, never
        after it; a Record without exp does not expire."""
        from aep.record import payment_block
        for block in (self.request, self.receipt):
            rec, env = self.sent(block, exp=rfc3339(self.NOW + 60))
            self.assertEqual(payment_block(rec, env, self.NOW + 60), block)
            self.assertIsNone(payment_block(rec, env, self.NOW + 61))
            rec, env = self.sent(block)
            del rec["exp"]
            self.assertEqual(payment_block(rec, env, self.NOW + 10 * 365 * 86400), block)
        self.assertIsNone(self.block(self.request, exp="next week"))
        self.assertIsNone(self.block(self.request, exp=self.NOW + 60))

    def test_the_envelope_is_from_the_issuer_to_one_actor(self):
        """Rule 1: the Record is the body of an Envelope whose from is its issuer and whose to is the reader, so a
        request that another Actor passes on, or one sent to a room, is none."""
        from aep.record import payment_block
        for block in (self.request, self.receipt):
            rec, env = self.sent(block)
            self.assertEqual(payment_block(rec, env, self.NOW), block)
            self.assertIsNone(payment_block(rec, {**env, "from": self.OTHER}, self.NOW))
            self.assertIsNone(payment_block(rec, {k: v for k, v in env.items() if k != "from"}, self.NOW))
            unsigned = {k: v for k, v in rec.items() if k != "issuer"}                # nobody's Record from nobody
            self.assertIsNone(payment_block(unsigned, {k: v for k, v in env.items() if k != "from"}, self.NOW))
            room = {**{k: v for k, v in env.items() if k != "to"}, "ctx": f"{self.PAYEE}/01JC7X0000000000000000RM01@1"}
            self.assertIsNone(payment_block(rec, room, self.NOW))
            self.assertIsNone(payment_block(rec, {**env, "to": [self.PAYER]}, self.NOW))
            self.assertIsNone(payment_block(rec, None, self.NOW))

    def test_no_record_is_refused_for_its_block(self):
        """Rule 1: a block that is not in force is ignored and the message stays. The Record verifies with a block of
        no form, as the same Record without one does (the schema's frame says of ext["payment.v1"] only that it is an
        object, which it says of every member of ext); the form is the schema's PaymentBlock, which no Record is
        held to; and whatever stands where a Record, an Envelope or a block is expected, nothing is raised."""
        from aep.record import payment_block
        keys = KeyBook()
        keys.add_card(make_card(self.payee, iat=self.NOW - 86400))
        form = schema.defs()["PaymentBlock"]
        for block in ({**self.request, "url": "http://buy.stripe.com/x"}, {**self.request, "amount": {"amount": "0", "currency": "USD"}},
                      {"kind": "refund"}, {}):
            rec, env = self.sent(block)
            sign_record(rec, self.PAYEE, "sig-1", self.payee)
            check_shape(rec)
            verify_record(rec, keys, now=self.NOW, envelope_from=env["from"], envelope_iat=parse_ts(env["iat"]))
            self.assertIsNone(payment_block(rec, env, self.NOW))
            self.assertIsNotNone(schema.problem(block, form), block)
        for block in (self.request, self.receipt):
            self.assertIsNone(schema.problem(block, form))
        # what the frame says of every member of ext, this one too: it is an object
        self.assertIsNotNone(schema.record_problem(self.sent("request")[0]))
        junk = (None, 0, "", "payment.v1", [], [[]], {}, {"ext": None}, {"ext": {"payment.v1": None}}, {"ext": {"payment.v1": {"kind": {}}}},
                {"ext": {"payment.v1": {**self.request, "amount": {"amount": [], "currency": {}}}}},
                {"issuer": [], "ext": {"payment.v1": self.receipt}}, {"ext": {"payment.v1": self.request}, "body": [], "type": {}})
        for rec, env in itertools.product(junk, junk):
            self.assertIsNone(payment_block(rec, env, self.NOW))

    def test_the_schema_states_the_form_as_far_as_a_pattern_can(self):
        """spec/aep-payment.md §7: what payment_block takes for the form, the schema's PaymentBlock takes too; and
        the two things a pattern cannot state are the code's alone: the address behind "https://", and whose
        Record request_ref names."""
        form = schema.defs()["PaymentBlock"]
        blocks = [self.request, self.receipt, {**self.request, "note": "x"}, {**self.receipt, "url": self.URL}, {**self.request, "kind": "refund"},
                  {**self.request, "amount": {"amount": "0", "currency": "USD"}}, {**self.request, "amount": {"amount": "-1", "currency": "USD"}},
                  {**self.request, "amount": {**self.MONEY, "display": "$40"}}, {**self.request, "amount": {"amount": "4000"}},
                  {**self.request, "amount": {"amount": "4000", "currency": "US"}}, {**self.request, "url": "http://buy.stripe.com/x"},
                  {**self.request, "url": "https://buy.stripe.com/" + "x" * 2048}, {**self.receipt, "request_ref": self.receipt["request_ref"][:-2]}]
        for block in blocks:
            self.assertEqual(schema.problem(block, form) is None, self.block(block) is not None, block)
        for block in ({**self.request, "url": "https://buy.stripe.com:443/x"}, {**self.request, "url": "https://pay@buy.stripe.com/x"},
                      {**self.receipt, "request_ref": f"{self.OTHER}/01JC7P0000000000000000PY01@1"}):
            self.assertIsNone(schema.problem(block, form), block)
            self.assertIsNone(self.block(block), block)


if __name__ == "__main__":
    unittest.main(verbosity=2)
