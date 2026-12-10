# SPDX-License-Identifier: Apache-2.0
"""A probe of a rule of Appendix F.5: the rotation to the committed key outranks the
ordinary versions that follow the same key event, whatever their `v`.

Run from the package root:   python review/probe_vjump.py
or:                          python review/run_independent.py probe review/probe_vjump.py

A holder of the CURRENT key (a thief, say) numbers an ordinary version far ahead. A served chain may skip ordinary
versions directly after a key event (§11.5), so the version verifies, and a Directory that learns it no longer holds
the ordinary versions below it. The rightful holder then rotates to the committed key at a lower `v`. The chain that
brings the rotation replaces the ordinary versions held above the last key event (Appendix F.5), because the
committed key proves more than any version the current key signs. Ever higher versions by the current key do not keep the holder out.

Expected: the thief's version is accepted (v 1000); the rotation at v 3 replaces it and is the current version.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ref"))

from aep.canon import b64u
from aep.crypto import SigningKey, sha256
from aep.gateway import Gateway, Problem
from aep.record import RecordError, card_digest, make_card, now_ts, sign_record


def K(n):
    return SigningKey.from_seed(bytes([n]) * 32)


def H(k):
    return b64u(sha256(k.pub))


def renumber(card, key, kid, v):
    """The same version under another `v`, signed again by `key`."""
    c = copy.deepcopy(card)
    c["v"] = v
    c.pop("sigs")
    return sign_record(c, c["issuer"], kid, key, signed_at=None)


def learn(gw, chain, what):
    try:
        cur = gw.learn_chain(chain)
        print(f"{what}: taken without an error; the Directory's current version is v{cur['v']}")
        return cur
    except (Problem, RecordError) as e:
        print(f"{what}: refused ({getattr(e, 'code', '')}) {e}")
        return None


k1, k2, k3, rk = K(1), K(2), K(3), K(9)          # current key, committed next key, the one after, recovery key
t = now_ts()
c1 = make_card(k1, next_key_hash=H(k2), recovery_key_hash=H(rk), iat=t - 100)
c2 = make_card(k1, prev=c1, iat=t - 90)           # the holder's ordinary v2
gw = Gateway("http://127.0.0.1:1", "x.agent")     # a Directory that is not the Actor's home
learn(gw, [c1, c2], "the holder's chain v1, v2")

thief = renumber(make_card(k1, prev=c1, iat=t - 50), k1, "sig-1", 1000)      # ordinary, a gap after the key event v1
learn(gw, [c1, thief], "an ordinary v1000 signed with a copy of the current key")

r3 = make_card(k2, kid="sig-2", next_key_hash=H(k3), prev=c2, iat=t - 10)    # the holder rotates: v3
learn(gw, [c1, c2, r3], "the holder's rotation to the committed key, v3")
served = gw.resolve_local(c1["issuer"])
print("served as current: v%d, the thief's version: %s, conflicted: %s"
      % (served["card"]["v"], card_digest(served["card"]) == card_digest(thief), "conflict" in served))
print("the rotation is current now:", card_digest(served["card"]) == card_digest(r3))
