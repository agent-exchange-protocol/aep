# SPDX-License-Identifier: Apache-2.0
"""A probe of the limit that §12.5 and §17 name: a key an Actor has rotated through can still fork it.

Run from the package root:   python review/probe_spent_key.py
or:                          python review/run_independent.py probe review/probe_spent_key.py

A rotation is signed by the key the version before it committed to (§4.1). After a handover that key stays with the
old custodian, and after a leak of a Runtime's next keys it is in a stranger's hands. The Actor moves on: here it
rotates onto that key and then off it. Later, the holder of the copy publishes a second version at the same `v`,
signed with the copy and naming another next key. A Directory records a fork, serves the last version before it and
refuses to route until a recovery version arrives. That is the rule of §4.1 at work, and §12.5 names the late case
as a limit. What answers it is in the text: the old custodian destroys
the key, and the Actor holds a recovery key outside its custodian, which the last step here uses.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ref"))

from aep.canon import b64u
from aep.crypto import SigningKey, sha256
from aep.gateway import Gateway, Problem
from aep.record import make_card


def commit(key: SigningKey) -> str:
    return b64u(sha256(key.pub))


first, spent, current, later, other, recovery, fresh, fresh_next, fresh_recovery = (SigningKey.generate() for _ in range(9))
gw = Gateway("http://127.0.0.1:1", "probe.agent")

v1 = make_card(first, kid="sig-1", next_key_hash=commit(spent), recovery_key_hash=commit(recovery))
v2 = make_card(spent, kid="sig-2", next_key_hash=commit(current), prev=v1)      # onto the key that has a copy
v3 = make_card(current, kid="sig-3", next_key_hash=commit(later), prev=v2)      # and off it
print("the Actor's own chain is at v", gw.learn_chain([v1, v2, v3])["v"])

late = make_card(spent, kid="sig-2", next_key_hash=commit(other), prev=v1)      # the copy, used after the fact
try:
    gw.learn_chain([v1, late])
    print("the late version was taken without a fork: NOT what §4.1 says")
except Problem as e:
    print("a late version at v 2, signed with the spent key and naming another next key:", e.code)
answer = gw.resolve_local(v1["issuer"])
print("the Directory now serves v", answer["card"]["v"], "and reports a conflict at v", answer.get("conflict", {}).get("v"))

settled = make_card(fresh, kid="sig-4", next_key_hash=commit(fresh_next), recovery_key_hash=commit(fresh_recovery),
                    prev=v1, recovery=(recovery, "rec-1"))
print("a recovery version over v1, signed with the recovery key the Actor kept apart: v", gw.learn_chain([v1, settled])["v"])
answer = gw.resolve_local(v1["issuer"])
print("the conflict is settled:", "conflict" not in answer, "| primary key now:", [k["kid"] for k in answer["card"]["body"]["keys"]
                                                                              if k["purpose"] == "sig"])
