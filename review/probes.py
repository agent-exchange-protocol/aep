# SPDX-License-Identifier: Apache-2.0
"""Four probes against the reference Gateway.

Run from the package root:   python review/probes.py
or, without jcs / pyhpke / base58 installed:   python review/run_independent.py probe review/probes.py

Each probe states what the specification intends and prints what the reference does. Each is a regression check:
  Probe 1 (Owner replaced or dropped by the Agent's own key)  Appendix F I10, both versions are refused; also the claim
                                                              step told again at the same v, and a version numbered
                                                              ahead of the claim (F.5)
  Probe 2 (a Card version dated before its predecessor)       Appendix F I11, and the Gateway's clock (§9.1)
  Probe 3 (an honest double publish freezes the Actor)        one step told twice is not a fork (Appendix F.5)
  Probe 4 (conditional resolve)                               the ETag covers the whole answer, 304 is served
Nothing here changes the package.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ref"))

import copy
import itertools
import socket
import urllib.error
import urllib.request

from aep import canon, envelope as envmod
from aep.client import Agent, ClientError, _http
from aep.crypto import SigningKey
from aep.gateway import Gateway
from aep.ids import actor_id
from aep.record import (KeyBook, RecordError, card_digest, key_ref, make_card, new_record, now_ts, rfc3339,
                        sign_record, verify_card_chain, verify_record)

with socket.socket() as _s:   # a port the system has free now: two runs on one machine do not meet
    _s.bind(("127.0.0.1", 0))
    PORT = _s.getsockname()[1]
URL = f"http://127.0.0.1:{PORT}"
gw = Gateway(URL, "probe.agent", local_endpoints=True)
srv = gw.serve("127.0.0.1", PORT)


def post(obj):
    return _http("POST", f"{URL}/v1/send", obj)


def publish(frm, kid, key, rec, cards=None):
    env = envmod.new_envelope(frm, gw.id, rec, ttl=3600)
    envmod.sign(env, kid, key)
    res = post({"envelopes": [env], "cards": cards or []})
    return "accepted" if res["accepted"] else res["rejected"][0]["error"]["code"] + ": " + res["rejected"][0]["error"].get("detail", "")[:90]


def owner_setup(name):
    key = SigningKey.generate()
    oid = actor_id(key.pub, "person")
    return key, oid, make_card(key, actor_type="person")


def delegation(okey, oid, agent_id):
    d = new_record(oid, "delegation", {"scope": [f"represent:{oid}"], "audience": ["*"]}, subject=agent_id, ttl=30 * 86400)
    return sign_record(d, oid, "sig-1", okey)


print("== Probe 1: can an Agent's primary key replace or drop its Owner? (§9.1, §11.5, §13)")
A = Agent(URL, handle="p1.probe.agent")
ep = [{"kind": "relay", "gateway": A.gw_id, "url": URL + "/v1"}]
o1key, O1, o1card = owner_setup("o1")
d1 = delegation(o1key, O1, A.id)
print("  O1 publishes its delegation:", publish(O1, "sig-1", o1key, d1, [o1card]))
c1 = make_card(A.sig, enc=A.enc, owner=O1, endpoints=ep)
print("  Agent registers Card v1 naming O1:", publish(A.id, A.kid, A.sig, c1))
# whoever holds the Agent's primary key (the Agent, or a thief) now names another Owner
o2key, O2, o2card = owner_setup("o2")
d2 = delegation(o2key, O2, A.id)
print("  O2 (the attacker's own Owner ID) publishes a delegation to the Agent:", publish(O2, "sig-1", o2key, d2, [o2card]))
def resigned(card):
    card["sigs"] = []
    return sign_record(card, A.id, A.kid, A.sig)


c2 = make_card(A.sig, enc=A.enc, endpoints=ep, prev=c1)
c2["body"]["owner"] = O2
swap = publish(A.id, A.kid, A.sig, resigned(c2))
print("  Card v2 naming O2 instead of O1:", swap)
print("  Directory now serves owner =", "O2" if _http("GET", f"{URL}/v1/actors/{A.id}")["card"]["body"].get("owner") == O2 else "O1")
rev = new_record(O1, "revocation", {"reason": "compromise", "effective_at": rfc3339(now_ts())}, ttl=None, subject=key_ref(A.id, A.kid))
sign_record(rev, O1, "sig-1", o1key)
print("  O1 (the real Owner) revokes the Agent's key:", publish(O1, "sig-1", o1key, rev))
c3 = make_card(A.sig, enc=A.enc, endpoints=ep, prev=c2 if swap == "accepted" else c1)
c3["body"].pop("owner", None)
print("  a further version with no owner at all (the Agent declares itself self-owned):", publish(A.id, A.kid, A.sig, resigned(c3)))
# The same rule against the latest version a Directory holds (Appendix F.5). A second Agent is claimed by its second
# version, an ordinary one, as a hosted agent is. The version below the claim names no Owner, so a version built on
# that one verifies as a chain; whoever holds the Agent's key tells step 2 again without the Owner, in a copy whose
# content digest is the smaller one, which is the copy a Directory keeps of one step told twice
E = Agent(URL, handle="p1b.probe.agent")
eep = [{"kind": "relay", "gateway": E.gw_id, "url": URL + "/v1"}]
o3key, O3, o3card = owner_setup("o3")
e1 = make_card(E.sig, enc=E.enc, endpoints=eep)
print("  a second Agent registers Card v1 with no Owner:", publish(E.id, E.kid, E.sig, e1))
print("  O3 publishes its delegation:", publish(O3, "sig-1", o3key, delegation(o3key, O3, E.id), [o3card]))
e2 = make_card(E.sig, enc=E.enc, endpoints=eep, prev=e1, owner=O3)
print("  Card v2 names O3 (a claim made by an ordinary version):", publish(E.id, E.kid, E.sig, e2))
again = next(c for c in (make_card(E.sig, enc=E.enc, endpoints=eep, prev=e1, ttl=30 * 86400 - n) for n in itertools.count(1))
             if canon.unb64u(card_digest(c)) < canon.unb64u(card_digest(e2)))      # as many copies as it takes
print("  step 2 told again without the Owner, with the smaller content digest:", publish(E.id, E.kid, E.sig, again))
ahead = make_card(E.sig, enc=E.enc, endpoints=eep, prev=e1)
ahead["v"], ahead["sigs"] = 7, []
print("  a version numbered 7, built on v1, without the Owner:", publish(E.id, E.kid, E.sig, sign_record(ahead, E.id, E.kid, E.sig)))
print("  Directory still serves owner =", "O3" if _http("GET", f"{URL}/v1/actors/{E.id}")["card"]["body"].get("owner") == O3 else "none")
rev3 = new_record(O3, "revocation", {"reason": "compromise", "effective_at": rfc3339(now_ts())}, ttl=None, subject=key_ref(E.id, E.kid))
sign_record(rev3, O3, "sig-1", o3key)
print("  O3 revokes the Agent's key:", publish(O3, "sig-1", o3key, rev3))

print("\n== Probe 2: is a Card version's iat bounded? (§11.5: a dropped key is retired at the later version's iat)")
k = SigningKey.generate()
t = now_ts()
v1 = make_card(k, iat=t - 10)
v2 = make_card(k, prev=v1, iat=t - 400 * 86400, ttl=800 * 86400)      # dated more than a year BEFORE v1
try:
    verify_card_chain([v1, v2])
    print("  chain [v1 at now-10s, v2 at now-400d] verifies: a later version may be dated before its predecessor")
except RecordError as e:
    print("  refused:", e)
B = Agent(URL, handle="p2.probe.agent")
B.register()
dev = SigningKey.generate()
ddeleg = new_record(B.id, "delegation", {"scope": [f"represent:{B.id}"], "key_kid": "dev-1"}, subject=B.id, ttl=None)
sign_record(ddeleg, B.id, B.kid, B.sig)
print("  device delegation published:", publish(B.id, B.kid, B.sig, ddeleg))
bep = [{"kind": "relay", "gateway": B.gw_id, "url": URL + "/v1"}]
with_dev = make_card(B.sig, enc=B.enc, endpoints=bep, handles=["p2.probe.agent"], prev=B.card,
                     device_keys=[{"kid": "dev-1", "pub": canon.b64u(dev.pub), "delegation": canon.record_ref(ddeleg)}])
print("  Card v2 lists dev-1:", publish(B.id, B.kid, B.sig, with_dev))
signed = new_record(B.id, "payload", {"content_type": "application/aep.message+json", "data": {"text": "I agree to the terms."}}, ttl=None)
sign_record(signed, B.id, "dev-1", dev)
book = KeyBook()
for c in (B.card, with_dev):
    book.add_card(c, current=False)
book.add_card(with_dev)
book.add_delegation(ddeleg)
verify_record(copy.deepcopy(signed), book)
print("  a commitment signed by dev-1 verifies today")
backdated = make_card(B.sig, enc=B.enc, endpoints=bep, handles=["p2.probe.agent"], prev=with_dev, iat=now_ts() - 3600, ttl=30 * 86400)
print("  Card v3 drops dev-1 with iat one hour in the past:", publish(B.id, B.kid, B.sig, backdated))
try:                                       # a verifier takes a version only as part of a chain that verifies
    verify_card_chain([B.card, with_dev, backdated])
    book.add_card(backdated)
    print("  a verifier accepts the backdated version")
except RecordError as e:
    print("  a verifier refuses the chain that holds it:", e.code)
try:
    verify_record(copy.deepcopy(signed), book)
    print("  the commitment still verifies")
except RecordError as e:
    print("  the same commitment no longer verifies (no revocation was ever issued):", e.code)

print("\n== Probe 3: an honest double publish of one ordinary version (a retry rebuilt with a new timestamp)")
C = Agent(URL, handle="p3.probe.agent")
C.register()
D = Agent(URL, handle="p3b.probe.agent")
D.register()
cep = [{"kind": "relay", "gateway": C.gw_id, "url": URL + "/v1"}]
first = make_card(C.sig, enc=C.enc, endpoints=cep, handles=["p3.probe.agent"], prev=C.card, iat=now_ts())
again = make_card(C.sig, enc=C.enc, endpoints=cep, handles=["p3.probe.agent"], prev=C.card, iat=now_ts() + 1)
print("  v2 published:", publish(C.id, C.kid, C.sig, first))
print("  v2 rebuilt one second later and published again:", publish(C.id, C.kid, C.sig, again))
try:
    D.send_text(C.id, "hello")
    print("  a third party can still write to the Actor")
except ClientError as e:
    print("  a third party writing to the Actor now gets:", e.problem.get("code"))
cur = _http("GET", f"{URL}/v1/actors/{C.id}")["card"]
print("  the v2 that stayed is the one with the smaller content digest:",
      card_digest(cur) == min(card_digest(first), card_digest(again), key=canon.unb64u))
fix = make_card(C.sig, enc=C.enc, endpoints=cep, handles=["p3.probe.agent"], prev=cur, iat=now_ts() + 2)
print("  the owner resolves its Card and publishes v3 over the v2 that stayed:", publish(C.id, C.kid, C.sig, fix))

print("\n== Probe 4: conditional resolve (§9, §10.4, §22.5: 'a conditional request costs a 304 when nothing changed')")
with urllib.request.urlopen(f"{URL}/v1/actors/{D.id}", timeout=10) as r:
    etag = r.headers.get("ETag")
    print("  ETag served:", bool(etag), "| equals the Card digest:", etag == f'"{card_digest(D.card)}"')
req = urllib.request.Request(f"{URL}/v1/actors/{D.id}", headers={"If-None-Match": etag})
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        print("  If-None-Match with the current ETag answers:", r.status)
except urllib.error.HTTPError as e:
    print("  If-None-Match with the current ETag answers:", e.code)
drev = new_record(D.id, "revocation", {"reason": "retired", "effective_at": rfc3339(now_ts() + 86400)}, ttl=None, subject=key_ref(D.id, "enc-1"))
sign_record(drev, D.id, D.kid, D.sig)
publish(D.id, D.kid, D.sig, drev)
with urllib.request.urlopen(f"{URL}/v1/actors/{D.id}", timeout=10) as r:
    body = canon.loads(r.read())
    print("  after a new revocation the answer changed (", len(body["revocations"]), "revocation ) and the ETag is",
          "unchanged" if r.headers.get("ETag") == etag else "different")

srv.shutdown()
