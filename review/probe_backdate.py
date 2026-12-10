# SPDX-License-Identifier: Apache-2.0
"""Probe 5: how far can a sender backdate its own signature at an honest ingress Gateway?

Run from the package root:   python review/probe_backdate.py
or:                          python review/run_independent.py probe review/probe_backdate.py

An ingress checks no lower limit on `iat`, so the answer is the Envelope's lifetime, up to seven days, with nobody's
help (§5, §11.5, §18.0). The behaviour is by design, and the acceptance rule of §11.5 covers the window.

One bound needs nobody's help either: no key was in force before an Actor's first Card version (§11.5). So the
sender here is an Actor whose Card is eight days old, and the last line is an Actor registered a moment ago that dates
an Envelope a day back: it is refused.
"""
import os
import socket
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ref"))

from aep import envelope as envmod
from aep.client import Agent, _http
from aep.crypto import SigningKey
from aep.gateway import Gateway
from aep.record import make_card, message_payload, now_ts, rfc3339, sign_record

with socket.socket() as _s:   # a port the system has free now: two runs on one machine do not meet
    _s.bind(("127.0.0.1", 0))
    PORT = _s.getsockname()[1]
URL = f"http://127.0.0.1:{PORT}"
gw = Gateway(URL, "probe.agent", local_endpoints=True)
srv = gw.serve("127.0.0.1", PORT)
B = Agent(URL, handle="p5b.probe.agent")
B.register()
# An Actor that has had its Card for eight days. It is not registered here: a Gateway registers a Card when it is made
# (§9.1), and this one admits any sender whose Card verifies (§10.4), so the Card travels in cards[].
key = SigningKey.generate()
old = make_card(key, endpoints=[{"kind": "relay", "gateway": gw.id, "url": URL + "/v1"}], iat=now_ts() - 8 * 86400)
N = Agent(URL, handle="p5n.probe.agent")          # and one whose first Card is a moment old
N.register()


def dated(actor, kid, sig, cards, back, what):
    rec = message_payload(actor, f"signed {what} ago, or so it says")
    rec["iat"] = rfc3339(back)
    rec["exp"] = rfc3339(back + 7 * 86400)
    sign_record(rec, actor, kid, sig, signed_at=back)
    env = envmod.new_envelope(actor, B.id, rec, ttl=7 * 86400, iat=back)
    envmod.sign(env, kid, sig)
    res = _http("POST", f"{URL}/v1/send", {"envelopes": [env], "cards": cards})
    ok = [r for _, r in B.sync(wait=1) if r.get("type") == "payload"]
    B.ack()
    return (f"ingress {'accepted' if res['accepted'] else res['rejected'][0]['error']['code']};"
            f" the recipient {'verified it, signed_at ' + ok[0]['sigs'][0]['signed_at'] if ok else 'refused it'}")


for days in (1, 6):
    back = now_ts() - days * 86400 - 3600
    print(f"  Envelope and signature dated {days} d 1 h in the past: "
          + dated(old["issuer"], "sig-1", key, [old], back, f"{days} days"))
print("  the same, a day back, from an Actor whose first Card is a moment old: "
      + dated(N.id, N.kid, N.sig, N.chain, now_ts() - 86400 - 3600, "a day"))
srv.shutdown()
