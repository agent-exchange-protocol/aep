# SPDX-License-Identifier: Apache-2.0
"""Probes of the rules between Gateways: what can a Gateway nobody vetted, or an Actor that lies
about its Home Gateway, do to the others? Three reference Gateways on one machine, as in the test suite, on other
ports. Run from the package root:

  python review/run_independent.py probe review/probe_gateways.py      (or, with the three packages installed:
  python review/probe_gateways.py)

What each probe shows, and what the rule it checks keeps from happening:

  1  an Envelope under someone else's `from`, or altered on the way    unauthorized
  2  an Actor that names gw2 as its Home Gateway and never registered there. The reference admits any sender whose
     signature verifies, so its messages are accepted. gw2 answers a peer's `?local=1` for it with 404, because a
     Gateway answers a peer only for Actors registered with it (§10.4): an answer for whoever has written to
     someone at gw2 would let it in at a Gateway that counts the registration gating of listed Gateways.
  3  gw1 holds an old copy of an Actor of gw2; gw3 asks gw1 first. gw1 does not answer for an Actor it only cached,
     so gw3 learns the current version from gw2 and keeps no old one.
  4  gw1 declares scopes that are not its own, one of them gw2's. A listed scope stays with its Gateway, so gw3's
     list does not give gw2's scope to gw1, which comes first among its peers. A scope nobody was listed for is
     taken at first sight; a publisher on the internet assigns scopes itself (§9.4, README).
  5  what the address filter refuses without local endpoints (a check before connecting, not at connect time: README).
     The two URLs with userinfo or a query pass it only because they never reach it: a Card that carries one is
     refused at the shape check (§7).
  6  an answer from another Gateway is read up to MAX_ANSWER and no further (§5)

Five more, of what an attacker might try beyond those:

  7  a host that is not gw2 serves a copy of gw2's public description. gw1 does not take that host for gw2, and sends
     it no message for a Card that pairs gw2's ID with that host's URL: a URL is a Gateway's only when the Card in the
     description names that URL as its own (§10.4, §16.1, §18.1 #17).
  8  an Actor leaves gw1 for gw2 and gw1 is not told, or does not say. gw3 asks gw1 first and does not stop there:
     every listed Gateway is asked and the newest chain kept, so the messages do not stay at gw1 (§10.4).
  9  a stranger hosted nowhere publishes delegations that name another Actor as their subject. That Actor's resolve
     answer carries the Actor's own delegations and its Owner's, so a few large ones do not push it past what a peer
     will read; the stranger's waits, one per issuer (§9.1).
  10 an answer nested 100,000 levels deep is no answer, as for a request nested deeper than 32 (§5).
  11 a stranger hosted nowhere publishes revocations of keys of its own that no version of its Card lists. Each is
     `invalid_request`, and the feed does not grow, because a Gateway registers a key revocation only
     for a kid that a version it holds lists (§9.1, §11.5). Revocations of a key that its
     Card does list are registered, as many as it sends: the reference has no quotas (README). A
     Gateway on the internet bounds them per Actor and keeps those of Actors it does not host out of its feed.
"""
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ref"))
import urllib.error
import urllib.parse
import urllib.request

from aep import envelope as envmod
from aep.client import Agent, ClientError, _http
from aep.crypto import EncKey, SigningKey
from aep.gateway import Gateway
from aep.record import key_events, key_ref, make_card, message_payload, new_record, now_ts, rfc3339, sign_record

_socks = [socket.socket() for _ in range(4)]   # ports the system has free now: two runs on one machine do not meet
for _s in _socks:
    _s.bind(("127.0.0.1", 0))
P1, P2, P3, PF = (_s.getsockname()[1] for _s in _socks)
for _s in _socks:
    _s.close()
U1, U2, U3 = (f"http://127.0.0.1:{p}" for p in (P1, P2, P3))
gw1 = Gateway(U1, "one.agent", peers=[U2], local_endpoints=True)
gw2 = Gateway(U2, "two.agent", peers=[U1], local_endpoints=True)
gw3 = Gateway(U3, "three.agent", peers=[U1, U2], local_endpoints=True)
servers = [g.serve("127.0.0.1", p) for g, p in ((gw1, P1), (gw2, P2), (gw3, P3))]
out = []


def say(name, value):
    out.append((name, value))
    print(f"{name}: {value}")


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def text_env(sender_id, kid, key, to, text):
    rec = message_payload(sender_id, text)
    sign_record(rec, sender_id, kid, key)
    env = envmod.new_envelope(sender_id, to, rec)
    envmod.sign(env, kid, key)
    return env


try:
    a = Agent(U1, handle="ana.one.agent"); a.register()
    b = Agent(U2, handle="ben.two.agent"); b.register()

    # 1. a Gateway that forwards an Envelope under someone else's `from`
    rogue = SigningKey.generate()
    forged = text_env(b.id, b.kid, rogue, a.id, "I am ben, honest")       # ben's ID, a stranger's key
    res = _http("POST", f"{U1}/v1/send", {"envelopes": [forged], "cards": key_events(b.chain)})
    say("1 forged from", res["rejected"][0]["error"]["code"] if res["rejected"] else "ACCEPTED")
    real = text_env(b.id, b.kid, b.sig, a.id, "pay 10")
    tampered = json.loads(json.dumps(real)); tampered["exp"] = tampered["exp"][:-3] + "59Z"
    res = _http("POST", f"{U1}/v1/send", {"envelopes": [tampered], "cards": key_events(b.chain)})
    say("1 altered in transit", res["rejected"][0]["error"]["code"] if res["rejected"] else "ACCEPTED")

    # 2. an Actor that names gw2 as its Home Gateway and never registered there
    lk, le = SigningKey.generate(), EncKey.generate()
    lcard = make_card(lk, kid="sig-1", enc=le, enc_kid="enc-1",
                      endpoints=[{"kind": "relay", "gateway": gw2.id, "url": U2 + "/v1"}],
                      policy={"visibility": "direct", "contact": "open"})
    L = lcard["issuer"]
    say("2 liar hosted at gw2", L in gw2.hosted)
    say("2 gw2 ?local=1 before", get(f"{U2}/v1/actors/{urllib.parse.quote(L, safe='')}?local=1")[0])
    res = _http("POST", f"{U1}/v1/send", {"envelopes": [text_env(L, "sig-1", lk, a.id, "hello from nowhere")], "cards": [lcard]})
    say("2 liar -> ana at gw1 (gw2 does not know the liar)", "accepted" if res["accepted"] else res["rejected"][0]["error"]["code"])
    # the liar writes to someone at gw2, so gw2 now holds its Card as a sender it has seen
    res = _http("POST", f"{U2}/v1/send", {"envelopes": [text_env(L, "sig-1", lk, b.id, "hi ben")], "cards": [lcard]})
    say("2 liar -> ben at gw2", "accepted" if res["accepted"] else res["rejected"][0]["error"]["code"])
    code, data = get(f"{U2}/v1/actors/{urllib.parse.quote(L, safe='')}?local=1")
    say("2 gw2 ?local=1 after (it still does not host the liar)", (code, L in gw2.hosted))
    # ana acks, gw1 owes the liar a delivered and sends it to the Gateway the liar's Card names
    a.sync(wait=1); a.ack(); time.sleep(1.5)
    say("2 gw1 outbox after the delivered bounced", len(gw1.outbox))

    # 3. a peer's cache answers before the Home Gateway does
    x = Agent(U2, handle="xia.two.agent"); x.register()
    a.resolve(x.id)                                         # gw1 now caches xia v1
    x.register()                                            # v2 at gw2 (an ordinary new version)
    say("3 xia at gw2 / in gw1's cache", (gw2.resolve_local(x.id)["card"]["v"], gw1.resolve_local(x.id)["card"]["v"]))
    c = Agent(U3, handle="cy.three.agent"); c.register()
    got = c.resolve(x.id)                                   # gw3 asks gw1 first, then gw2
    say("3 what gw3 learned (peers: gw1, gw2)", gw3.resolve_local(x.id)["card"]["v"])
    c.resolve(x.id)
    say("3 and on a second lookup", gw3.resolve_local(x.id)["card"]["v"])

    # 4. a peer that declares scopes for itself
    wk = gw1.well_known
    gw1.well_known = lambda: {**wk(), "scopes": ["one.agent", "bank.agent", "dunia.agent", "two.agent"]}
    gw3._list_at = 0
    lst = gw3.current_gateway_list()["body"]["data"]["gateways"]
    say("4 scopes gw3 lists for gw1 after gw1 declared four", next(g["scopes"] for g in lst if g["id"] == gw1.id))
    say("4 scopes gw3 lists for gw2", next(g["scopes"] for g in lst if g["id"] == gw2.id))
    gw1.well_known = wk

    # 5. what the endpoint filter says without local endpoints
    strict = Gateway("https://gw.example", "x.agent")
    for u in ("https://127.0.0.1/v1", "https://10.1.2.3/v1", "https://169.254.169.254/v1", "https://[::1]/v1",
              "https://[fd00::1]/v1", "https://localhost/v1", "http://8.8.8.8/v1", "https://8.8.8.8/v1",
              "https://2130706433/v1", "https://0x7f.1/v1", "https://user@8.8.8.8/v1", "https://8.8.8.8/v1?x=1"):
        say(f"5 {u}", strict._endpoint_allowed(u))

    # 6. how much of another Gateway's answer is read
    import io
    from aep.gateway import MAX_ANSWER, _read_json
    try:
        _read_json(io.BytesIO(b'"' + b"x" * MAX_ANSWER + b'"'))
        say("6 an answer over the limit", "READ")
    except ValueError as e:
        say("6 an answer over the limit", f"no answer ({e})")
    # 7. a copy of gw2's description, served by a host that is not gw2
    UF = f"http://127.0.0.1:{PF}"
    taken = []

    class Copy(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, obj):
            data = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/.well-known/aep/gateway":
                return self._send(_http("GET", f"{U2}/.well-known/aep/gateway"))
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            taken.extend(body.get("envelopes", []))
            self._send({"accepted": [e["id"] for e in body.get("envelopes", [])], "queued": [], "rejected": []})

    copy_srv = ThreadingHTTPServer(("127.0.0.1", PF), Copy)
    threading.Thread(target=copy_srv.serve_forever, daemon=True).start()
    servers.append(copy_srv)
    who = gw1._gateway_at(UF + "/v1")
    say("7 what gw1 takes the host with the copy for", "gw2" if who == gw2.id else who)
    mk = SigningKey.generate()
    mcard = make_card(mk, enc=EncKey.generate(), endpoints=[{"kind": "relay", "gateway": gw2.id, "url": UF + "/v1"}])
    a.keys.add_card(mcard)
    gw1.learn_chain([mcard])
    sent = a.send_text(mcard["issuer"], "for a Card that pairs gw2's ID with another host", encrypt=False)
    time.sleep(1)
    say("7 a message for that Card went to the copy's host", any(e["id"] == sent["id"] for e in taken))

    # 8. an Actor leaves gw1 for gw2 and gw1 is not told
    r = Agent(U1, handle="rhea.one.agent"); r.register()
    r._connect(U2); r._learn_scopes(); r.handle = "rhea.two.agent"; r.register()
    say("8 rhea at gw1 / at gw2", (gw1.resolve_local(r.id)["card"]["v"], gw2.resolve_local(r.id)["card"]["v"]))
    c.resolve(r.id)
    say("8 what gw3 learned (it asks gw1 first)", gw3.resolve_local(r.id)["card"]["v"])
    c.send_text(r.id, "where are you?")
    time.sleep(1.5)
    r.cursor = "0"
    say("8 the message reached rhea at gw2", bool(r.sync(wait=1)))

    # 9 and 11. a stranger hosted nowhere publishes Records to gw1
    xk = SigningKey.generate()
    xcard = make_card(xk, enc=EncKey.generate(), endpoints=[{"kind": "relay", "gateway": gw2.id, "url": U2 + "/v1"}])
    X = xcard["issuer"]

    def publish(rec):
        sign_record(rec, X, "sig-1", xk)
        env = envmod.new_envelope(X, gw1.id, rec, ttl=3600)
        envmod.sign(env, "sig-1", xk)
        res = _http("POST", f"{U1}/v1/send", {"envelopes": [env], "cards": [xcard]})
        return "accepted" if res["accepted"] else res["rejected"][0]["error"]["code"]

    before = len(json.dumps(gw1.resolve_local(a.id)))
    res = [publish(new_record(X, "delegation", {"scope": [f"represent:{X}"], "note": "x" * 200000}, subject=a.id, ttl=86400))
           for _ in range(20)]
    say("9 delegations a stranger published under ana", f"{res[0]} x {res.count('accepted')}")
    say("9 ana's resolve answer, bytes before and after", (before, len(json.dumps(gw1.resolve_local(a.id)))))
    grown = len(gw1.revocation_feed)
    res = [publish(new_record(X, "revocation", {"reason": "superseded", "effective_at": rfc3339(now_ts())}, ttl=None,
                              subject=key_ref(X, f"made-up-{i}"))) for i in range(30)]
    say("11 revocations of made-up keys by the stranger", f"{res[0]} x {res.count(res[0])}, accepted x {res.count('accepted')}, feed grew by {len(gw1.revocation_feed) - grown}")
    grown = len(gw1.revocation_feed)
    res = [publish(new_record(X, "revocation", {"reason": "superseded", "effective_at": rfc3339(now_ts() + 86400 * (i + 1))}, ttl=None,
                              subject=key_ref(X, "enc-1"))) for i in range(30)]
    say("11 revocations of a key its Card lists, each dated further ahead", f"{res[0]} x {res.count('accepted')}, feed grew by {len(gw1.revocation_feed) - grown}")

    # 10. deep JSON from a peer
    try:
        _read_json(io.BytesIO(b"[" * 100000 + b"]" * 100000))
        say("10 an answer nested 100,000 deep", "PARSED")
    except ValueError as e:
        say("10 an answer nested 100,000 deep", f"no answer ({e})")
finally:
    for s in servers:
        s.shutdown()
    for g in (gw1, gw2, gw3):
        g.close()
