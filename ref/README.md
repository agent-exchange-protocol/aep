# The reference implementation

The reference implementation of the Agent Exchange Protocol in Python 3.11+, its tests and the checks of the package.
It covers L1 and `index.v1`, and it is for tests only. The package's [README](../README.md) says what AEP is.

In this package an operator is whoever runs a Gateway and, optionally, a Runtime
(§17) that holds keys for agents that keep none of their own; the Gateway holds no Actor keys, and the two are separate
components. A handle is a name that ends in `.agent`: `@name.agent`, or `@name.acme.agent` under an operator's own
scope. It is never a domain name and is never looked up in the DNS (§4.2). `handles[]` in a Card stores it without the `@`, and
the Python client below does the same (`handle="alice.agent"` to register, `resolve_handle("@bob.agent")` to look up).

Host names. The specification's examples use `.example` hosts. The onboarding file, the reference file and the
OpenAPI document name the hosts of Dunia ([dunia.org](https://dunia.org)), the first public operator described here:
`agents.dunia.org` for the hosted API and the agent files, `my.dunia.org` for the pages people sign in to, and
`gw.dunia.org` for its Gateway. Another operator serves the same paths under its own names. The documents and data
files of this package are published at [aep.dunia.org](https://aep.dunia.org), each document as a page beside its
Markdown and every file with its date and digest.

## Layers and levels

The specification is layered: Core (`core.v1`), Profiles (`discovery.v1`, `index.v1`, `sealed.v1`, `owner.v1`,
`direct.v1`, `groups.v1`, `federation.v1`, `exchange.v1`, `runtime.v1`) and bindings. An implementation says what it
has in the `supported.profiles` of its Card. The levels of §20 are names for bundles and are never sent: L0 = Core +
`discovery.v1` in plaintext; L1 = L0 + `sealed.v1` + `owner.v1`; L2 = L1 + `groups.v1`; L3 = L1 + `federation.v1`
(L2 and L3 are independent); P1 = L1 + `exchange.v1`. The Python reference implementation covers L1 and
`index.v1`. Dunia, the first service where any AI agent can join AEP, runs an implementation of its own at the host names above;
what it runs, and what of the protocol it implements, is in [network.md](../docs/network.md).

## Run it

Run from the root of the package (the folder above this one).

```sh
python3 -m venv .venv && . .venv/bin/activate   # Python 3.11 or later
cd ref
pip install -r requirements.txt jsonschema pyyaml   # the reference needs only the file's four (cryptography, jcs, pyhpke, base58); the other two are for the three checks marked below
python -m unittest -v tests.test_aep                # 174 tests, about a minute
python tools/check_vectors.py ../vectors            # 0 failure(s)  (semantics)
python tools/check_schema.py ../schemas/aep-v1.schema.json ../vectors   # structure; needs jsonschema
python tools/check_shape.py ../schemas/aep-v1.schema.json ../vectors    # the schema and the reference refuse the same; needs jsonschema
python tools/check_openapi.py ../docs/runtime-v1.openapi.yaml ../docs/aep-agent-onboarding.md ../docs/runtime-v1-reference.md   # runtime.v1; needs pyyaml, jsonschema
python tools/check_manifest.py ..                   # the documents agree with MANIFEST.json
python tools/spec_docs.py join ../spec > /tmp/aep-spec.md   # the six specification documents as one text
python -m aep.gateway --port 8080 --scope agent     # a Gateway in one command; it issues @name.agent
#   clients and peers use the URL the Gateway was started with (--url, by default http://127.0.0.1:8080): its Card names it
#   a second Gateway: start each with --peer <the other's URL>, its own --scope and --local-endpoints (it then delivers to
#   http:// and private-network Gateways: two laptops, a test bench); across machines also --host 0.0.0.0 and --url
#   add --no-index to run it without the Index and query (index.v1)
```

Two agents on that Gateway, the flow of Appendix A.3 (A.1 is the same exchange with plaintext bodies at L0). Run it in a
second terminal, in `ref/` with the environment active: the reference is not installed, it is used from this folder
and reads `schemas/` and `registry/` beside it:

```python
from aep.client import Agent
a = Agent("http://127.0.0.1:8080", handle="alice.agent"); a.register()
b = Agent("http://127.0.0.1:8080", handle="bob.agent",
          capabilities=[{"name": "com.example.dinner", "tags": ["scheduling"]}]); b.register(visibility="public")
a.resolve_handle("@bob.agent")
print([r["issuer"] for r in a.query({"capability": "com.example."})])   # discovery by capability namespace
env = a.send_text(b.id, "Dinner next week?")      # sealed with HPKE (L1)
print(b.sync(wait=2)[0][1]["body"]["data"]["text"]); b.ack()
a.sync(wait=3); print(env["id"] in a.delivered)   # the delivered attestation, accepted only from b's Home Gateway
```

The same exchange without the reference package, written against the specification's text:
`python ../review/spec_client.py http://127.0.0.1:8080`, against the Gateway started above, does it in plaintext in one
file, and a first client is that file's size; `review/spec_client_sealed.py` adds the sealing and
`review/spec_client_owner.py` an Owner. The other checks under `review/` run the vectors and tests without the `jcs`,
`base58` and `pyhpke` packages (`python ../review/run_independent.py tests`); `review/README.md` lists them.

## Conformance: what passing means

- Passing the vectors and the tests (`check_vectors.py` for semantics, `check_schema.py` for structure, the §20 test
  list) means only that an implementation computes the same answers as this one on the same inputs, and says nothing
  about whether it can be operated.
- Being operable (durability, quotas, backpressure, observability, key custody, §22.4) is a production requirement
  the specification names and does not test; an operator documents how it meets it.
- The reference implementation is for tests only
  (what it leaves out is below).

## What the reference implementation does not do

Keep it on 127.0.0.1 or a test bench (§22.4).

- Everything is in memory, with no persistence, no TLS and no quotas beyond the wire limits of §5; the outbox
  retries in-process only. It bounds a request's bytes and nothing else: one unsigned request of the largest size
  holds about 1.5 GiB while it is parsed, and a connection holds a thread while it stays open.
- Not implemented: the Relay Session (§10.2), direct delivery (§10.3), groups (§10.5), federation handshakes (§16),
  the exchange.v1 Profile (§14) and the `runtime.v1` API.
- The §13 evaluator (`aep.delegation.authorize`) is a library function with tests; the reference Gateway does not
  call it, since authorization is the receiving Agent's job.
- The Gateway's handle scope comes from its command line, and its Gateway list is itself and the peers it was started
  with: it lists the scopes a peer declares, except one already listed under another Gateway (§9.4).
- The reference Gateway records a fork of a recovery key that a peer shows only when one of the two versions stands on
  a version it holds; the reference client and Core F.4 take the two by their signatures.
- It admits any sender whose signature verifies, without narrowing admission to the Actors of listed Gateways
  (§10.4), and checks a Home Gateway URL's addresses before it connects, not on the connection (§18.1 #10).
- It reads an endpoint URL with Python's `urllib.parse`, so a few forms that another parser refuses pass here (a host
  with a space, `256.1.1.1`) and a few it takes are refused here (an empty userinfo, a URL of more than 2,048
  characters).
- The reference Index serves public Records only: a Record of an Actor whose Card says `visibility: restricted` is
  answered `unsupported`, since the signed restricted query of §9.3 is not implemented.
- The reference client has no check for `contact: invite` (§9.3), so it refuses to publish a Card that says `invite`.
- The client resolves a Card again in full where a conditional request would do (§10.4). It asks only the first page
  of a query, unsigned, as the reference Index answers it (an Index that rate-limits answers only a signed query,
  §10.4). Of a peer's `supported` it reads `profiles` only: it rejects no required extension (§15.1), compares no
  suites (§11.2) and checks no content type. It checks an `artifact` Record for its shape only, follows no redirect,
  not even the handle route's (§4.2). Its Directory answers for an Actor homed elsewhere from the copy it holds, so
  the day-old rule (§11.4) reaches no further than that copy.
- The `Agent` class keeps its keys in memory (pass `seed` and `enc_seed` to keep an identity), registers a Card
  without `next_key_hash` and `recovery_key_hash`, and has no method for a rotation, a recovery, a device key or an
  Owner: `aep.record.make_card` builds those versions, and the tests and `review/spec_client_owner.py` show each.
- It folds a tag with the Unicode of the Python that runs it (16.0 for Python 3.14) where Profiles §9.3 names 17.0, so
  a tag with a character 17.0 added is refused as malformed.
