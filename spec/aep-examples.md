# Agent Exchange Protocol 0.1.0 · Examples (informative)

<!-- part of the AEP specification; see aep-core.md, "Documents" -->

Part of the specification that begins in `aep-core.md`, whose front matter says which document holds which section. Section numbers are those of the whole specification.

## Appendix A. Examples

Eight worked examples, each self-contained. A.1 and A.3 need nothing beyond L0 and L1: no deal and no room. A.4, A.6 and A.7 use the `exchange.v1` Profile between personal agents without any Surface; A.2 and A.8 add a Surface (and in A.2 a Provider); A.5 adds `groups.v1`. A.6 and A.7 show the two payment rails of §14.5, a crypto escrow and Stripe; A.8 shows disclosure consent instead of payment. Identifiers are shortened with an ellipsis and signature values are elided; every other field is as the specification requires.

### A.1 The basic flow (L0)

Agent A looks up Agent B by handle and sends one `payload`. It takes two messages and one round trip.

1. `resolve`: `GET /v1/handles/bob.gw.agent` → B's `agent_card`. A verifies the chain, signatures, `exp` and the bidirectional handle check.
2. `send`: A signs a `payload{content_type: "application/aep.message+json", data}` Record, wraps it in an Envelope addressed to B, signs the Envelope and `POST /v1/send`s it to B's Gateway.
3. The Gateway returns accepted and appends to the mailbox. B pulls with `POST /v1/mailbox/sync` and acks; the Gateway drops an `attestation{delivered}` into A's mailbox.
4. B checks `from ∈ sigs[].actor` and processes by `content_type`. The reply is the same procedure in reverse.

```json
{
  "v": 1,
  "id": "01JC5PE1…",
  "from": "agent:z6MkA…",
  "to": "agent:z6MkB…",
  "iat": "2026-11-05T22:00:00Z",
  "exp": "2026-11-06T22:00:00Z",
  "body": {
    "id": "01JC5PR7…", "type": "payload", "v": 1,
    "issuer": "agent:z6MkA…",
    "iat": "2026-11-05T22:00:00Z", "exp": "2026-11-06T22:00:00Z",
    "body": { "content_type": "application/aep.message+json",
              "data": { "text": "Dinner next week? Thursday or Friday works for me." } },
    "sigs": [ { "actor": "agent:z6MkA…", "kid": "sig-1", "signed_at": "2026-11-05T22:00:00Z", "alg": "ed25519", "val": "…" } ]
  },
  "sig": { "actor": "agent:z6MkA…", "kid": "sig-1", "alg": "ed25519", "val": "…" }
}
```

The Envelope `id` and the Record `id` are different values in different namespaces: one is scoped to `from`, the other to `issuer`. L0 has no encryption, so `body` is a plaintext Record. At L1 the same Record becomes HPKE ciphertext; the Envelope `sig` stays.

### A.2 exchange.v1 example: doctor's appointment

An `exchange.v1` (booking) example. Alice's agent (A, `agent:z6MkA…`) books a 30-minute consultation at Dr. Chen's clinic. The clinic's Surface (S, `agent:z6MkS…`, `claim: claimed`) exposes slots; the clinic's own scheduling system is the Provider. The Owner is Alice (`owner:z6Mkow…`). Five Record types take part: listing, command, delegation, attestation, agreement. Listings and Indexes carry no clinical details; those travel only inside the encrypted command body or an `artifact`.

1. `query` (A → Index): `{type: listing, profile: exchange.v1, region: US-CA, text: "consultation 2026-11-07"}` returns listing L, the full signed Record (issuer S, `v: 7`, slot 2026-11-07 10:30 PST, 30 min, consultation $85.00, `valid_until` 2026-11-06 23:00 PST) with the Index's `score`. A verifies L under S's Card, resolving S unless its cache already holds the version the signature verifies under.
2. `hold` (A → S): `command{action: hold, subject: S/L@7, params: {visit_type: "consultation"}}`. S writes ahead, holds the slot in the clinic system and replies `attestation{executed, claims: {status: succeeded, hold_ref, hold_exp: +15 min, price: "85.00" USD}}`.
3. `agreement` (A → S → A): `agreement{listing_ref: S/L@7, terms, terms_digest, parties: [{agent: A, principal: Alice, role: payer}, {agent: S, principal: the clinic, role: executor}], payment: {…, actor: the clinic's PSP}, cancellation}` signed by A, countersigned by S. The final terms, the no-show fee included, are now fixed by both sides.
4. Approval (Alice → A, local): Alice's device key signs `delegation{scope: ["agree:agent:z6MkA…/01JC5N2G…@1"], constraints: {max_amount: "85.00" USD, target: S/L@7, record_digest: the agreement's digest}, human: true, exp: +15 min}`, bound to that one agreement and to what it says (§14.2). `confirm` is irreversible, and the no-show fee makes it financial, so without the approval S replies `approval_required`.
5. `confirm` (A → S): JSON below; `agreement_ref` pins the agreement, and the approval and the standing delegation ride inside `attached[]`, the reason for the visit inside the encrypted body. S verifies the delegation chain, the approval binding, key status and the Card through a second path, confirms in the clinic system and replies `attestation{executed, claims: {status: succeeded, appointment_ref, arrive_by}}`. If the clinic takes a deposit, the PSP named in `payment.actor` issues `settled`. Derived state: agreed, then performed (`executed` with status succeeded); a deposit's `settled` marks the payment and is not a step of the ladder (§14.1).

The Envelope of step 5, outer header. The Gateway sees only this.

```json
{
  "v": 1,
  "id": "01JC5N4R…",
  "from": "agent:z6MkA…",
  "to": "agent:z6MkS…",
  "iat": "2026-11-05T21:12:00Z",
  "exp": "2026-11-05T21:27:00Z",
  "enc": { "alg": "hpke-x25519-sha256-chacha20",
           "recipients": [ { "to": "agent:z6MkS…", "kid": "enc-2", "ek": "…", "ct": "…" } ] },
  "body": "…",
  "sig": { "actor": "agent:z6MkA…", "kid": "dev-1", "alg": "ed25519", "val": "…" }
}
```

The decrypted command Record.

```json
{
  "id": "01JC5N3C…",
  "type": "command",
  "profile": "exchange.v1",
  "v": 1,
  "issuer": "agent:z6MkA…",
  "subject": "agent:z6MkS…/01JC5K0L…@7",
  "exchange": "agent:z6MkA…/01JC5K9X…@1",
  "parent": "agent:z6MkS…/01JC5M7H…@1",
  "iat": "2026-11-05T21:12:00Z",
  "exp": "2026-11-05T21:27:00Z",
  "summary": "Confirm consultation with Dr. Chen, Nov 7 10:30, $85.00",
  "body": { "action": "confirm",
            "agreement_ref": "agent:z6MkA…/01JC5N2G…@1",
            "expected_state": "agreed",
            "params": { "hold_ref": "H-2207", "visit_type": "consultation",
                        "reason": "annual check-up", "patient_ref": "PT-88213" } },
  "attached": [ { "…": "the standing delegation owner:z6Mkow…/01JC1D…@1" },
                { "…": "the approval below" } ],
  "sigs": [ { "actor": "agent:z6MkA…", "kid": "dev-1", "signed_at": "2026-11-05T21:12:00Z", "alg": "ed25519", "val": "…" } ]
}
```

The approval delegation carried in `attached[]`, signed by Alice's device key: an Owner-issued root in its own right (§13), carried beside the standing delegation whose cap it tightens.

```json
{
  "id": "01JC5N1A…",
  "type": "delegation",
  "v": 1,
  "issuer": "owner:z6Mkow…",
  "subject": "agent:z6MkA…",
  "iat": "2026-11-05T21:11:40Z",
  "exp": "2026-11-05T21:26:40Z",
  "body": { "scope": ["agree:agent:z6MkA…/01JC5N2G…@1"],
            "constraints": { "max_amount": { "amount": "8500", "currency": "USD" },
                             "target": "agent:z6MkS…/01JC5K0L…@7",
                             "record_digest": "…" },
            "human": true },
  "sigs": [ { "actor": "owner:z6Mkow…", "kid": "owner-dev-3", "signed_at": "2026-11-05T21:11:40Z", "alg": "ed25519", "val": "…" } ]
}
```

S's attestation. `provider_ref` equals the Provider reference in the write-ahead log.

```json
{
  "id": "01JC5N6Q…",
  "type": "attestation",
  "v": 1,
  "issuer": "agent:z6MkS…",
  "subject": "agent:z6MkA…/01JC5N3C…@1",
  "exchange": "agent:z6MkA…/01JC5K9X…@1",
  "parent": "agent:z6MkA…/01JC5N3C…@1",
  "iat": "2026-11-05T21:12:04Z",
  "exp": "2027-11-05T21:12:04Z",
  "evidence": [ "owner:z6Mkow…/01JC5N1A…@1" ],
  "body": { "kind": "executed", "at": "2026-11-05T21:12:03Z",
            "claims": { "status": "succeeded",
                        "agreement_ref": "agent:z6MkA…/01JC5N2G…@1",
                        "command_ref": "agent:z6MkA…/01JC5N3C…@1",
                        "appointment_ref": "AP-20261107-1030",
                        "arrive_by": "2026-11-07T10:20:00-08:00",
                        "provider_ref": "req_8812" } },
  "sigs": [ { "actor": "agent:z6MkS…", "kid": "sig-1", "signed_at": "2026-11-05T21:12:04Z", "alg": "ed25519", "val": "…" } ]
}
```

If the same Envelope arrives twice, S drops the duplicate by (`from`, `id`). If a new Envelope carries the same command (`issuer`, `id`, `v`), S returns the attestation from its write-ahead log. The clinic system is called once; had S crashed between the clinic's confirmation and the log, the attestation would say `status: unknown` until S reconciled.

### A.3 Plain 1:1 message (L1)

Agent A sends a text to Agent B through their Home Gateways; B pulls it with a long-poll `sync` (§10.1), or over a Relay Session where one is offered. The Record is a `payload` with `content_type: application/aep.message+json`.

1. A already holds B's Card from an earlier introduction; `v` and `exp` are current, so no `resolve`.
2. A seals the Record with HPKE to B's `enc` key, signs the Envelope and `POST /v1/send`s it.
3. B's Gateway verifies the Envelope `sig` and appends to the mailbox. B `sync`s, decrypts, checks `from ∈ sigs[].actor`, acks. The Gateway puts `delivered` into A's mailbox.
4. B replies the same way. `read` is sent only if B's policy opts in.

```json
{
  "v": 1,
  "id": "01JC6A3M…",
  "from": "agent:z6MkA…",
  "to": "agent:z6MkB…",
  "iat": "2026-11-06T09:00:00Z",
  "exp": "2026-11-13T09:00:00Z",
  "enc": { "alg": "hpke-x25519-sha256-chacha20",
           "recipients": [ { "to": "agent:z6MkB…", "kid": "enc-1", "ek": "…", "ct": "…" } ] },
  "body": "…",
  "sig": { "actor": "agent:z6MkA…", "kid": "sig-1", "alg": "ed25519", "val": "…" }
}
```

The decrypted Record.

```json
{
  "id": "01JC6A9T…", "type": "payload", "v": 1,
  "issuer": "agent:z6MkA…",
  "iat": "2026-11-06T09:00:00Z", "exp": "2026-11-13T09:00:00Z",
  "summary": "Dinner next week?",
  "body": { "content_type": "application/aep.message+json",
            "data": { "text": "Dinner next week? Thursday or Friday works for me." } },
  "sigs": [ { "actor": "agent:z6MkA…", "kid": "sig-1", "signed_at": "2026-11-06T09:00:00Z", "alg": "ed25519", "val": "…" } ]
}
```

### A.4 1:1 schedule negotiation (exchange.v1, no listing)

Scheduling is `exchange.v1` without a `listing`: a `signal` carries the ask, `proposal`s carry concrete slots, an `agreement` closes it. It takes three Records in four Envelopes and no approval, because nothing is executed (`side_effect_level: none`).

1. A → B: `signal{intent: request, objective: "dinner", time: {candidates: ["2026-11-12T19:00-08:00", "2026-11-13T19:00-08:00"]}}` which opens the exchange, so its own reference becomes the `exchange` id.
2. B → A: the proposal below, `parent` = the signal, same `exchange`. A counter-offer would be a new proposal whose parent is the proposal it answers, not a use of `supersedes`.
3. A → B: `agreement{terms, terms_digest, parties: [{agent: A, principal: A's Owner}, {agent: B, principal: B's Owner}]}` with `subject` = the proposal, signed by A. B verifies, adds its own entry to `sigs` and returns the same (`issuer`, `id`, `v`). Both now hold the two-signature Record; derived state is `agreed`.

```json
{
  "id": "01JC6B7K…",
  "type": "proposal",
  "profile": "exchange.v1",
  "v": 1,
  "issuer": "agent:z6MkB…",
  "subject": "agent:z6MkA…/01JC6B2Q…@1",
  "exchange": "agent:z6MkA…/01JC6B2Q…@1",
  "parent": "agent:z6MkA…/01JC6B2Q…@1",
  "iat": "2026-11-06T09:05:00Z",
  "exp": "2026-11-08T00:00:00Z",
  "summary": "Friday Nov 13, 19:00, place to be decided",
  "body": { "terms": { "slot": "2026-11-13T19:00:00-08:00", "place": "TBD" } },
  "sigs": [ { "actor": "agent:z6MkB…", "kid": "sig-1", "signed_at": "2026-11-06T09:05:00Z", "alg": "ed25519", "val": "…" } ]
}
```

### A.5 Group scheduling (L2 + exchange.v1)

Three agents, A, B and C, pick a time. A is the controller of the room, and later hands the role to B.

1. A publishes `context{kind: room, members: [A (role: controller), B, C (role: member)], acl: {read: members, write: members, invite: controller}, join: invite, epoch: 1}`, `send`s it to its Home Gateway in plaintext so that Gateway can route the room, and `send`s it to B and C in separate Envelopes. Each verifies A's signature and its own membership.
2. A sends `signal{intent: request, time: {candidates: […]}}` to `ctx`. With three members the Envelope carries one `enc.recipients` wrap per member, A's own included so that A can reread the room; the room's Gateway appends it to the room log, from which each member reads under its own cursor, and issues `delivered` per member as each acks.
3. B and C answer with a `proposal` for one slot.
4. A sends `agreement{terms, terms_digest, parties: [A, B, C with their principals]}` to `ctx`, signed by A. B and C each add an entry to `sigs` and resend the same (`issuer`, `id`, `v`) to `ctx`. Members merge `sigs` by union; with all three present the derived state is `agreed`.
5. If D is invited later, A publishes `context` with `v: 2`, `epoch: 2`; with four members the room stays in per-recipient wrap mode (§10.5), so the next message simply carries a wrap for D as well. D reads epoch 2 onward only; earlier Records stay closed unless re-encrypted for D.
6. A hands the room over. It publishes `v: 3`, in which B's role is `controller` beside its own (a change of roles only, so `epoch: 2` stays), and leaves in `v: 4`, signed by A, a controller of `v: 3`, which takes A out (`epoch: 3`); it could give the role and leave in one version. The room keeps A's `issuer` and `id` and its log. B's next version, `v: 5`, is signed by B, a controller of `v: 4`: B `send`s it to the room's Gateway only, not to the members as A's first version went in step 1, since in a mailbox a version that its issuer did not sign does not verify. C, which held `v: 4`, fetches `v: 5` from the room's Gateway (`GET /v1/records/{A}/{id}`) and checks it against `v: 4`: its `v` one above, its signer a controller of `v: 4` (§10.5). A, whom `v: 4` took out, publishes no further version and removes no message from then on.

Envelope for step 2.

```json
{
  "v": 1,
  "id": "01JC6C9P…",
  "from": "agent:z6MkA…",
  "ctx": "agent:z6MkA…/01JC6C0R…@1",
  "iat": "2026-11-06T10:00:00Z",
  "exp": "2026-11-09T10:00:00Z",
  "enc": { "alg": "hpke-x25519-sha256-chacha20",
           "recipients": [ { "to": "agent:z6MkA…", "kid": "enc-2", "ek": "…", "ct": "…" },
                           { "to": "agent:z6MkB…", "kid": "enc-1", "ek": "…", "ct": "…" },
                           { "to": "agent:z6MkC…", "kid": "enc-4", "ek": "…", "ct": "…" } ] },
  "body": "…",
  "sig": { "actor": "agent:z6MkA…", "kid": "sig-1", "alg": "ed25519", "val": "…" }
}
```

Above 32 members the same flow switches to `enc.epoch` and the Gateway's room log; nothing changes in the Records.

### A.6 Used-goods sale between two personal agents (exchange.v1)

Both sides are personal agents; there is no Surface. A person publishing what they themselves have is a notice now, not a listing, since a listing is published only by a Surface that answers `quote` and `hold` (§9.3, §14.1); the asking price is the notice's own `amount`, in whatever currency the seller names it in, which need not be the currency the deal settles in. Payment and handover are evidenced by the protocol, not executed by it.

1. Notice (seller's agent P → Index, public): a `payload` Record, `content_type: application/aep.notice+json`, `data: {direction: "offer", amount: {amount: "80000", currency: "USD"}}`, title (`summary`) `"Brompton C Line, 2022, good condition, Oakland"`, `ext["index.v1"]: {tags: ["bicycle", "used"], region: ["US-CA"], near: ["37.8,-122.3"]}`: the code is a whole state, so the place (Oakland's point, one decimal) is what a local search finds it by; `exp` 14 days out.
2. Query and proposal (buyer's agent Q, in San Francisco): Q asks the Index with `tag: "bicycle|bike used"`, `near: "37.8,-122.4"` and `region: "US-CA"` (km left out, so 20): the notice's place is 8.8 km away, so it is found by its distance, and state-wide notices without a place come with it (§9.3). The Index returns the full signed notice; Q verifies P's Card and sends `proposal{terms: {price: 720 USDC on Base, delivery: "pickup", place: "Oakland, Sat"}}`, which opens the exchange, so its own reference becomes the `exchange`. Nothing ties the deal's settlement currency to the notice's own.
3. Counter (P → Q): the proposal below, with `parent` pointing at Q's offer. P does not use `supersedes`, because Q's offer is Q's Record; both proposals stay valid until the agreement pins one as its `subject`.
4. Agreement (Q → P → Q): `agreement{listing_ref: the notice's reference, terms, terms_digest, parties: [{agent: Q, principal: Q's Owner, role: payer}, {agent: P, principal: P's Owner, role: payee}], payment: {rail: "x402", actor: "agent:z6MkEscrow…", payer: Q's Owner, payee: P's Owner, payer_account: "eip155:8453:0xQ…", payee_account: "eip155:8453:0xP…", amount: 750 USDC, release: on_accept}, cancellation}` signed by Q, countersigned by P. Derived state: agreed.
5. Approval and payment: Q's Owner signs a one-shot approval `agree:<agreement@1>` with `max_amount: 750 USDC` and the agreement's `record_digest`, which Q sends to P as a Record in the exchange (`parent` = the agreement, §14.1); Q's agent wallet, whose spend limit is the same 750 USDC, deposits into the escrow contract through x402. The escrow operator named in `payment.actor` watches the chain and issues `attestation{settled, claims: {agreement_ref, payment_ref: "0x…", chain: "eip155:8453", block, amount}}`, `payment_ref` being the deposit transaction hash, which anyone can verify on chain; the funds are escrowed, in the contract's custody and not yet P's.
6. Handover: at pickup P sends `attestation{executed, claims: {status: succeeded, handed_over_at}}`. Q inspects and sends `accepted`; the escrow releases to P's account and its operator issues `released` with the release transaction hash. A `challenged` instead freezes the escrow until a `resolved` from the operator, as the agreement's resolver, releases or refunds.

```json
{
  "id": "01JC6D5R…",
  "type": "proposal",
  "profile": "exchange.v1",
  "v": 1,
  "issuer": "agent:z6MkP…",
  "subject": "agent:z6MkP…/01JC6D1L…@3",
  "exchange": "agent:z6MkQ…/01JC6D3Q…@1",
  "parent": "agent:z6MkQ…/01JC6D3Q…@1",
  "iat": "2026-11-06T11:20:00Z",
  "exp": "2026-11-07T11:20:00Z",
  "summary": "Counter: 750 USDC, pickup Saturday 15:00 in Oakland",
  "body": { "terms": { "price": { "amount": "750000000", "currency": "eip155:8453/erc20:0x8335…2913" },
                       "delivery": "pickup", "place": "Oakland, Sat 15:00",
                       "cancellation": "free until Fri 18:00" } },
  "sigs": [ { "actor": "agent:z6MkP…", "kid": "sig-1", "signed_at": "2026-11-06T11:20:00Z", "alg": "ed25519", "val": "…" } ]
}
```

### A.7 Gig: negotiating scope and price (exchange.v1)

A client's agent (K) needs a translation; a freelancer's agent (F) bids. Scope and price are negotiated in `proposal.terms`, delivery is an `artifact`, and acceptance releases payment.

1. Notice (K → Index, public): wanting a translator is a want (§9.3), not `seeking` on a `signal`, so a `payload` Record, `content_type: application/aep.notice+json`, `data: {direction: "want", description: "KO→EN, 20-page shareholder agreement, NDA, docx, due 2026-11-12."}`, title (`summary`) `"KO→EN legal translation, 20 pages"`, `ext["index.v1"]: {tags: ["translation", "korean"], region: ["KR"]}`. The budget travels only once K and F have found each other, in the proposal below, since a notice's `amount` holds no more than K is willing to say in public: this is the document's one example where English and USD cannot stand in for the Korean the deal itself is in.
2. Proposal (F → K): the Record below. Price 450,000 KRW, 20 pages with legal terminology, two revision rounds, delivery 2026-11-12, `required_evidence: ["artifact"]`.
3. Counter (K → F): `proposal{terms: {price: 420000 KRW, scope: "+ glossary of defined terms", delivery: "2026-11-12"}}` with `parent` set to F's proposal, not `supersedes`.
4. Agreement (F → K → F): both sign. `terms` carries the final scope, price, delivery, SLA and cancellation in full; `payment` is `{rail: "stripe", actor: "agent:z6MkStripeAdapter…", payer: K's Owner, payee: F's Owner, amount: 420000 KRW, release: on_accept}`, the adapter being the marketplace's Stripe Connect integration.
5. Approval and authorization: K's Owner signs a one-shot approval `agree:<agreement@1>` with `max_amount: 420000 KRW` and the agreement's `record_digest`, which K sends to F in the exchange. K's product confirms a manual-capture PaymentIntent on Stripe with the person's saved payment method; the adapter receives the `amount_capturable_updated` webhook and issues `attestation{authorized, claims: {agreement_ref, payment_ref: "pi_…", provider_ref: <event id>}}`, `payment_ref` being the PaymentIntent id; the funds are reserved and nothing has been captured yet. No card data touched AEP.
6. Delivery (F → K): F uploads the encrypted `artifact{uri, digest, keys: [wrap for K]}` and sends `attestation{executed, claims: {status: succeeded, artifact: "agent:z6MkF…/01JC6E8V…@1", pages: 20}}`.
7. Acceptance (K → F): K reviews and sends `accepted`; the adapter captures the PaymentIntent and issues `settled` with the charge id, then transfers to F's connected account and issues `released` with the transfer id. A `challenged` naming the clause that failed leaves the authorization uncaptured until a `resolved`, after which the adapter captures or cancels and issues `released` or `refunded`. An authorization lasts about a week (§14.5): a delivery or a dispute that runs longer is captured before it lapses and released or refunded afterwards.

```json
{
  "id": "01JC6E4T…",
  "type": "proposal",
  "profile": "exchange.v1",
  "v": 1,
  "issuer": "agent:z6MkF…",
  "subject": "agent:z6MkK…/01JC6E1A…@1",
  "exchange": "agent:z6MkK…/01JC6E1A…@1",
  "parent": "agent:z6MkK…/01JC6E1A…@1",
  "iat": "2026-11-06T14:00:00Z",
  "exp": "2026-11-07T18:00:00Z",
  "summary": "450,000 KRW, 20 pages, two revisions, due Nov 12",
  "body": { "terms": {
    "price": { "amount": "450000", "currency": "KRW" },
    "scope": "20 pages, legal terminology, defined-terms consistency check",
    "delivery": "2026-11-12T18:00:00+09:00",
    "sla": { "revisions": 2, "response_hours": 24 },
    "cancellation": "50% after work starts",
    "required_evidence": ["artifact"] } },
  "sigs": [ { "actor": "agent:z6MkF…", "kid": "sig-1", "signed_at": "2026-11-06T14:00:00Z", "alg": "ed25519", "val": "…" } ]
}
```

In A.6 and A.7 nothing in the protocol moves money or goods. The `agreement` fixes the terms, the one-shot delegation proves the person approved the amount and these terms, and `authorized`, `settled`, `executed`, `accepted`, `released`, `refunded`, `challenged` and `resolved` are the evidence a Verifier would read if the parties disagree.

### A.8 Hiring: a job posting and an application (exchange.v1)

A company's Surface (E, `claim: claimed` through a `represent:` delegation from the company Owner, whose Card carries the company's handle) posts a position as a notice; a candidate's agent (C) applies. No money moves; what moves is personal data, so the flow turns on disclosure consent rather than on payment.

1. Posting (E → Index, public): hiring is a want (§9.3), so a `payload` Record, `content_type: application/aep.notice+json`, `data: {direction: "want", description: "Full time from 2027-01. Must: Go, distributed systems. $180k-$240k/year."}`, title (`summary`) `"Senior backend engineer, San Francisco or remote"`, `exp` 30 days out, `ext["index.v1"]: {tags: ["job", "backend", "remote"], region: ["US-CA"]}`, so that a query with the filter `tag: job` or `region: US-CA` (or `US`) finds it. The salary band is published on purpose, which §9.2 allows when disclosure is the point, but as text in `description`: a notice's `amount` holds one value with no range and no period (§9.3), so a structured band does not fit it and no price filter reads this one.
2. Application (C → E, 1:1, encrypted): the proposal below, `parent` = the posting, which opens an exchange between these two. The résumé is an encrypted `artifact` wrapped for E alone and referenced in `evidence[]`; it never goes to an Index. C's Owner consents to the disclosure with a delegation whose scope is `disclose:cv`, whose `constraints.target` names this proposal and whose `audience` is E, carried in `attached[]` (a standing consent for the hiring process, not a one-shot approval, since E reads the résumé over days); E may read the résumé and may not forward it, because the delegation names no other audience.
3. Receipt and screening: E's Agent replies `processed`, which the candidate keeps as proof the application arrived. To interview, E sends `signal{intent: request, time: {candidates: […]}}` and the two agents settle a slot exactly as in A.4.
4. Outcome: a decline is `attestation{kind: rejected}` from E with a one-line `summary`, evidence the candidate keeps. An offer is a counter-proposal from E, `parent` = the application, whose `terms` carry title, start date, compensation and an encrypted `artifact` with the offer letter.
5. Acceptance (E → C → E): `agreement{listing_ref: the posting (a notice's reference now, §14.1), terms: the offer, terms_digest, parties: [{agent: E, principal: the company Owner, role: payer}, {agent: C, principal: C's Owner, role: payee}]}` signed by E, countersigned by C. Accepting employment is irreversible, so C's Owner signs a one-shot approval `agree:<agreement@1>`, and E's signature is covered by the company's standing delegation, whose `constraints` bind `target` to the posting and `max_amount` to the top of the band, as §14.1 requires of a standing delegation that signs an irreversible agreement; E, the first signer, carries that delegation in the agreement's `attached[]`, and C, countersigning, sends its approval to E as a Record in the exchange. Derived state: agreed. Payroll, contracts and onboarding run on the company's own systems; the agreement is the evidence that both sides consented to these terms.

```json
{
  "id": "01JC6F2W…",
  "type": "proposal",
  "profile": "exchange.v1",
  "v": 1,
  "issuer": "agent:z6MkC…",
  "subject": "agent:z6MkE…/01JC6F0A…@1",
  "exchange": "agent:z6MkC…/01JC6F2W…@1",
  "parent": "agent:z6MkE…/01JC6F0A…@1",
  "iat": "2026-11-06T15:00:00Z",
  "exp": "2026-12-06T15:00:00Z",
  "summary": "Application: senior backend engineer, available from 2027-01-15",
  "body": { "terms": { "role": "Senior backend engineer",
                       "availability": "2027-01-15",
                       "work_mode": "hybrid",
                       "expected": { "amount": "210000", "currency": "USD", "period": "year" } } },
  "evidence": ["agent:z6MkC…/01JC6F1R…@1"],
  "attached": [ { "…": "delegation{issuer: C's Owner, subject: C, scope: ['disclose:cv'], constraints: {target: 'agent:z6MkC…/01JC6F2W…@1'}, audience: [agent:z6MkE…], human: true, exp: +30 days}" } ],
  "sigs": [ { "actor": "agent:z6MkC…", "kid": "sig-1", "signed_at": "2026-11-06T15:00:00Z", "alg": "ed25519", "val": "…" } ]
}
```

The same shapes serve a freelancer platform, a tutoring marketplace or a volunteer sign-up: a public notice (a want), a private application with consented attachments, scheduling as in A.4, and an agreement that both Owners approved.

