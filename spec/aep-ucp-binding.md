# AEP binding for UCP and AP2

Version 0.1.1, 2026-12-31. Written against the Universal Commerce Protocol (UCP) release `2026-08-25` (ucp.dev,
the checkout, order and AP2 mandates pages) and the Agent Payments Protocol (AP2) `0.2.0` (its CHANGELOG entry of
2026-04-28: Checkout Mandate, Payment Mandate, Checkout Receipt, Payment Receipt). This is a separate specification
from the Agent Exchange Protocol (AEP) itself, with the package's version, in the form of the A2A binding
(`aep-a2a-binding.md`). Referred to from Core as bindings `aep-ucp.v1` and `aep-ap2.v1` (Core §15.2).

MUST, SHOULD and MAY are used as in RFC 2119. "§n" with no prefix cites this document; "Core §n" cites
`aep-core.md`; "Profiles §n" cites `aep-profiles.md`.

## 1. Scope and boundary

UCP is a checkout protocol between a platform (the buyer's agent) and a business (the merchant). AP2 is a security
layer inside such a protocol: signed mandates from the person and signed receipts. Neither has a way to find the
other party, neither keeps a record both sides hold, and UCP's transports assume the business is an HTTPS server
that is always online. AEP adds those (Core §1.2): the business is found by handle, notice or Index (Profiles §9.3);
every carried message is a Record signed by an Actor whose Card chain leads to its Owner; a message waits in the
mailbox while the peer is offline; and the signed Records of one checkout are a record both sides keep, which is
the evidence AP2's dispute section asks for and leaves to others to retrieve.

Every leg that runs between two agents rides AEP under this binding. The legs that run to a payment service, a
network or a person stay on UCP's and AP2's own channels:

| Leg | Between | On AEP |
|---|---|---|
| `create_checkout`, `get_checkout`, `update_checkout`, `cancel_checkout` and their answers | platform agent and business agent | yes (§3) |
| `complete_checkout` with an AP2 Checkout Mandate and a closed AP2 Payment Mandate, and its answer | platform agent and business agent | yes, sealed (§3, §5) |
| `complete_checkout` with a payment handler's token (a wallet or tokenizer token) | platform and business | **no**: the token is a live payment credential (§5); this one call goes over UCP's own REST, MCP or A2A transport, and the rest of the session may still ride AEP |
| Order events (UCP's order webhooks) | business agent to platform agent | yes (§3); the best fit, since they are asynchronous and the platform may be offline |
| AP2 Checkout Receipt, an `unresolved_constraint` error, a forwarded Payment Receipt | merchant agent to shopping agent | yes (§4) |
| The business profile (`/.well-known/ucp`) | anyone, over HTTPS | no; pointed to from the Card (§2) |
| Tokenization, the credential provider, the Payment Mandate to it | platform and credential provider | no: the provider's own API |
| Capture, the PSP's check of a mandate, the network | business, PSP, network | no |
| The person's approval and signature (AP2's Trusted Surface, which MUST NOT be an agent), `continue_url` (3DS, review), embedded checkout, identity linking (OAuth) | a person, in a browser or wallet | no; a `continue_url` may be delivered in a carried answer and is a stranger's link (§6) |

A carried message runs under the receiving Agent's own policy (Core §1.4): `processed` means the Agent read and
handled it, never that it placed an order or paid. AEP never holds or moves funds.

## 2. The Card field

A business agent that also serves UCP directly points to its UCP profile with the A2A binding's `ext["interfaces.v1"]`
(A2A binding §3), which this binding registers the value `"ucp"` for:

```json
"ext": { "interfaces.v1": [
  { "protocol": "ucp", "version": "2026-08-25", "card": "https://shop.example/.well-known/ucp" }
] }
```

The URL is checked to the same rule as an A2A card pointer. UCP's profile has no field that names an AEP Actor, so
this pointer is one-way: it says the Actor claims the profile, and it proves nothing about the business. The
business's own UCP signatures (AP2's `merchant_authorization`, and HTTP message signatures with the profile's
`keys`) remain what proves the business on UCP's side, and a reader checks them against the profile it fetches.

An Actor that accepts carried UCP or AP2 lists `application/aep.ucp+json` or `application/aep.ap2+json` in its
Card's `supported.content_types`; a sender MUST NOT send either type to an Actor whose Card does not list it (Core
§15.1's general extension rule applies to a content type the same way). A hosted Runtime Agent lists a type when its profile's `protocols` names the protocol, `ucp` or `ap2` (`docs/runtime-v1-reference.md`).

## 3. UCP: the content type and the carried bytes

`application/aep.ucp+json`, registered by AEP for one carried UCP operation, answer or order event, provisional
like AEP's other `application/aep.*+json` types (Core §21). A `payload` Record carrying it:

- `content_type`: `application/aep.ucp+json`.
- `data_bytes`: base64url of a JSON object `{ "operation": <name>, "ucp_agent"?: <profile URI>, "body": <UCP JSON> }`,
  byte for byte. Never `data`: UCP's JSON MAY hold floating-point numbers and `null`, which a Record's `data` may
  not (Core §6.2). `body` is the request or response body exactly as UCP's REST binding defines it. `ucp_agent` is
  the profile URI UCP's `UCP-Agent` header carries, and is required on a request.
- `content_digest`: SHA-256 of `data_bytes`, SHOULD be stated (Core §7).
- `foreign`: `{ protocol: "ucp", version: "2026-08-25", context_id?, request_id? }`: `context_id` is the checkout
  id once the business has assigned one; `request_id` is the `Idempotency-Key` of a request (always sent, so a
  retry over AEP is recognized as UCP intends) and the `Webhook-Id` of an order event.

| UCP | `operation` | AEP Record |
|---|---|---|
| `POST /checkout-sessions` | `create_checkout` | one `payload` from the platform agent; its Record id opens one AEP `exchange` anchor for the checkout (Core §6) |
| `GET /checkout-sessions/{id}` | `get_checkout` | one `payload`; also how a platform recovers after a lost answer |
| `PUT /checkout-sessions/{id}` | `update_checkout` | one `payload`; a full replacement, as in UCP |
| `POST .../complete` | `complete_checkout` | one `payload`, sealed (§5) |
| `POST .../cancel` | `cancel_checkout` | one `payload` |
| The answer to any of these | the same name | one `payload` from the business agent, `parent` = the request Record; `body` is UCP's checkout object, with its `status`, `messages` and errors, unchanged. A UCP error is carried here, never mapped to AEP's `rejected` (A2A binding §4 gives the reason) |
| An order webhook | `order_event` | one `payload` per order snapshot from the business agent, `parent` = the `complete_checkout` Record, `foreign.request_id` = the `Webhook-Id`. `Webhook-Timestamp` is the Record's `iat`; the Record's signature stands in for UCP's HTTP message signature on this leg, and the platform still checks that the signer is the business the checkout ran with (the issuer of the `complete_checkout` answer) |

A message of UCP's own A2A transport (DataParts under `a2a.ucp.checkout`, `a2a.ucp.checkout.payment`,
`a2a.ucp.checkout.signals`) is carried by the A2A binding instead, with UCP's extension URI in
`foreign.extensions` (A2A binding §4); this binding is for two agents that speak UCP without A2A.

## 4. AP2: the content type and the carried bytes

When AP2 rides inside UCP (UCP's AP2 mandates extension: `ap2.merchant_authorization` on each checkout answer,
`ap2.checkout_mandate` on `complete_checkout`, the Payment Mandate as the payment instrument's credential), it
travels in the UCP body under §3 and needs nothing more. `application/aep.ap2+json`, registered by AEP and
provisional like the others, is for an AP2 object sent on its own between a shopping agent and a merchant agent:

- `data_bytes`: base64url of `{ "object": <name>, "jwt": <the compact JWT or SD-JWT, with its disclosures and
  key binding, as AP2 issued it> }`, `object` one of `checkout_mandate`, `checkout_receipt`, `payment_receipt`.
  Every AP2 hash (`checkout_hash`, `sd_hash`) is over exact strings, which `data_bytes` keeps.
- `foreign`: `{ protocol: "ap2", request_id? }`, `request_id` being the Payment Mandate's `transaction_id` when
  there is one. The `vct` inside the JWT names the mandate's own version, so `foreign.version` is not used.

| AP2 object | Between | AEP Record |
|---|---|---|
| Checkout Mandate (closed, and the open one it rests on, with disclosures) | shopping agent to merchant agent | `checkout_mandate`, `parent` = the merchant's signed checkout Record, sealed |
| Checkout Receipt, including its error form (`unresolved_constraint` brings the person back) | merchant agent to shopping agent | `checkout_receipt`, `parent` = the Record that carried the Checkout Mandate (`checkout_mandate` or `complete_checkout`) |
| Payment Receipt, forwarded after the processor returned it | merchant agent to shopping agent | `payment_receipt`, `parent` = the Record that carried the Checkout Mandate |

AEP's Record signature wraps AP2's signatures and never replaces them: a receiver verifies the AP2 chain on AP2's
terms (the person's or Agent Provider's key, the merchant's key). An AEP Owner's approval is not AP2's user
signature, and AP2's user signature is not an AEP delegation.

## 5. Payment credentials (Core §15.2's rule)

No Record carries a live payment credential: a card number, a payment handler's token, a network token, a wallet
token, or any other value that lets its holder move funds without a further signature from the payer. In UCP that
is a `payment.instruments[*].credential` other than a closed AP2 Payment Mandate. A platform agent MUST NOT put
such a credential in a carried `complete_checkout`; it sends that one call over UCP's own transport. A business
agent that receives one in a Record MUST NOT use it, and answers with UCP's `payment_failed` error. A closed AP2
Payment Mandate and a Checkout Mandate are signed by the payer for one transaction, so they are evidence, not a
credential, and MAY ride.

Every `complete_checkout`, every answer to it and every `checkout_mandate` MUST travel sealed (Profiles §11.4), and
the rest of a checkout SHOULD: a checkout holds the buyer's address and other personal data, and mandates hold
payment details the person disclosed to one merchant only.

## 6. Security

1. **Injection.** A carried checkout, its `messages`, a product title, a receipt's `error_description` and a
   `continue_url` are text from another party, under the rule of delivery, never execution (Core §1.4).
2. **A carried request is still only a message.** A business agent decides under its own policy whether to accept
   a checkout; a platform agent asks its person before anything that commits money, as it would over UCP directly.
3. **Two kinds of authority, kept apart.** An AEP delegation is not an AP2 mandate, and the reverse. A receiver
   MUST verify the AP2 chain itself and MUST NOT treat the AEP sender's signature as the person's authorization.
4. **Escalation as phishing.** A `requires_escalation` status with a `continue_url`, or an AP2 receipt that asks
   the person to approve again, is a stranger's request. The URL rules of Core §18.1 apply to it, and a person
   opens it only after the platform has shown whose checkout it is.
5. **The signer is the business.** A platform checks that every answer and order event of a checkout is signed by
   the Actor it opened the checkout with (the recipient of `create_checkout`), as UCP's order webhook rules ask.

## 7. Left out

A gateway from AEP to a business that speaks only UCP over HTTPS (it would hold the platform's identity and follow
strangers' URLs); a back-pointer from a UCP profile to an AEP Actor (UCP defines no such field); UCP's cart,
catalog and identity linking capabilities; AP2's Payment Mandate to a credential provider; an AEP attestation kind
for a checkout state; carriage inside groups (a checkout has two parties).
Closing a checkout in `exchange.v1`'s terms is optional: a payment Actor MAY add `settled` or `refunded`
(aep-exchange.md §14.5).

## 8. Vectors

`vectors/records_envelopes.json`: `ucp_complete_checkout`, alice's `complete_checkout` carrying an AP2 Checkout
Mandate and a closed Payment Mandate; `ucp_order_event`, bob's order snapshot, `parent` naming it; and
`ap2_checkout_receipt`, bob's AP2 Checkout Receipt, `parent` naming the same request. Each carries `data_bytes`, a
matching `content_digest` and `foreign`. The vectors show the Records before sealing; on the wire a
`complete_checkout` travels sealed (§5).
