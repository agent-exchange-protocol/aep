# AEP binding for x402

Version 0.1.1, 2026-12-31. Written against x402 protocol version 2 (`x402Version: 2`; the x402 specification and
its HTTP, MCP and A2A transport documents). This is a separate specification from the Agent Exchange Protocol (AEP)
itself, with the package's version, in the form of the A2A binding (`aep-a2a-binding.md`). Referred to from Core as
binding `aep-x402.v1` (Core §15.2).

MUST, SHOULD and MAY are used as in RFC 2119. "§n" with no prefix cites this document; "Core §n" cites
`aep-core.md`; "Profiles §n" cites `aep-profiles.md`.

## 1. Scope and boundary

x402 lets a client pay a resource server: the server states what it wants paid (`PaymentRequired`), the client signs
a payment (`PaymentPayload`), and the server, usually through a facilitator, settles it on a chain and answers with
a `SettlementResponse`. Only the payer signs. The `PaymentRequired` is unsigned, so over HTTP the client trusts the
`payTo` it is given because TLS named the host.

Between two agents, those three messages ride AEP under this binding; the rest stays on x402's own channels:

| x402 | Between | On AEP |
|---|---|---|
| `PaymentRequired` | seller agent to buyer agent | yes, signed by the seller (§4) |
| `PaymentPayload` | buyer agent to seller agent | yes, sealed (§5) |
| `SettlementResponse`, one or more (an `escrow` flow settles twice) | seller agent to buyer agent | yes |
| `/verify`, `/settle`, `/supported` | seller and facilitator | no: a facilitator is a service, not an Actor |
| Settlement itself | facilitator and chain | no |
| A paid HTTP resource or MCP tool | buyer and a URL | no: x402's own HTTP and MCP transports |
| Finding a seller (a facilitator's `/discovery/resources`, the Bazaar's `/discovery/search`) | buyer and facilitator | alongside: AEP's notices and Index find a seller agent (Profiles §9.3) |

A carried message runs under the receiving Agent's own policy (Core §1.4). AEP never holds or moves funds; the
transaction hash in a `SettlementResponse` is what a reader checks on the chain.

## 2. The Card

An Actor that accepts carried x402 lists `application/aep.x402+json` in its Card's `supported.content_types`; a
sender MUST NOT send the type to an Actor whose Card does not list it (Core §15.1's general extension rule applies to a content type the same way). A hosted Runtime Agent lists it
when its profile's `protocols` names `x402` (`docs/runtime-v1-reference.md`). No other Card field is added.

## 3. The content type and the carried bytes

`application/aep.x402+json`, registered by AEP for one carried x402 object, provisional like AEP's other
`application/aep.*+json` types (Core §21). A `payload` Record carrying it:

- `data_bytes`: base64url of the x402 JSON object, byte for byte (the same JSON x402's HTTP transport puts in a
  base64 header, decoded). The three objects are told apart by their fields:
  `accepts` (a `PaymentRequired`), `accepted` and `payload` (a `PaymentPayload`), `success` (a
  `SettlementResponse`). Never `data`: `extra` and `extensions` are open, and the payer's signature over the
  authorization must survive byte for byte.
- `content_digest`: SHA-256 of `data_bytes`, SHOULD be stated (Core §7).
- `foreign`: `{ protocol: "x402", version: "2" }`. `request_id` is not used.

| x402 object | AEP Record |
|---|---|
| `PaymentRequired` | one `payload` from the seller, `parent` = the buyer's request (whatever message asked for the paid work); its Record id opens one AEP `exchange` anchor for the payment (Core §6) |
| `PaymentPayload` | one `payload` from the buyer, `parent` = the `PaymentRequired` Record, sealed (§5) |
| `SettlementResponse` | one `payload` from the seller per settlement, `parent` = the `PaymentPayload` Record; a failed settlement is one too (`success: false`, `errorReason`) |

A message of x402's own A2A transport (`x402.payment.*` metadata) does not ride the A2A binding: that transport is
written for A2A before 1.0, and the A2A binding carries A2A 1.0 (A2A binding §4). Two agents carry x402 between them
with this binding.

## 4. payTo is bound to the signer

Over AEP the `PaymentRequired` arrives in a Record signed by the seller's key. A buyer agent MUST NOT sign a
`PaymentPayload` unless:

1. the `PaymentRequired` Record verifies (Core §6) and its `issuer` is the Actor the buyer's request went to;
2. the buyer's `PaymentPayload` names that Record as its `parent`; and
3. its `accepted` is one of that Record's `accepts[]` entries unchanged, `payTo`, `network`, `asset` and `amount`
   included.

So the address paid is one the seller's own key named, and the signed Records show afterwards who named it. A
`payTo` from anywhere else (a notice, a web page, a message from a third Actor) is not paid under this binding. The
reference implementation states the check as `x402_payto_problem` (`ref/aep/record.py`).

## 5. Payment credentials (Core §15.2's rule)

A `PaymentPayload` is signed by the payer for one amount to one `payTo` within a time window, with a nonce, so it is
evidence and MAY ride; but until it is settled anyone holding it can submit it, so it MUST travel sealed
(Profiles §11.4). No Record carries a payer's wallet key, a facilitator's API key or any other value that moves
funds without the payer's further signature.

## 6. Security

1. **Injection.** A `resource.description`, `errorReason` or `extra` is text from another party (Core §1.4).
2. **The amount is the buyer's decision.** A carried `PaymentRequired` is a request to be paid. The buyer pays only
   within what its Owner allowed (a `delegation` with `constraints.max_amount`, Profiles §13, which travels only in
   `attached[]`), and asks its person when it is above that.
3. **A receipt is not settlement.** A `SettlementResponse` is the seller's statement; the transaction it names is
   checked on the chain before the buyer treats the payment as final.
4. **URLs from strangers.** `resource.url` and `iconUrl` fall under Core §18.1.

## 7. Left out

A facilitator as an Actor; the facilitator's own endpoints over AEP; a Card field that lists payment addresses (the
signed `PaymentRequired` already names them, §4); scheme rules (`exact`, `upto` and the others stay x402's); an AEP
attestation kind for payment states; carriage inside groups (a payment has one payer and one payee).

## 8. Vectors

`vectors/records_envelopes.json`: `x402_payment_required` from bob (`parent` naming alice's `a2a_request`),
`x402_payment_payload` from alice (`parent` naming it), and `x402_settlement` from bob (`parent` naming the
payment). Each carries `data_bytes`, a matching `content_digest` and `foreign`, and the first two pass
`x402_payto_problem` with bob as the seller. The vectors show the Records before sealing; on the wire a
`PaymentPayload` travels sealed (§5).

`vectors/invalid.json`, kind `x402-payto`, three payments refused by `x402_payto_problem`: to a `payTo` the signed
`PaymentRequired` did not name; to a `PaymentRequired` signed by an Actor the buyer did not ask; with a `parent` that
does not name the signed `PaymentRequired`.
