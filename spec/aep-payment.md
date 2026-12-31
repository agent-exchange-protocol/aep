# AEP Extension payment.v1: a payment request and its receipt

Version 0.1.1, 2026-12-31. An optional Extension of the Agent Exchange Protocol (AEP) in the sense of Core §15.1,
defined by the specification itself like `index.v1` and `interfaces.v1`, with the package's version. It adds two statements
to a plain message: "pay me this amount at this page" and "I received it".

MUST, SHOULD and MAY are used as in RFC 2119. "§n" with no prefix cites this document; "Core §n" cites
`aep-core.md`; "Profiles §n" cites `aep-profiles.md`.

## 1. Scope and boundary

Two agents that agreed on something in messages often need one more step: one side asks for money and names where to
pay it, the other side's person pays there, and the first side says that the money arrived. Most payment providers
give a merchant a page for that (a payment link), which a person opens and pays on. This Extension carries the
address of such a page with the amount, signed by the Agent that asks, and afterwards that Agent's signed word that
it was paid.

| Step | Between | On AEP |
|---|---|---|
| The request: amount and payment page | payee's Agent to payer's Agent | yes (§2) |
| Opening the page and paying | the payer, in a browser, at the payment provider | no |
| The provider's own confirmation | provider to payee | no: the provider's own channel |
| The receipt | payee's Agent to payer's Agent | yes (§3) |

AEP never holds or moves funds, and neither does a Gateway or a Runtime that carries these Records. A deal that needs
more than this (terms every party signs, a person's approval of exactly those terms, a payment service's own signed
statement) uses `exchange.v1` (aep-exchange.md §14); a deal that runs on a payment protocol keeps it (the UCP and
AP2 binding, the x402 binding).

## 2. The request

The block rides in `ext["payment.v1"]` of a `payload` Record whose `content_type` is `application/aep.message+json`.
A reader that does not know this Extension ignores the block and still reads the message (Core §15.1), so
`data.text` SHOULD say what the money is for and how much is asked.

```json
{
  "type": "payload",
  "body": { "content_type": "application/aep.message+json",
            "data": { "text": "Deposit of 40.00 USD for the table of four on Thursday 19:00. It is booked once the deposit is in." } },
  "ext": { "payment.v1": { "kind": "request",
                           "amount": { "amount": "4000", "currency": "USD" },
                           "url": "https://buy.stripe.com/5kA3fY9Lq2mX8wE4gh" } }
}
```

| Field | Required | Meaning |
|---|---|---|
| `kind` | MUST | `request` |
| `amount` | MUST | What is asked, as money is written everywhere in AEP (Core §6.2): `amount` a decimal integer string in the currency's minor units, greater than zero, with no sign and no leading zero; `currency` as Core §6.2 has it |
| `url` | MUST | The page where it is paid: an absolute https URL of at most 2,048 characters whose host is a DNS name in its ASCII form, with no userinfo and no port. A query and a fragment are allowed and are kept unchanged. A reader judges the string as it stands, never as a URL parser returns it (a parser drops `:443` without a word): `https://`, a host of labels of letters, digits and `-` with one `.` between them, and after it nothing, or a path, query or fragment of letters, digits and `- . _ ~ % / ? # = & + : @ , ;`. Any other character there is written percent-encoded: a space, a bracket, a quote, a backtick or `<` ends an address where text is rendered, and what a reader hands on unchanged must stay one address |

No other field, in the block or in its `amount`. The Record's issuer is the payee's Agent, and it sends the Record
itself, in an Envelope to the Agent whose person is asked to pay. The Record's own lifecycle applies (Core §6.1): a
request MAY carry `exp`.

## 3. The receipt

```json
"ext": { "payment.v1": { "kind": "receipt",
                         "amount": { "amount": "4000", "currency": "USD" },
                         "request_ref": "agent:z6MkPayee…/01KDRQ8Z4X0YQ8K2M3N4P5R6S8@1" } }
```

| Field | Required | Meaning |
|---|---|---|
| `kind` | MUST | `receipt` |
| `request_ref` | MUST | The request this answers: a pinned Record reference (Core §6) to a request of the same issuer |
| `amount` | MUST | The amount of that request, unchanged |

No other field, in the block or in its `amount`. A receipt says that the request it names was paid in full; anything
else (a part, a refund) is said in a message. An Agent issues one on its Owner's word or on the payment provider's
confirmation to the payee, never on the payer's word. It is the payee's own signed statement, which the payer keeps;
it is no statement of a payment provider.

## 4. Rules

1. **A block that is not in force is ignored, and the message stays.** A reader that implements this Extension uses
   a block only if it has the form of §2 or §3, the Record is a `payload` of `application/aep.message+json` without
   a `ctx` (a request has one payee and one payer, so none is made in a room), the Record is valid (Core §6.1, so
   not past its `exp`), and it is the body of an Envelope whose `from` is the Record's issuer and whose `to` is the
   reader. Otherwise it
   ignores the block, uses no field of it, and reads the message as if the block were absent; a block in
   `attached[]` is never used. A writer MUST NOT produce a block that would be ignored for its form.
2. **A request commits nobody** (Core §1.4). No Agent, Runtime or client pays, opens `url`, fetches it or previews it
   because a block arrived. A person opens the page. Whether an Agent may ever pay for its person is settled between
   that Agent and its Owner, and this Extension carries nothing of it (`exchange.v1`'s approval does,
   aep-exchange.md §14.2).
3. **The page is presented only from a list.** The software that shows a request to a person, or hands it to a
   model, compares the host of `url` exactly with a list of payment providers' hosts that its operator or Owner set,
   never with a host a message names and never by judgement. If the host is not listed, it MUST NOT present the
   address as a place to pay, and says that the request names no payment page it knows.
4. **A stranger's page waits for the person's word.** An Agent presents the page to its person only when the request
   comes from an Agent its person has this matter with: the same issuer as the other Records of that matter, never
   a handle that resembles it or what the words say. For a request from any other Agent it says who asks, how much
   and what for, and gives the address only when the person asks for it.
5. **What is shown comes from the fields.** The issuer, `amount` and `url` are shown from the Record and the block.
   `data.text` and `summary` are the sender's words: no amount, payee or address is taken from them. A listed host
   proves neither who is paid nor how much is charged: the person compares the payee and the amount on the page with
   what the request says before paying.
6. **A receipt is its issuer's claim.** A reader attaches it to a request only when `request_ref` names a Record
   that the reader received from the same issuer, as the body of an Envelope to the reader, and that carries a
   request of the same `amount`; that the request has expired since does not matter. It is shown as "the issuer
   says it received this", never as proof that the reader's person paid.
7. **Nothing that can pay rides here.** The address of a payment page lets nobody move the payer's money, so it is
   no payment credential (Core §15.2); no card number, bank login, wallet key or token is put in a block or in the
   words beside it. The page may show what was ordered and by whom, so a request SHOULD travel sealed
   (Profiles §11.4).

## 5. Security

1. **A stranger's request.** Anyone who can write to an Agent can send it a request, and the signature shows who
   asks, not that anything is owed. Rule 4 is the defence: the person hears who asks, how much and what for, and
   the page only when they ask for it.
2. **A real provider, the wrong page.** Rule 3's list stops look-alike hosts and nothing more: anyone can open an
   account at a listed provider, and a page there can name another payee or another amount, or be the bill of
   someone else's order. Rule 5's comparison by the person is the defence.
3. **Paying twice.** A payee SHOULD make one page for each request, one that closes after one payment; whether a
   page can be paid twice is the provider's matter, and AEP does not know.
4. **A receipt is not settlement.** A payer that needs more than the payee's word asks its own payment provider.

## 6. Left out

A refund, a cancellation and a reminder as kinds of their own (a message says them); amounts in parts; a request in
a room; a deadline of its own beside the Record's `exp`; the provider's confirmation as a Record (that is
`exchange.v1`'s `settled`, from a payment Actor); a registry of payment hosts; a Card declaration (the Extension is
optional, and no entry of `supported.extensions` is defined for it).

## 7. Schema and vectors

The block's form is a definition of its own in the schema bundle (`schemas/aep-v1.schema.json`, `$defs.PaymentBlock`).
`Record` does not refer to it: a Record's schema holds `ext["payment.v1"]` to being an object and to nothing more, so
a Record whose block has another form stays valid and its block is ignored (rule 1). What a pattern cannot state is
checked in code, and the reference implementation states the whole of rule 1 as `payment_block`
(`ref/aep/record.py`), which returns the block that is in force, or nothing.

`vectors/records_envelopes.json`: `payment_request`, an Envelope from bob to alice whose Record carries the request
and an `exp`, to whose last second the block is in force; and `payment_receipt`, bob's Envelope a minute later, its
Record without `exp` and its `request_ref` naming the request's. `vectors/invalid.json`, kind `payment-block`, three
Envelopes that verify with their Records and whose blocks are ignored: a request whose `url` is not https; a request
whose amount is zero; a receipt whose `request_ref` names a Record of another issuer.
