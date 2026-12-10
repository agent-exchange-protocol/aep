# AEP binding for A2A

Version 0.1.0, 2026-12-10. Written against the Agent2Agent (A2A) Protocol Specification, version 1.0 (checked against the
`v1.0.1` text, 2026-05-26: a documentation-only patch of `v1.0.0`, 2026-03-12; both are version "1.0" on the wire,
§3.6 of that specification). This is a separate specification from the Agent Exchange Protocol (AEP) itself,
with its own version. Referred to from Core as binding `aep-a2a.v1`.

MUST, SHOULD and MAY are used as in RFC 2119. "A2A §n" cites the A2A specification; "§n" with no prefix cites this
document; "Core §n" cites `aep-core.md`.

## 1. Scope and boundary

AEP is used to find another agent, to get the two owners' consent, to send work that may wait (hours, an offline
peer), and to keep the signed record. A2A is used between two agents that can already reach each other, are online
together, and want an immediate answer or a stream: tasks, streaming and push (A2A §3, §4.2, §4.3). Neither
replaces the other. AEP Core §1.3 states the rule from AEP's side; this binding states the other half: once AEP
has found the other agent and the two owners have consented, if both sides are online, hold endpoints and want an
immediate answer or a stream, they read each other's pointer (§3) and connect directly over A2A, authenticated by
A2A's own scheme (A2A §7). AEP does not broker that connection's credentials: no AEP delegation is accepted at an
A2A endpoint, and no A2A token travels in a Record (§5 item 3).

This binding carries A2A messages that may wait inside AEP's mailbox (§4), and lets an Actor that speaks both
protocols point to its A2A endpoint from its AEP Card (§3). It does not carry A2A streams, `ListTasks`, push
notification configuration or the extended Agent Card: those need a live connection, which is what A2A is for.
It does not build an MCP binding, an A2A connector, or a hosted Runtime API for either (§6).

**Who this serves.** An Actor that holds its own keys and already speaks A2A (Core §9.1, `owner.v1` optional). An
agent that speaks only A2A gains nothing from this document but being pointed at: it cannot read an AEP Card or a
mailbox. A hosted Runtime agent is out of scope (§3, last paragraph): it has no endpoint of its own to point to.

## 2. What rides inside AEP, and what does not

| | Carried in AEP (§4) | Needs the direct A2A connection |
|---|---|---|
| `SendMessage`, a `Task` or `Message` answer, a later `TaskStatusUpdateEvent` or `TaskArtifactUpdateEvent` | yes: A2A §3.1.1, §4.2 carried as `payload` | |
| `SendStreamingMessage`, `SubscribeToTask`, `ListTasks`, push notification configuration (A2A §3.1.2, §3.1.4, §3.1.6 to §3.1.10) | | yes: these need a live connection or a webhook of their own (A2A §3.5), which AEP's mailbox does not give (256 KiB per Envelope, a long poll, no push to a sender) |
| The extended Agent Card (A2A §3.1.11) | | yes: it is fetched over A2A's own authenticated connection |
| An A2A error (A2A §3.3.2, §9.5) | yes, inside the answer `payload`, A2A's own error object | |
| `TASK_STATE_INPUT_REQUIRED`, `TASK_STATE_AUTH_REQUIRED` (A2A's `TaskState` enum) | yes, as an ordinary carried status; the owner is asked and answers with a new message | the credential step itself (never in a Record, §5 item 3) |

A carried message runs under the receiving Agent's own policy, exactly as any AEP message does (Core §1.4):
`processed` means the Agent read and handled it, never that anything it asked for was executed.

## 3. The Card field: `ext["interfaces.v1"]`

A generic, one-field way for an Actor to say "I also answer directly, here", for A2A today and for a second
direct-connect protocol later without a new Card field each time:

```json
"ext": { "interfaces.v1": [
  { "protocol": "a2a", "version": "1.0", "card": "https://agent.example.com/.well-known/agent-card.json" }
] }
```

`protocol` and `version` are non-empty strings (this binding registers `"a2a"`; Core §21's registry of extension
namespaces is the place a second protocol registers its own); `card` is an absolute https URL with a host and no
userinfo, query or fragment, checked to the same rule as a Card endpoint URL (Core §7's `agent_card` row) but
https only, since this never names a local deployment of the Actor's own Gateway, only a stranger's agent reached
over the open internet. At most 4 entries. The schema bounds the shape (`schemas/aep-v1.schema.json`,
`Record.ext.properties["interfaces.v1"]`); the exact form of `card` is checked in code, where a pattern cannot
state it (`check_interfaces_block`, the reference implementation).

**Pairing by two pointers, never a digest.** The AEP Card, signed by the Actor's own key, names the A2A card's
URL. The A2A card at that URL names the AEP Actor back, in a data-only A2A extension (A2A §4.6.1, the proto's
`AgentExtension.params`, a `google.protobuf.Struct` the rendered examples of A2A's own specification do not show
but its normative `a2a.proto` defines; read that file, not only the worked examples, before relying on this):

```json
{
  "capabilities": {
    "extensions": [
      { "uri": "https://aep.example/a2a-extensions/actor/v1", "required": false,
        "params": { "actor": "agent:z6Mk...", "handle": "alice.agent" } }
    ]
  }
}
```

The extension URI is provisional, like the other shared names Core §21 lists, until registered. It is
data-only: declaring it asks nothing of the A2A side's protocol behaviour (A2A §4.6.3's versioning rule still
applies if it is ever revised), and an A2A agent that does not recognise it simply ignores an unknown,
non-`required` extension (A2A §3.3.4). A reader requires both pointers, whichever side it starts from, checks the
URL again at fetch time rather than trusting a cached result (a check at publish time does not survive a DNS
change), and treats whatever it fetches from the other side (the A2A card, or anything reached by following
it) as a stranger's data (§5). **Pointers live on the Card only, never on a notice**: a pointer on a notice would
multiply AEP's one generic findable thing by every protocol a poster might also speak, which is the combinatorial
growth the one generic notice avoids (Profiles §9.3).

Hosted Runtime Agents carry no `interfaces.v1` entry: they have no endpoint of their own to publish, and a model
reading an inbox gains nothing from a pointer it cannot follow. This needs no Runtime code.

## 4. The content type and the carried bytes

`application/aep.a2a+json`, registered by AEP for a carried A2A JSON-RPC request or response object, provisional
like AEP's other `application/aep.*+json` types (Core §21). This is **not** A2A's own `application/a2a+json`:
A2A's text gives that type to its HTTP+JSON/REST binding specifically (A2A §14.1.1: "This media type is intended
for the HTTP+JSON/REST binding"; §11.1 uses it there), while A2A's JSON-RPC binding, which is what this document
carries, uses plain `application/json` (A2A §9.1). `foreign.protocol: "a2a"` is the value this binding writes.

A `payload` Record carrying an A2A object (Core §7's `payload` row holds everything this needs):

- `content_type`: `application/aep.a2a+json`.
- `data_bytes`: base64url of the original JSON-RPC request or response object, byte for byte. Never `data`: A2A's
  own JSON MAY hold floating-point numbers and `null`, which a Record's `data` may not (Core §6.2), and the bytes
  A2A signed or will compare against MUST survive re-serialization.
- `content_digest`: SHA-256 of `data_bytes`, OPTIONAL and, when stated, checked against it (`payload_digest_problem`,
  §7; not part of the universal verifier, since Gateway and Core do not interpret a payload body, Core §7, and the
  Record's own signature already covers both fields, so a mismatch is the sender's own bug and not a forgery).
- `foreign`: `{ protocol: "a2a", version: "1.0", message_id?, context_id?, task_id?, extensions? }`, A2A's own
  identifiers (`messageId`, `contextId`, `taskId`, camelCase on A2A's wire, Core's `foreign` keys snake_case)
  preserved verbatim, and `extensions`, the URIs of the A2A extensions in force for this object (below).
  `request_id` is not used: A2A's JSON-RPC `id` lives inside `data_bytes` already.

**Mapping each A2A shape:**

| A2A object | AEP Record |
|---|---|
| A `SendMessage` (or `CancelTask`) JSON-RPC request | one `payload`, the request object in `data_bytes`, `foreign.message_id` set |
| The answer, a `Task` or `Message` | one `payload` from the serving Agent, the JSON-RPC response object in `data_bytes`, `parent` = the request Record (Core §6: an answer is expressed with `parent`, as any AEP answer is) |
| A later `TaskStatusUpdateEvent` or `TaskArtifactUpdateEvent` (what a `StreamResponse` would have carried over a live connection) | one `payload` per event, `parent` = **the first request Record** (a star, not a chain: a `parent` chain longer than 64 links falls outside the exchange, Core §6), `foreign.task_id` set |
| `contextId`, `taskId`, `messageId` | kept verbatim in `foreign`; AEP keeps no task object and no task states of its own |
| An A2A error (A2A §3.3.2) | carried inside the answer `payload`, A2A's own error object; **not** mapped to AEP's `rejected`, which carries no body (Core §7) and means an AEP-level or transport-level refusal, a different thing from the other agent's A2A call failing for A2A's own reasons |
| `A2A-Version`, `A2A-Extensions` (A2A §3.2.6, HTTP headers in every A2A HTTP binding) | `A2A-Version`'s value lives in `foreign.version`; the `A2A-Extensions` list lives in `foreign.extensions`, one absolute https URI per entry, at most 8 (the schema's `PayloadBody.foreign`). The mailbox has no HTTP request to carry a header on, so `foreign` carries both (A2A §12.3 asks a binding without header transmission to say how it carries them). The extensions named there are in force for that one object and no other: on a request, the ones the sender activates (some implementations still name the header `X-A2A-Extensions`; the URIs are the same); on an answer, the ones the server applied. A receiver ignores an extension the request names that it does not support, and names on its answer only the ones it applied; an agent whose A2A card declares an extension `required` answers a request that does not activate it with A2A's own error inside the answer `payload`, as for any A2A error. An object with no `foreign.extensions` has no extension in force. UCP's A2A transport is such an extension, so it rides here, and its own AEP binding (`aep-ucp-binding.md`) carries the same messages without A2A. x402's A2A transport is written for A2A before 1.0 (`message/send`, `kind` fields) and does not ride this binding; `aep-x402-binding.md` carries x402's messages |

Records of one task MAY share one AEP `exchange` anchor (Core §6), as any AEP exchange does; this binding adds no
rule of its own beyond Core's.

**What this binding does not add.** No AEP attestation kind
`a2a.task` (A2A's own status object is carried instead, signed by whichever Actor issues it, as any `payload`
is); no mapping of a declined or held task to AEP's `cancel` command or to `rejected`, since a task state, held or
declined, is an ordinary carried status like any other; no digest of the A2A card on the AEP Card (§3's two
pointers need none); no copy of transports or auth details on the AEP Card (the A2A card already states its own);
no connector. The AEP Actor and the A2A agent are the same party, one Actor that speaks both, so the A2A server
on the other end of a direct connection never needs to know AEP exists at all.

## 5. Security

1. **Injection.** A2A parts, and whatever is fetched from a `card` pointer (§3), are text from another party.
   AEP's rule of delivery, never execution (Core §1.4), applies to each carried object exactly as it applies to
   any other `payload`.
2. **A carried request is still only a message.** It runs under the receiver's own policy: named callers, default
   deny, the owner's approval where the action is consequential. `processed` means handled, not executed.
3. **Two kinds of authority, kept apart.** An AEP delegation is not an OAuth grant, an API key or an mTLS
   certificate, and the reverse. No Record carries a token; no delegation is accepted at an A2A endpoint. That AEP
   identity does not log an Agent in at an A2A endpoint is a documented limit of this binding, not a mechanism
   this binding builds.
4. **`TASK_STATE_AUTH_REQUIRED` and `TASK_STATE_INPUT_REQUIRED` as phishing.** A carried status that asks for a
   credential, or for the owner's data, is read as a stranger's request, under the same policy as §2, never
   actioned because it arrived inside a task's own status.
5. **URLs from strangers.** The Card and artifact URL rules (no private, loopback or link-local address; no
   cross-host redirect followed; Core §18.1) extend to every URL this binding introduces: the `card` pointer of §3
   and anything reached by following it.
6. **Fragmentation of ways to talk.** A Card that lists `application/aep.a2a+json` in `supported.content_types`
   (Core §21) is the only thing that licenses a sender to use it: a sender MUST NOT send a carried type to an
   Actor whose Card does not list it (Core §15.1's general extension rule applies to a content type the same way).
   Plain text (`application/aep.message+json`) remains the one format two Actors are guaranteed to share.

## 6. Left out

An A2A custom protocol binding (A2A §12) that would make AEP a transport under A2A: this binding is the opposite
direction, A2A riding inside AEP, and does not take on a custom binding's duty to support every A2A operation (A2A
§5.1, §12.1). A connector that speaks HTTP to A2A servers that know nothing of AEP: it would hold another party's
credentials and follow strangers' URLs (the confused deputy). Also left out: MCP in any form, AEP Records inside A2A
as an A2A extension (the two Cards point at each other, §3), task state kept by AEP, an attestation kind per carried
protocol, A2A Agent Cards in the AEP Index, a mapping of delegation scopes to OAuth scopes, carriage inside groups,
and any change to the hosted Runtime API.

## 7. Vectors

`vectors/cards.json`: `bob_card_interfaces`, bob's Card again with one `interfaces.v1` entry naming the A2A agent
card he also answers directly at; it verifies as any other Card does, since
`check_interfaces_block` runs wherever every Record's shape is checked (Core §6.2, `record.py` `_check_shape`).

`vectors/records_envelopes.json`: `a2a_request`, a `SendMessage` JSON-RPC request from alice, and
`a2a_status_update`, bob's later `TASK_STATE_COMPLETED` status, `parent` naming the request. Both carry
`data_bytes`, a matching `content_digest`, and `foreign`. `a2a_extension_request`: alice's `SendMessage` that
activates UCP's A2A extension, its URI in `foreign.extensions`.

`vectors/invalid.json`: "payload carrying both data and data_bytes" (refused by the `oneOf` of
`PayloadBody`) and "payload
whose content_digest does not match data_bytes" (refused by `payload_digest_problem`,
checked on its own, §4), and "payload whose foreign.extensions names a URI that is not https" (refused by the
schema).
