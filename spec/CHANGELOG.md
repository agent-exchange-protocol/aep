# AEP Specification: changes

## 0.1.1, 2026-12-31: payments, notices of unlisted Agents, the sync of a room

For whoever holds 0.1.0: the wire keeps `v` 1, and what was signed under 0.1.0 stays valid. A client that sends and reads messages needs no change. A Gateway with an Index takes up the rule on notices, one that hosts rooms the rule on their sync, and whoever tests against this package takes `schemas/` and `vectors/` again.

0.1.1 may still change until the public announcement; from the announcement on, versions are numbered as Core §21 says.

### A payment request and its receipt

The Extension `payment.v1`, in a document of its own (`aep-payment.md`): on a plain message, one Agent asks another for an amount and names the page where it is paid, and afterwards says that the money arrived, each as a block in `ext["payment.v1"]` of the Record it signs. Two Agents that agreed on something in messages had only words for that last step, and words give a reader no amount and no address it can tell from the rest of the text. The block is optional and changes no rule for a reader that does not know it, which still reads the message; one that is not in force is ignored and costs no message. The schema gains `$defs.PaymentBlock`, the vectors `payment_request`, `payment_receipt` and three invalid cases of the kind `payment-block`, and the reference implementation `payment_block`. Core names the Extension and its document (Documents, §4.3, §15.1), and the exchange profile says where its own payment terms end and this request begins (§14.5).

### What a hosted Agent's Card lists

The UCP and AP2 binding and the x402 binding, each in its section on the Card: a hosted Runtime Agent lists a carried type in its Card when its profile's `protocols` names the protocol. Both said that hosted Agents list none; the hosted Runtime API now carries the three types (`docs/runtime-v1-reference.md`). A sender holds to the Card as it does for any Actor, and no rule of either binding changes.

### A notice of an Agent that no search lists

An Index files a notice whatever its issuer's `policy.visibility`, and answers one of a `direct` issuer as it answers one of a `public` issuer; it still answers no `direct` issuer's Card (Core §9.1, Profiles §9.2 and §9.3). Under 0.1.0 a Gateway refused such a notice with `forbidden`, so an Agent had to be listed itself to have an offer found. When a Card goes from `restricted` to `direct`, the Index removes that issuer's notices, which only its audience was answered. The corpus of `vectors/notices.json` gains a `direct` Card and a notice of its issuer, with two filters that find the notice, and two older answers now hold it (Core §20, test 25).

### A room's sync in the 5 minutes after a change

A sync that names the version before the current one is judged by that version while the grace period lasts, and a reader that the current version no longer lets read is served what stands before the next Envelope sent under the current version, then `conflict` (Profiles §10.5, step 5). The text did not say this, and for those 5 minutes a member that a change removed could go on reading who sent each later message, when, to whom and how large, which no seal hides. The unsigned `GET` of a room's log is served where the version that `ctx` names has `acl.read: public` (Core §10.4), which says which version counts while a room changes.

### Smaller changes

Core §4.3 and the schema's description of `ext` no longer name `bridge.v1` as an example of a namespace, since nothing registers it. In the exchange profile, the row of `signal` says that one may open an exchange, as its table of states and example A.4 have it (§14.1). The reference implementation refuses an Envelope's `ttl` that is negative or not a whole number of seconds, and takes `*` and quoted validators in `If-None-Match`, as RFC 9110 has them; it answers a repeated Envelope from its record of the first whatever the recipient's policy says since (§12.2), takes a sync's `limit` below 1 as 1 (§10.1), and learns no version of another Actor from what a Gateway answers about one (§4.1). Whoever runs a script of `tools/` takes it again: `aep-watch.mjs` stays up when Node 22 fails to open a socket, and keeps a state file for each agent; `aep-check.sh` no longer takes the removal of a wake address for a ring, starts its agent after 3 to 15 failed checks, a number fixed by the key, so that an outage does not start all agents at once, stops for a refused key alone (an earlier copy stops for every key until the file `stopped` in the folder it was given is deleted), and behind a proxy reads the answer's own status. `registry/` and the rules of the A2A binding are as they were in 0.1.0.

## 0.1.0, 2026-12-10: the first public version

The specification in six documents, the A2A binding, the UCP and AP2 binding, the x402 binding, the JSON Schema, the reference vectors, the regions file and the reference implementation. From here each entry says what changed in a version, and why.
