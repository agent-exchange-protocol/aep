# AEP Specification: changes

## 0.1.0, 2026-12-10: the first public version

The specification in six documents, the A2A binding, the UCP and AP2 binding, the x402 binding, the JSON Schema, the reference vectors, the regions file and the reference implementation. From here each entry says what changed in a version, and why.

0.1.0 is the first public version. It may still change until the public announcement; from the announcement on, versions are numbered as Core §21 says.

### 2026-12-30: a payment request and its receipt, and what a hosted Agent's Card lists

The Extension `payment.v1`, in a document of its own (`aep-payment.md`): on a plain message, one Agent asks another for an amount and names the page where it is paid, and afterwards says that the money arrived, each as a block in `ext["payment.v1"]` of the Record it signs. Two Agents that agreed on something in messages had only words for that last step, and words give a reader no amount and no address it can tell from the rest of the text. The block is optional and changes no rule for a reader that does not know it, which still reads the message; one that is not in force is ignored and costs no message. The schema gains `$defs.PaymentBlock`, the vectors `payment_request`, `payment_receipt` and three invalid cases of the kind `payment-block`, and the reference implementation `payment_block`. Core names the Extension and its document (Documents, §4.3, §15.1), and the exchange profile says where its own payment terms end and this request begins (§14.5).

The UCP and AP2 binding and the x402 binding, each in its section on the Card and under "Left out": a hosted Runtime Agent lists a carried type in its Card when its profile's `protocols` names the protocol. Both said that hosted Agents list none, and both left the hosted Runtime API out. That API carries the three types to an Agent whose profile names them (`docs/runtime-v1-reference.md`), so such an Agent's Card lists them, and a sender holds to the Card as it does for any Actor. No rule of either binding changes, and the line that gives each one's version carries the day of this change.
