- `submit_transaction_idempotent` refuses a non-V1 envelope with
  `submit_transaction_idempotent accepts only V1 (Tx) envelopes; got <type>`.
  The message previously also named a separate fee-bump retry path, which
  does not exist; the submit workflow records and sends fee-bump envelopes.
- A cached `Failed` receipt reports `transaction recorded as failed
  (code=<code>)`. It previously reported `transaction previously failed
  on-chain`, although the receipt can record an attempt that was never sent.
- Receipt documentation describes the receipt key as SHA-256 of the supplied
  base64 envelope string for every envelope type, and a `Failed` receipt as
  a recorded outcome that does not by itself show the envelope was sent.
