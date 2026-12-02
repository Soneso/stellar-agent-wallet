- Approval producers share one lock across CLI and MCP selection and cleanup.
  CLI contention still makes one attempt; MCP still makes five attempts with
  20 milliseconds between attempts. Integrated CLI admission releases its audit
  writer before opening the approval inbox.

- Cleanup preserves recovery-bound and attested work, including losing candidates.
  It removes only matching live orphans after authenticated status excludes a
  durable reference. Other approval kinds, subject conventions and x402 home domains
  remain in the inbox. Duplicate payload nonces also survive cleanup.
