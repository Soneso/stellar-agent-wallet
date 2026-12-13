- Preserve protection provenance when loading approval recovery links, including
  protected-testnet storage. Reject ambiguous origins and retain legacy mainnet
  history, signed clocks and terminal dispositions. Durable approvals retain
  their authenticated operation origin after compaction and payload collection.
  Reset retains protected approval history on either chain.
  Protected-testnet public execution remains behind the runtime write latch.
- Validate approval transaction chain scope before directory and lock creation,
  and evidence-reservation scope before protection admission. Read and verify
  held approval state once, preserving deletion refusals without retries.
