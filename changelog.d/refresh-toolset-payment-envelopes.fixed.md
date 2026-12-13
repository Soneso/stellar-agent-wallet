- Mainnet toolset payment commits avoid expired preparation deadlines by signing envelopes rebuilt from stored approved intent with a fresh sequence and bounded deadline.
  They keep the original operations, memo, fee cap and grant.
  Unsendable legacy envelope records refuse with `simulation.deadline_invalid` and sign nothing.
  Canonical MCP commits return `wallet.clock_error` for failed rebuild, policy or final timestamp reads, as do toolset payment candidate checks and queue lookups, without queueing or consuming the approval nonce.
