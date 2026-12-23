- Use mainnet checks on protected testnet for full payments, claims, sponsored
  account creation, trustline changes, MCP toolset payments, x402, SEP-24 and
  transaction settlement in both builds. [Unsupported writes](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/profiles.md#unsupported-writes-on-protected-testnet)
  return `profile.protected_writes_unavailable`. Restart a standard command or
  server if the stored profile gains protections and the write returns
  `profile.mainnet_enablement_invalid`.
