- Both builds enforce minimum policies and installation bindings for protected
  profiles. Rule matchers require the actual profile chain.
- Enabled mainnet profiles support MCP reads without the write feature.
  Protected testnet retains its write latch and uses no mainnet write context.
- Policy signing diagnostics describe protections for either table name.
  Rotation help names the three identity binding keys and the absent-table case.
- `stellar-agent profile init` refuses protected testnet V1 initialization because
  installation binding and approval-credential enrollment are unavailable.
  Explicit `--engine noop` still authors the profile.
