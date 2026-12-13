- MCP startup validates the selected profile before backend initialization and
  preserves selected Noop startup when its owner namespace is unavailable.
  Classic CLI writes apply mainnet structural/build refusal before endpoint flags
  and halt, including Friendbot's distinct mainnet refusal. Protected profiles
  refuse endpoint overrides, and loaded protected-testnet profiles retain their latch
  when their files disappear or change. Classic and x402 MCP entries and toolset
  payments apply build refusal before halt. Freshness checks repeat this admission
  before verification reads. Both x402 mainnet entries check freshness before opening
  an operation. Read-only startup and missing-evidence fallbacks remain available.
  Missing selected profiles report `validation.profile_not_found`; malformed
  or schema-invalid profiles report `validation.config_invalid`.
  Implicit protected selection reports `profile.mainnet_requires_explicit_profile`,
  and forbidden overlays report `profile.non_overlayable_field`.
  The MCP kill-switch reports `mcp.disabled_per_profile`, name reconciliation
  reports `profile.name_mismatch`, and mainnet key-scope conflicts report
  `profile.key_scope_conflict`. These configuration refusals exit with status 1.
  Argument and invalid-name refusals remain usage text with exit status 2.
  Server-construction failures report error text and applicable next steps,
  without a structured code field. Shared admission and freshness refusals
  log their own entry names.
