- Version 2 policies accept the signed installation table under `[protections]`
  or `[mainnet]` with identical canonical bytes, and refuse a file containing
  both names.
- The signed protections table accepts an optional `chain` key. Mainnet
  profiles accept an absent `chain` or `"stellar:mainnet"`. Protected testnet
  profiles require the table with `chain = "stellar:testnet"` at signing and
  verification, and standard testnet profiles refuse the table under either
  name. Mismatches refuse with `policy.protections_chain_mismatch`.
- `stellar-agent profile init` directs a protected testnet V1 profile to create
  a version 2 policy body with a `[protections]` table carrying
  `chain = "stellar:testnet"`.
- `stellar-agent-core` adds `protections_table_key`, `protections_item`, and
  `has_protections_table` in `policy::v1::schema`, adds
  `PolicyError::ProtectionsChainMismatch`, and adds a `chain: Caip2` parameter
  to `policy::v1::presets::policy_body`.
