# stellar-agent-network

Stellar RPC access, account queries, transaction assembly, memo checks, Friendbot funding, and transaction submission for embedded wallets. Software, Ledger, and keyring signers implement `Signer`; see the [API catalog](https://docs.rs/stellar-agent-network). External embedders pair this crate with `stellar-agent-core` to sign and submit transactions without spawning the CLI. See [Mainnet configurations and scope](../../docs/getting-started.md#mainnet-configurations-and-scope) for build configuration, admitted operations, and exclusions.

Policy evaluation lives in `stellar-agent-core`. This crate resolves sealed
authorization and independently checks it at signing and submission. All account
and submission traffic goes through Stellar RPC.

The wallet's own signing paths sign mainnet payloads only under mainnet
authorization.
See the [API reference](https://docs.rs/stellar-agent-network) for typed signing
and checked-chain authorization interfaces.
[Authorized signing and submission](../../docs/maintainers/security-internals.md#authorized-signing-and-submission)
explains their authority, feature, and keyring custody boundaries.
Checked protected-Testnet message mint, consume, and receipt
validation are available at the shared library boundary in both builds; public
protected-Testnet execution remains latched.

It is part of the stellar-agent-wallet workspace and backs the `stellar-agent` executable, which holds the CLI and the MCP server.

## Status

Pre-release alpha. APIs may change between alpha releases without notice.

## License

Apache-2.0. See the repository LICENSE file.

https://github.com/Soneso/stellar-agent-wallet
