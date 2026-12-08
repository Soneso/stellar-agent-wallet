# stellar-agent-network

Stellar RPC access, account queries, transaction assembly, memo checks, Friendbot funding, and transaction submission for embedded wallets. Software, Ledger, and keyring signers implement `Signer`; see the [API catalog](https://docs.rs/stellar-agent-network). External embedders pair this crate with `stellar-agent-core` to sign and submit transactions without spawning the CLI. See [Mainnet configurations and scope](../../docs/getting-started.md#mainnet-configurations-and-scope) for build configuration, admitted operations, and exclusions.

Policy evaluation lives in `stellar-agent-core`. This crate resolves sealed
authorization and independently checks it at signing and submission. All account
and submission traffic goes through Stellar RPC.

The wallet's own signing paths sign mainnet payloads only under mainnet
authorization. The signing primitives this crate exports enforce it too: every
`Signer`, `KeyringSignHandle` included, takes a typed payload from
`signing::payload`. Raw payload constructors refuse mainnet while keeping
standard testnet, Futurenet, and custom network compatibility. Checked
transaction and Soroban payload constructors bind the authorization's checked
chain (`AuthorizedSorobanAuthPayload<C>`, with `MainnetSorobanAuthPayload` as
its mainnet alias). Checked protected-Testnet payload and opaque Soroban wrapper
construction work in both builds; authorized Soroban signing remains specialized
to `MainnetSorobanAuthPayload`. A mainnet transaction or Soroban authorization
payload exists only under a mainnet authorization, which cannot be produced
without `mainnet-write`. Code running as the same OS user with access to a
keyring entry can read its seed directly. The keyring entry is the custody
boundary. Ordinary submission refuses the declared mainnet passphrase or known
mainnet host before RPC. The authorized entry points accept only a sealed
authorization. Checked protected-Testnet message mint, consume, and receipt
validation are available at the shared library boundary in both builds; public
protected-Testnet execution remains latched.

It is part of the stellar-agent-wallet workspace and backs the `stellar-agent` executable, which holds the CLI and the MCP server.

## Status

Pre-release alpha. APIs may change between alpha releases without notice.

## License

Apache-2.0. See the repository LICENSE file.

https://github.com/Soneso/stellar-agent-wallet
