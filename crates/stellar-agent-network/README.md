# stellar-agent-network

Connects a wallet to Stellar through RPC: it reads accounts, builds transactions, signs them with a software, keyring, or Ledger key, and submits them.

You can use this crate outside the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet), together with `stellar-agent-core`, which holds the policy and the shared types. It belongs to the stable core: breaking changes are avoided where possible and come with migration notes. It is an alpha release, so its API can still change. Mainnet writes need the feature `mainnet-write`, which is off by default, and an authorization by the owner's policy.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-network)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
