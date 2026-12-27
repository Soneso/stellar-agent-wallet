# stellar-agent-core

Holds the shared parts of a Stellar wallet for agents: amounts, errors, profiles, the policy engine, approvals, and a hash-chained audit log. It opens no network connection.

You can use this crate outside the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet), together with `stellar-agent-network`, which signs and submits transactions. It belongs to the stable core: breaking changes are avoided where possible and come with migration notes. It is an alpha release, so its API can still change.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-core)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
