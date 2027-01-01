# stellar-agent-defi

Holds what the DeFi crates of a Stellar wallet share: the adapter interface, the check of a contract's code against a pinned hash, and the preview of an action.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. The crates `stellar-agent-defindex` and `stellar-agent-dex` build on it. It is experimental: its API can change without migration notes. The adapters refuse mainnet.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-defi)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
