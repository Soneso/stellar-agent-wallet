# stellar-agent-mpp

Pays charges of the Machine Payments Protocol (MPP) on Stellar testnet. The wallet checks the charge and signs one token transfer; the payee pays the network fee and submits it.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. It uses the wallet's profiles, approvals, and spending limits. It belongs to the stable core: breaking changes are avoided where possible and come with migration notes. It is an alpha release, so its API can still change. It refuses mainnet.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-mpp)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
