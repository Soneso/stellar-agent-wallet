# stellar-agent-pool

Submits several Stellar transactions at the same time without sequence number conflicts. Each transaction goes out through its own channel account, and the crate creates and leases these accounts.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. It uses the wallet's keyring and submission records. It is an alpha release: maintained and tested, but its API can change before version 1.0. It refuses mainnet.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-pool)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
