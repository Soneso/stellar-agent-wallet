# stellar-agent-test-support

Holds test helpers of a Stellar wallet: captured logs, checks for leaked secrets, an in-memory keyring, and mocked network answers.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. It is internal to the wallet: other projects should not depend on it, because its API carries no stability promise. It is on crates.io only because published crates of the wallet depend on it.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-test-support)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
