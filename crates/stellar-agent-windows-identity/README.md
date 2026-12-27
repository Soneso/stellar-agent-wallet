# stellar-agent-windows-identity

Wraps the Windows calls of a Stellar wallet in safe Rust: the identity of the current user, data protection for that user (DPAPI), and private folders. Its functions exist only on Windows.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. It is internal to the wallet: other projects should not depend on it, because its API carries no stability promise. It is on crates.io only because published crates of the wallet depend on it.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-windows-identity)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
