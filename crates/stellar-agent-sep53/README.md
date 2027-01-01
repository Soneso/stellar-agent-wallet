# stellar-agent-sep53

Signs and verifies text or binary messages with a Stellar key (SEP-53), for example to prove possession of the key.

You can use this crate on its own; it is also a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet). Signing takes a signer from `stellar-agent-network`. It is an alpha release: maintained and tested, but its API can change before version 1.0. It refuses to sign when you pass the network passphrase of mainnet; verification works for every key.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-sep53)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
