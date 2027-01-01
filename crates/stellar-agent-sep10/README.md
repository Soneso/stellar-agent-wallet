# stellar-agent-sep10

Logs in to a web service with a Stellar account (SEP-10). It validates the challenge of the service, signs it with a key made for that one login, and returns the session token.

You can use this crate on its own; it is also a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet). It is an alpha release: maintained and tested, but its API can change before version 1.0. The simple login refuses mainnet; a mainnet login needs an authorization from `stellar-agent-network` and the feature `mainnet-write`.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-sep10)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
