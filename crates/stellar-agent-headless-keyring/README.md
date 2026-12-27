# stellar-agent-headless-keyring

Stores the secrets of a Stellar wallet in an encrypted file, for servers and other hosts without a usable system keyring. The key comes from an environment variable or, on Windows, from the data protection of the user account.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. It uses the wallet's own folder and is active only when the operator selects it. It is an alpha release: maintained and tested, but its API can change before version 1.0.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-headless-keyring)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
