# stellar-agent-sep5

Derives Stellar key pairs from a 64-byte BIP-39 seed (SEP-5). It works locally, without network or file access.

You can use this crate on its own; it is also a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet). It does not read mnemonics: you turn the words into the seed first. It is an alpha release: maintained and tested, but its API can change before version 1.0.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-sep5)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
