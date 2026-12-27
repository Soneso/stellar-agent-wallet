# stellar-agent-xdr-limits

Limits the depth and length of Stellar XDR data from untrusted sources, so that a crafted input cannot exhaust the stack or the memory of the program that decodes it.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. It is internal to the wallet: other projects should not depend on it, because its API carries no stability promise. It is on crates.io only because published crates of the wallet depend on it.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-xdr-limits)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
