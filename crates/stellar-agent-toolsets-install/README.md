# stellar-agent-toolsets-install

Installs and removes toolsets, the signed packages that declare which capabilities of a Stellar wallet an agent may use through them. It checks the hash, the publisher's signature, and the content before it installs a package.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. Use it through the `toolsets` command. It is experimental: its API can change without migration notes.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-toolsets-install)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
