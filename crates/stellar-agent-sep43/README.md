# stellar-agent-sep43

Implements the SEP-43 wallet interface for Stellar: report the address and network, and sign transactions, authorization entries, and messages. It returns signatures and submits nothing.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. It works on a wallet profile and evaluates no policy; the MCP server does that first. It is an alpha release: maintained and tested, but its API can change before version 1.0. The three signing methods of the interface refuse mainnet.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-sep43)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
