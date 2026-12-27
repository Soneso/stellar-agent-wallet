# stellar-agent-dex

Swaps tokens on Stellar through the Soroswap router, and reads quotes. Each swap needs a minimum output amount, and the router's code must match a pinned hash.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. Use it through the `trade` command or the MCP server of the wallet. It is experimental: its API can change without migration notes. It refuses swaps on mainnet.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-dex)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
