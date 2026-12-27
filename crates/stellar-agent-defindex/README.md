# stellar-agent-defindex

Deposits into and withdraws from DeFindex vaults on Stellar. It inspects a vault, shows who controls it, and requires a minimum result before it signs.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. Use it through the `vault` command or the MCP server of the wallet. It is experimental: its API can change without migration notes. It refuses deposits and withdrawals on mainnet.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-defindex)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
