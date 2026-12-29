# stellar-agent-stablecoin

Knows the issuers of USDC and EURC for Stellar payments and trustlines. Before an account opens a trustline, it refuses USDT, and an issuer that can claw tokens back unless the operator accepts that.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. The commands `pay`, `trustline`, and `profile init` and the MCP server use it. It is an alpha release: maintained and tested, but its API can change before version 1.0.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-stablecoin)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
