# stellar-agent-stablecoin

Finds out which stablecoin a user means before a Stellar account opens a trustline. It knows the issuers of USDC and EURC, refuses USDT, and refuses an issuer that can claw tokens back unless the operator accepts that.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. The `trustline` command and the MCP server use it. It is an alpha release: maintained and tested, but its API can change before version 1.0.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-stablecoin)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
