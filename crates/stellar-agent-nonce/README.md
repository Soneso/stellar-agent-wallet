# stellar-agent-nonce

Creates and checks the single-use codes that bind a prepared Stellar transaction to the tool call that may commit it. A changed, expired, or repeated code is refused.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. Its MCP server uses it between the preparation and the commit of an action. It belongs to the stable core: breaking changes are avoided where possible and come with migration notes. It is an alpha release, so its API can still change.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-nonce)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
