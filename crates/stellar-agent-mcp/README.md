# stellar-agent-mcp

The MCP server of the Stellar agent wallet, as a library. It offers the wallet to an agent as tools. The owner's policy and approvals govern what the agent can do with them.

This crate is a part of the wallet and has no executable. To run the server, install the wallet and start `stellar-agent mcp serve`:

```
cargo install --locked stellar-agent-cli@0.2.0-alpha.2
```

Give the version, because a bare crate name matches stable versions only.

It is an alpha release: breaking changes are avoided where possible and come with migration notes, but tools and API can still change.

- [Setup and first steps: the README of the repository](https://github.com/Soneso/stellar-agent-wallet#readme)
- [Documentation on docs.rs](https://docs.rs/stellar-agent-mcp)
