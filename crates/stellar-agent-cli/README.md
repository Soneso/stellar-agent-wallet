# stellar-agent-cli

Installs `stellar-agent`, a command-line Stellar wallet for people and their agents. Policies and approvals of the owner limit what an agent can do. The same executable runs the MCP server with `stellar-agent mcp serve`.

```
cargo install --locked stellar-agent-cli@0.2.0-alpha.2
```

Give the version, because a bare crate name matches stable versions only.

This is the application, not a library. It is an alpha release: breaking changes are avoided where possible and come with migration notes, but commands can still change.

- [Setup and first steps: the README of the repository](https://github.com/Soneso/stellar-agent-wallet#readme)
- [Package page on docs.rs](https://docs.rs/crate/stellar-agent-cli)
