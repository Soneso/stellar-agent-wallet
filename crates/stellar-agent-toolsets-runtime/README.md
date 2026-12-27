# stellar-agent-toolsets-runtime

Decides which wallet tools an installed toolset may call. Signing tools also need a grant from the operator, whatever the toolset declares.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. The `stellar-agent` command and its MCP server use it. It is experimental: its API can change without migration notes.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-toolsets-runtime)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
