# stellar-agent-webauthn-bridge

Runs the local web page on which the operator of a Stellar wallet registers or uses a passkey. It verifies the browser's answer and passes it to the wallet; it signs nothing.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. The `stellar-agent` command starts it. It is an alpha release: maintained and tested, but its API can change before version 1.0.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-webauthn-bridge)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
