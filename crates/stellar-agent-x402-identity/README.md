# stellar-agent-x402-identity

See [Mainnet configurations and scope](../../docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

SEP-10 counterparty-identity pre-payment gate for x402 Exact Stellar payments (payer side) in the stellar-agent-wallet.

x402 has no native identity wire field, so this crate binds the counterparty's identity as an HTTP-layer companion. Before constructing a `PAYMENT-SIGNATURE` payload, the wallet resolves the server's identity via SEP-10 Stellar Web Authentication, verifies the challenge, and obtains the JWT Bearer token the server issues over TLS to accompany the payment. The wallet parses the JWT's claims but does not verify its signature. The Soroban transaction XDR, SAC auth entry, and payment memo are never mutated to carry the JWT, and the ephemeral SEP-10 key is unfunded and is not the payment's funding-account signer.

`resolve_and_verify_counterparty` and its test equivalent refuse mainnet before fetching `stellar.toml` and report `identity.mainnet_signing_forbidden`.

Use `resolve_and_verify_counterparty_authorized` to bind SEP-10 authentication to the payment and home domain. Supply the checked context in `CheckedIdentityInputs`. Both builds accept a checked testnet context. A mainnet context requires `mainnet-write`. Call `CheckedCounterpartySession::into_parts` to obtain the verified session and the receipt for the payment on the same chain. If you receive `identity.protected_authorization_refused`, the library refused authorization before submitting a signed challenge.

The crate is payer-side only: SEP-45, payee or facilitator logic, session reuse, and on-chain submission are out of scope. It produces the JWT; the payment payload itself is produced by `stellar-agent-x402`.

It is part of the stellar-agent-wallet workspace. Most users interact with it through the `stellar_x402_authenticated_payment` tool in `stellar-agent-mcp` rather than directly.

## Status

Pre-release alpha. APIs may change between alpha releases without notice.

## License

Apache-2.0. See the repository LICENSE file.

https://github.com/Soneso/stellar-agent-wallet
