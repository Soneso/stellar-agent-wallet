# stellar-agent-x402

See [Mainnet configurations and scope](../../docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

Rust-native x402 Exact Stellar payment scheme, payer side, for the stellar-agent-wallet.

This crate builds and signs x402 v2 `PAYMENT-SIGNATURE` payloads for the Exact Stellar scheme. The wire format matches the published `@x402/stellar` package. Use `exact::create_payment` for standard testnet. `exact::create_payment_authorized` returns the payment and its release authorization for the checked chain. You can pass a checked testnet context in either build. A mainnet context requires `mainnet-write`. The host must consume the release authorization before handing the signed payload to the caller. The payee or facilitator settles the payment on-chain.

On the ordinary path, pass the primary client and a prepared cross-check. If the payment requires a witness, the library compares the oracle's simulation of the unsigned transfer with the primary's before signing. `exact::create_payment_authorized` builds the primary client from the checked context. Use `X402MainnetProofs::create_payment_with_timeout` to supply your own primary client. Both authorized entries verify the endpoint and obtain the oracle evidence for the checked chain. The signed authorization first leaves the wallet in the RPC re-simulation, and both paths run a caller-supplied transmit gate immediately before that request. The host can then record the authorization durably or withhold it. `exact::validate_requirements` runs the local checks without a request, so a host can refuse invalid requirements before it admits a payment against a spending window. It refuses a mainnet passphrase or a mainnet-pattern endpoint.

`validate_requirements_for_payment` checks payment fields without keys, storage, or endpoint access. `X402MainnetProofs::with_authenticated` moves the message-use receipt of an authenticated payment into the owned payment proofs. The payment intent is consumed before the signed simulation. The host consumes the release authorization, and on mainnet the pending approval, before it returns the payload.

The crate is payer-only: it implements no payee or facilitator logic, targets Stellar Exact (not EVM, not the `upto` scheme, not x402 v3.x), and does not orchestrate the HTTP retry loop. The signed re-simulation exposes the authorization to the configured RPC. The host delivers the payload for settlement.

It is part of the stellar-agent-wallet workspace and is used by the wallet's x402 payment tooling rather than directly by most users.

## Status

Pre-release alpha. APIs may change between alpha releases without notice.

## License

Apache-2.0. See the repository LICENSE file.

https://github.com/Soneso/stellar-agent-wallet
