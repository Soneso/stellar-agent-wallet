# stellar-agent-x402-identity

Verifies the server behind an x402 payment on Stellar before the wallet pays. The server proves its key through a SEP-10 login. This does not show that the payee belongs to that server.

You can use this crate outside the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet), together with `stellar-agent-x402`, which makes the payment. It is an alpha release: maintained and tested, but its API can change before version 1.0. A check on mainnet needs the wallet's authorization and the feature `mainnet-write`.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-x402-identity)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
