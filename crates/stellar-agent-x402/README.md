# stellar-agent-x402

Pays for web requests with x402 on Stellar, on the side of the payer. It checks the demand of the server, signs the token transfer, and returns the payload that you send back.

You can use this crate outside the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet), with a signer and an RPC client from `stellar-agent-network`. It belongs to the stable core: breaking changes are avoided where possible and come with migration notes. It is an alpha release, so its API can still change. `create_payment` refuses mainnet; a mainnet payment needs the wallet's authorization and the feature `mainnet-write`.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-x402)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
