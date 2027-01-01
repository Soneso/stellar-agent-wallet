# stellar-agent-sep7

Reads `web+stellar:` links (SEP-7), with which a website asks a wallet to pay or to sign. It checks the link and the signature of its origin, and describes the request.

You can use this crate on its own; it is also a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet). It never signs or submits. A failed signature check is a result and no error, and a signed link stays valid when it is repeated: your application must check the result and detect repeats. It is an alpha release: maintained and tested, but its API can change before version 1.0.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-sep7)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
