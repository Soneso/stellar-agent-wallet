# stellar-agent-anchor

Talks to Stellar anchors, the services that exchange tokens for bank money or cash. It reads what an anchor offers (SEP-6) and starts a deposit or withdrawal that the user finishes on the anchor's web page (SEP-24).

You can use this crate on its own; it is also a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet). It does not log in to the anchor: you pass a token from a SEP-10 or SEP-45 login. It is an alpha release: maintained and tested, but its API can change before version 1.0.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-anchor)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
