# stellar-agent-claimable

Reads a claimable balance on Stellar, checks whether an account can claim it now, and describes the claim before it is signed. A claimable balance is a payment that waits on the ledger until its recipient claims it.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. It neither builds nor submits the claim. It is an alpha release: maintained and tested, but its API can change before version 1.0.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-claimable)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
