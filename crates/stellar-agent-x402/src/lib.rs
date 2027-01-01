//! The payer side of x402 v2 `exact` payments on Stellar.
//!
//! [`exact`] builds and signs a payment. The crate returns the payload; the host
//! sends it over HTTP and a facilitator settles it on the network. [`wire`]
//! holds the message types, which are compatible with the `@x402/stellar`
//! package.
#![deny(missing_docs)]

pub mod constants;
pub mod error;
pub mod exact;
pub mod sac_transfer;
pub mod wire;

pub use error::X402Error;
