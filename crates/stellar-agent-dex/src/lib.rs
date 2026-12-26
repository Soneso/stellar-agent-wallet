//! Soroswap swaps: the `trade` adapter and the read-only quote.
//!
//! The wallet calls the Soroswap router contract directly. The router's
//! interface comes from `soroswap-core` (`contracts/router/src/lib.rs`), and no
//! Soroswap source is copied. [`adapter::DexSwapAdapter`] holds the order of the
//! checks before a swap is signed. It refuses a swap on mainnet.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod abi;
pub mod adapter;
pub mod auth_guard;
pub mod pins;
pub mod preview;
pub mod quote;
pub mod sac;
pub mod scval;
pub mod value;
pub mod venue;
