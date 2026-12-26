//! Stablecoin rules for trustlines: which issuer is meant, and whether it is safe.
//!
//! [`resolve`] turns an input into a code and an issuer. For a line that opens, it
//! refuses known traps, and [`flags`] refuses an issuer that can claw tokens back,
//! unless the operator opted in. [`preview`] carries both results to the operator.

#![deny(missing_docs)]

pub mod change;
mod deny;
pub mod flags;
pub mod pins;
pub mod preview;
pub mod resolve;
