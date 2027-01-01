//! Single-use nonces that bind a prepared transaction to the tool call that
//! may commit it, and rotation of the key that authenticates them.
//!
//! A simulate tool mints a [`Nonce`] over the bytes it prepared, the expiry, the
//! commit tool and the chain. The commit tool verifies it and records it in a
//! [`ReplayWindow`].
//!
//! Verification refuses a nonce when a bound field or a nonce byte changed, when
//! it expired, when the key was rotated, and when another process minted it. The
//! window refuses a nonce it already holds.
//!
//! The key stays in the keyring. A method that needs it loads it into zeroizing
//! buffers and drops it before it returns.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![deny(clippy::missing_errors_doc)]
#![deny(clippy::missing_panics_doc)]
#![deny(clippy::needless_pass_by_value)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]

pub mod error;
pub mod mint;
pub mod replay;
pub mod rotate;

pub use error::NonceError;
pub use mint::{Nonce, NonceMint, NonceVerifyHmacOnlyRequest, NonceVerifyRequest, ToolCatalogue};
pub use replay::{CONSUMED_NONCE_RETENTION_MS, ReplayWindow};
pub use rotate::rotate_nonce_key;
