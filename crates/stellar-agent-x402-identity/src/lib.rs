//! Verifies the server behind an x402 payment before the wallet pays. The check
//! does not show that the payee belongs to that server.
//!
//! The wallet signs in at the server's home domain through SEP-10. The server
//! proves its signing key there, and the wallet gets a token that names the
//! sign-in.
//!
//! x402 has no field for an identity, so the token travels beside the payment:
//! the payload goes into the `PAYMENT-SIGNATURE` header and the token into
//! `Authorization: Bearer`. The signed payment never contains the token.
//!
//! The sign-in uses a new key without funds for each call. The payer's key signs
//! nothing here, and no session is reused.
//!
//! [`gate`] describes the steps and what the caller must do.
#![deny(unsafe_code)]

pub mod error;
pub mod gate;

pub use error::IdentityError;
pub use gate::{
    CheckedCounterpartySession, CheckedIdentityInputs, resolve_and_verify_counterparty_authorized,
};
pub use gate::{VerifiedCounterpartySession, resolve_and_verify_counterparty};

/// Test seam: drives the full gate against an explicit base URL.
///
/// Allows wiremock-based tests (plain HTTP on `127.0.0.1:PORT`) to exercise
/// every gate step including SEP-10 challenge/response, bypassing the
/// production LDH home-domain validator.  Only available under
/// `test-helpers` or `#[cfg(test)]`.
///
/// See [`gate::resolve_and_verify_counterparty_at`] for full documentation.
#[cfg(any(test, feature = "test-helpers"))]
pub use gate::resolve_and_verify_counterparty_at;

/// Tests can replace the transport for `stellar.toml` and SEP-10 while
/// retaining the authorization checks. This entry is available in unit
/// tests and with the `test-helpers` feature.
///
/// See [`gate::resolve_and_verify_counterparty_authorized_at`].
#[cfg(any(test, feature = "test-helpers"))]
pub use gate::resolve_and_verify_counterparty_authorized_at;
