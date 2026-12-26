//! Anchor client: capabilities over SEP-6, interactive sessions over SEP-24.
//!
//! [`get_sep6_info`] reads what an anchor offers. [`start_sep24_interactive`]
//! starts a deposit or withdrawal and returns the web page where the user
//! continues it. The crate sends no SEP-9 personal data: the anchor collects
//! it on that page.
//!
//! The caller logs in with `stellar-agent-sep10` or `stellar-agent-sep45` and
//! passes the token as text.

#![warn(missing_docs)]

pub mod error;
pub mod sep24;
pub mod sep6;

pub(crate) mod client;
pub(crate) mod ssrf;

/// Test helpers, exposed only under `test-helpers` feature or `#[cfg(test)]`.
///
/// Test-only public helpers are gated with
/// `#[cfg(any(test, feature = "test-helpers"))]` to keep them out of the
/// production API surface.
///
/// `AnchorClient::new_without_https_enforcement` is exposed here for wiremock
/// integration tests that target a local HTTP server.  Production code must
/// use `AnchorClient::new()`.
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_helpers {
    // Re-exports the test-only HTTP-capable constructor for wiremock tests.
    pub use crate::client::AnchorClient;
}

pub use error::AnchorError;
pub use sep6::{AssetInfo, Features, Sep6Info, get_sep6_info};
pub use sep24::{Sep24InteractiveResult, Sep24Operation, Sep24Params, start_sep24_interactive};
pub use ssrf::assert_same_domain_or_https_fqdn;

/// Test-helper re-exports, available under `test-helpers` feature or `#[cfg(test)]`.
#[cfg(any(test, feature = "test-helpers"))]
pub use sep24::parse_interactive_response;
