//! JSON bodies the login and decision scripts post.
//!
//! The member names are snake case, unlike those of the browser's own `PublicKeyCredential` JSON.
//! Byte fields are base64url without padding.

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub(super) struct AssertionResponseWire {
    pub(super) authenticator_data: String,
    pub(super) client_data_json: String,
    /// DER, as browsers return it; [`crate::verify`] converts it.
    pub(super) signature: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AssertionWire {
    pub(super) id: String,
    pub(super) response: AssertionResponseWire,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct LoginAssertionRequest {
    pub(super) assertion: AssertionWire,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct ActionAssertionRequest {
    /// `"approve"` or `"reject"`. The assertion does not cover this word;
    /// [`crate::challenge_store::ConsumedActionChallenge::shown_view_digest`] limits it.
    pub(super) decision: String,
    pub(super) assertion: AssertionWire,
}
