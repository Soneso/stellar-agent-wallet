//! The JSON that the page's script posts, in the shape of
//! `@simplewebauthn/browser` 13.x.
//!
//! No type here derives `Debug`, so that `?payload` in a log call cannot
//! compile and write credential IDs or signatures to the log.

// Fields marked unread belong to that shape. Except for `userHandle`, a body
// without them is refused.

use serde::Deserialize;

/// The response of a registration ceremony.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RegistrationResponseJSON {
    /// The credential ID in unpadded base64url.
    pub(super) id: String,
    /// The handler refuses a value that differs from `id`.
    pub(super) raw_id: String,
    #[serde(rename = "type")]
    #[allow(dead_code, reason = "deserialized wire field; never read")]
    credential_type: String,
    pub(super) response: RegistrationResponse,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RegistrationResponse {
    /// Unpadded base64url. The explicit name is needed because `camelCase` gives
    /// `clientDataJson`.
    #[serde(rename = "clientDataJSON")]
    pub(super) client_data_json: String,
    /// CBOR in unpadded base64url.
    pub(super) attestation_object: String,
    /// How the authenticator can be reached, such as `usb`. The number and the names
    /// are checked, but nothing proves that they are true.
    #[serde(default)]
    pub(super) transports: Vec<String>,
    /// The uncompressed SEC1 P-256 key in standard base64, which the page's script
    /// adds to the library's shape. It is untrusted: the handler refuses a key that
    /// differs from the one in the attestation object.
    pub(super) public_key_sec1_b64: String,
}

/// The response of an approval ceremony.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthenticationResponseJSON {
    /// The credential ID in unpadded base64url.
    pub(super) id: String,
    #[allow(dead_code, reason = "deserialized wire field; never read")]
    raw_id: String,
    #[serde(rename = "type")]
    #[allow(dead_code, reason = "deserialized wire field; never read")]
    credential_type: String,
    pub(super) response: AuthenticationResponse,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthenticationResponse {
    /// Unpadded base64url, named explicitly as in [`RegistrationResponse`].
    #[serde(rename = "clientDataJSON")]
    pub(super) client_data_json: String,
    /// Unpadded base64url.
    pub(super) authenticator_data: String,
    /// A DER signature in unpadded base64url.
    pub(super) signature: String,
    #[serde(default)]
    #[allow(dead_code, reason = "deserialized wire field; never read")]
    user_handle: Option<String>,
}
