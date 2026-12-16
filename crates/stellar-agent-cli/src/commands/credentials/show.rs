//! `stellar-agent credentials show <name>`: show passkey metadata.
//!
//! Prints a JSON envelope with the credential metadata for the named passkey.
//! No secret material is included; the passkeys registry stores only public
//! metadata (credential name, redacted credential ID, RP-ID, transports,
//! registration timestamp). The private-key bytes never leave the
//! authenticator.
//!
//! `credential_id` is redacted to first-5-last-5 base64url in the JSON output.
//! The full ID is not logged or displayed.
//!
//! # Output envelope
//!
//! ```json
//! {"ok":true,"data":{"credential_id":"<redacted>","credential_name":"<name>","rp_id":"<rp-id>","transports":"usb","registered_at_unix_ms":0},"request_id":"..."}
//! ```

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;

use super::{CredentialSummary, credentials_error_code, emit_error, open_readonly_manager};
use crate::common::render::render_json;

// ─────────────────────────────────────────────────────────────────────────────
// Wire types
// ─────────────────────────────────────────────────────────────────────────────

/// Success payload for `credentials show`, carried under the envelope `data`
/// field.
#[derive(Debug, Serialize)]
struct ShowData {
    /// Credential ID, redacted to first-5-last-5 base64url.
    credential_id: String,
    credential_name: String,
    rp_id: String,
    transports: String,
    registered_at_unix_ms: u64,
}

// ─────────────────────────────────────────────────────────────────────────────
// Args
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `credentials show`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub struct ShowArgs {
    /// The credential name to show.
    #[arg(value_name = "NAME")]
    pub name: String,

    /// Profile name override. Defaults to `STELLAR_AGENT_PROFILE` env var,
    /// then `"default"`.
    #[arg(long = "profile", value_name = "PROFILE")]
    pub profile: Option<String>,

    /// RP-ID for the passkeys registry (defaults to `"localhost"`).
    ///
    /// Must be a valid DNS domain string per WebAuthn Level 2 §5.1.2.
    #[arg(long = "rp-id", value_name = "DOMAIN", default_value = "localhost")]
    pub rp_id: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// Dispatch
// ─────────────────────────────────────────────────────────────────────────────

/// Runs `credentials show`.
///
/// Returns `0` on success, `1` on any error.
pub fn run(args: &ShowArgs) -> i32 {
    let mgr = match open_readonly_manager(args.profile.as_deref(), &args.rp_id) {
        Ok(m) => m,
        Err(code) => return code,
    };

    let meta = match mgr.show(&args.name) {
        Ok(m) => m,
        Err(e) => return emit_error(credentials_error_code(&e), e.to_string()),
    };

    let transports = meta.transports.clone();
    let summary = CredentialSummary::from_metadata(meta);
    render_json(&Envelope::ok(ShowData {
        credential_id: summary.credential_id,
        credential_name: summary.credential_name,
        rp_id: summary.rp_id,
        transports,
        registered_at_unix_ms: summary.registered_at_unix_ms,
    }));
    0
}
