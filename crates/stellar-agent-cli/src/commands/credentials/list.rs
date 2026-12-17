//! `stellar-agent credentials list`: list registered passkeys.
//!
//! Prints a JSON envelope with the list of credential metadata records for
//! the resolved profile. `credential_id` values are redacted to
//! first-5-last-5 base64url before display.
//!
//! # Output envelope
//!
//! ```json
//! {"ok":true,"data":{"credentials":[{"credential_id":"<redacted>","credential_name":"<name>","rp_id":"<rp-id>","registered_at_unix_ms":0}]},"request_id":"..."}
//! ```

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;

use super::{CredentialSummary, credentials_error_code, emit_error, open_readonly_manager};
use crate::common::render::render_json;

// ─────────────────────────────────────────────────────────────────────────────
// Wire types
// ─────────────────────────────────────────────────────────────────────────────

/// Success payload for `credentials list`, carried under the envelope `data`
/// field.
#[derive(Debug, Serialize)]
struct ListData {
    credentials: Vec<CredentialSummary>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Args
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `credentials list`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub struct ListArgs {
    /// Profile name override. Defaults to `STELLAR_AGENT_PROFILE` env var,
    /// then `"default"`.
    #[arg(long = "profile", value_name = "NAME")]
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

/// Runs `credentials list`.
///
/// Returns `0` on success, `1` on any error.
pub fn run(args: &ListArgs) -> i32 {
    let mgr = match open_readonly_manager(args.profile.as_deref(), &args.rp_id) {
        Ok(m) => m,
        Err(code) => return code,
    };

    let creds = match mgr.list() {
        Ok(c) => c,
        Err(e) => return emit_error(credentials_error_code(&e), e.to_string()),
    };

    // Redact credential_id before display.
    let items: Vec<CredentialSummary> = creds
        .into_iter()
        .map(CredentialSummary::from_metadata)
        .collect();

    render_json(&Envelope::ok(ListData { credentials: items }));
    0
}
