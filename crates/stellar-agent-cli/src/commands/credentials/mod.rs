//! `stellar-agent credentials` subcommand group.
//!
//! Passkey credential lifecycle for the Stellar agent wallet: registration,
//! listing, deletion, and show.
//!
//! # Subcommands
//!
//! - `credentials add-passkey <name>`: register a new WebAuthn passkey via
//!   browser handoff. Opens the OS default browser to the bridge's registration
//!   URL, polls the approval store until the ceremony completes (or times out),
//!   and writes the credential metadata to the passkeys registry.
//! - `credentials list [--profile <name>]`: list registered passkeys for a
//!   profile. Redacts `credential_id` before display.
//! - `credentials delete <name> [--profile <name>] [--yes]`: delete a
//!   named passkey after a confirmation prompt (suppressed with `--yes`).
//! - `credentials show <name> [--profile <name>]`: show metadata for a
//!   named passkey (no secret material).
//!
//! # First-registration RP-ID binding warning
//!
//! `add-passkey` warns before the first registration ceremony that the
//! passkey will be bound to the RP-ID and is unrecoverable if the RP-ID is
//! lost. Prompts `[y/N]` before proceeding. If the user declines, directs
//! them to `docs/remote-approval.md#making-rp_id-resolve`.

pub mod add_passkey;
pub mod delete;
pub mod list;
pub mod show;

use std::io::{self, BufRead as _, Write as _};

use clap::{Args, Subcommand};
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::redact_first5_last5;
use stellar_agent_smart_account::managers::credentials::{
    CredentialMetadata, CredentialsError, CredentialsManager,
};

use crate::common::render::render_json;
use crate::common::{resolve_profile_name, validate_path_component_ascii_safe};

/// Maps a [`CredentialsError`] to a stable dotted wire code in the
/// `credentials.*` namespace, shared by every `credentials` subcommand so the
/// same underlying failure always carries the same code regardless of which
/// verb surfaced it.
pub(crate) fn credentials_error_code(err: &CredentialsError) -> &'static str {
    match err {
        CredentialsError::Io { .. } => "credentials.io_error",
        CredentialsError::RegistryParse { .. } => "credentials.registry_parse_failed",
        CredentialsError::RegistrySerialise { .. } => "credentials.registry_serialise_failed",
        CredentialsError::StateDirUnavailable => "credentials.state_dir_unavailable",
        CredentialsError::NotFound => "credentials.not_found",
        CredentialsError::DuplicateName => "credentials.duplicate_name",
        CredentialsError::InvalidName { .. } => "credentials.invalid_name",
        CredentialsError::ApprovalStore { .. } => "credentials.approval_store_error",
        CredentialsError::BridgeStart { .. } => "credentials.bridge_start_failed",
        CredentialsError::BridgeShutdown { .. } => "credentials.bridge_shutdown_failed",
        CredentialsError::ApprovalStoreUnavailable => "credentials.approval_store_unavailable",
        CredentialsError::AtomicWrite { .. } => "credentials.atomic_write_failed",
        CredentialsError::MainnetWriteForbidden => "sa.credentials.mainnet_write_forbidden",
        CredentialsError::Signing { .. } => "credentials.signing_failed",
        CredentialsError::MissingPublicKey { .. } => "credentials.missing_public_key",
        CredentialsError::MalformedPublicKey { .. } => "credentials.malformed_public_key",
        CredentialsError::RegistrationConfirmationMismatch => {
            "credentials.registration_confirmation_mismatch"
        }
        CredentialsError::RegistrationConfirmationExpired => {
            "credentials.registration_confirmation_expired"
        }
        CredentialsError::AuditWrite { .. } => "credentials.audit_write_failed",
        // Unlisted `#[non_exhaustive]` variants map to `credentials.error`.
        _ => "credentials.error",
    }
}

/// Redacted credential summary shared across `add-passkey`, `list`, and `show`.
#[derive(Debug, Serialize)]
struct CredentialSummary {
    /// Credential ID, redacted to first-5-last-5 base64url.
    credential_id: String,
    credential_name: String,
    rp_id: String,
    registered_at_unix_ms: u64,
}

impl CredentialSummary {
    fn from_metadata(meta: CredentialMetadata) -> Self {
        Self {
            credential_id: redact_first5_last5(&meta.credential_id_b64url),
            credential_name: meta.credential_name,
            rp_id: meta.rp_id,
            registered_at_unix_ms: meta.registered_at_unix_ms,
        }
    }
}

/// Emits an error envelope with `code` and `message` and returns exit code `1`.
fn emit_error(code: &'static str, message: String) -> i32 {
    render_json(&Envelope::<()>::err_raw(code, message));
    1
}

/// Resolves and validates the profile name and opens a read-only
/// [`CredentialsManager`], rendering any failure envelope and returning `Err(1)`.
fn open_readonly_manager(
    profile_arg: Option<&str>,
    rp_id: &str,
) -> Result<CredentialsManager, i32> {
    let profile = resolve_profile_name(profile_arg).name;
    if let Err(reason) = validate_path_component_ascii_safe(&profile) {
        return Err(emit_error(
            "credentials.invalid_profile_name",
            format!("the profile name is not a valid profile name: {reason}"),
        ));
    }
    CredentialsManager::from_defaults_readonly(&profile, rp_id)
        .map_err(|e| emit_error(credentials_error_code(&e), e.to_string()))
}

/// Flushes stdout, reads one line from stdin, and returns `true` for `y` or
/// `yes` (ASCII case-insensitive).
fn read_stdin_yes_no() -> bool {
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => false,
        Ok(_) => {
            let trimmed = line.trim().to_ascii_lowercase();
            trimmed == "y" || trimmed == "yes"
        }
    }
}

/// Arguments for the `credentials` subcommand group.
#[derive(Debug, Args)]
#[non_exhaustive]
pub struct CredentialsArgs {
    /// The credentials subcommand to run.
    #[command(subcommand)]
    pub subcommand: CredentialsSubcommand,
}

/// Subcommands of `stellar-agent credentials`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum CredentialsSubcommand {
    /// Register a new WebAuthn passkey via browser handoff.
    ///
    /// Requires terminals on stdin and stderr and the profile's keyed audit writer.
    /// After the browser ceremony, type the page's confirmation code before the
    /// deadline to register the passkey.
    ///
    /// Prints the standard result envelope on completion:
    ///
    /// ```json
    /// {"ok":true,"data":{"credential_id":"<redacted>","credential_name":"<name>","rp_id":"<rp-id>","registered_at_unix_ms":0},"request_id":"..."}
    /// ```
    ///
    /// When the browser cannot be launched, prints the URL to stderr and
    /// continues polling normally. Non-success outcomes (timeout, user
    /// cancellation, missing approval-store entry) surface as `ok:false` with
    /// a `credentials.registration_*` wire code.
    AddPasskey(add_passkey::AddPasskeyArgs),

    /// List registered passkeys for a profile.
    ///
    /// Prints a JSON envelope with the list of credential metadata records.
    /// `credential_id` values are redacted to first-5-last-5 base64url.
    List(list::ListArgs),

    /// Delete a named passkey from the passkeys registry.
    ///
    /// Prompts for confirmation unless `--yes` is supplied.
    Delete(delete::DeleteArgs),

    /// Show metadata for a named passkey (no secret material).
    ///
    /// Prints a JSON envelope with credential metadata.
    Show(show::ShowArgs),
}

/// Runs the `credentials` subcommand group.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Panics
///
/// Never panics.
pub async fn run(args: &CredentialsArgs) -> i32 {
    match &args.subcommand {
        CredentialsSubcommand::AddPasskey(a) => add_passkey::run(a).await,
        CredentialsSubcommand::List(a) => list::run(a),
        CredentialsSubcommand::Delete(a) => delete::run(a),
        CredentialsSubcommand::Show(a) => show::run(a),
    }
}

impl CredentialsArgs {
    /// The profile name this invocation operates on, as the selected subcommand
    /// resolves it.
    ///
    /// `None` means the subcommand supplied no name, so
    /// [`resolve_profile_name`] falls through
    /// to `STELLAR_AGENT_PROFILE` and then `"default"`, the same fall-through the
    /// subcommand itself performs. The startup advisory consumes this so it scans
    /// the audit log of the profile the command uses.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            CredentialsSubcommand::AddPasskey(a) => a.profile.as_deref(),
            CredentialsSubcommand::List(a) => a.profile.as_deref(),
            CredentialsSubcommand::Delete(a) => a.profile.as_deref(),
            CredentialsSubcommand::Show(a) => a.profile.as_deref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `credentials` subcommand routes its `CredentialsError` through
    /// this single mapping, so the same underlying failure carries the same
    /// dotted error code everywhere it can surface.
    #[test]
    fn credentials_error_code_covers_common_variants() {
        let cases: &[(CredentialsError, &str)] = &[
            (CredentialsError::NotFound, "credentials.not_found"),
            (
                CredentialsError::DuplicateName,
                "credentials.duplicate_name",
            ),
            (
                CredentialsError::InvalidName { reason: "too long" },
                "credentials.invalid_name",
            ),
            (
                CredentialsError::StateDirUnavailable,
                "credentials.state_dir_unavailable",
            ),
            (
                CredentialsError::MainnetWriteForbidden,
                "sa.credentials.mainnet_write_forbidden",
            ),
            (
                CredentialsError::RegistrationConfirmationMismatch,
                "credentials.registration_confirmation_mismatch",
            ),
            (
                CredentialsError::RegistrationConfirmationExpired,
                "credentials.registration_confirmation_expired",
            ),
            (
                CredentialsError::AuditWrite {
                    detail: "the log was replaced".to_owned(),
                },
                "credentials.audit_write_failed",
            ),
        ];
        for (err, expected_code) in cases {
            assert_eq!(
                credentials_error_code(err),
                *expected_code,
                "wire code mismatch for {err:?}"
            );
        }
    }
}
