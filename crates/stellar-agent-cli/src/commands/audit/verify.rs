//! `audit verify` checks the log without creating files. It briefly locks existing
//! carriers to check the outbox or wait for a rotation.
//!
//! Without `--profile` only the hash chain is checked, from the oldest rotated file to the active
//! one. The chain has no key, so a person who rewrote the whole file passes.
//!
//! With `--profile` the path defaults to the configured log. The command also checks:
//!
//! - The audit binding. A log path or key that differs from the recorded one refuses with
//!   `audit.log_binding_changed`.
//! - The signature over the first entry of every file, and the tag of every entry from the point on
//!   where the wallet started to write tags.
//! - The tip anchor, only for the log that the profile configures. Chain and signatures also accept
//!   an older or shortened copy, and only the anchor in the keyring shows that the end is missing.
//!   An anchor of another path would report a mismatch without meaning.
//! - The commitment of the audit outbox, also only for that log.
//!
//! If the log of the profile has no anchor, it must also show no sign of an earlier one. Otherwise
//! the command refuses with `audit.tip_anchor_missing`, because the anchor was deleted.

use crate::common::help;
use std::path::PathBuf;

use clap::Args;
use serde::{Deserialize, Serialize};
use stellar_agent_core::{
    audit_log::{
        AUDIT_RECOVERY_GUIDE, BindingCheck, BindingHistory, WriterError,
        health::AuditWriterHealth,
        outbox::inspect_outbox,
        tip_anchor::{TipAnchor, normalize_path_lexically},
        verify::{
            EntryTagsBoundary, FileVerifyResult, VerifyError, VerifyWarning, check_missing_anchor,
            verify_log_with_health,
        },
    },
    envelope::{Envelope, OutputFormat},
    error::WalletError,
    profile::schema::Profile,
};
use stellar_agent_network::keyring::{
    KeyringTipAnchorStore, check_audit_binding, init_platform_keyring_store,
};
use zeroize::Zeroizing;

use crate::commands::profile::audit_emit::load_audit_hmac_key;
use crate::common::render::{print_error, print_success, render_field_lines};

#[cfg(unix)]
use stellar_agent_core::audit_log::outbox::effective_parent;

#[derive(Debug, Args)]
pub(super) struct VerifyArgs {
    /// File to check instead of the profile log. Without --profile, check only the chain.
    #[arg(value_name = "LOG_PATH", required_unless_present = "profile")]
    log_path: Option<PathBuf>,

    /// Check this profile's log and signatures. Verification never selects a profile from
    /// STELLAR_AGENT_PROFILE or the default. A copy skips the anchor and queue commitment.
    #[arg(long, value_name = "NAME")]
    pub(super) profile: Option<String>,

    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    output: OutputFormat,
}

/// The payload of a successful check.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct AuditVerifyResult {
    entries_verified: usize,
    /// The active file and the rotated ones.
    files_walked: usize,
    /// Whether the signature over the first entry of every file was checked. It says nothing about
    /// the later entries; see [`Self::entry_tags_verified`].
    hmac_verified: bool,
    /// Whether tags are in force and every entry from the boundary row on has a valid one, except
    /// the entries that a valid quarantine row marks as unverified. `false` without `--profile`,
    /// and for a log without tags.
    entry_tags_verified: bool,
    /// The newest row that starts or renews the entry tags. `None` when no tag was checked, or when
    /// a prune removed that row.
    entry_tags_boundary: Option<EntryTagsBoundary>,
    per_file: Vec<FileVerifyResult>,
    /// Findings that do not make the check fail.
    warnings: Vec<VerifyWarning>,
    /// Always `false` here, because only a running MCP server has this state. The field keeps the
    /// payload the same for both.
    audit_writer_degraded: bool,
    anchor: AuditAnchorStatus,
    /// The number of operator rows that wait in the audit outbox. Absent when the outbox cannot be
    /// read for this count, which adds a warning.
    ///
    /// With `--profile` on the log of the profile, the check fails when the outbox is unusable or
    /// when committed rows are missing or changed. When the outbox has owner state, one gap
    /// remains: the last waiting rows can be dropped unnoticed when they carry no reference, such
    /// as halt and resume rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    outbox_pending: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct AuditAnchorStatus {
    /// `verified` or `not_checked`. `verified` means that the anchored entry is intact at its
    /// offset. Entries after it are authenticated only when `entry_tags_verified` is `true`.
    status: String,
    /// Set when `status` is `not_checked`.
    reason: Option<String>,
}

impl AuditAnchorStatus {
    fn verified() -> Self {
        Self {
            status: "verified".to_owned(),
            reason: None,
        }
    }

    fn not_checked(reason: impl Into<String>) -> Self {
        Self {
            status: "not_checked".to_owned(),
            reason: Some(reason.into()),
        }
    }
}

/// Runs `audit verify` and returns the exit code.
pub(super) async fn run(args: &VerifyArgs) -> i32 {
    match verify_to_result(args) {
        Ok(result) => print_success(
            &mut std::io::stdout(),
            result,
            args.output,
            render_field_lines,
        ),
        Err(VerifyFailure::Wallet(e)) => {
            print_error(&Envelope::err(&e), args.output);
            1
        }
        Err(VerifyFailure::Raw { code, message }) => {
            print_error(&Envelope::err_raw(code, message), args.output);
            1
        }
    }
}

#[derive(Debug)]
pub(in crate::commands) enum VerifyFailure {
    Wallet(WalletError),
    /// A verifier failure, which keeps its own wire code.
    Raw {
        code: &'static str,
        message: String,
    },
}

impl From<WalletError> for VerifyFailure {
    fn from(e: WalletError) -> Self {
        Self::Wallet(e)
    }
}

/// [`run`] without the output, for the tests.
fn verify_to_result(args: &VerifyArgs) -> Result<AuditVerifyResult, VerifyFailure> {
    let loaded = args
        .profile
        .as_deref()
        .map(|name| {
            super::load_profile!(
                name,
                "stellar_agent::commands::audit::verify",
                "profile access refused for audit verify"
            )
            .map(|profile| (name, profile))
        })
        .transpose()?;
    let path = args
        .log_path
        .as_deref()
        .or_else(|| loaded.as_ref().map(|(_, p)| p.audit_log_path.as_path()))
        .ok_or_else(|| VerifyFailure::Raw {
            code: "validation.usage_error",
            message: "supply LOG_PATH or --profile NAME".to_owned(),
        })?;
    verify_path(
        path,
        loaded.as_ref().map(|(name, profile)| (*name, profile)),
        args.log_path.is_none(),
        None,
    )
}

/// Checks the configured log for protection readiness. Only a profile without
/// any evidence of an earlier log can skip verification.
pub(in crate::commands) fn check_profile_log(
    profile: &Profile,
    name: &str,
) -> Result<bool, VerifyFailure> {
    let path = &profile.audit_log_path;
    let binding = check_audit_binding(profile, name, BindingCheck::CheckOnly)?;
    let absent = stellar_agent_core::audit_log::verify::audit_files_absent(path).map_err(
        |error| match error {
            VerifyError::Io(source) => VerifyFailure::Wallet(WalletError::Io {
                source_kind: stellar_agent_core::error::IoSource::AuditWriterSetup,
                message: format!("cannot inspect the audit log and its sidecars: {source}").into(),
            }),
            other => verify_failure(&other),
        },
    )?;
    if absent {
        let store = KeyringTipAnchorStore::shared(&profile.audit_log_hash_chain_key_id, path);
        if store
            .load_anchor()
            .map_err(|e| super::tip_anchor_unavailable(&e))?
            .is_none()
            && store
                .load_carrier_record()
                .map_err(|e| super::tip_anchor_unavailable(&e))?
                .is_none()
        {
            return Ok(false);
        }
    }
    verify_path(path, Some((name, profile)), true, Some(binding))?;
    Ok(true)
}

fn verify_path(
    path: &std::path::Path,
    loaded: Option<(&str, &Profile)>,
    configured_path: bool,
    checked_binding: Option<BindingHistory>,
) -> Result<AuditVerifyResult, VerifyFailure> {
    let verify = || {
        #[cfg(unix)]
        check_parent_owner(path)?;
        let inputs = if let Some((name, profile)) = loaded {
            let binding = match checked_binding {
                Some(binding) => binding,
                None => {
                    init_platform_keyring_store()?;
                    check_audit_binding(profile, name, BindingCheck::CheckOnly)?
                }
            };
            resolve_profile_inputs_with_profile(profile, name, path, binding)?
        } else {
            ResolvedVerifyInputs::chain_only()
        };
        verify_resolved(path, inputs)
    };
    match (verify(), configured_path, loaded) {
        (
            Err(VerifyFailure::Wallet(
                error @ WalletError::Validation(
                    stellar_agent_core::ValidationError::AuditLogNotFound,
                ),
            )),
            true,
            Some((name, _)),
        ) => Err(VerifyFailure::Raw {
            code: error.code(),
            message: format!(
                "the audit log of profile '{name}' does not exist at {}; see {AUDIT_RECOVERY_GUIDE}",
                path.display()
            ),
        }),
        (result, _, _) => result,
    }
}

/// Checks the log against the resolved inputs.
///
/// A missing anchor is judged first, after a walk without the key. It must take precedence over a
/// missing or invalid signature.
fn verify_resolved(
    log_path: &std::path::Path,
    inputs: ResolvedVerifyInputs,
) -> Result<AuditVerifyResult, VerifyFailure> {
    let ResolvedVerifyInputs {
        hmac_key,
        anchor,
        anchor_skip_reason,
        missing_anchor_binding,
        outbox_check,
    } = inputs;

    // Never degraded in the CLI. The shared call needs a handle.
    let health = AuditWriterHealth::new();
    let handle = health.handle();
    if let Some(binding) = missing_anchor_binding {
        let walked = verify_log_with_health(log_path, None, None, &handle)
            .map_err(|err| verify_failure(&err))?;
        check_missing_anchor(log_path, binding, walked.verify_ok.active_tip.as_ref())
            .map_err(|err| verify_failure(&err))?;
    }
    let ok_with_health =
        verify_log_with_health(log_path, hmac_key.as_deref(), anchor.as_ref(), &handle)
            .map_err(|err| verify_failure(&err))?;

    if let Some(check) = outbox_check {
        stellar_agent_core::audit_log::check_outbox_commitment(log_path, check.store.as_ref())
            .map_err(|e| outbox_commitment_failure(&e, &check.profile_name))?;
    }
    let ok = ok_with_health.verify_ok;
    let mut warnings = ok.warnings;
    let outbox_pending = inspect_outbox_into(log_path, &mut warnings);
    Ok(AuditVerifyResult {
        entries_verified: ok.entries_verified,
        files_walked: ok.files_walked,
        hmac_verified: ok.hmac_verified,
        entry_tags_verified: ok.entry_tags_verified,
        entry_tags_boundary: ok.entry_tags_boundary,
        per_file: ok.per_file,
        warnings,
        audit_writer_degraded: ok_with_health.audit_writer_degraded,
        anchor: match anchor_skip_reason {
            Some(reason) => AuditAnchorStatus::not_checked(reason),
            None => AuditAnchorStatus::verified(),
        },
        outbox_pending,
    })
}

/// Maps a refused outbox check to the same codes as the writer and the verifier use.
fn outbox_commitment_failure(e: &WriterError, profile_name: &str) -> VerifyFailure {
    match e {
        WriterError::OutboxBusy => VerifyFailure::Raw {
            code: "audit.outbox_busy",
            message: e.to_string(),
        },
        WriterError::Io(io) => VerifyFailure::Raw {
            code: "audit.io_error",
            message: format!(
                "audit.io_error: the audit outbox could not be read ({})",
                io.kind()
            ),
        },
        WriterError::TipAnchorStore(store) => {
            VerifyFailure::Wallet(super::tip_anchor_unavailable(store))
        }
        _ => VerifyFailure::Wallet(super::audit_writer_error(
            e,
            "audit.tip_anchor_unavailable",
            profile_name,
        )),
    }
}

/// Counts the waiting rows of the outbox and adds a warning when it is torn or unreadable. The
/// count is read without the outbox lock, so it can differ from what the commitment check saw.
fn inspect_outbox_into(
    log_path: &std::path::Path,
    warnings: &mut Vec<VerifyWarning>,
) -> Option<usize> {
    match inspect_outbox(log_path) {
        Ok(inspection) => {
            if inspection.torn_bytes > 0 {
                warnings.push(VerifyWarning::OutboxTornTail {
                    torn_bytes: inspection.torn_bytes,
                });
            }
            if !inspection.unparseable_lines.is_empty() {
                warnings.push(VerifyWarning::OutboxUnparseable {
                    lines: inspection.unparseable_lines,
                });
            }
            Some(inspection.pending)
        }
        Err(e) => {
            warnings.push(VerifyWarning::OutboxUnreadable {
                error_kind: format!("{:?}", e.kind()),
            });
            None
        }
    }
}

/// What the commitment check of the profile's own log needs.
struct OutboxCommitmentCheck {
    store: std::sync::Arc<dyn stellar_agent_core::audit_log::TipAnchorStore>,
    profile_name: String,
}

struct ResolvedVerifyInputs {
    /// Only for the log that the profile configures.
    outbox_check: Option<OutboxCommitmentCheck>,
    hmac_key: Option<Zeroizing<[u8; 32]>>,
    /// Only for the log that the profile configures, when an anchor is stored.
    anchor: Option<TipAnchor>,
    /// `None` means that the anchor is checked.
    anchor_skip_reason: Option<String>,
    /// Set when the profile's own log has no anchor. The walk must then show that it never had one.
    missing_anchor_binding: Option<BindingHistory>,
}

impl ResolvedVerifyInputs {
    fn chain_only() -> Self {
        Self {
            outbox_check: None,
            hmac_key: None,
            anchor: None,
            anchor_skip_reason: Some(
                "no --profile supplied; the tip anchor is held per profile".to_owned(),
            ),
            missing_anchor_binding: None,
        }
    }
}

/// Resolves the key and anchor after the binding check.
fn resolve_profile_inputs_with_profile(
    profile: &Profile,
    profile_name: &str,
    log_path: &std::path::Path,
    binding: BindingHistory,
) -> Result<ResolvedVerifyInputs, WalletError> {
    let hmac_key = Some(load_audit_hmac_key(profile, profile_name)?);

    if normalize_path_lexically(log_path) != normalize_path_lexically(&profile.audit_log_path) {
        return Ok(ResolvedVerifyInputs {
            outbox_check: None,
            hmac_key,
            anchor: None,
            anchor_skip_reason: Some(format!(
                "the supplied log path is not the audit log profile '{profile_name}' \
                 configures; the tip anchor names a path, not a profile"
            )),
            missing_anchor_binding: None,
        });
    }

    let store = KeyringTipAnchorStore::shared(&profile.audit_log_hash_chain_key_id, log_path);
    match store.load_anchor() {
        Ok(Some(anchor)) => Ok(ResolvedVerifyInputs {
            outbox_check: Some(OutboxCommitmentCheck {
                store: store.clone(),
                profile_name: profile_name.to_owned(),
            }),
            hmac_key,
            anchor: Some(anchor),
            anchor_skip_reason: None,
            missing_anchor_binding: None,
        }),
        Ok(None) => Ok(ResolvedVerifyInputs {
            outbox_check: Some(OutboxCommitmentCheck {
                store: store.clone(),
                profile_name: profile_name.to_owned(),
            }),
            hmac_key,
            anchor: None,
            anchor_skip_reason: Some(
                "no tip anchor has been written for this log path yet; it is adopted on the \
                 next value-moving verb"
                    .to_owned(),
            ),
            missing_anchor_binding: Some(binding),
        }),
        Err(e) => Err(super::tip_anchor_unavailable(&e)),
    }
}

/// Refuses a log whose directory belongs to another user, who could replace the log or its
/// sidecars.
#[cfg(unix)]
fn check_parent_owner(path: &std::path::Path) -> Result<(), VerifyFailure> {
    use std::os::unix::fs::MetadataExt as _;

    let parent = effective_parent(path).map_err(|_| VerifyFailure::Raw {
        code: "audit.path_contract",
        message: "audit log path must not be a root or empty path".to_owned(),
    })?;
    let meta = std::fs::metadata(parent).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => verify_failure(&VerifyError::LogNotFound),
        _ => VerifyFailure::Raw {
            code: "audit.io_error",
            message: format!("audit.io_error: cannot read parent directory metadata: {e}"),
        },
    })?;

    // `unsafe extern` covers the declaration of the C function, and `safe fn` states that calling
    // it is sound.
    //
    // SAFETY: POSIX defines this signature. `geteuid()` takes no arguments, cannot fail and touches
    // no memory of the program.
    #[allow(
        unsafe_code,
        reason = "POSIX geteuid() is infallible; the `safe fn` declaration in the \
                  unsafe-extern block is the idiomatic Rust 2024 pattern for known-safe FFI"
    )]
    let invoking_uid: u32 = {
        unsafe extern "C" {
            safe fn geteuid() -> u32;
        }
        geteuid()
    };
    let dir_uid = meta.uid();

    if invoking_uid != dir_uid {
        return Err(VerifyFailure::Raw {
            code: "audit.path_owner_mismatch",
            message: format!(
                "audit.path_owner_mismatch: parent directory of log file is owned by \
                 UID {dir_uid} but the invoking user is UID {invoking_uid}; \
                 refusing to verify a log whose directory is not owned by the current user"
            ),
        });
    }

    Ok(())
}

/// Keeps the code of the verifier. A missing log gets the validation error that says what to do.
fn verify_failure(err: &VerifyError) -> VerifyFailure {
    match err {
        VerifyError::LogNotFound => VerifyFailure::Wallet(WalletError::Validation(
            stellar_agent_core::ValidationError::AuditLogNotFound,
        )),
        _ => VerifyFailure::Raw {
            code: err.wire_code(),
            message: err.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use keyring_core::Entry as KeyringEntry;
    use serial_test::serial;
    use stellar_agent_core::PartialRotationState;
    use stellar_agent_core::audit_log::{
        entry::{AuditEntry, NewToolInvocation},
        schema::PolicyDecision,
        signer_set::SignerSetCanonicalBodyError,
        verify::verify_log,
        writer::AuditWriter,
    };
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_test_support::keyring_mock;
    use tempfile::TempDir;

    #[test]
    fn no_profile_inputs_skip_hmac_and_anchor() {
        let inputs = ResolvedVerifyInputs::chain_only();
        assert!(inputs.hmac_key.is_none());
        assert!(inputs.anchor.is_none());
        assert_eq!(
            inputs.anchor_skip_reason.as_deref(),
            Some("no --profile supplied; the tip anchor is held per profile")
        );
    }

    /// A root path has no parent, so the owner check refuses it before any
    /// metadata read.
    #[cfg(unix)]
    #[test]
    fn check_parent_owner_refuses_a_root_path() {
        let error = verify_to_result(&VerifyArgs {
            log_path: Some("/".into()),
            profile: None,
            output: OutputFormat::DEFAULT,
        })
        .unwrap_err();
        assert!(
            matches!(&error, VerifyFailure::Raw {code: "audit.path_contract", message}
            if message == "audit log path must not be a root or empty path"),
            "{error:?}"
        );
    }

    fn make_writer_and_entries(path: PathBuf, count: usize, hmac_key: Option<&[u8; 32]>) {
        let hmac_key = hmac_key.map(|key| Zeroizing::new(*key));
        let mut writer = match hmac_key {
            Some(key) => AuditWriter::open_keyed_unanchored_for_test(path, key).unwrap(),
            None => AuditWriter::open(path, None).unwrap(),
        };
        for _ in 0..count {
            let entry = AuditEntry::new_tool_invocation(NewToolInvocation::new(
                "stellar_pay_commit",
                "stellar:testnet",
                vec!["destination".to_owned()],
                PolicyDecision::Allow,
                uuid::Uuid::new_v4().to_string(),
            ));
            writer.write_entry(entry).unwrap();
        }
    }

    #[tokio::test]
    async fn run_valid_log_exits_0() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        make_writer_and_entries(path.clone(), 3, None);

        let args = VerifyArgs {
            log_path: Some(path),
            profile: None,
            output: OutputFormat::DEFAULT,
        };
        let code = run(&args).await;
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn run_missing_log_exits_1() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nonexistent.jsonl");

        let args = VerifyArgs {
            log_path: Some(path),
            profile: None,
            output: OutputFormat::DEFAULT,
        };
        let code = run(&args).await;
        assert_eq!(code, 1);
    }

    #[tokio::test]
    async fn run_empty_log_exits_0() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::File::create(&path).unwrap();

        let args = VerifyArgs {
            log_path: Some(path),
            profile: None,
            output: OutputFormat::DEFAULT,
        };
        let code = run(&args).await;
        assert_eq!(code, 0);
    }

    #[test]
    #[serial]
    fn load_audit_hmac_key_decodes_profile_keyring_entry() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();

        let profile = Profile::builder_testnet_named(
            "audit-verify-key-test",
            "stellar-agent-signer",
            "audit-verify-key-test",
            "stellar-agent-nonce",
            "audit-verify-key-test",
        )
        .build();
        let key = [0x42u8; 32];
        let entry_ref = &profile.audit_log_hash_chain_key_id;
        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        entry.set_password(&URL_SAFE_NO_PAD.encode(key)).unwrap();

        let loaded = load_audit_hmac_key(&profile, "test-profile").unwrap();
        assert_eq!(loaded.as_ref(), &key);
    }

    #[test]
    #[serial]
    fn a_wrong_length_audit_key_refuses_with_the_audit_text() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();

        let profile = Profile::builder_testnet_named(
            "audit-verify-short-key-test",
            "stellar-agent-signer",
            "audit-verify-short-key-test",
            "stellar-agent-nonce",
            "audit-verify-short-key-test",
        )
        .build();
        let entry_ref = &profile.audit_log_hash_chain_key_id;
        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        entry
            .set_password(&URL_SAFE_NO_PAD.encode([0x42u8; 31]))
            .unwrap();

        let Err(err) = resolve_profile_inputs_with_profile(
            &profile,
            "test-profile",
            &profile.audit_log_path,
            BindingHistory::NotRecorded,
        ) else {
            panic!("the load refuses");
        };
        assert_eq!(
            err.to_string(),
            "unexpected internal state: audit.key_length_error: audit HMAC key must be 32 bytes, \
             got 31"
        );
    }

    /// A non-interactive Windows session (the `ERROR_NO_SUCH_LOGON_SESSION`
    /// shape injected at the audit-key coordinates) must surface as
    /// `auth.keyring_interactive_session_required`, not `auth.keyring_not_found`.
    #[test]
    #[serial]
    fn load_audit_hmac_key_surfaces_interactive_session_required() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();

        let profile = Profile::builder_testnet_named(
            "audit-verify-no-logon-test",
            "stellar-agent-signer",
            "audit-verify-no-logon-test",
            "stellar-agent-nonce",
            "audit-verify-no-logon-test",
        )
        .build();
        let entry_ref = &profile.audit_log_hash_chain_key_id;
        stellar_agent_test_support::keyring_mock::inject_no_logon_session(
            &entry_ref.service,
            &entry_ref.account,
        )
        .unwrap();

        let Err(err) = load_audit_hmac_key(&profile, "test-profile") else {
            panic!("the load refuses");
        };
        assert_eq!(err.code(), "auth.keyring_interactive_session_required");
    }

    /// The profile whose audit key sits at a coordinate holding the marker.
    fn marker_coordinate_profile() -> Profile {
        let mut profile = Profile::builder_testnet_named(
            "audit-verify-marker-test",
            "stellar-agent-signer",
            "audit-verify-marker-test",
            "stellar-agent-nonce",
            "audit-verify-marker-test",
        )
        .build();
        profile.audit_log_hash_chain_key_id =
            stellar_agent_core::profile::schema::KeyringEntryRef::new("credmarker7", "default");
        profile
    }

    /// A failed entry construction leaves the keyring service out of the log
    /// and out of the refusal.
    #[test]
    #[serial]
    fn entry_construction_failure_holds_no_service() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = marker_coordinate_profile();
        keyring_core::unset_default_store();
        let mut result = None;
        let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            result = Some(load_audit_hmac_key(&profile, "test-profile"));
        });
        stellar_agent_test_support::keyring_mock::install().ok();

        assert!(!logs.contains("credmarker7"), "{logs}");
        let Some(Err(err)) = result else {
            panic!("the load refuses");
        };
        assert!(!err.to_string().contains("credmarker7"), "{err}");
        assert!(!format!("{err:?}").contains("credmarker7"), "{err:?}");
    }

    /// A stored audit key that is not base64 emits its event without the
    /// decoder's diagnostic, which quotes the offending byte.
    #[test]
    #[serial]
    fn stored_key_decode_failure_holds_no_decoder_diagnostic() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let profile = marker_coordinate_profile();
        let entry_ref = &profile.audit_log_hash_chain_key_id;
        KeyringEntry::new(&entry_ref.service, &entry_ref.account)
            .unwrap()
            .set_password("~")
            .unwrap();
        let mut result = None;
        let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            result = Some(load_audit_hmac_key(&profile, "test-profile"));
        });

        assert!(
            logs.contains("stored 32-byte secret base64 decode failed"),
            "{logs}"
        );
        assert!(!logs.contains("Invalid symbol"), "{logs}");
        let Some(Err(err)) = result else {
            panic!("the load refuses");
        };
        assert_eq!(
            err.to_string(),
            "unexpected internal state: audit.key_decode_failed: audit HMAC key is not valid \
             base64"
        );
    }

    /// A platform-store failure at the audit-key coordinates must surface as
    /// `auth.keyring_platform_error`, not `auth.keyring_not_found`.
    #[test]
    #[serial]
    fn load_audit_hmac_key_surfaces_platform_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();

        let profile = Profile::builder_testnet_named(
            "audit-verify-platform-err-test",
            "stellar-agent-signer",
            "audit-verify-platform-err-test",
            "stellar-agent-nonce",
            "audit-verify-platform-err-test",
        )
        .build();
        let entry_ref = &profile.audit_log_hash_chain_key_id;
        stellar_agent_test_support::keyring_mock::inject_error(
            &entry_ref.service,
            &entry_ref.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                "simulated platform failure",
            ))),
        )
        .unwrap();

        let Err(err) = load_audit_hmac_key(&profile, "test-profile") else {
            panic!("the load refuses");
        };
        assert_eq!(err.code(), "auth.keyring_platform_error");
    }

    #[test]
    fn verify_log_with_profile_key_reports_hmac_verified() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = [0x42u8; 32];
        make_writer_and_entries(path.clone(), 3, Some(&key));

        let ok = verify_log(&path, Some(&key)).unwrap();
        assert!(ok.hmac_verified);
    }

    #[test]
    fn verify_log_without_profile_key_reports_hmac_unverified() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = [0x42u8; 32];
        make_writer_and_entries(path.clone(), 3, Some(&key));

        let ok = verify_log(&path, None).unwrap();
        assert!(!ok.hmac_verified);
    }

    #[test]
    fn verify_failure_preserves_all_wire_codes_and_messages() {
        let cases = [
            (
                VerifyError::ChainBroken {
                    line: 5,
                    file: "f.jsonl".to_owned(),
                    reason: "previous_entry_hash_mismatch",
                },
                "audit.chain_broken",
            ),
            (
                VerifyError::RotationGap {
                    file: "f.jsonl".to_owned(),
                },
                "audit.rotation_gap",
            ),
            (
                VerifyError::HmacMismatch {
                    file: "f.jsonl".to_owned(),
                },
                "audit.hmac_mismatch",
            ),
            (
                VerifyError::EntryTagInvalid {
                    file: "f.jsonl".to_owned(),
                    line: 4,
                    reason: "missing",
                },
                "audit.entry_tag_invalid",
            ),
            (
                VerifyError::HmacSidecarMissing {
                    file: "f.jsonl".to_owned(),
                },
                "audit.hmac_sidecar_missing",
            ),
            (
                VerifyError::TooManyRotatedFiles { found: 99, cap: 10 },
                "audit.too_many_rotated_files",
            ),
            (
                VerifyError::NonRegularFileLogPath,
                "audit.non_regular_file_log_path",
            ),
            (
                VerifyError::ParseError {
                    line: 1,
                    detail: "bad json".to_owned(),
                },
                "audit.parse_error",
            ),
            (
                VerifyError::PathContract {
                    detail: "invalid path".to_owned(),
                },
                "audit.path_contract",
            ),
            (VerifyError::LogNotFound, "audit.log_not_found"),
            (
                VerifyError::Io(std::io::Error::other("read failed")),
                "audit.io_error",
            ),
            (
                VerifyError::SignerSetCanonicalBody(
                    SignerSetCanonicalBodyError::MalformedObservedSignerSet {
                        reason: "inconsistent count",
                    },
                ),
                "audit.signer_set_canonical_body",
            ),
            (
                VerifyError::PartialRotation {
                    state: PartialRotationState::MidRename {
                        tmp_path: "audit.tmp".into(),
                        size_bytes: 1,
                    },
                    recovery_hint: "test hint".to_owned(),
                },
                "audit.partial_rotation",
            ),
            (
                VerifyError::TipAnchorMismatch {
                    expected_count: 2,
                    expected_offset: 20,
                    actual_count: 1,
                    actual_offset: 10,
                    reason: "count mismatch",
                },
                "audit.tip_anchor_mismatch",
            ),
            (
                VerifyError::TipAnchorMissing {
                    evidence: stellar_agent_core::audit_log::PriorAnchoring::BindingRecorded,
                    actual_count: 1,
                    actual_offset: 10,
                },
                "audit.tip_anchor_missing",
            ),
        ];
        for (err, expected_code) in cases {
            match verify_failure(&err) {
                VerifyFailure::Raw { code, message } => {
                    assert_ne!(expected_code, "audit.log_not_found");
                    assert_eq!(code, expected_code);
                    assert_eq!(message, err.to_string());
                }
                VerifyFailure::Wallet(error) => {
                    assert_eq!(expected_code, "audit.log_not_found");
                    assert_eq!(error.code(), expected_code);
                    assert_eq!(
                        error.category(),
                        stellar_agent_core::ErrorCategory::Validation
                    );
                    assert_eq!(
                        error.message(),
                        "log_path must name an existing audit log file; choose an existing file and retry audit verify."
                    );
                }
            }
        }
    }

    /// Verifier diagnostics carry their wire code exactly once.
    #[test]
    fn verify_failure_message_has_single_code_prefix() {
        for (err, code) in [
            (
                VerifyError::ChainBroken {
                    line: 5,
                    file: "f.jsonl".to_owned(),
                    reason: "previous_entry_hash_mismatch",
                },
                "audit.chain_broken",
            ),
            (
                VerifyError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied",
                )),
                "audit.io_error",
            ),
        ] {
            let VerifyFailure::Raw { message, .. } = verify_failure(&err) else {
                panic!("verifier diagnostics use raw envelopes");
            };
            assert_eq!(
                message.matches(&format!("{code}:")).count(),
                1,
                "message must contain the wire code prefix exactly once (not doubled), \
                 got: {message}"
            );
        }
    }

    /// A missing primary log classifies as validation-class with the
    /// `audit.log_not_found` code and an actionable, single-prefix message.
    #[test]
    fn verify_failure_log_not_found_is_validation_class() {
        let err = VerifyError::LogNotFound;
        let VerifyFailure::Wallet(we) = verify_failure(&err) else {
            panic!("missing log has a validation error");
        };
        assert!(
            matches!(we, stellar_agent_core::WalletError::Validation(_)),
            "missing primary log must be validation-class, got {we:?}"
        );
        assert_eq!(
            we.code(),
            "audit.log_not_found",
            "envelope code must be audit.log_not_found"
        );
        assert_eq!(
            we.message(),
            "log_path must name an existing audit log file; choose an existing file and retry \
             audit verify.",
            "the code is the envelope code field, not a message prefix"
        );
    }

    /// `verify_log_with_health` returns the same entries/files count as
    /// `verify_log`, with `audit_writer_degraded` reflecting the health handle.
    #[test]
    fn verify_log_with_health_reports_degraded_state() {
        use stellar_agent_core::audit_log::health::AuditWriterHealth;
        use stellar_agent_core::audit_log::verify::verify_log_with_health;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        make_writer_and_entries(path.clone(), 2, None);

        let health = AuditWriterHealth::new();

        // Non-degraded path: health flag false initially.
        let handle = health.handle();
        let ok_with_health = verify_log_with_health(&path, None, None, &handle).unwrap();
        assert_eq!(ok_with_health.verify_ok.entries_verified, 2);
        assert!(
            !ok_with_health.audit_writer_degraded,
            "must start non-degraded"
        );

        // Degraded path: mark the health owner, then a fresh handle should flip.
        health.mark_degraded();
        let handle2 = health.handle();
        let ok_degraded = verify_log_with_health(&path, None, None, &handle2).unwrap();
        assert!(
            ok_degraded.audit_writer_degraded,
            "must reflect degradation from owner"
        );
    }

    // ── Tip-anchor reporting ─────────────────────────────────────────────────

    #[test]
    fn without_a_profile_the_anchor_is_reported_as_not_checked() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        make_writer_and_entries(path.clone(), 2, None);

        let args = VerifyArgs {
            log_path: Some(path),
            profile: None,
            output: OutputFormat::DEFAULT,
        };
        let result = verify_to_result(&args).expect("the chain walk must still succeed");

        assert_eq!(result.entries_verified, 2, "the chain is still verified");
        assert_eq!(result.anchor.status, "not_checked");
        let reason = result.anchor.reason.expect("a skipped check must say why");
        assert!(
            reason.contains("--profile"),
            "the reason must name what is missing: {reason}"
        );
    }

    #[test]
    #[serial]
    fn a_path_other_than_the_profile_log_reports_the_anchor_as_not_checked() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = TempDir::new().unwrap();
        let profile_log = dir.path().join("audit.jsonl");
        let other_log = dir.path().join("elsewhere.jsonl");
        make_writer_and_entries(other_log.clone(), 1, None);

        let mut profile =
            Profile::builder_testnet("anchor-scope", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = profile_log;
        let coord = profile.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");

        let resolved = resolve_profile_inputs_with_profile(
            &profile,
            "anchor-scope",
            &other_log,
            BindingHistory::NotRecorded,
        )
        .expect("a mismatched path is reported, not refused");
        assert!(resolved.anchor.is_none());
        assert!(resolved.outbox_check.is_none());
        let reason = resolved
            .anchor_skip_reason
            .expect("a skipped check must say why");
        assert!(
            reason.contains("names a path"),
            "the reason must explain that the anchor is path-scoped: {reason}"
        );
    }

    #[test]
    #[serial]
    fn an_unanchored_log_reports_the_anchor_as_not_checked() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        make_writer_and_entries(path.clone(), 1, None);

        let mut profile =
            Profile::builder_testnet("anchor-absent", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = path.clone();
        let coord = profile.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");

        let resolved = resolve_profile_inputs_with_profile(
            &profile,
            "anchor-absent",
            &path,
            BindingHistory::NotRecorded,
        )
        .expect("an unanchored log verifies as a plain chain walk");
        assert!(resolved.anchor.is_none());
        assert!(
            resolved
                .anchor_skip_reason
                .expect("a skipped check must say why")
                .contains("no tip anchor")
        );
    }

    /// Resolves `profile`'s inputs for its own log and walks it, as
    /// `audit verify --profile` does.
    fn verify_profile_log(
        profile: &Profile,
        name: &str,
    ) -> Result<AuditVerifyResult, VerifyFailure> {
        verify_path(&profile.audit_log_path, Some((name, profile)), true, None)
    }

    /// Keeps the first `entries` lines of the log at `path`.
    fn truncate_to_entries(path: &std::path::Path, entries: usize) {
        let content = std::fs::read_to_string(path).unwrap();
        let kept: String = content.split_inclusive('\n').take(entries).collect();
        std::fs::write(path, kept).unwrap();
    }

    /// A profile whose audit key is minted and whose log holds `entries` rows
    /// written under that key, so every file carries a verifying chain-root
    /// sidecar, with no tip anchor stored.
    fn keyed_unanchored_profile(name: &str, dir: &std::path::Path, entries: usize) -> Profile {
        let mut profile =
            Profile::builder_testnet_named(name, name, "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.join("audit.jsonl");
        let coord = profile.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");
        let key = load_audit_hmac_key(&profile, name).expect("load audit key");
        make_writer_and_entries(profile.audit_log_path.clone(), entries, Some(&key));
        stellar_agent_core::audit_log::test_helpers::enroll_carriers(
            &profile.audit_log_path,
            &stellar_agent_network::keyring::KeyringTipAnchorStore::new(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
        )
        .unwrap();
        profile
    }

    /// The profile's binding is recorded, so a keyed use reached its log, and
    /// the anchor that use left is gone while the log is truncated. Verify
    /// exits with `audit.tip_anchor_missing` and says `anchor: missing`.
    #[test]
    #[serial]
    fn verify_fails_with_anchor_missing_under_a_recorded_binding() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = TempDir::new().unwrap();
        let profile = keyed_unanchored_profile("verify-missing", dir.path(), 3);
        truncate_to_entries(&profile.audit_log_path, 2);
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile("verify-missing")
            .store(&stellar_agent_core::audit_log::AuditBinding::for_profile(
                &profile,
            ))
            .expect("record the binding");

        let Err(VerifyFailure::Raw { code, message }) =
            verify_profile_log(&profile, "verify-missing")
        else {
            panic!("a missing anchor under a recorded binding must fail verify");
        };
        assert_eq!(code, "audit.tip_anchor_missing");
        assert!(message.contains("anchor: missing"), "{message}");
        assert!(message.contains("audit binding is recorded"), "{message}");
        assert!(message.contains("2 entries"), "{message}");
    }

    #[test]
    #[serial]
    fn verify_reports_missing_anchor_before_missing_hmac_sidecar() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = TempDir::new().unwrap();
        let name = "verify-binding-only";
        let profile = keyed_unanchored_profile(name, dir.path(), 2);
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(name)
            .store(&stellar_agent_core::audit_log::AuditBinding::for_profile(
                &profile,
            ))
            .unwrap();
        std::fs::remove_file(profile.audit_log_path.with_extension("jsonl.root_hmac")).unwrap();
        let bytes = std::fs::read(&profile.audit_log_path).unwrap();
        let Err(VerifyFailure::Raw { code, message }) = verify_profile_log(&profile, name) else {
            panic!("a recorded binding alone must report the missing anchor");
        };
        assert_eq!(code, "audit.tip_anchor_missing");
        assert!(message.contains("anchor: missing"), "{message}");
        assert_eq!(std::fs::read(&profile.audit_log_path).unwrap(), bytes);
    }

    /// With no binding recorded, the chain-root sidecar alone shows a keyed
    /// writer wrote the log, and a missing anchor fails verify the same way.
    #[test]
    #[serial]
    fn verify_fails_with_anchor_missing_when_the_sidecar_shows_a_keyed_writer() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = TempDir::new().unwrap();
        let profile = keyed_unanchored_profile("verify-sidecar", dir.path(), 2);

        let Err(VerifyFailure::Raw { code, message }) =
            verify_profile_log(&profile, "verify-sidecar")
        else {
            panic!("a missing anchor with a chain-root sidecar must fail verify");
        };
        assert_eq!(code, "audit.tip_anchor_missing");
        assert!(message.contains("anchor: missing"), "{message}");
        assert!(message.contains("chain-root sidecar"), "{message}");
    }

    /// Regression guard: an unanchored quickstart log, written only by
    /// unkeyed writers and with no binding recorded, verifies as it does
    /// without the missing-anchor check. Without `--profile` the chain walk
    /// passes with the anchor not checked; with `--profile` the walk reports
    /// the missing chain-root sidecar, never a missing anchor.
    #[test]
    #[serial]
    fn an_unanchored_quickstart_log_verifies_as_without_the_anchor_check() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = TempDir::new().unwrap();
        let profile = binding_profile("verify-quickstart", dir.path());

        let plain = verify_resolved(&profile.audit_log_path, ResolvedVerifyInputs::chain_only())
            .expect("the chain walk passes");
        assert_eq!(plain.entries_verified, 1);
        assert_eq!(plain.anchor.status, "not_checked");

        let Err(VerifyFailure::Raw { code, .. }) =
            verify_profile_log(&profile, "verify-quickstart")
        else {
            panic!("an unkeyed log has no chain-root sidecar to verify under the profile key");
        };
        assert_eq!(code, "audit.hmac_sidecar_missing");
    }

    /// A profile whose audit key is minted and whose log holds one entry.
    fn binding_profile(name: &str, dir: &std::path::Path) -> Profile {
        let path = dir.join("audit.jsonl");
        make_writer_and_entries(path.clone(), 1, None);
        let mut profile =
            Profile::builder_testnet_named(name, name, "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = path;
        let coord = profile.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");
        profile
    }

    fn recorded_binding(name: &str) -> Option<String> {
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(name)
            .load_raw()
            .expect("read binding")
    }

    #[test]
    #[serial]
    fn verify_refuses_a_changed_binding() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = TempDir::new().unwrap();
        let profile = binding_profile("verify-binding", dir.path());
        let mut elsewhere = profile.clone();
        elsewhere.audit_log_path = dir.path().join("elsewhere.jsonl");
        let recorded = stellar_agent_core::audit_log::AuditBinding::for_profile(&elsewhere);
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile("verify-binding")
            .store(&recorded)
            .expect("record a binding for another path");

        let Err(VerifyFailure::Wallet(err)) = verify_profile_log(&profile, "verify-binding") else {
            panic!("a changed binding refuses");
        };
        assert_eq!(err.code(), "audit.log_binding_changed");
        assert!(
            recorded_binding("verify-binding") == Some(recorded.to_keyring_value()),
            "verify never rewrites the binding"
        );
    }

    #[test]
    #[serial]
    fn verify_reads_an_absent_binding_and_writes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = TempDir::new().unwrap();
        let profile = keyed_unanchored_profile("verify-absent", dir.path(), 0);

        verify_profile_log(&profile, "verify-absent").expect("an absent binding proceeds");
        assert!(
            recorded_binding("verify-absent").is_none(),
            "verify records no binding"
        );

        let expected = stellar_agent_core::audit_log::AuditBinding::for_profile(&profile);
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile("verify-absent")
            .store(&expected)
            .expect("record");
        verify_profile_log(&profile, "verify-absent").expect("an equal binding proceeds");
    }

    #[test]
    #[serial]
    fn only_a_profile_without_audit_evidence_can_skip_verification() {
        use crate::common::test_support::tree;
        use stellar_agent_core::audit_log::{AuditBinding, test_helpers::enroll_carriers};
        use stellar_agent_network::keyring::KeyringAuditBindingStore;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().unwrap();
        let name = "audit-setup";
        let path = home.path().join("audit.jsonl");
        let profile = Profile::builder_testnet_named(name, name, "acct", "n", "a")
            .audit_log_path(&path)
            .build();
        KeyringAuditBindingStore::for_profile(name)
            .store(&AuditBinding::for_profile(&profile))
            .unwrap();
        let check = || {
            let before = tree(home.path());
            let result = check_profile_log(&profile, name);
            assert_eq!(tree(home.path()), before);
            result
        };
        assert!(!check().unwrap());
        let coord = &profile.audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .unwrap();
        for suffix in ["root_hmac", "outbox", "pruned", "20260101T000000000"] {
            let evidence = path.with_added_extension(suffix);
            std::fs::write(&evidence, b"").unwrap();
            assert!(check().is_err(), "{suffix}");
            std::fs::remove_file(evidence).unwrap();
        }
        let store = KeyringTipAnchorStore::new(coord, &path);
        enroll_carriers(&path, &store).unwrap();
        assert!(matches!(
            check(),
            Err(VerifyFailure::Raw {
                code: "audit.log_not_found",
                ..
            })
        ));
        let anchor = store.anchor_entry_ref();
        keyring_mock::inject_error(
            &anchor.service,
            &anchor.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("store locked"))),
        )
        .unwrap();
        assert!(
            matches!(check(), Err(VerifyFailure::Wallet(error)) if error.code() == "auth.keyring_platform_error")
        );
    }

    #[test]
    #[serial]
    fn verify_fails_closed_on_a_binding_read_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = TempDir::new().unwrap();
        let profile = binding_profile("verify-read-error", dir.path());
        let coordinate =
            stellar_agent_core::profile::schema::KeyringEntryRef::default_audit_binding(
                "verify-read-error",
            );
        keyring_mock::inject_error(
            &coordinate.service,
            &coordinate.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("planted"))),
        )
        .expect("inject");

        let Err(VerifyFailure::Wallet(err)) = verify_profile_log(&profile, "verify-read-error")
        else {
            panic!("a read error fails closed");
        };
        assert_eq!(
            err.category(),
            stellar_agent_core::error::ErrorCategory::Auth
        );
        assert!(
            recorded_binding("verify-read-error").is_none(),
            "a read error records nothing"
        );
    }

    #[test]
    fn a_tip_anchor_mismatch_carries_the_verifiers_own_detail() {
        let err = VerifyError::TipAnchorMismatch {
            expected_count: 12,
            expected_offset: 3400,
            actual_count: 9,
            actual_offset: 2600,
            reason: "the active file's tip is not the anchored tip",
        };
        let VerifyFailure::Raw { code, message } = verify_failure(&err) else {
            panic!("a tip-anchor mismatch must carry the verifier's own message");
        };
        assert_eq!(code, "audit.tip_anchor_mismatch");
        for expected in ["12", "3400", "9", "2600", "is not the anchored tip"] {
            assert!(
                message.contains(expected),
                "the message must keep the verifier's {expected}: {message}"
            );
        }
        assert!(
            !message.contains("signing refuses"),
            "`audit verify` does not sign; the signing sentence must not appear: {message}"
        );
        assert!(
            !message.contains("sha256:"),
            "no digest in an operator-facing refusal: {message}"
        );
    }

    fn saved_profile_args(home: &std::path::Path, name: &str, profile: &Profile) -> VerifyArgs {
        stellar_agent_core::profile::loader::save_new_to_dir(name, profile, &home.join("profiles"))
            .unwrap();
        VerifyArgs {
            log_path: None,
            profile: Some(name.into()),
            output: OutputFormat::DEFAULT,
        }
    }

    #[test]
    #[serial]
    fn profile_log_missing_names_the_profile() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().unwrap();
        let name = "missing-log";
        let profile = binding_profile(name, home.path());
        std::fs::remove_file(&profile.audit_log_path).unwrap();
        let args = saved_profile_args(home.path(), name, &profile);
        let missing = "missing-directory";
        let absent = Profile::builder_testnet_named(missing, missing, "acct", "n", "a")
            .audit_log_path(home.path().join("missing/audit.jsonl"))
            .build();
        for (args, path) in [
            (args, &profile.audit_log_path),
            (
                saved_profile_args(home.path(), missing, &absent),
                &absent.audit_log_path,
            ),
        ] {
            let name = args.profile.as_deref().unwrap();
            let error = verify_to_result(&args).unwrap_err();
            let VerifyFailure::Raw { code, message } = error else {
                panic!("unexpected verification failure: {error:?}");
            };
            assert_eq!(code, "audit.log_not_found");
            assert_eq!(
                message,
                format!(
                    "the audit log of profile '{name}' does not exist at {}; see {AUDIT_RECOVERY_GUIDE}",
                    path.display()
                )
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[serial]
    fn derived_log_refuses_a_foreign_parent_before_keyring_access() {
        use std::os::unix::fs::MetadataExt as _;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        if std::fs::metadata("/").unwrap().uid() == home.path().metadata().unwrap().uid() {
            return;
        }
        let _guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let name = "foreign-parent";
        let profile = Profile::builder_testnet_named(name, name, "acct", "n", "a")
            .audit_log_path(PathBuf::from("/audit.jsonl"))
            .build();
        let args = saved_profile_args(home.path(), name, &profile);
        let error = verify_to_result(&args).unwrap_err();
        assert!(
            matches!(&error, VerifyFailure::Raw { code: "audit.path_owner_mismatch", message } if message.starts_with("audit.path_owner_mismatch: parent directory of log file is owned by UID ")),
            "{error:?}"
        );
    }

    /// `audit verify --profile` reports both entry-tag fields on a log whose
    /// tags are in force, and a chained row without a tag past the boundary
    /// fails with `audit.entry_tag_invalid`.
    #[test]
    #[serial]
    fn verify_json_reports_entry_tag_fields() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let dir = TempDir::new().unwrap();
        let name = "verify-entry-tags";
        let mut profile =
            Profile::builder_testnet_named(name, name, "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let coord = profile.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");
        let key = load_audit_hmac_key(&profile, name).expect("load audit key");
        {
            let mut writer = AuditWriter::open_with_tip_anchor(
                profile.audit_log_path.clone(),
                Some(key),
                stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                    &coord,
                    &profile.audit_log_path,
                ),
                BindingHistory::NotRecorded,
            )
            .expect("keyed writer");
            writer
                .write_entry(AuditEntry::new_tool_invocation(NewToolInvocation::new(
                    "stellar_pay_commit",
                    "stellar:testnet",
                    vec![],
                    PolicyDecision::Allow,
                    "req-tagged",
                )))
                .expect("append");
        }

        let mut args = saved_profile_args(storage_sandbox.path(), name, &profile);
        let result = verify_to_result(&args).expect("the tagged log verifies");
        assert_eq!(result.anchor.status, "verified");
        assert_eq!(result.outbox_pending, Some(0));
        args.log_path = Some(profile.audit_log_path.clone());
        assert_eq!(
            serde_json::to_value(verify_to_result(&args).unwrap()).unwrap(),
            serde_json::to_value(&result).unwrap()
        );
        let json = serde_json::to_value(&result).expect("serialize");
        assert_eq!(json["entry_tags_verified"], true);
        assert_eq!(json["entry_tags_boundary"]["file"], "audit.jsonl");
        assert_eq!(json["entry_tags_boundary"]["line"], 1);
        assert_eq!(
            json["entry_tags_boundary"]["kind"],
            "audit_entry_tags_started"
        );

        stellar_agent_core::audit_log::test_helpers::append_forged_entry(
            &profile.audit_log_path,
            AuditEntry::new_tool_invocation(NewToolInvocation::new(
                "stellar_pay_commit",
                "stellar:testnet",
                vec![],
                PolicyDecision::Allow,
                "req-forged",
            )),
            |_| None,
        );
        let Err(VerifyFailure::Raw { code, message }) = verify_profile_log(&profile, name) else {
            panic!("a forged tail must fail with the verifier's own code");
        };
        assert_eq!(code, "audit.entry_tag_invalid", "{message}");
        assert!(message.contains("missing"), "{message}");
    }

    // ── The audit outbox ──────────────────────────────────────────────────────

    /// Queues one consent row for the log at `path`, committed in a fresh
    /// in-memory store.
    fn queue_consent(path: &std::path::Path, request_id: &str) {
        queue_consent_in(
            path,
            std::sync::Arc::new(
                stellar_agent_core::audit_log::tip_anchor::InMemoryTipAnchorStore::new(),
            ),
            request_id,
        );
    }

    /// Queues one consent row for the log at `path`, committed in `store`.
    fn queue_consent_in(
        path: &std::path::Path,
        store: std::sync::Arc<stellar_agent_core::audit_log::tip_anchor::InMemoryTipAnchorStore>,
        request_id: &str,
    ) {
        stellar_agent_core::audit_log::test_helpers::enroll_carriers(path, store.as_ref()).unwrap();
        stellar_agent_core::audit_log::AuditOutbox::for_log(path, store)
            .append(
                &stellar_agent_core::audit_log::AuditEntry::new_approval_attested(
                    "PaymentSimulated",
                    "stellar_pay_commit",
                    None,
                    "ABCDEFGHIJKLMNOPQRSTUV",
                    "cli",
                    request_id,
                ),
            )
            .unwrap();
    }

    fn append_to_outbox(path: &std::path::Path, bytes: &[u8]) {
        use std::io::Write as _;
        let outbox = stellar_agent_core::audit_log::outbox_path(path);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&outbox)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    #[test]
    fn verify_reports_outbox_pending_and_warns_on_a_torn_outbox() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        make_writer_and_entries(path.clone(), 2, None);
        let store = std::sync::Arc::new(
            stellar_agent_core::audit_log::tip_anchor::InMemoryTipAnchorStore::new(),
        );
        queue_consent_in(&path, std::sync::Arc::clone(&store), "queued-1");
        queue_consent_in(&path, store, "queued-2");
        append_to_outbox(&path, b"{\"ts\":\"torn");

        let result = verify_to_result(&VerifyArgs {
            log_path: Some(path),
            profile: None,
            output: OutputFormat::DEFAULT,
        })
        .unwrap_or_else(|_| panic!("the chain verdict is unchanged"));
        assert_eq!(result.entries_verified, 2);
        assert_eq!(result.outbox_pending, Some(2));
        assert!(
            result
                .warnings
                .iter()
                .any(|w| matches!(w, VerifyWarning::OutboxTornTail { torn_bytes: 11 })),
            "{:?}",
            result.warnings
        );
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["outbox_pending"], 2);
    }

    #[test]
    fn verify_warns_on_an_unparseable_outbox_line_and_keeps_the_verdict() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        make_writer_and_entries(path.clone(), 1, None);
        queue_consent(&path, "queued-1");
        append_to_outbox(&path, b"not an audit entry\n");

        let result = verify_to_result(&VerifyArgs {
            log_path: Some(path),
            profile: None,
            output: OutputFormat::DEFAULT,
        })
        .unwrap_or_else(|_| panic!("the chain verdict is unchanged"));
        assert_eq!(result.outbox_pending, Some(2), "every complete line counts");
        assert!(
            result.warnings.iter().any(
                |w| matches!(w, VerifyWarning::OutboxUnparseable { lines } if lines == &vec![2])
            ),
            "{:?}",
            result.warnings
        );
    }

    #[test]
    fn verify_without_an_outbox_reports_nothing_pending() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        make_writer_and_entries(path.clone(), 1, None);
        let result = verify_to_result(&VerifyArgs {
            log_path: Some(path),
            profile: None,
            output: OutputFormat::DEFAULT,
        })
        .unwrap_or_else(|_| panic!("verifies"));
        assert_eq!(
            result.outbox_pending,
            Some(0),
            "an absent outbox counts zero"
        );
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["outbox_pending"], 0);
    }

    /// An outbox that cannot be read has no count: the field is omitted, the
    /// warning names the condition, and the chain verdict is unchanged. An
    /// empty outbox, by contrast, counts zero with no warning.
    #[test]
    fn verify_reports_no_count_for_an_unreadable_outbox() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        make_writer_and_entries(path.clone(), 2, None);
        let outbox = stellar_agent_core::audit_log::AuditOutbox::for_log(
            &path,
            std::sync::Arc::new(
                stellar_agent_core::audit_log::tip_anchor::InMemoryTipAnchorStore::new(),
            ),
        );
        let args = || VerifyArgs {
            log_path: Some(path.clone()),
            profile: None,
            output: OutputFormat::DEFAULT,
        };

        std::fs::write(outbox.path(), b"").unwrap();
        let empty = verify_to_result(&args()).unwrap_or_else(|_| panic!("verifies"));
        assert_eq!(empty.outbox_pending, Some(0), "an empty outbox counts zero");
        assert!(empty.warnings.is_empty(), "{:?}", empty.warnings);

        // A directory in the outbox's place cannot be read as a file.
        std::fs::remove_file(outbox.path()).unwrap();
        std::fs::create_dir(outbox.path()).unwrap();
        let unreadable =
            verify_to_result(&args()).unwrap_or_else(|_| panic!("the chain verdict is unchanged"));
        assert_eq!(unreadable.entries_verified, 2);
        assert_eq!(unreadable.outbox_pending, None, "no count is reported");
        assert!(
            unreadable
                .warnings
                .iter()
                .any(|w| matches!(w, VerifyWarning::OutboxUnreadable { .. })),
            "{:?}",
            unreadable.warnings
        );
        let json = serde_json::to_value(&unreadable).unwrap();
        assert!(
            json.get("outbox_pending").is_none(),
            "an unreadable outbox omits the count: {json}"
        );
    }
    #[test]
    #[serial]
    fn verify_fails_on_a_deleted_outbox_line() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let name = "verify-outbox-loss";
        let profile = keyed_unanchored_profile(name, dir.path(), 0);
        let store = KeyringTipAnchorStore::shared(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        );
        let outbox =
            stellar_agent_core::audit_log::AuditOutbox::for_log(&profile.audit_log_path, store);
        for id in ["one", "two"] {
            outbox
                .append(
                    &stellar_agent_core::audit_log::AuditEntry::new_approval_attested(
                        "PaymentSimulated",
                        "stellar_pay_commit",
                        None,
                        "AAAAAAAAAAAAAAAAAAAAAA",
                        "cli",
                        id,
                    ),
                )
                .unwrap();
        }
        let args = saved_profile_args(storage_sandbox.path(), name, &profile);
        assert_eq!(verify_to_result(&args).unwrap().outbox_pending, Some(2));
        let bytes = std::fs::read_to_string(outbox.path()).unwrap();
        std::fs::write(
            outbox.path(),
            bytes.split_inclusive('\n').skip(1).collect::<String>(),
        )
        .unwrap();
        let error = verify_to_result(&args).unwrap_err();
        assert!(
            matches!(error, VerifyFailure::Wallet(ref e) if e.code() == "audit.outbox_rows_missing" && e.message().starts_with("audit.outbox_rows_missing")),
            "{error:?}"
        );
    }

    /// A held outbox lock fails the profile's verification with
    /// `audit.outbox_busy` once the lock wait runs out.
    #[test]
    #[serial]
    fn verify_reports_a_held_outbox_lock_as_outbox_busy() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let name = "verify-outbox-busy";
        let profile = keyed_unanchored_profile(name, dir.path(), 0);
        let lock_path = dir.path().join("audit.jsonl.outbox.lock");
        let held =
            stellar_agent_core::audit_log::test_helpers::hold_audit_lock(&lock_path).unwrap();
        let error = verify_profile_log(&profile, name).unwrap_err();
        drop(held);
        assert!(
            matches!(error, VerifyFailure::Raw { code: "audit.outbox_busy", ref message }
                if message.starts_with("audit.outbox_busy")),
            "{error:?}"
        );
    }

    /// An outbox file that cannot be opened fails the profile's verification with
    /// `audit.io_error`, the code of a file the verifier cannot read. The
    /// refusal is made here, because a file mode stops no privileged user.
    #[test]
    fn verify_reports_an_unreadable_outbox_as_io_error() {
        let refusal = WriterError::Io(std::io::ErrorKind::PermissionDenied.into());
        let error = outbox_commitment_failure(&refusal, "verify-outbox-unreadable");
        assert!(
            matches!(error, VerifyFailure::Raw { code: "audit.io_error", ref message }
                if message.starts_with("audit.io_error: the audit outbox")),
            "{error:?}"
        );
    }

    /// A directory in the outbox's place fails the profile's verification as an
    /// unusable outbox, and not as a file the verifier cannot read.
    #[test]
    #[serial]
    fn verify_reports_a_directory_at_the_outbox_path_as_unusable() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let name = "verify-outbox-directory";
        let profile = keyed_unanchored_profile(name, dir.path(), 0);
        std::fs::create_dir(stellar_agent_core::audit_log::outbox_path(
            &profile.audit_log_path,
        ))
        .unwrap();
        let error = verify_profile_log(&profile, name).unwrap_err();
        assert!(
            matches!(error, VerifyFailure::Wallet(ref e)
                if e.to_string().contains("audit.outbox_unusable")
                    && e.to_string().contains("not a regular file")),
            "{error:?}"
        );
    }

    /// A commitment read the keyring refuses fails the profile's verification
    /// with the keyring's `auth.*` code.
    #[test]
    #[serial]
    fn verify_reports_a_refused_commitment_read_under_its_auth_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let name = "verify-commitment-refused";
        let profile = keyed_unanchored_profile(name, dir.path(), 0);
        let carrier =
            stellar_agent_core::audit_log::tip_anchor::AuditKeyringEntries::for_path_digest(
                &profile.audit_log_hash_chain_key_id,
                &stellar_agent_core::audit_log::log_path_sha256(&profile.audit_log_path),
            )
            .carrier_record;
        keyring_mock::inject_error(
            &carrier.service,
            &carrier.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                "credential store locked",
            ))),
        )
        .unwrap();
        let error = verify_profile_log(&profile, name).unwrap_err();
        assert!(
            matches!(error, VerifyFailure::Wallet(ref e) if e.code() == "auth.keyring_platform_error"),
            "{error:?}"
        );
    }

    /// An anchor read the keyring refuses fails the profile's verification
    /// with the keyring's `auth.*` code.
    #[test]
    #[serial]
    fn verify_reports_a_refused_anchor_read_under_its_auth_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let name = "verify-anchor-refused";
        let profile = keyed_unanchored_profile(name, dir.path(), 1);
        let anchor = KeyringTipAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        )
        .anchor_entry_ref()
        .clone();
        keyring_mock::inject_error(
            &anchor.service,
            &anchor.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                "credential store locked",
            ))),
        )
        .unwrap();
        let Err(VerifyFailure::Wallet(error)) = verify_profile_log(&profile, name) else {
            panic!("a refused anchor read fails the verification");
        };
        assert_eq!(error.code(), "auth.keyring_platform_error", "{error}");
    }

    #[test]
    fn verify_without_a_profile_checks_no_commitment() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        make_writer_and_entries(path.clone(), 1, None);
        queue_consent(&path, "lost");
        std::fs::remove_file(stellar_agent_core::audit_log::outbox_path(&path)).unwrap();
        let result = verify_to_result(&VerifyArgs {
            log_path: Some(path),
            profile: None,
            output: OutputFormat::DEFAULT,
        })
        .unwrap();
        assert_eq!(result.entries_verified, 1);
        assert_eq!(result.outbox_pending, Some(0));
    }

    /// The refusal event for an absent profile names the failure class under
    /// the verb's log target and never the requested profile name. The loader
    /// receives the requested name, not the default one.
    #[test]
    #[serial]
    fn absent_profile_refusal_log_omits_the_requested_name() {
        use crate::common::refusal_log_fixture::{
            ABSENT_PROFILE_MARKER, assert_refusal_omits_requested_profile,
            capture_absent_profile_refusal, write_malformed_default_profile,
        };
        let (code, logs) = capture_absent_profile_refusal(|home| {
            write_malformed_default_profile(home);
            let args = VerifyArgs {
                log_path: Some(home.join("audit.jsonl")),
                profile: Some(ABSENT_PROFILE_MARKER.to_owned()),
                output: OutputFormat::DEFAULT,
            };
            async move { run(&args).await }
        });
        assert_refusal_omits_requested_profile(
            code,
            &logs,
            "stellar_agent::commands::audit::verify: profile access refused for audit verify",
        );
    }

    /// `audit verify --profile` reports carrier refusals under their own
    /// documented `audit.*` envelope codes, never `internal.*`.
    #[test]
    #[serial]
    fn verify_reports_carrier_refusals_under_their_own_audit_codes() {
        use stellar_agent_core::audit_log::TipAnchorStore as _;

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();

        // 1. Upgraded keyed log with a tip anchor and no carrier record -> `audit.carriers_unbound`.
        let unbound_name = "verify-carriers-unbound";
        let mut unbound = Profile::builder_testnet(unbound_name, "acct", "n-svc", "n-acct").build();
        unbound.audit_log_path = dir.path().join("unbound.jsonl");
        let coord = unbound.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .unwrap();
        let key = load_audit_hmac_key(&unbound, unbound_name).unwrap();
        make_writer_and_entries(unbound.audit_log_path.clone(), 1, Some(&key));
        let tip = verify_log(&unbound.audit_log_path, Some(&key))
            .unwrap()
            .active_tip
            .unwrap();
        let unbound_store = KeyringTipAnchorStore::new(&coord, &unbound.audit_log_path);
        unbound_store
            .store_anchor(&TipAnchor::new(
                tip.entry_count,
                tip.tip_hash,
                tip.end_offset,
            ))
            .unwrap();
        let missing = dir.path().join("unbound.jsonl.outbox.lock");
        assert!(!missing.exists());
        let error = verify_profile_log(&unbound, unbound_name).unwrap_err();
        assert!(!missing.exists());
        assert!(
            matches!(
                error,
                VerifyFailure::Wallet(ref e)
                    if e.code() == "audit.carriers_unbound"
                        && e.message().starts_with("audit.carriers_unbound:")
            ),
            "{error:?}"
        );

        // 2. Replaced outbox carrier lock file -> `audit.carrier_replaced`.
        let replaced_name = "verify-carrier-replaced";
        let replaced = keyed_unanchored_profile(replaced_name, dir.path(), 0);
        let outbox_lock = dir.path().join("audit.jsonl.outbox.lock");
        let retired = dir.path().join("audit.jsonl.outbox.lock.moved");
        std::fs::rename(&outbox_lock, &retired).unwrap();
        let error = verify_profile_log(&replaced, replaced_name).unwrap_err();
        assert!(
            matches!(error, VerifyFailure::Wallet(ref e) if e.code() == "audit.carrier_replaced"),
            "{error:?}"
        );
        assert!(!outbox_lock.exists());
        std::fs::write(&outbox_lock, b"").unwrap();
        let error = verify_profile_log(&replaced, replaced_name).unwrap_err();
        assert!(
            matches!(
                error,
                VerifyFailure::Wallet(ref e)
                    if e.code() == "audit.carrier_replaced"
                        && e.message().starts_with("audit.carrier_replaced:")
            ),
            "{error:?}"
        );
    }
}
