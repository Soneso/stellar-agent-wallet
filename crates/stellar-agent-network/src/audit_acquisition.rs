//! Acquires a profile's audit writer and appends rows that must not fail
//! silently.
//!
//! A signing or submitting caller takes the keyed writer here, so that each
//! surface refuses with the same codes and log lines. The log lines name the
//! profile and the wire code, never a path or a keyring coordinate.
//!
//! [`require_keyed`], [`write_strict`] and [`write_anchored_strict`] refuse
//! without a keyed writer. [`for_origin`] (for a synthesized profile),
//! [`best_effort`] and [`open_unregistered`] can continue without one. They
//! still refuse a changed audit binding, because such a profile names another
//! log or key than the one its earlier rows are in.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use stellar_agent_core::audit_log::{
    AuditEntry, AuditWriter, AuditWriterRegistry, BindingCheck, KeyedAuditAccess, WriterError,
    audit_writer_refusal,
};
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_core::profile::loader::ProfileOrigin;
use stellar_agent_core::profile::schema::Profile;

// The caller decides whether to refuse. A status lookup can still answer.
const BINDING_CHANGED_WARNING: &str = "value audit: audit binding changed; writer not acquired";
const KEY_UNAVAILABLE_WARNING: &str =
    "value audit: audit chain key unavailable; writer not acquired";
const WRITER_UNAVAILABLE_WARNING: &str =
    "value audit: audit writer unavailable; writer not acquired";

/// Why a keyed audit writer could not be acquired.
#[derive(Debug)]
pub enum KeyedAcquireError {
    /// [`crate::keyring::keyed_audit_access`] failed for a reason other than a
    /// changed binding: the key or the binding could not be read, the binding
    /// could not be recorded, or the key is refused as the owner key.
    KeyUnavailable(WalletError),
    /// The profile names another log path or key than its recorded audit
    /// binding.
    BindingChanged(WalletError),
    /// The registry, an open outside it, or the outbox drain lock refused.
    Writer(WriterError),
}

impl KeyedAcquireError {
    /// Maps the failure to the error a caller returns. A held lock is logged
    /// at debug level because callers return or log the refusal. A status
    /// lookup drops it when no receipt is owed.
    ///
    /// A [`Self::KeyUnavailable`] becomes
    /// [`ValidationError::AuditChainKeyUnavailable`]; only the log line keeps
    /// the code of its cause.
    #[must_use]
    pub fn into_wallet_error(self, profile_name: &str) -> WalletError {
        match self {
            Self::BindingChanged(e) => {
                tracing::warn!(
                    profile = %profile_name,
                    code = %e.code(),
                    "{BINDING_CHANGED_WARNING}"
                );
                e
            }
            Self::KeyUnavailable(e) => {
                tracing::warn!(
                    profile = %profile_name,
                    code = %e.code(),
                    "{KEY_UNAVAILABLE_WARNING}"
                );
                audit_chain_key_unavailable(profile_name)
            }
            Self::Writer(e) => audit_writer_acquisition_error(profile_name, &e),
        }
    }
}

/// Why [`open_unregistered`] returned no writer. The caller logs and maps it.
#[derive(Debug)]
pub enum AuditWriterOpenError {
    /// The profile's audit binding changed.
    Access(WalletError),
    /// The log could not be opened with the selected access.
    Writer(WriterError),
}

impl fmt::Display for AuditWriterOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Access(error) => error.fmt(f),
            Self::Writer(error) => error.fmt(f),
        }
    }
}

/// Loads the audit chain-root key with the profile's tip anchor, after the
/// binding check `binding`.
///
/// A caller that refuses converts the error with
/// [`KeyedAcquireError::into_wallet_error`], which also logs it.
///
/// # Errors
///
/// - [`KeyedAcquireError::BindingChanged`] when the profile differs from its
///   recorded audit binding.
/// - [`KeyedAcquireError::KeyUnavailable`] for each other failure.
pub fn keyed_access(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
) -> Result<KeyedAuditAccess, KeyedAcquireError> {
    crate::keyring::keyed_audit_access(profile, profile_name, binding).map_err(|e| {
        if is_binding_refusal(&e) {
            KeyedAcquireError::BindingChanged(e)
        } else {
            KeyedAcquireError::KeyUnavailable(e)
        }
    })
}

/// Returns the registry's keyed writer for `profile_name`, opened when needed.
///
/// Each call reconciles the tip anchor and drains the audit outbox. Production
/// code reaches [`AuditWriterRegistry::get_or_open_keyed`] only through this
/// function.
///
/// # Errors
///
/// [`KeyedAcquireError::Writer`] when the registry refuses the open, the anchor
/// check or the outbox drain.
pub fn open_keyed(
    profile: &Profile,
    profile_name: &str,
    access: KeyedAuditAccess,
) -> Result<Arc<Mutex<AuditWriter>>, KeyedAcquireError> {
    AuditWriterRegistry::get_or_open_keyed(profile_name, &profile.audit_log_path, access)
        .map_err(KeyedAcquireError::Writer)
}

/// Opens a keyed writer outside [`AuditWriterRegistry`], so that dropping the
/// handle releases the log.
///
/// It shares the signature of [`open_keyed`] so that a caller can select
/// either. The open reconciles the tip anchor and drains the audit outbox.
///
/// # Errors
///
/// [`KeyedAcquireError::Writer`] when [`AuditWriter::open`] refuses.
pub fn open_keyed_unregistered(
    profile: &Profile,
    _profile_name: &str,
    access: KeyedAuditAccess,
) -> Result<Arc<Mutex<AuditWriter>>, KeyedAcquireError> {
    AuditWriter::open(profile.audit_log_path.clone(), Some(access))
        .map(|writer| Arc::new(Mutex::new(writer)))
        .map_err(KeyedAcquireError::Writer)
}

/// Loads the keyed access and returns the registry's writer, keeping the
/// failure typed.
///
/// A persisted profile passes [`BindingCheck::Enforce`], which records an
/// absent binding. A synthesized profile passes [`BindingCheck::CheckOnly`].
///
/// # Errors
///
/// The errors of [`keyed_access`] and [`open_keyed`].
pub fn acquire_keyed(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
) -> Result<Arc<Mutex<AuditWriter>>, KeyedAcquireError> {
    let access = keyed_access(profile, profile_name, binding)?;
    open_keyed(profile, profile_name, access)
}

/// Requires the profile's keyed writer. Call it before signing or submitting,
/// so that no effect starts without a working audit log.
///
/// # Errors
///
/// - [`ValidationError::AuditChainKeyUnavailable`] when the key or the binding
///   cannot be used. `profile init` creates the key, and `stellar-agent profile
///   rotate-audit-key <profile>` creates a missing key for an untagged log.
/// - [`ValidationError::AuditLogBindingChanged`] when the profile names another
///   log path or key than its recorded binding.
/// - The mapping of [`audit_writer_refusal`] when the key loaded but the log
///   refuses. Rotating the key fixes none of these refusals. Several share the
///   code `audit.chain_key_unavailable`; the message then names the condition.
pub fn require_keyed(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
) -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
    acquire_keyed(profile, profile_name, binding).map_err(|e| e.into_wallet_error(profile_name))
}

/// Acquires the keyed writer as strictly as `origin` demands.
///
/// A [`ProfileOrigin::Persisted`] profile must have one. A
/// [`ProfileOrigin::Synthesized`] profile gets `Ok(None)` and a logged warning
/// when the key or the writer is unavailable.
///
/// # Errors
///
/// The errors of [`require_keyed`] for a persisted profile, and
/// [`ValidationError::AuditLogBindingChanged`] for a synthesized one.
pub fn for_origin(
    profile: &Profile,
    profile_name: &str,
    origin: ProfileOrigin,
) -> Result<Option<Arc<Mutex<AuditWriter>>>, WalletError> {
    match origin {
        ProfileOrigin::Persisted => {
            require_keyed(profile, profile_name, BindingCheck::Enforce).map(Some)
        }
        ProfileOrigin::Synthesized => try_keyed(profile, profile_name, origin),
    }
}

/// Acquires the keyed writer, or an unkeyed registry writer when it is
/// unavailable.
///
/// The unkeyed open refuses a log that already shows keying, so this fallback
/// adds no unprotected row to a keyed log.
///
/// # Errors
///
/// - [`ValidationError::AuditLogBindingChanged`] for a changed binding, which
///   does not fall back.
/// - The mapping of [`audit_writer_refusal`] when the unkeyed open fails.
pub fn best_effort(
    profile: &Profile,
    profile_name: &str,
    origin: ProfileOrigin,
) -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
    if let Some(writer) = try_keyed(profile, profile_name, origin)? {
        return Ok(writer);
    }
    tracing::warn!(
        profile = %profile_name,
        code = "audit.chain_key_unavailable",
        "value audit: keyed acquisition unavailable; opening unkeyed audit writer"
    );
    AuditWriterRegistry::get_or_open_unkeyed(profile_name, &profile.audit_log_path)
        .map_err(|e| audit_writer_acquisition_error(profile_name, &e))
}

/// Opens a writer outside [`AuditWriterRegistry`], keyed when the key is
/// available.
///
/// Without a key the open succeeds only for a log that shows no keying. This
/// function does not log a refusal; the caller does.
///
/// # Errors
///
/// - [`AuditWriterOpenError::Access`] for a changed binding.
/// - [`AuditWriterOpenError::Writer`] when [`AuditWriter::open`] fails.
pub fn open_unregistered(
    profile: &Profile,
    profile_name: &str,
    origin: ProfileOrigin,
) -> Result<AuditWriter, AuditWriterOpenError> {
    let access = match keyed_access(profile, profile_name, origin.binding_check()) {
        Ok(access) => Some(access),
        Err(KeyedAcquireError::BindingChanged(error)) => {
            return Err(AuditWriterOpenError::Access(error));
        }
        Err(_) => None,
    };
    AuditWriter::open(profile.audit_log_path.clone(), access).map_err(AuditWriterOpenError::Writer)
}

/// Appends `entry`, and logs and maps a failure.
///
/// A failed append can still have reached the file.
///
/// # Errors
///
/// The mapping of [`audit_writer_refusal`] when [`AuditWriter::write_entry`]
/// fails.
pub fn append_strict(
    writer: &mut AuditWriter,
    profile_name: &str,
    entry: AuditEntry,
) -> Result<(), WalletError> {
    writer.write_entry(entry).map_err(|e| {
        let refusal = audit_writer_refusal(profile_name, &e);
        tracing::warn!(
            profile = %profile_name,
            code = refusal_log_code(&refusal),
            "value audit: audit append failed; refusing"
        );
        refusal
    })
}

/// Acquires the keyed writer and appends `entry`. The caller withholds the
/// credential or authorization that the row describes until this returns `Ok`.
///
/// # Errors
///
/// The errors of [`require_keyed`] and [`append_strict`], and
/// [`ValidationError::AuditWriterOpenFailed`] for a poisoned writer mutex.
pub fn write_strict(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
    entry: AuditEntry,
) -> Result<(), WalletError> {
    let writer = require_keyed(profile, profile_name, binding)?;
    write_strict_locked(&writer, profile_name, entry)
}

/// Appends `entry` and refuses unless the tip anchor covers it.
///
/// The check before the append withholds the row while the anchor is behind.
/// The check after it can fail with [`WriterError::TipAnchorStore`], which
/// leaves a durable row that no anchor covers. `after_unanchored_row` runs only
/// then, under the same writer guard, so that its row follows before another
/// caller's. It gives its row the `request_id` of `entry`, which pairs the two.
/// Its failure is the callback's own to handle, and this function still
/// refuses.
///
/// # Errors
///
/// - The errors of [`require_keyed`] and [`append_strict`].
/// - [`ValidationError::AuditWriterOpenFailed`] for a poisoned writer mutex.
/// - The mapping of [`audit_writer_refusal`] when a tip-anchor check fails.
pub fn write_anchored_strict(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
    entry: AuditEntry,
    after_unanchored_row: impl FnOnce(&mut AuditWriter),
) -> Result<(), WalletError> {
    let writer = require_keyed(profile, profile_name, binding)?;
    let mut guard = lock_writer_strict(&writer, profile_name)?;
    guard.require_anchor_current().map_err(|e| {
        let refusal = audit_writer_refusal(profile_name, &e);
        tracing::warn!(
            profile = %profile_name,
            code = refusal_log_code(&refusal),
            "value audit: tip anchor behind; refusing"
        );
        refusal
    })?;
    append_strict(&mut guard, profile_name, entry)?;
    guard.require_anchor_current().map_err(|e| {
        let refusal = audit_writer_refusal(profile_name, &e);
        tracing::warn!(
            profile = %profile_name,
            code = refusal_log_code(&refusal),
            "value audit: audit row is not anchored; refusing"
        );
        if matches!(e, WriterError::TipAnchorStore(_)) {
            after_unanchored_row(&mut guard);
        }
        refusal
    })
}

#[must_use]
fn is_binding_refusal(e: &WalletError) -> bool {
    matches!(
        e,
        WalletError::Validation(ValidationError::AuditLogBindingChanged { .. })
    )
}

/// The refusal for a writer that cannot be locked or opened.
#[must_use]
pub fn writer_open_failed(profile_name: &str) -> WalletError {
    WalletError::Validation(ValidationError::AuditWriterOpenFailed {
        profile: profile_name.to_owned(),
    })
}

/// Returns `Ok(None)` and logs a warning for a failure other than a changed
/// binding.
fn try_keyed(
    profile: &Profile,
    profile_name: &str,
    origin: ProfileOrigin,
) -> Result<Option<Arc<Mutex<AuditWriter>>>, WalletError> {
    match acquire_keyed(profile, profile_name, origin.binding_check()) {
        Ok(writer) => Ok(Some(writer)),
        Err(KeyedAcquireError::BindingChanged(e)) => {
            tracing::warn!(
                profile = %profile_name,
                code = %e.code(),
                "{BINDING_CHANGED_WARNING}"
            );
            Err(e)
        }
        Err(KeyedAcquireError::KeyUnavailable(e)) => {
            tracing::warn!(
                profile = %profile_name,
                code = %e.code(),
                "{KEY_UNAVAILABLE_WARNING}"
            );
            Ok(None)
        }
        Err(KeyedAcquireError::Writer(e)) => {
            let refusal = audit_writer_refusal(profile_name, &e);
            tracing::warn!(
                profile = %profile_name,
                code = refusal_log_code(&refusal),
                "{WRITER_UNAVAILABLE_WARNING}"
            );
            Ok(None)
        }
    }
}

fn lock_writer_strict<'a>(
    writer: &'a Arc<Mutex<AuditWriter>>,
    profile_name: &str,
) -> Result<MutexGuard<'a, AuditWriter>, WalletError> {
    writer.lock().map_err(|_| {
        let refusal = writer_open_failed(profile_name);
        tracing::warn!(
            profile = %profile_name,
            code = refusal.code(),
            "value audit: audit writer mutex poisoned; refusing"
        );
        refusal
    })
}

fn write_strict_locked(
    writer: &Arc<Mutex<AuditWriter>>,
    profile_name: &str,
    entry: AuditEntry,
) -> Result<(), WalletError> {
    let mut guard = lock_writer_strict(writer, profile_name)?;
    append_strict(&mut guard, profile_name, entry)
}

/// The code a log line names for `refusal`.
///
/// [`ValidationError::AuditLogUnusable`] carries its `audit.*` sub-code before
/// the first `:` of its detail. The rest of the detail stays out of the log.
fn refusal_log_code(refusal: &WalletError) -> &str {
    if matches!(
        refusal,
        WalletError::Validation(ValidationError::AuditWriterLocked { .. })
    ) {
        return stellar_agent_core::audit_log::AUDIT_WRITER_LOCKED;
    }
    if let WalletError::Validation(ValidationError::AuditLogUnusable { detail, .. }) = refusal
        && let Some((sub_code, _)) = detail.split_once(':')
        && sub_code.starts_with("audit.")
    {
        return sub_code;
    }
    refusal.code()
}

fn audit_writer_acquisition_error(profile_name: &str, e: &WriterError) -> WalletError {
    let refusal = audit_writer_refusal(profile_name, e);
    let code = refusal_log_code(&refusal);
    if matches!(e, WriterError::FileLocked) {
        tracing::debug!(profile = %profile_name, code, "value audit: audit writer locked");
    } else {
        tracing::warn!(profile = %profile_name, code, "{WRITER_UNAVAILABLE_WARNING}");
    }
    refusal
}

fn audit_chain_key_unavailable(profile_name: &str) -> WalletError {
    WalletError::Validation(ValidationError::AuditChainKeyUnavailable {
        profile: profile_name.to_owned(),
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only"
)]
mod tests {
    use std::io::BufRead as _;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serial_test::serial;
    use stellar_agent_core::audit_log::{
        AuditBinding, AuditEntry, AuditOutbox, Carrier, PolicyDecision, TipAnchorStore,
        TipAnchorStoreError, VerifyError, tip_anchor_account,
    };
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_test_support::{
        StellarAgentHomeGuard, keyring_mock, log_capture::with_captured_logs, sandbox::StateSandbox,
    };

    use super::*;
    use crate::keyring::{
        KeyringAuditBindingStore, KeyringTipAnchorStore, keyed_audit_access, load_hmac_key_32,
        rotate_keyring_secret_32,
    };
    use stellar_agent_core::audit_log::AUDIT_RECOVERY_GUIDE;

    fn sample_row(request_id: &str) -> AuditEntry {
        AuditEntry::new_value_action_submitted(
            "stellar_pay",
            "stellar:testnet",
            Vec::new(),
            "abcd1234…wxyz5678",
            7,
            PolicyDecision::Allow,
            None,
            None,
            None,
            request_id,
            None,
        )
    }

    fn keyed_profile(name: &str, dir: &Path) -> Profile {
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.join("audit.jsonl");
        let coord = &profile.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("seed audit key");
        profile
    }

    fn bound_then_repointed(name: &str, dir: &Path) -> Profile {
        let mut profile = keyed_profile(name, dir);
        KeyringAuditBindingStore::for_profile(name)
            .store(&AuditBinding::for_profile(&profile))
            .expect("record binding");
        profile.audit_log_path = dir.join("repointed").join("audit.jsonl");
        profile
    }

    fn line_count(path: &Path) -> usize {
        if !path.exists() {
            return 0;
        }
        let file = std::fs::File::open(path).expect("open log");
        std::io::BufReader::new(file).lines().count()
    }

    fn read_rows(path: &Path) -> Vec<serde_json::Value> {
        let file = std::fs::File::open(path).expect("audit.jsonl exists");
        std::io::BufReader::new(file)
            .lines()
            .map(|l| serde_json::from_str(&l.expect("line")).expect("valid JSON row"))
            .collect()
    }

    fn seed_unanchored_log(profile: &Profile, key: Option<zeroize::Zeroizing<[u8; 32]>>) {
        stellar_agent_core::audit_log::test_helpers::enroll_carriers(
            &profile.audit_log_path,
            &KeyringTipAnchorStore::new(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            ),
        )
        .unwrap();
        let path = profile.audit_log_path.clone();
        let mut writer = match key {
            Some(key) => AuditWriter::open_keyed_unanchored_for_test(path, key),
            None => AuditWriter::open(path, None),
        }
        .expect("open unanchored writer");
        writer
            .write_entry(sample_row("req-pre-anchor"))
            .expect("append");
    }

    // ── Refusal table and writer error wording ──────────────────────────────

    #[test]
    fn the_pre_flight_names_the_condition_it_refused_on() {
        let cases: Vec<(WriterError, &str, &str)> = vec![
            (
                WriterError::FileLocked,
                "audit.chain_key_unavailable",
                "audit.writer_locked",
            ),
            (
                WriterError::OutboxBusy,
                "audit.chain_key_unavailable",
                "audit.outbox_busy",
            ),
            (
                WriterError::OutboxUnusable {
                    line: 2,
                    column: 1,
                    reason: "invalid JSON",
                },
                "audit.chain_key_unavailable",
                "audit.outbox_unusable",
            ),
            (
                WriterError::CarrierReplaced {
                    carrier: Carrier::Outbox,
                },
                "audit.chain_key_unavailable",
                "audit.carrier_replaced",
            ),
            (
                WriterError::CarrierGenerationChanged {
                    held: 1,
                    current: 2,
                },
                "audit.chain_key_unavailable",
                "audit.carrier_replaced",
            ),
            (
                WriterError::RetainedHistoryUnverified(VerifyError::HmacMismatch {
                    file: "audit.jsonl.pruned".to_owned(),
                }),
                "audit.chain_key_unavailable",
                "audit.history_unverified",
            ),
            (
                WriterError::RetiredOutboxChanged { generation: 1 },
                "audit.chain_key_unavailable",
                "audit.outbox_rows_missing",
            ),
            (
                WriterError::CarriersUnbound,
                "audit.chain_key_unavailable",
                "audit.carriers_unbound",
            ),
            (
                WriterError::CarrierIdentityUnavailable,
                "audit.chain_key_unavailable",
                "audit.carrier_identity_unavailable",
            ),
            (
                WriterError::CarriersBusy,
                "audit.chain_key_unavailable",
                "audit.carriers_busy",
            ),
            (
                WriterError::CarrierBindingIncomplete,
                "audit.chain_key_unavailable",
                "audit.carrier_binding_incomplete",
            ),
            (
                WriterError::OutboxRowsMissing {
                    recorded: 2,
                    found: 1,
                },
                "audit.chain_key_unavailable",
                "audit.outbox_rows_missing",
            ),
            (
                WriterError::RotationBridgeUnusable {
                    archive_name: "audit.jsonl.20260913T120000000".to_owned(),
                    reason: "the archive does not end with a rotation handoff entry",
                },
                "audit.chain_key_unavailable",
                "audit.rotation_bridge_unusable",
            ),
            (
                WriterError::ChainBrokenAtOpen { entry_idx: 7 },
                "audit.chain_key_unavailable",
                "audit.chain_broken",
            ),
            (
                WriterError::TipAnchorStore(TipAnchorStoreError::new("anchor value is unusable")),
                "audit.chain_key_unavailable",
                "audit.tip_anchor_unavailable",
            ),
            (
                WriterError::TipAnchorMismatch {
                    expected_count: 3,
                    expected_offset: 900,
                    actual_len: 600,
                    reason: "file is shorter than the anchor",
                },
                "audit.tip_anchor_mismatch",
                "audit reanchor",
            ),
            (
                WriterError::TipAnchorMismatch {
                    expected_count: 3,
                    expected_offset: 900,
                    actual_len: 900,
                    reason: "the log at the path was replaced underneath the writer",
                },
                "audit.tip_anchor_mismatch",
                "audit reanchor",
            ),
        ];

        for (error, expected_code, expected_in_message) in cases {
            let label = format!("{error:?}");
            let mapped = KeyedAcquireError::Writer(error).into_wallet_error("default");
            assert_eq!(
                mapped.code(),
                expected_code,
                "wire code for {label}: {}",
                mapped.message()
            );
            assert!(
                mapped.message().contains(expected_in_message),
                "the refusal for {label} must name {expected_in_message}: {}",
                mapped.message()
            );
            assert!(
                !mapped.message().contains("rotate-audit-key"),
                "none of these is fixed by rotating the audit key: {}",
                mapped.message()
            );
        }

        let shorter = KeyedAcquireError::Writer(WriterError::TipAnchorMismatch {
            expected_count: 3,
            expected_offset: 900,
            actual_len: 600,
            reason: "file is shorter than the anchor",
        })
        .into_wallet_error("default");
        let replaced = KeyedAcquireError::Writer(WriterError::TipAnchorMismatch {
            expected_count: 3,
            expected_offset: 900,
            actual_len: 900,
            reason: "the log at the path was replaced underneath the writer",
        })
        .into_wallet_error("default");
        assert_ne!(
            shorter.message(),
            replaced.message(),
            "the reason must survive into the envelope, not only the server log"
        );
    }

    #[test]
    fn writer_locked_refusal_names_the_holder_and_recovery_without_a_path() {
        let mapped =
            KeyedAcquireError::Writer(WriterError::FileLocked).into_wallet_error("default");
        assert_eq!(mapped.code(), "audit.chain_key_unavailable");
        let WalletError::Validation(ValidationError::AuditWriterLocked { profile }) = &mapped
        else {
            panic!("expected a held writer: {mapped:?}");
        };
        assert_eq!(profile, "default");
        let text = mapped.message();
        for phrase in [
            "audit.writer_locked",
            "stellar-agent-mcp",
            "log is not damaged",
            "retry the command",
            "restart the server",
        ] {
            assert!(text.contains(phrase), "{text}");
        }
        assert!(!text.contains(AUDIT_RECOVERY_GUIDE), "{text}");
    }

    #[test]
    fn a_registration_conflict_keeps_its_own_wording() {
        let mapped = KeyedAcquireError::Writer(WriterError::HmacKeyMismatch {
            profile_name: "default".to_owned(),
        })
        .into_wallet_error("default");
        assert_eq!(mapped.code(), "audit.chain_key_unavailable");
        assert!(
            mapped
                .message()
                .contains("conflicting audit-log path or key registration"),
            "message: {}",
            mapped.message()
        );
    }

    #[test]
    #[serial]
    fn value_audit_keeps_chain_key_unavailable_with_carrier_code_head() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();

        let name = "value-audit-unbound";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("unbound.jsonl");
        let coord = profile.audit_log_hash_chain_key_id.clone();
        rotate_keyring_secret_32(&coord.service, &coord.account).unwrap();
        let key = load_hmac_key_32(&coord).unwrap();
        {
            let mut writer =
                AuditWriter::open_keyed_unanchored_for_test(profile.audit_log_path.clone(), key)
                    .unwrap();
            writer
                .write_entry(AuditEntry::new_profile_halted(
                    "fixture",
                    "2026-01-01T00:00:00Z",
                    None,
                    "req-unbound",
                ))
                .unwrap();
        }
        std::fs::write(
            stellar_agent_core::audit_log::outbox_path(&profile.audit_log_path),
            b"",
        )
        .unwrap();
        let error = require_keyed(&profile, name, BindingCheck::Enforce).unwrap_err();
        assert_eq!(error.code(), "audit.chain_key_unavailable", "{error}");
        assert!(
            error
                .message()
                .contains("cannot be audited: audit.carriers_unbound:"),
            "{error}"
        );
    }

    // ── Keyed path and KeyUnavailable payload ───────────────────────────────

    #[test]
    #[serial]
    fn keyed_path_writes_tagged_row_and_caches_handle() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile = Profile::builder_testnet("e2e-emit", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir
            .path()
            .join("non-default-dir")
            .join("custom-audit.jsonl");

        let coord = &profile.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("seed audit key");

        write_strict(
            &profile,
            "e2e-emit",
            BindingCheck::Enforce,
            sample_row("req-e2e-1"),
        )
        .expect("strict append");

        let rows = read_rows(&profile.audit_log_path);
        assert_eq!(
            rows.len(),
            2,
            "the open's boundary row and one row written through the owner"
        );
        assert_eq!(rows[0]["kind"], "audit_entry_tags_started");
        assert_eq!(rows[1]["kind"], "value_action_submitted", "row kind");
        assert_eq!(rows[1]["tool"], "stellar_pay", "outer tool identity");
        assert!(
            rows[1]["entry_tag"]
                .as_str()
                .is_some_and(|tag| !tag.is_empty()),
            "keyed row must carry an HMAC entry tag: {}",
            rows[1]
        );

        let first =
            acquire_keyed(&profile, "e2e-emit", BindingCheck::Enforce).expect("first acquire");
        {
            let guard = first.lock().expect("lock writer");
            assert_eq!(guard.path(), profile.audit_log_path.as_path());
        }
        let second =
            acquire_keyed(&profile, "e2e-emit", BindingCheck::Enforce).expect("second acquire");
        assert!(
            Arc::ptr_eq(&first, &second),
            "second acquire_keyed must return the same cached handle"
        );
    }

    #[test]
    #[serial]
    fn key_unavailable_preserves_access_error_source() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile =
            Profile::builder_testnet("key-unavailable-source", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");

        let direct_code =
            keyed_audit_access(&profile, "key-unavailable-source", BindingCheck::Enforce)
                .expect_err("unminted key refuses")
                .code();
        let acquired = acquire_keyed(&profile, "key-unavailable-source", BindingCheck::Enforce)
            .expect_err("acquire_keyed refuses");
        let KeyedAcquireError::KeyUnavailable(ref carried) = acquired else {
            panic!("expected KeyUnavailable, got {acquired:?}");
        };
        assert_eq!(carried.code(), direct_code);

        let mapped = acquired.into_wallet_error("key-unavailable-source");
        assert_eq!(mapped.code(), "audit.chain_key_unavailable");
    }

    // ── Persisted fails closed ──────────────────────────────────────────────

    #[test]
    #[serial]
    fn require_keyed_refuses_when_key_unminted() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile =
            Profile::builder_testnet("require-unminted", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");

        let err = require_keyed(&profile, "require-unminted", BindingCheck::Enforce)
            .expect_err("unminted audit key must refuse");
        assert_eq!(
            err.code(),
            "audit.chain_key_unavailable",
            "must carry the typed audit wire code, got {err:?}"
        );
    }

    #[test]
    #[serial]
    fn require_keyed_returns_writer_when_key_seeded() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = keyed_profile("require-seeded", dir.path());

        let writer = require_keyed(&profile, "require-seeded", BindingCheck::Enforce)
            .expect("seeded key must open");
        writer
            .lock()
            .unwrap()
            .write_entry(sample_row("req-require-1"))
            .unwrap();

        let rows = read_rows(&profile.audit_log_path);
        assert_eq!(
            rows.len(),
            2,
            "the writer returned by require_keyed must write through"
        );
        assert_eq!(rows[0]["kind"], "audit_entry_tags_started");
        assert_eq!(rows[1]["request_id"], "req-require-1");
    }

    #[test]
    #[serial]
    fn for_origin_persisted_refuses_when_key_unminted() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile =
            Profile::builder_testnet("origin-persisted-unminted", "acct", "n-svc", "n-acct")
                .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");

        let err = for_origin(
            &profile,
            "origin-persisted-unminted",
            ProfileOrigin::Persisted,
        )
        .expect_err("a persisted profile with an unminted audit key must refuse");
        assert_eq!(
            err.code(),
            "audit.chain_key_unavailable",
            "must carry the typed audit wire code, got {err:?}"
        );
    }

    // ── Synthesized exception ───────────────────────────────────────────────

    #[test]
    #[serial]
    fn for_origin_synthesized_stays_fail_open_when_key_unminted() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile =
            Profile::builder_testnet("origin-synth-unminted", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");

        let result = for_origin(
            &profile,
            "origin-synth-unminted",
            ProfileOrigin::Synthesized,
        )
        .expect("a synthesized profile without an acquirable audit key returns Ok(None)");
        assert!(
            result.is_none(),
            "with no audit key acquirable, the synthesized-origin path returns Ok(None)"
        );
    }

    #[test]
    #[serial]
    fn for_origin_synthesized_returns_writer_when_key_seeded() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = keyed_profile("origin-synth-seeded", dir.path());

        let writer = for_origin(&profile, "origin-synth-seeded", ProfileOrigin::Synthesized)
            .expect("must not error")
            .expect("a seeded key must yield a writer even on the synthesized path");
        writer
            .lock()
            .unwrap()
            .write_entry(sample_row("req-origin-synth-1"))
            .unwrap();

        let rows = read_rows(&profile.audit_log_path);
        assert_eq!(
            rows.len(),
            2,
            "the writer returned on the synthesized path must write through"
        );
        assert_eq!(rows[0]["kind"], "audit_entry_tags_started");
        assert_eq!(rows[1]["request_id"], "req-origin-synth-1");
    }

    #[test]
    #[serial]
    fn a_synthesized_origin_records_no_binding() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = keyed_profile("binding-synthesized", dir.path());
        for_origin(&profile, "binding-synthesized", ProfileOrigin::Synthesized)
            .expect("warn-only pre-flight");
        assert!(
            KeyringAuditBindingStore::for_profile("binding-synthesized")
                .load_raw()
                .expect("read binding")
                .is_none(),
            "a synthesized origin records no binding"
        );
    }

    #[test]
    #[serial]
    fn a_synthesized_origin_refuses_a_changed_binding() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = bound_then_repointed("binding-synthesized-changed", dir.path());
        let logs = with_captured_logs(|| {
            let Err(err) = for_origin(
                &profile,
                "binding-synthesized-changed",
                ProfileOrigin::Synthesized,
            ) else {
                panic!("a changed binding refuses on a synthesized origin");
            };
            assert_eq!(err.code(), "audit.log_binding_changed", "{err}");
        });
        assert!(logs.contains(BINDING_CHANGED_WARNING), "{logs}");
        assert!(!dir.path().join("repointed").exists());
    }

    #[test]
    #[serial]
    fn for_origin_synthesized_tolerates_writer_locked_while_persisted_refuses() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "origin-writer-locked";
        let profile = keyed_profile(name, dir.path());
        let access = keyed_audit_access(&profile, name, BindingCheck::CheckOnly).unwrap();
        let _holder = AuditWriter::open(profile.audit_log_path.clone(), Some(access))
            .expect("hold sidecar lock");

        let synth = for_origin(&profile, name, ProfileOrigin::Synthesized)
            .expect("synthesized origin tolerates a locked writer");
        assert!(synth.is_none(), "locked writer yields Ok(None)");

        let persisted_err = for_origin(&profile, name, ProfileOrigin::Persisted)
            .expect_err("persisted origin refuses a locked writer");
        assert_eq!(persisted_err.code(), "audit.chain_key_unavailable");
        assert!(
            persisted_err.message().contains("audit.writer_locked"),
            "{persisted_err}"
        );
    }

    // ── Binding refusals and other access failures ──────────────────────────

    #[test]
    #[serial]
    fn the_pre_flight_passes_a_binding_refusal_through() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = bound_then_repointed("binding-preflight", dir.path());
        for binding in [BindingCheck::Enforce, BindingCheck::CheckOnly] {
            let err = require_keyed(&profile, "binding-preflight", binding)
                .expect_err("a changed binding refuses");
            assert_eq!(err.code(), "audit.log_binding_changed", "{err}");
        }
        assert!(!dir.path().join("repointed").exists());
    }

    #[test]
    #[serial]
    fn the_pre_flight_records_an_absent_binding() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = keyed_profile("binding-preflight-absent", dir.path());
        require_keyed(&profile, "binding-preflight-absent", BindingCheck::Enforce)
            .expect("an absent binding proceeds");
        assert_eq!(
            KeyringAuditBindingStore::for_profile("binding-preflight-absent")
                .load_raw()
                .expect("read binding"),
            Some(AuditBinding::for_profile(&profile).to_keyring_value()),
            "the pre-flight records an absent binding"
        );
    }

    #[test]
    #[serial]
    fn the_strict_helper_passes_a_binding_refusal_through() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = bound_then_repointed("binding-strict", dir.path());
        for binding in [BindingCheck::Enforce, BindingCheck::CheckOnly] {
            let err = write_strict(
                &profile,
                "binding-strict",
                binding,
                sample_row("req-binding"),
            )
            .expect_err("a changed binding refuses");
            assert_eq!(err.code(), "audit.log_binding_changed", "{err}");
        }
        assert!(!dir.path().join("repointed").exists());
    }

    #[test]
    #[serial]
    fn the_strict_helper_under_check_only_records_no_binding() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = keyed_profile("binding-strict-check-only", dir.path());
        write_strict(
            &profile,
            "binding-strict-check-only",
            BindingCheck::CheckOnly,
            sample_row("req-binding"),
        )
        .expect("an absent binding proceeds");
        assert!(
            KeyringAuditBindingStore::for_profile("binding-strict-check-only")
                .load_raw()
                .expect("read binding")
                .is_none(),
            "CheckOnly records no binding"
        );
        assert!(
            std::fs::read_to_string(&profile.audit_log_path)
                .expect("read log")
                .contains("value_action_submitted"),
            "the row is written"
        );
    }

    #[test]
    #[serial]
    fn other_keyed_access_failures_keep_chain_key_unavailable() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile = Profile::builder_testnet("binding-strict-nokey", "a", "n", "n").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let err = require_keyed(&profile, "binding-strict-nokey", BindingCheck::Enforce)
            .expect_err("an unminted key refuses");
        assert_eq!(err.code(), "audit.chain_key_unavailable", "{err}");
        let err = write_strict(
            &profile,
            "binding-strict-nokey",
            BindingCheck::Enforce,
            sample_row("req-binding"),
        )
        .expect_err("an unminted key refuses");
        assert_eq!(err.code(), "audit.chain_key_unavailable", "{err}");
    }

    #[test]
    #[serial]
    fn an_undecodable_audit_key_names_investigation_before_minting() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "undecodable-audit-key";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let coord = &profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&coord.service, &coord.account)
            .expect("audit-key entry")
            .set_password("not base64!")
            .expect("store an undecodable key");
        let Err(err) = require_keyed(&profile, name, BindingCheck::Enforce) else {
            panic!("an undecodable audit key must refuse");
        };
        assert_eq!(err.code(), "audit.chain_key_unavailable", "{err}");
        assert_eq!(
            err.message(),
            format!(
                "profile '{name}' has no usable audit chain-root key; the command refuses to \
                 proceed unaudited. A profile whose audit log carries no entry tags mints one \
                 with `stellar-agent profile rotate-audit-key {name}`. A log under entry tags \
                 takes rows only under its own key: restore that key to its keyring \
                 entry, or see {AUDIT_RECOVERY_GUIDE}. A stored key that cannot be read or \
                 decoded is refused by the rotation too"
            )
        );
    }

    // ── Replaced log and unanchored log ─────────────────────────────────────

    #[test]
    #[serial]
    fn require_keyed_refuses_after_the_log_is_replaced_underneath_it() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = keyed_profile("anchor-live-swap", dir.path());

        let writer = require_keyed(&profile, "anchor-live-swap", BindingCheck::Enforce)
            .expect("first acquisition must succeed");
        writer
            .lock()
            .expect("writer lock")
            .write_entry(sample_row("req-anchor-1"))
            .expect("append");
        let snapshot = std::fs::read(&profile.audit_log_path).expect("read log");
        writer
            .lock()
            .expect("writer lock")
            .write_entry(sample_row("req-anchor-2"))
            .expect("append");

        require_keyed(&profile, "anchor-live-swap", BindingCheck::Enforce)
            .expect("an untouched log must still acquire");

        std::fs::write(&profile.audit_log_path, &snapshot).expect("restore older copy");

        let err = require_keyed(&profile, "anchor-live-swap", BindingCheck::Enforce)
            .expect_err("a rolled-back log must refuse");
        assert_eq!(
            err.code(),
            "audit.tip_anchor_mismatch",
            "the refusal must name the tip-anchor check, not the chain key: {err}"
        );
    }

    #[test]
    #[serial]
    fn require_keyed_adopts_an_existing_unanchored_log() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = keyed_profile("anchor-adopt", dir.path());
        seed_unanchored_log(&profile, None);

        require_keyed(&profile, "anchor-adopt", BindingCheck::Enforce)
            .expect("the first keyed open adopts and signs the active root");

        let adopted = read_rows(&profile.audit_log_path)
            .into_iter()
            .filter(|row| row["kind"] == "audit_tip_anchored" && row["reason"] == "adopted")
            .count();
        assert_eq!(adopted, 1, "adoption must leave exactly one row in the log");
    }

    #[test]
    #[serial]
    fn require_keyed_refuses_a_signed_log_without_an_anchor() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = keyed_profile("anchor-signed-missing", dir.path());
        let key = load_hmac_key_32(&profile.audit_log_hash_chain_key_id).expect("load key");
        seed_unanchored_log(&profile, Some(key));
        let before = std::fs::read(&profile.audit_log_path).expect("read log");

        let err = require_keyed(&profile, "anchor-signed-missing", BindingCheck::Enforce)
            .expect_err("a signed log without an anchor must refuse");
        assert_eq!(err.code(), "audit.tip_anchor_missing", "{err}");
        assert!(
            err.to_string().contains("chain-root sidecar"),
            "the refusal names its evidence: {err}"
        );
        assert_eq!(
            std::fs::read(&profile.audit_log_path).expect("read log"),
            before,
            "the refusal writes no row"
        );
    }

    // ── Best effort and open_unregistered ───────────────────────────────────

    #[test]
    #[serial]
    fn best_effort_returns_a_binding_refusal_instead_of_an_unkeyed_writer() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = bound_then_repointed("binding-best-effort", dir.path());
        for origin in [ProfileOrigin::Persisted, ProfileOrigin::Synthesized] {
            let err = best_effort(&profile, "binding-best-effort", origin)
                .expect_err("a changed binding refuses");
            assert_eq!(err.code(), "audit.log_binding_changed", "{err}");
        }
        assert!(
            !dir.path().join("repointed").exists(),
            "no unkeyed fallback"
        );
    }

    #[test]
    #[serial]
    fn an_unkeyed_open_failure_reports_the_io_condition() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let blocker = dir.path().join("not-a-directory");
        std::fs::write(&blocker, b"a file where the audit directory goes").expect("write");
        let mut profile = Profile::builder_testnet("unkeyed-io", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = blocker.join("audit").join("audit.jsonl");
        let Err(err) = best_effort(&profile, "unkeyed-io", ProfileOrigin::Synthesized) else {
            panic!("an audit directory that cannot be created refuses");
        };
        assert_eq!(err.code(), "audit.chain_key_unavailable", "{err}");
        assert!(
            err.message().contains("audit.io_error"),
            "{}",
            err.message()
        );
        assert!(
            !err.message()
                .contains("conflicting audit-log path or key registration"),
            "{}",
            err.message()
        );
    }

    #[test]
    #[serial]
    fn the_best_effort_fallback_refuses_a_keyed_log() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::tip_anchor::InMemoryTipAnchorStore;

        keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile =
            Profile::builder_testnet("keyed-fallback", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        {
            let access = KeyedAuditAccess::new(
                zeroize::Zeroizing::new([0x4f; 32]),
                Arc::new(InMemoryTipAnchorStore::new()) as Arc<dyn TipAnchorStore>,
            );
            AuditWriter::open(profile.audit_log_path.clone(), Some(access)).expect("keyed writer");
        }
        let before = std::fs::read(&profile.audit_log_path).expect("log");

        let Err(err) = best_effort(&profile, "keyed-fallback", ProfileOrigin::Synthesized) else {
            panic!("an unkeyed open refuses a keyed log");
        };

        assert_eq!(err.code(), "audit.chain_key_unavailable", "{err}");
        assert!(
            err.message()
                .contains("only a writer holding the profile's audit key appends to this log"),
            "{}",
            err.message()
        );
        assert_eq!(std::fs::read(&profile.audit_log_path).expect("log"), before);
    }

    #[test]
    #[serial]
    fn best_effort_returns_keyed_writer_when_key_seeded_and_unkeyed_when_absent() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut keyed =
            Profile::builder_testnet_named("best-effort-keyed", "s", "a", "n", "a").build();
        keyed.audit_log_path = dir.path().join("keyed.jsonl");
        let coord = &keyed.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("seed key");
        let writer = best_effort(&keyed, "best-effort-keyed", ProfileOrigin::Persisted)
            .expect("keyed best_effort opens");
        assert!(writer.lock().unwrap().has_tip_anchor());

        let mut unkeyed =
            Profile::builder_testnet_named("best-effort-unkeyed", "s", "a", "n", "a").build();
        unkeyed.audit_log_path = dir.path().join("unkeyed.jsonl");
        let writer = best_effort(&unkeyed, "best-effort-unkeyed", ProfileOrigin::Synthesized)
            .expect("unkeyed best_effort opens");
        assert!(!writer.lock().unwrap().has_tip_anchor());
    }

    #[test]
    #[serial]
    fn get_or_open_unkeyed_records_and_checks_no_binding() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = bound_then_repointed("binding-unkeyed", dir.path());
        let recorded = KeyringAuditBindingStore::for_profile("binding-unkeyed")
            .load_raw()
            .expect("read binding");
        AuditWriterRegistry::get_or_open_unkeyed("binding-unkeyed", &profile.audit_log_path)
            .expect("an unkeyed open ignores the binding");
        assert_eq!(
            KeyringAuditBindingStore::for_profile("binding-unkeyed")
                .load_raw()
                .expect("read binding"),
            recorded,
            "an unkeyed open leaves the recorded binding"
        );
        let fresh = keyed_profile("binding-unkeyed-fresh", dir.path());
        AuditWriterRegistry::get_or_open_unkeyed("binding-unkeyed-fresh", &fresh.audit_log_path)
            .expect("open");
        assert!(
            KeyringAuditBindingStore::for_profile("binding-unkeyed-fresh")
                .load_raw()
                .expect("read binding")
                .is_none(),
            "an unkeyed open records no binding"
        );
    }

    #[test]
    #[serial]
    fn open_unregistered_opens_without_registration_or_logging() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut keyed =
            Profile::builder_testnet_named("unregistered-keyed", "s", "a", "n", "a").build();
        keyed.audit_log_path = dir.path().join("keyed-unreg.jsonl");
        let coord = &keyed.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("seed key");
        let logs = with_captured_logs(|| {
            let writer = open_unregistered(&keyed, "unregistered-keyed", ProfileOrigin::Persisted)
                .expect("keyed unregistered open");
            assert!(writer.has_tip_anchor());
        });
        assert!(logs.is_empty(), "keyed open emits no logs: {logs}");

        let mut unkeyed =
            Profile::builder_testnet_named("unregistered-unkeyed", "s", "a", "n", "a").build();
        unkeyed.audit_log_path = dir.path().join("unkeyed-unreg.jsonl");
        let logs = with_captured_logs(|| {
            let writer =
                open_unregistered(&unkeyed, "unregistered-unkeyed", ProfileOrigin::Persisted)
                    .expect("unkeyed fallback open");
            assert!(!writer.has_tip_anchor());
        });
        assert!(logs.is_empty(), "unkeyed fallback emits no logs: {logs}");

        let repointed = bound_then_repointed("unregistered-repointed", dir.path());
        let logs = with_captured_logs(|| {
            let err = open_unregistered(
                &repointed,
                "unregistered-repointed",
                ProfileOrigin::Persisted,
            )
            .expect_err("changed binding refuses");
            assert!(matches!(err, AuditWriterOpenError::Access(_)));
            assert!(
                err.to_string().contains("--acknowledge-binding-change"),
                "{err}"
            );
        });
        assert!(logs.is_empty(), "binding refusal emits no logs: {logs}");
        assert!(!dir.path().join("repointed").exists());

        let blocker = dir.path().join("unreg-blocker");
        std::fs::write(&blocker, b"blocker").unwrap();
        let mut bad_path =
            Profile::builder_testnet_named("unregistered-bad-path", "s", "a", "n", "a").build();
        bad_path.audit_log_path = blocker.join("sub").join("audit.jsonl");
        let err = open_unregistered(&bad_path, "unregistered-bad-path", ProfileOrigin::Persisted)
            .expect_err("unusable path refuses");
        assert!(matches!(err, AuditWriterOpenError::Writer(_)));
        assert!(!err.to_string().is_empty());
    }

    // ── Strict write: poisoned mutex and append refusal ─────────────────────

    #[test]
    #[serial]
    fn write_strict_on_poisoned_handle_refuses_without_writing() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "strict-poisoned";
        let profile = keyed_profile(name, dir.path());

        let writer = acquire_keyed(&profile, name, BindingCheck::Enforce).expect("open writer");
        let lines_before = line_count(&profile.audit_log_path);

        let held = Arc::clone(&writer);
        let _ = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            panic!("poison the audit writer mutex");
        })
        .join();

        // When the mutex is poisoned after acquisition, the strict lock maps
        // it to `ValidationError::AuditWriterOpenFailed`.
        let err = write_strict_locked(&writer, name, sample_row("req-poisoned-locked"))
            .expect_err("poisoned handle refuses");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AuditWriterOpenFailed { .. })
            ),
            "expected AuditWriterOpenFailed, got {err:?}"
        );
        assert_eq!(line_count(&profile.audit_log_path), lines_before);

        // Through the registry, a pre-poisoned cached handle is refused during
        // acquisition reconciliation and still writes nothing.
        let err = write_strict(
            &profile,
            name,
            BindingCheck::Enforce,
            sample_row("req-poisoned-registry"),
        )
        .expect_err("pre-poisoned cached handle refuses");
        assert_eq!(err.code(), "audit.chain_key_unavailable");
        assert_eq!(line_count(&profile.audit_log_path), lines_before);
    }

    #[test]
    #[serial]
    fn append_strict_maps_writer_error_without_appending() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "append-strict-rolled-back";
        let profile = keyed_profile(name, dir.path());
        let writer = acquire_keyed(&profile, name, BindingCheck::Enforce).expect("open writer");
        let lines_before = line_count(&profile.audit_log_path);

        std::fs::write(&profile.audit_log_path, b"").expect("truncate log");
        let err = {
            let mut guard = writer.lock().unwrap();
            append_strict(&mut guard, name, sample_row("req-truncated"))
                .expect_err("truncated log refuses append")
        };
        assert_eq!(err.code(), "audit.tip_anchor_mismatch", "{err}");
        assert_eq!(line_count(&profile.audit_log_path), 0);
        assert!(lines_before > 0);
    }

    // ── Anchored strict write ───────────────────────────────────────────────

    #[test]
    #[serial]
    fn write_anchored_strict_refuses_when_anchor_is_behind() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());

        // Case 1: Cached writer whose prior append left the anchor behind.
        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "anchored-behind-cached";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let coord = profile.audit_log_hash_chain_key_id.clone();
        let anchor_account = tip_anchor_account(&coord.account, &profile.audit_log_path);
        let failing =
            keyring_mock::install_with_write_failure_switch(&coord.service, &anchor_account)
                .expect("install failing mock");
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("seed key");

        let writer = acquire_keyed(&profile, name, BindingCheck::Enforce).expect("initial open");
        failing.store(true, Ordering::SeqCst);
        writer
            .lock()
            .unwrap()
            .write_entry(sample_row("req-leaves-anchor-behind"))
            .expect("plain append is best-effort for anchor");
        let lines_before = line_count(&profile.audit_log_path);

        let callback_runs = AtomicUsize::new(0);
        let err = write_anchored_strict(
            &profile,
            name,
            BindingCheck::Enforce,
            sample_row("req-behind-cached"),
            |_| {
                callback_runs.fetch_add(1, Ordering::SeqCst);
            },
        )
        .expect_err("behind anchor must refuse");
        assert_eq!(err.code(), "audit.chain_key_unavailable");
        assert!(
            err.message().contains("audit.tip_anchor_unavailable"),
            "{err}"
        );
        assert_eq!(callback_runs.load(Ordering::SeqCst), 0);
        assert_eq!(line_count(&profile.audit_log_path), lines_before);

        // Case 2: Fresh empty log opened while anchor writes fail; open writes
        // the boundary row leaving the anchor behind, so the pre-append
        // `require_anchor_current` check inside `write_anchored_strict` refuses
        // before `write_entry` runs.
        let fresh_dir = tempfile::tempdir().expect("tmp dir");
        let fresh_name = "anchored-behind-fresh";
        let mut fresh_profile =
            Profile::builder_testnet(fresh_name, "acct", "n-svc", "n-acct").build();
        fresh_profile.audit_log_path = fresh_dir.path().join("audit.jsonl");
        let fresh_coord = fresh_profile.audit_log_hash_chain_key_id.clone();
        let fresh_anchor = tip_anchor_account(&fresh_coord.account, &fresh_profile.audit_log_path);
        let fresh_failing =
            keyring_mock::install_with_write_failure_switch(&fresh_coord.service, &fresh_anchor)
                .expect("install failing mock");
        rotate_keyring_secret_32(&fresh_coord.service, &fresh_coord.account).expect("seed key");
        fresh_failing.store(true, Ordering::SeqCst);

        let fresh_runs = AtomicUsize::new(0);
        let err = write_anchored_strict(
            &fresh_profile,
            fresh_name,
            BindingCheck::Enforce,
            sample_row("req-behind-fresh"),
            |_| {
                fresh_runs.fetch_add(1, Ordering::SeqCst);
            },
        )
        .expect_err("pre-append anchor check must refuse");
        assert_eq!(err.code(), "audit.chain_key_unavailable");
        assert!(
            err.message().contains("audit.tip_anchor_unavailable"),
            "{err}"
        );
        assert_eq!(fresh_runs.load(Ordering::SeqCst), 0);
        let rows = read_rows(&fresh_profile.audit_log_path);
        assert_eq!(
            rows.len(),
            1,
            "only the open boundary row exists; candidate row was not written"
        );
        assert_eq!(rows[0]["kind"], "audit_entry_tags_started");
    }

    #[test]
    #[serial]
    fn write_anchored_strict_runs_callback_once_when_anchor_store_fails_after_row() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "anchored-store-fails-after";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let coord = profile.audit_log_hash_chain_key_id.clone();
        let anchor_account = tip_anchor_account(&coord.account, &profile.audit_log_path);
        let failing =
            keyring_mock::install_with_write_failure_switch(&coord.service, &anchor_account)
                .expect("install failing mock");
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("seed key");

        // Open and anchor cleanly first so the pre-append check passes.
        acquire_keyed(&profile, name, BindingCheck::Enforce).expect("initial open");
        failing.store(true, Ordering::SeqCst);

        let callback_runs = AtomicUsize::new(0);
        let err = write_anchored_strict(
            &profile,
            name,
            BindingCheck::Enforce,
            sample_row("req-unanchored-row"),
            |_writer| {
                callback_runs.fetch_add(1, Ordering::SeqCst);
            },
        )
        .expect_err("post-append anchor failure must refuse");

        let WalletError::Validation(ValidationError::AuditLogUnusable { detail, .. }) = &err else {
            panic!("expected AuditLogUnusable, got {err:?}");
        };
        assert!(
            detail.starts_with("audit.tip_anchor_unavailable"),
            "detail must start with audit.tip_anchor_unavailable: {detail}"
        );
        assert_eq!(callback_runs.load(Ordering::SeqCst), 1);

        let rows = read_rows(&profile.audit_log_path);
        assert!(
            rows.iter()
                .any(|row| row["request_id"] == "req-unanchored-row"),
            "the durable row must be present in the file"
        );
    }

    #[test]
    #[serial]
    fn write_anchored_strict_succeeds_and_skips_callback_on_non_store_post_error() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());

        // Success case: both anchor checks pass and callback does not run.
        keyring_mock::install().expect("mock keyring");
        let ok_dir = tempfile::tempdir().expect("tmp dir");
        let ok_name = "anchored-ok";
        let ok_profile = keyed_profile(ok_name, ok_dir.path());
        let ok_runs = AtomicUsize::new(0);
        write_anchored_strict(
            &ok_profile,
            ok_name,
            BindingCheck::Enforce,
            sample_row("req-anchored-ok"),
            |_| {
                ok_runs.fetch_add(1, Ordering::SeqCst);
            },
        )
        .expect("anchored write succeeds");
        assert_eq!(ok_runs.load(Ordering::SeqCst), 0);
        assert!(
            read_rows(&ok_profile.audit_log_path)
                .iter()
                .any(|row| row["request_id"] == "req-anchored-ok")
        );

        // Non-TipAnchorStore post-append error: truncate the log during the
        // best-effort anchor write inside `write_entry` so the post-append
        // `require_anchor_current` fails with `TipAnchorMismatch` instead of
        // `TipAnchorStore`, proving the callback does not run.
        struct TruncateOnWriteStore {
            inner: Arc<keyring_core::mock::Store>,
            target: (String, String),
            log_path: std::path::PathBuf,
            armed: Arc<std::sync::atomic::AtomicBool>,
        }
        impl std::fmt::Debug for TruncateOnWriteStore {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("TruncateOnWriteStore")
                    .finish_non_exhaustive()
            }
        }
        struct TruncateOnWriteCred {
            inner: keyring_core::Entry,
            log_path: std::path::PathBuf,
            armed: Arc<std::sync::atomic::AtomicBool>,
        }
        impl std::fmt::Debug for TruncateOnWriteCred {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("TruncateOnWriteCred")
                    .finish_non_exhaustive()
            }
        }
        impl keyring_core::api::CredentialApi for TruncateOnWriteCred {
            fn set_secret(&self, secret: &[u8]) -> keyring_core::Result<()> {
                self.inner.set_secret(secret)?;
                if self.armed.swap(false, Ordering::SeqCst) {
                    std::fs::write(&self.log_path, b"").expect("truncate log after append");
                }
                Ok(())
            }
            fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
                self.inner.get_secret()
            }
            fn delete_credential(&self) -> keyring_core::Result<()> {
                self.inner.delete_credential()
            }
            fn get_credential(
                &self,
            ) -> keyring_core::Result<Option<Arc<keyring_core::api::Credential>>> {
                Ok(None)
            }
            fn get_specifiers(&self) -> Option<(String, String)> {
                self.inner.get_specifiers()
            }
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
        }
        impl keyring_core::api::CredentialStoreApi for TruncateOnWriteStore {
            fn vendor(&self) -> String {
                "truncate-on-write".to_owned()
            }
            fn id(&self) -> String {
                "truncate-on-write".to_owned()
            }
            fn build(
                &self,
                service: &str,
                user: &str,
                modifiers: Option<&std::collections::HashMap<&str, &str>>,
            ) -> keyring_core::Result<keyring_core::Entry> {
                let inner = self.inner.build(service, user, modifiers)?;
                if self.target.0 == service && self.target.1 == user {
                    return Ok(keyring_core::Entry::new_with_credential(Arc::new(
                        TruncateOnWriteCred {
                            inner,
                            log_path: self.log_path.clone(),
                            armed: Arc::clone(&self.armed),
                        },
                    )));
                }
                Ok(inner)
            }
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
        }

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "anchored-non-store-post-err";
        let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let coord = profile.audit_log_hash_chain_key_id.clone();
        let anchor_account = tip_anchor_account(&coord.account, &profile.audit_log_path);
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let store: Arc<keyring_core::CredentialStore> = Arc::new(TruncateOnWriteStore {
            inner: keyring_core::mock::Store::new().unwrap(),
            target: (coord.service.clone(), anchor_account),
            log_path: profile.audit_log_path.clone(),
            armed: Arc::clone(&armed),
        });
        let _guard = keyring_mock::DefaultStoreGuard::install(store);
        rotate_keyring_secret_32(&coord.service, &coord.account).expect("seed key");

        acquire_keyed(&profile, name, BindingCheck::Enforce).expect("initial open");
        armed.store(true, Ordering::SeqCst);

        let runs = AtomicUsize::new(0);
        let err = write_anchored_strict(
            &profile,
            name,
            BindingCheck::Enforce,
            sample_row("req-non-store"),
            |_| {
                runs.fetch_add(1, Ordering::SeqCst);
            },
        )
        .expect_err("truncated log refuses at post-append check");
        assert_eq!(err.code(), "audit.tip_anchor_mismatch", "{err}");
        assert_eq!(
            runs.load(Ordering::SeqCst),
            0,
            "callback runs only on TipAnchorStore, not TipAnchorMismatch"
        );
    }

    // ── Outbox recovery: cache hit and fresh open ───────────────────────────

    #[test]
    #[serial]
    fn outbox_recovery_drains_on_cache_hit() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "outbox-recovery-cache-hit";
        let profile = keyed_profile(name, dir.path());

        let _cached = acquire_keyed(&profile, name, BindingCheck::Enforce).expect("cache writer");
        let coord = &profile.audit_log_hash_chain_key_id;
        let key = load_hmac_key_32(coord).expect("load key");
        let anchor = KeyringTipAnchorStore::shared(coord, &profile.audit_log_path);
        let outbox = AuditOutbox::for_log_keyed(&profile.audit_log_path, anchor, key);
        outbox
            .append(&AuditEntry::new_profile_resumed(
                "fixture",
                true,
                "req-outbox-cache-hit",
            ))
            .expect("enqueue row");

        acquire_keyed(&profile, name, BindingCheck::Enforce).expect("cache-hit drain");

        let rows = read_rows(&profile.audit_log_path);
        assert_eq!(
            rows.last().expect("last row")["request_id"],
            "req-outbox-cache-hit"
        );
    }

    #[test]
    #[serial]
    fn outbox_recovery_drains_on_fresh_open() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "outbox-recovery-fresh-open";
        let profile = keyed_profile(name, dir.path());

        let handle = acquire_keyed(&profile, name, BindingCheck::Enforce).expect("initial open");
        drop(handle);
        AuditWriterRegistry::remove_for_test(name);

        let coord = &profile.audit_log_hash_chain_key_id;
        let key = load_hmac_key_32(coord).expect("load key");
        let anchor = KeyringTipAnchorStore::shared(coord, &profile.audit_log_path);
        let outbox = AuditOutbox::for_log_keyed(&profile.audit_log_path, anchor, key);
        outbox
            .append(&AuditEntry::new_profile_resumed(
                "fixture",
                true,
                "req-outbox-fresh-open",
            ))
            .expect("enqueue row");

        acquire_keyed(&profile, name, BindingCheck::Enforce).expect("fresh-open drain");

        let rows = read_rows(&profile.audit_log_path);
        assert_eq!(
            rows.last().expect("last row")["request_id"],
            "req-outbox-fresh-open"
        );
    }

    #[test]
    #[serial]
    fn warning_logs_name_profile_and_wire_code_without_paths_or_coordinates() {
        let storage_sandbox = StateSandbox::new().unwrap();
        let _storage_home = StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let locked_logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            let err =
                KeyedAcquireError::Writer(WriterError::FileLocked).into_wallet_error("log-locked");
            assert_eq!(err.code(), "audit.chain_key_unavailable");
        });
        assert!(
            locked_logs.contains("DEBUG") && locked_logs.contains("log-locked"),
            "{locked_logs}"
        );
        assert!(locked_logs.contains("audit.writer_locked"), "{locked_logs}");

        let mismatch_logs = with_captured_logs(|| {
            let err = KeyedAcquireError::Writer(WriterError::PathMismatch {
                profile_name: "log-mismatch".to_owned(),
                cached_path: std::path::PathBuf::from("/secret-dir/path-marker.jsonl"),
            })
            .into_wallet_error("log-mismatch");
            assert_eq!(err.code(), "audit.chain_key_unavailable");
        });
        assert!(mismatch_logs.contains("log-mismatch"), "{mismatch_logs}");
        assert!(
            mismatch_logs.contains("audit.chain_key_unavailable"),
            "{mismatch_logs}"
        );
        assert!(
            !mismatch_logs.contains("secret-dir") && !mismatch_logs.contains("path-marker"),
            "warning log must omit filesystem paths: {mismatch_logs}"
        );

        let fallback_unusable = WalletError::Validation(ValidationError::AuditLogUnusable {
            profile: "log-fallback".to_owned(),
            detail: "integrity violation without subcode".to_owned(),
        });
        assert_eq!(
            refusal_log_code(&fallback_unusable),
            "audit.chain_key_unavailable"
        );

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile =
            Profile::builder_testnet("log-unminted", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("secret-log-path.jsonl");
        profile.audit_log_hash_chain_key_id.service = "coord-marker-svc".to_owned();
        profile.audit_log_hash_chain_key_id.account = "coord-marker-acct".to_owned();

        let key_logs = with_captured_logs(|| {
            let err = require_keyed(&profile, "log-unminted", BindingCheck::Enforce)
                .expect_err("unminted key refuses");
            assert_eq!(err.code(), "audit.chain_key_unavailable");
        });
        let binding_logs = with_captured_logs(|| {
            let error = WalletError::Validation(ValidationError::AuditLogBindingChanged {
                profile: "log-binding".to_owned(),
            });
            let err = KeyedAcquireError::BindingChanged(error).into_wallet_error("log-binding");
            assert_eq!(err.code(), "audit.log_binding_changed");
        });
        assert!(binding_logs.contains("log-binding"), "{binding_logs}");
        assert!(
            binding_logs.contains("audit.log_binding_changed"),
            "{binding_logs}"
        );
        for logs in [&mismatch_logs, &key_logs, &binding_logs] {
            assert!(logs.contains("writer not acquired"), "{logs}");
        }
        assert!(key_logs.contains("log-unminted"), "{key_logs}");
        assert!(
            !key_logs.contains("secret-log-path")
                && !key_logs.contains("coord-marker-svc")
                && !key_logs.contains("coord-marker-acct"),
            "warning log must omit paths and keyring coordinates: {key_logs}"
        );
    }
}
