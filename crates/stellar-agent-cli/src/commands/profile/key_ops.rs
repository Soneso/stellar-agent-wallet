//! Shared keyring helpers for the profile commands that write a key.
//!
//! [`rotate_hmac_like_key`] generates 32 CSPRNG bytes for HMAC-keyed
//! operations (attestation, audit-log chain root).  The
//! bytes are consumed as `HMAC-SHA256(key, …)`.
//! The stored value is URL-safe base64 (no padding) encoded; the path
//! delegates to [`stellar_agent_network::keyring::rotate_keyring_secret_32`],
//! the same primitive used by `stellar-agent-nonce::rotate_nonce_key`.
//!
//! # Self-custodial conformance
//!
//! The helper never returns, logs, or stores the raw key bytes outside the
//! keyring; the zeroization discipline is inherited from the shared network
//! helper.
//!
//! # Caller tag
//!
//! `caller_tag` is used only in `tracing::debug!` messages for operator
//! forensics; it never appears in the keyring entry itself.

use keyring_core::Entry as KeyringEntry;
use stellar_agent_core::{
    audit_log::KeyPurpose,
    envelope::Envelope,
    error::WalletError,
    profile::{
        ResolvedProfileName, loader,
        owner_key::{OwnerKeyDecodeError, decode_owner_public_key, refuse_reserved_key_coordinate},
        schema::{KeyringEntryRef, Profile},
    },
};
use stellar_agent_network::counterparty::cache::{
    COUNTERPARTY_KEY_FIELD, CacheKeyRotationError, rotate_cache_key,
};
use stellar_agent_network::keyring::{
    KeyringOperation, map_keyring_operation_error, rotate_keyring_secret_32,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::audit_emit::emit_keyring_key_written;
use crate::commands::counterparty::{counterparty_cache_dir, to_counterparty_envelope};
use crate::common::profile_access::{
    ProfileAccessError, profile_access_envelope, reconcile_loaded_profile,
};

/// Refuses a blank or whitespace-only `--reason` with `validation.reason_empty`.
pub(super) fn validate_nonblank_reason(reason: &str) -> Result<(), Envelope<()>> {
    if reason.trim().is_empty() {
        return Err(Envelope::<()>::err_raw(
            "validation.reason_empty",
            "--reason must contain non-whitespace text",
        ));
    }
    Ok(())
}

/// Refuses unless `derived` equals the `--expected-address` guard, when one is
/// given. `source` names where the derived address came from, and `code_prefix`
/// selects the command's error-code namespace.
pub(super) fn check_expected_address(
    code_prefix: &str,
    expected: Option<&str>,
    derived: &str,
    source: &str,
) -> Result<(), Envelope<()>> {
    let Some(expected) = expected else {
        return Ok(());
    };
    if stellar_strkey::ed25519::PublicKey::from_string(expected).is_err() {
        return Err(Envelope::<()>::err_raw(
            format!("{code_prefix}.expected_address_invalid"),
            "--expected-address is not a valid G-strkey",
        ));
    }
    if expected != derived {
        return Err(Envelope::<()>::err_raw(
            format!("{code_prefix}.expected_address_mismatch"),
            format!(
                "{source} derives to {derived}, which does not match --expected-address; no \
                 entry was written"
            ),
        ));
    }
    Ok(())
}

/// Opens `coord` in the platform keyring and probes whether an entry already
/// exists without returning its contents.
///
/// Any retrieved value is handed to `discard` so the caller controls
/// zeroization of legacy or secret entries before release. `log_failure`
/// emits the caller's debug message on construction or probe failure so each
/// command keeps its own module tracing target.
pub(super) fn probe_keyring_entry(
    coord: &KeyringEntryRef,
    discard: impl FnOnce(String),
    log_failure: impl FnOnce(&str),
) -> Result<(KeyringEntry, bool), WalletError> {
    let entry = match KeyringEntry::new(&coord.service, &coord.account) {
        Ok(entry) => entry,
        Err(e) => {
            log_failure("keyring entry construction failed");
            return Err(map_keyring_operation_error(
                &e,
                KeyringOperation::Construct,
                &coord.service,
            ));
        }
    };
    let present = match entry.get_password() {
        Ok(existing) => {
            discard(existing);
            true
        }
        Err(keyring_core::Error::NoEntry) => false,
        Err(e) => {
            log_failure("existence probe failed");
            return Err(map_keyring_operation_error(
                &e,
                KeyringOperation::Read,
                &coord.service,
            ));
        }
    };
    Ok((entry, present))
}

/// Failure modes when reading and decoding an enrolled owner public key.
#[derive(Debug)]
pub(super) enum OwnerKeyReadError {
    /// Constructing the keyring entry handle failed.
    Construct(WalletError),
    /// No entry exists at the owner coordinate.
    NotEnrolled,
    /// Reading the existing entry failed.
    Read(WalletError),
    /// The entry holds the legacy 32-byte base64 encoding.
    OlderForm,
    /// The entry is neither a valid G-strkey nor the legacy encoding.
    InvalidFormat,
}

/// Reads and decodes the enrolled 32-byte owner public key from `coord`.
///
/// Distinguishes missing entries, keyring operation failures, legacy base64
/// entries, and malformed values so each command can render its own message.
pub(super) fn read_enrolled_owner_pubkey(
    coord: &KeyringEntryRef,
) -> Result<[u8; 32], OwnerKeyReadError> {
    let entry = KeyringEntry::new(&coord.service, &coord.account).map_err(|e| {
        OwnerKeyReadError::Construct(map_keyring_operation_error(
            &e,
            KeyringOperation::Construct,
            &coord.service,
        ))
    })?;
    let raw = match entry.get_password() {
        Ok(raw) => Zeroizing::new(raw),
        Err(keyring_core::Error::NoEntry) => return Err(OwnerKeyReadError::NotEnrolled),
        Err(e) => {
            return Err(OwnerKeyReadError::Read(map_keyring_operation_error(
                &e,
                KeyringOperation::Read,
                &coord.service,
            )));
        }
    };
    decode_owner_public_key(&raw).map_err(|error| match error {
        OwnerKeyDecodeError::OlderForm => OwnerKeyReadError::OlderForm,
        _ => OwnerKeyReadError::InvalidFormat,
    })
}

/// Failure from the shared key-rotation prelude.
pub(in crate::commands) enum RotationPreludeError {
    /// Profile loading or reconciliation refused.
    ProfileAccess(ProfileAccessError),
    /// The reserved-place check or the keyring initialization failed.
    Wallet(WalletError),
}

impl RotationPreludeError {
    /// Renders the refusal as a JSON error envelope, invoking `log_profile_access`
    /// so each command preserves its own tracing target.
    pub(in crate::commands) fn into_envelope(
        self,
        log_profile_access: impl FnOnce(&ProfileAccessError),
    ) -> Envelope<()> {
        match self {
            Self::ProfileAccess(e) => {
                log_profile_access(&e);
                profile_access_envelope(&e)
            }
            Self::Wallet(e) => Envelope::err(&e),
        }
    }
}

/// Loads and reconciles the profile, refuses a reserved place for `key_field`
/// with [`refuse_reserved_key_coordinate`], and initializes the platform keyring
/// store.
pub(in crate::commands) fn prepare_key_rotation(
    resolved: &ResolvedProfileName,
    load_profile: impl FnOnce(&str) -> Result<Profile, loader::ProfileLoadError>,
    init_keyring: impl FnOnce() -> Result<(), WalletError>,
    entry_ref: impl FnOnce(&Profile) -> &KeyringEntryRef,
    key_field: &'static str,
) -> Result<Profile, RotationPreludeError> {
    let profile = reconcile_loaded_profile(load_profile(&resolved.name), resolved)
        .map_err(RotationPreludeError::ProfileAccess)?;
    refuse_reserved_key_coordinate(entry_ref(&profile), key_field)
        .map_err(RotationPreludeError::Wallet)?;
    init_keyring().map_err(RotationPreludeError::Wallet)?;
    Ok(profile)
}

/// Shared counterparty cache HMAC rotation core for `profile
/// rotate-counterparty-key` and `counterparty rotate-hmac-key`: replaces the
/// key and writes its `keyring_key_written` row, which names `tool`.
///
/// The row is best effort, as [`emit_keyring_key_written`] documents: without
/// an available audit writer the rotation stands and a warning is logged.
///
/// The new key is written by [`rotate_cache_key`], under the lock that a refresh
/// holds. `log_profile_access` runs on a refused profile and
/// `log_rotation_error` on a failed rotation, so each command preserves its own
/// debug messages and tracing target.
///
/// # Errors
///
/// The envelope of the refusal: `counterparty.writer_locked` while a refresh
/// runs, `counterparty.io` when the cache directory cannot be used, and the
/// keyring's own code for a failed key write. Every refusal keeps the stored key
/// and writes no row.
pub(in crate::commands) fn rotate_counterparty_cache_key(
    tool: &str,
    resolved: &ResolvedProfileName,
    load_profile: impl FnOnce(&str) -> Result<Profile, loader::ProfileLoadError>,
    init_keyring: impl FnOnce() -> Result<(), WalletError>,
    log_profile_access: impl FnOnce(&ProfileAccessError),
    log_rotation_error: impl FnOnce(&CacheKeyRotationError),
) -> Result<(), Envelope<()>> {
    let profile = prepare_key_rotation(
        resolved,
        load_profile,
        init_keyring,
        |p| &p.counterparty_cache_key_id,
        COUNTERPARTY_KEY_FIELD,
    )
    .map_err(|error| error.into_envelope(log_profile_access))?;
    let cache_dir = counterparty_cache_dir(&resolved.name).map_err(|e| Envelope::err(&e))?;
    rotate_cache_key(&cache_dir, &profile.counterparty_cache_key_id)
        .inspect_err(log_rotation_error)
        .map_err(|error| match error {
            CacheKeyRotationError::Cache(e) => to_counterparty_envelope(&e),
            CacheKeyRotationError::Key(e) => Envelope::err(&e),
        })?;
    emit_keyring_key_written(
        &profile,
        &resolved.name,
        tool,
        KeyPurpose::CounterpartyCacheHmac,
        &profile.counterparty_cache_key_id,
        None,
        &Uuid::new_v4().to_string(),
    );
    Ok(())
}

/// Logs a shared HMAC-like key rotation failure under this module's tracing
/// target.
pub(super) fn log_hmac_rotation_failure(e: &impl std::error::Error, caller_tag: &str) {
    tracing::debug!(
        error = %e,
        caller = caller_tag,
        "shared HMAC-like key rotation failed"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// HMAC-key path (attestation, audit)
// ─────────────────────────────────────────────────────────────────────────────

/// Generates a fresh 32-byte HMAC key and atomically replaces the keyring
/// entry identified by `entry_ref`.
///
/// The new key is generated by
/// [`rotate_keyring_secret_32`] via `OsRng::fill_bytes` (CSPRNG) and encoded
/// as URL-safe base64 (no padding) before storage.  Calling this when no entry
/// exists (first-run) succeeds by creating the entry.  Calling it when an entry
/// exists replaces the value atomically via `set_password`.
///
/// **This helper is for HMAC keys only.**  The policy-file owner key is an
/// ed25519 key enrolled via `stellar-agent profile enroll-owner-key`, not an
/// HMAC key.
///
/// `caller_tag` appears only in `tracing::debug!` messages; it is never
/// written to the keyring.
///
/// # Errors
///
/// - [`WalletError::Auth`] with the keyring failure classified by
///   [`stellar_agent_network::keyring::map_keyring_operation_error`]:
///   `KeyringInteractiveSessionRequired` when the Windows Credential Manager
///   is unreachable from a non-interactive session, and `KeyringPlatformError { detail }`
///   for construction or write failures. The detail names the operation,
///   store, and safe cause.
///
/// # Panics
///
/// Never panics.
pub(super) fn rotate_hmac_like_key(
    entry_ref: &KeyringEntryRef,
    caller_tag: &str,
) -> Result<(), WalletError> {
    // The shared helper classifies keyring failures; surface its error
    // unchanged so environmental causes (a non-interactive Windows session)
    // keep their typed code instead of collapsing into "not found".
    rotate_keyring_secret_32(&entry_ref.service, &entry_ref.account)
        .inspect_err(|e| log_hmac_rotation_failure(e, caller_tag))
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use keyring_core::Entry as KeyringEntry;
    use serial_test::serial;
    use stellar_agent_test_support::keyring_mock;

    use super::*;

    /// Every label an owner refusal of a key-write verb names is a field of the
    /// profile file, so the operator finds the coordinate to correct.
    #[test]
    #[serial_test::serial]
    fn every_owner_refusal_label_names_a_profile_field() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
            "labels", "s", "a", "n", "a",
        )
        .build();
        let file: toml::Table = toml::from_str(&toml::to_string(&profile).unwrap()).unwrap();
        for label in [
            stellar_agent_network::keyring::AUDIT_KEY_FIELD,
            stellar_agent_core::approval::attest::ATTESTATION_KEY_FIELD,
            stellar_agent_nonce::mint::NONCE_KEY_FIELD,
            stellar_agent_network::policy_state::POLICY_STATE_KEY_FIELD,
            COUNTERPARTY_KEY_FIELD,
        ] {
            assert!(file.contains_key(label), "{label} names no profile field");
        }
    }

    /// Rotates the HMAC key for the given entry ref and returns the stored base64
    /// string.
    fn rotate_hmac_and_read(entry_ref: &KeyringEntryRef) -> String {
        rotate_hmac_like_key(entry_ref, "test").expect("rotation ok");
        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        entry.get_password().expect("key stored")
    }

    #[test]
    #[serial]
    fn rotate_creates_32_byte_key() {
        keyring_mock::install().expect("mock store");
        let entry_ref = KeyringEntryRef::new("stellar-agent-audit-key-ops-test", "default");

        let stored = rotate_hmac_and_read(&entry_ref);
        let decoded = URL_SAFE_NO_PAD.decode(stored.as_bytes()).unwrap();
        assert_eq!(decoded.len(), 32, "key must be exactly 32 bytes");
    }

    #[test]
    #[serial]
    fn rotate_overwrites_existing_key() {
        keyring_mock::install().expect("mock store");
        let entry_ref = KeyringEntryRef::new("stellar-agent-key-ops-overwrite", "default");

        let first = rotate_hmac_and_read(&entry_ref);
        let second = rotate_hmac_and_read(&entry_ref);

        assert_ne!(first, second, "rotation must produce a fresh key");
    }

    /// The classified keyring failure must pass through unchanged: a
    /// non-interactive Windows session (`ERROR_NO_SUCH_LOGON_SESSION` on the
    /// `set_password` write) surfaces as
    /// `auth.keyring_interactive_session_required` from every rotate-*
    /// command routed through this helper, not as a generic
    /// `auth.keyring_not_found` claiming the entry is missing.
    #[test]
    #[serial]
    fn rotate_surfaces_interactive_session_required_on_windows_write_failure() {
        keyring_mock::install().expect("mock store");
        let entry_ref = KeyringEntryRef::new("stellar-agent-key-ops-no-logon", "default");
        keyring_mock::inject_no_logon_session(&entry_ref.service, &entry_ref.account)
            .expect("inject");

        let err = rotate_hmac_like_key(&entry_ref, "test").expect_err("rotation must fail");
        assert_eq!(err.code(), "auth.keyring_interactive_session_required");
        assert!(
            err.message().contains("STELLAR_AGENT_KEYRING_BACKEND"),
            "the message must name the headless escape hatch: {}",
            err.message()
        );
    }

    #[test]
    #[serial]
    fn rotated_key_is_valid_base64() {
        keyring_mock::install().expect("mock store");
        let entry_ref = KeyringEntryRef::new("stellar-agent-key-ops-b64", "default");

        let stored = rotate_hmac_and_read(&entry_ref);
        let bytes = URL_SAFE_NO_PAD
            .decode(stored.as_bytes())
            .expect("valid URL-safe base64");
        assert_eq!(bytes.len(), 32);
    }
}
