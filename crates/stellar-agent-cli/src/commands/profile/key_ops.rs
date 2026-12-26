//! Keyring steps that several profile commands share: the checks before a key
//! is written, the rotation of an HMAC key, and the read of the owner public
//! key.
//!
//! No function here returns, prints or logs secret key bytes.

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

/// Refuses a blank `--reason`, because the stored reason is the only record of
/// why the operator ran the command.
pub(super) fn validate_nonblank_reason(reason: &str) -> Result<(), Envelope<()>> {
    if reason.trim().is_empty() {
        return Err(Envelope::<()>::err_raw(
            "validation.reason_empty",
            "--reason must contain non-whitespace text",
        ));
    }
    Ok(())
}

/// Refuses a key that is not the one the operator expects, before it is stored.
///
/// `source` names the origin of the key in the message. `code_prefix` starts
/// the error code, which scripts read per command. Call this before the first
/// write: the message states that no entry was written.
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

/// Opens the keyring entry at `coord` and tells whether it already holds a
/// value.
///
/// A present value goes to `discard`, which must clear it when it can be
/// secret. `log_failure` gets a fixed text. It is a function of the caller so
/// that the event carries the caller's module as target.
///
/// # Errors
///
/// Fails when the entry cannot be opened or read. Only a missing entry counts
/// as absent, so a locked keyring never leads to a silent overwrite.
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

/// Why the enrolled owner public key could not be used.
///
/// `OlderForm` is a 32-byte value in base64 instead of a G-strkey.
/// `InvalidFormat` is a value in neither form.
#[derive(Debug)]
pub(super) enum OwnerKeyReadError {
    Construct(WalletError),
    NotEnrolled,
    Read(WalletError),
    OlderForm,
    InvalidFormat,
}

/// Reads the enrolled owner public key at `coord`.
///
/// The raw value is held in [`Zeroizing`], because a damaged or foreign entry
/// can hold a secret.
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

pub(in crate::commands) enum RotationPreludeError {
    ProfileAccess(ProfileAccessError),
    Wallet(WalletError),
}

impl RotationPreludeError {
    /// Builds the error envelope. `log_profile_access` belongs to the caller so
    /// that the event carries the caller's module as target.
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

/// Does what each rotation needs before it writes a key at `entry_ref`.
///
/// The order matters. The profile must load and match its name before its
/// coordinates count. A reserved coordinate is refused before the keyring
/// opens, as [`refuse_reserved_key_coordinate`] requires, so a refusal changes
/// nothing.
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

/// Replaces the HMAC key of the counterparty cache and writes the audit row of
/// the key write, which names `tool`.
///
/// Cache entries written before fail verification afterwards.
/// [`rotate_cache_key`] writes the key under the lock that a refresh holds. The
/// row is best effort, as [`emit_keyring_key_written`] documents.
///
/// Both log functions belong to the caller so that the events carry the
/// caller's module as target.
///
/// # Errors
///
/// `counterparty.writer_locked` during a refresh or another rotation,
/// `counterparty.io` when the cache directory or its lock file cannot be used,
/// or the code of the refused profile, coordinate or keyring operation. No row
/// is written then. The stored key is unchanged unless the key write itself
/// failed.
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

pub(super) fn log_hmac_rotation_failure(e: &impl std::error::Error, caller_tag: &str) {
    tracing::debug!(
        error = %e,
        caller = caller_tag,
        "shared HMAC-like key rotation failed"
    );
}

/// Writes a new random HMAC key at `entry_ref`, over any key that is there.
///
/// A replaced key is gone. First verify what it authenticated, or sign that
/// data again afterwards. Never pass the coordinate of an ed25519 key: the
/// owner key and the signer key have their own enrollment commands.
///
/// `caller_tag` appears in debug logs only.
///
/// # Errors
///
/// See [`rotate_keyring_secret_32`]. The error passes through unchanged, so that
/// a Windows session without a desktop keeps its own code.
pub(super) fn rotate_hmac_like_key(
    entry_ref: &KeyringEntryRef,
    caller_tag: &str,
) -> Result<(), WalletError> {
    rotate_keyring_secret_32(&entry_ref.service, &entry_ref.account)
        .inspect_err(|e| log_hmac_rotation_failure(e, caller_tag))
}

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
