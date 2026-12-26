//! Audit rows for the commands that write a key of a profile, and the audit key
//! that authenticates them.
//!
//! Each row follows a key write that has already happened. A row that cannot be
//! written logs a warning and does not change the outcome of the command, so a
//! success does not prove that a row exists.
//!
//! A row names the keyring coordinate and, for a signer or an owner key, the
//! redacted public address. It never holds secret key bytes or a credential.

use stellar_agent_network::audit_acquisition::{self, KeyedAcquireError};
use zeroize::Zeroizing;

use stellar_agent_core::audit_log::{
    AuditEntry, AuditWriter, BindingCheck, KeyPurpose, audit_writer_refusal,
};
use stellar_agent_core::error::{AuthError, KeyringMissingCause, WalletError};
use stellar_agent_core::observability::RedactedStrkey;
use stellar_agent_core::profile::schema::{KeyringEntryRef, Profile};

/// Records that a key was written at `written_entry`.
///
/// Call this after the write. Pass `public_address` only for a signer or an
/// owner key, and `None` for every secret that has no public half.
///
/// A caller that holds the audit writer calls
/// [`emit_keyring_key_written_with_writer`] instead.
pub(super) fn emit_keyring_key_written(
    profile: &Profile,
    profile_name: &str,
    tool: &str,
    key_purpose: KeyPurpose,
    written_entry: &KeyringEntryRef,
    public_address: Option<RedactedStrkey>,
    request_id: &str,
) {
    with_profile_writer(profile, profile_name, "KeyringKeyWritten", |writer| {
        emit_keyring_key_written_with_writer(
            writer,
            profile_name,
            tool,
            key_purpose,
            written_entry,
            public_address,
            request_id,
        );
    });
}

/// Records that the identity record of a signer was written at
/// `identity_entry`. Call this after the write.
pub(super) fn emit_signer_identity_enrolled(
    profile: &Profile,
    profile_name: &str,
    tool: &str,
    identity_entry: &KeyringEntryRef,
    public_address: RedactedStrkey,
    request_id: &str,
) {
    with_profile_writer(profile, profile_name, "SignerIdentityEnrolled", |writer| {
        let entry = AuditEntry::new_signer_identity_enrolled(
            tool,
            identity_entry.service.clone(),
            identity_entry.account.clone(),
            public_address,
            stellar_agent_core::profile::signer_identity::SIGNER_IDENTITY_ROLE_AGENT,
            request_id,
        );
        if let Err(e) = writer.write_entry(entry) {
            tracing::warn!(
                profile = %profile_name,
                error = %e,
                "key write audit: write_entry failed; SignerIdentityEnrolled NOT emitted"
            );
        }
    });
}

/// Runs `write` with the audit writer of the profile, or logs a warning that
/// names `row` when the writer is not available.
///
/// The recorded audit binding is enforced. A profile whose log path or key
/// coordinate changed since then gets no row here.
fn with_profile_writer(
    profile: &Profile,
    profile_name: &str,
    row: &'static str,
    write: impl FnOnce(&mut AuditWriter),
) {
    let writer_arc =
        match audit_acquisition::acquire_keyed(profile, profile_name, BindingCheck::Enforce) {
            Ok(arc) => arc,
            Err(error) => {
                let code = match error {
                    KeyedAcquireError::KeyUnavailable(e) | KeyedAcquireError::BindingChanged(e) => {
                        e.code()
                    }
                    KeyedAcquireError::Writer(e) => audit_writer_refusal(profile_name, &e).code(),
                };
                tracing::warn!(
                    profile = %profile_name,
                    code,
                    row,
                    "key write audit: audit writer unavailable; row NOT emitted"
                );
                return;
            }
        };
    match writer_arc.lock() {
        Ok(mut guard) => write(&mut guard),
        Err(_) => {
            tracing::warn!(
                profile = %profile_name,
                row,
                "key write audit: audit writer mutex poisoned; row NOT emitted"
            );
        }
    }
}

/// Records a key write through an audit writer that the caller holds.
///
/// The rotation of the audit key and the reset of the window state hold the
/// writer over their whole sequence. A second acquisition there would fail or
/// wait on the lock that its own caller holds.
pub(super) fn emit_keyring_key_written_with_writer(
    writer: &mut AuditWriter,
    profile_name: &str,
    tool: &str,
    key_purpose: KeyPurpose,
    written_entry: &KeyringEntryRef,
    public_address: Option<RedactedStrkey>,
    request_id: &str,
) {
    let entry = AuditEntry::new_keyring_key_written(
        tool,
        key_purpose,
        written_entry.service.clone(),
        written_entry.account.clone(),
        public_address,
        request_id,
    );
    if let Err(e) = writer.write_entry(entry) {
        tracing::warn!(
            profile = %profile_name,
            error = %e,
            "key write audit: write_entry failed; KeyringKeyWritten NOT emitted"
        );
    }
}

/// Loads the key that authenticates the audit log of the profile.
///
/// The caller initializes the platform keyring store first.
///
/// The owner public key is no secret. A log under it could be forged by anyone
/// who knows it, so a key equal to it is refused. A reserved coordinate is
/// refused before the read, as
/// [`refuse_reserved_key_coordinate`] explains.
///
/// # Errors
///
/// - [`WalletError::Auth`] when the keyring entry is missing or cannot be read,
///   or when an owner key entry cannot be read for the comparison.
///   [`absent_key_as_none`] tells a missing entry from the other causes.
/// - [`WalletError::Internal`] when the stored value is not 32 bytes in base64.
/// - [`WalletError::Validation`] when the coordinate is reserved or the key is
///   the owner public key.
///
/// [`refuse_reserved_key_coordinate`]:
/// stellar_agent_core::profile::owner_key::refuse_reserved_key_coordinate
pub(in crate::commands) fn load_audit_hmac_key(
    profile: &Profile,
    profile_name: &str,
) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    use stellar_agent_core::profile::owner_key;
    let entry_ref = &profile.audit_log_hash_chain_key_id;
    owner_key::refuse_reserved_key_coordinate(
        entry_ref,
        stellar_agent_network::keyring::AUDIT_KEY_FIELD,
    )?;
    let key = stellar_agent_network::keyring::load_hmac_key_32(entry_ref)
        .map_err(stellar_agent_network::keyring::audit_key_error)?;
    owner_key::refuse_owner_public_key(
        key.as_ref(),
        &owner_key::OwnerKeyContext::for_profile(profile_name, profile),
        stellar_agent_network::keyring::AUDIT_KEY_FIELD,
    )?;
    Ok(key)
}

/// Turns the read failure that means that no key is stored yet into `None`.
///
/// Every other failure stays an error. A keyring without a credential store
/// reports the same code, `auth.keyring_not_found`, with another cause. A command
/// that took it for a missing key would open the log unkeyed.
pub(in crate::commands) fn absent_key_as_none<T>(
    read: Result<T, WalletError>,
) -> Result<Option<T>, WalletError> {
    match read {
        Ok(key) => Ok(Some(key)),
        Err(WalletError::Auth(AuthError::KeyringNotFound {
            cause: KeyringMissingCause::MissingEntry,
        })) => Ok(None),
        Err(error) => Err(error),
    }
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

    use serial_test::serial;
    use stellar_agent_core::audit_log::KeyPurpose;
    use stellar_agent_test_support::keyring_mock;

    use super::*;

    /// A key-write row advances the tip anchor.
    ///
    /// The anchor counts the row, so a log cut back to before it no longer
    /// matches the anchor and the removal is detected.
    #[test]
    #[serial]
    fn a_key_write_row_advances_the_tip_anchor() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::TipAnchorStore as _;
        use stellar_agent_network::keyring::KeyringTipAnchorStore;

        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile =
            Profile::builder_testnet("anchor-keywrite", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let coord = profile.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");

        let store = KeyringTipAnchorStore::new(&coord, &profile.audit_log_path);
        assert_eq!(
            store.load_anchor().expect("read anchor"),
            None,
            "nothing is anchored before the first row"
        );

        emit_keyring_key_written(
            &profile,
            "anchor-keywrite",
            "profile_rotate_attestation_key",
            KeyPurpose::AttestationHmac,
            &coord,
            None,
            "req-anchor-keywrite",
        );

        let anchored = store
            .load_anchor()
            .expect("read anchor")
            .expect("the row must be anchored");
        assert_eq!(
            anchored.entry_count, 2,
            "the row advanced the anchor past the open's boundary row"
        );
        assert_eq!(
            anchored.end_offset,
            std::fs::metadata(&profile.audit_log_path)
                .expect("log exists")
                .len(),
            "the anchor names the end of the row just written"
        );
    }

    /// `emit_keyring_key_written` writes exactly one `keyring_key_written` row
    /// through the real acquisition path (keyring loader → writer registry →
    /// append), recording the key purpose and keyring coordinates and NO public
    /// address for an HMAC-key rotation.
    #[test]
    #[serial]
    fn emit_keyring_key_written_writes_a_key_written_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile = Profile::builder_testnet("k34-emit", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");

        // Seed a real 32-byte chain-root key at the profile's audit coordinate.
        let coord = &profile.audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");

        let written = profile.mcp_nonce_key_alias.clone();
        emit_keyring_key_written(
            &profile,
            "k34-emit",
            "profile_rotate_nonce_key",
            KeyPurpose::NonceHmac,
            &written,
            None,
            "req-k34-1",
        );

        let file = std::fs::File::open(&profile.audit_log_path).expect("audit.jsonl exists");
        let rows: Vec<serde_json::Value> = std::io::BufReader::new(file)
            .lines()
            .map(|l| serde_json::from_str(&l.expect("line")).expect("valid JSON row"))
            .collect();

        assert_eq!(
            rows.len(),
            2,
            "the open's boundary row and one keyring_key_written row"
        );
        assert_eq!(rows[0]["kind"], "audit_entry_tags_started");
        assert_eq!(rows[1]["kind"], "keyring_key_written", "row kind");
        assert_eq!(rows[1]["key_purpose"], "nonce_hmac", "key purpose");
        assert!(
            rows[1].get("public_address").is_none(),
            "an HMAC-key rotation row carries no public address"
        );
    }

    /// The audit key loader `pool init` uses refuses a key equal to the owner
    /// public key in the older form, a G-strkey owner value, and an
    /// owner-namespace coordinate.
    #[test]
    #[serial]
    fn load_audit_hmac_key_refuses_owner_key_forms() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use base64::Engine as _;
        keyring_mock::install().expect("mock keyring");
        let name = "audit-emit-owner";
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        let put = |entry_ref: &KeyringEntryRef, value: &str| {
            keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
                .unwrap()
                .set_password(value)
                .unwrap();
        };
        let older_form = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x3e_u8; 32]);
        put(&profile.audit_log_hash_chain_key_id, &older_form);
        assert!(load_audit_hmac_key(&profile, name).is_ok());
        put(&KeyringEntryRef::default_owner_key(name), &older_form);
        let Err(err) = load_audit_hmac_key(&profile, name) else {
            panic!("the load refuses");
        };
        assert_eq!(err.code(), "validation.key_matches_owner_public_key");
        assert!(
            err.to_string().contains("audit_log_hash_chain_key_id"),
            "{err}"
        );

        put(
            &profile.audit_log_hash_chain_key_id,
            &stellar_agent_core::profile::owner_key::encode_owner_public_key(&[0x3e; 32]),
        );
        let Err(err) = load_audit_hmac_key(&profile, name) else {
            panic!("the load refuses");
        };
        assert!(err.to_string().contains("got 42"), "{err}");

        profile.audit_log_hash_chain_key_id =
            KeyringEntryRef::new("stellar-agent-owner-B", "default");
        keyring_mock::inject_error(
            "stellar-agent-owner-B",
            "default",
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("planted"))),
        )
        .unwrap();
        let Err(err) = load_audit_hmac_key(&profile, name) else {
            panic!("the load refuses");
        };
        assert_eq!(err.code(), "validation.key_matches_owner_public_key");
        assert!(
            matches!(
                keyring_core::Entry::new("stellar-agent-owner-B", "default")
                    .unwrap()
                    .get_password(),
                Err(keyring_core::Error::PlatformFailure(_))
            ),
            "the refusal comes before any read"
        );
    }

    /// Only a store without the entry means that no key exists yet. A read
    /// that finds no store carries the same code and stays an error.
    #[test]
    #[serial]
    fn absent_key_as_none_keeps_a_missing_store_an_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let profile = Profile::builder_testnet_named("absent-key", "s", "a", "n", "a").build();
        let read = || absent_key_as_none(load_audit_hmac_key(&profile, "absent-key"));
        assert!(read().expect("a missing entry is no error").is_none());

        let key = &profile.audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
            .expect("seed audit key");
        keyring_mock::inject_error(
            &key.service,
            &key.account,
            keyring_core::Error::NoDefaultStore,
        )
        .expect("inject");
        let error = read().expect_err("a missing store is an error");
        assert_eq!(error.code(), "auth.keyring_not_found");
    }

    #[test]
    #[serial]
    fn emit_keyring_key_written_skips_when_key_unminted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "k34-emit-unminted";
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.audit_log_path = dir.path().join("unminted-audit.jsonl");

        let written = profile.mcp_nonce_key_alias.clone();
        let logs = stellar_agent_test_support::log_capture::with_captured_logs(|| {
            emit_keyring_key_written(
                &profile,
                name,
                "profile_rotate_nonce_key",
                KeyPurpose::NonceHmac,
                &written,
                None,
                "req-k34-unminted",
            );
        });
        assert!(
            !profile.audit_log_path.exists(),
            "unminted key skips emission without creating the log file"
        );
        assert_eq!(
            logs.lines().filter(|line| line.contains("WARN")).count(),
            1,
            "must emit exactly one warning: {logs}"
        );
        assert!(logs.contains("KeyringKeyWritten"), "{logs}");
    }

    #[test]
    #[serial]
    fn emit_keyring_key_written_skips_when_writer_locked_or_binding_changed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        // 1. Locked writer hits KeyedAcquireError::Writer and warns once.
        let dir = tempfile::tempdir().expect("tmp dir");
        let locked_name = "k34-emit-locked";
        let mut locked_profile =
            Profile::builder_testnet_named(locked_name, "s", "a", "n", "a").build();
        locked_profile.audit_log_path = dir.path().join("locked-audit.jsonl");
        let coord = locked_profile.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");
        let _held = AuditWriter::open(locked_profile.audit_log_path.clone(), None)
            .expect("hold sidecar lock");

        let written = locked_profile.mcp_nonce_key_alias.clone();
        let logs = stellar_agent_test_support::log_capture::with_captured_logs(|| {
            emit_keyring_key_written(
                &locked_profile,
                locked_name,
                "profile_rotate_nonce_key",
                KeyPurpose::NonceHmac,
                &written,
                None,
                "req-k34-locked",
            );
        });
        assert_eq!(
            logs.lines().filter(|line| line.contains("WARN")).count(),
            1,
            "must emit exactly one warning on locked writer: {logs}"
        );
        assert!(logs.contains("audit.chain_key_unavailable"), "{logs}");
        assert!(logs.contains("KeyringKeyWritten"), "{logs}");
        drop(_held);

        // 2. Changed audit binding hits KeyedAcquireError::BindingChanged and warns once.
        let bind_name = "k34-emit-binding";
        let mut bind_profile =
            Profile::builder_testnet_named(bind_name, "s", "a", "n", "a").build();
        let original_path = dir.path().join("original.jsonl");
        bind_profile.audit_log_path = original_path;
        let bind_coord = bind_profile.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &bind_coord.service,
            &bind_coord.account,
        )
        .expect("seed binding audit key");
        let binding = stellar_agent_core::audit_log::AuditBinding::for_profile(&bind_profile);
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(bind_name)
            .store(&binding)
            .expect("write recorded binding");
        let moved_path = dir.path().join("moved.jsonl");
        bind_profile.audit_log_path = moved_path.clone();

        let logs = stellar_agent_test_support::log_capture::with_captured_logs(|| {
            emit_keyring_key_written(
                &bind_profile,
                bind_name,
                "profile_rotate_nonce_key",
                KeyPurpose::NonceHmac,
                &bind_profile.mcp_nonce_key_alias,
                None,
                "req-k34-binding",
            );
        });
        assert!(!moved_path.exists(), "changed binding creates no new file");
        assert_eq!(
            logs.lines().filter(|line| line.contains("WARN")).count(),
            1,
            "must emit exactly one warning on changed binding: {logs}"
        );
        assert!(logs.contains("audit.log_binding_changed"), "{logs}");
        assert!(logs.contains("KeyringKeyWritten"), "{logs}");
    }

    /// The key-write row acquires under `BindingCheck::Enforce`: on a
    /// persisted profile with a seeded key, emission records the absent audit
    /// binding.
    #[test]
    #[serial]
    fn emit_keyring_key_written_records_an_absent_binding() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let name = "k34-emit-records-binding";
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let coord = profile.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");

        emit_keyring_key_written(
            &profile,
            name,
            "profile_rotate_nonce_key",
            KeyPurpose::NonceHmac,
            &profile.mcp_nonce_key_alias,
            None,
            "req-k34-records-binding",
        );
        assert!(profile.audit_log_path.exists(), "the row is written");
        assert_eq!(
            stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(name)
                .load_raw()
                .expect("read binding"),
            Some(
                stellar_agent_core::audit_log::AuditBinding::for_profile(&profile)
                    .to_keyring_value()
            ),
            "the key-write row records an absent binding"
        );
    }
}
