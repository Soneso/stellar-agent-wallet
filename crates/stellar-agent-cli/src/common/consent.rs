//! The shared sink for the operator rows the CLI writes: the consent rows of
//! the approval surfaces, and the halt and resume rows of `profile halt` and
//! `profile resume`.

use crate::commands::value_audit::KeyedAcquireError;
use std::sync::{Arc, Mutex};
use stellar_agent_core::approval::{DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF};
use stellar_agent_core::audit_log::{
    AuditOutbox, BindingCheck, KeyedAuditAccess, drain_lock_is_held,
    writer::{AuditWriter, WriterError},
};
use stellar_agent_core::{error::WalletError, profile::schema::Profile};

/// The keyed outbox for reservation and publication under this profile.
pub(crate) fn consent_outbox(profile: &Profile, name: &str) -> Result<AuditOutbox, WalletError> {
    stellar_agent_network::policy_state::approvals::consent_evidence_outbox(
        profile,
        name,
        BindingCheck::Enforce,
    )
}

/// Verifies the original receipt and handoff while admitted, then releases
/// both guards before constructing the durable publication. An entry whose
/// operation stores an authenticated canonical intent verifies as a consent
/// to that intent, any other entry as a consent to the record's envelope
/// subject.
pub(crate) fn publication_completion(
    pending: stellar_agent_core::approval::PendingApprovalStore,
    profile: &Profile,
    name: &str,
    nonce: &str,
    policy: &stellar_agent_core::mainnet::verified_policy::VerifiedPolicy,
    admission: stellar_agent_core::approval::presence_policy::PolicyAdmission,
) -> Result<stellar_agent_network::operation_entry::ConsentCompletion, WalletError> {
    use stellar_agent_core::approval::{
        AttestationBinding, load_attestation_key, verify_consent_publication,
        witness::{ApprovalExpectation, verify_approval_admitted, verify_intent_consent_admitted},
    };
    use stellar_agent_network::operation_entry::{
        consent_intent, operation_refusal, persisted_attestation, witnessed_publication_completion,
    };
    use stellar_agent_network::policy_state::{
        ApprovalStatus, ConsentPayload, ConsentRow, PersistedWindowStore,
    };
    let absent = || {
        WalletError::Approval(stellar_agent_core::ApprovalFailure::NotFound {
            detail: "the consent has no durable record or inbox entry".to_owned(),
        })
    };
    let window = PersistedWindowStore::for_profile(name);
    let record = ApprovalStatus::new(&window, profile)
        .find_by_nonce(nonce)
        .map_err(operation_refusal)?
        .ok_or_else(absent)?
        .record;
    let entry = pending.get(nonce).ok_or_else(absent)?;
    let attestation = persisted_attestation(&pending, nonce)?;
    let receipt = entry.mainnet_presence.clone().ok_or(WalletError::Approval(
        stellar_agent_core::ApprovalFailure::PresenceRequired,
    ))?;
    let now = stellar_agent_core::timefmt::now_unix_ms().map_err(|error| {
        WalletError::Approval(stellar_agent_core::ApprovalFailure::ClockError {
            detail: error.to_string(),
        })
    })?;
    // An authenticated stored intent verifies as an intent consent, as the
    // unpublished completion does; any other entry as an envelope consent.
    let witness = match consent_intent(&window, profile, entry, policy)? {
        Some(intent) => verify_intent_consent_admitted(
            &pending,
            profile,
            name,
            nonce,
            &attestation,
            &intent,
            policy,
            now,
            &admission,
        )?,
        None => verify_approval_admitted(
            &pending,
            profile,
            name,
            nonce,
            &attestation,
            &ApprovalExpectation {
                kind: record.kind,
                subject: record.subject,
            },
            policy,
            now,
            &admission,
        )?,
    };
    let key = load_attestation_key(
        &profile.attestation_key_id,
        &stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(name, profile),
    )?;
    let publication = verify_consent_publication(
        entry,
        &key,
        &AttestationBinding::new(name, profile.chain_id.caip2_str()),
    )?;
    let payload = ConsentPayload::new(
        attestation,
        receipt,
        entry.process_uid.clone(),
        ConsentRow::Written,
    );
    drop(pending);
    drop(admission);
    witnessed_publication_completion(&window, profile, witness, payload, &publication)
}

/// The sink an operator row is written through: the consent row of
/// `approve --id` and of the mainnet confirmation, and the halt and resume
/// rows of `profile halt` and `profile resume`.
pub(crate) enum OperatorRowSink {
    /// This process holds the keyed writer.
    Writer(Arc<Mutex<AuditWriter>>),
    /// A draining writer in another process holds the log.
    Outbox(AuditOutbox),
}

/// Returns `true` when an acquisition failure is contention for the writer's
/// sidecar lock, the one failure [`acquire_operator_row_sink`] retries and then
/// resolves by probing the drain lock.
///
/// Classified by the typed error. Every other failure, `audit.outbox_busy`
/// included, refuses the row.
fn is_sidecar_contention(error: &KeyedAcquireError) -> bool {
    matches!(error, KeyedAcquireError::Writer(WriterError::FileLocked))
}

/// Acquires the sink for an operator row.
///
/// The keyed writer is acquired through the registry, which drains any queued
/// rows at open. Sidecar contention is retried with the approval store's
/// bounded retry, since a CLI command's startup advisory holds the lock
/// briefly. Still locked, a probe of the drain lock through the carrier record
/// decides. The probe try-locks once. If it acquires the lock, it compares the
/// held identity with the carrier record before releasing it. Contention
/// returns a held result without a record check. Held means a draining writer
/// owns the log, such as a running MCP server, and the row is queued. Free means the holder does not drain, and the row is refused
/// with `audit.writer_locked`. A free drain lock file that is not the recorded
/// one refuses with its carrier code instead.
///
/// # Errors
///
/// The [`WalletError`] for any acquisition failure other than contention, and
/// for contention with a holder that does not drain.
pub(crate) fn acquire_operator_row_sink(
    profile: &Profile,
    profile_name: &str,
) -> Result<OperatorRowSink, WalletError> {
    let access = stellar_agent_network::audit_acquisition::keyed_access(
        profile,
        profile_name,
        BindingCheck::Enforce,
    )
    .map_err(|error| error.into_wallet_error(profile_name))?;
    let history = access.binding_history();
    let (key, anchor) = access.into_parts();
    let mut attempt = 0_u32;
    let contention = loop {
        attempt += 1;
        match stellar_agent_network::audit_acquisition::open_keyed(
            profile,
            profile_name,
            KeyedAuditAccess::new(key.clone(), Arc::clone(&anchor)).with_binding_history(history),
        ) {
            Ok(writer) => return Ok(OperatorRowSink::Writer(writer)),
            Err(error) if is_sidecar_contention(&error) => {
                if attempt >= DEFAULT_RETRY_ATTEMPTS {
                    break error;
                }
                std::thread::sleep(DEFAULT_RETRY_BACKOFF);
            }
            Err(error) => return Err(error.into_wallet_error(profile_name)),
        }
    };
    match drain_lock_is_held(
        &profile.audit_log_path,
        &stellar_agent_network::keyring::KeyringTipAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        ),
    ) {
        Ok(true) => Ok(OperatorRowSink::Outbox(AuditOutbox::for_log_keyed(
            &profile.audit_log_path,
            anchor,
            key,
        ))),
        Ok(false) => Err(contention.into_wallet_error(profile_name)),
        Err(error) => Err(KeyedAcquireError::Writer(error).into_wallet_error(profile_name)),
    }
}

#[cfg(test)]
mod tests {
    use stellar_agent_core::audit_log::AuditWriterRegistry;

    use super::*;

    #[test]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, clippy::panic, reason = "test assertions")]
    fn contended_sink_queues_a_tagged_row_with_the_loaded_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use base64::Engine as _;
        use stellar_agent_core::audit_log::AuditEntry;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::builder_testnet_named(
            "queued-key",
            "fixture",
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "nonce-fixture",
            "nonce-account",
        )
        .with_noop_engine()
        .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let coordinate = &profile.audit_log_hash_chain_key_id;
        let credential =
            keyring_core::Entry::new(&coordinate.service, &coordinate.account).unwrap();
        credential
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42; 32]))
            .unwrap();
        let access = stellar_agent_network::keyring::keyed_audit_access(
            &profile,
            "queued-key",
            BindingCheck::Enforce,
        )
        .unwrap();
        let mut holder = AuditWriter::open(profile.audit_log_path.clone(), Some(access)).unwrap();
        let sink = acquire_operator_row_sink(&profile, "queued-key").unwrap();
        let OperatorRowSink::Outbox(outbox) = sink else {
            panic!("the draining holder selects the outbox")
        };
        credential.delete_credential().unwrap();
        assert!(stellar_agent_network::keyring::load_hmac_key_32(coordinate).is_err());
        outbox
            .append(&AuditEntry::new_profile_resumed("fixture", true, "queued"))
            .unwrap();
        let bytes = std::fs::read(outbox.path()).unwrap();
        assert!(bytes.starts_with(b"{\"k\":\"row\",\"g\":0,\"s\":1,\"r\":0,"));
        assert_eq!(
            holder.drain_outbox().unwrap(),
            1,
            "the original key verifies the queued row"
        );
        let text = std::fs::read_to_string(&profile.audit_log_path).unwrap();
        let entry: AuditEntry = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        assert_eq!(entry.request_id, "queued");
    }

    /// A keyed profile fixture whose audit key is stored in the mock keyring.
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    fn keyed_profile(name: &str, dir: &tempfile::TempDir) -> Profile {
        use base64::Engine as _;
        let mut profile = Profile::builder_testnet_named(
            name,
            "fixture",
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "nonce-fixture",
            "nonce-account",
        )
        .with_noop_engine()
        .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let coordinate = &profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42; 32]))
            .unwrap();
        profile
    }

    fn anchor_store(profile: &Profile) -> stellar_agent_network::keyring::KeyringTipAnchorStore {
        stellar_agent_network::keyring::KeyringTipAnchorStore::new(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        )
    }

    /// Rows queued past the commitment while a draining writer holds the log
    /// form a tagged legacy suffix that verification, loss detection and the
    /// holder's drain all accept.
    #[test]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, clippy::panic, reason = "test assertions")]
    fn contended_enqueue_verifies_without_loss() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{AuditEntry, TipAnchorStore, check_outbox_commitment};
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let profile = keyed_profile("contended-suffix", &dir);
        let access = stellar_agent_network::keyring::keyed_audit_access(
            &profile,
            "contended-suffix",
            BindingCheck::Enforce,
        )
        .unwrap();
        let mut holder = AuditWriter::open(profile.audit_log_path.clone(), Some(access)).unwrap();
        let store = anchor_store(&profile);
        let commitment = store.load_outbox_state(1).unwrap();
        for id in ["first", "second"] {
            let OperatorRowSink::Outbox(outbox) =
                acquire_operator_row_sink(&profile, "contended-suffix").unwrap()
            else {
                panic!("the draining holder selects the outbox")
            };
            outbox
                .append(&AuditEntry::new_profile_resumed("fixture", true, id))
                .unwrap();
        }
        let queued = std::fs::read(stellar_agent_core::audit_log::outbox_path(
            &profile.audit_log_path,
        ))
        .unwrap();
        let text = std::str::from_utf8(&queued).unwrap();
        assert_eq!(text.lines().count(), 2);
        for (index, line) in text.lines().enumerate() {
            assert!(
                line.starts_with(&format!("{{\"k\":\"row\",\"g\":0,\"s\":{},", index + 1)),
                "{line}"
            );
        }
        assert_eq!(
            store.load_outbox_state(1).unwrap(),
            commitment,
            "the queue leaves the commitment"
        );
        check_outbox_commitment(&profile.audit_log_path, &store).unwrap();
        assert_eq!(holder.outbox_loss().unwrap(), None);
        assert_eq!(holder.drain_outbox().unwrap(), 2);
        let log = std::fs::read_to_string(&profile.audit_log_path).unwrap();
        let ids: Vec<_> = log
            .lines()
            .map(|line| serde_json::from_str::<AuditEntry>(line).unwrap().request_id)
            .collect();
        assert_eq!(&ids[ids.len() - 2..], ["first", "second"]);
    }

    /// Without a draining holder the sink is this process's own writer, which
    /// drains the queue and records the owner state itself.
    #[test]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, clippy::panic, reason = "test assertions")]
    fn a_standalone_writer_holder_keeps_direct_access() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{AuditEntry, TipAnchorStore};
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let profile = keyed_profile("standalone-holder", &dir);
        let access = stellar_agent_network::keyring::keyed_audit_access(
            &profile,
            "standalone-holder",
            BindingCheck::Enforce,
        )
        .unwrap();
        drop(AuditWriter::open(profile.audit_log_path.clone(), Some(access)).unwrap());
        let store = std::sync::Arc::new(anchor_store(&profile));
        AuditOutbox::for_log_keyed(
            &profile.audit_log_path,
            store.clone(),
            zeroize::Zeroizing::new([0x42; 32]),
        )
        .append(&AuditEntry::new_profile_resumed("fixture", true, "queued"))
        .unwrap();
        assert_eq!(store.load_outbox_owner_state(1).unwrap(), None);
        let sink = acquire_operator_row_sink(&profile, "standalone-holder").unwrap();
        let OperatorRowSink::Writer(writer) = sink else {
            panic!("a free log selects this process's writer")
        };
        assert!(
            store.load_outbox_owner_state(1).unwrap().is_some(),
            "the writer's open drain records the owner state"
        );
        crate::commands::value_audit::append_value_audit_row_strict(
            &mut writer.lock().unwrap(),
            "standalone-holder",
            AuditEntry::new_profile_resumed("fixture", true, "direct"),
        )
        .unwrap();
        drop(writer);
        AuditWriterRegistry::remove_for_test("standalone-holder");
        let log = std::fs::read_to_string(&profile.audit_log_path).unwrap();
        let ids: Vec<_> = log
            .lines()
            .map(|line| serde_json::from_str::<AuditEntry>(line).unwrap().request_id)
            .collect();
        assert_eq!(&ids[ids.len() - 2..], ["queued", "direct"]);
        let queue = std::fs::read(stellar_agent_core::audit_log::outbox_path(
            &profile.audit_log_path,
        ))
        .unwrap();
        assert!(
            queue.starts_with(b"{\"k\":\"gen\",\"g\":1,\"tag\":\""),
            "only the generation line remains"
        );
        assert_eq!(queue.iter().filter(|byte| **byte == b'\n').count(), 1);
    }

    /// The operator-row acquisition is classified by the typed writer error:
    /// only sidecar contention is retried and resolved through the drain lock.
    #[test]
    fn only_sidecar_contention_is_resolved_through_the_drain_lock() {
        assert!(is_sidecar_contention(&KeyedAcquireError::Writer(
            WriterError::FileLocked
        )));
        for refused in [
            KeyedAcquireError::KeyUnavailable(WalletError::Auth(
                stellar_agent_core::error::AuthError::KeyringNotFound {
                    cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
                },
            )),
            KeyedAcquireError::BindingChanged(WalletError::Validation(
                stellar_agent_core::error::ValidationError::AuditLogBindingChanged {
                    profile: "p".to_owned(),
                },
            )),
            KeyedAcquireError::Writer(WriterError::OutboxBusy),
            KeyedAcquireError::Writer(WriterError::OutboxUnusable {
                line: 1,
                column: 1,
                reason: "invalid JSON",
            }),
            KeyedAcquireError::Writer(WriterError::TipAnchorMismatch {
                expected_count: 2,
                expected_offset: 10,
                actual_len: 0,
                reason: "file is shorter than the anchor",
            }),
            KeyedAcquireError::Writer(WriterError::Io(std::io::Error::other("disk"))),
            KeyedAcquireError::Writer(WriterError::TipAnchorUnavailable),
            KeyedAcquireError::Writer(WriterError::HmacKeyMismatch {
                profile_name: "p".to_owned(),
            }),
        ] {
            assert!(!is_sidecar_contention(&refused), "{refused:?}");
        }
    }

    #[test]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, reason = "test assertions")]
    fn acquire_operator_row_sink_maps_access_and_non_contention_writer_errors() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();

        // 1. Unminted audit key maps through keyed_access -> into_wallet_error.
        let mut unminted = Profile::builder_testnet_named(
            "sink-unminted",
            "fixture",
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "nonce-fixture",
            "nonce-account",
        )
        .with_noop_engine()
        .build();
        unminted.audit_log_path = dir.path().join("unminted.jsonl");
        let unminted_err = acquire_operator_row_sink(&unminted, "sink-unminted")
            .err()
            .unwrap();
        assert_eq!(unminted_err.code(), "audit.chain_key_unavailable");
        assert!(matches!(
            unminted_err,
            WalletError::Validation(
                stellar_agent_core::error::ValidationError::AuditChainKeyUnavailable { .. }
            )
        ));

        // 2. Changed audit binding maps through keyed_access -> into_wallet_error.
        let mut repointed = keyed_profile("sink-binding", &dir);
        let binding = stellar_agent_core::audit_log::AuditBinding::for_profile(&repointed);
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile("sink-binding")
            .store(&binding)
            .unwrap();
        repointed.audit_log_path = dir.path().join("repointed.jsonl");
        let binding_err = acquire_operator_row_sink(&repointed, "sink-binding")
            .err()
            .unwrap();
        assert_eq!(binding_err.code(), "audit.log_binding_changed");

        // 3. Non-contention writer error (directory at log path) returns immediately
        // without falling back to the outbox.
        let mut bad_path = keyed_profile("sink-non-contention", &dir);
        bad_path.audit_log_path = dir.path().join("is-a-dir");
        std::fs::create_dir(&bad_path.audit_log_path).unwrap();
        let writer_err = acquire_operator_row_sink(&bad_path, "sink-non-contention")
            .err()
            .unwrap();
        assert_eq!(writer_err.code(), "audit.chain_key_unavailable");
        assert!(matches!(
            writer_err,
            WalletError::Validation(
                stellar_agent_core::error::ValidationError::AuditLogUnusable { .. }
            )
        ));
    }

    /// The operator row sink loads its access under `BindingCheck::Enforce`:
    /// on a persisted profile with a seeded key, acquiring the sink records the
    /// absent audit binding.
    #[test]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, reason = "test assertions")]
    fn acquire_operator_row_sink_records_an_absent_binding() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let name = "sink-records-binding";
        let profile = keyed_profile(name, &dir);

        let sink = acquire_operator_row_sink(&profile, name).unwrap();
        assert!(matches!(sink, OperatorRowSink::Writer(_)));
        assert_eq!(
            stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(name)
                .load_raw()
                .unwrap(),
            Some(
                stellar_agent_core::audit_log::AuditBinding::for_profile(&profile)
                    .to_keyring_value()
            ),
            "the operator row sink records an absent binding"
        );
    }
}
