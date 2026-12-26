//! The record of approvals already spent, in the keyring beside the
//! attestation key, so a restored approval file cannot be used again.

use rmcp::model::CallToolResult;
use stellar_agent_core::approval::{RuleApprovalSpentStore, SpentSet, approval_nonce_spent_marker};
use stellar_agent_core::policy::state_lock::{StateLockError, WindowStoreLock};
use stellar_agent_core::profile::schema::rule_approval_spent_entry_ref;

use crate::server::WalletServer;

/// The spent record under its lock, for an approval that is not spent.
///
/// Take it before the pending store's lock and never hold it across an await.
/// Store the marker before the approval releases a signature.
pub(super) struct LockedApprovalSpent<'a> {
    _lock: WindowStoreLock,
    record: SpentRecord<'a>,
    spent: SpentSet,
    marker: [u8; 32],
    profile: String,
}

struct SpentRecord<'a> {
    keyring: stellar_agent_network::keyring::KeyringRuleApprovalSpentStore,
    backend_override: Option<&'a dyn RuleApprovalSpentStore>,
}

impl SpentRecord<'_> {
    fn backend(&self) -> &dyn RuleApprovalSpentStore {
        self.backend_override.unwrap_or(&self.keyring)
    }

    fn load(&self) -> Result<SpentSet, ApprovalSpentError> {
        let value = self
            .backend()
            .load()
            .map_err(|_| ApprovalSpentError::Unavailable("it cannot be read"))?;
        SpentSet::parse(value.as_deref())
            .map_err(|_| ApprovalSpentError::Unavailable("it does not parse"))
    }
}

/// Why the spent record refuses an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ApprovalSpentError {
    Consumed,
    /// The record or its lock cannot be used, for this reason.
    Unavailable(&'static str),
}

impl ApprovalSpentError {
    pub(super) fn into_result(self, consumed: impl FnOnce() -> CallToolResult) -> CallToolResult {
        match self {
            Self::Consumed => consumed(),
            Self::Unavailable(reason) => unavailable(reason),
        }
    }
}

fn unavailable(reason: &'static str) -> CallToolResult {
    let error = stellar_agent_core::error::ApprovalFailure::SpentRecordUnavailable { reason };
    super::common::business_error_result(error.code(), error.to_string())
}

impl LockedApprovalSpent<'_> {
    /// Refuses an expiry at or below the record's clock floor, whose marker may
    /// already be pruned.
    pub(super) fn check_expiry(&self, expiry: u64) -> Result<(), CallToolResult> {
        if self.spent.lapsed(expiry) {
            return Err(super::common::approval_required_indistinguishable(
                &self.profile,
                super::common::SENDS_NONCE,
            ));
        }
        Ok(())
    }

    /// Marks the approval, and a `proposal` when given, as spent in one write.
    ///
    /// # Errors
    ///
    /// A marked proposal, a full record and a failed write refuse, and the
    /// caller must then release nothing. After a failed write the stored
    /// record is unknown, so the approval can be spent without a signature.
    pub(super) fn record(
        &mut self,
        proposal: Option<[u8; 32]>,
        expiry: u64,
        now: u64,
    ) -> Result<(), CallToolResult> {
        if let Some(marker) = proposal {
            if self.spent.contains(&marker) {
                return Err(super::common::rule_proposal_consumed_error());
            }
            self.spent
                .insert(marker, expiry, now)
                .map_err(|_| unavailable("it is full until an approval expires"))?;
        }
        self.spent
            .insert(self.marker, expiry, now)
            .map_err(|_| unavailable("it is full until an approval expires"))?;
        self.record
            .backend()
            .store(&self.spent.encode())
            .map_err(|_| unavailable("it cannot be written"))
    }
}

impl WalletServer {
    fn spent_record(&self) -> SpentRecord<'_> {
        SpentRecord {
            keyring: stellar_agent_network::keyring::KeyringRuleApprovalSpentStore::new(
                &self.profile.attestation_key_id,
            ),
            #[cfg(any(test, feature = "test-helpers"))]
            backend_override: self.rule_approval_spent_store_override.as_deref(),
            #[cfg(not(any(test, feature = "test-helpers")))]
            backend_override: None,
        }
    }

    /// Takes the spent record for `nonce` before the caller reads its payload.
    ///
    /// A marker found while another writer holds the lock still answers
    /// [`ApprovalSpentError::Consumed`]. A lock that is not acquired refuses.
    pub(super) fn lock_approval_spent(
        &self,
        nonce: &str,
    ) -> Result<LockedApprovalSpent<'_>, ApprovalSpentError> {
        let path = self.resolve_policy_window_state_path();
        let lock = (|| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|_| {
                    ApprovalSpentError::Unavailable("its lock directory cannot be created")
                })?;
            }
            WindowStoreLock::acquire_for_with_retry(
                &path,
                &rule_approval_spent_entry_ref(&self.profile.attestation_key_id),
            )
            .map_err(|error| match error {
                StateLockError::WriterLocked => ApprovalSpentError::Unavailable("it is busy"),
                _ => ApprovalSpentError::Unavailable("its lock cannot be opened"),
            })
        })();
        let record = self.spent_record();
        let spent = record.load()?;
        let profile = self.profile_name_for_approval();
        let marker =
            approval_nonce_spent_marker(&profile, self.context.chain_id.caip2_str(), nonce);
        if spent.contains(&marker) {
            return Err(ApprovalSpentError::Consumed);
        }
        Ok(LockedApprovalSpent {
            _lock: lock?,
            record,
            spent,
            marker,
            profile,
        })
    }

    /// Refuses an expiry at or below the record's clock floor, and a record
    /// that cannot be read.
    ///
    /// The floor never moves back, so this read needs no lock. It does not
    /// look for a spent marker; [`WalletServer::lock_approval_spent`] does.
    pub(super) fn check_approval_floor(&self, expiry: u64) -> Result<(), CallToolResult> {
        let required = || {
            super::common::approval_required_indistinguishable(
                &self.profile_name_for_approval(),
                super::common::SENDS_NONCE,
            )
        };
        let spent = self.spent_record().load().map_err(|_| required())?;
        if spent.lapsed(expiry) {
            return Err(required());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn check_approval_spent(
        &self,
        nonce: &str,
        expiry: Option<u64>,
    ) -> Result<(), CallToolResult> {
        let spent = self
            .lock_approval_spent(nonce)
            .map_err(|err| err.into_result(super::common::approval_consumed_error))?;
        expiry.map_or(Ok(()), |expiry| spent.check_expiry(expiry))
    }

    #[cfg(test)]
    pub(crate) fn record_approval_spent(
        &self,
        nonce: &str,
        expiry: u64,
        now: u64,
    ) -> Result<(), CallToolResult> {
        let mut spent = self
            .lock_approval_spent(nonce)
            .map_err(|err| err.into_result(super::common::approval_consumed_error))?;
        spent.check_expiry(expiry)?;
        spent.record(None, expiry, now)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::{Arc, atomic::Ordering};
    use stellar_agent_core::approval::InMemoryRuleApprovalSpentStore;

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn locked_record_persists_both_domains_under_one_lock() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let backend = Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(backend.clone());
        let path = server.resolve_policy_window_state_path();
        let coordinate = rule_approval_spent_entry_ref(&server.profile.attestation_key_id);
        let mut session = server.lock_approval_spent("nonce").unwrap();
        assert!(WindowStoreLock::acquire_for(&path, &coordinate).is_err());
        let proposal = [7; 32];
        session.record(Some(proposal), 100, 10).unwrap();
        assert!(WindowStoreLock::acquire_for(&path, &coordinate).is_err());
        let record = SpentSet::parse(backend.load().unwrap().as_deref()).unwrap();
        assert!(record.contains(&proposal));
        assert!(record.contains(&approval_nonce_spent_marker(
            &server.profile_name_for_approval(),
            "stellar:testnet",
            "nonce",
        )));
        drop(session);
        assert!(WindowStoreLock::acquire_for(&path, &coordinate).is_ok());
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn locked_record_refuses_proposal_replay_and_partial_capacity() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let backend = Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(backend.clone());
        let mut record = SpentSet::default();
        record.insert([7; 32], 100, 10).unwrap();
        let before = record.encode();
        backend.store(&before).unwrap();
        let result = server
            .lock_approval_spent("nonce")
            .unwrap()
            .record(Some([7; 32]), 100, 10)
            .unwrap_err();
        assert_eq!(
            super::super::common::assert_business_envelope(&result).0,
            "policy.approval_consumed"
        );
        assert_eq!(backend.load().unwrap(), Some(before));
        for count in [15, 16] {
            let mut record = SpentSet::default();
            for index in 0..count {
                record.insert([index as u8; 32], 100, 10).unwrap();
            }
            let before = record.encode();
            backend.store(&before).unwrap();
            let result = server
                .lock_approval_spent("nonce")
                .unwrap()
                .record(Some([90; 32]), 100, 10)
                .unwrap_err();
            assert_eq!(
                super::super::common::assert_business_envelope(&result).0,
                "approval.spent_record_unavailable"
            );
            assert_eq!(
                backend.load().unwrap(),
                Some(before),
                "capacity never publishes half a pair"
            );
        }
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn busy_record_requires_matching_nonce_evidence() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let profile = server.profile_name_for_approval();
        for markers in [
            None,
            Some(vec![]),
            Some(vec![approval_nonce_spent_marker(
                "foreign",
                "stellar:testnet",
                "nonce",
            )]),
            Some(vec![approval_nonce_spent_marker(
                &profile,
                "stellar:mainnet",
                "nonce",
            )]),
            Some(vec![approval_nonce_spent_marker(
                &profile,
                "stellar:testnet",
                "other",
            )]),
            Some(vec![
                stellar_agent_core::approval::rule_approval_spent_marker(
                    &profile,
                    "stellar:testnet",
                    "nonce",
                    &[7; 32],
                ),
            ]),
        ] {
            let backend = Arc::new(InMemoryRuleApprovalSpentStore::default());
            server.rule_approval_spent_store_override = Some(backend.clone());
            let session = server.lock_approval_spent("nonce").unwrap();
            let mut record = SpentSet::default();
            if let Some(markers) = markers {
                for marker in markers {
                    record.insert(marker, 100, 10).unwrap();
                }
                backend.store(&record.encode()).unwrap();
            }
            assert_eq!(
                server.lock_approval_spent("nonce").err().unwrap(),
                ApprovalSpentError::Unavailable("it is busy"),
                "missing, empty or foreign evidence cannot prove consumption"
            );
            record
                .insert(
                    approval_nonce_spent_marker(&profile, "stellar:testnet", "nonce"),
                    100,
                    10,
                )
                .unwrap();
            backend.store(&record.encode()).unwrap();
            assert_eq!(
                server.lock_approval_spent("nonce").err().unwrap(),
                ApprovalSpentError::Consumed
            );
            drop(session);
        }
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn busy_record_refuses_malformed_evidence() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let backend = Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(backend.clone());
        let _session = server.lock_approval_spent("nonce").unwrap();
        assert!(server.check_approval_floor(u64::MAX).is_ok());
        backend.store("malformed").unwrap();
        assert_eq!(
            server.lock_approval_spent("nonce").err().unwrap(),
            ApprovalSpentError::Unavailable("it does not parse")
        );
        assert_floor_refuses(&server);
    }

    /// The floor check answers an unusable record with the approval-required
    /// refusal, whatever the expiry.
    fn assert_floor_refuses(server: &WalletServer) {
        let refusal = server.check_approval_floor(u64::MAX).unwrap_err();
        assert_eq!(
            super::super::common::assert_business_envelope(&refusal).0,
            "policy.approval_required"
        );
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn busy_record_refuses_unreadable_evidence() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let backend = Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(backend.clone());
        let mut session = server.lock_approval_spent("nonce").unwrap();
        session.record(None, 100, 10).unwrap();
        assert!(server.check_approval_floor(u64::MAX).is_ok());
        backend.fail_read.store(true, Ordering::SeqCst);
        assert_eq!(
            server.lock_approval_spent("nonce").err().unwrap(),
            ApprovalSpentError::Unavailable("it cannot be read")
        );
        assert_floor_refuses(&server);
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn locked_record_refuses_a_busy_or_uncreatable_lock() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let session = server.lock_approval_spent("nonce").unwrap();
        let err = server.lock_approval_spent("other").err().unwrap();
        assert_eq!(err, ApprovalSpentError::Unavailable("it is busy"));
        let (code, message, _) = super::super::common::assert_business_envelope(
            &err.into_result(super::super::common::approval_consumed_error),
        );
        assert_eq!(code, "approval.spent_record_unavailable");
        assert!(message.contains("it is busy"), "{message}");
        drop(session);
        let file = fixture.dir.path().join("not-a-directory");
        std::fs::write(&file, "fixture").unwrap();
        server.policy_window_state_path_override = Some(file.join("state"));
        let err = server.lock_approval_spent("other").err().unwrap();
        assert_eq!(
            err,
            ApprovalSpentError::Unavailable("its lock directory cannot be created")
        );
        let (code, message, _) = super::super::common::assert_business_envelope(
            &err.into_result(super::super::common::approval_consumed_error),
        );
        assert_eq!(code, "approval.spent_record_unavailable");
        assert!(
            message.contains("its lock directory cannot be created"),
            "{message}"
        );
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn lock_io_failure_preserves_evidence_precedence() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let backend = Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(backend.clone());
        let original = server.resolve_policy_window_state_path();
        let coordinate = rule_approval_spent_entry_ref(&server.profile.attestation_key_id);
        let file = fixture.dir.path().join("not-a-directory");
        std::fs::write(&file, "fixture").unwrap();
        let lock_path =
            stellar_agent_core::policy::state_lock::window_lock_path(&original, &coordinate);
        std::fs::create_dir_all(&lock_path).unwrap();
        for (path, reason) in [
            (file.join("state"), "its lock directory cannot be created"),
            (original, "its lock cannot be opened"),
        ] {
            server.policy_window_state_path_override = Some(path);
            backend.store(&SpentSet::default().encode()).unwrap();
            assert_eq!(
                server.lock_approval_spent("nonce").err().unwrap(),
                ApprovalSpentError::Unavailable(reason)
            );
            let mut record = SpentSet::default();
            record
                .insert(
                    approval_nonce_spent_marker(
                        &server.profile_name_for_approval(),
                        "stellar:testnet",
                        "nonce",
                    ),
                    100,
                    10,
                )
                .unwrap();
            backend.store(&record.encode()).unwrap();
            assert_eq!(
                server.lock_approval_spent("nonce").err().unwrap(),
                ApprovalSpentError::Consumed
            );
        }
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn nonce_spend_persists_before_releasing_and_survives_restart() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let server = fixture.server();
        server.check_approval_spent("nonce", Some(100)).unwrap();
        server.record_approval_spent("nonce", 100, 10).unwrap();
        drop(server);
        let server = fixture.server();
        for result in [
            server.check_approval_spent("nonce", None),
            server.record_approval_spent("nonce", 100, 10),
        ] {
            assert_eq!(
                super::super::common::assert_business_envelope(&result.unwrap_err()).0,
                "policy.approval_consumed"
            );
        }
        server.check_approval_spent("other", Some(100)).unwrap();
        server.record_approval_spent("other", 200, 101).unwrap();
        assert_eq!(
            super::super::common::assert_business_envelope(
                &server.check_approval_spent("nonce", Some(100)).unwrap_err()
            )
            .0,
            "policy.approval_required"
        );
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn unavailable_nonce_record_never_releases_authority() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let backend = Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(backend.clone());
        for failure in [
            &backend.fail_read,
            &backend.fail_write,
            &backend.fail_after_write,
        ] {
            failure.store(true, Ordering::SeqCst);
            let result = server.record_approval_spent("nonce", 100, 10).unwrap_err();
            assert_eq!(
                super::super::common::assert_business_envelope(&result).0,
                "approval.spent_record_unavailable"
            );
            failure.store(false, Ordering::SeqCst);
        }
        assert_eq!(
            super::super::common::assert_business_envelope(
                &server.check_approval_spent("nonce", None).unwrap_err()
            )
            .0,
            "policy.approval_consumed"
        );
        backend.store("malformed").unwrap();
        assert_eq!(
            super::super::common::assert_business_envelope(
                &server.check_approval_spent("other", None).unwrap_err()
            )
            .0,
            "approval.spent_record_unavailable"
        );
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn sep43_spent_guard_precedes_the_pending_lock() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let approvals = fixture.dir.path().join("approvals");
        server.set_approval_dir_for_test(approvals.clone());
        let backend = Arc::new(InMemoryRuleApprovalSpentStore::default());
        let mut spent = SpentSet::default();
        spent
            .insert(
                approval_nonce_spent_marker(
                    &server.profile_name_for_approval(),
                    "stellar:testnet",
                    "nonce",
                ),
                u64::MAX,
                1,
            )
            .unwrap();
        backend.store(&spent.encode()).unwrap();
        server.rule_approval_spent_store_override = Some(backend);
        let _held = stellar_agent_core::approval::PendingApprovalStore::open(
            approvals.join(format!("{}.toml", server.profile_name_for_approval())),
        )
        .unwrap();
        let xdr = crate::tools::sep43_effects::tests::bump_sequence([0; 32]);
        let result = server.sep43_spend_approval("nonce", &xdr).unwrap_err();
        let (code, message, _) = super::super::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_consumed");
        assert_eq!(
            message,
            super::super::common::assert_business_envelope(
                &super::super::common::approval_consumed_error()
            )
            .1
        );
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn sep43_spend_propagates_spent_record_unavailable() {
        use stellar_agent_core::approval::{PendingApproval, PendingApprovalStore};
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let dir = fixture.dir.path().join("approvals");
        server.set_approval_dir_for_test(dir.clone());
        let path = dir.join(format!("{}.toml", server.profile_name_for_approval()));
        let entry = PendingApproval::new_payment_pending(
            "xdr".to_owned(),
            b"bytes",
            fixture.account.clone(),
            1,
            "XLM".to_owned(),
            None,
            100,
            1,
            stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
            300_000,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        let now = entry.created_at_unix_ms;
        PendingApprovalStore::open(path.clone())
            .unwrap()
            .insert(entry, now)
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let backend = Arc::new(InMemoryRuleApprovalSpentStore::default());
        backend.fail_read.store(true, Ordering::SeqCst);
        server.rule_approval_spent_store_override = Some(backend);
        let xdr = crate::tools::sep43_effects::tests::bump_sequence([0; 32]);
        let result = server.sep43_spend_approval(&nonce, &xdr).unwrap_err();
        let (code, message, _) = super::super::common::assert_business_envelope(&result);
        assert_eq!(code, "approval.spent_record_unavailable");
        assert!(message.contains("it cannot be read"), "{message}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn sep43_nonce_spend_survives_payload_collection_and_restoration() {
        use stellar_agent_core::approval::{PendingApproval, PendingApprovalStore};
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let dir = fixture.dir.path().join("approvals");
        server.set_approval_dir_for_test(dir.clone());
        let path = dir.join(format!("{}.toml", server.profile_name_for_approval()));
        let entry = PendingApproval::new_payment_pending(
            "xdr".to_owned(),
            b"bytes",
            fixture.account.clone(),
            1,
            "XLM".to_owned(),
            None,
            100,
            1,
            stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
            300_000,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        let now = server.clock.now_unix_ms().unwrap();
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store.insert(entry, now).unwrap();
        }
        let snapshot = std::fs::read(&path).unwrap();
        let xdr = crate::tools::sep43_effects::tests::bump_sequence([0; 32]);
        server.clock = Arc::new(stellar_agent_core::timefmt::MockClock::new(|| {
            Err(
                stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                    detail: "clock unavailable".to_owned(),
                    source: None,
                },
            )
        }));
        let refused = server.sep43_spend_approval(&nonce, &xdr).unwrap_err();
        assert_eq!(
            super::super::common::assert_business_envelope(&refused).0,
            "submission.record_unavailable"
        );
        server.check_approval_spent(&nonce, None).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), snapshot);
        let expiry = PendingApprovalStore::open(path.clone())
            .unwrap()
            .get(&nonce)
            .unwrap()
            .expires_at_unix_ms;
        server.clock = Arc::new(stellar_agent_core::timefmt::MockClock::new(move || {
            Ok(expiry)
        }));
        let result = server.sep43_spend_approval(&nonce, &xdr).unwrap_err();
        assert_eq!(
            super::super::common::assert_business_envelope(&result).0,
            "policy.approval_required"
        );
        server.check_approval_spent(&nonce, None).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), snapshot);
        server.clock = Arc::new(stellar_agent_core::timefmt::MockClock::new(move || Ok(now)));
        server.sep43_spend_approval(&nonce, &xdr).unwrap();
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store.allow_collection_with(|_| true);
            assert_eq!(store.gc_expired_and_consumed(now).unwrap(), 1);
        }
        for state in ["collected", "deleted", "restored"] {
            if state == "deleted" {
                std::fs::remove_file(&path).unwrap();
            } else if state == "restored" {
                std::fs::write(&path, &snapshot).unwrap();
            }
            let result = server.sep43_spend_approval(&nonce, &xdr).unwrap_err();
            assert_eq!(
                super::super::common::assert_business_envelope(&result).0,
                "policy.approval_consumed"
            );
        }
    }
    fn terminal_spend_case(consumed: bool, expired: bool, protected_floor: bool, expected: &str) {
        use stellar_agent_core::approval::{
            ApprovalKind, ConsumedOutcome, PendingApproval, PendingApprovalStore,
        };
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut server = fixture.server();
        let dir = fixture.dir.path().join("approvals");
        server.set_approval_dir_for_test(dir.clone());
        let path = dir.join(format!("{}.toml", server.profile_name_for_approval()));
        let mut entry = PendingApproval::new_payment_pending(
            "xdr".to_owned(),
            b"bytes",
            fixture.account.clone(),
            1,
            "XLM".to_owned(),
            None,
            100,
            1,
            stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
            300_000,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        let now = entry.created_at_unix_ms;
        let expiry = entry.expires_at_unix_ms;
        entry.kind = if consumed {
            ApprovalKind::Consumed {
                original_kind_name: "PaymentSimulated".to_owned(),
                tx_hash: "ab".repeat(32),
                outcome: ConsumedOutcome::Unknown,
            }
        } else {
            ApprovalKind::Rejected {
                original_kind_name: "PaymentSimulated".to_owned(),
            }
        };
        PendingApprovalStore::open(path.clone())
            .unwrap()
            .insert(entry, now)
            .unwrap();
        server.clock = Arc::new(stellar_agent_core::timefmt::MockClock::new(move || {
            Ok(if expired { expiry } else { now })
        }));
        if protected_floor {
            let backend = Arc::new(InMemoryRuleApprovalSpentStore::default());
            let mut spent = SpentSet::default();
            spent.insert([9; 32], u64::MAX, expiry).unwrap();
            backend.store(&spent.encode()).unwrap();
            server.rule_approval_spent_store_override = Some(backend);
        }
        let before = std::fs::read(&path).unwrap();
        let xdr = crate::tools::sep43_effects::tests::bump_sequence([0; 32]);
        let result = server.sep43_spend_approval(&nonce, &xdr).unwrap_err();
        assert_eq!(
            super::super::common::assert_business_envelope(&result).0,
            expected
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        server.check_approval_spent(&nonce, None).unwrap();
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn sep43_live_rejection_precedes_marker_write() {
        terminal_spend_case(false, false, false, "policy.approval_rejected");
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn sep43_legacy_consumption_precedes_marker_write() {
        terminal_spend_case(true, false, false, "policy.approval_consumed");
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn sep43_protected_floor_precedes_rejection() {
        terminal_spend_case(false, false, true, "policy.approval_required");
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn sep43_expiry_precedes_terminal_payload_kind() {
        terminal_spend_case(false, true, false, "policy.approval_required");
        terminal_spend_case(true, true, false, "policy.approval_required");
    }
}
