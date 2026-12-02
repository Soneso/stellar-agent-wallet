#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::*;
use crate::policy_state::PersistedWindowStore;
use stellar_agent_core::approval::{PendingApproval, mainnet_fixtures::MainnetConsentFixture};

thread_local! {
    static ATTEMPTS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

pub(super) fn note_attempt() {
    ATTEMPTS.set(ATTEMPTS.get() + 1);
}

fn assert_attempts(wait: ProducerWait, expected: u32) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("producer.toml");
    let _guard = ApprovalProducer::acquire(&path, ProducerWait::Once).unwrap();
    ATTEMPTS.set(0);
    let start = std::time::Instant::now();
    let error = ApprovalProducer::acquire(&path, wait).unwrap_err();
    assert!(matches!(
        error,
        WalletError::Approval(ApprovalFailure::WriterLocked { .. })
    ));
    assert!(
        error.to_string().contains("retry the same business id"),
        "contention retains the retry instruction"
    );
    assert_eq!(
        ATTEMPTS.get(),
        expected,
        "the selected surface retry budget is exact"
    );
    assert!(
        start.elapsed() >= DEFAULT_RETRY_BACKOFF * (expected - 1),
        "each retry backs off"
    );
}

#[test]
fn cli_wait_policy_attempts_once() {
    assert_attempts(ProducerWait::Once, 1);
}

#[test]
fn mcp_wait_policy_attempts_five_times() {
    assert_attempts(ProducerWait::Bounded, 5);
}

fn binding() -> AttestationBinding<'static> {
    AttestationBinding::new("producer", "stellar:mainnet")
}

fn expectation(entry: &PendingApproval, kind: ApprovedKind) -> ApprovalExpectation {
    ApprovalExpectation {
        kind,
        subject: mainnet_consent_subject(entry, &binding()).unwrap(),
    }
}

fn cleanup(
    fixture: &MainnetConsentFixture,
    entry: &PendingApproval,
    expected: ApprovalExpectation,
    convention: SubjectKind,
    only_nonce: Option<&str>,
    now: u64,
) -> PendingApprovalStore {
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    if store.get(&entry.approval_nonce).is_none() {
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
    }
    drop(store);
    let producer = ApprovalProducer::acquire(&path, ProducerWait::Once).unwrap();
    let window = PersistedWindowStore::at_path(fixture.home().join("producer.window"));
    producer
        .remove_disposable_orphans(
            PendingApprovalStore::open(path).unwrap(),
            &ApprovalStatus::new(&window, fixture.profile()),
            expected,
            convention,
            &binding(),
            only_nonce,
            now,
        )
        .unwrap()
}

macro_rules! disposable {
    ($name:ident, $kind:ident) => {
        #[test]
        #[serial_test::serial]
        fn $name() {
            let fixture = MainnetConsentFixture::new("producer");
            let entry = fixture.entry(ApprovedKind::$kind, 300_000);
            let store = cleanup(
                &fixture,
                &entry,
                expectation(&entry, ApprovedKind::$kind),
                SubjectKind::EnvelopeText,
                None,
                entry.created_at_unix_ms,
            );
            assert!(
                store.get(&entry.approval_nonce).is_none(),
                "disposable orphan is removed"
            );
            drop(store);
            assert!(
                PendingApprovalStore::open(fixture.store_path())
                    .unwrap()
                    .get(&entry.approval_nonce)
                    .is_none(),
                "removal is persisted"
            );
        }
    };
}

disposable!(disposable_payment_is_removed, Payment);
disposable!(disposable_claim_is_removed, Claim);
disposable!(disposable_trustline_is_removed, Trustline);
disposable!(disposable_x402_is_removed, X402Payment);

macro_rules! retained {
    ($name:ident, $edit:expr) => {
        #[test]
        #[serial_test::serial]
        fn $name() {
            let fixture = MainnetConsentFixture::new("producer");
            let mut entry = fixture.payment(300_000);
            let mut expected = expectation(&entry, ApprovedKind::Payment);
            let mut convention = SubjectKind::EnvelopeText;
            let mut now = entry.created_at_unix_ms;
            ($edit)(&mut entry, &mut expected, &mut convention, &mut now);
            let store = cleanup(&fixture, &entry, expected, convention, None, now);
            assert_eq!(
                serde_json::to_value(store.get(&entry.approval_nonce)).unwrap(),
                serde_json::to_value(Some(&entry)).unwrap(),
                "foreign or retained work survives"
            );
        }
    };
}

retained!(
    other_classic_kind_survives,
    |_: &mut PendingApproval,
     expected: &mut ApprovalExpectation,
     _: &mut SubjectKind,
     _: &mut u64| {
        expected.kind = ApprovedKind::Claim;
    }
);
retained!(
    other_envelope_subject_survives,
    |_: &mut PendingApproval,
     expected: &mut ApprovalExpectation,
     _: &mut SubjectKind,
     _: &mut u64| {
        expected.subject[0] ^= 1;
    }
);
retained!(
    other_subject_convention_survives,
    |_: &mut PendingApproval,
     _: &mut ApprovalExpectation,
     convention: &mut SubjectKind,
     _: &mut u64| {
        *convention = SubjectKind::IntentDigest;
    }
);
retained!(
    attested_payload_survives,
    |entry: &mut PendingApproval, _: &mut ApprovalExpectation, _: &mut SubjectKind, _: &mut u64| {
        entry.attestation_blob_b64 = Some("retained-attestation".into());
    }
);
retained!(
    expired_payload_survives,
    |entry: &mut PendingApproval,
     _: &mut ApprovalExpectation,
     _: &mut SubjectKind,
     now: &mut u64| {
        *now = entry.expires_at_unix_ms;
    }
);
retained!(
    future_payload_survives,
    |entry: &mut PendingApproval,
     _: &mut ApprovalExpectation,
     _: &mut SubjectKind,
     now: &mut u64| {
        *now = entry.created_at_unix_ms - 1;
    }
);
retained!(
    inconsistent_payload_survives,
    |entry: &mut PendingApproval, _: &mut ApprovalExpectation, _: &mut SubjectKind, _: &mut u64| {
        if let ApprovalKind::PaymentSimulated {
            envelope_sha256_hex,
            ..
        } = &mut entry.kind
        {
            *envelope_sha256_hex = "00".repeat(32);
        }
    }
);

#[test]
#[serial_test::serial]
fn losing_nonce_scope_preserves_other_orphans() {
    let fixture = MainnetConsentFixture::new("producer");
    let entry = fixture.payment(300_000);
    let store = cleanup(
        &fixture,
        &entry,
        expectation(&entry, ApprovedKind::Payment),
        SubjectKind::EnvelopeText,
        Some("another-nonce"),
        entry.created_at_unix_ms,
    );
    assert_eq!(
        serde_json::to_value(store.get(&entry.approval_nonce)).unwrap(),
        serde_json::to_value(Some(&entry)).unwrap()
    );
    drop(store);
    let store = cleanup(
        &fixture,
        &entry,
        expectation(&entry, ApprovedKind::Payment),
        SubjectKind::EnvelopeText,
        Some(&entry.approval_nonce),
        entry.created_at_unix_ms,
    );
    assert!(store.get(&entry.approval_nonce).is_none());
}

#[test]
#[serial_test::serial]
fn x402_domain_and_protocol_are_exact() {
    use stellar_agent_core::approval::subject::{
        approval_subject_x402, approval_subject_x402_authenticated,
    };
    for authenticated in [false, true] {
        let fixture = MainnetConsentFixture::new("producer");
        let mut entry = MainnetConsentFixture::x402(300_000);
        let ApprovalKind::X402Payment {
            home_domain,
            intent_digest,
            ..
        } = &mut entry.kind
        else {
            panic!("x402");
        };
        *home_domain = Some("merchant.example".into());
        let foreign = if authenticated {
            approval_subject_x402_authenticated(intent_digest, "other.example")
        } else {
            approval_subject_x402(intent_digest)
        };
        let store = cleanup(
            &fixture,
            &entry,
            ApprovalExpectation {
                kind: ApprovedKind::X402Payment,
                subject: foreign,
            },
            SubjectKind::EnvelopeText,
            None,
            entry.created_at_unix_ms,
        );
        assert_eq!(
            serde_json::to_value(store.get(&entry.approval_nonce)).unwrap(),
            serde_json::to_value(Some(&entry)).unwrap()
        );
    }
}

#[test]
#[serial_test::serial]
fn bound_payloads_preserve_origin_clocks_and_terminal_metadata() {
    use stellar_agent_core::approval::store::PaymentRecoveryContext;
    use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting, caip2::Caip2};
    let fixture = MainnetConsentFixture::new("producer");
    let policy = fixture.current_policy();
    for (chain, setting) in [
        (Caip2::Mainnet, ProtectionSetting::MainnetEquivalent),
        (Caip2::Testnet, ProtectionSetting::MainnetEquivalent),
        (Caip2::Testnet, ProtectionSetting::Standard),
    ] {
        for disposition in [
            "active",
            "rejected",
            "consumed",
            "expired",
            "collected",
            "bad-link",
        ] {
            let path = fixture
                .home()
                .join(format!("{chain}-{setting}-{disposition}.toml"));
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = fixture.payment(300_000);
            store
                .bind_payment(
                    PaymentRecoveryContext {
                        profile: if disposition == "bad-link" {
                            "foreign-profile"
                        } else {
                            fixture.name()
                        },
                        chain,
                        requirements: ProtectionRequirements::derive(chain, Some(setting)).unwrap(),
                        policy: &policy,
                        operation: Some(([7; 16], entry.expires_at_unix_ms + 1000)),
                    },
                    entry.clone(),
                    entry.created_at_unix_ms,
                )
                .unwrap();
            drop(store);
            // Terminal metadata with a live payload is deliberately link-inconsistent.
            // Any binding, rather than successful recovery validation, excludes cleanup.
            let mut bytes = std::fs::read_to_string(&path).unwrap().replace(
                "disposition = \"active\"",
                &format!(
                    "disposition = \"{}\"",
                    if disposition == "bad-link" {
                        "active"
                    } else {
                        disposition
                    }
                ),
            );
            if disposition == "bad-link" {
                bytes = bytes.replace(
                    &format!("created = {}", entry.created_at_unix_ms),
                    &format!("created = {}", entry.created_at_unix_ms - 1),
                );
            }
            std::fs::write(&path, &bytes).unwrap();
            let producer = ApprovalProducer::acquire(&path, ProducerWait::Once).unwrap();
            let window = PersistedWindowStore::at_path(fixture.home().join("producer.window"));
            let profile = if chain.is_mainnet() {
                fixture.profile().clone()
            } else {
                stellar_agent_core::profile::schema::Profile::builder_testnet_named(
                    "producer",
                    "stellar-agent-signer-producer",
                    "default",
                    "nonce",
                    "nonce",
                )
                .protections(setting)
                .build()
            };
            let store = producer
                .remove_disposable_orphans(
                    PendingApprovalStore::open(path.clone()).unwrap(),
                    &ApprovalStatus::new(&window, &profile),
                    expectation(&entry, ApprovedKind::Payment),
                    SubjectKind::EnvelopeText,
                    &AttestationBinding::new(fixture.name(), chain.caip2_str()),
                    None,
                    entry.created_at_unix_ms,
                )
                .unwrap();
            assert_eq!(
                serde_json::to_value(store.get(&entry.approval_nonce)).unwrap(),
                serde_json::to_value(Some(&entry)).unwrap()
            );
            assert!(store.has_recovery_binding(&entry.approval_nonce));
            drop(store);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
        }
    }
}

#[test]
fn producer_path_contention_permissions_and_release() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.toml");
    let guard = ApprovalProducer::acquire(&path, ProducerWait::Once).unwrap();
    let lock_path = directory.path().join("profile.producer.lock");
    assert!(lock_path.is_file());
    let independent = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    assert!(matches!(
        HeldFileLock::try_lock(independent),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    assert!(matches!(
        ApprovalProducer::acquire(&path, ProducerWait::Once),
        Err(WalletError::Approval(ApprovalFailure::WriterLocked { .. }))
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(lock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    drop(guard);
    assert!(ApprovalProducer::acquire(&path, ProducerWait::Once).is_ok());
}

#[test]
fn producer_io_is_not_contention() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("profile.producer.lock")).unwrap();
    let error = ApprovalProducer::acquire(
        &directory.path().join("profile.toml"),
        ProducerWait::Bounded,
    )
    .unwrap_err();
    let io = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(directory.path().join("profile.producer.lock"))
        .unwrap_err();
    assert!(
        error.to_string().contains(&format!("{:?}", io.kind())),
        "typed refusal retains the I/O kind without leaking platform details"
    );
    assert_ne!(error.code(), "approval.writer_locked");
    assert!(matches!(
        error,
        WalletError::Approval(ApprovalFailure::RecordFailed { .. })
    ));
}

#[test]
fn producer_wait_policies_share_one_critical_section() {
    for first in [ProducerWait::Once, ProducerWait::Bounded] {
        for second in [ProducerWait::Once, ProducerWait::Bounded] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("producer.toml");
            let guard = ApprovalProducer::acquire(&path, first).unwrap();
            let (attempted, result) = std::sync::mpsc::channel();
            let (released, proceed) = std::sync::mpsc::channel();
            std::thread::scope(|scope| {
                let path = &path;
                scope.spawn(move || {
                    let error = ApprovalProducer::acquire(path, second).unwrap_err();
                    assert_eq!(error.code(), "approval.writer_locked");
                    attempted.send(()).unwrap();
                    proceed.recv().unwrap();
                    assert!(
                        ApprovalProducer::acquire(path, second).is_ok(),
                        "retry converges after the first producer leaves"
                    );
                });
                result.recv().unwrap();
                drop(guard);
                released.send(()).unwrap();
            });
        }
    }
}

#[test]
#[serial_test::serial]
fn authenticated_references_and_unreadable_status_preserve_payloads() {
    use crate::policy_state::{
        ApprovalRecorder, IntentSlot, OpenOutcome, OpenRequest, OperationAudit, OperationKind,
        OperationRecorder, OperationTool,
    };
    use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision};
    struct Rows;
    impl OperationAudit for Rows {
        fn append(&mut self, _: AuditEntry) -> Result<(), String> {
            Ok(())
        }
    }
    let fixture = MainnetConsentFixture::new("producer");
    let entry = fixture.payment(300_000);
    let expected = expectation(&entry, ApprovedKind::Payment);
    let window = PersistedWindowStore::at_path(fixture.home().join("producer.window"));
    let request = OpenRequest {
        business_id: Some(crate::policy_state::BusinessId::parse("producer").unwrap()),
        tool: OperationTool::CliPay,
        kind: OperationKind::Pay,
        intent: IntentSlot::Envelope {
            intent_digest: expected.subject,
            unsigned_envelope_sha256: expected.subject,
            max_time: 0,
        },
        envelope_xdr: match &entry.kind {
            ApprovalKind::PaymentSimulated {
                envelope_xdr_b64, ..
            } => Some(envelope_xdr_b64.clone()),
            _ => unreachable!(),
        },
        prepared_decision: None,
        rule_ttl_ms: Some(300_000),
    };
    let mut rows = Rows;
    let OpenOutcome::New(handle) =
        OperationRecorder::new(&window, fixture.profile(), &mut rows, "operation")
            .open(&request)
            .unwrap()
    else {
        panic!("new operation");
    };
    let facts = super::super::pending_approval_facts(
        &entry,
        &handle,
        ApprovedKind::Payment,
        expected.subject,
        300_000,
    );
    let record = ApprovalRecorder::new(&window, fixture.profile(), &mut rows, "approval")
        .open_pending(handle.id(), &facts, PolicyDecision::RequireApproval)
        .unwrap()
        .record;
    let store = cleanup(
        &fixture,
        &entry,
        expected,
        SubjectKind::EnvelopeText,
        None,
        entry.created_at_unix_ms,
    );
    assert!(
        store.get(&entry.approval_nonce).is_some(),
        "authenticated reference survives"
    );
    drop(store);
    let before = std::fs::read(fixture.store_path()).unwrap();
    ApprovalRecorder::new(&window, fixture.profile(), &mut rows, "revoke")
        .revoke(record.id)
        .unwrap();
    let retained = cleanup(
        &fixture,
        &entry,
        expected,
        SubjectKind::EnvelopeText,
        None,
        entry.created_at_unix_ms,
    );
    assert!(
        retained.get(&entry.approval_nonce).is_some(),
        "revoked durable history still names the payload"
    );
    drop(retained);
    assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
    std::fs::write(window.path(), "invalid authenticated state").unwrap();
    let producer = ApprovalProducer::acquire(&fixture.store_path(), ProducerWait::Once).unwrap();
    let result = producer.remove_disposable_orphans(
        PendingApprovalStore::open(fixture.store_path()).unwrap(),
        &ApprovalStatus::new(&window, fixture.profile()),
        expected,
        SubjectKind::EnvelopeText,
        &binding(),
        None,
        entry.created_at_unix_ms,
    );
    assert!(
        result.is_err(),
        "unreadable authenticated state is not absence"
    );
    assert_eq!(
        result.as_ref().err().unwrap().code(),
        "submission.record_unavailable",
        "authenticated failure retains its refusal code"
    );
    assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
    assert!(
        PendingApprovalStore::open(fixture.store_path()).is_ok(),
        "failed store is released"
    );
}

#[test]
#[serial_test::serial]
fn terminal_payloads_are_not_orphans() {
    use stellar_agent_core::approval::ConsumedOutcome;
    for consumed in [false, true] {
        let fixture = MainnetConsentFixture::new("producer");
        let entry = fixture.payment(300_000);
        let expected = expectation(&entry, ApprovedKind::Payment);
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        if consumed {
            store
                .record_sent_consumption(
                    &entry.approval_nonce,
                    &"01".repeat(32),
                    ConsumedOutcome::Confirmed,
                )
                .unwrap();
        } else {
            store
                .reject(&entry.approval_nonce, entry.created_at_unix_ms, 300_000)
                .unwrap();
        }
        drop(store);
        let before = std::fs::read(fixture.store_path()).unwrap();
        drop(cleanup(
            &fixture,
            &entry,
            expected,
            SubjectKind::EnvelopeText,
            None,
            entry.created_at_unix_ms,
        ));
        assert_eq!(
            std::fs::read(fixture.store_path()).unwrap(),
            before,
            "terminal payload and spent facts are unchanged"
        );
    }
}

#[test]
#[serial_test::serial]
fn clawback_opt_in_is_not_a_value_orphan() {
    let fixture = MainnetConsentFixture::new("producer");
    let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
        "stellar:mainnet".into(),
        "USD".into(),
        stellar_agent_core::approval::mainnet_fixtures::TRUSTLINE_ISSUER.into(),
        "1000".into(),
        300_000,
    )
    .unwrap();
    let store = cleanup(
        &fixture,
        &entry,
        expectation(&entry, ApprovedKind::Trustline),
        entry.subject_kind,
        None,
        entry.created_at_unix_ms,
    );
    assert!(
        store.get(&entry.approval_nonce).is_some(),
        "a live, subject-matching opt-in is outside value cleanup"
    );
}

fn persistence_failure(
    step: stellar_agent_core::approval::store::persist_test_seam::Step,
    removed: bool,
) {
    use stellar_agent_core::approval::store::persist_test_seam;
    let fixture = MainnetConsentFixture::new("producer");
    let path = fixture.home().join("failure").join("producer.toml");
    let entry = fixture.payment(300_000);
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    store
        .insert(entry.clone(), entry.created_at_unix_ms)
        .unwrap();
    drop(store);
    let parent = path.parent().unwrap().to_path_buf();
    let moved = fixture.home().join("surviving-image");
    let (from, to) = (parent.clone(), moved.clone());
    persist_test_seam::on_step(&path, step, move || std::fs::rename(from, to).unwrap());
    let producer = ApprovalProducer::acquire(&path, ProducerWait::Once).unwrap();
    let window = PersistedWindowStore::at_path(fixture.home().join("producer.window"));
    let result = producer.remove_disposable_orphans(
        PendingApprovalStore::open(path.clone()).unwrap(),
        &ApprovalStatus::new(&window, fixture.profile()),
        expectation(&entry, ApprovedKind::Payment),
        SubjectKind::EnvelopeText,
        &binding(),
        None,
        entry.created_at_unix_ms,
    );
    assert!(
        result.is_err(),
        "persistence failure is never reported as cleanup success"
    );
    std::fs::rename(moved, parent).unwrap();
    let reopened = PendingApprovalStore::open(path);
    assert!(reopened.is_ok(), "a failed cleanup releases the inbox lock");
    let store = reopened.unwrap();
    assert_eq!(
        store.get(&entry.approval_nonce).is_none(),
        removed,
        "reopen reads the surviving atomic image"
    );
}

#[test]
#[serial_test::serial]
fn cleanup_failure_before_rename_discards_store() {
    persistence_failure(
        stellar_agent_core::approval::store::persist_test_seam::Step::TemporarySynced,
        false,
    );
}

#[test]
#[serial_test::serial]
fn cleanup_failure_after_rename_discards_store() {
    persistence_failure(
        stellar_agent_core::approval::store::persist_test_seam::Step::Renamed,
        true,
    );
}

#[test]
#[serial_test::serial]
fn duplicate_nonce_payloads_survive() {
    let fixture = MainnetConsentFixture::new("producer");
    let entry = fixture.payment(300_000);
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    store
        .insert(entry.clone(), entry.created_at_unix_ms)
        .unwrap();
    drop(store);
    let file = std::fs::read_to_string(fixture.store_path()).unwrap();
    let start = file.find("[[pending]]").unwrap();
    let duplicate = file[start..].replacen(
        "approval_nonce =",
        "attestation_blob_b64 = \"retained attestation\"\napproval_nonce =",
        1,
    );
    std::fs::write(fixture.store_path(), format!("{file}\n{duplicate}")).unwrap();
    let before = std::fs::read(fixture.store_path()).unwrap();
    drop(cleanup(
        &fixture,
        &entry,
        expectation(&entry, ApprovedKind::Payment),
        SubjectKind::EnvelopeText,
        None,
        entry.created_at_unix_ms,
    ));
    assert_eq!(
        std::fs::read(fixture.store_path()).unwrap(),
        before,
        "nonce removal must not erase a protected duplicate"
    );
}

#[test]
fn cli_network_adapter_attempts_once() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("producer.toml");
    let _guard = ApprovalProducer::acquire(&path, ProducerWait::Once).unwrap();
    ATTEMPTS.set(0);
    let result = super::super::approval_producer_lock(&path);
    assert!(matches!(
        result,
        Err(WalletError::Approval(ApprovalFailure::WriterLocked { .. }))
    ));
    assert_eq!(ATTEMPTS.get(), 1, "the CLI adapter selects one attempt");
}

#[test]
fn producer_creates_and_preserves_lock_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("producer.toml");
    let acquired = ApprovalProducer::acquire(&path, ProducerWait::Once);
    assert!(
        acquired.is_ok(),
        "the producer creates its private lock file"
    );
    drop(acquired);
    let lock = path.with_extension("producer.lock");
    std::fs::write(&lock, "retained lock contents").unwrap();
    let acquired = ApprovalProducer::acquire(&path, ProducerWait::Once);
    assert!(acquired.is_ok(), "an existing lock file remains usable");
    assert_eq!(
        std::fs::read_to_string(lock).unwrap(),
        "retained lock contents",
        "acquisition never truncates the lock file"
    );
}

#[test]
#[serial_test::serial]
fn admitted_credit_muxed_and_contextual_payments_use_existing_subjects() {
    use stellar_agent_core::approval::{IntentAsset, fixtures};
    use stellar_agent_core::profile::caip2::Caip2;
    let fixture = MainnetConsentFixture::new("producer");
    let issuer = stellar_strkey::ed25519::PublicKey([3; 32]).to_string();
    let destination = stellar_strkey::ed25519::MuxedAccount {
        ed25519: [1; 32],
        id: 7,
    }
    .to_string();
    let envelope = fixtures::payment_envelope(
        &issuer,
        &destination,
        &format!("USD:{issuer}"),
        10,
        None,
        100,
        7,
    );
    let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    let classic = PendingApproval::new_payment_pending_until(
        envelope,
        "1000".into(),
        now,
        now + 300_000,
        now,
        None,
    )
    .unwrap();
    let contextual = fixtures::sac_payment_pending(
        Caip2::Mainnet,
        IntentAsset::Issued {
            code: "USD".into(),
            issuer: issuer.to_string(),
        },
    );
    for entry in [classic, contextual] {
        let store = cleanup(
            &fixture,
            &entry,
            expectation(&entry, ApprovedKind::Payment),
            SubjectKind::EnvelopeText,
            None,
            entry.created_at_unix_ms,
        );
        assert!(
            store.get(&entry.approval_nonce).is_none(),
            "admitted payment variants share exact subject classification"
        );
    }
}
