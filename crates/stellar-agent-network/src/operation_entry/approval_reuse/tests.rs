#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::*;
use crate::policy_state::PersistedWindowStore;
use stellar_agent_core::approval::{PendingApproval, mainnet_fixtures::MainnetConsentFixture};

struct WinnerFixture {
    fixture: MainnetConsentFixture,
    profile: stellar_agent_core::profile::Profile,
    window: PersistedWindowStore,
    handle: OperationHandle,
    entry: PendingApproval,
    expected: ApprovalExpectation,
}

impl WinnerFixture {
    fn new(kind: ApprovedKind, canonical: bool) -> Self {
        Self::on_chain(kind, canonical, false)
    }

    fn on_chain(kind: ApprovedKind, canonical: bool, testnet: bool) -> Self {
        use crate::policy_state::{
            ApprovalRecorder, IntentSlot, OpenOutcome, OpenRequest, OperationAudit, OperationKind,
            OperationRecorder, OperationTool,
        };
        struct Rows;
        impl OperationAudit for Rows {
            fn append(
                &mut self,
                _: stellar_agent_core::audit_log::AuditEntry,
            ) -> Result<(), String> {
                Ok(())
            }
        }
        let fixture = MainnetConsentFixture::new("producer");
        let profile = if testnet {
            stellar_agent_core::profile::Profile::builder_testnet_named(
                "producer",
                "stellar-agent-signer-producer",
                "default",
                "nonce",
                "nonce",
            )
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .build()
        } else {
            fixture.profile().clone()
        };
        let (entry, canonical_intent) = if canonical {
            let (entry, intent) = fixture.intent_payment(300_000);
            (entry, Some(intent))
        } else {
            (fixture.entry(kind, 300_000), None)
        };
        let expected = expectation(&entry, kind);
        let envelope = match &entry.kind {
            ApprovalKind::PaymentSimulated {
                envelope_xdr_b64, ..
            }
            | ApprovalKind::ClaimSimulated {
                envelope_xdr_b64, ..
            }
            | ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64, ..
            } => Some(envelope_xdr_b64.clone()),
            _ => None,
        };
        let intent = if let Some(intent) = canonical_intent {
            IntentSlot::Canonical {
                intent_digest: *intent.digest().as_bytes(),
                intent: serde_json::to_value(intent).unwrap(),
            }
        } else if let ApprovalKind::X402Payment {
            intent_digest,
            asset,
            payee,
            amount,
            ..
        } = &entry.kind
        {
            IntentSlot::X402 {
                intent_digest: *intent_digest,
                intent: crate::policy_state::operations::X402Intent {
                    network: "stellar:mainnet".into(),
                    asset: asset.clone(),
                    payer: MainnetConsentFixture::x402_payer(),
                    pay_to: payee.clone(),
                    amount: amount.clone(),
                },
            }
        } else {
            IntentSlot::Envelope {
                intent_digest: [9; 32],
                unsigned_envelope_sha256: expected.subject,
                max_time: 0,
            }
        };
        let window = PersistedWindowStore::at_path(fixture.home().join("winner.window"));
        let (tool, operation_kind) = match kind {
            ApprovedKind::Payment => (OperationTool::CliPay, OperationKind::Pay),
            ApprovedKind::Claim => (OperationTool::CliClaim, OperationKind::Claim),
            ApprovedKind::Trustline => (OperationTool::CliTrustline, OperationKind::Trustline),
            ApprovedKind::X402Payment => {
                (OperationTool::X402CreatePayment, OperationKind::X402Payment)
            }
            _ => unreachable!("serializable durable kind"),
        };
        let OpenOutcome::New(handle) =
            OperationRecorder::new(&window, &profile, &mut Rows, "winner")
                .open(&OpenRequest {
                    business_id: Some(crate::policy_state::BusinessId::parse("winner").unwrap()),
                    tool,
                    kind: operation_kind,
                    intent,
                    envelope_xdr: envelope,
                    prepared_decision: None,
                    rule_ttl_ms: Some(300_000),
                })
                .unwrap()
        else {
            panic!("new operation")
        };
        ApprovalRecorder::new(&window, &profile, &mut Rows, "winner")
            .open_pending(
                handle.id(),
                &super::super::pending_approval_facts(
                    &entry,
                    &handle,
                    kind,
                    expected.subject,
                    300_000,
                ),
                stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
            )
            .unwrap();
        let result = Self {
            fixture,
            profile,
            window,
            handle,
            entry,
            expected,
        };
        result.replace(result.entry.clone());
        result
    }

    fn replace(&self, entry: PendingApproval) {
        let mut inbox = PendingApprovalStore::open(self.fixture.store_path()).unwrap();
        inbox.remove(&self.entry.approval_nonce).unwrap();
        inbox.insert(entry, self.entry.created_at_unix_ms).unwrap();
    }

    fn change_record(&self, change: impl FnOnce(&mut serde_json::Value)) {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        const TAG_BYTES: usize = 32;
        let bytes = std::fs::read(self.window.path()).unwrap();
        let mut wire: serde_json::Value = serde_json::from_slice(&bytes[TAG_BYTES..]).unwrap();
        change(&mut wire);
        let mut changed = vec![0; TAG_BYTES];
        changed.extend(serde_json::to_vec(&wire).unwrap());
        std::fs::write(self.window.path(), changed).unwrap();
        // Seal the edited fixture with a mock key and a supported numeric generation.
        let coordinate = &self.profile.policy_window_state_key_id;
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode([8_u8; 32]))
            .unwrap();
        keyring_core::Entry::new(
            &coordinate.service,
            &format!("{}-generation", coordinate.account),
        )
        .unwrap()
        .set_password(&wire["generation"].as_u64().unwrap().to_string())
        .unwrap();
        self.window.resign(&self.profile, &[8; 32]).unwrap();
    }

    fn validate(
        &self,
        now: u64,
        interval: Option<(u64, u64)>,
    ) -> Result<PendingApproval, ApprovalWinnerError> {
        validate_approval_winner(
            &mut PendingApprovalStore::open(self.fixture.store_path()).unwrap(),
            &ApprovalStatus::new(&self.window, &self.profile),
            &self.handle,
            self.expected,
            &AttestationBinding::new(self.fixture.name(), self.profile.chain_id.caip2_str()),
            interval,
            now,
        )
    }
}

#[test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn missing_payload_expired_record_refuses_after_restart() {
    for (kind, canonical) in [
        (ApprovedKind::Payment, false),
        (ApprovedKind::Payment, true),
        (ApprovedKind::Claim, false),
        (ApprovedKind::Trustline, false),
        (ApprovedKind::X402Payment, false),
    ] {
        let fx = WinnerFixture::new(kind, canonical);
        let now = fx.entry.expires_at_unix_ms;
        let _clock = crate::clock::set_now_ms_for_test(now);
        assert!(matches!(
            fx.validate(now, None),
            Err(ApprovalWinnerError::Inbox(ApprovalError::Expired))
        ));
        PendingApprovalStore::open(fx.fixture.store_path())
            .unwrap()
            .remove(&fx.entry.approval_nonce)
            .unwrap();
        let inbox = std::fs::read(fx.fixture.store_path()).unwrap();
        let window = std::fs::read(fx.window.path()).unwrap();
        // Validation reopens both stores without an original candidate.
        assert!(
            matches!(
                fx.validate(now, None),
                Err(ApprovalWinnerError::Durable(WalletError::Approval(
                    ApprovalFailure::NotFound { .. }
                )))
            ),
            "{kind:?}, canonical={canonical}: missing payload refuses after waiting expiry"
        );
        assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), inbox);
        assert_eq!(std::fs::read(fx.window.path()).unwrap(), window);
    }
}

fn reconcile_case(case: &str) {
    if matches!(
        case,
        "before-rename" | "after-rename" | "reopen-fails" | "matching-write"
    ) {
        reconcile_persistence_failure(case);
        return;
    }
    use crate::policy_state::{
        BusinessId, OpenOutcome, OpenRequest, OperationAudit, OperationKind, OperationRecorder,
        OperationTool,
    };
    use stellar_agent_core::approval::store::PaymentRecoveryContext;
    use stellar_agent_core::audit_log::AuditEntry;
    struct Rows;
    impl OperationAudit for Rows {
        fn append(&mut self, _: AuditEntry) -> Result<(), String> {
            Ok(())
        }
    }

    let kind = if case == "x402-subject" {
        ApprovedKind::X402Payment
    } else {
        ApprovedKind::Payment
    };
    // The x402 payload fixture carries the mainnet network identity.
    let mut fx = WinnerFixture::on_chain(kind, false, kind != ApprovedKind::X402Payment);
    if case == "wrong-kind" {
        fx.expected.kind = ApprovedKind::Claim;
        fx.change_record(|wire| {
            wire["approvals"]["records"][0]["kind"] = serde_json::json!("claim");
        });
    }
    let now = fx.entry.created_at_unix_ms;
    let _clock = crate::clock::set_now_ms_for_test(if case == "expired" {
        fx.entry.expires_at_unix_ms
    } else {
        now
    });
    let path = fx.fixture.store_path();
    let producer = ApprovalProducer::acquire(&path, ProducerWait::Once).unwrap();
    let status = ApprovalStatus::new(&fx.window, &fx.profile);
    let binding = AttestationBinding::new(fx.fixture.name(), fx.profile.chain_id.caip2_str());
    let fresh = if case.starts_with("absent") {
        let OpenOutcome::New(handle) =
            OperationRecorder::new(&fx.window, &fx.profile, &mut Rows, "absent")
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse("absent").unwrap()),
                    tool: OperationTool::CliPay,
                    kind: OperationKind::Pay,
                    intent: fx.handle.intent().clone(),
                    envelope_xdr: fx.handle.envelope_xdr().map(str::to_owned),
                    prepared_decision: None,
                    rule_ttl_ms: Some(300_000),
                })
                .unwrap()
        else {
            panic!("prepared record")
        };
        Some(handle)
    } else {
        None
    };
    let handle = fresh.as_ref().unwrap_or(&fx.handle);
    let mut entry = fx.entry.clone();
    if matches!(
        case,
        "competing"
            | "corrupt-winner"
            | "bound-loser"
            | "attested-loser"
            | "cleanup-error"
            | "cleanup-without-failure"
            | "absent-replace"
            | "absent-recover"
    ) {
        entry.approval_nonce = fx.fixture.payment(300_000).approval_nonce;
        if case == "attested-loser" {
            entry.attestation_blob_b64 = Some("retained".into());
        }
        let mut inbox = PendingApprovalStore::open(path.clone()).unwrap();
        if case == "bound-loser" {
            inbox
                .bind_payment(
                    PaymentRecoveryContext {
                        profile: fx.fixture.name(),
                        chain: fx.profile.chain_id,
                        policy: &fx.fixture.current_policy(),
                        requirements: fx.profile.protection_requirements(),
                        operation: Some((*handle.id().as_bytes(), entry.expires_at_unix_ms + 1)),
                    },
                    entry.clone(),
                    now,
                )
                .unwrap();
        } else {
            inbox.insert(entry.clone(), now).unwrap();
        }
    }
    if matches!(
        case,
        "missing"
            | "wrong-kind"
            | "restart"
            | "different-facts"
            | "attested-candidate"
            | "bound-missing"
            | "x402-subject"
            | "changed-clocks"
            | "expired"
            | "caller-expired"
            | "caller-clock-error"
            | "insert-without-payload"
    ) {
        PendingApprovalStore::open(path.clone())
            .unwrap()
            .remove(&fx.entry.approval_nonce)
            .unwrap();
    }
    if case == "corrupt-winner" {
        let mut changed = fx.entry.clone();
        changed.created_at_unix_ms -= 1;
        fx.replace(changed);
    }
    if case == "unreadable" {
        std::fs::write(fx.window.path(), b"unreadable").unwrap();
    }
    if case == "bound-missing" {
        PendingApprovalStore::open(path.clone())
            .unwrap()
            .bind_payment(
                PaymentRecoveryContext {
                    profile: fx.fixture.name(),
                    chain: fx.profile.chain_id,
                    policy: &fx.fixture.current_policy(),
                    requirements: fx.profile.protection_requirements(),
                    operation: Some((*handle.id().as_bytes(), entry.expires_at_unix_ms + 1)),
                },
                entry.clone(),
                now,
            )
            .unwrap();
        let mut contents: toml_edit::DocumentMut =
            std::fs::read_to_string(&path).unwrap().parse().unwrap();
        contents.remove("pending");
        std::fs::write(&path, contents.to_string()).unwrap();
    }
    let facts = pending_approval_facts(
        &entry,
        handle,
        fx.expected.kind,
        fx.expected.subject,
        if case == "different-facts" {
            300_001
        } else {
            300_000
        },
    );
    if case == "changed-clocks" {
        entry.created_at_unix_ms -= 1;
    }
    if case == "attested-candidate" {
        entry.attestation_blob_b64 = Some("uncommitted".into());
    }
    let before = std::fs::read(&path).unwrap();
    let window = std::fs::read(fx.window.path()).unwrap();
    let opens = std::cell::Cell::new(0);
    let clock_reads = std::cell::Cell::new(0);
    let inserts = std::cell::Cell::new(0);
    let original = || {
        operation_refusal(crate::policy_state::WindowStoreError::Io {
            kind: std::io::ErrorKind::Interrupted,
        })
    };
    let result = producer.reconcile_approval(
        &status,
        handle,
        &path,
        || {
            clock_reads.set(clock_reads.get() + 1);
            match case {
                "caller-expired" => Ok(fx.entry.expires_at_unix_ms),
                "caller-clock-error" => Err(WalletError::Approval(ApprovalFailure::ClockError {
                    detail: "candidate clock unavailable".into(),
                })),
                _ => crate::clock::now_ms(),
            }
        },
        ApprovalAttempt::Open(
            if matches!(
                case,
                "missing"
                    | "wrong-kind"
                    | "present"
                    | "restart"
                    | "different-facts"
                    | "attested-candidate"
                    | "bound-missing"
                    | "x402-subject"
                    | "changed-clocks"
                    | "expired"
                    | "caller-expired"
                    | "caller-clock-error"
                    | "absent-success"
                    | "insert-without-payload"
                    | "cleanup-without-failure"
            ) {
                Ok(())
            } else {
                Err(original())
            },
        ),
        (!matches!(case, "absent-none" | "absent-success"))
            .then_some(entry.approval_nonce.as_str()),
        case != "absent-recover",
        (case == "x402-subject").then_some([7; 32]),
        (case != "restart").then_some((&entry, &facts, &binding)),
        || {
            opens.set(opens.get() + 1);
            PendingApprovalStore::open(path.clone()).map_err(|e| record_error(&e))
        },
        |inbox, nonce| {
            if matches!(case, "cleanup-error" | "cleanup-without-failure") {
                return Err(io_error(std::io::ErrorKind::PermissionDenied.into()));
            }
            producer.remove_disposable_orphans(
                inbox,
                &status,
                fx.expected,
                entry.subject_kind,
                &binding,
                nonce,
                now,
            )
        },
        |mut inbox, entry| {
            inserts.set(inserts.get() + 1);
            if case == "insert-without-payload" {
                return Ok(());
            }
            inbox
                .insert(entry.clone(), now)
                .map_err(|e| record_error(&e))
        },
        |error| record_error(&error),
        |inbox, _| {
            let expected = if case == "x402-subject" {
                ApprovalExpectation {
                    kind,
                    subject: [7; 32],
                }
            } else {
                fx.expected
            };
            validate_approval_winner(inbox, &status, handle, expected, &binding, None, now).map_err(
                |error| match error {
                    ApprovalWinnerError::Durable(error) => error,
                    ApprovalWinnerError::Inbox(error) => record_error(&error),
                },
            )
        },
    );
    assert_eq!(
        clock_reads.get(),
        usize::from(matches!(
            case,
            "missing"
                | "wrong-kind"
                | "attested-candidate"
                | "x402-subject"
                | "changed-clocks"
                | "expired"
                | "caller-expired"
                | "caller-clock-error"
                | "insert-without-payload"
        )),
        "only filling a missing payload consults the candidate clock"
    );
    assert_eq!(
        inserts.get(),
        usize::from(matches!(case, "missing" | "insert-without-payload")),
        "only the original missing candidate is inserted, at most once"
    );
    assert_eq!(std::fs::read(fx.window.path()).unwrap(), window);
    let inbox = PendingApprovalStore::open(path.clone()).unwrap();
    match case {
        "absent-success" => {
            assert_eq!(
                result.unwrap_err().to_string(),
                super::super::approval_requires_prepared().to_string()
            );
            assert_eq!(opens.get(), 0);
            assert_eq!(std::fs::read(path).unwrap(), before);
        }
        "competing" | "bound-loser" | "attested-loser" | "missing" | "present" => {
            assert!(
                result.is_ok(),
                "a validated winner must be returned: {result:?}"
            );
            assert_eq!(result.unwrap().approval_nonce, fx.entry.approval_nonce);
            assert_eq!(
                inbox.get(&entry.approval_nonce).is_none(),
                case == "competing"
            );
        }
        "restart"
        | "wrong-kind"
        | "different-facts"
        | "attested-candidate"
        | "bound-missing"
        | "changed-clocks"
        | "expired"
        | "corrupt-winner"
        | "unreadable"
        | "x402-subject"
        | "caller-expired"
        | "caller-clock-error"
        | "insert-without-payload" => {
            assert!(result.is_err(), "invalid candidate must refuse: {result:?}");
            let error = result.unwrap_err();
            let code = error.code();
            match case {
                "restart" | "different-facts" | "bound-missing" | "insert-without-payload" => {
                    assert_eq!(code, "approval.not_found")
                }
                "wrong-kind" | "changed-clocks" | "corrupt-winner" | "attested-candidate"
                | "x402-subject" => {
                    assert_eq!(code, "approval.entry_inconsistent")
                }
                "expired" | "caller-expired" => assert_eq!(code, "approval.expired"),
                "caller-clock-error" => assert_eq!(code, "approval.clock_error"),
                _ => assert_eq!(code, "submission.record_unavailable"),
            }
            if case == "unreadable" {
                assert_eq!(
                    error.to_string(),
                    operation_refusal(status.find_by_operation(handle.id()).unwrap_err())
                        .to_string(),
                    "authenticated read failure must not be masked by the original open error"
                );
            }
            assert_eq!(std::fs::read(path).unwrap(), before);
            if case == "corrupt-winner" {
                assert_eq!(
                    opens.get(),
                    1,
                    "validation refusal does not reopen the inbox"
                );
            }
        }
        "cleanup-without-failure" => {
            assert_eq!(
                result.unwrap_err().to_string(),
                io_error(std::io::ErrorKind::PermissionDenied.into()).to_string()
            );
            assert_eq!(opens.get(), 1);
        }
        _ => {
            assert_eq!(result.unwrap_err().to_string(), original().to_string());
            assert_eq!(
                inbox.get(&entry.approval_nonce).is_none(),
                case == "absent-replace"
            );
            if case == "cleanup-error" {
                assert_eq!(
                    opens.get(),
                    1,
                    "cleanup failure drops its store without a discarded reopen"
                );
            }
            if matches!(case, "matching" | "absent-none" | "absent-recover") {
                assert_eq!(
                    opens.get(),
                    0,
                    "no inbox is needed after a matching or absent failure without cleanup"
                );
            }
        }
    }
}

fn reconcile_persistence_failure(case: &str) {
    use stellar_agent_core::approval::store::persist_test_seam::{self, Step};
    let fx = WinnerFixture::on_chain(ApprovedKind::Payment, false, true);
    let now = fx.entry.created_at_unix_ms;
    let _clock = crate::clock::set_now_ms_for_test(now);
    let path = fx.fixture.store_path();
    let parent = path.parent().unwrap().to_path_buf();
    let moved = fx.fixture.home().join("surviving-image");
    let mut candidate = fx.entry.clone();
    if case != "matching-write" {
        candidate.approval_nonce = fx.fixture.payment(300_000).approval_nonce;
    }
    let producer = ApprovalProducer::acquire(&path, ProducerWait::Once).unwrap();
    let mut inbox = PendingApprovalStore::open(path.clone()).unwrap();
    if case == "matching-write" {
        inbox.remove(&candidate.approval_nonce).unwrap();
    }
    let (from, to) = (parent.clone(), moved.clone());
    persist_test_seam::on_step(
        &path,
        if matches!(case, "after-rename" | "matching-write") {
            Step::Renamed
        } else {
            Step::TemporarySynced
        },
        move || std::fs::rename(from, to).unwrap(),
    );
    let failure = inbox.insert(candidate.clone(), now).unwrap_err();
    assert!(matches!(failure, ApprovalError::Io { .. }));
    let original = record_error(&failure).to_string();
    drop(inbox);
    if case != "reopen-fails" {
        std::fs::rename(&moved, &parent).unwrap();
    }
    let status = ApprovalStatus::new(&fx.window, &fx.profile);
    let binding = AttestationBinding::new(fx.fixture.name(), fx.profile.chain_id.caip2_str());
    let opens = std::cell::Cell::new(0);
    let result = producer.reconcile_approval(
        &status,
        &fx.handle,
        &path,
        || Ok(now),
        ApprovalAttempt::InboxFailed(record_error(&failure)),
        Some(&candidate.approval_nonce),
        true,
        None,
        None,
        || {
            opens.set(opens.get() + 1);
            PendingApprovalStore::open(path.clone()).map_err(|error| record_error(&error))
        },
        |store, nonce| {
            producer.remove_disposable_orphans(
                store,
                &status,
                fx.expected,
                candidate.subject_kind,
                &binding,
                nonce,
                now,
            )
        },
        |_, _| panic!("a competing write never reinserts its candidate"),
        |error| record_error(&error),
        |store, _| {
            assert_eq!(
                store.get(&candidate.approval_nonce).is_some(),
                case == "after-rename",
                "validation reads the surviving atomic image"
            );
            validate_approval_winner(store, &status, &fx.handle, fx.expected, &binding, None, now)
                .map_err(|error| match error {
                    ApprovalWinnerError::Durable(error) => error,
                    ApprovalWinnerError::Inbox(error) => record_error(&error),
                })
        },
    );
    if case == "reopen-fails" {
        assert_eq!(result.unwrap_err().to_string(), original);
        assert_eq!(opens.get(), 0);
        assert!(!parent.exists());
        std::fs::rename(moved, parent).unwrap();
    } else if case == "matching-write" {
        assert!(
            matches!(
                result,
                Err(WalletError::Approval(ApprovalFailure::RecordFailed { .. }))
            ),
            "a matching write keeps its original refusal: {result:?}"
        );
        assert_eq!(result.unwrap_err().to_string(), original);
        assert_eq!(opens.get(), 1);
        assert_eq!(
            serde_json::to_value(
                PendingApprovalStore::open(path)
                    .unwrap()
                    .get(&candidate.approval_nonce)
            )
            .unwrap(),
            serde_json::to_value(Some(&candidate)).unwrap(),
            "the matching write preserves the candidate in the surviving image"
        );
    } else {
        assert!(
            result.is_ok(),
            "a reopened competing winner remains usable: {result:?}"
        );
        assert_eq!(result.unwrap().approval_nonce, fx.entry.approval_nonce);
        assert_eq!(opens.get(), 1);
        assert!(
            PendingApprovalStore::open(path)
                .unwrap()
                .get(&candidate.approval_nonce)
                .is_none()
        );
    }
}

macro_rules! reconciliation {
    ($name:ident, $case:literal) => {
        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn $name() {
            reconcile_case($case);
        }
    };
}
reconciliation!(approval_reconcile_absent_no_candidate, "absent-none");
reconciliation!(
    approval_reconcile_success_without_record_refuses,
    "absent-success"
);
reconciliation!(
    approval_reconcile_inserts_missing_payload_once,
    "insert-without-payload"
);
reconciliation!(approval_reconcile_absent_replace, "absent-replace");
reconciliation!(approval_reconcile_absent_recover, "absent-recover");
reconciliation!(approval_reconcile_keeps_matching_commit, "matching");
reconciliation!(approval_reconcile_competing_winner, "competing");
reconciliation!(approval_reconcile_corrupt_winner, "corrupt-winner");
reconciliation!(approval_reconcile_bound_loser, "bound-loser");
reconciliation!(approval_reconcile_attested_loser, "attested-loser");
reconciliation!(approval_reconcile_cleanup_error, "cleanup-error");
reconciliation!(
    approval_reconcile_cleanup_failure_without_attempt_error,
    "cleanup-without-failure"
);
reconciliation!(approval_reconcile_same_invocation, "missing");
reconciliation!(approval_reconcile_present_winner, "present");
reconciliation!(approval_reconcile_restart_not_found, "restart");
reconciliation!(
    approval_reconcile_nonce_alone_insufficient,
    "different-facts"
);
reconciliation!(
    approval_reconcile_never_reinserts_attestation,
    "attested-candidate"
);
reconciliation!(
    approval_reconcile_missing_bound_payload_stays_missing,
    "bound-missing"
);
reconciliation!(approval_reconcile_wrong_candidate, "changed-clocks");
reconciliation!(approval_reconcile_wrong_kind, "wrong-kind");
reconciliation!(
    approval_reconcile_refuses_foreign_x402_candidate,
    "x402-subject"
);
reconciliation!(approval_reconcile_expired_candidate, "expired");
reconciliation!(approval_reconcile_uses_caller_time, "caller-expired");
reconciliation!(
    approval_reconcile_preserves_clock_error,
    "caller-clock-error"
);
reconciliation!(approval_reconcile_unreadable, "unreadable");
reconciliation!(approval_reconcile_reopens_old_image, "before-rename");
reconciliation!(approval_reconcile_reopens_new_image, "after-rename");
reconciliation!(approval_reconcile_failed_reopen_stops, "reopen-fails");
reconciliation!(
    approval_reconcile_matching_write_failure_preserves_error,
    "matching-write"
);

fn assert_winner(kind: ApprovedKind, canonical: bool) {
    let fx = WinnerFixture::new(kind, canonical);
    let before = std::fs::read(fx.fixture.store_path()).unwrap();
    for now in [fx.entry.created_at_unix_ms, fx.entry.expires_at_unix_ms - 1] {
        let winner = fx.validate(now, None);
        assert!(winner.is_ok(), "valid retained {kind:?} winner: {winner:?}");
        assert_eq!(
            serde_json::to_value(winner.unwrap()).unwrap(),
            serde_json::to_value(&fx.entry).unwrap()
        );
    }
    for now in [
        fx.entry.created_at_unix_ms - 1,
        fx.entry.expires_at_unix_ms,
        fx.entry.expires_at_unix_ms + 1,
    ] {
        assert!(matches!(
            fx.validate(now, None),
            Err(ApprovalWinnerError::Inbox(ApprovalError::Expired))
        ));
    }
    let now = fx.entry.created_at_unix_ms;
    assert!(fx.validate(now, Some((now, now + 1))).is_ok());
    for interval in [(now + 1, now + 2), (now - 1, now)] {
        assert!(matches!(
            fx.validate(now, Some(interval)),
            Err(ApprovalWinnerError::Inbox(ApprovalError::Expired))
        ));
    }
    assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
    for field in ["created", "expires", "subject_kind", "kind"] {
        std::fs::write(fx.fixture.store_path(), &before).unwrap();
        let mut entry = fx.entry.clone();
        match field {
            "created" => entry.created_at_unix_ms -= 1,
            "expires" => entry.expires_at_unix_ms += 1,
            "subject_kind" => {
                entry.subject_kind = if canonical {
                    SubjectKind::EnvelopeText
                } else {
                    SubjectKind::IntentDigest
                }
            }
            "kind" => {
                entry.kind = fx
                    .fixture
                    .entry(
                        if kind == ApprovedKind::Claim {
                            ApprovedKind::Payment
                        } else {
                            ApprovedKind::Claim
                        },
                        300_000,
                    )
                    .kind
            }
            _ => unreachable!(),
        }
        fx.replace(entry);
        if kind == ApprovedKind::X402Payment && field == "subject_kind" {
            // The wire codec rejects an intent-digest x402 payload before selection.
            assert!(matches!(
                PendingApprovalStore::open(fx.fixture.store_path()),
                Err(ApprovalError::Toml { .. })
            ));
            continue;
        }
        let before = std::fs::read(fx.fixture.store_path()).unwrap();
        assert!(
            matches!(
                fx.validate(now, None),
                Err(ApprovalWinnerError::Inbox(
                    ApprovalError::RecoveryInconsistent
                ))
            ),
            "{field}"
        );
        assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
    }
}

macro_rules! winner {
    ($name:ident, $kind:ident, $canonical:expr) => {
        #[test]
        #[serial_test::serial]
        fn $name() {
            assert_winner(ApprovedKind::$kind, $canonical);
        }
    };
}
winner!(winner_payment_envelope, Payment, false);
winner!(winner_claim_envelope, Claim, false);
winner!(winner_trustline_envelope, Trustline, false);
winner!(winner_x402_envelope, X402Payment, false);
winner!(winner_payment_canonical, Payment, true);

fn winner_comparison(field: &str) {
    let mut fx = WinnerFixture::new(ApprovedKind::Payment, false);
    match field {
        "kind" => {
            fx.expected.kind = ApprovedKind::Claim;
            fx.change_record(|wire| {
                wire["approvals"]["records"][0]["kind"] = serde_json::json!("claim");
            });
        }
        "record_kind" => fx.change_record(|wire| {
            wire["approvals"]["records"][0]["kind"] = serde_json::json!("claim");
        }),
        "entry_convention" => {
            let mut changed = fx.entry.clone();
            changed.subject_kind = SubjectKind::IntentDigest;
            fx.replace(changed);
        }
        "record_convention" => fx.change_record(|wire| {
            wire["approvals"]["records"][0]["subject_kind"] =
                serde_json::json!(SubjectKind::IntentDigest);
        }),
        "envelope" => {
            let mut changed = fx.entry.clone();
            let ApprovalKind::PaymentSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                ..
            } = &mut changed.kind
            else {
                unreachable!()
            };
            envelope_xdr_b64.push(' ');
            fx.expected.subject =
                stellar_agent_core::approval::subject::approval_subject_classic(envelope_xdr_b64);
            *envelope_sha256_hex = stellar_agent_core::hex::encode(&fx.expected.subject);
            fx.replace(changed);
            fx.change_record(|wire| {
                wire["approvals"]["records"][0]["subject"] =
                    serde_json::json!(stellar_agent_core::hex::encode(&fx.expected.subject));
            });
        }
        "subject" => {
            fx.expected.subject = [7; 32];
            fx.change_record(|wire| {
                wire["approvals"]["records"][0]["subject"] =
                    serde_json::json!(stellar_agent_core::hex::encode(&fx.expected.subject));
            });
        }
        "record_subject" => fx.change_record(|wire| {
            wire["approvals"]["records"][0]["subject"] = serde_json::json!("07".repeat(32));
        }),
        "intent" => fx.change_record(|wire| {
            wire["approvals"]["records"][0]["intent_digest"] = serde_json::json!("07".repeat(32));
            wire["operations"]["records"][0]["intent"]["envelope"]["intent_digest"] =
                serde_json::json!("07".repeat(32));
        }),
        _ => unreachable!(),
    }
    let result = fx.validate(fx.entry.created_at_unix_ms, None);
    assert!(
        matches!(
            result,
            Err(ApprovalWinnerError::Inbox(
                ApprovalError::RecoveryInconsistent
            ))
        ),
        "{field}: {result:?}"
    );
}

macro_rules! comparison_test {
    ($name:ident, $field:literal) => {
        #[test]
        #[serial_test::serial]
        fn $name() {
            winner_comparison($field);
        }
    };
}
comparison_test!(winner_kind_only_mismatch, "kind");
comparison_test!(winner_record_kind_mismatch, "record_kind");
comparison_test!(winner_entry_convention_mismatch, "entry_convention");
comparison_test!(winner_record_convention_mismatch, "record_convention");
comparison_test!(winner_retained_envelope_mismatch, "envelope");
comparison_test!(winner_expected_subject_mismatch, "subject");
comparison_test!(winner_record_subject_mismatch, "record_subject");
comparison_test!(winner_stale_handle_intent_mismatch, "intent");

fn winner_wrong_scope(chain: bool) {
    let mut fx = WinnerFixture::new(ApprovedKind::Payment, false);
    let expected = if chain {
        fx.profile.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;
        fx.profile.network_passphrase = fx.profile.chain_id.network_passphrase().into();
        operation_refusal(crate::policy_state::WindowStoreError::ChainMismatch).code()
    } else {
        fx.profile.policy_owner_key_id =
            stellar_agent_core::profile::KeyringEntryRef::default_owner_key("foreign");
        "submission.record_unavailable"
    };
    let result = fx.validate(fx.entry.created_at_unix_ms, None);
    assert!(
        matches!(result, Err(ApprovalWinnerError::Durable(ref error)) if error.code() == expected),
        "{result:?}"
    );
}

#[test]
#[serial_test::serial]
fn winner_wrong_chain_refuses() {
    winner_wrong_scope(true);
}

#[test]
#[serial_test::serial]
fn winner_wrong_profile_refuses() {
    winner_wrong_scope(false);
}

#[test]
#[serial_test::serial]
fn winner_retry_keeps_uid_reason_and_ttl() {
    use stellar_agent_core::{approval::store::PaymentRecoveryContext, policy::ApprovalRequest};
    let mut fx = WinnerFixture::new(ApprovedKind::Payment, false);
    fx.entry.reason = Some("original".into());
    let policy = fx.fixture.current_policy();
    let start = fx.entry.created_at_unix_ms;
    let end = fx.entry.expires_at_unix_ms;
    let context = PaymentRecoveryContext {
        profile: fx.fixture.name(),
        chain: fx.profile.chain_id,
        requirements: fx.profile.protection_requirements(),
        policy: &policy,
        operation: Some((*fx.handle.id().as_bytes(), end + 600_000)),
    };
    let mut inbox = PendingApprovalStore::open(fx.fixture.store_path()).unwrap();
    inbox.remove(&fx.entry.approval_nonce).unwrap();
    inbox
        .bind_payment(context, fx.entry.clone(), start)
        .unwrap();
    let before = std::fs::read(fx.fixture.store_path()).unwrap();
    let retained = serde_json::to_value(&fx.entry).unwrap();
    let original_uid = fx.entry.process_uid.as_str();
    let distinct_uid = if original_uid == "2000" {
        "2001"
    } else {
        "2000"
    };
    for (uid, reason, ttl) in [
        (distinct_uid, "original", 300),
        (original_uid, "different reason", 300),
        (original_uid, "original", 600),
    ] {
        let retry = inbox
            .recover_payment(
                context,
                fx.handle.envelope_xdr().unwrap(),
                uid.into(),
                start,
                start + u64::from(ttl) * 1000,
                start,
                &ApprovalRequest::new("retry".into(), ttl).with_reason(reason.into()),
                SubjectKind::EnvelopeText,
            )
            .unwrap();
        assert_eq!(serde_json::to_value(retry).unwrap(), retained);
    }
    drop(inbox);
    assert_eq!(
        serde_json::to_value(fx.validate(start, None).unwrap()).unwrap(),
        retained
    );
    assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
}

#[test]
#[serial_test::serial]
fn winner_bad_recovery_link_refuses_before_expiry_write() {
    use stellar_agent_core::approval::store::PaymentRecoveryContext;
    let fx = WinnerFixture::new(ApprovedKind::Payment, false);
    let policy = fx.fixture.current_policy();
    let mut inbox = PendingApprovalStore::open(fx.fixture.store_path()).unwrap();
    inbox.remove(&fx.entry.approval_nonce).unwrap();
    inbox
        .bind_payment(
            PaymentRecoveryContext {
                profile: fx.fixture.name(),
                chain: fx.profile.chain_id,
                requirements: fx.profile.protection_requirements(),
                policy: &policy,
                operation: Some((
                    *fx.handle.id().as_bytes(),
                    fx.entry.expires_at_unix_ms + 1000,
                )),
            },
            fx.entry.clone(),
            fx.entry.created_at_unix_ms,
        )
        .unwrap();
    drop(inbox);
    let path = fx.fixture.store_path();
    let bytes = std::fs::read_to_string(&path).unwrap();
    let original = stellar_agent_core::hex::encode(&fx.expected.subject);
    // Break only the payload's stored envelope hash, leaving its recovery key intact.
    let changed = bytes.replacen(
        &format!("envelope_sha256_hex = \"{original}\""),
        &format!("envelope_sha256_hex = \"{}\"", "00".repeat(32)),
        1,
    );
    std::fs::write(&path, &changed).unwrap();
    let result = fx.validate(fx.entry.expires_at_unix_ms, None);
    assert!(
        matches!(
            result,
            Err(ApprovalWinnerError::Inbox(
                ApprovalError::RecoveryInconsistent
            ))
        ),
        "{result:?}"
    );
    assert_eq!(std::fs::read(path).unwrap(), changed.as_bytes());
}

fn winner_interval(case: &str) {
    let fx = WinnerFixture::new(ApprovedKind::Payment, false);
    let start = fx.entry.created_at_unix_ms;
    let end = fx.entry.expires_at_unix_ms;
    let (now, interval) = match case {
        "before" => (start - 1, None),
        "end" => (end, None),
        "caller_before" => (start, Some((start + 1, end))),
        "caller_end" => (start, Some((start - 1, start))),
        _ => unreachable!(),
    };
    let before = std::fs::read(fx.fixture.store_path()).unwrap();
    assert!(
        matches!(
            fx.validate(now, interval),
            Err(ApprovalWinnerError::Inbox(ApprovalError::Expired))
        ),
        "{case}"
    );
    assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
}

macro_rules! interval_test {
    ($name:ident, $case:literal) => {
        #[test]
        #[serial_test::serial]
        fn $name() {
            winner_interval($case);
        }
    };
}
interval_test!(winner_waiting_start, "before");
interval_test!(winner_waiting_end, "end");
interval_test!(winner_caller_start, "caller_before");
interval_test!(winner_caller_end, "caller_end");

#[test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn winner_uses_caller_clock_for_all_interval_checks() {
    let fx = WinnerFixture::new(ApprovedKind::Payment, false);
    let clock = crate::clock::set_now_ms_for_test(fx.entry.expires_at_unix_ms);
    let before = std::fs::read(fx.fixture.store_path()).unwrap();
    let winner = fx.validate(fx.entry.created_at_unix_ms, None);
    assert!(
        winner.is_ok(),
        "reuse must use the caller's live clock: {winner:?}"
    );
    assert_eq!(winner.unwrap().approval_nonce, fx.entry.approval_nonce);
    let selected = ApprovalStatus::new(&fx.window, &fx.profile)
        .find_by_operation(fx.handle.id())
        .unwrap()
        .unwrap()
        .record;
    ApprovalStatus::new(&fx.window, &fx.profile)
        .check_reuse(&selected, fx.entry.created_at_unix_ms)
        .unwrap();
    clock.set(fx.entry.created_at_unix_ms);
    assert!(matches!(
        fx.validate(fx.entry.expires_at_unix_ms, None),
        Err(ApprovalWinnerError::Inbox(ApprovalError::Expired))
    ));
    assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
}

#[test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn caller_interval_persists_binding_expiry_after_authenticated_consent() {
    use crate::policy_state::approvals::{ConsentEvidenceDisableGuard, ConsentPayload, ConsentRow};
    use crate::policy_state::{ApprovalRecorder, OperationAudit};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use stellar_agent_core::approval::{store::PaymentRecoveryContext, witness::verify_approval};
    struct Rows;
    impl OperationAudit for Rows {
        fn append(&mut self, _: stellar_agent_core::audit_log::AuditEntry) -> Result<(), String> {
            Ok(())
        }
    }
    let fx = WinnerFixture::new(ApprovedKind::Payment, false);
    let _unenforced = ConsentEvidenceDisableGuard::new(fx.fixture.name(), ApprovedKind::Payment);
    PendingApprovalStore::open(fx.fixture.store_path())
        .unwrap()
        .remove(&fx.entry.approval_nonce)
        .unwrap();
    let (mut inbox, blob) = fx.fixture.consent(&fx.entry);
    let approved = inbox.get(&fx.entry.approval_nonce).unwrap().clone();
    let receipt = approved.mainnet_presence.as_ref().unwrap().clone();
    let attestation: [u8; 32] = URL_SAFE_NO_PAD
        .decode(blob.unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let policy = fx.fixture.current_policy();
    let witness = verify_approval(
        &inbox,
        &fx.profile,
        fx.fixture.name(),
        &fx.entry.approval_nonce,
        &attestation,
        &fx.expected,
        &policy,
        receipt.verified_at_unix_ms(),
    )
    .unwrap();
    let clock = crate::clock::set_now_ms_for_test(receipt.verified_at_unix_ms());
    let record = ApprovalStatus::new(&fx.window, &fx.profile)
        .find_by_operation(fx.handle.id())
        .unwrap()
        .unwrap()
        .record;
    let consent = ApprovalRecorder::new(&fx.window, &fx.profile, &mut Rows, "consent")
        .record_consent(
            record.id,
            &witness,
            &ConsentPayload::new(
                attestation,
                receipt,
                fx.entry.process_uid.clone(),
                ConsentRow::Written,
            ),
        )
        .unwrap()
        .record;
    let execution_end = consent.consent.as_ref().unwrap().execution_expires_at_ms;
    assert!(fx.entry.expires_at_unix_ms < execution_end);
    inbox.remove(&fx.entry.approval_nonce).unwrap();
    drop(inbox);
    let path = fx.fixture.store_path();
    let producer = ApprovalProducer::acquire(&path, ProducerWait::Once).unwrap();
    let status = ApprovalStatus::new(&fx.window, &fx.profile);
    let mut inserted = false;
    let result: Result<(), WalletError> = producer.reconcile_approval(
        &status,
        &fx.handle,
        &path,
        || Ok(consent.consent.as_ref().unwrap().consent_at_ms),
        ApprovalAttempt::Open(Ok(())),
        Some(&fx.entry.approval_nonce),
        false,
        None,
        Some((&fx.entry, &consent.facts(), &binding())),
        || PendingApprovalStore::open(path.clone()).map_err(|error| record_error(&error)),
        |store, _| Ok(store),
        |_, _| {
            inserted = true;
            Ok(())
        },
        |error| record_error(&error),
        |store, _| match validate_approval_winner(
            store,
            &status,
            &fx.handle,
            fx.expected,
            &binding(),
            None,
            consent.consent.as_ref().unwrap().consent_at_ms,
        ) {
            Ok(_) => Ok(()),
            Err(ApprovalWinnerError::Durable(error)) => Err(error),
            Err(ApprovalWinnerError::Inbox(error)) => Err(record_error(&error)),
        },
    );
    assert_eq!(result.unwrap_err().code(), "approval.not_found");
    assert!(
        !inserted,
        "a missing payload with authenticated consent cannot be recreated"
    );
    let mut inbox = PendingApprovalStore::open(path).unwrap();
    inbox
        .bind_payment(
            PaymentRecoveryContext {
                profile: fx.fixture.name(),
                chain: fx.profile.chain_id,
                requirements: fx.profile.protection_requirements(),
                policy: &policy,
                operation: Some((*fx.handle.id().as_bytes(), execution_end + 1000)),
            },
            approved,
            fx.entry.created_at_unix_ms,
        )
        .unwrap();
    drop(inbox);
    clock.set(fx.entry.expires_at_unix_ms);
    let before = std::fs::read(fx.fixture.store_path()).unwrap();
    assert!(
        fx.validate(fx.entry.expires_at_unix_ms, None).is_ok(),
        "authenticated execution recovery outlives waiting"
    );
    assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
    assert!(matches!(
        fx.validate(
            fx.entry.expires_at_unix_ms,
            Some((fx.entry.created_at_unix_ms, fx.entry.expires_at_unix_ms))
        ),
        Err(ApprovalWinnerError::Inbox(ApprovalError::Expired))
    ));
    assert!(
        matches!(
            PendingApprovalStore::open(fx.fixture.store_path())
                .unwrap()
                .check_payment_recovery(&fx.entry.approval_nonce),
            Err(ApprovalError::Expired)
        ),
        "payment caller expiry remains recorded despite authenticated consent"
    );
    assert_ne!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
}

#[test]
#[serial_test::serial]
fn winner_terminal_payloads_keep_typed_refusals() {
    for consumed in [false, true] {
        let fx = WinnerFixture::new(ApprovedKind::Payment, false);
        let mut inbox = PendingApprovalStore::open(fx.fixture.store_path()).unwrap();
        if consumed {
            inbox
                .record_sent_consumption(
                    &fx.entry.approval_nonce,
                    &"01".repeat(32),
                    stellar_agent_core::approval::ConsumedOutcome::Confirmed,
                )
                .unwrap();
        } else {
            inbox
                .reject(
                    &fx.entry.approval_nonce,
                    fx.entry.created_at_unix_ms,
                    300_000,
                )
                .unwrap();
        }
        drop(inbox);
        let before = std::fs::read(fx.fixture.store_path()).unwrap();
        let result = fx.validate(fx.entry.created_at_unix_ms, None);
        assert!(if consumed {
            matches!(
                result,
                Err(ApprovalWinnerError::Inbox(ApprovalError::Consumed))
            )
        } else {
            matches!(
                result,
                Err(ApprovalWinnerError::Inbox(ApprovalError::Rejected))
            )
        });
        assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
    }
}

fn missing_payload_refusal(case: &str) {
    use stellar_agent_core::approval::store::PaymentRecoveryContext;
    let fx = WinnerFixture::new(ApprovedKind::Payment, false);
    let now = fx.entry.created_at_unix_ms;
    let _clock = crate::clock::set_now_ms_for_test(now);
    let path = fx.fixture.store_path();
    if case != "unbound-expired" {
        let mut inbox = PendingApprovalStore::open(path.clone()).unwrap();
        inbox.remove(&fx.entry.approval_nonce).unwrap();
        inbox
            .bind_payment(
                PaymentRecoveryContext {
                    profile: if case == "foreign" {
                        "foreign"
                    } else {
                        fx.fixture.name()
                    },
                    chain: fx.profile.chain_id,
                    requirements: fx.profile.protection_requirements(),
                    policy: &fx.fixture.current_policy(),
                    operation: Some((
                        *fx.handle.id().as_bytes(),
                        fx.entry.expires_at_unix_ms + 1000,
                    )),
                },
                fx.entry.clone(),
                now,
            )
            .unwrap();
        match case {
            "expired" => assert!(matches!(
                inbox.check_payment_recovery_at(
                    &fx.entry.approval_nonce,
                    fx.entry.expires_at_unix_ms
                ),
                Err(ApprovalError::Expired)
            )),
            "rejected" => {
                inbox.reject(&fx.entry.approval_nonce, now, 1).unwrap();
                inbox.gc_expired(now + 2).unwrap();
            }
            "consumed" => {
                inbox
                    .record_sent_consumption(
                        &fx.entry.approval_nonce,
                        &"01".repeat(32),
                        stellar_agent_core::approval::ConsumedOutcome::Confirmed,
                    )
                    .unwrap();
            }
            _ => {}
        }
        if matches!(case, "consumed" | "collected") {
            assert!(inbox.remove(&fx.entry.approval_nonce).unwrap());
        }
    }
    if matches!(case, "unbound-expired" | "expired" | "active" | "foreign") {
        let mut contents: toml_edit::DocumentMut =
            std::fs::read_to_string(&path).unwrap().parse().unwrap();
        contents.remove("pending");
        std::fs::write(&path, contents.to_string()).unwrap();
    }
    {
        let inbox = PendingApprovalStore::open(path.clone()).unwrap();
        assert!(inbox.get(&fx.entry.approval_nonce).is_none());
        assert_eq!(
            inbox.has_recovery_binding(&fx.entry.approval_nonce),
            case != "unbound-expired",
            "{case}: collection must retain the recovery binding"
        );
        let recovery = inbox.check_payment_recovery(&fx.entry.approval_nonce);
        assert!(
            matches!(
                (case, &recovery),
                ("unbound-expired", Ok(()))
                    | ("expired" | "collected", Err(ApprovalError::Expired))
                    | ("rejected", Err(ApprovalError::Rejected))
                    | ("consumed", Err(ApprovalError::Consumed))
                    | (
                        "active" | "foreign",
                        Err(ApprovalError::RecoveryInconsistent)
                    )
            ),
            "{case}: unexpected retained binding: {recovery:?}"
        );
    }
    let before = std::fs::read(&path).unwrap();
    let window = std::fs::read(fx.window.path()).unwrap();
    let at = if case == "unbound-expired" {
        fx.entry.expires_at_unix_ms
    } else {
        now
    };
    let error = fx.validate(at, None).unwrap_err();
    assert!(
        matches!(
            (case, &error),
            (
                "foreign",
                ApprovalWinnerError::Inbox(ApprovalError::RecoveryInconsistent)
            ) | (
                "unbound-expired" | "expired" | "rejected" | "consumed" | "collected" | "active",
                ApprovalWinnerError::Durable(WalletError::Approval(
                    ApprovalFailure::NotFound { .. }
                ))
            )
        ),
        "{case}: missing payload must preserve its typed refusal: {error:?}"
    );
    assert_eq!(std::fs::read(path).unwrap(), before);
    assert_eq!(std::fs::read(fx.window.path()).unwrap(), window);
}

macro_rules! missing_payload_test {
    ($name:ident, $case:literal) => {
        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn $name() {
            missing_payload_refusal($case);
        }
    };
}
missing_payload_test!(
    missing_payload_with_authenticated_expiry_returns_not_found,
    "unbound-expired"
);
missing_payload_test!(
    missing_payload_with_binding_expiry_returns_not_found,
    "expired"
);
missing_payload_test!(
    missing_payload_with_binding_rejection_returns_not_found,
    "rejected"
);
missing_payload_test!(
    missing_payload_with_binding_consumption_returns_not_found,
    "consumed"
);
missing_payload_test!(missing_payload_active_binding_stays_not_found, "active");
missing_payload_test!(missing_payload_checks_binding_identity, "foreign");
missing_payload_test!(
    missing_payload_collected_binding_refuses_after_restart,
    "collected"
);

#[test]
#[serial_test::serial]
fn winner_refuses_foreign_recovery_identity() {
    recovery_identity(false, true);
}

#[test]
#[serial_test::serial]
fn foreign_recovery_refuses_before_expiry_persistence() {
    recovery_identity(true, true);
}

#[test]
#[serial_test::serial]
fn winner_accepts_matching_recovery_identity() {
    recovery_identity(false, false);
}

#[test]
#[serial_test::serial]
fn winner_persists_matching_binding_expiry() {
    recovery_identity(true, false);
}

fn recovery_identity(expired: bool, foreign_binding: bool) {
    use crate::policy_state::{
        BusinessId, OpenOutcome, OpenRequest, OperationAudit, OperationKind, OperationRecorder,
        OperationTool,
    };
    use stellar_agent_core::approval::store::PaymentRecoveryContext;
    struct Rows;
    impl OperationAudit for Rows {
        fn append(&mut self, _: stellar_agent_core::audit_log::AuditEntry) -> Result<(), String> {
            Ok(())
        }
    }
    let fx = WinnerFixture::new(ApprovedKind::Payment, false);
    let OpenOutcome::New(foreign) =
        OperationRecorder::new(&fx.window, &fx.profile, &mut Rows, "foreign")
            .open(&OpenRequest {
                business_id: Some(BusinessId::parse("foreign").unwrap()),
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                intent: fx.handle.intent().clone(),
                envelope_xdr: fx.handle.envelope_xdr().map(str::to_owned),
                prepared_decision: None,
                rule_ttl_ms: Some(300_000),
            })
            .unwrap()
    else {
        panic!("new foreign operation")
    };
    let policy = fx.fixture.current_policy();
    let mut inbox = PendingApprovalStore::open(fx.fixture.store_path()).unwrap();
    inbox.remove(&fx.entry.approval_nonce).unwrap();
    inbox
        .bind_payment(
            PaymentRecoveryContext {
                profile: fx.fixture.name(),
                chain: fx.profile.chain_id,
                requirements: fx.profile.protection_requirements(),
                policy: &policy,
                operation: Some((
                    *(if foreign_binding {
                        foreign.id()
                    } else {
                        fx.handle.id()
                    })
                    .as_bytes(),
                    fx.entry.expires_at_unix_ms + 1000,
                )),
            },
            fx.entry.clone(),
            fx.entry.created_at_unix_ms,
        )
        .unwrap();
    assert_ne!(fx.handle.id(), foreign.id());
    assert!(
        inbox
            .check_payment_recovery(&fx.entry.approval_nonce)
            .is_ok()
    );
    assert!(
        inbox
            .check_payment_recovery_at(&fx.entry.approval_nonce, fx.entry.created_at_unix_ms)
            .is_ok()
    );
    drop(inbox);
    let before = std::fs::read(fx.fixture.store_path()).unwrap();
    let result = fx.validate(
        if expired {
            fx.entry.expires_at_unix_ms
        } else {
            fx.entry.created_at_unix_ms
        },
        None,
    );
    if !foreign_binding {
        if expired {
            assert!(matches!(
                result,
                Err(ApprovalWinnerError::Inbox(ApprovalError::Expired))
            ));
            assert_ne!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
        } else {
            assert!(result.is_ok(), "a matching bound winner is reusable");
            assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
        }
        return;
    }
    assert!(
        matches!(
            result,
            Err(ApprovalWinnerError::Inbox(
                ApprovalError::RecoveryInconsistent
            ))
        ),
        "a foreign recovery operation cannot become the durable winner; returned_success={}",
        result.is_ok()
    );
    assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
}

#[test]
#[serial_test::serial]
fn winner_protected_testnet_checks_current_origin() {
    let mut fx = WinnerFixture::on_chain(ApprovedKind::Payment, false, true);
    let now = fx.entry.created_at_unix_ms;
    assert!(
        fx.validate(now, None).is_ok(),
        "actual-chain storage grants no witness"
    );
    let before = std::fs::read(fx.fixture.store_path()).unwrap();
    fx.profile = stellar_agent_core::profile::Profile::builder_testnet_named(
        "producer",
        "stellar-agent-signer-producer",
        "default",
        "nonce",
        "nonce",
    )
    .build();
    assert!(
        matches!(fx.validate(now, None), Err(ApprovalWinnerError::Durable(error))
        if error.code() == operation_refusal(crate::policy_state::WindowStoreError::BusinessIdConflict).code())
    );
    assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
}

#[test]
#[serial_test::serial]
fn winner_origin_refusal_precedes_revocation() {
    use crate::policy_state::{ApprovalRecorder, OperationAudit};
    struct Rows;
    impl OperationAudit for Rows {
        fn append(&mut self, _: stellar_agent_core::audit_log::AuditEntry) -> Result<(), String> {
            Ok(())
        }
    }
    let mut fx = WinnerFixture::on_chain(ApprovedKind::Payment, false, true);
    let id = ApprovalStatus::new(&fx.window, &fx.profile)
        .find_by_operation(fx.handle.id())
        .unwrap()
        .unwrap()
        .record
        .id;
    ApprovalRecorder::new(&fx.window, &fx.profile, &mut Rows, "winner")
        .revoke(id)
        .unwrap();
    fx.profile = stellar_agent_core::profile::Profile::builder_testnet_named(
        "producer",
        "stellar-agent-signer-producer",
        "default",
        "nonce",
        "nonce",
    )
    .build();
    let before = std::fs::read(fx.fixture.store_path()).unwrap();
    assert!(matches!(
        fx.validate(fx.entry.created_at_unix_ms, None),
        Err(ApprovalWinnerError::Durable(error))
            if error.code() == "operation.business_id_conflict"
    ));
    assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
}

#[test]
#[serial_test::serial]
fn winner_status_read_failure_preserves_payload() {
    let fx = WinnerFixture::new(ApprovedKind::Payment, false);
    let selected = ApprovalStatus::new(&fx.window, &fx.profile)
        .find_by_operation(fx.handle.id())
        .unwrap()
        .unwrap()
        .record;
    let before = std::fs::read(fx.fixture.store_path()).unwrap();
    std::fs::write(fx.window.path(), "invalid authenticated state").unwrap();
    assert!(matches!(
        fx.validate(fx.entry.created_at_unix_ms, None),
        Err(ApprovalWinnerError::Durable(error))
            if error.code() == "submission.record_unavailable"
    ));
    assert!(matches!(
        ApprovalStatus::new(&fx.window, &fx.profile).check_reuse(&selected, fx.entry.created_at_unix_ms),
        Err(error) if error.code() == "submission.record_unavailable"
    ));
    assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
    assert_eq!(
        std::fs::read(fx.window.path()).unwrap(),
        b"invalid authenticated state"
    );
}

#[test]
#[serial_test::serial]
fn winner_missing_duplicate_and_domain_refuse() {
    let fx = WinnerFixture::new(ApprovedKind::X402Payment, false);
    let now = fx.entry.created_at_unix_ms;
    let mut entry = fx.entry.clone();
    let ApprovalKind::X402Payment { home_domain, .. } = &mut entry.kind else {
        panic!("x402")
    };
    *home_domain = Some("other.example".to_owned());
    fx.replace(entry);
    assert!(matches!(
        fx.validate(now, None),
        Err(ApprovalWinnerError::Inbox(
            ApprovalError::RecoveryInconsistent
        ))
    ));
    fx.replace(fx.entry.clone());
    let bytes = std::fs::read_to_string(fx.fixture.store_path()).unwrap();
    let start = bytes.find("[[pending]]").unwrap();
    std::fs::write(
        fx.fixture.store_path(),
        format!("{bytes}\n{}", &bytes[start..]),
    )
    .unwrap();
    assert!(matches!(
        fx.validate(now, None),
        Err(ApprovalWinnerError::Inbox(
            ApprovalError::RecoveryInconsistent
        ))
    ));
    std::fs::write(fx.fixture.store_path(), bytes).unwrap();
    PendingApprovalStore::open(fx.fixture.store_path())
        .unwrap()
        .remove(&fx.entry.approval_nonce)
        .unwrap();
    assert!(matches!(
        fx.validate(now, None),
        Err(ApprovalWinnerError::Durable(WalletError::Approval(
            ApprovalFailure::NotFound { .. }
        )))
    ));
}

#[test]
#[serial_test::serial]
fn winner_requires_durable_record() {
    use crate::policy_state::{
        BusinessId, OpenOutcome, OpenRequest, OperationAudit, OperationKind, OperationRecorder,
        OperationTool,
    };
    struct Rows;
    impl OperationAudit for Rows {
        fn append(&mut self, _: stellar_agent_core::audit_log::AuditEntry) -> Result<(), String> {
            Ok(())
        }
    }
    let fx = WinnerFixture::new(ApprovedKind::Payment, false);
    let OpenOutcome::New(handle) =
        OperationRecorder::new(&fx.window, &fx.profile, &mut Rows, "no-approval")
            .open(&OpenRequest {
                business_id: Some(BusinessId::parse("no-approval").unwrap()),
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                intent: fx.handle.intent().clone(),
                envelope_xdr: fx.handle.envelope_xdr().map(str::to_owned),
                prepared_decision: None,
                rule_ttl_ms: Some(300_000),
            })
            .unwrap()
    else {
        panic!("new operation")
    };
    let result = validate_approval_winner(
        &mut PendingApprovalStore::open(fx.fixture.store_path()).unwrap(),
        &ApprovalStatus::new(&fx.window, &fx.profile),
        &handle,
        fx.expected,
        &binding(),
        None,
        fx.entry.created_at_unix_ms,
    );
    assert!(matches!(
        result,
        Err(ApprovalWinnerError::Durable(WalletError::Approval(
            ApprovalFailure::NotFound { .. }
        )))
    ));
}

#[test]
#[serial_test::serial]
fn winner_refuses_non_value_payload() {
    let fx = WinnerFixture::new(ApprovedKind::Payment, false);
    let mut entry = fx.entry.clone();
    entry.kind = PendingApproval::new_trustline_clawback_opt_in_pending(
        "stellar:mainnet".into(),
        "USD".into(),
        stellar_agent_core::approval::mainnet_fixtures::TRUSTLINE_ISSUER.into(),
        "1000".into(),
        300_000,
    )
    .unwrap()
    .kind;
    fx.replace(entry);
    assert!(matches!(
        fx.validate(fx.entry.created_at_unix_ms, None),
        Err(ApprovalWinnerError::Inbox(
            ApprovalError::RecoveryInconsistent
        ))
    ));
}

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
