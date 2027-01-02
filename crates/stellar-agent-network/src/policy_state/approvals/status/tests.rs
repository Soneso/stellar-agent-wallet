#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test fixtures and assertions"
)]

use super::super::lifecycle_tests::{attempt, transition_attempt};
use super::super::tests::{Fx, add_closed, begin_approval, x402_intent_request};
use super::*;
use crate::policy_state::recovery::DecidedTransition;
use crate::policy_state::store::{RETENTION_MS, WireFile};
use crate::policy_state::{DomainBinding, MintRequest};
use operations::tests::{agreed, decide, matched_release, not_included_proof};
use operations::{
    ClearForm, ExposureIdentity, OperationRecorder, OperationResult, OperationState,
    TransitionEvidence, WindowObservation,
};
use serial_test::serial;

/// A missing inbox isolates the durable status from local rejections.
const ABSENT_INBOX: &str = "absent.toml";
/// The transaction hash in Fx::mint_request.
const FIRST: [u8; 32] = [2; 32];
/// A distinct hash makes a stale result visible after a retry.
const SECOND: [u8; 32] = [4; 32];
/// The signature is valid through this ledger. The next ledger proves expiry.
const X402_EXPIRATION: u32 = 500;

fn recorder(fx: &mut Fx) -> OperationRecorder<'_> {
    OperationRecorder::new(
        &fx.store,
        fx.fixture.profile(),
        &mut fx.rows,
        "status-attempt",
    )
}

fn inspect(fx: &Fx, now: u64) -> Result<Value, WalletError> {
    ApprovalStatusSnapshot::read(&fx.store, fx.fixture.profile(), fx.fixture.name(), now)
        .unwrap()
        .inspect(&fx.facts.nonce, &fx.fixture.home().join(ABSENT_INBOX))
}

fn expose(fx: &mut Fx, request: &MintRequest) {
    let started = begin_approval(fx, request.clone()).unwrap();
    let unsigned = inspect(fx, fx.facts.created_at_ms).unwrap();
    assert_eq!(unsigned["open_attempt"], started.attempt_index);
    assert!(unsigned.get("tx_hash").is_none());
    assert!(unsigned.get("outcome").is_none());
    fx.store
        .claim_minted_for_test(fx.fixture.profile(), request, &started.minted.unwrap())
        .unwrap();
    let identity = match request.binding {
        DomainBinding::Transaction {
            tx_hash, sequence, ..
        } => ExposureIdentity::Classic {
            envelope_sha256: agreed(tx_hash[0], "SUCCESS").envelope_xdr_sha256,
            tx_hash,
            sequence,
            max_time: fx.view().record.expiry() / 1_000,
            receipt: "status-receipt".into(),
        },
        DomainBinding::Soroban { .. } => ExposureIdentity::X402 {
            authorization_id: started.authorization_id,
            auth_entry_sha256: [3; 32],
            signature_expiration_ledger: X402_EXPIRATION,
        },
        _ => panic!("expected a classic or x402 payment"),
    };
    let id = fx.operation;
    recorder(fx)
        .expose(id, started.attempt_index, &identity, Some(100))
        .unwrap();
}

fn expose_under_policy(fx: &mut Fx) -> MintRequest {
    let mut request = fx.mint_request();
    if fx.facts.subject_kind == SubjectKind::IntentDigest {
        request.intent_digest = Some(fx.facts.intent_digest);
    }
    request.authority = fx.policy_authority(&request, fx.facts.waiting_expires_at_ms);
    expose(fx, &request);
    request
}

fn confirm(fx: &mut Fx, hash: [u8; 32], transition: DecidedTransition) {
    let attempt = operations::OperationStatus::new(&fx.store, fx.fixture.profile())
        .outcome_snapshot(Some(&hash))
        .unwrap()
        .pop()
        .unwrap();
    let mut recorder = recorder(fx);
    let commit = recorder
        .commit_decision(&decide(&attempt, transition))
        .unwrap();
    recorder
        .acknowledge_projection(attempt.operation_id, attempt.attempt_index, commit)
        .unwrap();
}

fn assert_exposure(view: &Value, open: Option<u32>, hash: Option<[u8; 32]>, outcome: &str) {
    assert_eq!(
        view.get("open_attempt"),
        open.map(Value::from).as_ref(),
        "{view}"
    );
    let expected = hash.map(|h| Value::String(stellar_agent_core::hex::encode(&h)));
    assert_eq!(view.get("tx_hash"), expected.as_ref(), "{view}");
    assert_eq!(view["outcome"], outcome, "{view}");
}

fn assert_unsent(view: &Value) {
    assert!(view.get("open_attempt").is_none(), "{view}");
    assert!(view.get("tx_hash").is_none(), "{view}");
    assert!(view.get("outcome").is_none(), "{view}");
}

#[test]
#[serial(clock)]
#[serial]
fn approval_status_before_signing_has_no_result() {
    let mut fx = Fx::new(300_000);
    let record = fx.open().record;
    assert_unsent(&inspect(&fx, record.created_at_ms).unwrap());
    let now = fx.consent().record.consent.unwrap().consent_at_ms;
    assert_unsent(&inspect(&fx, now).unwrap());
    attempt(&mut fx, None);
    let id = fx.operation;
    recorder(&mut fx)
        .transition(
            id,
            Some(1),
            OperationState::NotSent,
            &TransitionEvidence {
                result: Some(OperationResult {
                    error_code: Some("refused".to_owned()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap();
    assert_unsent(&inspect(&fx, now).unwrap());
    assert_unsent(&inspect_compacted(&fx, now, OperationState::NotSent));
}

/// A payment bound to the policy digest, alongside the fixture's envelope request.
pub(in crate::policy_state) fn intent_payment()
-> (Fx, stellar_agent_core::approval::PendingApproval) {
    use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;

    // Long enough for the policy change and attempt, shorter than rejecting_inbox's ten minutes.
    const TTL: u64 = 300_000;
    let fixture = ProtectedConsentFixture::new("approvals");
    let (entry, intent) = fixture.intent_payment(TTL);
    let slot = operations::IntentSlot::Canonical {
        intent_digest: *intent.digest().as_bytes(),
        intent: json!(intent),
    };
    let payment = fixture.payment(TTL);
    let mut fx = Fx::with_entry(fixture, payment, TTL, slot, Some(TTL));
    let handle = super::super::tests::approval_handle(&mut fx);
    fx.facts = crate::operation_entry::pending_approval_facts(
        &entry,
        &handle,
        intent.approved_kind(),
        [0; 32],
        TTL,
    );
    (fx, entry)
}

#[test]
#[serial(clock)]
#[serial]
fn approval_status_retains_policy_payment_without_consent() {
    let (mut fx, entry) = intent_payment();
    let record = fx.open().record;
    let now = record.created_at_ms;
    let waiting = fx.wire();
    expose_under_policy(&mut fx);
    fx.fixture
        .sign_policy(&[&stellar_agent_test_support::webauthn::fixture_authenticator()]);
    let operation = &operations::records(&waiting)[0];
    let check = InvalidationCheck::new(fx.fixture.profile());
    assert_eq!(
        check.reason(&record, operation, now),
        Some(InspectionReason::PolicyResigned)
    );
    // Neither the state nor the absence of attempts alone proves nothing was sent.
    let mut attempted = operation.clone();
    attempted
        .attempts
        .clone_from(&operations::records(&fx.wire())[0].attempts);
    assert_eq!(check.reason(&record, &attempted, now), None);
    let mut not_sent = operation.clone();
    not_sent.state = OperationState::NotSent;
    assert_eq!(check.reason(&record, &not_sent, now), None);

    // The inbox and transaction projection check protection before any policy or signer read.
    let standard = Profile::builder_testnet_named(fx.fixture.name(), "s", "a", "n", "a").build();
    let check = InvalidationCheck::new(&standard);
    assert_eq!(check.reason(&record, operation, now), None);
    assert!(check.current.get().is_none());
    assert!(check.signer_verified.get().is_none());

    let check_attempt = |fx: &Fx| {
        let operation = operations::OperationStatus::new(&fx.store, fx.fixture.profile())
            .projection(&fx.operation)
            .unwrap()
            .unwrap();
        assert!(json!(operation)["approval"].is_null());
        use stellar_agent_core::approval::PendingApprovalView;
        let original = PendingApprovalView::from_entry(&entry, now);
        let mut inbox = [
            original.clone(),
            PendingApprovalView::from_entry(&fx.entry, now),
            original.clone(),
        ];
        ApprovalStatus::new(&fx.store, fx.fixture.profile())
            .inbox_states(&mut inbox)
            .unwrap();
        assert_eq!(inbox[0].invalidated_reason, None);
        assert_eq!(inbox[0].agent_reference.as_deref(), Some("order-1"));
        assert!(json!(inbox[0]).get("agent_reference").is_none());
        assert_eq!(inbox[1].agent_reference, None);
        assert_eq!(inbox[2], original);
        let mut tombstone = original.clone();
        tombstone.summary = stellar_agent_core::approval::ApprovalSummaryView::Rejected {
            original_kind_name: original.kind_name.to_owned(),
        };
        let mut copies = [tombstone.clone(), original.clone()];
        ApprovalStatus::new(&fx.store, fx.fixture.profile())
            .inbox_states(&mut copies)
            .unwrap();
        assert_eq!(copies, [tombstone, original]);
    };
    check_attempt(&fx);
    assert_exposure(&inspect(&fx, now).unwrap(), Some(1), Some(FIRST), "unknown");
    confirm(
        &mut fx,
        FIRST,
        DecidedTransition::Succeeded(agreed(FIRST[0], "SUCCESS")),
    );
    check_attempt(&fx);
    assert!(fx.view().record.consumed_at_ms.is_none());
    let waiting = inspect(&fx, now).unwrap();
    let expired = inspect(&fx, record.waiting_expires_at_ms).unwrap();
    let id = fx.id();
    fx.recorder().revoke(id).unwrap();
    for (view, state) in [
        (waiting, "pending"),
        (expired, "expired"),
        (inspect(&fx, now).unwrap(), "revoked"),
        (
            inspect_compacted(&fx, now, OperationState::Succeeded),
            "revoked",
        ),
    ] {
        assert_eq!(view["state"], state);
        assert_exposure(&view, None, Some(FIRST), "confirmed");
    }
}

#[test]
#[serial(clock)]
#[serial]
fn approval_status_retains_released_payload_after_revoke() {
    for state in [OperationState::PayloadReleased, OperationState::Expired] {
        let mut fx = Fx::x402(300_000);
        let end = fx.open().record.waiting_expires_at_ms;
        let consent = fx.late_consent();
        let now = consent.consent_at_ms;
        assert!(consent.execution_expires_at_ms > end);
        let mut inbox =
            [stellar_agent_core::approval::PendingApprovalView::from_entry(&fx.entry, now)];
        ApprovalStatus::new(&fx.store, fx.fixture.profile())
            .inbox_states(&mut inbox)
            .unwrap();
        assert_eq!(inbox[0].execution_expires_at_ms, Some(end));
        let active = inspect(&fx, end - 1).unwrap();
        assert_eq!(active["state"], "attested");
        assert_eq!(active["expires_at_ms"], end);
        assert_eq!(active["execution_expires_at_ms"], end);
        assert_eq!(
            active["execution_expires_at_utc"],
            active["waiting_expires_at_utc"]
        );
        assert_eq!(inspect(&fx, end).unwrap()["state"], "expired");
        let request = x402_intent_request(&fx);
        expose(&mut fx, &request);
        let id = fx.operation;
        assert_exposure(&inspect(&fx, now).unwrap(), Some(1), None, "unknown");
        if state == OperationState::Expired {
            transition_attempt(&mut fx, OperationState::SentOutcomeUnknown);
            assert_exposure(&inspect(&fx, now).unwrap(), Some(1), None, "unknown");
            recorder(&mut fx)
                .release_obligation(
                    id,
                    1,
                    WindowObservation {
                        ledger: X402_EXPIRATION + 1,
                        close_time_floor_ms: now,
                        observed_at_ms: now,
                    },
                    false,
                )
                .unwrap();
        } else {
            transition_attempt(&mut fx, state);
        }
        let approval = fx.id();
        fx.recorder().revoke(approval).unwrap();
        for view in [
            inspect(&fx, now).unwrap(),
            inspect_compacted(&fx, now, state),
        ] {
            assert_eq!(view["state"], "revoked");
            assert_exposure(&view, None, None, "unknown");
        }
    }
}

#[test]
#[serial(clock)]
#[serial]
fn approval_status_follows_the_last_classic_attempt() {
    use OperationState as S;
    for end in [S::Expired, S::Cancelled, S::Failed, S::NotSent] {
        let mut fx = Fx::new(300_000);
        let record = fx.open().record;
        let now = record.created_at_ms;
        let id = fx.operation;
        let mut request = expose_under_policy(&mut fx);
        recorder(&mut fx)
            .record_evidence(id, 1, &matched_release(now))
            .unwrap();
        confirm(
            &mut fx,
            FIRST,
            DecidedTransition::NotIncluded(not_included_proof()),
        );
        let view = inspect(&fx, now).unwrap();
        assert_exposure(&view, None, Some(FIRST), "unknown");

        if end != S::Expired {
            request.operation.as_mut().unwrap().attempt_index = 2;
            let DomainBinding::Transaction { tx_hash, .. } = &mut request.binding else {
                panic!("classic payment")
            };
            *tx_hash = SECOND;
            if end == S::NotSent {
                begin_approval(&mut fx, request).unwrap();
            } else {
                expose(&mut fx, &request);
                for open in [S::Sending, S::SentOutcomeUnknown] {
                    if open == S::SentOutcomeUnknown {
                        recorder(&mut fx)
                            .transition(id, Some(2), open, &TransitionEvidence::default())
                            .unwrap();
                    }
                    assert_exposure(
                        &inspect(&fx, now).unwrap(),
                        Some(2),
                        Some(SECOND),
                        "unknown",
                    );
                }
            }
        }
        match end {
            S::Expired | S::NotSent => {
                let expiry = record.waiting_expires_at_ms;
                fx.clock.set(expiry);
                assert_eq!(recorder(&mut fx).expire_due(expiry).unwrap(), 1);
            }
            S::Cancelled => {
                clear(&mut fx, 2);
            }
            S::Failed => confirm(
                &mut fx,
                SECOND,
                DecidedTransition::Failed {
                    outcome: agreed(SECOND[0], "FAILED"),
                    fee_charged: 0,
                },
            ),
            _ => unreachable!(),
        }
        for view in [inspect(&fx, now).unwrap(), inspect_compacted(&fx, now, end)] {
            match end {
                S::NotSent => assert_unsent(&view),
                S::Expired => assert_exposure(&view, None, Some(FIRST), "unknown"),
                S::Cancelled => assert_exposure(&view, None, Some(SECOND), "unknown"),
                S::Failed => assert_exposure(&view, None, Some(SECOND), "confirmed"),
                _ => unreachable!(),
            }
        }
    }
}

fn clear(fx: &mut Fx, index: u32) {
    let id = fx.operation;
    recorder(fx)
        .transition(
            id,
            Some(index),
            OperationState::Cancelled,
            &TransitionEvidence {
                clear: Some(ClearForm::Timed),
                ..Default::default()
            },
        )
        .unwrap();
}

#[test]
#[serial(clock)]
#[serial]
fn approval_status_keeps_open_attempts_until_retention_after_close() {
    for revoked in [false, true] {
        let mut fx = Fx::new(300_000);
        let record = fx.open().record;
        expose_under_policy(&mut fx);
        if revoked {
            transition_attempt(&mut fx, OperationState::SentOutcomeUnknown);
            fx.recorder().revoke(record.id).unwrap();
        }
        // Go one full day beyond the age limit while the attempt is open.
        let close =
            record.waiting_expires_at_ms + RETENTION_MS + super::super::APPROVAL_RULE_TTL_MAX_MS;
        let absent = fx.fixture.home().join(ABSENT_INBOX);
        let mut crowded = fx.wire();
        add_closed(
            &mut crowded.approvals.as_mut().unwrap().records,
            &record,
            close - u64::try_from(super::super::APPROVAL_CLOSED_MAX).unwrap() - 1,
        );
        for view in [
            inspect(&fx, close).unwrap(),
            inspect_wire(&fx, crowded.clone(), close, &absent),
        ] {
            assert_eq!(view["state"], if revoked { "revoked" } else { "expired" });
            assert_exposure(&view, Some(1), Some(FIRST), "unknown");
        }

        fx.clock.set(close);
        if !revoked {
            transition_attempt(&mut fx, OperationState::SentOutcomeUnknown);
        }
        clear(&mut fx, 1);
        let ended = fx.wire();
        assert!(operations::records(&ended)[0].result.is_none());
        crowded.operations = ended.operations;
        for view in [
            inspect_wire(&fx, crowded, close, &absent),
            inspect(&fx, close + RETENTION_MS - 1).unwrap(),
            inspect_compacted(&fx, close + RETENTION_MS - 1, OperationState::Cancelled),
        ] {
            assert_exposure(&view, None, Some(FIRST), "unknown");
        }
        assert_eq!(
            inspect(&fx, close + RETENTION_MS).unwrap_err().code(),
            "approval.unknown"
        );
    }
}

#[test]
#[serial(clock)]
#[serial]
fn approval_status_durable_lifecycle_and_clock_views() {
    for consumed in [false, true] {
        let mut fx = Fx::new(super::super::APPROVAL_RULE_TTL_MAX_MS);
        let record = fx.open().record;
        assert_eq!(
            inspect(&fx, record.created_at_ms).unwrap()["state"],
            "pending"
        );
        let mut inbox = [
            stellar_agent_core::approval::PendingApprovalView::from_entry(
                &fx.entry,
                record.created_at_ms,
            ),
        ];
        let mark = |fx: &Fx, inbox: &mut [_]| {
            ApprovalStatus::new(&fx.store, fx.fixture.profile())
                .inbox_states(inbox)
                .unwrap();
        };
        mark(&fx, &mut inbox);
        assert_eq!(inbox[0].execution_expires_at_ms, None);
        let consent = fx.consent().record.consent.unwrap();
        mark(&fx, &mut inbox);
        assert_eq!(
            inbox[0].execution_expires_at_ms,
            Some(consent.execution_expires_at_ms)
        );
        assert!(json!(inbox[0]).get("execution_expires_at_ms").is_none());
        let before = fx.bytes();
        assert_eq!(
            inspect(&fx, consent.execution_expires_at_ms).unwrap()["state"],
            "expired",
            "expiry uses the supplied exclusive boundary"
        );
        let restored = inspect(&fx, consent.consent_at_ms).unwrap();
        for field in ["expires_at", "waiting_expires_at", "execution_expires_at"] {
            let ms = restored[format!("{field}_ms")].as_u64().unwrap();
            assert_eq!(
                restored[format!("{field}_utc")],
                stellar_agent_core::timefmt::unix_ms_to_rfc3339(ms)
            );
        }
        assert_eq!(
            restored["state"], "attested",
            "observational expiry has no durable watermark"
        );
        assert_eq!(restored["verification"]["valid"], true);
        assert_eq!(
            fx.bytes(),
            before,
            "status persists no expiry or collection"
        );
        if consumed {
            let request = fx.mint_request();
            expose(&mut fx, &request);
            let view = inspect(&fx, consent.consent_at_ms).unwrap();
            assert_exposure(&view, Some(1), Some(FIRST), "unknown");
            confirm(
                &mut fx,
                FIRST,
                DecidedTransition::Succeeded(agreed(FIRST[0], "SUCCESS")),
            );
            let view = inspect(&fx, consent.consent_at_ms).unwrap();
            assert_exposure(&view, None, Some(FIRST), "confirmed");
        } else {
            let id = fx.id();
            fx.recorder().revoke(id).unwrap();
        }
        mark(&fx, &mut inbox);
        assert_eq!(inbox[0].execution_expires_at_ms, None);
        let state = if consumed { "consumed" } else { "revoked" };
        let before = fx.bytes();
        for now in [0, consent.execution_expires_at_ms] {
            let view = inspect(&fx, now).unwrap();
            assert_eq!(
                view["state"], state,
                "durable tombstones precede expiry and rollback"
            );
            assert_eq!(view["verification"]["reason"], state);
            assert!(view.get("subject_digest").is_none());
        }
        assert_eq!(
            inspect(&fx, u64::MAX).unwrap_err().code(),
            "approval.unknown",
            "collected durable records are unknown"
        );
        assert_eq!(fx.bytes(), before);
        if consumed {
            let id = fx.id();
            fx.recorder().revoke(id).unwrap();
            let now = consent.consent_at_ms;
            for view in [
                inspect(&fx, now).unwrap(),
                inspect_compacted(&fx, now, OperationState::Succeeded),
            ] {
                assert_eq!(view["state"], "revoked");
                assert_exposure(&view, None, Some(FIRST), "confirmed");
            }
            assert!(matches!(
                super::super::check_record(
                    &fx.wire(),
                    fx.fixture.profile(),
                    &fx.facts.nonce,
                    Some(fx.operation),
                    now
                ),
                Err(WindowStoreError::AuthorizationRefused {
                    precondition: crate::checked::CheckedPrecondition::ApprovalRevoked
                })
            ));
        }
    }
}

#[test]
#[serial(clock)]
#[serial]
fn approval_status_duplicate_durable_identity_refuses() {
    let mut fx = Fx::new(300_000);
    fx.open();
    let mut wire = fx.wire();
    let records = &mut wire.approvals.as_mut().unwrap().records;
    records.push(records[0].clone());
    fx.store
        .seal_unchecked_for_test(fx.fixture.profile(), &wire);
    let result =
        ApprovalStatusSnapshot::read(&fx.store, fx.fixture.profile(), fx.fixture.name(), 0);
    assert!(
        result.is_err(),
        "duplicate durable identity refuses the whole authenticated image"
    );
    assert_eq!(
        status_read_error(&result.err().unwrap()).code(),
        "submission.record_unavailable"
    );
}

/// Approval status renders the retained business id of the linked operation
/// record, and of its tombstone after compaction, verbatim.
#[test]
#[serial(clock)]
#[serial]
fn approval_status_renders_retained_business_ids() {
    let mut fx = Fx::new(300_000);
    let opened = fx.open().record;
    let retained = inspect(&fx, opened.created_at_ms).unwrap();
    fx.clock.set(opened.waiting_expires_at_ms);
    assert_eq!(
        recorder(&mut fx)
            .expire_due(opened.waiting_expires_at_ms)
            .unwrap(),
        1
    );
    assert_eq!(retained["business_id"], "order-1");

    assert_eq!(
        inspect_compacted(&fx, opened.created_at_ms, OperationState::Expired)["business_id"],
        "order-1"
    );
}

fn inspect_compacted(fx: &Fx, now: u64, state: operations::OperationState) -> Value {
    let absent = fx.fixture.home().join(ABSENT_INBOX);
    let mut wire_tomb = fx.wire();
    let record = wire_tomb.operations.as_mut().unwrap().records.remove(0);
    assert_eq!(record.state, state);
    let tombstone = record.tombstone();
    if state == OperationState::NotSent {
        assert!(tombstone.result.as_ref().and_then(|r| r.tx_hash).is_none());
        assert_eq!(tombstone.result, record.result);
        if record.attempts.len() > 1 {
            // Older writers kept the first attempt's result both before and after compaction.
            let mut older = wire_tomb.clone();
            let mut live = record;
            live.result = Some(OperationResult {
                tx_hash: Some(FIRST),
                ..Default::default()
            });
            assert!(live.tombstone().result.is_none());
            let mut old = tombstone.clone();
            old.result = live.result.clone();
            older.operations.as_mut().unwrap().records.push(live);
            assert_unsent(&inspect_wire(fx, older, now, &absent));
            let mut compacted = wire_tomb.clone();
            compacted.operations.as_mut().unwrap().tombstones.push(old);
            assert_unsent(&inspect_wire(fx, compacted, now, &absent));
        }
    }
    wire_tomb
        .operations
        .as_mut()
        .unwrap()
        .tombstones
        .push(tombstone);
    inspect_wire(fx, wire_tomb, now, &absent)
}

fn inspect_wire(fx: &Fx, wire: WireFile, now: u64, inbox: &Path) -> Value {
    let snapshot = ApprovalStatusSnapshot {
        wire: Some(wire),
        store: &fx.store,
        name: fx.fixture.name(),
        profile: fx.fixture.profile(),
        now_ms: now,
    };
    snapshot.inspect(&fx.facts.nonce, inbox).unwrap()
}

/// A durable record that waits for consent reads `rejected` beside a live
/// rejection in the inbox, with its own times and business id. An expired
/// rejection and an inbox that cannot be read leave it `pending`.
#[test]
#[serial(clock)]
#[serial]
fn a_waiting_record_reads_a_live_rejection_from_the_inbox() {
    let mut fx = Fx::new(300_000);
    let record = fx.open().record;
    let now = record.created_at_ms + 1;
    let inbox = rejecting_inbox(&fx, now);
    let read = |path: &Path| {
        ApprovalStatusSnapshot::read(&fx.store, fx.fixture.profile(), fx.fixture.name(), now)
            .unwrap()
            .inspect(&fx.facts.nonce, path)
            .unwrap()
    };
    let pending = inspect(&fx, now).unwrap();
    assert_eq!(pending["state"], "pending");
    assert!(pending["subject_digest"].is_string());

    let rejected = read(&inbox);
    let mut expected = pending.clone();
    expected["state"] = "rejected".into();
    expected["rejected_at_ms"] = now.into();
    expected.as_object_mut().unwrap().remove("subject_digest");
    expected["verification"]["valid"] = false.into();
    expected["verification"]["reason"] = "rejected".into();
    assert_eq!(rejected, expected);

    stellar_agent_core::approval::fixtures::edit_inbox_row(&inbox, &fx.facts.nonce, |row| {
        row["expires_at_unix_ms"] = toml_edit::value(i64::try_from(now).unwrap());
    });
    assert_eq!(read(&inbox), pending, "an expired rejection");
    std::fs::write(&inbox, "not an inbox").unwrap();
    assert_eq!(read(&inbox), pending, "an unreadable inbox");
}

/// A consented, used, expired or revoked record keeps its state beside a live
/// rejection in the inbox.
#[test]
#[serial(clock)]
#[serial]
fn a_settled_record_keeps_its_state_beside_a_rejection() {
    let mut fx = Fx::new(300_000);
    let opened = fx.open().record;
    let inbox = rejecting_inbox(&fx, opened.created_at_ms);
    assert_eq!(
        inspect_wire(&fx, fx.wire(), opened.waiting_expires_at_ms, &inbox)["state"],
        "expired"
    );
    for (state, name) in [
        (ApprovalState::Consumed, "consumed"),
        (ApprovalState::Revoked, "revoked"),
    ] {
        let mut wire = fx.wire();
        wire.approvals.as_mut().unwrap().records[0].state = state;
        assert_eq!(
            inspect_wire(&fx, wire, opened.created_at_ms, &inbox)["state"],
            name
        );
    }
    let consent_at_ms = fx.consent().record.consent.unwrap().consent_at_ms;
    let view = ApprovalStatusSnapshot::read(
        &fx.store,
        fx.fixture.profile(),
        fx.fixture.name(),
        consent_at_ms,
    )
    .unwrap()
    .inspect(&fx.facts.nonce, &inbox)
    .unwrap();
    assert_eq!(view["state"], "attested");
    assert!(view.get("rejected_at_ms").is_none(), "{view}");
}

/// An inbox that holds a rejection of the fixture's request, made at `now` and
/// valid for ten minutes.
pub(in crate::policy_state) fn rejecting_inbox(fx: &Fx, now: u64) -> std::path::PathBuf {
    let path = fx.fixture.home().join("rejecting.toml");
    let mut inbox = stellar_agent_core::approval::PendingApprovalStore::open(path.clone()).unwrap();
    inbox.insert(fx.entry.clone(), now).unwrap();
    assert!(inbox.reject(&fx.facts.nonce, now, 600_000).unwrap());
    path
}
