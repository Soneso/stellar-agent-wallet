#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test fixtures and assertions"
)]

use super::super::tests::Fx;
use super::*;
use crate::policy_state::store::WireFile;
use serial_test::serial;

fn inspect(fx: &Fx, now: u64) -> Result<Value, WalletError> {
    ApprovalStatusSnapshot::read(&fx.store, fx.fixture.profile(), fx.fixture.name(), now)
        .unwrap()
        .inspect(&fx.facts.nonce, &fx.fixture.home().join("absent.toml"))
}

#[test]
#[serial(clock)]
#[serial]
fn approval_status_durable_lifecycle_and_clock_views() {
    for consumed in [false, true] {
        let mut fx = Fx::new(300_000);
        let record = fx.open().record;
        assert_eq!(
            inspect(&fx, record.created_at_ms).unwrap()["state"],
            "pending"
        );
        let consent = fx.consent().record.consent.unwrap();
        let before = fx.bytes();
        assert_eq!(
            inspect(&fx, consent.execution_expires_at_ms).unwrap()["state"],
            "expired",
            "expiry uses the supplied exclusive boundary"
        );
        let restored = inspect(&fx, consent.consent_at_ms).unwrap();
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
            use operations::{
                AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId,
                ExposureIdentity, LookupOutcome, OperationRecorder,
            };
            let request = fx.mint_request();
            let mut recorder = OperationRecorder::new(
                &fx.store,
                fx.fixture.profile(),
                &mut fx.rows,
                "status-attempt",
            );
            let Some(LookupOutcome::Resumable(handle)) = recorder
                .lookup(&BusinessId::parse("order-1").unwrap())
                .unwrap()
            else {
                panic!("resumable")
            };
            let started = recorder
                .begin_attempt(
                    &handle,
                    &AttemptRequest {
                        envelope: Some(AttemptEnvelope {
                            xdr: "AAAA".into(),
                            unsigned_envelope_sha256: [1; 32],
                        }),
                        // The operation route takes the approval identity
                        // from the handle.
                        authorization: AttemptAuthorization::Mint(Box::new(
                            crate::policy_state::MintRequest {
                                operation: None,
                                ..request.clone()
                            },
                        )),
                        send_by_ms: consent.execution_expires_at_ms,
                    },
                )
                .unwrap();
            let minted = started.minted.unwrap();
            fx.store
                .claim_authorization(
                    fx.fixture.profile(),
                    minted.id,
                    &crate::policy_state::ClaimExpect {
                        operation: request.operation,
                        intent_digest: request.intent_digest,
                        predecessor: request.predecessor,
                        domain: request.binding.domain(),
                        consumer: request.consumer,
                        bindings_digest: minted.bindings_digest,
                        policy_sequence: request.policy_sequence,
                        policy_digest: request.policy_digest,
                        authority: request.authority,
                    },
                )
                .unwrap();
            recorder
                .expose(
                    fx.operation,
                    1,
                    &ExposureIdentity::Classic {
                        envelope_sha256: [3; 32],
                        tx_hash: [2; 32],
                        sequence: 1,
                        max_time: consent.execution_expires_at_ms / 1000,
                        receipt: "status-receipt".into(),
                    },
                    Some(100),
                )
                .unwrap();
            let view = inspect(&fx, consent.consent_at_ms).unwrap();
            assert_eq!(
                view["open_attempt"], 1,
                "open attempt comes from the linked operation"
            );
            assert_eq!(
                view["tx_hash"],
                "02".repeat(32),
                "consumed approval retains its exposed transaction hash"
            );
            assert_eq!(view["outcome"], "unknown");
            let mut recorder = OperationRecorder::new(
                &fx.store,
                fx.fixture.profile(),
                &mut fx.rows,
                "status-result",
            );
            recorder
                .transition(
                    fx.operation,
                    Some(1),
                    operations::OperationState::SentOutcomeUnknown,
                    &operations::TransitionEvidence::default(),
                )
                .unwrap();
            let attempt = operations::OperationStatus::new(&fx.store, fx.fixture.profile())
                .outcome_snapshot(Some(&[2; 32]))
                .unwrap()
                .pop()
                .unwrap();
            let decision = crate::policy_state::recovery::CheckedRecoveryDecision::new(
                &attempt,
                [0xd1; 32],
                (101, 101),
                crate::policy_state::recovery::DecidedTransition::Succeeded(
                    operations::AgreedOutcome {
                        status: "SUCCESS".to_owned(),
                        ledger: 101,
                        created_at: consent.consent_at_ms / 1_000,
                        result_xdr: "AAAB".to_owned(),
                        envelope_xdr_sha256: [3; 32],
                    },
                ),
                operations::RecoveryUpdate {
                    last_outcome: Some("concurring".to_owned()),
                    ..attempt.recovery.clone()
                },
            )
            .unwrap();
            recorder.commit_decision(&decision).unwrap();
            let view = inspect(&fx, consent.consent_at_ms).unwrap();
            assert_eq!(
                view["outcome"], "confirmed",
                "stored terminal result supplies the consumed outcome"
            );
            assert!(
                view.get("open_attempt").is_none(),
                "terminal operations have no open attempt"
            );
        } else {
            let id = fx.id();
            fx.recorder().revoke(id).unwrap();
        }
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
    assert_eq!(retained["business_id"], "order-1");

    let mut wire_tomb = fx.wire();
    let section = wire_tomb.operations.as_mut().unwrap();
    let rec = section.records.remove(0);
    section.tombstones.push(operations::WireTombstone {
        id: rec.id,
        business_id: rec.business_id,
        provenance: rec.provenance,
        state: operations::OperationState::Expired,
        result: rec.result,
        intent_digest: rec.intent.intent_digest(),
        slot_kind: rec.intent.kind(),
        closed_at_ms: opened.created_at_ms,
    });
    let snapshot = ApprovalStatusSnapshot {
        wire: Some(wire_tomb),
        store: &fx.store,
        name: fx.fixture.name(),
        profile: fx.fixture.profile(),
        now_ms: opened.created_at_ms,
    };
    assert_eq!(
        snapshot
            .inspect(&fx.facts.nonce, &fx.fixture.home().join("absent.toml"))
            .unwrap()["business_id"],
        "order-1"
    );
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
    let read = |wire: WireFile, now_ms: u64| {
        ApprovalStatusSnapshot {
            wire: Some(wire),
            store: &fx.store,
            name: fx.fixture.name(),
            profile: fx.fixture.profile(),
            now_ms,
        }
        .inspect(&fx.facts.nonce, &inbox)
        .unwrap()
    };
    assert_eq!(
        read(fx.wire(), opened.waiting_expires_at_ms)["state"],
        "expired"
    );
    for (state, name) in [
        (ApprovalState::Consumed, "consumed"),
        (ApprovalState::Revoked, "revoked"),
    ] {
        let mut wire = fx.wire();
        wire.approvals.as_mut().unwrap().records[0].state = state;
        assert_eq!(read(wire, opened.created_at_ms)["state"], name);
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
fn rejecting_inbox(fx: &Fx, now: u64) -> std::path::PathBuf {
    let path = fx.fixture.home().join("rejecting.toml");
    let mut inbox = stellar_agent_core::approval::PendingApprovalStore::open(path.clone()).unwrap();
    inbox.insert(fx.entry.clone(), now).unwrap();
    assert!(inbox.reject(&fx.facts.nonce, now, 600_000).unwrap());
    path
}
