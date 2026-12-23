//! Retained testnet operation identity, protection provenance, scope checks, and wire version 20.

use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting};

use super::progress::homed;
use super::*;
use crate::policy_state::store::{
    COMMIT_FAULT_AFTER_COUNTER, READER_VERSION_CAP, WIRE_VERSION_CONTRACT_DESTINATION,
    WIRE_VERSION_NATIVE_COVERAGE, WIRE_VERSION_OPERATION_PROVENANCE, arm_accounting_fault,
    strip_native_coverage_for_test,
};

struct CapGuard;

impl Drop for CapGuard {
    fn drop(&mut self) {
        READER_VERSION_CAP.set(None);
    }
}

fn cap_reader_at(version: u32) -> CapGuard {
    READER_VERSION_CAP.set(Some(version));
    CapGuard
}

fn testnet_profile(dir: &TempDir, name: &str, setting: ProtectionSetting) -> Profile {
    let mut profile = Profile::builder_testnet_named(
        name,
        &format!("stellar-agent-signer-{name}"),
        "acct",
        "n-svc",
        "n-acct",
    )
    .protections(setting)
    .build();
    profile.audit_log_path = dir.path().join("audit.jsonl");
    profile
}

fn mainnet_profile_sharing_keys(dir: &TempDir, base: &Profile) -> Profile {
    let mut profile = Profile::builder_mainnet_named(
        "ops",
        "https://rpc.example",
        "stellar-agent-signer-ops",
        "acct",
        "n-svc",
        "n-acct",
    )
    .build();
    profile.audit_log_path = dir.path().join("audit.jsonl");
    profile.policy_window_state_key_id = base.policy_window_state_key_id.clone();
    profile
}

fn assert_malformed(profile: &Profile, error: &WindowStoreError, context: &str) {
    if profile.protection_requirements().is_protected() {
        assert!(
            matches!(
                error,
                WindowStoreError::MainnetStateUnverifiable {
                    defect: crate::policy_state::StateDefect::Malformed
                }
            ),
            "{context}: expected protected malformed refusal, got {error:?}"
        );
        return;
    }
    assert!(
        matches!(error, WindowStoreError::Invalid { .. }),
        "{context}: expected Invalid, got {error:?}"
    );
}

pub(super) fn testnet_fx(setting: ProtectionSetting) -> Fx {
    keyring_mock::install().unwrap();
    let dir = TempDir::new().unwrap();
    let profile = testnet_profile(&dir, "ops", setting);
    Fx::with_profile(dir, profile, None)
}

#[test]
#[serial(mainnet_clock)]
#[serial]
fn testnet_accounting_refusals_preserve_committed_state() {
    use crate::checked::types::{AuditFacts, RecomputedFacts};
    use crate::policy_state::ledger::{ConsumeExpect, SubmissionBinding};
    for setting in [
        ProtectionSetting::Standard,
        ProtectionSetting::MainnetEquivalent,
    ] {
        for linked in [false, true] {
            let (_guard, _home) = homed();
            let mut fx = testnet_fx(setting);
            let open = request(
                "chain-accounting",
                if linked { linkable(1) } else { canonical(1) },
            );
            let mut handle = fx.open_new(&open);
            let mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![hold(70)]);
            let (started, minted) = if linked {
                let minted = fx.store.mint_authorization(&fx.profile, &mint).unwrap();
                handle = match fx.open(&open).unwrap() {
                    OpenOutcome::Resumable(handle) => handle,
                    other => panic!("{other:?}"),
                };
                let started = fx
                    .recorder()
                    .begin_attempt(
                        &handle,
                        &AttemptRequest {
                            envelope: Some(AttemptEnvelope {
                                xdr: "AAAAENVELOPE".into(),
                                unsigned_envelope_sha256: [1; 32],
                            }),
                            authorization: AttemptAuthorization::Linked,
                            send_by_ms: u64::MAX,
                        },
                    )
                    .unwrap();
                (started, minted)
            } else {
                let before = file_bytes(&fx);
                let mut wrong = mint.clone();
                wrong.chain = Caip2::Mainnet;
                assert!(matches!(
                    fx.begin_mint(&handle, &wrong),
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: CheckedPrecondition::ChainMismatch
                    })
                ));
                assert_eq!(file_bytes(&fx), before);
                let mut started = fx.begin_mint(&handle, &mint).unwrap();
                let minted = started.minted.take().unwrap();
                (started, minted)
            };
            assert_eq!(fx.wire().holds.len(), 1);
            assert_eq!(fx.wire().holds[0].amount, 70);
            fx.claim(&mint, &minted);
            assert_eq!(fx.wire().holds.len(), 1);
            let auth = fx.auth(minted.id);
            let audit = AuditFacts {
                segment: [0; 32],
                log_path_digest: [5; 32],
                anchored_count: 0,
            };
            let expect = ConsumeExpect::new(
                auth.profile.clone(),
                auth.chain,
                auth.consumer,
                auth.binding.clone(),
                auth.policy_sequence,
                auth.policy_digest,
                mint.authority.clone(),
                auth.reservation,
                auth.bindings_digest,
                audit,
                &RecomputedFacts {
                    content_digest: auth.content_digest,
                    entries_digest: auth.entries_digest,
                    audit,
                },
            );
            let envelope_sha256 = Sha256::digest(envelope_text(1)).into();
            let binding = ConsumptionBinding::Transaction(SubmissionBinding {
                destinations: Default::default(),
                chain_scope: Some(ChainScope::for_chain(Caip2::Testnet)),
                fee_bump: None,
                envelope_hash: envelope_sha256,
                tx_hash: [0x81; 32],
                source: SOURCE.into(),
                sequence: 101,
                max_time: T0 / 1000 + 60,
                pending_since_ms: T0,
                submission_ledger: 512,
                submission_anchor: None,
            });
            let identity = ExposureIdentity::Classic {
                envelope_sha256,
                tx_hash: [0x81; 32],
                sequence: 101,
                max_time: T0 / 1000 + 60,
                receipt: envelope_id(1),
            };
            let before = file_bytes(&fx);
            let generation = fx.generation();
            let committed_before = serde_json::to_value(fx.wire()).unwrap();
            let mut sink = Sink {
                fail: true,
                ..Sink::default()
            };
            for fail in [true, false] {
                sink.fail = fail;
                let result = fx.store.consume_authorization_unsent(
                    &fx.profile,
                    minted.id,
                    &expect,
                    &binding,
                    Some(ConsumptionExposure {
                        operation_id: handle.id(),
                        attempt_index: started.attempt_index,
                        identity: identity.clone(),
                        pre_exposure_ledger: Some(10),
                        source: Some(SOURCE.into()),
                        submission_ledger: Some(512),
                        audit: &mut sink,
                        request_id: "chain-exposure",
                    }),
                );
                if fail {
                    assert!(matches!(
                        result,
                        Err(WindowStoreError::AuditAppendFailed { .. })
                    ));
                    assert_eq!(file_bytes(&fx), before);
                    assert_eq!(fx.generation(), generation);
                    let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
                    let selected = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
                    assert_eq!(selected.generation, generation);
                    assert_eq!(serde_json::to_value(selected).unwrap(), committed_before);
                    assert!(fx.record(handle.id()).attempts[0].exposure.is_none());
                    assert_eq!(fx.wire().holds.len(), 1);
                } else {
                    let (_receipt, _) = result.unwrap();
                }
            }
            assert_eq!(fx.generation(), generation + 1);
            assert!(fx.wire().holds.is_empty());
            assert_eq!(fx.wire().entries[0].records[0].amount, 70);
            assert_eq!(fx.auth(minted.id).consumption, Some(binding));
            assert_eq!(sink.entries.len(), 1);
            assert_eq!(sink.entries[0].chain_id.as_deref(), Some("stellar:testnet"));
            assert_eq!(fx.record(handle.id()).provenance, Some(handle.provenance()));
            fx.clock.set(T0 + TTL_MS + 1);
            fx.recorder().expire_due(u64::MAX).unwrap();
            assert!(fx.record(handle.id()).attempts[0].exposure.is_some());
            assert_eq!(
                fx.wire().entries[0].records[0].amount,
                70,
                "exposed expiry cannot free spend"
            );
        }
    }
}

#[test]
#[serial(mainnet_clock)]
#[serial]
fn testnet_attempt_faults_preserve_committed_state() {
    use crate::policy_state::store::{COMMIT_FAULT_AFTER_PREPARED, COMMIT_FAULT_COMPACTION};
    for setting in [
        ProtectionSetting::Standard,
        ProtectionSetting::MainnetEquivalent,
    ] {
        for failure in [
            "chain",
            "epoch",
            "audit",
            "prepared",
            "counter",
            "compaction",
        ] {
            let (_guard, _home) = homed();
            let mut fx = testnet_fx(setting);
            let handle = fx.open_new(&request("fault-attempt", canonical(1)));
            let mut mint = fx.operation_mint_request(&handle, tx(1), fx.policy(), vec![hold(70)]);
            let before_bytes = file_bytes(&fx);
            let before = fx.wire();
            if failure == "chain" {
                mint.chain = Caip2::Mainnet;
            }
            if failure == "epoch" {
                repin_policy(&fx, 7, [0xee; 32]);
            }
            fx.sink.fail = failure == "audit";
            let seam = match failure {
                "prepared" => Some(COMMIT_FAULT_AFTER_PREPARED),
                "counter" => Some(COMMIT_FAULT_AFTER_COUNTER),
                "compaction" => Some(COMMIT_FAULT_COMPACTION),
                _ => None,
            };
            let fault = seam.map(arm_accounting_fault);
            let (result, committed) = drained(&mut fx, |recorder| {
                recorder.begin_attempt(&handle, &mint_attempt(&handle, &mint))
            });
            drop(fault);
            assert_eq!(
                result.is_ok(),
                failure == "compaction",
                "{failure}: {result:?}"
            );
            if matches!(failure, "prepared" | "counter") {
                assert!(matches!(
                    result,
                    Err(WindowStoreError::Io {
                        kind: std::io::ErrorKind::Interrupted
                    })
                ));
            }
            if failure == "chain" {
                assert!(matches!(
                    result,
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: CheckedPrecondition::ChainMismatch
                    })
                ));
            }
            if failure == "epoch" {
                assert!(matches!(
                    result,
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: CheckedPrecondition::PolicyPinMismatch
                    })
                ));
            }
            if failure == "audit" {
                assert!(matches!(
                    result,
                    Err(WindowStoreError::AuditAppendFailed { .. })
                ));
            }
            let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
            let after = reopened.read_for_inspection(&fx.profile).unwrap().unwrap();
            let durable = matches!(failure, "counter" | "compaction");
            assert_eq!(
                after.generation,
                before.generation + u64::from(durable),
                "{failure}"
            );
            if durable {
                assert_eq!(after.holds.len(), 1);
                assert_eq!(after.holds[0].amount, 70);
                assert_eq!(after.authorizations.len(), 1);
            } else {
                assert_eq!(
                    serde_json::to_value(&after).unwrap(),
                    serde_json::to_value(&before).unwrap(),
                    "{failure}"
                );
            }
            if matches!(failure, "chain" | "epoch" | "audit") {
                assert_eq!(file_bytes(&fx), before_bytes, "{failure}");
            }
            assert_eq!(committed.is_empty(), failure != "compaction", "{failure}");
        }
    }
}

fn open_linked_auth(op: OperationId, attempt_index: u32, now: u64) -> WireAuthorization {
    let binding = DomainBinding::Transaction {
        unsigned_envelope_sha256: [1; 32],
        tx_hash: [0x81; 32],
        source: SOURCE.to_owned(),
        sequence: 101,
        max_time: None,
    };
    WireAuthorization {
        pair_owned: false,
        id: AuthorizationId::random(),
        profile: "ops".to_owned(),
        chain: Caip2::Testnet,
        domain: AuthorizationDomain::Transaction,
        consumer: CheckedConsumer::CliPay,
        content_digest: binding.content_digest(),
        binding,
        state: AuthorizationState::Open,
        minted_ms: now,
        expires_ms: now + TTL_MS,
        settled_ms: None,
        claimed_ms: None,
        policy_sequence: 7,
        policy_digest: [7; 32],
        approval_nonce: None,
        approval_expires_ms: None,
        policy_authority: Some(
            PolicyAuthorityBinding {
                policy_digest: [7; 32],
                policy_sequence: 7,
                rule_index: 1,
                evaluated_at_ms: now,
                governing_until_ms: now + APPROVAL_MS,
                scope: AuthorityScope::Classic,
            }
            .into(),
        ),
        bindings_digest: [9; 32],
        entries_digest: [0; 32],
        reservation: None,
        parent: None,
        consumption: None,
        invalidation: None,
        operation: Some(OperationLink {
            operation_id: op,
            attempt_index,
        }),
        intent_digest: None,
        predecessor: None,
        disposition: None,
        native_release: None,
        native_reservation: None,
    }
}

/// Both standard and protected testnet retain business identity across
/// reopen, conflict, restart, expiry, compaction, and tombstone replay.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn retained_testnet_identity_reopens() {
    for setting in [
        ProtectionSetting::Standard,
        ProtectionSetting::MainnetEquivalent,
    ] {
        let (_guard, _home) = homed();
        let mut fx = testnet_fx(setting);
        let expected_req = fx.profile.protection_requirements();
        let expected_prov = OperationProvenance::for_requirements(expected_req);
        let open_req = request("testnet-order-1", canonical(1));

        let handle = fx.open_new(&open_req);
        assert_eq!(
            handle.business_id().map(BusinessId::as_str),
            Some("testnet-order-1")
        );
        assert_eq!(handle.provenance(), expected_prov);
        assert_eq!(
            serde_json::to_value(handle.provenance()).unwrap()["version"],
            1
        );
        assert_eq!(handle.provenance().chain(), Caip2::Testnet);
        assert_eq!(handle.provenance().setting(), setting);
        assert_eq!(handle.provenance().requirements().unwrap(), expected_req);
        assert_eq!(fx.wire().version, WIRE_VERSION_OPERATION_PROVENANCE);

        let OpenOutcome::Resumable(resumed) = fx.open(&open_req).unwrap() else {
            panic!("reopening same intent must resume");
        };
        assert_eq!(resumed.id(), handle.id());
        assert_eq!(resumed.provenance(), expected_prov);

        assert!(
            matches!(
                fx.open(&request("testnet-order-1", canonical(2))).unwrap(),
                OpenOutcome::Conflict
            ),
            "different digest must conflict"
        );
        assert!(
            matches!(
                fx.open(&request("testnet-order-1", linkable(1))).unwrap(),
                OpenOutcome::Conflict
            ),
            "different slot kind must conflict"
        );

        let reopened_store = PersistedWindowStore::at_path(fx.store.path().to_path_buf());
        let mut restart_sink = Sink::default();
        let OpenOutcome::Resumable(after_restart) =
            OperationRecorder::new(&reopened_store, &fx.profile, &mut restart_sink, REQUEST_ID)
                .open(&open_req)
                .unwrap()
        else {
            panic!("reopening after restart must resume");
        };
        assert_eq!(after_restart.id(), handle.id());
        assert_eq!(after_restart.provenance(), expected_prov);

        let ended_req = request("testnet-result-2", canonical(3));
        let ended = fx.open_new(&ended_req);
        let expected_result = OperationResult {
            tx_hash: None,
            ledger: None,
            error_code: Some("test.expired_reason".to_owned()),
            payload_released: false,
        };
        fx.recorder()
            .transition(
                ended.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence {
                    result: Some(expected_result.clone()),
                    ..TransitionEvidence::default()
                },
            )
            .unwrap();

        let waiting_end = fx.record(handle.id()).waiting_expires_at_ms;
        fx.clock.set(waiting_end);
        fx.recorder().expire_due(waiting_end).unwrap();
        assert_eq!(fx.record(handle.id()).state, OperationState::Expired);

        let compact_at = waiting_end + TERMINAL_RETENTION_MS + 1;
        fx.clock.set(compact_at);
        fx.prune_now();
        assert!(records(&fx.wire()).is_empty());
        assert_eq!(tombstones(&fx.wire()).len(), 2);

        let OpenOutcome::Replay(tomb_expired) = fx.open(&open_req).unwrap() else {
            panic!("compacted expired record must replay as tombstone");
        };
        assert!(tomb_expired.compacted);
        assert_eq!(tomb_expired.operation_id, handle.id());
        assert_eq!(tomb_expired.state, OperationState::Expired);
        assert_eq!(tomb_expired.provenance, expected_prov);
        assert_eq!(
            serde_json::to_value(tomb_expired.provenance).unwrap()["version"],
            1
        );
        assert_eq!(tomb_expired.provenance.chain(), Caip2::Testnet);
        assert_eq!(tomb_expired.provenance.setting(), setting);

        let OpenOutcome::Replay(tomb_result) = fx.open(&ended_req).unwrap() else {
            panic!("compacted record with result must replay as tombstone");
        };
        assert!(tomb_result.compacted);
        assert_eq!(tomb_result.operation_id, ended.id());
        assert_eq!(tomb_result.provenance, expected_prov);
        assert_eq!(tomb_result.result, Some(expected_result));

        #[cfg(feature = "test-helpers")]
        if expected_req.is_protected() {
            let receipts = stellar_agent_core::profile::receipt::ReceiptStore::open_at(
                fx._dir.path(),
                "retry-fixture",
            )
            .unwrap();
            let retry = crate::policy_state::recovery::canonical_retry_fixture(
                &fx.store,
                &fx.profile,
                &receipts,
                "retry-fixture",
                "retry-nonce",
            )
            .unwrap();
            let record = fx.record(retry.id());
            assert_eq!(record.state, OperationState::NotIncluded);
            assert!(record.attempts[0].decision.as_ref().unwrap().projected);
            let receipt = receipts.all().unwrap().pop().unwrap();
            assert_eq!(receipt.status, ReceiptStatus::Pending);
            assert!(receipt.submitted);
            assert_eq!(receipt.approval_nonce.as_deref(), Some("retry-nonce"));
        }
    }
}

/// Retained pair evidence survives legacy flags, disabled protection,
/// pruning and reset; sequence evidence alone never closes the outcome.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn retained_classic_obligations_survive_pruning_and_reset() {
    let (_guard, _home) = homed();
    let mut fx = testnet_fx(ProtectionSetting::MainnetEquivalent);
    let (handle, _) = decided_attempt(&mut fx, 1);
    let id = fx.record(handle.id()).attempts[0].authorization_id;
    fx.recorder()
        .transition(
            handle.id(),
            Some(1),
            OperationState::Cancelled,
            &TransitionEvidence {
                clear: Some(ClearForm::Timed),
                ..TransitionEvidence::default()
            },
        )
        .unwrap();
    fx.rewrite(|wire| {
        wire.authorizations
            .iter_mut()
            .for_each(|auth| auth.pair_owned = false)
    });
    fx.profile = testnet_profile(&fx._dir, "ops", ProtectionSetting::Standard);
    let wire = fx.wire();
    assert!(super::super::super::ledger::unresolved_classic(
        &fx.auth(id),
        &wire
    ));
    assert!(
        wire.pair_releases
            .iter()
            .any(|release| !release.outcome_checked)
    );
    let mut detached = wire.clone();
    detached.operations.as_mut().unwrap().records.clear();
    assert_eq!(
        detached_subjects(&detached, &fx.profile, false, None).len(),
        1,
        "a false legacy pair-owned flag cannot erase a claimed pair"
    );
    // A retained protected tombstone makes unlinked row provenance ambiguous.
    detached
        .operations
        .as_mut()
        .unwrap()
        .tombstones
        .push(fx.record(handle.id()).tombstone());
    detached.authorizations.clear();
    assert_eq!(
        detached_subjects(&detached, &fx.profile, false, None).len(),
        1,
        "the row-only fallback keeps retained protection"
    );
    fx.rewrite(|wire| wire.pair_releases.clear());
    fx.clock.set(T0 + APPROVAL_MS + TERMINAL_RETENTION_MS + 1);
    fx.prune_now();
    assert!(
        fx.wire()
            .pair_releases
            .iter()
            .any(|release| !release.outcome_checked),
        "pruning backfills sequence evidence without an outcome"
    );
    assert_eq!(fx.auth(id).id, id);
    fx.rewrite(|wire| wire.pair_releases.clear());
    fx.store
        .reset(
            &fx.profile,
            "ops",
            fx.now(),
            "repair",
            REQUEST_ID,
            |statement| Ok::<_, ()>(signed_by(11, statement)),
            |_, _| Ok(()),
        )
        .unwrap();
    assert_eq!(fx.auth(id).id, id);
    assert!(
        fx.wire()
            .pair_releases
            .iter()
            .any(|release| !release.outcome_checked),
        "reset backfills sequence evidence"
    );
    for setting in [
        ProtectionSetting::MainnetEquivalent,
        ProtectionSetting::Standard,
    ] {
        fx.profile = testnet_profile(&fx._dir, "ops", setting);
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .outcome_snapshot(None)
                .unwrap()
                .len(),
            1
        );
    }
    let attempt = OperationStatus::new(&fx.store, &fx.profile)
        .outcome_snapshot(None)
        .unwrap()
        .pop()
        .unwrap();
    let commit = fx
        .recorder()
        .commit_decision(&decide(
            &attempt,
            DecidedTransition::Succeeded(agreed(1, "SUCCESS")),
        ))
        .unwrap();
    assert!(
        fx.wire()
            .pair_releases
            .iter()
            .any(|release| release.outcome_checked)
    );
    fx.rewrite(|wire| wire.pair_releases.clear());
    fx.prune_now();
    assert!(
        fx.wire()
            .pair_releases
            .iter()
            .any(|release| release.outcome_checked),
        "pruning backfills the checked outcome"
    );
    fx.recorder()
        .acknowledge_projection(handle.id(), 1, commit)
        .unwrap();

    let mut ordinary = testnet_fx(ProtectionSetting::Standard);
    let ordinary_handle = unknown_named(&mut ordinary, 2);
    ordinary
        .recorder()
        .transition(
            ordinary_handle.id(),
            Some(1),
            OperationState::Cancelled,
            &TransitionEvidence {
                clear: Some(ClearForm::Untimed),
                ..TransitionEvidence::default()
            },
        )
        .unwrap();
    ordinary.rewrite(|wire| {
        wire.authorizations
            .iter_mut()
            .for_each(|auth| auth.pair_owned = false)
    });
    ordinary.clock.set(T0 + APPROVAL_MS + 1);
    ordinary
        .store
        .reset(
            &ordinary.profile,
            "ops",
            ordinary.now(),
            "repair",
            REQUEST_ID,
            |statement| Ok::<_, ()>(signed_by(11, statement)),
            |_, _| Ok(()),
        )
        .unwrap();
    assert!(
        ordinary.wire().detached_recovery.is_empty(),
        "ordinary reset creates no recovery subjects"
    );
    assert!(
        OperationStatus::new(&ordinary.store, &ordinary.profile)
            .outcome_snapshot(None)
            .unwrap()
            .is_empty()
    );
}

/// Stored provenance survives profile setting toggles in both directions;
/// conflicts hold across settings, and begin_attempt refuses mismatched
/// settings before mint or audit.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn provenance_survives_setting_changes() {
    for (initial, switched) in [
        (
            ProtectionSetting::MainnetEquivalent,
            ProtectionSetting::Standard,
        ),
        (
            ProtectionSetting::Standard,
            ProtectionSetting::MainnetEquivalent,
        ),
    ] {
        let (_guard, _home) = homed();
        let mut fx = testnet_fx(initial);
        let initial_prov =
            OperationProvenance::for_requirements(fx.profile.protection_requirements());
        let open_req = request("setting-toggle", linkable(1));
        let handle = fx.open_new(&open_req);

        // Retain authority, attempt, evidence, and an open linked authorization.
        let linked = open_linked_auth(handle.id(), 1, T0);
        let linked_id = linked.id;
        let expected_auth = OperationAuthority::Policy {
            policy_digest: [7; 32],
            rule_index: 1,
        };
        fx.rewrite(|wire| {
            wire.authorizations.push(linked.clone());
            let rec = &mut wire.operations.as_mut().unwrap().records[0];
            rec.authority = Some(expected_auth.clone());
            rec.attempts.push(WireAttempt {
                index: 1,
                authorization_id: linked_id,
                authority: expected_auth.clone(),
                send_by_ms: T0 + TTL_MS,
                request_id: REQUEST_ID.to_owned(),
                started_at_ms: T0,
                outcome: Some(OperationState::NotIncluded),
                pre_exposure_ledger: None,
                exposure: None,
                sequence_released: None,
                not_included: None,
                agreed_outcome: None,
                evidence: vec![WireEvidenceRow {
                    endpoint: EvidenceEndpoint::Primary,
                    observed_ledger: 10,
                    answer: WireEvidenceAnswer::Ledger {
                        expiry_ledger: 10,
                        close_time: 1_800_000_000,
                        latest_ledger: 10,
                    },
                    digest: [1; 32],
                    commit_id: CommitId::random(),
                    evidence_seq: 1,
                }],
                recovery: None,
                recovery_run: None,
                decision: None,
            });
            rec.evidence_committed_seq = 1;
        });
        let retained_attempts = fx.record(handle.id()).attempts.clone();

        // Switch profile setting on the same chain and profile identity.
        let mut switched_profile = testnet_profile(&fx._dir, "ops", switched);
        switched_profile.policy_window_state_key_id = fx.profile.policy_window_state_key_id.clone();

        let OpenOutcome::Resumable(reopened) =
            OperationRecorder::new(&fx.store, &switched_profile, &mut fx.sink, REQUEST_ID)
                .open(&open_req)
                .unwrap()
        else {
            panic!("reopen under switched setting must resume existing record");
        };
        assert_eq!(reopened.id(), handle.id());
        assert_eq!(reopened.provenance(), initial_prov);
        assert_eq!(reopened.provenance().setting(), initial);

        let view = OperationStatus::new(&fx.store, &switched_profile)
            .view(&BusinessId::parse("setting-toggle").unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(view.operation_id, handle.id());
        assert_eq!(view.provenance, initial_prov);

        assert!(
            matches!(
                OperationRecorder::new(&fx.store, &switched_profile, &mut fx.sink, REQUEST_ID)
                    .open(&request("setting-toggle", canonical(2)))
                    .unwrap(),
                OpenOutcome::Conflict
            ),
            "single namespace across protection settings must conflict"
        );

        let after_read = fx.record(handle.id());
        assert_eq!(after_read.provenance, Some(initial_prov));
        assert_eq!(after_read.authority, Some(expected_auth.clone()));
        assert_eq!(after_read.attempts, retained_attempts);

        // begin_attempt under mismatched setting refuses before mint, sweep, or audit.
        let bytes_before = fs::read(fx.store.path()).unwrap();
        let gen_before = fx.generation();
        let audit_before = fx.sink.entries.len();

        let mint_req = fx.operation_mint_request(&reopened, tx(2), fx.policy(), vec![]);
        let mint_err =
            OperationRecorder::new(&fx.store, &switched_profile, &mut fx.sink, REQUEST_ID)
                .begin_attempt(
                    &reopened,
                    &AttemptRequest {
                        envelope: Some(AttemptEnvelope {
                            xdr: "AAAAENVELOPE".to_owned(),
                            unsigned_envelope_sha256: [1; 32],
                        }),
                        authorization: AttemptAuthorization::Mint(Box::new(mint_req)),
                        send_by_ms: u64::MAX,
                    },
                )
                .unwrap_err();
        assert!(
            matches!(mint_err, WindowStoreError::BusinessIdConflict),
            "mint begin_attempt on mismatched setting must conflict, got {mint_err:?}"
        );
        assert_eq!(fs::read(fx.store.path()).unwrap(), bytes_before);
        assert_eq!(fx.generation(), gen_before);
        assert_eq!(fx.sink.entries.len(), audit_before);

        let linked_err =
            OperationRecorder::new(&fx.store, &switched_profile, &mut fx.sink, REQUEST_ID)
                .begin_attempt(
                    &reopened,
                    &AttemptRequest {
                        envelope: Some(AttemptEnvelope {
                            xdr: "AAAAENVELOPE".to_owned(),
                            unsigned_envelope_sha256: [1; 32],
                        }),
                        authorization: AttemptAuthorization::Linked,
                        send_by_ms: u64::MAX,
                    },
                )
                .unwrap_err();
        assert!(
            matches!(linked_err, WindowStoreError::BusinessIdConflict),
            "linked begin_attempt on mismatched setting must conflict, got {linked_err:?}"
        );
        assert_eq!(fs::read(fx.store.path()).unwrap(), bytes_before);
        assert_eq!(fx.generation(), gen_before);
        assert_eq!(fx.sink.entries.len(), audit_before);
        assert_eq!(fx.auth(linked_id).state, AuthorizationState::Open);

        // Switch back to the original setting: stored provenance and history stay intact.
        let OpenOutcome::Resumable(restored) = fx.open(&open_req).unwrap() else {
            panic!("switching back must resume");
        };
        assert_eq!(restored.id(), handle.id());
        assert_eq!(restored.provenance(), initial_prov);
        assert_eq!(fx.record(handle.id()).authority, Some(expected_auth));
        assert_eq!(fx.record(handle.id()).attempts, retained_attempts);
    }
}

/// Chain, passphrase, profile name, and explicit record or tombstone
/// provenance substitutions refuse on current and prepared images with zero
/// side effects.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn operation_scope_refuses_substitution() {
    let (_guard, _home) = homed();
    let mut fx = testnet_fx(ProtectionSetting::MainnetEquivalent);
    let open_req = request("scope-order", canonical(1));
    fx.open_new(&open_req);

    let bytes_before = fs::read(fx.store.path()).unwrap();
    let gen_before = fx.generation();
    let audit_before = fx.sink.entries.len();
    let bid = BusinessId::parse("scope-order").unwrap();

    let mainnet_prof = mainnet_profile_sharing_keys(&fx._dir, &fx.profile);
    let mut wrong_passphrase = fx.profile.clone();
    wrong_passphrase.network_passphrase = MAINNET_PASSPHRASE.to_owned();
    let mut unsupported_passphrase = fx.profile.clone();
    unsupported_passphrase.network_passphrase = "Custom Network ; 2026".to_owned();
    let mut other_name =
        testnet_profile(&fx._dir, "other-ops", ProtectionSetting::MainnetEquivalent);
    other_name.policy_window_state_key_id = fx.profile.policy_window_state_key_id.clone();

    let assert_unchanged = |fx: &Fx| {
        assert_eq!(fs::read(fx.store.path()).unwrap(), bytes_before);
        assert_eq!(fx.generation(), gen_before);
        assert_eq!(fx.sink.entries.len(), audit_before);
    };

    // 1. Mainnet profile against testnet store -> ChainMismatch.
    assert!(matches!(
        OperationRecorder::new(&fx.store, &mainnet_prof, &mut fx.sink, REQUEST_ID).open(&open_req),
        Err(WindowStoreError::ChainMismatch)
    ));
    assert!(matches!(
        OperationStatus::new(&fx.store, &mainnet_prof).view(&bid),
        Err(WindowStoreError::ChainMismatch)
    ));
    assert_unchanged(&fx);

    // 2. Testnet profile with mainnet passphrase -> ChainMismatch.
    assert!(matches!(
        OperationRecorder::new(&fx.store, &wrong_passphrase, &mut fx.sink, REQUEST_ID)
            .open(&open_req),
        Err(WindowStoreError::ChainMismatch)
    ));
    assert!(matches!(
        OperationStatus::new(&fx.store, &wrong_passphrase).view(&bid),
        Err(WindowStoreError::ChainMismatch)
    ));
    assert_unchanged(&fx);

    // 3. Testnet profile with unsupported passphrase -> ChainUnverifiable.
    assert!(matches!(
        OperationRecorder::new(&fx.store, &unsupported_passphrase, &mut fx.sink, REQUEST_ID)
            .open(&open_req),
        Err(WindowStoreError::ChainUnverifiable)
    ));
    assert!(matches!(
        OperationStatus::new(&fx.store, &unsupported_passphrase).view(&bid),
        Err(WindowStoreError::ChainUnverifiable)
    ));
    assert_unchanged(&fx);

    // 4. Different profile name on a protected profile -> typed Malformed refusal.
    assert_malformed(
        &other_name,
        &OperationRecorder::new(&fx.store, &other_name, &mut fx.sink, REQUEST_ID)
            .open(&open_req)
            .unwrap_err(),
        "different protected profile name write",
    );
    assert_malformed(
        &other_name,
        &OperationStatus::new(&fx.store, &other_name)
            .view(&bid)
            .unwrap_err(),
        "different protected profile name read",
    );
    assert_unchanged(&fx);

    // 5. Cross-chain handle passed to begin_attempt refuses with ChainMismatch;
    // mismatched handle business_id against stored record refuses with BusinessIdConflict.
    let foreign_dir = TempDir::new().unwrap();
    let mut foreign_prof = Profile::builder_mainnet_named(
        "foreign-ops",
        "https://rpc.example",
        "stellar-agent-signer-foreign-ops",
        "acct",
        "n-svc",
        "n-acct",
    )
    .build();
    foreign_prof.audit_log_path = foreign_dir.path().join("audit.jsonl");
    let mut foreign_mainnet = Fx::with_profile(foreign_dir, foreign_prof, None);
    let mainnet_handle = foreign_mainnet.open_new(&request("foreign-main", linkable(2)));
    assert!(matches!(
        fx.recorder().begin_attempt(
            &mainnet_handle,
            &AttemptRequest {
                envelope: Some(AttemptEnvelope {
                    xdr: "AAAAENVELOPE".to_owned(),
                    unsigned_envelope_sha256: [2; 32],
                }),
                authorization: AttemptAuthorization::Linked,
                send_by_ms: u64::MAX,
            },
        ),
        Err(WindowStoreError::ChainMismatch)
    ));
    let mut wrong_id_handle =
        OperationHandle::of(&fx.wire().operations.as_ref().unwrap().records[0]);
    wrong_id_handle.business_id = Some(BusinessId::parse("different-id").unwrap());
    assert!(matches!(
        fx.recorder().begin_attempt(
            &wrong_id_handle,
            &AttemptRequest {
                envelope: Some(AttemptEnvelope {
                    xdr: "AAAAENVELOPE".to_owned(),
                    unsigned_envelope_sha256: [1; 32],
                }),
                authorization: AttemptAuthorization::Linked,
                send_by_ms: u64::MAX,
            },
        ),
        Err(WindowStoreError::BusinessIdConflict)
    ));
    assert_unchanged(&fx);

    // Bad passphrases on a fresh path create no dir, file, key, or audit row.
    let fresh_dir = TempDir::new().unwrap();
    let fresh_path = fresh_dir.path().join("uncreated").join("ops.window");
    let fresh_store = PersistedWindowStore::at_path(fresh_path.clone());
    let mut fresh_sink = Sink::default();
    for bad in [&wrong_passphrase, &unsupported_passphrase] {
        let mut isolated = bad.clone();
        isolated.policy_window_state_key_id =
            stellar_agent_core::profile::schema::KeyringEntryRef::new("fresh-svc", "fresh-acct");
        assert!(
            OperationRecorder::new(&fresh_store, &isolated, &mut fresh_sink, REQUEST_ID)
                .open(&open_req)
                .is_err()
        );
        assert!(!fresh_path.parent().unwrap().exists());
        assert!(fresh_sink.entries.is_empty());
    }

    // Mismatched explicit record/tombstone provenance on current and prepared images.
    let mainnet_prov = OperationProvenance::for_requirements(
        ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap(),
    );
    let valid_wire = fx.wire();
    let mut valid_with_tomb = valid_wire.clone();
    let tomb = WireTombstone {
        id: OperationId::random(),
        business_id: Some(BusinessId::parse("scope-tomb").unwrap()),
        provenance: Some(OperationProvenance::for_requirements(
            fx.profile.protection_requirements(),
        )),
        state: OperationState::Expired,
        result: None,
        intent_digest: [9; 32],
        slot_kind: SlotKind::Canonical,
        closed_at_ms: T0,
    };
    valid_with_tomb
        .operations
        .as_mut()
        .unwrap()
        .tombstones
        .push(tomb);

    for prepared in [false, true] {
        for kind in ["record_prov", "record_chain", "tombstone_prov"] {
            let mut bad_side = valid_with_tomb.clone();
            match kind {
                "record_prov" => {
                    bad_side.operations.as_mut().unwrap().records[0].provenance =
                        Some(mainnet_prov);
                }
                "record_chain" => {
                    bad_side.operations.as_mut().unwrap().records[0].chain_id = Caip2::Mainnet;
                }
                "tombstone_prov" => {
                    bad_side.operations.as_mut().unwrap().tombstones[0].provenance =
                        Some(mainnet_prov);
                }
                _ => unreachable!(),
            }
            let sealed = if prepared {
                let mut outer = valid_with_tomb.clone();
                bad_side.generation = outer.generation + 1;
                outer.prepared = Some(Box::new(bad_side));
                outer
            } else {
                bad_side
            };
            fx.store.seal_unchecked_for_test(&fx.profile, &sealed);
            assert_malformed(
                &fx.profile,
                &OperationStatus::new(&fx.store, &fx.profile)
                    .view(&bid)
                    .unwrap_err(),
                &format!("prepared={prepared} kind={kind} read"),
            );
            let write_err = fx.open(&open_req).unwrap_err();
            assert_malformed(
                &fx.profile,
                &write_err,
                &format!("prepared={prepared} kind={kind} write"),
            );
        }
    }
}

/// Legacy mainnet records and tombstones project version-0 protected
/// provenance without rewriting bytes; new writes upgrade to version 20 while
/// preserving legacy absence, reader cap 19 refuses, and floor 20 never drops.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn version_twenty_preserves_legacy_protection() {
    let (_guard, _home) = homed();
    let mut fx = Fx::new();
    let legacy_rec_req = request("legacy-rec", canonical(1));
    let legacy_rec_handle = fx.open_new(&legacy_rec_req);
    let legacy_tomb_req = request("legacy-tomb", canonical(2));
    let legacy_tomb_handle = fx.open_new(&legacy_tomb_req);
    let expected_result = OperationResult {
        tx_hash: Some([0xaa; 32]),
        ledger: Some(500),
        error_code: None,
        payload_released: false,
    };
    let expected_auth = OperationAuthority::Policy {
        policy_digest: [7; 32],
        rule_index: 3,
    };

    // Craft an unmodified version-18 legacy mainnet file with absent provenance.
    let mut legacy_wire = fx.wire();
    legacy_wire.version = WIRE_VERSION_NATIVE_COVERAGE;
    let section = legacy_wire.operations.as_mut().unwrap();
    section.records[0].provenance = None;
    section.records[0].authority = Some(expected_auth.clone());
    let mut tomb_rec = section.records.remove(1);
    tomb_rec.provenance = None;
    tomb_rec.state = OperationState::Succeeded;
    tomb_rec.closed_at_ms = Some(T0);
    tomb_rec.result = Some(expected_result.clone());
    section.tombstones.push(tomb_rec.tombstone());
    fx.store.seal_unchecked_for_test(&fx.profile, &legacy_wire);

    let legacy_bytes = fs::read(fx.store.path()).unwrap();
    let status = OperationStatus::new(&fx.store, &fx.profile);
    let rec_view = status
        .view(&BusinessId::parse("legacy-rec").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(rec_view.provenance).unwrap()["version"],
        0
    );
    assert_eq!(rec_view.provenance.chain(), Caip2::Mainnet);
    assert_eq!(
        rec_view.provenance.setting(),
        ProtectionSetting::MainnetEquivalent
    );
    assert!(rec_view.provenance.requirements().unwrap().is_protected());

    let tomb_view = status
        .view(&BusinessId::parse("legacy-tomb").unwrap())
        .unwrap()
        .unwrap();
    assert!(tomb_view.compacted);
    assert_eq!(
        serde_json::to_value(tomb_view.provenance).unwrap()["version"],
        0
    );
    assert_eq!(tomb_view.provenance.chain(), Caip2::Mainnet);
    assert_eq!(
        tomb_view.provenance.setting(),
        ProtectionSetting::MainnetEquivalent
    );
    assert_eq!(tomb_view.result, Some(expected_result.clone()));

    let proj = status.projection(&legacy_rec_handle.id()).unwrap().unwrap();
    assert_eq!(serde_json::to_value(proj.provenance).unwrap()["version"], 0);
    assert_eq!(
        fs::read(fx.store.path()).unwrap(),
        legacy_bytes,
        "reads must leave legacy bytes unchanged"
    );

    // Also confirm version-19 legacy absence works identically.
    let mut legacy_v19 = legacy_wire.clone();
    legacy_v19.version = WIRE_VERSION_CONTRACT_DESTINATION;
    fx.store.seal_unchecked_for_test(&fx.profile, &legacy_v19);
    let v19_view = OperationStatus::new(&fx.store, &fx.profile)
        .view(&BusinessId::parse("legacy-rec").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(v19_view.provenance).unwrap()["version"],
        0
    );
    fx.store.seal_unchecked_for_test(&fx.profile, &legacy_wire);

    // Adding a new record raises the file to version 20 and leaves legacy entries absent.
    let new_req = request("new-v20-order", canonical(3));
    let new_handle = fx.open_new(&new_req);
    assert_eq!(
        serde_json::to_value(new_handle.provenance()).unwrap()["version"],
        1
    );
    assert_eq!(new_handle.provenance().chain(), Caip2::Mainnet);
    assert_eq!(
        new_handle.provenance().setting(),
        ProtectionSetting::MainnetEquivalent
    );

    let upgraded = fx.wire();
    assert_eq!(upgraded.version, WIRE_VERSION_OPERATION_PROVENANCE);
    let sec = upgraded.operations.as_ref().unwrap();
    let kept_legacy = sec
        .records
        .iter()
        .find(|r| r.id == legacy_rec_handle.id())
        .unwrap();
    assert_eq!(kept_legacy.provenance, None);
    assert_eq!(kept_legacy.authority, Some(expected_auth));
    let kept_tomb = sec
        .tombstones
        .iter()
        .find(|t| t.id == legacy_tomb_handle.id())
        .unwrap();
    assert_eq!(kept_tomb.provenance, None);
    assert_eq!(kept_tomb.result, Some(expected_result));

    let raw_value = serde_json::to_value(&upgraded).unwrap();
    let json_records = raw_value["operations"]["records"].as_array().unwrap();
    assert!(
        json_records[0].get("provenance").is_none(),
        "legacy record omits provenance on wire"
    );
    assert_eq!(
        json_records[1]["provenance"]["version"],
        serde_json::json!(1)
    );
    assert!(
        raw_value["operations"]["tombstones"][0]
            .get("provenance")
            .is_none(),
        "legacy tombstone omits provenance on wire"
    );

    // Older reader cap 19 refuses current v20 and prepared v20 with UnsupportedVersion.
    {
        let _cap = cap_reader_at(19);
        assert!(matches!(
            OperationStatus::new(&fx.store, &fx.profile).list_since(0),
            Err(WindowStoreError::UnsupportedVersion)
        ));
    }
    let mut v18_with_v20_prepared = legacy_wire.clone();
    let mut prepared_v20 = upgraded.clone();
    prepared_v20.generation = v18_with_v20_prepared.generation + 1;
    v18_with_v20_prepared.prepared = Some(Box::new(prepared_v20));
    fx.store
        .seal_unchecked_for_test(&fx.profile, &v18_with_v20_prepared);
    {
        let _cap = cap_reader_at(19);
        assert!(matches!(
            OperationStatus::new(&fx.store, &fx.profile).list_since(0),
            Err(WindowStoreError::UnsupportedVersion)
        ));
    }
    fx.store.seal_unchecked_for_test(&fx.profile, &upgraded);

    // Prepared successor selection retains version 20.
    let fault = arm_accounting_fault(COMMIT_FAULT_AFTER_COUNTER);
    let _ = fx.recorder().transition(
        new_handle.id(),
        None,
        OperationState::Expired,
        &TransitionEvidence::default(),
    );
    drop(fault);
    assert_eq!(fx.wire().version, WIRE_VERSION_OPERATION_PROVENANCE);

    // Compaction and complete pruning never lower version 20.
    fx.recorder()
        .transition(
            legacy_rec_handle.id(),
            None,
            OperationState::Expired,
            &TransitionEvidence::default(),
        )
        .unwrap();
    let after_compact = T0 + TERMINAL_RETENTION_MS + 1;
    fx.clock.set(after_compact);
    fx.prune_now();
    assert!(records(&fx.wire()).is_empty());
    assert_eq!(fx.wire().version, WIRE_VERSION_OPERATION_PROVENANCE);

    let after_tomb = after_compact + TOMBSTONE_RETENTION_MS + 1;
    fx.clock.set(after_tomb);
    fx.prune_now();
    assert!(fx.wire().operations.is_none());
    assert_eq!(fx.wire().version, WIRE_VERSION_OPERATION_PROVENANCE);

    // Reset never lowers version 20.
    let reset_now = after_tomb + 1;
    fx.store
        .reset(
            &fx.profile,
            "ops",
            reset_now,
            "test-reset",
            REQUEST_ID,
            |statement| Ok::<_, ()>(signed_by(11, statement)),
            |_, _| Ok(()),
        )
        .unwrap();
    assert_eq!(fx.wire().version, WIRE_VERSION_OPERATION_PROVENANCE);
}

/// Ambiguous or invalid authenticated operation provenance refuses on
/// every fixture family while valid version-20 testnet controls succeed.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn ambiguous_operation_provenance_refuses() {
    let (_guard, _home) = homed();
    let mut fx = testnet_fx(ProtectionSetting::Standard);
    let open_req = request("control-rec", canonical(1));
    fx.open_new(&open_req);
    let tomb_prov = OperationProvenance::for_requirements(fx.profile.protection_requirements());
    fx.rewrite(|wire| {
        wire.operations
            .as_mut()
            .unwrap()
            .tombstones
            .push(WireTombstone {
                id: OperationId::random(),
                business_id: Some(BusinessId::parse("control-tomb").unwrap()),
                provenance: Some(tomb_prov),
                state: OperationState::Expired,
                result: None,
                intent_digest: [9; 32],
                slot_kind: SlotKind::Canonical,
                closed_at_ms: T0,
            });
    });
    let control = fx.wire();
    let control_id = BusinessId::parse("control-rec").unwrap();
    assert_eq!(control.version, WIRE_VERSION_OPERATION_PROVENANCE);
    assert!(
        OperationStatus::new(&fx.store, &fx.profile)
            .view(&control_id)
            .unwrap()
            .is_some(),
        "valid version-20 testnet control must read"
    );

    let check_refused_body = |fx: &mut Fx, body: Vec<u8>, label: &str| {
        fx.store
            .seal_body_unchecked_for_test(&fx.profile, &body, &control);
        let before = fs::read(fx.store.path()).unwrap();
        let audit_before = fx.sink.entries.len();
        let read_err = OperationStatus::new(&fx.store, &fx.profile)
            .view(&control_id)
            .unwrap_err();
        assert_malformed(&fx.profile, &read_err, &format!("{label} read"));
        let write_err = fx.open(&open_req).unwrap_err();
        assert_malformed(&fx.profile, &write_err, &format!("{label} write"));
        assert_eq!(fs::read(fx.store.path()).unwrap(), before);
        assert_eq!(fx.sink.entries.len(), audit_before);
    };

    // 1. Missing testnet provenance on record and tombstone.
    for target in ["records", "tombstones"] {
        let mut val = serde_json::to_value(&control).unwrap();
        val["operations"][target][0]
            .as_object_mut()
            .unwrap()
            .remove("provenance");
        check_refused_body(
            &mut fx,
            serde_json::to_vec(&val).unwrap(),
            &format!("missing testnet provenance on {target}"),
        );
    }

    // 2. Explicit version 0, explicit version 2, unknown setting, wrong chain.
    for (label, prov_json) in [
        (
            "explicit version 0",
            serde_json::json!({
                "version": 0,
                "chain": "stellar:testnet",
                "protections": "standard"
            }),
        ),
        (
            "explicit version 2",
            serde_json::json!({
                "version": 2,
                "chain": "stellar:testnet",
                "protections": "standard"
            }),
        ),
        (
            "unknown setting",
            serde_json::json!({
                "version": 1,
                "chain": "stellar:testnet",
                "protections": "custom-mode"
            }),
        ),
        (
            "wrong chain",
            serde_json::json!({
                "version": 1,
                "chain": "stellar:mainnet",
                "protections": "mainnet-equivalent"
            }),
        ),
    ] {
        let mut val = serde_json::to_value(&control).unwrap();
        val["operations"]["records"][0]["provenance"] = prov_json;
        check_refused_body(&mut fx, serde_json::to_vec(&val).unwrap(), label);
    }

    // 3. Explicit provenance below file version 20 on both current and prepared images.
    for prepared in [false, true] {
        for tombstone_only in [false, true] {
            let mut bad = control.clone();
            bad.version = WIRE_VERSION_CONTRACT_DESTINATION;
            if tombstone_only {
                bad.operations.as_mut().unwrap().records.clear();
            }
            let sealed = if prepared {
                let mut outer = control.clone();
                bad.generation = outer.generation + 1;
                outer.prepared = Some(Box::new(bad));
                outer
            } else {
                bad
            };
            fx.store.seal_unchecked_for_test(&fx.profile, &sealed);
            let before = fs::read(fx.store.path()).unwrap();
            let read_err = OperationStatus::new(&fx.store, &fx.profile)
                .view(&control_id)
                .unwrap_err();
            assert_malformed(
                &fx.profile,
                &read_err,
                &format!(
                    "provenance below v20 prepared={prepared} tombstone_only={tombstone_only}"
                ),
            );
            assert_eq!(fs::read(fx.store.path()).unwrap(), before);
        }
    }

    // 4. Missing durable business_id (null and omitted) on record and tombstone.
    for target in ["records", "tombstones"] {
        for null_form in [true, false] {
            let mut val = serde_json::to_value(&control).unwrap();
            let obj = val["operations"][target][0].as_object_mut().unwrap();
            if null_form {
                obj.insert("business_id".to_owned(), serde_json::Value::Null);
            } else {
                obj.remove("business_id");
            }
            check_refused_body(
                &mut fx,
                serde_json::to_vec(&val).unwrap(),
                &format!("missing durable business_id on {target} null={null_form}"),
            );
        }
    }

    // 5. Missing authenticated chain_scope refuses with ChainUnverifiable.
    let mut no_scope = control.clone();
    no_scope.chain_scope = None;
    strip_native_coverage_for_test(&mut no_scope);
    fx.store.seal_unchecked_for_test(&fx.profile, &no_scope);
    assert!(matches!(
        OperationStatus::new(&fx.store, &fx.profile).view(&control_id),
        Err(WindowStoreError::ChainUnverifiable)
    ));

    // Re-confirm the valid version-20 testnet control still passes after all refusals.
    fx.store.seal_unchecked_for_test(&fx.profile, &control);
    assert!(
        OperationStatus::new(&fx.store, &fx.profile)
            .view(&control_id)
            .unwrap()
            .is_some()
    );

    // 6. Mainnet + standard and mainnet explicit version 0 as raw wire bytes.
    let mut mainnet_fx = Fx::new();
    mainnet_fx.open_new(&request("mainnet-ctrl", canonical(1)));
    let mainnet_ctrl = mainnet_fx.wire();
    let mainnet_id = BusinessId::parse("mainnet-ctrl").unwrap();
    for (label, prov_json) in [
        (
            "mainnet standard wire",
            serde_json::json!({
                "version": 1,
                "chain": "stellar:mainnet",
                "protections": "standard"
            }),
        ),
        (
            "mainnet explicit version 0 wire",
            serde_json::json!({
                "version": 0,
                "chain": "stellar:mainnet",
                "protections": "mainnet-equivalent"
            }),
        ),
    ] {
        let mut val = serde_json::to_value(&mainnet_ctrl).unwrap();
        val["operations"]["records"][0]["provenance"] = prov_json;
        let body = serde_json::to_vec(&val).unwrap();
        mainnet_fx
            .store
            .seal_body_unchecked_for_test(&mainnet_fx.profile, &body, &mainnet_ctrl);
        let before = fs::read(mainnet_fx.store.path()).unwrap();
        let read_err = OperationStatus::new(&mainnet_fx.store, &mainnet_fx.profile)
            .view(&mainnet_id)
            .unwrap_err();
        assert_malformed(&mainnet_fx.profile, &read_err, label);
        assert_eq!(fs::read(mainnet_fx.store.path()).unwrap(), before);
    }
}

/// Re-signing reads the window without the snapshot checks, so its scope
/// check still refuses a record whose explicit provenance names another chain
/// than the window, and the file stays as it was.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn resign_refuses_provenance_outside_the_window_scope() {
    let (_guard, _home) = homed();
    let mut fx = testnet_fx(ProtectionSetting::Standard);
    fx.open_new(&request("resign-order", canonical(1)));
    let mut bad = fx.wire();
    bad.operations.as_mut().unwrap().records[0].provenance =
        Some(OperationProvenance::for_requirements(
            ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap(),
        ));
    fx.store.seal_unchecked_for_test(&fx.profile, &bad);
    let before = fs::read(fx.store.path()).unwrap();
    let error = fx.store.resign(&fx.profile, &[9; 32]).unwrap_err();
    assert!(
        matches!(error, WindowStoreError::Invalid { .. }),
        "resign must refuse the out-of-scope provenance, got {error:?}"
    );
    assert_eq!(fs::read(fx.store.path()).unwrap(), before);
}

/// A prepared successor whose record names another profile refuses before the
/// store selects or drops either side, on reads and writes alike.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn prepared_image_with_another_record_profile_refuses() {
    let (_guard, _home) = homed();
    let mut fx = testnet_fx(ProtectionSetting::Standard);
    let open_req = request("prepared-profile", canonical(1));
    fx.open_new(&open_req);
    let bid = BusinessId::parse("prepared-profile").unwrap();
    let current = fx.wire();
    let with_prepared = |profile: &str| {
        let mut prepared = current.clone();
        prepared.generation = current.generation + 1;
        prepared.operations.as_mut().unwrap().records[0].profile = profile.to_owned();
        let mut outer = current.clone();
        outer.prepared = Some(Box::new(prepared));
        outer
    };

    // The counter names the current side, so selection drops the prepared one.
    let seal = |fx: &Fx, outer: &WireFile| {
        fx.store.seal_body_unchecked_for_test(
            &fx.profile,
            &serde_json::to_vec(outer).unwrap(),
            &current,
        );
    };
    seal(&fx, &with_prepared("ops"));
    assert!(
        OperationStatus::new(&fx.store, &fx.profile)
            .view(&bid)
            .unwrap()
            .is_some(),
        "a prepared successor of the same profile reads"
    );

    seal(&fx, &with_prepared("other-ops"));
    let before = fs::read(fx.store.path()).unwrap();
    let audit_before = fx.sink.entries.len();
    let read_err = OperationStatus::new(&fx.store, &fx.profile)
        .view(&bid)
        .unwrap_err();
    assert!(
        matches!(read_err, WindowStoreError::Invalid { .. }),
        "{read_err:?}"
    );
    let write_err = fx.open(&open_req).unwrap_err();
    assert!(
        matches!(write_err, WindowStoreError::Invalid { .. }),
        "{write_err:?}"
    );
    assert_eq!(fs::read(fx.store.path()).unwrap(), before);
    assert_eq!(fx.sink.entries.len(), audit_before);

    // The store's own selection refuses either side, before any operation
    // reader runs.
    assert!(matches!(
        fx.store.read_for_inspection(&fx.profile),
        Err(WindowStoreError::Invalid { .. })
    ));
    let mut foreign_current = current.clone();
    foreign_current.operations.as_mut().unwrap().records[0].profile = "other-ops".to_owned();
    fx.store
        .seal_unchecked_for_test(&fx.profile, &foreign_current);
    assert!(matches!(
        fx.store.read_for_inspection(&fx.profile),
        Err(WindowStoreError::Invalid { .. })
    ));
}
