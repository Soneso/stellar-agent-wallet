/// Each persistence boundary selects the entire canonical attempt or the
/// original image, including approval consumption and its debit.
#[test]
#[serial(keyring)]
#[serial(mainnet_clock)]
#[serial]
fn canonical_begin_approval_fault_matrix_reopens_without_split_state() {
    use super::super::store::{
        COMMIT_FAULT_AFTER_COUNTER, COMMIT_FAULT_AFTER_PREPARED, COMMIT_FAULT_COMPACTION,
        arm_accounting_fault,
    };
    use stellar_agent_core::approval::witness::ApprovalDisposition;
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    for point in [
        0,
        255,
        COMMIT_FAULT_AFTER_PREPARED,
        COMMIT_FAULT_AFTER_COUNTER,
        COMMIT_FAULT_COMPACTION,
    ] {
        let mut fx = Fx::with_approvals();
        let handle = fx.open_new(&request("approval-fault", canonical(1)));
        let approval = fx.approve(handle.id());
        let nonce = approval_nonce(&approval);
        let mut mint = fx.operation_mint_request(&handle, tx(1), approval, vec![hold(50)]);
        mint.native_reservation = Some(super::super::ledger::NativeReservation {
            debit_stroops: 50,
            fee_stroops: 0,
        });
        let before = file_bytes(&fx);
        let audit = fx.sink.entries.len();
        fx.sink.fail = point == 0;
        let result = {
            let _write = (point == 255).then(super::super::store::fail_store_writes);
            let _fault = (point != 0 && point != 255).then(|| arm_accounting_fault(point));
            fx.begin_mint(&handle, &mint)
        };
        assert_eq!(result.is_ok(), point == COMMIT_FAULT_COMPACTION, "{point}");
        let committed = point == COMMIT_FAULT_AFTER_COUNTER || point == COMMIT_FAULT_COMPACTION;
        fx.store = PersistedWindowStore::at_path(fx.store.path().to_owned());
        let wire = fx.wire();
        assert_eq!(wire.authorizations.len(), usize::from(committed), "{point}");
        assert_eq!(
            fx.record(handle.id()).attempts.len(),
            usize::from(committed),
            "{point}"
        );
        assert_eq!(
            approval_disposition(&fx.store, &fx.profile, &nonce),
            if committed {
                ApprovalDisposition::Consumed
            } else {
                ApprovalDisposition::Pending
            },
            "{point}"
        );
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .native_reserved_stroops(None)
                .unwrap(),
            if committed { 50 } else { 0 },
            "{point}"
        );
        if point == 0 || point == 255 {
            assert_eq!(file_bytes(&fx), before, "{point}");
        }
        assert_eq!(
            fx.sink.entries.len() - audit,
            if point == 0 { 0 } else { 2 },
            "one mint and one transition row at {point}"
        );
        fx.sink.fail = false;
        if committed {
            let before = file_bytes(&fx);
            assert!(matches!(
                fx.begin_mint(&handle, &mint),
                Err(WindowStoreError::AttemptOpen)
            ));
            assert_eq!(file_bytes(&fx), before);
        } else {
            fx.begin_mint(&handle, &mint).unwrap();
        }
        assert_eq!(fx.wire().authorizations.len(), 1);
        assert_eq!(fx.record(handle.id()).attempts.len(), 1);
        assert_eq!(
            OperationStatus::new(&fx.store, &fx.profile)
                .native_reserved_stroops(None)
                .unwrap(),
            50
        );
        assert_eq!(
            approval_disposition(&fx.store, &fx.profile, &nonce),
            ApprovalDisposition::Consumed
        );
    }
}

#[test]
#[serial(keyring)]
#[serial(mainnet_clock)]
#[serial]
fn canonical_begin_approval_lineage_limits_and_original_execution_end() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let mut fx = Fx::with_approvals();
    let handle = fx.open_new(&request("approval-lineage", canonical(1)));
    let approval = fx.approve(handle.id());
    let nonce = approval_nonce(&approval);
    for n in 1..=8 {
        fx.clock.set(T0 + u64::from(n - 1) * 1_000);
        fx.not_included_attempt_under(&handle, n, approval.clone());
        let record = fx.record(handle.id());
        assert_eq!(record.attempts.len(), usize::from(n));
        assert_eq!(record.execution_expires_at_ms, Some(T0 + APPROVAL_MS));
        let consumed = fx.wire().approvals.unwrap().records[0].consumed_at_ms;
        assert_eq!(consumed, Some(T0));
        if n < 8 {
            let good = fx.operation_mint_request(&handle, tx(n + 1), approval.clone(), vec![]);
            for label in ["stale-predecessor", "stale-digest", "no-proof"] {
                let mut bad = good.clone();
                match label {
                    "stale-predecessor" => {
                        bad.predecessor = Some(AuthorizationId::from_bytes([0x99; 32]))
                    }
                    "stale-digest" => bad.intent_digest = Some([0x99; 32]),
                    _ => fx.rewrite(|wire| {
                        section_mut(wire).records[0]
                            .attempts
                            .last_mut()
                            .unwrap()
                            .decision
                            .as_mut()
                            .unwrap()
                            .projected = false;
                    }),
                }
                let before = file_bytes(&fx);
                let error = fx.begin_mint(&handle, &bad).unwrap_err();
                match label {
                    "no-proof" => assert!(matches!(error, WindowStoreError::RetryRefused)),
                    "stale-predecessor" => assert!(matches!(
                        error,
                        WindowStoreError::AuthorizationRefused {
                            precondition: MainnetPrecondition::PredecessorMismatch
                        }
                    )),
                    _ => assert!(matches!(
                        error,
                        WindowStoreError::AuthorizationRefused {
                            precondition: MainnetPrecondition::IntentDivergence
                        }
                    )),
                }
                assert_eq!(file_bytes(&fx), before);
                if label == "no-proof" {
                    fx.rewrite(|wire| {
                        section_mut(wire).records[0]
                            .attempts
                            .last_mut()
                            .unwrap()
                            .decision
                            .as_mut()
                            .unwrap()
                            .projected = true;
                    });
                }
            }
        }
    }
    let ninth = fx.operation_mint_request(&handle, tx(9), approval, vec![]);
    let before = file_bytes(&fx);
    assert!(matches!(
        fx.begin_mint(&handle, &ninth),
        Err(WindowStoreError::AttemptLimit)
    ));
    assert_eq!(file_bytes(&fx), before);
    assert_eq!(
        fx.wire()
            .authorizations
            .iter()
            .filter(|auth| auth.approval_nonce.as_deref() == Some(&nonce))
            .count(),
        8
    );
}

#[test]
#[serial(keyring)]
#[serial(mainnet_clock)]
#[serial]
fn canonical_begin_rechecks_a_concurrently_stricter_floor() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let mut fx = Fx::new();
    cover(&fx);
    let handle = fx.open_new(&request("concurrent-floor", canonical(1)));
    let mut candidate =
        fx.operation_mint_request(&handle, tx(1), fx.fresh_policy(), vec![hold(50)]);
    candidate.native_reservation = Some(super::super::ledger::NativeReservation {
        debit_stroops: 50,
        fee_stroops: 0,
    });
    candidate.floor = Some(super::super::accounting::CheckedFloor::for_test(
        &candidate, "ops", T0, 100,
    ));
    let mut competitor = fx.mint_request(tx(2), fx.fresh_policy(), vec![hold(40)]);
    competitor.native_reservation = Some(super::super::ledger::NativeReservation {
        debit_stroops: 40,
        fee_stroops: 0,
    });
    fx.store
        .mint_authorization(&fx.profile, &competitor)
        .unwrap();
    let before = file_bytes(&fx);
    let audit = fx.sink.entries.len();
    assert!(
        matches!(fx.begin_mint(&handle, &candidate), Err(WindowStoreError::PolicyDenied { reason }) if matches!(*reason, stellar_agent_core::policy::DenyReason::AccountFloorRefused { .. }))
    );
    assert_eq!(file_bytes(&fx), before);
    assert_eq!(fx.sink.entries.len(), audit);
    assert_eq!(fx.record(handle.id()).attempts.len(), 0);
    assert_eq!(fx.wire().authorizations.len(), 1);
    assert_eq!(observed_floor_sum(&fx).unwrap(), 40);
}
