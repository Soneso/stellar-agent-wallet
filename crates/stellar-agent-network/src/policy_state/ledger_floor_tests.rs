// Floor projection and locked admission through the durable public entries.

fn floor_seen() -> super::super::operations::WindowObservation {
    super::super::operations::WindowObservation {
        ledger: 100,
        close_time_floor_ms: T0 - 5_000,
        observed_at_ms: T0,
    }
}

/// Commits the first write of `l` early enough that the native coverage
/// marker it establishes covers [`floor_seen`] and every observation
/// [`super::super::accounting::CheckedFloor::for_test`] builds within the
/// 120 s age bound at `T0`, then returns the clock to `T0`.
fn cover(l: &Ledger) {
    l.clock
        .set(T0 - 125_000 - super::super::store::ESTABLISHMENT_ALLOWANCE_MS);
    l.store.record_and_persist(&l.profile, &[]).unwrap();
    l.clock.set(T0);
}

fn floor_sum(
    l: &Ledger,
    seen: Option<super::super::operations::WindowObservation>,
) -> Result<u64, WindowStoreError> {
    super::super::operations::OperationStatus::new(&l.store, &l.profile)
        .floor_reserved_stroops(seen, None)
}

fn floor_unread<T>(result: Result<T, WindowStoreError>) -> bool {
    matches!(result, Err(WindowStoreError::PolicyDenied { reason })
        if matches!(*reason, stellar_agent_core::policy::DenyReason::AccountUnread))
}

fn seal_floor(l: &Ledger, mut wire: WireFile) {
    wire.generation += 1;
    l.store.seal_unchecked_for_test(&l.profile, &wire);
}

fn malformed_floor(error: &WindowStoreError) -> bool {
    matches!(
        error,
        WindowStoreError::ProtectedStateUnverifiable {
            defect: super::super::store::StateDefect::Malformed
        }
    )
}

#[test]
#[serial(clock)]
#[serial]
fn floor_projection_release_and_legacy_matrix() {
    for chain in [Caip2::Mainnet, Caip2::Testnet] {
        floor_release_on_chain(chain);
    }
}

fn floor_release_on_chain(chain: Caip2) {
    use super::super::operations::{CommitId, ReleaseBound, ReleaseClass, ReleaseRow};
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let l = Ledger::on_chain(chain, false);
    cover(&l);
    let mut request = l.request(
        tx(1),
        vec![hold(25), hold_in("other", 25), hold_in("third", 25)],
    );
    request.native_reservation = Some(NATIVE);
    let minted = l.mint(&request).unwrap();
    l.claim(&request, &minted).unwrap();
    l.consume(&request, &minted, &l.consumption(&request.binding))
        .unwrap();
    l.pin(8, [8; 32]);
    assert_eq!(
        floor_sum(&l, Some(floor_seen())).unwrap(),
        325,
        "used and old-epoch exposure counts once"
    );
    assert!(
        floor_unread(floor_sum(&l, None)),
        "the balance observation is mandatory"
    );
    let mut wire = l.wire();
    wire.authorizations[0].native_reservation = None;
    seal_floor(&l, wire);
    let bytes = l.bytes();
    assert!(
        floor_unread(floor_sum(&l, Some(floor_seen()))),
        "legacy use refuses"
    );
    assert_eq!(l.bytes(), bytes, "strict use does not rewrite history");
    assert_eq!(
        l.record(minted.id).state,
        AuthorizationState::Used,
        "lifecycle reads remain available"
    );
    let baseline = l.wire();
    for (bound, released) in [
        (ReleaseBound::Ledger(99), true),
        (ReleaseBound::Ledger(100), true),
        (ReleaseBound::Ledger(101), false),
        (ReleaseBound::CloseTime(T0 - 5_001), true),
        (ReleaseBound::CloseTime(T0 - 5_000), true),
        (ReleaseBound::CloseTime(T0 - 4_999), false),
        (ReleaseBound::Always, true),
    ] {
        let mut wire = baseline.clone();
        wire.authorizations[0].native_release = Some(ReleaseRow {
            class: ReleaseClass::Settled,
            bound,
            observed_ledger: None,
            commit_id: CommitId::from_bytes([1; 16]),
        });
        wire.last_observation = Some(super::super::operations::WindowObservation {
            ledger: 1_000,
            close_time_floor_ms: T0 + 100_000,
            observed_at_ms: T0,
        });
        seal_floor(&l, wire);
        let result = floor_sum(&l, Some(floor_seen()));
        if released {
            assert_eq!(result.unwrap(), 0, "covered release {bound:?}");
        } else {
            assert!(
                floor_unread(result),
                "newer stored observation cannot release {bound:?}"
            );
        }
    }
    for (ledger, close) in [(Some(101), None), (None, Some(T0 - 4_999))] {
        let mut wire = l.wire();
        wire.admissible_floor_ledger = ledger;
        wire.admissible_floor_close_time_ms = close;
        seal_floor(&l, wire);
        assert!(
            floor_unread(floor_sum(&l, Some(floor_seen()))),
            "pruned release coverage"
        );
    }
    let l = Ledger::on_chain(chain, false);
    cover(&l);
    l.mint(&l.request(message(1), vec![])).unwrap();
    assert_eq!(
        floor_sum(&l, Some(floor_seen())).unwrap(),
        0,
        "message has no value obligation"
    );
    let legacy = l.mint(&l.request(tx(2), vec![])).unwrap();
    assert!(floor_unread(floor_sum(&l, Some(floor_seen()))));
    l.store
        .invalidate_authorization(&l.profile, legacy.id, "unused")
        .unwrap();
    assert_eq!(l.record(legacy.id).state, AuthorizationState::Invalidated);
    // Nothing can sign under a revoked authorization that was never claimed,
    // so the revocation proves it unspent. Only a claimed one keeps counting.
    assert_eq!(
        floor_sum(&l, Some(floor_seen())).unwrap(),
        0,
        "an unclaimed revocation releases without inferred amounts"
    );
    let expiring = l.mint(&l.request(tx(3), vec![])).unwrap();
    l.clock.set(T0 + TTL_MS + 1);
    l.store.record_and_persist(&l.profile, &[]).unwrap();
    assert_eq!(l.record(expiring.id).state, AuthorizationState::Expired);
    assert_eq!(
        l.record(expiring.id).native_release.unwrap().bound,
        ReleaseBound::Always,
        "unused expiry proves release without inferred amounts"
    );
    assert_eq!(
        floor_sum(&l, Some(floor_seen())).unwrap(),
        0,
        "neither unused record counts"
    );
    l.clock.set(T0 + 100 * 86_400_000);
    l.store.record_and_persist(&l.profile, &[]).unwrap();
    assert_eq!(
        l.wire()
            .authorizations
            .iter()
            .map(|auth| auth.id)
            .collect::<Vec<_>>(),
        Vec::new(),
        "released and valueless records are collected, the revoked one among them"
    );
}

#[test]
#[serial(clock)]
#[serial]
fn floor_numeric_and_ambiguous_zero_refuse_only_use() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let l = Ledger::new();
    cover(&l);
    for id in 1..=3 {
        let mut request = l.request(tx(id), vec![]);
        request.native_reservation = Some(NativeReservation {
            debit_stroops: i64::MAX,
            fee_stroops: 0,
        });
        l.mint(&request).unwrap();
        if id == 2 {
            assert_eq!(
                floor_sum(&l, Some(floor_seen())).unwrap(),
                u64::MAX - 1,
                "checked conversion boundary"
            );
        }
    }
    assert!(
        matches!(
            floor_sum(&l, Some(floor_seen())),
            Err(WindowStoreError::AccountingOverflow)
        ),
        "several valid i64 records exceed u64"
    );
    let l = Ledger::new();
    cover(&l);
    let mut request = l.request(
        DomainBinding::Soroban {
            intent_digest: [6; 32],
        },
        vec![],
    );
    request.native_reservation = Some(NativeReservation::default());
    let minted = l.mint(&request).unwrap();
    let bytes = l.bytes();
    assert!(
        floor_unread(floor_sum(&l, Some(floor_seen()))),
        "ambiguous old Soroban zero"
    );
    assert_eq!(l.bytes(), bytes);
    l.store
        .invalidate_authorization(&l.profile, minted.id, "unused")
        .unwrap();
    assert_eq!(
        l.record(minted.id).state,
        AuthorizationState::Invalidated,
        "revocation remains available"
    );
    // No claim precedes the revocation, so no signature exists and the
    // ambiguous amount cannot be spent. Only a claimed one keeps refusing.
    assert_eq!(
        floor_sum(&l, Some(floor_seen())).unwrap(),
        0,
        "an unclaimed revocation is release evidence"
    );
}

/// An unlinked payment that is abandoned before its signing claim stops
/// counting toward the native floor, so the next payment is admitted, and a
/// later reset drops its record.
#[test]
#[serial(clock)]
#[serial]
fn an_unused_invalidation_frees_the_floor_and_a_reset_drops_it() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let l = Ledger::new();
    cover(&l);
    let abandoned = l.mint(&floor_request(&l, 1, T0, 100)).unwrap();
    let blocked = l.mint(&floor_request(&l, 2, T0, 100));
    assert!(
        matches!(blocked, Err(WindowStoreError::PolicyDenied { .. })),
        "the open payment blocks a second one: {blocked:?}"
    );
    assert!(
        l.store
            .invalidate_authorization(&l.profile, abandoned.id, "abandoned")
            .unwrap()
    );
    let record = l.record(abandoned.id);
    assert_eq!(record.state, AuthorizationState::Invalidated);
    assert_eq!(record.invalidation.as_deref(), Some("abandoned"));
    assert_eq!(record.disposition, Some(Disposition::Unused));
    assert_eq!(floor_sum(&l, Some(floor_seen())).unwrap(), 0);
    let next = l.mint(&floor_request(&l, 2, T0, 100)).unwrap();

    l.clock.set(T0 + APPROVAL_MS + 1);
    l.reset(T0 + APPROVAL_MS + 1).unwrap();
    let kept: Vec<_> = l.wire().authorizations.iter().map(|auth| auth.id).collect();
    assert!(!kept.contains(&abandoned.id), "{kept:?}");
    assert!(!kept.contains(&next.id), "{kept:?}");
}

/// The next write heals an invalidated record that a store holds without a
/// release row, and the write after that finds nothing to commit. A reset
/// that is the next write heals the record first and then drops it.
#[test]
#[serial(clock)]
#[serial]
fn a_stored_invalidation_heals_once() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let l = Ledger::new();
    cover(&l);
    let minted = l.mint(&floor_request(&l, 1, T0, 100)).unwrap();
    let mut wire = l.wire();
    wire.holds.clear();
    let auth = &mut wire.authorizations[0];
    auth.state = AuthorizationState::Invalidated;
    auth.settled_ms = Some(T0);
    auth.invalidation = Some("abandoned".to_owned());
    seal_floor(&l, wire);
    assert_eq!(floor_sum(&l, Some(floor_seen())).unwrap(), 50);

    let mut reset = l.wire();
    reset_survivors(&mut reset, T0 + APPROVAL_MS + 1);
    assert!(
        reset.authorizations.is_empty(),
        "a reset heals before it retains"
    );

    let again = || {
        l.store
            .invalidate_authorization(&l.profile, minted.id, "again")
            .unwrap()
    };
    assert!(!again(), "a settled record is not invalidated twice");
    let record = l.record(minted.id);
    assert_eq!(record.disposition, Some(Disposition::Unused));
    assert_eq!(record.invalidation.as_deref(), Some("abandoned"));
    let release = record.native_release.unwrap();
    assert_eq!(release.class, ReleaseClass::ProvedUnspent);
    assert_eq!(
        release.bound,
        super::super::operations::ReleaseBound::Always
    );
    assert_eq!(floor_sum(&l, Some(floor_seen())).unwrap(), 0);
    let healed = l.bytes();
    assert!(!again());
    assert_eq!(l.bytes(), healed, "a second sweep commits nothing");
}

fn floor_request(l: &Ledger, id: u8, at: u64, balance: i64) -> MintRequest {
    let mut request = l.request(tx(id), vec![hold(50)]);
    request.native_reservation = Some(NativeReservation {
        debit_stroops: 50,
        fee_stroops: 0,
    });
    request.floor = Some(super::super::accounting::CheckedFloor::for_test(
        &request, "ledger", at, balance,
    ));
    request
}

#[test]
#[serial(clock)]
#[serial]
fn floor_locked_admission_rechecks_and_preserves_refusals() {
    use stellar_agent_core::policy::DenyReason;
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let l = Ledger::new();
    cover(&l);
    let mut first = floor_request(&l, 1, T0, 100);
    first.holds.clear();
    l.mint(&first).unwrap();
    let mut request = floor_request(&l, 2, T0, 100);
    request.holds.clear();
    let before = l.bytes();
    for _ in 0..2 {
        assert!(
            matches!(l.mint(&request), Err(WindowStoreError::PolicyDenied { reason })
            if *reason == DenyReason::AccountFloorRefused { min_stroops: 20, balance_after_stroops: 0 }),
            "the locked sum prevents the second debit"
        );
        assert_eq!(
            l.bytes(),
            before,
            "floor refusal consumes no nonce or capacity"
        );
    }
    let mut funded = request.clone();
    funded.floor = Some(super::super::accounting::CheckedFloor::for_test(
        &funded, "ledger", T0, 120,
    ));
    l.mint(&funded).unwrap();
    assert_eq!(
        floor_sum(&l, Some(floor_seen())).unwrap(),
        100,
        "funding resumes once"
    );
    assert_eq!(refusal(l.mint(&funded)), CheckedPrecondition::DuplicateOpen);
    let mut repeated = under_policy(funded.clone(), T0 + APPROVAL_MS);
    repeated.floor = Some(super::super::accounting::CheckedFloor::for_test(
        &repeated, "ledger", T0, 1_000,
    ));
    assert!(
        matches!(
            l.mint(&repeated),
            Err(WindowStoreError::AuthorizationRefused {
                precondition: CheckedPrecondition::DuplicateOpen
            })
        ),
        "policy replay with ample balance still refuses duplicate content"
    );
    for (at, expected) in [(T0 + 1, "account.unread"), (T0 - 120_001, "account.stale")] {
        let bytes = l.bytes();
        let result = l.mint(&floor_request(&l, 3, at, 1_000));
        let Err(WindowStoreError::PolicyDenied { reason }) = result else {
            panic!("expected {expected}")
        };
        assert_eq!(reason.code(), expected, "mint observation age");
        assert_eq!(l.bytes(), bytes);
    }
    l.mint(&floor_request(&l, 3, T0 - 120_000, 1_000)).unwrap();
    let mut mismatch = floor_request(&l, 4, T0, 1_000);
    mismatch.bindings.signer = [9; 32];
    assert!(
        floor_unread(l.mint(&mismatch)),
        "source binding cannot change"
    );
    let mut mismatch = floor_request(&l, 4, T0, 1_000);
    mismatch.native_reservation.as_mut().unwrap().debit_stroops = 49;
    assert!(
        floor_unread(l.mint(&mismatch)),
        "authenticated native amounts cannot change"
    );
    let mut mismatch = floor_request(&l, 4, T0, 1_000);
    mismatch.binding = tx(5);
    assert!(
        floor_unread(l.mint(&mismatch)),
        "authenticated action cannot change"
    );
}

#[test]
#[serial(clock)]
#[serial]
fn two_process_floor_admission_is_serial() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let child_dir = std::env::var_os("STELLAR_AGENT_COMPOSED_DIRECTORY");
    let parent_dir = child_dir.is_none().then(|| TempDir::new().unwrap());
    let dir = child_dir
        .as_ref()
        .map(std::path::Path::new)
        .unwrap_or_else(|| parent_dir.as_ref().unwrap().path());
    let l = composed::process_ledger(dir);
    if child_dir.is_some() {
        l.nonces.set(100);
        assert_eq!(
            floor_sum(&l, Some(floor_seen())).unwrap(),
            0,
            "both read zero reservations"
        );
        let request = floor_request(&l, 2, T0, 100);
        composed::handshake();
        let before = l.bytes();
        assert!(
            matches!(l.mint(&request), Err(WindowStoreError::PolicyDenied { reason })
            if matches!(*reason, stellar_agent_core::policy::DenyReason::AccountFloorRefused { balance_after_stroops: 0, .. })),
            "the second process rechecks committed exposure"
        );
        assert_eq!(l.bytes(), before, "the stale process writes nothing");
        return;
    }
    l.pin(7, [7; 32]);
    cover(&l);
    l.store.record_and_persist(&l.profile, &[hold(0)]).unwrap();
    let child = composed::child_at_boundary(
        dir,
        "floor",
        "policy_state::ledger::tests::two_process_floor_admission_is_serial",
    );
    l.mint(&floor_request(&l, 1, T0, 100)).unwrap();
    let output = composed::release_child(child);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        l.wire().authorizations.len(),
        1,
        "exactly one writer commits"
    );
    assert_eq!(floor_sum(&l, Some(floor_seen())).unwrap(), 50);
}

#[test]
#[serial(clock)]
#[serial]
fn floor_mint_commit_crash_matrix() {
    use super::super::store::{
        COMMIT_FAULT_AFTER_COUNTER, COMMIT_FAULT_AFTER_PREPARED, COMMIT_FAULT_COMPACTION,
        arm_accounting_fault,
    };
    for point in [
        COMMIT_FAULT_AFTER_PREPARED,
        COMMIT_FAULT_AFTER_COUNTER,
        COMMIT_FAULT_COMPACTION,
    ] {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let l = Ledger::new();
        cover(&l);
        l.store.record_and_persist(&l.profile, &[hold(0)]).unwrap();
        let mut old = l.request(tx(9), vec![]);
        old.native_reservation = Some(NativeReservation {
            debit_stroops: 10,
            fee_stroops: 0,
        });
        let old_id = l.mint(&old).unwrap().id;
        l.pin(8, [8; 32]);
        let mut request = on_policy(floor_request(&l, 1, T0, 100), 8, [8; 32]);
        request.floor = Some(super::super::accounting::CheckedFloor::for_test(
            &request, "ledger", T0, 100,
        ));
        {
            let _fault = arm_accounting_fault(point);
            let result = l.mint(&request);
            assert_eq!(
                result.is_ok(),
                point == COMMIT_FAULT_COMPACTION,
                "commit result at {point}"
            );
        }
        let restarted = Ledger {
            store: PersistedWindowStore::at_path(l.store.path().to_path_buf()),
            ..l
        };
        let expected = if point == COMMIT_FAULT_AFTER_PREPARED {
            10
        } else {
            60
        };
        assert_eq!(
            floor_sum(&restarted, Some(floor_seen())).unwrap(),
            expected,
            "selected committed generation at {point}"
        );
        assert_eq!(
            restarted.record(old_id).native_reservation,
            old.native_reservation,
            "prior-epoch exposure survives every boundary"
        );
        if expected == 10 {
            restarted.mint(&request).unwrap();
        }
        assert_eq!(floor_sum(&restarted, Some(floor_seen())).unwrap(), 60);
        assert_eq!(
            refusal(restarted.mint(&request)),
            CheckedPrecondition::DuplicateOpen,
            "retry at {point}"
        );
    }
}

#[test]
#[serial(clock)]
#[serial]
fn floor_first_image_failure_never_reads_empty() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    let request = floor_request(&l, 1, T0, 100);
    assert!(
        floor_unread(l.mint(&request)),
        "a floor on the first image has no native coverage"
    );
    let mut first = request.clone();
    first.floor = None;
    {
        let _fault = super::super::store::fail_store_writes();
        assert!(matches!(l.mint(&first), Err(WindowStoreError::Io { .. })));
    }
    for error in [
        floor_sum(&l, Some(floor_seen())).unwrap_err(),
        l.mint(&request).unwrap_err(),
    ] {
        let missing = matches!(
            error,
            WindowStoreError::ProtectedStateUnverifiable {
                defect: super::super::store::StateDefect::MissingFileWithGeneration
            }
        );
        assert!(
            missing,
            "a committed generation without its first image is not zero exposure: {error:?}"
        );
    }
}

#[test]
#[serial(clock)]
#[serial]
fn floor_capacity_sweeps_only_provably_unused_entries() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    cover(&l);
    l.mint(&l.request(tx(1), vec![])).unwrap();
    l.clock.set(T0 + 1);
    for id in 2..=16 {
        let mut request = l.request(tx(id), vec![]);
        request.native_reservation = Some(NativeReservation::default());
        l.mint(&request).unwrap();
    }
    let before = l.bytes();
    assert!(matches!(
        l.mint(&floor_request(&l, 17, T0 + 1, 100)),
        Err(WindowStoreError::AuthorizationRefused {
            precondition: CheckedPrecondition::TooManyOpen
        })
    ));
    assert_eq!(
        l.bytes(),
        before,
        "capacity refusal cannot remove replay protection"
    );
    l.clock.set(T0 + TTL_MS);
    l.mint(&floor_request(&l, 17, T0 + TTL_MS, 100)).unwrap();
    assert_eq!(
        l.wire()
            .authorizations
            .iter()
            .filter(|auth| auth.state.holds())
            .count(),
        16
    );
    assert_eq!(
        floor_sum(&l, Some(floor_seen())).unwrap(),
        50,
        "committed unused expiry releases missing amounts"
    );
}

#[test]
#[serial(clock)]
#[serial]
fn floor_refusal_does_not_consume_durable_approval() {
    use super::super::approvals::{ApprovalState, tests::Fx};
    let mut fx = Fx::new(600_000);
    fx.open();
    fx.consent();
    let now = fx.payload.receipt.verified_at_unix_ms()
        + super::super::store::ESTABLISHMENT_ALLOWANCE_MS
        + 5_000;
    fx.clock.set(now);
    let mut request = fx.mint_request();
    request.native_reservation = Some(NativeReservation {
        debit_stroops: 50,
        fee_stroops: 0,
    });
    request.floor = Some(super::super::accounting::CheckedFloor::for_test(
        &request,
        fx.fixture.name(),
        now,
        69,
    ));
    let before = fx.bytes();
    assert!(
        matches!(fx.store.mint_authorization(fx.fixture.profile(), &request), Err(WindowStoreError::PolicyDenied { reason })
        if matches!(*reason, stellar_agent_core::policy::DenyReason::AccountFloorRefused { .. }))
    );
    assert_eq!(
        fx.view().record.state,
        ApprovalState::Pending,
        "tentative consumption is not committed"
    );
    assert_eq!(fx.bytes(), before);
    request.floor = Some(super::super::accounting::CheckedFloor::for_test(
        &request,
        fx.fixture.name(),
        now,
        70,
    ));
    fx.store
        .mint_authorization(fx.fixture.profile(), &request)
        .unwrap();
    assert_eq!(fx.view().record.state, ApprovalState::Consumed);
}

#[test]
#[serial(clock)]
#[serial]
fn floor_malformed_native_shape_refuses_every_read_and_mint() {
    use hmac::{Hmac, KeyInit, Mac};
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    cover(&l);
    let minted = l.mint(&floor_request(&l, 1, T0, 100)).unwrap();
    let baseline = l.bytes();
    let key = crate::keyring::load_hmac_key_32(&l.profile.policy_window_state_key_id).unwrap();
    for kind in [
        "duplicate",
        "missing fee",
        "missing debit",
        "unknown",
        "unknown marker field",
        "version",
    ] {
        let mut value: serde_json::Value = serde_json::from_slice(&baseline[32..]).unwrap();
        match kind {
            "duplicate" => {
                let duplicate = value["authorizations"][0].clone();
                value["authorizations"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }
            "missing fee" | "missing debit" => {
                value["authorizations"][0]["native_reservation"]
                    .as_object_mut()
                    .unwrap()
                    .remove(if kind == "missing fee" {
                        "fee_stroops"
                    } else {
                        "debit_stroops"
                    });
            }
            "unknown" => {
                value["authorizations"][0]["native_reservation"]["extra"] = serde_json::json!(0);
            }
            "unknown marker field" => {
                value["native_coverage"]["extra"] = serde_json::json!(0);
            }
            "version" => {
                value["version"] = serde_json::json!(super::super::store::WIRE_VERSION_MAX + 1);
            }
            _ => unreachable!(),
        }
        let body = serde_json::to_vec(&value).unwrap();
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key.as_ref()).unwrap();
        mac.update(b"stellar-agent-policy-window/v1/body\x00");
        mac.update(&body);
        let mut bytes = mac.finalize().into_bytes().to_vec();
        bytes.extend(body);
        fs::write(l.store.path(), &bytes).unwrap();
        let errors = [
            floor_sum(&l, Some(floor_seen())).map(|_| ()).unwrap_err(),
            l.store
                .open_authorizations(&l.profile, T0)
                .map(|_| ())
                .unwrap_err(),
            l.mint(&floor_request(&l, 2, T0, 100))
                .map(|_| ())
                .unwrap_err(),
            l.store
                .invalidate_authorization(&l.profile, minted.id, "unused")
                .map(|_| ())
                .unwrap_err(),
        ];
        for error in errors {
            assert!(
                if kind == "version" {
                    matches!(error, WindowStoreError::UnsupportedVersion)
                } else {
                    malformed_floor(&error)
                },
                "{kind}: {error:?}"
            );
        }
        assert_eq!(l.bytes(), bytes, "malformed {kind} is never rewritten");
    }
}

#[test]
#[serial(clock)]
#[serial]
fn two_process_floor_removal_keeps_coverage() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let child_dir = std::env::var_os("STELLAR_AGENT_COMPOSED_DIRECTORY");
    let parent_dir = child_dir.is_none().then(|| TempDir::new().unwrap());
    let dir = child_dir
        .as_ref()
        .map(std::path::Path::new)
        .unwrap_or_else(|| parent_dir.as_ref().unwrap().path());
    let l = composed::process_ledger(dir);
    if child_dir.is_some() {
        l.nonces.set(100);
        assert_eq!(floor_sum(&l, Some(floor_seen())).unwrap(), 50);
        let request = floor_request(&l, 2, T0, 200);
        composed::handshake();
        let before = l.bytes();
        assert!(
            floor_unread(l.mint(&request)),
            "a stale process cannot use a pre-settlement balance after removal"
        );
        assert_eq!(l.bytes(), before);
        assert!(
            l.wire().authorizations.is_empty(),
            "removed history cannot return"
        );
        return;
    }
    l.pin(7, [7; 32]);
    cover(&l);
    let mut request = floor_request(&l, 1, T0, 200);
    request.holds.clear();
    let minted = l.mint(&request).unwrap();
    l.claim(&request, &minted).unwrap();
    l.consume(&request, &minted, &consumption_of(&request.binding))
        .unwrap();
    let mut wire = l.wire();
    wire.authorizations[0].native_release = Some(ReleaseRow {
        class: ReleaseClass::Settled,
        bound: super::super::operations::ReleaseBound::Ledger(101),
        observed_ledger: Some(101),
        commit_id: CommitId::random(),
    });
    seal_floor(&l, wire);
    let child = composed::child_at_boundary(
        dir,
        "floor-removal",
        "policy_state::ledger::tests::two_process_floor_removal_keeps_coverage",
    );
    {
        let lock =
            WindowStoreLock::acquire_for(l.store.path(), &l.profile.policy_window_state_key_id)
                .unwrap();
        let (key, _) = l.store.load_or_mint_key(&l.profile).unwrap();
        let generation = generation_entry_ref(&l.profile);
        let original = l
            .store
            .read_verified(&l.profile, &key, &generation)
            .unwrap();
        let mut next = original.clone();
        super::super::operations::remove_authorizations(&mut next, |auth| auth.id == minted.id);
        l.store
            .commit_generation(&key, &generation, original, next)
            .unwrap();
        drop(lock);
    }
    let output = composed::release_child(child);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(l.wire().admissible_floor_ledger, Some(101));
}

const DAY_MS: u64 = 86_400_000;

/// A used, unlinked authorization reserving 50 native stroops.
fn used_native(l: &Ledger, id: u8) -> (MintRequest, MintedRecord) {
    let mut request = l.request(tx(id), vec![]);
    request.native_reservation = Some(NativeReservation {
        debit_stroops: 50,
        fee_stroops: 0,
    });
    let minted = l.mint(&request).unwrap();
    l.claim(&request, &minted).unwrap();
    l.consume(&request, &minted, &consumption_of(&request.binding))
        .unwrap();
    (request, minted)
}

fn retains(l: &Ledger, id: AuthorizationId) -> bool {
    l.wire().authorizations.iter().any(|auth| auth.id == id)
}

/// A balance observation `close_time_floor_ms` closes at, read 5 s later.
fn seen_at_close(close_time_floor_ms: u64) -> super::super::operations::WindowObservation {
    super::super::operations::WindowObservation {
        ledger: 100,
        close_time_floor_ms,
        observed_at_ms: close_time_floor_ms + 5_000,
    }
}

#[test]
#[serial(clock)]
#[serial]
fn floor_unreleased_history_is_retained() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    cover(&l);
    let (_, minted) = used_native(&l, 1);
    assert_eq!(floor_sum(&l, Some(floor_seen())).unwrap(), 50);
    for at in [T0 + 100 * DAY_MS, T0 + 200 * DAY_MS, T0 + 1_000] {
        l.clock.set(at);
        l.store.record_and_persist(&l.profile, &[]).unwrap();
        assert!(
            retains(&l, minted.id),
            "an unreleased value row stays whatever its link, age or clock: {at}"
        );
        assert_eq!(
            floor_sum(&l, Some(floor_seen())).unwrap(),
            50,
            "the retained obligation still counts at {at}"
        );
    }
}

#[test]
#[serial(clock)]
#[serial]
fn legacy_unlinked_rows_refuse_floor_use_forever() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    let request = l.request(tx(1), vec![]);
    let minted = l.mint(&request).unwrap();
    l.claim(&request, &minted).unwrap();
    let mut legacy = l.wire();
    legacy.version = super::super::store::WIRE_VERSION_POLICY_AUTHORITY;
    legacy.native_coverage = None;
    legacy.admissible_floor_close_time_ms = None;
    for auth in &mut legacy.authorizations {
        auth.pair_owned = false;
        if let DomainBinding::Transaction { max_time, .. } = &mut auth.binding {
            *max_time = None;
        }
    }
    seal_floor(&l, legacy);
    l.store.record_and_persist(&l.profile, &[]).unwrap();
    assert!(
        l.wire().native_coverage.is_some(),
        "the upgrade write establishes the marker"
    );
    let covered = seen_at_close(l.wire().admissible_floor_close_time_ms.unwrap());
    assert!(
        floor_unread(floor_sum(&l, Some(covered))),
        "a claimed row without amounts refuses floor use after establishment"
    );
    // The first write settles the claim as expired; the second lies past
    // the retention window of that settlement.
    for at in [T0 + 100 * DAY_MS, T0 + 110 * DAY_MS] {
        l.clock.set(at);
        l.store.record_and_persist(&l.profile, &[]).unwrap();
    }
    assert!(
        retains(&l, minted.id),
        "a legacy claimed unlinked row stays after 110 days"
    );
    let covered = seen_at_close(l.wire().admissible_floor_close_time_ms.unwrap());
    assert!(
        floor_unread(floor_sum(&l, Some(covered))),
        "a legacy claimed unlinked row refuses floor use after 100 days"
    );
}

#[test]
#[serial(clock)]
#[serial]
fn native_coverage_writes_version_18_and_older_max_refuses() {
    use super::super::store::{
        READER_VERSION_CAP, WIRE_VERSION_CANONICAL_LINEAGE, WIRE_VERSION_NATIVE_COVERAGE,
    };
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    let written = l.mint(&l.request(message(1), vec![]));
    assert!(
        written.is_ok(),
        "a marker write selects its version: {written:?}"
    );
    let wire = l.wire();
    assert!(wire.native_coverage.is_some());
    assert_eq!(wire.version, WIRE_VERSION_NATIVE_COVERAGE);
    assert_eq!(WIRE_VERSION_NATIVE_COVERAGE, 18);
    let bytes = l.bytes();
    READER_VERSION_CAP.set(Some(WIRE_VERSION_CANONICAL_LINEAGE));
    let read = l.store.read_for_inspection(&l.profile).map(|_| ());
    let mint = l.mint(&l.request(message(2), vec![])).map(|_| ());
    READER_VERSION_CAP.set(None);
    for result in [read, mint] {
        assert!(
            matches!(result, Err(WindowStoreError::UnsupportedVersion)),
            "a reader capped at 17 refuses a covered file: {result:?}"
        );
    }
    assert_eq!(l.bytes(), bytes, "a capped reader never rewrites it");
}

#[test]
#[serial(clock)]
#[serial]
fn native_coverage_below_version_18_is_invalid() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    let minted = l.mint(&l.request(tx(1), vec![])).unwrap();
    let mut wire = l.wire();
    wire.version = super::super::store::WIRE_VERSION_CANONICAL_LINEAGE;
    seal_floor(&l, wire);
    let bytes = l.bytes();
    let results = [
        l.store.read_for_inspection(&l.profile).map(|_| ()),
        floor_sum(&l, Some(floor_seen())).map(|_| ()),
        l.store.open_authorizations(&l.profile, T0).map(|_| ()),
        l.mint(&l.request(tx(2), vec![])).map(|_| ()),
        l.store
            .invalidate_authorization(&l.profile, minted.id, "unused")
            .map(|_| ()),
    ];
    for result in results {
        assert!(
            matches!(&result, Err(error) if malformed_floor(error)),
            "a marker below version 18 is invalid: {result:?}"
        );
    }
    assert_eq!(l.bytes(), bytes, "an invalid marker is never rewritten");
}

#[test]
#[serial(clock)]
#[serial]
fn reset_keeps_unreleased_native_rows() {
    use stellar_agent_core::profile::receipt::EnvelopeIdentity;
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    let (_, kept) = used_native(&l, 1);
    let (bounded_req, bounded) = used_native(&l, 2);
    let DomainBinding::Transaction {
        source,
        sequence,
        unsigned_envelope_sha256,
        tx_hash,
        ..
    } = &bounded_req.binding
    else {
        panic!("expected transaction binding");
    };
    let commit_id = CommitId::random();
    let mut wire = l.wire();
    wire.authorizations
        .iter_mut()
        .find(|auth| auth.id == bounded.id)
        .unwrap()
        .native_release = Some(ReleaseRow {
        class: ReleaseClass::Settled,
        bound: super::super::operations::ReleaseBound::Ledger(101),
        observed_ledger: Some(101),
        commit_id,
    });
    wire.pair_releases.push(PairRelease {
        chain: super::super::store::ChainScope::for_chain(l.profile.chain_id),
        source: source.clone(),
        sequence: *sequence,
        identity: EnvelopeIdentity::Unsigned(*unsigned_envelope_sha256),
        tx_hash: *tx_hash,
        commit_id,
        evidence_digest: [0x22; 32],
        primary_ledger: 101,
        witness_ledger: 101,
        outcome_checked: true,
    });
    seal_floor(&l, wire);
    let ended = T0 + APPROVAL_MS + 1;
    l.clock.set(ended);
    l.reset(ended).unwrap();
    assert!(
        retains(&l, kept.id),
        "an unreleased value row survives a reset past its authority end"
    );
    assert!(!retains(&l, bounded.id), "a released ended row leaves");
    assert_eq!(
        l.wire().admissible_floor_ledger,
        Some(101),
        "the dropped bounded row raises the ledger floor"
    );
    assert!(
        l.wire().pair_releases.iter().any(|release| {
            release.source == *source
                && release.sequence == *sequence
                && release.identity == EnvelopeIdentity::Unsigned(*unsigned_envelope_sha256)
                && release.outcome_checked
        }),
        "the reset successor keeps the checked pair release"
    );
}

#[test]
#[serial(clock)]
#[serial]
fn settled_native_release_without_pair_release_survives_reset_and_pruning() {
    use stellar_agent_core::profile::receipt::EnvelopeIdentity;
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    let (settled_req, settled_only) = used_native(&l, 1);
    let DomainBinding::Transaction {
        source,
        sequence,
        unsigned_envelope_sha256,
        tx_hash,
        ..
    } = &settled_req.binding
    else {
        panic!("expected transaction binding");
    };
    let commit_id = CommitId::random();
    let mut wire = l.wire();
    wire.authorizations
        .iter_mut()
        .find(|auth| auth.id == settled_only.id)
        .unwrap()
        .native_release = Some(ReleaseRow {
        class: ReleaseClass::Settled,
        bound: super::super::operations::ReleaseBound::Ledger(101),
        observed_ledger: Some(101),
        commit_id,
    });
    // A pair release for another sequence and a sequence-only release for the same
    // sequence neither prove a checked outcome for this authorization.
    wire.pair_releases.push(PairRelease {
        chain: super::super::store::ChainScope::for_chain(l.profile.chain_id),
        source: source.clone(),
        sequence: *sequence + 1,
        identity: EnvelopeIdentity::Unsigned(*unsigned_envelope_sha256),
        tx_hash: *tx_hash,
        commit_id,
        evidence_digest: [0x33; 32],
        primary_ledger: 101,
        witness_ledger: 101,
        outcome_checked: true,
    });
    wire.pair_releases.push(PairRelease {
        chain: super::super::store::ChainScope::for_chain(l.profile.chain_id),
        source: source.clone(),
        sequence: *sequence,
        identity: EnvelopeIdentity::Unsigned(*unsigned_envelope_sha256),
        tx_hash: *tx_hash,
        commit_id,
        evidence_digest: [0x34; 32],
        primary_ledger: 101,
        witness_ledger: 101,
        outcome_checked: false,
    });
    seal_floor(&l, wire);

    let aged = T0 + 100 * DAY_MS;
    l.clock.set(aged);
    l.store.record_and_persist(&l.profile, &[]).unwrap();
    assert!(
        retains(&l, settled_only.id),
        "a settled native release without a checked pair release must survive history pruning"
    );
    assert_eq!(
        l.wire().admissible_floor_ledger,
        None,
        "retained row must not be dropped during pruning"
    );

    l.reset(aged).unwrap();
    assert!(
        retains(&l, settled_only.id),
        "a settled native release without a checked pair release must survive reset"
    );
    assert_eq!(
        l.wire().admissible_floor_ledger,
        None,
        "retained row must not be dropped during reset"
    );

    // Once checked pair-release evidence for the matching source, sequence and
    // unsigned identity is recorded, pruning drops the aged settled row and
    // raises the ledger floor.
    let mut wire = l.wire();
    wire.pair_releases
        .iter_mut()
        .find(|release| release.sequence == *sequence)
        .unwrap()
        .outcome_checked = true;
    seal_floor(&l, wire);
    l.store.record_and_persist(&l.profile, &[]).unwrap();
    assert!(
        !retains(&l, settled_only.id),
        "a settled row with matching checked pair release leaves on pruning"
    );
    assert_eq!(
        l.wire().admissible_floor_ledger,
        Some(101),
        "the dropped row raises the ledger floor once checked release is recorded"
    );
}

#[test]
#[serial(clock)]
#[serial]
fn reset_carries_floors_and_marker() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    l.mint(&l.request(tx(1), vec![])).unwrap();
    let mut wire = l.wire();
    let marker = wire.native_coverage;
    assert!(marker.is_some());
    wire.admissible_floor_ledger = Some(200);
    wire.admissible_floor_close_time_ms = Some(T0 + 900_000);
    seal_floor(&l, wire);
    let ended = T0 + APPROVAL_MS + 1;
    l.clock.set(ended);
    l.reset(ended).unwrap();
    let after = l.wire();
    assert_eq!(after.native_coverage, marker, "the successor keeps the marker");
    assert_eq!(after.admissible_floor_ledger, Some(200));
    assert_eq!(after.admissible_floor_close_time_ms, Some(T0 + 900_000));
}

#[test]
#[serial(clock)]
#[serial]
fn removal_of_unreleased_row_clears_marker() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    let (_, minted) = used_native(&l, 1);
    let note = l.mint(&l.request(message(1), vec![])).unwrap();
    let mut wire = l.wire();
    assert!(wire.native_coverage.is_some());
    super::super::operations::remove_authorizations(&mut wire, |auth| auth.id == note.id);
    assert!(
        wire.native_coverage.is_some(),
        "a row without native effect leaves the marker"
    );
    super::super::operations::remove_authorizations(&mut wire, |auth| auth.id == minted.id);
    assert_eq!(
        wire.native_coverage, None,
        "removing an unreleased value row clears the marker"
    );
    seal_floor(&l, wire);
    assert!(floor_unread(floor_sum(&l, Some(floor_seen()))));
}

#[test]
#[serial(clock)]
#[serial]
fn marker_establishment_matrix() {
    use super::super::store::{ESTABLISHMENT_ALLOWANCE_MS, WireBucket, WireRecord};
    use stellar_agent_core::policy::DenyReason;
    use stellar_agent_test_support::window_file::body_without_coverage;
    let later = T0 + 1_000;
    let above = later + ESTABLISHMENT_ALLOWANCE_MS + 600_000;
    for (case, floor_read) in [
        ("fresh", false),
        ("v16 upgrade", false),
        ("v17 upgrade", false),
        ("v17 upgrade above the floor", false),
        ("reset", false),
        ("fresh", true),
        ("v16 upgrade", true),
        ("v17 upgrade", true),
        ("v17 upgrade above the floor", true),
    ] {
        let write = |l: &Ledger| {
            if floor_read {
                l.store.ensure_native_coverage(&l.profile).map(|_| ())
            } else {
                l.store.record_and_persist(&l.profile, &[]).map(|_| ())
            }
        };
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let l = Ledger::new();
        write(&l).unwrap();
        let established = if case == "fresh" {
            T0
        } else {
            let mut wire = l.wire();
            wire.version = match case {
                "v16 upgrade" => super::super::store::WIRE_VERSION_TOTAL_INTENTS,
                _ => super::super::store::WIRE_VERSION_CANONICAL_LINEAGE,
            };
            wire.native_coverage = None;
            wire.admissible_floor_close_time_ms =
                (case == "v17 upgrade above the floor").then_some(above);
            // A recording write drops a debit past the retention.
            wire.entries.push(WireBucket {
                scope_specificity: 1,
                bucket: "native".to_owned(),
                window_secs: 86_400,
                records: vec![WireRecord {
                    ts_ms: T0 - RETENTION_MS,
                    amount: 1,
                    ..WireRecord::confirmed_defaults()
                }],
            });
            seal_floor(&l, wire);
            l.clock.set(later);
            let before = std::fs::read(l.store.path()).unwrap();
            if case == "reset" {
                l.reset(later).unwrap();
            } else {
                write(&l).unwrap();
            }
            if floor_read {
                assert_eq!(
                    body_without_coverage(&std::fs::read(l.store.path()).unwrap()),
                    body_without_coverage(&before),
                    "{case}: a floor read changes nothing but the marker"
                );
            }
            later
        };
        let wire = l.wire();
        let floor = if case == "v17 upgrade above the floor" {
            above
        } else {
            established + ESTABLISHMENT_ALLOWANCE_MS
        };
        assert_eq!(
            wire.native_coverage,
            Some(super::super::store::NativeCoverage {
                since_generation: wire.generation,
                since_ms: established,
            }),
            "{case}: the write establishes the marker at its own generation"
        );
        assert_eq!(
            wire.admissible_floor_close_time_ms,
            Some(floor),
            "{case}: the establishing write raises the floor and never lowers it"
        );
        let refusal = if floor > established + ESTABLISHMENT_ALLOWANCE_MS {
            DenyReason::AccountUnread
        } else {
            // A gap of 1 ms rounds up to one second, and two ledgers are added.
            DenyReason::AccountCoveragePending {
                retry_after_seconds: 11,
            }
        };
        assert!(
            matches!(
                floor_sum(&l, Some(seen_at_close(floor - 1))),
                Err(WindowStoreError::PolicyDenied { reason }) if *reason == refusal
            ),
            "{case}: an observation below the establishment floor refuses {refusal:?}"
        );
        assert_eq!(
            floor_sum(&l, Some(seen_at_close(floor))).unwrap(),
            0,
            "{case}: an observation at the establishment floor counts"
        );
        // The last gap is that of a marker set at the close time.
        for (gap_ms, seconds) in [
            (1_000, 11),
            (1_001, 12),
            (ESTABLISHMENT_ALLOWANCE_MS, 310),
        ] {
            let Err(WindowStoreError::PolicyDenied { reason }) =
                floor_sum(&l, Some(seen_at_close(floor - gap_ms)))
            else {
                panic!("{case}: a gap of {gap_ms} ms refuses");
            };
            let expected = if refusal == DenyReason::AccountUnread {
                String::new()
            } else {
                format!("; repeat the operation after about {seconds} seconds")
            };
            assert_eq!(reason.retry_hint(), expected, "{case}: {gap_ms}");
        }
        l.clock.set(later + 60_000);
        write(&l).unwrap();
        let again = l.wire();
        assert_eq!(
            (again.native_coverage, again.admissible_floor_close_time_ms),
            (wire.native_coverage, Some(floor)),
            "{case}: a later write keeps the marker and its floor"
        );
        let marker_floor = established + ESTABLISHMENT_ALLOWANCE_MS;
        for (bound, ledger, close) in [
            ("a higher close-time bound", None, marker_floor + 1),
            ("an unmet ledger bound", Some(101), marker_floor),
        ] {
            let mut wire = l.wire();
            wire.admissible_floor_ledger = ledger;
            wire.admissible_floor_close_time_ms = Some(close);
            seal_floor(&l, wire);
            assert!(
                floor_unread(floor_sum(&l, Some(seen_at_close(marker_floor - 1)))),
                "{case}: {bound} still refuses after the wait"
            );
        }
    }
}

#[test]
#[serial(clock)]
#[serial]
fn floor_projection_requires_native_coverage() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let l = Ledger::new();
    assert!(
        floor_unread(floor_sum(&l, Some(floor_seen()))),
        "a missing file proves no coverage"
    );
    cover(&l);
    assert_eq!(
        floor_sum(&l, Some(floor_seen())).unwrap(),
        0,
        "a covered empty image sums zero"
    );
    let mut wire = l.wire();
    wire.native_coverage = None;
    seal_floor(&l, wire);
    assert!(
        floor_unread(floor_sum(&l, Some(floor_seen()))),
        "an image without the marker refuses"
    );
}
