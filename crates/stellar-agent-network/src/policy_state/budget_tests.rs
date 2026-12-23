/// Window total-budget, project-scope, and native-observation tests.
pub(crate) mod budget {
    use std::sync::Arc;

    use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
    use stellar_agent_core::policy::Decision;
    use stellar_agent_core::policy::v1::PolicyEngineV1;
    use stellar_agent_core::policy::v1::criteria::PerTxCapCriterion;
    use stellar_agent_core::policy::v1::loader::{PolicyDocument, PolicyRule, RuleMatch, ScopeId};

    use super::*;
    use crate::policy_state::ledger::{NativeReservation, SubmissionBinding};
    use crate::policy_state::store::WireTotalSum;

    /// Seals `wire` as the next committed generation, without the writers'
    /// snapshot checks.
    fn seal(fx: &Fx, mut wire: WireFile) -> u64 {
        wire.generation += 1;
        fx.store.seal_unchecked_for_test(&fx.profile, &wire);
        wire.generation
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn total_intent_receipt_and_sum_overflow() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for setting in [
            stellar_agent_core::profile::ProtectionSetting::Standard,
            stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent,
        ] {
            let fx = provenance::testnet_fx(setting);
            let total = WindowEntry::new(
                StateKey::new("ops", 1, "total:native", 0),
                T0,
                6,
                WindowLimit::Total {
                    asset: "native".into(),
                    max_stroops: 10,
                },
            )
            .with_epoch(Some([7; 32]));
            let (base, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 6);
            let plan = crate::signed_intent::test_helpers::with_legs(&base, &[total]);
            let proof = fx.store.admit_signed_intent(&fx.profile, &plan).unwrap();
            let id = proof.intent_id.as_deref().unwrap();
            let facts =
                crate::BindFacts::from_envelope(&envelope, &fx.profile.network_passphrase).unwrap();
            fx.store
                .bind_signed_intent(&fx.profile, id, &facts, plan.legs())
                .unwrap();
            let pending = crate::policy_state::SubmissionHold {
                destinations: Default::default(),
                chain_scope: plan.chain_scope(),
                id: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source: plan.facts.envelope_source.clone(),
                sequence: 1,
                max_time: 0,
                pending_since_ms: T0,
                submission_ledger: 1,
                submission_anchor: None,
                operator_required: false,
            };
            fx.store
                .record_pending_linked(&fx.profile, plan.legs(), &pending, id)
                .unwrap();
            let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
            assert_eq!(
                reopened.total_usage(&fx.profile, [7; 32]).unwrap()[0].used_stroops,
                6
            );
            let memory =
                stellar_agent_core::policy::v1::criteria::state_store::PolicyStateStore::new();
            reopened
                .load_into_at("ops", &fx.profile, &memory, T0)
                .unwrap();
            let bucket = stellar_agent_core::policy::v1::asset_equivalence::total_budget_identity(
                "native",
                &fx.profile.network_passphrase,
            );
            assert_eq!(
                memory
                    .query_epoch(
                        &StateKey::new("ops", 1, &format!("total:{bucket}"), 0),
                        [7; 32]
                    )
                    .unwrap(),
                (6, 1)
            );
            let mut wire = fx.wire();
            wire.total_sums.push(WireTotalSum {
                scope_specificity: 1,
                bucket: "total:native".into(),
                epoch: [7; 32],
                amount: i128::MAX,
                settled_until_ms: T0,
            });
            seal(&fx, wire);
            assert!(matches!(
                reopened.total_usage(&fx.profile, [7; 32]),
                Err(crate::policy_state::store::TotalUsageError::Unavailable(
                    WindowStoreError::Invalid { .. }
                ))
            ));
        }
    }

    /// Project rules use the engine's cached project even after the
    /// environment changes, retaining document order and inactive scopes.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn budget_rules_use_cached_project_scope() {
        use stellar_agent_test_support::env_guard::ScopedEnvVar;

        let scoped = |project: &str| {
            let document = PolicyDocument {
                version: 2,
                scope: ScopeId::ProfileProject {
                    profile: "ops".to_owned(),
                    project: project.to_owned(),
                },
                rules: [123, 456]
                    .into_iter()
                    .map(|cap| PolicyRule {
                        r#match: RuleMatch {
                            tool: "*".to_owned(),
                            chain: "*".to_owned(),
                        },
                        criteria: vec![Box::new(PerTxCapCriterion::new("native".to_owned(), cap))],
                        decision: Decision::Allow,
                        allow_opaque_signing: false,
                    })
                    .collect(),
                signature: None,
            };
            VerifiedPolicy::for_test(
                [7; 32],
                Arc::new(PolicyEngineV1::new(document, "ops".to_owned())),
            )
        };
        let _initial = ScopedEnvVar::new("STELLAR_AGENT_PROJECT", Some("active".as_ref()));
        let active = scoped("active");
        let inactive = scoped("other");
        let _changed = ScopedEnvVar::new("STELLAR_AGENT_PROJECT", Some("other".as_ref()));
        let caps: Vec<_> = active
            .engine()
            .effective_rules()
            .into_iter()
            .enumerate()
            .map(|(index, rule)| (index, rule.descriptors()[0].cap_stroops))
            .collect();
        assert_eq!(caps, vec![(0, 123), (1, 456)], "cached project rules");
        assert!(inactive.engine().effective_rules().is_empty());
    }

    /// Six reservations under one stored window: a live one, a sweep's
    /// `Always` row, a cleared unknown `Always` row, a settled `Ledger(500)`
    /// row, an unknown `CloseTime(9000)` row, and a used authorization
    /// without a row; a seventh has no amounts. Without an observation, below
    /// either floor, or with an unreleased legacy authorization, floor reads
    /// refuse as unread while diagnostic sums include every unreleased
    /// reservation. At ledger 500 and close time 9000 both bounded rows
    /// release at equality; one below each, they count. A used authorization
    /// and an earlier epoch's reservation stay counted once per authorization.
    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn budget_native_observation_matrix() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = Fx::new();
        cover(&fx);
        let ids: Vec<AuthorizationId> = (1..=7_u8)
            .map(|n| {
                let mut request = fx.mint_request(tx(n), fx.fresh_policy(), vec![]);
                request.native_reservation = (n != 7).then_some(NativeReservation {
                    debit_stroops: 100 * i64::from(n),
                    fee_stroops: i64::from(n),
                });
                fx.store
                    .mint_authorization(&fx.profile, &request)
                    .unwrap()
                    .id
            })
            .collect();
        let commit = CommitId::from_bytes([0xc0; 16]);
        let release = |class, bound| {
            Some(ReleaseRow {
                class,
                bound,
                observed_ledger: None,
                commit_id: commit,
            })
        };
        let mut wire = fx.wire();
        for auth in &mut wire.authorizations {
            let n = ids.iter().position(|id| *id == auth.id).unwrap() + 1;
            match n {
                2 => {
                    auth.state = AuthorizationState::Invalidated;
                    auth.settled_ms = Some(T0);
                    auth.disposition = Some(Disposition::Unused);
                    auth.native_release =
                        release(ReleaseClass::ProvedUnspent, ReleaseBound::Always);
                }
                3 => auth.native_release = release(ReleaseClass::Unknown, ReleaseBound::Always),
                4 => {
                    auth.native_release = release(ReleaseClass::Settled, ReleaseBound::Ledger(500))
                }
                5 => {
                    auth.native_release =
                        release(ReleaseClass::Unknown, ReleaseBound::CloseTime(9_000));
                }
                6 => {
                    auth.state = AuthorizationState::Used;
                    auth.settled_ms = Some(T0);
                    auth.disposition = Some(Disposition::Used);
                    auth.consumption = Some(ConsumptionBinding::Transaction(SubmissionBinding {
                        destinations: Default::default(),
                        chain_scope: Some(ChainScope::for_chain(Caip2::Mainnet)),
                        fee_bump: None,
                        envelope_hash: [0x5c; 32],
                        tx_hash: [0x86; 32],
                        source: SOURCE.to_owned(),
                        sequence: 106,
                        max_time: T0 / 1_000 + 60,
                        pending_since_ms: T0,
                        submission_ledger: 1,
                        submission_anchor: None,
                    }));
                }
                _ => {}
            }
        }
        let at = |ledger, close_time_floor_ms, floors: (Option<u32>, Option<u64>)| {
            let mut wire = wire.clone();
            wire.last_observation = Some(WindowObservation {
                ledger,
                close_time_floor_ms,
                observed_at_ms: T0 - 250,
            });
            (
                wire.admissible_floor_ledger,
                wire.admissible_floor_close_time_ms,
            ) = floors;
            let observation = wire.last_observation;
            seal(&fx, wire.clone());
            let status = OperationStatus::new(&fx.store, &fx.profile);
            let diagnostic = 101
                + 606
                + if ledger < 500 { 404 } else { 0 }
                + if close_time_floor_ms < 9_000 { 505 } else { 0 };
            assert_eq!(
                status.native_reserved_stroops(observation).unwrap(),
                diagnostic
            );
            assert!(matches!(status.floor_reserved_stroops(observation, None),
                Err(WindowStoreError::PolicyDenied { reason })
                    if matches!(*reason, stellar_agent_core::policy::DenyReason::AccountUnread)));
            // Release only the unknown legacy obligation to compare a passing
            // floor with the same known diagnostic amount.
            wire.authorizations
                .iter_mut()
                .find(|auth| auth.id == ids[6])
                .unwrap()
                .native_release = release(ReleaseClass::ProvedUnspent, ReleaseBound::Always);
            seal(&fx, wire);
            let floor = status.floor_reserved_stroops(observation, None);
            if floors.0.is_some_and(|floor| ledger < floor)
                || floors.1.is_some_and(|floor| close_time_floor_ms < floor)
            {
                assert!(
                    matches!(floor, Err(WindowStoreError::PolicyDenied { reason })
                    if matches!(*reason, stellar_agent_core::policy::DenyReason::AccountUnread))
                );
            } else {
                assert_eq!(floor.unwrap(), diagnostic as u64);
            }
            assert_eq!(
                status.native_reserved_stroops(observation).unwrap(),
                diagnostic
            );
            observation
        };

        seal(&fx, wire.clone());
        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert_eq!(
            status.native_reserved_stroops(None).unwrap(),
            101 + 404 + 505 + 606
        );
        assert!(
            matches!(status.floor_reserved_stroops(None, None), Err(WindowStoreError::PolicyDenied { reason })
            if matches!(*reason, stellar_agent_core::policy::DenyReason::AccountUnread))
        );

        for floors in [(Some(501), None), (None, Some(9_001))] {
            at(500, 9_000, floors);
        }

        let equal_observation = at(500, 9_000, (Some(500), Some(9_000)));
        at(501, 9_001, (Some(500), Some(9_000)));

        let mut epoch = wire.clone();
        let live = epoch
            .authorizations
            .iter_mut()
            .find(|auth| auth.id == ids[0])
            .unwrap();
        (live.policy_digest, live.policy_sequence) = ([9; 32], 6);
        // A policy authority names the policy its authorization binds.
        if let Some(authority) = live.policy_authority.as_mut() {
            (authority.policy_digest, authority.policy_sequence) = ([9; 32], 6);
        }
        epoch.last_observation = equal_observation;
        (
            epoch.admissible_floor_ledger,
            epoch.admissible_floor_close_time_ms,
        ) = (Some(500), Some(9_000));
        epoch
            .authorizations
            .iter_mut()
            .find(|auth| auth.id == ids[6])
            .unwrap()
            .native_release = release(ReleaseClass::ProvedUnspent, ReleaseBound::Always);
        seal(&fx, epoch);
        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert_eq!(
            status.native_reserved_stroops(equal_observation).unwrap(),
            101 + 606
        );
        assert_eq!(
            status.floor_reserved_stroops(equal_observation, None).unwrap(),
            101 + 606
        );

        at(499, 8_999, (None, None));
    }
}
