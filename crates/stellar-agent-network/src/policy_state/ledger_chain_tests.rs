impl Ledger {
    pub(crate) fn on_chain(chain: Caip2, protected: bool) -> Self {
        if chain == Caip2::Mainnet {
            return Self::new();
        }
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let setting = if protected {
            stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent
        } else {
            stellar_agent_core::profile::ProtectionSetting::Standard
        };
        let mut profile = Profile::builder_testnet_named(
            "ledger",
            "stellar-agent-signer-ledger",
            "acct",
            "n-svc",
            "n-acct",
        )
        .protections(setting)
        .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        Self::with_profile(dir, profile, None)
    }

    fn consumption(&self, binding: &DomainBinding) -> ConsumptionBinding {
        let mut consumption = consumption_of(binding);
        if let ConsumptionBinding::Transaction(submission) = &mut consumption {
            submission.chain_scope = Some(super::super::store::ChainScope::for_chain(
                self.profile.chain_id,
            ));
        }
        consumption
    }
}

mod chain_tests {
    use super::*;
    use crate::policy_state::ChainScope;
    use crate::policy_state::budget::{BudgetError, BudgetProjection};
    use crate::policy_state::store::TotalUsageError;

    pub(super) const CHAINS: [(Caip2, bool); 3] = [
        (Caip2::Testnet, false),
        (Caip2::Testnet, true),
        (Caip2::Mainnet, true),
    ];

    fn pending(chain: Caip2) -> SubmissionHold {
        SubmissionHold {
            destinations: Default::default(),
            chain_scope: ChainScope::for_chain(chain),
            submission_anchor: None,
            id: "cd".repeat(32),
            tx_hash: "ab".repeat(32),
            source: SOURCE.to_owned(),
            sequence: 9,
            max_time: 0,
            pending_since_ms: T0,
            submission_ledger: 512,
            operator_required: false,
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn ledger_accounting_uses_actual_chain() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for (chain, protected) in CHAINS {
            let l = Ledger::on_chain(chain, protected);
            let request = l.request(tx(1), vec![hold(70)]);
            let mut wrong = request.clone();
            wrong.chain = if chain == Caip2::Testnet {
                Caip2::Mainnet
            } else {
                Caip2::Testnet
            };
            assert_eq!(refusal(l.mint(&wrong)), MainnetPrecondition::ChainMismatch);
            let minted = l.mint(&request).unwrap();
            assert_eq!(l.wire().chain_scope, Some(ChainScope::for_chain(chain)));
            assert_eq!(l.record(minted.id).chain, chain);
            assert_eq!(
                l.store.open_authorizations(&l.profile, T0).unwrap().len(),
                1
            );
            let binding = l.consumption(&request.binding);
            let before = l.bytes();
            let mut expect = l.expect(&request, &minted);
            expect.profile = "other-profile".into();
            assert_eq!(
                refusal(
                    l.store
                        .consume_authorization(&l.profile, minted.id, &expect, &binding)
                ),
                MainnetPrecondition::ProfileMismatch
            );
            expect.profile = l.expect(&request, &minted).profile;
            expect.chain = wrong.chain;
            assert_eq!(
                refusal(
                    l.store
                        .consume_authorization(&l.profile, minted.id, &expect, &binding)
                ),
                MainnetPrecondition::ChainMismatch
            );
            let mut wrong_binding = binding.clone();
            if let ConsumptionBinding::Transaction(submission) = &mut wrong_binding {
                submission.chain_scope = Some(ChainScope::for_chain(wrong.chain));
            }
            assert!(matches!(
                l.consume(&request, &minted, &wrong_binding),
                Err(WindowStoreError::ChainMismatch)
            ));
            assert_eq!(l.bytes(), before);
            l.claim(&request, &minted).unwrap();
            l.consume(&request, &minted, &binding).unwrap();
            let wire = l.wire();
            assert!(wire.holds.is_empty());
            assert_eq!(wire.authorizations[0].consumption, Some(binding));
            assert_eq!(
                wire.entries[0].records[0].chain_scope,
                Some(ChainScope::for_chain(chain))
            );
            let memory = PolicyStateStore::new();
            l.store
                .load_into_at("ledger", &l.profile, &memory, T0)
                .unwrap();
            assert_eq!(
                memory.query_window(&state_key("native"), T0).unwrap(),
                (70, 1)
            );
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn invalid_profile_refuses_before_ledger_effects() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for passphrase in [Caip2::Mainnet.network_passphrase(), "unsupported"] {
            let l = Ledger::on_chain(Caip2::Testnet, false);
            let mut profile = l.profile.clone();
            profile.network_passphrase = passphrase.into();
            let path = l._dir.path().join("absent").join("window");
            let store = PersistedWindowStore::at_path(path.clone());
            let request = l.request(tx(1), vec![hold(7)]);
            let log = keyring_mock::record_mutations().unwrap();
            let expected = if passphrase == "unsupported" {
                "ChainUnverifiable"
            } else {
                "ChainMismatch"
            };
            assert_eq!(
                format!(
                    "{:?}",
                    store.mint_authorization(&profile, &request).unwrap_err()
                ),
                expected
            );
            assert!(!path.parent().unwrap().exists());
            assert!(log.mutations().is_empty());
            for result in [
                store.open_authorizations(&profile, T0).map(drop),
                store.load_into("ledger", &profile, &PolicyStateStore::new()),
                store
                    .record_pending(&profile, &[hold(1)], &pending(Caip2::Testnet))
                    .map(drop),
            ] {
                assert_eq!(format!("{:?}", result.unwrap_err()), expected);
            }
            assert!(!path.parent().unwrap().exists());
            assert!(log.mutations().is_empty());
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn settled_writers_validate_profiles_before_effects() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for existing in [false, true] {
            for authorized in [false, true] {
                for passphrase in [Caip2::Mainnet.network_passphrase(), "unsupported"] {
                    let l = Ledger::on_chain(Caip2::Testnet, false);
                    let store =
                        PersistedWindowStore::at_path(l._dir.path().join("settled").join("window"));
                    if existing {
                        store.record_and_persist(&l.profile, &[hold(1)]).unwrap();
                    }
                    let before = std::fs::read(store.path()).ok();
                    let mut profile = l.profile.clone();
                    profile.network_passphrase = passphrase.into();
                    let mutations = keyring_mock::record_mutations().unwrap();
                    let result = if authorized {
                        store.record_authorized(&profile, &[hold(1)])
                    } else {
                        store.record_and_persist(&profile, &[hold(1)])
                    };
                    assert_eq!(
                        format!("{:?}", result.unwrap_err()),
                        if passphrase == "unsupported" {
                            "ChainUnverifiable"
                        } else {
                            "ChainMismatch"
                        }
                    );
                    assert_eq!(std::fs::read(store.path()).ok(), before);
                    assert!(mutations.mutations().is_empty());
                    assert_eq!(store.path().parent().unwrap().exists(), existing);
                }
            }
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn signed_intent_entries_validate_profiles_before_effects() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for passphrase in [Caip2::Mainnet.network_passphrase(), "unsupported"] {
            for cancel in [false, true] {
                for empty in [false, true] {
                    let l = Ledger::on_chain(Caip2::Testnet, false);
                    let legs = if empty { vec![] } else { vec![hold(7)] };
                    let mut plan = crate::signed_intent::test_helpers::with_legs(
                        &crate::signed_intent::test_helpers::intent_fixture_plan(1, 60).0,
                        &legs,
                    );
                    plan.facts.chain_scope = ChainScope::for_chain(Caip2::Testnet);
                    let proof = l.store.admit_signed_intent(&l.profile, &plan).unwrap();
                    let target =
                        PersistedWindowStore::at_path(l._dir.path().join("intent").join("window"));
                    let mut profile = l.profile.clone();
                    profile.network_passphrase = passphrase.into();
                    let mutations = keyring_mock::record_mutations().unwrap();
                    let result = if cancel {
                        target.cancel_signed_intent(&profile, proof)
                    } else {
                        target.admit_signed_intent(&profile, &plan).map(drop)
                    };
                    assert_eq!(
                        format!("{:?}", result.unwrap_err()),
                        if passphrase == "unsupported" {
                            "ChainUnverifiable"
                        } else {
                            "ChainMismatch"
                        }
                    );
                    assert!(!target.path().parent().unwrap().exists());
                    assert!(mutations.mutations().is_empty());
                }
            }
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn empty_intent_cancellation_validates_profile() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for invalid in [false, true] {
            let l = Ledger::on_chain(Caip2::Testnet, false);
            let plan = crate::signed_intent::test_helpers::with_legs(
                &crate::signed_intent::test_helpers::intent_fixture_plan(1, 60).0,
                &[],
            );
            let proof = l.store.admit_signed_intent(&l.profile, &plan).unwrap();
            assert!(proof.intent_id.is_none());
            let mut profile = l.profile.clone();
            if invalid {
                profile.network_passphrase = "unsupported".into();
            }
            let mutations = keyring_mock::record_mutations().unwrap();
            let result = l.store.cancel_signed_intent(&profile, proof);
            if invalid {
                assert!(matches!(result, Err(WindowStoreError::ChainUnverifiable)));
            } else {
                result.unwrap();
            }
            assert!(mutations.mutations().is_empty());
            assert!(!l.store.path().exists());
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn budget_without_pin_keeps_typed_profile_errors() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for existing in [false, true] {
            for passphrase in [Caip2::Mainnet.network_passphrase(), "unsupported"] {
                let l = Ledger::on_chain(Caip2::Testnet, false);
                let store =
                    PersistedWindowStore::at_path(l._dir.path().join("budget").join("window"));
                if existing {
                    store.record_and_persist(&l.profile, &[hold(1)]).unwrap();
                }
                let mut profile = l.profile.clone();
                profile.network_passphrase = passphrase.into();
                let policy = crate::policy_state::operations::tests::budget::policy(Vec::new());
                let mutations = keyring_mock::record_mutations().unwrap();
                let error = BudgetProjection::for_profile("ledger", &profile, &store, &policy, T0)
                    .unwrap_err();
                let BudgetError::State(error) = error else {
                    panic!("typed chain error: {error:?}")
                };
                assert_eq!(
                    format!("{error:?}"),
                    if passphrase == "unsupported" {
                        "ChainUnverifiable"
                    } else {
                        "ChainMismatch"
                    }
                );
                assert!(mutations.mutations().is_empty());
                assert_eq!(store.path().parent().unwrap().exists(), existing);
            }
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn mismatched_request_refuses_before_ledger_effects() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let l = Ledger::on_chain(Caip2::Testnet, false);
        let path = l._dir.path().join("absent").join("window");
        let store = PersistedWindowStore::at_path(path.clone());
        let mut request = l.request(tx(1), vec![hold(7)]);
        request.chain = Caip2::Mainnet;
        let log = keyring_mock::record_mutations().unwrap();
        assert_eq!(
            refusal(store.mint_authorization(&l.profile, &request)),
            MainnetPrecondition::ChainMismatch
        );
        assert!(!path.parent().unwrap().exists());
        assert!(log.mutations().is_empty());
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn existing_accounting_rejects_invalid_profile_passphrases() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for protected in [false, true] {
            let l = Ledger::on_chain(Caip2::Testnet, protected);
            let request = l.request(tx(1), vec![hold(7)]);
            let minted = l.mint(&request).unwrap();
            let policy = crate::policy_state::operations::tests::budget::policy(Vec::new());
            let before = l.bytes();
            for passphrase in [Caip2::Mainnet.network_passphrase(), "unsupported"] {
                let mut profile = l.profile.clone();
                profile.network_passphrase = passphrase.into();
                let expected = if passphrase == "unsupported" {
                    "ChainUnverifiable"
                } else {
                    "ChainMismatch"
                };
                for result in [
                    l.store.open_authorizations(&profile, T0).map(drop),
                    l.store
                        .load_into("ledger", &profile, &PolicyStateStore::new()),
                    l.store
                        .record_pending(&profile, &[hold(1)], &pending(Caip2::Testnet))
                        .map(drop),
                    l.store
                        .record_pending_linked(
                            &profile,
                            &[hold(1)],
                            &pending(Caip2::Testnet),
                            "absent",
                        )
                        .map(drop),
                    l.store
                        .record_pending_unsent(&profile, &[hold(1)], &pending(Caip2::Testnet))
                        .map(drop),
                    l.store
                        .claim_authorization(
                            &profile,
                            minted.id,
                            &l.claim_expect(&request, &minted),
                        )
                        .map(drop),
                    l.store
                        .invalidate_authorization(&profile, minted.id, "invalid")
                        .map(drop),
                ] {
                    assert_eq!(format!("{:?}", result.unwrap_err()), expected);
                    assert_eq!(l.bytes(), before);
                }
                let Err(TotalUsageError::State(error)) = l.store.total_usage(&profile, [7; 32])
                else {
                    panic!("total usage must report the state error")
                };
                assert_eq!(format!("{error:?}"), expected);
                let Err(BudgetError::State(error)) =
                    BudgetProjection::for_profile("ledger", &profile, &l.store, &policy, T0)
                else {
                    panic!("budget must report the state error")
                };
                assert_eq!(format!("{error:?}"), expected);
            }
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn each_chain_claims_and_consumes_holds_once() {
        use crate::policy_state::operations::{
            AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, IntentSlot,
            OpenOutcome, OpenRequest, OperationKind, OperationRecorder, OperationTool,
        };
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for (chain, protected) in CHAINS {
            for domain in [
                tx(1),
                fee_inner(1),
                fee_outer(1),
                fee_submit(1),
                soroban(1),
                x402(1),
                message(1),
            ] {
                for wrapper in 0..6 {
                    let l = Ledger::on_chain(chain, protected);
                    let holds =
                        if domain.domain().hold_owner() == crate::mainnet::HoldOwner::NoHolds {
                            vec![]
                        } else {
                            vec![hold(70), hold_in("fee", 3)]
                        };
                    let mut request = l.request(domain.clone(), holds);
                    if matches!(domain, DomainBinding::X402Submit { .. }) {
                        let parent = l.request(soroban(1), vec![hold(11)]);
                        let minted = l.mint(&parent).unwrap();
                        l.consume(&parent, &minted, &l.consumption(&parent.binding))
                            .unwrap();
                        request.parent = Some(minted.id);
                        request.authority = parent.authority;
                    }
                    let binding = match &domain {
                        DomainBinding::FeeBumpInner { .. } | DomainBinding::FeeBumpOuter { .. } => {
                            let mut binding = fee_bump_submission(1);
                            if let ConsumptionBinding::Transaction(submission) = &mut binding {
                                submission.chain_scope = Some(ChainScope::for_chain(chain));
                            }
                            binding
                        }
                        DomainBinding::FeeBumpSubmit {
                            final_envelope_sha256,
                            ..
                        } => ConsumptionBinding::PayloadRelease {
                            intent_record: None,
                            final_envelope_sha256: *final_envelope_sha256,
                            root_invocation_digest: None,
                        },
                        DomainBinding::X402Submit {
                            final_envelope_sha256,
                            root_invocation_digest,
                        } => ConsumptionBinding::PayloadRelease {
                            intent_record: request.parent,
                            final_envelope_sha256: *final_envelope_sha256,
                            root_invocation_digest: Some(*root_invocation_digest),
                        },
                        _ => l.consumption(&domain),
                    };
                    let initial_rows: usize = if request.parent.is_some() { 1 } else { 0 };
                    let minted = if wrapper < 3 {
                        l.mint(&request).unwrap()
                    } else {
                        let mut sink = crate::policy_state::operations::tests::Sink::default();
                        let mut recorder =
                            OperationRecorder::new(&l.store, &l.profile, &mut sink, "domain-table");
                        let (kind, tool) = match request.consumer {
                            MainnetConsumer::X402Create => {
                                (OperationKind::X402Payment, OperationTool::X402CreatePayment)
                            }
                            MainnetConsumer::X402Authenticated => (
                                OperationKind::X402AuthenticatedPayment,
                                OperationTool::X402AuthenticatedPayment,
                            ),
                            _ => (OperationKind::Pay, OperationTool::CliPay),
                        };
                        let OpenOutcome::New(handle) = recorder
                            .open(&OpenRequest {
                                business_id: Some(BusinessId::parse("domain-table").unwrap()),
                                tool,
                                kind,
                                intent: IntentSlot::Envelope {
                                    unsigned_envelope_sha256: [1; 32],
                                    intent_digest: [1; 32],
                                    max_time: 0,
                                },
                                envelope_xdr: None,
                                prepared_decision: None,
                                rule_ttl_ms: Some(TTL_MS),
                            })
                            .unwrap()
                        else {
                            panic!("a new operation")
                        };
                        let started = recorder
                            .begin_attempt(
                                &handle,
                                &AttemptRequest {
                                    envelope: Some(AttemptEnvelope {
                                        xdr: "AAAAENVELOPE".into(),
                                        unsigned_envelope_sha256: [1; 32],
                                    }),
                                    authorization: AttemptAuthorization::Mint(Box::new(
                                        request.clone(),
                                    )),
                                    send_by_ms: u64::MAX,
                                },
                            )
                            .unwrap();
                        request.operation = Some(OperationLink {
                            operation_id: handle.id(),
                            attempt_index: started.attempt_index,
                        });
                        started.minted.unwrap()
                    };
                    let wire = l.wire();
                    let generation = wire.generation;
                    assert_eq!(wire.holds.len(), request.holds.len());
                    if let ConsumptionBinding::PayloadRelease {
                        intent_record: Some(_),
                        ..
                    } = &binding
                    {
                        let mut wrong = binding.clone();
                        if let ConsumptionBinding::PayloadRelease { intent_record, .. } = &mut wrong
                        {
                            *intent_record = None;
                        }
                        let before = l.bytes();
                        assert_eq!(
                            refusal(l.consume(&request, &minted, &wrong)),
                            MainnetPrecondition::IntentRecordMismatch
                        );
                        assert_eq!(l.bytes(), before);
                    }
                    l.claim(&request, &minted).unwrap();
                    assert_eq!(l.wire().holds, wire.holds, "claim cannot debit again");
                    assert_eq!(l.wire().generation, generation + 1);
                    let before = l.bytes();
                    let reopened = PersistedWindowStore::at_path(l.store.path().to_owned());
                    assert_eq!(
                        refusal(reopened.claim_authorization(
                            &l.profile,
                            minted.id,
                            &l.claim_expect(&request, &minted)
                        )),
                        MainnetPrecondition::NotOpen
                    );
                    let item = (minted.id, l.expect(&request, &minted), binding.clone());
                    assert_eq!(
                        refusal(
                            l.store
                                .consume_authorizations(&l.profile, &[item.clone(), item.clone()])
                        ),
                        MainnetPrecondition::NotOpen
                    );
                    assert_eq!(
                        l.bytes(),
                        before,
                        "duplicate batch cannot publish its first member"
                    );
                    match wrapper % 3 {
                        0 => {
                            l.consume(&request, &minted, &binding).unwrap();
                        }
                        1 => {
                            l.store.consume_authorizations(&l.profile, &[item]).unwrap();
                        }
                        _ => {
                            let (_, unsent) = l
                                .store
                                .consume_authorization_unsent(
                                    &l.profile,
                                    minted.id,
                                    &l.expect(&request, &minted),
                                    &binding,
                                    None,
                                )
                                .unwrap();
                            assert_eq!(
                                unsent.is_some(),
                                matches!(binding, ConsumptionBinding::Transaction(_))
                            );
                        }
                    }
                    let wire = l.wire();
                    assert!(
                        wire.holds.is_empty(),
                        "consumption removes exactly its holds"
                    );
                    assert_eq!(
                        wire.entries
                            .iter()
                            .map(|bucket| bucket.records.len())
                            .sum::<usize>(),
                        initial_rows + request.holds.len(),
                        "one row per hold"
                    );
                    for entry in &request.holds {
                        let bucket = wire
                            .entries
                            .iter()
                            .find(|bucket| bucket.bucket == entry.key().bucket())
                            .unwrap();
                        assert_eq!(bucket.records.len(), 1);
                        assert_eq!(bucket.records[0].amount, entry.amount());
                    }
                    assert_eq!(wire.generation, generation + 2);
                    assert_eq!(l.record(minted.id).state, AuthorizationState::Used);
                    assert_eq!(l.record(minted.id).consumption, Some(binding.clone()));
                    let before = l.bytes();
                    let replay = reopened.consume_authorization(
                        &l.profile,
                        minted.id,
                        &l.expect(&request, &minted),
                        &binding,
                    );
                    if matches!(binding, ConsumptionBinding::Transaction(_)) {
                        assert!(matches!(
                            replay,
                            Err(WindowStoreError::DuplicateReservation)
                        ));
                    } else {
                        assert_eq!(refusal(replay), MainnetPrecondition::NotOpen);
                    }
                    assert_eq!(l.bytes(), before);
                }
            }
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn each_chain_releases_only_the_proved_obligation() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for (chain, protected) in CHAINS {
            for claimed in [false, true] {
                let mut l = Ledger::on_chain(chain, protected);
                let mut request = l.request(tx(1), vec![hold(70), hold_in("fee", 3)]);
                request.native_reservation = Some(NATIVE);
                request.authorization_ttl_ms = TTL_MS / 2;
                let minted = l.mint(&request).unwrap();
                if claimed {
                    l.claim(&request, &minted).unwrap();
                }
                let other = l.mint(&l.request(tx(2), vec![hold(9)])).unwrap();
                for at in [
                    minted.expires_at_ms - 1,
                    minted.expires_at_ms,
                    minted.expires_at_ms + 1,
                ] {
                    l.clock.set(at);
                    if at < minted.expires_at_ms {
                        assert_eq!(
                            l.store.open_authorizations(&l.profile, at).unwrap().len(),
                            2
                        );
                        continue;
                    }
                    assert!(
                        !l.store
                            .invalidate_authorization(&l.profile, minted.id, "expired")
                            .unwrap()
                    );
                    let memory = PolicyStateStore::new();
                    l.store
                        .load_into_at("ledger", &l.profile, &memory, at)
                        .unwrap();
                    assert_eq!(
                        memory.query_window(&state_key("native"), at).unwrap().0,
                        if claimed { 70 } else { 0 }
                    );
                    assert_eq!(
                        memory.query_window(&state_key("fee"), at).unwrap().0,
                        if claimed { 3 } else { 0 }
                    );
                    assert_eq!(l.record(minted.id).state, AuthorizationState::Expired);
                    assert_eq!(l.record(other.id).state, AuthorizationState::Open);
                    let wire = l.wire();
                    assert_eq!(wire.holds.len(), 1, "expiry releases only its own holds");
                    assert_eq!(wire.holds[0].authorization_id, other.id);
                    assert_eq!(wire.holds[0].amount, 9);
                    let expired = l.record(minted.id);
                    assert_eq!(expired.native_reservation, Some(NATIVE));
                    assert_eq!(expired.native_release.is_some(), !claimed);
                    if let Some(release) = expired.native_release {
                        assert_eq!(
                            release.bound,
                            crate::policy_state::operations::ReleaseBound::Always
                        );
                        assert_eq!(release.class, ReleaseClass::ProvedUnspent);
                    }
                    let before = l.bytes();
                    assert!(
                        !l.store
                            .invalidate_authorization(&l.profile, minted.id, "again")
                            .unwrap()
                    );
                    assert_eq!(l.bytes(), before);
                }
                if chain == Caip2::Testnet && protected {
                    l.profile = Profile::builder_testnet_named(
                        "ledger",
                        "stellar-agent-signer-ledger",
                        "acct",
                        "n-svc",
                        "n-acct",
                    )
                    .build();
                    let before = l.bytes();
                    assert!(
                        !l.store
                            .invalidate_authorization(&l.profile, minted.id, "disabled")
                            .unwrap()
                    );
                    assert_eq!(
                        l.bytes(),
                        before,
                        "disabling protections cannot release twice"
                    );
                    assert_eq!(l.record(minted.id).state, AuthorizationState::Expired);
                    assert_eq!(l.record(other.id).state, AuthorizationState::Open);
                    let memory = PolicyStateStore::new();
                    l.store.load_into("ledger", &l.profile, &memory).unwrap();
                    assert_eq!(
                        memory
                            .query_window(&state_key("native"), minted.expires_at_ms + 1)
                            .unwrap()
                            .0,
                        if claimed { 70 } else { 0 }
                    );
                }
            }
        }
    }

    #[test]
    #[serial(mainnet_clock)]
    #[serial]
    fn each_chain_invalidation_releases_only_its_holds() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for (chain, protected) in CHAINS {
            let l = Ledger::on_chain(chain, protected);
            let first = l
                .mint(&l.request(tx(1), vec![hold(70), hold_in("fee", 3)]))
                .unwrap();
            let second = l.mint(&l.request(tx(2), vec![hold(9)])).unwrap();
            assert!(
                l.store
                    .invalidate_authorization(&l.profile, first.id, "unused")
                    .unwrap()
            );
            let wire = l.wire();
            assert_eq!(wire.holds.len(), 1);
            assert_eq!(wire.holds[0].authorization_id, second.id);
            assert_eq!(wire.holds[0].amount, 9);
            let before = l.bytes();
            assert!(
                !l.store
                    .invalidate_authorization(&l.profile, first.id, "again")
                    .unwrap()
            );
            assert_eq!(l.bytes(), before);
        }
    }
}
