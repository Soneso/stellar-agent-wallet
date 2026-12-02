//! Process-local ephemeral operations, retention guards, and audit atomicity.

use stellar_agent_core::profile::ProtectionSetting;
use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;

use super::progress::homed;
use super::*;

struct SharedSink(std::rc::Rc<std::cell::RefCell<Sink>>);

impl OperationAudit for SharedSink {
    fn append(&mut self, entry: AuditEntry) -> Result<(), String> {
        self.0.borrow_mut().append(entry)
    }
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

fn no_id_request(intent: IntentSlot) -> OpenRequest {
    OpenRequest {
        business_id: None,
        tool: OperationTool::CliPay,
        kind: OperationKind::Pay,
        envelope_xdr: Some("AAAASTORED".to_owned()),
        intent,
        prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
        rule_ttl_ms: None,
    }
}

fn assert_keyring_absent(profile: &Profile) {
    let key_entry = keyring_core::Entry::new(
        &profile.policy_window_state_key_id.service,
        &profile.policy_window_state_key_id.account,
    )
    .unwrap();
    assert!(
        matches!(key_entry.get_password(), Err(keyring_core::Error::NoEntry)),
        "window key must stay absent"
    );
    let gen_ref = generation_entry_ref(profile);
    let gen_entry = keyring_core::Entry::new(&gen_ref.service, &gen_ref.account).unwrap();
    assert!(
        matches!(gen_entry.get_password(), Err(keyring_core::Error::NoEntry)),
        "generation counter must stay absent"
    );
}

/// Standard testnet no-ID operations run through the shared edge table in
/// process-local memory without touching files, locks, keyring, or tombstones.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn ephemeral_operations_use_the_same_edges_without_storage() {
    let (_guard, _home) = homed();
    keyring_mock::install().unwrap();
    let _clock = set_now_ms_for_test(T0);
    let dir = TempDir::new().unwrap();
    let profile = testnet_profile(&dir, "ephem-t7", ProtectionSetting::Standard);
    let expected_prov = OperationProvenance::for_requirements(profile.protection_requirements());

    let mut ephemeral = EphemeralOperations::new(&profile).unwrap();
    assert_eq!(ephemeral.revision(), 0);
    let mut sink = Sink::default();
    let req = no_id_request(canonical(1));

    let (handle1, _handle2) = {
        let mut recorder =
            OperationRecorder::ephemeral(&mut ephemeral, &profile, &mut sink, REQUEST_ID).unwrap();
        let OpenOutcome::New(h1) = recorder.open(&req).unwrap() else {
            panic!("ephemeral open must return New");
        };
        let OpenOutcome::New(h2) = recorder.open(&req).unwrap() else {
            panic!("second ephemeral open must return a fresh New record");
        };
        assert_ne!(
            h1.id(),
            h2.id(),
            "two no-ID opens get distinct OperationIds"
        );
        assert!(h1.business_id().is_none());
        assert_eq!(h1.provenance(), expected_prov);
        assert_eq!(h1.provenance().version(), 1);
        assert_eq!(h1.provenance().chain(), Caip2::Testnet);
        assert_eq!(h1.provenance().setting(), ProtectionSetting::Standard);

        recorder
            .transition(
                h1.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();

        let bad_edge = recorder
            .transition(
                h2.id(),
                None,
                OperationState::Succeeded,
                &TransitionEvidence::default(),
            )
            .unwrap_err();
        assert!(
            matches!(bad_edge, WindowStoreError::UnexpectedState { .. }),
            "Prepared -> Succeeded must refuse on shared edge table, got {bad_edge:?}"
        );

        let committed: Vec<_> = recorder.take_committed().into_iter().collect();
        assert_eq!(committed.len(), 3);
        assert!(committed.iter().all(|edge| edge.business_id().is_none()));
        (h1, h2)
    };

    assert_eq!(ephemeral.revision(), 3);
    assert_eq!(sink.entries.len(), 3);
    assert!(
        sink.entries
            .iter()
            .all(|entry| entry.chain_id.as_deref() == Some("stellar:testnet")),
        "every transition row names the profile chain"
    );

    let status = OperationStatus::ephemeral(&ephemeral, &profile).unwrap();
    let proj = status.projection(&handle1.id()).unwrap().unwrap();
    assert!(proj.business_id.is_none());
    assert_eq!(proj.state, OperationState::Expired);
    assert_eq!(proj.provenance, expected_prov);
    assert!(!proj.compacted);
    assert_eq!(status.list_since(0).unwrap().len(), 2);

    // Compaction removes finished ephemeral records without tombstones.
    let later = T0 + TERMINAL_RETENTION_MS + 1;
    let _later_clock = set_now_ms_for_test(later);
    {
        let mut recorder =
            OperationRecorder::ephemeral(&mut ephemeral, &profile, &mut sink, REQUEST_ID).unwrap();
        recorder.expire_due(later).unwrap();
    }
    assert!(tombstones(ephemeral.snapshot()).is_empty());
    assert!(
        records(ephemeral.snapshot())
            .iter()
            .all(|record| record.id != handle1.id()),
        "a record past retention leaves the memory image"
    );

    // Dropping and recreating loses all process-local operations.
    drop(ephemeral);
    let fresh = EphemeralOperations::new(&profile).unwrap();
    assert!(
        OperationStatus::ephemeral(&fresh, &profile)
            .unwrap()
            .list_since(0)
            .unwrap()
            .is_empty()
    );
    assert_eq!(fresh.revision(), 0);

    // Zero durable storage, lock, or keyring effects occurred.
    assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
    assert_keyring_absent(&profile);
}

/// Retention mismatches, profile switches, ephemeral minting, run_held,
/// linked attempts without authority, and require_business_id all refuse
/// before side effects.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn retention_mismatch_refuses_before_effects() {
    let (_guard, _home) = homed();
    keyring_mock::install().unwrap();
    let _clock = set_now_ms_for_test(T0);
    let dir = TempDir::new().unwrap();

    let standard = testnet_profile(&dir, "ret-std", ProtectionSetting::Standard);
    let protected = testnet_profile(&dir, "ret-prot", ProtectionSetting::MainnetEquivalent);
    let mut mainnet = Profile::builder_mainnet_named(
        "ret-main",
        "https://rpc.example",
        "stellar-agent-signer-ret-main",
        "acct",
        "n-svc",
        "n-acct",
    )
    .build();
    mainnet.audit_log_path = dir.path().join("audit.jsonl");

    // 1. Persisted open(None) refuses before dir, file, lock, keyring, or audit.
    let never_dir = dir.path().join("never-created");
    let store = PersistedWindowStore::at_path(never_dir.join("ops.window"));
    let mut sink = Sink::default();
    for profile in [&standard, &protected, &mainnet] {
        let err = OperationRecorder::new(&store, profile, &mut sink, REQUEST_ID)
            .open(&no_id_request(canonical(1)))
            .unwrap_err();
        assert!(
            matches!(&err, WindowStoreError::Invalid { detail } if detail == "a retained operation requires a business id"),
            "persisted None must refuse cleanly, got {err:?}"
        );
        assert!(!never_dir.exists());
        assert!(sink.entries.is_empty());
        assert_keyring_absent(profile);
    }

    // 2. EphemeralOperations::new refuses protected testnet, mainnet, and bad passphrases.
    for profile in [&protected, &mainnet] {
        let err = EphemeralOperations::new(profile).unwrap_err();
        assert!(
            matches!(&err, WindowStoreError::Invalid { detail } if detail == "ephemeral operations require standard testnet"),
            "expected standard-testnet refusal, got {err:?}"
        );
    }
    let mut wrong_pass = standard.clone();
    wrong_pass.network_passphrase = MAINNET_PASSPHRASE.to_owned();
    assert!(matches!(
        EphemeralOperations::new(&wrong_pass),
        Err(WindowStoreError::ChainMismatch)
    ));
    let mut bad_pass = standard.clone();
    bad_pass.network_passphrase = "Custom Network ; 2026".to_owned();
    assert!(matches!(
        EphemeralOperations::new(&bad_pass),
        Err(WindowStoreError::ChainUnverifiable)
    ));

    // 3. Memory open(Some) refuses before revision or audit changes.
    let mut ephemeral = EphemeralOperations::new(&standard).unwrap();
    let err = OperationRecorder::ephemeral(&mut ephemeral, &standard, &mut sink, REQUEST_ID)
        .unwrap()
        .open(&request("cannot-retain", canonical(1)))
        .unwrap_err();
    assert!(
        matches!(&err, WindowStoreError::Invalid { detail } if detail == "an ephemeral operation cannot retain a business id"),
        "memory Some must refuse, got {err:?}"
    );
    assert_eq!(ephemeral.revision(), 0);
    assert!(sink.entries.is_empty());

    // Open one valid ephemeral operation for attachment and authority tests.
    let handle = {
        let mut recorder =
            OperationRecorder::ephemeral(&mut ephemeral, &standard, &mut sink, REQUEST_ID).unwrap();
        let OpenOutcome::New(h) = recorder.open(&no_id_request(linkable(1))).unwrap() else {
            panic!("expected New");
        };
        h
    };
    let rev_after_open = ephemeral.revision();
    let audit_after_open = sink.entries.len();

    // 4. Changed profile identity or requirements refuse recorder and status attachment.
    let other_name = testnet_profile(&dir, "other-name", ProtectionSetting::Standard);
    let upgraded_same_name = testnet_profile(&dir, "ret-std", ProtectionSetting::MainnetEquivalent);
    for (bad, expect_chain_mismatch, expect_unverifiable) in [
        (&other_name, false, false),
        (&upgraded_same_name, false, false),
        (&mainnet, true, false),
        (&wrong_pass, true, false),
        (&bad_pass, false, true),
    ] {
        let rec_err =
            OperationRecorder::ephemeral(&mut ephemeral, bad, &mut sink, REQUEST_ID).unwrap_err();
        let st_err = OperationStatus::ephemeral(&ephemeral, bad).unwrap_err();
        for err in [rec_err, st_err] {
            if expect_chain_mismatch {
                assert!(matches!(err, WindowStoreError::ChainMismatch), "{err:?}");
            } else if expect_unverifiable {
                assert!(
                    matches!(err, WindowStoreError::ChainUnverifiable),
                    "{err:?}"
                );
            } else {
                assert!(matches!(err, WindowStoreError::Invalid { .. }), "{err:?}");
            }
        }
    }
    assert_eq!(ephemeral.revision(), rev_after_open);
    assert_eq!(sink.entries.len(), audit_after_open);

    // 5. Memory mint, run_held, and Linked without authority refuse with UnexpectedState.
    let mint_fx = Fx::new();
    let dummy_mint = mint_fx.mint_request(tx(1), mint_fx.policy(), vec![]);
    let mint_err = OperationRecorder::ephemeral(&mut ephemeral, &standard, &mut sink, REQUEST_ID)
        .unwrap()
        .begin_attempt(
            &handle,
            &AttemptRequest {
                envelope: Some(AttemptEnvelope {
                    xdr: "AAAAENVELOPE".to_owned(),
                    unsigned_envelope_sha256: [1; 32],
                }),
                authorization: AttemptAuthorization::Mint(Box::new(dummy_mint)),
                send_by_ms: u64::MAX,
            },
        )
        .unwrap_err();
    assert!(
        matches!(
            &mint_err,
            WindowStoreError::UnexpectedState { detail }
                if detail == "an ephemeral operation cannot mint an authorization"
        ),
        "ephemeral mint must refuse, got {mint_err:?}"
    );

    let linked_err = OperationRecorder::ephemeral(&mut ephemeral, &standard, &mut sink, REQUEST_ID)
        .unwrap()
        .begin_attempt(
            &handle,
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
        matches!(linked_err, WindowStoreError::UnexpectedState { .. }),
        "ephemeral linked attempt cannot invent authority, got {linked_err:?}"
    );

    let held_lock = WindowStoreLock::acquire_for(
        mint_fx.store.path(),
        &mint_fx.profile.policy_window_state_key_id,
    )
    .unwrap();
    let held_err = OperationRecorder::ephemeral(&mut ephemeral, &standard, &mut sink, REQUEST_ID)
        .unwrap()
        .run_held(&held_lock, None, None, |_| Ok(()))
        .unwrap_err();
    assert!(
        matches!(
            &held_err,
            WindowStoreError::UnexpectedState { detail }
                if detail == "ephemeral operations cannot run under a persisted window lock"
        ),
        "ephemeral run_held must refuse, got {held_err:?}"
    );
    drop(held_lock);

    assert_eq!(ephemeral.revision(), rev_after_open);
    assert_eq!(sink.entries.len(), audit_after_open);
    assert_keyring_absent(&standard);

    // 6. require_business_id refuses None with BusinessIdMismatch.
    let any_id = BusinessId::parse("any-id").unwrap();
    assert!(matches!(
        handle.require_business_id(&any_id),
        Err(WindowStoreError::BusinessIdMismatch)
    ));

    // 7. Overlong profile name refuses EphemeralOperations::new.
    let overlong = testnet_profile(&dir, &"a".repeat(NAME_MAX + 1), ProtectionSetting::Standard);
    assert!(matches!(
        EphemeralOperations::new(&overlong),
        Err(WindowStoreError::Invalid { .. })
    ));

    // 8. Ephemeral section validator refuses bad version/scope, tombstones,
    // retained business_ids, and protected provenance.
    let base_ephem = ephemeral.snapshot().clone();
    assert!(validate_section(&base_ephem, RetentionMode::Ephemeral).is_ok());
    let mut bad_ver = base_ephem.clone();
    bad_ver.version = 19;
    assert!(matches!(
        validate_section(&bad_ver, RetentionMode::Ephemeral),
        Err(WindowStoreError::Invalid { .. })
    ));
    let mut bad_scope = base_ephem.clone();
    bad_scope.chain_scope = Some(ChainScope::for_chain(Caip2::Mainnet));
    assert!(matches!(
        validate_section(&bad_scope, RetentionMode::Ephemeral),
        Err(WindowStoreError::Invalid { .. })
    ));
    let mut with_tomb = base_ephem.clone();
    with_tomb
        .operations
        .as_mut()
        .unwrap()
        .tombstones
        .push(WireTombstone {
            id: OperationId::random(),
            business_id: Some(any_id.clone()),
            provenance: Some(OperationProvenance::for_requirements(
                standard.protection_requirements(),
            )),
            state: OperationState::Expired,
            result: None,
            intent_digest: [1; 32],
            slot_kind: SlotKind::Canonical,
            closed_at_ms: T0,
        });
    assert!(matches!(
        validate_section(&with_tomb, RetentionMode::Ephemeral),
        Err(WindowStoreError::Invalid { .. })
    ));
    let mut with_id = base_ephem.clone();
    with_id.operations.as_mut().unwrap().records[0].business_id = Some(any_id);
    assert!(matches!(
        validate_section(&with_id, RetentionMode::Ephemeral),
        Err(WindowStoreError::Invalid { .. })
    ));
    let mut with_prot = base_ephem;
    with_prot.operations.as_mut().unwrap().records[0].provenance = Some(
        OperationProvenance::for_requirements(protected.protection_requirements()),
    );
    assert!(matches!(
        validate_section(&with_prot, RetentionMode::Ephemeral),
        Err(WindowStoreError::Invalid { .. })
    ));
}

/// Audit failure commits nothing for both ephemeral memory and retained
/// testnet persisted recorders, and retrying with a working audit commits once.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn ephemeral_audit_failure_commits_nothing() {
    let (_guard, _home) = homed();
    keyring_mock::install().unwrap();
    let _clock = set_now_ms_for_test(T0);

    // Part 1: Ephemeral memory recorder.
    let dir = TempDir::new().unwrap();
    let standard = testnet_profile(&dir, "audit-ephem", ProtectionSetting::Standard);
    let mut ephemeral = EphemeralOperations::new(&standard).unwrap();
    let mut sink = Sink {
        entries: Vec::new(),
        fail: true,
    };
    let req = no_id_request(canonical(1));

    {
        let mut recorder =
            OperationRecorder::ephemeral(&mut ephemeral, &standard, &mut sink, REQUEST_ID).unwrap();
        assert!(matches!(
            recorder.open(&req),
            Err(WindowStoreError::AuditAppendFailed { .. })
        ));
        assert!(recorder.take_committed().is_empty());
    }
    assert_eq!(ephemeral.revision(), 0);
    assert!(
        OperationStatus::ephemeral(&ephemeral, &standard)
            .unwrap()
            .list_since(0)
            .unwrap()
            .is_empty()
    );

    sink.fail = false;
    let handle = {
        let mut recorder =
            OperationRecorder::ephemeral(&mut ephemeral, &standard, &mut sink, REQUEST_ID).unwrap();
        let OpenOutcome::New(h) = recorder.open(&req).unwrap() else {
            panic!("retry with working audit must open once");
        };
        let batch: Vec<_> = recorder.take_committed().into_iter().collect();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].state(), OperationState::Prepared);
        assert!(batch[0].business_id().is_none());
        h
    };
    assert_eq!(ephemeral.revision(), 1);

    sink.fail = true;
    {
        let mut recorder =
            OperationRecorder::ephemeral(&mut ephemeral, &standard, &mut sink, REQUEST_ID).unwrap();
        assert!(matches!(
            recorder.transition(
                handle.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            ),
            Err(WindowStoreError::AuditAppendFailed { .. })
        ));
        assert!(recorder.take_committed().is_empty());
    }
    assert_eq!(ephemeral.revision(), 1);
    assert_eq!(
        OperationStatus::ephemeral(&ephemeral, &standard)
            .unwrap()
            .projection(&handle.id())
            .unwrap()
            .unwrap()
            .state,
        OperationState::Prepared
    );

    sink.fail = false;
    {
        let mut recorder =
            OperationRecorder::ephemeral(&mut ephemeral, &standard, &mut sink, REQUEST_ID).unwrap();
        recorder
            .transition(
                handle.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();
        let batch: Vec<_> = recorder.take_committed().into_iter().collect();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].state(), OperationState::Expired);
    }
    assert_eq!(ephemeral.revision(), 2);
    assert_eq!(
        OperationStatus::ephemeral(&ephemeral, &standard)
            .unwrap()
            .projection(&handle.id())
            .unwrap()
            .unwrap()
            .state,
        OperationState::Expired
    );

    // Part 2: Retained testnet persisted recorder (both settings).
    for (name, setting) in [
        ("audit-ret-std", ProtectionSetting::Standard),
        ("audit-ret-prot", ProtectionSetting::MainnetEquivalent),
    ] {
        let pdir = TempDir::new().unwrap();
        let profile = testnet_profile(&pdir, name, setting);
        let store = PersistedWindowStore::at_path(pdir.path().join("ops.window"));
        let mut psink = Sink {
            entries: Vec::new(),
            fail: true,
        };
        let retained_req = request("retained-audit", canonical(2));

        {
            let mut recorder = OperationRecorder::new(&store, &profile, &mut psink, REQUEST_ID);
            assert!(matches!(
                recorder.open(&retained_req),
                Err(WindowStoreError::AuditAppendFailed { .. })
            ));
            assert!(recorder.take_committed().is_empty());
        }
        assert!(!store.path().exists());

        psink.fail = false;
        let retained_handle = {
            let mut recorder = OperationRecorder::new(&store, &profile, &mut psink, REQUEST_ID);
            let OpenOutcome::New(h) = recorder.open(&retained_req).unwrap() else {
                panic!("retry must open once");
            };
            assert_eq!(recorder.take_committed().len(), 1);
            h
        };
        let bytes_after_open = fs::read(store.path()).unwrap();
        let gen_after_open = store
            .read_for_inspection(&profile)
            .unwrap()
            .unwrap()
            .generation;

        psink.fail = true;
        {
            let mut recorder = OperationRecorder::new(&store, &profile, &mut psink, REQUEST_ID);
            assert!(matches!(
                recorder.transition(
                    retained_handle.id(),
                    None,
                    OperationState::Expired,
                    &TransitionEvidence::default(),
                ),
                Err(WindowStoreError::AuditAppendFailed { .. })
            ));
            assert!(recorder.take_committed().is_empty());
        }
        assert_eq!(fs::read(store.path()).unwrap(), bytes_after_open);
        assert_eq!(
            store
                .read_for_inspection(&profile)
                .unwrap()
                .unwrap()
                .generation,
            gen_after_open
        );

        psink.fail = false;
        {
            let mut recorder = OperationRecorder::new(&store, &profile, &mut psink, REQUEST_ID);
            recorder
                .transition(
                    retained_handle.id(),
                    None,
                    OperationState::Expired,
                    &TransitionEvidence::default(),
                )
                .unwrap();
            assert_eq!(recorder.take_committed().len(), 1);
        }
        assert_eq!(
            store
                .read_for_inspection(&profile)
                .unwrap()
                .unwrap()
                .generation,
            gen_after_open + 1
        );
        assert_eq!(
            OperationStatus::new(&store, &profile)
                .projection(&retained_handle.id())
                .unwrap()
                .unwrap()
                .state,
            OperationState::Expired
        );
    }
}

/// A memory step whose successor gives an operation a business id refuses
/// after the step and before its audit rows or committed edges: the image, its
/// revision, the audit log, and any undrained prior batch stay unchanged.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn ephemeral_invalid_successor_commits_nothing() {
    let (_guard, _home) = homed();
    keyring_mock::install().unwrap();
    let clock = set_now_ms_for_test(T0);
    let dir = TempDir::new().unwrap();
    let profile = testnet_profile(&dir, "ephem-invalid", ProtectionSetting::Standard);
    let mut ephemeral = EphemeralOperations::new(&profile).unwrap();
    let audit = std::rc::Rc::new(std::cell::RefCell::new(Sink::default()));
    let mut sink = SharedSink(audit.clone());

    // Nonempty undrained prior batch: open on the same recorder without
    // draining, then run a real session transition that queues an audit row
    // and a committed edge before making the successor invalid.
    let mut recorder =
        OperationRecorder::ephemeral(&mut ephemeral, &profile, &mut sink, REQUEST_ID).unwrap();
    let OpenOutcome::New(handle) = recorder.open(&no_id_request(canonical(1))).unwrap() else {
        panic!("ephemeral open must return New");
    };
    let RecorderBackend::Ephemeral(memory) = &recorder.backend else {
        panic!("expected memory backend");
    };
    let original = serde_json::to_vec(memory.snapshot()).unwrap();
    let original_audit = serde_json::to_vec(&audit.borrow().entries).unwrap();
    let expected_prior = vec![CommittedTransition::for_test(
        handle.id(),
        None,
        OperationState::Prepared,
        None,
        T0,
        None,
    )];
    clock.set(T0 + 1);
    let error = recorder
        .run(None, |session| {
            session.transition(
                handle.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )?;
            section_mut(&mut session.wire).records[0].business_id =
                Some(BusinessId::parse("smuggled").unwrap());
            Ok(())
        })
        .unwrap_err();
    assert!(
        matches!(&error, WindowStoreError::Invalid { detail }
            if detail == "an ephemeral operation cannot retain a business id"),
        "{error:?}"
    );
    let surviving_batch: Vec<_> = recorder.take_committed().into_iter().collect();
    assert_eq!(
        surviving_batch, expected_prior,
        "failed validation must neither publish the queued edge nor drop the prior batch"
    );
    drop(recorder);
    assert_eq!(serde_json::to_vec(ephemeral.snapshot()).unwrap(), original);
    assert_eq!(
        serde_json::to_vec(&audit.borrow().entries).unwrap(),
        original_audit
    );
    assert_eq!(ephemeral.revision(), 1);
    assert_eq!(
        audit.borrow().entries.len(),
        1,
        "failed validation must not append the queued transition audit row"
    );
    let after_first = ephemeral.snapshot().clone();
    assert_eq!(
        after_first.operations.as_ref().unwrap().records[0].state,
        OperationState::Prepared
    );
    assert!(
        after_first.operations.as_ref().unwrap().records[0]
            .business_id
            .is_none()
    );
    assert_keyring_absent(&profile);

    // Fresh empty-batch control: the same real transition + invalid successor
    // leaves the batch empty and the image, revision and audit unchanged.
    let before = ephemeral.snapshot().clone();
    let audit_before = audit.borrow().entries.len();
    clock.set(T0 + 2);
    let mut recorder =
        OperationRecorder::ephemeral(&mut ephemeral, &profile, &mut sink, REQUEST_ID).unwrap();
    let error = recorder
        .run(None, |session| {
            session.transition(
                handle.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )?;
            section_mut(&mut session.wire).records[0].business_id =
                Some(BusinessId::parse("smuggled").unwrap());
            Ok(())
        })
        .unwrap_err();
    assert!(
        matches!(&error, WindowStoreError::Invalid { detail }
            if detail == "an ephemeral operation cannot retain a business id"),
        "{error:?}"
    );
    assert!(recorder.take_committed().is_empty());
    drop(recorder);
    assert_eq!(
        serde_json::to_vec(ephemeral.snapshot()).unwrap(),
        serde_json::to_vec(&before).unwrap()
    );
    assert_eq!(ephemeral.revision(), before.generation);
    assert_eq!(audit.borrow().entries.len(), audit_before);
}

/// An ephemeral revision counter at `u64::MAX` refuses any changed step with
/// `ephemeral operation revision counter overflow` and publishes nothing:
/// image, revision, audit log and any undrained prior batch stay unchanged,
/// with no disk or keyring effects.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn ephemeral_revision_overflow_commits_nothing() {
    let (_guard, _home) = homed();
    keyring_mock::install().unwrap();
    let clock = set_now_ms_for_test(T0);
    let dir = TempDir::new().unwrap();
    let profile = testnet_profile(&dir, "ephem-overflow", ProtectionSetting::Standard);
    let mut ephemeral = EphemeralOperations::new(&profile).unwrap();
    let audit = std::rc::Rc::new(std::cell::RefCell::new(Sink::default()));
    let mut sink = SharedSink(audit.clone());

    // Keep the open edge undrained while the private seam seeds overflow.
    let mut recorder =
        OperationRecorder::ephemeral(&mut ephemeral, &profile, &mut sink, REQUEST_ID).unwrap();
    let OpenOutcome::New(handle) = recorder.open(&no_id_request(canonical(1))).unwrap() else {
        panic!("ephemeral open must succeed");
    };
    let RecorderBackend::Ephemeral(memory) = &mut recorder.backend else {
        panic!("expected memory backend");
    };
    let mut at_max = memory.snapshot().clone();
    at_max.generation = u64::MAX;
    memory.commit(at_max);
    let original = serde_json::to_vec(memory.snapshot()).unwrap();
    let original_audit = serde_json::to_vec(&audit.borrow().entries).unwrap();
    let expected_prior = vec![CommittedTransition::for_test(
        handle.id(),
        None,
        OperationState::Prepared,
        None,
        T0,
        None,
    )];
    clock.set(T0 + 1);
    let error = recorder
        .transition(
            handle.id(),
            None,
            OperationState::Expired,
            &TransitionEvidence::default(),
        )
        .unwrap_err();
    assert!(
        matches!(&error, WindowStoreError::Invalid { detail }
            if detail == "ephemeral operation revision counter overflow"),
        "{error:?}"
    );
    let surviving_batch: Vec<_> = recorder.take_committed().into_iter().collect();
    assert_eq!(
        surviving_batch, expected_prior,
        "overflow must neither publish the new edge nor lose the prior batch"
    );
    drop(recorder);
    assert_eq!(serde_json::to_vec(ephemeral.snapshot()).unwrap(), original);
    assert_eq!(
        serde_json::to_vec(&audit.borrow().entries).unwrap(),
        original_audit
    );
    assert_eq!(ephemeral.revision(), u64::MAX);
    assert_eq!(audit.borrow().entries.len(), 1);
    let before = ephemeral.snapshot().clone();
    assert_eq!(
        before.operations.as_ref().unwrap().records[0].state,
        OperationState::Prepared
    );

    // Direct `u64::MAX` open on a fresh recorder with an empty batch also
    // refuses cleanly and leaves the snapshot byte-for-byte identical.
    let audit_before = audit.borrow().entries.len();
    clock.set(T0 + 2);
    let mut recorder =
        OperationRecorder::ephemeral(&mut ephemeral, &profile, &mut sink, REQUEST_ID).unwrap();
    let error = recorder.open(&no_id_request(canonical(2))).unwrap_err();
    assert!(
        matches!(&error, WindowStoreError::Invalid { detail }
            if detail == "ephemeral operation revision counter overflow"),
        "{error:?}"
    );
    assert!(recorder.take_committed().is_empty());
    drop(recorder);
    assert_eq!(
        serde_json::to_vec(ephemeral.snapshot()).unwrap(),
        serde_json::to_vec(&before).unwrap()
    );
    assert_eq!(ephemeral.revision(), u64::MAX);
    assert_eq!(audit.borrow().entries.len(), audit_before);
    assert_keyring_absent(&profile);
    assert!(
        fs::read_dir(dir.path()).unwrap().next().is_none(),
        "ephemeral overflow must never write files under the profile directory"
    );
    assert!(
        !PersistedWindowStore::for_profile("ephem-overflow")
            .path()
            .exists(),
        "ephemeral overflow must never create a persisted window file"
    );
}

/// A long-lived memory owner compacts finished operations under the durable
/// eligibility rules but removes them without tombstones, so finishing more
/// operations than the terminal cap never reaches `operation.capacity`. An
/// open record and a finished record that still owes its receipt projection
/// stay.
#[test]
#[serial(mainnet_clock)]
#[serial]
fn long_lived_ephemeral_operations_compact_without_tombstones() {
    let (_guard, _home) = homed();
    keyring_mock::install().unwrap();
    let _clock = set_now_ms_for_test(T0);
    let dir = TempDir::new().unwrap();
    let profile = testnet_profile(&dir, "ephem-long", ProtectionSetting::Standard);
    let mut ephemeral = EphemeralOperations::new(&profile).unwrap();
    let mut sink = Sink::default();
    let open = {
        let mut recorder =
            OperationRecorder::ephemeral(&mut ephemeral, &profile, &mut sink, REQUEST_ID).unwrap();
        let OpenOutcome::New(handle) = recorder.open(&no_id_request(canonical(1))).unwrap() else {
            panic!("ephemeral open must return New");
        };
        handle
    };
    for _ in 0..TERMINAL_RECORDS_MAX + 8 {
        let mut recorder =
            OperationRecorder::ephemeral(&mut ephemeral, &profile, &mut sink, REQUEST_ID).unwrap();
        let OpenOutcome::New(handle) = recorder.open(&no_id_request(canonical(2))).unwrap() else {
            panic!("ephemeral open must return New");
        };
        recorder
            .transition(
                handle.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();
    }
    let image = ephemeral.snapshot();
    assert_eq!(
        records(image)
            .iter()
            .filter(|record| record.state.is_terminal())
            .count(),
        TERMINAL_RECORDS_MAX,
        "the terminal cap bounds the memory image"
    );
    assert!(tombstones(image).is_empty());
    assert!(
        records(image)
            .iter()
            .any(|record| record.id == open.id() && record.state == OperationState::Prepared)
    );

    // Past retention every finished record compacts, except one whose
    // committed decision still owes its receipt projection.
    let mut wire = image.clone();
    let owed = records(&wire)
        .iter()
        .find(|record| record.state.is_terminal())
        .unwrap()
        .id;
    let record = section_mut(&mut wire)
        .records
        .iter_mut()
        .find(|record| record.id == owed)
        .unwrap();
    record.attempts.push(WireAttempt {
        index: 1,
        authorization_id: AuthorizationId::random(),
        authority: OperationAuthority::Policy {
            policy_digest: [7; 32],
            rule_index: 1,
        },
        send_by_ms: T0 + TTL_MS,
        request_id: REQUEST_ID.to_owned(),
        started_at_ms: T0,
        outcome: Some(OperationState::NotIncluded),
        pre_exposure_ledger: None,
        exposure: None,
        sequence_released: None,
        not_included: None,
        agreed_outcome: None,
        evidence: Vec::new(),
        recovery: None,
        recovery_run: None,
        decision: Some(WireDecision {
            commit_id: CommitId::random(),
            evidence_digest: [1; 32],
            primary_ledger: 10,
            witness_ledger: 10,
            fee_charged: None,
            projected: false,
            failure_code: None,
        }),
    });
    prune_section(&mut wire, T0 + TERMINAL_RETENTION_MS + 1);
    let mut kept: Vec<_> = records(&wire).iter().map(|record| record.id).collect();
    kept.sort();
    let mut expected = vec![open.id(), owed];
    expected.sort();
    assert_eq!(kept, expected);
    assert!(tombstones(&wire).is_empty());
}
