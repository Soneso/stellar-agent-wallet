//! Status selection and the stored operation projection.

use super::progress::{READS, homed, on_next_read};
use super::*;

fn view(fx: &Fx, id: OperationId) -> OperationProjection {
    OperationStatus::new(&fx.store, &fx.profile)
        .projection(&id)
        .unwrap()
        .unwrap()
}

fn select(
    fx: &Fx,
    tx_hash: Option<[u8; 32]>,
    business_id: Option<&str>,
) -> Result<StatusTarget, &'static str> {
    let hash = tx_hash.map(|hash| stellar_agent_core::hex::encode(&hash));
    let selectors = StatusSelectors::parse(hash.as_deref(), business_id).unwrap();
    OperationStatus::new(&fx.store, &fx.profile)
        .select(&selectors)
        .unwrap()
        .map_err(|error| error.code())
}

fn hex(n: u8) -> Option<String> {
    Some(stellar_agent_core::hex::encode(&[n ^ 0x80; 32]))
}

/// Every stored shape projects its state, attempts and identity from one
/// image, with null identity before exposure, the x402 digest without a
/// transaction hash, decision ledgers on the deciding transition, the
/// bucket hold, and a tombstone's empty attempts. No amount is serialized
/// and nothing is written.
#[test]
#[serial(clock)]
#[serial]
fn operation_projection_state_matrix() {
    let (_guard, _home) = homed();
    let mut fx = Fx::new();
    let prepared = fx.open_new(&request("prepared", canonical(1)));
    let store_clone = PersistedWindowStore::at_path(fx.store.path().to_path_buf());
    let profile_clone = fx.profile.clone();
    let prepared_id = prepared.id();
    let _interleave = on_next_read(move || {
        let mut sink = Sink::default();
        OperationRecorder::new(&store_clone, &profile_clone, &mut sink, "interleave")
            .transition(
                prepared_id,
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();
    });
    READS.set(0);
    let opened = view(&fx, prepared.id());
    assert_eq!(READS.get(), 1, "projection reads one authenticated image");
    assert_eq!(opened.state, OperationState::Prepared);
    assert!(opened.attempts.is_empty());
    assert_eq!(
        opened.last_transition,
        Some(TransitionProjection {
            kind: OperationState::Prepared,
            at_ms: T0,
            ledger_primary: None,
            ledger_witness: None,
        }),
        "the opening transition"
    );
    assert_eq!(opened.hold, Some(HoldProjection { held: false }));
    READS.set(0);
    let interleaved = view(&fx, prepared.id());
    assert_eq!(READS.get(), 1, "follow-up projection reads one image");
    assert_eq!(
        interleaved.state,
        OperationState::Expired,
        "interleaved commit takes effect only on a later read"
    );

    let crashed = fx.open_new(&request("pre-exposure", canonical(2)));
    let mint = fx.operation_mint_request(&crashed, tx(2), fx.policy(), vec![hold(10)]);
    fx.begin_mint(&crashed, &mint).unwrap();
    let before = view(&fx, crashed.id());
    assert_eq!(before.state, OperationState::Sending);
    assert_eq!(
        before.attempts,
        vec![AttemptProjection {
            index: 1,
            state: OperationState::Sending,
            tx_hash: None,
            sequence: None,
            max_time: None,
            auth_entry_sha256: None,
        }],
        "an unexposed attempt has null identity"
    );
    assert_eq!(
        before.hold,
        Some(HoldProjection { held: true }),
        "the bucket hold"
    );

    let x402 = x402_exposed(&mut fx, 3, OperationState::SentOutcomeUnknown);
    let paid = view(&fx, x402.id());
    let attempt = &paid.attempts[0];
    assert_eq!(attempt.tx_hash, None, "x402 has no transaction hash");
    assert!(
        attempt.auth_entry_sha256.is_some(),
        "x402 shows its entry digest"
    );
    assert_eq!((attempt.sequence, attempt.max_time), (None, None));

    let (succeeded, _) = commit_checked(&mut fx, 4, Checked::Succeeded);
    let decided = view(&fx, succeeded.id());
    assert_eq!(
        decided.attempts[0],
        AttemptProjection {
            index: 1,
            state: OperationState::Succeeded,
            tx_hash: Some([4 ^ 0x80; 32]),
            sequence: Some(104),
            max_time: Some(T0 / 1000 + 60),
            auth_entry_sha256: None,
        }
    );
    let transition = decided.last_transition.clone().unwrap();
    assert_eq!(transition.kind, OperationState::Succeeded);
    assert!(
        transition.ledger_primary.is_some() && transition.ledger_witness.is_some(),
        "the deciding transition names both ledgers: {transition:?}"
    );

    let predecessor = projected_not_included(&mut fx, 5);
    successor_attempt(&mut fx, &predecessor, 6, 106);
    let retried = view(&fx, predecessor.id());
    assert_eq!(
        retried
            .attempts
            .iter()
            .map(|attempt| (attempt.index, attempt.state, attempt.tx_hash))
            .collect::<Vec<_>>(),
        vec![
            (1, OperationState::NotIncluded, Some([5 ^ 0x80; 32])),
            (2, OperationState::SentOutcomeUnknown, Some([6 ^ 0x80; 32])),
        ]
    );

    let json = serde_json::to_string(&decided).unwrap();
    for word in ["amount", "stroops", "debit", "fee"] {
        assert!(!json.contains(word), "no amount key: {json}");
    }
    let bytes = fs::read(fx.store.path()).unwrap();
    fx.rewrite(|wire| {
        let section = wire.operations.as_mut().unwrap();
        let at = section
            .records
            .iter()
            .position(|record| record.id == succeeded.id())
            .unwrap();
        let record = section.records.remove(at);
        section.tombstones.push(record.tombstone());
    });
    let compacted = view(&fx, succeeded.id());
    assert_eq!(
        compacted,
        OperationProjection {
            business_id: decided.business_id.clone(),
            provenance: decided.provenance,
            state: OperationState::Succeeded,
            compacted: true,
            attempts: Vec::new(),
            last_transition: None,
            hold: None,
            approval: None,
            result: decided.result.clone(),
        },
        "a tombstone keeps state and result with no attempts"
    );
    let after = fs::read(fx.store.path()).unwrap();
    view(&fx, succeeded.id());
    assert_eq!(
        fs::read(fx.store.path()).unwrap(),
        after,
        "projection writes nothing"
    );
    assert_ne!(bytes, after);
}

/// An operation parked by a durable approval names the approval by its
/// public nonce, and the view at a later clock reports it expired.
#[test]
#[serial(clock)]
#[serial]
fn operation_projection_awaiting_approval() {
    use super::super::projection::ApprovalLinkState;
    use crate::policy_state::approvals::{
        status::tests::{intent_payment, rejecting_inbox},
        tests::Fx,
    };
    use stellar_agent_core::approval::{PendingApprovalStore, inspection::InspectionReason};

    let link = |fx: &Fx, inbox: &std::path::Path| {
        let parked = OperationStatus::new(&fx.store, fx.fixture.profile())
            .with_inbox(Some(inbox))
            .projection(&fx.operation)
            .unwrap()
            .unwrap();
        assert_eq!(parked.state, OperationState::AwaitingApproval);
        parked.approval.unwrap()
    };
    {
        // Keep the durable request live beyond the ten-minute rejection.
        const WAIT_MS: u64 = 3_600_000;
        let mut fx = Fx::new(WAIT_MS);
        let opened = fx.open().record;
        let pending = ApprovalLink {
            id: opened.nonce.clone(),
            state: ApprovalLinkState::Pending,
            reason: None,
        };
        assert_eq!(link(&fx, &fx.fixture.store_path()), pending);
        let inbox = rejecting_inbox(&fx, opened.created_at_ms);
        let locked = PendingApprovalStore::open(inbox.clone()).unwrap();
        assert_eq!(link(&fx, &inbox), pending, "locked inbox");
        let expiry = locked.get(&opened.nonce).unwrap().expires_at_unix_ms;
        drop(locked);
        assert_eq!(link(&fx, &inbox).state, ApprovalLinkState::Rejected);
        fx.clock.set(expiry);
        assert_eq!(link(&fx, &inbox), pending, "expired rejection");
        fx.clock.set(opened.waiting_expires_at_ms);
        assert_eq!(
            link(&fx, &inbox).state,
            ApprovalLinkState::Expired,
            "the exclusive waiting boundary"
        );
        fx.clock.set(opened.created_at_ms);
        fx.consent();
        assert_eq!(link(&fx, &inbox), pending, "consent takes precedence");
    }

    let (mut fx, entry) = intent_payment();
    fx.entry = entry;
    let opened = fx.open().record;
    let inbox = rejecting_inbox(&fx, opened.created_at_ms);
    fx.clock.set(opened.waiting_expires_at_ms);
    assert_eq!(
        link(&fx, &inbox).state,
        ApprovalLinkState::Expired,
        "expiry precedes a live rejection"
    );
    fx.clock.set(opened.created_at_ms);
    fx.fixture
        .sign_policy(&[&stellar_agent_test_support::webauthn::fixture_authenticator()]);
    let invalidated = link(&fx, &inbox);
    assert_eq!(invalidated.state, ApprovalLinkState::Invalidated);
    assert_eq!(invalidated.reason, Some(InspectionReason::PolicyResigned));
}

/// A retry has no hash until exposure. An explicit hash still selects the
/// earlier attempt, including while its successor is open.
#[test]
#[serial(clock)]
#[serial]
fn status_selection_during_a_retry() {
    let (_guard, _home) = homed();
    for expose in [false, true] {
        let mut fx = Fx::new();
        let handle = projected_not_included(&mut fx, 1);
        let id = handle.business_id().unwrap();
        let before = view(&fx, handle.id()).result.unwrap();
        let first = before.tx_hash.unwrap();
        assert!(before.error_code.is_some());

        let mint = fx.operation_mint_request(&handle, tx(2), fx.policy(), vec![]);
        let started = fx.begin_mint(&handle, &mint).unwrap();
        let status = OperationStatus::new(&fx.store, &fx.profile);
        assert!(status.owns_transaction(&first).unwrap());
        let projection = view(&fx, handle.id());
        let replay = crate::operation_entry::replay_json(&status.view(id).unwrap().unwrap());
        assert_eq!(projection.state, OperationState::Sending);
        let operation = &replay["operation"];
        assert_eq!(operation["state"], "sending");
        assert_eq!(replay["next"], "wait");
        let fields = ["tx_hash", "ledger", "error_code"].map(|field| operation.get(field));
        assert_eq!(
            (projection.result, fields),
            (None, [Some(&serde_json::Value::Null); 3])
        );

        let check = |fx: &Fx, expected: Option<String>| {
            let business = Some(id.as_str());
            assert_eq!(select(fx, None, business).unwrap().tx_hash, expected);
            for selector in [None, business] {
                let target = select(fx, Some(first), selector).unwrap();
                assert_eq!(target.operation_id, Some(handle.id()));
                assert_eq!(target.tx_hash, hex(1));
            }
        };
        check(&fx, None);
        if expose {
            claim_and_expose(&mut fx, &handle, &mint, &started, &classic_exposure(2));
            check(&fx, hex(2));
        } else {
            step(
                &mut fx,
                &handle,
                Some(started.attempt_index),
                OperationState::NotSent,
            );
            check(&fx, hex(1));
        }
    }
}

/// The selectors resolve from one read: a business id targets its latest
/// exposed hash unless an open attempt has none, a hash of an earlier attempt agrees with its business id, a
/// hash of another operation refuses, an unknown or differently cased id is
/// unknown, a hash alone finds its operation or none, and an operation
/// without an exposed hash or a tombstone targets no hash.
#[test]
#[serial(clock)]
#[serial]
fn status_selection_matrix() {
    let (_guard, _home) = homed();
    let mut fx = Fx::new();
    let retried = projected_not_included(&mut fx, 1);
    successor_attempt(&mut fx, &retried, 2, 102);
    let other = unknown_named(&mut fx, 3);
    let prepared = fx.open_new(&request("prepared", canonical(4)));
    let (done, _) = commit_checked(&mut fx, 5, Checked::Succeeded);
    let business = |handle: &OperationHandle| {
        fx.record(handle.id())
            .business_id
            .as_ref()
            .unwrap()
            .as_str()
            .to_owned()
    };
    let (retried_id, other_id, done_id) = (business(&retried), business(&other), business(&done));
    let mainnet_prov = OperationProvenance::for_requirements(fx.profile.protection_requirements());
    fx.rewrite(|wire| {
        let section = wire.operations.as_mut().unwrap();
        let at = section
            .records
            .iter()
            .position(|r| r.id == done.id())
            .unwrap();
        let record = section.records.remove(at);
        section.tombstones.push(record.tombstone());
    });

    READS.set(0);
    let latest = select(&fx, None, Some(&retried_id)).unwrap();
    assert_eq!(READS.get(), 1, "one authenticated read");
    assert_eq!(
        latest,
        StatusTarget {
            operation_id: Some(retried.id()),
            tx_hash: hex(2),
            provenance: Some(mainnet_prov),
        },
        "the latest exposed attempt"
    );
    assert_eq!(
        select(&fx, Some([1 ^ 0x80; 32]), Some(&retried_id)).unwrap(),
        StatusTarget {
            operation_id: Some(retried.id()),
            tx_hash: hex(1),
            provenance: Some(mainnet_prov),
        },
        "an earlier retained attempt agrees"
    );
    assert_eq!(
        select(&fx, Some([3 ^ 0x80; 32]), Some(&retried_id)),
        Err("validation.usage_error"),
        "another operation's hash"
    );
    assert_eq!(
        select(&fx, None, Some(&other_id.to_uppercase())),
        Err("operation.unknown"),
        "business ids are case-sensitive"
    );
    assert_eq!(
        select(&fx, None, Some("never-opened")),
        Err("operation.unknown")
    );
    assert_eq!(
        select(&fx, Some([3 ^ 0x80; 32]), None)
            .unwrap()
            .operation_id,
        Some(other.id())
    );
    assert_eq!(
        select(&fx, Some([0x42; 32]), None).unwrap(),
        StatusTarget {
            operation_id: None,
            tx_hash: Some(stellar_agent_core::hex::encode(&[0x42; 32])),
            provenance: None,
        },
        "an unrecorded hash keeps its lookup"
    );
    assert_eq!(
        select(&fx, None, Some("prepared")).unwrap(),
        StatusTarget {
            operation_id: Some(prepared.id()),
            tx_hash: None,
            provenance: Some(mainnet_prov),
        },
        "no exposed hash, no network target"
    );
    assert_eq!(
        select(&fx, None, Some(&done_id)).unwrap(),
        StatusTarget {
            operation_id: Some(done.id()),
            tx_hash: None,
            provenance: Some(mainnet_prov),
        },
        "a tombstone keeps no attempt to recover"
    );
    assert_eq!(
        select(&fx, Some([5 ^ 0x80; 32]), Some(&done_id))
            .unwrap()
            .tx_hash,
        hex(5),
        "a tombstone's result hash agrees"
    );

    for (hash, id, code) in [
        (None, None, "validation.usage_error"),
        (None, Some(""), "validation.business_id_required"),
        (None, Some("has space"), "validation.business_id_invalid"),
        (None, Some("é"), "validation.business_id_invalid"),
    ] {
        assert_eq!(
            StatusSelectors::parse(hash, id).unwrap_err().code(),
            code,
            "{id:?}"
        );
    }
}

/// Status selection and projection expose the stored provenance of
/// protected testnet records and tombstones even after disabling protection,
/// return `None` provenance for unowned hashes, leave files unchanged, and
/// support ephemeral status reads.
#[test]
#[serial(clock)]
#[serial]
fn status_selects_retained_provenance() {
    use stellar_agent_core::profile::ProtectionSetting;

    let (_guard, _home) = homed();
    keyring_mock::install().unwrap();
    let dir = TempDir::new().unwrap();
    let mut protected = Profile::builder_testnet_named(
        "proj-prot",
        "stellar-agent-signer-proj-prot",
        "acct",
        "n-svc",
        "n-acct",
    )
    .protections(ProtectionSetting::MainnetEquivalent)
    .build();
    protected.audit_log_path = dir.path().join("audit.jsonl");
    let mut fx = Fx::with_profile(dir, protected.clone(), None);
    let protected_prov = OperationProvenance::for_requirements(protected.protection_requirements());

    let exposed = fx.open_new(&request("prot-exposed", canonical(1)));
    let other = fx.open_new(&request("prot-other", canonical(2)));
    let compacted = fx.open_new(&request("prot-tomb", canonical(3)));

    let exposed_hash = [0x11; 32];
    let other_hash = [0x22; 32];
    let tomb_hash = [0x33; 32];
    let unowned_hash = [0x44; 32];
    let detached_hash = [9 ^ 0x80; 32];
    let mint = fx.mint_request(tx(9), fx.policy(), vec![]);
    let minted = fx.store.mint_authorization(&fx.profile, &mint).unwrap();
    fx.claim(&mint, &minted);

    fx.rewrite(|wire| {
        let section = wire.operations.as_mut().unwrap();
        let make_attempt = |hash: [u8; 32]| WireAttempt {
            index: 1,
            authorization_id: AuthorizationId::random(),
            authority: OperationAuthority::Policy {
                policy_digest: [7; 32],
                rule_index: 1,
            },
            send_by_ms: T0 + TTL_MS,
            request_id: REQUEST_ID.to_owned(),
            started_at_ms: T0,
            outcome: None,
            pre_exposure_ledger: Some(10),
            exposure: Some(WireExposure {
                identity: ExposureIdentity::Classic {
                    envelope_sha256: [0x5a; 32],
                    tx_hash: hash,
                    sequence: 101,
                    max_time: 0,
                    receipt: "receipt".to_owned(),
                },
                commit_id: CommitId::random(),
                exposed_at_ms: T0,
                source: Some(SOURCE.to_owned()),
                submission_ledger: None,
            }),
            sequence_released: None,
            not_included: None,
            agreed_outcome: None,
            evidence: Vec::new(),
            recovery: None,
            recovery_run: None,
            decision: None,
        };
        section.records[0].state = OperationState::SentOutcomeUnknown;
        section.records[0].history.push(HistoryEntry {
            from: Some(OperationState::Prepared),
            to: OperationState::SentOutcomeUnknown,
            at_ms: T0,
            evidence: None,
        });
        section.records[0].attempts.push(make_attempt(exposed_hash));
        section.records[1].state = OperationState::SentOutcomeUnknown;
        section.records[1].history.push(HistoryEntry {
            from: Some(OperationState::Prepared),
            to: OperationState::SentOutcomeUnknown,
            at_ms: T0,
            evidence: None,
        });
        section.records[1].attempts.push(make_attempt(other_hash));
        let mut tomb_rec = section.records.remove(2);
        tomb_rec.state = OperationState::Succeeded;
        tomb_rec.closed_at_ms = Some(T0);
        tomb_rec.result = Some(OperationResult {
            tx_hash: Some(tomb_hash),
            ledger: Some(200),
            error_code: None,
            payload_released: false,
        });
        section.tombstones.push(tomb_rec.tombstone());
    });

    // Switch profile to standard testnet while keeping store path and key ids.
    let mut standard = Profile::builder_testnet_named(
        "proj-prot",
        "stellar-agent-signer-proj-prot",
        "acct",
        "n-svc",
        "n-acct",
    )
    .protections(ProtectionSetting::Standard)
    .build();
    standard.audit_log_path = fx.profile.audit_log_path.clone();
    standard.policy_window_state_key_id = fx.profile.policy_window_state_key_id.clone();

    let bytes_before = fs::read(fx.store.path()).unwrap();
    let gen_before = fx.generation();
    let audit_before = fx.sink.entries.len();

    let status = OperationStatus::new(&fx.store, &standard);
    let sel = |hash: Option<[u8; 32]>, id: Option<&str>| {
        let hex_hash = hash.map(|h| stellar_agent_core::hex::encode(&h));
        let selectors = StatusSelectors::parse(hex_hash.as_deref(), id).unwrap();
        status
            .select(&selectors)
            .unwrap()
            .map_err(|error| error.code())
    };

    // By business ID.
    assert_eq!(
        sel(None, Some("prot-exposed")).unwrap(),
        StatusTarget {
            operation_id: Some(exposed.id()),
            tx_hash: Some(stellar_agent_core::hex::encode(&exposed_hash)),
            provenance: Some(protected_prov),
        }
    );
    // By hash alone.
    assert_eq!(
        sel(Some(exposed_hash), None).unwrap(),
        StatusTarget {
            operation_id: Some(exposed.id()),
            tx_hash: Some(stellar_agent_core::hex::encode(&exposed_hash)),
            provenance: Some(protected_prov),
        }
    );
    // Matching both hash and business ID.
    assert_eq!(
        sel(Some(exposed_hash), Some("prot-exposed")).unwrap(),
        StatusTarget {
            operation_id: Some(exposed.id()),
            tx_hash: Some(stellar_agent_core::hex::encode(&exposed_hash)),
            provenance: Some(protected_prov),
        }
    );
    // Mismatching hash and business ID.
    assert_eq!(
        sel(Some(other_hash), Some("prot-exposed")),
        Err("validation.usage_error")
    );
    // Tombstone by ID and by matching both.
    assert_eq!(
        sel(None, Some("prot-tomb")).unwrap(),
        StatusTarget {
            operation_id: Some(compacted.id()),
            tx_hash: None,
            provenance: Some(protected_prov),
        }
    );
    assert_eq!(
        sel(Some(tomb_hash), Some("prot-tomb")).unwrap(),
        StatusTarget {
            operation_id: Some(compacted.id()),
            tx_hash: Some(stellar_agent_core::hex::encode(&tomb_hash)),
            provenance: Some(protected_prov),
        }
    );
    // Unowned hash carries None provenance.
    assert_eq!(
        sel(Some(unowned_hash), None).unwrap(),
        StatusTarget {
            operation_id: None,
            tx_hash: Some(stellar_agent_core::hex::encode(&unowned_hash)),
            provenance: None,
        }
    );

    // Projections report stored MainnetEquivalent provenance despite standard profile.
    let exp_proj = status.projection(&exposed.id()).unwrap().unwrap();
    assert_eq!(exp_proj.provenance, protected_prov);
    assert_eq!(
        exp_proj.provenance.setting(),
        ProtectionSetting::MainnetEquivalent
    );
    let tomb_proj = status.projection(&compacted.id()).unwrap().unwrap();
    assert!(tomb_proj.compacted);
    assert_eq!(tomb_proj.provenance, protected_prov);

    // The status facade selects the same retained targets on testnet, and
    // the requirements its readiness reads stay the stored protected ones
    // under the standard profile; an unowned hash takes standard testnet.
    let protected_requirements = protected.protection_requirements();
    for (hash, id) in [
        (None, Some("prot-exposed")),
        (Some(exposed_hash), None),
        (Some(tomb_hash), Some("prot-tomb")),
    ] {
        let hex_hash = hash.map(|h| stellar_agent_core::hex::encode(&h));
        let selectors = StatusSelectors::parse(hex_hash.as_deref(), id).unwrap();
        let target =
            crate::submission_flow::select_status(&standard, &fx.store, &selectors).unwrap();
        assert_eq!(Ok(target.clone()), sel(hash, id), "{id:?}");
        assert_eq!(
            crate::submission_flow::status_requirements(&standard, &fx.store, &target).unwrap(),
            protected_requirements,
            "{id:?}"
        );
    }
    let unowned = sel(Some(unowned_hash), None).unwrap();
    let detached = sel(Some(detached_hash), None).unwrap();
    assert!(detached.provenance.is_none());
    assert_eq!(
        crate::submission_flow::status_requirements(&standard, &fx.store, &detached).unwrap(),
        protected_requirements
    );
    assert_eq!(
        crate::submission_flow::status_requirements(&standard, &fx.store, &unowned).unwrap(),
        standard.protection_requirements()
    );
    assert!(matches!(
        crate::submission_flow::select_status(
            &standard,
            &fx.store,
            &StatusSelectors::parse(None, Some("prot-missing")).unwrap()
        ),
        Err(crate::submission_flow::StatusFailure::SelectorRefused(error))
            if error.code() == "operation.unknown"
    ));
    let _ = other;

    assert_eq!(fs::read(fx.store.path()).unwrap(), bytes_before);
    assert_eq!(fx.generation(), gen_before);
    assert_eq!(fx.sink.entries.len(), audit_before);

    // Ephemeral status projection exposes standard testnet provenance and None business_id.
    let mut ephemeral = EphemeralOperations::new(&standard).unwrap();
    let mut ephem_sink = Sink::default();
    let ephem_id = {
        let mut recorder =
            OperationRecorder::ephemeral(&mut ephemeral, &standard, &mut ephem_sink, REQUEST_ID)
                .unwrap();
        let OpenOutcome::New(h) = recorder
            .open(&OpenRequest {
                business_id: None,
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                envelope_xdr: Some("AAAASTORED".to_owned()),
                intent: canonical(7),
                prepared_decision: None,
                rule_ttl_ms: None,
            })
            .unwrap()
        else {
            panic!("expected New");
        };
        h.id()
    };
    let ephem_status = OperationStatus::ephemeral(&ephemeral, &standard).unwrap();
    let ephem_proj = ephem_status.projection(&ephem_id).unwrap().unwrap();
    assert!(ephem_proj.business_id.is_none());
    assert_eq!(
        ephem_proj.provenance,
        OperationProvenance::for_requirements(standard.protection_requirements())
    );
    let listed = ephem_status.list_since(0).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].business_id.is_none());
    assert_eq!(listed[0].provenance, ephem_proj.provenance);
}
