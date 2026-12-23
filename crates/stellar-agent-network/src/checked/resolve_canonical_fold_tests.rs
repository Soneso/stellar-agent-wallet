#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn canonical_begin_delivered_approval_contends_and_reopens() {
    fold_atomic_cases(Caip2::Testnet, |f| Ok(checked(f))).await;
    let mainnet = fold_atomic_cases(Caip2::Mainnet, |f| {
        NetworkContext::mainnet_write(
            f.profile(),
            &ResolvedProfileName::from_flag(f.name()),
            &f.home().join("profiles"),
            CheckedEndpointFlags::default(),
        )
    })
    .await;
    assert_eq!(mainnet, stellar_agent_core::build_info::MAINNET_WRITE);
}

async fn fold_atomic_cases<C: CheckedChain + Send + Sync>(
    chain: Caip2,
    context_for: impl Fn(
        &ProtectedConsentFixture,
    ) -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
) -> bool {
    use crate::operation_entry::{begin_canonical_attempt, next_attempt_link};
    use crate::policy_state::*;
    use stellar_agent_core::approval::{
        PendingApproval, subject::SubjectKind, witness::verify_intent_approval,
    };
    for approved in [false, true] {
        let name = format!(
            "fold-atomic-{}-{approved}",
            if chain == Caip2::Testnet { "t" } else { "m" }
        );
        let case = match ClassicCase::new(&name, chain, CheckedConsumer::CliPay, &context_for).await
        {
            Ok(case) => case,
            Err(error) => {
                assert_eq!(error.code(), "network.mainnet_write_forbidden");
                return false;
            }
        };
        let handle = case.open("atomic");
        let envelope = &case.rebuilt.unsigned_envelope_b64;
        let _wall = stellar_agent_core::timefmt::test_clock::install(std::sync::Arc::new(
            stellar_agent_core::timefmt::MockClock::new({
                let now = case.now;
                move || Ok(now)
            }),
        ));
        let mut entry = PendingApproval::new_payment_pending(
            envelope.clone(),
            envelope.as_bytes(),
            case.source.destination().into(),
            10,
            "XLM".into(),
            None,
            100,
            2,
            stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
            600_000,
        )
        .unwrap();
        entry.subject_kind = SubjectKind::IntentDigest;
        let decision = case.f.decision(600_000);
        let proof = if approved {
            let (inbox, blob) = case.f.intent_consent(&entry, &case.intent);
            let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(blob.unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let proof = verify_intent_approval(
                &inbox,
                case.f.profile(),
                case.f.name(),
                &entry.approval_nonce,
                &blob,
                &case.intent,
                &decision,
                &case.policy,
                case.now,
            )
            .unwrap();
            let consented = inbox.get(&entry.approval_nonce).unwrap();
            let payload = ConsentPayload::new(
                blob,
                consented.mainnet_presence.clone().unwrap(),
                consented.process_uid.clone(),
                ConsentRow::Written,
            );
            let facts = PendingApprovalFacts {
                nonce: proof.nonce().into(),
                kind: proof.kind(),
                subject_kind: proof.subject_kind(),
                subject: proof.subject(),
                intent_digest: *case.intent.digest().as_bytes(),
                created_at_ms: proof.created_at_ms(),
                waiting_expires_at_ms: proof.expires_at_ms(),
                rule_ttl_ms: 600_000,
            };
            let mut rows = Rows;
            let mut recorder =
                ApprovalRecorder::new(&case.store, case.f.profile(), &mut rows, "delivered");
            let id = recorder
                .open_pending(
                    handle.id(),
                    &facts,
                    stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                )
                .unwrap()
                .record
                .id;
            crate::policy_state::approvals::record_consent_with_row_for_test(
                &mut recorder,
                handle.id(),
                &facts,
                &proof,
                &payload,
                None,
                crate::policy_state::approvals::ConsentDeliveryV1::direct_anchored(id),
            )
            .unwrap();
            Some(proof)
        } else {
            None
        };
        let _enforced = crate::policy_state::approvals::ConsentEvidenceEnforcementGuard::new(
            case.f.name(),
            ApprovedKind::Payment,
        );
        let authority = proof
            .as_ref()
            .map(|proof| ProtectedAuthority::from_decision(&decision, Some(proof)).unwrap());
        let request = || {
            let mut request = case.request(Some(next_attempt_link(&handle)));
            if let Some(authority) = &authority {
                request.authority = authority;
            }
            request
        };
        let before = std::fs::read(case.store.path()).unwrap();
        let writer = audit(&case.f).writer().clone();
        let audit_owners = std::sync::Arc::strong_count(&writer);
        drop(resolve_canonical_tx_sign(request()).await.unwrap());
        assert_eq!(
            std::fs::read(case.store.path()).unwrap(),
            before,
            "dropping pending writes nothing"
        );
        assert_eq!(std::sync::Arc::strong_count(&writer), audit_owners);
        let first = resolve_canonical_tx_sign(request()).await.unwrap();
        let second = resolve_canonical_tx_sign(request()).await.unwrap();
        let repeat = resolve_canonical_tx_sign(request()).await.unwrap();
        let barrier = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let begin = |pending| {
                barrier.wait();
                begin_canonical_attempt(&writer, "contender", &handle, envelope, pending)
            };
            let first = scope.spawn(move || begin(first));
            let second = scope.spawn(move || begin(second));
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        let loser = results
            .iter()
            .find_map(|result| result.as_ref().err())
            .unwrap();
        assert_eq!(loser.code(), "operation.attempt_open");
        drop(results);
        let reopened = PersistedWindowStore::at_path(case.store.path().to_owned());
        let status = OperationStatus::new(&reopened, case.f.profile());
        let view = status
            .view(&BusinessId::parse("atomic").unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(view.attempts, 1);
        assert_eq!(view.state, OperationState::Sending);
        assert_eq!(
            reopened
                .open_authorizations(case.f.profile(), case.now)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            status.native_reserved_stroops(None).unwrap(),
            110,
            "one debit and fee reservation"
        );
        if let Some(proof) = &proof {
            let approval = ApprovalStatus::new(&reopened, case.f.profile())
                .find_by_nonce(proof.nonce())
                .unwrap()
                .unwrap()
                .record;
            assert_eq!(approval.state, ApprovalState::Consumed);
            assert_eq!(
                view.execution_expires_at_ms,
                Some(proof.execution_expires_at_ms())
            );
        }
        let committed = std::fs::read(case.store.path()).unwrap();
        assert_eq!(
            begin_canonical_attempt(&writer, "repeat", &handle, envelope, repeat)
                .unwrap_err()
                .code(),
            "operation.attempt_open"
        );
        assert_eq!(std::fs::read(case.store.path()).unwrap(), committed);
        assert_eq!(
            std::sync::Arc::strong_count(&writer),
            audit_owners,
            "all three pending audit leases released"
        );
    }
    true
}

/// Genuine resolution precedes each independent begin-time mismatch.
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn canonical_begin_rechecks_lineage_store_profile_and_pin() {
    use crate::operation_entry::{begin_canonical_attempt, next_attempt_link};
    use crate::policy_state::*;
    let case = ClassicCase::new(
        "fold-begin-refusals",
        Caip2::Testnet,
        CheckedConsumer::CliPay,
        |f| Ok(checked(f)),
    )
    .await
    .unwrap();
    let handle = case.open("original");
    let other = case.open("foreign");
    let writer = audit(&case.f).writer().clone();
    let foreign = PersistedWindowStore::at_path(case.f.home().join("foreign-window"));
    let mut profile = case.f.profile().clone();
    consumer_protect("fold-foreign", &mut profile);
    stellar_agent_core::profile::loader::save_to_dir(
        "fold-foreign",
        &profile,
        &case.f.home().join("profiles"),
    )
    .unwrap();
    let foreign_context = NetworkContext::testnet_write(
        &profile,
        &ResolvedProfileName::from_flag("fold-foreign"),
        &case.f.home().join("profiles"),
        CheckedEndpointFlags::default(),
    )
    .unwrap();
    // The public error erases the store refusal, so the same recorder step
    // with the same mint, store, profile and handle names it.
    let typed = |store: &PersistedWindowStore,
                 profile: &stellar_agent_core::profile::schema::Profile,
                 target: &OperationHandle,
                 mint: MintRequest| {
        OperationRecorder::new(store, profile, &mut *writer.lock().unwrap(), "typed").begin_attempt(
            target,
            &AttemptRequest {
                envelope: Some(AttemptEnvelope {
                    xdr: case.rebuilt.unsigned_envelope_b64.clone(),
                    unsigned_envelope_sha256: approval_subject_classic(
                        &case.rebuilt.unsigned_envelope_b64,
                    ),
                }),
                authorization: AttemptAuthorization::Mint(Box::new(mint)),
                send_by_ms: (case.rebuilt.max_time_s - PROTECTED_SEND_MARGIN_SECONDS) * 1000,
            },
        )
    };
    for label in ["digest", "predecessor", "handle", "store", "profile"] {
        let mut pending = resolve_canonical_tx_sign(case.request(Some(next_attempt_link(&handle))))
            .await
            .unwrap();
        match label {
            "digest" => pending.inner.request.intent_digest = Some([0x99; 32]),
            "predecessor" => {
                pending.inner.request.predecessor =
                    Some(crate::checked::AuthorizationId::from_bytes([0x99; 32]))
            }
            "store" => pending.inner.store = &foreign,
            "profile" => pending.inner.context = &foreign_context,
            _ => {}
        }
        let before = std::fs::read(case.store.path()).unwrap();
        let mint = pending.request().clone();
        let target = if label == "handle" { &other } else { &handle };
        let result = begin_canonical_attempt(
            &writer,
            label,
            target,
            &case.rebuilt.unsigned_envelope_b64,
            pending,
        );
        let code = match label {
            "digest" => "simulation.divergence",
            "predecessor" => "network.mainnet_authorization_refused",
            "handle" => "internal.unexpected_state",
            _ => "submission.record_unavailable",
        };
        assert_eq!(
            result.as_ref().err().map(|error| error.code()),
            Some(code),
            "{label}"
        );
        let refusal = typed(
            if label == "store" {
                &foreign
            } else {
                &case.store
            },
            if label == "profile" {
                foreign_context.profile()
            } else {
                case.context.profile()
            },
            target,
            mint,
        );
        assert!(
            match label {
                "digest" => matches!(
                    &refusal,
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: P::IntentDivergence
                    })
                ),
                "predecessor" => matches!(
                    &refusal,
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: P::PredecessorMismatch
                    })
                ),
                "handle" => matches!(
                    &refusal,
                    Err(WindowStoreError::UnexpectedState { detail })
                        if detail == "an operation mint takes its identity from the handle"
                ),
                // Neither foreign target is verifiable storage: the store has
                // no file and the profile no window key, so both refuse in the
                // store read before the provenance check.
                "store" => matches!(
                    &refusal,
                    Err(WindowStoreError::MainnetStateUnverifiable {
                        defect: StateDefect::MissingFileWithGeneration
                    })
                ),
                "profile" => matches!(
                    &refusal,
                    Err(WindowStoreError::MainnetStateUnverifiable {
                        defect: StateDefect::MissingKey
                    })
                ),
                _ => unreachable!(),
            },
            "{label}: {refusal:?}"
        );
        assert_eq!(
            std::fs::read(case.store.path()).unwrap(),
            before,
            "{label}: no write"
        );
        assert!(!foreign.path().exists());
    }
    let pending = resolve_canonical_tx_sign(case.request(Some(next_attempt_link(&handle))))
        .await
        .unwrap();
    let body = case.f.policy_body(3, &[&fixture_authenticator()]);
    case.f.write_signed(&body);
    let _current = case.f.current_policy();
    let before = std::fs::read(case.store.path()).unwrap();
    let mint = pending.request().clone();
    let result = begin_canonical_attempt(
        &writer,
        "pin",
        &handle,
        &case.rebuilt.unsigned_envelope_b64,
        pending,
    );
    assert_eq!(
        result.as_ref().err().map(|error| error.code()),
        Some("network.mainnet_authorization_refused")
    );
    let refusal = typed(&case.store, case.context.profile(), &handle, mint);
    assert!(
        matches!(
            &refusal,
            Err(WindowStoreError::AuthorizationRefused {
                precondition: P::PolicyPinMismatch
            })
        ),
        "pin: {refusal:?}"
    );
    assert_eq!(std::fs::read(case.store.path()).unwrap(), before);
}

/// An operation opened under standard protections refuses a begin under the
/// profile's mainnet-equivalent protections. The store and the profile both
/// verify, so the begin-time provenance check refuses, and nothing is
/// appended, committed or written.
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn canonical_begin_refuses_changed_protection_provenance() {
    use crate::operation_entry::{begin_canonical_attempt, next_attempt_link};
    use crate::policy_state::*;
    use stellar_agent_core::profile::ProtectionSetting;
    let case = ClassicCase::new(
        "fold-provenance",
        Caip2::Testnet,
        CheckedConsumer::CliPay,
        |f| Ok(checked(f)),
    )
    .await
    .unwrap();
    // The same chain, profile name and window key under standard protections.
    let protected = case.context.profile();
    let mut standard = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
        case.f.name(),
        &protected.mcp_signer_default.service,
        &protected.mcp_signer_default.account,
        &protected.mcp_nonce_key_alias.service,
        &protected.mcp_nonce_key_alias.account,
    )
    .protections(ProtectionSetting::Standard)
    .build();
    standard.policy_window_state_key_id = protected.policy_window_state_key_id.clone();
    standard.policy_owner_key_id = protected.policy_owner_key_id.clone();
    let id = BusinessId::parse("provenance").unwrap();
    let OpenOutcome::New(handle) = OperationRecorder::new(&case.store, &standard, &mut Rows, "open")
        .open(&OpenRequest {
            business_id: Some(id.clone()),
            tool: case.operation_tool,
            kind: case.kind,
            intent: case.slot.clone(),
            envelope_xdr: Some(case.rebuilt.unsigned_envelope_b64.clone()),
            prepared_decision: None,
            rule_ttl_ms: None,
        })
        .unwrap()
    else {
        panic!("new operation")
    };
    assert_eq!(handle.provenance().setting(), ProtectionSetting::Standard);
    assert_eq!(
        protected.protection_requirements().setting(),
        ProtectionSetting::MainnetEquivalent
    );
    let writer = audit(&case.f).writer().clone();
    let pending = resolve_canonical_tx_sign(case.request(Some(next_attempt_link(&handle))))
        .await
        .unwrap();
    let mint = pending.request().clone();
    let audit_state = || {
        let guard = writer.lock().unwrap();
        (
            guard.last_entry_hash().to_owned(),
            std::fs::read(guard.path()).unwrap(),
        )
    };
    let before = std::fs::read(case.store.path()).unwrap();
    let audit_before = audit_state();
    let result = begin_canonical_attempt(
        &writer,
        "provenance",
        &handle,
        &case.rebuilt.unsigned_envelope_b64,
        pending,
    );
    let error = result.as_ref().err();
    assert!(
        matches!(
            error,
            Some(stellar_agent_core::error::WalletError::Validation(
                stellar_agent_core::error::ValidationError::OperationBusinessIdConflict
            ))
        ),
        "{error:?}"
    );
    assert_eq!(
        error.map(|error| error.code()),
        Some("operation.business_id_conflict")
    );
    drop(result);
    let typed = OperationRecorder::new(
        &case.store,
        protected,
        &mut *writer.lock().unwrap(),
        "typed",
    )
    .begin_attempt(
        &handle,
        &AttemptRequest {
            envelope: Some(AttemptEnvelope {
                xdr: case.rebuilt.unsigned_envelope_b64.clone(),
                unsigned_envelope_sha256: approval_subject_classic(
                    &case.rebuilt.unsigned_envelope_b64,
                ),
            }),
            authorization: AttemptAuthorization::Mint(Box::new(mint)),
            send_by_ms: (case.rebuilt.max_time_s - PROTECTED_SEND_MARGIN_SECONDS) * 1000,
        },
    );
    assert!(
        matches!(&typed, Err(WindowStoreError::BusinessIdConflict)),
        "{typed:?}"
    );
    assert_eq!(std::fs::read(case.store.path()).unwrap(), before, "no write");
    assert_eq!(audit_state(), audit_before, "the audit log gains no entry");
    assert!(
        case.store
            .open_authorizations(protected, case.now)
            .unwrap()
            .is_empty()
    );
    let view = OperationStatus::new(&case.store, protected)
        .view(&id)
        .unwrap()
        .unwrap();
    assert_eq!(view.attempts, 0);
    assert_eq!(view.state, OperationState::Prepared);
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn canonical_begin_rejects_half_set_restrictions_without_floor() {
    use crate::operation_entry::{begin_canonical_attempt, next_attempt_link};
    use crate::policy_state::*;
    for (digest, end) in [(false, true), (true, false), (false, false), (true, true)] {
        let name = format!("fold-restriction-{digest}-{end}");
        let case = ClassicCase::new(&name, Caip2::Testnet, CheckedConsumer::CliPay, |f| {
            Ok(checked(f))
        })
        .await
        .unwrap();
        let handle = case.open("restriction");
        let writer = audit(&case.f).writer().clone();
        let mut pending = resolve_canonical_tx_sign(case.request(Some(next_attempt_link(&handle))))
            .await
            .unwrap();
        assert!(pending.inner.request.floor.is_none());
        pending.inner.request.bindings.restriction = digest.then_some([0x91; 32]);
        pending.inner.request.restriction_end_ms = end.then_some(case.now + 60_000);
        let mint = pending.request().clone();
        let before = std::fs::read(case.store.path()).unwrap();
        let audit_state = || {
            let guard = writer.lock().unwrap();
            (
                guard.last_entry_hash().to_owned(),
                std::fs::read(guard.path()).unwrap(),
            )
        };
        let audit_before = audit_state();
        let result = begin_canonical_attempt(
            &writer,
            "restriction",
            &handle,
            &case.rebuilt.unsigned_envelope_b64,
            pending,
        );
        assert_eq!(
            result.is_ok(),
            digest == end,
            "digest={digest}, end={end}: {result:?}"
        );
        if digest != end {
            let error = result.unwrap_err();
            assert_eq!(error.code(), "account.unread");
            let typed = OperationRecorder::new(
                &case.store,
                case.f.profile(),
                &mut *writer.lock().unwrap(),
                "restriction-precondition",
            )
            .begin_attempt(
                &handle,
                &AttemptRequest {
                    envelope: Some(AttemptEnvelope {
                        xdr: case.rebuilt.unsigned_envelope_b64.clone(),
                        unsigned_envelope_sha256: approval_subject_classic(
                            &case.rebuilt.unsigned_envelope_b64,
                        ),
                    }),
                    authorization: AttemptAuthorization::Mint(Box::new(mint)),
                    send_by_ms: (case.rebuilt.max_time_s - PROTECTED_SEND_MARGIN_SECONDS) * 1000,
                },
            );
            assert!(
                matches!(
                    &typed,
                    Err(WindowStoreError::PolicyDenied { reason })
                        if **reason == stellar_agent_core::policy::DenyReason::AccountUnread
                ),
                "digest={digest}, end={end}: {typed:?}"
            );
            assert_eq!(std::fs::read(case.store.path()).unwrap(), before);
            assert_eq!(audit_state(), audit_before, "the audit log gains no entry");
            assert!(
                case.store
                    .open_authorizations(case.f.profile(), case.now)
                    .unwrap()
                    .is_empty()
            );
        }
    }
}

/// A header refusal after the atomic record commits retains the attempt and
/// debit. The genuine pending authority releases its audit ownership once.
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn canonical_begin_assembly_refusal_keeps_committed_obligations() {
    use crate::operation_entry::next_attempt_link;
    use crate::policy_state::*;
    let case = ClassicCase::new(
        "fold-assembly",
        Caip2::Testnet,
        CheckedConsumer::CliPay,
        |f| Ok(checked(f)),
    )
    .await
    .unwrap();
    let handle = case.open("assembly");
    let writer = audit(&case.f).writer().clone();
    let owners = std::sync::Arc::strong_count(&writer);
    let mut pending = resolve_canonical_tx_sign(case.request(Some(next_attempt_link(&handle))))
        .await
        .unwrap();
    assert_eq!(std::sync::Arc::strong_count(&writer), owners + 1);
    // Split the same transaction and finish used by public begin so the
    // assembly-only chain refusal is reachable after a genuine mint.
    let started = OperationRecorder::new(
        &case.store,
        case.f.profile(),
        &mut *writer.lock().unwrap(),
        "assembly",
    )
    .begin_attempt(
        &handle,
        &AttemptRequest {
            envelope: Some(AttemptEnvelope {
                xdr: case.rebuilt.unsigned_envelope_b64.clone(),
                unsigned_envelope_sha256: approval_subject_classic(
                    &case.rebuilt.unsigned_envelope_b64,
                ),
            }),
            authorization: AttemptAuthorization::Mint(Box::new(pending.request().clone())),
            send_by_ms: (case.rebuilt.max_time_s - PROTECTED_SEND_MARGIN_SECONDS) * 1000,
        },
    )
    .unwrap();
    let committed = std::fs::read(case.store.path()).unwrap();
    pending.inner.request.chain = Caip2::Mainnet;
    refused(pending.finish(started.minted.unwrap()), P::ChainMismatch);
    assert_eq!(std::sync::Arc::strong_count(&writer), owners);
    assert_eq!(std::fs::read(case.store.path()).unwrap(), committed);
    let reopened = PersistedWindowStore::at_path(case.store.path().to_owned());
    assert_eq!(
        reopened
            .open_authorizations(case.f.profile(), case.now)
            .unwrap()
            .len(),
        1
    );
    let status = OperationStatus::new(&reopened, case.f.profile());
    assert_eq!(status.native_reserved_stroops(None).unwrap(), 110);
    assert_eq!(
        status
            .view(&BusinessId::parse("assembly").unwrap())
            .unwrap()
            .unwrap()
            .attempts,
        1
    );
}
