use super::*;

#[test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn published_direct_selects_canonical_payment() {
    use crate::tools::common::tests::mainnet::Fixture;
    use crate::tools::pay::{PaymentQueue, PaymentWrite};
    use std::{
        cell::Cell,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use stellar_agent_core::approval::{
        IntentAsset, IntentPayload, MemoFact, store::PaymentRecoveryContext,
    };
    let mut f = Fixture::new(|raw| raw);
    let now = stellar_agent_network::clock::now_ms().unwrap();
    let _clock = stellar_agent_network::clock::set_now_ms_for_test(now);
    let reads = Arc::new(AtomicUsize::new(0));
    let observed = reads.clone();
    f.server
        .set_clock_for_test(Arc::new(stellar_agent_core::timefmt::MockClock::new(
            move || {
                observed.fetch_add(1, Ordering::SeqCst);
                Ok(now)
            },
        )));
    let server = &f.server;
    let name = server.profile_name_for_approval();
    let policy = server.current_mainnet_policy().unwrap();
    let intent = operation_entry::classic_intent(
        IntentBaseFacts::new(
            server.security_profile(),
            f.envelope.source(),
            policy,
            ClassicFeeChoice::Explicit(100),
            MemoFact::None,
        ),
        IntentPayload::Pay {
            destination: f.envelope.destination().into(),
            asset: IntentAsset::Native,
            amount_stroops: 10,
        },
    )
    .unwrap();
    let prepared = server
        .prepare_entry(
            BusinessId::parse("canonical-selection").unwrap(),
            Preparation::Canonical {
                intent: Box::new(intent.clone()),
                decision: PolicyDecision::RequireApproval,
                rule_ttl_ms: Some(60_000),
            },
        )
        .unwrap();
    let envelope = operation_entry::intent_envelope(
        &intent,
        server.context.network_passphrase(),
        2,
        100,
        now / 1000 + 60,
    )
    .unwrap();
    let handle = server
        .prepared_envelope(
            Some(&prepared),
            OperationTool::StellarPay,
            OperationKind::Pay,
            envelope.clone(),
        )
        .unwrap()
        .handle
        .unwrap();
    let operation = Some((*handle.id().as_bytes(), handle.waiting_expires_at_ms()));
    let interval = (now, now + 60_000);
    let request = stellar_agent_core::policy::ApprovalRequest::new("original".into(), 60)
        .with_reason("original request".into());
    let make = |now_ms| PaymentWrite {
        now_ms,
        server,
        envelope_xdr: &envelope,
        interval,
        profile_name: &name,
        request: &request,
        queue: PaymentQueue::Direct(operation),
    };
    let original = make(now).build(Some(&intent)).unwrap();
    let path = server
        .resolve_approval_dir()
        .unwrap()
        .join(format!("{name}.toml"));
    PendingApprovalStore::open(path.clone())
        .unwrap()
        .bind_payment(
            PaymentRecoveryContext {
                profile: &name,
                chain: server.context.chain_id,
                requirements: server.security_profile().protection_requirements(),
                policy,
                operation,
            },
            original.clone(),
            now,
        )
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let _published =
        stellar_agent_network::policy_state::approvals::ConsentEvidenceEnforcementGuard::new(
            &name,
            ApprovedKind::Payment,
        );
    struct Retained<'a> {
        write: PaymentWrite<'a>,
        effects: &'a Cell<(usize, usize)>,
    }
    impl InboxWrite for Retained<'_> {
        type Error = ApprovalError;
        fn select(
            &self,
            path: &std::path::Path,
            intent: Option<&stellar_agent_core::approval::ClassicIntent>,
        ) -> Result<Option<PendingApproval>, ApprovalError> {
            self.write.select(path, intent)
        }
        fn build(
            &self,
            intent: Option<&stellar_agent_core::approval::ClassicIntent>,
        ) -> Result<PendingApproval, ApprovalError> {
            let (builds, writes) = self.effects.get();
            self.effects.set((builds + 1, writes));
            self.write.build(intent)
        }
        fn insert(&self, entry: PendingApproval) -> Result<PendingApproval, ApprovalError> {
            let (builds, writes) = self.effects.get();
            self.effects.set((builds, writes + 1));
            self.write.insert(entry)
        }
    }
    let effects = Cell::new((0, 0));
    reads.store(0, Ordering::SeqCst);
    let result = server.payment_pending_approval(
        Some(&handle),
        PolicyDecision::RequireApproval,
        interval,
        |now_ms| Retained {
            write: make(now_ms),
            effects: &effects,
        },
    );
    assert!(
        matches!(&result, Ok(Ok(_))),
        "canonical recovery through payment_pending_approval: {result:?}"
    );
    let entry = result.unwrap().unwrap();
    assert_eq!(
        entry.subject_kind,
        stellar_agent_core::approval::subject::SubjectKind::IntentDigest
    );
    assert_eq!(
        serde_json::to_value(&entry).unwrap(),
        serde_json::to_value(&original).unwrap()
    );
    assert_eq!(effects.get(), (0, 0));
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read(path).unwrap(), before);
    let record = ApprovalStatus::new(&server.window_store, server.security_profile())
        .find_by_operation(handle.id())
        .unwrap()
        .unwrap()
        .record;
    assert_eq!(record.nonce, original.approval_nonce);
}
#[test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn producer_clock_failures_precede_writes() {
    use std::sync::Arc;
    use stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture;
    use stellar_agent_core::timefmt::MockClock;
    use stellar_agent_core::wallet::WalletLifecycleError;
    let fixture = MainnetConsentFixture::new("producer-clock-failure");
    let mut server = WalletServer::new(fixture.profile().clone()).unwrap();
    let fail = || {
        Err(WalletLifecycleError::ClockError {
            detail: "insertion clock unavailable".into(),
            source: None,
        })
    };
    server.set_clock_for_test(Arc::new(MockClock::new(fail)));
    let called = std::cell::Cell::new(false);
    let result = server
        .payment_pending_approval(None, PolicyDecision::RequireApproval, (1, 2), |_| {
            called.set(true);
            Staged {
                build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                    Err(ApprovalError::Rejected)
                },
                insert: |_: PendingApproval| Err(ApprovalError::Rejected),
            }
        })
        .unwrap();
    assert!(
        matches!(result, Err(ApprovalError::Io { source, .. }) if source.to_string().contains("insertion clock unavailable"))
    );
    assert!(
        !called.get(),
        "payment clock failure precedes the writer and admission"
    );
    let core_clock =
        stellar_agent_core::timefmt::test_clock::install(Arc::new(MockClock::new(fail)));
    let result = server.classic_pending_approval(
        None,
        ApprovedKind::Claim,
        PolicyDecision::RequireApproval,
        |_| {
            called.set(true);
            Staged {
                build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                    Err("builder ran".into())
                },
                insert: |_: PendingApproval| Err("insert ran".into()),
            }
        },
    );
    assert!(
        matches!(result, Err(crate::tools::common::ToolError::Protocol(ref error)) if error.message.contains("approval.store_error: approval store insert: current time unavailable:") && error.message.contains("insertion clock unavailable"))
    );
    assert!(
        !called.get(),
        "classic clock failure precedes the writer and admission"
    );
    drop(core_clock);
    let _network_clock = stellar_agent_network::clock::set_clock_error_for_test();
    let result =
        server.x402_pending_approval(None, [1; 32], PolicyDecision::RequireApproval, |_| {
            called.set(true);
            Staged {
                build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                    Err(operation_entry::approval_requires_prepared())
                },
                insert: |_: PendingApproval| Err(operation_entry::approval_requires_prepared()),
            }
        });
    assert_eq!(result.unwrap_err().code(), "wallet.clock_error");
    assert!(
        !called.get(),
        "x402 clock failure precedes the writer and admission"
    );
    let path = server
        .resolve_approval_dir()
        .unwrap()
        .join(format!("{}.toml", fixture.name()));
    assert!(!path.exists(), "failed insertion clocks write no inbox");
}

#[test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn authenticated_x402_uses_captured_insertion_time() {
    use std::sync::Arc;
    use stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture;
    use stellar_agent_network::policy_state::{IntentSlot, OpenOutcome, OpenRequest};

    for published in [false, true] {
        let fixture = MainnetConsentFixture::new("authenticated-clock");
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name());
        let coordinate = &fixture.profile().audit_log_hash_chain_key_id;
        use base64::Engine as _;
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4_u8; 32]))
            .unwrap();
        let mut server = WalletServer::new(fixture.profile().clone()).unwrap();
        let _unpublished = (!published).then(|| {
            stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(fixture.name())
        });
        let mut entry = fixture.entry(ApprovedKind::X402Payment, 300_000);
        let ApprovalKind::X402Payment {
            home_domain,
            intent_digest,
            asset,
            payee,
            amount,
            ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        *home_domain = Some("merchant.example".into());
        let insertion_time = entry.created_at_unix_ms + 1;
        let _network_clock = stellar_agent_network::clock::set_now_ms_for_test(insertion_time);
        let subject =
            stellar_agent_core::approval::subject::approval_subject_x402_authenticated(
                intent_digest,
                "merchant.example",
            );
        let opened = server
            .with_operation_recorder(|recorder| {
                recorder
                    .open(&OpenRequest {
                        business_id: Some(BusinessId::parse("authenticated-clock").unwrap()),
                        tool: OperationTool::X402AuthenticatedPayment,
                        kind: OperationKind::X402AuthenticatedPayment,
                        intent: IntentSlot::X402 {
                            intent_digest: *intent_digest,
                            intent: stellar_agent_network::policy_state::X402Intent {
                                network: "stellar:mainnet".into(),
                                asset: asset.clone(),
                                payer: MainnetConsentFixture::x402_payer(),
                                pay_to: payee.clone(),
                                amount: amount.clone(),
                            },
                        },
                        envelope_xdr: None,
                        prepared_decision: None,
                        rule_ttl_ms: Some(300_000),
                    })
                    .map_err(operation_entry::operation_refusal)
            })
            .unwrap();
        let OpenOutcome::New(handle) = opened else {
            unreachable!()
        };
        server.set_clock_for_test(Arc::new(stellar_agent_core::timefmt::MockClock::new(
            || {
                Err(
                    stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                        detail: "server clock unavailable".into(),
                        source: None,
                    },
                )
            },
        )));
        let server = &server;
        let produce = |expected_time| {
            server.x402_pending_approval(
                Some(&handle),
                subject,
                PolicyDecision::RequireApproval,
                |now| {
                    assert_eq!(
                        now, expected_time,
                        "authenticated writer receives the insertion clock"
                    );
                    Staged {
                        build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                            Ok(entry.clone())
                        },
                        insert: move |entry| server.insert_x402_pending(entry, || Ok(now)),
                    }
                },
            )
        };
        let fresh = produce(insertion_time).unwrap();
        assert_eq!(
            fresh.approval_nonce, entry.approval_nonce,
            "fresh authenticated approval uses insertion time"
        );
        let retry = produce(insertion_time).unwrap();
        assert_eq!(
            retry.approval_nonce, fresh.approval_nonce,
            "retry uses its network insertion time with a failed server clock"
        );
        let _core_clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || Ok(insertion_time)),
        ));
        let early = entry.created_at_unix_ms - 1;
        let _early_network_clock = stellar_agent_network::clock::set_now_ms_for_test(early);
        let error = produce(early).unwrap_err();
        assert_eq!(error.code(), "approval.expired");
    }
}

struct PublicX402;
impl X402Adapter for PublicX402 {
    fn run(
        server: &WalletServer,
        handle: &OperationHandle,
        subject: [u8; 32],
        staged: impl InboxWrite<Error = WalletError>,
    ) -> Result<PendingApproval, WalletError> {
        server.x402_pending_approval(
            Some(handle),
            subject,
            PolicyDecision::RequireApproval,
            |_now| staged,
        )
    }
}

#[test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn public_x402_adapter_validates_fresh_and_existing() {
    retained_winner_adapter_with::<PublicX402>(ApprovedKind::X402Payment, false);
}

#[test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn public_x402_adapter_validates_competing_winner() {
    retained_winner_adapter_with::<PublicX402>(ApprovedKind::X402Payment, true);
}

#[test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
fn canonical_shared_producer_consent_uses_full_subject() {
    use crate::tools::common::tests::mainnet::Fixture;
    use stellar_agent_core::approval::{IntentAsset, IntentPayload, MemoFact, fixtures};
    let f = Fixture::new(|raw| raw);
    let server = &f.server;
    // The legacy-attested shared producer runs unenforced for every kind.
    let _unenforced =
        stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(
            &server.profile_name_for_approval(),
        );
    for kind in 1..4 {
        let source = f.envelope.source();
        let destination = f.envelope.destination();
        let (payload, tool, operation_kind) = match kind {
            1 => (
                IntentPayload::CreateAccount {
                    destination: destination.into(),
                    starting_balance_stroops: 17,
                },
                OperationTool::StellarCreateAccount,
                OperationKind::CreateAccount,
            ),
            2 => (
                IntentPayload::Trustline {
                    issuer: destination.into(),
                    code: "UsD".into(),
                    limit_stroops: 0,
                },
                OperationTool::StellarTrustline,
                OperationKind::Trustline,
            ),
            _ => (
                IntentPayload::Claim {
                    balance_id: format!("00000000{}", "09".repeat(32)),
                    claimant: source.into(),
                    asset: IntentAsset::Native,
                    amount_stroops: 71,
                },
                OperationTool::StellarClaim,
                OperationKind::Claim,
            ),
        };
        let intent = operation_entry::classic_intent(
            IntentBaseFacts::new(
                server.security_profile(),
                source,
                server.current_mainnet_policy().unwrap(),
                ClassicFeeChoice::Explicit(500),
                MemoFact::None,
            ),
            payload,
        )
        .unwrap();
        let operation = server
            .prepare_entry(
                BusinessId::parse(&format!("canonical-consent-{kind}")).unwrap(),
                Preparation::Canonical {
                    intent: Box::new(intent.clone()),
                    decision: PolicyDecision::RequireApproval,
                    rule_ttl_ms: Some(120_000),
                },
            )
            .unwrap();
        let xdr = operation_entry::intent_envelope(
            &intent,
            server.context.network_passphrase(),
            2,
            100,
            stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000 + 60,
        )
        .unwrap();
        let handle = server
            .prepared_envelope(Some(&operation), tool, operation_kind, xdr.clone())
            .unwrap()
            .handle
            .unwrap();
        let directory = server.resolve_approval_dir().unwrap();
        let path = directory.join(format!("{}.toml", server.profile_name_for_approval()));
        let mut entry = match kind {
            1 => PendingApproval::new_payment_pending(
                xdr.clone(),
                xdr.as_bytes(),
                destination.into(),
                17,
                "XLM".into(),
                None,
                100,
                2,
                "1000".into(),
                120_000,
            )
            .unwrap(),
            2 => fixtures::trustline_pending(
                source,
                "UsD",
                destination,
                Some(0),
                100,
                2,
                "1000".into(),
                120_000,
            ),
            _ => fixtures::claim_pending(
                source,
                [9; 32],
                Some(("XLM", 71)),
                100,
                2,
                "1000".into(),
                120_000,
            ),
        };
        // Keep the retained envelope and the independent pending display facts together.
        match &mut entry.kind {
            ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                ..
            }
            | ApprovalKind::ClaimSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                ..
            } => {
                *envelope_xdr_b64 = xdr.clone();
                *envelope_sha256_hex = hex::encode(
                    stellar_agent_core::approval::subject::approval_subject_classic(&xdr),
                );
            }
            _ => {}
        }
        let overflow = server.built_classic_pending_approval(
            Some(&handle),
            intent.approved_kind(),
            PolicyDecision::RequireApproval,
            u64::MAX,
            Ok(entry.clone()),
        );
        assert!(
            matches!(overflow, Err(crate::tools::common::ToolError::Protocol(error)) if error.message.contains("approval waiting interval overflows"))
        );
        let result = server
            .built_classic_pending_approval(
                Some(&handle),
                intent.approved_kind(),
                PolicyDecision::RequireApproval,
                120_000,
                Ok(entry.clone()),
            )
            .unwrap();
        let proof = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.attest(&result)));
        assert!(
            proof.is_ok(),
            "shared producer canonical completion succeeds"
        );
        let record = ApprovalStatus::new(&server.window_store, server.security_profile())
            .find_by_nonce(&result.approval_nonce)
            .unwrap()
            .unwrap()
            .record;
        assert_eq!(
            record.subject,
            *intent.digest().as_bytes(),
            "shared producer retains full consent subject"
        );
        let consent = record
            .consent
            .expect("shared producer fixture completes durable canonical consent");
        assert_eq!(
            consent.execution_expires_at_ms,
            consent.consent_at_ms + 120_000
        );
        assert_eq!(
            consent.payload.unwrap().row_provenance,
            Some(stellar_agent_network::policy_state::RowProvenance::Written)
        );
        assert_eq!(
            open_inbox(&path)
                .unwrap()
                .get(&result.approval_nonce)
                .unwrap()
                .attestation_version,
            6,
            "shared producer persists V6"
        );
    }
}

#[test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
fn failed_open_without_record_cleans_only_disposable_candidate() {
    use crate::tools::common::tests::mainnet::Fixture;
    use stellar_agent_core::approval::store::PaymentRecoveryContext;
    use stellar_agent_network::policy_state::store::commit_faults::{
        COMMIT_FAULT_AFTER_PREPARED, arm_accounting_fault,
    };
    for case in ["disposable", "bound", "attested"] {
        let f = Fixture::new(|raw| raw);
        let server = &f.server;
        let _unpublished =
            stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::new(
                &server.profile_name_for_approval(),
                ApprovedKind::Payment,
            );
        let prepared = server
            .prepare_entry(
                BusinessId::parse("failed-open").unwrap(),
                Preparation::Envelope([3; 32]),
            )
            .unwrap();
        let handle = server
            .prepared_envelope(
                Some(&prepared),
                OperationTool::StellarPay,
                OperationKind::Pay,
                f.envelope.envelope_xdr().into(),
            )
            .unwrap()
            .handle
            .unwrap();
        let path = server.resolve_approval_dir().unwrap().join("operator.toml");
        let now = server.clock.now_unix_ms().unwrap();
        let make = || {
            PendingApproval::new_payment_pending_until(
                handle.envelope_xdr().unwrap().into(),
                "1000".into(),
                now,
                now + 300_000,
                now,
                None,
            )
            .unwrap()
        };
        let bystander = make();
        let mut candidate = make();
        if case == "attested" {
            candidate.attestation_blob_b64 = Some("retained-attestation".into());
        }
        let armed = arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED);
        let result = crate::server::WalletServer::start_approval(
            server,
            Some(&handle),
            ApprovedKind::Payment,
            None,
            PolicyDecision::RequireApproval,
            Unlinked::Replace,
            now,
            |inbox, handle| {
                server.linked_winner(inbox, handle, ApprovedKind::Payment, None, None, now)
            },
            Staged {
                build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                    Ok(candidate.clone())
                },
                insert: |entry: PendingApproval| {
                    let mut inbox = open_inbox(&path).unwrap();
                    inbox.insert(bystander.clone(), now).unwrap();
                    if case == "bound" {
                        inbox
                            .bind_payment(
                                PaymentRecoveryContext {
                                    profile: "operator",
                                    chain: server.context.chain_id,
                                    requirements: server
                                        .security_profile()
                                        .protection_requirements(),
                                    policy: server.current_mainnet_policy().unwrap(),
                                    operation: Some((*handle.id().as_bytes(), now + 301_000)),
                                },
                                entry.clone(),
                                now,
                            )
                            .unwrap();
                    } else {
                        inbox.insert(entry.clone(), now).unwrap();
                    }
                    Ok(entry)
                },
            },
        );
        drop(armed);
        assert!(
            matches!(result, Err(ProducerError::Durable(ref error))
            if error.code() == "submission.record_unavailable"
            && error.to_string().ends_with("policy window-state store I/O error: Interrupted")),
            "the original open failure returns: {case}"
        );
        assert!(
            ApprovalStatus::new(&server.window_store, server.security_profile())
                .find_by_operation(handle.id())
                .unwrap()
                .is_none()
        );
        let inbox = open_inbox(&path).unwrap();
        assert!(
            inbox.get(&bystander.approval_nonce).is_some(),
            "late unprotected bystander survives: {case}"
        );
        assert_eq!(
            inbox.get(&candidate.approval_nonce).is_some(),
            case != "disposable",
            "no-record cleanup preserves protected candidates: {case}"
        );
        assert_eq!(
            inbox.has_recovery_binding(&candidate.approval_nonce),
            case == "bound"
        );
    }
}

#[test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
fn replace_preserves_bound_work_before_insert() {
    use crate::tools::common::tests::mainnet::Fixture;
    use stellar_agent_core::approval::store::PaymentRecoveryContext;
    let f = Fixture::new(|raw| raw);
    let server = &f.server;
    let prepared = server
        .prepare_entry(
            BusinessId::parse("replace-bound").unwrap(),
            Preparation::Envelope([3; 32]),
        )
        .unwrap();
    let handle = server
        .prepared_envelope(
            Some(&prepared),
            OperationTool::StellarPay,
            OperationKind::Pay,
            f.envelope.envelope_xdr().into(),
        )
        .unwrap()
        .handle
        .unwrap();
    let path = server.resolve_approval_dir().unwrap().join("operator.toml");
    let now = server.clock.now_unix_ms().unwrap();
    let make = || {
        PendingApproval::new_payment_pending_until(
            handle.envelope_xdr().unwrap().into(),
            "1000".into(),
            now,
            now + 300_000,
            now,
            None,
        )
        .unwrap()
    };
    let bound = make();
    let orphan = make();
    {
        let mut inbox = open_inbox(&path).unwrap();
        inbox
            .bind_payment(
                PaymentRecoveryContext {
                    profile: "operator",
                    chain: server.context.chain_id,
                    requirements: server.security_profile().protection_requirements(),
                    policy: server.current_mainnet_policy().unwrap(),
                    operation: Some((*handle.id().as_bytes(), now + 301_000)),
                },
                bound.clone(),
                now,
            )
            .unwrap();
        inbox.insert(orphan.clone(), now).unwrap();
    }
    let result = crate::server::WalletServer::start_approval(
        server,
        Some(&handle),
        ApprovedKind::Payment,
        None,
        PolicyDecision::RequireApproval,
        Unlinked::Replace,
        now,
        |inbox, handle| {
            server
                .linked_winner(inbox, handle, ApprovedKind::Payment, None, None, now)
                .and_then(|entry| entry.map(Ok).map_err(|e| record_error(&e)))
        },
        Staged {
            build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                let inbox = open_inbox(&path).unwrap();
                assert!(
                    inbox.get(&orphan.approval_nonce).is_none(),
                    "Replace sweeps before build"
                );
                assert!(
                    inbox.has_recovery_binding(&bound.approval_nonce),
                    "Replace keeps the binding before build"
                );
                assert_eq!(
                    serde_json::to_value(inbox.get(&bound.approval_nonce)).unwrap(),
                    serde_json::to_value(Some(&bound)).unwrap(),
                    "Replace keeps the bound payload before build"
                );
                Err::<PendingApproval, _>("stop before insertion")
            },
            insert: Ok::<_, &str>,
        },
    );
    assert!(matches!(result, Ok(Err("stop before insertion"))));
}
