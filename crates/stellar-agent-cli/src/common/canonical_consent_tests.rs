use super::*;
use stellar_agent_core::approval::{
    ClassicIntent, IntentAsset, IntentPayload, MemoFact, subject::SubjectKind,
};
use stellar_agent_network::operation_entry::{
    IntentBaseFacts, OpenedEntry, Preparation, classic_intent, intent_envelope,
};
use stellar_agent_network::policy_state::{
    BusinessId, OperationKind, OperationRecorder, OperationTool, RowProvenance,
};

#[cfg(test)]
pub(crate) fn staged(
    fixture: &ProtectedConsentFixture,
    context: &stellar_agent_network::MainnetWriteContext,
    kind: usize,
    memo: MemoFact,
    limit: i64,
) -> (ClassicIntent, ProtectedWriteSummary, OperationHandle) {
    staged_as(fixture, context, kind, memo, limit, "canonical-consent", 37)
}

/// [`staged`] under `business_id`, paying `amount` for a payment.
pub(crate) fn staged_as(
    fixture: &ProtectedConsentFixture,
    context: &stellar_agent_network::MainnetWriteContext,
    kind: usize,
    memo: MemoFact,
    limit: i64,
    business_id: &str,
    amount: i64,
) -> (ClassicIntent, ProtectedWriteSummary, OperationHandle) {
    let source = context.profile().mcp_signer_default.account.clone();
    let destination = stellar_strkey::ed25519::PublicKey([6; 32])
        .to_string()
        .to_string();
    let issued = IntentAsset::Issued {
        code: "UsD".into(),
        issuer: destination.clone(),
    };
    let (payload, consumer, tool, operation) = match kind {
        0 => (
            IntentPayload::Pay {
                destination,
                asset: issued,
                amount_stroops: amount,
            },
            ClassicCliConsumer::Pay,
            OperationTool::CliPay,
            OperationKind::Pay,
        ),
        1 => (
            IntentPayload::CreateAccount {
                destination,
                starting_balance_stroops: 53,
            },
            ClassicCliConsumer::CreateAccount,
            OperationTool::CliAccountsCreate,
            OperationKind::CreateAccount,
        ),
        2 => (
            IntentPayload::Trustline {
                issuer: destination,
                code: "UsD".into(),
                limit_stroops: limit,
            },
            ClassicCliConsumer::Trustline,
            OperationTool::CliTrustline,
            OperationKind::Trustline,
        ),
        _ => (
            IntentPayload::Claim {
                balance_id: format!("00000000{}", "09".repeat(32)),
                claimant: source.clone(),
                asset: issued,
                amount_stroops: 71,
            },
            ClassicCliConsumer::Claim,
            OperationTool::CliClaim,
            OperationKind::Claim,
        ),
    };
    let intent = classic_intent(
        IntentBaseFacts::new(
            context.profile(),
            &source,
            &fixture.current_policy(),
            stellar_agent_network::fees::ClassicFeeChoice::Explicit(500),
            memo,
        ),
        payload,
    )
    .unwrap();
    let envelope = intent_envelope(
        &intent,
        context.profile().chain_id.network_passphrase(),
        89,
        100,
        clock_now().unwrap() / 1000 + 600,
    )
    .unwrap();
    let summary = ProtectedWriteSummary::from_envelope(&envelope, consumer, 500, None).unwrap();
    let store = PersistedWindowStore::for_profile(context.profile_name());
    let OpenedEntry::Resume(handle) = Preparation::Canonical {
        intent: Box::new(intent.clone()),
        decision: PolicyDecision::RequireApproval,
        rule_ttl_ms: Some(120_000),
    }
    .open(
        &mut OperationRecorder::new(&store, context.profile(), &mut NoRows, "canonical-open"),
        BusinessId::parse(business_id).unwrap(),
        tool,
        operation,
        &envelope,
    )
    .unwrap() else {
        panic!("new canonical operation")
    };
    (intent, summary, handle)
}

#[cfg(test)]
async fn confirm_staged(
    fixture: &ProtectedConsentFixture,
    context: &stellar_agent_network::MainnetWriteContext,
    summary: &ProtectedWriteSummary,
    handle: &OperationHandle,
) -> Result<ApprovalWitness, WalletError> {
    confirm_protected_write(
        summary,
        120_000,
        context,
        &fixture.current_policy(),
        &fixture.store_path(),
        handle,
        PolicyDecision::RequireApproval,
        &governing(context, &fixture.current_policy(), 120_000),
    )
    .await
}

#[tokio::test]
#[serial_test::serial]
async fn protected_write_shows_the_operation_reference() {
    let (fixture, context, _) = confirmation_fixture("confirm-reference");
    let (_, summary, handle) = staged(&fixture, &context, 0, MemoFact::None, 0);
    let _browser = crate::common::presence::listener_driver::install_for_reference(
        handle.business_id().unwrap().as_str(),
    );
    confirm_staged(&fixture, &context, &summary, &handle)
        .await
        .unwrap();
}

pub(crate) fn park_staged(
    fixture: &ProtectedConsentFixture,
    context: &stellar_agent_network::MainnetWriteContext,
    intent: &ClassicIntent,
    summary: &ProtectedWriteSummary,
    handle: &OperationHandle,
) -> PendingApproval {
    let mut entry = summary
        .pending(process_uid_for_attestation().unwrap(), 120_000)
        .unwrap();
    stellar_agent_network::operation_entry::stage_pending(&mut entry, Some(intent), 120_000)
        .unwrap();
    let facts = pending_approval_facts(&entry, handle, intent.approved_kind(), [0; 32], 120_000);
    // An enforced kind parks as its integrated producer does: initialized
    // evidence and a reservation before the inbox entry.
    let start = if stellar_agent_network::policy_state::approvals::delivery_enforced(
        context.profile_name(),
        intent.approved_kind(),
    ) {
        start_integrated(
            context,
            &fixture.store_path(),
            handle,
            entry,
            &facts,
            PolicyDecision::RequireApproval,
        )
        .map(|(start, _)| start)
    } else {
        start_durable(
            context,
            &fixture.store_path(),
            handle,
            entry,
            &facts,
            PolicyDecision::RequireApproval,
        )
    };
    match start.unwrap() {
        DurableStart::Ceremony(entry) => *entry,
        _ => panic!("fresh preparation"),
    }
}

#[tokio::test]
#[serial_test::serial]
async fn canonical_recovery_keeps_signed_clocks() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    for kind in 0..4 {
        for approve in [false, true] {
            let (mut fixture, context, _) =
                confirmation_fixture(&format!("canonical-clocks-{kind}-{approve}"));
            // The listed kinds take the integrated route.
            fixture.enforce_listed();
            let time = Arc::new(AtomicU64::new(clock_now().unwrap()));
            let read = time.clone();
            let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(
                    move || Ok(read.load(Ordering::SeqCst)),
                ),
            ));
            let (intent, summary, handle) = staged(&fixture, &context, kind, MemoFact::None, 0);
            let entry = park_staged(&fixture, &context, &intent, &summary, &handle);
            time.fetch_add(60_000, Ordering::SeqCst);
            let consent_at = time.load(Ordering::SeqCst);
            let policy = fixture.current_policy();
            let presence = fixture.intent_presence(&entry, &policy, &intent);
            let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
            let OperatorRowSink::Writer(writer) =
                acquire_operator_row_sink(fixture.profile(), fixture.name(), WriterHold::Process).unwrap()
            else {
                panic!("fixture writer")
            };
            // A listed kind is attested as its integrated producer attests,
            // with the publication handoff its recovery requires.
            let auth = stellar_agent_core::approval::ConsentAuthorization::Presence {
                presence,
                policy: &policy,
            };
            if stellar_agent_network::policy_state::approvals::consent_evidence_enforced(
                intent.approved_kind(),
            ) {
                stellar_agent_core::approval::attest::attest_and_persist_with_row(
                    &mut store,
                    &entry,
                    &stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY,
                    &fixture.binding(),
                    stellar_agent_core::approval::Surface::Cli,
                    ConsentAudit::Writer(&mut writer.lock().unwrap()),
                    auth,
                    |_, _| unreachable!(),
                )
                .unwrap();
            } else {
                stellar_agent_core::approval::attest_and_persist(
                    &mut store,
                    &entry,
                    &stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY,
                    &fixture.binding(),
                    stellar_agent_core::approval::Surface::Cli,
                    ConsentAudit::Writer(&mut writer.lock().unwrap()),
                    auth,
                    |_, _| unreachable!(),
                )
                .unwrap();
            }
            drop(store);
            if !approve {
                // A blob alone cannot extend waiting. Complete authenticated
                // consent while waiting is live before testing execution recovery.
                assert!(durable_record(&context, &handle).unwrap().consent.is_none());
                let before = std::fs::read(fixture.store_path()).unwrap();
                time.store(entry.expires_at_unix_ms, Ordering::SeqCst);
                assert_eq!(
                    confirm_staged(&fixture, &context, &summary, &handle)
                        .await
                        .unwrap_err()
                        .code(),
                    "approval.expired"
                );
                assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
                time.store(consent_at, Ordering::SeqCst);
                confirm_staged(&fixture, &context, &summary, &handle)
                    .await
                    .unwrap();
                assert!(durable_record(&context, &handle).unwrap().consent.is_some());
            }
            if approve {
                time.store(entry.expires_at_unix_ms + 1, Ordering::SeqCst);
                crate::common::render::take_rendered_for_test();
                let code =
                    crate::commands::approve::run::run(crate::commands::approve::run::RunArgs {
                        id: Some(entry.approval_nonce.clone()),
                        profile: Some(fixture.name().into()),
                        yes: false,
                        open_by_operator: false,
                    })
                    .await;
                let output = crate::common::render::take_rendered_for_test();
                assert_eq!(code, 1);
                assert_eq!(
                    output.last().unwrap()["error"]["code"],
                    "approval.expired",
                    "uncommitted consent cannot reacquire after waiting expires"
                );
                assert!(durable_record(&context, &handle).unwrap().consent.is_none());
                // The reservation precheck also governs approve recovery.
                // Within waiting, the real receipt still completes the original
                // consent, preserving its signed time and publication handoff.
                time.store(consent_at, Ordering::SeqCst);
                crate::commands::approve::run::run(crate::commands::approve::run::RunArgs {
                    id: Some(entry.approval_nonce.clone()),
                    profile: Some(fixture.name().into()),
                    yes: false,
                    open_by_operator: false,
                })
                .await;
                let consent = durable_record(&context, &handle)
                    .unwrap()
                    .consent
                    .expect("approve recovery records canonical consent for every kind");
                assert_eq!(consent.consent_at_ms, consent_at);
                // Published recovery keeps the original sink from the
                // verified handoff; compatibility recovery records it as
                // recovered.
                let enforced =
                    stellar_agent_network::policy_state::approvals::consent_evidence_enforced(
                        intent.approved_kind(),
                    );
                assert_eq!(consent.delivery.is_some(), enforced, "kind {kind}");
                assert_eq!(
                    consent.payload.unwrap().row_provenance,
                    Some(if enforced {
                        RowProvenance::Written
                    } else {
                        RowProvenance::Recovered
                    }),
                    "kind {kind}"
                );
                assert_eq!(
                    consent_rows(&context),
                    1,
                    "approve recovery adds no consent row"
                );
            }
            for at in [
                entry.expires_at_unix_ms,
                entry.expires_at_unix_ms + 1,
                consent_at + 119_999,
            ] {
                time.store(at, Ordering::SeqCst);
                let witness = confirm_staged(&fixture, &context, &summary, &handle)
                    .await
                    .expect("recover after waiting end before execution end");
                assert_eq!(
                    (
                        witness.created_at_ms(),
                        witness.expires_at_ms(),
                        witness.consent_at_ms(),
                        witness.execution_expires_at_ms()
                    ),
                    (
                        entry.created_at_unix_ms,
                        entry.expires_at_unix_ms,
                        consent_at,
                        consent_at + 120_000
                    ),
                    "restart preserves all signed and effective clocks"
                );
            }
            for at in [consent_at - 1, consent_at + 120_000, consent_at + 120_001] {
                time.store(at, Ordering::SeqCst);
                assert_eq!(
                    confirm_staged(&fixture, &context, &summary, &handle)
                        .await
                        .unwrap_err()
                        .code(),
                    "approval.expired",
                    "recovery refuses outside execution interval"
                );
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn approve_list_keeps_a_usable_payment_past_the_waiting_end() {
    use crate::commands::approve::status::tests::{dispatch, dispatch_raw};

    for revoke in [false, true] {
        let (fixture, context, _) = confirmation_fixture(&format!("list-consent-{revoke}"));
        let name = fixture.name();
        let clock = crate::test_rpc::PinnedClock::new(clock_now().unwrap());
        let (intent, summary, handle) = staged(&fixture, &context, 0, MemoFact::None, 0);
        let entry = park_staged(&fixture, &context, &intent, &summary, &handle);
        // Consent halfway through the two-minute request leaves a minute after waiting.
        clock.hand.set(entry.created_at_unix_ms.midpoint(entry.expires_at_unix_ms));
        let _driver = driver::install(driver::fixture_credential());
        let witness = confirm_staged(&fixture, &context, &summary, &handle)
            .await
            .unwrap();
        clock.hand.set(entry.expires_at_unix_ms + 1);
        if revoke {
            let (rc, result) = dispatch(
                name,
                &["approve", "revoke", "--id", &entry.approval_nonce, "--output", "json"],
            )
            .await;
            assert_eq!(rc, 0, "{result}");
            assert_eq!(result["data"]["state"], "revoked");
        } else {
            let (rc, result) = dispatch(name, &["approve", "list", "--output", "json"]).await;
            assert_eq!(rc, 0, "{result}");
            let data = &result["data"];
            assert_eq!(data["expired_count"], 0, "{result}");
            let row = &data["pending"][0];
            assert_eq!(row["approval_nonce"], entry.approval_nonce);
            assert_eq!(row["expired"], false);
            assert_eq!(row["execution_expires_at_ms"], witness.execution_expires_at_ms());
            let (rc, table) = dispatch_raw(name, &["approve", "list", "--output", "table"]).await;
            assert_eq!(rc, 0, "{table}");
            assert!(table.contains("approved  (expires in 59s)"), "{table}");
            clock.hand.set(witness.execution_expires_at_ms());
        }
        let (rc, result) = dispatch(name, &["approve", "list", "--output", "json"]).await;
        assert_eq!(rc, 0, "{result}");
        let data = &result["data"];
        assert_eq!(data["expired_count"], 1, "{result}");
        assert_eq!(data["pending"], serde_json::json!([]));
        assert_eq!(data["resolved"], serde_json::json!([]));
    }
}

/// A crash after a canonical record opens and before its inbox entry's first
/// write leaves the record without an entry. The retry, a minute later,
/// queues a new entry over the decision's whole lifetime, and its consent to
/// the stored intent admits the operation, for each of the four verbs.
#[tokio::test]
#[serial_test::serial]
async fn canonical_retry_after_a_lost_first_entry_admits_its_consent() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    for kind in 0..4 {
        let (fixture, context, _) = confirmation_fixture(&format!("canonical-lost-entry-{kind}"));
        let time = Arc::new(AtomicU64::new(clock_now().unwrap()));
        let read = time.clone();
        let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || Ok(read.load(Ordering::SeqCst))),
        ));
        let (intent, summary, handle) = staged(&fixture, &context, kind, MemoFact::None, 0);
        assert!(inbox(&fixture).is_empty(), "the crash wrote no entry");
        assert!(durable_record(&context, &handle).is_none());
        time.fetch_add(60_000, Ordering::SeqCst);
        let retried_at = time.load(Ordering::SeqCst);
        let _driver = driver::install(driver::fixture_credential());
        let witness = confirm_staged(&fixture, &context, &summary, &handle)
            .await
            .expect("the retry's consent admits the canonical record");
        assert_eq!(witness.kind(), intent.approved_kind());
        let record = durable_record(&context, &handle).unwrap();
        assert_eq!(record.subject, *intent.digest().as_bytes());
        assert_eq!(
            (record.created_at_ms, record.rule_ttl_ms),
            (retried_at, 120_000),
            "the retry's entry keeps the decision's whole lifetime"
        );
        assert!(record.consent.is_some());
        assert_eq!(inbox(&fixture).len(), 1);
    }
}

/// Under integrated delivery, an intent entry that names the operation's
/// nonce, kind and signed clocks but carries another envelope as its
/// challenge refuses with `approval.attestation_invalid` before any
/// ceremony, and no consent commits.
#[tokio::test]
#[serial_test::serial]
async fn integrated_intent_entry_of_another_envelope_refuses() {
    let (fixture, context, _) = confirmation_fixture("canonical-integrated-challenge");
    let (intent, summary, handle) = staged(&fixture, &context, 0, MemoFact::None, 0);
    let parked = park_staged(&fixture, &context, &intent, &summary, &handle);
    let other = intent_envelope(
        &intent,
        context.profile().chain_id.network_passphrase(),
        90,
        100,
        clock_now().unwrap() / 1000 + 600,
    )
    .unwrap();
    let mut swapped = ProtectedWriteSummary::from_envelope(&other, ClassicCliConsumer::Pay, 500, None)
        .unwrap()
        .pending(parked.process_uid.clone(), 120_000)
        .unwrap();
    stellar_agent_network::operation_entry::stage_pending(&mut swapped, Some(&intent), 120_000)
        .unwrap();
    swapped.approval_nonce = parked.approval_nonce.clone();
    swapped.created_at_unix_ms = parked.created_at_unix_ms;
    swapped.expires_at_unix_ms = parked.expires_at_unix_ms;
    {
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store.remove(&parked.approval_nonce).unwrap();
        store
            .insert(swapped.clone(), swapped.created_at_unix_ms)
            .unwrap();
    }
    let _enabled =
        stellar_agent_network::policy_state::approvals::ConsentEvidenceEnforcementGuard::new(
            context.profile_name(),
            intent.approved_kind(),
        );
    let _driver = driver::install(driver::fixture_credential());
    let refused = confirm_staged(&fixture, &context, &summary, &handle)
        .await
        .unwrap_err();
    assert_eq!(
        refused.code(),
        "approval.attestation_invalid",
        "{refused:?}"
    );
    assert!(driver::ceremonies().is_empty(), "no presence");
    assert!(durable_record(&context, &handle).unwrap().consent.is_none());
}

#[tokio::test]
#[serial_test::serial]
async fn canonical_queued_consent_retains_the_exact_reference() {
    let (fixture, context, _) = confirmation_fixture("canonical-queued");
    let (_, summary, handle) = staged(&fixture, &context, 0, MemoFact::None, 0);
    let held = std::rc::Rc::new(std::cell::RefCell::new(None));
    let slot = held.clone();
    let profile = context.profile().clone();
    let name = context.profile_name().to_owned();
    let mut answer = driver::fixture_credential();
    let _driver = driver::install(Box::new(move |ceremony| {
        use stellar_agent_core::audit_log::writer::AuditWriterRegistry;
        AuditWriterRegistry::remove_for_test(&name);
        *slot.borrow_mut() = Some(
            AuditWriterRegistry::get_or_open_keyed(
                "canonical-server",
                &profile.audit_log_path,
                stellar_agent_network::keyring::keyed_audit_access(
                    &profile,
                    &name,
                    stellar_agent_core::audit_log::BindingCheck::Enforce,
                )
                .unwrap(),
            )
            .unwrap(),
        );
        answer(ceremony)
    }));
    confirm_staged(&fixture, &context, &summary, &handle)
        .await
        .unwrap();
    let payload = durable_record(&context, &handle)
        .unwrap()
        .consent
        .unwrap()
        .payload
        .unwrap();
    assert!(
        payload.outbox_row.is_some(),
        "canonical consent keeps queued reference"
    );
    assert_eq!(payload.row_provenance, None);
    let again = confirm_staged(&fixture, &context, &summary, &handle)
        .await
        .unwrap();
    assert_eq!(
        durable_record(&context, &handle)
            .unwrap()
            .consent
            .unwrap()
            .payload
            .unwrap(),
        payload,
        "recovery retains exact queued payload and reference"
    );
    assert_eq!(again.nonce(), inbox(&fixture)[0].approval_nonce);
    assert_eq!(consent_rows(&context), 0);
}

#[tokio::test]
#[serial_test::serial]
async fn canonical_consent_summary_and_completion() {
    // The renderer supports the full XDR memo range.
    let (fixture, context, _) = confirmation_fixture("canonical-wide-memo");
    let (wide, _, _) = staged(&fixture, &context, 0, MemoFact::Id(u64::MAX), 0);
    let mut rendered = Vec::new();
    crate::common::intent_summary::write(&wide, None, &mut rendered).unwrap();
    assert!(
        String::from_utf8(rendered)
            .unwrap()
            .contains(&format!("Memo: id {}", u64::MAX)),
        "full unsigned memo renders without narrowing"
    );
    drop(context);
    drop(fixture);
    for kind in 0..4 {
        for (memo_index, (memo, expected_memo)) in [
            (MemoFact::None, "none".to_owned()),
            (MemoFact::Text("café".into()), "text \"café\"".into()),
            (MemoFact::Id(u64::MAX), format!("id {}", u64::MAX)),
            (MemoFact::Hash([1; 32]), format!("hash {}", "01".repeat(32))),
            (
                MemoFact::Return([2; 32]),
                format!("return {}", "02".repeat(32)),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let (mut fixture, context, _) =
                confirmation_fixture(&format!("canonical-cli-{kind}-{memo_index}"));
            // The listed kinds take the integrated route.
            fixture.enforce_listed();
            let limit = if matches!(memo, MemoFact::None) {
                0
            } else {
                i64::MAX
            };
            let (intent, summary, handle) = staged(&fixture, &context, kind, memo, limit);
            clear_shown_summaries();
            let _driver = driver::install(driver::fixture_credential());
            let witness = confirm_staged(&fixture, &context, &summary, &handle)
                .await
                .expect("canonical direct consent succeeds");
            let rendered = shown_summaries().pop().unwrap();
            for expected in [
                format!("Memo: {expected_memo}"),
                "Fee at most: 500 stroops".into(),
                format!("Source: {}", intent.base().source()),
                "Chain: stellar:mainnet".into(),
                "Policy: ".into(),
            ] {
                assert!(
                    rendered.contains(&expected),
                    "canonical summary contains {expected}: {rendered}"
                );
            }
            let expected = match kind {
                0 => "Amount: 0.0000037 UsD (37 stroops)",
                1 => "Starting balance: 0.0000053 XLM (53 stroops)",
                2 if limit == 0 => "Limit: 0 stroops (removes the trustline)",
                2 => "Limit: unlimited",
                _ => "Amount (ledger entry): 0.0000071 UsD (71 stroops)",
            };
            assert!(
                rendered.contains(expected),
                "lasting value summary: {rendered}"
            );
            if kind == 3 {
                assert!(
                    rendered.contains("Claimant (selected source in ledger entry): ")
                        && rendered.contains("Balance ID (ledger entry): B")
                        && rendered.contains("Asset (ledger entry): UsD:")
                );
            }
            for ephemeral in ["Sequence", "Fee: 100", "not known to the wallet"] {
                assert!(
                    !rendered.contains(ephemeral),
                    "canonical summary omits {ephemeral}"
                );
            }
            assert_eq!(witness.subject(), *intent.digest().as_bytes());
            assert_eq!(witness.subject_kind(), SubjectKind::IntentDigest);
            let record = durable_record(&context, &handle).unwrap();
            assert_eq!(
                record.consent.as_ref().unwrap().delivery.is_some(),
                stellar_agent_network::policy_state::approvals::consent_evidence_enforced(
                    intent.approved_kind()
                ),
                "kind {kind}: the listed kind publishes delivery"
            );
            assert_eq!(record.subject, *intent.digest().as_bytes());
            let consent = record.consent.expect("success follows durable consent");
            assert_eq!(
                consent.execution_expires_at_ms,
                consent.consent_at_ms + 120_000
            );
            let payload = consent.payload.unwrap();
            assert_eq!(payload.row_provenance, Some(RowProvenance::Written));
            assert_eq!(inbox(&fixture)[0].attestation_version, 6, "CLI persists V6");
            assert_eq!(
                payload.challenge_subject,
                Some(approval_subject_classic(&summary.envelope))
            );
        }
    }
    for kind in 0..4 {
        let (mut fixture, context, _) = confirmation_fixture(&format!("canonical-approve-{kind}"));
        // The listed kinds take the integrated route.
        fixture.enforce_listed();
        let (intent, summary, handle) = staged(&fixture, &context, kind, MemoFact::Id(17), 0);
        let entry = park_staged(&fixture, &context, &intent, &summary, &handle);
        let _driver = driver::install(driver::fixture_credential());
        crate::common::render::take_rendered_for_test();
        clear_shown_summaries();
        let code = crate::commands::approve::run::run(crate::commands::approve::run::RunArgs {
            id: Some(entry.approval_nonce.clone()),
            profile: Some(fixture.name().into()),
            yes: false,
            open_by_operator: false,
        })
        .await;
        let output = crate::common::render::take_rendered_for_test();
        assert_eq!(code, 0, "approve canonical stored subject: {output:?}");
        let shown = shown_summaries();
        let [rendered, consent_line] = shown.as_slice() else {
            panic!("approve shows the intent, then its consent line: {shown:?}")
        };
        assert_eq!(consent_line.trim_end(), CONSENT_LINE);
        let lasting = match kind {
            0 => "Amount: 0.0000037 UsD (37 stroops)",
            1 => "Starting balance: 0.0000053 XLM (53 stroops)",
            2 => "Limit: 0 stroops (removes the trustline)",
            _ => "Amount (ledger entry): 0.0000071 UsD (71 stroops)",
        };
        for expected in ["Fee at most: 500 stroops", "Memo: id 17", lasting] {
            assert!(
                rendered.contains(expected),
                "approve summary contains {expected}: {rendered}"
            );
        }
        for ephemeral in ["Sequence", "Fee: 100"] {
            assert!(
                !rendered.contains(ephemeral),
                "approve summary omits {ephemeral}: {rendered}"
            );
        }
        let consent = durable_record(&context, &handle).unwrap().consent;
        assert!(consent.is_some(), "approve success follows durable consent");
        assert_eq!(
            consent.unwrap().delivery.is_some(),
            stellar_agent_network::policy_state::approvals::consent_evidence_enforced(
                intent.approved_kind()
            ),
            "kind {kind}: the listed kind publishes delivery"
        );
        assert_eq!(inbox(&fixture)[0].attestation_version, 6);
    }
    // The entry of another operation presented under this operation's
    // durable link proves nothing for it.
    let (fixture, context, _) = confirmation_fixture("canonical-approve-swapped");
    let (intent, summary, handle) = staged(&fixture, &context, 0, MemoFact::None, 0);
    let entry = park_staged(&fixture, &context, &intent, &summary, &handle);
    let (other_intent, other_summary, other_handle) = staged_as(
        &fixture,
        &context,
        0,
        MemoFact::None,
        0,
        "canonical-other",
        41,
    );
    let other = park_staged(
        &fixture,
        &context,
        &other_intent,
        &other_summary,
        &other_handle,
    );
    {
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store.remove(&entry.approval_nonce).unwrap();
        let mut swapped = other.clone();
        swapped.approval_nonce = entry.approval_nonce.clone();
        store
            .insert(swapped.clone(), swapped.created_at_unix_ms)
            .unwrap();
    }
    let _driver = driver::install(driver::fixture_credential());
    crate::common::render::take_rendered_for_test();
    let code = crate::commands::approve::run::run(crate::commands::approve::run::RunArgs {
        id: Some(entry.approval_nonce.clone()),
        profile: Some(fixture.name().into()),
        yes: false,
        open_by_operator: false,
    })
    .await;
    let output = crate::common::render::take_rendered_for_test();
    assert_eq!(code, 1, "{output:?}");
    assert_eq!(
        output.last().unwrap()["error"]["code"],
        "approval.wrong_kind",
        "a swapped durable link refuses"
    );
    assert!(driver::ceremonies().is_empty(), "no presence for a swap");
    assert!(durable_record(&context, &handle).unwrap().consent.is_none());
}

/// `approve --id` starts no ceremony when the summary of a canonical intent or
/// the consent line after it cannot be shown.
#[tokio::test]
#[serial_test::serial]
async fn an_unshown_intent_summary_starts_no_ceremony() {
    let (fixture, context, _) = confirmation_fixture("unshown-intent");
    let (intent, summary, handle) = staged(&fixture, &context, 0, MemoFact::None, 0);
    let entry = park_staged(&fixture, &context, &intent, &summary, &handle);
    for shown in [0, 1] {
        crate::commands::approve::run::tests::assert_unshown_summary_refuses(
            &fixture, &entry, shown,
        )
        .await;
    }
}

#[tokio::test]
#[serial_test::serial]
async fn canonical_consent_commit_preserves_provenance_and_order() {
    {
        let (fixture, context, _) = confirmation_fixture("canonical-row-gap");
        let (_, summary, handle) = staged(&fixture, &context, 0, MemoFact::None, 0);
        let _driver = driver::install(driver::fixture_credential());
        stellar_agent_core::approval::attest::consent_test_seam::on_written(
            &fixture.store_path(),
            || panic!("test crash after consent row"),
        );
        assert!(
            until_crash(confirm_staged(&fixture, &context, &summary, &handle))
                .await
                .is_err()
        );
        stellar_agent_core::audit_log::writer::AuditWriterRegistry::remove_for_test(
            context.profile_name(),
        );
        let before = inbox(&fixture).remove(0);
        assert!(before.attestation_blob_b64.is_none());
        assert!(durable_record(&context, &handle).unwrap().consent.is_none());
        let witness = confirm_staged(&fixture, &context, &summary, &handle)
            .await
            .unwrap();
        assert_eq!(
            witness.nonce(),
            before.approval_nonce,
            "row-only restart keeps nonce"
        );
        assert_eq!(
            consent_rows(&context),
            2,
            "row-only crash needs a second consent row"
        );
        assert_eq!(driver::ceremonies().len(), 2);
        assert!(durable_record(&context, &handle).unwrap().consent.is_some());
    }
    use stellar_agent_core::policy::state_lock::{lock_requests, window_lock_path};
    use stellar_agent_network::policy_state::store::commit_faults::{
        COMMIT_FAULT_AFTER_COUNTER, COMMIT_FAULT_AFTER_PREPARED, arm_accounting_fault,
        observe_commit,
    };
    for fault in [COMMIT_FAULT_AFTER_PREPARED, COMMIT_FAULT_AFTER_COUNTER] {
        let (fixture, context, _) = confirmation_fixture(&format!("canonical-restart-{fault}"));
        let (_, summary, handle) = staged(&fixture, &context, 0, MemoFact::None, 0);
        let _driver = driver::install(driver::fixture_credential());
        let path = fixture.store_path();
        let lock = window_lock_path(
            PersistedWindowStore::for_profile(fixture.name()).path(),
            &fixture.profile().policy_window_state_key_id,
        );
        let held = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = held.clone();
        let locks = lock_requests::observe(move |requested| {
            if requested == lock && PendingApprovalStore::open(path.clone()).is_err() {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let mut commits = 0;
        let observed = observe_commit(move |point| {
            if point == fault {
                commits += 1;
                if commits == 2 {
                    std::mem::forget(arm_accounting_fault(point));
                }
            }
        });
        let result = confirm_staged(&fixture, &context, &summary, &handle).await;
        assert!(result.is_err(), "failed consent commit exposes no witness");
        drop(observed);
        let entry = inbox(&fixture).remove(0);
        let receipt = entry
            .mainnet_presence
            .clone()
            .expect("attestation survives commit fault");
        let witness = confirm_staged(&fixture, &context, &summary, &handle)
            .await
            .unwrap();
        let record = durable_record(&context, &handle).unwrap();
        let consent = record.consent.unwrap();
        assert_eq!(witness.created_at_ms(), entry.created_at_unix_ms);
        assert_eq!(witness.expires_at_ms(), entry.expires_at_unix_ms);
        assert_eq!(
            witness.consent_at_ms(),
            receipt.verified_at_unix_ms(),
            "restart never retimes receipt"
        );
        assert_eq!(consent_rows(&context), 1, "recovery writes no consent row");
        assert_eq!(
            driver::ceremonies().len(),
            1,
            "recovery needs no second presence"
        );
        let expected = if fault == COMMIT_FAULT_AFTER_PREPARED {
            RowProvenance::Recovered
        } else {
            RowProvenance::Written
        };
        assert_eq!(consent.payload.unwrap().row_provenance, Some(expected));
        let bytes =
            std::fs::read(PersistedWindowStore::for_profile(fixture.name()).path()).unwrap();
        confirm_staged(&fixture, &context, &summary, &handle)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(PersistedWindowStore::for_profile(fixture.name()).path()).unwrap(),
            bytes,
            "repeat is byte-identical"
        );
        drop(locks);
        assert_eq!(
            held.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no window lock while inbox is held"
        );
    }
}

/// `approve revoke` after the waiting expiry of an attested, uncommitted
/// canonical approval writes `Revoked` and appends its audit row; the next
/// run of the command refuses `approval.revoked` and commits no consent.
#[tokio::test]
#[serial_test::serial]
async fn revoke_after_waiting_expiry_stops_the_recovered_consent() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    let (fixture, context, _) = confirmation_fixture("late-revoke");
    let _unenforced =
        stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(
            fixture.name(),
        );
    let time = Arc::new(AtomicU64::new(clock_now().unwrap()));
    let read = time.clone();
    let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
        stellar_agent_core::timefmt::MockClock::new(move || Ok(read.load(Ordering::SeqCst))),
    ));
    let (intent, summary, handle) = staged(&fixture, &context, 0, MemoFact::None, 0);
    let entry = park_staged(&fixture, &context, &intent, &summary, &handle);
    // The operator consents one minute into the two-minute waiting window.
    time.fetch_add(60_000, Ordering::SeqCst);
    let policy = fixture.current_policy();
    let presence = fixture.intent_presence(&entry, &policy, &intent);
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    let OperatorRowSink::Writer(writer) =
        acquire_operator_row_sink(fixture.profile(), fixture.name(), WriterHold::Process).unwrap()
    else {
        panic!("fixture writer")
    };
    // The inbox attestation persists; the durable consent commit does not
    // run, as after a crash between the two durable writes.
    stellar_agent_core::approval::attest_and_persist(
        &mut store,
        &entry,
        &stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY,
        &fixture.binding(),
        stellar_agent_core::approval::Surface::Cli,
        ConsentAudit::Writer(&mut writer.lock().unwrap()),
        stellar_agent_core::approval::ConsentAuthorization::Presence {
            presence,
            policy: &policy,
        },
        |_, _| unreachable!(),
    )
    .unwrap();
    drop(store);
    drop(writer);
    assert!(durable_record(&context, &handle).unwrap().consent.is_none());

    // The waiting window ends, and the owner revokes the approval.
    let revoked_at = entry.expires_at_unix_ms + 1;
    time.store(revoked_at, Ordering::SeqCst);
    crate::common::render::take_rendered_for_test();
    let code =
        crate::commands::approve::revoke::run(&crate::commands::approve::revoke::RevokeArgs {
            id: entry.approval_nonce.clone(),
            profile: Some(fixture.name().into()),
            output: stellar_agent_core::envelope::OutputFormat::Json,
        });
    let output = crate::common::render::take_rendered_for_test();
    assert_eq!(code, 0, "the revocation reports success: {output:?}");
    let view = &output.last().unwrap()["data"];
    assert_eq!(view["state"], "revoked", "{output:?}");
    assert_eq!(view["revoked_at_ms"], revoked_at, "{output:?}");
    let record = durable_record(&context, &handle).unwrap();
    assert_eq!(
        record.state,
        stellar_agent_network::policy_state::approvals::ApprovalState::Revoked,
        "the revocation writes the record"
    );
    let audit = std::fs::read_to_string(fixture.audit_path()).unwrap();
    let row: serde_json::Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
    assert_eq!(row["kind"], "approval_revoked");

    // The next run of the same command refuses, and no consent commits.
    let refused = confirm_staged(&fixture, &context, &summary, &handle).await;
    assert_eq!(
        refused.as_ref().map(drop).unwrap_err().code(),
        "approval.revoked",
        "{refused:?}"
    );
    let record = durable_record(&context, &handle).unwrap();
    assert!(
        record.consent.is_none(),
        "no consent commits after the revocation"
    );
    assert_eq!(record.revoked_at_ms, Some(revoked_at));
}

#[test]
#[serial_test::serial]
fn both_cli_starts_respect_shared_producer() {
    use stellar_agent_network::operation_entry::{ApprovalProducer, ProducerWait};
    for integrated in [false, true] {
        let (fixture, context, envelope) = confirmation_fixture("producer-lock");
        let summary =
            ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
        let handle = prepared_operation(&context, "producer-lock", &envelope);
        let entry = summary.pending("1000".into(), 300_000).unwrap();
        let facts = pending_approval_facts(
            &entry,
            &handle,
            summary.kind,
            approval_subject_classic(&envelope),
            300_000,
        );
        drop(open_store(&fixture.store_path()).unwrap());
        let producer =
            ApprovalProducer::acquire(&fixture.store_path(), ProducerWait::Once).unwrap();
        let result = if integrated {
            start_integrated(
                &context,
                &fixture.store_path(),
                &handle,
                entry,
                &facts,
                PolicyDecision::RequireApproval,
            )
            .map(|(start, _)| start)
        } else {
            start_durable(
                &context,
                &fixture.store_path(),
                &handle,
                entry,
                &facts,
                PolicyDecision::RequireApproval,
            )
        };
        assert!(
            matches!(result, Err(error) if error.code() == "approval.writer_locked"),
            "both CLI modes enter the shared guard"
        );
        assert!(inbox(&fixture).is_empty());
        let window = PersistedWindowStore::for_profile(context.profile_name());
        assert!(
            ApprovalStatus::new(&window, context.profile())
                .find_by_operation(handle.id())
                .unwrap()
                .is_none()
        );
        drop(producer);
    }
}

#[test]
#[serial_test::serial]
fn integrated_cli_releases_writer_before_inbox_and_guard_before_return() {
    use stellar_agent_core::approval::store::persist_test_seam::{self, Step};
    use stellar_agent_network::operation_entry::{ApprovalProducer, ProducerWait};
    let (fixture, context, envelope) = confirmation_fixture("producer-order");
    let summary =
        ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
    let handle = prepared_operation(&context, "producer-order", &envelope);
    let entry = summary.pending("1000".into(), 300_000).unwrap();
    let facts = pending_approval_facts(
        &entry,
        &handle,
        summary.kind,
        approval_subject_classic(&envelope),
        300_000,
    );
    let OperatorRowSink::Writer(writer) =
        acquire_operator_row_sink(context.profile(), context.profile_name(), WriterHold::Process).unwrap()
    else {
        panic!("writer");
    };
    let path = fixture.store_path();
    let observed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (seen, inbox_path) = (observed.clone(), path.clone());
    persist_test_seam::on_step(&path, Step::TemporarySynced, move || {
        assert!(
            writer.try_lock().is_ok(),
            "consent can acquire the writer while the producer holds inbox"
        );
        assert!(
            matches!(ApprovalProducer::acquire(&inbox_path, ProducerWait::Once),
            Err(error) if error.code() == "approval.writer_locked"),
            "producer stays held through insertion"
        );
        seen.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    let admitted = start_integrated(
        &context,
        &path,
        &handle,
        entry,
        &facts,
        PolicyDecision::RequireApproval,
    );
    assert!(
        admitted.is_ok(),
        "valid committed facts reach inbox presentation"
    );
    assert!(observed.load(std::sync::atomic::Ordering::SeqCst));
    assert!(
        ApprovalProducer::acquire(&path, ProducerWait::Once).is_ok(),
        "browser may begin after guard release"
    );
}

// Channel handshakes are barriers; timeouts make a broken order fail without stranding a thread.
fn with_consent_inbox<T>(
    path: std::path::PathBuf,
    check: impl FnOnce() + Send,
    action: impl FnOnce() -> T,
) -> T {
    use std::sync::mpsc::channel;
    let (selected_tx, selected_rx) = channel();
    let (held_tx, held_rx) = channel();
    let (present_tx, present_rx) = channel();
    let (released_tx, released_rx) = channel();
    let timeout = std::time::Duration::from_secs(10);
    PRODUCER_STAGE.with_borrow_mut(|hook| {
        *hook = Some(Box::new(move |stage| {
            if stage == "selected" {
                selected_tx.send(()).unwrap();
                held_rx
                    .recv_timeout(timeout)
                    .expect("consent acquired inbox");
            } else {
                present_tx.send(()).unwrap();
                released_rx
                    .recv_timeout(timeout)
                    .expect("consent made progress");
            }
        }))
    });
    std::thread::scope(|scope| {
        scope.spawn(move || {
            selected_rx
                .recv_timeout(timeout)
                .expect("producer selected");
            let inbox = open_store(&path).unwrap();
            held_tx.send(()).unwrap();
            present_rx
                .recv_timeout(timeout)
                .expect("producer reached presentation");
            check();
            drop(inbox);
            released_tx.send(()).unwrap();
        });
        let result = action();
        PRODUCER_STAGE.with_borrow_mut(|hook| *hook = None);
        result
    })
}

#[test]
#[serial_test::serial]
fn consent_inbox_holder_can_acquire_writer_before_cli_presentation() {
    let (fixture, context, envelope) = confirmation_fixture("producer-opposing-order");
    let handle = prepared_operation(&context, "opposing-order", &envelope);
    let summary =
        ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
    let entry = summary.pending("1000".into(), 300_000).unwrap();
    let facts = pending_approval_facts(
        &entry,
        &handle,
        summary.kind,
        approval_subject_classic(&envelope),
        300_000,
    );
    let OperatorRowSink::Writer(writer) =
        acquire_operator_row_sink(context.profile(), context.profile_name(), WriterHold::Process).unwrap()
    else {
        panic!("writer")
    };
    let result = with_consent_inbox(
        fixture.store_path(),
        move || {
            assert!(
                writer.try_lock().is_ok(),
                "consent holds inbox and can acquire the writer at presentation"
            );
        },
        || {
            start_integrated(
                &context,
                &fixture.store_path(),
                &handle,
                entry,
                &facts,
                PolicyDecision::RequireApproval,
            )
        },
    );
    assert!(result.is_ok());
}

#[test]
#[serial_test::serial]
fn both_cli_starts_reject_changed_signed_winner_clocks() {
    assert_cli_winner_refusal(false);
}

#[test]
#[serial_test::serial]
fn both_cli_starts_preserve_missing_payload_refusal() {
    assert_cli_winner_refusal(true);
}

fn assert_cli_winner_refusal(missing: bool) {
    for integrated in [false, true] {
        let (fixture, context, envelope) =
            confirmation_fixture(&format!("winner-refusal-{missing}-{integrated}"));
        let handle = prepared_operation(&context, "winner-clocks", &envelope);
        let summary =
            ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
        let entry = summary.pending("1000".into(), 300_000).unwrap();
        let facts = pending_approval_facts(
            &entry,
            &handle,
            summary.kind,
            approval_subject_classic(&envelope),
            300_000,
        );
        let run = |entry: &PendingApproval, facts: &PendingApprovalFacts| {
            if integrated {
                start_integrated(
                    &context,
                    &fixture.store_path(),
                    &handle,
                    entry.clone(),
                    facts,
                    PolicyDecision::RequireApproval,
                )
                .map(|(start, _)| start)
            } else {
                start_durable(
                    &context,
                    &fixture.store_path(),
                    &handle,
                    entry.clone(),
                    facts,
                    PolicyDecision::RequireApproval,
                )
            }
        };
        if let Err(error) = run(&entry, &facts) {
            panic!("initial winner {integrated}: {error}");
        }
        if missing {
            open_store(&fixture.store_path())
                .unwrap()
                .remove(&entry.approval_nonce)
                .unwrap();
            let before = std::fs::read(fixture.store_path()).unwrap();
            let candidate = summary.pending("2000".into(), 900_000).unwrap();
            let candidate_facts = pending_approval_facts(
                &candidate,
                &handle,
                summary.kind,
                approval_subject_classic(&envelope),
                900_000,
            );
            let Err(error) = run(&candidate, &candidate_facts) else {
                panic!("a restart cannot reconstruct a missing winner")
            };
            assert_eq!(error.code(), "approval.not_found");
            assert_eq!(
                error.to_string(),
                stellar_agent_core::ApprovalFailure::entry_gone().to_string()
            );
            assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
            continue;
        }
        let mut changed = entry.clone();
        changed.created_at_unix_ms -= 1;
        let mut inbox = open_store(&fixture.store_path()).unwrap();
        inbox.remove(&entry.approval_nonce).unwrap();
        inbox.insert(changed, entry.created_at_unix_ms).unwrap();
        drop(inbox);
        let before = std::fs::read(fixture.store_path()).unwrap();
        let Err(error) = run(&entry, &facts) else {
            panic!("changed signed clocks must refuse")
        };
        assert_eq!(error.code(), "approval.attestation_invalid");
        assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
    }
}

#[test]
#[serial_test::serial]
fn cli_and_mcp_producers_converge_under_one_guard() {
    use std::sync::{Arc, Barrier};
    let (fixture, context, envelope) = confirmation_fixture("producer-cross-surface");
    let handle = prepared_operation(&context, "cross-surface", &envelope);
    let summary =
        ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
    let entry = summary.pending("1000".into(), 300_000).unwrap();
    let facts = pending_approval_facts(
        &entry,
        &handle,
        summary.kind,
        approval_subject_classic(&envelope),
        300_000,
    );
    let server = stellar_agent_mcp::server::WalletServer::new(context.profile().clone()).unwrap();
    let mcp_candidate = summary.pending("2000".into(), 300_000).unwrap();
    assert_ne!(entry.approval_nonce, mcp_candidate.approval_nonce);
    let start = Arc::new(Barrier::new(2));
    std::thread::scope(|scope| {
        let barrier = start.clone();
        let candidate = mcp_candidate.clone();
        let server_ref = &server;
        let handle_ref = &handle;
        let mcp = scope.spawn(move || {
            barrier.wait();
            server_ref.approval_producer_for_test(handle_ref, ApprovedKind::Payment, &candidate)
        });
        start.wait();
        let cli = start_integrated(
            &context,
            &fixture.store_path(),
            &handle,
            entry.clone(),
            &facts,
            PolicyDecision::RequireApproval,
        );
        if let Err(error) = cli {
            assert_eq!(error.code(), "approval.writer_locked");
        }
        if let Err(error) = mcp.join().unwrap() {
            assert!(error.contains("approval.writer_locked"), "{error}");
        }
    });
    let retained = server
        .approval_producer_for_test(&handle, ApprovedKind::Payment, &entry)
        .unwrap();
    assert!(
        retained.approval_nonce == entry.approval_nonce
            || retained.approval_nonce == mcp_candidate.approval_nonce
    );
    let (selected, _) = start_integrated(
        &context,
        &fixture.store_path(),
        &handle,
        entry.clone(),
        &facts,
        PolicyDecision::RequireApproval,
    )
    .unwrap();
    let DurableStart::Ceremony(selected) = selected else {
        panic!("ceremony")
    };
    assert_eq!(selected.approval_nonce, retained.approval_nonce);
    let inbox = open_store(&fixture.store_path()).unwrap();
    assert_eq!(inbox.snapshot(entry.created_at_unix_ms).len(), 1);
    let rows = std::fs::read_to_string(&context.profile().audit_log_path).unwrap();
    assert_eq!(rows.lines().filter(|line| {
        let row: stellar_agent_core::audit_log::AuditEntry = serde_json::from_str(line).unwrap();
        matches!(row.event_kind, stellar_agent_core::audit_log::EventKind::OperationTransition { step, .. } if step == "awaiting_approval")
    }).count(), 1, "one approval opening edge across both surfaces");
}

#[test]
#[serial_test::serial]
fn ordinary_cli_conflicting_open_reuses_committed_winner() {
    let (fixture, context, envelope) = confirmation_fixture("cli-open-conflict");
    let handle = prepared_operation(&context, "cli-conflict", &envelope);
    let summary =
        ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
    let winner = summary.pending("1000".into(), 300_000).unwrap();
    let mut candidate = summary.pending("2000".into(), 300_000).unwrap();
    candidate.attestation_blob_b64 = Some("retained-loser".into());
    let facts = |entry| {
        pending_approval_facts(
            entry,
            &handle,
            summary.kind,
            approval_subject_classic(&envelope),
            300_000,
        )
    };
    let win_facts = facts(&winner);
    let candidate_facts = facts(&candidate);
    let profile = context.profile().clone();
    let operation = handle.id();
    let path = fixture.store_path();
    let target = path.clone();
    let win_entry = winner.clone();
    PRODUCER_STAGE.with_borrow_mut(|hook| {
        *hook = Some(Box::new(move |stage| {
            assert_eq!(stage, "parked");
            open_store(&target)
                .unwrap()
                .insert(win_entry.clone(), win_entry.created_at_unix_ms)
                .unwrap();
            let window = PersistedWindowStore::for_profile("cli-open-conflict");
            ApprovalRecorder::new(&window, &profile, &mut NoRows, "competing")
                .open_pending(operation, &win_facts, PolicyDecision::RequireApproval)
                .unwrap();
        }));
    });
    let result = start_durable(
        &context,
        &path,
        &handle,
        candidate.clone(),
        &candidate_facts,
        PolicyDecision::RequireApproval,
    );
    PRODUCER_STAGE.with_borrow_mut(|hook| *hook = None);
    let Ok(DurableStart::Ceremony(selected)) = result else {
        panic!("ordinary CLI must return the authenticated competing winner")
    };
    assert_eq!(selected.approval_nonce, winner.approval_nonce);
    let inbox = open_store(&path).unwrap();
    assert_eq!(
        serde_json::to_value(inbox.get(&candidate.approval_nonce)).unwrap(),
        serde_json::to_value(Some(candidate)).unwrap()
    );
}

#[test]
#[serial_test::serial]
fn both_cli_fresh_winners_validate_the_persisted_payload() {
    for integrated in [false, true] {
        let (fixture, context, envelope) =
            confirmation_fixture(&format!("fresh-winner-{integrated}"));
        let handle = prepared_operation(&context, "fresh-winner", &envelope);
        let summary =
            ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
        let mut entry = summary.pending("1000".into(), 300_000).unwrap();
        let facts = pending_approval_facts(
            &entry,
            &handle,
            summary.kind,
            approval_subject_classic(&envelope),
            300_000,
        );
        let path = fixture.store_path();
        entry.created_at_unix_ms -= 1;
        let result = if integrated {
            start_integrated(
                &context,
                &path,
                &handle,
                entry,
                &facts,
                PolicyDecision::RequireApproval,
            )
            .map(|(start, _)| start)
        } else {
            start_durable(
                &context,
                &path,
                &handle,
                entry,
                &facts,
                PolicyDecision::RequireApproval,
            )
        };
        let Err(error) = result else {
            panic!("a fresh winner must validate stored signed facts")
        };
        assert_eq!(error.code(), "approval.attestation_invalid");
    }
}

#[test]
#[serial_test::serial]
fn cli_outbox_refuses_revoked_before_reacquisition() {
    assert_outbox_refuses_before_reacquisition(false);
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn cli_outbox_refuses_expired_before_reacquisition() {
    assert_outbox_refuses_before_reacquisition(true);
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn integrated_admission_preserves_expiry_without_payload() {
    let (fixture, context, envelope) = confirmation_fixture("expired-admission");
    let handle = prepared_operation(&context, "expired", &envelope);
    let summary =
        ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
    let entry = summary.pending("1000".into(), 300_000).unwrap();
    let facts = pending_approval_facts(&entry, &handle, summary.kind, approval_subject_classic(&envelope), 300_000);
    let window = PersistedWindowStore::for_profile(context.profile_name());
    ApprovalRecorder::new(&window, context.profile(), &mut NoRows, "expired")
        .open_pending(handle.id(), &facts, PolicyDecision::RequireApproval).unwrap();
    let mut candidate = entry.clone();
    candidate.approval_nonce = "unpersisted-candidate".into();
    let candidate_facts = pending_approval_facts(&candidate, &handle, summary.kind, approval_subject_classic(&envelope), 300_000);
    let _clock = stellar_agent_network::clock::set_now_ms_for_test(entry.expires_at_unix_ms);
    let result = start_integrated(&context, &fixture.store_path(), &handle, candidate, &candidate_facts, PolicyDecision::RequireApproval);
    let Err(error) = result else { panic!("expired admission refuses") };
    assert_eq!(error.code(), "approval.expired");
    assert!(inbox(&fixture).is_empty());
}

fn assert_outbox_refuses_before_reacquisition(expired: bool) {
    let (fixture, context, envelope) = confirmation_fixture("producer-outbox");
    let handle = prepared_operation(&context, "outbox", &envelope);
    let summary =
        ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
    let entry = summary.pending("1000".into(), 300_000).unwrap();
    let facts = pending_approval_facts(
        &entry,
        &handle,
        summary.kind,
        approval_subject_classic(&envelope),
        300_000,
    );
    let access = stellar_agent_network::keyring::keyed_audit_access(
        context.profile(),
        context.profile_name(),
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    )
    .unwrap();
    let mut holder = stellar_agent_core::audit_log::AuditWriter::open(
        context.profile().audit_log_path.clone(),
        Some(access),
    )
    .unwrap();
    let window = PersistedWindowStore::for_profile(context.profile_name());
    let record = ApprovalRecorder::new(&window, context.profile(), &mut holder, "outbox")
        .open_pending(handle.id(), &facts, PolicyDecision::RequireApproval)
        .unwrap()
        .record;
    open_store(&fixture.store_path())
        .unwrap()
        .insert(entry.clone(), entry.created_at_unix_ms)
        .unwrap();
    assert!(matches!(
        acquire_operator_row_sink(context.profile(), context.profile_name(), WriterHold::Process).unwrap(),
        OperatorRowSink::Outbox(_)
    ));
    if !expired {
        ApprovalRecorder::new(&window, context.profile(), &mut holder, "revoke")
            .revoke(record.id)
            .unwrap();
    }
    let _clock = expired.then(|| {
        stellar_agent_network::clock::set_now_ms_for_test(entry.expires_at_unix_ms)
    });
    let before = std::fs::read(fixture.store_path()).unwrap();
    let Err(error) = start_integrated(
        &context,
        &fixture.store_path(),
        &handle,
        entry,
        &facts,
        PolicyDecision::RequireApproval,
    ) else {
        panic!("the outbox retry must refuse")
    };
    assert_eq!(
        error.code(),
        if expired { "approval.expired" } else { "approval.revoked" }
    );
    assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
}

#[test]
#[serial_test::serial]
fn both_cli_starts_preserve_recovery_bound_work() {
    use stellar_agent_core::approval::store::PaymentRecoveryContext;
    for integrated in [false, true] {
        let (fixture, context, envelope) =
            confirmation_fixture(&format!("producer-bound-{integrated}"));
        let summary =
            ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
        let handle = prepared_operation(&context, "producer-bound", &envelope);
        let bound = summary.pending("1000".into(), 300_000).unwrap();
        let orphan = summary.pending("1000".into(), 300_000).unwrap();
        let policy = fixture.current_policy();
        let mut pending = open_store(&fixture.store_path()).unwrap();
        pending
            .bind_payment(
                PaymentRecoveryContext {
                    profile: context.profile_name(),
                    chain: context.profile().chain_id,
                    requirements: context.profile().protection_requirements(),
                    policy: &policy,
                    operation: Some((*handle.id().as_bytes(), bound.expires_at_unix_ms + 1000)),
                },
                bound.clone(),
                bound.created_at_unix_ms,
            )
            .unwrap();
        pending
            .insert(orphan.clone(), orphan.created_at_unix_ms)
            .unwrap();
        drop(pending);
        let entry = summary.pending("1000".into(), 300_000).unwrap();
        let facts = pending_approval_facts(
            &entry,
            &handle,
            summary.kind,
            approval_subject_classic(&envelope),
            300_000,
        );
        if integrated {
            start_integrated(
                &context,
                &fixture.store_path(),
                &handle,
                entry,
                &facts,
                PolicyDecision::RequireApproval,
            )
            .unwrap();
        } else {
            start_durable(
                &context,
                &fixture.store_path(),
                &handle,
                entry,
                &facts,
                PolicyDecision::RequireApproval,
            )
            .unwrap();
        }
        let pending = open_store(&fixture.store_path()).unwrap();
        assert!(pending.get(&orphan.approval_nonce).is_none());
        assert!(pending.has_recovery_binding(&bound.approval_nonce));
        assert_eq!(
            serde_json::to_value(pending.get(&bound.approval_nonce)).unwrap(),
            serde_json::to_value(Some(bound)).unwrap()
        );
    }
}

#[test]
#[serial_test::serial]
fn cli_insertion_failures_release_store_and_preserve_atomic_image() {
    use stellar_agent_core::approval::store::persist_test_seam::{self, PersistCall};
    for integrated in [false, true] {
        for (call, written) in [
            (PersistCall::Rename, false),
            (PersistCall::OpenParentDir, true),
        ] {
            let (fixture, context, envelope) =
                confirmation_fixture(&format!("insert-failure-{integrated}-{written}"));
            let summary =
                ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None)
                    .unwrap();
            let handle = prepared_operation(&context, "insert-failure", &envelope);
            let entry = summary.pending("1000".into(), 300_000).unwrap();
            let facts = pending_approval_facts(
                &entry,
                &handle,
                summary.kind,
                approval_subject_classic(&envelope),
                300_000,
            );
            let path = fixture.store_path();
            persist_test_seam::fail_call(&path, call, std::io::ErrorKind::NotFound);
            persist_test_seam::fail_reopen_parent(&path, std::io::ErrorKind::NotFound);
            let result = if integrated {
                start_integrated(
                    &context,
                    &path,
                    &handle,
                    entry.clone(),
                    &facts,
                    PolicyDecision::RequireApproval,
                )
                .map(|(start, _)| start)
            } else {
                start_durable(
                    &context,
                    &path,
                    &handle,
                    entry.clone(),
                    &facts,
                    PolicyDecision::RequireApproval,
                )
            };
            assert!(result.is_err(), "insertion failure cannot return success");
            let reopened = open_store(&path);
            assert!(reopened.is_ok(), "failed insertion releases the inbox lock");
            let store = reopened.unwrap();
            assert_eq!(
                store.get(&entry.approval_nonce).is_some(),
                written,
                "reopen reads the surviving image after the failed store was dropped"
            );
            let window = PersistedWindowStore::for_profile(context.profile_name());
            assert_eq!(
                ApprovalStatus::new(&window, context.profile())
                    .find_by_operation(handle.id())
                    .unwrap()
                    .is_some(),
                integrated,
                "published record/reservation precedes insertion; ordinary opening follows insertion"
            );
        }
    }
}

#[test]
#[serial_test::serial]
fn both_cli_starts_fail_before_selection_when_inbox_unreadable() {
    for integrated in [false, true] {
        let (fixture, context, envelope) =
            confirmation_fixture(&format!("unreadable-start-{integrated}"));
        let summary =
            ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
        let handle = prepared_operation(&context, "unreadable-start", &envelope);
        let entry = summary.pending("1000".into(), 300_000).unwrap();
        let facts = pending_approval_facts(
            &entry,
            &handle,
            summary.kind,
            approval_subject_classic(&envelope),
            300_000,
        );
        let path = fixture.store_path();
        drop(open_store(&path).unwrap());
        std::fs::write(&path, "invalid inbox document").unwrap();
        let result = if integrated {
            start_integrated(
                &context,
                &path,
                &handle,
                entry,
                &facts,
                PolicyDecision::RequireApproval,
            )
            .map(|(start, _)| start)
        } else {
            start_durable(
                &context,
                &path,
                &handle,
                entry,
                &facts,
                PolicyDecision::RequireApproval,
            )
        };
        assert!(result.is_err());
        assert!(
            !path.with_extension("producer.lock").exists(),
            "directory establishment must succeed before guard creation or selection"
        );
        let window = PersistedWindowStore::for_profile(context.profile_name());
        assert!(
            ApprovalStatus::new(&window, context.profile())
                .find_by_operation(handle.id())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "invalid inbox document"
        );
    }
}

#[tokio::test]
#[serial_test::serial]
async fn integrated_cli_returns_the_committed_reservation() {
    let (mut fixture, context, _) = confirmation_fixture("committed-reservation");
    fixture.enforce_listed();
    let (intent, summary, handle) = staged(&fixture, &context, 0, MemoFact::None, 0);
    let mut entry = summary.pending("1000".into(), 120_000).unwrap();
    stellar_agent_network::operation_entry::stage_pending(&mut entry, Some(&intent), 120_000)
        .unwrap();
    let facts = pending_approval_facts(&entry, &handle, intent.approved_kind(), [0; 32], 120_000);
    let (_, reservation) = start_integrated(
        &context,
        &fixture.store_path(),
        &handle,
        entry,
        &facts,
        PolicyDecision::RequireApproval,
    )
    .unwrap();
    let record = durable_record(&context, &handle).unwrap();
    let expected = consent_outbox(context.profile(), context.profile_name())
        .unwrap()
        .reserve_evidence(
            record.id,
            EvidenceReservation::deadline(record.waiting_expires_at_ms, record.rule_ttl_ms)
                .unwrap(),
            clock_now().unwrap(),
        )
        .unwrap();
    assert_eq!(
        reservation, expected,
        "admission returns the committed record's exact reservation"
    );
    let _driver = driver::install(driver::fixture_credential());
    let result = confirm_staged(&fixture, &context, &summary, &handle).await;
    assert!(
        result.is_ok(),
        "the returned reservation permits publication of this record's verified consent"
    );
}
#[test]
#[serial_test::serial]
fn orphan_cleanup_clock_failure_releases_store() {
    use stellar_agent_network::operation_entry::{ApprovalProducer, ProducerWait};
    let (fixture, context, envelope) = confirmation_fixture("cleanup-clock");
    let summary =
        ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
    let handle = prepared_operation(&context, "cleanup-clock", &envelope);
    let entry = summary.pending("1000".into(), 300_000).unwrap();
    let facts = pending_approval_facts(
        &entry,
        &handle,
        summary.kind,
        approval_subject_classic(&envelope),
        300_000,
    );
    let mut store = open_store(&fixture.store_path()).unwrap();
    store
        .insert(entry.clone(), entry.created_at_unix_ms)
        .unwrap();
    drop(store);
    let before = std::fs::read(fixture.store_path()).unwrap();
    let producer = ApprovalProducer::acquire(&fixture.store_path(), ProducerWait::Once).unwrap();
    let store = open_store(&fixture.store_path()).unwrap();
    let clock = stellar_agent_core::timefmt::test_clock::install(std::sync::Arc::new(
        stellar_agent_core::timefmt::MockClock::new(|| {
            Err(
                stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                    detail: "cleanup clock unavailable".into(),
                    source: None,
                },
            )
        }),
    ));
    let window = PersistedWindowStore::for_profile(context.profile_name());
    let result = remove_orphans(
        &producer,
        store,
        &ApprovalStatus::new(&window, context.profile()),
        &handle,
        &facts,
        &context,
        None,
    );
    assert!(
        result.is_err(),
        "clock failure refuses cleanup before any removal"
    );
    assert_eq!(
        result.as_ref().err().unwrap().code(),
        "approval.clock_error"
    );
    assert!(
        result
            .err()
            .unwrap()
            .to_string()
            .contains("cleanup clock unavailable")
    );
    assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
    drop(clock);
    assert!(
        open_store(&fixture.store_path()).is_ok(),
        "clock failure releases the owned inbox"
    );
}

#[test]
#[serial_test::serial]
fn orphan_cleanup_without_retained_envelope_preserves_store() {
    use stellar_agent_network::operation_entry::{ApprovalProducer, ProducerWait};
    use stellar_agent_network::policy_state::{IntentSlot, OpenOutcome, OpenRequest};
    let (fixture, context, _) = confirmation_fixture("cleanup-prebuild");
    let (intent, summary, _) = staged(&fixture, &context, 0, MemoFact::None, 0);
    let window = PersistedWindowStore::for_profile(context.profile_name());
    let OpenOutcome::New(handle) =
        OperationRecorder::new(&window, context.profile(), &mut NoRows, "prebuild")
            .open(&OpenRequest {
                business_id: Some(BusinessId::parse("prebuild-cleanup").unwrap()),
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                intent: IntentSlot::Canonical {
                    intent_digest: *intent.digest().as_bytes(),
                    intent: serde_json::to_value(&intent).unwrap(),
                },
                envelope_xdr: None,
                prepared_decision: Some(
                    serde_json::to_value(PolicyDecision::RequireApproval).unwrap(),
                ),
                rule_ttl_ms: Some(300_000),
            })
            .unwrap()
    else {
        panic!("new prebuild operation")
    };
    let mut entry = summary.pending("1000".into(), 300_000).unwrap();
    stellar_agent_network::operation_entry::stage_pending(&mut entry, Some(&intent), 300_000)
        .unwrap();
    let facts = pending_approval_facts(&entry, &handle, intent.approved_kind(), [0; 32], 300_000);
    let mut store = open_store(&fixture.store_path()).unwrap();
    store
        .insert(entry.clone(), entry.created_at_unix_ms)
        .unwrap();
    drop(store);
    let before = std::fs::read(fixture.store_path()).unwrap();
    let producer = ApprovalProducer::acquire(&fixture.store_path(), ProducerWait::Once).unwrap();
    let result = remove_orphans(
        &producer,
        open_store(&fixture.store_path()).unwrap(),
        &ApprovalStatus::new(&window, context.profile()),
        &handle,
        &facts,
        &context,
        None,
    );
    assert!(
        result.is_ok(),
        "a prebuild handle cannot select envelope orphans"
    );
    assert!(result.unwrap().get(&entry.approval_nonce).is_some());
    assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
}

#[test]
#[serial_test::serial]
fn orphan_cleanup_uses_the_current_chain_for_contextual_payments() {
    use stellar_agent_network::operation_entry::{ApprovalProducer, ProducerWait};
    let (fixture, context, _) = confirmation_fixture("cleanup-contextual");
    let entry = stellar_agent_core::approval::fixtures::sac_payment_pending(
        stellar_agent_core::profile::caip2::Caip2::Mainnet,
        stellar_agent_core::approval::IntentAsset::Native,
    );
    let stellar_agent_core::approval::ApprovalKind::PaymentSimulated {
        envelope_xdr_b64, ..
    } = &entry.kind
    else {
        panic!("payment fixture")
    };
    let handle = prepared_operation(&context, "cleanup-contextual", envelope_xdr_b64);
    let facts = pending_approval_facts(
        &entry,
        &handle,
        ApprovedKind::Payment,
        approval_subject_classic(envelope_xdr_b64),
        300_000,
    );
    let mut store = open_store(&fixture.store_path()).unwrap();
    store
        .insert(entry.clone(), entry.created_at_unix_ms)
        .unwrap();
    drop(store);
    let producer = ApprovalProducer::acquire(&fixture.store_path(), ProducerWait::Once).unwrap();
    let window = PersistedWindowStore::for_profile(context.profile_name());
    let store = remove_orphans(
        &producer,
        open_store(&fixture.store_path()).unwrap(),
        &ApprovalStatus::new(&window, context.profile()),
        &handle,
        &facts,
        &context,
        None,
    )
    .unwrap();
    assert!(
        store.get(&entry.approval_nonce).is_none(),
        "current-chain contextual payment is a disposable matching orphan"
    );
}

#[test]
#[serial_test::serial]
fn failed_open_cleanup_preserves_protected_work_and_scope() {
    use stellar_agent_core::approval::store::{
        PaymentRecoveryContext,
        persist_test_seam::{self, Step},
    };
    use stellar_agent_network::policy_state::store::commit_faults::{
        COMMIT_FAULT_AFTER_PREPARED, arm_accounting_fault, observe_commit,
    };
    for case in [
        "disposable",
        "bound",
        "attested",
        "referenced",
        "write-error",
    ] {
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("failed-open-cleanup");
        let (fixture, context, envelope) = confirmation_fixture("failed-open-cleanup");
        let handle = prepared_operation(&context, "failed-open", &envelope);
        let summary =
            ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Pay, 500, None).unwrap();
        let make = || summary.pending("1000".into(), 300_000).unwrap();
        let orphan = make();
        let bystander = make();
        let mut entry = make();
        if case == "attested" {
            entry.attestation_blob_b64 = Some("retained-attestation".into());
        }
        let facts = pending_approval_facts(
            &entry,
            &handle,
            summary.kind,
            approval_subject_classic(&envelope),
            300_000,
        );
        if case == "referenced" {
            let other = prepared_operation(&context, "reference-owner", &envelope);
            let window = PersistedWindowStore::for_profile(context.profile_name());
            ApprovalRecorder::new(&window, context.profile(), &mut NoRows, "reference")
                .open_pending(other.id(), &facts, PolicyDecision::RequireApproval)
                .unwrap();
        }
        pending_store(&fixture)
            .insert(orphan.clone(), orphan.created_at_unix_ms)
            .unwrap();
        let path = fixture.store_path();
        let cleanup_attempted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let attempted = cleanup_attempted.clone();
        let profile = context.profile().clone();
        let policy = fixture.current_policy();
        let operation = *handle.id().as_bytes();
        let candidate = entry.clone();
        let late = bystander.clone();
        let observed = observe_commit(move |point| {
            if point != COMMIT_FAULT_AFTER_PREPARED {
                return;
            }
            let now = candidate.created_at_unix_ms;
            let mut inbox = PendingApprovalStore::open(path.clone()).unwrap();
            inbox.insert(late.clone(), now).unwrap();
            if case == "bound" {
                inbox.remove(&candidate.approval_nonce).unwrap();
                inbox
                    .bind_payment(
                        PaymentRecoveryContext {
                            profile: "failed-open-cleanup",
                            chain: profile.chain_id,
                            requirements: profile.protection_requirements(),
                            policy: &policy,
                            operation: Some((operation, now + 301_000)),
                        },
                        candidate.clone(),
                        now,
                    )
                    .unwrap();
            }
            drop(inbox);
            if case == "write-error" {
                let attempted = attempted.clone();
                persist_test_seam::on_step(&path, Step::TemporarySynced, move || {
                    attempted.store(true, std::sync::atomic::Ordering::SeqCst);
                });
                persist_test_seam::fail_call(
                    &path,
                    persist_test_seam::PersistCall::Rename,
                    std::io::ErrorKind::NotFound,
                );
            }
        });
        let armed = arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED);
        let result = crate::common::protected_confirm::start_durable(
            &context,
            &fixture.store_path(),
            &handle,
            entry.clone(),
            &facts,
            PolicyDecision::RequireApproval,
        );
        drop(armed);
        drop(observed);
        let Err(error) = result else {
            panic!("the open must fail: {case}");
        };
        if case != "referenced" {
            assert_eq!(error.code(), "submission.record_unavailable", "{case}");
            assert!(
                error
                    .to_string()
                    .ends_with("policy window-state store I/O error: Interrupted"),
                "cleanup keeps the original open error: {case}: {error}"
            );
        }
        if case == "write-error" {
            assert!(cleanup_attempted.load(std::sync::atomic::Ordering::SeqCst));
        }
        let inbox = pending_store(&fixture);
        assert!(
            inbox.get(&orphan.approval_nonce).is_none(),
            "pre-insert orphan: {case}"
        );
        if case != "referenced" {
            assert!(
                inbox.get(&bystander.approval_nonce).is_some(),
                "late bystander survives: {case}"
            );
        }
        assert_eq!(
            inbox.get(&entry.approval_nonce).is_some(),
            case != "disposable",
            "failed-open cleanup removes only the disposable candidate: {case}"
        );
        assert_eq!(
            inbox.has_recovery_binding(&entry.approval_nonce),
            case == "bound"
        );
    }
}

#[test]
#[serial_test::serial]
fn cleanup_forwards_trustline_kind() {
    let (fixture, context, envelope) = confirmation_fixture("cleanup-kind");
    let envelope = trustline_envelope(&envelope, *b"USD\0", b"");
    let handle = prepared_operation(&context, "cleanup-kind", &envelope);
    let summary =
        ProtectedWriteSummary::from_envelope(&envelope, ClassicCliConsumer::Trustline, 500, None).unwrap();
    let orphan = summary.pending("1000".into(), 300_000).unwrap();
    let facts = pending_approval_facts(
        &orphan,
        &handle,
        summary.kind,
        approval_subject_classic(&envelope),
        300_000,
    );
    let mut inbox = pending_store(&fixture);
    inbox
        .insert(orphan.clone(), orphan.created_at_unix_ms)
        .unwrap();
    drop(inbox);
    let producer =
        stellar_agent_network::operation_entry::approval_producer_lock(&fixture.store_path())
            .unwrap();
    let window = PersistedWindowStore::for_profile(context.profile_name());
    let inbox = crate::common::protected_confirm::remove_orphans(
        &producer,
        pending_store(&fixture),
        &ApprovalStatus::new(&window, context.profile()),
        &handle,
        &facts,
        &context,
        None,
    )
    .unwrap();
    assert!(
        inbox.get(&orphan.approval_nonce).is_none(),
        "the CLI forwards the caller's trustline kind"
    );
}

#[test]
#[serial_test::serial]
fn cli_outbox_live_winner_reaches_presentation_after_consent_progress() {
    let (fixture, context, envelope) = confirmation_fixture("producer-live-outbox");
    let handle = prepared_operation(&context, "live-outbox", &envelope);
    let summary = ProtectedWriteSummary::from_envelope(
        &envelope, ClassicCliConsumer::Pay, 500,
        None,
    ).unwrap();
    let winner = summary.pending("1000".into(), 300_000).unwrap();
    let candidate = summary.pending("1000".into(), 300_000).unwrap();
    let facts = pending_approval_facts(
        &winner, &handle, summary.kind, approval_subject_classic(&envelope), 300_000,
    );
    let candidate_facts = pending_approval_facts(
        &candidate, &handle, summary.kind, approval_subject_classic(&envelope), 300_000,
    );
    let access = stellar_agent_network::keyring::keyed_audit_access(
        context.profile(), context.profile_name(),
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    ).unwrap();
    let mut holder = stellar_agent_core::audit_log::AuditWriter::open(
        context.profile().audit_log_path.clone(), Some(access),
    ).unwrap();
    holder.initialize_consent_evidence().unwrap();
    let window = PersistedWindowStore::for_profile(context.profile_name());
    let record = ApprovalRecorder::new(&window, context.profile(), &mut holder, "live-outbox")
        .open_pending(handle.id(), &facts, PolicyDecision::RequireApproval)
        .unwrap().record;
    open_store(&fixture.store_path()).unwrap()
        .insert(winner.clone(), winner.created_at_unix_ms).unwrap();
    let OperatorRowSink::Outbox(outbox) =
        acquire_operator_row_sink(context.profile(), context.profile_name(), WriterHold::Process).unwrap()
    else { panic!("the held writer selects the outbox") };
    let before = std::fs::read(fixture.store_path()).unwrap();
    let result = with_consent_inbox(
        fixture.store_path(),
        || {
            assert!(outbox.evidence().unwrap().unwrap().holds_record(&record.id));
            assert!(stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
                window.path(), &context.profile().policy_window_state_key_id,
            ).is_ok(), "consent can acquire the window lock before presentation");
        },
        || start_integrated(
            &context, &fixture.store_path(), &handle, candidate, &candidate_facts,
            PolicyDecision::RequireApproval,
        ),
    ).unwrap();
    let DurableStart::Ceremony(selected) = result.0 else { panic!("live winner ceremony") };
    assert_eq!(selected.approval_nonce, winner.approval_nonce);
    assert_eq!(selected.created_at_unix_ms, winner.created_at_unix_ms);
    assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
}

#[tokio::test]
#[serial_test::serial]
async fn a_resigned_policy_explains_a_waiting_approval_on_both_surfaces() {
    use crate::commands::approve::{run, status::tests::surfaces};
    use serde_json::json;
    use std::sync::Arc;
    use stellar_agent_mcp::server::WalletServer;

    for kind in 0..4 {
        let name = &format!("canonical-status-{kind}");
        let (mut fixture, context, _) = confirmation_fixture(name);
        let (intent, summary, handle) = staged(&fixture, &context, kind, MemoFact::None, 0);
        let entry = park_staged(&fixture, &context, &intent, &summary, &handle);
        fixture.sign_policy(&[&stellar_agent_test_support::webauthn::fixture_authenticator()]);
        let mut server = WalletServer::new(fixture.profile().clone()).unwrap();
        server.set_policy_engine_for_test(Arc::new(stellar_agent_core::policy::NoopPolicyEngine));
        let (rc, pending) = surfaces(name, &server, &entry.approval_nonce).await;
        assert_eq!(rc, 0, "{pending}");
        assert_eq!(pending["data"]["state"], "pending");
        assert_eq!(
            pending["data"]["verification"],
            json!({"supported":true,"valid":false,"reason":"policy_resigned"})
        );
        let rc = run::run(run::RunArgs {
            id: Some(entry.approval_nonce),
            profile: Some(name.into()),
            yes: false,
            open_by_operator: false,
        })
        .await;
        let output = crate::common::render::take_rendered_for_test()
            .pop()
            .unwrap();
        assert_eq!(rc, 1, "{output}");
        assert_eq!(
            output["error"]["code"], "operation.policy_resigned",
            "{output}"
        );
        assert_eq!(
            output["error"]["message"],
            "the rules were signed again after this action was prepared, so it can no longer be sent; prepare it again with another business_id"
        );
    }
}

#[tokio::test]
#[serial_test::serial]
async fn a_former_signer_blocks_consent_and_invalidates_both_status_surfaces() {
    use crate::commands::approve::status::tests::surfaces;
    use stellar_agent_mcp::server::WalletServer;
    for approved in [false, true] {
        let name = &format!("canonical-former-signer-{approved}");
        let (mut fixture, context, _) = confirmation_fixture(name);
        let (intent, summary, handle) = staged(&fixture, &context, 0, MemoFact::None, 0);
        let entry = park_staged(&fixture, &context, &intent, &summary, &handle);
        if approved {
            let _driver = driver::install(driver::fixture_credential());
            confirm_staged(&fixture, &context, &summary, &handle)
                .await
                .unwrap();
        }
        fixture.set_signer_account([9; 32]);
        let profile = fixture.profile().clone();
        let refusal = stellar_agent_network::operation_entry::consent_intent(
            &PersistedWindowStore::for_profile(name),
            &profile,
            &entry,
            &fixture.current_policy(),
        )
        .unwrap_err();
        use stellar_agent_core::error::{
            ENROLLED_SIGNER_MISMATCH_CODE, ENROLLED_SIGNER_MISMATCH_MESSAGE,
        };
        assert_eq!(refusal.code(), ENROLLED_SIGNER_MISMATCH_CODE);
        let (rc, output) = crate::commands::approve::status::tests::dispatch(
            name,
            &["approve", "--id", &entry.approval_nonce],
        )
        .await;
        assert_eq!(rc, 1, "{output}");
        assert_eq!(
            output["error"]["code"], ENROLLED_SIGNER_MISMATCH_CODE,
            "{output}"
        );
        assert_eq!(
            output["error"]["message"], ENROLLED_SIGNER_MISMATCH_MESSAGE,
            "{output}"
        );

        let mut server = WalletServer::new(profile).unwrap();
        server.set_policy_engine_for_test(std::sync::Arc::new(
            stellar_agent_core::policy::NoopPolicyEngine,
        ));
        let (rc, status) = surfaces(name, &server, &entry.approval_nonce).await;
        assert_eq!(rc, 0, "{status}");
        assert_eq!(
            status["data"]["state"],
            if approved { "attested" } else { "pending" }
        );
        assert_eq!(
            status["data"]["verification"],
            serde_json::json!({
                "supported":true,"valid":false,"reason":"enrolled_signer_mismatch"
            }),
            "{status}"
        );
        if approved {
            fixture.sign_policy(&[&stellar_agent_test_support::webauthn::fixture_authenticator()]);
            let (rc, list) = crate::commands::approve::status::tests::dispatch(
                name,
                &["approve", "list", "--output", "json"],
            )
            .await;
            assert_eq!(rc, 0, "{list}");
            let approved = &list["data"]["resolved"][0];
            assert_eq!(approved["approval_nonce"], entry.approval_nonce, "{list}");
            assert_eq!(approved["invalidated_reason"], "policy_resigned");
        }
    }
}
