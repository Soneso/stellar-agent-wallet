//! Submission through genuine checked Testnet resolution and durable consumption.
#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::*;
use crate::mainnet::resolve::final_tests::{CONSUMER_SIGNER_SEED, ClassicCase, audit, checked};
use crate::mainnet::resolve::resolve_tx_sign;
use crate::submission_record::WalletSubmissionRecorder;
use serde_json::json;
use std::sync::Mutex;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::receipt::ReceiptStore;
use stellar_agent_test_support::SubmissionEchoResponder;
use stellar_agent_test_support::signed_envelope::{SignedTestEnvelope, TESTNET_PASSPHRASE};
use wiremock::{
    Mock,
    matchers::{body_partial_json, method},
};

#[derive(Clone)]
struct ReadPauses {
    delays: [Duration; 3],
    entered: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    release: std::sync::Arc<[tokio::sync::Notify; 3]>,
}
tokio::task_local! { static READ_PAUSES: ReadPauses; }

async fn pause_stage(index: usize) {
    if let Ok(pause) = READ_PAUSES.try_with(Clone::clone) {
        pause
            .entered
            .store(index + 1, std::sync::atomic::Ordering::SeqCst);
        pause.release[index].notified().await;
    }
}

pub(super) async fn pause_read(stage: PreSendStage) {
    match stage {
        PreSendStage::EndpointIdentity => pause_stage(0).await,
        PreSendStage::SignatureBinding => pause_stage(1).await,
        _ => {}
    }
}

tokio::task_local! { static SEND_ANSWERS: std::sync::Arc<tokio::sync::Notify>; }

/// Notifies the test that scoped its call in `SEND_ANSWERS` that the send
/// retry holds the answer to one `sendTransaction`.
///
/// The retry classifies that answer and arms its backoff in the same poll, so
/// a clock the test moves after this notice reaches the armed backoff.
pub(super) fn send_answered() {
    let _ = SEND_ANSWERS.try_with(|answers| answers.notify_one());
}

fn signed_on(envelope: &str, seed: [u8; 32], passphrase: &str) -> String {
    use ed25519_dalek::Signer as _;
    use stellar_xdr::WriteXdr as _;
    let hash =
        stellar_agent_test_support::signed_envelope::transaction_hash_hex(envelope, passphrase);
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut envelope =
        TransactionEnvelope::from_xdr_base64(envelope, stellar_xdr::Limits::none()).unwrap();
    let TransactionEnvelope::Tx(tx) = &mut envelope else {
        panic!("expected Tx")
    };
    tx.signatures = vec![stellar_xdr::DecoratedSignature {
        hint: stellar_xdr::SignatureHint(key.verifying_key().to_bytes()[28..].try_into().unwrap()),
        signature: stellar_xdr::Signature(
            key.sign(&tx_hash_bytes(&hash).unwrap())
                .to_bytes()
                .to_vec()
                .try_into()
                .unwrap(),
        ),
    }]
    .try_into()
    .unwrap();
    envelope.to_xdr_base64(stellar_xdr::Limits::none()).unwrap()
}

async fn case(name: &str, consumer: MainnetConsumer) -> ClassicCase<Testnet> {
    ClassicCase::new(&unique_name(name), Caip2::Testnet, consumer, |f| {
        Ok(checked(f))
    })
    .await
    .unwrap()
}

fn unique_name(prefix: &str) -> String {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    format!(
        "{prefix}-{}",
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

async fn signed<C: CheckedChain>(case: &ClassicCase<C>) -> String {
    signed_on(
        &case.rebuilt.unsigned_envelope_b64,
        CONSUMER_SIGNER_SEED,
        C::CHAIN.network_passphrase(),
    )
}

struct Recorder<'a> {
    inner: WalletSubmissionRecorder<'a>,
    intents: Mutex<Vec<SubmissionIntent>>,
    outcomes: Mutex<Vec<SubmissionOutcome>>,
    tamper: Option<u8>,
    pause_pre_send: bool,
    lease: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

fn recorder<'a, C: CheckedChain>(
    case: &'a ClassicCase<C>,
    auth: &Authorization<C, TransactionUse>,
) -> Recorder<'a> {
    Recorder {
        inner: WalletSubmissionRecorder::new(
            case.f.profile(),
            case.f.name(),
            "stellar_pay",
            Some(C::CHAIN.to_string()),
            stellar_agent_core::audit_log::PolicyDecision::Allow,
            vec![],
            auth.entries().to_vec(),
            ReceiptStore::open_at(&case.f.home().join("receipts"), case.f.name()).unwrap(),
            case.store.clone(),
            Some(audit(&case.f).writer().clone()),
            None,
            "submission",
            case.now,
        ),
        intents: Mutex::new(vec![]),
        outcomes: Mutex::new(vec![]),
        tamper: None,
        pause_pre_send: false,
        lease: None,
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    }
}

#[async_trait::async_trait]
impl SubmissionRecorder for Recorder<'_> {
    async fn pre_send(&self, intent: &SubmissionIntent) -> Result<(), WalletError> {
        self.intents.lock().unwrap().push(intent.clone());
        self.inner.pre_send(intent).await
    }

    async fn pre_send_authorized(
        &self,
        intent: &SubmissionIntent,
        grant: RecorderSubmitGrant,
    ) -> Result<AuthorizationConsumed, WalletError> {
        self.intents.lock().unwrap().push(intent.clone());
        let proof = self.inner.pre_send_authorized(intent, grant).await?;
        pause_stage(2).await;
        if self.pause_pre_send {
            self.entered.notify_one();
            self.release.notified().await;
        }
        if let Some(lease) = &self.lease {
            assert_eq!(lease.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
        if let Some(field) = self.tamper {
            let mut envelope = *proof.envelope_hash();
            let mut content = *proof.content_digest();
            let mut id = *proof.authorization_id().as_bytes();
            match field {
                0 => envelope[0] ^= 1,
                1 => content[0] ^= 1,
                2 => id[0] ^= 1,
                _ => unreachable!(),
            }
            Ok(AuthorizationConsumed::new(
                envelope,
                content,
                crate::mainnet::AuthorizationId::from_bytes(id),
            ))
        } else {
            Ok(proof)
        }
    }

    async fn outcome(&self, intent: &SubmissionIntent, outcome: &SubmissionOutcome) {
        if let Some(lease) = &self.lease {
            assert_eq!(lease.load(std::sync::atomic::Ordering::SeqCst), 0);
            self.entered.notify_one();
            self.release.notified().await;
            assert_eq!(lease.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
        self.outcomes.lock().unwrap().push(outcome.clone());
        self.inner.outcome(intent, outcome).await;
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn submission_anchor_survives_consumption_and_reopen() {
    let c = case("submit-anchor", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let anchor = auth
        .header
        .submission_anchor
        .clone()
        .expect("genuine positive-ledger witness");
    let rec = recorder(&c, &auth);
    answers(&c, "PENDING", "FAILED").await;
    let error = submit(&c, &signed(&c).await, &rec, SubmitGrant::Tx(auth))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "submission.tx_timeout");
    let encoded = serde_json::to_value(&anchor).unwrap();
    assert_eq!(
        encoded["chain_scope"],
        serde_json::to_value(crate::policy_state::ChainScope::for_chain(Caip2::Testnet)).unwrap()
    );
    assert_eq!(encoded["observed_at_ms"], c.now);
    assert_eq!(
        encoded["subject"],
        serde_json::to_value(
            tx_hash_bytes(
                &stellar_agent_test_support::signed_envelope::transaction_hash_hex(
                    &signed(&c).await,
                    TESTNET_PASSPHRASE
                )
            )
            .unwrap()
        )
        .unwrap()
    );
    let reopened = crate::policy_state::PersistedWindowStore::at_path(c.store.path().to_owned());
    let pending = reopened.pending_reservations(c.f.profile()).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].submission_anchor.as_ref(), Some(&anchor));
    assert_eq!(
        rec.intents.lock().unwrap()[0].submission_anchor.as_ref(),
        Some(&anchor)
    );
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn optional_and_zero_ledger_witnesses_do_not_invent_an_anchor() {
    for (optional, zero) in [(true, false), (false, true)] {
        let produced =
            ClassicCase::anchor_control(&unique_name("submit-no-anchor"), optional, zero, |f| {
                Ok(checked(f))
            })
            .await;
        if zero {
            assert!(matches!(
                produced,
                Err(WalletError::Network(NetworkError::WitnessUnavailable {
                    reason: stellar_agent_core::error::WitnessUnavailableReason::InvalidAnswer { .. }
                }))
            ));
            continue;
        }
        let c = produced.unwrap();
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        assert!(
            auth.header.submission_anchor.is_none(),
            "optional={optional}, zero={zero}"
        );
        let rec = recorder(&c, &auth);
        answers(&c, "PENDING", "SUCCESS").await;
        submit(&c, &signed(&c).await, &rec, SubmitGrant::Tx(auth))
            .await
            .unwrap();
        assert!(rec.intents.lock().unwrap()[0].submission_anchor.is_none());
        let reopened =
            crate::policy_state::PersistedWindowStore::at_path(c.store.path().to_owned());
        assert!(
            reopened.pending_reservations(c.f.profile()).unwrap()[0]
                .submission_anchor
                .is_none()
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn mismatching_produced_witness_is_refused_before_submission() {
    use stellar_xdr::WriteXdr as _;
    let c = case("submit-wrong-witness", MainnetConsumer::CliPay).await;
    let mut envelope = TransactionEnvelope::from_xdr_base64(
        &c.rebuilt.unsigned_envelope_b64,
        stellar_xdr::Limits::none(),
    )
    .unwrap();
    let TransactionEnvelope::Tx(tx) = &mut envelope else {
        unreachable!()
    };
    tx.tx.fee += 1;
    let witness = c
        .witness(&envelope.to_xdr_base64(stellar_xdr::Limits::none()).unwrap())
        .await;
    let mut request = c.request(None);
    request.witness = witness.witness();
    let error = resolve_tx_sign(request).await.unwrap_err();
    assert!(matches!(
        error,
        crate::mainnet::MainnetAuthorizationError::Refused(MainnetPrecondition::WitnessSubject)
    ));
    assert!(
        c.store
            .open_authorizations(c.f.profile(), c.now)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
        0
    );
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn restriction_is_held_until_outcome_callback_finishes() {
    for (tamper, cancel, send, poll) in lease_scenarios() {
        let c = ClassicCase::restricted(&unique_name("submit-lease"), |f| Ok(checked(f)))
            .await
            .unwrap();
        lease_case(c, tamper, cancel, send, poll).await;
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn restriction_is_held_during_send_and_poll_pauses() {
    let c = ClassicCase::restricted(&unique_name("submit-rpc-lease"), |f| Ok(checked(f)))
        .await
        .unwrap();
    restricted_rpc_pauses(c).await;
}

async fn restricted_rpc_pauses<C: CheckedChain>(c: ClassicCase<C>)
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    use std::sync::{Arc, atomic::Ordering};
    use stellar_agent_test_support::timing::{ClockHold, drive_call, let_io_run, wait_until};
    use wiremock::Respond as _;
    let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
        &c.rebuilt.unsigned_envelope_b64,
        "stellar_pay_commit",
    )
    .unwrap();
    let (restriction, drops) = crate::mainnet::resolve::accounting_tests::Evidence::counted_payment(
        &c.context,
        &args,
        c.now + 120_000,
    );
    let mut request = c.request(None);
    request.restriction = Some(restriction);
    let auth = resolve_tx_sign(request).await.unwrap();
    let mut rec = recorder(&c, &auth);
    rec.lease = Some(drops.clone());
    answers(&c, "PENDING", "SUCCESS").await;
    let sent = Arc::new(tokio::sync::Notify::new());
    let observed = sent.clone();
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method":"sendTransaction"})))
        .respond_with(move |request: &wiremock::Request| {
            observed.notify_one();
            SubmissionEchoResponder::new(
                json!({"hash":"", "status":"PENDING", "latestLedger":100, "latestLedgerCloseTime":"1700000000"}),
                C::CHAIN.network_passphrase(),
            ).respond(request).set_delay(Duration::from_secs(5))
        })
        .with_priority(1)
        .mount(&c._primary)
        .await;
    let envelope = signed(&c).await;
    tokio::time::pause();
    let _hold = ClockHold::new();
    confirmation_trace::reset();
    let poll_release = confirmation_trace::hold_answers();
    let result = drive_call(
        submit_authorized_transaction_and_wait(
            &c.client,
            None,
            &envelope,
            Duration::from_secs(60),
            C::CHAIN.network_passphrase(),
            None,
            &rec,
            c.consumer,
            SubmitGrant::Tx(auth),
        ),
        |_| async {
            sent.notified().await;
            let_io_run(Duration::from_millis(100)).await;
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            assert_eq!(rec.intents.lock().unwrap().len(), 1);
            assert!(rec.outcomes.lock().unwrap().is_empty());
            tokio::time::advance(Duration::from_secs(5)).await;
            wait_until("held confirmation", || {
                confirmation_trace::snapshot().answer_held
            })
            .await;
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            assert!(rec.outcomes.lock().unwrap().is_empty());
            poll_release.release();
            rec.entered.notified().await;
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            rec.release.notify_one();
        },
    )
    .await;
    assert!(
        result.is_ok(),
        "restricted submission after RPC pauses: {result:?}"
    );
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(matches!(
        rec.outcomes.lock().unwrap().as_slice(),
        [SubmissionOutcome::Success { .. }]
    ));
    assert_eq!(
        c.store.pending_reservations(c.f.profile()).unwrap().len(),
        1
    );
    assert_eq!(
        ReceiptStore::open_at(&c.f.home().join("receipts"), c.f.name())
            .unwrap()
            .all()
            .unwrap()
            .len(),
        1
    );
    tokio::time::resume();
}

fn lease_scenarios() -> [(Option<u8>, bool, &'static str, &'static str); 10] {
    [
        (None, false, "PENDING", "SUCCESS"),
        (Some(0), false, "PENDING", "SUCCESS"),
        (Some(1), false, "PENDING", "SUCCESS"),
        (Some(2), false, "PENDING", "SUCCESS"),
        (None, false, "ERROR", "SUCCESS"),
        (None, false, "PENDING", "FAILED"),
        (None, true, "PENDING", "SUCCESS"),
        (None, false, "BAD_HASH", "SUCCESS"),
        (None, false, "TIMEOUT", "SUCCESS"),
        (None, false, "RETRY", "SUCCESS"),
    ]
}

#[cfg(feature = "mainnet-write")]
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn mainnet_restriction_is_held_until_outcome_callback_finishes() {
    for (tamper, cancel, send, poll) in lease_scenarios() {
        let c = ClassicCase::restricted(&unique_name("submit-mainnet-lease"), |f| {
            crate::NetworkContext::mainnet_write(
                f.profile(),
                &stellar_agent_core::profile::ResolvedProfileName::from_flag(f.name()),
                &f.home().join("profiles"),
                crate::MainnetEndpointFlags::default(),
            )
        })
        .await
        .unwrap();
        lease_case(c, tamper, cancel, send, poll).await;
    }
    let c = ClassicCase::restricted(&unique_name("submit-mainnet-rpc-lease"), |f| {
        crate::NetworkContext::mainnet_write(
            f.profile(),
            &stellar_agent_core::profile::ResolvedProfileName::from_flag(f.name()),
            &f.home().join("profiles"),
            crate::MainnetEndpointFlags::default(),
        )
    })
    .await
    .unwrap();
    restricted_rpc_pauses(c).await;
}

async fn lease_case<C: CheckedChain>(
    c: ClassicCase<C>,
    tamper: Option<u8>,
    cancel: bool,
    send: &str,
    poll: &str,
) where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    use std::sync::atomic::Ordering;
    let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
        &c.rebuilt.unsigned_envelope_b64,
        "stellar_pay_commit",
    )
    .unwrap();
    let (restriction, drops) = crate::mainnet::resolve::accounting_tests::Evidence::counted_payment(
        &c.context,
        &args,
        c.now + 120_000,
    );
    let mut request = c.request(None);
    request.restriction = Some(restriction);
    let auth = resolve_tx_sign(request).await.unwrap();
    let mut rec = recorder(&c, &auth);
    rec.lease = Some(drops.clone());
    rec.tamper = tamper;
    answers_observing(&c, send, poll, Some(drops.clone())).await;
    let envelope = signed(&c).await;
    let mut future = Box::pin(submit(&c, &envelope, &rec, SubmitGrant::Tx(auth)));
    tokio::select! {
        () = rec.entered.notified() => {},
        result = &mut future => panic!("returned before callback pause: {result:?}"),
    }
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    if cancel {
        drop(future);
    } else {
        rec.release.notify_one();
        let result = future.await;
        assert_eq!(
            result.is_ok(),
            tamper.is_none() && matches!(send, "PENDING" | "RETRY") && poll == "SUCCESS"
        );
    }
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(
        c.store.pending_reservations(c.f.profile()).unwrap().len(),
        1
    );
    assert_eq!(
        ReceiptStore::open_at(&c.f.home().join("receipts"), c.f.name())
            .unwrap()
            .all()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn restriction_survives_presend_pause_expiry_and_cancellation() {
    use std::sync::atomic::Ordering;
    for cancel in [false, true] {
        let c = ClassicCase::restricted(&unique_name("submit-presend-lease"), |f| Ok(checked(f)))
            .await
            .unwrap();
        let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &c.rebuilt.unsigned_envelope_b64,
            "stellar_pay_commit",
        )
        .unwrap();
        let (restriction, drops) =
            crate::mainnet::resolve::accounting_tests::Evidence::counted_payment(
                &c.context,
                &args,
                c.now + 120_000,
            );
        let mut request = c.request(None);
        request.restriction = Some(restriction);
        let auth = resolve_tx_sign(request).await.unwrap();
        let mut rec = recorder(&c, &auth);
        rec.lease = Some(drops.clone());
        rec.pause_pre_send = true;
        let envelope = signed(&c).await;
        let mut future = Box::pin(submit(&c, &envelope, &rec, SubmitGrant::Tx(auth)));
        tokio::select! { () = rec.entered.notified() => {}, result = &mut future => panic!("pre-send not paused: {result:?}") }
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert_eq!(
            stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
            0
        );
        if cancel {
            drop(future);
        } else {
            tokio::time::pause();
            let hold = stellar_agent_test_support::timing::ClockHold::new();
            tokio::time::advance(Duration::from_secs(300)).await;
            rec.release.notify_one();
            tokio::select! { () = rec.entered.notified() => {}, result = &mut future => panic!("outcome not paused: {result:?}") }
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            rec.release.notify_one();
            assert_eq!(
                future.await.unwrap_err().code(),
                "network.mainnet_authorization_refused"
            );
            assert!(matches!(
                rec.outcomes.lock().unwrap().as_slice(),
                [SubmissionOutcome::NotSent { .. }]
            ));
            drop(hold);
            tokio::time::resume();
        }
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(
            c.store.pending_reservations(c.f.profile()).unwrap().len(),
            usize::from(cancel)
        );
        assert_eq!(
            stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
            0
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn restricted_retry_expiry_keeps_bytes_and_durable_obligations() {
    use std::sync::{Arc, atomic::Ordering};
    use stellar_agent_test_support::timing::{ClockHold, drive_call};
    use wiremock::Respond as _;
    let c = ClassicCase::restricted(&unique_name("submit-retry-expiry"), |f| Ok(checked(f)))
        .await
        .unwrap();
    let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
        &c.rebuilt.unsigned_envelope_b64,
        "stellar_pay_commit",
    )
    .unwrap();
    let (restriction, drops) = crate::mainnet::resolve::accounting_tests::Evidence::counted_payment(
        &c.context,
        &args,
        c.now + 120_000,
    );
    let mut request = c.request(None);
    request.restriction = Some(restriction);
    let auth = resolve_tx_sign(request).await.unwrap();
    let mut rec = recorder(&c, &auth);
    rec.lease = Some(drops.clone());
    let sent = Arc::new(tokio::sync::Notify::new());
    let observed = sent.clone();
    let lease = drops.clone();
    Mock::given(method("POST")).and(body_partial_json(json!({"method":"sendTransaction"})))
        .respond_with(move |request: &wiremock::Request| {
            assert_eq!(lease.load(Ordering::SeqCst), 0);
            observed.notify_one();
            SubmissionEchoResponder::new(json!({"hash":"", "status":"TRY_AGAIN_LATER", "latestLedger":100, "latestLedgerCloseTime":"1700000000"}), TESTNET_PASSPHRASE).respond(request)
        }).with_priority(1).mount(&c._primary).await;
    let envelope = signed(&c).await;
    let answered = Arc::new(tokio::sync::Notify::new());
    tokio::time::pause();
    let _hold = ClockHold::new();
    let error = drive_call(
        SEND_ANSWERS.scope(
            answered.clone(),
            submit_authorized_transaction_and_wait(
                &c.client,
                None,
                &envelope,
                Duration::from_secs(500),
                TESTNET_PASSPHRASE,
                None,
                &rec,
                c.consumer,
                SubmitGrant::Tx(auth),
            ),
        ),
        |_| async {
            sent.notified().await;
            // The clock moves only once the retry holds the answer and its
            // backoff waits on the clock.
            answered.notified().await;
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            tokio::time::advance(Duration::from_secs(300)).await;
            rec.entered.notified().await;
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            rec.release.notify_one();
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), "submission.tx_timeout");
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(rec.intents.lock().unwrap().len(), 1);
    assert!(matches!(
        rec.outcomes.lock().unwrap().as_slice(),
        [SubmissionOutcome::TransportAfterSend { error }]
            if error.contains("before a resend")
    ));
    assert_eq!(
        c.store.pending_reservations(c.f.profile()).unwrap().len(),
        1
    );
    let sends: Vec<serde_json::Value> = c
        ._primary
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .filter(|r: &serde_json::Value| r["method"] == "sendTransaction")
        .collect();
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0]["params"]["transaction"], envelope);
}

#[tokio::test(start_paused = true)]
async fn reads_send_and_poll_keep_distinct_absolute_deadlines() {
    let start = tokio::time::Instant::now();
    let result: Result<_, WalletError> = budgeted_submission(
        None,
        Duration::from_secs(2),
        |budget| async move {
            let first = budget.deadline();
            tokio::time::sleep(Duration::from_secs(5)).await;
            assert_eq!(budget.deadline(), first);
            assert_eq!(first, start + PRE_SEND_BUDGET);
            tokio::time::sleep(Duration::from_secs(40)).await;
            Ok(())
        },
        |(), deadline| async move {
            assert_eq!(
                deadline,
                tokio::time::Instant::now() + Duration::from_secs(2)
            );
            Ok(())
        },
    )
    .await;
    result.unwrap();
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn shared_workflow_reads_and_recording_leave_the_full_send_timeout() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until};
    let c = case("submit-budget-success", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let rec = recorder(&c, &auth);
    answers(&c, "PENDING", "SUCCESS").await;
    let envelope = signed(&c).await;
    tokio::time::pause();
    let _hold = ClockHold::new();
    let start = tokio::time::Instant::now();
    let pause = ReadPauses {
        delays: [
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_secs(40),
        ],
        entered: Default::default(),
        release: Default::default(),
    };
    confirmation_trace::reset();
    READ_PAUSES
        .scope(pause.clone(), async {
            let result = drive_call(
                submit(&c, &envelope, &rec, SubmitGrant::Tx(auth)),
                |_| async {
                    for index in 0..3 {
                        wait_until("workflow stage", || {
                            pause.entered.load(std::sync::atomic::Ordering::SeqCst) == index + 1
                        })
                        .await;
                        tokio::time::advance(pause.delays[index]).await;
                        pause.release[index].notify_one();
                    }
                },
            )
            .await;
            assert!(
                result.is_ok(),
                "reads and recording leave a fresh send budget: {result:?}"
            );
            let result = result.unwrap();
            assert_eq!(
                confirmation_trace::snapshot().armed,
                Some(start + Duration::from_secs(52))
            );
            assert_eq!(
                result.tx_hash,
                stellar_agent_test_support::signed_envelope::transaction_hash_hex(
                    &envelope,
                    TESTNET_PASSPHRASE
                )
            );
            assert_eq!(rec.intents.lock().unwrap().len(), 1);
        })
        .await;
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn shared_workflow_two_reads_exhaust_one_budget() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until};
    let c = case("submit-budget-exhausted", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let rec = recorder(&c, &auth);
    let envelope = signed(&c).await;
    answers(&c, "PENDING", "SUCCESS").await;
    tokio::time::pause();
    let _hold = ClockHold::new();
    let start = tokio::time::Instant::now();
    let pause = ReadPauses {
        delays: [
            Duration::from_secs(20),
            Duration::from_secs(20),
            Duration::ZERO,
        ],
        entered: Default::default(),
        release: Default::default(),
    };
    READ_PAUSES
        .scope(pause.clone(), async {
            let result = drive_call(
                submit(&c, &envelope, &rec, SubmitGrant::Tx(auth)),
                |_| async {
                    wait_until("identity", || {
                        pause.entered.load(std::sync::atomic::Ordering::SeqCst) == 1
                    })
                    .await;
                    tokio::time::advance(Duration::from_secs(20)).await;
                    pause.release[0].notify_one();
                    wait_until("signer set", || {
                        pause.entered.load(std::sync::atomic::Ordering::SeqCst) == 2
                    })
                    .await;
                    tokio::time::advance(Duration::from_secs(10)).await;
                    pause.release[1].notify_one();
                    pause.release[2].notify_one();
                },
            )
            .await;
            assert!(
                result.is_err(),
                "the second read must use the first read's deadline"
            );
            let error = result.unwrap_err();
            assert_eq!(error.code(), "network.pre_send_timeout");
            assert_eq!(tokio::time::Instant::now(), start + PRE_SEND_BUDGET);
            assert!(rec.intents.lock().unwrap().is_empty());
        })
        .await;
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn shared_workflow_send_by_clips_reads_at_equality() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until};
    let c = case("submit-read-sendby", MainnetConsumer::CliPay).await;
    let rec = RouteRecorder::default();
    let envelope = signed(&c).await;
    answers(&c, "PENDING", "SUCCESS").await;
    tokio::time::pause();
    let _hold = ClockHold::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let pause = ReadPauses {
        delays: [Duration::ZERO; 3],
        entered: Default::default(),
        release: Default::default(),
    };
    READ_PAUSES
        .scope(pause.clone(), async {
            let result = drive_call(
                submit_transaction_and_wait_sent_by(
                    &c.client,
                    &envelope,
                    deadline,
                    Duration::from_secs(1),
                    TESTNET_PASSPHRASE,
                    None,
                    Some(&rec),
                    None,
                ),
                |_| async {
                    wait_until("identity pause", || {
                        pause.entered.load(std::sync::atomic::Ordering::SeqCst) == 1
                    })
                    .await;
                    tokio::time::advance(Duration::from_secs(3)).await;
                    pause.release[0].notify_one();
                    pause.release[1].notify_one();
                    pause.release[2].notify_one();
                },
            )
            .await;
            assert!(
                result.is_err(),
                "send-by equality must refuse before reading"
            );
            let error = result.unwrap_err();
            assert!(matches!(
                error,
                SentByError::Elapsed {
                    stage: PreSendStage::EndpointIdentity,
                    sent_tx_hash: None
                }
            ));
            assert!(rec.calls.lock().unwrap().is_empty());
            assert_eq!(
                stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
                0
            );
        })
        .await;
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn authorized_first_send_refuses_at_exact_margin() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call};
    let c = case("submit-send-equality", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let mut rec = recorder(&c, &auth);
    rec.pause_pre_send = true;
    let envelope = signed(&c).await;
    let decoded =
        TransactionEnvelope::from_xdr_base64(&envelope, stellar_xdr::Limits::none()).unwrap();
    let ahead = authorized_send_by_ms(&decoded).unwrap() - c.now;
    tokio::time::pause();
    let _hold = ClockHold::new();
    let error = drive_call(
        submit(&c, &envelope, &rec, SubmitGrant::Tx(auth)),
        |_| async {
            rec.entered.notified().await;
            tokio::time::advance(Duration::from_millis(ahead)).await;
            rec.release.notify_one();
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), "network.mainnet_authorization_refused");
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
        0
    );
    assert!(matches!(
        rec.outcomes.lock().unwrap().as_slice(),
        [SubmissionOutcome::NotSent { .. }]
    ));
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn authorized_zero_timeout_keeps_the_existing_first_attempt() {
    let c = case("submit-zero-timeout", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let rec = recorder(&c, &auth);
    answers(&c, "PENDING", "SUCCESS").await;
    tokio::time::pause();
    let _hold = stellar_agent_test_support::timing::ClockHold::new();
    let error = submit_authorized_transaction_and_wait(
        &c.client,
        None,
        &signed(&c).await,
        Duration::ZERO,
        TESTNET_PASSPHRASE,
        None,
        &rec,
        c.consumer,
        SubmitGrant::Tx(auth),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), "submission.tx_timeout");
    assert_eq!(rec.intents.lock().unwrap().len(), 1);
    assert!(matches!(
        error,
        WalletError::Submission(SubmissionError::TxTimeout { seconds: 0, .. })
    ));
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
        1
    );
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._primary, "getTransaction").await,
        0
    );
    assert_eq!(rec.outcomes.lock().unwrap().len(), 1);
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn shared_workflow_rejects_late_answers_and_deadline_sleeps() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until};
    for (late, transient) in [(false, false), (true, false), (false, true)] {
        let c = case("submit-poll-deadline", MainnetConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let rec = recorder(&c, &auth);
        let envelope = signed(&c).await;
        answers(&c, "PENDING", if late { "SUCCESS" } else { "NOT_FOUND" }).await;
        if transient {
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method":"getTransaction"})))
                .respond_with(wiremock::ResponseTemplate::new(503))
                .with_priority(1)
                .mount(&c._primary)
                .await;
        }
        tokio::time::pause();
        let hold = ClockHold::new();
        confirmation_trace::reset();
        let release = late.then(confirmation_trace::hold_answers);
        let start = tokio::time::Instant::now();
        let error = drive_call(
            submit(&c, &envelope, &rec, SubmitGrant::Tx(auth)),
            |_| async {
                wait_until("poll answer", || {
                    let trace = confirmation_trace::snapshot();
                    if late {
                        trace.answer_held
                    } else {
                        !trace.sleeps.is_empty()
                    }
                })
                .await;
                assert_eq!(
                    confirmation_trace::snapshot().armed,
                    Some(start + Duration::from_secs(2))
                );
                tokio::time::advance(
                    Duration::from_secs(2)
                        + if late {
                            Duration::ZERO
                        } else {
                            Duration::from_millis(1)
                        },
                )
                .await;
                if let Some(release) = release {
                    release.release();
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "submission.tx_timeout");
        assert!(matches!(
            rec.outcomes.lock().unwrap().as_slice(),
            [SubmissionOutcome::Timeout { .. }]
        ));
        assert_eq!(confirmation_trace::snapshot().requests, 1);
        drop(hold);
        tokio::time::resume();
    }
}

#[test]
fn submit_owner_and_capability_boundaries_are_enforced() {
    fn object_safe(_: Option<&dyn SubmissionRecorder>) {}
    object_safe(None);
    let _: fn(SubmitGrant<Mainnet>) -> MainnetSubmitGrant = |grant| grant;
    let _: fn(SubmitGrant<Testnet>) -> RecorderSubmitGrant = Into::into;
    let _: fn(MainnetSubmitGrant) -> RecorderSubmitGrant = Into::into;
}

#[test]
fn workflow_error_adapters_preserve_every_error_channel() {
    let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
    let timeout = Duration::from_secs(3);
    let error = || WalletError::Network(NetworkError::MainnetWriteForbidden);
    assert!(matches!(
        WorkflowError::from(error()).ordinary(),
        SentByError::Failed(WalletError::Network(NetworkError::MainnetWriteForbidden))
    ));
    assert!(matches!(
        WorkflowError::from(SentByError::Elapsed {
            stage: PreSendStage::Send,
            sent_tx_hash: None
        })
        .ordinary(),
        SentByError::Elapsed {
            stage: PreSendStage::Send,
            sent_tx_hash: None
        }
    ));
    assert!(matches!(
        WorkflowError::from(error()).authorized(&client, timeout),
        AuthorizedPathError::Wallet(WalletError::Network(NetworkError::MainnetWriteForbidden))
    ));
    assert!(matches!(
        WorkflowError::from(AuthorizedPathError::Refused(
            MainnetPrecondition::ConsumerMismatch
        ))
        .authorized(&client, timeout),
        AuthorizedPathError::Refused(MainnetPrecondition::ConsumerMismatch)
    ));
    assert!(matches!(
        WorkflowError::from(crate::mainnet::MainnetAuthorizationError::Refused(
            MainnetPrecondition::Expired
        ))
        .authorized(&client, timeout),
        AuthorizedPathError::Refused(MainnetPrecondition::Expired)
    ));
    assert!(matches!(
        WorkflowError::from(AuthorizedPathError::Refused(
            MainnetPrecondition::ConsumerMismatch
        ))
        .ordinary(),
        SentByError::Failed(WalletError::Network(
            NetworkError::MainnetAuthorizationRefused
        ))
    ));
    assert!(matches!(
        WorkflowError::from(SentByError::Elapsed {
            stage: PreSendStage::Send,
            sent_tx_hash: None
        })
        .authorized(&client, timeout),
        AuthorizedPathError::Refused(MainnetPrecondition::DeadlineWithinMargin)
    ));
}

#[cfg(feature = "mainnet-write")]
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn mainnet_compatibility_entry_and_erased_capability_keep_the_same_owner() {
    let c = ClassicCase::new(
        &unique_name("submit-mainnet"),
        Caip2::Mainnet,
        MainnetConsumer::CliPay,
        |f| {
            crate::NetworkContext::mainnet_write(
                f.profile(),
                &stellar_agent_core::profile::ResolvedProfileName::from_flag(f.name()),
                &f.home().join("profiles"),
                crate::MainnetEndpointFlags::default(),
            )
        },
    )
    .await
    .unwrap();
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let rec = recorder(&c, &auth);
    let grant: MainnetSubmitGrant = SubmitGrant::Tx(auth);
    assert!(format!("{grant:?}").starts_with("SubmitGrant::Tx("));
    answers(&c, "PENDING", "SUCCESS").await;
    WORKFLOW_ENTRIES
        .scope(std::cell::Cell::new(0), async {
            let result = submit(&c, &signed(&c).await, &rec, grant).await;
            assert!(result.is_ok(), "valid Mainnet submission: {result:?}");
            let result = result.unwrap();
            assert_eq!(WORKFLOW_ENTRIES.get().get(), 1);
            assert_eq!(result.tx_hash, rec.intents.lock().unwrap()[0].tx_hash);
            assert_eq!(
                rec.intents.lock().unwrap()[0].chain_scope,
                crate::policy_state::ChainScope::for_chain(Caip2::Mainnet)
            );
        })
        .await;
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn authorized_mark_and_window_failures_prevent_send_with_durable_disposition() {
    for mark in [false, true] {
        let c = case("submit-store-refusal", MainnetConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        let rec = recorder(&c, &auth);
        let fail_window = (!mark).then(crate::policy_state::store::fail_store_writes);
        crate::submission_record::TEST_FAIL_MARK_SUBMITTED.set(mark);
        let result = submit(&c, &signed(&c).await, &rec, SubmitGrant::Tx(auth)).await;
        crate::submission_record::TEST_FAIL_MARK_SUBMITTED.set(false);
        drop(fail_window);
        let error = result.unwrap_err();
        assert_eq!(
            error.code(),
            "submission.record_unavailable",
            "mark={mark}: {error}"
        );
        assert_eq!(rec.intents.lock().unwrap().len(), 1);
        assert!(rec.outcomes.lock().unwrap().is_empty());
        assert_eq!(
            stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
            0
        );
        let reopened =
            crate::policy_state::PersistedWindowStore::at_path(c.store.path().to_owned());
        assert_eq!(
            reopened
                .open_authorizations(c.f.profile(), c.now)
                .unwrap()
                .iter()
                .any(|a| a.id == id),
            !mark
        );
        assert!(
            reopened
                .pending_reservations(c.f.profile())
                .unwrap()
                .is_empty()
        );
    }
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn restricted_recorder_refusals_release_the_lease_without_consumption() {
    use std::sync::atomic::Ordering;
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::submission_record::FAIL_PENDING_ROW_APPEND.store(false, Ordering::Release);
        }
    }
    for fault in ["unsupported", "receipt", "anchor", "audit"] {
        let c = if fault == "anchor" {
            ClassicCase::restricted_with_anchor_failure(&unique_name("submit-refusal-lease"), |f| {
                Ok(checked(f))
            })
            .await
            .unwrap()
        } else {
            ClassicCase::restricted(&unique_name("submit-refusal-lease"), |f| Ok(checked(f)))
                .await
                .unwrap()
        };
        let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &c.rebuilt.unsigned_envelope_b64,
            "stellar_pay_commit",
        )
        .unwrap();
        let (restriction, drops) =
            crate::mainnet::resolve::accounting_tests::Evidence::counted_payment(
                &c.context,
                &args,
                c.now + 120_000,
            );
        let mut request = c.request(None);
        request.restriction = Some(restriction);
        let auth = resolve_tx_sign(request).await.unwrap();
        let id = auth.id();
        let rec = recorder(&c, &auth);
        let unsupported = RouteRecorder::default();
        let receipt_path =
            c.f.home()
                .join("receipts")
                .join(format!("{}.json", c.f.name()));
        if fault == "receipt" {
            std::fs::create_dir(&receipt_path).unwrap();
        }
        if fault == "anchor" {
            c.anchor_failure
                .as_ref()
                .unwrap()
                .store(true, Ordering::SeqCst);
        }
        let reset = Reset;
        crate::submission_record::FAIL_PENDING_ROW_APPEND
            .store(fault == "audit", Ordering::Release);
        let error = submit(
            &c,
            &signed(&c).await,
            if fault == "unsupported" {
                &unsupported
            } else {
                &rec
            },
            SubmitGrant::Tx(auth),
        )
        .await
        .unwrap_err();
        drop(reset);
        if let Some(failing) = &c.anchor_failure {
            failing.store(false, Ordering::SeqCst);
        }
        assert_eq!(
            error.code(),
            if fault == "unsupported" {
                "network.mainnet_authorization_refused"
            } else {
                "submission.record_unavailable"
            },
            "{fault}: {error}"
        );
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(rec.outcomes.lock().unwrap().is_empty());
        assert!(unsupported.calls.lock().unwrap().is_empty());
        assert_eq!(
            stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
            0
        );
        assert!(
            c.store
                .open_authorizations(c.f.profile(), c.now)
                .unwrap()
                .iter()
                .any(|a| a.id == id)
        );
        assert!(
            c.store
                .pending_reservations(c.f.profile())
                .unwrap()
                .is_empty()
        );
        if fault == "receipt" {
            std::fs::rename(&receipt_path, receipt_path.with_extension("blocked")).unwrap();
        }
        assert!(
            ReceiptStore::open_at(&c.f.home().join("receipts"), c.f.name())
                .unwrap()
                .all()
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn ordinary_entry_uses_shared_workflow() {
    WORKFLOW_ENTRIES
        .scope(std::cell::Cell::new(0), async {
            let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
            let error = submit_transaction_and_wait(
                &client,
                "~",
                Duration::ZERO,
                TESTNET_PASSPHRASE,
                None,
                None,
            )
            .await
            .unwrap_err();
            assert_eq!(error.code(), "protocol.xdr_codec_failed");
            assert_eq!(WORKFLOW_ENTRIES.get().get(), 1);
        })
        .await;
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn checked_muxed_payments_preserve_destination_provenance() {
    for credit in [false, true] {
        let c =
            ClassicCase::muxed_payment(&unique_name("submit-muxed"), credit, |f| Ok(checked(f)))
                .await
                .unwrap();
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let rec = recorder(&c, &auth);
        let encoded = signed(&c).await;
        let envelope =
            TransactionEnvelope::from_xdr_base64(&encoded, stellar_xdr::Limits::none()).unwrap();
        let TransactionEnvelope::Tx(v1) = &envelope else {
            panic!("classic Tx")
        };
        let stellar_xdr::OperationBody::Payment(payment) = &v1.tx.operations[0].body else {
            panic!("payment")
        };
        let destination = payment.destination.to_string();
        assert!(destination.starts_with('M'));
        let expected = PaymentDestinations::Single(destination);
        answers(&c, "PENDING", "SUCCESS").await;
        let result = submit(&c, &encoded, &rec, SubmitGrant::Tx(auth)).await;
        assert!(result.is_ok(), "muxed payment: {result:?}");
        assert_eq!(rec.intents.lock().unwrap()[0].destinations, expected);
        let receipt = ReceiptStore::open_at(&c.f.home().join("receipts"), c.f.name())
            .unwrap()
            .get(&envelope_hash_hex(&encoded))
            .unwrap()
            .unwrap();
        assert_eq!(receipt.destinations, expected);
        let requests = c._primary.received_requests().await.unwrap();
        let sends: Vec<serde_json::Value> = requests
            .iter()
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .filter(|r: &serde_json::Value| r["method"] == "sendTransaction")
            .collect();
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0]["params"]["transaction"], encoded);
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn clock_refusal_precedes_decode_and_consumption() {
    let c = case("submit-clock", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let id = auth.id();
    let rec = recorder(&c, &auth);
    let before = c._primary.received_requests().await.unwrap().len();
    let reads = crate::clock::test_reads::count();
    let clock = crate::clock::set_clock_error_for_test();
    let error = submit_authorized_transaction_and_wait(
        &c.client,
        None,
        "~",
        Duration::MAX,
        TESTNET_PASSPHRASE,
        None,
        &rec,
        c.consumer,
        SubmitGrant::Tx(auth),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), "wallet.clock_error");
    assert_eq!(crate::clock::test_reads::count(), reads + 1);
    drop(clock);
    assert!(rec.intents.lock().unwrap().is_empty());
    assert_eq!(c._primary.received_requests().await.unwrap().len(), before);
    assert!(
        c.store
            .open_authorizations(c.f.profile(), c.now)
            .unwrap()
            .iter()
            .any(|a| a.id == id)
    );
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn private_authorized_admission_without_recorder_refuses() {
    let c = case("submit-no-recorder", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let id = auth.id();
    let result = submission_workflow(
        &c.client,
        &signed(&c).await,
        None,
        Duration::from_secs(2),
        TESTNET_PASSPHRASE,
        None,
        None,
        None,
        Admission::Authorized {
            grant: Box::new(SubmitGrant::Tx(auth)),
            consumer: c.consumer,
            oracle: None,
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(WorkflowError::Authorized(AuthorizedPathError::Refused(
            MainnetPrecondition::BindingMismatch
        )))
    ));
    assert!(
        c.store
            .open_authorizations(c.f.profile(), c.now)
            .unwrap()
            .iter()
            .any(|a| a.id == id)
    );
    assert!(
        c.store
            .pending_reservations(c.f.profile())
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
        0
    );
}

#[tokio::test]
async fn sent_by_entry_uses_shared_workflow() {
    WORKFLOW_ENTRIES
        .scope(std::cell::Cell::new(0), async {
            let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
            let error = submit_transaction_and_wait_sent_by(
                &client,
                "~",
                tokio::time::Instant::now(),
                Duration::ZERO,
                TESTNET_PASSPHRASE,
                None,
                None,
                None,
            )
            .await
            .unwrap_err();
            assert!(matches!(
                error,
                SentByError::Failed(WalletError::Protocol(ProtocolError::XdrCodecFailed { .. }))
            ));
            assert_eq!(WORKFLOW_ENTRIES.get().get(), 1);
        })
        .await;
}

#[derive(Default)]
struct RouteRecorder {
    calls: Mutex<Vec<&'static str>>,
    outcomes: Mutex<Vec<SubmissionOutcome>>,
}
#[async_trait::async_trait]
impl SubmissionRecorder for RouteRecorder {
    async fn pre_send(&self, _: &SubmissionIntent) -> Result<(), WalletError> {
        self.calls.lock().unwrap().push("ordinary");
        Ok(())
    }
    async fn pre_send_bound(
        &self,
        _: &SubmissionIntent,
        _: &crate::IntentBinding<'_>,
    ) -> Result<(), WalletError> {
        self.calls.lock().unwrap().push("exposed");
        Ok(())
    }
    async fn outcome(&self, _: &SubmissionIntent, outcome: &SubmissionOutcome) {
        self.outcomes.lock().unwrap().push(outcome.clone());
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn ordinary_and_exposed_entries_select_exactly_one_callback() {
    for mode in ["absent", "ordinary", "exposed"] {
        let c = case("submit-callback", MainnetConsumer::CliPay).await;
        let rec = RouteRecorder::default();
        let (plan, _) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
        let exposure = crate::IntentProof::new(None, plan).expose();
        let envelope = signed(&c).await;
        answers(&c, "PENDING", "SUCCESS").await;
        WORKFLOW_ENTRIES
            .scope(std::cell::Cell::new(0), async {
                let result = submit_transaction_and_wait_sent_by(
                    &c.client,
                    &envelope,
                    tokio::time::Instant::now() + Duration::from_secs(60),
                    Duration::from_secs(2),
                    TESTNET_PASSPHRASE,
                    Some(SubmissionSignerKind::Software),
                    (mode != "absent").then_some(&rec as &dyn SubmissionRecorder),
                    (mode == "exposed").then_some(&exposure),
                )
                .await;
                assert!(result.is_ok(), "ordinary {mode} submission: {result:?}");
                let result = result.unwrap();
                assert_eq!(WORKFLOW_ENTRIES.get().get(), 1);
                assert_eq!(result.signer_kind, Some(SubmissionSignerKind::Software));
                assert_eq!(
                    result.tx_hash,
                    stellar_agent_test_support::signed_envelope::transaction_hash_hex(
                        &envelope,
                        TESTNET_PASSPHRASE
                    )
                );
            })
            .await;
        assert_eq!(
            *rec.calls.lock().unwrap(),
            if mode == "absent" { vec![] } else { vec![mode] }
        );
        assert_eq!(
            rec.outcomes.lock().unwrap().len(),
            usize::from(mode != "absent")
        );
        assert_eq!(
            stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
            1
        );
    }
}

#[tokio::test]
async fn missing_exposure_recorder_precedes_mainnet_decode_and_clock() {
    let (plan, _) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
    let exposure = crate::IntentProof::new(None, plan).expose();
    let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
    let error = submit_transaction_and_wait_sent_by(
        &client,
        "~",
        tokio::time::Instant::now(),
        Duration::MAX,
        MAINNET_PASSPHRASE,
        None,
        None,
        Some(&exposure),
    )
    .await
    .unwrap_err();
    let SentByError::Failed(error) = error else {
        panic!("expected missing recorder")
    };
    assert_eq!(
        error.code(),
        crate::signed_intent::unavailable("missing_recorder").code()
    );
    assert_eq!(
        error.to_string(),
        crate::signed_intent::unavailable("missing_recorder").to_string()
    );
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn bound_recorder_forwards_genuine_checked_consumption() {
    let c = case("submit-bound-authorized", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let rec = recorder(&c, &auth);
    let bound = BoundIntentRecorder(&rec);
    answers(&c, "PENDING", "SUCCESS").await;
    let result = submit(&c, &signed(&c).await, &bound, SubmitGrant::Tx(auth)).await;
    assert!(
        result.is_ok(),
        "bound recorder delegates consumption: {result:?}"
    );
    let result = result.unwrap();
    assert_eq!(rec.intents.lock().unwrap().len(), 1);
    assert_eq!(rec.intents.lock().unwrap()[0].tx_hash, result.tx_hash);
    assert!(matches!(
        rec.outcomes.lock().unwrap().as_slice(),
        [SubmissionOutcome::Success { .. }]
    ));
}

async fn answers<C: CheckedChain>(case: &ClassicCase<C>, send: &str, poll: &str) {
    answers_observing(case, send, poll, None).await;
}

async fn answers_observing<C: CheckedChain>(
    case: &ClassicCase<C>,
    send: &str,
    poll: &str,
    lease: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
) {
    use wiremock::Respond as _;
    if send == "RETRY" {
        let lease = lease.clone();
        Mock::given(method("POST")).and(body_partial_json(json!({"method":"sendTransaction"})))
            .respond_with(move |request: &wiremock::Request| {
                if let Some(lease) = &lease { assert_eq!(lease.load(std::sync::atomic::Ordering::SeqCst), 0); }
                SubmissionEchoResponder::new(json!({"hash":"", "status":"TRY_AGAIN_LATER", "latestLedger":100, "latestLedgerCloseTime":"1700000000"}), C::CHAIN.network_passphrase()).respond(request)
            }).up_to_n_times(1).with_priority(1).mount(&case._primary).await;
    }
    let bad_hash = send == "BAD_HASH";
    let timeout = send == "TIMEOUT";
    let send = if matches!(send, "RETRY" | "BAD_HASH" | "TIMEOUT") {
        "PENDING"
    } else {
        send
    };
    for (rpc, result) in [
        (
            "sendTransaction",
            json!({"hash":"", "status":send, "latestLedger":100, "latestLedgerCloseTime":"1700000000", "errorResultXdr":"AAAAAAAAAGT////7AAAAAA=="}),
        ),
        (
            "getTransaction",
            json!({"status":poll, "txHash":"", "ledger":101, "createdAt":(case.now / 1000).to_string(), "resultXdr": if poll == "FAILED" { Some("AAAAAAAAAGT////7AAAAAA==") } else { None }}),
        ),
    ] {
        let lease = lease.clone();
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method":rpc})))
            .respond_with(move |request: &wiremock::Request| {
                if let Some(lease) = &lease { assert_eq!(lease.load(std::sync::atomic::Ordering::SeqCst), 0); }
                if rpc == "sendTransaction" && bad_hash {
                    stellar_agent_test_support::EchoIdResponder::new(json!({"hash":"00".repeat(32), "status":"PENDING", "latestLedger":100, "latestLedgerCloseTime":"1700000000"})).respond(request)
                } else {
                    let response = SubmissionEchoResponder::new(result.clone(), C::CHAIN.network_passphrase()).respond(request);
                    if rpc == "sendTransaction" && timeout { response.set_delay(Duration::from_secs(3)) } else { response }
                }
            })
            .with_priority(2)
            .mount(&case._primary)
            .await;
    }
}

async fn submit<C: CheckedChain>(
    case: &ClassicCase<C>,
    envelope: &str,
    rec: &dyn SubmissionRecorder,
    grant: SubmitGrant<C>,
) -> Result<SubmissionResult, WalletError>
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    submit_authorized_transaction_and_wait(
        &case.client,
        None,
        envelope,
        Duration::from_secs(2),
        C::CHAIN.network_passphrase(),
        Some(SubmissionSignerKind::Software),
        rec,
        case.consumer,
        grant,
    )
    .await
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn checked_submit_uses_actual_chain_for_every_binding() {
    let c = case("submit-binding", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let id = auth.id();
    let rec = recorder(&c, &auth);
    let envelope = signed(&c).await;
    let expected = stellar_agent_test_support::signed_envelope::transaction_hash_hex(
        &envelope,
        TESTNET_PASSPHRASE,
    );
    assert_ne!(
        expected,
        stellar_agent_test_support::signed_envelope::transaction_hash_hex(
            &envelope,
            MAINNET_PASSPHRASE
        )
    );
    answers(&c, "PENDING", "SUCCESS").await;
    let result = submit(&c, &envelope, &rec, SubmitGrant::Tx(auth)).await;
    assert!(
        result.is_ok(),
        "valid checked Testnet submission: {result:?}"
    );
    let result = result.unwrap();
    assert_eq!(result.tx_hash, expected);
    assert_eq!(result.signer_kind, Some(SubmissionSignerKind::Software));
    let intents = rec.intents.lock().unwrap().clone();
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].tx_hash, expected);
    let decoded =
        TransactionEnvelope::from_xdr_base64(&envelope, stellar_xdr::Limits::none()).unwrap();
    let (source, sequence) = replay_identity(&decoded).unwrap();
    assert_eq!(intents[0].envelope_hash, envelope_hash_hex(&envelope));
    assert_eq!(intents[0].source, source);
    assert_eq!(intents[0].sequence, sequence);
    assert_eq!(
        intents[0].max_time,
        crate::idempotent_submit::extract_max_time(&decoded)
    );
    assert_eq!(intents[0].submission_ledger, 100);
    assert!(
        !c.store
            .open_authorizations(c.f.profile(), c.now)
            .unwrap()
            .iter()
            .any(|a| a.id == id)
    );
    assert_eq!(
        intents[0].send_by_ms,
        Some(authorized_send_by_ms(&decoded).unwrap())
    );
    assert_eq!(intents[0].destinations, payment_destinations(&decoded));
    assert_eq!(
        intents[0].chain_scope,
        crate::policy_state::ChainScope::for_chain(Caip2::Testnet)
    );
    assert!(matches!(
        rec.outcomes.lock().unwrap().as_slice(),
        [SubmissionOutcome::Success { .. }]
    ));
    let requests = c._primary.received_requests().await.unwrap();
    let sends: Vec<_> = requests
        .iter()
        .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
        .filter(|r| r["method"] == "sendTransaction")
        .collect();
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0]["params"]["transaction"], envelope);
    for request in &requests {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        if body["method"] == "getTransaction" {
            assert_eq!(body["params"]["hash"], expected);
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn local_refusals_precede_decode_record_and_rpc() {
    local_refusal_cases(None).await;
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn chain_precedes_consumer_and_decode() {
    local_refusal_cases(Some("chain")).await;
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn consumer_precedes_expiry() {
    local_refusal_cases(Some("consumer")).await;
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn expiry_precedes_endpoint() {
    local_refusal_cases(Some("expiry")).await;
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn authority_is_bound_before_decode() {
    local_refusal_cases(Some("authority")).await;
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn client_identity_is_bound_before_decode() {
    local_refusal_cases(Some("client")).await;
}

async fn local_refusal_cases(only: Option<&str>) {
    use MainnetConsumer::*;
    for consumer in [
        CliPay,
        CliCreateAccount,
        CliClaim,
        CliTrustline,
        McpPay,
        McpCreateAccount,
        McpClaim,
        McpTrustline,
    ] {
        for fault in [
            "chain",
            "unknown-chain",
            "consumer",
            "authority",
            "client",
            "expiry",
            "decode",
        ] {
            if only.is_some_and(|only| only != fault) {
                continue;
            }
            let c = case("submit-local", consumer).await;
            let auth = resolve_tx_sign(c.request(None)).await.unwrap();
            let rec = recorder(&c, &auth);
            let count = c._primary.received_requests().await.unwrap().len();
            let foreign = c.context.primary_client().unwrap();
            let other_authority = StellarRpcClient::new("https://other.invalid").unwrap();
            let clock =
                crate::clock::set_now_ms_for_test(if fault == "expiry" || fault == "consumer" {
                    auth.expires_at_ms()
                } else {
                    c.now
                });
            let error = authorized_submission(
                if fault == "authority" {
                    &other_authority
                } else if fault == "client" || fault == "expiry" {
                    &foreign
                } else {
                    &c.client
                },
                None,
                "~",
                Duration::from_secs(1),
                if fault == "chain" {
                    MAINNET_PASSPHRASE
                } else if fault == "unknown-chain" {
                    "unrecognized network"
                } else {
                    TESTNET_PASSPHRASE
                },
                None,
                &rec,
                if fault == "consumer" || fault == "chain" {
                    if consumer == CliPay { McpPay } else { CliPay }
                } else {
                    consumer
                },
                SubmitGrant::Tx(auth),
            )
            .await
            .unwrap_err();
            drop(clock);
            let expected = match fault {
                "chain" => Some(MainnetPrecondition::ChainMismatch),
                "unknown-chain" => Some(MainnetPrecondition::ChainNotMainnet),
                "consumer" => Some(MainnetPrecondition::ConsumerMismatch),
                "authority" => Some(MainnetPrecondition::EndpointAuthority),
                "client" => Some(MainnetPrecondition::EndpointClient),
                "expiry" => Some(MainnetPrecondition::Expired),
                _ => None,
            };
            assert!(
                matches!(
                    (&error, expected),
                    (AuthorizedPathError::Refused(_), Some(_))
                        | (AuthorizedPathError::Wallet(_), None)
                ),
                "admission error channel for {fault}: {error:?}"
            );
            match (error, expected) {
                (AuthorizedPathError::Refused(actual), Some(expected)) => {
                    assert_eq!(actual, expected)
                }
                (AuthorizedPathError::Wallet(error), None) => {
                    assert_eq!(error.code(), "protocol.xdr_codec_failed")
                }
                other => panic!("wrong admission result: {other:?}"),
            }
            assert!(rec.intents.lock().unwrap().is_empty());
            assert!(rec.outcomes.lock().unwrap().is_empty());
            assert_eq!(c._primary.received_requests().await.unwrap().len(), count);
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn network_facts_refuse_before_consumption() {
    use stellar_agent_test_support::{EchoIdResponder, signed_envelope::get_network_result};
    use stellar_xdr::WriteXdr as _;
    for fault in [
        "reported-mainnet",
        "protocol",
        "signature-network",
        "bound-signer",
        "sequence",
        "hint",
        "signature",
        "source",
    ] {
        let c = case("submit-network-fact", MainnetConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        let rec = recorder(&c, &auth);
        let mut unsigned = c.rebuilt.unsigned_envelope_b64.clone();
        if fault == "sequence" || fault == "source" {
            let mut envelope = TransactionEnvelope::from_xdr_base64(
                &unsigned,
                stellar_agent_xdr_limits::untrusted_decode_limits(unsigned.len()),
            )
            .unwrap();
            let TransactionEnvelope::Tx(tx) = &mut envelope else {
                unreachable!()
            };
            if fault == "sequence" {
                tx.tx.seq_num.0 += 1;
            } else {
                tx.tx.source_account = stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256(
                    stellar_agent_test_support::signed_envelope::public_key_for_seed([9; 32]),
                ));
            }
            unsigned = envelope.to_xdr_base64(stellar_xdr::Limits::none()).unwrap();
        }
        let mut encoded = signed_on(
            &unsigned,
            if fault == "bound-signer" {
                [9; 32]
            } else {
                CONSUMER_SIGNER_SEED
            },
            if fault == "signature-network" {
                MAINNET_PASSPHRASE
            } else {
                TESTNET_PASSPHRASE
            },
        );
        if fault == "hint" || fault == "signature" {
            let mut envelope =
                TransactionEnvelope::from_xdr_base64(&encoded, stellar_xdr::Limits::none())
                    .unwrap();
            let TransactionEnvelope::Tx(tx) = &mut envelope else {
                unreachable!()
            };
            let mut signatures = tx.signatures.to_vec();
            if fault == "hint" {
                signatures[0].hint.0[0] ^= 1;
            } else {
                let mut bytes = signatures[0].signature.0.to_vec();
                bytes[0] ^= 1;
                signatures[0].signature.0 = bytes.try_into().unwrap();
            }
            tx.signatures = signatures.try_into().unwrap();
            encoded = envelope.to_xdr_base64(stellar_xdr::Limits::none()).unwrap();
        }
        if fault == "reported-mainnet" || fault == "protocol" {
            let mut result = get_network_result(if fault == "reported-mainnet" {
                MAINNET_PASSPHRASE
            } else {
                TESTNET_PASSPHRASE
            });
            if fault == "protocol" {
                result["protocolVersion"] = json!(1);
            }
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method":"getNetwork"})))
                .respond_with(EchoIdResponder::new(result))
                .with_priority(1)
                .mount(&c._primary)
                .await;
        }
        if fault == "bound-signer" {
            let source = stellar_agent_test_support::signed_envelope::account_id_for_seed(
                CONSUMER_SIGNER_SEED,
            );
            let ledger = SignedTestEnvelope::builder(CONSUMER_SIGNER_SEED)
                .unsigned()
                .ed25519_signer(&source, [9; 32])
                .build()
                .ledger_entries_result();
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method":"getLedgerEntries"})))
                .respond_with(EchoIdResponder::new(ledger))
                .with_priority(1)
                .mount(&c._primary)
                .await;
        }
        if fault == "source" {
            let source = stellar_agent_test_support::signed_envelope::account_id_for_seed([9; 32]);
            let ledger = SignedTestEnvelope::builder([9; 32])
                .unsigned()
                .ed25519_signer(&source, CONSUMER_SIGNER_SEED)
                .build()
                .ledger_entries_result();
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method":"getLedgerEntries"})))
                .respond_with(EchoIdResponder::new(ledger))
                .with_priority(1)
                .mount(&c._primary)
                .await;
        }
        let error = authorized_submission(
            &c.client,
            None,
            &encoded,
            Duration::from_secs(2),
            TESTNET_PASSPHRASE,
            None,
            &rec,
            c.consumer,
            SubmitGrant::Tx(auth),
        )
        .await
        .unwrap_err();
        assert_eq!(
            matches!(&error, AuthorizedPathError::Refused(_)),
            matches!(fault, "bound-signer" | "sequence" | "source"),
            "network refusal channel for {fault}: {error:?}"
        );
        match (fault, error) {
            ("bound-signer", AuthorizedPathError::Refused(p)) => {
                assert_eq!(p, MainnetPrecondition::SignerKeyMismatch)
            }
            ("sequence" | "source", AuthorizedPathError::Refused(p)) => {
                assert_eq!(p, MainnetPrecondition::TxHash)
            }
            (_, AuthorizedPathError::Wallet(error)) => assert_eq!(
                error.code(),
                match fault {
                    "reported-mainnet" => "network.mainnet_write_forbidden",
                    "protocol" => "network.unsupported_protocol_version",
                    "signature-network" => "network.envelope_signed_for_mainnet",
                    "hint" | "signature" => "network.envelope_signature_unverifiable",
                    _ => unreachable!(),
                }
            ),
            other => panic!("wrong network refusal: {other:?}"),
        }
        assert!(rec.intents.lock().unwrap().is_empty());
        assert!(rec.outcomes.lock().unwrap().is_empty());
        assert!(
            c.store
                .open_authorizations(c.f.profile(), c.now)
                .unwrap()
                .iter()
                .any(|a| a.id == id)
        );
        assert_eq!(
            stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
            0
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn authorized_envelope_refusals_precede_reads_and_consumption() {
    for fault in [
        "missing",
        "margin",
        "overflow",
        "fee-bump",
        "muxed-contract",
        "v0",
    ] {
        let c = case("submit-shape", MainnetConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        let rec = recorder(&c, &auth);
        let before = c._primary.received_requests().await.unwrap().len();
        let mut builder =
            SignedTestEnvelope::builder(CONSUMER_SIGNER_SEED).time_bounds(0, c.now / 1000 + 120);
        builder = match fault {
            "missing" => builder.time_bounds(0, 0),
            "margin" => builder.time_bounds(
                0,
                c.now / 1000 + crate::mainnet::resolve::MAINNET_SEND_MARGIN_SECONDS,
            ),
            "overflow" => builder.time_bounds(0, u64::MAX),
            "fee-bump" => builder.fee_bump([9; 32]),
            _ => builder,
        };
        let built = builder.build();
        let encoded = if fault == "v0" {
            use stellar_xdr::{
                TimeBounds, TimePoint, TransactionV0, TransactionV0Envelope, TransactionV0Ext,
                WriteXdr as _,
            };
            TransactionEnvelope::TxV0(TransactionV0Envelope {
                tx: TransactionV0 {
                    source_account_ed25519: stellar_xdr::Uint256(
                        stellar_agent_test_support::signed_envelope::public_key_for_seed(
                            CONSUMER_SIGNER_SEED,
                        ),
                    ),
                    fee: 100,
                    seq_num: stellar_xdr::SequenceNumber(1),
                    time_bounds: Some(TimeBounds {
                        min_time: TimePoint(0),
                        max_time: TimePoint(c.now / 1000 + 120),
                    }),
                    memo: stellar_xdr::Memo::None,
                    operations: vec![].try_into().unwrap(),
                    ext: TransactionV0Ext::V0,
                },
                signatures: vec![].try_into().unwrap(),
            })
            .to_xdr_base64(stellar_xdr::Limits::none())
            .unwrap()
        } else if fault == "muxed-contract" {
            stellar_agent_test_support::xdr_fixtures::muxed_contract_envelope()
        } else {
            built.envelope_xdr().to_owned()
        };
        let error = authorized_submission(
            &c.client,
            None,
            &encoded,
            Duration::from_secs(2),
            TESTNET_PASSPHRASE,
            None,
            &rec,
            c.consumer,
            SubmitGrant::Tx(auth),
        )
        .await
        .unwrap_err();
        let expected = match fault {
            "missing" => Some(MainnetPrecondition::DeadlineMissing),
            "margin" => Some(MainnetPrecondition::DeadlineWithinMargin),
            "overflow" => Some(MainnetPrecondition::DeadlineTooFar),
            "fee-bump" => Some(MainnetPrecondition::BindingMismatch),
            _ => None,
        };
        assert!(
            matches!(
                (&error, expected),
                (AuthorizedPathError::Refused(_), Some(_)) | (AuthorizedPathError::Wallet(_), None)
            ),
            "envelope refusal channel for {fault}: {error:?}"
        );
        match (error, expected) {
            (AuthorizedPathError::Refused(actual), Some(expected)) => {
                assert_eq!(actual, expected);
            }
            (AuthorizedPathError::Wallet(error), None) => {
                assert_eq!(error.code(), "protocol.xdr_codec_failed");
                if fault == "v0" {
                    assert!(error.to_string().contains("V0"));
                } else {
                    assert!(
                        error
                            .to_string()
                            .ends_with("a muxed contract address (W) is not accepted on this path")
                    );
                }
            }
            other => panic!("wrong local refusal: {other:?}"),
        }
        assert!(rec.intents.lock().unwrap().is_empty());
        assert!(rec.outcomes.lock().unwrap().is_empty());
        assert_eq!(before, c._primary.received_requests().await.unwrap().len());
        assert!(
            c.store
                .open_authorizations(c.f.profile(), c.now)
                .unwrap()
                .iter()
                .any(|a| a.id == id)
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn consume_and_record_complete_before_any_send() {
    proof_mismatch_cases(None).await;
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn content_proof_mismatch_prevents_send() {
    proof_mismatch_cases(Some(1)).await;
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn authorization_proof_mismatch_prevents_send() {
    proof_mismatch_cases(Some(2)).await;
}

async fn proof_mismatch_cases(only: Option<u8>) {
    for tamper in [0, 1, 2] {
        if only.is_some_and(|only| only != tamper) {
            continue;
        }
        let c = case("submit-proof", MainnetConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        let mut rec = recorder(&c, &auth);
        rec.tamper = Some(tamper);
        let error = submit(&c, &signed(&c).await, &rec, SubmitGrant::Tx(auth))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "network.mainnet_authorization_refused");
        assert_eq!(rec.intents.lock().unwrap().len(), 1);
        assert!(matches!(
            rec.outcomes.lock().unwrap().as_slice(),
            [SubmissionOutcome::Rejected { .. }]
        ));
        let outcome = rec.outcomes.lock().unwrap()[0].clone();
        let SubmissionOutcome::Rejected { code, error } = outcome else {
            unreachable!()
        };
        assert_eq!(code, "network.mainnet_authorization_refused");
        let label = match tamper {
            0 => "binding_mismatch",
            1 => "content_digest",
            2 => "unknown_authorization",
            _ => unreachable!(),
        };
        assert_eq!(
            error,
            format!("the consumption proof does not name this submission ({label})")
        );
        assert!(
            !c.store
                .open_authorizations(c.f.profile(), c.now)
                .unwrap()
                .iter()
                .any(|a| a.id == id)
        );
        assert!(
            c._primary
                .received_requests()
                .await
                .unwrap()
                .iter()
                .all(|r| !String::from_utf8_lossy(&r.body).contains("sendTransaction"))
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn unsupported_authorized_recorder_refuses_without_effects() {
    struct Unsupported;
    #[async_trait::async_trait]
    impl SubmissionRecorder for Unsupported {
        async fn pre_send(&self, _: &SubmissionIntent) -> Result<(), WalletError> {
            panic!("ordinary callback cannot consume checked authority")
        }
        async fn outcome(&self, _: &SubmissionIntent, _: &SubmissionOutcome) {
            panic!("no send or consumption completed")
        }
    }
    let c = case("submit-unsupported", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let id = auth.id();
    let error = submit(&c, &signed(&c).await, &Unsupported, SubmitGrant::Tx(auth))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "network.mainnet_authorization_refused");
    assert!(
        c.store
            .open_authorizations(c.f.profile(), c.now)
            .unwrap()
            .iter()
            .any(|a| a.id == id)
    );
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
        0
    );
    assert!(
        ReceiptStore::open_at(&c.f.home().join("receipts"), c.f.name())
            .unwrap()
            .all()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn authorized_recorder_completion_precedes_the_first_send() {
    let c = case("submit-barrier", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let mut rec = recorder(&c, &auth);
    rec.pause_pre_send = true;
    answers(&c, "PENDING", "SUCCESS").await;
    let encoded = signed(&c).await;
    let future = submit(&c, &encoded, &rec, SubmitGrant::Tx(auth));
    tokio::pin!(future);
    tokio::select! {
        () = rec.entered.notified() => {},
        result = &mut future => panic!("returned before recorder completion: {result:?}"),
    }
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
        0
    );
    assert_eq!(
        c.store.pending_reservations(c.f.profile()).unwrap().len(),
        1
    );
    rec.release.notify_one();
    future.await.unwrap();
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
        1
    );
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn authorized_append_failure_retains_the_grant_and_sends_nothing() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::submission_record::FAIL_PENDING_ROW_APPEND
                .store(false, std::sync::atomic::Ordering::Release);
        }
    }
    let c = case("submit-append-refusal", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let id = auth.id();
    let rec = recorder(&c, &auth);
    let _reset = Reset;
    crate::submission_record::FAIL_PENDING_ROW_APPEND
        .store(true, std::sync::atomic::Ordering::Release);
    let error = submit(&c, &signed(&c).await, &rec, SubmitGrant::Tx(auth))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "submission.record_unavailable");
    assert_eq!(rec.intents.lock().unwrap().len(), 1);
    assert!(rec.outcomes.lock().unwrap().is_empty());
    assert!(
        c.store
            .open_authorizations(c.f.profile(), c.now)
            .unwrap()
            .iter()
            .any(|a| a.id == id)
    );
    assert!(
        c.store
            .pending_reservations(c.f.profile())
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
        0
    );
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn authorized_retries_preserve_bytes_and_consume_once() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            lose_send_answers_on_this_thread(0);
        }
    }
    for lost_answer in [false, true] {
        let c = case("submit-retry", MainnetConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        let rec = recorder(&c, &auth);
        let encoded = signed(&c).await;
        answers(&c, "PENDING", "SUCCESS").await;
        if !lost_answer {
            Mock::given(method("POST")).and(body_partial_json(json!({"method":"sendTransaction"})))
                .respond_with(SubmissionEchoResponder::new(json!({"hash":"", "status":"TRY_AGAIN_LATER", "latestLedger":100, "latestLedgerCloseTime":"1700000000"}), TESTNET_PASSPHRASE))
                .up_to_n_times(1).with_priority(1).mount(&c._primary).await;
        }
        let _reset = Reset;
        lose_send_answers_on_this_thread(usize::from(lost_answer));
        submit(&c, &encoded, &rec, SubmitGrant::Tx(auth))
            .await
            .unwrap();
        assert_eq!(rec.intents.lock().unwrap().len(), 1);
        assert_eq!(rec.outcomes.lock().unwrap().len(), 1);
        assert!(
            !c.store
                .open_authorizations(c.f.profile(), c.now)
                .unwrap()
                .iter()
                .any(|a| a.id == id)
        );
        let requests: Vec<serde_json::Value> = c
            ._primary
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .filter(|r: &serde_json::Value| r["method"] == "sendTransaction")
            .collect();
        assert_eq!(requests.len(), 2);
        assert!(
            requests
                .iter()
                .all(|r| r["params"]["transaction"] == encoded)
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn protected_negative_answers_never_use_primary_or_foreign_chain_proof() {
    for (send, poll, with_oracle) in [
        ("ERROR", "SUCCESS", false),
        ("PENDING", "FAILED", false),
        ("ERROR", "SUCCESS", true),
        ("PENDING", "FAILED", true),
    ] {
        let c = case("submit-negative", MainnetConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let rec = recorder(&c, &auth);
        let oracle_requests = c._oracle.received_requests().await.unwrap().len();
        answers(&c, send, poll).await;
        let foreign_oracle = StellarRpcClient::new(&c._oracle.uri()).unwrap();
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method":"getNetwork"})))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                stellar_agent_test_support::signed_envelope::get_network_result(MAINNET_PASSPHRASE),
            ))
            .with_priority(1)
            .mount(&c._oracle)
            .await;
        let error = submit_authorized_transaction_and_wait(
            &c.client,
            with_oracle.then_some(&foreign_oracle),
            &signed(&c).await,
            Duration::from_secs(2),
            TESTNET_PASSPHRASE,
            None,
            &rec,
            c.consumer,
            SubmitGrant::Tx(auth),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "submission.tx_timeout");
        assert!(matches!(
            rec.outcomes.lock().unwrap().as_slice(),
            [SubmissionOutcome::TransportAfterSend { .. }]
        ));
        assert_eq!(
            stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
            1
        );
        assert_eq!(
            stellar_agent_test_support::rpc_request_count(&c._primary, "getTransaction").await,
            usize::from(send == "PENDING")
        );
        if poll == "FAILED" {
            let outcomes = rec.outcomes.lock().unwrap();
            let SubmissionOutcome::TransportAfterSend { error } = &outcomes[0] else {
                unreachable!()
            };
            assert!(error.contains("protected Testnet failure has no independent confirmation"));
        }
        assert_eq!(
            c._oracle.received_requests().await.unwrap().len(),
            oracle_requests
        );
        let receipts = ReceiptStore::open_at(&c.f.home().join("receipts"), c.f.name()).unwrap();
        assert_eq!(receipts.all().unwrap().len(), 1);
        assert_eq!(
            receipts.all().unwrap()[0].status,
            stellar_agent_core::profile::receipt::ReceiptStatus::Pending
        );
        assert_eq!(
            c.store.pending_reservations(c.f.profile()).unwrap().len(),
            1
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn all_submit_entries_use_one_workflow() {
    WORKFLOW_ENTRIES
        .scope(std::cell::Cell::new(0), async {
            let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
            let _ = submit_transaction_and_wait(
                &client,
                "~",
                Duration::ZERO,
                TESTNET_PASSPHRASE,
                None,
                None,
            )
            .await;
            assert_eq!(WORKFLOW_ENTRIES.get().get(), 1);
            let _ = submit_transaction_and_wait_sent_by(
                &client,
                "~",
                tokio::time::Instant::now(),
                Duration::ZERO,
                TESTNET_PASSPHRASE,
                None,
                None,
                None,
            )
            .await;
            assert_eq!(WORKFLOW_ENTRIES.get().get(), 2);
            let c = case("submit-owner", MainnetConsumer::CliPay).await;
            let auth = resolve_tx_sign(c.request(None)).await.unwrap();
            let rec = recorder(&c, &auth);
            answers(&c, "PENDING", "SUCCESS").await;
            let result = submit(&c, &signed(&c).await, &rec, SubmitGrant::Tx(auth)).await;
            assert!(
                result.is_ok(),
                "checked adapter reaches the workflow: {result:?}"
            );
            assert_eq!(WORKFLOW_ENTRIES.get().get(), 3);
        })
        .await;
}

pub(super) async fn authorized_timeout_refuses_before_recording() {
    let c = case("submit-timeout", MainnetConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let rec = recorder(&c, &auth);
    let before = c._primary.received_requests().await.unwrap().len();
    let ordinary = submit_transaction_and_wait(
        &c.client,
        &signed(&c).await,
        Duration::from_secs(u64::MAX),
        TESTNET_PASSPHRASE,
        None,
        Some(&rec),
    )
    .await
    .unwrap_err();
    assert_eq!(ordinary.code(), "validation.config_invalid");
    let error = submit_authorized_transaction_and_wait(
        &c.client,
        None,
        &signed(&c).await,
        Duration::from_secs(u64::MAX),
        TESTNET_PASSPHRASE,
        None,
        &rec,
        c.consumer,
        SubmitGrant::Tx(auth),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), "validation.config_invalid");
    assert!(rec.intents.lock().unwrap().is_empty());
    assert_eq!(before, c._primary.received_requests().await.unwrap().len());
    assert!(
        ReceiptStore::open_at(&c.f.home().join("receipts"), c.f.name())
            .unwrap()
            .all()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn bound_signer_verifies_only_the_actual_network_payload() {
    for passphrase in [TESTNET_PASSPHRASE, MAINNET_PASSPHRASE] {
        let signed = SignedTestEnvelope::builder([7; 32])
            .network_passphrase(passphrase)
            .build();
        let envelope = TransactionEnvelope::from_xdr_base64(
            signed.envelope_xdr(),
            stellar_agent_xdr_limits::untrusted_decode_limits(signed.envelope_xdr().len()),
        )
        .unwrap();
        let key = stellar_agent_test_support::signed_envelope::public_key_for_seed([7; 32]);
        assert!(grant_signer_signed(&envelope, &key, passphrase).unwrap());
        assert!(
            !grant_signer_signed(
                &envelope,
                &key,
                if passphrase == TESTNET_PASSPHRASE {
                    MAINNET_PASSPHRASE
                } else {
                    TESTNET_PASSPHRASE
                }
            )
            .unwrap()
        );
        assert!(!grant_signer_signed(&envelope, &[8; 32], passphrase).unwrap());
    }
}
