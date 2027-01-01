//! Submission through genuine checked Testnet resolution and durable consumption.
#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::*;
use crate::checked::resolve::final_tests::{CONSUMER_SIGNER_SEED, ClassicCase, audit, checked};
use crate::checked::resolve::{InvalidationStage, resolve_tx_sign};
use crate::signing::test_doubles::CountingSigner;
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

async fn case(name: &str, consumer: CheckedConsumer) -> ClassicCase<Testnet> {
    ClassicCase::new(&unique_name(name), Caip2::Testnet, consumer, |f| {
        Ok(checked(f))
    })
    .await
    .unwrap()
}

pub(super) fn unique_name(prefix: &str) -> String {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    format!(
        "{prefix}-{}",
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

pub(super) async fn signed<C: CheckedChain>(case: &ClassicCase<C>) -> String {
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
    /// When the first outcome reached the recorder.
    reported: stellar_agent_test_support::timing::Stamp,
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
        reported: Default::default(),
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
                crate::checked::AuthorizationId::from_bytes(id),
            ))
        } else {
            Ok(proof)
        }
    }

    async fn outcome(&self, intent: &SubmissionIntent, outcome: &SubmissionOutcome) {
        self.reported.mark();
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn submission_anchor_survives_consumption_and_reopen() {
    let c = case("submit-anchor", CheckedConsumer::CliPay).await;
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
#[serial_test::serial(keyring, clock)]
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn mismatching_produced_witness_is_refused_before_submission() {
    use stellar_xdr::WriteXdr as _;
    let c = case("submit-wrong-witness", CheckedConsumer::CliPay).await;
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
        crate::checked::CheckedAuthorizationError::Refused(CheckedPrecondition::WitnessSubject)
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
#[serial_test::serial(keyring, clock)]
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
#[serial_test::serial(keyring, clock)]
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
    let (restriction, drops) = crate::checked::resolve::accounting_tests::Evidence::counted_payment(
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn mainnet_restriction_is_held_until_outcome_callback_finishes() {
    for (tamper, cancel, send, poll) in lease_scenarios() {
        let c = ClassicCase::restricted(&unique_name("submit-mainnet-lease"), |f| {
            crate::NetworkContext::mainnet_write(
                f.profile(),
                &stellar_agent_core::profile::ResolvedProfileName::from_flag(f.name()),
                &f.home().join("profiles"),
                crate::CheckedEndpointFlags::default(),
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
            crate::CheckedEndpointFlags::default(),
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
    let (restriction, drops) = crate::checked::resolve::accounting_tests::Evidence::counted_payment(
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
#[serial_test::serial(keyring, clock)]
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
            crate::checked::resolve::accounting_tests::Evidence::counted_payment(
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
                "network.protected_authorization_refused"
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
#[serial_test::serial(keyring, clock)]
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
    let (restriction, drops) = crate::checked::resolve::accounting_tests::Evidence::counted_payment(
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn shared_workflow_reads_and_recording_leave_the_full_send_timeout() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until};
    let c = case("submit-budget-success", CheckedConsumer::CliPay).await;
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn shared_workflow_two_reads_exhaust_one_budget() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until};
    let c = case("submit-budget-exhausted", CheckedConsumer::CliPay).await;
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn shared_workflow_send_by_clips_reads_at_equality() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until};
    let c = case("submit-read-sendby", CheckedConsumer::CliPay).await;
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn authorized_first_send_refuses_at_exact_margin() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call};
    let c = case("submit-send-equality", CheckedConsumer::CliPay).await;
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
    assert_eq!(error.code(), "network.protected_authorization_refused");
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn authorized_zero_timeout_keeps_the_existing_first_attempt() {
    let c = case("submit-zero-timeout", CheckedConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let rec = recorder(&c, &auth);
    answers(&c, "PENDING", "SUCCESS").await;
    tokio::time::pause();
    let _hold = stellar_agent_test_support::timing::ClockHold::new();
    let envelope = signed(&c).await;
    let error = submit_authorized_transaction_and_wait(
        &c.client,
        None,
        &envelope,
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
    assert_eq!(
        error.signed_request(),
        Some(&stellar_agent_core::error::SignedRequest {
            ledger: None,
            tx_hash: None,
            envelope_hash: Some(envelope_hash_hex(&envelope)),
        })
    );
    assert_eq!(rec.intents.lock().unwrap().len(), 1);
    assert!(matches!(
        error.inner(),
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn shared_workflow_rejects_late_answers_and_deadline_sleeps() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until};
    for (late, transient) in [(false, false), (true, false), (false, true)] {
        let c = case("submit-poll-deadline", CheckedConsumer::CliPay).await;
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
fn checked_grants_erase_into_the_object_safe_recorder_capability() {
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
            CheckedPrecondition::ConsumerMismatch
        ))
        .authorized(&client, timeout),
        AuthorizedPathError::Refused(CheckedPrecondition::ConsumerMismatch)
    ));
    assert!(matches!(
        WorkflowError::from(crate::checked::CheckedAuthorizationError::Refused(
            CheckedPrecondition::Expired
        ))
        .authorized(&client, timeout),
        AuthorizedPathError::Refused(CheckedPrecondition::Expired)
    ));
    assert!(matches!(
        WorkflowError::from(AuthorizedPathError::Refused(
            CheckedPrecondition::ConsumerMismatch
        ))
        .ordinary(),
        SentByError::Failed(WalletError::Network(
            NetworkError::ProtectedAuthorizationRefused
        ))
    ));
    assert!(matches!(
        WorkflowError::from(SentByError::Elapsed {
            stage: PreSendStage::Send,
            sent_tx_hash: None
        })
        .authorized(&client, timeout),
        AuthorizedPathError::Refused(CheckedPrecondition::DeadlineWithinMargin)
    ));
}

#[cfg(feature = "mainnet-write")]
#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn mainnet_compatibility_entry_and_erased_capability_keep_the_same_owner() {
    let c = ClassicCase::new(
        &unique_name("submit-mainnet"),
        Caip2::Mainnet,
        CheckedConsumer::CliPay,
        |f| {
            crate::NetworkContext::mainnet_write(
                f.profile(),
                &stellar_agent_core::profile::ResolvedProfileName::from_flag(f.name()),
                &f.home().join("profiles"),
                crate::CheckedEndpointFlags::default(),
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn authorized_mark_and_window_failures_prevent_send_with_durable_disposition() {
    for mark in [false, true] {
        let c = case("submit-store-refusal", CheckedConsumer::CliPay).await;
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
#[serial_test::serial(keyring, clock)]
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
            crate::checked::resolve::accounting_tests::Evidence::counted_payment(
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
                "network.protected_authorization_refused"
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
#[serial_test::serial(keyring, clock)]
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn clock_refusal_precedes_decode_and_consumption() {
    let c = case("submit-clock", CheckedConsumer::CliPay).await;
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn ordinary_and_exposed_entries_select_exactly_one_callback() {
    for mode in ["absent", "ordinary", "exposed"] {
        let c = case("submit-callback", CheckedConsumer::CliPay).await;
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn bound_recorder_forwards_genuine_checked_consumption() {
    let c = case("submit-bound-authorized", CheckedConsumer::CliPay).await;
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

/// Mounts the primary's answers to the send and the poll. An `ERROR` send
/// carries `txBadAuth`, which shows the sequence number as free; a `FAILED` poll
/// carries `txBadSeq`.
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
            json!({"hash":"", "status":send, "latestLedger":100, "latestLedgerCloseTime":"1700000000", "errorResultXdr":result_b64(TransactionResultResult::TxBadAuth)}),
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn checked_submit_uses_actual_chain_for_every_binding() {
    let c = case("submit-binding", CheckedConsumer::CliPay).await;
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn local_refusals_precede_decode_record_and_rpc() {
    local_refusal_cases(None).await;
}

async fn local_refusal_cases(only: Option<&str>) {
    use CheckedConsumer::*;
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
                "chain" | "unknown-chain" => Some(CheckedPrecondition::ChainMismatch),
                "consumer" => Some(CheckedPrecondition::ConsumerMismatch),
                "authority" => Some(CheckedPrecondition::EndpointAuthority),
                "client" => Some(CheckedPrecondition::EndpointClient),
                "expiry" => Some(CheckedPrecondition::Expired),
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
#[serial_test::serial(keyring, clock)]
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
        let c = case("submit-network-fact", CheckedConsumer::CliPay).await;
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
                assert_eq!(p, CheckedPrecondition::SignerKeyMismatch)
            }
            ("sequence" | "source", AuthorizedPathError::Refused(p)) => {
                assert_eq!(p, CheckedPrecondition::TxHash)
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
#[serial_test::serial(keyring, clock)]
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
        let c = case("submit-shape", CheckedConsumer::CliPay).await;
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
                c.now / 1000 + crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS,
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
            "missing" => Some(CheckedPrecondition::DeadlineMissing),
            "margin" => Some(CheckedPrecondition::DeadlineWithinMargin),
            "overflow" => Some(CheckedPrecondition::DeadlineTooFar),
            "fee-bump" => Some(CheckedPrecondition::BindingMismatch),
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn consume_and_record_complete_before_any_send() {
    proof_mismatch_cases(None).await;
}

async fn proof_mismatch_cases(only: Option<u8>) {
    for tamper in [0, 1, 2] {
        if only.is_some_and(|only| only != tamper) {
            continue;
        }
        let c = case("submit-proof", CheckedConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        let mut rec = recorder(&c, &auth);
        rec.tamper = Some(tamper);
        let error = submit(&c, &signed(&c).await, &rec, SubmitGrant::Tx(auth))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "network.protected_authorization_refused");
        assert_eq!(rec.intents.lock().unwrap().len(), 1);
        assert!(matches!(
            rec.outcomes.lock().unwrap().as_slice(),
            [SubmissionOutcome::Rejected { .. }]
        ));
        let outcome = rec.outcomes.lock().unwrap()[0].clone();
        let SubmissionOutcome::Rejected { code, error, .. } = outcome else {
            unreachable!()
        };
        assert_eq!(code, "network.protected_authorization_refused");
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
#[serial_test::serial(keyring, clock)]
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
    let c = case("submit-unsupported", CheckedConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let id = auth.id();
    let error = submit(&c, &signed(&c).await, &Unsupported, SubmitGrant::Tx(auth))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "network.protected_authorization_refused");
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn authorized_recorder_completion_precedes_the_first_send() {
    let c = case("submit-barrier", CheckedConsumer::CliPay).await;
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn authorized_append_failure_retains_the_grant_and_sends_nothing() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::submission_record::FAIL_PENDING_ROW_APPEND
                .store(false, std::sync::atomic::Ordering::Release);
        }
    }
    let c = case("submit-append-refusal", CheckedConsumer::CliPay).await;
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn authorized_retries_preserve_bytes_and_consume_once() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            lose_send_answers_on_this_thread(0);
        }
    }
    for lost_answer in [false, true] {
        let c = case("submit-retry", CheckedConsumer::CliPay).await;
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
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn protected_negative_answers_never_use_primary_or_foreign_chain_proof() {
    // `None` is no oracle, `wrong-host` a loopback oracle outside the signed
    // scope, `foreign` the bound oracle reporting Mainnet, and `bound` the
    // checked oracle of the profile.
    for oracle_kind in ["none", "wrong-host", "foreign", "bound"] {
        for (send, poll) in [("ERROR", "SUCCESS"), ("PENDING", "FAILED")] {
            let (c, bound) = confirmed_case("submit-negative", CheckedConsumer::CliPay).await;
            let wrong_host = StellarRpcClient::new(&c._oracle.uri()).unwrap();
            if oracle_kind == "foreign" {
                oracle_identity(&c, OracleId::Network(MAINNET_PASSPHRASE, 29)).await;
            }
            let oracle = match oracle_kind {
                "none" => None,
                "wrong-host" => Some(&wrong_host),
                _ => Some(&bound),
            };
            let auth = resolve_tx_sign(c.request(None)).await.unwrap();
            let id = auth.id();
            let observed = observe_grant(&c, auth, send, poll, oracle).await;
            assert_eq!(
                stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
                1
            );
            assert_eq!(
                stellar_agent_test_support::rpc_request_count(&c._primary, "getTransaction").await,
                usize::from(send == "PENDING")
            );
            match (send, oracle_kind) {
                ("ERROR", _) => {
                    observed.unconfirmed("which no independent answer confirms", 0);
                    assert!(observed.oracle_methods.is_empty());
                }
                (_, "none") => {
                    observed.unconfirmed("the profile names no oracle", 0);
                    assert!(observed.oracle_methods.is_empty());
                }
                (_, "wrong-host") => {
                    observed.unconfirmed("is not at the authorization's signed oracle host", 0);
                    assert!(observed.oracle_methods.is_empty());
                }
                (_, "foreign") => {
                    observed.unconfirmed("did not establish that it serves stellar:testnet", 0);
                    assert_eq!(observed.oracle_methods, ["getNetwork"]);
                }
                _ => observed.confirmed(ORACLE_CODE),
            }
            assert_exposure_retained(&c, id);
            let receipts = ReceiptStore::open_at(&c.f.home().join("receipts"), c.f.name())
                .unwrap()
                .all()
                .unwrap();
            if observed.outcomes.len() == 1
                && matches!(
                    observed.outcomes[0],
                    SubmissionOutcome::TransportAfterSend { .. }
                )
            {
                assert_eq!(
                    receipts[0].status,
                    stellar_agent_core::profile::receipt::ReceiptStatus::Pending
                );
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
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
            let c = case("submit-owner", CheckedConsumer::CliPay).await;
            let auth = resolve_tx_sign(c.request(None)).await.unwrap();
            let rec = recorder(&c, &auth);
            answers(&c, "PENDING", "SUCCESS").await;
            let result = submit(&c, &signed(&c).await, &rec, SubmitGrant::Tx(auth)).await;
            assert!(
                result.is_ok(),
                "checked adapter reaches the workflow: {result:?}"
            );
            assert_eq!(WORKFLOW_ENTRIES.get().get(), 3);
            // The signature check refuses a foreign consumer before the claim.
            for consumer in [CheckedConsumer::CliPay, CheckedConsumer::McpPay] {
                let signer = CountingSigner::new(CONSUMER_SIGNER_SEED);
                let c = case("submit-execution", CheckedConsumer::CliPay).await;
                let auth = resolve_tx_sign(c.request(None)).await.unwrap();
                let id = serde_json::to_value(auth.id()).unwrap();
                answers(&c, "PENDING", "SUCCESS").await;
                let result = crate::submission_flow::sign_and_submit_authorized(
                    crate::submission_flow::AuthorizedSubmissionRequest {
                        context: &c.context,
                        client: &c.client,
                        oracle: None,
                        consumer,
                        timeout: Duration::from_secs(2),
                        unsigned_xdr: &c.rebuilt.unsigned_envelope_b64,
                        signer: &signer,
                        signer_kind: SubmissionSignerKind::Keyring,
                        recorder: &crate::submission_flow::StageMarkedRecorder::new(
                            recorder(&c, &auth).inner,
                        ),
                        reconcile_with: "tx status",
                    },
                    auth,
                    |_| InvalidationStage::SignRefused,
                )
                .await;
                // A refused signature never reaches the submit workflow.
                assert_eq!(WORKFLOW_ENTRIES.get().get(), 4);
                if consumer == c.consumer {
                    let (envelope, _) = result.unwrap();
                    assert_eq!(envelope, signed(&c).await, "signed for the checked chain");
                    continue;
                }
                assert!(!result.unwrap_err().signed);
                assert_eq!(signer.key_accesses(), 0);
                let wire: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(c.store.path()).unwrap()[32..]).unwrap();
                let record = &wire["authorizations"][0];
                assert_eq!(record["id"], id);
                assert_eq!(record["state"], "invalidated");
                assert_eq!(record["invalidation"], "sign_refused");
            }
        })
        .await;
}

pub(super) async fn authorized_timeout_refuses_before_recording() {
    let c = case("submit-timeout", CheckedConsumer::CliPay).await;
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

// ── Actual-chain oracle outcomes ─────────────────────────────────────────────

/// A base64 `TransactionResult` carrying `result`.
fn result_b64(result: TransactionResultResult) -> String {
    use stellar_xdr::WriteXdr as _;
    TransactionResult {
        fee_charged: 100,
        result,
        ext: stellar_xdr::TransactionResultExt::V0,
    }
    .to_xdr_base64(stellar_xdr::Limits::none())
    .unwrap()
}

/// The oracle's failure result, which differs from the primary's `txBadSeq`.
pub(super) fn oracle_failure() -> Option<String> {
    Some(result_b64(TransactionResultResult::TxInsufficientFee))
}

/// The code of [`oracle_failure`]; the primary's `txBadSeq` maps to
/// `submission.sequence_number_stale`.
pub(super) const ORACLE_CODE: &str = "ledger.op_failed";

/// The four CLI and four MCP classic consumers of a transaction grant.
const CONSUMERS: [CheckedConsumer; 8] = [
    CheckedConsumer::CliPay,
    CheckedConsumer::McpPay,
    CheckedConsumer::CliClaim,
    CheckedConsumer::McpClaim,
    CheckedConsumer::CliTrustline,
    CheckedConsumer::McpTrustline,
    CheckedConsumer::CliCreateAccount,
    CheckedConsumer::McpCreateAccount,
];

/// A client whose endpoint identity is `url` and whose requests reach
/// `server`: a distinct logical HTTPS host on a local mock.
fn client_at(url: &str, server: &wiremock::MockServer) -> StellarRpcClient {
    StellarRpcClient::with_test_transport(url, &server.uri()).unwrap()
}

/// What the case's oracle answers to `getTransaction`.
enum OracleTx {
    /// `status` naming the requested hash, with the result XDR.
    Echo(&'static str, Option<String>),
    /// A fixed result body.
    Fixed(serde_json::Value),
    /// An HTTP status without a JSON-RPC body.
    Http(u16),
    /// A body that is not JSON.
    Malformed,
}

async fn oracle_transaction<C: CheckedChain>(case: &ClassicCase<C>, answer: OracleTx) {
    let echo = |status: &str, result: Option<String>| {
        SubmissionEchoResponder::new(
            json!({"status": status, "txHash": "", "ledger": 101, "createdAt": "1700000000", "resultXdr": result}),
            C::CHAIN.network_passphrase(),
        )
    };
    let mock =
        Mock::given(method("POST")).and(body_partial_json(json!({"method":"getTransaction"})));
    match answer {
        OracleTx::Echo(status, result) => mock.respond_with(echo(status, result)),
        OracleTx::Fixed(result) => {
            mock.respond_with(stellar_agent_test_support::EchoIdResponder::new(result))
        }
        OracleTx::Http(status) => mock.respond_with(wiremock::ResponseTemplate::new(status)),
        OracleTx::Malformed => {
            mock.respond_with(wiremock::ResponseTemplate::new(200).set_body_string("{not json"))
        }
    }
    .with_priority(1)
    .mount(&case._oracle)
    .await;
}

/// What the case's oracle answers to `getNetwork`.
enum OracleId {
    /// A network report.
    Network(&'static str, u32),
    /// An HTTP status without a JSON-RPC body.
    Http(u16),
}

async fn oracle_identity<C: CheckedChain>(case: &ClassicCase<C>, answer: OracleId) {
    let mock = Mock::given(method("POST")).and(body_partial_json(json!({"method":"getNetwork"})));
    match answer {
        OracleId::Network(passphrase, protocol) => {
            mock.respond_with(stellar_agent_test_support::EchoIdResponder::new(json!({
                "friendbotUrl": "https://friendbot.stellar.org",
                "passphrase": passphrase,
                "protocolVersion": protocol
            })))
        }
        OracleId::Http(status) => mock.respond_with(wiremock::ResponseTemplate::new(status)),
    }
    .with_priority(1)
    .mount(&case._oracle)
    .await;
}

/// Makes the case's oracle hold its answer to `rpc` for longer than
/// `drive_call` lets a call run. The returned flag is set when a request
/// arrives.
async fn oracle_holds<C: CheckedChain>(
    case: &ClassicCase<C>,
    rpc: &str,
) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    let arrived = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = arrived.clone();
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": rpc})))
        .respond_with(move |_: &wiremock::Request| {
            seen.store(true, std::sync::atomic::Ordering::SeqCst);
            wiremock::ResponseTemplate::new(200)
                .set_delay(stellar_agent_test_support::timing::HANG_LIMIT * 2)
        })
        .with_priority(1)
        .mount(&case._oracle)
        .await;
    arrived
}

async fn bodies(server: &wiremock::MockServer) -> Vec<serde_json::Value> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect()
}

/// What one authorized submission did, after the primary answered.
struct Observed {
    result: Result<SubmissionResult, WalletError>,
    outcomes: Vec<SubmissionOutcome>,
    /// When the first outcome reached the recorder.
    reported: Option<tokio::time::Instant>,
    consumptions: usize,
    local_hash: String,
    /// The JSON-RPC methods the case's oracle received during the call.
    oracle_methods: Vec<String>,
    /// The hashes the oracle's `getTransaction` requests named.
    oracle_lookups: Vec<String>,
    /// The sequence floor the wallet's recorder left for the source account.
    floor: Option<i64>,
    /// The sequence number of the sent transaction.
    sequence: i64,
}

impl Observed {
    /// The oracle's failure was reported once, under its own code, after one
    /// identity and one lookup of the local hash on the oracle.
    fn confirmed(&self, code: &str) {
        let error = self.result.as_ref().expect_err("a confirmed failure");
        assert_eq!(error.code(), code, "{:?}", self.outcomes);
        assert!(
            matches!(self.outcomes.as_slice(), [SubmissionOutcome::OnChainFailed { code: c }] if c == code),
            "{:?}",
            self.outcomes
        );
        assert_eq!(self.oracle_methods, ["getNetwork", "getTransaction"]);
        assert_eq!(self.oracle_lookups, std::slice::from_ref(&self.local_hash));
        assert_eq!(self.consumptions, 1);
    }

    /// The negative answer stayed an unknown outcome naming `reason`, after
    /// `lookups` oracle transaction reads, and the oracle sent nothing.
    fn unconfirmed(&self, reason: &str, lookups: usize) {
        let error = self.result.as_ref().unwrap_err();
        let reply = stellar_agent_core::Envelope::err(error).error.unwrap();
        assert!(reply.message.contains("A signed object left the wallet"));
        assert!(reply.details.unwrap()["envelope_hash"].is_string());
        match self.result.as_ref().map_err(WalletError::inner) {
            Err(WalletError::Submission(SubmissionError::TxTimeout { tx_hash, .. })) => {
                assert_eq!(tx_hash, &self.local_hash, "{reason}");
            }
            other => panic!("{reason}: expected the timeout shape, got {other:?}"),
        }
        assert!(
            matches!(self.outcomes.as_slice(), [SubmissionOutcome::TransportAfterSend { error }] if error.contains(reason)),
            "{reason}: {:?}",
            self.outcomes
        );
        assert_eq!(self.oracle_lookups.len(), lookups, "{reason}");
        assert!(
            !self.oracle_methods.iter().any(|m| m == "sendTransaction"),
            "{reason}"
        );
        assert_eq!(self.consumptions, 1);
    }
}

async fn observe<C: CheckedChain>(
    case: &ClassicCase<C>,
    send: &str,
    poll: &str,
    oracle: Option<&StellarRpcClient>,
) -> Observed
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    let auth = resolve_tx_sign(case.request(None)).await.unwrap();
    observe_grant(case, auth, send, poll, oracle).await
}

async fn observe_grant<C: CheckedChain>(
    case: &ClassicCase<C>,
    auth: Authorization<C, TransactionUse>,
    send: &str,
    poll: &str,
    oracle: Option<&StellarRpcClient>,
) -> Observed
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    let hook = crate::sequence_floor::tests::FakeHook::new();
    let mut rec = recorder(case, &auth);
    rec.inner = rec.inner.with_sequence_floor(Some(&hook));
    answers(case, send, poll).await;
    let before = bodies(&case._oracle).await.len();
    let envelope = signed(case).await;
    let result = submit_authorized_transaction_and_wait(
        &case.client,
        oracle,
        &envelope,
        Duration::from_secs(2),
        C::CHAIN.network_passphrase(),
        None,
        &rec,
        case.consumer,
        SubmitGrant::Tx(auth),
    )
    .await;
    let during = bodies(&case._oracle).await.split_off(before);
    let outcomes = rec.outcomes.lock().unwrap().clone();
    let intents = rec.intents.lock().unwrap().clone();
    let intent = intents.first().expect("the submission is recorded");
    Observed {
        result,
        outcomes,
        reported: rec.reported.at(),
        consumptions: intents.len(),
        floor: crate::SequenceFloorHook::floor(&hook, &intent.source).await,
        sequence: intent.sequence,
        local_hash: stellar_agent_test_support::signed_envelope::transaction_hash_hex(
            &envelope,
            C::CHAIN.network_passphrase(),
        ),
        oracle_methods: during
            .iter()
            .map(|body| body["method"].as_str().unwrap().to_owned())
            .collect(),
        oracle_lookups: during
            .iter()
            .filter(|body| body["method"] == "getTransaction")
            .map(|body| body["params"]["hash"].as_str().unwrap().to_owned())
            .collect(),
    }
}

/// The receipt, the window reservation and the sent request stand, and the
/// grant is consumed: nothing a negative report decides releases them.
fn assert_exposure_retained<C: CheckedChain>(
    case: &ClassicCase<C>,
    id: crate::checked::AuthorizationId,
) {
    let receipts = ReceiptStore::open_at(&case.f.home().join("receipts"), case.f.name())
        .unwrap()
        .all()
        .unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        case.store
            .pending_reservations(case.f.profile())
            .unwrap()
            .len(),
        1
    );
    assert!(
        !case
            .store
            .open_authorizations(case.f.profile(), case.now)
            .unwrap()
            .iter()
            .any(|a| a.id == id),
        "the grant stays consumed"
    );
}

async fn confirmed_case(
    name: &str,
    consumer: CheckedConsumer,
) -> (ClassicCase<Testnet>, StellarRpcClient) {
    let c = case(name, consumer).await;
    oracle_transaction(&c, OracleTx::Echo("FAILED", oracle_failure())).await;
    let oracle = c.checked_oracle();
    (c, oracle)
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn protected_oracle_policy_follows_grant_chain() {
    for consumer in CONSUMERS {
        let (c, oracle) = confirmed_case("oracle-policy", consumer).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        observe_grant(&c, auth, "PENDING", "FAILED", Some(&oracle))
            .await
            .confirmed(ORACLE_CODE);
        assert_exposure_retained(&c, id);
    }
    // An ordinary submission keeps the primary's own failure and asks no oracle.
    let (c, _) = confirmed_case("oracle-policy-ordinary", CheckedConsumer::CliPay).await;
    answers(&c, "PENDING", "FAILED").await;
    let before = bodies(&c._oracle).await.len();
    let error = submit_transaction_and_wait(
        &c.client,
        &signed(&c).await,
        Duration::from_secs(2),
        TESTNET_PASSPHRASE,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), "submission.sequence_number_stale");
    assert_eq!(bodies(&c._oracle).await.len(), before);
    // A protected submission without an oracle is never confirmed by the primary.
    let (c, _) = confirmed_case("oracle-policy-none", CheckedConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let id = auth.id();
    let observed = observe_grant(&c, auth, "PENDING", "FAILED", None).await;
    observed.unconfirmed("the profile names no oracle", 0);
    assert!(observed.oracle_methods.is_empty());
    assert_exposure_retained(&c, id);
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn all_authorized_adapters_share_oracle_outcome_owner() {
    use crate::endpoint_identity::SUBMIT_ORACLE_READS;
    for consumer in CONSUMERS {
        SUBMIT_ORACLE_READS
            .scope(std::cell::Cell::new(0), async {
                WORKFLOW_ENTRIES
                    .scope(std::cell::Cell::new(0), async {
                        let (c, oracle) = confirmed_case("oracle-owner", consumer).await;
                        observe(&c, "PENDING", "FAILED", Some(&oracle))
                            .await
                            .confirmed(ORACLE_CODE);
                        assert_eq!(WORKFLOW_ENTRIES.get().get(), 1, "{consumer:?}");
                        assert_eq!(SUBMIT_ORACLE_READS.get().get(), 1, "{consumer:?}");
                    })
                    .await;
            })
            .await;
    }
    SUBMIT_ORACLE_READS
        .scope(std::cell::Cell::new(0), async {
            let (c, _) = confirmed_case("oracle-owner-ordinary", CheckedConsumer::CliPay).await;
            answers(&c, "PENDING", "FAILED").await;
            let _ = submit_transaction_and_wait(
                &c.client,
                &signed(&c).await,
                Duration::from_secs(2),
                TESTNET_PASSPHRASE,
                None,
                None,
            )
            .await;
            assert_eq!(SUBMIT_ORACLE_READS.get().get(), 0);
        })
        .await;
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_identity_uses_actual_chain_and_strict_protocol() {
    let supported = *crate::SUPPORTED_PROTOCOL_VERSIONS.start();
    let above = *crate::SUPPORTED_PROTOCOL_VERSIONS.end() + 1;
    for (passphrase, protocol, valid) in [
        (TESTNET_PASSPHRASE, supported, true),
        (TESTNET_PASSPHRASE, above - 1, true),
        (MAINNET_PASSPHRASE, supported, false),
        ("Custom Network ; 2026", supported, false),
        ("", supported, false),
        (TESTNET_PASSPHRASE, supported - 1, false),
        (TESTNET_PASSPHRASE, above, false),
    ] {
        let (c, oracle) = confirmed_case("oracle-identity", CheckedConsumer::CliPay).await;
        oracle_identity(&c, OracleId::Network(passphrase, protocol)).await;
        let observed = observe(&c, "PENDING", "FAILED", Some(&oracle)).await;
        if valid {
            observed.confirmed(ORACLE_CODE);
        } else {
            let mapped = if passphrase == TESTNET_PASSPHRASE {
                "runs an unsupported protocol version"
            } else {
                "serves a network other than the profile's"
            };
            observed.unconfirmed("did not establish that it serves stellar:testnet", 0);
            observed.unconfirmed(mapped, 0);
            assert_eq!(
                observed.oracle_methods,
                ["getNetwork"],
                "{passphrase:?} {protocol}"
            );
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn substituted_oracle_host_never_certifies_failure() {
    for url in [
        "https://third.example.invalid",
        "https://oracle.example.invalid:8443",
        "https://rpc.example.invalid:8443",
        "https://oracle.foreign.invalid",
    ] {
        let (c, _) = confirmed_case("oracle-host", CheckedConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        let observed = observe_grant(
            &c,
            auth,
            "PENDING",
            "FAILED",
            Some(&client_at(url, &c._oracle)),
        )
        .await;
        observed.unconfirmed("is not at the authorization's signed oracle host", 0);
        assert!(observed.oracle_methods.is_empty(), "{url}");
        assert_exposure_retained(&c, id);
    }
    // The primary client itself is outside the signed scope.
    let (c, _) = confirmed_case("oracle-host-primary", CheckedConsumer::CliPay).await;
    observe(&c, "PENDING", "FAILED", Some(&c.client))
        .await
        .unconfirmed("is not at the authorization's signed oracle host", 0);
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._primary, "getTransaction").await,
        1
    );
    // A spelling the enablement's normalization maps to the signed host works.
    let (c, _) = confirmed_case("oracle-host-normalized", CheckedConsumer::CliPay).await;
    let equivalent = client_at("https://ORACLE.Example.Invalid:443", &c._oracle);
    observe(&c, "PENDING", "FAILED", Some(&equivalent))
        .await
        .confirmed(ORACLE_CODE);
    // A below-threshold authorization without an anchor carries the same scope.
    let c = ClassicCase::anchor_control(&unique_name("oracle-no-anchor"), true, false, |f| {
        Ok(checked(f))
    })
    .await
    .unwrap();
    oracle_transaction(&c, OracleTx::Echo("FAILED", oracle_failure())).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    assert!(auth.header.submission_anchor.is_none());
    assert!(auth.header.oracle_scope.is_some());
    observe_grant(&c, auth, "PENDING", "FAILED", Some(&c.checked_oracle()))
        .await
        .confirmed(ORACLE_CODE);
}

/// The clock stands still, so the send deadline never ends a loopback read.
#[tokio::test(start_paused = true)]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_negative_classification_uses_only_usable_oracle_evidence() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call};
    let _hold = ClockHold::new();
    for (identity, transaction, reason, lookups) in [
        (
            None,
            Some(OracleTx::Echo("SUCCESS", None)),
            "the oracle reported \"SUCCESS\"",
            1,
        ),
        (
            None,
            Some(OracleTx::Echo("NOT_FOUND", None)),
            "the oracle reported \"NOT_FOUND\"",
            1,
        ),
        (
            None,
            Some(OracleTx::Echo("MAYBE", None)),
            "the oracle reported \"MAYBE\"",
            1,
        ),
        (
            Some(OracleId::Http(401)),
            None,
            "the oracle did not establish that it serves",
            0,
        ),
        (
            Some(OracleId::Http(403)),
            None,
            "the oracle did not establish that it serves",
            0,
        ),
        (
            None,
            Some(OracleTx::Http(429)),
            "the oracle could not be read",
            1,
        ),
        (
            None,
            Some(OracleTx::Http(500)),
            "the oracle could not be read",
            1,
        ),
        (
            None,
            Some(OracleTx::Malformed),
            "the oracle could not be read",
            1,
        ),
    ] {
        let c = case("oracle-classify", CheckedConsumer::CliPay).await;
        oracle_transaction(
            &c,
            transaction.unwrap_or(OracleTx::Echo("FAILED", oracle_failure())),
        )
        .await;
        if let Some(identity) = identity {
            oracle_identity(&c, identity).await;
        }
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        let observed = drive_call(
            observe_grant(&c, auth, "PENDING", "FAILED", Some(&c.checked_oracle())),
            |_| async {},
        )
        .await;
        observed.unconfirmed(reason, lookups);
        assert_exposure_retained(&c, id);
    }
    // A primary SUCCESS stays the successful result and asks no oracle.
    let (c, oracle) = confirmed_case("oracle-classify-success", CheckedConsumer::CliPay).await;
    let observed = drive_call(
        observe(&c, "PENDING", "SUCCESS", Some(&oracle)),
        |_| async {},
    )
    .await;
    assert!(observed.result.is_ok(), "{:?}", observed.result);
    assert!(observed.oracle_methods.is_empty());
    // The oracle's own failure code wins over the primary's.
    let (c, oracle) = confirmed_case("oracle-classify-code", CheckedConsumer::CliPay).await;
    drive_call(observe(&c, "PENDING", "FAILED", Some(&oracle)), |_| async {
    })
    .await
    .confirmed(ORACLE_CODE);
}

/// The oracle's `FAILED` answer naming `tx_hash` (none when `None`), with
/// the oracle's failure result.
fn failed_naming(tx_hash: Option<String>) -> OracleTx {
    let mut answer = json!({"status": "FAILED", "ledger": 101, "createdAt": "1700000000", "resultXdr": oracle_failure()});
    if let Some(tx_hash) = tx_hash {
        answer["txHash"] = json!(tx_hash);
    }
    OracleTx::Fixed(answer)
}

/// Submits a fresh grant whose oracle answers `answer` for the transaction
/// whose local hash `answer_for` receives, after a primary `FAILED`.
async fn oracle_record_case(answer_for: impl FnOnce(&str, &str) -> OracleTx) -> Observed {
    let c = case("oracle-record", CheckedConsumer::CliPay).await;
    let envelope = signed(&c).await;
    let local = stellar_agent_test_support::signed_envelope::transaction_hash_hex(
        &envelope,
        TESTNET_PASSPHRASE,
    );
    let mainnet = stellar_agent_test_support::signed_envelope::transaction_hash_hex(
        &envelope,
        MAINNET_PASSPHRASE,
    );
    oracle_transaction(&c, answer_for(&local, &mainnet)).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let id = auth.id();
    let observed = observe_grant(&c, auth, "PENDING", "FAILED", Some(&c.checked_oracle())).await;
    assert_exposure_retained(&c, id);
    observed
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_failure_without_a_hash_stays_unknown() {
    oracle_record_case(|_, _| failed_naming(None))
        .await
        .unconfirmed("names no transaction hash", 1);
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_failure_with_a_malformed_hash_stays_unknown() {
    for spelled in ["zz".repeat(32), "ab".to_owned()] {
        oracle_record_case(|_, _| failed_naming(Some(spelled)))
            .await
            .unconfirmed("names a malformed transaction hash", 1);
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_failure_for_another_transaction_stays_unknown() {
    // The same envelope hashed for Mainnet, then an unrelated transaction.
    oracle_record_case(|_, mainnet| failed_naming(Some(mainnet.to_owned())))
        .await
        .unconfirmed("names another transaction", 1);
    oracle_record_case(|_, _| failed_naming(Some("00".repeat(32))))
        .await
        .unconfirmed("names another transaction", 1);
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_failure_hash_compares_parsed_bytes() {
    let upper = |local: &str| local.to_ascii_uppercase();
    let mixed = |local: &str| {
        local
            .chars()
            .enumerate()
            .map(|(i, ch)| {
                if i % 2 == 0 {
                    ch.to_ascii_uppercase()
                } else {
                    ch
                }
            })
            .collect::<String>()
    };
    for spell in [upper, mixed] {
        oracle_record_case(|local, _| {
            let spelled = spell(local);
            assert_ne!(spelled, local);
            failed_naming(Some(spelled))
        })
        .await
        .confirmed(ORACLE_CODE);
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_failure_without_a_result_stays_unknown() {
    oracle_record_case(|_, _| OracleTx::Echo("FAILED", None))
        .await
        .unconfirmed("carries no result", 1);
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_failure_with_an_undecodable_result_stays_unknown() {
    oracle_record_case(|_, _| OracleTx::Echo("FAILED", Some("AAAA".to_owned())))
        .await
        .unconfirmed("carries an undecodable result", 1);
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_failure_with_a_success_result_stays_unknown() {
    let success = result_b64(TransactionResultResult::TxSuccess(
        vec![].try_into().unwrap(),
    ));
    oracle_record_case(|_, _| OracleTx::Echo("FAILED", Some(success)))
        .await
        .unconfirmed("carries a success result", 1);
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_failure_with_an_inner_success_result_stays_unknown() {
    use stellar_xdr::{
        Hash, InnerTransactionResult, InnerTransactionResultExt, InnerTransactionResultPair,
    };
    let inner_success = result_b64(TransactionResultResult::TxFeeBumpInnerSuccess(
        InnerTransactionResultPair {
            transaction_hash: Hash([0; 32]),
            result: InnerTransactionResult {
                fee_charged: 100,
                result: InnerTransactionResultResult::TxSuccess(vec![].try_into().unwrap()),
                ext: InnerTransactionResultExt::V0,
            },
        },
    ));
    oracle_record_case(|_, _| OracleTx::Echo("FAILED", Some(inner_success)))
        .await
        .unconfirmed("carries a success result", 1);
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn protected_send_refusal_and_confirmed_failure_keep_exposure_and_raise_the_floor() {
    for (send, poll, reason) in [
        (
            "ERROR",
            "SUCCESS",
            Some("which no independent answer confirms"),
        ),
        (
            "TIMEOUT",
            "SUCCESS",
            Some("the endpoint's answer is unknown"),
        ),
        ("PENDING", "FAILED", None),
    ] {
        let (c, oracle) = confirmed_case("oracle-exposure", CheckedConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        let observed = observe_grant(&c, auth, send, poll, Some(&oracle)).await;
        match reason {
            Some(reason) => {
                observed.unconfirmed(reason, 0);
                assert!(observed.oracle_methods.is_empty(), "{send}");
            }
            None => observed.confirmed(ORACLE_CODE),
        }
        assert_exposure_retained(&c, id);
        assert_eq!(observed.floor, Some(observed.sequence), "{send}");
        let receipts = ReceiptStore::open_at(&c.f.home().join("receipts"), c.f.name())
            .unwrap()
            .all()
            .unwrap();
        assert_eq!(receipts[0].tx_hash, observed.local_hash);
        assert_eq!(
            stellar_agent_test_support::rpc_request_count(&c._primary, "sendTransaction").await,
            1,
            "{send}: one send, no resend after the report"
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_deadline_and_outcome_keep_original_lease() {
    use std::sync::atomic::Ordering;
    let restricted = |c: &ClassicCase<Testnet>| {
        let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &c.rebuilt.unsigned_envelope_b64,
            "stellar_pay_commit",
        )
        .unwrap();
        crate::checked::resolve::accounting_tests::Evidence::counted_payment(
            &c.context,
            &args,
            c.now + 120_000,
        )
    };
    // The lease stays held through both oracle reads and the paused outcome.
    let c = ClassicCase::restricted(&unique_name("oracle-lease"), |f| Ok(checked(f)))
        .await
        .unwrap();
    let (restriction, drops) = restricted(&c);
    let mut request = c.request(None);
    request.restriction = Some(restriction);
    let auth = resolve_tx_sign(request).await.unwrap();
    let mut rec = recorder(&c, &auth);
    rec.lease = Some(drops.clone());
    answers_observing(&c, "PENDING", "FAILED", Some(drops.clone())).await;
    for rpc in ["getNetwork", "getTransaction"] {
        let lease = drops.clone();
        let passphrase = TESTNET_PASSPHRASE;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": rpc})))
            .respond_with(move |request: &wiremock::Request| {
                use wiremock::Respond as _;
                assert_eq!(lease.load(Ordering::SeqCst), 0, "{rpc} under the lease");
                let result = if rpc == "getNetwork" {
                    stellar_agent_test_support::signed_envelope::get_network_result(passphrase)
                } else {
                    json!({"status": "FAILED", "txHash": "", "resultXdr": oracle_failure()})
                };
                SubmissionEchoResponder::new(result, passphrase).respond(request)
            })
            .with_priority(1)
            .mount(&c._oracle)
            .await;
    }
    let oracle = c.checked_oracle();
    let envelope = signed(&c).await;
    let mut future = Box::pin(submit_authorized_transaction_and_wait(
        &c.client,
        Some(&oracle),
        &envelope,
        Duration::from_secs(2),
        TESTNET_PASSPHRASE,
        None,
        &rec,
        c.consumer,
        SubmitGrant::Tx(auth),
    ));
    tokio::select! {
        () = rec.entered.notified() => {},
        result = &mut future => panic!("returned before the outcome pause: {result:?}"),
    }
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._oracle, "getTransaction").await,
        1
    );
    rec.release.notify_one();
    assert_eq!(future.await.unwrap_err().code(), ORACLE_CODE);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(matches!(
        rec.outcomes.lock().unwrap().as_slice(),
        [SubmissionOutcome::OnChainFailed { .. }]
    ));

    // Cancellation during the oracle identity drops the lease once, keeps
    // every durable obligation and invents no outcome.
    let c = ClassicCase::restricted(&unique_name("oracle-cancel"), |f| Ok(checked(f)))
        .await
        .unwrap();
    let (restriction, drops) = restricted(&c);
    let mut request = c.request(None);
    request.restriction = Some(restriction);
    let auth = resolve_tx_sign(request).await.unwrap();
    let rec = recorder(&c, &auth);
    answers(&c, "PENDING", "FAILED").await;
    let arrived = oracle_holds(&c, "getNetwork").await;
    let oracle = c.checked_oracle();
    let envelope = signed(&c).await;
    tokio::time::pause();
    let hold = stellar_agent_test_support::timing::ClockHold::new();
    let mut future = Box::pin(submit_authorized_transaction_and_wait(
        &c.client,
        Some(&oracle),
        &envelope,
        Duration::from_secs(20),
        TESTNET_PASSPHRASE,
        None,
        &rec,
        c.consumer,
        SubmitGrant::Tx(auth),
    ));
    tokio::select! {
        result = &mut future => panic!("returned during the oracle identity: {result:?}"),
        () = stellar_agent_test_support::timing::wait_until("the oracle identity request", || {
            arrived.load(Ordering::SeqCst)
        }) => {}
    }
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    drop(future);
    drop(hold);
    tokio::time::resume();
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(rec.outcomes.lock().unwrap().is_empty());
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

    // No oracle request starts at or after the deadline.
    let (c, oracle) = confirmed_case("oracle-expired", CheckedConsumer::CliPay).await;
    let auth = resolve_tx_sign(c.request(None)).await.unwrap();
    let before = bodies(&c._oracle).await.len();
    let verifier = crate::endpoint_identity::SubmitOracle::bind(
        Some(&oracle),
        auth.header.oracle_scope.as_ref(),
        &auth.header.claim.profile,
    )
    .unwrap();
    let error = verifier
        .transaction(&stellar_xdr::Hash([0xcd; 32]), tokio::time::Instant::now())
        .await
        .unwrap_err();
    assert!(error.contains("before the submission deadline"), "{error}");
    assert_eq!(bodies(&c._oracle).await.len(), before);

    // The real lookup is ready strictly before, exactly at, or after the
    // original deadline. A runnable driver prevents Tokio's idle clock
    // advance while loopback I/O completes; only the two barriers move it.
    for (remaining_ms, arrival_ms, lookups, confirmed) in [
        (500, -1, 1, true),
        (500, 1, 1, false),
        (500, 0, 1, false),
        (0, 0, 0, false),
    ] {
        let (c, oracle) = confirmed_case("oracle-boundary", CheckedConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        let mut future = Box::pin(crate::endpoint_identity::SUBMIT_ORACLE_TIMING.scope(
            (Duration::from_millis(remaining_ms), arrival_ms),
            crate::endpoint_identity::SUBMIT_ORACLE_LOOKUP_STARTS.scope(
                std::cell::Cell::new(0),
                async {
                    let observed =
                        observe_grant(&c, auth, "PENDING", "FAILED", Some(&oracle)).await;
                    let starts = crate::endpoint_identity::SUBMIT_ORACLE_LOOKUP_STARTS
                        .with(std::cell::Cell::get);
                    (observed, starts)
                },
            ),
        ));
        let (observed, starts) = loop {
            tokio::select! {
                biased;
                observed = &mut future => break observed,
                () = tokio::task::yield_now() => {},
            }
        };
        tokio::time::resume();
        assert_eq!(starts, lookups, "no lookup starts at the original deadline");
        if confirmed {
            observed.confirmed(ORACLE_CODE);
        } else {
            observed.unconfirmed(
                "the oracle did not answer before the submission deadline",
                lookups,
            );
        }
        assert_exposure_retained(&c, id);
    }
}

/// The oracle has what remains of the send deadline, never a fresh one. The
/// primary's answer takes the first half of the paused clock's two seconds.
/// The oracle then holds its identity or its lookup, so only the deadline ends
/// the wait, and the outcome reaches the recorder at that instant.
#[tokio::test(start_paused = true)]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn the_send_deadline_ends_a_late_oracle_identity_and_lookup() {
    use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until, wake_at};
    let _hold = ClockHold::new();
    let half = Duration::from_secs(1);
    for (late, reason, lookups) in [
        (
            "getNetwork",
            "the oracle did not establish its identity before the submission deadline",
            0,
        ),
        (
            "getTransaction",
            "the oracle did not answer before the submission deadline",
            1,
        ),
    ] {
        let c = case("oracle-deadline", CheckedConsumer::CliPay).await;
        let auth = resolve_tx_sign(c.request(None)).await.unwrap();
        let id = auth.id();
        let arrived = oracle_holds(&c, late).await;
        let oracle = c.checked_oracle();
        confirmation_trace::reset();
        let primary = confirmation_trace::hold_answers();
        let deadline = tokio::time::Instant::now() + half * 2;
        let observed = drive_call(
            observe_grant(&c, auth, "PENDING", "FAILED", Some(&oracle)),
            |probe| async move {
                wait_until("the primary's answer", || {
                    confirmation_trace::snapshot().answer_held
                })
                .await;
                tokio::time::advance(half).await;
                primary.release();
                wait_until(late, || arrived.load(std::sync::atomic::Ordering::SeqCst)).await;
                wake_at(&probe, deadline, "the send deadline", || {}).await;
            },
        )
        .await;
        observed.unconfirmed(reason, lookups);
        assert_eq!(observed.reported, Some(deadline), "{late}");
        assert_exposure_retained(&c, id);
    }
}

#[cfg(feature = "test-hooks")]
#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn acceptance_hook_runs_the_production_oracle_verifier() {
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(5);
    let (c, oracle) = confirmed_case("oracle-hook", CheckedConsumer::CliPay).await;
    let requirements = c.context.profile().protection_requirements();
    let local = stellar_agent_test_support::signed_envelope::transaction_hash_hex(
        &signed(&c).await,
        TESTNET_PASSPHRASE,
    );
    let local = tx_hash_bytes(&local).unwrap();
    assert_eq!(
        confirm_oracle_failure_for_test(&oracle, requirements, local, deadline()).await,
        Ok(ORACLE_CODE)
    );
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&c._oracle, "getTransaction").await,
        1
    );
    let c = case("oracle-hook-mismatch", CheckedConsumer::CliPay).await;
    oracle_transaction(&c, failed_naming(Some("00".repeat(32)))).await;
    let error =
        confirm_oracle_failure_for_test(&c.checked_oracle(), requirements, local, deadline())
            .await
            .unwrap_err();
    assert!(error.contains("names another transaction"), "{error}");
    // The protected requirements reach the probe: an unsupported protocol refuses.
    let (c, oracle) = confirmed_case("oracle-hook-protocol", CheckedConsumer::CliPay).await;
    let above = *crate::SUPPORTED_PROTOCOL_VERSIONS.end() + 1;
    oracle_identity(&c, OracleId::Network(TESTNET_PASSPHRASE, above)).await;
    let error = confirm_oracle_failure_for_test(&oracle, requirements, local, deadline())
        .await
        .unwrap_err();
    assert!(
        error.contains("runs an unsupported protocol version"),
        "{error}"
    );
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn oracle_submission_checks_do_not_change_read_capabilities() {
    use stellar_agent_core::profile::schema::{PrimaryProviderRecord, ProviderRecord};
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let server = wiremock::MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method":"getNetwork"})))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(
            stellar_agent_test_support::signed_envelope::get_network_result(MAINNET_PASSPHRASE),
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method":"getTransaction"})))
        .respond_with(SubmissionEchoResponder::new(
            json!({"status": "FAILED", "txHash": "", "resultXdr": oracle_failure()}),
            MAINNET_PASSPHRASE,
        ))
        .mount(&server)
        .await;
    let oracle = client_at("https://oracle.example.invalid", &server);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    crate::ReadOracle::verify(
        &oracle,
        crate::endpoint_identity::MAINNET_REQUIREMENTS,
        deadline,
    )
    .await
    .expect("the read oracle verifies mainnet in both builds");
    assert_eq!(bodies(&server).await.len(), 1);
    let profile = stellar_agent_core::profile::schema::Profile::builder_mainnet_named(
        "oracle-read",
        "https://rpc.example.invalid",
        "signer",
        "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
        "nonce",
        "nonce",
    )
    .primary_provider(PrimaryProviderRecord::new(
        "Fixture primary operator",
        "rpc.example.invalid",
    ))
    .oracle_provider_url(url::Url::parse("https://oracle.example.invalid").unwrap())
    .oracle_provider(ProviderRecord::new(
        "Fixture oracle operator",
        "oracle.example.invalid",
        true,
    ))
    .build();
    let scope = crate::checked::authorization::OracleScope::new(
        profile.protection_requirements(),
        "oracle.example.invalid".to_owned(),
    );
    let verifier =
        crate::endpoint_identity::SubmitOracle::bind(Some(&oracle), Some(&scope), &profile)
            .unwrap();
    let answer = verifier
        .transaction(&stellar_xdr::Hash([0xcd; 32]), deadline)
        .await;
    if stellar_agent_core::build_info::MAINNET_WRITE {
        assert!(answer.is_ok(), "{answer:?}");
        assert_eq!(bodies(&server).await.len(), 3);
    } else {
        let error = answer.unwrap_err();
        assert!(
            error.contains("the oracle did not establish that it serves stellar:mainnet"),
            "{error}"
        );
        assert_eq!(
            bodies(&server).await.len(),
            1,
            "the write guard refuses the new verifier before any request"
        );
    }
}
