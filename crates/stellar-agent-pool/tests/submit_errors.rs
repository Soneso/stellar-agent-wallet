//! Error and retry path tests for `submit_pooled`.
//!
//! The existing `concurrent_submit.rs` covers only the SUCCESS path.
//! This file covers the end of a lease after each failure: the channel is free,
//! the caller gets the submission's own error, and the next submission reads the
//! channel's sequence number from the endpoint.
//!
//! # Mock RPC shape
//!
//! `getTransaction` FAILED response with a `resultXdr` field containing a
//! base64-encoded `TransactionResult` whose discriminant is `TxBadSeq` (or
//! `TxFailed`).  The `stellar-rpc-client` deserialises `resultXdr` into
//! `Option<TransactionResult>` and the network crate maps it to the typed
//! `WalletError` variants.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test-only; panics and unwraps acceptable in integration tests"
)]

mod common;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use stellar_xdr::{
    Limits, ReadXdr, TransactionEnvelope, TransactionResult, TransactionResultExt,
    TransactionResultResult, WriteXdr,
};
use tokio::sync::Notify;
use wiremock::matchers::{any, body_partial_json, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use stellar_agent_core::WalletError;
use stellar_agent_core::error::{SubmissionError, ValidationError};
use stellar_agent_network::StellarRpcClient;
use stellar_agent_network::signing::Signer as _;
use stellar_agent_pool::derive::derive_channel_signer;
use stellar_agent_pool::pool::{ChannelPool, TerminalOutcome};
use stellar_agent_pool::submit::submit_pooled;
use stellar_agent_pool::{ChannelRecord, PoolError, PoolSubmitResult};
use stellar_agent_test_support::echo_id_responder::{rpc_requests, sent_envelopes};
use stellar_agent_test_support::rejected_value::{assert_no_marker, assert_no_marker_in_text};
use stellar_agent_test_support::signed_envelope::{
    get_network_result, ledger_entries_result_for, send_transaction_hash_hex,
};
use stellar_agent_test_support::xdr_fixtures::{
    account_entry_xdr_with_seq, account_ledger_key_xdr,
};
use stellar_agent_test_support::{EchoIdResponder, SubmissionEchoResponder};
use zeroize::Zeroizing;

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures
// ─────────────────────────────────────────────────────────────────────────────

const DEST_KEY: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const FEE_PER_OP: u32 = 100;
const TIMEOUT: Duration = Duration::from_secs(10);
const INITIAL_SEQ: i64 = 100;

/// The single channel's index in the fixture pool.
const CHANNEL_INDEX: u32 = 1;

fn mock_seed() -> Zeroizing<[u8; 64]> {
    Zeroizing::new([7u8; 64])
}

/// The G-strkey of the fixture pool's channel.
///
/// It is the account whose master key `submit_pooled` derives from
/// [`mock_seed`] for [`CHANNEL_INDEX`], so the submitted envelope is signed by
/// a key its own source account reports — the binding the submit path verifies
/// against the endpoint's signer sets before sending.
async fn channel_key() -> String {
    let signer = derive_channel_signer(Zeroizing::new(*mock_seed()), CHANNEL_INDEX)
        .expect("channel derivation must succeed for an in-range index");
    let public_key = signer
        .public_key()
        .await
        .expect("software signer must expose its public key");
    format!("{public_key}")
}

async fn make_pool_1() -> ChannelPool {
    ChannelPool::from_records(
        vec![ChannelRecord::new(CHANNEL_INDEX, &channel_key().await)],
        vec![INITIAL_SEQ],
    )
    .expect("pool construction must succeed")
}

/// A channel index outside the hardened range stays out of every event of the
/// submission and out of the returned error, its Debug form and its source
/// chain. The failure keeps its fixed class and releases the channel.
#[test]
fn refused_channel_index_stays_out_of_the_events_and_the_error() {
    const REFUSED_INDEX: u32 = 3_141_592_653;
    const MARKER: &str = "3141592653";
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pool =
        ChannelPool::from_records(vec![ChannelRecord::new(REFUSED_INDEX, DEST_KEY)], vec![1])
            .expect("pool construction must succeed");
    let direct = derive_channel_signer(mock_seed(), REFUSED_INDEX)
        .err()
        .expect("the index is out of range");
    let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
    let recording = crate::common::RecorderFixture::new();
    let mut returned = None;
    let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
        returned = Some(runtime.block_on(submit_pooled(
            &pool,
            &client,
            &mock_seed(),
            TESTNET_PASSPHRASE,
            FEE_PER_OP,
            TIMEOUT,
            &recording.recorder(),
            |_| Ok(()),
        )));
    });
    let error = returned
        .expect("the submission ran")
        .expect_err("the index is out of range");
    for error in [&direct, &error] {
        assert_no_marker(error, MARKER);
        assert_eq!(
            error.to_string(),
            "pool.derive_failed: channel index must be less than 2147483648"
        );
    }
    assert!(logs.contains("channel key derivation failed"), "{logs}");
    assert!(logs.contains("channel_key_derivation"), "{logs}");
    assert_no_marker_in_text(&logs, MARKER);
    assert!(pool.acquire().is_ok(), "channel must be free after failure");
}

/// A channel key the builder refuses as a source account stays out of every
/// event of the submission, in full and in its abbreviated ends, and out of
/// the returned error. The failure releases the channel.
#[test]
fn refused_channel_key_stays_out_of_the_events_and_the_error() {
    const REFUSED_KEY: &str = "GZQXJ4444444444444444444444444444444444444444444444QJXZK";
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pool = ChannelPool::from_records(
        vec![ChannelRecord::new(CHANNEL_INDEX, REFUSED_KEY)],
        vec![INITIAL_SEQ],
    )
    .expect("pool construction must succeed");
    let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
    let recording = crate::common::RecorderFixture::new();
    let mut returned = None;
    let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
        returned = Some(runtime.block_on(submit_pooled(
            &pool,
            &client,
            &mock_seed(),
            TESTNET_PASSPHRASE,
            FEE_PER_OP,
            TIMEOUT,
            &recording.recorder(),
            |builder| {
                builder.payment(
                    DEST_KEY,
                    stellar_agent_core::StellarAmount::from_stroops(1),
                    &stellar_agent_network::builder::Asset::Native,
                )?;
                Ok(())
            },
        )));
    });
    let error = returned
        .expect("the submission ran")
        .expect_err("the builder refuses the channel key");
    assert!(
        matches!(error, PoolError::Wallet(WalletError::Protocol(_))),
        "{error:?}"
    );
    assert!(logs.contains("submit_pooled: channel acquired"), "{logs}");
    assert!(logs.contains("build_and_sign failed"), "{logs}");
    for marker in [REFUSED_KEY, &REFUSED_KEY[..5], &REFUSED_KEY[51..]] {
        assert_no_marker(&error, marker);
        assert_no_marker_in_text(&logs, marker);
    }
    assert!(pool.acquire().is_ok(), "channel must be free after failure");
}

/// Mounts the endpoint-identity probe the submit path performs before every
/// send: the endpoint serves testnet, matching the passphrase every caller
/// here declares.
async fn mount_network_probe(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getNetwork"})))
        .respond_with(EchoIdResponder::new(get_network_result(TESTNET_PASSPHRASE)))
        .mount(server)
        .await;
}

/// Builds a `TransactionResult` with `TxBadSeq` and encodes it to base64 XDR.
fn tx_bad_seq_result_xdr() -> String {
    let result = TransactionResult {
        fee_charged: 100,
        result: TransactionResultResult::TxBadSeq,
        ext: TransactionResultExt::V0,
    };
    result
        .to_xdr_base64(Limits::none())
        .expect("TxBadSeq XDR encoding must succeed")
}

/// Builds a `TransactionResult` with `TxFailed` (no ops) for a generic failure.
fn tx_failed_result_xdr() -> String {
    let result = TransactionResult {
        fee_charged: 100,
        result: TransactionResultResult::TxFailed(vec![].try_into().unwrap()),
        ext: TransactionResultExt::V0,
    };
    result
        .to_xdr_base64(Limits::none())
        .expect("TxFailed XDR encoding must succeed")
}

// ─────────────────────────────────────────────────────────────────────────────
// The sequence number after a submission
// ─────────────────────────────────────────────────────────────────────────────

/// An endpoint over a ledger that holds the fixture pool's channel.
///
/// It applies each transaction when it receives it: a sequence number other
/// than the next one is `TxBadSeq` and uses nothing, and every other
/// transaction uses its number, also when it fails.
struct ChannelLedger {
    channel: String,
    /// The channel's number on the ledger.
    sequence: Mutex<i64>,
    /// How many of the next transactions fail on the ledger.
    failures: AtomicUsize,
    /// `getTransaction` knows no transaction while this is set.
    silent: AtomicBool,
    /// The `getTransaction` answer for each transaction hash.
    outcomes: Mutex<HashMap<String, serde_json::Value>>,
    /// Signals that a transaction is applied.
    applied: Notify,
}

impl ChannelLedger {
    /// Serves the ledger with the channel at `sequence`.
    async fn serve(sequence: i64, failures: usize) -> (Arc<Self>, MockServer) {
        let ledger = Arc::new(Self {
            channel: channel_key().await,
            sequence: Mutex::new(sequence),
            failures: AtomicUsize::new(failures),
            silent: AtomicBool::new(false),
            outcomes: Mutex::default(),
            applied: Notify::new(),
        });
        let server = MockServer::start().await;
        let responder = Arc::clone(&ledger);
        Mock::given(any())
            .respond_with(move |request: &Request| responder.answer(request))
            .mount(&server)
            .await;
        (ledger, server)
    }

    /// Applies the transaction of a `sendTransaction` request.
    fn apply(&self, body: &serde_json::Value) {
        let mut sequence = self.sequence.lock().unwrap();
        let outcome = if envelope_sequence(body["params"]["transaction"].as_str().unwrap())
            != *sequence + 1
        {
            json!({"status": "FAILED", "resultXdr": tx_bad_seq_result_xdr()})
        } else {
            *sequence += 1;
            let failures = self.failures.load(Ordering::SeqCst);
            if failures > 0 {
                self.failures.store(failures - 1, Ordering::SeqCst);
                json!({"status": "FAILED", "resultXdr": tx_failed_result_xdr()})
            } else {
                json!({"status": "SUCCESS", "ledger": 1005})
            }
        };
        self.outcomes
            .lock()
            .unwrap()
            .insert(send_transaction_hash_hex(body, TESTNET_PASSPHRASE), outcome);
        self.applied.notify_one();
    }

    fn answer(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        let result = match body["method"].as_str().unwrap() {
            "getNetwork" => get_network_result(TESTNET_PASSPHRASE),
            "getLedgerEntries" => account_result(&self.channel, *self.sequence.lock().unwrap()),
            "sendTransaction" => {
                self.apply(&body);
                json!({"hash": "", "status": "PENDING", "latestLedger": 1000,
                    "latestLedgerCloseTime": "1234567890"})
            }
            "getTransaction" if self.silent.load(Ordering::SeqCst) => {
                json!({"status": "NOT_FOUND"})
            }
            "getTransaction" => {
                let mut outcome =
                    self.outcomes.lock().unwrap()[body["params"]["hash"].as_str().unwrap()].clone();
                outcome["txHash"] = json!("");
                outcome
            }
            other => panic!("unexpected request {other}"),
        };
        SubmissionEchoResponder::new(result, TESTNET_PASSPHRASE).respond(request)
    }
}

/// The `getLedgerEntries` result that reports `channel` at `sequence`.
fn account_result(channel: &str, sequence: i64) -> serde_json::Value {
    json!({
        "entries": [{
            "key": account_ledger_key_xdr(channel),
            "xdr": account_entry_xdr_with_seq(channel, 10_000_000, 0, sequence),
            "lastModifiedLedgerSeq": 1000
        }],
        "latestLedger": 1001
    })
}

fn envelope_sequence(xdr: &str) -> i64 {
    match TransactionEnvelope::from_xdr_base64(xdr, Limits::none()).unwrap() {
        TransactionEnvelope::Tx(v1) => v1.tx.seq_num.0,
        other => panic!("expected a V1 envelope, got {other:?}"),
    }
}

/// The sequence number of each transaction `server` received, in order.
async fn sent_sequences(server: &MockServer) -> Vec<i64> {
    sent_envelopes(&rpc_requests(server).await)
        .map(envelope_sequence)
        .collect()
}

/// Submits a payment of one stroop through `pool`.
async fn submit(pool: &ChannelPool, server: &MockServer) -> Result<PoolSubmitResult, PoolError> {
    submit_pooled(
        pool,
        &StellarRpcClient::new(&server.uri()).unwrap(),
        &mock_seed(),
        TESTNET_PASSPHRASE,
        FEE_PER_OP,
        TIMEOUT,
        &common::RecorderFixture::new().recorder(),
        |builder| {
            builder.payment(
                DEST_KEY,
                stellar_agent_core::StellarAmount::from_stroops(1),
                &stellar_agent_network::builder::Asset::Native,
            )?;
            Ok(())
        },
    )
    .await
}

/// A transaction that fails on the ledger uses its number, and one with a
/// stale number uses none. The next call reads the number in both cases, and
/// its success advances the number that was read.
#[tokio::test(flavor = "multi_thread")]
async fn the_call_after_a_failure_uses_the_number_read_anew() {
    for (on_ledger, failures, sent) in [
        (INITIAL_SEQ, 1, [INITIAL_SEQ + 1, INITIAL_SEQ + 2]),
        (999, 0, [INITIAL_SEQ + 1, 1000]),
    ] {
        let (_ledger, server) = ChannelLedger::serve(on_ledger, failures).await;
        let pool = make_pool_1().await;

        let failed = submit(&pool, &server).await;
        assert!(matches!(failed, Err(PoolError::Wallet(_))), "{failed:?}");
        submit(&pool, &server).await.unwrap();

        assert_eq!(sent_sequences(&server).await, sent);
        assert_eq!(pool.acquire().unwrap().sequence_number(), Some(sent[1]));
    }
}

/// A canceled call frees its channel, and the next call reads the number that
/// the canceled transaction used.
#[tokio::test(flavor = "multi_thread")]
async fn a_canceled_call_returns_its_channel() {
    let (ledger, server) = ChannelLedger::serve(INITIAL_SEQ, 0).await;
    ledger.silent.store(true, Ordering::SeqCst);
    let pool = make_pool_1().await;

    tokio::select! {
        result = submit(&pool, &server) => panic!("the call must be waiting, got {result:?}"),
        () = ledger.applied.notified() => {}
    }
    ledger.silent.store(false, Ordering::SeqCst);
    submit(&pool, &server).await.unwrap();

    assert_eq!(
        sent_sequences(&server).await,
        [INITIAL_SEQ + 1, INITIAL_SEQ + 2]
    );
}

/// Two tasks share one channel while transactions fail on the ledger. Every
/// transaction carries the next number, so no task used a number that the
/// other one had replaced.
#[tokio::test(flavor = "multi_thread")]
async fn two_tasks_on_one_channel_never_overwrite_the_number() {
    const PER_TASK: usize = 3;
    const FAILURES: usize = 2;
    let (_ledger, server) = ChannelLedger::serve(INITIAL_SEQ, FAILURES).await;
    let pool = make_pool_1().await;
    let task = || async {
        let mut failed = 0;
        for _ in 0..PER_TASK {
            loop {
                match submit(&pool, &server).await {
                    Ok(_) => break,
                    Err(PoolError::PoolExhausted { .. }) => {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Err(_) => {
                        failed += 1;
                        break;
                    }
                }
            }
        }
        failed
    };

    // A channel that never comes back would keep both tasks waiting.
    let (first, second) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(task(), task())
    })
    .await
    .expect("every call returns the channel");

    assert_eq!(first + second, FAILURES);
    let last = INITIAL_SEQ + 2 * PER_TASK as i64;
    assert_eq!(
        sent_sequences(&server).await,
        (INITIAL_SEQ + 1..=last).collect::<Vec<_>>()
    );
    assert_eq!(pool.acquire().unwrap().sequence_number(), Some(last));
}

/// A failed submission returns its own error although the endpoint no longer
/// reports the channel. The next call needs the number, cannot read it, sends
/// nothing and leaves the channel free with an unknown number.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_submission_keeps_its_error_when_the_endpoint_is_gone() {
    let (_ledger, server) = ChannelLedger::serve(999, 0).await;
    // The first answer is the signer read before the send.
    Mock::given(body_partial_json(json!({"method": "getLedgerEntries"})))
        .respond_with(EchoIdResponder::new(account_result(
            &channel_key().await,
            INITIAL_SEQ,
        )))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(body_partial_json(json!({"method": "getLedgerEntries"})))
        .respond_with(ResponseTemplate::new(500))
        .with_priority(2)
        .mount(&server)
        .await;
    let pool = make_pool_1().await;

    let failed = submit(&pool, &server).await;
    assert!(
        matches!(&failed, Err(PoolError::Wallet(error)) if matches!(
            error.inner(),
            WalletError::Submission(SubmissionError::SequenceNumberStale)
        )),
        "{failed:?}"
    );

    let unread = submit(&pool, &server).await;
    assert!(
        matches!(
            unread,
            Err(PoolError::SequenceFetchFailed {
                channel_index: CHANNEL_INDEX,
                ..
            })
        ),
        "{unread:?}"
    );
    assert_eq!(sent_sequences(&server).await, [INITIAL_SEQ + 1]);
    assert_eq!(pool.acquire().unwrap().sequence_number(), None);
}

/// The testnet tests and the benchmark count a stale number whether the
/// endpoint refuses it at the send or the ledger refuses it later, and count
/// no other failure as one.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_number_is_recognized_in_every_form() {
    for (on_ledger, failures, refused_send, stale) in [
        (999, 0, None, true),
        (INITIAL_SEQ, 0, Some(tx_bad_seq_result_xdr()), true),
        (INITIAL_SEQ, 1, None, false),
        (INITIAL_SEQ, 0, Some(tx_failed_result_xdr()), false),
    ] {
        let (_ledger, server) = ChannelLedger::serve(on_ledger, failures).await;
        if let Some(result_xdr) = refused_send {
            Mock::given(body_partial_json(json!({"method": "sendTransaction"})))
                .respond_with(SubmissionEchoResponder::new(
                    json!({"hash": "", "status": "ERROR", "errorResultXdr": result_xdr,
                        "latestLedger": 1000, "latestLedgerCloseTime": "1234567890"}),
                    TESTNET_PASSPHRASE,
                ))
                .with_priority(1)
                .mount(&server)
                .await;
        }

        let error = submit(&make_pool_1().await, &server).await.unwrap_err();

        assert_eq!(common::is_stale_sequence(&error), stale, "{error:?}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Pool exhaustion (submit_pooled entry point)
// ─────────────────────────────────────────────────────────────────────────────

/// `submit_pooled` returns `PoolExhausted` immediately when the pool is full.
///
/// Verifies that the error is returned without touching the RPC at all —
/// no sendTransaction or getTransaction calls are made.
#[tokio::test]
async fn submit_pooled_pool_exhausted_no_rpc_call() {
    // Use a loopback port that would refuse connections if contacted.
    let client = StellarRpcClient::new("http://127.0.0.1:1").expect("URL parses");
    let pool = make_pool_1().await;
    let seed = mock_seed();

    // Drain the pool manually.
    let lease = pool.acquire().expect("must succeed");

    let result = tokio::time::timeout(Duration::from_millis(20), async {
        submit_pooled(
            &pool,
            &client,
            &seed,
            TESTNET_PASSPHRASE,
            FEE_PER_OP,
            TIMEOUT,
            &crate::common::RecorderFixture::new().recorder(),
            |_| Ok(()),
        )
        .await
    })
    .await
    .expect("submit_pooled on exhausted pool must return IMMEDIATELY");

    assert!(
        matches!(result, Err(PoolError::PoolExhausted { .. })),
        "must be PoolExhausted, got: {result:?}"
    );

    pool.release(lease, TerminalOutcome::Failed);
}

// ─────────────────────────────────────────────────────────────────────────────
// Derivation error path (index >= 2^31)
// ─────────────────────────────────────────────────────────────────────────────

/// `submit_pooled` returns `Err(PoolError::DeriveFailed)` when the channel's
/// BIP-44 derivation index is >= 2^31 (the hardened-key upper bound).
///
/// The channel is free afterwards and its sequence number is unknown.
///
/// `derive_channel_signer` calls `Sep5Wallet::derive_account(index)` which
/// returns `DeriveError::IndexOutOfRange` for any index >= 0x8000_0000.
/// `PoolError::DeriveFailed` keeps neither that error nor the index.
#[tokio::test]
async fn submit_pooled_derive_failed_releases_channel() {
    // Index 0x8000_0000 (2_147_483_648) is the first out-of-range hardened index.
    const OUT_OF_RANGE_INDEX: u32 = 0x8000_0000;

    // Use a loopback URL — no RPC should be reached because derivation fails
    // before build_and_sign.
    let client = StellarRpcClient::new("http://127.0.0.1:1").expect("URL parses");
    let pool = ChannelPool::from_records(
        vec![ChannelRecord::new(OUT_OF_RANGE_INDEX, &channel_key().await)],
        vec![INITIAL_SEQ],
    )
    .expect("pool with out-of-range index must construct (index is stored, not validated here)");
    let seed = mock_seed();

    let result = submit_pooled(
        &pool,
        &client,
        &seed,
        TESTNET_PASSPHRASE,
        FEE_PER_OP,
        TIMEOUT,
        &crate::common::RecorderFixture::new().recorder(),
        |builder| {
            builder.payment(
                DEST_KEY,
                stellar_agent_core::StellarAmount::from_stroops(1),
                &stellar_agent_network::builder::Asset::Native,
            )?;
            Ok(())
        },
    )
    .await;

    // Derivation failure → PoolError::DeriveFailed.
    match &result {
        Err(PoolError::DeriveFailed) => {}
        other => panic!("expected PoolError::DeriveFailed for out-of-range index, got: {other:?}"),
    }

    assert_eq!(pool.acquire().unwrap().sequence_number(), None);
}

// ─────────────────────────────────────────────────────────────────────────────
// build_and_sign failure path
// ─────────────────────────────────────────────────────────────────────────────

/// `submit_pooled` returns `Err(PoolError::Wallet(...))` when `build_and_sign`
/// fails because the closure adds no operations to the builder.
///
/// `ClassicOpBuilder::build` returns `WalletError::Internal` when called with
/// zero operations.  The channel is free afterwards and its sequence number is
/// unknown.
#[tokio::test]
async fn submit_pooled_build_and_sign_failure_releases_channel() {
    // Use a loopback URL: no network I/O should occur because build_and_sign
    // fails before the submit.
    let client = StellarRpcClient::new("http://127.0.0.1:1").expect("URL parses");
    let pool = make_pool_1().await;
    let seed = mock_seed();

    let result = submit_pooled(
        &pool,
        &client,
        &seed,
        TESTNET_PASSPHRASE,
        FEE_PER_OP,
        TIMEOUT,
        &crate::common::RecorderFixture::new().recorder(),
        // Empty closure — no ops added. build_and_sign must fail.
        |_builder| Ok(()),
    )
    .await;

    // build_and_sign failure → PoolError::Wallet.
    match &result {
        Err(PoolError::Wallet(_)) => {}
        other => panic!("expected PoolError::Wallet for build_and_sign failure, got: {other:?}"),
    }

    assert_eq!(pool.acquire().unwrap().sequence_number(), None);
}

/// A batch with a refused operation is not sent without it: the closure's
/// error comes back, no request is made and the channel is free.
#[tokio::test]
async fn a_refused_operation_sends_nothing() {
    let (_ledger, server) = ChannelLedger::serve(INITIAL_SEQ, 0).await;
    let pool = make_pool_1().await;

    let result = submit_pooled(
        &pool,
        &StellarRpcClient::new(&server.uri()).unwrap(),
        &mock_seed(),
        TESTNET_PASSPHRASE,
        FEE_PER_OP,
        TIMEOUT,
        &common::RecorderFixture::new().recorder(),
        |builder| {
            for destination in [DEST_KEY, "not-an-address"] {
                builder.payment(
                    destination,
                    stellar_agent_core::StellarAmount::from_stroops(1),
                    &stellar_agent_network::builder::Asset::Native,
                )?;
            }
            Ok(())
        },
    )
    .await;

    assert!(
        matches!(
            result,
            Err(PoolError::Wallet(WalletError::Validation(
                ValidationError::AddressInvalid { .. }
            )))
        ),
        "{result:?}"
    );
    assert!(rpc_requests(&server).await.is_empty());
    assert!(pool.acquire().is_ok(), "channel must be free after failure");
}

/// A pooled timeout keeps the exact submission identity and its pending audit
/// row available to the named reconciliation used by transaction status.
#[tokio::test]
#[serial_test::serial]
async fn pooled_timeout_is_recorded_and_reconcilable() {
    common::install_keyring();
    let server = MockServer::start().await;
    let channel = channel_key().await;
    mount_network_probe(&server).await;
    Mock::given(body_partial_json(json!({"method":"getLedgerEntries"})))
        .respond_with(EchoIdResponder::new(ledger_entries_result_for(&[&channel])))
        .mount(&server)
        .await;
    Mock::given(body_partial_json(json!({"method":"sendTransaction"})))
        .respond_with(SubmissionEchoResponder::new(json!({"hash":"","status":"PENDING","latestLedger":1000,"latestLedgerCloseTime":"1700000000"}), TESTNET_PASSPHRASE)).expect(1).mount(&server).await;
    let pending = Mock::given(body_partial_json(json!({"method":"getTransaction"})))
        .respond_with(EchoIdResponder::new(json!({"status":"NOT_FOUND"})))
        .mount_as_scoped(&server)
        .await;
    let fixture = common::RecorderFixture::new();
    let recorder = fixture.recorder();
    let pool = make_pool_1().await;
    let seed = mock_seed();
    let client = StellarRpcClient::new(&server.uri()).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(6),
        submit_pooled(
            &pool,
            &client,
            &seed,
            TESTNET_PASSPHRASE,
            FEE_PER_OP,
            Duration::from_secs(2),
            &recorder,
            |builder| {
                builder.payment(
                    DEST_KEY,
                    stellar_agent_core::StellarAmount::from_stroops(1),
                    &stellar_agent_network::builder::Asset::Native,
                )?;
                Ok(())
            },
        ),
    )
    .await
    .unwrap();
    let receipt = fixture.assert_timeout(result, 2);
    let rows = std::fs::read_to_string(&fixture.profile.audit_log_path).unwrap();
    assert!(rows.contains("value_action_pending"));
    assert!(rows.contains(&stellar_agent_network::redact_tx_hash(&receipt.tx_hash)));
    drop(pending);
    Mock::given(body_partial_json(json!({"method":"getTransaction"})))
        .respond_with(SubmissionEchoResponder::new(
            json!({"txHash":"","status":"SUCCESS","ledger":1001,"createdAt":"1700000001"}),
            TESTNET_PASSPHRASE,
        ))
        .mount(&server)
        .await;
    stellar_agent_network::policy_state::PersistedWindowStore::at_path(
        fixture.dir.path().join("window"),
    )
    .reconcile_one(
        &fixture.profile,
        &client,
        None,
        Some(&fixture.receipts),
        &receipt.envelope_hash,
        1_700_000_002_000,
    )
    .await
    .unwrap();
    assert_eq!(
        fixture
            .receipts
            .get(&receipt.envelope_hash)
            .unwrap()
            .unwrap()
            .status,
        stellar_agent_core::profile::receipt::ReceiptStatus::Success
    );
}
