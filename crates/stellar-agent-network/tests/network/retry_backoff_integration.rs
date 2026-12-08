//! Submit success, wrapped send-error non-retry and transient confirmation-error
//! tolerance against deterministic JSON-RPC mocks.
//!
//! Mocks share one endpoint and match JSON-RPC method names with `body_partial_json`.
//! Tests cover ordinary and idempotent success, an ordinary wrapped send error,
//! transient transaction-read failure and idempotent health-read failure.
//!
//! # Send retry coverage
//!
//! The shared submit adapter wraps request failures as `TransactionSubmissionFailed`.
//! Idempotent submission uses the dependency's `send_transaction`, which also wraps
//! request failures. Retry policy excludes this variant for both producers.
//! Outcome handling separately uses the no-response marker; see
//! `submit::is_definitive_send_refusal`.
//!
//! `retry::tests::send_timeout_is_retryable` checks `TransactionSubmissionTimeout` classification.
//! `retry::tests::retry_then_success_returns_ok` checks a retry followed by success.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "integration test; panics/unwraps/eprintln acceptable"
)]

use std::time::Duration;

use serde_json::json;
use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
use stellar_agent_network::StellarRpcClient;
use stellar_agent_network::idempotent_submit::submit_transaction_idempotent;
use stellar_agent_network::submit::submit_transaction_and_wait;
use stellar_agent_test_support::EchoIdResponder;
use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures
// ─────────────────────────────────────────────────────────────────────────────

const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const FAKE_LEDGER: u32 = 5678;

/// Seed for the transaction source account.  A public test fixture, not a
/// production key.  Distinct from the seeds used in the other integration test
/// files so receipt stores never alias.
const SOURCE_SEED: [u8; 32] = [3u8; 32];

/// Builds a signed test envelope whose source account is the signing key's own
/// account, so the account the ledger reports is the one that signed.
fn build_signed_envelope() -> SignedTestEnvelope {
    SignedTestEnvelope::builder(SOURCE_SEED)
        .sequence(300)
        .amount_stroops(7_000_000)
        .build()
}

use super::mount_probe_and_signers;

/// The idempotency key the submit paths record under.
///
/// Delegates rather than restating the derivation: the key is one definition
/// shared by both submit paths, and a test that computed its own would pass
/// while the two disagreed.
fn envelope_hash_for(signed_xdr: &str) -> String {
    stellar_agent_network::envelope_hash_hex(signed_xdr)
}

/// JSON-RPC `sendTransaction` response for a PENDING submission.
fn send_pending(envelope: &SignedTestEnvelope) -> serde_json::Value {
    json!({
        "hash": envelope.tx_hash_hex(),
        "status": "PENDING",
        "latestLedger": 2001,
        "latestLedgerCloseTime": "1700000000"
    })
}

/// JSON-RPC `getTransaction` response for SUCCESS.
fn get_tx_success(envelope: &SignedTestEnvelope) -> serde_json::Value {
    json!({
        "status": "SUCCESS",
        "txHash": envelope.tx_hash_hex(),
        "ledger": FAKE_LEDGER,
        "createdAt": "1700000001",
        "envelopeXdr": null,
        "resultXdr": null,
        "resultMetaXdr": null
    })
}

/// JSON-RPC `getTransaction` response for NOT_FOUND (within retention window).
fn get_tx_not_found() -> serde_json::Value {
    json!({
        "status": "NOT_FOUND",
        "latestLedger": 2001,
        "latestLedgerCloseTime": "1700000000",
        "oldestLedger": 50,
        "ledgerRetentionWindow": 1951
    })
}

/// JSON-RPC `getHealth` response: within retention window.
fn get_health_within_window() -> serde_json::Value {
    json!({
        "status": "healthy",
        "latestLedger": 2001,
        "oldestLedger": 50,
        "ledgerRetentionWindow": 1951
    })
}

/// A JSON-RPC error body (simulates a 429 / transport error returned by the
/// mock server as an application-level error response).  This is what jsonrpsee
/// parses into `Error::JsonRpc(_)`.
fn jsonrpc_error_body(id: Option<&serde_json::Value>) -> serde_json::Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32000,
            "message": "rate limit exceeded"
        }
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// (a) Submit success
// ─────────────────────────────────────────────────────────────────────────────

/// Ordinary submission receives PENDING, then SUCCESS.
#[tokio::test]
async fn submit_and_wait_success_path_no_regression() {
    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();

    let server = MockServer::start().await;
    let server_url = server.uri();
    mount_probe_and_signers(&server, &envelope).await;

    // sendTransaction → PENDING.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "sendTransaction"
        })))
        .respond_with(EchoIdResponder::new(send_pending(&envelope)))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // getTransaction → SUCCESS immediately.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getTransaction"
        })))
        .respond_with(EchoIdResponder::new(get_tx_success(&envelope)))
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server_url).unwrap();
    let result = submit_transaction_and_wait(
        &client,
        signed_xdr,
        Duration::from_secs(30),
        TESTNET_PASSPHRASE,
        None,
        None,
    )
    .await;

    assert!(
        result.is_ok(),
        "success path must not be broken by the retry wrapper: {result:?}"
    );
    assert_eq!(result.unwrap().ledger, FAKE_LEDGER);
}

// ─────────────────────────────────────────────────────────────────────────────
// (a2) Send-path: TransactionSubmissionFailed is NOT retried
// ─────────────────────────────────────────────────────────────────────────────

/// When `sendTransaction` returns a JSON-RPC error body (which
/// `stellar-rpc-client` wraps as `TransactionSubmissionFailed`), the error is
/// surfaced immediately and NOT retried.
///
/// A transport-rate-limit on send arrives as `TransactionSubmissionFailed`,
/// which is indistinguishable from a genuine on-chain rejection, so retrying
/// it is unsafe.  `is_retryable_send_error` returns false for
/// `TransactionSubmissionFailed`.
#[tokio::test]
async fn send_submission_failed_is_not_retried() {
    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();

    let server = MockServer::start().await;
    let server_url = server.uri();
    mount_probe_and_signers(&server, &envelope).await;

    // sendTransaction: always returns a JSON-RPC error body.
    // stellar-rpc-client wraps this as TransactionSubmissionFailed.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "sendTransaction"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(jsonrpc_error_body(None)))
        .expect(1) // must be called exactly once: no retry
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server_url).unwrap();
    let result = submit_transaction_and_wait(
        &client,
        signed_xdr,
        Duration::from_secs(10),
        TESTNET_PASSPHRASE,
        None,
        None,
    )
    .await;

    // Must fail immediately (1 attempt), not retry.
    assert!(
        result.is_err(),
        "TransactionSubmissionFailed must not be retried and must fail: {result:?}"
    );
    // The mock's `.expect(1)` assertion is checked when the server drops.
    // If we retried, wiremock would fail the test when the server is dropped.
}

// ─────────────────────────────────────────────────────────────────────────────
// (b) Poll tolerates transient error: does not abort
// ─────────────────────────────────────────────────────────────────────────────

/// `submit_transaction_and_wait`: `getTransaction` returns a JSON-RPC error
/// on the first poll, then returns SUCCESS.  The poll loop treats the error
/// like NOT_FOUND and continues polling rather than aborting.
#[tokio::test]
async fn poll_transient_error_treated_as_not_found_then_succeeds() {
    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();

    let server = MockServer::start().await;
    let server_url = server.uri();
    mount_probe_and_signers(&server, &envelope).await;

    // sendTransaction → PENDING.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "sendTransaction"
        })))
        .respond_with(EchoIdResponder::new(send_pending(&envelope)))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // getTransaction: first call returns a JSON-RPC error; second returns SUCCESS.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getTransaction"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(jsonrpc_error_body(None)))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getTransaction"
        })))
        .respond_with(EchoIdResponder::new(get_tx_success(&envelope)))
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server_url).unwrap();
    let result = submit_transaction_and_wait(
        &client,
        signed_xdr,
        Duration::from_secs(30),
        TESTNET_PASSPHRASE,
        None,
        None,
    )
    .await;

    assert!(
        result.is_ok(),
        "transient poll error should be treated as NOT_FOUND, not abort: {result:?}"
    );
    assert_eq!(result.unwrap().ledger, FAKE_LEDGER);
}

// ─────────────────────────────────────────────────────────────────────────────
// Health-read failure keeps the retention poll running
// ─────────────────────────────────────────────────────────────────────────────

/// After NOT_FOUND and a health-read error, a later SUCCESS completes the call.
/// `submit_transaction_idempotent` returns a successful `SubmissionResult`,
/// and the stored receipt is Success.
#[tokio::test]
async fn block_b_non_regression_health_error_keeps_polling_not_ambiguous() {
    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();
    let envelope_hash = envelope_hash_for(signed_xdr);

    let dir = tempfile::tempdir().unwrap();
    let store = ReceiptStore::open_at(dir.path(), "block-c-health-regression").unwrap();

    let server = MockServer::start().await;
    let server_url = server.uri();
    mount_probe_and_signers(&server, &envelope).await;

    // sendTransaction → PENDING.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "sendTransaction"
        })))
        .respond_with(EchoIdResponder::new(send_pending(&envelope)))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // getTransaction: first call → NOT_FOUND; second → SUCCESS.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getTransaction"
        })))
        .respond_with(EchoIdResponder::new(get_tx_not_found()))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getTransaction"
        })))
        .respond_with(EchoIdResponder::new(get_tx_success(&envelope)))
        .mount(&server)
        .await;

    // getHealth → JSON-RPC error (blip).
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getHealth"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(jsonrpc_error_body(None)))
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server_url).unwrap();
    let result = submit_transaction_idempotent(
        &client,
        signed_xdr,
        Duration::from_secs(30),
        TESTNET_PASSPHRASE,
        &store,
        300, // recorded_at_ledger: within the window (oldest=50 < 300)
    )
    .await;

    // The later confirmation must settle the temporary health-read failure.
    assert!(
        result.is_ok(),
        "health-check error must not produce Ambiguous: {result:?}"
    );

    // Receipt must be Success, not Ambiguous.
    let receipt = store.get(&envelope_hash).unwrap().unwrap();
    assert!(
        matches!(receipt.status, ReceiptStatus::Success),
        "receipt must be Success after health-check blip, got: {:?}",
        receipt.status
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// (d) Idempotent success
// ─────────────────────────────────────────────────────────────────────────────

/// Idempotent submission succeeds and returns the expected ledger.
/// See the module's send retry coverage note for the retry-testing boundary.
#[tokio::test]
async fn idempotent_submit_success_path_no_regression() {
    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();

    let dir = tempfile::tempdir().unwrap();
    let store = ReceiptStore::open_at(dir.path(), "block-c-idempotent-success").unwrap();

    let server = MockServer::start().await;
    let server_url = server.uri();
    mount_probe_and_signers(&server, &envelope).await;

    // sendTransaction → PENDING.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "sendTransaction"
        })))
        .respond_with(EchoIdResponder::new(send_pending(&envelope)))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // getTransaction → SUCCESS.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getTransaction"
        })))
        .respond_with(EchoIdResponder::new(get_tx_success(&envelope)))
        .mount(&server)
        .await;

    // getHealth → within window (polled on NOT_FOUND iterations; not needed
    // here since we go straight to SUCCESS, but mount defensively).
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getHealth"
        })))
        .respond_with(EchoIdResponder::new(get_health_within_window()))
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server_url).unwrap();
    let result = submit_transaction_idempotent(
        &client,
        signed_xdr,
        Duration::from_secs(30),
        TESTNET_PASSPHRASE,
        &store,
        300, // recorded_at_ledger
    )
    .await;

    assert!(
        result.is_ok(),
        "idempotent success path must not be broken by the retry wrapper: {result:?}"
    );
    assert_eq!(result.unwrap().ledger, FAKE_LEDGER);
}

/// `submit_transaction_idempotent` begins the receipt with the full M
/// destination decoded from the supplied envelope. The repeated request
/// returns the cached Success with one send.
#[tokio::test]
async fn idempotent_submit_receipt_keeps_the_muxed_destination() {
    let envelope = SignedTestEnvelope::builder(SOURCE_SEED)
        .sequence(310)
        .amount_stroops(7_000_000)
        .muxed_destination_id(17)
        .build();
    assert!(envelope.destination().starts_with('M'));
    let signed_xdr = envelope.envelope_xdr();
    let envelope_hash = envelope_hash_for(signed_xdr);

    let dir = tempfile::tempdir().unwrap();
    let store = ReceiptStore::open_at(dir.path(), "idempotent-muxed-destination").unwrap();
    let server = MockServer::start().await;
    mount_probe_and_signers(&server, &envelope).await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "sendTransaction"})))
        .respond_with(EchoIdResponder::new(send_pending(&envelope)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(EchoIdResponder::new(get_tx_success(&envelope)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getHealth"})))
        .respond_with(EchoIdResponder::new(get_health_within_window()))
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server.uri()).unwrap();
    for attempt in ["first", "repeated"] {
        let result = submit_transaction_idempotent(
            &client,
            signed_xdr,
            Duration::from_secs(30),
            TESTNET_PASSPHRASE,
            &store,
            300,
        )
        .await;
        assert_eq!(result.unwrap().ledger, FAKE_LEDGER, "{attempt} request");
    }
    let sends = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| {
            r.body_json::<serde_json::Value>()
                .is_ok_and(|v| v["method"] == "sendTransaction")
        })
        .count();
    assert_eq!(sends, 1, "the repeated request sends nothing");
    let receipt = store.get(&envelope_hash).unwrap().unwrap();
    assert!(matches!(receipt.status, ReceiptStatus::Success));
    assert_eq!(
        receipt.destinations,
        stellar_agent_core::profile::receipt::PaymentDestinations::Single(
            envelope.destination().to_owned()
        )
    );
}
