//! Integration tests targeting receipt-status branches and reconciliation paths
//! in `idempotent_submit`.
//!
//! Covers:
//! - Mainnet passphrase guard fires before any RPC call
//! - Invalid base64 and invalid XDR rejection
//! - Cached `Failed`, `Ambiguous`, `Reorged`, and `ClearedByOperator` terminal
//!   receipts returned without RPC calls (`receipt_to_result`
//!   Failed/Ambiguous/Reorged/ClearedByOperator arms)
//! - `reconcile_receipt` with a missing entry (returns Pending)
//! - `reconcile_receipt` on non-Success receipts (no-op: Ambiguous, Failed, Reorged)
//! - `reconcile_receipt` with `prior_ledger > latest_ledger` (impossible) → Ambiguous
//! - `reconcile_receipt` second NOT_FOUND but same latest_ledger → Success (2-poll rule)
//! - `reconcile_receipt` getHealth fails on NOT_FOUND → Ambiguous
//! - `reconcile_receipt` unexpected getTransaction status for Success → unchanged
//! - Winner-path: unexpected getTransaction status → RpcUnreachable error

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "integration test"
)]

use std::time::Duration;

use serde_json::json;
use stellar_agent_core::error::{ErrorCategory, ProtocolError, SubmissionError, WalletError};
use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
use stellar_agent_network::StellarRpcClient;
use stellar_agent_network::idempotent_submit::{reconcile_receipt, submit_transaction_idempotent};
use stellar_agent_test_support::EchoIdResponder;
use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer};

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures
// ─────────────────────────────────────────────────────────────────────────────

const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";
const FAKE_TX_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FAKE_LEDGER: u32 = 1234;
const RECORDED_AT_LEDGER: u32 = 100;

/// Seed for the transaction source account.  A public test fixture, not a
/// production key.
const SOURCE_SEED: [u8; 32] = [3u8; 32];

/// Builds a signed test V1 envelope whose source account is the signing key's
/// own account, so the account the ledger reports is the one that signed.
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

fn open_store(dir: &tempfile::TempDir, name: &str) -> ReceiptStore {
    ReceiptStore::open_at(dir.path(), name).unwrap()
}

// ─────────────────────────────────────────────────────────────────────────────
// Mainnet passphrase guard
// ─────────────────────────────────────────────────────────────────────────────

/// `submit_transaction_idempotent` with the mainnet passphrase returns
/// `MainnetWriteForbidden` before any receipt is written or any RPC call is made.
///
/// The mainnet guard fires at the `submit_transaction_idempotent` entry point,
/// before the envelope decode, the receipt-store read, and `try_begin`; the
/// retention-poll winner path repeats it defence-in-depth.  A valid signed V1
/// envelope keeps every later refusal path out of play, so the zero-request
/// and empty-store assertions pin the entry-point guard specifically: were it
/// absent, `try_begin` would write a Pending receipt before the inner guard
/// refused.
#[tokio::test]
async fn mainnet_passphrase_rejected_mainnet_write_forbidden() {
    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "mainnet-guard-test");

    let server = MockServer::start().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();

    let result = submit_transaction_idempotent(
        &client,
        signed_xdr,
        Duration::from_secs(5),
        MAINNET_PASSPHRASE,
        &store,
        RECORDED_AT_LEDGER,
    )
    .await;

    assert!(
        matches!(
            result,
            Err(WalletError::Network(
                stellar_agent_core::error::NetworkError::MainnetWriteForbidden
            ))
        ),
        "mainnet passphrase must produce MainnetWriteForbidden; got: {result:?}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        0,
        "no RPC call must occur when the mainnet guard fires"
    );
    let envelope_hash = envelope_hash_for(signed_xdr);
    assert!(
        store.get(&envelope_hash).unwrap().is_none(),
        "no receipt must be written when the entry-point mainnet guard fires"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Invalid base64 input
// ─────────────────────────────────────────────────────────────────────────────

/// Passing a string that is not valid base64 to `submit_transaction_idempotent`
/// is rejected immediately with `ProtocolError::XdrCodecFailed` containing
/// "base64", before any receipt is written or RPC call is made.
#[tokio::test]
async fn invalid_base64_rejected_with_xdr_codec_failed() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "invalid-b64-test");
    let server = MockServer::start().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();

    let result = submit_transaction_idempotent(
        &client,
        "!!!not-base64!!!",
        Duration::from_secs(5),
        TESTNET_PASSPHRASE,
        &store,
        0,
    )
    .await;

    assert!(
        matches!(
            result,
            Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
                ref detail
            })) if detail.contains("base64")
        ),
        "invalid base64 must produce XdrCodecFailed mentioning 'base64'; got: {result:?}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        0,
        "no RPC calls must occur on invalid base64 input"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Valid base64 but invalid XDR
// ─────────────────────────────────────────────────────────────────────────────

/// Valid base64 encoding of bytes that are not a valid `TransactionEnvelope` XDR
/// is rejected with `ProtocolError::XdrCodecFailed` before any receipt is written.
#[tokio::test]
async fn valid_base64_of_invalid_xdr_rejected() {
    use base64::Engine as _;
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "invalid-xdr-test");
    let server = MockServer::start().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();

    // 16 bytes that form valid base64 but are not valid XDR.
    let not_xdr = base64::engine::general_purpose::STANDARD.encode(b"notvalidxdr12345");

    let result = submit_transaction_idempotent(
        &client,
        &not_xdr,
        Duration::from_secs(5),
        TESTNET_PASSPHRASE,
        &store,
        0,
    )
    .await;

    assert!(
        matches!(
            result,
            Err(WalletError::Protocol(ProtocolError::XdrCodecFailed { .. }))
        ),
        "invalid XDR must produce XdrCodecFailed; got: {result:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Cached terminal receipts: receipt_to_result branches
// ─────────────────────────────────────────────────────────────────────────────

/// A cached terminal `Failed` receipt is returned without any `sendTransaction`
/// call.  The error carries the stored failure code.
///
/// Exercises the `ReceiptStatus::Failed { code }` arm of `receipt_to_result`.
#[tokio::test]
async fn cached_failed_receipt_returned_without_rpc_call() {
    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();
    let envelope_hash = envelope_hash_for(signed_xdr);

    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "cached-failed-test");

    store
        .try_begin(
            &envelope_hash,
            FAKE_TX_HASH,
            "",
            0,
            9_999_999,
            RECORDED_AT_LEDGER,
        )
        .unwrap();
    store
        .finalize(
            &envelope_hash,
            ReceiptStatus::Failed {
                code: "ledger.insufficient_balance".to_owned(),
            },
            None,
        )
        .unwrap();

    let server = MockServer::start().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();

    let result = submit_transaction_idempotent(
        &client,
        signed_xdr,
        Duration::from_secs(5),
        TESTNET_PASSPHRASE,
        &store,
        RECORDED_AT_LEDGER,
    )
    .await;

    let err = result.expect_err("cached Failed receipt must produce Err");
    assert!(err.signed_request().is_none());
    // A cached Failed receipt is a recorded, non-retryable outcome: it must be
    // categorized as Submission (NOT Network/retryable) and preserve the wire
    // code the receipt recorded.
    assert_eq!(
        err.category(),
        ErrorCategory::Submission,
        "cached Failed receipt must be Submission, not a retryable Network error; got code={}",
        err.code()
    );
    assert_eq!(err.code(), "submission.on_chain_failed");
    assert!(
        format!("{err:?}").contains("ledger.insufficient_balance"),
        "the original wire code must be preserved; got: {err:?}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        0,
        "no RPC call must occur for a cached terminal Failed receipt"
    );
}

/// A cached terminal `Ambiguous` receipt is returned without any `sendTransaction`
/// call.  The error mentions "ambiguous".
///
/// Exercises the `ReceiptStatus::Ambiguous` arm of `receipt_to_result`.
#[tokio::test]
async fn cached_ambiguous_receipt_returned_without_rpc_call() {
    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();
    let envelope_hash = envelope_hash_for(signed_xdr);

    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "cached-ambiguous-test");

    store
        .try_begin(
            &envelope_hash,
            FAKE_TX_HASH,
            "",
            0,
            9_999_999,
            RECORDED_AT_LEDGER,
        )
        .unwrap();
    store
        .finalize(&envelope_hash, ReceiptStatus::Ambiguous, None)
        .unwrap();

    let server = MockServer::start().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();

    let result = submit_transaction_idempotent(
        &client,
        signed_xdr,
        Duration::from_secs(5),
        TESTNET_PASSPHRASE,
        &store,
        RECORDED_AT_LEDGER,
    )
    .await;

    assert!(
        result.is_err(),
        "cached Ambiguous receipt must produce Err; got: {result:?}"
    );
    let err_str = format!("{:?}", result.unwrap_err());
    assert!(
        err_str.contains("ambiguous"),
        "error must mention 'ambiguous'; got: {err_str}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        0,
        "no RPC call must occur for a cached terminal Ambiguous receipt"
    );
}

/// A cached terminal `Reorged` receipt is returned without any `sendTransaction`
/// call.  The error mentions "reorged" or "rewound".
///
/// Exercises the `ReceiptStatus::Reorged` arm of `receipt_to_result`.
#[tokio::test]
async fn cached_reorged_receipt_returned_without_rpc_call() {
    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();
    let envelope_hash = envelope_hash_for(signed_xdr);

    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "cached-reorged-test");

    store
        .try_begin(
            &envelope_hash,
            FAKE_TX_HASH,
            "",
            0,
            9_999_999,
            RECORDED_AT_LEDGER,
        )
        .unwrap();
    // finalize_reorged requires the receipt to be Success first.
    store
        .finalize(&envelope_hash, ReceiptStatus::Success, Some(FAKE_LEDGER))
        .unwrap();
    store.finalize_reorged(&envelope_hash).unwrap();

    let r = store.get(&envelope_hash).unwrap().unwrap();
    assert_eq!(r.status, ReceiptStatus::Reorged);

    let server = MockServer::start().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();

    let result = submit_transaction_idempotent(
        &client,
        signed_xdr,
        Duration::from_secs(5),
        TESTNET_PASSPHRASE,
        &store,
        RECORDED_AT_LEDGER,
    )
    .await;

    assert!(
        result.is_err(),
        "cached Reorged receipt must produce Err; got: {result:?}"
    );
    let err_str = format!("{:?}", result.unwrap_err());
    assert!(
        err_str.contains("reorged") || err_str.contains("rewound"),
        "error must mention re-org; got: {err_str}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        0,
        "no RPC call must occur for a cached terminal Reorged receipt"
    );
}

/// A cached `ClearedByOperator` receipt refuses every resubmission of its
/// envelope with `TxAlreadySubmitted` carrying the stored transaction hash,
/// makes no RPC call, and stays unchanged in the store.
///
/// Exercises the `ReceiptStatus::ClearedByOperator` arm of `receipt_to_result`.
#[tokio::test]
async fn cached_cleared_receipt_returned_without_rpc_call() {
    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();
    let envelope_hash = envelope_hash_for(signed_xdr);

    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "cached-cleared-test");

    store
        .try_begin(
            &envelope_hash,
            FAKE_TX_HASH,
            "",
            0,
            9_999_999,
            RECORDED_AT_LEDGER,
        )
        .unwrap();
    store.clear_by_operator(&envelope_hash).unwrap();

    let cleared = store.get(&envelope_hash).unwrap().unwrap();
    assert_eq!(cleared.status, ReceiptStatus::ClearedByOperator);

    let server = MockServer::start().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();

    for attempt in 1..=2 {
        let err = submit_transaction_idempotent(
            &client,
            signed_xdr,
            Duration::from_secs(5),
            TESTNET_PASSPHRASE,
            &store,
            RECORDED_AT_LEDGER,
        )
        .await
        .expect_err("cached ClearedByOperator receipt must produce Err");
        assert!(
            matches!(
                &err,
                WalletError::Submission(SubmissionError::TxAlreadySubmitted { hash })
                    if hash == FAKE_TX_HASH
            ),
            "attempt {attempt}: must be TxAlreadySubmitted with the stored hash; got: {err:?}"
        );
        assert_eq!(
            err.code(),
            "submission.tx_already_submitted",
            "attempt {attempt}"
        );
    }

    assert_eq!(
        server.received_requests().await.unwrap().len(),
        0,
        "no RPC call must occur for a cached ClearedByOperator receipt"
    );
    assert_eq!(
        store.get(&envelope_hash).unwrap().unwrap(),
        cleared,
        "the cleared receipt must stay unchanged"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// reconcile_receipt: missing entry → Pending (no-op)
// ─────────────────────────────────────────────────────────────────────────────

/// `reconcile_receipt` for an envelope hash that has no entry in the store
/// returns `Pending` and makes no RPC calls.
#[tokio::test]
async fn reconcile_receipt_missing_entry_returns_pending() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "reconcile-missing-test");
    let server = MockServer::start().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();

    let status = reconcile_receipt(
        &client,
        &store,
        "0100010001000100010001000100010001000100010001000100010001000100",
    )
    .await
    .unwrap();

    assert_eq!(
        status,
        ReceiptStatus::Pending,
        "missing entry must return Pending; got: {status:?}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        0,
        "no RPC calls for a missing entry"
    );

    // A name in the path says nothing about the network of the host.
    let client = StellarRpcClient::new(&format!("{}/pubnet", server.uri())).unwrap();
    let status = reconcile_receipt(&client, &store, FAKE_TX_HASH)
        .await
        .unwrap();
    assert_eq!(status, ReceiptStatus::Pending);

    for host in [
        "mainnet.stellar.invalid",
        "horizon.stellar.org.invalid",
        "PUBNET.invalid",
    ] {
        let client = StellarRpcClient::new(&format!("http://{host}")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(&dir, "mainnet-reconcile-refusal");
        for state in ["missing", "success", "unreadable"] {
            if state == "success" {
                store
                    .try_begin(FAKE_TX_HASH, FAKE_TX_HASH, "", 0, 0, RECORDED_AT_LEDGER)
                    .unwrap();
                store
                    .finalize(FAKE_TX_HASH, ReceiptStatus::Success, None)
                    .unwrap();
            } else if state == "unreadable" {
                std::fs::write(store.file_path().unwrap(), b"invalid receipt data").unwrap();
            }
            let before = std::fs::read(store.file_path().unwrap()).ok();
            let result = reconcile_receipt(&client, &store, FAKE_TX_HASH).await;
            assert!(
                matches!(
                    result,
                    Err(WalletError::Network(
                        stellar_agent_core::error::NetworkError::MainnetWriteForbidden
                    ))
                ),
                "{host}/{state}: {result:?}"
            );
            assert_eq!(std::fs::read(store.file_path().unwrap()).ok(), before);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// reconcile_receipt: non-Success receipts are no-ops
// ─────────────────────────────────────────────────────────────────────────────

/// `reconcile_receipt` on an `Ambiguous` receipt returns `Ambiguous` unchanged
/// without calling `getTransaction`.
#[tokio::test]
async fn reconcile_receipt_noop_on_ambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "reconcile-ambiguous-noop");

    let hash = "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";
    store
        .try_begin(hash, FAKE_TX_HASH, "", 0, 0, RECORDED_AT_LEDGER)
        .unwrap();
    store
        .finalize(hash, ReceiptStatus::Ambiguous, None)
        .unwrap();

    let server = MockServer::start().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();

    let status = reconcile_receipt(&client, &store, hash).await.unwrap();

    assert_eq!(
        status,
        ReceiptStatus::Ambiguous,
        "must return Ambiguous unchanged; got: {status:?}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 0);
}

/// `reconcile_receipt` on a `Failed` receipt returns `Failed` unchanged without
/// calling `getTransaction`.
#[tokio::test]
async fn reconcile_receipt_noop_on_failed() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "reconcile-failed-noop");

    let hash = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";
    store
        .try_begin(hash, FAKE_TX_HASH, "", 0, 0, RECORDED_AT_LEDGER)
        .unwrap();
    store
        .finalize(
            hash,
            ReceiptStatus::Failed {
                code: "ledger.insufficient_balance".to_owned(),
            },
            None,
        )
        .unwrap();

    let server = MockServer::start().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();

    let status = reconcile_receipt(&client, &store, hash).await.unwrap();

    assert!(
        matches!(status, ReceiptStatus::Failed { ref code } if code == "ledger.insufficient_balance"),
        "must return Failed unchanged; got: {status:?}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 0);
}

/// `reconcile_receipt` on a `Reorged` receipt returns `Reorged` unchanged
/// without calling `getTransaction`.
#[tokio::test]
async fn reconcile_receipt_noop_on_reorged() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "reconcile-reorged-noop");

    let hash = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";
    store
        .try_begin(hash, FAKE_TX_HASH, "", 0, 0, RECORDED_AT_LEDGER)
        .unwrap();
    store
        .finalize(hash, ReceiptStatus::Success, Some(FAKE_LEDGER))
        .unwrap();
    store.finalize_reorged(hash).unwrap();
    assert_eq!(
        store.get(hash).unwrap().unwrap().status,
        ReceiptStatus::Reorged
    );

    let server = MockServer::start().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();

    let status = reconcile_receipt(&client, &store, hash).await.unwrap();

    assert_eq!(
        status,
        ReceiptStatus::Reorged,
        "must return Reorged unchanged; got: {status:?}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 0);
}

// ─────────────────────────────────────────────────────────────────────────────
// reconcile_receipt: prior_ledger > latest_ledger → Ambiguous
// ─────────────────────────────────────────────────────────────────────────────

/// When `getTransaction` returns NOT_FOUND for a Success receipt whose
/// confirmation ledger (9000) is NUMERICALLY HIGHER than `getHealth`'s
/// `latest_ledger` (500), the state is impossible (a ledger cannot confirm
/// beyond the current chain tip).  `reconcile_receipt` returns `Ambiguous` and
/// does NOT demote to `Reorged`.
///
/// Exercises the `prior > health.latest_ledger` guard in
/// `reconcile_receipt`'s NOT_FOUND arm.
#[tokio::test]
async fn reconcile_receipt_impossible_prior_ledger_returns_ambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "reconcile-impossible-ledger");

    let hash = "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3";
    store
        .try_begin(hash, FAKE_TX_HASH, "", 0, 0, RECORDED_AT_LEDGER)
        .unwrap();
    // Confirmed at ledger 9000: far above what getHealth will claim.
    store
        .finalize(hash, ReceiptStatus::Success, Some(9000))
        .unwrap();

    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "NOT_FOUND",
            "latestLedger": 500,
            "latestLedgerCloseTime": "1700000001",
            "oldestLedger": 50,
            "ledgerRetentionWindow": 450
        })))
        .up_to_n_times(5)
        .mount(&server)
        .await;

    // getHealth: latest_ledger=500 < prior_ledger=9000 (impossible state).
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getHealth"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "healthy",
            "latestLedger": 500,
            "oldestLedger": 50,
            "ledgerRetentionWindow": 450
        })))
        .up_to_n_times(5)
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server.uri()).unwrap();

    let status = reconcile_receipt(&client, &store, hash).await.unwrap();

    assert_eq!(
        status,
        ReceiptStatus::Ambiguous,
        "prior_ledger (9000) > latest_ledger (500) must return Ambiguous; got: {status:?}"
    );
    // Must NOT be demoted to Reorged: the state is impossible, not a genuine re-org.
    let r = store.get(hash).unwrap().unwrap();
    assert_ne!(
        r.status,
        ReceiptStatus::Reorged,
        "impossible ledger state must NOT demote to Reorged"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// reconcile_receipt: Success receipt without a ledger → Ambiguous
// ─────────────────────────────────────────────────────────────────────────────

/// Retention cannot be judged without the confirmation ledger, so a miss on a
/// receipt that holds none, or a stored 0, returns `Ambiguous` and asks for no
/// health.
#[tokio::test]
async fn reconcile_receipt_without_a_ledger_returns_ambiguous() {
    let hash = "e6".repeat(32);
    for zero in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(&dir, "reconcile-no-ledger");
        store
            .try_begin(&hash, FAKE_TX_HASH, "", 0, 0, RECORDED_AT_LEDGER)
            .unwrap();
        store
            .finalize(&hash, ReceiptStatus::Success, zero.then_some(FAKE_LEDGER))
            .unwrap();
        let store = if zero {
            let path = store.file_path().unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            let mut stored: serde_json::Value = serde_json::from_str(&text).unwrap();
            fn clear_ledger(value: &mut serde_json::Value) -> usize {
                match value {
                    serde_json::Value::Object(map) => map
                        .iter_mut()
                        .map(|(key, value)| {
                            if key == "ledger" {
                                *value = json!(0);
                                1
                            } else {
                                clear_ledger(value)
                            }
                        })
                        .sum(),
                    serde_json::Value::Array(items) => items.iter_mut().map(clear_ledger).sum(),
                    _ => 0,
                }
            }
            assert_eq!(clear_ledger(&mut stored), 1, "{text}");
            std::fs::write(&path, stored.to_string()).unwrap();
            open_store(&dir, "reconcile-no-ledger")
        } else {
            store
        };
        assert_eq!(store.get(&hash).unwrap().unwrap().ledger, None);

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .and(body_partial_json(json!({"method": "getTransaction"})))
            .respond_with(EchoIdResponder::new(json!({
                "status": "NOT_FOUND",
                "latestLedger": 500,
                "oldestLedger": 50,
            })))
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();

        let status = reconcile_receipt(&client, &store, &hash).await.unwrap();

        assert_eq!(status, ReceiptStatus::Ambiguous);
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            1,
            "only the transaction is asked for"
        );
        assert_eq!(
            store.get(&hash).unwrap().unwrap().status,
            ReceiptStatus::Success
        );
    }
}

/// An endpoint that refuses the credential refuses the reconciliation with the
/// credential code.
#[tokio::test]
async fn reconcile_receipt_reports_a_refused_credential() {
    for status in [401, 403] {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(&dir, "reconcile-credential");
        store
            .try_begin(FAKE_TX_HASH, FAKE_TX_HASH, "", 0, 0, RECORDED_AT_LEDGER)
            .unwrap();
        store
            .finalize(FAKE_TX_HASH, ReceiptStatus::Success, Some(FAKE_LEDGER))
            .unwrap();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let error = reconcile_receipt(&client, &store, FAKE_TX_HASH)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "network.rpc_credential_refused");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// reconcile_receipt: second NOT_FOUND with no ledger advance → Success (2-poll rule)
// ─────────────────────────────────────────────────────────────────────────────

/// When the first-miss anchor is set and a second NOT_FOUND arrives with
/// `latest_ledger` equal to the anchor (no new ledger has closed), the 2-poll
/// confirmation rule is not yet satisfied: `reconcile_receipt` returns
/// `Success` without demoting to `Reorged`, also at the highest ledger number.
#[tokio::test]
async fn reconcile_receipt_second_not_found_no_ledger_advance_returns_success() {
    for anchor in [3000, u32::MAX] {
        assert_no_demotion_without_a_ledger_advance(anchor).await;
    }
}

/// Reconciles a receipt whose first miss and second miss are both at ledger
/// `anchor`.
async fn assert_no_demotion_without_a_ledger_advance(anchor: u32) {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "reconcile-no-ledger-advance");

    let hash = "e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4";
    store
        .try_begin(hash, FAKE_TX_HASH, "", 0, 0, RECORDED_AT_LEDGER)
        .unwrap();
    store
        .finalize(hash, ReceiptStatus::Success, Some(FAKE_LEDGER))
        .unwrap();

    store.mark_reorg_pending(hash, anchor).unwrap();
    let mid = store.get(hash).unwrap().unwrap();
    assert_eq!(mid.reorg_pending_at_ledger, Some(anchor));

    // The second NOT_FOUND names the anchor as the latest ledger: none closed.
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "NOT_FOUND",
            "latestLedger": anchor,
            "latestLedgerCloseTime": "1700000002",
            "oldestLedger": 50,
            "ledgerRetentionWindow": 2950
        })))
        .up_to_n_times(5)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getHealth"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "healthy",
            "latestLedger": anchor,
            "oldestLedger": 50,
            "ledgerRetentionWindow": 2950
        })))
        .up_to_n_times(5)
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server.uri()).unwrap();
    let status = reconcile_receipt(&client, &store, hash).await.unwrap();

    assert_eq!(
        status,
        ReceiptStatus::Success,
        "second NOT_FOUND with no ledger advance must return Success (2-poll rule); got: {status:?}"
    );
    let r = store.get(hash).unwrap().unwrap();
    assert_ne!(
        r.status,
        ReceiptStatus::Reorged,
        "must not demote when ledger has not advanced"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// reconcile_receipt: getHealth error on NOT_FOUND → Ambiguous
// ─────────────────────────────────────────────────────────────────────────────

/// After NOT_FOUND, a malformed health result fails deserialization.
/// Reconciliation returns advisory Ambiguous and does not demote the stored receipt.
#[tokio::test]
async fn reconcile_receipt_health_error_on_not_found_returns_ambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "reconcile-health-fail");

    let hash = "f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5";
    store
        .try_begin(hash, FAKE_TX_HASH, "", 0, 0, RECORDED_AT_LEDGER)
        .unwrap();
    store
        .finalize(hash, ReceiptStatus::Success, Some(FAKE_LEDGER))
        .unwrap();

    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "NOT_FOUND",
            "latestLedger": 600,
            "latestLedgerCloseTime": "1700000001",
            "oldestLedger": 50,
            "ledgerRetentionWindow": 550
        })))
        .up_to_n_times(5)
        .mount(&server)
        .await;

    // getHealth returns a JSON-RPC result that cannot be deserialized as
    // GetHealthResponse (missing required fields), which stellar-rpc-client
    // surfaces as a parse error, triggering the Err branch in reconcile_receipt.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getHealth"})))
        .respond_with(EchoIdResponder::new(json!({
            "not_a_health_response": true
        })))
        .up_to_n_times(5)
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server.uri()).unwrap();
    let status = reconcile_receipt(&client, &store, hash).await.unwrap();

    assert_eq!(
        status,
        ReceiptStatus::Ambiguous,
        "getHealth error on NOT_FOUND must return Ambiguous; got: {status:?}"
    );
    // The store must NOT have been demoted to Reorged (health failure is not evidence of re-org).
    let r = store.get(hash).unwrap().unwrap();
    assert_ne!(
        r.status,
        ReceiptStatus::Reorged,
        "store must not be demoted to Reorged on health failure"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// reconcile_receipt: unexpected getTransaction status for Success → unchanged
// ─────────────────────────────────────────────────────────────────────────────

/// When `getTransaction` returns an unexpected status (neither SUCCESS nor
/// NOT_FOUND) for a previously-Success receipt, `reconcile_receipt` logs a
/// warning and returns the current `Success` status unchanged.
///
/// Exercises the `other =>` arm in `reconcile_receipt`'s status match.
#[tokio::test]
async fn reconcile_receipt_unexpected_get_transaction_status_returns_success_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "reconcile-unexpected-status");

    let hash = "9191919191919191919191919191919191919191919191919191919191919191";
    store
        .try_begin(hash, FAKE_TX_HASH, "", 0, 0, RECORDED_AT_LEDGER)
        .unwrap();
    store
        .finalize(hash, ReceiptStatus::Success, Some(FAKE_LEDGER))
        .unwrap();

    let server = MockServer::start().await;

    // "PROCESSING" is not a real Stellar getTransaction status; exercises the `other` arm.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "PROCESSING",
            "latestLedger": 600,
            "latestLedgerCloseTime": "1700000001",
            "oldestLedger": 50,
            "ledgerRetentionWindow": 550
        })))
        .up_to_n_times(5)
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server.uri()).unwrap();
    let status = reconcile_receipt(&client, &store, hash).await.unwrap();

    assert_eq!(
        status,
        ReceiptStatus::Success,
        "unexpected getTransaction status must return current Success unchanged; got: {status:?}"
    );
    let r = store.get(hash).unwrap().unwrap();
    assert_eq!(
        r.status,
        ReceiptStatus::Success,
        "store must remain Success after unexpected status"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Winner path: unexpected getTransaction status → error
// ─────────────────────────────────────────────────────────────────────────────

/// When `submit_with_retention_poll`'s `getTransaction` poll returns an
/// unexpected status (not SUCCESS, FAILED, or NOT_FOUND), the function returns
/// `RpcUnreachable` with the unexpected status string in the reason.
///
/// Exercises the `other =>` arm in `submit_with_retention_poll`'s poll loop.
#[tokio::test]
async fn winner_path_unexpected_get_transaction_status_returns_rpc_error() {
    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "winner-unexpected-status");

    let server = MockServer::start().await;
    mount_probe_and_signers(&server, &envelope).await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "sendTransaction"})))
        .respond_with(EchoIdResponder::new(json!({
            "hash": envelope.tx_hash_hex(),
            "status": "PENDING",
            "latestLedger": 1001,
            "latestLedgerCloseTime": "1699999999"
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // "DUPLICATE" is not a real poll status and exercises the `other` arm.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "DUPLICATE",
            "latestLedger": 1002,
            "latestLedgerCloseTime": "1700000001",
            "oldestLedger": 900,
            "ledgerRetentionWindow": 100
        })))
        .up_to_n_times(5)
        .mount(&server)
        .await;

    // Register a getHealth mock so the server does not return empty responses
    // if the poll loop happens to call getHealth before hitting the unexpected status.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getHealth"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "healthy",
            "latestLedger": 1002,
            "oldestLedger": 900,
            "ledgerRetentionWindow": 100
        })))
        .up_to_n_times(5)
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server.uri()).unwrap();

    let result = submit_transaction_idempotent(
        &client,
        signed_xdr,
        Duration::from_secs(30),
        TESTNET_PASSPHRASE,
        &store,
        RECORDED_AT_LEDGER,
    )
    .await;

    assert!(
        result.is_err(),
        "unexpected getTransaction status must return Err; got: {result:?}"
    );
    let err_str = format!("{:?}", result.unwrap_err());
    assert!(
        err_str.contains("DUPLICATE") || err_str.contains("unexpected"),
        "error must contain the unexpected status or 'unexpected'; got: {err_str}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Winner path: FAILED answer with a successful operation before the failure
// ─────────────────────────────────────────────────────────────────────────────

/// A FAILED answer whose first payment succeeded and second was underfunded
/// stores a `Failed` receipt with the underfunded payment's code, the same
/// code the returned error carries.
#[tokio::test]
async fn winner_path_failed_after_successful_payment_stores_insufficient_balance() {
    use stellar_xdr::{
        Limits, OperationResult, OperationResultTr, PaymentResult, TransactionResult,
        TransactionResultExt, TransactionResultResult, VecM, WriteXdr,
    };

    let envelope = build_signed_envelope();
    let signed_xdr = envelope.envelope_xdr();
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir, "winner-failed-second-op");

    let ops: VecM<OperationResult> = vec![
        OperationResult::OpInner(OperationResultTr::Payment(PaymentResult::Success)),
        OperationResult::OpInner(OperationResultTr::Payment(PaymentResult::Underfunded)),
    ]
    .try_into()
    .unwrap();
    let result_xdr_b64 = TransactionResult {
        fee_charged: 100,
        result: TransactionResultResult::TxFailed(ops),
        ext: TransactionResultExt::V0,
    }
    .to_xdr_base64(Limits::none())
    .unwrap();

    let server = MockServer::start().await;
    mount_probe_and_signers(&server, &envelope).await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "sendTransaction"})))
        .respond_with(EchoIdResponder::new(json!({
            "hash": envelope.tx_hash_hex(),
            "status": "PENDING",
            "latestLedger": 1001,
            "latestLedgerCloseTime": "1699999999"
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "FAILED",
            "txHash": envelope.tx_hash_hex(),
            "ledger": null,
            "createdAt": "1700000000",
            "envelopeXdr": null,
            "resultXdr": result_xdr_b64,
            "resultMetaXdr": null
        })))
        .up_to_n_times(5)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getHealth"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "healthy",
            "latestLedger": 1010,
            "oldestLedger": 50,
            "ledgerRetentionWindow": 960
        })))
        .up_to_n_times(5)
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server.uri()).unwrap();
    let err = submit_transaction_idempotent(
        &client,
        signed_xdr,
        Duration::from_secs(30),
        TESTNET_PASSPHRASE,
        &store,
        RECORDED_AT_LEDGER,
    )
    .await
    .expect_err("a FAILED answer must return an error");
    assert_eq!(err.code(), "ledger.insufficient_balance", "{err:?}");

    let receipt = store
        .get(&envelope_hash_for(signed_xdr))
        .unwrap()
        .expect("the failure must be recorded");
    assert!(
        matches!(&receipt.status, ReceiptStatus::Failed { code } if code == "ledger.insufficient_balance"),
        "{:?}",
        receipt.status
    );
}
