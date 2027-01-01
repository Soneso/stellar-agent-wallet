//! Offline tests for `init_pool`.
//!
//! Uses a `wiremock` mock RPC server to avoid any live network dependency.
//! The mock answers the endpoint-identity probe (`getNetwork`) and the
//! signer-set fetch (`getLedgerEntries`) that precede the send, then returns a
//! JSON-RPC `sendTransaction` PENDING response followed by a `getTransaction`
//! SUCCESS response, reproducing the submit-and-confirm flow that `init_pool`
//! calls via `submit_transaction_and_wait`.
//!
//! Validation-error paths (N=0, N>MAX, mismatched signers/indices) return
//! before any RPC call, so no mock server is needed for those cases.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test-only; panics and unwraps acceptable in integration tests"
)]

mod common;
use std::sync::LazyLock;
use std::time::Duration;

use serde_json::json;
use stellar_agent_network::signing::Signer;
use stellar_agent_network::{SoftwareSigningKey, StellarRpcClient};
use stellar_agent_pool::PoolError;
use stellar_agent_pool::init::{InitParams, assert_sandwich_structure, init_pool};
use stellar_agent_pool::pool::ChannelPool;
use stellar_agent_test_support::signed_envelope::{
    account_id_for_seed, get_network_result, ledger_entries_result_for,
};
use stellar_agent_test_support::{EchoIdResponder, SubmissionEchoResponder};
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const FEE_PER_OP: u32 = 100;
const TEST_SUBMIT_TIMEOUT: Duration = Duration::from_secs(120);

// ─────────────────────────────────────────────────────────────────────────────
// The funder and channel accounts, each derived from the seed of the key that
// signs for it. The submit layer verifies every signature against the signer
// set of the account it answers for, so an account and its signing key must be
// the same key; a strkey chosen independently of the seed cannot satisfy that.
const FUNDER_SEED: [u8; 32] = [1u8; 32];
const CHANNEL_SEED_1: [u8; 32] = [2u8; 32];
const CHANNEL_SEED_2: [u8; 32] = [3u8; 32];

static FUNDER_KEY: LazyLock<String> = LazyLock::new(|| account_id_for_seed(FUNDER_SEED));
static CHANNEL_KEY_1: LazyLock<String> = LazyLock::new(|| account_id_for_seed(CHANNEL_SEED_1));
static CHANNEL_KEY_2: LazyLock<String> = LazyLock::new(|| account_id_for_seed(CHANNEL_SEED_2));

// ─────────────────────────────────────────────────────────────────────────────
// Validation errors — no RPC needed
// ─────────────────────────────────────────────────────────────────────────────

/// The mainnet check precedes the channel count check.
#[tokio::test]
async fn init_pool_n0_returns_size_out_of_range() {
    for (url, network_passphrase, mainnet) in [
        ("http://127.0.0.1:1", TESTNET_PASSPHRASE, false),
        ("http://pubnet.localhost:1", TESTNET_PASSPHRASE, true),
        (
            "http://127.0.0.1:1",
            stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
            true,
        ),
    ] {
        let client = StellarRpcClient::new(url).expect("URL parses");
        let funder_key = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);

        let recording = crate::common::RecorderFixture::new();

        let params = InitParams {
            attempt: 0,
            timeout: TEST_SUBMIT_TIMEOUT,

            recorder: &recording.recorder(),
            funder_strkey: FUNDER_KEY.as_str(),
            funder_sequence: 100,
            funder_signer: &funder_key as &dyn Signer,
            channel_signers: vec![],
            channel_strkeys: vec![],
            channel_indices: vec![],
            network_passphrase,
            fee_per_op: FEE_PER_OP,
        };

        let result = init_pool(&client, params).await;
        if mainnet {
            assert!(matches!(
                result,
                Err(PoolError::Wallet(stellar_agent_core::WalletError::Network(
                    stellar_agent_core::error::NetworkError::MainnetWriteForbidden
                )))
            ));
        } else {
            assert!(matches!(result, Err(PoolError::SizeOutOfRange)));
        }
    }
}

/// N > MAX_SIZE is rejected with `SizeOutOfRange` before any RPC call.
#[tokio::test]
async fn init_pool_n_exceeds_max_returns_size_out_of_range() {
    let client = StellarRpcClient::new("http://127.0.0.1:1").expect("URL parses");
    let funder_key = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);

    let n = ChannelPool::MAX_SIZE + 1; // 20
    let channel_strkeys: Vec<String> = (0..n).map(|_| CHANNEL_KEY_1.clone()).collect();
    let channel_signers: Vec<SoftwareSigningKey> = (0..n as u8)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[0] = i + 2;
            SoftwareSigningKey::new_from_bytes(seed)
        })
        .collect();
    let channel_indices: Vec<u32> = (1..=n as u32).collect();

    let recording = crate::common::RecorderFixture::new();

    let params = InitParams {
        attempt: 0,
        timeout: TEST_SUBMIT_TIMEOUT,

        recorder: &recording.recorder(),
        funder_strkey: FUNDER_KEY.as_str(),
        funder_sequence: 100,
        funder_signer: &funder_key as &dyn Signer,
        channel_signers,
        channel_strkeys,
        channel_indices,
        network_passphrase: TESTNET_PASSPHRASE,
        fee_per_op: FEE_PER_OP,
    };

    match init_pool(&client, params).await {
        Err(PoolError::SizeOutOfRange) => {}
        Err(e) => panic!("expected SizeOutOfRange, got Err: {e}"),
        Ok(_) => panic!("expected SizeOutOfRange, got Ok"),
    }
}

/// `channel_signers.len()` != `channel_strkeys.len()` → `InitFailed`.
#[tokio::test]
async fn init_pool_signers_len_mismatch_returns_init_failed() {
    let client = StellarRpcClient::new("http://127.0.0.1:1").expect("URL parses");
    let funder_key = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);

    let recording = crate::common::RecorderFixture::new();

    let params = InitParams {
        attempt: 0,
        timeout: TEST_SUBMIT_TIMEOUT,

        recorder: &recording.recorder(),
        funder_strkey: FUNDER_KEY.as_str(),
        funder_sequence: 100,
        funder_signer: &funder_key as &dyn Signer,
        // 2 strkeys, only 1 signer.
        channel_strkeys: vec![CHANNEL_KEY_1.clone(), CHANNEL_KEY_2.clone()],
        channel_signers: vec![SoftwareSigningKey::new_from_bytes(CHANNEL_SEED_1)],
        channel_indices: vec![1, 2],
        network_passphrase: TESTNET_PASSPHRASE,
        fee_per_op: FEE_PER_OP,
    };

    match init_pool(&client, params).await {
        Err(PoolError::InitFailed { .. }) => {}
        Err(e) => panic!("expected InitFailed for signer mismatch, got Err: {e}"),
        Ok(_) => panic!("expected InitFailed for signer mismatch, got Ok"),
    }
}

/// A funder sequence without a successor → `InitFailed` that names the cause.
#[tokio::test]
async fn init_pool_highest_funder_sequence_returns_init_failed() {
    let client = StellarRpcClient::new("http://127.0.0.1:1").expect("URL parses");
    let funder_key = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);
    let recording = crate::common::RecorderFixture::new();

    let params = InitParams {
        attempt: 0,
        timeout: TEST_SUBMIT_TIMEOUT,

        recorder: &recording.recorder(),
        funder_strkey: FUNDER_KEY.as_str(),
        funder_sequence: i64::MAX,
        funder_signer: &funder_key as &dyn Signer,
        channel_strkeys: vec![CHANNEL_KEY_1.clone()],
        channel_signers: vec![SoftwareSigningKey::new_from_bytes(CHANNEL_SEED_1)],
        channel_indices: vec![1],
        network_passphrase: TESTNET_PASSPHRASE,
        fee_per_op: FEE_PER_OP,
    };

    match init_pool(&client, params).await {
        Err(PoolError::InitFailed { detail }) => assert!(
            detail.contains("the source account's sequence has no successor"),
            "{detail}"
        ),
        Err(e) => panic!("expected InitFailed for the highest sequence, got Err: {e}"),
        Ok(_) => panic!("expected InitFailed for the highest sequence, got Ok"),
    }
}

/// `channel_indices.len()` != `channel_strkeys.len()` → `InitFailed`.
#[tokio::test]
async fn init_pool_indices_len_mismatch_returns_init_failed() {
    let client = StellarRpcClient::new("http://127.0.0.1:1").expect("URL parses");
    let funder_key = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);

    let recording = crate::common::RecorderFixture::new();

    let params = InitParams {
        attempt: 0,
        timeout: TEST_SUBMIT_TIMEOUT,

        recorder: &recording.recorder(),
        funder_strkey: FUNDER_KEY.as_str(),
        funder_sequence: 100,
        funder_signer: &funder_key as &dyn Signer,
        // 2 strkeys + 2 signers, but only 1 index.
        channel_strkeys: vec![CHANNEL_KEY_1.clone(), CHANNEL_KEY_2.clone()],
        channel_signers: vec![
            SoftwareSigningKey::new_from_bytes(CHANNEL_SEED_1),
            SoftwareSigningKey::new_from_bytes(CHANNEL_SEED_2),
        ],
        channel_indices: vec![1], // too few
        network_passphrase: TESTNET_PASSPHRASE,
        fee_per_op: FEE_PER_OP,
    };

    match init_pool(&client, params).await {
        Err(PoolError::InitFailed { .. }) => {}
        Err(e) => panic!("expected InitFailed for index mismatch, got Err: {e}"),
        Ok(_) => panic!("expected InitFailed for index mismatch, got Ok"),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Success path — N=2 with wiremock
// ─────────────────────────────────────────────────────────────────────────────

/// `init_pool` succeeds with N=2 channels against a mock RPC server.
///
/// Asserts:
/// - `InitResult.channel_records.len() == 2` with the correct strkeys.
/// - `tx_hash` is non-empty.
/// - `ledger` is the value returned by the mock.
/// - The submitted envelope has the correct CAP-33 sandwich structure
///   (verified by decoding the captured request body and calling
///   `assert_sandwich_structure`).
#[tokio::test]
async fn init_pool_n2_success_submits_valid_sandwich() {
    use serde_json::Value;
    use std::sync::{Arc, Mutex};
    use wiremock::{Request, Respond};

    // ── Capture sendTransaction bodies so we can inspect the envelope XDR ──
    let captured: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    struct CapturingResponder {
        result: Value,
        captured: Arc<Mutex<Vec<Value>>>,
    }
    impl Respond for CapturingResponder {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            if let Ok(body) = serde_json::from_slice::<Value>(&request.body)
                && let Ok(mut g) = self.captured.lock()
            {
                g.push(body);
            }
            let body = serde_json::from_slice::<Value>(&request.body).unwrap_or_else(|_| json!({}));
            let id = body.get("id").cloned().unwrap_or_else(|| json!(1));
            // A real endpoint answers `sendTransaction` with the hash of the
            // transaction it was handed, and the submitting wallet refuses a
            // hash that does not describe what it signed.
            let mut result = self.result.clone();
            if body.get("method").and_then(Value::as_str) == Some("sendTransaction")
                && let Some(object) = result.as_object_mut()
            {
                object.insert(
                    "hash".to_owned(),
                    json!(stellar_agent_test_support::send_transaction_hash_hex(
                        &body,
                        TESTNET_PASSPHRASE
                    )),
                );
            }
            ResponseTemplate::new(200)
                .set_body_json(json!({"jsonrpc":"2.0","id":id,"result":result}))
                .insert_header("content-type", "application/json")
        }
    }

    let server = MockServer::start().await;
    let tx_hash = "b".repeat(64);

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getNetwork"})))
        .respond_with(EchoIdResponder::new(get_network_result(TESTNET_PASSPHRASE)))
        .mount(&server)
        .await;

    // The ledger as it stands before the sandwich is applied: the funder is
    // the only account that exists, each with its own master key as sole
    // signer. The channel accounts are created by this very transaction.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getLedgerEntries"})))
        .respond_with(EchoIdResponder::new(ledger_entries_result_for(&[
            FUNDER_KEY.as_str(),
        ])))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "sendTransaction"})))
        .respond_with(CapturingResponder {
            result: json!({
                "hash": tx_hash,
                "status": "PENDING",
                "latestLedger": 1000,
                "latestLedgerCloseTime": "1234567890"
            }),
            captured: Arc::clone(&captured),
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "SUCCESS",
            "ledger": 1005,
            "txHash": tx_hash
        })))
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server.uri()).expect("mock URL must be valid");

    let funder_signer = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);
    let ch1_signer = SoftwareSigningKey::new_from_bytes(CHANNEL_SEED_1);
    let ch2_signer = SoftwareSigningKey::new_from_bytes(CHANNEL_SEED_2);

    let channel_strkeys = vec![CHANNEL_KEY_1.clone(), CHANNEL_KEY_2.clone()];
    let channel_indices = vec![1u32, 2u32];

    let recording = crate::common::RecorderFixture::new();

    let params = InitParams {
        attempt: 0,
        timeout: TEST_SUBMIT_TIMEOUT,

        recorder: &recording.recorder(),
        funder_strkey: FUNDER_KEY.as_str(),
        funder_sequence: 500,
        funder_signer: &funder_signer as &dyn Signer,
        channel_signers: vec![ch1_signer, ch2_signer],
        channel_strkeys: channel_strkeys.clone(),
        channel_indices: channel_indices.clone(),
        network_passphrase: TESTNET_PASSPHRASE,
        fee_per_op: FEE_PER_OP,
    };

    let result = init_pool(&client, params)
        .await
        .expect("init_pool must succeed against mock RPC");

    let rows = std::fs::read_to_string(&recording.profile.audit_log_path).unwrap();
    // The reported success writes no submitted row: the pending row stays
    // open.
    assert!(rows.contains("value_action_pending"));
    assert!(!rows.contains("value_action_submitted"));
    assert!(rows.contains(&stellar_agent_network::redact_tx_hash(&result.tx_hash)));
    assert_eq!(
        recording.receipts.all().unwrap()[0].status,
        stellar_agent_core::profile::receipt::ReceiptStatus::Success
    );

    // ── Structural assertions on InitResult ──────────────────────────────────
    assert_eq!(
        result.channel_records.len(),
        2,
        "InitResult must contain 2 channel records"
    );
    assert_eq!(
        result.channel_records[0].index, 1,
        "first channel record index must be 1"
    );
    assert_eq!(
        result.channel_records[0].public_key, *CHANNEL_KEY_1,
        "first channel public key must match"
    );
    assert_eq!(
        result.channel_records[1].index, 2,
        "second channel record index must be 2"
    );
    assert_eq!(
        result.channel_records[1].public_key, *CHANNEL_KEY_2,
        "second channel public key must match"
    );
    assert!(!result.tx_hash.is_empty(), "tx_hash must be non-empty");
    assert_eq!(
        result.ledger, 1005,
        "ledger must match mock getTransaction response"
    );

    // ── Sandwich structure verification ──────────────────────────────────────
    // Extract the submitted envelope XDR from the captured sendTransaction body.
    let bodies = captured.lock().expect("captured lock");
    let send_body = bodies
        .iter()
        .find(|v| v.get("method").and_then(|m| m.as_str()) == Some("sendTransaction"))
        .expect("must have captured at least one sendTransaction body");

    let envelope_xdr = send_body["params"]["transaction"]
        .as_str()
        .expect("params.transaction must be a base64-XDR string");

    assert_sandwich_structure(envelope_xdr, FUNDER_KEY.as_str(), &channel_strkeys)
        .expect("submitted envelope must have valid N=2 CAP-33 sandwich structure");
    assert_eq!(
        envelope_fee(envelope_xdr),
        FEE_PER_OP * 6,
        "the fee is the per-operation fee once per operation"
    );
}

/// `init_pool` with N=1 against a mock RPC server succeeds and produces a
/// single-channel `InitResult`.
#[tokio::test]
async fn init_pool_n1_success_single_channel() {
    let server = MockServer::start().await;
    let tx_hash = "c".repeat(64);

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getNetwork"})))
        .respond_with(EchoIdResponder::new(get_network_result(TESTNET_PASSPHRASE)))
        .mount(&server)
        .await;

    // The ledger as it stands before the sandwich is applied: the funder is
    // the only account that exists, each with its own master key as sole
    // signer. The channel accounts are created by this very transaction.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getLedgerEntries"})))
        .respond_with(EchoIdResponder::new(ledger_entries_result_for(&[
            FUNDER_KEY.as_str(),
        ])))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "sendTransaction"})))
        .respond_with(SubmissionEchoResponder::new(
            json!({
                "hash": tx_hash,
                "status": "PENDING",
                "latestLedger": 1000,
                "latestLedgerCloseTime": "1234567890"
            }),
            TESTNET_PASSPHRASE,
        ))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(EchoIdResponder::new(json!({
            "status": "SUCCESS",
            "ledger": 2000,
            "txHash": tx_hash
        })))
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server.uri()).expect("mock URL must be valid");

    let funder_signer = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);
    let ch_signer = SoftwareSigningKey::new_from_bytes(CHANNEL_SEED_1);

    let recording = crate::common::RecorderFixture::new();

    let params = InitParams {
        attempt: 0,
        timeout: TEST_SUBMIT_TIMEOUT,

        recorder: &recording.recorder(),
        funder_strkey: FUNDER_KEY.as_str(),
        funder_sequence: 200,
        funder_signer: &funder_signer as &dyn Signer,
        channel_signers: vec![ch_signer],
        channel_strkeys: vec![CHANNEL_KEY_1.clone()],
        channel_indices: vec![1],
        network_passphrase: TESTNET_PASSPHRASE,
        fee_per_op: FEE_PER_OP,
    };

    let result = init_pool(&client, params)
        .await
        .expect("init_pool must succeed for N=1");

    assert_eq!(result.channel_records.len(), 1);
    assert_eq!(result.channel_records[0].index, 1);
    assert_eq!(result.channel_records[0].public_key, *CHANNEL_KEY_1);
    assert_eq!(result.ledger, 2000);
}

// ─────────────────────────────────────────────────────────────────────────────
// RPC error after dispatch
// ─────────────────────────────────────────────────────────────────────────────

/// An HTTP 500 after dispatch leaves the submission outcome unknown.
///
/// The endpoint answers the identity probe and the signer-set fetch so the
/// submission reaches the send step; the 500 lands only on `sendTransaction`,
/// which is the network rejection this test is about. A blanket 500 would be
/// consumed by the probe and never exercise the send path at all.
#[tokio::test]
async fn init_pool_rpc_error_keeps_the_pending_submission() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getNetwork"})))
        .respond_with(EchoIdResponder::new(get_network_result(TESTNET_PASSPHRASE)))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getLedgerEntries"})))
        .respond_with(EchoIdResponder::new(ledger_entries_result_for(&[
            FUNDER_KEY.as_str(),
        ])))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "sendTransaction"})))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let client = StellarRpcClient::new(&server.uri()).expect("mock URL must be valid");
    let funder_signer = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);
    let ch_signer = SoftwareSigningKey::new_from_bytes(CHANNEL_SEED_1);

    let recording = crate::common::RecorderFixture::new();

    let params = InitParams {
        attempt: 0,
        timeout: TEST_SUBMIT_TIMEOUT,

        recorder: &recording.recorder(),
        funder_strkey: FUNDER_KEY.as_str(),
        funder_sequence: 100,
        funder_signer: &funder_signer as &dyn Signer,
        channel_signers: vec![ch_signer],
        channel_strkeys: vec![CHANNEL_KEY_1.clone()],
        channel_indices: vec![1],
        network_passphrase: TESTNET_PASSPHRASE,
        fee_per_op: FEE_PER_OP,
    };

    recording.assert_timeout(
        init_pool(&client, params).await,
        TEST_SUBMIT_TIMEOUT.as_secs(),
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Invalid channel strkey — builder error paths
// ─────────────────────────────────────────────────────────────────────────────

/// `init_pool` with an invalid channel G-strkey returns `InitFailed`.
///
/// The invalid strkey is passed as `channel_strkeys[0]`.  After the N and
/// length checks pass, the builder's `begin_sponsoring_future_reserves` call
/// parses the strkey and fails because "INVALID-KEY" is not a valid G-strkey.
/// This triggers the `map_err` closure at the `begin_sponsoring_future_reserves`
/// call site inside `init_pool`.
#[tokio::test]
async fn init_pool_invalid_channel_strkey_returns_init_failed() {
    // Use a loopback URL: init_pool must return before any network call.
    let client = StellarRpcClient::new("http://127.0.0.1:1").expect("URL parses");
    let funder_signer = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);
    let ch_signer = SoftwareSigningKey::new_from_bytes(CHANNEL_SEED_1);

    let recording = crate::common::RecorderFixture::new();

    let params = InitParams {
        attempt: 0,
        timeout: TEST_SUBMIT_TIMEOUT,

        recorder: &recording.recorder(),
        funder_strkey: FUNDER_KEY.as_str(),
        funder_sequence: 100,
        funder_signer: &funder_signer as &dyn Signer,
        channel_signers: vec![ch_signer],
        // Invalid G-strkey: builder validation must catch this.
        channel_strkeys: vec!["INVALID-CHANNEL-KEY".to_owned()],
        channel_indices: vec![1],
        network_passphrase: TESTNET_PASSPHRASE,
        fee_per_op: FEE_PER_OP,
    };

    match init_pool(&client, params).await {
        Err(PoolError::InitFailed { detail }) => {
            assert!(
                detail.contains("begin_sponsoring_future_reserves") || detail.contains("failed"),
                "error detail must mention the builder failure; got: {detail}"
            );
        }
        Err(e) => panic!("expected InitFailed for invalid strkey, got Err: {e}"),
        Ok(_) => panic!("expected InitFailed for invalid strkey, got Ok"),
    }
}

/// A timed-out initialization retains its receipt and the hash-bearing pending
/// row; the same named reconciliation used by tx status settles that receipt.
#[tokio::test]
#[serial_test::serial]
async fn timed_out_initialization_is_recorded_and_reconcilable() {
    crate::common::install_keyring();
    let rpc = MockServer::start().await;
    Mock::given(body_partial_json(json!({"method":"getNetwork"})))
        .respond_with(EchoIdResponder::new(get_network_result(TESTNET_PASSPHRASE)))
        .mount(&rpc)
        .await;
    Mock::given(body_partial_json(json!({"method":"getLedgerEntries"})))
        .respond_with(EchoIdResponder::new(ledger_entries_result_for(&[
            FUNDER_KEY.as_str(),
        ])))
        .mount(&rpc)
        .await;
    Mock::given(body_partial_json(json!({"method":"sendTransaction"})))
        .respond_with(SubmissionEchoResponder::new(json!({"hash":"","status":"PENDING","latestLedger":1000,"latestLedgerCloseTime":"1700000000"}), TESTNET_PASSPHRASE)).expect(1).mount(&rpc).await;
    let pending = Mock::given(body_partial_json(json!({"method":"getTransaction"})))
        .respond_with(EchoIdResponder::new(json!({"status":"NOT_FOUND"})))
        .mount_as_scoped(&rpc)
        .await;
    let fixture = common::RecorderFixture::new();
    let recorder = fixture.recorder();
    let funder = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);
    let client = StellarRpcClient::new(&rpc.uri()).unwrap();
    let params = InitParams {
        attempt: 0,
        timeout: TEST_SUBMIT_TIMEOUT,
        funder_strkey: FUNDER_KEY.as_str(),
        funder_sequence: 100,
        funder_signer: &funder,
        channel_signers: vec![SoftwareSigningKey::new_from_bytes(CHANNEL_SEED_1)],
        channel_strkeys: vec![CHANNEL_KEY_1.clone()],
        channel_indices: vec![1],
        network_passphrase: TESTNET_PASSPHRASE,
        fee_per_op: 100,
        recorder: &recorder,
    };
    let error = common::expire_confirmation(init_pool(&client, params), &rpc)
        .await
        .err()
        .unwrap();
    assert!(
        error.to_string().contains("not confirmed within 120s"),
        "{error}"
    );
    let records = fixture.receipts.all().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].status,
        stellar_agent_core::profile::receipt::ReceiptStatus::Pending
    );
    let rows = std::fs::read_to_string(&fixture.profile.audit_log_path).unwrap();
    assert!(rows.contains("value_action_pending"));
    assert!(rows.contains(&stellar_agent_network::redact_tx_hash(&records[0].tx_hash)));
    drop(pending);
    Mock::given(body_partial_json(json!({"method":"getTransaction"})))
        .respond_with(SubmissionEchoResponder::new(
            json!({"txHash":"","status":"SUCCESS","ledger":1001,"createdAt":"1700000001"}),
            TESTNET_PASSPHRASE,
        ))
        .mount(&rpc)
        .await;
    stellar_agent_network::policy_state::PersistedWindowStore::at_path(
        fixture.dir.path().join("window"),
    )
    .reconcile_one(
        &fixture.profile,
        &client,
        Some(&fixture.receipts),
        &records[0].envelope_hash,
        1_700_000_002_000,
    )
    .await
    .unwrap();
    assert_eq!(
        fixture
            .receipts
            .get(&records[0].envelope_hash)
            .unwrap()
            .unwrap()
            .status,
        stellar_agent_core::profile::receipt::ReceiptStatus::Success
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Transaction fee of the submitted sandwich
// ─────────────────────────────────────────────────────────────────────────────

/// The `Transaction.fee` of a base64 v1 envelope.
fn envelope_fee(envelope_xdr: &str) -> u32 {
    use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};
    match TransactionEnvelope::from_xdr_base64(envelope_xdr, Limits::none()).unwrap() {
        TransactionEnvelope::Tx(v1) => v1.tx.fee,
        other => panic!("expected a v1 envelope, got {other:?}"),
    }
}

/// Answers `sendTransaction` with the hash of the submitted transaction and
/// keeps each submitted envelope.
struct SendCapture {
    sent: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl wiremock::Respond for SendCapture {
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        self.sent
            .lock()
            .unwrap()
            .push(body["params"]["transaction"].as_str().unwrap().to_owned());
        ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": body["id"],
            "result": {
                "hash": stellar_agent_test_support::send_transaction_hash_hex(
                    &body,
                    TESTNET_PASSPHRASE
                ),
                "status": "PENDING",
                "latestLedger": 1000,
                "latestLedgerCloseTime": "1234567890"
            }
        }))
    }
}

/// Runs production `init_pool` for `n` channels at `fee_per_op` against a
/// loopback endpoint and returns the fee of the transaction it submitted.
async fn submitted_fee(n: u8, fee_per_op: u32) -> u32 {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "getNetwork"})))
        .respond_with(EchoIdResponder::new(get_network_result(TESTNET_PASSPHRASE)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "getLedgerEntries"})))
        .respond_with(EchoIdResponder::new(ledger_entries_result_for(&[
            FUNDER_KEY.as_str(),
        ])))
        .mount(&server)
        .await;
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "sendTransaction"})))
        .respond_with(SendCapture {
            sent: std::sync::Arc::clone(&sent),
        })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(SubmissionEchoResponder::new(
            json!({"txHash": "", "status": "SUCCESS", "ledger": 1001}),
            TESTNET_PASSPHRASE,
        ))
        .mount(&server)
        .await;
    let seeds: Vec<[u8; 32]> = (0..n).map(|i| [i + 2; 32]).collect();
    let recording = crate::common::RecorderFixture::new();
    let funder_signer = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);
    let params = InitParams {
        attempt: 0,
        timeout: TEST_SUBMIT_TIMEOUT,
        recorder: &recording.recorder(),
        funder_strkey: FUNDER_KEY.as_str(),
        funder_sequence: 700,
        funder_signer: &funder_signer as &dyn Signer,
        channel_signers: seeds
            .iter()
            .map(|seed| SoftwareSigningKey::new_from_bytes(*seed))
            .collect(),
        channel_strkeys: seeds
            .iter()
            .map(|seed| account_id_for_seed(*seed))
            .collect(),
        channel_indices: (1..=u32::from(n)).collect(),
        network_passphrase: TESTNET_PASSPHRASE,
        fee_per_op,
    };
    init_pool(&StellarRpcClient::new(&server.uri()).unwrap(), params)
        .await
        .expect("init_pool must submit and confirm");
    let sent = sent.lock().unwrap();
    assert_eq!(sent.len(), 1, "exactly one sandwich is submitted");
    envelope_fee(&sent[0])
}

/// One channel is three operations: the fee is the per-operation fee three times.
#[tokio::test]
async fn init_pool_fee_for_one_channel_is_three_operations() {
    assert_eq!(submitted_fee(1, FEE_PER_OP).await, 300);
}

/// Nineteen channels, the maximum, are 57 operations.
#[tokio::test]
async fn init_pool_fee_for_nineteen_channels_is_fifty_seven_operations() {
    assert_eq!(submitted_fee(19, FEE_PER_OP).await, 5_700);
}

/// A per-operation fee whose product with the operation count exceeds `u32`
/// refuses before any request.
#[tokio::test]
async fn init_pool_fee_overflow_refuses_before_any_request() {
    let server = MockServer::start().await;
    let recording = std::sync::Arc::new(crate::common::RecorderFixture::new());
    let task_recording = std::sync::Arc::clone(&recording);
    let uri = server.uri();
    let fee_per_op = u32::MAX / 3 + 1;
    let completed = tokio::spawn(async move {
        let funder_signer = SoftwareSigningKey::new_from_bytes(FUNDER_SEED);
        let params = InitParams {
            attempt: 0,
            timeout: TEST_SUBMIT_TIMEOUT,
            recorder: &task_recording.recorder(),
            funder_strkey: FUNDER_KEY.as_str(),
            funder_sequence: 700,
            funder_signer: &funder_signer as &dyn Signer,
            channel_signers: vec![SoftwareSigningKey::new_from_bytes(CHANNEL_SEED_1)],
            channel_strkeys: vec![CHANNEL_KEY_1.clone()],
            channel_indices: vec![1],
            network_passphrase: TESTNET_PASSPHRASE,
            fee_per_op,
        };
        init_pool(&StellarRpcClient::new(&uri).unwrap(), params).await
    })
    .await;
    assert!(
        completed.is_ok(),
        "init_pool must complete without panicking"
    );
    let result = completed.unwrap().map(|_| ());
    assert!(
        matches!(result, Err(PoolError::FeeOverflow { op_count: 3 })),
        "init_pool must return FeeOverflow with the operation count; got {result:?}"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
    assert!(recording.receipts.all().unwrap().is_empty());
}
