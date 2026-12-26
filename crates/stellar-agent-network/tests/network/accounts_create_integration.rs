//! Mock library tests for account creation and Friendbot funding.
//!
//! Uses `wiremock` to serve deterministic JSON-RPC and HTTP responses without a
//! live Stellar network.
//!
//! # Coverage
//!
//! - `ClassicOpBuilder::create_account` produces a decodable `TransactionEnvelope`
//!   with the correct operation type (XDR round-trip).
//! - Friendbot funding checks the response hash and one GET request.
//! - Friendbot mainnet rejection: passphrase check returns `FriendbotMainnetForbidden`;
//!   wiremock sees zero requests.
//! - Sponsored mode: `ClassicOpBuilder::create_account` plus `attach_signature`
//!   plus `submit_transaction_and_wait` checks ledger 201 and a nonempty hash
//!   from the mock SUCCESS response.
//!
//! # JSON-RPC request-ID echoing
//!
//! The shared test-support `EchoIdResponder` copies each request ID into
//! its response so the RPC client can match them.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test; panics/unwraps/expects acceptable"
)]

use std::time::Duration;

use serde_json::json;
use stellar_agent_core::StellarAmount;
use stellar_agent_core::error::{NetworkError, WalletError};
use stellar_agent_network::builder::ClassicOpBuilder;
use stellar_agent_network::friendbot::fund_with_friendbot_allowing_loopback;
use stellar_agent_network::signing::envelope_signing::attach_signature;
use stellar_agent_network::signing::software::SoftwareSigningKey;
use stellar_agent_network::{
    FriendbotError, StellarRpcClient, fund_with_friendbot, submit_transaction_and_wait,
};
use stellar_agent_test_support::signed_envelope::{
    account_id_for_seed, get_network_result, ledger_entries_result_for,
};
use stellar_agent_test_support::{EchoIdResponder, SubmissionEchoResponder};
use stellar_xdr::{Limits, OperationBody, ReadXdr, TransactionEnvelope};
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures
// ─────────────────────────────────────────────────────────────────────────────

/// Seed for the sponsor source account. A public test fixture, never a
/// production key. The sponsor signs its own transaction, so the account the
/// ledger reports as signer is the one the seed derives.
const SPONSOR_SEED: [u8; 32] = [1u8; 32];

/// New account destination (arbitrary valid G-strkey).
const NEW_ACCOUNT: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

/// Mounts a mock matching any `POST /` on `mock_server` that reports `address`
/// as present for `fund_with_friendbot_allowing_loopback`'s post-funding verification poll.
async fn mount_account_present(mock_server: &MockServer, address: &str) {
    use stellar_agent_test_support::xdr_fixtures::{account_entry_xdr, account_ledger_key_xdr};

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(EchoIdResponder::new(json!({
            "entries": [
                {
                    "key": account_ledger_key_xdr(address),
                    "xdr": account_entry_xdr(address, 100_000_000_000, 0),
                    "lastModifiedLedgerSeq": 100
                }
            ],
            "latestLedger": 100
        })))
        .mount(mock_server)
        .await;
}

// ─────────────────────────────────────────────────────────────────────────────
// ClassicOpBuilder::create_account XDR round-trip
// ─────────────────────────────────────────────────────────────────────────────

/// `ClassicOpBuilder::create_account` produces a `TransactionEnvelope`
/// with a `CreateAccount` operation body.
#[test]
fn create_account_op_xdr_round_trip() {
    let sponsor = account_id_for_seed(SPONSOR_SEED);
    let mut builder = ClassicOpBuilder::new(&sponsor, 201, TESTNET_PASSPHRASE, 100);
    builder
        .create_account(NEW_ACCOUNT, StellarAmount::from_stroops(50_000_000))
        .expect("create_account must succeed");

    let xdr = builder.build().expect("build must succeed");

    let envelope = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none())
        .expect("must decode as a valid TransactionEnvelope");

    match &envelope {
        TransactionEnvelope::Tx(v1) => {
            let ops = &v1.tx.operations;
            assert_eq!(ops.len(), 1, "exactly one operation expected");
            assert!(
                matches!(ops[0].body, OperationBody::CreateAccount(_)),
                "operation body must be CreateAccount"
            );
        }
        other => panic!("expected TransactionEnvelope::Tx, got: {other:?}"),
    }
}

/// `create_account` rejects an invalid destination.
#[test]
fn create_account_invalid_destination_returns_error() {
    let sponsor = account_id_for_seed(SPONSOR_SEED);
    let mut builder = ClassicOpBuilder::new(&sponsor, 201, TESTNET_PASSPHRASE, 100);
    let result = builder.create_account("NOTASTRKEY", StellarAmount::from_stroops(50_000_000));
    assert!(result.is_err(), "invalid destination must fail");
}

// ─────────────────────────────────────────────────────────────────────────────
// Friendbot funding with a mock response
// ─────────────────────────────────────────────────────────────────────────────

/// Friendbot mode with a mocked 200 response.
///
/// Asserts that `FriendbotResult.tx_hash` matches the mocked hash and the
/// wiremock server receives exactly one GET request.
#[tokio::test]
async fn friendbot_mode_happy_path() {
    let mock_server = MockServer::start().await;

    let expected_hash = "def456abc123def456abc123def456abc123def456abc123def456abc123def4";

    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "hash": expected_hash,
            "_links": {}
        })))
        .expect(1)
        .mount(&mock_server)
        .await;
    mount_account_present(&mock_server, NEW_ACCOUNT).await;

    let result = fund_with_friendbot_allowing_loopback(
        &mock_server.uri(),
        NEW_ACCOUNT,
        TESTNET_PASSPHRASE,
        &mock_server.uri(),
    )
    .await
    .expect("fund_with_friendbot_allowing_loopback must succeed for a mocked 200 response");

    assert_eq!(
        result.tx_hash, expected_hash,
        "tx_hash must match the mocked response"
    );
    assert_eq!(result.account_id, NEW_ACCOUNT, "account_id must echo");
    mock_server.verify().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Friendbot mainnet rejection before HTTP requests
// ─────────────────────────────────────────────────────────────────────────────

/// Friendbot mainnet passphrase is rejected before any HTTP call.
///
/// Asserts `FriendbotMainnetForbidden` and that the wiremock server receives
/// zero requests.
#[tokio::test]
async fn friendbot_mainnet_rejected_zero_http_requests() {
    let mock_server = MockServer::start().await;

    let result = fund_with_friendbot(
        &mock_server.uri(),
        NEW_ACCOUNT,
        MAINNET_PASSPHRASE,
        &mock_server.uri(),
    )
    .await;

    assert!(
        matches!(
            result,
            Err(FriendbotError {
                error: WalletError::Network(NetworkError::FriendbotMainnetForbidden),
                request_sent: false,
            })
        ),
        "expected FriendbotMainnetForbidden, got: {result:?}"
    );

    mock_server.verify().await;
    assert!(
        mock_server
            .received_requests()
            .await
            .expect("wiremock request log")
            .is_empty(),
        "friendbot mainnet refusal must issue zero HTTP requests"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Sponsored creation with mock submission
// ─────────────────────────────────────────────────────────────────────────────

/// Sponsored mode: `ClassicOpBuilder::create_account` → sign →
/// `submit_transaction_and_wait` with mocked `getNetwork`,
/// `getLedgerEntries`, `sendTransaction`, and `getTransaction SUCCESS`
/// responses.
///
/// The sponsor account sequence number is set statically (201) so the build
/// step needs no sequence lookup.
#[tokio::test]
async fn sponsored_create_account_mock_pipeline() {
    let mock_server = MockServer::start().await;

    let sponsor = account_id_for_seed(SPONSOR_SEED);
    let mut builder = ClassicOpBuilder::new(&sponsor, 201, TESTNET_PASSPHRASE, 100);
    builder
        .create_account(NEW_ACCOUNT, StellarAmount::from_stroops(50_000_000))
        .expect("create_account must succeed");
    let unsigned_xdr = builder.build().expect("build must succeed");

    // The sponsor account signs with its own key, so the signer set the ledger
    // reports for it accounts for the envelope's only signature.
    let signer = SoftwareSigningKey::new_from_bytes(SPONSOR_SEED);
    let signed_xdr = attach_signature(&unsigned_xdr, &signer, TESTNET_PASSPHRASE)
        .await
        .expect("attach_signature must succeed");

    // The endpoint identity probe precedes submission.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getNetwork"})))
        .respond_with(EchoIdResponder::new(get_network_result(TESTNET_PASSPHRASE)))
        .mount(&mock_server)
        .await;

    // The source account's signer set authorizes the sponsor's signature.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getLedgerEntries"})))
        .respond_with(EchoIdResponder::new(ledger_entries_result_for(&[&sponsor])))
        .mount(&mock_server)
        .await;

    // The responder fills `hash` from the submitted transaction.
    let send_result = json!({
        "hash": "",
        "status": "PENDING",
        "latestLedger": 200,
        "latestLedgerCloseTime": "1234567890",
    });
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "sendTransaction"})))
        .respond_with(SubmissionEchoResponder::new(
            send_result,
            TESTNET_PASSPHRASE,
        ))
        .up_to_n_times(1)
        .mount(&mock_server)
        .await;

    let get_result = json!({
        "status": "SUCCESS",
        "txHash": "",
        "ledger": 201,
    });
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(SubmissionEchoResponder::new(get_result, TESTNET_PASSPHRASE))
        .up_to_n_times(1)
        .mount(&mock_server)
        .await;

    let client = StellarRpcClient::new(&mock_server.uri()).expect("client must init");
    let result = submit_transaction_and_wait(
        &client,
        &signed_xdr,
        Duration::from_secs(30),
        TESTNET_PASSPHRASE,
        None,
        None,
    )
    .await
    .expect("submit_transaction_and_wait must succeed");

    assert_eq!(result.ledger, 201, "ledger must match mocked response");
    assert!(!result.tx_hash.is_empty(), "tx_hash must be non-empty");
}
