//! Tests for the `fetch_data_entry` XDR decoder.
//!
//! Mock RPC responses supply base64 `LedgerEntryData` XDR in the `xdr` field.
//! A full `LedgerEntry` holds `lastModifiedLedgerSeq`, `data` (the
//! `LedgerEntryData` union), and `ext`.
//! These tests exercise data-value decoding, rejection of an Account variant,
//! and an absent entry.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; assertions via unwrap/expect/panic are idiomatic in integration tests"
)]

use serde_json::json;
use stellar_agent_network::{StellarRpcClient, fetch_data_entry};
use stellar_agent_test_support::EchoIdResponder;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer};

// ─────────────────────────────────────────────────────────────────────────────
// Test account
// ─────────────────────────────────────────────────────────────────────────────

const TEST_ACCOUNT: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

// ─────────────────────────────────────────────────────────────────────────────
// Helpers: build LedgerKey and LedgerEntryData XDR
// ─────────────────────────────────────────────────────────────────────────────

use stellar_agent_test_support::xdr_fixtures::{data_entry_xdr, data_ledger_key_xdr};

/// Fixed Account entry data for the test that expects a Data entry.
const FUNDED_ACCOUNT_ENTRY_XDR: &str = "AAAAAAAAAABzdv3ojkzWHMD7KUoXhrPx0GH18vHKV0ZfqpMiEblG1gAAAFwVZH3YAAABdgAAAQgAAAAFAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAAAAAAAAAAADAAAAAAAOZYQAAAAAaJsIJQ==";

/// Verifies that `fetch_data_entry` returns the correct value from a
/// `LedgerEntryData::Data` RPC response.
#[tokio::test]
async fn fetch_data_entry_decodes_ledger_entry_data_correctly() {
    let mock_server = MockServer::start().await;

    let key_xdr = data_ledger_key_xdr(TEST_ACCOUNT, "config.memo_required");
    let entry_xdr = data_entry_xdr(TEST_ACCOUNT, "config.memo_required", b"1");

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(EchoIdResponder::new(json!({
            "entries": [
                {
                    "key": key_xdr,
                    "xdr": entry_xdr,
                    "lastModifiedLedgerSeq": 12345
                }
            ],
            "latestLedger": 99999
        })))
        .mount(&mock_server)
        .await;

    let client = StellarRpcClient::new(&mock_server.uri()).expect("mock server URL must be valid");
    let result = fetch_data_entry(&client, TEST_ACCOUNT, "config.memo_required")
        .await
        .expect("fetch_data_entry must succeed with a valid LedgerEntryData::Data response");

    assert_eq!(
        result,
        Some(b"1".to_vec()),
        "fetch_data_entry must return Some(b\"1\") for a data entry with value b\"1\""
    );
}

/// Verifies that `fetch_data_entry` returns `XdrCodecFailed` when the RPC
/// response contains the wrong `LedgerEntryData` variant (Account instead of Data).
#[tokio::test]
async fn fetch_data_entry_wrong_entry_type_returns_xdr_error() {
    let mock_server = MockServer::start().await;

    let key_xdr = data_ledger_key_xdr(TEST_ACCOUNT, "config.memo_required");
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(EchoIdResponder::new(json!({
            "entries": [
                {
                    "key": key_xdr,
                    "xdr": FUNDED_ACCOUNT_ENTRY_XDR,
                    "lastModifiedLedgerSeq": 12345
                }
            ],
            "latestLedger": 99999
        })))
        .mount(&mock_server)
        .await;

    let client = StellarRpcClient::new(&mock_server.uri()).expect("mock server URL must be valid");
    let result = fetch_data_entry(&client, TEST_ACCOUNT, "config.memo_required").await;

    assert!(
        result.is_err(),
        "fetch_data_entry must fail when the RPC returns the wrong LedgerEntryData variant"
    );

    let err = result.unwrap_err();
    assert_eq!(
        err.code(),
        "protocol.xdr_codec_failed",
        "expected XdrCodecFailed error code; got: {}",
        err.code()
    );
}

/// An RPC response with `entries: null` produces `None`.
#[tokio::test]
async fn fetch_data_entry_returns_none_when_entry_absent() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(EchoIdResponder::new(json!({
            "entries": null,
            "latestLedger": 99999
        })))
        .mount(&mock_server)
        .await;

    let client = StellarRpcClient::new(&mock_server.uri()).expect("mock server URL must be valid");
    let result = fetch_data_entry(&client, TEST_ACCOUNT, "config.memo_required")
        .await
        .expect("fetch_data_entry must succeed with no entries (returns None)");

    assert!(
        result.is_none(),
        "fetch_data_entry must return None when the RPC returns no entries"
    );
}
