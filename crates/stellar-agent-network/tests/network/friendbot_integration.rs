//! Friendbot integration tests using local wiremock servers.
//!
//! The faucet request is HTTP GET; successful funding also needs a
//! `getLedgerEntries` POST response with the request ID echoed by `EchoIdResponder`.
//! Success cases use `fund_with_friendbot_allowing_loopback`; mainnet and
//! URL-policy refusal cases use `fund_with_friendbot`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; assertions via unwrap/expect/panic are idiomatic in integration tests"
)]

use serde_json::json;
use stellar_agent_core::error::{NetworkError, WalletError};
use stellar_agent_network::friendbot::fund_with_friendbot_allowing_loopback;
use stellar_agent_network::{FriendbotError, fund_with_friendbot};
use stellar_agent_test_support::EchoIdResponder;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Stellar mainnet passphrase for structural rejection tests.
const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

/// Stellar testnet passphrase.
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

/// Valid G-strkey used as the funding target.
const TEST_ACCOUNT: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

/// Mounts an account-present RPC response for `address`.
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

/// Successful funding returns the mocked hash, requested account, and faucet URL.
#[tokio::test]
async fn fund_with_friendbot_happy_path() {
    let mock_server = MockServer::start().await;

    let expected_hash = "abc123def456abc123def456abc123def456abc123def456abc123def456abc1";

    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "hash": expected_hash,
            "_links": {
                "transaction": {
                    "href": "https://horizon-testnet.stellar.org/transactions/abc123"
                }
            }
        })))
        .expect(1)
        .mount(&mock_server)
        .await;
    mount_account_present(&mock_server, TEST_ACCOUNT).await;

    let result = fund_with_friendbot_allowing_loopback(
        &mock_server.uri(),
        TEST_ACCOUNT,
        TESTNET_PASSPHRASE,
        &mock_server.uri(),
    )
    .await
    .expect("fund_with_friendbot_allowing_loopback must succeed for a mocked 200 response");

    assert_eq!(
        result.tx_hash, expected_hash,
        "tx_hash must match the mocked response"
    );
    assert_eq!(
        result.account_id, TEST_ACCOUNT,
        "account_id must echo the requested account"
    );
    assert_eq!(
        result.friendbot_url_used,
        mock_server.uri(),
        "friendbot_url_used must record the endpoint called"
    );

    mock_server.verify().await;
}

/// Mainnet returns `FriendbotMainnetForbidden` before any HTTP request.
#[tokio::test]
async fn fund_with_friendbot_mainnet_rejected_no_http_issued() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "hash": "should_never_be_reached",
            "_links": {}
        })))
        .expect(0)
        .mount(&mock_server)
        .await;

    let result = fund_with_friendbot(
        &mock_server.uri(),
        TEST_ACCOUNT,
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

    let requests = mock_server
        .received_requests()
        .await
        .expect("received_requests available");
    assert_eq!(
        requests.len(),
        0,
        "no HTTP request must be issued for mainnet; got {} request(s)",
        requests.len()
    );
}

/// An HTTP 429 response produces an error in the Network category.
#[tokio::test]
async fn fund_with_friendbot_non_200_mapped_to_rpc_unreachable() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(429))
        .expect(1)
        .mount(&mock_server)
        .await;

    let result = fund_with_friendbot_allowing_loopback(
        &mock_server.uri(),
        TEST_ACCOUNT,
        TESTNET_PASSPHRASE,
        &mock_server.uri(),
    )
    .await;

    assert!(result.is_err(), "non-200 response must return an error");
    assert_eq!(
        result.unwrap_err().error.category(),
        stellar_agent_core::error::ErrorCategory::Network,
        "error must be in the Network category"
    );

    mock_server.verify().await;
}

/// An HTTP 200 response without `hash` produces an error in the Network category.
#[tokio::test]
async fn fund_with_friendbot_missing_hash_field_returns_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "_links": {}
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let result = fund_with_friendbot_allowing_loopback(
        &mock_server.uri(),
        TEST_ACCOUNT,
        TESTNET_PASSPHRASE,
        &mock_server.uri(),
    )
    .await;

    assert!(result.is_err(), "missing hash field must return an error");
    assert_eq!(
        result.unwrap_err().error.category(),
        stellar_agent_core::error::ErrorCategory::Network
    );

    mock_server.verify().await;
}

/// A `hash` that is not exactly 64 hex characters is refused with the fixed
/// reason, before any funding poll, so a mirror's text never reaches the
/// result. A hash of 64 hex characters in upper case passes.
#[tokio::test]
async fn fund_with_friendbot_refuses_a_hash_that_is_not_64_hex() {
    for hash in [
        "\u{1b}[2Jhash https://user:SECRET@leak.example/x".to_owned(),
        "ab".repeat(31),
        "ab".repeat(33),
        format!("{}g", "a".repeat(63)),
        format!("{} ", "a".repeat(63)),
        String::new(),
    ] {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "_links": {},
                "hash": hash,
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let err = fund_with_friendbot_allowing_loopback(
            &mock_server.uri(),
            TEST_ACCOUNT,
            TESTNET_PASSPHRASE,
            &mock_server.uri(),
        )
        .await
        .expect_err("a hash of the wrong shape refuses");

        assert!(err.request_sent, "{hash:?}");
        match err.error {
            WalletError::Network(NetworkError::RpcUnreachable { url, reason }) => {
                assert_eq!(url, mock_server.uri());
                assert_eq!(
                    reason, "Friendbot response hash is not 64 hex characters",
                    "{hash:?}"
                );
            }
            other => panic!("{hash:?}: expected RpcUnreachable, got {other:?}"),
        }
        mock_server.verify().await;
        let polls = mock_server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() == "POST")
            .count();
        assert_eq!(polls, 0, "{hash:?}: no funding poll follows a refused hash");
    }

    let mock_server = MockServer::start().await;
    let upper = "AB01".repeat(16);
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "_links": {},
            "hash": upper,
        })))
        .mount(&mock_server)
        .await;
    mount_account_present(&mock_server, TEST_ACCOUNT).await;
    let funded = fund_with_friendbot_allowing_loopback(
        &mock_server.uri(),
        TEST_ACCOUNT,
        TESTNET_PASSPHRASE,
        &mock_server.uri(),
    )
    .await
    .unwrap();
    assert_eq!(funded.tx_hash, upper);
}

/// The normal library entry refuses a loopback URL even when the crate is
/// built with `test-loopback` enabled.
#[tokio::test]
async fn fund_with_friendbot_refuses_loopback_with_test_loopback_enabled() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&mock_server)
        .await;

    let FriendbotError {
        error,
        request_sent,
    } = fund_with_friendbot(
        &mock_server.uri(),
        TEST_ACCOUNT,
        TESTNET_PASSPHRASE,
        &mock_server.uri(),
    )
    .await
    .expect_err("the normal entry must refuse loopback URLs");
    assert!(!request_sent);

    assert_eq!(error.code(), "network.rpc_unreachable");
    match error {
        WalletError::Network(NetworkError::RpcUnreachable { url, reason }) => {
            assert_eq!(url, "the friendbot endpoint");
            assert_eq!(reason, "the friendbot URL must use HTTPS");
        }
        other => panic!("expected RpcUnreachable, got: {other:?}"),
    }

    mock_server.verify().await;
    assert!(
        mock_server
            .received_requests()
            .await
            .expect("received_requests available")
            .is_empty()
    );
}
