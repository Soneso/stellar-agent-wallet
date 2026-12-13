//! Integration tests for the `stellar_friendbot` MCP tool.
//!
//! These tests exercise the `stellar_friendbot` handler directly via
//! `WalletServer`, bypassing the stdio transport.  A wiremock server provides
//! a deterministic Friendbot HTTP response without a live network connection.
//!
//! # Test design (feature-gated loopback funding via `test-loopback`)
//!
//! Production `stellar_friendbot` unconditionally calls `validate_friendbot_url`
//! and `fund_with_friendbot`, which both reject loopback addresses. The mock
//! funding integration test calls
//! `stellar_agent_network::friendbot::fund_with_friendbot_allowing_loopback`,
//! enabled via the `test-loopback` feature in `stellar-agent-mcp`'s
//! `[dev-dependencies]`.
//!
//! Structurally, the tests exercise the handler and funding contract:
//!
//! 1. **Happy path** — wiremock returns `200 { "hash": "abc..." }`.
//! 2. **Chain_id mismatch** — `chain_id` arg disagrees with profile's chain_id.
//! 3. **Mainnet + destructive rejected** — `NoopPolicyEngine` returns
//!    `Err(NotImplemented)` for a mainnet profile with `stellar_friendbot`.
//! 4. **Invalid G-strkey** — `account_id` is not a valid Stellar strkey.
//! 5. **Non-allow-listed URL** — `call_stellar_friendbot` rejects loopback HTTP
//!    and HTTPS URLs with `INVALID_PARAMS` and zero requests.
//!
//! # Security property
//!
//! The loopback funding entry (`fund_with_friendbot_allowing_loopback`) is
//! available only when `test-loopback` is enabled. That feature lives in
//! `[dev-dependencies]` and is not part of any production feature set, so it is
//! never compiled into a release binary.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only; assertions via unwrap/expect are idiomatic in integration tests"
)]

use serde_json::json;
use stellar_agent_core::{
    policy::{McpToolRegistration, NoopPolicyEngine, PolicyEngine, ToolDescriptor},
    profile::schema::Profile,
};
use stellar_agent_mcp::server::{StellarFriendbotArgs, WalletServer};
use stellar_agent_network::friendbot::fund_with_friendbot_allowing_loopback;
use stellar_agent_test_support::EchoIdResponder;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// A valid testnet G-strkey for use in tests.
const TEST_ACCOUNT: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

/// Mounts a `getLedgerEntries` mock on `mock_server` that reports `address` as
/// present — satisfies `fund_with_friendbot`'s post-funding verification poll.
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

fn disposable_s_strkey() -> String {
    stellar_strkey::ed25519::PrivateKey::from_payload(&[1_u8; 32])
        .expect("32-byte disposable private-key payload must encode")
        .as_unredacted()
        .to_string()
        .as_str()
        .to_owned()
}

fn disposable_m_strkey() -> String {
    stellar_strkey::ed25519::MuxedAccount {
        ed25519: [2_u8; 32],
        id: 7,
    }
    .to_string()
    .as_str()
    .to_owned()
}

fn disposable_c_strkey() -> String {
    stellar_strkey::Contract([3_u8; 32])
        .to_string()
        .as_str()
        .to_owned()
}

/// Testnet profile with `engine = Noop` for test isolation.
///
/// Explicitly sets `Noop` so `WalletServer::new` succeeds without a signed
/// policy file on disk (`PolicyEngineKind::default()` is `V1`, which requires
/// a signed policy file and a keyring owner-key entry).
fn testnet_profile() -> Profile {
    Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build()
}

fn mainnet_profile() -> Profile {
    // `.with_noop_engine()` keeps this helper symmetric with the rest of the
    // test suite and prevents future tests that call `WalletServer::new(mainnet_profile())`
    // from crashing with `OwnerKeyAbsent` (the V1 engine requires an owner-key
    // keyring entry; test environments do not provision one for mainnet profiles).
    Profile::builder_mainnet(
        "https://rpc.example.invalid",
        "svc",
        "acct",
        "n-svc",
        "n-acct",
    )
    .with_noop_engine()
    .build()
}

async fn assert_friendbot_account_id_invalid_params(account_id: String) {
    let server = WalletServer::new(testnet_profile()).expect("WalletServer::new must succeed");
    let args = StellarFriendbotArgs {
        chain_id: "stellar:testnet".to_owned(),
        account_id: account_id.clone(),
        friendbot_url: None,
    };

    let err = server
        .call_stellar_friendbot(args)
        .await
        .expect_err("non-G account_id must return invalid_params");
    assert_eq!(
        err.code,
        rmcp::model::ErrorCode::INVALID_PARAMS,
        "error code must be INVALID_PARAMS (-32602); got: {:?}",
        err.code
    );
    let detail = err.message.as_ref();
    assert!(
        !detail.contains(&account_id),
        "invalid_params detail must not echo key-material-adjacent strkey; got: {detail}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Policy-gate unit tests (no network required)
// ─────────────────────────────────────────────────────────────────────────────

/// Property A: `NoopPolicyEngine` must reject `stellar_friendbot` on a mainnet
/// profile (destructive tool + mainnet → `Err(NotImplemented)`).
///
/// This is the mainnet defence at the policy gate.
///
/// # Why Properties B/C/D do not apply to `stellar_friendbot`
///
/// `stellar_friendbot` is a **testnet-only** operation: there is no Friendbot
/// service on Stellar mainnet.  The MCP handler rejects mainnet requests at
/// the `chain_id` validation layer (not just the policy gate), so testing a
/// V1 engine with allow/deny rules against a mainnet `stellar_friendbot` call
/// would fail at chain-id validation rather than demonstrating policy engine
/// semantics.  Properties B/C/D are instead exercised by
/// `pay_integration.rs` and `create_account_integration.rs`, which test the
/// genuine mainnet-destructive commit path.
#[test]
#[serial_test::serial]
fn noopengine_rejects_stellar_friendbot_on_mainnet() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let engine = NoopPolicyEngine;
    let descriptor = ToolDescriptor::from_registration(&McpToolRegistration {
        name: "stellar_friendbot",
        destructive_hint: true,
        read_only_hint: false,
        chain_id_required: true,
        value_kind: stellar_agent_core::policy::ToolValueKind::ReadOnly,
    });
    let args = json!({
        "chain_id": "stellar:mainnet",
        "account_id": TEST_ACCOUNT,
    });

    let profile = mainnet_profile();
    let result = engine.evaluate(
        &descriptor,
        &args,
        &profile,
        None,
        None,
        None,
        None,
        None,
        1_700_000_000_000,
    );
    assert!(
        result.is_err(),
        "NoopPolicyEngine must reject stellar_friendbot on mainnet: {result:?}"
    );
}

/// `NoopPolicyEngine` must allow `stellar_friendbot` on a testnet profile.
#[test]
#[serial_test::serial]
fn noopengine_allows_stellar_friendbot_on_testnet() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use stellar_agent_core::policy::Decision;

    let engine = NoopPolicyEngine;
    let descriptor = ToolDescriptor::from_registration(&McpToolRegistration {
        name: "stellar_friendbot",
        destructive_hint: true,
        read_only_hint: false,
        chain_id_required: true,
        value_kind: stellar_agent_core::policy::ToolValueKind::ReadOnly,
    });
    let args = json!({
        "chain_id": "stellar:testnet",
        "account_id": TEST_ACCOUNT,
    });

    let profile = testnet_profile();
    let result = engine.evaluate(
        &descriptor,
        &args,
        &profile,
        None,
        None,
        None,
        None,
        None,
        1_700_000_000_000,
    );
    assert_eq!(
        result.unwrap(),
        Decision::Allow,
        "NoopPolicyEngine must allow stellar_friendbot on testnet"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// WalletServer registry assertions
// ─────────────────────────────────────────────────────────────────────────────

/// `stellar_friendbot` must be in the WalletServer tool registry with the
/// correct annotation values (`destructive_hint = true`, `read_only_hint =
/// false`, `chain_id_required = true`).
#[test]
#[serial_test::serial]
fn stellar_friendbot_in_registry_with_correct_annotations() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let profile = testnet_profile();
    let server = WalletServer::new(profile).expect("WalletServer::new must succeed");

    let descriptor = server
        .tool_registry_descriptor("stellar_friendbot")
        .expect("stellar_friendbot must be in the registry");

    assert!(
        descriptor.destructive_hint,
        "stellar_friendbot: destructive_hint must be true"
    );
    assert!(
        !descriptor.read_only_hint,
        "stellar_friendbot: read_only_hint must be false"
    );
    assert!(
        descriptor.chain_id_required,
        "stellar_friendbot: chain_id_required must be true"
    );
}

/// The tool registry must contain both `stellar_balances` and
/// `stellar_friendbot`.  This guards against the vacuous-truth case in
/// `registry_walk.rs`.
#[test]
#[serial_test::serial]
fn registry_contains_both_tools() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use std::collections::HashSet;

    let profile = testnet_profile();
    let server = WalletServer::new(profile).expect("WalletServer::new must succeed");

    // Cross-check via inventory (the path registry_walk.rs uses).
    let inventory_names: HashSet<&'static str> =
        inventory::iter::<stellar_agent_core::policy::McpToolRegistration>()
            .map(|r| r.name)
            .collect();

    assert!(
        inventory_names.contains("stellar_balances"),
        "inventory must contain stellar_balances; got: {inventory_names:?}"
    );
    assert!(
        inventory_names.contains("stellar_friendbot"),
        "inventory must contain stellar_friendbot; got: {inventory_names:?}"
    );

    // Also assert the WalletServer descriptors are populated.
    assert!(
        server
            .tool_registry_descriptor("stellar_balances")
            .is_some(),
        "WalletServer registry must contain stellar_balances"
    );
    assert!(
        server
            .tool_registry_descriptor("stellar_friendbot")
            .is_some(),
        "WalletServer registry must contain stellar_friendbot"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// chain_id validation tests
// ─────────────────────────────────────────────────────────────────────────────

/// `validate_chain_id_matches_profile` rejects a chain_id that does not match
/// the profile's chain_id.
///
/// We exercise the chain_id validation path via `validate_chain_id_matches_profile`
/// directly — this is the same helper the handler calls.  The handler itself is
/// not directly callable after rmcp's `#[tool_router]` expansion; the validator
/// is the correct unit-under-test here.
///
/// Handler-level dispatch coverage of this validator is exercised by the
/// main-agent end-to-end smoke test against testnet.
#[tokio::test]
#[serial_test::serial]
async fn validate_chain_id_helper_rejects_mismatch_for_friendbot_inputs() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use stellar_agent_core::profile::caip2::validate_chain_id_matches_profile;

    let testnet_profile = testnet_profile();
    // Deliberately send mainnet chain_id to a testnet-profile.
    let result = validate_chain_id_matches_profile("stellar:mainnet", &testnet_profile);
    assert!(
        result.is_err(),
        "chain_id mismatch must be detected: {result:?}"
    );
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("stellar:mainnet"),
        "error message must name the arg: {msg}"
    );
    assert!(
        msg.contains("stellar:testnet"),
        "error message must name the profile chain_id: {msg}"
    );

    // Verify StellarFriendbotArgs can be constructed (type compilation guard).
    let _ = StellarFriendbotArgs {
        chain_id: "stellar:mainnet".to_owned(),
        account_id: TEST_ACCOUNT.to_owned(),
        friendbot_url: None,
    };
}

/// Invalid `chain_id` string (not a recognised CAIP-2 value) must also
/// produce a validation error.
#[test]
#[serial_test::serial]
fn stellar_friendbot_invalid_caip2_chain_id_rejected() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use stellar_agent_core::profile::caip2::validate_chain_id_matches_profile;

    let profile = testnet_profile();
    let result = validate_chain_id_matches_profile("not-a-caip2-id", &profile);
    assert!(
        result.is_err(),
        "invalid CAIP-2 chain_id must be rejected: {result:?}"
    );
}

/// `stellar_friendbot` rejects a structurally valid signing-key strkey at the
/// MCP `account_id` boundary.
#[tokio::test]
#[serial_test::serial]
async fn stellar_friendbot_rejects_s_strkey_account_id_with_invalid_params() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    assert_friendbot_account_id_invalid_params(disposable_s_strkey()).await;
}

/// `stellar_friendbot` rejects a structurally valid muxed-account strkey at the
/// MCP `account_id` boundary.
#[tokio::test]
#[serial_test::serial]
async fn stellar_friendbot_rejects_m_strkey_account_id_with_invalid_params() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    assert_friendbot_account_id_invalid_params(disposable_m_strkey()).await;
}

/// `stellar_friendbot` rejects a structurally valid contract strkey at the MCP
/// `account_id` boundary.
#[tokio::test]
#[serial_test::serial]
async fn stellar_friendbot_rejects_c_strkey_account_id_with_invalid_params() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    assert_friendbot_account_id_invalid_params(disposable_c_strkey()).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// URL allow-list refusals via call_stellar_friendbot
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial_test::serial]
async fn stellar_friendbot_rejects_loopback_http_url_without_request() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&mock_server)
        .await;

    let server = WalletServer::new(testnet_profile()).expect("WalletServer::new must succeed");
    let err = server
        .call_stellar_friendbot(StellarFriendbotArgs {
            chain_id: "stellar:testnet".to_owned(),
            account_id: TEST_ACCOUNT.to_owned(),
            friendbot_url: Some(mock_server.uri()),
        })
        .await
        .expect_err("loopback HTTP URL must return invalid_params");

    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    assert_eq!(
        err.message.as_ref(),
        "friendbot_url not allowed: the friendbot URL must use HTTPS"
    );
    mock_server.verify().await;
    assert!(
        mock_server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
#[serial_test::serial]
async fn stellar_friendbot_rejects_loopback_https_url_not_in_allowlist() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&mock_server)
        .await;

    let server = WalletServer::new(testnet_profile()).expect("WalletServer::new must succeed");
    let https_loopback = format!("https://127.0.0.1:{}/", mock_server.address().port());
    let err = server
        .call_stellar_friendbot(StellarFriendbotArgs {
            chain_id: "stellar:testnet".to_owned(),
            account_id: TEST_ACCOUNT.to_owned(),
            friendbot_url: Some(https_loopback),
        })
        .await
        .expect_err("loopback HTTPS URL outside allow-list must return invalid_params");

    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    assert_eq!(
        err.message.as_ref(),
        "friendbot_url not allowed: the friendbot host is not in the allow-list (allowed: friendbot.stellar.org, friendbot-futurenet.stellar.org)"
    );
    mock_server.verify().await;
    assert!(
        mock_server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Happy-path wiremock test
// ─────────────────────────────────────────────────────────────────────────────

/// Happy path: `fund_with_friendbot_allowing_loopback` succeeds when wiremock
/// returns 200 with a `hash` field.
///
/// This test uses `fund_with_friendbot_allowing_loopback` (enabled via the
/// `test-loopback` feature in `[dev-dependencies]`) against the wiremock URL.
/// The production binary does not enable `test-loopback` and calls
/// `validate_friendbot_url` and `fund_with_friendbot`, which reject loopback
/// addresses.
///
/// The wiremock matcher is tightened to `method("GET").and(query_param("addr",
/// TEST_ACCOUNT))` to verify the caller passes the correct `?addr=` parameter.
#[tokio::test]
async fn friendbot_happy_path_via_wiremock() {
    let mock_server = MockServer::start().await;
    let expected_hash = "abc123def456abc123def456abc123def456abc123def456abc123def456abc1";

    Mock::given(method("GET"))
        .and(query_param("addr", TEST_ACCOUNT))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "hash": expected_hash,
            "_links": {}
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    mount_account_present(&mock_server, TEST_ACCOUNT).await;

    let result = fund_with_friendbot_allowing_loopback(
        &mock_server.uri(),
        TEST_ACCOUNT,
        "Test SDF Network ; September 2015",
        &mock_server.uri(),
    )
    .await
    .expect("fund_with_friendbot_allowing_loopback must succeed for mocked 200 response");

    assert_eq!(
        result.tx_hash, expected_hash,
        "tx_hash must match the mocked response"
    );
    assert_eq!(
        result.account_id, TEST_ACCOUNT,
        "account_id must echo the requested account"
    );

    mock_server.verify().await;
}
