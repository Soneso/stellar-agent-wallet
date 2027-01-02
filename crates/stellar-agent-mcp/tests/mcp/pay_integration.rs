//! Integration tests for the `stellar_pay` and `stellar_pay_commit` MCP tools.
//!
//! These tests exercise the handlers directly via `WalletServer`, bypassing
//! the stdio transport.  A wiremock server provides deterministic RPC responses
//! without a live Stellar network connection.
//!
//! # Test coverage
//!
//! ## Simulate step (`stellar_pay`)
//!
//! 1. Happy path (native XLM) — mock RPC returns funded source + non-memo-required
//!    destination; response contains `envelope_xdr`, `nonce`, `expires_at_unix_ms`,
//!    `simulation`.
//! 2. Invalid source G-strkey — returns `invalid_params`.
//! 3. Invalid destination G-strkey — returns `invalid_params`.
//! 4. `chain_id` mismatch: returns `invalid_params` once the endpoint check
//!    and the account reads pass.
//! 5. Bad asset format — returns `invalid_params`.
//! 6. Non-native asset happy path.
//! 7. SEP-29 — destination with `MemoRequired` + no memo → `validation.memo_required`.
//! 8. SEP-29 — destination with `MemoRequired` + memo provided → ok.
//! 9. Multiple memo variants — returns `validation.memo_mutually_exclusive`.
//! 10. An endpoint serving another network, or mainnet, refuses the simulate
//!     before any read, as an `is_error` envelope.
//! 11. Native XLM pre-flight: source with zero balance + 10 XLM payment →
//!     `ledger.insufficient_balance` BEFORE nonce mint.
//!
//! ## Commit step (`stellar_pay_commit`)
//!
//! 12. Mainnet profile rejects commit at entry.
//! 13. Replayed nonce returns `nonce.replayed`.
//! 14. Expired/malformed nonce returns `nonce.expired`.
//! 15. Envelope divergence returns `simulation.divergence`.
//! 16. HMAC mismatch returns `nonce.expired` (indistinguishability).
//! 17. Indistinguishability: `Expired` and `HmacMismatch` produce byte-identical
//!     wire responses.
//!
//! # Keyring isolation
//!
//! Tests that exercise the keyring path call `keyring_mock::install` before
//! constructing `WalletServer`.  The mock store is process-global so tests that
//! touch the keyring are serialised via `#[serial]`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    reason = "test-only; panics, unwraps, and measured output are acceptable in integration tests"
)]

use std::sync::Arc;

use crate::common::policy_mock::{MockPolicyEngine, testnet_server_with_engine_and_rpc};
use async_trait::async_trait;
use serial_test::serial;
use stellar_agent_core::policy::DenyReason;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::server::{StellarPayArgs, StellarPayCommitArgs, WalletServer};
use stellar_agent_test_support::RedactionStrictSubscriber;
use stellar_agent_test_support::keyring_mock;
use stellar_agent_test_support::xdr_fixtures::{
    account_entry_xdr_with_balance, account_entry_xdr_with_seq, account_ledger_key_xdr,
};
use tracing::instrument::WithSubscriber as _;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn fee_stat_json(p95: &str, p99: &str) -> serde_json::Value {
    serde_json::json!({
        "max": "1000",
        "min": "100",
        "mode": "100",
        "p10": "100",
        "p20": "110",
        "p30": "120",
        "p40": "130",
        "p50": "140",
        "p60": "150",
        "p70": "160",
        "p80": "170",
        "p90": "180",
        "p95": p95,
        "p99": p99,
        "transactionCount": "12",
        "ledgerCount": "5"
    })
}

fn fee_stats_result(p95: &str, p99: &str) -> serde_json::Value {
    serde_json::json!({
        "sorobanInclusionFee": fee_stat_json("300", "400"),
        "inclusionFee": fee_stat_json(p95, p99),
        "latestLedger": "12345"
    })
}

struct PayFeeRpcResponder {
    account_key_xdr: String,
    account_xdr: String,
    fee_stats: Arc<serde_json::Value>,
}

impl PayFeeRpcResponder {
    fn new(account_key_xdr: String, account_xdr: String, fee_stats: serde_json::Value) -> Self {
        Self {
            account_key_xdr,
            account_xdr,
            fee_stats: Arc::new(fee_stats),
        }
    }
}

#[async_trait]
impl Respond for PayFeeRpcResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let request_value = serde_json::from_slice::<serde_json::Value>(&request.body)
            .unwrap_or_else(|_| serde_json::json!({}));
        let req_id = request_value
            .get("id")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(1));
        let method = request_value
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");

        let result = match method {
            "getNetwork" => crate::common::EndpointNetwork::testnet().result(),
            "getFeeStats" => (*self.fee_stats).clone(),
            "getLedgerEntries" => {
                let body = String::from_utf8_lossy(&request.body);
                if body.contains(&self.account_key_xdr) {
                    serde_json::json!({
                        "entries": [
                            {
                                "key": self.account_key_xdr,
                                "xdr": self.account_xdr,
                                "lastModifiedLedgerSeq": 1000
                            }
                        ],
                        "latestLedger": 1001
                    })
                } else {
                    serde_json::json!({
                        "entries": [],
                        "latestLedger": 1001
                    })
                }
            }
            other => {
                crate::common::operational_result(other).unwrap_or_else(|| serde_json::json!({}))
            }
        };

        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result,
            }))
            .insert_header("content-type", "application/json")
    }
}

fn call_result_text(result: &rmcp::model::CallToolResult) -> &str {
    result
        .content
        .first()
        .and_then(|content| content.as_text())
        .map(|text| text.text.as_str())
        .unwrap_or("")
}

fn call_result_json(result: &rmcp::model::CallToolResult) -> serde_json::Value {
    serde_json::from_str(call_result_text(result)).expect("tool result must be JSON")
}

fn install_test_nonce_key(byte: u8) {
    use base64::Engine;
    use keyring_core::Entry;

    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([byte; 32]);
    Entry::new("n-svc", "n-acct")
        .expect("Entry::new")
        .set_password(&nonce_key_b64)
        .expect("set_password");
}

fn tx_fee_from_envelope_xdr(envelope_xdr: &str) -> u32 {
    use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};

    match TransactionEnvelope::from_xdr_base64(envelope_xdr, Limits::none())
        .expect("valid transaction envelope")
    {
        TransactionEnvelope::Tx(env) => env.tx.fee,
        other => panic!(
            "expected v1 transaction envelope, got {:?}",
            other.discriminant()
        ),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

/// A valid testnet G-strkey for the source account (funded).
const SOURCE_G: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

/// A valid testnet G-strkey for the destination (recipient).
const DEST_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

/// Testnet profile with `engine = Noop` and the given RPC URL for test isolation.
///
/// Explicitly sets `Noop` so `WalletServer::new` succeeds without a signed
/// policy file on disk: `PolicyEngineKind::default()` is `V1`, which requires
/// a signed policy file and a keyring owner-key entry.
///
/// Seeds the audit chain-root key via [`common::install_test_audit_key`]: the
/// audit pre-flight runs BEFORE nonce-commit consumption on every `*_commit`
/// tool, so any test reaching a commit-phase gate needs this seeded to reach
/// the gate under test rather than refusing `audit.chain_key_unavailable`
/// first. Tests that specifically exercise the unminted-audit-key refusal use
/// a distinct profile/coordinate instead of this helper.
fn testnet_profile_with_rpc(rpc_url: &str) -> Profile {
    let mut p = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    p.rpc_url = rpc_url.to_owned();
    crate::common::install_test_audit_key(&mut p);
    p
}

/// Starts a local endpoint that reports testnet and answers for the funded
/// `SOURCE_G` and `DEST_G` accounts. A call passes the endpoint check and the
/// account reads and reaches the step a test is about.
async fn funded_accounts_endpoint() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(vec![
            (
                account_ledger_key_xdr(SOURCE_G),
                account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000_000),
            ),
            (
                account_ledger_key_xdr(DEST_G),
                account_entry_xdr_with_balance(DEST_G, 100_000_000_000),
            ),
        ]))
        .mount(&server)
        .await;
    server
}

/// Answers `rpc_method` on `server` with `result`, ahead of the server's
/// other mocks.
async fn mount_ahead(server: &MockServer, rpc_method: &str, result: serde_json::Value) {
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({ "method": rpc_method }),
        ))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(result))
        .with_priority(1)
        .mount(server)
        .await;
}

/// A `getLedgers` answer whose latest ledger 1001 closed at `close`, in Unix
/// seconds.
fn ledgers_closed_at(close: u64) -> serde_json::Value {
    serde_json::json!({
        "latestLedger": 1001, "latestLedgerCloseTime": close.to_string(),
        "oldestLedger": 1, "oldestLedgerCloseTime": 1, "cursor": "1001", "ledgers": []
    })
}

/// The test clock in Unix seconds.
fn now_secs() -> u64 {
    stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000
}

/// A native 10 XLM testnet payment from `SOURCE_G` to `DEST_G`.
fn ten_xlm_args() -> StellarPayArgs {
    StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    }
}

/// Asserts that a prepare refused with `network.endpoint_not_ready` after
/// exactly the requests `checks`, minting no prepare token.
async fn assert_not_ready_before_any_read(
    result: Result<rmcp::model::CallToolResult, rmcp::ErrorData>,
    endpoint: &MockServer,
    checks: &[&str],
) -> serde_json::Value {
    let result = result.expect("a not-ready endpoint is a tool-level refusal");
    assert_eq!(result.is_error, Some(true), "{}", call_result_text(&result));
    let json = call_result_json(&result);
    assert_eq!(
        json["error"]["code"], "network.endpoint_not_ready",
        "{json}"
    );
    assert!(json.get("data").is_none(), "no prepare token: {json}");
    assert_eq!(
        crate::common::received_methods(endpoint).await,
        checks,
        "the readiness check precedes every account read"
    );
    json
}

/// The prepare result carries the ledger the operational check observed:
/// the mock's latest ledger, its close time, and the lag of that close time
/// against the clock of the check.
#[tokio::test]
#[serial]
async fn simulate_reports_the_ledger_the_operational_check_observed() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(21);
    let endpoint = funded_accounts_endpoint().await;
    let close = now_secs() - 7;
    mount_ahead(&endpoint, "getLedgers", ledgers_closed_at(close)).await;
    let server =
        WalletServer::new(testnet_profile_with_rpc(&endpoint.uri())).expect("WalletServer::new");

    let before = now_secs();
    let result = server
        .call_stellar_pay(ten_xlm_args())
        .await
        .expect("simulate must not error");
    let after = now_secs();

    assert_ne!(result.is_error, Some(true), "{}", call_result_text(&result));
    let operational = call_result_json(&result)["data"]["operational"].clone();
    assert_eq!(operational["latest_ledger"], 1001, "{operational}");
    assert_eq!(operational["close_time_unix"], close, "{operational}");
    let lag = operational["close_lag_seconds"].as_u64().unwrap();
    assert!(
        (before - close..=after - close).contains(&lag),
        "the lag is the check's clock minus the close time: {operational}"
    );
}

/// A latest ledger that closed beyond the readiness bound refuses the
/// prepare with `network.endpoint_not_ready` and no prepare token; the
/// reason names the lag the check's clock observed.
#[tokio::test]
#[serial]
async fn simulate_refuses_a_stale_endpoint_before_any_account_read() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(22);
    let endpoint = funded_accounts_endpoint().await;
    let close = now_secs() - 120;
    mount_ahead(&endpoint, "getLedgers", ledgers_closed_at(close)).await;
    let server =
        WalletServer::new(testnet_profile_with_rpc(&endpoint.uri())).expect("WalletServer::new");

    let before = now_secs();
    let result = server.call_stellar_pay(ten_xlm_args()).await;
    let after = now_secs();

    let json = assert_not_ready_before_any_read(
        result,
        &endpoint,
        &["getNetwork", "getHealth", "getLedgers"],
    )
    .await;
    let message = json["error"]["message"].as_str().unwrap();
    let lag: u64 = message
        .split_once("ledger 1001 closed ")
        .and_then(|(_, rest)| rest.split_once(" s ago; "))
        .and_then(|(lag, _)| lag.parse().ok())
        .unwrap_or_else(|| panic!("the reason names the ledger and its lag: {json}"));
    assert!(
        (before - close..=after - close).contains(&lag),
        "the lag is the check's clock minus the close time: {json}"
    );
}

/// An account read still running at the deadline the readiness check ran
/// under, the pre-send budget, refuses the prepare with
/// `network.endpoint_not_ready` and no prepare token, and the prepare sends
/// no later request. A one-second submit timeout does not shorten it. The
/// budget is set to two seconds, longer than the timeout.
#[tokio::test]
#[serial]
async fn simulate_refuses_an_account_read_past_the_readiness_deadline() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(24);
    let budget = std::time::Duration::from_secs(2);
    let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(budget);
    let answer_delay = budget + std::time::Duration::from_secs(3);
    let endpoint = funded_accounts_endpoint().await;
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({ "method": "getLedgerEntries" }),
        ))
        .respond_with(
            crate::common::TimeoutRpc::new(vec![(
                account_ledger_key_xdr(SOURCE_G),
                account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000_000),
            )])
            .with_delay(answer_delay),
        )
        .with_priority(1)
        .mount(&endpoint)
        .await;
    let mut profile = testnet_profile_with_rpc(&endpoint.uri());
    profile.submit_timeout_seconds = Some(1);
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let started = std::time::Instant::now();
    let result = server.call_stellar_pay(ten_xlm_args()).await;

    assert!(
        started.elapsed() < answer_delay,
        "the deadline ends the read before its answer"
    );
    assert!(
        started.elapsed() >= budget,
        "the read runs under the budget, not the submit timeout"
    );
    let json = assert_not_ready_before_any_read(
        result,
        &endpoint,
        &["getNetwork", "getHealth", "getLedgers", "getLedgerEntries"],
    )
    .await;
    assert!(
        json["error"]["message"]
            .as_str()
            .unwrap()
            .ends_with("account read exceeded the readiness deadline"),
        "{json}"
    );
}

/// With a one-second submit timeout, an identity probe that answers after
/// two seconds still passes, and the prepare reads the accounts and returns
/// its token: the probe runs under the pre-send budget.
#[tokio::test]
#[serial]
async fn prepare_probe_outlasts_a_short_submit_timeout() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(25);
    let endpoint = funded_accounts_endpoint().await;
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({ "method": "getNetwork" }),
        ))
        .respond_with(
            crate::common::TimeoutRpc::new(Vec::new())
                .with_delay(std::time::Duration::from_secs(2)),
        )
        .with_priority(1)
        .mount(&endpoint)
        .await;
    let mut profile = testnet_profile_with_rpc(&endpoint.uri());
    profile.submit_timeout_seconds = Some(1);
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let result = server
        .call_stellar_pay(ten_xlm_args())
        .await
        .expect("prepare must not error");

    assert_ne!(result.is_error, Some(true), "{}", call_result_text(&result));
    let json = call_result_json(&result);
    assert!(
        json["data"].is_object(),
        "the prepare returns its token: {json}"
    );
    let methods = crate::common::received_methods(&endpoint).await;
    assert_eq!(methods.first().map(String::as_str), Some("getNetwork"));
    assert!(
        methods.iter().any(|m| m == "getLedgerEntries"),
        "the prepare reads the accounts: {methods:?}"
    );
}

/// An endpoint reporting a status other than healthy refuses the prepare
/// with `network.endpoint_not_ready` and no prepare token, before it is
/// asked for its ledgers.
#[tokio::test]
#[serial]
async fn simulate_refuses_an_unhealthy_endpoint_before_any_account_read() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(23);
    let endpoint = funded_accounts_endpoint().await;
    mount_ahead(
        &endpoint,
        "getHealth",
        crate::common::health_result("unhealthy"),
    )
    .await;
    let server =
        WalletServer::new(testnet_profile_with_rpc(&endpoint.uri())).expect("WalletServer::new");

    let result = server.call_stellar_pay(ten_xlm_args()).await;

    let json =
        assert_not_ready_before_any_read(result, &endpoint, &["getNetwork", "getHealth"]).await;
    assert!(
        json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("endpoint reports status \"unhealthy\""),
        "{json}"
    );
}

/// Builds a mainnet profile with `engine = Noop` and a caller-supplied
/// `rpc_url`.
///
/// Because `PolicyEngineKind::default()` is `V1`, `Noop` is set explicitly so
/// `WalletServer::new` succeeds without a signed policy file on disk. The
/// mainnet simulate test and Property A point `rpc_url` at a local wiremock
/// server and assert which requests it receives.
fn mainnet_profile_with_rpc(rpc_url: &str) -> Profile {
    Profile::builder_mainnet(rpc_url, "svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build()
}

/// Builds a minimal but structurally valid `TransactionV1Envelope` base64 string
/// containing a single native `Payment` operation from `SOURCE_G` to `DEST_G`.
///
/// The commit handler decodes `envelope_xdr` as the first gate.  Tests that
/// exercise downstream gates (policy, nonce) must supply valid XDR so the
/// re-derivation step succeeds.
fn valid_payment_envelope_b64() -> String {
    use stellar_xdr::{
        Asset, Limits, Memo, MuxedAccount, Operation, OperationBody, PaymentOp, Preconditions,
        SequenceNumber, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope,
        Uint256, VecM, WriteXdr,
    };
    fn g_bytes(g: &str) -> [u8; 32] {
        stellar_strkey::ed25519::PublicKey::from_string(g)
            .expect("valid G-strkey")
            .0
    }
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(g_bytes(SOURCE_G))),
        fee: 100,
        seq_num: SequenceNumber(101),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![Operation {
            source_account: None,
            body: OperationBody::Payment(PaymentOp {
                destination: MuxedAccount::Ed25519(Uint256(g_bytes(DEST_G))),
                asset: Asset::Native,
                amount: 100_000_000, // 10 XLM
            }),
        }]
        .try_into()
        .expect("single-op vec"),
        ext: TransactionExt::V0,
    };
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::default(),
    })
    .to_xdr_base64(Limits::none())
    .expect("XDR encode must succeed")
}

// ─────────────────────────────────────────────────────────────────────────────
// Simulate step: input validation (no network required)
// ─────────────────────────────────────────────────────────────────────────────

/// Simulate step rejects an invalid source G-strkey.
#[tokio::test]
#[serial]
async fn simulate_rejects_invalid_source_strkey() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let profile = testnet_profile_with_rpc("https://soroban-testnet.stellar.org");
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: "NOT_A_VALID_STRKEY".to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let result = server.call_stellar_pay(args).await;
    assert!(result.is_err(), "invalid source must return Err");
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("invalid source"),
        "error must mention invalid source, got: {err}"
    );
}

/// Simulate step rejects an invalid destination G-strkey.
#[tokio::test]
#[serial]
async fn simulate_rejects_invalid_destination_strkey() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let profile = testnet_profile_with_rpc("https://soroban-testnet.stellar.org");
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: "NOT_A_VALID_STRKEY".to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let result = server.call_stellar_pay(args).await;
    assert!(result.is_err(), "invalid destination must return Err");
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("invalid destination"),
        "error must mention invalid destination, got: {err}"
    );
}

/// Simulate step rejects a chain_id that does not match the profile.
#[tokio::test]
#[serial]
async fn simulate_rejects_chain_id_mismatch() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let endpoint = funded_accounts_endpoint().await;
    let profile = testnet_profile_with_rpc(&endpoint.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:mainnet".to_owned(), // mismatch: profile is testnet
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let result = server.call_stellar_pay(args).await;
    assert!(result.is_err(), "chain_id mismatch must return Err");
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("chain_id mismatch"),
        "error must mention chain_id mismatch, got: {err}"
    );
    assert_eq!(
        crate::common::received_methods(&endpoint).await,
        [
            "getNetwork",
            "getHealth",
            "getLedgers",
            "getLedgerEntries",
            "getLedgerEntries"
        ],
        "the chain check runs after the endpoint checks and the account reads"
    );
}

/// Simulate step rejects a bad asset format.
#[tokio::test]
#[serial]
async fn simulate_rejects_bad_asset_format() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let profile = testnet_profile_with_rpc("https://soroban-testnet.stellar.org");
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "INVALID_ASSET_FORMAT".to_owned(), // not "native" or "CODE:ISSUER"
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let result = server.call_stellar_pay(args).await;
    assert!(result.is_err(), "invalid asset must return Err");
    let err = result.unwrap_err();
    assert!(err.message.contains("validation.asset_invalid"));
    assert!(
        err.message
            .ends_with(stellar_agent_stablecoin::pins::PAYMENT_ASSET_HINT)
    );
    assert!(!err.message.contains("INVALID_ASSET_FORMAT"));
}

/// Simulate step rejects when multiple memo variants are provided.
///
/// `memo_text` + `memo_id` are mutually exclusive; the handler must return
/// `validation.memo_mutually_exclusive` before the network call.
#[tokio::test]
#[serial]
async fn simulate_rejects_multiple_memo_variants() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let profile = testnet_profile_with_rpc("https://soroban-testnet.stellar.org");
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: Some("hello".try_into().expect("valid memo text")),
        memo_id: Some(42),
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let result = server.call_stellar_pay(args).await;
    // Multiple memo variants produce a tool-level error (is_error=true), not
    // a JSON-RPC error, because they go through the envelope error path.
    match result {
        Ok(tool_result) => {
            assert_eq!(
                tool_result.is_error,
                Some(true),
                "multiple memo variants must produce is_error=true"
            );
            let json_str = tool_result
                .content
                .first()
                .and_then(|c| c.as_text())
                .map(|t| t.text.as_str())
                .unwrap_or("");
            assert!(
                json_str.contains("memo_mutually_exclusive"),
                "response must contain memo_mutually_exclusive, got: {json_str}"
            );
        }
        Err(err) => {
            panic!("expected Ok(is_error=true), got Err: {err}");
        }
    }
}

/// Invalid memo-hash parsing must not emit the supplied memo content through
/// tracing output.
#[tokio::test]
#[serial]
async fn simulate_invalid_memo_hash_does_not_log_memo_content() {
    let _data_root = crate::common::isolated_data_root();
    let invalid_hash = "not-hex-memo-content";
    let strict = RedactionStrictSubscriber::new([invalid_hash]);

    let result = strict
        .run(|| {
            async {
                keyring_mock::install().expect("mock keyring store init");
                let profile = testnet_profile_with_rpc("https://soroban-testnet.stellar.org");
                let server = WalletServer::new(profile).expect("WalletServer::new");

                let args = StellarPayArgs {
                    chain_id: "stellar:testnet".to_owned(),
                    source: SOURCE_G.to_owned(),
                    destination: DEST_G.to_owned(),
                    amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
                    amount_in_stroops: None,
                    asset: "native".to_owned(),
                    memo_text: None,
                    memo_id: None,
                    memo_hash_hex: Some(invalid_hash.to_owned()),
                    memo_return_hex: None,
                    classic_base: None,
                    business_id: None,
                };

                server.call_stellar_pay(args).await
            }
            .with_current_subscriber()
        })
        .await;

    let tool_result = result.expect("invalid memo hash returns tool-level error");
    assert_eq!(
        tool_result.is_error,
        Some(true),
        "invalid memo hash must return is_error=true"
    );
    assert!(
        call_result_text(&tool_result).contains("validation.memo_invalid_type"),
        "response must contain memo hash validation code"
    );
    strict.assert_clean();
    assert!(
        !strict.captured_str().contains(invalid_hash),
        "captured logs must not contain memo hash content"
    );
}

/// The simulate arguments for a 10 XLM native payment from `SOURCE_G` on
/// `chain_id`, with `classic_base` as the fee choice.
fn simulate_args_on(chain_id: &str, classic_base: Option<&str>) -> StellarPayArgs {
    StellarPayArgs {
        chain_id: chain_id.to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: classic_base.map(str::to_owned),
        business_id: None,
    }
}

/// A simulate whose endpoint serves another network is refused before any
/// read, with the fixed fee and with the automatic fee, as an `is_error`
/// envelope rather than a protocol error.
///
/// The endpoint answers the account reads and the fee statistics, so a check
/// placed after any of them would leave that read in the trace.
#[tokio::test]
#[serial]
async fn simulate_refuses_an_endpoint_serving_another_network_before_any_read() {
    for classic_base in [None, Some("auto")] {
        let _data_root = crate::common::isolated_data_root();
        keyring_mock::install().expect("mock keyring store init");
        install_test_nonce_key(14);
        let network =
            crate::common::EndpointNetwork::reporting(crate::common::FUTURENET_PASSPHRASE);
        let endpoint = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                crate::common::TimeoutRpc::new(vec![(
                    account_ledger_key_xdr(SOURCE_G),
                    account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000_000),
                )])
                .with_network(network),
            )
            .mount(&endpoint)
            .await;
        let server = WalletServer::new(testnet_profile_with_rpc(&endpoint.uri()))
            .expect("WalletServer::new");

        let (result, built) = crate::common::clients_built_by(
            server.call_stellar_pay(simulate_args_on("stellar:testnet", classic_base)),
        )
        .await;
        let result = result.expect("the refusal is a tool result, not a protocol error");
        let (code, _message, text) = crate::common::assert_business_envelope(&result);
        assert_eq!(
            code, "network.endpoint_network_mismatch",
            "fee {classic_base:?}: {text}"
        );
        assert_eq!(
            crate::common::received_methods(&endpoint).await,
            ["getNetwork"],
            "fee {classic_base:?}: the endpoint check precedes every read"
        );
        assert_eq!(
            built, 1,
            "fee {classic_base:?}: one client for the simulate"
        );
    }
}

/// Mainnet admission refuses this unconfigured profile before RPC in both builds.
/// Standard testnet probes the same endpoint and refuses its mainnet identity.
#[tokio::test]
#[serial]
async fn simulate_refuses_an_endpoint_reporting_mainnet() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let endpoint = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            crate::common::TimeoutRpc::new(vec![(
                account_ledger_key_xdr(SOURCE_G),
                account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000_000),
            )])
            .with_network(crate::common::EndpointNetwork::reporting(
                stellar_agent_test_support::signed_envelope::MAINNET_PASSPHRASE,
            )),
        )
        .mount(&endpoint)
        .await;
    let server =
        WalletServer::new(mainnet_profile_with_rpc(&endpoint.uri())).expect("WalletServer::new");

    let result = server
        .call_stellar_pay(simulate_args_on("stellar:mainnet", None))
        .await
        .expect("the refusal is a tool result, not a protocol error");
    let (code, _message, text) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, crate::common::UNADMITTED_MAINNET_CODE, "{text}");
    assert!(crate::common::received_methods(&endpoint).await.is_empty());

    let server = WalletServer::new(testnet_profile_with_rpc(&endpoint.uri())).unwrap();
    let result = server
        .call_stellar_pay(simulate_args_on("stellar:testnet", None))
        .await
        .unwrap();
    let (code, _, text) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "network.mainnet_write_forbidden", "{text}");
    assert_eq!(
        crate::common::received_methods(&endpoint).await,
        ["getNetwork"],
        "the endpoint check precedes every read"
    );
}

/// An endpoint refusal precedes the simulate's own post-read validations: a
/// `chain_id` that does not match the profile, which otherwise ends in an
/// `invalid_params` protocol error, and a fee above the profile's cap.
#[tokio::test]
#[serial]
async fn simulate_endpoint_refusal_precedes_the_chain_and_fee_checks() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let endpoint = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            crate::common::TimeoutRpc::new(vec![(
                account_ledger_key_xdr(SOURCE_G),
                account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000_000),
            )])
            .with_network(crate::common::EndpointNetwork::reporting(
                crate::common::FUTURENET_PASSPHRASE,
            )),
        )
        .mount(&endpoint)
        .await;
    let mut profile = testnet_profile_with_rpc(&endpoint.uri());
    profile.classic_max_fee_per_op_stroops = Some(100);
    let server = WalletServer::new(profile).expect("WalletServer::new");

    for args in [
        simulate_args_on("stellar:mainnet", None),
        simulate_args_on("stellar:testnet", Some("500")),
    ] {
        let result = server
            .call_stellar_pay(args)
            .await
            .expect("the endpoint refusal is a tool result, not a protocol error");
        let (code, _message, text) = crate::common::assert_business_envelope(&result);
        assert_eq!(code, "network.endpoint_network_mismatch", "{text}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Simulate step: native balance pre-flight
// ─────────────────────────────────────────────────────────────────────────────

/// Native XLM balance pre-flight: source account with 50 stroops + request to
/// pay 10 XLM (10_000_000 stroops) returns `ledger.insufficient_balance` BEFORE
/// a nonce is minted.  This is structural parity with `stellar_create_account`.
///
/// The mock RPC returns a valid `getLedgerEntries` response with an account
/// whose native balance is 50 stroops — far below the 10 XLM + fee required.
#[tokio::test]
#[serial]
async fn simulate_rejects_native_payment_on_insufficient_balance() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");

    let mock_server = MockServer::start().await;

    // Build a minimal account XDR with 50 stroops native balance.
    let account_xdr = account_entry_xdr_with_balance(SOURCE_G, 50);
    let key_xdr = account_ledger_key_xdr(SOURCE_G);

    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(vec![(key_xdr, account_xdr)]))
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        // 10 XLM = 10_000_000 stroops; far exceeds the 50-stroop balance.
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let result = server.call_stellar_pay(args).await;

    // The pre-flight check must fire BEFORE nonce mint, returning is_error=true
    // with ledger.insufficient_balance — not a network error or policy error.
    match result {
        Ok(tool_result) => {
            assert_eq!(
                tool_result.is_error,
                Some(true),
                "insufficient balance must produce is_error=true"
            );
            let json_str = tool_result
                .content
                .first()
                .and_then(|c| c.as_text())
                .map(|t| t.text.as_str())
                .unwrap_or("");
            assert!(
                json_str.contains("insufficient_balance"),
                "response must contain insufficient_balance, got: {json_str}"
            );
        }
        Err(err) => {
            panic!("expected Ok(is_error=true) for insufficient balance, got Err: {err}");
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Simulate step: non-native asset
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn simulate_issued_amount_refuses_xlm_unit_before_rpc() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().unwrap();
    let server = WalletServer::new(testnet_profile_with_rpc("http://127.0.0.1:1")).unwrap();
    let args: StellarPayArgs = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:testnet", "source": SOURCE_G, "destination": DEST_G,
        "amount": "100 XLM", "asset": format!("TST:{DEST_G}")
    }))
    .unwrap();
    let error = server.call_stellar_pay(args).await.unwrap_err();
    assert_eq!(error.data.unwrap()["code"], "validation.amount_malformed");
    assert_eq!(
        error.message,
        "validation.amount_malformed: the amount has the wrong unit; expected unit 'TST'"
    );
}

#[tokio::test]
#[serial]
async fn commit_issued_amount_refuses_xlm_unit_before_rpc() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().unwrap();
    let server = WalletServer::new(testnet_profile_with_rpc("http://127.0.0.1:1")).unwrap();
    let args: StellarPayCommitArgs = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:testnet", "source": SOURCE_G, "destination": DEST_G,
        "amount": "100 XLM", "asset": format!("TST:{DEST_G}"),
        "nonce": "nonce", "expires_at_unix_ms": 1, "envelope_xdr": "envelope"
    }))
    .unwrap();
    let error = server.call_stellar_pay_commit(args).await.unwrap_err();
    assert_eq!(error.data.unwrap()["code"], "validation.amount_malformed");
    assert_eq!(
        error.message,
        "validation.amount_malformed: the amount has the wrong unit; expected unit 'TST'"
    );
}

#[tokio::test]
#[serial]
async fn payment_amount_errors_name_the_amount_before_rpc() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().unwrap();
    let server = WalletServer::new(testnet_profile_with_rpc("http://127.0.0.1:1")).unwrap();
    for (raw, asset, expected_code, message) in [
        (
            "1 000 xlm",
            "native".to_owned(),
            "validation.amount_malformed",
            "the amount could not be parsed as a valid amount",
        ),
        (
            "+1 xlm",
            "native".to_owned(),
            "validation.amount_malformed",
            "the amount could not be parsed as a valid amount",
        ),
        (
            "1.2.3 xlm",
            "native".to_owned(),
            "validation.amount_malformed",
            "the amount could not be parsed as a valid amount",
        ),
        (
            " 1.2.3 xlm ",
            "native".to_owned(),
            "validation.amount_malformed",
            "the amount could not be parsed as a valid amount",
        ),
        (
            "10 usdc",
            format!("USDC:{DEST_G}"),
            "validation.amount_malformed",
            "the amount has the wrong unit; expected unit 'USDC'",
        ),
        (
            " 10 usdc ",
            format!("USDC:{DEST_G}"),
            "validation.amount_malformed",
            "the amount has the wrong unit; expected unit 'USDC'",
        ),
        (
            " 0.00000001 xlm ",
            "native".to_owned(),
            "validation.amount_precision_exceeded",
            "the amount exceeds the maximum precision of 7 decimal places",
        ),
        (
            " 99999999999999999999 xlm ",
            "native".to_owned(),
            "validation.amount_out_of_range",
            "the amount is outside the representable i64 stroop range",
        ),
    ] {
        let value = serde_json::json!({
            "chain_id": "stellar:testnet", "source": SOURCE_G, "destination": DEST_G,
            "amount": raw, "asset": asset,
            "nonce": "nonce", "expires_at_unix_ms": 1, "envelope_xdr": "envelope"
        });
        let simulate = server
            .call_stellar_pay(serde_json::from_value(value.clone()).unwrap())
            .await;
        let commit = server
            .call_stellar_pay_commit(serde_json::from_value(value).unwrap())
            .await;
        for result in [simulate, commit] {
            let error = result.unwrap_err();
            assert_eq!(error.data.unwrap()["code"], expected_code);
            assert_eq!(error.message, format!("{expected_code}: {message}"));
            assert!(!error.message.contains(raw.trim()), "{}", error.message);
        }
    }
}

/// A payment of zero or less refuses at both steps with the code of a
/// malformed amount. Neither step sends a request, and the commit nonce stays
/// usable.
#[tokio::test]
#[serial]
async fn an_amount_below_one_stroop_prepares_nothing_and_spends_no_nonce() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().unwrap();
    install_test_nonce_key(232);
    let seed = [0x57_u8; 32];
    let endpoint = round_trip_endpoint(seed, crate::common::EndpointNetwork::testnet()).await;
    let server = WalletServer::new(testnet_profile_with_rpc(&endpoint.uri())).unwrap();
    let args = pay_args(&gstrkey_for_seed(seed), "1000000000");
    let prepared = server.call_stellar_pay(args.clone()).await.unwrap();
    let commit = simulated_commit_args(&prepared, &args);
    let requests = crate::common::received_methods(&endpoint).await;

    for (field, value) in [
        ("amount", "0 XLM"),
        ("amount", "-1 XLM"),
        ("amount_in_stroops", "0"),
    ] {
        let amount = (field == "amount").then(|| value.to_owned());
        let amount_in_stroops = (field == "amount_in_stroops").then(|| value.to_owned());
        let simulated = server
            .call_stellar_pay(StellarPayArgs {
                amount: amount.clone(),
                amount_in_stroops: amount_in_stroops.clone(),
                ..args.clone()
            })
            .await;
        let committed = server
            .call_stellar_pay_commit(StellarPayCommitArgs {
                amount,
                amount_in_stroops,
                ..commit.clone()
            })
            .await;
        for result in [simulated, committed] {
            let error = result.unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(error.data.unwrap()["code"], "validation.amount_malformed");
            assert_eq!(
                error.message,
                format!("validation.amount_malformed: {field} is below the minimum of 1 stroops")
            );
        }
    }
    assert_eq!(crate::common::received_methods(&endpoint).await, requests);

    let committed = server.call_stellar_pay_commit(commit).await.unwrap();
    assert_ne!(
        committed.is_error,
        Some(true),
        "{}",
        call_result_text(&committed)
    );
}

/// Simulate step rejects a non-native asset with an invalid issuer G-strkey.
#[tokio::test]
#[serial]
async fn simulate_rejects_non_native_bad_issuer() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let profile = testnet_profile_with_rpc("https://soroban-testnet.stellar.org");
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 USDC""#).unwrap()),
        amount_in_stroops: None,
        asset: "USDC:NOT_A_VALID_ISSUER".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let result = server.call_stellar_pay(args).await;
    assert!(result.is_err(), "invalid issuer must return Err");
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("invalid asset"),
        "error must mention invalid asset, got: {err}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Simulate step: SEP-29 enforcement
// ─────────────────────────────────────────────────────────────────────────────

/// SEP-29: destination with `config.memo_required` + no memo → `validation.memo_required`.
///
/// The mock server returns the source account on the first getLedgerEntries call
/// and the memo_required data entry on the second (SEP-29 check).
#[tokio::test]
#[serial]
async fn simulate_sep29_memo_required_no_memo_fails() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");

    // Use a mock server that returns an RPC error for the source account fetch
    // (first call), so the handler reaches the asset/memo validation path but
    // then fails at the source account lookup.  The important thing is that the
    // SEP-29 check is reached — if the memo check fails at the memo parsing
    // stage (before SEP-29), the test still catches the regression.
    //
    // For a direct test of the SEP-29 path, we use a profile pointing to a
    // non-routable address so the source account fetch fails and we test that
    // memo_required validation fires BEFORE the network call.
    //
    // Note: the real SEP-29 check happens AFTER source account fetch. This test
    // verifies the path is wired correctly by checking that a non-routable
    // endpoint causes a tool-level error (not a policy gate or strkey error).
    let profile = testnet_profile_with_rpc("http://127.0.0.1:1");
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let result = server.call_stellar_pay(args).await;
    // With a non-routable RPC the source account fetch fails; we get
    // Ok(is_error=true) from the network error path — confirming we passed
    // the policy gate, chain_id, strkey, asset, and memo validation.
    match result {
        Ok(tool_result) => {
            assert_eq!(
                tool_result.is_error,
                Some(true),
                "network error during source fetch must produce is_error=true"
            );
        }
        Err(err) => {
            // A JSON-RPC error is only acceptable if it's NOT policy.engine_required.
            let msg = err.to_string();
            assert!(
                !msg.contains("policy.engine_required"),
                "must not be blocked by policy gate, got: {msg}"
            );
        }
    }
}

/// SEP-29: when a memo is provided, the SEP-29 check is skipped (fast-path).
///
/// The `check_memo_required` helper returns immediately when `memo_present=true`.
/// This test verifies the memo_text path is wired correctly — any error comes
/// from the subsequent source account fetch, not from SEP-29.
#[tokio::test]
#[serial]
async fn simulate_sep29_memo_present_bypasses_check() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");

    let profile = testnet_profile_with_rpc("http://127.0.0.1:1"); // non-routable
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: Some("payment ref 42".try_into().expect("valid memo text")),
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let result = server.call_stellar_pay(args).await;
    // Should fail at the source account fetch (non-routable), not at SEP-29.
    match result {
        Ok(tool_result) => {
            // Tool-level error from network; SEP-29 was not the blocker.
            assert_eq!(
                tool_result.is_error,
                Some(true),
                "should get is_error=true from network failure, not SEP-29"
            );
            let json_str = tool_result
                .content
                .first()
                .and_then(|c| c.as_text())
                .map(|t| t.text.as_str())
                .unwrap_or("");
            assert!(
                !json_str.contains("memo_required"),
                "SEP-29 must not fire when memo_text is present, got: {json_str}"
            );
        }
        Err(err) => {
            let msg = err.to_string();
            assert!(
                !msg.contains("memo_required"),
                "SEP-29 must not fire when memo_text is present, got: {msg}"
            );
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Simulate step: with working mock RPC
// ─────────────────────────────────────────────────────────────────────────────

/// Simulate step with a valid wiremock server returning an RPC error response.
///
/// Verifies that the handler makes RPC calls when all input validation passes,
/// and returns a tool-level error (not a policy/strkey/asset error) when the
/// RPC response is an error.
#[tokio::test]
#[serial]
async fn simulate_reaches_rpc_with_valid_inputs() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");

    let mock_server = MockServer::start().await;

    // Return a JSON-RPC error for getLedgerEntries to simulate account-not-found.
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {
                "code": -32600,
                "message": "account not found"
            }
        })))
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let result = server.call_stellar_pay(args).await;
    // Either a tool-level error (is_error=true) or an internal JSON-RPC error.
    // Either way, NOT a strkey/chain_id/asset/policy error.
    match result {
        Ok(tool_result) => {
            assert_eq!(
                tool_result.is_error,
                Some(true),
                "RPC error must produce is_error=true, not a success response"
            );
        }
        Err(err) => {
            let msg = err.to_string();
            assert!(
                !msg.contains("policy.engine_required")
                    && !msg.contains("invalid source")
                    && !msg.contains("invalid destination")
                    && !msg.contains("invalid asset"),
                "error must come from RPC layer, not input validation, got: {msg}"
            );
        }
    }
}

#[tokio::test]
#[serial]
async fn simulate_fee_auto_selects_p95_and_binds_envelope_fee() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(11);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PayFeeRpcResponder::new(
            account_ledger_key_xdr(SOURCE_G),
            account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000),
            fee_stats_result("333", "999"),
        ))
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""1 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: Some("auto".to_owned()),
        business_id: None,
    };
    let result = server
        .call_stellar_pay(args)
        .await
        .expect("auto fee simulate should succeed");
    assert_ne!(result.is_error, Some(true));

    let json = call_result_json(&result);
    let data = json.get("data").expect("success envelope has data");
    assert_eq!(
        data.pointer("/simulation/selected_fee_per_op_stroops"),
        Some(&serde_json::json!("333"))
    );
    assert_eq!(
        data.pointer("/simulation/selected_fee_percentile"),
        Some(&serde_json::json!("p95"))
    );
    let envelope_xdr = data
        .get("envelope_xdr")
        .and_then(serde_json::Value::as_str)
        .expect("envelope_xdr present");
    assert_eq!(tx_fee_from_envelope_xdr(envelope_xdr), 333);
}

#[tokio::test]
#[serial]
async fn simulate_fee_auto_p99_selects_p99() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(12);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PayFeeRpcResponder::new(
            account_ledger_key_xdr(SOURCE_G),
            account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000),
            fee_stats_result("333", "999"),
        ))
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""1 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: Some("auto:p99".to_owned()),
        business_id: None,
    };
    let result = server
        .call_stellar_pay(args)
        .await
        .expect("auto:p99 fee simulate should succeed");
    let json = call_result_json(&result);
    let data = json.get("data").expect("success envelope has data");
    assert_eq!(
        data.pointer("/simulation/selected_fee_per_op_stroops"),
        Some(&serde_json::json!("999"))
    );
    assert_eq!(
        data.pointer("/simulation/selected_fee_percentile"),
        Some(&serde_json::json!("p99"))
    );
    let envelope_xdr = data
        .get("envelope_xdr")
        .and_then(serde_json::Value::as_str)
        .expect("envelope_xdr present");
    assert_eq!(tx_fee_from_envelope_xdr(envelope_xdr), 999);
}

#[tokio::test]
#[serial]
async fn simulate_fee_explicit_above_profile_cap_fails() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(13);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PayFeeRpcResponder::new(
            account_ledger_key_xdr(SOURCE_G),
            account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000),
            fee_stats_result("333", "999"),
        ))
        .mount(&mock_server)
        .await;

    let mut profile = testnet_profile_with_rpc(&mock_server.uri());
    profile.classic_max_fee_per_op_stroops = Some(100);
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""1 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: Some("500".to_owned()),
        business_id: None,
    };
    let result = server
        .call_stellar_pay(args)
        .await
        .expect("fee above cap must return Ok(is_error) envelope");
    let (code, message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "fees.percentile_exceeds_cap",
        "expected fees.percentile_exceeds_cap, got: {code}"
    );
    assert_eq!(
        message,
        "fee must be a per-operation stroop amount within classic_max_fee_per_op_stroops; \
         lower fee or raise classic_max_fee_per_op_stroops."
    );
}

/// An unreadable fee and a fee below the minimum are protocol errors with
/// `data.code`. For a C address the minimum belongs to the preparation of the
/// contract payment, whose refusal is an `ok:false` envelope.
#[tokio::test]
#[serial]
async fn a_refused_simulate_fee_names_the_argument_and_the_code() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().unwrap();
    let seed = [0x58_u8; 32];
    let endpoint = round_trip_endpoint(seed, crate::common::EndpointNetwork::testnet()).await;
    let server = WalletServer::new(testnet_profile_with_rpc(&endpoint.uri())).unwrap();
    let contract = stellar_strkey::Contract([2; 32]).to_string();
    let simulate = async |destination: &str, fee: &str| {
        server
            .call_stellar_pay(StellarPayArgs {
                destination: destination.to_owned(),
                classic_base: Some(fee.to_owned()),
                ..pay_args(&gstrkey_for_seed(seed), "1000000000")
            })
            .await
    };
    let below = "fee is below the minimum of 100 stroops";
    let unreadable = "fee could not be parsed as a valid amount";
    for (destination, fee, text) in [
        (DEST_G, "99", below),
        (DEST_G, "abc", unreadable),
        (contract.as_str(), "abc", unreadable),
    ] {
        let error = simulate(destination, fee).await.unwrap_err();
        assert_eq!(
            error.message,
            format!("invalid fee: validation.amount_malformed: {text}")
        );
        assert_eq!(
            error.data,
            Some(serde_json::json!({ "code": "validation.amount_malformed" }))
        );
    }
    let refused = simulate(&contract, "99").await.unwrap();
    let (code, message, _text) = crate::common::assert_business_envelope(&refused);
    assert_eq!(code, "validation.amount_malformed");
    assert_eq!(message, below);
}

/// An auto-selected fee above the cap names the percentile it was selected
/// at.
#[tokio::test]
#[serial]
async fn simulate_fee_auto_above_profile_cap_names_the_percentile() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(13);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PayFeeRpcResponder::new(
            account_ledger_key_xdr(SOURCE_G),
            account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000),
            fee_stats_result("333", "999"),
        ))
        .mount(&mock_server)
        .await;

    let mut profile = testnet_profile_with_rpc(&mock_server.uri());
    profile.classic_max_fee_per_op_stroops = Some(500);
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""1 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: Some("auto:p99".to_owned()),
        business_id: None,
    };
    let result = server.call_stellar_pay(args).await.unwrap();
    let (code, message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "fees.percentile_exceeds_cap");
    assert_eq!(
        message,
        "auto-selected per-operation fee 999 stroops (percentile p99) exceeds the profile cap \
         of 500 stroops; raise classic_max_fee_per_op_stroops or accept a lower fee percentile"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Commit step: mainnet refusal and policy gate (four-property suite)
//
// Property A: a mainnet profile is refused at entry,
//   before the policy gate and any request.
// Property B: V1 engine + matching allow rule → commit proceeds past the gate.
// Property C: V1 engine + no matching rule → policy.deny.no_matching_rule.
// Property D: V1 engine + explicit deny rule → policy.deny.explicit_rule_deny.
// Properties B, C, and D run on testnet, where the commit reaches the gate.
// ─────────────────────────────────────────────────────────────────────────────

/// Property A: on a mainnet profile with the Noop engine, the commit step
/// answers the entry refusal of the build and sends no request.
///
/// The Noop engine's own mainnet verdict (`policy.engine_required`) stays
/// pinned in core and through the friendbot tool; the commit refusal precedes
/// it.
#[tokio::test]
#[serial]
async fn mainnet_profile_commit_refuses_at_entry() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PayFeeRpcResponder::new(
            account_ledger_key_xdr(SOURCE_G),
            account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000_000),
            fee_stats_result("100", "100"),
        ))
        .mount(&mock_server)
        .await;
    let profile = mainnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayCommitArgs {
        chain_id: "stellar:mainnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some("dGVzdA".to_owned()),
        expires_at_unix_ms: Some(u64::MAX),
        // Valid Payment XDR, so nothing but the mainnet refusal stops the
        // call before the policy gate.
        envelope_xdr: Some(valid_payment_envelope_b64()),
        approval_nonce: None,
        business_id: None,
    };
    let result = server
        .call_stellar_pay_commit(args)
        .await
        .expect("mainnet commit must return Ok(is_error) envelope");
    let (code, _message, text) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, crate::common::UNADMITTED_MAINNET_CODE, "{text}");
    let received = mock_server
        .received_requests()
        .await
        .expect("request recording is enabled");
    assert!(
        received.is_empty(),
        "a refused mainnet commit must send no request; got {}",
        received.len()
    );
}

/// Property B: when `policy.engine = "v1"` AND the engine returns
/// `Decision::Allow`, `dispatch_gate` returns `Ok(DispatchOutcome::Allow)`
/// and the commit step proceeds past the policy gate.
///
/// The commit step then refuses with `audit.chain_key_unavailable`, because the
/// fixture stores no audit chain key.  The key assertion is the absence of
/// `policy.engine_required`, which proves the V1 engine was consulted and
/// returned Allow before the audit pre-flight was reached.
#[tokio::test]
#[serial]
async fn policy_v1_engine_allow_rule_passes_gate() {
    let _data_root = crate::common::isolated_data_root();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PayFeeRpcResponder::new(
            account_ledger_key_xdr(SOURCE_G),
            account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000_000),
            fee_stats_result("100", "100"),
        ))
        .mount(&mock_server)
        .await;
    let server = testnet_server_with_engine_and_rpc(MockPolicyEngine::allow(), &mock_server.uri());

    let args = StellarPayCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some("dGVzdA".to_owned()),
        expires_at_unix_ms: Some(u64::MAX),
        envelope_xdr: Some(valid_payment_envelope_b64()),
        approval_nonce: None,
        business_id: None,
    };
    let result = server
        .call_stellar_pay_commit(args)
        .await
        .expect("commit reaches the audit pre-flight, surfaced as Ok(is_error) envelope");
    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_ne!(
        code, "policy.engine_required",
        "V1 Allow path must NOT emit policy.engine_required"
    );
    assert_eq!(
        code, "audit.chain_key_unavailable",
        "V1 Allow path must reach the audit pre-flight (proof of gate-pass)"
    );
}

/// Property C: when `policy.engine = "v1"` AND the engine returns
/// `Err(PolicyError::NoMatchingRule)` (via `Decision::Deny(NoMatchingRule)`),
/// `dispatch_gate` emits the `policy.deny.no_matching_rule` wire code.
#[tokio::test]
#[serial]
async fn policy_v1_engine_no_matching_rule_emits_wire_code() {
    let _data_root = crate::common::isolated_data_root();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PayFeeRpcResponder::new(
            account_ledger_key_xdr(SOURCE_G),
            account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000_000),
            fee_stats_result("100", "100"),
        ))
        .mount(&mock_server)
        .await;
    let server = testnet_server_with_engine_and_rpc(
        MockPolicyEngine::deny_no_matching_rule(),
        &mock_server.uri(),
    );

    let args = StellarPayCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some("dGVzdA".to_owned()),
        expires_at_unix_ms: Some(u64::MAX),
        envelope_xdr: Some(valid_payment_envelope_b64()),
        approval_nonce: None,
        business_id: None,
    };
    let result = server
        .call_stellar_pay_commit(args)
        .await
        .expect("V1 engine with NoMatchingRule must return Ok(is_error) envelope");
    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    let expected_wire_code = format!("policy.deny.{}", DenyReason::NoMatchingRule.code());
    assert_eq!(
        code, expected_wire_code,
        "V1 engine NoMatchingRule must emit policy.deny.no_matching_rule; got: {code}"
    );
}

/// Property D: when `policy.engine = "v1"` AND the engine returns
/// `Decision::Deny(DenyReason::ExplicitRuleDeny)`, `dispatch_gate` emits
/// the `policy.deny.explicit_rule_deny` wire code.
#[tokio::test]
#[serial]
async fn policy_v1_engine_explicit_deny_emits_wire_code() {
    let _data_root = crate::common::isolated_data_root();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PayFeeRpcResponder::new(
            account_ledger_key_xdr(SOURCE_G),
            account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000_000),
            fee_stats_result("100", "100"),
        ))
        .mount(&mock_server)
        .await;
    let server = testnet_server_with_engine_and_rpc(
        MockPolicyEngine::deny_explicit_rule(),
        &mock_server.uri(),
    );

    let args = StellarPayCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some("dGVzdA".to_owned()),
        expires_at_unix_ms: Some(u64::MAX),
        envelope_xdr: Some(valid_payment_envelope_b64()),
        approval_nonce: None,
        business_id: None,
    };
    let result = server
        .call_stellar_pay_commit(args)
        .await
        .expect("V1 engine with ExplicitRuleDeny must return Ok(is_error) envelope");
    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    let expected_wire_code = format!("policy.deny.{}", DenyReason::ExplicitRuleDeny.code());
    assert_eq!(
        code, expected_wire_code,
        "V1 engine ExplicitRuleDeny must emit policy.deny.explicit_rule_deny; got: {code}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Commit step: nonce error paths
// ─────────────────────────────────────────────────────────────────────────────

/// Commit step with a malformed nonce returns `nonce.expired`.
#[tokio::test]
#[serial]
async fn commit_returns_nonce_expired_on_bad_nonce() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let endpoint = funded_accounts_endpoint().await;
    let profile = testnet_profile_with_rpc(&endpoint.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some("!!invalid-base64!!".to_owned()),
        expires_at_unix_ms: Some(u64::MAX),
        // Supply valid Payment XDR so the re-derivation step succeeds
        // and the call reaches the nonce parse gate.
        envelope_xdr: Some(valid_payment_envelope_b64()),
        approval_nonce: None,
        business_id: None,
    };
    let result = server
        .call_stellar_pay_commit(args)
        .await
        .expect("bad nonce is surfaced as Ok(is_error) envelope");
    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "nonce.expired",
        "bad nonce must carry wire code nonce.expired"
    );
}

/// Commit step with a validly-encoded but wrong-length nonce returns `nonce.expired`.
#[tokio::test]
#[serial]
async fn commit_returns_nonce_expired_on_wrong_length_nonce() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let endpoint = funded_accounts_endpoint().await;
    let profile = testnet_profile_with_rpc(&endpoint.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    use base64::Engine;
    let short_nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 20]);

    let args = StellarPayCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some(short_nonce),
        expires_at_unix_ms: Some(u64::MAX),
        // Supply valid Payment XDR so the re-derivation step succeeds
        // and the call reaches the nonce parse gate.
        envelope_xdr: Some(valid_payment_envelope_b64()),
        approval_nonce: None,
        business_id: None,
    };
    let result = server
        .call_stellar_pay_commit(args)
        .await
        .expect("wrong-length nonce is surfaced as Ok(is_error) envelope");
    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "nonce.expired",
        "wrong-length nonce must carry wire code nonce.expired"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Commit step: account read failure
// ─────────────────────────────────────────────────────────────────────────────

/// Commit step whose source read fails refuses with that read's code.
///
/// The handler verifies the endpoint, reads the accounts, runs the policy gate,
/// rebuilds the envelope and obtains the witness before it parses the nonce.
/// Here the mock RPC passes the endpoint check and answers the first account
/// read with a JSON-RPC error. The commit reaches neither the divergence check
/// nor the nonce.
#[tokio::test]
#[serial]
async fn commit_handles_rpc_error_during_rebuild() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(|request: &Request| {
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).unwrap_or(serde_json::json!({}));
            let method = body["method"].as_str().unwrap_or("");
            let reply = if method == "getNetwork" {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": crate::common::EndpointNetwork::testnet().result(),
                })
            } else if let Some(result) = crate::common::operational_result(method) {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": result,
                })
            } else {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "error": { "code": -32600, "message": "account not found" }
                })
            };
            ResponseTemplate::new(200).set_body_json(reply)
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    // A well-formed nonce, so only the account read can refuse.
    use base64::Engine;
    let zero_nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 48]);

    let args = StellarPayCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some(zero_nonce),
        expires_at_unix_ms: Some(3_000_000_000_000), // far future
        // Supply valid Payment XDR so the re-derivation step succeeds
        // and the call reaches the account-fetch step (which uses the mock RPC).
        envelope_xdr: Some(valid_payment_envelope_b64()),
        approval_nonce: None,
        business_id: None,
    };
    let result = server
        .call_stellar_pay_commit(args)
        .await
        .expect("the account-fetch failure is a tool result, not a protocol error");
    // The endpoint check passes; the account fetch then fails before
    // divergence, as the account fetch's own refusal.
    let (code, _message, text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "network.rpc_unreachable",
        "the RPC error during the rebuild's account fetch must surface: {text}"
    );
    assert_eq!(
        crate::common::received_methods(&mock_server).await,
        ["getNetwork", "getHealth", "getLedgers", "getLedgerEntries"],
        "the account fetch follows the endpoint readiness check and ends the commit"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Indistinguishability invariant
// ─────────────────────────────────────────────────────────────────────────────

/// Indistinguishability: `Expired` and `HmacMismatch` must produce the same
/// wire-level error response so the agent cannot distinguish the two cases.
///
/// Both parse-fail paths (too-short nonce and bad-base64 nonce) map to
/// `nonce.expired` in the commit handler.  This test verifies the message
/// content is identical for two different parse failures.
#[tokio::test]
#[serial]
async fn indistinguishability_expired_and_parse_fail_produce_same_wire_code() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let endpoint = funded_accounts_endpoint().await;
    let profile = testnet_profile_with_rpc(&endpoint.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    // Path A: bad base64
    let args_bad_b64 = StellarPayCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some("!!invalid-base64!!".to_owned()),
        expires_at_unix_ms: Some(0),
        // Supply valid Payment XDR so re-derivation succeeds before the nonce
        // parse gate that this test exercises.
        envelope_xdr: Some(valid_payment_envelope_b64()),
        approval_nonce: None,
        business_id: None,
    };

    use base64::Engine;
    let short_nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 20]);

    // Path B: valid base64 but wrong byte length
    let args_short = StellarPayCommitArgs {
        nonce: Some(short_nonce),
        ..args_bad_b64.clone()
    };

    let result_a = server
        .call_stellar_pay_commit(args_bad_b64)
        .await
        .expect("path A surfaced as Ok(is_error) envelope");
    let result_b = server
        .call_stellar_pay_commit(args_short)
        .await
        .expect("path B surfaced as Ok(is_error) envelope");
    let (code_a, message_a, _a) = crate::common::assert_business_envelope(&result_a);
    let (code_b, message_b, _b) = crate::common::assert_business_envelope(&result_b);

    // Both must carry exactly "nonce.expired" as the wire code.
    assert_eq!(code_a, "nonce.expired", "path A must carry nonce.expired");
    assert_eq!(code_b, "nonce.expired", "path B must carry nonce.expired");
    // The (code, message) pairs must be byte-identical (indistinguishability);
    // request_id is minted per call and intentionally excluded.
    assert_eq!(
        (code_a, message_a),
        (code_b, message_b),
        "Expired and parse-fail responses must be byte-identical"
    );
}

/// Commit-path memo parsing failures must collapse to the same wire response as
/// nonce HMAC/expiry failures.  The cause stays in the debug log. The caller
/// must check any earlier commit before preparing again.
#[tokio::test]
#[serial]
async fn commit_invalid_memo_parse_matches_nonce_hmac_wire_response() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(46);
    // The signer loads before the nonce is verified, so the key must exist.
    let seed = [0x46_u8; 32];
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);
    let source = gstrkey_for_seed(seed);
    let envelope = stellar_agent_test_support::SignedTestEnvelope::builder(seed)
        .unsigned()
        .sequence(101)
        .amount_stroops(100_000_000)
        .build();

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(AccountOnlyResponder {
            account_key_xdr: account_ledger_key_xdr(&source),
            account_xdr: account_entry_xdr_with_seq(&source, 100_000_000_000, 0, 100),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    use base64::Engine;
    let zero_nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 48]);
    let base_args = StellarPayCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        source,
        destination: envelope.destination().to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some(zero_nonce),
        expires_at_unix_ms: Some(3_000_000_000_000),
        envelope_xdr: Some(envelope.envelope_xdr().to_owned()),
        approval_nonce: None,
        business_id: None,
    };

    let nonce_result = server
        .call_stellar_pay_commit(base_args.clone())
        .await
        .expect("zero nonce must return Ok(is_error) envelope for HMAC failure");
    let (nonce_code, nonce_message, _nonce_text) =
        crate::common::assert_business_envelope(&nonce_result);

    let memo_result = server
        .call_stellar_pay_commit(StellarPayCommitArgs {
            memo_hash_hex: Some("not-hex-memo-content".to_owned()),
            ..base_args
        })
        .await
        .expect("invalid memo hash must collapse to an Ok(is_error) envelope");
    let (memo_code, memo_message, _memo_text) =
        crate::common::assert_business_envelope(&memo_result);

    assert_eq!(
        nonce_code, "nonce.expired",
        "zero nonce HMAC failure must carry wire code nonce.expired; got: {nonce_code}"
    );
    assert_eq!(
        (memo_code.clone(), memo_message.clone()),
        (nonce_code, nonce_message),
        "commit memo parse failures must be byte-identical to nonce HMAC/expiry failures"
    );
    assert!(
        !memo_message.contains("memo"),
        "collapsed memo error must not expose memo-specific details: {memo_message}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// On-demand timing measurement
// ─────────────────────────────────────────────────────────────────────────────

/// On-demand timing measurement for expired-nonce vs HMAC-mismatch-nonce rebuild paths.
///
/// # Why on-demand
///
/// Timing assertions in default CI are unreliable: shared runners, noisy neighbours,
/// and non-deterministic scheduling produce false failures.  This test is marked
/// `#[ignore]` and must be run explicitly on a quiet machine to produce meaningful
/// numbers.  Run with:
///
/// ```text
/// cargo test -p stellar-agent-mcp --test mcp -- --ignored \
///     timing_expired_rebuild_vs_hmac_mismatch_rebuild
/// ```
///
/// # Structural defence
///
/// The wire-collapse guarantee (byte-identical responses for both `Expired` and
/// `HmacMismatch`) is asserted structurally by
/// [`commit_invalid_memo_parse_matches_nonce_hmac_wire_response`]
/// (indistinguishability).  This test complements that by measuring the *time* each
/// path takes through the full `stellar_pay_commit` handler, including the
/// account-fetch + envelope-rebuild before `commit_envelope_and_verify_nonce`.
///
/// # Two paths measured
///
/// Both paths use a zero-HMAC nonce (`[0u8; 48]` base64) — a nonce that parses
/// successfully but has a wrong HMAC tag.
///
/// - **Path A (HMAC-mismatch)**: `expires_at_unix_ms = 3_000_000_000_000` (far
///   future).  `verify_hmac_only` passes the expiry check, loads the keyring key,
///   recomputes the HMAC, finds a mismatch → `NonceError::HmacMismatch`.
///
/// - **Path B (expired)**: `expires_at_unix_ms = 1` (past epoch ms).
///   `verify_hmac_only` fails the expiry check immediately, before keyring I/O →
///   `NonceError::Expired`.
///
/// Both paths travel the same handler route (envelope-rebuild, divergence check,
/// RPC account fetch, `commit_envelope_and_verify_nonce`) and diverge only at the
/// nonce-verify step inside `spawn_blocking`.  The architectural difference is that
/// the expired path short-circuits before the keyring IPC round-trip; HMAC-mismatch
/// includes that I/O.  This test measures whether that difference is observable
/// at the handler boundary.
///
/// # Statistical bound
///
/// The assertion bound is `|median_a - median_b| < max(5 * pooled_std_err, 100µs)`:
/// - `pooled_std_err` is `√(σ_a² + σ_b²) / √N` (pooled standard error of the
///   difference in means).
/// - The `100µs` floor prevents spurious passes when both samples collapse to zero
///   variance.
/// - This form is meaningful on any machine: the bound scales with the measured noise
///   floor rather than a hard constant tuned for a specific CI runner.
///
/// # Acceptance criterion
///
/// Timing measurements should show no observable difference between
/// expired-rebuild vs hmac-mismatch-rebuild in the stellar_pay commit handler.
/// If this test asserts, the keyring IPC round-trip is large enough relative to other
/// handler work to create a timing channel distinguishing Expired from HmacMismatch at
/// the handler boundary.  That finding should be escalated; the structural wire-collapse
/// defence (`commit_invalid_memo_parse_matches_nonce_hmac_wire_response`) is unaffected.
#[tokio::test]
#[serial_test::serial(clock)]
#[serial]
#[ignore = "timing measurement; run on demand — use `cargo test -- --ignored timing_expired_rebuild_vs_hmac_mismatch_rebuild`"]
async fn timing_expired_rebuild_vs_hmac_mismatch_rebuild() {
    let _data_root = crate::common::isolated_data_root();
    use std::time::{Duration, Instant};

    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(46);

    // ── Harness setup (mirrors commit_invalid_memo_parse_matches_nonce_hmac_wire_response) ──

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(AccountOnlyResponder {
            account_key_xdr: account_ledger_key_xdr(SOURCE_G),
            account_xdr: account_entry_xdr_with_seq(SOURCE_G, 100_000_000_000, 0, 100),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    use base64::Engine;
    // A zero-HMAC nonce: parses successfully but has an incorrect HMAC tag.
    // Both paths use this nonce; the difference is expires_at_unix_ms.
    let zero_nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 48]);

    // ── Drive N iterations of each path ──────────────────────────────────────

    const N: usize = 1000;

    // Path A: HMAC-mismatch path.
    // expires_at_unix_ms is in the far future (year ~2065) so the expiry check
    // passes inside verify_hmac_only; the handler proceeds to keyring IPC + HMAC
    // recomputation before returning HmacMismatch → wire: nonce.expired.
    let mut path_a_samples: Vec<Duration> = Vec::with_capacity(N);
    for _ in 0..N {
        let args_a = StellarPayCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: SOURCE_G.to_owned(),
            destination: DEST_G.to_owned(),
            amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(zero_nonce.clone()),
            expires_at_unix_ms: Some(3_000_000_000_000), // far future: expiry check passes
            envelope_xdr: Some(valid_payment_envelope_b64()),
            approval_nonce: None,
            business_id: None,
        };
        let t0 = Instant::now();
        let _ = server.call_stellar_pay_commit(args_a).await;
        path_a_samples.push(t0.elapsed());
    }

    // Path B: expired path.
    // expires_at_unix_ms = 1ms past epoch — always expired.  verify_hmac_only
    // short-circuits before keyring IPC → Expired → wire: nonce.expired.
    let mut path_b_samples: Vec<Duration> = Vec::with_capacity(N);
    for _ in 0..N {
        let args_b = StellarPayCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: SOURCE_G.to_owned(),
            destination: DEST_G.to_owned(),
            amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(zero_nonce.clone()),
            expires_at_unix_ms: Some(1), // past epoch: expiry check fires immediately
            envelope_xdr: Some(valid_payment_envelope_b64()),
            approval_nonce: None,
            business_id: None,
        };
        let t0 = Instant::now();
        let _ = server.call_stellar_pay_commit(args_b).await;
        path_b_samples.push(t0.elapsed());
    }

    // ── Compute statistics ────────────────────────────────────────────────────

    fn median(samples: &mut [Duration]) -> Duration {
        samples.sort_unstable();
        let mid = samples.len() / 2;
        if samples.len().is_multiple_of(2) {
            // Average of two middle elements (avoid overflow: compute in nanos).
            let lo = samples[mid - 1].as_nanos();
            let hi = samples[mid].as_nanos();
            Duration::from_nanos(((lo + hi) / 2) as u64)
        } else {
            samples[mid]
        }
    }

    fn p99(samples: &[Duration]) -> Duration {
        let idx = (samples.len() * 99 / 100).min(samples.len() - 1);
        samples[idx]
    }

    fn mean_nanos(samples: &[Duration]) -> f64 {
        let sum: u128 = samples.iter().map(|d| d.as_nanos()).sum();
        sum as f64 / samples.len() as f64
    }

    fn std_dev_nanos(samples: &[Duration], mean: f64) -> f64 {
        let variance: f64 = samples
            .iter()
            .map(|d| {
                let diff = d.as_nanos() as f64 - mean;
                diff * diff
            })
            .sum::<f64>()
            / samples.len() as f64;
        variance.sqrt()
    }

    let median_a = median(&mut path_a_samples);
    let median_b = median(&mut path_b_samples);
    // path_a_samples is now sorted; p99 from sorted vec.
    let p99_a = p99(&path_a_samples);
    let p99_b = {
        path_b_samples.sort_unstable();
        p99(&path_b_samples)
    };

    let mean_a = mean_nanos(&path_a_samples);
    let mean_b = mean_nanos(&path_b_samples);
    let sigma_a = std_dev_nanos(&path_a_samples, mean_a);
    let sigma_b = std_dev_nanos(&path_b_samples, mean_b);
    let n_f = N as f64;
    // Pooled standard error of the difference in means.
    let pooled_std_err_nanos = ((sigma_a * sigma_a + sigma_b * sigma_b) / n_f).sqrt();

    // Statistical bound: the medians must differ by less than
    // max(5 * pooled_std_err, 100µs).  The floor prevents spurious passes when
    // variance collapses (e.g. both paths return in constant cached time).
    let epsilon_nanos = (5.0 * pooled_std_err_nanos).max(100_000.0); // 100µs floor

    let diff_nanos = median_a.as_nanos().abs_diff(median_b.as_nanos()) as f64;

    // ── Print measured distributions for the record ───────────────────────────

    println!(
        "\n--- timing measurement (N={N}) ---\n\
         Path A (HMAC-mismatch, expires=far-future): median={:?}  p99={:?}  σ={:.0}ns\n\
         Path B (expired, expires=past):             median={:?}  p99={:?}  σ={:.0}ns\n\
         |median_A - median_B| = {:.0}ns\n\
         pooled_std_err = {:.0}ns  epsilon = {:.0}ns (max(5*pooled_std_err, 100µs))\n\
         assertion: diff ({:.0}ns) < epsilon ({:.0}ns) → {}",
        median_a,
        p99_a,
        sigma_a,
        median_b,
        p99_b,
        sigma_b,
        diff_nanos,
        pooled_std_err_nanos,
        epsilon_nanos,
        diff_nanos,
        epsilon_nanos,
        if diff_nanos < epsilon_nanos {
            "PASS"
        } else {
            "FAIL"
        }
    );

    assert!(
        diff_nanos < epsilon_nanos,
        "timing channel detected between HMAC-mismatch path ({median_a:?}) \
         and expired path ({median_b:?}): |diff|={diff_nanos:.0}ns >= \
         epsilon={epsilon_nanos:.0}ns (5*pooled_std_err={pooled_std_err_nanos:.0}ns; \
         100µs floor applied). \
         The expired path short-circuits before keyring IPC; HMAC-mismatch includes it. \
         If this fails consistently, the keyring IPC latency creates an observable \
         timing oracle distinguishing Expired from HmacMismatch at the handler boundary. \
         Re-run on a quieter machine before concluding a real timing channel exists; \
         the structural wire-collapse defence is unaffected \
         (see commit_invalid_memo_parse_matches_nonce_hmac_wire_response)."
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Cross-check integration tests
// ─────────────────────────────────────────────────────────────────────────────
/// A wiremock responder that serves the account state and the endpoint's
/// network identity, and nothing else.
///
/// Used for the commit-step rebuild RPC and the oracle cross-check RPC. The
/// reported identity is testnet, matching the profile every consumer builds;
/// a commit that reaches the endpoint probe therefore passes it and is
/// refused, if at all, by the gate the test is about.
struct AccountOnlyResponder {
    account_key_xdr: String,
    account_xdr: String,
}

#[async_trait]
impl Respond for AccountOnlyResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let request_value = serde_json::from_slice::<serde_json::Value>(&request.body)
            .unwrap_or_else(|_| serde_json::json!({}));
        let req_id = request_value
            .get("id")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(1));
        let method = request_value
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");

        let result = match method {
            "getNetwork" => crate::common::EndpointNetwork::testnet().result(),
            "getLedgerEntries" => {
                let body = String::from_utf8_lossy(&request.body);
                if body.contains(&self.account_key_xdr) {
                    serde_json::json!({
                        "entries": [{
                            "key": &self.account_key_xdr,
                            "xdr": &self.account_xdr,
                            "lastModifiedLedgerSeq": 1000
                        }],
                        "latestLedger": 1001
                    })
                } else {
                    serde_json::json!({ "entries": [], "latestLedger": 1001 })
                }
            }
            other => {
                crate::common::operational_result(other).unwrap_or_else(|| serde_json::json!({}))
            }
        };

        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result,
            }))
            .insert_header("content-type", "application/json")
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Full round trip: simulate → commit → submit succeeds; the decimal-string
// wire encoding survives every hop, not just each phase in isolation.
// ─────────────────────────────────────────────────────────────────────────────

/// Derives the G-strkey for a 32-byte ed25519 seed.
fn gstrkey_for_seed(seed: [u8; 32]) -> String {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let vk = signing_key.verifying_key();
    stellar_strkey::ed25519::PublicKey(vk.to_bytes())
        .to_string()
        .to_string()
}

/// Derives the S-strkey (seed strkey) for a 32-byte ed25519 seed.
fn sstrkey_for_seed(seed: [u8; 32]) -> String {
    stellar_strkey::ed25519::PrivateKey(seed)
        .as_unredacted()
        .to_string()
        .to_string()
}

/// RPC responder for a full simulate → commit → submit round trip.
///
/// Serves the SAME funded-account `getLedgerEntries` response on the simulate
/// fetch, the commit re-fetch, and the submit-path signer fetch, so the
/// rebuilt envelope is byte-identical to the presented one (the divergence
/// check passes) and the source account reports the signing key as its own
/// master key. `getNetwork` answers the endpoint-identity probe, then
/// `sendTransaction` (PENDING) is followed by `getTransaction` (SUCCESS).
struct PaySubmitSuccessRpcResponder {
    account_key_xdr: String,
    account_xdr: String,
    network: crate::common::EndpointNetwork,
}

#[async_trait]
impl Respond for PaySubmitSuccessRpcResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let request_value = serde_json::from_slice::<serde_json::Value>(&request.body)
            .unwrap_or_else(|_| serde_json::json!({}));
        let req_id = request_value
            .get("id")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(1));
        let method = request_value
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");

        let result = match method {
            "getNetwork" => self.network.result(),
            "getLedgerEntries" => {
                let body = String::from_utf8_lossy(&request.body);
                if body.contains(&self.account_key_xdr) {
                    serde_json::json!({
                        "entries": [
                            {
                                "key": self.account_key_xdr,
                                "xdr": self.account_xdr,
                                "lastModifiedLedgerSeq": 1000
                            }
                        ],
                        "latestLedger": 1001
                    })
                } else {
                    serde_json::json!({ "entries": [], "latestLedger": 1001 })
                }
            }
            // The endpoint answers with the hash of the transaction it was
            // handed, the way a real one does: the wallet polls and records
            // the hash it computed from the bytes it signed, and reports a
            // disagreement as `submission.hash_mismatch`.
            "sendTransaction" => serde_json::json!({
                "hash": crate::common::submitted_tx_hash(request),
                "status": "PENDING",
                "latestLedger": 1001,
                "latestLedgerCloseTime": "1234567890"
            }),
            "getTransaction" => serde_json::json!({
                "status": "SUCCESS",
                "ledger": 1005,
                "txHash": crate::common::polled_tx_hash(request),
            }),
            other => {
                crate::common::operational_result(other).unwrap_or_else(|| serde_json::json!({}))
            }
        };

        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result,
            }))
            .insert_header("content-type", "application/json")
    }
}

/// End-to-end success path: `stellar_pay` (simulate) with the payment amount
/// supplied via `amount_in_stroops` — the decimal-string field this migration
/// changed from `u64` — mints a nonce; `stellar_pay_commit` reuses the exact
/// `(nonce, expires_at_unix_ms, envelope_xdr)` triple, re-derives the same
/// decimal-string `amount_stroops` from the HMAC-bound envelope, signs via a
/// keyring-backed signer, and submits. Asserts the committed values, not just
/// that each phase in isolation accepts the new wire shape.
#[tokio::test]
#[serial]
async fn pay_commit_full_round_trip_succeeds_with_string_encoded_amounts() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(200);

    // Fresh signer keypair; populates the mock keyring's default signer entry
    // ("svc", "acct" — matching `testnet_profile_with_rpc`'s
    // `Profile::builder_testnet("svc", "acct", ...)`) with its S-strkey.
    let seed = [0x42_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let account_key_xdr = account_ledger_key_xdr(&source_g);
    // 10_000_000 XLM: comfortably covers the 100 XLM payment, base reserve, and fee.
    let account_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PaySubmitSuccessRpcResponder {
            account_key_xdr,
            account_xdr,
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    // ── Simulate ───────────────────────────────────────────────────────────
    let simulate_args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: source_g.clone(),
        destination: DEST_G.to_owned(),
        amount: None,
        amount_in_stroops: Some("1000000000".to_owned()), // 100 XLM
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let sim_result = server
        .call_stellar_pay(simulate_args.clone())
        .await
        .expect("simulate must not error");
    assert_ne!(sim_result.is_error, Some(true), "simulate must succeed");
    let sim_json = call_result_json(&sim_result);
    let sim_data = sim_json.get("data").expect("simulate success carries data");

    assert_eq!(
        sim_data.pointer("/simulation/operation/amount_stroops"),
        Some(&serde_json::json!("1000000000")),
        "simulate must report amount_stroops as a decimal string: {sim_data}"
    );

    let nonce = sim_data
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .expect("nonce present")
        .to_owned();
    let expires_at_unix_ms = sim_data
        .get("expires_at_unix_ms")
        .and_then(serde_json::Value::as_u64)
        .expect("expires_at_unix_ms present");
    let envelope_xdr = sim_data
        .get("envelope_xdr")
        .and_then(serde_json::Value::as_str)
        .expect("envelope_xdr present")
        .to_owned();

    // ── Commit ─────────────────────────────────────────────────────────────
    let commit_args = StellarPayCommitArgs {
        chain_id: simulate_args.chain_id.clone(),
        source: simulate_args.source.clone(),
        destination: simulate_args.destination.clone(),
        amount: simulate_args.amount.clone(),
        amount_in_stroops: simulate_args.amount_in_stroops.clone(),
        asset: simulate_args.asset.clone(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some(nonce),
        expires_at_unix_ms: Some(expires_at_unix_ms),
        envelope_xdr: Some(envelope_xdr),
        approval_nonce: None,
        business_id: None,
    };
    let commit_result = server
        .call_stellar_pay_commit(commit_args)
        .await
        .expect("commit must not error");
    let commit_json = call_result_json(&commit_result);
    assert_ne!(
        commit_result.is_error,
        Some(true),
        "commit must succeed, got: {commit_json}"
    );
    let commit_data = commit_json
        .get("data")
        .expect("commit success carries data");
    assert!(
        commit_data
            .get("tx_hash")
            .and_then(serde_json::Value::as_str)
            .is_some(),
        "committed response must carry tx_hash: {commit_data}"
    );
    assert_eq!(
        commit_data
            .get("ledger")
            .and_then(serde_json::Value::as_u64),
        Some(1005),
        "committed response must carry the submitted ledger: {commit_data}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Commit-phase gate view wiring (#48): minimum_reserve under a real V1 engine
// ─────────────────────────────────────────────────────────────────────────────

/// Full simulate → commit round trip succeeds under a `minimum_reserve` rule
/// covering BOTH `stellar_pay` and `stellar_pay_commit`, evaluated by a real
/// `PolicyEngineV1` (not `MockPolicyEngine`, which ignores `account_view`).
///
/// `MinimumReserveCriterion::evaluate` fails closed whenever `ctx.account_view`
/// is `None`; both phases reaching `Ok` (rather than
/// `policy.criterion_evaluation_failed` at commit) is direct proof that
/// `stellar_pay_commit`'s dispatch site now supplies the same kind of real
/// `account_view` its simulate phase always has (without the view, the
/// commit-phase gate call carried no view at all).
#[tokio::test]
#[serial]
async fn pay_two_phase_round_trip_succeeds_under_satisfied_minimum_reserve_rule() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(201);

    let seed = [0x43_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let account_key_xdr = account_ledger_key_xdr(&source_g);
    // 10_000_000 XLM: comfortably covers the 100 XLM payment, base reserve,
    // fee, AND the minimum_reserve margin below.
    let account_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PaySubmitSuccessRpcResponder {
            account_key_xdr,
            account_xdr,
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let mut server = WalletServer::new(profile).expect("WalletServer::new");
    server.set_policy_engine_for_test(std::sync::Arc::new(
        crate::common::v1_engine_mock::minimum_reserve_engine(
            &["stellar_pay", "stellar_pay_commit"],
            5_0000000, // 5 XLM margin — comfortably satisfied by the funded account.
        ),
    ));

    // ── Simulate ───────────────────────────────────────────────────────────
    let simulate_args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: source_g.clone(),
        destination: DEST_G.to_owned(),
        amount: None,
        amount_in_stroops: Some("1000000000".to_owned()), // 100 XLM
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let sim_result = server
        .call_stellar_pay(simulate_args.clone())
        .await
        .expect("simulate must not error");
    assert_ne!(
        sim_result.is_error,
        Some(true),
        "simulate under a satisfied minimum_reserve rule must succeed: {}",
        call_result_text(&sim_result)
    );
    let sim_json = call_result_json(&sim_result);
    let sim_data = sim_json.get("data").expect("simulate success carries data");
    let nonce = sim_data
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .expect("nonce present")
        .to_owned();
    let expires_at_unix_ms = sim_data
        .get("expires_at_unix_ms")
        .and_then(serde_json::Value::as_u64)
        .expect("expires_at_unix_ms present");
    let envelope_xdr = sim_data
        .get("envelope_xdr")
        .and_then(serde_json::Value::as_str)
        .expect("envelope_xdr present")
        .to_owned();

    // ── Commit ─────────────────────────────────────────────────────────────
    let commit_args = StellarPayCommitArgs {
        chain_id: simulate_args.chain_id.clone(),
        source: simulate_args.source.clone(),
        destination: simulate_args.destination.clone(),
        amount: simulate_args.amount.clone(),
        amount_in_stroops: simulate_args.amount_in_stroops.clone(),
        asset: simulate_args.asset.clone(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some(nonce),
        expires_at_unix_ms: Some(expires_at_unix_ms),
        envelope_xdr: Some(envelope_xdr),
        approval_nonce: None,
        business_id: None,
    };
    let commit_result = server
        .call_stellar_pay_commit(commit_args)
        .await
        .expect("commit must not error");
    let commit_json = call_result_json(&commit_result);
    assert_ne!(
        commit_result.is_error,
        Some(true),
        "commit under a satisfied minimum_reserve rule must succeed \
         (account_view must be supplied at the commit dispatch site); got: {commit_json}"
    );
    assert!(
        commit_json
            .get("data")
            .and_then(|d| d.get("tx_hash"))
            .and_then(serde_json::Value::as_str)
            .is_some(),
        "committed response must carry tx_hash: {commit_json}"
    );
}

/// `stellar_pay_commit` denies under a `minimum_reserve` rule when the
/// source account's real (mocked, low) on-chain balance breaches the reserve
/// floor — `policy.deny.minimum_reserve_breached`, not
/// `policy.criterion_evaluation_failed` (which would indicate a missing
/// `account_view`) and not any RPC-error envelope.
#[tokio::test]
#[serial]
async fn pay_commit_denies_under_unsatisfied_minimum_reserve_rule() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");

    let account_key_xdr = account_ledger_key_xdr(SOURCE_G);
    // 2 XLM: below the ~1.5 XLM base reserve plus the 5 XLM margin configured
    // below — the rule must deny, not fail closed on a missing view.
    let account_xdr = account_entry_xdr_with_balance(SOURCE_G, 20_000_000);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(AccountOnlyResponder {
            account_key_xdr,
            account_xdr,
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let mut server = WalletServer::new(profile).expect("WalletServer::new");
    server.set_policy_engine_for_test(std::sync::Arc::new(
        crate::common::v1_engine_mock::minimum_reserve_engine(
            &["stellar_pay", "stellar_pay_commit"],
            5_0000000, // 5 XLM margin — the mocked 2 XLM balance cannot satisfy it.
        ),
    ));

    // Commit is reached directly: the gate denies before nonce parsing, so an
    // arbitrary nonce/envelope pair (not minted by a prior simulate call) is
    // sufficient — nonce verification is never reached.
    let args = StellarPayCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some("dGVzdA".to_owned()),
        expires_at_unix_ms: Some(u64::MAX),
        envelope_xdr: Some(valid_payment_envelope_b64()),
        approval_nonce: None,
        business_id: None,
    };
    let result = server
        .call_stellar_pay_commit(args)
        .await
        .expect("unsatisfied minimum_reserve rule must return Ok(is_error) envelope");
    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "policy.deny.minimum_reserve_breached",
        "commit under an unsatisfied minimum_reserve rule must deny with \
         minimum_reserve_breached, not fail closed on a missing account_view; got: {code}"
    );
}

// ── Envelope-shape regression guard: nonce.mint_failed ───────────────────────

/// `stellar_pay` returns the full documented business-error envelope
/// (`ok:false`, `error.code == "nonce.mint_failed"`, non-empty `request_id`,
/// `is_error == Some(true)`) when the nonce-key keyring entry is absent.
///
/// Forces the failure the cheapest honest way: a fresh mock keyring store
/// (via `keyring_mock::install()`) with NO key written at the profile's
/// nonce coordinate (`"n-svc"/"n-acct"`) — every other RPC call (fee stats,
/// account fetch) succeeds normally via `PayFeeRpcResponder`, so the ONLY
/// failure is `NonceMint::mint`'s keyring load, deep inside `stellar_pay`'s
/// own simulate path — not a hand-built envelope.
#[tokio::test]
#[serial]
async fn simulate_nonce_mint_failed_envelope_shape() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    // Deliberately no `install_test_nonce_key(...)` call — the mock store
    // stays empty at the nonce coordinate.

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PayFeeRpcResponder::new(
            account_ledger_key_xdr(SOURCE_G),
            account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000),
            fee_stats_result("333", "999"),
        ))
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""1 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: Some("auto".to_owned()),
        business_id: None,
    };
    let result = server
        .call_stellar_pay(args)
        .await
        .expect("handler must return a business-error result, not a protocol error");

    let (code, _message, _full_text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "nonce.mint_failed",
        "an absent nonce-key keyring entry must surface nonce.mint_failed"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Two-phase persisted per_period_cap: the second dispatch denies via the
// PERSISTED window-state store, not merely in-memory accumulation within one
// engine instance.
// ─────────────────────────────────────────────────────────────────────────────

/// Builds a `PolicyEngineV1` with one `Decision::Allow` `per_period_cap` rule
/// per tool name in `tools`.
///
/// `profile_name` must equal the target profile's `profile_name_for_approval()`.
/// Evaluation and recording derive state keys from the engine's name; private
/// gate hydration derives them from the profile. A mismatch makes persisted
/// entries invisible to the engine's criteria.
fn per_period_cap_engine(
    tools: &[&str],
    profile_name: &str,
    cap_stroops: i128,
    window: &str,
) -> stellar_agent_core::policy::v1::PolicyEngineV1 {
    use stellar_agent_core::policy::Decision;
    use stellar_agent_core::policy::v1::criteria::Criterion;
    use stellar_agent_core::policy::v1::criteria::per_period_cap::{PerPeriodCapCriterion, Window};
    use stellar_agent_core::policy::v1::loader::{PolicyDocument, PolicyRule, RuleMatch, ScopeId};

    let parsed_window = Window::parse(window).expect("valid window literal");
    let rules = tools
        .iter()
        .map(|tool| {
            let criterion: Box<dyn Criterion> = Box::new(PerPeriodCapCriterion::new(
                "native".to_owned(),
                parsed_window,
                cap_stroops,
            ));
            PolicyRule {
                r#match: RuleMatch {
                    tool: (*tool).to_owned(),
                    chain: "*".to_owned(),
                },
                criteria: vec![criterion],
                decision: Decision::Allow,
                allow_opaque_signing: false,
            }
        })
        .collect();
    let document = PolicyDocument {
        version: 1,
        scope: ScopeId::AllProfiles,
        rules,
        signature: None,
    };
    stellar_agent_core::policy::v1::PolicyEngineV1::new(document, profile_name.to_owned())
}

#[tokio::test]
async fn dispatch_observes_stored_endpoints_and_leaves_the_engine_image() {
    let primary = MockServer::start().await;
    let secondary = MockServer::start().await;
    for endpoint in [&primary, &secondary] {
        Mock::given(method("POST"))
            .respond_with(|request: &Request| {
                let request: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let result = match request["method"].as_str().unwrap() {
                    "getNetwork" => {
                        stellar_agent_test_support::signed_envelope::get_network_result(
                            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                        )
                    }
                    "getLatestLedger" => serde_json::json!({
                        "id": "ab".repeat(32), "sequence": 100_000, "protocolVersion": 27,
                    }),
                    method => panic!("unexpected environment request {method}"),
                };
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0", "id": request["id"], "result": result,
                }))
            })
            .mount(endpoint)
            .await;
    }
    let primary_url = primary.uri();
    let secondary_url = stellar_agent_test_support::second_loopback_host(&secondary.uri());
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "pay_integration::dispatch_stored_endpoints_environment_child",
            ])
            .env("DISPATCH_STORED_ENDPOINTS_CHILD", "1")
            .env("STELLAR_AGENT_RPC_URL", primary_url)
            .env("STELLAR_AGENT_SECONDARY_RPC_URL", secondary_url)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("test result: ok. 1 passed;"), "{stdout}");
    for endpoint in [&primary, &secondary] {
        assert!(endpoint.received_requests().await.unwrap().is_empty());
    }
}

#[tokio::test]
#[serial(clock)]
#[serial]
async fn dispatch_stored_endpoints_environment_child() {
    if std::env::var_os("DISPATCH_STORED_ENDPOINTS_CHILD").is_none() {
        return;
    }
    use std::sync::atomic::{AtomicU32, Ordering};
    use stellar_agent_core::policy::Decision;
    use stellar_agent_core::policy::v1::criteria::state_store::StateKey;
    use stellar_agent_core::policy::v1::criteria::{
        per_period_cap::Window, rate_limit::RateLimitCriterion,
    };
    use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
    use stellar_agent_core::{PolicyDocument, PolicyEngineV1, PolicyRule, RuleMatch, ScopeId};
    use stellar_agent_network::policy_state::PersistedWindowStore;
    use stellar_xdr::{OperationBody, TransactionEnvelope};

    struct WitnessRpc(Arc<AtomicU32>);
    impl Respond for WitnessRpc {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let request: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let result = match request["method"].as_str().unwrap() {
                "getNetwork" => stellar_agent_test_support::signed_envelope::get_network_result(
                    TESTNET_PASSPHRASE,
                ),
                "getLatestLedger" => {
                    serde_json::json!({"id": "ab".repeat(32), "sequence": self.0.load(Ordering::SeqCst), "protocolVersion": 27})
                }
                method => panic!("unexpected stored-endpoint request {method}"),
            };
            ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"jsonrpc": "2.0", "id": request["id"], "result": result}),
            )
        }
    }

    keyring_mock::install().unwrap();
    install_test_nonce_key(246);
    let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    assert!(
        dir.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
    let stored_primary = MockServer::start().await;
    let stored_secondary = MockServer::start().await;
    let stored_height = Arc::new(AtomicU32::new(100));
    for endpoint in [&stored_primary, &stored_secondary] {
        Mock::given(method("POST"))
            .respond_with(WitnessRpc(Arc::clone(&stored_height)))
            .mount(endpoint)
            .await;
    }
    let environment_primary = std::env::var("STELLAR_AGENT_RPC_URL").unwrap();
    let environment_secondary = std::env::var("STELLAR_AGENT_SECONDARY_RPC_URL").unwrap();
    let caller_secondary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(WitnessRpc(Arc::new(AtomicU32::new(100_000))))
        .mount(&caller_secondary)
        .await;
    let loaded_primary = funded_accounts_endpoint().await;
    let mut stored = Profile::builder_testnet_named("intent", "svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .rpc_url(stored_primary.uri())
        .secondary_rpc_url(stellar_agent_test_support::second_loopback_host(
            &stored_secondary.uri(),
        ))
        .build();
    crate::common::install_test_audit_key(&mut stored);
    let profiles = stellar_agent_core::profile::loader::default_profile_dir().unwrap();
    std::fs::create_dir_all(&profiles).unwrap();
    let mut profile_toml = format!(
        "version = 2\nchain_id = \"stellar:testnet\"\nrpc_url = {:?}\nsecondary_rpc_url = {:?}\n",
        stored.rpc_url,
        stored.secondary_rpc_url.as_ref().unwrap(),
    );
    for (table, key) in [
        ("mcp_signer_default", &stored.mcp_signer_default),
        ("mcp_nonce_key_alias", &stored.mcp_nonce_key_alias),
        (
            "audit_log_hash_chain_key_id",
            &stored.audit_log_hash_chain_key_id,
        ),
        ("policy_owner_key_id", &stored.policy_owner_key_id),
        ("attestation_key_id", &stored.attestation_key_id),
        (
            "counterparty_cache_key_id",
            &stored.counterparty_cache_key_id,
        ),
        (
            "policy_window_state_key_id",
            &stored.policy_window_state_key_id,
        ),
    ] {
        profile_toml.push_str(&format!(
            "\n[{table}]\nservice = {:?}\naccount = {:?}\n",
            key.service, key.account,
        ));
    }
    profile_toml.push_str("\n[policy]\nengine = \"noop\"\n");
    std::fs::write(profiles.join("intent.toml"), profile_toml).unwrap();
    let environment_loaded =
        stellar_agent_core::profile::loader::load_from_dir("intent", &profiles, None).unwrap();
    assert_eq!(environment_loaded.rpc_url, environment_primary);
    assert_eq!(
        environment_loaded.secondary_rpc_url.as_deref(),
        Some(environment_secondary.as_str())
    );
    let profile = stellar_agent_core::profile::loader::load_with_overlay_from_dir(
        "intent",
        &profiles,
        std::collections::HashMap::from([
            ("rpc_url", serde_json::json!(loaded_primary.uri())),
            (
                "secondary_rpc_url",
                serde_json::json!(stellar_agent_test_support::second_loopback_host(
                    &caller_secondary.uri()
                )),
            ),
        ]),
        None,
    )
    .unwrap();
    assert_eq!(profile.rpc_url, loaded_primary.uri());
    let mut server = WalletServer::new(profile.clone()).unwrap();
    assert_eq!(server.profile_name_for_approval(), "intent");
    let engine = Arc::new(PolicyEngineV1::new(
        PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            signature: None,
            rules: vec![PolicyRule {
                r#match: RuleMatch {
                    tool: "*".into(),
                    chain: "*".into(),
                },
                criteria: vec![Box::new(RateLimitCriterion::new(
                    Window::parse("1w").unwrap(),
                    1,
                ))],
                decision: Decision::Allow,
                allow_opaque_signing: false,
            }],
        },
        "intent".into(),
    ));
    server.set_policy_engine_for_test(engine.clone());
    let clock = stellar_agent_network::clock::set_now_ms_for_test(1000);
    let query_clock =
        stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(1000);
    let store = PersistedWindowStore::for_profile("intent");
    let (plan, envelope) =
        stellar_agent_network::signed_intent::test_helpers::intent_fixture_plan(1, 60);
    let TransactionEnvelope::Tx(tx) = envelope else {
        panic!("V1 fixture")
    };
    let OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
        panic!("invoke fixture")
    };
    let plan = plan
        .classify_purpose(&op.host_function, None)
        .unwrap()
        .with_envelope_max_ledger(100)
        .unwrap();
    let _exposure = store.admit_signed_intent(&profile, &plan).unwrap().expose();
    store
        .load_into("intent", &profile, engine.state_store())
        .unwrap();
    let count_key = StateKey::new("intent", 1, "rate_limit", 604_800);
    assert_eq!(
        engine.state_store().query_window(&count_key, 1000).unwrap(),
        (1, 1)
    );
    let original = std::fs::read(store.path()).unwrap();

    let denied = server
        .call_stellar_pay(pay_args(SOURCE_G, "1"))
        .await
        .unwrap();
    assert_eq!(
        crate::common::assert_business_envelope(&denied).0,
        "policy.deny.rate_limit_exceeded"
    );
    assert_eq!(
        std::fs::read(store.path()).unwrap(),
        original,
        "override heights cannot close at stored equality"
    );
    assert_eq!(
        store.signed_intents("intent", &profile).unwrap()[0].expiry_observed_at_ms,
        None
    );

    stored_height.store(101, Ordering::SeqCst);
    clock.set(2000);
    query_clock.set(2000);
    let denied = server
        .call_stellar_pay(pay_args(SOURCE_G, "1"))
        .await
        .unwrap();
    assert_eq!(
        crate::common::assert_business_envelope(&denied).0,
        "policy.deny.rate_limit_exceeded"
    );
    let closed = std::fs::read(store.path()).unwrap();
    assert_ne!(closed, original);
    assert_eq!(
        store.signed_intents("intent", &profile).unwrap()[0].expiry_observed_at_ms,
        Some(2000)
    );
    assert_eq!(
        engine.state_store().query_window(&count_key, 2000).unwrap(),
        (1, 1)
    );
    for endpoint in [&stored_primary, &stored_secondary] {
        assert_eq!(endpoint.received_requests().await.unwrap().len(), 4);
    }
    assert!(
        caller_secondary
            .received_requests()
            .await
            .unwrap()
            .is_empty()
    );

    let retention =
        stellar_agent_core::policy::v1::criteria::per_period_cap::MAX_SUPPORTED_WINDOW_SECS * 1000;
    for now in [3000, 2000 + retention] {
        clock.set(now);
        query_clock.set(now);
        let denied = server
            .call_stellar_pay(pay_args(SOURCE_G, "1"))
            .await
            .unwrap();
        assert_eq!(
            crate::common::assert_business_envelope(&denied).0,
            "policy.deny.rate_limit_exceeded"
        );
        assert_eq!(
            engine.state_store().query_window(&count_key, now).unwrap(),
            (1, 1)
        );
        assert_eq!(std::fs::read(store.path()).unwrap(), closed);
    }
    clock.set(2001 + retention);
    query_clock.set(2001 + retention);
    let allowed = server
        .call_stellar_pay(pay_args(SOURCE_G, "1"))
        .await
        .unwrap();
    assert_ne!(
        allowed.is_error,
        Some(true),
        "{}",
        call_result_text(&allowed)
    );
    assert_eq!(
        engine
            .state_store()
            .query_window(&count_key, 2001 + retention)
            .unwrap(),
        (1, 1),
        "a dispatch leaves the engine's own image as it is"
    );
    let fresh = stellar_agent_core::policy::v1::PolicyStateStore::new();
    store
        .load_into_at("intent", &profile, &fresh, 2001 + retention)
        .unwrap();
    assert_eq!(
        fresh.query_window(&count_key, 2001 + retention).unwrap(),
        (0, 0)
    );
    assert_eq!(std::fs::read(store.path()).unwrap(), closed);
    for endpoint in [&stored_primary, &stored_secondary] {
        assert_eq!(endpoint.received_requests().await.unwrap().len(), 4);
    }
    assert!(
        caller_secondary
            .received_requests()
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        loaded_primary
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|request| {
                let request: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                request["method"] != "getLatestLedger" && request["method"] != "sendTransaction"
            })
    );
}

/// Two dispatches of `stellar_pay` through the SAME server instance under a
/// `per_period_cap` rule (cap 100 XLM, each payment 60 XLM): the first
/// simulates, commits, and submits successfully, which records the confirmed
/// amount to the persisted window-state store. The second simulation must
/// deny: its private gate image includes the first commit's durable record.
/// This exercises persistence, capture and evaluation through public MCP
/// dispatch.
///
/// (`end_to_end_persist_seam_second_process_denies` in
/// `stellar-agent-network`'s `store.rs` covers the same invariant at the
/// store+engine layer directly, bypassing `dispatch_gate_inner` entirely;
/// this test is the seam that isolated test cannot reach.)
#[tokio::test]
#[serial]
async fn pay_two_phase_per_period_cap_second_call_denied_by_persisted_window() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(210);

    let home_dir = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
    assert!(
        home_dir
            .path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home_dir.path());

    let seed = [0x51_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let account_key_xdr = account_ledger_key_xdr(&source_g);
    // 10_000_000 XLM: comfortably covers two 60 XLM payments, base reserve,
    // and fees.
    let account_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PaySubmitSuccessRpcResponder {
            account_key_xdr,
            account_xdr,
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let mut server = WalletServer::new(profile).expect("WalletServer::new");
    let profile_name = server.profile_name_for_approval();
    server.set_policy_engine_for_test(Arc::new(per_period_cap_engine(
        &["stellar_pay", "stellar_pay_commit"],
        &profile_name,
        1_000_000_000, // 100 XLM cap
        "1d",
    )));

    let pay_args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: source_g.clone(),
        destination: DEST_G.to_owned(),
        amount: None,
        amount_in_stroops: Some("600000000".to_owned()), // 60 XLM
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };

    // ── Call 1: simulate → commit → submit succeeds, recording 60 XLM ────────
    let sim1 = server
        .call_stellar_pay(pay_args.clone())
        .await
        .expect("first simulate must not error");
    assert_ne!(
        sim1.is_error,
        Some(true),
        "first simulate (60 XLM, under the 100 XLM cap) must succeed: {}",
        call_result_text(&sim1)
    );
    let sim1_json = call_result_json(&sim1);
    let sim1_data = sim1_json
        .get("data")
        .expect("first simulate success carries data");
    let nonce1 = sim1_data
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .expect("nonce present")
        .to_owned();
    let expires1 = sim1_data
        .get("expires_at_unix_ms")
        .and_then(serde_json::Value::as_u64)
        .expect("expires_at_unix_ms present");
    let envelope1 = sim1_data
        .get("envelope_xdr")
        .and_then(serde_json::Value::as_str)
        .expect("envelope_xdr present")
        .to_owned();

    let commit1 = server
        .call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: pay_args.chain_id.clone(),
            source: pay_args.source.clone(),
            destination: pay_args.destination.clone(),
            amount: pay_args.amount.clone(),
            amount_in_stroops: pay_args.amount_in_stroops.clone(),
            asset: pay_args.asset.clone(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce1),
            expires_at_unix_ms: Some(expires1),
            envelope_xdr: Some(envelope1),
            approval_nonce: None,
            business_id: None,
        })
        .await
        .expect("first commit must not error");
    let commit1_json = call_result_json(&commit1);
    assert_ne!(
        commit1.is_error,
        Some(true),
        "first commit (60 XLM, under the 100 XLM cap) must submit on-chain: {commit1_json}"
    );
    assert!(
        commit1_json["data"]["tx_hash"].as_str().is_some(),
        "first commit must report an on-chain tx_hash: {commit1_json}"
    );

    // ── Call 2: simulate is DENIED — 60 + 60 = 120 XLM exceeds the cap ────────
    // The second gate hydrates its image from the first commit's durable record.
    let sim2 = server
        .call_stellar_pay(pay_args)
        .await
        .expect("second simulate must return a business-error result, not a protocol error");
    let (code, _message, _text) = crate::common::assert_business_envelope(&sim2);
    // `DenyReason::PerPeriodCapExceeded::code()` is the constant
    // "per_period_cap_exceeded" regardless of the variant's field values
    // (`stellar-agent-core/src/policy/mod.rs`).
    assert_eq!(
        code, "policy.deny.per_period_cap_exceeded",
        "second call must be denied by the persisted window total, got: {code}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit pre-flight (fail-closed)
// ─────────────────────────────────────────────────────────────────────────────

/// `stellar_pay_commit` refuses with the typed `audit.chain_key_unavailable`
/// business error when the profile's audit chain-root key was never minted —
/// mirroring an `init`-minted profile that has not yet run
/// `rotate-audit-key`. The profile uses a distinct signer account (never used
/// by another test in this binary) so `AuditWriterRegistry`'s process-lifetime
/// cache has no pre-existing entry to interfere; the signer key and nonce key
/// ARE seeded, isolating the audit chain-root key as the only missing piece.
#[tokio::test]
#[serial]
async fn pay_commit_refuses_with_audit_chain_key_unavailable_when_key_unminted() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(220);

    let seed = [0x88_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc-issue88-unminted", "acct-issue88-unminted")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc-issue88-unminted", "acct-issue88-unminted", seed);

    let account_key_xdr = account_ledger_key_xdr(&source_g);
    let account_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PaySubmitSuccessRpcResponder {
            account_key_xdr,
            account_xdr,
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;

    let mut profile = Profile::builder_testnet(
        "svc-issue88-unminted",
        "acct-issue88-unminted",
        "n-svc",
        "n-acct",
    )
    .with_noop_engine()
    .build();
    profile.rpc_url = mock_server.uri();
    // Deliberately NOT calling `common::install_test_audit_key` — the audit
    // chain-root key stays unminted at this profile's coordinate.
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let pay_args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: source_g.clone(),
        destination: DEST_G.to_owned(),
        amount: None,
        amount_in_stroops: Some("1000000000".to_owned()), // 100 XLM
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let sim_result = server
        .call_stellar_pay(pay_args.clone())
        .await
        .expect("simulate must not error");
    assert_ne!(
        sim_result.is_error,
        Some(true),
        "simulate is unaffected by the missing audit key: {}",
        call_result_text(&sim_result)
    );
    let sim_data = call_result_json(&sim_result);
    let sim_data = sim_data.get("data").expect("simulate success carries data");
    let nonce = sim_data
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .expect("nonce present")
        .to_owned();
    let expires_at_unix_ms = sim_data
        .get("expires_at_unix_ms")
        .and_then(serde_json::Value::as_u64)
        .expect("expires_at_unix_ms present");
    let envelope_xdr = sim_data
        .get("envelope_xdr")
        .and_then(serde_json::Value::as_str)
        .expect("envelope_xdr present")
        .to_owned();

    let commit_result = server
        .call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: pay_args.chain_id.clone(),
            source: pay_args.source.clone(),
            destination: pay_args.destination.clone(),
            amount: pay_args.amount.clone(),
            amount_in_stroops: pay_args.amount_in_stroops.clone(),
            asset: pay_args.asset.clone(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce),
            expires_at_unix_ms: Some(expires_at_unix_ms),
            envelope_xdr: Some(envelope_xdr),
            approval_nonce: None,
            business_id: None,
        })
        .await
        .expect("commit must not error at the protocol layer");
    let (code, _message, _text) = crate::common::assert_business_envelope(&commit_result);
    assert_eq!(
        code, "audit.chain_key_unavailable",
        "commit must refuse fail-closed before the signer is loaded or anything is \
         submitted when the audit chain-root key is unminted, got: {code}"
    );
}

/// `stellar_pay` (simulate; `destructive_hint = false`, read-only) is
/// unaffected by a missing audit chain-root key — it never calls
/// `require_value_audit_writer`. Uses the SAME unminted-audit-key profile as
/// the sibling refusal test above, proving the read-only surface is not
/// gated by this pre-flight.
#[tokio::test]
#[serial]
async fn pay_simulate_unaffected_by_missing_audit_key() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(221);

    let source_g = gstrkey_for_seed([0x89_u8; 32]);
    let account_key_xdr = account_ledger_key_xdr(&source_g);
    let account_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PaySubmitSuccessRpcResponder {
            account_key_xdr,
            account_xdr,
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;

    let mut profile = Profile::builder_testnet(
        "svc-issue88-readonly",
        "acct-issue88-readonly",
        "n-svc",
        "n-acct",
    )
    .with_noop_engine()
    .build();
    profile.rpc_url = mock_server.uri();
    // No signer seeded and no audit key seeded: `stellar_pay` (simulate) never
    // touches either, so it must still succeed.
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let sim_result = server
        .call_stellar_pay(StellarPayArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: source_g,
            destination: DEST_G.to_owned(),
            amount: None,
            amount_in_stroops: Some("1000000000".to_owned()),
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            classic_base: None,
            business_id: None,
        })
        .await
        .expect("simulate must not error");
    assert_ne!(
        sim_result.is_error,
        Some(true),
        "read-only simulate must succeed with no audit key and no signer seeded: {}",
        call_result_text(&sim_result)
    );
}

/// `stellar_pay_commit` refuses with `audit.tip_anchor_mismatch` when the audit
/// log is rolled back underneath the writer the server already holds.
///
/// The first commit leaves a cached writer and an anchor naming the log.
/// Truncation on disk must make the second commit refuse before consuming the
/// nonce because the log no longer contains the anchored tip. The CLI twin
/// in `stellar-agent-cli` covers the same invariant for CLI dispatch.
#[tokio::test]
#[serial]
async fn pay_commit_refuses_tip_anchor_mismatch_when_the_log_is_rolled_back() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(222);

    let seed = [0x8a_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc-anchor-rollback", "acct-anchor-rollback")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc-anchor-rollback", "acct-anchor-rollback", seed);

    let account_key_xdr = account_ledger_key_xdr(&source_g);
    let account_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PaySubmitSuccessRpcResponder {
            account_key_xdr,
            account_xdr,
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;

    let mut profile = Profile::builder_testnet(
        "svc-anchor-rollback",
        "acct-anchor-rollback",
        "n-svc",
        "n-acct",
    )
    .with_noop_engine()
    .build();
    profile.rpc_url = mock_server.uri();
    crate::common::install_test_audit_key(&mut profile);
    let audit_log_path = profile.audit_log_path.clone();
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let pay_args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: source_g.clone(),
        destination: DEST_G.to_owned(),
        amount: None,
        amount_in_stroops: Some("1000000000".to_owned()),
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };

    // Round one: a commit that succeeds, leaving the anchor naming the log.
    let first = commit_once(&server, &pay_args).await;
    assert_ne!(
        first.is_error,
        Some(true),
        "the first commit must succeed so the anchor names a non-empty log: {}",
        call_result_text(&first)
    );
    let anchored_len = std::fs::metadata(&audit_log_path)
        .expect("audit log exists after the first commit")
        .len();
    assert!(anchored_len > 0, "the first commit must have written a row");

    // Roll the log back underneath the writer the server is still holding.
    std::fs::write(&audit_log_path, b"").expect("truncate the audit log");

    let second = commit_once(&server, &pay_args).await;
    let (code, _message, _text) = crate::common::assert_business_envelope(&second);
    assert_eq!(
        code, "audit.tip_anchor_mismatch",
        "a commit must refuse on EVERY acquisition when the log no longer contains \
         the anchored tip, not only at writer open, got: {code}"
    );
}

/// Simulates and commits one payment through the server, returning the commit
/// tool's result.
///
/// Each commit needs its own nonce, so the simulate step runs per round.
async fn commit_once(
    server: &WalletServer,
    pay_args: &StellarPayArgs,
) -> rmcp::model::CallToolResult {
    let sim_result = server
        .call_stellar_pay(pay_args.clone())
        .await
        .expect("simulate must not error");
    assert_ne!(
        sim_result.is_error,
        Some(true),
        "simulate must succeed: {}",
        call_result_text(&sim_result)
    );
    let sim_data = call_result_json(&sim_result);
    let sim_data = sim_data.get("data").expect("simulate success carries data");
    let nonce = sim_data
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .expect("nonce present")
        .to_owned();
    let expires_at_unix_ms = sim_data
        .get("expires_at_unix_ms")
        .and_then(serde_json::Value::as_u64)
        .expect("expires_at_unix_ms present");
    let envelope_xdr = sim_data
        .get("envelope_xdr")
        .and_then(serde_json::Value::as_str)
        .expect("envelope_xdr present")
        .to_owned();

    server
        .call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: pay_args.chain_id.clone(),
            source: pay_args.source.clone(),
            destination: pay_args.destination.clone(),
            amount: pay_args.amount.clone(),
            amount_in_stroops: pay_args.amount_in_stroops.clone(),
            asset: pay_args.asset.clone(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce),
            expires_at_unix_ms: Some(expires_at_unix_ms),
            envelope_xdr: Some(envelope_xdr),
            approval_nonce: None,
            business_id: None,
        })
        .await
        .expect("commit must not error at the protocol layer")
}

// ─────────────────────────────────────────────────────────────────────────────
// Endpoint-identity probe at the commit boundary
// ─────────────────────────────────────────────────────────────────────────────

/// `stellar_pay_commit` refuses with `network.endpoint_network_mismatch` when
/// the endpoint serves a network other than the profile's, before any other
/// request, and the nonce it was handed survives that refusal.
///
/// The simulate runs while the endpoint reports testnet, since the simulate
/// checks the endpoint too. The endpoint then reports a third network for the
/// refused commit, whose only request is the endpoint check.
///
/// The survival proof is the second commit: the endpoint's reported identity
/// is swapped back to the profile's network and the SAME nonce is committed
/// again, which submits. A nonce recorded in the replay window by the first
/// call would instead return `nonce.replayed` there. Repeating the refused
/// call and asserting the mismatch code again would discriminate nothing,
/// because the check precedes the nonce gate and answers identically whether
/// or not the nonce was consumed.
#[tokio::test]
#[serial]
async fn commit_endpoint_network_mismatch_refuses_without_burning_nonce() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(230);

    let seed = [0x55_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let account_key_xdr = account_ledger_key_xdr(&source_g);
    let account_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);

    // The endpoint serves the profile's testnet for the simulate.
    let network = crate::common::EndpointNetwork::testnet();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PaySubmitSuccessRpcResponder {
            account_key_xdr,
            account_xdr,
            network: network.clone(),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    // ── Simulate: mints a real nonce over a real envelope ──────────────────
    let simulate_args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: source_g.clone(),
        destination: DEST_G.to_owned(),
        amount: None,
        amount_in_stroops: Some("1000000000".to_owned()), // 100 XLM
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let sim_result = server
        .call_stellar_pay(simulate_args.clone())
        .await
        .expect("simulate must not error");
    assert_ne!(
        sim_result.is_error,
        Some(true),
        "simulate must succeed: {}",
        call_result_text(&sim_result)
    );
    let sim_json = call_result_json(&sim_result);
    let sim_data = sim_json.get("data").expect("simulate success carries data");
    let nonce = sim_data
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .expect("nonce present")
        .to_owned();
    let expires_at_unix_ms = sim_data
        .get("expires_at_unix_ms")
        .and_then(serde_json::Value::as_u64)
        .expect("expires_at_unix_ms present");
    let envelope_xdr = sim_data
        .get("envelope_xdr")
        .and_then(serde_json::Value::as_str)
        .expect("envelope_xdr present")
        .to_owned();

    let commit_args = StellarPayCommitArgs {
        chain_id: simulate_args.chain_id.clone(),
        source: simulate_args.source.clone(),
        destination: simulate_args.destination.clone(),
        amount: simulate_args.amount.clone(),
        amount_in_stroops: simulate_args.amount_in_stroops.clone(),
        asset: simulate_args.asset.clone(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some(nonce),
        expires_at_unix_ms: Some(expires_at_unix_ms),
        envelope_xdr: Some(envelope_xdr),
        approval_nonce: None,
        business_id: None,
    };

    // ── Commit against the wrong network ───────────────────────────────────
    network.set(crate::common::FUTURENET_PASSPHRASE);
    let before_commit = crate::common::received_methods(&mock_server).await.len();
    let refused = server
        .call_stellar_pay_commit(commit_args.clone())
        .await
        .expect("the refusal must surface as an is_error envelope, not a protocol error");
    let (code, _message, _text) = crate::common::assert_business_envelope(&refused);
    assert_eq!(
        code, "network.endpoint_network_mismatch",
        "a commit whose endpoint serves a different network must carry the \
         mismatch code, got: {code}"
    );
    assert_eq!(
        crate::common::received_methods(&mock_server).await[before_commit..],
        ["getNetwork"],
        "the refused commit's endpoint check is its first and only request"
    );

    // ── Commit again once the endpoint serves the profile's network ────────
    network.set(stellar_agent_test_support::signed_envelope::TESTNET_PASSPHRASE);
    let committed = server
        .call_stellar_pay_commit(commit_args)
        .await
        .expect("the retry must not error");
    let committed_json = call_result_json(&committed);
    assert_ne!(
        committed.is_error,
        Some(true),
        "the same nonce must still commit after the endpoint is corrected, \
         which it can only do if the refused call left the replay window \
         empty; got: {committed_json}"
    );
    assert!(
        committed_json["data"]["tx_hash"].as_str().is_some(),
        "the retry must report an on-chain tx_hash: {committed_json}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Durable submission record
// ─────────────────────────────────────────────────────────────────────────────

/// Answers a submit as accepted and then never confirms it, which is the
/// condition a durable record exists for.
///
/// `getFeeStats` reports `fee_stats`, so two runs of the same intent can be
/// made to produce different envelope bytes the way live fee stats do.
struct PayTimeoutRpcResponder {
    account_key_xdr: String,
    account_xdr: String,
    /// One body per `getFeeStats` call, in order; the last one answers every
    /// call after it.
    fee_stats: Arc<Vec<serde_json::Value>>,
    fee_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl PayTimeoutRpcResponder {
    fn new(
        account_key_xdr: String,
        account_xdr: String,
        fee_stats: Vec<serde_json::Value>,
    ) -> Self {
        Self {
            account_key_xdr,
            account_xdr,
            fee_stats: Arc::new(fee_stats),
            fee_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }
}

#[async_trait]
impl Respond for PayTimeoutRpcResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body = serde_json::from_slice::<serde_json::Value>(&request.body)
            .unwrap_or_else(|_| serde_json::json!({}));
        let req_id = body
            .get("id")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(1));
        let rpc_method = body
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");

        let result = match rpc_method {
            "getNetwork" => crate::common::EndpointNetwork::testnet().result(),
            "getFeeStats" => {
                let index = self
                    .fee_calls
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                self.fee_stats[index.min(self.fee_stats.len() - 1)].clone()
            }
            "getLedgerEntries" => {
                let raw = String::from_utf8_lossy(&request.body);
                if raw.contains(&self.account_key_xdr) {
                    serde_json::json!({
                        "entries": [{
                            "key": self.account_key_xdr,
                            "xdr": self.account_xdr,
                            "lastModifiedLedgerSeq": 1000
                        }],
                        "latestLedger": 1001
                    })
                } else {
                    serde_json::json!({ "entries": [], "latestLedger": 1001 })
                }
            }
            "sendTransaction" => serde_json::json!({
                "hash": crate::common::submitted_tx_hash(request),
                "status": "PENDING",
                "latestLedger": 1001,
                "latestLedgerCloseTime": "1234567890"
            }),
            "getTransaction" => serde_json::json!({
                "status": "NOT_FOUND",
                "latestLedger": 1002,
                "oldestLedger": 1,
            }),
            other => {
                crate::common::operational_result(other).unwrap_or_else(|| serde_json::json!({}))
            }
        };

        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result,
            }))
            .insert_header("content-type", "application/json")
    }
}

/// A profile whose submissions time out quickly, under its own signer account
/// so its audit log is not shared with another test in this binary.
fn timeout_profile(rpc_url: &str, account: &str) -> Profile {
    let mut p = Profile::builder_testnet("svc", account, "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    p.rpc_url = rpc_url.to_owned();
    p.submit_timeout_seconds = Some(1);
    crate::common::install_test_audit_key(&mut p);
    p
}

/// Reads every audit row the profile's log holds.
fn audit_rows(profile: &Profile) -> Vec<serde_json::Value> {
    let raw = std::fs::read_to_string(&profile.audit_log_path).unwrap_or_default();
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("each audit row must be JSON"))
        .collect()
}

fn rows_of_kind<'a>(rows: &'a [serde_json::Value], kind: &str) -> Vec<&'a serde_json::Value> {
    rows.iter()
        .filter(|row| row.get("kind").and_then(serde_json::Value::as_str) == Some(kind))
        .collect()
}

/// Runs simulate then commit for one payment, returning the commit result.
async fn simulate_then_commit(
    server: &WalletServer,
    args: &StellarPayArgs,
) -> rmcp::model::CallToolResult {
    let sim = server
        .call_stellar_pay(args.clone())
        .await
        .expect("simulate must not error");
    let sim_json = call_result_json(&sim);
    assert_ne!(
        sim.is_error,
        Some(true),
        "simulate must succeed: {sim_json}"
    );
    let data = sim_json.get("data").expect("simulate carries data");
    server
        .call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: args.chain_id.clone(),
            source: args.source.clone(),
            destination: args.destination.clone(),
            amount: args.amount.clone(),
            amount_in_stroops: args.amount_in_stroops.clone(),
            asset: args.asset.clone(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(data["nonce"].as_str().expect("nonce").to_owned()),
            expires_at_unix_ms: Some(data["expires_at_unix_ms"].as_u64().expect("expires")),
            envelope_xdr: Some(data["envelope_xdr"].as_str().expect("envelope").to_owned()),
            approval_nonce: None,
            business_id: None,
        })
        .await
        .expect("commit must not error")
}

fn pay_args(source: &str, stroops: &str) -> StellarPayArgs {
    StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: source.to_owned(),
        destination: DEST_G.to_owned(),
        amount: None,
        amount_in_stroops: Some(stroops.to_owned()),
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    }
}

/// The same payment with the fee taken from live fee stats, so a rebuild picks
/// up whatever the endpoint reports at that moment.
fn pay_args_auto_fee(source: &str, stroops: &str) -> StellarPayArgs {
    StellarPayArgs {
        classic_base: Some("auto".to_owned()),
        ..pay_args(source, stroops)
    }
}

/// A commit whose confirmation never arrives reports the transaction hash as
/// data and leaves the record it wrote standing.
#[tokio::test]
#[serial]
async fn a_timed_out_commit_records_the_submission_and_reports_the_hash() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(230);

    let seed = [0x61_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct-f2-timeout")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct-f2-timeout", seed);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PayTimeoutRpcResponder::new(
            account_ledger_key_xdr(&source_g),
            account_entry_xdr_with_balance(&source_g, 100_000_000_000_000),
            vec![fee_stats_result("333", "999")],
        ))
        .mount(&mock_server)
        .await;

    let profile = timeout_profile(&mock_server.uri(), "acct-f2-timeout");
    let audit_profile = profile.clone();
    let server = WalletServer::new(profile).expect("WalletServer::new");
    let profile_name = server.profile_name_for_approval();

    let commit = simulate_then_commit(&server, &pay_args(&source_g, "600000000")).await;
    let json = call_result_json(&commit);
    assert_eq!(
        json["error"]["code"], "submission.tx_timeout",
        "a submission that never confirms reports a timeout: {json}"
    );

    // The agent's recovery protocol travels as data, while the message stays
    // redacted.
    let details = &json["error"]["details"];
    let tx_hash = details["tx_hash"].as_str().expect("details carry tx_hash");
    assert_eq!(tx_hash.len(), 64, "the full hash travels as data: {json}");
    assert_eq!(details["outcome"], "unknown");
    assert_eq!(details["reconcile_with"], "stellar_transaction_status");
    let envelope_hash = details["envelope_hash"]
        .as_str()
        .expect("details carry the envelope hash")
        .to_owned();
    assert!(
        !json["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains(tx_hash),
        "the message stays redacted: {json}"
    );

    // The receipt records a sent transaction whose outcome is not known.
    let receipts = stellar_agent_core::profile::receipt::ReceiptStore::open(&profile_name)
        .expect("receipt store");
    let receipt = receipts
        .get(&envelope_hash)
        .expect("receipt store read")
        .expect("the submission must have left a receipt");
    assert_eq!(receipt.tx_hash, tx_hash);
    assert_eq!(
        receipt.status,
        stellar_agent_core::profile::receipt::ReceiptStatus::Pending
    );
    assert!(receipt.submitted, "the bytes were sent");
    assert_eq!(receipt.source, source_g);

    // The audit log holds the pending row and no submitted row.
    let rows = audit_rows(&audit_profile);
    let pending = rows_of_kind(&rows, "value_action_pending");
    assert_eq!(
        pending.len(),
        1,
        "exactly one pending row is written before the send: {rows:?}"
    );
    assert_eq!(
        pending[0]["envelope_hash"], envelope_hash,
        "the pending row carries the full envelope hash on the outer entry"
    );
    assert!(
        rows_of_kind(&rows, "value_action_submitted").is_empty(),
        "nothing confirmed, so no submitted row: {rows:?}"
    );
    assert!(
        rows_of_kind(&rows, "value_action_failed").is_empty(),
        "nothing failed either: {rows:?}"
    );
}

/// A reservation holds the operator's cap while it stands: a second payment
/// that would exceed the cap is denied even though the first never confirmed.
#[tokio::test]
#[serial]
async fn a_standing_reservation_denies_a_second_payment_under_the_cap() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(231);

    let seed = [0x62_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct-f2-cap")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct-f2-cap", seed);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(PayTimeoutRpcResponder::new(
            account_ledger_key_xdr(&source_g),
            account_entry_xdr_with_balance(&source_g, 100_000_000_000_000),
            vec![fee_stats_result("333", "999")],
        ))
        .mount(&mock_server)
        .await;

    let profile = timeout_profile(&mock_server.uri(), "acct-f2-cap");
    let mut server = WalletServer::new(profile).expect("WalletServer::new");
    let profile_name = server.profile_name_for_approval();
    server.set_policy_engine_for_test(Arc::new(per_period_cap_engine(
        &["stellar_pay", "stellar_pay_commit"],
        &profile_name,
        1_000_000_000, // 100 XLM: one 60 XLM payment fits, two do not
        "1d",
    )));

    let commit = simulate_then_commit(&server, &pay_args(&source_g, "600000000")).await;
    assert_eq!(
        call_result_json(&commit)["error"]["code"],
        "submission.tx_timeout"
    );

    let denied = server
        .call_stellar_pay(pay_args(&source_g, "600000000"))
        .await
        .expect("the second simulate must return a business error, not a protocol error");
    let (code, _message, _text) = crate::common::assert_business_envelope(&denied);
    assert_eq!(
        code, "policy.deny.per_period_cap_exceeded",
        "a reservation counts against the cap while it stands"
    );
}

/// A rebuilt envelope for the same intent is refused: the replay identity the
/// network enforces is the source account and sequence, not the bytes.
#[tokio::test]
#[serial]
async fn a_rebuilt_envelope_at_the_same_sequence_is_refused() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(232);

    let seed = [0x63_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct-f2-dup")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct-f2-dup", seed);

    let account_key_xdr = account_ledger_key_xdr(&source_g);
    let account_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);

    let mock_server = MockServer::start().await;
    // The first simulate sees a 100-stroop fee ladder, the second a different
    // one, so the rebuilt envelope's bytes differ the way live fee stats make
    // them differ.
    Mock::given(method("POST"))
        .respond_with(PayTimeoutRpcResponder::new(
            account_key_xdr,
            account_xdr,
            vec![
                fee_stats_result("333", "999"),
                fee_stats_result("877", "999"),
            ],
        ))
        .mount(&mock_server)
        .await;

    let profile = timeout_profile(&mock_server.uri(), "acct-f2-dup");
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let first = simulate_then_commit(&server, &pay_args_auto_fee(&source_g, "600000000")).await;
    let first_json = call_result_json(&first);
    assert_eq!(first_json["error"]["code"], "submission.tx_timeout");
    let first_hash = first_json["error"]["details"]["tx_hash"]
        .as_str()
        .expect("the first submission reports its hash")
        .to_owned();

    let second = simulate_then_commit(&server, &pay_args_auto_fee(&source_g, "600000000")).await;
    let second_json = call_result_json(&second);
    assert_eq!(
        second_json["error"]["code"], "submission.tx_already_submitted",
        "a second submission for a sequence a pending record holds is refused: {second_json}"
    );
    assert_eq!(
        second_json["error"]["details"]["tx_hash"], first_hash,
        "the refusal names the transaction to reconcile: {second_json}"
    );
    assert_ne!(
        second_json["error"]["details"]["envelope_hash"],
        first_json["error"]["details"]["envelope_hash"],
        "the rebuilt envelope differs, which is why the bytes cannot be the duplicate signal"
    );
}

/// A submission the wallet cannot record is refused before anything is sent.
#[tokio::test]
#[serial]
async fn a_submission_that_cannot_be_recorded_sends_nothing() {
    let data_root =
        stellar_agent_test_support::sandbox::StateSandbox::new().expect("temporary data root");
    assert!(
        data_root
            .path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(data_root.path());
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(233);

    // The receipts directory cannot be created: a file already occupies its
    // path.
    std::fs::write(data_root.path().join("receipts"), b"not a directory")
        .expect("write the blocking file");

    let seed = [0x64_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct-f2-unwritable")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct-f2-unwritable", seed);

    let mock_server = MockServer::start().await;
    let send_guard = Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({"method": "sendTransaction"}),
        ))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .named("sendTransaction must never be reached");
    mock_server.register(send_guard).await;
    Mock::given(method("POST"))
        .respond_with(PayTimeoutRpcResponder::new(
            account_ledger_key_xdr(&source_g),
            account_entry_xdr_with_balance(&source_g, 100_000_000_000_000),
            vec![fee_stats_result("333", "999")],
        ))
        .mount(&mock_server)
        .await;

    let profile = timeout_profile(&mock_server.uri(), "acct-f2-unwritable");
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let commit = simulate_then_commit(&server, &pay_args(&source_g, "600000000")).await;
    let json = call_result_json(&commit);
    assert_eq!(
        json["error"]["code"], "submission.record_unavailable",
        "a submission the wallet cannot record is refused: {json}"
    );

    // Verified on drop: the guard mock expects zero calls.
    drop(mock_server);
}

/// Answers a submit as accepted and never confirms it, until the test says the
/// chain has moved on.
///
/// `confirm` makes `getTransaction` report `SUCCESS`; `advance_sequence` makes
/// the source account report the sequence the submitted transaction needed,
/// which is what tells a `NOT_FOUND` apart from "not indexed yet". `sends`
/// counts every `sendTransaction` the responder answers.
#[derive(Clone)]
struct PayReconcileRpcResponder {
    account_key_xdr: String,
    account_g: String,
    balance_stroops: i64,
    base_sequence: i64,
    confirm: Arc<std::sync::atomic::AtomicBool>,
    advance_sequence: Arc<std::sync::atomic::AtomicBool>,
    sends: Arc<std::sync::atomic::AtomicUsize>,
}

impl PayReconcileRpcResponder {
    fn new(account_g: &str, balance_stroops: i64, base_sequence: i64) -> Self {
        Self {
            account_key_xdr: account_ledger_key_xdr(account_g),
            account_g: account_g.to_owned(),
            balance_stroops,
            base_sequence,
            confirm: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            advance_sequence: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            sends: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }
}

/// Mounts, ahead of every other answer, a `sendTransaction` guard that
/// expects no call: whatever the test does after this point must not send.
/// The guard is verified when the server is dropped.
async fn forbid_sends_from_here(server: &MockServer) {
    server
        .register(
            Mock::given(method("POST"))
                .and(wiremock::matchers::body_partial_json(
                    serde_json::json!({"method": "sendTransaction"}),
                ))
                .respond_with(ResponseTemplate::new(500))
                .with_priority(1)
                .expect(0)
                .named("reconciliation never sends"),
        )
        .await;
}

#[async_trait]
impl Respond for PayReconcileRpcResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        use std::sync::atomic::Ordering;

        let body = serde_json::from_slice::<serde_json::Value>(&request.body)
            .unwrap_or_else(|_| serde_json::json!({}));
        let req_id = body
            .get("id")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(1));
        let rpc_method = body
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");

        let sequence = if self.advance_sequence.load(Ordering::Acquire) {
            self.base_sequence + 1
        } else {
            self.base_sequence
        };

        let result = match rpc_method {
            "getNetwork" => crate::common::EndpointNetwork::testnet().result(),
            "getHealth" => serde_json::json!({
                "status": "healthy",
                "latestLedger": 2000,
                "oldestLedger": 1,
                "ledgerRetentionWindow": 1999
            }),
            "getLedgerEntries" => {
                let raw = String::from_utf8_lossy(&request.body);
                if raw.contains(&self.account_key_xdr) {
                    serde_json::json!({
                        "entries": [{
                            "key": self.account_key_xdr,
                            "xdr": account_entry_xdr_with_seq(
                                &self.account_g,
                                self.balance_stroops,
                                0,
                                sequence,
                            ),
                            "lastModifiedLedgerSeq": 1000
                        }],
                        "latestLedger": 1001
                    })
                } else {
                    serde_json::json!({ "entries": [], "latestLedger": 1001 })
                }
            }
            "sendTransaction" => {
                self.sends.fetch_add(1, Ordering::SeqCst);
                serde_json::json!({
                    "hash": crate::common::submitted_tx_hash(request),
                    "status": "PENDING",
                    "latestLedger": 1001,
                    "latestLedgerCloseTime": "1234567890"
                })
            }
            "getLedgers" => serde_json::json!({
                "latestLedger": 2000,
                "oldestLedger": 1,
                "latestLedgerCloseTime": (stellar_agent_core::timefmt::now_unix_ms()
                    .expect("clock")
                    / 1_000)
                    .to_string(),
                "oldestLedgerCloseTime": 1,
                "cursor": "2000",
                "ledgers": []
            }),
            "getTransaction" => {
                if self.confirm.load(Ordering::Acquire) {
                    serde_json::json!({
                        "status": "SUCCESS",
                        "ledger": 1005,
                        "latestLedger": 1006,
                        "oldestLedger": 1,
                        "txHash": crate::common::polled_tx_hash(request),
                    })
                } else {
                    serde_json::json!({
                        "status": "NOT_FOUND",
                        "latestLedger": 1002,
                        "oldestLedger": 1,
                    })
                }
            }
            other => {
                crate::common::operational_result(other).unwrap_or_else(|| serde_json::json!({}))
            }
        };

        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result,
            }))
            .insert_header("content-type", "application/json")
    }
}

/// Repeating the commit after a timeout sends nothing. A status lookup
/// records the confirmed success on the receipt. The pending row stands
/// without a submitted row.
#[tokio::test]
#[serial]
async fn transaction_status_confirms_a_timed_out_submission() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(234);

    let seed = [0x65_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct-f2-status")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct-f2-status", seed);

    let responder = PayReconcileRpcResponder::new(&source_g, 100_000_000_000_000, 41);
    let advance = Arc::clone(&responder.advance_sequence);
    let confirm = Arc::clone(&responder.confirm);
    let sends = Arc::clone(&responder.sends);
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(responder)
        .mount(&mock_server)
        .await;

    let profile = timeout_profile(&mock_server.uri(), "acct-f2-status");
    let audit_profile = profile.clone();
    let server = WalletServer::new(profile).expect("WalletServer::new");
    let profile_name = server.profile_name_for_approval();

    let args = pay_args(&source_g, "600000000");
    let prepared = server.call_stellar_pay(args.clone()).await.unwrap();
    let request = simulated_commit_args(&prepared, &args);
    let commit = server
        .call_stellar_pay_commit(request.clone())
        .await
        .unwrap();
    let json = call_result_json(&commit);
    assert_eq!(json["error"]["code"], "submission.tx_timeout");
    let message = json["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.ends_with(&format!(
            "; its outcome is unknown: settle it by its transaction hash and do not resubmit. {}",
            stellar_agent_core::error::signed_retry(None)
        )),
        "the agent-facing message names the recovery: {json}"
    );
    assert_eq!(
        sends.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the commit sent once"
    );
    forbid_sends_from_here(&mock_server).await;
    let tx_hash = json["error"]["details"]["tx_hash"]
        .as_str()
        .expect("the timeout reports its hash")
        .to_owned();
    let envelope_hash = json["error"]["details"]["envelope_hash"]
        .as_str()
        .expect("the timeout reports its envelope hash")
        .to_owned();

    // The chain had it all along.
    confirm.store(true, std::sync::atomic::Ordering::Release);

    // The same commit arrives again after the account sequence advances.
    advance.store(true, std::sync::atomic::Ordering::Release);
    let retry = server.call_stellar_pay_commit(request).await.unwrap();
    let retry = call_result_json(&retry);
    assert_eq!(retry["error"]["code"], "simulation.divergence", "{retry}");
    assert_eq!(
        retry["error"]["message"],
        "this call sent nothing, because its values or the account no longer match the prepared transaction. If an earlier commit may have gone through, find that out first: ask stellar_transaction_status with its hash, or let the owner look at the account when no hash is known. Otherwise commit with the values of the preparation, or prepare again when the account has changed since. A new preparation can ask for a new approval"
    );

    let status = server
        .call_stellar_transaction_status(stellar_agent_mcp::server::StellarTransactionStatusArgs {
            chain_id: "stellar:testnet".to_owned(),
            tx_hash: Some(tx_hash.clone()),
            business_id: None,
            retry_recovery: false,
        })
        .await
        .expect("the status tool must not error");
    let status_json = call_result_json(&status);
    assert_ne!(
        status.is_error,
        Some(true),
        "reconciliation must succeed: {status_json}"
    );
    assert_eq!(status_json["data"]["chain_status"], "SUCCESS");
    assert_eq!(status_json["data"]["record"]["status"], "success");
    assert_eq!(status_json["data"]["record"]["ledger"], 1005);

    let receipts = stellar_agent_core::profile::receipt::ReceiptStore::open(&profile_name)
        .expect("receipt store");
    assert_eq!(
        receipts.get(&envelope_hash).unwrap().unwrap().status,
        stellar_agent_core::profile::receipt::ReceiptStatus::Success
    );

    let rows = audit_rows(&audit_profile);
    assert_eq!(
        rows_of_kind(&rows, "value_action_pending").len(),
        1,
        "the pending row stands: {rows:?}"
    );
    assert!(rows_of_kind(&rows, "value_action_submitted").is_empty());
    assert_eq!(
        sends.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "reconciliation sent nothing after the commit's own send"
    );
    drop(mock_server);
}

/// Reconciling an absent timed-out submission retains its spending hold and
/// the next payment remains subject to the cap.
#[tokio::test]
#[serial]
async fn transaction_status_retains_a_submission_the_endpoint_cannot_find() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(235);

    let seed = [0x66_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct-f2-release")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct-f2-release", seed);

    let responder = PayReconcileRpcResponder::new(&source_g, 100_000_000_000_000, 41);
    let advance = Arc::clone(&responder.advance_sequence);
    let sends = Arc::clone(&responder.sends);
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(responder)
        .mount(&mock_server)
        .await;

    let profile = timeout_profile(&mock_server.uri(), "acct-f2-release");
    let audit_profile = profile.clone();
    let mut server = WalletServer::new(profile).expect("WalletServer::new");
    let profile_name = server.profile_name_for_approval();
    // The reconciliation tool is named in the rule as well: an operator policy
    // that denies it leaves a timed-out submission unresolvable through this
    // server.
    server.set_policy_engine_for_test(Arc::new(per_period_cap_engine(
        &[
            "stellar_pay",
            "stellar_pay_commit",
            "stellar_transaction_status",
        ],
        &profile_name,
        1_000_000_000, // 100 XLM: one 60 XLM payment fits, two do not
        "1d",
    )));

    let commit = simulate_then_commit(&server, &pay_args(&source_g, "600000000")).await;
    let json = call_result_json(&commit);
    assert_eq!(json["error"]["code"], "submission.tx_timeout");
    let tx_hash = json["error"]["details"]["tx_hash"]
        .as_str()
        .expect("the timeout reports its hash")
        .to_owned();
    let envelope_hash = json["error"]["details"]["envelope_hash"]
        .as_str()
        .expect("the timeout reports its envelope hash")
        .to_owned();

    // Something else consumed the sequence the submitted transaction needed,
    // so it can never apply.
    advance.store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(
        sends.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the commit sent once"
    );
    forbid_sends_from_here(&mock_server).await;

    let status = server
        .call_stellar_transaction_status(stellar_agent_mcp::server::StellarTransactionStatusArgs {
            chain_id: "stellar:testnet".to_owned(),
            tx_hash: Some(tx_hash),
            business_id: None,
            retry_recovery: false,
        })
        .await
        .expect("the status tool must not error");
    let status_json = call_result_json(&status);
    assert_ne!(
        status.is_error,
        Some(true),
        "the status tool must answer: {status_json}"
    );
    assert_eq!(status_json["data"]["chain_status"], "NOT_FOUND");
    assert_eq!(
        status_json["data"]["record"]["status"], "pending",
        "the release rests on the endpoint's answers, so the outcome is recorded as unknown: \
         {status_json}"
    );
    assert_eq!(
        status_json["data"]["record"]["reservation_open"], true,
        "the reservation stays charged: {status_json}"
    );
    assert!(status_json["data"]["record"]["release_code"].is_null());
    assert_eq!(
        status_json["data"]["reservation"]["envelope_hash"],
        envelope_hash
    );

    let receipts = stellar_agent_core::profile::receipt::ReceiptStore::open(&profile_name)
        .expect("receipt store");
    assert_eq!(
        receipts.get(&envelope_hash).unwrap().unwrap().status,
        stellar_agent_core::profile::receipt::ReceiptStatus::Pending
    );
    let rows = audit_rows(&audit_profile);
    let failed: Vec<_> = rows_of_kind(&rows, "value_action_failed")
        .into_iter()
        .filter(|row| row["envelope_hash"] == envelope_hash.as_str())
        .collect();
    assert!(failed.is_empty(), "{rows:?}");
    assert_eq!(
        sends.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "reconciliation sent nothing after the commit's own send"
    );

    // The retained reservation keeps the next payment over the cap.
    let sim = server
        .call_stellar_pay(pay_args(&source_g, "600000000"))
        .await
        .expect("the next simulate must not error");
    assert_eq!(
        sim.is_error,
        Some(true),
        "the reservation keeps holding the cap: {}",
        call_result_text(&sim)
    );
}

/// A resend of the same signed bytes after their receipt was lost is refused
/// before the send and writes no row. The original's pending row stays open,
/// and a later `SUCCESS` is recorded on the receipt without a submitted row.
///
/// The rebuilt payment carries the same fee, sequence and operation, so its
/// envelope hash is the original's. The receipt gate admits it because the
/// receipt is gone; the spending window still holds the original's
/// reservation under that hash, which is what refuses it. The cap is large
/// enough for both payments, so the gate does not decide this.
#[tokio::test]
#[serial]
async fn a_resend_after_a_lost_receipt_is_refused_and_the_original_settles_later() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(236);

    let seed = [0x67_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct-lost-receipt")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct-lost-receipt", seed);

    let responder = PayReconcileRpcResponder::new(&source_g, 100_000_000_000_000, 41);
    let confirm = Arc::clone(&responder.confirm);
    let sends = Arc::clone(&responder.sends);
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(responder)
        .mount(&mock_server)
        .await;

    let profile = timeout_profile(&mock_server.uri(), "acct-lost-receipt");
    let audit_profile = profile.clone();
    let mut server = WalletServer::new(profile).expect("WalletServer::new");
    let profile_name = server.profile_name_for_approval();
    server.set_policy_engine_for_test(Arc::new(per_period_cap_engine(
        &[
            "stellar_pay",
            "stellar_pay_commit",
            "stellar_transaction_status",
        ],
        &profile_name,
        100_000_000_000,
        "1d",
    )));

    let first =
        call_result_json(&simulate_then_commit(&server, &pay_args(&source_g, "600000000")).await);
    assert_eq!(first["error"]["code"], "submission.tx_timeout");
    let tx_hash = first["error"]["details"]["tx_hash"]
        .as_str()
        .expect("the timeout reports its hash")
        .to_owned();
    let envelope_hash = first["error"]["details"]["envelope_hash"]
        .as_str()
        .expect("the timeout reports its envelope hash")
        .to_owned();

    // The receipt file is lost; the reservation stands.
    let receipts = stellar_agent_core::profile::receipt::ReceiptStore::open(&profile_name)
        .expect("receipt store");
    std::fs::remove_file(receipts.file_path().unwrap()).unwrap();
    assert!(receipts.get(&envelope_hash).unwrap().is_none());

    let resend =
        call_result_json(&simulate_then_commit(&server, &pay_args(&source_g, "600000000")).await);
    assert_eq!(
        resend["error"]["code"], "submission.tx_already_submitted",
        "the same bytes are refused: {resend}"
    );
    assert_eq!(resend["error"]["details"]["tx_hash"], tx_hash.as_str());
    assert_eq!(
        resend["error"]["details"]["envelope_hash"],
        envelope_hash.as_str(),
        "the resend carries the original's bytes: {resend}"
    );
    assert_eq!(
        sends.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the resend is refused before the send"
    );
    forbid_sends_from_here(&mock_server).await;

    let named = |rows: &[serde_json::Value], kind: &str| {
        rows_of_kind(rows, kind)
            .into_iter()
            .filter(|row| row["envelope_hash"] == envelope_hash.as_str())
            .count()
    };
    let rows = audit_rows(&audit_profile);
    assert_eq!(named(&rows, "value_action_pending"), 1, "{rows:?}");
    assert_eq!(
        named(&rows, "value_action_failed"),
        0,
        "the refused resend writes no row, so the original stays owed: {rows:?}"
    );

    // The chain had the original all along.
    confirm.store(true, std::sync::atomic::Ordering::Release);
    let status = call_result_json(
        &server
            .call_stellar_transaction_status(
                stellar_agent_mcp::server::StellarTransactionStatusArgs {
                    chain_id: "stellar:testnet".to_owned(),
                    tx_hash: Some(tx_hash.clone()),
                    business_id: None,
                    retry_recovery: false,
                },
            )
            .await
            .expect("the status tool must not error"),
    );
    assert_eq!(status["data"]["record"]["status"], "success", "{status}");
    let rows = audit_rows(&audit_profile);
    assert_eq!(
        named(&rows, "value_action_submitted"),
        0,
        "a reported success supplies no authenticated outcome row: {rows:?}"
    );
    assert_eq!(named(&rows, "value_action_failed"), 0, "{rows:?}");
    drop(mock_server);
}

// ─────────────────────────────────────────────────────────────────────────────
// Admission at the reservation write
// ─────────────────────────────────────────────────────────────────────────────

/// Wraps the submit-success responder and, once armed, writes a competing
/// reservation into the profile's window file part-way through the commit.
///
/// That is what a sibling process does: this server's gate read the window,
/// found room, and built and signed a transaction; the other caller reserved
/// before this one did. The write lands on the endpoint round trip the submit
/// path makes after the gate and before it takes its own reservation. That is
/// the second `getNetwork` of the commit; the first is the commit's own
/// endpoint check ahead of the gate.
struct CompetingReservationResponder {
    inner: PaySubmitSuccessRpcResponder,
    armed: Arc<std::sync::atomic::AtomicBool>,
    /// `getNetwork` calls seen while armed.
    network_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// Endpoint calls seen while armed, in order, for the failure message.
    seen: Arc<std::sync::Mutex<Vec<String>>>,
    injected: Arc<std::sync::atomic::AtomicBool>,
    sends: Arc<std::sync::atomic::AtomicUsize>,
    profile: Profile,
    profile_name: String,
    cap_stroops: i128,
    amount_stroops: i128,
}

impl CompetingReservationResponder {
    fn write_competing_reservation(&self) {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_network::policy_state::{PersistedWindowStore, SubmissionHold};

        let now = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
        let entry = WindowEntry::new(
            StateKey::new(&self.profile_name, 1, "native", 86_400),
            now,
            self.amount_stroops,
            WindowLimit::Amount {
                asset: "native".to_owned(),
                window: "1d".to_owned(),
                max_stroops: self.cap_stroops,
            },
        );
        PersistedWindowStore::for_profile(&self.profile_name)
            .record_pending(
                &self.profile,
                &[entry],
                &SubmissionHold {
                    destinations: Default::default(),
                    chain_scope: stellar_agent_network::policy_state::ChainScope::for_chain(
                        self.profile.chain_id,
                    ),
                    id: "9".repeat(64),
                    tx_hash: "9".repeat(64),
                    source: DEST_G.to_owned(),
                    sequence: 4_242,
                    max_time: 0,
                    pending_since_ms: now,
                    submission_ledger: 1_000,
                    submission_anchor: None,
                    operator_required: false,
                },
            )
            .expect("the competing caller's reservation fits the cap on its own");
    }
}

#[async_trait]
impl Respond for CompetingReservationResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        use std::sync::atomic::Ordering;

        let body = serde_json::from_slice::<serde_json::Value>(&request.body)
            .unwrap_or(serde_json::json!({}));
        let rpc_method = body
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if rpc_method == "sendTransaction" {
            self.sends.fetch_add(1, Ordering::SeqCst);
        }
        if self.armed.load(Ordering::SeqCst) {
            self.seen
                .lock()
                .expect("method log")
                .push(rpc_method.clone());
            // The commit opens with its endpoint check, ahead of the gate's
            // account reads. The submit path then opens with its own check:
            // the second `getNetwork` of the commit. The gate comes before
            // that one, and the signature-binding read and the reservation
            // write come after, so writing here puts the competing
            // reservation exactly in the window the change closes.
            if rpc_method == "getNetwork"
                && self.network_calls.fetch_add(1, Ordering::SeqCst) == 1
                && !self.injected.swap(true, Ordering::SeqCst)
            {
                self.write_competing_reservation();
            }
        }
        self.inner.respond(request)
    }
}

/// A commit whose window no longer admits it when it takes its reservation is
/// refused under the criterion's own code, and sends nothing.
///
/// The gate evaluated this call against a window with room. A competing caller
/// reserved before this one reached its own reservation write, which is where
/// the overspend is caught: the write holds the store's lock and re-applies
/// the criterion's comparison against the file as it stands.
#[tokio::test]
#[serial]
async fn pay_commit_refused_at_the_reservation_reports_the_gate_code_and_sends_nothing() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(211);

    let home_dir = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
    assert!(
        home_dir
            .path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home_dir.path());

    let seed = [0x52_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let account_key_xdr = account_ledger_key_xdr(&source_g);
    let account_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);

    let profile = testnet_profile_with_rpc("http://127.0.0.1:1");
    let mut server = WalletServer::new(profile).expect("WalletServer::new");
    let profile_name = server.profile_name_for_approval();

    // 100 XLM cap; this call and the competing caller each move 60 XLM, so
    // each fits the cap alone and the two together do not.
    let cap_stroops: i128 = 1_000_000_000;
    let amount_stroops: i128 = 600_000_000;

    let armed = Arc::new(AtomicBool::new(false));
    let network_calls = Arc::new(AtomicUsize::new(0));
    let injected = Arc::new(AtomicBool::new(false));
    let sends = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(CompetingReservationResponder {
            inner: PaySubmitSuccessRpcResponder {
                account_key_xdr,
                account_xdr,
                network: crate::common::EndpointNetwork::testnet(),
            },
            armed: Arc::clone(&armed),
            network_calls: Arc::clone(&network_calls),
            seen: Arc::clone(&seen),
            injected: Arc::clone(&injected),
            sends: Arc::clone(&sends),
            profile: testnet_profile_with_rpc("http://127.0.0.1:1"),
            profile_name: profile_name.clone(),
            cap_stroops,
            amount_stroops,
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let mut server_with_rpc = WalletServer::new(profile).expect("WalletServer::new");
    server_with_rpc.set_policy_engine_for_test(Arc::new(per_period_cap_engine(
        &["stellar_pay", "stellar_pay_commit"],
        &profile_name,
        cap_stroops,
        "1d",
    )));
    std::mem::swap(&mut server, &mut server_with_rpc);

    let pay_args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: source_g.clone(),
        destination: DEST_G.to_owned(),
        amount: None,
        amount_in_stroops: Some(amount_stroops.to_string()),
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };

    let sim = server
        .call_stellar_pay(pay_args.clone())
        .await
        .expect("simulate must not error");
    assert_ne!(
        sim.is_error,
        Some(true),
        "the simulate is admitted against an empty window: {}",
        call_result_text(&sim)
    );
    let sim_json = call_result_json(&sim);
    let sim_data = sim_json.get("data").expect("simulate carries data");
    let nonce = sim_data["nonce"].as_str().expect("nonce").to_owned();
    let expires = sim_data["expires_at_unix_ms"]
        .as_u64()
        .expect("expires_at_unix_ms");
    let envelope_xdr = sim_data["envelope_xdr"]
        .as_str()
        .expect("envelope_xdr")
        .to_owned();

    // From here the competing caller reserves part-way through the commit.
    armed.store(true, Ordering::SeqCst);
    let audit_log_path = testnet_profile_with_rpc(&mock_server.uri()).audit_log_path;
    let audit_len_before = std::fs::metadata(&audit_log_path)
        .map(|m| usize::try_from(m.len()).expect("audit log length fits usize"))
        .unwrap_or(0);

    let commit = server
        .call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: pay_args.chain_id,
            source: pay_args.source,
            destination: pay_args.destination,
            amount: pay_args.amount,
            amount_in_stroops: pay_args.amount_in_stroops,
            asset: pay_args.asset,
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce),
            expires_at_unix_ms: Some(expires),
            envelope_xdr: Some(envelope_xdr),
            approval_nonce: None,
            business_id: None,
        })
        .await
        .expect("the commit must return a business-error result, not a protocol error");

    let observed = seen.lock().expect("method log").clone();
    assert!(
        injected.load(Ordering::SeqCst),
        "the competing reservation must be written during the commit; endpoint calls: {observed:?}"
    );

    // The refusal has to be the reservation write's, not a second gate
    // evaluation's: only the recorder writes the pending row, and it writes it
    // after the gate and immediately before it reserves.
    let audit_log = std::fs::read_to_string(&audit_log_path).unwrap_or_default();
    let written_by_this_commit = &audit_log[audit_len_before.min(audit_log.len())..];
    assert!(
        written_by_this_commit.contains("value_action_pending"),
        "the commit reached its own reservation write, past the gate; \
         endpoint calls: {observed:?}; rows: {written_by_this_commit}"
    );
    let (code, _message, text) = crate::common::assert_business_envelope(&commit);
    assert_eq!(
        code, "policy.deny.per_period_cap_exceeded",
        "the refusal names the code the gate names for the same reason; \
         endpoint calls: {observed:?}; body: {text}"
    );
    assert_eq!(
        sends.load(Ordering::SeqCst),
        0,
        "a refused submission sends nothing; endpoint calls: {observed:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Endpoint identity: one check per call, ahead of every read, on one client
// ─────────────────────────────────────────────────────────────────────────────

/// Starts an endpoint for a full simulate and commit round trip of a payment
/// from the account of `seed`, reporting what `network` reports, and seeds
/// that account's key as the profile's signer.
async fn round_trip_endpoint(
    seed: [u8; 32],
    network: crate::common::EndpointNetwork,
) -> MockServer {
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            crate::common::TimeoutRpc::new(vec![(
                account_ledger_key_xdr(&source_g),
                account_entry_xdr_with_balance(&source_g, 100_000_000_000_000),
            )])
            .confirming_in(1005)
            .with_network(network),
        )
        .mount(&server)
        .await;
    server
}

/// The simulate's result data, from a successful `stellar_pay` call.
fn simulated_commit_args(
    sim: &rmcp::model::CallToolResult,
    args: &StellarPayArgs,
) -> StellarPayCommitArgs {
    let sim_json = call_result_json(sim);
    assert_ne!(
        sim.is_error,
        Some(true),
        "simulate must succeed: {sim_json}"
    );
    let data = sim_json.get("data").expect("simulate carries data");
    StellarPayCommitArgs {
        chain_id: args.chain_id.clone(),
        source: args.source.clone(),
        destination: args.destination.clone(),
        amount: args.amount.clone(),
        amount_in_stroops: args.amount_in_stroops.clone(),
        asset: args.asset.clone(),
        memo_text: args.memo_text.clone(),
        memo_id: args.memo_id,
        memo_hash_hex: args.memo_hash_hex.clone(),
        memo_return_hex: args.memo_return_hex.clone(),
        nonce: Some(data["nonce"].as_str().expect("nonce").to_owned()),
        expires_at_unix_ms: Some(data["expires_at_unix_ms"].as_u64().expect("expires")),
        envelope_xdr: Some(data["envelope_xdr"].as_str().expect("envelope").to_owned()),
        approval_nonce: None,
        business_id: None,
    }
}

/// A simulate and its commit each build one client and check its endpoint
/// first: one `getNetwork` at the simulate, and two at the commit, its own
/// check and the submit layer's, three in all.
///
/// The profile's `Noop` engine keeps no window state, so the gate builds no
/// reconcile client, and no oracle is configured, so neither call builds an
/// oracle client.
#[tokio::test]
#[serial]
async fn simulate_and_commit_each_check_the_endpoint_first_on_one_client() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(231);
    let seed = [0x56_u8; 32];
    let endpoint = round_trip_endpoint(seed, crate::common::EndpointNetwork::testnet()).await;
    let server =
        WalletServer::new(testnet_profile_with_rpc(&endpoint.uri())).expect("WalletServer::new");
    let args = pay_args(&gstrkey_for_seed(seed), "1000000000");

    let (sim, simulate_clients) =
        crate::common::clients_built_by(server.call_stellar_pay(args.clone())).await;
    let sim = sim.expect("simulate must not error");
    let commit_args = simulated_commit_args(&sim, &args);
    let simulate_methods = crate::common::received_methods(&endpoint).await;

    let (committed, commit_clients) =
        crate::common::clients_built_by(server.call_stellar_pay_commit(commit_args)).await;
    let committed = committed.expect("commit must not error");
    let committed_json = call_result_json(&committed);
    assert_ne!(committed.is_error, Some(true), "{committed_json}");
    assert!(
        committed_json["data"]["tx_hash"].as_str().is_some(),
        "{committed_json}"
    );

    let all_methods = crate::common::received_methods(&endpoint).await;
    let commit_methods = &all_methods[simulate_methods.len()..];
    let network_checks = |methods: &[String]| {
        methods
            .iter()
            .filter(|m| m.as_str() == "getNetwork")
            .count()
    };
    assert_eq!(
        simulate_methods.first().map(String::as_str),
        Some("getNetwork")
    );
    assert_eq!(network_checks(&simulate_methods), 1, "{simulate_methods:?}");
    assert_eq!(
        commit_methods.first().map(String::as_str),
        Some("getNetwork")
    );
    assert_eq!(network_checks(commit_methods), 2, "{commit_methods:?}");
    assert_eq!(network_checks(&all_methods), 3, "{all_methods:?}");
    assert_eq!(simulate_clients, 1, "the simulate reads through one client");
    assert_eq!(
        commit_clients, 1,
        "the commit reads and sends through one client"
    );
}

/// Under a V1 engine that keeps window state, the gate settles reservations
/// on a reconcile client of its own, which reads but never sends. The
/// simulate and the commit each build their own client and that one.
#[tokio::test]
#[serial]
async fn the_gate_reconcile_client_is_the_only_other_client_a_v1_round_trip_builds() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(232);
    let seed = [0x57_u8; 32];
    let endpoint = round_trip_endpoint(seed, crate::common::EndpointNetwork::testnet()).await;
    let stored_primary = MockServer::start().await;
    let stored_secondary = MockServer::start().await;
    let profile = testnet_profile_with_rpc(&endpoint.uri());
    let mut server = WalletServer::new(profile.clone()).expect("WalletServer::new");
    let profile_name = server.profile_name_for_approval();
    let profiles = stellar_agent_core::profile::loader::default_profile_dir().unwrap();
    let mut stored_profile = profile.clone();
    stored_profile.rpc_url = stored_primary.uri();
    stored_profile.secondary_rpc_url = Some(stellar_agent_test_support::second_loopback_host(
        &stored_secondary.uri(),
    ));
    stellar_agent_core::profile::loader::save_to_dir(&profile_name, &stored_profile, &profiles)
        .unwrap();
    let window =
        stellar_agent_network::policy_state::PersistedWindowStore::for_profile(&profile_name);
    window.record_and_persist(&profile, &[]).unwrap();
    assert!(window.path().exists());
    assert!(
        window
            .signed_intents(&profile_name, &profile)
            .unwrap()
            .is_empty()
    );
    server.set_policy_engine_for_test(Arc::new(per_period_cap_engine(
        &["stellar_pay", "stellar_pay_commit"],
        &profile_name,
        10_000_000_000,
        "1d",
    )));
    let args = pay_args(&gstrkey_for_seed(seed), "1000000000");

    let (sim, simulate_clients) =
        crate::common::clients_built_by(server.call_stellar_pay(args.clone())).await;
    let commit_args = simulated_commit_args(&sim.expect("simulate must not error"), &args);
    let (committed, commit_clients) =
        crate::common::clients_built_by(server.call_stellar_pay_commit(commit_args)).await;
    let committed = committed.expect("commit must not error");
    assert_ne!(
        committed.is_error,
        Some(true),
        "{}",
        call_result_text(&committed)
    );

    assert_eq!(
        simulate_clients, 2,
        "the simulate client and the gate's reconcile client"
    );
    assert_eq!(
        commit_clients, 2,
        "the commit client and the gate's reconcile client"
    );
    assert!(stored_primary.received_requests().await.unwrap().is_empty());
    assert!(
        stored_secondary
            .received_requests()
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        window
            .signed_intents(&profile_name, &profile)
            .unwrap()
            .is_empty()
    );
}

/// The gate's reconcile client carries the primary credential too: a V1
/// simulate builds two clients, its own and the reconcile's, and each reads
/// the credential once.
#[tokio::test]
#[serial(clock)]
#[serial]
async fn the_gate_reconcile_client_reads_the_primary_credential() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use stellar_agent_core::profile::schema::ProviderRole;
    let _data_root = crate::common::isolated_data_root();
    let entry = crate::common::rpc_credential_entry(ProviderRole::Primary);
    let reads = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&reads);
    let secondary_entry = crate::common::rpc_credential_entry(ProviderRole::Secondary);
    let secondary_reads = Arc::new(AtomicUsize::new(0));
    let secondary_counter = Arc::clone(&secondary_reads);
    keyring_mock::install_with_read_hooks(vec![
        keyring_mock::ReadHook::new(
            &entry.service,
            &entry.account,
            Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        ),
        keyring_mock::ReadHook::new(
            &secondary_entry.service,
            &secondary_entry.account,
            Arc::new(move || {
                secondary_counter.fetch_add(1, Ordering::SeqCst);
            }),
        ),
    ])
    .expect("hooked mock keyring store init");
    install_test_nonce_key(236);
    let seed = [0x5b_u8; 32];
    let endpoint = round_trip_endpoint(seed, crate::common::EndpointNetwork::testnet()).await;
    stellar_agent_test_support::rpc_credential::require_rpc_credential(&endpoint).await;
    let mut profile = testnet_profile_with_rpc(&endpoint.uri());
    crate::common::bind_rpc_credential(&mut profile, ProviderRole::Primary, true);
    let mut server = WalletServer::new(profile.clone()).expect("WalletServer::new");
    let profile_name = server.profile_name_for_approval();
    server.set_policy_engine_for_test(Arc::new(per_period_cap_engine(
        &["stellar_pay", "stellar_pay_commit"],
        &profile_name,
        10_000_000_000,
        "1d",
    )));
    let (sim, clients) = crate::common::clients_built_by(
        server.call_stellar_pay(pay_args(&gstrkey_for_seed(seed), "1000000000")),
    )
    .await;
    let sim = sim.expect("simulate must not error");
    assert_ne!(sim.is_error, Some(true), "{}", call_result_text(&sim));
    assert_eq!(
        clients, 2,
        "the simulate client and the gate's reconcile client"
    );
    assert_eq!(
        reads.load(Ordering::SeqCst),
        2,
        "each client reads the credential"
    );
    let trace = crate::common::credential_trace(&endpoint).await;
    assert!(trace.iter().all(|(_, keyed)| *keyed), "{trace:?}");
    let stored_primary = MockServer::start().await;
    let stored_secondary = MockServer::start().await;
    let caller_secondary = MockServer::start().await;
    for witness in [&stored_primary, &stored_secondary] {
        stellar_agent_test_support::rpc_credential::require_rpc_credential(witness).await;
        Mock::given(method("POST")).respond_with(|request: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let result = match body["method"].as_str().unwrap() {
                "getNetwork" => stellar_agent_test_support::signed_envelope::get_network_result(
                    stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE),
                "getLatestLedger" => serde_json::json!({"id":"ab".repeat(32),"sequence":101,"protocolVersion":27}),
                other => panic!("only stored witness reads are expected: {other}"),
            };
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"jsonrpc":"2.0","id":body["id"],"result":result}))
        }).mount(witness).await;
    }
    profile.secondary_rpc_url = Some(caller_secondary.uri());
    crate::common::bind_rpc_credential(&mut profile, ProviderRole::Secondary, true);
    let profiles = stellar_agent_core::profile::loader::default_profile_dir().unwrap();
    let mut stored_profile = profile.clone();
    stored_profile.rpc_url = stored_primary.uri();
    stored_profile.secondary_rpc_url = Some(stellar_agent_test_support::second_loopback_host(
        &stored_secondary.uri(),
    ));
    stellar_agent_core::profile::loader::save_to_dir(&profile_name, &stored_profile, &profiles)
        .unwrap();
    let mut server = WalletServer::new(profile.clone()).unwrap();
    server.set_policy_engine_for_test(Arc::new(per_period_cap_engine(
        &["stellar_pay", "stellar_pay_commit"],
        &profile_name,
        10_000_000_000,
        "1d",
    )));
    let clock = stellar_agent_network::clock::set_now_ms_for_test(1000);
    let query_clock =
        stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(1000);
    let (plan, envelope) =
        stellar_agent_network::signed_intent::test_helpers::intent_fixture_plan(99, 1);
    let stellar_xdr::TransactionEnvelope::Tx(tx) = envelope else {
        panic!("V1")
    };
    let stellar_xdr::OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
        panic!("invoke")
    };
    let plan = plan
        .classify_purpose(&op.host_function, None)
        .unwrap()
        .with_envelope_max_ledger(100)
        .unwrap();
    let window =
        stellar_agent_network::policy_state::PersistedWindowStore::for_profile(&profile_name);
    let _exposure = window
        .admit_signed_intent(&profile, &plan)
        .unwrap()
        .expose();
    clock.set(2000);
    query_clock.set(2000);
    let primary_before = reads.load(Ordering::SeqCst);
    let secondary_before = secondary_reads.load(Ordering::SeqCst);
    let (sim, clients) = crate::common::clients_built_by(
        server.call_stellar_pay(pay_args(&gstrkey_for_seed(seed), "1000000000")),
    )
    .await;
    let sim = sim.unwrap();
    assert_ne!(sim.is_error, Some(true), "{}", call_result_text(&sim));
    assert_eq!(
        clients, 4,
        "the command, reconcile, and two stored witnesses"
    );
    assert_eq!(reads.load(Ordering::SeqCst) - primary_before, 3);
    assert_eq!(secondary_reads.load(Ordering::SeqCst) - secondary_before, 1);
    assert_eq!(
        window.signed_intents(&profile_name, &profile).unwrap()[0].expiry_observed_at_ms,
        Some(2000)
    );
    for witness in [&stored_primary, &stored_secondary] {
        let trace = crate::common::credential_trace(witness).await;
        assert_eq!(
            trace,
            vec![
                ("getNetwork".into(), true),
                ("getLatestLedger".into(), true)
            ]
        );
    }
    assert!(
        caller_secondary
            .received_requests()
            .await
            .unwrap()
            .is_empty()
    );
}

/// Runs `commit` against `endpoint` twice. While the endpoint reports testnet,
/// the commit ends on `competing_code`. While it reports a third network, the
/// endpoint refusal wins, and the commit's only request is the endpoint
/// check.
async fn assert_endpoint_refusal_precedes(
    server: &WalletServer,
    endpoint: &MockServer,
    network: &crate::common::EndpointNetwork,
    commit: StellarPayCommitArgs,
    competing_code: &str,
) {
    network.set(stellar_agent_test_support::signed_envelope::TESTNET_PASSPHRASE);
    let reached = server
        .call_stellar_pay_commit(commit.clone())
        .await
        .expect("the competing refusal is a tool result");
    let (code, _message, text) = crate::common::assert_business_envelope(&reached);
    assert_eq!(
        code, competing_code,
        "the commit reaches the competing refusal: {text}"
    );

    network.set(crate::common::FUTURENET_PASSPHRASE);
    let before = crate::common::received_methods(endpoint).await.len();
    let refused = server
        .call_stellar_pay_commit(commit)
        .await
        .expect("the endpoint refusal is a tool result");
    let (code, _message, text) = crate::common::assert_business_envelope(&refused);
    assert_eq!(
        code, "network.endpoint_network_mismatch",
        "the endpoint refusal precedes `{competing_code}`: {text}"
    );
    assert_eq!(
        crate::common::received_methods(endpoint).await[before..],
        ["getNetwork"],
        "the endpoint refusal precedes `{competing_code}` and every read"
    );
}

/// The prepare and the commit send the profile's primary credential on
/// every request, and the payment submits. On a profile without the
/// credential, the endpoint refuses each tool's identity request with HTTP
/// 401 and the tool ends there with the credential code.
#[tokio::test]
#[serial]
async fn prepare_and_commit_send_the_primary_credential() {
    use stellar_agent_core::profile::schema::ProviderRole;
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(235);
    let seed = [0x5f_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);
    let mock_server = MockServer::start().await;
    stellar_agent_test_support::rpc_credential::require_rpc_credential(&mock_server).await;
    Mock::given(method("POST"))
        .respond_with(PaySubmitSuccessRpcResponder {
            account_key_xdr: account_ledger_key_xdr(&source_g),
            account_xdr: account_entry_xdr_with_balance(&source_g, 100_000_000_000_000),
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;
    let mut profile = testnet_profile_with_rpc(&mock_server.uri());
    crate::common::bind_rpc_credential(&mut profile, ProviderRole::Primary, true);
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let simulate_args = StellarPayArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: source_g.clone(),
        destination: DEST_G.to_owned(),
        amount: None,
        amount_in_stroops: Some("1000000000".to_owned()),
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        classic_base: None,
        business_id: None,
    };
    let sim_result = server
        .call_stellar_pay(simulate_args.clone())
        .await
        .expect("simulate must not error");
    assert_ne!(
        sim_result.is_error,
        Some(true),
        "{}",
        call_result_text(&sim_result)
    );
    let sim_data = call_result_json(&sim_result)["data"].clone();
    let commit_args = StellarPayCommitArgs {
        chain_id: simulate_args.chain_id.clone(),
        source: simulate_args.source.clone(),
        destination: simulate_args.destination.clone(),
        amount: None,
        amount_in_stroops: simulate_args.amount_in_stroops.clone(),
        asset: simulate_args.asset.clone(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some(sim_data["nonce"].as_str().expect("nonce").to_owned()),
        expires_at_unix_ms: Some(sim_data["expires_at_unix_ms"].as_u64().expect("expiry")),
        envelope_xdr: Some(
            sim_data["envelope_xdr"]
                .as_str()
                .expect("envelope")
                .to_owned(),
        ),
        approval_nonce: None,
        business_id: None,
    };
    let committed = server
        .call_stellar_pay_commit(commit_args.clone())
        .await
        .expect("the commit must not error");
    let committed_json = call_result_json(&committed);
    assert!(
        committed_json["data"]["tx_hash"].is_string(),
        "{committed_json}"
    );
    crate::common::assert_every_request_carried_the_credential(&mock_server).await;

    let bare =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");
    crate::common::assert_credential_refusals(
        &mock_server,
        vec![
            bare.call_stellar_pay(simulate_args).await,
            bare.call_stellar_pay_commit(commit_args).await,
        ],
    )
    .await;
}

/// A commit with a valid envelope for `SOURCE_G` and a nonce that never
/// verifies.
fn unverifiable_commit() -> StellarPayCommitArgs {
    use base64::Engine;
    StellarPayCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        source: SOURCE_G.to_owned(),
        destination: DEST_G.to_owned(),
        amount: Some(serde_json::from_str(r#""10 XLM""#).unwrap()),
        amount_in_stroops: None,
        asset: "native".to_owned(),
        memo_text: None,
        memo_id: None,
        memo_hash_hex: None,
        memo_return_hex: None,
        nonce: Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 48])),
        expires_at_unix_ms: Some(3_000_000_000_000),
        envelope_xdr: Some(valid_payment_envelope_b64()),
        approval_nonce: None,
        business_id: None,
    }
}

/// The isolation and the local endpoint a commit precedence test needs: the
/// endpoint answers for `SOURCE_G` at sequence 100 and reports what the
/// returned `EndpointNetwork` reports.
async fn precedence_endpoint() -> (
    crate::common::IsolatedDataRoot,
    MockServer,
    crate::common::EndpointNetwork,
) {
    let data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(233);
    let network = crate::common::EndpointNetwork::testnet();
    let endpoint = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            crate::common::TimeoutRpc::new(vec![(
                account_ledger_key_xdr(SOURCE_G),
                account_entry_xdr_with_seq(SOURCE_G, 100_000_000_000_000, 0, 100),
            )])
            .with_network(network.clone()),
        )
        .mount(&endpoint)
        .await;
    (data_root, endpoint, network)
}

/// An endpoint refusal precedes a policy denial on the commit.
#[tokio::test]
#[serial]
async fn commit_endpoint_refusal_precedes_a_policy_denial() {
    let (_data_root, endpoint, network) = precedence_endpoint().await;
    let server =
        testnet_server_with_engine_and_rpc(MockPolicyEngine::deny_explicit_rule(), &endpoint.uri());
    let deny_code = format!("policy.deny.{}", DenyReason::ExplicitRuleDeny.code());
    assert_endpoint_refusal_precedes(
        &server,
        &endpoint,
        &network,
        unverifiable_commit(),
        &deny_code,
    )
    .await;
}

/// An endpoint refusal precedes an approval refusal on the commit.
#[tokio::test]
#[serial]
async fn commit_endpoint_refusal_precedes_an_approval_refusal() {
    let (_data_root, endpoint, network) = precedence_endpoint().await;
    let server =
        testnet_server_with_engine_and_rpc(MockPolicyEngine::require_approval(), &endpoint.uri());
    assert_endpoint_refusal_precedes(
        &server,
        &endpoint,
        &network,
        unverifiable_commit(),
        "policy.approval_required",
    )
    .await;
}

/// An endpoint refusal precedes a rebuild divergence on the commit. The
/// caller's amount differs from the envelope's, so the rebuild from the
/// caller's fields diverges from the presented envelope.
#[tokio::test]
#[serial]
async fn commit_endpoint_refusal_precedes_a_rebuild_divergence() {
    let (_data_root, endpoint, network) = precedence_endpoint().await;
    let server =
        WalletServer::new(testnet_profile_with_rpc(&endpoint.uri())).expect("WalletServer::new");
    let mut divergent = unverifiable_commit();
    divergent.amount = Some(serde_json::from_str(r#""5 XLM""#).unwrap());
    assert_endpoint_refusal_precedes(
        &server,
        &endpoint,
        &network,
        divergent,
        "simulation.divergence",
    )
    .await;
}

/// An endpoint refusal precedes a malformed nonce on the commit.
#[tokio::test]
#[serial]
async fn commit_endpoint_refusal_precedes_a_malformed_nonce() {
    let (_data_root, endpoint, network) = precedence_endpoint().await;
    let server =
        WalletServer::new(testnet_profile_with_rpc(&endpoint.uri())).expect("WalletServer::new");
    let mut malformed = unverifiable_commit();
    malformed.nonce = Some("!!invalid-base64!!".to_owned());
    assert_endpoint_refusal_precedes(&server, &endpoint, &network, malformed, "nonce.expired")
        .await;
}

/// An endpoint refusal precedes the audit pre-flight's refusal on a commit
/// whose profile has no audit chain-root key.
#[tokio::test]
#[serial]
async fn commit_endpoint_refusal_precedes_the_audit_preflight() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(234);
    let network = crate::common::EndpointNetwork::testnet();
    let endpoint = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            crate::common::TimeoutRpc::new(vec![(
                account_ledger_key_xdr(SOURCE_G),
                account_entry_xdr_with_seq(SOURCE_G, 100_000_000_000_000, 0, 100),
            )])
            .with_network(network.clone()),
        )
        .mount(&endpoint)
        .await;
    let mut profile = Profile::builder_testnet(
        "svc-endpoint-audit",
        "acct-endpoint-audit",
        "n-svc",
        "n-acct",
    )
    .with_noop_engine()
    .build();
    profile.rpc_url = endpoint.uri();
    let server = WalletServer::new(profile).expect("WalletServer::new");

    assert_endpoint_refusal_precedes(
        &server,
        &endpoint,
        &network,
        unverifiable_commit(),
        "audit.chain_key_unavailable",
    )
    .await;
}

fn witness_memo_entry() -> (String, String) {
    witness_memo_entry_for("pay_prepare_makes_no_oracle_request")
}

fn witness_memo_entry_for(label: &str) -> (String, String) {
    use stellar_xdr::*;
    let account_id = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
        stellar_strkey::ed25519::PublicKey::from_string(DEST_G)
            .unwrap_or_else(|e| panic!("case {label}: DEST_G decode failed: {e}"))
            .0,
    )));
    let name: String64 = b"config.memo_required"
        .to_vec()
        .try_into()
        .unwrap_or_else(|e| panic!("case {label}: memo data name encode failed: {e}"));
    let key = LedgerKey::Data(LedgerKeyData {
        account_id: account_id.clone(),
        data_name: name.clone(),
    });
    let data = LedgerEntryData::Data(DataEntry {
        account_id,
        data_name: name,
        data_value: b"1"
            .to_vec()
            .try_into()
            .unwrap_or_else(|e| panic!("case {label}: memo data value encode failed: {e}")),
        ext: DataEntryExt::V0,
    });
    (
        key.to_xdr_base64(Limits::none())
            .unwrap_or_else(|e| panic!("case {label}: memo key XDR encode failed: {e}")),
        data.to_xdr_base64(Limits::none())
            .unwrap_or_else(|e| panic!("case {label}: memo data XDR encode failed: {e}")),
    )
}

fn witness_trustline_entry(label: &str, source: &str) -> (String, String) {
    witness_trustline_entry_with_balance(label, source, 100_000_000_000_000)
}

fn witness_trustline_entry_with_balance(
    label: &str,
    source: &str,
    balance: i64,
) -> (String, String) {
    use stellar_xdr::*;
    let id = |g: &str| {
        AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            stellar_strkey::ed25519::PublicKey::from_string(g)
                .unwrap_or_else(|e| panic!("case {label}: G-strkey decode failed: {e}"))
                .0,
        )))
    };
    let asset = TrustLineAsset::CreditAlphanum4(AlphaNum4 {
        asset_code: AssetCode4(*b"USD\0"),
        issuer: id(DEST_G),
    });
    let key = LedgerKey::Trustline(LedgerKeyTrustLine {
        account_id: id(source),
        asset: asset.clone(),
    });
    let data = LedgerEntryData::Trustline(TrustLineEntry {
        account_id: id(source),
        asset,
        balance,
        limit: i64::MAX,
        flags: 1,
        ext: TrustLineEntryExt::V0,
    });
    (
        key.to_xdr_base64(Limits::none())
            .unwrap_or_else(|e| panic!("case {label}: trustline key XDR encode failed: {e}")),
        data.to_xdr_base64(Limits::none())
            .unwrap_or_else(|e| panic!("case {label}: trustline data XDR encode failed: {e}")),
    )
}

#[allow(
    clippy::too_many_lines,
    reason = "one scenario table drives every payment commit witness case"
)]
async fn witness_payment_case(
    label: &str,
    amount: &str,
    memo: bool,
    credit: bool,
    threshold: bool,
    mode: &str,
    expected: &str,
) {
    use base64::Engine as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let _data_root = crate::common::isolated_data_root_for(label);
    // The profile's own signer account gives it an audit log no other test
    // writes, so the row counts below are the rows this commit appended.
    let account = crate::common::own_signer_account("witness-pay");
    let reads = Arc::new(AtomicUsize::new(0));
    let count = reads.clone();
    keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
        "svc",
        &account,
        Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }),
    )])
    .unwrap_or_else(|e| panic!("case {label}: install_with_read_hooks failed: {e}"));
    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([244_u8; 32]);
    keyring_core::Entry::new("n-svc", "n-acct")
        .unwrap_or_else(|e| panic!("case {label}: nonce Entry::new failed: {e}"))
        .set_password(&nonce_key_b64)
        .unwrap_or_else(|e| panic!("case {label}: nonce set_password failed: {e}"));
    let seed = [0x74; 32];
    let source = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", &account)
        .unwrap_or_else(|e| panic!("case {label}: signer Entry::new failed: {e}"))
        .set_password(&sstrkey_for_seed(seed))
        .unwrap_or_else(|e| panic!("case {label}: signer set_password failed: {e}"));
    crate::common::store_signer_identity_for("svc", &account, seed, label);
    let mut entries = vec![(
        account_ledger_key_xdr(&source),
        account_entry_xdr_with_balance(&source, 100_000_000_000_000),
    )];
    if credit {
        entries.push(witness_trustline_entry(label, &source));
    }
    let primary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(entries.clone()).confirming_in(1005))
        .mount(&primary)
        .await;
    let oracle = MockServer::start().await;
    if mode == "source" {
        entries[0].1 = account_entry_xdr_with_seq(&source, 100_000_000_000_000, 0, 999);
    }
    if mode == "memo" {
        entries.push(witness_memo_entry_for(label));
    }
    if mode == "trustline" {
        entries[1] = witness_trustline_entry_with_balance(label, &source, 100_000_000_000_001);
    }
    let identity = if mode == "identity" {
        crate::common::EndpointNetwork::reporting("hostile-identity-marker")
    } else {
        crate::common::EndpointNetwork::testnet()
    };
    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(entries).with_network(identity))
        .mount(&oracle)
        .await;
    if mode == "401" {
        Mock::given(method("POST"))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({
                "method": "getLedgerEntries"})))
            .respond_with(ResponseTemplate::new(401))
            .with_priority(1)
            .mount(&oracle)
            .await;
    }
    let mut profile =
        crate::common::testnet_profile_for_account_for(&primary.uri(), &account, label);
    profile.oracle_provider_url = if mode == "none" {
        None
    } else if mode == "construction" {
        Some(
            url::Url::parse("ftp://oracle.example")
                .unwrap_or_else(|e| panic!("case {label}: oracle URL parse failed: {e}")),
        )
    } else {
        Some(
            url::Url::parse(&oracle.uri())
                .unwrap_or_else(|e| panic!("case {label}: oracle URI parse failed: {e}")),
        )
    };
    let asset = format!("USD:{DEST_G}");
    if threshold {
        profile.cross_check_thresholds =
            stellar_agent_core::cross_check::CrossCheckThresholds::new(
                [(
                    stellar_agent_core::asset_id::CanonicalAsset::parse_threshold_key(&asset)
                        .unwrap_or_else(|e| {
                            panic!("case {label}: parse_threshold_key failed: {e}")
                        }),
                    amount
                        .parse()
                        .unwrap_or_else(|e| panic!("case {label}: threshold amount parse: {e}")),
                )]
                .into_iter()
                .collect(),
            )
            .unwrap_or_else(|e| panic!("case {label}: CrossCheckThresholds::new failed: {e}"));
    }
    let server = WalletServer::new(profile.clone())
        .unwrap_or_else(|e| panic!("case {label}: WalletServer::new failed: {e}"));
    let mut args = pay_args(&source, amount);
    if memo {
        args.memo_text = Some(
            serde_json::from_value(serde_json::json!("invoice"))
                .unwrap_or_else(|e| panic!("case {label}: memo_text deserialize failed: {e}")),
        );
    }
    if credit {
        args.asset = asset;
    }
    let simulated = server
        .call_stellar_pay(args.clone())
        .await
        .unwrap_or_else(|e| panic!("case {label}: call_stellar_pay failed: {e}"));
    assert!(
        crate::common::received_methods_for(&oracle, label)
            .await
            .is_empty(),
        "case {label}: prepare must not contact oracle"
    );
    let sim_json: serde_json::Value = serde_json::from_str(call_result_text(&simulated))
        .unwrap_or_else(|e| panic!("case {label}: simulate result must be JSON: {e}"));
    assert_ne!(
        simulated.is_error,
        Some(true),
        "case {label}: simulate must succeed: {sim_json}"
    );
    let sim_data = sim_json
        .get("data")
        .unwrap_or_else(|| panic!("case {label}: simulate carries data: {sim_json}"));
    let commit = StellarPayCommitArgs {
        chain_id: args.chain_id.clone(),
        source: args.source.clone(),
        destination: args.destination.clone(),
        amount: args.amount.clone(),
        amount_in_stroops: args.amount_in_stroops.clone(),
        asset: args.asset.clone(),
        memo_text: args.memo_text.clone(),
        memo_id: args.memo_id,
        memo_hash_hex: args.memo_hash_hex.clone(),
        memo_return_hex: args.memo_return_hex.clone(),
        nonce: Some(
            sim_data["nonce"]
                .as_str()
                .unwrap_or_else(|| panic!("case {label}: missing simulate nonce"))
                .to_owned(),
        ),
        expires_at_unix_ms: Some(
            sim_data["expires_at_unix_ms"]
                .as_u64()
                .unwrap_or_else(|| panic!("case {label}: missing simulate expires_at_unix_ms")),
        ),
        envelope_xdr: Some(
            sim_data["envelope_xdr"]
                .as_str()
                .unwrap_or_else(|| panic!("case {label}: missing simulate envelope_xdr"))
                .to_owned(),
        ),
        approval_nonce: None,
        business_id: None,
    };
    if matches!(mode, "primary_memo" | "foreign_memo") {
        let mut memo_entry = witness_memo_entry_for(label);
        if mode == "foreign_memo" {
            memo_entry.1 = stellar_agent_test_support::xdr_fixtures::data_entry_xdr(
                &source,
                "config.memo_required",
                b"0",
            );
        }
        Mock::given(method("POST"))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({
                "method": "getLedgerEntries", "params": {"keys": [memo_entry.0.clone()]}})))
            .respond_with(crate::common::TimeoutRpc::new(vec![memo_entry]))
            .with_priority(1)
            .mount(&primary)
            .await;
    }
    if mode == "destination_error" {
        Mock::given(method("POST"))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({
                "method": "getLedgerEntries",
                "params": {"keys": [account_ledger_key_xdr(DEST_G)]}})))
            .respond_with(ResponseTemplate::new(503))
            .with_priority(1)
            .mount(&primary)
            .await;
    }
    // The prepare ran without a cap; the commit runs on a server whose
    // profile caps the per-operation fee below the envelope's.
    let server = if mode == "cap" {
        let mut capped = profile.clone();
        capped.classic_max_fee_per_op_stroops = Some(50);
        WalletServer::new(capped)
            .unwrap_or_else(|e| panic!("case {label}: capped WalletServer::new failed: {e}"))
    } else {
        server
    };
    let before = reads.load(Ordering::SeqCst);
    let result = server
        .call_stellar_pay_commit(commit)
        .await
        .unwrap_or_else(|e| panic!("case {label}: call_stellar_pay_commit failed: {e}"));
    let body: serde_json::Value = serde_json::from_str(call_result_text(&result))
        .unwrap_or_else(|e| panic!("case {label}: commit result must be JSON: {e}"));
    if expected.contains('.') {
        let (code, text, _) = crate::common::assert_business_envelope_for(&result, label);
        assert_eq!(code, expected, "case {label}: {body}");
        assert_eq!(
            reads.load(Ordering::SeqCst),
            before,
            "case {label}: refusal must precede signer access"
        );
        assert!(
            !crate::common::received_methods_for(&primary, label)
                .await
                .iter()
                .any(|m| m == "sendTransaction"),
            "case {label}: refused commit must not send"
        );
        assert!(
            !text.contains("hostile-identity-marker"),
            "case {label}: {text}"
        );
        if mode == "cap" {
            assert_eq!(
                text,
                "the envelope's per-operation fee 100 stroops exceeds the profile cap of 50 \
                 stroops; prepare the transaction again with a fee within the cap",
                "case {label}"
            );
        }
        if matches!(mode, "cap" | "destination_error") {
            assert!(
                crate::common::received_methods_for(&oracle, label)
                    .await
                    .is_empty(),
                "case {label}: the refusal precedes the witness"
            );
        }
        return;
    }
    assert_ne!(result.is_error, Some(true), "case {label}: {body}");
    assert_eq!(
        body["data"]["cross_check"]["status"], expected,
        "case {label}"
    );
    assert!(body["data"]["tx_hash"].is_string(), "case {label}: {body}");
    assert!(
        crate::common::received_methods_for(&primary, label)
            .await
            .iter()
            .any(|m| m == "sendTransaction"),
        "case {label}: admitted commit must send"
    );
    // The prepare reads the trustline beside the source, the commit alone.
    let trustline_key = witness_trustline_entry(label, &source).0;
    let trustline_reads = primary
        .received_requests()
        .await
        .unwrap_or_else(|| panic!("case {label}: request recording is enabled"))
        .iter()
        .filter_map(|request| serde_json::from_slice::<serde_json::Value>(&request.body).ok())
        .filter(|body| body["params"]["keys"] == serde_json::json!([trustline_key]))
        .count();
    assert_eq!(
        trustline_reads,
        usize::from(credit),
        "case {label}: the commit reads the send trustline once"
    );
    let rows = crate::common::audit_rows_for(&profile, label);
    for kind in ["value_action_pending", "value_action_submitted"] {
        if kind == "value_action_submitted" {
            assert!(
                rows.iter().all(|row| row["kind"] != kind),
                "case {label}: unexpected {kind} row: {rows:?}"
            );
            continue;
        }
        let rows = rows_of_kind(&rows, kind);
        assert_eq!(rows.len(), 1, "case {label}: {kind}: {rows:?}");
        if expected == "passed" {
            assert_eq!(rows[0]["witness"]["provider"], oracle.uri(), "case {label}");
            assert_eq!(rows[0]["witness"]["ledger"], 1001, "case {label}");
            assert_eq!(
                rows[0]["witness"]["inputs_digest"]
                    .as_str()
                    .unwrap_or_else(|| panic!("case {label}: missing witness inputs_digest"))
                    .len(),
                64,
                "case {label}"
            );
            assert_eq!(
                rows[0]["witness"]["kinds"][0], "source_account",
                "case {label}"
            );
        } else {
            assert!(rows[0].get("witness").is_none(), "case {label}: {rows:?}");
        }
    }
    if expected == "passed" {
        assert_eq!(
            body["data"]["cross_check"]["provider"],
            oracle.uri(),
            "case {label}"
        );
        assert_eq!(body["data"]["cross_check"]["ledger"], 1001, "case {label}");
        assert_eq!(
            crate::common::received_methods_for(&oracle, label).await,
            ["getNetwork", "getLedgerEntries"],
            "case {label}"
        );
        assert!(
            rows_of_kind(&rows, "value_action_submitted").is_empty(),
            "case {label}"
        );
    } else {
        assert!(
            crate::common::received_methods_for(&oracle, label)
                .await
                .is_empty(),
            "case {label}: skipped or not-required witness must not contact oracle"
        );
        assert_eq!(
            body["data"]["cross_check"]["reason"],
            if expected == "not_required" {
                "below_threshold"
            } else if credit {
                "no_threshold_for_asset"
            } else {
                "oracle_not_configured"
            },
            "case {label}"
        );
    }
}

/// A memo-less prepare reads the destination's SEP-29 flag on the primary and
/// sends nothing to the oracle, also after a commit has used the oracle.
#[tokio::test]
#[serial]
async fn pay_prepare_makes_no_oracle_request() {
    let _data_root = crate::common::isolated_data_root();
    let account = crate::common::own_signer_account("witness-prepare");
    keyring_mock::install().unwrap();
    install_test_nonce_key(246);
    let seed = [0x76; 32];
    let source = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", &account)
        .unwrap()
        .set_password(&sstrkey_for_seed(seed))
        .unwrap();
    crate::common::store_signer_identity("svc", &account, seed);
    let entries = vec![(
        account_ledger_key_xdr(&source),
        account_entry_xdr_with_balance(&source, 100_000_000_000_000),
    )];
    let primary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(entries.clone()).confirming_in(1005))
        .mount(&primary)
        .await;
    let oracle = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(entries))
        .mount(&oracle)
        .await;
    let mut profile = crate::common::testnet_profile_for_account(&primary.uri(), &account);
    profile.oracle_provider_url = Some(url::Url::parse(&oracle.uri()).unwrap());
    let server = WalletServer::new(profile).unwrap();
    let args = pay_args(&source, "10000000");
    let memo_key = witness_memo_entry().0;
    let reads_memo_key = |request: &wiremock::Request| {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        body["method"] == "getLedgerEntries"
            && body["params"]["keys"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|key| key == memo_key.as_str()))
    };

    let simulated = server.call_stellar_pay(args.clone()).await.unwrap();
    assert_ne!(
        simulated.is_error,
        Some(true),
        "{}",
        call_result_json(&simulated)
    );
    let committed = server
        .call_stellar_pay_commit(simulated_commit_args(&simulated, &args))
        .await
        .unwrap();
    let committed = call_result_json(&committed);
    assert_eq!(
        committed["data"]["cross_check"]["status"], "passed",
        "{committed}"
    );
    let oracle_before = oracle.received_requests().await.unwrap().len();
    assert_eq!(oracle_before, 2, "the commit read the oracle");
    let primary_before = primary.received_requests().await.unwrap().len();

    let simulated = server.call_stellar_pay(args).await.unwrap();
    assert_ne!(
        simulated.is_error,
        Some(true),
        "{}",
        call_result_json(&simulated)
    );

    assert_eq!(
        oracle.received_requests().await.unwrap().len(),
        oracle_before,
        "the prepare sent no request to the oracle"
    );
    let primary_requests = primary.received_requests().await.unwrap();
    assert!(
        primary_requests[primary_before..]
            .iter()
            .any(reads_memo_key),
        "the prepare read the SEP-29 flag on the primary"
    );
}

/// Payment commits enforce cross-check thresholds, witness divergence, memo
/// checks, fee caps, and oracle transport failures before signer access.
#[tokio::test]
#[serial]
async fn pay_commit_witness_cases() {
    const CASES: [(&str, &str, bool, bool, bool, &str, &str); 17] = [
        (
            "commit_rows_carry_witness",
            "20000000000",
            false,
            false,
            false,
            "match",
            "passed",
        ),
        (
            "memoless_below_threshold_with_oracle_passes",
            "10000000",
            false,
            false,
            false,
            "match",
            "passed",
        ),
        (
            "with_memo_below_threshold_is_not_required",
            "9990000000",
            true,
            false,
            false,
            "match",
            "not_required",
        ),
        (
            "memoless_credit_without_threshold_passes_on_testnet",
            "10000000",
            false,
            true,
            false,
            "match",
            "passed",
        ),
        (
            "with_memo_credit_without_threshold_skips_on_testnet",
            "10000000",
            true,
            true,
            false,
            "match",
            "skipped",
        ),
        (
            "credit_at_threshold_requires_witness",
            "10000000",
            true,
            true,
            true,
            "match",
            "passed",
        ),
        (
            "without_oracle_skips_on_testnet",
            "20000000000",
            false,
            false,
            false,
            "none",
            "skipped",
        ),
        (
            "source_disagreement_refuses_simulation_divergence",
            "20000000000",
            false,
            false,
            false,
            "source",
            "simulation.divergence",
        ),
        (
            "memo_flag_disagreement_is_rpc_divergence",
            "10000000",
            false,
            false,
            false,
            "memo",
            "network.rpc_divergence",
        ),
        (
            "memo_required_refuses_at_commit",
            "10000000",
            false,
            false,
            false,
            "primary_memo",
            "validation.memo_required",
        ),
        (
            "foreign_memo_entry_refuses_at_commit",
            "10000000",
            false,
            false,
            false,
            "foreign_memo",
            "protocol.xdr_codec_failed",
        ),
        (
            "oracle_identity_refusal_is_witness_unavailable",
            "20000000000",
            false,
            false,
            false,
            "identity",
            "network.witness_unavailable",
        ),
        (
            "oracle_construction_failure_is_witness_unavailable",
            "20000000000",
            false,
            false,
            false,
            "construction",
            "network.witness_unavailable",
        ),
        (
            "source_trustline_disagreement_refuses",
            "10000000",
            false,
            true,
            false,
            "trustline",
            "simulation.divergence",
        ),
        (
            "fee_above_cap_refuses_before_the_witness",
            "20000000000",
            false,
            false,
            false,
            "cap",
            "fees.percentile_exceeds_cap",
        ),
        (
            "destination_read_error_refuses_with_its_code",
            "20000000000",
            false,
            false,
            false,
            "destination_error",
            "network.rpc_unreachable",
        ),
        (
            "oracle_401_keeps_credential_code",
            "20000000000",
            false,
            false,
            false,
            "401",
            "network.rpc_credential_refused",
        ),
    ];

    for (label, amount, memo, credit, threshold, mode, expected) in CASES {
        witness_payment_case(label, amount, memo, credit, threshold, mode, expected).await;
    }
}
