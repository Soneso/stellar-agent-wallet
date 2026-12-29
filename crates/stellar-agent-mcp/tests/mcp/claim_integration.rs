//! Integration tests for the `stellar_claim` and `stellar_claim_commit` MCP
//! tools.
//!
//! These tests exercise the handlers directly via `WalletServer`, bypassing the
//! stdio transport.  A wiremock server provides deterministic `getLedgerEntries`
//! responses without a live Stellar network connection. Fixed bids need no fee statistics.
//!
//! # Test coverage
//!
//! ## Simulate step (`stellar_claim`)
//!
//! 1. Happy path (native XLM, unconditional predicate, source is the claimant) —
//!    response is not an error and contains `envelope_xdr`, `nonce`,
//!    `expires_at_unix_ms`, and `preview`.
//! 2. Balance not found — empty `entries` for the claimable-balance key →
//!    `claim.balance_not_found`.
//! 3. Not a claimant — entry claimant is a different G-strkey than the source →
//!    `claim.not_claimant`.
//! 4. Predicate not satisfied — `BeforeAbsoluteTime` in the past →
//!    `claim.predicate_not_satisfied`.
//! 5. Approval-required — `RequireApproval` engine → non-error response carrying
//!    an `approval` block with `approval_nonce`, `expires_at_unix_ms`, and a
//!    `summary` object.
//!
//! ## Commit step (`stellar_claim_commit`)
//!
//! 6. A missing signer preserves the nonce. After successful submission,
//!    another use returns `nonce.replayed`.
//! 7. Envelope divergence — a commit whose re-fetched account has a different
//!    sequence number than the presented envelope encodes rebuilds a
//!    non-matching envelope → `simulation.divergence`.
//! 8. Commit-phase entry-gone — the claimable-balance entry is present for the
//!    simulate re-fetch but absent for the commit re-fetch (stateful responder)
//!    → `claim.balance_not_found`.
//!
//! ## Scope note
//!
//! Legacy envelope claim cases use mock signing and submission for native and
//! issued assets. They check trustline eligibility and oracle agreement before
//! signing, retry the same nonce after a refused witness, and reject nonce replay
//! after submission. Live testnet acceptance remains a separate suite.
//!
//! # Keyring isolation
//!
//! Every test installs the process-global mock keyring store before constructing
//! `WalletServer`; tests are serialised via `#[serial]` so they do not race on
//! the shared store.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    reason = "test-only; panics, unwraps, and measured output are acceptable in integration tests"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use serial_test::serial;
use stellar_agent_claimable::id::BalanceId;
use stellar_agent_core::DEFAULT_CLASSIC_FEE_STROOPS;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::server::{StellarClaimArgs, StellarClaimCommitArgs, WalletServer};
use stellar_agent_network::ClassicOpBuilder;
use stellar_agent_test_support::keyring_mock;
use stellar_agent_test_support::xdr_fixtures::{
    account_entry_xdr_with_seq, account_ledger_key_xdr,
};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use crate::common::policy_mock::MockPolicyEngine;

// ─────────────────────────────────────────────────────────────────────────────
// Test key material and fixtures
// ─────────────────────────────────────────────────────────────────────────────

/// The claiming (source) account.  Reused from `stellar-agent-claimable`'s own
/// test constants so the claimant identity matches the entry claimant.
const SOURCE_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

/// A distinct well-formed G-strkey used as the "not a claimant" counterparty.
const OTHER_G: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

/// The claimable-balance amount (native XLM), in stroops.
const CLAIM_AMOUNT_STROOPS: i64 = 100_000_000;

/// A source-account native balance comfortably above base reserves + fee.
const SOURCE_BALANCE_STROOPS: i64 = 1_000_000_000;

/// The source-account sequence number used across simulate and commit.
const SOURCE_SEQ: i64 = 100;

/// Returns the deterministic test claimable-balance id (hash `0xAB` repeated).
fn test_balance_id() -> BalanceId {
    BalanceId::parse(&"ab".repeat(32)).expect("valid 64-hex balance id")
}

/// Builds the `LedgerKey::ClaimableBalance` XDR base64 for `id`, matching what
/// `fetch_claimable_balance_entry` sends to `getLedgerEntries`.
fn claim_key_xdr(id: &BalanceId) -> String {
    use stellar_xdr::{
        ClaimableBalanceId, Hash, LedgerKey, LedgerKeyClaimableBalance, Limits, WriteXdr,
    };
    let key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
        balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(id.hash())),
    });
    key.to_xdr_base64(Limits::none())
        .expect("claimable-balance key XDR encode")
}

/// Builds a native-XLM `LedgerEntryData::ClaimableBalance` XDR base64 with a
/// single claimant carrying `predicate`.
fn claim_entry_xdr(
    id: &BalanceId,
    claimant_g: &str,
    predicate: stellar_xdr::ClaimPredicate,
    amount: i64,
) -> String {
    use stellar_xdr::{
        AccountId, Asset, ClaimableBalanceEntry, ClaimableBalanceEntryExt, ClaimableBalanceId,
        Claimant, ClaimantV0, Hash, LedgerEntryData, Limits, PublicKey, Uint256, VecM, WriteXdr,
    };
    let pk = stellar_strkey::ed25519::PublicKey::from_string(claimant_g).expect("valid G-strkey");
    let destination = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk.0)));
    let entry = ClaimableBalanceEntry {
        balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(id.hash())),
        claimants: VecM::try_from(vec![Claimant::ClaimantTypeV0(ClaimantV0 {
            destination,
            predicate,
        })])
        .expect("single-claimant vec"),
        asset: Asset::Native,
        amount,
        ext: ClaimableBalanceEntryExt::V0,
    };
    LedgerEntryData::ClaimableBalance(entry)
        .to_xdr_base64(Limits::none())
        .expect("claimable-balance entry XDR encode")
}

/// Builds a `TransactionV1Envelope` from `source_g` and a single `op`,
/// serialised to base64. Used to hand-build a commit-phase authoritative
/// envelope without needing a real simulate call.
fn build_claim_envelope_b64(source_g: &str, op: stellar_xdr::Operation) -> String {
    use stellar_xdr::{
        Limits, Memo, MuxedAccount, SequenceNumber, Transaction, TransactionEnvelope,
        TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
    };
    let pk = stellar_strkey::ed25519::PublicKey::from_string(source_g).expect("valid G-strkey");
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(pk.0)),
        fee: 100,
        seq_num: SequenceNumber(101),
        cond: stellar_xdr::Preconditions::None,
        memo: Memo::None,
        operations: vec![op].try_into().expect("single-op vec"),
        ext: TransactionExt::V0,
    };
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::default(),
    });
    env.to_xdr_base64(Limits::none())
        .expect("XDR encode must succeed")
}

// ─────────────────────────────────────────────────────────────────────────────
// Server / profile helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Testnet profile with `engine = Noop` and the given RPC URL, for test
/// isolation.
///
/// `Noop` is set explicitly so `WalletServer::new` succeeds without a signed
/// policy file on disk (`PolicyEngineKind::default()` is `V1`).
///
/// Seeds the audit chain-root key via [`common::install_test_audit_key`]: the
/// audit pre-flight runs BEFORE nonce-commit consumption on `stellar_claim_commit`,
/// so any test reaching a commit-phase gate needs this seeded to reach the
/// gate under test rather than refusing `audit.chain_key_unavailable` first.
fn testnet_profile_with_rpc(rpc_url: &str) -> Profile {
    let mut p = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    p.rpc_url = rpc_url.to_owned();
    crate::common::install_test_audit_key(&mut p);
    p
}

/// Installs the deterministic HMAC key used by the nonce mint, under the same
/// keyring alias (`n-svc` / `n-acct`) the test profile carries.
fn install_test_nonce_key() {
    use base64::Engine as _;
    use keyring_core::Entry;

    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
    Entry::new("n-svc", "n-acct")
        .expect("Entry::new for nonce key")
        .set_password(&nonce_key_b64)
        .expect("set_password for nonce key");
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

fn simulate_args() -> StellarClaimArgs {
    StellarClaimArgs {
        classic_base: None,
        chain_id: "stellar:testnet".to_owned(),
        balance_id: "ab".repeat(32),
        source_account: Some(SOURCE_G.to_owned()),
        business_id: None,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Wiremock responders
// ─────────────────────────────────────────────────────────────────────────────

/// Serves a fixed claimable-balance entry (or an empty result when
/// `entry_xdr` is `None`) and a fixed source account for `getLedgerEntries`,
/// plus the endpoint's network identity.
///
/// The reported identity is testnet, matching the profile every consumer
/// builds, so a commit reaching the endpoint probe passes it and is refused,
/// if at all, by the gate the test is about.
struct ClaimRpcResponder {
    cb_key_xdr: String,
    entry_xdr: Option<String>,
    account_key_xdr: String,
    account_xdr: String,
}

fn ledger_entries_result(key: &str, xdr: &str) -> serde_json::Value {
    serde_json::json!({
        "entries": [{ "key": key, "xdr": xdr, "lastModifiedLedgerSeq": 1000 }],
        "latestLedger": 1001
    })
}

fn empty_ledger_entries_result() -> serde_json::Value {
    serde_json::json!({ "entries": [], "latestLedger": 1001 })
}

fn json_rpc_response(req_id: &serde_json::Value, result: &serde_json::Value) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result,
        }))
        .insert_header("content-type", "application/json")
}

fn request_id_and_method(request: &Request) -> (serde_json::Value, String) {
    let value = serde_json::from_slice::<serde_json::Value>(&request.body)
        .unwrap_or_else(|_| serde_json::json!({}));
    let id = value
        .get("id")
        .cloned()
        .unwrap_or_else(|| serde_json::json!(1));
    let method = value
        .get("method")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    (id, method)
}

#[async_trait]
impl Respond for ClaimRpcResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let (req_id, method) = request_id_and_method(request);
        let result = match method.as_str() {
            "getNetwork" => crate::common::EndpointNetwork::testnet().result(),
            "getLedgerEntries" => {
                let body = String::from_utf8_lossy(&request.body);
                if body.contains(&self.cb_key_xdr) {
                    match &self.entry_xdr {
                        Some(xdr) => ledger_entries_result(&self.cb_key_xdr, xdr),
                        None => empty_ledger_entries_result(),
                    }
                } else if body.contains(&self.account_key_xdr) {
                    ledger_entries_result(&self.account_key_xdr, &self.account_xdr)
                } else {
                    empty_ledger_entries_result()
                }
            }
            other => {
                crate::common::operational_result(other).unwrap_or_else(|| serde_json::json!({}))
            }
        };
        json_rpc_response(&req_id, &result)
    }
}

/// Serves the claimable-balance entry on the FIRST `getLedgerEntries` query for
/// the entry key (the simulate re-fetch) and an empty result on every later
/// query (the commit re-fetch). It always serves the source account and
/// reports testnet. Only entry queries move the counter.
struct EntryGoneResponder {
    cb_key_xdr: String,
    entry_xdr: String,
    account_key_xdr: String,
    account_xdr: String,
    cb_hits: Arc<AtomicUsize>,
}

#[async_trait]
impl Respond for EntryGoneResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let (req_id, method) = request_id_and_method(request);
        let result = if method == "getNetwork" {
            crate::common::EndpointNetwork::testnet().result()
        } else if method == "getLedgerEntries" {
            let body = String::from_utf8_lossy(&request.body);
            if body.contains(&self.cb_key_xdr) {
                let hit = self.cb_hits.fetch_add(1, Ordering::SeqCst);
                if hit == 0 {
                    ledger_entries_result(&self.cb_key_xdr, &self.entry_xdr)
                } else {
                    empty_ledger_entries_result()
                }
            } else if body.contains(&self.account_key_xdr) {
                ledger_entries_result(&self.account_key_xdr, &self.account_xdr)
            } else {
                empty_ledger_entries_result()
            }
        } else {
            crate::common::operational_result(&method).unwrap_or_else(|| serde_json::json!({}))
        };
        json_rpc_response(&req_id, &result)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Simulate step
// ─────────────────────────────────────────────────────────────────────────────

/// Scenario 1: native XLM, unconditional predicate, source is the claimant →
/// non-error response with `envelope_xdr`, `nonce`, `expires_at_unix_ms`, and
/// `preview`.
#[tokio::test]
#[serial]
async fn simulate_happy_path_returns_envelope_nonce_and_preview() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: Some(claim_entry_xdr(
                &id,
                SOURCE_G,
                stellar_xdr::ClaimPredicate::Unconditional,
                CLAIM_AMOUNT_STROOPS,
            )),
            account_key_xdr: account_ledger_key_xdr(SOURCE_G),
            account_xdr: account_entry_xdr_with_seq(
                SOURCE_G,
                SOURCE_BALANCE_STROOPS,
                0,
                SOURCE_SEQ,
            ),
        })
        .mount(&mock_server)
        .await;

    let server =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");
    let mut args = simulate_args();
    args.classic_base = Some("137".into());
    let explicit = server.call_stellar_claim(args.clone()).await.unwrap();
    let explicit = call_result_json(&explicit);
    let xdr = explicit["data"]["envelope_xdr"].as_str().unwrap();
    assert_eq!(
        stellar_agent_network::operation_entry::envelope_facts(xdr, None)
            .unwrap()
            .fee_per_op_stroops,
        137
    );
    args.classic_base = Some("invalid".into());
    assert!(server.call_stellar_claim(args).await.is_err());
    let result = server
        .call_stellar_claim(simulate_args())
        .await
        .expect("simulate should not error");

    assert_ne!(
        result.is_error,
        Some(true),
        "happy path must not be an error"
    );
    let json = call_result_json(&result);
    let data = json.get("data").expect("success envelope carries data");
    assert!(
        data.get("envelope_xdr")
            .and_then(serde_json::Value::as_str)
            .is_some(),
        "response must carry envelope_xdr, got: {json}"
    );
    assert!(
        data.get("nonce")
            .and_then(serde_json::Value::as_str)
            .is_some(),
        "response must carry nonce"
    );
    assert!(
        data.get("expires_at_unix_ms")
            .and_then(serde_json::Value::as_u64)
            .is_some(),
        "response must carry expires_at_unix_ms"
    );
    let preview = data.get("preview").expect("response must carry preview");
    assert_eq!(
        preview
            .get("amount_stroops")
            .and_then(serde_json::Value::as_str),
        Some(CLAIM_AMOUNT_STROOPS.to_string().as_str())
    );
    crate::common::assert_operational_reported(data);
}

/// Scenario 2: empty `entries` for the claimable-balance key →
/// `claim.balance_not_found`.
#[tokio::test]
#[serial]
async fn simulate_balance_not_found() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: None,
            account_key_xdr: account_ledger_key_xdr(SOURCE_G),
            account_xdr: account_entry_xdr_with_seq(
                SOURCE_G,
                SOURCE_BALANCE_STROOPS,
                0,
                SOURCE_SEQ,
            ),
        })
        .mount(&mock_server)
        .await;

    let server =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");
    let result = server
        .call_stellar_claim(simulate_args())
        .await
        .expect("balance-not-found returns a tool-level error, not Err");

    assert_eq!(result.is_error, Some(true));
    assert!(
        call_result_text(&result).contains("claim.balance_not_found"),
        "response must contain claim.balance_not_found, got: {}",
        call_result_text(&result)
    );
}

/// Scenario 3: entry claimant is a different G-strkey than the source →
/// `claim.not_claimant`.
#[tokio::test]
#[serial]
async fn simulate_not_claimant() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: Some(claim_entry_xdr(
                &id,
                OTHER_G, // claimant is NOT the source
                stellar_xdr::ClaimPredicate::Unconditional,
                CLAIM_AMOUNT_STROOPS,
            )),
            account_key_xdr: account_ledger_key_xdr(SOURCE_G),
            account_xdr: account_entry_xdr_with_seq(
                SOURCE_G,
                SOURCE_BALANCE_STROOPS,
                0,
                SOURCE_SEQ,
            ),
        })
        .mount(&mock_server)
        .await;

    let mut profile = testnet_profile_with_rpc(&mock_server.uri());
    profile.classic_max_fee_per_op_stroops = Some(99);
    let server = WalletServer::new(profile).unwrap();
    let result = server
        .call_stellar_claim(simulate_args())
        .await
        .expect("not-claimant returns a tool-level error, not Err");

    assert_eq!(result.is_error, Some(true));
    assert!(
        call_result_text(&result).contains("claim.not_claimant"),
        "response must contain claim.not_claimant, got: {}",
        call_result_text(&result)
    );
}

/// Scenario 4: `BeforeAbsoluteTime` in the past → `claim.predicate_not_satisfied`.
#[tokio::test]
#[serial]
async fn simulate_predicate_not_satisfied() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: Some(claim_entry_xdr(
                &id,
                SOURCE_G,
                // Absolute unix-second deadline far in the past (1970-era).
                stellar_xdr::ClaimPredicate::BeforeAbsoluteTime(500),
                CLAIM_AMOUNT_STROOPS,
            )),
            account_key_xdr: account_ledger_key_xdr(SOURCE_G),
            account_xdr: account_entry_xdr_with_seq(
                SOURCE_G,
                SOURCE_BALANCE_STROOPS,
                0,
                SOURCE_SEQ,
            ),
        })
        .mount(&mock_server)
        .await;

    let server =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");
    let result = server
        .call_stellar_claim(simulate_args())
        .await
        .expect("predicate-not-satisfied returns a tool-level error, not Err");

    assert_eq!(result.is_error, Some(true));
    assert!(
        call_result_text(&result).contains("claim.predicate_not_satisfied"),
        "response must contain claim.predicate_not_satisfied, got: {}",
        call_result_text(&result)
    );
}

/// Scenario 5: `RequireApproval` engine → non-error response carrying an
/// `approval` block with `approval_nonce`, `expires_at_unix_ms`, and `summary`.
#[tokio::test]
#[serial]
async fn simulate_approval_required_returns_approval_block() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: Some(claim_entry_xdr(
                &id,
                SOURCE_G,
                stellar_xdr::ClaimPredicate::Unconditional,
                CLAIM_AMOUNT_STROOPS,
            )),
            account_key_xdr: account_ledger_key_xdr(SOURCE_G),
            account_xdr: account_entry_xdr_with_seq(
                SOURCE_G,
                SOURCE_BALANCE_STROOPS,
                0,
                SOURCE_SEQ,
            ),
        })
        .mount(&mock_server)
        .await;

    let mut server =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");
    server.set_policy_engine_for_test(Arc::new(MockPolicyEngine::require_approval()));

    let result = server
        .call_stellar_claim(simulate_args())
        .await
        .expect("approval-required simulate should not error");

    assert_ne!(
        result.is_error,
        Some(true),
        "approval-required simulate must be a success response, got: {}",
        call_result_text(&result)
    );
    let json = call_result_json(&result);
    let data = json.get("data").expect("success envelope carries data");
    let approval = data
        .get("approval")
        .expect("response must carry approval block");
    assert!(
        approval
            .get("approval_nonce")
            .and_then(serde_json::Value::as_str)
            .is_some(),
        "approval block must carry approval_nonce, got: {approval}"
    );
    assert!(
        approval
            .get("expires_at_unix_ms")
            .and_then(serde_json::Value::as_u64)
            .is_some(),
        "approval block must carry expires_at_unix_ms"
    );
    assert!(
        approval
            .get("summary")
            .map(serde_json::Value::is_object)
            .unwrap_or(false),
        "approval block must carry a summary object"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Commit step
// ─────────────────────────────────────────────────────────────────────────────

/// Extracts the `(nonce, expires_at_unix_ms, envelope_xdr)` triple from a
/// successful simulate response.
fn extract_commit_triple(result: &rmcp::model::CallToolResult) -> (String, u64, String) {
    let json = call_result_json(result);
    let data = json.get("data").expect("simulate success carries data");
    let nonce = data
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .expect("nonce present")
        .to_owned();
    let expires = data
        .get("expires_at_unix_ms")
        .and_then(serde_json::Value::as_u64)
        .expect("expires_at_unix_ms present");
    let envelope = data
        .get("envelope_xdr")
        .and_then(serde_json::Value::as_str)
        .expect("envelope_xdr present")
        .to_owned();
    (nonce, expires, envelope)
}

fn commit_args(
    nonce: String,
    expires_at_unix_ms: u64,
    envelope_xdr: String,
) -> StellarClaimCommitArgs {
    StellarClaimCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        balance_id: Some("ab".repeat(32)),
        source_account: Some(SOURCE_G.to_owned()),
        nonce: Some(nonce),
        expires_at_unix_ms: Some(expires_at_unix_ms),
        envelope_xdr: Some(envelope_xdr),
        approval_nonce: None,
        business_id: None,
    }
}

/// A missing signer leaves the proof available for a successful retry.
#[tokio::test]
#[serial]
async fn commit_replayed_nonce_returns_replayed() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().unwrap();
    install_test_nonce_key();
    let seed = [0x42; 32];
    let (rpc, source) = claim_endpoint(seed, SOURCE_BALANCE_STROOPS).await;
    let server = WalletServer::new(testnet_profile_with_rpc(&rpc.uri())).unwrap();
    let prepared = server
        .call_stellar_claim(StellarClaimArgs {
            source_account: Some(source),
            ..simulate_args()
        })
        .await
        .unwrap();
    let (nonce, expires, envelope) = extract_commit_triple(&prepared);
    let mut args = commit_args(nonce, expires, envelope);
    args.source_account = None;
    let signer = keyring_core::Entry::new("svc", "acct").unwrap();
    signer.delete_credential().unwrap();
    let refused = server
        .call_stellar_claim_commit(args.clone())
        .await
        .unwrap();
    assert_eq!(
        crate::common::assert_business_envelope(&refused).0,
        "auth.keyring_not_found"
    );
    signer.set_password(&sstrkey_for_seed(seed)).unwrap();
    let retry = server
        .call_stellar_claim_commit(args.clone())
        .await
        .unwrap();
    assert_ne!(retry.is_error, Some(true), "{}", call_result_text(&retry));
    let replay = server.call_stellar_claim_commit(args).await.unwrap();
    let (code, message, _) = crate::common::assert_business_envelope(&replay);
    assert_eq!(code, "nonce.replayed");
    assert_eq!(
        message,
        "this nonce was already used. If an earlier commit may have gone through, find that out first: ask stellar_transaction_status with its hash, or let the owner look at the account when no hash is known. Prepare again only when nothing was sent"
    );
}

/// Scenario 7: a commit whose re-fetched account carries a different sequence
/// number than the presented envelope encodes rebuilds a non-matching envelope
/// → `simulation.divergence`.
///
/// The divergence check fires before nonce HMAC verification, so a
/// syntactically valid all-zero nonce is sufficient to reach it.
#[tokio::test]
#[serial]
async fn commit_envelope_divergence_on_account_sequence_mismatch() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let id = test_balance_id();

    // Build the presented envelope locally, pinned to SOURCE_SEQ.
    let presented_envelope = presented_claim_envelope(&id);

    // The commit re-fetch returns an account with a DIFFERENT sequence number,
    // forcing the rebuilt envelope to diverge from the presented one.
    let divergent_seq = SOURCE_SEQ + 999;
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: Some(claim_entry_xdr(
                &id,
                SOURCE_G,
                stellar_xdr::ClaimPredicate::Unconditional,
                CLAIM_AMOUNT_STROOPS,
            )),
            account_key_xdr: account_ledger_key_xdr(SOURCE_G),
            account_xdr: account_entry_xdr_with_seq(
                SOURCE_G,
                SOURCE_BALANCE_STROOPS,
                0,
                divergent_seq,
            ),
        })
        .mount(&mock_server)
        .await;

    let server =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");

    use base64::Engine as _;
    let zero_nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 48]);

    let result = server
        .call_stellar_claim_commit(commit_args(
            zero_nonce,
            3_000_000_000_000, // far future so expiry is not the failing gate
            presented_envelope,
        ))
        .await
        .expect("account-sequence mismatch must return Ok(is_error) envelope");
    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "simulation.divergence",
        "sequence mismatch must produce simulation.divergence, got: {code}"
    );
}

/// Scenario 8: the claimable-balance entry is present for the simulate re-fetch
/// but absent for the commit re-fetch → `claim.balance_not_found`.  The
/// re-fetch existence check fires before divergence and nonce verification, so
/// the genuine simulate-minted nonce is never the failing gate.
#[tokio::test]
#[serial]
async fn commit_entry_gone_returns_balance_not_found() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(EntryGoneResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: claim_entry_xdr(
                &id,
                SOURCE_G,
                stellar_xdr::ClaimPredicate::Unconditional,
                CLAIM_AMOUNT_STROOPS,
            ),
            account_key_xdr: account_ledger_key_xdr(SOURCE_G),
            account_xdr: account_entry_xdr_with_seq(
                SOURCE_G,
                SOURCE_BALANCE_STROOPS,
                0,
                SOURCE_SEQ,
            ),
            cb_hits: Arc::new(AtomicUsize::new(0)),
        })
        .mount(&mock_server)
        .await;

    let server =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");

    // Simulate consumes the first entry query (entry present) and mints a nonce.
    let simulate = server
        .call_stellar_claim(simulate_args())
        .await
        .expect("simulate should succeed while the entry exists");
    let (nonce, expires, envelope) = extract_commit_triple(&simulate);

    // Commit re-fetch now sees an empty entry set → balance not found.
    let result = server
        .call_stellar_claim_commit(commit_args(nonce, expires, envelope))
        .await
        .expect("entry-gone at commit returns a tool-level error, not Err");

    assert_eq!(result.is_error, Some(true));
    assert!(
        call_result_text(&result).contains("claim.balance_not_found"),
        "commit re-fetch of a vanished entry must return claim.balance_not_found, got: {}",
        call_result_text(&result)
    );
}

/// A claim envelope of `SOURCE_G` at `SOURCE_SEQ` for `id`.
fn presented_claim_envelope(id: &BalanceId) -> String {
    let profile = testnet_profile_with_rpc("http://127.0.0.1:1");
    let mut builder = ClassicOpBuilder::new(
        SOURCE_G,
        SOURCE_SEQ,
        &profile.network_passphrase,
        DEFAULT_CLASSIC_FEE_STROOPS,
    );
    builder
        .claim_claimable_balance(&id.to_hex64())
        .expect("claim op build");
    builder.build().expect("envelope build")
}

/// The commit re-checks the predicate of the re-fetched entry: an entry
/// whose predicate no longer holds refuses with
/// `claim.predicate_not_satisfied` before the rebuild and the nonce check.
#[tokio::test]
#[serial]
async fn commit_refuses_an_entry_whose_predicate_no_longer_holds() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: Some(claim_entry_xdr(
                &id,
                SOURCE_G,
                stellar_xdr::ClaimPredicate::BeforeAbsoluteTime(500),
                CLAIM_AMOUNT_STROOPS,
            )),
            account_key_xdr: account_ledger_key_xdr(SOURCE_G),
            account_xdr: account_entry_xdr_with_seq(
                SOURCE_G,
                SOURCE_BALANCE_STROOPS,
                0,
                SOURCE_SEQ,
            ),
        })
        .mount(&mock_server)
        .await;
    let server =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");

    use base64::Engine as _;
    let zero_nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 48]);
    let result = server
        .call_stellar_claim_commit(commit_args(
            zero_nonce,
            3_000_000_000_000,
            presented_claim_envelope(&id),
        ))
        .await
        .expect("a refused guard is a tool-level error");
    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "claim.predicate_not_satisfied");
}

/// The simulate step refuses a malformed `source_account` with the
/// `invalid_params` protocol error, before any RPC call.
#[tokio::test]
#[serial]
async fn simulate_rejects_invalid_source_strkey() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");

    let server = WalletServer::new(testnet_profile_with_rpc("http://198.51.100.1:1"))
        .expect("WalletServer::new");
    let mut args = simulate_args();
    args.source_account = Some("not-a-valid-g-strkey".to_owned());
    let err = server
        .call_stellar_claim(args)
        .await
        .expect_err("a malformed source is a protocol error");
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    assert!(
        err.message
            .starts_with("invalid source (expected G-strkey):"),
        "{err:?}"
    );
}

/// A source account the endpoint does not hold refuses the simulate step and
/// the commit with `network.account_not_found`, whose message redacts the
/// account.
#[tokio::test]
#[serial]
async fn absent_source_account_refuses_simulate_and_commit_redacted() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: Some(claim_entry_xdr(
                &id,
                SOURCE_G,
                stellar_xdr::ClaimPredicate::Unconditional,
                CLAIM_AMOUNT_STROOPS,
            )),
            // The endpoint holds another account, not the source.
            account_key_xdr: account_ledger_key_xdr(OTHER_G),
            account_xdr: account_entry_xdr_with_seq(OTHER_G, SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ),
        })
        .mount(&mock_server)
        .await;
    let server =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");

    use base64::Engine as _;
    let zero_nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 48]);
    let simulated = server.call_stellar_claim(simulate_args()).await;
    let committed = server
        .call_stellar_claim_commit(commit_args(
            zero_nonce,
            3_000_000_000_000,
            presented_claim_envelope(&id),
        ))
        .await;
    for (step, result) in [("simulate", simulated), ("commit", committed)] {
        let result = result.expect("an absent source is a tool-level error");
        let (code, message, _text) = crate::common::assert_business_envelope(&result);
        assert_eq!(code, "network.account_not_found", "{step}");
        assert!(!message.contains(SOURCE_G), "{step}: {message}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Full round trip: simulate → commit → submit succeeds; the decimal-string
// wire encoding survives every hop, not just each phase in isolation.
//
// Uses a freshly generated signer keypair (not `SOURCE_G`, whose private key
// is unknown) as the claimant, so the commit step can reach real keyring
// signing and a mocked submit.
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

/// RPC responder serving the claimable-balance entry and the claimant's
/// source account identically on the simulate fetch, the commit re-fetch,
/// and the submit-path signer fetch (so the rebuilt envelope is
/// byte-identical — the divergence check passes — and the claimant reports
/// the signing key as its own master key), plus the endpoint's network
/// identity, followed by `sendTransaction` (PENDING) and `getTransaction`
/// (SUCCESS).
struct ClaimSubmitSuccessRpcResponder {
    cb_key_xdr: String,
    entry_xdr: String,
    account_key_xdr: String,
    account_xdr: String,
    network: crate::common::EndpointNetwork,
}

#[async_trait]
impl Respond for ClaimSubmitSuccessRpcResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let (req_id, method) = request_id_and_method(request);
        let result = match method.as_str() {
            "getNetwork" => self.network.result(),
            "getLedgerEntries" => {
                let body = String::from_utf8_lossy(&request.body);
                if body.contains(&self.cb_key_xdr) {
                    ledger_entries_result(&self.cb_key_xdr, &self.entry_xdr)
                } else if body.contains(&self.account_key_xdr) {
                    ledger_entries_result(&self.account_key_xdr, &self.account_xdr)
                } else {
                    empty_ledger_entries_result()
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
        json_rpc_response(&req_id, &result)
    }
}

/// End-to-end success path: `stellar_claim` (simulate) mints a nonce;
/// `stellar_claim_commit` reuses the exact `(nonce, expires_at_unix_ms,
/// envelope_xdr)` triple, signs via a keyring-backed signer, and submits.
/// Asserts the committed `amount_stroops` is the decimal string carried
/// through the entire round trip, not just that each phase in isolation
/// accepts the new wire shape.
#[tokio::test]
#[serial]
async fn claim_commit_full_round_trip_succeeds_with_string_encoded_amount() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    // Fresh signer keypair; populates the mock keyring's default signer entry
    // ("svc", "acct" — matching `testnet_profile_with_rpc`'s
    // `Profile::builder_testnet("svc", "acct", ...)`) with its S-strkey. This
    // account is both the claimable-balance claimant and the commit signer.
    let seed = [0x45_u8; 32];
    let claimant_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let id = test_balance_id();
    let cb_key_xdr = claim_key_xdr(&id);
    let entry_xdr = claim_entry_xdr(
        &id,
        &claimant_g,
        stellar_xdr::ClaimPredicate::Unconditional,
        CLAIM_AMOUNT_STROOPS,
    );
    let account_key_xdr = account_ledger_key_xdr(&claimant_g);
    let account_xdr =
        account_entry_xdr_with_seq(&claimant_g, SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimSubmitSuccessRpcResponder {
            cb_key_xdr,
            entry_xdr,
            account_key_xdr,
            account_xdr,
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    // ── Simulate ───────────────────────────────────────────────────────────
    let simulate_args = StellarClaimArgs {
        classic_base: None,
        chain_id: "stellar:testnet".to_owned(),
        balance_id: "ab".repeat(32),
        source_account: Some(claimant_g.clone()),
        business_id: None,
    };
    let (sim_result, simulate_clients) =
        crate::common::clients_built_by(server.call_stellar_claim(simulate_args)).await;
    let sim_result = sim_result.expect("simulate must not error");
    assert_ne!(sim_result.is_error, Some(true), "simulate must succeed");
    let simulate_methods = crate::common::received_methods(&mock_server).await;
    let sim_json = call_result_json(&sim_result);
    let sim_data = sim_json.get("data").expect("simulate success carries data");

    assert_eq!(
        sim_data.pointer("/preview/amount_stroops"),
        Some(&serde_json::json!(CLAIM_AMOUNT_STROOPS.to_string())),
        "preview must report amount_stroops as a decimal string: {sim_data}"
    );

    let (nonce, expires_at_unix_ms, envelope_xdr) = extract_commit_triple(&sim_result);

    // ── Commit ─────────────────────────────────────────────────────────────
    let commit_args = StellarClaimCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        balance_id: Some("ab".repeat(32)),
        source_account: Some(claimant_g),
        nonce: Some(nonce),
        expires_at_unix_ms: Some(expires_at_unix_ms),
        envelope_xdr: Some(envelope_xdr),
        approval_nonce: None,
        business_id: None,
    };
    for field in ["balance_id", "source_account"] {
        let mut changed = commit_args.clone();
        if field == "balance_id" {
            changed.balance_id = Some("cd".repeat(32));
        } else {
            changed.source_account = Some(SOURCE_G.to_owned());
        }
        let refusal = server.call_stellar_claim_commit(changed).await.unwrap();
        assert_eq!(
            call_result_json(&refusal)["error"]["code"],
            "simulation.divergence",
            "{field}"
        );
    }
    assert_eq!(
        crate::common::received_methods(&mock_server).await,
        simulate_methods
    );
    let commit_args = StellarClaimCommitArgs {
        balance_id: None,
        source_account: None,
        ..commit_args
    };
    let (commit_result, commit_clients) =
        crate::common::clients_built_by(server.call_stellar_claim_commit(commit_args)).await;
    let commit_result = commit_result.expect("commit must not error");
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

    // The simulate and the commit each check their endpoint before their
    // first read, on the one client each builds; the submit layer checks the
    // commit's client again. The `Noop` engine builds no reconcile client.
    let all_methods = crate::common::received_methods(&mock_server).await;
    let keys: Vec<_> = mock_server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter_map(|r| {
            r.body_json::<serde_json::Value>().unwrap()["params"]["keys"][0]
                .as_str()
                .map(str::to_owned)
        })
        .collect();
    let balance = claim_key_xdr(&id);
    let account = account_ledger_key_xdr(&gstrkey_for_seed(seed));
    assert_eq!(
        &keys[..4],
        &[balance.clone(), account.clone(), balance, account]
    );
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
    assert_eq!(
        commit_methods.first().map(String::as_str),
        Some("getNetwork")
    );
    assert_eq!(network_checks(&simulate_methods), 1, "{simulate_methods:?}");
    assert_eq!(network_checks(commit_methods), 2, "{commit_methods:?}");
    assert_eq!(simulate_clients, 1, "the simulate reads through one client");
    assert_eq!(
        commit_clients, 1,
        "the commit reads and sends through one client"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Commit-phase gate view wiring (#48): minimum_reserve under a real V1 engine
// ─────────────────────────────────────────────────────────────────────────────

/// Full simulate → commit round trip succeeds under a `minimum_reserve` rule
/// covering BOTH `stellar_claim` and `stellar_claim_commit`, evaluated by a
/// real `PolicyEngineV1` (not `MockPolicyEngine`, which ignores
/// `account_view`).
///
/// `MinimumReserveCriterion::evaluate` fails closed whenever `ctx.account_view`
/// is `None`; both phases reaching `Ok` (rather than
/// `policy.criterion_evaluation_failed` at commit) is direct proof that
/// `stellar_claim_commit`'s dispatch site now supplies the same kind of real
/// `account_view` its simulate phase always has.
#[tokio::test]
#[serial]
async fn claim_two_phase_round_trip_succeeds_under_satisfied_minimum_reserve_rule() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let seed = [0x46_u8; 32];
    let claimant_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let id = test_balance_id();
    let cb_key_xdr = claim_key_xdr(&id);
    let entry_xdr = claim_entry_xdr(
        &id,
        &claimant_g,
        stellar_xdr::ClaimPredicate::Unconditional,
        CLAIM_AMOUNT_STROOPS,
    );
    let account_key_xdr = account_ledger_key_xdr(&claimant_g);
    // Comfortably covers the base reserve, fee, AND the minimum_reserve margin below.
    let account_xdr = account_entry_xdr_with_seq(&claimant_g, 100_000_000_000_000, 0, SOURCE_SEQ);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimSubmitSuccessRpcResponder {
            cb_key_xdr,
            entry_xdr,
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
            &["stellar_claim", "stellar_claim_commit"],
            5_0000000, // 5 XLM margin — comfortably satisfied by the funded account.
        ),
    ));

    // ── Simulate ───────────────────────────────────────────────────────────
    let simulate_args = StellarClaimArgs {
        classic_base: None,
        chain_id: "stellar:testnet".to_owned(),
        balance_id: "ab".repeat(32),
        source_account: Some(claimant_g.clone()),
        business_id: None,
    };
    let sim_result = server
        .call_stellar_claim(simulate_args)
        .await
        .expect("simulate must not error");
    assert_ne!(
        sim_result.is_error,
        Some(true),
        "simulate under a satisfied minimum_reserve rule must succeed: {}",
        call_result_json(&sim_result)
    );

    let (nonce, expires_at_unix_ms, envelope_xdr) = extract_commit_triple(&sim_result);

    // ── Commit ─────────────────────────────────────────────────────────────
    let commit_args = StellarClaimCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        balance_id: Some("ab".repeat(32)),
        source_account: Some(claimant_g),
        nonce: Some(nonce),
        expires_at_unix_ms: Some(expires_at_unix_ms),
        envelope_xdr: Some(envelope_xdr),
        approval_nonce: None,
        business_id: None,
    };
    let commit_result = server
        .call_stellar_claim_commit(commit_args)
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

/// `stellar_claim_commit` denies under a `minimum_reserve` rule when the
/// claimant account's real (mocked, low) on-chain balance breaches the
/// reserve floor — `policy.deny.minimum_reserve_breached`, not
/// `policy.criterion_evaluation_failed` (which would indicate a missing
/// `account_view`) and not any RPC-error envelope.
#[tokio::test]
#[serial]
async fn claim_commit_denies_under_unsatisfied_minimum_reserve_rule() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");

    let id = test_balance_id();
    let cb_key_xdr = claim_key_xdr(&id);
    let entry_xdr = claim_entry_xdr(
        &id,
        SOURCE_G,
        stellar_xdr::ClaimPredicate::Unconditional,
        CLAIM_AMOUNT_STROOPS,
    );
    let account_key_xdr = account_ledger_key_xdr(SOURCE_G);
    // 2 XLM: below the ~1.5 XLM base reserve plus the 5 XLM margin configured
    // below — the rule must deny, not fail closed on a missing view.
    let account_xdr = account_entry_xdr_with_seq(SOURCE_G, 20_000_000, 0, SOURCE_SEQ);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimSubmitSuccessRpcResponder {
            cb_key_xdr,
            entry_xdr,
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
            &["stellar_claim", "stellar_claim_commit"],
            5_0000000, // 5 XLM margin — the mocked 2 XLM balance cannot satisfy it.
        ),
    ));

    // Commit is reached directly with a hand-built authoritative envelope: the
    // gate denies before nonce parsing (see pay.rs's equivalent test), so an
    // arbitrary nonce is sufficient — nonce verification is never reached.
    let op = stellar_xdr::Operation {
        source_account: None,
        body: stellar_xdr::OperationBody::ClaimClaimableBalance(
            stellar_xdr::ClaimClaimableBalanceOp {
                balance_id: stellar_xdr::ClaimableBalanceId::ClaimableBalanceIdTypeV0(
                    stellar_xdr::Hash(id.hash()),
                ),
            },
        ),
    };
    let envelope_xdr = build_claim_envelope_b64(SOURCE_G, op);

    let commit_args = StellarClaimCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        balance_id: Some("ab".repeat(32)),
        source_account: Some(SOURCE_G.to_owned()),
        nonce: Some("dGVzdA".to_owned()),
        expires_at_unix_ms: Some(u64::MAX),
        envelope_xdr: Some(envelope_xdr),
        approval_nonce: None,
        business_id: None,
    };
    let commit_result = server
        .call_stellar_claim_commit(commit_args)
        .await
        .expect("unsatisfied minimum_reserve rule must return Ok(is_error) envelope");
    let (code, _message, _text) = crate::common::assert_business_envelope(&commit_result);
    assert_eq!(
        code, "policy.deny.minimum_reserve_breached",
        "commit under an unsatisfied minimum_reserve rule must deny with \
         minimum_reserve_breached, not fail closed on a missing account_view; got: {code}"
    );
}

// ── Envelope-shape regression guard: nonce.mint_failed ───────────────────────

/// `stellar_claim` returns the full documented business-error envelope
/// (`ok:false`, `error.code == "nonce.mint_failed"`, non-empty `request_id`,
/// `is_error == Some(true)`) when the nonce-key keyring entry is absent.
///
/// Forces the failure the cheapest honest way: a fresh mock keyring store
/// with NO key written at the profile's nonce coordinate — the claimable
/// balance fetch and source-account fetch succeed normally via
/// `ClaimRpcResponder`, so the only failure is `NonceMint::mint`'s keyring
/// load inside the handler's own simulate path.
#[tokio::test]
#[serial]
async fn simulate_nonce_mint_failed_envelope_shape() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    // Deliberately no `install_test_nonce_key()` call — the mock store stays
    // empty at the nonce coordinate.

    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: Some(claim_entry_xdr(
                &id,
                SOURCE_G,
                stellar_xdr::ClaimPredicate::Unconditional,
                CLAIM_AMOUNT_STROOPS,
            )),
            account_key_xdr: account_ledger_key_xdr(SOURCE_G),
            account_xdr: account_entry_xdr_with_seq(
                SOURCE_G,
                SOURCE_BALANCE_STROOPS,
                0,
                SOURCE_SEQ,
            ),
        })
        .mount(&mock_server)
        .await;

    let server =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");
    let result = server
        .call_stellar_claim(simulate_args())
        .await
        .expect("handler must return a business-error result, not a protocol error");

    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "nonce.mint_failed",
        "an absent nonce-key keyring entry must surface nonce.mint_failed"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Endpoint-identity probe at the commit boundary
// ─────────────────────────────────────────────────────────────────────────────

/// `stellar_claim_commit` refuses with `network.endpoint_network_mismatch`
/// when the endpoint serves a network other than the profile's, before any
/// other request, and the nonce it was handed survives that refusal.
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
    install_test_nonce_key();

    let seed = [0x56_u8; 32];
    let claimant_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let id = test_balance_id();
    let cb_key_xdr = claim_key_xdr(&id);
    let entry_xdr = claim_entry_xdr(
        &id,
        &claimant_g,
        stellar_xdr::ClaimPredicate::Unconditional,
        CLAIM_AMOUNT_STROOPS,
    );
    let account_key_xdr = account_ledger_key_xdr(&claimant_g);
    let account_xdr =
        account_entry_xdr_with_seq(&claimant_g, SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ);

    // The endpoint serves the profile's testnet for the simulate.
    let network = crate::common::EndpointNetwork::testnet();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimSubmitSuccessRpcResponder {
            cb_key_xdr,
            entry_xdr,
            account_key_xdr,
            account_xdr,
            network: network.clone(),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    // ── Simulate: mints a real nonce over a real envelope ──────────────────
    let sim_result = server
        .call_stellar_claim(StellarClaimArgs {
            classic_base: None,
            chain_id: "stellar:testnet".to_owned(),
            balance_id: "ab".repeat(32),
            source_account: Some(claimant_g.clone()),
            business_id: None,
        })
        .await
        .expect("simulate must not error");
    assert_ne!(sim_result.is_error, Some(true), "simulate must succeed");
    let (nonce, expires_at_unix_ms, envelope_xdr) = extract_commit_triple(&sim_result);

    let commit_args = StellarClaimCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        balance_id: Some("ab".repeat(32)),
        source_account: Some(claimant_g),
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
        .call_stellar_claim_commit(commit_args.clone())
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
        .call_stellar_claim_commit(commit_args)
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

/// The prepare and the commit send the profile's primary credential on
/// every request, and the claim submits; without the credential each tool
/// ends on the endpoint's 401 with the credential code.
#[tokio::test]
#[serial]
async fn prepare_and_commit_send_the_primary_credential() {
    use stellar_agent_core::profile::schema::ProviderRole;
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();
    let seed = [0x5d_u8; 32];
    let claimant_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);
    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    stellar_agent_test_support::rpc_credential::require_rpc_credential(&mock_server).await;
    Mock::given(method("POST"))
        .respond_with(ClaimSubmitSuccessRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: claim_entry_xdr(
                &id,
                &claimant_g,
                stellar_xdr::ClaimPredicate::Unconditional,
                CLAIM_AMOUNT_STROOPS,
            ),
            account_key_xdr: account_ledger_key_xdr(&claimant_g),
            account_xdr: account_entry_xdr_with_seq(
                &claimant_g,
                SOURCE_BALANCE_STROOPS,
                0,
                SOURCE_SEQ,
            ),
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;
    let mut profile = testnet_profile_with_rpc(&mock_server.uri());
    crate::common::bind_rpc_credential(&mut profile, ProviderRole::Primary, true);
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let simulate_args = StellarClaimArgs {
        classic_base: None,
        chain_id: "stellar:testnet".to_owned(),
        balance_id: "ab".repeat(32),
        source_account: Some(claimant_g.clone()),
        business_id: None,
    };
    let sim_result = server
        .call_stellar_claim(simulate_args.clone())
        .await
        .expect("simulate must not error");
    assert_ne!(
        sim_result.is_error,
        Some(true),
        "{}",
        call_result_text(&sim_result)
    );
    let (nonce, expires_at_unix_ms, envelope_xdr) = extract_commit_triple(&sim_result);
    let commit_args = StellarClaimCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        balance_id: Some("ab".repeat(32)),
        source_account: Some(claimant_g),
        nonce: Some(nonce),
        expires_at_unix_ms: Some(expires_at_unix_ms),
        envelope_xdr: Some(envelope_xdr),
        approval_nonce: None,
        business_id: None,
    };
    let committed = server
        .call_stellar_claim_commit(commit_args.clone())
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
            bare.call_stellar_claim(simulate_args).await,
            bare.call_stellar_claim_commit(commit_args).await,
        ],
    )
    .await;
}

/// A simulate whose endpoint serves another network is refused before the
/// claim-entry read and every later read, as an `is_error` envelope rather
/// than a protocol error.
#[tokio::test]
#[serial]
async fn simulate_refuses_an_endpoint_serving_another_network_before_any_read() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();
    let claimant_g = gstrkey_for_seed([0x5a_u8; 32]);
    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimSubmitSuccessRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: claim_entry_xdr(
                &id,
                &claimant_g,
                stellar_xdr::ClaimPredicate::Unconditional,
                CLAIM_AMOUNT_STROOPS,
            ),
            account_key_xdr: account_ledger_key_xdr(&claimant_g),
            account_xdr: account_entry_xdr_with_seq(
                &claimant_g,
                SOURCE_BALANCE_STROOPS,
                0,
                SOURCE_SEQ,
            ),
            network: crate::common::EndpointNetwork::reporting(crate::common::FUTURENET_PASSPHRASE),
        })
        .mount(&mock_server)
        .await;
    let server =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");

    let (result, built) =
        crate::common::clients_built_by(server.call_stellar_claim(StellarClaimArgs {
            classic_base: None,
            chain_id: "stellar:testnet".to_owned(),
            balance_id: "ab".repeat(32),
            source_account: Some(claimant_g),
            business_id: None,
        }))
        .await;
    let result = result.expect("the refusal is a tool result, not a protocol error");
    let (code, _message, text) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "network.endpoint_network_mismatch", "{text}");
    assert_eq!(
        crate::common::received_methods(&mock_server).await,
        ["getNetwork"],
        "the endpoint check precedes every read"
    );
    assert_eq!(built, 1, "one client for the simulate");
}

/// Mounts the round-trip responder for a claim by the signer of `seed`.
async fn claim_endpoint(seed: [u8; 32], balance: i64) -> (MockServer, String) {
    let claimant_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);
    let id = test_balance_id();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ClaimSubmitSuccessRpcResponder {
            cb_key_xdr: claim_key_xdr(&id),
            entry_xdr: claim_entry_xdr(
                &id,
                &claimant_g,
                stellar_xdr::ClaimPredicate::Unconditional,
                CLAIM_AMOUNT_STROOPS,
            ),
            account_key_xdr: account_ledger_key_xdr(&claimant_g),
            account_xdr: account_entry_xdr_with_seq(&claimant_g, balance, 0, SOURCE_SEQ),
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&server)
        .await;
    (server, claimant_g)
}

/// Claim preparation names the default source at the cap and returns
/// typed balance refusals for an unreadable balance or an unaffordable fee.
#[tokio::test]
#[serial]
async fn claim_prepare_fee_above_cap_refuses() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();
    for (balance, fee, cap, expected_code, expected) in [
        (
            -1,
            None,
            None,
            "validation.amount_out_of_range",
            "negative amount",
        ),
        (
            SOURCE_BALANCE_STROOPS,
            Some(500),
            Some(400),
            "fees.percentile_exceeds_cap",
            "classic_fee_per_op_stroops must not exceed classic_max_fee_per_op_stroops; lower \
             classic_fee_per_op_stroops or raise classic_max_fee_per_op_stroops.",
        ),
        (
            SOURCE_BALANCE_STROOPS,
            None,
            Some(99),
            "fees.percentile_exceeds_cap",
            "the default per-operation fee 100 stroops exceeds",
        ),
        (
            SOURCE_BALANCE_STROOPS,
            Some(u32::MAX),
            None,
            "ledger.insufficient_balance",
            "insufficient balance of XLM: have 99, need 429.4967295",
        ),
    ] {
        let (rpc, claimant_g) = claim_endpoint([0x48; 32], balance).await;
        let mut profile = testnet_profile_with_rpc(&rpc.uri());
        profile.classic_fee_per_op_stroops = fee;
        profile.classic_max_fee_per_op_stroops = cap;
        let server = WalletServer::new(profile).expect("WalletServer::new");

        let result = server
            .call_stellar_claim(StellarClaimArgs {
                classic_base: None,
                chain_id: "stellar:testnet".to_owned(),
                balance_id: "ab".repeat(32),
                source_account: Some(claimant_g),
                business_id: None,
            })
            .await
            .unwrap();

        let (code, message, _) = crate::common::assert_business_envelope(&result);
        assert_eq!(code, expected_code);
        assert!(message.contains(expected), "{message}");
    }
}

/// The commit refuses an envelope whose fee exceeds the cap, before it signs
/// or sends.
#[tokio::test]
#[serial]
async fn claim_commit_fee_above_cap_refuses() {
    let _data_root = crate::common::isolated_data_root();
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let reads = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&reads);
    keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
        "svc",
        "acct",
        Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }),
    )])
    .expect("mock keyring store init");
    install_test_nonce_key();
    let (rpc, claimant_g) = claim_endpoint([0x49; 32], SOURCE_BALANCE_STROOPS).await;
    let profile = testnet_profile_with_rpc(&rpc.uri());
    let server = WalletServer::new(profile.clone()).expect("WalletServer::new");
    let simulated = server
        .call_stellar_claim(StellarClaimArgs {
            classic_base: None,
            chain_id: "stellar:testnet".to_owned(),
            balance_id: "ab".repeat(32),
            source_account: Some(claimant_g.clone()),
            business_id: None,
        })
        .await
        .unwrap();
    assert_ne!(
        simulated.is_error,
        Some(true),
        "{}",
        call_result_text(&simulated)
    );
    let (nonce, expires_at_unix_ms, envelope_xdr) = extract_commit_triple(&simulated);
    let mut capped = profile;
    capped.classic_max_fee_per_op_stroops = Some(50);
    let capped_server = WalletServer::new(capped).expect("WalletServer::new");

    reads.store(0, Ordering::SeqCst);
    let result = capped_server
        .call_stellar_claim_commit(StellarClaimCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            balance_id: Some("ab".repeat(32)),
            source_account: Some(claimant_g),
            nonce: Some(nonce),
            expires_at_unix_ms: Some(expires_at_unix_ms),
            envelope_xdr: Some(envelope_xdr),
            approval_nonce: None,
            business_id: None,
        })
        .await
        .unwrap();

    assert_eq!(
        reads.load(Ordering::SeqCst),
        0,
        "refusal must precede signer access"
    );
    let (code, message, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "fees.percentile_exceeds_cap");
    assert_eq!(
        message,
        "the envelope's per-operation fee 100 stroops exceeds the profile cap of 50 stroops; \
         prepare the transaction again with a fee within the cap"
    );
    assert!(
        !crate::common::received_methods(&rpc)
            .await
            .iter()
            .any(|m| m == "sendTransaction")
    );
}

/// The scenario a [`witness_claim_case`] run exercises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimCase {
    /// The oracle agrees.
    Pass,
    /// The oracle reports another source sequence.
    Source,
    /// The oracle reports another claimable-balance amount.
    Record,
    /// The oracle reports another network.
    Identity,
    /// The oracle URL cannot build a client.
    Construction,
    /// The profile names no oracle.
    NoOracle,
    /// The envelope fee exceeds the profile cap.
    Cap,
    /// The oracle agrees, but answers only after the nonce has expired.
    Expiring,
    /// The oracle disagrees first; the same nonce is committed again once it
    /// agrees, and then replayed.
    NonceRetry,
    /// The issued balance's trustline loses authorization after preparation.
    FrozenTrustline,
    MissingTrustline,
    FullTrustline,
    ValidTrustline,
    DivergingTrustline,
    /// The source issues the balance's asset, so it holds no trustline.
    Issuer,
    WrongIdPrepare,
    WrongIdCommit,
}

/// How long the [`ClaimCase::Expiring`] nonce stays valid after the test
/// mints it.
const EXPIRING_NONCE_LEAD_MS: u64 = 3_000;

/// How long the [`ClaimCase::Expiring`] oracle holds each answer: the
/// witness's identity check and its entry read together outlast the nonce.
const EXPIRING_ORACLE_DELAY: std::time::Duration = std::time::Duration::from_secs(3);

/// Accepts every tool name, so the test can mint a commit nonce itself.
struct AnyClaimTool;

impl stellar_agent_nonce::ToolCatalogue for AnyClaimTool {
    fn is_registered(&self, _: &str) -> bool {
        true
    }
}

async fn witness_claim_case(case: ClaimCase, expected: &str) {
    use crate::common::{TimeoutRpc, audit_rows, received_methods, rows_of_kind};
    let _root = crate::common::isolated_data_root();
    let account = crate::common::own_signer_account("witness-claim");
    let reads = Arc::new(AtomicUsize::new(0));
    let count = reads.clone();
    keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
        "svc",
        &account,
        Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }),
    )])
    .unwrap();
    install_test_nonce_key();
    let source = gstrkey_for_seed([0x74; 32]);
    keyring_core::Entry::new("svc", &account)
        .unwrap()
        .set_password(&sstrkey_for_seed([0x74; 32]))
        .unwrap();
    crate::common::store_signer_identity("svc", &account, [0x74; 32]);
    let issuer = if case == ClaimCase::Issuer {
        source.as_str()
    } else {
        OTHER_G
    };
    let line_key =
        stellar_agent_test_support::xdr_fixtures::trustline_ledger_key_xdr(&source, "USD", issuer);
    let id = test_balance_id();
    let mut entries = vec![
        (
            account_ledger_key_xdr(&source),
            account_entry_xdr_with_seq(&source, SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ),
        ),
        (
            claim_key_xdr(&id),
            claim_entry_xdr(
                &id,
                &source,
                stellar_xdr::ClaimPredicate::Unconditional,
                CLAIM_AMOUNT_STROOPS,
            ),
        ),
    ];
    if matches!(
        case,
        ClaimCase::FrozenTrustline
            | ClaimCase::MissingTrustline
            | ClaimCase::FullTrustline
            | ClaimCase::ValidTrustline
            | ClaimCase::DivergingTrustline
            | ClaimCase::Issuer
    ) {
        use stellar_agent_test_support::xdr_fixtures::trustline_entry_xdr;
        use stellar_xdr::{
            Asset, LedgerEntryData, Limits, ReadXdr as _, TrustLineAsset, WriteXdr as _,
        };
        let mut line = LedgerEntryData::from_xdr_base64(
            trustline_entry_xdr(&source, "USD", issuer, 0),
            Limits::none(),
        )
        .unwrap();
        let LedgerEntryData::Trustline(trustline) = &mut line else {
            unreachable!()
        };
        trustline.flags = 1;
        let TrustLineAsset::CreditAlphanum4(asset) = &trustline.asset else {
            unreachable!()
        };
        let mut balance = LedgerEntryData::from_xdr_base64(&entries[1].1, Limits::none()).unwrap();
        let LedgerEntryData::ClaimableBalance(entry) = &mut balance else {
            unreachable!()
        };
        entry.asset = Asset::CreditAlphanum4(asset.clone());
        entries[1].1 = balance.to_xdr_base64(Limits::none()).unwrap();
        if case != ClaimCase::Issuer {
            entries.push((
                line_key.clone(),
                line.to_xdr_base64(Limits::none()).unwrap(),
            ));
        }
    }
    let primary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(TimeoutRpc::new(entries.clone()).confirming_in(1005))
        .mount(&primary)
        .await;
    let mut oracle_entries = entries.clone();
    if matches!(case, ClaimCase::Source | ClaimCase::NonceRetry) {
        oracle_entries[0].1 =
            account_entry_xdr_with_seq(&source, SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ + 1);
    }
    if case == ClaimCase::Record {
        oracle_entries[1].1 = claim_entry_xdr(
            &id,
            &source,
            stellar_xdr::ClaimPredicate::Unconditional,
            CLAIM_AMOUNT_STROOPS + 1,
        );
    }
    let oracle = MockServer::start().await;
    let identity = if case == ClaimCase::Identity {
        crate::common::EndpointNetwork::reporting("synthetic-wrong-network")
    } else {
        crate::common::EndpointNetwork::testnet()
    };
    let oracle_rpc = TimeoutRpc::new(oracle_entries).with_network(identity);
    let oracle_rpc = if case == ClaimCase::Expiring {
        oracle_rpc.with_delay(EXPIRING_ORACLE_DELAY)
    } else {
        oracle_rpc
    };
    Mock::given(method("POST"))
        .respond_with(oracle_rpc)
        .mount(&oracle)
        .await;
    let mut profile = crate::common::testnet_profile_for_account(&primary.uri(), &account);
    profile.oracle_provider_url = match case {
        ClaimCase::NoOracle => None,
        ClaimCase::Construction => Some(url::Url::parse("ftp://oracle.test").unwrap()),
        _ => Some(url::Url::parse(&oracle.uri()).unwrap()),
    };
    if case == ClaimCase::WrongIdPrepare {
        let mut wrong = entries.clone();
        wrong[1].1 = claim_entry_xdr(
            &stellar_agent_claimable::id::BalanceId::parse(&"cd".repeat(32)).unwrap(),
            &source,
            stellar_xdr::ClaimPredicate::Unconditional,
            CLAIM_AMOUNT_STROOPS,
        );
        primary.reset().await;
        Mock::given(method("POST"))
            .respond_with(TimeoutRpc::new(wrong))
            .mount(&primary)
            .await;
    }
    let server = WalletServer::new(profile.clone()).unwrap();
    let prepared = server
        .call_stellar_claim(StellarClaimArgs {
            classic_base: None,
            chain_id: "stellar:testnet".to_owned(),
            balance_id: "ab".repeat(32),
            source_account: Some(source.clone()),
            business_id: None,
        })
        .await
        .unwrap();
    if case == ClaimCase::WrongIdPrepare {
        assert_eq!(
            call_result_json(&prepared)["error"]["code"],
            "protocol.xdr_codec_failed"
        );
        assert!(
            call_result_json(&prepared)["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("claim.wallet_error: ")
        );
        assert!(call_result_json(&prepared)["data"]["approval"].is_null());
        assert!(received_methods(&oracle).await.is_empty());
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert!(
            !received_methods(&primary)
                .await
                .iter()
                .any(|m| m == "sendTransaction")
        );
        return;
    }
    assert_ne!(
        prepared.is_error,
        Some(true),
        "{}",
        call_result_text(&prepared)
    );
    assert!(received_methods(&oracle).await.is_empty());
    let (nonce, expires_at_unix_ms, envelope_xdr) = extract_commit_triple(&prepared);
    let prepared_entries = entries.clone();
    if case == ClaimCase::WrongIdCommit {
        entries[1].1 = claim_entry_xdr(
            &stellar_agent_claimable::id::BalanceId::parse(&"cd".repeat(32)).unwrap(),
            &source,
            stellar_xdr::ClaimPredicate::Unconditional,
            CLAIM_AMOUNT_STROOPS,
        );
        primary.reset().await;
        Mock::given(method("POST"))
            .respond_with(TimeoutRpc::new(entries.clone()))
            .mount(&primary)
            .await;
    }
    if matches!(
        case,
        ClaimCase::FrozenTrustline
            | ClaimCase::MissingTrustline
            | ClaimCase::FullTrustline
            | ClaimCase::DivergingTrustline
    ) {
        use stellar_xdr::{LedgerEntryData, Limits, ReadXdr as _, WriteXdr as _};
        let mut line = LedgerEntryData::from_xdr_base64(&entries[2].1, Limits::none()).unwrap();
        let LedgerEntryData::Trustline(trustline) = &mut line else {
            unreachable!()
        };
        match case {
            ClaimCase::FrozenTrustline => trustline.flags = 0,
            ClaimCase::FullTrustline => {
                trustline.balance = trustline.limit - CLAIM_AMOUNT_STROOPS;
                trustline.ext =
                    stellar_agent_test_support::xdr_fixtures::trustline_liabilities(1, 0);
            }
            ClaimCase::DivergingTrustline => trustline.balance = 1,
            _ => {}
        }
        entries[2].1 = line.to_xdr_base64(Limits::none()).unwrap();
        if case == ClaimCase::MissingTrustline {
            entries.pop();
        }
        for endpoint in [&primary, &oracle] {
            endpoint.reset().await;
            let served = if case == ClaimCase::DivergingTrustline && endpoint.uri() == oracle.uri()
            {
                prepared_entries.clone()
            } else {
                entries.clone()
            };
            Mock::given(method("POST"))
                .respond_with(TimeoutRpc::new(served).confirming_in(1005))
                .mount(endpoint)
                .await;
        }
    }
    let (nonce, expires_at_unix_ms) = if case == ClaimCase::Expiring {
        // A nonce over the same envelope that expires shortly after the commit
        // starts and before the delayed oracle has answered.
        let expiry = stellar_agent_core::timefmt::now_unix_ms().unwrap() + EXPIRING_NONCE_LEAD_MS;
        let minted = stellar_agent_nonce::NonceMint::from_profile(&profile, "witness-claim")
            .unwrap()
            .mint(
                &AnyClaimTool,
                envelope_xdr.as_bytes(),
                expiry - stellar_agent_nonce::NonceMint::MIN_TTL_MS,
                expiry,
                "stellar_claim_commit",
                "stellar:testnet",
            )
            .unwrap();
        (minted.to_base64(), expiry)
    } else {
        (nonce, expires_at_unix_ms)
    };
    let commit = StellarClaimCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        balance_id: Some("ab".repeat(32)),
        source_account: Some(source.clone()),
        nonce: Some(nonce),
        expires_at_unix_ms: Some(expires_at_unix_ms),
        envelope_xdr: Some(envelope_xdr),
        approval_nonce: None,
        business_id: None,
    };
    let server = if case == ClaimCase::Cap {
        profile.classic_max_fee_per_op_stroops = Some(50);
        WalletServer::new(profile.clone()).unwrap()
    } else {
        server
    };
    reads.store(0, Ordering::SeqCst);
    let signs = stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
    let result = server
        .call_stellar_claim_commit(commit.clone())
        .await
        .unwrap();
    let body = call_result_json(&result);
    if expected.contains('.') {
        let (code, text, _) = crate::common::assert_business_envelope(&result);
        assert_eq!(code, expected, "{body}");
        assert_eq!(
            reads.load(Ordering::SeqCst),
            usize::from(case == ClaimCase::Expiring)
        );
        assert_eq!(
            stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(),
            signs
        );
        assert!(
            !received_methods(&primary)
                .await
                .iter()
                .any(|m| m == "sendTransaction")
        );
        assert!(!text.contains("synthetic-wrong-network"));
        if case == ClaimCase::WrongIdCommit {
            assert!(text.starts_with("claim.wallet_error: "), "{text}");
        }
        if case == ClaimCase::Cap {
            assert!(received_methods(&oracle).await.is_empty());
        }
        if case == ClaimCase::Expiring {
            assert!(
                stellar_agent_core::timefmt::now_unix_ms().unwrap() > expires_at_unix_ms,
                "the nonce expired before the commit returned"
            );
            assert!(
                received_methods(&oracle)
                    .await
                    .iter()
                    .any(|m| m == "getLedgerEntries"),
                "the witness read ran before the nonce check"
            );
        }
        if matches!(
            case,
            ClaimCase::NonceRetry
                | ClaimCase::FrozenTrustline
                | ClaimCase::MissingTrustline
                | ClaimCase::FullTrustline
                | ClaimCase::DivergingTrustline
        ) {
            primary.reset().await;
            Mock::given(method("POST"))
                .respond_with(TimeoutRpc::new(prepared_entries.clone()).confirming_in(1005))
                .mount(&primary)
                .await;
            oracle.reset().await;
            Mock::given(method("POST"))
                .respond_with(TimeoutRpc::new(prepared_entries))
                .mount(&oracle)
                .await;
            let retried = server
                .call_stellar_claim_commit(commit.clone())
                .await
                .unwrap();
            assert_ne!(
                retried.is_error,
                Some(true),
                "{}",
                call_result_text(&retried)
            );
            assert_eq!(
                call_result_json(&retried)["data"]["cross_check"]["status"],
                "passed"
            );
            // The retried commit reads the signer entry twice: once when the
            // signer loads and once when it signs.
            assert_eq!(reads.load(Ordering::SeqCst), 2);
            let replay = server.call_stellar_claim_commit(commit).await.unwrap();
            let (code, _, _) = crate::common::assert_business_envelope(&replay);
            assert_eq!(code, "nonce.replayed");
            assert_eq!(
                reads.load(Ordering::SeqCst),
                3,
                "a replay loads the signer once and never signs"
            );
        }
        return;
    }
    assert_ne!(result.is_error, Some(true), "{body}");
    assert_eq!(body["data"]["cross_check"]["status"], expected);
    let rows = audit_rows(&profile);
    let pending = rows_of_kind(&rows, "value_action_pending");
    let submitted = rows_of_kind(&rows, "value_action_submitted");
    assert_eq!(pending.len(), 1);
    assert!(submitted.is_empty());
    if expected == "passed" {
        for endpoint in [&primary, &oracle] {
            let asked = endpoint
                .received_requests()
                .await
                .unwrap()
                .iter()
                .any(|request| String::from_utf8_lossy(&request.body).contains(&line_key));
            assert_eq!(asked, case == ClaimCase::ValidTrustline, "{case:?}");
        }
        assert_eq!(pending[0]["witness"]["provider"], oracle.uri());
        assert_eq!(pending[0]["witness"]["ledger"], 1001);
        assert_eq!(
            pending[0]["witness"]["inputs_digest"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
    } else {
        assert!(received_methods(&oracle).await.is_empty());
    }
}

#[tokio::test]
#[serial]
async fn claim_witness_result_and_rows() {
    witness_claim_case(ClaimCase::Pass, "passed").await;
}

#[tokio::test]
#[serial]
async fn claim_source_divergence_precedes_signer() {
    witness_claim_case(ClaimCase::Source, "simulation.divergence").await;
}

#[tokio::test]
#[serial]
async fn claim_record_divergence_precedes_signer() {
    witness_claim_case(ClaimCase::Record, "simulation.divergence").await;
}

#[tokio::test]
#[serial]
async fn claim_oracle_identity_refuses() {
    witness_claim_case(ClaimCase::Identity, "network.witness_unavailable").await;
}

#[tokio::test]
#[serial]
async fn claim_oracle_construction_refuses() {
    witness_claim_case(ClaimCase::Construction, "network.witness_unavailable").await;
}

#[tokio::test]
#[serial]
async fn claim_no_oracle_skips() {
    witness_claim_case(ClaimCase::NoOracle, "skipped").await;
}

#[tokio::test]
#[serial]
async fn claim_cap_precedes_oracle() {
    witness_claim_case(ClaimCase::Cap, "fees.percentile_exceeds_cap").await;
}

#[tokio::test]
#[serial]
async fn claim_nonce_expiring_during_witness_refuses() {
    witness_claim_case(ClaimCase::Expiring, "nonce.expired").await;
}

#[tokio::test]
#[serial]
async fn claim_witness_refusal_keeps_nonce_usable() {
    witness_claim_case(ClaimCase::NonceRetry, "simulation.divergence").await;
}

#[tokio::test]
#[serial]
async fn legacy_claim_commit_rechecks_trustline_before_signing() {
    witness_claim_case(ClaimCase::FrozenTrustline, "claim.trustline_not_authorized").await;
    witness_claim_case(ClaimCase::MissingTrustline, "claim.trustline_missing").await;
    witness_claim_case(ClaimCase::FullTrustline, "claim.trustline_limit").await;
    witness_claim_case(ClaimCase::ValidTrustline, "passed").await;
    witness_claim_case(ClaimCase::Pass, "passed").await;
}

/// The network needs no trustline for an issuer that receives its own asset,
/// so neither endpoint is asked for one.
#[tokio::test]
#[serial]
async fn an_issuer_claims_its_own_asset_without_a_trustline() {
    witness_claim_case(ClaimCase::Issuer, "passed").await;
}

#[tokio::test]
#[serial]
async fn issued_claim_witness_checks_the_trustline() {
    witness_claim_case(ClaimCase::DivergingTrustline, "simulation.divergence").await;
}

#[tokio::test]
#[serial]
async fn legacy_claim_wrong_balance_refuses_before_approval() {
    witness_claim_case(ClaimCase::WrongIdPrepare, "protocol.xdr_codec_failed").await;
    witness_claim_case(ClaimCase::WrongIdCommit, "protocol.xdr_codec_failed").await;
}
