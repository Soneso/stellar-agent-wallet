//! Full round-trip integration test for `stellar_trustline` and
//! `stellar_trustline_commit`.
//!
//! `stellar_trustline` has no offline simulate/commit integration coverage
//! elsewhere in this crate. This file establishes
//! the success-path precedent already present for `stellar_pay` /
//! `stellar_create_account`: a wiremock RPC server provides deterministic
//! responses for the wallet source account, the pinned USDC issuer account
//! (for the clawback-gate flag fetch), and the classic-transaction submit
//! path, without a live Stellar network connection.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps acceptable in integration tests"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serial_test::serial;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::server::{StellarTrustlineArgs, StellarTrustlineCommitArgs, WalletServer};
use stellar_agent_test_support::keyring_mock;
use stellar_agent_test_support::xdr_fixtures::{
    account_entry_xdr_with_balance, account_ledger_key_xdr,
};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// Pinned testnet USDC issuer (matches
/// `stellar_agent_stablecoin::resolve`'s testnet pin table).
const USDC_TESTNET_ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

/// Testnet profile with `engine = Noop` and the given RPC URL for test isolation.
///
/// Explicitly sets `Noop` so `WalletServer::new` succeeds without a signed
/// policy file on disk: `PolicyEngineKind::default()` is `V1`, which requires
/// a signed policy file and a keyring owner-key entry.
///
/// Seeds the audit chain-root key via [`common::install_test_audit_key`]: the
/// audit pre-flight runs BEFORE nonce-commit consumption on
/// `stellar_trustline_commit`, so any test reaching a commit-phase gate needs
/// this seeded to reach the gate under test rather than refusing
/// `audit.chain_key_unavailable` first.
fn testnet_profile_with_rpc(rpc_url: &str) -> Profile {
    let mut p = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    p.rpc_url = rpc_url.to_owned();
    crate::common::install_test_audit_key(&mut p);
    p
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
/// Serves the funded wallet-source account, the pinned USDC issuer account
/// (flags = 0: no clawback, no auth-required — the clawback gate proceeds
/// unconditionally), the endpoint's network identity, and the
/// classic-transaction submit path. The SAME source-account response is served
/// on the simulate fetch, the commit re-fetch, and the submit-path signer
/// fetch, so the rebuilt envelope is byte-identical to the presented one (the
/// divergence check passes) and the source account reports the signing key as
/// its own master key.
struct TrustlineSubmitSuccessRpcResponder {
    source_key_xdr: String,
    source_xdr: String,
    issuer_key_xdr: String,
    issuer_xdr: String,
    network: crate::common::EndpointNetwork,
}

#[async_trait::async_trait]
impl Respond for TrustlineSubmitSuccessRpcResponder {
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
                if body.contains(&self.source_key_xdr) {
                    serde_json::json!({
                        "entries": [
                            {
                                "key": self.source_key_xdr,
                                "xdr": self.source_xdr,
                                "lastModifiedLedgerSeq": 1000
                            }
                        ],
                        "latestLedger": 1001
                    })
                } else if body.contains(&self.issuer_key_xdr) {
                    serde_json::json!({
                        "entries": [
                            {
                                "key": self.issuer_key_xdr,
                                "xdr": self.issuer_xdr,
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

/// End-to-end success path: `stellar_trustline` (simulate) with an explicit
/// `limit_stroops` — the decimal-string field this migration changed from
/// `i64` — mints a nonce; `stellar_trustline_commit` reuses the exact
/// `(nonce, expires_at_unix_ms, envelope_xdr)` triple, re-derives the same
/// decimal-string `limit_stroops` from the HMAC-bound envelope, signs via a
/// keyring-backed signer, and submits. Asserts the committed values, not just
/// that each phase in isolation accepts the new wire shape.
#[tokio::test]
#[serial]
async fn trustline_commit_full_round_trip_succeeds_with_string_encoded_limit() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(210);

    // Fresh signer keypair; populates the mock keyring's default signer entry
    // ("svc", "acct" — matching `testnet_profile_with_rpc`'s
    // `Profile::builder_testnet("svc", "acct", ...)`) with its S-strkey.
    let seed = [0x44_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let source_key_xdr = account_ledger_key_xdr(&source_g);
    // 10_000_000 XLM: comfortably covers the base reserve and fee.
    let source_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);
    let issuer_key_xdr = account_ledger_key_xdr(USDC_TESTNET_ISSUER);
    // Issuer account with flags = 0 (no clawback, no auth-required): the
    // clawback gate proceeds unconditionally.
    let issuer_xdr = account_entry_xdr_with_balance(USDC_TESTNET_ISSUER, 100_000_000_000_000);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(TrustlineSubmitSuccessRpcResponder {
            source_key_xdr,
            source_xdr,
            issuer_key_xdr,
            issuer_xdr,
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    // ── Simulate ───────────────────────────────────────────────────────────
    let simulate_args = StellarTrustlineArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: source_g.clone(),
        asset: "USDC".to_owned(),
        limit_stroops: Some("1000000000".to_owned()), // 100 USDC at 7 decimals
        classic_base: None,
        business_id: None,
    };
    let (sim_result, simulate_clients) =
        crate::common::clients_built_by(server.call_stellar_trustline(simulate_args.clone())).await;
    let sim_result = sim_result.expect("simulate must not error");
    assert_ne!(sim_result.is_error, Some(true), "simulate must succeed");
    let simulate_methods = crate::common::received_methods(&mock_server).await;
    let sim_json = call_result_json(&sim_result);
    let sim_data = sim_json.get("data").expect("simulate success carries data");

    assert_eq!(
        sim_data.pointer("/simulation/operation/limit_stroops"),
        Some(&serde_json::json!("1000000000")),
        "simulate must report limit_stroops as a decimal string: {sim_data}"
    );
    assert_eq!(
        sim_data.pointer("/preview/limit_stroops"),
        Some(&serde_json::json!("1000000000")),
        "preview must report limit_stroops as a decimal string: {sim_data}"
    );
    crate::common::assert_operational_reported(sim_data);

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
    let commit_args = StellarTrustlineCommitArgs {
        chain_id: simulate_args.chain_id.clone(),
        from: simulate_args.from.clone(),
        nonce: Some(nonce),
        expires_at_unix_ms: Some(expires_at_unix_ms),
        envelope_xdr: Some(envelope_xdr),
        approval_nonce: None,
        business_id: None,
    };
    let (commit_result, commit_clients) =
        crate::common::clients_built_by(server.call_stellar_trustline_commit(commit_args)).await;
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
    let accounts: Vec<_> = mock_server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
        .filter(|r| r["method"] == "getLedgerEntries")
        .map(|r| r["params"]["keys"][0].clone())
        .collect();
    let issuer = account_ledger_key_xdr(USDC_TESTNET_ISSUER);
    let holder = account_ledger_key_xdr(&source_g);
    let trustline = stellar_agent_test_support::xdr_fixtures::trustline_ledger_key_xdr(
        &source_g,
        "USDC",
        USDC_TESTNET_ISSUER,
    );
    assert_eq!(
        accounts,
        [
            issuer.clone(),
            holder.clone(),
            holder.clone(),
            issuer,
            trustline,
            holder
        ]
    );
    assert_eq!(simulate_clients, 1, "the simulate reads through one client");
    assert_eq!(
        commit_clients, 1,
        "the commit reads and sends through one client"
    );
}

/// WYSIWYS: the `limit_stroops` echoed in the `simulation`/`approval.summary`
/// blocks must be the PARSED value re-stringified in canonical form, not the
/// raw caller string verbatim. A caller passing a non-canonical decimal
/// string (leading zeros, an explicit `+` sign) must see the canonical form
/// echoed back — the same value the envelope actually signs — not the raw
/// string it supplied.
#[tokio::test]
#[serial]
async fn trustline_simulate_echoes_canonical_limit_stroops_not_raw_caller_string() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(211);

    let seed = [0x46_u8; 32];
    let source_g = gstrkey_for_seed(seed);

    let source_key_xdr = account_ledger_key_xdr(&source_g);
    let source_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);
    let issuer_key_xdr = account_ledger_key_xdr(USDC_TESTNET_ISSUER);
    let issuer_xdr = account_entry_xdr_with_balance(USDC_TESTNET_ISSUER, 100_000_000_000_000);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(TrustlineSubmitSuccessRpcResponder {
            source_key_xdr,
            source_xdr,
            issuer_key_xdr,
            issuer_xdr,
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    // Non-canonical raw input: leading zeros + an explicit "+" sign. Parses
    // to the same i64 as "1000000000" but is NOT byte-identical to it.
    let simulate_args = StellarTrustlineArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: source_g,
        asset: "USDC".to_owned(),
        limit_stroops: Some("+0001000000000".to_owned()),
        classic_base: None,
        business_id: None,
    };
    let sim_result = server
        .call_stellar_trustline(simulate_args)
        .await
        .expect("simulate must not error");
    assert_ne!(sim_result.is_error, Some(true), "simulate must succeed");
    let sim_json = call_result_json(&sim_result);
    let sim_data = sim_json.get("data").expect("simulate success carries data");

    assert_eq!(
        sim_data.pointer("/simulation/operation/limit_stroops"),
        Some(&serde_json::json!("1000000000")),
        "the echoed limit_stroops must be the canonical parsed form, not the raw \
         caller string '+0001000000000': {sim_data}"
    );
    assert_eq!(
        sim_data.pointer("/preview/limit_stroops"),
        Some(&serde_json::json!("1000000000")),
        "the preview's limit_stroops must also be canonical: {sim_data}"
    );
}

// ── Envelope-shape regression guard: nonce.mint_failed ───────────────────────

/// `stellar_trustline` returns the full documented business-error envelope
/// (`ok:false`, `error.code == "nonce.mint_failed"`, non-empty `request_id`,
/// `is_error == Some(true)`) when the nonce-key keyring entry is absent.
///
/// Forces the failure the cheapest honest way: a fresh mock keyring store
/// with NO key written at the profile's nonce coordinate — the source and
/// issuer account fetches (feeding the policy gate's `account_view`
/// wiring, and the clawback gate) succeed normally via
/// `TrustlineSubmitSuccessRpcResponder`, so the only failure is
/// `NonceMint::mint`'s keyring load inside the handler's own simulate path.
#[tokio::test]
#[serial]
async fn simulate_nonce_mint_failed_envelope_shape() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    // Deliberately no `install_test_nonce_key(...)` call — the mock store
    // stays empty at the nonce coordinate.

    let seed = [0x45_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let source_key_xdr = account_ledger_key_xdr(&source_g);
    let source_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);
    let issuer_key_xdr = account_ledger_key_xdr(USDC_TESTNET_ISSUER);
    let issuer_xdr = account_entry_xdr_with_balance(USDC_TESTNET_ISSUER, 100_000_000_000_000);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(TrustlineSubmitSuccessRpcResponder {
            source_key_xdr,
            source_xdr,
            issuer_key_xdr,
            issuer_xdr,
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let simulate_args = StellarTrustlineArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: source_g,
        asset: "USDC".to_owned(),
        limit_stroops: Some("1000000000".to_owned()),
        classic_base: None,
        business_id: None,
    };
    let result = server
        .call_stellar_trustline(simulate_args)
        .await
        .expect("handler must return a business-error result, not a protocol error");

    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "nonce.mint_failed",
        "an absent nonce-key keyring entry must surface nonce.mint_failed"
    );
}

// ── Regression guard: `from` G-strkey validation runs before any RPC call ────

/// `stellar_trustline_commit` rejects a malformed `from` via the dedicated
/// `invalid_params` protocol error, WITHOUT attempting the source-account
/// fetch first.
///
/// `fetch_account` itself parses its account argument through the same
/// strkey check, so if the validation ran after the fetch, a malformed
/// `from` would instead surface as a redacted RPC-error business envelope
/// (`Ok(is_error: true)`) rather than this dedicated `Err`.
///
/// Builds a genuine, well-formed `envelope_xdr` via a real simulate call
/// (`decode_authoritative_args` must succeed for the flow to reach the `from`
/// check at all — it runs before the check), then commits with a MISMATCHED,
/// malformed `from` against a SEPARATE `WalletServer` pointed at an
/// unroutable RPC URL. `decode_authoritative_args` reads only `envelope_xdr`,
/// never `args.from`, so the mismatch does not block reaching the check.
/// Because that server's RPC URL is unroutable, an attempted source/issuer
/// account fetch would fail loudly (or hang) rather than silently succeed,
/// making "no RPC call happened before the check" load-bearing.
#[tokio::test]
#[serial]
async fn commit_rejects_invalid_from_strkey_before_any_rpc_call() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(212);

    let seed = [0x47_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let source_key_xdr = account_ledger_key_xdr(&source_g);
    let source_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);
    let issuer_key_xdr = account_ledger_key_xdr(USDC_TESTNET_ISSUER);
    let issuer_xdr = account_entry_xdr_with_balance(USDC_TESTNET_ISSUER, 100_000_000_000_000);

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(TrustlineSubmitSuccessRpcResponder {
            source_key_xdr,
            source_xdr,
            issuer_key_xdr,
            issuer_xdr,
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;

    let simulate_profile = testnet_profile_with_rpc(&mock_server.uri());
    let simulate_server = WalletServer::new(simulate_profile).expect("WalletServer::new");

    let sim_result = simulate_server
        .call_stellar_trustline(StellarTrustlineArgs {
            chain_id: "stellar:testnet".to_owned(),
            from: source_g,
            asset: "USDC".to_owned(),
            limit_stroops: Some("1000000000".to_owned()),
            classic_base: None,
            business_id: None,
        })
        .await
        .expect("simulate must not error");
    let sim_json = call_result_json(&sim_result);
    let sim_data = sim_json.get("data").expect("simulate success carries data");
    let envelope_xdr = sim_data
        .get("envelope_xdr")
        .and_then(serde_json::Value::as_str)
        .expect("simulate must surface envelope_xdr")
        .to_owned();
    let nonce = sim_data
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .expect("nonce present")
        .to_owned();
    let expires_at_unix_ms = sim_data
        .get("expires_at_unix_ms")
        .and_then(serde_json::Value::as_u64)
        .expect("expires_at_unix_ms present");

    // A fresh server with no keyring seeded and an unroutable RPC URL: any
    // step reaching the network or the keyring would fail loudly, not
    // silently proceed.
    let commit_profile = testnet_profile_with_rpc("http://198.51.100.1:1");
    let commit_server = WalletServer::new(commit_profile).expect("WalletServer::new");

    let commit_args = StellarTrustlineCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: "not-a-valid-g-strkey".to_owned(),
        nonce: Some(nonce),
        expires_at_unix_ms: Some(expires_at_unix_ms),
        envelope_xdr: Some(envelope_xdr),
        approval_nonce: None,
        business_id: None,
    };
    let result = commit_server
        .call_stellar_trustline_commit(commit_args)
        .await;

    let err = result.expect_err(
        "a malformed `from` must return the dedicated invalid_params protocol error, \
         not a business-error envelope from a fetch attempt",
    );
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    assert!(
        err.message.contains("invalid from"),
        "error message must name the invalid `from` field: {err:?}"
    );
}

/// `stellar_trustline` refuses a malformed `from` with the `invalid_params`
/// protocol error, before any RPC call.
#[tokio::test]
#[serial]
async fn simulate_rejects_invalid_from_strkey() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");

    let server = WalletServer::new(testnet_profile_with_rpc("http://198.51.100.1:1"))
        .expect("WalletServer::new");
    let err = server
        .call_stellar_trustline(StellarTrustlineArgs {
            chain_id: "stellar:testnet".to_owned(),
            from: "not-a-valid-g-strkey".to_owned(),
            asset: "USDC".to_owned(),
            limit_stroops: None,
            classic_base: None,
            business_id: None,
        })
        .await
        .expect_err("a malformed `from` is a protocol error");
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    assert!(
        err.message.starts_with("invalid from (expected G-strkey):"),
        "{err:?}"
    );
}

/// A source account the endpoint does not hold refuses `stellar_trustline`
/// and `stellar_trustline_commit` with `network.account_not_found`, whose
/// message redacts the account.
#[tokio::test]
#[serial]
async fn absent_source_account_refuses_simulate_and_commit_redacted() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(213);

    let source_g = gstrkey_for_seed([0x48_u8; 32]);
    let other_g = gstrkey_for_seed([0x49_u8; 32]);
    let endpoint_holding = |account: &str| TrustlineSubmitSuccessRpcResponder {
        source_key_xdr: account_ledger_key_xdr(account),
        source_xdr: account_entry_xdr_with_balance(account, 100_000_000_000_000),
        issuer_key_xdr: account_ledger_key_xdr(USDC_TESTNET_ISSUER),
        issuer_xdr: account_entry_xdr_with_balance(USDC_TESTNET_ISSUER, 100_000_000_000_000),
        network: crate::common::EndpointNetwork::testnet(),
    };
    let funded = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(endpoint_holding(&source_g))
        .mount(&funded)
        .await;
    // This endpoint holds another account, not the source.
    let absent = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(endpoint_holding(&other_g))
        .mount(&absent)
        .await;
    let args = StellarTrustlineArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: source_g.clone(),
        asset: "USDC".to_owned(),
        limit_stroops: Some("1000000000".to_owned()),
        classic_base: None,
        business_id: None,
    };

    let prepared = WalletServer::new(testnet_profile_with_rpc(&funded.uri()))
        .expect("WalletServer::new")
        .call_stellar_trustline(args.clone())
        .await
        .expect("simulate must not error");
    let data = call_result_json(&prepared)["data"].clone();
    let absent_server =
        WalletServer::new(testnet_profile_with_rpc(&absent.uri())).expect("WalletServer::new");
    let simulated = absent_server.call_stellar_trustline(args).await;
    let committed = absent_server
        .call_stellar_trustline_commit(StellarTrustlineCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            from: source_g.clone(),
            nonce: data["nonce"].as_str().map(str::to_owned),
            expires_at_unix_ms: data["expires_at_unix_ms"].as_u64(),
            envelope_xdr: data["envelope_xdr"].as_str().map(str::to_owned),
            approval_nonce: None,
            business_id: None,
        })
        .await;
    for (step, result) in [("simulate", simulated), ("commit", committed)] {
        let result = result.expect("an absent source is a tool-level error");
        let (code, message, _text) = crate::common::assert_business_envelope(&result);
        assert_eq!(code, "network.account_not_found", "{step}");
        assert!(!message.contains(&source_g), "{step}: {message}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Endpoint-identity probe at the commit boundary
// ─────────────────────────────────────────────────────────────────────────────

/// `stellar_trustline_commit` refuses with
/// `network.endpoint_network_mismatch` when the endpoint serves a network
/// other than the profile's, before any other request, and the nonce it was
/// handed survives that refusal.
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
    install_test_nonce_key(212);

    let seed = [0x57_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);

    let source_key_xdr = account_ledger_key_xdr(&source_g);
    let source_xdr = account_entry_xdr_with_balance(&source_g, 100_000_000_000_000);
    let issuer_key_xdr = account_ledger_key_xdr(USDC_TESTNET_ISSUER);
    let issuer_xdr = account_entry_xdr_with_balance(USDC_TESTNET_ISSUER, 100_000_000_000_000);

    // The endpoint serves the profile's testnet for the simulate.
    let network = crate::common::EndpointNetwork::testnet();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(TrustlineSubmitSuccessRpcResponder {
            source_key_xdr,
            source_xdr,
            issuer_key_xdr,
            issuer_xdr,
            network: network.clone(),
        })
        .mount(&mock_server)
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    // ── Simulate: mints a real nonce over a real envelope ──────────────────
    let sim_result = server
        .call_stellar_trustline(StellarTrustlineArgs {
            chain_id: "stellar:testnet".to_owned(),
            from: source_g.clone(),
            asset: "USDC".to_owned(),
            limit_stroops: Some("1000000000".to_owned()),
            classic_base: None,
            business_id: None,
        })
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

    let commit_args = StellarTrustlineCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: source_g,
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
        .call_stellar_trustline_commit(commit_args.clone())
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
        .call_stellar_trustline_commit(commit_args)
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
/// every request, and the trustline submits; without the credential each
/// tool ends on the endpoint's 401 with the credential code.
#[tokio::test]
#[serial]
async fn prepare_and_commit_send_the_primary_credential() {
    use stellar_agent_core::profile::schema::ProviderRole;
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(213);
    let seed = [0x5e_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);
    let mock_server = MockServer::start().await;
    stellar_agent_test_support::rpc_credential::require_rpc_credential(&mock_server).await;
    Mock::given(method("POST"))
        .respond_with(TrustlineSubmitSuccessRpcResponder {
            source_key_xdr: account_ledger_key_xdr(&source_g),
            source_xdr: account_entry_xdr_with_balance(&source_g, 100_000_000_000_000),
            issuer_key_xdr: account_ledger_key_xdr(USDC_TESTNET_ISSUER),
            issuer_xdr: account_entry_xdr_with_balance(USDC_TESTNET_ISSUER, 100_000_000_000_000),
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&mock_server)
        .await;
    let mut profile = testnet_profile_with_rpc(&mock_server.uri());
    crate::common::bind_rpc_credential(&mut profile, ProviderRole::Primary, true);
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let simulate_args = StellarTrustlineArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: source_g.clone(),
        asset: "USDC".to_owned(),
        limit_stroops: Some("1000000000".to_owned()),
        classic_base: None,
        business_id: None,
    };
    let sim_result = server
        .call_stellar_trustline(simulate_args.clone())
        .await
        .expect("simulate must not error");
    assert_ne!(
        sim_result.is_error,
        Some(true),
        "{}",
        call_result_text(&sim_result)
    );
    let sim_data = call_result_json(&sim_result)["data"].clone();
    let commit_args = StellarTrustlineCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: source_g,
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
        .call_stellar_trustline_commit(commit_args.clone())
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
            bare.call_stellar_trustline(simulate_args).await,
            bare.call_stellar_trustline_commit(commit_args).await,
        ],
    )
    .await;
}

/// A simulate whose endpoint serves another network is refused before the
/// issuer read and every later read, with the fixed fee and with the
/// automatic fee. The refusal is an `is_error` envelope, not a protocol error.
#[tokio::test]
#[serial]
async fn simulate_refuses_an_endpoint_serving_another_network_before_any_read() {
    for classic_base in [None, Some("auto")] {
        let _data_root = crate::common::isolated_data_root();
        keyring_mock::install().expect("mock keyring store init");
        let source_g = gstrkey_for_seed([0x59_u8; 32]);
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(TrustlineSubmitSuccessRpcResponder {
                source_key_xdr: account_ledger_key_xdr(&source_g),
                source_xdr: account_entry_xdr_with_balance(&source_g, 100_000_000_000_000),
                issuer_key_xdr: account_ledger_key_xdr(USDC_TESTNET_ISSUER),
                issuer_xdr: account_entry_xdr_with_balance(
                    USDC_TESTNET_ISSUER,
                    100_000_000_000_000,
                ),
                network: crate::common::EndpointNetwork::reporting(
                    crate::common::FUTURENET_PASSPHRASE,
                ),
            })
            .mount(&mock_server)
            .await;
        let server = WalletServer::new(testnet_profile_with_rpc(&mock_server.uri()))
            .expect("WalletServer::new");

        let (result, built) =
            crate::common::clients_built_by(server.call_stellar_trustline(StellarTrustlineArgs {
                chain_id: "stellar:testnet".to_owned(),
                from: source_g.clone(),
                asset: "USDC".to_owned(),
                limit_stroops: None,
                classic_base: classic_base.map(str::to_owned),
                business_id: None,
            }))
            .await;
        let result = result.expect("the refusal is a tool result, not a protocol error");
        let (code, _message, text) = crate::common::assert_business_envelope(&result);
        assert_eq!(
            code, "network.endpoint_network_mismatch",
            "fee {classic_base:?}: {text}"
        );
        assert_eq!(
            crate::common::received_methods(&mock_server).await,
            ["getNetwork"],
            "fee {classic_base:?}: the endpoint check precedes every read"
        );
        assert_eq!(
            built, 1,
            "fee {classic_base:?}: one client for the simulate"
        );
    }
}

/// Builds the responder of [`trustline_commit_full_round_trip_succeeds_with_string_encoded_limit`]
/// for the signer of `seed` and mounts it on a fresh server.
async fn trustline_endpoint(seed: [u8; 32]) -> (MockServer, String) {
    let source_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(TrustlineSubmitSuccessRpcResponder {
            source_key_xdr: account_ledger_key_xdr(&source_g),
            source_xdr: account_entry_xdr_with_balance(&source_g, SOURCE_BALANCE),
            issuer_key_xdr: account_ledger_key_xdr(USDC_TESTNET_ISSUER),
            issuer_xdr: account_entry_xdr_with_balance(USDC_TESTNET_ISSUER, 100_000_000_000_000),
            network: crate::common::EndpointNetwork::testnet(),
        })
        .mount(&server)
        .await;
    (server, source_g)
}

/// Answers a read that requests the held trustline with that trustline, after
/// the source account when the read requests it too, and every other request
/// through `inner`.
struct HeldTrustlineResponder {
    inner: TrustlineSubmitSuccessRpcResponder,
    trustline_key_xdr: String,
    trustline_xdr: String,
}

impl Respond for HeldTrustlineResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body = String::from_utf8_lossy(&request.body);
        if !body.contains(&self.trustline_key_xdr) {
            return self.inner.respond(request);
        }
        let request_value: serde_json::Value =
            serde_json::from_slice(&request.body).unwrap_or_default();
        let entries: Vec<_> = [
            (&self.inner.source_key_xdr, &self.inner.source_xdr),
            (&self.trustline_key_xdr, &self.trustline_xdr),
        ]
        .into_iter()
        .filter(|(key, _)| body.contains(key.as_str()))
        .map(
            |(key, xdr)| serde_json::json!({"key": key, "xdr": xdr, "lastModifiedLedgerSeq": 1000}),
        )
        .collect();
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": request_value.get("id").cloned().unwrap_or_else(|| serde_json::json!(1)),
            "result": {"entries": entries, "latestLedger": 1001},
        }))
    }
}

fn trustline_args(source_g: &str) -> StellarTrustlineArgs {
    StellarTrustlineArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: source_g.to_owned(),
        asset: "USDC".to_owned(),
        limit_stroops: Some("1000000000".to_owned()),
        classic_base: None,
        business_id: None,
    }
}

/// The reserve of a source without subentries after it opens one trustline:
/// `(2 + 1) * BASE_RESERVE_STROOPS`.
const RESERVE_AFTER_OPENING: i64 = 3 * stellar_agent_core::BASE_RESERVE_STROOPS;

/// The native balance [`trustline_endpoint`] reports for the source.
const SOURCE_BALANCE: i64 = 100_000_000_000_000;

/// The envelope fee of a one-operation trustline at the default profile fee.
const TRUSTLINE_FEE: i64 = 100;

fn commit_args(data: &serde_json::Value, from: &str) -> StellarTrustlineCommitArgs {
    StellarTrustlineCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: from.to_owned(),
        nonce: Some(data["nonce"].as_str().unwrap().to_owned()),
        expires_at_unix_ms: Some(data["expires_at_unix_ms"].as_u64().unwrap()),
        envelope_xdr: Some(data["envelope_xdr"].as_str().unwrap().to_owned()),
        approval_nonce: None,
        business_id: None,
    }
}

#[tokio::test]
#[serial]
async fn trustline_commit_explains_an_invalid_limit() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().unwrap();
    install_test_nonce_key(216);
    let (rpc, source) = trustline_endpoint([0x4e; 32]).await;
    crate::common::report_failed_transaction(
        &rpc,
        Some(stellar_agent_test_support::xdr_fixtures::invalid_trustline_limit_xdr()),
    )
    .await;
    let server = WalletServer::new(testnet_profile_with_rpc(&rpc.uri())).unwrap();
    let prepared = server
        .call_stellar_trustline(trustline_args(&source))
        .await
        .unwrap();
    let result = server
        .call_stellar_trustline_commit(commit_args(&call_result_json(&prepared)["data"], &source))
        .await
        .unwrap();
    crate::common::assert_failed_submission(
        &rpc,
        &result,
        "ledger.trustline_limit_invalid",
        stellar_agent_test_support::rejected_value::INVALID_TRUSTLINE_LIMIT,
    )
    .await;
}

/// The source read requests the USDC trustline and the endpoint lists none,
/// so the view answers that it is absent and the trustline opens one: the
/// commit at the raised reserve plus fee signs and sends, and a commit one
/// stroop under it refuses before the signer read and sends nothing.
#[tokio::test]
#[serial]
async fn trustline_commit_counts_the_opened_reserve() {
    let _data_root = crate::common::isolated_data_root();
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
    install_test_nonce_key(216);
    let tools = ["stellar_trustline", "stellar_trustline_commit"];
    let boundary = SOURCE_BALANCE - RESERVE_AFTER_OPENING - TRUSTLINE_FEE;
    let engine = |margin| {
        std::sync::Arc::new(crate::common::v1_engine_mock::minimum_reserve_engine(
            &tools, margin,
        ))
    };
    let sent = |methods: Vec<String>| methods.iter().filter(|m| *m == "sendTransaction").count();

    // At the boundary: prepared and committed, the envelope is sent.
    let (rpc, source) = trustline_endpoint([0x4e; 32]).await;
    let profile = testnet_profile_with_rpc(&rpc.uri());
    let mut server = WalletServer::new(profile.clone()).unwrap();
    server.set_policy_engine_for_test(engine(boundary));
    let prepared = server
        .call_stellar_trustline(trustline_args(&source))
        .await
        .unwrap();
    assert_ne!(
        prepared.is_error,
        Some(true),
        "{}",
        call_result_text(&prepared)
    );
    let data = call_result_json(&prepared)["data"].clone();
    let committed = server
        .call_stellar_trustline_commit(commit_args(&data, &source))
        .await
        .unwrap();
    assert_ne!(
        committed.is_error,
        Some(true),
        "the commit at the opened reserve must pass: {}",
        call_result_text(&committed)
    );
    assert_eq!(sent(crate::common::received_methods(&rpc).await), 1);

    // One stroop under: prepared at the boundary, the commit refuses.
    let prepared = server
        .call_stellar_trustline(trustline_args(&source))
        .await
        .unwrap();
    assert_ne!(
        prepared.is_error,
        Some(true),
        "{}",
        call_result_text(&prepared)
    );
    let data = call_result_json(&prepared)["data"].clone();
    let mut under = WalletServer::new(profile).unwrap();
    under.set_policy_engine_for_test(engine(boundary + 1));
    reads.store(0, Ordering::SeqCst);
    let refused = under
        .call_stellar_trustline_commit(commit_args(&data, &source))
        .await
        .unwrap();
    assert_eq!(
        call_result_json(&refused)["error"]["code"],
        "policy.deny.minimum_reserve_breached",
        "one stroop under the opened reserve must refuse: {}",
        call_result_text(&refused)
    );
    assert_eq!(
        reads.load(Ordering::SeqCst),
        0,
        "refusal precedes signer access"
    );
    assert_eq!(
        sent(crate::common::received_methods(&rpc).await),
        1,
        "the refused commit sends nothing"
    );
}

/// The source holds one USDC trustline: 1.6 XLM against a reserve of
/// 1.5 XLM. Removing it with limit 0 at margin 0 opens no subentry, so
/// prepare and commit admit it and the envelope is sent. That holds for an
/// asset the wallet refuses to open, for an issuer that allows clawback and for
/// one that is gone, and no opt-in is read or requested. A bare code reads the
/// pin in any case, and an explicit code names the line of its exact case.
#[tokio::test]
#[serial]
async fn removing_a_held_trustline_adds_no_reserve() {
    let _data_root = crate::common::isolated_data_root();
    // Reading an opt-in starts with the attestation key.
    let opt_in_reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&opt_in_reads);
    let attestation_key = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .build()
        .attestation_key_id;
    keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
        &attestation_key.service,
        &attestation_key.account,
        Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        }),
    )])
    .expect("mock keyring store init");
    install_test_nonce_key(217);
    let usdc = format!("USDC:{USDC_TESTNET_ISSUER}");
    let lower = format!("usdc:{USDC_TESTNET_ISSUER}");
    let refused = Some("trustline.denomination_refused");
    // One signer per case, so each removal is its own envelope.
    for (seed, spelling, held, issuer_flags, opening_refusal) in [
        ([0x4f; 32], "USDC", usdc.as_str(), Some(0), None),
        ([0x50; 32], "usdc", &usdc, Some(0), None),
        ([0x51; 32], &lower, &lower, Some(0), None),
        ([0x52; 32], USDT, USDT, Some(0), refused),
        (
            [0x53; 32],
            EURAU_LOOKALIKE,
            EURAU_LOOKALIKE,
            Some(0),
            refused,
        ),
        (
            [0x54; 32],
            &usdc,
            &usdc,
            Some(8),
            Some("trustline.clawback_opt_in_required"),
        ),
        (
            [0x55; 32],
            &usdc,
            &usdc,
            None,
            Some("trustline.gate_refused"),
        ),
    ] {
        remove_held_trustline(
            seed,
            spelling,
            held,
            issuer_flags,
            opening_refusal,
            &opt_in_reads,
        )
        .await;
    }
}

/// A `USDT` line, which the wallet opens for no issuer.
const USDT: &str = "USDT:GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
/// An entry of the denylist of known lookalikes.
const EURAU_LOOKALIKE: &str = "EURAU:GCMHTNLK3N2QYQENZTJAKO34J3GGNL26BILAWPWVRB37JLV7TXDBHNFT";

/// A removal still needs an issuer for `USDT`, and no change has a negative
/// limit. Neither reaches the endpoint.
#[tokio::test]
#[serial]
async fn a_bare_usdt_removal_and_a_negative_limit_refuse() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(218);
    let (rpc, source) = trustline_endpoint([0x56; 32]).await;
    let server = WalletServer::new(testnet_profile_with_rpc(&rpc.uri())).unwrap();
    let mut args = trustline_args(&source);
    for (asset, limit) in [(USDT, None), ("USDT", Some("0"))] {
        args.asset = asset.to_owned();
        args.limit_stroops = limit.map(str::to_owned);
        let refused = server.call_stellar_trustline(args.clone()).await.unwrap();
        let (code, message, _) = crate::common::assert_business_envelope(&refused);
        assert_eq!(code, "trustline.denomination_refused");
        assert_eq!(
            message,
            stellar_agent_test_support::rejected_value::USDT_REFUSAL
        );
    }
    args.limit_stroops = Some("-1".to_owned());
    let refused = server.call_stellar_trustline(args).await.unwrap_err();
    assert_eq!(refused.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    assert!(
        refused.message.starts_with("limit_stroops must be >= 0"),
        "{refused:?}"
    );
    assert!(crate::common::received_methods(&rpc).await.is_empty());
}

/// Replaces the limit of the one `ChangeTrust` of `envelope`.
fn with_limit(envelope: &str, limit: i64) -> String {
    use stellar_xdr::{Limits, OperationBody, ReadXdr, TransactionEnvelope, WriteXdr};
    let mut envelope = TransactionEnvelope::from_xdr_base64(envelope, Limits::none()).unwrap();
    let TransactionEnvelope::Tx(tx) = &mut envelope else {
        panic!("a V1 transaction is prepared");
    };
    let mut operations = tx.tx.operations.to_vec();
    let OperationBody::ChangeTrust(change) = &mut operations[0].body else {
        panic!("a ChangeTrust is prepared");
    };
    change.limit = limit;
    tx.tx.operations = operations.try_into().unwrap();
    envelope.to_xdr_base64(Limits::none()).unwrap()
}

/// Prepares and commits the removal of the trustline `held` of the signer of
/// `seed`, with the asset spelled `spelling`. `issuer_flags` is `None` for an
/// issuer that is gone. With `opening_refusal`, another limit for the same
/// asset refuses with that code.
async fn remove_held_trustline(
    seed: [u8; 32],
    spelling: &str,
    held: &str,
    issuer_flags: Option<u32>,
    opening_refusal: Option<&str>,
    opt_in_reads: &AtomicUsize,
) {
    use stellar_agent_test_support::xdr_fixtures::{
        account_entry_xdr, trustline_entry_xdr, trustline_ledger_key_xdr,
    };
    keyring_core::Entry::new("svc", "acct")
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", "acct", seed);
    let source = gstrkey_for_seed(seed);
    let (code, issuer) = held.split_once(':').unwrap();
    // No request holds the text `no key`, so a gone issuer answers no entry.
    let (issuer_key_xdr, issuer_xdr) = issuer_flags.map_or_else(
        || ("no key".to_owned(), String::new()),
        |flags| issuer_entry(held, issuer, flags),
    );
    let rpc = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(HeldTrustlineResponder {
            inner: TrustlineSubmitSuccessRpcResponder {
                source_key_xdr: account_ledger_key_xdr(&source),
                source_xdr: account_entry_xdr(&source, 16_000_000, 1),
                issuer_key_xdr,
                issuer_xdr,
                network: crate::common::EndpointNetwork::testnet(),
            },
            trustline_key_xdr: trustline_ledger_key_xdr(&source, code, issuer),
            trustline_xdr: trustline_entry_xdr(&source, code, issuer, 0),
        })
        .mount(&rpc)
        .await;
    let mut server = WalletServer::new(testnet_profile_with_rpc(&rpc.uri())).unwrap();
    server.set_policy_engine_for_test(std::sync::Arc::new(
        crate::common::v1_engine_mock::minimum_reserve_engine(
            &["stellar_trustline", "stellar_trustline_commit"],
            0,
        ),
    ));
    let mut args = trustline_args(&source);
    args.asset = spelling.to_owned();
    args.limit_stroops = Some("0".to_owned());
    opt_in_reads.store(0, Ordering::SeqCst);
    let prepared = server.call_stellar_trustline(args.clone()).await.unwrap();
    assert_eq!(opt_in_reads.load(Ordering::SeqCst), 0, "{spelling}");
    assert_ne!(
        prepared.is_error,
        Some(true),
        "the removal of {spelling} needs no added reserve: {}",
        call_result_text(&prepared)
    );
    let data = call_result_json(&prepared)["data"].clone();
    let preview = &data["preview"];
    assert_eq!(preview["code"], code, "{preview}");
    assert_eq!(preview["issuer"], issuer, "{preview}");
    assert_eq!(preview["limit_stroops"], "0", "{preview}");
    assert_eq!(preview["gate_decision"]["kind"], "proceed", "{preview}");
    assert_eq!(
        preview["issuer_flags"]["auth_clawback_enabled"].as_bool(),
        issuer_flags.map(|flags| flags == 8),
        "{preview}"
    );
    let envelope = data["envelope_xdr"].as_str().unwrap();
    let mut commit = StellarTrustlineCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: source.clone(),
        nonce: Some(data["nonce"].as_str().unwrap().to_owned()),
        expires_at_unix_ms: Some(data["expires_at_unix_ms"].as_u64().unwrap()),
        envelope_xdr: Some(with_limit(envelope, i64::MAX)),
        approval_nonce: None,
        business_id: None,
    };
    let changed = server
        .call_stellar_trustline_commit(commit.clone())
        .await
        .unwrap();
    let (refusal, _, _) = crate::common::assert_business_envelope(&changed);
    assert_eq!(
        refusal,
        match issuer_flags {
            Some(0) => "nonce.expired",
            _ => opening_refusal.unwrap(),
        },
        "the nonce of the removal of {spelling} opens no line"
    );
    commit.envelope_xdr = Some(envelope.to_owned());
    opt_in_reads.store(0, Ordering::SeqCst);
    let committed = server.call_stellar_trustline_commit(commit).await.unwrap();
    assert_eq!(opt_in_reads.load(Ordering::SeqCst), 0, "{spelling}");
    assert_ne!(
        committed.is_error,
        Some(true),
        "the commit of the removal of {spelling} needs no added reserve: {}",
        call_result_text(&committed)
    );
    let methods = crate::common::received_methods(&rpc).await;
    assert_eq!(
        methods.iter().filter(|m| *m == "sendTransaction").count(),
        1,
        "{spelling}"
    );
    let approvals = stellar_agent_core::profile::schema::default_approval_dir()
        .unwrap()
        .join(format!("{}.toml", server.profile_name_for_approval()));
    assert!(!approvals.exists(), "{spelling} parks no opt-in request");
    if let Some(expected) = opening_refusal {
        args.limit_stroops = Some("1".to_owned());
        let refused = server.call_stellar_trustline(args).await.unwrap();
        let (refusal, _, _) = crate::common::assert_business_envelope(&refused);
        assert_eq!(refusal, expected, "{spelling}");
        let _ = std::fs::remove_file(&approvals);
    }
}

#[tokio::test]
#[serial]
async fn trustline_reserve_uses_the_selected_fee() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(215);
    let (rpc, source) = trustline_endpoint([0x4d; 32]).await;
    let mut profile = testnet_profile_with_rpc(&rpc.uri());
    profile.classic_fee_per_op_stroops = Some(500);
    profile.classic_max_fee_per_op_stroops = Some(1_000);
    let mut server = WalletServer::new(profile).unwrap();
    server.set_policy_engine_for_test(std::sync::Arc::new(
        crate::common::v1_engine_mock::minimum_reserve_engine(
            &["stellar_trustline"],
            SOURCE_BALANCE - RESERVE_AFTER_OPENING - 500,
        ),
    ));
    let mut args = trustline_args(&source);
    let exact = server.call_stellar_trustline(args.clone()).await.unwrap();
    assert_ne!(
        exact.is_error,
        Some(true),
        "the selected fee meets the reserve exactly"
    );
    let approvals = tempfile::tempdir().unwrap();
    server.set_approval_dir_for_test(approvals.path().to_owned());
    issuer_read(
        &account_ledger_key_xdr(USDC_TESTNET_ISSUER),
        crate::common::TimeoutRpc::new(vec![witness_issuer_entry("reserve", 8)]),
    )
    .up_to_n_times(2)
    .expect(2)
    .mount(&rpc)
    .await;
    args.classic_base = Some("501".to_owned());
    let below = server.call_stellar_trustline(args).await.unwrap();
    assert_eq!(
        call_result_json(&below)["error"]["code"],
        "policy.deny.minimum_reserve_breached",
        "one more selected fee stroop breaches the reserve"
    );
    let path = approvals
        .path()
        .join(format!("{}.toml", server.profile_name_for_approval()));
    assert!(
        !path.exists(),
        "a policy denial must not park a clawback opt-in"
    );
    let mut profile = testnet_profile_with_rpc(&rpc.uri());
    profile.classic_max_fee_per_op_stroops = Some(1000);
    let mut server = WalletServer::new(profile).unwrap();
    server.set_approval_dir_for_test(approvals.path().to_owned());
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({"method":"getLedgerEntries"}),
        ))
        .respond_with(crate::common::TimeoutRpc::new(vec![
            (
                account_ledger_key_xdr(&source),
                account_entry_xdr_with_balance(
                    &source,
                    2 * stellar_agent_core::BASE_RESERVE_STROOPS + 500,
                ),
            ),
            witness_issuer_entry("spendable", 0),
        ]))
        .with_priority(2)
        .mount(&rpc)
        .await;
    for (fee, error) in [
        (501, Some("trustline.clawback_opt_in_required")),
        (500, None),
        (501, Some("ledger.insufficient_balance")),
    ] {
        let mut args = trustline_args(&source);
        args.classic_base = Some(fee.to_string());
        let reply = call_result_json(&server.call_stellar_trustline(args).await.unwrap());
        if let Some(code) = error {
            assert_eq!(reply["error"]["code"], code, "{reply}");
        } else {
            assert_eq!(reply["ok"], true, "{reply}");
        }
    }
}

/// The prepare's profile fee above the cap refuses with the profile-fee text.
#[tokio::test]
#[serial]
async fn trustline_prepare_fee_above_cap_refuses() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(212);
    let (server_rpc, source_g) = trustline_endpoint([0x46; 32]).await;
    let mut profile = testnet_profile_with_rpc(&server_rpc.uri());
    profile.classic_fee_per_op_stroops = Some(500);
    profile.classic_max_fee_per_op_stroops = Some(400);
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let result = server
        .call_stellar_trustline(trustline_args(&source_g))
        .await
        .unwrap();

    let (code, message, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "fees.percentile_exceeds_cap");
    assert_eq!(
        message,
        "classic_fee_per_op_stroops must not exceed classic_max_fee_per_op_stroops; lower \
         classic_fee_per_op_stroops or raise classic_max_fee_per_op_stroops."
    );
}

/// The commit refuses an envelope whose fee exceeds the cap, before it signs
/// or sends.
#[tokio::test]
#[serial]
async fn trustline_commit_fee_above_cap_refuses() {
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
    install_test_nonce_key(213);
    let (server_rpc, source_g) = trustline_endpoint([0x47; 32]).await;
    let profile = testnet_profile_with_rpc(&server_rpc.uri());
    let server = WalletServer::new(profile.clone()).expect("WalletServer::new");
    let simulated = server
        .call_stellar_trustline(trustline_args(&source_g))
        .await
        .unwrap();
    assert_ne!(
        simulated.is_error,
        Some(true),
        "{}",
        call_result_text(&simulated)
    );
    let data = call_result_json(&simulated)["data"].clone();
    let mut capped = profile;
    capped.classic_max_fee_per_op_stroops = Some(50);
    let capped_server = WalletServer::new(capped).expect("WalletServer::new");

    reads.store(0, Ordering::SeqCst);
    let result = capped_server
        .call_stellar_trustline_commit(StellarTrustlineCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            from: source_g,
            nonce: Some(data["nonce"].as_str().unwrap().to_owned()),
            expires_at_unix_ms: Some(data["expires_at_unix_ms"].as_u64().unwrap()),
            envelope_xdr: Some(data["envelope_xdr"].as_str().unwrap().to_owned()),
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
        !crate::common::received_methods(&server_rpc)
            .await
            .iter()
            .any(|m| m == "sendTransaction")
    );
}

fn witness_issuer_entry(label: &str, flags: u32) -> (String, String) {
    issuer_entry(label, USDC_TESTNET_ISSUER, flags)
}

/// The ledger key and entry of the account `issuer` with `flags`.
fn issuer_entry(label: &str, issuer: &str, flags: u32) -> (String, String) {
    use stellar_xdr::{LedgerEntryData, Limits, ReadXdr, WriteXdr};
    let mut data = LedgerEntryData::from_xdr_base64(
        account_entry_xdr_with_balance(issuer, 100_000_000_000),
        Limits::none(),
    )
    .unwrap_or_else(|e| panic!("case {label}: issuer XDR decode failed: {e}"));
    let LedgerEntryData::Account(account) = &mut data else {
        panic!("case {label}: expected account ledger entry");
    };
    account.flags = flags;
    (
        account_ledger_key_xdr(issuer),
        data.to_xdr_base64(Limits::none())
            .unwrap_or_else(|e| panic!("case {label}: issuer XDR encode failed: {e}")),
    )
}

/// The scenario a [`witness_trustline_case`] run exercises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrustlineCase {
    /// The oracle agrees.
    Pass,
    /// The oracle reports another source sequence.
    Source,
    /// The oracle reports other issuer flags.
    Issuer,
    /// The oracle reports another network.
    Identity,
    /// The oracle URL cannot build a client.
    Construction,
    /// The profile names no oracle.
    NoOracle,
    /// The envelope fee exceeds the profile cap.
    Cap,
    /// The issuer enables clawback after the prepare, with no opt-in.
    ClawbackEnabled,
    /// The issuer enables clawback after the prepare; a verified opt-in
    /// covers the trustline.
    VerifiedOptIn,
    /// The opt-in expires between the prepare and the commit.
    ExpiredOptIn,
    /// The opt-in carries an attestation under another key.
    ForgedOptIn,
    /// The opt-in attestation binds another asset.
    OptInForAnotherAsset,
    /// The issuer account is absent at the commit.
    AbsentAtCommit,
    /// The commit's issuer read fails with server text.
    CommitReadError,
    /// The prepare's issuer read fails with server text.
    PrepareReadError,
    /// The issuer account is absent at the prepare.
    AbsentAtPrepare,
    /// The oracle disagrees first; the same nonce is committed again once it
    /// agrees, and then replayed.
    NonceRetry,
}

impl TrustlineCase {
    /// Whether the case seeds a clawback opt-in before the prepare.
    fn seeds_opt_in(self) -> bool {
        matches!(
            self,
            Self::VerifiedOptIn
                | Self::ExpiredOptIn
                | Self::ForgedOptIn
                | Self::OptInForAnotherAsset
        )
    }

    /// Whether the case refuses before the commit reaches the oracle.
    fn refuses_before_oracle(self) -> bool {
        matches!(
            self,
            Self::Cap
                | Self::ClawbackEnabled
                | Self::ExpiredOptIn
                | Self::ForgedOptIn
                | Self::OptInForAnotherAsset
                | Self::AbsentAtCommit
        )
    }
}

/// The server text an issuer read error carries: the primary endpoint's
/// configured credential and a URL with a path.
fn credential_echoing_server_text() -> String {
    format!(
        "upstream {} refused at https://rpc.test/private-route",
        stellar_agent_test_support::rpc_credential::RPC_CREDENTIAL
    )
}

/// The part of [`stellar_agent_test_support::rpc_credential::RPC_CREDENTIAL`] that names the secret.
const RPC_CREDENTIAL_TOKEN: &str = "mcp-rpc-credential-0123456789";

fn seed_witness_opt_in(label: &str, profile: &Profile, dir: &std::path::Path, case: TrustlineCase) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use stellar_agent_core::approval::{
        AttestationBinding,
        attestation::{compute_attestation_v4, compute_trustline_clawback_opt_in_digest},
        store::{PendingApproval, PendingApprovalStore},
    };
    let key = [0x42; 32];
    keyring_core::Entry::new(
        &profile.attestation_key_id.service,
        &profile.attestation_key_id.account,
    )
    .unwrap_or_else(|e| panic!("case {label}: attestation Entry::new failed: {e}"))
    .set_password(&URL_SAFE_NO_PAD.encode(key))
    .unwrap_or_else(|e| panic!("case {label}: attestation set_password failed: {e}"));
    let name = stellar_agent_core::profile::name::profile_name_for_approval(profile);
    let mut store = PendingApprovalStore::open(dir.join(format!("{name}.toml")))
        .unwrap_or_else(|e| panic!("case {label}: PendingApprovalStore::open failed: {e}"));
    let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
        "stellar:testnet".to_owned(),
        "USDC".to_owned(),
        USDC_TESTNET_ISSUER.to_owned(),
        "1000".to_owned(),
        86_400_000,
    )
    .unwrap_or_else(|e| panic!("case {label}: new_trustline_clawback_opt_in_pending failed: {e}"));
    let nonce = entry.approval_nonce.clone();
    let digest = compute_trustline_clawback_opt_in_digest(
        "stellar:testnet",
        if case == TrustlineCase::OptInForAnotherAsset {
            "EURC"
        } else {
            "USDC"
        },
        USDC_TESTNET_ISSUER,
    );
    let blob = compute_attestation_v4(
        if case == TrustlineCase::ForgedOptIn {
            &[0x99; 32]
        } else {
            &key
        },
        &AttestationBinding::new(&name, "stellar:testnet"),
        &nonce,
        &digest,
        &entry.process_uid,
        &entry.attested_lifetime(),
        &stellar_agent_core::approval::AttestedApprover::Local,
    );
    let now = stellar_agent_core::timefmt::now_unix_ms()
        .unwrap_or_else(|e| panic!("case {label}: now_unix_ms failed: {e}"));
    store
        .insert(entry, now)
        .unwrap_or_else(|e| panic!("case {label}: approval store insert failed: {e}"));
    store
        .record_trustline_clawback_opt_in_attestation(
            &nonce,
            blob,
            stellar_agent_core::approval::AttestedApprover::Local,
        )
        .unwrap_or_else(|e| panic!("case {label}: record opt-in attestation failed: {e}"));
}

/// A mock answering, ahead of the server's other mocks, the
/// `getLedgerEntries` request whose only key is `issuer_key`.
fn issuer_read(issuer_key: &str, responder: impl Respond + 'static) -> Mock {
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "method": "getLedgerEntries", "params": {"keys": [issuer_key]}
        })))
        .respond_with(responder)
        .with_priority(1)
}

#[allow(
    clippy::too_many_lines,
    reason = "one scenario table drives every commit-time witness case"
)]
async fn witness_trustline_case(label: &str, case: TrustlineCase, expected: &str) {
    use crate::common::{
        RpcErrorAnswer, TimeoutRpc, audit_rows_for, received_methods_for, rows_of_kind,
    };
    use base64::Engine as _;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use stellar_agent_core::profile::schema::ProviderRole;
    let _root = crate::common::isolated_data_root_for(label);
    let account = crate::common::own_signer_account("witness-trustline");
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
    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([213_u8; 32]);
    keyring_core::Entry::new("n-svc", "n-acct")
        .unwrap_or_else(|e| panic!("case {label}: nonce Entry::new failed: {e}"))
        .set_password(&nonce_key_b64)
        .unwrap_or_else(|e| panic!("case {label}: nonce set_password failed: {e}"));
    let source = gstrkey_for_seed([0x73; 32]);
    keyring_core::Entry::new("svc", &account)
        .unwrap_or_else(|e| panic!("case {label}: signer Entry::new failed: {e}"))
        .set_password(&sstrkey_for_seed([0x73; 32]))
        .unwrap_or_else(|e| panic!("case {label}: signer set_password failed: {e}"));
    crate::common::store_signer_identity_for("svc", &account, [0x73; 32], label);
    let entries = vec![
        (
            account_ledger_key_xdr(&source),
            account_entry_xdr_with_balance(&source, 100_000_000_000),
        ),
        witness_issuer_entry(label, 0),
    ];
    let primary = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(TimeoutRpc::new(entries.clone()).confirming_in(1005))
        .mount(&primary)
        .await;
    let mut oracle_entries = entries.clone();
    if matches!(case, TrustlineCase::Source | TrustlineCase::NonceRetry) {
        oracle_entries[0].1 = stellar_agent_test_support::xdr_fixtures::account_entry_xdr_with_seq(
            &source,
            100_000_000_000,
            0,
            999,
        );
    }
    if case == TrustlineCase::Issuer {
        oracle_entries[1] = witness_issuer_entry(label, 2);
    }
    if case == TrustlineCase::VerifiedOptIn {
        oracle_entries[1] = witness_issuer_entry(label, 8);
    }
    let oracle = MockServer::start().await;
    let identity = if case == TrustlineCase::Identity {
        crate::common::EndpointNetwork::reporting("synthetic-wrong-network")
    } else {
        crate::common::EndpointNetwork::testnet()
    };
    Mock::given(method("POST"))
        .respond_with(TimeoutRpc::new(oracle_entries).with_network(identity))
        .mount(&oracle)
        .await;
    let mut profile =
        crate::common::testnet_profile_for_account_for(&primary.uri(), &account, label);
    profile.oracle_provider_url = match case {
        TrustlineCase::NoOracle => None,
        TrustlineCase::Construction => Some(
            url::Url::parse("ftp://oracle.test")
                .unwrap_or_else(|e| panic!("case {label}: oracle URL parse failed: {e}")),
        ),
        _ => Some(
            url::Url::parse(&oracle.uri())
                .unwrap_or_else(|e| panic!("case {label}: oracle URI parse failed: {e}")),
        ),
    };
    let read_error = matches!(
        case,
        TrustlineCase::CommitReadError | TrustlineCase::PrepareReadError
    );
    if read_error {
        // The primary carries a configured credential, so the server text of
        // the read error below echoes a secret the scrub has to remove.
        crate::common::bind_rpc_credential_for(&mut profile, ProviderRole::Primary, true, label);
    }
    let approval = tempfile::tempdir()
        .unwrap_or_else(|e| panic!("case {label}: approval tempdir failed: {e}"));
    if case.seeds_opt_in() {
        seed_witness_opt_in(label, &profile, approval.path(), case);
    }
    let mut server = WalletServer::new(profile.clone())
        .unwrap_or_else(|e| panic!("case {label}: WalletServer::new failed: {e}"));
    server.set_approval_dir_for_test(approval.path().to_owned());
    match case {
        TrustlineCase::PrepareReadError => {
            issuer_read(
                &entries[1].0,
                RpcErrorAnswer::new(credential_echoing_server_text()),
            )
            .mount(&primary)
            .await;
        }
        TrustlineCase::AbsentAtPrepare => {
            issuer_read(&entries[1].0, TimeoutRpc::new(vec![]))
                .mount(&primary)
                .await;
        }
        _ => {}
    }
    let prepared = server
        .call_stellar_trustline(trustline_args(&source))
        .await
        .unwrap_or_else(|e| panic!("case {label}: call_stellar_trustline failed: {e}"));
    if matches!(
        case,
        TrustlineCase::PrepareReadError | TrustlineCase::AbsentAtPrepare
    ) {
        let (code, text, _) = crate::common::assert_business_envelope_for(&prepared, label);
        assert_eq!(code, expected, "case {label}");
        assert_eq!(reads.load(Ordering::SeqCst), 0, "case {label}");
        assert_scrubbed_read_error(label, case, &text);
        return;
    }
    assert_ne!(
        prepared.is_error,
        Some(true),
        "case {label}: {}",
        call_result_text(&prepared)
    );
    assert!(
        received_methods_for(&oracle, label).await.is_empty(),
        "case {label}: prepare must not contact oracle"
    );
    let prepared_json: serde_json::Value = serde_json::from_str(call_result_text(&prepared))
        .unwrap_or_else(|e| panic!("case {label}: prepared result must be JSON: {e}"));
    let data = prepared_json["data"].clone();
    let commit = StellarTrustlineCommitArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: source,
        nonce: Some(
            data["nonce"]
                .as_str()
                .unwrap_or_else(|| panic!("case {label}: missing prepared nonce"))
                .to_owned(),
        ),
        expires_at_unix_ms: Some(
            data["expires_at_unix_ms"]
                .as_u64()
                .unwrap_or_else(|| panic!("case {label}: missing prepared expires_at_unix_ms")),
        ),
        envelope_xdr: Some(
            data["envelope_xdr"]
                .as_str()
                .unwrap_or_else(|| panic!("case {label}: missing prepared envelope_xdr"))
                .to_owned(),
        ),
        approval_nonce: None,
        business_id: None,
    };
    let path = approval
        .path()
        .join(format!("{}.toml", server.profile_name_for_approval()));
    if case == TrustlineCase::ExpiredOptIn {
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("case {label}: read approval store failed: {e}"));
        assert_eq!(
            content
                .lines()
                .filter(|line| line.starts_with("expires_at_unix_ms = "))
                .count(),
            1,
            "case {label}"
        );
        let expired = content
            .lines()
            .map(|line| {
                if line.starts_with("expires_at_unix_ms = ") {
                    "expires_at_unix_ms = 1"
                } else {
                    line
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, expired)
            .unwrap_or_else(|e| panic!("case {label}: write expired opt-in failed: {e}"));
    }
    match case {
        TrustlineCase::ClawbackEnabled
        | TrustlineCase::VerifiedOptIn
        | TrustlineCase::ExpiredOptIn
        | TrustlineCase::ForgedOptIn
        | TrustlineCase::OptInForAnotherAsset
        | TrustlineCase::AbsentAtCommit => {
            let fresh = if case == TrustlineCase::AbsentAtCommit {
                vec![]
            } else {
                vec![witness_issuer_entry(label, 8)]
            };
            issuer_read(&entries[1].0, TimeoutRpc::new(fresh))
                .mount(&primary)
                .await;
        }
        TrustlineCase::CommitReadError => {
            issuer_read(
                &entries[1].0,
                RpcErrorAnswer::new(credential_echoing_server_text()),
            )
            .mount(&primary)
            .await;
        }
        _ => {}
    }
    if case == TrustlineCase::Cap {
        profile.classic_max_fee_per_op_stroops = Some(50);
        server = WalletServer::new(profile.clone())
            .unwrap_or_else(|e| panic!("case {label}: capped WalletServer::new failed: {e}"));
        server.set_approval_dir_for_test(approval.path().to_owned());
    }
    if case == TrustlineCase::NoOracle {
        use std::time::Duration;
        let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
            Duration::from_secs(1),
        );
        issuer_read(
            &entries[1].0,
            TimeoutRpc::new(entries.clone()).with_delay(Duration::from_secs(2)),
        )
        .up_to_n_times(2)
        .mount(&primary)
        .await;
        for refused in [
            server
                .call_stellar_trustline(trustline_args(&commit.from))
                .await
                .unwrap(),
            server
                .call_stellar_trustline_commit(commit.clone())
                .await
                .unwrap(),
        ] {
            assert_eq!(
                crate::common::assert_business_envelope_for(&refused, label).0,
                "network.endpoint_not_ready"
            );
        }
    }
    let before = std::fs::read(&path).ok();
    reads.store(0, Ordering::SeqCst);
    let result = server
        .call_stellar_trustline_commit(commit.clone())
        .await
        .unwrap_or_else(|e| panic!("case {label}: call_stellar_trustline_commit failed: {e}"));
    let body: serde_json::Value = serde_json::from_str(call_result_text(&result))
        .unwrap_or_else(|e| panic!("case {label}: commit result must be JSON: {e}"));
    if expected.contains('.') {
        let (code, text, _) = crate::common::assert_business_envelope_for(&result, label);
        assert_eq!(code, expected, "case {label}: {body}");
        assert_eq!(reads.load(Ordering::SeqCst), 0, "case {label}");
        assert!(
            !received_methods_for(&primary, label)
                .await
                .iter()
                .any(|m| m == "sendTransaction"),
            "case {label}: refused commit must not send"
        );
        assert_scrubbed_read_error(label, case, &text);
        assert_eq!(
            std::fs::read(&path).ok(),
            before,
            "case {label}: refusal mints no approval"
        );
        if case.refuses_before_oracle() {
            assert!(
                received_methods_for(&oracle, label).await.is_empty(),
                "case {label}: refusal must precede oracle"
            );
        }
        if case == TrustlineCase::NonceRetry {
            oracle.reset().await;
            Mock::given(method("POST"))
                .respond_with(TimeoutRpc::new(entries))
                .mount(&oracle)
                .await;
            let signer = keyring_core::Entry::new("svc", &account).unwrap();
            signer.delete_credential().unwrap();
            let missing = server
                .call_stellar_trustline_commit(commit.clone())
                .await
                .unwrap();
            assert_eq!(
                crate::common::assert_business_envelope_for(&missing, label).0,
                "auth.keyring_not_found"
            );
            signer.set_password(&sstrkey_for_seed([0x73; 32])).unwrap();
            reads.store(0, Ordering::SeqCst);
            let retried = server
                .call_stellar_trustline_commit(commit.clone())
                .await
                .unwrap_or_else(|e| panic!("case {label}: retry commit failed: {e}"));
            assert_ne!(
                retried.is_error,
                Some(true),
                "case {label}: {}",
                call_result_text(&retried)
            );
            // The retried commit reads the signer entry twice: once when the
            // signer loads and once when it signs.
            assert_eq!(reads.load(Ordering::SeqCst), 2, "case {label}");
            let replay = server
                .call_stellar_trustline_commit(commit)
                .await
                .unwrap_or_else(|e| panic!("case {label}: replay commit failed: {e}"));
            let (code, _, _) = crate::common::assert_business_envelope_for(&replay, label);
            assert_eq!(code, "nonce.replayed", "case {label}");
            assert_eq!(
                reads.load(Ordering::SeqCst),
                3,
                "case {label}: a replay loads the signer once and never signs"
            );
        }
        return;
    }
    assert_ne!(result.is_error, Some(true), "case {label}: {body}");
    assert_eq!(
        body["data"]["cross_check"]["status"], expected,
        "case {label}"
    );
    // The commit reads the signer entry twice: once when the signer loads and
    // once when it signs.
    assert_eq!(reads.load(Ordering::SeqCst), 2, "case {label}");
    let rows = audit_rows_for(&profile, label);
    let pending = rows_of_kind(&rows, "value_action_pending");
    let submitted = rows_of_kind(&rows, "value_action_submitted");
    assert_eq!(pending.len(), 1, "case {label}");
    assert!(submitted.is_empty(), "case {label}");
    if expected == "passed" {
        assert_eq!(
            pending[0]["witness"]["provider"],
            oracle.uri(),
            "case {label}"
        );
        assert_eq!(pending[0]["witness"]["ledger"], 1001, "case {label}");
        assert_eq!(
            pending[0]["witness"]["inputs_digest"]
                .as_str()
                .unwrap_or_else(|| panic!("case {label}: missing witness inputs_digest"))
                .len(),
            64,
            "case {label}"
        );
    } else {
        assert!(
            received_methods_for(&oracle, label).await.is_empty(),
            "case {label}: skipped witness must not contact oracle"
        );
    }
}

/// Asserts that a refusal's text holds neither the configured credential nor
/// the path of the URL the server echoed. For a read error, the text still
/// names the echoed host, so the server text did reach the refusal and the
/// scrub is what removed the rest.
fn assert_scrubbed_read_error(label: &str, case: TrustlineCase, text: &str) {
    assert!(!text.contains(RPC_CREDENTIAL_TOKEN), "case {label}: {text}");
    assert!(!text.contains("private-route"), "case {label}: {text}");
    if matches!(
        case,
        TrustlineCase::CommitReadError | TrustlineCase::PrepareReadError
    ) {
        assert!(text.contains("rpc.test"), "case {label}: {text}");
    }
}

/// Commit-time witness, clawback opt-in, fee cap, redaction, and nonce-retry
/// scenarios return the expected status or error code and preserve signer and
/// audit invariants.
#[tokio::test]
#[serial]
async fn trustline_witness_and_gate_cases() {
    const CASES: [(&str, TrustlineCase, &str); 17] = [
        ("witness_result_and_rows", TrustlineCase::Pass, "passed"),
        (
            "source_divergence_precedes_signer",
            TrustlineCase::Source,
            "simulation.divergence",
        ),
        (
            "issuer_divergence_precedes_signer",
            TrustlineCase::Issuer,
            "simulation.divergence",
        ),
        (
            "oracle_identity_refuses",
            TrustlineCase::Identity,
            "network.witness_unavailable",
        ),
        (
            "oracle_construction_refuses",
            TrustlineCase::Construction,
            "network.witness_unavailable",
        ),
        ("no_oracle_skips", TrustlineCase::NoOracle, "skipped"),
        (
            "cap_precedes_oracle",
            TrustlineCase::Cap,
            "fees.percentile_exceeds_cap",
        ),
        (
            "clawback_enabled_after_prepare_refuses",
            TrustlineCase::ClawbackEnabled,
            "trustline.clawback_opt_in_required",
        ),
        (
            "expired_opt_in_refuses",
            TrustlineCase::ExpiredOptIn,
            "trustline.clawback_opt_in_required",
        ),
        (
            "forged_opt_in_refuses",
            TrustlineCase::ForgedOptIn,
            "trustline.clawback_opt_in_required",
        ),
        (
            "opt_in_bound_to_another_asset_refuses",
            TrustlineCase::OptInForAnotherAsset,
            "trustline.clawback_opt_in_required",
        ),
        (
            "verified_opt_in_proceeds",
            TrustlineCase::VerifiedOptIn,
            "passed",
        ),
        (
            "absent_issuer_at_commit_refuses",
            TrustlineCase::AbsentAtCommit,
            "trustline.gate_refused",
        ),
        (
            "commit_transport_error_is_scrubbed",
            TrustlineCase::CommitReadError,
            "network.rpc_unreachable",
        ),
        (
            "prepare_transport_error_is_scrubbed",
            TrustlineCase::PrepareReadError,
            "network.rpc_unreachable",
        ),
        (
            "prepare_absent_issuer_refuses",
            TrustlineCase::AbsentAtPrepare,
            "trustline.gate_refused",
        ),
        (
            "witness_refusal_keeps_nonce_usable",
            TrustlineCase::NonceRetry,
            "simulation.divergence",
        ),
    ];

    for (label, case, expected) in CASES {
        witness_trustline_case(label, case, expected).await;
    }
}
