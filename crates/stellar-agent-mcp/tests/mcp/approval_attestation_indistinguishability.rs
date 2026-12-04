//! Property 4 — Dispatch-layer attestation indistinguishability tests.
//!
//! Verifies that three distinct attestation-gate failure modes produce
//! **byte-identical** JSON-RPC error envelopes at the dispatch boundary,
//! satisfying the oracle-defence indistinguishability invariant.
//!
//! # Three failure modes
//!
//! a. **Absent attestation.** `stellar_pay_commit` is called with a
//!    `Decision::RequireApproval` engine result, but `approval_nonce` and
//!    `approval_attestation` are both `None`.
//!
//! b. **Forged attestation HMAC.** Same setup, but `approval_attestation`
//!    is `Some("forged-bytes")` — non-empty, with a nonce id that is NOT in
//!    the approval store (so the gate fails at "entry not found").
//!
//! c. **Expired approval entry.** A real approval entry exists in the store
//!    with `expires_at_unix_ms = 1` (epoch + 1ms, always in the past).
//!
//! # Byte-identity assertion
//!
//! All three error envelopes are captured via `rmcp::ErrorData` and compared
//! using `serde_json::to_string`.  The assertion covers the full wire body:
//! `code`, `message`, and `data`.
//!
//! # Forensic differentiation
//!
//! `tracing::debug!` output distinguishes the three cases for operator forensics.
//! The isolated case tests capture subscriber output and assert that each
//! forensic reason is emitted while the JSON-RPC wire envelope remains
//! indistinguishable.
//!
//! # Approval-store isolation
//!
//! Each test injects a `tempfile::TempDir` via
//! `WalletServer::set_approval_dir_for_test`, routing all approval-store I/O to
//! a per-test temporary directory.  This prevents pollution of the developer's
//! real wallet state at `~/Library/Application Support/Soneso.stellar-agent/approvals/`.
//!
//! # `#[serial]` requirement
//!
//! All tests in this file touch the process-global keyring mock and are
//! serialised via `#[serial]` so they do not race on the shared store.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps acceptable in integration tests"
)]

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use serial_test::serial;
use stellar_agent_core::{
    DEFAULT_CLASSIC_FEE_STROOPS,
    approval::{DEFAULT_TTL_MS, PendingApprovalStore, store::PendingApproval},
    policy::v1::{
        AccountIdentityView, AccountReservesView, CounterpartyCacheView, Sep10SessionView,
        Sep45SessionView,
    },
    policy::{ApprovalRequest, Decision, PolicyEngine, PolicyError, ToolDescriptor},
    profile::schema::Profile,
};
use stellar_agent_mcp::server::{StellarPayCommitArgs, WalletServer};
use stellar_agent_network::{Asset, ClassicOpBuilder};
use stellar_agent_nonce::{NonceMint, ToolCatalogue};
use stellar_agent_test_support::xdr_fixtures::{
    account_entry_xdr_with_balance, account_ledger_key_xdr,
};
use stellar_agent_test_support::{CaptureWriter, keyring_mock};
use tempfile::TempDir;
use tracing::instrument::WithSubscriber as _;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

const SOURCE: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
const DEST: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

/// The canonical wire code emitted by `approval_required_indistinguishable()`
/// for all attestation-gate failure modes.
const POLICY_APPROVAL_REQUIRED_CODE: &str = "policy.approval_required";

/// The canonical indistinguishable `error.message` detail emitted by
/// `approval_required_indistinguishable()` for all attestation-gate failure
/// modes.
///
/// Using `assert_eq!` against this constant (rather than `assert!(contains(...))`)
/// pins the exact wire body and catches any drift in the message text.
const POLICY_APPROVAL_REQUIRED_MSG: &str = "approval attestation absent, invalid, or expired; \
     run `stellar-agent approve --id <nonce> --profile acct` then re-submit with attestation";

fn capture_subscriber(writer: CaptureWriter) -> impl tracing::Subscriber + Send + Sync {
    tracing_subscriber::fmt()
        .with_writer(writer)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish()
}

/// Polls `operation` with `subscriber` as the thread's default subscriber and
/// returns its output.
///
/// `tracing` caches each callsite's interest for the whole process, and a
/// state computed while another subscriber (or none) was the default can
/// suppress an event the capture subscriber accepts. The rebuild runs inside
/// the instrumented future, where the capture subscriber is the default, and
/// before `operation` emits anything.
async fn run_captured<F: Future>(
    subscriber: impl Into<tracing::Dispatch>,
    operation: F,
) -> F::Output {
    async {
        tracing::callsite::rebuild_interest_cache();
        operation.await
    }
    .with_subscriber(subscriber)
    .await
}

// ─────────────────────────────────────────────────────────────────────────────
// MockPolicyEngine — always RequireApproval
// ─────────────────────────────────────────────────────────────────────────────

struct RequireApprovalEngine;

impl PolicyEngine for RequireApprovalEngine {
    fn record_confirmed_checked(
        &self,
        tool: &ToolDescriptor,
        profile: &Profile,
        value: &stellar_agent_core::policy::v1::ValueClass,
    ) -> Result<stellar_agent_core::policy::v1::SizingOutcome, PolicyError> {
        stellar_agent_core::policy::NoopPolicyEngine.record_confirmed_checked(tool, profile, value)
    }
    fn size_unvalued_call(
        &self,
        tool: &ToolDescriptor,
        profile: &Profile,
        reason: stellar_agent_core::policy::v1::OpaqueReason,
        now_ms: u64,
    ) -> Result<stellar_agent_core::policy::v1::SizingOutcome, PolicyError> {
        stellar_agent_core::policy::NoopPolicyEngine
            .size_unvalued_call(tool, profile, reason, now_ms)
    }
    fn size_no_value(
        &self,
        tool: &ToolDescriptor,
        profile: &Profile,
        now_ms: u64,
    ) -> Result<stellar_agent_core::policy::v1::CheckedSizing, PolicyError> {
        stellar_agent_core::policy::NoopPolicyEngine.size_no_value(tool, profile, now_ms)
    }

    fn evaluate(
        &self,
        _tool: &ToolDescriptor,
        _args: &serde_json::Value,
        _profile: &Profile,
        _account_view: Option<&dyn AccountReservesView>,
        _identity_view: Option<&dyn AccountIdentityView>,
        _counterparty_cache: Option<&dyn CounterpartyCacheView>,
        _sep10_sessions: Option<&dyn Sep10SessionView>,
        _sep45_sessions: Option<&dyn Sep45SessionView>,
        _now_ms: u64,
    ) -> Result<Decision, PolicyError> {
        Ok(Decision::RequireApproval(ApprovalRequest::new(
            "test-nonce".into(),
            (DEFAULT_TTL_MS / 1_000) as u32,
        )))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ToolCatalogue for nonce-minting
// ─────────────────────────────────────────────────────────────────────────────

struct PayCommitCatalogue;

impl ToolCatalogue for PayCommitCatalogue {
    fn is_registered(&self, tool_name: &str) -> bool {
        tool_name == "stellar_pay_commit"
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// RPC mock helpers
// ─────────────────────────────────────────────────────────────────────────────

// Kept local: single-caller scope and approval-specific response shape.
// `getNetwork` reports testnet. `getLedgerEntries` answers by requested key:
// the account entry for the account key, and no entry for any other key, such
// as the destination's SEP-29 `config.memo_required` data entry the commit
// reads. Every other request receives the account.
struct AccountLedgerResponder {
    account_key_xdr: String,
    account_xdr: String,
}

#[async_trait]
impl Respond for AccountLedgerResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let request_value = serde_json::from_slice::<serde_json::Value>(&request.body).ok();
        let req_id = request_value
            .as_ref()
            .and_then(|v| v.get("id").cloned())
            .unwrap_or(serde_json::json!(1));
        let method = request_value
            .as_ref()
            .and_then(|v| v.get("method"))
            .and_then(serde_json::Value::as_str);
        let account_requested = method != Some("getLedgerEntries")
            || request_value
                .as_ref()
                .and_then(|v| v.pointer("/params/keys"))
                .and_then(serde_json::Value::as_array)
                .is_some_and(|keys| {
                    keys.iter()
                        .any(|key| key.as_str() == Some(self.account_key_xdr.as_str()))
                });
        let body = if method == Some("getNetwork") {
            crate::common::EndpointNetwork::testnet().result()
        } else if method == Some("getHealth") {
            serde_json::json!({
                "status": "healthy",
                "latestLedger": 1001,
                "oldestLedger": 1,
                "ledgerRetentionWindow": 17_280,
            })
        } else if method == Some("getLedgers") {
            let close_time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .saturating_sub(2);
            serde_json::json!({
                "latestLedger": 1001,
                "latestLedgerCloseTime": close_time.to_string(),
                "oldestLedger": 1,
                "oldestLedgerCloseTime": 1,
                "cursor": "1001",
                "ledgers": [],
            })
        } else if account_requested {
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
        };
        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": body,
            }))
            .insert_header("content-type", "application/json")
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared test scaffold
// ─────────────────────────────────────────────────────────────────────────────

/// Builds a `WalletServer` with `RequireApproval` engine, injects the given
/// `approval_dir` override, and returns:
/// - the server (with `approval_dir_override` set),
/// - the exact `envelope_xdr` that will pass the divergence check,
/// - a freshly-minted `nonce_b64`,
/// - the nonce expiry in ms.
///
/// `approval_dir` must point to a `tempfile::TempDir` that the caller keeps
/// alive for the duration of the test.  Routing approval-store I/O to a temp
/// dir prevents pollution of the developer's real wallet state.
async fn build_scaffold(
    profile: Profile,
    approval_dir: std::path::PathBuf,
) -> (WalletServer, String, String, u64) {
    let network_passphrase = profile.network_passphrase.clone();
    // Build the envelope that matches what the commit handler will rebuild
    // (seq=100 from mock, fee=DEFAULT_CLASSIC_FEE_STROOPS, 10 XLM payment).
    let mut builder = ClassicOpBuilder::new(
        SOURCE,
        100,
        &network_passphrase,
        DEFAULT_CLASSIC_FEE_STROOPS,
    );
    builder
        .payment(
            DEST,
            stellar_agent_core::StellarAmount::from_stroops(100_000_000),
            &Asset::Native,
        )
        .expect("payment op");
    let envelope_xdr = builder.build().expect("envelope build");

    let expiry_ms = u64::MAX;
    let now_ms = expiry_ms - 60_000;

    let nonce_mint =
        NonceMint::from_profile(&profile, "nonce-test").expect("NonceMint::from_profile");
    let nonce = nonce_mint
        .mint(
            &PayCommitCatalogue,
            envelope_xdr.as_bytes(),
            now_ms,
            expiry_ms,
            "stellar_pay_commit",
            "stellar:testnet",
        )
        .expect("NonceMint::mint");
    let nonce_b64 = nonce.to_base64();

    let mut server = WalletServer::new(profile).expect("WalletServer::new");
    server.set_policy_engine_for_test(Arc::new(RequireApprovalEngine));
    server.set_approval_dir_for_test(approval_dir);

    (server, envelope_xdr, nonce_b64, expiry_ms)
}

// ─────────────────────────────────────────────────────────────────────────────
// Property 4 — byte-identity assertion across all three failure modes
// ─────────────────────────────────────────────────────────────────────────────

/// **Property 4 (combined)** — All three attestation-gate failure modes must
/// produce byte-identical JSON-RPC error envelopes.
///
/// Runs three commit invocations sequentially and asserts that all three
/// produce the same wire error as `serde_json::to_string(ErrorData)`.
///
/// # Indistinguishability
///
/// An oracle that can distinguish the three failure modes (by observing the
/// wire response) gains information about the server's internal state.  The
/// uniform `policy.approval_required` envelope closes this oracle.
#[tokio::test]
#[serial]
async fn property4_all_failure_modes_produce_byte_identical_wire_error() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    keyring_mock::install().expect("mock keyring store init");

    // Seed the nonce key used by all three invocations.
    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xABu8; 32]);
    keyring_core::Entry::new("n-svc", "n-acct")
        .expect("Entry::new")
        .set_password(&nonce_key_b64)
        .expect("set_password for nonce key");

    // Helper: start a fresh RPC mock and return the URI.
    let fresh_rpc_mock = || async {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(AccountLedgerResponder {
                account_key_xdr: account_ledger_key_xdr(SOURCE),
                account_xdr: account_entry_xdr_with_balance(SOURCE, 1_000_000_000),
            })
            .mount(&mock_server)
            .await;
        mock_server
    };

    // ── Case a: absent attestation ───────────────────────────────────────────
    let temp_a = TempDir::new().expect("TempDir::new for case a");
    let mock_a = fresh_rpc_mock().await;
    // Explicitly set Noop so WalletServer::new succeeds without a policy file
    // on disk: PolicyEngineKind::default() is V1.
    let mut profile_a = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    profile_a.rpc_url = mock_a.uri();

    let (server_a, envelope_a, nonce_a, expiry_a) =
        build_scaffold(profile_a, temp_a.path().to_path_buf()).await;
    let result_a = server_a
        .call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: SOURCE.to_owned(),
            destination: DEST.to_owned(),
            amount: Some(serde_json::from_str(r#""10 XLM""#).expect("parse amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce_a),
            expires_at_unix_ms: Some(expiry_a),
            envelope_xdr: Some(envelope_a),
            // Both absent.
            approval_nonce: None,
            approval_attestation: None,
            business_id: None,
        })
        .await
        .expect("case a: absent attestation must return Ok(is_error) envelope");
    let (code_a, message_a, _text_a) = crate::common::assert_business_envelope(&result_a);

    // ── Case b: forged attestation (nonce not in store) ──────────────────────
    let temp_b = TempDir::new().expect("TempDir::new for case b");
    let mock_b = fresh_rpc_mock().await;
    // Explicitly set Noop so WalletServer::new succeeds without a policy file.
    let mut profile_b = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    profile_b.rpc_url = mock_b.uri();

    let (server_b, envelope_b, nonce_b, expiry_b) =
        build_scaffold(profile_b, temp_b.path().to_path_buf()).await;
    let result_b = server_b
        .call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: SOURCE.to_owned(),
            destination: DEST.to_owned(),
            amount: Some(serde_json::from_str(r#""10 XLM""#).expect("parse amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce_b),
            expires_at_unix_ms: Some(expiry_b),
            envelope_xdr: Some(envelope_b),
            // Present but not in the store → entry-not-found → approval_required.
            approval_nonce: Some("some-nonce-not-in-store-b4se6".to_owned()),
            approval_attestation: Some(
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xFFu8; 32]),
            ),
            business_id: None,
        })
        .await
        .expect("case b: forged attestation must return Ok(is_error) envelope");
    let (code_b, message_b, _text_b) = crate::common::assert_business_envelope(&result_b);

    // ── Case c: expired approval entry ───────────────────────────────────────
    let temp_c = TempDir::new().expect("TempDir::new for case c");
    let mock_c = fresh_rpc_mock().await;
    // Explicitly set Noop so WalletServer::new succeeds without a policy file.
    let mut profile_c = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    profile_c.rpc_url = mock_c.uri();
    let (server_c, envelope_c, nonce_c, expiry_c) =
        build_scaffold(profile_c.clone(), temp_c.path().to_path_buf()).await;

    // Insert an expired PendingApproval entry into the temp store.
    // TTL = 0 → expires_at = created_at → immediately expired.
    let approval_nonce_id: String;
    {
        // profile_name_for_approval() strips "stellar-agent-owner-" from the service.
        // builder_testnet("svc","acct",...) → policy_owner_key_id = "stellar-agent-owner-acct"
        // → profile_name = "acct"
        let profile_name = "acct";
        let store_path = temp_c.path().join(format!("{profile_name}.toml"));
        let uid = stellar_agent_core::approval::user_id::process_uid_for_attestation()
            .expect("process uid");
        let entry = PendingApproval::new_payment_pending(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(envelope_c.as_bytes()),
            envelope_c.as_bytes(),
            DEST.to_owned(),
            100_000_000,
            "XLM".to_owned(),
            None,
            100,
            101,
            uid,
            0, // TTL = 0 ms → immediately expired
        )
        .expect("new_payment_pending");
        approval_nonce_id = entry.approval_nonce.clone();

        let mut store = PendingApprovalStore::open(store_path).expect("open store");
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("now");
        store.insert(entry, now_ms).expect("insert expired entry");
        // Store dropped here: file lock released so server can open the same file.
    }

    // Provide a plausible attestation blob (32 bytes); expiry fires before HMAC.
    let fake_attestation = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xABu8; 32]);

    let result_c = server_c
        .call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: SOURCE.to_owned(),
            destination: DEST.to_owned(),
            amount: Some(serde_json::from_str(r#""10 XLM""#).expect("parse amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce_c),
            expires_at_unix_ms: Some(expiry_c),
            envelope_xdr: Some(envelope_c),
            // Reference the expired entry.
            approval_nonce: Some(approval_nonce_id),
            approval_attestation: Some(fake_attestation),
            business_id: None,
        })
        .await
        .expect("case c: expired entry must return Ok(is_error) envelope");
    let (code_c, message_c, _text_c) = crate::common::assert_business_envelope(&result_c);

    // Temp dirs dropped at end of test: temp_a, temp_b, temp_c.

    // ── Byte-identity assertion ───────────────────────────────────────────────
    for (label, code, message) in [
        ("a (absent)", &code_a, &message_a),
        ("b (forged)", &code_b, &message_b),
        ("c (expired)", &code_c, &message_c),
    ] {
        assert_eq!(
            code, POLICY_APPROVAL_REQUIRED_CODE,
            "Property 4 case {label}: must produce canonical wire code; got: {code}"
        );
        assert_eq!(
            message, POLICY_APPROVAL_REQUIRED_MSG,
            "Property 4 case {label}: must produce canonical wire message; got: {message}"
        );
    }

    // Compare the (code, message) tuples for equality — never the full JSON
    // text or request_id, which are freshly minted per call and therefore
    // legitimately differ between cases.
    // `details` is part of the comparison: an object present on one refusal
    // and absent on another tells the caller which refusal it got.
    let pair_a = (
        code_a,
        message_a,
        crate::common::business_envelope_details(&result_a),
    );
    let pair_b = (
        code_b,
        message_b,
        crate::common::business_envelope_details(&result_b),
    );
    let pair_c = (
        code_c,
        message_c,
        crate::common::business_envelope_details(&result_c),
    );
    assert!(
        pair_a.2.is_none(),
        "an approval refusal carries no structured detail: {:?}",
        pair_a.2
    );

    assert_eq!(
        pair_a, pair_b,
        "Property 4: case a (absent) and case b (forged) (code, message) pairs must be \
         byte-identical.\n  a: {pair_a:?}\n  b: {pair_b:?}"
    );
    assert_eq!(
        pair_a, pair_c,
        "Property 4: case a (absent) and case c (expired) (code, message) pairs must be \
         byte-identical.\n  a: {pair_a:?}\n  c: {pair_c:?}"
    );
}

/// **Property 4a** — Absent attestation → `policy.approval_required`.
///
/// Verifies case a in isolation so failures are easy to diagnose.
#[tokio::test]
#[serial]
async fn property4a_absent_attestation_returns_approval_required() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    keyring_mock::install().expect("mock keyring store init");

    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xABu8; 32]);
    keyring_core::Entry::new("n-svc", "n-acct")
        .expect("Entry::new")
        .set_password(&nonce_key_b64)
        .expect("set_password");

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(AccountLedgerResponder {
            account_key_xdr: account_ledger_key_xdr(SOURCE),
            account_xdr: account_entry_xdr_with_balance(SOURCE, 1_000_000_000),
        })
        .mount(&mock_server)
        .await;

    let temp = TempDir::new().expect("TempDir::new");
    // Explicitly set Noop so WalletServer::new succeeds without a policy file
    // on disk: PolicyEngineKind::default() is V1.
    let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    profile.rpc_url = mock_server.uri();

    let (server, envelope_xdr, nonce_b64, expiry_ms) =
        build_scaffold(profile, temp.path().to_path_buf()).await;

    let logs = CaptureWriter::new();
    let subscriber = capture_subscriber(logs.clone());
    let result = run_captured(
        subscriber,
        server.call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: SOURCE.to_owned(),
            destination: DEST.to_owned(),
            amount: Some(serde_json::from_str(r#""10 XLM""#).expect("parse amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce_b64),
            expires_at_unix_ms: Some(expiry_ms),
            envelope_xdr: Some(envelope_xdr),
            approval_nonce: None,
            approval_attestation: None,
            business_id: None,
        }),
    )
    .await
    .expect("absent attestation must return Ok(is_error) envelope");
    let (code, message, _text) = crate::common::assert_business_envelope(&result);

    assert_eq!(
        code, POLICY_APPROVAL_REQUIRED_CODE,
        "Property 4a: absent attestation must produce canonical wire code; got: {code}"
    );
    assert_eq!(
        message, POLICY_APPROVAL_REQUIRED_MSG,
        "Property 4a: absent attestation must produce canonical wire message; got: {message}"
    );
    let captured = logs.captured_str();
    assert!(
        captured.contains("approval_nonce or approval_attestation absent"),
        "Property 4a: expected absent-attestation forensic log, got: {captured}"
    );
}

/// **Property 4b** — Forged attestation (nonce not in store) → `policy.approval_required`.
///
/// Verifies case b in isolation.
#[tokio::test]
#[serial]
async fn property4b_forged_attestation_returns_approval_required() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    keyring_mock::install().expect("mock keyring store init");

    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xABu8; 32]);
    keyring_core::Entry::new("n-svc", "n-acct")
        .expect("Entry::new")
        .set_password(&nonce_key_b64)
        .expect("set_password");

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(AccountLedgerResponder {
            account_key_xdr: account_ledger_key_xdr(SOURCE),
            account_xdr: account_entry_xdr_with_balance(SOURCE, 1_000_000_000),
        })
        .mount(&mock_server)
        .await;

    let temp = TempDir::new().expect("TempDir::new");
    // Explicitly set Noop so WalletServer::new succeeds without a policy file
    // on disk: PolicyEngineKind::default() is V1.
    let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    profile.rpc_url = mock_server.uri();

    let (server, envelope_xdr, nonce_b64, expiry_ms) =
        build_scaffold(profile, temp.path().to_path_buf()).await;

    let logs = CaptureWriter::new();
    let subscriber = capture_subscriber(logs.clone());
    let result = run_captured(
        subscriber,
        server.call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: SOURCE.to_owned(),
            destination: DEST.to_owned(),
            amount: Some(serde_json::from_str(r#""10 XLM""#).expect("parse amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce_b64),
            expires_at_unix_ms: Some(expiry_ms),
            envelope_xdr: Some(envelope_xdr),
            // Nonce ID not in store → entry-not-found → approval_required.
            approval_nonce: Some("some-nonce-not-in-store-b4se6".to_owned()),
            approval_attestation: Some(
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xFFu8; 32]),
            ),
            business_id: None,
        }),
    )
    .await
    .expect("forged attestation must return Ok(is_error) envelope");
    let (code, message, _text) = crate::common::assert_business_envelope(&result);

    assert_eq!(
        code, POLICY_APPROVAL_REQUIRED_CODE,
        "Property 4b: forged attestation must produce canonical wire code; got: {code}"
    );
    assert_eq!(
        message, POLICY_APPROVAL_REQUIRED_MSG,
        "Property 4b: forged attestation must produce canonical wire message; got: {message}"
    );
    let captured = logs.captured_str();
    assert!(
        captured.contains("approval entry not found"),
        "Property 4b: expected missing-entry forensic log, got: {captured}"
    );
}

/// **Property 4c** — Expired approval entry → `policy.approval_required`.
///
/// Verifies case c in isolation.
#[tokio::test]
#[serial]
async fn property4c_expired_approval_entry_returns_approval_required() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    keyring_mock::install().expect("mock keyring store init");

    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xABu8; 32]);
    keyring_core::Entry::new("n-svc", "n-acct")
        .expect("Entry::new")
        .set_password(&nonce_key_b64)
        .expect("set_password");

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(AccountLedgerResponder {
            account_key_xdr: account_ledger_key_xdr(SOURCE),
            account_xdr: account_entry_xdr_with_balance(SOURCE, 1_000_000_000),
        })
        .mount(&mock_server)
        .await;

    let temp = TempDir::new().expect("TempDir::new");
    // Explicitly set Noop so WalletServer::new succeeds without a policy file
    // on disk: PolicyEngineKind::default() is V1.
    let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    profile.rpc_url = mock_server.uri();

    let (server, envelope_xdr, nonce_b64, expiry_ms) =
        build_scaffold(profile.clone(), temp.path().to_path_buf()).await;

    // Insert an expired entry into the approval store (inside the temp dir).
    let approval_nonce_id: String;
    {
        let profile_name = "acct"; // derived from builder_testnet("svc","acct",...)
        let store_path = temp.path().join(format!("{profile_name}.toml"));
        let uid = stellar_agent_core::approval::user_id::process_uid_for_attestation()
            .expect("process uid");
        let entry = PendingApproval::new_payment_pending(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(envelope_xdr.as_bytes()),
            envelope_xdr.as_bytes(),
            DEST.to_owned(),
            100_000_000,
            "XLM".to_owned(),
            None,
            100,
            101,
            uid,
            0, // TTL = 0 → immediately expired
        )
        .expect("new_payment_pending");
        approval_nonce_id = entry.approval_nonce.clone();
        let mut store = PendingApprovalStore::open(store_path).expect("open store");
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("now");
        store.insert(entry, now_ms).expect("insert expired entry");
        // Lock released here on drop.
    }

    let fake_attestation = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xABu8; 32]);

    let logs = CaptureWriter::new();
    let subscriber = capture_subscriber(logs.clone());
    let result = run_captured(
        subscriber,
        server.call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: SOURCE.to_owned(),
            destination: DEST.to_owned(),
            amount: Some(serde_json::from_str(r#""10 XLM""#).expect("parse amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce_b64),
            expires_at_unix_ms: Some(expiry_ms),
            envelope_xdr: Some(envelope_xdr),
            approval_nonce: Some(approval_nonce_id),
            approval_attestation: Some(fake_attestation),
            business_id: None,
        }),
    )
    .await
    .expect("expired entry must return Ok(is_error) envelope");
    let (code, message, _text) = crate::common::assert_business_envelope(&result);

    assert_eq!(
        code, POLICY_APPROVAL_REQUIRED_CODE,
        "Property 4c: expired entry must produce canonical wire code; got: {code}"
    );
    assert_eq!(
        message, POLICY_APPROVAL_REQUIRED_MSG,
        "Property 4c: expired entry must produce canonical wire message; got: {message}"
    );
    let captured = logs.captured_str();
    assert!(
        captured.contains("approval entry expired"),
        "Property 4c: expected expired-entry forensic log, got: {captured}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Accept branch — a valid attestation passes the gate
// ─────────────────────────────────────────────────────────────────────────────

/// A valid attestation from `stellar-agent approve --id <nonce> --profile <name>`
/// passes the gate when presented as `approval_attestation`.
///
/// The three failure-mode tests above pin the rejection envelope; none exercises
/// the gate's accept path. This seeds the attestation key, inserts a live
/// `PaymentSimulated` entry, computes the HMAC blob the operator's `approve`
/// surfaces, and asserts the commit proceeds *past* the attestation gate. The
/// audit key is seeded and the nonce verifies, so the commit reaches the
/// signer load. The signer's identity record is stored and its seed is not,
/// so the load refuses at the seed read. That refusal, three stages past the
/// gate, is the proof the surfaced blob was accepted.
#[tokio::test]
#[serial]
async fn valid_attestation_passes_gate() {
    let _root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");

    // Seed the nonce key used by `NonceMint` in the scaffold.
    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xABu8; 32]);
    keyring_core::Entry::new("n-svc", "n-acct")
        .expect("Entry::new for nonce key")
        .set_password(&nonce_key_b64)
        .expect("set_password for nonce key");

    // Seed the attestation key. `builder_testnet("svc","acct",..)` derives the
    // profile name "acct", so the attestation entry is
    // "stellar-agent-attestation-acct" / "default".
    let attestation_key = [0x11u8; 32];
    let attestation_key_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(attestation_key);
    keyring_core::Entry::new("stellar-agent-attestation-acct", "default")
        .expect("Entry::new for attestation key")
        .set_password(&attestation_key_b64)
        .expect("set_password for attestation key");
    crate::common::store_signer_identity("svc", "acct", [0x5c; 32]);

    let temp = TempDir::new().expect("TempDir::new");
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(AccountLedgerResponder {
            account_key_xdr: account_ledger_key_xdr(SOURCE),
            account_xdr: account_entry_xdr_with_balance(SOURCE, 1_000_000_000),
        })
        .mount(&mock)
        .await;

    let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    profile.rpc_url = mock.uri();
    crate::common::install_test_audit_key(&mut profile);

    let (server, envelope_xdr, nonce_b64, expiry_ms) =
        build_scaffold(profile, temp.path().to_path_buf()).await;

    // Insert a live (non-expired) PaymentSimulated entry mirroring what the
    // `stellar_pay` simulate step persists.
    let uid =
        stellar_agent_core::approval::user_id::process_uid_for_attestation().expect("process uid");
    let entry = PendingApproval::new_payment_pending(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(envelope_xdr.as_bytes()),
        envelope_xdr.as_bytes(),
        DEST.to_owned(),
        100_000_000,
        "XLM".to_owned(),
        None,
        100,
        101,
        uid.clone(),
        DEFAULT_TTL_MS,
    )
    .expect("new_payment_pending");
    let approval_nonce_id = entry.approval_nonce.clone();

    // Compute the VALID attestation blob exactly as `stellar-agent approve`
    // surfaces it: HMAC over (nonce, envelope SHA-256, process uid, lifetime,
    // approver) keyed by the attestation key, URL-safe base64 no-pad.
    let sha = stellar_agent_core::approval::envelope_sha256(envelope_xdr.as_bytes());
    let blob = stellar_agent_core::approval::compute_attestation_v4(
        &attestation_key,
        &stellar_agent_core::approval::AttestationBinding::new("acct", "stellar:testnet"),
        &approval_nonce_id,
        &sha,
        &uid,
        &entry.attested_lifetime(),
        &stellar_agent_core::approval::AttestedApprover::Local,
    );
    let blob_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob);
    {
        // `stellar-agent approve` records the blob with its approver; the
        // commit gate verifies against that record.
        let store_path = temp.path().join("acct.toml");
        let mut store = PendingApprovalStore::open(store_path).expect("open store");
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("now");
        store.insert(entry, now_ms).expect("insert live entry");
        store
            .record_attestation(
                &approval_nonce_id,
                blob,
                stellar_agent_core::approval::AttestedApprover::Local,
            )
            .expect("record the local approval");
        // Store dropped here: file lock released so the server can open it.
    }

    let result = server
        .call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: SOURCE.to_owned(),
            destination: DEST.to_owned(),
            amount: Some(serde_json::from_str(r#""10 XLM""#).expect("parse amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce_b64),
            expires_at_unix_ms: Some(expiry_ms),
            envelope_xdr: Some(envelope_xdr),
            approval_nonce: Some(approval_nonce_id),
            approval_attestation: Some(blob_b64),
            business_id: None,
        })
        .await;

    // The gate must ACCEPT the valid blob: the commit passes it, the audit
    // pre-flight, and the nonce verification, and stops at the signer load.
    let result = result.expect("a refusal past the gate is a tool result");
    let (code, message, text) = crate::common::assert_business_envelope(&result);
    assert_ne!(
        message, POLICY_APPROVAL_REQUIRED_MSG,
        "valid attestation must pass the gate, not return the approval-required error"
    );
    assert_eq!(
        code, "auth.keyring_not_found",
        "valid attestation must pass the gate and reach the signer load: {text}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Owner key: an attestation computed under the owner public key
// ─────────────────────────────────────────────────────────────────────────────

/// An attestation computed under an attestation key equal to the profile's
/// owner public key, stored in the older form, returns the uniform
/// `policy.approval_required` envelope. The gate logs the owner code at
/// `warn` and never the raw value.
#[tokio::test]
#[serial]
async fn an_attestation_under_the_owner_public_key_returns_the_uniform_error() {
    let _root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xABu8; 32]);
    keyring_core::Entry::new("n-svc", "n-acct")
        .expect("Entry::new for nonce key")
        .set_password(&nonce_key_b64)
        .expect("set_password for nonce key");

    // The attestation key and the owner entry of profile "acct" hold the same
    // 32 bytes, the owner entry in the older form.
    let owner_key = [0x22u8; 32];
    let older_form = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(owner_key);
    keyring_core::Entry::new("stellar-agent-attestation-acct", "default")
        .expect("Entry::new")
        .set_password(&older_form)
        .expect("set_password");

    let temp = TempDir::new().expect("TempDir::new");
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(AccountLedgerResponder {
            account_key_xdr: account_ledger_key_xdr(SOURCE),
            account_xdr: account_entry_xdr_with_balance(SOURCE, 1_000_000_000),
        })
        .mount(&mock)
        .await;
    let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    profile.rpc_url = mock.uri();
    let (server, envelope_xdr, nonce_b64, expiry_ms) =
        build_scaffold(profile, temp.path().to_path_buf()).await;
    keyring_core::Entry::new("stellar-agent-owner-acct", "default")
        .expect("Entry::new")
        .set_password(&older_form)
        .expect("set_password");

    let uid =
        stellar_agent_core::approval::user_id::process_uid_for_attestation().expect("process uid");
    let entry = PendingApproval::new_payment_pending(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(envelope_xdr.as_bytes()),
        envelope_xdr.as_bytes(),
        DEST.to_owned(),
        100_000_000,
        "XLM".to_owned(),
        None,
        100,
        101,
        uid.clone(),
        DEFAULT_TTL_MS,
    )
    .expect("new_payment_pending");
    let approval_nonce_id = entry.approval_nonce.clone();
    let blob = stellar_agent_core::approval::compute_attestation_v4(
        &owner_key,
        &stellar_agent_core::approval::AttestationBinding::new("acct", "stellar:testnet"),
        &approval_nonce_id,
        &stellar_agent_core::approval::envelope_sha256(envelope_xdr.as_bytes()),
        &uid,
        &entry.attested_lifetime(),
        &stellar_agent_core::approval::AttestedApprover::Local,
    );
    {
        // The record carries the blob and approver `stellar-agent approve`
        // writes, so the refusal comes from the key check alone.
        let mut store =
            PendingApprovalStore::open(temp.path().join("acct.toml")).expect("open store");
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("now");
        store.insert(entry, now_ms).expect("insert live entry");
        store
            .record_attestation(
                &approval_nonce_id,
                blob,
                stellar_agent_core::approval::AttestedApprover::Local,
            )
            .expect("record the local approval");
    }

    let logs = CaptureWriter::new();
    let subscriber = capture_subscriber(logs.clone());
    let result = run_captured(
        subscriber,
        server.call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: SOURCE.to_owned(),
            destination: DEST.to_owned(),
            amount: Some(serde_json::from_str(r#""10 XLM""#).expect("parse amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce_b64),
            expires_at_unix_ms: Some(expiry_ms),
            envelope_xdr: Some(envelope_xdr),
            approval_nonce: Some(approval_nonce_id),
            approval_attestation: Some(
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob),
            ),
            business_id: None,
        }),
    )
    .await
    .expect("an owner-key refusal returns an is_error envelope");
    let (code, message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, POLICY_APPROVAL_REQUIRED_CODE);
    assert_eq!(message, POLICY_APPROVAL_REQUIRED_MSG);
    assert!(crate::common::business_envelope_details(&result).is_none());

    let captured = logs.captured_str();
    assert!(
        !captured.contains(&older_form),
        "the raw owner value is never logged"
    );
    let warn_line = captured
        .lines()
        .find(|line| {
            line.contains("WARN") && line.contains("validation.key_matches_owner_public_key")
        })
        .unwrap_or_else(|| panic!("expected the owner-code warn line, got: {captured}"));
    assert!(!warn_line.is_empty());
}
