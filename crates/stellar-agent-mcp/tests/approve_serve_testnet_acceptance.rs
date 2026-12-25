//! Testnet acceptance: the `approve serve` loopback HTTP inbox drives a real
//! payment approve/reject decision through to `stellar_pay_commit`.
//!
//! Mirrors `pay_commit_testnet_acceptance.rs` for the simulate → commit spine,
//! but the operator's decision is taken over real HTTP against the
//! `stellar-agent-approval-ui` server instead of hand-recomputing the HMAC
//! attestation: `stellar_pay` (under a `RequireApproval` policy) persists the
//! pending entry exactly as production does, the approval-inbox server is
//! started against the same store + attestation key, and a `reqwest` client
//! drives the bootstrap → session cookie and session proof → CSRF →
//! approve/reject flow a browser would. A signed, verified fixture policy
//! binds each pending entry for recovery; a direct preparation queues a new
//! payment approval only under one.
//!
//! Gated behind the `testnet-acceptance` feature flag:
//!
//! ```text
//! cargo test -p stellar-agent-mcp --features testnet-acceptance \
//!   --test approve_serve_testnet_acceptance
//! ```

#![cfg(feature = "testnet-acceptance")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in testnet acceptance tests"
)]

use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use serial_test::serial;
use stellar_agent_approval_ui::{DecisionContext, ServeConfig, start_serve};
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::policy::v1::{
    AccountIdentityView, AccountReservesView, CounterpartyCacheView, Sep10SessionView,
    Sep45SessionView,
};
use stellar_agent_core::policy::{
    ApprovalRequest, Decision, PolicyEngine, PolicyError, ToolDescriptor,
};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::server::{StellarPayArgs, StellarPayCommitArgs, WalletServer};
use stellar_agent_network::{AssetType, StellarRpcClient, fetch_account};
use stellar_agent_test_support::keyring_mock;
use tempfile::TempDir;
use zeroize::Zeroizing;

#[path = "common/consent_record.rs"]
mod consent_record;

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

const TESTNET_RPC_URL: &str = "https://soroban-testnet.stellar.org";
const TESTNET_FRIENDBOT_URL: &str = "https://friendbot.stellar.org";
const TESTNET_CHAIN_ID: &str = "stellar:testnet";
const FEE_STROOPS: u32 = 100_000;
const PAYMENT_STROOPS: i64 = 10_000_000; // 1 XLM

/// A signed, verified allow-all policy for `server`'s approval profile.
///
/// A direct `stellar_pay` preparation queues a new payment approval only
/// under a verified policy, which binds the entry for recovery. The
/// synthetic engine set through `set_policy_engine_for_test` carries none,
/// so each scenario supplies this one through
/// `set_payment_recovery_policy_for_test`.
///
/// This target keeps its own copy of the fixture in `tests/common/mod.rs`:
/// `mod common;` would compile the shared module's child-process tests into
/// this live target.
fn payment_recovery_policy(
    server: &WalletServer,
) -> stellar_agent_core::protected::verified_policy::VerifiedPolicy {
    use stellar_agent_core::policy::v1::{
        PolicyStateStore,
        verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
    };
    let dir = tempfile::tempdir().expect("fixture policy directory");
    let path = dir.path().join("policy.toml");
    let name = server.profile_name_for_approval();
    let body = format!(
        "version = 1\nscope = \"profile:{name}\"\n[[rules]]\nmatch = {{ tool = \"*\", chain = \"*\" }}\ncriteria = []\ndecision = \"allow\"\n"
    );
    let profile = Profile::builder_testnet("fixture", "signer", "fixture", "nonce").build();
    let owner = ed25519_dalek::SigningKey::from_bytes(&[61; 32]);
    std::fs::write(
        &path,
        stellar_agent_core::approval::protected_fixtures::signed_policy_text(&body, &owner),
    )
    .expect("signed fixture policy");
    load_verified_policy(
        &PolicyLoad {
            path: &path,
            profile: &profile,
            profile_name: &name,
            owner_pubkey: &owner.verifying_key().to_bytes(),
            owner_source: OwnerKeySource::Keyring,
            window_path: &dir.path().join("window"),
        },
        PolicyStateStore::new(),
        PinMode::CompareOnly,
    )
    .expect("fixture signature verifies")
}

// ─────────────────────────────────────────────────────────────────────────────
// RequireApproval engine — forces the simulate call to park a pending entry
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
            "approve-serve-testnet-approval".into(),
            600,
        )))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

fn fresh_keypair() -> (String, Zeroizing<[u8; 32]>) {
    let signing_key = SigningKey::from_bytes(&{
        let mut bytes = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
        bytes
    });
    let g_strkey = stellar_strkey::ed25519::PublicKey(signing_key.verifying_key().to_bytes())
        .to_string()
        .as_str()
        .to_owned();
    (g_strkey, Zeroizing::new(signing_key.to_bytes()))
}

async fn fund_via_friendbot(g_strkey: &str) {
    let url = format!("{TESTNET_FRIENDBOT_URL}?addr={g_strkey}");
    stellar_agent_test_support::testnet_helpers::friendbot_fund(&url)
        .await
        .expect("Friendbot funds the account");
}

/// Polls RPC until the freshly-funded account is queryable, tolerating
/// Friendbot/RPC eventual consistency.
async fn wait_until_queryable(g_strkey: &str) {
    let client = StellarRpcClient::new(TESTNET_RPC_URL).expect("RPC client");
    for _ in 0..30 {
        if fetch_account(&client, g_strkey, &[]).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("funded account {g_strkey} did not become RPC-queryable in time");
}

/// The account's current native (XLM) balance, in stroops.
async fn native_balance_stroops(g_strkey: &str) -> i64 {
    let client = StellarRpcClient::new(TESTNET_RPC_URL).expect("RPC client");
    let view = fetch_account(&client, g_strkey, &[])
        .await
        .expect("fetch_account must succeed for a funded, queryable account");
    view.balances
        .iter()
        .find(|b| b.asset.asset_type == AssetType::Native)
        .map(|b| b.balance_stroops().expect("native balance parses"))
        .unwrap_or(0)
}

fn result_json(result: &rmcp::model::CallToolResult) -> serde_json::Value {
    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .expect("tool result must carry text content");
    serde_json::from_str(text).expect("tool result text must be valid JSON")
}

fn seed_keyring(profile: &Profile, seed: &Zeroizing<[u8; 32]>, attestation_key: &[u8; 32]) {
    // Signing key.
    let signer_ref = &profile.mcp_signer_default;
    let s_strkey = stellar_strkey::ed25519::PrivateKey::from_payload(seed.as_ref())
        .expect("32-byte seed encodes as S-strkey")
        .as_unredacted()
        .to_string();
    keyring_core::Entry::new(&signer_ref.service, &signer_ref.account)
        .expect("signer keyring entry")
        .set_password(&s_strkey)
        .expect("set signing key");
    // The identity record an enrollment stores beside the seed.
    stellar_agent_network::keyring::write_keyring_string(
        &stellar_agent_core::profile::schema::signer_identity_entry_ref(signer_ref),
        &stellar_agent_core::profile::signer_identity::SignerIdentityRecord::agent(
            ed25519_dalek::SigningKey::from_bytes(seed)
                .verifying_key()
                .to_bytes(),
            stellar_agent_core::profile::name::profile_name_for_approval(profile),
            profile.chain_id,
        )
        .render()
        .expect("an agent record renders"),
    )
    .expect("set identity record");

    // Nonce key.
    let nonce_ref = &profile.mcp_nonce_key_alias;
    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42u8; 32]);
    keyring_core::Entry::new(&nonce_ref.service, &nonce_ref.account)
        .expect("nonce keyring entry")
        .set_password(&nonce_key_b64)
        .expect("set nonce key");

    // Attestation key.
    let attest_ref = &profile.attestation_key_id;
    let attest_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(attestation_key);
    keyring_core::Entry::new(&attest_ref.service, &attest_ref.account)
        .expect("attestation keyring entry")
        .set_password(&attest_key_b64)
        .expect("set attestation key");

    // Audit chain-root key. Signing verbs prove the keyed audit writer
    // acquirable before any signing (audit.chain_key_unavailable otherwise),
    // so every profile that signs or submits in these scenarios needs the
    // key minted. Each test uses a unique per-account profile name, so a
    // fixed key cannot collide across the process-lifetime writer registry.
    let audit_ref = &profile.audit_log_hash_chain_key_id;
    let audit_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x37u8; 32]);
    keyring_core::Entry::new(&audit_ref.service, &audit_ref.account)
        .expect("audit chain-root keyring entry")
        .set_password(&audit_key_b64)
        .expect("set audit chain-root key");
}

/// Extracts and parses the `<script type="application/json" id="{id}">...` data
/// island embedded by the approval-inbox HTML pages.
fn extract_json_island(html: &str, id: &str) -> serde_json::Value {
    let start_marker = format!("id=\"{id}\">");
    let start = html
        .find(&start_marker)
        .unwrap_or_else(|| panic!("data island '{id}' must be present in the page"))
        + start_marker.len();
    let rest = &html[start..];
    let end = rest
        .find("</script>")
        .expect("data island must be closed by </script>");
    serde_json::from_str(&rest[..end]).expect("data island must be valid JSON")
}

/// Builds and starts an approval-inbox server pointed at the same profile
/// store path and attestation key the `WalletServer` used, plus a fresh
/// tempdir-scoped audit log. Returns the handle, the base URL, and the
/// notification-count receiver (kept alive so watcher sends never error).
async fn start_serve_for_profile(
    server: &WalletServer,
    profile: &Profile,
    approval_dir: &TempDir,
) -> (
    stellar_agent_approval_ui::ServeHandle,
    String,
    tokio::sync::mpsc::UnboundedReceiver<usize>,
) {
    let profile_name = server.profile_name_for_approval();
    let store_path = approval_dir.path().join(format!("{profile_name}.toml"));
    let audit_path = approval_dir.path().join("audit.log");
    let audit_writer = Arc::new(StdMutex::new(
        AuditWriter::open(audit_path, None).expect("audit writer open"),
    ));
    let ctx = DecisionContext::new(
        stellar_agent_core::approval::ApprovalContext::from_profile(&profile_name, profile),
        store_path,
        profile.attestation_key_id.clone(),
        stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
            &profile_name,
            profile,
        ),
        stellar_agent_approval_ui::decision::shared_writer(audit_writer),
        None,
    )
    .with_consent_recording(Arc::new(consent_record::TestConsents::new(
        &profile_name,
        profile,
    )));
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    // notify_enabled = false: no OS toast side effects from an automated test.
    let config = ServeConfig::new(
        "127.0.0.1:0".parse().expect("loopback addr"),
        ctx,
        tx,
        false,
    );
    let handle = start_serve(config).await.expect("start_serve");
    let base = format!("http://127.0.0.1:{}", handle.local_addr().port());
    (handle, base, rx)
}

/// A `reqwest::Client` that does not auto-follow redirects, so every
/// response, the bootstrap exchange's `Set-Cookie` included, is observed
/// directly, the same posture the in-crate router tests take against the
/// assembled router.
fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("reqwest client")
}

/// The session a bootstrap exchange establishes: the `name=value` cookie
/// header and the session proof the bootstrap page hands its script.
struct Session {
    cookie: String,
    proof: String,
}

/// Performs the one-time bootstrap exchange and returns the session cookie
/// and the session proof.
async fn bootstrap_session(client: &reqwest::Client, bootstrap_url: &str) -> Session {
    let resp = client
        .get(bootstrap_url)
        .send()
        .await
        .expect("bootstrap GET must succeed");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "bootstrap exchange must return the session bootstrap page"
    );
    let cookie = resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .expect("bootstrap must set a session cookie")
        .to_str()
        .expect("cookie header is ASCII")
        .split(';')
        .next()
        .expect("cookie header carries a name=value pair")
        .trim()
        .to_owned();
    let page = resp.text().await.expect("bootstrap body is text");
    let island = extract_json_island(&page, "session-bootstrap-data");
    assert_eq!(island["next"], "/inbox");
    let proof = island["proof"]
        .as_str()
        .expect("the bootstrap page carries the session proof")
        .to_owned();
    Session { cookie, proof }
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 1: serve approve → commit submits on-chain
// ─────────────────────────────────────────────────────────────────────────────

/// Simulate under `RequireApproval` → operator approves via real HTTP against
/// `approve serve` → the surfaced attestation completes `stellar_pay_commit`
/// on the live testnet ledger.
#[tokio::test]
#[serial]
async fn t1_serve_approve_then_commit_on_testnet() {
    let storage_sandbox =
        stellar_agent_test_support::sandbox::StateSandbox::new().expect("storage sandbox");
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    keyring_mock::install().expect("mock keyring store init");

    let (payer_g, payer_seed) = fresh_keypair();
    let (dest_g, _dest_seed) = fresh_keypair();
    fund_via_friendbot(&payer_g).await;
    fund_via_friendbot(&dest_g).await;
    wait_until_queryable(&payer_g).await;
    wait_until_queryable(&dest_g).await;

    let dest_balance_before = native_balance_stroops(&dest_g).await;

    let attestation_key = [0x11u8; 32];
    let approval_dir = TempDir::new().expect("approval temp dir");

    let mut profile =
        Profile::builder_testnet("stellar-agent", &payer_g, "stellar-agent-nonce", &payer_g)
            .with_noop_engine()
            .build();
    profile.rpc_url = TESTNET_RPC_URL.to_owned();
    seed_keyring(&profile, &payer_seed, &attestation_key);

    let mut server = WalletServer::new(profile.clone()).expect("WalletServer::new");
    server.set_approval_dir_for_test(approval_dir.path().to_path_buf());
    server.set_policy_engine_for_test(Arc::new(RequireApprovalEngine));
    // A direct preparation queues a new payment approval only under a
    // signed, verified policy; the synthetic engine above carries none.
    server.set_payment_recovery_policy_for_test(payment_recovery_policy(&server));

    // ── 1. Simulate under RequireApproval: production persists the pending ──
    //    entry itself (WalletServer::persist_pay_pending_approval), exactly as
    //    a live `stellar_pay` call under an operator-configured policy would.
    let sim = server
        .call_stellar_pay(StellarPayArgs {
            chain_id: TESTNET_CHAIN_ID.to_owned(),
            source: payer_g.clone(),
            destination: dest_g.clone(),
            amount: Some(serde_json::from_str(r#""1 XLM""#).expect("amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            classic_base: Some(FEE_STROOPS.to_string()),
            business_id: None,
        })
        .await
        .expect("simulate must succeed against funded accounts");
    let sim_json = result_json(&sim);
    assert!(
        sim_json["ok"].as_bool().unwrap_or(false),
        "simulate envelope must be ok: {sim_json}"
    );
    let envelope_xdr = sim_json["data"]["envelope_xdr"]
        .as_str()
        .expect("simulate must surface envelope_xdr")
        .to_owned();
    let nonce = sim_json["data"]["nonce"]
        .as_str()
        .expect("simulate must surface nonce")
        .to_owned();
    let expires_at_unix_ms = sim_json["data"]["expires_at_unix_ms"]
        .as_u64()
        .expect("simulate must surface expires_at_unix_ms");
    let approval_nonce = sim_json["data"]["approval"]["approval_nonce"]
        .as_str()
        .expect("RequireApproval simulate must surface an approval_nonce")
        .to_owned();

    // ── 2. Start the approval-inbox server against the same store + key ─────
    let (serve_handle, base, _rx) = start_serve_for_profile(&server, &profile, &approval_dir).await;
    let bootstrap_url = serve_handle.bootstrap_url();
    let client = http_client();

    // ── 3. Bootstrap → session cookie and session proof ─────────────────────
    let Session { cookie, proof } = bootstrap_session(&client, &bootstrap_url).await;

    // Single-use: a second exchange of the same bootstrap token 404s.
    let replay = client
        .get(&bootstrap_url)
        .send()
        .await
        .expect("replayed bootstrap GET must complete");
    assert_eq!(
        replay.status(),
        reqwest::StatusCode::NOT_FOUND,
        "the bootstrap token must be single-use"
    );

    // ── 4. Inbox listing carries the parked payment summary ─────────────────
    let pending_resp = client
        .get(format!("{base}/pending.json"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("pending.json GET must succeed");
    assert_eq!(pending_resp.status(), reqwest::StatusCode::OK);
    let pending_json: serde_json::Value = pending_resp
        .json()
        .await
        .expect("pending.json body must be JSON");
    let entries = pending_json["pending"]
        .as_array()
        .expect("pending.json carries a pending array");
    let parked = entries
        .iter()
        .find(|e| e["approval_nonce"] == approval_nonce)
        .unwrap_or_else(|| panic!("parked nonce must be listed in pending.json: {pending_json}"));
    assert_eq!(parked["summary"]["kind"], "payment");
    assert_eq!(parked["summary"]["to"], dest_g);
    assert_eq!(
        parked["summary"]["amount_stroops"],
        PAYMENT_STROOPS.to_string(),
        "the served pending.json carries amounts as decimal strings"
    );

    // ── 5. Detail page → extract the CSRF token and the view digest ─────────
    let detail_resp = client
        .get(format!("{base}/approval/{approval_nonce}"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("detail GET must succeed");
    assert_eq!(detail_resp.status(), reqwest::StatusCode::OK);
    let detail_html = detail_resp.text().await.expect("detail body is text");
    assert!(detail_html.contains(&approval_nonce));
    let data_island = extract_json_island(&detail_html, "approval-data");
    let csrf = data_island["csrf"]
        .as_str()
        .expect("detail page surfaces the CSRF token")
        .to_owned();
    let view_digest = data_island["view_digest"]
        .as_str()
        .expect("an approvable detail page carries its view digest")
        .to_owned();

    // ── 6. Approve over HTTP: mints the attestation via the real attest path ─
    let origin = base.clone();
    let approve_resp = client
        .post(format!("{base}/approval/{approval_nonce}/approve"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(reqwest::header::ORIGIN, &origin)
        .header("X-Stellar-Approval-CSRF", &csrf)
        .header("X-Session-Proof", &proof)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::json!({ "view_digest": view_digest }).to_string())
        .send()
        .await
        .expect("approve POST must succeed");
    assert_eq!(approve_resp.status(), reqwest::StatusCode::OK);
    let approve_json: serde_json::Value = approve_resp
        .json()
        .await
        .expect("approve response body must be JSON");
    assert_eq!(approve_json["status"], "attested");
    let attestation_b64 = approve_json["attestation"]
        .as_str()
        .expect("payment approval surfaces an attestation blob")
        .to_owned();

    // Independently verify the surfaced blob against the attestation key —
    // never trust the server's own JSON without cross-checking the crypto.
    let sha = stellar_agent_core::approval::envelope_sha256(envelope_xdr.as_bytes());
    let uid = stellar_agent_core::approval::process_uid_for_attestation()
        .expect("process uid on test host");
    let attestation_bytes: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&attestation_b64)
        .expect("attestation decodes as base64")
        .try_into()
        .expect("attestation is 32 bytes");
    let stored = stellar_agent_core::approval::PendingApprovalStore::open(
        approval_dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval())),
    )
    .expect("open approval store")
    .get(&approval_nonce)
    .expect("the approved request is persisted")
    .clone();
    let scope = stored
        .attestation_scope()
        .expect("the approved request names a readable attestation layout");
    assert!(
        stellar_agent_core::approval::verify_attestation(
            &attestation_key,
            &stellar_agent_core::approval::AttestationBinding::new(
                &server.profile_name_for_approval(),
                "stellar:testnet"
            ),
            &approval_nonce,
            &sha,
            &uid,
            &scope,
            &attestation_bytes,
        ),
        "the HTTP-surfaced attestation must verify against the attestation key"
    );

    serve_handle.shutdown().await.expect("serve shutdown");

    // ── 7. Commit: gate verifies the attestation, signs, and submits on-chain ─
    let commit = server
        .call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: TESTNET_CHAIN_ID.to_owned(),
            source: payer_g.clone(),
            destination: dest_g.clone(),
            amount: Some(serde_json::from_str(r#""1 XLM""#).expect("amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce),
            expires_at_unix_ms: Some(expires_at_unix_ms),
            envelope_xdr: Some(envelope_xdr),
            approval_nonce: Some(approval_nonce),
            approval_attestation: Some(attestation_b64),
            business_id: None,
        })
        .await
        .expect("commit must pass the gate and submit on-chain");
    let commit_json = result_json(&commit);

    assert!(
        commit_json["ok"].as_bool().unwrap_or(false),
        "commit envelope must be ok (submitted on-chain): {commit_json}"
    );
    let tx_hash = commit_json["data"]["tx_hash"]
        .as_str()
        .expect("commit must report an on-chain tx_hash");
    assert_eq!(tx_hash.len(), 64, "tx_hash must be a 32-byte hex digest");
    assert!(
        commit_json["data"]["ledger"].as_u64().unwrap_or(0) > 0,
        "commit must report the ledger it was included in: {commit_json}"
    );

    // ── 8. On-chain effect: the destination actually received the payment ───
    let dest_balance_after = native_balance_stroops(&dest_g).await;
    assert_eq!(
        dest_balance_after,
        dest_balance_before + PAYMENT_STROOPS,
        "destination balance must increase by exactly the committed payment"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 2: serve reject → commit refused, no on-chain submission
// ─────────────────────────────────────────────────────────────────────────────

/// Simulate under `RequireApproval` → operator rejects via real HTTP → the
/// commit is refused with the distinct `policy.approval_rejected` wire code
/// and no transaction reaches the ledger.
#[tokio::test]
#[serial]
async fn t2_serve_reject_then_commit_refused() {
    let storage_sandbox =
        stellar_agent_test_support::sandbox::StateSandbox::new().expect("storage sandbox");
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    keyring_mock::install().expect("mock keyring store init");

    let (payer_g, payer_seed) = fresh_keypair();
    let (dest_g, _dest_seed) = fresh_keypair();
    fund_via_friendbot(&payer_g).await;
    fund_via_friendbot(&dest_g).await;
    wait_until_queryable(&payer_g).await;
    wait_until_queryable(&dest_g).await;

    let dest_balance_before = native_balance_stroops(&dest_g).await;

    let attestation_key = [0x22u8; 32];
    let approval_dir = TempDir::new().expect("approval temp dir");

    let mut profile =
        Profile::builder_testnet("stellar-agent", &payer_g, "stellar-agent-nonce", &payer_g)
            .with_noop_engine()
            .build();
    profile.rpc_url = TESTNET_RPC_URL.to_owned();
    seed_keyring(&profile, &payer_seed, &attestation_key);

    let mut server = WalletServer::new(profile.clone()).expect("WalletServer::new");
    server.set_approval_dir_for_test(approval_dir.path().to_path_buf());
    server.set_policy_engine_for_test(Arc::new(RequireApprovalEngine));
    // A direct preparation queues a new payment approval only under a
    // signed, verified policy; the synthetic engine above carries none.
    server.set_payment_recovery_policy_for_test(payment_recovery_policy(&server));

    // ── 1. Simulate under RequireApproval: parks the pending entry ───────────
    let sim = server
        .call_stellar_pay(StellarPayArgs {
            chain_id: TESTNET_CHAIN_ID.to_owned(),
            source: payer_g.clone(),
            destination: dest_g.clone(),
            amount: Some(serde_json::from_str(r#""1 XLM""#).expect("amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            classic_base: Some(FEE_STROOPS.to_string()),
            business_id: None,
        })
        .await
        .expect("simulate must succeed against funded accounts");
    let sim_json = result_json(&sim);
    assert!(sim_json["ok"].as_bool().unwrap_or(false));
    let envelope_xdr = sim_json["data"]["envelope_xdr"]
        .as_str()
        .expect("simulate must surface envelope_xdr")
        .to_owned();
    let nonce = sim_json["data"]["nonce"]
        .as_str()
        .expect("simulate must surface nonce")
        .to_owned();
    let expires_at_unix_ms = sim_json["data"]["expires_at_unix_ms"]
        .as_u64()
        .expect("simulate must surface expires_at_unix_ms");
    let approval_nonce = sim_json["data"]["approval"]["approval_nonce"]
        .as_str()
        .expect("RequireApproval simulate must surface an approval_nonce")
        .to_owned();

    // ── 2. Start the approval-inbox server, bootstrap, reject over HTTP ─────
    let (serve_handle, base, _rx) = start_serve_for_profile(&server, &profile, &approval_dir).await;
    let bootstrap_url = serve_handle.bootstrap_url();
    let client = http_client();
    let Session { cookie, proof } = bootstrap_session(&client, &bootstrap_url).await;

    let detail_resp = client
        .get(format!("{base}/approval/{approval_nonce}"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("detail GET must succeed");
    let detail_html = detail_resp.text().await.expect("detail body is text");
    let data_island = extract_json_island(&detail_html, "approval-data");
    let csrf = data_island["csrf"]
        .as_str()
        .expect("detail page surfaces the CSRF token")
        .to_owned();

    let reject_resp = client
        .post(format!("{base}/approval/{approval_nonce}/reject"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(reqwest::header::ORIGIN, &base)
        .header("X-Stellar-Approval-CSRF", &csrf)
        .header("X-Session-Proof", &proof)
        .send()
        .await
        .expect("reject POST must succeed");
    assert_eq!(reject_resp.status(), reqwest::StatusCode::OK);
    let reject_json: serde_json::Value = reject_resp
        .json()
        .await
        .expect("reject response body must be JSON");
    assert_eq!(reject_json["status"], "rejected");

    // The rejection tombstone is not expired yet (1h TTL), so the default
    // (non-`include_expired`) pending.json listing — which filters only on
    // expiry, not on kind — still reports it. This is the real behaviour of
    // `routes::take_snapshot`, not an assumption.
    let pending_resp = client
        .get(format!("{base}/pending.json"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("pending.json GET must succeed");
    let pending_json: serde_json::Value = pending_resp
        .json()
        .await
        .expect("pending.json body must be JSON");
    let tombstone = pending_json["pending"]
        .as_array()
        .expect("pending.json carries a pending array")
        .iter()
        .find(|e| e["approval_nonce"] == approval_nonce)
        .unwrap_or_else(|| {
            panic!("the rejected tombstone must still appear in pending.json: {pending_json}")
        });
    assert_eq!(tombstone["kind_name"], "Rejected");
    assert_eq!(tombstone["attested"], false);

    serve_handle.shutdown().await.expect("serve shutdown");

    // ── 3. Commit is refused: a live Rejected tombstone short-circuits the ───
    //    attestation gate before any hash/HMAC check runs, so any well-formed
    //    32-byte attestation blob reaches (and is refused by) that check.
    let bogus_attestation_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]);
    let commit_result = server
        .call_stellar_pay_commit(StellarPayCommitArgs {
            chain_id: TESTNET_CHAIN_ID.to_owned(),
            source: payer_g.clone(),
            destination: dest_g.clone(),
            amount: Some(serde_json::from_str(r#""1 XLM""#).expect("amount")),
            amount_in_stroops: None,
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            nonce: Some(nonce),
            expires_at_unix_ms: Some(expires_at_unix_ms),
            envelope_xdr: Some(envelope_xdr),
            approval_nonce: Some(approval_nonce),
            approval_attestation: Some(bogus_attestation_b64),
            business_id: None,
        })
        .await
        .expect("a refused commit surfaces as a business-error result, not a protocol error");
    // A refusal is the documented business-error envelope (is_error = true;
    // the wire code nests at error.code), not a protocol Err.
    assert_eq!(
        commit_result.is_error,
        Some(true),
        "a commit refused after an HTTP reject must set is_error = true"
    );
    let commit_json = result_json(&commit_result);
    assert_eq!(
        commit_json["error"]["code"], "policy.approval_rejected",
        "commit refusal after reject must carry the distinct policy.approval_rejected wire \
         code, not the generic policy.approval_required: {commit_json}"
    );

    // ── 4. No on-chain effect: the destination balance is unchanged ─────────
    let dest_balance_after = native_balance_stroops(&dest_g).await;
    assert_eq!(
        dest_balance_after, dest_balance_before,
        "a refused commit must never move funds"
    );
}
