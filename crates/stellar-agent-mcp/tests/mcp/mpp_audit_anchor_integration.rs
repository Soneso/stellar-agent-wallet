//! `stellar_mpp_charge_commit` against the audit log.
//!
//! The commit acquires the audit writer after it reads its approval and before
//! it loads the signing key, which drains any consent row queued beside the
//! running server. It then writes its authorization row through the strict
//! emission helper and withholds the credential when that write cannot be
//! made, so a log rolled back under the running server refuses the credential.
//! It checks its nonce first and records it directly before the sponsored
//! commit, so an earlier refusal leaves the nonce usable.
//! A failure in the sponsored commit writes a withheld row naming the side of
//! the signed re-simulation send.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in integration tests"
)]

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serial_test::serial;
use stellar_agent_core::profile::ownership::{mpp_state_absent, mpp_state_path};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::server::WalletServer;
use stellar_agent_mpp::{ChallengeInput, HttpRequestContext};
use stellar_agent_test_support::rpc_credential::{
    answer_with_status, assert_hides_endpoint_and_credential,
};
use stellar_agent_test_support::signed_envelope::{
    MPP_CHALLENGE_LIFETIME_SECS, MPP_RECEIPT, MPP_SERVER_SEED, MPP_TX_HASH_REDACTED,
    mpp_server_envelope, serve_mpp_settlement, sha256_hex,
};
use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock};
use stellar_xdr::{
    AccountId, HostFunction, Limits, OperationBody, PublicKey, ReadXdr, ScAddress, ScVal,
    SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, TransactionEnvelope, Uint256, VecM, WriteXdr,
};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// SEP-41 token contract the challenge charges against.
const CONTRACT: &str = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";

/// Charge recipient.
const RECIPIENT: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

/// Soroban transaction data the mocked simulation returns.
///
/// A real `SorobanTransactionData` body: the commit path decodes it and bounds
/// its size, so the value has to parse as the XDR type rather than stand in for
/// it. Its footprint describes some other contract entirely, which nothing on
/// this path reads.
const TRANSACTION_DATA: &str = "AAAAAAAAAAIAAAAGAAAAAcwD/nT9D7Dc2LxRdab+2vEUF8B+XoN7mQW21oxPT8ALAAAAFAAAAAEAAAAHy8vNUZ8vyZ2ybPHW0XbSrRtP7gEWsJ6zDzcfY9P8z88AAAABAAAABgAAAAHMA/50/Q+w3Ni8UXWm/trxFBfAfl6De5kFttaMT0/ACwAAABAAAAABAAAAAgAAAA8AAAAHQ291bnRlcgAAAAASAAAAAAAAAAAg4dbAxsGAGICfBG3iT2cKGYQ6hK4sJWzZ6or1C5v6GAAAAAEAHfKyAAAFiAAAAIgAAAAAAAAAAw==";

/// Profile name the whole suite serves under.
const PROFILE: &str = "mpp-anchor";

/// Keyring service holding the payer's secret.
const SIGNER_SERVICE: &str = "mpp-anchor-svc";

/// Simulation endpoint for the sponsored charge flow and the x402 payment flow.
///
/// Answers `simulateTransaction` the way the network does for this charge: the
/// first call carries no authorization entry and is answered with the one the
/// host would require, the re-simulation of the signed envelope is answered with
/// no entries at all. The response is derived from the envelope in the request,
/// so an envelope that stopped matching what the tool built would fail the
/// caller's own validation rather than be waved through.
///
/// The x402 flow also asks `getNetwork` for the endpoint identity and
/// `getHealth` for the ledger consistency read; both are answered as a healthy
/// testnet endpoint at the simulations' ledger. Any other method panics.
struct SponsoredSimulateResponder {
    payer: ScAddress,
    /// Runs when a signed re-simulation arrives, before it is answered.
    on_signed: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    /// Answers the signed re-simulation with an RPC error.
    fail_signed: bool,
    /// Answers `getLatestLedger`, the commit's read before its claim, with
    /// HTTP 500.
    fail_ledger_read: bool,
    /// Number of signed re-simulations received.
    signed_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl SponsoredSimulateResponder {
    fn new(payer: ScAddress) -> Self {
        Self {
            payer,
            on_signed: None,
            fail_signed: false,
            fail_ledger_read: false,
            signed_requests: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    fn on_signed(mut self, hook: std::sync::Arc<dyn Fn() + Send + Sync>) -> Self {
        self.on_signed = Some(hook);
        self
    }

    fn failing_signed(mut self) -> Self {
        self.fail_signed = true;
        self
    }

    fn failing_ledger_read(mut self) -> Self {
        self.fail_ledger_read = true;
        self
    }
}

#[async_trait]
impl Respond for SponsoredSimulateResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body = serde_json::from_slice::<serde_json::Value>(&request.body)
            .unwrap_or_else(|_| serde_json::json!({}));
        let req_id = body
            .get("id")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(1));
        let answer = |result: serde_json::Value| {
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": result,
                }))
                .insert_header("content-type", "application/json")
        };
        match body.get("method").and_then(serde_json::Value::as_str) {
            Some("getNetwork") => {
                return answer(serde_json::json!({
                    "friendbotUrl": "https://friendbot.stellar.org",
                    "passphrase": "Test SDF Network ; September 2015",
                    "protocolVersion": 29,
                }));
            }
            Some("getHealth") => {
                return answer(serde_json::json!({
                    "status": "healthy",
                    "latestLedger": 1000,
                    "oldestLedger": 1,
                    "ledgerRetentionWindow": 17_280,
                }));
            }
            Some("getLedgers") => {
                let close = stellar_agent_core::timefmt::now_unix_ms()
                    .map(|ms| ms / 1_000)
                    .unwrap_or(1_700_000_000);
                return answer(serde_json::json!({
                    "latestLedger": 1000,
                    "oldestLedger": 1,
                    "latestLedgerCloseTime": close.to_string(),
                    "oldestLedgerCloseTime": 1,
                    "cursor": "1000",
                    "ledgers": [],
                }));
            }
            Some("getLatestLedger") if self.fail_ledger_read => {
                return ResponseTemplate::new(500);
            }
            Some("getLatestLedger") => {
                return answer(serde_json::json!({
                    "id": "ab".repeat(32), "protocolVersion": 27, "sequence": 1000,
                }));
            }
            Some("simulateTransaction") => {}
            other => panic!("the sponsored flows send no {other:?} request"),
        }
        let envelope_b64 = body
            .get("params")
            .and_then(|params| params.get("transaction"))
            .and_then(serde_json::Value::as_str)
            .expect("simulateTransaction carries a transaction envelope");
        let envelope = TransactionEnvelope::from_xdr_base64(envelope_b64, Limits::none())
            .expect("the tool must send a decodable envelope");
        let TransactionEnvelope::Tx(transaction) = envelope else {
            panic!("the sponsored flow builds a v1 envelope");
        };
        let operation = transaction
            .tx
            .operations
            .first()
            .expect("one operation")
            .clone();
        let OperationBody::InvokeHostFunction(host) = operation.body else {
            panic!("the sponsored flow builds an InvokeHostFunction operation");
        };
        let HostFunction::InvokeContract(invoke) = host.host_function else {
            panic!("the sponsored flow invokes a contract");
        };

        let auth = if host.auth.is_empty() {
            let entry = SorobanAuthorizationEntry {
                credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                    address: self.payer.clone(),
                    nonce: 7,
                    signature_expiration_ledger: 0,
                    signature: ScVal::Void,
                }),
                root_invocation: SorobanAuthorizedInvocation {
                    function: SorobanAuthorizedFunction::ContractFn(invoke),
                    sub_invocations: VecM::default(),
                },
            };
            vec![
                entry
                    .to_xdr_base64(Limits::none())
                    .expect("auth entry encodes"),
            ]
        } else {
            self.signed_requests
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(hook) = &self.on_signed {
                hook();
            }
            if self.fail_signed {
                return ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"error": "re-simulation trapped", "latestLedger": 1000},
                    }))
                    .insert_header("content-type", "application/json");
            }
            Vec::new()
        };

        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "transactionData": TRANSACTION_DATA,
                    "minResourceFee": "1000",
                    "results": [{
                        "auth": auth,
                        "xdr": ScVal::Void
                            .to_xdr_base64(Limits::none())
                            .expect("ScVal::Void encodes"),
                    }],
                    "latestLedger": 1000,
                },
            }))
            .insert_header("content-type", "application/json")
    }
}

/// Derives the G-strkey for a 32-byte ed25519 seed.
fn gstrkey_for_seed(seed: [u8; 32]) -> String {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    stellar_strkey::ed25519::PublicKey(signing_key.verifying_key().to_bytes())
        .to_string()
        .to_string()
}

/// Derives the S-strkey for a 32-byte ed25519 seed.
fn sstrkey_for_seed(seed: [u8; 32]) -> String {
    stellar_strkey::ed25519::PrivateKey(seed)
        .as_unredacted()
        .to_string()
        .to_string()
}

/// The contract address form of a payer G-strkey.
fn payer_sc_address(payer: &str) -> ScAddress {
    let key = stellar_strkey::ed25519::PublicKey::from_string(payer).expect("payer G-strkey");
    ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key.0))))
}

/// Seeds the nonce mint's HMAC key at the profile's nonce coordinate.
fn install_test_nonce_key(byte: u8) {
    keyring_core::Entry::new("n-svc", "n-acct")
        .expect("Entry::new")
        .set_password(&URL_SAFE_NO_PAD.encode([byte; 32]))
        .expect("set_password");
}

/// An HTTP `Payment` challenge for a fixed charge against [`CONTRACT`].
///
/// `round` distinguishes one charge from the next. The authorization store keys
/// a stored charge by the challenge it came from, so two rounds built from the
/// same challenge would resolve to one authorization and the second commit would
/// refuse as a replay before reaching anything this test is about.
fn challenge(round: u8) -> ChallengeInput {
    challenge_expiring(
        round,
        stellar_agent_core::timefmt::now_unix_ms().expect("clock") / 1_000
            + MPP_CHALLENGE_LIFETIME_SECS,
    )
}

/// The challenge of `round` that expires at the Unix second `expires_at`.
fn challenge_expiring(round: u8, expires_at: u64) -> ChallengeInput {
    let request = serde_json::json!({
        "amount": "10000000",
        "currency": CONTRACT,
        "methodDetails": {"feePayer": true, "network": "stellar:testnet"},
        "recipient": RECIPIENT,
    });
    let encoded = URL_SAFE_NO_PAD.encode(
        stellar_agent_mpp::json::canonical_json(&request).expect("canonical challenge request"),
    );
    let context = HttpRequestContext::new(
        "https://merchant.example",
        "POST",
        &format!("https://merchant.example/checkout/{round}"),
        None,
        None,
    )
    .expect("valid request context");
    let expires = stellar_agent_core::timefmt::format_rfc3339_utc(
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(expires_at),
    );
    ChallengeInput::Http {
        www_authenticate: vec![format!(
            "Payment id=\"challenge-{round}\", realm=\"merchant.example\", \
             method=\"stellar\", intent=\"charge\", request={encoded}, \
             expires=\"{expires}\""
        )],
        selected_challenge_id: None,
        context,
    }
}

/// Extracts the envelope JSON from a tool result.
fn result_json(result: &rmcp::model::CallToolResult) -> serde_json::Value {
    let text = result
        .content
        .iter()
        .filter_map(|content| content.as_text().map(|text| text.text.clone()))
        .collect::<Vec<_>>()
        .join("");
    serde_json::from_str(&text).expect("tool results carry a JSON envelope")
}

/// CLI library orchestration and the MCP handler preserve identical authorization terms.
#[tokio::test]
#[serial]
async fn cli_and_mcp_authorization_fingerprint_and_preview_match() {
    use std::time::{Duration, UNIX_EPOCH};
    use stellar_agent_core::{
        approval::user_id::process_uid_for_attestation,
        profile::schema::KeyringEntryRef,
        timefmt::{format_rfc3339_utc, now_unix_ms},
    };
    use stellar_agent_mpp::{
        ApprovalDisposition, McpOperationKind, McpRequestContext, MppAuthorizationStore,
        StellarSponsoredRpc, persist_prepared_authorization, prepare_sponsored,
        select_and_validate,
    };

    const PROFILE_NAME: &str = "mpp-preview-parity";
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    assert!(
        home.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home_guard = StellarAgentHomeGuard::new(home.path());
    keyring_mock::install().expect("mock keyring");
    install_test_nonce_key(243);
    let payer = gstrkey_for_seed([0xa1; 32]);
    let rpc_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(SponsoredSimulateResponder::new(payer_sc_address(&payer)))
        .expect(2)
        .mount(&rpc_server)
        .await;
    let mut profile =
        Profile::builder_testnet_named(PROFILE_NAME, SIGNER_SERVICE, &payer, "n-svc", "n-acct")
            .with_noop_engine()
            .build();
    profile.rpc_url = rpc_server.uri();
    crate::common::install_test_audit_key(&mut profile);
    let server = WalletServer::new(profile.clone()).expect("wallet server");

    // An explicit expiry keeps both selections stable across clock ticks.
    let now_seconds = now_unix_ms().expect("clock") / 1_000;
    let now_unix = i64::try_from(now_seconds).expect("Unix seconds");
    let input = ChallengeInput::Mcp {
        challenges: vec![serde_json::json!({
            "id": "Challenge-Parity",
            "realm": " Merchant.Example ",
            "method": "stellar",
            "intent": "charge",
            "expires": format_rfc3339_utc(UNIX_EPOCH + Duration::from_secs(now_seconds + 120)),
            "request": {
                "amount": "10000000",
                "currency": CONTRACT,
                "recipient": RECIPIENT,
                "methodDetails": {"feePayer": true, "network": "stellar:testnet"},
            },
        })],
        selected_challenge_id: Some("Challenge-Parity".into()),
        context: McpRequestContext::from_params(
            " Merchant.Example ",
            McpOperationKind::Tool,
            " Checkout ",
            Some(&serde_json::json!({"quantity": 1, "sku": "Item-A"})),
        )
        .expect("MCP context"),
    };

    // The CLI decodes tagged JSON before these shared library calls.
    let cli_input = serde_json::from_value(
        stellar_agent_mpp::json::parse_strict_json(
            &serde_json::to_vec(&input).expect("tagged challenge JSON"),
        )
        .expect("strict JSON"),
    )
    .expect("typed CLI input");
    let selected = select_and_validate(&cli_input, now_unix).expect("CLI selection");
    let rpc = StellarSponsoredRpc::new(
        stellar_agent_network::StellarRpcClient::new(&profile.rpc_url).expect("CLI RPC"),
    );
    let prepared = prepare_sponsored(
        selected,
        &profile.mcp_signer_default.account,
        &profile.network_passphrase,
        &rpc,
    )
    .await
    .expect("CLI preparation");

    // Independent stores ensure each surface constructs its own preview.
    let generation = KeyringEntryRef::new("mpp-preview-parity-cli", "generation");
    keyring_core::Entry::new(&generation.service, &generation.account)
        .expect("generation entry")
        .set_password("0")
        .expect("initial generation");
    let cli_state =
        MppAuthorizationStore::at_path(home.path().join("cli.state"), [0x71; 32], generation);
    let cli_preview = persist_prepared_authorization(
        PROFILE_NAME,
        &profile.network_passphrase,
        &prepared,
        ApprovalDisposition::Allow,
        &process_uid_for_attestation().expect("process UID"),
        now_unix,
        &cli_state,
        None,
    )
    .expect("CLI preview");
    let mcp_result = server
        .call_stellar_mpp_charge_prepare(PROFILE_NAME.into(), input)
        .await
        .expect("MCP prepare");
    let mcp_envelope = result_json(&mcp_result);
    assert_ne!(mcp_result.is_error, Some(true), "{mcp_envelope}");
    let mcp_preview = &mcp_envelope["data"]["authorization"];
    assert_eq!(
        mcp_preview["authorization_fingerprint"], cli_preview.authorization_fingerprint,
        "CLI and MCP authorization fingerprints must match"
    );
    assert_eq!(
        mcp_preview,
        &serde_json::to_value(&cli_preview).expect("CLI preview JSON"),
        "CLI and MCP must agree on every serialized preview field"
    );
}

/// Prepares `input` and returns the data of the prepare answer.
async fn prepare(
    server: &WalletServer,
    profile_name: &str,
    input: ChallengeInput,
) -> serde_json::Value {
    let prepared = server
        .call_stellar_mpp_charge_prepare(profile_name.to_owned(), input)
        .await
        .expect("prepare must not error at the protocol layer");
    let mut envelope = result_json(&prepared);
    assert_ne!(
        prepared.is_error,
        Some(true),
        "prepare must succeed: {envelope}"
    );
    envelope["data"].take()
}

/// Asserts that `result` names the held lock.
fn assert_locked(result: &rmcp::model::CallToolResult) {
    let (code, message, _) = crate::common::assert_business_envelope(result);
    assert_eq!(code, "mpp.state_unavailable");
    assert_eq!(message, "The MPP state or the approval store is locked");
}

/// Commits the charge of one [`prepare`] answer.
async fn commit(server: &WalletServer, data: &serde_json::Value) -> rmcp::model::CallToolResult {
    server
        .call_stellar_mpp_charge_commit(
            data["authorization"]["authorization_id"]
                .as_str()
                .expect("authorization_id")
                .to_owned(),
            data["nonce"].as_str().expect("nonce").to_owned(),
            data["nonce_expires_at_unix_ms"]
                .as_u64()
                .expect("nonce_expires_at_unix_ms"),
        )
        .await
        .expect("commit must not error at the protocol layer")
}

/// Prepares one charge and commits it, returning the commit tool's result.
///
/// Each commit needs its own authorization and its own process-bound nonce, so
/// the prepare step runs per round.
async fn prepare_and_commit(
    server: &WalletServer,
    profile_name: &str,
    round: u8,
) -> rmcp::model::CallToolResult {
    let data = prepare(server, profile_name, challenge(round)).await;
    commit(server, &data).await
}

/// Counts the rows in the audit log.
fn row_count(path: &std::path::Path) -> usize {
    std::fs::read_to_string(path)
        .expect("audit log exists")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count()
}

/// `stellar_mpp_charge_commit` refuses with `audit.tip_anchor_mismatch` when the
/// audit log is truncated underneath the writer the running server holds, and
/// appends nothing.
///
/// The first charge leaves a cached writer and an anchor naming the log.
/// Truncation on disk must make the second charge withhold its credential
/// because the log no longer contains the anchored tip.
#[tokio::test]
#[serial]
async fn mpp_charge_commit_refuses_tip_anchor_mismatch_when_the_log_is_rolled_back() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    assert!(
        home.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home_guard = StellarAgentHomeGuard::new(home.path());
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key(240);

    let seed = [0x6c_u8; 32];
    let payer_g = gstrkey_for_seed(seed);
    keyring_core::Entry::new(SIGNER_SERVICE, &payer_g)
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_named_signer_identity(PROFILE, SIGNER_SERVICE, &payer_g, seed);

    let mut profile =
        Profile::builder_testnet_named(PROFILE, SIGNER_SERVICE, &payer_g, "n-svc", "n-acct")
            .with_noop_engine()
            .build();
    crate::common::install_test_audit_key(&mut profile);
    let audit_log_path = profile.audit_log_path.clone();

    // The rollback lands inside the signed re-simulation of round two: after
    // the commit's audit acquisition passed and before its delivery gate, so
    // the refusal has to come from the strict delivery-gate write.
    let armed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rollback_armed = std::sync::Arc::clone(&armed);
    let rollback_path = audit_log_path.clone();
    let responder = SponsoredSimulateResponder::new(payer_sc_address(&payer_g)).on_signed(
        std::sync::Arc::new(move || {
            if rollback_armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                std::fs::write(&rollback_path, b"").expect("truncate the audit log");
            }
        }),
    );
    let signed_requests = std::sync::Arc::clone(&responder.signed_requests);
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(responder)
        .mount(&mock_server)
        .await;
    profile.rpc_url = mock_server.uri();
    let server = WalletServer::new(profile).expect("WalletServer::new");

    // Round one: a commit that succeeds, leaving the anchor naming the log.
    let first = prepare_and_commit(&server, PROFILE, 1).await;
    assert_ne!(
        first.is_error,
        Some(true),
        "the first commit must succeed so the anchor names a non-empty log: {}",
        result_json(&first)
    );
    let rows_before = row_count(&audit_log_path);
    assert!(
        rows_before > 0,
        "the first commit must have written its authorization row"
    );

    // Roll the log back underneath the writer the server is still holding,
    // during the signed re-simulation of the second commit.
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let signed_before = signed_requests.load(std::sync::atomic::Ordering::SeqCst);

    let second = prepare_and_commit(&server, PROFILE, 2).await;
    assert!(
        !armed.load(std::sync::atomic::Ordering::SeqCst),
        "the rollback must have run inside the signed re-simulation"
    );
    assert_eq!(
        signed_requests.load(std::sync::atomic::Ordering::SeqCst),
        signed_before + 1,
        "the second commit must reach its signed re-simulation, so the refusal \
         comes from the delivery gate"
    );
    let (code, _message, _text) = crate::common::assert_business_envelope(&second);
    assert_eq!(
        code, "audit.tip_anchor_mismatch",
        "the commit must refuse under the code that names the rolled-back log, \
         not the uniform state refusal, got: {code}"
    );
    assert_eq!(
        row_count(&audit_log_path),
        0,
        "a refused commit must append no row to the rolled-back log"
    );
}

/// The MPP store lock a test holds, so a state transition cannot be saved.
type HeldStoreLock = std::sync::Arc<std::sync::Mutex<Option<std::fs::File>>>;

/// A sibling authorization reserves after evaluation and before accounting.
/// With a lock path it also takes that lock at the accounting and keeps it.
#[derive(Debug)]
struct CompetingAuthorization(
    stellar_agent_core::policy::v1::criteria::per_period_cap::PerPeriodCapCriterion,
    Option<(std::path::PathBuf, HeldStoreLock)>,
);

impl stellar_agent_core::policy::v1::criteria::Criterion for CompetingAuthorization {
    fn kind(&self) -> &'static str {
        "per_period_cap"
    }

    fn evaluate(
        &self,
        ctx: &stellar_agent_core::policy::v1::EvalContext<'_>,
    ) -> Result<
        Option<stellar_agent_core::policy::DenyReason>,
        stellar_agent_core::policy::PolicyError,
    > {
        self.0.evaluate(ctx)
    }

    fn record_confirmed(
        &self,
        ctx: &stellar_agent_core::policy::v1::EvalContext<'_>,
    ) -> Result<
        Vec<stellar_agent_core::policy::v1::criteria::state_store::WindowEntry>,
        stellar_agent_core::policy::PolicyError,
    > {
        let entries = self.0.record_confirmed(ctx)?;
        stellar_agent_network::policy_state::PersistedWindowStore::for_profile(ctx.profile_name)
            .record_authorized(ctx.profile, &entries)
            .expect("the sibling authorization fits alone");
        if let Some((path, held)) = &self.1 {
            let lock = std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .expect("the store lock file exists");
            lock.try_lock().expect("the store lock is free");
            *held.lock().unwrap() = Some(lock);
        }
        Ok(entries)
    }
}

/// An accounting refusal withholds the credential and keeps its policy code.
#[tokio::test]
#[serial]
async fn mpp_accounting_cap_refusal_withholds_the_credential() {
    assert_cap_refusal_withholds("mpp-admission", [0x6d; 32], "policy_refusal").await;
}

/// The withheld row keeps the policy's code when the refusal cannot be saved.
#[tokio::test]
#[serial]
async fn an_unsaved_mpp_policy_refusal_records_the_policy_code() {
    assert_cap_refusal_withholds(
        "mpp-admission-unsaved",
        [0x7b; 32],
        "policy_refusal_persist_failed",
    )
    .await;
}

/// Commits a charge that the cap refuses at its accounting and asserts the
/// refusal and its withheld row at `stage`.
async fn assert_cap_refusal_withholds(profile_name: &str, seed: [u8; 32], stage: &str) {
    use stellar_agent_core::policy::Decision;
    use stellar_agent_core::policy::v1::PolicyEngineV1;
    use stellar_agent_core::policy::v1::criteria::per_period_cap::{PerPeriodCapCriterion, Window};
    use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
    use stellar_agent_core::policy::v1::loader::{PolicyDocument, PolicyRule, RuleMatch, ScopeId};
    use stellar_agent_network::policy_state::PersistedWindowStore;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    assert!(
        home.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home = StellarAgentHomeGuard::new(home.path());
    keyring_mock::install().unwrap();
    install_test_nonce_key(241);
    let payer = gstrkey_for_seed(seed);
    keyring_core::Entry::new(SIGNER_SERVICE, &payer)
        .unwrap()
        .set_password(&sstrkey_for_seed(seed))
        .unwrap();
    crate::common::store_named_signer_identity(profile_name, SIGNER_SERVICE, &payer, seed);
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(SponsoredSimulateResponder::new(payer_sc_address(&payer)))
        // The simulation of the prepare and the ledger read of the commit.
        .expect(2)
        .mount(&mock)
        .await;
    let mut profile =
        Profile::builder_testnet_named(profile_name, SIGNER_SERVICE, &payer, "n-svc", "n-acct")
            .with_noop_engine()
            .build();
    profile.rpc_url = mock.uri();
    crate::common::install_test_audit_key(&mut profile);
    let mut server = WalletServer::new(profile.clone()).unwrap();
    let held = HeldStoreLock::default();
    let store_lock = (stage == "policy_refusal_persist_failed").then(|| {
        let mut path = mpp_state_path(home.path(), profile_name).into_os_string();
        path.push(".lock");
        (std::path::PathBuf::from(path), held.clone())
    });
    let engine = PolicyEngineV1::new(
        PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            signature: None,
            rules: vec![PolicyRule {
                r#match: RuleMatch {
                    tool: "*".into(),
                    chain: "*".into(),
                },
                criteria: vec![Box::new(CompetingAuthorization(
                    PerPeriodCapCriterion::new(
                        CONTRACT.into(),
                        Window::parse("1d").unwrap(),
                        15_000_000,
                    ),
                    store_lock,
                ))],
                decision: Decision::Allow,
                allow_opaque_signing: false,
            }],
        },
        profile_name.into(),
    );
    server.set_policy_engine_for_test(std::sync::Arc::new(engine));
    let result = prepare_and_commit(&server, profile_name, 3).await;
    let (code, _, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "policy.deny.per_period_cap_exceeded");
    assert!(result_json(&result)["data"]["credential"].is_null());
    let row = single_row(&profile, "mpp_authorization_withheld");
    assert_eq!(row["failure_stage"], stage);
    assert_eq!(row["policy_budget_consumed"], false);
    assert_eq!(
        row["policy_decision"],
        serde_json::json!({"deny": "policy.deny.per_period_cap_exceeded"})
    );
    let window = PolicyStateStore::new();
    PersistedWindowStore::for_profile(profile_name)
        .load_into(profile_name, &profile, &window)
        .unwrap();
    let key = StateKey::new(
        profile_name,
        1,
        &stellar_agent_core::policy::v1::value::asset_normalise(CONTRACT),
        86_400,
    );
    assert_eq!(
        window
            .query_window(&key, stellar_agent_core::timefmt::now_unix_ms().unwrap())
            .unwrap(),
        (10_000_000, 1)
    );
}

/// x402 admission precedes payment signing and signed RPC re-simulation.
#[tokio::test]
#[serial]
async fn x402_accounting_cap_refusal_withholds_the_payment_signature() {
    use stellar_agent_core::policy::Decision;
    use stellar_agent_core::policy::v1::PolicyEngineV1;
    use stellar_agent_core::policy::v1::criteria::per_period_cap::{PerPeriodCapCriterion, Window};
    use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
    use stellar_agent_core::policy::v1::loader::{PolicyDocument, PolicyRule, RuleMatch, ScopeId};
    use stellar_agent_mcp::server::X402CreatePaymentArgs;
    use stellar_agent_network::policy_state::PersistedWindowStore;
    const PROFILE: &str = "x402-admission";
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    assert!(
        home.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home = StellarAgentHomeGuard::new(home.path());
    keyring_mock::install().unwrap();
    install_test_nonce_key(242);
    let seed = [0x6e; 32];
    let payer = gstrkey_for_seed(seed);
    keyring_core::Entry::new(SIGNER_SERVICE, &payer)
        .unwrap()
        .set_password(&sstrkey_for_seed(seed))
        .unwrap();
    crate::common::store_named_signer_identity(PROFILE, SIGNER_SERVICE, &payer, seed);
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(SponsoredSimulateResponder::new(payer_sc_address(&payer)))
        .mount(&mock)
        .await;
    let mut profile =
        Profile::builder_testnet_named(PROFILE, SIGNER_SERVICE, &payer, "n-svc", "n-acct")
            .with_noop_engine()
            .build();
    profile.rpc_url = mock.uri();
    crate::common::install_test_audit_key(&mut profile);
    let mut server = WalletServer::new(profile.clone()).unwrap();
    server.set_policy_engine_for_test(std::sync::Arc::new(PolicyEngineV1::new(
        PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            signature: None,
            rules: vec![PolicyRule {
                r#match: RuleMatch {
                    tool: "*".into(),
                    chain: "*".into(),
                },
                criteria: vec![Box::new(CompetingAuthorization(
                    PerPeriodCapCriterion::new(
                        CONTRACT.into(),
                        Window::parse("1d").unwrap(),
                        15_000_000,
                    ),
                    None,
                ))],
                decision: Decision::Allow,
                allow_opaque_signing: false,
            }],
        },
        PROFILE.into(),
    )));
    let result = server
        .call_stellar_x402_create_payment(X402CreatePaymentArgs {
            approval_nonce: None,
            chain_id: "stellar:testnet".into(),
            address: None,
            payment_required: serde_json::json!({
                "scheme": "exact", "network": "stellar:testnet", "asset": CONTRACT,
                "amount": "10000000", "payTo": RECIPIENT, "maxTimeoutSeconds": 300,
                "extra": { "areFeesSponsored": true }
            })
            .to_string(),
            business_id: None,
        })
        .await
        .unwrap();
    let (code, _, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "policy.deny.per_period_cap_exceeded");
    let methods: Vec<String> = mock
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|req| {
            serde_json::from_slice::<serde_json::Value>(&req.body).unwrap()["method"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        methods,
        ["getNetwork", "getHealth", "getLedgers"],
        "entry readiness precedes window admission; accounting refuses before simulation, signing and RPC re-simulation"
    );
    assert!(result_json(&result)["data"]["paymentSignature"].is_null());
    let window = PolicyStateStore::new();
    PersistedWindowStore::for_profile(PROFILE)
        .load_into(PROFILE, &profile, &window)
        .unwrap();
    let key = StateKey::new(
        PROFILE,
        1,
        &stellar_agent_core::policy::v1::value::asset_normalise(CONTRACT),
        86_400,
    );
    assert_eq!(
        window
            .query_window(&key, stellar_agent_core::timefmt::now_unix_ms().unwrap())
            .unwrap(),
        (10_000_000, 1)
    );
}

// ── Withheld-row stages ───────────────────────────────────────────────────────

/// One MPP server over a mock RPC: the payer, the profile, and the server.
struct MppFixture {
    _mock: MockServer,
    profile: Profile,
    server: WalletServer,
    signed_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    payer: String,
    _home_guard: StellarAgentHomeGuard,
    _home: stellar_agent_test_support::sandbox::StateSandbox,
}

/// Builds a server for `profile_name`. `seed_secret` decides whether the
/// payer's secret is in the keyring; without it the lazy signer fails at the
/// sign call. The seed's signer account is the keyring account name, and
/// `install_test_audit_key` names the audit log after it. That name and log
/// path must stay distinct from every other test in the process. The audit
/// writer registry holds one log path and key per profile name, and a log file
/// opens under one profile name only.
async fn mpp_fixture(
    profile_name: &str,
    seed: [u8; 32],
    seed_secret: bool,
    configure: impl FnOnce(SponsoredSimulateResponder, &Profile) -> SponsoredSimulateResponder,
) -> MppFixture {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    assert!(
        home.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let home_guard = StellarAgentHomeGuard::new(home.path());
    keyring_mock::install().expect("mock keyring");
    install_test_nonce_key(244);
    let payer = gstrkey_for_seed(seed);
    if seed_secret {
        keyring_core::Entry::new(SIGNER_SERVICE, &payer)
            .expect("Entry::new")
            .set_password(&sstrkey_for_seed(seed))
            .expect("set_password");
    }
    crate::common::store_named_signer_identity(profile_name, SIGNER_SERVICE, &payer, seed);
    let mut profile =
        Profile::builder_testnet_named(profile_name, SIGNER_SERVICE, &payer, "n-svc", "n-acct")
            .with_noop_engine()
            .build();
    crate::common::install_test_audit_key(&mut profile);
    let _ = std::fs::remove_file(&profile.audit_log_path);
    let responder = configure(
        SponsoredSimulateResponder::new(payer_sc_address(&payer)),
        &profile,
    );
    let signed_requests = std::sync::Arc::clone(&responder.signed_requests);
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(responder)
        .mount(&mock)
        .await;
    profile.rpc_url = mock.uri();
    let server = WalletServer::new(profile.clone()).expect("WalletServer::new");
    MppFixture {
        _home: home,
        _home_guard: home_guard,
        _mock: mock,
        profile,
        server,
        signed_requests,
        payer,
    }
}

/// The single row of `kind` in the log.
fn single_row(profile: &Profile, kind: &str) -> serde_json::Value {
    let rows = crate::common::audit_rows(profile);
    let matching = crate::common::rows_of_kind(&rows, kind);
    assert_eq!(matching.len(), 1, "one {kind} row: {rows:?}");
    matching[0].clone()
}

/// Asserts the withheld row of a charge that failed after its booking.
/// `authorization` is the preview the prepare answered.
fn assert_withheld_after_booking(
    profile: &Profile,
    authorization: &serde_json::Value,
    stage: &str,
    key_access_began: bool,
) {
    let row = single_row(profile, "mpp_authorization_withheld");
    assert_eq!(row["failure_stage"], stage);
    assert_eq!(row["key_access_began"], key_access_began);
    assert_eq!(row["policy_budget_consumed"], true);
    assert_eq!(row["policy_decision"], "allow");
    assert_eq!(
        row["authorization_id_hash"],
        sha256_hex(
            authorization["authorization_id"]
                .as_str()
                .expect("authorization_id")
                .as_bytes()
        )
    );
    assert_eq!(
        row["fingerprint_hash"],
        authorization["authorization_fingerprint"]
    );
}

/// A failure at the sign call records `signing`: the key was used and the
/// signed entry never reached the RPC.
#[tokio::test]
#[serial]
async fn mpp_commit_failure_at_the_sign_call_records_signing() {
    let fixture = mpp_fixture("mpp-stage-signing", [0x71; 32], false, |r, _| r).await;
    let data = prepare(&fixture.server, "mpp-stage-signing", challenge(11)).await;
    let result = commit(&fixture.server, &data).await;
    let (code, _, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "mpp.signing_failed");
    assert_eq!(
        fixture
            .signed_requests
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing signed reached the RPC"
    );
    assert_withheld_after_booking(&fixture.profile, &data["authorization"], "signing", true);
}

/// A failure at the send records `resimulation`: the signed entry reached, or
/// may have reached, the RPC.
#[tokio::test]
#[serial]
async fn mpp_commit_failure_at_the_send_records_resimulation() {
    let fixture = mpp_fixture("mpp-stage-resim", [0x72; 32], true, |r, _| {
        r.failing_signed()
    })
    .await;
    let data = prepare(&fixture.server, "mpp-stage-resim", challenge(12)).await;
    let result = commit(&fixture.server, &data).await;
    let (code, _, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "mpp.simulation_failed");
    assert_eq!(
        fixture
            .signed_requests
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_withheld_after_booking(
        &fixture.profile,
        &data["authorization"],
        "resimulation",
        true,
    );
}

/// The key store read of a commit at which [`move_clock_at`] moves the clock.
#[derive(Clone, Copy)]
enum SlowRead {
    /// The signer identity, between the first check and the nonce record.
    SignerIdentity,
    /// The nonce key, directly before the nonce record.
    NonceKey,
}

/// Moves the clock to `end_ms` at `read` of the next commit, as if a person
/// answered the key store late.
fn move_clock_at(
    fixture: &MppFixture,
    clock: stellar_agent_network::clock::TestClockGuard,
    read: SlowRead,
    end_ms: u64,
) -> keyring_mock::DefaultStoreGuard {
    use std::sync::atomic::{AtomicBool, Ordering};
    use stellar_agent_test_support::keyring_mock::{ReadHook, hook_reads};

    let clock = std::sync::Arc::new(clock);
    let identity_clock = std::sync::Arc::clone(&clock);
    // The first check of the commit reads the nonce key too, so the hook of the
    // nonce key waits for the read of the identity.
    let identity_read = std::sync::Arc::new(AtomicBool::new(false));
    let identity_seen = std::sync::Arc::clone(&identity_read);
    let identity = stellar_agent_core::profile::schema::signer_identity_entry_ref(
        &fixture.profile.mcp_signer_default,
    );
    let nonce_key = &fixture.profile.mcp_nonce_key_alias;
    hook_reads(vec![
        ReadHook::new(
            &identity.service,
            &identity.account,
            std::sync::Arc::new(move || match read {
                SlowRead::SignerIdentity => identity_clock.set(end_ms),
                SlowRead::NonceKey => identity_seen.store(true, Ordering::SeqCst),
            }),
        ),
        ReadHook::new(
            &nonce_key.service,
            &nonce_key.account,
            std::sync::Arc::new(move || {
                if identity_read.load(Ordering::SeqCst) {
                    clock.set(end_ms);
                }
            }),
        ),
    ])
    .expect("read hooks")
}

/// The time that a charge is prepared again before the end a test moves the
/// clock to. It is long enough for the checks before that move, and the new
/// nonce outlives it.
const PREPARED_BEFORE_END_MS: u64 = 60_000;

/// The commit counts from the time after the policy gate and the key store
/// calls that precede it. While the nonce is still valid, a challenge that has
/// less than the smallest lifetime left after a key store call is refused and
/// nothing is signed.
#[tokio::test]
#[serial(clock)]
#[serial]
async fn mpp_commit_refuses_a_challenge_that_expires_at_a_key_store_call() {
    use stellar_agent_mpp::limits::MIN_CHALLENGE_LIFETIME_SECS;

    const NAME: &str = "mpp-slow-key-store";
    let fixture = mpp_fixture(NAME, [0xab; 32], true, |r, _| r).await;
    let input = challenge(17);
    let first = prepare(&fixture.server, NAME, input.clone()).await;
    let expiry_ms = first["authorization"]["expires_at_unix"]
        .as_u64()
        .expect("expiry")
        * 1_000;
    let clock =
        stellar_agent_network::clock::set_now_ms_for_test(expiry_ms - PREPARED_BEFORE_END_MS);
    let data = prepare(&fixture.server, NAME, input).await;
    let too_late_ms = expiry_ms - (MIN_CHALLENGE_LIFETIME_SECS.unsigned_abs() - 1) * 1_000;
    assert!(data["nonce_expires_at_unix_ms"].as_u64() > Some(too_late_ms));
    let _hooks = move_clock_at(&fixture, clock, SlowRead::SignerIdentity, too_late_ms);

    assert_eq!(
        commit_refusal(&fixture.server, &data).await.0,
        "mpp.challenge_expired"
    );
    assert_eq!(
        fixture
            .signed_requests
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing signed reached the RPC"
    );
}

/// An approval that ends while a key store call of the commit waits is refused
/// and nothing is signed, also when the nonce and the challenge are still
/// valid. The nonce check itself reads the key store last.
#[tokio::test]
#[serial(clock)]
#[serial]
async fn mpp_commit_refuses_an_approval_that_expires_at_a_key_store_call() {
    // The approval ends five minutes after the preparation. A clock this far
    // back gives the challenge more than its smallest lifetime after that.
    const CLOCK_BEHIND_MS: u64 = 40_000;

    for (name, seed, read) in [
        ("mpp-slow-identity", [0xad; 32], SlowRead::SignerIdentity),
        ("mpp-slow-nonce-key", [0xae; 32], SlowRead::NonceKey),
    ] {
        let mut fixture = mpp_fixture(name, seed, true, |r, _| r).await;
        let approvals = require_approval(&mut fixture);
        let input = challenge(22);
        let clock = stellar_agent_network::clock::set_now_ms_for_test(
            stellar_agent_network::clock::now_ms().expect("clock") - CLOCK_BEHIND_MS,
        );
        let first = prepare(&fixture.server, name, input.clone()).await;
        cache_audit_writer(&fixture.profile, name);
        let mut store = stellar_agent_core::approval::PendingApprovalStore::open(
            approvals.path().join(format!("{name}.toml")),
        )
        .expect("approval store");
        let approval_id = first["authorization"]["approval_id"].as_str().unwrap();
        let approval_end_ms = store
            .get(approval_id)
            .expect("pending entry")
            .expires_at_unix_ms;
        approve(&fixture.profile, name, &mut store, approval_id);
        drop(store);

        clock.set(approval_end_ms - PREPARED_BEFORE_END_MS);
        let data = prepare(&fixture.server, name, input).await;
        assert_eq!(data["authorization"], first["authorization"]);
        assert!(data["nonce_expires_at_unix_ms"].as_u64() > Some(approval_end_ms));
        let _hooks = move_clock_at(&fixture, clock, read, approval_end_ms);

        assert_eq!(
            commit_refusal(&fixture.server, &data).await.0,
            "mpp.approval_invalid",
            "{name}"
        );
        assert_eq!(
            stellar_agent_network::clock::now_ms().unwrap(),
            approval_end_ms,
            "{name}: the key store call moved the clock"
        );
        assert_eq!(
            fixture
                .signed_requests
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "{name}: nothing signed reached the RPC"
        );
    }
}

/// A failure before the sign call records `pre_signing` with no key access.
///
/// The charge was prepared for one payer and is committed by a server whose
/// profile names another: the payer check refuses before the sign call.
#[tokio::test]
#[serial]
async fn mpp_commit_failure_before_the_sign_call_records_pre_signing() {
    let fixture = mpp_fixture("mpp-stage-pre", [0xa3; 32], true, |r, _| r).await;
    let data = prepare(&fixture.server, "mpp-stage-pre", challenge(13)).await;

    // The same profile, the same audit log and state, another signer.
    let mut other = fixture.profile.clone();
    other.mcp_signer_default.account = gstrkey_for_seed([0x74; 32]);
    assert_ne!(other.mcp_signer_default.account, fixture.payer);
    let committing = WalletServer::new(other).expect("WalletServer::new");
    let result = commit(&committing, &data).await;
    let (code, _, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "mpp.signing_failed");
    assert_eq!(
        fixture
            .signed_requests
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_withheld_after_booking(
        &fixture.profile,
        &data["authorization"],
        "pre_signing",
        false,
    );
}

/// A withheld row that cannot be written is logged at `error` with its code,
/// and the commit still answers with its primary error.
#[tokio::test]
#[serial]
async fn mpp_withheld_row_write_failure_is_logged_and_the_primary_error_returned() {
    use stellar_agent_test_support::CaptureWriter;

    let fixture = mpp_fixture("mpp-stage-logged", [0x75; 32], true, |r, profile| {
        let path = profile.audit_log_path.clone();
        r.failing_signed().on_signed(std::sync::Arc::new(move || {
            // Roll the log back so the withheld row's strict write refuses.
            std::fs::write(&path, b"").expect("truncate the audit log");
        }))
    })
    .await;
    // Anchor a non-empty log first, so the rollback is a mismatch.
    let anchor_row = stellar_agent_core::audit_log::AuditEntry::new_tool_invocation(
        stellar_agent_core::audit_log::NewToolInvocation::new(
            "test",
            "stellar:testnet",
            vec![],
            stellar_agent_core::audit_log::PolicyDecision::Allow,
            "anchor-row",
        ),
    );
    let access = stellar_agent_network::keyring::keyed_audit_access(
        &fixture.profile,
        "mpp-stage-logged",
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    )
    .expect("audit access");
    stellar_agent_core::audit_log::AuditWriterRegistry::get_or_open_keyed(
        "mpp-stage-logged",
        &fixture.profile.audit_log_path,
        access,
    )
    .expect("writer")
    .lock()
    .expect("writer lock")
    .write_entry(anchor_row)
    .expect("anchor row");

    let capture = CaptureWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    let result = prepare_and_commit(&fixture.server, "mpp-stage-logged", 14).await;
    drop(guard);

    let (code, _, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "mpp.simulation_failed",
        "the primary error is returned"
    );
    let logs = capture.captured_str();
    let line = logs
        .lines()
        .find(|line| line.contains("mpp_authorization_withheld"))
        .unwrap_or_else(|| panic!("the refused withheld row must be logged: {logs}"));
    assert!(line.contains("ERROR"), "logged at error: {line}");
    assert!(
        line.contains("audit.tip_anchor_mismatch"),
        "the log names the refusal's code: {line}"
    );
    assert!(line.contains("resimulation"), "and the stage: {line}");
}

/// A policy denial at the commit's dispatch gate answers its policy code even
/// when the profile has no audit key: the audit acquisition comes after it.
#[tokio::test]
#[serial]
async fn mpp_policy_denial_without_an_audit_key_answers_the_policy_code() {
    let mut fixture = mpp_fixture("mpp-stage-deny", [0xa6; 32], true, |r, _| r).await;
    let data = prepare(&fixture.server, "mpp-stage-deny", challenge(15)).await;
    let coord = &fixture.profile.audit_log_hash_chain_key_id;
    keyring_core::Entry::new(&coord.service, &coord.account)
        .expect("Entry::new")
        .delete_credential()
        .expect("remove the audit key");
    fixture
        .server
        .set_policy_engine_for_test(std::sync::Arc::new(
            crate::common::policy_mock::MockPolicyEngine::deny_no_matching_rule(),
        ));
    let result = commit(&fixture.server, &data).await;
    let (code, _, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "policy.deny.no_matching_rule");
}

/// A commit that needs an approval refuses without the attestation key. The
/// refusal names no `approval_nonce`, which the MPP commit does not take.
#[tokio::test]
#[serial]
async fn mpp_commit_without_the_attestation_key_names_no_argument() {
    const NAME: &str = "mpp-no-attestation-key";
    let mut fixture = mpp_fixture(NAME, [0xa8; 32], true, |r, _| r).await;
    let approvals = tempfile::tempdir().unwrap();
    fixture
        .server
        .set_approval_dir_for_test(approvals.path().to_path_buf());
    fixture
        .server
        .set_policy_engine_for_test(std::sync::Arc::new(
            crate::common::policy_mock::MockPolicyEngine::require_approval(),
        ));
    let data = prepare(&fixture.server, NAME, challenge(17)).await;
    assert!(data["authorization"]["approval_id"].is_string(), "{data}");
    let result = commit(&fixture.server, &data).await;
    let (code, message, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "mpp.approval_invalid");
    assert!(!message.contains("approval_nonce"), "{message}");
}

// ── The commit nonce ──────────────────────────────────────────────────────────

/// Makes every charge of `fixture` require an approval and seeds the key that
/// attests it. The returned directory holds the approval store.
fn require_approval(fixture: &mut MppFixture) -> tempfile::TempDir {
    let approvals = tempfile::tempdir().expect("approvals dir");
    require_approval_in(fixture, approvals.path());
    approvals
}

/// Does what [`require_approval`] does, with the approvals in `dir`.
fn require_approval_in(fixture: &mut MppFixture, dir: &std::path::Path) {
    fixture.server.set_approval_dir_for_test(dir.to_path_buf());
    fixture
        .server
        .set_policy_engine_for_test(std::sync::Arc::new(
            crate::common::policy_mock::MockPolicyEngine::require_approval(),
        ));
    seed_attestation_key(&fixture.profile);
}

/// The key that attests the approvals of this file.
const ATTESTATION_KEY: [u8; 32] = [0x5a; 32];

/// Stores [`ATTESTATION_KEY`] at the profile's attestation coordinate.
fn seed_attestation_key(profile: &Profile) {
    keyring_core::Entry::new(
        &profile.attestation_key_id.service,
        &profile.attestation_key_id.account,
    )
    .expect("Entry::new")
    .set_password(&URL_SAFE_NO_PAD.encode(ATTESTATION_KEY))
    .expect("seed attestation key");
}

/// Opens the keyed audit writer as an earlier keyed call of the server does.
/// The registry keeps it, and the log is enrolled, so a consent row can be
/// queued beside it.
fn cache_audit_writer(profile: &Profile, name: &str) {
    let access = stellar_agent_network::keyring::keyed_audit_access(
        profile,
        name,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    )
    .expect("access");
    stellar_agent_core::audit_log::AuditWriterRegistry::get_or_open_keyed(
        name,
        &profile.audit_log_path,
        access,
    )
    .expect("writer cached");
}

/// Approves `approval_id` as `approve --id` does beside the server: it queues
/// the consent row in the outbox, then persists the attestation.
fn approve(
    profile: &Profile,
    name: &str,
    store: &mut stellar_agent_core::approval::PendingApprovalStore,
    approval_id: &str,
) {
    use stellar_agent_core::approval::{
        AttestedApprover, ConsentAudit, ConsentAuthorization, Surface, attest_and_persist,
    };
    let entry = store.get(approval_id).expect("pending entry").clone();
    let outbox = stellar_agent_core::audit_log::AuditOutbox::for_log(
        &profile.audit_log_path,
        stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
            &profile.audit_log_hash_chain_key_id,
            &profile.audit_log_path,
        ),
    );
    attest_and_persist(
        store,
        &entry,
        &ATTESTATION_KEY,
        &stellar_agent_core::approval::fixtures::standard_binding(name),
        Surface::Cli,
        ConsentAudit::Outbox(&outbox),
        ConsentAuthorization::Standard(&AttestedApprover::Local),
        |_, _| Err("no grant".to_owned()),
    )
    .expect("approve");
}

/// The preparation has closed the approval store when it reads the nonce key,
/// so `approve` can work while that read waits for a person.
#[tokio::test]
#[serial]
async fn mpp_prepare_frees_the_approval_store_before_it_reads_the_nonce_key() {
    use stellar_agent_core::approval::PendingApprovalStore;
    use stellar_agent_test_support::keyring_mock::{ReadHook, hook_reads};

    const NAME: &str = "mpp-prepare-store-free";
    let mut fixture = mpp_fixture(NAME, [0xaf; 32], true, |r, _| r).await;
    let approvals = require_approval(&mut fixture);
    let store_path = approvals.path().join(format!("{NAME}.toml"));
    let nonce_key = &fixture.profile.mcp_nonce_key_alias;
    // One element per read: the approvals in the store, or `None` when it did
    // not open.
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_hook = std::sync::Arc::clone(&seen);
    let _hooks = hook_reads(vec![ReadHook::new(
        &nonce_key.service,
        &nonce_key.account,
        std::sync::Arc::new(move || {
            let store = PendingApprovalStore::open(store_path.clone()).ok();
            seen_in_hook
                .lock()
                .unwrap()
                .push(store.map(|store| store.snapshot(0).len()));
        }),
    )])
    .expect("read hook");

    prepare(&fixture.server, NAME, challenge(23)).await;
    assert_eq!(*seen.lock().unwrap(), [Some(1)]);
}

// A wrong nonce and an expired one must not reveal which check failed.
const EXPIRED_NONCE_MESSAGE: &str = "the nonce has expired, does not fit this commit, or was prepared before this server started. Ask stellar_mpp_authorization_status with authorization_id first. Prepare the same challenge again for a new nonce only in status prepared, approval_pending or ready";

/// The wire code and message of a refused commit.
async fn commit_refusal(server: &WalletServer, data: &serde_json::Value) -> (String, String) {
    let (code, message, _) = crate::common::assert_business_envelope(&commit(server, data).await);
    (code, message)
}

/// A commit before the approval leaves the nonce usable: after the approval
/// the same nonce signs once, and a further commit is a replay.
#[tokio::test]
#[serial]
async fn mpp_commit_nonce_survives_a_refusal_before_the_approval() {
    const NAME: &str = "mpp-early-commit";
    let mut fixture = mpp_fixture(NAME, [0xa9; 32], true, |r, _| r).await;
    let approvals = require_approval(&mut fixture);
    let data = prepare(&fixture.server, NAME, challenge(18)).await;
    assert_eq!(
        commit_refusal(&fixture.server, &data).await.0,
        "mpp.approval_invalid"
    );

    cache_audit_writer(&fixture.profile, NAME);
    let mut store = stellar_agent_core::approval::PendingApprovalStore::open(
        approvals.path().join(format!("{NAME}.toml")),
    )
    .expect("approval store");
    let approval_id = data["authorization"]["approval_id"].as_str().unwrap();
    approve(&fixture.profile, NAME, &mut store, approval_id);
    drop(store);

    let result = commit(&fixture.server, &data).await;
    assert_ne!(result.is_error, Some(true), "{}", result_json(&result));
    assert_eq!(
        commit_refusal(&fixture.server, &data).await.0,
        "mpp.authorization_replayed"
    );
    assert_eq!(
        fixture
            .signed_requests
            .load(std::sync::atomic::Ordering::SeqCst),
        1,
        "one nonce gives one signature"
    );
}

/// A nonce of another authorization refuses before the state is read, so the
/// answer does not tell whether the named charge exists.
#[tokio::test]
#[serial]
async fn mpp_commit_with_a_wrong_nonce_hides_an_unknown_authorization() {
    const NAME: &str = "mpp-wrong-nonce";
    let fixture = mpp_fixture(NAME, [0xaa; 32], true, |r, _| r).await;
    let mut data = prepare(&fixture.server, NAME, challenge(19)).await;
    data["authorization"]["authorization_id"] = URL_SAFE_NO_PAD.encode([0x11; 32]).into();
    let (code, message) = commit_refusal(&fixture.server, &data).await;
    assert_eq!(code, "nonce.expired");
    assert_eq!(message, EXPIRED_NONCE_MESSAGE);
}

/// Allows every call and moves the authorization clock to `expiry_ms`, as if
/// the time ran out while the policy was evaluated.
struct ExpiringPolicyEngine {
    clock: stellar_agent_network::clock::TestClockGuard,
    expiry_ms: u64,
}

impl stellar_agent_core::policy::PolicyEngine for ExpiringPolicyEngine {
    fn evaluate(
        &self,
        _tool: &stellar_agent_core::policy::ToolDescriptor,
        _args: &serde_json::Value,
        _profile: &Profile,
        _account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        _identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
        _counterparty_cache: Option<&dyn stellar_agent_core::policy::v1::CounterpartyCacheView>,
        _sep10_sessions: Option<&dyn stellar_agent_core::policy::v1::Sep10SessionView>,
        _sep45_sessions: Option<&dyn stellar_agent_core::policy::v1::Sep45SessionView>,
        _now_ms: u64,
    ) -> Result<stellar_agent_core::policy::Decision, stellar_agent_core::policy::PolicyError> {
        self.clock.set(self.expiry_ms);
        Ok(stellar_agent_core::policy::Decision::Allow)
    }
}

/// A nonce that expires while the policy gate waits refuses without a second
/// read of its key, which could wait for a person, and nothing is signed.
#[tokio::test]
#[serial(clock)]
#[serial]
async fn mpp_commit_refuses_a_nonce_that_expires_before_its_record() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use stellar_agent_test_support::keyring_mock::{ReadHook, hook_reads};

    const NAME: &str = "mpp-late-expiry";
    let mut fixture = mpp_fixture(NAME, [0xab; 32], true, |r, _| r).await;
    let data = prepare(&fixture.server, NAME, challenge(20)).await;
    let expiry_ms = data["nonce_expires_at_unix_ms"].as_u64().unwrap();
    fixture
        .server
        .set_policy_engine_for_test(std::sync::Arc::new(ExpiringPolicyEngine {
            clock: stellar_agent_network::clock::set_now_ms_for_test(expiry_ms - 1),
            expiry_ms,
        }));
    let nonce_key = &fixture.profile.mcp_nonce_key_alias;
    let key_reads = std::sync::Arc::new(AtomicUsize::new(0));
    let counted_reads = std::sync::Arc::clone(&key_reads);
    let _hooks = hook_reads(vec![ReadHook::new(
        &nonce_key.service,
        &nonce_key.account,
        std::sync::Arc::new(move || {
            counted_reads.fetch_add(1, Ordering::SeqCst);
        }),
    )])
    .expect("read hook");
    let (code, message) = commit_refusal(&fixture.server, &data).await;
    assert_eq!(code, "nonce.expired");
    assert_eq!(message, EXPIRED_NONCE_MESSAGE);
    assert_eq!(
        key_reads.load(Ordering::SeqCst),
        1,
        "only the first check, before the policy gate, read the nonce key"
    );
    assert_eq!(
        stellar_agent_network::clock::now_ms().unwrap(),
        expiry_ms,
        "the policy was evaluated, so the first check passed"
    );
    assert_eq!(
        fixture
            .signed_requests
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

/// A ledger read that fails before the claim leaves the charge usable but
/// spends the nonce: the same nonce is a replay, and preparing the same
/// challenge again returns the same authorization.
#[tokio::test]
#[serial]
async fn mpp_commit_failure_before_the_claim_spends_the_nonce() {
    const NAME: &str = "mpp-ledger-read";
    let fixture = mpp_fixture(NAME, [0xac; 32], true, |r, _| r.failing_ledger_read()).await;
    let input = challenge(21);
    let data = prepare(&fixture.server, NAME, input.clone()).await;
    assert_eq!(
        commit_refusal(&fixture.server, &data).await.0,
        "mpp.simulation_failed"
    );
    let (code, message) = commit_refusal(&fixture.server, &data).await;
    assert_eq!(code, "nonce.replayed");
    assert_eq!(
        message,
        "this nonce was already used. Ask stellar_mpp_authorization_status with authorization_id first. Prepare the same challenge again for a new nonce only in status prepared, approval_pending or ready"
    );
    let again = prepare(&fixture.server, NAME, input).await;
    assert_eq!(again["authorization"], data["authorization"]);
}

// ── A consent row queued beside the running server ───────────────────────────

/// A consent row `stellar-agent approve` queued while this server held the
/// writer is in the log before the signed entry leaves the wallet.
///
/// The writer is cached in-process by an earlier keyed call. The row is queued
/// in the outbox and the attestation persisted after it. The commit's own
/// acquisition, after it reads the approval, drains the row. The mock's handler
/// for the signed re-simulation refuses unless the row is in the log.
///
/// While `approve` holds the approval store, the prepare and the commit name
/// the lock. That commit claims nothing and leaves its nonce usable. Preparing
/// the same challenge again returns the same approved authorization.
/// The commit itself holds no store during the signed re-simulation, and has
/// spent the approval before it.
#[tokio::test]
#[serial]
async fn mpp_commit_drains_a_queued_consent_row_before_the_signed_resimulation() {
    use stellar_agent_core::approval::PendingApprovalStore;

    const NAME: &str = "mpp-consent-drain";
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_handler = std::sync::Arc::clone(&seen);
    let approvals = tempfile::tempdir().expect("approvals dir");
    let store_path = approvals.path().join(format!("{NAME}.toml"));
    let store_in_handler = store_path.clone();
    let mut fixture = mpp_fixture(NAME, [0xa7; 32], true, |r, profile| {
        let path = profile.audit_log_path.clone();
        r.on_signed(std::sync::Arc::new(move || {
            let log = stellar_agent_test_support::read_or_empty(&path);
            let store = PendingApprovalStore::open(store_in_handler.clone())
                .expect("the commit holds no approval store");
            seen_in_handler.lock().unwrap().push((
                log.contains(r#""kind":"approval_attested""#),
                store
                    .snapshot(0)
                    .iter()
                    .map(|view| view.kind_name)
                    .collect::<Vec<_>>(),
            ));
        }))
    })
    .await;
    require_approval_in(&mut fixture, approvals.path());

    let input = challenge(16);
    let held = PendingApprovalStore::open(store_path.clone()).expect("approval store");
    let refused = fixture
        .server
        .call_stellar_mpp_charge_prepare(NAME.to_owned(), input.clone())
        .await
        .expect("prepare must not error at the protocol layer");
    assert_locked(&refused);
    drop(held);
    let data = prepare(&fixture.server, NAME, input.clone()).await;
    let approval_id = data["authorization"]["approval_id"]
        .as_str()
        .expect("the charge requires approval")
        .to_owned();

    cache_audit_writer(&fixture.profile, NAME);

    // `approve --id` beside this server: queue the row, then persist.
    let mut store = PendingApprovalStore::open(store_path).expect("approval store");
    approve(&fixture.profile, NAME, &mut store, &approval_id);
    assert_locked(&commit(&fixture.server, &data).await);
    drop(store);
    let again = prepare(&fixture.server, NAME, input).await;
    assert_eq!(again["authorization"], data["authorization"]);
    assert!(
        !stellar_agent_test_support::read_or_empty(&fixture.profile.audit_log_path)
            .contains(r#""kind":"approval_attested""#),
        "the row is queued, not yet in the log"
    );

    let result = commit(&fixture.server, &data).await;
    assert_ne!(result.is_error, Some(true), "{}", result_json(&result));
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(true, vec!["Consumed"])],
        "the consent row must be in the log when the signed entry reaches the RPC"
    );

    let authorized = single_row(&fixture.profile, "mpp_charge_authorized");
    assert_eq!(authorized["tool"], "stellar_mpp_charge_commit");
    assert_eq!(authorized["chain_id"], "stellar:testnet");
    assert_eq!(
        authorized["authorization_id_hash"],
        sha256_hex(
            data["authorization"]["authorization_id"]
                .as_str()
                .expect("authorization_id")
                .as_bytes()
        )
    );
    assert_eq!(
        authorized["fingerprint_hash"],
        data["authorization"]["authorization_fingerprint"]
    );
    assert_eq!(
        authorized["legs"],
        serde_json::json!([{
            "action": "mpp_charge",
            "amount": "10000000",
            "asset": CONTRACT,
            "destination_redacted": stellar_agent_core::observability::RedactedStrkey::from_full(RECIPIENT).as_str(),
        }])
    );
    assert_eq!(
        authorized["payer_redacted"],
        stellar_agent_core::observability::RedactedStrkey::from_full(&fixture.payer).as_str()
    );
    assert_eq!(authorized["approval_present"], true);
    assert_eq!(authorized["policy_decision"], "allow");
}

// ── Receipt and settlement rows ──────────────────────────────────────────────

/// Commits one charge and returns the data of the commit answer. The
/// authorized row leaves an anchored log.
async fn authorized_charge(fixture: &MppFixture, name: &str, round: u8) -> serde_json::Value {
    let mut envelope = result_json(&prepare_and_commit(&fixture.server, name, round).await);
    assert_eq!(envelope["ok"], true, "{envelope}");
    envelope["data"].take()
}

/// The MPP state that the server of `fixture` uses.
fn open_state(fixture: &MppFixture, name: &str) -> stellar_agent_mpp::MppAuthorizationStore {
    stellar_agent_mpp::MppAuthorizationStore::open_for_read(
        name,
        &fixture.profile,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    )
    .expect("state")
    .expect("a prepare created the state")
}

/// Calls `tool` once while the audit log is cut off, then again with the log
/// restored, and returns the stored authorization as the refused call left it.
///
/// The refusal says that the state is stored and ends with `next_step`, and
/// the repeated call changes nothing in the stored authorization.
async fn refused_then_repeated(
    fixture: &MppFixture,
    name: &str,
    tool: &str,
    arguments: serde_json::Value,
    next_step: &str,
) -> stellar_agent_mpp::AuthorizationRecord {
    let log = &fixture.profile.audit_log_path;
    let anchored = std::fs::read(log).expect("anchored log");
    let mut client = crate::proof_rows::ProofClient::connect(fixture.server.clone()).await;
    let call = serde_json::json!({ "name": tool, "arguments": arguments });

    std::fs::write(log, b"").expect("cut the audit log off");
    let refused = client.request("tools/call", call.clone()).await;
    assert_eq!(
        crate::proof_rows::business_code(&refused).as_deref(),
        Ok("audit.tip_anchor_mismatch")
    );
    let envelope: serde_json::Value = serde_json::from_str(
        refused["result"]["content"][0]["text"]
            .as_str()
            .expect("the refusal is text"),
    )
    .expect("the refusal is an envelope");
    assert_eq!(
        envelope["error"]["details"],
        serde_json::json!({
            "state_stored": true,
            "authorization_id": arguments["authorization_id"],
        })
    );
    let message = envelope["error"]["message"].as_str().expect("message");
    assert!(message.ends_with(next_step), "{message}");
    let state = open_state(fixture, name);
    let load = || {
        state
            .load(
                arguments["authorization_id"]
                    .as_str()
                    .expect("authorization_id"),
            )
            .expect("record")
    };
    let record = load();

    std::fs::write(log, anchored).expect("restore the audit log");
    let repeated = client.request("tools/call", call).await;
    assert_ne!(repeated["result"]["isError"], true, "{repeated}");
    assert_eq!(
        serde_json::to_value(load()).expect("record JSON"),
        serde_json::to_value(&record).expect("record JSON"),
        "the repeated call changes no state"
    );
    record
}

/// A receipt whose row cannot be written answers the audit code and stays in
/// the state; the repeated call writes the one row.
#[tokio::test]
#[serial]
async fn mpp_receipt_row_failure_is_answered_and_a_repeat_writes_one_row() {
    const NAME: &str = "mpp-receipt-row";
    let fixture = mpp_fixture(NAME, [0xa9; 32], true, |r, _| r).await;
    let charge = authorized_charge(&fixture, NAME, 17).await;
    let id = charge["authorization_id"]
        .as_str()
        .expect("authorization_id");
    let digest = sha256_hex(MPP_RECEIPT.as_bytes());

    let record = refused_then_repeated(
        &fixture,
        NAME,
        "stellar_mpp_record_receipt",
        serde_json::json!({
            "authorization_id": id,
            "receipt": {"transport": "http", "value": URL_SAFE_NO_PAD.encode(MPP_RECEIPT)},
        }),
        ". The receipt is stored; its audit row is not confirmed. When the audit log works again, \
         repeat this call with the same receipt to write the row. Then call \
         stellar_mpp_reconcile_transaction.",
    )
    .await;
    assert_eq!(
        record.status(),
        stellar_agent_mpp::AuthorizationStatus::ReceiptObserved
    );
    assert_eq!(
        record
            .host_observation()
            .map(|observed| hex::encode(observed.receipt_digest)),
        Some(digest.clone())
    );

    let row = single_row(&fixture.profile, "mpp_receipt_observed");
    assert_eq!(row["tool"], "stellar_mpp_record_receipt");
    assert_eq!(row["chain_id"], "stellar:testnet");
    assert_eq!(row["authorization_id_hash"], sha256_hex(id.as_bytes()));
    assert_eq!(row["receipt_digest"], digest);
    assert_eq!(row["transaction_reference_redacted"], MPP_TX_HASH_REDACTED);
    assert_eq!(row["source_transport"], "http");
    assert_eq!(row["claimed_status"], "success");
}

/// Lets the endpoint report the settlement of the credential in `charge`, an
/// answer of [`authorized_charge`], and returns the transaction hash.
async fn serve_settlement(fixture: &MppFixture, charge: &serde_json::Value) -> String {
    use stellar_agent_network::signing::{SoftwareSigningKey, envelope_signing::attach_signature};

    let authorization = charge["credential"]["authorization"]
        .as_str()
        .expect("HTTP credential");
    let signed = attach_signature(
        &mpp_server_envelope(authorization),
        &SoftwareSigningKey::new_from_bytes(MPP_SERVER_SEED),
        stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
    )
    .await
    .expect("server signature");
    serve_mpp_settlement(&fixture._mock, &signed).await
}

/// The tool stores the settlement of a withheld charge. The endpoint gives each
/// charge the same nonce, and the second challenge has the expiry of the first,
/// so the settlement of the first charge also proves the second.
#[tokio::test]
#[serial]
async fn mpp_reconcile_settles_a_withheld_charge() {
    const NAME: &str = "mpp-settle-withheld";
    let fixture = mpp_fixture(NAME, [0xac; 32], true, |r, _| r).await;
    let charge = authorized_charge(&fixture, NAME, 19).await;
    let hash = serve_settlement(&fixture, &charge).await;
    let state = open_state(&fixture, NAME);
    let paid = state
        .load(
            charge["authorization_id"]
                .as_str()
                .expect("authorization_id"),
        )
        .expect("paid record");
    let input = challenge_expiring(20, paid.expires_at().cast_unsigned());
    let prepared = prepare(&fixture.server, NAME, input).await;
    let id = prepared["authorization"]["authorization_id"]
        .as_str()
        .expect("authorization_id");
    let now = paid.updated_at();
    state.claim_ready(id, now).expect("claim");
    state
        .mark_delivery_pending(id, [1; 32], now)
        .expect("credential built");
    state.mark_authorized_withheld(id, now).expect("withheld");

    let mut client = crate::proof_rows::ProofClient::connect(fixture.server.clone()).await;
    let answer = client
        .request(
            "tools/call",
            serde_json::json!({
                "name": "stellar_mpp_reconcile_transaction",
                "arguments": {"authorization_id": id, "transaction_hash": hash},
            }),
        )
        .await;
    assert_ne!(answer["result"]["isError"], true, "{answer}");
    assert_eq!(
        state.load(id).expect("record").status(),
        stellar_agent_mpp::AuthorizationStatus::Settled
    );
}

/// A settlement whose row cannot be written answers the audit code and keeps
/// its ledger outcome; the repeated call writes the one row.
#[tokio::test]
#[serial]
async fn mpp_settlement_row_failure_is_answered_and_a_repeat_writes_one_row() {
    const NAME: &str = "mpp-settlement-row";
    let fixture = mpp_fixture(NAME, [0xaa; 32], true, |r, _| r).await;
    let charge = authorized_charge(&fixture, NAME, 18).await;
    let id = charge["authorization_id"]
        .as_str()
        .expect("authorization_id");
    let hash = serve_settlement(&fixture, &charge).await;

    let record = refused_then_repeated(
        &fixture,
        NAME,
        "stellar_mpp_reconcile_transaction",
        serde_json::json!({"authorization_id": id, "transaction_hash": hash}),
        ". The outcome is stored; its audit row is not confirmed. Read it with \
         stellar_mpp_authorization_status. When the audit log works again, repeat this call to \
         write the row.",
    )
    .await;
    assert_eq!(
        record.status(),
        stellar_agent_mpp::AuthorizationStatus::Settled
    );
    assert!(matches!(
        record.ledger_outcome(),
        stellar_agent_mpp::state::LedgerOutcome::Settled { ledger: 1_234, .. }
    ));

    let row = single_row(&fixture.profile, "mpp_settlement_reconciled");
    assert_eq!(row["tool"], "stellar_mpp_reconcile_transaction");
    assert_eq!(row["chain_id"], "stellar:testnet");
    assert_eq!(row["authorization_id_hash"], sha256_hex(id.as_bytes()));
    assert_eq!(
        row["transaction_reference_redacted"],
        stellar_agent_core::hex::redact_hex_first8_last8(&hash)
    );
    assert_eq!(row["ledger"], 1_234);
    assert_eq!(row["verified_outcome"], "settled");
}

fn profile_chain_cap_engine(profile_name: &str) -> stellar_agent_core::PolicyEngineV1 {
    use stellar_agent_core::policy::Decision;
    use stellar_agent_core::policy::v1::criteria::per_period_cap::{PerPeriodCapCriterion, Window};
    use stellar_agent_core::{PolicyDocument, PolicyEngineV1, PolicyRule, RuleMatch, ScopeId};
    PolicyEngineV1::new(
        PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            signature: None,
            rules: vec![
                PolicyRule {
                    r#match: RuleMatch {
                        tool: "*".into(),
                        chain: "stellar:testnet".into(),
                    },
                    criteria: vec![Box::new(PerPeriodCapCriterion::new(
                        CONTRACT.into(),
                        Window::parse("1d").expect("window"),
                        15_000_000,
                    ))],
                    decision: Decision::Allow,
                    allow_opaque_signing: false,
                },
                PolicyRule {
                    r#match: RuleMatch {
                        tool: "*".into(),
                        chain: "*".into(),
                    },
                    criteria: vec![],
                    decision: Decision::Allow,
                    allow_opaque_signing: false,
                },
            ],
        },
        profile_name.into(),
    )
}

fn assert_profile_chain_authorization_window(profile: &Profile, name: &str) {
    use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
    let state = PolicyStateStore::new();
    stellar_agent_network::policy_state::PersistedWindowStore::for_profile(name)
        .load_into(name, profile, &state)
        .expect("persisted authorization");
    assert_eq!(
        state
            .query_window(
                &StateKey::new(
                    name,
                    1,
                    &stellar_agent_core::policy::v1::value::asset_normalise(CONTRACT),
                    86_400
                ),
                stellar_agent_core::timefmt::now_unix_ms().expect("clock"),
            )
            .expect("window"),
        (10_000_000, 1),
    );
}

#[tokio::test]
#[serial]
async fn profile_chain_mpp_accounting_persists_cap() {
    const NAME: &str = "chain-mpp";
    let mut fixture = mpp_fixture(NAME, [0xa8; 32], true, |responder, _| responder).await;
    fixture
        .server
        .set_policy_engine_for_test(std::sync::Arc::new(profile_chain_cap_engine(NAME)));
    let prepared = fixture
        .server
        .call_stellar_mpp_charge_prepare(NAME.into(), challenge(2))
        .await
        .expect("second authorization prepare");
    let prepared = result_json(&prepared);
    assert_eq!(prepared["ok"], true, "{prepared}");
    let first = prepare_and_commit(&fixture.server, NAME, 1).await;
    let first = result_json(&first);
    assert_eq!(first["ok"], true, "{first}");
    assert!(!first["data"]["credential"].is_null());
    assert_profile_chain_authorization_window(&fixture.profile, NAME);

    let data = &prepared["data"];
    let second = fixture
        .server
        .call_stellar_mpp_charge_commit(
            data["authorization"]["authorization_id"]
                .as_str()
                .expect("authorization id")
                .into(),
            data["nonce"].as_str().expect("commit nonce").into(),
            data["nonce_expires_at_unix_ms"].as_u64().expect("expiry"),
        )
        .await
        .expect("second commit");
    assert_eq!(
        crate::common::assert_business_envelope(&second).0,
        "policy.deny.per_period_cap_exceeded"
    );
    assert_eq!(
        fixture
            .signed_requests
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_profile_chain_authorization_window(&fixture.profile, NAME);
}

#[tokio::test]
#[serial]
async fn profile_chain_x402_accounting_persists_cap() {
    use stellar_agent_mcp::server::X402CreatePaymentArgs;
    const NAME: &str = "chain-x402";
    let mut fixture = mpp_fixture(NAME, [0x79; 32], true, |responder, _| responder).await;
    fixture
        .server
        .set_policy_engine_for_test(std::sync::Arc::new(profile_chain_cap_engine(NAME)));
    let args = || X402CreatePaymentArgs {
        approval_nonce: None,
        chain_id: "stellar:testnet".into(),
        address: None,
        payment_required: serde_json::json!({
            "scheme": "exact", "network": "stellar:testnet", "asset": CONTRACT,
            "amount": "10000000", "payTo": RECIPIENT, "maxTimeoutSeconds": 300,
            "extra": { "areFeesSponsored": true }
        })
        .to_string(),
        business_id: None,
    };
    let first = fixture
        .server
        .call_stellar_x402_create_payment(args())
        .await
        .expect("authorization");
    let first = result_json(&first);
    assert_eq!(first["ok"], true, "{first}");
    assert!(first["data"]["paymentSignature"].as_str().is_some());
    assert_profile_chain_authorization_window(&fixture.profile, NAME);
    let second = fixture
        .server
        .call_stellar_x402_create_payment(args())
        .await
        .expect("cap refusal");
    assert_eq!(
        crate::common::assert_business_envelope(&second).0,
        "policy.deny.per_period_cap_exceeded"
    );
    assert_eq!(
        fixture
            .signed_requests
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_profile_chain_authorization_window(&fixture.profile, NAME);
}

#[tokio::test]
#[serial]
async fn split_mpp_approval_prepare_records_commit_request() {
    use stellar_agent_core::approval::PendingApprovalStore;
    use stellar_agent_core::policy::v1::criteria::per_period_cap::{PerPeriodCapCriterion, Window};
    use stellar_agent_core::policy::{ApprovalRequest, Decision};
    use stellar_agent_core::{PolicyDocument, PolicyEngineV1, PolicyRule, RuleMatch, ScopeId};

    const NAME: &str = "mpp-split-approval";
    let mut fixture = mpp_fixture(NAME, [0xb7; 32], true, |r, _| r).await;
    let cache = std::sync::Arc::new(crate::common::CountingCounterpartyCache::default());
    fixture
        .server
        .set_counterparty_resolver_for_test(cache.clone());
    let approvals = tempfile::tempdir().unwrap();
    fixture
        .server
        .set_approval_dir_for_test(approvals.path().to_owned());
    use stellar_agent_core::policy::v1::criteria::minimum_reserve::MinimumReserveCriterion;
    for (prepare, commit, expected) in [
        ("deny", "allow", "policy.deny.no_matching_rule"),
        ("deny", "error", "policy.deny.no_matching_rule"),
        ("error", "allow", "policy.engine_required"),
        ("allow", "deny", "policy.deny.no_matching_rule"),
        ("review", "deny", "policy.deny.no_matching_rule"),
        ("allow", "error", "policy.engine_required"),
        ("review", "error", "policy.engine_required"),
    ] {
        let rules = [
            ("stellar_mpp_charge_prepare", prepare),
            ("stellar_mpp_charge_commit", commit),
        ]
        .into_iter()
        .filter(|(_, action)| *action != "deny")
        .map(|(tool, action)| PolicyRule {
            r#match: RuleMatch {
                tool: tool.into(),
                chain: "*".into(),
            },
            criteria: if action == "error" {
                vec![Box::new(MinimumReserveCriterion::new(0))]
            } else {
                vec![]
            },
            decision: if action == "review" {
                Decision::RequireApproval(ApprovalRequest::new("review".into(), 600))
            } else {
                Decision::Allow
            },
            allow_opaque_signing: false,
        })
        .collect();
        fixture
            .server
            .set_policy_engine_for_test(std::sync::Arc::new(PolicyEngineV1::new(
                PolicyDocument {
                    version: 1,
                    scope: ScopeId::AllProfiles,
                    signature: None,
                    rules,
                },
                NAME.into(),
            )));
        let result = fixture
            .server
            .call_stellar_mpp_charge_prepare(NAME.into(), challenge(29))
            .await
            .unwrap();
        let case = format!("{prepare}/{commit}");
        let (code, _, text) = crate::common::assert_business_envelope_for(&result, &case);
        assert_eq!(code, expected, "{case}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(body.get("data").is_none(), "{case}: {body}");
        assert!(body.get("nonce").is_none(), "{case}: {body}");
        assert!(mpp_state_absent(fixture._home.path(), NAME));
        assert_eq!(approvals.path().read_dir().unwrap().count(), 0);
    }
    let document = PolicyDocument {
        version: 1,
        scope: ScopeId::AllProfiles,
        signature: None,
        rules: vec![
            PolicyRule {
                r#match: RuleMatch {
                    tool: "stellar_mpp_charge_prepare".into(),
                    chain: "*".into(),
                },
                criteria: vec![],
                decision: Decision::Allow,
                allow_opaque_signing: false,
            },
            PolicyRule {
                r#match: RuleMatch {
                    tool: "stellar_mpp_charge_commit".into(),
                    chain: "*".into(),
                },
                criteria: vec![Box::new(PerPeriodCapCriterion::new(
                    CONTRACT.into(),
                    Window::parse("1d").unwrap(),
                    15_000_000,
                ))],
                decision: Decision::RequireApproval(ApprovalRequest::new("mpp-policy".into(), 617)),
                allow_opaque_signing: false,
            },
        ],
    };
    let commit_review = std::sync::Arc::new(PolicyEngineV1::new(document, NAME.into()));
    let prepare_review =
        std::sync::Arc::new(super::toolset_payment_context::PerToolEngine::default());
    prepare_review.decide(
        "stellar_mpp_charge_prepare",
        Decision::RequireApproval(ApprovalRequest::new("review".into(), 600)),
    );
    seed_attestation_key(&fixture.profile);
    cache_audit_writer(&fixture.profile, NAME);
    for attempt in 0..4 {
        fixture.server.set_policy_engine_for_test(if attempt == 0 {
            prepare_review.clone()
        } else {
            commit_review.clone()
        });
        let cache_reads = cache.reads();
        let result = fixture
            .server
            .call_stellar_mpp_charge_prepare(NAME.into(), challenge(30 + attempt))
            .await
            .unwrap();
        let prepared = result_json(&result);
        assert_eq!(
            cache.reads() - cache_reads,
            1,
            "MPP pair shares one cache acquisition"
        );
        assert_eq!(prepared["ok"], true, "{prepared}");
        let data = &prepared["data"];
        assert_eq!(data["authorization"]["status"], "approval_pending");
        assert!(data.get("credential").is_none());
        let authorization_id = data["authorization"]["authorization_id"].as_str().unwrap();
        if attempt == 0 {
            assert_eq!(
                prepare_review.arguments_for("stellar_mpp_charge_commit"),
                [serde_json::json!({"authorization_id": authorization_id})]
            );
        }
        let approval_id = data["authorization"]["approval_id"]
            .as_str()
            .expect("pending authorization carries an approval ID");
        let mut store =
            PendingApprovalStore::open(approvals.path().join(format!("{NAME}.toml"))).unwrap();
        let entry = store.get(approval_id).unwrap().clone();
        assert!(entry.expires_at_unix_ms - entry.created_at_unix_ms <= 300_000);
        assert!(
            entry.expires_at_unix_ms
                <= data["authorization"]["expires_at_unix"].as_u64().unwrap() * 1_000
        );
        if attempt == 2 {
            store
                .record_attestation(
                    approval_id,
                    [0; 32],
                    stellar_agent_core::approval::AttestedApprover::Local,
                )
                .unwrap();
        } else if attempt == 3 {
            approve(&fixture.profile, NAME, &mut store, approval_id);
        }
        drop(store);
        let result = fixture
            .server
            .call_stellar_mpp_charge_commit(
                authorization_id.into(),
                data["nonce"].as_str().unwrap().into(),
                data["nonce_expires_at_unix_ms"].as_u64().unwrap(),
            )
            .await
            .unwrap();
        let result = result_json(&result);
        if attempt < 3 {
            assert!(result["data"].get("credential").is_none(), "{result}");
            assert_eq!(result["error"]["code"], "mpp.approval_invalid", "{result}");
        } else {
            assert_eq!(result["ok"], true, "{result}");
        }
    }
    assert_eq!(
        fixture
            .signed_requests
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

// ── The RPC credential of the profile ────────────────────────────────────────

/// Reconciles `id` against a transaction hash.
async fn reconcile(
    server: &WalletServer,
    id: &str,
) -> Result<rmcp::model::CallToolResult, rmcp::ErrorData> {
    server
        .call_stellar_mpp_reconcile_transaction(id.to_owned(), "ab".repeat(32))
        .await
}

/// Prepare, commit and reconcile send the credential on every request to an
/// endpoint that answers HTTP 401 without it.
#[tokio::test]
#[serial]
async fn the_mpp_tools_send_the_primary_credential() {
    const NAME: &str = "mpp-credential";
    let mut fixture = mpp_fixture(NAME, [0xab; 32], true, |r, _| r).await;
    stellar_agent_test_support::rpc_credential::require_rpc_credential(&fixture._mock).await;
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({"method": "getTransaction"}),
        ))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(
            serde_json::json!({"status": "NOT_FOUND", "latestLedger": 2000, "oldestLedger": 1}),
        ))
        .with_priority(2)
        .mount(&fixture._mock)
        .await;
    crate::common::bind_rpc_credential(
        &mut fixture.profile,
        stellar_agent_core::profile::schema::ProviderRole::Primary,
        true,
    );
    fixture.server = WalletServer::new(fixture.profile.clone()).expect("WalletServer::new");

    let charge = authorized_charge(&fixture, NAME, 19).await;
    let id = charge["authorization_id"]
        .as_str()
        .expect("authorization_id");
    let invalid = fixture
        .server
        .call_stellar_mpp_reconcile_transaction(id.to_owned(), "AB".repeat(32))
        .await
        .unwrap();
    let (code, message, _) = crate::common::assert_business_envelope(&invalid);
    assert_eq!(code, "mpp.transaction_hash_invalid");
    assert_eq!(
        message,
        stellar_agent_test_support::rejected_value::TRANSACTION_HASH_INVALID
    );
    let answer = reconcile(&fixture.server, id)
        .await
        .expect("no protocol error");
    let (code, _, text) = crate::common::assert_business_envelope(&answer);
    assert_eq!(code, "mpp.reconciliation_unavailable", "{text}");

    let trace = crate::common::credential_trace(&fixture._mock).await;
    for expected in ["simulateTransaction", "getTransaction"] {
        assert!(
            trace.iter().any(|(method, _)| method == expected),
            "{expected}: {trace:?}"
        );
    }
    assert!(trace.iter().all(|(_, keyed)| *keyed), "{trace:?}");
}

/// Without a usable client the three tools answer the fault and send no
/// request.
#[tokio::test]
#[serial]
async fn the_mpp_tools_report_a_primary_client_fault() {
    const NAME: &str = "mpp-client-fault";
    let fixture = mpp_fixture(NAME, [0xac; 32], true, |r, _| r).await;
    for (round, fault) in (20..).zip(crate::common::PrimaryClientFault::ALL) {
        let data = prepare(&fixture.server, NAME, challenge(round)).await;
        let id = data["authorization"]["authorization_id"]
            .as_str()
            .expect("authorization_id");
        let before = crate::common::received_methods(&fixture._mock).await.len();
        let mut profile = fixture.profile.clone();
        fault.apply(&mut profile);
        let server = WalletServer::new(profile).expect("WalletServer::new");

        let prepared = server
            .call_stellar_mpp_charge_prepare(NAME.to_owned(), challenge(round + 10))
            .await;
        fault.assert_answer("stellar_mpp_charge_prepare", prepared);
        let committed = server
            .call_stellar_mpp_charge_commit(
                id.to_owned(),
                data["nonce"].as_str().expect("nonce").to_owned(),
                data["nonce_expires_at_unix_ms"].as_u64().expect("expiry"),
            )
            .await;
        fault.assert_answer("stellar_mpp_charge_commit", committed);
        fault.assert_answer(
            "stellar_mpp_reconcile_transaction",
            reconcile(&server, id).await,
        );
        assert_eq!(
            crate::common::received_methods(&fixture._mock).await.len(),
            before
        );
    }
}

/// An endpoint that refuses the configured credential gives its own code from
/// each MPP tool, and the text names no endpoint and no key. HTTP 500 at the
/// same request keeps the code of the tool.
///
/// A refused prepare stores nothing. A refused ledger read signs nothing and
/// leaves the charge ready. A refused re-simulation follows the signature, so
/// its answer names the signed request and no credential. A refused
/// reconciliation leaves the stored outcome.
#[tokio::test]
#[serial]
async fn the_mpp_tools_report_a_refused_credential() {
    use stellar_agent_mpp::AuthorizationStatus;

    const REFUSED: &str = "network.rpc_credential_refused";
    const SIMULATION: &str = "simulateTransaction";
    for (status, name, seed, failed, unavailable) in [
        (401, "mpp-refused-401", 0xb1, REFUSED, REFUSED),
        (403, "mpp-refused-403", 0xb2, REFUSED, REFUSED),
        (
            500,
            "mpp-refused-500",
            0xb3,
            "mpp.simulation_failed",
            "mpp.reconciliation_unavailable",
        ),
    ] {
        let mut fixture = mpp_fixture(name, [seed; 32], true, |r, _| r).await;
        crate::common::bind_rpc_credential(
            &mut fixture.profile,
            stellar_agent_core::profile::schema::ProviderRole::Primary,
            true,
        );
        fixture.server = WalletServer::new(fixture.profile.clone()).expect("WalletServer::new");
        let answer = async |method: &str| {
            answer_with_status(
                &fixture._mock,
                serde_json::json!({"method": method}),
                status,
            )
            .await
        };
        let refusal = |result: &rmcp::model::CallToolResult, expected: &str| {
            let (code, _, text) = crate::common::assert_business_envelope(result);
            assert_eq!(code, expected, "{status}: {text}");
            assert_hides_endpoint_and_credential(&text, &fixture._mock);
            result_json(result)
        };

        let answered = answer(SIMULATION).await;
        let prepared = fixture
            .server
            .call_stellar_mpp_charge_prepare(name.to_owned(), challenge(40))
            .await
            .expect("no protocol error");
        refusal(&prepared, failed);
        assert!(mpp_state_absent(fixture._home.path(), name));
        drop(answered);

        let data = prepare(&fixture.server, name, challenge(41)).await;
        let id = data["authorization"]["authorization_id"]
            .as_str()
            .expect("authorization_id");
        let stored = || {
            open_state(&fixture, name)
                .load(id)
                .expect("record")
                .status()
        };
        let answered = answer("getLatestLedger").await;
        let unsigned = refusal(&commit(&fixture.server, &data).await, failed);
        assert!(unsigned["error"]["details"].is_null(), "{unsigned}");
        assert_eq!(stored(), AuthorizationStatus::Ready);
        drop(answered);

        // The nonce of the refused commit is spent.
        let data = prepare(&fixture.server, name, challenge(41)).await;
        let answered = answer(SIMULATION).await;
        let signed = refusal(&commit(&fixture.server, &data).await, failed);
        assert!(
            signed["error"]["details"]["signature_expiration_ledger"].is_u64(),
            "{signed}"
        );
        assert!(signed.get("data").is_none(), "{signed}");
        assert_withheld_after_booking(
            &fixture.profile,
            &data["authorization"],
            "resimulation",
            true,
        );
        drop(answered);

        let before = stored();
        let _answered = answer("getTransaction").await;
        let reconciled = reconcile(&fixture.server, id)
            .await
            .expect("no protocol error");
        refusal(&reconciled, unavailable);
        assert_eq!(stored(), before);

        let trace = crate::common::credential_trace(&fixture._mock).await;
        assert!(trace.iter().all(|(_, keyed)| *keyed), "{trace:?}");
    }
}
