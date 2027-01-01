pub mod child_process;
#[cfg(feature = "testnet-acceptance")]
pub mod payment_matrix;
pub mod policy_mock;
pub mod server_binary;
pub mod source_contracts;
pub mod v1_engine_mock;

use std::sync::{Arc, Mutex};

use rmcp::model::CallToolResult;
use stellar_agent_test_support::rpc_credential::{
    RPC_CREDENTIAL, RPC_CREDENTIAL_HEADER, carries_rpc_credential,
};
use stellar_agent_test_support::signed_envelope::{TESTNET_PASSPHRASE, get_network_result};

/// The code of a write entry that a mainnet profile without complete setup
/// meets in this build.
#[allow(dead_code, reason = "shared across integration-test binaries")]
pub const UNADMITTED_MAINNET_CODE: &str = if stellar_agent_core::build_info::MAINNET_WRITE {
    "network.protected_write_refused"
} else {
    "network.mainnet_write_forbidden"
};

/// Signed testnet provenance for a synthetic payment-approval engine's isolated fixture.
#[allow(dead_code, clippy::expect_used, reason = "shared test fixture")]
pub fn payment_recovery_policy(
    server: &stellar_agent_mcp::server::WalletServer,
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
    let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
        "fixture", "signer", "fixture", "nonce",
    )
    .build();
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

/// The toolset pin key the toolset suites tag their install records under and
/// hand the server through `set_toolset_pin_key_for_test`.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
#[must_use]
pub fn toolset_pin_key() -> stellar_agent_toolsets_runtime::PinKey {
    stellar_agent_toolsets_runtime::PinKey::from_bytes(zeroize::Zeroizing::new([0x5a; 32]))
}

/// Passphrase of a third Stellar network — neither testnet nor mainnet.
///
/// An endpoint reporting it under a testnet profile is the plain
/// wrong-endpoint case: the mismatch refusal fires, and the mainnet guard
/// (which has a refusal of its own) does not.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub const FUTURENET_PASSPHRASE: &str = "Test SDF Future Network ; October 2022";

/// The network passphrase a mocked RPC endpoint reports from `getNetwork`.
///
/// Every commit tool probes endpoint identity on the client it will submit
/// with, so any mock serving a commit path has to answer `getNetwork`. The
/// passphrase sits behind a lock so one running mock server can report two
/// different identities across two calls, which is how a test observes the
/// state a refused commit left behind.
#[derive(Clone)]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub struct EndpointNetwork(Arc<Mutex<String>>);

#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
impl EndpointNetwork {
    /// Reports the canonical testnet passphrase.
    #[must_use]
    pub fn testnet() -> Self {
        Self::reporting(TESTNET_PASSPHRASE)
    }

    /// Reports `passphrase`.
    #[must_use]
    pub fn reporting(passphrase: &str) -> Self {
        Self(Arc::new(Mutex::new(passphrase.to_owned())))
    }

    /// Changes the passphrase every subsequent `getNetwork` answers with.
    pub fn set(&self, passphrase: &str) {
        *self.0.lock().expect("endpoint network lock") = passphrase.to_owned();
    }

    /// The `getNetwork` JSON-RPC result body for the current passphrase.
    #[must_use]
    pub fn result(&self) -> serde_json::Value {
        get_network_result(&self.0.lock().expect("endpoint network lock"))
    }
}

/// Fixed non-secret 32-byte value used as the audit chain-root HMAC key by
/// every test in a binary that calls [`install_test_audit_key`].
///
/// MUST be identical across every call within one test binary — see that
/// function's doc comment for why a per-call random key (the naive seeding
/// choice) breaks `AuditWriterRegistry`'s process-lifetime cache.
const TEST_AUDIT_KEY_BYTES: [u8; 32] = [0x37_u8; 32];

/// The audit log directories `install_test_audit_key` has handed out, each
/// with the keyring store it was handed out under, the current one last.
///
/// One directory serves one keyring store: a test that installs a fresh mock
/// store gets a fresh directory, and every later call under that store reuses
/// it, also after the test deletes the audit key from it. Holding the store
/// keeps its address from being reused by a later store. Earlier directories
/// stay alive for the process, so a writer a finished test still references
/// never loses its file. Cargo's integration-test scratch directory holds
/// these process-lived paths outside the system temp directory.
static TEST_AUDIT_LOG_DIRS: Mutex<Vec<(Arc<keyring_core::CredentialStore>, tempfile::TempDir)>> =
    Mutex::new(Vec::new());
static TEST_AUDIT_PROFILES: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn evict_stale_audit_writers() {
    let stale: Vec<String> = {
        let mut profiles = TEST_AUDIT_PROFILES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *profiles)
    };
    for name in stale {
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(&name);
    }
}

fn track_audit_profile(profile: &stellar_agent_core::profile::schema::Profile) {
    let name = stellar_agent_core::profile::name::profile_name_for_approval(profile);
    let mut profiles = TEST_AUDIT_PROFILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !profiles.contains(&name) {
        profiles.push(name);
    }
}

/// Redirects `profile.audit_log_path` into the audit log directory of the
/// current mock keyring and seeds a fixed 32-byte audit chain-root HMAC key at
/// the profile's `audit_log_hash_chain_key_id` keyring coordinate, under the
/// process-global mock keyring store
/// (`stellar_agent_test_support::keyring_mock::install` must already be
/// installed by the caller).
///
/// Every full commit/submit round-trip test needs this: `require_value_audit_writer`
/// refuses BEFORE the signer is loaded or the transaction is submitted unless
/// the profile's audit chain-root key is acquirable — mirrors
/// `install_test_nonce_key`'s per-test seeding pattern for the nonce mint's
/// HMAC key.
///
/// # One log per keyring, a fixed key
///
/// The keyring holds a log's tip anchor and audit binding beside its key, and
/// the platform keyring keeps them for as long as the log exists. A log that
/// outlives the keyring entries describing it is a log whose anchor was
/// deleted, which every keyed writer refuses with `audit.tip_anchor_missing`.
/// So under a keyring store this function has not seen (the caller installed
/// a fresh one) the profile gets a fresh log directory, and the process-global
/// `AuditWriterRegistry` entry for its profile name is dropped, since that
/// cache pins `(log_path, hmac_key)` per profile name and a later call
/// presenting a different path fails closed (`WriterError::PathMismatch`).
/// Under the same keyring the directory, and so the path, stays the same for
/// every call. The key is fixed so a cached writer never sees a different
/// fingerprint (`WriterError::HmacKeyMismatch`). Redirecting to a temp
/// directory (rather than the real `canonical_data_root()` default, which
/// `default_audit_log_path_for` does NOT gate behind `STELLAR_AGENT_HOME`)
/// also keeps these tests from writing a real file under the developer's or
/// CI runner's actual home directory.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn install_test_audit_key(profile: &mut stellar_agent_core::profile::schema::Profile) {
    use base64::Engine as _;

    let store = keyring_core::get_default_store().expect("a mock keyring store is installed");
    let mut dirs = TEST_AUDIT_LOG_DIRS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let same_store = dirs
        .last()
        .is_some_and(|(current, _)| Arc::ptr_eq(current, &store));
    if !same_store {
        evict_stale_audit_writers();
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(
            &stellar_agent_core::profile::name::profile_name_for_approval(profile),
        );
        dirs.push((
            store,
            tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir for audit log"),
        ));
    }
    track_audit_profile(profile);
    let (_, dir) = dirs.last().expect("a current audit log directory");
    profile.audit_log_path = dir
        .path()
        .join(format!("{}.jsonl", profile.mcp_signer_default.account));
    drop(dirs);

    let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(TEST_AUDIT_KEY_BYTES);
    let coord = &profile.audit_log_hash_chain_key_id;
    keyring_core::Entry::new(&coord.service, &coord.account)
        .expect("Entry::new for audit key")
        .set_password(&key_b64)
        .expect("set_password for audit key");
}

/// Installs the test audit key and audit log directory for `profile`, naming
/// `case_label` in any setup panic.
///
/// # Panics
///
/// Panics if the mock keyring store, temporary directory, or keyring write
/// fails.
#[allow(
    dead_code,
    clippy::panic,
    reason = "shared across integration-test binaries; setup failures name the table case"
)]
pub fn install_test_audit_key_for(
    profile: &mut stellar_agent_core::profile::schema::Profile,
    case_label: &str,
) {
    use base64::Engine as _;

    let store = keyring_core::get_default_store().unwrap_or_else(|| {
        panic!("case {case_label}: a mock keyring store is installed");
    });
    let mut dirs = TEST_AUDIT_LOG_DIRS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let same_store = dirs
        .last()
        .is_some_and(|(current, _)| Arc::ptr_eq(current, &store));
    if !same_store {
        evict_stale_audit_writers();
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(
            &stellar_agent_core::profile::name::profile_name_for_approval(profile),
        );
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap_or_else(|e| panic!("case {case_label}: tempdir for audit log: {e}"));
        dirs.push((store, dir));
    }
    track_audit_profile(profile);
    let (_, dir) = dirs
        .last()
        .unwrap_or_else(|| panic!("case {case_label}: a current audit log directory"));
    profile.audit_log_path = dir
        .path()
        .join(format!("{}.jsonl", profile.mcp_signer_default.account));
    drop(dirs);

    let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(TEST_AUDIT_KEY_BYTES);
    let coord = &profile.audit_log_hash_chain_key_id;
    keyring_core::Entry::new(&coord.service, &coord.account)
        .unwrap_or_else(|e| panic!("case {case_label}: Entry::new for audit key: {e}"))
        .set_password(&key_b64)
        .unwrap_or_else(|e| panic!("case {case_label}: set_password for audit key: {e}"));
}

/// Asserts the shared business-error envelope invariants on a tool result and
/// returns `(code, message, full_text)` for further per-test assertions.
///
/// The normalised business-error wire contract is:
///
/// ```json
/// { "ok": false, "error": { "code": "...", "message": "..." }, "request_id": "..." }
/// ```
///
/// This checks `is_error == Some(true)`, `ok == false`, and a non-empty
/// `request_id`, then extracts `error.code` and `error.message`.
///
/// `request_id` is freshly minted per call and therefore intentionally excluded
/// from the returned tuple: indistinguishability comparisons across two refusals
/// must compare `(code, message)`, never the full JSON.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn assert_business_envelope(result: &CallToolResult) -> (String, String, String) {
    assert_eq!(
        result.is_error,
        Some(true),
        "business-error result must set is_error = true"
    );
    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("business-error result must carry a text content block");
    let value: serde_json::Value =
        serde_json::from_str(&text).expect("business-error content must be JSON");
    assert_eq!(
        value["ok"],
        serde_json::json!(false),
        "business-error envelope must have ok:false: {value}"
    );
    assert!(
        value["request_id"].as_str().is_some_and(|s| !s.is_empty()),
        "business-error envelope must carry a non-empty request_id: {value}"
    );
    let code = value["error"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let message = value["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    (code, message, text)
}

/// Asserts the shared business-error envelope invariants on `result` and names
/// `case_label` in every failure message.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn assert_business_envelope_for(
    result: &CallToolResult,
    case_label: &str,
) -> (String, String, String) {
    assert_eq!(
        result.is_error,
        Some(true),
        "case {case_label}: business-error result must set is_error = true"
    );
    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone());
    assert!(
        text.is_some(),
        "case {case_label}: business-error result must carry a text content block"
    );
    let text = text.unwrap_or_default();
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(&text);
    assert!(
        parsed.is_ok(),
        "case {case_label}: business-error content must be JSON: {parsed:?}"
    );
    let value = parsed.unwrap_or(serde_json::Value::Null);
    assert_eq!(
        value["ok"],
        serde_json::json!(false),
        "case {case_label}: business-error envelope must have ok:false: {value}"
    );
    assert!(
        value["request_id"].as_str().is_some_and(|s| !s.is_empty()),
        "case {case_label}: business-error envelope must carry a non-empty request_id: {value}"
    );
    let code = value["error"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let message = value["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    (code, message, text)
}

// ─────────────────────────────────────────────────────────────────────────────
// Endpoint hash echo
// ─────────────────────────────────────────────────────────────────────────────

/// The transaction hash a real endpoint reports for the `sendTransaction`
/// request it was handed.
///
/// Computed from the envelope in the request, under the testnet passphrase the
/// mocked endpoint serves, so the mock answers what a real one would. The
/// wallet computes the same hash from the bytes it signed and reports a
/// disagreement as `submission.hash_mismatch`; a mock returning a canned value
/// would trip that on every call.
///
/// # Panics
///
/// Panics if the request is not a `sendTransaction` carrying a decodable
/// envelope.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn submitted_tx_hash(request: &wiremock::Request) -> String {
    let body = serde_json::from_slice::<serde_json::Value>(&request.body)
        .expect("sendTransaction request body must be JSON");
    stellar_agent_test_support::send_transaction_hash_hex(&body, TESTNET_PASSPHRASE)
}

/// The transaction hash a real endpoint reports for the `getTransaction`
/// request it was handed: the one the caller asked about.
///
/// # Panics
///
/// Panics if the request is not a `getTransaction` carrying a `hash`
/// parameter.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn polled_tx_hash(request: &wiremock::Request) -> String {
    let body = serde_json::from_slice::<serde_json::Value>(&request.body)
        .expect("getTransaction request body must be JSON");
    body.get("params")
        .and_then(|p| p.get("hash"))
        .and_then(serde_json::Value::as_str)
        .expect("getTransaction request must carry a `params.hash` string")
        .to_owned()
}

// ─────────────────────────────────────────────────────────────────────────────
// Data-root isolation
// ─────────────────────────────────────────────────────────────────────────────

/// A temporary directory installed as the wallet's data root for the lifetime
/// of the guard.
///
/// The submission receipt store, the spending-window file and the
/// pending-approval store all resolve under the canonical data root. Without
/// this, an integration test writes to the operator's real directory and
/// inherits what previous runs and sibling tests left there: the duplicate
/// check refuses a fresh submission whose `(source, sequence)` a leftover
/// receipt already holds. Every test that commits holds one of these, and
/// `#[serial]` is what makes the process-wide override safe.
pub struct IsolatedDataRoot {
    _guard: stellar_agent_test_support::StellarAgentHomeGuard,
    _dir: stellar_agent_test_support::sandbox::StateSandbox,
}

/// Installs a fresh data root for the lifetime of the returned guard.
///
/// # Panics
///
/// Panics if the temporary directory cannot be created.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn isolated_data_root() -> IsolatedDataRoot {
    let dir =
        stellar_agent_test_support::sandbox::StateSandbox::new().expect("temporary data root");
    assert!(
        dir.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let guard = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
    IsolatedDataRoot {
        _dir: dir,
        _guard: guard,
    }
}

/// Installs a fresh data root for the lifetime of the returned guard, naming
/// `case_label` in any setup panic or assertion failure.
///
/// # Panics
///
/// Panics if the temporary directory cannot be created or is unmarked.
#[must_use]
#[allow(
    dead_code,
    clippy::panic,
    reason = "shared across integration-test binaries; setup failures name the table case"
)]
pub fn isolated_data_root_for(case_label: &str) -> IsolatedDataRoot {
    let dir = stellar_agent_test_support::sandbox::StateSandbox::new()
        .unwrap_or_else(|e| panic!("case {case_label}: temporary data root: {e}"));
    assert!(
        dir.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "case {case_label}: owned wallet root is marked before the home guard"
    );
    let guard = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
    IsolatedDataRoot {
        _dir: dir,
        _guard: guard,
    }
}

/// Returns the `details` object a business-error envelope carries, or `None`.
///
/// Two refusals that must be indistinguishable have to agree here as well as
/// on the code and the message: a `details` object present on one and absent
/// on the other tells the caller which refusal it got.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn business_envelope_details(result: &CallToolResult) -> Option<serde_json::Value> {
    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("business-error result must carry a text content block");
    let value: serde_json::Value =
        serde_json::from_str(&text).expect("business-error content must be JSON");
    value.get("error").and_then(|e| e.get("details")).cloned()
}

// ─────────────────────────────────────────────────────────────────────────────
// Timeout harness
// ─────────────────────────────────────────────────────────────────────────────

/// Overrides the confirmation poll of the Testnet submission fixtures.
#[allow(dead_code, reason = "shared across integration-test binaries")]
pub async fn report_failed_transaction(rpc: &wiremock::MockServer, result_xdr: Option<String>) {
    wiremock::Mock::given(wiremock::matchers::body_partial_json(
        serde_json::json!({"method":"getTransaction"}),
    ))
    .respond_with(stellar_agent_test_support::EchoIdResponder::new(
        serde_json::json!({
            "status":"FAILED", "latestLedger":1006, "oldestLedger":1, "resultXdr":result_xdr
        }),
    ))
    .with_priority(1)
    .mount(rpc)
    .await;
}

/// Checks a tool's failure and looks up the identifiers from the bytes it sent.
#[allow(dead_code, reason = "shared across integration-test binaries")]
pub async fn assert_failed_submission(
    rpc: &wiremock::MockServer,
    result: &CallToolResult,
    expected_code: &str,
    reason: &str,
) {
    let (code, message, _) = assert_business_envelope(result);
    assert_eq!(code, expected_code);
    assert_eq!(
        message,
        format!(
            "{reason}. {}",
            stellar_agent_core::error::signed_retry(None)
        )
    );
    let requests = stellar_agent_test_support::rpc_requests(rpc).await;
    let signed = stellar_agent_test_support::sent_envelopes(&requests)
        .next()
        .expect("sent transaction");
    stellar_agent_test_support::signed_envelope::assert_failed_transaction_hashes(
        &business_envelope_details(result).expect("failure details"),
        signed,
        TESTNET_PASSPHRASE,
    );
}

/// A mocked endpoint that accepts every send and never confirms it.
///
/// This is the shape the durable record exists for: the transaction was taken
/// for inclusion and the confirmation poll runs out of time, so the wallet
/// cannot say whether it applied.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub struct TimeoutRpc {
    /// `(ledger key XDR, account entry XDR)` per answerable account.
    accounts: Vec<(String, String)>,
    /// Simulation result body for `simulateTransaction`, when the flow needs
    /// one.
    simulate: Option<serde_json::Value>,
    /// When set, `getTransaction` confirms the submission instead of never
    /// answering for it.
    confirm_in_ledger: Option<u32>,
    /// The identity `getNetwork` reports.
    network: EndpointNetwork,
    /// When set, every answer is held back this long.
    delay: Option<std::time::Duration>,
}

#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
impl TimeoutRpc {
    /// Answers `getLedgerEntries` for `accounts` and never confirms a send.
    #[must_use]
    pub fn new(accounts: Vec<(String, String)>) -> Self {
        Self {
            accounts,
            simulate: None,
            confirm_in_ledger: None,
            network: EndpointNetwork::testnet(),
            delay: None,
        }
    }

    /// Answers `getNetwork` with what `network` reports at the time of each
    /// call, instead of testnet.
    #[must_use]
    pub fn with_network(mut self, network: EndpointNetwork) -> Self {
        self.network = network;
        self
    }

    /// Confirms every submission in `ledger` instead of never answering for
    /// it.
    #[must_use]
    pub fn confirming_in(mut self, ledger: u32) -> Self {
        self.confirm_in_ledger = Some(ledger);
        self
    }

    /// Adds a `simulateTransaction` answer.
    #[must_use]
    pub fn with_simulate(mut self, simulate: serde_json::Value) -> Self {
        self.simulate = Some(simulate);
        self
    }

    /// Holds every answer back for `delay` before it is sent.
    #[must_use]
    pub fn with_delay(mut self, delay: std::time::Duration) -> Self {
        self.delay = Some(delay);
        self
    }
}

impl wiremock::Respond for TimeoutRpc {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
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
            "getNetwork" => self.network.result(),
            "getFeeStats" => serde_json::json!({
                "sorobanInclusionFee": {
                    "max": "100", "min": "100", "mode": "100", "p10": "100", "p20": "100",
                    "p30": "100", "p40": "100", "p50": "100", "p60": "100", "p70": "100",
                    "p80": "100", "p90": "100", "p95": "100", "p99": "100",
                    "transactionCount": "10", "ledgerCount": 5
                },
                "inclusionFee": {
                    "max": "100", "min": "100", "mode": "100", "p10": "100", "p20": "100",
                    "p30": "100", "p40": "100", "p50": "100", "p60": "100", "p70": "100",
                    "p80": "100", "p90": "100", "p95": "100", "p99": "100",
                    "transactionCount": "10", "ledgerCount": 5
                },
                "latestLedger": 1001
            }),
            "getLedgerEntries" => {
                let raw = String::from_utf8_lossy(&request.body);
                let entries: Vec<serde_json::Value> = self
                    .accounts
                    .iter()
                    .filter(|(key, _)| raw.contains(key.as_str()))
                    .map(|(key, entry)| {
                        serde_json::json!({
                            "key": key,
                            "xdr": entry,
                            "lastModifiedLedgerSeq": 1000
                        })
                    })
                    .collect();
                serde_json::json!({ "entries": entries, "latestLedger": 1001 })
            }
            "simulateTransaction" => self
                .simulate
                .clone()
                .unwrap_or_else(|| serde_json::json!({})),
            "sendTransaction" => serde_json::json!({
                "hash": submitted_tx_hash(request),
                "status": "PENDING",
                "latestLedger": 1001,
                "latestLedgerCloseTime": "1234567890"
            }),
            "getTransaction" => match self.confirm_in_ledger {
                Some(ledger) => serde_json::json!({
                    "status": "SUCCESS",
                    "latestLedger": 1002,
                    "oldestLedger": 1,
                    "ledger": ledger,
                    "createdAt": (stellar_agent_core::timefmt::now_unix_ms().expect("test clock") / 1000).to_string(),
                }),
                None => serde_json::json!({
                    "status": "NOT_FOUND",
                    "latestLedger": 1002,
                    "oldestLedger": 1,
                }),
            },
            other => operational_result(other).unwrap_or_else(|| serde_json::json!({})),
        };

        let template = wiremock::ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result,
            }))
            .insert_header("content-type", "application/json");
        match self.delay {
            Some(delay) => template.set_delay(delay),
            None => template,
        }
    }
}

/// Answers every request with a JSON-RPC error object whose `message` is the
/// given server text, under the request's own id.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub struct RpcErrorAnswer {
    message: String,
}

#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
impl RpcErrorAnswer {
    /// Answers with `message` as the error object's server text.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl wiremock::Respond for RpcErrorAnswer {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        let req_id = serde_json::from_slice::<serde_json::Value>(&request.body)
            .ok()
            .and_then(|body| body.get("id").cloned())
            .unwrap_or_else(|| serde_json::json!(1));
        wiremock::ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": self.message},
            }))
            .insert_header("content-type", "application/json")
    }
}

/// The answer of a healthy endpoint whose latest ledger closed at the time of
/// the request, to the `getHealth` or `getLedgers` request of the operational
/// check a prepare tool runs; `None` for every other method.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
#[must_use]
pub fn operational_result(rpc_method: &str) -> Option<serde_json::Value> {
    match rpc_method {
        "getHealth" => Some(health_result("healthy")),
        "getLedgers" => Some(ledgers_result(
            stellar_agent_core::timefmt::now_unix_ms().expect("test clock") / 1_000,
            0,
        )),
        _ => None,
    }
}

/// A `getHealth` answer reporting `status` with latest ledger
/// [`OPERATIONAL_LATEST_LEDGER`].
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
#[must_use]
pub fn health_result(status: &str) -> serde_json::Value {
    serde_json::json!({
        "status": status,
        "latestLedger": OPERATIONAL_LATEST_LEDGER,
        "oldestLedger": 1,
        "ledgerRetentionWindow": OPERATIONAL_LATEST_LEDGER - 1,
    })
}

/// A `getLedgers` answer whose latest ledger [`OPERATIONAL_LATEST_LEDGER`]
/// closed `age_secs` seconds before `now_secs`.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
#[must_use]
pub fn ledgers_result(now_secs: u64, age_secs: u64) -> serde_json::Value {
    serde_json::json!({
        "latestLedger": OPERATIONAL_LATEST_LEDGER,
        "latestLedgerCloseTime": (now_secs - age_secs).to_string(),
        "oldestLedger": 1,
        "oldestLedgerCloseTime": 1,
        "cursor": OPERATIONAL_LATEST_LEDGER.to_string(),
        "ledgers": [],
    })
}

/// The latest ledger the operational answers of [`operational_result`]
/// name.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub const OPERATIONAL_LATEST_LEDGER: u32 = 1001;

/// Asserts that a prepare result's `data` carries the `operational` object of
/// an endpoint answering with [`operational_result`]: its latest ledger, the
/// close time, and a lag within the readiness bound that matches the close
/// time against the test clock.
///
/// # Panics
///
/// Panics when the object is missing or names other values.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn assert_operational_reported(data: &serde_json::Value) {
    let operational = &data["operational"];
    assert_eq!(
        operational["latest_ledger"],
        serde_json::json!(OPERATIONAL_LATEST_LEDGER),
        "{data}"
    );
    assert!(operational["close_time_unix"].is_u64(), "{data}");
    assert!(operational["close_lag_seconds"].is_u64(), "{data}");
    let close = operational["close_time_unix"]
        .as_u64()
        .expect("close_time_unix is a number");
    let lag = operational["close_lag_seconds"]
        .as_u64()
        .expect("close_lag_seconds is a number");
    let now = stellar_agent_core::timefmt::now_unix_ms().expect("test clock") / 1000;
    assert!(lag <= 60, "{data}");
    assert!(close + lag <= now && now - (close + lag) <= 60, "{data}");
}

/// Answers every `getHealth` and `getLedgers` request on `server` as a
/// healthy endpoint whose latest ledger closed at the time of the request,
/// ahead of the server's other mocks.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub async fn mount_ready_endpoint(server: &wiremock::MockServer) {
    for rpc_method in ["getHealth", "getLedgers"] {
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({ "method": rpc_method }),
            ))
            .respond_with(ReadyAnswer(rpc_method))
            .with_priority(1)
            .mount(server)
            .await;
    }
}

/// Answers the operational read it names with [`operational_result`], under
/// the request's own id.
struct ReadyAnswer(&'static str);

impl wiremock::Respond for ReadyAnswer {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        let req_id = serde_json::from_slice::<serde_json::Value>(&request.body)
            .ok()
            .and_then(|body| body.get("id").cloned())
            .unwrap_or_else(|| serde_json::json!(1));
        wiremock::ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": operational_result(self.0),
            }))
            .insert_header("content-type", "application/json")
    }
}

/// Answers every `getNetwork` request on `server` with testnet, ahead of the
/// server's other mocks.
///
/// A mock that answers any request, or answers only a limited number, is
/// then reached only by the reads it is for: the endpoint check never takes
/// an answer meant for an account read.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub async fn mount_testnet_identity(server: &wiremock::MockServer) {
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({ "method": "getNetwork" }),
        ))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(
            EndpointNetwork::testnet().result(),
        ))
        .with_priority(1)
        .mount(server)
        .await;
}

/// The JSON-RPC methods `server` received, in order.
///
/// # Panics
///
/// Panics if request recording is disabled on `server`.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub async fn received_methods(server: &wiremock::MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .expect("request recording is enabled")
        .iter()
        .filter_map(|request| {
            serde_json::from_slice::<serde_json::Value>(&request.body)
                .ok()
                .and_then(|body| body["method"].as_str().map(str::to_owned))
        })
        .collect()
}

/// Returns the JSON-RPC methods `server` received in order, naming `case_label`
/// if request recording is disabled.
///
/// # Panics
///
/// Panics if request recording is disabled on `server`.
#[allow(
    dead_code,
    clippy::panic,
    reason = "shared across integration-test binaries; helper failures name the table case"
)]
pub async fn received_methods_for(server: &wiremock::MockServer, case_label: &str) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap_or_else(|| panic!("case {case_label}: request recording is enabled"))
        .iter()
        .filter_map(|request| {
            serde_json::from_slice::<serde_json::Value>(&request.body)
                .ok()
                .and_then(|body| body["method"].as_str().map(str::to_owned))
        })
        .collect()
}

/// How many `StellarRpcClient` values `call` builds on this thread.
///
/// The tool tests run on a current-thread runtime, so every client a tool
/// call builds is built on the test's thread and counted here.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub async fn clients_built_by<F, T>(call: F) -> (T, usize)
where
    F: std::future::Future<Output = T>,
{
    let before = stellar_agent_network::client::constructions_on_this_thread();
    let output = call.await;
    let built = stellar_agent_network::client::constructions_on_this_thread() - before;
    (output, built)
}

/// Returns a signer account name that no other call in this test binary
/// returns.
///
/// The signer account names the profile, and the profile name selects both the
/// audit log file under the shared test directory and the process-wide audit
/// writer. A test that counts the rows an action appends therefore needs an
/// account of its own, or the rows of every earlier test with the same account
/// are in its count.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn own_signer_account(prefix: &str) -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// Stores the identity record an enrollment writes beside the signer seed at
/// (`service`, `account`): an owner-free testnet record for the agent key of
/// `seed`, naming profile `account`, the name `Profile::builder_testnet`
/// derives from its signer account.
///
/// # Panics
///
/// Panics if the record cannot be written.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn store_signer_identity(service: &str, account: &str, seed: [u8; 32]) {
    store_named_signer_identity(account, service, account, seed);
}

/// [`store_signer_identity`] for a profile named `name`, as
/// `Profile::builder_testnet_named` builds it.
///
/// # Panics
///
/// Panics if the record cannot be written.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn store_named_signer_identity(name: &str, service: &str, account: &str, seed: [u8; 32]) {
    use stellar_agent_core::profile::{
        caip2::Caip2,
        schema::{KeyringEntryRef, signer_identity_entry_ref},
        signer_identity::SignerIdentityRecord,
    };
    let record = SignerIdentityRecord::agent(
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes(),
        name,
        Caip2::Testnet,
    );
    stellar_agent_network::keyring::write_keyring_string(
        &signer_identity_entry_ref(&KeyringEntryRef::new(service, account)),
        &record.render().expect("an agent record renders"),
    )
    .expect("the identity record is written");
}

/// Stores the signer identity record beside the signer seed, naming
/// `case_label` in any setup panic.
///
/// # Panics
///
/// Panics if the record cannot be rendered or written.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn store_signer_identity_for(service: &str, account: &str, seed: [u8; 32], case_label: &str) {
    store_named_signer_identity_for(account, service, account, seed, case_label);
}

/// [`store_signer_identity_for`] for an explicitly named profile.
///
/// # Panics
///
/// Panics if the record cannot be rendered or written.
#[allow(
    dead_code,
    clippy::panic,
    reason = "shared across integration-test binaries; setup failures name the table case"
)]
pub fn store_named_signer_identity_for(
    name: &str,
    service: &str,
    account: &str,
    seed: [u8; 32],
    case_label: &str,
) {
    use stellar_agent_core::profile::{
        caip2::Caip2,
        schema::{KeyringEntryRef, signer_identity_entry_ref},
        signer_identity::SignerIdentityRecord,
    };
    let record = SignerIdentityRecord::agent(
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes(),
        name,
        Caip2::Testnet,
    );
    let rendered = record
        .render()
        .unwrap_or_else(|e| panic!("case {case_label}: an agent record renders: {e}"));
    stellar_agent_network::keyring::write_keyring_string(
        &signer_identity_entry_ref(&KeyringEntryRef::new(service, account)),
        &rendered,
    )
    .unwrap_or_else(|e| panic!("case {case_label}: the identity record is written: {e}"));
}

/// A testnet profile with the `Noop` engine under `account`, with the test
/// audit key installed.
///
/// # Panics
///
/// Panics if the test audit key cannot be installed.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn testnet_profile_for_account(
    rpc_url: &str,
    account: &str,
) -> stellar_agent_core::profile::schema::Profile {
    let mut p = stellar_agent_core::profile::schema::Profile::builder_testnet(
        "svc", account, "n-svc", "n-acct",
    )
    .with_noop_engine()
    .build();
    p.rpc_url = rpc_url.to_owned();
    install_test_audit_key(&mut p);
    p
}

/// A testnet profile with the `Noop` engine under `account` and the test audit
/// key installed, naming `case_label` in any setup panic.
///
/// # Panics
///
/// Panics if the test audit key cannot be installed.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn testnet_profile_for_account_for(
    rpc_url: &str,
    account: &str,
    case_label: &str,
) -> stellar_agent_core::profile::schema::Profile {
    let mut p = stellar_agent_core::profile::schema::Profile::builder_testnet(
        "svc", account, "n-svc", "n-acct",
    )
    .with_noop_engine()
    .build();
    p.rpc_url = rpc_url.to_owned();
    install_test_audit_key_for(&mut p, case_label);
    p
}

/// A profile whose submissions time out after one second, under its own signer
/// account so its audit log is not shared with another test in this binary.
///
/// # Panics
///
/// Panics if the test audit key cannot be installed.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn timeout_profile(
    rpc_url: &str,
    account: &str,
) -> stellar_agent_core::profile::schema::Profile {
    let mut p = stellar_agent_core::profile::schema::Profile::builder_testnet(
        "svc", account, "n-svc", "n-acct",
    )
    .with_noop_engine()
    .build();
    p.rpc_url = rpc_url.to_owned();
    p.submit_timeout_seconds = Some(1);
    install_test_audit_key(&mut p);
    p
}

/// A one-second timeout profile under `account` with the test audit key
/// installed, naming `case_label` in any setup panic.
///
/// # Panics
///
/// Panics if the test audit key cannot be installed.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn timeout_profile_for(
    rpc_url: &str,
    account: &str,
    case_label: &str,
) -> stellar_agent_core::profile::schema::Profile {
    let mut p = stellar_agent_core::profile::schema::Profile::builder_testnet(
        "svc", account, "n-svc", "n-acct",
    )
    .with_noop_engine()
    .build();
    p.rpc_url = rpc_url.to_owned();
    p.submit_timeout_seconds = Some(1);
    install_test_audit_key_for(&mut p, case_label);
    p
}

/// Every audit row the profile's log holds.
///
/// # Panics
///
/// Panics if the log exists but cannot be read, or if a line is not JSON.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn audit_rows(
    profile: &stellar_agent_core::profile::schema::Profile,
) -> Vec<serde_json::Value> {
    let raw = stellar_agent_test_support::read_or_empty(&profile.audit_log_path);
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("each audit row must be JSON"))
        .collect()
}

/// Every audit row the profile's log holds, naming `case_label` if a line is
/// not JSON.
///
/// # Panics
///
/// Panics if the log exists but cannot be read, or if a line is not JSON.
#[must_use]
#[allow(
    dead_code,
    clippy::panic,
    reason = "shared across integration-test binaries; parse failures name the table case"
)]
pub fn audit_rows_for(
    profile: &stellar_agent_core::profile::schema::Profile,
    case_label: &str,
) -> Vec<serde_json::Value> {
    let raw = stellar_agent_test_support::read_or_empty(&profile.audit_log_path);
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("case {case_label}: each audit row must be JSON: {e}"))
        })
        .collect()
}

/// The rows of `kind`.
#[must_use]
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn rows_of_kind<'a>(rows: &'a [serde_json::Value], kind: &str) -> Vec<&'a serde_json::Value> {
    rows.iter()
        .filter(|row| row.get("kind").and_then(serde_json::Value::as_str) == Some(kind))
        .collect()
}

/// The keyring entry [`bind_rpc_credential`] stores the credential at.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
#[must_use]
pub fn rpc_credential_entry(
    role: stellar_agent_core::profile::schema::ProviderRole,
) -> stellar_agent_core::profile::schema::KeyringEntryRef {
    stellar_agent_core::profile::schema::KeyringEntryRef::new(
        "stellar-agent-rpc-mcp-test",
        role.as_str(),
    )
}

/// Names a keyring credential with a header placement in the profile's
/// record for `role` and, when `stored`, stores [`RPC_CREDENTIAL`] there under
/// the installed mock store. A secondary or oracle record gets independence
/// asserted.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub fn bind_rpc_credential(
    profile: &mut stellar_agent_core::profile::schema::Profile,
    role: stellar_agent_core::profile::schema::ProviderRole,
    stored: bool,
) {
    use stellar_agent_core::profile::schema::{
        PrimaryProviderRecord, ProviderRecord, ProviderRole, Providers, RpcCredentialPlacement,
    };
    let entry = rpc_credential_entry(role);
    let placement = RpcCredentialPlacement::Header {
        name: RPC_CREDENTIAL_HEADER.to_owned(),
    };
    let providers = profile.providers.get_or_insert_with(Providers::default);
    match role {
        ProviderRole::Primary => {
            providers.primary = Some(
                PrimaryProviderRecord::new("Primary RPC", "127.0.0.1")
                    .with_credential(entry.clone(), placement),
            );
        }
        ProviderRole::Secondary => {
            providers.secondary = Some(
                ProviderRecord::new("Secondary RPC", "127.0.0.1", true)
                    .with_credential(entry.clone(), placement),
            );
        }
        _ => {
            providers.oracle = Some(
                ProviderRecord::new("Oracle RPC", "127.0.0.1", true)
                    .with_credential(entry.clone(), placement),
            );
        }
    }
    if stored {
        keyring_core::Entry::new(&entry.service, &entry.account)
            .expect("Entry::new for the RPC credential")
            .set_password(RPC_CREDENTIAL)
            .expect("set_password for the RPC credential");
    }
}

/// Binds an RPC credential for `role` and optionally stores it in the mock
/// keyring, naming `case_label` in any setup panic.
///
/// # Panics
///
/// Panics if storing the credential in the mock keyring fails.
#[allow(
    dead_code,
    clippy::panic,
    reason = "shared across integration-test binaries; setup failures name the table case"
)]
pub fn bind_rpc_credential_for(
    profile: &mut stellar_agent_core::profile::schema::Profile,
    role: stellar_agent_core::profile::schema::ProviderRole,
    stored: bool,
    case_label: &str,
) {
    bind_rpc_credential(profile, role, false);
    if stored {
        let entry = rpc_credential_entry(role);
        keyring_core::Entry::new(&entry.service, &entry.account)
            .unwrap_or_else(|e| panic!("case {case_label}: Entry::new for the RPC credential: {e}"))
            .set_password(RPC_CREDENTIAL)
            .unwrap_or_else(|e| {
                panic!("case {case_label}: set_password for the RPC credential: {e}")
            });
    }
}

/// Why a tool gets no client for the primary endpoint of its profile.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
#[derive(Clone, Copy, Debug)]
pub enum PrimaryClientFault {
    /// The keyring lacks the entry the profile names.
    MissingEntry,
    /// The entry holds an empty value.
    UnusableCredential,
    /// The transport refuses the URL of the profile.
    RefusedUrl,
}

#[allow(
    dead_code,
    clippy::expect_used,
    clippy::panic,
    reason = "shared across integration-test binaries; assertions name the fault"
)]
impl PrimaryClientFault {
    pub const ALL: [Self; 3] = [
        Self::MissingEntry,
        Self::UnusableCredential,
        Self::RefusedUrl,
    ];

    /// Gives `profile` this fault under the installed mock keyring.
    pub fn apply(self, profile: &mut stellar_agent_core::profile::schema::Profile) {
        use stellar_agent_core::profile::schema::ProviderRole::Primary;
        if matches!(self, Self::RefusedUrl) {
            profile.rpc_url = "ftp://transport.invalid".to_owned();
            return;
        }
        bind_rpc_credential(profile, Primary, true);
        let entry = rpc_credential_entry(Primary);
        let entry =
            keyring_core::Entry::new(&entry.service, &entry.account).expect("credential entry");
        match self {
            Self::MissingEntry => entry.delete_credential().expect("delete the credential"),
            _ => entry.set_password("").expect("empty the credential"),
        }
    }

    /// Asserts the answer of a tool to this fault: a business refusal for a
    /// credential, and a protocol error for the URL.
    pub fn assert_answer(self, tool: &str, answer: Result<CallToolResult, rmcp::ErrorData>) {
        let code = match self {
            Self::MissingEntry => "auth.keyring_not_found",
            Self::UnusableCredential => "network.rpc_credential_refused",
            Self::RefusedUrl => {
                let error = answer.expect_err("a refused URL is a protocol error");
                assert!(
                    error.message.contains("rpc_client_error"),
                    "{tool}: {error}"
                );
                return;
            }
        };
        let answer = answer.unwrap_or_else(|error| panic!("{tool} {self:?}: {error}"));
        let (got, _, text) = assert_business_envelope(&answer);
        assert_eq!(got, code, "{tool} {self:?}: {text}");
    }
}

/// The JSON-RPC methods `server` received, each with whether it carried
/// [`RPC_CREDENTIAL`].
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub async fn credential_trace(server: &wiremock::MockServer) -> Vec<(String, bool)> {
    server
        .received_requests()
        .await
        .expect("wiremock records requests")
        .iter()
        .map(|request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            (
                body["method"].as_str().unwrap_or_default().to_owned(),
                carries_rpc_credential(request),
            )
        })
        .collect()
}

/// Asserts that a prepare and a commit with the profile's primary credential
/// sent it on every request to `server`, up to and including a send.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub async fn assert_every_request_carried_the_credential(server: &wiremock::MockServer) {
    let trace = credential_trace(server).await;
    assert_eq!(
        trace.first().map(|(method, _)| method.as_str()),
        Some("getNetwork"),
        "{trace:?}"
    );
    assert!(
        trace.iter().any(|(method, _)| method == "sendTransaction"),
        "{trace:?}"
    );
    assert!(trace.iter().all(|(_, keyed)| *keyed), "{trace:?}");
}

/// Asserts that every result is the credential refusal and that `server`
/// received exactly one bare `getNetwork` per result.
#[allow(
    dead_code,
    reason = "shared across integration-test binaries; unused in some"
)]
pub async fn assert_credential_refusals(
    server: &wiremock::MockServer,
    results: Vec<Result<CallToolResult, rmcp::ErrorData>>,
) {
    let count = results.len();
    for result in results {
        let result = result.expect("the refusal is a tool result");
        let (code, _message, text) = assert_business_envelope(&result);
        assert_eq!(code, "network.rpc_credential_refused", "{text}");
    }
    let bare: Vec<(String, bool)> = credential_trace(server)
        .await
        .into_iter()
        .filter(|(_, keyed)| !keyed)
        .collect();
    assert_eq!(
        bare,
        vec![("getNetwork".to_owned(), false); count],
        "each refused tool made the identity request alone"
    );
}
/// Counts local cache acquisitions without remote resolution.
#[derive(Default)]
#[allow(
    dead_code,
    reason = "shared test module also builds in transport-only targets"
)]
pub struct CountingCounterpartyCache(std::sync::atomic::AtomicUsize);

#[allow(
    dead_code,
    reason = "shared test module also builds in transport-only targets"
)]
impl CountingCounterpartyCache {
    /// Number of completed local cache acquisitions.
    pub fn reads(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
#[allow(clippy::panic, reason = "unexpected remote reads fail the fixture")]
impl stellar_agent_network::CounterpartyResolver for CountingCounterpartyCache {
    async fn refresh(
        &self,
        _: &str,
    ) -> Result<stellar_agent_network::StellarTomlBinding, stellar_agent_network::CounterpartyError>
    {
        panic!("policy evaluation does not refresh remote documents")
    }
    async fn list_cached(
        &self,
    ) -> Result<
        Vec<stellar_agent_network::StellarTomlBinding>,
        stellar_agent_network::CounterpartyError,
    > {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Vec::new())
    }
}
