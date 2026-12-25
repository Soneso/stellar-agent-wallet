//! Offline process tests: `pay`, `claim --submit-only`, and sponsored
//! `accounts create` ask the endpoint which network it serves. They ask in
//! every stage that reads from it, before the first request whose answer they
//! sign or gate on.
//!
//! Driven as subprocesses of the real `stellar-agent` binary so the printed
//! error envelope is the one an operator sees. The mock endpoint reports a
//! third network and answers every read the verbs make: the accounts, the fee
//! statistics, and the reconcile's transaction lookups. A check placed after
//! any of those reads would leave the read in the trace, so a refusal whose
//! trace is exactly `["getNetwork"]` shows the check came first.
//!
//! The endpoint checks run under the pre-send budget, not under
//! `--timeout-seconds`, which bounds only the send and the confirmation poll.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test; panics and unwraps are acceptable"
)]

use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use serial_test::serial;
use stellar_agent_test_support::signed_envelope::{
    TESTNET_PASSPHRASE, account_id_for_seed, get_network_result, ledger_entries_result_for,
};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};
use zeroize::Zeroizing;

/// The headless keyring key the child processes use, as URL-safe base64 of
/// the bytes 0 to 31, so no child can reach the login keychain.
const HEADLESS_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// The network the mock endpoint reports when it serves neither testnet nor
/// mainnet.
const FUTURENET_PASSPHRASE: &str = "Test SDF Future Network ; October 2022";

/// The payment destination; the endpoint answers for it too.
const DEST_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

// ─────────────────────────────────────────────────────────────────────────────
// Mock RPC
// ─────────────────────────────────────────────────────────────────────────────

/// Reports `network` from `getNetwork` and answers every read the verbs make:
/// the accounts in `accounts`, fee statistics, a transaction the endpoint has
/// no record of, and the readiness reads of a healthy, current endpoint.
#[derive(Clone)]
struct Rpc {
    network: Arc<Mutex<String>>,
    accounts: Vec<String>,
}

impl Respond for Rpc {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let fees = json!({
            "max": "100", "min": "100", "mode": "100", "p10": "100", "p20": "100",
            "p30": "100", "p40": "100", "p50": "100", "p60": "100", "p70": "100",
            "p80": "100", "p90": "100", "p95": "100", "p99": "100",
            "transactionCount": "10", "ledgerCount": 5
        });
        let result = match body["method"].as_str().unwrap() {
            "getNetwork" => get_network_result(&self.network.lock().unwrap()),
            "getLedgerEntries" => {
                let raw = String::from_utf8_lossy(&request.body);
                let present: Vec<&str> = self
                    .accounts
                    .iter()
                    .filter(|account| {
                        raw.contains(
                            &stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(
                                account,
                            ),
                        )
                    })
                    .map(String::as_str)
                    .collect();
                ledger_entries_result_for(&present)
            }
            "getFeeStats" => json!({
                "sorobanInclusionFee": fees, "inclusionFee": fees, "latestLedger": 1001
            }),
            "getTransaction" => json!({
                "status": "NOT_FOUND", "latestLedger": 2000, "oldestLedger": 1
            }),
            readiness @ ("getHealth" | "getLedgers") => {
                crate::classic_ledger::readiness_result(readiness).unwrap()
            }
            other => panic!("unexpected RPC method {other}"),
        };
        ResponseTemplate::new(200)
            .set_body_json(json!({ "jsonrpc": "2.0", "id": body["id"], "result": result }))
    }
}

/// Starts an endpoint reporting `passphrase` and answering for `accounts`.
async fn start(passphrase: &str, accounts: &[&str]) -> (MockServer, Rpc) {
    let rpc = Rpc {
        network: Arc::new(Mutex::new(passphrase.to_owned())),
        accounts: accounts.iter().map(|a| (*a).to_owned()).collect(),
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(rpc.clone())
        .mount(&server)
        .await;
    (server, rpc)
}

/// The JSON-RPC methods `server` received, in order.
async fn methods(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .expect("wiremock records requests")
        .iter()
        .map(|request| {
            serde_json::from_slice::<Value>(&request.body).unwrap()["method"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// CLI driver
// ─────────────────────────────────────────────────────────────────────────────

/// Runs the binary with `args` against an isolated home and returns
/// `(exit_code, stdout_envelope)`.
fn run_cli(home: &Path, args: &[&str]) -> (i32, Value) {
    run_cli_with(home, args, &[])
}

/// Runs the binary as [`run_cli`] does, with the variables `envs` set.
fn run_cli_with(home: &Path, args: &[&str], envs: &[(&str, &str)]) -> (i32, Value) {
    let output = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home,
    )
    .expect("isolated CLI child")
    .args(args)
    .envs(envs.iter().copied())
    .env("STELLAR_AGENT_HOME", home)
    .env_remove("STELLAR_AGENT_PROFILE")
    .env_remove("STELLAR_AGENT_RPC_URL")
    .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
    .env("STELLAR_AGENT_HEADLESS_KEYRING_KEY", HEADLESS_KEY)
    .output()
    .expect("stellar-agent binary must run");
    let stdout = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let last = stdout
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .unwrap_or_else(|| panic!("expected an envelope on stdout; stderr={stderr}"));
    let json: Value = serde_json::from_str(last)
        .unwrap_or_else(|e| panic!("stdout line must be JSON ({e}): {last}"));
    (output.status.code().expect("exit code"), json)
}

/// Asserts the run refused with the endpoint-mismatch code, having made the
/// endpoint check and no other request.
async fn assert_refused_before_any_read(
    label: &str,
    code: i32,
    envelope: &Value,
    server: &MockServer,
) {
    assert_eq!(code, 1, "{label} must refuse: {envelope}");
    assert_eq!(
        envelope["error"]["code"], "network.endpoint_network_mismatch",
        "{label} must refuse with the endpoint-mismatch code: {envelope}"
    );
    assert_eq!(
        methods(server).await,
        ["getNetwork"],
        "{label}: the endpoint check precedes every read"
    );
}

/// The arguments of a 1 XLM payment from the account of `seed` through
/// `rpc_url`, with `extra` appended.
fn pay_argv(seed: [u8; 32], rpc_url: &str, extra: &[&str]) -> Vec<String> {
    let mut argv: Vec<String> = [
        "pay",
        DEST_G,
        "1 XLM",
        "--source",
        &account_id_for_seed(seed),
        "--network",
        "testnet",
        "--rpc-url",
        rpc_url,
        "--output",
        "json",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    argv.extend(extra.iter().map(|s| (*s).to_owned()));
    argv
}

fn as_strs(argv: &[String]) -> Vec<&str> {
    argv.iter().map(String::as_str).collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// pay
// ─────────────────────────────────────────────────────────────────────────────

/// The full pipeline and `--build-only` refuse an endpoint serving another
/// network before the fee, sequence, and destination reads, with the fixed
/// fee and with the automatic fee.
#[tokio::test]
async fn pay_refuses_another_network_before_the_build_reads() {
    const SEED: [u8; 32] = [0x31; 32];
    let source = account_id_for_seed(SEED);
    for (label, extra) in [
        ("full, fixed fee", vec!["--fee", "100"]),
        ("full, automatic fee", vec!["--fee", "auto"]),
        (
            "build-only, fixed fee",
            vec!["--fee", "100", "--build-only"],
        ),
        (
            "build-only, automatic fee",
            vec!["--fee", "auto", "--build-only"],
        ),
    ] {
        let (server, _rpc) = start(FUTURENET_PASSPHRASE, &[&source, DEST_G]).await;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let argv = pay_argv(SEED, &server.uri(), &extra);
        let (code, envelope) = run_cli(home.path(), &as_strs(&argv));
        assert_refused_before_any_read(&format!("pay {label}"), code, &envelope, &server).await;
    }
}

/// `--sign-only` with an envelope it decodes refuses an endpoint serving
/// another network before the account reads its gate takes.
#[tokio::test]
async fn pay_sign_only_refuses_another_network_before_the_gate_reads() {
    let envelope = stellar_agent_test_support::SignedTestEnvelope::for_source([0x32; 32]);
    let (server, _rpc) = start(
        FUTURENET_PASSPHRASE,
        &[envelope.source(), envelope.destination()],
    )
    .await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let argv = pay_argv(
        [0x32; 32],
        &server.uri(),
        &["--sign-only", envelope.envelope_xdr()],
    );
    let (code, printed) = run_cli(home.path(), &as_strs(&argv));
    assert_refused_before_any_read("pay --sign-only", code, &printed, &server).await;
}

/// The endpoint refusal precedes the source account's absence: with the
/// endpoint on testnet the run ends on the missing account, and with the
/// endpoint on another network it ends on the endpoint check alone.
#[tokio::test]
async fn pay_endpoint_refusal_precedes_a_missing_source_account() {
    const SEED: [u8; 32] = [0x33; 32];
    let (server, rpc) = start(TESTNET_PASSPHRASE, &[DEST_G]).await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let argv = pay_argv(SEED, &server.uri(), &["--build-only"]);

    let (code, envelope) = run_cli(home.path(), &as_strs(&argv));
    assert_eq!(code, 1, "{envelope}");
    assert_eq!(
        envelope["error"]["code"], "network.account_not_found",
        "on testnet the run reaches the source read: {envelope}"
    );

    *rpc.network.lock().unwrap() = FUTURENET_PASSPHRASE.to_owned();
    remount(&server, &rpc).await;
    let (code, envelope) = run_cli(home.path(), &as_strs(&argv));
    assert_refused_before_any_read("pay with a missing source", code, &envelope, &server).await;
}

/// The verb arguments, minus the endpoint, of three stages: the full payment
/// pipeline, and `--submit-only` of a payment and of a claim. In each, the
/// reconcile's lookup would be the first request if the endpoint check came
/// later.
fn reconciling_stages(profile: &str) -> Vec<(&'static str, Vec<String>)> {
    let payment = stellar_agent_test_support::SignedTestEnvelope::for_source([0x34; 32]);
    let claim = stellar_agent_test_support::SignedTestEnvelope::builder([0x34; 32])
        .claim_claimable_balance([0xab; 32])
        .build();
    let common = |verb: Vec<&str>| -> Vec<String> {
        verb.into_iter()
            .chain([
                "--profile",
                profile,
                "--network",
                "testnet",
                "--output",
                "json",
            ])
            .map(str::to_owned)
            .collect()
    };
    vec![
        (
            "pay",
            common(vec![
                "pay",
                DEST_G,
                "1 XLM",
                "--source",
                payment.source(),
                "--fee",
                "100",
            ]),
        ),
        (
            "pay --submit-only",
            common(vec![
                "pay",
                payment.destination(),
                "1 XLM",
                "--source",
                payment.source(),
                "--submit-only",
                payment.envelope_xdr(),
            ]),
        ),
        (
            "claim --submit-only",
            common(vec![
                "claim",
                "abababababababababababababababababababababababababababababababab",
                "--source",
                claim.source(),
                "--submit-only",
                claim.envelope_xdr(),
            ]),
        ),
    ]
}

/// Saves a V1 profile named `name` on `rpc_url` under `home`, and records a
/// reservation for `source` old enough to reconcile in the profile's window
/// file, under the keyring store the child processes read.
fn v1_profile_with_due_reservation(home: &Path, name: &str, rpc_url: &str, source: &str) {
    assert!(
        home.join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    use stellar_agent_core::policy::v1::criteria::state_store::{
        StateKey, WindowEntry, WindowLimit,
    };
    use stellar_agent_core::profile::schema::{PolicyEngineKind, Profile};
    use stellar_agent_headless_keyring::{crypto::ProtectionMode, store::HeadlessStore};
    use stellar_agent_network::policy_state::{PersistedWindowStore, SubmissionHold};

    let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home);
    let profile = Profile::builder_testnet_named(
        name,
        "stellar-agent-signer",
        name,
        "stellar-agent-nonce",
        name,
    )
    .policy_engine(PolicyEngineKind::V1)
    .rpc_url(rpc_url)
    .audit_log_path(home.join(format!("audit/{name}.jsonl")))
    .build();
    stellar_agent_core::profile::loader::save_to_dir(name, &profile, &home.join("profiles"))
        .unwrap();
    keyring_core::set_default_store(Arc::new(HeadlessStore::new(
        home.join("headless-keyring/store.keyring"),
        ProtectionMode::EnvKey(Arc::new(Zeroizing::new(std::array::from_fn(|index| {
            u8::try_from(index).unwrap()
        })))),
    )));
    let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    let since = now - 3_600_000;
    PersistedWindowStore::for_profile(name)
        .record_pending(
            &profile,
            &[WindowEntry::new(
                StateKey::new(name, 1, "native", 86_400),
                since,
                10_000_000,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000_000_000,
                },
            )],
            &SubmissionHold {
                destinations: Default::default(),
                chain_scope: stellar_agent_network::policy_state::ChainScope::for_chain(
                    profile.chain_id,
                ),
                id: "7".repeat(64),
                tx_hash: "7".repeat(64),
                source: source.to_owned(),
                sequence: 4_242,
                max_time: 0,
                pending_since_ms: since,
                submission_ledger: 1_500,
                submission_anchor: None,
                operator_required: false,
            },
        )
        .expect("the reservation is recorded");
}

/// The first requests of a stage that reconciles a due reservation on
/// testnet: the endpoint's identity and readiness, then the reconcile's
/// transaction lookup.
const ENDPOINT_CHECK_THEN_RECONCILE: [&str; 4] =
    ["getNetwork", "getHealth", "getLedgers", "getTransaction"];

/// Mounts `rpc` on `server` again with an empty request trace.
async fn remount(server: &MockServer, rpc: &Rpc) {
    server.reset().await;
    Mock::given(method("POST"))
        .respond_with(rpc.clone())
        .mount(server)
        .await;
}

/// On a V1 profile with a reservation old enough to reconcile, the full
/// payment pipeline and `--submit-only` of a payment and of a claim check the
/// endpoint before the reconcile's transaction lookup.
///
/// The first run of each stage, on testnet, shows the reconcile does look the
/// reservation up right after the endpoint check. The second, on another
/// network, shows the check refuses before it.
#[tokio::test]
#[serial]
async fn the_endpoint_check_precedes_the_reconcile_lookup_of_a_due_reservation() {
    const NAME: &str = "endpoint-v1-reconcile";
    let source = account_id_for_seed([0x34; 32]);
    for (label, argv) in reconciling_stages(NAME) {
        let (server, rpc) = start(TESTNET_PASSPHRASE, &[&source, DEST_G]).await;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        v1_profile_with_due_reservation(home.path(), NAME, &server.uri(), &source);
        let mut argv = argv;
        argv.extend(["--rpc-url".to_owned(), server.uri()]);

        let (_code, _envelope) = run_cli(home.path(), &as_strs(&argv));
        let reached = methods(&server).await;
        assert_eq!(
            reached.get(..4),
            Some(ENDPOINT_CHECK_THEN_RECONCILE.map(str::to_owned).as_slice()),
            "{label}: on testnet the reconcile looks the due reservation up right after \
             the endpoint check: {reached:?}"
        );

        *rpc.network.lock().unwrap() = FUTURENET_PASSPHRASE.to_owned();
        remount(&server, &rpc).await;
        let (code, envelope) = run_cli(home.path(), &as_strs(&argv));
        assert_refused_before_any_read(
            &format!("{label} on a V1 profile"),
            code,
            &envelope,
            &server,
        )
        .await;
    }
}

#[test]
fn pay_issued_amount_refuses_xlm_unit_before_rpc() {
    let source = account_id_for_seed([0x36; 32]);
    let descriptor = format!("TST:{DEST_G}");
    for stage in [Some("--build-only"), None] {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let mut argv = vec![
            "pay",
            DEST_G,
            "100 XLM",
            &descriptor,
            "--source",
            &source,
            "--network",
            "testnet",
            "--rpc-url",
            "http://127.0.0.1:1",
            "--output",
            "json",
        ];
        if let Some(stage) = stage {
            argv.push(stage);
        }
        let (code, envelope) = run_cli(home.path(), &argv);
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "validation.amount_malformed",
            "{envelope}"
        );
        assert_eq!(
            envelope["error"]["message"],
            "--amount has the wrong unit; expected unit 'TST'"
        );
    }
}

/// An amount of zero or less refuses before any request and leaves no receipt.
#[tokio::test]
#[serial]
async fn pay_refuses_an_amount_below_one_stroop_before_rpc() {
    let source = account_id_for_seed([0x36; 32]);
    let secret = stellar_agent_test_support::keyring_mock::sstrkey_for_seed([0x36; 32]);
    let (server, _rpc) = start(TESTNET_PASSPHRASE, &[&source, DEST_G]).await;
    let uri = server.uri();
    for amount in [&["0 XLM", "--"], &["--", "-1 XLM"]] {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let mut argv = vec![
            "pay",
            "--source",
            &source,
            "--secret-env",
            "PAY_AMOUNT_SIGNER",
            "--network",
            "testnet",
            "--rpc-url",
            &uri,
            "--output",
            "json",
            DEST_G,
        ];
        argv.extend(amount);
        let (code, envelope) = run_cli_with(
            home.path(),
            &argv,
            &[("PAY_AMOUNT_SIGNER", secret.as_str())],
        );
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "validation.amount_malformed",
            "{envelope}"
        );
        assert_eq!(
            envelope["error"]["message"],
            "--amount is below the minimum of 1 stroops"
        );
        assert!(methods(&server).await.is_empty(), "{amount:?}");
        assert!(!home.path().join("receipts").exists(), "{amount:?}");
    }
}

/// The full payment pipeline checks the endpoint, then reconciles, then
/// checks `--fee`. On a V1 profile with a due reservation and a malformed
/// `--fee`, an endpoint serving another network ends the run on the mismatch
/// alone. On testnet the reconcile's lookup comes first and the run then
/// refuses on the fee. A sponsored creation also reads the sponsor before the
/// reconcile.
#[tokio::test]
#[serial]
async fn a_malformed_fee_follows_the_endpoint_check_and_the_reconcile() {
    const NAME: &str = "endpoint-v1-malformed-fee";
    let source = account_id_for_seed([0x36; 32]);
    let (server, rpc) = start(FUTURENET_PASSPHRASE, &[&source, DEST_G]).await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    v1_profile_with_due_reservation(home.path(), NAME, &server.uri(), &source);
    let uri = server.uri();
    let argv = [
        "pay",
        DEST_G,
        "1 XLM",
        "--source",
        &source,
        "--fee",
        "not-a-fee",
        "--profile",
        NAME,
        "--network",
        "testnet",
        "--rpc-url",
        &uri,
        "--output",
        "json",
    ];

    let (code, envelope) = run_cli(home.path(), &argv);
    assert_refused_before_any_read("pay with a malformed --fee", code, &envelope, &server).await;

    *rpc.network.lock().unwrap() = TESTNET_PASSPHRASE.to_owned();
    remount(&server, &rpc).await;
    let (code, envelope) = run_cli(home.path(), &argv);
    let reached = methods(&server).await;
    assert_eq!(code, 1, "{envelope}");
    assert_eq!(
        envelope["error"]["code"], "validation.amount_malformed",
        "on testnet the run refuses on the fee: {envelope}"
    );
    assert_eq!(
        reached.get(..4),
        Some(ENDPOINT_CHECK_THEN_RECONCILE.map(str::to_owned).as_slice()),
        "the reconcile looks the due reservation up before the fee check: {reached:?}"
    );

    let mut argv = argv.to_vec();
    argv.splice(
        ..5,
        [
            "accounts",
            "create",
            DEST_G,
            "--sponsor",
            &source,
            "--starting-balance",
            "1 XLM",
        ],
    );
    remount(&server, &rpc).await;
    let (code, envelope) = run_cli(home.path(), &argv);
    assert_eq!(code, 1, "{envelope}");
    assert_eq!(envelope["error"]["code"], "validation.amount_malformed");
    let reached = methods(&server).await;
    assert_eq!(
        reached[..5],
        [
            "getNetwork",
            "getHealth",
            "getLedgers",
            "getLedgerEntries",
            "getTransaction"
        ],
        "the sponsor read precedes the reconcile: {reached:?}"
    );
}

/// Answers as a [`crate::classic_ledger::ClassicLedger`] does, with every
/// `getNetwork` answer held back by `delay`.
struct SlowIdentity {
    ledger: crate::classic_ledger::ClassicLedger,
    delay: std::time::Duration,
}

impl Respond for SlowIdentity {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let answer = self.ledger.respond(request);
        if body["method"] == "getNetwork" {
            answer.set_delay(self.delay)
        } else {
            answer
        }
    }
}

/// With `--timeout-seconds 1`, an endpoint whose identity probe answers after
/// two seconds still passes the endpoint check, and the payment is sent and
/// confirmed: the check runs under the pre-send budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pay_identity_check_outlasts_a_short_timeout() {
    const SEED: [u8; 32] = [0x37; 32];
    let source = account_id_for_seed(SEED);
    let ledger = crate::classic_ledger::ClassicLedger::new(&[&source, DEST_G], &[]);
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(SlowIdentity {
            ledger: ledger.clone(),
            delay: std::time::Duration::from_secs(2),
        })
        .mount(&server)
        .await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let argv = pay_argv(
        SEED,
        &server.uri(),
        &[
            "--fee",
            "100",
            "--secret-env",
            "SLOW_IDENTITY_SIGNER",
            "--timeout-seconds",
            "1",
        ],
    );
    let secret = stellar_strkey::ed25519::PrivateKey(SEED)
        .as_unredacted()
        .to_string();

    let (code, envelope) = run_cli_with(
        home.path(),
        &as_strs(&argv),
        &[("SLOW_IDENTITY_SIGNER", secret.as_str())],
    );

    assert_eq!(code, 0, "the payment is sent: {envelope}");
    assert_eq!(ledger.sends(), 1, "{envelope}");
    let reached = methods(&server).await;
    assert_eq!(
        reached.first().map(String::as_str),
        Some("getNetwork"),
        "{reached:?}"
    );
    assert!(
        reached.iter().any(|m| m == "getTransaction"),
        "the confirmation poll runs: {reached:?}"
    );
}

/// The rendered help of each value verb says `--timeout-seconds` bounds the
/// send and the confirmation poll, falls back to the profile setting, and
/// leaves the endpoint checks and reads to the pre-send budget.
#[test]
fn timeout_flag_help_names_the_send_and_poll() {
    for verb in [
        vec!["pay"],
        vec!["claim"],
        vec!["accounts", "create"],
        vec!["trustline"],
    ] {
        let mut argv = verb.clone();
        argv.push("--help");
        let child_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let output = stellar_agent_test_support::cli_child::cli_command(
            env!("CARGO_BIN_EXE_stellar-agent"),
            child_sandbox.path(),
        )
        .expect("isolated CLI child")
        .args(&argv)
        .env_remove("STELLAR_AGENT_PROFILE")
        .output()
        .expect("stellar-agent binary must run");
        let help = String::from_utf8(output.stdout).expect("help is UTF-8");
        let flag = help
            .split_once("--timeout-seconds <SECONDS>")
            .map(|(_, rest)| rest.split("\n      --").next().unwrap_or(rest))
            .unwrap_or_else(|| panic!("{verb:?} help names --timeout-seconds: {help}"));
        let flag = flag.split_whitespace().collect::<Vec<_>>().join(" ");
        for phrase in [
            "Timeout in seconds for the send and the confirmation poll",
            "Default: the profile's `submit_timeout_seconds`, then 60",
            "The endpoint checks and the reads before the send run under a fixed 30-second budget instead",
        ] {
            assert!(flag.contains(phrase), "{verb:?} help: {flag}");
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// accounts create
// ─────────────────────────────────────────────────────────────────────────────

/// A sponsored creation refuses an endpoint serving another network before
/// the sponsor read, with the fixed fee and with the automatic fee.
#[tokio::test]
async fn sponsored_creation_refuses_another_network_before_the_sponsor_read() {
    let sponsor = account_id_for_seed([0x35; 32]);
    for fee in ["100", "auto"] {
        let (server, _rpc) = start(FUTURENET_PASSPHRASE, &[&sponsor]).await;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let (code, envelope) = run_cli(
            home.path(),
            &[
                "accounts",
                "create",
                DEST_G,
                "--sponsor",
                &sponsor,
                "--starting-balance",
                "1 XLM",
                "--fee",
                fee,
                "--network",
                "testnet",
                "--rpc-url",
                &server.uri(),
                "--output",
                "json",
            ],
        );
        assert_refused_before_any_read(
            &format!("accounts create, fee {fee}"),
            code,
            &envelope,
            &server,
        )
        .await;
    }
}
