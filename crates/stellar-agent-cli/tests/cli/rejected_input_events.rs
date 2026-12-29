//! Rejected CLI values stay out of the events the commands emit on the way
//! to their refusals. Each case proves the event fired before it proves the
//! value is absent.
#![allow(clippy::expect_used, clippy::panic, reason = "test assertions")]

use std::path::Path;
use std::process::Output;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use serial_test::serial;
use stellar_agent_core::audit_log::AuditBinding;
use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
use stellar_agent_core::profile::loader::save_new_to_dir;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::keyring::KeyringAuditBindingStore;
use stellar_agent_smart_account::ed25519_verifier::ED25519_VERIFIER_WASM_SHA256;
use stellar_agent_smart_account::verifiers::VerifierRegistry;
use stellar_agent_smart_account::webauthn_verifier::WEBAUTHN_VERIFIER_WASM_SHA256;
use stellar_agent_test_support::rejected_value::assert_no_marker_in_text;
use stellar_agent_test_support::signed_envelope::{account_id_for_seed, get_network_result};
use stellar_agent_test_support::xdr_fixtures::{account_entry_xdr, account_ledger_key_xdr};
use stellar_xdr::WriteXdr as _;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const HEADLESS_KEY: [u8; 32] = [0x42; 32];
const PROFILE: &str = "marker-events";
const MARKER: &str = "credmarker7";
const ACCOUNT: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
const SECRET_VAR: &str = "EVENT_FIXTURE_SIGNER_SECRET";
/// An identifier whose two ends are the forms an abbreviation of it shows.
const OPERATION_ID: &str = "c0ffee42abababababababababababababababababababababababab1ced7ea5";

fn run(home: &Path, args: &[&str], log_format: &str) -> Output {
    run_with_key(home, args, log_format, HEADLESS_KEY, None)
}

fn run_with_key(
    home: &Path,
    args: &[&str],
    log_format: &str,
    key: [u8; 32],
    removed: Option<&str>,
) -> Output {
    let mut command = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home,
    )
    .expect("isolated CLI child");
    command
        .args(args)
        .env("STELLAR_AGENT_HOME", home)
        .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
        .env(
            "STELLAR_AGENT_HEADLESS_KEYRING_KEY",
            URL_SAFE_NO_PAD.encode(key),
        )
        .env(
            SECRET_VAR,
            stellar_strkey::ed25519::PrivateKey([7; 32])
                .as_unredacted()
                .to_string()
                .as_str(),
        )
        .env("STELLAR_AGENT_LOG", "trace")
        .env("STELLAR_AGENT_LOG_FORMAT", log_format)
        .env_remove("STELLAR_AGENT_PROFILE")
        .env_remove("STELLAR_AGENT_CHAIN_ID")
        .env_remove("STELLAR_AGENT_RPC_URL")
        .env_remove("STELLAR_AGENT_SECONDARY_RPC_URL");
    let registry = home.join("networks.toml");
    if registry.exists() {
        command.env("STELLAR_AGENT_NETWORKS_TOML", registry);
    }
    if let Some(name) = removed {
        command.env_remove(name);
    }
    command.output().expect("CLI executes")
}

/// Asserts that the run emitted `message`, and that neither stream holds the
/// marker in any case.
fn assert_event_without_marker(output: &Output, message: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(message), "missing {message:?}: {stderr}");
    for text in [&stdout, &stderr] {
        assert!(!text.to_lowercase().contains(MARKER), "{text}");
    }
}

/// The JSON envelope of a run.
fn envelope_of(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with('{'))
        .unwrap_or_else(|| panic!("no JSON envelope: {stdout}"));
    serde_json::from_str(line).expect("JSON envelope")
}

/// The error object of a refused run.
fn error_of(output: &Output) -> Value {
    let envelope = envelope_of(output);
    assert_eq!(envelope["ok"], false, "{envelope}");
    envelope["error"].clone()
}

/// The data object of a successful run.
fn data_of(output: &Output) -> Value {
    let envelope = envelope_of(output);
    assert_eq!(envelope["ok"], true, "{envelope}");
    envelope["data"].clone()
}

/// Persists a testnet profile over `rpc_url` with its audit key minted and
/// its binding recorded in the headless store the child opens. The secondary
/// endpoint names the same server under a second loopback host, which the
/// signing path's local secondary-endpoint check accepts.
fn save_profile(home: &Path, rpc_url: &str) {
    save_profile_with_audit_log(
        home,
        rpc_url,
        &home.join("audit").join(format!("{PROFILE}.jsonl")),
    );
}

/// [`save_profile`] with `audit_log_path`.
fn save_profile_with_audit_log(home: &Path, rpc_url: &str, audit_log_path: &Path) {
    let profile = Profile::builder_testnet_named(PROFILE, "s", "a", "n", "a")
        .rpc_url(rpc_url)
        .secondary_rpc_url(stellar_agent_test_support::second_loopback_host(rpc_url))
        .audit_log_path(audit_log_path)
        .with_noop_engine()
        .build();
    let store: Arc<keyring_core::CredentialStore> =
        Arc::new(stellar_agent_headless_keyring::store::HeadlessStore::new(
            home.join("headless-keyring").join("store.keyring"),
            stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                zeroize::Zeroizing::new(HEADLESS_KEY),
            )),
        ));
    keyring_core::set_default_store(store);
    let coordinate = &profile.audit_log_hash_chain_key_id;
    keyring_core::Entry::new(&coordinate.service, &coordinate.account)
        .expect("audit key entry")
        .set_password(&URL_SAFE_NO_PAD.encode([0x2c; 32]))
        .expect("audit key");
    KeyringAuditBindingStore::for_profile(PROFILE)
        .store(&AuditBinding::for_profile(&profile))
        .expect("audit binding");
    save_new_to_dir(PROFILE, &profile, &home.join("profiles")).expect("profile fixture");
}

/// The timelock verbs emit their submit events without the addresses and the
/// function name, in the marker form and with a long or non-ASCII value.
#[test]
#[serial]
fn timelock_events_hold_no_argument() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), "http://127.0.0.1:1");
    let hex = "ab".repeat(32);
    let long_function = format!("{MARKER}{}", "x".repeat(600));
    let unicode = format!("{MARKER}\u{e9}\u{1F600}");
    for (address, function) in [(MARKER, MARKER), (unicode.as_str(), long_function.as_str())] {
        let signer = ["--signer-secret-env", SECRET_VAR];
        let common = ["--profile", PROFILE, "--timelock", address];
        let target_and_function = ["--target", address, "--function", function];
        let cases: [(Vec<&str>, &str, &str); 4] = [
            (
                [
                    &["smart-account", "timelock", "execute"][..],
                    &common,
                    &signer,
                    &target_and_function,
                    &["--operation-id", &hex, "--salt", &hex],
                ]
                .concat(),
                "smart-account timelock execute: submitting",
                "sa.deployment_failed",
            ),
            (
                [
                    &["smart-account", "timelock", "schedule"][..],
                    &common,
                    &signer,
                    &target_and_function,
                    &["--delay-ledgers", "10"],
                ]
                .concat(),
                "smart-account timelock schedule: submitting",
                "sa.timelock_schedule_failed",
            ),
            (
                [
                    &["smart-account", "timelock", "cancel"][..],
                    &common,
                    &signer,
                    &["--operation-id", &hex],
                ]
                .concat(),
                "smart-account timelock cancel: submitting",
                "sa.timelock_cancel_failed",
            ),
            (
                [&["smart-account", "timelock", "list-pending"][..], &common].concat(),
                "smart-account timelock list-pending: querying pending operations",
                "sa.timelock_list_pending_failed",
            ),
        ];
        for (args, message, code) in cases {
            let output = run(home.path(), &args, "pretty");
            assert_event_without_marker(&output, message);
            assert_eq!(error_of(&output)["code"], code, "{output:?}");
        }
    }
}

/// Serves the configured testnet simulation and the signer's account,
/// then rejects any transaction submitted to the endpoint.
struct TimelockEndpoint {
    account_key: String,
    account_entry: String,
    simulation: Value,
}

impl Respond for TimelockEndpoint {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).expect("JSON-RPC request");
        let id = body["id"].clone();
        let result = match body["method"].as_str().unwrap_or_default() {
            "getNetwork" => get_network_result(TESTNET_PASSPHRASE),
            "getLatestLedger" => json!({
                "id": "ab".repeat(32), "sequence": 1000, "protocolVersion": 27
            }),
            "simulateTransaction" => self.simulation.clone(),
            "sendTransaction" => {
                json!({"status":"ERROR","hash":"00".repeat(32),"latestLedger":1000,"latestLedgerCloseTime":"1234567890"})
            }
            "getLedgerEntries" => json!({
                "entries": [{
                    "key": self.account_key,
                    "xdr": self.account_entry,
                    "lastModifiedLedgerSeq": 100
                }],
                "latestLedger": 1000
            }),
            other => panic!("the fixture does not serve {other}"),
        };
        ResponseTemplate::new(200)
            .set_body_json(json!({"jsonrpc": "2.0", "id": id, "result": result}))
    }
}

/// Runs `args` against [`TimelockEndpoint`] with a saved profile.
async fn run_against_timelock(simulation: Value, args: Vec<String>) -> Output {
    let server = MockServer::start().await;
    let signer = account_id_for_seed([7; 32]);
    Mock::given(method("POST"))
        .respond_with(TimelockEndpoint {
            account_key: account_ledger_key_xdr(&signer),
            account_entry: account_entry_xdr(&signer, 100_000_000, 0),
            simulation,
        })
        .mount(&server)
        .await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), &server.uri());
    tokio::task::spawn_blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run(home.path(), &args, "pretty")
    })
    .await
    .expect("the CLI task completes")
}

/// Asserts that the run emitted `message` and holds neither end of `OPERATION_ID`,
/// so neither the identifier nor an abbreviation of it reaches a stream.
fn assert_event_without_operation_id(output: &Output, message: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(message), "missing {message:?}: {stderr}");
    for text in [&stdout, &stderr] {
        for end in [&OPERATION_ID[..8], &OPERATION_ID[56..]] {
            assert!(!text.contains(end), "{text}");
        }
    }
}

/// The arguments of a timelock verb over [`OPERATION_ID`].
fn timelock_args(verb: &str, rest: &[&str]) -> Vec<String> {
    ["smart-account", "timelock", verb, "--profile", PROFILE]
        .iter()
        .chain(&["--timelock", ACCOUNT, "--signer-secret-env", SECRET_VAR])
        .chain(rest)
        .map(|arg| (*arg).to_owned())
        .collect()
}

/// A cancel that the contract refuses for an operation that was never
/// scheduled keeps the identifier out of its submit event, its events and its
/// envelope, which states the check.
#[tokio::test]
#[serial]
async fn timelock_cancel_of_a_never_scheduled_operation_holds_no_operation_id() {
    let output = run_against_timelock(
        json!({"error": "HostError: Error(Contract, #4002)", "latestLedger": 1000}),
        timelock_args("cancel", &["--operation-id", OPERATION_ID]),
    )
    .await;
    assert_event_without_operation_id(&output, "smart-account timelock cancel: submitting");
    let error = error_of(&output);
    assert_eq!(error["code"], "sa.timelock_cancel_failed", "{error}");
    let message = error["message"].as_str().expect("message");
    assert!(
        message.ends_with("; operation_id must identify a pending scheduled operation"),
        "{message}"
    );
}

/// An execute that the pending-state check refuses keeps the identifier out
/// of its submit event, its events and its envelope.
#[tokio::test]
#[serial]
async fn timelock_execute_of_a_never_scheduled_operation_holds_no_operation_id() {
    // `get_operation_ledger` answers 0, the contract's unset ledger.
    let unset_ledger = stellar_xdr::ScVal::U32(0)
        .to_xdr_base64(stellar_xdr::Limits::none())
        .expect("ScVal encodes");
    let output = run_against_timelock(
        json!({
            "results": [{"auth": [], "xdr": unset_ledger}],
            "minResourceFee": "100",
            "latestLedger": 1000
        }),
        timelock_args(
            "execute",
            &[
                "--target",
                ACCOUNT,
                "--function",
                "transfer",
                "--operation-id",
                OPERATION_ID,
                "--salt",
                OPERATION_ID,
            ],
        ),
    )
    .await;
    assert_event_without_operation_id(&output, "smart-account timelock execute: submitting");
    let error = error_of(&output);
    assert_eq!(error["code"], "sa.timelock_execute_failed", "{error}");
}

/// A pool size outside the range is refused before the profile loads, with
/// the check and without the size, on both streams.
#[test]
#[serial]
fn pool_size_refusal_holds_no_size() {
    const REFUSED_SIZE: &str = "4242424";
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    for size in ["0", REFUSED_SIZE] {
        let output = run(home.path(), &["pool", "init", "--size", size], "pretty");
        assert_eq!(error_of(&output)["code"], "validation.config_invalid");
        assert_eq!(
            error_of(&output)["message"],
            "configuration invalid for 'pool': pool.size_out_of_range: pool size (--size) must be an \
         integer from 1 through 19 so all transaction signatures fit"
        );
        for text in [&output.stdout, &output.stderr] {
            assert_no_marker_in_text(&String::from_utf8_lossy(text), REFUSED_SIZE);
        }
    }
}

/// The rules-list dispatch event and its refusal hold no account.
#[test]
#[serial]
fn rules_list_event_holds_no_account() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), "http://127.0.0.1:1");
    let output = run(
        home.path(),
        &[
            "smart-account",
            "rules",
            "list",
            "--profile",
            PROFILE,
            "--account",
            MARKER,
        ],
        "pretty",
    );
    assert_event_without_marker(
        &output,
        "smart-account rules list: dispatching to list-rules handler",
    );
}

/// A refused home domain stays out of the refresh failure event, which keeps
/// the error class.
#[test]
#[serial]
fn counterparty_refresh_event_holds_no_home_domain() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), "http://127.0.0.1:1");
    let output = run(
        home.path(),
        &[
            "counterparty",
            "refresh",
            "--profile",
            PROFILE,
            "credmarker7_invalid.example",
        ],
        "pretty",
    );
    assert_event_without_marker(&output, "counterparty refresh failed");
}

/// An unsaved name without a store is refused. With a store, reports keep
/// the counts. Only a saved name appears in the envelope and in the
/// "No pending approvals" line.
#[test]
#[serial]
fn approval_reports_hold_no_unsaved_profile() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), "http://127.0.0.1:1");
    let table = |profile| {
        run(
            home.path(),
            &["approve", "list", "--profile", profile, "--output", "table"],
            "pretty",
        )
    };
    let assert_refused = |output: &Output| {
        assert!(!output.status.success(), "{output:?}");
        for text in [&output.stdout, &output.stderr] {
            assert_no_marker_in_text(&String::from_utf8_lossy(text), MARKER);
        }
    };
    for verb in ["list", "gc"] {
        let output = run(
            home.path(),
            &["approve", verb, "--profile", MARKER],
            "pretty",
        );
        assert_refused(&output);
        assert_eq!(error_of(&output)["code"], "validation.profile_not_found");
    }
    let refused_table = table(MARKER);
    assert_refused(&refused_table);
    assert!(
        refused_table
            .stdout
            .starts_with(b"Error: validation.profile_not_found"),
        "{refused_table:?}"
    );

    let approvals_dir = home.path().join("approvals");
    std::fs::create_dir_all(&approvals_dir).expect("approvals dir");
    std::fs::write(approvals_dir.join(format!("{MARKER}.toml")), "").expect("store file");

    for (verb, message, count) in [
        ("list", "approval list completed", "pending_count"),
        ("gc", "approval gc completed", "evicted"),
    ] {
        let output = run(
            home.path(),
            &["approve", verb, "--profile", MARKER],
            "pretty",
        );
        assert_event_without_marker(&output, message);
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(count),
            "{output:?}"
        );
        let data = data_of(&output);
        assert!(data.get("profile").is_none(), "{data}");
        match verb {
            "list" => {
                assert_eq!(data["pending"], json!([]), "{data}");
                assert_eq!(data["expired_count"], 0, "{data}");
            }
            _ => assert_eq!(data["evicted_count"], 0, "{data}"),
        }
        let saved = run(
            home.path(),
            &["approve", verb, "--profile", PROFILE],
            "pretty",
        );
        assert_eq!(data_of(&saved)["profile"], PROFILE);
    }
    let output = table(MARKER);
    assert_event_without_marker(&output, "approval list completed");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "No pending approvals."
    );
    assert_eq!(
        String::from_utf8_lossy(&table(PROFILE).stdout).trim(),
        format!("No pending approvals for profile '{PROFILE}'.")
    );
}

/// An approval store that does not open refuses `approve list` and `approve
/// gc` with the store-open code; `approve list --output table` prints the
/// refusal as one `Error:` line.
#[test]
#[serial]
fn approval_reports_refuse_a_store_that_does_not_open() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), "http://127.0.0.1:1");
    let approvals = home.path().join("approvals");
    std::fs::create_dir_all(&approvals).expect("approval directory");
    let store = approvals.join(format!("{PROFILE}.toml"));
    std::fs::write(&store, "not an approval store [").expect("store file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&approvals, std::fs::Permissions::from_mode(0o700)).expect("mode");
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o600)).expect("mode");
    }
    for verb in ["list", "gc"] {
        let output = run(
            home.path(),
            &["approve", verb, "--profile", PROFILE],
            "pretty",
        );
        let error = error_of(&output);
        assert_eq!(error["code"], "approval.store_open_failed", "{verb}");
    }
    let table = run(
        home.path(),
        &["approve", "list", "--profile", PROFILE, "--output", "table"],
        "pretty",
    );
    let stdout = String::from_utf8_lossy(&table.stdout);
    assert_eq!(table.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.starts_with("Error: approval.store_open_failed — "),
        "{stdout}"
    );
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
}

/// A refused asset stays out of the trustline refusal event.
#[test]
#[serial]
fn trustline_refusal_event_holds_no_asset() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), "http://127.0.0.1:1");
    let from = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
    for asset in [MARKER, "CODE:credmarker7"] {
        let output = run(
            home.path(),
            &[
                "trustline",
                "--profile",
                PROFILE,
                "--from",
                from.as_str(),
                "--asset",
                asset,
            ],
            "pretty",
        );
        assert_event_without_marker(&output, "denomination resolver refused trustline");
    }
}

/// An `--arg` or `--install-param` value that is neither base64 nor XDR is
/// refused at its position with one reason and no decoder diagnostic.
#[test]
#[serial]
fn xdr_arguments_report_the_accepted_form() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), "http://127.0.0.1:1");
    let verifier = stellar_strkey::Contract([0x32; 32]).to_string();
    for value in ["~", "AAAA"] {
        let execute = run(
            home.path(),
            &[
                "smart-account",
                "execute",
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--contract",
                ACCOUNT,
                "--function",
                "transfer",
                "--auth-rule-id",
                "1",
                "--signer-secret-env",
                SECRET_VAR,
                "--rule-signer-ed25519-secret-env",
                SECRET_VAR,
                "--verifier",
                verifier.as_str(),
                "--arg",
                value,
            ],
            "pretty",
        );
        let error = error_of(&execute);
        assert_eq!(
            error["code"], "validation.xdr_argument_malformed",
            "{error}"
        );
        let message = error["message"].as_str().expect("message");
        assert!(message.contains("arg[0]"), "{message}");
        assert!(
            message.contains("must be base64-encoded ScVal XDR"),
            "{message}"
        );
        assert!(!message.contains("Invalid symbol"), "{message}");

        let add_policy = run(
            home.path(),
            &[
                "smart-account",
                "rules",
                "add-policy",
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--rule-id",
                "1",
                "--kind",
                "raw",
                "--policy-address",
                ACCOUNT,
                "--signer-secret-env",
                SECRET_VAR,
                "--install-param",
                value,
            ],
            "pretty",
        );
        let error = error_of(&add_policy);
        assert_eq!(
            error["code"], "validation.xdr_argument_malformed",
            "{error}"
        );
        let message = error["message"].as_str().expect("message");
        assert!(message.contains("install-param"), "{message}");
        assert!(
            message.contains("must be base64-encoded ScVal XDR"),
            "{message}"
        );
        assert!(!message.contains("Invalid symbol"), "{message}");
    }
}

/// Answers every simulation with the contract's `ContextRuleNotFound` panic,
/// and every ledger read with the signer's account.
struct MissingRule {
    account_key: String,
    account_entry: String,
}

impl Respond for MissingRule {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).expect("JSON-RPC request");
        let id = body["id"].clone();
        let reply = match body["method"].as_str().unwrap_or_default() {
            "simulateTransaction" => json!({"jsonrpc": "2.0", "id": id, "result": {
                "error": "HostError: Error(Contract, #3000)",
                "latestLedger": 1000
            }}),
            "getLedgerEntries" => json!({"jsonrpc": "2.0", "id": id, "result": {
                "entries": [{
                    "key": self.account_key,
                    "xdr": self.account_entry,
                    "lastModifiedLedgerSeq": 100
                }],
                "latestLedger": 1000
            }}),
            other => json!({"jsonrpc": "2.0", "id": id, "error": {
                "code": -32601,
                "message": format!("the fixture does not serve {other}")
            }}),
        };
        ResponseTemplate::new(200).set_body_json(reply)
    }
}

/// A rule id the account does not hold reaches the missing-rule branch and
/// stays out of the refusal.
#[tokio::test]
#[serial]
async fn missing_rule_refusal_holds_no_rule_id() {
    let server = MockServer::start().await;
    let signer = account_id_for_seed([7; 32]);
    Mock::given(method("POST"))
        .respond_with(MissingRule {
            account_key: account_ledger_key_xdr(&signer),
            account_entry: account_entry_xdr(&signer, 100_000_000, 0),
        })
        .mount(&server)
        .await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), &server.uri());
    let policy = stellar_strkey::Contract([0x32; 32]).to_string();
    let home_path = home.path().to_owned();
    let output = tokio::task::spawn_blocking(move || {
        let args = [
            "smart-account",
            "rules",
            "add-policy",
            "--profile",
            PROFILE,
            "--account",
            ACCOUNT,
            "--rule-id",
            "4242424",
            "--kind",
            "raw",
            "--policy-address",
            policy.as_str(),
            "--signer-secret-env",
            SECRET_VAR,
            "--install-param",
            "AAAAAQ==",
        ];
        run(&home_path, &args, "pretty")
    })
    .await
    .expect("CLI task");

    let error = error_of(&output);
    assert_eq!(
        error["message"],
        "--rule-id must identify a rule on the smart account; run 'smart-account list-rules' to \
         list the rules"
    );
    let mut envelope = envelope_of(&output);
    // The request ID is metadata; the refusal contains only its code and message.
    envelope
        .as_object_mut()
        .expect("envelope")
        .remove("request_id");
    assert_eq!(
        envelope,
        json!({
            "ok": false,
            "error": {
                "code": "validation.address_invalid",
                "message": error["message"],
            },
        })
    );
    // The envelope is the only stdout output, so no other line holds the id.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.lines().filter(|l| !l.trim().is_empty()).count(),
        1,
        "{stdout}"
    );
}

/// A rule id the account does not hold stays out of the spending-limit submit
/// event, which runs before the manager reads the rule, and out of the
/// refusal.
#[tokio::test]
#[serial]
async fn spending_limit_submit_event_holds_no_rule_id() {
    let output = run_against_timelock(
        json!({"error": "HostError: Error(Contract, #3000)", "latestLedger": 1000}),
        [
            "smart-account",
            "rules",
            "set-spending-limit",
            "--profile",
            PROFILE,
            "--account",
            ACCOUNT,
            "--rule-id",
            "4242424",
            "--limit",
            "100",
            "--signer-secret-env",
            SECRET_VAR,
        ]
        .map(str::to_owned)
        .to_vec(),
    )
    .await;
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("smart-account rules set-spending-limit: submitting set_spending_limit"),
        "{output:?}"
    );
    assert_eq!(
        error_of(&output)["code"],
        "sa.deployment_failed",
        "{output:?}"
    );
    for text in [&output.stdout, &output.stderr] {
        assert_no_marker_in_text(&String::from_utf8_lossy(text), "4242424");
    }
}

/// A rule id the account does not hold passes the signer-cap read and stays
/// out of the add submit event, which runs before the manager refuses the
/// rule for its missing baseline, and out of the refusal.
#[tokio::test]
#[serial]
async fn signers_add_submit_event_holds_no_missing_rule_id() {
    let delegated = account_id_for_seed([9; 32]);
    let output = run_against_timelock(
        json!({"error": "HostError: Error(Contract, #3000)", "latestLedger": 1000}),
        [
            "smart-account",
            "signers",
            "add",
            "--profile",
            PROFILE,
            "--account",
            ACCOUNT,
            "--rule-id",
            "4242424",
            "--signer-delegated",
            delegated.as_str(),
            "--signer-secret-env",
            SECRET_VAR,
        ]
        .map(str::to_owned)
        .to_vec(),
    )
    .await;
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("smart-account signers add: submitting add_signer"),
        "{output:?}"
    );
    let error = error_of(&output);
    assert_eq!(error["code"], "sa.signer_set_missing_baseline", "{error}");
    for text in [&output.stdout, &output.stderr] {
        assert_no_marker_in_text(&String::from_utf8_lossy(text), "4242424");
    }
}

/// The signer and pin verbs log their dispatch events before the manager or
/// the contract checks the rule and the values against the rule. A rule id
/// the account does not hold, a signer id, a threshold, a weight and the
/// batch size stay out of those events and out of the refusals.
#[tokio::test]
#[serial]
async fn signer_verb_events_hold_no_rule_values() {
    const MARKERS: [&str; 4] = ["4242424", "4343434", "4444444", "4545454"];
    let delegated = account_id_for_seed([9; 32]);
    let second = account_id_for_seed([11; 32]);
    let signer = ["--signer-secret-env", SECRET_VAR];
    let cases: [(Vec<&str>, &str, &str); 8] = [
        (
            vec!["signers", "list"],
            "smart-account signers list: querying on-chain signer set",
            "sa.deployment_failed",
        ),
        (
            vec!["signers", "refresh"],
            "smart-account signers refresh: writing fresh baseline",
            "sa.deployment_failed",
        ),
        (
            [
                &["signers", "remove", "--signer-id", "4343434"][..],
                &signer,
            ]
            .concat(),
            "smart-account signers remove: submitting remove_signer",
            "sa.signer_set_missing_baseline",
        ),
        (
            [
                &["signers", "set-threshold", "--new-threshold", "4444444"][..],
                &signer,
            ]
            .concat(),
            "smart-account signers set-threshold: submitting set_threshold",
            "sa.signer_set_missing_baseline",
        ),
        (
            [
                &[
                    "signers",
                    "set-weighted-threshold",
                    "--new-threshold",
                    "4444444",
                ][..],
                &signer,
            ]
            .concat(),
            "smart-account signers set-weighted-threshold: submitting set_threshold",
            "sa.deployment_failed",
        ),
        (
            [
                &["signers", "set-signer-weight", "--new-weight", "4545454"][..],
                &["--signer-delegated", delegated.as_str()],
                &signer,
            ]
            .concat(),
            "smart-account signers set-signer-weight: submitting set_signer_weight",
            "sa.deployment_failed",
        ),
        (
            [
                &["signers", "batch-add"][..],
                &["--signer-delegated", delegated.as_str()],
                &["--signer-delegated", second.as_str()],
                &signer,
            ]
            .concat(),
            "smart-account signers batch-add: submitting batch_add_signer",
            "sa.signer_set_missing_baseline",
        ),
        (
            vec!["rules", "verify-pins"],
            "smart-account rules verify-pins: running",
            "sa.deployment_failed",
        ),
    ];
    for (verb, message, code) in cases {
        let args = [
            &["smart-account"][..],
            &verb[..2],
            &[
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--rule-id",
                "4242424",
            ],
            &verb[2..],
        ]
        .concat()
        .into_iter()
        .map(str::to_owned)
        .collect();
        let output = run_against_timelock(
            json!({"error": "HostError: Error(Contract, #3000)", "latestLedger": 1000}),
            args,
        )
        .await;
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(message),
            "missing {message:?}: {output:?}"
        );
        assert_eq!(error_of(&output)["code"], code, "{message}: {output:?}");
        for (stream, text) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
            for marker in MARKERS {
                stellar_agent_test_support::rejected_value::assert_no_marker_in_labeled_text(
                    &format!("{message}: {stream}"),
                    &String::from_utf8_lossy(text),
                    marker,
                );
            }
        }
        // The batch of two signers has a size no marker can hold, so the
        // check names the field.
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("batch_len"),
            "{output:?}"
        );
    }
}

/// The schedule submit event, which runs before the contract checks the
/// delay, holds no delay.
#[test]
#[serial]
fn timelock_schedule_submit_event_holds_no_delay() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), "http://127.0.0.1:1");
    let output = run(
        home.path(),
        &timelock_args(
            "schedule",
            &[
                "--target",
                ACCOUNT,
                "--function",
                "upgrade",
                "--delay-ledgers",
                "4242424",
            ],
        )
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>(),
        "pretty",
    );
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("smart-account timelock schedule: submitting"),
        "{output:?}"
    );
    assert_eq!(
        error_of(&output)["code"],
        "sa.timelock_schedule_failed",
        "{output:?}"
    );
    for text in [&output.stdout, &output.stderr] {
        assert_no_marker_in_text(&String::from_utf8_lossy(text), "4242424");
    }
}

/// A registry entry whose address fails the C-strkey parse is refused with
/// the fixed text at every adapter, for the WebAuthn and the Ed25519 verifier
/// alike, and an Ed25519 override takes the same text.
#[test]
#[serial]
fn verifier_address_refusals_hold_no_address() {
    const WEBAUTHN: &str = "smart-account operation failed (sa.auth_entry_construction_failed): \
                            verifier registry address must be a valid Stellar C-strkey; repair \
                            the verifier entry in networks.toml";
    const ED25519: &str = "smart-account operation failed (sa.auth_entry_construction_failed): \
                           --signer-ed25519 verifier must be a valid Stellar C-strkey; supply \
                           --verifier or configure the verifier entry in networks.toml";
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), "http://127.0.0.1:1");
    let mut registry = VerifierRegistry::open_at(home.path().join("networks.toml")).expect("open");
    registry
        .record_webauthn_verifier(
            TESTNET_PASSPHRASE,
            MARKER.to_owned(),
            WEBAUTHN_VERIFIER_WASM_SHA256.to_owned(),
        )
        .expect("record");
    registry
        .record_ed25519_verifier(
            TESTNET_PASSPHRASE,
            MARKER.to_owned(),
            ED25519_VERIFIER_WASM_SHA256.to_owned(),
        )
        .expect("record");
    registry.persist().expect("persist");

    let pubkey = "ab".repeat(32);
    let deploy = [
        "accounts",
        "deploy-c",
        "--profile",
        PROFILE,
        "--accept-no-delegated-fallback",
        "--deployer-secret-env",
        SECRET_VAR,
        "--salt-random",
    ];
    let add = [
        "smart-account",
        "signers",
        "add",
        "--profile",
        PROFILE,
        "--account",
        ACCOUNT,
        "--rule-id",
        "1",
        "--signer-secret-env",
        SECRET_VAR,
    ];
    let batch = [
        "smart-account",
        "signers",
        "batch-add",
        "--profile",
        PROFILE,
        "--account",
        ACCOUNT,
        "--rule-id",
        "1",
        "--signer-secret-env",
        SECRET_VAR,
    ];
    let webauthn = ["--signer-webauthn", "laptop"];
    let ed25519 = ["--signer-ed25519", pubkey.as_str()];
    let override_flag = ["--verifier", MARKER];
    let create = [
        "smart-account",
        "rules",
        "create",
        "--profile",
        PROFILE,
        "--account",
        ACCOUNT,
        "--name",
        "rule",
        "--accept-no-delegated-fallback",
        "--signer-secret-env",
        SECRET_VAR,
    ];
    let cases: [(Vec<&str>, &str); 12] = [
        ([&create[..], &webauthn].concat(), WEBAUTHN),
        ([&create[..], &ed25519].concat(), ED25519),
        ([&create[..], &ed25519, &override_flag].concat(), ED25519),
        ([&deploy[..], &webauthn].concat(), WEBAUTHN),
        ([&add[..], &webauthn].concat(), WEBAUTHN),
        ([&batch[..], &webauthn].concat(), WEBAUTHN),
        ([&deploy[..], &ed25519].concat(), ED25519),
        ([&add[..], &ed25519].concat(), ED25519),
        ([&batch[..], &ed25519].concat(), ED25519),
        ([&deploy[..], &ed25519, &override_flag].concat(), ED25519),
        ([&add[..], &ed25519, &override_flag].concat(), ED25519),
        ([&batch[..], &ed25519, &override_flag].concat(), ED25519),
    ];
    for (args, expected) in cases {
        let output = run(home.path(), &args, "pretty");
        let error = error_of(&output);
        assert_eq!(error["message"], expected, "{args:?}");
        for text in [
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        ] {
            assert!(!text.contains(MARKER), "{args:?}: {text}");
        }
    }
}

/// An unusable audit log path stays out of the deploy-c failure event in
/// both log formats, and the event keeps its message.
#[test]
#[serial]
fn deploy_c_audit_event_holds_no_path() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    let audit_log = home.path().join(MARKER);
    std::fs::create_dir(&audit_log).expect("directory at the audit path");
    save_profile_with_audit_log(home.path(), "http://127.0.0.1:1", &audit_log);
    let signer = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
    for log_format in ["pretty", "json"] {
        let output = run(
            home.path(),
            &[
                "accounts",
                "deploy-c",
                "--profile",
                PROFILE,
                "--initial-signer",
                signer.as_str(),
                "--deployer-secret-env",
                SECRET_VAR,
                "--salt-random",
            ],
            log_format,
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("deploy-c audit writer open failed"),
            "{log_format}: {stderr}"
        );
        assert!(!stderr.contains(MARKER), "{log_format}: {stderr}");
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains(MARKER),
            "{log_format}"
        );
    }
}

/// In table mode, `deploy-c` redacts the dry run and prints a local refusal
/// on one line. After a rejected upload, JSON keeps the signed request
/// warning and the envelope hash.
#[tokio::test]
#[serial]
async fn deploy_c_table_output_prints_the_result_and_the_refusal() {
    use stellar_agent_core::hex::redact_hex_first8_last8;
    use stellar_agent_core::observability::redact_strkey_first5_last5;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), "http://127.0.0.1:1");
    let signer = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
    let args = [
        "accounts",
        "deploy-c",
        "--profile",
        PROFILE,
        "--initial-signer",
        &signer,
        "--deployer-secret-env",
        SECRET_VAR,
        "--salt-hex",
    ];
    let deploy = |salt: &str, output: &str| {
        let mut command = args.to_vec();
        command.extend([salt, "--dry-run", "--output", output]);
        run(home.path(), &command, "pretty")
    };
    let salt = "11".repeat(32);
    let data = data_of(&deploy(&salt, "json"));
    let text = |field: &str| data[field].as_str().expect(field).to_owned();
    let uploaded = if data["wasm_uploaded"] == true {
        "yes"
    } else {
        "no"
    };
    let expected = format!(
        "Smart account deployed: {}  (deployer {})\n  salt_hex   {}\n  wasm_hash  {}  \
         (uploaded: {uploaded})\n  tx_hash    (dry-run)\n  ledger     (dry-run)\n  fee/op     \
         {} stroops  ({})\n",
        redact_strkey_first5_last5(&text("smart_account")),
        redact_strkey_first5_last5(&text("deployer_pubkey")),
        redact_hex_first8_last8(&salt),
        redact_hex_first8_last8(&text("wasm_hash")),
        data["selected_fee_per_op_stroops"],
        text("selected_fee_percentile"),
    );
    let table = deploy(&salt, "table");
    assert_eq!(table.status.code(), Some(0), "{table:?}");
    assert_eq!(String::from_utf8_lossy(&table.stdout), expected);

    let error = error_of(&deploy("zz", "json"));
    let table = deploy("zz", "table");
    assert_eq!(table.status.code(), Some(1), "{table:?}");
    assert_eq!(
        String::from_utf8_lossy(&table.stdout),
        format!(
            "Error: {} — {}\n",
            error["code"].as_str().expect("code"),
            error["message"].as_str().expect("message")
        )
    );

    use stellar_xdr::{Limits, ScVal, SorobanTransactionData};
    let simulation = json!({
        "latestLedger": 1000,
        "minResourceFee": "1000",
        "transactionData": SorobanTransactionData::default()
            .to_xdr_base64(Limits::none()).expect("transaction data"),
        "results": [{"auth": [], "xdr": ScVal::Void.to_xdr_base64(Limits::none()).expect("void")}]
    });
    let mut submit = args.map(str::to_owned).to_vec();
    submit.push(salt);
    let output = run_against_timelock(simulation, submit).await;
    let error = error_of(&output);
    assert_eq!(error["code"], "sa.deployment_failed", "{error}");
    assert!(
        error["message"]
            .as_str()
            .expect("message")
            .contains("A signed object left"),
        "{error}"
    );
    assert_eq!(
        error["details"]["envelope_hash"].as_str().map(str::len),
        Some(64),
        "{error}"
    );
}

const UNUSED_RULE_SIGNER: &str = "RULE_CREATE_SIGNER_SENTINEL_REMOVED";

fn save_rule_passkey(home: &Path, marker: u8, id_length: usize) {
    let mut key = [7; 65];
    key[0] = marker;
    std::fs::create_dir_all(home.join("passkeys")).expect("passkeys directory");
    let data = format!(
        "[[credentials]]\ncredential_name = \"laptop\"\ncredential_id_b64url = \"{}\"\nrp_id = \"localhost\"\ntransports = \"\"\nregistered_at_unix_ms = 0\npublic_key_sec1_b64 = \"{}\"\n",
        URL_SAFE_NO_PAD.encode(vec![8; id_length]),
        URL_SAFE_NO_PAD.encode(key),
    );
    std::fs::write(home.join("passkeys").join(format!("{PROFILE}.toml")), data)
        .expect("passkey fixture");
}

async fn rule_creation_refusals(rows: &[&str]) {
    let rpc = MockServer::start().await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), &rpc.uri());
    let mut registry =
        VerifierRegistry::open_at(home.path().join("networks.toml")).expect("registry");
    registry
        .record_webauthn_verifier(
            TESTNET_PASSPHRASE,
            ACCOUNT.to_owned(),
            WEBAUTHN_VERIFIER_WASM_SHA256.to_owned(),
        )
        .expect("verifier");
    registry.persist().expect("persist");
    let account = account_id_for_seed([9; 32]);
    for row in rows {
        let mut name = "rule".to_owned();
        let mut flags: Vec<String> = vec!["--signer-delegated".to_owned(), account.clone()];
        let (code, message) = match *row {
            "empty_name" => {
                name.clear();
                (
                    "validation.address_invalid",
                    "--name must not be empty".to_owned(),
                )
            }
            "long_name" => {
                name = "a".repeat(21);
                ("validation.rule_name_too_long", "21".to_owned())
            }
            "repeated_signer" => {
                flags.extend(["--signer-delegated".to_owned(), account.clone()]);
                (
                    "validation.address_invalid",
                    "signers[1] repeats signers[0]".to_owned(),
                )
            }
            "external_fallback" => {
                flags = vec![
                    "--signer-ed25519".to_owned(),
                    "ab".repeat(32),
                    "--verifier".to_owned(),
                    ACCOUNT.to_owned(),
                ];
                (
                    "validation.passkey_only_rule_no_delegated_fallback",
                    "external-only rule refused: 1 ".to_owned(),
                )
            }
            "empty_key_data" => {
                flags = ["--signer-ed25519", "", "--verifier", ACCOUNT]
                    .map(str::to_owned)
                    .to_vec();
                ("validation.address_invalid", "--signer-ed25519 must decode to exactly 32 bytes (a raw Ed25519 public key), got 0 bytes".to_owned())
            }
            "too_many_signers" => {
                flags = (0..16)
                    .flat_map(|_| ["--signer-delegated".to_owned(), account.clone()])
                    .collect();
                (
                    "validation.context_rule_caps_exceeded",
                    "cannot add Signer #16".to_owned(),
                )
            }
            "key_marker" | "empty_credential_id" | "long_credential_id" => {
                let (marker, length, text) = match *row {
                    "key_marker" => (
                        2,
                        16,
                        "public_key_sec1_b64 is not an uncompressed SEC1 point (first byte must be 0x04)",
                    ),
                    "empty_credential_id" => (
                        4,
                        0,
                        "credential_id_b64url is empty (corrupted credential store entry; delete and re-register)",
                    ),
                    _ => (
                        4,
                        192,
                        "resolved pubkey_data is 257 bytes, max is 256 (OZ MAX_EXTERNAL_KEY_SIZE)",
                    ),
                };
                save_rule_passkey(home.path(), marker, length);
                flags = ["--signer-webauthn", "laptop"].map(str::to_owned).to_vec();
                (
                    "validation.address_invalid",
                    format!("--signer-webauthn: {text}"),
                )
            }
            _ => panic!("unknown row: {row}"),
        };
        let mut args = [
            "smart-account",
            "rules",
            "create",
            "--profile",
            PROFILE,
            "--account",
            ACCOUNT,
            "--accept-no-delegated-fallback",
            "--signer-secret-env",
            UNUSED_RULE_SIGNER,
            "--name",
        ]
        .map(str::to_owned)
        .to_vec();
        args.push(name);
        args.extend(flags);
        if *row == "external_fallback" {
            args.retain(|arg| arg != "--accept-no-delegated-fallback");
        }
        let refs: Vec<_> = args.iter().map(String::as_str).collect();
        let output = run_with_key(
            home.path(),
            &refs,
            "pretty",
            [0x43; 32],
            Some(UNUSED_RULE_SIGNER),
        );
        assert!(!output.status.success(), "{row}");
        let error = error_of(&output);
        assert_eq!(error["code"], code, "{row}: {error}");
        assert!(
            error["message"]
                .as_str()
                .expect("message")
                .contains(&message),
            "{row}: {error}"
        );
        if *row == "external_fallback" {
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("WARNING: External-only context rule"),
                "{stderr}"
            );
            assert!(
                stderr.contains("add: --accept-no-delegated-fallback"),
                "{stderr}"
            );
        }
        assert!(
            rpc.received_requests().await.expect("requests").is_empty(),
            "{row}"
        );
        assert!(
            !home
                .path()
                .join("audit")
                .join(format!("{PROFILE}.jsonl"))
                .exists(),
            "{row}"
        );
    }
}

#[tokio::test]
#[serial]
async fn rules_create_refusal_parity() {
    rule_creation_refusals(&["empty_key_data", "too_many_signers"]).await;
}

#[tokio::test]
#[serial]
async fn rules_create_fallback_warning_precedes_effects() {
    rule_creation_refusals(&["external_fallback"]).await;
}

#[tokio::test]
#[serial]
async fn rules_create_refuses_malformed_passkey_metadata() {
    rule_creation_refusals(&["key_marker", "empty_credential_id", "long_credential_id"]).await;
}

#[tokio::test]
#[serial]
async fn rules_create_refuses_a_repeated_signer_and_an_empty_name() {
    rule_creation_refusals(&["repeated_signer", "empty_name", "long_name"]).await;
}

#[test]
#[serial]
fn rules_create_signer_count_precedes_credential_lookup() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile(home.path(), "http://127.0.0.1:1");
    let mut args = vec![
        "smart-account",
        "rules",
        "create",
        "--profile",
        PROFILE,
        "--account",
        ACCOUNT,
        "--name",
        "rule",
        "--accept-no-delegated-fallback",
        "--signer-secret-env",
        UNUSED_RULE_SIGNER,
    ];
    for _ in 0..16 {
        args.extend(["--signer-webauthn", "missing"]);
    }
    let output = run_with_key(
        home.path(),
        &args,
        "pretty",
        [0x43; 32],
        Some(UNUSED_RULE_SIGNER),
    );
    assert!(!output.status.success());
    let error = error_of(&output);
    assert_eq!(error["code"], "validation.context_rule_caps_exceeded");
    assert!(
        error["message"]
            .as_str()
            .expect("message")
            .contains("cannot add Signer #16")
    );
}

fn save_profile_with_endpoints(home: &Path, primary_rpc_url: &str, secondary_rpc_url: &str) {
    let audit_log_path = home.join("audit").join(format!("{PROFILE}.jsonl"));
    let profile = Profile::builder_testnet_named(PROFILE, "s", "a", "n", "a")
        .rpc_url(primary_rpc_url)
        .secondary_rpc_url(stellar_agent_test_support::second_loopback_host(
            secondary_rpc_url,
        ))
        .audit_log_path(&audit_log_path)
        .with_noop_engine()
        .build();
    let store: Arc<keyring_core::CredentialStore> =
        Arc::new(stellar_agent_headless_keyring::store::HeadlessStore::new(
            home.join("headless-keyring").join("store.keyring"),
            stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                zeroize::Zeroizing::new(HEADLESS_KEY),
            )),
        ));
    keyring_core::set_default_store(store);
    let coordinate = &profile.audit_log_hash_chain_key_id;
    keyring_core::Entry::new(&coordinate.service, &coordinate.account)
        .expect("audit key entry")
        .set_password(&URL_SAFE_NO_PAD.encode([0x2c; 32]))
        .expect("audit key");
    KeyringAuditBindingStore::for_profile(PROFILE)
        .store(&AuditBinding::for_profile(&profile))
        .expect("audit binding");
    save_new_to_dir(PROFILE, &profile, &home.join("profiles")).expect("profile fixture");
}

fn seed_testnet_webauthn_verifier(home: &Path) {
    let mut registry =
        VerifierRegistry::open_at(home.join("networks.toml")).expect("verifier registry");
    registry
        .record_webauthn_verifier(
            TESTNET_PASSPHRASE,
            ACCOUNT.to_owned(),
            WEBAUTHN_VERIFIER_WASM_SHA256.to_owned(),
        )
        .expect("webauthn verifier");
    registry.persist().expect("persist verifier registry");
}

fn save_raw_passkey_metadata(home: &Path, credential_name: &str, key_b64: &str, id_b64url: &str) {
    std::fs::create_dir_all(home.join("passkeys")).expect("passkeys directory");
    let data = format!(
        "[[credentials]]\n\
         credential_name = \"{credential_name}\"\n\
         credential_id_b64url = \"{id_b64url}\"\n\
         rp_id = \"localhost\"\n\
         transports = \"\"\n\
         registered_at_unix_ms = 0\n\
         public_key_sec1_b64 = \"{key_b64}\"\n"
    );
    std::fs::write(home.join("passkeys").join(format!("{PROFILE}.toml")), data)
        .expect("raw passkey fixture");
}

struct CliPasskeySource {
    label: &'static str,
    prefix: &'static str,
    args: Vec<String>,
}

fn cli_passkey_sources(credential_name: &str) -> Vec<CliPasskeySource> {
    let weighted_spec = format!("{credential_name}=1");
    vec![
        CliPasskeySource {
            label: "rules create",
            prefix: "--signer-webauthn",
            args: [
                "smart-account",
                "rules",
                "create",
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--name",
                "rule",
                "--accept-no-delegated-fallback",
                "--signer-secret-env",
                UNUSED_RULE_SIGNER,
                "--signer-webauthn",
                credential_name,
            ]
            .map(str::to_owned)
            .to_vec(),
        },
        CliPasskeySource {
            label: "signers add",
            prefix: "--signer-webauthn",
            args: [
                "smart-account",
                "signers",
                "add",
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--rule-id",
                "1",
                "--signer-secret-env",
                UNUSED_RULE_SIGNER,
                "--signer-webauthn",
                credential_name,
            ]
            .map(str::to_owned)
            .to_vec(),
        },
        CliPasskeySource {
            label: "signers set-signer-weight",
            prefix: "--signer-webauthn",
            args: [
                "smart-account",
                "signers",
                "set-signer-weight",
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--rule-id",
                "1",
                "--new-weight",
                "2",
                "--signer-secret-env",
                UNUSED_RULE_SIGNER,
                "--signer-webauthn",
                credential_name,
            ]
            .map(str::to_owned)
            .to_vec(),
        },
        CliPasskeySource {
            label: "signers batch-add",
            prefix: "--signer-webauthn",
            args: [
                "smart-account",
                "signers",
                "batch-add",
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--rule-id",
                "1",
                "--signer-secret-env",
                UNUSED_RULE_SIGNER,
                "--signer-webauthn",
                credential_name,
            ]
            .map(str::to_owned)
            .to_vec(),
        },
        CliPasskeySource {
            label: "accounts deploy-c",
            prefix: "--signer-webauthn",
            args: [
                "accounts",
                "deploy-c",
                "--profile",
                PROFILE,
                "--accept-no-delegated-fallback",
                "--deployer-secret-env",
                UNUSED_RULE_SIGNER,
                "--salt-random",
                "--signer-webauthn",
                credential_name,
            ]
            .map(str::to_owned)
            .to_vec(),
        },
        CliPasskeySource {
            label: "rules add-policy weighted",
            prefix: "--weighted-signer-webauthn",
            args: [
                "smart-account",
                "rules",
                "add-policy",
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--rule-id",
                "1",
                "--kind",
                "weighted-threshold",
                "--policy",
                ACCOUNT,
                "--threshold",
                "1",
                "--signer-secret-env",
                UNUSED_RULE_SIGNER,
                "--weighted-signer-webauthn",
                weighted_spec.as_str(),
            ]
            .map(str::to_owned)
            .to_vec(),
        },
    ]
}

async fn assert_all_cli_passkey_sources_refuse(
    case_label: &str,
    key_b64: &str,
    id_b64url: &str,
    expected_shared_text: &str,
) {
    let primary_rpc = MockServer::start().await;
    let secondary_rpc = MockServer::start().await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile_with_endpoints(home.path(), &primary_rpc.uri(), &secondary_rpc.uri());
    seed_testnet_webauthn_verifier(home.path());
    save_raw_passkey_metadata(home.path(), MARKER, key_b64, id_b64url);

    for source in cli_passkey_sources(MARKER) {
        let refs: Vec<&str> = source.args.iter().map(String::as_str).collect();
        let output = run_with_key(
            home.path(),
            &refs,
            "pretty",
            [0x43; 32],
            Some(UNUSED_RULE_SIGNER),
        );
        assert!(
            !output.status.success(),
            "{case_label} / {}: expected refusal",
            source.label
        );
        let error = error_of(&output);
        assert_eq!(
            error["code"], "validation.address_invalid",
            "{case_label} / {}: {error}",
            source.label
        );
        let expected_message = format!("{}: {expected_shared_text}", source.prefix);
        assert_eq!(
            error["message"], expected_message,
            "{case_label} / {}: {error}",
            source.label
        );
        let msg = error["message"].as_str().expect("message");
        assert!(
            !msg.contains(MARKER) && !msg.contains(ACCOUNT),
            "{case_label} / {}: message leaked metadata: {msg}",
            source.label
        );
        assert!(
            !home
                .path()
                .join("audit")
                .join(format!("{PROFILE}.jsonl"))
                .exists(),
            "{case_label} / {}: audit file must not be created",
            source.label
        );
        assert!(
            primary_rpc
                .received_requests()
                .await
                .expect("primary requests")
                .is_empty(),
            "{case_label} / {}: primary RPC received requests",
            source.label
        );
        assert!(
            secondary_rpc
                .received_requests()
                .await
                .expect("secondary requests")
                .is_empty(),
            "{case_label} / {}: secondary RPC received requests",
            source.label
        );
    }
}

fn valid_sec1_key_b64() -> String {
    let mut key = [0x55; 65];
    key[0] = 0x04;
    URL_SAFE_NO_PAD.encode(key)
}

#[tokio::test]
#[serial]
async fn all_passkey_sources_reject_bad_sec1_marker() {
    let mut bad_key = [0x55; 65];
    bad_key[0] = 0x02;
    assert_all_cli_passkey_sources_refuse(
        "bad_sec1_marker",
        &URL_SAFE_NO_PAD.encode(bad_key),
        &URL_SAFE_NO_PAD.encode([0x66; 16]),
        "public_key_sec1_b64 is not an uncompressed SEC1 point (first byte must be 0x04)",
    )
    .await;
}

#[tokio::test]
#[serial]
async fn all_passkey_sources_reject_empty_credential_id() {
    assert_all_cli_passkey_sources_refuse(
        "empty_credential_id",
        &valid_sec1_key_b64(),
        "",
        "credential_id_b64url is empty (corrupted credential store entry; delete and re-register)",
    )
    .await;
}

#[tokio::test]
#[serial]
async fn all_passkey_sources_enforce_key_and_id_bounds() {
    let valid_key = valid_sec1_key_b64();
    let valid_id = URL_SAFE_NO_PAD.encode([0x66; 16]);
    let padded_key = format!("{}=", URL_SAFE_NO_PAD.encode([0x04; 65]));
    let mut key_64 = [0x55; 64];
    key_64[0] = 0x04;
    let mut key_66 = [0x55; 66];
    key_66[0] = 0x04;

    for (label, key_b64, id_b64url, expected) in [
        (
            "missing_key",
            String::new(),
            valid_id.clone(),
            "credential is missing public_key_sec1_b64 (delete and re-register)",
        ),
        (
            "padded_key",
            padded_key,
            valid_id.clone(),
            "public_key_sec1_b64 is not valid base64url",
        ),
        (
            "nonalphabet_key",
            format!("{MARKER}***"),
            valid_id.clone(),
            "public_key_sec1_b64 is not valid base64url",
        ),
        (
            "key_64_bytes",
            URL_SAFE_NO_PAD.encode(key_64),
            valid_id.clone(),
            "public_key_sec1_b64 decodes to 64 bytes, expected 65",
        ),
        (
            "key_66_bytes",
            URL_SAFE_NO_PAD.encode(key_66),
            valid_id.clone(),
            "public_key_sec1_b64 decodes to 66 bytes, expected 65",
        ),
        (
            "malformed_id",
            valid_key.clone(),
            format!("{MARKER}***"),
            "credential_id_b64url is not valid base64url",
        ),
        (
            "padded_id",
            valid_key.clone(),
            format!("{}=", URL_SAFE_NO_PAD.encode([0x66; 16])),
            "credential_id_b64url is not valid base64url",
        ),
        (
            "id_192_bytes",
            valid_key,
            URL_SAFE_NO_PAD.encode(vec![0x66; 192]),
            "resolved pubkey_data is 257 bytes, max is 256 (OZ MAX_EXTERNAL_KEY_SIZE)",
        ),
    ] {
        assert_all_cli_passkey_sources_refuse(label, &key_b64, &id_b64url, expected).await;
    }
}

#[tokio::test]
#[serial]
async fn all_passkey_sources_use_shared_fault_text() {
    let valid_key = valid_sec1_key_b64();
    let valid_id = URL_SAFE_NO_PAD.encode([0x66; 16]);
    let mut bad_marker = [0x55; 65];
    bad_marker[0] = 0x02;
    let mut short_key = [0x55; 64];
    short_key[0] = 0x04;

    for (label, key_b64, id_b64url, expected) in [
        (
            "missing_key",
            String::new(),
            valid_id.clone(),
            "credential is missing public_key_sec1_b64 (delete and re-register)",
        ),
        (
            "key_base64url",
            "not*base64url".to_owned(),
            valid_id.clone(),
            "public_key_sec1_b64 is not valid base64url",
        ),
        (
            "key_length",
            URL_SAFE_NO_PAD.encode(short_key),
            valid_id.clone(),
            "public_key_sec1_b64 decodes to 64 bytes, expected 65",
        ),
        (
            "key_marker",
            URL_SAFE_NO_PAD.encode(bad_marker),
            valid_id,
            "public_key_sec1_b64 is not an uncompressed SEC1 point (first byte must be 0x04)",
        ),
        (
            "id_base64url",
            valid_key.clone(),
            "not*base64url".to_owned(),
            "credential_id_b64url is not valid base64url",
        ),
        (
            "empty_id",
            valid_key.clone(),
            String::new(),
            "credential_id_b64url is empty (corrupted credential store entry; delete and re-register)",
        ),
        (
            "combined_length",
            valid_key,
            URL_SAFE_NO_PAD.encode(vec![0x66; 192]),
            "resolved pubkey_data is 257 bytes, max is 256 (OZ MAX_EXTERNAL_KEY_SIZE)",
        ),
    ] {
        assert_all_cli_passkey_sources_refuse(label, &key_b64, &id_b64url, expected).await;
    }
}

#[tokio::test]
#[serial]
async fn passkey_fault_precedence_is_shared() {
    let mut key_64_bad_marker = [0x55; 64];
    key_64_bad_marker[0] = 0x02;
    let mut key_65_bad_marker = [0x55; 65];
    key_65_bad_marker[0] = 0x02;

    for (label, key_b64, id_b64url, expected) in [
        (
            "missing_key_before_bad_id",
            String::new(),
            "not*base64url".to_owned(),
            "credential is missing public_key_sec1_b64 (delete and re-register)",
        ),
        (
            "key_length_before_marker_and_empty_id",
            URL_SAFE_NO_PAD.encode(key_64_bad_marker),
            String::new(),
            "public_key_sec1_b64 decodes to 64 bytes, expected 65",
        ),
        (
            "marker_before_bad_id",
            URL_SAFE_NO_PAD.encode(key_65_bad_marker),
            "not*base64url".to_owned(),
            "public_key_sec1_b64 is not an uncompressed SEC1 point (first byte must be 0x04)",
        ),
    ] {
        assert_all_cli_passkey_sources_refuse(label, &key_b64, &id_b64url, expected).await;
    }
}

#[tokio::test]
#[serial]
async fn malformed_passkey_sources_refuse_before_effects() {
    let mut bad_marker = [0x55; 65];
    bad_marker[0] = 0x02;
    assert_all_cli_passkey_sources_refuse(
        "refuse_before_effects",
        &URL_SAFE_NO_PAD.encode(bad_marker),
        &URL_SAFE_NO_PAD.encode([0x66; 16]),
        "public_key_sec1_b64 is not an uncompressed SEC1 point (first byte must be 0x04)",
    )
    .await;
}

#[tokio::test]
#[serial]
async fn malformed_context_refuses_before_effects() {
    const CLI_GRAMMAR: &str = "accepted --context forms: 'default' (or omit the flag), \
         'call-contract:<C-strkey>', 'create-contract:<64-hex-wasm-hash>'";
    let primary_rpc = MockServer::start().await;
    let secondary_rpc = MockServer::start().await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile_with_endpoints(home.path(), &primary_rpc.uri(), &secondary_rpc.uri());
    let delegate = account_id_for_seed([9; 32]);

    for (spec, expected_reason) in [
        (
            "CREDMARKER7".to_owned(),
            format!("unknown context; {CLI_GRAMMAR}"),
        ),
        (
            format!("call-contract:{delegate}"),
            format!("call-contract target is not a valid C-strkey; {CLI_GRAMMAR}"),
        ),
        (
            format!("create-contract:{}", "ab".repeat(31)),
            format!(
                "create-contract wasm hash must be 64 hex chars (32 bytes), got 62; {CLI_GRAMMAR}"
            ),
        ),
        (
            format!("create-contract:{}", "zz".repeat(32)),
            format!("create-contract wasm hash is not valid hex; {CLI_GRAMMAR}"),
        ),
    ] {
        let output = run_with_key(
            home.path(),
            &[
                "smart-account",
                "rules",
                "create",
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--name",
                "rule",
                "--signer-delegated",
                &delegate,
                "--signer-secret-env",
                UNUSED_RULE_SIGNER,
                "--context",
                &spec,
            ],
            "pretty",
            [0x43; 32],
            Some(UNUSED_RULE_SIGNER),
        );
        assert!(!output.status.success(), "{spec}");
        let error = error_of(&output);
        assert_eq!(
            error["code"], "validation.config_invalid",
            "{spec}: {error}"
        );
        assert_eq!(
            error["message"],
            format!("configuration invalid for '--context': {expected_reason}"),
            "{spec}: {error}"
        );
        assert!(
            !home
                .path()
                .join("audit")
                .join(format!("{PROFILE}.jsonl"))
                .exists(),
            "{spec}"
        );
        assert!(
            primary_rpc
                .received_requests()
                .await
                .expect("primary")
                .is_empty(),
            "{spec}"
        );
        assert!(
            secondary_rpc
                .received_requests()
                .await
                .expect("secondary")
                .is_empty(),
            "{spec}"
        );
    }
}

#[tokio::test]
#[serial]
async fn passkey_sources_keep_admission_first() {
    let mut bad_marker = [0x55; 65];
    bad_marker[0] = 0x02;
    let bad_key = URL_SAFE_NO_PAD.encode(bad_marker);
    let valid_id = URL_SAFE_NO_PAD.encode([0x66; 16]);

    // 1. Mainnet profile refuses before passkey validation on every CLI source.
    {
        let primary_rpc =
            stellar_agent_test_support::ConnectionCounter::start().expect("primary counter");
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        let audit_log_path = home.path().join("audit").join(format!("{PROFILE}.jsonl"));
        let profile =
            Profile::builder_mainnet_named(PROFILE, primary_rpc.https_uri(), "s", "a", "n", "a")
                .audit_log_path(&audit_log_path)
                .with_noop_engine()
                .build();
        save_new_to_dir(PROFILE, &profile, &home.path().join("profiles")).expect("mainnet profile");
        save_raw_passkey_metadata(home.path(), MARKER, &bad_key, &valid_id);

        for source in cli_passkey_sources(MARKER) {
            let refs: Vec<&str> = source.args.iter().map(String::as_str).collect();
            let output = run_with_key(
                home.path(),
                &refs,
                "pretty",
                [0x43; 32],
                Some(UNUSED_RULE_SIGNER),
            );
            assert!(!output.status.success(), "mainnet / {}", source.label);
            let error = error_of(&output);
            assert_eq!(
                error["code"], "network.mainnet_write_forbidden",
                "mainnet / {}: {error}",
                source.label
            );
            assert!(!audit_log_path.exists(), "mainnet / {}", source.label);
            assert_eq!(
                primary_rpc.accepted().expect("primary count"),
                0,
                "mainnet / {}",
                source.label
            );
        }
    }

    // 2. Halted testnet profile refuses before passkey validation on every CLI source.
    {
        let primary_rpc = MockServer::start().await;
        let secondary_rpc = MockServer::start().await;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        save_profile_with_endpoints(home.path(), &primary_rpc.uri(), &secondary_rpc.uri());
        seed_testnet_webauthn_verifier(home.path());
        save_raw_passkey_metadata(home.path(), MARKER, &bad_key, &valid_id);
        stellar_agent_core::profile::halt::write_halt(
            home.path(),
            PROFILE,
            &stellar_agent_core::profile::halt::HaltMarker::now(None).expect("halt marker"),
        )
        .expect("write halt");

        for source in cli_passkey_sources(MARKER) {
            let refs: Vec<&str> = source.args.iter().map(String::as_str).collect();
            let output = run_with_key(
                home.path(),
                &refs,
                "pretty",
                [0x43; 32],
                Some(UNUSED_RULE_SIGNER),
            );
            assert!(!output.status.success(), "halted / {}", source.label);
            let error = error_of(&output);
            assert_eq!(
                error["code"], "profile.halted",
                "halted / {}: {error}",
                source.label
            );
            assert!(
                !home
                    .path()
                    .join("audit")
                    .join(format!("{PROFILE}.jsonl"))
                    .exists(),
                "halted / {}",
                source.label
            );
            assert!(
                primary_rpc
                    .received_requests()
                    .await
                    .expect("primary")
                    .is_empty(),
                "halted / {}",
                source.label
            );
            assert!(
                secondary_rpc
                    .received_requests()
                    .await
                    .expect("secondary")
                    .is_empty(),
                "halted / {}",
                source.label
            );
        }
    }
}

#[tokio::test]
#[serial]
async fn ed25519_source_failure_precedence() {
    const BAD_VERIFIER_MSG: &str = "smart-account operation failed (sa.auth_entry_construction_failed): \
         --signer-ed25519 verifier must be a valid Stellar C-strkey; supply \
         --verifier or configure the verifier entry in networks.toml";
    const NO_REGISTRY_MSG: &str = "network: no Ed25519 verifier registered; \
         run: smart-account deploy-ed25519-verifier (or pass --verifier)";

    let primary_rpc = MockServer::start().await;
    let secondary_rpc = MockServer::start().await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
    save_profile_with_endpoints(home.path(), &primary_rpc.uri(), &secondary_rpc.uri());
    let valid_key = "ab".repeat(32);
    let key_31 = "ab".repeat(31);
    let bad_hex = "zz".repeat(32);

    let verb_args = |verb: &str, keys: &[&str], verifier: Option<&str>| -> Vec<String> {
        let mut args: Vec<String> = match verb {
            "rules create" => [
                "smart-account",
                "rules",
                "create",
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--name",
                "rule",
                "--accept-no-delegated-fallback",
                "--signer-secret-env",
                UNUSED_RULE_SIGNER,
            ]
            .map(str::to_owned)
            .to_vec(),
            "set-signer-weight" => [
                "smart-account",
                "signers",
                "set-signer-weight",
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--rule-id",
                "1",
                "--new-weight",
                "2",
                "--signer-secret-env",
                UNUSED_RULE_SIGNER,
            ]
            .map(str::to_owned)
            .to_vec(),
            "batch-add" => [
                "smart-account",
                "signers",
                "batch-add",
                "--profile",
                PROFILE,
                "--account",
                ACCOUNT,
                "--rule-id",
                "1",
                "--signer-secret-env",
                UNUSED_RULE_SIGNER,
            ]
            .map(str::to_owned)
            .to_vec(),
            other => panic!("unknown verb: {other}"),
        };
        for key in keys {
            args.push("--signer-ed25519".to_owned());
            args.push((*key).to_owned());
        }
        if let Some(v) = verifier {
            args.push("--verifier".to_owned());
            args.push(v.to_owned());
        }
        args
    };

    // Single-entry precedence across all three verbs.
    for verb in ["rules create", "set-signer-weight", "batch-add"] {
        for (case, keys, verifier, expected_code, expected_msg) in [
            (
                "malformed_hex_with_absent_registry",
                vec![bad_hex.as_str()],
                None,
                "validation.address_invalid",
                "--signer-ed25519 is not valid hex",
            ),
            (
                "key_31_with_malformed_explicit_verifier",
                vec![key_31.as_str()],
                Some("not-a-c-strkey"),
                "validation.address_invalid",
                "--signer-ed25519 must decode to exactly 32 bytes (a raw Ed25519 public key), got 31 bytes",
            ),
            (
                "valid_key_with_absent_registry",
                vec![valid_key.as_str()],
                None,
                "validation.address_invalid",
                NO_REGISTRY_MSG,
            ),
            (
                "valid_key_with_malformed_explicit_verifier",
                vec![valid_key.as_str()],
                Some("not-a-c-strkey"),
                "sa.auth_entry_construction_failed",
                BAD_VERIFIER_MSG,
            ),
        ] {
            let args = verb_args(verb, &keys, verifier);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let output = run_with_key(
                home.path(),
                &refs,
                "pretty",
                [0x43; 32],
                Some(UNUSED_RULE_SIGNER),
            );
            assert!(!output.status.success(), "{verb} / {case}");
            let error = error_of(&output);
            assert_eq!(error["code"], expected_code, "{verb} / {case}: {error}");
            assert_eq!(error["message"], expected_msg, "{verb} / {case}: {error}");
        }
    }

    // Multi-entry per-entry precedence: valid entry 0 + bad verifier wins before malformed entry 1.
    for verb in ["rules create", "batch-add"] {
        for (case, verifier, expected_code, expected_msg) in [
            (
                "entry0_valid_absent_registry_before_entry1_bad_hex",
                None,
                "validation.address_invalid",
                NO_REGISTRY_MSG,
            ),
            (
                "entry0_valid_bad_verifier_before_entry1_bad_hex",
                Some("not-a-c-strkey"),
                "sa.auth_entry_construction_failed",
                BAD_VERIFIER_MSG,
            ),
        ] {
            let args = verb_args(verb, &[valid_key.as_str(), bad_hex.as_str()], verifier);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let output = run_with_key(
                home.path(),
                &refs,
                "pretty",
                [0x43; 32],
                Some(UNUSED_RULE_SIGNER),
            );
            assert!(!output.status.success(), "{verb} / {case}");
            let error = error_of(&output);
            assert_eq!(error["code"], expected_code, "{verb} / {case}: {error}");
            assert_eq!(error["message"], expected_msg, "{verb} / {case}: {error}");
        }
    }

    assert!(
        !home
            .path()
            .join("audit")
            .join(format!("{PROFILE}.jsonl"))
            .exists()
    );
    assert!(
        primary_rpc
            .received_requests()
            .await
            .expect("primary")
            .is_empty()
    );
    assert!(
        secondary_rpc
            .received_requests()
            .await
            .expect("secondary")
            .is_empty()
    );
}
