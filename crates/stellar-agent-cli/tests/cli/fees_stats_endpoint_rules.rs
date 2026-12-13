//! CLI integration tests for `stellar-agent fees stats` endpoint rules.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test; panics and unwraps are acceptable"
)]

use std::path::Path;

use serde_json::{Value, json};
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::schema::{
    KeyringEntryRef, PrimaryProviderRecord, Profile, ProviderRole, RpcCredentialPlacement,
};
use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker_in_text};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const HEADLESS_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const HEADER: &str = "X-API-Key";

#[derive(Clone)]
struct FeeStatsRpc {
    latest_ledger: u64,
}

impl Respond for FeeStatsRpc {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["method"].as_str(), Some("getFeeStats"));
        let classic = json!({
            "max": "900", "min": "100", "mode": "105", "p10": "110", "p20": "120",
            "p30": "130", "p40": "140", "p50": "150", "p60": "160", "p70": "170",
            "p80": "180", "p90": "190", "p95": "205", "p99": "400",
            "transactionCount": "10", "ledgerCount": 5
        });
        let soroban = json!({
            "max": "9000", "min": "1000", "mode": "1050", "p10": "1100", "p20": "1200",
            "p30": "1300", "p40": "1400", "p50": "1500", "p60": "1600", "p70": "1700",
            "p80": "1800", "p90": "1900", "p95": "2050", "p99": "4000",
            "transactionCount": "20", "ledgerCount": 6
        });
        ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": body["id"],
            "result": {
                "sorobanInclusionFee": soroban,
                "inclusionFee": classic,
                "latestLedger": self.latest_ledger
            }
        }))
    }
}

pub(super) async fn start_fee_stats_rpc(latest_ledger: u64) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(FeeStatsRpc { latest_ledger })
        .mount(&server)
        .await;
    server
}

struct Run {
    code: i32,
    json: Value,
    stdout: String,
    stderr: String,
}

fn run_cli(home: &Path, args: &[&str]) -> Run {
    let output = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home,
    )
    .expect("isolated CLI child")
    .args(args)
    .env("STELLAR_AGENT_HOME", home)
    .env_remove("STELLAR_AGENT_PROFILE")
    .env_remove("STELLAR_AGENT_RPC_URL")
    .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
    .env("STELLAR_AGENT_HEADLESS_KEYRING_KEY", HEADLESS_KEY)
    .output()
    .expect("stellar-agent binary must run");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let last = stdout
        .lines()
        .rfind(|line| !line.trim().is_empty())
        .unwrap_or_else(|| panic!("expected an envelope on stdout; stderr={stderr}"));
    let json = serde_json::from_str(last).unwrap_or_else(|e| panic!("{e}: {last}"));
    Run {
        code: output.status.code().unwrap(),
        json,
        stdout,
        stderr,
    }
}

/// With a testnet profile, `--rpc-url` on any host replaces the profile
/// endpoint under the shared endpoint rules, and the profile's primary
/// credential is not read or sent to the override.
#[tokio::test]
async fn fees_stats_testnet_profile_accepts_any_override_host() {
    let profile_server = start_fee_stats_rpc(1111).await;
    let override_server = start_fee_stats_rpc(2222).await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let name = "fees-testnet-override";
    let record = PrimaryProviderRecord::new("Primary RPC", "127.0.0.1").with_credential(
        KeyringEntryRef::default_rpc_credential(name, ProviderRole::Primary),
        RpcCredentialPlacement::Header {
            name: HEADER.to_owned(),
        },
    );
    let profile = Profile::builder_testnet_named(
        name,
        "stellar-agent-signer",
        "default",
        "stellar-agent-nonce",
        "default",
    )
    .rpc_url(profile_server.uri())
    .primary_provider(record)
    .audit_log_path(home.path().join(format!("audit/{name}.jsonl")))
    .with_noop_engine()
    .build();
    loader::save_to_dir(name, &profile, &home.path().join("profiles")).unwrap();

    let override_url = override_server.uri();
    let run = run_cli(
        home.path(),
        &[
            "fees",
            "stats",
            "--profile",
            name,
            "--rpc-url",
            &override_url,
        ],
    );

    assert_eq!(run.code, 0, "override must succeed: {}", run.json);
    assert_eq!(run.json["data"]["latest_ledger"], json!(2222));
    assert_eq!(run.json["data"]["inclusion_fee"]["p95"], json!("205"));
    assert_eq!(
        run.json["data"]["soroban_inclusion_fee"]["p95"],
        json!("2050")
    );
    assert_eq!(run.json["data"]["inclusion_fee"]["transaction_count"], 10);
    assert_eq!(
        run.json["data"]["soroban_inclusion_fee"]["transaction_count"],
        20
    );
    assert!(
        profile_server.received_requests().await.unwrap().is_empty(),
        "profile server must receive no requests when overridden"
    );
    let requests = override_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].headers.get(HEADER).is_none(),
        "override endpoint must not receive the profile credential"
    );
}

/// Without `--profile`, an `http://` URL refuses with
/// `validation.config_invalid` naming the HTTPS rule. A credentialed URL
/// refuses at argument parsing with `validation.usage_error` naming the flag.
/// Neither echoes the URL or a host list.
#[test]
fn fees_stats_without_profile_refuses_http_naming_the_rule_and_credentials_naming_the_flag() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();

    let http_url = format!("http://custom-rpc.example/{CREDENTIAL_MARKER}");
    let http_run = run_cli(home.path(), &["fees", "stats", "--rpc-url", &http_url]);
    assert_eq!(http_run.code, 1, "{}", http_run.json);
    assert_eq!(http_run.json["error"]["code"], "validation.config_invalid");
    let http_msg = http_run.json["error"]["message"].as_str().unwrap();
    assert!(
        http_msg.contains("https"),
        "must name HTTPS rule: {http_msg}"
    );
    assert!(
        !http_msg.contains("allow-list"),
        "must not name allow-list: {http_msg}"
    );
    assert!(
        !http_msg.contains("custom-rpc.example"),
        "must not echo host: {http_msg}"
    );
    assert_no_marker_in_text(&http_run.stdout, CREDENTIAL_MARKER);
    assert_no_marker_in_text(&http_run.stderr, CREDENTIAL_MARKER);

    let cred_url = format!("https://user:{CREDENTIAL_MARKER}@custom-rpc.example");
    let cred_run = run_cli(home.path(), &["fees", "stats", "--rpc-url", &cred_url]);
    assert_eq!(cred_run.code, 1, "{}", cred_run.json);
    assert_eq!(cred_run.json["error"]["code"], "validation.usage_error");
    let cred_msg = cred_run.json["error"]["message"].as_str().unwrap();
    assert!(
        cred_msg.starts_with("the argument value is not valid: --rpc-url"),
        "must name the refused flag: {cred_msg}"
    );
    assert!(
        !cred_msg.contains("allow-list"),
        "must not name allow-list: {cred_msg}"
    );
    assert!(
        !cred_msg.contains("custom-rpc.example"),
        "must not echo host: {cred_msg}"
    );
    assert_no_marker_in_text(&cred_run.stdout, CREDENTIAL_MARKER);
    assert_no_marker_in_text(&cred_run.stderr, CREDENTIAL_MARKER);
}

fn run_cli_broken_stdout_pipe(home: &Path, args: &[&str]) -> std::process::Output {
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    stellar_agent_test_support::cli_child::cli_command(env!("CARGO_BIN_EXE_stellar-agent"), home)
        .expect("isolated CLI child")
        .args(args)
        .env("STELLAR_AGENT_HOME", home)
        .env_remove("STELLAR_AGENT_PROFILE")
        .env_remove("STELLAR_AGENT_RPC_URL")
        .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
        .env("STELLAR_AGENT_HEADLESS_KEYRING_KEY", HEADLESS_KEY)
        .stdout(std::process::Stdio::from(writer))
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("stellar-agent binary must run")
}

#[tokio::test]
async fn fees_stats_table_broken_pipe_exits_one() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();

    // Error-table path: fast pre-fetch refusal with closed stdout pipe before spawn.
    let error_output = run_cli_broken_stdout_pipe(
        home.path(),
        &[
            "fees",
            "stats",
            "--rpc-url",
            "http://custom-rpc.example/fees",
            "--output",
            "table",
        ],
    );
    let error_stderr = String::from_utf8_lossy(&error_output.stderr);
    assert_eq!(
        error_output.status.code(),
        Some(1),
        "error table on closed pipe must exit 1, not panic: stderr={error_stderr}"
    );
    assert!(
        !error_stderr.contains("panicked")
            && !error_stderr.contains("panic_message")
            && !error_stderr.contains("\"message\":\"panic\""),
        "error table on closed pipe must not panic: stderr={error_stderr}"
    );
    assert!(
        error_stderr
            .lines()
            .any(|line| line.starts_with("stellar-agent: writing the command output failed: ")),
        "error table stderr must name output failure: {error_stderr}"
    );

    // Success-table path: explicit profile backed by mock RPC endpoint.
    let server = start_fee_stats_rpc(4242).await;
    let name = "fees-table-broken-pipe";
    let profile = Profile::builder_testnet_named(
        name,
        "stellar-agent-signer",
        "default",
        "stellar-agent-nonce",
        "default",
    )
    .rpc_url(server.uri())
    .audit_log_path(home.path().join(format!("audit/{name}.jsonl")))
    .with_noop_engine()
    .build();
    loader::save_to_dir(name, &profile, &home.path().join("profiles")).unwrap();

    let ok_output = run_cli_broken_stdout_pipe(
        home.path(),
        &["fees", "stats", "--profile", name, "--output", "table"],
    );
    let ok_stderr = String::from_utf8_lossy(&ok_output.stderr);
    assert_eq!(
        ok_output.status.code(),
        Some(1),
        "success table on closed pipe must exit 1, not panic: stderr={ok_stderr}"
    );
    assert!(
        !ok_stderr.contains("panicked")
            && !ok_stderr.contains("panic_message")
            && !ok_stderr.contains("\"message\":\"panic\""),
        "success table on closed pipe must not panic: stderr={ok_stderr}"
    );
    assert!(
        ok_stderr
            .lines()
            .any(|line| line.starts_with("stellar-agent: writing the command output failed: ")),
        "success table stderr must name output failure: {ok_stderr}"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "success path must reach the mock RPC before writing the table"
    );
}
