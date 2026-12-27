//! A command whose output cannot be written to stdout exits `1` and names the
//! output failure on stderr, so a script never reads exit `0` without the
//! output.
//!
//! The failing stdout is a pipe whose read end is closed before the binary
//! starts, so every write fails with a broken pipe. The standard library
//! treats a closed or read-only stdout descriptor (`EBADF`) as a successful
//! write, so that descriptor cannot exercise the failure path.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; assertions panic on violation"
)]

use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use wiremock::matchers::{method, query_param};
use wiremock::{Mock, ResponseTemplate};

use super::balances_validation::{ACCOUNT, endpoint, readerless_pipe};
use super::profile_halt;
use super::profile_show_load_failure_codes::write_profile;
use super::tx_receipt_clear_integration::command;

/// Asserts that `command` with a closed stdout exits `1`, names the output
/// failure on stderr and does not panic. Returns stderr.
pub(super) fn assert_output_failure(command: &mut Command) -> String {
    let closed = command
        .stdout(Stdio::from(readerless_pipe()))
        .output()
        .expect("binary runs");
    let args: Vec<_> = command.get_args().collect();
    let stderr = String::from_utf8_lossy(&closed.stderr).into_owned();
    assert_eq!(closed.status.code(), Some(1), "{args:?} stderr={stderr}");
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("stellar-agent: writing the command output failed: ")),
        "{args:?} stderr must name the output failure: {stderr}"
    );
    assert!(!stderr.contains("panicked"), "{args:?} no panic: {stderr}");
    stderr
}

/// Asserts that the command refuses with `code`, and that its table line is
/// `Error: {code} — {message}` with the message of its JSON envelope.
///
/// `command` builds the command for an `--output` format.
pub(super) fn assert_table_refusal(command: impl Fn(&str) -> Command, code: &str) {
    let json = command("json").output().expect("binary runs");
    assert_eq!(json.status.code(), Some(1), "JSON refusal exits 1");
    let envelope: Value =
        serde_json::from_slice(&json.stdout).expect("stdout holds one JSON envelope");
    assert_eq!(envelope["ok"], false, "{envelope}");
    assert_eq!(envelope["error"]["code"], code, "{envelope}");
    let message = envelope["error"]["message"]
        .as_str()
        .expect("error message");

    let table = command("table").output().expect("binary runs");
    assert_eq!(table.status.code(), Some(1), "table refusal exits 1");
    assert_eq!(
        String::from_utf8_lossy(&table.stdout),
        format!("Error: {code} — {message}\n"),
        "one table error line with the JSON code and message"
    );
}

#[test]
fn an_envelope_that_cannot_be_written_exits_one_and_names_the_failure() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    assert_output_failure(&mut command(home.path(), &["profile", "list"]));
}

/// An `mpp` result that cannot be written exits `1`.
#[test]
fn an_mpp_result_that_cannot_be_written_exits_one() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    assert_output_failure(&mut command(
        home.path(),
        &[
            "mpp",
            "authorization",
            "status",
            "--profile",
            "absent",
            "--authorization-id",
            "unknown",
        ],
    ));
}

/// A draft edit whose envelope cannot be written exits `1` after the replace,
/// and the policy file holds the complete change.
#[test]
#[serial_test::serial]
fn draft_output_failure_exits_1() {
    let guard_home =
        stellar_agent_test_support::sandbox::StateSandbox::new().expect("temporary home");
    assert!(
        guard_home
            .path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
    use stellar_agent_core::profile::loader::save_new_to_dir;
    use stellar_agent_core::profile::schema::Profile;

    const NAME: &str = "output-draft";
    const RECIPIENT: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    assert!(
        home.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _child_home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let profile = Profile::builder_testnet_named(NAME, "s", "a", "n", "a")
        .audit_log_path(home.path().join("audit").join(format!("{NAME}.jsonl")))
        .build();
    save_new_to_dir(NAME, &profile, &home.path().join("profiles")).expect("profile saved");
    let policies = home.path().join("policies");
    std::fs::create_dir_all(&policies).expect("policy directory");
    let path = policies.join(format!("{NAME}.toml"));
    let draft = format!(
        "version = 2\nscope = \"profile:{NAME}\"\nsequence = 1\n\n[[rules]]\nmatch = {{ tool = \
         \"stellar_pay\", chain = \"*\" }}\ncriteria = [{{ kind = \"counterparty_allowlist\", \
         kinds = [\"G_ACCOUNT\"], allowlist = [] }}]\ndecision = \"allow\"\n"
    );
    std::fs::write(&path, &draft).expect("draft written");

    let stderr = assert_output_failure(&mut command(
        home.path(),
        &[
            "profile",
            "policy",
            "add-counterparty",
            "--profile",
            NAME,
            "--recipient",
            RECIPIENT,
        ],
    ));
    assert!(
        stderr.contains(&format!(
            "Next: stellar-agent profile sign-policy --profile {NAME} --secret-env OWNER_SEED"
        )),
        "{stderr}"
    );
    let written = std::fs::read_to_string(&path).expect("policy readable");
    assert_eq!(
        written,
        draft.replace("allowlist = []", &format!("allowlist = [\"{RECIPIENT}\"]"))
    );
}

#[test]
fn a_delivered_envelope_exits_zero() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    let output = command(home.path(), &["profile", "list"])
        .output()
        .expect("binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout={stdout} stderr={stderr}"
    );
    let mut documents = serde_json::Deserializer::from_str(&stdout).into_iter::<Value>();
    let envelope = documents
        .next()
        .expect("stdout holds an envelope")
        .unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {stdout}"));
    assert!(
        documents.next().is_none(),
        "stdout holds exactly one envelope: {stdout}"
    );
    assert_eq!(envelope["ok"], true, "{envelope}");
    assert!(stderr.is_empty(), "{stderr}");
}

/// Checks the refusal of `args` against `home` in both formats, and that
/// neither format hides a closed stdout.
fn assert_refusal(home: &Path, args: &[&str], code: &str) {
    let command = |format: &str| command(home, &[args, &["--output", format]].concat());
    assert_table_refusal(command, code);
    for format in ["json", "table"] {
        assert_output_failure(&mut command(format));
    }
}

#[test]
fn refusals_print_the_table_error_line_and_exit_one_without_stdout() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    write_profile(home.path(), "saved");
    for (args, code) in [
        (
            [
                "accounts",
                "create",
                ACCOUNT,
                "--fund-with-friendbot",
                "--profile",
                "missing",
            ]
            .as_slice(),
            "profile.load_failed",
        ),
        (
            &["friendbot", "--account", ACCOUNT, "--network", "mainnet"],
            "network.friendbot_mainnet_forbidden",
        ),
        (
            &["profile", "halt", "missing"],
            "validation.profile_not_found",
        ),
        (
            &["profile", "resume", "missing"],
            "validation.profile_not_found",
        ),
        (
            &[
                "approve",
                "revoke",
                "--id",
                "unknown",
                "--profile",
                "missing",
            ],
            "validation.profile_not_found",
        ),
        (
            &["approve", "revoke", "--id", "unknown", "--profile", "saved"],
            "approval.not_found",
        ),
    ] {
        assert_refusal(home.path(), args, code);
    }
}

#[test]
fn an_approval_list_that_cannot_be_written_exits_one() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    write_profile(home.path(), "saved");
    let list = ["approve", "list", "--profile", "saved", "--output", "table"];
    assert_output_failure(&mut command(home.path(), &list));
}

/// A halt, a revocation and a resume whose result cannot be written exit `1`
/// and stay in effect. A second resume then exits `0`.
#[test]
#[serial_test::serial]
fn a_change_stands_when_its_result_cannot_be_written() {
    use stellar_agent_core::approval::{
        DEFAULT_TTL_MS, fixtures::payment_pending, process_uid_for_attestation,
    };
    use stellar_agent_core::profile::{loader::save_new_to_dir, schema::Profile};
    use stellar_agent_core::protocol_consts::DEFAULT_CLASSIC_FEE_STROOPS;
    use stellar_agent_network::policy_state::{
        ApprovalState, ApprovalStatus, PersistedWindowStore,
    };

    // The payment of the approval to revoke. No check reads these values, and
    // the payment is never sent.
    const AMOUNT_STROOPS: i64 = 1_000_000;
    const SEQUENCE: i64 = 1;

    let f = profile_halt::Fixture::new();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(f.home.path());
    let command = |args: &[&str]| {
        profile_halt::command_in(f.home.path(), &[args, &["--output", "table"]].concat())
    };

    assert_output_failure(&mut command(&["profile", "halt", profile_halt::PROFILE]));
    assert!(f.marker().is_file(), "the halt stands");

    // Only a profile with mainnet protections keeps durable approvals.
    let name = "output-revoke";
    let profile = Profile::builder_mainnet_named(
        name,
        "https://rpc.example.invalid",
        name,
        "signer",
        name,
        "nonce",
    )
    .audit_log_path(f.home.path().join("audit").join(format!("{name}.jsonl")))
    .build();
    save_new_to_dir(name, &profile, &f.home.path().join("profiles")).expect("profile saved");
    let key = profile_halt::command_in(f.home.path(), &["profile", "rotate-audit-key", name])
        .output()
        .expect("binary runs");
    assert_eq!(key.status.code(), Some(0), "{key:?}");
    let entry = payment_pending(
        ACCOUNT,
        ACCOUNT,
        "XLM",
        AMOUNT_STROOPS,
        None,
        DEFAULT_CLASSIC_FEE_STROOPS,
        SEQUENCE,
        process_uid_for_attestation().expect("process uid"),
        DEFAULT_TTL_MS,
    );
    crate::approval_fixture::open_record(name, &profile, &entry);
    let id = format!("--id={}", entry.approval_nonce);
    assert_output_failure(&mut command(&["approve", "revoke", &id, "--profile", name]));
    let window = PersistedWindowStore::for_profile(name);
    let view = ApprovalStatus::new(&window, &profile)
        .find_by_nonce(&entry.approval_nonce)
        .expect("window")
        .expect("record");
    assert_eq!(view.record.state, ApprovalState::Revoked);

    let resume = ["profile", "resume", profile_halt::PROFILE];
    assert_output_failure(&mut command(&resume));
    assert!(!f.marker().exists(), "the resume stands");
    let again = command(&resume).output().expect("binary runs");
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert!(!f.marker().exists());
}

/// `friendbot` shows a control character of the URL as its escape, and a
/// result that cannot be written exits `1` after the account is funded.
#[tokio::test]
async fn friendbot_escapes_the_url_and_reports_an_unwritten_result() {
    let server = endpoint().await;
    let tx_hash = "ab".repeat(32);
    Mock::given(method("GET"))
        .and(query_param("addr", ACCOUNT))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "hash": tx_hash })))
        .expect(2)
        .mount(&server)
        .await;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    let url = format!("{}/\u{1b}[2J", server.uri());
    let fund = || {
        command(
            home.path(),
            &[
                "friendbot",
                "--account",
                ACCOUNT,
                "--friendbot-url",
                &url,
                "--friendbot-url-unchecked",
                "--rpc-url",
                &server.uri(),
                "--output",
                "table",
            ],
        )
    };
    let funded = fund().output().expect("binary runs");
    assert_eq!(funded.status.code(), Some(0), "{funded:?}");
    assert_eq!(
        String::from_utf8_lossy(&funded.stdout),
        format!(
            "Funded {ACCOUNT} via {}/\\u{{1b}}[2J; tx_hash abababab...abababab\n",
            server.uri()
        )
    );
    assert_output_failure(&mut fund());
    server.verify().await;
}

#[test]
fn generate_key_refuses_a_pipe_before_printing_a_key() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
    let output = command(home.path(), &["accounts", "generate-key"])
        .output()
        .expect("CLI");
    assert_eq!(output.status.code(), Some(1));
    let envelope: Value = serde_json::from_slice(&output.stdout).expect("JSON refusal");
    assert_eq!(
        envelope["error"]["code"],
        "accounts.generate_key.terminal_required"
    );
    assert!(envelope.get("data").is_none());
    for bytes in [&output.stdout, &output.stderr] {
        assert!(
            !String::from_utf8_lossy(bytes)
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| word.starts_with('S')
                    && stellar_strkey::ed25519::PrivateKey::from_string(word).is_ok())
        );
    }
}
