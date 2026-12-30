//! An argument the parser refuses ends the `stellar-agent` binary with one
//! `validation.usage_error` envelope on stdout, exit `1`, and nothing on
//! stderr; `--help` and `--version` still print their text and exit `0`.
//!
//! Each run gets its own `STELLAR_AGENT_HOME` and the headless keyring
//! backend, so no run reads the operator's profiles or keychain.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test-only; assertions panic on violation"
)]

use std::process::Output;

use serde_json::Value;

/// A throwaway 32-byte URL-safe base64 key for the headless keyring backend.
const HEADLESS_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// Runs the binary with `args` against an isolated home.
fn run(args: &[&str]) -> Output {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home.path(),
    )
    .expect("isolated CLI child")
    .args(args)
    .env("STELLAR_AGENT_HOME", home.path())
    .env_remove("STELLAR_AGENT_PROFILE")
    .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
    .env("STELLAR_AGENT_HEADLESS_KEYRING_KEY", HEADLESS_KEY)
    .output()
    .expect("binary runs")
}

/// Asserts `output` is a usage refusal: exit `1`, empty stderr, and stdout
/// holding exactly one `validation.usage_error` envelope. Returns the
/// envelope's message.
pub(super) fn assert_usage_error(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(stderr.is_empty(), "nothing on stderr: {stderr}");
    let mut documents = serde_json::Deserializer::from_str(&stdout).into_iter::<Value>();
    let envelope = documents
        .next()
        .expect("stdout holds a JSON envelope")
        .unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {stdout}"));
    assert!(
        documents.next().is_none(),
        "stdout holds exactly one envelope: {stdout}"
    );
    assert_eq!(envelope["ok"], false, "{envelope}");
    assert_eq!(
        envelope["error"]["code"], "validation.usage_error",
        "{envelope}"
    );
    let message = envelope["error"]["message"]
        .as_str()
        .expect("string message")
        .to_owned();
    assert!(!message.starts_with("error:"), "{message}");
    assert_eq!(message, message.trim(), "the message is trimmed");
    message
}

#[test]
fn an_unknown_flag_is_one_usage_error_envelope() {
    let message = assert_usage_error(&run(&["balances", "--bogus-flag"]));
    assert_eq!(
        message,
        "command-line arguments are not valid; run the command with --help for the accepted arguments"
    );
    assert!(!message.contains("--bogus-flag"));
}

#[test]
fn balances_without_account_is_a_usage_error() {
    let message = assert_usage_error(&run(&["balances"]));
    assert!(message.contains("--account"), "{message}");
}

#[test]
fn help_and_version_print_their_text_and_exit_zero() {
    for (args, expected) in [
        (&["--help"][..], "Usage: stellar-agent"),
        (&["--version"], "stellar-agent "),
        (&["approve", "--help"], "--id <APPROVAL_ID>"),
        (&["approve", "revoke", "--help"], "--id <APPROVAL_ID>"),
        (&["approve", "status", "--help"], "<APPROVAL_ID>"),
        (
            &["mpp", "charge", "authorize", "--help"],
            "--approval-id <APPROVAL_ID>",
        ),
    ] {
        let output = run(args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {stdout}");
        assert!(stdout.contains(expected), "{args:?}: {stdout}");
        assert!(
            serde_json::from_str::<Value>(stdout.trim()).is_err(),
            "{args:?} prints text, not an envelope: {stdout}"
        );
        assert!(output.stderr.is_empty(), "{args:?}");
    }
}

#[test]
fn smart_account_help_names_the_status_of_smart_accounts() {
    for command in [
        &["smart-account"][..],
        &["sa"],
        &["credentials"],
        &["accounts", "deploy-c"],
    ] {
        for flag in ["-h", "--help"] {
            let args = [command, &[flag]].concat();
            let output = run(&args);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(output.status.code(), Some(0), "{args:?}: {stdout}");
            assert!(
                stdout.ends_with(
                    "\nSmart accounts are experimental, sign on standard testnet only, and will \
                     be rebuilt.\n"
                ),
                "{args:?}: {stdout}"
            );
        }
    }
}

#[test]
fn usage_diagnostic_marker_is_not_echoed() {
    let marker = "CREDMARKER7";
    for args in [
        vec!["smart-account", "list-rules", "--max-scan-id", marker],
        vec!["balances", "--CREDMARKER7"],
        vec!["CREDMARKER7"],
        vec!["balances", "--account", marker, "--output", marker],
        vec![
            "profile",
            "init",
            "--profile",
            "fixture",
            "--rpc-url",
            "https://CREDMARKER7@example.invalid",
        ],
    ] {
        let output = run(&args);
        let message = assert_usage_error(&output);
        assert!(!String::from_utf8_lossy(&output.stdout).contains(marker));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(marker));
        let envelope: Value = serde_json::from_slice(&output.stdout).expect("JSON envelope");
        assert!(!envelope.to_string().contains(marker));
        assert!(!message.contains(marker));
        for flag in ["--max-scan-id", "--rpc-url"] {
            if args.contains(&flag) {
                assert!(message.contains(flag));
            }
        }
    }
}

#[test]
fn a_wrong_choice_lists_the_accepted_values() {
    for (args, expected) in [
        (
            &["profile", "enroll-rpc-credential", "--role", "tertiary"][..],
            "the argument value is not valid: --role; accepted values: primary, secondary, oracle",
        ),
        (
            &["fees", "stats", "--output", "yaml"],
            "--output: the output format is not recognised; accepted values are 'json' and 'table'",
        ),
    ] {
        assert_eq!(assert_usage_error(&run(args)), expected, "{args:?}");
    }
}

#[test]
fn output_without_a_value_keeps_the_help_hint() {
    assert_eq!(
        assert_usage_error(&run(&["fees", "stats", "--output"])),
        "the argument value is not valid: --output; run the command with --help for the accepted arguments"
    );
}

#[test]
fn friendbot_refused_url_marker_is_not_echoed() {
    let output = run(&[
        "friendbot",
        "--account",
        "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
        "--friendbot-url",
        "CREDMARKER7",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let envelope: Value = serde_json::from_slice(&output.stdout).expect("JSON envelope");
    assert_eq!(envelope["error"]["code"], "network.rpc_unreachable");
    assert!(
        envelope["error"]["message"]
            .as_str()
            .unwrap()
            .contains("the friendbot endpoint")
    );
    for text in [
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    ] {
        assert!(!text.contains("CREDMARKER7"));
    }
    assert!(!envelope.to_string().contains("CREDMARKER7"));
}

#[test]
fn credentials_missing_name_marker_is_not_echoed() {
    let output = run(&["credentials", "show", "CREDMARKER7"]);
    assert_eq!(output.status.code(), Some(1));
    let envelope: Value = serde_json::from_slice(&output.stdout).expect("JSON envelope");
    assert_eq!(envelope["error"]["code"], "credentials.not_found");
    assert_eq!(
        envelope["error"]["message"],
        "the requested credential was not found"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CREDMARKER7"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("CREDMARKER7"));
    assert!(!envelope.to_string().contains("CREDMARKER7"));
}

#[test]
fn credentials_registry_marker_is_not_echoed() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("test home");
    std::fs::create_dir_all(home.path().join("passkeys")).expect("passkeys directory");
    std::fs::write(
        home.path().join("passkeys/default.toml"),
        "credentials = CREDMARKER7 here\n",
    )
    .expect("registry fixture");
    for args in [
        vec!["credentials", "list"],
        vec!["credentials", "show", "fixture"],
    ] {
        let output = stellar_agent_test_support::cli_child::cli_command(
            env!("CARGO_BIN_EXE_stellar-agent"),
            home.path(),
        )
        .expect("isolated CLI child")
        .args(args)
        .env("STELLAR_AGENT_HOME", home.path())
        .env_remove("STELLAR_AGENT_PROFILE")
        .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
        .env("STELLAR_AGENT_HEADLESS_KEYRING_KEY", HEADLESS_KEY)
        .output()
        .expect("binary runs");
        assert_eq!(output.status.code(), Some(1));
        let envelope: Value = serde_json::from_slice(&output.stdout).expect("JSON envelope");
        assert_eq!(
            envelope["error"]["code"],
            "credentials.registry_parse_failed"
        );
        assert!(
            envelope["error"]["message"]
                .as_str()
                .unwrap()
                .contains("not valid TOML: line 1, column")
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("CREDMARKER7"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("CREDMARKER7"));
        assert!(!envelope.to_string().contains("CREDMARKER7"));
    }
}

#[test]
fn profile_migration_refusal_omits_the_requested_name() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("test home");
    std::fs::create_dir_all(home.path().join("profiles")).expect("profiles directory");
    std::fs::write(
        home.path().join("profiles/CREDMARKER7.toml"),
        "version = 987654321\n",
    )
    .expect("profile fixture");
    let output = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home.path(),
    )
    .expect("isolated CLI child")
    .args(["profile", "migrate", "--profile", "CREDMARKER7"])
    .env("STELLAR_AGENT_HOME", home.path())
    .env_remove("STELLAR_AGENT_PROFILE")
    .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
    .env("STELLAR_AGENT_HEADLESS_KEYRING_KEY", HEADLESS_KEY)
    .output()
    .expect("binary runs");
    assert_eq!(output.status.code(), Some(1));
    let envelope: Value = serde_json::from_slice(&output.stdout).expect("JSON envelope");
    assert_eq!(envelope["error"]["code"], "validation.config_invalid");
    assert!(
        envelope["error"]["message"]
            .as_str()
            .unwrap()
            .contains("this wallet reads profile versions 2 and 3")
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CREDMARKER7"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("CREDMARKER7"));
}

#[test]
fn a_seed_as_expect_rule_signer_is_not_echoed() {
    use stellar_agent_test_support::rejected_value::seed_marker;

    let seed = seed_marker();
    assert_eq!(seed.len(), 56, "the marker is a 56-character S-strkey");
    assert!(seed.starts_with('S'), "the marker is an S-strkey seed");
    let output = run(&[
        "smart-account",
        "execute",
        "--account",
        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        "--contract",
        "CBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB4RJU",
        "--function",
        "transfer",
        "--auth-rule-id",
        "1",
        "--rule-signer-ed25519-secret-env",
        "__EXEC_TEST_RULE_SIGNER",
        "--signer-secret-env",
        "__EXEC_TEST_FEE_PAYER",
        "--expect-rule-signer",
        &seed,
    ]);
    let message = assert_usage_error(&output);
    assert_eq!(
        message,
        "the argument value is not valid: --expect-rule-signer; run the command with --help for the accepted arguments"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let envelope: Value = serde_json::from_slice(&output.stdout).expect("JSON envelope");
    assert!(!stdout.contains(&seed), "{stdout}");
    assert!(!stderr.contains(&seed), "{stderr}");
    assert!(!envelope.to_string().contains(&seed), "{envelope}");
}
