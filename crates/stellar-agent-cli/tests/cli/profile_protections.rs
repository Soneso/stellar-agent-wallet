//! Subprocess integration tests for profile protections: `profile init`,
//! `profile show`, explicit selection, and CLI write admission.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use std::path::Path;
use std::process::Command;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use stellar_agent_core::profile::loader::save_new_to_dir;
use stellar_agent_core::profile::protections::{
    PROTECTED_WRITES_UNAVAILABLE_CODE, ProtectionSetting,
};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_test_support::ConnectionCounter;

use super::mpp_first_run_vs_unavailable_state as mpp;

const HEADLESS_KEY: [u8; 32] = [0x6c; 32];
const ACCOUNT_G: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
const UNSET_SECRET_ENV: &str = "STELLAR_AGENT_PROTECTIONS_TEST_UNSET_SECRET";

#[test]
fn rules_create_protected_profile_refuses_before_input_resolution() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let profile = Profile::builder_testnet_named("prot", "s", "a", "n", "a")
        .protections(ProtectionSetting::MainnetEquivalent)
        .rpc_url("https://127.0.0.1:1")
        .audit_log_path(home.path().join("audit/prot.jsonl"))
        .with_noop_engine()
        .build();
    save_new_to_dir("prot", &profile, &home.path().join("profiles")).unwrap();
    for signer in [ACCOUNT_G, "invalid-competing-input"] {
        let run = run_in(
            home.path(),
            &[
                "smart-account",
                "rules",
                "create",
                "--profile",
                "prot",
                "--account",
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
                "--name",
                "operator-rule",
                "--signer-delegated",
                signer,
                "--signer-secret-env",
                UNSET_SECRET_ENV,
            ],
        );
        assert_eq!(run.code, 1, "{}", run.stdout);
        assert_eq!(
            run.error_code(),
            Some(PROTECTED_WRITES_UNAVAILABLE_CODE),
            "{} {}",
            run.stdout,
            run.stderr
        );
        assert!(!home.path().join("audit/prot.jsonl").exists());
        assert!(!home.path().join("approvals").exists());
    }
}

struct Run {
    code: i32,
    envelope: Value,
    stdout: String,
    stderr: String,
}

impl Run {
    fn error_code(&self) -> Option<&str> {
        self.envelope["error"]["code"].as_str()
    }
}

fn command_in(home: &Path, args: &[&str]) -> Command {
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
            URL_SAFE_NO_PAD.encode(HEADLESS_KEY),
        )
        .env_remove(UNSET_SECRET_ENV)
        .env_remove("STELLAR_AGENT_PROFILE")
        .env_remove("STELLAR_AGENT_CHAIN_ID")
        .env_remove("STELLAR_AGENT_PROTECTIONS")
        .env_remove("STELLAR_AGENT_RPC_URL")
        .env_remove("STELLAR_AGENT_SECONDARY_RPC_URL")
        .env_remove("STELLAR_AGENT_ORACLE_PROVIDER_URL")
        .env_remove("STELLAR_AGENT_MCP_SIGNER_DEFAULT");
    command
}

fn run_command(mut command: Command) -> Run {
    let output = command.output().expect("stellar-agent binary must run");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let envelope = stdout
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with('{'))
        .map(|line| serde_json::from_str(line).expect("the envelope line is JSON"))
        .unwrap_or(Value::Null);
    Run {
        code: output.status.code().expect("process must exit with a code"),
        envelope,
        stdout,
        stderr,
    }
}

fn run_in(home: &Path, args: &[&str]) -> Run {
    run_command(command_in(home, args))
}

#[test]
fn init_authors_a_protected_testnet_profile() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let init = run_in(
        home.path(),
        &[
            "profile",
            "init",
            "--profile",
            "p",
            "--network",
            "testnet",
            "--protections",
            "mainnet-equivalent",
            "--engine",
            "noop",
        ],
    );
    assert_eq!(
        init.code, 0,
        "stdout={} stderr={}",
        init.stdout, init.stderr
    );
    assert_eq!(init.envelope["data"]["protections"], "mainnet-equivalent");
    assert!(
        init.envelope["data"]["next_steps"][0]
            .as_str()
            .unwrap()
            .contains("rotate-audit-key"),
        "{}",
        init.envelope
    );
    assert!(
        !home.path().join("policies/p.toml").exists(),
        "protected testnet init must not generate a policy file"
    );

    let raw = std::fs::read_to_string(home.path().join("profiles/p.toml")).unwrap();
    let doc: toml::Table = toml::from_str(&raw).unwrap();
    assert_eq!(doc["version"].as_integer(), Some(3));
    assert_eq!(doc["protections"].as_str(), Some("mainnet-equivalent"));

    let show = run_in(home.path(), &["profile", "show", "--profile", "p"]);
    assert_eq!(
        show.code, 0,
        "stdout={} stderr={}",
        show.stdout, show.stderr
    );
    assert_eq!(show.envelope["data"]["version"], 3);
    assert_eq!(show.envelope["data"]["protections"], "mainnet-equivalent");
}

#[test]
fn protected_noop_init_refuses_insecure_endpoints() {
    for (url, expect_protected_text) in [
        ("http://SECRET_SENTINEL.example", true),
        ("http://127.0.0.1:8000", true),
        ("ftp://SECRET_SENTINEL.example", false),
    ] {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let run = run_in(
            home.path(),
            &[
                "profile",
                "init",
                "--profile",
                "p",
                "--network",
                "testnet",
                "--protections",
                "mainnet-equivalent",
                "--engine",
                "noop",
                "--rpc-url",
                url,
            ],
        );
        assert_eq!(run.code, 1, "{url}");
        assert_eq!(run.error_code(), Some("validation.config_invalid"), "{url}");
        if expect_protected_text {
            assert!(run.stdout.contains("protected profile"), "{url}");
        }
        assert!(!run.stdout.contains("SECRET_SENTINEL"), "{url}");
        assert!(!run.stderr.contains("SECRET_SENTINEL"), "{url}");
        assert!(!home.path().join("profiles/p.toml").exists(), "{url}");
        assert!(!home.path().join("policies/p.toml").exists(), "{url}");
    }
    for url in [
        "https://user:SECRET_SENTINEL@rpc.example",
        "https://SECRET_SENTINEL@rpc.example",
    ] {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let run = run_in(
            home.path(),
            &[
                "profile",
                "init",
                "--profile",
                "p",
                "--network",
                "testnet",
                "--protections",
                "mainnet-equivalent",
                "--engine",
                "noop",
                "--rpc-url",
                url,
            ],
        );
        assert_ne!(run.code, 0, "{url}");
        assert!(!run.stdout.contains("SECRET_SENTINEL"), "{url}");
        assert!(!run.stderr.contains("SECRET_SENTINEL"), "{url}");
        assert!(!home.path().join("profiles/p.toml").exists(), "{url}");
        assert!(!home.path().join("policies/p.toml").exists(), "{url}");
    }
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let ok = run_in(
        home.path(),
        &[
            "profile",
            "init",
            "--profile",
            "p",
            "--network",
            "testnet",
            "--protections",
            "mainnet-equivalent",
            "--engine",
            "noop",
            "--rpc-url",
            "https://rpc.example",
        ],
    );
    assert_eq!(ok.code, 0, "stdout={} stderr={}", ok.stdout, ok.stderr);
    let raw = std::fs::read_to_string(home.path().join("profiles/p.toml")).unwrap();
    let doc: toml::Table = toml::from_str(&raw).unwrap();
    assert_eq!(doc["version"].as_integer(), Some(3));
    assert_eq!(doc["protections"].as_str(), Some("mainnet-equivalent"));
    assert_eq!(doc["rpc_url"].as_str(), Some("https://rpc.example"));
    assert!(!home.path().join("policies/p.toml").exists());
}

#[test]
fn protected_v1_init_authors_actual_chain_draft() {
    for (name, network, protection, endpoint, existing, code, detail) in [
        (
            "../bad",
            "testnet",
            "mainnet-equivalent",
            Some("ftp://rpc.example.invalid"),
            false,
            "validation.config_invalid",
            "profile name",
        ),
        (
            "p",
            "mainnet",
            "standard",
            None,
            false,
            "validation.config_invalid",
            "protections",
        ),
        (
            "p",
            "mainnet",
            "mainnet-equivalent",
            None,
            false,
            "validation.mainnet_rpc_url_required",
            "",
        ),
        (
            "p",
            "testnet",
            "mainnet-equivalent",
            Some("ftp://rpc.example.invalid"),
            true,
            "validation.profile_already_exists",
            "",
        ),
        (
            "p",
            "testnet",
            "mainnet-equivalent",
            Some("ftp://rpc.example.invalid"),
            false,
            "validation.config_invalid",
            "rpc_url",
        ),
    ] {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        if existing {
            std::fs::create_dir_all(home.path().join("profiles")).unwrap();
            std::fs::write(home.path().join("profiles/p.toml"), "existing profile").unwrap();
        }
        let mut args = vec![
            "profile",
            "init",
            "--profile",
            name,
            "--network",
            network,
            "--protections",
            protection,
            "--preset",
            "api-day",
        ];
        if let Some(endpoint) = endpoint {
            args.extend(["--rpc-url", endpoint]);
        }
        let result = run_in(home.path(), &args);
        assert_eq!(result.code, 1, "{}", result.stdout);
        assert_eq!(result.error_code(), Some(code), "{}", result.stdout);
        let message = result.envelope["error"]["message"].as_str().unwrap();
        assert!(message.contains(detail), "{message}");
        assert!(
            !message.contains("approval-credential enrollment"),
            "{message}"
        );
        assert!(!home.path().join("policies/p.toml").exists());
        if existing {
            assert_eq!(
                std::fs::read_to_string(home.path().join("profiles/p.toml")).unwrap(),
                "existing profile"
            );
        } else {
            assert!(!home.path().join("profiles/p.toml").exists());
        }
    }
    for explicit_engine in [false, true] {
        for asset in [None, Some("USDC"), Some("XLM")] {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let mut args = vec![
                "profile",
                "init",
                "--profile",
                "p",
                "--network",
                "testnet",
                "--protections",
                "mainnet-equivalent",
                "--unlisted-budget",
                "no",
            ];
            if explicit_engine {
                args.extend(["--engine", "v1"]);
            }
            if let Some(asset) = asset {
                args.extend(["--asset", asset]);
            }
            if asset == Some("XLM") {
                args.extend(["--tolerated-loss", "10", "--typical-payment", "1"]);
            }
            let result = run_in(home.path(), &args);
            assert_eq!(result.code, 0, "{} {}", result.stdout, result.stderr);
            let profile: toml::Value = toml::from_str(
                &std::fs::read_to_string(home.path().join("profiles/p.toml")).unwrap(),
            )
            .unwrap();
            assert_eq!(profile["version"].as_integer(), Some(3));
            assert_eq!(
                profile["classic_max_fee_per_op_stroops"].as_integer(),
                Some(10000)
            );
            let policy = std::fs::read_to_string(home.path().join("policies/p.toml")).unwrap();
            let body: toml::Value = toml::from_str(&policy).unwrap();
            assert_eq!(body["version"].as_integer(), Some(2));
            assert_eq!(
                body["protections"]["chain"].as_str(),
                Some("stellar:testnet")
            );
            assert!(body.get("signature").is_none());
            assert!(!policy.contains("stellar:mainnet"));
            if asset != Some("XLM") {
                assert!(policy.contains(stellar_agent_stablecoin::pins::USDC_TESTNET_ISSUER));
                assert!(!policy.contains(stellar_agent_stablecoin::pins::USDC_MAINNET_ISSUER));
            }
            let data = &result.envelope["data"];
            assert_eq!(data["spending_summary"]["fee_cap_status"], "planned");
            assert_eq!(
                data["spending_summary"]["classic_max_fee_per_op_stroops"],
                10000
            );
            assert!(
                data["next_steps"]
                    .to_string()
                    .contains("enable-protections")
            );
            assert!(
                !data["next_steps"]
                    .to_string()
                    .contains(PROTECTED_WRITES_UNAVAILABLE_CODE)
            );
            assert!(!result.stderr.is_empty());
        }
    }
}

#[test]
fn init_preserves_standard_testnet_and_mainnet_v1() {
    for network in ["testnet", "mainnet"] {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let mut args = vec![
            "profile",
            "init",
            "--profile",
            "p",
            "--network",
            network,
            "--rpc-url",
            "https://rpc.example.invalid",
            "--engine",
            "v1",
        ];
        if network == "mainnet" {
            args.extend(["--unlisted-budget", "no"]);
        }
        let result = run_in(home.path(), &args);
        assert_eq!(result.code, 0, "{}", result.stdout);
        assert!(home.path().join("profiles/p.toml").exists());
        assert_eq!(
            home.path().join("policies/p.toml").exists(),
            network == "mainnet"
        );
    }
}

#[test]
fn approve_help_names_protected_remote_policy() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let serve = run_in(home.path(), &["approve", "serve", "--help"]);
    assert_eq!(serve.code, 0, "{}", serve.stderr);
    for text in [
        serve.stdout.as_str(),
        include_str!("../../../../docs/cli-reference/profile-and-governance.md"),
        include_str!("../../../../skills/stellar-agent-wallet/references/cli-reference.md"),
    ] {
        let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            normalized.contains("A protected profile (mainnet or protected testnet) requires a signed approval origin for `--remote`."),
            "{normalized}"
        );
        assert!(!normalized.contains("Protected-testnet remote selection refuses."));
    }
    for args in [
        vec!["approve", "--help"],
        vec!["approve", "credential", "--help"],
    ] {
        let help = run_in(home.path(), &args);
        assert_eq!(help.code, 0, "{}", help.stderr);
        let normalized = help.stdout.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            normalized.contains("owner-signed protected policy"),
            "{normalized}"
        );
    }
}

#[test]
fn enable_protections_rotate_help_names_identity_bindings() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let help = run_in(home.path(), &["profile", "enable-mainnet", "--help"]);
    let neutral = run_in(home.path(), &["profile", "enable-protections", "--help"]);
    assert_eq!(neutral.code, 0);
    assert_eq!(help.code, 0, "{}", help.stderr);
    for text in [
        help.stdout.as_str(),
        neutral.stdout.as_str(),
        include_str!("../../../../docs/cli-reference/profile-and-governance.md"),
        include_str!("../../../../skills/stellar-agent-wallet/references/cli-reference.md"),
    ] {
        let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for sentence in [
            "Absence of any of `profile`, `endpoint_host` and `oracle_host` causes full binding.",
            "Only legacy mainnet accepts a missing table; protected testnet requires a table with its matching chain.",
            "A table containing those three keys retains its hosts during rotation and receives a new nonce digest",
        ] {
            assert!(normalized.contains(sentence), "{sentence}: {normalized}");
        }
    }
}

#[test]
fn init_refuses_mainnet_with_standard_and_writes_nothing() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let init = run_in(
        home.path(),
        &[
            "profile",
            "init",
            "--profile",
            "p",
            "--network",
            "mainnet",
            "--rpc-url",
            "https://rpc.example",
            "--protections",
            "standard",
        ],
    );
    assert_eq!(
        init.code, 1,
        "stdout={} stderr={}",
        init.stdout, init.stderr
    );
    assert_eq!(init.error_code(), Some("validation.config_invalid"));
    assert!(!home.path().join("profiles/p.toml").exists());
    assert!(!home.path().join("policies/p.toml").exists());
}

#[test]
fn init_without_the_flag_writes_no_key() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();

    let testnet = run_in(
        home.path(),
        &[
            "profile",
            "init",
            "--profile",
            "t",
            "--network",
            "testnet",
            "--engine",
            "noop",
        ],
    );
    assert_eq!(testnet.code, 0, "{}", testnet.stdout);
    assert_eq!(testnet.envelope["data"]["protections"], "standard");
    let t_doc: toml::Table =
        toml::from_str(&std::fs::read_to_string(home.path().join("profiles/t.toml")).unwrap())
            .unwrap();
    assert_eq!(t_doc["version"].as_integer(), Some(2));
    assert!(!t_doc.contains_key("protections"));

    let mainnet = run_in(
        home.path(),
        &[
            "profile",
            "init",
            "--profile",
            "m",
            "--network",
            "mainnet",
            "--rpc-url",
            "https://rpc.example",
            "--engine",
            "noop",
        ],
    );
    assert_eq!(mainnet.code, 0, "{}", mainnet.stdout);
    assert_eq!(
        mainnet.envelope["data"]["protections"],
        "mainnet-equivalent"
    );
    let m_doc: toml::Table =
        toml::from_str(&std::fs::read_to_string(home.path().join("profiles/m.toml")).unwrap())
            .unwrap();
    assert_eq!(m_doc["version"].as_integer(), Some(2));
    assert!(!m_doc.contains_key("protections"));
}

#[test]
fn the_environment_never_selects_a_protected_testnet_profile() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let init = run_in(
        home.path(),
        &[
            "profile",
            "init",
            "--profile",
            "p",
            "--network",
            "testnet",
            "--protections",
            "mainnet-equivalent",
            "--engine",
            "noop",
        ],
    );
    assert_eq!(init.code, 0, "{}", init.stdout);

    let mut env_cmd = command_in(home.path(), &["counterparty", "list"]);
    env_cmd.env("STELLAR_AGENT_PROFILE", "p");
    let env_run = run_command(env_cmd);
    assert_eq!(env_run.code, 1, "{}", env_run.stdout);
    assert_eq!(
        env_run.error_code(),
        Some("profile.protected_requires_explicit_profile")
    );

    let flag_run = run_in(home.path(), &["counterparty", "list", "--profile", "p"]);
    assert_eq!(
        flag_run.code, 0,
        "stdout={} stderr={}",
        flag_run.stdout, flag_run.stderr
    );
}

#[test]
fn protected_writes_check_route_support_before_signer_and_rpc() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let counter = ConnectionCounter::start().unwrap();
    let rpc_url = counter.https_uri().replacen("https://", "http://", 1);

    let protected = Profile::builder_testnet_named("prot", "s", "a", "n", "a")
        .protections(ProtectionSetting::MainnetEquivalent)
        .rpc_url(counter.https_uri())
        .audit_log_path(home.path().join("audit/prot.jsonl"))
        .with_noop_engine()
        .build();
    save_new_to_dir("prot", &protected, &home.path().join("profiles")).unwrap();

    let pay_args = |profile: &'static str| -> [&'static str; 9] {
        [
            "pay",
            ACCOUNT_G,
            "1 XLM",
            "--profile",
            profile,
            "--source",
            ACCOUNT_G,
            "--secret-env",
            UNSET_SECRET_ENV,
        ]
    };
    let asset = format!("USDC:{ACCOUNT_G}");
    let trustline_args = |profile: &'static str| {
        [
            "trustline",
            "--profile",
            profile,
            "--from",
            ACCOUNT_G,
            "--asset",
            asset.as_str(),
        ]
    };

    let staged = |stage: &[&'static str]| [pay_args("prot").as_slice(), stage].concat();
    let mut runs = vec![
        pay_args("prot").to_vec(),
        trustline_args("prot").to_vec(),
        mpp::fresh_args("prot").to_vec(),
        mpp::resume_args("prot"),
    ];
    for stage in [
        &["--build-only"][..],
        &["--sign-only", "invalid"],
        &["--submit-only", "invalid"],
    ] {
        // Behind `network_context_for_command` each flag refuses with its own code.
        for endpoint in [
            &[][..],
            &["--network", "mainnet"],
            &["--rpc-url", rpc_url.as_str()],
        ] {
            runs.push([staged(stage).as_slice(), endpoint].concat());
        }
    }
    for args in runs {
        let run = run_in(home.path(), &args);
        assert_eq!(run.code, 1, "{args:?}: {} {}", run.stdout, run.stderr);
        let expected = if args == pay_args("prot") {
            "validation.protected_secret_env_refused"
        } else if args == trustline_args("prot") {
            "profile.protected_oracle_required"
        } else {
            PROTECTED_WRITES_UNAVAILABLE_CODE
        };
        assert_eq!(
            run.error_code(),
            Some(expected),
            "{args:?}: {} {}",
            run.stdout,
            run.stderr
        );
    }
    for directory in ["headless-keyring", "policies", "approvals", "operations"] {
        assert!(!home.path().join(directory).exists(), "{directory}");
    }
    let rotate = run_in(home.path(), &["profile", "rotate-audit-key", "prot"]);
    assert_eq!(rotate.code, 0, "{}", rotate.stdout);
    mpp::assert_recovery_available("prot", |args| command_in(home.path(), args));
    assert_eq!(
        counter.accepted().unwrap(),
        0,
        "a refused write verb must send zero RPC requests"
    );

    let standard = Profile::builder_testnet_named("std", "s", "a", "n", "a")
        .protections(ProtectionSetting::Standard)
        .rpc_url(&rpc_url)
        .audit_log_path(home.path().join("audit/std.jsonl"))
        .with_noop_engine()
        .build();
    assert_eq!(standard.version, 2);
    save_new_to_dir("std", &standard, &home.path().join("profiles")).unwrap();

    let std_pay = run_in(home.path(), &pay_args("std"));
    assert_eq!(std_pay.code, 1, "{}", std_pay.stdout);
    assert_eq!(
        std_pay.error_code(),
        Some("network.endpoint_identity_unavailable"),
        "expected the standard profile to reach the endpoint check: {}",
        std_pay.stdout
    );

    let std_trustline = run_in(home.path(), &trustline_args("std"));
    assert_eq!(std_trustline.code, 1, "{}", std_trustline.stdout);
    assert_eq!(
        std_trustline.error_code(),
        Some("network.endpoint_identity_unavailable"),
        "expected the standard profile to reach the endpoint check: {}",
        std_trustline.stdout
    );
    assert!(
        counter.accepted().unwrap() > 0,
        "standard testnet write verbs must reach the RPC double"
    );
}

/// A mainnet file with `protections = "standard"` and a version 2 protected
/// testnet file report `validation.config_invalid` on `pay`, `trustline`, and
/// a smart-account command.
#[test]
fn protection_load_errors_report_config_invalid_on_every_write_surface() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let profiles = home.path().join("profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    std::fs::write(
        profiles.join("mstd.toml"),
        "version = 2\nchain_id = \"stellar:mainnet\"\nprotections = \"standard\"\n",
    )
    .unwrap();
    std::fs::write(
        profiles.join("v2prot.toml"),
        "version = 2\nchain_id = \"stellar:testnet\"\nprotections = \"mainnet-equivalent\"\n",
    )
    .unwrap();
    let asset = format!("USDC:{ACCOUNT_G}");
    for profile in ["mstd", "v2prot"] {
        let pay = [
            "pay",
            ACCOUNT_G,
            "1 XLM",
            "--profile",
            profile,
            "--source",
            ACCOUNT_G,
            "--secret-env",
            UNSET_SECRET_ENV,
        ];
        let trustline = [
            "trustline",
            "--profile",
            profile,
            "--from",
            ACCOUNT_G,
            "--asset",
            asset.as_str(),
        ];
        let list_intents = ["smart-account", "list-intents", "--profile", profile];
        for args in [
            pay.as_slice(),
            trustline.as_slice(),
            list_intents.as_slice(),
        ] {
            let run = run_in(home.path(), args);
            assert_eq!(
                run.code, 1,
                "{args:?}: stdout={} stderr={}",
                run.stdout, run.stderr
            );
            assert_eq!(
                run.error_code(),
                Some("validation.config_invalid"),
                "{args:?}: stdout={}",
                run.stdout
            );
        }
    }
}

/// The synthesized `default` profile passes admission only when no stored
/// profile entry exists. A `default.toml` symlink into a directory without
/// search permission refuses `pay` before any RPC request.
#[cfg(unix)]
#[test]
#[allow(
    clippy::print_stderr,
    reason = "the skip notice tells the runner why the permission test asserted nothing"
)]
fn an_unreadable_stored_profile_refuses_a_write_verb() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let counter = ConnectionCounter::start().unwrap();
    let rpc_url = counter.https_uri().replacen("https://", "http://", 1);
    let locked = home.path().join("locked");
    let profiles = home.path().join("profiles");
    std::fs::create_dir_all(&locked).unwrap();
    std::fs::create_dir_all(&profiles).unwrap();
    let stored = locked.join("default.toml");
    std::fs::write(
        &stored,
        "version = 3\nchain_id = \"stellar:testnet\"\nprotections = \"mainnet-equivalent\"\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&stored, profiles.join("default.toml")).unwrap();

    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    // A process with CAP_DAC_OVERRIDE searches the directory despite its mode.
    let searchable = std::fs::metadata(&stored).is_ok();
    let run = run_in(
        home.path(),
        &[
            "pay",
            ACCOUNT_G,
            "1 XLM",
            "--source",
            ACCOUNT_G,
            "--secret-env",
            UNSET_SECRET_ENV,
            "--rpc-url",
            &rpc_url,
        ],
    );
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    if searchable {
        eprintln!("skipped: the test runs with permission to search a mode 000 directory");
        return;
    }
    assert_eq!(run.code, 1, "stdout={} stderr={}", run.stdout, run.stderr);
    assert_eq!(
        run.error_code(),
        Some("validation.config_invalid"),
        "stdout={} stderr={}",
        run.stdout,
        run.stderr
    );
    assert_eq!(
        counter.accepted().unwrap(),
        0,
        "a refused write sends no RPC request"
    );
}

#[test]
fn delete_help_docs_and_skill_require_a_positional_name_and_protected_flag() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let help = run_in(home.path(), &["profile", "delete", "--help"]);
    assert_eq!(help.code, 0, "{}", help.stderr);
    assert!(help.stdout.contains("<NAME>"));
    assert!(help.stdout.contains("--protected"));
    assert!(!help.stdout.contains("--profile"));
    for document in [
        include_str!("../../../../docs/cli-reference/profile-and-governance.md"),
        include_str!("../../../../skills/stellar-agent-wallet/references/cli-reference.md"),
    ] {
        assert!(document.contains("profile delete <NAME> [--protected]"));
        if document.contains("## profile\n") {
            let section = document.split("## profile\n").nth(1).unwrap();
            assert!(
                section
                    .trim_start()
                    .starts_with("Creates, lists, shows, migrates, and deletes profiles.")
            );
            assert!(section.contains("`delete` requires a positional name"));
            assert!(section.contains("| `delete <NAME>` |"));
        } else {
            assert!(document.contains("2. `profile.deletion_pending`"));
            assert!(document.contains("signer address or `unenrolled` label"));
        }
        assert!(
            document.contains("typed-name confirmation")
                || document.contains("Type the exact profile name")
        );
    }
    for args in [
        vec!["profile", "delete"],
        vec!["profile", "delete", "--profile", "default"],
    ] {
        assert_ne!(run_in(home.path(), &args).code, 0);
    }
}

#[test]
fn deletion_record_refuses_fresh_payment_init_and_mcp_loads() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let profiles = home.path().join("profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    std::fs::write(profiles.join("default.delete.json"), "{}").unwrap();
    for args in [
        vec!["profile", "show", "default"],
        vec![
            "profile",
            "init",
            "--profile",
            "default",
            "--network",
            "testnet",
        ],
        vec![
            "profile",
            "init",
            "--profile",
            "default",
            "--network",
            "mainnet",
            "--rpc-url",
            "https://rpc.example",
            "--unlisted-budget",
            "no",
        ],
        vec!["profile", "migrate", "default"],
        vec![
            "pay",
            ACCOUNT_G,
            "1 XLM",
            "--source",
            ACCOUNT_G,
            "--build-only",
        ],
    ] {
        let result = run_in(home.path(), &args);
        assert_eq!(
            result.error_code(),
            Some("profile.deletion_pending"),
            "{} {}",
            result.stdout,
            result.stderr
        );
    }
    assert!(
        stellar_agent_core::profile::loader::load_default_or_testnet_fallback_from_dir(&profiles)
            .is_err()
    );
    assert!(!home.path().join("policies").exists());
}
