//! One malformed profile draws one wire code, whichever verb reads it.
//!
//! `profile show` is the sole exemption from the profile-access choke point:
//! it exists to DISPLAY a profile that other verbs refuse, so it loads
//! directly. That exemption covers reconciliation, not error classification.
//! An out-of-bounds field in an operator-authored TOML is the operator's to
//! repair no matter which verb reports it.
//!
//! `profile show` delegates error conversion to
//! `ProfileLoadError::to_validation_error`, so operator-correctable load
//! failures map to validation codes rather than `internal.unexpected_state`.
//!
//! # What these tests observe
//!
//! The wire `error.code` from the release BINARY, for the same profile
//! directory, across two verbs: `profile show` (direct load) and
//! `counterparty list` (choke point). Asserting that the two agree prevents
//! either surface from drifting on its own.
//!
//! # Hermetic fixtures
//!
//! `STELLAR_AGENT_HOME` redirects every data-root-derived path and is set on
//! CHILD processes only. The headless keyring backend is forced on every child
//! so no run can reach the login keychain.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test-only; classification is asserted via panic-on-violation"
)]

use std::path::Path;

use serde_json::Value;
use stellar_agent_core::profile::loader::{MIRRORED_UPPER_BOUND_MAX_SCAN_ID, save_new_to_dir};
use stellar_agent_core::profile::schema::{KeyringEntryRef, Profile};

const PROFILE: &str = "i124-bounds-profile";

/// A throwaway 32-byte URL-safe base64 key for the headless keyring backend.
const HEADLESS_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// Writes a valid `noop`-engine testnet profile fixture into `<home>/profiles`
/// and returns the path of the written TOML.
pub(super) fn write_profile(home: &Path, name: &str) -> std::path::PathBuf {
    let signer = KeyringEntryRef::default_signer(name);
    let nonce = KeyringEntryRef::default_nonce(name);
    let profile = Profile::builder_testnet_named(
        name,
        &signer.service,
        &signer.account,
        &nonce.service,
        &nonce.account,
    )
    .audit_log_path(home.join("audit").join(format!("{name}.jsonl")))
    .with_noop_engine()
    .build();
    let dir = home.join("profiles");
    std::fs::create_dir_all(&dir).expect("profiles dir");
    save_new_to_dir(name, &profile, &dir).expect("fixture profile writes");
    dir.join(format!("{name}.toml"))
}

struct Run {
    code: i32,
    stdout: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {}", self.stdout))
    }

    fn error_code(&self) -> String {
        self.json()["error"]["code"]
            .as_str()
            .unwrap_or_else(|| panic!("no error.code in {}", self.stdout))
            .to_owned()
    }
}

fn run_cli(home: &Path, args: &[&str]) -> Run {
    let out = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home,
    )
    .expect("isolated CLI child")
    .args(args)
    .env("STELLAR_AGENT_HOME", home)
    .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
    .env("STELLAR_AGENT_HEADLESS_KEYRING_KEY", HEADLESS_KEY)
    .env_remove("STELLAR_AGENT_PROFILE")
    .output()
    .expect("binary runs");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
    }
}

/// Inserts a top-level key into a written profile TOML.
///
/// The tests edit a valid fixture TOML to mirror an operator-edited file and
/// exercise bound validation in the profile loader (`ProfileBuilder` does not
/// validate these bounds).
///
/// The key goes at the HEAD of the file. A top-level key appended after the
/// first `[table]` header belongs to that table under TOML's own rules, so the
/// loader would never see it and the fixture would silently load clean.
fn prepend_key_to_toml(path: &Path, line: &str) {
    let toml = std::fs::read_to_string(path).expect("fixture reads");
    std::fs::write(path, format!("{line}\n{toml}")).expect("fixture rewrites");
}

/// An out-of-bounds scan-id cap is `validation.config_invalid`, not an
/// internal error, and `profile show` says the same thing every other verb
/// does.
#[test]
fn out_of_bounds_scan_id_is_operator_correctable_on_both_surfaces() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    let toml = write_profile(home.path(), PROFILE);
    prepend_key_to_toml(
        &toml,
        &format!(
            "smart_account_max_context_rule_scan_id = {}",
            MIRRORED_UPPER_BOUND_MAX_SCAN_ID + 1
        ),
    );

    let show = run_cli(home.path(), &["profile", "show", PROFILE]);
    let choke = run_cli(home.path(), &["counterparty", "list", "--profile", PROFILE]);

    assert_eq!(show.code, 1, "show exits 1: {}", show.stdout);
    assert_eq!(
        show.error_code(),
        "validation.config_invalid",
        "an out-of-bounds cap in an operator-authored TOML is the operator's to \
         repair, not a wallet defect: {}",
        show.stdout
    );
    assert_eq!(
        show.error_code(),
        choke.error_code(),
        "one malformed profile must draw one code; show said {} and the choke \
         point said {}",
        show.error_code(),
        choke.error_code()
    );
}

/// An out-of-bounds horizon cap also reports `validation.config_invalid` on
/// both surfaces, exercising a second bound-validation variant.
#[test]
fn out_of_bounds_horizon_is_operator_correctable_on_both_surfaces() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    let toml = write_profile(home.path(), PROFILE);
    prepend_key_to_toml(&toml, "session_rule_max_horizon_ledgers = 10001");

    let show = run_cli(home.path(), &["profile", "show", PROFILE]);
    let choke = run_cli(home.path(), &["counterparty", "list", "--profile", PROFILE]);

    assert_eq!(
        show.error_code(),
        "validation.config_invalid",
        "expected an operator-correctable code: {}",
        show.stdout
    );
    assert_eq!(show.error_code(), choke.error_code(), "surfaces must agree");
}

/// A profile that does not exist reports `validation.profile_not_found` on
/// both surfaces rather than the generic config code.
#[test]
fn a_missing_profile_is_still_not_found_on_both_surfaces() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    std::fs::create_dir_all(home.path().join("profiles")).expect("profiles dir");

    let show = run_cli(home.path(), &["profile", "show", "i124-absent"]);
    let choke = run_cli(
        home.path(),
        &["counterparty", "list", "--profile", "i124-absent"],
    );

    assert_eq!(
        show.error_code(),
        "validation.profile_not_found",
        "a missing profile is not a config error: {}",
        show.stdout
    );
    assert_eq!(show.error_code(), choke.error_code(), "surfaces must agree");
}

/// A path-bearing load failure is redacted on the same terms by both surfaces.
///
/// `MissingPolicySection`'s `Display` embeds the path it read. `profile show`
/// delegates error conversion to `ProfileLoadError::to_validation_error`,
/// where the shared converter applies `redact_path_in_message`. Both surfaces
/// therefore redact identically, and this test catches `show` diverging from
/// the choke point.
///
/// This test does not assert that no absolute path appears. The redactor
/// strips the OS `HOME` prefix, whereas `StateSandbox::new` places fixtures
/// under the workspace `target` directory (which may or may not sit under
/// `HOME`), and a `STELLAR_AGENT_HOME` outside `HOME` is left unredacted on
/// both surfaces.
#[test]
fn a_path_bearing_load_failure_is_redacted_identically_on_both_surfaces() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    let toml = write_profile(home.path(), PROFILE);
    // Remove the required [policy] section to reach `MissingPolicySection`,
    // whose Display is the one carrying a path.
    let text = std::fs::read_to_string(&toml).expect("fixture reads");
    let stripped: String = text
        .lines()
        .filter(|l| !l.starts_with("[policy]") && !l.starts_with("engine"))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&toml, stripped).expect("fixture rewrites");

    let show = run_cli(home.path(), &["profile", "show", PROFILE]);
    let choke = run_cli(home.path(), &["counterparty", "list", "--profile", PROFILE]);

    assert_eq!(
        show.error_code(),
        "validation.config_invalid",
        "a missing [policy] section is the operator's to repair: {}",
        show.stdout
    );

    // The real home, not the fixture's STELLAR_AGENT_HOME: this is the prefix
    // `redact_path_in_message` strips, and neither surface may render it.
    if let Some(real_home) = std::env::var_os("HOME") {
        let real_home = real_home.to_string_lossy().into_owned();
        assert!(
            !show.stdout.contains(&real_home),
            "show rendered the OS home prefix: {}",
            show.stdout
        );
    }

    // Whatever the redactor leaves, both surfaces must leave the same. `show`
    // skipping the redactor entirely is the failure this catches.
    let leaks_in = |s: &str| s.contains("/profiles/");
    assert_eq!(
        leaks_in(&show.stdout),
        leaks_in(&choke.stdout),
        "surfaces redact differently; show={} choke={}",
        show.stdout,
        choke.stdout
    );
}

/// A mainnet profile file without `rpc_url` reports
/// `validation.mainnet_rpc_url_required` on both surfaces: mainnet has no
/// default endpoint, and the refusal keeps its own code.
#[test]
fn a_mainnet_profile_without_rpc_url_has_its_own_code_on_both_surfaces() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
    let name = "mainnet-no-endpoint";
    let profile = Profile::builder_mainnet_named(
        name,
        "https://rpc.example.invalid",
        &KeyringEntryRef::default_signer(name).service,
        "default",
        &KeyringEntryRef::default_nonce(name).service,
        "default",
    )
    .audit_log_path(home.path().join("audit").join(format!("{name}.jsonl")))
    .with_noop_engine()
    .build();
    let dir = home.path().join("profiles");
    save_new_to_dir(name, &profile, &dir).expect("fixture profile writes");
    let toml_path = dir.join(format!("{name}.toml"));
    let toml = std::fs::read_to_string(&toml_path).expect("fixture reads");
    let stripped: Vec<&str> = toml
        .lines()
        .filter(|line| !line.starts_with("rpc_url"))
        .collect();
    assert_ne!(stripped.len(), toml.lines().count(), "rpc_url line removed");
    std::fs::write(&toml_path, stripped.join("\n")).expect("fixture rewrites");

    let show = run_cli(home.path(), &["profile", "show", name]);
    let choke = run_cli(home.path(), &["counterparty", "list", "--profile", name]);

    assert_eq!(show.code, 1, "show exits 1: {}", show.stdout);
    assert_eq!(
        show.error_code(),
        "validation.mainnet_rpc_url_required",
        "{}",
        show.stdout
    );
    assert_eq!(show.error_code(), choke.error_code(), "surfaces must agree");
}

#[test]
fn protected_overlay_has_its_own_code_on_both_surfaces() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    write_profile(home.path(), PROFILE);
    for args in [
        vec!["profile", "show", PROFILE],
        vec!["counterparty", "list", "--profile", PROFILE],
    ] {
        let output = stellar_agent_test_support::cli_child::cli_command(
            env!("CARGO_BIN_EXE_stellar-agent"),
            home.path(),
        )
        .expect("isolated CLI child")
        .args(args)
        .env("STELLAR_AGENT_HOME", home.path())
        .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
        .env("STELLAR_AGENT_HEADLESS_KEYRING_KEY", HEADLESS_KEY)
        .env_remove("STELLAR_AGENT_PROFILE")
        .env_remove("STELLAR_AGENT_RPC_URL")
        .env("STELLAR_AGENT_CHAIN_ID", "stellar:mainnet")
        .output()
        .unwrap();
        let run = Run {
            code: output.status.code().unwrap(),
            stdout: String::from_utf8(output.stdout).unwrap(),
        };
        assert_eq!(run.code, 1, "{}", run.stdout);
        assert_eq!(run.error_code(), "profile.non_overlayable_field");
    }
}

#[test]
fn provider_attestation_has_its_own_code_on_both_surfaces() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let name = "provider-refusal";
    let profile =
        Profile::builder_mainnet_named(name, "https://primary.example", "s", "a", "n", "a")
            .oracle_provider_url(url::Url::parse("https://oracle.example").unwrap())
            .audit_log_path(home.path().join("audit.jsonl"))
            .with_noop_engine()
            .build();
    save_new_to_dir(name, &profile, &home.path().join("profiles")).unwrap();
    for args in [
        vec!["profile", "show", name],
        vec!["counterparty", "list", "--profile", name],
    ] {
        let run = run_cli(home.path(), &args);
        assert_eq!(run.code, 1, "{}", run.stdout);
        assert_eq!(
            run.error_code(),
            "validation.provider_attestation_invalid",
            "{}",
            run.stdout
        );
        assert!(run.stdout.contains("providers.oracle"));
    }
}
