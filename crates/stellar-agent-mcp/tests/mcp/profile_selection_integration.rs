//! Per-invocation profile selection, driven through the real binary.
//!
//! Parse-level unit tests live next to the parser in `main.rs`. These are the
//! process-level pins, and they are required rather than redundant: a parser
//! test cannot observe whether `main` wires the parsed value into the profile
//! load, so these drive the real binary end to end.
//!
//! # Test isolation
//!
//! Each test gets a `STELLAR_AGENT_HOME` temp directory holding the profile
//! files it needs. `default_profile_dir()` honours that variable under
//! `cfg(any(test, feature = "test-helpers"))`, which this crate's
//! `stellar-agent-core` dev-dependency enables for the binary built into the
//! test profile. Release builds never read it, so the operator's real profile
//! directory is unreachable from here.
//!
//! `STELLAR_AGENT_PROFILE` is explicitly removed unless a test sets it, so an
//! ambient value in the developer's shell cannot change what is asserted.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in integration tests"
)]

use std::io::Write;
use std::process::{Command, Output, Stdio};

use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};

use crate::common::child_process::ChildDriver;
use crate::common::server_binary::server_command;

/// A profile name for which no file is ever written.
const MISSING_PROFILE: &str = "__issue105_missing_profile__";

/// A minimal, valid version-2 profile TOML with the Noop policy engine.
///
/// Delegates to `stellar_agent_test_support::profile_fixtures`, the single
/// generator `stellar-agent`'s reconciliation pins write too, so the parity
/// claim between the two binaries compares one file rather than two literals.
///
/// `owner_profile` is the profile name the keyring coordinates are derived
/// from. It equals `name` for every profile `stellar-agent profile init`
/// writes; the reconciliation test passes a different value to reproduce a
/// profile file copied from another profile.
fn noop_profile_toml(owner_profile: &str, chain_id: &str, rpc_url: &str) -> String {
    stellar_agent_test_support::profile_fixtures::noop_profile_toml(
        owner_profile,
        chain_id,
        rpc_url,
    )
}

/// An isolated `STELLAR_AGENT_HOME` with a `profiles/` directory.
struct ProfileHome {
    dir: stellar_agent_test_support::sandbox::StateSandbox,
}

impl ProfileHome {
    fn new() -> Self {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        std::fs::create_dir_all(dir.path().join("profiles")).unwrap();
        Self { dir }
    }

    /// Writes `<home>/profiles/<name>.toml`.
    fn write_profile(&self, name: &str, contents: &str) -> &Self {
        std::fs::write(
            self.dir
                .path()
                .join("profiles")
                .join(format!("{name}.toml")),
            contents,
        )
        .unwrap();
        self
    }

    /// Builds a `Command` for the MCP binary bound to this home directory.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = server_command(self.dir.path());
        command
            .args(args)
            .env("STELLAR_AGENT_HOME", self.dir.path())
            // An ambient value in the developer's shell must not leak in.
            .env_remove("STELLAR_AGENT_PROFILE")
            .env_remove("STELLAR_AGENT_CHAIN_ID")
            .env_remove("STELLAR_AGENT_RPC_URL")
            // Keep the subprocess away from the login keychain. The invalid
            // headless key leaves no backend registered for this read-only host.
            .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
            .env(
                "STELLAR_AGENT_HEADLESS_KEYRING_KEY",
                "dGVzdC1oZWFkbGVzcy1rZXktbm90LXVzZWQtaGVyZQ",
            );
        command
    }
}

/// Runs the binary with one `initialize` request on stdin and waits for exit.
///
/// Used by the refusal tests: a server that refused to start exits before
/// reading stdin and writes nothing to stdout, while a server that started
/// answers the request and then exits cleanly at EOF. Either way the process
/// terminates, so there is nothing to time out on.
fn run_with_initialize(mut command: Command) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("stellar-agent-mcp binary must spawn");
    {
        let mut stdin = child.stdin.take().expect("child stdin must be piped");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"test-client","version":"0.1.0"}}}}}}"#
        )
        .unwrap_or_else(|error| {
            // A refusing server exits before reading stdin.
            if error.kind() != std::io::ErrorKind::BrokenPipe {
                panic!("write to child stdin must succeed: {error:?}");
            }
        });
    }
    child.wait_with_output().expect("child must exit")
}

/// Asserts the process refused to start with the expected exit code and no
/// MCP response.
///
/// The codes are a contract: `2` is a usage refusal decided before any startup
/// step (unparseable argv, unusable profile name), `1` is every later startup
/// refusal. Pinning them keeps a usage error from silently becoming a runtime
/// error or the reverse.
fn assert_refused_with(output: &Output, expected_code: i32) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert_eq!(
        output.status.code(),
        Some(expected_code),
        "unexpected exit code.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.trim().is_empty(),
        "a refused startup must serve no MCP response, got stdout: {stdout}"
    );
    stderr
}

/// Asserts the process refused to start: non-zero exit and no MCP response.
fn assert_refused(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        !output.status.success(),
        "the server must exit non-zero.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.trim().is_empty(),
        "a refused startup must serve no MCP response, got stdout: {stdout}"
    );
    stderr
}

/// The profile-selection exchange on a live server under the shared driver.
trait ActiveNetwork {
    /// Completes the handshake and returns the active network passphrase the
    /// server reports, which is derived from the loaded profile's `chain_id`.
    fn active_network_passphrase(&mut self) -> String;
}

impl ActiveNetwork for ChildDriver {
    fn active_network_passphrase(&mut self) -> String {
        let init = self.exchange(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        }));
        assert!(
            init["result"]["capabilities"]["tools"].is_object(),
            "initialize must succeed: {init}"
        );

        let called = self.exchange(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "stellar_sep43_get_network", "arguments": {} }
        }));
        let text = called["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("getNetwork must return text content: {called}"));
        let envelope: serde_json::Value =
            serde_json::from_str(text).expect("getNetwork content must be a JSON envelope");
        envelope["data"]["networkPassphrase"]
            .as_str()
            .unwrap_or_else(|| panic!("getNetwork must report a passphrase: {envelope}"))
            .to_owned()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// D1 / D2 — selection and the no-fallback rule for a named profile
// ─────────────────────────────────────────────────────────────────────────────

/// The success path: `--profile <name>` serves THAT profile, not `default`.
#[test]
fn profile_flag_serves_the_named_profile() {
    let home = ProfileHome::new();
    home.write_profile(
        "default",
        &noop_profile_toml(
            "default",
            "stellar:testnet",
            "https://testnet.example.invalid",
        ),
    )
    .write_profile(
        "alice",
        &noop_profile_toml(
            "alice",
            "stellar:mainnet",
            "https://mainnet.example.invalid",
        ),
    );

    let mut session = ChildDriver::spawn(home.command(&["--profile", "alice"]));
    assert_eq!(
        session.active_network_passphrase(),
        MAINNET_PASSPHRASE,
        "the server must serve alice's network, not default's"
    );
}

/// `--profile=<name>` selects the same profile as the two-token form.
#[test]
fn profile_equals_form_serves_the_named_profile() {
    let home = ProfileHome::new();
    home.write_profile(
        "default",
        &noop_profile_toml(
            "default",
            "stellar:testnet",
            "https://testnet.example.invalid",
        ),
    )
    .write_profile(
        "alice",
        &noop_profile_toml(
            "alice",
            "stellar:mainnet",
            "https://mainnet.example.invalid",
        ),
    );

    let mut session = ChildDriver::spawn(home.command(&["--profile=alice"]));
    assert_eq!(session.active_network_passphrase(), MAINNET_PASSPHRASE);
}

/// `STELLAR_AGENT_PROFILE` selects the profile FILE and overlays no field.
///
/// The variable sits inside the loader's `STELLAR_AGENT_` figment prefix, so it
/// is also visible to the field-overlay layer. Asserting that the served
/// configuration is exactly the named file's — including the network, which the
/// two profiles differ on — is what distinguishes "selected the file" from
/// "selected the file and also wrote something into it".
#[test]
fn environment_variable_selects_the_profile_file() {
    let home = ProfileHome::new();
    home.write_profile(
        "default",
        &noop_profile_toml(
            "default",
            "stellar:mainnet",
            "https://mainnet.example.invalid",
        ),
    )
    .write_profile(
        "alice",
        &noop_profile_toml(
            "alice",
            "stellar:testnet",
            "https://testnet.example.invalid",
        ),
    );

    let mut command = home.command(&[]);
    command.env("STELLAR_AGENT_PROFILE", "alice");
    let mut session = ChildDriver::spawn(command);
    assert_eq!(session.active_network_passphrase(), TESTNET_PASSPHRASE);
}

/// The flag wins over the environment variable.
#[test]
fn profile_flag_beats_the_environment_variable() {
    let home = ProfileHome::new();
    home.write_profile(
        "default",
        &noop_profile_toml(
            "default",
            "stellar:testnet",
            "https://testnet.example.invalid",
        ),
    )
    .write_profile(
        "alice",
        &noop_profile_toml(
            "alice",
            "stellar:mainnet",
            "https://mainnet.example.invalid",
        ),
    );

    let mut command = home.command(&["--profile", "default"]);
    command.env("STELLAR_AGENT_PROFILE", "alice");
    let mut session = ChildDriver::spawn(command);
    assert_eq!(
        session.active_network_passphrase(),
        TESTNET_PASSPHRASE,
        "the flag must win over the environment variable"
    );
}

/// With no name given and no profile file, the first-run fallback still applies.
///
/// This is the control for the two refusals below: they are meaningful only
/// because the fallback genuinely exists for the unnamed case.
#[test]
fn no_name_and_no_profile_file_falls_back_to_the_synthesised_testnet_profile() {
    let home = ProfileHome::new();
    let mut session = ChildDriver::spawn(home.command(&[]));
    assert_eq!(session.active_network_passphrase(), TESTNET_PASSPHRASE);
}

/// A profile named through the flag is never replaced by the fallback.
#[test]
fn named_but_missing_profile_refuses_instead_of_falling_back() {
    let home = ProfileHome::new();
    let output = run_with_initialize(home.command(&["--profile", MISSING_PROFILE]));
    let stderr = assert_refused_with(&output, 1);
    assert!(
        stderr.contains("the profile named by the --profile flag has no profile file"),
        "the refusal must name the input that supplied the name: {stderr}"
    );
    assert!(
        !stderr.contains(MISSING_PROFILE),
        "the refusal must not repeat the requested name: {stderr}"
    );
    assert!(
        stderr.contains("profile init --profile <name>"),
        "the refusal must name the command that creates it: {stderr}"
    );
}

/// A secret seed passed as the profile name is a valid path component, so
/// it reaches the profile lookup; the refusal for the absent file does not
/// print it.
#[test]
fn a_seed_as_a_missing_profile_name_is_not_printed_on_stderr() {
    let marker = stellar_agent_test_support::rejected_value::seed_marker();
    let home = ProfileHome::new();
    let output = run_with_initialize(home.command(&["--profile", &marker]));
    let stderr = assert_refused_with(&output, 1);
    assert!(
        stderr.contains("has no profile file"),
        "the refusal must state the absent file: {stderr}"
    );
    stellar_agent_test_support::rejected_value::assert_no_marker_in_text(&stderr, &marker);
}

/// A profile named through the environment variable is never replaced either.
#[test]
fn environment_named_but_missing_profile_refuses_instead_of_falling_back() {
    let home = ProfileHome::new();
    let mut command = home.command(&[]);
    command.env("STELLAR_AGENT_PROFILE", MISSING_PROFILE);
    let stderr = assert_refused_with(&run_with_initialize(command), 1);
    assert!(
        !stderr.contains(MISSING_PROFILE),
        "the refusal must not repeat the requested name: {stderr}"
    );
    assert!(
        stderr.contains("the profile named by STELLAR_AGENT_PROFILE has no profile file"),
        "the refusal must say the name came from the environment: {stderr}"
    );
}

/// `--profile default` on a host with no `default.toml` refuses.
///
/// The case that separates a provenance-carrying resolver from one that
/// compares the resolved name to `"default"`: under a string comparison this
/// invocation takes the first-run branch and silently serves a synthesised
/// testnet Noop profile.
#[test]
fn explicitly_named_default_profile_refuses_when_absent() {
    let home = ProfileHome::new();
    let stderr = assert_refused(&run_with_initialize(
        home.command(&["--profile", "default"]),
    ));
    assert!(
        stderr.contains("profile init"),
        "the refusal must name the command that creates it: {stderr}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// D4 — argument parsing
// ─────────────────────────────────────────────────────────────────────────────

/// A traversal profile name is refused at step 0, before any file is opened.
///
/// This is the **D4** pin — the step-0 validation in the binary. The loader-side
/// guard has its own pins in `stellar-agent-core` and `stellar-agent-cli`;
/// removing the loader guard would not fail this test, because the binary
/// refuses before the loader is reached.
#[test]
fn traversal_profile_name_is_refused() {
    let home = ProfileHome::new();
    let stderr = assert_refused_with(
        &run_with_initialize(home.command(&["--profile", "../../etc/passwd"])),
        2,
    );
    assert!(
        stderr.contains("not a valid profile name"),
        "the refusal must say the name is invalid: {stderr}"
    );
}

/// A Windows reserved device name is refused at step 0, on every platform.
///
/// `<profile_dir>/NUL.toml` names the NUL device on Windows rather than a file,
/// so a server started on that name would read an empty configuration from the
/// null device. The refusal is unconditional so the same profile name is refused
/// wherever the server runs.
///
/// `nul .toml` is in the set because NT truncates at the first `.` before it
/// strips trailing spaces: the name ends in a letter, yet it still opens the
/// device.
#[test]
fn windows_reserved_device_profile_name_is_refused() {
    let home = ProfileHome::new();
    for (name, device) in [
        ("--profile=NUL", "NUL"),
        ("--profile=com1", "COM1"),
        ("--profile=nul.toml", "NUL"),
        ("--profile=nul ", "NUL"),
        ("--profile=nul .toml", "NUL"),
    ] {
        let stderr = assert_refused_with(&run_with_initialize(home.command(&[name])), 2);
        assert!(
            stderr.contains(&format!(
                "must not be the Windows reserved device name '{device}'"
            )),
            "the refusal for '{name}' must name the device it matched: {stderr}"
        );
    }
}

/// A profile name beginning with `-` is refused at step 0.
///
/// The two-token form never reaches this check: `--profile -x` is a missing
/// value to the parser (`ProfileValueMissing`), which is pinned beside the
/// parser. Only the `=` form carries such a value through to the validator, so
/// that is the form pinned here.
#[test]
fn leading_dash_profile_name_is_refused() {
    let home = ProfileHome::new();
    let stderr = assert_refused_with(&run_with_initialize(home.command(&["--profile=-x"])), 2);
    assert!(
        stderr.contains("must not begin with '-'"),
        "the refusal must state why the name is unusable: {stderr}"
    );
}

/// An unrecognised flag is refused rather than ignored.
#[test]
fn unknown_flag_is_refused() {
    let home = ProfileHome::new();
    let output = run_with_initialize(home.command(&["--profil", "mainnet-prod"]));
    let stderr = assert_refused_with(&output, 2);
    assert!(
        stderr
            .lines()
            .any(|line| line == "Usage: stellar-agent-mcp [OPTIONS]"),
        "the refusal must name the compatibility executable: {stderr}"
    );
    assert!(
        stderr.contains("unrecognised command-line argument"),
        "the refusal must identify the argument class: {stderr}"
    );
    assert!(
        stderr.contains("--profile <NAME>"),
        "the refusal must print the accepted flags: {stderr}"
    );
}

/// `--help` documents the flag and the environment variable, and exits 0.
#[test]
fn help_documents_profile_selection() {
    let home = ProfileHome::new();
    let output = home
        .command(&["--help"])
        .stdin(Stdio::null())
        .output()
        .expect("binary must run");
    assert!(output.status.success(), "--help must exit 0");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(
        stdout.contains("--profile <NAME>"),
        "--help must document the flag: {stdout}"
    );
    assert!(
        stdout.contains("STELLAR_AGENT_PROFILE"),
        "--help must document the environment variable: {stdout}"
    );
    assert!(
        !stdout.contains("Takes no arguments"),
        "--help must not claim the binary takes no arguments: {stdout}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// D6 — the selected name must match the profile's own name
// ─────────────────────────────────────────────────────────────────────────────

/// A profile file copied from another profile refuses to serve under the new
/// name, on a **Noop** profile.
///
/// The engine matters: the name derivation the server uses for per-profile
/// state runs for every engine, but the V1 policy-engine construction — where
/// an engine-coupled version of this check would sit — returns early for Noop.
/// A Noop profile is also what the getting-started flow recommends, so this is
/// the common case rather than an edge one.
#[test]
fn noop_profile_copied_from_another_profile_refuses_to_serve_under_the_new_name() {
    let home = ProfileHome::new();
    // `alice.toml` whose keyring coordinates still name `default`: exactly what
    // copying `default.toml` to `alice.toml` produces.
    home.write_profile(
        "alice",
        &noop_profile_toml(
            "default",
            "stellar:testnet",
            "https://testnet.example.invalid",
        ),
    );

    let stderr = assert_refused(&run_with_initialize(home.command(&["--profile", "alice"])));
    assert!(
        stderr.contains("policy_owner_key_id.service names a different profile"),
        "the refusal must name the offending field: {stderr}"
    );
    assert!(
        !stderr.contains("stellar-agent-owner-default"),
        "the refusal must not repeat the stored service: {stderr}"
    );
    assert!(
        stderr.contains("profile init --profile <name>"),
        "the refusal must name the recovery command: {stderr}"
    );
}

/// A profile whose owner-key coordinate carries no derivable name refuses.
///
/// The approval-store derivation resolves an absent prefix to the literal
/// `default`, so treating it as a match would write another profile's
/// approvals under this one.
#[test]
fn profile_without_a_derivable_owner_key_name_refuses() {
    let home = ProfileHome::new();
    let toml = noop_profile_toml(
        "alice",
        "stellar:testnet",
        "https://testnet.example.invalid",
    )
    .replace("stellar-agent-owner-alice", "hand-written-owner-service");
    home.write_profile("alice", &toml);

    let stderr = assert_refused(&run_with_initialize(home.command(&["--profile", "alice"])));
    assert!(
        stderr.contains("does not carry the 'stellar-agent-owner-' prefix"),
        "the refusal must name the rule policy_owner_key_id.service breaks: {stderr}"
    );
    assert!(
        !stderr.contains("hand-written-owner-service"),
        "the refusal must not repeat the stored service: {stderr}"
    );
}

#[test]
fn environment_variable_never_selects_a_mainnet_profile() {
    let home = ProfileHome::new();
    home.write_profile(
        "mainnet",
        &noop_profile_toml(
            "mainnet",
            "stellar:mainnet",
            "https://mainnet.example.invalid",
        ),
    );
    let mut command = home.command(&[]);
    command.env("STELLAR_AGENT_PROFILE", "mainnet");
    let stderr = assert_refused_with(&run_with_initialize(command), 1);
    assert!(
        stderr.contains("profile.protected_requires_explicit_profile"),
        "{stderr}"
    );
    assert!(stderr.contains("STELLAR_AGENT_PROFILE"), "{stderr}");
    assert!(
        stderr.contains("loads only with `--profile NAME`"),
        "{stderr}"
    );
    assert!(
        stderr.contains("stellar-agent-mcp --profile NAME"),
        "{stderr}"
    );
}

#[test]
fn profile_flag_serves_a_mainnet_profile() {
    let home = ProfileHome::new();
    home.write_profile(
        "mainnet",
        &noop_profile_toml(
            "mainnet",
            "stellar:mainnet",
            "https://mainnet.example.invalid",
        ),
    );
    let mut session = ChildDriver::spawn(home.command(&["--profile", "mainnet"]));
    assert_eq!(session.active_network_passphrase(), MAINNET_PASSPHRASE);
}

#[test]
fn a_mainnet_default_profile_needs_the_flag() {
    let home = ProfileHome::new();
    home.write_profile(
        "default",
        &noop_profile_toml(
            "default",
            "stellar:mainnet",
            "https://mainnet.example.invalid",
        ),
    );
    let stderr = assert_refused_with(&run_with_initialize(home.command(&[])), 1);
    assert!(
        stderr.contains("profile.protected_requires_explicit_profile"),
        "{stderr}"
    );
    assert!(
        stderr.contains("stellar-agent-mcp --profile NAME"),
        "{stderr}"
    );
    let mut session = ChildDriver::spawn(home.command(&["--profile", "default"]));
    assert_eq!(session.active_network_passphrase(), MAINNET_PASSPHRASE);
}

fn protected_testnet_profile_toml(name: &str) -> String {
    noop_profile_toml(name, "stellar:testnet", "https://testnet.example.invalid").replacen(
        "version = 2",
        "version = 3\nprotections = \"mainnet-equivalent\"",
        1,
    )
}

#[test]
fn profile_flag_serves_a_protected_testnet_profile() {
    let home = ProfileHome::new();
    home.write_profile("staging", &protected_testnet_profile_toml("staging"));
    let mut session = ChildDriver::spawn(home.command(&["--profile", "staging"]));
    assert_eq!(session.active_network_passphrase(), TESTNET_PASSPHRASE);
}

#[test]
fn environment_variable_never_selects_a_protected_testnet_profile() {
    let home = ProfileHome::new();
    home.write_profile("staging", &protected_testnet_profile_toml("staging"));
    let mut command = home.command(&[]);
    command.env("STELLAR_AGENT_PROFILE", "staging");
    let stderr = assert_refused_with(&run_with_initialize(command), 1);
    assert!(
        stderr.contains("profile.protected_requires_explicit_profile"),
        "{stderr}"
    );
    assert!(stderr.contains("STELLAR_AGENT_PROFILE"), "{stderr}");
    assert!(
        stderr.contains("stellar-agent-mcp --profile NAME"),
        "{stderr}"
    );
}

#[test]
fn a_protected_testnet_default_profile_needs_the_flag() {
    let home = ProfileHome::new();
    home.write_profile("default", &protected_testnet_profile_toml("default"));
    let stderr = assert_refused_with(&run_with_initialize(home.command(&[])), 1);
    assert!(
        stderr.contains("profile.protected_requires_explicit_profile"),
        "{stderr}"
    );
    assert!(
        stderr.contains("stellar-agent-mcp --profile NAME"),
        "{stderr}"
    );
    let mut session = ChildDriver::spawn(home.command(&["--profile", "default"]));
    assert_eq!(session.active_network_passphrase(), TESTNET_PASSPHRASE);
}

/// Something at the place of the default profile that is no readable file
/// refuses the start. It never selects the first-run testnet profile.
#[test]
fn an_unusable_default_profile_file_refuses_startup() {
    for state in stellar_agent_test_support::profile_fixtures::UnusableDefaultProfile::ALL
        .iter()
        .copied()
    {
        let home = ProfileHome::new();
        state.create(home.dir.path()).unwrap();
        let stderr = assert_refused_with(&run_with_initialize(home.command(&[])), 1);
        assert!(
            stderr.contains("the profile file cannot be read"),
            "{state:?}: {stderr}"
        );
    }
}

/// Trust-root overlays refuse MCP startup on a testnet profile, naming the
/// key.
#[test]
fn trust_root_environment_overlays_refuse_startup_on_testnet() {
    let home = ProfileHome::new();
    home.write_profile(
        "testnet",
        &noop_profile_toml("testnet", "stellar:testnet", "http://127.0.0.1:1"),
    );
    for (variable, value, key) in [
        (
            "STELLAR_AGENT_AUDIT_LOG_PATH",
            "/tmp/overlay-audit.jsonl",
            "audit_log_path",
        ),
        (
            "STELLAR_AGENT_ATTESTATION_KEY_ID",
            "{service=\"x\",account=\"y\"}",
            "attestation_key_id",
        ),
    ] {
        let mut command = home.command(&["--profile", "testnet"]);
        command.env(variable, value);
        let stderr = assert_refused_with(&run_with_initialize(command), 1);
        assert!(
            stderr.contains("profile.non_overlayable_field"),
            "{variable}: {stderr}"
        );
        assert!(stderr.contains(key), "{variable} must name {key}: {stderr}");
    }
}

#[test]
fn protected_environment_overlay_reports_wire_code() {
    let home = ProfileHome::new();
    home.write_profile(
        "mainnet",
        &noop_profile_toml(
            "mainnet",
            "stellar:mainnet",
            "https://mainnet.example.invalid",
        ),
    );
    let mut command = home.command(&["--profile", "mainnet"]);
    command.env("STELLAR_AGENT_RPC_URL", "https://overlay.example.invalid");
    let stderr = assert_refused_with(&run_with_initialize(command), 1);
    assert!(stderr.contains("profile.non_overlayable_field"), "{stderr}");
    assert!(
        stderr.contains("remove it from the environment, the overlay, or the command line"),
        "{stderr}"
    );
}

#[test]
fn provider_attestation_refusal_reports_wire_code() {
    let home = ProfileHome::new();
    let file = noop_profile_toml("mainnet", "stellar:mainnet", "https://primary.example").replacen(
        "version = 2",
        "version = 2\noracle_provider_url = 'https://oracle.example'",
        1,
    );
    home.write_profile("mainnet", &file);
    let stderr = assert_refused_with(
        &run_with_initialize(home.command(&["--profile", "mainnet"])),
        1,
    );
    assert!(
        stderr.contains("validation.provider_attestation_invalid"),
        "{stderr}"
    );
    assert!(stderr.contains("providers.oracle"), "{stderr}");
}

fn key_scope_home(chain: &str, protected_testnet: bool, part: &str) -> ProfileHome {
    let home = ProfileHome::new();
    for name in ["alice", "bob"] {
        let mut document = noop_profile_toml(name, chain, "https://rpc.example")
            .replace(&format!("stellar-agent-attestation-{name}"), part);
        if protected_testnet {
            document = document.replacen(
                "version = 2",
                "version = 3\nprotections = \"mainnet-equivalent\"",
                1,
            );
        }
        home.write_profile(name, &document);
    }
    home
}

#[test]
fn shared_key_entry_refuses_mainnet_startup_with_its_wire_code() {
    for (chain, protected_testnet) in [("stellar:mainnet", false), ("stellar:testnet", true)] {
        let home = key_scope_home(chain, protected_testnet, "shared-entry");
        let trace = home.dir.path().join("init-trace.log");
        let mut command = home.command(&["--profile", "alice"]);
        command
            .env("STELLAR_AGENT_LOG", "info")
            .env("STELLAR_AGENT_TEST_INIT_TRACE", &trace)
            .env("HOME", "/synthetic-home");
        let stderr = assert_refused_with(&run_with_initialize(command), 1);
        for text in ["profile.key_scope_conflict", "attestation_key_id", "bob"] {
            assert!(
                stderr.contains(text),
                "{chain} protected={protected_testnet}: {stderr}"
            );
        }
        // The refusal never repeats the shared keyring coordinate and fires before keyring init.
        assert!(!stderr.contains("shared-entry"), "{stderr}");
        let observed = std::fs::read_to_string(&trace).unwrap_or_default();
        assert!(
            !observed.contains("startup:configuration-admitted"),
            "{chain} protected={protected_testnet} admitted configuration before key-scope refusal: {observed}"
        );
    }
}

#[test]
fn shared_key_entry_warns_and_testnet_startup_answers_initialize() {
    let home = key_scope_home("stellar:testnet", false, "shared-entry");
    let trace = home.dir.path().join("init-trace.log");
    let mut command = home.command(&["--profile", "alice"]);
    command
        .env("STELLAR_AGENT_LOG", "info")
        .env("STELLAR_AGENT_TEST_INIT_TRACE", &trace)
        .env("HOME", "/synthetic-home");
    let output = run_with_initialize(command);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(!output.stdout.is_empty());
    assert!(
        stderr.contains("WARN") && stderr.contains("profile.key_scope"),
        "{stderr}"
    );
    assert!(stderr.contains("attestation_key_id"), "{stderr}");
    assert!(!stderr.contains("shared-entry"), "{stderr}");
    let observed = std::fs::read_to_string(&trace).unwrap_or_default();
    assert!(
        observed.contains("startup:configuration-admitted"),
        "standard testnet control should pass startup key-scope check: {observed}"
    );
}

#[test]
fn startup_diagnostics_omit_shared_scope_and_owner_parts() {
    let part = format!("/synthetic-home/{}HIDDEN_MARKER", "x".repeat(300));
    for kind in ["shared", "scope", "owner"] {
        let home = ProfileHome::new();
        let chain = if kind == "scope" {
            "stellar:testnet"
        } else {
            "stellar:mainnet"
        };
        let mut document = noop_profile_toml("alice", chain, "https://rpc.example");
        match kind {
            "shared" => {
                document = document.replace("stellar-agent-attestation-alice", &part);
                let sibling = noop_profile_toml("bob", chain, "https://rpc.example")
                    .replace("stellar-agent-attestation-bob", &part);
                home.write_profile("bob", &sibling);
            }
            "owner" => {
                document = document.replace(
                    "[policy_owner_key_id]\nservice = \"stellar-agent-owner-alice\"\n\
                     account = \"default\"",
                    &format!(
                        "[policy_owner_key_id]\nservice = \"stellar-agent-owner-alice\"\n\
                        account = \"{part}\""
                    ),
                );
            }
            "scope" => {}
            _ => unreachable!(),
        }
        home.write_profile("alice", &document);
        let mut command = home.command(&["--profile", "alice"]);
        command
            .env("STELLAR_AGENT_LOG", "info")
            .env("HOME", "/synthetic-home");
        if kind == "scope" {
            command.env(
                "STELLAR_AGENT_MCP_SIGNER_DEFAULT",
                format!("{{service=\"{part}\",account=\"init\"}}"),
            );
        }
        let output = run_with_initialize(command);
        let stderr = if kind == "scope" {
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stderr).into_owned()
        } else {
            assert_refused_with(&output, 1)
        };
        // Neither the raw coordinate part nor its redacted form is rendered.
        assert!(stderr.contains("profile.key_scope"), "{kind}: {stderr}");
        assert!(!stderr.contains("<HOME>"), "{kind}: {stderr}");
        assert!(!stderr.contains("synthetic-home"), "{kind}: {stderr}");
        assert!(!stderr.contains("HIDDEN_MARKER"), "{kind}: {stderr}");
        assert!(!stderr.contains(&"x".repeat(128)), "{kind}: {stderr}");
    }
}

#[test]
fn an_invalid_profile_name_is_not_printed_on_stderr() {
    let marker = stellar_agent_test_support::rejected_value::seed_marker();
    let home = ProfileHome::new();
    let output = home
        .command(&["--profile", &format!("{marker}/x")])
        .output()
        .unwrap();
    let stderr = assert_refused_with(&output, 2);
    assert!(!stderr.contains(&marker));
    assert!(stderr.contains("the profile name from --profile is not a valid profile name"));
}

#[test]
fn profile_selection_refusal_logs_omit_credential_markers() {
    let home = ProfileHome::new();
    for args in [vec!["--profile", "CREDMARKER7"], vec!["--CREDMARKER7"]] {
        let output = run_with_initialize(home.command(&args));
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("CREDMARKER7"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("CREDMARKER7"));
    }
}

#[test]
fn profile_selection_mismatch_omits_loaded_and_refusal_names() {
    let home = ProfileHome::new();
    home.write_profile(
        "CREDMARKER7",
        &noop_profile_toml(
            "default",
            "stellar:testnet",
            "https://testnet.example.invalid",
        ),
    );
    let output = run_with_initialize(home.command(&["--profile", "CREDMARKER7"]));
    let stderr = assert_refused(&output);
    assert!(stderr.contains("policy_owner_key_id.service names a different profile"));
    assert!(!stderr.contains("CREDMARKER7"));
    assert!(!stderr.contains("stellar-agent-mcp: profile loaded"));
}

#[test]
fn profile_selection_mainnet_env_refusal_omits_the_requested_name() {
    let home = ProfileHome::new();
    home.write_profile(
        "CREDMARKER7",
        &noop_profile_toml(
            "CREDMARKER7",
            "stellar:mainnet",
            "https://mainnet.example.invalid",
        ),
    );
    let mut command = home.command(&[]);
    command.env("STELLAR_AGENT_PROFILE", "CREDMARKER7");
    let stderr = assert_refused_with(&run_with_initialize(command), 1);
    assert!(stderr.contains("profile.protected_requires_explicit_profile"));
    assert!(stderr.contains("STELLAR_AGENT_PROFILE"));
    assert!(stderr.contains("stellar-agent-mcp --profile NAME"));
    assert!(!stderr.contains("CREDMARKER7"));
}
