//! Dedicated-user command entry points with isolated credentials and an empty audit log.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha256};
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stellar_agent_core::approval::{
    PendingApprovalStore,
    protected_fixtures::{
        ProtectedConsentFixture, SIGNED_CERT_SPKI_SHA256, SIGNED_ORIGIN, policy_body_with_origin,
    },
};
use stellar_agent_core::profile::schema::{policy_pin_entry_ref, protections_enablement_entry_ref};

use crate::support;

const NAME: &str = "main";
const PROTECTION_KEY: [u8; 32] = [9; 32];
/// Driver limit for a run that does not wait for an entry to expire.
const RUN_LIMIT: Duration = Duration::from_secs(30);

fn fixture() -> ProtectedConsentFixture {
    let fixture = ProtectedConsentFixture::new(NAME);
    let profile = fixture.profile();
    let entries = [
        profile.policy_owner_key_id.clone(),
        profile.attestation_key_id.clone(),
        protections_enablement_entry_ref(&profile.policy_window_state_key_id),
        policy_pin_entry_ref(&profile.policy_window_state_key_id),
    ];
    let values: Vec<_> = entries
        .iter()
        .map(|entry| {
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .get_password()
                .unwrap()
        })
        .collect();
    keyring_core::set_default_store(Arc::new(
        stellar_agent_headless_keyring::store::HeadlessStore::new(
            fixture.home().join("headless-keyring/store.keyring"),
            stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                zeroize::Zeroizing::new(PROTECTION_KEY),
            )),
        ),
    ));
    for (entry, value) in entries.iter().zip(values) {
        keyring_core::Entry::new(&entry.service, &entry.account)
            .unwrap()
            .set_password(&value)
            .unwrap();
    }
    let key = &profile.audit_log_hash_chain_key_id;
    keyring_core::Entry::new(&key.service, &key.account)
        .unwrap()
        .set_password(&URL_SAFE_NO_PAD.encode([0xAB; 32]))
        .unwrap();
    std::fs::create_dir_all(fixture.audit_path().parent().unwrap()).unwrap();
    std::fs::write(fixture.audit_path(), "").unwrap();
    crate::approval_fixture::initialize_consent_scope(fixture.profile(), NAME);
    fixture
}

fn command(fixture: &ProtectedConsentFixture) -> Command {
    let mut command = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        fixture.home(),
    )
    .expect("isolated CLI child");
    command
        .env("STELLAR_AGENT_HOME", fixture.home())
        .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
        .env(
            "STELLAR_AGENT_HEADLESS_KEYRING_KEY",
            URL_SAFE_NO_PAD.encode(PROTECTION_KEY),
        )
        .env("STELLAR_AGENT_TEST_PRESENCE_NO_BROWSER", "1")
        .env_remove("STELLAR_AGENT_PROFILE")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");
    command
}

fn tree_hash(fixture: &ProtectedConsentFixture) -> Vec<u8> {
    let mut hash = Sha256::new();
    for (path, entry) in support::tree(fixture.home()) {
        let path = path.as_os_str().as_encoded_bytes();
        hash.update(path.len().to_le_bytes());
        hash.update(path);
        match entry {
            support::TreeEntry::Directory => hash.update([0_u8]),
            support::TreeEntry::Link(target) => {
                hash.update([3_u8]);
                hash.update(target.as_os_str().as_encoded_bytes());
            }
            support::TreeEntry::File(bytes) => {
                hash.update([1_u8]);
                hash.update(bytes.len().to_le_bytes());
                hash.update(bytes);
            }
            support::TreeEntry::Lock { len } => {
                hash.update([2_u8]);
                hash.update(len.to_le_bytes());
            }
        }
    }
    hash.finalize().to_vec()
}

fn stdin_command(
    fixture: &ProtectedConsentFixture,
    verb: &str,
    extra: &[&str],
    body: impl AsRef<[u8]>,
) -> (i32, serde_json::Value, String) {
    let mut child = command(fixture)
        .args(["profile", verb, "--profile", NAME])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_ref())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let json = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("stdout: {:?}; stderr: {stderr}", output.stdout));
    (output.status.code().unwrap(), json, stderr)
}

// A terminal for stdin and stderr preserves enrollment's real TTY check.
// Only the key display needs stdout on the terminal. The serve process receives Ctrl-C after startup.
const TERMINAL_DRIVER: &str = r#"
import errno, json, os, pty, selectors, signal, subprocess, sys, time
master, slave = pty.openpty()
terminal_output = sys.argv[2] != 'pipe'
disconnect = sys.argv[2] == 'disconnect'
if disconnect:
    # Stop the background writer on its first write. Closing earlier can make
    # is_terminal() fail, testing only the refusal of redirected output.
    import fcntl, termios
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    attrs = termios.tcgetattr(slave)
    attrs[3] |= termios.TOSTOP
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
child = subprocess.Popen(sys.argv[3:], stdin=slave,
                         stderr=subprocess.PIPE if disconnect else slave,
                         stdout=slave if terminal_output else subprocess.PIPE,
                         preexec_fn=os.setpgrp if disconnect else None)
os.close(slave)
selector = selectors.DefaultSelector()
selector.register(master, selectors.EVENT_READ, 'stdout' if terminal_output else 'stderr')
if child.stdout:
    selector.register(child.stdout, selectors.EVENT_READ, 'stdout')
if child.stderr:
    selector.register(child.stderr, selectors.EVENT_READ, 'stderr')
streams = {'stderr': bytearray(), 'stdout': bytearray()}
deadline = time.monotonic() + float(sys.argv[1])
signaled = False
stopped = False
while selector.get_map():
    if time.monotonic() > deadline:
        child.kill()
        child.wait()
        raise RuntimeError('terminal command did not finish')
    if disconnect and not stopped:
        pid, status = os.waitpid(child.pid, os.WUNTRACED | os.WNOHANG)
        if pid:
            stopped = os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGTTOU
            if not stopped:
                break
            selector.unregister(master)
            os.close(master)
            child.send_signal(signal.SIGCONT)
    for key, _ in selector.select(0.05):
        try:
            chunk = os.read(key.fd, 65536)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            chunk = b''
        if not chunk:
            selector.unregister(key.fileobj)
        else:
            streams[key.data].extend(chunk)
    if not signaled and b'Protected approval inbox listens' in streams['stderr']:
        time.sleep(0.1)
        child.send_signal(signal.SIGINT)
        signaled = True
if disconnect:
    assert stopped, 'the child did not stop on SIGTTOU before disconnect'
else:
    os.close(master)
print(json.dumps({'code': child.wait(timeout=float(sys.argv[1])), **{k: v.decode() for k, v in streams.items()}}))
"#;

fn ceremony(
    fixture: &ProtectedConsentFixture,
    args: &[&str],
    limit: Duration,
) -> serde_json::Value {
    terminal_run(&command(fixture), args, limit, "pipe")
}

fn terminal_run(binary: &Command, args: &[&str], limit: Duration, mode: &str) -> serde_json::Value {
    let mut driver = Command::new("python3");
    driver
        .args(["-c", TERMINAL_DRIVER])
        .arg(limit.as_secs_f64().to_string())
        .arg(mode)
        .arg(binary.get_program())
        .args(args);
    for (key, value) in binary.get_envs() {
        if let Some(value) = value {
            driver.env(key, value);
        } else {
            driver.env_remove(key);
        }
    }
    let output = driver.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn one_shot_args(id: &str) -> [&str; 6] {
    [
        "approve",
        "--id",
        id,
        "--profile",
        NAME,
        "--open-by-operator",
    ]
}

fn assert_envelope(output: &serde_json::Value, exit: i32, code: Option<&str>) {
    let stdout = output["stdout"].as_str().unwrap();
    assert_eq!(output["code"], exit, "{output}");
    let envelope: serde_json::Value = serde_json::from_str(stdout).unwrap();
    if let Some(code) = code {
        assert_eq!(envelope["error"]["code"], code, "{output}");
    } else {
        assert_eq!(envelope["ok"], true, "{output}");
    }
}

fn assert_ceremony(output: &serde_json::Value, exit: i32, code: Option<&str>) {
    assert_envelope(output, exit, code);
    support::assert_url_output(
        output["stdout"].as_str().unwrap(),
        output["stderr"].as_str().unwrap(),
    );
}

fn assert_refusal_without_url(output: &serde_json::Value, code: &str) {
    assert_envelope(output, 1, Some(code));
    for stream in ["stdout", "stderr"] {
        let text = output[stream].as_str().unwrap();
        assert!(
            !text.contains("http://") && !text.contains("https://"),
            "URL on {stream}: {output}"
        );
    }
}

#[test]
#[serial_test::serial]
fn serve_operator_flag_reaches_the_listener() {
    let fixture = fixture();
    let output = ceremony(
        &fixture,
        &["approve", "serve", "--profile", NAME, "--open-by-operator"],
        RUN_LIMIT,
    );
    assert!(
        !output["stderr"]
            .as_str()
            .unwrap()
            .contains("Browser launch attempted in test mode."),
        "no browser launch"
    );
    assert_ceremony(&output, 0, None);
}

#[test]
#[serial_test::serial]
fn enrollment_operator_flag_reaches_the_listener() {
    let fixture = fixture();
    let output = ceremony(
        &fixture,
        &[
            "approve",
            "credential",
            "enroll",
            "--profile",
            NAME,
            "--open-by-operator",
            "--timeout-seconds",
            "1",
        ],
        RUN_LIMIT,
    );
    assert!(
        !output["stderr"]
            .as_str()
            .unwrap()
            .contains("approval credential enrollment for profile")
    );
    assert!(
        !output["stderr"]
            .as_str()
            .unwrap()
            .contains("Browser launch attempted in test mode."),
        "no browser launch"
    );
    assert_ceremony(&output, 1, Some("approve.credential_enroll_expired"));
}

#[test]
#[serial_test::serial]
fn one_shot_operator_flag_reaches_the_listener() {
    let fixture = fixture();
    // A run that ends at the entry lookup shows how slow this machine is.
    let started = Instant::now();
    let output = ceremony(&fixture, &one_shot_args("pending"), RUN_LIMIT);
    let lookup_run = started.elapsed();
    assert_refusal_without_url(&output, "approval.not_found");
    // Load also slows the steps after the lookup, which only a real entry reaches.
    let lifetime = Duration::from_secs(5) + 4 * lookup_run;
    let entry = fixture.payment(u64::try_from(lifetime.as_millis()).unwrap());
    let expires_at = entry.expires_at_unix_ms;
    stellar_agent_network::keyring::rotate_keyring_secret_32(
        &fixture.profile().policy_window_state_key_id.service,
        &fixture.profile().policy_window_state_key_id.account,
    )
    .unwrap();
    crate::approval_fixture::open_record(NAME, fixture.profile(), &entry);
    let nonce = entry.approval_nonce.clone();
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    store
        .insert(entry, stellar_agent_core::timefmt::now_unix_ms().unwrap())
        .unwrap();
    drop(store);
    let until_expiry = Duration::from_millis(
        expires_at.saturating_sub(stellar_agent_core::timefmt::now_unix_ms().unwrap()),
    );
    let output = ceremony(
        &fixture,
        &one_shot_args(&nonce),
        until_expiry + Duration::from_secs(25),
    );
    // The Private path refuses before any browser launch.
    assert_ceremony(&output, 1, Some("approval.presence_expired"));
}

fn origin_body() -> String {
    let body = policy_body_with_origin(
        NAME,
        "rpc.example.invalid",
        1,
        &[],
        Some((SIGNED_ORIGIN, &SIGNED_CERT_SPKI_SHA256)),
    );
    let mut doc: toml_edit::DocumentMut = body.parse().unwrap();
    doc["mainnet"]
        .as_table_mut()
        .unwrap()
        .remove("approval_credentials");
    doc.to_string()
}

#[test]
#[serial_test::serial]
fn policy_check_stdin_codes_and_tree() {
    let fixture = fixture();
    std::fs::write(fixture.policy_path(), "[").unwrap();
    let local = "version = 1\nscope = 'profile:main'\n[[rules]]\nmatch = { tool = 'stellar_balances', chain = '*' }\ncriteria = []\ndecision = 'allow'\n";
    for (body, origin, exit, signed) in [
        (local.to_owned(), false, 0, false),
        (
            local.replace("version = 1", "version = 2\nsequence = 1"),
            false,
            0,
            false,
        ),
        (
            format!("{local}\n[signature]\nstale = true\n"),
            false,
            0,
            false,
        ),
        (origin_body(), false, 0, true),
        (origin_body(), true, 3, true),
        ("[".into(), false, 65, false),
        (format!("unknown = true\n{local}"), true, 65, false),
        (
            local.replace("profile:main", "profile:foreign"),
            false,
            65,
            false,
        ),
    ] {
        let before = tree_hash(&fixture);
        let (code, envelope, stderr) = stdin_command(
            &fixture,
            "policy-check",
            if origin { &["--origin"] } else { &[] },
            &body,
        );
        assert_eq!(code, exit, "{envelope} {stderr}");
        if exit == 65 {
            let error = stellar_agent_core::policy::v1::validate_unsigned_policy(
                &body,
                NAME,
                &fixture.profile().network_passphrase,
            )
            .unwrap_err();
            assert_eq!(envelope["error"]["code"], error.wire_code());
        } else {
            assert_eq!(envelope["ok"], true);
            assert_eq!(
                envelope["data"],
                serde_json::json!({"valid": true, "signed_origin": signed, "signature_checked": false,
                    "contract_transfer_fee_cap": {"configured_stroops": null,
                        "effective_stroops": null, "status": "required"}})
            );
        }
        assert_eq!(
            tree_hash(&fixture),
            before,
            "policy-check leaves the tree byte-identical"
        );
    }
}

#[test]
#[serial_test::serial]
fn apply_fragment_stdin_applies_and_refuses() {
    let fixture = fixture();
    let (code, envelope, stderr) = stdin_command(
        &fixture,
        "apply-fragment",
        &[],
        "oracle_provider_url = 'https://oracle.example.invalid'\n\
         [providers.primary]\noperator = 'primary'\nhost = 'rpc.example.invalid'\n\
         [providers.oracle]\noperator = 'oracle'\nhost = 'oracle.example.invalid'\n\
         independent_of_primary = true\n",
    );
    assert_eq!(code, 0, "{envelope} {stderr}");
    assert_eq!(envelope["data"]["applied"], true);
    assert_eq!(stderr, "credential-roles:\n");
    let profile = std::fs::read_to_string(fixture.home().join("profiles/main.toml")).unwrap();
    assert!(profile.contains("https://oracle.example.invalid"));
    let before = tree_hash(&fixture);
    let (code, envelope, stderr) =
        stdin_command(&fixture, "apply-fragment", &[], "rpc_url = 'protected'");
    assert_eq!(code, 65);
    assert_eq!(envelope["error"]["code"], "profile.fragment_key_refused");
    assert_eq!(stderr, "refused: profile.fragment_key_refused\n");
    let (code, envelope, _) = stdin_command(&fixture, "apply-fragment", &[], b"\xff");
    assert_eq!(code, 1);
    assert_eq!(envelope["error"]["code"], "profile.fragment_io_failed");
    assert_eq!(
        envelope["error"]["message"],
        "The profile fragment cannot be read or persisted: invalid data."
    );
    assert_eq!(
        tree_hash(&fixture),
        before,
        "refused fragment leaves the tree byte-identical"
    );
}

#[test]
#[serial_test::serial]
fn signed_origin_refuses_every_operator_form_before_effects() {
    let mut fixture = fixture();
    fixture.sign_signed_origin_policy(
        &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
        &SIGNED_CERT_SPKI_SHA256,
    );
    let signed = std::fs::read_to_string(fixture.policy_path()).unwrap();
    for body in [origin_body(), signed] {
        std::fs::write(fixture.policy_path(), body).unwrap();
        let before = tree_hash(&fixture);
        for args in [
            vec!["approve", "serve", "--profile", NAME, "--open-by-operator"],
            vec![
                "approve",
                "credential",
                "enroll",
                "--profile",
                NAME,
                "--open-by-operator",
            ],
            one_shot_args("pending").to_vec(),
        ] {
            let output = ceremony(&fixture, &args, RUN_LIMIT);
            assert_refusal_without_url(&output, "approval.origin_signed_remote");
            assert!(
                !output["stderr"]
                    .as_str()
                    .unwrap()
                    .contains("Create the passkey"),
                "{output}"
            );
            assert_eq!(
                tree_hash(&fixture),
                before,
                "guard precedes ceremony effects: {args:?}"
            );
        }
    }
}

#[test]
fn generate_key_shows_fresh_matching_keys_on_a_terminal() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let generate = || {
        let binary = super::tx_receipt_clear_integration::command(home.path(), &[]);
        let output = terminal_run(
            &binary,
            &["accounts", "generate-key"],
            RUN_LIMIT,
            "terminal",
        );
        assert_eq!(output["code"], 0);
        let mut lines = output["stdout"].as_str().unwrap().lines();
        let address = lines
            .next()
            .unwrap()
            .strip_prefix("Account address: ")
            .unwrap();
        let secret = lines.next().unwrap().strip_prefix("Secret key: ").unwrap();
        let seed = stellar_strkey::ed25519::PrivateKey::from_string(secret).unwrap();
        let public = ed25519_dalek::SigningKey::from_bytes(&seed.0).verifying_key();
        assert_eq!(
            stellar_strkey::ed25519::PublicKey::from_string(address)
                .unwrap()
                .0,
            public.to_bytes()
        );
        assert_eq!(lines.next(), Some(""));
        assert!(lines.next().unwrap().contains("password manager"));
        assert!(lines.next().unwrap().contains("first XLM"));
        address.to_owned()
    };
    assert_ne!(generate(), generate());
}

#[test]
fn generate_key_fails_when_the_terminal_disconnects_during_output() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let binary = super::tx_receipt_clear_integration::command(home.path(), &[]);
    let run = |mode| terminal_run(&binary, &["accounts", "generate-key"], RUN_LIMIT, mode);
    // A terminal-required refusal also writes to stdout and would report the same
    // write failure after disconnect. First rule it out with the terminal intact.
    assert_eq!(run("terminal")["code"], 0);
    let output = run("disconnect");
    assert_eq!(output["code"], 1);
    assert!(output["stdout"].as_str().unwrap().is_empty());
    assert!(
        output["stderr"]
            .as_str()
            .unwrap()
            .starts_with("stellar-agent: writing the command output failed: ")
    );
}
