//! Key-scope refusals retain their wire code across CLI rendering paths.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use std::path::Path;
use stellar_agent_core::profile::{
    ProtectionSetting,
    schema::{KeyringEntryRef, PrimaryProviderRecord, Profile},
};

const ACCOUNT: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

/// Builds a sandbox with sibling profiles `alice` and `bob` sharing `alice`'s
/// attestation coordinate under posture `0` (standard testnet), `1` (protected
/// testnet v3), or `2` (mainnet).
fn shared_home(posture: u8) -> stellar_agent_test_support::sandbox::StateSandbox {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    for name in ["alice", "bob"] {
        let signer = KeyringEntryRef::default_signer(name);
        let nonce = KeyringEntryRef::default_nonce(name);
        let mut profile = match posture {
            2 => Profile::builder_mainnet_named(
                name,
                "https://rpc.example",
                &signer.service,
                &signer.account,
                &nonce.service,
                &nonce.account,
            ),
            1 => Profile::builder_testnet_named(
                name,
                &signer.service,
                &signer.account,
                &nonce.service,
                &nonce.account,
            )
            .rpc_url("https://rpc.example")
            .primary_provider(PrimaryProviderRecord::new("primary-op", "rpc.example"))
            .protections(ProtectionSetting::MainnetEquivalent),
            _ => Profile::builder_testnet_named(
                name,
                &signer.service,
                &signer.account,
                &nonce.service,
                &nonce.account,
            ),
        }
        .with_noop_engine()
        .audit_log_path(home.path().join(format!("{name}.jsonl")))
        .build();
        profile.attestation_key_id = KeyringEntryRef::default_attestation_key("alice");
        stellar_agent_core::profile::loader::save_to_dir(
            name,
            &profile,
            &home.path().join("profiles"),
        )
        .unwrap();
    }
    home
}

fn run(home: &Path, args: &[&str]) -> (i32, serde_json::Value, String) {
    let output = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home,
    )
    .expect("isolated CLI child")
    .args(args)
    .env("STELLAR_AGENT_HOME", home)
    .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
    .env(
        "STELLAR_AGENT_HEADLESS_KEYRING_KEY",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    )
    .env("STELLAR_AGENT_LOG", "info")
    .env_remove("STELLAR_AGENT_PROFILE")
    .env_remove("STELLAR_AGENT_RPC_URL")
    .output()
    .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let value =
        serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text} {stderr}"));
    (output.status.code().unwrap(), value, stderr)
}

#[test]
fn shared_entry_refusal_reaches_typed_and_raw_envelopes() {
    for posture in [1u8, 2u8] {
        let home = shared_home(posture);
        for args in [
            vec![
                "profile",
                "reset-window-state",
                "alice",
                "--reason",
                "repair",
            ],
            vec![
                "trustline",
                "--profile",
                "alice",
                "--from",
                ACCOUNT,
                "--asset",
                "USDC",
            ],
        ] {
            let (code, value, stderr) = run(home.path(), &args);
            assert_eq!(code, 1, "posture={posture}: {value} {stderr}");
            assert_eq!(
                value["error"]["code"], "profile.key_scope_conflict",
                "posture={posture}: {value}"
            );
            let message = value["error"]["message"].as_str().unwrap();
            // The refusal names the field, the sibling and the recovery, never
            // the shared keyring coordinate.
            assert_eq!(
                message,
                "profile 'alice': its entry for attestation_key_id is also named by profile 'bob' as \
                 attestation_key_id; correct that profile's file, this entry is the default for this \
                 profile's name"
            );
            assert!(
                !message.contains("stellar-agent-attestation-alice"),
                "{message}"
            );
        }
    }
}

#[test]
fn protected_testnet_rotation_refuses_before_keyring_mutation() {
    // 1. Fresh sandbox: refusal occurs before headless-keyring registration or store creation.
    let home = shared_home(1);
    let keyring_dir = home.path().join("headless-keyring");
    let store_file = keyring_dir.join("store.keyring");
    assert!(!keyring_dir.exists());
    let (code, value, stderr) = run(
        home.path(),
        &["profile", "rotate-counterparty-key", "alice"],
    );
    assert!(
        !keyring_dir.exists() && !store_file.exists(),
        "protected key-scope refusal must not create headless-keyring storage: {value} {stderr}"
    );
    assert!(
        !stderr.contains("headless_keyring.store_registered"),
        "protected key-scope refusal must precede headless keyring initialization: {stderr}"
    );
    assert_eq!(code, 1, "{value} {stderr}");
    assert_eq!(
        value["error"]["code"], "profile.key_scope_conflict",
        "{value}"
    );
    assert!(
        !home.path().join("alice.jsonl").exists(),
        "protected key-scope refusal must not emit audit rows"
    );

    // 2. Pre-existing headless-keyring store: refusal leaves store.keyring byte-identical.
    let seeded_home = shared_home(1);
    let clean_signer = KeyringEntryRef::default_signer("clean");
    let clean_nonce = KeyringEntryRef::default_nonce("clean");
    let clean_profile = Profile::builder_testnet_named(
        "clean",
        &clean_signer.service,
        &clean_signer.account,
        &clean_nonce.service,
        &clean_nonce.account,
    )
    .with_noop_engine()
    .audit_log_path(seeded_home.path().join("clean.jsonl"))
    .build();
    stellar_agent_core::profile::loader::save_to_dir(
        "clean",
        &clean_profile,
        &seeded_home.path().join("profiles"),
    )
    .unwrap();
    let (seed_code, seed_value, seed_stderr) = run(
        seeded_home.path(),
        &["profile", "rotate-counterparty-key", "clean"],
    );
    assert_eq!(seed_code, 0, "{seed_value} {seed_stderr}");
    let seeded_store = seeded_home
        .path()
        .join("headless-keyring")
        .join("store.keyring");
    assert!(
        seeded_store.is_file(),
        "positive control: headless backend writes headless-keyring/store.keyring"
    );
    let before = std::fs::read(&seeded_store).unwrap();
    assert!(!before.is_empty());

    let (code, value, stderr) = run(
        seeded_home.path(),
        &["profile", "rotate-counterparty-key", "alice"],
    );
    assert_eq!(
        std::fs::read(&seeded_store).unwrap(),
        before,
        "protected key-scope refusal must not mutate existing headless-keyring/store.keyring: {value} {stderr}"
    );
    assert!(
        !stderr.contains("headless_keyring.store_registered"),
        "protected key-scope refusal must precede headless keyring initialization: {stderr}"
    );
    assert_eq!(code, 1, "{value} {stderr}");
    assert_eq!(
        value["error"]["code"], "profile.key_scope_conflict",
        "{value}"
    );
    assert!(
        !seeded_home.path().join("alice.jsonl").exists(),
        "protected key-scope refusal must not emit audit rows"
    );
}

#[test]
fn profile_show_displays_a_mainnet_document_with_a_shared_entry() {
    for posture in [1u8, 2u8] {
        let home = shared_home(posture);
        let (code, value, stderr) = run(home.path(), &["profile", "show", "alice"]);
        assert_eq!(code, 0, "posture={posture}: {value} {stderr}");
        assert_eq!(value["ok"], true);
    }
}

#[test]
fn testnet_rotation_runs_with_the_key_scope_warning() {
    let home = shared_home(0);
    let (code, value, stderr) = run(
        home.path(),
        &["profile", "rotate-counterparty-key", "alice"],
    );
    assert_eq!(code, 0, "{value} {stderr}");
    assert_eq!(value["ok"], true);
    assert!(stderr.contains("profile.key_scope"), "{stderr}");
    assert!(stderr.contains("attestation_key_id"), "{stderr}");
    assert!(
        stderr.contains("headless_keyring.store_registered"),
        "standard testnet rotation initializes headless keyring: {stderr}"
    );
    assert!(
        home.path()
            .join("headless-keyring")
            .join("store.keyring")
            .is_file(),
        "standard testnet rotation writes headless-keyring/store.keyring"
    );
}
