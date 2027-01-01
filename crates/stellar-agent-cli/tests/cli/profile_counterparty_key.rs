//! Rotation, cache refresh and listing share the profile's counterparty key
//! reference, and the cache commands open the keyring store that holds it.
#![allow(clippy::unwrap_used, reason = "test assertions")]

use std::sync::Arc;

use crate::v1_ceremony::IsolatedHome;
use stellar_agent_core::profile::schema::{
    KeyringEntryRef, Profile, default_counterparty_cache_dir,
};

/// Opens the keyring store of the binary under `home` in this process.
fn open_keyring_of(home: &IsolatedHome) {
    keyring_core::set_default_store(Arc::new(
        stellar_agent_headless_keyring::store::HeadlessStore::new(
            home.keyring_path(),
            stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                zeroize::Zeroizing::new(home.headless_key()),
            )),
        ),
    ));
}

#[tokio::test]
#[serial_test::serial]
async fn rotation_and_refresh_use_the_same_explicit_reference() {
    use std::time::Duration;
    use stellar_agent_network::counterparty::cache::StellarTomlResolver;
    use stellar_agent_network::counterparty::{CounterpartyResolver as _, resolver_for_profile};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let home = IsolatedHome::new();
    assert!(
        home.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    open_keyring_of(&home);
    let name = "counterparty-rotation";
    let mut profile = Profile::builder_testnet_named(name, "signer", "account", "nonce", "account")
        .with_noop_engine()
        .audit_log_path(home.path().join("audit.jsonl"))
        .build();
    profile.counterparty_cache_key_id = KeyringEntryRef::new("custom-cache", "custom-account");
    stellar_agent_core::profile::loader::save_to_dir(name, &profile, &home.path().join("profiles"))
        .unwrap();
    // The resolver writes into an existing directory; the refresh and
    // warm-up commands create it before they construct the resolver.
    let cache_dir = default_counterparty_cache_dir(name).unwrap();
    // Built before the directory exists, as in a server that starts first.
    let policy_resolver = resolver_for_profile(&profile);
    std::fs::create_dir_all(&cache_dir).unwrap();
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("VERSION = \"2.0.0\"\n"))
        .mount(&server)
        .await;
    let resolver = StellarTomlResolver::with_test_base_url(
        name,
        profile.counterparty_cache_key_id.clone(),
        cache_dir.clone(),
        Duration::from_secs(3600),
        reqwest::Client::new(),
        server.uri(),
    );
    resolver.refresh("counterparty.example").await.unwrap();
    let before =
        stellar_agent_network::keyring::load_hmac_key_32(&profile.counterparty_cache_key_id)
            .unwrap();
    home.run_ok(&["profile", "rotate-counterparty-key", name], &[]);
    let after =
        stellar_agent_network::keyring::load_hmac_key_32(&profile.counterparty_cache_key_id)
            .unwrap();
    assert_ne!(before.as_ref(), after.as_ref());
    assert!(resolver.list_cached().await.unwrap().is_empty());
    resolver.refresh("counterparty.example").await.unwrap();
    let listed = home.run_ok(&["counterparty", "list", "--profile", name], &[]);
    let entries = listed["data"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{listed}");
    assert_eq!(entries[0]["home_domain"], "counterparty.example");
    assert_eq!(policy_resolver.list_cached().await.unwrap().len(), 1);
    std::fs::remove_dir_all(&cache_dir).unwrap();
    assert!(policy_resolver.list_cached().await.unwrap().is_empty());
}

/// Each command that reads the cache key refuses a keyring store that cannot
/// open. Without a cache directory, `list` needs no store and lists nothing;
/// a path that cannot be checked does not count as a missing directory.
/// The domain is invalid, so `refresh` sends no request in any case.
#[test]
#[serial_test::serial]
fn cache_commands_refuse_a_keyring_store_that_cannot_open() {
    let home = IsolatedHome::new();
    let _guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let name = "counterparty-store";
    home.init_profile(name, &["--engine", "noop"]);
    let run = |command: &[&str]| {
        let output = home
            .command(&["counterparty"])
            .args(command)
            .args(["--profile", name])
            .env_remove("STELLAR_AGENT_HEADLESS_KEYRING_KEY")
            .output()
            .unwrap();
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code(), envelope)
    };
    let (code, envelope) = run(&["list"]);
    assert_eq!(code, Some(0), "{envelope}");
    assert_eq!(envelope["data"]["entries"], serde_json::json!([]));
    let cache_dir = default_counterparty_cache_dir(name).unwrap();
    #[cfg(unix)]
    {
        let parent = cache_dir.parent().unwrap();
        std::fs::write(parent, []).unwrap();
        let (code, envelope) = run(&["list"]);
        assert_eq!(code, Some(1), "{envelope}");
        assert_eq!(envelope["error"]["code"], "auth.keyring_config_invalid");
        std::fs::remove_file(parent).unwrap();
    }
    std::fs::create_dir_all(&cache_dir).unwrap();
    for command in [&["refresh", "Not_A_Domain"][..], &["warm-up"], &["list"]] {
        let (code, envelope) = run(command);
        assert_eq!(code, Some(1), "{command:?}: {envelope}");
        assert_eq!(
            envelope["error"]["code"], "auth.keyring_config_invalid",
            "{command:?}: {envelope}"
        );
    }
}

/// Both rotation commands refuse while a refresh holds the cache lock, keep the
/// key and write no key row. Without the lock each of them replaces it and
/// writes one.
#[test]
#[serial_test::serial]
fn both_rotation_commands_refuse_during_a_refresh() {
    use stellar_agent_network::counterparty::lock::CacheLock;
    let home = IsolatedHome::new();
    let _guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let name = "counterparty-locked";
    home.init_profile(name, &["--engine", "noop"]);
    open_keyring_of(&home);
    let key = || {
        stellar_agent_network::keyring::load_hmac_key_32(
            &KeyringEntryRef::default_counterparty_key(name),
        )
        .unwrap()
    };
    let key_rows = || home.audit_rows(name, "keyring_key_written").len();
    let rotations = [
        ["profile", "rotate-counterparty-key", "--profile", name],
        ["counterparty", "rotate-hmac-key", "--profile", name],
    ];
    // The first rotation creates the cache directory and the key.
    home.run_ok(&rotations[0], &[]);
    let lock_path = default_counterparty_cache_dir(name).unwrap().join(".lock");
    for rotation in rotations {
        let before = key();
        let rows_before = key_rows();
        let lock = CacheLock::acquire(&lock_path).unwrap();
        let output = home.command(&rotation).output().unwrap();
        drop(lock);
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(1), "{envelope}");
        assert_eq!(envelope["error"]["code"], "counterparty.writer_locked");
        assert!(*key() == *before, "{rotation:?} keeps the key");
        assert_eq!(key_rows(), rows_before, "{rotation:?} writes no row");
        home.run_ok(&rotation, &[]);
        assert!(*key() != *before, "{rotation:?} replaces the key");
        assert_eq!(key_rows(), rows_before + 1, "{rotation:?} writes one row");
    }
}

/// `list`, `refresh` and `warm-up` refuse each reserved place of the cache key
/// with one code, before the cache directory exists and before the keyring
/// store opens: the store has no key here, so opening it fails with another
/// code. The domain is valid and the refusal comes before any request.
#[test]
#[serial_test::serial]
fn cache_commands_refuse_every_reserved_key_place_first() {
    let home = IsolatedHome::new();
    let _guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let name = "counterparty-reserved";
    for (place, code) in [
        (
            KeyringEntryRef::new("custom", "default-policy-pin"),
            "validation.policy_pin_coordinate",
        ),
        (
            KeyringEntryRef::new(&KeyringEntryRef::default_owner_key(name).service, "second"),
            "validation.key_matches_owner_public_key",
        ),
        (
            KeyringEntryRef::toolset_pin_key(),
            "validation.installation_key_coordinate",
        ),
    ] {
        let mut profile =
            Profile::builder_testnet_named(name, "signer", "account", "nonce", "account")
                .with_noop_engine()
                .audit_log_path(home.path().join("audit.jsonl"))
                .build();
        profile.counterparty_cache_key_id = place;
        stellar_agent_core::profile::loader::save_to_dir(
            name,
            &profile,
            &home.path().join("profiles"),
        )
        .unwrap();
        let cache_dir = default_counterparty_cache_dir(name).unwrap();
        for command in [&["list"][..], &["refresh", "circle.com"], &["warm-up"]] {
            let output = home
                .command(&["counterparty"])
                .args(command)
                .args(["--profile", name])
                .env_remove("STELLAR_AGENT_HEADLESS_KEYRING_KEY")
                .output()
                .unwrap();
            let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(output.status.code(), Some(1), "{command:?}: {envelope}");
            assert_eq!(envelope["error"]["code"], code, "{command:?}: {envelope}");
            assert!(!cache_dir.exists(), "{command:?}");
        }
    }
}

/// `list` compares the cache key with the owner key at the place that the
/// profile names, not only with the one at the default place.
#[test]
#[serial_test::serial]
fn list_refuses_an_owner_key_at_a_custom_place() {
    let home = IsolatedHome::new();
    let _guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    open_keyring_of(&home);
    let name = "counterparty-owner";
    let mut profile = Profile::builder_testnet_named(name, "signer", "account", "nonce", "account")
        .with_noop_engine()
        .audit_log_path(home.path().join("audit.jsonl"))
        .build();
    profile.policy_owner_key_id.account = "second".to_owned();
    stellar_agent_core::profile::loader::save_to_dir(name, &profile, &home.path().join("profiles"))
        .unwrap();
    let cache_key = &profile.counterparty_cache_key_id;
    stellar_agent_network::keyring::rotate_keyring_secret_32(
        &cache_key.service,
        &cache_key.account,
    )
    .unwrap();
    let key = stellar_agent_network::keyring::load_hmac_key_32(cache_key).unwrap();
    let owner = &profile.policy_owner_key_id;
    keyring_core::Entry::new(&owner.service, &owner.account)
        .unwrap()
        .set_password(&stellar_agent_core::profile::owner_key::encode_owner_public_key(&key))
        .unwrap();
    std::fs::create_dir_all(default_counterparty_cache_dir(name).unwrap()).unwrap();
    let output = home
        .command(&["counterparty", "list", "--profile", name])
        .output()
        .unwrap();
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{envelope}");
    assert_eq!(
        envelope["error"]["code"],
        "validation.key_matches_owner_public_key"
    );
}
