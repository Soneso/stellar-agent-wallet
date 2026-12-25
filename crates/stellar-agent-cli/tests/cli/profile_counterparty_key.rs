//! Rotation, cache refresh and listing share the profile's counterparty key
//! reference, and the cache commands open the keyring store that holds it.
#![allow(clippy::unwrap_used, reason = "test assertions")]

use crate::v1_ceremony::IsolatedHome;
use stellar_agent_core::profile::schema::default_counterparty_cache_dir;

#[tokio::test]
#[serial_test::serial]
async fn rotation_and_refresh_use_the_same_explicit_reference() {
    use std::sync::Arc;
    use std::time::Duration;
    use stellar_agent_core::profile::schema::{KeyringEntryRef, Profile};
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
    keyring_core::set_default_store(Arc::new(
        stellar_agent_headless_keyring::store::HeadlessStore::new(
            home.keyring_path(),
            stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                zeroize::Zeroizing::new(home.headless_key()),
            )),
        ),
    ));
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
