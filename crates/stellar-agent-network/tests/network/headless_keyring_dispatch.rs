//! `init_platform_keyring_store` headless-backend dispatch.
//!
//! These integration tests use test-only `std::env::set_var` calls.
//! The integration target permits local `unsafe_code` allowances; the library
//! crate carries `#![forbid(unsafe_code)]`, which cannot be locally overridden.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only; panics acceptable in unit tests"
)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serial_test::serial;
use stellar_agent_core::error::ErrorCategory;
use stellar_agent_core::profile::schema::KeyringEntryRef;
use stellar_agent_network::init_platform_keyring_store;

/// RAII env-var guard; `#[serial]` on every test using it prevents
/// concurrent env access.
struct EnvGuard {
    vars: Vec<String>,
}
impl EnvGuard {
    #[allow(
        unsafe_code,
        reason = "test-only env mutation; #[serial] prevents concurrent access"
    )]
    fn set(pairs: &[(&str, &str)]) -> Self {
        let vars = pairs.iter().map(|(k, _)| (*k).to_owned()).collect();
        for (k, v) in pairs {
            // SAFETY: serialised by #[serial]; no concurrent env access.
            unsafe {
                std::env::set_var(k, v);
            }
        }
        Self { vars }
    }
}
impl Drop for EnvGuard {
    #[allow(unsafe_code, reason = "test-only env cleanup")]
    fn drop(&mut self) {
        for v in &self.vars {
            // SAFETY: same as set(); serialised by #[serial].
            unsafe {
                std::env::remove_var(v);
            }
        }
    }
}

/// `init_platform_keyring_store` dispatches to the headless store — not the
/// platform store — when `STELLAR_AGENT_KEYRING_BACKEND` is set, proven by a
/// real write+read round trip against the SAME `KeyringEntryRef` coordinate
/// every existing enroll/rotate/sign call site uses (`keyring_core::Entry::new`
/// unchanged).
#[test]
#[serial]
fn init_platform_keyring_store_dispatches_to_headless_env_backend() {
    let _store = stellar_agent_test_support::keyring_mock::DefaultStoreGuard::cleared();
    let dir = tempfile::tempdir().expect("tmp dir");
    stellar_agent_test_support::sandbox::mark_sandbox(dir.path()).unwrap();
    let key = URL_SAFE_NO_PAD.encode([0x33u8; 32]);
    let _guard = EnvGuard::set(&[
        (
            stellar_agent_headless_keyring::BACKEND_ENV_VAR,
            "headless-env",
        ),
        (stellar_agent_headless_keyring::ENV_KEY_VAR, key.as_str()),
        (
            "STELLAR_AGENT_HOME",
            dir.path().to_str().expect("utf8 path"),
        ),
    ]);

    init_platform_keyring_store().expect("headless dispatch must succeed");

    let entry_ref = KeyringEntryRef::new("stellar-agent-headless-dispatch-test", "default");
    let entry = keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
        .expect("entry construction");
    entry.set_password("dispatch-test-value").expect("set");
    assert_eq!(entry.get_password().expect("get"), "dispatch-test-value");

    // The write landed in the headless store's file, not any platform
    // credential store — proof the dispatch actually happened rather than
    // the platform store coincidentally being registered already.
    let on_disk =
        std::fs::read_to_string(dir.path().join("headless-keyring").join("store.keyring"))
            .expect("headless keyring file must exist on disk");
    assert!(on_disk.contains("headless-env"));
}

/// The active backend follows `STELLAR_AGENT_KEYRING_BACKEND` when no headless
/// store is registered; `require_platform_keyring` refuses every value but the
/// platform keyring with `network.mainnet_keyring_backend_unsupported` for
/// protected profiles and accepts standard profiles.
#[test]
#[serial]
fn the_requested_backend_is_the_active_backend_and_only_the_platform_serves_protected_profiles() {
    use stellar_agent_core::profile::{ProtectionSetting, schema::Profile};
    use stellar_agent_network::keyring::{KeyringBackend, active_keyring_backend};
    use stellar_agent_network::mainnet::audit_readiness::require_platform_keyring;

    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

    let mainnet = Profile::builder_mainnet_named(
        "backend-mainnet",
        "https://rpc.example.invalid",
        "s",
        "a",
        "n",
        "a",
    )
    .build()
    .protection_requirements();
    let protected_testnet =
        Profile::builder_testnet_named("backend-protected-testnet", "s", "a", "n", "a")
            .protections(ProtectionSetting::MainnetEquivalent)
            .build()
            .protection_requirements();
    let standard_testnet =
        Profile::builder_testnet_named("backend-standard-testnet", "s", "a", "n", "a")
            .build()
            .protection_requirements();
    assert!(mainnet.is_protected());
    assert!(protected_testnet.is_protected());
    assert!(!standard_testnet.is_protected());

    stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
    assert_eq!(active_keyring_backend(), KeyringBackend::Platform);
    require_platform_keyring(mainnet).expect("the platform keyring serves mainnet");
    require_platform_keyring(protected_testnet)
        .expect("the platform keyring serves protected testnet");
    require_platform_keyring(standard_testnet)
        .expect("the platform keyring serves standard testnet");

    for (requested, expected) in [
        ("headless-env", KeyringBackend::HeadlessEnv),
        ("headless-dpapi", KeyringBackend::HeadlessDpapi),
        ("not-a-real-backend", KeyringBackend::Unrecognized),
    ] {
        let _guard = EnvGuard::set(&[(stellar_agent_headless_keyring::BACKEND_ENV_VAR, requested)]);
        assert_eq!(active_keyring_backend(), expected, "{requested}");
        for (label, requirements) in [
            ("mainnet", mainnet),
            ("protected-testnet", protected_testnet),
        ] {
            let err = require_platform_keyring(requirements).unwrap_err();
            assert_eq!(
                err.code(),
                "network.mainnet_keyring_backend_unsupported",
                "{requested} ({label})"
            );
            assert!(
                err.message().contains(expected.label()),
                "{requested} ({label}): {err}"
            );
        }
        require_platform_keyring(standard_testnet)
            .expect("a headless backend serves standard testnet");
    }
    assert_eq!(active_keyring_backend(), KeyringBackend::Platform);
}

/// A registered headless store is the active backend even after
/// `STELLAR_AGENT_KEYRING_BACKEND` is gone from the environment.
#[test]
#[serial]
fn a_registered_headless_store_stays_the_active_backend() {
    let _store = stellar_agent_test_support::keyring_mock::DefaultStoreGuard::cleared();
    use stellar_agent_network::keyring::{KeyringBackend, active_keyring_backend};

    let dir = tempfile::tempdir().expect("tmp dir");
    stellar_agent_test_support::sandbox::mark_sandbox(dir.path()).unwrap();
    let key = URL_SAFE_NO_PAD.encode([0x34u8; 32]);
    {
        let _guard = EnvGuard::set(&[
            (
                stellar_agent_headless_keyring::BACKEND_ENV_VAR,
                "headless-env",
            ),
            (stellar_agent_headless_keyring::ENV_KEY_VAR, key.as_str()),
            (
                "STELLAR_AGENT_HOME",
                dir.path().to_str().expect("utf8 path"),
            ),
        ]);
        init_platform_keyring_store().expect("headless dispatch must succeed");
    }
    assert!(
        stellar_agent_headless_keyring::requested_backend().is_none(),
        "the guard removed the variable"
    );
    assert_eq!(active_keyring_backend(), KeyringBackend::HeadlessEnv);
    stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
    assert_eq!(active_keyring_backend(), KeyringBackend::Platform);
}

/// An unrecognized `STELLAR_AGENT_KEYRING_BACKEND` value refuses as a
/// configuration fault naming the variable. It never falls back to the
/// platform keyring.
#[test]
#[serial]
fn init_platform_keyring_store_refuses_unknown_backend_without_fallback() {
    let _store = stellar_agent_test_support::keyring_mock::DefaultStoreGuard::cleared();
    let _guard = EnvGuard::set(&[(
        stellar_agent_headless_keyring::BACKEND_ENV_VAR,
        "not-a-real-backend",
    )]);

    let err = init_platform_keyring_store().unwrap_err();
    assert_eq!(err.category(), ErrorCategory::Auth);
    assert_eq!(err.code(), "auth.keyring_platform_error");
    assert!(
        err.message()
            .contains(stellar_agent_headless_keyring::BACKEND_ENV_VAR),
        "{err}"
    );
}

/// A padded `headless-env` key refuses as a configuration fault that names
/// the padding, and the message never repeats the key.
#[test]
#[serial]
fn init_platform_keyring_store_refuses_a_padded_key_as_a_configuration_fault() {
    let _store = stellar_agent_test_support::keyring_mock::DefaultStoreGuard::cleared();
    let padded = base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]);
    assert!(padded.ends_with('='));
    let _guard = EnvGuard::set(&[
        (
            stellar_agent_headless_keyring::BACKEND_ENV_VAR,
            "headless-env",
        ),
        (stellar_agent_headless_keyring::ENV_KEY_VAR, padded.as_str()),
    ]);

    let err = init_platform_keyring_store().unwrap_err();
    assert_eq!(err.code(), "auth.keyring_config_invalid");
    let message = err.message();
    assert!(
        message.starts_with("headless keyring configuration is invalid: "),
        "{message}"
    );
    assert!(
        message.contains("value has base64 padding; use URL-safe base64 without padding"),
        "{message}"
    );
    assert!(
        message.contains(stellar_agent_headless_keyring::ENV_KEY_VAR),
        "{message}"
    );
    assert!(!message.contains(padded.trim_end_matches('=')), "{message}");
}
