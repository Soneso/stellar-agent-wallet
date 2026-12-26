//! A keyring store in an encrypted file, for hosts without a usable platform
//! keyring.
//!
//! Windows Credential Manager needs an interactive logon, which a service, an
//! SSH session or a scheduled task does not have. An operator selects this store
//! there with [`BACKEND_ENV_VAR`]. It replaces the platform store for the
//! process, behind the same `keyring_core` entries.
//!
//! # What protects the secrets
//!
//! | Value | Who can read the secrets |
//! |-------|--------------------------|
//! | `headless-env` | whoever can read [`ENV_KEY_VAR`] and the file |
//! | `headless-dpapi`, Windows only | a process of the same Windows user that can reach the user's DPAPI master key |
//!
//! Each value is sealed for its service and account, so a changed value, or one
//! moved to another entry, does not open. The exception is a DPAPI value from
//! before this binding, until a read seals it again; see [`crypto`].
//!
//! The store cannot detect that someone restored an older copy of the file.
//! Together with a truncated audit log, that copy would look consistent.
//! `require_platform_keyring` in `stellar-agent-network` therefore refuses this
//! store for a protected profile.
//!
//! # Failures
//!
//! [`requested_backend`] refuses a backend name that is not valid Unicode.
//! [`init_headless_store`] refuses a backend that is unknown or not available on
//! this system, and a missing or malformed key for `headless-env`. The caller must
//! refuse the operation then, so that no secret goes to the platform keyring
//! instead.
//!
//! A well-formed but wrong key shows only when an entry fails to open.

pub mod crypto;
pub mod store;

use std::env::VarError;
use std::path::PathBuf;
use std::sync::Arc;

use zeroize::Zeroizing;

use crypto::ProtectionMode;
use store::HeadlessStore;

/// The environment variable that selects this store, with the value
/// `headless-env` or `headless-dpapi`. When it is unset, the platform keyring is
/// used.
pub const BACKEND_ENV_VAR: &str = "STELLAR_AGENT_KEYRING_BACKEND";

/// The environment variable with the 32-byte key of `headless-env`, in URL-safe
/// base64 without padding.
pub const ENV_KEY_VAR: &str = "STELLAR_AGENT_HEADLESS_KEYRING_KEY";

/// Why [`init_headless_store`] registered no store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HeadlessKeyringInitError {
    /// The backend is neither `headless-env` nor `headless-dpapi`, or its name is not
    /// valid Unicode. The value is not repeated.
    #[error("STELLAR_AGENT_KEYRING_BACKEND must be \"headless-env\" or \"headless-dpapi\"")]
    UnknownBackend,
    /// `headless-dpapi` was selected on another system than Windows.
    #[error("headless-dpapi is only available on Windows")]
    DpapiUnsupportedPlatform,
    /// The key is missing or malformed. The text names the cause, never the value.
    #[error("{ENV_KEY_VAR}: {0}")]
    InvalidEnvKey(&'static str),
    /// The user's data directory could not be determined.
    #[error(
        "could not determine the OS-conventional state directory for the headless keyring store"
    )]
    StateDirUnavailable,
}

/// Returns the value of [`BACKEND_ENV_VAR`], or `None` when it is unset and the
/// platform keyring applies.
///
/// Only the environment selects the store, because `profile init` opens it before
/// a profile exists.
///
/// The name is not checked here; [`init_headless_store`] does that.
///
/// # Errors
///
/// [`HeadlessKeyringInitError::UnknownBackend`] when the value is not valid
/// Unicode. The caller must refuse then and not use the platform keyring.
pub fn requested_backend() -> Result<Option<String>, HeadlessKeyringInitError> {
    match std::env::var(BACKEND_ENV_VAR) {
        Ok(backend) => Ok(Some(backend)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(HeadlessKeyringInitError::UnknownBackend),
    }
}

/// Returns `headless-env` or `headless-dpapi` when the process's keyring store is
/// a [`HeadlessStore`], and `None` otherwise.
///
/// It reads the registered store, so a later change of [`BACKEND_ENV_VAR`] has no
/// effect on it.
#[must_use]
pub fn registered_backend() -> Option<&'static str> {
    let store = keyring_core::get_default_store()?;
    store
        .as_any()
        .downcast_ref::<HeadlessStore>()
        .map(HeadlessStore::backend_label)
}

/// Registers this store as the process's keyring store.
///
/// All profiles of the user share one file, as they share one platform keyring.
/// Only the pair of service and account keeps their entries apart, so two profiles
/// must not configure the same pair.
///
/// The caller must refuse the operation on an error and not register the
/// platform store instead. After an error the registered store is unchanged.
///
/// The new store replaces the process's current one. An entry built before keeps
/// its old store and key, so initialize before building entries.
///
/// The key's local copies are wiped, but the environment variable stays set for
/// the life of the process.
///
/// # Errors
///
/// [`HeadlessKeyringInitError`] when `backend` is unknown or not available on
/// this system, the key is missing or malformed, or the data directory cannot be
/// determined. The file is not opened here, so damage to it is not reported.
pub fn init_headless_store(backend: &str) -> Result<(), HeadlessKeyringInitError> {
    let mode = match backend {
        "headless-env" => {
            let raw = Zeroizing::new(std::env::var(ENV_KEY_VAR).map_err(|error| {
                HeadlessKeyringInitError::InvalidEnvKey(match error {
                    VarError::NotPresent => "environment variable is not set",
                    VarError::NotUnicode(_) => "environment variable is not valid Unicode",
                })
            })?);
            let key =
                crypto::parse_env_key(&raw).map_err(HeadlessKeyringInitError::InvalidEnvKey)?;
            ProtectionMode::EnvKey(Arc::new(key))
        }
        "headless-dpapi" => {
            if cfg!(not(target_os = "windows")) {
                return Err(HeadlessKeyringInitError::DpapiUnsupportedPlatform);
            }
            ProtectionMode::Dpapi
        }
        _ => return Err(HeadlessKeyringInitError::UnknownBackend),
    };

    let path = headless_keyring_path()?;
    let store: Arc<keyring_core::CredentialStore> =
        Arc::new(HeadlessStore::new(path, mode.clone()));
    keyring_core::set_default_store(store);

    tracing::info!(
        target: "headless_keyring",
        event = "headless_keyring.store_registered",
        backend = mode.label(),
        "headless keyring store registered as process default"
    );
    Ok(())
}

/// The store file, `<data root>/headless-keyring/store.keyring`.
///
/// A test build requires `STELLAR_AGENT_HOME` to name a marked sandbox, so a
/// test cannot reach the real store.
fn headless_keyring_path() -> Result<PathBuf, HeadlessKeyringInitError> {
    #[cfg(any(test, feature = "test-helpers"))]
    let root = std::env::var_os("STELLAR_AGENT_HOME")
        .map(PathBuf::from)
        .filter(|path| marked_sandbox(path))
        .ok_or(HeadlessKeyringInitError::StateDirUnavailable)?;
    #[cfg(not(any(test, feature = "test-helpers")))]
    let root = canonical_data_root()?;
    Ok(root.join("headless-keyring").join("store.keyring"))
}

#[cfg(any(test, feature = "test-helpers"))]
fn marked_sandbox(path: &std::path::Path) -> bool {
    let regular = |path: &std::path::Path, directory: bool| {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                return false;
            }
        }
        !meta.file_type().is_symlink()
            && if directory {
                meta.is_dir()
            } else {
                meta.is_file()
            }
    };
    path.is_absolute()
        && !path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
        && regular(path, true)
        && regular(&path.join(".stellar-agent-test-sandbox"), false)
}

/// The data root of `stellar_agent_core::profile::schema::canonical_data_root`.
///
/// The derivation is repeated so that this crate does not depend on core. Both
/// must stay equal, and a unit test compares the call.
#[cfg(not(any(test, feature = "test-helpers")))]
fn canonical_data_root() -> Result<PathBuf, HeadlessKeyringInitError> {
    directories::ProjectDirs::from("", "Soneso", "stellar-agent")
        .map(|dirs| dirs.data_local_dir().to_path_buf())
        .ok_or(HeadlessKeyringInitError::StateDirUnavailable)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serial_test::serial;
    use stellar_agent_test_support::env_guard::{ScopedEnvVar, non_unicode_value};

    use super::*;

    #[test]
    #[serial]
    fn isolated_headless_path_requires_a_marked_sandbox() {
        use stellar_agent_test_support::sandbox::mark_sandbox;
        let temporary = tempfile::tempdir().unwrap();
        let _unset = EnvGuard::unset(&["STELLAR_AGENT_HOME"]);
        assert!(headless_keyring_path().is_err());
        for value in [
            std::ffi::OsStr::new("relative"),
            temporary.path().as_os_str(),
        ] {
            let _env = ScopedEnvVar::new("STELLAR_AGENT_HOME", Some(value));
            assert!(
                headless_keyring_path().is_err(),
                "unmarked headless root must refuse"
            );
        }
        mark_sandbox(temporary.path()).unwrap();
        let _env = ScopedEnvVar::new("STELLAR_AGENT_HOME", Some(temporary.path().as_os_str()));
        assert_eq!(
            headless_keyring_path().unwrap(),
            temporary.path().join("headless-keyring/store.keyring")
        );
        std::fs::create_dir(temporary.path().join("child")).unwrap();
        let traversal = temporary.path().join("child/..");
        let _env = ScopedEnvVar::new("STELLAR_AGENT_HOME", Some(traversal.as_os_str()));
        assert!(headless_keyring_path().is_err());
        #[cfg(unix)]
        {
            let links = tempfile::tempdir().unwrap();
            let link = links.path().join("root");
            std::os::unix::fs::symlink(temporary.path(), &link).unwrap();
            let _env = ScopedEnvVar::new("STELLAR_AGENT_HOME", Some(link.as_os_str()));
            assert!(headless_keyring_path().is_err());
            std::os::unix::fs::symlink(
                temporary.path().join(".stellar-agent-test-sandbox"),
                links.path().join(".stellar-agent-test-sandbox"),
            )
            .unwrap();
            let _env = ScopedEnvVar::new("STELLAR_AGENT_HOME", Some(links.path().as_os_str()));
            assert!(headless_keyring_path().is_err());
        }
    }

    #[test]
    fn unknown_backend_marker_is_not_echoed() {
        let error = init_headless_store("CREDMARKER7").unwrap_err();
        assert!(matches!(error, HeadlessKeyringInitError::UnknownBackend));
        stellar_agent_test_support::rejected_value::assert_no_marker(&error, "CREDMARKER7");
        assert_eq!(
            error.to_string(),
            "STELLAR_AGENT_KEYRING_BACKEND must be \"headless-env\" or \"headless-dpapi\""
        );
    }

    /// RAII env-var guard that removes each recorded variable on drop.
    /// Every test that uses this guard or reads a guarded variable holds
    /// `#[serial]`, so no two of them touch the environment concurrently.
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

        #[allow(
            unsafe_code,
            reason = "test-only env mutation; #[serial] prevents concurrent access"
        )]
        fn unset(names: &[&str]) -> Self {
            let vars = names.iter().map(|k| (*k).to_owned()).collect();
            for k in names {
                // SAFETY: serialised by #[serial]; no concurrent env access.
                unsafe {
                    std::env::remove_var(k);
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

    #[test]
    #[serial]
    fn requested_backend_is_none_when_unset() {
        // Ensure a clean slate regardless of test execution order within
        // this process (no #[serial]-guarded setter has run yet in this
        // test body).
        #[allow(unsafe_code, reason = "test-only env cleanup; #[serial] applies")]
        unsafe {
            std::env::remove_var(BACKEND_ENV_VAR);
        }
        assert_eq!(requested_backend().unwrap(), None);
    }

    #[test]
    #[serial]
    fn requested_backend_reads_the_env_var() {
        let _guard = EnvGuard::set(&[(BACKEND_ENV_VAR, "headless-env")]);
        assert_eq!(
            requested_backend().unwrap().as_deref(),
            Some("headless-env")
        );
    }

    /// A value that is not Unicode names no backend; it does not count as
    /// unset, which would select the platform keyring.
    #[test]
    #[serial]
    fn requested_backend_refuses_a_value_that_is_not_unicode() {
        let _backend = ScopedEnvVar::new(BACKEND_ENV_VAR, Some(&non_unicode_value()));
        assert!(matches!(
            requested_backend(),
            Err(HeadlessKeyringInitError::UnknownBackend)
        ));
    }

    #[test]
    #[serial]
    fn init_headless_store_rejects_unknown_backend() {
        let err = init_headless_store("not-a-real-backend").unwrap_err();
        assert!(matches!(err, HeadlessKeyringInitError::UnknownBackend));
    }

    #[test]
    #[serial]
    fn init_headless_store_rejects_missing_env_key() {
        #[allow(unsafe_code, reason = "test-only env cleanup; #[serial] applies")]
        unsafe {
            std::env::remove_var(ENV_KEY_VAR);
        }
        let err = init_headless_store("headless-env").unwrap_err();
        assert!(matches!(err, HeadlessKeyringInitError::InvalidEnvKey(_)));
    }

    #[test]
    #[serial]
    fn init_headless_store_names_an_env_key_that_is_not_unicode() {
        let _key = ScopedEnvVar::new(ENV_KEY_VAR, Some(&non_unicode_value()));
        assert_eq!(
            init_headless_store("headless-env").unwrap_err().to_string(),
            "STELLAR_AGENT_HEADLESS_KEYRING_KEY: environment variable is not valid Unicode"
        );
    }

    #[test]
    #[serial]
    fn init_headless_store_env_mode_round_trips() {
        let dir = tempfile::tempdir().expect("tmp dir");
        stellar_agent_test_support::sandbox::mark_sandbox(dir.path()).unwrap();
        let key = URL_SAFE_NO_PAD.encode([0x55u8; 32]);
        let _guard = EnvGuard::set(&[
            (ENV_KEY_VAR, key.as_str()),
            (
                "STELLAR_AGENT_HOME",
                dir.path().to_str().expect("utf8 path"),
            ),
        ]);

        init_headless_store("headless-env").expect("init must succeed");

        let entry = keyring_core::Entry::new("stellar-agent-signer-init-roundtrip", "default")
            .expect("entry construction");
        entry.set_password("s3cr3t").expect("set");
        assert_eq!(entry.get_password().expect("get"), "s3cr3t");
    }

    #[test]
    #[cfg(not(target_os = "windows"))]
    #[serial]
    fn init_headless_store_rejects_dpapi_on_non_windows() {
        let err = init_headless_store("headless-dpapi").unwrap_err();
        assert!(matches!(
            err,
            HeadlessKeyringInitError::DpapiUnsupportedPlatform
        ));
    }

    #[test]
    #[serial]
    fn headless_keyring_path_uses_stellar_agent_home_override() {
        let dir = tempfile::tempdir().expect("tmp dir");
        stellar_agent_test_support::sandbox::mark_sandbox(dir.path()).unwrap();
        let _guard = EnvGuard::set(&[(
            "STELLAR_AGENT_HOME",
            dir.path().to_str().expect("utf8 path"),
        )]);
        let path = headless_keyring_path().expect("path resolution");
        assert_eq!(
            path,
            dir.path().join("headless-keyring").join("store.keyring")
        );
    }

    /// Pins byte-equality between this crate's replicated canonical-root
    /// derivation and `stellar_agent_core::profile::schema::canonical_data_root`.
    /// Guards against the two independently-maintained derivations silently
    /// drifting apart (see `headless_keyring_path`'s rustdoc).
    #[test]
    #[serial]
    fn canonical_data_root_matches_stellar_agent_core() {
        let expression = concat!("ProjectDirs::from", "(\"\", \"Soneso\", \"stellar-agent\")");
        for source in [
            include_str!("lib.rs"),
            include_str!("../../stellar-agent-core/src/profile/schema.rs"),
        ] {
            assert_eq!(source.matches(expression).count(), 1);
        }
    }
}
