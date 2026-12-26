//! Opt-in, file-backed keyring store for headless deployments.
//!
//! # Why
//!
//! Windows Credential Manager requires an interactive logon session; a
//! Windows service, an SSH/WinRM session, or a "run whether user is logged
//! on or not" scheduled task cannot use it — `stellar-agent`'s keyring reads
//! and writes fail closed with `auth.keyring_interactive_session_required`.
//! This crate provides an alternative store an operator can opt into for
//! exactly those deployment shapes.
//!
//! # Activation — opt-in, fail-closed default
//!
//! The platform keyring (macOS Keychain / Linux Secret Service / Windows
//! Credential Manager) remains the default in every case. This store
//! activates ONLY when the environment variable
//! `STELLAR_AGENT_KEYRING_BACKEND` is set on the process, to one of:
//!
//! - `headless-env` — [`crypto::ProtectionMode::EnvKey`] (every platform).
//! - `headless-dpapi` — [`crypto::ProtectionMode::Dpapi`] (Windows only).
//!
//! `stellar_agent_network::keyring::init_platform_keyring_store` (called at
//! every existing keyring-consuming call site, unchanged) checks this env
//! var FIRST and, when set, calls [`init_headless_store`] instead of
//! registering the platform store — no call-site changes anywhere in the CLI
//! or MCP server were needed to wire this in. There is no profile-file
//! `[keyring] backend = ...` surface in this iteration: the mechanical cost
//! of threading a `Profile` reference through every one of the ~25
//! `init_platform_keyring_store()` call sites (most of which do not have a
//! loaded profile in scope at that point) was judged not worth it against an
//! env var that already fully serves the deployment shape this feature
//! targets (an operator provisioning a headless host sets one process-wide
//! environment variable, not per-profile TOML edits across every profile on
//! that host).
//!
//! Selecting `headless-dpapi` on a non-Windows target, or `headless-env`
//! without `STELLAR_AGENT_HEADLESS_KEYRING_KEY` set to a valid 32-byte
//! URL-safe-base64 key, fails [`init_headless_store`] immediately — this
//! store NEVER silently falls back to the platform keyring or to an
//! unprotected store.
//!
//! # Protection modes and trust model
//!
//! - **`headless-env`** — every entry is sealed with XChaCha20-Poly1305
//!   (crate `chacha20poly1305` 0.11.0) under a 32-byte key read from
//!   `STELLAR_AGENT_HEADLESS_KEYRING_KEY` (URL-safe base64, no padding — the
//!   same 32-byte-secret encoding convention this codebase uses everywhere
//!   else, e.g. `stellar_agent_network::keyring::rotate_keyring_secret_32`).
//!   **The environment variable is the root of trust**: anyone who can read
//!   it (or who can read the process environment of a process that has it
//!   set) can decrypt every entry in the store. Intended for Linux services
//!   and CI where a secret manager or orchestrator already injects
//!   environment variables under access control the operator trusts.
//! - **`headless-dpapi`** (Windows only) — every entry is sealed with
//!   `CryptProtectData` / `CryptUnprotectData`, CurrentUser scope, via
//!   `stellar_agent_windows_identity::dpapi_protect_with_entropy` /
//!   `dpapi_unprotect_with_entropy`, with the entry coordinate as entropy
//!   (`CRYPTPROTECT_UI_FORBIDDEN`, so a headless session can never block on a
//!   UI prompt). An entry sealed without entropy opens once through
//!   `dpapi_unprotect` and is rewritten bound to its coordinate. Processes
//!   running as the same Windows user can decrypt when the session can access
//!   that user's DPAPI master key.
//!   Key-authenticated SSH sessions can lack access; an interactive desktop
//!   logon may help. `headless-env` needs its configured encryption key and has
//!   no DPAPI dependency.
//!
//! Protect failures map to `PlatformFailure`. The wallet reports
//! `auth.keyring_platform_error`, naming `CryptProtectData` and its numeric
//! Windows code when available. Unprotect failures remain detail-free and map
//! to `BadDataFormat`, exposing no decryption reason or code.
//!
//! Both modes fail closed on a corrupted or tampered entry — see
//! [`crypto`]'s module docs.
//!
//! # Storage
//!
//! One JSON file for the whole host/user at
//! `<state>/stellar-agent/headless-keyring/store.keyring`
//! (on Unix `0600` in a directory with `0700`, unless that directory is a link,
//! which keeps its mode; parent-directory-inherited ACL on Windows), written atomically (temp-file + `sync_data` + rename +
//! parent-directory fsync — the `PersistedWindowStore` /
//! `stellar_agent_core::audit_log` sidecar-write precedent). One file (not one
//! per profile) mirrors the platform keyring's own single-shared-store shape;
//! see [`init_headless_store`]'s docs for why this is safe. See [`store`]'s
//! module docs for the wire format and the lock that serialises writers across
//! processes.
//!
//! # Coordinate compatibility
//!
//! [`store::HeadlessStore`] implements `keyring_core::api::CredentialStoreApi`
//! and slots in behind the exact SAME `KeyringEntryRef` (service, account)
//! coordinates every existing enroll/rotate/sign call site already uses —
//! `keyring_core::Entry::new(service, account)` is unchanged at every call
//! site; only which concrete store answers it differs. Every existing
//! keyring-consuming code path (owner-key enrollment, signer enrollment,
//! HMAC-key rotation, signing) therefore works unchanged once this store is
//! registered as the process default.
//!
//! # Audit
//!
//! Enrollments/rotations through this store emit the SAME
//! `KeyringKeyWritten` audit row every existing profile command already
//! emits — that emission is keyed off the `keyring_core::Entry::set_password`
//! call succeeding, which is backend-agnostic. This store additionally emits
//! a `headless_keyring.write` tracing log line naming the active protection
//! mode (`backend = "headless-env" | "headless-dpapi"`), so the backend kind
//! is visible in logs without a hash-chained audit-schema change.

pub mod crypto;
pub mod store;

use std::env::VarError;
use std::path::PathBuf;
use std::sync::Arc;

use zeroize::Zeroizing;

use crypto::ProtectionMode;
use store::HeadlessStore;

/// Name of the environment variable that opts a process into the headless
/// keyring store. Values: `"headless-env"` or `"headless-dpapi"`. Unset (the
/// default): the platform keyring is used, unchanged.
pub const BACKEND_ENV_VAR: &str = "STELLAR_AGENT_KEYRING_BACKEND";

/// Name of the environment variable holding the `headless-env` protection
/// mode's 32-byte AEAD key (URL-safe base64, no padding). Required when
/// [`BACKEND_ENV_VAR`] is `"headless-env"`; ignored otherwise.
pub const ENV_KEY_VAR: &str = "STELLAR_AGENT_HEADLESS_KEYRING_KEY";

/// Errors from [`init_headless_store`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HeadlessKeyringInitError {
    /// `STELLAR_AGENT_KEYRING_BACKEND` was set to a value other than
    /// `"headless-env"` or `"headless-dpapi"`, or to one that is not valid
    /// Unicode.
    #[error("STELLAR_AGENT_KEYRING_BACKEND must be \"headless-env\" or \"headless-dpapi\"")]
    UnknownBackend,
    /// `headless-dpapi` was selected on a non-Windows target.
    #[error("headless-dpapi is only available on Windows")]
    DpapiUnsupportedPlatform,
    /// `headless-env` was selected but `STELLAR_AGENT_HEADLESS_KEYRING_KEY`
    /// was missing, not valid Unicode, not valid base64, or not exactly 32
    /// bytes.
    #[error("{ENV_KEY_VAR}: {0}")]
    InvalidEnvKey(&'static str),
    /// The OS-conventional state directory could not be determined.
    #[error(
        "could not determine the OS-conventional state directory for the headless keyring store"
    )]
    StateDirUnavailable,
}

/// Returns the value of [`BACKEND_ENV_VAR`] if set, or `None` (the platform
/// keyring applies, unchanged). The value is not checked against the known
/// backends; [`init_headless_store`] does that.
///
/// # Errors
///
/// Returns [`HeadlessKeyringInitError::UnknownBackend`] if the value is not
/// valid Unicode, since no backend has such a name.
pub fn requested_backend() -> Result<Option<String>, HeadlessKeyringInitError> {
    match std::env::var(BACKEND_ENV_VAR) {
        Ok(backend) => Ok(Some(backend)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(HeadlessKeyringInitError::UnknownBackend),
    }
}

/// Returns the backend label of the process-default keyring store when it is a
/// [`HeadlessStore`], or `None` for any other store or none.
///
/// The label is `"headless-env"` or `"headless-dpapi"`. This reads the store
/// that is registered, not the environment, so it answers for a store that
/// [`init_headless_store`] registered even after [`BACKEND_ENV_VAR`] changed.
#[must_use]
pub fn registered_backend() -> Option<&'static str> {
    let store = keyring_core::get_default_store()?;
    store
        .as_any()
        .downcast_ref::<HeadlessStore>()
        .map(HeadlessStore::backend_label)
}

/// Registers the headless keyring store as the process default, per
/// [`BACKEND_ENV_VAR`]'s value.
///
/// The root key environment variable retains its value for the process lifetime.
/// The local copy zeroizes on drop.
///
/// One store, one file, for the whole process, mirroring the platform
/// keyring's own shape (one Keychain / one Secret Service collection / one
/// Credential Manager vault shared by every profile on the host). This is
/// safe because the `(service, account)` coordinate space is profile-scoped
/// by convention throughout this codebase (e.g.
/// `stellar-agent-owner-<profile>`, `stellar-agent-signer-<profile>`), the
/// same disambiguation the platform keyring relies on.
///
/// Called by `stellar_agent_network::keyring::init_platform_keyring_store`
/// when [`requested_backend`] returns a value, in place of registering the
/// platform store. Never falls back to the platform store or to an
/// unprotected store on any failure: the caller MUST propagate `Err` and
/// refuse the operation (fail-closed).
///
/// # Errors
///
/// Returns [`HeadlessKeyringInitError`] if `backend` is not a recognised
/// value, `headless-dpapi` is selected on a non-Windows target,
/// `headless-env`'s key env var is missing/invalid, or the state directory
/// cannot be determined.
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

/// Returns the OS-conventional headless-keyring file path:
/// `<canonical_data_root>/headless-keyring/store.keyring`.
///
/// One file for the whole host/user. See [`init_headless_store`]'s docs for
/// why this is safe (the coordinate space inside the file is already
/// profile-scoped, mirroring the platform keyring's own single-shared-store
/// shape).
///
/// Isolated builds require an absolute, marked `STELLAR_AGENT_HOME` directory.
/// They join `headless-keyring` beneath it and never invoke the platform resolver.
/// Production builds ignore this override.
///
/// # Canonical-root replication, not reuse
///
/// This store avoids a production dependency on core and its signing and runtime dependencies.
/// Its production resolver duplicates core's provider call.
/// A source test pins that call without resolving either real directory.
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

/// Replicates
/// `stellar_agent_core::profile::schema::canonical_data_root`'s derivation.
/// See `headless_keyring_path`'s rustdoc for why this crate cannot import
/// that function directly.
#[cfg(not(any(test, feature = "test-helpers")))]
fn canonical_data_root() -> Result<PathBuf, HeadlessKeyringInitError> {
    directories::ProjectDirs::from("", "Soneso", "stellar-agent")
        .map(|dirs| dirs.data_local_dir().to_path_buf())
        .ok_or(HeadlessKeyringInitError::StateDirUnavailable)
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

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
