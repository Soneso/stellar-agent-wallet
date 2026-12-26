//! Platform keyring signing handle: per-call secret load with zeroization.
//!
//! # What this module does
//!
//! Provides [`KeyringSignHandle`] and [`signer_from_keyring`], the keyring
//! analogue of [`super::signing::source::signer_from_env`].  Unlike the
//! environment-variable path, the keyring path RE-LOADS the secret on every
//! call to [`KeyringSignHandle::sign_tx_payload`], limiting the secret's
//! residency to that one call.  The handle itself holds only the
//! [`KeyringEntryRef`] lookup coordinates and the cached public key, with no
//! secret material.
//!
//! # Self-custodial confinement
//!
//! Secrets retrieved from the keyring never leave the user's host.  Every
//! `get_password` call goes directly to the platform keyring (macOS Keychain,
//! Linux Secret Service, Windows Credential Manager) and the resulting bytes
//! exist only within one signing or resolving call before being zeroized by
//! `Zeroizing<T>` drop semantics.  No secret is transmitted over a network,
//! written to a file, or returned via a public API.
//!
//! # Zeroization discipline
//!
//! `sign_tx_payload` applies the same canonical six-step zeroization sequence
//! as `signing::source::signer_from_s_strkey` (see
//! `signing/source.rs`'s module-level doc):
//!
//! 1. `get_password()` result wrapped in `Zeroizing<String>`.
//! 2. `stellar_strkey::ed25519::PrivateKey::from_string` parses the S-strkey.
//! 3. Seed bytes copied into `Zeroizing<[u8; 32]>`.
//! 4. `zeroize::Zeroize::zeroize(&mut private_key.0)`: explicit zeroization
//!    of the `Copy` residue (stellar-strkey's `PrivateKey` is `Copy` with no
//!    `Drop`/`Zeroize`, so the residue is zeroized explicitly here).
//! 5. `Zeroizing<String>` dropped before the signing key is constructed.
//! 6. `SoftwareSigningKey::new_from_zeroizing` moves seed into a `SecretBox`
//!    whose `Drop` zeroes the heap allocation.  The signer is dropped at the
//!    end of `sign_tx_payload` so zeroization fires on every exit path including
//!    panic.
//!
//! # Password prompts
//!
//! `get_password` holds its thread while the system asks for a password.  The
//! async functions of this module therefore read the keyring on the runtime's
//! blocking pool, so the other tasks of a server keep running.
//!
//! # stellar-strkey upstream gap
//!
//! `stellar_strkey::ed25519::PrivateKey` is `Copy` and has no `Drop`/`Zeroize`
//! impl.  Step 4 above patches the gap explicitly, as `signer_from_env`
//! does.  When upstream adds `Drop+Zeroize`, remove the explicit call.
//!
//! # Secret-leak-in-errors discipline
//!
//! Error messages produced by this module MUST NOT echo the keyring service
//! name, account name, or any retrieved secret material.  `KeyringNotFound`
//! carries only `KeyringMissingCause` with fixed text and echoes neither
//! service nor account.
//! Credential-store Display and Debug strings never enter diagnostics.
//! Classified failures contain fixed labels and extracted numeric codes.
//!
//! # Platform initialization
//!
//! Before any `KeyringEntry::new` call succeeds, the platform keyring store
//! must be registered as the default store via
//! [`init_platform_keyring_store`].  Call this once at process startup (before
//! spawning worker tasks) from the binary's `main` function.  Tests must call
//! `stellar_agent_test_support::keyring_mock::install` instead (each test
//! sets its own isolated store).
//!
//! Supported target platforms: `macos`, `linux`, `windows`.  On any other
//! target, `init_platform_keyring_store` returns
//! [`AuthError::KeyringPlatformError`] immediately with a fixed
//! unsupported-platform diagnostic. See [`init_platform_keyring_store`] for details.
//!
//! # Headless deployments
//!
//! [`init_platform_keyring_store`] checks
//! `stellar_agent_headless_keyring::requested_backend()` FIRST: if the
//! `STELLAR_AGENT_KEYRING_BACKEND` environment variable is set (to
//! `"headless-env"` or `"headless-dpapi"`), it registers the opt-in
//! file-backed store from [`stellar_agent_headless_keyring`] instead of the
//! platform store, and never falls back to the platform store on any
//! failure. Every existing `init_platform_keyring_store()` call site across
//! the CLI and MCP server picks this up automatically, unchanged; see that
//! crate's module docs for the activation surface, protection modes, and
//! trust model.
//!
//! # Related
//!
//! - [`super::signing::source`][]: `signer_from_env` / `signer_from_ledger`
//!   (the same zeroization discipline; `signer_from_s_strkey_sync` in that
//!   module is the canonical synchronous implementation reused by
//!   `signer_from_keyring_sync`, behind [`signer_from_keyring`] and
//!   [`enrolled_keyring_signer_sync`]).
//! - [`super::signing::software::SoftwareSigningKey`][]: the signing backend
//!   consumed by the lazy-load path in `sign_tx_payload`.
//! - [`stellar_agent_core::profile::schema::KeyringEntryRef`][]: the
//!   service-name + account-name reference stored in the profile TOML.

use std::path::Path;
use std::sync::Arc;
use stellar_agent_core::profile::ownership::{outbox_generation_entry, outbox_owner_entry};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use keyring_core::Entry as KeyringEntry;
use rand_core::{OsRng, RngCore};
use stellar_agent_core::profile::owner_key;
use stellar_agent_core::{
    audit_log::binding::{AuditBinding, BindingCheck, BindingHistory, RecordedBinding},
    audit_log::tip_anchor::{
        AuditKeyringEntries, KeyedAuditAccess, TipAnchor, TipAnchorStore, TipAnchorStoreError,
    },
    error::{
        AuthError, InternalError, KeyringMissingCause, NetworkError, ValidationError, WalletError,
    },
    observability::redact_strkey_first5_last5,
    profile::schema::{KeyringEntryRef, Profile, check_rpc_credential_value},
};
use stellar_agent_headless_keyring::HeadlessKeyringInitError;
use zeroize::Zeroizing;

use crate::blocking_task::run_blocking;
use crate::signing::source::{SecretStrkeySource, signer_from_s_strkey_sync};
use crate::signing::{
    MessagePayload, Signer, SmartAccountAuthDigest, SorobanAuthPayload, TxSigningPayload,
    WebAuthnAssertion, software::SoftwareSigningKey,
};

pub use stellar_agent_core::keyring_errors::KeyringOperation;
#[allow(deprecated)]
pub use stellar_agent_core::keyring_errors::classify_keyring_error;
use stellar_agent_core::keyring_errors::{self, keyring_store_label};

/// Classifies an operation failure as a [`WalletError`]; see
/// [`classify_keyring_operation_error`].
#[must_use]
pub fn map_keyring_operation_error(
    e: &keyring_core::Error,
    operation: KeyringOperation,
    service: &str,
) -> WalletError {
    WalletError::Auth(classify_keyring_operation_error(e, operation, service))
}

/// Classifies an operation failure with safe platform diagnostics.
///
/// A held lock of the headless store, a store directory the system denies, and
/// a failed DPAPI protect keep the text of their typed error, which names what
/// to do and holds no value beyond the numeric Windows code. Every other error
/// uses core's classifier; upstream Display and Debug never enter the detail.
#[must_use]
pub fn classify_keyring_operation_error(
    e: &keyring_core::Error,
    operation: KeyringOperation,
    service: &str,
) -> AuthError {
    use stellar_agent_headless_keyring::{
        crypto::CryptoError,
        store::{StoreBusy, StoreDirDenied},
    };
    if let keyring_core::Error::PlatformFailure(inner) = e {
        let cause = match inner.downcast_ref::<CryptoError>() {
            Some(
                error @ (CryptoError::DpapiProtectFailed { .. }
                | CryptoError::DpapiProtectInternalFailure),
            ) => Some(error.to_string()),
            _ => inner
                .downcast_ref::<StoreBusy>()
                .map(ToString::to_string)
                .or_else(|| {
                    inner
                        .downcast_ref::<StoreDirDenied>()
                        .map(ToString::to_string)
                }),
        };
        if let Some(cause) = cause {
            return AuthError::KeyringPlatformError {
                detail: format!("{} {}: {cause}", operation.label(), keyring_store_label()),
            };
        }
    }
    keyring_errors::classify_keyring_operation_error(e, operation, service)
}

// ─────────────────────────────────────────────────────────────────────────────
// Platform store initialization
// ─────────────────────────────────────────────────────────────────────────────

/// Initializes the default platform keyring store for this process.
///
/// Must be called once at process startup before any [`signer_from_keyring`]
/// call.  Repeated calls replace the registered store (last-writer wins).
///
/// # Supported platforms
///
/// - **macOS**: macOS legacy Keychain via `apple-native-keyring-store`
///   (`Security.framework`; available to all non-sandboxed applications).
/// - **Linux**: D-Bus Secret Service (GNOME Keyring / KWallet) via
///   `dbus-secret-service-keyring-store` (crypto-rust, vendored).
/// - **Windows**: Windows Credential Manager via
///   `windows-native-keyring-store`.
/// - **Other**: returns [`AuthError::KeyringPlatformError`] immediately with
///   a fixed unsupported-platform diagnostic.
///
/// # Errors
///
/// In isolated builds, an existing store remains registered.
/// Otherwise, only recognized headless backends initialize; all other selectors return an isolation error before native construction.
///
/// In production, returns [`WalletError::Auth`] wrapping [`AuthError::KeyringConfigInvalid`]
/// if `STELLAR_AGENT_KEYRING_BACKEND` selects a headless backend that cannot
/// be set up. The causes are an unrecognized backend value, a missing or
/// malformed `STELLAR_AGENT_HEADLESS_KEYRING_KEY`, a backend the platform does
/// not support, and an undeterminable state directory. The detail names the
/// variable or condition at fault.
///
/// Returns [`WalletError::Auth`] wrapping [`AuthError::KeyringPlatformError`]
/// with a fixed diagnostic if the platform store cannot be initialized or
/// the target OS is unsupported.
///
/// # Panics
///
/// Never panics.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_network::keyring::init_platform_keyring_store;
///
/// init_platform_keyring_store().expect("platform keyring unavailable");
/// ```
pub fn init_platform_keyring_store() -> Result<(), WalletError> {
    // Observe the attempt here, including failures and already-installed stores.
    stellar_agent_core::test_trace::record("startup:keyring-init");
    #[cfg(any(test, feature = "test-helpers"))]
    {
        if keyring_core::get_default_store().is_some() {
            return Ok(());
        }
        if let Ok(Some(backend)) = stellar_agent_headless_keyring::requested_backend()
            && matches!(backend.as_str(), "headless-env" | "headless-dpapi")
        {
            return stellar_agent_headless_keyring::init_headless_store(&backend)
                .map_err(|error| headless_config_refusal(&error));
        }
        Err(platform_store_init_failure(
            "STELLAR_AGENT_TEST_STORAGE_ISOLATED: STELLAR_AGENT_KEYRING_BACKEND requires an isolated store",
        ))
    }
    #[cfg(not(any(test, feature = "test-helpers")))]
    init_production_store()
}

#[cfg(not(any(test, feature = "test-helpers")))]
fn init_production_store() -> Result<(), WalletError> {
    dispatch_production_store(
        stellar_agent_headless_keyring::requested_backend(),
        stellar_agent_headless_keyring::init_headless_store,
        construct_native_store,
    )
}

/// Runs `native` only when `requested` names no backend. A named backend runs
/// `headless`, and a value that cannot name one refuses.
#[cfg(any(test, not(feature = "test-helpers")))]
fn dispatch_production_store(
    requested: Result<Option<String>, HeadlessKeyringInitError>,
    headless: impl FnOnce(&str) -> Result<(), HeadlessKeyringInitError>,
    native: impl FnOnce() -> Result<(), WalletError>,
) -> Result<(), WalletError> {
    match requested {
        Ok(None) => return native(),
        Ok(Some(backend)) => headless(&backend),
        Err(error) => Err(error),
    }
    .map_err(|error| headless_config_refusal(&error))
}

/// The refusal of a headless backend that cannot be set up. The operator fixes
/// it in the environment, so it reports the configuration code, with the
/// variable or condition at fault, and no keyring entry.
fn headless_config_refusal(error: &HeadlessKeyringInitError) -> WalletError {
    tracing::debug!(error = %error, "headless keyring store init failure");
    WalletError::Auth(AuthError::KeyringConfigInvalid {
        detail: error.to_string(),
    })
}

#[cfg(any(
    not(any(test, feature = "test-helpers")),
    feature = "live-platform-keyring"
))]
fn construct_native_store() -> Result<(), WalletError> {
    #[cfg(target_os = "macos")]
    {
        use apple_native_keyring_store::keychain::Store;
        return install_platform_store(
            Store::new().map(|store| store as Arc<keyring_core::CredentialStore>),
        );
    }
    #[cfg(target_os = "linux")]
    {
        use dbus_secret_service_keyring_store::Store;
        return install_platform_store(
            Store::new().map(|store| store as Arc<keyring_core::CredentialStore>),
        );
    }
    #[cfg(target_os = "windows")]
    {
        use windows_native_keyring_store::Store;
        return install_platform_store(
            Store::new().map(|store| store as Arc<keyring_core::CredentialStore>),
        );
    }
    #[allow(unreachable_code)]
    Err(platform_store_init_failure(
        "unsupported-platform credential store initialization failed",
    ))
}

/// Counts forbidden native factory requests in isolated builds.
#[cfg(all(
    any(test, feature = "test-helpers"),
    not(feature = "live-platform-keyring")
))]
static NATIVE_STORE_REQUESTS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(all(
    any(test, feature = "test-helpers"),
    not(feature = "live-platform-keyring")
))]
#[allow(
    dead_code,
    reason = "isolated builds compile the factory name without a native constructor"
)]
fn construct_native_store() -> Result<(), WalletError> {
    NATIVE_STORE_REQUESTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    Err(platform_store_init_failure(
        "STELLAR_AGENT_TEST_STORAGE_ISOLATED",
    ))
}

/// Explicit access to real platform storage for live acceptance suites.
#[cfg(feature = "live-platform-keyring")]
pub mod live {
    /// Acknowledges real platform keyring access.
    pub struct LivePlatformKeyring(());

    impl LivePlatformKeyring {
        /// Grants real platform keyring access to a live acceptance suite.
        #[must_use]
        pub fn acknowledge_real_platform_keyring() -> Self {
            Self(())
        }
    }

    /// Installs the real native store.
    ///
    /// # Errors
    /// Returns the platform initialization error when the store is unavailable.
    pub fn init_platform_keyring_store_live(
        _: LivePlatformKeyring,
    ) -> Result<(), super::WalletError> {
        super::construct_native_store()
    }
}

/// The keyring backend a process stores its entries in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyringBackend {
    /// The platform keyring: the macOS Keychain, the Secret Service, or the
    /// Windows Credential Manager.
    Platform,
    /// The headless file store sealed under the key in
    /// `STELLAR_AGENT_HEADLESS_KEYRING_KEY`.
    HeadlessEnv,
    /// The headless file store sealed under Windows DPAPI.
    HeadlessDpapi,
    /// `STELLAR_AGENT_KEYRING_BACKEND` names no known backend, so
    /// [`init_platform_keyring_store`] refuses to register a store.
    Unrecognized,
}

impl KeyringBackend {
    /// The backend's label: `platform`, `headless-env`, `headless-dpapi`, or
    /// `unrecognized`.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::HeadlessEnv => "headless-env",
            Self::HeadlessDpapi => "headless-dpapi",
            Self::Unrecognized => "unrecognized",
        }
    }

    fn from_label(label: &str) -> Self {
        match label {
            "headless-env" => Self::HeadlessEnv,
            "headless-dpapi" => Self::HeadlessDpapi,
            _ => Self::Unrecognized,
        }
    }
}

/// The keyring backend this process uses.
///
/// A registered headless store answers first, then
/// `STELLAR_AGENT_KEYRING_BACKEND`, the input [`init_platform_keyring_store`]
/// selects the backend from. Either one naming a headless backend makes the
/// answer headless, so a check made before the store is registered and one
/// made after agree. With no headless store registered and the variable
/// unset the answer is [`KeyringBackend::Platform`]; a set value naming no
/// known backend, also one that is not valid Unicode, is
/// [`KeyringBackend::Unrecognized`].
#[must_use]
pub fn active_keyring_backend() -> KeyringBackend {
    if let Some(label) = stellar_agent_headless_keyring::registered_backend() {
        return KeyringBackend::from_label(label);
    }
    match stellar_agent_headless_keyring::requested_backend() {
        Ok(None) => KeyringBackend::Platform,
        Ok(Some(requested)) => KeyringBackend::from_label(&requested),
        Err(_) => KeyringBackend::Unrecognized,
    }
}

/// Registers the platform keyring store, as [`init_platform_keyring_store`]
/// does, only when no default store is registered yet.
///
/// A store that is already registered is kept: the one the MCP server
/// registers at startup, a headless store, or a test's mock store.
///
/// # Errors
///
/// The errors of [`init_platform_keyring_store`], when it runs.
pub(crate) fn ensure_platform_keyring_store() -> Result<(), WalletError> {
    ensure_store_with(init_platform_keyring_store)
}

fn ensure_store_with(
    initialize: impl FnOnce() -> Result<(), WalletError>,
) -> Result<(), WalletError> {
    if keyring_core::get_default_store().is_some() {
        return Ok(());
    }
    initialize()
}

/// The diagnostic label of an RPC credential entry: `service/account`.
///
/// The three roles of a profile share one default service, so the account
/// is what tells their entries apart.
fn rpc_credential_label(entry: &KeyringEntryRef) -> String {
    format!("{}/{}", entry.service, entry.account)
}

/// Opens the RPC credential entry `entry`, classifying a failure under its
/// `service/account` label.
fn open_rpc_credential_entry(entry: &KeyringEntryRef) -> Result<KeyringEntry, WalletError> {
    KeyringEntry::new(&entry.service, &entry.account).map_err(|e| {
        map_keyring_operation_error(
            &e,
            KeyringOperation::Construct,
            &rpc_credential_label(entry),
        )
    })
}

/// Reads the RPC provider credential stored at `entry`.
///
/// Registers the platform store first when none is registered, keeping a
/// store that is already registered. The value goes into a [`Zeroizing`]
/// holder as it is read, then passes [`check_rpc_credential_value`].
///
/// # Errors
///
/// - [`AuthError::KeyringNotFound`] when the entry does not exist; the other
///   keyring codes for store failures.
/// - [`NetworkError::RpcCredentialInvalid`] when the stored value is empty,
///   longer than [`stellar_agent_core::profile::schema::MAX_RPC_CREDENTIAL_BYTES`],
///   or holds a control character.
pub fn read_rpc_credential(entry: &KeyringEntryRef) -> Result<Zeroizing<String>, WalletError> {
    ensure_platform_keyring_store()?;
    let label = rpc_credential_label(entry);
    let value = Zeroizing::new(
        open_rpc_credential_entry(entry)?
            .get_password()
            .map_err(|e| map_keyring_operation_error(&e, KeyringOperation::Read, &label))?,
    );
    check_rpc_credential_value(&value).map_err(|reason| {
        WalletError::Network(NetworkError::RpcCredentialInvalid {
            entry: label,
            reason,
        })
    })?;
    Ok(value)
}

/// Stores `value` as the RPC provider credential at `entry`, replacing any
/// current value.
///
/// The value passes [`check_rpc_credential_value`] before the keyring is
/// touched. The caller registers the store.
///
/// # Errors
///
/// - The refusal of [`owner_key::refuse_reserved_key_coordinate`] for the place
///   of a policy pin, an owner key or the installation's key.
/// - [`NetworkError::RpcCredentialInvalid`] when the value breaks the value
///   rules; nothing is written.
/// - The keyring codes of a failed write.
pub fn write_rpc_credential(
    entry: &KeyringEntryRef,
    value: &Zeroizing<String>,
) -> Result<(), WalletError> {
    owner_key::refuse_reserved_key_coordinate(entry, "rpc_credential")?;
    let label = rpc_credential_label(entry);
    check_rpc_credential_value(value).map_err(|reason| {
        WalletError::Network(NetworkError::RpcCredentialInvalid {
            entry: label.clone(),
            reason,
        })
    })?;
    open_rpc_credential_entry(entry)?
        .set_password(value)
        .map_err(|e| map_keyring_operation_error(&e, KeyringOperation::Write, &label))
}

/// Reports whether an RPC provider credential is stored at `entry`.
///
/// The keyring has no probe that leaves the value unread, so the value is
/// read into a [`Zeroizing`] holder and dropped at once. The caller
/// registers the store.
///
/// # Errors
///
/// The keyring codes of a failed read other than a missing entry.
pub fn rpc_credential_present(entry: &KeyringEntryRef) -> Result<bool, WalletError> {
    match open_rpc_credential_entry(entry)?.get_password() {
        Ok(value) => {
            drop(Zeroizing::new(value));
            Ok(true)
        }
        Err(keyring_core::Error::NoEntry) => Ok(false),
        Err(e) => Err(map_keyring_operation_error(
            &e,
            KeyringOperation::Read,
            &rpc_credential_label(entry),
        )),
    }
}

fn platform_store_init_failure(label: &str) -> WalletError {
    WalletError::Auth(AuthError::KeyringPlatformError {
        detail: label.to_owned(),
    })
}

#[cfg(any(test, not(feature = "test-helpers"), feature = "live-platform-keyring"))]
fn install_platform_store(
    store: keyring_core::Result<Arc<keyring_core::CredentialStore>>,
) -> Result<(), WalletError> {
    let store = store.map_err(|error| {
        let label = if cfg!(target_os = "macos") {
            "macOS Keychain store initialization failed"
        } else if cfg!(target_os = "linux") {
            "Linux Secret Service store initialization failed"
        } else if cfg!(target_os = "windows") {
            "Windows Credential Manager store initialization failed"
        } else {
            "unsupported-platform credential store initialization failed"
        };
        let classified = classify_keyring_operation_error(&error, KeyringOperation::Construct, "");
        let cause = match &classified {
            AuthError::KeyringPlatformError { detail } => {
                // Core separates its fixed operation/store labels from the safe cause.
                detail
                    .split_once(": ")
                    .map_or(detail.as_str(), |(_, cause)| cause)
            }
            AuthError::KeyringInteractiveSessionRequired => {
                "credential store requires an interactive logon session"
            }
            _ => "credential store operation failed",
        };
        platform_store_init_failure(&format!("{label}: {cause}"))
    })?;
    keyring_core::set_default_store(store);
    Ok(())
}

/// Generates 32 fresh CSPRNG bytes, base64-URL-safe-no-pad encodes them, and
/// writes the encoded secret to the keyring entry `service`/`entry_name`.
///
/// Used by `stellar_agent_nonce::rotate_nonce_key` and the CLI profile HMAC
/// key rotators to share a single CSPRNG-and-base64-encoding primitive.
/// This helper is for HMAC-like 32-byte secrets; do not use it for ed25519
/// owner seeds.
///
/// # Errors
///
/// Returns the refusal of [`owner_key::refuse_reserved_key_coordinate`] for the
/// place of a policy pin, an owner key or the installation's key.
/// Returns [`WalletError`] when the keyring entry cannot be opened or updated.
/// Operator-visible errors are mapped through the same secret-safe keyring
/// error discipline as signing-key lookups.
pub fn rotate_keyring_secret_32(service: &str, entry_name: &str) -> Result<(), WalletError> {
    let entry_ref = KeyringEntryRef::new(service, entry_name);
    owner_key::refuse_reserved_key_coordinate(&entry_ref, "keyring_coordinate")?;
    write_secret_32(&entry_ref, &random_secret_32())
}

/// 32 fresh bytes from the operating system's CSPRNG.
pub(crate) fn random_secret_32() -> Zeroizing<[u8; 32]> {
    let mut secret = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(secret.as_mut());
    secret
}

/// Stores `secret` at `entry_ref` as URL-safe base64 without padding, the form
/// [`load_hmac_key_32`] reads, replacing any current value.
///
/// The caller refuses the coordinates its secret must not take.
///
/// # Errors
///
/// The classified keyring error when the entry cannot be opened or written.
pub(crate) fn write_secret_32(
    entry_ref: &KeyringEntryRef,
    secret: &[u8; 32],
) -> Result<(), WalletError> {
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(secret));
    open_entry(entry_ref)?
        .set_password(&encoded)
        .map_err(|e| map_keyring_operation_error(&e, KeyringOperation::Write, &entry_ref.service))
}

/// Loads a 32-byte HMAC-like secret from the keyring entry `entry_ref`,
/// base64-URL-safe-no-pad decoding it and validating the 32-byte length.
///
/// The READ counterpart of [`rotate_keyring_secret_32`]: chain-root HMAC keys
/// (audit log, nonce, attestation, counterparty cache) are stored as
/// `URL_SAFE_NO_PAD`-encoded 32-byte secrets. The decoded key is returned inside
/// a [`Zeroizing`] wrapper so it is wiped on drop; the residency discipline is
/// the caller's from there. This is the single source for chain-root HMAC key
/// loading; the MCP tools and CLI commands adapt it with a profile-field
/// lookup rather than re-implementing the keyring read.
///
/// Do NOT use this for ed25519 owner seeds: those are stored as S-strkeys and
/// loaded through [`signer_from_keyring`], which applies the full parse-verify
/// zeroize sequence and host-swap defense.
///
/// # Errors
///
/// - [`WalletError::Auth`] wrapping [`AuthError::KeyringNotFound`] if the entry
///   is unavailable; `KeyringNotFound` carries only `KeyringMissingCause` with
///   fixed text and echoes neither service nor account.
/// - [`WalletError::Internal`] if the stored value is not valid base64 or does
///   not decode to exactly 32 bytes.
///
/// # Panics
///
/// Never panics.
pub fn load_hmac_key_32(entry_ref: &KeyringEntryRef) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let entry = open_entry(entry_ref)?;
    let secret_b64 = Zeroizing::new(entry.get_password().map_err(|e| {
        map_keyring_operation_error(&e, KeyringOperation::Read, &entry_ref.service)
    })?);
    decode_secret_32(&secret_b64)
}

/// Reads a 32-byte secret stored in the [`rotate_keyring_secret_32`] form,
/// reporting a never-written entry as `Ok(None)`.
///
/// The absent-tolerant counterpart of [`load_hmac_key_32`] for an
/// installation-wide secret that a later operation mints, such as the toolset
/// pin key: a reader without the secret refuses what the secret would
/// authenticate, rather than failing on the keyring read.
///
/// # Errors
///
/// - [`WalletError`] when the keyring entry cannot be opened or read for any
///   reason other than its absence, mapped through the secret-safe keyring
///   error discipline.
/// - [`WalletError::Internal`] if the stored value is not valid base64 or does
///   not decode to exactly 32 bytes.
pub fn read_secret_32(
    entry_ref: &KeyringEntryRef,
) -> Result<Option<Zeroizing<[u8; 32]>>, WalletError> {
    let entry = open_entry(entry_ref)?;
    match entry.get_password() {
        Ok(value) => decode_secret_32(&Zeroizing::new(value)).map(Some),
        Err(keyring_core::Error::NoEntry) => Ok(None),
        Err(e) => Err(map_keyring_operation_error(
            &e,
            KeyringOperation::Read,
            &entry_ref.service,
        )),
    }
}

/// Reads the installation's toolset pin key from its fixed coordinate,
/// [`KeyringEntryRef::toolset_pin_key`], reporting a never-written key as
/// `Ok(None)`.
///
/// Read-only: it initializes no keyring backend and mints no key. The caller
/// initializes the platform store first; installation mints the key.
///
/// # Errors
///
/// As [`read_secret_32`].
pub fn read_toolset_pin_key() -> Result<Option<Zeroizing<[u8; 32]>>, WalletError> {
    read_secret_32(&KeyringEntryRef::toolset_pin_key())
}

/// Returns the 32-byte secret at `entry_ref`, minting and storing a fresh one
/// only when the entry has never been written.
///
/// The minted secret is 32 bytes from the operating system's CSPRNG, stored
/// in the [`rotate_keyring_secret_32`] form. Any read failure other than the
/// entry's absence refuses and mints nothing, so a locked or unavailable
/// keyring never replaces an existing secret. The read and the mint are not
/// atomic against another process. Toolset installation serializes them with
/// the installation pin-key lock in [`stellar_agent_core::profile::schema::canonical_data_root`],
/// named by [`stellar_agent_core::profile::schema::TOOLSET_PIN_KEY_LOCK_FILE_NAME`].
///
/// # Errors
///
/// - The refusal of [`owner_key::refuse_reserved_key_coordinate`] for the place
///   of a policy pin, an owner key or the installation's
///   key. [`KeyringEntryRef::toolset_pin_key`] itself is allowed, because
///   toolset installation mints the installation's key here.
/// - Any error of [`read_secret_32`].
/// - [`WalletError`] when the minted secret cannot be written.
pub fn load_or_mint_secret_32(
    entry_ref: &KeyringEntryRef,
) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    if *entry_ref != KeyringEntryRef::toolset_pin_key() {
        owner_key::refuse_reserved_key_coordinate(entry_ref, "keyring_coordinate")?;
    }
    if let Some(secret) = read_secret_32(entry_ref)? {
        return Ok(secret);
    }
    let secret = random_secret_32();
    write_secret_32(entry_ref, &secret)?;
    Ok(secret)
}

/// The detail of a stored secret that is not valid base64.
const KEY_DECODE_FAILED: &str = "keyring.key_decode_failed: the stored key is not valid base64";

/// The detail of a stored secret of another length, up to the length found.
const KEY_LENGTH_ERROR: &str = "keyring.key_length_error: the stored key must be 32 bytes, got ";

/// Decodes a `URL_SAFE_NO_PAD` secret and checks its 32-byte length. The
/// errors are the ones [`malformed_secret_of`] recognizes.
fn decode_secret_32(secret_b64: &str) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let decoded = Zeroizing::new(URL_SAFE_NO_PAD.decode(secret_b64.as_bytes()).map_err(|_| {
        tracing::debug!("stored 32-byte secret base64 decode failed");
        WalletError::Internal(InternalError::UnexpectedState {
            detail: KEY_DECODE_FAILED.to_owned(),
        })
    })?);

    if decoded.len() != 32 {
        return Err(WalletError::Internal(InternalError::UnexpectedState {
            detail: format!("{KEY_LENGTH_ERROR}{}", decoded.len()),
        }));
    }

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(decoded.as_slice());
    Ok(key)
}

/// How a stored 32-byte secret is malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MalformedSecret {
    /// The value is not base64.
    NotBase64,
    /// The value decodes to `got` bytes instead of 32.
    WrongLength { got: usize },
}

/// The malformed secret `error` reports, or `None` for every other failure of
/// a key read.
pub(crate) fn malformed_secret_of(error: &WalletError) -> Option<MalformedSecret> {
    let WalletError::Internal(InternalError::UnexpectedState { detail }) = error else {
        return None;
    };
    if detail == KEY_DECODE_FAILED {
        return Some(MalformedSecret::NotBase64);
    }
    let got = detail.strip_prefix(KEY_LENGTH_ERROR)?.parse().ok()?;
    Some(MalformedSecret::WrongLength { got })
}

/// Gives a malformed audit key its documented `audit.key_decode_failed` or
/// `audit.key_length_error` text. Every other error passes unchanged.
#[must_use]
pub fn audit_key_error(error: WalletError) -> WalletError {
    let detail = match malformed_secret_of(&error) {
        Some(MalformedSecret::NotBase64) => {
            "audit.key_decode_failed: audit HMAC key is not valid base64".to_owned()
        }
        Some(MalformedSecret::WrongLength { got }) => {
            format!("audit.key_length_error: audit HMAC key must be 32 bytes, got {got}")
        }
        None => return error,
    };
    WalletError::Internal(InternalError::UnexpectedState { detail })
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-log tip anchor
// ─────────────────────────────────────────────────────────────────────────────

/// Writes `value` to the keyring entry `entry_ref`, replacing any current
/// value.
///
/// The caller-supplied counterpart to [`rotate_keyring_secret_32`], which only
/// ever writes fresh random bytes. Used for the non-secret bookkeeping the
/// wallet keeps in the keyring, outside the log file: the audit-log tip
/// anchor, its re-anchor counter, and the audit binding. Anyone who can restore
/// the keyring's own storage together with the log can restore an older state.
/// With a headless keyring backend these entries are kept in a file on the
/// same host, and anyone who can write that file can restore older entries or
/// delete one.
///
/// Do NOT route secret material through this helper. Secrets are minted by
/// [`rotate_keyring_secret_32`] and read by [`load_hmac_key_32`], both of which
/// carry the base64 and zeroization discipline this one deliberately does not.
///
/// # Errors
///
/// Returns the refusal of [`owner_key::refuse_reserved_key_coordinate`] for the
/// place of a policy pin, an owner key or the installation's key.
/// Returns [`WalletError`] when the keyring entry cannot be opened or written,
/// mapped through the same secret-safe keyring error discipline as signing-key
/// lookups.
pub fn write_keyring_string(entry_ref: &KeyringEntryRef, value: &str) -> Result<(), WalletError> {
    owner_key::refuse_reserved_key_coordinate(entry_ref, "keyring_coordinate")?;
    let entry = open_entry(entry_ref)?;
    entry
        .set_password(value)
        .map_err(|e| map_keyring_operation_error(&e, KeyringOperation::Write, &entry_ref.service))
}

/// Reads the keyring entry `entry_ref` as a plain string.
///
/// `Ok(None)` means the entry has never been written, the first-run signal the
/// tip anchor's adoption path needs, distinct from a backend failure.
///
/// # Errors
///
/// Returns [`WalletError`] when the keyring entry cannot be opened or read for
/// any reason other than its absence.
pub fn read_keyring_string(entry_ref: &KeyringEntryRef) -> Result<Option<String>, WalletError> {
    let entry = open_entry(entry_ref)?;
    match entry.get_password() {
        Ok(value) => Ok(Some(value)),
        Err(keyring_core::Error::NoEntry) => Ok(None),
        Err(e) => Err(map_keyring_operation_error(
            &e,
            KeyringOperation::Read,
            &entry_ref.service,
        )),
    }
}

/// Platform-keyring record of spent rule approvals beside the attestation key.
#[derive(Debug, Clone)]
pub struct KeyringRuleApprovalSpentStore {
    entry: KeyringEntryRef,
}

impl KeyringRuleApprovalSpentStore {
    /// Derives the spent coordinate from the profile's attestation key.
    #[must_use]
    pub fn new(attestation_key: &KeyringEntryRef) -> Self {
        Self {
            entry: stellar_agent_core::profile::schema::rule_approval_spent_entry_ref(
                attestation_key,
            ),
        }
    }
}

impl stellar_agent_core::approval::RuleApprovalSpentStore for KeyringRuleApprovalSpentStore {
    fn load(&self) -> Result<Option<String>, stellar_agent_core::approval::SpentSetError> {
        read_keyring_string(&self.entry).map_err(|e| {
            stellar_agent_core::approval::SpentSetError::Unavailable { code: e.code() }
        })
    }

    fn store(&self, value: &str) -> Result<(), stellar_agent_core::approval::SpentSetError> {
        write_keyring_string(&self.entry, value).map_err(|e| {
            stellar_agent_core::approval::SpentSetError::Unavailable { code: e.code() }
        })
    }
}

/// Checks the profile's audit binding, then loads its audit chain-root key and
/// pairs it with the anchor store for that profile's log path.
///
/// The single way a keyed audit writer is opened. Both halves come from the same
/// keyring coordinate (the key from the entry itself, the anchor from an
/// account derived from it and the log path), so producing them together removes
/// the shape where a caller loads the key and forgets the anchor. A keyed writer
/// whose appends do not advance the anchor writes rows the rollback guard never
/// covers, which is precisely the class of rows an attacker wants to remove.
///
/// `profile_name` is the selected, reconciled profile name; the binding
/// coordinate derives from it alone. The key's coordinate is refused first
/// when it names a policy pin, an owner key or the installation's key, so no
/// binding records a reserved coordinate. The recorded binding is then compared before the key loads, so
/// a changed binding refuses without a key read. The loaded key is refused
/// when it equals the profile's owner public key. Under
/// [`BindingCheck::Enforce`] an absent binding is recorded only after the key
/// has loaded and passed that check: a recorded binding says a keyed use
/// reached the log, and a profile with no audit key has had none.
///
/// The returned access carries the binding's [`BindingHistory`] from before
/// this call. A writer opened with it refuses to adopt a log whose anchor is
/// missing when the binding was already recorded (`audit.tip_anchor_missing`).
///
/// # Errors
///
/// - [`WalletError::Validation`] wrapping
///   [`ValidationError::AuditLogBindingChanged`] when the recorded binding
///   differs from the profile's or does not parse.
/// - [`WalletError::Validation`] wrapping
///   [`ValidationError::KeyMatchesOwnerPublicKey`] for a key equal to the
///   owner public key.
/// - The refusal of [`owner_key::refuse_reserved_key_coordinate`] for a
///   reserved coordinate.
/// - [`WalletError::Auth`] if the binding cannot be read or recorded, or if
///   the key's keyring entry is unavailable.
/// - [`WalletError::Internal`] with the text of [`audit_key_error`] if the
///   stored key is not valid base64 or not exactly 32 bytes.
pub fn keyed_audit_access(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
) -> Result<KeyedAuditAccess, WalletError> {
    owner_key::refuse_reserved_key_coordinate(
        &profile.audit_log_hash_chain_key_id,
        AUDIT_KEY_FIELD,
    )?;
    let classified = ClassifiedBinding::read(profile, profile_name)?;
    let hmac_key =
        load_hmac_key_32(&profile.audit_log_hash_chain_key_id).map_err(audit_key_error)?;
    owner_key::refuse_owner_public_key(
        hmac_key.as_ref(),
        &owner_key::OwnerKeyContext::for_profile(profile_name, profile),
        AUDIT_KEY_FIELD,
    )?;
    if binding == BindingCheck::Enforce {
        classified.record_if_absent()?;
    }
    let tip_anchor = KeyringTipAnchorStore::shared(
        &profile.audit_log_hash_chain_key_id,
        &profile.audit_log_path,
    );
    Ok(KeyedAuditAccess::new(hmac_key, tip_anchor).with_binding_history(classified.history))
}

/// The profile field an audit-key owner refusal names.
pub const AUDIT_KEY_FIELD: &str = "audit_log_hash_chain_key_id";

/// Compares the profile's audit binding with the record at
/// [`KeyringEntryRef::default_audit_binding`] for `profile_name`.
///
/// - An equal record continues and returns [`BindingHistory::Recorded`].
/// - An absent record is stored under [`BindingCheck::Enforce`] and left
///   absent under [`BindingCheck::CheckOnly`]; either way the call returns
///   [`BindingHistory::NotRecorded`], which describes the state before it.
/// - A record that differs or does not parse refuses.
///
/// # Errors
///
/// - [`WalletError::Validation`] wrapping
///   [`ValidationError::AuditLogBindingChanged`] for a record that differs or
///   does not parse. The message names the profile and the remedy, never a
///   path, a coordinate, or the record.
/// - The keyring error when the record cannot be read, which writes nothing,
///   or cannot be stored.
pub fn check_audit_binding(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
) -> Result<BindingHistory, WalletError> {
    let classified = ClassifiedBinding::read(profile, profile_name)?;
    if binding == BindingCheck::Enforce {
        classified.record_if_absent()?;
    }
    Ok(classified.history)
}

/// A profile's audit binding read and compared, not yet recorded.
///
/// Splits [`check_audit_binding`] so [`keyed_audit_access`] can refuse a
/// changed binding before the key loads and record an absent one only after.
struct ClassifiedBinding {
    store: KeyringAuditBindingStore,
    expected: AuditBinding,
    history: BindingHistory,
}

impl ClassifiedBinding {
    /// Reads the record for `profile_name` and compares it with `profile`'s
    /// binding.
    ///
    /// # Errors
    ///
    /// [`ValidationError::AuditLogBindingChanged`] for a record that differs
    /// or does not parse, and the keyring error when it cannot be read.
    fn read(profile: &Profile, profile_name: &str) -> Result<Self, WalletError> {
        let store = KeyringAuditBindingStore::for_profile(profile_name);
        let expected = AuditBinding::for_profile(profile);
        let recorded = store.classify(&expected)?;
        if recorded.refuses() {
            return Err(WalletError::Validation(
                ValidationError::AuditLogBindingChanged {
                    profile: profile_name.to_owned(),
                },
            ));
        }
        Ok(Self {
            store,
            expected,
            history: recorded.history(),
        })
    }

    /// Records the profile's binding when none was recorded.
    ///
    /// # Errors
    ///
    /// The keyring error when the write fails.
    fn record_if_absent(&self) -> Result<(), WalletError> {
        match self.history {
            BindingHistory::NotRecorded => self.store.store(&self.expected),
            BindingHistory::Recorded => Ok(()),
        }
    }
}

/// The platform-keyring store of one profile's audit binding.
///
/// Reads and writes the record at [`KeyringEntryRef::default_audit_binding`]
/// through [`read_keyring_string`] and [`write_keyring_string`]. An entry the
/// backend reports as absent reads as `None`; any other read failure is an
/// error, so a backend that cannot answer never reads as "nothing recorded".
#[derive(Debug, Clone)]
pub struct KeyringAuditBindingStore {
    entry_ref: KeyringEntryRef,
}

impl KeyringAuditBindingStore {
    /// The store for the profile selected as `profile_name`.
    #[must_use]
    pub fn for_profile(profile_name: &str) -> Self {
        Self {
            entry_ref: KeyringEntryRef::default_audit_binding(profile_name),
        }
    }

    /// The keyring coordinate holding the record.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn entry_ref(&self) -> &KeyringEntryRef {
        &self.entry_ref
    }

    /// Reads the record without parsing it. `Ok(None)` when nothing is
    /// recorded.
    ///
    /// # Errors
    ///
    /// The keyring error for any read failure other than an absent entry.
    pub fn load_raw(&self) -> Result<Option<String>, WalletError> {
        read_keyring_string(&self.entry_ref)
    }

    /// Reads the record and compares it with `expected`.
    ///
    /// # Errors
    ///
    /// The keyring error for any read failure other than an absent entry.
    pub fn classify(&self, expected: &AuditBinding) -> Result<RecordedBinding, WalletError> {
        let raw = self.load_raw()?;
        Ok(RecordedBinding::classify(raw.as_deref(), expected))
    }

    /// Records `binding`, replacing any current record.
    ///
    /// # Errors
    ///
    /// The keyring error when the write fails.
    pub fn store(&self, binding: &AuditBinding) -> Result<(), WalletError> {
        write_keyring_string(&self.entry_ref, &binding.to_keyring_value())
    }
}

/// The platform-keyring implementation of the audit log's tip anchor.
///
/// Holds the anchor, reanchor counter, and outbox commitment for one log path.
/// All derive from the profile's audit-key coordinate and the lexically
/// normalized log path. A repointed `audit_log_path` has coordinates of its own.
/// The audit binding refuses the repointed path until the operator acknowledges it.
///
/// These values are public: the anchor is a count, a public chain hash, and a
/// byte offset. The anchor, the re-anchor counter, and the audit binding live
/// in the keyring, outside the log file. Anyone who can restore the keyring's
/// own storage together with the log can restore an older state. With a
/// headless keyring backend these entries are kept in a file on the same host.
/// Anyone who can write that file can restore older entries or delete one,
/// which needs no key material.
///
/// The store also keeps the audit-key coordinate it was derived from, never
/// the key. A keyed queue append can then read the current key again after
/// a rotation publishes the queue's generation line under a new key.
#[derive(Debug, Clone)]
pub struct KeyringTipAnchorStore {
    audit_key_ref: KeyringEntryRef,
    anchor_ref: KeyringEntryRef,
    counter_ref: KeyringEntryRef,
    outbox_ref: KeyringEntryRef,
    carriers_ref: KeyringEntryRef,
}

impl KeyringTipAnchorStore {
    /// Derives the anchor coordinates for `log_path` from the profile's
    /// audit-key entry reference.
    ///
    /// The service is the audit key's own service, so an operator-overridden
    /// audit coordinate keeps its anchor associated with it; the account is the
    /// audit key's account suffixed with the path digest.
    #[must_use]
    pub fn new(audit_key_ref: &KeyringEntryRef, log_path: &Path) -> Self {
        Self::for_path_digest(
            audit_key_ref,
            &stellar_agent_core::audit_log::tip_anchor::log_path_sha256(log_path),
        )
    }

    /// [`KeyringTipAnchorStore::new`] for a path known only by its digest, as
    /// an [`AuditBinding`] records it.
    #[must_use]
    pub fn for_path_digest(audit_key_ref: &KeyringEntryRef, path_sha256: &[u8; 32]) -> Self {
        let AuditKeyringEntries {
            tip_anchor,
            reanchor_counter,
            outbox_state,
            carrier_record,
        } = AuditKeyringEntries::for_path_digest(audit_key_ref, path_sha256);
        Self {
            audit_key_ref: audit_key_ref.clone(),
            anchor_ref: tip_anchor,
            counter_ref: reanchor_counter,
            outbox_ref: outbox_state,
            carriers_ref: carrier_record,
        }
    }

    /// Returns the anchor store for `log_path` as a shared trait object, ready
    /// to hand to [`stellar_agent_core::audit_log::AuditWriter`].
    #[must_use]
    pub fn shared(audit_key_ref: &KeyringEntryRef, log_path: &Path) -> Arc<dyn TipAnchorStore> {
        Arc::new(Self::new(audit_key_ref, log_path))
    }

    /// The keyring coordinate holding the anchor value.
    #[must_use]
    pub fn anchor_entry_ref(&self) -> &KeyringEntryRef {
        &self.anchor_ref
    }
}

/// Maps a keyring failure into the anchor store's error type.
///
/// The wallet error's `Display` already carries only non-secret coordinates and
/// fixed labels, and the anchor itself is not secret, so the text is forwarded
/// as the detail. A typed [`AuthError`] is carried alongside it so callers can
/// surface a keyring refusal under its own `auth.*` code.
fn anchor_store_error(op: &str, e: &WalletError) -> TipAnchorStoreError {
    let detail = format!("{op}: {e}");
    match e {
        WalletError::Auth(auth) => TipAnchorStoreError::from_auth(detail, auth.clone()),
        _ => TipAnchorStoreError::new(detail),
    }
}

impl TipAnchorStore for KeyringTipAnchorStore {
    /// Reads the audit key at the coordinate this store was derived from.
    ///
    /// The read writes nothing: an absent key stays absent and is reported
    /// as `None`.
    fn reload_audit_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, TipAnchorStoreError> {
        read_secret_32(&self.audit_key_ref)
            .map_err(|e| anchor_store_error("audit key reload failed", &e))
    }

    /// Hashes the generation-zero outbox coordinate, which carries the log
    /// path digest. It reads no secret and survives carrier and key changes.
    fn outbox_evidence_scope(&self) -> Result<[u8; 32], TipAnchorStoreError> {
        let entry = outbox_generation_entry(&self.outbox_ref, 0);
        Ok(stellar_agent_core::audit_log::evidence_scope(
            &entry.service,
            &entry.account,
        ))
    }

    fn load_outbox_owner_state(
        &self,
        carrier_generation: u64,
    ) -> Result<Option<String>, TipAnchorStoreError> {
        read_keyring_string(&outbox_owner_entry(&self.outbox_ref, carrier_generation))
            .map_err(|e| anchor_store_error("outbox owner state read failed", &e))
    }

    fn store_outbox_owner_state(
        &self,
        carrier_generation: u64,
        value: &str,
    ) -> Result<(), TipAnchorStoreError> {
        write_keyring_string(
            &outbox_owner_entry(&self.outbox_ref, carrier_generation),
            value,
        )
        .map_err(|e| anchor_store_error("outbox owner state write failed", &e))
    }

    fn load_carrier_record(
        &self,
    ) -> Result<Option<stellar_agent_core::audit_log::tip_anchor::CarrierRecord>, TipAnchorStoreError>
    {
        read_keyring_string(&self.carriers_ref)
            .map_err(|e| anchor_store_error("carrier record read failed", &e))?
            .map(|raw| stellar_agent_core::audit_log::tip_anchor::CarrierRecord::parse(&raw))
            .transpose()
    }
    fn store_carrier_record(
        &self,
        record: &stellar_agent_core::audit_log::tip_anchor::CarrierRecord,
    ) -> Result<(), TipAnchorStoreError> {
        write_keyring_string(&self.carriers_ref, &record.to_keyring_value()?)
            .map_err(|e| anchor_store_error("carrier record write failed", &e))
    }

    fn load_outbox_state(
        &self,
        generation: u64,
    ) -> Result<Option<stellar_agent_core::audit_log::OutboxState>, TipAnchorStoreError> {
        read_keyring_string(&outbox_generation_entry(&self.outbox_ref, generation))
            .map_err(|e| anchor_store_error("outbox state read failed", &e))?
            .map(|raw| stellar_agent_core::audit_log::OutboxState::parse(&raw))
            .transpose()
    }

    fn store_outbox_state(
        &self,
        generation: u64,
        state: &stellar_agent_core::audit_log::OutboxState,
    ) -> Result<(), TipAnchorStoreError> {
        write_keyring_string(
            &outbox_generation_entry(&self.outbox_ref, generation),
            &state.to_keyring_value(),
        )
        .map_err(|e| anchor_store_error("outbox state write failed", &e))
    }

    fn load_anchor(&self) -> Result<Option<TipAnchor>, TipAnchorStoreError> {
        let raw = read_keyring_string(&self.anchor_ref)
            .map_err(|e| anchor_store_error("anchor read failed", &e))?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        TipAnchor::parse(raw.trim())
            .map(Some)
            .map_err(|e| TipAnchorStoreError::new(format!("anchor value is unusable: {e}")))
    }

    fn load_raw(&self) -> Result<Option<String>, TipAnchorStoreError> {
        read_keyring_string(&self.anchor_ref)
            .map_err(|e| anchor_store_error("anchor read failed", &e))
    }

    fn store_anchor(&self, anchor: &TipAnchor) -> Result<(), TipAnchorStoreError> {
        write_keyring_string(&self.anchor_ref, &anchor.to_keyring_value())
            .map_err(|e| anchor_store_error("anchor write failed", &e))
    }

    fn bump_reanchor_count(&self) -> Result<u64, TipAnchorStoreError> {
        let current = self.reanchor_count()?.unwrap_or(0);
        let next = current.checked_add(1).ok_or_else(|| {
            TipAnchorStoreError::new("audit re-anchor counter overflow".to_owned())
        })?;
        write_keyring_string(&self.counter_ref, &next.to_string())
            .map_err(|e| anchor_store_error("re-anchor counter write failed", &e))?;
        Ok(next)
    }

    fn reanchor_count(&self) -> Result<Option<u64>, TipAnchorStoreError> {
        let raw = read_keyring_string(&self.counter_ref)
            .map_err(|e| anchor_store_error("re-anchor counter read failed", &e))?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        raw.trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|e| TipAnchorStoreError::new(format!("re-anchor counter is unusable: {e}")))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// KeyringSignHandle
// ─────────────────────────────────────────────────────────────────────────────

/// An opaque signing handle backed by a platform keyring entry.
///
/// Holds only the [`KeyringEntryRef`] lookup coordinates and a cached
/// ed25519 public key.  No secret material is held between signing calls.
///
/// # Secret residency
///
/// The signing secret is loaded from the keyring on every [`Self::sign_tx_payload`]
/// call and is held only within that one call.  The `KeyringEntry`
/// is reconstructed on each call so the OS-level keyring handle is not held
/// open between calls (minimizing the cross-call attack surface).
/// All signing methods are async and may yield while the keyring I/O or
/// signing backend completes.
///
/// [`Self::public_key`] returns the cached public key WITHOUT touching the keyring.
///
/// # Self-custodial key handling
///
/// The cached public key is not secret material; it is derived from the
/// secret seed at handle construction time and is retained so callers can
/// perform pre-RPC key-match checks without re-loading the secret.
///
/// # Design note: `KeyringEntry` omitted from the struct
///
/// `keyring_core::Entry` is cheap to construct (a single `Arc` clone and a
/// credential build call).  Reconstructing it on every signing call avoids
/// holding a long-lived OS handle while the wallet is waiting between calls
/// (agents may call `sign_tx_payload` infrequently).  This is the
/// per-call-handle discipline: the OS-level keyring handle is never held open
/// between calls.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_core::profile::schema::KeyringEntryRef;
/// use stellar_agent_network::keyring::signer_from_keyring;
///
/// # async fn example() -> Result<(), stellar_agent_core::WalletError> {
/// # stellar_agent_test_support::keyring_mock::install().ok();
/// let entry_ref = KeyringEntryRef::new("stellar-agent-signer", "my-profile");
/// // (in production, the entry is populated at profile-creation time)
/// let handle = signer_from_keyring(&entry_ref, "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY").await?;
/// let pk = handle.public_key();
/// # Ok(()) }
/// ```
#[non_exhaustive]
pub struct KeyringSignHandle {
    /// Non-secret lookup reference stored in the profile TOML.
    entry_ref: KeyringEntryRef,
    /// Cached ed25519 public key derived at handle construction time.
    ///
    /// Stored as the 32-byte raw representation to avoid holding a
    /// `stellar_strkey` stack-allocated type between async await points.
    cached_pubkey_bytes: [u8; 32],
}

impl KeyringSignHandle {
    /// Returns the cached ed25519 public key without accessing the keyring.
    ///
    /// Use this for pre-RPC key-match checks where re-loading the secret would
    /// be wasteful.  The public key was derived from the secret at handle
    /// construction time and is stable for the handle's lifetime.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    /// use stellar_agent_network::keyring::signer_from_keyring;
    ///
    /// # async fn example() -> Result<(), stellar_agent_core::WalletError> {
    /// # stellar_agent_test_support::keyring_mock::install().ok();
    /// let entry_ref = KeyringEntryRef::new("stellar-agent-signer", "my-profile");
    /// let handle = signer_from_keyring(&entry_ref, "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY").await?;
    /// let pk: stellar_strkey::ed25519::PublicKey = handle.public_key();
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub fn public_key(&self) -> stellar_strkey::ed25519::PublicKey {
        stellar_strkey::ed25519::PublicKey(self.cached_pubkey_bytes)
    }

    /// Signs a SEP-23 transaction payload.
    ///
    /// A mainnet payload exists only under a mainnet transaction
    /// authorization, which `attach_signature_authorized` claims before it
    /// calls the handle; see [`crate::signing::payload`].
    ///
    /// RE-LOADS the secret from the keyring on every call, on the runtime's
    /// blocking pool.  The secret exists only within this call and is zeroized
    /// before the function returns (or unwinds).
    ///
    /// # Zeroization sequence
    ///
    /// 1. `get_password()` result immediately wrapped in
    ///    `Zeroizing<String>`.
    /// 2. `stellar_strkey::ed25519::PrivateKey::from_string` parses the
    ///    S-strkey.
    /// 3. Seed bytes copied into `Zeroizing<[u8; 32]>`.
    /// 4. `zeroize::Zeroize::zeroize(&mut private_key.0)`: explicit
    ///    zeroization of the `Copy` residue in the `PrivateKey` stack local.
    /// 5. `Zeroizing<String>` holding the S-strkey dropped before
    ///    `SoftwareSigningKey` is constructed.
    /// 6. `SoftwareSigningKey::new_from_zeroizing` moves the seed into a
    ///    `SecretBox`, whose `Drop` impl zeroes the heap allocation.
    ///
    /// Signing happens after step 6; the per-call signer is dropped before
    /// `sign_tx_payload` returns, so `SecretBox::drop` fires on every exit
    /// path.
    ///
    /// All `Zeroizing<T>` wrappers fire their `Drop` on every exit path
    /// including panic.
    ///
    /// # Host-swap defense
    ///
    /// After loading the fresh seed, the public key derived from it is
    /// compared against the `cached_pubkey_bytes` that were recorded at
    /// handle construction time.  A mismatch returns
    /// [`AuthError::SignerKeyMismatch`] without signing.  This detects a class
    /// of attacks where an adversary replaces the keyring entry value between
    /// handle construction and signing.  The comparison is one ed25519
    /// scalar-multiply (~50 µs) and is defense-in-depth, not the primary trust
    /// root.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Auth`] wrapping [`AuthError::KeyringNotFound`] if the
    ///   keyring entry does not exist.
    /// - [`WalletError::Auth`] wrapping [`AuthError::KeyringPlatformError`] if
    ///   the credential store operation fails.
    /// - [`WalletError::Auth`] wrapping [`AuthError::KeyringNotFound`] if the
    ///   stored value is not a valid S-strkey (the entry's content is corrupt).
    /// - [`WalletError::Auth`] wrapping [`AuthError::SignerKeyMismatch`] if the
    ///   public key derived from the freshly-loaded seed does not match the
    ///   cached public key from handle construction (host-swap defense).
    /// - [`WalletError::Internal`] if the read task does not finish.
    /// - `network.protected_authorization_refused` for a binding to another key,
    ///   or an authorization outside its validity interval before key access
    ///   or again after the secret read, immediately before signing.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    /// use stellar_agent_network::keyring::signer_from_keyring;
    ///
    /// # async fn example() -> Result<(), stellar_agent_core::WalletError> {
    /// # stellar_agent_test_support::keyring_mock::install().ok();
    /// let entry_ref = KeyringEntryRef::new("stellar-agent-signer-test", "test");
    /// # fn envelope() -> stellar_xdr::TransactionEnvelope { unimplemented!() }
    /// use stellar_agent_network::signing::TxSigningPayload;
    ///
    /// let handle = signer_from_keyring(&entry_ref, "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY").await?;
    /// let payload = TxSigningPayload::for_envelope(&envelope(), "Test SDF Network ; September 2015")?;
    /// let sig = handle.sign_tx_payload(&payload).await?;
    /// assert_eq!(sig.len(), 64);
    /// # Ok(()) }
    /// ```
    pub async fn sign_tx_payload(
        &self,
        payload: &TxSigningPayload,
    ) -> Result<[u8; 64], WalletError> {
        payload.check_authorization_interval()?;
        payload.check_authorized_signer(self).await?;
        let result = self
            .sign_bytes_checked(payload.as_bytes(), || {
                payload.check_authorization_interval()
            })
            .await;
        let service = redact_keyring_coord(&self.entry_ref.service);
        let account = redact_keyring_coord(&self.entry_ref.account);
        let public_key = redact_strkey_first5_last5(self.public_key().to_string().as_ref());
        match &result {
            Ok(_) => tracing::info!(
                target: "keyring",
                event = "keyring.sign.success",
                service = %service,
                account = %account,
                public_key = %public_key,
                "keyring signing operation succeeded"
            ),
            Err(err) => tracing::error!(
                target: "keyring",
                event = "keyring.sign.failure",
                service = %service,
                account = %account,
                public_key = %public_key,
                error_kind = wallet_error_kind(err),
                error_code = err.code(),
                "keyring signing operation failed"
            ),
        }
        result
    }

    /// Loads the seed and signs `payload` with it by delegating to
    /// [`Self::sign_bytes_checked`] with a no-op check.
    async fn sign_bytes(&self, payload: &[u8; 32]) -> Result<[u8; 64], WalletError> {
        self.sign_bytes_checked(payload, || Ok(())).await
    }

    /// Loads the seed, verifies its public key, runs `check`, and signs
    /// `payload` while the guard `check` returns lives. `check` runs after the
    /// read, because a password prompt can outlast an authorization.
    async fn sign_bytes_checked<G>(
        &self,
        payload: &[u8; 32],
        check: impl FnOnce() -> Result<G, WalletError> + Send,
    ) -> Result<[u8; 64], WalletError> {
        let secret = read_seed_blocking(&self.entry_ref).await?;
        sign_payload_verifying_pubkey_checked(secret, payload, &self.cached_pubkey_bytes, check)
    }

    /// Signs a smart-account auth digest using the keyring-stored seed.
    ///
    /// The same zeroize sequence, host-swap public-key verification, and
    /// ed25519 primitive as [`KeyringSignHandle::sign_tx_payload`].
    ///
    /// # Errors
    ///
    /// Same variants as [`KeyringSignHandle::sign_tx_payload`].
    pub async fn sign_auth_digest(
        &self,
        digest: &SmartAccountAuthDigest,
    ) -> Result<[u8; 64], WalletError> {
        self.sign_bytes(digest.as_bytes()).await
    }

    /// Signs a Soroban address-credentials auth-entry payload using the
    /// keyring-stored seed.
    ///
    /// The same zeroize sequence, host-swap public-key verification, and
    /// ed25519 primitive as [`KeyringSignHandle::sign_tx_payload`]. A mainnet
    /// payload exists only under a mainnet Soroban intent authorization. See
    /// [`Signer::sign_soroban_address_auth_payload`] for the call sites.
    ///
    /// # Errors
    ///
    /// Same variants as [`KeyringSignHandle::sign_tx_payload`], with the same
    /// interval checks before key access and again immediately before signing.
    pub async fn sign_soroban_address_auth_payload(
        &self,
        payload: &SorobanAuthPayload,
    ) -> Result<[u8; 64], WalletError> {
        self.sign_soroban_address_auth_payload_checked(payload, || Ok(()))
            .await
    }

    /// Checks consent after loading the payer key, immediately before signing.
    ///
    /// The returned guard stays alive through the signing primitive.
    ///
    /// # Errors
    ///
    /// Returns payload binding, authorization interval, keyring, key mismatch,
    /// or caller check errors.
    pub async fn sign_soroban_address_auth_payload_checked<G: Send>(
        &self,
        payload: &SorobanAuthPayload,
        check: impl FnOnce() -> Result<G, WalletError> + Send,
    ) -> Result<[u8; 64], WalletError> {
        payload.check_authorization_interval()?;
        payload.check_authorized_signer(self).await?;
        self.sign_bytes_checked(payload.as_bytes(), || {
            payload.check_authorization_interval()?;
            check()
        })
        .await
    }

    /// Signs a SEP-53 message digest using the keyring-stored seed.
    ///
    /// The same zeroize sequence, host-swap public-key verification, and
    /// ed25519 primitive as [`KeyringSignHandle::sign_tx_payload`].
    ///
    /// # Errors
    ///
    /// Same variants as [`KeyringSignHandle::sign_tx_payload`].
    pub async fn sign_message(&self, payload: &MessagePayload) -> Result<[u8; 64], WalletError> {
        self.sign_bytes(payload.as_bytes()).await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Signer impl for KeyringSignHandle
// ─────────────────────────────────────────────────────────────────────────────

/// Allows `KeyringSignHandle` to be used at every `&dyn Signer` call site,
/// including `attach_signature`, `attach_signature_authorized`,
/// `fee_bump::build_and_sign_fee_bump`, Soroban auth, smart-account digests,
/// and SEP-53 messages.
///
/// Each signing method delegates to the inherent method of the same name, so
/// the full zeroization sequence and host-swap defense apply.
///
/// `public_key` returns the cached public key without a keyring lookup,
/// matching the Signer contract (fast, no I/O).
#[async_trait]
impl Signer for KeyringSignHandle {
    async fn sign_tx_payload(&self, payload: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
        KeyringSignHandle::sign_tx_payload(self, payload).await
    }

    async fn sign_auth_digest(
        &self,
        digest: &SmartAccountAuthDigest,
    ) -> Result<[u8; 64], WalletError> {
        KeyringSignHandle::sign_auth_digest(self, digest).await
    }

    async fn sign_soroban_address_auth_payload(
        &self,
        payload: &SorobanAuthPayload,
    ) -> Result<[u8; 64], WalletError> {
        KeyringSignHandle::sign_soroban_address_auth_payload(self, payload).await
    }

    async fn sign_message(&self, payload: &MessagePayload) -> Result<[u8; 64], WalletError> {
        KeyringSignHandle::sign_message(self, payload).await
    }

    /// Keyring-stored ed25519 seeds cannot produce WebAuthn assertions;
    /// passkey signing requires a dedicated `PasskeySignHandle`.
    ///
    /// Always returns [`AuthError::SignerKindMismatch`] with
    /// `signer_kind = "keyring"`. The `_auth_digest` and `_credential_id`
    /// parameters are unused; the underscore prefix silences the unused-variable
    /// lint without requiring `#[allow]`.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Auth`] wrapping [`AuthError::SignerKindMismatch`]:
    ///   always, on every call.
    async fn sign_webauthn_assertion(
        &self,
        _auth_digest: &SmartAccountAuthDigest,
        _credential_id: &[u8],
    ) -> Result<WebAuthnAssertion, WalletError> {
        Err(WalletError::Auth(AuthError::SignerKindMismatch {
            signer_kind: "keyring",
            requested_primitive: "sign_webauthn_assertion",
        }))
    }

    async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
        Ok(KeyringSignHandle::public_key(self))
    }
}

/// Constructs a lazy keyring signing handle from the profile's expected
/// public account without opening or reading the keyring entry.
///
/// The first signing call loads the seed and verifies that its derived public
/// key matches `expected_source_g` before producing a signature. This is useful
/// for flows that must durably claim an operation before any secret-key access.
///
/// # Errors
///
/// Refuses empty or reserved coordinates before checking the expected account.
/// Returns a signer-key mismatch error when `expected_source_g` is not a
/// canonical ed25519 public-key strkey.
pub fn lazy_signer_from_keyring(
    entry_ref: &KeyringEntryRef,
    expected_source_g: &str,
) -> Result<KeyringSignHandle, WalletError> {
    for (field, value) in [
        ("keyring_coordinate.service", entry_ref.service.as_str()),
        ("keyring_coordinate.account", entry_ref.account.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(ValidationError::EmptyInput { field }.into());
        }
    }
    owner_key::refuse_reserved_key_coordinate(entry_ref, "keyring_coordinate")?;
    let public_key =
        stellar_strkey::ed25519::PublicKey::from_string(expected_source_g).map_err(|_error| {
            WalletError::Auth(AuthError::SignerKeyMismatch {
                what: "the keyring entry's account",
                expected: "a G-strkey".to_owned(),
                got: "invalid public account".to_owned(),
            })
        })?;
    Ok(KeyringSignHandle {
        entry_ref: entry_ref.clone(),
        cached_pubkey_bytes: public_key.0,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// signer_from_keyring
// ─────────────────────────────────────────────────────────────────────────────

/// Resolves a keyring signing handle from a [`KeyringEntryRef`].
///
/// Looks up the keyring entry identified by `entry_ref`, reads the secret as
/// a `Zeroizing<String>` on the runtime's blocking pool, delegates to
/// `signing::source::signer_from_s_strkey_sync` for the full
/// parse-verify-zeroize sequence (steps 2-6 from the module-level doc),
/// derives the cached public key bytes synchronously via
/// `SoftwareSigningKey::public_key_sync`, then drops the signer immediately so
/// `SecretBox::drop` fires.  Returns a [`KeyringSignHandle`] carrying only the
/// lookup-ref and the cached public key, with no secret material.
///
/// The G-strkey comparison inside `signer_from_s_strkey_sync` ensures no RPC or
/// network call proceeds if the key doesn't match the claimed source, matching
/// the same discipline as `signer_from_env` and `signer_from_ledger`.
///
/// # Errors
///
/// - [`WalletError::Auth`] wrapping [`AuthError::KeyringNotFound`] if the
///   entry does not exist or the stored value is not a valid S-strkey.
/// - [`WalletError::Auth`] wrapping [`AuthError::KeyringPlatformError`] if the
///   credential store operation fails.
/// - [`WalletError::Auth`] wrapping [`AuthError::SignerKeyMismatch`] if the
///   derived public key does not match `expected_source_g`.
/// - [`WalletError::Internal`] if the read task does not finish.
///
/// # Panics
///
/// Never panics.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_core::profile::schema::KeyringEntryRef;
/// use stellar_agent_network::keyring::signer_from_keyring;
///
/// # async fn example() -> Result<(), stellar_agent_core::WalletError> {
/// # stellar_agent_test_support::keyring_mock::install().ok();
/// let entry_ref = KeyringEntryRef::new("stellar-agent-signer", "my-profile");
/// let handle = signer_from_keyring(
///     &entry_ref,
///     "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
/// ).await?;
/// # Ok(()) }
/// ```
pub async fn signer_from_keyring(
    entry_ref: &KeyringEntryRef,
    expected_source_g: &str,
) -> Result<KeyringSignHandle, WalletError> {
    let s_strkey = read_seed_blocking(entry_ref).await?;
    handle_from_seed(entry_ref, s_strkey, expected_source_g)
}

fn signer_from_keyring_sync(
    entry_ref: &KeyringEntryRef,
    expected_source_g: &str,
) -> Result<KeyringSignHandle, WalletError> {
    handle_from_seed(entry_ref, read_seed(entry_ref)?, expected_source_g)
}

/// Reads the S-strkey stored at `entry_ref`.
fn read_seed(entry_ref: &KeyringEntryRef) -> Result<Zeroizing<String>, WalletError> {
    open_entry(entry_ref)?
        .get_password()
        .map(Zeroizing::new)
        .map_err(|e| map_keyring_operation_error(&e, KeyringOperation::Read, &entry_ref.service))
}

/// [`read_seed`] on the runtime's blocking pool.
async fn read_seed_blocking(entry_ref: &KeyringEntryRef) -> Result<Zeroizing<String>, WalletError> {
    let entry_ref = entry_ref.clone();
    run_blocking("signing key read", move || read_seed(&entry_ref)).await?
}

/// Builds the handle of the seed `s_strkey` read at `entry_ref`, refusing a
/// seed that does not derive `expected_source_g`.
fn handle_from_seed(
    entry_ref: &KeyringEntryRef,
    s_strkey: Zeroizing<String>,
    expected_source_g: &str,
) -> Result<KeyringSignHandle, WalletError> {
    // Delegate to the canonical parse-verify-zeroize helper in signing::source.
    // It applies the full zeroization sequence (PrivateKey residue,
    // Zeroizing<String> drop, SecretBox heap) and verifies the G-strkey before
    // returning. The keyring-entry source classifies a parse failure as
    // KeyringNotFound with KeyringMissingCause::InvalidSecret, echoing neither
    // service nor account.
    let signer = signer_from_s_strkey_sync(
        s_strkey,
        expected_source_g,
        SecretStrkeySource::KeyringEntry,
    )?;

    // Derive cached public key from the signer; pk holds no secret material.
    let pk = signer.public_key_sync();
    let cached_pubkey_bytes = pk.0;
    drop(signer);

    tracing::info!(
        target: "keyring",
        event = "keyring.handle.constructed",
        service = %redact_keyring_coord(&entry_ref.service),
        account = %redact_keyring_coord(&entry_ref.account),
        public_key = %redact_strkey_first5_last5(pk.to_string().as_ref()),
        "keyring signing handle constructed"
    );

    Ok(KeyringSignHandle {
        entry_ref: entry_ref.clone(),
        cached_pubkey_bytes,
    })
}

/// The profile's enrolled keyring signer; protected profiles require a valid pin and a matching stored key.
///
/// Synchronous form of [`enrolled_keyring_signer`] for callers that verify the
/// enrolled signer while holding synchronous store locks, without crossing an
/// `.await` point. The identity record beside the seed must serve this profile
/// and chain, and on protected profiles the established `owner`, before the seed
/// is read. Record-key/pin and expected-source/pin equality also precede seed
/// access. Standard testnet callers may pass `None`.
///
/// # Errors
///
/// Refuses invalid enrollment, an identity record that is absent or serves
/// another profile, chain or owner (`auth.enrolled_identity_unusable`), a
/// different stored key, or a keyring load failure.
pub fn enrolled_keyring_signer_sync(
    profile_name: &str,
    profile: &stellar_agent_core::profile::Profile,
    expected_source_g: &str,
    owner: Option<&[u8; 32]>,
) -> Result<KeyringSignHandle, WalletError> {
    use stellar_agent_core::profile::enrolled_signer_pin;
    let pin = enrolled_signer_pin(profile_name, profile)?;
    let record = checked_signer_binding(profile_name, profile, owner)?;
    if let Some(enrolled) = &pin {
        if record.public_key_strkey() != *enrolled {
            return Err(identity_unusable(profile_name, "pin_mismatch"));
        }
        if expected_source_g != enrolled {
            return Err(AuthError::EnrolledIdentityUnusable {
                profile: profile_name.to_owned(),
                reason: "public_key_mismatch",
                enrolled: Some(enrolled.clone()),
                source_flag: None,
            }
            .into());
        }
    }
    let result = signer_from_keyring_sync(&profile.mcp_signer_default, expected_source_g);
    if let Some(enrolled) = pin {
        let derived = match &result {
            Ok(handle) => Some(handle.public_key().to_string().to_string()),
            Err(WalletError::Auth(AuthError::SignerKeyMismatch { got, .. })) => Some(got.clone()),
            _ => None,
        };
        if let Some(derived) = derived
            && derived != enrolled
        {
            return Err(AuthError::EnrolledSignerMismatch {
                profile: profile_name.to_owned(),
                enrolled,
                derived,
            }
            .into());
        }
    }
    result
}

/// The profile's enrolled keyring signer; protected profiles require a valid pin and a matching stored key.
///
/// The identity record beside the seed must serve this profile and chain,
/// and on protected profiles the established `owner`, before the seed is read:
/// see [`read_and_check_signer_binding`]. Standard testnet callers may pass `None`.
/// The whole check runs on the runtime's blocking pool, because it reads the
/// keyring for the record and again for the seed.
///
/// # Errors
/// Refuses invalid enrollment, an identity record that is absent or serves
/// another profile, chain or owner (`auth.enrolled_identity_unusable`), a
/// different stored key, a keyring load failure, or a check that does not finish.
pub async fn enrolled_keyring_signer(
    profile_name: &str,
    profile: &stellar_agent_core::profile::Profile,
    expected_source_g: &str,
    owner: Option<&[u8; 32]>,
) -> Result<KeyringSignHandle, WalletError> {
    let (profile_name, profile) = (profile_name.to_owned(), profile.clone());
    let (expected_source_g, owner) = (expected_source_g.to_owned(), owner.copied());
    run_blocking("enrolled signer check", move || {
        enrolled_keyring_signer_sync(&profile_name, &profile, &expected_source_g, owner.as_ref())
    })
    .await?
}

// ─────────────────────────────────────────────────────────────────────────────
// Enrolled signer identity
// ─────────────────────────────────────────────────────────────────────────────

/// The role an [`EnrolledSigner`] is produced for.
///
/// Both roles name the profile's enrolled agent key: the fee payer of a fee
/// bump is that key too. A SEP-10 session's ephemeral key is not enrolled and
/// has no role here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolledRole {
    /// The agent signer of the profile's actions.
    Agent,
    /// The fee payer of a fee bump.
    FeePayer,
}

impl EnrolledRole {
    /// The role's one-byte tag in the signer fact digest.
    #[must_use]
    fn tag(self) -> u8 {
        match self {
            Self::Agent => 1,
            Self::FeePayer => 2,
        }
    }
}

/// Proof that a profile enrolled a signer key, read from the stored profile
/// and the identity record beside the seed, never from the seed.
///
/// Only [`enrolled_signer`] produces one, and its fields are private:
///
/// ```compile_fail,E0451
/// use stellar_agent_network::keyring::EnrolledSigner;
/// fn forge(p: EnrolledSigner) -> EnrolledSigner { EnrolledSigner { ..p } }
/// ```
///
/// The import alone resolves:
///
/// ```
/// use stellar_agent_network::keyring::EnrolledSigner;
/// fn need(_: Option<EnrolledSigner>) {}
/// need(None);
/// ```
///
/// It implements none of `Serialize`, `Deserialize`, or `Default`:
///
/// ```compile_fail,E0277
/// use stellar_agent_network::keyring::EnrolledSigner;
/// fn need<T: serde::Serialize>() {}
/// need::<EnrolledSigner>();
/// ```
///
/// ```compile_fail,E0277
/// use stellar_agent_network::keyring::EnrolledSigner;
/// fn need<T: serde::de::DeserializeOwned>() {}
/// need::<EnrolledSigner>();
/// ```
///
/// ```compile_fail,E0277
/// use stellar_agent_network::keyring::EnrolledSigner;
/// fn need<T: Default>() {}
/// need::<EnrolledSigner>();
/// ```
/// The `public_key` field cannot be projected outside this crate.
///
/// ```compile_fail,E0616
/// use stellar_agent_network::keyring::EnrolledSigner;
/// fn inspect(p: &EnrolledSigner) { let _ = &p.public_key; }
/// ```
///
/// The `role` field cannot be projected outside this crate.
///
/// ```compile_fail,E0616
/// use stellar_agent_network::keyring::EnrolledSigner;
/// fn inspect(p: &EnrolledSigner) { let _ = &p.role; }
/// ```
///
/// The `seed_entry` field cannot be projected outside this crate.
///
/// ```compile_fail,E0616
/// use stellar_agent_network::keyring::EnrolledSigner;
/// fn inspect(p: &EnrolledSigner) { let _ = &p.seed_entry; }
/// ```
///
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledSigner {
    public_key: [u8; 32],
    role: EnrolledRole,
    seed_entry: KeyringEntryRef,
}

impl EnrolledSigner {
    /// The enrolled public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// The role the signer was produced for.
    #[must_use]
    pub fn role(&self) -> EnrolledRole {
        self.role
    }

    /// The keyring coordinate of the enrolled seed, as the stored profile
    /// names it. A coordinate only: the producer never reads the seed, and
    /// [`lazy_signer_from_keyring`] loads it at the signing call.
    #[must_use]
    pub fn seed_entry(&self) -> &KeyringEntryRef {
        &self.seed_entry
    }

    /// The fact digest under `stellar-agent-authz-fact:signer:v1`.
    ///
    /// Fields, in order: the 32-byte public key, the role's one-byte tag,
    /// `lp(seed service)`, and `lp(seed account)`.
    #[must_use]
    pub(crate) fn fact_digest(&self) -> [u8; 32] {
        use stellar_agent_core::protected::fact::{FACT_LABEL_SIGNER, FactDigest};
        let mut digest = FactDigest::new(FACT_LABEL_SIGNER);
        digest
            .fixed(&self.public_key)
            .tag(self.role.tag())
            .bytes(self.seed_entry.service.as_bytes())
            .bytes(self.seed_entry.account.as_bytes());
        digest.finish()
    }
}

fn identity_unusable(profile: &str, reason: &'static str) -> WalletError {
    WalletError::Auth(AuthError::EnrolledIdentityUnusable {
        profile: profile.to_owned(),
        reason,
        enrolled: None,
        source_flag: None,
    })
}

/// Checks that an identity serves this profile, chain and established owner.
///
/// On protected profiles the caller names the established owner; the record's own
/// owner claim never stands in for it.
///
/// # Errors
/// Returns `bound_elsewhere`, `unbound`, `owner_required`, `owner_mismatch`,
/// or `binding_signature_invalid` for `auth.enrolled_identity_unusable`.
fn check_signer_binding(
    name: &str,
    profile: &Profile,
    record: &stellar_agent_core::profile::signer_identity::SignerIdentityRecord,
    owner: Option<&[u8; 32]>,
) -> Result<(), &'static str> {
    if let Some(binding) = &record.binding
        && (binding.profile != name || binding.chain != profile.chain_id)
    {
        return Err("bound_elsewhere");
    }
    if profile.protection_requirements().is_protected() {
        let Some((bound_owner, _)) = record.binding.as_ref().and_then(|b| b.owner) else {
            return Err("unbound");
        };
        let Some(owner) = owner else {
            return Err("owner_required");
        };
        if *owner != bound_owner {
            return Err("owner_mismatch");
        }
        record
            .verify_owner_signature(&profile.mcp_signer_default)
            .map_err(|_| "binding_signature_invalid")?;
    } else if record.binding.is_none() {
        tracing::warn!(target: "profile.signer_identity",
            "the signer identity record of profile '{name}' names no profile; enroll the signer again to bind it");
    }
    Ok(())
}

/// The identity record stored beside the seed at `seed_ref`, parsed; `None`
/// when no record is stored. The seed itself is never read.
///
/// # Errors
/// Returns a classified keyring error, or `auth.enrolled_identity_unusable`
/// with `unsupported_version`, `malformed_key`, `unsupported_role` or
/// `malformed` for a record that does not parse.
fn read_identity_record(
    name: &str,
    seed_ref: &KeyringEntryRef,
) -> Result<Option<stellar_agent_core::profile::signer_identity::SignerIdentityRecord>, WalletError>
{
    use stellar_agent_core::profile::schema::signer_identity_entry_ref;
    use stellar_agent_core::profile::signer_identity::{
        SignerIdentityRecord, SignerIdentityRecordError,
    };
    let Some(raw) = read_keyring_string(&signer_identity_entry_ref(seed_ref))? else {
        return Ok(None);
    };
    SignerIdentityRecord::parse(&raw)
        .map(Some)
        .map_err(|error| {
            identity_unusable(
                name,
                match error {
                    SignerIdentityRecordError::UnsupportedVersion(_) => "unsupported_version",
                    SignerIdentityRecordError::MalformedKey => "malformed_key",
                    SignerIdentityRecordError::UnsupportedRole => "unsupported_role",
                    _ => "malformed",
                },
            )
        })
}

/// Reads and checks the protected identity without reading the seed.
///
/// Every chain requires the record: a seed without one, as an interrupted
/// enrollment leaves it, signs for no profile. `owner` is the established
/// owner on protected profiles; standard testnet permits `None`.
///
/// # Errors
/// Returns a classified keyring error or `auth.enrolled_identity_unusable`
/// with `missing`, a parse reason, or a `check_signer_binding` reason.
pub fn read_and_check_signer_binding(
    name: &str,
    profile: &Profile,
    owner: Option<&[u8; 32]>,
) -> Result<(), WalletError> {
    checked_signer_binding(name, profile, owner).map(|_| ())
}

fn checked_signer_binding(
    name: &str,
    profile: &Profile,
    owner: Option<&[u8; 32]>,
) -> Result<stellar_agent_core::profile::signer_identity::SignerIdentityRecord, WalletError> {
    let record = read_identity_record(name, &profile.mcp_signer_default)?
        .ok_or_else(|| identity_unusable(name, "missing"))?;
    check_signer_binding(name, profile, &record, owner)
        .map_err(|reason| identity_unusable(name, reason))?;
    Ok(record)
}

/// Produces the enrolled signer of profile `name` for `role`, requiring its
/// key to be `expected_key`.
///
/// Reads the `[mcp_signer_default]` reference from the stored profile in
/// `profiles_dir`, with no overlay, and requires it to equal the reference
/// of `merged_profile` exactly. Its account must be a G-strkey pin. Then
/// reads the identity record at the signer's service, account
/// `enrolled-identity`, and requires it to be an owner-signed agent record whose
/// public key is the pin's and `expected_key`. The seed coordinate is
/// returned, never read. For [`EnrolledRole::FeePayer`], `expected_key` is the
/// fee source a fee bump names, so the fee payer is the enrolled agent key.
///
/// No refusal falls back to the seed or repairs anything.
///
/// # Errors
///
/// - `validation.profile_not_found` or `validation.config_invalid` when the
///   stored profile cannot be read.
/// - `auth.enrolled_signer_unpinned` for a placeholder or malformed pin.
/// - `auth.enrolled_identity_unusable` naming the rule the identity breaks:
///   `disk_disagreement`, `missing`, `malformed`, `unsupported_version`,
///   `malformed_key`, `unsupported_role`, `pin_mismatch`,
///   `public_key_mismatch`, `fee_source_mismatch`, `bound_elsewhere`,
///   `unbound`, `owner_mismatch`, or `binding_signature_invalid`.
/// - The classified keyring error when the record cannot be read.
pub fn enrolled_signer(
    name: &str,
    profiles_dir: &Path,
    merged_profile: &Profile,
    role: EnrolledRole,
    expected_key: &[u8; 32],
    owner: &[u8; 32],
) -> Result<EnrolledSigner, WalletError> {
    use stellar_agent_core::profile::loader::{ProfileLoadError, read_signer_ref_on_disk};

    let stored = read_signer_ref_on_disk(name, profiles_dir).map_err(|error| match error {
        ProfileLoadError::NotFound => WalletError::Validation(ValidationError::ProfileNotFound),
        other => WalletError::Validation(ValidationError::ConfigInvalid {
            component: "profile",
            reason: stellar_agent_core::observability::redact_path_in_message(&format!(
                "the stored signer reference of profile '{name}' cannot be read: {other}"
            )),
        }),
    })?;
    if stored != merged_profile.mcp_signer_default {
        return Err(identity_unusable(name, "disk_disagreement"));
    }
    if stored.is_signer_placeholder() {
        return Err(AuthError::EnrolledSignerUnpinned {
            profile: name.to_owned(),
            reason: "placeholder",
        }
        .into());
    }
    let pin = stellar_strkey::ed25519::PublicKey::from_string(&stored.account).map_err(|_| {
        WalletError::Auth(AuthError::EnrolledSignerUnpinned {
            profile: name.to_owned(),
            reason: "malformed",
        })
    })?;
    let record =
        read_identity_record(name, &stored)?.ok_or_else(|| identity_unusable(name, "missing"))?;
    check_signer_binding(name, merged_profile, &record, Some(owner))
        .map_err(|reason| identity_unusable(name, reason))?;
    if record.public_key() != pin.0 {
        return Err(identity_unusable(name, "pin_mismatch"));
    }
    if record.public_key() != *expected_key {
        return Err(WalletError::Auth(AuthError::EnrolledIdentityUnusable {
            profile: name.to_owned(),
            reason: match role {
                EnrolledRole::Agent => "public_key_mismatch",
                EnrolledRole::FeePayer => "fee_source_mismatch",
            },
            enrolled: Some(record.public_key_strkey()),
            source_flag: None,
        }));
    }
    Ok(EnrolledSigner {
        public_key: record.public_key(),
        role,
        seed_entry: stored,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Private helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Opens a `keyring_core::Entry` for the given [`KeyringEntryRef`].
///
/// Classifies construction failures with their operation and safe cause.
/// A missing default store or rejected coordinate is a platform failure.
fn open_entry(entry_ref: &KeyringEntryRef) -> Result<KeyringEntry, WalletError> {
    KeyringEntry::new(&entry_ref.service, &entry_ref.account).map_err(|e| {
        map_keyring_operation_error(&e, KeyringOperation::Construct, &entry_ref.service)
    })
}

fn redact_keyring_coord(value: &str) -> String {
    if value.chars().count() > 10 {
        let head: String = value.chars().take(5).collect();
        let tail: String = value
            .chars()
            .rev()
            .take(5)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{head}...{tail}")
    } else {
        value.to_owned()
    }
}

fn wallet_error_kind(err: &WalletError) -> &'static str {
    match err {
        WalletError::Auth(AuthError::KeyringLocked) => "AuthError::KeyringLocked",
        WalletError::Auth(AuthError::KeyringPlatformError { .. }) => {
            "AuthError::KeyringPlatformError"
        }
        WalletError::Auth(AuthError::KeyringInteractiveSessionRequired) => {
            "AuthError::KeyringInteractiveSessionRequired"
        }
        WalletError::Auth(AuthError::KeyringNotFound { .. }) => "AuthError::KeyringNotFound",
        WalletError::Auth(AuthError::HardwareUserRefused) => "AuthError::HardwareUserRefused",
        WalletError::Auth(AuthError::SignerKeyMismatch { .. }) => "AuthError::SignerKeyMismatch",
        WalletError::Auth(AuthError::SignerKindMismatch { .. }) => "AuthError::SignerKindMismatch",
        WalletError::Validation(_) => "WalletError::Validation",
        WalletError::Network(_) => "WalletError::Network",
        WalletError::WalletState(_) => "WalletError::WalletState",
        WalletError::Protocol(_) => "WalletError::Protocol",
        WalletError::Ledger(_) => "WalletError::Ledger",
        WalletError::Submission(_) => "WalletError::Submission",
        WalletError::Approval(_) => "WalletError::Approval",
        WalletError::Internal(_) => "WalletError::Internal",
        WalletError::SmartAccount { .. } => "WalletError::SmartAccount",
        _ => "WalletError::Unknown",
    }
}

/// Verifies the key, runs the caller check, and signs while retaining its guard.
/// Called from `sign_bytes_checked` with transaction or Soroban interval checks,
/// followed by the Soroban caller's check, or an accepting check from `sign_bytes`.
fn sign_payload_verifying_pubkey_checked<G>(
    s_strkey: Zeroizing<String>,
    payload: &[u8; 32],
    expected_pubkey_bytes: &[u8; 32],
    check: impl FnOnce() -> Result<G, WalletError>,
) -> Result<[u8; 64], WalletError> {
    // The seed and derived public key verify before the caller's final check.
    let mut private_key =
        stellar_strkey::ed25519::PrivateKey::from_string(&s_strkey).map_err(|_| {
            WalletError::Auth(AuthError::KeyringNotFound {
                cause: KeyringMissingCause::InvalidSecret,
            })
        })?;
    // Step 3: copy seed bytes into Zeroizing.
    let seed_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(private_key.0);
    // Step 4: explicit zeroize of Copy residue.
    // stellar-strkey's PrivateKey is Copy with no Drop/Zeroize, so the residue is zeroized explicitly here.
    zeroize::Zeroize::zeroize(&mut private_key.0);
    // Step 5: release the heap String holding the raw S-strkey.
    drop(s_strkey);

    // Host-swap defense: derive the public key from the freshly-loaded seed
    // and compare to the cached bytes from handle construction.
    // Mismatch → SignerKeyMismatch (no secret echo).  One ed25519 scalar-mult
    // (~50 µs).
    let derived_signing_key = ed25519_dalek::SigningKey::from_bytes(&seed_bytes);
    let derived_pubkey_bytes = derived_signing_key.verifying_key().to_bytes();
    // Explicit drop: signing key holds no further purpose, clear it now.
    drop(derived_signing_key);
    if &derived_pubkey_bytes != expected_pubkey_bytes {
        // stellar-strkey's PublicKey::to_string() returns a heapless String; the second
        // .to_string() (Display) converts to std::String. Removing either call breaks the build.
        let expected_g = stellar_strkey::ed25519::PublicKey(*expected_pubkey_bytes)
            .to_string()
            .to_string();
        let got_g = stellar_strkey::ed25519::PublicKey(derived_pubkey_bytes)
            .to_string()
            .to_string();
        return Err(WalletError::Auth(AuthError::SignerKeyMismatch {
            what: "the cached signing public key",
            expected: expected_g,
            got: got_g,
        }));
    }

    // Step 6: construct the signing key (SecretBox on the heap).
    let signer = SoftwareSigningKey::new_from_zeroizing(seed_bytes);

    // Step 7: sign; `signer` drops at end of scope.
    let _guard = check()?;
    let sig = signer.sign_raw(payload);
    // `signer` drops here; SecretBox::drop zeroes the heap allocation.
    Ok(sig)
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

/// Probes or reads deletion metadata without a legacy headless rebind.
/// Secret bytes are zeroized when the returned value drops.
///
/// # Errors
/// Classifies construction and read failures separately; absence returns `None`.
pub fn read_for_deletion(
    reference: &KeyringEntryRef,
) -> Result<Option<Zeroizing<Vec<u8>>>, WalletError> {
    let entry = KeyringEntry::new(&reference.service, &reference.account).map_err(|e| {
        map_keyring_operation_error(&e, KeyringOperation::Construct, &reference.service)
    })?;
    match stellar_agent_headless_keyring::store::read_secret_without_rebind(&entry) {
        Ok(value) => Ok(Some(Zeroizing::new(value))),
        Err(keyring_core::Error::NoEntry) => Ok(None),
        Err(e) => Err(map_keyring_operation_error(
            &e,
            KeyringOperation::Read,
            &reference.service,
        )),
    }
}

/// Removes a credential and returns whether the active store held it.
///
/// # Errors
/// Classifies construction and deletion failures by the operation that failed.
pub fn delete_profile_entry(reference: &KeyringEntryRef) -> Result<bool, WalletError> {
    let entry = KeyringEntry::new(&reference.service, &reference.account).map_err(|e| {
        map_keyring_operation_error(&e, KeyringOperation::Construct, &reference.service)
    })?;
    match entry.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring_core::Error::NoEntry) => Ok(false),
        Err(e) => Err(map_keyring_operation_error(
            &e,
            KeyringOperation::Delete,
            &reference.service,
        )),
    }
}

pub use stellar_agent_headless_keyring::store::registered_storage_directory as deletion_storage_directory;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in unit tests"
)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use stellar_agent_core::error::ErrorCategory;
    use stellar_agent_test_support::{
        CaptureWriter,
        keyring_mock::{self, gstrkey_for_seed, sstrkey_for_seed, store_sstrkey},
    };

    #[test]
    #[serial_test::serial]
    fn deletion_read_keeps_legacy_headless_store_bytes() {
        use stellar_agent_headless_keyring::{
            crypto::{ProtectionMode, with_legacy_dpapi_open},
            store::HeadlessStore,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.json");
        let bytes = br#"{"version":1,"backend":"headless-dpapi","entries":{"service\u0000account":{"ciphertext_b64":"bGVnYWN5"}}}"#;
        std::fs::write(&path, bytes).unwrap();
        let _restore = keyring_mock::DefaultStoreGuard::install(std::sync::Arc::new(
            HeadlessStore::new(path.clone(), ProtectionMode::Dpapi),
        ));
        let value = with_legacy_dpapi_open(b"fixture".to_vec(), || {
            read_for_deletion(&KeyringEntryRef::new("service", "account"))
        })
        .unwrap()
        .unwrap();
        assert_eq!(&*value, b"fixture");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    #[serial_test::serial]
    fn delete_profile_entry_reports_whether_the_store_held_the_entry() {
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        keyring_mock::install().unwrap();
        let reference = KeyringEntryRef::new("service", "account");
        KeyringEntry::new(&reference.service, &reference.account)
            .unwrap()
            .set_password("fixture")
            .unwrap();
        assert!(delete_profile_entry(&reference).unwrap());
        assert!(!delete_profile_entry(&reference).unwrap());
    }

    #[test]
    #[serial_test::serial]
    fn isolated_init_refuses_and_requests_no_native_store() {
        use stellar_agent_test_support::env_guard::{ScopedEnvVar, non_unicode_value};
        let _store = keyring_mock::DefaultStoreGuard::cleared();
        let _live = ScopedEnvVar::new(
            "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
            Some(std::ffi::OsStr::new("real-platform-keyring")),
        );
        for selector in [
            None,
            Some(std::ffi::OsString::new()),
            Some("unknown".into()),
            Some(non_unicode_value()),
        ] {
            let _env = ScopedEnvVar::new("STELLAR_AGENT_KEYRING_BACKEND", selector.as_deref());
            assert!(
                init_platform_keyring_store()
                    .unwrap_err()
                    .to_string()
                    .contains("STELLAR_AGENT_TEST_STORAGE_ISOLATED")
            );
            assert!(keyring_core::get_default_store().is_none());
            #[cfg(not(feature = "live-platform-keyring"))]
            assert_eq!(
                NATIVE_STORE_REQUESTS.load(std::sync::atomic::Ordering::SeqCst),
                0
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn isolated_init_keeps_the_registered_store() {
        let _backend = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
            "STELLAR_AGENT_KEYRING_BACKEND",
            None,
        );
        let _store = keyring_mock::DefaultStoreGuard::cleared();
        keyring_mock::install().unwrap();
        let original = keyring_core::get_default_store().unwrap();
        let entry = rpc_entry();
        store_raw(&entry, "kept");
        assert!(init_platform_keyring_store().is_ok());
        assert!(Arc::ptr_eq(
            &original,
            &keyring_core::get_default_store().unwrap()
        ));
        assert_eq!(read_rpc_credential(&entry).unwrap().as_str(), "kept");
    }

    #[test]
    #[serial_test::serial]
    fn production_selector_dispatch_preserves_backend_contract() {
        use std::ffi::OsString;
        use stellar_agent_test_support::env_guard::{ScopedEnvVar, non_unicode_value};

        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        for (selector, backend) in [
            (None, KeyringBackend::Platform),
            (Some(OsString::new()), KeyringBackend::Unrecognized),
            (
                Some(OsString::from("unknown")),
                KeyringBackend::Unrecognized,
            ),
            (Some(non_unicode_value()), KeyringBackend::Unrecognized),
            (
                Some(OsString::from("headless-env")),
                KeyringBackend::HeadlessEnv,
            ),
            (
                Some(OsString::from("headless-dpapi")),
                KeyringBackend::HeadlessDpapi,
            ),
        ] {
            let _selector = ScopedEnvVar::new("STELLAR_AGENT_KEYRING_BACKEND", selector.as_deref());
            assert_eq!(active_keyring_backend(), backend);
            let mut native_calls = 0;
            let mut headless_calls = Vec::new();
            let result = dispatch_production_store(
                stellar_agent_headless_keyring::requested_backend(),
                |label| {
                    headless_calls.push(label.to_owned());
                    match label {
                        "headless-env" | "headless-dpapi" => Ok(()),
                        _ => stellar_agent_headless_keyring::init_headless_store(label),
                    }
                },
                || {
                    native_calls += 1;
                    Ok(())
                },
            );
            assert_eq!(
                native_calls,
                u32::from(selector.is_none()),
                "a set selector never falls back to native: {selector:?}"
            );
            // A value that is not Unicode is refused before any backend runs.
            let label = selector.as_deref().and_then(std::ffi::OsStr::to_str);
            assert_eq!(headless_calls, Vec::from_iter(label));
            if backend == KeyringBackend::Unrecognized {
                assert_eq!(result.unwrap_err().code(), "auth.keyring_config_invalid");
            } else {
                result.unwrap();
            }
            assert!(keyring_core::get_default_store().is_none());
        }

        let mut native_calls = 0;
        let error = dispatch_production_store(
            Ok(Some("headless-env".to_owned())),
            |_| Err(HeadlessKeyringInitError::InvalidEnvKey("fixture refusal")),
            || {
                native_calls += 1;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(
            native_calls, 0,
            "headless failure never falls back to native"
        );
        assert_eq!(error.code(), "auth.keyring_config_invalid");
        assert!(error.to_string().contains("fixture refusal"));
        assert!(keyring_core::get_default_store().is_none());
    }

    fn enrolled_profile(mainnet: bool, pin: &str) -> stellar_agent_core::profile::Profile {
        if mainnet {
            stellar_agent_core::profile::Profile::builder_mainnet_named(
                "enrolled",
                "https://rpc.example.invalid",
                "identity-test",
                pin,
                "n",
                "a",
            )
            .build()
        } else {
            stellar_agent_core::profile::Profile::builder_testnet_named(
                "enrolled",
                "identity-test",
                pin,
                "n",
                "a",
            )
            .build()
        }
    }

    #[test]
    #[serial_test::serial]
    fn dpapi_typed_diagnostics_preserve_only_protect_codes() {
        use stellar_agent_headless_keyring::crypto::{CryptoError, ProtectionMode};
        use stellar_agent_headless_keyring::store::HeadlessStore;
        let dir = tempfile::tempdir().unwrap();
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        keyring_core::set_default_store(std::sync::Arc::new(HeadlessStore::new(
            dir.path().join("keyring.json"),
            ProtectionMode::Dpapi,
        )));
        for (inner, expected) in [
            (
                CryptoError::DpapiProtectFailed { code: 2148073483 },
                "DPAPI CryptProtectData failed (error 2148073483) while writing headless-dpapi; if this session cannot access the user's DPAPI master key, try an interactive desktop logon, or configure STELLAR_AGENT_KEYRING_BACKEND=headless-env and STELLAR_AGENT_HEADLESS_KEYRING_KEY",
            ),
            (
                CryptoError::DpapiProtectInternalFailure,
                "headless-dpapi could not protect the value",
            ),
            (CryptoError::SealFailed, "credential store operation failed"),
        ] {
            let error = keyring_core::Error::PlatformFailure(Box::new(inner));
            let classified =
                map_keyring_operation_error(&error, KeyringOperation::Write, "service-sentinel");
            assert_eq!(classified.code(), "auth.keyring_platform_error");
            assert_eq!(
                classified.message(),
                format!("keyring operation failed: write headless-dpapi: {expected}")
            );
            assert!(!format!("{classified:?}").contains("service-sentinel"));
        }
        let nested = keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
            CryptoError::DpapiProtectFailed { code: 2148073483 },
        )));
        assert_eq!(
            map_keyring_operation_error(&nested, KeyringOperation::Write, "service").message(),
            "keyring operation failed: write headless-dpapi: credential store operation failed"
        );
    }

    /// A lock another process holds is reported as such and names the retry,
    /// not as a store that cannot be read.
    #[test]
    #[serial_test::serial]
    fn a_held_headless_store_lock_names_the_retry() {
        use stellar_agent_headless_keyring::{crypto::ProtectionMode, store::HeadlessStore};
        let dir = tempfile::tempdir().unwrap();
        let _restore = keyring_mock::DefaultStoreGuard::install(Arc::new(HeadlessStore::new(
            dir.path().join("keyring.json"),
            ProtectionMode::EnvKey(Arc::new(Zeroizing::new([0x33; 32]))),
        )));
        let lock = std::fs::File::create(dir.path().join("keyring.json.lock")).unwrap();
        lock.lock().unwrap();
        let error = KeyringEntry::new("service-sentinel", "account")
            .unwrap()
            .set_password("value")
            .unwrap_err();
        let classified =
            map_keyring_operation_error(&error, KeyringOperation::Write, "service-sentinel");
        assert_eq!(classified.code(), "auth.keyring_platform_error");
        assert_eq!(
            classified.message(),
            "keyring operation failed: write headless-env: another process holds the headless \
             keyring store; try again when it has finished"
        );
    }

    /// A store directory the system denies is reported with what to do, and
    /// without the text of the I/O error.
    #[test]
    #[serial_test::serial]
    fn a_denied_store_directory_names_the_owner_and_the_mode() {
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        let error = keyring_core::Error::PlatformFailure(Box::new(
            stellar_agent_headless_keyring::store::StoreDirDenied(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "io-error-sentinel",
            )),
        ));
        let classified =
            map_keyring_operation_error(&error, KeyringOperation::Write, "service-sentinel");
        assert_eq!(classified.code(), "auth.keyring_platform_error");
        assert_eq!(
            classified.message(),
            "keyring operation failed: write no default store: the system denies this account \
             access to the folder `headless-keyring` in the wallet's data directory; make the \
             account the owner of the folder and its files, give the folder mode 0700, then try \
             again"
        );
    }

    #[test]
    #[serial_test::serial]
    fn platform_store_initialization_failure_is_platform_error() {
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        #[cfg(not(feature = "live-platform-keyring"))]
        let requests = NATIVE_STORE_REQUESTS.load(std::sync::atomic::Ordering::SeqCst);
        let expected = if cfg!(target_os = "macos") {
            "keyring operation failed: macOS Keychain store initialization failed"
        } else if cfg!(target_os = "linux") {
            "keyring operation failed: Linux Secret Service store initialization failed"
        } else if cfg!(target_os = "windows") {
            "keyring operation failed: Windows Credential Manager store initialization failed"
        } else {
            "keyring operation failed: unsupported-platform credential store initialization failed"
        };
        for (error, cause) in [
            (
                keyring_core::Error::BadStoreFormat("secret-sentinel".to_owned()),
                "credential store is not readable",
            ),
            (
                keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::from_raw_os_error(
                    13,
                ))),
                "credential store access denied (OS error 13)",
            ),
            #[cfg(target_os = "linux")]
            (
                keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                    "service unavailable",
                ))),
                "credential store operation failed",
            ),
            (
                keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other(
                    keyring_mock::WINDOWS_NO_LOGON_SESSION_TEXT,
                ))),
                "credential store requires an interactive logon session",
            ),
        ] {
            let error = install_platform_store(Err(error)).unwrap_err();
            assert_eq!(error.code(), "auth.keyring_platform_error");
            assert_eq!(error.message(), format!("{expected}: {cause}"));
            assert!(!format!("{error:?}").contains("secret-sentinel"));
        }
        #[cfg(not(feature = "live-platform-keyring"))]
        assert_eq!(
            NATIVE_STORE_REQUESTS.load(std::sync::atomic::Ordering::SeqCst),
            requests
        );
    }

    #[test]
    #[serial_test::serial]
    #[cfg(target_os = "windows")]
    fn dpapi_protect_failure_reaches_wallet_error() {
        #[cfg(not(feature = "live-platform-keyring"))]
        let requests = NATIVE_STORE_REQUESTS.load(std::sync::atomic::Ordering::SeqCst);
        use stellar_agent_headless_keyring::crypto::{
            DpapiError, ProtectionMode, with_dpapi_protect_result,
        };
        use stellar_agent_headless_keyring::store::HeadlessStore;
        let dir = tempfile::tempdir().unwrap();
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        keyring_core::set_default_store(std::sync::Arc::new(HeadlessStore::new(
            dir.path().join("keyring.json"),
            ProtectionMode::Dpapi,
        )));
        let entry = keyring_core::Entry::new("service-sentinel", "account-sentinel").unwrap();
        with_dpapi_protect_result(
            Err(DpapiError::Win32 {
                api: "hostile-api-label",
                code: 2148073483,
            }),
            || {
                let error = entry.set_secret(b"secret-sentinel").unwrap_err();
                let classified = super::map_keyring_operation_error(
                    &error,
                    super::KeyringOperation::Write,
                    "service-sentinel",
                );
                assert_eq!(classified.code(), "auth.keyring_platform_error");
                assert_eq!(
                    classified.message(),
                    "keyring operation failed: write headless-dpapi: DPAPI CryptProtectData failed (error 2148073483) while writing headless-dpapi; if this session cannot access the user's DPAPI master key, try an interactive desktop logon, or configure STELLAR_AGENT_KEYRING_BACKEND=headless-env and STELLAR_AGENT_HEADLESS_KEYRING_KEY"
                );
                for sentinel in [
                    "service-sentinel",
                    "account-sentinel",
                    "secret-sentinel",
                    "hostile-api-label",
                ] {
                    assert!(!format!("{classified:?}").contains(sentinel));
                }
            },
        );
        with_dpapi_protect_result(Err(DpapiError::InputTooLarge), || {
            let error = entry.set_secret(b"secret-sentinel").unwrap_err();
            let classified = super::map_keyring_operation_error(
                &error,
                super::KeyringOperation::Write,
                "service-sentinel",
            );
            assert_eq!(classified.code(), "auth.keyring_platform_error");
            assert_eq!(
                classified.message(),
                "keyring operation failed: write headless-dpapi: headless-dpapi could not protect the value"
            );
        });
        #[cfg(not(feature = "live-platform-keyring"))]
        assert_eq!(
            NATIVE_STORE_REQUESTS.load(std::sync::atomic::Ordering::SeqCst),
            requests
        );
    }

    #[test]
    #[serial_test::serial]
    fn dpapi_protect_diagnostic_matches_crypto_display() {
        use stellar_agent_headless_keyring::crypto::CryptoError;
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        let inner = CryptoError::DpapiProtectFailed { code: 2148073483 };
        let expected = inner.to_string();
        let error = keyring_core::Error::PlatformFailure(Box::new(inner));
        let classified = map_keyring_operation_error(&error, KeyringOperation::Write, "service");
        assert_eq!(
            classified.message(),
            format!("keyring operation failed: write no default store: {expected}")
        );
    }

    /// Stores the identity record of `profile`'s signer for the agent key of
    /// `seed`: owner-signed on mainnet, owner-free on testnet.
    fn bind_identity(profile: &stellar_agent_core::profile::Profile, seed: [u8; 32]) {
        use stellar_agent_core::profile::{
            schema::signer_identity_entry_ref, signer_identity::SignerIdentityRecord,
        };
        let key = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let record = if profile.chain_id.is_mainnet() {
            SignerIdentityRecord::signed_for_test(
                key,
                "enrolled",
                profile,
                &ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
            )
        } else {
            SignerIdentityRecord::agent(key, "enrolled", profile.chain_id)
        };
        write_keyring_string(
            &signer_identity_entry_ref(&profile.mcp_signer_default),
            &record.render().unwrap(),
        )
        .unwrap();
    }

    /// The owner [`bind_identity`] signs mainnet records with.
    fn identity_owner() -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[11; 32])
            .verifying_key()
            .to_bytes()
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_mainnet_unpinned_refuses_before_store_read() {
        for pin in ["default", "malformed"] {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            keyring_mock::install().unwrap();
            let profile = enrolled_profile(true, pin);
            let entry = &profile.mcp_signer_default;
            store_sstrkey(&entry.service, &entry.account, &sstrkey_for_seed([1; 32]));
            keyring_mock::inject_error(
                &entry.service,
                &entry.account,
                keyring_core::Error::NoEntry,
            )
            .unwrap();
            let error =
                enrolled_keyring_signer("enrolled", &profile, &gstrkey_for_seed([1; 32]), None)
                    .await
                    .err()
                    .expect("refusal");
            assert_eq!(error.code(), "auth.enrolled_signer_unpinned", "pin={pin}");
            let stored = KeyringEntry::new(&entry.service, &entry.account).unwrap();
            assert!(
                matches!(stored.get_password(), Err(keyring_core::Error::NoEntry)),
                "the injected store error must remain unread for pin={pin}"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_stored_b_expected_b() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let profile = enrolled_profile(true, &gstrkey_for_seed([1; 32]));
        bind_identity(&profile, [1; 32]);
        store_sstrkey(
            &profile.mcp_signer_default.service,
            &profile.mcp_signer_default.account,
            &sstrkey_for_seed([2; 32]),
        );
        let constructions = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _guard = keyring_mock::count_entry_constructions(
            &profile.mcp_signer_default.service,
            &profile.mcp_signer_default.account,
            constructions.clone(),
        );
        let result = enrolled_keyring_signer(
            "enrolled",
            &profile,
            &gstrkey_for_seed([2; 32]),
            Some(&identity_owner()),
        )
        .await;
        let error = result.err().expect("refusal");
        assert_eq!(error.code(), "auth.enrolled_identity_unusable");
        assert!(matches!(
            error,
            WalletError::Auth(AuthError::EnrolledIdentityUnusable {
                profile, reason: "public_key_mismatch", enrolled: Some(enrolled), source_flag: None,
            }) if profile == "enrolled" && enrolled == gstrkey_for_seed([1; 32])
        ));
        assert_eq!(constructions.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_testnet_stored_a_expected_a() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let profile = enrolled_profile(false, &gstrkey_for_seed([1; 32]));
        bind_identity(&profile, [1; 32]);
        store_sstrkey(
            &profile.mcp_signer_default.service,
            &profile.mcp_signer_default.account,
            &sstrkey_for_seed([1; 32]),
        );
        let result =
            enrolled_keyring_signer("enrolled", &profile, &gstrkey_for_seed([1; 32]), None).await;
        assert_eq!(
            result.expect("handle").public_key().to_string().to_string(),
            gstrkey_for_seed([1; 32])
        );
    }

    /// Resolving a signer, signing with it and checking an enrolled signer leave
    /// the only worker free while the key store waits for a password.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_waiting_seed_read_leaves_the_worker_free() {
        use crate::blocking_task::tests::WaitingRead;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let address = gstrkey_for_seed([1; 32]);
        let profile = enrolled_profile(false, &address);
        let seed = &profile.mcp_signer_default;

        let waiting = WaitingRead::install(seed);
        store_sstrkey(&seed.service, &seed.account, &sstrkey_for_seed([1; 32]));
        let handle = waiting
            .run(signer_from_keyring(seed, &address))
            .await
            .unwrap();

        let waiting = WaitingRead::install(seed);
        store_sstrkey(&seed.service, &seed.account, &sstrkey_for_seed([1; 32]));
        let digest = SmartAccountAuthDigest::from_bytes_for_test([0x5a; 32]);
        waiting.run(handle.sign_auth_digest(&digest)).await.unwrap();

        let waiting = WaitingRead::install(seed);
        store_sstrkey(&seed.service, &seed.account, &sstrkey_for_seed([1; 32]));
        bind_identity(&profile, [1; 32]);
        waiting
            .run(enrolled_keyring_signer(
                "enrolled", &profile, &address, None,
            ))
            .await
            .unwrap();
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_testnet_placeholder_preserves_keyring_errors() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let profile = enrolled_profile(false, "default");
        bind_identity(&profile, [1; 32]);
        let result = enrolled_keyring_signer("enrolled", &profile, "default", None).await;
        assert_eq!(
            result.err().expect("absent key").code(),
            "auth.keyring_not_found"
        );
        store_sstrkey(
            &profile.mcp_signer_default.service,
            &profile.mcp_signer_default.account,
            &sstrkey_for_seed([1; 32]),
        );
        let result = enrolled_keyring_signer("enrolled", &profile, "default", None).await;
        assert_eq!(
            result.err().expect("source mismatch").code(),
            "auth.signer_key_mismatch"
        );
    }

    #[test]
    #[serial_test::serial]
    fn enrolled_keyring_signer_sync_refuses_missing_identity_binding() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let profile = enrolled_profile(false, &gstrkey_for_seed([1; 32]));
        store_sstrkey(
            &profile.mcp_signer_default.service,
            &profile.mcp_signer_default.account,
            &sstrkey_for_seed([1; 32]),
        );
        let result =
            enrolled_keyring_signer_sync("enrolled", &profile, &gstrkey_for_seed([1; 32]), None);
        assert_eq!(
            result.err().expect("missing identity").code(),
            "auth.enrolled_identity_unusable"
        );
    }

    #[test]
    #[serial_test::serial]
    fn signer_from_keyring_sync_maps_entry_open_failure() {
        let _store = keyring_mock::DefaultStoreGuard::cleared();
        let entry_ref = KeyringEntryRef::new("stellar-agent-signer-open-fail", "default");
        let err = signer_from_keyring_sync(&entry_ref, &gstrkey_for_seed([1; 32]))
            .err()
            .expect("missing default store must fail open_entry");
        assert_eq!(err.code(), "auth.keyring_platform_error");
        assert!(
            err.message().contains("construct"),
            "expected construct failure from open_entry, got: {}",
            err.message()
        );
    }

    fn json_capture_subscriber(
        writer: CaptureWriter,
    ) -> impl tracing::Subscriber + Send + Sync + 'static {
        tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .with_ansi(false)
            .with_writer(writer)
            .with_max_level(tracing::Level::TRACE)
            .finish()
    }

    #[test]
    #[serial_test::serial]
    fn rotate_keyring_secret_32_creates_base64_32_byte_secret() {
        keyring_mock::install().expect("mock store");
        let service = "stellar-agent-network-rotate-secret-test";
        let entry_name = "default";

        rotate_keyring_secret_32(service, entry_name).expect("rotation ok");

        let entry = KeyringEntry::new(service, entry_name).unwrap();
        let stored = entry.get_password().expect("secret stored");
        let decoded = URL_SAFE_NO_PAD.decode(stored.as_bytes()).unwrap();
        assert_eq!(decoded.len(), 32);
    }

    #[test]
    #[serial_test::serial]
    fn load_hmac_key_32_round_trips_rotate_keyring_secret_32() {
        keyring_mock::install().expect("mock store");
        let service = "stellar-agent-network-load-hmac-test";
        let entry_name = "default";

        rotate_keyring_secret_32(service, entry_name).expect("rotation ok");

        let entry_ref = KeyringEntryRef::new(service, entry_name);
        let loaded = load_hmac_key_32(&entry_ref).expect("load ok");
        assert_eq!(loaded.len(), 32, "loaded key must be exactly 32 bytes");
        // Loading the same entry twice yields the identical key. Compared with a
        // bare `assert!` (not `assert_eq!`) so a failure never prints the key.
        let reloaded = load_hmac_key_32(&entry_ref).expect("reload ok");
        assert!(*loaded == *reloaded, "same entry must load the same key");
    }

    #[test]
    #[serial_test::serial]
    fn load_or_mint_mints_once_and_refuses_other_errors() {
        keyring_mock::install().expect("mock store");
        let entry_ref = KeyringEntryRef::new("stellar-agent-network-mint-test", "pin-key");

        let minted = load_or_mint_secret_32(&entry_ref).expect("first call mints");
        let stored = read_secret_32(&entry_ref)
            .expect("read ok")
            .expect("the minted secret is stored");
        assert!(*minted == *stored, "the stored secret is the minted one");
        let again = load_or_mint_secret_32(&entry_ref).expect("second call reads");
        assert!(*minted == *again, "a second call returns the same secret");

        let absent = KeyringEntryRef::new("stellar-agent-network-mint-test", "locked");
        keyring_mock::inject_error(
            &absent.service,
            &absent.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("locked"))),
        )
        .unwrap();
        let err = load_or_mint_secret_32(&absent).unwrap_err();
        assert_ne!(err.category(), ErrorCategory::Internal, "{err:?}");
        let entry = KeyringEntry::new(&absent.service, &absent.account).unwrap();
        assert!(
            matches!(entry.get_password(), Err(keyring_core::Error::NoEntry)),
            "a refused read must mint nothing"
        );
    }

    #[test]
    #[serial_test::serial]
    fn read_secret_32_reports_absence_as_none() {
        keyring_mock::install().expect("mock store");
        let entry_ref = KeyringEntryRef::new("stellar-agent-network-read-secret", "pin-key");
        assert!(read_secret_32(&entry_ref).expect("absence is ok").is_none());

        rotate_keyring_secret_32(&entry_ref.service, &entry_ref.account).expect("rotation ok");
        let read = read_secret_32(&entry_ref)
            .expect("read ok")
            .expect("present");
        let loaded = load_hmac_key_32(&entry_ref).expect("load ok");
        assert!(*read == *loaded, "both readers decode the same secret");

        KeyringEntry::new(&entry_ref.service, &entry_ref.account)
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode([0u8; 16]))
            .unwrap();
        let err = read_secret_32(&entry_ref).unwrap_err();
        assert_eq!(err.category(), ErrorCategory::Internal);

        keyring_mock::inject_error(
            &entry_ref.service,
            &entry_ref.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("locked"))),
        )
        .unwrap();
        assert!(
            read_secret_32(&entry_ref).is_err(),
            "a read failure is not absence"
        );
    }

    #[test]
    #[serial_test::serial]
    fn load_hmac_key_32_rejects_non_32_byte_secret() {
        keyring_mock::install().expect("mock store");
        let entry_ref = KeyringEntryRef::new("stellar-agent-network-load-hmac-bad-len", "default");
        // A base64 secret that decodes to 16 bytes must be rejected as an
        // internal invariant violation, not silently truncated or padded.
        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        entry
            .set_password(&URL_SAFE_NO_PAD.encode([0u8; 16]))
            .unwrap();

        let err = load_hmac_key_32(&entry_ref).unwrap_err();
        assert_eq!(err.category(), ErrorCategory::Internal);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn soroban_binding_refuses_another_key() {
        keyring_mock::install().expect("mock store");
        let seed = [0xBC; 32];
        let entry_ref = KeyringEntryRef::new("stellar-agent-keyring-soroban-binding", "default");
        store_sstrkey(
            &entry_ref.service,
            &entry_ref.account,
            &sstrkey_for_seed(seed),
        );
        let handle = signer_from_keyring(&entry_ref, &gstrkey_for_seed(seed))
            .await
            .unwrap();
        let bytes = [0x3c; 32];
        let wrong = SorobanAuthPayload::bound_for_test(bytes, [0; 32]);
        let inert = stellar_agent_test_support::inert_dispatcher();
        let writer = CaptureWriter::new();
        let dispatch = tracing::Dispatch::new(json_capture_subscriber(writer.clone()));
        let guard = tracing::dispatcher::set_default(&dispatch);
        tracing::callsite::rebuild_interest_cache();
        let error = handle
            .sign_soroban_address_auth_payload(&wrong)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "network.protected_authorization_refused");
        drop(guard);
        drop(inert);
        assert!(writer.captured_str().contains("signer_key_mismatch"));
        let key = SoftwareSigningKey::new_from_bytes(seed);
        for payload in [
            SorobanAuthPayload::from_bytes_for_test(bytes),
            SorobanAuthPayload::bound_for_test(bytes, handle.public_key().0),
        ] {
            let signature = handle
                .sign_soroban_address_auth_payload(&payload)
                .await
                .unwrap();
            assert_eq!(signature, key.sign_raw(&bytes));
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn transaction_binding_refuses_another_key() {
        keyring_mock::install().expect("mock store");
        let seed = [0xBC; 32];
        let entry_ref =
            KeyringEntryRef::new("stellar-agent-keyring-transaction-binding", "default");
        store_sstrkey(
            &entry_ref.service,
            &entry_ref.account,
            &sstrkey_for_seed(seed),
        );
        let handle = signer_from_keyring(&entry_ref, &gstrkey_for_seed(seed))
            .await
            .unwrap();
        let bytes = [0x3c; 32];
        let wrong = TxSigningPayload::bound_for_test(bytes, [0; 32]);
        let inert = stellar_agent_test_support::inert_dispatcher();
        let writer = CaptureWriter::new();
        let dispatch = tracing::Dispatch::new(json_capture_subscriber(writer.clone()));
        let guard = tracing::dispatcher::set_default(&dispatch);
        tracing::callsite::rebuild_interest_cache();
        let error = handle.sign_tx_payload(&wrong).await.unwrap_err();
        assert_eq!(error.code(), "network.protected_authorization_refused");
        drop(guard);
        drop(inert);
        assert!(writer.captured_str().contains("signer_key_mismatch"));
        let key = SoftwareSigningKey::new_from_bytes(seed);
        for payload in [
            TxSigningPayload::from_bytes_for_test(bytes),
            TxSigningPayload::bound_for_test(bytes, handle.public_key().0),
        ] {
            let signature = handle.sign_tx_payload(&payload).await.unwrap();
            assert_eq!(signature, key.sign_raw(&bytes));
        }
    }

    /// Both payload kinds check the interval before and after the secret read.
    /// Interval failure skips the caller check; its guard otherwise spans signing.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn transaction_signing_rechecks_the_authorization_after_the_secret_read() {
        use crate::signing::software::KEY_ADDRESSES;
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        struct SigningGuard;
        impl Drop for SigningGuard {
            fn drop(&mut self) {
                KEY_ADDRESSES
                    .with_borrow(|addresses| assert_eq!(addresses.len(), 1, "guard spans signing"));
            }
        }
        let seed = [0xBE; 32];
        let entry_ref = KeyringEntryRef::new("stellar-agent-keyring-interval", "default");
        let clock = Arc::new(crate::clock::set_now_ms_for_test(1_500));
        let read_at_ms = Arc::new(AtomicU64::new(1_500));
        let reads = Arc::new(AtomicUsize::new(0));
        let hook_reads = Arc::clone(&reads);
        // The installed store outlives the test; a weak reference lets the
        // clock override end when the test drops `clock`.
        let (hook_clock, hook_time) = (Arc::downgrade(&clock), Arc::clone(&read_at_ms));
        keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
            &entry_ref.service,
            &entry_ref.account,
            Arc::new(move || {
                hook_reads.fetch_add(1, Ordering::SeqCst);
                if let Some(clock) = hook_clock.upgrade() {
                    clock.set(hook_time.load(Ordering::SeqCst));
                }
            }),
        )])
        .unwrap();
        store_sstrkey(
            &entry_ref.service,
            &entry_ref.account,
            &sstrkey_for_seed(seed),
        );
        let handle = signer_from_keyring(&entry_ref, &gstrkey_for_seed(seed))
            .await
            .unwrap();
        let bytes = [0x3c; 32];
        let payload =
            TxSigningPayload::bound_between_for_test(bytes, handle.public_key().0, 1_000, 2_000);
        let soroban =
            SorobanAuthPayload::bound_between_for_test(bytes, handle.public_key().0, 1_000, 2_000);
        for kind in ["transaction", "soroban", "checked"] {
            for initial in [true, false] {
                for (now_ms, label) in [(999, "not_yet_valid"), (2_000, "expired")] {
                    read_at_ms.store(now_ms, Ordering::SeqCst);
                    clock.set(if initial { now_ms } else { 1_500 });
                    reads.store(0, Ordering::SeqCst);
                    let caller_checks = AtomicUsize::new(0);
                    let inert = stellar_agent_test_support::inert_dispatcher();
                    let writer = CaptureWriter::new();
                    let dispatch = tracing::Dispatch::new(json_capture_subscriber(writer.clone()));
                    let guard = tracing::dispatcher::set_default(&dispatch);
                    tracing::callsite::rebuild_interest_cache();
                    let result = match kind {
                        "transaction" => handle.sign_tx_payload(&payload).await,
                        "soroban" => handle.sign_soroban_address_auth_payload(&soroban).await,
                        _ => {
                            handle
                                .sign_soroban_address_auth_payload_checked(&soroban, || {
                                    caller_checks.fetch_add(1, Ordering::SeqCst);
                                    Ok(())
                                })
                                .await
                        }
                    };
                    let code = result.err().map(|e| e.code());
                    assert_eq!(reads.load(Ordering::SeqCst), usize::from(!initial));
                    assert_eq!(caller_checks.load(Ordering::SeqCst), 0);
                    drop(guard);
                    drop(inert);
                    assert_eq!(
                        code,
                        Some("network.protected_authorization_refused"),
                        "read at {now_ms}"
                    );
                    let logs = writer.captured_str();
                    assert!(
                        logs.contains(&format!("\"precondition\":\"{label}\"")),
                        "{logs}"
                    );
                    if kind == "transaction" && !initial {
                        assert!(logs.contains("keyring.sign.failure"), "{logs}");
                    }
                    assert!(!logs.contains("keyring.sign.success"), "{logs}");
                }
            }
        }
        read_at_ms.store(1_999, Ordering::SeqCst);
        clock.set(1_500);
        let expected = SoftwareSigningKey::new_from_bytes(seed).sign_raw(&bytes);
        assert_eq!(handle.sign_tx_payload(&payload).await.unwrap(), expected);
        assert_eq!(
            handle
                .sign_soroban_address_auth_payload(&soroban)
                .await
                .unwrap(),
            expected
        );
        let mut checks = 0;
        assert_eq!(
            handle
                .sign_soroban_address_auth_payload_checked(&soroban, || {
                    checks += 1;
                    KEY_ADDRESSES.with_borrow_mut(Vec::clear);
                    Ok(SigningGuard)
                })
                .await
                .unwrap(),
            expected
        );
        assert_eq!(checks, 1);
    }

    /// Every typed method of the handle signs its payload's bytes with the
    /// stored key, both as inherent methods and through the trait, and the
    /// message signature verifies against the SEP-53 digest.
    #[tokio::test]
    #[serial_test::serial]
    async fn every_typed_method_signs_with_the_stored_key() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        keyring_mock::install().expect("mock store");
        let seed = [0xBC_u8; 32];
        let entry_ref = KeyringEntryRef::new("stellar-agent-keyring-typed-methods", "default");
        let expected_g = gstrkey_for_seed(seed);
        store_sstrkey(
            &entry_ref.service,
            &entry_ref.account,
            &sstrkey_for_seed(seed),
        );
        let handle = signer_from_keyring(&entry_ref, &expected_g).await.unwrap();
        let key = SoftwareSigningKey::new_from_bytes(seed);
        let bytes = [0x3C_u8; 32];

        let tx = TxSigningPayload::from_bytes_for_test(bytes);
        let digest = SmartAccountAuthDigest::from_bytes_for_test(bytes);
        let soroban = SorobanAuthPayload::from_bytes_for_test(bytes);
        let message = MessagePayload::sep53(b"keyring message");
        assert_eq!(
            handle.sign_tx_payload(&tx).await.unwrap(),
            key.sign_raw(&bytes)
        );
        assert_eq!(
            handle.sign_auth_digest(&digest).await.unwrap(),
            key.sign_raw(&bytes)
        );
        assert_eq!(
            handle
                .sign_soroban_address_auth_payload(&soroban)
                .await
                .unwrap(),
            key.sign_raw(&bytes)
        );
        let inherent = handle.sign_message(&message).await.unwrap();
        let through_trait = Signer::sign_message(&handle, &message).await.unwrap();
        assert_eq!(inherent, through_trait);
        VerifyingKey::from_bytes(&handle.public_key().0)
            .unwrap()
            .verify(message.as_bytes(), &Signature::from_bytes(&inherent))
            .expect("the message signature verifies against the SEP-53 digest");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn keyring_events_redact_account_coordinates() {
        keyring_mock::install().expect("mock store");
        let seed = [0xCE_u8; 32];
        let expected_g = gstrkey_for_seed(seed);
        for account in ["default", expected_g.as_str()] {
            let entry_ref = KeyringEntryRef::new("stellar-agent-keyring-g-account", account);
            store_sstrkey(
                &entry_ref.service,
                &entry_ref.account,
                &sstrkey_for_seed(seed),
            );
            let redacted_account = redact_keyring_coord(account);
            let expected_account_field = format!("\"account\":\"{redacted_account}\"");

            // 1. Handle construction (INFO)
            let writer = CaptureWriter::new();
            let dispatch = tracing::Dispatch::new(json_capture_subscriber(writer.clone()));
            let guard = tracing::dispatcher::set_default(&dispatch);
            tracing::callsite::rebuild_interest_cache();
            let handle = signer_from_keyring(&entry_ref, &expected_g).await.unwrap();
            drop(guard);
            let logs = writer.captured_str();
            assert!(logs.contains("keyring.handle.constructed"), "{logs}");
            assert!(logs.contains("\"target\":\"keyring\""), "{logs}");
            assert!(
                logs.contains(&redact_keyring_coord(&entry_ref.service)),
                "{logs}"
            );
            assert!(
                logs.contains(&redact_strkey_first5_last5(&expected_g)),
                "{logs}"
            );
            assert!(!logs.contains(&entry_ref.service), "{logs}");
            assert!(logs.contains(&expected_account_field), "{logs}");
            assert!(!logs.contains(&expected_g), "{logs}");

            // 2. Successful signing (INFO)
            let writer = CaptureWriter::new();
            let dispatch = tracing::Dispatch::new(json_capture_subscriber(writer.clone()));
            let guard = tracing::dispatcher::set_default(&dispatch);
            tracing::callsite::rebuild_interest_cache();
            let sig = handle
                .sign_tx_payload(&TxSigningPayload::from_bytes_for_test([0x03_u8; 32]))
                .await
                .unwrap();
            drop(guard);
            assert_eq!(sig.len(), 64);
            let logs = writer.captured_str();
            assert!(logs.contains("keyring.sign.success"), "{logs}");
            assert!(logs.contains("\"target\":\"keyring\""), "{logs}");
            assert!(
                logs.contains(&redact_keyring_coord(&entry_ref.service)),
                "{logs}"
            );
            assert!(
                logs.contains(&redact_strkey_first5_last5(&expected_g)),
                "{logs}"
            );
            assert!(!logs.contains(&entry_ref.service), "{logs}");
            assert!(logs.contains(&expected_account_field), "{logs}");
            assert!(!logs.contains(&expected_g), "{logs}");

            // 3. Failed signing (ERROR)
            store_sstrkey(
                &entry_ref.service,
                &entry_ref.account,
                &sstrkey_for_seed([0xCF_u8; 32]),
            );
            let writer = CaptureWriter::new();
            let dispatch = tracing::Dispatch::new(json_capture_subscriber(writer.clone()));
            let guard = tracing::dispatcher::set_default(&dispatch);
            tracing::callsite::rebuild_interest_cache();
            let err = handle
                .sign_tx_payload(&TxSigningPayload::from_bytes_for_test([0x04_u8; 32]))
                .await
                .unwrap_err();
            drop(guard);
            assert_eq!(err.code(), "auth.signer_key_mismatch");
            assert_eq!(
                err.message(),
                format!(
                    "signing key public key '{}' does not match the cached signing public key '{expected_g}'",
                    gstrkey_for_seed([0xCF_u8; 32])
                )
            );
            let logs = writer.captured_str();
            assert!(logs.contains("keyring.sign.failure"), "{logs}");
            assert!(logs.contains("\"target\":\"keyring\""), "{logs}");
            assert!(logs.contains("AuthError::SignerKeyMismatch"), "{logs}");
            assert!(logs.contains("auth.signer_key_mismatch"), "{logs}");
            assert!(
                logs.contains(&redact_keyring_coord(&entry_ref.service)),
                "{logs}"
            );
            assert!(
                logs.contains(&redact_strkey_first5_last5(&expected_g)),
                "{logs}"
            );
            assert!(!logs.contains(&entry_ref.service), "{logs}");
            assert!(logs.contains(&expected_account_field), "{logs}");
            assert!(!logs.contains(&expected_g), "{logs}");
        }
    }

    #[test]
    fn redact_keyring_coord_is_char_safe_and_preserves_ascii() {
        // Non-ASCII values longer than 10 bytes: byte slicing at index 5 panics.
        let six_non_ascii = "éééééé";
        assert_eq!(redact_keyring_coord(six_non_ascii), six_non_ascii);

        let ten_non_ascii = "ééééé🦀🦀🦀🦀🦀";
        assert_eq!(redact_keyring_coord(ten_non_ascii), ten_non_ascii);

        let eleven_non_ascii = "éééééX🦀🦀🦀🦀🦀";
        assert_eq!(redact_keyring_coord(eleven_non_ascii), "ééééé...🦀🦀🦀🦀🦀");

        // ASCII coordinates retain their first and last five characters.
        assert_eq!(redact_keyring_coord("default"), "default");
        assert_eq!(redact_keyring_coord("0123456789"), "0123456789");
        assert_eq!(redact_keyring_coord("0123456789a"), "01234...6789a");
        let g = gstrkey_for_seed([0xAA_u8; 32]);
        assert_eq!(
            redact_keyring_coord(&g),
            format!("{}...{}", &g[..5], &g[g.len() - 5..])
        );
    }

    // ── open_entry with no default store ─────────────────────────────────────

    /// Asserts that `KeyringSignHandle::sign_webauthn_assertion` (via the
    /// `Signer` trait impl) returns `AuthError::SignerKindMismatch` with
    /// `signer_kind = "keyring"`.
    ///
    /// The `KeyringSignHandle` wraps an ed25519 seed stored in the platform
    /// keyring; it cannot produce secp256r1 / WebAuthn assertions. The refusal
    /// must be immediate and must not trigger a keyring read.
    ///
    /// This test constructs a `KeyringSignHandle` directly rather than going
    /// through `signer_from_keyring`, since the latter requires a populated
    /// keyring entry; the refusal fires before any field on the handle is read.
    #[tokio::test]
    async fn keyring_signer_refuses_webauthn_assertion_with_kind_mismatch() {
        use stellar_agent_core::error::AuthError;

        // Construct a handle with a fixed pubkey; the refusal fires before
        // any keyring lookup, so the entry coordinates need not exist.
        let handle = KeyringSignHandle {
            entry_ref: KeyringEntryRef::new("test-service", "test-account"),
            cached_pubkey_bytes: [0u8; 32],
        };
        let auth_digest = SmartAccountAuthDigest::from_bytes_for_test([0xAB_u8; 32]);
        let credential_id = b"test-credential-id";

        let err = (<KeyringSignHandle as Signer>::sign_webauthn_assertion(
            &handle,
            &auth_digest,
            credential_id,
        ))
        .await
        .unwrap_err();

        assert_eq!(err.code(), "auth.signer_kind_mismatch");
        match err {
            WalletError::Auth(AuthError::SignerKindMismatch {
                signer_kind,
                requested_primitive,
            }) => {
                assert_eq!(signer_kind, "keyring");
                assert_eq!(requested_primitive, "sign_webauthn_assertion");
            }
            other => panic!("expected SignerKindMismatch, got: {other:?}"),
        }
    }

    #[test]
    #[serial_test::serial]
    fn open_entry_without_store_returns_platform_error() {
        // `#[serial]` alongside the store-installing tests: this test unsets the
        // process-global keyring store and then asserts a lookup fails, so a
        // sibling test re-installing the default store between those two steps
        // would race it. Serializing against the store mutators removes the race
        // without weakening the assertion.
        // Explicitly unset the store so the test is not order-dependent.
        keyring_core::unset_default_store();

        let entry_ref = KeyringEntryRef::new("stellar-agent-test-no-store", "x");
        let result = open_entry(&entry_ref);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.category(), ErrorCategory::Auth);
        assert_eq!(err.code(), "auth.keyring_platform_error");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn lazy_signer_construction_does_not_open_the_keyring() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        keyring_mock::install().unwrap();
        for (service, account, code) in [
            ("", "marker-secret", "validation.empty_input"),
            (" \t", "marker-secret", "validation.empty_input"),
            ("marker-secret", "", "validation.empty_input"),
            ("marker-secret", " \n ", "validation.empty_input"),
            (
                "marker-secret",
                "marker-policy-pin",
                "validation.policy_pin_coordinate",
            ),
            (
                "stellar-agent-toolsets",
                "marker-secret",
                "validation.installation_key_coordinate",
            ),
        ] {
            let constructions = Arc::new(AtomicUsize::new(0));
            let reads = Arc::new(AtomicUsize::new(0));
            let observed = Arc::clone(&reads);
            keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                service,
                account,
                Arc::new(move || {
                    observed.fetch_add(1, Ordering::SeqCst);
                }),
            )])
            .unwrap();
            let _guard = keyring_mock::count_entry_constructions(
                service,
                account,
                Arc::clone(&constructions),
            );
            for expected in [gstrkey_for_seed([0x42; 32]), "bad-account".to_owned()] {
                let error =
                    lazy_signer_from_keyring(&KeyringEntryRef::new(service, account), &expected)
                        .err()
                        .unwrap();
                assert_eq!(error.code(), code);
                stellar_agent_test_support::rejected_value::assert_no_marker(&error, "marker");
            }
            assert_eq!(constructions.load(Ordering::SeqCst), 0);
            assert_eq!(reads.load(Ordering::SeqCst), 0);
        }
        keyring_core::unset_default_store();
        let expected_g = gstrkey_for_seed([0x42; 32]);
        let entry_ref = KeyringEntryRef::new("stellar-agent-lazy-signer-test", "default");

        let handle = lazy_signer_from_keyring(&entry_ref, &expected_g)
            .expect("public identity alone constructs the handle");
        assert_eq!(handle.public_key().to_string(), expected_g.as_str());

        let error = handle
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test([0x11; 32]))
            .await
            .expect_err("first signature call must open the missing keyring");
        assert_eq!(error.code(), "auth.keyring_platform_error");
        let error = lazy_signer_from_keyring(&entry_ref, "not-a-g-strkey")
            .err()
            .expect("an invalid account refuses");
        assert_eq!(error.code(), "auth.signer_key_mismatch");
        assert_eq!(
            error.message(),
            "signing key public key 'invalid public account' does not match the keyring entry's account 'a G-strkey'"
        );
    }

    /// A malformed source account gets the fixed text, with no fragment of it.
    #[test]
    fn refused_source_account_stays_out_of_the_mismatch() {
        let entry_ref = KeyringEntryRef::new("stellar-agent-lazy-signer-test", "default");
        let refused = "credm-the-rest-of-a-malformed-account-mark7";
        let error = lazy_signer_from_keyring(&entry_ref, refused)
            .err()
            .expect("a malformed source account must refuse");
        assert_eq!(error.code(), "auth.signer_key_mismatch");
        for fragment in ["credm", "mark7"] {
            stellar_agent_test_support::rejected_value::assert_no_marker(&error, fragment);
        }
    }

    /// A corrupt secret reaches the decode event in no form, and the event
    /// fires.
    #[test]
    fn corrupt_hmac_secret_stays_out_of_the_decode_event() {
        let writer = CaptureWriter::new();
        let subscriber = json_capture_subscriber(writer.clone());
        let _inert = stellar_agent_test_support::log_capture::inert_dispatcher();
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            assert_eq!(
                decode_secret_32("~").err().unwrap().code(),
                "internal.unexpected_state"
            );
        });
        let logs = writer.captured_str();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 1, "{logs}");
        // The byte value of '~' is 126. Decoder byte and offset details must
        // not enter the event, regardless of numeric tracing metadata. The
        // flattened event holds only the formatter's metadata and the message.
        let event = events[0].as_object().expect("event object");
        assert_eq!(
            event["message"], "stored 32-byte secret base64 decode failed",
            "{logs}"
        );
        let mut keys: Vec<&str> = event.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["level", "message", "target", "timestamp"], "{logs}");
    }

    // ── Audit-log tip anchor ─────────────────────────────────────────────────

    fn audit_ref() -> KeyringEntryRef {
        KeyringEntryRef::new("stellar-agent-audit-anchor-test", "default")
    }

    /// A malformed key of the installation reports the store's own text, and only
    /// an audit key gets the `audit.*` text.
    #[test]
    #[serial_test::serial]
    fn only_a_malformed_audit_key_is_reported_as_one() {
        keyring_mock::install().unwrap();
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile =
            stellar_agent_core::profile::Profile::builder_testnet_named("m", "s", "a", "n", "a")
                .build();
        let store = |place: &KeyringEntryRef, value: &str| {
            KeyringEntry::new(&place.service, &place.account)
                .unwrap()
                .set_password(value)
                .unwrap();
        };
        for (stored, toolset, audit) in [
            (
                "not base64!",
                "keyring.key_decode_failed: the stored key is not valid base64",
                "audit.key_decode_failed: audit HMAC key is not valid base64",
            ),
            (
                "AAAA",
                "keyring.key_length_error: the stored key must be 32 bytes, got 3",
                "audit.key_length_error: audit HMAC key must be 32 bytes, got 3",
            ),
        ] {
            store(&KeyringEntryRef::toolset_pin_key(), stored);
            store(&profile.audit_log_hash_chain_key_id, stored);
            for (error, text) in [
                (read_toolset_pin_key().err().unwrap(), toolset),
                (
                    keyed_audit_access(&profile, "m", BindingCheck::CheckOnly)
                        .err()
                        .unwrap(),
                    audit,
                ),
            ] {
                assert_eq!(error.code(), "internal.unexpected_state");
                assert_eq!(
                    error.to_string(),
                    format!("unexpected internal state: {text}")
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn owner_keyring_coordinates_are_generation_scoped() {
        use stellar_agent_core::audit_log::OutboxState;
        keyring_mock::install().unwrap();
        let store = KeyringTipAnchorStore::new(&audit_ref(), Path::new("owner.jsonl"));
        for g in [0, 1, 2, u64::MAX] {
            let suffix = if g == 0 {
                "-owner".to_owned()
            } else {
                format!("-g{g}-owner")
            };
            let entry = outbox_owner_entry(&store.outbox_ref, g);
            assert_eq!(entry.service, store.outbox_ref.service);
            assert_eq!(
                entry.account,
                format!("{}{suffix}", store.outbox_ref.account)
            );
            assert_eq!(store.load_outbox_owner_state(g).unwrap(), None);
            store
                .store_outbox_state(g, &OutboxState::default())
                .unwrap();
            store
                .store_outbox_owner_state(g, &format!("raw owner {g}"))
                .unwrap();
        }
        for g in [0, 1, 2, u64::MAX] {
            assert_eq!(
                store.load_outbox_owner_state(g).unwrap(),
                Some(format!("raw owner {g}"))
            );
            assert_eq!(
                read_keyring_string(&outbox_generation_entry(&store.outbox_ref, g)).unwrap(),
                Some(OutboxState::default().to_keyring_value())
            );
        }
        let entry = outbox_owner_entry(&store.outbox_ref, 2);
        keyring_mock::inject_error(
            &entry.service,
            &entry.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("unavailable"))),
        )
        .unwrap();
        assert!(store.load_outbox_owner_state(2).is_err());
        keyring_mock::inject_error(
            &entry.service,
            &entry.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("unavailable"))),
        )
        .unwrap();
        assert!(store.store_outbox_owner_state(2, "value").is_err());
    }

    #[test]
    #[serial_test::serial]
    fn audit_key_reload_uses_the_original_coordinate() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use stellar_agent_core::audit_log::log_path_sha256;
        let key = audit_ref();
        let reads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reads);
        keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
            &key.service,
            &key.account,
            Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        )])
        .unwrap();
        let path = Path::new("reload.jsonl");
        let stores = [
            KeyringTipAnchorStore::new(&key, path),
            KeyringTipAnchorStore::for_path_digest(&key, &log_path_sha256(path)),
        ];
        let mutations = keyring_mock::record_mutations().unwrap();
        for store in &stores {
            assert!(store.reload_audit_key().unwrap().is_none());
        }
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        assert!(
            mutations.mutations().is_empty(),
            "a reload mints no key: {:?}",
            mutations.mutations()
        );
        let secret = [0x5a_u8; 32];
        write_keyring_string(&key, &URL_SAFE_NO_PAD.encode(secret)).unwrap();
        for (g, store) in stores.iter().enumerate() {
            let owner = outbox_owner_entry(&store.outbox_ref, g as u64);
            write_keyring_string(&owner, &URL_SAFE_NO_PAD.encode([0xa5_u8; 32])).unwrap();
            write_keyring_string(&store.outbox_ref, &URL_SAFE_NO_PAD.encode([0x33_u8; 32]))
                .unwrap();
        }
        let written = mutations.mutations().len();
        for store in &stores {
            let reloaded = store.reload_audit_key().unwrap().unwrap();
            assert_eq!(*reloaded, secret);
            let debug = format!("{store:?}");
            assert!(debug.contains(&key.account), "{debug}");
            assert!(!debug.contains(&URL_SAFE_NO_PAD.encode(secret)), "{debug}");
            assert!(!debug.contains("90, 90"), "{debug}");
        }
        assert_eq!(reads.load(Ordering::SeqCst), 4);
        assert_eq!(
            mutations.mutations().len(),
            written,
            "a reload writes nothing"
        );
        keyring_mock::install().unwrap();
        keyring_mock::inject_error(
            &key.service,
            &key.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("unavailable"))),
        )
        .unwrap();
        let error = stores[0].reload_audit_key().unwrap_err();
        assert!(
            error.detail.starts_with("audit key reload failed"),
            "{error:?}"
        );
    }

    #[test]
    fn evidence_scope_uses_stable_owner_coordinate() {
        use stellar_agent_core::audit_log::{evidence_scope, log_path_sha256};
        let key = audit_ref();
        let path = Path::new("evidence-scope.jsonl");
        let store = KeyringTipAnchorStore::new(&key, path);
        let scope = store.outbox_evidence_scope().unwrap();
        let outbox = outbox_generation_entry(&store.outbox_ref, 0);
        assert_eq!(scope, evidence_scope(&outbox.service, &outbox.account));
        assert_eq!(
            KeyringTipAnchorStore::for_path_digest(&key, &log_path_sha256(path))
                .outbox_evidence_scope()
                .unwrap(),
            scope,
            "the recorded path digest yields the same scope"
        );
        assert!(
            outbox_owner_entry(&store.outbox_ref, 3)
                .account
                .starts_with(&outbox.account)
        );
        assert_ne!(
            KeyringTipAnchorStore::new(&key, Path::new("other-evidence.jsonl"))
                .outbox_evidence_scope()
                .unwrap(),
            scope,
            "another log under the same audit key has its own scope"
        );
    }

    #[test]
    #[serial_test::serial]
    fn owner_keyring_round_trip_keeps_both_constructors() {
        use stellar_agent_core::audit_log::{log_path_sha256, outbox::OutboxOwnerState};
        keyring_mock::install().unwrap();
        let key = audit_ref();
        let path = Path::new("owner-round-trip.jsonl");
        let digest = log_path_sha256(path);
        let by_path = KeyringTipAnchorStore::new(&key, path);
        let by_digest = KeyringTipAnchorStore::for_path_digest(&key, &digest);
        let other = KeyringTipAnchorStore::new(&key, Path::new("other-owner.jsonl"));
        let raw = " \n{\"recent\":[],\"legacy\":null,\"closed\":null,\"g\":99,\"v\":1}\t";
        let expected = format!(
            "{}-tip-{}-outbox-g3-owner",
            key.account,
            &stellar_agent_core::hex::encode(&digest)[..16]
        );
        assert_eq!(outbox_owner_entry(&by_path.outbox_ref, 3).account, expected);
        assert_eq!(
            outbox_owner_entry(&by_digest.outbox_ref, 3).account,
            expected
        );
        by_path.store_outbox_owner_state(3, raw).unwrap();
        assert_eq!(
            by_digest.load_outbox_owner_state(3).unwrap().as_deref(),
            Some(raw)
        );
        assert_eq!(
            OutboxOwnerState::parse(&by_digest.load_outbox_owner_state(3).unwrap().unwrap())
                .unwrap_err()
                .detail,
            "outbox owner state is unusable"
        );
        assert_eq!(other.load_outbox_owner_state(3).unwrap(), None);
        assert_eq!(by_path.load_outbox_state(3).unwrap(), None);
        by_digest
            .store_outbox_owner_state(3, "unvalidated owner bytes")
            .unwrap();
        assert_eq!(
            by_path.load_outbox_owner_state(3).unwrap().as_deref(),
            Some("unvalidated owner bytes")
        );
        assert_eq!(format!("{by_path:?}"), format!("{by_digest:?}"));
        assert!(!format!("{by_path:?}").contains(raw));
    }

    #[test]
    #[serial_test::serial]
    fn the_keyring_store_round_trips_the_carrier_record_and_generation_commitments() {
        use stellar_agent_core::{
            audit_log::{
                OutboxState,
                tip_anchor::{CarrierRecord, RetiredOutbox},
            },
            file_lock::FileIdentity,
        };
        keyring_mock::install().unwrap();
        let store =
            KeyringTipAnchorStore::new(&audit_ref(), Path::new("/data/audit/generations.jsonl"));
        let identity = FileIdentity::Unix { dev: 12, ino: 34 };
        let record = CarrierRecord {
            generation: 2,
            writer: identity.clone(),
            drain: identity.clone(),
            outbox_lock: identity,
            retired: Some(RetiredOutbox {
                generation: 1,
                state: OutboxState::default().to_keyring_value(),
                file: Some("generations.jsonl.outbox.retired-g1".to_owned()),
            }),
        };
        store.store_carrier_record(&record).unwrap();
        assert_eq!(store.load_carrier_record().unwrap(), Some(record));
        for generation in 0..3 {
            store
                .store_outbox_state(
                    generation,
                    &OutboxState {
                        pending: generation + 1,
                        head: [generation as u8; 32],
                    },
                )
                .unwrap();
        }
        for generation in 0..3 {
            assert_eq!(
                store
                    .load_outbox_state(generation)
                    .unwrap()
                    .unwrap()
                    .pending,
                generation + 1
            );
        }
        assert_eq!(
            outbox_generation_entry(&store.outbox_ref, 2).account,
            format!("{}-g2", store.outbox_ref.account)
        );
    }

    #[test]
    #[serial_test::serial]
    fn the_keyring_store_round_trips_the_outbox_state() {
        use stellar_agent_core::audit_log::{OutboxState, log_path_sha256};
        keyring_mock::install().unwrap();
        let key = audit_ref();
        let path = Path::new("/data/audit/outbox.jsonl");
        let store = KeyringTipAnchorStore::new(&key, path);
        let digest = stellar_agent_core::hex::encode(&log_path_sha256(path));
        assert_eq!(store.outbox_ref.service, key.service);
        assert_eq!(
            store.outbox_ref.account,
            format!("{}-tip-{}-outbox", key.account, &digest[..16])
        );
        assert_eq!(store.load_outbox_state(0).unwrap(), None);
        let state = OutboxState {
            pending: 2,
            head: [0x42; 32],
        };
        store.store_outbox_state(0, &state).unwrap();
        assert_eq!(store.load_outbox_state(0).unwrap(), Some(state.clone()));
        assert_eq!(
            read_keyring_string(&store.outbox_ref).unwrap(),
            Some(state.to_keyring_value())
        );
        for raw in [
            "broken",
            r#"{"v":2,"pending":0,"head":"sha256:00"}"#,
            r#"{"v":1,"pending":1,"head":"no hash"}"#,
        ] {
            write_keyring_string(&store.outbox_ref, raw).unwrap();
            assert!(store.load_outbox_state(0).is_err());
        }
        store
            .store_outbox_state(0, &OutboxState::default())
            .unwrap();
        assert_eq!(
            store.load_outbox_state(0).unwrap(),
            Some(OutboxState::default())
        );
    }

    #[test]
    #[serial_test::serial]
    fn tip_anchor_round_trips_through_the_keyring() {
        keyring_mock::install().expect("mock keyring store");
        let store = KeyringTipAnchorStore::new(&audit_ref(), Path::new("/data/audit/one.jsonl"));

        assert_eq!(
            store.load_anchor().unwrap(),
            None,
            "an unwritten anchor reads as absent, which is the adoption signal"
        );

        let anchor = TipAnchor::new(4, format!("sha256:{}", "ab".repeat(32)), 900);
        store.store_anchor(&anchor).unwrap();
        assert_eq!(store.load_anchor().unwrap(), Some(anchor.clone()));

        // The raw keyring value is the documented wire form, not a debug dump.
        let raw = read_keyring_string(store.anchor_entry_ref())
            .unwrap()
            .unwrap();
        assert_eq!(raw, anchor.to_keyring_value());
    }

    #[test]
    #[serial_test::serial]
    fn tip_anchor_follows_the_log_path_not_the_profile() {
        keyring_mock::install().expect("mock keyring store");
        let audit_ref = audit_ref();
        let first = KeyringTipAnchorStore::new(&audit_ref, Path::new("/data/audit/one.jsonl"));
        let second = KeyringTipAnchorStore::new(&audit_ref, Path::new("/data/audit/two.jsonl"));

        let anchor = TipAnchor::new(2, format!("sha256:{}", "cd".repeat(32)), 400);
        first.store_anchor(&anchor).unwrap();

        assert_eq!(first.load_anchor().unwrap(), Some(anchor));
        assert_eq!(
            second.load_anchor().unwrap(),
            None,
            "a repointed log path has an anchor coordinate of its own"
        );
        assert_ne!(
            first.anchor_entry_ref().account,
            second.anchor_entry_ref().account
        );
        assert_eq!(
            first.anchor_entry_ref().service,
            audit_ref.service,
            "the anchor stays on the profile's own audit service"
        );
    }

    #[test]
    #[serial_test::serial]
    fn tip_anchor_lexically_equal_paths_share_one_anchor() {
        keyring_mock::install().expect("mock keyring store");
        let audit_ref = audit_ref();
        let plain = KeyringTipAnchorStore::new(&audit_ref, Path::new("/data/audit/one.jsonl"));
        let dotted =
            KeyringTipAnchorStore::new(&audit_ref, Path::new("/data/audit/x/../one.jsonl"));

        let anchor = TipAnchor::new(1, format!("sha256:{}", "ef".repeat(32)), 120);
        plain.store_anchor(&anchor).unwrap();
        assert_eq!(dotted.load_anchor().unwrap(), Some(anchor));
    }

    #[test]
    #[serial_test::serial]
    fn reanchor_counter_is_monotonic_and_starts_absent() {
        keyring_mock::install().expect("mock keyring store");
        let store = KeyringTipAnchorStore::new(&audit_ref(), Path::new("/data/audit/one.jsonl"));

        assert_eq!(store.reanchor_count().unwrap(), None);
        assert_eq!(store.bump_reanchor_count().unwrap(), 1);
        assert_eq!(store.bump_reanchor_count().unwrap(), 2);
        assert_eq!(store.reanchor_count().unwrap(), Some(2));
    }

    #[test]
    #[serial_test::serial]
    fn an_unparseable_anchor_is_an_error_not_an_adoption() {
        keyring_mock::install().expect("mock keyring store");
        let store = KeyringTipAnchorStore::new(&audit_ref(), Path::new("/data/audit/one.jsonl"));
        write_keyring_string(store.anchor_entry_ref(), "not-an-anchor").unwrap();

        assert!(
            store.load_anchor().is_err(),
            "a corrupted anchor must refuse, not read as never-written: \
             adopting over it would erase the rollback guard"
        );
    }

    // ── Audit binding ────────────────────────────────────────────────────────

    /// A profile named `name` whose audit key is minted in the mock keyring.
    fn bound_profile(name: &str, log_path: &str) -> Profile {
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.audit_log_path = std::path::PathBuf::from(log_path);
        let coordinate = &profile.audit_log_hash_chain_key_id;
        rotate_keyring_secret_32(&coordinate.service, &coordinate.account).expect("mint audit key");
        profile
    }

    fn recorded_binding(name: &str) -> Option<String> {
        read_keyring_string(&KeyringEntryRef::default_audit_binding(name)).expect("read binding")
    }

    fn assert_binding_refusal(result: Result<KeyedAuditAccess, WalletError>, name: &str) {
        let err = result.expect_err("a changed binding must refuse");
        assert_eq!(err.code(), "audit.log_binding_changed", "{err}");
        let message = err.to_string();
        assert!(message.contains(name), "{message}");
        assert!(
            message.contains("--acknowledge-binding-change"),
            "{message}"
        );
        assert!(!message.contains("/data/"), "no path: {message}");
        assert!(
            !message.contains("auditbinding"),
            "no coordinate: {message}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn an_absent_binding_is_recorded_under_enforce_and_a_changed_path_then_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let mut profile = bound_profile("bind-enforce", "/data/audit/one.jsonl");
        assert!(
            recorded_binding("bind-enforce").is_none(),
            "nothing recorded yet"
        );

        keyed_audit_access(&profile, "bind-enforce", BindingCheck::Enforce)
            .expect("an absent binding is recorded and the acquisition continues");
        assert!(
            recorded_binding("bind-enforce")
                == Some(AuditBinding::for_profile(&profile).to_keyring_value()),
            "the stored record is the profile's binding"
        );
        keyed_audit_access(&profile, "bind-enforce", BindingCheck::Enforce)
            .expect("an equal binding continues");

        profile.audit_log_path = std::path::PathBuf::from("/data/audit/two.jsonl");
        assert_binding_refusal(
            keyed_audit_access(&profile, "bind-enforce", BindingCheck::Enforce),
            "bind-enforce",
        );
    }

    /// A profile with no audit key records no binding: the key load refuses
    /// first. A binding recorded for a keyless profile would later read as a
    /// keyed use of its log and refuse the log's first adoption.
    #[test]
    #[serial_test::serial]
    fn a_keyless_profile_records_no_binding() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let mut profile =
            Profile::builder_testnet_named("bind-keyless", "s", "a", "n", "a").build();
        profile.audit_log_path = std::path::PathBuf::from("/data/audit/keyless.jsonl");

        let err = keyed_audit_access(&profile, "bind-keyless", BindingCheck::Enforce)
            .expect_err("a profile with no audit key has no keyed access");
        assert_ne!(err.code(), "audit.log_binding_changed", "{err}");
        assert!(
            recorded_binding("bind-keyless").is_none(),
            "a failed key load records no binding"
        );
    }

    /// The access carries the binding's state from before the call: the
    /// first keyed use records the binding and reports it unrecorded, every
    /// later one reports it recorded. `CheckOnly` reports without recording.
    #[test]
    #[serial_test::serial]
    fn the_access_carries_the_binding_history_from_before_the_call() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let profile = bound_profile("bind-history", "/data/audit/one.jsonl");

        let check_only = keyed_audit_access(&profile, "bind-history", BindingCheck::CheckOnly)
            .expect("an absent binding continues under CheckOnly");
        assert_eq!(check_only.binding_history(), BindingHistory::NotRecorded);
        let first = keyed_audit_access(&profile, "bind-history", BindingCheck::Enforce)
            .expect("an absent binding is recorded");
        assert_eq!(first.binding_history(), BindingHistory::NotRecorded);
        assert!(recorded_binding("bind-history").is_some());
        for check in [BindingCheck::Enforce, BindingCheck::CheckOnly] {
            let later = keyed_audit_access(&profile, "bind-history", check)
                .expect("an equal binding continues");
            assert_eq!(later.binding_history(), BindingHistory::Recorded);
        }
        assert_eq!(
            check_audit_binding(&profile, "bind-history", BindingCheck::CheckOnly)
                .expect("an equal binding continues"),
            BindingHistory::Recorded
        );
    }

    #[test]
    #[serial_test::serial]
    fn check_only_records_nothing_and_refuses_a_changed_record() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let mut profile = bound_profile("bind-check", "/data/audit/one.jsonl");

        keyed_audit_access(&profile, "bind-check", BindingCheck::CheckOnly)
            .expect("an absent binding continues under CheckOnly");
        assert!(
            recorded_binding("bind-check").is_none(),
            "CheckOnly never records a binding"
        );

        let recorded = AuditBinding::for_profile(&profile);
        KeyringAuditBindingStore::for_profile("bind-check")
            .store(&recorded)
            .expect("record a binding");
        keyed_audit_access(&profile, "bind-check", BindingCheck::CheckOnly)
            .expect("an equal binding continues under CheckOnly");

        profile.audit_log_path = std::path::PathBuf::from("/data/audit/two.jsonl");
        assert_binding_refusal(
            keyed_audit_access(&profile, "bind-check", BindingCheck::CheckOnly),
            "bind-check",
        );
        assert!(
            recorded_binding("bind-check") == Some(recorded.to_keyring_value()),
            "a refusal leaves the record"
        );
    }

    /// The binding refusal comes before any read of the audit key: an error
    /// planted at the key's coordinate is still pending afterwards.
    #[test]
    #[serial_test::serial]
    fn a_changed_path_refuses_before_the_hmac_key_load() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let mut profile = bound_profile("bind-order", "/data/audit/one.jsonl");
        keyed_audit_access(&profile, "bind-order", BindingCheck::Enforce).expect("record");

        profile.audit_log_path = std::path::PathBuf::from("/data/audit/two.jsonl");
        let key = profile.audit_log_hash_chain_key_id.clone();
        keyring_mock::inject_error(
            &key.service,
            &key.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("planted"))),
        )
        .expect("inject");
        assert_binding_refusal(
            keyed_audit_access(&profile, "bind-order", BindingCheck::Enforce),
            "bind-order",
        );
        assert!(
            load_hmac_key_32(&key).is_err(),
            "the planted key error is still pending, so the key was never read"
        );
    }

    #[test]
    #[serial_test::serial]
    fn a_changed_audit_key_coordinate_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let mut profile = bound_profile("bind-key", "/data/audit/one.jsonl");
        keyed_audit_access(&profile, "bind-key", BindingCheck::Enforce).expect("record");

        profile.audit_log_hash_chain_key_id =
            KeyringEntryRef::new("stellar-agent-audit-other", "x");
        rotate_keyring_secret_32("stellar-agent-audit-other", "x").expect("mint other key");
        assert_binding_refusal(
            keyed_audit_access(&profile, "bind-key", BindingCheck::Enforce),
            "bind-key",
        );
    }

    #[test]
    #[serial_test::serial]
    fn an_unparseable_record_refuses_under_both_checks() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let profile = bound_profile("bind-garbage", "/data/audit/one.jsonl");
        write_keyring_string(
            &KeyringEntryRef::default_audit_binding("bind-garbage"),
            "not a binding",
        )
        .expect("plant");
        for check in [BindingCheck::Enforce, BindingCheck::CheckOnly] {
            assert_binding_refusal(
                keyed_audit_access(&profile, "bind-garbage", check),
                "bind-garbage",
            );
        }
        assert!(
            recorded_binding("bind-garbage").as_deref() == Some("not a binding"),
            "a refusal never overwrites the record"
        );
    }

    #[test]
    #[serial_test::serial]
    fn a_binding_write_error_fails_the_acquisition_with_the_keyring_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let coordinate = KeyringEntryRef::default_audit_binding("bind-write");
        keyring_mock::install_with_write_error(
            &coordinate.service,
            &coordinate.account,
            None,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("planted"))),
        )
        .expect("mock keyring store");
        let profile = bound_profile("bind-write", "/data/audit/one.jsonl");

        let err = keyed_audit_access(&profile, "bind-write", BindingCheck::Enforce)
            .expect_err("a failed binding write fails the acquisition");
        assert_eq!(err.category(), ErrorCategory::Auth, "{err}");
        assert_ne!(err.code(), "audit.log_binding_changed");
        assert!(
            recorded_binding("bind-write").is_none(),
            "a failed write records nothing"
        );
    }

    #[test]
    #[serial_test::serial]
    fn a_binding_read_error_fails_closed_and_writes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let profile = bound_profile("bind-read", "/data/audit/one.jsonl");
        let coordinate = KeyringEntryRef::default_audit_binding("bind-read");
        keyring_mock::inject_error(
            &coordinate.service,
            &coordinate.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("planted"))),
        )
        .expect("inject");

        let err = keyed_audit_access(&profile, "bind-read", BindingCheck::Enforce)
            .expect_err("a binding read error fails closed");
        assert_eq!(err.category(), ErrorCategory::Auth, "{err}");
        assert!(
            recorded_binding("bind-read").is_none(),
            "a read error records nothing"
        );
    }

    #[test]
    #[serial_test::serial]
    fn keyed_audit_access_refuses_the_owner_public_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let profile = bound_profile("owner-audit", "/data/audit/owner.jsonl");
        let older_form = URL_SAFE_NO_PAD.encode([0x4d; 32]);
        for coordinate in [
            &KeyringEntryRef::default_owner_key("owner-audit"),
            &profile.audit_log_hash_chain_key_id,
        ] {
            keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                .expect("entry")
                .set_password(&older_form)
                .expect("plant");
        }
        let err = keyed_audit_access(&profile, "owner-audit", BindingCheck::Enforce)
            .expect_err("an audit key equal to the owner key refuses");
        assert_eq!(err.code(), "validation.key_matches_owner_public_key");
        assert!(err.to_string().contains(AUDIT_KEY_FIELD), "{err}");
    }

    #[test]
    #[serial_test::serial]
    fn keyed_audit_access_refuses_a_g_strkey_owner_value() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let profile = bound_profile("owner-audit-strkey", "/data/audit/strkey.jsonl");
        write_keyring_string(
            &profile.audit_log_hash_chain_key_id,
            &gstrkey_for_seed([0x4e; 32]),
        )
        .expect("plant");
        let err = keyed_audit_access(&profile, "owner-audit-strkey", BindingCheck::Enforce)
            .expect_err("a G-strkey is not a 32-byte key");
        assert!(
            err.to_string().contains("must be 32 bytes, got 42"),
            "{err}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn keyed_audit_access_refuses_an_owner_coordinate_without_a_read() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");
        let mut profile = bound_profile("owner-audit-coord", "/data/audit/coord.jsonl");
        profile.audit_log_hash_chain_key_id =
            KeyringEntryRef::new("stellar-agent-owner-B", "default");
        keyring_mock::inject_error(
            "stellar-agent-owner-B",
            "default",
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("planted"))),
        )
        .expect("inject");
        assert!(
            recorded_binding("owner-audit-coord").is_none(),
            "nothing recorded yet"
        );
        let err = keyed_audit_access(&profile, "owner-audit-coord", BindingCheck::Enforce)
            .expect_err("an owner-namespace coordinate refuses");
        assert_eq!(err.code(), "validation.key_matches_owner_public_key");
        assert!(
            recorded_binding("owner-audit-coord").is_none(),
            "an absent binding is not recorded for an owner-namespace coordinate"
        );
        let pending = KeyringEntry::new("stellar-agent-owner-B", "default")
            .and_then(|e| e.get_password())
            .expect_err("the planted error is still pending");
        assert!(
            matches!(pending, keyring_core::Error::PlatformFailure(_)),
            "no read happened: {pending:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn a_binding_digest_names_the_same_anchor_as_the_path() {
        keyring_mock::install().expect("mock keyring store");
        let path = Path::new("/data/audit/x/../one.jsonl");
        let by_path = KeyringTipAnchorStore::new(&audit_ref(), path);
        let by_digest = KeyringTipAnchorStore::for_path_digest(
            &audit_ref(),
            &stellar_agent_core::audit_log::tip_anchor::log_path_sha256(Path::new(
                "/data/audit/one.jsonl",
            )),
        );
        assert_eq!(by_path.anchor_entry_ref(), by_digest.anchor_entry_ref());
    }

    use stellar_agent_core::profile::schema::RpcCredentialDefect;

    fn rpc_entry() -> KeyringEntryRef {
        KeyringEntryRef::new("stellar-agent-rpc-unit", "primary")
    }

    fn store_raw(entry: &KeyringEntryRef, value: &str) {
        KeyringEntry::new(&entry.service, &entry.account)
            .unwrap()
            .set_password(value)
            .unwrap();
    }

    /// A stored value of 1024 bytes reads back whole; 1025-byte, empty, and
    /// control-character values refuse with their defect, the entry label, and
    /// no part of the value.
    #[test]
    #[serial_test::serial]
    fn read_rpc_credential_enforces_value_rules() {
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        keyring_mock::install().unwrap();
        let entry = rpc_entry();
        let exact = "k".repeat(1024);
        store_raw(&entry, &exact);
        assert_eq!(read_rpc_credential(&entry).unwrap().as_str(), exact);
        for (value, expected_reason, redacted_needle) in [
            ("k".repeat(1025), RpcCredentialDefect::TooLong, Some("kkkk")),
            (String::new(), RpcCredentialDefect::Empty, None),
            (
                "SENTINEL\n".to_owned(),
                RpcCredentialDefect::ControlCharacter,
                Some("SENTINEL"),
            ),
            (
                "SENTINEL\t".to_owned(),
                RpcCredentialDefect::ControlCharacter,
                Some("SENTINEL"),
            ),
            (
                "SENTINEL\u{7f}".to_owned(),
                RpcCredentialDefect::ControlCharacter,
                Some("SENTINEL"),
            ),
        ] {
            store_raw(&entry, &value);
            let error = read_rpc_credential(&entry).err().unwrap();
            assert!(
                matches!(
                    &error,
                    WalletError::Network(NetworkError::RpcCredentialInvalid { entry, reason })
                        if entry == "stellar-agent-rpc-unit/primary"
                            && *reason == expected_reason
                ),
                "{expected_reason:?}: {error:?}"
            );
            assert_eq!(error.code(), "network.rpc_credential_refused");
            if let Some(needle) = redacted_needle {
                assert!(!format!("{error} {error:?}").contains(needle));
            }
        }
    }

    /// A missing entry reports `auth.keyring_not_found` with the fixed text
    /// and neither keyring coordinate.
    #[test]
    #[serial_test::serial]
    fn missing_rpc_credential_holds_no_coordinate() {
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        keyring_mock::install().unwrap();
        let error = read_rpc_credential(&KeyringEntryRef::new("stellar-agent-rpc-unit", "oracle"))
            .err()
            .unwrap();
        assert_eq!(error.code(), "auth.keyring_not_found");
        assert_eq!(
            error.to_string(),
            "the configured keyring entry must exist; provision or select the required entry."
        );
    }

    #[test]
    #[serial_test::serial]
    fn the_keyring_spent_store_reports_absence_as_none_and_errors_as_unavailable() {
        use stellar_agent_core::approval::{RuleApprovalSpentStore, SpentSetError};
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        keyring_mock::install().unwrap();
        let key = KeyringEntryRef::default_attestation_key("unit");
        let store = KeyringRuleApprovalSpentStore::new(&key);
        let entry = stellar_agent_core::profile::schema::rule_approval_spent_entry_ref(&key);
        assert_eq!(store.load().unwrap(), None);
        store.store("v1.").unwrap();
        assert_eq!(store.load().unwrap().as_deref(), Some("v1."));
        for read in [true, false] {
            keyring_mock::inject_error(
                &entry.service,
                &entry.account,
                keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                    "rejected-value",
                ))),
            )
            .unwrap();
            let error = if read {
                store.load().unwrap_err()
            } else {
                store.store("rejected-value").unwrap_err()
            };
            assert_eq!(
                error,
                SpentSetError::Unavailable {
                    code: "auth.keyring_platform_error"
                }
            );
            assert!(!format!("{error:?}: {error}").contains("rejected-value"));
        }
    }

    #[test]
    #[serial_test::serial]
    fn rpc_credential_platform_error_keeps_its_code() {
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        keyring_mock::install().unwrap();
        let entry = rpc_entry();
        store_raw(&entry, "value");
        keyring_mock::inject_error(
            &entry.service,
            &entry.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("SENTINEL"))),
        )
        .unwrap();
        let error = read_rpc_credential(&entry).err().unwrap();
        assert_eq!(error.code(), "auth.keyring_platform_error");
        assert!(!error.to_string().contains("SENTINEL"), "{error}");
    }

    /// The write applies the value rules before the keyring is touched; the
    /// presence probe reports a written entry and a missing one.
    #[test]
    #[serial_test::serial]
    fn rpc_credential_write_checks_the_value_first() {
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        keyring_mock::install().unwrap();
        let entry = rpc_entry();
        assert!(!rpc_credential_present(&entry).unwrap());
        for value in ["", "a\rb"] {
            let error = write_rpc_credential(&entry, &Zeroizing::new(value.to_owned()))
                .err()
                .unwrap();
            assert_eq!(error.code(), "network.rpc_credential_refused");
            assert!(!rpc_credential_present(&entry).unwrap());
        }
        write_rpc_credential(&entry, &Zeroizing::new("Bearer abc".to_owned())).unwrap();
        assert!(rpc_credential_present(&entry).unwrap());
        assert_eq!(read_rpc_credential(&entry).unwrap().as_str(), "Bearer abc");
    }

    /// A registered store is kept: the helper registers nothing over it.
    #[test]
    #[serial_test::serial]
    fn ensure_platform_keyring_store_keeps_a_registered_store() {
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        keyring_mock::install().unwrap();
        let entry = rpc_entry();
        store_raw(&entry, "kept");
        let mut calls = 0;
        ensure_store_with(|| {
            calls += 1;
            init_platform_keyring_store()
        })
        .unwrap();
        assert_eq!(calls, 0, "a registered store needs no initialization");
        ensure_platform_keyring_store().unwrap();
        assert_eq!(read_rpc_credential(&entry).unwrap().as_str(), "kept");
    }

    #[test]
    #[serial_test::serial]
    fn ensure_platform_keyring_store_initializes_once_and_propagates_failure() {
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        let mut calls = 0;
        let error = ensure_store_with(|| {
            calls += 1;
            Err(platform_store_init_failure(
                "fixture initialization refused",
            ))
        })
        .unwrap_err();
        assert_eq!(calls, 1, "an absent store needs exactly one initialization");
        assert_eq!(error.code(), "auth.keyring_platform_error");
        assert!(error.to_string().contains("fixture initialization refused"));
        assert!(keyring_core::get_default_store().is_none());
    }
    #[test]
    #[serial_test::serial]
    fn a_rotation_is_visible_to_another_headless_store_handle() {
        use keyring_core::api::CredentialStoreApi as _;
        use stellar_agent_headless_keyring::{crypto::ProtectionMode, store::HeadlessStore};
        // Restores the process-wide default store before the temp store is dropped.
        let _restore = keyring_mock::DefaultStoreGuard::cleared();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.keyring");
        let mode = ProtectionMode::EnvKey(std::sync::Arc::new(zeroize::Zeroizing::new([7; 32])));
        let first = std::sync::Arc::new(HeadlessStore::new(path.clone(), mode.clone()));
        let second = HeadlessStore::new(path, mode);
        let entry = second.build("rotation-visible", "default", None).unwrap();
        keyring_core::set_default_store(first);
        rotate_keyring_secret_32("rotation-visible", "default").unwrap();
        let before = entry.get_password().unwrap();
        rotate_keyring_secret_32("rotation-visible", "default").unwrap();
        let after = entry.get_password().unwrap();
        assert_ne!(after, before);
        assert_eq!(
            after,
            keyring_core::Entry::new("rotation-visible", "default")
                .unwrap()
                .get_password()
                .unwrap()
        );
    }

    /// The key-scope enumeration reserves the tip-anchor coordinate the keyed
    /// audit writer reads (`keyed_audit_access`), for a log at an explicit path.
    #[test]
    #[serial_test::serial]
    fn key_scope_reserves_the_audit_writer_tip_anchor() {
        use stellar_agent_core::profile::key_scope::{
            KeyScopeKind, SharedRecovery, key_scope_findings_in_dir,
        };
        use stellar_agent_core::profile::loader::save_to_dir;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let dir = home.path().join("profiles");
        std::fs::create_dir_all(&dir).unwrap();
        let named = |name: &str| {
            let signer = KeyringEntryRef::default_signer(name);
            let nonce = KeyringEntryRef::default_nonce(name);
            Profile::builder_mainnet_named(
                name,
                "https://rpc.example",
                &signer.service,
                &signer.account,
                &nonce.service,
                &nonce.account,
            )
            .build()
        };
        let mut alice = named("alice");
        alice.audit_log_path = home.path().join("explicit-audit.jsonl");
        let anchor =
            KeyringTipAnchorStore::new(&alice.audit_log_hash_chain_key_id, &alice.audit_log_path)
                .anchor_entry_ref()
                .clone();
        let mut bob = named("bob");
        bob.audit_log_path = home.path().join("other-audit.jsonl");
        bob.attestation_key_id = anchor.clone();
        save_to_dir("alice", &alice, &dir).unwrap();
        save_to_dir("bob", &bob, &dir).unwrap();
        let findings = key_scope_findings_in_dir(&alice, "alice", &dir);
        assert!(
            findings.iter().any(|finding| matches!(
                &finding.kind,
                KeyScopeKind::SharedWithSibling {
                    field: "audit_log_hash_chain_key_id (tip anchor)",
                    sibling,
                    sibling_field,
                    recovery: SharedRecovery::CorrectTheSiblingFile,
                } if sibling == "bob" && sibling_field == "attestation_key_id"
            )),
            "{findings:?}"
        );
    }

    // ── enrolled signer identity ────────────────────────────────────────

    mod enrolled {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use stellar_agent_core::profile::loader::save_to_dir;
        use stellar_agent_core::profile::schema::signer_identity_entry_ref;
        use stellar_agent_core::profile::signer_identity::SignerIdentityRecord;
        use stellar_agent_test_support::keyring_mock::{self, ReadHook};
        use tempfile::TempDir;

        use super::super::*;

        const SERVICE: &str = "stellar-agent-signer-enrolled";
        const PUBLIC_KEY: [u8; 32] = [0x21; 32];

        fn pin() -> String {
            stellar_strkey::ed25519::PublicKey(PUBLIC_KEY)
                .to_string()
                .to_string()
        }

        fn profile_with(account: &str) -> Profile {
            Profile::builder_mainnet_named(
                "enrolled",
                "https://rpc.example",
                SERVICE,
                account,
                "n-svc",
                "n-acct",
            )
            .build()
        }

        static SEED_READS: AtomicUsize = AtomicUsize::new(0);

        /// A stored mainnet profile pinned to `account`, a mock keyring that
        /// counts reads of the seed coordinate, and the identity record
        /// `record` when given.
        fn stored(account: &str, record: Option<&str>) -> (TempDir, Profile) {
            SEED_READS.store(0, Ordering::SeqCst);
            keyring_mock::install_with_read_hooks(vec![ReadHook::new(
                SERVICE,
                account,
                std::sync::Arc::new(|| {
                    SEED_READS.fetch_add(1, Ordering::SeqCst);
                }),
            )])
            .unwrap();
            let dir = TempDir::new().unwrap();
            let profile = profile_with(account);
            save_to_dir("enrolled", &profile, dir.path()).unwrap();
            if let Some(record) = record {
                write_keyring_string(
                    &signer_identity_entry_ref(&profile.mcp_signer_default),
                    record,
                )
                .unwrap();
            }
            (dir, profile)
        }

        fn produce(
            dir: &TempDir,
            profile: &Profile,
            role: EnrolledRole,
            expected: [u8; 32],
        ) -> Result<EnrolledSigner, WalletError> {
            enrolled_signer(
                "enrolled",
                dir.path(),
                profile,
                role,
                &expected,
                &owner().verifying_key().to_bytes(),
            )
        }

        fn unusable(result: Result<EnrolledSigner, WalletError>) -> &'static str {
            match result {
                Err(WalletError::Auth(AuthError::EnrolledIdentityUnusable { reason, .. })) => {
                    reason
                }
                other => panic!("expected an unusable identity, got {other:?}"),
            }
        }

        fn owner() -> ed25519_dalek::SigningKey {
            ed25519_dalek::SigningKey::from_bytes(&[11; 32])
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn protected_eager_identity_checks_precede_seed_access() {
            use stellar_agent_core::profile::{ProtectionSetting, caip2::Caip2};
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let owner = owner();
            let owner_key = owner.verifying_key().to_bytes();
            for (chain, default_mainnet, seed, wrong_seed) in [
                (Caip2::Mainnet, false, [42; 32], [43; 32]),
                (Caip2::Testnet, false, [42; 32], [43; 32]),
                (Caip2::Mainnet, true, [1; 32], [2; 32]),
            ] {
                let public = ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes();
                let pin = stellar_strkey::ed25519::PublicKey(public)
                    .to_string()
                    .to_string();
                let secret = stellar_strkey::ed25519::PrivateKey(seed)
                    .as_unredacted()
                    .to_string()
                    .to_string();
                let wrong_secret = stellar_strkey::ed25519::PrivateKey(wrong_seed)
                    .as_unredacted()
                    .to_string()
                    .to_string();
                let wrong_expected = if default_mainnet {
                    keyring_mock::gstrkey_for_seed(wrong_seed)
                } else {
                    stellar_strkey::ed25519::PublicKey([21; 32])
                        .to_string()
                        .to_string()
                };
                for case in [
                    "unbound",
                    "missing_owner",
                    "wrong_owner",
                    "invalid_signature",
                    "record_pin",
                    "expected_pin",
                    "malformed_expected",
                    "valid",
                    "seed_pin",
                ] {
                    let profile = if default_mainnet {
                        Profile::builder_mainnet_named(
                            "enrolled",
                            "https://rpc.example.invalid",
                            "identity-test",
                            &pin,
                            "n",
                            "a",
                        )
                        .build()
                    } else {
                        let mut profile =
                            Profile::builder_testnet_named("enrolled", SERVICE, &pin, "n", "a")
                                .protections(ProtectionSetting::MainnetEquivalent)
                                .build();
                        profile.chain_id = chain;
                        profile
                    };
                    let mut record =
                        SignerIdentityRecord::signed_for_test(public, "enrolled", &profile, &owner);
                    let mut expected = pin.clone();
                    let independent_owner = match case {
                        "missing_owner" => None,
                        "wrong_owner" => Some(&[22; 32]),
                        _ => Some(&owner_key),
                    };
                    match case {
                        "unbound" => {
                            record = SignerIdentityRecord::agent(public, "enrolled", chain)
                        }
                        "invalid_signature" => {
                            record.binding.as_mut().unwrap().owner.as_mut().unwrap().1[0] ^= 1
                        }
                        "record_pin" => {
                            record = SignerIdentityRecord::signed_for_test(
                                [21; 32], "enrolled", &profile, &owner,
                            )
                        }
                        "expected_pin" => expected = wrong_expected.clone(),
                        "malformed_expected" => expected = "malformed".to_owned(),
                        _ => {}
                    }
                    let metadata = std::sync::Arc::new(AtomicUsize::new(0));
                    let seen = metadata.clone();
                    let identity = signer_identity_entry_ref(&profile.mcp_signer_default);
                    SEED_READS.store(0, Ordering::SeqCst);
                    keyring_mock::install_with_read_hooks(vec![
                        ReadHook::new(
                            &profile.mcp_signer_default.service,
                            &pin,
                            std::sync::Arc::new(|| {
                                SEED_READS.fetch_add(1, Ordering::SeqCst);
                            }),
                        ),
                        ReadHook::new(
                            &identity.service,
                            &identity.account,
                            std::sync::Arc::new(move || {
                                seen.fetch_add(1, Ordering::SeqCst);
                            }),
                        ),
                    ])
                    .unwrap();
                    write_keyring_string(&identity, &record.render().unwrap()).unwrap();
                    write_keyring_string(
                        &profile.mcp_signer_default,
                        if case == "seed_pin" {
                            &wrong_secret
                        } else {
                            &secret
                        },
                    )
                    .unwrap();
                    let constructions = Arc::new(AtomicUsize::new(0));
                    let _construction_guard = keyring_mock::count_entry_constructions(
                        &profile.mcp_signer_default.service,
                        &profile.mcp_signer_default.account,
                        constructions.clone(),
                    );
                    for asynchronous in [false, true] {
                        let before = SEED_READS.load(Ordering::SeqCst);
                        let builds_before = constructions.load(Ordering::SeqCst);
                        let result = if asynchronous {
                            enrolled_keyring_signer(
                                "enrolled",
                                &profile,
                                &expected,
                                independent_owner,
                            )
                            .await
                        } else {
                            enrolled_keyring_signer_sync(
                                "enrolled",
                                &profile,
                                &expected,
                                independent_owner,
                            )
                        };
                        if case == "valid" {
                            assert_eq!(result.unwrap().public_key().0, public);
                        } else {
                            let error = result.err().unwrap();
                            if case == "seed_pin" {
                                assert_eq!(error.code(), "auth.enrolled_signer_mismatch");
                            } else {
                                assert_eq!(error.code(), "auth.enrolled_identity_unusable");
                                let WalletError::Auth(AuthError::EnrolledIdentityUnusable {
                                    profile: error_profile,
                                    reason,
                                    enrolled,
                                    source_flag,
                                }) = error
                                else {
                                    panic!("expected identity refusal: {error}");
                                };
                                assert_eq!(error_profile, "enrolled");
                                assert!(source_flag.is_none());
                                if matches!(case, "expected_pin" | "malformed_expected") {
                                    assert_eq!(enrolled.as_deref(), Some(pin.as_str()));
                                }
                                assert_eq!(
                                    reason,
                                    match case {
                                        "missing_owner" => "owner_required",
                                        "wrong_owner" => "owner_mismatch",
                                        "invalid_signature" => "binding_signature_invalid",
                                        "record_pin" => "pin_mismatch",
                                        "expected_pin" | "malformed_expected" =>
                                            "public_key_mismatch",
                                        _ => case,
                                    }
                                );
                            }
                        }
                        assert_eq!(
                            SEED_READS.load(Ordering::SeqCst) - before,
                            usize::from(matches!(case, "valid" | "seed_pin")),
                            "{chain:?} default_mainnet={default_mainnet} {case} async={asynchronous}"
                        );
                        assert_eq!(
                            constructions.load(Ordering::SeqCst) - builds_before,
                            usize::from(matches!(case, "valid" | "seed_pin"))
                        );
                    }
                    assert_eq!(metadata.load(Ordering::SeqCst), 2);
                    let binding =
                        check_signer_binding("enrolled", &profile, &record, independent_owner);
                    let read =
                        read_and_check_signer_binding("enrolled", &profile, independent_owner);
                    if case == "missing_owner" {
                        assert_eq!(binding, Err("owner_required"));
                    } else if case == "valid" {
                        assert_eq!(binding, Ok(()));
                    }
                    assert_eq!(
                        binding.is_ok(),
                        matches!(
                            case,
                            "record_pin"
                                | "expected_pin"
                                | "malformed_expected"
                                | "valid"
                                | "seed_pin"
                        )
                    );
                    assert_eq!(read.is_ok(), binding.is_ok());
                    assert_eq!(metadata.load(Ordering::SeqCst), 3);
                }
            }
            let public = ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                .verifying_key()
                .to_bytes();
            let pin = stellar_strkey::ed25519::PublicKey(public)
                .to_string()
                .to_string();
            let profile =
                Profile::builder_testnet_named("enrolled", SERVICE, &pin, "n", "a").build();
            let record = SignerIdentityRecord::agent(public, "enrolled", profile.chain_id);
            assert!(check_signer_binding("enrolled", &profile, &record, None).is_ok());
        }

        #[test]
        #[serial_test::serial]
        fn protected_binding_refuses_before_seed() {
            use stellar_agent_core::profile::{ProtectionSetting, caip2::Caip2};
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let owner = owner();
            let owner_key = owner.verifying_key().to_bytes();
            for (chain, default_mainnet, wrong_owner) in [
                (Caip2::Testnet, false, [33; 32]),
                (Caip2::Mainnet, false, [33; 32]),
                (Caip2::Mainnet, true, [12; 32]),
            ] {
                for case in [
                    "missing",
                    "malformed",
                    "v1",
                    "unbound",
                    "foreign_profile",
                    "foreign_chain",
                    "wrong_owner",
                    "bad_signature",
                    "pin",
                    "expected",
                    "disk",
                    "valid",
                ] {
                    let mut profile = if default_mainnet {
                        profile_with(&pin())
                    } else {
                        let mut profile =
                            Profile::builder_testnet_named("enrolled", SERVICE, &pin(), "n", "a")
                                .protections(ProtectionSetting::MainnetEquivalent)
                                .build();
                        profile.chain_id = chain;
                        profile
                    };
                    let mut record = SignerIdentityRecord::signed_for_test(
                        PUBLIC_KEY, "enrolled", &profile, &owner,
                    );
                    match case {
                        "v1" => record.binding = None,
                        "unbound" => record.binding.as_mut().unwrap().owner = None,
                        "foreign_profile" => {
                            record.binding.as_mut().unwrap().profile = "other".into()
                        }
                        "foreign_chain" => {
                            record.binding.as_mut().unwrap().chain = if chain == Caip2::Testnet {
                                Caip2::Mainnet
                            } else {
                                Caip2::Testnet
                            }
                        }
                        "bad_signature" => {
                            record.binding.as_mut().unwrap().owner.as_mut().unwrap().1[0] ^= 1
                        }
                        "pin" => {
                            record = SignerIdentityRecord::signed_for_test(
                                [22; 32], "enrolled", &profile, &owner,
                            )
                        }
                        _ => {}
                    }
                    let text = if case == "malformed" {
                        "malformed".into()
                    } else if case == "v1" {
                        format!(r#"{{"v":1,"public_key":"{}","role":"agent"}}"#, pin())
                    } else {
                        record.render().unwrap()
                    };
                    let (directory, _) =
                        stored(&pin(), if case == "missing" { None } else { Some(&text) });
                    save_to_dir("enrolled", &profile, directory.path()).unwrap();
                    let mutations = keyring_mock::record_mutations().unwrap();
                    let expected_owner = if case == "wrong_owner" {
                        wrong_owner
                    } else {
                        owner_key
                    };
                    if case == "disk" {
                        profile.mcp_signer_default.service = "changed".into();
                    }
                    let constructions = Arc::new(AtomicUsize::new(0));
                    let _construction_guard = keyring_mock::count_entry_constructions(
                        &profile.mcp_signer_default.service,
                        &profile.mcp_signer_default.account,
                        constructions.clone(),
                    );
                    for role in [EnrolledRole::Agent, EnrolledRole::FeePayer] {
                        let expected = if case == "expected" {
                            [44; 32]
                        } else {
                            PUBLIC_KEY
                        };
                        let result = enrolled_signer(
                            "enrolled",
                            directory.path(),
                            &profile,
                            role,
                            &expected,
                            &expected_owner,
                        );
                        if case == "valid" {
                            let proof = result.unwrap();
                            assert_eq!(proof.public_key(), PUBLIC_KEY);
                            assert_eq!(proof.role(), role);
                            assert_eq!(proof.seed_entry(), &profile.mcp_signer_default);
                        } else {
                            let expected_reason = match case {
                                "v1" | "unbound" => "unbound",
                                "foreign_profile" | "foreign_chain" => "bound_elsewhere",
                                "wrong_owner" => "owner_mismatch",
                                "bad_signature" => "binding_signature_invalid",
                                "pin" => "pin_mismatch",
                                "expected" if role == EnrolledRole::FeePayer => {
                                    "fee_source_mismatch"
                                }
                                "expected" => "public_key_mismatch",
                                "disk" => "disk_disagreement",
                                _ => case,
                            };
                            assert_eq!(
                                unusable(result),
                                expected_reason,
                                "{chain:?} default_mainnet={default_mainnet} {case} {role:?}"
                            );
                        }
                        assert_eq!(SEED_READS.load(Ordering::SeqCst), 0);
                        assert_eq!(constructions.load(Ordering::SeqCst), 0);
                    }
                    assert!(mutations.mutations().is_empty());
                }
            }
        }
        #[test]
        #[serial_test::serial]
        fn a_transplanted_signer_refuses_before_seed_access() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let key = ed25519_dalek::SigningKey::from_bytes(&[21; 32])
                .verifying_key()
                .to_bytes();
            let address = stellar_strkey::ed25519::PublicKey(key)
                .to_string()
                .to_string();
            let victim = Profile::builder_mainnet_named(
                "v",
                "https://rpc.example.invalid",
                "stellar-agent-signer-v",
                &address,
                "stellar-agent-nonce-v",
                "default",
            )
            .build();
            let evil = Profile::builder_mainnet_named(
                "evil",
                "https://rpc.example.invalid",
                "stellar-agent-signer-v",
                &address,
                "stellar-agent-nonce-evil",
                "default",
            )
            .build();
            SEED_READS.store(0, Ordering::SeqCst);
            keyring_mock::install_with_read_hooks(vec![ReadHook::new(
                &victim.mcp_signer_default.service,
                &address,
                std::sync::Arc::new(|| {
                    SEED_READS.fetch_add(1, Ordering::SeqCst);
                }),
            )])
            .unwrap();
            let dir = TempDir::new().unwrap();
            let profiles = dir.path().join("profiles");
            save_to_dir("v", &victim, &profiles).unwrap();
            save_to_dir("evil", &evil, &profiles).unwrap();
            std::fs::rename(profiles.join("v.toml"), dir.path().join("v.toml")).unwrap();
            write_keyring_string(
                &victim.mcp_signer_default,
                &stellar_strkey::ed25519::PrivateKey([21; 32])
                    .as_unredacted()
                    .to_string(),
            )
            .unwrap();
            let record = SignerIdentityRecord::signed_for_test(key, "v", &victim, &owner());
            write_keyring_string(
                &signer_identity_entry_ref(&victim.mcp_signer_default),
                &record.render().unwrap(),
            )
            .unwrap();
            assert!(!profiles.join("v.toml").exists());
            let findings = stellar_agent_core::profile::key_scope::key_scope_findings_in_dir(
                &evil, "evil", &profiles,
            );
            assert!(findings.is_empty(), "{findings:?}");
            let result = enrolled_signer(
                "evil",
                &profiles,
                &evil,
                EnrolledRole::Agent,
                &key,
                &ed25519_dalek::SigningKey::from_bytes(&[12; 32])
                    .verifying_key()
                    .to_bytes(),
            );
            assert_eq!(unusable(result), "bound_elsewhere");
            assert_eq!(SEED_READS.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn a_seed_without_its_record_signs_for_no_profile() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let profile =
                Profile::builder_testnet_named("enrolled", SERVICE, &pin(), "n", "a").build();
            SEED_READS.store(0, Ordering::SeqCst);
            keyring_mock::install_with_read_hooks(vec![ReadHook::new(
                SERVICE,
                &pin(),
                std::sync::Arc::new(|| {
                    SEED_READS.fetch_add(1, Ordering::SeqCst);
                }),
            )])
            .unwrap();
            write_keyring_string(
                &profile.mcp_signer_default,
                &stellar_strkey::ed25519::PrivateKey([0x21; 32])
                    .as_unredacted()
                    .to_string(),
            )
            .unwrap();
            let result = enrolled_keyring_signer("enrolled", &profile, &pin(), None).await;
            let Err(error) = result else {
                panic!("a seed without its record produced a signer");
            };
            assert!(
                matches!(
                    &error,
                    WalletError::Auth(AuthError::EnrolledIdentityUnusable {
                        reason: "missing",
                        ..
                    })
                ),
                "{error:?}"
            );
            assert_eq!(SEED_READS.load(Ordering::SeqCst), 0);
        }

        #[test]
        #[serial_test::serial]
        fn a_testnet_v1_record_warns_and_passes() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let raw = format!(r#"{{"v":1,"public_key":"{}","role":"agent"}}"#, pin());
            let record = SignerIdentityRecord::parse(&raw).unwrap();
            let profile =
                Profile::builder_testnet_named("enrolled", SERVICE, &pin(), "n", "a").build();
            let logs = stellar_agent_test_support::with_captured_logs(|| {
                assert_eq!(
                    check_signer_binding("enrolled", &profile, &record, None),
                    Ok(())
                );
            });
            assert!(logs.contains("WARN"), "{logs}");
            assert!(logs.contains("profile.signer_identity"), "{logs}");
            assert!(
                logs.contains("names no profile; enroll the signer again to bind it"),
                "{logs}"
            );
        }

        fn agent_record() -> String {
            SignerIdentityRecord::signed_for_test(
                PUBLIC_KEY,
                "enrolled",
                &profile_with(&pin()),
                &owner(),
            )
            .render()
            .unwrap()
        }

        #[test]
        #[serial_test::serial]
        fn each_broken_identity_refuses_beside_its_accepted_twin() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let other = stellar_strkey::ed25519::PublicKey([0x22; 32])
                .to_string()
                .to_string();
            let records = [
                ("missing", None),
                ("malformed", Some("not json".to_owned())),
                (
                    "unsupported_version",
                    Some(format!(
                        "{{\"v\":3,\"public_key\":\"{}\",\"role\":\"agent\"}}",
                        pin()
                    )),
                ),
                (
                    "malformed_key",
                    Some("{\"v\":1,\"public_key\":\"GABC\",\"role\":\"agent\"}".to_owned()),
                ),
                (
                    "unsupported_role",
                    Some(format!(
                        "{{\"v\":1,\"public_key\":\"{}\",\"role\":\"fee_payer\"}}",
                        pin()
                    )),
                ),
                (
                    "pin_mismatch",
                    Some(
                        SignerIdentityRecord::signed_for_test(
                            [0x22; 32],
                            "enrolled",
                            &profile_with(&pin()),
                            &owner(),
                        )
                        .render()
                        .unwrap(),
                    ),
                ),
            ];
            for (reason, record) in records {
                let (dir, profile) = stored(&pin(), record.as_deref());
                assert_eq!(
                    unusable(produce(&dir, &profile, EnrolledRole::Agent, PUBLIC_KEY)),
                    reason
                );
                write_keyring_string(
                    &signer_identity_entry_ref(&profile.mcp_signer_default),
                    &agent_record(),
                )
                .unwrap();
                produce(&dir, &profile, EnrolledRole::Agent, PUBLIC_KEY).unwrap();
                assert_eq!(SEED_READS.load(Ordering::SeqCst), 0, "{reason}");
            }

            let (dir, profile) = stored(&pin(), Some(&agent_record()));
            assert_eq!(
                unusable(produce(&dir, &profile, EnrolledRole::Agent, [0x22; 32])),
                "public_key_mismatch"
            );
            assert_eq!(
                unusable(produce(&dir, &profile, EnrolledRole::FeePayer, [0x22; 32])),
                "fee_source_mismatch"
            );

            let mut overlaid = profile.clone();
            overlaid.mcp_signer_default = KeyringEntryRef::new(SERVICE, other.clone());
            assert_eq!(
                unusable(produce(&dir, &overlaid, EnrolledRole::Agent, PUBLIC_KEY)),
                "disk_disagreement"
            );
            overlaid.mcp_signer_default = KeyringEntryRef::new("another-service", pin());
            assert_eq!(
                unusable(produce(&dir, &overlaid, EnrolledRole::Agent, PUBLIC_KEY)),
                "disk_disagreement"
            );
            produce(&dir, &profile, EnrolledRole::Agent, PUBLIC_KEY).unwrap();
            assert_eq!(SEED_READS.load(Ordering::SeqCst), 0);
        }

        #[test]
        #[serial_test::serial]
        fn mismatch_refusal_names_enrolled_signer_and_repair_commands_match_their_reasons() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let enrolled_address = pin();
            let (dir, profile) = stored(&enrolled_address, Some(&agent_record()));

            for (role, expected_reason) in [
                (EnrolledRole::Agent, "public_key_mismatch"),
                (EnrolledRole::FeePayer, "fee_source_mismatch"),
            ] {
                let err = produce(&dir, &profile, role, [0x22; 32]).unwrap_err();
                assert_eq!(err.code(), "auth.enrolled_identity_unusable");
                let msg = err.to_string();
                assert!(msg.contains(expected_reason), "{msg}");
                assert!(
                    msg.contains(&enrolled_address),
                    "must name enrolled signer {enrolled_address}: {msg}"
                );
                assert!(
                    msg.ends_with("pass it as the source"),
                    "must tell operator to pass enrolled signer as source and name no flag: {msg}"
                );
                assert!(!msg.contains("--repair-identity"), "{msg}");
                assert!(!msg.contains("bind-signer"), "{msg}");
            }

            // Missing and malformed records still name `--repair-identity` and not `bind-signer`.
            for (reason, record) in [
                ("missing", None),
                ("malformed", Some("not json")),
                (
                    "malformed_key",
                    Some(r#"{"v":1,"public_key":"GABC","role":"agent"}"#),
                ),
            ] {
                let (dir, profile) = stored(&enrolled_address, record);
                let err = produce(&dir, &profile, EnrolledRole::Agent, PUBLIC_KEY).unwrap_err();
                let msg = err.to_string();
                assert!(msg.contains(reason), "{msg}");
                assert!(msg.contains("--repair-identity"), "{reason}: {msg}");
                assert!(!msg.contains("bind-signer"), "{reason}: {msg}");
            }

            // Unbound / owner mismatch / invalid binding signature name `bind-signer` only.
            let unbound = SignerIdentityRecord::agent(PUBLIC_KEY, "enrolled", profile.chain_id)
                .render()
                .unwrap();
            let (dir, profile) = stored(&enrolled_address, Some(&unbound));
            let unbound_msg = produce(&dir, &profile, EnrolledRole::Agent, PUBLIC_KEY)
                .unwrap_err()
                .to_string();
            assert!(unbound_msg.contains("unbound"), "{unbound_msg}");
            assert!(unbound_msg.contains("bind-signer"), "{unbound_msg}");
            assert!(!unbound_msg.contains("--repair-identity"), "{unbound_msg}");

            let (dir, profile) = stored(&enrolled_address, Some(&agent_record()));
            let owner_msg = enrolled_signer(
                "enrolled",
                dir.path(),
                &profile,
                EnrolledRole::Agent,
                &PUBLIC_KEY,
                &[12; 32],
            )
            .unwrap_err()
            .to_string();
            assert!(owner_msg.contains("owner_mismatch"), "{owner_msg}");
            assert!(owner_msg.contains("bind-signer"), "{owner_msg}");
            assert!(!owner_msg.contains("--repair-identity"), "{owner_msg}");

            // Reasons neither command repairs omit both commands.
            let mut overlaid = profile.clone();
            overlaid.mcp_signer_default = KeyringEntryRef::new("another-service", enrolled_address);
            let disk_msg = produce(&dir, &overlaid, EnrolledRole::Agent, PUBLIC_KEY)
                .unwrap_err()
                .to_string();
            assert!(disk_msg.contains("disk_disagreement"), "{disk_msg}");
            assert!(!disk_msg.contains("--repair-identity"), "{disk_msg}");
            assert!(!disk_msg.contains("bind-signer"), "{disk_msg}");
        }

        #[test]
        #[serial_test::serial]
        fn an_unpinned_or_unstored_profile_refuses() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for (account, reason) in [("default", "placeholder"), ("not-a-g-strkey", "malformed")] {
                let (dir, profile) = stored(account, Some(&agent_record()));
                match produce(&dir, &profile, EnrolledRole::Agent, PUBLIC_KEY) {
                    Err(WalletError::Auth(AuthError::EnrolledSignerUnpinned {
                        reason: found,
                        ..
                    })) => assert_eq!(found, reason),
                    other => panic!("{account}: {other:?}"),
                }
            }
            let (dir, profile) = stored(&pin(), Some(&agent_record()));
            let missing = enrolled_signer(
                "absent",
                dir.path(),
                &profile,
                EnrolledRole::Agent,
                &PUBLIC_KEY,
                &owner().verifying_key().to_bytes(),
            )
            .unwrap_err();
            assert_eq!(missing.code(), "validation.profile_not_found");
            std::fs::write(dir.path().join("enrolled.toml"), "not toml [").unwrap();
            let unreadable = produce(&dir, &profile, EnrolledRole::Agent, PUBLIC_KEY).unwrap_err();
            assert_eq!(unreadable.code(), "validation.config_invalid");
            assert_eq!(SEED_READS.load(Ordering::SeqCst), 0);
        }

        #[test]
        #[serial_test::serial]
        fn a_keyring_failure_on_the_record_refuses() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            keyring_mock::install().unwrap();
            let dir = TempDir::new().unwrap();
            let profile = profile_with(&pin());
            save_to_dir("enrolled", &profile, dir.path()).unwrap();
            let identity = signer_identity_entry_ref(&profile.mcp_signer_default);
            keyring_mock::inject_error(
                &identity.service,
                &identity.account,
                keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("locked"))),
            )
            .unwrap();
            let error = produce(&dir, &profile, EnrolledRole::Agent, PUBLIC_KEY).unwrap_err();
            assert!(matches!(error, WalletError::Auth(_)), "{error:?}");
            assert_ne!(error.code(), "auth.enrolled_identity_unusable");
        }

        #[test]
        #[serial_test::serial]
        fn the_signer_fact_digest_is_frozen() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let (dir, profile) = stored(&pin(), Some(&agent_record()));
            let signer = produce(&dir, &profile, EnrolledRole::FeePayer, PUBLIC_KEY).unwrap();
            assert_eq!(
                stellar_agent_core::hex::encode(&signer.fact_digest()),
                "327807a06a5d845937759fdf5b37e4cda3e5645414d24386163c4705836da4d9"
            );
        }
    }

    fn assert_policy_pin_write_refused(
        field: &'static str,
        write: impl Fn(&KeyringEntryRef) -> Result<(), WalletError>,
    ) {
        let window = KeyringEntryRef::default_policy_window_state_key("pin-refusal");
        let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(&window);
        let existing_pin = serde_json::json!({
            "v": 1,
            "sequence": 3,
            "digest": "01".repeat(32),
            "owner": stellar_strkey::ed25519::PublicKey([7; 32]).to_string().to_string(),
        })
        .to_string();
        let existing_secret = URL_SAFE_NO_PAD.encode([9; 32]);
        for service in [
            pin.service.as_str(),
            "custom.window",
            "StElLaR-AgEnT-ToOlSeTs",
        ] {
            for account in [
                "default-policy-pin",
                "DEFAULT-POLICY-PIN",
                "custom.PoLiCy-PiN-policy-pin",
            ] {
                let alias = format!("{account}.{service}");
                for (split, _) in alias.match_indices('.') {
                    let coordinate = KeyringEntryRef::new(&alias[split + 1..], &alias[..split]);
                    for initial in [
                        None,
                        Some(existing_pin.as_str()),
                        Some(existing_secret.as_str()),
                    ] {
                        keyring_mock::install().unwrap();
                        let entry =
                            keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                                .unwrap();
                        if let Some(value) = initial {
                            entry.set_password(value).unwrap();
                        }
                        let error = write(&coordinate).unwrap_err();
                        assert!(
                            matches!(
                                error,
                                WalletError::Validation(ValidationError::PolicyPinCoordinate { field: found })
                                    if found == field
                            ),
                            "{error:?}"
                        );
                        assert_eq!(entry.get_password().ok().as_deref(), initial);
                    }
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn generic_writers_refuse_policy_pin_coordinate() {
        assert_policy_pin_write_refused("keyring_coordinate", |entry| {
            write_keyring_string(entry, "replacement")
        });
        for value in ["replacement", "", "invalid\ncredential"] {
            assert_policy_pin_write_refused("rpc_credential", |entry| {
                write_rpc_credential(entry, &Zeroizing::new(value.to_owned()))
            });
        }
        assert_policy_pin_write_refused("keyring_coordinate", |entry| {
            rotate_keyring_secret_32(&entry.service, &entry.account)
        });
        assert_policy_pin_write_refused("keyring_coordinate", |entry| {
            load_or_mint_secret_32(entry).map(drop)
        });
    }

    fn assert_installation_write_refused(
        coordinates: &[KeyringEntryRef],
        write: impl Fn(&KeyringEntryRef) -> Result<(), WalletError>,
    ) {
        for coordinate in coordinates {
            for initial in [None, Some("untouched")] {
                keyring_mock::install().unwrap();
                let entry =
                    keyring_core::Entry::new(&coordinate.service, &coordinate.account).unwrap();
                if let Some(value) = initial {
                    entry.set_password(value).unwrap();
                }
                let error = write(coordinate).unwrap_err();
                assert_eq!(error.code(), "validation.installation_key_coordinate");
                assert_eq!(entry.get_password().ok().as_deref(), initial);
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn generic_writers_refuse_installation_service() {
        let coordinates = [
            KeyringEntryRef::toolset_pin_key(),
            KeyringEntryRef::new("stellar-agent-toolsets", "another-account"),
            KeyringEntryRef::new("StElLaR-AgEnT-ToOlSeTs", "pin-key"),
            KeyringEntryRef::new("StElLaR-AgEnT-ToOlSeTs", "another-account"),
        ];
        assert_installation_write_refused(&coordinates, |entry| {
            rotate_keyring_secret_32(&entry.service, &entry.account)
        });
        assert_installation_write_refused(&coordinates, |entry| {
            write_keyring_string(entry, "replacement")
        });
        assert_installation_write_refused(&coordinates, |entry| {
            write_rpc_credential(entry, &Zeroizing::new("replacement".to_owned()))
        });
        // The install mints its own pin key, the first coordinate, through this
        // writer.
        assert_installation_write_refused(&coordinates[1..], |entry| {
            load_or_mint_secret_32(entry).map(drop)
        });
    }

    /// Every generic writer keeps an owner public key, whoever calls it, and
    /// refuses every spelling of its place before it opens the entry. So does
    /// the lazy signing handle.
    #[test]
    #[serial_test::serial]
    fn generic_writers_refuse_the_owner_key_place() {
        type Writer = fn(&KeyringEntryRef) -> Result<(), WalletError>;
        let writers: [Writer; 5] = [
            |entry| rotate_keyring_secret_32(&entry.service, &entry.account),
            |entry| load_or_mint_secret_32(entry).map(drop),
            |entry| write_keyring_string(entry, "replacement"),
            |entry| write_rpc_credential(entry, &Zeroizing::new("replacement".to_owned())),
            |entry| lazy_signer_from_keyring(entry, &gstrkey_for_seed([0x4f; 32])).map(drop),
        ];
        for place in [
            KeyringEntryRef::default_owner_key("write-target"),
            KeyringEntryRef::new("Stellar-Agent-Owner-x", "default"),
            KeyringEntryRef::new("v1", "default.stellar-agent-owner-prod"),
        ] {
            keyring_mock::install().unwrap();
            let entry = keyring_core::Entry::new(&place.service, &place.account).unwrap();
            entry.set_password("untouched").unwrap();
            for write in writers {
                // The next call of the store takes this error, so a write that
                // reached the store would fail with it or clear it.
                let planted = std::io::Error::other("planted");
                keyring_mock::inject_error(
                    &place.service,
                    &place.account,
                    keyring_core::Error::PlatformFailure(Box::new(planted)),
                )
                .unwrap();
                let error = write(&place).unwrap_err();
                assert_eq!(error.code(), "validation.key_matches_owner_public_key");
                assert!(matches!(
                    entry.get_password(),
                    Err(keyring_core::Error::PlatformFailure(_))
                ));
                assert_eq!(entry.get_password().unwrap(), "untouched");
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn keyring_tip_anchor_store_preserves_auth_error_on_keyring_refusal() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let audit_ref = KeyringEntryRef::new("stellar-agent-audit-g5", "default");
        let log_path = storage_sandbox.path().join("audit/g5.jsonl");
        let store = KeyringTipAnchorStore::new(&audit_ref, &log_path);
        let anchor_ref = store.anchor_entry_ref().clone();

        keyring_mock::install_with_write_error(
            &anchor_ref.service,
            &anchor_ref.account,
            None,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                "credential store locked",
            ))),
        )
        .unwrap();
        let anchor = TipAnchor::new(1, format!("sha256:{}", "a".repeat(64)), 64);
        let write_err = store.store_anchor(&anchor).unwrap_err();
        let auth = write_err
            .auth_error()
            .expect("keyring platform refusal must preserve typed AuthError");
        assert_eq!(auth.code(), "auth.keyring_platform_error");

        // A corrupt stored anchor value is not a keyring access error, so
        // `auth_error()` stays `None`.
        keyring_mock::install().unwrap();
        write_keyring_string(&anchor_ref, "corrupt-anchor").unwrap();
        let parse_err = store.load_anchor().unwrap_err();
        assert_eq!(parse_err.auth_error(), None);

        // A non-Auth WalletError mapped through `anchor_store_error` keeps
        // `auth_error()` as `None`.
        let non_auth = anchor_store_error(
            "carrier record write failed",
            &WalletError::Validation(ValidationError::ConfigInvalid {
                component: "audit",
                reason: "bad".to_owned(),
            }),
        );
        assert_eq!(non_auth.auth_error(), None);
    }
}
