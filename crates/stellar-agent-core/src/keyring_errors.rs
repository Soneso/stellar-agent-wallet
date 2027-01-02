//! Classifies credential store failures without exposing what the store says.
//!
//! The error text of a store and the `Debug` form of a credential can contain
//! secrets. Each classified error therefore holds fixed labels, a count, and
//! numeric OS codes only.
//!
//! Callers outside core use `stellar_agent_network::keyring`. Its functions of
//! the same names keep the text of three errors of the headless store: a held
//! lock, a store folder that the system denies, and a failed DPAPI protect.

use crate::error::{AuthError, KeyringMissingCause, WalletError};

/// Desktop session setting that lets the Linux wallet reach Secret Service.
pub const LINUX_SESSION_BUS_HINT: &str = "On Linux, check that the agent program passes DBUS_SESSION_BUS_ADDRESS from your desktop session on to the wallet";

/// The credential operation that failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyringOperation {
    /// Construct an entry handle.
    Construct,
    /// Read a credential.
    Read,
    /// Write a credential.
    Write,
    /// Delete a credential.
    Delete,
}

impl KeyringOperation {
    /// Fixed label for diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Construct => "construct",
            Self::Read => "read",
            Self::Write => "write",
            Self::Delete => "delete",
        }
    }
}

/// Returns a fixed label for the registered default credential store.
///
/// A store can put credentials into its vendor and ID strings, so a store that
/// matches none of the expected values gets a generic label. The expected
/// vendor strings are those of the pinned platform backends; an update of a
/// backend that changes its string also changes this match.
#[must_use]
pub fn keyring_store_label() -> &'static str {
    let Some(store) = keyring_core::get_default_store() else {
        return "no default store";
    };
    match store.vendor().as_str() {
        "macOS Keychain Store, https://crates.io/crates/apple-native-keyring-store" => {
            "macOS Keychain"
        }
        "Secret Service store, https://crates.io/crates/dbus-secret-service-keyring-store" => {
            "Linux Secret Service"
        }
        "Windows Credential Manager, https://crates.io/crates/windows-native-keyring-store" => {
            "Windows Credential Manager"
        }
        "stellar-agent-headless-keyring" => match store.id().as_str() {
            "stellar-agent-headless-keyring/headless-env" => "headless-env",
            "stellar-agent-headless-keyring/headless-dpapi" => "headless-dpapi",
            _ => "unknown credential store",
        },
        _ => "unknown credential store",
    }
}

/// Classifies a read failure as a [`WalletError`].
#[must_use]
#[deprecated(note = "use the operation-aware function")]
pub fn map_keyring_error(e: &keyring_core::Error, service: &str) -> WalletError {
    map_keyring_operation_error(e, KeyringOperation::Read, service)
}

/// Classifies a credential operation failure as a [`WalletError`].
#[must_use]
pub fn map_keyring_operation_error(
    e: &keyring_core::Error,
    operation: KeyringOperation,
    service: &str,
) -> WalletError {
    WalletError::Auth(classify_keyring_operation_error(e, operation, service))
}

/// Classifies a read failure as an [`AuthError`].
#[must_use]
#[deprecated(note = "use the operation-aware function")]
pub fn classify_keyring_error(e: &keyring_core::Error, service: &str) -> AuthError {
    classify_keyring_operation_error(e, KeyringOperation::Read, service)
}

/// Classifies a credential operation failure as an [`AuthError`].
///
/// A missing entry or store gives [`AuthError::KeyringNotFound`] only for a
/// read. On another operation it is a store failure. A Windows account without
/// a logon session gives [`AuthError::KeyringInteractiveSessionRequired`] on
/// every operation. The service name stays out of the error, so `_service` is
/// unused.
#[must_use]
pub fn classify_keyring_operation_error(
    e: &keyring_core::Error,
    operation: KeyringOperation,
    _service: &str,
) -> AuthError {
    use keyring_core::Error;
    let cause = match e {
        Error::NoEntry if operation == KeyringOperation::Read => {
            return AuthError::KeyringNotFound {
                cause: KeyringMissingCause::MissingEntry,
            };
        }
        Error::NoDefaultStore if operation == KeyringOperation::Read => {
            return AuthError::KeyringNotFound {
                cause: KeyringMissingCause::NoDefaultStore,
            };
        }
        Error::NoStorageAccess(inner) if is_windows_no_logon_session(inner) => {
            return AuthError::KeyringInteractiveSessionRequired;
        }
        Error::PlatformFailure(inner) => os_cause("credential store operation failed", inner),
        Error::NoStorageAccess(inner) => os_cause("credential store access denied", inner),
        Error::NoEntry => "no matching credential".to_owned(),
        Error::NoDefaultStore => {
            let cause = "this process opened no keyring when it started";
            if cfg!(target_os = "linux") {
                format!("{cause}. {LINUX_SESSION_BUS_HINT}")
            } else {
                cause.to_owned()
            }
        }
        Error::BadEncoding(_) => "stored password is not valid UTF-8".to_owned(),
        Error::BadDataFormat(_, _) => "stored value could not be decoded".to_owned(),
        Error::BadStoreFormat(_) => "credential store is not readable".to_owned(),
        Error::TooLong(_, _) => "credential attribute exceeds the store limit".to_owned(),
        Error::Invalid(_, _) => "invalid credential parameter".to_owned(),
        Error::Ambiguous(entries) => format!("multiple matching credentials ({})", entries.len()),
        Error::NotSupportedByStore(_) => {
            "operation is not supported by the credential store".to_owned()
        }
        _ => "unclassified keyring error".to_owned(),
    };
    AuthError::KeyringPlatformError {
        detail: format!("{} {}: {cause}", operation.label(), keyring_store_label()),
    }
}

fn os_cause(cause: &str, inner: &keyring_core::error::PlatformError) -> String {
    #[cfg(target_os = "macos")]
    if let Some(error) = inner.downcast_ref::<security_framework::base::Error>() {
        return format!("{cause} (OS status {})", error.code());
    }
    match inner
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::raw_os_error)
    {
        Some(code) => format!("{cause} (OS error {code})"),
        None => cause.to_owned(),
    }
}

/// Whether `inner` is the Windows `ERROR_NO_SUCH_LOGON_SESSION` failure.
///
/// The `windows-native-keyring-store` crate keeps its error type private, so
/// its fixed `Display` text is the only signal.
fn is_windows_no_logon_session(inner: &keyring_core::error::PlatformError) -> bool {
    inner.to_string().contains("ERROR_NO_SUCH_LOGON_SESSION")
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]
    use super::*;
    use crate::error::ErrorCategory;
    use keyring_core::api::{CredentialApi, CredentialStoreApi};
    use keyring_core::{Entry, Error};
    use serial_test::serial;
    use std::sync::Arc;

    // Only Linux adds the desktop session check to a failed operation.
    const NO_STORE_CAUSE: &str = if cfg!(target_os = "linux") {
        "this process opened no keyring when it started. On Linux, check that the agent program \
         passes DBUS_SESSION_BUS_ADDRESS from your desktop session on to the wallet"
    } else {
        "this process opened no keyring when it started"
    };

    const ACCOUNT: &str = "account-sentinel-never-render";
    const SECRET: &str = "secret-sentinel-never-render";
    const RAW: &[u8] = &[219, 237, 191, 241, 203];
    const HOSTILE: &str = "inner-error-sentinel-never-render";

    struct RestoreStore(Option<Arc<keyring_core::CredentialStore>>);
    impl RestoreStore {
        fn new() -> Self {
            Self(keyring_core::unset_default_store())
        }
    }
    impl Drop for RestoreStore {
        fn drop(&mut self) {
            keyring_core::unset_default_store();
            if let Some(store) = self.0.take() {
                keyring_core::set_default_store(store);
            }
        }
    }

    #[derive(Debug)]
    struct MetadataStore {
        vendor: String,
        id: String,
    }
    impl CredentialStoreApi for MetadataStore {
        fn vendor(&self) -> String {
            self.vendor.clone()
        }
        fn id(&self) -> String {
            self.id.clone()
        }
        fn build(
            &self,
            _: &str,
            _: &str,
            _: Option<&std::collections::HashMap<&str, &str>>,
        ) -> keyring_core::Result<Entry> {
            Err(Error::NoEntry)
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    struct HostileCredential;
    impl CredentialApi for HostileCredential {
        fn set_secret(&self, _: &[u8]) -> keyring_core::Result<()> {
            Err(Error::NoEntry)
        }
        fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
            Err(Error::NoEntry)
        }
        fn delete_credential(&self) -> keyring_core::Result<()> {
            Err(Error::NoEntry)
        }
        fn get_credential(&self) -> keyring_core::Result<Option<Arc<keyring_core::Credential>>> {
            Ok(None)
        }
        fn get_specifiers(&self) -> Option<(String, String)> {
            Some((SECRET.to_owned(), ACCOUNT.to_owned()))
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn debug_fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{ACCOUNT} {SECRET} {RAW:?} {HOSTILE}")
        }
    }

    fn hostile_text() -> String {
        format!("{ACCOUNT} {SECRET} {RAW:?} {HOSTILE}")
    }
    struct HostileInner;
    impl std::fmt::Display for HostileInner {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&hostile_text())
        }
    }
    impl std::fmt::Debug for HostileInner {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&hostile_text())
        }
    }
    impl std::error::Error for HostileInner {}
    fn hostile_inner() -> keyring_core::error::PlatformError {
        Box::new(HostileInner)
    }
    fn assert_safe(case: &str, error: &AuthError) {
        for rendered in [error.to_string(), format!("{error:?}")] {
            for forbidden in [
                ACCOUNT.to_owned(),
                SECRET.to_owned(),
                format!("{RAW:?}").trim_matches(['[', ']']).to_owned(),
                HOSTILE.to_owned(),
            ] {
                assert!(
                    !rendered.contains(&forbidden),
                    "case {case}: classified error exposes sentinel: {rendered}"
                );
            }
        }
    }

    fn assert_platform(case: &str, error: &Error, cause: &str) {
        let _restore = RestoreStore::new();
        for (operation, label) in [
            (KeyringOperation::Construct, "construct"),
            (KeyringOperation::Read, "read"),
            (KeyringOperation::Write, "write"),
            (KeyringOperation::Delete, "delete"),
        ] {
            if operation == KeyringOperation::Read
                && matches!(error, Error::NoEntry | Error::NoDefaultStore)
            {
                continue;
            }
            let classified = classify_keyring_operation_error(error, operation, SECRET);
            assert_safe(case, &classified);
            assert_eq!(
                classified.code(),
                "auth.keyring_platform_error",
                "case {case}: operation {label}"
            );
            assert_eq!(
                classified.to_string(),
                format!("keyring operation failed: {label} no default store: {cause}"),
                "case {case}: operation {label}"
            );
        }
    }

    /// Each keyring error variant classifies as a platform error with safe
    /// operation detail, preserves only numeric OS codes where present, and
    /// suppresses hostile inner error and credential sentinels.
    #[test]
    #[serial]
    fn keyring_errors_have_safe_operation_details() {
        type ErrorBuilder = fn() -> Error;
        let cases: [(&str, ErrorBuilder, &str); 13] = [
            (
                "platform_failure",
                || Error::PlatformFailure(hostile_inner()),
                "credential store operation failed",
            ),
            (
                "no_storage_access",
                || Error::NoStorageAccess(hostile_inner()),
                "credential store access denied",
            ),
            ("no_entry", || Error::NoEntry, "no matching credential"),
            ("no_default_store", || Error::NoDefaultStore, NO_STORE_CAUSE),
            (
                "bad_encoding",
                || Error::BadEncoding([hostile_text().as_bytes(), RAW].concat()),
                "stored password is not valid UTF-8",
            ),
            (
                "bad_data_format",
                || Error::BadDataFormat([hostile_text().as_bytes(), RAW].concat(), hostile_inner()),
                "stored value could not be decoded",
            ),
            (
                "bad_store_format",
                || Error::BadStoreFormat(hostile_text()),
                "credential store is not readable",
            ),
            (
                "too_long",
                || Error::TooLong(hostile_text(), 123),
                "credential attribute exceeds the store limit",
            ),
            (
                "invalid",
                || Error::Invalid(hostile_text(), hostile_text()),
                "invalid credential parameter",
            ),
            (
                "ambiguous",
                || {
                    Error::Ambiguous(vec![
                        Entry::new_with_credential(Arc::new(HostileCredential)),
                        Entry::new_with_credential(Arc::new(HostileCredential)),
                    ])
                },
                "multiple matching credentials (2)",
            ),
            (
                "not_supported",
                || Error::NotSupportedByStore(hostile_text()),
                "operation is not supported by the credential store",
            ),
            (
                "platform_failure_os_code",
                || Error::PlatformFailure(Box::new(std::io::Error::from_raw_os_error(123))),
                "credential store operation failed (OS error 123)",
            ),
            (
                "access_failure_os_code",
                || Error::NoStorageAccess(Box::new(std::io::Error::from_raw_os_error(123))),
                "credential store access denied (OS error 123)",
            ),
        ];

        for (case, build_error, cause) in cases {
            let error = build_error();
            assert_platform(case, &error, cause);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[serial]
    fn macos_platform_failure_keeps_status() {
        let status = security_framework::base::Error::from_code(-25293);
        let display = status.to_string();
        let error = Error::PlatformFailure(Box::new(status));
        assert_platform(
            "macos_platform_failure",
            &error,
            "credential store operation failed (OS status -25293)",
        );
        let classified = classify_keyring_operation_error(&error, KeyringOperation::Read, ACCOUNT);
        let text = classified.to_string();
        assert!(text.contains("(OS status -25293)"), "{text}");
        assert!(!text.contains(&display), "{text}");
    }

    #[test]
    #[serial]
    fn macos_store_has_fixed_label() {
        let _restore = RestoreStore::new();
        keyring_core::set_default_store(Arc::new(MetadataStore {
            vendor: "macOS Keychain Store, https://crates.io/crates/apple-native-keyring-store"
                .to_owned(),
            id: "unused".to_owned(),
        }));
        assert_eq!(keyring_store_label(), "macOS Keychain");
        let err =
            classify_keyring_operation_error(&Error::NoEntry, KeyringOperation::Write, SECRET);
        assert_eq!(
            err.to_string(),
            "keyring operation failed: write macOS Keychain: no matching credential"
        );
    }

    #[test]
    #[serial]
    fn linux_store_has_fixed_label() {
        let _restore = RestoreStore::new();
        keyring_core::set_default_store(Arc::new(MetadataStore {
            vendor:
                "Secret Service store, https://crates.io/crates/dbus-secret-service-keyring-store"
                    .to_owned(),
            id: "unused".to_owned(),
        }));
        assert_eq!(keyring_store_label(), "Linux Secret Service");
        let err =
            classify_keyring_operation_error(&Error::NoEntry, KeyringOperation::Write, SECRET);
        assert_eq!(
            err.to_string(),
            "keyring operation failed: write Linux Secret Service: no matching credential"
        );
    }

    #[test]
    #[serial]
    fn windows_store_has_fixed_label() {
        let _restore = RestoreStore::new();
        keyring_core::set_default_store(Arc::new(MetadataStore {
            vendor:
                "Windows Credential Manager, https://crates.io/crates/windows-native-keyring-store"
                    .to_owned(),
            id: "unused".to_owned(),
        }));
        assert_eq!(keyring_store_label(), "Windows Credential Manager");
        let err =
            classify_keyring_operation_error(&Error::NoEntry, KeyringOperation::Write, SECRET);
        assert_eq!(
            err.to_string(),
            "keyring operation failed: write Windows Credential Manager: no matching credential"
        );
    }

    #[test]
    #[serial]
    fn headless_env_store_has_fixed_label() {
        let _restore = RestoreStore::new();
        keyring_core::set_default_store(Arc::new(MetadataStore {
            vendor: "stellar-agent-headless-keyring".to_owned(),
            id: "stellar-agent-headless-keyring/headless-env".to_owned(),
        }));
        assert_eq!(keyring_store_label(), "headless-env");
        let err =
            classify_keyring_operation_error(&Error::NoEntry, KeyringOperation::Write, SECRET);
        assert_eq!(
            err.to_string(),
            "keyring operation failed: write headless-env: no matching credential"
        );
    }

    #[test]
    #[serial]
    fn headless_dpapi_store_has_fixed_label() {
        let _restore = RestoreStore::new();
        keyring_core::set_default_store(Arc::new(MetadataStore {
            vendor: "stellar-agent-headless-keyring".to_owned(),
            id: "stellar-agent-headless-keyring/headless-dpapi".to_owned(),
        }));
        assert_eq!(keyring_store_label(), "headless-dpapi");
        let err =
            classify_keyring_operation_error(&Error::NoEntry, KeyringOperation::Write, SECRET);
        assert_eq!(
            err.to_string(),
            "keyring operation failed: write headless-dpapi: no matching credential"
        );
    }

    #[test]
    #[serial]
    fn unknown_store_metadata_is_not_rendered() {
        let _restore = RestoreStore::new();
        for vendor in [
            hostile_text(),
            "stellar-agent-headless-keyring".to_owned(),
            "macOS Keychain Store".to_owned(),
        ] {
            keyring_core::set_default_store(Arc::new(MetadataStore {
                vendor,
                id: hostile_text(),
            }));
            let error = classify_keyring_operation_error(
                &Error::NoEntry,
                KeyringOperation::Construct,
                SECRET,
            );
            assert_eq!(
                error.to_string(),
                "keyring operation failed: construct unknown credential store: no matching credential"
            );
            assert_safe("unknown_store_metadata", &error);
        }
    }

    #[test]
    #[serial]
    fn missing_store_construction_is_platform_failure() {
        let _restore = RestoreStore::new();
        assert_eq!(keyring_store_label(), "no default store");
        let error = Entry::new("service", ACCOUNT).unwrap_err();
        let classified =
            map_keyring_operation_error(&error, KeyringOperation::Construct, "service");
        assert_eq!(classified.code(), "auth.keyring_platform_error");
        assert_eq!(
            classified.message(),
            format!("keyring operation failed: construct no default store: {NO_STORE_CAUSE}")
        );
    }

    #[test]
    #[serial]
    fn injected_write_no_entry_is_platform_failure() {
        let _restore = RestoreStore::new();
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let entry = Entry::new("service", ACCOUNT).unwrap();
        entry
            .as_any()
            .downcast_ref::<keyring_core::mock::Cred>()
            .unwrap()
            .set_error(Error::NoEntry);
        let error = entry.set_password(SECRET).unwrap_err();
        let classified = map_keyring_operation_error(&error, KeyringOperation::Write, "service");
        assert_eq!(classified.code(), "auth.keyring_platform_error");
        assert_eq!(
            classified.message(),
            "keyring operation failed: write unknown credential store: no matching credential"
        );
    }

    /// A keyring coordinate stays out of a missing-read error in every
    /// rendering, and the cause still tells the conditions apart.
    #[test]
    fn missing_reads_hold_no_coordinate() {
        for (error, cause) in [
            (Error::NoEntry, KeyringMissingCause::MissingEntry),
            (Error::NoDefaultStore, KeyringMissingCause::NoDefaultStore),
        ] {
            let classified =
                classify_keyring_operation_error(&error, KeyringOperation::Read, "credmarker7");
            assert!(
                matches!(classified, AuthError::KeyringNotFound { cause: found } if found == cause),
                "{classified:?}"
            );
            stellar_agent_test_support::rejected_value::assert_no_marker(
                &classified,
                "credmarker7",
            );
        }
    }

    #[test]
    #[allow(deprecated)]
    fn missing_read_and_legacy_wrappers_keep_guidance() {
        for (error, expected) in [
            (
                Error::NoEntry,
                "the configured keyring entry must exist; provision or select the required entry.",
            ),
            (
                Error::NoDefaultStore,
                "a platform keychain must be available for this session; start and unlock macOS Keychain, GNOME Keyring, KWallet, or Windows Credential Manager.",
            ),
        ] {
            for classified in [
                map_keyring_error(&error, "service"),
                WalletError::Auth(classify_keyring_error(&error, "service")),
            ] {
                assert_eq!(classified.code(), "auth.keyring_not_found");
                assert_eq!(classified.message(), expected);
                assert_eq!(classified.category(), ErrorCategory::Auth);
            }
        }
    }

    #[test]
    fn no_logon_session_keeps_guidance_for_every_operation() {
        for operation in [
            KeyringOperation::Construct,
            KeyringOperation::Read,
            KeyringOperation::Write,
            KeyringOperation::Delete,
        ] {
            let error = Error::NoStorageAccess(Box::new(std::io::Error::other(
                "Windows ERROR_NO_SUCH_LOGON_SESSION",
            )));
            let classified = map_keyring_operation_error(&error, operation, "service");
            assert_eq!(
                classified.code(),
                "auth.keyring_interactive_session_required"
            );
            assert!(classified.message().contains("interactive logon session"));
        }
    }
}
