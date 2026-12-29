//! Rotation of a profile's nonce key.

use stellar_agent_core::{error::WalletError, profile::schema::Profile};
use stellar_agent_network::keyring::rotate_keyring_secret_32;

/// Writes a fresh random nonce key to the profile's `mcp_nonce_key_alias`
/// keyring entry, creating the entry when it is absent.
///
/// A nonce of the previous key fails each verification that loads the new key, in
/// a running server too. The replay window needs no clearing. A protected payment
/// can still commit by business ID. A nonce already verified can still be recorded.
///
/// The key is neither returned nor logged, and the buffers that held it are wiped.
///
/// # Errors
///
/// The errors of [`rotate_keyring_secret_32`]: a refused coordinate of a policy
/// pin, an owner key or the installation's key, or a classified keyring failure.
///
/// # Panics
///
/// Panics when the operating system's random source fails.
pub fn rotate_nonce_key(profile: &Profile) -> Result<(), WalletError> {
    let entry_ref = &profile.mcp_nonce_key_alias;
    // Returned unchanged: the error is already classified, and a caller tells a
    // missing interactive session from a missing entry by its code.
    rotate_keyring_secret_32(&entry_ref.service, &entry_ref.account).inspect_err(|e| {
        tracing::debug!(error = %e, "rotate_nonce_key: shared rotation failed");
    })?;
    tracing::info!(
        profile.nonce_service = entry_ref.service,
        "nonce key rotated"
    );

    Ok(())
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
    use keyring_core::Entry as KeyringEntry;
    use serial_test::serial;
    use stellar_agent_test_support::keyring_mock;

    use super::*;

    fn test_profile(suffix: &str) -> Profile {
        Profile::builder_testnet(
            "stellar-agent-signer",
            suffix,
            format!("stellar-agent-nonce-{suffix}"),
            suffix,
        )
        .build()
    }

    #[test]
    #[serial]
    fn rotate_creates_new_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let profile = test_profile("rotate-creates");

        let log = stellar_agent_test_support::log_capture::with_captured_logs(|| {
            rotate_nonce_key(&profile).expect("rotation ok");
        });
        assert!(
            log.contains("nonce key rotated") && !log.contains("invalidated"),
            "{log}"
        );

        // Verify the key was stored and is valid base64 decoding to ≥ 32 bytes.
        let entry_ref = &profile.mcp_nonce_key_alias;
        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        let stored = entry.get_password().expect("key stored");
        let decoded = URL_SAFE_NO_PAD.decode(stored.as_bytes()).unwrap();
        assert_eq!(decoded.len(), 32, "key must be exactly 32 bytes");
    }

    #[test]
    #[serial]
    fn rotate_overwrites_existing_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let profile = test_profile("rotate-overwrite");

        rotate_nonce_key(&profile).expect("first rotation");
        let entry_ref = &profile.mcp_nonce_key_alias;
        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        let first = entry.get_password().expect("first key stored");

        rotate_nonce_key(&profile).expect("second rotation");
        let second = entry.get_password().expect("second key stored");

        // With overwhelming probability the two 32-byte random keys differ.
        // There is a 1 in 2^256 chance they match.
        assert_ne!(first, second, "rotation must generate a fresh key");
    }

    /// The classified keyring failure must pass through unchanged: a
    /// non-interactive Windows session (`ERROR_NO_SUCH_LOGON_SESSION` on the
    /// `set_password` write) surfaces as
    /// `auth.keyring_interactive_session_required`, not as a generic
    /// `auth.keyring_not_found` claiming the entry is missing.
    #[test]
    #[serial]
    fn rotate_surfaces_interactive_session_required_on_windows_write_failure() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let profile = test_profile("rotate-no-logon");
        let entry_ref = &profile.mcp_nonce_key_alias;
        keyring_mock::inject_no_logon_session(&entry_ref.service, &entry_ref.account)
            .expect("inject");

        let err = rotate_nonce_key(&profile).expect_err("rotation must fail");
        assert_eq!(err.code(), "auth.keyring_interactive_session_required");
        assert!(
            err.message().contains("STELLAR_AGENT_KEYRING_BACKEND"),
            "the message must name the headless escape hatch: {}",
            err.message()
        );
    }

    #[test]
    #[serial]
    fn rotated_key_is_base64_encoded() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let profile = test_profile("rotate-b64");

        rotate_nonce_key(&profile).expect("rotation ok");

        let entry_ref = &profile.mcp_nonce_key_alias;
        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        let stored = entry.get_password().unwrap();

        // Must decode without error.
        let bytes = URL_SAFE_NO_PAD
            .decode(stored.as_bytes())
            .expect("valid URL-safe base64");
        assert_eq!(bytes.len(), 32);
    }
}
