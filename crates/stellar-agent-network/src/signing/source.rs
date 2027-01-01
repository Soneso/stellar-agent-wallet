//! Resolves a software or Ledger signer and checks that it holds the expected account's key.

use stellar_agent_core::error::{AuthError, KeyringMissingCause, ValidationError, WalletError};
use zeroize::Zeroizing;

use crate::signing::Signer;
use crate::signing::hardware::HardwareSigningKey;
use crate::signing::software::SoftwareSigningKey;

/// Selects the error for an S-strkey that does not parse.
///
/// A bad environment value is a user input error. A bad keyring value means the
/// entry holds no usable secret.
#[derive(Clone, Copy)]
pub(crate) enum SecretStrkeySource {
    EnvVar,
    KeyringEntry,
}

impl SecretStrkeySource {
    fn invalid_strkey_error(self) -> WalletError {
        match self {
            Self::EnvVar => WalletError::Validation(ValidationError::SecretEnvInvalid),
            Self::KeyringEntry => WalletError::Auth(AuthError::KeyringNotFound {
                cause: KeyringMissingCause::InvalidSecret,
            }),
        }
    }
}

/// Builds a software signer from an S-strkey, only when it derives `expected_source_g`.
///
/// Every copy of the seed that this function owns is erased before it returns.
/// The signer holds the only copy it hands on, as
/// [`SoftwareSigningKey::new_from_zeroizing`] describes.
///
/// # Errors
///
/// - The parse error that `source` selects: [`ValidationError::SecretEnvInvalid`], or
///   [`AuthError::KeyringNotFound`] with [`KeyringMissingCause::InvalidSecret`].
/// - [`AuthError::SignerKeyMismatch`] when the secret belongs to another account.
pub(crate) fn signer_from_s_strkey_sync(
    s_strkey: Zeroizing<String>,
    expected_source_g: &str,
    source: SecretStrkeySource,
) -> Result<SoftwareSigningKey, WalletError> {
    let mut private_key = stellar_strkey::ed25519::PrivateKey::from_string(&s_strkey)
        .map_err(|_| source.invalid_strkey_error())?;
    let seed_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(private_key.0);
    // `PrivateKey` is `Copy` and has no `Drop`, so its bytes stay on the stack unless erased here.
    zeroize::Zeroize::zeroize(&mut private_key.0);
    drop(s_strkey);

    let signer = SoftwareSigningKey::new_from_zeroizing(seed_bytes);

    let signer_pk = signer.public_key_sync();
    require_signer_key(signer_pk, expected_source_g, "the expected signing account")?;

    Ok(signer)
}

async fn signer_from_s_strkey(
    s_strkey: Zeroizing<String>,
    expected_source_g: &str,
    source: SecretStrkeySource,
) -> Result<SoftwareSigningKey, WalletError> {
    signer_from_s_strkey_sync(s_strkey, expected_source_g, source)
}

/// Resolves a software signer from an S-strkey in the environment variable `var_name`.
///
/// The variable itself stays set in the process environment.
///
/// # Errors
///
/// - [`ValidationError::SecretEnvNotSet`] when the variable is unset or is not
///   valid Unicode.
/// - [`ValidationError::SecretEnvInvalid`] when the value is not a valid S-strkey.
/// - [`AuthError::SignerKeyMismatch`] when the secret does not derive
///   `expected_source_g`.
pub async fn signer_from_env(
    var_name: &str,
    expected_source_g: &str,
) -> Result<SoftwareSigningKey, WalletError> {
    let s_strkey: Zeroizing<String> = Zeroizing::new(
        std::env::var(var_name)
            .map_err(|_| WalletError::Validation(ValidationError::SecretEnvNotSet))?,
    );

    signer_from_s_strkey(s_strkey, expected_source_g, SecretStrkeySource::EnvVar).await
}

/// Resolves a Ledger signer at `account_index` and checks its public key.
///
/// The device shows no prompt here. `what` names the account in the mismatch message, such
/// as `--source` or `--sponsor`.
///
/// # Errors
///
/// - Any error of [`HardwareSigningKey::native`] and of the device's key request.
/// - [`AuthError::SignerKeyMismatch`] when the device key is not `expected_source_g`.
pub async fn signer_from_ledger(
    account_index: u32,
    expected_source_g: &str,
    what: &'static str,
) -> Result<HardwareSigningKey, WalletError> {
    let hw_key = HardwareSigningKey::native()?.with_account_index(account_index);

    let signer_pk: stellar_strkey::ed25519::PublicKey = hw_key.public_key().await?;
    require_signer_key(signer_pk, expected_source_g, what)?;

    Ok(hw_key)
}

/// Requires a signer's public key to be the expected signing account.
///
/// A caller that opens a signer itself runs this check before it asks for a signature.
/// `what` names the account in the mismatch message, such as `--source`.
///
/// # Errors
///
/// [`AuthError::SignerKeyMismatch`] with both addresses when the keys differ.
pub fn require_signer_key(
    public_key: stellar_strkey::ed25519::PublicKey,
    expected_source_g: &str,
    what: &'static str,
) -> Result<(), WalletError> {
    // The first call returns a `heapless::String`, the second a `std` one.
    let signer_gstrkey = public_key.to_string().to_string();
    if signer_gstrkey != expected_source_g {
        return Err(WalletError::Auth(AuthError::SignerKeyMismatch {
            what,
            expected: expected_source_g.to_owned(),
            got: signer_gstrkey,
        }));
    }

    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in unit tests"
)]
mod tests {
    use super::*;
    use stellar_agent_core::error::ErrorCategory;

    /// Derive a canonical G-strkey from a known 32-byte seed for test setup.
    fn gstrkey_for_seed(seed: [u8; 32]) -> String {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let vk = signing_key.verifying_key();
        stellar_strkey::ed25519::PublicKey(vk.to_bytes())
            .to_string()
            .to_string()
    }

    /// Build a valid S-strkey from a known 32-byte seed.
    fn sstrkey_for_seed(seed: [u8; 32]) -> Zeroizing<String> {
        Zeroizing::new(
            stellar_strkey::ed25519::PrivateKey(seed)
                .as_unredacted()
                .to_string()
                .to_string(),
        )
    }

    // Tests that mutate process environment live in the CLI test layer because
    // `std::env::set_var` / `remove_var` are `unsafe` in Rust 2024 and this
    // library crate carries `#![forbid(unsafe_code)]`. The unset-variable test
    // and synchronous parse tests live below.

    #[tokio::test]
    async fn env_source_invalid_sstrkey_returns_secret_env_invalid() {
        // Environment parse failures belong to the validation category.
        let bad = Zeroizing::new("not-a-valid-strkey".to_owned());
        let result = signer_from_s_strkey(bad, "GDUMMY", SecretStrkeySource::EnvVar).await;
        assert!(result.is_err(), "invalid S-strkey must fail");
        // Extract the WalletError via explicit match to avoid the Debug
        // bound on T that unwrap_err() requires (SoftwareSigningKey
        // deliberately does not implement Debug to prevent secret leakage).
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected Err"),
        };
        assert_eq!(err.category(), ErrorCategory::Validation);
        assert_eq!(err.code(), "validation.secret_env_invalid");
        // The refusal carries neither the variable name nor its malformed value.
        assert!(!err.message().contains("SOURCE_TEST_VAR"));
        assert!(!err.message().contains("not-a-valid-strkey"));
    }

    #[tokio::test]
    async fn keyring_source_invalid_sstrkey_returns_keyring_not_found() {
        // With the keyring-entry source, the same parse failure classifies as a
        // genuine keyring-content condition.
        let bad = Zeroizing::new("not-a-valid-strkey".to_owned());
        let result = signer_from_s_strkey(bad, "GDUMMY", SecretStrkeySource::KeyringEntry).await;
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected Err"),
        };
        assert_eq!(err.category(), ErrorCategory::Auth);
        assert_eq!(err.code(), "auth.keyring_not_found");
        assert_eq!(
            err.message(),
            "the configured keyring entry must hold an S-strkey; provision or select the \
             required entry."
        );
    }

    #[tokio::test]
    async fn key_mismatch_returns_signer_key_mismatch() {
        let seed = [1u8; 32];
        let s_strkey = sstrkey_for_seed(seed);

        // Pass an expected G-strkey that does NOT match the seed.
        let result = signer_from_s_strkey(
            s_strkey,
            "GDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMY",
            SecretStrkeySource::EnvVar,
        )
        .await;
        assert!(result.is_err(), "key mismatch must fail");
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected Err"),
        };
        assert_eq!(err.category(), ErrorCategory::Auth);
        assert_eq!(err.code(), "auth.signer_key_mismatch");
    }

    #[test]
    fn require_signer_key_mismatch_names_what() {
        let expected_key = stellar_strkey::ed25519::PublicKey([1; 32]);
        let device_key = stellar_strkey::ed25519::PublicKey([2; 32]);
        let expected_account = expected_key.to_string().to_string();

        let err = require_signer_key(device_key, &expected_account, "--source").unwrap_err();
        match err {
            WalletError::Auth(AuthError::SignerKeyMismatch {
                what,
                expected,
                got,
            }) => {
                assert_eq!(what, "--source");
                assert_eq!(expected, expected_account);
                assert_eq!(got, device_key.to_string().to_string());
            }
            other => panic!("expected signer key mismatch, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn matching_key_returns_signer() {
        let seed = [2u8; 32];
        let s_strkey = sstrkey_for_seed(seed);
        let expected_g = gstrkey_for_seed(seed);

        let signer = signer_from_s_strkey(s_strkey, &expected_g, SecretStrkeySource::EnvVar)
            .await
            .expect("matching key must succeed");

        // Verify the returned signer's public key matches the expected G-strkey.
        let pk: stellar_strkey::ed25519::PublicKey = signer.public_key().await.unwrap();
        let got_g = pk.to_string().to_string();
        assert_eq!(got_g, expected_g);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn signer_from_env_missing_var_returns_secret_env_not_set() {
        let var = "STELLAR_AGENT_SOURCE_MISSING_VAR_ABCDEFGH12345";
        let _guard = stellar_agent_test_support::env_guard::ScopedEnvVar::new(var, None);
        let result = signer_from_env(var, "GDUMMY").await;
        assert!(result.is_err(), "unset env var must fail");
        // Extract the WalletError via explicit match to avoid the Debug
        // bound on T that unwrap_err() requires (SoftwareSigningKey
        // deliberately does not implement Debug to prevent secret leakage).
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected Err for unset env var"),
        };
        assert_eq!(err.category(), ErrorCategory::Validation);
        assert_eq!(err.code(), "validation.secret_env_not_set");
    }
}
