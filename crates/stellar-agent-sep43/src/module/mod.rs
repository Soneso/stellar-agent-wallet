//! The five SEP-43 methods, as a trait and as its implementation for one profile.

pub mod get_address;
pub mod get_network;
pub mod sign_auth_entry;
pub mod sign_message;
pub mod sign_transaction;

use std::sync::Arc;

use async_trait::async_trait;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::signing::Signer;

use crate::address::validate_strkey;
use crate::error::Sep43Error;
use crate::signing::wallet_error_to_sep43;

/// Refuses a profile with mainnet-equivalent protections.
///
/// Call it before the signer is asked for its key.
fn refuse_protected(profile: &Profile) -> Result<(), Sep43Error> {
    if profile.protection_requirements().is_protected() {
        return Err(Sep43Error::ProtectedSigningForbidden);
    }
    Ok(())
}

/// Fetches the signing key and refuses an `address` that does not name it.
///
/// The comparison keeps the wallet from signing with another key than the caller
/// asked for. A malformed address is refused before the signer is called. A C or M
/// address never matches, because the key has a G-strkey.
pub(super) async fn resolve_and_check_signer(
    signer: &(dyn Signer + Send + Sync),
    address: Option<&str>,
) -> Result<(stellar_strkey::ed25519::PublicKey, String), Sep43Error> {
    if let Some(addr) = address {
        validate_strkey(addr)?;
    }
    let signer_pubkey = signer.public_key().await.map_err(wallet_error_to_sep43)?;
    let signer_address = signer_pubkey.to_string().to_string();
    if let Some(addr) = address
        && addr != signer_address
    {
        return Err(Sep43Error::signing_key_mismatch(&signer_address));
    }
    Ok((signer_pubkey, signer_address))
}

/// The five methods of the SEP-43 `ModuleInterface`, with its JSON results.
///
/// The signing methods take two optional arguments. When given, `network_passphrase`
/// must be that of the profile, and `address` the G-strkey of the signing key.
#[async_trait]
pub trait ModuleAdapter: Send + Sync {
    /// `getAddress`: returns `{ "address": "..." }`.
    ///
    /// # Errors
    ///
    /// The errors of [`crate::resolve_active_address`].
    async fn get_address(&self) -> Result<serde_json::Value, Sep43Error>;

    /// `signTransaction`: signs a base64 `TransactionEnvelope`.
    ///
    /// Returns `{ "signedTxXdr": "<base64 envelope>", "signerAddress": "G..." }`.
    ///
    /// # Errors
    ///
    /// - [`Sep43Error::MainnetSigningForbidden`] and
    ///   [`Sep43Error::ProtectedSigningForbidden`]: the profile is for mainnet or
    ///   has mainnet-equivalent protections.
    /// - [`Sep43Error::InvalidAddress`]: `address` is malformed or does not name the
    ///   signing key.
    /// - The errors of [`crate::signing::sign_classic_transaction`].
    async fn sign_transaction(
        &self,
        transaction_xdr: &str,
        network_passphrase: Option<&str>,
        address: Option<&str>,
    ) -> Result<serde_json::Value, Sep43Error>;

    /// `signAuthEntry`: signs the base64 `HashIdPreimage` of an authorization entry.
    ///
    /// Returns `{ "signedAuthEntry": "<base64 signature>", "signerAddress": "G..." }`.
    /// The caller puts the signature into the entry.
    ///
    /// # Errors
    ///
    /// The errors of [`sign_auth_entry::dispatch`].
    async fn sign_auth_entry(
        &self,
        preimage_xdr: &str,
        network_passphrase: Option<&str>,
        address: Option<&str>,
    ) -> Result<serde_json::Value, Sep43Error>;

    /// `signMessage`: signs a UTF-8 message by SEP-53.
    ///
    /// Returns `{ "signedMessage": "<base64 signature>", "signerAddress": "G..." }`.
    ///
    /// # Errors
    ///
    /// The errors of [`sign_message::dispatch`].
    async fn sign_message(
        &self,
        message: &str,
        network_passphrase: Option<&str>,
        address: Option<&str>,
    ) -> Result<serde_json::Value, Sep43Error>;

    /// `getNetwork`: returns `{ "network": "...", "networkPassphrase": "..." }`.
    ///
    /// # Errors
    ///
    /// [`Sep43Error`] when an implementation cannot read its network.
    /// [`StellarAgentModule`] does not fail here.
    async fn get_network(&self) -> Result<serde_json::Value, Sep43Error>;
}

/// The SEP-43 methods for one profile and its signing key.
pub struct StellarAgentModule {
    profile: Arc<Profile>,
    signer: Arc<dyn Signer + Send + Sync>,
}

impl StellarAgentModule {
    /// Binds a profile to the key that signs for it.
    ///
    /// The caller makes sure that `signer` holds the key of
    /// `profile.mcp_signer_default`. `getAddress` reports the profile's address, and
    /// the signing methods report the key of `signer`; nothing here compares them.
    pub fn new(profile: Arc<Profile>, signer: Arc<dyn Signer + Send + Sync>) -> Self {
        Self { profile, signer }
    }
}

#[async_trait]
impl ModuleAdapter for StellarAgentModule {
    async fn get_address(&self) -> Result<serde_json::Value, Sep43Error> {
        get_address::dispatch(&self.profile)
    }

    async fn sign_transaction(
        &self,
        transaction_xdr: &str,
        network_passphrase: Option<&str>,
        address: Option<&str>,
    ) -> Result<serde_json::Value, Sep43Error> {
        sign_transaction::dispatch(
            &self.profile,
            self.signer.as_ref(),
            transaction_xdr,
            network_passphrase,
            address,
        )
        .await
    }

    async fn sign_auth_entry(
        &self,
        preimage_xdr: &str,
        network_passphrase: Option<&str>,
        address: Option<&str>,
    ) -> Result<serde_json::Value, Sep43Error> {
        sign_auth_entry::dispatch(
            &self.profile,
            self.signer.as_ref(),
            preimage_xdr,
            network_passphrase,
            address,
        )
        .await
    }

    async fn sign_message(
        &self,
        message: &str,
        network_passphrase: Option<&str>,
        address: Option<&str>,
    ) -> Result<serde_json::Value, Sep43Error> {
        sign_message::dispatch(
            &self.profile,
            self.signer.as_ref(),
            message,
            network_passphrase,
            address,
        )
        .await
    }

    async fn get_network(&self) -> Result<serde_json::Value, Sep43Error> {
        Ok(get_network::dispatch(&self.profile))
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use std::sync::Arc;

    use stellar_agent_core::error::AuthError;
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_network::signing::SoftwareSigningKey;
    use stellar_agent_network::signing::test_doubles::CountingSigner;

    use super::*;

    /// A mainnet and a protected testnet profile, each with the error
    /// variant a signing dispatch refuses it with and its wire code.
    pub(super) fn refused_profiles() -> [(Profile, Sep43Error, &'static str); 2] {
        [
            (
                Profile::builder_mainnet(
                    "https://rpc.example",
                    "svc",
                    "acct",
                    "nonce-svc",
                    "nonce-acct",
                )
                .build(),
                Sep43Error::MainnetSigningForbidden {
                    detail: String::new(),
                },
                "sep43.mainnet_signing_forbidden",
            ),
            (
                Profile::builder_testnet("svc", "acct", "nonce-svc", "nonce-acct")
                    .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
                    .build(),
                Sep43Error::ProtectedSigningForbidden,
                "sep43.protected_signing_forbidden",
            ),
        ]
    }

    fn test_module() -> StellarAgentModule {
        // Account is empty so that get_address returns MissingAddress.
        let profile =
            Arc::new(Profile::builder_testnet("svc", "", "nonce-svc", "nonce-acct").build());
        let key = Arc::new(SoftwareSigningKey::new_from_bytes([1u8; 32]));
        StellarAgentModule::new(profile, key)
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn get_network_returns_testnet() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let module = test_module();
        let result = module.get_network().await.unwrap();
        let passphrase = result["networkPassphrase"].as_str().unwrap();
        assert!(
            passphrase.contains("Test SDF"),
            "expected testnet passphrase, got: {passphrase}"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn get_address_with_empty_account_returns_missing_address_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // test_module() builds a profile with an empty account, so
        // resolve_active_address returns MissingAddress before strkey parsing.
        let module = test_module();
        let err = module.get_address().await.unwrap_err();
        assert!(
            matches!(err, Sep43Error::MissingAddress),
            "empty account must return MissingAddress, got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -3);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn sign_transaction_invalid_xdr_returns_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let module = test_module();
        let result = module.sign_transaction("not-valid-xdr", None, None).await;
        assert!(
            matches!(result, Err(Sep43Error::InvalidXdr { .. })),
            "got: {result:?}"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn sign_auth_entry_invalid_xdr_returns_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let module = test_module();
        let result = module.sign_auth_entry("not-valid-xdr", None, None).await;
        assert!(
            matches!(result, Err(Sep43Error::InvalidXdr { .. })),
            "got: {result:?}"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn sign_message_empty_returns_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let module = test_module();
        let result = module.sign_message("", None, None).await;
        assert!(
            matches!(result, Err(Sep43Error::InvalidMessage { .. })),
            "got: {result:?}"
        );
    }

    /// A signer that cannot return its key is refused as `SignerUnavailable`
    /// by the address and key check every signing method runs.
    #[tokio::test]
    async fn resolve_and_check_signer_refuses_an_unreadable_key_as_signer_unavailable() {
        let err = resolve_and_check_signer(&CountingSigner::locked([7; 32]), None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                Sep43Error::SignerUnavailable { detail }
                    if detail.contains(&AuthError::KeyringLocked.to_string())
            ),
            "got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -1);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn sign_message_nonempty_returns_signed_message() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use base64::Engine as _;

        let module = test_module();
        let result = module
            .sign_message("hello sep43", None, None)
            .await
            .unwrap();
        let b64_sig = result["signedMessage"].as_str().unwrap();
        // Base64-decode the signature; must be exactly 64 bytes.
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64_sig)
            .expect("signedMessage must be valid base64");
        assert_eq!(sig_bytes.len(), 64, "signedMessage must decode to 64 bytes");
        let signer_addr = result["signerAddress"].as_str().unwrap();
        assert!(signer_addr.starts_with('G'), "signer addr: {signer_addr}");
    }
}
