//! SEP-43 `ModuleInterface` trait and `StellarAgentModule` dispatch impl.
//!
//! Declares the five async SEP-43 method signatures as a Rust trait
//! [`ModuleAdapter`] and provides [`StellarAgentModule`] as the concrete
//! implementation that dispatches each call to the corresponding per-method
//! submodule.
//!
//! Reference: Stellar-Wallets-Kit `types/mod.ts`, the canonical
//! `ModuleInterface` TypeScript definition.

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

/// Refuses a profile whose protections are mainnet-equivalent, before the
/// signer is asked for its key.
///
/// # Errors
///
/// [`Sep43Error::ProtectedSigningForbidden`] for a protected profile.
fn refuse_protected(profile: &Profile) -> Result<(), Sep43Error> {
    if profile.protection_requirements().is_protected() {
        return Err(Sep43Error::ProtectedSigningForbidden);
    }
    Ok(())
}

/// Validates the optional caller `address`, then fetches the signing key and
/// returns it with its G-strkey.
///
/// A supplied address must be a valid strkey and must name the key that will
/// actually sign. This refuses C/M addresses on the G-only signing paths (they
/// cannot equal a G-strkey).
///
/// # Errors
///
/// - [`Sep43Error::InvalidAddress`]: `address` is not a valid strkey (checked
///   before any signer call) or does not match the signing key.
/// - [`Sep43Error::SignerUnavailable`]: the signer cannot return its key.
pub(super) async fn resolve_and_check_signer(
    signer: &(dyn Signer + Send + Sync),
    address: Option<&str>,
) -> Result<(stellar_strkey::ed25519::PublicKey, String), Sep43Error> {
    if let Some(addr) = address {
        validate_strkey(addr)?;
    }
    let signer_pubkey = signer
        .public_key()
        .await
        .map_err(|e| Sep43Error::SignerUnavailable {
            detail: format!("public_key fetch failed: {e}"),
        })?;
    let signer_address = signer_pubkey.to_string().to_string();
    if let Some(addr) = address
        && addr != signer_address
    {
        return Err(Sep43Error::signing_key_mismatch(&signer_address));
    }
    Ok((signer_pubkey, signer_address))
}

/// The 5-method SEP-43 `ModuleInterface` as a Rust async trait.
///
/// Mirrors the canonical shape from Stellar-Wallets-Kit `types/mod.ts`.
/// Each method corresponds to one SEP-43 v1.2.1 method.
///
/// The trait is `Send + Sync` so it can be used as a trait object in the
/// MCP server's async dispatch path.
#[async_trait]
pub trait ModuleAdapter: Send + Sync {
    /// Returns the active wallet address.
    ///
    /// Per SEP-43 v1.2.1 `getAddress`. Returns `{ "address": String }`.
    ///
    /// # Errors
    ///
    /// Returns [`Sep43Error`] if the active address cannot be resolved.
    async fn get_address(&self) -> Result<serde_json::Value, Sep43Error>;

    /// Signs a base64-encoded `TransactionEnvelope` XDR.
    ///
    /// Per SEP-43 v1.2.1 `signTransaction`. Returns
    /// `{ "signedTxXdr": String, "signerAddress"?: String }`.
    ///
    /// # Arguments
    ///
    /// - `transaction_xdr`: base64-encoded `TransactionEnvelope`.
    /// - `network_passphrase`: optional; must match profile if provided.
    /// - `address`: optional; validated against the active address if provided.
    ///
    /// # Errors
    ///
    /// Returns [`Sep43Error`] on XDR decode failure, passphrase mismatch, or
    /// signer error.
    async fn sign_transaction(
        &self,
        transaction_xdr: &str,
        network_passphrase: Option<&str>,
        address: Option<&str>,
    ) -> Result<serde_json::Value, Sep43Error>;

    /// Signs the base64-encoded `HashIdPreimage` of an authorization entry.
    ///
    /// Per SEP-43 v1.2.1 `signAuthEntry`. Returns
    /// `{ "signedAuthEntry": String, "signerAddress"?: String }`, where
    /// `signedAuthEntry` is the base64-encoded 64-byte ed25519 signature over
    /// `SHA256(preimage_bytes)` of the received bytes.  The caller assembles the
    /// signature into the final `SorobanAuthorizationEntry`.
    ///
    /// # Arguments
    ///
    /// - `preimage_xdr`: base64-encoded `HashIdPreimage` of the entry (not a
    ///   full `SorobanAuthorizationEntry`): envelope type 9
    ///   (`SorobanAuthorization`) or type 10 (`SorobanAuthorizationWithAddress`,
    ///   CAP-71); every other preimage case is refused. The preimage does not
    ///   carry the credential arm: a type 10 preimage is signed only when it
    ///   is bound to the signing key's `ScAddress::Account`, whichever
    ///   credential type the entry uses, and a preimage bound to any other
    ///   address is refused with `InvalidAddress`.
    /// - `network_passphrase`: optional; must match profile if provided.
    /// - `address`: optional; validated against the active address if provided.
    ///
    /// # Errors
    ///
    /// Returns [`Sep43Error`] on XDR decode failure, a preimage case other than
    /// envelope type 9 or 10, a type 10 preimage bound to another address,
    /// passphrase mismatch, or signer error.
    async fn sign_auth_entry(
        &self,
        preimage_xdr: &str,
        network_passphrase: Option<&str>,
        address: Option<&str>,
    ) -> Result<serde_json::Value, Sep43Error>;

    /// Signs an arbitrary message string.
    ///
    /// Per SEP-43 v1.2.1 `signMessage`. Returns
    /// `{ "signedMessage": String (base64), "signerAddress"?: String }`.
    ///
    /// # Arguments
    ///
    /// - `message`: the UTF-8 string to sign. Signed using the SEP-53 scheme:
    ///   `SHA256("Stellar Signed Message:\n" || message)`.
    /// - `network_passphrase`: optional per SEP-43 v1.2.1; if provided, must
    ///   match the active profile's passphrase (validation gate only; the
    ///   passphrase is not mixed into the signed bytes, and message signing is
    ///   network-independent).
    /// - `address`: optional; validated against the active address if provided.
    ///
    /// # Errors
    ///
    /// Returns [`Sep43Error`] if the message is empty, the passphrase mismatches,
    /// or the signer fails.
    async fn sign_message(
        &self,
        message: &str,
        network_passphrase: Option<&str>,
        address: Option<&str>,
    ) -> Result<serde_json::Value, Sep43Error>;

    /// Returns the active network name and passphrase.
    ///
    /// Per SEP-43 v1.2.1 `getNetwork`. Returns
    /// `{ "network": String, "networkPassphrase": String }`.
    ///
    /// # Errors
    ///
    /// Returns [`Sep43Error`] if the profile's network configuration is
    /// invalid (should never occur in practice given profile validation at
    /// load time).
    async fn get_network(&self) -> Result<serde_json::Value, Sep43Error>;
}

/// Concrete SEP-43 `ModuleInterface` implementation for the Stellar agent wallet.
///
/// Holds an `Arc<Profile>` (the active wallet profile, which carries the
/// `network_passphrase`, `chain_id`, and `mcp_signer_default` fields) and
/// a boxed `Signer` for the active signing key.
///
/// # Construction
///
/// Use [`StellarAgentModule::new`].
///
/// # Dispatch
///
/// Each of the five [`ModuleAdapter`] methods delegates to the corresponding
/// submodule (`module::get_address`, `module::sign_transaction`, etc.).
pub struct StellarAgentModule {
    profile: Arc<Profile>,
    signer: Arc<dyn Signer + Send + Sync>,
}

impl StellarAgentModule {
    /// Constructs a `StellarAgentModule` from an active profile and signer.
    ///
    /// # Arguments
    ///
    /// - `profile`: the active wallet profile.
    /// - `signer`: the signing key; must implement [`Signer`] and be `Send + Sync`.
    ///
    /// # Panics
    ///
    /// Never panics.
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

    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_network::signing::SoftwareSigningKey;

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

    /// A signer whose every call fails, standing in for a key that cannot be
    /// read.
    struct KeylessSigner;

    fn key_unavailable() -> stellar_agent_core::error::WalletError {
        stellar_agent_core::error::WalletError::WalletState(
            stellar_agent_core::error::WalletStateError::HardwareNotFound,
        )
    }

    #[async_trait]
    impl Signer for KeylessSigner {
        async fn sign_tx_payload(
            &self,
            _: &stellar_agent_network::signing::TxSigningPayload,
        ) -> Result<[u8; 64], stellar_agent_core::error::WalletError> {
            Err(key_unavailable())
        }

        async fn sign_auth_digest(
            &self,
            _: &stellar_agent_network::signing::SmartAccountAuthDigest,
        ) -> Result<[u8; 64], stellar_agent_core::error::WalletError> {
            Err(key_unavailable())
        }

        async fn sign_soroban_address_auth_payload(
            &self,
            _: &stellar_agent_network::signing::SorobanAuthPayload,
        ) -> Result<[u8; 64], stellar_agent_core::error::WalletError> {
            Err(key_unavailable())
        }

        async fn sign_message(
            &self,
            _: &stellar_agent_network::signing::MessagePayload,
        ) -> Result<[u8; 64], stellar_agent_core::error::WalletError> {
            Err(key_unavailable())
        }

        async fn sign_webauthn_assertion(
            &self,
            _: &stellar_agent_network::signing::SmartAccountAuthDigest,
            _: &[u8],
        ) -> Result<
            stellar_agent_network::signing::WebAuthnAssertion,
            stellar_agent_core::error::WalletError,
        > {
            Err(key_unavailable())
        }

        async fn public_key(
            &self,
        ) -> Result<stellar_strkey::ed25519::PublicKey, stellar_agent_core::error::WalletError>
        {
            Err(key_unavailable())
        }
    }

    /// A signer that cannot return its key is refused as `SignerUnavailable`
    /// by the address and key check every signing method runs.
    #[tokio::test]
    async fn resolve_and_check_signer_refuses_an_unreadable_key_as_signer_unavailable() {
        let err = resolve_and_check_signer(&KeylessSigner, None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                Sep43Error::SignerUnavailable { detail }
                    if detail.starts_with("public_key fetch failed: ")
            ),
            "got: {err:?}"
        );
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
