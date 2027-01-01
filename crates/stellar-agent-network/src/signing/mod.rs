//! Signing with a software key, a Ledger, or a keyring entry.
//!
//! [`Signer`] is the common trait of [`SoftwareSigningKey`], [`HardwareSigningKey`],
//! and [`crate::keyring::KeyringSignHandle`]. Smart-account passkey signing lives
//! in `stellar_agent_smart_account::webauthn::passkey_signer::PasskeySignHandle`.
//!
//! A signer takes a typed payload of the [`payload`] module, never raw bytes. That
//! module describes the payload kinds and how mainnet is refused.

pub mod envelope_signing;
pub mod hardware;
pub mod ledger_witness;
pub use ledger_witness::{LedgerWitnessCapability, ProfileLedgerWitnessError};
pub mod payload;
pub mod software;
pub mod source;
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_doubles;
#[cfg(any(test, all(feature = "test-helpers", feature = "test-hooks")))]
pub mod test_support;
pub(crate) mod verify_binding;
pub mod wallet;

pub use hardware::HardwareSigningKey;
pub use payload::{
    AuthorizedPayloadError, AuthorizedSorobanAuthPayload, MainnetSorobanAuthPayload,
    MessagePayload, SmartAccountAuthDigest, SorobanAuthPayload, TxSigningPayload,
};
pub use software::SoftwareSigningKey;

/// Shorter name of [`SoftwareSigningKey`].
pub use software::SoftwareSigningKey as SigningKey;

use async_trait::async_trait;
use stellar_agent_core::error::WalletError;

/// Signs typed payloads with one key.
///
/// Each method takes the payload type of its domain, so a payload cannot reach the
/// method of another domain. The methods have no defaults: each implementation
/// states what it does for each domain.
///
/// The keyring, software, and hardware signers check the key and the validity
/// interval of an authorized payload. These checks are private to this crate, so
/// another implementation has to pass the payload on to one of these signers.
#[async_trait]
pub trait Signer: Send + Sync {
    /// Signs a transaction payload.
    ///
    /// A hardware signer signs the 32 bytes it receives; only the payload type ties
    /// them to a transaction.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Network`] with `network.protected_authorization_refused` when
    ///   an authorized payload names another key or is outside its validity interval.
    /// - [`WalletError::Auth`] when the user refuses on the device, the key store fails, or
    ///   the keyring holds no usable seed or the seed of another account.
    /// - [`WalletError::WalletState`] when the device cannot be used.
    /// - [`WalletError::Protocol`] or [`WalletError::Internal`] when the device
    ///   library fails, the device answers with malformed data, or a task does not finish.
    /// - The clock's error for an authorized payload.
    async fn sign_tx_payload(&self, payload: &TxSigningPayload) -> Result<[u8; 64], WalletError>;

    /// Signs a smart-account auth digest, returning the 64-byte ed25519
    /// signature.
    ///
    /// # Payload contract
    ///
    /// `digest` is `SHA-256(signature_payload ‖ context_rule_ids_xdr)`, built
    /// by [`SmartAccountAuthDigest::new`] for a network other than mainnet.
    ///
    /// The call sites are the smart-account entry assemblers in
    /// `stellar_agent_smart_account::managers::auth_entry`:
    /// `complete_authorization_entry`,
    /// `complete_authorization_entry_multi_signer`, and the external-Ed25519
    /// collector `collect_external_ed25519_entries`.
    ///
    /// # Errors
    ///
    /// The device and keyring errors of [`Signer::sign_tx_payload`]. A digest carries no
    /// authorization, so no validity interval is checked. A signer without an ed25519 key
    /// returns `AuthError::SignerKindMismatch`.
    async fn sign_auth_digest(
        &self,
        digest: &SmartAccountAuthDigest,
    ) -> Result<[u8; 64], WalletError>;

    /// Signs a Soroban address-credentials authorization-entry payload,
    /// returning the 64-byte ed25519 signature.
    ///
    /// # Payload contract
    ///
    /// `payload` is the SHA-256 of the XDR of a Soroban authorization
    /// preimage for an entry whose credential `address` is a Stellar account
    /// (G-key):
    ///
    /// - `HashIdPreimage::SorobanAuthorization { network_id, nonce,
    ///   signature_expiration_ledger, invocation }` (envelope type 9) for
    ///   `SorobanCredentials::Address`;
    /// - `HashIdPreimage::SorobanAuthorizationWithAddress { network_id, nonce,
    ///   signature_expiration_ledger, address, invocation }` (envelope type
    ///   10, CAP-71) for `SorobanCredentials::AddressV2`.
    ///
    /// It is built by [`SorobanAuthPayload::from_preimage`] for a network
    /// other than mainnet, or inside an [`AuthorizedSorobanAuthPayload`] under
    /// a checked Soroban intent authorization. Both checked chains construct
    /// and sign the opaque wrapper through
    /// [`AuthorizedSorobanAuthPayload::sign`]. An authorized payload is
    /// borrowed only during that consuming call and binds the authorization's
    /// agent signer key on either chain. The keyring, software, and hardware
    /// implementations refuse a binding to another key with
    /// `network.protected_authorization_refused`.
    ///
    /// The signing call sites:
    ///
    /// - `stellar_agent_sep43::signing::sign_soroban_auth_entry`: the SEP-43
    ///   `signAuthEntry` G-key path. The x402 and MPP payment paths reach
    ///   this method through it.
    /// - [`AuthorizedSorobanAuthPayload::sign`]: the checked-chain path,
    ///   reached from
    ///   `stellar_agent_sep43::signing::sign_soroban_auth_entry_authorized`.
    /// - `build_and_sign_delegated_g_key_entry` in
    ///   `stellar_agent_smart_account::managers::auth_entry`: the Delegated
    ///   G-key auth entry that OZ smart accounts require alongside the
    ///   smart-account entry whenever the validating context rule includes
    ///   `Signer::Delegated(addr)` where `addr` is a Stellar G-key.
    /// - The per-entry signing loop in
    ///   `stellar_agent_smart_account::timelock_submit`: the G-key address
    ///   entries of a timelock operation.
    ///
    /// # Errors
    ///
    /// Same variants as [`Signer::sign_tx_payload`], including
    /// `network.protected_authorization_refused` for an authorized binding to
    /// another signer key or outside its validity interval.
    async fn sign_soroban_address_auth_payload(
        &self,
        payload: &SorobanAuthPayload,
    ) -> Result<[u8; 64], WalletError>;

    /// Signs a SEP-53 message digest.
    ///
    /// The digest carries no network, so no signer can refuse mainnet here. A caller has to
    /// refuse a mainnet profile before it accesses a key or builds the payload.
    /// `stellar_agent_sep53::sign_message` and
    /// `stellar_agent_sep43::signing::sign_message_bytes` refuse the mainnet passphrase.
    ///
    /// # Errors
    ///
    /// The device and keyring errors of [`Signer::sign_tx_payload`]. A signer that
    /// signs no messages returns `AuthError::SignerKindMismatch`.
    async fn sign_message(&self, payload: &MessagePayload) -> Result<[u8; 64], WalletError>;

    /// Signs a WebAuthn assertion over the auth digest.
    ///
    /// Implements the `External` arm of the OZ smart-account `Signer` enum
    /// (`Signer::External(verifier, key_data)`). The call:
    ///
    /// 1. Requires `credential_id` to name both the credential record and the assertion that
    ///    the handle holds. The credential manager looks up both before it makes the handle.
    /// 2. Takes the assertion that the browser-handoff approval bridge recorded after the
    ///    operator ran the WebAuthn ceremony in their browser.
    /// 3. Consumes the compact low-S signature normalized by the bridge via
    ///    [`stellar_agent_core::approval::webauthn::normalize_der_to_compact_low_s`].
    /// 4. Off-chain pre-verifies via
    ///    [`stellar_agent_core::approval::webauthn::pre_verify_assertion`]
    ///    (compact 64-byte low-S r||s required by the ES256 verifier).
    /// 5. Returns the [`WebAuthnAssertion`] payload the auth-entry builder
    ///    consumes.
    ///
    /// The wallet calls it from `stellar_agent_smart_account::managers::credentials`. No check
    /// keeps other callers out.
    ///
    /// # Signing flow
    ///
    /// The canonical signing flow calls
    /// `webauthnProvider.authenticate(authDigest, allowCredentials)` followed
    /// by a signature-normalization step.
    /// This implementation mirrors that flow via a browser-handoff approval
    /// spine instead of a platform-native authenticator, because RP-ID domain
    /// binding is incompatible with `cargo install`-distributed CLI binaries
    /// (no Apple Associated Domains entitlement, no AASA hosting).
    ///
    /// # Errors
    ///
    /// - `AuthError::SignerKindMismatch` when the signer is no passkey signer, or
    ///   `credential_id` does not match the record or the assertion.
    /// - [`WalletError::SmartAccount`] when the assertion fails the off-chain verification.
    async fn sign_webauthn_assertion(
        &self,
        auth_digest: &SmartAccountAuthDigest,
        credential_id: &[u8],
    ) -> Result<WebAuthnAssertion, WalletError>;

    /// Returns the public key of this signer.
    ///
    /// A keyring handle that loads its seed later reports the expected key without
    /// having checked the seed. A Ledger is asked for its key without a prompt.
    ///
    /// # Errors
    ///
    /// The device errors of [`Signer::sign_tx_payload`]. A signer without an ed25519 key
    /// returns `AuthError::SignerKindMismatch`.
    async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError>;
}

/// Wallet-side mirror of the OZ on-chain `WebAuthnSigData`.
///
/// Returned by [`Signer::sign_webauthn_assertion`] and consumed by the
/// External-arm encoder in `stellar_agent_smart_account::webauthn::sig_data`
/// (`encode_webauthn_sig_data_scval`).
///
/// # Placement rationale
///
/// The struct lives in `stellar-agent-network` next to the `Signer` trait so
/// the trait method's return type is in-crate; the smart-account-side encoders
/// re-export via `pub use` for ergonomic callers within
/// `stellar-agent-smart-account`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAuthnAssertion {
    /// 64-byte compact secp256r1 signature (raw r||s, low-S enforced
    /// wallet-side).
    ///
    /// The Soroban host refuses a high-S secp256r1 signature at decode,
    /// before verification. The wallet's low-S normalization is required
    /// for an accepted signature.
    pub signature_compact: [u8; 64],
    /// Raw authenticator data bytes per W3C WebAuthn-2 §6.1.
    ///
    /// Minimum 37 bytes. Byte 32 carries the flags field (UP | UV | BE | BS bits).
    pub authenticator_data: Vec<u8>,
    /// Raw `clientDataJSON` bytes per W3C WebAuthn-2 §5.8.1.1.
    ///
    /// Must contain `"type":"webauthn.get"` and a `challenge` field whose
    /// value is `base64url(auth_digest[0..32])`, validated on-chain by the OZ
    /// WebAuthn verifier.
    pub client_data_json: Vec<u8>,
}
