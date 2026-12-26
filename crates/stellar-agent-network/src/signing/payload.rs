//! Typed signing payloads: the 32-byte values a [`Signer`] signs.
//!
//! The type of a payload names its domain, and its constructor has checked the
//! network that the payload commits to.
//!
//! | Type | Bytes | Signed by | Constructors |
//! |---|---|---|---|
//! | [`TxSigningPayload`] | the SEP-23 transaction hash, `SHA-256(network_id ‖ TransactionSignaturePayloadTaggedTransaction)` | [`Signer::sign_tx_payload`] | [`TxSigningPayload::for_envelope`], [`TxSigningPayload::for_tagged`] |
//! | [`SorobanAuthPayload`] | `SHA-256` of a Soroban authorization `HashIdPreimage` (envelope type 9 or 10) | [`Signer::sign_soroban_address_auth_payload`] | [`SorobanAuthPayload::from_preimage`], and [`SorobanAuthPayload::authorized`] for checked chains |
//! | [`SmartAccountAuthDigest`] | `SHA-256(signature_payload ‖ context_rule_ids_xdr)` | [`Signer::sign_auth_digest`], [`Signer::sign_webauthn_assertion`] | [`SmartAccountAuthDigest::new`] |
//! | [`MessagePayload`] | the SEP-53 digest, `SHA-256("Stellar Signed Message:\n" ‖ message)` | [`Signer::sign_message`] | [`MessagePayload::sep53`] |
//!
//! No type has a constructor from raw bytes, a conversion from them, or serde
//! support, so a value exists only as its constructor computed it.
//!
//! # Mainnet
//!
//! The constructors that take a network and no authorization refuse mainnet with
//! `network.mainnet_write_forbidden`. A mainnet transaction or Soroban payload
//! therefore exists only under a mainnet [`Authorization`]. A build without the
//! `mainnet-write` feature cannot create that value. This holds for every
//! [`Signer`], also one outside this crate.
//!
//! A smart-account digest has no checked-chain constructor: the smart-account
//! manager refuses mainnet before it signs. A SEP-53 message digest carries no
//! network; the wallet's message-signing paths refuse a mainnet profile before
//! they build one.
//!
//! # Domains
//!
//! A message digest cannot be signed as a transaction hash, or the reverse, because
//! the types differ. The hashed bytes differ as well: a transaction preimage opens
//! with a 32-byte network id, a Soroban preimage with an envelope type, and a
//! message with a 24-byte ASCII prefix.
//!
//! # Compile-time contract
//!
//! The public keyring handle signs only a typed payload:
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::keyring::KeyringSignHandle;
//! async fn sign(handle: &KeyringSignHandle) {
//!     let _ = handle.sign_tx_payload(&[0u8; 32]).await;
//! }
//! ```
//!
//! The other ed25519 methods take no raw bytes either:
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::signing::{Signer, SoftwareSigningKey};
//! async fn sign(key: &SoftwareSigningKey) {
//!     let _ = Signer::sign_auth_digest(key, &[0u8; 32]).await;
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::signing::{Signer, SoftwareSigningKey};
//! async fn sign(key: &SoftwareSigningKey) {
//!     let _ = Signer::sign_soroban_address_auth_payload(key, &[0u8; 32]).await;
//! }
//! ```
//!
//! No payload is built from raw bytes outside this crate:
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::signing::payload::TxSigningPayload;
//! let _ = TxSigningPayload { bytes: [0u8; 32], binding: None };
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::signing::payload::SorobanAuthPayload;
//! let _ = SorobanAuthPayload { bytes: [0u8; 32], binding: None };
//! ```
//!
//! ```compile_fail,E0423
//! use stellar_agent_network::signing::payload::SmartAccountAuthDigest;
//! let _ = SmartAccountAuthDigest([0u8; 32]);
//! ```
//!
//! ```compile_fail,E0423
//! use stellar_agent_network::signing::payload::MessagePayload;
//! let _ = MessagePayload([0u8; 32]);
//! ```
//!
//! Neither transaction nor Soroban payloads implement `Default`, serde,
//! raw-byte conversions, or dereference escapes:
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::TxSigningPayload;
//! fn need<T: Default>() {}
//! need::<TxSigningPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::TxSigningPayload;
//! fn need<T: serde::Serialize + serde::de::DeserializeOwned>() {}
//! need::<TxSigningPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::TxSigningPayload;
//! fn need<T: From<[u8; 32]>>() {}
//! need::<TxSigningPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::TxSigningPayload;
//! fn need<T: TryFrom<[u8; 32]>>() {}
//! need::<TxSigningPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::TxSigningPayload;
//! fn need<T: std::ops::Deref>() {}
//! need::<TxSigningPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::TxSigningPayload;
//! fn need<T: AsRef<[u8]>>() {}
//! need::<TxSigningPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::SorobanAuthPayload;
//! fn need<T: Default>() {}
//! need::<SorobanAuthPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::SorobanAuthPayload;
//! fn need<T: serde::Serialize + serde::de::DeserializeOwned>() {}
//! need::<SorobanAuthPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::SorobanAuthPayload;
//! fn need<T: From<[u8; 32]>>() {}
//! need::<SorobanAuthPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::SorobanAuthPayload;
//! fn need<T: TryFrom<[u8; 32]>>() {}
//! need::<SorobanAuthPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::SorobanAuthPayload;
//! fn need<T: std::ops::Deref>() {}
//! need::<SorobanAuthPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::SorobanAuthPayload;
//! fn need<T: AsRef<[u8]>>() {}
//! need::<SorobanAuthPayload>();
//! ```
//!
//! A message digest is not a transaction payload, and a transaction payload is
//! not a message:
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::signing::payload::MessagePayload;
//! use stellar_agent_network::signing::{Signer, SoftwareSigningKey};
//! async fn sign(signer: &SoftwareSigningKey) {
//!     let _ = signer.sign_tx_payload(&MessagePayload::sep53(b"m")).await;
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::signing::payload::TxSigningPayload;
//! use stellar_agent_network::signing::{Signer, SoftwareSigningKey};
//! async fn sign(signer: &SoftwareSigningKey, tx_payload: &TxSigningPayload) {
//!     let _ = signer.sign_message(tx_payload).await;
//! }
//! ```
//!
//! The authorized transaction constructor is private to `crate::signing` on
//! both mainnet and testnet:
//!
//! ```compile_fail,E0624
//! use stellar_agent_network::checked::authorization::MainnetTxSignAuthorization;
//! use stellar_agent_network::signing::payload::TxSigningPayload;
//! fn build(envelope: &stellar_xdr::TransactionEnvelope, authorization: &MainnetTxSignAuthorization) {
//!     let _ = TxSigningPayload::authorized(envelope, authorization);
//! }
//! ```
//!
//! ```compile_fail,E0624
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::authorization::{Authorization, Transaction};
//! use stellar_agent_network::signing::payload::TxSigningPayload;
//! fn build(
//!     envelope: &stellar_xdr::TransactionEnvelope,
//!     authorization: &Authorization<Testnet, Transaction>,
//! ) {
//!     let _ = TxSigningPayload::authorized(envelope, authorization);
//! }
//! ```
//!
//! An authorized Soroban payload is neither `Clone`, `Copy`, `Default`, nor
//! serde, is not built from its private fields, exposes no inner payload or
//! authorization escape, preserves its checked chain and use, and exposes
//! one-shot `sign`:
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::MainnetSorobanAuthPayload;
//! fn need<T: Clone>() {}
//! need::<MainnetSorobanAuthPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::signing::payload::MainnetSorobanAuthPayload;
//! fn need<T: Copy>() {}
//! need::<MainnetSorobanAuthPayload>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::signing::payload::AuthorizedSorobanAuthPayload;
//! fn need<T: Clone>() {}
//! need::<AuthorizedSorobanAuthPayload<Testnet>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::signing::payload::AuthorizedSorobanAuthPayload;
//! fn need<T: Copy>() {}
//! need::<AuthorizedSorobanAuthPayload<Testnet>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::signing::payload::AuthorizedSorobanAuthPayload;
//! fn need<T: Default>() {}
//! need::<AuthorizedSorobanAuthPayload<Testnet>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::signing::payload::AuthorizedSorobanAuthPayload;
//! fn need<T: serde::Serialize + serde::de::DeserializeOwned>() {}
//! need::<AuthorizedSorobanAuthPayload<Testnet>>();
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::checked::authorization::MainnetSorobanIntentAuthorization;
//! use stellar_agent_network::signing::payload::{MainnetSorobanAuthPayload, SorobanAuthPayload};
//! fn build(payload: SorobanAuthPayload, authorization: MainnetSorobanIntentAuthorization) {
//!     let _ = MainnetSorobanAuthPayload { payload, authorization };
//! }
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::authorization::{Authorization, SorobanIntent};
//! use stellar_agent_network::signing::payload::{AuthorizedSorobanAuthPayload, SorobanAuthPayload};
//! fn build(
//!     payload: SorobanAuthPayload,
//!     authorization: Authorization<Testnet, SorobanIntent>,
//! ) {
//!     let _ = AuthorizedSorobanAuthPayload { payload, authorization };
//! }
//! ```
//!
//! ```compile_fail,E0616
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::signing::payload::AuthorizedSorobanAuthPayload;
//! fn extract(payload: AuthorizedSorobanAuthPayload<Testnet>) {
//!     let _ = payload.payload;
//! }
//! ```
//!
//! ```compile_fail,E0616
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::signing::payload::AuthorizedSorobanAuthPayload;
//! fn extract(payload: AuthorizedSorobanAuthPayload<Testnet>) {
//!     let _ = payload.authorization;
//! }
//! ```
//!
//! ```compile_fail,E0599
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::signing::payload::AuthorizedSorobanAuthPayload;
//! fn bytes(payload: &AuthorizedSorobanAuthPayload<Testnet>) {
//!     let _ = payload.as_bytes();
//! }
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::signing::payload::AuthorizedSorobanAuthPayload;
//! fn need<T: std::ops::Deref>() {}
//! need::<AuthorizedSorobanAuthPayload<Testnet>>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::signing::payload::{AuthorizedSorobanAuthPayload, SorobanAuthPayload};
//! fn need<T: AsRef<SorobanAuthPayload>>() {}
//! need::<AuthorizedSorobanAuthPayload<Testnet>>();
//! ```
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::signing::payload::{
//!     AuthorizedSorobanAuthPayload, MainnetSorobanAuthPayload,
//! };
//! fn cross_chain(payload: AuthorizedSorobanAuthPayload<Testnet>) -> MainnetSorobanAuthPayload {
//!     payload
//! }
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::signing::payload::{
//!     AuthorizedSorobanAuthPayload, MainnetSorobanAuthPayload,
//! };
//! fn convert(payload: AuthorizedSorobanAuthPayload<Testnet>) -> MainnetSorobanAuthPayload {
//!     payload.into()
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::CheckedConsumer;
//! use stellar_agent_network::checked::authorization::{Authorization, SorobanIntent};
//! use stellar_agent_network::signing::payload::{
//!     AuthorizedPayloadError, MainnetSorobanAuthPayload, SorobanAuthPayload,
//! };
//! fn mix_result(
//!     preimage: &stellar_xdr::HashIdPreimage,
//!     authorization: Authorization<Testnet, SorobanIntent>,
//! ) -> Result<MainnetSorobanAuthPayload, AuthorizedPayloadError> {
//!     SorobanAuthPayload::authorized(preimage, CheckedConsumer::X402Create, &[0; 32], authorization)
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::CheckedConsumer;
//! use stellar_agent_network::checked::authorization::{Authorization, Transaction};
//! use stellar_agent_network::signing::payload::SorobanAuthPayload;
//! fn wrong_use(
//!     preimage: &stellar_xdr::HashIdPreimage,
//!     authorization: Authorization<Testnet, Transaction>,
//! ) {
//!     let _ = SorobanAuthPayload::authorized(
//!         preimage,
//!         CheckedConsumer::X402Create,
//!         &[0; 32],
//!         authorization,
//!     );
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::CheckedConsumer;
//! use stellar_agent_network::checked::authorization::{Authorization, SignedSorobanIntent};
//! use stellar_agent_network::signing::payload::SorobanAuthPayload;
//! fn signed_use(
//!     preimage: &stellar_xdr::HashIdPreimage,
//!     authorization: Authorization<Testnet, SignedSorobanIntent>,
//! ) {
//!     let _ = SorobanAuthPayload::authorized(
//!         preimage,
//!         CheckedConsumer::X402Create,
//!         &[0; 32],
//!         authorization,
//!     );
//! }
//! ```
//!
//! ```compile_fail,E0382
//! use stellar_agent_network::signing::Signer;
//! use stellar_agent_network::signing::payload::MainnetSorobanAuthPayload;
//! fn sign_twice(payload: MainnetSorobanAuthPayload, signer: &(dyn Signer + Send + Sync)) {
//!     let _ = payload.sign(signer);
//!     let _ = payload.sign(signer);
//! }
//! ```
//!
//! The public names resolve, so each snippet above fails on the barrier it
//! names and not on the path. A testnet transaction payload signs and
//! verifies, and the checked-chain signatures type-check for both chains:
//!
//! ```
//! use stellar_agent_network::keyring::KeyringSignHandle;
//! use stellar_agent_network::checked::CheckedConsumer;
//! use stellar_agent_network::checked::authorization::{
//!     Authorization, MainnetSorobanIntentAuthorization, MainnetTxSignAuthorization,
//!     SignedSorobanIntent, SorobanIntent, Transaction as TxUse,
//! };
//! use stellar_agent_network::signing::payload::{
//!     AuthorizedPayloadError, AuthorizedSorobanAuthPayload, MainnetSorobanAuthPayload,
//!     MessagePayload, SmartAccountAuthDigest, SorobanAuthPayload, TxSigningPayload,
//! };
//! use stellar_agent_network::signing::{Signer, SoftwareSigningKey};
//! use stellar_agent_network::{Mainnet, Testnet};
//! use stellar_xdr::{
//!     HashIdPreimage, Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction,
//!     TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256,
//! };
//!
//! fn _positive_controls(
//!     preimage: &HashIdPreimage,
//!     testnet_auth: Authorization<Testnet, SorobanIntent>,
//!     mainnet_auth: MainnetSorobanIntentAuthorization,
//!     signer: &(dyn Signer + Send + Sync),
//!     _handle: Option<&KeyringSignHandle>,
//!     _tx_m: Option<&MainnetTxSignAuthorization>,
//!     _tx_t: Option<&Authorization<Testnet, TxUse>>,
//!     _signed_t: Option<&Authorization<Testnet, SignedSorobanIntent>>,
//! ) {
//!     let testnet_payload: Result<AuthorizedSorobanAuthPayload<Testnet>, AuthorizedPayloadError> =
//!         SorobanAuthPayload::authorized(
//!             preimage,
//!             CheckedConsumer::X402Create,
//!             &[0; 32],
//!             testnet_auth,
//!         );
//!     if let Ok(payload) = testnet_payload {
//!         let _ = payload.sign(signer);
//!     }
//!     let mainnet_payload: Result<MainnetSorobanAuthPayload, AuthorizedPayloadError> =
//!         SorobanAuthPayload::authorized(
//!             preimage,
//!             CheckedConsumer::X402Create,
//!             &[0; 32],
//!             mainnet_auth,
//!         );
//!     if let Ok(payload) = mainnet_payload {
//!         let alias_same: AuthorizedSorobanAuthPayload<Mainnet> = payload;
//!         let _ = alias_same.sign(signer);
//!     }
//! }
//!
//! # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
//! let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
//!     tx: Transaction {
//!         source_account: MuxedAccount::Ed25519(Uint256([1; 32])),
//!         fee: 100,
//!         seq_num: SequenceNumber(1),
//!         cond: Preconditions::None,
//!         memo: Memo::None,
//!         operations: Default::default(),
//!         ext: TransactionExt::V0,
//!     },
//!     signatures: Default::default(),
//! });
//! let payload =
//!     TxSigningPayload::for_envelope(&envelope, "Test SDF Network ; September 2015").unwrap();
//! let key = SoftwareSigningKey::new_from_bytes([7; 32]);
//! let signature = key.sign_tx_payload(&payload).await.unwrap();
//! let public_key = key.public_key().await.unwrap();
//! ed25519_dalek::VerifyingKey::from_bytes(&public_key.0)
//!     .unwrap()
//!     .verify_strict(payload.as_bytes(), &ed25519_dalek::Signature::from_bytes(&signature))
//!     .unwrap();
//! # let _ = (
//! #     std::marker::PhantomData::<AuthorizedSorobanAuthPayload<Testnet>>,
//! #     std::marker::PhantomData::<MainnetSorobanAuthPayload>,
//! #     std::marker::PhantomData::<SorobanAuthPayload>,
//! #     std::marker::PhantomData::<SmartAccountAuthDigest>,
//! #     MessagePayload::sep53(b"m"),
//! # );
//! # });
//! ```

use sha2::{Digest as _, Sha256};
use stellar_agent_core::error::{NetworkError, ProtocolError, WalletError};
use stellar_agent_soroban_auth::{AuthPreimageError, auth_signature_payload, preimage_parts};
use stellar_xdr::{
    Hash, HashIdPreimage, Limits, TransactionEnvelope, TransactionSignaturePayload,
    TransactionSignaturePayloadTaggedTransaction, WriteXdr,
};

use crate::checked::authorization::{
    Authorization, SignedSorobanIntent, SorobanIntent, Transaction, check_validity,
};
use crate::checked::refusal::{AuthorizedPathError, require};
use crate::checked::soroban::{
    chain_network_id, check_preimage_against_authorization, check_signer_address,
};
use crate::checked::{
    CheckedAuthorizationError, CheckedConsumer, CheckedPrecondition as P, SignerRole,
};
use crate::signing::Signer;
use crate::signing::verify_binding::signature_verifies;
use crate::submit::MAINNET_PASSPHRASE;
use crate::{CheckedChain, Mainnet};

/// The prefix that SEP-53 puts before a message: exactly 24 ASCII bytes.
pub const SEP53_MESSAGE_PREFIX: &[u8] = b"Stellar Signed Message:\n";

/// The hash of a transaction for the network it was built for (SEP-23).
///
/// An authorized payload also holds the authorized signer key and the validity
/// interval. The keyring, software, and hardware signers refuse to sign it with
/// another key or outside that interval.
///
/// A signer callback cannot keep an owned copy of the borrowed payload, which it
/// could sign again later:
///
/// ```compile_fail,E0507
/// use stellar_agent_network::signing::{Signer, SoftwareSigningKey, TxSigningPayload};
/// # use stellar_agent_network::signing::{MessagePayload, SmartAccountAuthDigest, SorobanAuthPayload, WebAuthnAssertion};
/// # use stellar_agent_core::WalletError;
/// struct Callback(SoftwareSigningKey);
/// #[async_trait::async_trait]
/// impl Signer for Callback {
///     async fn sign_tx_payload(
///         &self, payload: &TxSigningPayload,
///     ) -> Result<[u8; 64], WalletError> {
///         let saved = *payload;
///         self.0.sign_tx_payload(&saved).await
///     }
/// #   async fn sign_soroban_address_auth_payload(&self, p: &SorobanAuthPayload) -> Result<[u8; 64], WalletError> { self.0.sign_soroban_address_auth_payload(p).await }
/// #   async fn sign_auth_digest(&self, p: &SmartAccountAuthDigest) -> Result<[u8; 64], WalletError> { self.0.sign_auth_digest(p).await }
/// #   async fn sign_message(&self, p: &MessagePayload) -> Result<[u8; 64], WalletError> { self.0.sign_message(p).await }
/// #   async fn sign_webauthn_assertion(&self, p: &SmartAccountAuthDigest, id: &[u8]) -> Result<WebAuthnAssertion, WalletError> { self.0.sign_webauthn_assertion(p, id).await }
/// #   async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> { self.0.public_key().await }
/// }
/// ```
///
/// Cloning the borrowed payload cannot produce an owned payload:
///
/// ```compile_fail,E0308
/// use stellar_agent_network::signing::TxSigningPayload;
/// fn retain(payload: &TxSigningPayload) -> TxSigningPayload {
///     payload.clone()
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct TxSigningPayload {
    bytes: [u8; 32],
    /// `None` for a payload that needs no authorization.
    binding: Option<AuthorizedTxBinding>,
}

/// The key that may sign an authorized payload, and when. Times are Unix milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AuthorizedTxBinding {
    signer: [u8; 32],
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl AuthorizedTxBinding {
    fn check_interval(self, path: &'static str) -> Result<(), WalletError> {
        check_validity(
            self.issued_at_ms,
            self.expires_at_ms,
            crate::clock::now_ms()?,
        )
        .map_err(|error| error.report(path))
    }
}

impl TxSigningPayload {
    /// Builds the payload of a `Tx` or `TxFeeBump` envelope.
    ///
    /// # Errors
    ///
    /// - [`NetworkError::MainnetWriteForbidden`] for the mainnet passphrase, before
    ///   the envelope is read.
    /// - [`ProtocolError::XdrCodecFailed`] for a legacy `TxV0` envelope, or when the
    ///   payload does not encode.
    pub fn for_envelope(
        envelope: &TransactionEnvelope,
        network_passphrase: &str,
    ) -> Result<Self, WalletError> {
        refuse_mainnet_passphrase(network_passphrase)?;
        Ok(Self {
            bytes: envelope_hash(envelope, network_passphrase)?,
            binding: None,
        })
    }

    /// Builds the payload of a tagged transaction, such as a fee bump that has no
    /// envelope yet.
    ///
    /// # Errors
    ///
    /// - [`NetworkError::MainnetWriteForbidden`] for the mainnet passphrase.
    /// - [`ProtocolError::XdrCodecFailed`] when the payload does not encode.
    pub fn for_tagged(
        tagged: &TransactionSignaturePayloadTaggedTransaction,
        network_passphrase: &str,
    ) -> Result<Self, WalletError> {
        refuse_mainnet_passphrase(network_passphrase)?;
        Ok(Self {
            bytes: tagged_hash(tagged, network_passphrase)?,
            binding: None,
        })
    }

    /// Builds the payload of the `Tx` envelope that `authorization` names.
    ///
    /// Only the envelope kind, the chain, and the transaction hash are checked here. The caller
    /// checks the consumer, expiry, source, and sequence, and claims the authorization.
    pub(in crate::signing) fn authorized<C: CheckedChain>(
        envelope: &TransactionEnvelope,
        authorization: &Authorization<C, Transaction>,
    ) -> Result<Self, AuthorizedPathError> {
        if matches!(envelope, TransactionEnvelope::TxFeeBump(_)) {
            return Err(AuthorizedPathError::Refused(P::BindingMismatch));
        }
        authorization.check_chain(C::CHAIN)?;
        let hash = envelope_hash(envelope, C::CHAIN.network_passphrase())?;
        authorization.check_tx_hash(&hash)?;
        Ok(Self {
            bytes: hash,
            binding: Some(AuthorizedTxBinding {
                signer: authorization.signer_public_key(),
                issued_at_ms: authorization.issued_at_ms(),
                expires_at_ms: authorization.expires_at_ms(),
            }),
        })
    }

    /// Returns the payload bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Refuses a signer whose key is not the authorized one, before it signs.
    pub(crate) async fn check_authorized_signer(
        &self,
        signer: &dyn Signer,
    ) -> Result<(), WalletError> {
        check_authorized_signer(
            self.binding.map(|binding| binding.signer),
            signer,
            "sign_tx_payload",
        )
        .await
    }

    /// Refuses an authorized payload outside its validity interval.
    ///
    /// A signer calls this before it reaches its key, and again after an access that
    /// can block, such as a device or keyring request. An unbound payload passes
    /// without reading the clock.
    ///
    /// # Errors
    ///
    /// `network.protected_authorization_refused` outside the interval, or the
    /// clock's error.
    pub(crate) fn check_authorization_interval(&self) -> Result<(), WalletError> {
        let Some(binding) = self.binding else {
            return Ok(());
        };
        binding.check_interval("sign_tx_payload")
    }

    /// A payload bound to `signer` and valid at every instant, for this
    /// crate's trusted-signer tests.
    #[cfg(test)]
    pub(crate) fn bound_for_test(bytes: [u8; 32], signer: [u8; 32]) -> Self {
        Self::bound_between_for_test(bytes, signer, 0, u64::MAX)
    }

    /// A payload bound to `signer` and valid from `issued_at_ms` until
    /// `expires_at_ms`, for this crate's signer-boundary tests.
    #[cfg(test)]
    pub(crate) fn bound_between_for_test(
        bytes: [u8; 32],
        signer: [u8; 32],
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Self {
        Self {
            bytes,
            binding: Some(AuthorizedTxBinding {
                signer,
                issued_at_ms,
                expires_at_ms,
            }),
        }
    }

    /// A payload over `bytes`, for this crate's tests of the signers.
    #[cfg(test)]
    pub(crate) fn from_bytes_for_test(bytes: [u8; 32]) -> Self {
        Self {
            bytes,
            binding: None,
        }
    }
}

/// The hash of a Soroban authorization preimage, envelope type 9 or 10.
///
/// An authorized payload also holds the authorized signer key and the validity
/// interval, as [`TxSigningPayload`] does. It is lent to a signer only during
/// [`AuthorizedSorobanAuthPayload::sign`].
///
/// A signer callback cannot keep an owned copy of the borrowed payload, which it
/// could sign again later:
///
/// ```compile_fail,E0507
/// use stellar_agent_network::signing::{Signer, SoftwareSigningKey, SorobanAuthPayload};
/// # use stellar_agent_network::signing::{MessagePayload, SmartAccountAuthDigest, TxSigningPayload, WebAuthnAssertion};
/// # use stellar_agent_core::WalletError;
/// struct Callback(SoftwareSigningKey);
/// #[async_trait::async_trait]
/// impl Signer for Callback {
///     async fn sign_soroban_address_auth_payload(
///         &self, payload: &SorobanAuthPayload,
///     ) -> Result<[u8; 64], WalletError> {
///         let saved = *payload;
///         self.0.sign_soroban_address_auth_payload(&saved).await
///     }
/// #   async fn sign_tx_payload(&self, p: &TxSigningPayload) -> Result<[u8; 64], WalletError> { self.0.sign_tx_payload(p).await }
/// #   async fn sign_auth_digest(&self, p: &SmartAccountAuthDigest) -> Result<[u8; 64], WalletError> { self.0.sign_auth_digest(p).await }
/// #   async fn sign_message(&self, p: &MessagePayload) -> Result<[u8; 64], WalletError> { self.0.sign_message(p).await }
/// #   async fn sign_webauthn_assertion(&self, p: &SmartAccountAuthDigest, id: &[u8]) -> Result<WebAuthnAssertion, WalletError> { self.0.sign_webauthn_assertion(p, id).await }
/// #   async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> { self.0.public_key().await }
/// }
/// ```
///
/// Cloning the borrowed payload cannot produce an owned payload:
///
/// ```compile_fail,E0308
/// use stellar_agent_network::signing::SorobanAuthPayload;
/// fn retain(payload: &SorobanAuthPayload) -> SorobanAuthPayload {
///     payload.clone()
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct SorobanAuthPayload {
    bytes: [u8; 32],
    /// `None` for a payload that needs no authorization.
    binding: Option<AuthorizedTxBinding>,
}

impl SorobanAuthPayload {
    /// Builds the payload of a Soroban authorization preimage, envelope type 9 or 10.
    ///
    /// # Errors
    ///
    /// - [`ProtocolError::XdrCodecFailed`] for a preimage of another type, or when it
    ///   does not encode.
    /// - [`NetworkError::MainnetWriteForbidden`] when the preimage names mainnet.
    pub fn from_preimage(preimage: &HashIdPreimage) -> Result<Self, WalletError> {
        refuse_mainnet_preimage(preimage)?;
        Ok(Self {
            bytes: preimage_hash(preimage)?,
            binding: None,
        })
    }

    /// Builds the payload of `preimage` under `authorization`, which it consumes.
    ///
    /// The preimage has to match the authorization in chain, intent, nonce, and
    /// signature expiration ledger, and a type 10 preimage also in its account.
    /// `consumer` and `expected_signer` have to be the authorized ones, and the
    /// authorization has to be valid on the wallet's own clock.
    ///
    /// No key is accessed. A refusal drops the authorization and neither claims nor
    /// releases its stored record.
    ///
    /// # Errors
    ///
    /// - [`AuthorizedPayloadError::Refused`] naming the failed check.
    /// - [`AuthorizedPayloadError::Wallet`] when the clock cannot be read or the
    ///   preimage does not encode.
    pub fn authorized<C: CheckedChain>(
        preimage: &HashIdPreimage,
        consumer: CheckedConsumer,
        expected_signer: &[u8; 32],
        authorization: Authorization<C, SorobanIntent>,
    ) -> Result<AuthorizedSorobanAuthPayload<C>, AuthorizedPayloadError> {
        let Some((_, network_id, bound_address)) = preimage_parts(preimage) else {
            return Err(CheckedAuthorizationError::Refused(P::BindingMismatch).into());
        };
        let expected_network_id = chain_network_id(C::CHAIN);
        require(
            network_id == expected_network_id,
            if C::CHAIN.is_mainnet() {
                P::ChainNotMainnet
            } else {
                P::ChainMismatch
            },
        )?;
        authorization.check_chain(C::CHAIN)?;
        let bound_key = authorization.signer_public_key();
        if let Some(address) = bound_address {
            check_signer_address(address, &bound_key)?;
        }
        require(*expected_signer == bound_key, P::SignerKeyMismatch)?;
        let now_ms = crate::clock::now_ms()?;
        check_preimage_against_authorization(
            &authorization,
            consumer,
            preimage,
            &expected_network_id,
            now_ms,
        )?;
        Ok(AuthorizedSorobanAuthPayload {
            payload: Self {
                bytes: preimage_hash(preimage)?,
                binding: Some(AuthorizedTxBinding {
                    signer: bound_key,
                    issued_at_ms: authorization.issued_at_ms(),
                    expires_at_ms: authorization.expires_at_ms(),
                }),
            },
            authorization,
        })
    }

    /// Returns the payload bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Refuses a signer whose key is not the authorized one, before it signs.
    pub(crate) async fn check_authorized_signer(
        &self,
        signer: &dyn Signer,
    ) -> Result<(), WalletError> {
        check_authorized_signer(
            self.binding.map(|binding| binding.signer),
            signer,
            "sign_soroban_address_auth_payload",
        )
        .await
    }

    /// Works as [`TxSigningPayload::check_authorization_interval`].
    pub(crate) fn check_authorization_interval(&self) -> Result<(), WalletError> {
        let Some(binding) = self.binding else {
            return Ok(());
        };
        binding.check_interval("sign_soroban_address_auth_payload")
    }

    /// A payload over `bytes`, for this crate's tests of the signers.
    #[cfg(test)]
    pub(crate) fn from_bytes_for_test(bytes: [u8; 32]) -> Self {
        Self {
            bytes,
            binding: None,
        }
    }

    /// A payload bound to `signer`, for this crate's trusted-signer tests.
    #[cfg(test)]
    pub(crate) fn bound_for_test(bytes: [u8; 32], signer: [u8; 32]) -> Self {
        Self::bound_between_for_test(bytes, signer, 0, u64::MAX)
    }

    /// A payload with a bounded interval for signer-boundary tests.
    #[cfg(test)]
    pub(crate) fn bound_between_for_test(
        bytes: [u8; 32],
        signer: [u8; 32],
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Self {
        Self {
            bytes,
            binding: Some(AuthorizedTxBinding {
                signer,
                issued_at_ms,
                expires_at_ms,
            }),
        }
    }
}

/// A Soroban authorization payload that can be signed once.
///
/// It holds the authorization that it was checked against. It gives out neither the
/// payload nor the authorization, so the signature comes only from
/// [`AuthorizedSorobanAuthPayload::sign`], which consumes it.
pub struct AuthorizedSorobanAuthPayload<C: CheckedChain> {
    payload: SorobanAuthPayload,
    authorization: Authorization<C, SorobanIntent>,
}

/// The payload for a Soroban authorization on mainnet.
pub type MainnetSorobanAuthPayload = AuthorizedSorobanAuthPayload<Mainnet>;

impl<C: CheckedChain> AuthorizedSorobanAuthPayload<C> {
    /// Signs the payload and returns the signature with the signed authorization.
    ///
    /// The store claims the authorization durably before the first call on `signer`.
    /// Without this order, a crash could leave a signature that no spend limit
    /// counts. The signer then has to report the authorized key.
    ///
    /// A signature that arrives after expiry, or that does not verify, is discarded.
    /// Any failure after the claim keeps the spend counted, because the signature may already
    /// exist outside the wallet.
    ///
    /// # Errors
    ///
    /// - [`AuthorizedPayloadError::Refused`] when the authorization is not valid now,
    ///   the store refuses the claim, the signer holds another key, or the signature
    ///   does not verify.
    /// - [`AuthorizedPayloadError::Wallet`] with the error of the signer or the clock.
    pub async fn sign(
        self,
        signer: &(dyn Signer + Send + Sync),
    ) -> Result<([u8; 64], Authorization<C, SignedSorobanIntent>), AuthorizedPayloadError> {
        self.sign_authorized(signer).await
    }

    pub(crate) async fn sign_authorized(
        self,
        signer: &(dyn Signer + Send + Sync),
    ) -> Result<([u8; 64], Authorization<C, SignedSorobanIntent>), AuthorizedPayloadError> {
        self.authorization
            .check_not_expired(crate::clock::now_ms()?)?;
        self.authorization.claim()?;
        let public_key = signer.public_key().await?;
        self.authorization
            .check_signer(&public_key.0, SignerRole::AgentSigner)?;
        let signature = signer
            .sign_soroban_address_auth_payload(&self.payload)
            .await?;
        self.authorization
            .check_not_expired(crate::clock::now_ms()?)?;
        require(
            signature_verifies(&public_key.0, self.payload.as_bytes(), &signature),
            P::SignatureInvalid,
        )?;
        Ok((signature, self.authorization.into_signed()))
    }

    /// Returns the retained authorization by value, for this crate's
    /// uninhabitedness and ownership tests.
    #[cfg(test)]
    pub(crate) fn into_authorization_for_test(self) -> Authorization<C, SorobanIntent> {
        self.authorization
    }
}

impl<C: CheckedChain> std::fmt::Debug for AuthorizedSorobanAuthPayload<C> {
    /// Leaves out the payload and the signer key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = if C::CHAIN.is_mainnet() {
            "MainnetSorobanAuthPayload"
        } else {
            "TestnetSorobanAuthPayload"
        };
        f.debug_struct(name)
            .field("authorization", &self.authorization)
            .finish_non_exhaustive()
    }
}

/// Why an [`AuthorizedSorobanAuthPayload`] could not be built or signed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthorizedPayloadError {
    /// A check of the authorization refused.
    #[error(transparent)]
    Refused(#[from] CheckedAuthorizationError),
    /// The clock, the encoding, or the signer failed.
    #[error(transparent)]
    Wallet(#[from] WalletError),
}

impl AuthorizedPayloadError {
    /// Logs a refused check under `path` and returns the error for the user.
    ///
    /// A broken precondition becomes `network.protected_authorization_refused`, or
    /// `simulation.divergence` for an intent that the simulation does not match; the log names
    /// it. A refusal by a policy, a limit, or the store keeps its own code. A wallet error
    /// passes through unchanged.
    #[must_use]
    pub fn report(self, path: &'static str) -> WalletError {
        match self {
            Self::Refused(error) => error.report(path),
            Self::Wallet(error) => error,
        }
    }
}

/// The digest an OpenZeppelin smart account's `__check_auth` verifies:
/// `SHA-256(signature_payload ‖ context_rule_ids_xdr)`, where
/// `signature_payload` is the `SHA-256` of the entry's authorization preimage.
///
/// Built by [`SmartAccountAuthDigest::new`], which refuses mainnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmartAccountAuthDigest([u8; 32]);

impl SmartAccountAuthDigest {
    /// The digest of the Soroban authorization `preimage` (envelope type 9 or
    /// 10) bound to `context_rule_ids_xdr`, through
    /// `stellar_agent_core::smart_account::auth_digest::compute_auth_digest`.
    ///
    /// `context_rule_ids_xdr` is the XDR of the rule ids as
    /// `stellar_agent_core::smart_account::rule_id::encode_context_rule_ids`
    /// produces it.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`]
    ///   for a preimage of another type, or when the preimage does not encode.
    /// - [`WalletError::Network`] wrapping
    ///   [`NetworkError::MainnetWriteForbidden`] when the preimage's network
    ///   id is mainnet's.
    pub fn new(
        preimage: &HashIdPreimage,
        context_rule_ids_xdr: &[u8],
    ) -> Result<Self, WalletError> {
        refuse_mainnet_preimage(preimage)?;
        let signature_payload = preimage_hash(preimage)?;
        let digest = stellar_agent_core::smart_account::auth_digest::compute_auth_digest(
            &signature_payload,
            context_rule_ids_xdr,
        );
        Ok(Self(*digest.as_bytes()))
    }

    /// The 32 digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// A digest over `bytes`, for this crate's tests of the signers.
    #[cfg(test)]
    pub(crate) fn from_bytes_for_test(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// The SEP-53 digest of a message.
///
/// The digest carries no network, so a caller refuses mainnet before it builds one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessagePayload([u8; 32]);

impl MessagePayload {
    /// Hashes [`SEP53_MESSAGE_PREFIX`] followed by `message`.
    #[must_use]
    pub fn sep53(message: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(SEP53_MESSAGE_PREFIX);
        hasher.update(message);
        Self(hasher.finalize().into())
    }

    /// Returns the digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

async fn check_authorized_signer(
    authorized_signer: Option<[u8; 32]>,
    signer: &dyn Signer,
    path: &'static str,
) -> Result<(), WalletError> {
    if let Some(bound_key) = authorized_signer {
        let public_key = signer.public_key().await?;
        require(public_key.0 == bound_key, P::SignerKeyMismatch)
            .map_err(|error| error.report(path))?;
    }
    Ok(())
}

fn refuse_mainnet_passphrase(network_passphrase: &str) -> Result<(), WalletError> {
    if network_passphrase == MAINNET_PASSPHRASE {
        return Err(WalletError::Network(NetworkError::MainnetWriteForbidden));
    }
    Ok(())
}

fn refuse_mainnet_preimage(preimage: &HashIdPreimage) -> Result<(), WalletError> {
    let Some((_, network_id, _)) = preimage_parts(preimage) else {
        return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: "preimage is not a Soroban authorization HashIdPreimage \
                     (envelope type 9 or 10)"
                .to_owned(),
        }));
    };
    if network_id == <[u8; 32]>::from(Sha256::digest(MAINNET_PASSPHRASE.as_bytes())) {
        return Err(WalletError::Network(NetworkError::MainnetWriteForbidden));
    }
    Ok(())
}

fn preimage_hash(preimage: &HashIdPreimage) -> Result<[u8; 32], WalletError> {
    auth_signature_payload(preimage).map_err(|error| {
        let detail = match error {
            AuthPreimageError::Encode { detail } => detail,
            other => other.to_string(),
        };
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("HashIdPreimage XDR encode failed: {detail}"),
        })
    })
}

fn envelope_hash(
    envelope: &TransactionEnvelope,
    network_passphrase: &str,
) -> Result<[u8; 32], WalletError> {
    let tagged = match envelope {
        TransactionEnvelope::Tx(v1) => {
            TransactionSignaturePayloadTaggedTransaction::Tx(v1.tx.clone())
        }
        TransactionEnvelope::TxFeeBump(fb) => {
            TransactionSignaturePayloadTaggedTransaction::TxFeeBump(fb.tx.clone())
        }
        TransactionEnvelope::TxV0(_) => {
            return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: "legacy V0 transaction envelopes are not supported; \
                         use a V1 Tx or TxFeeBump envelope"
                    .to_owned(),
            }));
        }
    };
    tagged_hash(&tagged, network_passphrase)
}

pub(in crate::signing) fn tagged_hash_for_network_id(
    network_id: &Hash,
    tagged: &TransactionSignaturePayloadTaggedTransaction,
) -> Result<[u8; 32], WalletError> {
    let payload = TransactionSignaturePayload {
        network_id: network_id.clone(),
        tagged_transaction: tagged.clone(),
    };
    let bytes = payload.to_xdr(Limits::none()).map_err(|e| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("TransactionSignaturePayload XDR encode failed: {e}"),
        })
    })?;
    Ok(Sha256::digest(&bytes).into())
}

fn tagged_hash(
    tagged: &TransactionSignaturePayloadTaggedTransaction,
    network_passphrase: &str,
) -> Result<[u8; 32], WalletError> {
    let network_id = Hash(Sha256::digest(network_passphrase.as_bytes()).into());
    tagged_hash_for_network_id(&network_id, tagged)
}

#[cfg(test)]
mod tests;
