//! Protected consent: a WebAuthn assertion from a credential that the owner
//! signed into the policy.
//!
//! The assertion must prove user presence and user verification. Terminal input,
//! the process identity and the attestation HMAC key do not replace it.
//!
//! # What an assertion does not prove
//!
//! User verification proves the ceremony of the authenticator, not that the
//! operator understood the transaction. The wallet does not certify the
//! authenticator hardware. It trusts the browser and the authenticator: if one of
//! them is compromised, consent can be obtained without the operator's intent.
//!
//! Without a signed `approval_origin`, a process of the same user that holds the
//! HMAC key can serve its own localhost page. If the operator verifies on that
//! page, the process can wrap a valid record around the assertion.
//!
//! # Ceremony
//!
//! 1. [`issue_intent_presence`] snapshots a live pending entry and the verified
//!    policy, and derives a challenge that binds both.
//! 2. The authenticator signs the challenge.
//! 3. [`verify_presence`] consumes the challenge and returns a
//!    [`VerifiedPresence`]. That type has no other producer.
//! 4. The attester consumes the verified presence and stores the
//!    [`PresenceReceipt`] with its attestation, see [`super::attest`].
//! 5. A consumer of the approval verifies the stored receipt again under the
//!    current policy, see [`super::witness`].
//!
//! # Relying party and origin
//!
//! The verified policy selects both, and no request header or profile setting
//! can change them.
//!
//! | Policy | RP ID | Expected origin |
//! |---|---|---|
//! | no `approval_origin` | [`PRESENCE_RP_ID`] | `http://localhost:<port>` of the bound listener |
//! | `approval_origin` | host of that origin | exactly that origin |
//!
//! No policy admits both forms.
//!
//! # Challenge
//!
//! `lp(x)` is `u32be(len(x)) || x`. `tag(x)` is the byte `0x00` for an absent
//! `x`, and `0x01 || x` for a present one.
//!
//! A ceremony without an intent, under a policy without `approval_origin`, uses
//! the legacy layout:
//!
//! ```text
//! SHA-256(
//!   b"stellar-agent-mainnet-presence:v1" ||
//!   random32 || lp(consent_request_id) || lp(approval_nonce) ||
//!   lp(profile_name) || lp(chain_caip2) || lp(kind_name) ||
//!   subject32 || lp(process_uid) ||
//!   u64be(entry_created_at_ms) || u64be(entry_expires_at_ms) ||
//!   i64be(policy_sequence) || policy_digest32 || policy_owner32 ||
//!   lp(b"localhost") || lp(expected_origin) ||
//!   u64be(challenge_issued_at_ms) || u64be(challenge_expires_at_ms)
//! )
//! ```
//!
//! Any other ceremony uses the intent layout:
//!
//! ```text
//! SHA-256(
//!   b"stellar-agent-wallet/intent-challenge/v1" ||
//!   random32 || lp(consent_request_id) || lp(approval_nonce) ||
//!   lp(profile_name) || lp(chain_caip2) || lp(kind_name) ||
//!   subject32 || lp(process_uid) ||
//!   u64be(entry_created_at_ms) || u64be(entry_expires_at_ms) ||
//!   i64be(policy_sequence) || policy_digest32 || policy_owner32 ||
//!   tag(intent_digest32) || lp(rp_id) || lp(expected_origin) ||
//!   tag(cert_spki_sha256) ||
//!   u64be(challenge_issued_at_ms) || u64be(challenge_expires_at_ms)
//! )
//! ```
//!
//! The intent digest is [`ClassicIntent::digest`]. The certificate pin is the
//! signed `approval_cert_spki_sha256`, present exactly under a signed origin.
//!
//! # Signature counters
//!
//! A counter that does not rise can reveal a cloned authenticator. A localhost
//! ceremony only audits it. A signed-origin listener enforces it once per
//! verified login or action, through
//! [`check_policy_sign_count`]. A later verification of the receipt reads the
//! same counter again and does not enforce it.
//!
//! [`check_policy_sign_count`]: super::OperatorApprovalCredentialStore::check_policy_sign_count
//!
//! # Sealing
//!
//! No code outside this module can construct, copy or decode a verified
//! presence:
//!
//! ```compile_fail,E0451
//! use stellar_agent_core::approval::presence::VerifiedPresence;
//! fn forge(p: VerifiedPresence) -> VerifiedPresence {
//!     VerifiedPresence { ..p }
//! }
//! ```
//!
//! The import alone resolves:
//!
//! ```
//! use stellar_agent_core::approval::presence::VerifiedPresence;
//! fn need(_: Option<VerifiedPresence>) {}
//! need(None);
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::presence::VerifiedPresence;
//! fn need<T: Clone>() {}
//! need::<VerifiedPresence>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::presence::VerifiedPresence;
//! fn need<T: serde::Serialize>() {}
//! need::<VerifiedPresence>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::presence::VerifiedPresence;
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<VerifiedPresence>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::presence::VerifiedPresence;
//! fn need<T: Default>() {}
//! need::<VerifiedPresence>();
//! ```
//!
//! A pending challenge cannot be copied, so it verifies at most once:
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::presence::PendingPresence;
//! fn need<T: Clone>() {}
//! need::<PendingPresence>();
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_core::approval::presence::PendingPresence;
//! fn forge(p: PendingPresence) -> PendingPresence {
//!     PendingPresence { ..p }
//! }
//! ```

use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::AssertionInput;
use super::attestation::AttestationBinding;
use super::intent::ClassicIntent;
use super::store::{ApprovalKind, PendingApproval};
use super::witness::ApprovedKind;
use crate::audit_log::schema::PresenceAudit;
use crate::error::{ApprovalFailure, WalletError};
use crate::policy::v1::approval_origin::ApprovalOrigin;
use crate::profile::caip2::Caip2;
use crate::protected::verified_policy::{ProtectionsBody, VerifiedPolicy};

/// The relying-party ID of a ceremony under a policy without `approval_origin`.
pub const PRESENCE_RP_ID: &str = "localhost";

/// The CAIP-2 chain ID of mainnet.
pub const MAINNET_CHAIN_ID: &str = "stellar:mainnet";

/// The longest life of one presence challenge, in milliseconds.
pub const PRESENCE_CHALLENGE_TTL_MS: u64 = 120_000;

/// The fewest approval credentials that a protected policy may list.
pub const PRESENCE_APPROVAL_CREDENTIALS_MIN: usize = 1;

/// The most approval credentials that a protected policy may list.
pub const PRESENCE_APPROVAL_CREDENTIALS_MAX: usize = 16;

pub use super::registration_input::{CREDENTIAL_ID_MAX_BYTES, CREDENTIAL_ID_MIN_BYTES};

/// The only authenticator-data length that protected consent accepts.
///
/// It holds the RP-ID hash, the flags and the counter. The page requests no
/// extensions, and an assertion carries no credential data.
pub const PRESENCE_AUTHENTICATOR_DATA_BYTES: usize = super::webauthn::AUTH_DATA_MIN_BYTES;

/// The longest `clientDataJSON` that protected consent accepts, in bytes.
pub const PRESENCE_CLIENT_DATA_JSON_MAX_BYTES: usize = 1024;

/// A SEQUENCE header of 2 bytes and two INTEGERs of 2 header bytes and 1 value
/// byte each.
const PRESENCE_SIGNATURE_DER_MIN_BYTES: usize = 8;

/// The longest DER signature that protected consent accepts, in bytes.
pub const PRESENCE_SIGNATURE_DER_MAX_BYTES: usize = 80;

/// The largest receipt that the pending-store reader decodes, in bytes.
///
/// 16 KiB holds the bounded fields as TOML byte arrays, with room for field
/// names and whitespace.
pub(super) const PROTECTED_PRESENCE_RECEIPT_MAX_BYTES: usize = 16 * 1024;

const CHALLENGE_RANDOM_BYTES: usize = 32;
const RECEIPT_REQUEST_ID_MAX_BYTES: usize = 36;
const RECEIPT_RANDOM_MAX_BYTES: usize = (CHALLENGE_RANDOM_BYTES * 4).div_ceil(3);
const RECEIPT_HEX_MAX_BYTES: usize = 64;
// `https://`, the longest DNS host name and the longest port.
const RECEIPT_ORIGIN_MAX_BYTES: usize = "https://".len() + 253 + ":65535".len();
const RECEIPT_SIGNATURE_BYTES: usize = 64;

const SEC1_UNCOMPRESSED_BYTES: usize = super::registration_input::PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN;

/// The receipt version of a ceremony under the legacy challenge layout.
pub const PRESENCE_RECEIPT_VERSION: u32 = 1;

/// The receipt version of a ceremony under the intent challenge layout.
pub const PRESENCE_RECEIPT_VERSION_2: u32 = 2;

const CHALLENGE_DOMAIN: &[u8] = b"stellar-agent-mainnet-presence:v1";

/// The domain tag of the intent challenge layout.
pub const INTENT_CHALLENGE_DOMAIN: &[u8] = b"stellar-agent-wallet/intent-challenge/v1";

const VIEW_DOMAIN: &[u8] = b"stellar-agent-mainnet-consent-view:v1";
const INTENT_VIEW_DOMAIN: &[u8] = b"stellar-agent-wallet/intent-consent-view/v1";
const APPROVAL_VIEW_DOMAIN: &[u8] = b"stellar-agent-approval-view:v1";
const RECEIPT_DOMAIN: &[u8] = b"stellar-agent-mainnet-presence-receipt:v1";
const CREDENTIAL_FINGERPRINT_DOMAIN: &[u8] = b"stellar-agent-mainnet-approval-credential:v1";

/// Authenticator flags that protected consent refuses: the reserved bits, and
/// the two that announce data after the counter.
const REFUSED_FLAGS: u8 = 0x02 | 0x20 | super::webauthn::FLAG_AT | super::webauthn::FLAG_ED;

/// The message for a pending kind that has no protected consent.
pub const UNSUPPORTED_KIND_MESSAGE: &str = "This pending kind has no passkey consent path.";

pub(super) fn decode_canonical_b64url_unbounded(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
    (URL_SAFE_NO_PAD.encode(&bytes) == value).then_some(bytes)
}

/// Decodes canonical unpadded base64url of `min..=max` bytes, or returns `None`.
///
/// A text too long for `max` bytes is refused before a buffer is allocated. Only
/// the canonical text is accepted, so one byte string has one text form.
#[must_use]
pub fn decode_canonical_b64url(value: &str, min: usize, max: usize) -> Option<Vec<u8>> {
    let max_encoded = max.checked_mul(4)?.div_ceil(3);
    if value.len() > max_encoded {
        return None;
    }
    let bytes = decode_canonical_b64url_unbounded(value)?;
    if bytes.len() < min || bytes.len() > max {
        return None;
    }
    Some(bytes)
}

/// A SHA-256 preimage. A field longer than a `u32` can count makes
/// [`Self::finish`] return `None`, so no two field lists share one preimage.
struct Preimage {
    hasher: Sha256,
    overflow: bool,
}

impl Preimage {
    fn new(domain: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        Self {
            hasher,
            overflow: false,
        }
    }

    fn lp(&mut self, bytes: &[u8]) -> &mut Self {
        match u32::try_from(bytes.len()) {
            Ok(len) => {
                self.hasher.update(len.to_be_bytes());
                self.hasher.update(bytes);
            }
            Err(_) => self.overflow = true,
        }
        self
    }

    fn fixed(&mut self, bytes: &[u8]) -> &mut Self {
        self.hasher.update(bytes);
        self
    }

    fn u32(&mut self, value: u32) -> &mut Self {
        self.hasher.update(value.to_be_bytes());
        self
    }

    fn u64(&mut self, value: u64) -> &mut Self {
        self.hasher.update(value.to_be_bytes());
        self
    }

    fn i64(&mut self, value: i64) -> &mut Self {
        self.hasher.update(value.to_be_bytes());
        self
    }

    fn tagged(&mut self, value: Option<&[u8; 32]>) -> &mut Self {
        match value {
            Some(bytes) => {
                self.hasher.update([1]);
                self.hasher.update(bytes);
            }
            None => self.hasher.update([0]),
        }
        self
    }

    fn finish(self) -> Option<[u8; 32]> {
        (!self.overflow).then(|| self.hasher.finalize().into())
    }
}

/// Returns whether `origin` is `http://localhost:<port>` with a canonical decimal
/// port in `1..=65535`.
#[must_use]
pub fn is_presence_origin(origin: &str) -> bool {
    let Some(port) = origin.strip_prefix("http://localhost:") else {
        return false;
    };
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && !port.starts_with('0')
        && port.parse::<u16>().is_ok_and(|port| port >= 1)
}

/// Returns the expected origin of a localhost listener on `port`.
#[must_use]
pub fn presence_origin(port: u16) -> String {
    format!("http://{PRESENCE_RP_ID}:{port}")
}

/// Checks only the characters and the length of a receipt's origin. The policy
/// parser owns the grammar, and verification compares the origin with the signed
/// one.
fn is_https_origin_shape(origin: &str) -> bool {
    origin.len() <= RECEIPT_ORIGIN_MAX_BYTES
        && origin.strip_prefix("https://").is_some_and(|authority| {
            !authority.is_empty()
                && authority.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b':')
                })
        })
}

/// The relying party, the origin rule and the pin that a verified policy selects.
///
/// Issue and verification both read this one selection, so they cannot disagree.
#[derive(Clone, Copy)]
enum PresenceSite<'a> {
    Loopback,
    Signed {
        origin: &'a ApprovalOrigin,
        pin: &'a [u8; 32],
    },
}

impl<'a> PresenceSite<'a> {
    /// # Errors
    ///
    /// `approval.presence_policy_unavailable` for an origin without a pin or a pin
    /// without an origin. The policy loader produces neither.
    fn of(body: &'a ProtectionsBody) -> Result<Self, WalletError> {
        match (&body.approval_origin, &body.approval_cert_spki_sha256) {
            (None, None) => Ok(Self::Loopback),
            (Some(origin), Some(pin)) => Ok(Self::Signed { origin, pin }),
            _ => Err(policy_unavailable()),
        }
    }

    fn rp_id(self) -> &'a str {
        match self {
            Self::Loopback => PRESENCE_RP_ID,
            Self::Signed { origin, .. } => origin.rp_id(),
        }
    }

    fn admits(self, expected_origin: &str) -> bool {
        match self {
            Self::Loopback => is_presence_origin(expected_origin),
            Self::Signed { origin, .. } => expected_origin == origin.as_str(),
        }
    }

    fn pin(self) -> Option<&'a [u8; 32]> {
        match self {
            Self::Loopback => None,
            Self::Signed { pin, .. } => Some(pin),
        }
    }

    fn version(self, intent_bound: bool) -> u32 {
        if intent_bound || matches!(self, Self::Signed { .. }) {
            PRESENCE_RECEIPT_VERSION_2
        } else {
            PRESENCE_RECEIPT_VERSION
        }
    }

    fn layout(self, intent: Option<&'a [u8; 32]>) -> ChallengeLayout<'a> {
        if self.version(intent.is_some()) == PRESENCE_RECEIPT_VERSION {
            ChallengeLayout::Legacy
        } else {
            ChallengeLayout::Intent {
                intent,
                pin: self.pin(),
            }
        }
    }
}

fn is_canonical_uuid_v4(value: &str) -> bool {
    uuid::Uuid::parse_str(value)
        .is_ok_and(|id| id.get_version_num() == 4 && id.hyphenated().to_string() == value)
}

fn presence_invalid() -> WalletError {
    WalletError::Approval(ApprovalFailure::PresenceInvalid)
}

pub(super) fn presence_expired() -> WalletError {
    WalletError::Approval(ApprovalFailure::PresenceExpired)
}

pub(super) fn policy_unavailable() -> WalletError {
    WalletError::Approval(ApprovalFailure::PresencePolicyUnavailable)
}

pub(super) fn listener_policy_stale() -> WalletError {
    WalletError::Approval(ApprovalFailure::ListenerPolicyStale)
}

fn unsupported_kind() -> WalletError {
    WalletError::Approval(ApprovalFailure::WrongKind {
        detail: UNSUPPORTED_KIND_MESSAGE.to_owned(),
    })
}

pub(super) fn binding_mismatch() -> WalletError {
    WalletError::Approval(ApprovalFailure::BindingMismatch {
        detail: "this request belongs to another profile or network".to_owned(),
    })
}

/// Why the encoded form of an approval credential is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApprovalCredentialError {
    /// The credential ID is not canonical unpadded base64url of 16 to 64
    /// bytes.
    CredentialId,
    /// The key is not a 65-byte SEC1 uncompressed point on P-256.
    PublicKey,
}

impl std::fmt::Display for ApprovalCredentialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::CredentialId => "Invalid approval credential id.",
            Self::PublicKey => "Invalid approval credential P-256 public key.",
        })
    }
}

impl std::error::Error for ApprovalCredentialError {}

/// A credential that the owner admits for protected consent in the signed policy.
///
/// Only the signed list gives this authority. The remote allowlist, the
/// operator-credential store and the smart-account passkey registry add none.
/// A value always holds a credential ID of 16 to 64 bytes and a valid
/// uncompressed P-256 point.
#[derive(Clone, PartialEq, Eq)]
pub struct PresenceApprovalCredential {
    credential_id: Vec<u8>,
    public_key_sec1: [u8; SEC1_UNCOMPRESSED_BYTES],
}

impl std::fmt::Debug for PresenceApprovalCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MainnetApprovalCredential")
            .field("credential_id_len", &self.credential_id.len())
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

impl PresenceApprovalCredential {
    /// Decodes the policy form: canonical unpadded base64url of both fields.
    ///
    /// # Errors
    ///
    /// The [`ApprovalCredentialError`] of the first field that is not canonical or
    /// not valid.
    pub fn from_encoded(
        credential_id_b64url: &str,
        public_key_sec1_b64url: &str,
    ) -> Result<Self, ApprovalCredentialError> {
        let credential_id = decode_canonical_b64url(
            credential_id_b64url,
            CREDENTIAL_ID_MIN_BYTES,
            CREDENTIAL_ID_MAX_BYTES,
        )
        .ok_or(ApprovalCredentialError::CredentialId)?;
        let key = decode_canonical_b64url(
            public_key_sec1_b64url,
            SEC1_UNCOMPRESSED_BYTES,
            SEC1_UNCOMPRESSED_BYTES,
        )
        .ok_or(ApprovalCredentialError::PublicKey)?;
        Self::from_raw(&credential_id, &key)
    }

    /// Validates the raw credential ID and SEC1 uncompressed public key.
    ///
    /// # Errors
    ///
    /// As [`Self::from_encoded`].
    pub fn from_raw(
        credential_id: &[u8],
        public_key_sec1: &[u8],
    ) -> Result<Self, ApprovalCredentialError> {
        if !(CREDENTIAL_ID_MIN_BYTES..=CREDENTIAL_ID_MAX_BYTES).contains(&credential_id.len()) {
            return Err(ApprovalCredentialError::CredentialId);
        }
        let key = super::webauthn_registration::uncompressed_p256_point(public_key_sec1)
            .ok_or(ApprovalCredentialError::PublicKey)?;
        Ok(Self {
            credential_id: credential_id.to_vec(),
            public_key_sec1: key,
        })
    }

    /// Returns the raw credential ID.
    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// Returns the SEC1 uncompressed public key, `0x04 || x || y`.
    #[must_use]
    pub fn public_key_sec1(&self) -> &[u8; SEC1_UNCOMPRESSED_BYTES] {
        &self.public_key_sec1
    }

    /// Returns the credential ID as canonical unpadded base64url.
    #[must_use]
    pub fn credential_id_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.credential_id)
    }

    /// Returns the public key as canonical unpadded base64url.
    #[must_use]
    pub fn public_key_sec1_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.public_key_sec1)
    }

    /// Returns the name of the credential in audit rows and command output, which
    /// reveals neither the ID nor the key.
    ///
    /// It is `sha256:` and the lowercase hex SHA-256 of
    /// `b"stellar-agent-mainnet-approval-credential:v1" || lp(id) || key`.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut preimage = Preimage::new(CREDENTIAL_FINGERPRINT_DOMAIN);
        preimage
            .lp(&self.credential_id)
            .fixed(&self.public_key_sec1);
        // The ID has at most 64 bytes, so `lp` cannot overflow.
        format!("sha256:{}", crate::hex::encode(&preimage.hasher.finalize()))
    }

    /// Returns the inline table for the `approval_credentials` list of a policy.
    #[must_use]
    pub fn policy_entry_toml(&self) -> String {
        format!(
            "{{ credential_id_b64url = \"{}\", public_key_sec1_b64url = \"{}\" }}",
            self.credential_id_b64url(),
            self.public_key_sec1_b64url()
        )
    }
}

/// Returns the subject of `entry` that its view digest and its challenge bind.
///
/// A version 6 attestation binds the intent digest in its place.
///
/// The stored terms are checked first, so a surface that shows the entry and the
/// attester agree on what is approved. No kind has a placeholder subject:
///
/// - Payment, claim and trustline: SHA-256 of the stored envelope text.
/// - x402: the intent subject on the binding's network.
/// - Rule proposal: the stored `proposal_sha256`.
/// - MPP charge: the subject of its fingerprint and artifact hash.
/// - Toolset gate and clawback opt-in: the digest of their stored terms.
///
/// # Errors
///
/// - `approval.entry_inconsistent` when the stored terms, digest and envelope
///   disagree.
/// - `approval.attestation_invalid` when an x402 invocation does not match its
///   digest, and `protocol.xdr_codec_failed` when it cannot be encoded.
/// - `approval.binding_mismatch` for an invalid x402 chain, or for a contract
///   payment on another chain.
/// - `approval.wrong_kind` for a passkey request, which the WebAuthn bridge
///   decides.
/// - `approval.rejected` or `approval.consumed` for an entry that has ended.
pub fn approval_view_subject(
    entry: &PendingApproval,
    binding: &AttestationBinding<'_>,
) -> Result<[u8; 32], WalletError> {
    super::verify_entry_terms(&entry.kind)?;
    if let ApprovalKind::PaymentSimulated {
        sac_payment_context: Some(context),
        ..
    } = &entry.kind
        && context.chain().caip2_str() != binding.chain_id
    {
        return Err(binding_mismatch());
    }
    match &entry.kind {
        ApprovalKind::PaymentSimulated {
            envelope_xdr_b64,
            sac_payment_context: Some(_),
            ..
        } => {
            super::attest::classic_summary_for_entry(super::attest::ClassicEntry::SacPayment(
                &entry.kind,
            ))?;
            Ok(super::subject::approval_subject_classic(envelope_xdr_b64))
        }
        ApprovalKind::PaymentSimulated {
            envelope_xdr_b64,
            envelope_sha256_hex,
            sac_payment_context: None,
            ..
        } => {
            super::attest::classic_summary_for_entry(super::attest::ClassicEntry::Classic {
                envelope_xdr_b64,
                envelope_sha256_hex,
                classic_kind: crate::envelope_decode::ClassicTransactionKind::Payment,
            })?;
            Ok(super::subject::approval_subject_classic(envelope_xdr_b64))
        }
        ApprovalKind::ClaimSimulated {
            envelope_xdr_b64,
            envelope_sha256_hex,
            ..
        } => {
            super::attest::classic_summary_for_entry(super::attest::ClassicEntry::Classic {
                envelope_xdr_b64,
                envelope_sha256_hex,
                classic_kind: crate::envelope_decode::ClassicTransactionKind::Claim,
            })?;
            Ok(super::subject::approval_subject_classic(envelope_xdr_b64))
        }
        ApprovalKind::TrustlineSimulated {
            envelope_xdr_b64,
            envelope_sha256_hex,
            ..
        } => {
            super::attest::classic_summary_for_entry(super::attest::ClassicEntry::Classic {
                envelope_xdr_b64,
                envelope_sha256_hex,
                classic_kind: crate::envelope_decode::ClassicTransactionKind::Trustline,
            })?;
            Ok(super::subject::approval_subject_classic(envelope_xdr_b64))
        }
        ApprovalKind::X402Payment {
            intent_digest,
            root_invocation_xdr,
            home_domain,
            ..
        } => {
            let chain: Caip2 = binding.chain_id.parse().map_err(|_| binding_mismatch())?;
            super::subject::verified_x402_subject(
                intent_digest,
                root_invocation_xdr,
                home_domain.as_deref(),
                chain.network_passphrase(),
            )
        }
        ApprovalKind::RuleProposalSimulated {
            proposal_sha256, ..
        } => Ok(*proposal_sha256),
        ApprovalKind::MppChargeSimulated {
            prepared_artifact_hash,
            authorization_fingerprint,
            ..
        } => Ok(super::mpp::approval_subject(
            authorization_fingerprint,
            prepared_artifact_hash,
        )),
        ApprovalKind::ToolsetFirstInvokeGate {
            toolset_name,
            install_id,
            package_version,
            package_shasum,
            capability,
            destination,
            asset,
            amount_min_stroops,
            amount_max_stroops,
        } => Ok(super::attestation::compute_toolset_gate_digest(
            toolset_name,
            install_id,
            package_version,
            package_shasum,
            capability,
            destination,
            asset,
            *amount_min_stroops,
            *amount_max_stroops,
        )),
        ApprovalKind::TrustlineClawbackOptIn {
            network,
            code,
            issuer,
        } => {
            Ok(super::attestation::compute_trustline_clawback_opt_in_digest(network, code, issuer))
        }
        ApprovalKind::SignWithPasskey { .. } | ApprovalKind::RegisterPasskey { .. } => {
            Err(WalletError::Approval(ApprovalFailure::WrongKind {
                detail: "a passkey request is decided in the WebAuthn bridge".to_owned(),
            }))
        }
        ApprovalKind::Rejected { .. } => Err(super::attest::rejected_error()),
        ApprovalKind::Consumed { .. } => Err(super::attest::consumed_error()),
    }
}

/// Returns the subject of `entry` that a protected challenge binds.
///
/// It is the [`approval_view_subject`] of a payment, claim, trustline, x402
/// payment or trustline clawback opt-in.
///
/// # Errors
///
/// `approval.wrong_kind` for every other kind, `approval.binding_mismatch` for an
/// opt-in for another network, and the errors of [`approval_view_subject`].
pub fn presence_consent_subject(
    entry: &PendingApproval,
    binding: &AttestationBinding<'_>,
) -> Result<[u8; 32], WalletError> {
    match &entry.kind {
        ApprovalKind::TrustlineClawbackOptIn { network, .. } if network != binding.chain_id => {
            Err(binding_mismatch())
        }
        ApprovalKind::PaymentSimulated { .. }
        | ApprovalKind::ClaimSimulated { .. }
        | ApprovalKind::TrustlineSimulated { .. }
        | ApprovalKind::X402Payment { .. }
        | ApprovalKind::TrustlineClawbackOptIn { .. } => approval_view_subject(entry, binding),
        ApprovalKind::SignWithPasskey { .. }
        | ApprovalKind::RegisterPasskey { .. }
        | ApprovalKind::ToolsetFirstInvokeGate { .. }
        | ApprovalKind::RuleProposalSimulated { .. }
        | ApprovalKind::MppChargeSimulated { .. }
        | ApprovalKind::Rejected { .. }
        | ApprovalKind::Consumed { .. } => Err(unsupported_kind()),
    }
}

/// The entry fields that a challenge binds, from a pending or a durable record.
#[derive(Clone, Copy)]
pub(crate) struct SignedEntry<'a> {
    nonce: &'a str,
    kind: &'a str,
    uid: &'a str,
    created: u64,
    expires: u64,
}

fn pending_signed_fields(entry: &PendingApproval) -> SignedEntry<'_> {
    SignedEntry {
        nonce: &entry.approval_nonce,
        kind: entry.kind.kind_name(),
        uid: &entry.process_uid,
        created: entry.created_at_unix_ms,
        expires: entry.expires_at_unix_ms,
    }
}

fn retained_consent_payload(
    facts: &super::witness::ApprovalFacts,
) -> Result<&super::witness::ApprovalPayloadFacts, WalletError> {
    facts
        .record()
        .consent
        .as_ref()
        .and_then(|c| c.payload.as_ref())
        .ok_or_else(presence_invalid)
}

/// A record that a stored receipt can be verified against.
pub(super) trait ReceiptEntry {
    fn signed_fields(&self) -> Result<SignedEntry<'_>, WalletError>;
    fn consent_subject(&self, binding: &AttestationBinding<'_>) -> Result<[u8; 32], WalletError>;
}

impl ReceiptEntry for PendingApproval {
    fn signed_fields(&self) -> Result<SignedEntry<'_>, WalletError> {
        Ok(pending_signed_fields(self))
    }

    fn consent_subject(&self, binding: &AttestationBinding<'_>) -> Result<[u8; 32], WalletError> {
        presence_consent_subject(self, binding)
    }
}

impl ReceiptEntry for super::witness::ApprovalFacts {
    fn signed_fields(&self) -> Result<SignedEntry<'_>, WalletError> {
        let record = self.record();
        let payload = retained_consent_payload(self)?;
        Ok(SignedEntry {
            nonce: &record.nonce,
            kind: record.kind.kind_name(),
            uid: &payload.process_uid,
            created: record.created_at_ms,
            expires: record.expires_at_ms,
        })
    }

    fn consent_subject(&self, _: &AttestationBinding<'_>) -> Result<[u8; 32], WalletError> {
        let record = self.record();
        let payload = retained_consent_payload(self)?;
        match (record.subject_kind, payload.challenge_subject) {
            (super::subject::SubjectKind::EnvelopeText, None) => Ok(record.subject),
            (super::subject::SubjectKind::IntentDigest, Some(subject)) => Ok(subject),
            _ => Err(presence_invalid()),
        }
    }
}

fn entry_fields(
    preimage: &mut Preimage,
    entry: SignedEntry<'_>,
    binding: &AttestationBinding<'_>,
    subject: &[u8; 32],
) {
    preimage
        .lp(entry.nonce.as_bytes())
        .lp(binding.profile_name.as_bytes())
        .lp(binding.chain_id.as_bytes())
        .lp(entry.kind.as_bytes())
        .fixed(subject)
        .lp(entry.uid.as_bytes())
        .u64(entry.created)
        .u64(entry.expires);
}

fn consent_fields(
    preimage: &mut Preimage,
    entry: SignedEntry<'_>,
    binding: &AttestationBinding<'_>,
    subject: &[u8; 32],
    policy: &VerifiedPolicy,
) {
    entry_fields(preimage, entry, binding, subject);
    preimage
        .i64(policy.sequence())
        .fixed(&policy.digest())
        .fixed(&policy.owner());
}

/// Returns the digest of the terms that an approval page shows.
///
/// ```text
/// SHA-256(
///   b"stellar-agent-approval-view:v1" || lp(approval_nonce) ||
///   lp(profile_name) || lp(chain_caip2) || lp(kind_name) || subject32 ||
///   lp(process_uid) || u64be(entry_created_at_ms) ||
///   u64be(entry_expires_at_ms)
/// )
/// ```
///
/// The page returns it with its approve request. The approve path must compare it
/// with the digest of the entry it attests, through
/// [`super::attest::check_shown_terms`]. That stops an approval of terms that
/// changed after the page was rendered. The digest alone authorizes nothing.
///
/// The entry's `reason` is not a term, so the digest does not cover it.
///
/// # Errors
///
/// The errors of [`approval_view_subject`], and `approval.presence_invalid`
/// for a field longer than `u32::MAX` bytes.
pub fn approval_view_digest(
    entry: &PendingApproval,
    binding: &AttestationBinding<'_>,
) -> Result<[u8; 32], WalletError> {
    let subject = approval_view_subject(entry, binding)?;
    let mut preimage = Preimage::new(APPROVAL_VIEW_DOMAIN);
    entry_fields(
        &mut preimage,
        pending_signed_fields(entry),
        binding,
        &subject,
    );
    preimage.finish().ok_or_else(presence_invalid)
}

/// [`presence_intent_consent_view_digest`] without an intent.
///
/// # Errors
///
/// The errors of [`presence_intent_consent_view_digest`].
pub fn presence_consent_view_digest(
    entry: &PendingApproval,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
) -> Result<[u8; 32], WalletError> {
    presence_intent_consent_view_digest(entry, binding, policy, None)
}

/// Returns the digest of the details that a consent page shows.
///
/// The consent page compares it with a fresh value before it issues a challenge,
/// so it notices details that are out of date. The challenge binds the same
/// inputs, so the digest alone authorizes nothing.
///
/// Without an intent, and under a policy without `approval_origin`, it is:
///
/// ```text
/// SHA-256(
///   b"stellar-agent-mainnet-consent-view:v1" || lp(approval_nonce) ||
///   lp(profile_name) || lp(chain_caip2) || lp(kind_name) || subject32 ||
///   lp(process_uid) || u64be(entry_created_at_ms) ||
///   u64be(entry_expires_at_ms) || i64be(policy_sequence) ||
///   policy_digest32 || policy_owner32
/// )
/// ```
///
/// Any other view uses the domain `stellar-agent-wallet/intent-consent-view/v1`
/// and appends `tag(intent_digest32)`.
///
/// # Errors
///
/// - `approval.binding_mismatch` for an unsupported binding chain.
/// - `approval.presence_policy_unavailable` for a policy that is not a checked
///   protected policy of this profile and chain.
/// - `approval.presence_invalid` for a field longer than `u32::MAX` bytes.
/// - The errors of [`presence_consent_subject`].
pub fn presence_intent_consent_view_digest(
    entry: &PendingApproval,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    intent: Option<&ClassicIntent>,
) -> Result<[u8; 32], WalletError> {
    let body = super::presence_policy::require_policy_scope(policy, binding)?;
    let subject = presence_consent_subject(entry, binding)?;
    let site = PresenceSite::of(body)?;
    let intent_digest = intent.map(|intent| *intent.digest().as_bytes());
    let legacy = site.version(intent_digest.is_some()) == PRESENCE_RECEIPT_VERSION;
    let mut preimage = Preimage::new(if legacy {
        VIEW_DOMAIN
    } else {
        INTENT_VIEW_DOMAIN
    });
    consent_fields(
        &mut preimage,
        pending_signed_fields(entry),
        binding,
        &subject,
        policy,
    );
    if !legacy {
        preimage.tagged(intent_digest.as_ref());
    }
    preimage.finish().ok_or_else(presence_invalid)
}

#[derive(Clone, Copy)]
enum ChallengeLayout<'a> {
    Legacy,
    Intent {
        intent: Option<&'a [u8; 32]>,
        pin: Option<&'a [u8; 32]>,
    },
}

struct ChallengeFacts<'a> {
    random: &'a [u8; CHALLENGE_RANDOM_BYTES],
    request_id: &'a str,
    entry: SignedEntry<'a>,
    binding: &'a AttestationBinding<'a>,
    subject: &'a [u8; 32],
    policy: &'a VerifiedPolicy,
    rp_id: &'a str,
    expected_origin: &'a str,
    layout: ChallengeLayout<'a>,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
}

fn protected_presence_challenge(facts: &ChallengeFacts<'_>) -> Option<[u8; 32]> {
    let (domain, extension) = match facts.layout {
        ChallengeLayout::Legacy => (CHALLENGE_DOMAIN, None),
        ChallengeLayout::Intent { intent, pin } => (INTENT_CHALLENGE_DOMAIN, Some((intent, pin))),
    };
    let mut preimage = Preimage::new(domain);
    preimage.fixed(facts.random).lp(facts.request_id.as_bytes());
    consent_fields(
        &mut preimage,
        facts.entry,
        facts.binding,
        facts.subject,
        facts.policy,
    );
    if let Some((intent, _)) = extension {
        preimage.tagged(intent);
    }
    preimage
        .lp(facts.rp_id.as_bytes())
        .lp(facts.expected_origin.as_bytes());
    if let Some((_, pin)) = extension {
        preimage.tagged(pin);
    }
    preimage
        .u64(facts.issued_at_unix_ms)
        .u64(facts.expires_at_unix_ms);
    preimage.finish()
}

/// The members of `clientDataJSON` that decide. A duplicate of one is refused, so
/// no two readers can see different values. Other members are ignored.
#[derive(Deserialize)]
struct ClientDataSecurity {
    #[serde(rename = "type")]
    type_field: String,
    challenge: String,
    #[serde(flatten)]
    security: super::webauthn::ClientDataOrigin,
}

#[derive(Debug, Clone)]
struct AssertionFacts {
    credential: PresenceApprovalCredential,
    sign_count: u32,
}

fn is_valid_assertion_shape(assertion: &AssertionInput) -> bool {
    (CREDENTIAL_ID_MIN_BYTES..=CREDENTIAL_ID_MAX_BYTES).contains(&assertion.credential_id.len())
        && assertion.authenticator_data.len() == PRESENCE_AUTHENTICATOR_DATA_BYTES
        && !assertion.client_data_json.is_empty()
        && assertion.client_data_json.len() <= PRESENCE_CLIENT_DATA_JSON_MAX_BYTES
        && super::assertion_input::validate_signature_compact(&assertion.signature_compact).is_ok()
}

/// Verifies `assertion` over `challenge` with the key that `policy` signs for its
/// credential ID.
///
/// The browser's original bytes are checked, never rebuilt JSON. Each refusal is
/// `approval.presence_invalid`, so the answer does not tell which check failed.
fn check_assertion(
    policy: &VerifiedPolicy,
    challenge: &[u8; 32],
    expected_origin: &str,
    assertion: &AssertionInput,
) -> Result<AssertionFacts, WalletError> {
    let body = policy.protections().ok_or_else(presence_invalid)?;
    let site = PresenceSite::of(body).map_err(|_| presence_invalid())?;
    if !site.admits(expected_origin) || !is_valid_assertion_shape(assertion) {
        return Err(presence_invalid());
    }
    let credential = body
        .approval_credentials
        .iter()
        .find(|credential| credential.credential_id() == assertion.credential_id.as_slice())
        .cloned()
        .ok_or_else(presence_invalid)?;
    let flags = assertion.authenticator_data[super::webauthn::FLAGS_OFFSET];
    if flags & REFUSED_FLAGS != 0 {
        return Err(presence_invalid());
    }
    let client: ClientDataSecurity =
        serde_json::from_slice(&assertion.client_data_json).map_err(|_| presence_invalid())?;
    if client.type_field != "webauthn.get"
        || client.challenge != URL_SAFE_NO_PAD.encode(challenge)
        || !client.security.matches(expected_origin)
    {
        return Err(presence_invalid());
    }
    let signature: [u8; RECEIPT_SIGNATURE_BYTES] = assertion
        .signature_compact
        .as_slice()
        .try_into()
        .map_err(|_| presence_invalid())?;
    let rp_id_hash: [u8; super::webauthn::RP_ID_HASH_BYTES] =
        Sha256::digest(site.rp_id().as_bytes()).into();
    super::webauthn::pre_verify_assertion(
        challenge,
        credential.public_key_sec1(),
        &assertion.authenticator_data,
        &assertion.client_data_json,
        &signature,
        &rp_id_hash,
    )
    .map_err(|error| {
        tracing::debug!(reason = %error, "presence assertion refused");
        presence_invalid()
    })?;
    let mut counter = [0u8; super::webauthn::SIGN_COUNT_BYTES];
    counter.copy_from_slice(&assertion.authenticator_data[super::webauthn::SIGN_COUNT_RANGE]);
    Ok(AssertionFacts {
        credential,
        sign_count: u32::from_be_bytes(counter),
    })
}

/// The browser's assertion as the page posts it, each field in unpadded
/// base64url.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceAssertionWire {
    /// The raw credential ID.
    pub credential_id_b64url: String,
    /// The authenticator data.
    pub authenticator_data_b64url: String,
    /// The `clientDataJSON` bytes.
    pub client_data_json_b64url: String,
    /// The DER ECDSA signature.
    pub signature_der_b64url: String,
}

impl std::fmt::Debug for PresenceAssertionWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MainnetAssertionWire")
            .finish_non_exhaustive()
    }
}

impl PresenceAssertionWire {
    /// Decodes the fields and normalizes the signature to its compact low-S form.
    ///
    /// # Errors
    ///
    /// `approval.presence_invalid` for a field outside its length bound or not in
    /// canonical base64url, and for a signature that is not strict DER.
    pub fn decode(&self) -> Result<AssertionInput, WalletError> {
        let field = |value: &str, min: usize, max: usize| {
            decode_canonical_b64url(value, min, max).ok_or_else(presence_invalid)
        };
        let credential_id = field(
            &self.credential_id_b64url,
            CREDENTIAL_ID_MIN_BYTES,
            CREDENTIAL_ID_MAX_BYTES,
        )?;
        let authenticator_data = field(
            &self.authenticator_data_b64url,
            PRESENCE_AUTHENTICATOR_DATA_BYTES,
            PRESENCE_AUTHENTICATOR_DATA_BYTES,
        )?;
        let client_data_json = field(
            &self.client_data_json_b64url,
            1,
            PRESENCE_CLIENT_DATA_JSON_MAX_BYTES,
        )?;
        let der = field(
            &self.signature_der_b64url,
            PRESENCE_SIGNATURE_DER_MIN_BYTES,
            PRESENCE_SIGNATURE_DER_MAX_BYTES,
        )?;
        let (signature, _) = super::webauthn::normalize_der_to_compact_low_s(&der)
            .map_err(|_| presence_invalid())?;
        AssertionInput::new(
            credential_id,
            authenticator_data,
            client_data_json,
            signature.as_bytes().to_vec(),
        )
        .map_err(|_| presence_invalid())
    }
}

/// What a page passes to `navigator.credentials.get`.
///
/// The page returns the request ID and the authenticator's assertion. The verifier
/// compares the request ID and the challenge in the assertion with its own values,
/// and takes no expected value from the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct PresenceOptions {
    /// The challenge in canonical base64url.
    pub challenge: String,
    /// The consent request ID that the page returns with the assertion.
    pub request_id: String,
    /// The relying-party ID that the policy selects.
    pub rp_id: String,
    /// The credential IDs of the signed policy in canonical base64url.
    pub allow_credentials: Vec<String>,
    /// The ceremony timeout, in milliseconds.
    pub timeout_ms: u32,
    /// When the challenge expires, in Unix milliseconds.
    pub expires_at_unix_ms: u64,
}

/// One outstanding presence challenge with the snapshot that it binds.
///
/// It lives only in memory and cannot be copied or serialized. So it verifies at
/// most once, and a page or a file cannot restore it.
pub struct PendingPresence {
    entry: PendingApproval,
    profile_name: String,
    chain_id: String,
    policy: VerifiedPolicy,
    random: [u8; CHALLENGE_RANDOM_BYTES],
    request_id: String,
    rp_id: String,
    expected_origin: String,
    version: u32,
    listener: Option<ListenerIdentity>,
    intent: Option<ClassicIntent>,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    deadline: Instant,
    challenge: [u8; 32],
}

impl std::fmt::Debug for PendingPresence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingMainnetPresence")
            .field("profile_name", &self.profile_name)
            .field("request_id", &self.request_id)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .finish_non_exhaustive()
    }
}

impl PendingPresence {
    /// Returns what the page passes to the authenticator.
    #[must_use]
    pub fn options(&self) -> PresenceOptions {
        let credentials = self
            .policy
            .protections()
            .map(|body| body.approval_credentials.as_slice())
            .unwrap_or_default();
        PresenceOptions {
            challenge: URL_SAFE_NO_PAD.encode(self.challenge),
            request_id: self.request_id.clone(),
            rp_id: self.rp_id.clone(),
            allow_credentials: credentials
                .iter()
                .map(PresenceApprovalCredential::credential_id_b64url)
                .collect(),
            timeout_ms: u32::try_from(self.expires_at_unix_ms - self.issued_at_unix_ms)
                .unwrap_or(u32::MAX),
            expires_at_unix_ms: self.expires_at_unix_ms,
        }
    }

    /// Returns the consent request ID.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Returns the approval nonce of the challenged entry.
    #[must_use]
    pub fn approval_nonce(&self) -> &str {
        &self.entry.approval_nonce
    }

    /// Returns the origin that the challenge binds.
    #[must_use]
    pub fn expected_origin(&self) -> &str {
        &self.expected_origin
    }

    /// Returns whether the challenge is still live on both clocks.
    ///
    /// The wall clock alone can be set back, which would extend the challenge.
    #[must_use]
    pub fn is_live(&self, now_ms: u64, now: Instant) -> bool {
        now < self.deadline && self.issued_at_unix_ms <= now_ms && now_ms < self.expires_at_unix_ms
    }
}

/// The policy digest and certificate pin that a signed-origin listener started
/// with.
///
/// A receipt names this identity. So consent through a listener that still
/// serves an earlier policy is recognized and refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerIdentity {
    policy_digest: [u8; 32],
    cert_spki_sha256: [u8; 32],
}

impl ListenerIdentity {
    /// Captures the identity of a listener that starts under `policy`.
    ///
    /// # Errors
    ///
    /// `approval.presence_policy_unavailable` for a policy that is not a checked
    /// protected policy with a signed `approval_origin` and its pin.
    pub fn capture(policy: &VerifiedPolicy) -> Result<Self, WalletError> {
        let scope = policy
            .checked_requirements()
            .ok_or_else(policy_unavailable)?;
        let body = policy.protections().ok_or_else(policy_unavailable)?;
        super::presence_policy::require_policy_scope(
            policy,
            &AttestationBinding::new(&body.profile, scope.chain().caip2_str()),
        )?;
        match PresenceSite::of(body)? {
            PresenceSite::Signed { pin, .. } => Ok(Self {
                policy_digest: policy.digest(),
                cert_spki_sha256: *pin,
            }),
            PresenceSite::Loopback => Err(policy_unavailable()),
        }
    }

    /// Returns the BLAKE3 digest of the captured policy.
    #[must_use]
    pub fn policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }

    /// Returns the signed pin: the SHA-256 of the leaf certificate's SPKI DER.
    #[must_use]
    pub fn cert_spki_sha256(&self) -> [u8; 32] {
        self.cert_spki_sha256
    }
}

/// The listener that a ceremony runs on.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum PresenceListener<'a> {
    /// A localhost listener with this origin, for a policy without
    /// `approval_origin`.
    ///
    /// The caller takes the port from its bound listener, never from a request.
    Loopback(&'a str),
    /// The HTTPS listener of the signed origin, with the identity it captured at
    /// startup.
    SignedOrigin(&'a ListenerIdentity),
}

/// [`issue_intent_presence`] on a localhost listener without an intent.
///
/// # Errors
///
/// The errors of [`issue_intent_presence`].
pub fn issue_presence(
    entry: &PendingApproval,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    expected_origin: &str,
    now_ms: u64,
    now: Instant,
) -> Result<PendingPresence, WalletError> {
    issue_intent_presence(
        entry,
        binding,
        policy,
        PresenceListener::Loopback(expected_origin),
        None,
        now_ms,
        now,
    )
}

/// Issues a challenge for consent to `entry` under `policy`.
///
/// The challenge lives for the shorter of [`PRESENCE_CHALLENGE_TTL_MS`] and the
/// remaining life of the entry.
///
/// The caller must derive `intent` from the action that it shows the operator.
/// Only the chain and the kind are compared with `entry` here, not the amount or
/// the destination.
///
/// # Errors
///
/// - `approval.binding_mismatch` for an unsupported binding chain.
/// - `approval.presence_policy_unavailable` for a policy that is not a checked
///   protected policy of this profile and chain.
/// - `approval.listener_policy_stale` for a listener that captured another policy
///   digest or pin.
/// - `approval.presence_invalid` for a localhost listener under a signed origin or
///   with another origin form, and for an intent of another chain or record kind.
/// - `approval.expired` or `approval.already_attested` for the entry's state.
/// - The errors of [`presence_consent_subject`].
pub fn issue_intent_presence(
    entry: &PendingApproval,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    listener: PresenceListener<'_>,
    intent: Option<&ClassicIntent>,
    now_ms: u64,
    now: Instant,
) -> Result<PendingPresence, WalletError> {
    let body = super::presence_policy::require_policy_scope(policy, binding)?;
    let site = PresenceSite::of(body)?;
    let fields = pending_signed_fields(entry);
    if !intent_describes(fields, binding, intent) {
        return Err(presence_invalid());
    }
    let (expected_origin, listener) = match (listener, site) {
        (PresenceListener::Loopback(origin), PresenceSite::Loopback)
            if is_presence_origin(origin) =>
        {
            (origin, None)
        }
        (PresenceListener::Loopback(_), _) => return Err(presence_invalid()),
        // The policy digest already covers the pin. Comparing both keeps the check
        // valid if the digest ever stops covering it.
        (PresenceListener::SignedOrigin(identity), PresenceSite::Signed { origin, pin })
            if identity.policy_digest == policy.digest() && *pin == identity.cert_spki_sha256 =>
        {
            (origin.as_str(), Some(identity.clone()))
        }
        (PresenceListener::SignedOrigin(_), _) => return Err(listener_policy_stale()),
    };
    if entry.created_at_unix_ms > now_ms || now_ms >= entry.expires_at_unix_ms {
        return Err(WalletError::Approval(ApprovalFailure::Expired {
            detail: "this pending approval is outside its lifetime".to_owned(),
        }));
    }
    if entry.attestation_blob_b64.is_some() {
        return Err(WalletError::Approval(ApprovalFailure::AlreadyAttested {
            detail: "this pending approval has already been attested".to_owned(),
        }));
    }
    let subject = presence_consent_subject(entry, binding)?;
    // The entry was found live above, so neither step can underflow or pass the
    // entry's expiry.
    let ttl = PRESENCE_CHALLENGE_TTL_MS.min(entry.expires_at_unix_ms - now_ms);
    let expires_at_unix_ms = now_ms + ttl;
    let deadline = now
        .checked_add(Duration::from_millis(ttl))
        .ok_or_else(presence_expired)?;
    let mut random = [0u8; CHALLENGE_RANDOM_BYTES];
    OsRng.fill_bytes(&mut random);
    let request_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let intent_digest = intent.map(|intent| *intent.digest().as_bytes());
    let version = site.version(intent_digest.is_some());
    let layout = site.layout(intent_digest.as_ref());
    let challenge = protected_presence_challenge(&ChallengeFacts {
        random: &random,
        request_id: &request_id,
        entry: fields,
        binding,
        subject: &subject,
        policy,
        rp_id: site.rp_id(),
        expected_origin,
        layout,
        issued_at_unix_ms: now_ms,
        expires_at_unix_ms,
    })
    .ok_or_else(presence_invalid)?;
    Ok(PendingPresence {
        entry: entry.clone(),
        profile_name: binding.profile_name.to_owned(),
        chain_id: binding.chain_id.to_owned(),
        policy: policy.clone(),
        random,
        request_id,
        rp_id: site.rp_id().to_owned(),
        expected_origin: expected_origin.to_owned(),
        version,
        listener,
        intent: intent.cloned(),
        issued_at_unix_ms: now_ms,
        expires_at_unix_ms,
        deadline,
        challenge,
    })
}

/// Proof that a signed credential approved one consent snapshot.
pub struct VerifiedPresence {
    entry: PendingApproval,
    profile_name: String,
    chain_id: String,
    policy: VerifiedPolicy,
    receipt: PresenceReceipt,
    intent: Option<ClassicIntent>,
    deadline: Instant,
    credential_fingerprint: String,
    facts: AssertionFacts,
}

impl std::fmt::Debug for VerifiedPresence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedMainnetPresence")
            .field("profile_name", &self.profile_name)
            .field("request_id", &self.receipt.request_id)
            .field("credential_fingerprint", &self.credential_fingerprint)
            .finish_non_exhaustive()
    }
}

pub(super) struct VerifiedPresenceParts {
    pub(super) entry: PendingApproval,
    pub(super) profile_name: String,
    pub(super) chain_id: String,
    pub(super) policy: VerifiedPolicy,
    pub(super) receipt: PresenceReceipt,
    pub(super) intent: Option<ClassicIntent>,
    pub(super) deadline: Instant,
}

impl VerifiedPresence {
    /// Returns the policy credential that signed.
    #[must_use]
    pub fn credential(&self) -> &PresenceApprovalCredential {
        &self.facts.credential
    }

    /// Returns the signature counter from the verified authenticator data.
    #[must_use]
    pub fn sign_count(&self) -> u32 {
        self.facts.sign_count
    }

    /// Returns the consent request ID of the ceremony.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.receipt.request_id
    }

    /// Returns the [`PresenceApprovalCredential::fingerprint`] of the credential
    /// that signed.
    #[must_use]
    pub fn credential_fingerprint(&self) -> &str {
        &self.credential_fingerprint
    }

    /// Returns the approval nonce of the challenged entry.
    #[must_use]
    pub fn approval_nonce(&self) -> &str {
        &self.entry.approval_nonce
    }

    /// Returns the ID of the credential that signed as canonical base64url.
    #[must_use]
    pub fn credential_id_b64url(&self) -> String {
        self.receipt.credential_id_b64url()
    }

    /// Checks again, before a rejection is written, that this assertion covers the
    /// stored entry under the current policy.
    ///
    /// A rejection through a signed-origin listener needs the same proof as an
    /// approval. The caller passes the current policy. It makes the deciding call
    /// with the pending store locked and the audit sink prepared. It then writes the
    /// row, and keeps the store locked until the rejection is written.
    ///
    /// # Errors
    ///
    /// `approval.presence_invalid` for a ceremony on a localhost listener. All
    /// other refusals are those of protected consent in
    /// [`super::attest_and_persist`] before its row.
    pub fn revalidate_rejection(
        &self,
        store: &super::PendingApprovalStore,
        binding: &AttestationBinding<'_>,
        policy: &VerifiedPolicy,
    ) -> Result<(), WalletError> {
        if self.profile_name != binding.profile_name || self.chain_id != binding.chain_id {
            return Err(binding_mismatch());
        }
        super::presence_policy::require_policy_scope(policy, binding)?;
        let now_ms =
            crate::timefmt::now_unix_ms().map_err(|e| super::attest::map_clock_error(&e))?;
        let current = super::attest::checked_pending_entry(store, &self.entry, now_ms)?;
        let (pin, listener_digest) = self.receipt.identity().ok_or_else(presence_invalid)?;
        verify_listener_policy_current(policy, pin, listener_digest)?;
        if !super::presence_policy::same_policy(policy, &self.policy) {
            return Err(policy_unavailable());
        }
        verify_receipt_for_intent(
            current,
            &self.receipt,
            binding,
            policy,
            self.intent.as_ref(),
            now_ms,
        )?;
        let row_ms =
            crate::timefmt::now_unix_ms().map_err(|e| super::attest::map_clock_error(&e))?;
        check_presence_deadline(&self.receipt, self.deadline, Instant::now(), row_ms)
    }

    pub(super) fn into_parts(self) -> VerifiedPresenceParts {
        VerifiedPresenceParts {
            entry: self.entry,
            profile_name: self.profile_name,
            chain_id: self.chain_id,
            policy: self.policy,
            receipt: self.receipt,
            intent: self.intent,
            deadline: self.deadline,
        }
    }
}

/// Refuses a listener that started under another policy than the current one.
pub(super) fn verify_listener_policy_current(
    policy: &VerifiedPolicy,
    pin: [u8; 32],
    listener_digest: [u8; 32],
) -> Result<(), WalletError> {
    let current_pin = policy
        .protections()
        .and_then(|body| body.approval_cert_spki_sha256);
    if listener_digest != policy.digest() || current_pin != Some(pin) {
        return Err(listener_policy_stale());
    }
    Ok(())
}

pub(super) fn check_presence_deadline(
    receipt: &PresenceReceipt,
    deadline: Instant,
    now: Instant,
    now_ms: u64,
) -> Result<(), WalletError> {
    if now >= deadline
        || now_ms < receipt.issued_at_unix_ms()
        || now_ms >= receipt.expires_at_unix_ms()
    {
        return Err(presence_expired());
    }
    Ok(())
}

/// Verifies `assertion` against `pending` and consumes the challenge.
///
/// A refused assertion consumes the challenge too, so the caller must issue a new
/// one for another attempt.
///
/// # Errors
///
/// `approval.presence_expired` outside the life of the challenge, also when the
/// wall clock is before its issue. `approval.presence_invalid` for each defect of
/// the assertion.
pub fn verify_presence(
    pending: PendingPresence,
    assertion: AssertionInput,
    now_ms: u64,
    now: Instant,
) -> Result<VerifiedPresence, WalletError> {
    if !pending.is_live(now_ms, now) {
        return Err(presence_expired());
    }
    let facts = check_assertion(
        &pending.policy,
        &pending.challenge,
        &pending.expected_origin,
        &assertion,
    )?;
    let receipt = PresenceReceipt {
        version: pending.version,
        request_id: pending.request_id,
        random_b64url: URL_SAFE_NO_PAD.encode(pending.random),
        policy_sequence: pending.policy.sequence(),
        policy_digest_hex: crate::hex::encode(&pending.policy.digest()),
        policy_owner_hex: crate::hex::encode(&pending.policy.owner()),
        expected_origin: pending.expected_origin,
        cert_spki_sha256: pending
            .listener
            .as_ref()
            .map(|identity| crate::hex::encode(&identity.cert_spki_sha256)),
        listener_policy_digest: pending
            .listener
            .as_ref()
            .map(|identity| crate::hex::encode(&identity.policy_digest)),
        issued_at_unix_ms: pending.issued_at_unix_ms,
        expires_at_unix_ms: pending.expires_at_unix_ms,
        verified_at_unix_ms: now_ms,
        assertion,
    };
    Ok(VerifiedPresence {
        entry: pending.entry,
        profile_name: pending.profile_name,
        chain_id: pending.chain_id,
        policy: pending.policy,
        receipt,
        intent: pending.intent,
        deadline: pending.deadline,
        credential_fingerprint: facts.credential.fingerprint(),
        facts,
    })
}

/// The record of one verified ceremony, stored with the attestation that binds
/// it.
///
/// It keeps the raw assertion, so a consumer can verify the signature again. The
/// counter and the user flags are read from the signed authenticator data, never
/// from a separate field that an edit could change.
///
/// A receipt verifies only under the version that the policy and the intent
/// select. No version converts into the other.
#[derive(Clone)]
pub struct PresenceReceipt {
    version: u32,
    request_id: String,
    random_b64url: String,
    policy_sequence: i64,
    policy_digest_hex: String,
    policy_owner_hex: String,
    expected_origin: String,
    cert_spki_sha256: Option<String>,
    listener_policy_digest: Option<String>,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    verified_at_unix_ms: u64,
    assertion: AssertionInput,
}

impl PartialEq for PresenceReceipt {
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version
            && self.request_id == other.request_id
            && self.random_b64url == other.random_b64url
            && self.policy_sequence == other.policy_sequence
            && self.policy_digest_hex == other.policy_digest_hex
            && self.policy_owner_hex == other.policy_owner_hex
            && self.expected_origin == other.expected_origin
            && self.cert_spki_sha256 == other.cert_spki_sha256
            && self.listener_policy_digest == other.listener_policy_digest
            && self.issued_at_unix_ms == other.issued_at_unix_ms
            && self.expires_at_unix_ms == other.expires_at_unix_ms
            && self.verified_at_unix_ms == other.verified_at_unix_ms
            && self.assertion.credential_id == other.assertion.credential_id
            && self.assertion.authenticator_data == other.assertion.authenticator_data
            && self.assertion.client_data_json == other.assertion.client_data_json
            && self.assertion.signature_compact == other.assertion.signature_compact
    }
}

impl Eq for PresenceReceipt {}

impl std::fmt::Debug for PresenceReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MainnetPresenceReceipt")
            .field("version", &self.version)
            .field("request_id", &self.request_id)
            .field("policy_sequence", &self.policy_sequence)
            .field("issued_at_unix_ms", &self.issued_at_unix_ms)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field("verified_at_unix_ms", &self.verified_at_unix_ms)
            .field("assertion", &self.assertion)
            .finish_non_exhaustive()
    }
}

impl PresenceReceipt {
    /// Returns [`PRESENCE_RECEIPT_VERSION`] or [`PRESENCE_RECEIPT_VERSION_2`].
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the consent request ID.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Returns the sequence number of the policy that the challenge bound.
    #[must_use]
    pub fn policy_sequence(&self) -> i64 {
        self.policy_sequence
    }

    /// Returns the BLAKE3 digest of that policy in lowercase hex.
    #[must_use]
    pub fn policy_digest_hex(&self) -> &str {
        &self.policy_digest_hex
    }

    /// Returns the owner key of that policy in lowercase hex.
    #[must_use]
    pub fn policy_owner_hex(&self) -> &str {
        &self.policy_owner_hex
    }

    /// Returns the origin that the challenge bound.
    #[must_use]
    pub fn expected_origin(&self) -> &str {
        &self.expected_origin
    }

    /// Returns the bound certificate pin in lowercase hex, or `None` for a localhost
    /// ceremony.
    #[must_use]
    pub fn cert_spki_sha256_hex(&self) -> Option<&str> {
        self.cert_spki_sha256.as_deref()
    }

    /// Returns the digest of the policy that the listener captured in lowercase
    /// hex, or `None` for a localhost ceremony.
    #[must_use]
    pub fn listener_policy_digest_hex(&self) -> Option<&str> {
        self.listener_policy_digest.as_deref()
    }

    /// Returns when the challenge was issued, in Unix milliseconds.
    #[must_use]
    pub fn issued_at_unix_ms(&self) -> u64 {
        self.issued_at_unix_ms
    }

    /// Returns when the challenge ends, in Unix milliseconds.
    #[must_use]
    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }

    /// Returns when the assertion was verified, in Unix milliseconds.
    #[must_use]
    pub fn verified_at_unix_ms(&self) -> u64 {
        self.verified_at_unix_ms
    }

    /// Returns the ID of the credential that signed as canonical base64url.
    #[must_use]
    pub fn credential_id_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.assertion.credential_id)
    }

    /// Returns whether each field has the form that its version requires.
    ///
    /// Version 1 has a localhost origin. Version 2 has either a localhost origin, or
    /// an HTTPS origin with a certificate pin and a listener policy digest. This
    /// checks the form only: verification decides whether the policy admits the
    /// values.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        let identity = match (&self.cert_spki_sha256, &self.listener_policy_digest) {
            (None, None) => false,
            (Some(pin), Some(digest))
                if crate::hex::is_lower_hex(pin, RECEIPT_HEX_MAX_BYTES)
                    && crate::hex::is_lower_hex(digest, RECEIPT_HEX_MAX_BYTES) =>
            {
                true
            }
            _ => return false,
        };
        let origin = match self.version {
            PRESENCE_RECEIPT_VERSION => !identity && is_presence_origin(&self.expected_origin),
            PRESENCE_RECEIPT_VERSION_2 if identity => is_https_origin_shape(&self.expected_origin),
            PRESENCE_RECEIPT_VERSION_2 => is_presence_origin(&self.expected_origin),
            _ => false,
        };
        origin
            && is_canonical_uuid_v4(&self.request_id)
            && decode_canonical_b64url(
                &self.random_b64url,
                CHALLENGE_RANDOM_BYTES,
                CHALLENGE_RANDOM_BYTES,
            )
            .is_some()
            && crate::hex::is_lower_hex(&self.policy_digest_hex, RECEIPT_HEX_MAX_BYTES)
            && crate::hex::is_lower_hex(&self.policy_owner_hex, RECEIPT_HEX_MAX_BYTES)
            && is_valid_assertion_shape(&self.assertion)
    }

    fn random(&self) -> Option<[u8; CHALLENGE_RANDOM_BYTES]> {
        decode_canonical_b64url(
            &self.random_b64url,
            CHALLENGE_RANDOM_BYTES,
            CHALLENGE_RANDOM_BYTES,
        )?
        .try_into()
        .ok()
    }

    fn policy_digest(&self) -> Option<[u8; 32]> {
        crate::hex::decode_lower_hex32(&self.policy_digest_hex).ok()
    }

    fn policy_owner(&self) -> Option<[u8; 32]> {
        crate::hex::decode_lower_hex32(&self.policy_owner_hex).ok()
    }

    pub(super) fn identity(&self) -> Option<([u8; 32], [u8; 32])> {
        Some((
            crate::hex::decode_lower_hex32(self.cert_spki_sha256.as_deref()?).ok()?,
            crate::hex::decode_lower_hex32(self.listener_policy_digest.as_deref()?).ok()?,
        ))
    }

    /// Returns whether the receipt names this policy by sequence, digest and owner.
    #[must_use]
    pub fn names_policy(&self, policy: &VerifiedPolicy) -> bool {
        self.policy_sequence == policy.sequence()
            && self.policy_digest() == Some(policy.digest())
            && self.policy_owner() == Some(policy.owner())
    }

    /// Returns the digest that a version 5 or 6 attestation binds, or `None` for a
    /// receipt that is not well formed.
    ///
    /// ```text
    /// SHA-256(
    ///   b"stellar-agent-mainnet-presence-receipt:v1" || u32be(version) ||
    ///   lp(request_id) || random32 || i64be(policy_sequence) ||
    ///   policy_digest32 || policy_owner32 || lp(expected_origin) ||
    ///   identity ||
    ///   u64be(issued_at_ms) || u64be(expires_at_ms) || u64be(verified_at_ms) ||
    ///   lp(credential_id) || lp(authenticator_data) ||
    ///   lp(client_data_json) || lp(signature_compact)
    /// )
    /// ```
    ///
    /// `identity` is absent in version 1. In version 2 it is `0x00` for a
    /// localhost origin, and
    /// `0x01 || cert_spki_sha256_32 || listener_policy_digest32` for an HTTPS one.
    #[must_use]
    pub fn digest(&self) -> Option<[u8; 32]> {
        if !self.is_well_formed() {
            return None;
        }
        let mut preimage = Preimage::new(RECEIPT_DOMAIN);
        preimage
            .u32(self.version)
            .lp(self.request_id.as_bytes())
            .fixed(&self.random()?)
            .i64(self.policy_sequence)
            .fixed(&self.policy_digest()?)
            .fixed(&self.policy_owner()?)
            .lp(self.expected_origin.as_bytes());
        if self.version == PRESENCE_RECEIPT_VERSION_2 {
            match self.identity() {
                Some((pin, listener)) => preimage.fixed(&[1]).fixed(&pin).fixed(&listener),
                None => preimage.fixed(&[0]),
            };
        }
        preimage
            .u64(self.issued_at_unix_ms)
            .u64(self.expires_at_unix_ms)
            .u64(self.verified_at_unix_ms)
            .lp(&self.assertion.credential_id)
            .lp(&self.assertion.authenticator_data)
            .lp(&self.assertion.client_data_json)
            .lp(&self.assertion.signature_compact);
        preimage.finish()
    }

    /// The policy and the intent select the layout, never the version that the
    /// receipt claims. The caller checks that version against the selection first.
    fn challenge_for(
        &self,
        entry: &impl ReceiptEntry,
        fields: SignedEntry<'_>,
        binding: &AttestationBinding<'_>,
        policy: &VerifiedPolicy,
        site: PresenceSite<'_>,
        intent_digest: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], WalletError> {
        let subject = entry.consent_subject(binding)?;
        let random = self.random().ok_or_else(presence_invalid)?;
        let layout = site.layout(intent_digest);
        protected_presence_challenge(&ChallengeFacts {
            random: &random,
            request_id: &self.request_id,
            entry: fields,
            binding,
            subject: &subject,
            policy,
            rp_id: site.rp_id(),
            expected_origin: &self.expected_origin,
            layout,
            issued_at_unix_ms: self.issued_at_unix_ms,
            expires_at_unix_ms: self.expires_at_unix_ms,
        })
        .ok_or_else(presence_invalid)
    }
}

/// Refuses an overlong string before it is copied.
fn bounded_string<'de, D: serde::Deserializer<'de>, const MAX: usize>(
    deserializer: D,
) -> Result<String, D::Error> {
    struct BoundedString<const MAX: usize>;
    impl<'de, const MAX: usize> serde::de::Visitor<'de> for BoundedString<MAX> {
        type Value = String;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "a string of at most {MAX} bytes")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<String, E> {
            if value.len() > MAX {
                return Err(E::custom("mainnet_presence string exceeds its byte bound"));
            }
            Ok(value.to_owned())
        }
    }
    deserializer.deserialize_str(BoundedString::<MAX>)
}

/// The hex form is checked by [`PresenceReceipt::is_well_formed`].
fn bounded_optional_hex<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct Hex(#[serde(deserialize_with = "bounded_string::<_, RECEIPT_HEX_MAX_BYTES>")] String);
    Ok(Option::<Hex>::deserialize(deserializer)?.map(|hex| hex.0))
}

/// Refuses an overlong array, without trust in the size that the input claims.
fn bounded_bytes<'de, D: serde::Deserializer<'de>, const MAX: usize>(
    deserializer: D,
) -> Result<Vec<u8>, D::Error> {
    struct BoundedBytes<const MAX: usize>;
    impl<'de, const MAX: usize> serde::de::Visitor<'de> for BoundedBytes<MAX> {
        type Value = Vec<u8>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "an array of at most {MAX} bytes")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
            use serde::de::Error as _;
            if seq.size_hint().is_some_and(|size| size > MAX) {
                return Err(A::Error::custom(
                    "mainnet_presence array exceeds its byte bound",
                ));
            }
            let mut bytes = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX));
            while let Some(byte) = seq.next_element::<u8>()? {
                if bytes.len() == MAX {
                    return Err(A::Error::custom(
                        "mainnet_presence array exceeds its byte bound",
                    ));
                }
                bytes.push(byte);
            }
            Ok(bytes)
        }
    }
    deserializer.deserialize_seq(BoundedBytes::<MAX>)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptWire {
    version: u32,
    #[serde(deserialize_with = "bounded_string::<_, RECEIPT_REQUEST_ID_MAX_BYTES>")]
    request_id: String,
    #[serde(deserialize_with = "bounded_string::<_, RECEIPT_RANDOM_MAX_BYTES>")]
    random_b64url: String,
    policy_sequence: i64,
    #[serde(deserialize_with = "bounded_string::<_, RECEIPT_HEX_MAX_BYTES>")]
    policy_digest_hex: String,
    #[serde(deserialize_with = "bounded_string::<_, RECEIPT_HEX_MAX_BYTES>")]
    policy_owner_hex: String,
    #[serde(deserialize_with = "bounded_string::<_, RECEIPT_ORIGIN_MAX_BYTES>")]
    expected_origin: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "bounded_optional_hex"
    )]
    cert_spki_sha256: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "bounded_optional_hex"
    )]
    listener_policy_digest: Option<String>,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    verified_at_unix_ms: u64,
    assertion: AssertionWireDisk,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssertionWireDisk {
    #[serde(deserialize_with = "bounded_bytes::<_, CREDENTIAL_ID_MAX_BYTES>")]
    credential_id: Vec<u8>,
    #[serde(deserialize_with = "bounded_bytes::<_, PRESENCE_AUTHENTICATOR_DATA_BYTES>")]
    authenticator_data: Vec<u8>,
    #[serde(deserialize_with = "bounded_bytes::<_, PRESENCE_CLIENT_DATA_JSON_MAX_BYTES>")]
    client_data_json: Vec<u8>,
    #[serde(deserialize_with = "bounded_bytes::<_, RECEIPT_SIGNATURE_BYTES>")]
    signature_compact: Vec<u8>,
}

impl Serialize for PresenceReceipt {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ReceiptWire {
            version: self.version,
            request_id: self.request_id.clone(),
            random_b64url: self.random_b64url.clone(),
            policy_sequence: self.policy_sequence,
            policy_digest_hex: self.policy_digest_hex.clone(),
            policy_owner_hex: self.policy_owner_hex.clone(),
            expected_origin: self.expected_origin.clone(),
            cert_spki_sha256: self.cert_spki_sha256.clone(),
            listener_policy_digest: self.listener_policy_digest.clone(),
            issued_at_unix_ms: self.issued_at_unix_ms,
            expires_at_unix_ms: self.expires_at_unix_ms,
            verified_at_unix_ms: self.verified_at_unix_ms,
            assertion: AssertionWireDisk {
                credential_id: self.assertion.credential_id.clone(),
                authenticator_data: self.assertion.authenticator_data.clone(),
                client_data_json: self.assertion.client_data_json.clone(),
                signature_compact: self.assertion.signature_compact.clone(),
            },
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PresenceReceipt {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = ReceiptWire::deserialize(deserializer)?;
        let assertion = AssertionInput::new(
            wire.assertion.credential_id,
            wire.assertion.authenticator_data,
            wire.assertion.client_data_json,
            wire.assertion.signature_compact,
        )
        .map_err(|_| serde::de::Error::custom("mainnet_presence assertion is malformed"))?;
        let receipt = Self {
            version: wire.version,
            request_id: wire.request_id,
            random_b64url: wire.random_b64url,
            policy_sequence: wire.policy_sequence,
            policy_digest_hex: wire.policy_digest_hex,
            policy_owner_hex: wire.policy_owner_hex,
            expected_origin: wire.expected_origin,
            cert_spki_sha256: wire.cert_spki_sha256,
            listener_policy_digest: wire.listener_policy_digest,
            issued_at_unix_ms: wire.issued_at_unix_ms,
            expires_at_unix_ms: wire.expires_at_unix_ms,
            verified_at_unix_ms: wire.verified_at_unix_ms,
            assertion,
        };
        if !receipt.is_well_formed() {
            return Err(serde::de::Error::custom("mainnet_presence is malformed"));
        }
        Ok(receipt)
    }
}

/// What a stored receipt proves. It is no [`VerifiedPresence`], so it cannot
/// authorize a new attestation.
#[derive(Debug, Clone)]
pub(super) struct StoredPresence {
    challenge: [u8; 32],
    pub(super) receipt_digest: [u8; 32],
    rp_id: String,
    facts: AssertionFacts,
}

/// [`verify_receipt_for_intent`] without an intent. A receipt whose ceremony bound
/// one is refused.
pub(super) fn verify_receipt(
    entry: &PendingApproval,
    receipt: &PresenceReceipt,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    now_ms: u64,
) -> Result<StoredPresence, WalletError> {
    verify_receipt_for_intent(entry, receipt, binding, policy, None, now_ms)
}

/// Verifies a stored receipt as the consent to `entry` and `intent` under the
/// current `policy`.
///
/// The challenge is recomputed from the entry, so a change of a bound field after
/// the ceremony is refused. The entry's `reason` is not bound.
///
/// # Errors
///
/// - `approval.binding_mismatch` for an unsupported binding chain.
/// - `approval.presence_policy_unavailable` for a policy of another scope, or a
///   receipt that names another policy.
/// - `approval.presence_invalid` for each other defect of the receipt or the
///   intent.
/// - The errors of [`presence_consent_subject`].
pub(super) fn verify_receipt_for_intent(
    entry: &PendingApproval,
    receipt: &PresenceReceipt,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    intent: Option<&ClassicIntent>,
    now_ms: u64,
) -> Result<StoredPresence, WalletError> {
    verify_receipt_entry(entry, receipt, binding, policy, intent, now_ms)
}

pub(super) fn verify_receipt_for_facts(
    facts: &super::witness::ApprovalFacts,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    intent: Option<&ClassicIntent>,
    now_ms: u64,
) -> Result<StoredPresence, WalletError> {
    super::presence_policy::require_policy_scope(policy, binding)?;
    let payload = retained_consent_payload(facts)?;
    verify_receipt_entry(facts, &payload.receipt, binding, policy, intent, now_ms)
}

fn verify_receipt_entry(
    entry: &impl ReceiptEntry,
    receipt: &PresenceReceipt,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    intent: Option<&ClassicIntent>,
    now_ms: u64,
) -> Result<StoredPresence, WalletError> {
    let digest = intent.map(|i| i.digest());
    verify_receipt_bound(
        entry,
        receipt,
        binding,
        policy,
        digest.as_ref().map(|d| d.as_bytes()),
        intent,
        now_ms,
    )
}

/// Verifies a stored receipt from the intent digest alone.
///
/// This proves nothing about the intent's chain or kind. A caller that commits
/// must also compare the intent that it built itself.
pub(super) fn verify_receipt_for_inspection(
    entry: &impl ReceiptEntry,
    receipt: &PresenceReceipt,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    intent_digest: Option<&[u8; 32]>,
    now_ms: u64,
) -> Result<StoredPresence, WalletError> {
    verify_receipt_bound(entry, receipt, binding, policy, intent_digest, None, now_ms)
}

/// The times of the receipt must satisfy
/// `issued <= verified < challenge_expires <= entry_expires` and
/// `verified <= now_ms`, with at most [`PRESENCE_CHALLENGE_TTL_MS`] from issue to
/// challenge expiry.
///
/// A receipt stays valid after its challenge has expired, because the assertion was
/// verified in time. The attester checks the live deadline itself, and the caller
/// checks the expiry of the entry.
fn verify_receipt_bound(
    entry: &impl ReceiptEntry,
    receipt: &PresenceReceipt,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    intent_digest: Option<&[u8; 32]>,
    intent: Option<&ClassicIntent>,
    now_ms: u64,
) -> Result<StoredPresence, WalletError> {
    let body = super::presence_policy::require_policy_scope(policy, binding)?;
    if !receipt.is_well_formed() {
        return Err(presence_invalid());
    }
    if !receipt.names_policy(policy) {
        return Err(policy_unavailable());
    }
    let window = receipt
        .expires_at_unix_ms
        .checked_sub(receipt.issued_at_unix_ms)
        .ok_or_else(presence_invalid)?;
    let fields = entry.signed_fields()?;
    if receipt.issued_at_unix_ms > receipt.verified_at_unix_ms
        || receipt.verified_at_unix_ms >= receipt.expires_at_unix_ms
        || receipt.expires_at_unix_ms > fields.expires
        || window > PRESENCE_CHALLENGE_TTL_MS
        || receipt.verified_at_unix_ms > now_ms
    {
        return Err(presence_invalid());
    }
    let site = PresenceSite::of(body).map_err(|_| presence_invalid())?;
    if receipt.version != site.version(intent_digest.is_some()) {
        return Err(presence_invalid());
    }
    if !intent_describes(fields, binding, intent) {
        return Err(presence_invalid());
    }
    let identity = site.pin().map(|pin| (*pin, policy.digest()));
    if receipt.identity() != identity {
        return Err(presence_invalid());
    }
    let challenge = receipt.challenge_for(entry, fields, binding, policy, site, intent_digest)?;
    let facts = check_assertion(
        policy,
        &challenge,
        &receipt.expected_origin,
        &receipt.assertion,
    )?;
    Ok(StoredPresence {
        challenge,
        receipt_digest: receipt.digest().ok_or_else(presence_invalid)?,
        rp_id: site.rp_id().to_owned(),
        facts,
    })
}

/// Returns whether the chain and the kind of `intent` are those of the record.
/// An absent intent fits each record.
fn intent_describes(
    fields: SignedEntry<'_>,
    binding: &AttestationBinding<'_>,
    intent: Option<&ClassicIntent>,
) -> bool {
    let Some(intent) = intent else {
        return true;
    };
    let kind = match fields.kind {
        "PaymentSimulated" => ApprovedKind::Payment,
        "ClaimSimulated" => ApprovedKind::Claim,
        "TrustlineSimulated" => ApprovedKind::Trustline,
        _ => return false,
    };
    intent.base().chain_id() == binding.chain_id && intent.approved_kind() == kind
}

pub(super) fn presence_audit(stored: &StoredPresence, receipt: &PresenceReceipt) -> PresenceAudit {
    PresenceAudit {
        credential_fingerprint: stored.facts.credential.fingerprint(),
        challenge_sha256_hex: crate::hex::encode(&stored.challenge),
        receipt_sha256_hex: crate::hex::encode(&stored.receipt_digest),
        policy_digest_hex: receipt.policy_digest_hex.clone(),
        policy_sequence: receipt.policy_sequence,
        rp_id: stored.rp_id.clone(),
        webauthn_origin: receipt.expected_origin.clone(),
        // `check_assertion` refuses an assertion without either flag.
        user_present: true,
        user_verified: true,
        sign_count: stored.facts.sign_count,
        verified_at_unix_ms: receipt.verified_at_unix_ms,
    }
}

#[cfg(test)]
#[path = "presence_tests.rs"]
mod tests;
