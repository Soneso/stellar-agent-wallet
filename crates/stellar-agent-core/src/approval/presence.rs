//! Protected consent by a WebAuthn assertion from an owner-pinned credential.
//!
//! A protected approval takes effect only with a fresh WebAuthn assertion, with
//! user presence (UP) and user verification (UV), from a credential the
//! owner-signed policy lists in `mainnet.approval_credentials`
//! ([`MainnetApprovalCredential`]). Terminal input, a process identity, and
//! the attestation HMAC key alone produce no protected consent.
//! The policy loader's checked requirements bind the actual mainnet or testnet
//! chain. Verification is available in both builds; public protected-testnet
//! execution remains latched, and listeners retain their own admission rules.
//!
//! # Ceremony
//!
//! 1. [`issue_mainnet_presence`] or [`issue_mainnet_intent_presence`]
//!    snapshots a live, unattested pending entry with the verified policy, an
//!    expected origin and an optional intent, draws 32 random bytes and a
//!    consent request ID, and computes the challenge. The returned
//!    [`PendingMainnetPresence`] is single use: it has no `Clone`, and
//!    [`verify_mainnet_presence`] consumes it.
//! 2. The authenticator signs the challenge. [`MainnetPresenceOptions`] tells
//!    the page what to ask for; the verifier never reads it back.
//! 3. [`verify_mainnet_presence`] checks the assertion against the
//!    snapshot's challenge, origin and signed credential key, and returns a
//!    [`VerifiedMainnetPresence`]. That type has no other producer.
//! 4. The attester consumes the verified presence, rechecks the locked entry
//!    and the current policy, and records a version 5 or 6 attestation with
//!    the [`MainnetPresenceReceipt`]. The record's subject kind selects the
//!    version: version 5 for an envelope-text record, version 6 for an
//!    intent-digest record.
//!
//! The commit witness verifies the stored receipt again: the raw assertion
//! under the current signed key, over the challenge recomputed from the
//! stored record.
//!
//! # Challenge
//!
//! A ceremony that binds no intent under a policy without
//! `approval_origin` uses the legacy layout:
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
//! A ceremony that binds a [`ClassicIntent`], or runs under a policy with
//! `approval_origin`, uses the intent layout under
//! [`INTENT_CHALLENGE_DOMAIN`]:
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
//! `lp(x)` is `u32be(len(x)) || x`; a length beyond `u32::MAX` refuses.
//! `tag(x)` is the byte `0x00` when `x` is absent and `0x01 || x` when it is
//! present. The intent digest is [`ClassicIntent::digest`]; the pin is the
//! signed `approval_cert_spki_sha256`, present exactly under a signed origin.
//!
//! # Origin and relying party
//!
//! The verified policy selects the relying party and the origin, and every
//! check reads that one selection. Without `approval_origin`, the RP ID is
//! [`MAINNET_APPROVAL_RP_ID`] and the expected origin is exactly
//! `http://localhost:<port>` with a canonical decimal port in `1..=65535`,
//! chosen by the caller from its bound listener; no request header selects
//! it. With `approval_origin`, the RP ID is the origin's host and the
//! expected origin is the signed origin itself, and only
//! [`issue_mainnet_intent_presence`] with a [`ListenerIdentity`] issues a
//! challenge. `clientDataJSON.origin` must equal the expected origin,
//! `crossOrigin` must be absent or `false`, and `topOrigin` must be absent.
//!
//! # Receipt versions
//!
//! A legacy-layout ceremony writes receipt version 1; an intent-layout
//! ceremony writes version 2, which carries the certificate pin and the
//! listener's policy digest exactly when its origin is HTTPS. A receipt
//! verifies only when its version is the one the verifying policy and intent
//! select, and no version converts into another.
//!
//! # Counters
//!
//! Localhost ceremonies record and audit the signature counter without enforcing it.
//! Signed-origin listeners enforce counters once after login or action verification.
//! Policy counter rows require strict increase, except for zero following zero.
//! Receipt verification and commit perform no counter writes.
//!
//! # Sealing
//!
//! ```compile_fail,E0451
//! use stellar_agent_core::approval::presence::VerifiedMainnetPresence;
//! fn forge(p: VerifiedMainnetPresence) -> VerifiedMainnetPresence {
//!     VerifiedMainnetPresence { ..p }
//! }
//! ```
//!
//! The import alone resolves:
//!
//! ```
//! use stellar_agent_core::approval::presence::VerifiedMainnetPresence;
//! fn need(_: Option<VerifiedMainnetPresence>) {}
//! need(None);
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::presence::VerifiedMainnetPresence;
//! fn need<T: Clone>() {}
//! need::<VerifiedMainnetPresence>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::presence::VerifiedMainnetPresence;
//! fn need<T: serde::Serialize>() {}
//! need::<VerifiedMainnetPresence>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::presence::VerifiedMainnetPresence;
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<VerifiedMainnetPresence>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::presence::VerifiedMainnetPresence;
//! fn need<T: Default>() {}
//! need::<VerifiedMainnetPresence>();
//! ```
//!
//! A pending challenge cannot be duplicated, so one challenge verifies at
//! most once:
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::presence::PendingMainnetPresence;
//! fn need<T: Clone>() {}
//! need::<PendingMainnetPresence>();
//! ```
//!
//! ```compile_fail,E0451
//! use stellar_agent_core::approval::presence::PendingMainnetPresence;
//! fn forge(p: PendingMainnetPresence) -> PendingMainnetPresence {
//!     PendingMainnetPresence { ..p }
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
use crate::audit_log::schema::MainnetPresenceAudit;
use crate::error::{ApprovalFailure, WalletError};
use crate::mainnet::verified_policy::{MainnetBody, VerifiedPolicy};
use crate::policy::v1::approval_origin::ApprovalOrigin;
use crate::profile::caip2::Caip2;

/// The relying-party ID of loopback protected approval ceremonies (policies
/// without `approval_origin`).
pub const MAINNET_APPROVAL_RP_ID: &str = "localhost";

/// The CAIP-2 chain of every mainnet consent.
pub const MAINNET_CHAIN_ID: &str = "stellar:mainnet";

/// The longest life of one presence challenge, in milliseconds.
pub const MAINNET_PRESENCE_CHALLENGE_TTL_MS: u64 = 120_000;

/// The fewest approval credentials a mainnet policy lists.
pub const MAINNET_APPROVAL_CREDENTIALS_MIN: usize = 1;

/// The most approval credentials a mainnet policy lists.
pub const MAINNET_APPROVAL_CREDENTIALS_MAX: usize = 16;

pub use super::registration_input::{CREDENTIAL_ID_MAX_BYTES, CREDENTIAL_ID_MIN_BYTES};

/// The only authenticator-data length a protected consent accepts: the RP-ID
/// hash, the flags byte and the counter, with no attested credential data and
/// no extensions.
pub const MAINNET_AUTHENTICATOR_DATA_BYTES: usize = super::webauthn::AUTH_DATA_MIN_BYTES;

/// The longest `clientDataJSON`, in bytes.
pub const MAINNET_CLIENT_DATA_JSON_MAX_BYTES: usize = 1024;

/// The shortest DER ECDSA signature is a 2-byte SEQUENCE header and two
/// INTEGERs of 2 header bytes plus 1 value byte each.
const MAINNET_SIGNATURE_DER_MIN_BYTES: usize = 8;

/// The longest DER signature, in bytes.
pub const MAINNET_SIGNATURE_DER_MAX_BYTES: usize = 80;

/// The largest serialized receipt the pending-store reader accepts, in bytes.
/// Sixteen KiB covers the bounded fields as TOML byte arrays and leaves room
/// for field names and whitespace; the reader checks it before receipt decoding.
pub(super) const MAINNET_PRESENCE_RECEIPT_MAX_BYTES: usize = 16 * 1024;

/// The byte length of the random value in one presence challenge.
const CHALLENGE_RANDOM_BYTES: usize = 32;
const RECEIPT_REQUEST_ID_MAX_BYTES: usize = 36;
const RECEIPT_RANDOM_MAX_BYTES: usize = (CHALLENGE_RANDOM_BYTES * 4).div_ceil(3);
const RECEIPT_HEX_MAX_BYTES: usize = 64;
/// The longest receipt origin: `https://`, a 253-byte host and `:65535`.
const RECEIPT_ORIGIN_MAX_BYTES: usize = "https://".len() + 253 + ":65535".len();
const RECEIPT_SIGNATURE_BYTES: usize = 64;

/// The SEC1 uncompressed P-256 point length.
const SEC1_UNCOMPRESSED_BYTES: usize = super::registration_input::PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN;

/// The receipt version of a ceremony under the legacy challenge layout.
pub const MAINNET_PRESENCE_RECEIPT_VERSION: u32 = 1;

/// The receipt version of a ceremony under the intent challenge layout: one
/// that binds an intent or runs at a signed origin.
pub const MAINNET_PRESENCE_RECEIPT_VERSION_2: u32 = 2;

const CHALLENGE_DOMAIN: &[u8] = b"stellar-agent-mainnet-presence:v1";

/// The domain of the intent challenge layout.
pub const INTENT_CHALLENGE_DOMAIN: &[u8] = b"stellar-agent-wallet/intent-challenge/v1";

const VIEW_DOMAIN: &[u8] = b"stellar-agent-mainnet-consent-view:v1";
const INTENT_VIEW_DOMAIN: &[u8] = b"stellar-agent-wallet/intent-consent-view/v1";
const APPROVAL_VIEW_DOMAIN: &[u8] = b"stellar-agent-approval-view:v1";
const RECEIPT_DOMAIN: &[u8] = b"stellar-agent-mainnet-presence-receipt:v1";
const CREDENTIAL_FINGERPRINT_DOMAIN: &[u8] = b"stellar-agent-mainnet-approval-credential:v1";

/// Authenticator flag bits a protected consent refuses: the reserved bits
/// 0x02 and 0x20, attested credential data (AT, 0x40) and extension data
/// (ED, 0x80). The page requests no extensions and an assertion carries no
/// credential data.
const REFUSED_FLAGS: u8 = 0x02 | 0x20 | super::webauthn::FLAG_AT | super::webauthn::FLAG_ED;

/// The fixed message of an unsupported pending kind.
pub const UNSUPPORTED_KIND_MESSAGE: &str = "This pending kind has no mainnet consent path.";

// ─────────────────────────────────────────────────────────────────────────────
// Encodings
// ─────────────────────────────────────────────────────────────────────────────

/// Decodes non-empty canonical unpadded base64url bytes.
pub(super) fn decode_canonical_b64url_unbounded(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
    (URL_SAFE_NO_PAD.encode(&bytes) == value).then_some(bytes)
}

/// Decodes canonical unpadded base64url of `min..=max` bytes.
///
/// The encoded length is checked before any buffer is allocated, and the
/// decoded bytes must encode back to exactly `value`, so one byte string has
/// one accepted text form.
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

/// A SHA-256 preimage builder whose length prefixes refuse rather than
/// saturate.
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

    /// `0x00` for an absent value, `0x01 || value` for a present one.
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

/// Whether `origin` is exactly `http://localhost:<port>` with a canonical
/// decimal port in `1..=65535`.
#[must_use]
pub fn is_mainnet_presence_origin(origin: &str) -> bool {
    let Some(port) = origin.strip_prefix("http://localhost:") else {
        return false;
    };
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && !port.starts_with('0')
        && port.parse::<u16>().is_ok_and(|port| port >= 1)
}

/// The expected origin of a listener bound to `port`.
#[must_use]
pub fn mainnet_presence_origin(port: u16) -> String {
    format!("http://{MAINNET_APPROVAL_RP_ID}:{port}")
}

/// Whether `origin` has the shape of a signed HTTPS origin: `https://`
/// followed by lowercase ASCII letters, digits, `-`, `.` and `:`, within the
/// receipt bound. The grammar of the signed origin itself is the policy
/// parser's; a verification compares the origin with the signed one.
fn is_https_origin_shape(origin: &str) -> bool {
    origin.len() <= RECEIPT_ORIGIN_MAX_BYTES
        && origin.strip_prefix("https://").is_some_and(|authority| {
            !authority.is_empty()
                && authority.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b':')
                })
        })
}

/// The relying party and origin rule a verified policy selects for its
/// mainnet consent.
///
/// A policy without `approval_origin` selects [`MAINNET_APPROVAL_RP_ID`] and
/// the loopback origins of [`is_mainnet_presence_origin`]. A policy with it
/// selects the origin's host as the RP ID, exactly that origin, and the
/// signed certificate pin. No origin maps to another RP ID, and no policy
/// admits both forms.
#[derive(Clone, Copy)]
enum PresenceSite<'a> {
    Loopback,
    Signed {
        origin: &'a ApprovalOrigin,
        pin: &'a [u8; 32],
    },
}

impl<'a> PresenceSite<'a> {
    /// The site selected from a mainnet policy body.
    ///
    /// # Errors
    ///
    /// `approval.presence_policy_unavailable` for an origin without a pin or
    /// a pin without an origin, which the policy loader never produces.
    fn of(body: &'a MainnetBody) -> Result<Self, WalletError> {
        match (&body.approval_origin, &body.approval_cert_spki_sha256) {
            (None, None) => Ok(Self::Loopback),
            (Some(origin), Some(pin)) => Ok(Self::Signed { origin, pin }),
            _ => Err(policy_unavailable()),
        }
    }

    fn rp_id(self) -> &'a str {
        match self {
            Self::Loopback => MAINNET_APPROVAL_RP_ID,
            Self::Signed { origin, .. } => origin.rp_id(),
        }
    }

    fn admits(self, expected_origin: &str) -> bool {
        match self {
            Self::Loopback => is_mainnet_presence_origin(expected_origin),
            Self::Signed { origin, .. } => expected_origin == origin.as_str(),
        }
    }

    fn pin(self) -> Option<&'a [u8; 32]> {
        match self {
            Self::Loopback => None,
            Self::Signed { pin, .. } => Some(pin),
        }
    }

    /// The receipt version of a ceremony at this site, with or without an
    /// intent.
    fn version(self, intent_bound: bool) -> u32 {
        if intent_bound || matches!(self, Self::Signed { .. }) {
            MAINNET_PRESENCE_RECEIPT_VERSION_2
        } else {
            MAINNET_PRESENCE_RECEIPT_VERSION
        }
    }

    /// The challenge layout of a ceremony at this site, with or without an
    /// intent.
    fn layout(self, intent: Option<&'a [u8; 32]>) -> ChallengeLayout<'a> {
        if self.version(intent.is_some()) == MAINNET_PRESENCE_RECEIPT_VERSION {
            ChallengeLayout::Legacy
        } else {
            ChallengeLayout::Intent {
                intent,
                pin: self.pin(),
            }
        }
    }
}

/// Whether `value` is the canonical lowercase hyphenated form of a version 4
/// UUID.
fn is_canonical_uuid_v4(value: &str) -> bool {
    uuid::Uuid::parse_str(value)
        .is_ok_and(|id| id.get_version_num() == 4 && id.hyphenated().to_string() == value)
}

fn is_lower_hex32(value: &str) -> bool {
    value.len() == RECEIPT_HEX_MAX_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn decode_lower_hex32(value: &str) -> Option<[u8; 32]> {
    if !is_lower_hex32(value) {
        return None;
    }
    crate::hex::decode_hex32(value).ok()
}

// ─────────────────────────────────────────────────────────────────────────────
// Errors
// ─────────────────────────────────────────────────────────────────────────────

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

// ─────────────────────────────────────────────────────────────────────────────
// Approval credentials
// ─────────────────────────────────────────────────────────────────────────────

/// Why an approval credential's encoded form is refused.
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

/// One approval credential the owner admits in the signed protected policy: a
/// WebAuthn credential ID and its P-256 public key.
///
/// The signed list is the whole protected approval authority: the remote
/// allowlist, the operator-credential store and the smart-account passkey
/// registry add none. Every constructor validates both fields, so a value
/// always holds a 16 to 64 byte ID and a valid uncompressed point.
#[derive(Clone, PartialEq, Eq)]
pub struct MainnetApprovalCredential {
    credential_id: Vec<u8>,
    public_key_sec1: [u8; SEC1_UNCOMPRESSED_BYTES],
}

impl std::fmt::Debug for MainnetApprovalCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MainnetApprovalCredential")
            .field("credential_id_len", &self.credential_id.len())
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

impl MainnetApprovalCredential {
    /// Decodes the policy form: canonical unpadded base64url of the
    /// credential ID and of the SEC1 uncompressed public key.
    ///
    /// # Errors
    ///
    /// [`ApprovalCredentialError::CredentialId`] or
    /// [`ApprovalCredentialError::PublicKey`] for the first field that is not
    /// canonical or not valid.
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

    /// Validates raw bytes: a 16 to 64 byte credential ID and a 65-byte SEC1
    /// uncompressed P-256 point.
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

    /// The raw credential ID.
    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// The SEC1 uncompressed public key `0x04 || x || y`.
    #[must_use]
    pub fn public_key_sec1(&self) -> &[u8; SEC1_UNCOMPRESSED_BYTES] {
        &self.public_key_sec1
    }

    /// The canonical unpadded base64url form of the credential ID.
    #[must_use]
    pub fn credential_id_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.credential_id)
    }

    /// The canonical unpadded base64url form of the public key.
    #[must_use]
    pub fn public_key_sec1_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.public_key_sec1)
    }

    /// `sha256:` followed by the lowercase hex SHA-256 of
    /// `b"stellar-agent-mainnet-approval-credential:v1" || lp(id) || key`.
    ///
    /// Audit rows and command output name a credential by this value, which
    /// reveals neither the ID nor the key.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut preimage = Preimage::new(CREDENTIAL_FINGERPRINT_DOMAIN);
        preimage
            .lp(&self.credential_id)
            .fixed(&self.public_key_sec1);
        // Every constructor bounds `credential_id` to CREDENTIAL_ID_MAX_BYTES
        // (64), so `lp` never overflows `u32`.
        format!("sha256:{}", crate::hex::encode(&preimage.hasher.finalize()))
    }

    /// The canonical inline-table entry of `mainnet.approval_credentials`.
    #[must_use]
    pub fn policy_entry_toml(&self) -> String {
        format!(
            "{{ credential_id_b64url = \"{}\", public_key_sec1_b64url = \"{}\" }}",
            self.credential_id_b64url(),
            self.public_key_sec1_b64url()
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Subject and view digest
// ─────────────────────────────────────────────────────────────────────────────

/// The subject an approval of `entry` attests: the digest its attestation,
/// grant or consent binds.
///
/// The entry's stored terms are checked first ([`super::verify_entry_terms`]),
/// so a surface that renders the entry and the attester agree on what it
/// approves. Then, per kind:
///
/// - Payment, claim and trustline: SHA-256 of the exact stored unsigned
///   envelope text, after the stored digest is checked against it and the
///   envelope decodes.
/// - x402: the verified intent subject on the binding's network.
/// - Rule proposal: the stored `proposal_sha256`.
/// - MPP charge: the subject of its authorization fingerprint and prepared
///   artifact hash.
/// - Toolset first-invoke gate: the toolset gate digest of its fields.
/// - Trustline clawback opt-in: its `(network, code, issuer)` commitment.
///
/// No zero or placeholder subject exists.
///
/// # Errors
///
/// `approval.entry_inconsistent` for stored terms or a classic digest or
/// envelope that do not check, `approval.attestation_invalid` for an x402
/// invocation that does not match its digest, `approval.binding_mismatch`
/// for an invalid x402 chain or a contract payment on another chain,
/// `approval.wrong_kind` for a
/// passkey request, which the WebAuthn bridge decides, and
/// `approval.rejected` or `approval.consumed` for a tombstone.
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

/// The subject a protected consent to `entry` approves.
///
/// The kinds with a protected consent path approve their
/// [`approval_view_subject`]: payment, claim, trustline, x402, and a
/// trustline clawback opt-in, whose network must be the binding's chain.
/// Every other kind refuses: no zero or placeholder subject exists.
///
/// # Errors
///
/// `approval.wrong_kind` for an unsupported kind,
/// `approval.binding_mismatch` for an opt-in for another network, and the
/// errors of [`approval_view_subject`].
pub fn mainnet_consent_subject(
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

/// Signed inbox fields shared by pending and durable receipt reconstruction.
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

/// Inputs to the shared receipt and challenge verifier.
pub(super) trait ReceiptEntry {
    fn signed_fields(&self) -> Result<SignedEntry<'_>, WalletError>;
    fn consent_subject(&self, binding: &AttestationBinding<'_>) -> Result<[u8; 32], WalletError>;
}

impl ReceiptEntry for PendingApproval {
    fn signed_fields(&self) -> Result<SignedEntry<'_>, WalletError> {
        Ok(pending_signed_fields(self))
    }

    fn consent_subject(&self, binding: &AttestationBinding<'_>) -> Result<[u8; 32], WalletError> {
        mainnet_consent_subject(self, binding)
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

/// The consent fields every protected challenge and consent view digest binds,
/// in order: the entry fields, then the policy.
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

/// The digest of the approval terms a page renders, which the page returns
/// with its approve request.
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
/// `subject32` is the [`approval_view_subject`]. An approval surface renders
/// the digest of the entry it shows, and the approve path compares it with
/// the digest of the entry it attests: any change to the terms, the nonce,
/// the requester or the lifetime between the render and the approve refuses.
/// The entry's `reason` is not a term and is not bound. The digest adds no
/// authority: every input is server-side, and it lives only between one
/// rendered page and its approve request.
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

/// The digest of the consent details a page renders, for a stale-view check.
///
/// [`mainnet_intent_consent_view_digest`] with no intent: under a policy
/// without `approval_origin` it is the legacy layout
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
/// Every input is also in the challenge, so the digest adds no authority: a
/// page compares it with a freshly computed value before it asks for a
/// challenge, and a mismatch means the rendered details are stale.
///
/// # Errors
///
/// The errors of [`mainnet_intent_consent_view_digest`].
pub fn mainnet_consent_view_digest(
    entry: &PendingApproval,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
) -> Result<[u8; 32], WalletError> {
    mainnet_intent_consent_view_digest(entry, binding, policy, None)
}

/// The digest of the consent details a page renders for `entry` with an
/// optional `intent`, for a stale-view check.
///
/// A view without an intent under a policy without `approval_origin` uses
/// the legacy layout of [`mainnet_consent_view_digest`]. Every other view
/// appends the tagged intent digest under its own domain:
///
/// ```text
/// SHA-256(
///   b"stellar-agent-wallet/intent-consent-view/v1" || lp(approval_nonce) ||
///   lp(profile_name) || lp(chain_caip2) || lp(kind_name) || subject32 ||
///   lp(process_uid) || u64be(entry_created_at_ms) ||
///   u64be(entry_expires_at_ms) || i64be(policy_sequence) ||
///   policy_digest32 || policy_owner32 || tag(intent_digest32)
/// )
/// ```
///
/// A page that shows an intent renders this digest, and the challenge of its
/// ceremony binds the same intent digest, so a page for one intent never
/// stands for another.
///
/// # Errors
///
/// The errors of [`mainnet_consent_subject`],
/// `approval.binding_mismatch` for an unsupported binding chain, and
/// `approval.presence_policy_unavailable` for an unchecked, unprotected or
/// mismatched policy scope, or a policy whose origin and pin are not paired.
/// `approval.presence_invalid` applies to a field longer than `u32::MAX` bytes.
pub fn mainnet_intent_consent_view_digest(
    entry: &PendingApproval,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    intent: Option<&ClassicIntent>,
) -> Result<[u8; 32], WalletError> {
    let body = super::presence_policy::require_policy_scope(policy, binding)?;
    let subject = mainnet_consent_subject(entry, binding)?;
    let site = PresenceSite::of(body)?;
    let intent_digest = intent.map(|intent| *intent.digest().as_bytes());
    let legacy = site.version(intent_digest.is_some()) == MAINNET_PRESENCE_RECEIPT_VERSION;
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

/// Which challenge layout a ceremony uses, with what the intent layout adds.
#[derive(Clone, Copy)]
enum ChallengeLayout<'a> {
    /// The legacy layout under `stellar-agent-mainnet-presence:v1`.
    Legacy,
    /// The intent layout under [`INTENT_CHALLENGE_DOMAIN`], with the optional
    /// intent digest and certificate pin.
    Intent {
        intent: Option<&'a [u8; 32]>,
        pin: Option<&'a [u8; 32]>,
    },
}

/// Every input of one challenge.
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

/// The challenge of the module documentation in the layout `facts` names;
/// `None` for a field longer than `u32::MAX` bytes.
fn mainnet_presence_challenge(facts: &ChallengeFacts<'_>) -> Option<[u8; 32]> {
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

// ─────────────────────────────────────────────────────────────────────────────
// Assertion checks
// ─────────────────────────────────────────────────────────────────────────────

/// The security members of `clientDataJSON`. A duplicate of any of them
/// refuses; other members are ignored.
#[derive(Deserialize)]
struct ClientDataSecurity {
    #[serde(rename = "type")]
    type_field: String,
    challenge: String,
    #[serde(flatten)]
    security: super::webauthn::ClientDataOrigin,
}

/// What a verified assertion's authenticator data says.
#[derive(Debug, Clone)]
struct AssertionFacts {
    credential: MainnetApprovalCredential,
    sign_count: u32,
}

/// Whether `assertion` satisfies the protected-consent field bounds and
/// compact low-S signature shape.
fn is_valid_assertion_shape(assertion: &AssertionInput) -> bool {
    (CREDENTIAL_ID_MIN_BYTES..=CREDENTIAL_ID_MAX_BYTES).contains(&assertion.credential_id.len())
        && assertion.authenticator_data.len() == MAINNET_AUTHENTICATOR_DATA_BYTES
        && !assertion.client_data_json.is_empty()
        && assertion.client_data_json.len() <= MAINNET_CLIENT_DATA_JSON_MAX_BYTES
        && super::assertion_input::validate_signature_compact(&assertion.signature_compact).is_ok()
}

/// Verifies `assertion` as a protected consent to `challenge` at
/// `expected_origin`, under the key `policy` signs for its credential ID.
///
/// `policy` selects the RP ID and the admitted origin. The original bytes
/// are checked; no JSON is rebuilt before the signature check. Every refusal
/// is `approval.presence_invalid`.
fn check_assertion(
    policy: &VerifiedPolicy,
    challenge: &[u8; 32],
    expected_origin: &str,
    assertion: &AssertionInput,
) -> Result<AssertionFacts, WalletError> {
    let body = policy.mainnet().ok_or_else(presence_invalid)?;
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
        tracing::debug!(reason = %error, "mainnet presence assertion refused");
        presence_invalid()
    })?;
    let mut counter = [0u8; super::webauthn::SIGN_COUNT_BYTES];
    counter.copy_from_slice(&assertion.authenticator_data[super::webauthn::SIGN_COUNT_RANGE]);
    Ok(AssertionFacts {
        credential,
        sign_count: u32::from_be_bytes(counter),
    })
}

/// The browser's assertion, as the page posts it: unpadded base64url of the
/// raw credential ID, authenticator data, `clientDataJSON` and DER
/// signature.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MainnetAssertionWire {
    /// The credential's raw ID.
    pub credential_id_b64url: String,
    /// The authenticator data.
    pub authenticator_data_b64url: String,
    /// The `clientDataJSON` bytes.
    pub client_data_json_b64url: String,
    /// The DER ECDSA signature.
    pub signature_der_b64url: String,
}

impl std::fmt::Debug for MainnetAssertionWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MainnetAssertionWire")
            .finish_non_exhaustive()
    }
}

impl MainnetAssertionWire {
    /// Decodes the fields within their bounds and normalizes the signature to
    /// its compact low-S form.
    ///
    /// Each encoded length is checked before decoding, and noncanonical or
    /// padded base64url refuses.
    ///
    /// # Errors
    ///
    /// `approval.presence_invalid` for any field out of bounds, not canonical,
    /// or a signature that is not strict DER.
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
            MAINNET_AUTHENTICATOR_DATA_BYTES,
            MAINNET_AUTHENTICATOR_DATA_BYTES,
        )?;
        let client_data_json = field(
            &self.client_data_json_b64url,
            1,
            MAINNET_CLIENT_DATA_JSON_MAX_BYTES,
        )?;
        let der = field(
            &self.signature_der_b64url,
            MAINNET_SIGNATURE_DER_MIN_BYTES,
            MAINNET_SIGNATURE_DER_MAX_BYTES,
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

// ─────────────────────────────────────────────────────────────────────────────
// Issue
// ─────────────────────────────────────────────────────────────────────────────

/// What a page passes to `navigator.credentials.get`.
///
/// Informational only: the verifier checks the assertion against the
/// challenge it holds and never reads these values back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct MainnetPresenceOptions {
    /// The challenge, canonical base64url.
    pub challenge: String,
    /// The consent request ID the assertion POST names.
    pub request_id: String,
    /// The relying-party ID the policy selects: [`MAINNET_APPROVAL_RP_ID`],
    /// or the host of the signed origin.
    pub rp_id: String,
    /// The signed policy's credential IDs, canonical base64url.
    pub allow_credentials: Vec<String>,
    /// The ceremony timeout, in milliseconds.
    pub timeout_ms: u32,
    /// When the challenge expires, in Unix milliseconds.
    pub expires_at_unix_ms: u64,
}

/// One outstanding presence challenge: the consent snapshot it binds, the
/// random value, the request ID, the RP ID, the expected origin, the intent
/// and listener it binds, and both deadlines.
///
/// Only [`issue_mainnet_intent_presence`] constructs one, also on behalf of
/// [`issue_mainnet_presence`], and only [`verify_mainnet_presence`] consumes
/// it. It cannot be cloned or serialized, so a challenge verifies at most
/// once and cannot be recovered from a browser, a disk file, or its inputs.
pub struct PendingMainnetPresence {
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

impl std::fmt::Debug for PendingMainnetPresence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingMainnetPresence")
            .field("profile_name", &self.profile_name)
            .field("request_id", &self.request_id)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .finish_non_exhaustive()
    }
}

impl PendingMainnetPresence {
    /// The options a page passes to the authenticator.
    #[must_use]
    pub fn options(&self) -> MainnetPresenceOptions {
        let credentials = self
            .policy
            .mainnet()
            .map(|body| body.approval_credentials.as_slice())
            .unwrap_or_default();
        MainnetPresenceOptions {
            challenge: URL_SAFE_NO_PAD.encode(self.challenge),
            request_id: self.request_id.clone(),
            rp_id: self.rp_id.clone(),
            allow_credentials: credentials
                .iter()
                .map(MainnetApprovalCredential::credential_id_b64url)
                .collect(),
            timeout_ms: u32::try_from(self.expires_at_unix_ms - self.issued_at_unix_ms)
                .unwrap_or(u32::MAX),
            expires_at_unix_ms: self.expires_at_unix_ms,
        }
    }

    /// The consent request ID.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// The approval nonce of the challenged entry.
    #[must_use]
    pub fn approval_nonce(&self) -> &str {
        &self.entry.approval_nonce
    }

    /// The expected origin the challenge binds.
    #[must_use]
    pub fn expected_origin(&self) -> &str {
        &self.expected_origin
    }

    /// Whether the challenge is still live at `now_ms` on both clocks.
    #[must_use]
    pub fn is_live(&self, now_ms: u64, now: Instant) -> bool {
        now < self.deadline && self.issued_at_unix_ms <= now_ms && now_ms < self.expires_at_unix_ms
    }
}

/// The identity a signed-origin listener serves under: the digest of the
/// verified policy it started with and that policy's certificate pin.
///
/// Only [`ListenerIdentity::capture`] constructs one, from a verified policy
/// with `approval_origin`, so an identity always names a signed origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerIdentity {
    policy_digest: [u8; 32],
    cert_spki_sha256: [u8; 32],
}

impl ListenerIdentity {
    /// Captures the identity of `policy`: its digest and its signed
    /// certificate pin.
    ///
    /// # Errors
    ///
    /// `approval.presence_policy_unavailable` for an unchecked, unprotected or
    /// mismatched policy scope, a missing protected section or `approval_origin`,
    /// or an unpaired origin or pin.
    pub fn capture(policy: &VerifiedPolicy) -> Result<Self, WalletError> {
        let scope = policy
            .checked_requirements()
            .ok_or_else(policy_unavailable)?;
        let body = policy.mainnet().ok_or_else(policy_unavailable)?;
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

    /// The BLAKE3 digest of the policy the listener captured.
    #[must_use]
    pub fn policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }

    /// The signed SHA-256 of the served leaf certificate's SPKI DER.
    #[must_use]
    pub fn cert_spki_sha256(&self) -> [u8; 32] {
        self.cert_spki_sha256
    }
}

/// The listener a ceremony runs on, which selects its expected origin.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum PresenceListener<'a> {
    /// A loopback listener with the expected origin
    /// `http://localhost:<port>`, under a policy without `approval_origin`.
    Loopback(&'a str),
    /// The HTTPS listener of the signed origin, by the identity it captured
    /// at startup.
    SignedOrigin(&'a ListenerIdentity),
}

/// Issues a presence challenge for `entry` under `policy` at the loopback
/// `expected_origin`.
///
/// [`issue_mainnet_intent_presence`] with a [`PresenceListener::Loopback`]
/// listener and no intent: under a policy without `approval_origin` the
/// challenge has the legacy layout and the receipt version 1. Under a policy
/// with `approval_origin` the ceremony runs only at the signed origin, so
/// this entry point refuses.
///
/// # Errors
///
/// The errors of [`issue_mainnet_intent_presence`].
pub fn issue_mainnet_presence(
    entry: &PendingApproval,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    expected_origin: &str,
    now_ms: u64,
    now: Instant,
) -> Result<PendingMainnetPresence, WalletError> {
    issue_mainnet_intent_presence(
        entry,
        binding,
        policy,
        PresenceListener::Loopback(expected_origin),
        None,
        now_ms,
        now,
    )
}

/// Issues a presence challenge for `entry` under `policy` on `listener`,
/// binding `intent` when one is given.
///
/// Requires a supported `binding`, a checked protected `policy` whose section names the
/// binding's actual chain and profile and lists credentials, and a live and unattested
/// `entry` of a supported kind. An `intent` must name the binding's chain and
/// the entry's record kind. A loopback listener requires a policy without
/// `approval_origin` and an `expected_origin` of the form
/// `http://localhost:<port>`. A signed-origin listener requires a policy with
/// `approval_origin` whose digest and pin equal the listener's identity; its
/// expected origin is the signed origin and its RP ID the origin's host. A
/// ceremony with an intent or at a signed origin uses the intent layout and
/// writes receipt version 2; every other uses the legacy layout and version 1.
/// The challenge lives for the shorter of 120 seconds and the entry's remaining
/// life, on the monotonic and the wall clock alike.
///
/// # Errors
///
/// - `approval.binding_mismatch` for an unsupported binding chain.
/// - `approval.presence_policy_unavailable` for a policy without a protected
///   section for the binding's profile and chain, without protected scope or credentials, or with an
///   unpaired origin or pin.
/// - `approval.listener_policy_stale` for a listener identity whose policy
///   digest or pin differs from `policy`.
/// - `approval.presence_invalid` for a loopback origin of another shape or
///   under a signed origin, and for an intent of another chain or record
///   kind.
/// - `approval.expired`, `approval.already_attested` for the entry's state.
/// - The errors of [`mainnet_consent_subject`].
pub fn issue_mainnet_intent_presence(
    entry: &PendingApproval,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    listener: PresenceListener<'_>,
    intent: Option<&ClassicIntent>,
    now_ms: u64,
    now: Instant,
) -> Result<PendingMainnetPresence, WalletError> {
    let body = super::presence_policy::require_policy_scope(policy, binding)?;
    let site = PresenceSite::of(body)?;
    let fields = pending_signed_fields(entry);
    if !intent_describes(fields, binding, intent) {
        return Err(presence_invalid());
    }
    let (expected_origin, listener) = match (listener, site) {
        (PresenceListener::Loopback(origin), PresenceSite::Loopback)
            if is_mainnet_presence_origin(origin) =>
        {
            (origin, None)
        }
        (PresenceListener::Loopback(_), _) => return Err(presence_invalid()),
        // The version 2 policy digest covers the signed pin; the pin
        // comparison restates that binding.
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
    let subject = mainnet_consent_subject(entry, binding)?;
    // `now_ms < entry.expires_at_unix_ms` was checked above, so the remaining
    // lifetime is strictly positive and `now_ms + ttl <= entry.expires_at_unix_ms`.
    let ttl = MAINNET_PRESENCE_CHALLENGE_TTL_MS.min(entry.expires_at_unix_ms - now_ms);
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
    let challenge = mainnet_presence_challenge(&ChallengeFacts {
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
    Ok(PendingMainnetPresence {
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

// ─────────────────────────────────────────────────────────────────────────────
// Verify
// ─────────────────────────────────────────────────────────────────────────────

/// A verified protected presence: an assertion with UP and UV from a signed
/// credential, over the challenge of one consent snapshot.
///
/// [`verify_mainnet_presence`] is its only producer. Surfaces read the
/// request ID and the credential fingerprint; the attester consumes it,
/// with the canonical intent the challenge bound, when it bound one.
pub struct VerifiedMainnetPresence {
    entry: PendingApproval,
    profile_name: String,
    chain_id: String,
    policy: VerifiedPolicy,
    receipt: MainnetPresenceReceipt,
    intent: Option<ClassicIntent>,
    deadline: Instant,
    credential_fingerprint: String,
    facts: AssertionFacts,
}

impl std::fmt::Debug for VerifiedMainnetPresence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedMainnetPresence")
            .field("profile_name", &self.profile_name)
            .field("request_id", &self.receipt.request_id)
            .field("credential_fingerprint", &self.credential_fingerprint)
            .finish_non_exhaustive()
    }
}

/// The parts of a verified presence the attester consumes.
pub(super) struct VerifiedPresenceParts {
    pub(super) entry: PendingApproval,
    pub(super) profile_name: String,
    pub(super) chain_id: String,
    pub(super) policy: VerifiedPolicy,
    pub(super) receipt: MainnetPresenceReceipt,
    pub(super) intent: Option<ClassicIntent>,
    pub(super) deadline: Instant,
}

impl VerifiedMainnetPresence {
    /// The policy credential whose key verifies this assertion.
    #[must_use]
    pub fn credential(&self) -> &MainnetApprovalCredential {
        &self.facts.credential
    }

    /// The signature counter from the verified authenticator data.
    #[must_use]
    pub fn sign_count(&self) -> u32 {
        self.facts.sign_count
    }

    /// The consent request ID of the ceremony.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.receipt.request_id
    }

    /// The fingerprint of the credential that signed, as
    /// [`MainnetApprovalCredential::fingerprint`] renders it.
    #[must_use]
    pub fn credential_fingerprint(&self) -> &str {
        &self.credential_fingerprint
    }

    /// The approval nonce of the consented entry.
    #[must_use]
    pub fn approval_nonce(&self) -> &str {
        &self.entry.approval_nonce
    }

    /// The canonical unpadded base64url credential ID of the assertion.
    #[must_use]
    pub fn credential_id_b64url(&self) -> String {
        self.receipt.credential_id_b64url()
    }

    /// Rechecks a signed-origin rejection against the locked entry and current verified policy.
    ///
    /// Applies only to signed-origin ceremonies. The caller holds the pending-store
    /// and audit-writer locks through the rejection row and tombstone. Both challenge
    /// deadlines must remain live.
    ///
    /// # Errors
    ///
    /// Refuses loopback receipts with `approval.presence_invalid`, and returns the
    /// approval path's binding, entry, listener, policy, assertion, and deadline
    /// refusals before any rejection row or tombstone.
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

/// Verifies that a signed-origin listener's captured policy digest and
/// certificate pin still match `policy`.
pub(super) fn verify_listener_policy_current(
    policy: &VerifiedPolicy,
    pin: [u8; 32],
    listener_digest: [u8; 32],
) -> Result<(), WalletError> {
    let current_pin = policy
        .mainnet()
        .and_then(|body| body.approval_cert_spki_sha256);
    if listener_digest != policy.digest() || current_pin != Some(pin) {
        return Err(listener_policy_stale());
    }
    Ok(())
}

/// Verifies that a presence ceremony is still within both its monotonic and
/// wall-clock bounds.
pub(super) fn check_presence_deadline(
    receipt: &MainnetPresenceReceipt,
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

/// Verifies `assertion` against the challenge `pending` holds, consuming it.
///
/// The challenge must be live on both clocks at `now_ms` and `now`; a wall
/// clock earlier than issuance refuses. The assertion is then checked as the
/// module documents, under the key the challenged policy signs for its
/// credential ID.
///
/// # Errors
///
/// `approval.presence_expired` outside the challenge's life, and
/// `approval.presence_invalid` for every assertion defect.
pub fn verify_mainnet_presence(
    pending: PendingMainnetPresence,
    assertion: AssertionInput,
    now_ms: u64,
    now: Instant,
) -> Result<VerifiedMainnetPresence, WalletError> {
    if !pending.is_live(now_ms, now) {
        return Err(presence_expired());
    }
    let facts = check_assertion(
        &pending.policy,
        &pending.challenge,
        &pending.expected_origin,
        &assertion,
    )?;
    let receipt = MainnetPresenceReceipt {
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
    Ok(VerifiedMainnetPresence {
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

// ─────────────────────────────────────────────────────────────────────────────
// Receipt
// ─────────────────────────────────────────────────────────────────────────────

/// The record of one verified ceremony, stored with the version 5 or 6
/// attestation it is bound into.
///
/// Version 1 records a legacy-layout ceremony at a loopback origin. Version
/// 2 records an intent-layout ceremony; at an HTTPS origin it also carries
/// the certificate pin and the listener's policy digest. It keeps the raw
/// assertion, so the commit witness verifies the signature again. Counters,
/// UP and UV are read from the signed authenticator data, never from a
/// separate field. Decoding checks every field's shape and bounds; `Debug`
/// shows no assertion bytes.
#[derive(Clone)]
pub struct MainnetPresenceReceipt {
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

impl PartialEq for MainnetPresenceReceipt {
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

impl Eq for MainnetPresenceReceipt {}

impl std::fmt::Debug for MainnetPresenceReceipt {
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

impl MainnetPresenceReceipt {
    /// The receipt version: [`MAINNET_PRESENCE_RECEIPT_VERSION`] or
    /// [`MAINNET_PRESENCE_RECEIPT_VERSION_2`].
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The consent request ID.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// The signed policy sequence the ceremony bound.
    #[must_use]
    pub fn policy_sequence(&self) -> i64 {
        self.policy_sequence
    }

    /// The lowercase hex BLAKE3 digest of the policy the ceremony bound.
    #[must_use]
    pub fn policy_digest_hex(&self) -> &str {
        &self.policy_digest_hex
    }

    /// The lowercase hex owner key of the policy the ceremony bound.
    #[must_use]
    pub fn policy_owner_hex(&self) -> &str {
        &self.policy_owner_hex
    }

    /// The origin the challenge bound.
    #[must_use]
    pub fn expected_origin(&self) -> &str {
        &self.expected_origin
    }

    /// The lowercase hex certificate pin the challenge bound, present exactly
    /// for a version 2 receipt at an HTTPS origin.
    #[must_use]
    pub fn cert_spki_sha256_hex(&self) -> Option<&str> {
        self.cert_spki_sha256.as_deref()
    }

    /// The lowercase hex digest of the policy the listener captured, present
    /// exactly beside [`Self::cert_spki_sha256_hex`].
    #[must_use]
    pub fn listener_policy_digest_hex(&self) -> Option<&str> {
        self.listener_policy_digest.as_deref()
    }

    /// When the challenge was issued, in Unix milliseconds.
    #[must_use]
    pub fn issued_at_unix_ms(&self) -> u64 {
        self.issued_at_unix_ms
    }

    /// When the challenge expired, in Unix milliseconds.
    #[must_use]
    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }

    /// When the assertion was verified, in Unix milliseconds.
    #[must_use]
    pub fn verified_at_unix_ms(&self) -> u64 {
        self.verified_at_unix_ms
    }

    /// The canonical base64url ID of the credential that signed.
    #[must_use]
    pub fn credential_id_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.assertion.credential_id)
    }

    /// Whether every field has its shape: a canonical UUIDv4 request ID, a
    /// canonical 32-byte random value, a lowercase hex policy digest and
    /// owner, an assertion within the mainnet bounds, and the origin and
    /// identity fields of the version.
    ///
    /// Version 1 has a loopback origin and no identity fields. Version 2 has
    /// either a loopback origin and no identity fields, or an HTTPS origin
    /// with both a lowercase hex certificate pin and a listener policy
    /// digest. The check is of shape only: whether the policy admits the
    /// origin and the identity is decided at verification.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        let identity = match (&self.cert_spki_sha256, &self.listener_policy_digest) {
            (None, None) => false,
            (Some(pin), Some(digest)) if is_lower_hex32(pin) && is_lower_hex32(digest) => true,
            _ => return false,
        };
        let origin = match self.version {
            MAINNET_PRESENCE_RECEIPT_VERSION => {
                !identity && is_mainnet_presence_origin(&self.expected_origin)
            }
            MAINNET_PRESENCE_RECEIPT_VERSION_2 if identity => {
                is_https_origin_shape(&self.expected_origin)
            }
            MAINNET_PRESENCE_RECEIPT_VERSION_2 => is_mainnet_presence_origin(&self.expected_origin),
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
            && is_lower_hex32(&self.policy_digest_hex)
            && is_lower_hex32(&self.policy_owner_hex)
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
        decode_lower_hex32(&self.policy_digest_hex)
    }

    fn policy_owner(&self) -> Option<[u8; 32]> {
        decode_lower_hex32(&self.policy_owner_hex)
    }

    /// The decoded certificate pin and listener policy digest, when present.
    pub(super) fn identity(&self) -> Option<([u8; 32], [u8; 32])> {
        Some((
            decode_lower_hex32(self.cert_spki_sha256.as_deref()?)?,
            decode_lower_hex32(self.listener_policy_digest.as_deref()?)?,
        ))
    }

    /// Whether the receipt names `policy`: its sequence, digest and owner.
    #[must_use]
    pub fn names_policy(&self, policy: &VerifiedPolicy) -> bool {
        self.policy_sequence == policy.sequence()
            && self.policy_digest() == Some(policy.digest())
            && self.policy_owner() == Some(policy.owner())
    }

    /// The receipt digest a version 5 or 6 attestation binds.
    ///
    /// SHA-256 of `b"stellar-agent-mainnet-presence-receipt:v1"` followed by
    /// `u32(version)`, `lp(request_id)`, the 32 decoded random bytes,
    /// `i64(policy_sequence)`, the 32 decoded policy digest bytes, the 32
    /// decoded owner bytes, `lp(expected_origin)`, for version 2 only the
    /// identity tag, `u64(issued)`, `u64(expires)`, `u64(verified)`, then
    /// `lp` of the raw credential ID, authenticator data, `clientDataJSON`
    /// and compact signature. The identity tag is `0x00` without identity
    /// fields and `0x01` followed by the 32 decoded pin bytes and the 32
    /// decoded listener policy digest bytes with them. All integers are big
    /// endian; no TOML or JSON enters the digest.
    ///
    /// `None` for a receipt that is not well formed.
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
        if self.version == MAINNET_PRESENCE_RECEIPT_VERSION_2 {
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

    /// Recomputes the challenge over the retained entry and optional intent digest.
    ///
    /// The layout, the RP ID and the pin are those `policy` and the digest
    /// select, never the receipt's version, so a receipt verifies only after
    /// its version is checked against that selection.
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
        mainnet_presence_challenge(&ChallengeFacts {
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

/// Decodes a string without copying an overlong field into its receipt.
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

/// Decodes an optional string bounded by [`RECEIPT_HEX_MAX_BYTES`] without
/// copying an overlong value.
///
/// Accepts any string within the byte bound; [`MainnetPresenceReceipt`]'s
/// `Deserialize` implementation enforces lowercase hex through
/// [`MainnetPresenceReceipt::is_well_formed`].
fn bounded_optional_hex<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct Hex(#[serde(deserialize_with = "bounded_string::<_, RECEIPT_HEX_MAX_BYTES>")] String);
    Ok(Option::<Hex>::deserialize(deserializer)?.map(|hex| hex.0))
}

/// Decodes at most the field's byte bound, without trusting a size hint.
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

/// The on-disk receipt. Unknown fields refuse.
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

/// The on-disk assertion of a receipt. Unknown fields refuse.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssertionWireDisk {
    #[serde(deserialize_with = "bounded_bytes::<_, CREDENTIAL_ID_MAX_BYTES>")]
    credential_id: Vec<u8>,
    #[serde(deserialize_with = "bounded_bytes::<_, MAINNET_AUTHENTICATOR_DATA_BYTES>")]
    authenticator_data: Vec<u8>,
    #[serde(deserialize_with = "bounded_bytes::<_, MAINNET_CLIENT_DATA_JSON_MAX_BYTES>")]
    client_data_json: Vec<u8>,
    #[serde(deserialize_with = "bounded_bytes::<_, RECEIPT_SIGNATURE_BYTES>")]
    signature_compact: Vec<u8>,
}

impl Serialize for MainnetPresenceReceipt {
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

impl<'de> Deserialize<'de> for MainnetPresenceReceipt {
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

// ─────────────────────────────────────────────────────────────────────────────
// Stored verification
// ─────────────────────────────────────────────────────────────────────────────

/// What a stored receipt proves, for the audit row and the witness.
#[derive(Debug, Clone)]
pub(super) struct StoredPresence {
    challenge: [u8; 32],
    pub(super) receipt_digest: [u8; 32],
    rp_id: String,
    facts: AssertionFacts,
}

/// Verifies `receipt` as the consent to `entry` under `policy`, with no
/// intent.
///
/// [`verify_receipt_for_intent`] without an intent, so a receipt whose
/// ceremony bound an intent refuses here.
///
/// # Errors
///
/// The errors of [`verify_receipt_for_intent`].
pub(super) fn verify_receipt(
    entry: &PendingApproval,
    receipt: &MainnetPresenceReceipt,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    now_ms: u64,
) -> Result<StoredPresence, WalletError> {
    verify_receipt_for_intent(entry, receipt, binding, policy, None, now_ms)
}

/// Verifies `receipt` as the consent to `entry` and `intent` under `policy`.
///
/// The receipt version must be the one `policy` and `intent` select: version
/// 1 without an intent under a policy without `approval_origin`, version 2
/// otherwise. Under a signed origin the receipt's certificate pin must be the
/// policy's and its listener policy digest the policy's digest. Then the
/// challenge is recomputed from the receipt, the entry, the binding, the
/// policy and the intent, and the raw assertion is checked under the key
/// `policy` signs for its credential ID, at the RP ID and origin the policy
/// selects. The receipt must name `policy`, its times must satisfy
/// `issued <= verified < challenge_expires`, `challenge_expires <=
/// entry_expires`, `challenge_expires - issued <= 120000` and
/// `verified <= now_ms`. Never returns a live [`VerifiedMainnetPresence`].
///
/// # Errors
///
/// `approval.binding_mismatch` for an unsupported chain, and
/// `approval.presence_policy_unavailable` for absent or mismatched protected scope or a receipt bound to another
/// policy, `approval.presence_invalid` for every other defect, including a
/// policy whose origin and pin are not paired and an intent for another
/// chain or record kind, and the subject errors of [`mainnet_consent_subject`].
pub(super) fn verify_receipt_for_intent(
    entry: &PendingApproval,
    receipt: &MainnetPresenceReceipt,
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
    receipt: &MainnetPresenceReceipt,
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

/// Checks retained consent against its stored canonical digest. This produces
/// receipt facts only; commit callers also compare their independent intent.
pub(super) fn verify_receipt_for_inspection(
    entry: &impl ReceiptEntry,
    receipt: &MainnetPresenceReceipt,
    binding: &AttestationBinding<'_>,
    policy: &VerifiedPolicy,
    intent_digest: Option<&[u8; 32]>,
    now_ms: u64,
) -> Result<StoredPresence, WalletError> {
    verify_receipt_bound(entry, receipt, binding, policy, intent_digest, None, now_ms)
}

fn verify_receipt_bound(
    entry: &impl ReceiptEntry,
    receipt: &MainnetPresenceReceipt,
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
        || window > MAINNET_PRESENCE_CHALLENGE_TTL_MS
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

/// Whether `intent` describes `fields` under `binding`: its chain is the
/// binding's chain and its operation maps to the entry's record kind. An
/// absent intent describes every entry; an entry kind without a classic
/// intent form has no intent.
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

/// The audit object of a verified ceremony: the RP ID the verifying policy
/// selected and the origin the receipt bound.
pub(super) fn presence_audit(
    stored: &StoredPresence,
    receipt: &MainnetPresenceReceipt,
) -> MainnetPresenceAudit {
    MainnetPresenceAudit {
        credential_fingerprint: stored.facts.credential.fingerprint(),
        challenge_sha256_hex: crate::hex::encode(&stored.challenge),
        receipt_sha256_hex: crate::hex::encode(&stored.receipt_digest),
        policy_digest_hex: receipt.policy_digest_hex.clone(),
        policy_sequence: receipt.policy_sequence,
        rp_id: stored.rp_id.clone(),
        webauthn_origin: receipt.expected_origin.clone(),
        // `check_assertion` returns facts only after `webauthn::pre_verify_assertion`
        // refused an assertion without the user-present or the user-verified flag.
        user_present: true,
        user_verified: true,
        sign_count: stored.facts.sign_count,
        verified_at_unix_ms: receipt.verified_at_unix_ms,
    }
}

#[cfg(test)]
#[path = "presence_tests.rs"]
mod tests;
