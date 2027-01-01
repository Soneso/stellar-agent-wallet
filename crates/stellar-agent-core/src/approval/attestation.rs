//! The HMAC-SHA256 attestation of an approval.
//!
//! An attestation proves that a holder of the profile's attestation key
//! recorded this approval for these terms. It does not prove that a person read
//! them. Protected consent adds proof of a user-verified WebAuthn ceremony, see
//! [`super::presence`].
//!
//! # Versions
//!
//! | Version | Covers | Computed by |
//! |---|---|---|
//! | 2 | older toolset grants, verified only | [`AttestationScope::V2`] |
//! | 3 | toolset grants | [`compute_attestation`] |
//! | 4 | standard consent to a pending approval | [`compute_attestation_v4`] |
//! | 5 | protected consent to an envelope text | [`compute_attestation_v5`] |
//! | 6 | protected consent to an intent digest | [`compute_attestation_v6`] |
//!
//! Each version has its own domain tag, so a blob of one version never verifies
//! as another. A standard approval therefore cannot stand for protected consent.
//! The tag also separates this HMAC from every other use of the key. A change of
//! a layout needs a new tag and a new version.
//!
//! # What the fields stop
//!
//! - Profile name and chain: use of the approval under another profile or
//!   network.
//! - Nonce and subject digest: use for another request or transaction.
//! - Process user ID: use by another user of the same host, on Unix and Windows.
//!   Other platforms give each user the same value.
//! - Kind, creation time and expiry, from version 3 on: a longer lifetime or
//!   another kind through an edit of the pending file. That file is not a
//!   security boundary.
//! - Approver, from version 4 on: a remote approval that is recorded as a local
//!   one, or for another credential.
//! - Receipt digest, in versions 5 and 6: another WebAuthn receipt behind the
//!   same approval.
//!
//! # Encoding
//!
//! Each function documents its layout. `lp(x)` is the byte length of `x` as a
//! big-endian `u32`, followed by `x`. Text is counted in UTF-8 bytes. The length
//! stops two field lists with moved boundaries from sharing one preimage. A length
//! over `u32::MAX` is written as `u32::MAX`. Tags and 32-byte digests have a fixed
//! length and no prefix.
//!
//! # Key
//!
//! The caller loads the key with [`super::load_attestation_key`], which keeps it
//! in zeroizing memory, and drops it after use. A rotation of the key invalidates
//! each stored attestation. A pending approval without one can still be
//! approved.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{ApprovalFailure, WalletError};
use crate::profile::ProtectionRequirements;

use super::presence::PresenceReceipt;
use super::subject::SubjectKind;

/// The profile and chain that an approval belongs to.
///
/// The profile name is the file stem of the approval store. The CLI and the MCP
/// server must derive both values the same way, or an approval does not verify.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct AttestationBinding<'a> {
    /// Approval store profile name.
    pub profile_name: &'a str,
    /// CAIP-2 chain ID of the profile after its environment overrides.
    pub chain_id: &'a str,
    /// The profile's protection requirements, present only on a binding of
    /// [`Self::for_requirements`]. No attestation covers them.
    requirements: Option<ProtectionRequirements>,
}

impl<'a> AttestationBinding<'a> {
    /// Creates a binding without protection requirements.
    ///
    /// It verifies records and admits protected consent. Standard consent refuses it
    /// and needs [`Self::for_requirements`].
    #[must_use]
    pub fn new(profile_name: &'a str, chain_id: &'a str) -> Self {
        Self {
            profile_name,
            chain_id,
            requirements: None,
        }
    }

    /// Creates the binding of a profile with `requirements`, on their chain.
    ///
    /// Standard consent needs such a binding, and only standard protections admit it.
    #[must_use]
    pub fn for_requirements(profile_name: &'a str, requirements: ProtectionRequirements) -> Self {
        Self {
            profile_name,
            chain_id: requirements.chain().caip2_str(),
            requirements: Some(requirements),
        }
    }

    /// Refuses a binding whose public chain was changed after
    /// [`Self::for_requirements`] took it from the requirements.
    ///
    /// # Errors
    ///
    /// Returns `approval.binding_mismatch`.
    pub(super) fn check_chain(&self) -> Result<(), WalletError> {
        match self.requirements {
            Some(requirements) if requirements.chain().caip2_str() != self.chain_id => {
                Err(super::presence::binding_mismatch())
            }
            _ => Ok(()),
        }
    }

    /// Refuses standard consent unless the profile is known to carry standard
    /// protections.
    ///
    /// # Errors
    ///
    /// Returns the refusal of [`Self::check_chain`], or
    /// `approval.presence_required` for a protected profile and for a binding
    /// without requirements.
    pub(super) fn check_standard_consent(&self) -> Result<(), WalletError> {
        self.check_chain()?;
        match self.requirements {
            Some(requirements) if !requirements.is_protected() => Ok(()),
            _ => Err(WalletError::Approval(ApprovalFailure::PresenceRequired)),
        }
    }
}

type HmacSha256 = Hmac<Sha256>;

/// The layout of older toolset grants, see [`AttestationScope::V2`].
pub const ATTESTATION_VERSION_V2: u32 = 2;

/// The layout of toolset grants, see [`compute_attestation`].
pub const ATTESTATION_VERSION: u32 = 3;

const ATTESTATION_TAG_V2: &[u8] = b"stellar-agent-approval-attestation:v2";

const ATTESTATION_TAG_V3: &[u8] = b"stellar-agent-approval-attestation:v3";

/// The layout of standard consent, see [`compute_attestation_v4`].
pub const PENDING_ATTESTATION_VERSION: u32 = 4;

const ATTESTATION_TAG_V4: &[u8] = b"stellar-agent-approval-attestation:v4";

/// The layout of protected consent to an envelope text, see
/// [`compute_attestation_v5`].
pub const PROTECTED_ATTESTATION_VERSION: u32 = 5;

const ATTESTATION_TAG_V5: &[u8] = b"stellar-agent-approval-attestation:v5";

/// The layout of protected consent to an intent digest, see
/// [`compute_attestation_v6`].
pub const PROTECTED_INTENT_ATTESTATION_VERSION: u32 = 6;

const ATTESTATION_TAG_V6: &[u8] = b"stellar-agent-approval-attestation:v6";

/// Returns the only protected layout that a record of `subject_kind` may use.
#[must_use]
pub fn protected_attestation_version(subject_kind: SubjectKind) -> u32 {
    match subject_kind {
        SubjectKind::EnvelopeText => PROTECTED_ATTESTATION_VERSION,
        SubjectKind::IntentDigest => PROTECTED_INTENT_ATTESTATION_VERSION,
    }
}

const APPROVER_TAG_LOCAL: u8 = 0x00;

const APPROVER_TAG_REMOTE: u8 = 0x01;

const APPROVER_TAG_PROTECTED_PASSKEY: u8 = 0x02;

/// Who approved a pending approval, as its attestation authenticates it.
///
/// The value comes from the identity that the approving surface verified, never
/// from request input.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttestedApprover {
    /// The operator of the wallet host, through the CLI or the loopback inbox.
    Local,
    /// An operator credential that the remote listener authenticated on a
    /// standard profile.
    Remote {
        /// The canonical base64url ID of the verified credential.
        credential_id_b64url: String,
    },
    /// A credential of the owner-signed policy, on a protected profile of either
    /// network.
    ///
    /// The wallet verified its assertion with user presence and user
    /// verification. Only versions 5 and 6 accept this approver.
    MainnetPasskey {
        /// The canonical base64url ID of the credential that signed.
        credential_id_b64url: String,
    },
}

impl AttestedApprover {
    /// Returns whether the credential ID is canonical, so that one credential
    /// has one attested form.
    ///
    /// A remote ID must not be empty. A passkey ID of a protected profile has 16
    /// to 64 bytes.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        match self {
            Self::Local => true,
            Self::Remote {
                credential_id_b64url,
            } => super::presence::decode_canonical_b64url_unbounded(credential_id_b64url).is_some(),
            Self::MainnetPasskey {
                credential_id_b64url,
            } => super::presence::decode_canonical_b64url(
                credential_id_b64url,
                super::presence::CREDENTIAL_ID_MIN_BYTES,
                super::presence::CREDENTIAL_ID_MAX_BYTES,
            )
            .is_some(),
        }
    }
}

impl std::fmt::Debug for AttestedApprover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local => f.write_str("Local"),
            Self::Remote {
                credential_id_b64url,
            } => f
                .debug_struct("Remote")
                .field(
                    "credential_id_b64url",
                    &crate::redact_first5_last5(credential_id_b64url),
                )
                .finish(),
            Self::MainnetPasskey {
                credential_id_b64url,
            } => f
                .debug_struct("MainnetPasskey")
                .field(
                    "credential_id_b64url",
                    &crate::redact_first5_last5(credential_id_b64url),
                )
                .finish(),
        }
    }
}

/// The kind and lifetime that an attestation covers from version 3 on.
///
/// [`super::store::PendingApproval::attested_lifetime`] reads them from the
/// record that the operator approves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttestedLifetime<'a> {
    /// The record's kind name, for example `PaymentSimulated`.
    pub kind: &'a str,
    /// When the record was created, in Unix milliseconds.
    pub created_at_unix_ms: u64,
    /// When the record expires, in Unix milliseconds.
    pub expires_at_unix_ms: u64,
}

impl<'a> AttestedLifetime<'a> {
    /// Creates the value from the fields of an approval record.
    #[must_use]
    pub fn new(kind: &'a str, created_at_unix_ms: u64, expires_at_unix_ms: u64) -> Self {
        Self {
            kind,
            created_at_unix_ms,
            expires_at_unix_ms,
        }
    }
}

/// The layout of a stored attestation, with the facts it adds to version 2.
///
/// Version 2 is version 3 without the kind and the two times, under the tag
/// `stellar-agent-approval-attestation:v2`. A grant without a stored version
/// reads as version 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttestationScope<'a> {
    /// Version 2.
    V2,
    /// Version 3.
    V3(AttestedLifetime<'a>),
    /// Version 4.
    V4(AttestedLifetime<'a>, &'a AttestedApprover),
    /// Version 5.
    V5(
        AttestedLifetime<'a>,
        &'a AttestedApprover,
        &'a PresenceReceipt,
    ),
    /// Version 6.
    V6(
        AttestedLifetime<'a>,
        &'a AttestedApprover,
        &'a PresenceReceipt,
    ),
}

impl<'a> AttestationScope<'a> {
    /// Returns the layout of a toolset grant, or `None` for a version that no
    /// grant uses.
    ///
    /// The caller must treat `None` as an attestation that does not verify. A
    /// pending approval uses [`Self::pending_for_subject`] instead.
    #[must_use]
    pub fn from_version(version: u32, lifetime: AttestedLifetime<'a>) -> Option<Self> {
        match version {
            ATTESTATION_VERSION_V2 => Some(Self::V2),
            ATTESTATION_VERSION => Some(Self::V3(lifetime)),
            _ => None,
        }
    }

    /// [`Self::pending_for_subject`] for a record whose subject is the envelope
    /// text.
    #[must_use]
    pub fn pending(
        version: u32,
        lifetime: AttestedLifetime<'a>,
        approver: Option<&'a AttestedApprover>,
        receipt: Option<&'a PresenceReceipt>,
    ) -> Option<Self> {
        Self::pending_for_subject(
            version,
            lifetime,
            approver,
            receipt,
            SubjectKind::EnvelopeText,
        )
    }

    /// Returns the layout of a pending approval, or `None` for a combination
    /// that no attester records.
    ///
    /// The caller must treat `None` as an attestation that does not verify. The
    /// accepted combinations are:
    ///
    /// - version 4 with a local or remote approver and no receipt, for an
    ///   envelope text
    /// - version 5 with a passkey approver and its receipt, for an envelope text
    /// - version 6 with a passkey approver and its receipt, for an intent digest
    ///
    /// The approver and the receipt must be well formed, and the receipt must
    /// name the approver's credential. A record never falls back to the layout of
    /// another version or subject kind. So an edit of either field in the file
    /// makes the attestation invalid.
    #[must_use]
    pub fn pending_for_subject(
        version: u32,
        lifetime: AttestedLifetime<'a>,
        approver: Option<&'a AttestedApprover>,
        receipt: Option<&'a PresenceReceipt>,
        subject_kind: SubjectKind,
    ) -> Option<Self> {
        let approver = approver.filter(|approver| approver.is_well_formed())?;
        match (version, approver, receipt) {
            (
                PENDING_ATTESTATION_VERSION,
                AttestedApprover::Local | AttestedApprover::Remote { .. },
                None,
            ) if subject_kind == SubjectKind::EnvelopeText => Some(Self::V4(lifetime, approver)),
            (
                PROTECTED_ATTESTATION_VERSION | PROTECTED_INTENT_ATTESTATION_VERSION,
                AttestedApprover::MainnetPasskey {
                    credential_id_b64url,
                },
                Some(receipt),
            ) if version == protected_attestation_version(subject_kind)
                && receipt.is_well_formed()
                && receipt.credential_id_b64url() == *credential_id_b64url =>
            {
                Some(match subject_kind {
                    SubjectKind::EnvelopeText => Self::V5(lifetime, approver, receipt),
                    SubjectKind::IntentDigest => Self::V6(lifetime, approver, receipt),
                })
            }
            _ => None,
        }
    }

    /// Returns the version number of the layout.
    #[must_use]
    pub fn version(&self) -> u32 {
        match self {
            Self::V2 => ATTESTATION_VERSION_V2,
            Self::V3(_) => ATTESTATION_VERSION,
            Self::V4(..) => PENDING_ATTESTATION_VERSION,
            Self::V5(..) => PROTECTED_ATTESTATION_VERSION,
            Self::V6(..) => PROTECTED_INTENT_ATTESTATION_VERSION,
        }
    }
}

/// The domain tag of [`compute_toolset_gate_digest`].
pub const TOOLSET_GATE_DOMAIN_TAG: &[u8] = b"stellar-agent-toolset-grant:v2";

/// Computes the SHA-256 digest of `envelope_xdr_bytes`.
///
/// The digest of a classic approval covers the base64 text of the envelope, not
/// the decoded XDR, see [`super::subject::approval_subject_classic`].
#[must_use]
pub fn envelope_sha256(envelope_xdr_bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(envelope_xdr_bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn update_len_prefixed(hasher: &mut Sha256, field: &str) {
    let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(field.as_bytes());
}

/// Computes the digest that the attestation of a toolset grant binds.
///
/// ```text
/// SHA-256(
///   TOOLSET_GATE_DOMAIN_TAG || lp(toolset_name) || lp(install_id) ||
///   lp(package_version) || lp(package_shasum) || lp(capability) ||
///   lp(destination) || lp(asset) ||
///   i64be(amount_min_stroops) || i64be(amount_max_stroops)
/// )
/// ```
///
/// The destination is bound as stored. An M address and its base G account
/// produce different digests. The asset is `XLM` or `code:issuer`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_toolset_gate_digest(
    toolset_name: &str,
    install_id: &str,
    package_version: &str,
    package_shasum: &str,
    capability: &str,
    destination: &str,
    asset: &str,
    amount_min_stroops: i64,
    amount_max_stroops: i64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();

    hasher.update(TOOLSET_GATE_DOMAIN_TAG);

    for field in [
        toolset_name,
        install_id,
        package_version,
        package_shasum,
        capability,
        destination,
        asset,
    ] {
        update_len_prefixed(&mut hasher, field);
    }

    hasher.update(amount_min_stroops.to_be_bytes());
    hasher.update(amount_max_stroops.to_be_bytes());

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Returns whether `attestation_blob` attests a toolset grant with these terms.
///
/// It is [`verify_attestation`] over [`compute_toolset_gate_digest`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verify_toolset_gate_attestation(
    key: &[u8; 32],
    binding: &AttestationBinding<'_>,
    approval_nonce: &str,
    toolset_name: &str,
    install_id: &str,
    package_version: &str,
    package_shasum: &str,
    capability: &str,
    destination: &str,
    asset: &str,
    amount_min_stroops: i64,
    amount_max_stroops: i64,
    process_uid: &str,
    scope: &AttestationScope<'_>,
    attestation_blob: &[u8; 32],
) -> bool {
    let digest = compute_toolset_gate_digest(
        toolset_name,
        install_id,
        package_version,
        package_shasum,
        capability,
        destination,
        asset,
        amount_min_stroops,
        amount_max_stroops,
    );
    verify_attestation(
        key,
        binding,
        approval_nonce,
        &digest,
        process_uid,
        scope,
        attestation_blob,
    )
}

/// The domain tag of [`compute_trustline_clawback_opt_in_digest`].
pub const TRUSTLINE_CLAWBACK_OPT_IN_DOMAIN_TAG: &[u8] =
    b"stellar-agent-trustline-clawback-opt-in:v1";

/// Computes the digest that the attestation of a trustline clawback opt-in binds.
///
/// ```text
/// SHA-256(
///   TRUSTLINE_CLAWBACK_OPT_IN_DOMAIN_TAG ||
///   lp(network) || lp(code) || lp(issuer)
/// )
/// ```
///
/// `network` is the CAIP-2 chain ID. The opt-in covers this one asset on this one
/// network.
#[must_use]
pub fn compute_trustline_clawback_opt_in_digest(
    network: &str,
    code: &str,
    issuer: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();

    hasher.update(TRUSTLINE_CLAWBACK_OPT_IN_DOMAIN_TAG);

    for field in [network, code, issuer] {
        update_len_prefixed(&mut hasher, field);
    }

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes the version 3 attestation of a toolset grant.
///
/// ```text
/// HMAC-SHA256(key,
///   b"stellar-agent-approval-attestation:v3" ||
///   lp(profile_name) || lp(chain_id) || lp(approval_nonce) ||
///   envelope_sha256 || lp(process_uid) || lp(kind) ||
///   u64be(created_at_unix_ms) || u64be(expires_at_unix_ms)
/// )
/// ```
#[must_use]
pub fn compute_attestation(
    key: &[u8; 32],
    binding: &AttestationBinding<'_>,
    approval_nonce: &str,
    envelope_sha256: &[u8; 32],
    process_uid: &str,
    lifetime: &AttestedLifetime<'_>,
) -> [u8; 32] {
    compute_with_scope(
        key,
        binding,
        approval_nonce,
        envelope_sha256,
        process_uid,
        &AttestationScope::V3(*lifetime),
    )
}

/// Computes the version 4 attestation of standard consent.
///
/// The layout is version 3's under the tag
/// `stellar-agent-approval-attestation:v4`, followed by the approver: `0x00` for
/// a local one, or `0x01 || lp(credential_id_b64url)` for a remote one.
///
/// The credential ID is attested in its base64url text form.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::approval::attestation::{
///     AttestationScope, AttestedApprover, AttestedLifetime, compute_attestation_v4,
///     verify_attestation,
/// };
///
/// let key = [0x42u8; 32];
/// let binding = stellar_agent_core::approval::AttestationBinding::new("default",
/// "stellar:testnet");
/// let lifetime = AttestedLifetime::new("PaymentSimulated", 0, 60_000);
/// let approver = AttestedApprover::Local;
/// let blob = compute_attestation_v4(&key, &binding, "n", &[1u8; 32], "1000", &lifetime,
/// &approver);
/// assert!(verify_attestation(&key, &binding, "n", &[1u8; 32], "1000",
/// &AttestationScope::V4(lifetime, &approver), &blob));
/// // The same blob does not verify as a version 3 attestation.
/// assert!(!verify_attestation(&key, &binding, "n", &[1u8; 32], "1000",
/// &AttestationScope::V3(lifetime), &blob));
/// ```
#[must_use]
pub fn compute_attestation_v4(
    key: &[u8; 32],
    binding: &AttestationBinding<'_>,
    approval_nonce: &str,
    envelope_sha256: &[u8; 32],
    process_uid: &str,
    lifetime: &AttestedLifetime<'_>,
    approver: &AttestedApprover,
) -> [u8; 32] {
    compute_with_scope(
        key,
        binding,
        approval_nonce,
        envelope_sha256,
        process_uid,
        &AttestationScope::V4(*lifetime, approver),
    )
}

/// Computes the version 5 attestation of protected consent to an envelope text.
///
/// The layout is version 4's under the tag
/// `stellar-agent-approval-attestation:v5`. The approver is
/// `0x02 || lp(credential_id_b64url)`, and the 32 bytes of
/// [`PresenceReceipt::digest`] follow it.
#[must_use]
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct field of the attested preimage"
)]
pub fn compute_attestation_v5(
    key: &[u8; 32],
    binding: &AttestationBinding<'_>,
    approval_nonce: &str,
    envelope_sha256: &[u8; 32],
    process_uid: &str,
    lifetime: &AttestedLifetime<'_>,
    approver: &AttestedApprover,
    receipt: &PresenceReceipt,
) -> [u8; 32] {
    compute_with_scope(
        key,
        binding,
        approval_nonce,
        envelope_sha256,
        process_uid,
        &AttestationScope::V5(*lifetime, approver, receipt),
    )
}

/// Computes the version 6 attestation of protected consent to a canonical intent.
///
/// The layout is version 5's under the tag
/// `stellar-agent-approval-attestation:v6`, with the intent digest in place of
/// the envelope digest.
#[must_use]
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct field of the attested preimage"
)]
pub fn compute_attestation_v6(
    key: &[u8; 32],
    binding: &AttestationBinding<'_>,
    approval_nonce: &str,
    intent_digest: &[u8; 32],
    process_uid: &str,
    lifetime: &AttestedLifetime<'_>,
    approver: &AttestedApprover,
    receipt: &PresenceReceipt,
) -> [u8; 32] {
    compute_with_scope(
        key,
        binding,
        approval_nonce,
        intent_digest,
        process_uid,
        &AttestationScope::V6(*lifetime, approver, receipt),
    )
}

fn compute_with_scope(
    key: &[u8; 32],
    binding: &AttestationBinding<'_>,
    approval_nonce: &str,
    envelope_sha256: &[u8; 32],
    process_uid: &str,
    scope: &AttestationScope<'_>,
) -> [u8; 32] {
    #[allow(
        clippy::expect_used,
        reason = "HMAC accepts keys of any length; HmacSha256::new_from_slice is infallible"
    )]
    let mut mac = HmacSha256::new_from_slice(key.as_ref())
        .expect("HmacSha256 key initialisation with 32-byte array is infallible");

    let length_prefixed = |mac: &mut HmacSha256, bytes: &[u8]| {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        mac.update(&len.to_be_bytes());
        mac.update(bytes);
    };

    mac.update(match scope {
        AttestationScope::V2 => ATTESTATION_TAG_V2,
        AttestationScope::V3(_) => ATTESTATION_TAG_V3,
        AttestationScope::V4(..) => ATTESTATION_TAG_V4,
        AttestationScope::V5(..) => ATTESTATION_TAG_V5,
        AttestationScope::V6(..) => ATTESTATION_TAG_V6,
    });
    length_prefixed(&mut mac, binding.profile_name.as_bytes());
    length_prefixed(&mut mac, binding.chain_id.as_bytes());
    length_prefixed(&mut mac, approval_nonce.as_bytes());
    mac.update(envelope_sha256);
    length_prefixed(&mut mac, process_uid.as_bytes());
    if let AttestationScope::V3(lifetime)
    | AttestationScope::V4(lifetime, _)
    | AttestationScope::V5(lifetime, ..)
    | AttestationScope::V6(lifetime, ..) = scope
    {
        length_prefixed(&mut mac, lifetime.kind.as_bytes());
        mac.update(&lifetime.created_at_unix_ms.to_be_bytes());
        mac.update(&lifetime.expires_at_unix_ms.to_be_bytes());
    }
    if let AttestationScope::V4(_, approver)
    | AttestationScope::V5(_, approver, _)
    | AttestationScope::V6(_, approver, _) = scope
    {
        match approver {
            AttestedApprover::Local => mac.update(&[APPROVER_TAG_LOCAL]),
            AttestedApprover::Remote {
                credential_id_b64url,
            } => {
                mac.update(&[APPROVER_TAG_REMOTE]);
                length_prefixed(&mut mac, credential_id_b64url.as_bytes());
            }
            AttestedApprover::MainnetPasskey {
                credential_id_b64url,
            } => {
                mac.update(&[APPROVER_TAG_PROTECTED_PASSKEY]);
                length_prefixed(&mut mac, credential_id_b64url.as_bytes());
            }
        }
    }
    if let AttestationScope::V5(_, _, receipt) | AttestationScope::V6(_, _, receipt) = scope {
        // A malformed receipt has no digest. The single byte keeps its blob
        // different from that of any 32-byte digest.
        match receipt.digest() {
            Some(digest) => mac.update(&digest),
            None => mac.update(&[0xff]),
        }
    }

    let mut out = [0u8; 32];
    out.copy_from_slice(mac.finalize().into_bytes().as_slice());
    out
}

/// Returns whether `attestation_blob` is the attestation of these inputs under
/// the layout of `scope`.
///
/// The comparison takes constant time, so its duration reveals nothing about the
/// expected blob. The caller passes the scope that the record stores, see
/// [`super::store::PendingApproval::attestation_scope`].
///
/// # Examples
///
/// ```
/// use stellar_agent_core::approval::attestation::{
///     AttestationScope, AttestedLifetime, compute_attestation, verify_attestation,
/// };
///
/// let key = [0x42u8; 32];
/// let env_hash = [0x01u8; 32];
/// let binding = stellar_agent_core::approval::AttestationBinding::new("default",
/// "stellar:testnet");
/// let lifetime = AttestedLifetime::new("PaymentSimulated", 0, 60_000);
/// let blob = compute_attestation(&key, &binding, "my-nonce", &env_hash, "1000", &lifetime);
/// let scope = AttestationScope::V3(lifetime);
/// assert!(verify_attestation(&key, &binding, "my-nonce", &env_hash, "1000", &scope, &blob));
/// // Wrong key returns false.
/// let wrong_key = [0xffu8; 32];
/// assert!(!verify_attestation(&wrong_key, &binding, "my-nonce", &env_hash, "1000", &scope,
/// &blob));
/// // A longer stored lifetime returns false.
/// let stretched = AttestationScope::V3(AttestedLifetime::new("PaymentSimulated", 0, 120_000));
/// assert!(!verify_attestation(&key, &binding, "my-nonce", &env_hash, "1000", &stretched, &blob));
/// ```
#[must_use]
pub fn verify_attestation(
    key: &[u8; 32],
    binding: &AttestationBinding<'_>,
    approval_nonce: &str,
    envelope_sha256: &[u8; 32],
    process_uid: &str,
    scope: &AttestationScope<'_>,
    attestation_blob: &[u8; 32],
) -> bool {
    let expected = compute_with_scope(
        key,
        binding,
        approval_nonce,
        envelope_sha256,
        process_uid,
        scope,
    );
    expected.ct_eq(attestation_blob).into()
}

// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;

    /// The kind and lifetime the version 3 tests attest.
    const LIFETIME: AttestedLifetime<'static> = AttestedLifetime {
        kind: "PaymentSimulated",
        created_at_unix_ms: 1_000,
        expires_at_unix_ms: 61_000,
    };

    fn v3(
        key: &[u8; 32],
        binding: &AttestationBinding<'_>,
        nonce: &str,
        digest: &[u8; 32],
        uid: &str,
    ) -> [u8; 32] {
        compute_attestation(key, binding, nonce, digest, uid, &LIFETIME)
    }

    fn verify3(
        key: &[u8; 32],
        binding: &AttestationBinding<'_>,
        nonce: &str,
        digest: &[u8; 32],
        uid: &str,
        blob: &[u8; 32],
    ) -> bool {
        verify_attestation(
            key,
            binding,
            nonce,
            digest,
            uid,
            &AttestationScope::V3(LIFETIME),
            blob,
        )
    }

    // ── KAT (known-answer test) ──────────────────────────────────────────────

    /// The producer computes version 3, whose vector is computed
    /// independently from the documented layout.
    #[test]
    fn compute_attestation_known_answer_v3() {
        let result = v3(
            &[0x42; 32],
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "test-nonce",
            &[0x01; 32],
            "1000",
        );
        let actual: String = result.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            actual,
            "d7602ceb2823a7091ad49c9f34441eff659ee84b3dfffcbc9373e519332f8b14"
        );
    }

    /// A version 2 blob from the earlier producer still verifies under the
    /// version 2 scope, and not under version 3.
    #[test]
    fn a_version_2_blob_verifies_under_its_own_scope_only() {
        let binding = crate::approval::AttestationBinding::new("default", "stellar:testnet");
        let blob: [u8; 32] = crate::hex::decode_hex32(
            "eb90c7b47bafc0f5cc69786042755460f544f79b8c6b4e8874d5cc9fa87edabf",
        )
        .unwrap();
        assert!(verify_attestation(
            &[0x42; 32],
            &binding,
            "test-nonce",
            &[0x01; 32],
            "1000",
            &AttestationScope::V2,
            &blob,
        ));
        assert!(!verify3(
            &[0x42; 32],
            &binding,
            "test-nonce",
            &[0x01; 32],
            "1000",
            &blob,
        ));
        let current = v3(&[0x42; 32], &binding, "test-nonce", &[0x01; 32], "1000");
        assert!(!verify_attestation(
            &[0x42; 32],
            &binding,
            "test-nonce",
            &[0x01; 32],
            "1000",
            &AttestationScope::V2,
            &current,
        ));
        assert_eq!(AttestationScope::V2.version(), 2);
        assert_eq!(AttestationScope::V3(LIFETIME).version(), 3);
    }

    /// A version 3 blob fails when the stored kind, creation time, or expiry
    /// differs from the attested one.
    #[test]
    fn version_3_binds_the_kind_and_the_lifetime() {
        let binding = crate::approval::AttestationBinding::new("default", "stellar:mainnet");
        let blob = v3(&[0x42; 32], &binding, "nonce", &[0x01; 32], "1000");
        assert!(verify3(
            &[0x42; 32],
            &binding,
            "nonce",
            &[0x01; 32],
            "1000",
            &blob
        ));
        for changed in [
            AttestedLifetime::new("ClaimSimulated", 1_000, 61_000),
            AttestedLifetime::new("PaymentSimulated", 1_001, 61_000),
            AttestedLifetime::new("PaymentSimulated", 1_000, 61_001),
        ] {
            assert!(
                !verify_attestation(
                    &[0x42; 32],
                    &binding,
                    "nonce",
                    &[0x01; 32],
                    "1000",
                    &AttestationScope::V3(changed),
                    &blob,
                ),
                "{changed:?}"
            );
        }
    }

    #[test]
    fn compute_attestation_utf8_length_prefixes_count_bytes() {
        let binding = AttestationBinding::new("trésor", "stellar:網");
        let key = [0x42; 32];
        let digest = [0x01; 32];
        let mut preimage = b"stellar-agent-approval-attestation:v3".to_vec();
        preimage.extend_from_slice(&7_u32.to_be_bytes());
        preimage.extend_from_slice(binding.profile_name.as_bytes());
        preimage.extend_from_slice(&11_u32.to_be_bytes());
        preimage.extend_from_slice(binding.chain_id.as_bytes());
        preimage.extend_from_slice(&10_u32.to_be_bytes());
        preimage.extend_from_slice(b"test-nonce");
        preimage.extend_from_slice(&digest);
        preimage.extend_from_slice(&4_u32.to_be_bytes());
        preimage.extend_from_slice(b"1000");
        preimage.extend_from_slice(&16_u32.to_be_bytes());
        preimage.extend_from_slice(b"PaymentSimulated");
        preimage.extend_from_slice(&1_000_u64.to_be_bytes());
        preimage.extend_from_slice(&61_000_u64.to_be_bytes());
        assert_eq!(
            u32::from_be_bytes(preimage[37..41].try_into().unwrap()) as usize,
            binding.profile_name.len()
        );
        assert_eq!(
            u32::from_be_bytes(preimage[48..52].try_into().unwrap()) as usize,
            binding.chain_id.len()
        );
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
        mac.update(&preimage);
        let expected: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(
            v3(&key, &binding, "test-nonce", &digest, "1000"),
            expected,
            "the HMAC must use UTF-8 byte-length prefixes"
        );
    }

    // ── Round-trip (compute → verify) ───────────────────────────────────────

    #[test]
    fn compute_then_verify_succeeds() {
        let key = [0x42u8; 32];
        let env_hash = [0xabu8; 32];
        let blob = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "my-approval-nonce",
            &env_hash,
            "500",
        );
        assert!(
            verify3(
                &key,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
                "my-approval-nonce",
                &env_hash,
                "500",
                &blob
            ),
            "round-trip verify must succeed"
        );
    }

    // ── Tamper detection ─────────────────────────────────────────────────────

    #[test]
    fn tamper_nonce_fails_verify() {
        let key = [0x42u8; 32];
        let env_hash = [0xabu8; 32];
        let blob = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "original-nonce",
            &env_hash,
            "500",
        );
        assert!(
            !verify3(
                &key,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
                "tampered-nonce",
                &env_hash,
                "500",
                &blob
            ),
            "tampered nonce must fail verify"
        );
    }

    #[test]
    fn tamper_envelope_hash_fails_verify() {
        let key = [0x42u8; 32];
        let env_hash = [0xabu8; 32];
        let blob = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "nonce",
            &env_hash,
            "500",
        );
        let mut tampered_hash = env_hash;
        tampered_hash[0] ^= 0xff;
        assert!(
            !verify3(
                &key,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
                "nonce",
                &tampered_hash,
                "500",
                &blob
            ),
            "tampered envelope hash must fail verify"
        );
    }

    #[test]
    fn tamper_user_id_fails_verify() {
        let key = [0x42u8; 32];
        let env_hash = [0xabu8; 32];
        let blob = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "nonce",
            &env_hash,
            "1000",
        );
        assert!(
            !verify3(
                &key,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
                "nonce",
                &env_hash,
                "9999",
                &blob
            ),
            "tampered process_uid must fail verify"
        );
    }

    #[test]
    fn tamper_blob_byte_fails_verify() {
        let key = [0x42u8; 32];
        let env_hash = [0xabu8; 32];
        let mut blob = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "nonce",
            &env_hash,
            "1000",
        );
        blob[0] ^= 0xff;
        assert!(
            !verify3(
                &key,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
                "nonce",
                &env_hash,
                "1000",
                &blob
            ),
            "bit-flipped blob must fail verify"
        );
    }

    // ── Cross-key isolation ──────────────────────────────────────────────────

    #[test]
    fn different_key_fails_verify() {
        let key1 = [0x11u8; 32];
        let key2 = [0x22u8; 32];
        let env_hash = [0xabu8; 32];
        let blob = v3(
            &key1,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "nonce",
            &env_hash,
            "1000",
        );
        assert!(
            !verify3(
                &key2,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
                "nonce",
                &env_hash,
                "1000",
                &blob
            ),
            "different key must fail verify"
        );
    }

    // ── Boundary-collision defence ───────────────────────────────────────────

    #[test]
    fn no_boundary_collision_nonce_uid() {
        let key = [0x55u8; 32];
        let env_hash = [0x00u8; 32];
        let blob1 = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "ab",
            &env_hash,
            "cd",
        );
        let blob2 = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "abc",
            &env_hash,
            "d",
        );
        assert_ne!(
            blob1, blob2,
            "length-prefix separators must prevent boundary collisions"
        );
    }

    // ── Determinism ──────────────────────────────────────────────────────────

    #[test]
    fn compute_attestation_is_deterministic() {
        let key = [0x99u8; 32];
        let env_hash = [0x77u8; 32];
        let b1 = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "same-nonce",
            &env_hash,
            "42",
        );
        let b2 = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "same-nonce",
            &env_hash,
            "42",
        );
        assert_eq!(b1, b2, "compute_attestation must be deterministic");
    }

    // ── envelope_sha256 ──────────────────────────────────────────────────────

    #[test]
    fn envelope_sha256_is_32_bytes() {
        let hash = envelope_sha256(b"fake-xdr-bytes");
        assert_eq!(hash.len(), 32);
    }

    #[test]
    fn envelope_sha256_differs_on_different_input() {
        let h1 = envelope_sha256(b"xdr1");
        let h2 = envelope_sha256(b"xdr2");
        assert_ne!(h1, h2);
    }

    #[test]
    fn envelope_sha256_is_deterministic() {
        let h1 = envelope_sha256(b"xdr");
        let h2 = envelope_sha256(b"xdr");
        assert_eq!(h1, h2);
    }

    // ── verify_attestation: constant-time path exercised ────────────────────

    #[test]
    fn verify_attestation_constant_time_path_reachable() {
        let key = [0x33u8; 32];
        let env_hash = [0xddu8; 32];
        let blob = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "n",
            &env_hash,
            "u",
        );
        assert!(verify3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "n",
            &env_hash,
            "u",
            &blob
        ));
        let wrong = [0u8; 32];
        assert!(!verify3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "n",
            &env_hash,
            "u",
            &wrong
        ));
    }

    #[test]
    fn compute_toolset_gate_digest_known_answer() {
        let digest = compute_toolset_gate_digest(
            "test-toolset",
            &"a".repeat(32),
            "1.0.0",
            &"d".repeat(64),
            "sign-payment",
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "XLM",
            0,
            10_000_000,
        );
        // SHA-256 of the v2 domain, seven u32-length-prefixed strings and two i64 bounds.
        assert_eq!(
            crate::hex::encode(&digest),
            "dccd9eda4dc17ccc1f28dd15165fa04ff5931d9ece9b35ec5bd65688ead35010"
        );
    }

    /// The digest binds an M destination's exact bytes, which differ from the
    /// digest of its base G account. Both values come from an independent
    /// SHA-256 calculation over the documented preimage.
    #[test]
    fn the_gate_digest_binds_exact_m_and_g_destination_bytes() {
        let digest = |destination: &str| {
            crate::hex::encode(&compute_toolset_gate_digest(
                "test-toolset",
                &"a".repeat(32),
                "1.0.0",
                &"d".repeat(64),
                "sign-payment",
                destination,
                "XLM",
                0,
                10_000_000,
            ))
        };
        assert_eq!(
            digest("MAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQD7777777777776QNE"),
            "8837f5ba829b123362376492620c9a32163b265dcd8791e8ba80877b26cb16ca"
        );
        assert_eq!(
            digest("GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H"),
            "b7c855357f5088be7166c4f522d50e5080501b1ebcba6f972e36fdc3f85f126d"
        );
    }

    #[test]
    fn the_gate_digest_covers_the_install_identity() {
        let digest = |identity: &str, version: &str, shasum: &str| {
            compute_toolset_gate_digest(
                "test-toolset",
                identity,
                version,
                shasum,
                "sign-payment",
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "XLM",
                0,
                10_000_000,
            )
        };
        let base = digest(&"a".repeat(32), "1.0.0", &"d".repeat(64));
        assert_ne!(base, digest(&"b".repeat(32), "1.0.0", &"d".repeat(64)));
        assert_ne!(base, digest(&"a".repeat(32), "1.0.1", &"d".repeat(64)));
        assert_ne!(base, digest(&"a".repeat(32), "1.0.0", &"e".repeat(64)));
    }

    // ── Toolset-gate boundary-collision defence ─────────────────────────────────

    #[test]
    fn toolset_gate_digest_no_boundary_collision_toolset_cap() {
        // toolset="ab" cap="cd" must differ from toolset="a" cap="bcd" (length prefixes).
        const DEST_G: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let d1 = compute_toolset_gate_digest(
            "ab",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "cd",
            DEST_G,
            "XLM",
            0,
            1_000_000,
        );
        let d2 = compute_toolset_gate_digest(
            "a",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "bcd",
            DEST_G,
            "XLM",
            0,
            1_000_000,
        );
        assert_ne!(
            d1, d2,
            "boundary collision detected in toolset_name/capability fields"
        );
    }

    // ── verify_toolset_gate_attestation round-trip ──────────────────────────────

    #[test]
    fn verify_toolset_gate_attestation_round_trip() {
        const DEST_G: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let key = [0x77u8; 32];
        let digest = compute_toolset_gate_digest(
            "my-toolset",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sign-payment",
            DEST_G,
            "XLM",
            0,
            5_000_000,
        );
        let blob = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "gate-nonce",
            &digest,
            "1234",
        );

        assert!(
            verify_toolset_gate_attestation(
                &key,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
                "gate-nonce",
                "my-toolset",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "1.0.0",
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                "sign-payment",
                DEST_G,
                "XLM",
                0,
                5_000_000,
                "1234",
                &AttestationScope::V3(LIFETIME),
                &blob,
            ),
            "round-trip verify_toolset_gate_attestation must succeed"
        );
    }

    #[test]
    fn verify_toolset_gate_attestation_wrong_toolset_fails() {
        const DEST_G: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let key = [0x77u8; 32];
        let digest = compute_toolset_gate_digest(
            "my-toolset",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sign-payment",
            DEST_G,
            "XLM",
            0,
            5_000_000,
        );
        let blob = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "gate-nonce",
            &digest,
            "1234",
        );

        assert!(
            !verify_toolset_gate_attestation(
                &key,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
                "gate-nonce",
                "other-toolset", // tampered
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "1.0.0",
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                "sign-payment",
                DEST_G,
                "XLM",
                0,
                5_000_000,
                "1234",
                &AttestationScope::V3(LIFETIME),
                &blob,
            ),
            "tampered toolset_name must fail verification"
        );
    }

    #[test]
    fn verify_toolset_gate_attestation_wrong_amount_fails() {
        const DEST_G: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let key = [0x77u8; 32];
        let digest = compute_toolset_gate_digest(
            "my-toolset",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sign-payment",
            DEST_G,
            "XLM",
            0,
            5_000_000,
        );
        let blob = v3(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            "gate-nonce",
            &digest,
            "1234",
        );

        assert!(
            !verify_toolset_gate_attestation(
                &key,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
                "gate-nonce",
                "my-toolset",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "1.0.0",
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                "sign-payment",
                DEST_G,
                "XLM",
                0,
                9_999_999, // tampered amount_max
                "1234",
                &AttestationScope::V3(LIFETIME),
                &blob,
            ),
            "tampered amount_max_stroops must fail verification"
        );
    }

    #[test]
    fn attestation_differs_per_profile_name() {
        let a = AttestationBinding::new("a", "stellar:testnet");
        let b = AttestationBinding::new("b", "stellar:testnet");
        let blob = v3(&[0x42; 32], &a, "nonce", &[1; 32], "1000");
        assert_ne!(blob, v3(&[0x42; 32], &b, "nonce", &[1; 32], "1000"));
        assert!(!verify3(&[0x42; 32], &b, "nonce", &[1; 32], "1000", &blob));
    }

    #[test]
    fn attestation_differs_per_chain_id() {
        let testnet = AttestationBinding::new("a", "stellar:testnet");
        let mainnet = AttestationBinding::new("a", "stellar:mainnet");
        for (mint, verify) in [(testnet, mainnet), (mainnet, testnet)] {
            let blob = v3(&[0x42; 32], &mint, "nonce", &[1; 32], "1000");
            assert_ne!(blob, v3(&[0x42; 32], &verify, "nonce", &[1; 32], "1000"));
            assert!(!verify3(
                &[0x42; 32],
                &verify,
                "nonce",
                &[1; 32],
                "1000",
                &blob
            ));
        }
    }

    #[test]
    fn v1_layout_blob_does_not_verify() {
        let mut mac = HmacSha256::new_from_slice(&[0x42; 32]).unwrap();
        mac.update(&10_u32.to_be_bytes());
        mac.update(b"test-nonce");
        mac.update(&[1; 32]);
        mac.update(&4_u32.to_be_bytes());
        mac.update(b"1000");
        let blob: [u8; 32] = mac.finalize().into_bytes().into();
        assert!(!verify3(
            &[0x42; 32],
            &AttestationBinding::new("default", "stellar:testnet"),
            "test-nonce",
            &[1; 32],
            "1000",
            &blob
        ));
    }

    /// A version 4 blob verifies only for the approver it names: another
    /// credential ID, the local operator in place of a remote credential,
    /// and a record without its approver each refuse.
    #[test]
    fn remote_attestation_authenticates_approver() {
        let binding = AttestationBinding::new("default", "stellar:mainnet");
        let remote = |id: &str| AttestedApprover::Remote {
            credential_id_b64url: id.to_owned(),
        };
        let approver = remote("AAECAw");
        let blob = compute_attestation_v4(
            &[0x42; 32],
            &binding,
            "nonce",
            &[1; 32],
            "1000",
            &LIFETIME,
            &approver,
        );
        let verifies = |scope: Option<AttestationScope<'_>>| {
            scope.is_some_and(|scope| {
                verify_attestation(
                    &[0x42; 32],
                    &binding,
                    "nonce",
                    &[1; 32],
                    "1000",
                    &scope,
                    &blob,
                )
            })
        };
        assert!(verifies(AttestationScope::pending(
            PENDING_ATTESTATION_VERSION,
            LIFETIME,
            Some(&approver),
            None
        )));
        let other = remote("AAECBA");
        assert!(!verifies(AttestationScope::pending(
            PENDING_ATTESTATION_VERSION,
            LIFETIME,
            Some(&other),
            None
        )));
        assert!(!verifies(AttestationScope::pending(
            PENDING_ATTESTATION_VERSION,
            LIFETIME,
            Some(&AttestedApprover::Local),
            None
        )));
        assert!(
            AttestationScope::pending(PENDING_ATTESTATION_VERSION, LIFETIME, None, None).is_none()
        );
        assert!(!verifies(Some(AttestationScope::V3(LIFETIME))));
        assert!(!verifies(Some(AttestationScope::V2)));

        let local = compute_attestation_v4(
            &[0x42; 32],
            &binding,
            "nonce",
            &[1; 32],
            "1000",
            &LIFETIME,
            &AttestedApprover::Local,
        );
        assert_ne!(local, blob);
    }

    /// Only version 4 with a well-formed approver selects a pending layout.
    #[test]
    fn pending_layout_is_version_4_with_a_well_formed_approver() {
        let local = AttestedApprover::Local;
        for version in [
            0,
            1,
            ATTESTATION_VERSION_V2,
            ATTESTATION_VERSION,
            PROTECTED_ATTESTATION_VERSION,
        ] {
            assert!(AttestationScope::pending(version, LIFETIME, Some(&local), None).is_none());
        }
        assert_eq!(
            AttestationScope::pending(PENDING_ATTESTATION_VERSION, LIFETIME, Some(&local), None)
                .unwrap()
                .version(),
            4
        );
        for id in ["", "AAECAw==", "AAECA+", "AAECAx", "A"] {
            let malformed = AttestedApprover::Remote {
                credential_id_b64url: id.to_owned(),
            };
            assert!(!malformed.is_well_formed(), "{id}");
            assert!(
                AttestationScope::pending(
                    PENDING_ATTESTATION_VERSION,
                    LIFETIME,
                    Some(&malformed),
                    None
                )
                .is_none()
            );
        }
        let debug = format!(
            "{:?}",
            AttestedApprover::Remote {
                credential_id_b64url: "BwcHBwcHBwcHBwcHBwcHBw".to_owned()
            }
        );
        assert!(!debug.contains("BwcHBwcHBwcHBwcHBwcHBw"), "{debug}");
        assert!(AttestationScope::from_version(PENDING_ATTESTATION_VERSION, LIFETIME).is_none());
        assert!(AttestationScope::from_version(PROTECTED_ATTESTATION_VERSION, LIFETIME).is_none());

        // A mainnet passkey approver never selects version 4, and the
        // well-formedness rule bounds its ID to 16 to 64 bytes.
        let passkey = AttestedApprover::MainnetPasskey {
            credential_id_b64url: "BwcHBwcHBwcHBwcHBwcHBw".to_owned(),
        };
        assert!(passkey.is_well_formed());
        assert!(
            AttestationScope::pending(PENDING_ATTESTATION_VERSION, LIFETIME, Some(&passkey), None)
                .is_none()
        );
        assert!(
            AttestationScope::pending(
                PROTECTED_ATTESTATION_VERSION,
                LIFETIME,
                Some(&passkey),
                None
            )
            .is_none()
        );
        for id in ["AAECAw", "", "BwcHBwcHBwcHBwcHBwcHBw=="] {
            assert!(
                !AttestedApprover::MainnetPasskey {
                    credential_id_b64url: id.to_owned()
                }
                .is_well_formed(),
                "{id}"
            );
        }
        let debug = format!("{passkey:?}");
        assert!(!debug.contains("BwcHBwcHBwcHBwcHBwcHBw"), "{debug}");
    }

    /// The subject kind selects exactly one mainnet layout: version 5 for
    /// the envelope text and version 6 for the intent digest. A crossed pair
    /// selects nothing, and neither blob verifies as the other.
    #[test]
    fn subject_kind_selects_one_layout_without_fallback() {
        let receipt = super::super::fixtures::fixed_presence_receipt(1_000);
        let passkey = AttestedApprover::MainnetPasskey {
            credential_id_b64url: receipt.credential_id_b64url(),
        };
        let select = |version, kind| {
            AttestationScope::pending_for_subject(
                version,
                LIFETIME,
                Some(&passkey),
                Some(&receipt),
                kind,
            )
        };
        assert_eq!(
            select(PROTECTED_ATTESTATION_VERSION, SubjectKind::EnvelopeText),
            Some(AttestationScope::V5(LIFETIME, &passkey, &receipt))
        );
        assert_eq!(
            select(
                PROTECTED_INTENT_ATTESTATION_VERSION,
                SubjectKind::IntentDigest
            ),
            Some(AttestationScope::V6(LIFETIME, &passkey, &receipt))
        );
        assert_eq!(
            select(PROTECTED_ATTESTATION_VERSION, SubjectKind::IntentDigest),
            None
        );
        assert_eq!(
            select(
                PROTECTED_INTENT_ATTESTATION_VERSION,
                SubjectKind::EnvelopeText
            ),
            None
        );
        for version in [
            0,
            1,
            ATTESTATION_VERSION_V2,
            ATTESTATION_VERSION,
            PENDING_ATTESTATION_VERSION,
            7,
        ] {
            assert_eq!(
                select(version, SubjectKind::IntentDigest),
                None,
                "{version}"
            );
        }
        let local = AttestedApprover::Local;
        assert!(
            AttestationScope::pending_for_subject(
                PENDING_ATTESTATION_VERSION,
                LIFETIME,
                Some(&local),
                None,
                SubjectKind::EnvelopeText
            )
            .is_some()
        );
        assert!(
            AttestationScope::pending_for_subject(
                PENDING_ATTESTATION_VERSION,
                LIFETIME,
                Some(&local),
                None,
                SubjectKind::IntentDigest
            )
            .is_none()
        );
        assert!(
            AttestationScope::pending_for_subject(
                PROTECTED_INTENT_ATTESTATION_VERSION,
                LIFETIME,
                Some(&local),
                None,
                SubjectKind::IntentDigest
            )
            .is_none()
        );
        assert_eq!(
            AttestationScope::pending(
                PROTECTED_ATTESTATION_VERSION,
                LIFETIME,
                Some(&passkey),
                Some(&receipt)
            ),
            select(PROTECTED_ATTESTATION_VERSION, SubjectKind::EnvelopeText)
        );
        assert_eq!(
            AttestationScope::pending(
                PROTECTED_INTENT_ATTESTATION_VERSION,
                LIFETIME,
                Some(&passkey),
                Some(&receipt)
            ),
            None
        );
        assert_eq!(
            select(
                PROTECTED_INTENT_ATTESTATION_VERSION,
                SubjectKind::IntentDigest
            )
            .unwrap()
            .version(),
            PROTECTED_INTENT_ATTESTATION_VERSION
        );
        assert_eq!(protected_attestation_version(SubjectKind::EnvelopeText), 5);
        assert_eq!(protected_attestation_version(SubjectKind::IntentDigest), 6);

        let key = [0x42; 32];
        let binding = AttestationBinding::new("main", "stellar:mainnet");
        let subject = [0x11; 32];
        let v5 = compute_attestation_v5(
            &key, &binding, "n", &subject, "1000", &LIFETIME, &passkey, &receipt,
        );
        let v6 = compute_attestation_v6(
            &key, &binding, "n", &subject, "1000", &LIFETIME, &passkey, &receipt,
        );
        assert_ne!(v5, v6);
        let as_v5 = AttestationScope::V5(LIFETIME, &passkey, &receipt);
        let as_v6 = AttestationScope::V6(LIFETIME, &passkey, &receipt);
        assert!(verify_attestation(
            &key, &binding, "n", &subject, "1000", &as_v5, &v5
        ));
        assert!(verify_attestation(
            &key, &binding, "n", &subject, "1000", &as_v6, &v6
        ));
        assert!(!verify_attestation(
            &key, &binding, "n", &subject, "1000", &as_v6, &v5
        ));
        assert!(!verify_attestation(
            &key, &binding, "n", &subject, "1000", &as_v5, &v6
        ));
    }

    /// The version 4 layout of a local and a remote approval is frozen.
    #[test]
    fn version_4_known_answers_are_unchanged() {
        let binding = AttestationBinding::new("default", "stellar:testnet");
        let local = compute_attestation_v4(
            &[0x42; 32],
            &binding,
            "nonce",
            &[1; 32],
            "1000",
            &LIFETIME,
            &AttestedApprover::Local,
        );
        let remote = compute_attestation_v4(
            &[0x42; 32],
            &binding,
            "nonce",
            &[1; 32],
            "1000",
            &LIFETIME,
            &AttestedApprover::Remote {
                credential_id_b64url: "AAECAw".to_owned(),
            },
        );
        assert_eq!(
            crate::hex::encode(&local),
            "638a4456b01167ffd03cf0f474ec9e4560189c9cd2250f8a2fb1b8cc14250682"
        );
        assert_eq!(
            crate::hex::encode(&remote),
            "f92567fa7d210f4c11467319bf9d5d36d4e6b3309fb1bd55421899f877a0d223"
        );
    }
}
