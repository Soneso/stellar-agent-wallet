//! The sealed proof that an operator approved one subject on a protected
//! profile.
//!
//! A producer returns an [`ApprovalWitness`] only after it verified the
//! attestation, the passkey receipt, the current owner-signed policy and the
//! clocks. The record comes from the pending store, or from the durable
//! [`ApprovalFacts`] the caller read. The witness fields are private, so no
//! other crate can build or change one:
//!
//! ```compile_fail,E0451
//! use stellar_agent_core::approval::witness::ApprovalWitness;
//! fn forge(p: ApprovalWitness) -> ApprovalWitness { ApprovalWitness { ..p } }
//! ```
//!
//! The import alone compiles:
//!
//! ```
//! use stellar_agent_core::approval::witness::ApprovalWitness;
//! fn need(_: Option<ApprovalWitness>) {}
//! need(None);
//! ```
//!
//! A witness cannot be serialized, decoded, defaulted or cloned either:
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::witness::ApprovalWitness;
//! fn need<T: serde::Serialize>() {}
//! need::<ApprovalWitness>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::witness::ApprovalWitness;
//! fn need<T: serde::de::DeserializeOwned>() {}
//! need::<ApprovalWitness>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::witness::ApprovalWitness;
//! fn need<T: Default>() {}
//! need::<ApprovalWitness>();
//! ```
//!
//! ```compile_fail,E0277
//! use stellar_agent_core::approval::witness::ApprovalWitness;
//! fn need<T: Clone>() {}
//! need::<ApprovalWitness>();
//! ```
//!
//! # Only a passkey consent counts
//!
//! The record must carry a passkey approver and its receipt under version 5 or
//! 6. Version 5 belongs to [`SubjectKind::EnvelopeText`], version 6 to
//! [`SubjectKind::IntentDigest`]. A version 4 approval is no proof, however
//! genuine its HMAC: a process of the same user or the remote allowlist can
//! produce one.
//!
//! # Clocks
//!
//! An envelope approval must be used inside its signed lifetime. A durable
//! envelope record adds the execution bound of its consent. An intent approval
//! follows [`intent_clocks`]: the waiting time bounds the consent, and the
//! execution window bounds the use. All inputs are signed, so a restart or a
//! retry cannot extend either.
//!
//! # The current policy decides
//!
//! Each call reads the owner-signed policy again without advancing its pin, or
//! through the caller's [`super::presence_policy::PolicyAdmission`]. It must be
//! the policy the caller authorizes under and the policy the receipt names. The
//! stored assertion must verify again under the key that policy lists for the
//! credential. A removed credential, a newly signed policy or an unsigned edit
//! therefore ends the approval.
//!
//! # Lock order
//!
//! A producer that reads the pending store holds its lock before it takes the
//! policy-state lock. It releases the policy-state lock before the assertion is
//! verified. With an admission it takes no policy-state lock.

use super::attest::load_attestation_key_bytes;
mod durable;
use super::attestation::{AttestationBinding, AttestationScope, verify_attestation};
use super::intent::ClassicIntent;
#[cfg(test)]
use super::presence::MAINNET_CHAIN_ID;
use super::presence_policy::{CurrentPresencePolicy, PresenceApprovalAuthority};
use super::store::{ApprovalKind, PendingApproval, PendingApprovalStore};
use super::subject::{SubjectKind, approval_subject_classic};
use crate::error::{ApprovalFailure, WalletError};
use crate::policy::Decision;
use crate::profile::caip2::Caip2;
use crate::profile::owner_key::OwnerKeyContext;
use crate::profile::schema::Profile;
use crate::protected::decision::{AuthorityScope, ProtectedDecision};
use crate::protected::fact::{FACT_LABEL_APPROVAL, FactDigest};
use crate::protected::verified_policy::VerifiedPolicy;
pub use durable::{
    ApprovalConsentFacts, ApprovalDisposition, ApprovalFacts, ApprovalPayloadFacts,
    ApprovalRecordFacts, approval_operation_matches, verify_durable_approval,
    verify_durable_intent_approval,
};

/// The approval kinds that can prove a protected consent.
///
/// Classic kinds bind the envelope text or the canonical intent. An x402
/// payment binds [`super::subject::verified_x402_subject`] and no intent. Every
/// other pending kind refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApprovedKind {
    /// An `X402Payment` record.
    X402Payment,
    /// A `PaymentSimulated` record, which also covers account creation and
    /// contract payments.
    Payment,
    /// A `ClaimSimulated` record.
    Claim,
    /// A `TrustlineSimulated` record.
    Trustline,
}

impl ApprovedKind {
    /// The kind's byte in [`ApprovalWitness::fact_digest`].
    #[must_use]
    pub fn tag(self) -> u8 {
        match self {
            Self::Payment => 1,
            Self::Claim => 2,
            Self::Trustline => 3,
            Self::X402Payment => 4,
        }
    }

    /// The name of the pending kind, as attestations and audit rows carry it.
    #[must_use]
    pub fn kind_name(self) -> &'static str {
        match self {
            Self::Payment => "PaymentSimulated",
            Self::Claim => "ClaimSimulated",
            Self::Trustline => "TrustlineSimulated",
            Self::X402Payment => "X402Payment",
        }
    }
}

/// What the caller is about to authorize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalExpectation {
    /// The kind the action needs.
    pub kind: ApprovedKind,
    /// The subject computed from the action, never read from the record.
    pub subject: [u8; 32],
}

/// Proof that a verified passkey consent approves [`Self::subject`].
///
/// The module documentation states what every producer verified. The proof does
/// not mark the approval as used: the authorization that takes it enforces
/// single use.
///
/// No field is readable or writable outside this crate except through the
/// methods:
/// ```compile_fail,E0616
/// use stellar_agent_core::approval::witness::ApprovalWitness;
/// fn inspect(p: &ApprovalWitness) { let _ = &p.profile; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::approval::witness::ApprovalWitness;
/// fn inspect(p: &ApprovalWitness) { let _ = &p.chain; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::approval::witness::ApprovalWitness;
/// fn inspect(p: &ApprovalWitness) { let _ = &p.nonce; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::approval::witness::ApprovalWitness;
/// fn inspect(p: &ApprovalWitness) { let _ = &p.kind; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::approval::witness::ApprovalWitness;
/// fn inspect(p: &ApprovalWitness) { let _ = &p.subject; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::approval::witness::ApprovalWitness;
/// fn inspect(p: &ApprovalWitness) { let _ = &p.created_at_ms; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::approval::witness::ApprovalWitness;
/// fn inspect(p: &ApprovalWitness) { let _ = &p.expires_at_ms; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::approval::witness::ApprovalWitness;
/// fn inspect(p: &ApprovalWitness) { let _ = &p.subject_kind; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::approval::witness::ApprovalWitness;
/// fn inspect(p: &ApprovalWitness) { let _ = &p.consent_at_ms; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_core::approval::witness::ApprovalWitness;
/// fn inspect(p: &ApprovalWitness) { let _ = &p.execution_expires_at_ms; }
/// ```
pub struct ApprovalWitness {
    profile: String,
    chain: Caip2,
    nonce: String,
    kind: ApprovedKind,
    subject: [u8; 32],
    created_at_ms: u64,
    expires_at_ms: u64,
    presence_receipt_digest: [u8; 32],
    policy_digest: [u8; 32],
    subject_kind: SubjectKind,
    consent_at_ms: u64,
    execution_expires_at_ms: u64,
    challenge_subject: Option<[u8; 32]>,
}

/// The longest time between consent and execution of an intent approval, in
/// milliseconds. A shorter approval lifetime shortens it.
pub const APPROVAL_EXECUTION_MAX_MS: u64 = 900_000;

impl std::fmt::Debug for ApprovalWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalWitness")
            .field("profile", &self.profile)
            .field("chain", &self.chain.caip2_str())
            .field("kind", &self.kind)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("subject_kind", &self.subject_kind)
            .field("consent_at_ms", &self.consent_at_ms)
            .field("execution_expires_at_ms", &self.execution_expires_at_ms)
            .finish_non_exhaustive()
    }
}

impl ApprovalWitness {
    /// The profile the approval belongs to.
    #[must_use]
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// The chain the approval belongs to.
    #[must_use]
    pub fn chain(&self) -> Caip2 {
        self.chain
    }

    /// The approval nonce.
    #[must_use]
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// The approved kind.
    #[must_use]
    pub fn kind(&self) -> ApprovedKind {
        self.kind
    }

    /// The approved subject.
    #[must_use]
    pub fn subject(&self) -> [u8; 32] {
        self.subject
    }

    /// When the approval was created, in Unix milliseconds. The attestation
    /// binds it.
    #[must_use]
    pub fn created_at_ms(&self) -> u64 {
        self.created_at_ms
    }

    /// First time after the waiting window, in Unix milliseconds. The
    /// attestation binds it.
    #[must_use]
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// How [`Self::subject`] names the transaction.
    #[must_use]
    pub fn subject_kind(&self) -> SubjectKind {
        self.subject_kind
    }

    /// For an intent approval, the envelope subject whose passkey challenge was
    /// signed. The durable record retains it to verify the receipt again.
    /// `None` for an envelope approval.
    #[must_use]
    pub fn challenge_subject(&self) -> Option<[u8; 32]> {
        self.challenge_subject
    }

    /// When the passkey receipt was verified, in Unix milliseconds.
    #[must_use]
    pub fn consent_at_ms(&self) -> u64 {
        self.consent_at_ms
    }

    /// First time at which execution must refuse, in Unix milliseconds.
    ///
    /// For a pending envelope approval this is [`Self::expires_at_ms`]. A
    /// durable envelope approval also applies the bound its consent retained.
    /// An intent approval applies [`intent_clocks`].
    #[must_use]
    pub fn execution_expires_at_ms(&self) -> u64 {
        self.execution_expires_at_ms
    }

    /// The digest of the passkey receipt.
    #[must_use]
    pub fn presence_receipt_digest(&self) -> [u8; 32] {
        self.presence_receipt_digest
    }

    /// The BLAKE3 digest of the owner-signed policy the approval was verified
    /// under.
    #[must_use]
    pub fn policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }

    /// The digest that binds this approval into an authorization.
    ///
    /// The domain label comes first, then the length-prefixed profile, CAIP-2
    /// chain and nonce. The kind tag, the subject and the creation and expiry
    /// times as big-endian `u64` follow. The receipt and policy digests end it.
    #[must_use]
    pub fn fact_digest(&self) -> [u8; 32] {
        let mut digest = FactDigest::new(FACT_LABEL_APPROVAL);
        digest
            .bytes(self.profile.as_bytes())
            .bytes(self.chain.caip2_str().as_bytes())
            .bytes(self.nonce.as_bytes())
            .tag(self.kind.tag())
            .fixed(&self.subject)
            .u64(self.created_at_ms)
            .u64(self.expires_at_ms)
            .fixed(&self.presence_receipt_digest)
            .fixed(&self.policy_digest);
        digest.finish()
    }
}

fn invalid(detail: &str) -> WalletError {
    WalletError::Approval(ApprovalFailure::AttestationInvalid {
        detail: detail.to_owned(),
    })
}

/// Verifies the pending envelope approval `nonce` for `expected` under
/// `policy`.
///
/// Each check refuses before the next:
///
/// 1. A payment recovery binding, if any, agrees with the record and was not
///    decided or recorded as expired. This step reads no clock.
/// 2. `profile` requires protected consent.
/// 3. The record exists and its stored destination has the canonical form. A
///    contract payment is on the profile's chain and matches its stored summary.
///    A classic envelope matches its stored digest and decodes as its kind.
/// 4. The record is neither rejected nor consumed, has the expected kind and
///    binds the envelope text.
/// 5. It stores version 5 with a passkey approver and a receipt of the same
///    credential.
/// 6. The subject recomputed from the record is `expected.subject`.
/// 7. `attestation` verifies over the record. The key is refused when it is or
///    may be the owner public key.
/// 8. `now_ms` is inside the signed lifetime.
/// 9. The current owner-signed policy is `policy`.
/// 10. The receipt names `policy`, and its assertion verifies again under that
///     policy's key.
///
/// A caller that allows a shorter lifetime compares it with
/// [`ApprovalWitness::created_at_ms`] and [`ApprovalWitness::expires_at_ms`].
///
/// # Errors
///
/// - `approval.not_found`, `approval.rejected`, `approval.consumed`,
///   `approval.wrong_kind` or `approval.entry_inconsistent` for the record.
/// - `approval.binding_mismatch` for a standard profile, or a contract payment
///   on another chain.
/// - `approval.presence_required` when step 5 fails.
/// - `approval.attestation_invalid` for another subject, an x402 invocation
///   that does not match its digest, or an attestation that does not verify.
/// - `approval.expired` outside the lifetime.
/// - `approval.presence_policy_unavailable` when the current policy cannot be
///   loaded or is not `policy`, or the receipt names another policy.
/// - `approval.presence_policy_busy` while another process holds the policy
///   state.
/// - `approval.presence_invalid` for a receipt that does not verify again.
/// - The errors of the recovery check and of the attestation key.
#[allow(
    clippy::too_many_arguments,
    reason = "the producer takes each input it does not derive itself"
)]
pub fn verify_approval(
    pending: &PendingApprovalStore,
    profile: &Profile,
    profile_name: &str,
    nonce: &str,
    attestation: &[u8; 32],
    expected: &ApprovalExpectation,
    policy: &VerifiedPolicy,
    now_ms: u64,
) -> Result<ApprovalWitness, WalletError> {
    verify_approval_with(
        pending,
        profile,
        profile_name,
        nonce,
        attestation,
        expected,
        policy,
        now_ms,
        |name| PresenceApprovalAuthority::for_profile(name)?.load_current_compare_only(),
    )
}

/// [`verify_approval`] for a caller that holds `admission`. The current policy
/// is read through the admission, so no policy-state lock is taken.
///
/// # Errors
///
/// The errors of [`verify_approval`], without `approval.presence_policy_busy`.
#[allow(
    clippy::too_many_arguments,
    reason = "the producer takes each input it does not derive itself"
)]
pub fn verify_approval_admitted(
    pending: &PendingApprovalStore,
    profile: &Profile,
    profile_name: &str,
    nonce: &str,
    attestation: &[u8; 32],
    expected: &ApprovalExpectation,
    policy: &VerifiedPolicy,
    now_ms: u64,
    admission: &super::presence_policy::PolicyAdmission,
) -> Result<ApprovalWitness, WalletError> {
    verify_approval_with(
        pending,
        profile,
        profile_name,
        nonce,
        attestation,
        expected,
        policy,
        now_ms,
        |name| PresenceApprovalAuthority::for_profile(name)?.load_admitted(admission),
    )
}

/// [`verify_approval`] with the source of the current policy as a parameter.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the producer takes each input it does not derive itself, in its documented order"
)]
fn verify_approval_with(
    pending: &PendingApprovalStore,
    profile: &Profile,
    profile_name: &str,
    nonce: &str,
    attestation: &[u8; 32],
    expected: &ApprovalExpectation,
    policy: &VerifiedPolicy,
    now_ms: u64,
    current: impl FnOnce(&str) -> Result<CurrentPresencePolicy, WalletError>,
) -> Result<ApprovalWitness, WalletError> {
    let RecordFacts {
        binding,
        record,
        kind,
        subject,
    } = read_protected_record(pending, profile, profile_name, nonce)?;
    if kind != expected.kind {
        return Err(WalletError::Approval(ApprovalFailure::WrongKind {
            detail: "the approval is for another kind of action".to_owned(),
        }));
    }
    if record.subject_kind != SubjectKind::EnvelopeText {
        return Err(WalletError::Approval(ApprovalFailure::WrongKind {
            detail: "the approval binds a canonical intent".to_owned(),
        }));
    }
    let Some(scope @ AttestationScope::V5(_, _, receipt)) = record.attestation_scope() else {
        return Err(WalletError::Approval(ApprovalFailure::PresenceRequired));
    };
    if subject != expected.subject {
        return Err(invalid("the approval approves another transaction"));
    }
    let key = attestation_key(profile, profile_name)?;
    if !verify_attestation(
        &key,
        &binding,
        &record.approval_nonce,
        &subject,
        &record.process_uid,
        &scope,
        attestation,
    ) {
        return Err(invalid("the attestation does not verify"));
    }
    if record.created_at_unix_ms > now_ms || now_ms >= record.expires_at_unix_ms {
        return Err(WalletError::Approval(ApprovalFailure::Expired {
            detail: "the approval is outside its lifetime".to_owned(),
        }));
    }
    let current = current(profile_name)?;
    verify_current_policy_identity(&current, profile.chain_id, policy)?;
    let stored = super::presence::verify_receipt(record, receipt, &binding, policy, now_ms)?;
    Ok(ApprovalWitness {
        profile: profile_name.to_owned(),
        chain: profile.chain_id,
        nonce: record.approval_nonce.clone(),
        kind,
        subject,
        created_at_ms: record.created_at_unix_ms,
        expires_at_ms: record.expires_at_unix_ms,
        presence_receipt_digest: stored.receipt_digest,
        policy_digest: policy.digest(),
        subject_kind: SubjectKind::EnvelopeText,
        consent_at_ms: receipt.verified_at_unix_ms(),
        execution_expires_at_ms: record.expires_at_unix_ms,
        challenge_subject: None,
    })
}

/// Verifies the pending intent approval `nonce` for `intent` under `decision`
/// and `policy`.
///
/// Each check refuses before the next:
///
/// 1. Steps 1 to 4 of [`verify_approval`] hold, except that the record must
///    bind an intent of `intent`'s kind. An x402 record refuses.
/// 2. The record stores version 6 with a passkey approver and a receipt of the
///    same credential.
/// 3. `attestation` verifies over the record and the digest of `intent`.
/// 4. `decision` requires approval with classic scope, for this profile, chain
///    and `policy`. `intent` names the same chain and policy. The decision's
///    lifetime is the signed lifetime.
/// 5. [`intent_clocks`] hold at `now_ms`, with the receipt's verified time as
///    the consent.
/// 6. The current owner-signed policy is `policy`, and the receipt verifies
///    again with `intent`.
///
/// The approval may be used after its waiting time, until
/// [`ApprovalWitness::execution_expires_at_ms`].
///
/// # Errors
///
/// The errors of [`verify_approval`], where step 2 returns
/// `approval.presence_required` and step 4 returns
/// `approval.attestation_invalid`. `approval.expired` answers a failed clock in
/// step 5.
#[allow(
    clippy::too_many_arguments,
    reason = "the producer takes each input it does not derive itself"
)]
pub fn verify_intent_approval(
    pending: &PendingApprovalStore,
    profile: &Profile,
    profile_name: &str,
    nonce: &str,
    attestation: &[u8; 32],
    intent: &ClassicIntent,
    decision: &ProtectedDecision,
    policy: &VerifiedPolicy,
    now_ms: u64,
) -> Result<ApprovalWitness, WalletError> {
    verify_intent_approval_with(
        pending,
        profile,
        profile_name,
        nonce,
        attestation,
        intent,
        Some(decision),
        policy,
        now_ms,
        |name| PresenceApprovalAuthority::for_profile(name)?.load_current_compare_only(),
    )
}

/// Verifies the first consent to a stored intent while the caller holds
/// `admission`.
///
/// No decision is checked. The witness proves the consent for its durable
/// record; execution needs a fresh decision through [`verify_intent_approval`]
/// or [`verify_durable_intent_approval`]. The caller must have authenticated
/// the stored intent and its link to this approval.
///
/// # Errors
/// The errors of [`verify_intent_approval`], without those of a decision and
/// without `approval.presence_policy_busy`.
#[allow(clippy::too_many_arguments, reason = "each ceremony input is explicit")]
pub fn verify_intent_consent_admitted(
    pending: &PendingApprovalStore,
    profile: &Profile,
    profile_name: &str,
    nonce: &str,
    attestation: &[u8; 32],
    intent: &ClassicIntent,
    policy: &VerifiedPolicy,
    now_ms: u64,
    admission: &super::presence_policy::PolicyAdmission,
) -> Result<ApprovalWitness, WalletError> {
    verify_intent_approval_with(
        pending,
        profile,
        profile_name,
        nonce,
        attestation,
        intent,
        None,
        policy,
        now_ms,
        |name| PresenceApprovalAuthority::for_profile(name)?.load_admitted(admission),
    )
}

/// [`verify_intent_approval`] with an optional decision and the source of the
/// current policy as parameters.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the producer takes each input it does not derive itself, in its documented order"
)]
fn verify_intent_approval_with(
    pending: &PendingApprovalStore,
    profile: &Profile,
    profile_name: &str,
    nonce: &str,
    attestation: &[u8; 32],
    intent: &ClassicIntent,
    decision: Option<&ProtectedDecision>,
    policy: &VerifiedPolicy,
    now_ms: u64,
    current: impl FnOnce(&str) -> Result<CurrentPresencePolicy, WalletError>,
) -> Result<ApprovalWitness, WalletError> {
    let RecordFacts {
        binding,
        record,
        kind,
        subject: _,
    } = read_protected_record(pending, profile, profile_name, nonce)?;
    if kind == ApprovedKind::X402Payment {
        return Err(WalletError::Approval(ApprovalFailure::WrongKind {
            detail: "an x402 approval binds no canonical intent".to_owned(),
        }));
    }
    if record.subject_kind != SubjectKind::IntentDigest || kind != intent.approved_kind() {
        return Err(WalletError::Approval(ApprovalFailure::WrongKind {
            detail: "the approval does not bind this kind of intent".to_owned(),
        }));
    }
    let Some(scope @ AttestationScope::V6(_, _, receipt)) = record.attestation_scope() else {
        return Err(WalletError::Approval(ApprovalFailure::PresenceRequired));
    };
    let key = attestation_key(profile, profile_name)?;
    let intent_digest = *intent.digest().as_bytes();
    if !verify_attestation(
        &key,
        &binding,
        &record.approval_nonce,
        &intent_digest,
        &record.process_uid,
        &scope,
        attestation,
    ) {
        return Err(invalid("the attestation does not verify"));
    }
    let signed_lifetime = record
        .expires_at_unix_ms
        .checked_sub(record.created_at_unix_ms)
        .ok_or_else(|| invalid("the signed waiting interval is reversed"))?;
    if intent.base().chain_id() != binding.chain_id
        || *intent.base().policy_digest() != policy.digest()
        || decision.is_some_and(|decision| {
            !matches!(decision.decision(), Decision::RequireApproval(_))
                || *decision.scope() != AuthorityScope::Classic
                || decision.profile() != profile_name
                || decision.chain_id() != binding.chain_id
                || decision.policy_digest() != policy.digest()
                || signed_lifetime != decision.governing_ttl_ms()
        })
    {
        return Err(invalid("the decision does not govern this approval"));
    }
    let consent_at_ms = receipt.verified_at_unix_ms();
    let execution_expires_at_ms = intent_clocks(
        record.created_at_unix_ms,
        record.expires_at_unix_ms,
        consent_at_ms,
        signed_lifetime,
        now_ms,
    )?;
    let current = current(profile_name)?;
    verify_current_policy_identity(&current, profile.chain_id, policy)?;
    let stored = super::presence::verify_receipt_for_intent(
        record,
        receipt,
        &binding,
        policy,
        Some(intent),
        now_ms,
    )?;
    Ok(ApprovalWitness {
        profile: profile_name.to_owned(),
        chain: profile.chain_id,
        nonce: record.approval_nonce.clone(),
        kind,
        subject: intent_digest,
        created_at_ms: record.created_at_unix_ms,
        expires_at_ms: record.expires_at_unix_ms,
        presence_receipt_digest: stored.receipt_digest,
        policy_digest: policy.digest(),
        subject_kind: SubjectKind::IntentDigest,
        consent_at_ms,
        execution_expires_at_ms,
        challenge_subject: Some(super::presence::presence_consent_subject(record, &binding)?),
    })
}

#[cfg(test)]
#[path = "witness/ceremony_tests.rs"]
mod ceremony_tests;

/// Checks the two windows of an intent approval and returns the first refused
/// execution time.
///
/// The consent must satisfy `created <= consent_at < waiting_expires`. The use
/// must satisfy `consent_at <= now < consent_at +
/// min(APPROVAL_EXECUTION_MAX_MS, governing_ttl_ms)`. The result does not
/// depend on `now`, so no retry extends it.
///
/// # Errors
///
/// Returns `approval.expired` when either window fails or the sum overflows.
pub fn intent_clocks(
    created: u64,
    waiting_expires: u64,
    consent_at: u64,
    governing_ttl_ms: u64,
    now: u64,
) -> Result<u64, WalletError> {
    let expired = |detail: &str| {
        WalletError::Approval(ApprovalFailure::Expired {
            detail: detail.to_owned(),
        })
    };
    if consent_at < created || consent_at >= waiting_expires {
        return Err(expired("the consent is outside the waiting window"));
    }
    let execution_expires = consent_at
        .checked_add(APPROVAL_EXECUTION_MAX_MS.min(governing_ttl_ms))
        .ok_or_else(|| expired("the execution clock overflows"))?;
    if now < consent_at || now >= execution_expires {
        return Err(expired("the approval is outside its execution window"));
    }
    Ok(execution_expires)
}

/// The checked record of a pending approval and the subject recomputed from it.
struct RecordFacts<'a> {
    binding: AttestationBinding<'a>,
    record: &'a PendingApproval,
    kind: ApprovedKind,
    subject: [u8; 32],
}

/// The first checks of both pending verifiers, in the order [`verify_approval`]
/// states. A classic subject comes from the stored transaction, never from the
/// stored digest. The stored x402 digest counts only after it matches the stored
/// invocation.
fn read_protected_record<'a>(
    pending: &'a PendingApprovalStore,
    profile: &'a Profile,
    profile_name: &'a str,
    nonce: &str,
) -> Result<RecordFacts<'a>, WalletError> {
    pending
        .check_payment_recovery(nonce)
        .map_err(|e| super::attest::record_error(&e))?;
    let chain_id = profile.chain_id.caip2_str();
    if !profile.protection_requirements().is_protected() {
        return Err(WalletError::Approval(ApprovalFailure::BindingMismatch {
            detail: "an approval witness requires a protected profile".to_owned(),
        }));
    }
    let binding = AttestationBinding::new(profile_name, chain_id);
    let record = pending.get(nonce).ok_or_else(|| {
        WalletError::Approval(ApprovalFailure::NotFound {
            detail: "no pending approval with that approval ID".to_owned(),
        })
    })?;
    // The receipt check does not read a payment's stored destination. A
    // destination outside the canonical form refuses here.
    super::verify_stored_destination(&record.kind)?;
    if let ApprovalKind::PaymentSimulated {
        sac_payment_context: Some(context),
        ..
    } = &record.kind
        && context.chain().caip2_str() != chain_id
    {
        return Err(WalletError::Approval(ApprovalFailure::BindingMismatch {
            detail: "this contract payment belongs to another network".to_owned(),
        }));
    }
    if let Some(summary) = super::attest::classic_entry_summary(&record.kind) {
        summary?;
    }
    let (kind, subject) = match &record.kind {
        ApprovalKind::PaymentSimulated {
            envelope_xdr_b64, ..
        } => (
            ApprovedKind::Payment,
            approval_subject_classic(envelope_xdr_b64),
        ),
        ApprovalKind::ClaimSimulated {
            envelope_xdr_b64, ..
        } => (
            ApprovedKind::Claim,
            approval_subject_classic(envelope_xdr_b64),
        ),
        ApprovalKind::TrustlineSimulated {
            envelope_xdr_b64, ..
        } => (
            ApprovedKind::Trustline,
            approval_subject_classic(envelope_xdr_b64),
        ),
        ApprovalKind::X402Payment {
            intent_digest,
            root_invocation_xdr,
            home_domain,
            ..
        } => {
            let subject = super::subject::verified_x402_subject(
                intent_digest,
                root_invocation_xdr,
                home_domain.as_deref(),
                profile.chain_id.network_passphrase(),
            )?;
            (ApprovedKind::X402Payment, subject)
        }
        ApprovalKind::Rejected { .. } => {
            return Err(WalletError::Approval(ApprovalFailure::Rejected {
                detail: "the operator rejected this approval".to_owned(),
            }));
        }
        ApprovalKind::Consumed { .. } => {
            return Err(WalletError::Approval(ApprovalFailure::Consumed {
                detail: "this approval was already spent on a submission".to_owned(),
            }));
        }
        other => {
            return Err(WalletError::Approval(ApprovalFailure::WrongKind {
                detail: format!("{} approvals are no protected proof", other.kind_name()),
            }));
        }
    };
    Ok(RecordFacts {
        binding,
        record,
        kind,
        subject,
    })
}

fn verify_current_policy_identity(
    current: &CurrentPresencePolicy,
    expected_chain: crate::profile::caip2::Caip2,
    policy: &VerifiedPolicy,
) -> Result<(), WalletError> {
    if current.profile().chain_id != expected_chain || !current.is(policy) {
        return Err(WalletError::Approval(
            ApprovalFailure::PresencePolicyUnavailable,
        ));
    }
    Ok(())
}

/// Loads the attestation key; a key that is or may be the owner public key
/// refuses.
fn attestation_key(
    profile: &Profile,
    profile_name: &str,
) -> Result<zeroize::Zeroizing<[u8; 32]>, WalletError> {
    load_attestation_key_bytes(
        &profile.attestation_key_id,
        &OwnerKeyContext::for_profile(profile_name, profile),
    )
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "test helper for tampering receipt JSON")]
fn tamper_client_data_wire(wire: &mut serde_json::Value) {
    let client = wire["assertion"]["client_data_json"]
        .as_array_mut()
        .expect("client_data_json array");
    assert_eq!(
        client.pop().expect("closing brace"),
        serde_json::json!(b'}')
    );
    client.extend(b",\"extra\":1}".iter().map(|b| serde_json::json!(b)));
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "test helper for tampering receipt JSON")]
fn tamper_receipt_client_data(
    receipt: &crate::approval::presence::PresenceReceipt,
) -> crate::approval::presence::PresenceReceipt {
    let mut wire = serde_json::to_value(receipt).expect("serialize receipt");
    tamper_client_data_wire(&mut wire);
    serde_json::from_value(wire).expect("deserialize altered receipt")
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use crate::approval::attestation::{
        AttestedApprover, compute_attestation_v4, compute_attestation_v5,
    };
    use crate::approval::presence::PresenceReceipt;
    use crate::approval::protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture};
    use crate::approval::store::{ConsumedOutcome, DEFAULT_TTL_MS, PendingApproval};
    use crate::approval::subject::approval_subject_x402;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serial_test::serial;
    use sha2::Digest as _;
    use stellar_agent_test_support::webauthn::TestAuthenticator;

    const NAME: &str = "witness";

    #[test]
    #[serial]
    fn protected_record_wrong_kind_names_protected_proof() {
        let fixture =
            ProtectedConsentFixture::on_chain(NAME, crate::profile::caip2::Caip2::Testnet);
        let mut entry = fixture.payment(DEFAULT_TTL_MS);
        entry.kind = ApprovalKind::TrustlineClawbackOptIn {
            network: "stellar:testnet".to_owned(),
            code: "USD".to_owned(),
            issuer: crate::approval::protected_fixtures::TRUSTLINE_ISSUER.to_owned(),
        };
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        let error = read_protected_record(&store, fixture.profile(), NAME, &entry.approval_nonce)
            .err()
            .expect("an opt-in supplies no transaction proof");
        assert!(
            matches!(error, WalletError::Approval(ApprovalFailure::WrongKind { detail }) if detail == "TrustlineClawbackOptIn approvals are no protected proof")
        );
    }

    /// A protected-chain consent to `entry` through the production attester:
    /// the store holding it, the nonce, the recorded blob, and the policy the
    /// consent bound.
    struct Consented {
        store: PendingApprovalStore,
        nonce: String,
        blob: [u8; 32],
        policy: VerifiedPolicy,
    }

    fn consent(fixture: &ProtectedConsentFixture, entry: &PendingApproval) -> Consented {
        let policy = fixture.current_policy();
        let (store, recorded) = fixture.consent(entry);
        let blob = URL_SAFE_NO_PAD
            .decode(recorded.expect("a classic or x402 consent records its blob"))
            .unwrap()
            .try_into()
            .unwrap();
        Consented {
            store,
            nonce: entry.approval_nonce.clone(),
            blob,
            policy,
        }
    }

    fn payment_expectation(entry: &PendingApproval) -> ApprovalExpectation {
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64, ..
        } = &entry.kind
        else {
            unreachable!()
        };
        ApprovalExpectation {
            kind: ApprovedKind::Payment,
            subject: approval_subject_classic(envelope_xdr_b64),
        }
    }

    fn verify(
        fixture: &ProtectedConsentFixture,
        consented: &Consented,
        expected: &ApprovalExpectation,
        policy: &VerifiedPolicy,
        now_ms: u64,
    ) -> Result<ApprovalWitness, WalletError> {
        verify_approval(
            &consented.store,
            fixture.profile(),
            fixture.name(),
            &consented.nonce,
            &consented.blob,
            expected,
            policy,
            now_ms,
        )
    }

    fn now() -> u64 {
        crate::timefmt::now_unix_ms().unwrap()
    }

    #[test]
    #[serial]
    fn protected_testnet_witnesses_reverify_consent() {
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            let fixture = ProtectedConsentFixture::on_chain(NAME, chain);
            for kind in [
                ApprovedKind::Payment,
                ApprovedKind::Claim,
                ApprovedKind::Trustline,
                ApprovedKind::X402Payment,
            ] {
                let entry = fixture.entry(kind, DEFAULT_TTL_MS);
                let consented = consent(&fixture, &entry);
                let expected = ApprovalExpectation {
                    kind,
                    subject: super::super::presence::presence_consent_subject(
                        &entry,
                        &fixture.binding(),
                    )
                    .unwrap(),
                };
                let witness =
                    verify(&fixture, &consented, &expected, &consented.policy, now()).unwrap();
                assert_eq!(witness.chain(), chain);
                assert_eq!(witness.subject(), expected.subject);
                assert_eq!(witness.nonce(), entry.approval_nonce);
                let admission = fixture.authority().admit().unwrap();
                assert_eq!(
                    verify_approval_admitted(
                        &consented.store,
                        fixture.profile(),
                        fixture.name(),
                        &consented.nonce,
                        &consented.blob,
                        &expected,
                        &consented.policy,
                        now(),
                        &admission,
                    )
                    .unwrap()
                    .fact_digest(),
                    witness.fact_digest()
                );
                assert_eq!(
                    verify_approval_admitted(
                        &consented.store,
                        fixture.profile(),
                        fixture.name(),
                        &consented.nonce,
                        &[0; 32],
                        &expected,
                        &consented.policy,
                        now(),
                        &admission,
                    )
                    .unwrap_err()
                    .code(),
                    "approval.attestation_invalid"
                );
            }
            let consented = intent_consent(&fixture, DEFAULT_TTL_MS, |_| {});
            let decision = fixture.decision(DEFAULT_TTL_MS);
            let witness =
                verify_intent(&fixture, &consented, &consented.intent, &decision, now()).unwrap();
            assert_eq!(witness.chain(), chain);
            assert_eq!(
                verify(
                    &fixture,
                    &Consented {
                        store: consented.store,
                        nonce: consented.entry.approval_nonce.clone(),
                        blob: consented.blob,
                        policy: consented.policy.clone(),
                    },
                    &payment_expectation(&consented.entry),
                    &consented.policy,
                    now()
                )
                .unwrap_err()
                .code(),
                "approval.wrong_kind"
            );
            let admission = fixture.authority().admit().unwrap();
            let pending = PendingApprovalStore::open(fixture.store_path()).unwrap();
            assert_eq!(
                verify_intent_consent_admitted(
                    &pending,
                    fixture.profile(),
                    fixture.name(),
                    &consented.entry.approval_nonce,
                    &consented.blob,
                    &consented.intent,
                    &consented.policy,
                    now(),
                    &admission,
                )
                .unwrap()
                .chain(),
                chain
            );
        }
    }

    fn receipt_of(store: &PendingApprovalStore, nonce: &str) -> PresenceReceipt {
        store
            .get(nonce)
            .unwrap()
            .mainnet_presence
            .clone()
            .expect("a mainnet consent stores its receipt")
    }

    /// Witness verification binds the context before checking receipt proof.
    #[test]
    #[serial]
    fn contract_witness_binds_active_chain() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let entry = crate::approval::fixtures::sac_payment_pending(
            Caip2::Mainnet,
            crate::approval::IntentAsset::Native,
        );
        let consented = consent(&fixture, &entry);
        let expected = payment_expectation(&entry);
        assert_eq!(
            verify(&fixture, &consented, &expected, &consented.policy, now())
                .unwrap()
                .kind(),
            ApprovedKind::Payment
        );
        drop(consented);
        let other = crate::approval::fixtures::sac_payment_pending(
            Caip2::Testnet,
            crate::approval::IntentAsset::Native,
        );
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store.insert(other.clone(), now()).unwrap();
        let result = verify_approval(
            &store,
            fixture.profile(),
            fixture.name(),
            &other.approval_nonce,
            &[0; 32],
            &payment_expectation(&other),
            &fixture.current_policy(),
            now(),
        );
        assert_eq!(
            result.unwrap_err().code(),
            "approval.binding_mismatch",
            "active witness chain"
        );
        assert!(
            store
                .get(&other.approval_nonce)
                .unwrap()
                .mainnet_presence
                .is_none()
        );
    }

    /// A mainnet consent yields a witness of exactly the record's facts, and
    /// its fact digest follows the documented layout, receipt and policy
    /// digests included.
    #[test]
    #[serial]
    fn a_presence_approval_yields_its_witness() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let consented = consent(&fixture, &entry);
        let expected = payment_expectation(&entry);
        let witness = verify(&fixture, &consented, &expected, &consented.policy, now()).unwrap();
        let receipt = receipt_of(&consented.store, &consented.nonce);
        assert_eq!(witness.profile(), NAME);
        assert_eq!(witness.chain(), Caip2::Mainnet);
        assert_eq!(witness.nonce(), entry.approval_nonce);
        assert_eq!(witness.kind(), ApprovedKind::Payment);
        assert_eq!(witness.subject(), expected.subject);
        assert_eq!(witness.created_at_ms(), entry.created_at_unix_ms);
        assert_eq!(witness.expires_at_ms(), entry.expires_at_unix_ms);
        assert_eq!(witness.presence_receipt_digest(), receipt.digest().unwrap());
        assert_eq!(witness.policy_digest(), consented.policy.digest());

        let mut preimage = FACT_LABEL_APPROVAL.to_vec();
        for field in [
            NAME.as_bytes(),
            b"stellar:mainnet",
            entry.approval_nonce.as_bytes(),
        ] {
            preimage.extend(u32::try_from(field.len()).unwrap().to_be_bytes());
            preimage.extend(field);
        }
        preimage.push(1);
        preimage.extend(expected.subject);
        preimage.extend(entry.created_at_unix_ms.to_be_bytes());
        preimage.extend(entry.expires_at_unix_ms.to_be_bytes());
        preimage.extend(receipt.digest().unwrap());
        preimage.extend(consented.policy.digest());
        let independent: [u8; 32] = sha2::Sha256::digest(&preimage).into();
        assert_eq!(witness.fact_digest(), independent);
    }

    /// The witness holds from the moment the consent was verified to the
    /// last millisecond of the stored lifetime, and refuses before creation
    /// and at the expiry itself.
    #[test]
    #[serial]
    fn freshness_holds_on_the_stored_boundaries() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let consented = consent(&fixture, &entry);
        let expected = payment_expectation(&entry);
        let verified_at = receipt_of(&consented.store, &consented.nonce).verified_at_unix_ms();
        let policy = &consented.policy;
        assert!(verify(&fixture, &consented, &expected, policy, verified_at).is_ok());
        assert!(
            verify(
                &fixture,
                &consented,
                &expected,
                policy,
                entry.expires_at_unix_ms - 1
            )
            .is_ok()
        );
        for refused in [entry.created_at_unix_ms - 1, entry.expires_at_unix_ms] {
            assert_eq!(
                verify(&fixture, &consented, &expected, policy, refused)
                    .unwrap_err()
                    .code(),
                "approval.expired",
                "{refused}"
            );
        }
        assert_eq!(
            verify(&fixture, &consented, &expected, policy, verified_at - 1)
                .unwrap_err()
                .code(),
            "approval.presence_invalid",
            "no witness predates its consent"
        );
    }

    /// An approval that expired unused, whose stored creation and expiry are
    /// then moved forward in the file, does not verify: version 5 covers both.
    #[test]
    #[serial]
    fn moving_an_expired_mainnet_approval_forward_refuses() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let consented = consent(&fixture, &entry);
        let expected = payment_expectation(&entry);
        let after_expiry = entry.expires_at_unix_ms + 1;
        assert_eq!(
            verify(
                &fixture,
                &consented,
                &expected,
                &consented.policy,
                after_expiry
            )
            .unwrap_err()
            .code(),
            "approval.expired"
        );

        let shift = i64::try_from(DEFAULT_TTL_MS).unwrap();
        let moved_store = edited_store(&fixture, &entry.approval_nonce, "moved.toml", |table| {
            for field in ["created_at_unix_ms", "expires_at_unix_ms"] {
                let stored = table[field].as_integer().unwrap();
                table[field] = toml_edit::value(stored + shift);
            }
        });
        let moved = Consented {
            store: moved_store,
            nonce: consented.nonce.clone(),
            blob: consented.blob,
            policy: consented.policy.clone(),
        };
        assert_eq!(
            verify(&fixture, &moved, &expected, &moved.policy, after_expiry)
                .unwrap_err()
                .code(),
            "approval.attestation_invalid"
        );
    }

    /// A version 4 record on a mainnet profile, with the genuine blob of a
    /// local or remote approver, is no mainnet proof.
    #[test]
    #[serial]
    fn a_genuine_version_4_record_refuses_as_mainnet_proof() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let policy = fixture.current_policy();
        for approver in [
            AttestedApprover::Local,
            AttestedApprover::Remote {
                credential_id_b64url: "AAECAw".to_owned(),
            },
        ] {
            let entry = fixture.payment(DEFAULT_TTL_MS);
            let expected = payment_expectation(&entry);
            let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
            store.insert(entry.clone(), now()).unwrap();
            let blob = compute_attestation_v4(
                &ATTESTATION_KEY,
                &fixture.binding(),
                &entry.approval_nonce,
                &expected.subject,
                &entry.process_uid,
                &entry.attested_lifetime(),
                &approver,
            );
            store
                .record_attestation_at(&entry.approval_nonce, blob, approver.clone(), now())
                .unwrap();
            let consented = Consented {
                store,
                nonce: entry.approval_nonce.clone(),
                blob,
                policy: policy.clone(),
            };
            assert_eq!(
                verify(&fixture, &consented, &expected, &policy, now())
                    .unwrap_err()
                    .code(),
                "approval.presence_required",
                "{approver:?}"
            );
        }
    }

    /// An attestation computed with another key does not verify against the
    /// key the producer loads, and the record's own blob does not verify once
    /// the keyring holds another key.
    #[test]
    #[serial]
    fn a_wrong_key_attestation_refuses_against_the_loaded_key() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let mut consented = consent(&fixture, &entry);
        let expected = payment_expectation(&entry);
        let receipt = receipt_of(&consented.store, &consented.nonce);
        let genuine = consented.blob;
        consented.blob = compute_attestation_v5(
            &[0x11; 32],
            &fixture.binding(),
            &entry.approval_nonce,
            &expected.subject,
            &entry.process_uid,
            &entry.attested_lifetime(),
            &AttestedApprover::MainnetPasskey {
                credential_id_b64url: receipt.credential_id_b64url(),
            },
            &receipt,
        );
        let policy = consented.policy.clone();
        assert_eq!(
            verify(&fixture, &consented, &expected, &policy, now())
                .unwrap_err()
                .code(),
            "approval.attestation_invalid"
        );
        consented.blob = genuine;
        let coordinate = &fixture.profile().attestation_key_id;
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode([0x11; 32]))
            .unwrap();
        assert_eq!(
            verify(&fixture, &consented, &expected, &policy, now())
                .unwrap_err()
                .code(),
            "approval.attestation_invalid"
        );
    }

    /// The kind, the subject, the chain, rejection, consumption, and an
    /// unknown nonce each refuse on their own.
    #[test]
    #[serial]
    fn each_mismatch_refuses_on_its_own() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let mut consented = consent(&fixture, &entry);
        let expected = payment_expectation(&entry);
        let policy = consented.policy.clone();

        let other_kind = ApprovalExpectation {
            kind: ApprovedKind::Claim,
            ..expected
        };
        assert_eq!(
            verify(&fixture, &consented, &other_kind, &policy, now())
                .unwrap_err()
                .code(),
            "approval.wrong_kind"
        );
        let other_subject = ApprovalExpectation {
            subject: [7; 32],
            ..expected
        };
        assert_eq!(
            verify(&fixture, &consented, &other_subject, &policy, now())
                .unwrap_err()
                .code(),
            "approval.attestation_invalid"
        );
        let testnet =
            crate::profile::schema::Profile::builder_testnet("a", "acct", "n", "acct").build();
        assert_eq!(
            verify_approval(
                &consented.store,
                &testnet,
                NAME,
                &consented.nonce,
                &consented.blob,
                &expected,
                &policy,
                now(),
            )
            .unwrap_err()
            .code(),
            "approval.binding_mismatch"
        );
        let unknown = Consented {
            store: PendingApprovalStore::open(fixture.home().join("empty.toml")).unwrap(),
            nonce: consented.nonce.clone(),
            blob: consented.blob,
            policy: policy.clone(),
        };
        assert_eq!(
            verify(&fixture, &unknown, &expected, &policy, now())
                .unwrap_err()
                .code(),
            "approval.not_found"
        );

        consented
            .store
            .consume(
                &consented.nonce,
                &"ab".repeat(32),
                ConsumedOutcome::Confirmed,
            )
            .unwrap();
        assert_eq!(
            verify(&fixture, &consented, &expected, &policy, now())
                .unwrap_err()
                .code(),
            "approval.consumed"
        );

        let rejected = fixture.payment(DEFAULT_TTL_MS);
        let mut store = PendingApprovalStore::open(fixture.home().join("rejected.toml")).unwrap();
        store.insert(rejected.clone(), now()).unwrap();
        assert!(
            store
                .reject(&rejected.approval_nonce, now(), DEFAULT_TTL_MS)
                .unwrap()
        );
        let rejected = Consented {
            store,
            nonce: rejected.approval_nonce.clone(),
            blob: [0; 32],
            policy: policy.clone(),
        };
        assert_eq!(
            verify(&fixture, &rejected, &expected, &policy, now())
                .unwrap_err()
                .code(),
            "approval.rejected"
        );
    }

    /// A claim, a trustline and an x402 payment consented with presence each
    /// yield a witness of their own kind and subject.
    #[test]
    #[serial]
    fn every_mainnet_kind_yields_a_version_5_witness() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let uid = super::super::process_uid_for_attestation().unwrap();
        let source = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
        let claim = super::super::fixtures::claim_pending(
            &source,
            [9; 32],
            None,
            100,
            7,
            uid.clone(),
            DEFAULT_TTL_MS,
        );
        let trustline = super::super::fixtures::trustline_pending(
            &source,
            "USD",
            &source,
            Some(100),
            100,
            7,
            uid,
            DEFAULT_TTL_MS,
        );
        let x402 = x402_entry();
        let ApprovalKind::X402Payment { intent_digest, .. } = &x402.kind else {
            unreachable!()
        };
        let x402_subject = approval_subject_x402(intent_digest);
        let classic_subject = |entry: &PendingApproval| match &entry.kind {
            ApprovalKind::ClaimSimulated {
                envelope_xdr_b64, ..
            }
            | ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64, ..
            } => approval_subject_classic(envelope_xdr_b64),
            other => panic!("{}", other.kind_name()),
        };
        let cases = [
            (ApprovedKind::Claim, classic_subject(&claim), claim),
            (
                ApprovedKind::Trustline,
                classic_subject(&trustline),
                trustline,
            ),
            (ApprovedKind::X402Payment, x402_subject, x402),
        ];
        for (kind, subject, entry) in cases {
            let consented = consent(&fixture, &entry);
            let witness = verify(
                &fixture,
                &consented,
                &ApprovalExpectation { kind, subject },
                &consented.policy,
                now(),
            )
            .unwrap();
            assert_eq!(witness.kind(), kind);
            assert_eq!(witness.subject(), subject);
            assert_eq!(
                consented
                    .store
                    .get(&consented.nonce)
                    .unwrap()
                    .attestation_version,
                5
            );
        }
    }

    /// A version 5 record whose stored claim envelope carries a memo that is
    /// not UTF-8 refuses as inconsistent before any HMAC or assertion work,
    /// although its blob is genuine for that envelope.
    #[test]
    #[serial]
    fn a_version_5_claim_with_a_non_utf8_memo_refuses_as_inconsistent() {
        use stellar_xdr::{Limits, Memo, ReadXdr as _, TransactionEnvelope, WriteXdr as _};
        let fixture = ProtectedConsentFixture::new(NAME);
        let genuine = consent(&fixture, &fixture.payment(DEFAULT_TTL_MS));
        let receipt = receipt_of(&genuine.store, &genuine.nonce);
        let source = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
        let xdr = super::super::fixtures::claim_envelope(&source, [9; 32], 100, 7);
        let TransactionEnvelope::Tx(mut tx) =
            TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).unwrap()
        else {
            unreachable!()
        };
        tx.tx.memo = Memo::Text(vec![0xff, 0xfe].try_into().unwrap());
        let xdr = TransactionEnvelope::Tx(tx)
            .to_xdr_base64(Limits::none())
            .unwrap();
        let (id, strkey) = super::super::fixtures::balance_ids([9; 32]);
        let entry = PendingApproval::new_claim_pending(
            xdr.clone(),
            xdr.as_bytes(),
            id,
            strkey,
            "XLM".to_owned(),
            1,
            source.to_string(),
            100,
            7,
            super::super::process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let subject = approval_subject_classic(&xdr);
        let approver = AttestedApprover::MainnetPasskey {
            credential_id_b64url: receipt.credential_id_b64url(),
        };
        let blob = compute_attestation_v5(
            &ATTESTATION_KEY,
            &fixture.binding(),
            &entry.approval_nonce,
            &subject,
            &entry.process_uid,
            &entry.attested_lifetime(),
            &approver,
            &receipt,
        );
        let mut store = PendingApprovalStore::open(fixture.home().join("memo.toml")).unwrap();
        store.insert(entry.clone(), now()).unwrap();
        store
            .record_protected_attestation_at(
                &entry.approval_nonce,
                blob,
                approver,
                receipt,
                None,
                now(),
            )
            .unwrap();
        let record = Consented {
            store,
            nonce: entry.approval_nonce.clone(),
            blob,
            policy: genuine.policy.clone(),
        };
        assert_eq!(
            verify(
                &fixture,
                &record,
                &ApprovalExpectation {
                    kind: ApprovedKind::Claim,
                    subject
                },
                &genuine.policy,
                now(),
            )
            .unwrap_err()
            .code(),
            "approval.entry_inconsistent"
        );
    }

    /// A genuine mainnet consent whose stored summary destination then fails
    /// its checksum yields no witness: the lookup refuses it with
    /// `approval.entry_inconsistent` and the store stays unchanged.
    #[test]
    #[serial]
    fn a_refused_stored_destination_yields_no_witness() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let Consented {
            store,
            nonce,
            blob,
            policy,
        } = consent(&fixture, &entry);
        drop(store);
        let ApprovalKind::PaymentSimulated { summary_to, .. } = &entry.kind else {
            unreachable!()
        };
        let path = fixture.store_path();
        let text = std::fs::read_to_string(&path).unwrap();
        let line = format!("summary_to = \"{summary_to}\"");
        assert_eq!(text.matches(&line).count(), 1);
        let last = if summary_to.ends_with('A') { "B" } else { "A" };
        let bad = format!("summary_to = \"{}{last}\"", &summary_to[..55]);
        let edited = text.replace(&line, &bad);
        std::fs::write(&path, &edited).unwrap();
        let record = Consented {
            store: PendingApprovalStore::open(path.clone()).unwrap(),
            nonce,
            blob,
            policy,
        };
        let err = verify(
            &fixture,
            &record,
            &payment_expectation(&entry),
            &record.policy,
            now(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "approval.entry_inconsistent");
        drop(record);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    }

    fn x402_entry() -> PendingApproval {
        super::super::fixtures::x402_pending_on_chain(
            Caip2::Mainnet,
            super::super::fixtures::sc_account(4),
            super::super::fixtures::sc_account(5),
            DEFAULT_TTL_MS,
        )
    }

    /// A stored receipt whose assertion fails verification refuses although
    /// its version 5 blob, recomputed over the altered receipt, verifies: the
    /// witness checks the raw assertion again under the signed key.
    #[test]
    #[serial]
    fn protected_witness_reverifies_the_assertion() {
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            witness_assertion_on_chain(chain);
        }
    }

    fn witness_assertion_on_chain(chain: Caip2) {
        let fixture = ProtectedConsentFixture::on_chain(NAME, chain);
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let consented = consent(&fixture, &entry);
        let expected = payment_expectation(&entry);
        let policy = consented.policy.clone();
        let genuine = receipt_of(&consented.store, &consented.nonce);

        let altered = super::tamper_receipt_client_data(&genuine);
        assert!(altered.is_well_formed());

        let approver = AttestedApprover::MainnetPasskey {
            credential_id_b64url: altered.credential_id_b64url(),
        };
        let blob = compute_attestation_v5(
            &ATTESTATION_KEY,
            &fixture.binding(),
            &entry.approval_nonce,
            &expected.subject,
            &entry.process_uid,
            &entry.attested_lifetime(),
            &approver,
            &altered,
        );
        let mut store = PendingApprovalStore::open(fixture.home().join("altered.toml")).unwrap();
        store.insert(entry.clone(), now()).unwrap();
        store
            .record_protected_attestation_at(
                &entry.approval_nonce,
                blob,
                approver,
                altered,
                None,
                now(),
            )
            .unwrap();
        let altered = Consented {
            store,
            nonce: entry.approval_nonce.clone(),
            blob,
            policy: policy.clone(),
        };
        assert_eq!(
            verify(&fixture, &altered, &expected, &policy, now())
                .unwrap_err()
                .code(),
            "approval.presence_invalid"
        );
        assert!(verify(&fixture, &consented, &expected, &policy, now()).is_ok());
    }

    /// The witness reads the current owner-signed policy again: a credential
    /// removed at a higher sequence, a policy re-signed at a higher sequence
    /// with the same credential, an unsigned edit, and a policy signed by
    /// another owner each refuse an approval consented before. A caller that
    /// authorizes under the new policy is refused as well, because the receipt
    /// names the old one.
    #[test]
    #[serial]
    fn protected_witness_reloads_current_policy() {
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            witness_policy_on_chain(chain);
        }
    }

    fn witness_policy_on_chain(chain: Caip2) {
        let other = TestAuthenticator::from_seed([0x33; 32], vec![0x44; 16]);
        let fixture_auth = stellar_agent_test_support::webauthn::fixture_authenticator();
        type Change = fn(&mut ProtectedConsentFixture, &TestAuthenticator, &TestAuthenticator);
        let changes: [(&str, Change); 4] = [
            ("credential removed", |fixture, other, _| {
                fixture.sign_policy(&[other]);
            }),
            ("same credential re-signed", |fixture, _, own| {
                fixture.sign_policy(&[own]);
            }),
            ("unsigned edit", |fixture, _, _| {
                let path = fixture.policy_path();
                let text = std::fs::read_to_string(&path).unwrap();
                assert!(text.contains("ttl_secs = 3600"));
                std::fs::write(&path, text.replace("ttl_secs = 3600", "ttl_secs = 3601")).unwrap();
            }),
            ("another owner", |fixture, _, own| {
                let body = fixture.policy_body(fixture.sequence(), &[own]);
                fixture.write_signed_by(&body, &ed25519_dalek::SigningKey::from_bytes(&[12; 32]));
            }),
        ];
        for (label, change) in changes {
            let mut fixture = ProtectedConsentFixture::on_chain(NAME, chain);
            let entry = fixture.payment(DEFAULT_TTL_MS);
            let consented = consent(&fixture, &entry);
            let expected = payment_expectation(&entry);
            let policy = consented.policy.clone();
            assert!(
                verify(&fixture, &consented, &expected, &policy, now()).is_ok(),
                "{label}"
            );
            change(&mut fixture, &other, &fixture_auth);
            assert_eq!(
                verify(&fixture, &consented, &expected, &policy, now())
                    .unwrap_err()
                    .code(),
                "approval.presence_policy_unavailable",
                "{label}"
            );
            if let Ok(current) = fixture.authority().load_current_compare_only() {
                assert_eq!(
                    verify(&fixture, &consented, &expected, current.policy(), now())
                        .unwrap_err()
                        .code(),
                    "approval.presence_policy_unavailable",
                    "{label}: the receipt names the old policy"
                );
            }
        }
    }

    /// A protected-chain consent to an intent-digest record through the
    /// production attester, with the intent it binds and the signed entry.
    struct IntentConsented {
        store: PendingApprovalStore,
        entry: PendingApproval,
        intent: ClassicIntent,
        blob: [u8; 32],
        policy: VerifiedPolicy,
    }

    /// Consents to an intent payment that lives `ttl_ms`, after `edit`
    /// adjusts the entry before it is inserted.
    fn intent_consent(
        fixture: &ProtectedConsentFixture,
        ttl_ms: u64,
        edit: impl FnOnce(&mut PendingApproval),
    ) -> IntentConsented {
        let policy = fixture.current_policy();
        let (mut entry, intent) = fixture.intent_payment(ttl_ms);
        edit(&mut entry);
        let (store, recorded) = fixture.intent_consent(&entry, &intent);
        let blob = URL_SAFE_NO_PAD
            .decode(recorded.expect("an intent consent records its blob"))
            .unwrap()
            .try_into()
            .unwrap();
        IntentConsented {
            store,
            entry,
            intent,
            blob,
            policy,
        }
    }

    fn verify_intent(
        fixture: &ProtectedConsentFixture,
        consented: &IntentConsented,
        intent: &ClassicIntent,
        decision: &ProtectedDecision,
        now_ms: u64,
    ) -> Result<ApprovalWitness, WalletError> {
        verify_intent_approval(
            &consented.store,
            fixture.profile(),
            fixture.name(),
            &consented.entry.approval_nonce,
            &consented.blob,
            intent,
            decision,
            &consented.policy,
            now_ms,
        )
    }

    /// Both witness producers read the current policy. A writer that holds
    /// the policy-state lock through the retries refuses each as busy; an
    /// invalid policy file refuses each as unavailable, also under the
    /// writer. Once both are gone, each yields its witness.
    #[test]
    #[serial]
    fn protected_witness_loads_answer_busy_and_unavailable_apart() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let decision = fixture.decision(DEFAULT_TTL_MS);
        let expect = |code: &dyn Fn() -> Option<String>| {
            let busy = Some("approval.presence_policy_busy".to_owned());
            let unavailable = Some("approval.presence_policy_unavailable".to_owned());
            let writer = crate::policy::state_lock::WindowStoreLock::acquire_for(
                &crate::profile::schema::default_policy_window_state_path_for(NAME),
                &fixture.profile().policy_window_state_key_id,
            )
            .unwrap();
            assert_eq!(code(), busy);
            let path = fixture.policy_path();
            let signed = std::fs::read_to_string(&path).unwrap();
            std::fs::write(&path, "not a policy").unwrap();
            assert_eq!(code(), unavailable);
            drop(writer);
            assert_eq!(code(), unavailable);
            std::fs::write(&path, signed).unwrap();
            assert_eq!(code(), None);
        };
        {
            let entry = fixture.payment(DEFAULT_TTL_MS);
            let consented = consent(&fixture, &entry);
            let expected = payment_expectation(&entry);
            expect(&|| {
                verify(&fixture, &consented, &expected, &consented.policy, now())
                    .err()
                    .map(|error| error.code().to_owned())
            });
        }
        let intents = intent_consent(&fixture, DEFAULT_TTL_MS, |_| {});
        expect(&|| {
            verify_intent(&fixture, &intents, &intents.intent, &decision, now())
                .err()
                .map(|error| error.code().to_owned())
        });
    }

    /// The fixture store file with `edit` applied to the record `nonce`,
    /// opened as a store at another path.
    fn edited_store(
        fixture: &ProtectedConsentFixture,
        nonce: &str,
        name: &str,
        edit: impl FnOnce(&mut toml_edit::Table),
    ) -> PendingApprovalStore {
        let text = std::fs::read_to_string(fixture.store_path()).unwrap();
        let mut doc: toml_edit::DocumentMut = text.parse().unwrap();
        let table = doc["pending"]
            .as_array_of_tables_mut()
            .unwrap()
            .iter_mut()
            .find(|t| t["approval_nonce"].as_str() == Some(nonce))
            .unwrap();
        edit(table);
        let path = fixture.home().join(name);
        std::fs::write(&path, doc.to_string()).unwrap();
        PendingApprovalStore::open(path).unwrap()
    }

    /// Editing the stored subject kind, with or without the version, makes
    /// both producers refuse, for an envelope record and an intent record.
    #[test]
    #[serial]
    fn a_flipped_subject_kind_refuses_in_both_directions() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let envelope = consent(&fixture, &entry);
        assert!(
            verify(
                &fixture,
                &envelope,
                &payment_expectation(&entry),
                &envelope.policy,
                now()
            )
            .is_ok()
        );
        let Consented {
            store,
            blob: envelope_blob,
            ..
        } = envelope;
        drop(store);
        let intents = intent_consent(&fixture, 3_600_000, |_| {});
        let decision = fixture.decision(3_600_000);
        assert!(verify_intent(&fixture, &intents, &intents.intent, &decision, now()).is_ok());

        /// A label, the record it edits, the edit, and the codes the envelope
        /// and intent producers answer.
        type FlipCase = (
            &'static str,
            &'static str,
            fn(&mut toml_edit::Table),
            &'static str,
            &'static str,
        );
        let cases: [FlipCase; 4] = [
            (
                "envelope to intent",
                "envelope",
                |t| {
                    t["subject_kind"] = toml_edit::value("intent-digest");
                },
                "approval.wrong_kind",
                "approval.presence_required",
            ),
            (
                "envelope to intent with version 6",
                "envelope",
                |t| {
                    t["subject_kind"] = toml_edit::value("intent-digest");
                    t["attestation_version"] = toml_edit::value(6);
                },
                "approval.wrong_kind",
                "approval.attestation_invalid",
            ),
            (
                "intent to envelope",
                "intent",
                |t| {
                    assert!(t.remove("subject_kind").is_some());
                },
                "approval.presence_required",
                "approval.wrong_kind",
            ),
            (
                "intent to envelope with version 5",
                "intent",
                |t| {
                    assert!(t.remove("subject_kind").is_some());
                    t["attestation_version"] = toml_edit::value(5);
                },
                "approval.attestation_invalid",
                "approval.wrong_kind",
            ),
        ];
        for (index, (label, record, edit, envelope_code, intent_code)) in
            cases.into_iter().enumerate()
        {
            let (record, blob) = match record {
                "envelope" => (&entry, envelope_blob),
                _ => (&intents.entry, intents.blob),
            };
            let nonce = record.approval_nonce.as_str();
            let store = edited_store(&fixture, nonce, &format!("flip{index}.toml"), edit);
            let envelope_result = verify_approval(
                &store,
                fixture.profile(),
                fixture.name(),
                nonce,
                &blob,
                &payment_expectation(record),
                &intents.policy,
                now(),
            );
            assert_eq!(
                envelope_result.unwrap_err().code(),
                envelope_code,
                "{label}"
            );
            let intent_result = verify_intent_approval(
                &store,
                fixture.profile(),
                fixture.name(),
                nonce,
                &blob,
                &intents.intent,
                &decision,
                &intents.policy,
                now(),
            );
            assert_eq!(intent_result.unwrap_err().code(), intent_code, "{label}");
        }
    }

    /// An intent witness takes its consent time from the receipt, 60 s
    /// after the record's creation. Its execution expiry is the consent plus
    /// the capped governing lifetime. Its signed times stay the record's, and
    /// its subject is the intent digest.
    #[test]
    #[serial]
    fn intent_witness_uses_receipt_time_and_governing_ttl() {
        for (ttl_ms, window_ms) in [(86_400_000, APPROVAL_EXECUTION_MAX_MS), (300_000, 300_000)] {
            let fixture = ProtectedConsentFixture::new(NAME);
            let consented = intent_consent(&fixture, ttl_ms, |entry| {
                entry.created_at_unix_ms -= 60_000;
                entry.expires_at_unix_ms -= 60_000;
            });
            let receipt = receipt_of(&consented.store, &consented.entry.approval_nonce);
            let consent_at = receipt.verified_at_unix_ms();
            assert!(
                consent_at >= consented.entry.created_at_unix_ms + 60_000,
                "consent follows creation by at least 60 s"
            );
            let witness = verify_intent(
                &fixture,
                &consented,
                &consented.intent,
                &fixture.decision(ttl_ms),
                consent_at,
            )
            .unwrap();
            assert_eq!(witness.subject_kind(), SubjectKind::IntentDigest);
            assert_eq!(witness.consent_at_ms(), consent_at, "{ttl_ms}");
            assert_eq!(
                witness.execution_expires_at_ms(),
                consent_at + window_ms,
                "{ttl_ms}"
            );
            assert_eq!(witness.created_at_ms(), consented.entry.created_at_unix_ms);
            assert_eq!(witness.expires_at_ms(), consented.entry.expires_at_unix_ms);
            assert_eq!(
                witness.expires_at_ms() - witness.created_at_ms(),
                ttl_ms,
                "the signed lifetime is the rule lifetime"
            );
            assert_eq!(witness.subject(), *consented.intent.digest().as_bytes());
            assert_eq!(witness.kind(), ApprovedKind::Payment);
            assert_eq!(witness.nonce(), consented.entry.approval_nonce);
            assert_eq!(witness.presence_receipt_digest(), receipt.digest().unwrap());
            assert_eq!(witness.policy_digest(), consented.policy.digest());
        }
    }

    /// An intent consented 60 s after its creation under a 300 s rule
    /// verifies after a reopen and twice past its waiting expiry. The clocks
    /// stay the same, and the witness refuses at its execution expiry.
    #[test]
    #[serial]
    fn intent_witness_restarts_after_waiting_expiry() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let consented = intent_consent(&fixture, 300_000, |entry| {
            entry.created_at_unix_ms -= 60_000;
            entry.expires_at_unix_ms -= 60_000;
        });
        let decision = fixture.decision(300_000);
        let nonce = consented.entry.approval_nonce.clone();
        let consent_at = receipt_of(&consented.store, &nonce).verified_at_unix_ms();
        let waiting = consented.entry.expires_at_unix_ms;
        let execution = consent_at + 300_000;
        assert!(consent_at >= consented.entry.created_at_unix_ms + 60_000);
        assert!(execution > waiting + 59_000);
        let IntentConsented {
            store,
            entry,
            intent,
            blob,
            policy,
        } = consented;
        drop(store);
        let reopened = IntentConsented {
            store: PendingApprovalStore::open(fixture.store_path()).unwrap(),
            entry,
            intent,
            blob,
            policy,
        };
        let mut clocks = Vec::new();
        for at in [waiting, waiting + 59_000] {
            let witness =
                verify_intent(&fixture, &reopened, &reopened.intent, &decision, at).unwrap();
            clocks.push((
                witness.created_at_ms(),
                witness.expires_at_ms(),
                witness.consent_at_ms(),
                witness.execution_expires_at_ms(),
            ));
        }
        assert_eq!(clocks[0], clocks[1], "a retry recomputes identical clocks");
        assert_eq!(
            clocks[0],
            (
                reopened.entry.created_at_unix_ms,
                waiting,
                consent_at,
                execution
            )
        );
        assert_eq!(
            verify_intent(&fixture, &reopened, &reopened.intent, &decision, execution)
                .unwrap_err()
                .code(),
            "approval.expired"
        );
    }

    /// The pure clocks refuse at both exclusive boundaries and before the
    /// lower ones, for an uncapped and a capped governing lifetime.
    #[test]
    fn intent_clocks_check_both_exclusive_boundaries() {
        let created = 1_000_000;
        for (ttl, window) in [(86_400_000, 900_000), (300_000, 300_000)] {
            let waiting = created + ttl;
            let expired = |result: Result<u64, WalletError>| {
                assert_eq!(result.unwrap_err().code(), "approval.expired", "{ttl}");
            };
            expired(intent_clocks(created, waiting, waiting, ttl, waiting));
            expired(intent_clocks(created, waiting, created - 1, ttl, created));
            assert_eq!(
                intent_clocks(created, waiting, waiting - 1, ttl, waiting - 1).unwrap(),
                waiting - 1 + window
            );
            assert_eq!(
                intent_clocks(created, waiting, created, ttl, created).unwrap(),
                created + window
            );
            let consent = created + 10_000;
            let execution = consent + window;
            expired(intent_clocks(created, waiting, consent, ttl, consent - 1));
            assert_eq!(
                intent_clocks(created, waiting, consent, ttl, execution - 1).unwrap(),
                execution,
                "{ttl}"
            );
            expired(intent_clocks(created, waiting, consent, ttl, execution));
            expired(intent_clocks(created, waiting, consent, ttl, execution + 1));
        }
        assert_eq!(
            intent_clocks(1, u64::MAX, u64::MAX - 1, 300_000, u64::MAX - 1)
                .unwrap_err()
                .code(),
            "approval.expired",
            "an overflowing execution clock refuses"
        );
    }

    /// The intent witness reverifies the intent, the decision and the
    /// stored receipt: each mismatch refuses on its own, and the matching
    /// set yields the witness.
    #[test]
    #[serial]
    #[allow(clippy::too_many_lines, reason = "one case per refused input")]
    fn intent_witness_reverifies_intent_decision_and_receipt() {
        use crate::approval::intent::{IntentAsset, IntentBase, IntentPayload};
        use crate::policy::{ApprovalRequest, Decision};
        let fixture = ProtectedConsentFixture::new(NAME);
        let decision = fixture.decision(3_600_000);
        let (_, any_intent) = fixture.intent_payment(3_600_000);
        let envelope_entry = fixture.payment(DEFAULT_TTL_MS);
        let envelope = consent(&fixture, &envelope_entry);
        assert_eq!(
            verify_intent_approval(
                &envelope.store,
                fixture.profile(),
                fixture.name(),
                &envelope.nonce,
                &envelope.blob,
                &any_intent,
                &decision,
                &envelope.policy,
                now(),
            )
            .unwrap_err()
            .code(),
            "approval.wrong_kind",
            "an envelope-text record"
        );
        drop(envelope);
        let consented = intent_consent(&fixture, 3_600_000, |_| {});
        let at = now();
        assert!(verify_intent(&fixture, &consented, &consented.intent, &decision, at).is_ok());
        let base = consented.intent.base();
        let intent_with = |payload: IntentPayload, policy_digest: [u8; 32]| {
            ClassicIntent::new(
                IntentBase::new(
                    base.chain_id().to_owned(),
                    base.source().to_owned(),
                    policy_digest,
                    base.fee_bound_stroops(),
                    base.memo().clone(),
                )
                .unwrap(),
                payload,
            )
            .unwrap()
        };
        let other_amount = intent_with(
            IntentPayload::Pay {
                destination: crate::approval::protected_fixtures::ALLOWED_DESTINATION.to_owned(),
                asset: IntentAsset::Native,
                amount_stroops: 11,
            },
            consented.policy.digest(),
        );
        let trustline = intent_with(
            IntentPayload::Trustline {
                issuer: crate::approval::protected_fixtures::ALLOWED_DESTINATION.to_owned(),
                code: "USDC".to_owned(),
                limit_stroops: 0,
            },
            consented.policy.digest(),
        );
        for (label, intent, code) in [
            (
                "another intent",
                &other_amount,
                "approval.attestation_invalid",
            ),
            ("another kind", &trustline, "approval.wrong_kind"),
        ] {
            assert_eq!(
                verify_intent(&fixture, &consented, intent, &decision, at)
                    .unwrap_err()
                    .code(),
                code,
                "{label}"
            );
        }

        let decided = |decision: Decision,
                       policy_digest: [u8; 32],
                       profile: &str,
                       chain: &str,
                       ttl: u64,
                       scope: AuthorityScope| {
            ProtectedDecision::for_test(
                decision,
                None,
                policy_digest,
                consented.policy.sequence(),
                0,
                profile,
                chain,
                at,
                ttl,
                scope,
            )
        };
        let require = || Decision::RequireApproval(ApprovalRequest::new("d".to_owned(), 3_600));
        let digest = consented.policy.digest();
        let decisions = [
            (
                "allow",
                decided(
                    Decision::Allow,
                    digest,
                    NAME,
                    MAINNET_CHAIN_ID,
                    3_600_000,
                    AuthorityScope::Classic,
                ),
            ),
            (
                "another profile",
                decided(
                    require(),
                    digest,
                    "other",
                    MAINNET_CHAIN_ID,
                    3_600_000,
                    AuthorityScope::Classic,
                ),
            ),
            (
                "another chain",
                decided(
                    require(),
                    digest,
                    NAME,
                    "stellar:testnet",
                    3_600_000,
                    AuthorityScope::Classic,
                ),
            ),
            (
                "another policy",
                decided(
                    require(),
                    [0x77; 32],
                    NAME,
                    MAINNET_CHAIN_ID,
                    3_600_000,
                    AuthorityScope::Classic,
                ),
            ),
            (
                "another governing lifetime",
                decided(
                    require(),
                    digest,
                    NAME,
                    MAINNET_CHAIN_ID,
                    3_599_999,
                    AuthorityScope::Classic,
                ),
            ),
            (
                "another scope",
                decided(
                    require(),
                    digest,
                    NAME,
                    MAINNET_CHAIN_ID,
                    3_600_000,
                    AuthorityScope::X402Authenticated {
                        home_domain: "example.com".to_owned(),
                        tool: "stellar_x402_create_payment".to_owned(),
                    },
                ),
            ),
        ];
        for (label, other) in &decisions {
            assert_eq!(
                verify_intent(&fixture, &consented, &consented.intent, other, at)
                    .unwrap_err()
                    .code(),
                "approval.attestation_invalid",
                "{label}"
            );
        }

        // A record whose blob the key holder recomputed over an intent that
        // names another policy, or over a receipt whose assertion fails,
        // refuses although its attestation verifies.
        let genuine = receipt_of(&consented.store, &consented.entry.approval_nonce);
        let altered = super::tamper_receipt_client_data(&genuine);
        assert!(altered.is_well_formed());
        let foreign_policy = intent_with(consented.intent.payload().clone(), [0x77; 32]);
        for (index, (label, receipt, intent, code)) in [
            (
                "an invalid stored assertion",
                altered,
                &consented.intent,
                "approval.presence_invalid",
            ),
            (
                "an intent of another policy",
                genuine.clone(),
                &foreign_policy,
                "approval.attestation_invalid",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let entry = &consented.entry;
            let approver = AttestedApprover::MainnetPasskey {
                credential_id_b64url: receipt.credential_id_b64url(),
            };
            let blob = crate::approval::attestation::compute_attestation_v6(
                &ATTESTATION_KEY,
                &fixture.binding(),
                &entry.approval_nonce,
                intent.digest().as_bytes(),
                &entry.process_uid,
                &entry.attested_lifetime(),
                &approver,
                &receipt,
            );
            let mut store =
                PendingApprovalStore::open(fixture.home().join(format!("forged{index}.toml")))
                    .unwrap();
            store.insert(entry.clone(), now()).unwrap();
            store
                .record_protected_attestation_at(
                    &entry.approval_nonce,
                    blob,
                    approver,
                    receipt,
                    None,
                    now(),
                )
                .unwrap();
            assert_eq!(
                store
                    .get(&entry.approval_nonce)
                    .unwrap()
                    .attestation_version,
                6
            );
            let forged = IntentConsented {
                store,
                entry: entry.clone(),
                intent: intent.clone(),
                blob,
                policy: consented.policy.clone(),
            };
            assert_eq!(
                verify_intent(&fixture, &forged, intent, &decision, now())
                    .unwrap_err()
                    .code(),
                code,
                "{label}"
            );
        }
        assert!(verify_intent(&fixture, &consented, &consented.intent, &decision, now()).is_ok());
    }

    /// Producing an intent witness and reopening the store leave the inbox
    /// bytes unchanged, and the fact digest follows the documented layout
    /// over the signed times.
    #[test]
    #[serial]
    fn intent_witness_keeps_signed_bytes_and_fact_digest_layout() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let consented = intent_consent(&fixture, 3_600_000, |_| {});
        let decision = fixture.decision(3_600_000);
        let before = std::fs::read(fixture.store_path()).unwrap();
        let witness =
            verify_intent(&fixture, &consented, &consented.intent, &decision, now()).unwrap();
        assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
        let IntentConsented {
            store,
            entry,
            intent,
            blob,
            policy,
        } = consented;
        drop(store);
        let reopened = IntentConsented {
            store: PendingApprovalStore::open(fixture.store_path()).unwrap(),
            entry,
            intent,
            blob,
            policy,
        };
        let again = verify_intent(&fixture, &reopened, &reopened.intent, &decision, now()).unwrap();
        assert_eq!(std::fs::read(fixture.store_path()).unwrap(), before);
        assert_eq!(again.fact_digest(), witness.fact_digest());

        let receipt = receipt_of(&reopened.store, &reopened.entry.approval_nonce);
        let mut preimage = FACT_LABEL_APPROVAL.to_vec();
        for field in [
            NAME.as_bytes(),
            b"stellar:mainnet",
            reopened.entry.approval_nonce.as_bytes(),
        ] {
            preimage.extend(u32::try_from(field.len()).unwrap().to_be_bytes());
            preimage.extend(field);
        }
        preimage.push(1);
        preimage.extend(reopened.intent.digest().as_bytes());
        preimage.extend(reopened.entry.created_at_unix_ms.to_be_bytes());
        preimage.extend(reopened.entry.expires_at_unix_ms.to_be_bytes());
        preimage.extend(receipt.digest().unwrap());
        preimage.extend(reopened.policy.digest());
        let independent: [u8; 32] = sha2::Sha256::digest(&preimage).into();
        assert_eq!(witness.fact_digest(), independent);
        assert_eq!(witness.created_at_ms(), reopened.entry.created_at_unix_ms);
        assert_eq!(witness.expires_at_ms(), reopened.entry.expires_at_unix_ms);
        assert_ne!(
            witness.expires_at_ms(),
            witness.execution_expires_at_ms(),
            "the signed expiry and the execution expiry differ here"
        );
    }

    /// An envelope witness reports the envelope text, the receipt's verified
    /// time as consent, and the signed expiry as its execution expiry.
    #[test]
    #[serial]
    fn envelope_witness_reports_its_pending_lifetime() {
        let fixture = ProtectedConsentFixture::new(NAME);
        let entry = fixture.payment(DEFAULT_TTL_MS);
        let consented = consent(&fixture, &entry);
        let expected = payment_expectation(&entry);
        let witness = verify(&fixture, &consented, &expected, &consented.policy, now()).unwrap();
        let receipt = receipt_of(&consented.store, &consented.nonce);
        assert_eq!(witness.subject_kind(), SubjectKind::EnvelopeText);
        assert_eq!(witness.consent_at_ms(), receipt.verified_at_unix_ms());
        assert_eq!(witness.execution_expires_at_ms(), entry.expires_at_unix_ms);
        assert_eq!(witness.expires_at_ms(), entry.expires_at_unix_ms);
        assert!(
            witness.execution_expires_at_ms() - witness.consent_at_ms() > APPROVAL_EXECUTION_MAX_MS,
            "the execution cap does not apply to an envelope witness"
        );
    }
}
