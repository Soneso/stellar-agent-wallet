//! Verification of a protected approval against its durable record instead of
//! the pending store.

use super::*;
use crate::approval::attestation::{AttestedApprover, AttestedLifetime};
use crate::approval::presence::PresenceReceipt;
use crate::audit_log::OutboxRowRef;

/// The stored state of a durable approval. Expiry is no state: verification
/// derives it from the clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDisposition {
    /// Not consumed and not revoked.
    Pending,
    /// The bound operation consumed the approval.
    Consumed,
    /// The approval was revoked, and verification refuses it.
    Revoked,
}

/// What a durable record keeps to verify its consent again.
///
/// The attestation authenticates the receipt and the process user. The
/// challenge subject and the outbox row are not part of it: the authenticated
/// store vouches for them.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalPayloadFacts {
    /// The attestation the operator's approval produced.
    pub attestation: [u8; 32],
    /// The WebAuthn receipt of the consent.
    pub receipt: PresenceReceipt,
    /// The process user the attestation binds.
    pub process_uid: String,
    /// For an intent approval, the subject of the envelope whose passkey
    /// challenge was signed.
    pub challenge_subject: Option<[u8; 32]>,
    /// The outbox row of the consent, when it was queued.
    pub outbox_row: Option<OutboxRowRef>,
}

impl std::fmt::Debug for ApprovalPayloadFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalPayloadFacts")
            .finish_non_exhaustive()
    }
}

/// The times and receipt digest of a consent. They stay after the payload is
/// released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalConsentFacts {
    /// When the receipt was verified.
    pub consent_at_ms: u64,
    /// First time at which execution refuses.
    pub execution_expires_at_ms: u64,
    /// Digest of the receipt.
    pub receipt_sha256: [u8; 32],
    /// The inputs of verification, or `None` after their release.
    pub payload: Option<ApprovalPayloadFacts>,
}

/// The fields of a durable approval record. They grant no authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRecordFacts {
    /// Record id.
    pub id: [u8; 32],
    /// Id of the operation the approval belongs to.
    pub operation_id: [u8; 16],
    /// The approval nonce, which the attestation binds.
    pub nonce: String,
    /// The stored disposition.
    pub disposition: ApprovalDisposition,
    /// When the approval was first consumed.
    pub consumed_at_ms: Option<u64>,
    /// When the approval was revoked.
    pub revoked_at_ms: Option<u64>,
    /// The approved action kind.
    pub kind: ApprovedKind,
    /// How the subject names its transaction.
    pub subject_kind: SubjectKind,
    /// The digest the attestation binds.
    pub subject: [u8; 32],
    /// Intent digest of the operation.
    pub intent_digest: [u8; 32],
    /// When the approval was created; the attestation binds it.
    pub created_at_ms: u64,
    /// Until when consent can be given; the attestation binds it.
    pub expires_at_ms: u64,
    /// Lifetime the policy rule gave the approval. Verification requires it to
    /// equal expiry minus creation.
    pub rule_ttl_ms: u64,
    /// The consent, once recorded. It is written once.
    pub consent: Option<ApprovalConsentFacts>,
}

/// A record read from the authenticated store, with the profile and chain of
/// that store.
///
/// Building one grants nothing: only [`verify_durable_approval`] and
/// [`verify_durable_intent_approval`] turn it into an [`ApprovalWitness`]. The
/// caller must take the record from the authenticated store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalFacts {
    profile: String,
    chain: Caip2,
    record: ApprovalRecordFacts,
}

impl ApprovalFacts {
    /// Joins `record` to the profile and chain of the store it was read from.
    #[must_use]
    pub fn new(profile: String, chain: Caip2, record: ApprovalRecordFacts) -> Self {
        Self {
            profile,
            chain,
            record,
        }
    }

    /// The profile of the store.
    #[must_use]
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// The chain of the store.
    #[must_use]
    pub fn chain(&self) -> Caip2 {
        self.chain
    }

    /// The record.
    #[must_use]
    pub fn record(&self) -> &ApprovalRecordFacts {
        &self.record
    }
}

fn wrong_kind() -> WalletError {
    WalletError::Approval(ApprovalFailure::WrongKind {
        detail: "the approval does not bind this kind of subject".to_owned(),
    })
}

fn expired(detail: &str) -> WalletError {
    WalletError::Approval(ApprovalFailure::Expired {
        detail: detail.to_owned(),
    })
}

/// Verifies the consent of a durable envelope approval against `expected`.
///
/// `presented` is the attestation the caller's own ceremony returned. Without
/// it, the attestation of the record is verified.
///
/// The pending store is not read. `operation` is the operation the caller was
/// admitted for, and the record must belong to it in every state. A consumed
/// record still verifies: the witness proves consent, and the locked
/// authorization transaction decides reuse.
///
/// # Errors
///
/// Each check refuses before the next:
///
/// 1. `approval.not_found` for absent facts.
/// 2. `approval.binding_mismatch` for a standard profile, or another profile or
///    chain.
/// 3. `approval.revoked`; `approval.presence_required` or, after the waiting
///    time, `approval.expired` without consent; `approval.expired` for a
///    released payload.
/// 4. `approval.wrong_kind` for another kind or subject kind, and
///    `approval.attestation_invalid` for another subject.
/// 5. The refusals of the attestation key, then `approval.attestation_invalid`
///    for a proof or a stored clock that does not verify.
/// 6. `approval.expired` outside the waiting or the execution window.
/// 7. The refusals of the current policy and of the receipt, as in
///    [`verify_approval`].
/// 8. `approval.binding_mismatch` without an operation, and `approval.consumed`
///    for another operation.
#[allow(clippy::too_many_arguments, reason = "explicit verification boundary")]
pub fn verify_durable_approval(
    facts: Option<&ApprovalFacts>,
    operation: Option<&[u8; 16]>,
    presented: Option<&[u8; 32]>,
    profile: &Profile,
    profile_name: &str,
    expected: &ApprovalExpectation,
    policy: &VerifiedPolicy,
    now_ms: u64,
) -> Result<ApprovalWitness, WalletError> {
    verify(
        facts,
        operation,
        presented,
        profile,
        profile_name,
        expected,
        None,
        policy,
        now_ms,
    )
}

/// Verifies the consent of a durable intent approval under a fresh policy
/// decision.
///
/// `presented` is used as in [`verify_durable_approval`]. The signed lifetime
/// stands when the decision is Allow. A decision that requires approval must
/// give the same lifetime. The envelope may have been rebuilt since the consent,
/// so the waiting time bounds only the consent; the execution window bounds the
/// use.
///
/// # Errors
///
/// The refusals of [`verify_durable_approval`], in its order. In step 4 an
/// envelope approval returns `approval.wrong_kind`. After step 5,
/// `approval.attestation_invalid` answers a decision that does not govern the
/// intent.
#[allow(
    clippy::too_many_arguments,
    reason = "each input belongs to the verification boundary"
)]
pub fn verify_durable_intent_approval(
    facts: Option<&ApprovalFacts>,
    operation: Option<&[u8; 16]>,
    presented: Option<&[u8; 32]>,
    profile: &Profile,
    profile_name: &str,
    intent: &ClassicIntent,
    decision: &ProtectedDecision,
    policy: &VerifiedPolicy,
    now_ms: u64,
) -> Result<ApprovalWitness, WalletError> {
    verify(
        facts,
        operation,
        presented,
        profile,
        profile_name,
        &ApprovalExpectation {
            kind: intent.approved_kind(),
            subject: *intent.digest().as_bytes(),
        },
        Some((intent, decision)),
        policy,
        now_ms,
    )
}

fn consent(
    record: &ApprovalRecordFacts,
    now: u64,
) -> Result<(&ApprovalConsentFacts, &ApprovalPayloadFacts), WalletError> {
    if record.disposition == ApprovalDisposition::Revoked {
        return Err(WalletError::Approval(ApprovalFailure::Revoked {
            detail: "this approval has been revoked".to_owned(),
        }));
    }
    let Some(consent) = &record.consent else {
        return Err(if now >= record.expires_at_ms {
            expired("the consent is outside the waiting window")
        } else {
            WalletError::Approval(ApprovalFailure::PresenceRequired)
        });
    };
    let payload = consent
        .payload
        .as_ref()
        .ok_or_else(|| expired("the approval is outside its execution window"))?;
    Ok((consent, payload))
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "shared ordered proof verification"
)]
fn verify(
    facts: Option<&ApprovalFacts>,
    operation: Option<&[u8; 16]>,
    presented: Option<&[u8; 32]>,
    profile: &Profile,
    profile_name: &str,
    expected: &ApprovalExpectation,
    intent: Option<(&ClassicIntent, &ProtectedDecision)>,
    policy: &VerifiedPolicy,
    now: u64,
) -> Result<ApprovalWitness, WalletError> {
    let facts = facts.ok_or_else(|| {
        WalletError::Approval(ApprovalFailure::NotFound {
            detail: "no durable approval record for that nonce".to_owned(),
        })
    })?;
    if !profile.protection_requirements().is_protected()
        || facts.chain != profile.chain_id
        || facts.profile != profile_name
    {
        return Err(WalletError::Approval(ApprovalFailure::BindingMismatch {
            detail: "the durable approval has another profile or chain".to_owned(),
        }));
    }
    let record = &facts.record;
    let (consent, payload) = consent(record, now)?;
    let subject_kind = if intent.is_some() {
        SubjectKind::IntentDigest
    } else {
        SubjectKind::EnvelopeText
    };
    if record.subject_kind != subject_kind || record.kind != expected.kind {
        return Err(wrong_kind());
    }
    if record.subject != expected.subject {
        return Err(invalid("the approval approves another transaction"));
    }
    let binding = AttestationBinding::new(&facts.profile, facts.chain.caip2_str());
    let approver = AttestedApprover::MainnetPasskey {
        credential_id_b64url: payload.receipt.credential_id_b64url(),
    };
    let scope = AttestationScope::pending_for_subject(
        crate::approval::protected_attestation_version(subject_kind),
        AttestedLifetime::new(
            record.kind.kind_name(),
            record.created_at_ms,
            record.expires_at_ms,
        ),
        Some(&approver),
        Some(&payload.receipt),
        subject_kind,
    )
    .ok_or(WalletError::Approval(ApprovalFailure::PresenceRequired))?;
    let key = attestation_key(profile, profile_name)?;
    if !verify_attestation(
        &key,
        &binding,
        &record.nonce,
        &record.subject,
        &payload.process_uid,
        &scope,
        presented.unwrap_or(&payload.attestation),
    ) || payload.receipt.digest() != Some(consent.receipt_sha256)
    {
        return Err(invalid("the attestation does not verify"));
    }
    if record.expires_at_ms.checked_sub(record.created_at_ms) != Some(record.rule_ttl_ms)
        || consent.consent_at_ms != payload.receipt.verified_at_unix_ms()
    {
        return Err(invalid("the consent clocks do not match the signed facts"));
    }
    if let Some((intent, decision)) = intent {
        if !matches!(
            decision.decision(),
            Decision::Allow | Decision::RequireApproval(_)
        ) || *decision.scope() != AuthorityScope::Classic
            || decision.profile() != profile_name
            || decision.chain_id() != binding.chain_id
            || decision.policy_digest() != policy.digest()
            || *intent.base().policy_digest() != policy.digest()
            || intent.base().chain_id() != binding.chain_id
            || (matches!(decision.decision(), Decision::RequireApproval(_))
                && decision.governing_ttl_ms() != record.rule_ttl_ms)
        {
            return Err(invalid("the decision does not govern this approval"));
        }
    } else if now < record.created_at_ms || now >= record.expires_at_ms {
        return Err(expired("the approval is outside its lifetime"));
    }
    let execution = intent_clocks(
        record.created_at_ms,
        record.expires_at_ms,
        consent.consent_at_ms,
        record.rule_ttl_ms,
        now,
    )?;
    if now >= consent.execution_expires_at_ms {
        return Err(expired("the approval is outside its execution window"));
    }
    let current =
        PresenceApprovalAuthority::for_profile(profile_name)?.load_current_compare_only()?;
    super::verify_current_policy_identity(&current, profile.chain_id, policy)?;
    super::super::presence::verify_receipt_for_facts(
        facts,
        &binding,
        policy,
        intent.map(|(intent, _)| intent),
        now,
    )?;
    let operation = operation.ok_or_else(|| {
        WalletError::Approval(ApprovalFailure::BindingMismatch {
            detail: "the call names no admitted operation".to_owned(),
        })
    })?;
    if !approval_operation_matches(&record.operation_id, Some(operation)) {
        return Err(WalletError::Approval(ApprovalFailure::Consumed {
            detail: "this approval belongs to another operation".to_owned(),
        }));
    }
    Ok(ApprovalWitness {
        profile: facts.profile.clone(),
        chain: facts.chain,
        nonce: record.nonce.clone(),
        kind: record.kind,
        subject: record.subject,
        created_at_ms: record.created_at_ms,
        expires_at_ms: record.expires_at_ms,
        presence_receipt_digest: consent.receipt_sha256,
        policy_digest: policy.digest(),
        subject_kind,
        consent_at_ms: consent.consent_at_ms,
        execution_expires_at_ms: execution.min(consent.execution_expires_at_ms),
        challenge_subject: payload.challenge_subject,
    })
}

/// Whether the caller was admitted for the operation the approval belongs to.
/// An absent operation never matches.
#[must_use]
pub fn approval_operation_matches(recorded: &[u8; 16], admitted: Option<&[u8; 16]>) -> bool {
    admitted == Some(recorded)
}
