//! Read-only verification of a stored approval, for status output.
//!
//! An inspection reports whether the retained consent verifies at one time. It
//! is no permission to sign or retry: a commit compares its own expected
//! subject and checks single use. The time comes from the caller, and no stored
//! clock floor is read or raised.

use zeroize::Zeroizing;

use super::attestation::{AttestationScope, AttestedApprover, AttestedLifetime};
use super::presence::{PresenceReceipt, approval_view_subject};
use super::subject::SubjectKind;
use super::witness::{ApprovalDisposition, ApprovalFacts, ApprovedKind, intent_clocks};
use super::{ApprovalError, ApprovalKind, AttestationBinding, PendingApproval};
use crate::error::{ApprovalFailure, WalletError};
use crate::policy::v1::{PolicyStateStore, verified};
use crate::profile::{caip2::Caip2, owner_key::OwnerKeyContext, schema::Profile};
use crate::protected::verified_policy::VerifiedPolicy;

/// Why an inspection gave its result. One entry can fail several checks; the
/// result names the first check that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectionReason {
    /// The approval was consumed.
    Consumed,
    /// The operator rejected the approval.
    Rejected,
    /// The durable approval was revoked.
    Revoked,
    /// The entry holds no attestation.
    NotAttested,
    /// The proof, or a fact it binds, does not verify.
    AttestationInvalid,
    /// Evidence, the attestation key or the current policy cannot be read, or
    /// the entry has no form this inspection can verify.
    VerificationUnavailable,
    /// The stored expiry or execution boundary has passed.
    Expired,
    /// The stored intent or receipt names an earlier signature of the policy.
    PolicyResigned,
    /// The stored intent names a different signer from the enrolled one.
    EnrolledSignerMismatch,
    /// The current policy no longer lists the receipt's credential.
    CredentialRemoved,
    /// The attestation version or the kind does not belong to the subject kind.
    KindMismatch,
    /// The consent or the supplied time is outside the signed or supplied
    /// window.
    WindowClosed,
    /// Every check passed.
    Ok,
}

/// The result of one inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Inspection {
    /// Whether the retained evidence verifies at the supplied time.
    pub valid: bool,
    /// The first failed check, or [`InspectionReason::Ok`].
    pub reason: InspectionReason,
}

impl Inspection {
    fn because(reason: InspectionReason) -> Self {
        Self {
            valid: reason == InspectionReason::Ok,
            reason,
        }
    }

    /// The result when evidence or its verification context cannot be loaded.
    #[must_use]
    pub fn unavailable() -> Self {
        Self::because(InspectionReason::VerificationUnavailable)
    }
}

/// The stored evidence to inspect.
#[derive(Debug, Clone, Copy)]
pub enum InspectionEntry<'a> {
    /// An entry of the pending store. Clone it with [`read_pending_approval`],
    /// so its lock is free during the inspection.
    Pending(&'a PendingApproval),
    /// The authenticated durable record of the nonce.
    Durable(&'a ApprovalFacts),
}

/// Execution bounds from another authenticated source. They can only narrow the
/// window of the retained consent.
#[derive(Debug, Clone, Copy)]
pub struct ExecutionWindow {
    /// First allowed time in Unix milliseconds.
    pub consent_at_ms: u64,
    /// First refused time in Unix milliseconds.
    pub expires_at_ms: u64,
}

/// The key and policy one inspection verifies under. The key is zeroized on
/// drop, and debug output names no field.
pub struct InspectionContext<'a> {
    key: Zeroizing<[u8; 32]>,
    policy: Option<(VerifiedPolicy, Profile)>,
    profile: &'a str,
    chain: Caip2,
    execution_window: Option<ExecutionWindow>,
}

impl std::fmt::Debug for InspectionContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectionContext").finish_non_exhaustive()
    }
}

impl<'a> InspectionContext<'a> {
    /// Checks the structure of `entry`, then loads the attestation key and, for
    /// a protected profile, the current signed policy. A consumed, rejected or
    /// malformed entry therefore answers without a keyring prompt.
    ///
    /// Returns `Ok(None)` for a pending kind that inspection does not support.
    ///
    /// # Errors
    /// Returns the inspection result when the structure refuses, or when the
    /// key or the policy cannot be loaded.
    pub fn for_entry(
        entry: InspectionEntry<'_>,
        profile_name: &'a str,
        profile: &Profile,
        execution_window: Option<ExecutionWindow>,
    ) -> Result<Option<Self>, Inspection> {
        if precheck(entry, profile_name, profile.chain_id)?.is_none() {
            return Ok(None);
        }
        let key = super::load_attestation_key(
            &profile.attestation_key_id,
            &OwnerKeyContext::for_profile(profile_name, profile),
        )
        .map_err(|_| Inspection::unavailable())?;
        let key = Zeroizing::new(
            key.as_slice()
                .try_into()
                .map_err(|_| Inspection::unavailable())?,
        );
        let policy = if profile.protection_requirements().is_protected() {
            Some(load_policy(profile_name, profile).ok_or_else(Inspection::unavailable)?)
        } else {
            None
        };
        Ok(Some(Self {
            key,
            policy,
            profile: profile_name,
            chain: profile.chain_id,
            execution_window,
        }))
    }
}

/// The verified policy and the persisted profile used for a read-only inspection.
/// A running inbox can outlive a signer change. The signer still needs its own
/// owner-signed identity check.
#[must_use]
pub fn load_policy(name: &str, profile: &Profile) -> Option<(VerifiedPolicy, Profile)> {
    let inputs = super::presence_policy::PresenceApprovalAuthority::for_profile(name)
        .ok()?
        .load_inputs()
        .ok()?;
    if profile.protection_requirements() != inputs.profile.protection_requirements() {
        return None;
    }
    let policy =
        verified::inspect_verified_policy(&inputs.policy_load(name), PolicyStateStore::new())
            .verified
            .ok()?;
    crate::protected::enablement::verify_enablement_bindings(
        &policy,
        name,
        &inputs.profile,
        &inputs.profile_dir,
        &crate::protected::enablement::read_enablement_nonce,
    )
    .ok()?;
    Some((policy, inputs.profile))
}

/// Inspects stored evidence under a freshly loaded context.
///
/// Returns `None` for a pending kind that inspection does not support. Report
/// its validity as unknown, not as invalid.
#[must_use]
pub fn inspect_stored_approval(
    entry: InspectionEntry<'_>,
    now_ms: u64,
    profile_name: &str,
    profile: &Profile,
    execution_window: Option<ExecutionWindow>,
) -> Option<Inspection> {
    inspect_stored_approval_with_profile(entry, now_ms, profile_name, profile, execution_window).0
}

/// Returns the inspection and the persisted profile used to verify its receipt.
/// An entry without an attestation needs no receipt check and returns no profile.
#[must_use]
pub fn inspect_stored_approval_with_profile(
    entry: InspectionEntry<'_>,
    now_ms: u64,
    profile_name: &str,
    profile: &Profile,
    execution_window: Option<ExecutionWindow>,
) -> (Option<Inspection>, Option<Profile>) {
    match InspectionContext::for_entry(entry, profile_name, profile, execution_window) {
        Ok(Some(ctx)) => (
            Some(inspect_approval(entry, now_ms, &ctx)),
            ctx.policy.map(|(_, profile)| profile),
        ),
        Ok(None) => (None, None),
        Err(inspection) => (Some(inspection), None),
    }
}

/// Verifies stored evidence under `ctx` and changes nothing.
///
/// A pending kind that inspection does not support reports
/// [`InspectionReason::VerificationUnavailable`]. Use
/// [`inspect_stored_approval`] or [`InspectionContext::for_entry`] to tell it
/// apart.
#[must_use]
pub fn inspect_approval(
    entry: InspectionEntry<'_>,
    now_ms: u64,
    ctx: &InspectionContext<'_>,
) -> Inspection {
    let proof = match precheck(entry, ctx.profile, ctx.chain) {
        Ok(Some(proof)) => proof,
        Ok(None) => return Inspection::unavailable(),
        Err(result) => return result,
    };
    Inspection::because(inspect_proof(entry, &proof, now_ms, ctx))
}

struct Proof<'a> {
    nonce: &'a str,
    uid: &'a str,
    kind: &'a str,
    subject_kind: SubjectKind,
    subject: [u8; 32],
    created: u64,
    expires: u64,
    version: u32,
    approver: AttestedApprover,
    receipt: Option<&'a PresenceReceipt>,
    attestation: [u8; 32],
}

fn supported(kind: &ApprovalKind) -> bool {
    matches!(
        kind,
        ApprovalKind::PaymentSimulated { .. }
            | ApprovalKind::ClaimSimulated { .. }
            | ApprovalKind::TrustlineSimulated { .. }
            | ApprovalKind::X402Payment { .. }
    )
}

fn precheck<'a>(
    entry: InspectionEntry<'a>,
    profile: &str,
    chain: Caip2,
) -> Result<Option<Proof<'a>>, Inspection> {
    use InspectionReason as R;
    let invalid = || Inspection::because(R::AttestationInvalid);
    let not_attested = || Inspection::because(R::NotAttested);
    let proof = match entry {
        InspectionEntry::Pending(entry) => {
            match entry.kind {
                ApprovalKind::Consumed { .. } => return Err(Inspection::because(R::Consumed)),
                ApprovalKind::Rejected { .. } => return Err(Inspection::because(R::Rejected)),
                _ if !supported(&entry.kind) => return Ok(None),
                _ => {}
            }
            if entry.expires_at_unix_ms < entry.created_at_unix_ms {
                return Err(invalid());
            }
            if entry.attestation_blob_b64.is_none() {
                return Err(not_attested());
            }
            let attestation = entry.decoded_attestation_blob().ok_or_else(invalid)?;
            if entry
                .mainnet_presence
                .as_ref()
                .is_some_and(|r| !r.is_well_formed())
                || matches!(
                    entry.attestation_version,
                    super::PROTECTED_ATTESTATION_VERSION
                        | super::PROTECTED_INTENT_ATTESTATION_VERSION
                ) && entry.mainnet_presence.is_none()
            {
                return Err(invalid());
            }
            super::verify_stored_destination(&entry.kind).map_err(|_| invalid())?;
            let subject =
                approval_view_subject(entry, &AttestationBinding::new(profile, chain.caip2_str()))
                    .map_err(|_| invalid())?;
            if !matches!(
                entry.attestation_version,
                super::PENDING_ATTESTATION_VERSION
                    | super::PROTECTED_ATTESTATION_VERSION
                    | super::PROTECTED_INTENT_ATTESTATION_VERSION
            ) {
                return Err(Inspection::unavailable());
            }
            let approver = entry
                .attested_approver
                .clone()
                .ok_or_else(Inspection::unavailable)?;
            // A pending entry holds no intent digest and no challenge subject.
            // An intent approval therefore verifies only from its durable
            // record.
            if entry.subject_kind == SubjectKind::IntentDigest {
                return Err(Inspection::unavailable());
            }
            Proof {
                nonce: &entry.approval_nonce,
                uid: &entry.process_uid,
                kind: entry.kind.kind_name(),
                subject_kind: entry.subject_kind,
                subject,
                created: entry.created_at_unix_ms,
                expires: entry.expires_at_unix_ms,
                version: entry.attestation_version,
                approver,
                receipt: entry.mainnet_presence.as_ref(),
                attestation,
            }
        }
        InspectionEntry::Durable(facts) => {
            let record = facts.record();
            match record.disposition {
                ApprovalDisposition::Consumed => return Err(Inspection::because(R::Consumed)),
                ApprovalDisposition::Revoked => return Err(Inspection::because(R::Revoked)),
                ApprovalDisposition::Pending => {}
            }
            if record.expires_at_ms < record.created_at_ms {
                return Err(invalid());
            }
            let consent = record.consent.as_ref().ok_or_else(not_attested)?;
            let payload = consent
                .payload
                .as_ref()
                .ok_or_else(Inspection::unavailable)?;
            if !payload.receipt.is_well_formed() {
                return Err(invalid());
            }
            Proof {
                nonce: &record.nonce,
                uid: &payload.process_uid,
                kind: record.kind.kind_name(),
                subject_kind: record.subject_kind,
                subject: record.subject,
                created: record.created_at_ms,
                expires: record.expires_at_ms,
                version: super::protected_attestation_version(record.subject_kind),
                approver: AttestedApprover::MainnetPasskey {
                    credential_id_b64url: payload.receipt.credential_id_b64url(),
                },
                receipt: Some(&payload.receipt),
                attestation: payload.attestation,
            }
        }
    };
    Ok(Some(proof))
}

fn inspect_proof(
    entry: InspectionEntry<'_>,
    proof: &Proof<'_>,
    now: u64,
    ctx: &InspectionContext<'_>,
) -> InspectionReason {
    use InspectionReason as R;
    let canonical = proof.subject_kind == SubjectKind::IntentDigest;
    let consent = proof.receipt.map(PresenceReceipt::verified_at_unix_ms);
    let expiry = match entry {
        InspectionEntry::Durable(facts) => facts
            .record()
            .consent
            .as_ref()
            .map(|c| c.execution_expires_at_ms),
        InspectionEntry::Pending(_) => Some(proof.expires),
    };
    if expiry.is_some_and(|expiry| now >= expiry) || (!canonical && now >= proof.expires) {
        return R::Expired;
    }
    if let Some((policy, _)) = &ctx.policy
        && let Some(receipt) = proof.receipt
    {
        if !receipt.names_policy(policy) {
            return R::PolicyResigned;
        }
        if policy.protections().is_none_or(|body| {
            !body.approval_credentials.iter().any(|credential| {
                credential.credential_id_b64url() == receipt.credential_id_b64url()
            })
        }) {
            return R::CredentialRemoved;
        }
    }
    let scope = AttestationScope::pending_for_subject(
        proof.version,
        AttestedLifetime::new(proof.kind, proof.created, proof.expires),
        Some(&proof.approver),
        proof.receipt,
        proof.subject_kind,
    );
    let Some(scope) = scope else {
        return if proof.version != super::protected_attestation_version(proof.subject_kind)
            && proof.version != super::PENDING_ATTESTATION_VERSION
        {
            R::KindMismatch
        } else {
            R::AttestationInvalid
        };
    };
    if canonical && proof.kind == ApprovedKind::X402Payment.kind_name() {
        return R::KindMismatch;
    }
    if now < proof.created
        || consent.is_some_and(|at| at < proof.created || at >= proof.expires || at > now)
        || ctx
            .execution_window
            .is_some_and(|window| now < window.consent_at_ms || now >= window.expires_at_ms)
    {
        return R::WindowClosed;
    }
    if canonical
        && consent.is_some_and(|at| {
            intent_clocks(
                proof.created,
                proof.expires,
                at,
                proof.expires - proof.created,
                now,
            )
            .is_err()
        })
    {
        return R::WindowClosed;
    }
    let passkey = matches!(scope, AttestationScope::V5(..) | AttestationScope::V6(..));
    if ctx.policy.is_some() && !passkey {
        return R::AttestationInvalid;
    }
    let binding = AttestationBinding::new(ctx.profile, ctx.chain.caip2_str());
    if !super::verify_attestation(
        &ctx.key,
        &binding,
        proof.nonce,
        &proof.subject,
        proof.uid,
        &scope,
        &proof.attestation,
    ) {
        return R::AttestationInvalid;
    }
    if let InspectionEntry::Durable(facts) = entry {
        let record = facts.record();
        if facts.profile() != ctx.profile
            || facts.chain() != ctx.chain
            || (canonical && record.subject != record.intent_digest)
            || record.expires_at_ms.checked_sub(record.created_at_ms) != Some(record.rule_ttl_ms)
            || record.consent.as_ref().is_none_or(|c| {
                Some(c.consent_at_ms) != consent
                    || proof.receipt.and_then(PresenceReceipt::digest) != Some(c.receipt_sha256)
            })
        {
            return R::AttestationInvalid;
        }
    }
    if let AttestationScope::V5(_, _, receipt) | AttestationScope::V6(_, _, receipt) = scope {
        let Some((policy, _)) = &ctx.policy else {
            return R::VerificationUnavailable;
        };
        let digest = canonical.then_some(&proof.subject);
        let verified = match entry {
            InspectionEntry::Pending(entry) => super::presence::verify_receipt_for_inspection(
                entry, receipt, &binding, policy, digest, now,
            ),
            InspectionEntry::Durable(facts) => super::presence::verify_receipt_for_inspection(
                facts, receipt, &binding, policy, digest, now,
            ),
        };
        if verified.is_err() {
            return R::AttestationInvalid;
        }
    }
    R::Ok
}

/// Opens the pending store, clones the entry of `nonce` and releases the lock,
/// so the caller can read policy or durable state without holding it.
///
/// # Errors
/// Every failure to open the store returns `approval.store_open_failed`, as
/// [`store_open_error`] states.
pub fn read_pending_approval(
    path: &std::path::Path,
    nonce: &str,
) -> Result<Option<PendingApproval>, WalletError> {
    super::open_with_retry(
        path,
        super::DEFAULT_RETRY_ATTEMPTS,
        super::DEFAULT_RETRY_BACKOFF,
    )
    .map(|store| store.get(nonce).cloned())
    .map_err(|error| store_open_error(&error))
}

/// The unexpired rejection of `nonce` in the inbox at `path`. A missing, locked
/// or unreadable inbox gives none: a rejection only informs the agent, and the
/// caller decides without it.
#[must_use]
pub fn read_live_rejection(
    path: &std::path::Path,
    nonce: &str,
    now_ms: u64,
) -> Option<PendingApproval> {
    read_pending_approval(path, nonce)
        .inspect_err(|error| {
            tracing::debug!(
                code = error.code(),
                "the inbox cannot be read for a rejection"
            );
        })
        .ok()
        .flatten()
        .filter(|entry| {
            matches!(entry.kind, ApprovalKind::Rejected { .. }) && !entry.is_expired(now_ms)
        })
}

/// Maps a failure to open the store to `approval.store_open_failed`. The detail
/// names the cause, never a path or a stored value.
#[must_use]
pub fn store_open_error(error: &ApprovalError) -> WalletError {
    let cause = match error {
        ApprovalError::WriterLocked => "lock",
        ApprovalError::Permission { .. } => "permission",
        ApprovalError::Io { .. } => "I/O",
        ApprovalError::Toml { .. } => "decoding",
        ApprovalError::InvalidNonceLength { .. } => "approval ID decoding",
        ApprovalError::InvalidEntry { .. } => "entry decoding",
        _ => "store",
    };
    WalletError::Approval(ApprovalFailure::StoreOpenFailed {
        detail: format!("approval store open failed: {cause}"),
    })
}

#[cfg(test)]
mod tests;
