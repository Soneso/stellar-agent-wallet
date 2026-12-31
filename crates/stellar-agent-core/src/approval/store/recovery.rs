//! Recovery bindings, which let a repeated payment preparation find its first
//! approval instead of queuing a second one.
//!
//! A binding stores the profile, chain, operation, envelope digest and policy
//! of the payment beside its pending entry. The file does not authenticate it:
//! a binding can refuse an approval, never grant one. An older program without
//! recovery support drops the bindings when it writes the file.

use super::super::durable_write::refuse_unconfirmed;
use super::super::error::PaymentRejection;
use super::{ApprovalError, ApprovalKind, PendingApproval, PendingApprovalStore, StoreImage};
use crate::profile::caip2::Caip2;
use crate::profile::{ProtectionRequirements, ProtectionSetting};
use crate::protected::verified_policy::VerifiedPolicy;
use serde::{Deserialize, Serialize};

/// What identifies a payment preparation for recovery.
///
/// It grants no signing authority. A context whose chain differs from its
/// requirements, or a protected one without an operation, refuses as
/// [`ApprovalError::InvalidEntry`].
#[derive(Clone, Copy)]
pub struct PaymentRecoveryContext<'a> {
    /// Profile name.
    pub profile: &'a str,
    /// The profile's chain.
    pub chain: Caip2,
    /// Protection requirements of the stored profile.
    pub requirements: ProtectionRequirements,
    /// The policy verified for this preparation.
    pub policy: &'a VerifiedPolicy,
    /// Operation id and end of its waiting time in Unix milliseconds. Required
    /// for a protected profile.
    pub operation: Option<([u8; 16], u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryKey {
    profile: String,
    chain: Caip2,
    operation: Option<[u8; 16]>,
    subject: [u8; 32],
    policy_digest: [u8; 32],
    policy_sequence: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protections: Option<ProtectionSetting>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Disposition {
    Active,
    Expired,
    Rejected,
    Consumed,
    Collected,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recovery {
    key: RecoveryKey,
    #[serde(deserialize_with = "super::deserialize_approval_nonce")]
    nonce: String,
    created: u64,
    expires: u64,
    retain_until: u64,
    disposition: Disposition,
}

/// Version a new binding stores. A binding from before the version field has
/// neither a version nor protections.
const RECOVERY_KEY_VERSION: u32 = 1;

impl RecoveryKey {
    fn new(context: &PaymentRecoveryContext<'_>, envelope: &str) -> Self {
        Self {
            profile: context.profile.to_owned(),
            chain: context.chain,
            operation: context.operation.map(|(id, _)| id),
            subject: super::super::subject::approval_subject_classic(envelope),
            policy_digest: context.policy.digest(),
            policy_sequence: context.policy.sequence(),
            version: Some(RECOVERY_KEY_VERSION),
            protections: Some(context.requirements.setting()),
        }
    }

    fn same_identity(&self, other: &Self) -> bool {
        self.profile == other.profile
            && self.chain == other.chain
            && self.operation == other.operation
            && self.subject == other.subject
            && self.policy_digest == other.policy_digest
            && self.policy_sequence == other.policy_sequence
    }

    fn requirements(&self) -> Result<ProtectionRequirements, ApprovalError> {
        let setting = match (self.version, self.protections) {
            (Some(RECOVERY_KEY_VERSION), Some(setting)) => setting,
            (None, None) if self.chain.is_mainnet() && self.operation.is_some() => {
                ProtectionSetting::MainnetEquivalent
            }
            (None, None) if !self.chain.is_mainnet() && self.operation.is_none() => {
                ProtectionSetting::Standard
            }
            _ => return Err(malformed()),
        };
        ProtectionRequirements::derive(self.chain, Some(setting)).map_err(|_| malformed())
    }

    fn check_context(
        &self,
        context: &PaymentRecoveryContext<'_>,
        created: u64,
        expires: u64,
    ) -> Result<(), ApprovalError> {
        if context.chain != context.requirements.chain() {
            return Err(malformed());
        }
        self.check_shape(
            created,
            expires,
            context.operation.map_or(expires, |(_, end)| end),
        )
    }

    fn check_shape(
        &self,
        created: u64,
        expires: u64,
        retain_until: u64,
    ) -> Result<(), ApprovalError> {
        let requirements = self.requirements()?;
        if crate::profile::name::validate_path_component_ascii_safe(&self.profile).is_err()
            || self.policy_sequence < 0
            || (requirements.is_protected() && self.operation.is_none())
            || created >= expires
            || expires > retain_until
            || (self.operation.is_none() && expires != retain_until)
        {
            return Err(malformed());
        }
        Ok(())
    }
}

fn malformed() -> ApprovalError {
    ApprovalError::InvalidEntry {
        detail: "the payment recovery section is malformed".to_owned(),
    }
}

impl Recovery {
    /// Checks the fields of the binding alone. A failure refuses the whole
    /// file.
    fn check_shape(&self) -> Result<(), ApprovalError> {
        self.key
            .check_shape(self.created, self.expires, self.retain_until)
    }

    /// Checks the binding against its pending entry. A failure refuses only
    /// this payment.
    fn check_link(&self, entries: &[PendingApproval]) -> Result<(), ApprovalError> {
        let inconsistent = || ApprovalError::RecoveryInconsistent;
        let mut linked = entries.iter().filter(|e| e.approval_nonce == self.nonce);
        let Some(entry) = linked.next() else {
            return if self.disposition == Disposition::Active {
                Err(inconsistent())
            } else {
                Ok(())
            };
        };
        if linked.next().is_some() {
            return Err(inconsistent());
        }
        match &entry.kind {
            ApprovalKind::Rejected { .. } if self.disposition == Disposition::Rejected => {
                return Ok(());
            }
            ApprovalKind::Consumed { .. } if self.disposition == Disposition::Consumed => {}
            ApprovalKind::PaymentSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                ..
            } if matches!(self.disposition, Disposition::Active | Disposition::Expired) => {
                if super::super::subject::approval_subject_classic(envelope_xdr_b64)
                    != self.key.subject
                    || *envelope_sha256_hex != crate::hex::encode(&self.key.subject)
                {
                    return Err(inconsistent());
                }
            }
            _ => return Err(inconsistent()),
        }
        if (entry.created_at_unix_ms, entry.expires_at_unix_ms) != (self.created, self.expires) {
            return Err(inconsistent());
        }
        Ok(())
    }

    /// Only a caller that compared the payment can supply the time of that comparison.
    fn status(&self, matched_at: Option<u64>) -> Result<(), ApprovalError> {
        match self.disposition {
            Disposition::Active => Ok(()),
            Disposition::Rejected => Err(ApprovalError::Rejected(matched_at.and_then(|now| {
                if self.key.operation.is_some() {
                    Some(PaymentRejection::Operation)
                } else {
                    (now < self.retain_until).then_some(PaymentRejection::Until(self.retain_until))
                }
            }))),
            Disposition::Consumed => Err(ApprovalError::Consumed),
            Disposition::Expired | Disposition::Collected => Err(ApprovalError::Expired),
        }
    }
}

impl StoreImage {
    /// Checks the shape, the identity and the count of every binding.
    fn validate_recovery(&self) -> Result<(), ApprovalError> {
        for (i, binding) in self.payment_recovery.iter().enumerate() {
            binding.check_shape()?;
            if self.payment_recovery[..i]
                .iter()
                .any(|other| other.key.same_identity(&binding.key) || other.nonce == binding.nonce)
            {
                return Err(malformed());
            }
        }
        if !self.payment_recovery.is_empty() && self.retained_count() > super::MAX_PENDING_APPROVALS
        {
            return Err(malformed());
        }
        Ok(())
    }

    /// Checks every binding and completes the version and the protections of an
    /// unversioned one.
    ///
    /// Only two unversioned shapes have one meaning: mainnet with an operation
    /// is protected, and testnet without one is standard. Any other shape
    /// refuses, because a guess could lower the protection.
    pub(super) fn normalize_recovery(&mut self) -> Result<(), ApprovalError> {
        self.validate_recovery()?;
        for binding in &mut self.payment_recovery {
            let requirements = binding.key.requirements()?;
            binding.key.version = Some(RECOVERY_KEY_VERSION);
            binding.key.protections = Some(requirements.setting());
        }
        Ok(())
    }

    /// Records `disposition` on the binding of `nonce` and returns whether it
    /// changed. Collection closes only an active binding, so an earlier
    /// terminal disposition stands.
    pub(super) fn close_recovery(&mut self, nonce: &str, disposition: Disposition) -> bool {
        if let Some(binding) = self.payment_recovery.iter_mut().find(|b| b.nonce == nonce)
            && binding.disposition != disposition
            && (binding.disposition == Disposition::Active || disposition != Disposition::Collected)
        {
            binding.disposition = disposition;
            return true;
        }
        false
    }

    /// Records the expiry of every active binding past its end, drops the
    /// bindings past their retention, and returns whether any changed.
    pub(super) fn prune_recovery(&mut self, now: u64) -> bool {
        let mut changed = false;
        for binding in &mut self.payment_recovery {
            if binding.disposition == Disposition::Active && now >= binding.expires {
                binding.disposition = Disposition::Expired;
                changed = true;
            }
        }
        let before = self.payment_recovery.len();
        self.payment_recovery.retain(|b| now < b.retain_until);
        changed || before != self.payment_recovery.len()
    }

    pub(super) fn retained_count(&self) -> usize {
        self.entries
            .iter()
            .map(|e| &e.approval_nonce)
            .chain(self.payment_recovery.iter().map(|b| &b.nonce))
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }

    fn has_recovery_binding(&self, nonce: &str) -> bool {
        self.payment_recovery.iter().any(|b| b.nonce == nonce)
    }

    /// Refuses a new entry under a nonce that a payload or a binding holds.
    pub(super) fn refuse_duplicate_nonce(&self, nonce: &str) -> Result<(), ApprovalError> {
        if self.entries.iter().any(|e| e.approval_nonce == nonce)
            || self.has_recovery_binding(nonce)
        {
            return Err(ApprovalError::duplicate_nonce(nonce));
        }
        Ok(())
    }
}

impl PendingApprovalStore {
    /// The protection requirements a payment was queued under, or `None` for an
    /// entry without a binding.
    ///
    /// An expired binding still answers, and nothing is recorded.
    ///
    /// # Errors
    /// Returns [`ApprovalError::InvalidEntry`] for a malformed binding and
    /// [`ApprovalError::RecoveryInconsistent`] when it disagrees with its
    /// entry.
    pub fn recovery_requirements(
        &self,
        nonce: &str,
    ) -> Result<Option<ProtectionRequirements>, ApprovalError> {
        self.image
            .payment_recovery
            .iter()
            .find(|binding| binding.nonce == nonce)
            .map(|binding| {
                binding.check_shape()?;
                binding.check_link(&self.image.entries)?;
                binding.key.requirements()
            })
            .transpose()
    }

    /// Finds the live approval of an earlier preparation of the same payment.
    ///
    /// Returns `None` when no binding matches; the caller may then queue a new
    /// approval. The store is not changed, so an observed expiry is not
    /// recorded. Selection still examines a binding past its retention, whereas
    /// [`Self::recover_payment`] and [`Self::bind_payment`] ignore it.
    ///
    /// # Errors
    /// - [`ApprovalError::InvalidEntry`] for an invalid context, or any
    ///   malformed or duplicate binding in the store.
    /// - [`ApprovalError::RecoveryInconsistent`] when the binding, its entry,
    ///   the requirements or `subject_kind` disagree.
    /// - [`ApprovalError::Rejected`] or [`ApprovalError::Consumed`] for a
    ///   decided approval.
    /// - [`ApprovalError::Expired`] when `now` is outside the stored or the
    ///   given interval, or the entry was collected.
    pub fn select_payment_recovery(
        &self,
        context: PaymentRecoveryContext<'_>,
        envelope: &str,
        (created, expires): (u64, u64),
        subject_kind: super::super::subject::SubjectKind,
        now: u64,
    ) -> Result<Option<PendingApproval>, ApprovalError> {
        let key = RecoveryKey::new(&context, envelope);
        key.check_context(&context, created, expires)?;
        self.image.validate_recovery()?;
        let Some(binding) = self
            .image
            .payment_recovery
            .iter()
            .find(|b| b.key.same_identity(&key))
        else {
            return Ok(None);
        };
        if binding.key.requirements()? != context.requirements
            || binding.retain_until != context.operation.map_or(binding.expires, |(_, end)| end)
        {
            return Err(ApprovalError::RecoveryInconsistent);
        }
        binding.check_link(&self.image.entries)?;
        binding.status(Some(now))?;
        if now < binding.created || now >= binding.expires || now < created || now >= expires {
            return Err(ApprovalError::Expired);
        }
        self.bound_payment(&binding.nonce, context.chain, subject_kind)
            .map(|entry| Some(entry.clone()))
    }

    /// Returns the stored payment `nonce` of a live binding for reuse by a
    /// caller on `chain` whose consent binds `subject_kind`.
    ///
    /// # Errors
    /// [`ApprovalError::RecoveryInconsistent`] for an absent entry, another
    /// subject kind, a contract payment of another chain, or an entry whose
    /// envelope does not verify.
    fn bound_payment(
        &self,
        nonce: &str,
        chain: Caip2,
        subject_kind: super::super::subject::SubjectKind,
    ) -> Result<&PendingApproval, ApprovalError> {
        let entry = self.get(nonce).ok_or(ApprovalError::RecoveryInconsistent)?;
        if entry.subject_kind != subject_kind
            || matches!(
                &entry.kind,
                ApprovalKind::PaymentSimulated { sac_payment_context: Some(sac), .. }
                    if sac.chain() != chain
            )
            || !matches!(
                super::super::classic_entry_summary(&entry.kind),
                Some(Ok(_))
            )
        {
            return Err(ApprovalError::RecoveryInconsistent);
        }
        Ok(entry)
    }

    /// Returns the entry after checking that its binding, if any, belongs to this payment.
    ///
    /// A binding without an operation is compared by profile, chain and subject
    /// only. For a present entry, also check its link and disposition. A missing
    /// payload stays the caller's not-found refusal.
    ///
    /// # Errors
    /// Returns [`ApprovalError::RecoveryInconsistent`] when the binding names
    /// another payment, or the refusals of [`Self::check_payment_recovery`].
    pub fn checked_payment_recovery_entry(
        &self,
        nonce: &str,
        profile: &str,
        chain: Caip2,
        operation: [u8; 16],
        subject: [u8; 32],
        now: u64,
    ) -> Result<Option<&PendingApproval>, ApprovalError> {
        let entry = self.get(nonce);
        for binding in self
            .image
            .payment_recovery
            .iter()
            .filter(|b| b.nonce == nonce)
        {
            if binding.key.profile != profile
                || binding.key.chain != chain
                || binding.key.operation.is_some_and(|id| id != operation)
                || binding.key.subject != subject
            {
                return Err(ApprovalError::RecoveryInconsistent);
            }
            if entry.is_some() {
                binding.check_link(&self.image.entries)?;
                binding.status(Some(now))?;
            }
        }
        Ok(entry)
    }

    /// Refuses an approval whose recovery binding is decided or disagrees with
    /// its entry. An entry without a binding passes.
    ///
    /// The clock is not read, so the caller must check the interval of the
    /// entry.
    ///
    /// # Errors
    /// Returns [`ApprovalError::Expired`], [`ApprovalError::Rejected`] or
    /// [`ApprovalError::Consumed`] as recorded. Returns
    /// [`ApprovalError::RecoveryInconsistent`] when the binding disagrees with
    /// its entry.
    pub fn check_payment_recovery(&self, nonce: &str) -> Result<(), ApprovalError> {
        if let Some(binding) = self
            .image
            .payment_recovery
            .iter()
            .find(|b| b.nonce == nonce)
        {
            binding.check_link(&self.image.entries)?;
            binding.status(None)?;
        }
        Ok(())
    }

    /// [`Self::check_payment_recovery`] with the clock: an active binding at or
    /// after its expiry is recorded as expired and refuses. An earlier decision
    /// stands.
    ///
    /// # Errors
    /// The refusals of [`Self::check_payment_recovery`], or an error of the
    /// write that records the expiry. An inconsistent binding refuses before any
    /// write. [`ApprovalError::UnconfirmedWrite`] is as in [`Self::insert`].
    pub fn check_payment_recovery_at(
        &mut self,
        nonce: &str,
        now: u64,
    ) -> Result<(), ApprovalError> {
        refuse_unconfirmed(self.unconfirmed)?;
        let Some(index) = self
            .image
            .payment_recovery
            .iter()
            .position(|b| b.nonce == nonce)
        else {
            return Ok(());
        };
        self.image.payment_recovery[index].check_link(&self.image.entries)?;
        self.observe_recovery_expiry(index, now)?;
        self.image.payment_recovery[index].status(None)
    }

    /// Whether a recovery binding names `nonce`, in any state. Cleanup must not
    /// remove such an entry as unclaimed.
    #[must_use]
    pub fn has_recovery_binding(&self, nonce: &str) -> bool {
        self.image.has_recovery_binding(nonce)
    }

    /// Stores the expiry before the refusal, so a clock set back cannot revive
    /// the approval.
    fn observe_recovery_expiry(&mut self, index: usize, now: u64) -> Result<(), ApprovalError> {
        let binding = &self.image.payment_recovery[index];
        if binding.disposition != Disposition::Active || now < binding.expires {
            return Ok(());
        }
        self.commit(|image| {
            image.payment_recovery[index].disposition = Disposition::Expired;
            Ok(((), true))
        })
    }

    /// Returns the approval of an earlier preparation of the same payment, or
    /// queues a new one with its binding in one write.
    ///
    /// A new entry records `subject_kind`, the subject its consent binds, and a
    /// reused one must record the same. An entry without a binding is not
    /// reused.
    ///
    /// # Errors
    /// - [`ApprovalError::InvalidEntry`] for an invalid context.
    /// - [`ApprovalError::RecoveryInconsistent`] when the binding, its entry,
    ///   the requirements or `subject_kind` disagree.
    /// - [`ApprovalError::Rejected`], [`ApprovalError::Consumed`] or
    ///   [`ApprovalError::Expired`] for a decided approval or an elapsed
    ///   interval.
    /// - The capacity, nonce and write errors of [`Self::insert`]. Unlike there,
    ///   a full store refuses without any change.
    #[allow(
        clippy::too_many_arguments,
        reason = "captured interval and persistence time are distinct"
    )]
    pub fn recover_payment(
        &mut self,
        context: PaymentRecoveryContext<'_>,
        envelope: &str,
        uid: String,
        created: u64,
        expires: u64,
        now: u64,
        request: &crate::policy::ApprovalRequest,
        subject_kind: super::super::subject::SubjectKind,
    ) -> Result<PendingApproval, ApprovalError> {
        self.recover_payment_with_context(
            context,
            envelope,
            uid,
            created,
            expires,
            now,
            request,
            subject_kind,
            None,
        )
    }

    /// [`Self::recover_payment`] for a payment that may be a contract payment.
    ///
    /// `sac_context` is checked against the envelope and the chain even when an
    /// earlier entry is reused. That entry must hold the same context.
    ///
    /// # Errors
    /// The refusals of [`Self::recover_payment`]. A context that does not match
    /// returns [`ApprovalError::RecoveryInconsistent`].
    #[allow(clippy::too_many_arguments, reason = "captured recovery facts")]
    pub fn recover_payment_with_context(
        &mut self,
        context: PaymentRecoveryContext<'_>,
        envelope: &str,
        uid: String,
        created: u64,
        expires: u64,
        now: u64,
        request: &crate::policy::ApprovalRequest,
        subject_kind: super::super::subject::SubjectKind,
        sac_context: Option<&crate::sac_payment::SacPaymentContext>,
    ) -> Result<PendingApproval, ApprovalError> {
        refuse_unconfirmed(self.unconfirmed)?;
        let key = RecoveryKey::new(&context, envelope);
        key.check_context(&context, created, expires)?;
        let payment = if let Some(sac) = sac_context {
            if sac.chain() != context.chain {
                return Err(ApprovalError::RecoveryInconsistent);
            }
            Some(
                crate::sac_payment::verify_sac_payment(envelope, sac)
                    .map_err(|_| ApprovalError::RecoveryInconsistent)?,
            )
        } else {
            None
        };
        // A binding past its retention counts as absent. The insertion below
        // prunes it.
        if let Some(index) = self
            .image
            .payment_recovery
            .iter()
            .position(|b| b.key.same_identity(&key) && now < b.retain_until)
        {
            if self.image.payment_recovery[index].key.requirements()? != context.requirements {
                return Err(ApprovalError::RecoveryInconsistent);
            }
            self.image.payment_recovery[index].check_link(&self.image.entries)?;
            self.observe_recovery_expiry(index, now)?;
            let binding = &self.image.payment_recovery[index];
            binding.status(Some(now))?;
            if now < binding.created || now < created || now >= expires {
                return Err(ApprovalError::Expired);
            }
            let entry = self.bound_payment(&binding.nonce, context.chain, subject_kind)?;
            if !matches!(&entry.kind, ApprovalKind::PaymentSimulated {
                sac_payment_context: stored, ..
            } if stored.as_ref() == sac_context)
            {
                return Err(ApprovalError::RecoveryInconsistent);
            }
            return Ok(entry.clone());
        }
        if now < created || now >= expires {
            return Err(ApprovalError::Expired);
        }
        let mut entry = match payment {
            Some(payment) => {
                let mut entry = PendingApproval::from_verified_sac_payment_until(
                    envelope.to_owned(),
                    &payment,
                    uid,
                    created,
                    expires,
                );
                entry.reason = request.reason.clone();
                entry
            }
            None => PendingApproval::new_payment_pending_until(
                envelope.to_owned(),
                uid,
                created,
                expires,
                now,
                request.reason.clone(),
            )?,
        };
        entry.subject_kind = subject_kind;
        self.insert_bound(key, context, entry, (created, expires), now)
    }

    /// Stores the new payment `entry` with its recovery binding in one write.
    ///
    /// The caller must keep this order for a published payment:
    ///
    /// 1. Look for earlier work with [`Self::select_payment_recovery`].
    /// 2. Reserve the consent evidence in the durable record of the payment.
    /// 3. Store the fresh entry here.
    ///
    /// A retained binding of the same payment refuses, because this entry must
    /// not replace a recoverable one.
    ///
    /// # Errors
    /// - [`ApprovalError::InvalidEntry`] for an invalid context or interval.
    /// - [`ApprovalError::RecoveryInconsistent`] for a retained binding of the
    ///   same payment, or an entry of another kind.
    /// - [`ApprovalError::Expired`] when `now` is outside the interval of the
    ///   entry.
    /// - The capacity, nonce and write errors of [`Self::recover_payment`].
    #[doc(hidden)]
    pub fn bind_payment(
        &mut self,
        context: PaymentRecoveryContext<'_>,
        entry: PendingApproval,
        now: u64,
    ) -> Result<PendingApproval, ApprovalError> {
        refuse_unconfirmed(self.unconfirmed)?;
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64, ..
        } = &entry.kind
        else {
            return Err(ApprovalError::RecoveryInconsistent);
        };
        let key = RecoveryKey::new(&context, envelope_xdr_b64);
        let interval = (entry.created_at_unix_ms, entry.expires_at_unix_ms);
        key.check_context(&context, interval.0, interval.1)?;
        if self
            .image
            .payment_recovery
            .iter()
            .any(|b| b.key.same_identity(&key) && now < b.retain_until)
        {
            return Err(ApprovalError::RecoveryInconsistent);
        }
        if now < interval.0 || now >= interval.1 {
            return Err(ApprovalError::Expired);
        }
        self.insert_bound(key, context, entry, interval, now)
    }

    fn insert_bound(
        &mut self,
        key: RecoveryKey,
        context: PaymentRecoveryContext<'_>,
        entry: PendingApproval,
        (created, expires): (u64, u64),
        now: u64,
    ) -> Result<PendingApproval, ApprovalError> {
        let binding = Recovery {
            key,
            nonce: entry.approval_nonce.clone(),
            created,
            expires,
            retain_until: context.operation.map_or(expires, |(_, end)| end),
            disposition: Disposition::Active,
        };
        binding.check_link(std::slice::from_ref(&entry))?;
        let evidence = self.collection_evidence();
        self.commit(|image| {
            image.prune_recovery(now);
            image.prune_payloads(now, false, &evidence);
            // A refusal leaves memory and disk unchanged, so a binding past its
            // retention stays until a write that also stores the fresh consent.
            if image.retained_count() >= super::MAX_PENDING_APPROVALS {
                return Err(ApprovalError::pending_store_full(
                    super::MAX_PENDING_APPROVALS,
                ));
            }
            image.refuse_duplicate_nonce(&entry.approval_nonce)?;
            image.collection_evidence.remove(&entry.approval_nonce);
            image.entries.push(entry.clone());
            image.payment_recovery.push(binding);
            Ok((entry, true))
        })
    }
}

#[cfg(test)]
mod tests;
