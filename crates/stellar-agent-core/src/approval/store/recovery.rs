//! Bounded retry metadata written with the approval payloads.

use super::super::durable_write::refuse_unconfirmed;
use super::{ApprovalError, ApprovalKind, PendingApproval, PendingApprovalStore, StoreImage};
use crate::profile::caip2::Caip2;
use crate::profile::{ProtectionRequirements, ProtectionSetting};
use crate::protected::verified_policy::VerifiedPolicy;
use serde::{Deserialize, Serialize};

/// Verified policy and retained operation facts for payment approval recovery.
///
/// Requirements come from the stored profile and must agree with `chain`.
/// Protected profiles require an operation on either chain. These descriptive
/// facts do not grant signing authority.
#[derive(Clone, Copy)]
pub struct PaymentRecoveryContext<'a> {
    /// Canonical profile name.
    pub profile: &'a str,
    /// The profile's chain.
    pub chain: Caip2,
    /// Requirements derived from the stored profile, independently of operation presence.
    pub requirements: ProtectionRequirements,
    /// The policy verified for this preparation.
    pub policy: &'a VerifiedPolicy,
    /// Winning operation ID and waiting end; required for protected profiles on either chain.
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

/// Schema version of a persisted payment-recovery key.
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
    /// Checks the binding's own fields; a failure refuses the whole file.
    fn check_shape(&self) -> Result<(), ApprovalError> {
        self.key
            .check_shape(self.created, self.expires, self.retain_until)
    }

    /// Checks the binding against its stored payload; a failure refuses only this payment.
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

    fn status(&self) -> Result<(), ApprovalError> {
        match self.disposition {
            Disposition::Active => Ok(()),
            Disposition::Rejected => Err(ApprovalError::Rejected),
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

    /// Checks every binding and completes the version and the protections of
    /// an unversioned one.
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

    /// Counts the distinct nonces of the payloads and the bindings.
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
    /// Reads normalized recovery origin without recording expiry or granting reuse.
    ///
    /// # Errors
    /// Refuses malformed provenance or an inconsistent retained link.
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

    /// Selects the original payment payload for an exact, live recovery identity.
    /// Returns absence only when no binding matches. The owned payload can be
    /// used after releasing the inbox lock. This read never records expiry.
    ///
    /// # Errors
    /// Refuses invalid context, inconsistent links or conventions, terminal
    /// bindings, and times outside the retained or caller interval.
    /// Malformed recovery metadata, including duplicate bindings, returns
    /// [`ApprovalError::InvalidEntry`] before lookup.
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
        binding.status()?;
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

    /// Validates the identity of a recovery binding for an already selected nonce.
    /// An absent binding succeeds. A binding without an operation compares only
    /// profile, chain and subject. This read selects no payload and changes no state.
    /// Link and terminal-status checks remain the caller's separate obligations.
    ///
    /// # Errors
    /// Returns [`ApprovalError::RecoveryInconsistent`] for a foreign retained identity.
    pub fn check_payment_recovery_identity(
        &self,
        nonce: &str,
        profile: &str,
        chain: Caip2,
        operation: [u8; 16],
        subject: [u8; 32],
    ) -> Result<(), ApprovalError> {
        if self.image.payment_recovery.iter().any(|binding| {
            binding.nonce == nonce
                && (binding.key.profile != profile
                    || binding.key.chain != chain
                    || binding.key.operation.is_some_and(|id| id != operation)
                    || binding.key.subject != subject)
        }) {
            return Err(ApprovalError::RecoveryInconsistent);
        }
        Ok(())
    }

    /// Refuses a recorded terminal recovery binding; unindexed legacy entries stay unchanged.
    ///
    /// This read does not observe or persist clock expiry. Callers still check the stored interval.
    ///
    /// # Errors
    /// Returns the recorded expiry, rejection, or consumption, or
    /// [`ApprovalError::RecoveryInconsistent`] when the binding does not match its payload.
    pub fn check_payment_recovery(&self, nonce: &str) -> Result<(), ApprovalError> {
        if let Some(binding) = self
            .image
            .payment_recovery
            .iter()
            .find(|b| b.nonce == nonce)
        {
            binding.check_link(&self.image.entries)?;
            binding.status()?;
        }
        Ok(())
    }

    /// Checks a recovery binding at `now`, persisting its expiry when `now`
    /// reaches the signed end; unindexed legacy entries stay unchanged.
    ///
    /// # Errors
    /// Returns [`ApprovalError::RecoveryInconsistent`] when the binding does
    /// not match its payload, before any write. Otherwise returns the recorded
    /// or newly observed expiry, rejection, consumption, or a persistence error.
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
        self.image.payment_recovery[index].status()
    }

    /// Whether any recovery binding retains `nonce`, including terminal or
    /// payload-inconsistent bindings. This read changes no expiry or disposition.
    /// A bound payload is never an orphan; this query grants no reuse authority.
    #[must_use]
    pub fn has_recovery_binding(&self, nonce: &str) -> bool {
        self.image.has_recovery_binding(nonce)
    }

    /// Records the expiry of the binding at `index` once `now` reaches its end.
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

    /// Reuses the original payment consent or inserts its payload and recovery binding atomically.
    /// The store lock covers lookup, nonce allocation, and persistence. A new
    /// payload records `subject_kind`, the subject its consent binds; a
    /// reused one must already record the same kind.
    ///
    /// # Errors
    /// Returns a terminal binding's status, inconsistent facts, an elapsed interval,
    /// capacity refusal, or a persistence error. No legacy entry is adopted.
    /// Invalid context shape returns [`ApprovalError::InvalidEntry`] before lookup.
    /// A retained identity under another setting returns [`ApprovalError::RecoveryInconsistent`].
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

    /// Recovers contextual C consent using the same route-free key and interval.
    /// The supplied context is verified even when an earlier write is recovered.
    /// Passing no context preserves classic payment recovery.
    ///
    /// # Errors
    /// Returns the refusals of [`Self::recover_payment`], or inconsistent
    /// facts when the SAC context does not match the envelope or recovery chain.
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
        // A binding whose retention has ended is absent; the insertion below
        // prunes it and its expired unconsumed payload.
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
            binding.status()?;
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

    /// Stores the payment `entry`, built for `context` and not yet stored,
    /// with a new active recovery binding, atomically. A retained binding of
    /// the same key refuses: its entry is recoverable work of an earlier
    /// write, which this entry never replaces.
    ///
    /// Published MCP payments select retained work first and call this only
    /// for a fresh entry after its durable record reserves consent evidence.
    ///
    /// # Errors
    /// [`ApprovalError::RecoveryInconsistent`] for a retained binding of the
    /// key or an entry of another kind, [`ApprovalError::Expired`] when `now`
    /// lies outside the entry's signed interval, then the capacity, nonce and
    /// persistence refusals of [`Self::recover_payment`].
    /// Invalid requirements or interval shape return [`ApprovalError::InvalidEntry`]
    /// before retained-key lookup.
    /// [`ApprovalError::UnconfirmedWrite`] as for [`PendingApprovalStore::insert`],
    /// before every other check once an earlier write is unconfirmed.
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

    /// Stores `entry` with a new active binding of `key` over the signed
    /// `(created, expires)` interval, under the capacity and nonce checks.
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
