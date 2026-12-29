//! Prepares the durable record of a classic operation and binds what a run
//! signs.

use super::*;
use crate::{
    CheckedChain, CheckedWriteContext,
    checked::canonical::same_except_schedule,
    cross_check::ClassicInputs,
    fees::{classic_fee_source, default_classic_fee},
    policy_state::OperationTool,
    policy_view::ProtectedVerdict,
    sac_payment::decode_transaction,
    submission_flow::accounting_audit_writer,
};
use stellar_agent_core::audit_log::PolicyDecision;
use stellar_agent_core::{
    cross_check::ThresholdSet,
    error::{FeeSource, NetworkError},
    profile::loader::ProfileOrigin,
};
use stellar_xdr::Preconditions;

/// Locks approval preparation for the inbox at `path`, without waiting. See
/// [`ApprovalProducer`] for the lock order.
///
/// # Errors
///
/// `approval.writer_locked` when another producer holds the lock, and inbox I/O
/// errors.
pub fn approval_producer_lock(path: &std::path::Path) -> Result<ApprovalProducer, WalletError> {
    ApprovalProducer::acquire(path, ProducerWait::Once)
}

/// What a new operation record binds.
#[derive(Debug, Clone)]
pub enum Preparation {
    /// One exact envelope, with the identity digest of its request. It is never
    /// rebuilt.
    Envelope([u8; 32]),
    /// The lasting facts of the request. Each attempt builds a new envelope
    /// from them.
    Canonical {
        /// The complete intent, including the asset and amount of a claim.
        intent: Box<ClassicIntent>,
        /// The policy decision at preparation, kept for audit and status.
        decision: PolicyDecision,
        /// How long an approval may wait, when the policy requires one.
        rule_ttl_ms: Option<u64>,
    },
}

fn conflict() -> WalletError {
    operation_refusal(WindowStoreError::BusinessIdConflict)
}

fn admitted(intent: &ClassicIntent) -> CanonicalUse<'_> {
    CanonicalUse {
        chain_id: intent.base().chain_id(),
        source: intent.base().source(),
        policy_digest: *intent.base().policy_digest(),
    }
}

/// Returns the stored intent of `handle` after a check against the current
/// policy and the source of its envelope. `None` for a record that binds one
/// envelope.
///
/// # Errors
///
/// `approval.revoked` if the owner revoked the waiting action under earlier rules.
/// Otherwise, `operation.policy_resigned` for a waiting action under earlier rules.
/// `operation.business_id_conflict` when the record has no usable envelope, or
/// its intent is invalid or names another chain, source or policy.
/// `internal.unexpected_state` for an envelope that does not decode.
pub fn preparation_intent(
    handle: &OperationHandle,
    profile: &Profile,
    policy: &VerifiedPolicy,
) -> Result<Option<ClassicIntent>, WalletError> {
    if handle.intent().kind() != SlotKind::Canonical {
        return Ok(None);
    }
    let envelope = handle.envelope_xdr().ok_or_else(conflict)?;
    let TransactionEnvelope::Tx(tx) = decode_envelope(envelope)? else {
        return Err(conflict());
    };
    let source = muxed_strkey(&tx.tx.source_account);
    canonical_slot_intent(
        handle.intent(),
        &CanonicalUse {
            chain_id: profile.chain_id.caip2_str(),
            source: &source,
            policy_digest: policy.digest(),
        },
    )
    .map(Some)
    .map_err(|error| canonical_refusal(&error, Some(handle), conflict))
}

/// Checks a stored claim intent against the ledger entry that `witness`
/// confirms.
///
/// Without this check a claim could be signed for facts that the oracle did not
/// confirm. A record that binds one envelope passes, because it stores no
/// intent.
///
/// # Errors
///
/// The errors of [`preparation_intent`], `network.witness_unavailable` without
/// claim evidence, and `simulation.divergence` when the facts differ.
pub fn require_retained_witnessed_claim(
    handle: &OperationHandle,
    profile: &Profile,
    policy: &VerifiedPolicy,
    witness: Option<&crate::cross_check::CrossCheckWitness>,
) -> Result<(), WalletError> {
    let Some(intent) = preparation_intent(handle, profile, policy)? else {
        return Ok(());
    };
    crate::checked::canonical::require_witnessed_claim(&intent, witness)
}

/// Marks a new inbox entry as an approval of `intent` rather than of one
/// envelope. Without an intent it changes nothing.
///
/// Call it before the entry is inserted.
///
/// # Errors
///
/// `approval.clock_error` when the creation time plus `requested_ttl_ms`
/// overflows.
pub fn stage_pending(
    entry: &mut PendingApproval,
    intent: Option<&ClassicIntent>,
    requested_ttl_ms: u64,
) -> Result<(), WalletError> {
    if intent.is_some() {
        entry
            .created_at_unix_ms
            .checked_add(requested_ttl_ms)
            .ok_or_else(|| {
                WalletError::Approval(ApprovalFailure::ClockError {
                    detail: "the approval waiting interval overflows".to_owned(),
                })
            })?;
        entry.subject_kind = stellar_agent_core::approval::subject::SubjectKind::IntentDigest;
    }
    Ok(())
}

impl Preparation {
    /// Looks up the selected binding before building an envelope.
    ///
    /// # Errors
    /// Refuses a conflicting business id, an invalid stored intent or a store error.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn lookup(
        &self,
        recorder: &mut OperationRecorder<'_>,
        business_id: &BusinessId,
    ) -> Result<ClassicEntry, WalletError> {
        match self {
            Self::Envelope(identity) => lookup_classic(recorder, business_id, identity),
            Self::Canonical { intent, .. } => lookup_canonical(
                recorder,
                business_id,
                IntentBaseFacts {
                    chain_id: intent.base().chain_id(),
                    source: intent.base().source(),
                    policy_digest: *intent.base().policy_digest(),
                    signed_fee_cap: None,
                    profile_fee_cap: None,
                    contract_fee_cap: Some(intent.base().fee_bound_stroops()),
                    fee_choice: ClassicFeeChoice::Explicit(intent.base().fee_bound_stroops()),
                    memo: intent.base().memo().clone(),
                },
                IdentityFacts::Intent(intent.payload().clone()),
            ),
        }
    }

    /// Opens the record of this preparation, or returns the one another caller
    /// opened first.
    ///
    /// The returned record can hold another caller's envelope for the same
    /// request. That envelope can have another sequence, another deadline and
    /// another fee within the same bound. The stored contract payment of a
    /// resumed canonical record can differ only in its sequence and deadline.
    ///
    /// # Errors
    ///
    /// `operation.business_id_conflict` for a record of another request,
    /// `simulation.divergence` when a stored contract payment differs in more
    /// than its schedule, `operation.capacity`, and the refusals of the store.
    pub fn open(
        &self,
        recorder: &mut OperationRecorder<'_>,
        business_id: BusinessId,
        tool: crate::policy_state::OperationTool,
        kind: OperationKind,
        envelope: &str,
    ) -> Result<OpenedEntry, WalletError> {
        let (slot, decision, ttl) = match self {
            Self::Envelope(identity) => (
                envelope_slot(identity, envelope, envelope_max_time(envelope)?),
                None,
                None,
            ),
            Self::Canonical {
                intent,
                decision,
                rule_ttl_ms,
            } => (
                IntentSlot::Canonical {
                    intent_digest: *intent.digest().as_bytes(),
                    intent: json!(intent),
                },
                Some(json!(decision)),
                *rule_ttl_ms,
            ),
        };
        let request = OpenRequest {
            business_id: Some(business_id),
            tool,
            kind,
            intent: slot,
            envelope_xdr: Some(envelope.to_owned()),
            prepared_decision: decision,
            rule_ttl_ms: ttl,
        };
        let opened = open_classic(recorder, &request)?;
        if let Self::Canonical { intent, .. } = self {
            let slot = match &opened {
                OpenedEntry::Resume(handle) => Some(handle.intent().clone()),
                OpenedEntry::Replay(view) => recorder
                    .retained_intent(view.operation_id)
                    .map_err(operation_refusal)?,
            };
            if let Some(slot) = slot {
                canonical_slot_intent(&slot, &admitted(intent)).map_err(|_| conflict())?;
            }
            // The user confirmed this footprint and these fees, and the check
            // of the intent does not cover them.
            if let OpenedEntry::Resume(handle) = &opened
                && matches!(intent.payload(), IntentPayload::ContractPay { .. })
                && !handle
                    .envelope_xdr()
                    .is_some_and(|winner| same_except_schedule(winner, envelope))
            {
                return Err(NetworkError::IntentDivergence.into());
            }
        }
        Ok(opened)
    }
}

/// Looks up the record of `business_id` for this request, without any network
/// read.
///
/// A claim is found by its balance and claimant alone. Its asset and amount
/// come from the record, so a retry works even after the balance left the
/// ledger.
///
/// A record that binds one envelope resumes with that envelope. It is never
/// rebuilt.
///
/// # Errors
///
/// `approval.revoked` if the owner revoked the waiting action under earlier rules.
/// Otherwise, `operation.policy_resigned` for a waiting action under earlier rules.
/// `operation.business_id_conflict` when the id belongs to another request or
/// the stored intent is invalid. A compacted claim refuses with it too, because
/// its asset and amount are gone. Also the refusals of the intent and of the
/// store.
pub fn lookup_canonical(
    recorder: &mut OperationRecorder<'_>,
    business_id: &BusinessId,
    base: IntentBaseFacts<'_>,
    facts: IdentityFacts,
) -> Result<ClassicEntry, WalletError> {
    let Some(found) = recorder.lookup(business_id).map_err(operation_refusal)? else {
        return Ok(ClassicEntry::Build);
    };
    let mismatch = || {
        if matches!(&found, LookupOutcome::Replay(view) if view.compacted) {
            ValidationError::CompactedOperationConflict.into()
        } else {
            conflict()
        }
    };
    if found.binding().0 == SlotKind::Envelope {
        if found.binding().1 != operation_identity(base.clone(), facts.clone())? {
            return Err(mismatch());
        }
        return classic_dispatch(found);
    }
    if found.binding().0 != SlotKind::Canonical {
        return Err(mismatch());
    }
    let slot = match &found {
        LookupOutcome::Resumable(handle) => Some(handle.intent().clone()),
        LookupOutcome::Replay(view) => recorder
            .retained_intent(view.operation_id)
            .map_err(operation_refusal)?,
    };
    let stored = slot
        .as_ref()
        .map(|slot| {
            canonical_slot_intent(
                slot,
                &CanonicalUse {
                    chain_id: base.chain_id,
                    source: base.source,
                    policy_digest: base.policy_digest,
                },
            )
        })
        .transpose()
        .map_err(|error| {
            let operation = match &found {
                LookupOutcome::Resumable(handle) => Some(handle),
                LookupOutcome::Replay(_) => None,
            };
            canonical_refusal(&error, operation, conflict)
        })?;
    let payload = match facts {
        IdentityFacts::Intent(payload) => payload,
        IdentityFacts::Claim {
            balance_id,
            claimant,
        } => {
            let Some(IntentPayload::Claim {
                asset,
                amount_stroops,
                ..
            }) = stored.as_ref().map(ClassicIntent::payload)
            else {
                return Err(conflict());
            };
            IntentPayload::Claim {
                balance_id,
                claimant,
                asset: asset.clone(),
                amount_stroops: *amount_stroops,
            }
        }
    };
    if classic_intent(base, payload)?.digest().as_bytes() != &found.binding().1 {
        return Err(mismatch());
    }
    Ok(match found {
        LookupOutcome::Resumable(handle) => ClassicEntry::Resume(resumable(handle)?),
        LookupOutcome::Replay(view) => ClassicEntry::Replay(view),
    })
}

/// Resolves the canonical intent behind an inbox entry through its
/// authenticated approval and operation records. `None` for an entry that
/// approves one envelope.
///
/// `scope` is the chain, source and policy in force. The result is for display
/// and for the ceremony. It grants no authority to sign.
///
/// # Errors
///
/// `approval.wrong_kind` when the entry, the records and the intent disagree,
/// `operation.policy_resigned` for a waiting action under earlier rules,
/// `auth.enrolled_signer_mismatch` for a former signer before any use or attempt,
/// `approval.revoked`, `approval.consumed`, and the refusals of the store.
pub(crate) fn intent_for_consent(
    store: &PersistedWindowStore,
    profile: &Profile,
    entry: &PendingApproval,
    scope: &CanonicalUse<'_>,
) -> Result<Option<ClassicIntent>, WalletError> {
    use stellar_agent_core::approval::{
        AttestationBinding, presence_consent_subject, subject::SubjectKind,
    };
    let invalid = || {
        WalletError::Approval(ApprovalFailure::WrongKind {
            detail: "the approval does not bind this stored canonical intent".to_owned(),
        })
    };
    let Some((operation, record)) = OperationStatus::new(store, profile)
        .operation_for_consent(&entry.approval_nonce)
        .map_err(operation_refusal)?
    else {
        return if entry.subject_kind == SubjectKind::IntentDigest {
            Err(invalid())
        } else {
            Ok(None)
        };
    };
    if operation.intent().kind() != SlotKind::Canonical {
        return if entry.subject_kind == SubjectKind::IntentDigest {
            Err(invalid())
        } else {
            Ok(None)
        };
    }
    if record.state == crate::policy_state::ApprovalState::Revoked {
        return Err(WalletError::Approval(ApprovalFailure::revoked()));
    }
    let consumed = record.state == crate::policy_state::ApprovalState::Consumed;
    let intent = canonical_slot_intent(operation.intent(), scope).map_err(|error| {
        if consumed && matches!(error, CanonicalRefusal::Mismatch(_)) {
            stellar_agent_core::approval::attest::consumed_error()
        } else {
            canonical_refusal(&error, Some(&operation), invalid)
        }
    })?;
    let name = stellar_agent_core::profile::name::profile_name_for_approval(profile);
    let challenge =
        presence_consent_subject(entry, &AttestationBinding::new(&name, scope.chain_id))?;
    if entry.subject_kind != SubjectKind::IntentDigest
        || record.subject_kind != SubjectKind::IntentDigest
        || entry.kind.kind_name() != record.kind.kind_name()
        || record.kind != intent.approved_kind()
        || record.subject != *intent.digest().as_bytes()
        || record.created_at_ms != entry.created_at_unix_ms
        || record.waiting_expires_at_ms != entry.expires_at_unix_ms
    {
        return Err(invalid());
    }
    // A canonical commit replaces the prepared envelope with the one it sends.
    if !consumed
        && operation
            .envelope_xdr()
            .map(stellar_agent_core::approval::subject::approval_subject_classic)
            != Some(challenge)
    {
        return Err(invalid());
    }
    stellar_agent_core::profile::check_enrolled_signer(&name, profile, intent.base().source())
        .map_err(|error| match error {
            // A submission may already have reached the ledger. Never suggest preparing it again.
            stellar_agent_core::error::AuthError::EnrolledSignerMismatch { .. }
                if consumed || operation.attempts() > 0 =>
            {
                stellar_agent_core::approval::attest::consumed_error()
            }
            other => WalletError::from(other),
        })?;
    Ok(Some(intent))
}

/// What a verb supplies to [`super::rebuild_canonical`] besides the stored
/// intent.
pub struct RebuildInputs<'a> {
    /// The caller's fee choice.
    pub fee_choice: ClassicFeeChoice,
    /// The fee per operation in stroops when the caller made no choice.
    pub default_fee_per_op_stroops: u32,
    /// Where that fee comes from. A fee-cap refusal names it.
    pub default_fee_source: FeeSource,
    /// The oracle observations. The rebuild replaces the source account with a
    /// fresh read.
    pub witness_inputs: ClassicInputs,
    /// The cross-check thresholds.
    pub thresholds: &'a ThresholdSet<'a>,
}

/// Parses the business id that a protected run requires.
///
/// # Errors
///
/// `validation.business_id_required` without an id, and
/// `validation.business_id_invalid` for a malformed one.
pub fn protected_business_id(raw: Option<&str>) -> Result<BusinessId, WalletError> {
    BusinessId::parse(raw.unwrap_or_default())
}

/// A protected classic run after its business id was looked up.
#[derive(Debug)]
pub struct ClassicOperation {
    business_id: BusinessId,
    base: StagedBase,
    resume: Option<OperationHandle>,
}

impl ClassicOperation {
    /// The envelope whose content this run must keep. A record that binds one
    /// envelope keeps all of it, and a contract payment all but its sequence
    /// and deadline. `None` when the run builds a new envelope.
    pub fn stored_envelope(&self) -> Option<&str> {
        self.resume
            .as_ref()
            .filter(|handle| {
                handle.intent().kind() == SlotKind::Envelope
                    || operation_payment_context(handle).is_some()
            })
            .and_then(OperationHandle::envelope_xdr)
    }

    /// The fee in stroops that policy and the fee cap check before the
    /// confirmation, with its source.
    ///
    /// Each classic verb builds one operation, so its total fee is also its fee
    /// per operation. A contract payment is refused here; its fee comes from
    /// [`PreparedSacPayment`].
    ///
    /// # Errors
    ///
    /// `internal.unexpected_state` for an envelope that does not decode, and
    /// the refusal of a contract call.
    pub fn selected_fee(
        &self,
        built: &str,
        profile: &Profile,
    ) -> Result<(u32, FeeSource), WalletError> {
        let (envelope, source) = match self.stored_envelope() {
            Some(stored) => (stored, FeeSource::Envelope),
            None => (
                built,
                classic_fee_source(self.base.fee_choice, default_classic_fee(profile).1),
            ),
        };
        Ok((envelope_facts(envelope, None)?.total_fee_stroops, source))
    }
}

/// What a protected classic run stores in its record.
pub struct Staging<'a> {
    /// The verified policy that the intent names.
    pub policy: &'a VerifiedPolicy,
    /// The tool of the operation.
    pub tool: OperationTool,
    /// The kind of the operation.
    pub kind: OperationKind,
    /// The envelope the run built from its fresh reads.
    pub built: &'a str,
    /// The intent payload of the request.
    pub payload: IntentPayload,
    /// The policy's verdict on the built envelope.
    pub verdict: ProtectedVerdict,
}

/// What a protected classic run confirms and signs.
#[derive(Debug)]
pub struct Signing {
    handle: OperationHandle,
    built: String,
    fee_per_op_stroops: u32,
    sac_payment: Option<Box<PreparedSacPayment>>,
}

impl Signing {
    /// The operation record that the run signs under.
    pub fn handle(&self) -> &OperationHandle {
        &self.handle
    }

    /// The envelope in the record. The confirmation is bound to it.
    pub fn stored(&self) -> &str {
        self.handle.envelope_xdr().unwrap_or_default()
    }

    /// The contract payment that [`Self::checked`] carries: the stored
    /// transaction with the sequence and deadline of the built envelope.
    pub fn sac_payment(&self) -> Option<&PreparedSacPayment> {
        self.sac_payment.as_deref()
    }

    /// The fee per operation of the stored envelope, in stroops.
    pub fn fee_per_op_stroops(&self) -> u32 {
        self.fee_per_op_stroops
    }

    /// The envelope that the oracle check before the confirmation reads.
    ///
    /// For a canonical record it is the built one, because the account can have
    /// passed the sequence of the stored one. A record that binds one envelope
    /// checks that envelope, which it also signs.
    pub fn checked(&self) -> &str {
        if self.is_canonical() {
            &self.built
        } else {
            self.stored()
        }
    }

    fn is_canonical(&self) -> bool {
        self.handle.intent().kind() == SlotKind::Canonical
    }

    /// The inputs to rebuild the envelope after the confirmation. `None` for a
    /// record that signs its stored envelope.
    ///
    /// The pair is the default fee per operation and its source.
    pub fn rebuild<'a>(
        &self,
        fee_choice: ClassicFeeChoice,
        (default_fee_per_op_stroops, default_fee_source): (u32, FeeSource),
        witness_inputs: impl Into<ClassicInputs>,
        thresholds: &'a ThresholdSet<'a>,
    ) -> Option<RebuildInputs<'a>> {
        self.is_canonical().then(|| RebuildInputs {
            fee_choice,
            default_fee_per_op_stroops,
            default_fee_source,
            witness_inputs: witness_inputs.into(),
            thresholds,
        })
    }
}

/// How a run continues after its record is bound.
#[derive(Debug)]
pub enum Bound {
    /// Sign under the record.
    Sign(Signing),
    /// The operation needs no further work. Report its stored state.
    Replay(OperationView),
}

/// Binds the record with [`bind_envelope`] and prepares what the run confirms.
///
/// # Errors
///
/// The refusals of [`bind_envelope`], `internal.unexpected_state` for a record
/// without a usable envelope, and the refusals of a stored contract payment.
pub fn bind_signing(
    context: &CheckedWriteContext<impl CheckedChain>,
    operation: ClassicOperation,
    staging: Staging<'_>,
) -> Result<Bound, WalletError> {
    #[cfg(feature = "test-hooks")]
    BIND_CALLS.with(|calls| calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
    let handle = match bind_envelope(
        context,
        staging.policy,
        operation,
        staging.tool,
        staging.kind,
        staging.built,
        staging.payload,
        staging.verdict,
    )? {
        BoundEnvelope::Sign(handle) => handle,
        BoundEnvelope::Replay(view) => return Ok(Bound::Replay(view)),
    };
    let (stored, fee_per_op_stroops) = signing_envelope(&handle)?;
    let mut built = staging.built.to_owned();
    let mut sac_payment = None;
    if operation_payment_context(&handle).is_some() {
        let profile = context.profile();
        let intent = preparation_intent(&handle, profile, staging.policy)?.ok_or_else(conflict)?;
        let own = decode_transaction(&built)?.tx;
        let Preconditions::Time(bounds) = &own.cond else {
            return Err(SacPaymentError::Invalid.into());
        };
        let payment = resequence_sac_payment(
            &intent,
            profile.protection_requirements(),
            Some(staging.policy),
            stored,
            own.seq_num.0,
            bounds.max_time.0,
        )?;
        built.clone_from(&payment.envelope_xdr);
        sac_payment = Some(Box::new(payment));
    }
    Ok(Bound::Sign(Signing {
        handle,
        built,
        fee_per_op_stroops,
        sac_payment,
    }))
}

#[cfg(feature = "test-hooks")]
thread_local! {
    /// Number of bindings reached on the test thread.
    pub static BIND_CALLS: std::sync::Arc<std::sync::atomic::AtomicUsize> =
        std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
}

#[derive(Debug, Clone)]
struct StagedBase {
    source: String,
    fee_choice: ClassicFeeChoice,
    memo: MemoFact,
}

impl StagedBase {
    fn facts<'a>(&'a self, profile: &Profile, policy: &VerifiedPolicy) -> IntentBaseFacts<'a> {
        IntentBaseFacts::new(
            profile,
            &self.source,
            policy,
            self.fee_choice,
            self.memo.clone(),
        )
    }
}

/// How a run continues after its business id was looked up.
#[derive(Debug)]
pub enum ClassicStart {
    /// Build or resume the operation.
    Proceed(ClassicOperation),
    /// The operation needs no further work. Report its stored state.
    Replay(OperationView),
}

/// The record that a run signs under.
#[derive(Debug)]
pub enum BoundEnvelope {
    /// Sign under this record.
    Sign(OperationHandle),
    /// The operation needs no further work. Report its stored state.
    Replay(OperationView),
}

fn signing_envelope(handle: &OperationHandle) -> Result<(&str, u32), WalletError> {
    let xdr = handle.envelope_xdr().ok_or_else(|| {
        WalletError::Internal(InternalError::UnexpectedState {
            detail: "a classic operation record holds no envelope".to_owned(),
        })
    })?;
    let facts = envelope_facts(xdr, operation_payment_context(handle).as_ref())?;
    Ok((xdr, facts.fee_per_op_stroops))
}

/// Runs `step` with an operation recorder for the profile.
///
/// The audit writer lock is held for the whole step and is taken before the
/// window lock.
///
/// # Errors
///
/// The refusal of the audit writer, or the error of `step`.
pub fn operation_step<T>(
    context: &CheckedWriteContext<impl CheckedChain>,
    step: impl FnOnce(&mut OperationRecorder<'_>) -> Result<T, WalletError>,
) -> Result<T, WalletError> {
    with_accounting_audit(context, |store, audit, request_id| {
        step(&mut OperationRecorder::new(
            store,
            context.profile(),
            audit,
            request_id,
        ))
    })
}

/// Runs `step` with an approval recorder for the profile.
///
/// The audit writer lock is held for the whole step and is taken before the
/// window lock. The caller must hold no inbox store: otherwise a window commit
/// could wait for the inbox while it keeps the window locked.
///
/// # Errors
///
/// The refusal of the audit writer, or the error of `step`.
pub fn approval_step<T>(
    context: &CheckedWriteContext<impl CheckedChain>,
    step: impl FnOnce(&mut ApprovalRecorder<'_>) -> Result<T, WalletError>,
) -> Result<T, WalletError> {
    with_accounting_audit(context, |store, audit, request_id| {
        step(&mut ApprovalRecorder::new(
            store,
            context.profile(),
            audit,
            request_id,
        ))
    })
}

fn with_accounting_audit<T>(
    context: &CheckedWriteContext<impl CheckedChain>,
    step: impl FnOnce(&PersistedWindowStore, &mut dyn OperationAudit, String) -> Result<T, WalletError>,
) -> Result<T, WalletError> {
    let profile = context.profile();
    let name = context.profile_name();
    let writer = accounting_audit_writer(profile, name, ProfileOrigin::Persisted)?;
    let mut guard = writer.lock().map_err(|_| {
        WalletError::Submission(
            stellar_agent_core::error::SubmissionError::RecordUnavailable {
                detail: "the audit writer mutex is poisoned, so the operation cannot be recorded"
                    .to_owned(),
            },
        )
    })?;
    let store = PersistedWindowStore::for_profile(name);
    step(&store, &mut *guard, uuid::Uuid::new_v4().to_string())
}

/// Looks `business_id` up before a protected classic run sends any request.
///
/// So a retry of a finished operation answers without network work. The rules
/// are those of [`lookup_canonical`].
///
/// # Errors
///
/// `operation.business_id_conflict` for an id of another request,
/// `validation.classic_fee_cap_required` when no fee bound exists, and the
/// refusals of the store.
pub fn classic_start(
    context: &CheckedWriteContext<impl CheckedChain>,
    policy: &VerifiedPolicy,
    business_id: BusinessId,
    source: &str,
    fee_choice: ClassicFeeChoice,
    memo: &stellar_xdr::Memo,
    facts: IdentityFacts,
) -> Result<ClassicStart, WalletError> {
    let base = StagedBase {
        source: source.to_owned(),
        fee_choice,
        memo: memo_fact(memo),
    };
    let entry = operation_step(context, |recorder| {
        lookup_canonical(
            recorder,
            &business_id,
            base.facts(context.profile(), policy),
            facts,
        )
    })?;
    let resume = match entry {
        ClassicEntry::Build => None,
        ClassicEntry::Resume(handle) => Some(handle),
        ClassicEntry::Replay(view) => return Ok(ClassicStart::Replay(view)),
    };
    Ok(ClassicStart::Proceed(ClassicOperation {
        business_id,
        base,
        resume,
    }))
}

/// Binds the record that a protected classic run signs under.
///
/// A resumed operation keeps its record. Otherwise `candidate` opens a new one
/// for the intent of `payload`, with the decision and the approval time of
/// `verdict`. When another run opened the record first, that record is
/// returned.
///
/// # Errors
///
/// `operation.business_id_conflict`, `operation.capacity`, and the refusals of
/// the envelope, of the intent and of the store.
#[allow(
    clippy::too_many_arguments,
    reason = "the record binds the intent, the decision and the envelope together"
)]
pub fn bind_envelope(
    context: &CheckedWriteContext<impl CheckedChain>,
    policy: &VerifiedPolicy,
    operation: ClassicOperation,
    tool: OperationTool,
    kind: OperationKind,
    candidate: &str,
    payload: IntentPayload,
    verdict: ProtectedVerdict,
) -> Result<BoundEnvelope, WalletError> {
    if let Some(handle) = operation.resume {
        return Ok(BoundEnvelope::Sign(handle));
    }
    let intent = classic_intent(operation.base.facts(context.profile(), policy), payload)?;
    let preparation = Preparation::Canonical {
        intent: Box::new(intent),
        decision: verdict.audit_decision(),
        rule_ttl_ms: match verdict {
            ProtectedVerdict::RequireApproval { ttl_ms } => Some(ttl_ms),
            ProtectedVerdict::Allow => None,
        },
    };
    Ok(
        match operation_step(context, |recorder| {
            preparation.open(recorder, operation.business_id, tool, kind, candidate)
        })? {
            OpenedEntry::Resume(handle) => BoundEnvelope::Sign(handle),
            OpenedEntry::Replay(view) => BoundEnvelope::Replay(view),
        },
    )
}
