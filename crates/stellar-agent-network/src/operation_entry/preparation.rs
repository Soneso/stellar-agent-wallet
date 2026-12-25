//! Staged preparation of lasting classic intent.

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

/// Serializes inbox orphan cleanup and durable record opening across producers.
/// The guard precedes the inbox, audit writer and window locks. Consent paths
/// never acquire it. `path` is the inbox path; the shared guard derives its lock identity.
///
/// # Errors
/// Returns `approval.writer_locked` for contention and typed inbox I/O errors.
pub fn approval_producer_lock(path: &std::path::Path) -> Result<ApprovalProducer, WalletError> {
    ApprovalProducer::acquire(path, ProducerWait::Once)
}

/// The binding selected by a classic producer before opening its record.
#[derive(Debug, Clone)]
pub enum Preparation {
    /// The reduced legacy request identity; the record binds one envelope.
    Envelope([u8; 32]),
    /// Full lasting facts and the decision recorded at preparation.
    Canonical {
        /// The validated full intent, including a claim's asset and amount.
        intent: Box<ClassicIntent>,
        /// The prepare decision, retained for audit and status.
        decision: PolicyDecision,
        /// The governing rule's waiting lifetime, when approval is required.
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

/// Validates a preparation's intent under the current policy and its retained source.
///
/// # Errors
/// Refuses malformed envelopes, invalid canonical facts and inconsistent policy scope.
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
    .map_err(|_| conflict())
}

/// Checks that any canonical claim intent retained on `handle` agrees with the
/// record owned by `witness`.
///
/// Envelope records carry no canonical intent and pass without reading `witness`.
///
/// # Errors
///
/// Returns the validation errors of [`preparation_intent`],
/// `network.witness_unavailable` when bound claim evidence is absent, and
/// `simulation.divergence` when the retained claim facts differ from the
/// witnessed record.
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

/// Tags a newly constructed pending entry before insertion and checks its clock arithmetic.
/// Explicit deadline clipping may shorten the signed interval, but overflow refuses.
///
/// # Errors
/// Returns `approval.clock_error` if creation plus the requested TTL overflows.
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

    /// Opens the selected binding, preserving a concurrent winner's envelope and intent.
    ///
    /// # Errors
    /// Refuses conflicting identities, malformed retained intent, capacity and store errors.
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
            // The bid and the total do not show another opener's footprint,
            // allocation or restoration.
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

/// Looks up canonical lasting facts, filling a partial claim only from a retained slot.
/// A compacted partial claim refuses because its asset and amount are no longer stored.
/// No ledger client is needed, including after the balance or its predicate expires.
/// An envelope record of the same identity answers `Resume` or `Replay`. The caller
/// signs its stored envelope or replays it. The record stays an envelope record, so
/// a rebuilt envelope with a fresh sequence refuses at its attempt.
///
/// # Errors
/// Returns `operation.business_id_conflict` for another binding or invalid intent,
/// the intent constructor's refusals, and store errors.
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
    // A record prepared with its exact envelope keeps it: the request signs
    // that stored envelope or replays it, and the record is never rebuilt.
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
        .map_err(|_| conflict())?;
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

/// Resolves an inbox entry through its authenticated approval and operation links.
/// The caller supplies the currently admitted chain, source and policy. The returned
/// intent is display and ceremony input; it grants no execution authority.
/// Legacy entries without canonical records return `None`.
///
/// # Errors
/// Returns `approval.wrong_kind` for inconsistent bindings or malformed intent,
/// `approval.revoked` for revocation, and the store's typed refusals.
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
        return Err(WalletError::Approval(ApprovalFailure::Revoked {
            detail: "this approval has been revoked".to_owned(),
        }));
    }
    let intent = canonical_slot_intent(operation.intent(), scope).map_err(|_| invalid())?;
    let name = stellar_agent_core::profile::name::profile_name_for_approval(profile);
    let challenge =
        presence_consent_subject(entry, &AttestationBinding::new(&name, scope.chain_id))?;
    if entry.subject_kind != SubjectKind::IntentDigest
        || record.subject_kind != SubjectKind::IntentDigest
        || record.kind != intent.approved_kind()
        || record.subject != *intent.digest().as_bytes()
        || record.created_at_ms != entry.created_at_unix_ms
        || record.waiting_expires_at_ms != entry.expires_at_unix_ms
        || operation
            .envelope_xdr()
            .map(stellar_agent_core::approval::subject::approval_subject_classic)
            != Some(challenge)
    {
        return Err(invalid());
    }
    Ok(Some(intent))
}

/// The verb's inputs to [`super::rebuild_canonical`] besides the stored intent.
pub struct RebuildInputs<'a> {
    /// The caller's fee choice.
    pub fee_choice: ClassicFeeChoice,
    /// The fee per operation a profile-default choice gives.
    pub default_fee_per_op_stroops: u32,
    /// Where `default_fee_per_op_stroops` comes from, which the rebuild's
    /// fee-cap refusal names.
    pub default_fee_source: FeeSource,
    /// The oracle observations of the operation; the rebuild's fresh source
    /// read replaces their source observation.
    pub witness_inputs: ClassicInputs,
    /// The cross-check thresholds.
    pub thresholds: &'a ThresholdSet<'a>,
}

/// The business id a protected value run enters with, which it requires.
///
/// # Errors
///
/// `validation.business_id_required` without an id and
/// `validation.business_id_invalid` for a malformed one.
pub fn protected_business_id(raw: Option<&str>) -> Result<BusinessId, WalletError> {
    BusinessId::parse(raw.unwrap_or_default())
}

/// A classic protected run under its business id.
#[derive(Debug)]
pub struct ClassicOperation {
    business_id: BusinessId,
    base: StagedBase,
    resume: Option<OperationHandle>,
}

impl ClassicOperation {
    /// The envelope this run continues with. An envelope record keeps its whole
    /// transaction, and a contract payment all but the sequence and deadline.
    pub fn stored_envelope(&self) -> Option<&str> {
        self.resume
            .as_ref()
            .filter(|handle| {
                handle.intent().kind() == SlotKind::Envelope
                    || operation_payment_context(handle).is_some()
            })
            .and_then(OperationHandle::envelope_xdr)
    }

    /// The fee and its source for policy and the cap before confirmation.
    /// Each classic verb builds one operation, so the total is also the per-op fee.
    /// A contract payment takes its fee from [`PreparedSacPayment`] instead.
    ///
    /// # Errors
    /// Returns a decode error if the selected envelope has no usable fee, and
    /// refuses a contract call.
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

/// What a classic protected run binds under its record.
pub struct Staging<'a> {
    /// The verified policy the intent names.
    pub policy: &'a VerifiedPolicy,
    /// The operation's tool.
    pub tool: OperationTool,
    /// The operation's kind.
    pub kind: OperationKind,
    /// The envelope the run just built from its fresh reads.
    pub built: &'a str,
    /// The intent payload of the request.
    pub payload: IntentPayload,
    /// The policy's verdict on the candidate envelope.
    pub verdict: ProtectedVerdict,
}

/// The envelopes a classic protected run continues with under its record.
#[derive(Debug)]
pub struct Signing {
    handle: OperationHandle,
    built: String,
    fee_per_op_stroops: u32,
    sac_payment: Option<Box<PreparedSacPayment>>,
}

impl Signing {
    /// The operation record the run signs under.
    pub fn handle(&self) -> &OperationHandle {
        &self.handle
    }

    /// The record's stored envelope: the confirmation's challenge, and the
    /// envelope an envelope record signs.
    pub fn stored(&self) -> &str {
        self.handle.envelope_xdr().unwrap_or_default()
    }

    /// The contract payment of [`Self::checked`]: the record's stored
    /// transaction at the sequence and deadline of the envelope the run built.
    pub fn sac_payment(&self) -> Option<&PreparedSacPayment> {
        self.sac_payment.as_deref()
    }

    /// The fee per operation of the stored envelope.
    pub fn fee_per_op_stroops(&self) -> u32 {
        self.fee_per_op_stroops
    }

    /// The envelope the verb's oracle check before the confirmation binds.
    /// A canonical record binds the envelope the run just built, whose
    /// sequence is that of the account read it was built from; a resumed
    /// record's stored envelope may name a sequence the account has passed.
    /// An envelope record binds its stored envelope, the one it signs.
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

    /// The inputs that rebuild a canonical record's envelope after the
    /// confirmation; `None` for an envelope record, which signs its stored
    /// envelope. `default_fee_source` names where
    /// `default_fee_per_op_stroops` comes from.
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

/// How a bound classic protected run proceeds.
#[derive(Debug)]
pub enum Bound {
    /// Sign under the record.
    Sign(Signing),
    /// The operation needs no further work; the run prints its stored state.
    Replay(OperationView),
}

/// Binds `operation` with [`bind_envelope`] and reads the envelope the
/// record holds. The stored transaction of a contract payment takes the
/// sequence and deadline of the envelope the run built.
///
/// # Errors
///
/// The refusals of [`bind_envelope`], and `internal.unexpected_state` for a
/// record without an envelope or with a malformed one.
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

/// The request facts of a classic run's intent besides its payload.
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

/// How a classic protected run proceeds under its business id.
#[derive(Debug)]
pub enum ClassicStart {
    /// Build or resume the operation.
    Proceed(ClassicOperation),
    /// The operation needs no further work; the run prints its stored state.
    Replay(OperationView),
}

/// The record a classic protected run signs under.
#[derive(Debug)]
pub enum BoundEnvelope {
    /// Sign the record's envelope; its next attempt follows.
    Sign(OperationHandle),
    /// The operation needs no further work; the run prints its stored state.
    Replay(OperationView),
}

/// The unsigned envelope `handle`'s record binds, which the run signs, and
/// its fee per operation.
///
/// # Errors
///
/// `internal.unexpected_state` for a record without an envelope or with a
/// malformed one.
fn signing_envelope(handle: &OperationHandle) -> Result<(&str, u32), WalletError> {
    let xdr = handle.envelope_xdr().ok_or_else(|| {
        WalletError::Internal(InternalError::UnexpectedState {
            detail: "a classic operation record holds no envelope".to_owned(),
        })
    })?;
    let facts = envelope_facts(xdr, operation_payment_context(handle).as_ref())?;
    Ok((xdr, facts.fee_per_op_stroops))
}

/// Runs `step` with an operation recorder over the profile's window store
/// and its accounting audit writer, the writer lock taken first.
///
/// # Errors
/// Returns audit writer acquisition and locking failures or the error from `step`.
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

/// Runs `step` with an approval recorder over the profile's window store
/// and its accounting audit writer, the writer lock taken first.
///
/// The caller holds no inbox store across the step, so the window commit
/// never waits on the inbox while it holds the window lock.
///
/// # Errors
/// Returns audit writer acquisition and locking failures or the error from `step`.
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

/// Looks `business_id` up before a classic protected run does any network
/// work.
///
/// The lookup is [`lookup_canonical`] of `facts` under the
/// verified `policy`, so a claim answers from its balance and
/// claimant alone. A record prepared with its exact envelope continues with
/// that envelope and is never rebuilt.
///
/// # Errors
///
/// `operation.business_id_conflict` for an id bound to another intent,
/// `validation.classic_fee_cap_required` when no fee bound exists, and the
/// store's refusals.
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

/// Binds the envelope a classic protected run signs under `operation`.
///
/// A waiting record continues with its stored envelope. Otherwise
/// `candidate`, the envelope the run just built, opens a canonical record for
/// the intent of `payload` and the request facts under `policy`, with the
/// decision and the rule lifetime of `verdict`. A record another run opened
/// between the lookup and this open answers as the lookup would have.
///
/// # Errors
///
/// `operation.business_id_conflict`, `operation.capacity`, the decode
/// refusal of a malformed envelope, the intent's refusals, and the store's
/// refusals.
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
