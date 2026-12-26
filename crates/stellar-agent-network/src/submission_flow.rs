//! The submission flow after the policy gate shared by the CLI and MCP server,
//! including [`sign_and_submit_authorized`].
//! Each binary renders the results in its own wire form.

pub(crate) mod recovery;
mod selection;

#[cfg(any(test, feature = "test-hooks"))]
pub use selection::settlement_selections_for_test;
pub use selection::{ClearSelection, clear_requirements, status_requirements};
use selection::{Subject, settlement_selection};

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use stellar_agent_core::audit_log::schema::ValueLegRecord;
use stellar_agent_core::audit_log::{AuditWriter, PolicyDecision};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{NetworkError, SubmissionError, WalletError};
use stellar_agent_core::policy::v1::{CheckedSizing, SizingOutcome};
use stellar_agent_core::profile::receipt::{
    ReceiptStatus, ReceiptStore, ReceiptStoreError, ReleaseEvidence, SubmissionReceipt,
};
use stellar_agent_core::profile::schema::{Profile, StateDirError};
use stellar_agent_core::protected::decision::ProtectedProvenance;
use stellar_agent_core::sac_payment::VerifiedSacPayment;
use stellar_agent_core::wallet::WalletLifecycleError;

use crate::checked::CheckedConsumer;
use crate::checked::authorization::{Authorization, Transaction};
use crate::checked::consumed::AuthorizationConsumed;
use crate::checked::resolve::{InvalidationStage, invalidate_unconsumed};
use crate::cross_check::CrossCheckWitness;
use crate::policy_state::{
    CommittedBatch, DeliveryReport, OperationRecorder, PersistedWindowStore, RECONCILE_BUDGET,
    ReconcileReport, RecoverySurface, SubmissionHold, SubmissionObservation, WindowStoreError,
    drain_accounting_obligations,
};
use crate::signing::envelope_signing::attach_signature_authorized;
use crate::submission_record::repair_approval_consumption;
use crate::{
    ApprovalTombstone, AuditWriterHandle, CheckedChain, CheckedWriteContext, IntentBinding,
    IntentProof, Mainnet, NetworkContext, RecorderSubmitGrant, SequenceFloorHook, SignedIntentPlan,
    Signer, StellarRpcClient, SubmissionIntent, SubmissionOutcome, SubmissionRecorder,
    SubmissionResult, SubmissionSignerKind, SubmitGrant, WalletSubmissionRecorder,
    envelope_hash_hex, submit_authorized_transaction_and_wait,
};

use crate::submission_record::record_unavailable;
use stellar_agent_core::{
    policy::{
        ToolValueKind,
        v1::{ValueClass, ValueEffects},
    },
    profile::loader::ProfileOrigin,
};

/// Observes retained intents before the caller constructs its policy engine.
pub async fn observe_intents(profile: &Profile, profile_name: &str) {
    PersistedWindowStore::for_profile(profile_name)
        .observe_before_policy(profile)
        .await;
}

/// Observes and replaces the state of an existing policy engine.
///
/// # Errors
/// Refuses a state clear or verified refresh failure.
pub async fn observe_and_refresh_intents(
    profile: &Profile,
    profile_name: &str,
    engine: &dyn stellar_agent_core::policy::PolicyEngine,
) -> Result<(), crate::policy_state::WindowStoreError> {
    let Some(state) = engine.window_state_store() else {
        return Ok(());
    };
    let window = PersistedWindowStore::for_profile(profile_name);
    window.observe_before_policy(profile).await;
    state
        .clear()
        .map_err(|error| crate::policy_state::WindowStoreError::Invalid {
            detail: error.to_string(),
        })?;
    window.load_into(profile_name, profile, state)
}

/// Everything a value verb knows about the submission it is about to make.
pub struct SubmitRecord<'a> {
    /// The profile the submission is made under.
    pub profile: &'a Profile,
    /// The operator's resolved profile name.
    pub profile_name: String,
    /// The verb whose policy engine is rebuilt to size the action, as it
    /// appears in `policy.toml` diagnostics.
    pub verb: &'static str,
    /// The registered tool name, as it appears in the audit log.
    pub tool: &'static str,
    /// The policy decision that admitted this submission.
    pub policy_decision: stellar_agent_core::audit_log::PolicyDecision,
    /// CAIP-2 chain identifier for the audit rows.
    pub chain_id: &'a str,
    /// The authenticated value effects the policy gate sizes.
    /// Without effects, `unvalued` supplies checked count sizing when present.
    pub effects: Option<&'a ValueEffects>,
    /// The reason a call or an envelope has no measurable value effects.
    pub unvalued: Option<stellar_agent_core::policy::v1::OpaqueReason>,
    /// The audit writer the origin-aware pre-flight acquired.
    /// A synthesized profile attempts a keyed open and can return `None`
    /// when the key or writer is unavailable; a changed audit binding refuses.
    pub audit: Option<Arc<Mutex<AuditWriter>>>,
    /// The request ID of the recorder's audit rows, the same as in every other row
    /// the caller writes for this call.
    pub request_id: String,
    /// The caller's clock in unix milliseconds.
    pub now_ms: u64,
    /// The contract payment of the envelope being sent, when it is one.
    pub sac_payment: Option<VerifiedSacPayment>,
}

/// The audit legs of `effects` for a submission of `tool`.
///
/// A destination-bearing leg of `stellar_pay` or `stellar_pay_commit`
/// takes [`ValueLegRecord::from_payment_leg`], which records the SHA-256 of
/// the complete destination. Every other leg takes the generic conversion.
///
/// # Errors
///
/// `validation.address_invalid` when such a payment destination is not a
/// canonical G, M or C address.
pub fn audit_legs(
    tool: &str,
    effects: Option<&ValueEffects>,
) -> Result<Vec<ValueLegRecord>, WalletError> {
    let pay = matches!(tool, "stellar_pay" | "stellar_pay_commit");
    effects
        .map_or(&[][..], ValueEffects::legs)
        .iter()
        .map(|leg| {
            if pay && leg.destination.is_some() {
                ValueLegRecord::from_payment_leg(leg)
            } else {
                Ok(leg.into())
            }
        })
        .collect()
}

/// Opens receipts before sizing the effects under a fresh engine.
///
/// # Errors
/// Refuses unavailable receipts, invalid audit legs or failed policy accounting.
pub fn build_recorder<'a>(
    record: SubmitRecord<'a>,
    engine: impl FnOnce(
        &SubmitRecord<'_>,
    ) -> Result<Arc<dyn stellar_agent_core::policy::PolicyEngine>, WalletError>,
) -> Result<WalletSubmissionRecorder<'a>, WalletError> {
    let receipts = open_receipts(&record.profile_name)?;

    let legs = audit_legs(record.tool, record.effects)?;

    let sizing = match (record.effects, record.unvalued) {
        (Some(effects), _) => Some(engine(&record)?.record_confirmed_checked(
            &crate::policy_view::tool_descriptor(
                record.tool,
                ToolValueKind::MovesValue,
                record.chain_id,
            ),
            record.profile,
            &ValueClass::Value(effects.clone()),
        )),
        (None, Some(reason)) => Some(engine(&record)?.size_unvalued_call(
            &crate::policy_view::tool_descriptor(
                record.tool,
                ToolValueKind::OpaqueSign,
                record.chain_id,
            ),
            record.profile,
            reason,
            record.now_ms,
        )),
        (None, None) => None,
    }
    .map(|outcome| {
        let outcome = outcome.map_err(|error| {
            record_unavailable(format!(
                "the policy engine cannot account for this action: {error}"
            ))
        })?;
        checked_sizing(outcome, || record_unavailable("unsupported sizing outcome"))
    })
    .transpose()?;
    Ok(assemble_recorder(
        RecorderInputs {
            profile: record.profile,
            profile_name: record.profile_name,
            tool: record.tool,
            chain_id: record.chain_id.to_owned(),
            policy_decision: record.policy_decision,
            legs,
            audit: record.audit,
            nonce_id: None,
            request_id: record.request_id,
            now_ms: record.now_ms,
            provenance: None,
            pre_exposure_ledger: None,
            observation: None,
            sac_payment: record.sac_payment,
        },
        receipts,
        sizing,
    ))
}

/// Builds the stored oracle for checked recovery.
/// Recovery needs a currently protected profile and retained obligations.
/// An absent oracle or a client construction refusal yields `None`.
pub fn settlement_oracle_in(
    profile: &Profile,
    context: &NetworkContext,
) -> Option<StellarRpcClient> {
    let name = stellar_agent_core::profile::name::derive_profile_name_from_owner_key(profile)?;
    settlement_oracle(&PersistedWindowStore::for_profile(name), profile, context)
}

/// Settles the reservations that have stood long enough to be settleable,
/// before the policy gate counts them.
///
/// A reservation counts against the operator's caps while it stands, so a
/// verb that is about to be gated asks the chain about the oldest few first.
/// Reconciliation is not a gate of its own. A pass that cannot reach the
/// endpoint leaves every reservation standing and the verb continues, because
/// counting a reservation that may still apply is the safe direction. The
/// exception is a reservation past its accounting horizon. For each selected
/// reservation, accounting expiry runs before that reservation's endpoint
/// reads.
///
/// Protected recovery checks primary and oracle evidence for authenticated classic attempts; [`settlement_oracle`] builds the oracle.
/// The legacy reconciliation pass sends no chain request on mainnet and keeps unexpired reservations pending.
/// On testnet it keeps pending every hold whose exposure classification is
/// protected or ambiguous, and asks the primary only about ordinary ones.
///
/// Every owed accounting obligation is then drained under the audit binding
/// check of `origin`, so a synthesized profile records no binding. The drain
/// runs whatever the pass reported, also after a refused pass, so obligations
/// of earlier passes are delivered too.
///
/// A run passes the `business_id` it names, before its business-id lookup.
/// [`reconcile_dispatch`] selects the stages: a run whose id
/// is already stored replays or conflicts before it builds anything, so its
/// pass runs the legacy stage alone and no recovery stage, and so does a run
/// whose stored-id read fails, which is logged once. The stored-id read is
/// local and sends no request.
#[allow(
    clippy::too_many_arguments,
    reason = "the reconciliation arguments plus the run's business id"
)]
pub async fn reconcile_open_reservations(
    profile: &Profile,
    profile_name: &str,
    origin: ProfileOrigin,
    client: &StellarRpcClient,
    oracle: Option<&StellarRpcClient>,
    now_ms: u64,
    business_id: Option<&str>,
) {
    let receipts = match open_receipts(profile_name) {
        Ok(store) => Some(store),
        Err(e) => {
            tracing::debug!(
                profile = %profile_name,
                error = %e,
                "window reconcile: receipt store unavailable; receipts are not updated by this pass"
            );
            None
        }
    };
    let window = PersistedWindowStore::for_profile(profile_name);
    let pass = reconcile_dispatch(
        profile,
        &window,
        client,
        oracle,
        receipts.as_ref(),
        now_ms,
        business_id,
        || accounting_audit_writer(profile, profile_name, origin),
    )
    .await;
    let _ = finish_reconciliation(
        profile,
        profile_name,
        &window,
        receipts.as_ref(),
        &pass,
        || accounting_audit_writer(profile, profile_name, origin),
    );
}

/// The writer accounting delivery appends through, acquired under the audit
/// binding check of `origin`, for a caller that holds none.
///
/// # Errors
///
/// The acquisition refusal of
/// [`crate::audit_acquisition::for_origin`],
/// and `submission.record_unavailable` for a synthesized profile whose writer
/// cannot be acquired. The obligations then stay owed.
pub fn accounting_audit_writer(
    profile: &Profile,
    profile_name: &str,
    origin: ProfileOrigin,
) -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
    crate::audit_acquisition::for_origin(profile, profile_name, origin)?
        .ok_or_else(|| record_unavailable("no audit writer is available for accounting delivery"))
}

/// Opens the submission receipt store for a profile.
///
/// # Errors
/// Returns a recording refusal when the store cannot be opened.
pub fn open_receipts(profile_name: &str) -> Result<ReceiptStore, WalletError> {
    open_receipt_store(profile_name)
        .map_err(|detail| WalletError::Submission(SubmissionError::RecordUnavailable { detail }))
}

/// Opens the receipt store; a failure is the recording refusal text both
/// binaries render.
fn open_receipt_store(profile_name: &str) -> Result<ReceiptStore, String> {
    ReceiptStore::open(profile_name)
        .map_err(|e| format!("the submission receipt store could not be opened: {e}"))
}

/// Extracts certified sizing or preserves the policy refusal.
///
/// # Errors
/// Returns the policy denial or the caller's unsupported-outcome error.
pub fn checked_sizing(
    outcome: SizingOutcome,
    unsupported: impl FnOnce() -> WalletError,
) -> Result<CheckedSizing, WalletError> {
    match outcome {
        SizingOutcome::Sized(sizing) => Ok(sizing),
        SizingOutcome::Refused(reason) => Err(WalletError::PolicyDenied {
            reason: Box::new(reason),
        }),
        _ => Err(unsupported()),
    }
}

/// Inputs the policy gate supplies to a submission recorder.
pub struct RecorderInputs<'a> {
    /// The governing profile.
    pub profile: &'a Profile,
    /// The profile's store name.
    pub profile_name: String,
    /// The registered tool name in audit rows.
    pub tool: &'static str,
    /// The CAIP-2 chain identifier.
    pub chain_id: String,
    /// The decision admitting the submission.
    pub policy_decision: PolicyDecision,
    /// The sized value legs in audit form.
    pub legs: Vec<ValueLegRecord>,
    /// The writer acquired by the audit preflight.
    pub audit: Option<Arc<Mutex<AuditWriter>>>,
    /// The commit nonce prefix for audit rows.
    pub nonce_id: Option<String>,
    /// The request ID of the recorder's rows.
    pub request_id: String,
    /// The caller's Unix clock in milliseconds.
    pub now_ms: u64,
    /// The mainnet policy provenance the pending row records, when the
    /// submission proceeds under a mainnet decision.
    pub provenance: Option<ProtectedProvenance>,
    /// The independently observed lower bound before exposure.
    pub pre_exposure_ledger: Option<u32>,
    /// The primary readiness observation persisted by the recorder.
    pub observation: Option<crate::policy_state::WindowObservation>,
    /// The contract payment of the envelope being sent, when it is one.
    pub sac_payment: Option<VerifiedSacPayment>,
}

/// Assembles the stores, window entries and signing sizing for a recorder.
pub fn assemble_recorder(
    inputs: RecorderInputs<'_>,
    receipts: ReceiptStore,
    sizing: Option<CheckedSizing>,
) -> WalletSubmissionRecorder<'_> {
    let window_entries = sizing
        .as_ref()
        .map(|sizing| sizing.entries().to_vec())
        .unwrap_or_default();
    let window = PersistedWindowStore::for_profile(&inputs.profile_name);
    let recorder = WalletSubmissionRecorder::new(
        inputs.profile,
        inputs.profile_name,
        inputs.tool,
        Some(inputs.chain_id),
        inputs.policy_decision,
        inputs.legs,
        window_entries,
        receipts,
        window,
        inputs.audit,
        inputs.nonce_id,
        inputs.request_id,
        inputs.now_ms,
    );
    let recorder = attach_submission(
        recorder,
        inputs.provenance,
        SubmissionObservation {
            pre_exposure_ledger: inputs.pre_exposure_ledger,
            observation: inputs.observation,
        },
        inputs.sac_payment,
    );
    match sizing {
        Some(sizing) => recorder.with_signing_sizing(sizing),
        None => recorder,
    }
}

/// Attaches the contract payment, policy provenance and ledger observation
/// that a sized and an authorized recorder both carry.
fn attach_submission(
    recorder: WalletSubmissionRecorder<'_>,
    provenance: Option<ProtectedProvenance>,
    observation: SubmissionObservation,
    sac_payment: Option<VerifiedSacPayment>,
) -> WalletSubmissionRecorder<'_> {
    let recorder = match sac_payment {
        Some(payment) => recorder.with_sac_payment(payment),
        None => recorder,
    };
    match provenance {
        Some(provenance) => recorder.with_provenance(provenance),
        None => recorder,
    }
    .with_pre_exposure_ledger(observation.pre_exposure_ledger)
    .with_observation(observation.observation)
}

/// The recorder inputs of a checked submission, prepared before its
/// authorization is minted.
///
/// Preparation holds every step that can fail. Binding to the minted
/// authorization cannot fail.
pub struct PreparedRecorder<'a> {
    /// The profile of the checked context that mints the authorization.
    pub profile: &'a Profile,
    /// The profile's store name.
    pub profile_name: String,
    /// The registered tool name in audit rows.
    pub tool: &'static str,
    /// The CAIP-2 chain identifier.
    pub chain_id: String,
    /// The decision admitting the submission.
    pub policy_decision: PolicyDecision,
    /// The sized value legs in audit form.
    pub legs: Vec<ValueLegRecord>,
    /// The provenance of the governing decision, which the pending row records.
    pub provenance: Option<ProtectedProvenance>,
    /// The commit nonce prefix for audit rows.
    pub nonce_id: Option<String>,
    /// The caller's Unix clock in milliseconds.
    pub now_ms: u64,
    /// The profile's open receipt store.
    pub receipts: ReceiptStore,
    /// The profile's spending-window store.
    pub window: PersistedWindowStore,
    /// The writer of the recorder's rows and the operation attempt's rows.
    pub audit: AuditWriterHandle,
    /// The request ID of those rows.
    pub request_id: String,
    /// The completed oracle comparison.
    pub witness: Option<&'a CrossCheckWitness>,
    /// The approval entry the submission spends.
    pub tombstone: Option<ApprovalTombstone>,
    /// The process-local confirmed-sequence floor.
    pub sequence_floor: Option<&'a dyn SequenceFloorHook>,
    /// Whether a toolset restriction leases the grant, so the approval
    /// consumption waits until the lease drops.
    pub deferred_approval: bool,
    /// The contract payment of the final envelope, when it is one.
    pub sac_payment: Option<VerifiedSacPayment>,
}

impl<'a> PreparedRecorder<'a> {
    /// Binds the prepared facts to the minted `authorization`, whose window
    /// entries and operation attempt the recorder takes, and to the ledger
    /// observation that exists only after the mint.
    ///
    /// The prepared profile must be the one the authorization was minted
    /// under, which [`sign_and_submit_authorized`] and the recorder's
    /// authorized pre-send hook check.
    #[must_use]
    pub fn bind_authorized<C: CheckedChain>(
        self,
        authorization: &Authorization<C, Transaction>,
        observation: SubmissionObservation,
    ) -> StageMarkedRecorder<'a> {
        let recorder = WalletSubmissionRecorder::new_authorized(
            self.profile,
            self.profile_name,
            self.tool,
            Some(self.chain_id),
            self.policy_decision,
            self.legs,
            authorization,
            self.receipts,
            self.window,
            Some(self.audit),
            self.nonce_id,
            self.request_id,
            self.now_ms,
        )
        .with_witness(self.witness)
        .with_approval(self.tombstone)
        .with_sequence_floor(self.sequence_floor)
        .with_deferred_approval(self.deferred_approval);
        StageMarkedRecorder::new(attach_submission(
            recorder,
            self.provenance,
            observation,
            self.sac_payment,
        ))
    }
}

/// The recorder of a checked write, marking entry into the authorized pre-send hook.
///
/// The mark separates the two refusals of the submit that share a code: a
/// refusal of the submit gate before the hook, and a refusal inside it.
pub struct StageMarkedRecorder<'a> {
    pub(crate) inner: WalletSubmissionRecorder<'a>,
    pre_send_entered: AtomicBool,
}

impl<'a> StageMarkedRecorder<'a> {
    /// Wraps a recorder with an unset authorized pre-send mark.
    pub(crate) fn new(inner: WalletSubmissionRecorder<'a>) -> Self {
        Self {
            inner,
            pre_send_entered: AtomicBool::new(false),
        }
    }

    /// Whether submission enters [`SubmissionRecorder::pre_send_authorized`].
    #[must_use]
    pub fn pre_send_entered(&self) -> bool {
        self.pre_send_entered.load(Ordering::SeqCst)
    }

    /// Ends the operation attempt as `NotSent` after a refusal with wire
    /// code `code` that came before the authorized pre-send hook: a signer,
    /// attach or submit refusal. Inside the hook the recorder ends the
    /// attempt itself.
    ///
    /// The mark belongs to this recorder. The store rejects a stale
    /// recorder's non-send report once another recorder commits exposure.
    pub fn end_refused_attempt(&self, code: &str) {
        if !self.pre_send_entered() {
            self.inner.end_unsent_attempt(code);
        }
    }

    /// See [`WalletSubmissionRecorder::complete_owed_approval`].
    pub fn complete_owed_approval(&self) {
        self.inner.complete_owed_approval();
    }
}

impl std::fmt::Debug for StageMarkedRecorder<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StageMarkedRecorder")
            .field("inner", &self.inner)
            .field("pre_send_entered", &self.pre_send_entered())
            .finish()
    }
}

#[async_trait::async_trait]
impl SubmissionRecorder for StageMarkedRecorder<'_> {
    async fn admit_signed_intent(
        &self,
        plan: &SignedIntentPlan,
    ) -> Result<IntentProof, WalletError> {
        self.inner.admit_signed_intent(plan).await
    }
    async fn cancel_unexposed(&self, proof: IntentProof) -> Result<(), WalletError> {
        self.inner.cancel_unexposed(proof).await
    }
    async fn pre_send_bound(
        &self,
        intent: &SubmissionIntent,
        binding: &IntentBinding<'_>,
    ) -> Result<(), WalletError> {
        self.inner.pre_send_bound(intent, binding).await
    }

    async fn pre_send(&self, intent: &SubmissionIntent) -> Result<(), WalletError> {
        self.inner.pre_send(intent).await
    }

    async fn pre_send_authorized(
        &self,
        intent: &SubmissionIntent,
        grant: crate::RecorderSubmitGrant,
    ) -> Result<AuthorizationConsumed, WalletError> {
        self.pre_send_entered.store(true, Ordering::SeqCst);
        self.inner.pre_send_authorized(intent, grant).await
    }

    async fn outcome(&self, intent: &SubmissionIntent, outcome: &SubmissionOutcome) {
        self.inner.outcome(intent, outcome).await;
    }
}

/// Inputs for [`sign_and_submit_authorized`].
pub struct AuthorizedSubmissionRequest<'a, 'r, C: CheckedChain = Mainnet> {
    /// The checked write context of the authorization's chain.
    pub context: &'a CheckedWriteContext<C>,
    /// The primary RPC client bound to the authorization.
    pub client: &'a StellarRpcClient,
    /// The optional bound oracle client for failure verification.
    pub oracle: Option<&'a StellarRpcClient>,
    /// The consuming verb.
    pub consumer: CheckedConsumer,
    /// Bounds the sends, their retries and the confirmation wait.
    pub timeout: Duration,
    /// The unsigned classic transaction envelope XDR.
    pub unsigned_xdr: &'a str,
    /// The signer that produces the transaction signature.
    pub signer: &'a dyn Signer,
    /// The signer kind recorded on submission.
    pub signer_kind: SubmissionSignerKind,
    /// The recorder bound to the authorization, marked on authorized pre-send
    /// entry. Its window store invalidates an open authorization.
    pub recorder: &'a StageMarkedRecorder<'r>,
    /// The verb or tool that resolves an unknown outcome, which
    /// [`submission_error_envelope`] names.
    pub reconcile_with: &'a str,
}

impl<C: CheckedChain> std::fmt::Debug for AuthorizedSubmissionRequest<'_, '_, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizedSubmissionRequest")
            .field("consumer", &self.consumer)
            .field("timeout", &self.timeout)
            .field("signer_kind", &self.signer_kind)
            .field("recorder", &self.recorder)
            .finish_non_exhaustive()
    }
}

/// The refusal or failure of [`sign_and_submit_authorized`].
#[derive(Debug)]
pub struct AuthorizedSubmissionError {
    /// The original error.
    pub error: WalletError,
    /// The envelope [`submission_error_envelope`] renders from the error and
    /// any signed transaction.
    pub envelope: Envelope<()>,
    /// Whether the transaction was signed; `false` means that the signature
    /// was withheld.
    pub signed: bool,
}

/// Signs `request.unsigned_xdr` under `authorization`, submits it through
/// `request.recorder`, and cleans up after any refusal.
///
/// The recorder and the context must belong to `authorization`. Facts of
/// another submission refuse first: nothing is signed or invalidated, and no
/// attempt ends.
///
/// Before the authorized pre-send hook, a refusal first invalidates the open
/// authorization and then ends the operation attempt as `NotSent`; a failed
/// invalidation never skips the end. Inside the hook the recorder ends the
/// attempt itself, and the invalidation follows.
///
/// Neither observes the ledger before signing, renders a surface error, nor
/// completes an owed approval.
///
/// Without mainnet writes no mainnet authorization value exists, so only
/// protected testnet can call it.
///
/// # Errors
///
/// [`AuthorizedSubmissionError`]. The signed envelope leaves only with a
/// success, because the spend of a failed call can be released.
pub async fn sign_and_submit_authorized<C: CheckedChain>(
    request: AuthorizedSubmissionRequest<'_, '_, C>,
    authorization: Authorization<C, Transaction>,
    sign_stage: impl FnOnce(&WalletError) -> InvalidationStage,
) -> Result<(String, SubmissionResult), Box<AuthorizedSubmissionError>>
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    let failed = |error: WalletError, signed_xdr: Option<&str>| {
        Box::new(AuthorizedSubmissionError {
            envelope: submission_error_envelope(
                &error,
                signed_xdr.unwrap_or_default(),
                request.reconcile_with,
            ),
            signed: signed_xdr.is_some(),
            error,
        })
    };
    let recorder = &request.recorder.inner;
    authorization
        .check_submission(recorder, request.context)
        .map_err(|error| failed(error.report("sign_and_submit_authorized"), None))?;
    let id = authorization.id();
    let signed_xdr = match attach_signature_authorized(
        request.unsigned_xdr,
        request.signer,
        request.context.network_passphrase(),
        request.consumer,
        &authorization,
    )
    .await
    {
        Ok(signed) => signed,
        Err(error) => {
            let _ =
                invalidate_unconsumed(&recorder.window, request.context, id, sign_stage(&error));
            request.recorder.end_refused_attempt(error.code());
            return Err(failed(error, None));
        }
    };
    match submit_authorized_transaction_and_wait(
        request.client,
        request.oracle,
        &signed_xdr,
        request.timeout,
        request.context.network_passphrase(),
        Some(request.signer_kind),
        request.recorder,
        request.consumer,
        SubmitGrant::Tx(authorization),
    )
    .await
    {
        Ok(result) => Ok((signed_xdr, result)),
        Err(error) => {
            let stage = if request.recorder.pre_send_entered() {
                InvalidationStage::PreSendRefused
            } else {
                InvalidationStage::SubmitGateRefused
            };
            let _ = invalidate_unconsumed(&recorder.window, request.context, id, stage);
            request.recorder.end_refused_attempt(error.code());
            Err(failed(error, Some(&signed_xdr)))
        }
    }
}

/// Structured recovery details for a submission with an unknown outcome.
///
/// A recording failure carries the signed envelope hash when available.
/// A timeout, an already-submitted transaction and a hash mismatch also
/// carry recovery information. For
/// `TxAlreadySubmitted`, `envelope_hash` and the retry bound are populated
/// only when `signed_xdr` is a signed envelope whose local transaction hash
/// matches the blocking hash; sequence conflicts emit only `tx_hash` and
/// `MissingBound`. `reconcile_with` names the tool or verb that resolves the
/// outcome.
pub fn submission_details(
    err: &WalletError,
    signed_xdr: &str,
    reconcile_with: &str,
) -> Option<serde_json::Value> {
    let WalletError::Submission(submission) = err.inner() else {
        return None;
    };
    let mut details = serde_json::Map::new();
    match submission {
        SubmissionError::TxTimeout { tx_hash, seconds } => {
            details.insert("tx_hash".to_owned(), tx_hash.clone().into());
            details.insert("timeout_seconds".to_owned(), (*seconds).into());
        }
        SubmissionError::TxAlreadySubmitted { hash } => {
            details.insert("tx_hash".to_owned(), hash.clone().into());
        }
        SubmissionError::HashMismatch { local, server } => {
            details.insert("tx_hash".to_owned(), local.clone().into());
            details.insert("server_tx_hash".to_owned(), server.clone().into());
        }
        SubmissionError::RecordUnavailable { .. } if !signed_xdr.is_empty() => {
            return Some(serde_json::json!({"envelope_hash":envelope_hash_hex(signed_xdr)}));
        }
        _ => return None,
    }
    // The envelope hash names the submission record the operator verbs
    // address. A caller that does not hold the blocking transaction's own
    // signed bytes reports the transaction hash alone rather than metadata
    // derived from an unsigned envelope or another conflicting transaction.
    let signed_xdr = match submission {
        SubmissionError::TxAlreadySubmitted { hash }
            if !signed_envelope_matches_tx_hash(signed_xdr, hash) =>
        {
            ""
        }
        _ => signed_xdr,
    };
    if !signed_xdr.is_empty() {
        details.insert(
            "envelope_hash".to_owned(),
            envelope_hash_hex(signed_xdr).into(),
        );
    }
    details.insert("recovery".to_owned(), initial_recovery(signed_xdr));
    details.insert("outcome".to_owned(), "unknown".into());
    details.insert("reconcile_with".to_owned(), reconcile_with.into());
    Some(serde_json::Value::Object(details))
}

fn signed_envelope_matches_tx_hash(signed_xdr: &str, expected_tx_hash: &str) -> bool {
    if signed_xdr.is_empty() || expected_tx_hash.is_empty() {
        return false;
    }
    let limits = stellar_agent_xdr_limits::untrusted_decode_limits(signed_xdr.len());
    let Ok(envelope) = <stellar_xdr::TransactionEnvelope as stellar_xdr::ReadXdr>::from_xdr_base64(
        signed_xdr, limits,
    ) else {
        return false;
    };
    let has_signature = match &envelope {
        stellar_xdr::TransactionEnvelope::TxV0(env) => !env.signatures.is_empty(),
        stellar_xdr::TransactionEnvelope::Tx(env) => !env.signatures.is_empty(),
        stellar_xdr::TransactionEnvelope::TxFeeBump(env) => !env.signatures.is_empty(),
    };
    if !has_signature {
        return false;
    }
    [
        stellar_agent_core::profile::caip2::Caip2::Mainnet,
        stellar_agent_core::profile::caip2::Caip2::Testnet,
    ]
    .iter()
    .any(|chain| {
        crate::submit::compute_local_tx_hash_hex(&envelope, chain.network_passphrase())
            .is_ok_and(|local| local == expected_tx_hash)
    })
}

#[derive(serde::Serialize)]
enum RetryTimeUnavailable {
    MissingBound,
    Overflow,
}

fn initial_recovery(signed_xdr: &str) -> serde_json::Value {
    let bound = crate::operation_entry::envelope_max_time(signed_xdr)
        .ok()
        .filter(|m| *m > 0 && *m != u64::MAX);
    let retry = bound.and_then(crate::policy_state::recovery_expiry);
    let mut result = serde_json::json!({
        "result": "NeedsEvidence",
        "reason": "RecoveryRequired",
        "next_action": "TargetedStatus",
    });
    if let Some(retry) = retry {
        result["earliest_retry_ms"] = retry.into();
    } else {
        result["retry_time_unavailable"] = serde_json::json!(if bound.is_some() {
            RetryTimeUnavailable::Overflow
        } else {
            RetryTimeUnavailable::MissingBound
        });
    }
    result
}

/// Renders a wallet error with submission recovery details when available.
///
/// An error without [`submission_details`] renders as a plain error envelope.
pub fn submission_error_envelope(
    err: &WalletError,
    signed_xdr: &str,
    reconcile_with: &str,
) -> Envelope<()> {
    match submission_details(err, signed_xdr, reconcile_with) {
        Some(details) => Envelope::err_with_details(err, details),
        None => Envelope::err(err),
    }
}

/// A recording failure can follow a signed simulation.
const RECORD_UNAVAILABLE_CODE: &str = "submission.record_unavailable";

/// An unresolved submission reported by a surface that holds the typed DeFi
/// or smart-account error rather than a [`WalletError`].
///
/// The submit layer's refusal reaches those surfaces through typed
/// `SubmissionUnresolved` errors, which carry the wire code and the
/// identifiers. Flattening them to a generic failure would leave the caller
/// with a redacted message and no hash to reconcile.
pub struct UnresolvedSubmission<'a> {
    /// The stable `submission.*` code for the condition.
    pub wire_code: &'static str,
    /// Signed-request evidence retained across the smart account mapping.
    pub request: Option<&'a stellar_agent_core::error::SignedRequest>,
    /// The redacted operator-facing message.
    pub message: &'a dyn std::fmt::Display,
    /// The transaction to reconcile, in full.
    pub tx_hash: Option<&'a str>,
    /// The submission record's identity, when the surface holds it.
    pub envelope_hash: Option<&'a str>,
    /// The submission timeout in seconds, on the one condition that has one.
    pub timeout_seconds: Option<u64>,
}

impl<'a> UnresolvedSubmission<'a> {
    /// Reads an unresolved submission out of a DeFi adapter error, or `None`.
    #[must_use]
    pub fn from_defi(error: &'a stellar_agent_core::error::DefiAdapterError) -> Option<Self> {
        match error {
            stellar_agent_core::error::DefiAdapterError::SubmissionUnresolved {
                wire_code,
                message,
                tx_hash,
                envelope_hash,
                timeout_seconds,
            } => Some(Self {
                request: None,
                wire_code,
                message,
                tx_hash: tx_hash.as_deref(),
                envelope_hash: envelope_hash.as_deref(),
                timeout_seconds: *timeout_seconds,
            }),
            _ => None,
        }
    }
}

impl UnresolvedSubmission<'_> {
    /// The `details` object the recovery protocol reads, or `None`.
    ///
    /// A recording refusal can identify the envelope without implying that
    /// the transaction itself has an unknown outcome.
    fn details(&self, reconcile_with: &str) -> Option<serde_json::Value> {
        if self.wire_code == RECORD_UNAVAILABLE_CODE {
            return self
                .envelope_hash
                .map(|hash| serde_json::json!({"envelope_hash":hash}));
        }
        let mut details = serde_json::Map::new();
        if let Some(tx_hash) = self.tx_hash {
            details.insert("tx_hash".to_owned(), tx_hash.into());
        }
        if let Some(envelope_hash) = self.envelope_hash {
            details.insert("envelope_hash".to_owned(), envelope_hash.into());
        }
        if let Some(seconds) = self.timeout_seconds {
            details.insert("timeout_seconds".to_owned(), seconds.into());
        }
        details.insert("outcome".to_owned(), "unknown".into());
        details.insert("reconcile_with".to_owned(), reconcile_with.into());
        Some(serde_json::Value::Object(details))
    }

    /// The envelope this submission is reported in. `reconcile_with` names
    /// the tool or verb that resolves the outcome.
    #[must_use]
    pub fn envelope(&self, reconcile_with: &str) -> Envelope<()> {
        let envelope = match self.details(reconcile_with) {
            Some(details) => {
                Envelope::err_raw_with_details(self.wire_code, self.message.to_string(), details)
            }
            None => Envelope::err_raw(self.wire_code, self.message.to_string()),
        };
        envelope.after_signed_request(self.request)
    }
}

/// Builds the oracle client for retained checked recovery, logging a construction refusal.
///
/// Returns `None` when the profile is not protected, when no retained obligations require recovery,
/// when the window cannot be authenticated, when the profile configures no oracle, and when the
/// oracle client cannot be built. The recovery driver requires checked
/// evidence from both the primary and the oracle. Ordinary Testnet targets
/// retain primary-only settlement; protected and ambiguous targets require the pair.
pub fn settlement_oracle(
    window: &PersistedWindowStore,
    profile: &Profile,
    context: &NetworkContext,
) -> Option<StellarRpcClient> {
    if !profile.protection_requirements().is_protected() {
        return None;
    }
    crate::policy_state::OperationStatus::new(window, profile)
        .recovery_requirements(None)
        .ok()??;
    match context.oracle_client(profile) {
        Ok(oracle) => oracle,
        Err(error) => {
            tracing::warn!(
                code = %error.code(),
                "window reconcile: the oracle client could not be built; negative answers \
                 of the primary endpoint settle nothing"
            );
            None
        }
    }
}

/// The outcome of a dispatch-time reconciliation pass.
#[derive(Debug)]
pub enum ReconcilePass {
    /// The pass completes over the due reservations.
    Completed(ReconcileReport),
    /// Legacy accounting and bounded recovery completed.
    Recovered {
        /// Legacy accounting counts.
        legacy: ReconcileReport,
        /// Verified recovery results, retained through the finisher.
        recovery: crate::policy_state::RecoveryReport,
    },
    /// The system clock is unavailable, so the pass is skipped.
    ClockUnavailable,
    /// The primary RPC client is unavailable, so the pass is skipped.
    ClientUnavailable,
    /// The pass refuses; every open reservation stands.
    Failed(WindowStoreError),
    /// The legacy stage completes and the recovery stage then refuses.
    ///
    /// The refusal can follow committed sequence work and other completed
    /// receipt projections. Sequence store and identity refusals take
    /// precedence; a repair refusal precedes missing sequence evidence.
    /// A checked receipt repair refusal is a store refusal. Its detail
    /// states the sequence stage's result and names the repaired and refused
    /// decisions, each refusal with its code and detail.
    RecoveryFailed {
        /// The completed legacy report.
        legacy: ReconcileReport,
        /// The first recovery refusal; only validated evidence can commit,
        /// and completed commits stand.
        error: crate::policy_state::RecoveryError,
        /// Readable results even when recovery or projection refuses.
        recovery: crate::policy_state::RecoveryReport,
    },
}

/// Logs the outcome of a dispatch-time reconciliation pass, then drains every
/// owed accounting obligation.
///
/// The drain runs for every pass outcome: a skipped or refused pass leaves
/// the durable obligations of earlier passes in place, and they are
/// delivered here. The writer is the keyed one every value verb uses,
/// acquired only when an audit event is owed.
///
/// # Errors
/// Returns a refusal from accounting delivery or writer acquisition.
pub fn finish_reconciliation(
    profile: &Profile,
    profile_name: &str,
    window: &PersistedWindowStore,
    receipts: Option<&ReceiptStore>,
    pass: &ReconcilePass,
    writer: impl FnOnce() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
) -> Result<DeliveryReport, WalletError> {
    match pass {
        ReconcilePass::Completed(report)
        | ReconcilePass::Recovered { legacy: report, .. }
        | ReconcilePass::RecoveryFailed { legacy: report, .. }
            if report.receipt_write_failed > 0 =>
        {
            tracing::warn!(
                profile = %profile_name,
                receipt_write_failed = report.receipt_write_failed,
                "window reconcile: receipt writes stay owed"
            );
        }
        ReconcilePass::Completed(_)
        | ReconcilePass::Recovered { .. }
        | ReconcilePass::RecoveryFailed { .. } => {}
        ReconcilePass::ClockUnavailable => {
            tracing::debug!("window reconcile: system clock unavailable; reservations stand");
        }
        ReconcilePass::ClientUnavailable => {
            tracing::debug!("window reconcile: no primary client; reservations stand");
        }
        ReconcilePass::Failed(error) => tracing::debug!(
            profile = %profile_name,
            error = ?error,
            "window reconcile: pass failed; open reservations stand"
        ),
    }
    match pass {
        ReconcilePass::RecoveryFailed {
            error: crate::policy_state::RecoveryError::Store(WindowStoreError::Invalid { detail }),
            ..
        } if detail.starts_with(SEQUENCES_RECOVERED)
            || detail.starts_with(SEQUENCES_MISSING_EVIDENCE) =>
        {
            tracing::warn!(
                profile = %profile_name,
                detail = %detail,
                "recovery: checked receipt repair refused after sequence recovery; completed work remains committed"
            )
        }
        ReconcilePass::RecoveryFailed {
            error: error @ crate::policy_state::RecoveryError::Context { source, detail, .. },
            ..
        } if detail.starts_with("selected sequences: ")
            || matches!(
                source.as_ref(),
                crate::policy_state::RecoveryError::Context { source, .. }
                    if matches!(source.as_ref(), crate::policy_state::RecoveryError::Store(_))
            ) =>
        {
            tracing::warn!(
                profile = %profile_name,
                code = error.code(),
                error = %error,
                "recovery: the stage refused; durable progress appears in the detail"
            )
        }
        ReconcilePass::RecoveryFailed {
            error: error @ crate::policy_state::RecoveryError::Context { source, detail, .. },
            ..
        } if !detail.is_empty()
            && !matches!(
                source.as_ref(),
                crate::policy_state::RecoveryError::EndpointIdentity(_)
            ) =>
        {
            tracing::warn!(
                profile = %profile_name,
                code = error.code(),
                error = %error,
                "recovery: the stage refused; every sequence stays held"
            )
        }
        ReconcilePass::RecoveryFailed { error, .. }
            if !matches!(error, crate::policy_state::RecoveryError::NeedsEvidence(_)) =>
        {
            tracing::warn!(
                profile = %profile_name,
                code = error.code(),
                error = %error,
                "recovery: the stage refused; unresolved sequences stay held"
            );
        }
        _ => {}
    }
    if let ReconcilePass::Recovered { recovery, .. }
    | ReconcilePass::RecoveryFailed { recovery, .. } = pass
    {
        tracing::debug!(
            evaluated = recovery.evaluated,
            attempts = recovery.attempts.len(),
            "recovery: bounded results retained"
        );
    }
    drain_accounting_obligations(window, profile, profile_name, receipts, writer)
}

/// The prefix of a recovery refusal detail whose sequence stage completed
/// before checked receipt repair refused.
const SEQUENCES_RECOVERED: &str = "sequence recovery completed; ";

/// The prefix when checked receipt repair refuses after an incomplete sequence pass.
const SEQUENCES_MISSING_EVIDENCE: &str = "sequence recovery evidence missing; ";

/// Runs the bounded dispatch-time reconciliation pass.
///
/// When retained obligations require recovery, the pass first applies the operation store's expiry
/// edges once, through the writer `operations_writer` acquires. A record
/// past its window ends before any work reads it. A failure there is logged
/// and the pass continues.
///
/// Successful recovery returns [`ReconcilePass::Recovered`]. A legacy-only pass
/// returns [`ReconcilePass::Completed`], or [`ReconcilePass::Failed`] on refusal.
/// Earlier committed work remains committed.
///
/// After a completed legacy stage, a currently protected profile's selected recovery runs the
/// bounded recovery driver `recover_outcomes_committed` once,
/// then repairs the receipt of every retained committed recovery decision
/// when `receipts` and the writer are available. Idle passes repair too.
/// Ordinary Testnet keeps the legacy stage's result. Accounting obligations drain in
/// [`finish_reconciliation`].
///
/// The pass binds no host. Protected recovery requires clients whose hosts
/// the enablement verified in the same process.
pub async fn reconcile_pass(
    profile: &Profile,
    window: &PersistedWindowStore,
    client: &StellarRpcClient,
    oracle: Option<&StellarRpcClient>,
    receipts: Option<&ReceiptStore>,
    now_ms: u64,
    operations_writer: impl FnOnce() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
) -> ReconcilePass {
    reconcile_pass_committed(
        profile,
        window,
        client,
        oracle,
        receipts,
        now_ms,
        operations_writer,
        &mut CommittedBatch::default(),
    )
    .await
}

/// [`reconcile_pass`], appending the transitions its expiry edges and its
/// recovery driver commit to `committed`, also when a later stage refuses.
#[allow(
    clippy::too_many_arguments,
    reason = "the pass arguments plus the caller's batch"
)]
pub async fn reconcile_pass_committed(
    profile: &Profile,
    window: &PersistedWindowStore,
    client: &StellarRpcClient,
    oracle: Option<&StellarRpcClient>,
    receipts: Option<&ReceiptStore>,
    now_ms: u64,
    operations_writer: impl FnOnce() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
    committed: &mut CommittedBatch,
) -> ReconcilePass {
    reconcile_stages(
        profile,
        window,
        client,
        oracle,
        receipts,
        now_ms,
        operations_writer,
        true,
        None,
        committed,
    )
    .await
}

/// Runs [`reconcile_pass`] without its recovery stage.
///
/// An invocation whose business id is already stored replays or conflicts
/// before it builds anything, so it sends no recovery request, changes no
/// recovery state and repairs no checked receipt. The expiry edges and the
/// legacy stage run unchanged.
pub async fn reconcile_legacy_pass(
    profile: &Profile,
    window: &PersistedWindowStore,
    client: &StellarRpcClient,
    oracle: Option<&StellarRpcClient>,
    receipts: Option<&ReceiptStore>,
    now_ms: u64,
    operations_writer: impl FnOnce() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
) -> ReconcilePass {
    reconcile_legacy_pass_committed(
        profile,
        window,
        client,
        oracle,
        receipts,
        now_ms,
        operations_writer,
        &mut CommittedBatch::default(),
    )
    .await
}

/// [`reconcile_legacy_pass`], appending the transitions its expiry edges
/// commit to `committed`.
#[allow(
    clippy::too_many_arguments,
    reason = "the pass arguments plus the caller's batch"
)]
pub async fn reconcile_legacy_pass_committed(
    profile: &Profile,
    window: &PersistedWindowStore,
    client: &StellarRpcClient,
    oracle: Option<&StellarRpcClient>,
    receipts: Option<&ReceiptStore>,
    now_ms: u64,
    operations_writer: impl FnOnce() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
    committed: &mut CommittedBatch,
) -> ReconcilePass {
    reconcile_stages(
        profile,
        window,
        client,
        oracle,
        receipts,
        now_ms,
        operations_writer,
        false,
        None,
        committed,
    )
    .await
}

/// Runs the dispatch-time pass for an invocation naming `business_id`, with
/// the stages the shared security selection admits.
///
/// Retained protected or ambiguous obligations select the full pass while
/// the profile is protected and the business id is absent, unparsable or not stored. A stored business id replays
/// or conflicts before it builds anything, so its pass runs the legacy stage
/// alone, as [`reconcile_legacy_pass`] does. When the stored-id read fails,
/// the pass also runs the legacy stage alone and logs the read error once; it
/// never fails the dispatch. Ordinary Testnet keeps the legacy stage. The stored-id read sends no
/// request, so the caller's request order stays as it is.
#[allow(
    clippy::too_many_arguments,
    reason = "the pass arguments plus the invocation's business id"
)]
pub async fn reconcile_dispatch(
    profile: &Profile,
    window: &PersistedWindowStore,
    client: &StellarRpcClient,
    oracle: Option<&StellarRpcClient>,
    receipts: Option<&ReceiptStore>,
    now_ms: u64,
    business_id: Option<&str>,
    operations_writer: impl FnOnce() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
) -> ReconcilePass {
    reconcile_stages(
        profile,
        window,
        client,
        oracle,
        receipts,
        now_ms,
        operations_writer,
        true,
        business_id,
        &mut CommittedBatch::default(),
    )
    .await
}

/// The pass stages: the expiry edges and the legacy stage, then the recovery
/// stage when the caller requests it (`requested`) and the shared security
/// selection admits it for the invocation's business id (`business_id`).
#[allow(
    clippy::too_many_arguments,
    reason = "the pass arguments plus the stage selection and the caller's batch"
)]
async fn reconcile_stages(
    profile: &Profile,
    window: &PersistedWindowStore,
    client: &StellarRpcClient,
    oracle: Option<&StellarRpcClient>,
    receipts: Option<&ReceiptStore>,
    now_ms: u64,
    operations_writer: impl FnOnce() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
    requested: bool,
    business_id: Option<&str>,
    committed: &mut CommittedBatch,
) -> ReconcilePass {
    let recovery = requested
        && match settlement_selection(profile, window, Subject::Dispatch(business_id)) {
            Ok(selection) => selection.recovery,
            Err(error) => {
                tracing::warn!(
                    code = error.submission_code(),
                    "window reconcile: the stored business id could not be read; the pass runs \
                     the legacy stage alone"
                );
                false
            }
        };
    #[cfg(test)]
    RECOVERY_STAGE_TRACE.with_borrow_mut(|trace| trace.push("expire"));
    let writer = if crate::policy_state::OperationStatus::new(window, profile)
        .recovery_requirements(None)
        .is_ok_and(|requirements| requirements.is_some())
    {
        Some(expire_due_operations(
            profile,
            window,
            now_ms,
            operations_writer,
            committed,
        ))
    } else {
        None
    };
    #[cfg(test)]
    RECOVERY_STAGE_TRACE.with_borrow_mut(|trace| trace.push("legacy"));
    let legacy = match window
        .reconcile_due(profile, client, receipts, now_ms, RECONCILE_BUDGET)
        .await
    {
        Ok(report) => ReconcilePass::Completed(report),
        Err(error) => ReconcilePass::Failed(error),
    };
    if !recovery {
        return legacy;
    }
    #[cfg(test)]
    RECOVERY_STAGE_TRACE.with_borrow_mut(|trace| trace.push("recovery"));
    let (Some(writer), ReconcilePass::Completed(report)) = (writer, &legacy) else {
        return legacy;
    };
    let writer = match writer {
        Ok(writer) => writer,
        Err(error) => {
            let recovery = crate::policy_state::RecoveryReport::refused(
                &crate::policy_state::OperationStatus::new(window, profile),
                None,
                error.code(),
            );
            return ReconcilePass::RecoveryFailed {
                legacy: report.clone(),
                error,
                recovery,
            };
        }
    };
    // The one recovery driver runs first; a projection refusal never starves it.
    let sequences = crate::policy_state::recovery::recover_outcomes_committed(
        window,
        profile,
        crate::policy_state::EndpointPair::from_clients(client, oracle),
        &writer,
        None,
        false,
        RecoverySurface::Dispatch,
        committed,
    )
    .await;
    release_ended_after_recovery(window, profile);
    let mut recovery_report = match &sequences {
        Ok(report) => report.clone(),
        Err(error) => error.report().cloned().unwrap_or_else(|| {
            crate::policy_state::RecoveryReport::refused(
                &crate::policy_state::OperationStatus::new(window, profile),
                None,
                error.code(),
            )
        }),
    };
    let sequences = sequences.and_then(crate::policy_state::RecoveryReport::require_evidence);
    #[cfg(test)]
    recovery::tests::trace("sequences");
    let repaired = receipts.map_or(Ok(()), |receipts| {
        recovery::repair_committed_receipts(window, profile, receipts, &writer, None)
    });
    if let Err(error) = &sequences {
        recovery_report.refusal = Some(crate::policy_state::RecoveryRefusal {
            code: error.code(),
            state_unavailable: recovery_report
                .refusal
                .as_ref()
                .is_some_and(|r| r.state_unavailable),
        });
    }
    recovery_report.refresh_settlements(
        &crate::policy_state::OperationStatus::new(window, profile),
        None,
    );
    if let Err(error) = &repaired {
        recovery_report
            .refusal
            .get_or_insert(crate::policy_state::RecoveryRefusal {
                code: error.code(),
                state_unavailable: false,
            });
    }
    match (sequences, repaired) {
        (Err(error), repaired)
            if !matches!(error, crate::policy_state::RecoveryError::NeedsEvidence(_)) =>
        {
            ReconcilePass::RecoveryFailed {
                legacy: report.clone(),
                recovery: recovery_report.clone(),
                error: match repaired {
                    Err(refused) => error.with_context(refused.to_string()),
                    Ok(()) => error,
                },
            }
        }
        (sequences, Err(refused)) => {
            let prefix = if sequences.is_ok() {
                SEQUENCES_RECOVERED
            } else {
                SEQUENCES_MISSING_EVIDENCE
            };
            ReconcilePass::RecoveryFailed {
                legacy: report.clone(),
                recovery: recovery_report.clone(),
                error: crate::policy_state::RecoveryError::Store(WindowStoreError::Invalid {
                    detail: format!("{prefix}{refused}"),
                }),
            }
        }
        (Err(error), Ok(())) => ReconcilePass::RecoveryFailed {
            legacy: report.clone(),
            error,
            recovery: recovery_report,
        },
        (Ok(_), Ok(())) => ReconcilePass::Recovered {
            legacy: report.clone(),
            recovery: recovery_report,
        },
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static RECOVERY_STAGE_TRACE: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) };
    /// Turns the status lookup's recovery stage off for a control run.
    pub(crate) static STATUS_RECOVERY_DISABLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the status lookup runs its recovery stage; always outside tests.
fn status_recovery_enabled() -> bool {
    #[cfg(test)]
    {
        !STATUS_RECOVERY_DISABLED.get()
    }
    #[cfg(not(test))]
    {
        true
    }
}

/// Applies the operation store's expiry edges at `now_ms` and appends the
/// transitions they commit to `committed`.
///
/// The writer is acquired before the window lock, the order every operation
/// step takes. Every refusal is logged: the records stay as they are, and the
/// next pass or step applies the same edges.
fn expire_due_operations(
    profile: &Profile,
    window: &PersistedWindowStore,
    now_ms: u64,
    writer: impl FnOnce() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
    committed: &mut CommittedBatch,
) -> Result<Arc<Mutex<AuditWriter>>, crate::policy_state::RecoveryError> {
    let writer = match writer() {
        Ok(writer) => writer,
        Err(error) => {
            tracing::debug!(
                code = error.code(),
                "operation expiry: no audit writer; expiry edges wait for the next step"
            );
            return Err(crate::policy_state::RecoveryError::Writer(error));
        }
    };
    let Ok(mut guard) = writer.lock() else {
        tracing::warn!("operation expiry: the audit writer mutex is poisoned; expiry skipped");
        return Err(WindowStoreError::Invalid {
            detail: "audit writer mutex is poisoned".into(),
        }
        .into());
    };
    let request_id = uuid::Uuid::new_v4().to_string();
    let mut recorder = OperationRecorder::new(window, profile, &mut *guard, request_id);
    let expired = recorder.expire_due(now_ms);
    committed.append(recorder.take_committed());
    match &expired {
        Ok(0) => {}
        Ok(ended) => tracing::debug!(ended, "operation expiry: records ended"),
        Err(error) => tracing::warn!(
            code = error.submission_code(),
            "operation expiry: the expiry edges could not be applied; records stand"
        ),
    }
    drop(guard);
    Ok(writer)
}

/// Releases the consent evidence of records a recovery pass ended, after the
/// pass returns and outside the window lock. A failure leaves the evidence
/// for the next admission, recovery or revocation and changes no outcome.
fn release_ended_after_recovery(window: &PersistedWindowStore, profile: &Profile) {
    #[cfg(test)]
    RECOVERY_STAGE_TRACE.with_borrow_mut(|trace| trace.push("release"));
    if let Err(error) =
        crate::policy_state::approvals::consent_evidence_maintenance(window, profile)
    {
        tracing::warn!(
            code = error.code(),
            "consent evidence: release after recovery failed; a later sweep retries it"
        );
    }
}

/// Inputs for reconciling and displaying one transaction.
pub struct StatusRequest<'a> {
    /// The governing profile.
    pub profile: &'a Profile,
    /// The profile's store name.
    pub profile_name: &'a str,
    /// The validated transaction hash.
    pub tx_hash: &'a str,
    /// The authenticated spending-window store.
    pub window: &'a PersistedWindowStore,
    /// The primary endpoint.
    pub client: &'a StellarRpcClient,
    /// The checked recovery oracle, when available under a protected profile.
    pub oracle: Option<&'a StellarRpcClient>,
    /// Starts one fresh bounded evidence run for this hash's stopped attempt,
    /// before its retry time or after its runs are exhausted. The run resets
    /// the attempt's run count to one, signs and sends nothing, and refuses a
    /// live lease, an earlier clock and unusable metadata. Defaults to false.
    pub retry_recovery: bool,
    /// The surface that runs the lookup, which the audit row of a checked
    /// recovery subject names.
    pub surface: RecoverySurface,
}

/// The chain observation and the records after reconciliation and delivery.
#[derive(Debug)]
pub struct StatusOutcome {
    /// Recovery results for authenticated protected classic attempts and
    /// detached subjects, and the cached results of a protected testnet
    /// target.
    pub recovery: crate::policy_state::RecoveryReport,
    /// Authenticated progress after repair, with any current repair failure marked pending.
    pub progress: Option<crate::policy_state::operations::SubmissionProgress>,
    /// Checked recovery status or UNKNOWN for a wallet-owned mainnet subject
    /// and a protected testnet target; otherwise the endpoint's status.
    pub chain_status: String,
    /// The including ledger, when known.
    pub ledger: Option<u32>,
    /// The resulting submission receipt.
    pub record: Option<SubmissionReceipt>,
    /// The resulting open reservation.
    pub reservation: Option<SubmissionHold>,
    /// Whether the reservation belongs to the receipt.
    pub reservation_open: bool,
}

/// A status failure whose wire rendering belongs to the caller.
#[derive(Debug)]
pub enum StatusFailure {
    /// The authenticated window cannot be read.
    WindowUnreadable(WindowStoreError),
    /// Opening the receipt store fails; `detail` is the recording refusal text.
    ReceiptStoreOpen {
        /// The refusal text the caller renders as `submission.record_unavailable`.
        detail: String,
    },
    /// Reading a receipt fails.
    ReceiptStoreRead(ReceiptStoreError),
    /// The system clock cannot be read.
    ClockUnavailable(WalletLifecycleError),
    /// Reconciliation refuses after accounting delivery is attempted.
    ReconcileRefused(WindowStoreError),
    /// Resolving the approval store directory fails.
    ApprovalDirUnavailable(StateDirError),
    /// Repairing approval consumption, or the receipt acknowledgement of that
    /// consumption, refuses. A checked outcome projection refusal is logged
    /// and refuses no status lookup.
    RepairRefused(WalletError),
    /// Querying the chain fails.
    ChainQueryFailed(NetworkError),
    /// The selectors name no retained operation or two different ones.
    SelectorRefused(WalletError),
}

impl StatusFailure {
    /// Maps this failure to its `(code, message)` wire pair, using the caller's
    /// overrides for the two surface-specific variants (`ClockUnavailable` and
    /// `ChainQueryFailed`).
    pub fn to_wire_error(
        self,
        clock_message: impl FnOnce(WalletLifecycleError) -> String,
        chain_error: impl FnOnce(NetworkError) -> (&'static str, String),
    ) -> (&'static str, String) {
        match self {
            Self::WindowUnreadable(e) => (
                e.submission_code(),
                format!("the spending-window file could not be read: {e}"),
            ),
            Self::ReceiptStoreOpen { detail } => ("submission.record_unavailable", detail),
            Self::ApprovalDirUnavailable(e) => ("submission.record_unavailable", e.to_string()),
            Self::ReceiptStoreRead(e) => (
                "submission.record_unavailable",
                format!("the submission receipt store could not be read: {e}"),
            ),
            Self::ClockUnavailable(e) => ("wallet.clock_error", clock_message(e)),
            Self::ReconcileRefused(e) => (e.submission_code(), e.to_string()),
            Self::RepairRefused(e) | Self::SelectorRefused(e) => (e.code(), e.message()),
            Self::ChainQueryFailed(e) => chain_error(e),
        }
    }
}

/// Common derived fields of a [`SubmissionReceipt`] projected for `tx status`
/// and `stellar_transaction_status`.
///
/// Serialization omits absent fields. Callers supply any destination fields.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ReceiptStatusProjection {
    /// The envelope hash the record is stored under.
    pub envelope_hash: String,
    /// The receipt's settled status label.
    pub status: &'static str,
    /// Stable wire code for a failed submission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    /// The ledger the transaction confirmed in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<u32>,
    /// The source account, redacted first-5-last-5.
    pub source_redacted: String,
    /// The sequence number the transaction consumes.
    pub sequence: i64,
    /// Whether the transaction, or other signed material of its operation, may
    /// have left the wallet.
    pub submitted: bool,
    /// Whether a spending-window reservation is still open for it.
    pub reservation_open: bool,
    /// A display observation or accounting disposition code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_code: Option<&'static str>,
    /// Always `"unavailable"`: no receipt field authenticates a settlement.
    pub settlement_evidence: &'static str,
    /// The authenticated accounting decision identifier a projection recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settlement_decision_id: Option<String>,
}

impl ReceiptStatusProjection {
    /// Projects the common display fields from `receipt` and `reservation_open`.
    #[must_use]
    pub fn from_receipt(receipt: &SubmissionReceipt, reservation_open: bool) -> Self {
        Self {
            envelope_hash: receipt.envelope_hash.clone(),
            status: receipt.status.label(),
            failure_code: match &receipt.status {
                ReceiptStatus::Failed { code } => Some(code.clone()),
                _ => None,
            },
            ledger: receipt.ledger,
            source_redacted: stellar_agent_core::observability::redact_strkey_first5_last5(
                &receipt.source,
            ),
            sequence: receipt.sequence,
            submitted: receipt.submitted,
            reservation_open,
            release_code: receipt.release_code.map(ReleaseEvidence::code),
            settlement_evidence: "unavailable",
            settlement_decision_id: receipt.settlement_decision_id.clone(),
        }
    }
}

/// Resolves a status call's selectors from the authenticated window, on
/// either network, before any settlement readiness, client or
/// reconciliation. The read uses window authentication keys only and sends
/// no request.
///
/// # Errors
///
/// [`StatusFailure::SelectorRefused`] with `operation.unknown` or
/// `validation.usage_error`, and [`StatusFailure::WindowUnreadable`].
pub fn select_status(
    profile: &Profile,
    window: &PersistedWindowStore,
    selectors: &crate::policy_state::StatusSelectors,
) -> Result<crate::policy_state::StatusTarget, StatusFailure> {
    crate::policy_state::OperationStatus::new(window, profile)
        .select(selectors)
        .map_err(StatusFailure::WindowUnreadable)?
        .map_err(StatusFailure::SelectorRefused)
}

/// Projects the targeted operation from the window as the status call left it.
///
/// # Errors
///
/// [`StatusFailure::WindowUnreadable`].
pub fn operation_projection(
    profile: &Profile,
    window: &PersistedWindowStore,
    target: &crate::policy_state::StatusTarget,
) -> Result<Option<crate::policy_state::OperationProjection>, StatusFailure> {
    let Some(id) = &target.operation_id else {
        return Ok(None);
    };
    crate::policy_state::OperationStatus::new(window, profile)
        .projection(id)
        .map_err(StatusFailure::WindowUnreadable)
}

/// Logs the refusal without inferring release state from the failed call.
pub(crate) fn warn_status_recovery_refusal(
    profile_name: &str,
    error: &crate::policy_state::RecoveryError,
) {
    tracing::warn!(
        profile = %profile_name,
        code = error.code(),
        error = %error,
        "transaction status: recovery refused; completed work remains committed"
    );
}

/// One audit-writer acquisition shared by the status steps after
/// reconciliation. The first step that needs the writer acquires it, and a
/// refusal is cached too, so no later step acquires again.
struct OnceWriter<F> {
    acquire: F,
    state: WriterState,
}

enum WriterState {
    Unacquired,
    Acquired(Arc<Mutex<AuditWriter>>),
    Refused(Option<WalletError>),
}

impl<F: Fn() -> Result<Arc<Mutex<AuditWriter>>, WalletError>> OnceWriter<F> {
    fn result(&mut self) -> &mut WriterState {
        if matches!(self.state, WriterState::Unacquired) {
            self.state = match (self.acquire)() {
                Ok(writer) => WriterState::Acquired(writer),
                Err(error) => WriterState::Refused(Some(error)),
            };
        }
        &mut self.state
    }

    /// The acquired writer, or `None` after a refusal.
    fn handle(&mut self) -> Option<Arc<Mutex<AuditWriter>>> {
        match self.result() {
            WriterState::Acquired(writer) => Some(Arc::clone(writer)),
            _ => None,
        }
    }

    /// The acquired writer, or the cached refusal for the drain to report.
    #[expect(
        clippy::expect_used,
        reason = "the drain's FnOnce consumes a refusal once"
    )]
    fn for_drain(&mut self) -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
        let result = match self.result() {
            WriterState::Acquired(writer) => Some(Ok(Arc::clone(writer))),
            WriterState::Refused(refusal) => refusal.take().map(Err),
            WriterState::Unacquired => None,
        };
        // result acquires first, and only the drain's FnOnce takes the error.
        result.expect("the status drain consumes its writer result once")
    }
}

/// Reconciles one transaction and reads its resulting receipt and reservation.
///
/// One shared security selection decides the lookup's steps from the
/// authenticated window. Wallet-owned mainnet hashes use checked recovery
/// evidence or UNKNOWN without a primary lookup. Protected or ambiguous
/// Testnet subjects also use cached results, with checked recovery while the profile is protected. An attempt
/// without a checked decision reports `NeedsEvidence` with its stored reason.
/// A selected
/// tombstone without a checked decision reports UNKNOWN with no recovery
/// object. Every other hash, ordinary testnet included, retains the primary
/// lookup, whose answer settles only an ordinary exposure.
///
/// Checked recovery and accounting delivery use the caller's audit writer.
/// After reconciliation, recovery, the drain and receipt repair share one
/// writer acquisition, made by the first of them that needs it.
///
/// For a mainnet hash and a protected testnet target, after accounting
/// delivery, the lookup repairs the checked receipt of the transaction's
/// committed recovery decision. A repair refusal is logged with its code and
/// detail, and the lookup continues. Approval repair then reads the receipt
/// again.
///
/// # Errors
/// Returns the typed failure at the step that refuses the status lookup.
pub async fn transaction_status(
    request: StatusRequest<'_>,
    approval_dir: impl FnOnce() -> Result<PathBuf, StateDirError>,
    writer: impl Fn() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
) -> Result<StatusOutcome, StatusFailure> {
    transaction_status_committed(
        request,
        approval_dir,
        writer,
        &mut CommittedBatch::default(),
    )
    .await
}

/// [`transaction_status`], appending the transitions its recovery driver
/// commits to `committed`, also when a later step refuses the lookup.
///
/// For checked recovery the caller passes clients whose hosts the protected
/// profile's enablement verified in the same process.
///
/// # Errors
/// The errors of [`transaction_status`].
pub(crate) async fn transaction_status_committed(
    request: StatusRequest<'_>,
    approval_dir: impl FnOnce() -> Result<PathBuf, StateDirError>,
    writer: impl Fn() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
    committed: &mut CommittedBatch,
) -> Result<StatusOutcome, StatusFailure> {
    status_lookup(request, approval_dir, writer, committed, true).await
}

/// [`transaction_status`] without its settlement steps, for a target whose
/// protected settlement readiness is not verified: a mainnet profile with no
/// verified enablement, or a protected testnet target whose profile cannot
/// pass the protected enablement check.
///
/// It runs no reconciliation, no recovery stage, and no release, so no
/// reservation, hold, or outcome changes. It reads the cached recovery
/// results, delivers owed accounting obligations, repairs the receipts of
/// committed decisions and approval consumption, reports `UNKNOWN` for every
/// wallet-owned mainnet subject and protected testnet target without a
/// checked decision, and asks the primary endpoint only for any other hash.
/// The delivery and the repairs write the window, the receipts and the audit
/// log, so the call is not read-only.
///
/// # Errors
/// The errors of [`transaction_status`], except a reconciliation refusal.
pub async fn transaction_status_unsettled(
    request: StatusRequest<'_>,
    approval_dir: impl FnOnce() -> Result<PathBuf, StateDirError>,
    writer: impl Fn() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
) -> Result<StatusOutcome, StatusFailure> {
    status_lookup(
        request,
        approval_dir,
        writer,
        &mut CommittedBatch::default(),
        false,
    )
    .await
}

/// The status lookup; `settle` runs reconciliation, the recovery stage and
/// its release.
async fn status_lookup(
    request: StatusRequest<'_>,
    approval_dir: impl FnOnce() -> Result<PathBuf, StateDirError>,
    writer: impl Fn() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
    committed: &mut CommittedBatch,
    settle: bool,
) -> Result<StatusOutcome, StatusFailure> {
    let StatusRequest {
        profile,
        profile_name,
        tx_hash,
        window,
        client,
        oracle,
        retry_recovery,
        surface,
    } = request;
    let held = window
        .pending_reservations(profile)
        .map_err(StatusFailure::WindowUnreadable)?
        .into_iter()
        .find(|r| r.tx_hash == tx_hash);
    let receipts = open_receipt_store(profile_name)
        .map_err(|detail| StatusFailure::ReceiptStoreOpen { detail })?;
    let receipt = receipts
        .find_by_tx_hash(tx_hash)
        .map_err(StatusFailure::ReceiptStoreRead)?;
    let envelope_hash = receipt
        .as_ref()
        .map(|r| r.envelope_hash.as_str())
        .or_else(|| held.as_ref().map(|r| r.id.as_str()));
    let selection = settlement_selection(
        profile,
        window,
        Subject::Transaction {
            tx_hash,
            envelope_hash,
        },
    )
    .map_err(StatusFailure::WindowUnreadable)?;
    let wallet_owned = selection.managed;
    // The caller asked about this transaction by name, so the reservation and
    // the receipt reconcile together with no budget. A submission whose
    // receipt is missing reconciles from its authenticated reservation.
    // On mainnet, and for a testnet exposure the exposure classification
    // keeps, this legacy pass sends no chain request and keeps unexpired
    // reservations pending. While the profile is protected, the recovery stage
    // below checks primary and oracle evidence for retained obligations.
    if settle && let Some(envelope_hash) = envelope_hash {
        let now_ms =
            stellar_agent_core::timefmt::now_unix_ms().map_err(StatusFailure::ClockUnavailable)?;
        match window
            .reconcile_one(profile, client, Some(&receipts), envelope_hash, now_ms)
            .await
        {
            Ok(report) if report.receipt_write_failed > 0 => tracing::warn!(
                receipt_write_failed = report.receipt_write_failed,
                "transaction status: reconciliation could not record the receipt"
            ),
            Ok(_) => {}
            Err(error) => {
                // A refused pass leaves the obligations of earlier calls in
                // place; they are delivered before the refusal returns. The
                // drain logs its own refusal and leaves the obligations owed.
                let _ = drain_accounting_obligations(
                    window,
                    profile,
                    profile_name,
                    Some(&receipts),
                    &writer,
                );
                return Err(StatusFailure::ReconcileRefused(error));
            }
        }
    }
    let mut writer = OnceWriter {
        acquire: writer,
        state: WriterState::Unacquired,
    };
    let mut sequences = "not run";
    let mut recovery_report = crate::policy_state::RecoveryReport::default();
    // Managed subjects retain the checked projection when recovery cannot proceed.
    if selection.cached
        && status_recovery_enabled()
        && let Ok(hash) = stellar_agent_core::hex::decode_hex32(tx_hash)
    {
        let status = crate::policy_state::OperationStatus::new(window, profile);
        recovery_report = crate::policy_state::RecoveryReport::read(
            &status,
            Some(&hash),
            stellar_agent_core::timefmt::now_unix_ms().map_err(StatusFailure::ClockUnavailable)?,
        )
        .map_err(StatusFailure::WindowUnreadable)?;
        if settle
            && selection.recovery
            && let Some(handle) = writer.handle()
        {
            let recovered = crate::policy_state::recovery::recover_outcomes_committed(
                window,
                profile,
                crate::policy_state::EndpointPair::from_clients(client, oracle),
                &handle,
                Some(&hash),
                retry_recovery,
                surface,
                committed,
            )
            .await;
            release_ended_after_recovery(window, profile);
            match recovered {
                Ok(report) => {
                    sequences = if report.missing.is_some() {
                        "evidence missing"
                    } else {
                        "completed"
                    };
                    recovery_report = report;
                }
                Err(error) => {
                    sequences = "refused";
                    recovery_report = error.report().cloned().unwrap_or_else(|| {
                        crate::policy_state::RecoveryReport::refused(
                            &status,
                            Some(&hash),
                            error.code(),
                        )
                    });
                    warn_status_recovery_refusal(profile_name, &error);
                }
            }
        } else if let WriterState::Refused(Some(error)) = &writer.state {
            recovery_report =
                crate::policy_state::RecoveryReport::refused(&status, Some(&hash), error.code());
        }
    }
    // The status answer does not depend on the drain: a refusal is logged by
    // the drain and leaves the obligations owed for a later call.
    let _ = drain_accounting_obligations(window, profile, profile_name, Some(&receipts), || {
        writer.for_drain()
    });
    let repair = if selection.cached
        && let Ok(hash) = stellar_agent_core::hex::decode_hex32(tx_hash)
    {
        writer.handle().map(|writer| {
            recovery::repair_committed_receipts(window, profile, &receipts, &writer, Some(&hash))
        })
    } else {
        Some(Ok(()))
    };
    if let Some(Err(refused)) = &repair {
        recovery_report
            .refusal
            .get_or_insert(crate::policy_state::RecoveryRefusal {
                code: refused.code(),
                state_unavailable: false,
            });
        // The status answer stands; a later call repeats the refused repair.
        tracing::warn!(
            profile = %profile_name,
            code = refused.code(),
            sequence_recovery = sequences,
            detail = %refused,
            "transaction status: checked receipt repair refused; completed work remains committed"
        );
    }
    // Approval repair reads the projected receipt and window on both networks.
    // Durable NotSent evidence excludes consumption without independent exposure.
    let projected = receipts
        .find_by_tx_hash(tx_hash)
        .map_err(StatusFailure::ReceiptStoreRead)?;
    if let Some(record) = &projected
        && record.approval_nonce.is_some()
    {
        let approval_dir = approval_dir().map_err(StatusFailure::ApprovalDirUnavailable)?;
        repair_approval_consumption(
            &receipts,
            &record.envelope_hash,
            &approval_dir,
            profile_name,
            Some((window, profile)),
        )
        .map_err(StatusFailure::RepairRefused)?;
    }
    if selection.cached
        && let Ok(hash) = stellar_agent_core::hex::decode_hex32(tx_hash)
    {
        recovery_report.refresh_settlements(
            &crate::policy_state::OperationStatus::new(window, profile),
            Some(&hash),
        );
    }
    let mut progress = if selection.cached
        && let Ok(hash) = stellar_agent_core::hex::decode_hex32(tx_hash)
    {
        crate::policy_state::OperationStatus::new(window, profile)
            .submission_progress(&hash)
            .map_err(StatusFailure::WindowUnreadable)?
    } else {
        None
    };
    if let Some(progress) = &mut progress
        && progress.decision.is_some_and(|decision| {
            repair.as_ref().is_none_or(|result| {
                result
                    .as_ref()
                    .is_err_and(|refused| refused.includes(decision))
            })
        })
    {
        progress.projection_pending = true;
    }
    let (chain_status, ledger) = if let Some(attempt) = recovery_report
        .attempts
        .iter()
        .min_by_key(|attempt| attempt.settlement.is_none())
    {
        let (status, ledger) = attempt.chain_status();
        (status.to_owned(), ledger)
    } else if recovery_report
        .refusal
        .as_ref()
        .is_some_and(|r| r.state_unavailable)
    {
        ("UNKNOWN".to_owned(), None)
    } else if wallet_owned {
        if let Some(subject) = &recovery_report.subject {
            let (status, ledger) = subject.chain_status();
            (status.to_owned(), ledger)
        } else {
            let hash = stellar_agent_core::hex::decode_hex32(tx_hash).ok();
            let checked = crate::policy_state::OperationStatus::new(window, profile)
                .detached_projections(hash.as_ref())
                .map_err(StatusFailure::WindowUnreadable)?;
            match checked.first() {
                Some(decision) => (
                    if decision.state == crate::policy_state::OperationState::Succeeded {
                        "SUCCESS"
                    } else {
                        "FAILED"
                    }
                    .to_owned(),
                    Some(decision.ledger),
                ),
                // A compacted tombstone keeps no attempt to recover: its
                // stored projection is the answer, with no recovery object.
                None if selection.tombstone => ("UNKNOWN".to_owned(), None),
                None => {
                    let reason = if settle {
                        crate::policy_state::recovery::RecoveryReason::MissingProvenance
                    } else {
                        crate::policy_state::recovery::RecoveryReason::ConfigurationRequired
                    };
                    recovery_report.subject = Some(
                        crate::policy_state::RecoverySubjectResult::missing_evidence(
                            tx_hash, reason,
                        ),
                    );
                    ("UNKNOWN".to_owned(), None)
                }
            }
        }
    } else {
        let chain = client
            .get_transaction_status(tx_hash)
            .await
            .map_err(StatusFailure::ChainQueryFailed)?;
        (chain.status, chain.ledger)
    };
    // Both reads reflect reconciliation and the projection of owed accounting decisions.
    let reservation = window
        .pending_reservations(profile)
        .map_err(StatusFailure::WindowUnreadable)?
        .into_iter()
        .find(|r| r.tx_hash == tx_hash);
    let record = receipts
        .find_by_tx_hash(tx_hash)
        .map_err(StatusFailure::ReceiptStoreRead)?;
    let reservation_open = record.as_ref().is_some_and(|record| {
        reservation
            .as_ref()
            .is_some_and(|r| r.id == record.envelope_hash)
    });
    Ok(StatusOutcome {
        recovery: recovery_report,
        progress,
        chain_status,
        ledger,
        record,
        reservation,
        reservation_open,
    })
}

/// Returns true when `value` is 64 lowercase hex characters.
pub fn is_tx_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]

    use super::*;

    include!("submission_flow_selection_tests.rs");

    /// A reconciliation pass on a mainnet profile applies the operation store's
    /// expiry edges before its other work. A `Sending` attempt whose
    /// authorization expired unused, never claimed and never exposed, ends as
    /// `NotSent`.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn reconcile_pass_runs_expire_due() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::checked::fixtures::{self, LedgerFixture, TTL_MS};
        const NOW: u64 = 1_800_000_000_000;
        let fx = LedgerFixture::new("reconcile-expire", NOW);
        let unsigned = fixtures::unsigned_envelope();
        let binding = fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex());
        let (attempt, authorization) = fx.linked_attempt(binding, &[], "order-1");
        assert_eq!(fx.operation_record(attempt)["state"], "sending");
        let later = NOW + TTL_MS + 1;
        fx.clock.set(later);
        let client = StellarRpcClient::new("http://127.0.0.1:1").unwrap();

        let pass = reconcile_pass(&fx.profile, &fx.window, &client, None, None, later, || {
            Ok(Arc::clone(&fx.writer))
        })
        .await;

        assert!(matches!(pass, ReconcilePass::Recovered { .. }), "{pass:?}");
        let record = fx.operation_record(attempt);
        assert_eq!(record["state"], "not_sent", "{record}");
        assert_eq!(
            fx.authorization_record(authorization.id())["state"],
            "expired"
        );
    }

    /// Full and legacy passes retain Mainnet and disabled protected Testnet
    /// expiry edges in both feature builds.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn flow_batches_keep_retained_expiry_edges() {
        use crate::operation_entry::tests::{StoreLinked, batch_edges};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (testnet, legacy) in [(false, false), (false, true), (true, false), (true, true)] {
            let (fx, handle, audit) = if testnet {
                let mut fx = testnet_fx("retained-expiry", true);
                let handle =
                    crate::policy_state::operations::tests::invalidated_sending(&mut fx, 1);
                switch(&mut fx, "retained-expiry", false);
                let audit = Arc::new(Mutex::new(
                    AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
                ));
                (fx, handle, audit)
            } else {
                let linked = StoreLinked::new();
                linked.begin(&mut CommittedBatch::default()).unwrap();
                (linked.fx, linked.handle, linked.writer)
            };
            let later = crate::clock::now_ms().unwrap() + 120_001;
            fx.clock.set(later);
            let client = StellarRpcClient::new("http://127.0.0.1:1").unwrap();
            let writer = || Ok(Arc::clone(&audit));
            let mut committed = CommittedBatch::default();
            let pass = if legacy {
                reconcile_legacy_pass_committed(
                    &fx.profile,
                    &fx.store,
                    &client,
                    None,
                    None,
                    later,
                    writer,
                    &mut committed,
                )
                .await
            } else {
                reconcile_pass_committed(
                    &fx.profile,
                    &fx.store,
                    &client,
                    None,
                    None,
                    later,
                    writer,
                    &mut committed,
                )
                .await
            };
            assert!(
                if legacy || testnet {
                    matches!(pass, ReconcilePass::Completed(_))
                } else {
                    matches!(pass, ReconcilePass::Recovered { .. })
                },
                "{pass:?}"
            );
            assert_eq!(
                batch_edges(&committed),
                vec![(
                    handle.id(),
                    crate::policy_state::OperationState::NotSent,
                    Some(1)
                )],
                "testnet: {testnet}, legacy: {legacy}"
            );
        }
    }

    /// The full and the legacy dispatch pass both hand their expiry edge to
    /// the caller's batch.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn flow_batches_keep_expiry_edges() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::checked::fixtures::{self, LedgerFixture, TTL_MS};
        const NOW: u64 = 1_800_000_000_000;
        for legacy in [false, true] {
            let fx = LedgerFixture::new("reconcile-expire-committed", NOW);
            let unsigned = fixtures::unsigned_envelope();
            let binding = fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex());
            let (attempt, _) = fx.linked_attempt(binding, &[], "order-1");
            let later = NOW + TTL_MS + 1;
            fx.clock.set(later);
            let client = StellarRpcClient::new("http://127.0.0.1:1").unwrap();
            let writer = || Ok(Arc::clone(&fx.writer));
            let mut committed = CommittedBatch::default();
            let pass = if legacy {
                reconcile_legacy_pass_committed(
                    &fx.profile,
                    &fx.window,
                    &client,
                    None,
                    None,
                    later,
                    writer,
                    &mut committed,
                )
                .await
            } else {
                reconcile_pass_committed(
                    &fx.profile,
                    &fx.window,
                    &client,
                    None,
                    None,
                    later,
                    writer,
                    &mut committed,
                )
                .await
            };
            assert!(
                if legacy {
                    matches!(pass, ReconcilePass::Completed(_))
                } else {
                    matches!(pass, ReconcilePass::Recovered { .. })
                },
                "{pass:?}"
            );
            let edges: Vec<_> = committed
                .into_iter()
                .map(|edge| (edge.operation_id(), edge.state(), edge.attempt_index()))
                .collect();
            assert_eq!(
                edges,
                vec![(
                    attempt.operation_id,
                    crate::policy_state::OperationState::NotSent,
                    Some(attempt.attempt_index)
                )],
                "legacy: {legacy}"
            );
        }
    }

    #[test]
    fn checked_sizing_maps_refused_to_policy_denied() {
        let error = checked_sizing(
            SizingOutcome::Refused(stellar_agent_core::policy::DenyReason::EvaluationError {
                detail: "sizing refusal".to_owned(),
            }),
            || unreachable!(),
        )
        .unwrap_err();
        let WalletError::PolicyDenied { reason } = error else {
            panic!("expected policy denial");
        };
        assert!(
            matches!(*reason, stellar_agent_core::policy::DenyReason::EvaluationError { detail } if detail == "sizing refusal")
        );
    }

    #[test]
    fn submission_details_recovery_required() {
        use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
        let edge = u64::MAX / 1000 - 6;
        for bound in [0, 1, edge, edge + 1, u64::MAX - 1, u64::MAX] {
            let signed = SignedTestEnvelope::builder([1; 32])
                .time_bounds(0, bound)
                .build();
            let matching_errors = [
                (
                    SubmissionError::TxTimeout {
                        tx_hash: "ab".repeat(32),
                        seconds: 30,
                    },
                    "ab".repeat(32),
                ),
                (
                    SubmissionError::TxAlreadySubmitted {
                        hash: signed.tx_hash_hex().to_owned(),
                    },
                    signed.tx_hash_hex().to_owned(),
                ),
                (
                    SubmissionError::HashMismatch {
                        local: "ab".repeat(32),
                        server: "cd".repeat(32),
                    },
                    "ab".repeat(32),
                ),
            ];
            for (error, expected_tx_hash) in matching_errors {
                let error = WalletError::Submission(error);
                let details = submission_details(&error, signed.envelope_xdr(), "status").unwrap();
                let recovery = &details["recovery"];
                assert_eq!(details["tx_hash"], expected_tx_hash);
                assert_eq!(
                    details["envelope_hash"],
                    envelope_hash_hex(signed.envelope_xdr())
                );
                assert_eq!(recovery["result"], "NeedsEvidence");
                assert_eq!(recovery["reason"], "RecoveryRequired");
                assert_eq!(recovery["next_action"], "TargetedStatus");
                if bound == 1 || bound == edge {
                    assert_eq!(recovery["earliest_retry_ms"], (bound + 6) * 1000);
                    assert!(recovery.get("retry_time_unavailable").is_none());
                } else {
                    assert!(recovery.get("earliest_retry_ms").is_none());
                    assert_eq!(
                        recovery["retry_time_unavailable"],
                        if bound == 0 || bound == u64::MAX {
                            "MissingBound"
                        } else {
                            "Overflow"
                        }
                    );
                }
                assert!(recovery.get("attempt_index").is_none());
            }

            // A sequence conflict names another transaction hash than the supplied
            // signed envelope, so losing envelope_hash and retry bounds are omitted.
            let conflict = WalletError::Submission(SubmissionError::TxAlreadySubmitted {
                hash: "ab".repeat(32),
            });
            let conflict_details =
                submission_details(&conflict, signed.envelope_xdr(), "status").unwrap();
            assert_eq!(conflict_details["tx_hash"], "ab".repeat(32));
            assert!(conflict_details.get("envelope_hash").is_none());
            assert_eq!(
                conflict_details["recovery"]["retry_time_unavailable"],
                "MissingBound"
            );
            assert!(
                conflict_details["recovery"]
                    .get("earliest_retry_ms")
                    .is_none()
            );

            // An unsigned envelope omits envelope_hash and retry bounds even when
            // its transaction hash matches the blocking hash.
            let mut env =
                <stellar_xdr::TransactionEnvelope as stellar_xdr::ReadXdr>::from_xdr_base64(
                    signed.envelope_xdr(),
                    stellar_xdr::Limits::none(),
                )
                .unwrap();
            if let stellar_xdr::TransactionEnvelope::Tx(inner) = &mut env {
                inner.signatures = Default::default();
            }
            let unsigned_xdr =
                stellar_xdr::WriteXdr::to_xdr_base64(&env, stellar_xdr::Limits::none()).unwrap();
            let unsigned_conflict = WalletError::Submission(SubmissionError::TxAlreadySubmitted {
                hash: signed.tx_hash_hex().to_owned(),
            });
            let unsigned_details =
                submission_details(&unsigned_conflict, &unsigned_xdr, "status").unwrap();
            assert_eq!(unsigned_details["tx_hash"], signed.tx_hash_hex());
            assert!(unsigned_details.get("envelope_hash").is_none());
            assert_eq!(
                unsigned_details["recovery"]["retry_time_unavailable"],
                "MissingBound"
            );
            assert!(
                unsigned_details["recovery"]
                    .get("earliest_retry_ms")
                    .is_none()
            );
        }

        let empty_cases = [
            SubmissionError::TxTimeout {
                tx_hash: "ab".repeat(32),
                seconds: 30,
            },
            SubmissionError::TxAlreadySubmitted {
                hash: "ab".repeat(32),
            },
            SubmissionError::HashMismatch {
                local: "ab".repeat(32),
                server: "cd".repeat(32),
            },
        ];
        for error in empty_cases {
            let error = WalletError::Submission(error);
            for text in ["", "malformed"] {
                let details = submission_details(&error, text, "status").unwrap();
                assert_eq!(
                    details["recovery"]["retry_time_unavailable"],
                    "MissingBound"
                );
                assert!(details["recovery"].get("earliest_retry_ms").is_none());
            }
        }
    }

    #[test]
    fn submission_details_names_the_reconcile_verb() {
        let error = WalletError::Submission(SubmissionError::TxTimeout {
            tx_hash: "ab".repeat(32),
            seconds: 30,
        });
        for verb in ["stellar_transaction_status", "stellar-agent tx status"] {
            let details = submission_details(&error, "", verb).unwrap();
            assert_eq!(details["reconcile_with"], verb);
            assert_eq!(details["outcome"], "unknown");
        }
    }

    #[test]
    #[serial_test::serial]
    fn settlement_oracle_preserves_the_configured_mainnet_client() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::{PrimaryProviderRecord, ProviderRecord};
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let window = PersistedWindowStore::at_path(dir.path().join("oracle.window"));
        let mut profile = Profile::builder_mainnet_named(
            "flow-oracle",
            "https://primary.example",
            "signer",
            "account",
            "nonce",
            "account",
        )
        .primary_provider(PrimaryProviderRecord::new("Primary", "primary.example"))
        .oracle_provider_url(url::Url::parse("https://oracle.example").unwrap())
        .oracle_provider(ProviderRecord::new("Oracle", "oracle.example", true))
        .build();
        let context = NetworkContext::from_profile(&profile);
        assert!(settlement_oracle(&window, &profile, &context).is_some());
        profile.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;
        let context = NetworkContext::from_profile(&profile);
        assert!(settlement_oracle(&window, &profile, &context).is_none());
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn stage_marked_recorder_marks_only_the_authorized_pre_send() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::checked::fixtures::{self, LedgerFixture};
        let fx = LedgerFixture::new("stage-mark", 1000);
        let unsigned = fixtures::unsigned_envelope();
        let signed = fixtures::signed_envelope();
        let intent = fixtures::intent(&signed);
        let authorization = fx.mint(
            fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex()),
            &[],
            None,
            "stage-approval",
        );
        let recorder = StageMarkedRecorder::new(fx.recorder(vec![], Some(Arc::clone(&fx.writer))));
        assert!(!recorder.pre_send_entered());
        let _ = recorder.pre_send(&intent).await;
        assert!(!recorder.pre_send_entered());
        recorder
            .outcome(
                &intent,
                &SubmissionOutcome::Success {
                    ledger: 1500,
                    created_at: None,
                },
            )
            .await;
        assert!(!recorder.pre_send_entered());
        let _ = recorder
            .pre_send_authorized(&intent, crate::MainnetSubmitGrant::Tx(authorization).into())
            .await;
        assert!(recorder.pre_send_entered());
        assert!(format!("{recorder:?}").contains("pre_send_entered: true"));
    }

    #[test]
    fn accepts_a_lowercase_64_hex_hash() {
        assert!(is_tx_hash(&"ab".repeat(32)));
    }

    #[test]
    fn refuses_uppercase_wrong_length_and_non_hex() {
        assert!(!is_tx_hash(&"AB".repeat(32)));
        assert!(!is_tx_hash(&"ab".repeat(31)));
        assert!(!is_tx_hash(&"zz".repeat(32)));
    }

    struct TestnetStatusFixture {
        client: StellarRpcClient,
        _server: wiremock::MockServer,
        profile: Profile,
        profile_name: String,
        audit: Arc<Mutex<AuditWriter>>,
        now: u64,
        receipts: stellar_agent_core::profile::receipt::ReceiptStore,
        window: PersistedWindowStore,
        approvals_dir: PathBuf,
        approval_path: PathBuf,
        approval_nonce: String,
        _storage_home: stellar_agent_test_support::StellarAgentHomeGuard,
        _storage_sandbox: stellar_agent_test_support::sandbox::StateSandbox,
    }

    impl TestnetStatusFixture {
        async fn start(
            profile_name: &str,
            build_profile: impl FnOnce() -> Profile,
            source: String,
            envelope_bytes: &[u8],
        ) -> Self {
            use serde_json::json;
            use stellar_agent_core::approval::{PendingApproval, PendingApprovalStore};
            use stellar_agent_test_support::EchoIdResponder;
            use wiremock::matchers::{body_partial_json, method};
            use wiremock::{Mock, MockServer};

            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getTransaction"})))
                .respond_with(EchoIdResponder::new(json!({
                    "status": "NOT_FOUND",
                    "latestLedger": 200,
                    "oldestLedger": 1,
                    "latestLedgerCloseTime": "1800000000",
                    "oldestLedgerCloseTime": "1",
                })))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getHealth"})))
                .respond_with(EchoIdResponder::new(json!({
                    "status": "healthy",
                    "latestLedger": 200,
                    "oldestLedger": 1,
                    "ledgerRetentionWindow": 200,
                })))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLedgerEntries"})))
                .respond_with(EchoIdResponder::new(json!({
                    "entries": [],
                    "latestLedger": 200,
                })))
                .mount(&server)
                .await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();

            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let mut profile = build_profile();
            profile.audit_log_path = storage_sandbox.path().join("audit.jsonl");
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(profile.audit_log_path.clone(), None).unwrap(),
            ));
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let receipts = open_receipts(profile_name).unwrap();
            let window = PersistedWindowStore::for_profile(profile_name);
            let approvals_dir = storage_sandbox.path().join("approvals");
            let approval_path = approvals_dir.join(format!("{profile_name}.toml"));
            let approval_entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                envelope_bytes,
                source,
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                "1000".to_owned(),
                600_000,
            )
            .unwrap();
            let approval_nonce = approval_entry.approval_nonce.clone();
            {
                let mut inbox = PendingApprovalStore::open(approval_path.clone()).unwrap();
                let created = approval_entry.created_at_unix_ms;
                inbox.insert(approval_entry, created).unwrap();
            }

            Self {
                client,
                _server: server,
                profile,
                profile_name: profile_name.to_owned(),
                audit,
                now,
                receipts,
                window,
                approvals_dir,
                approval_path,
                approval_nonce,
                _storage_home: storage_home,
                _storage_sandbox: storage_sandbox,
            }
        }

        async fn transaction_status(&self, tx_hash: &str) -> StatusOutcome {
            transaction_status(
                StatusRequest {
                    profile: &self.profile,
                    profile_name: &self.profile_name,
                    tx_hash,
                    window: &self.window,
                    client: &self.client,
                    oracle: None,
                    retry_recovery: false,
                    surface: RecoverySurface::CliStatus,
                },
                || Ok(self.approvals_dir.clone()),
                || Ok(Arc::clone(&self.audit)),
            )
            .await
            .unwrap()
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn testnet_transaction_status_repairs_approval_of_exposed_receipt() {
        use stellar_agent_core::approval::{ApprovalKind, ConsumedOutcome, PendingApprovalStore};
        use stellar_agent_core::policy::v1::{CheckedSizing, SizingBasis};
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_core::profile::receipt::PaymentDestinations;

        struct ResetMark;
        impl Drop for ResetMark {
            fn drop(&mut self) {
                crate::submission_record::TEST_FAIL_MARK_SUBMITTED.set(false);
            }
        }

        for approval_already_consumed in [true, false] {
            let fx = TestnetStatusFixture::start(
                "intent",
                || {
                    Profile::builder_testnet_named(
                        "intent", "si-owner", "account", "si-nonce", "account",
                    )
                    .build()
                },
                format!("{}", stellar_strkey::ed25519::PublicKey([0x2f; 32])),
                b"testnet-status-repair-envelope",
            )
            .await;
            let (plan, envelope) = crate::signed_intent::test_helpers::intent_fixture_plan(1, 60);
            let entries = plan.legs().to_vec();
            let sizing =
                CheckedSizing::for_test(SizingBasis::MeasuredValue, entries.clone()).unwrap();
            let facts =
                crate::BindFacts::from_envelope(&envelope, Caip2::Testnet.network_passphrase())
                    .unwrap();
            let (source, sequence) = crate::submit::replay_identity(&envelope).unwrap();
            let intent = SubmissionIntent {
                chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
                envelope_hash: facts.envelope_hash,
                tx_hash: facts.tx_hash,
                source,
                sequence,
                max_time: 0,
                submission_ledger: 123,
                submission_anchor: None,
                send_by_ms: None,
                destinations: PaymentDestinations::None,
            };
            {
                let recorder = WalletSubmissionRecorder::new(
                    &fx.profile,
                    "intent",
                    "stellar_pay_commit",
                    Some("stellar:testnet".to_owned()),
                    PolicyDecision::RequireApproval,
                    vec![],
                    entries,
                    fx.receipts.clone(),
                    fx.window.clone(),
                    Some(Arc::clone(&fx.audit)),
                    None,
                    "request",
                    fx.now,
                )
                .with_signing_sizing(sizing)
                .with_approval(Some(crate::ApprovalTombstone {
                    store_dir: fx.approvals_dir.clone(),
                    profile_name: "intent".to_owned(),
                    approval_nonce: fx.approval_nonce.clone(),
                }))
                .with_deferred_approval(!approval_already_consumed);
                let exposure = recorder.admit_signed_intent(&plan).await.unwrap().expose();
                let _reset = ResetMark;
                crate::submission_record::TEST_FAIL_MARK_SUBMITTED.set(true);
                let err = recorder
                    .pre_send_bound(&intent, &IntentBinding::new(&exposure, &envelope))
                    .await
                    .unwrap_err();
                assert_eq!(err.code(), "submission.record_unavailable");
            }

            let before = fx.receipts.get(&intent.envelope_hash).unwrap().unwrap();
            assert!(
                before.submitted,
                "already_consumed={approval_already_consumed}"
            );
            assert_eq!(
                before.approval_consumed, approval_already_consumed,
                "already_consumed={approval_already_consumed}"
            );

            let outcome = fx.transaction_status(&intent.tx_hash).await;

            let reported = outcome.record.unwrap();
            assert!(
                reported.submitted,
                "already_consumed={approval_already_consumed}"
            );
            assert!(
                reported.approval_consumed,
                "already_consumed={approval_already_consumed}"
            );
            let stored = fx.receipts.get(&intent.envelope_hash).unwrap().unwrap();
            assert!(
                stored.submitted,
                "already_consumed={approval_already_consumed}"
            );
            assert!(
                stored.approval_consumed,
                "already_consumed={approval_already_consumed}"
            );
            let inbox = PendingApprovalStore::open(fx.approval_path.clone()).unwrap();
            assert!(
                matches!(
                    &inbox.get(&fx.approval_nonce).unwrap().kind,
                    ApprovalKind::Consumed {
                        tx_hash,
                        outcome: ConsumedOutcome::Unknown,
                        ..
                    } if tx_hash == &intent.tx_hash
                ),
                "already_consumed={approval_already_consumed}"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn testnet_transaction_status_leaves_unexposed_pending_reservation_abandonable() {
        use stellar_agent_core::approval::{ApprovalKind, PendingApprovalStore};
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_core::profile::receipt::PaymentDestinations;

        let profile_name = "unexposed-status";
        let source = format!("{}", stellar_strkey::ed25519::PublicKey([0x30; 32]));
        let fx = TestnetStatusFixture::start(
            profile_name,
            || Profile::builder_testnet(profile_name, "s", "n", "a").build(),
            source.clone(),
            b"testnet-status-unexposed-envelope",
        )
        .await;
        let envelope_hash = "c".repeat(64);
        let tx_hash = "d".repeat(64);
        fx.receipts
            .begin_submission_with_approval(
                stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                &envelope_hash,
                &tx_hash,
                &source,
                1,
                0,
                123,
                Some(&fx.approval_nonce),
            )
            .unwrap();
        let entries = vec![WindowEntry::new(
            StateKey::new(profile_name, 1, "native", 86_400),
            fx.now,
            10,
            WindowLimit::Amount {
                asset: "native".to_owned(),
                window: "1d".to_owned(),
                max_stroops: 1_000,
            },
        )];
        let hold = crate::policy_state::SubmissionHold {
            chain_scope: crate::policy_state::ChainScope::for_chain(Caip2::Testnet),
            destinations: PaymentDestinations::None,
            id: envelope_hash.clone(),
            tx_hash: tx_hash.clone(),
            source,
            sequence: 1,
            max_time: 0,
            pending_since_ms: fx.now,
            submission_ledger: 123,
            submission_anchor: None,
            operator_required: false,
        };
        let _unsent = fx
            .window
            .record_pending_unsent(&fx.profile, &entries, &hold)
            .unwrap();
        assert!(
            fx.window
                .holds_reservation(&fx.profile, &envelope_hash)
                .unwrap()
        );

        let outcome = fx.transaction_status(&tx_hash).await;

        let reported = outcome.record.unwrap();
        assert!(!reported.submitted);
        assert!(!reported.approval_consumed);
        let stored = fx.receipts.get(&envelope_hash).unwrap().unwrap();
        assert!(!stored.submitted);
        assert!(!stored.approval_consumed);
        let inbox = PendingApprovalStore::open(fx.approval_path.clone()).unwrap();
        assert!(matches!(
            inbox.get(&fx.approval_nonce).unwrap().kind,
            ApprovalKind::PaymentSimulated { .. }
        ));

        fx.receipts.abandon_pre_submit(&envelope_hash).unwrap();
        assert!(fx.receipts.get(&envelope_hash).unwrap().is_none());
    }
}
