//! The submission steps after the policy gate that the command line and the MCP
//! server share.
//!
//! They cover building the recorder, signing and sending under an
//! authorization, settling earlier submissions, and answering a status lookup.

pub(crate) mod recovery;
mod selection;

#[cfg(any(test, feature = "test-hooks"))]
pub use selection::settlement_selections_for_test;
pub use selection::{ClearSelection, clear_requirements, status_requirements};
use selection::{Subject, settlement_selection};

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use stellar_agent_core::audit_log::schema::ValueLegRecord;
use stellar_agent_core::audit_log::{AuditWriter, PolicyDecision};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{SubmissionError, WalletError};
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

/// Observes the chain for retained signed intents before the caller builds its
/// policy engine.
///
/// The observation is optional and reports no failure. A window that cannot be
/// verified is refused by the policy gate's own state read. An endpoint that does
/// not answer is not reported, and the intents then stay charged.
pub async fn observe_intents(profile: &Profile, profile_name: &str) {
    PersistedWindowStore::for_profile(profile_name)
        .observe_before_policy(profile)
        .await;
}

/// Observes retained signed intents, then reloads the window state of an
/// existing policy engine.
///
/// # Errors
///
/// The refusal of the state clear or of the verified reload. The engine's state
/// is then incomplete, so the caller must not gate on it.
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

/// What a value verb knows about the submission it is about to make.
pub struct SubmitRecord<'a> {
    /// The profile the submission is made under.
    pub profile: &'a Profile,
    /// The profile's resolved name, which selects its stores.
    pub profile_name: String,
    /// The verb as it appears in `policy.toml` diagnostics.
    pub verb: &'static str,
    /// The registered tool name, as it appears in the audit log.
    pub tool: &'static str,
    /// The policy decision that admitted this submission.
    pub policy_decision: stellar_agent_core::audit_log::PolicyDecision,
    /// The CAIP-2 chain identifier.
    pub chain_id: &'a str,
    /// The value effects that the policy gate sizes.
    pub effects: Option<&'a ValueEffects>,
    /// Why the call or envelope has no measurable effects. Read only without
    /// `effects`; it then sizes the call by count.
    pub unvalued: Option<stellar_agent_core::policy::v1::OpaqueReason>,
    /// The audit writer the caller acquired, or `None` for a synthesized
    /// profile whose key or writer is unavailable.
    pub audit: Option<Arc<Mutex<AuditWriter>>>,
    /// The request ID that joins the recorder's audit rows with the caller's
    /// other rows.
    pub request_id: String,
    /// The caller's clock in Unix milliseconds.
    pub now_ms: u64,
    /// The contract payment of the envelope being sent, when it is one.
    pub sac_payment: Option<VerifiedSacPayment>,
}

/// Converts `effects` into audit legs for a submission of `tool`.
///
/// The destination legs of `stellar_pay` and `stellar_pay_commit` also record
/// the SHA-256 of the complete destination, because the redacted form does not
/// identify an address.
///
/// # Errors
///
/// `validation.address_invalid` when such a destination is not a canonical G, M
/// or C address.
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

/// Opens the receipt store and sizes the effects under a fresh engine, then
/// builds the recorder.
///
/// The store opens first, so an unavailable store refuses before policy
/// accounting.
///
/// # Errors
///
/// A refusal of the receipt store, of an audit leg or of policy accounting.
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

/// Builds the oracle client for checked recovery from the profile's own name.
///
/// `None` also when the profile yields no name. See [`settlement_oracle`].
pub fn settlement_oracle_in(
    profile: &Profile,
    context: &NetworkContext,
) -> Option<StellarRpcClient> {
    let name = stellar_agent_core::profile::name::derive_profile_name_from_owner_key(profile)?;
    settlement_oracle(&PersistedWindowStore::for_profile(name), profile, context)
}

/// Settles the oldest due reservations before the policy gate counts them.
///
/// An open reservation counts against the operator's caps, so a verb asks the
/// chain about the oldest ones first. This is not a gate. When the endpoint is
/// unreachable, the reservations stand and the verb continues, because counting
/// a payment that may still apply is the safe direction. A reservation past its
/// accounting horizon expires without a chain answer.
///
/// `business_id` is the id the invocation names. [`reconcile_dispatch`] selects
/// the stages from it.
///
/// Owed accounting obligations are delivered after every pass, also after a
/// refused one. The writer follows the audit binding check of `origin`, so a
/// synthesized profile records no binding.
///
/// The caller must verify the enablement of a protected profile first and pass
/// clients of its verified hosts.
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

/// Acquires the audit writer that accounting delivery appends through.
///
/// # Errors
///
/// The refusal of [`crate::audit_acquisition::for_origin`], and
/// `submission.record_unavailable` when a synthesized profile gets no writer.
/// The obligations then stay owed.
pub fn accounting_audit_writer(
    profile: &Profile,
    profile_name: &str,
    origin: ProfileOrigin,
) -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
    crate::audit_acquisition::for_origin(profile, profile_name, origin)?
        .ok_or_else(|| record_unavailable("no audit writer is available for accounting delivery"))
}

/// Opens the submission receipt store of a profile.
///
/// # Errors
///
/// `submission.record_unavailable` when the store cannot be opened.
pub fn open_receipts(profile_name: &str) -> Result<ReceiptStore, WalletError> {
    open_receipt_store(profile_name)
        .map_err(|detail| WalletError::Submission(SubmissionError::RecordUnavailable { detail }))
}

fn open_receipt_store(profile_name: &str) -> Result<ReceiptStore, String> {
    ReceiptStore::open(profile_name)
        .map_err(|e| format!("the submission receipt store could not be opened: {e}"))
}

/// Extracts the certified sizing from a policy outcome.
///
/// # Errors
///
/// The policy denial, or `unsupported()` for an outcome this version does not
/// know.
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

/// What [`assemble_recorder`] needs besides the receipt store and the sizing.
pub struct RecorderInputs<'a> {
    /// The governing profile.
    pub profile: &'a Profile,
    /// The profile's store name.
    pub profile_name: String,
    /// The registered tool name in audit rows.
    pub tool: &'static str,
    /// The CAIP-2 chain identifier.
    pub chain_id: String,
    /// The policy decision that admitted the submission.
    pub policy_decision: PolicyDecision,
    /// The sized value legs in audit form.
    pub legs: Vec<ValueLegRecord>,
    /// The audit writer the caller acquired.
    pub audit: Option<Arc<Mutex<AuditWriter>>>,
    /// The commit nonce prefix for audit rows.
    pub nonce_id: Option<String>,
    /// The request ID of the recorder's audit rows.
    pub request_id: String,
    /// The caller's clock in Unix milliseconds.
    pub now_ms: u64,
    /// The provenance of the protected policy decision, which the pending audit
    /// row records.
    pub provenance: Option<ProtectedProvenance>,
    /// A lower bound on the ledger that can include the transaction, observed
    /// before its signatures are exposed.
    pub pre_exposure_ledger: Option<u32>,
    /// The ledger observation that the recorder stores with the submission.
    pub observation: Option<crate::policy_state::WindowObservation>,
    /// The contract payment of the envelope being sent, when it is one.
    pub sac_payment: Option<VerifiedSacPayment>,
}

/// Builds a recorder for a submission without a checked authorization.
///
/// Without `sizing` the recorder reserves no window entries.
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

/// The recorder inputs of a checked submission, collected before its
/// authorization is minted.
///
/// Every step that can fail happens before this value exists, so no failure can
/// follow the mint while binding the recorder.
pub struct PreparedRecorder<'a> {
    /// The profile that the authorization is minted under.
    pub profile: &'a Profile,
    /// The profile's store name.
    pub profile_name: String,
    /// The registered tool name in audit rows.
    pub tool: &'static str,
    /// The CAIP-2 chain identifier.
    pub chain_id: String,
    /// The policy decision that admitted the submission.
    pub policy_decision: PolicyDecision,
    /// The sized value legs in audit form.
    pub legs: Vec<ValueLegRecord>,
    /// The provenance of the policy decision, which the pending audit row
    /// records.
    pub provenance: Option<ProtectedProvenance>,
    /// The commit nonce prefix for audit rows.
    pub nonce_id: Option<String>,
    /// The caller's clock in Unix milliseconds.
    pub now_ms: u64,
    /// The profile's open receipt store.
    pub receipts: ReceiptStore,
    /// The profile's spending-window store.
    pub window: PersistedWindowStore,
    /// The writer of the recorder's rows and of the operation attempt's rows.
    pub audit: AuditWriterHandle,
    /// The request ID of those rows.
    pub request_id: String,
    /// The completed oracle comparison.
    pub witness: Option<&'a CrossCheckWitness>,
    /// The approval entry that the submission spends.
    pub tombstone: Option<ApprovalTombstone>,
    /// The process-local sequence floor to advance.
    pub sequence_floor: Option<&'a dyn SequenceFloorHook>,
    /// Whether the approval is consumed only after a toolset lease on the grant
    /// drops. The caller must then call
    /// [`StageMarkedRecorder::complete_owed_approval`].
    pub deferred_approval: bool,
    /// The contract payment of the final envelope, when it is one.
    pub sac_payment: Option<VerifiedSacPayment>,
}

impl<'a> PreparedRecorder<'a> {
    /// Binds the prepared inputs to the minted `authorization`.
    ///
    /// The recorder takes its window entries and operation attempt from the
    /// authorization. `observation` exists only after the mint. The profile
    /// must be the one the authorization was minted under;
    /// [`sign_and_submit_authorized`] and the authorized pre-send hook refuse
    /// another one.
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

/// A recorder that marks when a submission enters its authorized pre-send hook.
///
/// A refusal before the hook and one inside it can share a wire code. The mark
/// tells them apart, so the operation attempt is ended exactly once.
pub struct StageMarkedRecorder<'a> {
    pub(crate) inner: WalletSubmissionRecorder<'a>,
    pre_send_entered: AtomicBool,
}

impl<'a> StageMarkedRecorder<'a> {
    pub(crate) fn new(inner: WalletSubmissionRecorder<'a>) -> Self {
        Self {
            inner,
            pre_send_entered: AtomicBool::new(false),
        }
    }

    /// Whether the submission entered
    /// [`SubmissionRecorder::pre_send_authorized`].
    #[must_use]
    pub fn pre_send_entered(&self) -> bool {
        self.pre_send_entered.load(Ordering::SeqCst)
    }

    /// Ends the operation attempt as not sent after a refusal before the
    /// authorized pre-send hook, with the refusal's wire `code`.
    ///
    /// Does nothing once the hook was entered, because the recorder then ends
    /// the attempt itself. The store rejects this end when another recorder
    /// already committed an exposure.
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

/// The inputs of [`sign_and_submit_authorized`].
pub struct AuthorizedSubmissionRequest<'a, 'r, C: CheckedChain = Mainnet> {
    /// The checked write context of the authorization's chain.
    pub context: &'a CheckedWriteContext<C>,
    /// The primary RPC client bound to the authorization.
    pub client: &'a StellarRpcClient,
    /// The bound oracle client that confirms a failure reported by the primary.
    pub oracle: Option<&'a StellarRpcClient>,
    /// The verb that spends the authorization.
    pub consumer: CheckedConsumer,
    /// Bounds the sends, their retries and the confirmation wait together.
    pub timeout: Duration,
    /// The unsigned transaction envelope as base64 XDR.
    pub unsigned_xdr: &'a str,
    /// The signer of the transaction.
    pub signer: &'a dyn Signer,
    /// The signer kind that the submission result reports.
    pub signer_kind: SubmissionSignerKind,
    /// The recorder bound to the authorization.
    pub recorder: &'a StageMarkedRecorder<'r>,
    /// The verb or tool that resolves an unknown outcome, named in the error
    /// details.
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

/// A refusal or failure of [`sign_and_submit_authorized`].
#[derive(Debug)]
pub struct AuthorizedSubmissionError {
    /// The original error.
    pub error: WalletError,
    /// The wire envelope of the error, with recovery details when they exist.
    pub envelope: Envelope<()>,
    /// Whether the failure came after the envelope was signed. With `false`, no
    /// signed envelope exists.
    pub signed: bool,
}

/// Signs `request.unsigned_xdr` under `authorization` and submits it through
/// `request.recorder`.
///
/// 1. The recorder and the context must belong to `authorization`. Otherwise
///    the call refuses, signs nothing and changes no record.
/// 2. After a later refusal before the authorized pre-send hook, the call tries
///    to invalidate the open authorization and then to end the operation attempt
///    as not sent. A failed invalidation does not skip the second step.
/// 3. After the hook is entered, the recorder tries to end the attempt.
///    Invalidation is still tried, and the store refuses it once the authorization
///    is spent.
///
/// `sign_stage` names the invalidation stage of a signing refusal. The caller
/// observes the ledger before this call and completes an owed approval after
/// it. Without the `mainnet-write` feature no mainnet authorization can exist,
/// so only protected testnet reaches this function.
///
/// # Errors
///
/// [`AuthorizedSubmissionError`]. It never carries the signed envelope: the
/// spend of a failed call can be released, and those bytes could still pay.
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

/// Builds the recovery details of a submission whose outcome is unknown.
///
/// `None` for any other error. A timeout, an already submitted transaction and
/// a hash mismatch carry the transaction hash and recovery advice. A recording
/// refusal carries only the envelope hash, because it does not say that the
/// outcome is unknown. `reconcile_with` names the tool or verb that resolves
/// the outcome.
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
    // The operator verbs address a record by its envelope hash. The blocking
    // transaction can be another one, so its hash is reported alone unless
    // these signed bytes match it.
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

/// When a status check can first find that a transaction expired, in Unix
/// milliseconds. It comes from the time limit of the envelope.
fn retry_time_ms(envelope_xdr: &str) -> Result<u64, RetryTimeUnavailable> {
    let bound = crate::operation_entry::envelope_max_time(envelope_xdr)
        .ok()
        .filter(|m| *m > 0 && *m != u64::MAX)
        .ok_or(RetryTimeUnavailable::MissingBound)?;
    crate::policy_state::recovery_expiry(bound).ok_or(RetryTimeUnavailable::Overflow)
}

fn initial_recovery(signed_xdr: &str) -> serde_json::Value {
    let mut result = serde_json::json!({
        "result": "NeedsEvidence",
        "reason": "RecoveryRequired",
        "next_action": "TargetedStatus",
    });
    match retry_time_ms(signed_xdr) {
        Ok(retry) => result["earliest_retry_ms"] = retry.into(),
        Err(unavailable) => {
            result["retry_time_unavailable"] = serde_json::json!(unavailable);
        }
    }
    result
}

/// Tells the caller of a fresh protected submission what to do after the first
/// provider reported success for `tx_hash`.
///
/// `envelope_xdr` is the envelope that was submitted, signed or not. Its time
/// limit gives the wait. `check_with` names the command or tool that shows the
/// status.
///
/// The transaction is sent, so nothing here fails: without a usable time limit
/// or clock the text says `later` instead of the seconds. Once the status check
/// can find an expired transaction, it says `now`.
#[must_use]
pub fn sent_transaction_guidance(tx_hash: &str, envelope_xdr: &str, check_with: &str) -> String {
    let when = match (retry_time_ms(envelope_xdr), crate::clock::now_ms()) {
        (Ok(retry_ms), Ok(now_ms)) if now_ms >= retry_ms => "now".to_owned(),
        (Ok(retry_ms), Ok(now_ms)) => {
            format!("in about {} seconds", (retry_ms - now_ms).div_ceil(1_000))
        }
        _ => "later".to_owned(),
    };
    format!(
        "The first provider reports success for transaction {tx_hash}. Do not send it again. The \
         second provider has not confirmed it yet, so its status can be UNKNOWN. Check it {when} \
         with {check_with}."
    )
}

/// Renders a wallet error with its [`submission_details`], when it has any.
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

const RECORD_UNAVAILABLE_CODE: &str = "submission.record_unavailable";

/// An unresolved submission that reaches the surface as a typed DeFi or
/// smart-account error instead of a [`WalletError`].
///
/// A generic failure would give the caller a redacted message and no hash to
/// reconcile.
pub struct UnresolvedSubmission<'a> {
    /// The stable `submission.*` code.
    pub wire_code: &'static str,
    /// The evidence of an earlier signed request, which the envelope reports
    /// too.
    pub request: Option<&'a stellar_agent_core::error::SignedRequest>,
    /// The redacted message for the operator.
    pub message: &'a dyn std::fmt::Display,
    /// The complete hash of the transaction to reconcile.
    pub tx_hash: Option<&'a str>,
    /// The envelope hash of the submission record, when the surface has it.
    pub envelope_hash: Option<&'a str>,
    /// The submission timeout in seconds, for a timeout.
    pub timeout_seconds: Option<u64>,
}

impl<'a> UnresolvedSubmission<'a> {
    /// Reads an unresolved submission from a DeFi adapter error. `None` for any
    /// other error.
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
    /// A recording refusal reports only the envelope hash, because it does not
    /// say that the outcome is unknown.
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

    /// Renders the error envelope. `reconcile_with` names the tool or verb that
    /// resolves the outcome.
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

/// Builds the oracle client that checked recovery compares the primary with.
///
/// `None` when the profile is not protected, no obligation needs recovery, the
/// window cannot be verified, no oracle is configured, or the client cannot be
/// built. The last case is logged. Without the oracle, checked recovery decides
/// nothing and the reservations stand.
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

/// The outcome of a reconciliation pass.
#[derive(Debug)]
pub enum ReconcilePass {
    /// The legacy stage completed and no recovery stage ran.
    Completed(ReconcileReport),
    /// The legacy stage and the recovery stage completed.
    Recovered {
        /// The counts of the legacy stage.
        legacy: ReconcileReport,
        /// The results of the recovery stage.
        recovery: crate::policy_state::RecoveryReport,
    },
    /// The system clock is unavailable, so no pass ran.
    ClockUnavailable,
    /// The primary client is unavailable, so no pass ran.
    ClientUnavailable,
    /// The legacy stage refused.
    Failed(WindowStoreError),
    /// The legacy stage completed and the recovery stage did not.
    ///
    /// Decisions and receipts committed before the refusal stand. A refusal of
    /// the recovery driver takes precedence over a repair refusal, and a repair
    /// refusal over missing evidence.
    RecoveryFailed {
        /// The counts of the legacy stage.
        legacy: ReconcileReport,
        /// The refusal, or the evidence that is missing. For a repair refusal
        /// the detail starts with the result of the driver.
        error: crate::policy_state::RecoveryError,
        /// The results that were readable despite the refusal.
        recovery: crate::policy_state::RecoveryReport,
    },
}

/// Logs the outcome of a reconciliation pass, then delivers every owed
/// accounting obligation.
///
/// Delivery runs for a skipped or refused pass too, because earlier passes can
/// have left obligations. `writer` is called only when an audit event is owed.
///
/// # Errors
///
/// A refusal of the delivery or of `writer`. The obligations then stay owed.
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

/// Starts the detail of a repair refusal after a completed recovery driver.
const SEQUENCES_RECOVERED: &str = "sequence recovery completed; ";

/// Starts the detail of a repair refusal after a driver that lacks evidence.
const SEQUENCES_MISSING_EVIDENCE: &str = "sequence recovery evidence missing; ";

/// Settles due reservations and recovers retained protected obligations.
///
/// The stages run in this order:
///
/// 1. When obligations need recovery, the operation store's expiry edges are
///    applied, so a record past its window ends before any later stage reads
///    it. A failure is logged and the pass continues.
/// 2. The legacy stage settles ordinary testnet reservations on the primary's
///    answer and expires accounting past its horizon. It keeps every other
///    reservation pending.
/// 3. For a protected profile the recovery driver runs once, on matching
///    evidence of the primary and the oracle.
/// 4. The receipts of all retained committed decisions are repaired, when
///    `receipts` is given. A driver refusal does not prevent this.
///
/// The driver and the repair need a completed legacy stage and the writer from
/// `operations_writer`. Owed accounting is left to [`finish_reconciliation`].
///
/// The pass verifies no host. For a protected profile the caller must pass
/// clients whose hosts the enablement verified in this process.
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

/// Runs [`reconcile_pass`] and appends the operation transitions it commits to
/// `committed`, also when a later stage refuses.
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

/// Runs [`reconcile_pass`] without its recovery driver and receipt repair.
///
/// An invocation whose business id is already stored builds nothing, so it
/// needs no recovery first.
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

/// Runs [`reconcile_legacy_pass`] and appends the operation transitions it
/// commits to `committed`.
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

/// Runs [`reconcile_pass`] for an invocation that names `business_id`.
///
/// An id that is already stored replays or conflicts before anything is built.
/// Its pass skips the recovery driver and the receipt repair, as
/// [`reconcile_legacy_pass`] does. The same holds when the stored-id read
/// fails, which is logged and does not fail the dispatch. An absent or
/// unparsable id runs the full pass.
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

/// `requested` permits the recovery stage; the security selection for
/// `business_id` can still withhold it.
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
                None,
            );
            return ReconcilePass::RecoveryFailed {
                legacy: report.clone(),
                error,
                recovery,
            };
        }
    };
    // The driver runs before the receipt repair, so a repair refusal never
    // delays recovery.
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
                None,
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
            message: None,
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
                message: None,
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

/// Applies the operation store's expiry edges at `now_ms` and returns the
/// writer for the later stages.
///
/// The writer is acquired before the window lock, the order every operation
/// step takes. A refused expiry is logged only, and a later pass applies the
/// same edges.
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

/// Releases the consent evidence of records that recovery ended.
///
/// It runs outside the window lock. A failure changes no outcome and leaves the
/// evidence for a later sweep.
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

/// The inputs of one status lookup.
pub struct StatusRequest<'a> {
    /// The governing profile.
    pub profile: &'a Profile,
    /// The profile's store name.
    pub profile_name: &'a str,
    /// The transaction hash in lowercase hexadecimal.
    pub tx_hash: &'a str,
    /// The profile's spending-window store.
    pub window: &'a PersistedWindowStore,
    /// The primary endpoint.
    pub client: &'a StellarRpcClient,
    /// The oracle for checked recovery, when one is available.
    pub oracle: Option<&'a StellarRpcClient>,
    /// Starts one new bounded evidence run for a stopped attempt of this hash,
    /// before its retry time or after its runs are used up. The run count
    /// starts again at one.
    ///
    /// The run signs and sends nothing. It is refused while another run holds
    /// the lease, when the clock went back, and when the metadata is unusable.
    pub retry_recovery: bool,
    /// The surface that runs the lookup, which the audit row of a checked
    /// recovery subject names.
    pub surface: RecoverySurface,
}

/// What a status lookup reports after its settlement and repair steps.
#[derive(Debug)]
pub struct StatusOutcome {
    /// The recovery results of the transaction. Empty for a hash that the
    /// primary endpoint answers for.
    pub recovery: crate::policy_state::RecoveryReport,
    /// The authenticated progress of the submission. A receipt that could not
    /// be repaired is marked as pending.
    pub progress: Option<crate::policy_state::operations::SubmissionProgress>,
    /// The status from checked recovery, or `UNKNOWN` when the wallet manages
    /// the transaction and holds no decision. For any other hash, the primary
    /// endpoint's status.
    pub chain_status: String,
    /// The ledger that includes the transaction, when known.
    pub ledger: Option<u32>,
    /// The receipt after the lookup's steps.
    pub record: Option<SubmissionReceipt>,
    /// The reservation still open after the lookup's steps.
    pub reservation: Option<SubmissionHold>,
    /// Whether the open reservation belongs to `record`. `false` without a
    /// receipt.
    pub reservation_open: bool,
}

/// Why a status lookup failed. The caller renders the wire form.
#[derive(Debug)]
pub enum StatusFailure {
    /// The window could not be read or verified.
    WindowUnreadable(WindowStoreError),
    /// The receipt store could not be opened.
    ReceiptStoreOpen {
        /// The refusal text.
        detail: String,
    },
    /// A receipt could not be read.
    ReceiptStoreRead(ReceiptStoreError),
    /// The system clock could not be read.
    ClockUnavailable(WalletLifecycleError),
    /// Reconciliation refused. Owed accounting was offered for delivery first.
    ReconcileRefused(WindowStoreError),
    /// The approval store directory could not be resolved.
    ApprovalDirUnavailable(StateDirError),
    /// The approval of the transaction could not be marked as consumed. A
    /// refused receipt repair is logged instead and fails no lookup.
    RepairRefused(WalletError),
    /// The status query of the primary endpoint failed.
    ChainQueryFailed(WalletError),
    /// The selectors name no retained operation, or two different ones.
    SelectorRefused(WalletError),
}

impl StatusFailure {
    /// Maps the failure to its wire code and message.
    ///
    /// The caller supplies the message of a clock failure and the whole pair of
    /// a chain query failure, because the surfaces differ there.
    pub fn to_wire_error(
        self,
        clock_message: impl FnOnce(WalletLifecycleError) -> String,
        chain_error: impl FnOnce(WalletError) -> (&'static str, String),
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

/// The receipt fields that `tx status` and `stellar_transaction_status` both
/// display.
///
/// The caller adds any destination field.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ReceiptStatusProjection {
    /// The envelope hash the record is stored under.
    pub envelope_hash: String,
    /// The label of the receipt's status.
    pub status: &'static str,
    /// The wire code of a failed submission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    /// The ledger the receipt records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<u32>,
    /// The source account, reduced to its first five and last five characters.
    pub source_redacted: String,
    /// The sequence number the transaction uses.
    pub sequence: i64,
    /// Whether the transaction, or other signed material of its operation, may
    /// have left the wallet.
    pub submitted: bool,
    /// Whether its spending-window reservation is still open.
    pub reservation_open: bool,
    /// The code of the release or accounting expiry that the receipt records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_code: Option<&'static str>,
    /// The fixed text `"unavailable"`, because no receipt field proves a
    /// settlement.
    pub settlement_evidence: &'static str,
    /// The identifier of the accounting decision that the receipt was written
    /// from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settlement_decision_id: Option<String>,
}

impl ReceiptStatusProjection {
    /// Projects the display fields of `receipt`.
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

/// Resolves the selectors of a status call from the verified window.
///
/// It sends no request and needs no settlement readiness, so the caller can
/// learn from the target which readiness to verify.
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

/// Projects the target's operation from the current window. `None` when the
/// target names no operation or the window no longer holds it. A readable
/// `inbox` supplies live rejections for requests still waiting for consent.
///
/// # Errors
///
/// [`StatusFailure::WindowUnreadable`].
pub fn operation_projection(
    profile: &Profile,
    window: &PersistedWindowStore,
    target: &crate::policy_state::StatusTarget,
    inbox: Option<&Path>,
) -> Result<Option<crate::policy_state::OperationProjection>, StatusFailure> {
    let Some(id) = &target.operation_id else {
        return Ok(None);
    };
    crate::policy_state::OperationStatus::new(window, profile)
        .with_inbox(inbox)
        .projection(id)
        .map_err(StatusFailure::WindowUnreadable)
}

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

/// Acquires the audit writer at most once for the steps of one status lookup.
///
/// A refusal is kept too, so no later step tries again.
struct OnceWriter<F> {
    acquire: F,
    state: WriterState,
    writer_locked: bool,
}

enum WriterState {
    Unacquired,
    Acquired(Arc<Mutex<AuditWriter>>),
    Refused {
        error: Option<WalletError>,
        // The drain takes the error before the receipt repair reports it.
        refusal: crate::policy_state::RecoveryRefusal,
    },
}

impl<F: Fn() -> Result<Arc<Mutex<AuditWriter>>, WalletError>> OnceWriter<F> {
    fn result(&mut self) -> &mut WriterState {
        if matches!(self.state, WriterState::Unacquired) {
            self.state = match (self.acquire)() {
                Ok(writer) => WriterState::Acquired(writer),
                Err(error) => {
                    self.writer_locked = matches!(
                        error,
                        WalletError::Validation(
                            stellar_agent_core::ValidationError::AuditWriterLocked { .. }
                        )
                    );
                    WriterState::Refused {
                        refusal: crate::policy_state::RecoveryRefusal {
                            code: error.code(),
                            state_unavailable: false,
                            message: Some(error.message()),
                        },
                        error: Some(error),
                    }
                }
            };
        }
        &mut self.state
    }

    fn handle(&mut self) -> Option<Arc<Mutex<AuditWriter>>> {
        match self.result() {
            WriterState::Acquired(writer) => Some(Arc::clone(writer)),
            _ => None,
        }
    }

    /// The writer or the kept refusal. A refusal can be taken only once.
    #[expect(
        clippy::expect_used,
        reason = "the drain's FnOnce consumes a refusal once"
    )]
    fn for_drain(&mut self) -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
        let result = match self.result() {
            WriterState::Acquired(writer) => Some(Ok(Arc::clone(writer))),
            WriterState::Refused { error, .. } => error.take().map(Err),
            WriterState::Unacquired => None,
        };
        // The drain takes its writer at most once, so the refusal is still
        // here.
        result.expect("the status drain consumes its writer result once")
    }
}

/// Settles and reads one transaction by its hash.
///
/// The security selection of the verified window decides who answers:
///
/// - For a transaction that the wallet manages under protection, only a checked
///   decision counts. Without one the status is `UNKNOWN`. Checked recovery
///   can read both endpoints, but the primary's own status never replaces it.
/// - Every other hash gets the primary endpoint's status. That answer settles
///   only an ordinary testnet exposure.
///
/// Checked recovery runs only while the profile is protected. After it, owed
/// accounting is delivered, and the receipts of committed decisions and the
/// approval's consumption are repaired. A refusal of recovery, of the delivery
/// or of a receipt repair is logged and fails no lookup.
///
/// For a protected profile the caller must pass clients whose hosts the
/// enablement verified in this process. Without that, it calls
/// [`transaction_status_unsettled`].
///
/// # Errors
///
/// The [`StatusFailure`] of the first step that refuses the lookup.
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

/// Runs [`transaction_status`] and appends the transitions its recovery driver
/// commits to `committed`, also when a later step refuses.
pub(crate) async fn transaction_status_committed(
    request: StatusRequest<'_>,
    approval_dir: impl FnOnce() -> Result<PathBuf, StateDirError>,
    writer: impl Fn() -> Result<Arc<Mutex<AuditWriter>>, WalletError>,
    committed: &mut CommittedBatch,
) -> Result<StatusOutcome, StatusFailure> {
    status_lookup(request, approval_dir, writer, committed, true).await
}

/// Reads one transaction without settling anything, for a target whose
/// protected settlement readiness is not verified.
///
/// It runs no reconciliation and no recovery, so an unverified host decides no
/// outcome and releases no reservation. A managed transaction without a checked
/// decision reports `UNKNOWN`.
///
/// The call still writes. It delivers owed accounting and repairs the receipts
/// of committed decisions and the approval's consumption. Without the audit
/// writer it reports the refusal in recovery. A held lock needs no action
/// when the checked decision already has its receipt projection.
///
/// # Errors
///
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
    // The caller names this transaction, so the minimum age of a dispatch pass
    // does not apply. The authenticated reservation supplies the envelope when
    // the receipt is missing.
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
                // Earlier calls can have left obligations, so they are offered
                // before the refusal returns. The drain logs its own refusal.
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
        writer_locked: false,
    };
    let mut sequences = "not run";
    let mut recovery_report = crate::policy_state::RecoveryReport::default();
    let hash = stellar_agent_core::hex::decode_hex32(tx_hash).ok();
    let cached_hash = hash.filter(|_| selection.cached);
    if status_recovery_enabled()
        && let Some(hash) = cached_hash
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
                            None,
                        )
                    });
                    warn_status_recovery_refusal(profile_name, &error);
                }
            }
        } else if let WriterState::Refused { refusal, .. } = &mut writer.state {
            recovery_report = crate::policy_state::RecoveryReport::refused(
                &status,
                Some(&hash),
                refusal.code,
                refusal.message.take(),
            );
        }
    }
    // The answer does not depend on the drain, which logs its own refusal.
    let _ = drain_accounting_obligations(window, profile, profile_name, Some(&receipts), || {
        writer.for_drain()
    });
    let repair = if let Some(hash) = cached_hash {
        writer.handle().map(|writer| {
            recovery::repair_committed_receipts(window, profile, &receipts, &writer, Some(&hash))
        })
    } else {
        Some(Ok(()))
    };
    if repair.is_none()
        && let WriterState::Refused { refusal, .. } = writer.state
    {
        recovery_report.refusal.get_or_insert(refusal);
    }
    if let Some(Err(refused)) = &repair {
        recovery_report
            .refusal
            .get_or_insert(crate::policy_state::RecoveryRefusal {
                code: refused.code(),
                state_unavailable: false,
                message: None,
            });
        tracing::warn!(
            profile = %profile_name,
            code = refused.code(),
            sequence_recovery = sequences,
            detail = %refused,
            "transaction status: checked receipt repair refused; completed work remains committed"
        );
    }
    // Read again: the repair above can have changed the receipt whose approval
    // is repaired next.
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
    let (mut progress, complete) = if let Some(hash) = cached_hash {
        let status = crate::policy_state::OperationStatus::new(window, profile);
        recovery_report.refresh_settlements(&status, Some(&hash));
        let progress = status
            .submission_progress(&hash)
            .map_err(StatusFailure::WindowUnreadable)?;
        // A failed state read takes precedence over the writer refusal.
        let complete = writer.writer_locked
            && !recovery_report
                .refusal
                .as_ref()
                .is_some_and(|r| r.state_unavailable)
            && match &progress {
                Some(p) => p.decision.is_some() && !p.projection_pending,
                None => status
                    .detached_receipts_projected(&hash)
                    .map_err(StatusFailure::WindowUnreadable)?,
            };
        (progress, complete)
    } else {
        (None, false)
    };
    if complete {
        recovery_report.refusal = None;
    } else if let Some(progress) = &mut progress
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
                // A compacted record keeps no attempt to recover.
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
    // Read again, because the steps above can have settled both.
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

/// Whether `value` is 64 lowercase hexadecimal characters.
pub fn is_tx_hash(value: &str) -> bool {
    use stellar_agent_core::hex::{SHA256_HEX_LEN, is_lower_hex};
    is_lower_hex(value, SHA256_HEX_LEN)
}

#[cfg(test)]
pub(crate) mod tests {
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

    /// The wait comes from the time limit of the envelope and is rounded up. It
    /// ends at the retry time, which is later than that limit. A limit without a
    /// retry time and a failed clock give no number.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn sent_transaction_guidance_names_the_wait() {
        use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
        const LIMIT_SECS: u64 = 1_000;
        // The retry time is 1,006 seconds: the limit and the recovery margin.
        let guidance = |limit| {
            let signed = SignedTestEnvelope::builder([1; 32])
                .time_bounds(0, limit)
                .build();
            sent_transaction_guidance("ab", signed.envelope_xdr(), "the check")
        };
        let expected = |when: &str| {
            format!(
                "The first provider reports success for transaction ab. Do not send it again. The \
                 second provider has not confirmed it yet, so its status can be UNKNOWN. Check it \
                 {when} with the check."
            )
        };
        let clock = crate::clock::set_now_ms_for_test(880_000);
        for (now_ms, limit, when) in [
            (880_000, LIMIT_SECS, "in about 126 seconds"),
            (879_999, LIMIT_SECS, "in about 127 seconds"),
            (880_001, LIMIT_SECS, "in about 126 seconds"),
            (1_003_000, LIMIT_SECS, "in about 3 seconds"),
            (1_006_000, LIMIT_SECS, "now"),
            (2_000_000, LIMIT_SECS, "now"),
            (880_000, 0, "later"),
            (880_000, u64::MAX, "later"),
            (880_000, u64::MAX - 1, "later"),
        ] {
            clock.set(now_ms);
            assert_eq!(guidance(limit), expected(when), "{now_ms} {limit}");
        }
        drop(clock);
        let _failed = crate::clock::set_clock_error_for_test();
        assert_eq!(guidance(LIMIT_SECS), expected("later"));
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
                    ledger: Some(1500),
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
