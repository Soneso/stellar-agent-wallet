//! Building the durable-submission recorder, and reporting what it refused.
//!
//! Every value-moving tool in this server records its submission before the
//! transaction is sent. The construction is identical across them (the same
//! stores, the same audit writer, the same policy-sized window entries), so it
//! lives here once, and so does the mapping that turns the three submission
//! refusals into a response an agent can act on.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rmcp::model::CallToolResult;
use stellar_agent_core::audit_log::schema::ValueLegRecord;
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::error::{SubmissionError, WalletError};
use stellar_agent_core::policy::v1::{ValueClass, ValueEffects};
use stellar_agent_core::policy::{PolicyEngine, ToolDescriptor};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_defi::adapter::{DefiAdapter, DefiAdapterCtx};
use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};
use stellar_agent_network::checked::restriction::ToolsetRestriction;
use stellar_agent_network::submission_flow::{
    self, PreparedRecorder, RecorderInputs, UnresolvedSubmission, assemble_recorder,
    checked_sizing, open_receipts,
};
use stellar_agent_network::{
    ApprovalTombstone, CheckedChain, CheckedWriteContext, RecorderSubmitGrant, SequenceFloorHook,
    StellarRpcClient, SubmitGrant, WalletSubmissionRecorder, enrolled_keyring_signer,
};

use super::common::{
    DispatchOutcome, ToolError, business_error_result, policy_clock_result,
    profile_bound_descriptor,
};
use crate::server::WalletServer;

/// Builds the primary RPC client and, when the call names one, the secondary.
pub(super) fn defi_rpcs(
    prefix: &str,
    rpc_url: &str,
    secondary_rpc_url: Option<&str>,
) -> Result<(StellarRpcClient, Option<StellarRpcClient>), rmcp::ErrorData> {
    let primary_rpc = StellarRpcClient::new(rpc_url).map_err(|e| {
        rmcp::ErrorData::internal_error(format!("{prefix}.rpc_init_failed: {e}"), None)
    })?;
    let secondary_rpc = secondary_rpc_url
        .map(|url| {
            StellarRpcClient::new(url).map_err(|e| {
                rmcp::ErrorData::internal_error(
                    format!("{prefix}.secondary_rpc_init_failed: {e}"),
                    None,
                )
            })
        })
        .transpose()?;
    Ok((primary_rpc, secondary_rpc))
}

impl WalletServer {
    /// Contract wallets have no classic reserve or counterparty identity view.
    /// Both single-shot tools refuse an approval request.
    pub(super) async fn defi_policy_gate(
        &self,
        tool: &'static str,
        args_value: &serde_json::Value,
        chain_id: &str,
        effects: ValueEffects,
    ) -> Result<(DispatchOutcome, ValueEffects), ToolError> {
        let dispatch_outcome = self
            .dispatch_gate_with_value(
                tool,
                args_value,
                chain_id,
                ValueClass::Value(effects.clone()),
                None,
                None,
            )
            .await?;
        if matches!(dispatch_outcome, DispatchOutcome::RequireApproval(_)) {
            return Err(ToolError::Business(
                crate::tools::common::single_shot_require_approval_error(),
            ));
        }
        Ok((dispatch_outcome, effects))
    }

    pub(super) async fn submit_defi(
        &self,
        tool: &'static str,
        adapter: &dyn DefiAdapter,
        args: &(dyn std::any::Any + Send + Sync),
        ctx: DefiAdapterCtx<'_>,
        (dispatch_outcome, effects): (DispatchOutcome, ValueEffects),
        log: impl Fn(&str),
    ) -> Result<(), ToolError> {
        let mut ctx: DefiAdapterCtx<'_> = ctx;
        let verb = adapter.verb();
        let prefix = if verb == "trade" { "dex" } else { verb };
        let audit_profile_name = self.profile_name_for_approval();
        let audit_writer = match crate::tools::value_audit::require_value_audit_writer(
            &self.profile,
            &audit_profile_name,
            self.audit_binding,
        ) {
            Ok(w) => w,
            Err(err) => {
                return Err(ToolError::Business(business_error_result(
                    err.code(),
                    err.to_string(),
                )));
            }
        };

        // The adapter's failure row and the recorder's rows carry the same ID.
        let request_id = uuid::Uuid::new_v4().to_string();
        let Ok(GateOutcome::Allow(witness)) = dispatch_gate(verb, request_id.as_str()) else {
            return Err(ToolError::Protocol(rmcp::ErrorData::internal_error(
                format!("{prefix}.gate_error"),
                None,
            )));
        };

        let signer_handle = match enrolled_keyring_signer(
            &audit_profile_name,
            &self.profile,
            &self.profile.mcp_signer_default.account,
            self.established_owner().as_ref(),
        )
        .await
        {
            Ok(h) => h,
            Err(err) => {
                if matches!(&err, stellar_agent_core::error::WalletError::Auth(_)) {
                    return Err(ToolError::Business(business_error_result(
                        err.code(),
                        err.to_string(),
                    )));
                }
                return Err(ToolError::Business(business_error_result(
                    format!("{prefix}.signer_load_failed"),
                    "could not load signer from keyring",
                )));
            }
        };

        ctx.signer = Some(&signer_handle);
        let sequence_floor_hook = crate::sequence_floor::hook(&self.sequence_floor);
        ctx.sequence_floor = Some(&sequence_floor_hook);
        ctx.audit_writer = Some(std::sync::Arc::clone(&audit_writer));

        let now_ms = stellar_agent_core::timefmt::now_unix_ms()
            .map_err(|error| ToolError::Business(policy_clock_result(&error)))?;
        let recorder = build_recorder(
            CommitRecord {
                policy_decision: dispatch_outcome.audit_decision(),
                profile: &self.profile,
                profile_name: audit_profile_name,
                tool,
                chain_id: ctx.pin.network.clone(),
                legs: effects.legs().iter().map(Into::into).collect(),
                engine: self.policy_engine.as_ref(),
                registry: &self.tool_registry,
                value_class: ValueClass::Value(effects),
                audit: audit_writer,
                nonce_id: None,
                approval_nonce: None,
                approval_dir: None,
                request_id,
                now_ms,
                provenance: None,
                sac_payment: None,
            },
            Some(&sequence_floor_hook),
        )
        .map_err(|err| ToolError::Business(submission_error_result(&err, "")))?;
        ctx.submission_recorder = Some(&recorder);

        log(witness.request_id());
        adapter.submit(args, &ctx, witness).await.map_err(|e| {
            ToolError::Business(defi_submit_error_result(
                &e,
                &format!("{prefix}.submit_failed"),
            ))
        })
    }
}

/// The tool this server names as the way to reconcile a submission whose
/// outcome is not known.
const RECONCILE_TOOL: &str = "stellar_transaction_status";

/// Everything a commit path knows about the submission it is about to make.
///
/// Built at the call site and turned into a recorder by
/// [`build_recorder`]; the split keeps the argument list at the call site
/// readable and names every value the recorder carries.
pub(super) struct CommitRecord<'a> {
    /// The profile the submission is made under.
    pub(super) profile: &'a Profile,
    /// The profile name, which names the receipt, window and approval files.
    pub(super) profile_name: String,
    /// The registered tool name, as it appears in the audit log.
    pub(super) tool: &'static str,
    /// The policy decision that admitted this submission.
    pub(super) policy_decision: stellar_agent_core::audit_log::PolicyDecision,
    /// CAIP-2 chain identifier for the audit rows.
    pub(super) chain_id: String,
    /// The value legs the policy gate sized, in their audit-row form.
    pub(super) legs: Vec<ValueLegRecord>,
    /// The policy engine that sized the action.
    pub(super) engine: &'a dyn PolicyEngine,
    /// The tool registry used to bind the accounting descriptor to the profile.
    /// A missing entry refuses with `submission.record_unavailable`.
    pub(super) registry: &'a HashMap<&'static str, ToolDescriptor>,
    /// The SAME value class the gate evaluated.
    pub(super) value_class: ValueClass,
    /// The audit writer acquired by the value-audit pre-flight.
    pub(super) audit: Arc<Mutex<AuditWriter>>,
    /// The commit nonce prefix recorded on the audit rows.
    pub(super) nonce_id: Option<String>,
    /// The approval nonce this commit spends, when it presented one.
    pub(super) approval_nonce: Option<String>,
    /// The directory holding the profile's pending-approval store, as this
    /// server resolves it.
    pub(super) approval_dir: Option<std::path::PathBuf>,
    /// The request ID of the recorder's audit rows, the same as in every other row
    /// the caller writes for this call.
    pub(super) request_id: String,
    /// The caller's clock in unix milliseconds.
    pub(super) now_ms: u64,
    /// The provenance of the governing protected decision, which the pending
    /// audit row records; `None` on standard testnet.
    pub(super) provenance: Option<stellar_agent_core::protected::decision::ProtectedProvenance>,
    /// The contract payment of the envelope being sent, when it is one.
    pub(super) sac_payment: Option<stellar_agent_core::sac_payment::VerifiedSacPayment>,
}

/// Builds the recorder for one submission.
///
/// The window entries come from the policy engine's own accounting for this
/// action: the SAME derivation the gate evaluated and the audit rows carry.
/// They are taken here, before the send, because the reservation they become
/// has to be in place by the time the bytes leave.
///
/// # Errors
///
/// Returns `submission.record_unavailable` when the receipt store cannot be
/// opened, the tool has no registry entry, or the policy engine cannot account
/// for the action. A send the wallet cannot record is one it cannot reconcile,
/// cap, or audit afterwards.
pub(super) fn build_recorder<'a>(
    record: CommitRecord<'a>,
    sequence_floor: Option<&'a dyn SequenceFloorHook>,
) -> Result<WalletSubmissionRecorder<'a>, WalletError> {
    let approval = approval_binding(&record)?;

    let descriptor = profile_bound_descriptor(record.registry, record.profile, record.tool)
        .ok_or_else(|| {
            WalletError::Submission(SubmissionError::RecordUnavailable {
                detail: format!("the submission tool {} has no registry entry", record.tool),
            })
        })?;

    let receipts = open_receipts(&record.profile_name)?;

    let sizing = record
        .engine
        .record_confirmed_checked(&descriptor, record.profile, &record.value_class)
        .map_err(|e| {
            WalletError::Submission(SubmissionError::RecordUnavailable {
                detail: format!("the policy engine could not account for this action: {e}"),
            })
        })?;

    let sizing = checked_sizing(sizing, || {
        WalletError::Submission(SubmissionError::IntentRecordUnavailable {
            class: "policy_unavailable",
        })
    })?;
    Ok(assemble_recorder(
        RecorderInputs {
            profile: record.profile,
            profile_name: record.profile_name,
            tool: record.tool,
            chain_id: record.chain_id,
            policy_decision: record.policy_decision,
            legs: record.legs,
            audit: Some(record.audit),
            nonce_id: record.nonce_id,
            request_id: record.request_id,
            now_ms: record.now_ms,
            provenance: None,
            pre_exposure_ledger: None,
            observation: None,
            sac_payment: record.sac_payment,
        },
        receipts,
        Some(sizing),
    )
    .with_sequence_floor(sequence_floor)
    .with_approval(approval))
}

/// Builds checked count admission with the server's governing policy.
pub(super) fn no_value_admission(
    server: &crate::server::WalletServer,
    tool: &'static str,
    now_ms: u64,
) -> Result<Arc<stellar_agent_network::NoValueAdmission>, WalletError> {
    let unavailable = || {
        WalletError::Submission(SubmissionError::IntentRecordUnavailable {
            class: "policy_unavailable",
        })
    };
    let descriptor = profile_bound_descriptor(&server.tool_registry, &server.profile, tool)
        .ok_or_else(unavailable)?;
    let sizing = server
        .policy_engine
        .size_no_value(&descriptor, &server.profile, now_ms)
        .map_err(|_| unavailable())?;
    stellar_agent_network::NoValueAdmission::with_store(
        server.profile.as_ref().clone(),
        server.window_store.clone(),
        sizing,
    )
    .map(Arc::new)
}

fn approval_binding(record: &CommitRecord<'_>) -> Result<Option<ApprovalTombstone>, WalletError> {
    // Only a gate that required approval verified the presented nonce, so only
    // that decision binds, spends and records it.
    let approval = match record.policy_decision {
        stellar_agent_core::audit_log::PolicyDecision::RequireApproval => {
            match (record.approval_nonce.clone(), record.approval_dir.clone()) {
                (Some(approval_nonce), Some(store_dir)) => Some(ApprovalTombstone {
                    store_dir,
                    profile_name: record.profile_name.clone(),
                    approval_nonce,
                }),
                (None, _) => {
                    return Err(WalletError::Submission(
                        SubmissionError::RecordUnavailable {
                            detail: "the approved submission presented no approval nonce"
                                .to_owned(),
                        },
                    ));
                }
                (Some(_), None) => {
                    return Err(WalletError::Submission(
                        SubmissionError::RecordUnavailable {
                            detail: "the approved submission has no approval store".to_owned(),
                        },
                    ));
                }
            }
        }
        _ => None,
    };

    Ok(approval)
}

/// The refusal of a window store that cannot be hydrated: a chain or
/// total-budget epoch refusal keeps its own code, and every other failure is
/// `submission.record_unavailable`.
fn window_open_error(error: &stellar_agent_network::policy_state::WindowStoreError) -> WalletError {
    if let Some(refusal) = error
        .chain_validation_error()
        .or_else(|| error.total_epoch_error())
    {
        return WalletError::Validation(refusal);
    }
    WalletError::Submission(SubmissionError::RecordUnavailable {
        detail: format!("the submission window store could not be opened: {error}"),
    })
}

fn sign_failure_stage(
    error: &WalletError,
) -> stellar_agent_network::checked::resolve::InvalidationStage {
    use stellar_agent_network::checked::resolve::InvalidationStage;
    if matches!(error, WalletError::Auth(_)) {
        InvalidationStage::SignerUnavailable
    } else {
        InvalidationStage::SignRefused
    }
}

/// Signs and submits the approved bytes under the same client and consumer.
///
/// Under a guard with an operation record, the record's next attempt is
/// committed as `Sending` after the mint and before the signature; a canonical
/// record's attempt commits in the same write as its mint. A refusal ends
/// it as `NotSent` before exposure and `SentOutcomeUnknown` after exposure.
///
/// A toolset `restriction` holds its grant lease through the outcome report.
/// Under a guard it moves into the resolved authorization, and the
/// submit workflow drops it after the awaited outcome report. Without a guard
/// this function holds it through the signing and the awaited submission and
/// drops it after the submission returns. Either way, the approval
/// consumption a restricted outcome leaves owed completes after the drop.
///
/// `consume` spends the caller's single-use nonce under that restriction. It
/// runs after every check here that needs no signature and before the
/// authorization or the signature, so an earlier refusal leaves the nonce
/// usable. The enrollment is then read again, since the replay store can wait.
/// The resolver reads the clock after the spend for the same reason: a deadline
/// that passed during the wait refuses.
/// A caller without a nonce to spend here passes `None` and has one read.
/// The mint repeats the authority, policy and ledger checks later.
#[allow(
    clippy::too_many_arguments,
    reason = "one call owns the signing and submission lifecycle"
)]
pub(super) async fn sign_and_submit_classic<C: CheckedChain, E: From<CallToolResult>>(
    server: &crate::server::WalletServer,
    guard: Option<&crate::server::ProtectedWriteGuard<'_, CheckedWriteContext<C>>>,
    authority: Option<&stellar_agent_network::checked::authority::ProtectedAuthority<'_>>,
    audit: Option<stellar_agent_network::checked::audit_readiness::AuditReadiness>,
    consumer: stellar_agent_network::checked::CheckedConsumer,
    client: &stellar_agent_network::StellarRpcClient,
    envelope: &str,
    source: &str,
    record: CommitRecord<'_>,
    witness: Option<&stellar_agent_network::cross_check::CrossCheckWitness>,
    floor: Option<&dyn SequenceFloorHook>,
    operation: Option<&stellar_agent_network::policy_state::OperationHandle>,
    restriction: Option<ToolsetRestriction>,
    consume: Option<impl AsyncFnOnce(Option<&ToolsetRestriction>) -> Result<(), E>>,
) -> Result<stellar_agent_network::submit::SubmissionResult, E>
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    use stellar_agent_network::{
        checked::authority::ProtectedAuthority,
        signing::envelope_signing::attach_signature,
        submit::{SubmissionSignerKind, submit_transaction_and_wait},
    };
    let render = |error: WalletError| submission_error_result(&error, "");
    stellar_agent_network::signing::envelope_signing::check_envelope_address_forms(envelope)
        .map_err(render)?;
    // A restricted submission's outcome leaves the approval consumption owed;
    // it completes here after the grant lease drops.
    let restricted = restriction.is_some();
    if let Some(guard) = guard {
        let authority = authority.ok_or_else(|| {
            super::common::approval_required_indistinguishable(
                &record.profile_name,
                super::common::SENDS_NONCE,
            )
        })?;
        let audit = audit.ok_or_else(|| {
            super::common::business_error_result(
                "audit.chain_key_unavailable",
                "audit readiness missing",
            )
        })?;
        // The oracle confirms a negative answer of the primary endpoint after
        // the send; a stored oracle URL off the signed oracle host, or a
        // client that cannot be built, refuses before the signer loads. The
        // submit path checks the client against the grant's signed oracle
        // scope again before any oracle request.
        let oracle = guard
            .context()
            .oracle_client(guard.enablement)
            .map_err(render)?;
        // Mandatory late primary readiness check before resolver/mint: any
        // failure stops execution before authorization mint or signing.
        let report = stellar_agent_network::operational::operational_check(
            client,
            stellar_agent_network::operational::readiness_deadline(),
        )
        .await
        .map_err(render)?;
        let signer = server.protected_enrolled_signer(guard).map_err(render)?;
        let handle = stellar_agent_network::keyring::lazy_signer_from_keyring(
            signer.seed_entry(),
            &stellar_strkey::ed25519::PublicKey(signer.public_key()).to_string(),
        )
        .map_err(render)?;
        let store = server.window_store.clone();
        // The recorder follows the checked context that mints the authorization.
        let profile = guard.context().profile();
        let timeout = profile.submit_timeout();
        let unrecorded = |detail| {
            render(WalletError::Submission(
                SubmissionError::RecordUnavailable { detail },
            ))
        };
        // The verified approval is spent; policy authority owes no tombstone.
        let tombstone = match authority {
            ProtectedAuthority::Approval(approval) => Some(ApprovalTombstone {
                store_dir: record.approval_dir.ok_or_else(|| {
                    unrecorded("the approved submission has no approval store".to_owned())
                })?,
                profile_name: record.profile_name.clone(),
                approval_nonce: approval.witness().nonce().to_owned(),
            }),
            ProtectedAuthority::Policy(_) => None,
        };
        profile_bound_descriptor(record.registry, profile, record.tool).ok_or_else(|| {
            unrecorded(format!(
                "the submission tool {} has no registry entry",
                record.tool
            ))
        })?;
        let receipts = open_receipts(&record.profile_name).map_err(render)?;
        store
            .load_into(
                &record.profile_name,
                profile,
                &stellar_agent_core::policy::v1::PolicyStateStore::new(),
            )
            .map_err(|error| render(window_open_error(&error)))?;
        let prepared = PreparedRecorder {
            profile,
            profile_name: record.profile_name,
            tool: record.tool,
            chain_id: record.chain_id,
            policy_decision: record.policy_decision,
            legs: record.legs,
            provenance: record.provenance,
            nonce_id: record.nonce_id,
            now_ms: record.now_ms,
            receipts,
            window: store.clone(),
            audit: record.audit,
            request_id: record.request_id,
            witness,
            tombstone,
            sequence_floor: floor,
            deferred_approval: restricted,
            sac_payment: record.sac_payment,
        };
        let contract = prepared
            .sac_payment
            .as_ref()
            .map(stellar_agent_core::sac_payment::VerifiedSacPayment::context);
        let request = stellar_agent_network::checked::resolve::TxSignRequest {
            context: guard.context(),
            consumer,
            unsigned_envelope_xdr: envelope,
            client,
            probe_deadline: stellar_agent_network::PRE_SEND_BUDGET,
            witness,
            signer: &signer,
            policy: guard.policy,
            enablement: guard.enablement,
            authority,
            audit,
            store: &prepared.window,
            operation: operation.map(stellar_agent_network::operation_entry::next_attempt_link),
            restriction,
            sac_payment_context: contract,
        };
        if let Some(consume) = consume {
            consume(request.restriction.as_ref()).await?;
            // An enrollment revoked during that wait still blocks the signature.
            server.protected_enrolled_signer(guard).map_err(render)?;
        }
        // A canonical operation's authorization is minted inside its attempt's
        // begin, so no mint, approval consumption or attempt commits alone; a
        // refusal there leaves nothing to clean up.
        let canonical = operation.filter(|handle| {
            handle.intent().kind() == stellar_agent_network::policy_state::SlotKind::Canonical
        });
        let authorization = if let Some(handle) = canonical {
            let pending =
                stellar_agent_network::checked::resolve::resolve_canonical_tx_sign(request)
                    .await
                    .map_err(|error| render(error.into()))?;
            stellar_agent_network::operation_entry::begin_canonical_attempt(
                &prepared.audit,
                &prepared.request_id,
                handle,
                envelope,
                pending,
            )
            .map_err(render)?
            .1
        } else {
            let authorization = stellar_agent_network::checked::resolve::resolve_tx_sign(request)
                .await
                .map_err(|error| render(error.into()))?;
            // The attempt is committed before the signature exists: a crash from
            // here on leaves a `Sending` record that recovery reads.
            if let Some(handle) = operation
                && let Err(error) = stellar_agent_network::operation_entry::begin_classic_attempt(
                    &store,
                    profile,
                    &prepared.audit,
                    &prepared.request_id,
                    handle,
                    envelope,
                )
            {
                let _ = stellar_agent_network::checked::resolve::invalidate_unconsumed(
                    &store,
                    guard.context(),
                    authorization.id(),
                    stellar_agent_network::checked::resolve::InvalidationStage::SignRefused,
                );
                return Err(render(error).into());
            }
            authorization
        };
        // Optional oracle provenance observation runs immediately before
        // signing, reusing the checked primary report under the authorization-
        // bounded deadline (at most 2s and half remaining authority).
        let observation = stellar_agent_network::policy_state::submission_observation(
            oracle.as_ref(),
            &report,
            stellar_agent_network::policy_state::recovery::bound_read_deadline(&authorization),
        )
        .await;
        let recorder = prepared.bind_authorized(&authorization, observation);
        let result = submission_flow::sign_and_submit_authorized(
            submission_flow::AuthorizedSubmissionRequest {
                context: guard.context(),
                client,
                oracle: oracle.as_ref(),
                consumer,
                timeout,
                unsigned_xdr: envelope,
                signer: &handle,
                signer_kind: SubmissionSignerKind::Keyring,
                recorder: &recorder,
                reconcile_with: RECONCILE_TOOL,
            },
            authorization,
            sign_failure_stage,
        )
        .await;
        // The submission's scope dropped the restriction, and its lease.
        recorder.complete_owed_approval();
        result.map(|(_, submitted)| submitted).map_err(|failure| {
            policy_denial_result(&failure.error)
                .unwrap_or_else(|| super::common::envelope_error_result(&failure.envelope))
                .into()
        })
    } else {
        let profile = record.profile;
        let profile_name = record.profile_name.clone();
        let timeout = profile.submit_timeout();
        let owner = server.established_owner();
        let handle = stellar_agent_network::keyring::enrolled_keyring_signer(
            &profile_name,
            profile,
            source,
            owner.as_ref(),
        )
        .await
        .map_err(render)?;
        let recorder = build_recorder(record, floor)
            .map_err(render)?
            .with_witness(witness)
            .with_deferred_approval(restricted);
        if let Some(consume) = consume {
            consume(restriction.as_ref()).await?;
            // An enrollment revoked during that wait still blocks the signature.
            stellar_agent_network::keyring::read_and_check_signer_binding(
                &profile_name,
                profile,
                owner.as_ref(),
            )
            .map_err(render)?;
        }
        let signed = attach_signature(envelope, &handle, server.context.network_passphrase())
            .await
            .map_err(render)?;
        let result = submit_transaction_and_wait(
            client,
            &signed,
            timeout,
            server.context.network_passphrase(),
            Some(SubmissionSignerKind::Keyring),
            Some(&recorder),
        )
        .await;
        // The caller's restriction held the lease through the awaited
        // outcome report; the owed approval completes after it drops.
        drop(restriction);
        recorder.complete_owed_approval();
        result.map_err(|error| submission_error_result(&error, &signed).into())
    }
}

/// Renders a submit-path error as a tool result, attaching the structured
/// detail the three unknown-outcome codes need.
///
/// `submission.tx_timeout`, `submission.tx_already_submitted` and
/// `submission.hash_mismatch` all describe a transaction whose outcome only
/// reconciliation can settle, and the agent needs the full transaction hash to
/// do it. The message stays redacted; the hash travels as data.
///
/// A policy denial from the reservation write renders as the dispatch gate
/// renders one. Every other error renders as a wallet error.
pub(super) fn submission_error_result(err: &WalletError, signed_xdr: &str) -> CallToolResult {
    if let Some(result) = policy_denial_result(err) {
        return result;
    }
    super::common::envelope_error_result(&submission_flow::submission_error_envelope(
        err,
        signed_xdr,
        RECONCILE_TOOL,
    ))
}

/// The tool result for a policy denial reported by the submit path, or `None`
/// for every other error.
///
/// The spending-window reservation write re-applies the governing criterion's
/// comparison under its own lock and refuses a submission the window can no
/// longer admit. That refusal is the same decision the dispatch gate makes, so
/// it is reported the same way, down to the redaction the reason passes
/// through on its way to the wire.
pub(super) fn policy_denial_result(err: &WalletError) -> Option<CallToolResult> {
    let WalletError::PolicyDenied { reason } = err.inner() else {
        return None;
    };
    let envelope = super::common::policy_denial_envelope(reason);
    Some(super::common::envelope_error_result(
        &envelope.after_signed_request(err.signed_request()),
    ))
}

/// Renders a DeFi submit failure as a tool result.
///
/// A policy denial renders as the dispatch gate renders one. A mainnet refusal
/// reports `network.mainnet_write_forbidden`. A signing refusal keeps its own
/// code, with no transaction to reconcile. An unresolved submission keeps its
/// `submission.*` code and its `details`; everything else is reported under
/// `fallback_code`.
pub(super) fn defi_submit_error_result(
    error: &stellar_agent_defi::adapter::DefiAdapterError,
    fallback_code: &str,
) -> CallToolResult {
    use stellar_agent_core::Envelope;
    use stellar_agent_defi::adapter::DefiAdapterError;
    let (inner, request) = match error {
        DefiAdapterError::AfterSignedRequest(inner, request) => (inner.as_ref(), Some(request)),
        other => (other, None),
    };
    let envelope = match inner {
        DefiAdapterError::PolicyDenied { reason } => super::common::policy_denial_envelope(reason),
        DefiAdapterError::MainnetWriteForbidden => Envelope::err(&WalletError::Network(
            stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
        )),
        DefiAdapterError::SigningRefusal { wire_code, message } => {
            Envelope::err_raw(*wire_code, message.clone())
        }
        _ => match UnresolvedSubmission::from_defi(inner) {
            Some(unresolved) => unresolved.envelope(RECONCILE_TOOL),
            None => Envelope::err_raw(fallback_code, inner.to_string()),
        },
    };
    super::common::envelope_error_result(&envelope.after_signed_request(request))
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
    use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
    use stellar_agent_network::policy_state::{
        DeliveryReport, PersistedWindowStore, ReconcileReport,
    };
    use stellar_agent_network::submission_flow::{ReconcilePass, finish_reconciliation};
    use stellar_agent_network::{envelope_hash_hex, submission_flow::submission_details};

    #[test]
    fn a_window_epoch_refusal_keeps_its_code() {
        use stellar_agent_network::policy_state::WindowStoreError;
        for (error, code) in [
            (
                WindowStoreError::TotalEpochUnavailable {
                    detail: "pin unreadable".to_owned(),
                },
                "policy.total_epoch_unavailable",
            ),
            (
                WindowStoreError::TotalEpochStale,
                "policy.total_epoch_stale",
            ),
            (
                WindowStoreError::TotalEpochRetired,
                "policy.total_epoch_retired",
            ),
            (
                WindowStoreError::GenerationMismatch,
                "submission.record_unavailable",
            ),
        ] {
            assert_eq!(window_open_error(&error).code(), code);
        }
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn recovery_mcp_build_stores_the_minimum_bound_or_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::tools::common::tests::mainnet::{ClassicRun, Tool, ledger, mount_rpc};
        use wiremock::MockServer;
        for oracle_ledger in [Some(90_u32), Some(110), None] {
            let mut run = ClassicRun::allowed(Tool::Pay).await;
            let primary = MockServer::start().await;
            let oracle = MockServer::start().await;
            mount_rpc(&run.f, &primary).await;
            mount_rpc(&run.f, &oracle).await;
            mount_oracle_ledger(&oracle, oracle_ledger).await;
            run.f.server = crate::server::WalletServer::new_with_selection_and_routes_for_test(
                (*run.f.server.profile).clone(),
                stellar_agent_core::profile::name::ProfileNameSource::Flag,
                &stellar_agent_core::profile::schema::default_profile_dir().unwrap(),
                &[
                    ("rpc.example.invalid", &primary.uri()),
                    ("oracle.example.invalid", &oracle.uri()),
                ],
            )
            .unwrap();
            let result = run.commit().await;
            assert_eq!(result["ok"], true, "{result}");
            let state = ledger(&run.f).unwrap();
            let exposure = &state["operations"]["records"][0]["attempts"][0];
            assert_eq!(
                exposure["pre_exposure_ledger"],
                serde_json::json!(oracle_ledger.map(|value| value.min(100)))
            );
            assert_eq!(state["last_observation"]["ledger"], 100);
        }
    }

    /// Mounts an oracle at `latest`, or a failing one for `None`. Its
    /// `getLedgers` refuses a start beyond `latest`, as an RPC endpoint does.
    #[cfg(feature = "mainnet-write")]
    async fn mount_oracle_ledger(oracle: &wiremock::MockServer, latest: Option<u32>) {
        use wiremock::{Mock, ResponseTemplate, matchers::body_partial_json};
        let answer = move |request: &wiremock::Request, result: serde_json::Value| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"jsonrpc":"2.0", "id":body["id"], "result":result}),
            )
        };
        Mock::given(body_partial_json(
            serde_json::json!({"method":"getLatestLedger"}),
        ))
        .respond_with(move |request: &wiremock::Request| {
            let Some(latest) = latest else {
                return ResponseTemplate::new(500);
            };
            answer(
                request,
                serde_json::json!({"id":"00".repeat(32), "protocolVersion":23, "sequence":latest}),
            )
        })
        .with_priority(1)
        .mount(oracle)
        .await;
        Mock::given(body_partial_json(serde_json::json!({"method":"getLedgers"})))
            .respond_with(move |request: &wiremock::Request| {
                let Some(latest) = latest else {
                    return ResponseTemplate::new(500);
                };
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                if body["params"]["startLedger"].as_u64() > Some(u64::from(latest)) {
                    return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc":"2.0", "id":body["id"],
                        "error":{"code":-32600, "message":"startLedger must be at most the latest ledger"}
                    }));
                }
                answer(
                    request,
                    serde_json::json!({
                        "latestLedger":latest, "oldestLedger":1,
                        "latestLedgerCloseTime":(stellar_agent_core::timefmt::now_unix_ms().unwrap()/1000).to_string(),
                        "oldestLedgerCloseTime":1, "cursor":latest.to_string(), "ledgers":[]
                    }),
                )
            })
            .with_priority(1)
            .mount(oracle)
            .await;
    }

    #[test]
    fn submission_error_wire_guard_timeout() {
        let err = WalletError::Submission(SubmissionError::TxTimeout {
            tx_hash: "ab".repeat(32),
            seconds: 30,
        });
        let text = submission_error_result(&err, SIGNED_XDR).content[0]
            .as_text()
            .unwrap()
            .text
            .clone();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let text = text.replace(value["request_id"].as_str().unwrap(), "REQUEST_ID");
        assert_eq!(
            text,
            r#"{
  "ok": false,
  "error": {
    "code": "submission.tx_timeout",
    "message": "transaction 'abababab...abababab' was not confirmed within 30s; its outcome is unknown: settle it by its transaction hash and do not resubmit",
    "details": {
      "envelope_hash": "fdca46b81c5c77753f52cce8845503c8eef69ef48266f0e4ded1ea19060db975",
      "outcome": "unknown",
      "reconcile_with": "stellar_transaction_status",
      "recovery": {
        "next_action": "TargetedStatus",
        "reason": "RecoveryRequired",
        "result": "NeedsEvidence",
        "retry_time_unavailable": "MissingBound"
      },
      "timeout_seconds": 30,
      "tx_hash": "abababababababababababababababababababababababababababababababab"
    }
  },
  "request_id": "REQUEST_ID"
}"#
        );
    }

    #[test]
    fn submission_error_wire_guard_policy_denied() {
        let err = WalletError::PolicyDenied {
            reason: Box::new(stellar_agent_core::policy::DenyReason::EvaluationError {
                detail: "guard refusal".to_owned(),
            }),
        };
        let text = submission_error_result(&err, SIGNED_XDR).content[0]
            .as_text()
            .unwrap()
            .text
            .clone();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let text = text.replace(value["request_id"].as_str().unwrap(), "REQUEST_ID");
        assert_eq!(
            text,
            r#"{
  "ok": false,
  "error": {
    "code": "policy.deny.evaluation_error",
    "message": "policy denied this operation: {\"EvaluationError\":{\"detail\":\"guard refusal\"}}"
  },
  "request_id": "REQUEST_ID"
}"#
        );
    }

    const SIGNED_XDR: &str = "AAAAAgAAAAA=";

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn an_opaque_class_under_a_value_cap_builds_no_recorder() {
        use stellar_agent_core::policy::v1::criteria::{
            per_period_cap::{PerPeriodCapCriterion, Window},
            rate_limit::RateLimitCriterion,
            state_store::{StateKey, WindowEntry, WindowLimit},
        };
        use stellar_agent_core::policy::v1::loader::{
            PolicyDocument, PolicyRule, RuleMatch, ScopeId,
        };
        use stellar_agent_core::policy::v1::{OpaqueReason, PolicyEngineV1};
        use stellar_agent_network::SubmissionRecorder;
        for exemption in [false, true] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                dir.path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
            let profile = Profile::builder_testnet_named(
                "intent",
                "opaque",
                "account",
                "opaque-nonce",
                "account",
            )
            .build();
            let audit = Arc::new(Mutex::new(
                AuditWriter::open(dir.path().join("audit.jsonl"), None).unwrap(),
            ));
            let tool = "stellar_smart_account_execute";
            let engine = PolicyEngineV1::new(
                PolicyDocument {
                    version: 1,
                    scope: ScopeId::AllProfiles,
                    signature: None,
                    rules: vec![PolicyRule {
                        r#match: RuleMatch {
                            tool: tool.into(),
                            chain: "*".into(),
                        },
                        criteria: vec![
                            Box::new(PerPeriodCapCriterion::new(
                                "native".into(),
                                Window::parse("1m").unwrap(),
                                10,
                            )),
                            Box::new(RateLimitCriterion::new(Window::parse("1m").unwrap(), 1)),
                        ],
                        decision: stellar_agent_core::policy::Decision::Allow,
                        allow_opaque_signing: exemption,
                    }],
                },
                "intent".into(),
            );
            let registry = HashMap::from([(
                tool,
                ToolDescriptor::from_registration(
                    &stellar_agent_core::policy::McpToolRegistration {
                        name: tool,
                        destructive_hint: true,
                        read_only_hint: false,
                        chain_id_required: true,
                        value_kind: stellar_agent_core::policy::ToolValueKind::MovesValue,
                    },
                ),
            )]);
            let window = PersistedWindowStore::for_profile("intent");
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let before = if exemption {
                window
                    .record_and_persist(
                        &profile,
                        &[WindowEntry::new(
                            StateKey::new("intent", 1, "rate_limit", 60),
                            now,
                            1,
                            WindowLimit::Count {
                                window: "1m".into(),
                                max_calls: 1,
                            },
                        )],
                    )
                    .unwrap();
                Some(std::fs::read(window.path()).unwrap())
            } else {
                None
            };
            let result = build_recorder(
                CommitRecord {
                    profile: &profile,
                    profile_name: "intent".into(),
                    tool,
                    chain_id: "stellar:testnet".into(),
                    policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
                    legs: vec![],
                    engine: &engine,
                    registry: &registry,
                    value_class: ValueClass::Opaque(OpaqueReason::UnvaluedContractCall),
                    audit,
                    nonce_id: None,
                    approval_nonce: None,
                    approval_dir: None,
                    request_id: "request".to_owned(),
                    now_ms: now,
                    provenance: None,
                    sac_payment: None,
                },
                None,
            );
            if exemption {
                let recorder = result.unwrap();
                let plan =
                    stellar_agent_network::signed_intent::test_helpers::intent_fixture_plan(1, 60)
                        .0;
                let error = recorder.admit_signed_intent(&plan).await.err().unwrap();
                assert_eq!(error.code(), "policy.deny.rate_limit_exceeded");
                assert_eq!(std::fs::read(window.path()).unwrap(), before.unwrap());
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    "policy.deny.unsizable_value_effect"
                );
                assert!(!window.path().exists());
            }
            assert!(
                window
                    .signed_intents("intent", &profile)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn timeout_carries_the_full_hash_and_the_recovery_protocol() {
        let hash = "ab".repeat(32);
        let err = WalletError::Submission(SubmissionError::TxTimeout {
            tx_hash: hash.clone(),
            seconds: 30,
        });
        let details = submission_details(&err, SIGNED_XDR, RECONCILE_TOOL).unwrap();
        assert_eq!(details["tx_hash"], hash);
        assert_eq!(details["timeout_seconds"], 30);
        assert_eq!(details["outcome"], "unknown");
        assert_eq!(details["reconcile_with"], RECONCILE_TOOL);
        assert_eq!(details["envelope_hash"], envelope_hash_hex(SIGNED_XDR));
    }

    #[test]
    fn already_submitted_names_the_transaction_to_reconcile() {
        let hash = "cd".repeat(32);
        let err =
            WalletError::Submission(SubmissionError::TxAlreadySubmitted { hash: hash.clone() });
        let details = submission_details(&err, SIGNED_XDR, RECONCILE_TOOL).unwrap();
        assert_eq!(details["tx_hash"], hash);
        assert_eq!(details["outcome"], "unknown");
    }

    #[test]
    fn hash_mismatch_carries_both_hashes() {
        let local = "ab".repeat(32);
        let server = "cd".repeat(32);
        let err = WalletError::Submission(SubmissionError::HashMismatch {
            local: local.clone(),
            server: server.clone(),
        });
        let details = submission_details(&err, SIGNED_XDR, RECONCILE_TOOL).unwrap();
        assert_eq!(details["tx_hash"], local);
        assert_eq!(details["server_tx_hash"], server);
    }

    #[test]
    fn other_submission_errors_carry_no_details() {
        let err = WalletError::Submission(SubmissionError::TxMalformed {
            detail: "txINSUFFICIENT_FEE".to_owned(),
        });
        assert!(submission_details(&err, SIGNED_XDR, RECONCILE_TOOL).is_none());
    }

    #[test]
    fn non_submission_errors_carry_no_details() {
        let err =
            WalletError::Network(stellar_agent_core::error::NetworkError::MainnetWriteForbidden);
        assert!(submission_details(&err, SIGNED_XDR, RECONCILE_TOOL).is_none());
    }

    /// A DeFi submit failure whose outcome is unknown keeps the submission
    /// code and carries the transaction to reconcile.
    #[test]
    fn a_defi_unresolved_submission_reports_the_submission_code_and_details() {
        let error = stellar_agent_smart_account::SaError::SubmissionUnresolved {
            kind: stellar_agent_smart_account::SubmissionUnresolvedKind::Timeout,
            message: "transaction 'aaaaaaaa...bbbbbbbb' was not confirmed within 30s".to_owned(),
            tx_hash: Some("ab".repeat(32)),
            envelope_hash: Some("cd".repeat(32)),
            timeout_seconds: Some(30),
        }
        .after_signed_request(Some(456));
        let result = defi_submit_error_result(&(&error).into(), "vault.submit_failed");
        assert_eq!(result.is_error, Some(true));
        let text = match &result.content[0] {
            rmcp::model::ContentBlock::Text(t) => t.text.clone(),
            other => panic!("expected text content; got {other:?}"),
        };
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["error"]["code"], "submission.tx_timeout");
        assert!(
            json["error"]["message"]
                .as_str()
                .unwrap()
                .contains("ledger 456")
        );
        assert_eq!(
            json["error"]["details"],
            serde_json::json!({
                "tx_hash": "ab".repeat(32),
                "envelope_hash": "cd".repeat(32),
                "signature_expiration_ledger":456,
                "timeout_seconds": 30,
                "outcome": "unknown",
                "reconcile_with": "stellar_transaction_status",
            })
        );
    }

    /// A DeFi mainnet refusal reports the canonical code under every surface
    /// fallback.
    #[test]
    fn a_defi_mainnet_refusal_reports_the_canonical_code() {
        use stellar_agent_defi::adapter::DefiAdapterError::{
            AfterSignedRequest, MainnetWriteForbidden,
        };
        let hash = "ab".repeat(32);
        let sent = AfterSignedRequest(
            Box::new(MainnetWriteForbidden),
            stellar_agent_core::error::SignedRequest {
                ledger: Some(456),
                envelope_hash: Some(hash.clone()),
            },
        );
        for fallback in ["vault.submit_failed", "dex.submit_failed"] {
            for (error, exposed) in [(&MainnetWriteForbidden, false), (&sent, true)] {
                let result = defi_submit_error_result(error, fallback);
                let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(
                    code, "network.mainnet_write_forbidden",
                    "fallback {fallback}"
                );
                assert_eq!(message.contains("A signed object left"), exposed);
                let json: serde_json::Value = serde_json::from_str(&text).unwrap();
                let expected = if exposed {
                    serde_json::json!({"signature_expiration_ledger":456,"envelope_hash":hash})
                } else {
                    serde_json::Value::Null
                };
                assert_eq!(json["error"]["details"], expected);
            }
        }
    }

    /// A DeFi signing refusal reports its own code under every surface
    /// fallback, with no transaction to reconcile.
    #[test]
    fn a_defi_signing_refusal_reports_its_own_code_without_a_transaction() {
        for expected in [
            "smart_account.ledger_witness_unavailable",
            "simulation.divergence.ledger_skew",
            "submission.intent_record_unavailable",
            "submission.intent_binding_mismatch",
        ] {
            let error = stellar_agent_defi::adapter::DefiAdapterError::SigningRefusal {
                wire_code: expected,
                message: "fixed".to_owned(),
            };
            for fallback in ["vault.submit_failed", "dex.submit_failed"] {
                let result = defi_submit_error_result(&error, fallback);
                let text = match &result.content[0] {
                    rmcp::model::ContentBlock::Text(t) => t.text.clone(),
                    other => panic!("expected text content; got {other:?}"),
                };
                let json: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert_eq!(json["error"]["code"], expected, "fallback {fallback}");
                assert_eq!(json["error"]["message"], "fixed", "fallback {fallback}");
                assert!(
                    json["error"]["details"].is_null(),
                    "a refusal before signing names no transaction"
                );
            }
        }
    }

    /// Every other DeFi failure reports under the surface's own code.
    #[test]
    fn a_defi_failure_that_moved_nothing_keeps_its_own_code() {
        let error = stellar_agent_defi::adapter::DefiAdapterError::Network {
            reason: "endpoint unreachable".to_owned(),
        };

        let result = defi_submit_error_result(&error, "vault.submit_failed");
        let text = match &result.content[0] {
            rmcp::model::ContentBlock::Text(t) => t.text.clone(),
            other => panic!("expected text content; got {other:?}"),
        };
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["error"]["code"], "vault.submit_failed");
        assert!(json["error"]["details"].is_null());
    }

    /// A pre-send refusal without a known envelope hash carries no `details`.
    #[test]
    fn a_pre_send_refusal_carries_no_details() {
        let error = stellar_agent_defi::adapter::DefiAdapterError::SubmissionUnresolved {
            wire_code: "submission.record_unavailable",
            message: "the receipt store could not be written".to_owned(),
            tx_hash: None,
            envelope_hash: None,
            timeout_seconds: None,
        };

        let result = defi_submit_error_result(&error, "vault.submit_failed");
        let text = match &result.content[0] {
            rmcp::model::ContentBlock::Text(t) => t.text.clone(),
            other => panic!("expected text content; got {other:?}"),
        };
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["error"]["code"], "submission.record_unavailable");
        assert!(
            json["error"]["details"].is_null(),
            "a pre-send refusal carries no details; got {json}"
        );
    }

    /// The result envelope's error code and message.
    fn rendered(result: &CallToolResult) -> (String, String) {
        let text = match &result.content[0] {
            rmcp::model::ContentBlock::Text(t) => t.text.clone(),
            other => panic!("expected text content; got {other:?}"),
        };
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        (
            json["error"]["code"].as_str().unwrap().to_owned(),
            json["error"]["message"].as_str().unwrap().to_owned(),
        )
    }

    fn per_period_denial() -> stellar_agent_core::policy::DenyReason {
        stellar_agent_core::policy::DenyReason::PerPeriodCapExceeded {
            asset: "native".to_owned(),
            window: "1d".to_owned(),
            max_stroops: 1_000,
            attempted_stroops: 600,
            period_used_stroops: 600,
        }
    }

    /// A submission the spending window refused reads exactly as a denial the
    /// dispatch gate made: the criterion's own code, and the reason in the
    /// message.
    #[test]
    fn a_refused_reservation_reads_as_a_gate_denial() {
        let err = WalletError::PolicyDenied {
            reason: Box::new(per_period_denial()),
        };
        let result = submission_error_result(&err, SIGNED_XDR);
        assert_eq!(result.is_error, Some(true));
        let (code, message) = rendered(&result);
        assert_eq!(code, "policy.deny.per_period_cap_exceeded");
        assert_eq!(
            message,
            format!(
                "policy denied this operation: {}",
                serde_json::to_string(&per_period_denial()).unwrap()
            ),
            "the message is the one the dispatch gate produces for this reason"
        );
    }

    /// A refused submission was never sent, so it carries no reconciliation
    /// detail.
    #[test]
    fn a_refused_reservation_carries_no_reconciliation_detail() {
        let err = WalletError::PolicyDenied {
            reason: Box::new(per_period_denial()),
        };
        let text = match &submission_error_result(&err, SIGNED_XDR).content[0] {
            rmcp::model::ContentBlock::Text(t) => t.text.clone(),
            other => panic!("expected text content; got {other:?}"),
        };
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(
            json["error"]["details"].is_null(),
            "nothing was sent, so there is no transaction to reconcile: {json}"
        );
    }

    /// A DeFi tool reports the denial rather than its own submit-failure code.
    #[test]
    fn a_defi_tool_keeps_the_denial_rather_than_its_submit_failure_code() {
        let error = stellar_agent_defi::adapter::DefiAdapterError::PolicyDenied {
            reason: Box::new(per_period_denial()),
        };
        let result = defi_submit_error_result(&error, "dex.submit_failed");
        assert_eq!(result.is_error, Some(true));
        let (code, _message) = rendered(&result);
        assert_eq!(
            code, "policy.deny.per_period_cap_exceeded",
            "a refused cap must not read as a submit failure"
        );
    }

    /// A store this server cannot write still reports a record it could not
    /// make, under the code that names exactly that.
    #[test]
    fn a_record_that_cannot_be_written_is_still_record_unavailable() {
        let err = WalletError::Submission(SubmissionError::RecordUnavailable {
            detail: "the spending-window reservation could not be written".to_owned(),
        });
        let error = err.after_signed_request(Some(456));
        let result = submission_error_result(&error, SIGNED_XDR);
        let (code, message, text) = super::super::common::assert_business_envelope(&result);
        assert_eq!(code, "submission.record_unavailable");
        assert!(message.contains("expiration ledger 456") && !message.contains("nothing was sent"));
        let reply: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            reply["error"]["details"]["envelope_hash"],
            envelope_hash_hex(SIGNED_XDR)
        );
        assert_eq!(
            reply["error"]["details"]["signature_expiration_ledger"],
            456
        );
    }

    /// A total-budget overflow the recorder reports keeps its code, and a
    /// multibyte diagnostic renders intact.
    #[test]
    fn a_total_overflow_keeps_its_code_and_text() {
        let detail = "the spending-window reservation could not be written: policy window-state \
                      store file is invalid: a total-budget sum overflows profil \u{e9}t\u{e9} \u{20ac}";
        let err = WalletError::Submission(SubmissionError::RecordUnavailable {
            detail: detail.to_owned(),
        });
        let (code, message) = rendered(&submission_error_result(&err, SIGNED_XDR));
        assert_eq!(code, "submission.record_unavailable");
        assert!(
            message.contains("a total-budget sum overflows"),
            "{message}"
        );
        assert!(message.contains("\u{e9}t\u{e9} \u{20ac}"), "{message}");
    }

    /// A timeout carries the window it ran out of.
    #[test]
    fn a_defi_timeout_carries_its_timeout_seconds() {
        let error = stellar_agent_defi::adapter::DefiAdapterError::SubmissionUnresolved {
            wire_code: "submission.tx_timeout",
            message: "not confirmed".to_owned(),
            tx_hash: Some("ab".repeat(32)),
            envelope_hash: None,
            timeout_seconds: Some(45),
        };

        let result = defi_submit_error_result(&error, "vault.submit_failed");
        let text = match &result.content[0] {
            rmcp::model::ContentBlock::Text(t) => t.text.clone(),
            other => panic!("expected text content; got {other:?}"),
        };
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["error"]["details"]["timeout_seconds"], 45);
    }
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn allowed_recorder_requires_a_registered_tool() {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new()
            .expect("isolated audit directory");
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let profile = Profile::builder_testnet("signer", "default", "nonce", "default").build();
        let audit = Arc::new(Mutex::new(
            AuditWriter::open(dir.path().join("audit.jsonl"), None).expect("audit writer"),
        ));
        let error = build_recorder(
            CommitRecord {
                profile: &profile,
                profile_name: "missing-registry-entry".to_owned(),
                tool: "stellar_unregistered_commit",
                chain_id: "stellar:testnet".to_owned(),
                policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
                legs: Vec::new(),
                engine: &stellar_agent_core::policy::NoopPolicyEngine,
                registry: &HashMap::new(),
                value_class: ValueClass::ReadOnly,
                audit,
                nonce_id: None,
                approval_nonce: None,
                approval_dir: None,
                request_id: "request".to_owned(),
                now_ms: 0,
                provenance: None,
                sac_payment: None,
            },
            None,
        )
        .expect_err("an allowed submission requires a registered tool");
        assert_eq!(error.code(), "submission.record_unavailable");
        assert!(error.message().contains("stellar_unregistered_commit"));
    }

    #[test]
    #[serial_test::serial]
    fn approved_recorder_requires_its_approval_store() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("signer", "default", "nonce", "default").build();
        let audit = Arc::new(Mutex::new(
            AuditWriter::open(dir.path().join("audit.jsonl"), None).unwrap(),
        ));
        let error = build_recorder(
            CommitRecord {
                profile: &profile,
                profile_name: "missing-approval-store".to_owned(),
                tool: "stellar_pay_commit",
                chain_id: "stellar:testnet".to_owned(),
                policy_decision: stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                legs: Vec::new(),
                engine: &stellar_agent_core::policy::NoopPolicyEngine,
                registry: &HashMap::new(),
                value_class: ValueClass::ReadOnly,
                audit,
                nonce_id: None,
                approval_nonce: Some("approval-binding".to_owned()),
                approval_dir: None,
                request_id: "request".to_owned(),
                now_ms: 0,
                provenance: None,
                sac_payment: None,
            },
            None,
        )
        .expect_err("an approval binding must not be silently dropped");
        assert_eq!(error.code(), "submission.record_unavailable");
        assert!(error.message().contains("approval store"));
    }
    #[test]
    #[serial_test::serial]
    fn approved_recorder_requires_its_approval_nonce() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("signer", "default", "nonce", "default").build();
        let audit = Arc::new(Mutex::new(
            AuditWriter::open(dir.path().join("audit.jsonl"), None).unwrap(),
        ));
        let error = build_recorder(
            CommitRecord {
                profile: &profile,
                profile_name: "missing-approval-nonce".to_owned(),
                tool: "stellar_pay_commit",
                chain_id: "stellar:testnet".to_owned(),
                policy_decision: stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                legs: Vec::new(),
                engine: &stellar_agent_core::policy::NoopPolicyEngine,
                registry: &HashMap::new(),
                value_class: ValueClass::ReadOnly,
                audit,
                nonce_id: None,
                approval_nonce: None,
                approval_dir: Some(dir.path().to_path_buf()),
                request_id: "request".to_owned(),
                now_ms: 0,
                provenance: None,
                sac_payment: None,
            },
            None,
        )
        .expect_err("an approved submission must carry its approval nonce");
        assert_eq!(error.code(), "submission.record_unavailable");
        assert!(error.message().contains("approval nonce"));
    }

    /// A mainnet recorder refuses each defect before any authorization: an
    /// approval without a store, an unregistered tool, unreadable receipts,
    /// an unreadable window and a window of another chain. Policy authority
    /// owes no tombstone: without an approval store its recorder is prepared,
    /// and the resolver then refuses the missing witness. An enrollment that is
    /// missing refuses too, and so does one revoked while the nonce is spent.
    /// Only the last two rows reach the nonce.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn checked_recorder_preparation_refuses_before_authorization() {
        use crate::tools::common::tests::mainnet::{mount_rpc, payment_witness, routed_fixture};
        use stellar_agent_network::checked::{CheckedConsumer, authority::ProtectedAuthority};
        for defect in [
            "signer",
            "approval_dir",
            "registry",
            "receipts",
            "window",
            "window_chain",
            "revoked",
            "policy",
        ] {
            let rpc = wiremock::MockServer::start().await;
            let f = routed_fixture(|raw| raw, &rpc);
            mount_rpc(&f, &rpc).await;
            // The legacy-attested witness runs unenforced for every kind.
            let _unenforced =
                stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(
                    &f.server.profile_name_for_approval(),
                );
            let witness = payment_witness(&f).await;
            let outcome = f
                .server
                .dispatch_gate("stellar_pay", &f.args(), "stellar:mainnet")
                .await
                .unwrap();
            let decision = outcome.protected_decision().unwrap();
            let authority = ProtectedAuthority::from_decision(
                decision,
                (defect != "policy").then_some(&witness),
            )
            .unwrap();
            let guard = f
                .server
                .mainnet_write_admission(CheckedConsumer::McpPay)
                .unwrap();
            let client = guard.context().primary_client().unwrap();
            let profile = f.server.security_profile();
            let readiness = stellar_agent_network::checked::audit_readiness::audit_readiness(
                profile, "operator",
            )
            .unwrap();
            if defect == "receipts" {
                let directory =
                    stellar_agent_core::profile::receipt::default_receipts_dir().unwrap();
                std::fs::create_dir_all(&directory).unwrap();
                std::fs::write(directory.join("operator.json"), "invalid receipt state").unwrap();
            }
            if defect == "window" {
                std::fs::create_dir_all(f.server.window_store.path().parent().unwrap()).unwrap();
                std::fs::write(f.server.window_store.path(), "invalid window state").unwrap();
            }
            if defect == "window_chain" {
                let mut foreign = Profile::builder_testnet(
                    &profile.mcp_signer_default.service,
                    &profile.mcp_signer_default.account,
                    &profile.mcp_nonce_key_alias.service,
                    &profile.mcp_nonce_key_alias.account,
                )
                .with_noop_engine()
                .build();
                foreign.policy_window_state_key_id = profile.policy_window_state_key_id.clone();
                f.server
                    .window_store
                    .record_and_persist(&foreign, &[])
                    .unwrap();
            }
            let window_before = std::fs::read(f.server.window_store.path()).ok();
            let writer = Arc::clone(readiness.writer());
            let identity = stellar_agent_core::profile::schema::signer_identity_entry_ref(
                &profile.mcp_signer_default,
            );
            let revoke = || {
                keyring_core::Entry::new(&identity.service, &identity.account)
                    .unwrap()
                    .delete_credential()
                    .unwrap();
            };
            if defect == "signer" {
                revoke();
            }
            let mut spent = false;
            let (capture, _capture_guard) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
            let result = sign_and_submit_classic(
                &f.server,
                Some(&guard),
                Some(&authority),
                Some(readiness),
                CheckedConsumer::McpPay,
                &client,
                f.envelope.envelope_xdr(),
                f.envelope.source(),
                CommitRecord {
                    profile,
                    profile_name: "operator".to_owned(),
                    tool: if defect == "registry" {
                        "stellar_unregistered_commit"
                    } else {
                        "stellar_pay_commit"
                    },
                    policy_decision: stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                    chain_id: "stellar:mainnet".to_owned(),
                    legs: Vec::new(),
                    engine: f.server.policy_engine.as_ref(),
                    registry: &f.server.tool_registry,
                    value_class: ValueClass::ReadOnly,
                    audit: writer,
                    nonce_id: None,
                    approval_nonce: Some("approval-binding".to_owned()),
                    approval_dir: (!matches!(defect, "approval_dir" | "policy"))
                        .then(|| f.server.resolve_approval_dir().unwrap()),
                    request_id: "request".to_owned(),
                    now_ms: stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                    provenance: Some(decision.provenance()),
                    sac_payment: None,
                },
                None,
                None,
                None,
                None,
                Some(async |_: Option<&ToolsetRestriction>| {
                    spent = true;
                    if defect == "revoked" {
                        revoke();
                    }
                    Ok::<_, CallToolResult>(())
                }),
            )
            .await;
            assert_eq!(spent, matches!(defect, "revoked" | "policy"), "{defect}");
            let Err(result) = result else {
                panic!("accepted {defect}")
            };
            let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
            let expected = match defect {
                "policy" => "network.protected_authorization_refused",
                "window_chain" => "policy.window_chain_mismatch",
                "signer" | "revoked" => "auth.enrolled_identity_unusable",
                _ => "submission.record_unavailable",
            };
            assert_eq!(code, expected, "{defect}");
            if defect == "policy" {
                let warnings = capture.seen();
                assert_eq!(warnings.len(), 1, "{warnings:?}");
                assert_eq!(warnings[0]["path"], "\"resolve_tx_sign\"");
                assert_eq!(warnings[0]["precondition"], "\"witness_required\"");
            }
            if defect == "receipts" {
                let serialized = serde_json::to_string(&result).unwrap();
                assert_eq!(
                    message,
                    "the submission could not be durably recorded, so nothing was sent: the submission receipt store could not be opened: receipt store JSON error: the store is not valid JSON (line 1, column 1)"
                );
                let directory =
                    stellar_agent_core::profile::receipt::default_receipts_dir().unwrap();
                for marker in [
                    directory.to_str().unwrap(),
                    "operator.json",
                    "invalid receipt state",
                ] {
                    stellar_agent_test_support::rejected_value::assert_no_marker_in_text(
                        &serialized,
                        marker,
                    );
                }
            }
            assert_eq!(
                std::fs::read(f.server.window_store.path()).ok(),
                window_before
            );
            assert_eq!(f.seed_reads.load(std::sync::atomic::Ordering::SeqCst), 0);
            if defect != "window" && f.server.window_store.exists() {
                let bytes = std::fs::read(f.server.window_store.path()).unwrap();
                let state: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
                assert!(state["authorizations"].as_array().is_none_or(Vec::is_empty));
            }
        }
    }

    /// The post-send oracle client is built only for the signed oracle host:
    /// a write context whose stored profile names another oracle than the
    /// verified enablement refuses with `network.protected_authorization_refused`
    /// before the nonce is spent and the signer loads.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_stored_oracle_off_the_signed_host_refuses_before_the_signer() {
        use crate::tools::common::tests::mainnet::Fixture;
        use stellar_agent_network::checked::{CheckedConsumer, authority::ProtectedAuthority};
        let mut f = Fixture::new(|raw| raw);
        let outcome = f
            .server
            .dispatch_gate("stellar_pay", &f.args(), "stellar:mainnet")
            .await
            .unwrap();
        let decision = outcome.protected_decision().unwrap().clone();
        let mut moved = f.server.security_profile().clone();
        moved.oracle_provider_url =
            Some(url::Url::parse("https://moved-oracle.example.invalid").unwrap());
        moved.providers.as_mut().unwrap().oracle =
            Some(stellar_agent_core::profile::schema::ProviderRecord::new(
                "Moved oracle operator",
                "moved-oracle.example.invalid",
                true,
            ));
        let profiles = stellar_agent_core::profile::schema::default_profile_dir().unwrap();
        stellar_agent_core::profile::loader::save_to_dir("operator", &moved, &profiles).unwrap();
        f.server.write_context = Some(Arc::new(crate::server::WriteContext::Mainnet(
            stellar_agent_network::NetworkContext::mainnet_write(
                &moved,
                &stellar_agent_core::profile::name::ResolvedProfileName::from_flag("operator"),
                &profiles,
                stellar_agent_network::CheckedEndpointFlags::default(),
            )
            .unwrap(),
        )));
        let guard = f
            .server
            .mainnet_write_admission(CheckedConsumer::McpPay)
            .unwrap();
        let authority = ProtectedAuthority::from_decision(&decision, None).unwrap();
        let profile = f.server.security_profile();
        let readiness =
            stellar_agent_network::checked::audit_readiness::audit_readiness(profile, "operator")
                .unwrap();
        let client = guard.context().primary_client().unwrap();
        let writer = Arc::clone(readiness.writer());
        let record = CommitRecord {
            profile,
            profile_name: "operator".to_owned(),
            tool: "stellar_pay_commit",
            policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
            chain_id: "stellar:mainnet".to_owned(),
            legs: Vec::new(),
            engine: f.server.policy_engine.as_ref(),
            registry: &f.server.tool_registry,
            value_class: ValueClass::ReadOnly,
            audit: writer,
            nonce_id: None,
            approval_nonce: None,
            approval_dir: None,
            request_id: "request".to_owned(),
            now_ms: stellar_agent_core::timefmt::now_unix_ms().unwrap(),
            provenance: Some(decision.provenance()),
            sac_payment: None,
        };
        let (capture, _capture_guard) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
        let result = sign_and_submit_classic(
            &f.server,
            Some(&guard),
            Some(&authority),
            Some(readiness),
            CheckedConsumer::McpPay,
            &client,
            f.envelope.envelope_xdr(),
            f.envelope.source(),
            record,
            None,
            None,
            None,
            None,
            Some(
                async |_: Option<&ToolsetRestriction>| -> Result<(), CallToolResult> {
                    panic!("the nonce is spent before the oracle client is built")
                },
            ),
        )
        .await;
        let refusal = match result {
            Ok(_) => panic!("a stored oracle off the signed host must refuse"),
            Err(refusal) => refusal,
        };
        let (code, _, _) = crate::tools::common::assert_business_envelope(&refusal);
        assert_eq!(code, "network.protected_authorization_refused");
        let refusals: Vec<_> = capture
            .seen()
            .into_iter()
            .filter(|fields| {
                fields.get("message").map(String::as_str) == Some("protected authorization refused")
            })
            .map(|fields| {
                (
                    fields.get("path").cloned().unwrap_or_default(),
                    fields.get("precondition").cloned().unwrap_or_default(),
                )
            })
            .collect();
        assert_eq!(
            refusals,
            vec![(
                "\"mainnet_oracle_client\"".to_owned(),
                "\"witness_oracle_unbound\"".to_owned()
            )]
        );
        assert_eq!(f.seed_reads.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// What the fixture policy decides for a payment. The rules of the other
    /// verbs always require approval.
    #[derive(Clone, Copy, Debug)]
    enum PaymentRule {
        Allow,
        /// `allow`, with a balance floor on the preparation.
        AllowAboveFloor,
        RequireApproval,
        /// `allow`, with an approval required above 10 stroops.
        ApprovalAbove,
    }

    /// The C address the policy of a contract payment on
    /// [`protected_testnet_server`] admits, with the total cap [`CONTRACT_FEE_CAP`].
    const CONTRACT_RECIPIENT: stellar_strkey::Contract = stellar_strkey::Contract([2; 32]);
    const CONTRACT_FEE_CAP: u32 = 100_000;

    /// The server, its policy fixture, its RPC double, an unsigned payment of
    /// 17 stroops, and the source sequence the double answers.
    async fn protected_testnet_server(
        name: &str,
        tools: &[&str],
        payment_rule: PaymentRule,
        contract_payment: bool,
    ) -> (
        crate::server::WalletServer,
        stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture,
        wiremock::MockServer,
        stellar_agent_test_support::SignedTestEnvelope,
        Arc<std::sync::atomic::AtomicI64>,
    ) {
        use crate::tools::common::tests::classic_floor_fixture::{ACCOUNT_SEQUENCE, FloorRpc};
        use stellar_agent_core::approval::protected_fixtures::{
            ALLOWED_DESTINATION, ENDPOINT_HOST, ORACLE_HOST, ProtectedConsentFixture,
            with_contract_payments,
        };
        use stellar_agent_core::profile::{caip2::Caip2, name::ProfileNameSource};
        const SEED: [u8; 32] = [8; 32];
        let now_ms = stellar_agent_network::clock::now_ms().unwrap();
        let recipient = stellar_agent_test_support::SignedTestEnvelope::builder(SEED).build();
        let envelope = stellar_agent_test_support::SignedTestEnvelope::builder(SEED)
            .unsigned()
            .sequence(ACCOUNT_SEQUENCE + 1)
            .amount_stroops(17)
            .muxed_destination_id(7)
            .time_bounds(0, now_ms / 1000 + 120)
            .build();
        let fixture =
            ProtectedConsentFixture::with_chain_profile(name, Caip2::Testnet, |profile| {
                profile.mcp_signer_default.account = envelope.source().to_owned();
                // No oracle witness is due below the threshold for a destination
                // that names its recipient.
                profile.cross_check_threshold_stroops = 1_000;
            });
        let body = fixture.policy_body(
            2,
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
        );
        let mut rules = body.split("[[rules]]");
        let header = rules.next().unwrap();
        let template = match tools[0] {
            "stellar_claim" | "stellar_trustline" => tools[0],
            _ => "stellar_pay",
        };
        let rule = rules.find(|rule| rule.contains(template)).unwrap();
        let rule = match tools[0] {
            "stellar_pay" | "stellar_pay_commit" => {
                let rule = rule.replace(ALLOWED_DESTINATION, recipient.destination());
                let allow = |rule: String| {
                    rule.replace("\"require_approval\"", "\"allow\"")
                        .replace("ttl_secs = 3600", "")
                };
                match payment_rule {
                    PaymentRule::RequireApproval => rule,
                    PaymentRule::Allow | PaymentRule::AllowAboveFloor => allow(rule),
                    PaymentRule::ApprovalAbove => allow(rule).replace(
                        "criteria = [",
                        r#"criteria = [
    { kind = "approval_above", asset = "native", max_stroops = "10" },"#,
                    ),
                }
            }
            "stellar_create_account" => rule
                .replace("\"100\"", "\"10000000\"")
                .replace("\"200\"", "\"20000000\""),
            _ => rule.to_owned(),
        };
        let rules: String = tools
            .iter()
            .map(|tool| {
                let mut rule = rule.replace(template, tool);
                if matches!(payment_rule, PaymentRule::AllowAboveFloor) && *tool == "stellar_pay" {
                    rule = rule.replace(
                        "criteria = [",
                        r#"criteria = [{ kind = "balance_floor", min_stroops = "1" },"#,
                    );
                }
                format!("[[rules]]{rule}\n")
            })
            .collect();
        let body = format!("{header}{rules}");
        fixture.write_signed(&if contract_payment {
            with_contract_payments(&body, &CONTRACT_RECIPIENT.to_string(), CONTRACT_FEE_CAP)
        } else {
            body
        });
        fixture.enroll_agent(SEED);
        for key in [
            &fixture.profile().audit_log_hash_chain_key_id,
            &fixture.profile().mcp_nonce_key_alias,
        ] {
            stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
                .unwrap();
        }
        let rpc = wiremock::MockServer::start().await;
        use stellar_agent_core::approval::protected_fixtures::TRUSTLINE_ISSUER;
        use stellar_agent_test_support::xdr_fixtures::{
            account_entry_xdr_with_seq, account_ledger_key_xdr,
        };
        let entries = match tools[0] {
            "stellar_claim" => vec![crate::tools::claim::tests::claimable_balance_ledger(
                [7; 32],
                envelope.source(),
                stellar_xdr::ClaimPredicate::Unconditional,
            )],
            "stellar_trustline" => {
                use stellar_xdr::{
                    AccountFlags, LedgerEntryData, Limits, ReadXdr as _, WriteXdr as _,
                };
                let mut issuer = LedgerEntryData::from_xdr_base64(
                    account_entry_xdr_with_seq(TRUSTLINE_ISSUER, 100_000_000, 0, ACCOUNT_SEQUENCE),
                    Limits::none(),
                )
                .unwrap();
                let LedgerEntryData::Account(account) = &mut issuer else {
                    panic!("account expected")
                };
                account.flags = AccountFlags::ClawbackEnabledFlag as u32;
                vec![(
                    account_ledger_key_xdr(TRUSTLINE_ISSUER),
                    issuer.to_xdr_base64(Limits::none()).unwrap(),
                )]
            }
            _ => vec![],
        };
        let responder = FloorRpc::healthy(envelope.source(), entries);
        let source_sequence = Arc::clone(&responder.source_sequence);
        responder.mount(&rpc).await;
        let server = WalletServer::new_with_selection_and_routes_for_test(
            fixture.profile().clone(),
            ProfileNameSource::Flag,
            &fixture.home().join("profiles"),
            &[(ENDPOINT_HOST, &rpc.uri()), (ORACLE_HOST, &rpc.uri())],
        )
        .unwrap();
        (server, fixture, rpc, envelope, source_sequence)
    }

    /// Asserts that the one attempt in the window of `server` recorded the
    /// oracle's latest ledger before the exposure.
    fn assert_pre_exposure_ledger(server: &crate::server::WalletServer) {
        let state = crate::tools::common::tests::window_state(server.window_store.path()).unwrap();
        let attempts = &state["operations"]["records"][0]["attempts"];
        assert_eq!(attempts[0]["pre_exposure_ledger"], 2000, "{state}");
    }

    /// Protected testnet runs the guarded body in both builds: the write is
    /// signed under a testnet authorization and sent once.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn protected_testnet_signs_and_submits_under_its_guard() {
        use crate::server::WriteContext;
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_core::protected::decision::{AuthorityScope, ProtectedDecision};
        use stellar_agent_network::checked::{CheckedConsumer, authority::ProtectedAuthority};
        use stellar_agent_network::operation_entry::{envelope_max_time, envelope_slot};
        use stellar_agent_network::policy_state::{
            BusinessId, OpenOutcome, OpenRequest, OperationKind, OperationTool,
        };
        const NAME: &str = "mcp-testnet-write";
        let now_ms = stellar_agent_network::clock::now_ms().unwrap();
        let (server, _fixture, rpc, envelope, _) =
            protected_testnet_server(NAME, &["stellar_pay_commit"], PaymentRule::Allow, false)
                .await;
        let evidence = server.write_evidence().unwrap();
        let xdr = envelope.envelope_xdr();
        let operation = server
            .operation_step(|recorder| {
                let opened = recorder.open(&OpenRequest {
                    business_id: Some(BusinessId::parse("testnet-signature").unwrap()),
                    tool: OperationTool::StellarPay,
                    kind: OperationKind::Pay,
                    intent: envelope_slot(&[7; 32], xdr, envelope_max_time(xdr).unwrap()),
                    envelope_xdr: Some(xdr.to_owned()),
                    prepared_decision: None,
                    rule_ttl_ms: None,
                });
                let OpenOutcome::New(handle) = opened.unwrap() else {
                    panic!("a new record opens")
                };
                Ok(handle)
            })
            .unwrap();
        let guard = evidence
            .for_chain(|context| match context {
                WriteContext::Testnet(context) => Some(context),
                WriteContext::Mainnet(_) => None,
            })
            .expect("a testnet context");
        let context = guard.context();
        let decision = ProtectedDecision::for_test(
            stellar_agent_core::policy::Decision::Allow,
            None,
            guard.policy.digest(),
            guard.policy.sequence(),
            0,
            NAME,
            Caip2::Testnet.caip2_str(),
            now_ms,
            300_000,
            AuthorityScope::Classic,
        );
        let profile = context.profile();
        let readiness =
            stellar_agent_network::checked::audit_readiness::audit_readiness(profile, NAME)
                .unwrap();
        let writer = Arc::clone(readiness.writer());
        let (capture, _capture) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
        let submitted =
            sign_and_submit_classic(
                &server,
                Some(&guard),
                Some(&ProtectedAuthority::from_decision(&decision, None).unwrap()),
                Some(readiness),
                CheckedConsumer::McpPay,
                &context.primary_client().unwrap(),
                envelope.envelope_xdr(),
                envelope.source(),
                CommitRecord {
                    profile,
                    profile_name: NAME.to_owned(),
                    tool: "stellar_pay_commit",
                    policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
                    chain_id: Caip2::Testnet.caip2_str().to_owned(),
                    legs: Vec::new(),
                    engine: server.policy_engine.as_ref(),
                    registry: &server.tool_registry,
                    value_class: ValueClass::ReadOnly,
                    audit: writer,
                    nonce_id: None,
                    approval_nonce: None,
                    approval_dir: None,
                    request_id: "request".to_owned(),
                    now_ms,
                    provenance: Some(decision.provenance()),
                    sac_payment: None,
                },
                None,
                None,
                Some(&operation),
                None,
                None::<
                    fn(
                        Option<&ToolsetRestriction>,
                    ) -> std::future::Ready<Result<(), CallToolResult>>,
                >,
            )
            .await
            .unwrap_or_else(|refusal| panic!("{refusal:?} {:?}", capture.seen()));
        assert_eq!(submitted.tx_hash, envelope.tx_hash_hex());
        assert_pre_exposure_ledger(&server);
        assert_eq!(
            stellar_agent_test_support::rpc_request_count(&rpc, "sendTransaction").await,
            1
        );
    }

    /// A protected testnet payment commits on its own chain by business id and
    /// through a toolset. The other way then answers for the same operation
    /// without a second send. Before the toolset has a grant, its commit
    /// refuses and queues nothing.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn protected_testnet_commits_a_payment_once_on_either_way() {
        use crate::tools::toolsets::StellarToolsetInvokeArgs;
        use stellar_agent_core::approval::{AttestationBinding, process_uid_for_attestation};
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_toolsets_runtime::{PinKey, record_first_invoke_grant};
        const TOOLSET: &str = "payments";
        const INSTALL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let chain = Caip2::Testnet.caip2_str();
        for (name, toolset_first) in [
            ("testnet-direct", Some(false)),
            ("testnet-toolset", Some(true)),
            ("testnet-floor", None),
        ] {
            let (mut server, fixture, rpc, envelope, _) = protected_testnet_server(
                name,
                &[
                    "stellar_pay",
                    "stellar_pay_commit",
                    "stellar_toolset_invoke",
                ],
                if toolset_first.is_some() {
                    PaymentRule::Allow
                } else {
                    PaymentRule::AllowAboveFloor
                },
                false,
            )
            .await;
            let attestation = &fixture.profile().attestation_key_id;
            stellar_agent_network::keyring::rotate_keyring_secret_32(
                &attestation.service,
                &attestation.account,
            )
            .unwrap();
            let root = tempfile::tempdir().unwrap();
            let grants = root.path().join("grants.toml");
            let pin = PinKey::from_bytes(zeroize::Zeroizing::new([3; 32]));
            stellar_agent_toolsets_install::write_toolset_for_test(
                root.path(),
                TOOLSET,
                &["sign-payment"],
                &[],
                "2020-01-01T00:00:00Z",
                INSTALL,
                &pin,
            )
            .unwrap();
            server.set_toolsets_root_for_test(root.path().to_owned());
            server.set_toolset_pin_key_for_test(pin);
            server.set_grant_store_path_for_test(grants.clone());
            let mut args = payment_args(&envelope);
            args["business_id"] = "testnet-commit".into();
            let wire = |result: &CallToolResult| -> serde_json::Value {
                serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
            };
            let prepared = server
                .call_stellar_pay(serde_json::from_value(args.clone()).unwrap())
                .await
                .unwrap();
            let prepared = wire(&prepared);
            let Some(toolset_first) = toolset_first else {
                assert_eq!(prepared["error"]["code"], "account.unread", "{prepared}");
                assert!(
                    prepared["error"]["message"]
                        .as_str()
                        .unwrap()
                        .ends_with("the operation can be repeated after 300 seconds"),
                    "{prepared}"
                );
                let state =
                    crate::tools::common::tests::window_state(server.window_store.path()).unwrap();
                assert!(state["native_coverage"]["since_ms"].is_u64(), "{state}");
                continue;
            };
            assert_eq!(prepared["ok"], true, "{prepared}");
            let toolset_commit = || {
                let mut args = args.clone();
                for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
                    args[field] = prepared["data"][field].clone();
                }
                server.call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: TOOLSET.to_owned(),
                    action: "stellar_pay_commit".to_owned(),
                    chain_id: Some(chain.to_owned()),
                    args,
                })
            };
            let refused = toolset_commit().await.unwrap();
            let (code, message, _) = crate::tools::common::assert_business_envelope(&refused);
            assert_eq!(code, "toolset.first_invoke_unavailable", "{message}");
            assert_eq!(message, crate::tools::common::FIRST_INVOKE_UNAVAILABLE_TEXT);
            let approvals = server
                .resolve_approval_dir()
                .unwrap()
                .join(format!("{name}.toml"));
            assert!(!approvals.exists(), "no approval is queued");
            assert_eq!(
                stellar_agent_test_support::rpc_request_count(&rpc, "sendTransaction").await,
                0
            );
            record_first_invoke_grant(
                name,
                &stellar_agent_core::approval::fixtures::approval_nonce(),
                TOOLSET,
                INSTALL,
                "1.0.0",
                &"0".repeat(64),
                "sign-payment",
                envelope.destination(),
                "XLM",
                1,
                i64::MAX,
                &process_uid_for_attestation().unwrap(),
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                &crate::tools::common::load_attestation_key(server.security_profile()).unwrap(),
                &AttestationBinding::new(name, chain),
                Some(grants),
            )
            .unwrap();
            for (index, toolset) in [toolset_first, !toolset_first].into_iter().enumerate() {
                let answer = if toolset {
                    toolset_commit().await
                } else {
                    server
                        .call_stellar_pay_commit(serde_json::from_value(args.clone()).unwrap())
                        .await
                };
                let answer = wire(&answer.unwrap());
                assert_eq!(answer["ok"], true, "{toolset}: {answer}");
                assert_eq!(
                    answer["data"]["status"] == "replayed",
                    index == 1,
                    "{answer}"
                );
                assert_pre_exposure_ledger(&server);
                assert_eq!(
                    stellar_agent_test_support::rpc_request_count(&rpc, "sendTransaction").await,
                    1
                );
            }
        }
    }

    /// The arguments of the payment of [`protected_testnet_server`].
    fn payment_args(
        envelope: &stellar_agent_test_support::SignedTestEnvelope,
    ) -> serde_json::Value {
        serde_json::json!({
            "chain_id": "stellar:testnet", "source": envelope.source(), "asset": "native",
            "destination": envelope.destination(), "amount_in_stroops": "17",
        })
    }

    /// The fee every case of [`classic_case`] asks for, above the fixture's
    /// default of 100 stroops.
    const CLASSIC_FEE_STROOPS: u32 = 200;

    /// One classic verb: the arguments of its calls, one changed lasting
    /// argument, and the approval kind, memo and operation they lead to.
    struct ClassicCase {
        args: serde_json::Value,
        changed: (&'static str, serde_json::Value),
        kind: stellar_agent_core::approval::witness::ApprovedKind,
        memo: stellar_xdr::Memo,
        operation: stellar_xdr::OperationBody,
    }

    fn classic_case(
        tool: &str,
        envelope: &stellar_agent_test_support::SignedTestEnvelope,
    ) -> ClassicCase {
        use serde_json::json;
        use stellar_agent_core::approval::protected_fixtures::{
            ALLOWED_DESTINATION, TRUSTLINE_ISSUER,
        };
        use stellar_agent_core::approval::witness::ApprovedKind;
        use stellar_xdr::{
            AlphaNum4, Asset, AssetCode4, ChangeTrustAsset, ChangeTrustOp, ClaimClaimableBalanceOp,
            ClaimableBalanceId, CreateAccountOp, Hash, Memo, OperationBody, PaymentOp,
        };
        let source = json!(envelope.source());
        let (overrides, changed, kind, memo, operation) = match tool {
            "stellar_pay" => (
                vec![("memo_text", json!("invoice 17"))],
                ("amount_in_stroops", json!("18")),
                ApprovedKind::Payment,
                Memo::Text("invoice 17".try_into().unwrap()),
                OperationBody::Payment(PaymentOp {
                    destination: envelope.destination().parse().unwrap(),
                    asset: Asset::Native,
                    amount: 17,
                }),
            ),
            "stellar_create_account" => (
                vec![
                    ("source", source),
                    ("destination", json!(ALLOWED_DESTINATION)),
                ],
                ("starting_balance", json!("2 XLM")),
                ApprovedKind::Payment,
                Memo::None,
                OperationBody::CreateAccount(CreateAccountOp {
                    destination: ALLOWED_DESTINATION.parse().unwrap(),
                    starting_balance: 10_000_000,
                }),
            ),
            "stellar_trustline" => (
                vec![
                    ("from", source),
                    ("asset", json!(format!("USD:{TRUSTLINE_ISSUER}"))),
                    ("limit_stroops", json!("10")),
                ],
                (
                    "from",
                    json!(
                        stellar_agent_test_support::signed_envelope::account_id_for_seed([9; 32])
                    ),
                ),
                ApprovedKind::Trustline,
                Memo::None,
                OperationBody::ChangeTrust(ChangeTrustOp {
                    line: ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
                        asset_code: AssetCode4(*b"USD\0"),
                        issuer: TRUSTLINE_ISSUER.parse().unwrap(),
                    }),
                    limit: 10,
                }),
            ),
            "stellar_claim" => (
                vec![("source_account", source)],
                ("balance_id", json!("cd".repeat(32))),
                ApprovedKind::Claim,
                Memo::None,
                OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp {
                    balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([7; 32])),
                }),
            ),
            _ => panic!("{tool} is no classic verb"),
        };
        let mut args = if tool == "stellar_pay" {
            payment_args(envelope)
        } else {
            crate::tools::mainnet_entry_refusal_tests::startup_write_cases("stellar:testnet")
                .into_iter()
                .find(|(name, _)| *name == tool)
                .unwrap()
                .1
        };
        args["business_id"] = tool.into();
        args["fee"] = CLASSIC_FEE_STROOPS.to_string().into();
        for (field, value) in overrides {
            args[field] = value;
        }
        ClassicCase {
            args,
            changed,
            kind,
            memo,
            operation,
        }
    }

    /// Prepares `tool`. The trustline's issuer has clawback enabled, so its
    /// preparation first needs the owner's presence-backed opt-in, which a
    /// repeat does not request twice.
    async fn prepare_classic(
        server: &crate::server::WalletServer,
        tool: &str,
        args: &serde_json::Value,
    ) -> serde_json::Value {
        use crate::tools::common::tests::{attest_with, repeated_opt_in_request};
        use crate::tools::mainnet_entry_refusal_tests::call_direct;
        use crate::tools::x402_create_payment::approval_tests::value;
        let mut prepared = call_direct(server, tool, args.clone()).await;
        if tool == "stellar_trustline" {
            let again = call_direct(server, tool, args.clone()).await;
            let opt_in = repeated_opt_in_request(server, &prepared, &again);
            attest_with(server, &opt_in, "stellar:testnet", true);
            prepared = call_direct(server, tool, args.clone()).await;
            assert_eq!(
                value(&prepared)["ok"],
                true,
                "the opt-in counts under the current signed policy: {prepared:?}"
            );
        }
        value(&prepared)
    }

    /// The signed envelope `xdr` carries the source, memo, operation and fee
    /// of `case`, the sequence `sequence` and the deadline `deadline_secs`.
    fn assert_sent_as_approved(
        xdr: &str,
        case: &ClassicCase,
        source: &str,
        sequence: i64,
        deadline_secs: u64,
        context: &str,
    ) {
        let sent = crate::tools::common::tests::sent_transaction(xdr);
        assert_eq!(sent.source_account, source.parse().unwrap(), "{context}");
        assert_eq!(sent.memo, case.memo, "{context}");
        assert_eq!(
            sent.operations.to_vec(),
            [stellar_xdr::Operation {
                source_account: None,
                body: case.operation.clone(),
            }],
            "{context}"
        );
        assert_eq!(sent.fee, CLASSIC_FEE_STROOPS, "{context}");
        assert_eq!(sent.seq_num.0, sequence, "{context}");
        assert_eq!(
            crate::tools::common::tests::sent_deadline(xdr),
            deadline_secs,
            "{context}"
        );
    }

    /// Each classic verb on a protected testnet profile binds its approval to
    /// the stored intent and spends it on one send; a repeat answers from the
    /// record. The commit by business id comes 200 seconds after the
    /// preparation, past the deadline of the prepared envelope, and after the
    /// source sequence rose by five. It refuses a changed argument, then
    /// sends the approved terms with the next sequence and a fresh deadline.
    /// The commit with the prepared envelope stays inside that deadline.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn protected_testnet_classic_commits_consume_consent_once() {
        use crate::tools::common::tests::{
            FrozenInstant, assert_approval_binds_intent, attest_with,
            classic_floor_fixture::ACCOUNT_SEQUENCE, stored_intent,
        };
        use crate::tools::mainnet_entry_refusal_tests::call_direct;
        use crate::tools::x402_create_payment::approval_tests::value;
        use stellar_agent_core::approval::PendingApprovalStore;
        use stellar_agent_network::policy_state::{
            ApprovalState, ApprovalStatus, BusinessId, OperationState, OperationStatus,
        };
        use stellar_agent_test_support::{rpc_requests, sent_envelopes};

        for (tool, payment_rule) in [
            ("stellar_pay", PaymentRule::RequireApproval),
            ("stellar_pay", PaymentRule::ApprovalAbove),
            ("stellar_claim", PaymentRule::RequireApproval),
            ("stellar_create_account", PaymentRule::RequireApproval),
            ("stellar_trustline", PaymentRule::RequireApproval),
        ] {
            let commit = format!("{tool}_commit");
            for by_envelope in [false, true] {
                let context = format!("{tool} {payment_rule:?} envelope={by_envelope}");
                stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("operator");
                let prepared_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
                let clock = FrozenInstant::at(prepared_ms);
                let (server, fixture, rpc, envelope, source_sequence) =
                    protected_testnet_server("operator", &[tool, &commit], payment_rule, false)
                        .await;
                let case = classic_case(tool, &envelope);
                let prepared = prepare_classic(&server, tool, &case.args).await;
                let data = &prepared["data"];
                let operation =
                    OperationStatus::new(&server.window_store, server.security_profile())
                        .view(&BusinessId::parse(tool).unwrap())
                        .unwrap()
                        .unwrap_or_else(|| panic!("{context}: no stored operation: {prepared}"));
                assert_eq!(
                    operation.state,
                    OperationState::AwaitingApproval,
                    "{context}"
                );
                let nonce = data["approval"]["approval_nonce"].as_str().unwrap();
                let approvals =
                    ApprovalStatus::new(&server.window_store, server.security_profile());
                let approval = || {
                    approvals
                        .find_by_operation(operation.operation_id)
                        .unwrap()
                        .unwrap()
                        .record
                };
                let pending = approval();
                assert_eq!(pending.state, ApprovalState::Pending, "{context}");
                let intent = stored_intent(&server, &case.args);
                assert_approval_binds_intent(
                    &operation, &intent, &pending, case.kind, nonce, &context,
                );
                assert_eq!(
                    intent.base().fee_bound_stroops(),
                    CLASSIC_FEE_STROOPS,
                    "{context}"
                );
                let entry = PendingApprovalStore::open(fixture.store_path())
                    .unwrap()
                    .get(nonce)
                    .unwrap()
                    .clone();
                let mut args = case.args.clone();
                args["approval_nonce"] = nonce.into();
                attest_with(&server, &entry, "stellar:testnet", true);
                let mut committed_ms = prepared_ms;
                if by_envelope {
                    for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
                        assert!(!data[field].is_null(), "{context}: missing {field}");
                        args[field] = data[field].clone();
                    }
                } else {
                    committed_ms += 200_000;
                    clock.set(committed_ms);
                    source_sequence.fetch_add(5, std::sync::atomic::Ordering::SeqCst);
                    let mut changed = args.clone();
                    let (field, other) = &case.changed;
                    changed[*field] = other.clone();
                    let refused = value(&call_direct(&server, &commit, changed).await);
                    assert_eq!(
                        refused["error"]["code"], "operation.business_id_conflict",
                        "{context} {field}: {refused}"
                    );
                }
                assert_eq!(
                    sent_envelopes(&rpc_requests(&rpc).await).count(),
                    0,
                    "{context}"
                );

                let answer = value(&call_direct(&server, &commit, args.clone()).await);
                assert_eq!(
                    approval().state,
                    ApprovalState::Consumed,
                    "{context}: {answer}"
                );
                assert_eq!(answer["ok"], true, "{context}: {answer}");
                assert_pre_exposure_ledger(&server);
                let requests = rpc_requests(&rpc).await;
                let sent: Vec<_> = sent_envelopes(&requests).collect();
                assert_eq!(sent.len(), 1, "{context}");
                assert_sent_as_approved(
                    sent[0],
                    &case,
                    envelope.source(),
                    ACCOUNT_SEQUENCE + if by_envelope { 1 } else { 6 },
                    committed_ms / 1_000 + 120,
                    &context,
                );

                let repeat = value(&call_direct(&server, &commit, args).await);
                assert_eq!(repeat["data"]["status"], "replayed", "{context}: {repeat}");
                assert_eq!(
                    sent_envelopes(&rpc_requests(&rpc).await).count(),
                    1,
                    "{context}"
                );
            }
        }
    }

    /// A protected testnet payment to a C address signs the approved
    /// transaction with only another sequence and deadline. After the
    /// preparation the primary reports other fees, and no route simulates or
    /// asks for fee statistics again, also when the wallet chose the fee.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn contract_payment_signs_the_approved_bytes() {
        use crate::tools::common::tests::{
            FrozenInstant, attest_with,
            classic_floor_fixture::{ACCOUNT_SEQUENCE, SAC_RESOURCE_FEE},
        };
        use crate::tools::mainnet_entry_refusal_tests::call_direct;
        use crate::tools::x402_create_payment::approval_tests::value;
        use stellar_agent_core::approval::{ApprovalKind, PendingApprovalStore};
        use stellar_agent_test_support::{
            rpc_requests, sent_envelopes, xdr_fixtures::sac_payment_answer,
        };
        use stellar_xdr::{Limits, Preconditions, ReadXdr as _, TransactionEnvelope};

        let transaction = |xdr: &str| {
            let TransactionEnvelope::Tx(envelope) =
                TransactionEnvelope::from_xdr_base64(xdr, Limits::none()).unwrap()
            else {
                panic!("a V1 envelope");
            };
            envelope
        };
        for fee in [None, Some("auto"), Some("200")] {
            for by_envelope in [false, true] {
                let context = format!("fee {fee:?}, envelope {by_envelope}");
                stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("operator");
                let prepared_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
                let clock = FrozenInstant::at(prepared_ms);
                let (server, fixture, rpc, envelope, source_sequence) = protected_testnet_server(
                    "operator",
                    &["stellar_pay", "stellar_pay_commit"],
                    PaymentRule::RequireApproval,
                    true,
                )
                .await;
                let mut args = payment_args(&envelope);
                args["destination"] = CONTRACT_RECIPIENT.to_string().as_str().into();
                args["business_id"] = "contract-approved-bytes".into();
                if let Some(fee) = fee {
                    args["fee"] = fee.into();
                }
                let prepared = value(&call_direct(&server, "stellar_pay", args.clone()).await);
                assert_eq!(prepared["ok"], true, "{context}: {prepared}");
                let data = &prepared["data"];
                let approved_xdr = data["envelope_xdr"].as_str().unwrap();
                let approved = transaction(approved_xdr);
                let bid = if fee == Some("200") { 200 } else { 100 };
                assert_eq!(approved.tx.fee, SAC_RESOURCE_FEE + bid, "{context}");
                let summary = &data["approval"]["summary"];
                for (field, stroops) in [
                    ("simulated_fee_stroops", SAC_RESOURCE_FEE + bid),
                    ("inclusion_bid_stroops", bid),
                    ("resource_fee_stroops", SAC_RESOURCE_FEE),
                    ("total_fee_cap_stroops", CONTRACT_FEE_CAP),
                ] {
                    assert_eq!(summary[field], stroops.to_string(), "{context}: {field}");
                }
                let nonce = data["approval"]["approval_nonce"].as_str().unwrap();
                let entry = PendingApprovalStore::open(fixture.store_path())
                    .unwrap()
                    .get(nonce)
                    .unwrap()
                    .clone();
                let ApprovalKind::PaymentSimulated {
                    envelope_xdr_b64, ..
                } = &entry.kind
                else {
                    panic!("{context}: a payment approval");
                };
                assert_eq!(envelope_xdr_b64, approved_xdr, "{context}: stored entry");
                args["approval_nonce"] = nonce.into();
                attest_with(&server, &entry, "stellar:testnet", true);
                let mut committed_ms = prepared_ms;
                if by_envelope {
                    for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
                        args[field] = data[field].clone();
                    }
                } else {
                    committed_ms += 200_000;
                    clock.set(committed_ms);
                    source_sequence.fetch_add(5, std::sync::atomic::Ordering::SeqCst);
                }
                wiremock::Mock::given(|request: &wiremock::Request| {
                    let body: serde_json::Value = request.body_json().unwrap();
                    body["method"] == "simulateTransaction" || body["method"] == "getFeeStats"
                })
                .respond_with(|request: &wiremock::Request| {
                    let body: serde_json::Value = request.body_json().unwrap();
                    let result = sac_payment_answer(
                        body["method"].as_str().unwrap(),
                        &body,
                        SAC_RESOURCE_FEE + 1,
                        2000,
                    );
                    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0", "id": body["id"], "result": result
                    }))
                })
                .with_priority(1)
                .expect(0)
                .named("a new simulation or new fee statistics after the approval")
                .mount(&rpc)
                .await;

                let answer = value(&call_direct(&server, "stellar_pay_commit", args).await);
                assert_eq!(answer["ok"], true, "{context}: {answer}");
                let requests = rpc_requests(&rpc).await;
                let sent: Vec<_> = sent_envelopes(&requests).collect();
                assert_eq!(sent.len(), 1, "{context}");
                let sent = transaction(sent[0]);
                assert_eq!(sent.signatures.len(), 1, "{context}");
                let mut expected = approved.tx;
                expected.seq_num.0 = ACCOUNT_SEQUENCE + if by_envelope { 1 } else { 6 };
                let Preconditions::Time(bounds) = &mut expected.cond else {
                    panic!("{context}: time bounds");
                };
                bounds.max_time.0 = committed_ms / 1_000 + 120;
                assert_eq!(sent.tx, expected, "{context}");
            }
        }
    }

    /// A profile under `dir` whose window key and audit chain key live in the
    /// keyring mock, with its window and receipt stores.
    struct DrainFixture {
        _dir: tempfile::TempDir,
        profile: Profile,
        name: String,
        window: PersistedWindowStore,
        receipts: ReceiptStore,
    }

    fn drain_fixture(name: &str) -> DrainFixture {
        use base64::Engine as _;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::builder_testnet(name, "acct", "nonce", name).build();
        profile.audit_log_path = dir.path().join("audit").join("log.jsonl");
        profile.policy_window_state_key_id =
            stellar_agent_core::profile::schema::KeyringEntryRef::default_policy_window_state_key(
                name,
            );
        let coordinate = &profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x52; 32]))
            .unwrap();
        let window = PersistedWindowStore::at_path(dir.path().join(format!("{name}.window")));
        let receipts = ReceiptStore::open_at(dir.path(), name).unwrap();
        DrainFixture {
            _dir: dir,
            profile,
            name: name.to_owned(),
            window,
            receipts,
        }
    }

    impl DrainFixture {
        /// Acquires the profile's bound keyed writer, as every value verb
        /// acquires it.
        fn acquire(&self) -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
            crate::tools::value_audit::require_value_audit_writer(
                &self.profile,
                &self.name,
                stellar_agent_core::audit_log::BindingCheck::Enforce,
            )
        }

        fn writer(&self) -> Arc<Mutex<AuditWriter>> {
            self.acquire().unwrap()
        }

        /// A sent submission `id` whose receipt reads `status`.
        fn receipt(&self, id: &str, status: Option<ReceiptStatus>) {
            self.receipts
                .try_begin(id, id, "GSOURCE", 7, 0, 1_000)
                .unwrap();
            self.receipts.mark_submitted(id).unwrap();
            match status {
                None | Some(ReceiptStatus::Pending) => {}
                Some(ReceiptStatus::Ambiguous) => self
                    .receipts
                    .finalize_released(
                        id,
                        stellar_agent_core::profile::receipt::ReleaseEvidence::TimeBoundPassed,
                    )
                    .unwrap(),
                Some(ReceiptStatus::ClearedByOperator) => {
                    self.receipts
                        .finalize_released(
                            id,
                            stellar_agent_core::profile::receipt::ReleaseEvidence::SequenceConsumed,
                        )
                        .unwrap();
                    self.receipts.clear_by_operator(id).unwrap();
                }
                Some(ReceiptStatus::Reorged) => {
                    self.receipts
                        .finalize(id, ReceiptStatus::Success, Some(5))
                        .unwrap();
                    self.receipts.finalize_reorged(id).unwrap();
                }
                Some(other) => self.receipts.finalize(id, other, Some(5)).unwrap(),
            }
        }

        /// Commits the accounting expiry of a bounded hold whose horizon has
        /// passed, through an ordinary reconciliation pass, and returns its
        /// decision identifier.
        async fn committed_expiry(&self, id: &str) -> String {
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let since = now - stellar_agent_network::policy_state::RECONCILE_MIN_AGE_MS;
            let hold = stellar_agent_network::policy_state::SubmissionHold {
                destinations: Default::default(),
                chain_scope: stellar_agent_network::policy_state::ChainScope::for_chain(
                    self.profile.chain_id,
                ),
                id: id.to_owned(),
                tx_hash: id.to_owned(),
                source: "GSOURCE".to_owned(),
                sequence: 7,
                max_time: now / 1_000 - 61,
                pending_since_ms: since,
                submission_ledger: 1_000,
                submission_anchor: None,
                operator_required: false,
            };
            let entry = WindowEntry::new(
                StateKey::new(&self.name, 1, "native", 60),
                since,
                300,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1m".to_owned(),
                    max_stroops: 1_000_000,
                },
            );
            self.window
                .record_pending(&self.profile, &[entry], &hold)
                .unwrap();
            let client =
                stellar_agent_network::StellarRpcClient::new("http://127.0.0.1:9").unwrap();
            let report = self
                .window
                .reconcile_due(&self.profile, &client, None, now, 4)
                .await
                .unwrap();
            assert_eq!(report.rpc_calls, 0, "local expiry asks no endpoint");
            let [settled] = report.settled.as_slice() else {
                panic!("one committed expiry: {report:?}");
            };
            settled.decision_id.clone()
        }

        /// Every row of the active audit file.
        fn rows(&self) -> Vec<serde_json::Value> {
            std::fs::read_to_string(&self.profile.audit_log_path)
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        fn rows_of(&self, kind: &str) -> usize {
            self.rows().iter().filter(|row| row["kind"] == kind).count()
        }
    }

    /// No receipt status selects an audit row: every receipt-only case,
    /// `Failed` included, leaves the log untouched and never acquires the
    /// writer. Delivery of an identifier the verified window state does not
    /// hold refuses before any append.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn no_receipt_status_selects_an_audit_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (label, status) in [
            ("success", Some(ReceiptStatus::Success)),
            (
                "failed",
                Some(ReceiptStatus::Failed {
                    code: "ledger.failed".to_owned(),
                }),
            ),
            ("ambiguous", Some(ReceiptStatus::Ambiguous)),
            ("pending", None),
            ("reorged", Some(ReceiptStatus::Reorged)),
            ("cleared", Some(ReceiptStatus::ClearedByOperator)),
        ] {
            let f = drain_fixture(&format!("row-kind-{label}"));
            f.receipt(&"ab".repeat(32), status);
            let report = stellar_agent_network::policy_state::drain_accounting_obligations(
                &f.window,
                &f.profile,
                &f.name,
                Some(&f.receipts),
                || panic!("{label}: no obligation acquires the writer"),
            )
            .unwrap();
            assert_eq!(report, DeliveryReport::default(), "{label}");
            assert!(f.rows().is_empty(), "{label}: {:?}", f.rows());
        }

        let f = drain_fixture("row-kind-unverifiable");
        let writer = f.writer();
        let before = std::fs::read(&f.profile.audit_log_path).ok();
        let error = stellar_agent_network::policy_state::deliver_accounting_expiry(
            &mut writer.lock().unwrap(),
            &f.window,
            &f.profile,
            &f.name,
            Some(&f.receipts),
            &"cd".repeat(32),
        )
        .unwrap_err();
        assert_eq!(error.code(), "submission.settlement_unverifiable");
        assert_eq!(std::fs::read(&f.profile.audit_log_path).ok(), before);
    }

    /// Receipt-only reconciliation leaves the pending row, with its witness,
    /// as the one row of the submission.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn pending_witness_survives_mcp_reconciliation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision};
        for (label, status) in [
            ("success", ReceiptStatus::Success),
            (
                "failed",
                ReceiptStatus::Failed {
                    code: "ledger.failed".to_owned(),
                },
            ),
        ] {
            let f = drain_fixture(&format!("witness-{label}"));
            let envelope = "ef".repeat(32);
            let witness = stellar_agent_core::audit_log::CrossCheckRecord {
                provider: "https://oracle.example".to_owned(),
                ledger: 123,
                inputs_digest: "09".repeat(32),
                kinds: vec![stellar_agent_core::cross_check::WitnessEntry::SourceAccount],
            };
            f.writer()
                .lock()
                .unwrap()
                .write_entry(AuditEntry::new_value_action_pending(
                    "stellar_pay_commit",
                    "stellar:testnet",
                    vec![],
                    &envelope,
                    "source",
                    7,
                    PolicyDecision::Allow,
                    Some(envelope.clone()),
                    None,
                    None,
                    "pending-request",
                    Some(witness.clone()),
                ))
                .unwrap();
            f.receipt(&envelope, Some(status));
            stellar_agent_network::policy_state::drain_accounting_obligations(
                &f.window,
                &f.profile,
                &f.name,
                Some(&f.receipts),
                || f.acquire(),
            )
            .unwrap();
            let rows: Vec<_> = f
                .rows()
                .into_iter()
                .filter(|row| row["envelope_hash"] == envelope.as_str())
                .collect();
            assert_eq!(rows.len(), 1, "{label}: {rows:?}");
            assert_eq!(rows[0]["kind"], "value_action_pending");
            assert_eq!(rows[0]["tool"], "stellar_pay_commit");
            assert_eq!(rows[0]["witness"], serde_json::to_value(&witness).unwrap());
        }
    }

    /// A forged tail past the writer's verified tip cannot acknowledge an
    /// authentic expiry: the integrity refusal appends nothing and leaves the
    /// expiry owed. A forged `Failed` receipt emits no outcome row.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_forged_tail_cannot_acknowledge_an_owed_expiry() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision};
        let f = drain_fixture("forged-tail");
        let envelope = "a1".repeat(32);
        let decision_id = f.committed_expiry(&envelope).await;
        f.writer()
            .lock()
            .unwrap()
            .write_entry(AuditEntry::new_value_action_pending(
                "stellar_pay_commit",
                "stellar:testnet",
                vec![],
                &envelope,
                "source",
                7,
                PolicyDecision::Allow,
                Some(envelope.clone()),
                None,
                None,
                "pending-request",
                None,
            ))
            .unwrap();
        f.receipts
            .finalize(
                &envelope,
                ReceiptStatus::Failed {
                    code: "ledger.failed".to_owned(),
                },
                Some(5),
            )
            .unwrap();
        let forged = f
            .window
            .accounting_expiry_event(&f.profile, &decision_id)
            .unwrap()
            .unwrap();
        stellar_agent_core::audit_log::test_helpers::append_forged_entry(
            &f.profile.audit_log_path,
            forged,
            |_| None,
        );
        let before = std::fs::read(&f.profile.audit_log_path).unwrap();

        let refused = stellar_agent_network::policy_state::drain_accounting_obligations(
            &f.window,
            &f.profile,
            &f.name,
            Some(&f.receipts),
            || f.acquire(),
        );
        assert_eq!(
            refused.map(|_| ()).unwrap_err().code(),
            "audit.tip_anchor_mismatch"
        );
        assert_eq!(std::fs::read(&f.profile.audit_log_path).unwrap(), before);
        assert_eq!(f.rows_of("value_action_failed"), 0);
        assert_eq!(
            f.window
                .owed_accounting_expiries(&f.profile)
                .unwrap()
                .unacknowledged,
            vec![decision_id],
            "the expiry stays owed"
        );
    }

    /// The dispatch-time drain delivers an obligation an earlier pass left,
    /// whatever the current pass did: completed, refused, or skipped for an
    /// unavailable clock or primary client.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn the_dispatch_drain_delivers_old_obligations_after_any_pass() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (label, pass) in [
            (
                "completed",
                ReconcilePass::Completed(ReconcileReport::default()),
            ),
            (
                "failed",
                ReconcilePass::Failed(
                    stellar_agent_network::policy_state::WindowStoreError::WriterLocked,
                ),
            ),
            ("clock", ReconcilePass::ClockUnavailable),
            ("client", ReconcilePass::ClientUnavailable),
        ] {
            let f = drain_fixture(&format!("dispatch-drain-{label}"));
            let envelope = "b2".repeat(32);
            let decision_id = f.committed_expiry(&envelope).await;
            let report = finish_reconciliation(
                &f.profile,
                &f.name,
                &f.window,
                Some(&f.receipts),
                &pass,
                || f.acquire(),
            )
            .unwrap();
            assert_eq!(
                (report.appended, report.acknowledged, report.projected),
                (1, 1, 1),
                "{label}: {report:?}"
            );
            let rows = f.rows();
            let expiries: Vec<_> = rows
                .iter()
                .filter(|row| row["kind"] == "submission_accounting_expired")
                .collect();
            assert_eq!(expiries.len(), 1, "{label}");
            assert_eq!(expiries[0]["decision_id"], decision_id.as_str());
            assert!(
                f.window
                    .owed_accounting_expiries(&f.profile)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                f.receipts
                    .get(&envelope)
                    .unwrap()
                    .unwrap()
                    .settlement_decision_id,
                Some(decision_id)
            );
        }
    }

    #[test]
    fn checked_classic_cleanup_tracks_signing_stage() {
        use stellar_agent_network::checked::resolve::InvalidationStage as S;
        let unavailable =
            WalletError::Auth(stellar_agent_core::error::AuthError::SignerKeyMismatch {
                what: "the expected signing account",
                expected: "expected".to_owned(),
                got: "missing".to_owned(),
            });
        assert!(matches!(
            sign_failure_stage(&unavailable),
            S::SignerUnavailable
        ));
        let refused = WalletError::from(
            stellar_agent_core::error::NetworkError::ProtectedAuthorizationRefused,
        );
        assert!(matches!(sign_failure_stage(&refused), S::SignRefused));
    }
}
