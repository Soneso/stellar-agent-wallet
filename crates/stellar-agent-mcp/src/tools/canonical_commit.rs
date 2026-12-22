//! The commit of a canonical classic operation.
//!
//! A canonical preparation stores the lasting intent under its business id.
//! The commit looks the id up, rebuilds the envelope from the stored intent
//! with a fresh sequence, deadline and oracle witness at the prepared
//! envelope's fee per operation, and signs under the authority of the stored
//! record: its approval record or a fresh policy decision. The deadline is
//! the earlier of 120 seconds after the rebuild and the last whole second
//! strictly before the authority's end, which for a successor is also
//! bounded by the record's execution end. Toolset commits also retain the
//! original invocation proof and clip the deadline to the grant's end.
//! Direct commits need no process nonce and can continue after a restart.

use rmcp::model::{CallToolResult, Content};
use serde_json::{Value, json};
use stellar_agent_core::approval::ClassicIntent;
use stellar_agent_core::audit_log::ValueLegRecord;
use stellar_agent_core::policy::v1::AccountIdentityView;
use stellar_agent_core::profile::receipt::DestinationFields;
use stellar_agent_network::cross_check::{AccountObservation, ClassicInputs};
use stellar_agent_network::fees::ClassicFeeChoice;
use stellar_agent_network::mainnet::MainnetConsumer;
use stellar_agent_network::policy_state::{BusinessId, FloorSource, OperationHandle};

use crate::server::{ClassicWriteGuard, WalletServer};
use crate::tools::common::{DispatchOutcome, SuppliedProof, ledger_err_result};

/// A canonical operation a commit continues, with its validated stored intent.
#[derive(Debug)]
pub(super) struct CanonicalTarget {
    /// The business id the commit named, which the result echoes.
    pub(super) business_id: BusinessId,
    /// The operation the commit begins its next attempt for.
    pub(super) handle: OperationHandle,
    /// The stored intent the envelope is rebuilt from.
    pub(super) intent: ClassicIntent,
}

/// The facts of one tool's canonical commit.
pub(super) struct CanonicalCommit<'a> {
    /// The mainnet consumer the signing runs under.
    pub(super) consumer: MainnetConsumer,
    /// The preparation tool, whose decision the commit's stricter one joins.
    pub(super) prepare_tool: &'static str,
    /// The commit tool.
    pub(super) commit_tool: &'static str,
    /// The call's chain id.
    pub(super) chain_id: &'a str,
    /// The call's approval proof.
    pub(super) proof: SuppliedProof,
    /// The oracle observations of the operation; the rebuild replaces the
    /// source observation with its own read.
    pub(super) witness_inputs: ClassicInputs,
    /// The account the policy's identity criteria read: a payment's
    /// destination base account; `None` for the other tools and for a
    /// destination that does not exist.
    pub(super) identity_view: Option<&'a dyn AccountIdentityView>,
    /// Whether the commit is a payment, whose audit legs record the SHA-256
    /// of the complete destination and whose result names the destination of
    /// the sent envelope.
    pub(super) payment: bool,
    /// The original invocation proof and verified grant for a toolset payment.
    pub(super) toolset: Option<ToolsetCommit<'a>>,
}

/// A toolset invocation's original proof, separate from its rebuilt candidate.
pub(super) struct ToolsetCommit<'a> {
    pub(super) context: super::pay::ToolsetPaymentContext,
    pub(super) envelope: &'a str,
    pub(super) nonce: &'a str,
    pub(super) expires_at_ms: u64,
}

/// The source observation a commit hands to the rebuild, which replaces it
/// with the account it reads.
pub(super) fn placeholder_source(intent: &ClassicIntent) -> AccountObservation {
    AccountObservation {
        account_id: intent.base().source().to_owned(),
        sequence: 0,
        native_balance: 0,
        subentry_count: 0,
        flags: None,
    }
}

/// Checks the clipped toolset candidate before any lease or nonce use.
fn check_toolset_candidate(
    envelope: &str,
    intent: &ClassicIntent,
    fee_cap: u32,
) -> Result<(), CallToolResult> {
    use stellar_agent_network::mainnet::canonical::{
        CanonicalCheck, CanonicalRefusal, match_envelope,
    };
    let now_ms =
        stellar_agent_network::clock::now_ms().map_err(|error| ledger_err_result(&error))?;
    match_envelope(
        envelope,
        &CanonicalCheck {
            intent,
            fee_cap_stroops: fee_cap,
            now_ms,
            claim_entry: None,
        },
    )
    .map(|_| ())
    .map_err(|error| {
        let precondition = match error {
            CanonicalRefusal::Deadline(reason) => reason,
            _ => stellar_agent_network::mainnet::MainnetPrecondition::IntentDivergence,
        };
        ledger_err_result(
            &stellar_agent_network::mainnet::MainnetAuthorizationError::Refused(precondition)
                .report("canonical_commit"),
        )
    })
}

impl WalletServer {
    /// The primary client, once its endpoint proved to serve the profile's
    /// network, and the canonical operation a commit under `business_id`
    /// continues: [`WalletServer::canonical_commit_target`] after the probe,
    /// as the envelope route looks its record up after the probe.
    ///
    /// # Errors
    ///
    /// The call's whole answer: the client and probe refusals, and the
    /// lookup's.
    pub(super) async fn canonical_entry(
        &self,
        guard: &ClassicWriteGuard<'_>,
        business_id: BusinessId,
        source: &str,
        kind: stellar_agent_network::policy_state::OperationKind,
        matches_compacted: impl FnOnce([u8; 32]) -> bool,
        matches: impl FnOnce(&ClassicIntent) -> bool,
    ) -> Result<
        (
            stellar_agent_network::StellarRpcClient,
            CanonicalTarget,
            tokio::time::Instant,
        ),
        Result<CallToolResult, rmcp::ErrorData>,
    > {
        let client = match self.write_primary_client() {
            Ok(client) => client,
            Err(error) => return Err(crate::tools::common::rpc_client_failure(&error)),
        };
        let deadline = stellar_agent_network::operational::readiness_deadline();
        if let Err(error) = self.probe_write_endpoint(&client, deadline).await {
            return Err(Ok(crate::tools::common::endpoint_refusal_result(&error)));
        }
        let target = self
            .canonical_commit_target(
                guard.policy,
                business_id,
                source,
                kind,
                matches_compacted,
                matches,
            )
            .map_err(Ok)?;
        // Enforce primary operational readiness after replay lookup and before
        // any execution account or ancillary reads on this commit.
        if let Err(error) = self.check_write_endpoint_ready(&client, deadline).await {
            return Err(Ok(crate::tools::common::endpoint_refusal_result(&error)));
        }
        Ok((client, target, deadline))
    }

    /// Commits `target` under `guard` through `client`, the endpoint the
    /// call probed.
    ///
    /// The envelope is rebuilt from the stored intent. The fee per operation
    /// is the one of the prepared envelope the record stores; a fee above the
    /// current caps refuses as on the envelope route, and the refusals of the
    /// fee check and of the rebuild name the envelope as the fee's source. The
    /// policy gate evaluates the rebuilt envelope's arguments with the source
    /// read before the rebuild, which requests a trustline intent's trustline
    /// as the envelope route does, and a payment's destination view. A matched
    /// balance floor on the commit, preparation, or applicable outer toolset
    /// rule supplies one observed source view to those evaluations; the
    /// stricter of the commit's, preparation's and applicable outer toolset
    /// decisions governs. A
    /// proof must be the consent to the stored intent. The signed deadline is
    /// the earlier of 120 seconds after the rebuild and the last whole second
    /// strictly before the authority's end, which for a successor is also
    /// bounded by the record's execution end and any verified toolset grant.
    /// The authorization is minted
    /// inside the attempt's begin.
    ///
    /// # Errors
    ///
    /// The call's whole answer as a tool result: the rebuild's endpoint, fee
    /// and oracle refusals, the policy and authority refusals, and the
    /// submission's refusals. After the preceding restriction, source and fee
    /// checks pass, a rebuilt field differing from stored intent renders
    /// `simulation.divergence`.
    pub(super) async fn canonical_commit(
        &self,
        guard: &ClassicWriteGuard<'_>,
        client: &stellar_agent_network::StellarRpcClient,
        target: &CanonicalTarget,
        readiness_deadline: tokio::time::Instant,
        commit: CanonicalCommit<'_>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        use crate::server::WriteContext;
        match guard.context() {
            WriteContext::Mainnet(context) => {
                self.canonical_commit_on(guard, context, client, target, readiness_deadline, commit)
                    .await
            }
            WriteContext::Testnet(context) => {
                self.canonical_commit_on(guard, context, client, target, readiness_deadline, commit)
                    .await
            }
        }
    }

    async fn canonical_commit_on<C: stellar_agent_network::CheckedChain>(
        &self,
        guard: &ClassicWriteGuard<'_>,
        context: &stellar_agent_network::CheckedWriteContext<C>,
        client: &stellar_agent_network::StellarRpcClient,
        target: &CanonicalTarget,
        readiness_deadline: tokio::time::Instant,
        mut commit: CanonicalCommit<'_>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let profile = self.security_profile();
        let intent = &target.intent;
        // The rebuild pays the fee per operation of the prepared envelope the
        // record stores, which the current caps still bound as on the
        // envelope route.
        let prepared_fee = match stellar_agent_network::operation_entry::envelope_facts(
            target.handle.envelope_xdr().unwrap_or_default(),
        ) {
            Ok(facts) => facts.fee_per_op_stroops,
            Err(error) => return Ok(ledger_err_result(&error)),
        };
        if let Err(error) =
            self.check_write_fee(prepared_fee, stellar_agent_core::error::FeeSource::Envelope)
        {
            return Ok(ledger_err_result(&error));
        }
        let fee_cap = match stellar_agent_network::operation_entry::fee_bound(
            profile.classic_max_fee_per_op_stroops,
            self.signed_classic_fee_cap(),
            ClassicFeeChoice::ProfileDefault,
        ) {
            Ok(cap) => cap,
            Err(error) => return Ok(ledger_err_result(&error)),
        };
        // A trustline intent requests its trustline in every source read, so
        // the gate counts no reserve for one the account already holds.
        let requested = match intent.payload() {
            stellar_agent_core::approval::IntentPayload::Trustline { issuer, code, .. } => {
                stellar_agent_network::Asset::trustline_request(code, issuer)
            }
            _ => Vec::new(),
        };
        // The rebuild reads the source once the endpoint shows the sequence
        // this process last confirmed for it, as the envelope route reads it.
        // Policy uses this read unless a matched floor supplies another observed view.
        let report =
            match stellar_agent_network::operational::operational_check(client, readiness_deadline)
                .await
            {
                Ok(report) => report,
                Err(error) => return Ok(crate::tools::common::endpoint_refusal_result(&error)),
            };
        let source_view = match crate::sequence_floor::fetch_account_with_sequence_catchup_within(
            &self.sequence_floor,
            client,
            intent.base().source(),
            &requested,
            readiness_deadline,
        )
        .await
        {
            Ok(view) => view,
            Err(error) => return Ok(crate::tools::common::endpoint_refusal_result(&error)),
        };
        let thresholds = self.mainnet_thresholds(context.profile());
        let rebuild_request = stellar_agent_network::operation_entry::CanonicalRebuildRequest {
            policy: guard.policy,
            client,
            deadline: readiness_deadline,
            intent: target.handle.intent(),
            fee_choice: ClassicFeeChoice::ProfileDefault,
            default_fee_per_op_stroops: prepared_fee,
            default_fee_source: stellar_agent_core::error::FeeSource::Envelope,
            fee_cap_stroops: fee_cap,
            witness_inputs: commit.witness_inputs.clone(),
            thresholds: &thresholds,
            tool: commit.commit_tool,
            authority_end_ms: u64::MAX,
        };
        let rebuilt = match stellar_agent_network::operation_entry::build_canonical_provisional(
            context,
            &rebuild_request,
            source_view.clone(),
            report,
        )
        .await
        {
            Ok(rebuilt) => rebuilt,
            Err(error) => return Ok(crate::tools::common::endpoint_refusal_result(&error)),
        };
        let envelope = rebuilt.unsigned_envelope_b64();
        // The builder's output decodes; the gate reads its arguments.
        let mut args = stellar_agent_core::envelope_decode::decode_authoritative_args(
            envelope,
            commit.commit_tool,
        )
        .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;
        args["chain_id"] = serde_json::Value::String(commit.chain_id.to_owned());
        let mut floor_tools = vec![commit.commit_tool, commit.prepare_tool];
        if commit.toolset.is_some() {
            floor_tools.push("stellar_toolset_invoke");
        }
        let floor = match self
            .classic_floor_source_requesting(
                client,
                &rebuilt.account().account_id,
                &requested,
                &floor_tools,
            )
            .await
        {
            Ok(floor) => floor,
            Err(error) => return error.into_result(),
        };
        let adapter = crate::policy_adapter::AccountViewAdapter::new(&source_view);
        let view = FloorSource::view_or(floor.as_ref(), &adapter);
        let identity_view = commit.identity_view;
        let outcome = match self
            .dispatch_gate_with_views(
                commit.commit_tool,
                &args,
                commit.chain_id,
                Some(view),
                identity_view,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return error.into_result(),
        };
        let outcome = match self
            .commit_governing_outcome(
                outcome,
                commit.prepare_tool,
                &args,
                commit.chain_id,
                Some(view),
                identity_view,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return error.into_result(),
        };
        let outcome = match commit.toolset.as_mut() {
            Some(toolset) => match self
                .toolset_governing_outcome(
                    outcome,
                    toolset.context.outer.take(),
                    &toolset.context.toolset,
                    &toolset.context.action,
                    &args,
                    commit.chain_id,
                    Some(view),
                    identity_view,
                )
                .await
            {
                Ok(outcome) => outcome,
                Err(error) => return error.into_result(),
            },
            None => outcome,
        };
        if let Some(toolset) = &commit.toolset
            && !(commit.proof.nonce.is_some() && commit.proof.attestation.is_some())
            && let DispatchOutcome::RequireApproval(approval) = &outcome
        {
            return self
                .queue_toolset_payment(
                    (toolset.envelope, toolset.nonce, toolset.expires_at_ms),
                    Some(target.handle.id()),
                    &outcome,
                    &approval.request,
                )
                .await;
        }
        let mut witness = None;
        let expected = stellar_agent_core::approval::witness::ApprovalExpectation {
            kind: intent.approved_kind(),
            subject: *intent.digest().as_bytes(),
        };
        let authority = match crate::tools::common::mainnet_authority(
            self,
            &outcome,
            expected,
            Some(intent),
            &commit.proof,
            Some(target.handle.id()),
            commit.commit_tool,
            &mut witness,
        )
        .await
        {
            Ok(authority) => authority,
            Err(refusal) => {
                return Ok(crate::tools::common::authority_refusal_result(
                    self, refusal,
                ));
            }
        };
        // The signed deadline is the earlier of 120 seconds after the rebuild
        // and the last whole second strictly before the authority's end: an
        // approval's execution end, or a policy decision's governing end. The
        // authority holds strictly before its end, and a ledger closing at
        // the deadline can include the transaction. A later deadline is
        // re-encoded under that end before the one witness.
        // A successor also stays inside the record's execution window, which
        // the first attempt's authority set.
        let authority_end_ms = match &authority {
            stellar_agent_network::mainnet::authority::MainnetAuthority::Approval(approval) => {
                approval.expires_at_ms()
            }
            stellar_agent_network::mainnet::authority::MainnetAuthority::Policy(policy) => {
                policy.governing_until_ms()
            }
        }
        .min(target.handle.execution_expires_at_ms().unwrap_or(u64::MAX))
        .min(commit.toolset.as_ref().map_or(u64::MAX, |toolset| {
            toolset.context.grant.expires_at_unix_ms()
        }));
        let rebuilt = match stellar_agent_network::operation_entry::finalize_canonical(
            context,
            &rebuild_request,
            rebuilt,
            authority_end_ms,
        )
        .await
        {
            Ok(rebuilt) => rebuilt,
            Err(error) => return Ok(crate::tools::common::endpoint_refusal_result(&error)),
        };
        let envelope = rebuilt.unsigned_envelope_b64.as_str();
        if commit.toolset.is_some()
            && let Err(result) = check_toolset_candidate(envelope, intent, fee_cap)
        {
            return Ok(result);
        }
        // Candidate mutations exercise final resolution after entry validation.
        #[cfg(any(test, feature = "test-helpers"))]
        let rebuilt = {
            let mut rebuilt = rebuilt;
            candidate_hook::apply(&mut rebuilt.unsigned_envelope_b64);
            rebuilt
        };
        let envelope = rebuilt.unsigned_envelope_b64.as_str();
        let effects = match &outcome {
            DispatchOutcome::Allow(allowed) => allowed.value_effects.clone(),
            DispatchOutcome::RequireApproval(approval) => approval.value_effects.clone(),
        };
        #[cfg(any(test, feature = "test-helpers"))]
        let effects = if commit.payment {
            super::pay::sized_effects_hook::take().or(effects)
        } else {
            effects
        };
        let legs = effects
            .as_ref()
            .map_or(&[][..], |effects| effects.legs())
            .iter()
            .map(|leg| {
                if commit.payment && leg.destination.is_some() {
                    ValueLegRecord::from_payment_leg(leg)
                } else {
                    Ok(leg.into())
                }
            })
            .collect::<Result<Vec<_>, _>>();
        let legs = match legs {
            Ok(legs) => legs,
            Err(error) => return Ok(ledger_err_result(&error)),
        };
        let (audit_writer, readiness) = match self.write_audit() {
            Ok(write) => write,
            Err(error) => return Ok(ledger_err_result(&error)),
        };
        let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
            Ok(now) => now,
            Err(error) => {
                return Ok(ledger_err_result(
                    &stellar_agent_core::error::WalletError::WalletState(
                        stellar_agent_core::error::WalletStateError::clock_error(&error),
                    ),
                ));
            }
        };
        // The lease spans original-proof consumption and the complete submission.
        // Audit readiness and the final clipped rebuild precede both steps.
        let (execution, restriction, nonce_id) = if let Some(toolset) = commit.toolset {
            let nonce = match stellar_agent_nonce::Nonce::from_base64(toolset.nonce) {
                Ok(nonce) => nonce,
                Err(_) => {
                    return Ok(super::common::commit_path_error_result(
                        "nonce parse failed",
                    ));
                }
            };
            let restriction = match self.lease_toolset_grant(&toolset.context, &args) {
                Ok(lease) => self.toolset_restriction(lease),
                Err(result) => return Ok(result),
            };
            let execution = match self.nonce_execution(Some(guard)) {
                Ok(execution) => execution,
                Err(result) => return Ok(result),
            };
            if let Err(error) = super::common::commit_envelope_and_verify_nonce_with_candidate(
                &self.nonce_mint,
                &self.replay_window,
                &nonce,
                toolset.envelope,
                toolset.expires_at_ms,
                commit.chain_id,
                commit.commit_tool,
                now_ms,
                Some(&restriction),
                Some((rebuilt.max_time_s, authority_end_ms)),
            )
            .await
            {
                return error.into_result();
            }
            if let Some(prepared) = self
                .prepared_payments
                .lock()
                .await
                .get_mut(&nonce.to_base64())
            {
                prepared.consumed = true;
            }
            (
                execution,
                Some(restriction),
                Some(super::common::nonce_id_prefix(&nonce)),
            )
        } else {
            match guard.execution() {
                Ok(guard) => (Some(guard), None, None),
                Err(result) => return Ok(result),
            }
        };
        let floor_hook = crate::sequence_floor::hook(&self.sequence_floor);
        let submitted = crate::tools::submission_record::sign_and_submit_classic(
            self,
            execution.as_ref(),
            Some(&authority),
            readiness,
            commit.consumer,
            client,
            envelope,
            intent.base().source(),
            crate::tools::submission_record::CommitRecord {
                policy_decision: outcome.audit_decision(),
                profile,
                profile_name: self.profile_name_for_approval(),
                tool: commit.commit_tool,
                chain_id: commit.chain_id.to_owned(),
                legs,
                engine: self.policy_engine.as_ref(),
                registry: &self.tool_registry,
                value_class: effects.map_or(
                    stellar_agent_core::policy::v1::ValueClass::ReadOnly,
                    stellar_agent_core::policy::v1::ValueClass::Value,
                ),
                audit: std::sync::Arc::clone(&audit_writer),
                nonce_id,
                approval_nonce: commit.proof.nonce.clone(),
                approval_dir: self.resolve_approval_dir().ok(),
                now_ms,
                provenance: outcome
                    .mainnet_decision()
                    .map(stellar_agent_core::mainnet::decision::MainnetDecision::provenance),
            },
            rebuilt.cross_check.witness(),
            Some(&floor_hook),
            Some(&target.handle),
            restriction,
        )
        .await;
        let result = match submitted {
            Ok(result) => result,
            Err(result) => return Ok(result),
        };
        let mut view = json!({
            "tx_hash": result.tx_hash,
            "ledger": result.ledger,
            "cross_check": rebuilt.cross_check.view(),
        });
        if commit.payment
            && let (Some(view), Ok(Value::Object(fields))) = (
                view.as_object_mut(),
                serde_json::to_value(DestinationFields(
                    stellar_agent_network::operation_entry::envelope_result_destinations(envelope),
                )),
            )
        {
            view.extend(fields);
        }
        crate::tools::business_entry::echo_business_id(&mut view, Some(&target.business_id));
        let json = stellar_agent_core::envelope::Envelope::ok(view)
            .to_json_pretty()
            .unwrap_or_else(|_| String::from("{}"));
        Ok(CallToolResult::success(vec![Content::text(json)]))
    }
}

#[cfg(any(test, feature = "test-helpers"))]
pub(super) mod candidate_hook {
    use std::sync::{Mutex, PoisonError};
    type Edit = fn(&mut String);
    pub(in crate::tools) static NEXT: Mutex<Option<Edit>> = Mutex::new(None);

    pub(super) fn apply(envelope: &mut String) {
        if let Some(edit) = NEXT.lock().unwrap_or_else(PoisonError::into_inner).take() {
            edit(envelope);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test fixtures and assertions")]
    use super::*;
    const NOW: u64 = 1_000_999;

    fn candidate(max_time: u64) -> (ClassicIntent, String) {
        use stellar_agent_core::approval::{IntentAsset, IntentPayload, MemoFact};
        use stellar_agent_network::operation_entry::{
            IntentBaseFacts, classic_intent, intent_envelope,
        };
        let source = stellar_agent_test_support::signed_envelope::account_id_for_seed([1; 32]);
        let destination = stellar_agent_test_support::signed_envelope::account_id_for_seed([2; 32]);
        let intent = classic_intent(
            IntentBaseFacts {
                chain_id: "stellar:mainnet",
                source: &source,
                policy_digest: [3; 32],
                signed_fee_cap: Some(500),
                profile_fee_cap: None,
                fee_choice: ClassicFeeChoice::ProfileDefault,
                memo: MemoFact::None,
            },
            IntentPayload::Pay {
                destination,
                asset: IntentAsset::Native,
                amount_stroops: 10,
            },
        )
        .unwrap();
        let envelope = intent_envelope(
            &intent,
            stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
            1,
            100,
            max_time,
        )
        .unwrap();
        (intent, envelope)
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    fn toolset_candidate_accepts_the_clipped_margin_plus_one_ms() {
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(NOW);
        let maximum = stellar_agent_network::operation_entry::canonical_max_time_s(NOW, 1_031_001);
        let (intent, envelope) = candidate(maximum);
        assert_eq!(maximum * 1000 - NOW, 30_001);
        assert!(check_toolset_candidate(&envelope, &intent, 500).is_ok());
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    fn toolset_candidate_clock_failure_is_a_business_refusal() {
        let (intent, envelope) = candidate(1_120);
        let _clock = stellar_agent_network::clock::set_clock_error_for_test();
        let result = check_toolset_candidate(&envelope, &intent, 500).unwrap_err();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "wallet.clock_error"
        );
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    fn toolset_candidate_deadline_refusal_logs_the_precondition() {
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(NOW + 1);
        let capture = stellar_agent_test_support::CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let (intent, envelope) = candidate(1_031);
        let result = check_toolset_candidate(&envelope, &intent, 500).unwrap_err();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "network.mainnet_authorization_refused"
        );
        let log = capture.captured_str();
        assert!(log.contains("deadline_within_margin"), "{log}");
        assert!(log.contains("canonical_commit"), "{log}");
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    fn toolset_candidate_mismatch_is_divergence() {
        use stellar_xdr::{
            Limits, Memo, MuxedAccount, OperationBody, ReadXdr, TransactionEnvelope, Uint256,
            WriteXdr,
        };
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(NOW);
        let (intent, envelope) = candidate(1_120);
        assert!(check_toolset_candidate(&envelope, &intent, 500).is_ok());
        for field in ["fee", "source", "amount", "destination", "memo"] {
            let mut changed =
                TransactionEnvelope::from_xdr_base64(&envelope, Limits::none()).unwrap();
            if let TransactionEnvelope::Tx(tx) = &mut changed {
                match field {
                    "fee" => tx.tx.fee = 501,
                    "source" => tx.tx.source_account = MuxedAccount::Ed25519(Uint256([9; 32])),
                    "memo" => tx.tx.memo = Memo::Id(42),
                    _ => {
                        let mut operations = tx.tx.operations.to_vec();
                        if let OperationBody::Payment(pay) = &mut operations[0].body {
                            if field == "amount" {
                                pay.amount += 1;
                            } else {
                                pay.destination = MuxedAccount::Ed25519(Uint256([9; 32]));
                            }
                        }
                        tx.tx.operations = operations.try_into().unwrap();
                    }
                }
            }
            let changed = changed.to_xdr_base64(Limits::none()).unwrap();
            let result = check_toolset_candidate(&changed, &intent, 500).unwrap_err();
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                "simulation.divergence",
                "{field}"
            );
        }
    }
}
