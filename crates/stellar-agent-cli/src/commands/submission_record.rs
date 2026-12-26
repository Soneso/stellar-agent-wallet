//! CLI policy loading and output for durable submissions.
//!
//! The network submission flow owns ordinary recording and reconciliation.
//! Standard testnet records primary success on the receipt. Protected
//! receipts stay pending until checked recovery projects the outcome.

use std::sync::Arc;
use stellar_agent_network::submission_record::record_unavailable;

use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{NetworkError, SubmissionError, WalletError};
use stellar_agent_core::policy::v1::{ValueClass, ValueEffects};
use stellar_agent_core::policy::{DenyReason, ToolValueKind};
use stellar_agent_core::profile::name::{ResolvedProfileName, shell_word};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::protected::decision::ProtectedProvenance;
use stellar_agent_core::sac_payment::VerifiedSacPayment;
use stellar_agent_defi::adapter::{DefiAdapter, DefiAdapterCtx};
use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};
use stellar_agent_network::checked::audit_readiness::AuditReadiness;
use stellar_agent_network::checked::authority::ProtectedAuthority;
use stellar_agent_network::cross_check::CrossCheckWitness;
use stellar_agent_network::policy_state::PersistedWindowStore;
use stellar_agent_network::submission_flow::{
    self, PreparedRecorder, UnresolvedSubmission, audit_legs, open_receipts,
};
use stellar_agent_network::{
    ApprovalTombstone, CheckedChain, CheckedWriteContext, NetworkContext, StellarRpcClient,
    WalletSubmissionRecorder,
};

pub(crate) use stellar_agent_network::submission_flow::StageMarkedRecorder;

use super::policy_engine::{build_v1_policy_engine, evaluate_value_moving_policy_with_value};
use crate::common::profile_access::ProfileOrigin;
pub(super) use stellar_agent_network::submission_flow::{
    SubmitRecord, observe_intents, settlement_oracle_in,
};
pub(crate) use stellar_agent_network::submission_flow::{
    accounting_audit_writer, reconcile_open_reservations,
};

pub(super) fn defi_entry(
    name: Option<&str>,
    secondary_rpc_url: Option<&str>,
    load: impl FnOnce(&str) -> Result<Profile, stellar_agent_core::profile::loader::ProfileLoadError>,
) -> Result<(Profile, String, NetworkContext), Envelope<()>> {
    use crate::common::network::{EndpointFlags, network_context_for_command};
    use crate::common::profile_access::{ensure_cli_write_supported, reconcile_loaded_profile};
    let resolved = crate::common::resolve_profile_name(name);
    let profile = reconcile_loaded_profile(load(&resolved.name), &resolved)
        .map_err(|e| Envelope::err_raw(e.code(), e.message()))?;
    ensure_cli_write_supported(&profile, &resolved.name).map_err(|e| Envelope::err(&e))?;
    let context = network_context_for_command(
        &profile,
        &resolved.name,
        EndpointFlags {
            network: None,
            rpc_url: None,
            secondary_rpc_url,
        },
    )
    .map_err(|e| Envelope::err(&e))?;
    Ok((profile, resolved.name, context))
}

pub(super) fn defi_rpcs(
    context: &NetworkContext,
) -> Result<(StellarRpcClient, Option<StellarRpcClient>), Envelope<()>> {
    let primary = StellarRpcClient::new(&context.rpc_url)
        .map_err(|e| Envelope::err_raw("rpc.init_failed", e.to_string()))?;
    let secondary = context
        .secondary_rpc_url
        .as_deref()
        .map(StellarRpcClient::new)
        .transpose()
        .map_err(|e| Envelope::err_raw("rpc.secondary_init_failed", e.to_string()))?;
    Ok((primary, secondary))
}

/// The policy gate and recorder must see the same debit and tool, even when
/// a vault guard runs between them.
pub(super) struct DefiOperation<'a> {
    pub profile: &'a Profile,
    pub profile_name: String,
    pub adapter: &'a dyn DefiAdapter,
    pub ctx: DefiAdapterCtx<'a>,
    pub tool: &'static str,
    pub verb: &'static str,
    pub effects: ValueEffects,
}

impl DefiOperation<'_> {
    pub(super) async fn evaluate(&self, args: &serde_json::Value) -> Result<u64, Envelope<()>> {
        let now_ms = stellar_agent_core::timefmt::now_unix_ms()
            .map_err(|e| Envelope::err_raw("wallet.clock_error", e.to_string()))?;
        reconcile_open_reservations(
            self.profile,
            &self.profile_name,
            ProfileOrigin::Persisted,
            self.ctx.primary_rpc,
            settlement_oracle(self.profile).as_ref(),
            now_ms,
            None,
        )
        .await;
        observe_intents(self.profile, &self.profile_name).await;
        let engine = build_v1_policy_engine(
            self.adapter.verb(),
            &self.profile.policy.engine,
            self.profile,
            &self.profile_name,
        )
        .map_err(|e| Envelope::err_raw(e.code(), e.to_string()))?;
        evaluate_value_moving_policy_with_value(
            engine.as_ref(),
            self.profile,
            self.tool,
            &self.ctx.pin.network,
            args,
            ValueClass::Value(self.effects.clone()),
            self.verb,
        )?;
        Ok(now_ms)
    }

    pub(super) async fn submit_defi(
        self,
        args: &(dyn std::any::Any + Send + Sync),
        now_ms: u64,
    ) -> Result<(), Envelope<()>> {
        let mut ctx: DefiAdapterCtx<'_> = self.ctx;
        let verb = self.adapter.verb();
        let prefix = if verb == "trade" { "dex" } else { verb };
        // The adapter's failure row and the recorder's rows carry the same ID.
        let request_id = uuid::Uuid::new_v4().to_string();
        let GateOutcome::Allow(witness) = dispatch_gate(verb, request_id.as_str())
            .map_err(|e| Envelope::err_raw(format!("{prefix}.gate_error"), e.to_string()))?;
        let audit =
            super::value_audit::require_value_audit_writer(self.profile, &self.profile_name)
                .map_err(|e| Envelope::err(&e))?;
        let signer = stellar_agent_network::enrolled_keyring_signer(
            &self.profile_name,
            self.profile,
            &self.profile.mcp_signer_default.account,
            None,
        )
        .await
        .map_err(|e| Envelope::err(&e))?;
        ctx.signer = Some(&signer);
        ctx.audit_writer = Some(Arc::clone(&audit));
        let recorder = build_recorder(SubmitRecord {
            unvalued: None,
            policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
            profile: self.profile,
            profile_name: self.profile_name,
            verb: self.verb,
            tool: self.tool,
            chain_id: &ctx.pin.network,
            effects: Some(&self.effects),
            audit: Some(audit),
            request_id,
            now_ms,
            sac_payment: None,
        })
        .map_err(|e| error_envelope(&e, "", verb))?;
        ctx.submission_recorder = Some(&recorder);
        self.adapter
            .submit(args, &ctx, witness)
            .await
            .map_err(|e| defi_submit_error_envelope(&e, verb, &format!("{prefix}.submit_failed")))
    }
}

/// The verb this binary names as the way to reconcile a submission whose
/// outcome is not known.
pub(crate) const RECONCILE_VERB: &str = "stellar-agent tx status";

/// The command that reconciles `tx_hash` under the `resolved` profile.
///
/// A name from the option or the environment variable is always written,
/// because the variable can change. Without an explicit name the command has
/// no `--profile`: `tx status` then resolves the same profile, also when no
/// file stores it, whereas a named profile needs a file. The name is quoted
/// for a POSIX shell, so a message puts the command between backticks.
pub(crate) fn status_command(resolved: &ResolvedProfileName, tx_hash: &str) -> String {
    let command = format!("{RECONCILE_VERB} {tx_hash}");
    if resolved.source.is_explicit() {
        format!("{command} --profile {}", shell_word(&resolved.name))
    } else {
        command
    }
}

/// Builds the recorder for one submission.
///
/// The window entries come from the policy engine's own accounting for this
/// action, rebuilt from the profile the same way the gate's engine was: the
/// SAME derivation the gate evaluated and the audit rows carry.
///
/// # Errors
///
/// Returns `submission.record_unavailable` when the receipt store cannot be
/// opened, the policy engine cannot be rebuilt, or it cannot account for the
/// action. All three refuse the submission: a send the wallet cannot record is
/// one it cannot reconcile, cap, or audit afterwards.
pub(super) fn build_recorder(
    record: SubmitRecord<'_>,
) -> Result<WalletSubmissionRecorder<'_>, WalletError> {
    submission_flow::build_recorder(record, |record| {
        build_v1_policy_engine(
            record.verb,
            &record.profile.policy.engine,
            record.profile,
            &record.profile_name,
        )
        .map_err(|error| {
            record_unavailable(format!("the policy engine cannot be rebuilt: {error}"))
        })
    })
}

/// Builds checked count admission from the profile's policy engine.
pub(super) fn no_value_admission(
    profile: &Profile,
    profile_name: &str,
    tool: &'static str,
    chain_id: &str,
    now_ms: u64,
) -> Result<Arc<stellar_agent_network::NoValueAdmission>, WalletError> {
    let unavailable = || {
        WalletError::Submission(SubmissionError::IntentRecordUnavailable {
            class: "policy_unavailable",
        })
    };
    let engine = build_v1_policy_engine(tool, &profile.policy.engine, profile, profile_name)
        .map_err(|_| unavailable())?;
    let sizing = engine
        .size_no_value(
            &crate::commands::policy_engine::tool_descriptor(
                tool,
                ToolValueKind::ReadOnly,
                chain_id,
            ),
            profile,
            now_ms,
        )
        .map_err(|_| unavailable())?;
    stellar_agent_network::NoValueAdmission::new(profile.clone(), profile_name, sizing)
        .map(Arc::new)
}

/// Prepares the recorder of a checked write under `context`.
///
/// The legs are the evaluation's `effects`; the window entries come from the
/// authorization at [`PreparedRecorder::bind_authorized`], never from
/// a rebuilt engine. The audit writer is the one `readiness` verified. The
/// confirmation entry the approval `authority` names is tombstoned when the
/// submission settles. `sac_payment` is the contract payment of the envelope
/// being signed, when it is one.
///
/// # Errors
///
/// `submission.record_unavailable` when the receipt store cannot be opened,
/// the approval authority's directory cannot be resolved, or the clock
/// cannot be read.
#[allow(
    clippy::too_many_arguments,
    reason = "the recorder binds the governing decision and submission proofs"
)]
pub(crate) fn prepare_checked_recorder<'a>(
    context: &'a CheckedWriteContext<impl CheckedChain>,
    tool: &'static str,
    decision: stellar_agent_core::audit_log::PolicyDecision,
    provenance: ProtectedProvenance,
    effects: Option<&ValueEffects>,
    readiness: &AuditReadiness,
    witness: Option<&'a CrossCheckWitness>,
    authority: &ProtectedAuthority<'_>,
    sac_payment: Option<VerifiedSacPayment>,
) -> Result<PreparedRecorder<'a>, WalletError> {
    let profile_name = context.profile_name().to_owned();
    let receipts = open_receipts(&profile_name)?;
    let now_ms = stellar_agent_network::clock::now_ms()
        .map_err(|e| record_unavailable(format!("the clock could not be read: {e}")))?;
    let legs = audit_legs(tool, effects)?;
    Ok(PreparedRecorder {
        profile: context.profile(),
        tombstone: match authority {
            ProtectedAuthority::Approval(approval) => Some(ApprovalTombstone {
                store_dir: crate::commands::approve::approval_store_dir().map_err(|e| {
                    record_unavailable(format!(
                        "the approval store directory could not be resolved: {e}"
                    ))
                })?,
                profile_name: profile_name.clone(),
                approval_nonce: approval.witness().nonce().to_owned(),
            }),
            ProtectedAuthority::Policy(_) => None,
        },
        provenance: Some(provenance),
        window: PersistedWindowStore::for_profile(&profile_name),
        chain_id: context.chain().caip2_str().to_owned(),
        profile_name,
        tool,
        policy_decision: decision,
        legs,
        nonce_id: None,
        receipts,
        audit: Arc::clone(readiness.writer()),
        request_id: uuid::Uuid::new_v4().to_string(),
        now_ms,
        witness,
        sequence_floor: None,
        deferred_approval: false,
        sac_payment,
    })
}

/// Builds the profile's settlement oracle for retained checked outcome recovery alongside the primary RPC.
///
/// See [`settlement_oracle_in`].
pub(super) fn settlement_oracle(profile: &Profile) -> Option<StellarRpcClient> {
    settlement_oracle_in(profile, &NetworkContext::from_profile(profile))
}

/// Renders a submit-path error, attaching the structured detail the three
/// unknown-outcome codes need.
///
/// `submission.tx_timeout`, `submission.tx_already_submitted` and
/// `submission.hash_mismatch` all describe a transaction whose outcome only
/// reconciliation can settle, and the caller needs the full transaction hash
/// to do it. The message stays redacted; the hash travels as data.
///
/// A policy denial from the reservation write renders as this binary's gate
/// denials do, under `verb`. Every other error renders as a wallet error.
pub(crate) fn error_envelope(err: &WalletError, signed_xdr: &str, verb: &str) -> Envelope<()> {
    if let Some(envelope) = policy_denial_envelope(err, verb) {
        return envelope;
    }
    submission_flow::submission_error_envelope(err, signed_xdr, RECONCILE_VERB)
}

/// The refusal envelope of the operation `verb` that the operator policy
/// denies for `reason`, under the criterion's own wire code.
///
/// The gate, the protected authority and the submit path all report a denial
/// through it. The message names the cause of an evaluation error, and says
/// when to repeat an operation that time alone lets pass.
pub(crate) fn denial_envelope(reason: &DenyReason, verb: &str) -> Envelope<()> {
    let end = match reason {
        DenyReason::EvaluationError { detail } => format!(": {detail}"),
        reason => reason.retry_hint().to_owned(),
    };
    Envelope::err_raw(
        reason.wire_code(),
        format!("{verb} operation denied by operator policy{end}"),
    )
}

/// The refusal envelope for a policy denial reported by the submit path, or
/// `None` for every other error.
///
/// The spending-window reservation write re-applies the governing criterion's
/// comparison under its own lock and refuses a submission the window can no
/// longer admit. That refusal is the same decision the gate makes, so
/// [`denial_envelope`] reports it too.
pub(crate) fn policy_denial_envelope(err: &WalletError, verb: &str) -> Option<Envelope<()>> {
    let WalletError::PolicyDenied { reason } = err.inner() else {
        return None;
    };
    Some(denial_envelope(reason, verb).after_signed_request(err.signed_request()))
}

/// Reads an unresolved submission out of a smart-account error, or `None`.
pub(super) fn unresolved_from_sa(
    error: &stellar_agent_smart_account::SaError,
) -> Option<UnresolvedSubmission<'_>> {
    match error.inner() {
        stellar_agent_smart_account::SaError::SubmissionUnresolved {
            kind,
            message: _,
            tx_hash,
            envelope_hash,
            timeout_seconds,
        } => Some(UnresolvedSubmission {
            wire_code: kind.wire_code(),
            message: error.inner(),
            request: error.signed_request(),
            tx_hash: tx_hash.as_deref(),
            envelope_hash: envelope_hash.as_deref(),
            timeout_seconds: *timeout_seconds,
        }),
        _ => None,
    }
}

/// Renders a DeFi submit failure and returns the process exit code.
///
/// A policy denial renders as this binary's gate denials do, under `verb`. A
/// mainnet refusal reports `network.mainnet_write_forbidden`. A signing refusal
/// keeps its own code, with no transaction to reconcile. An unresolved
/// submission keeps its `submission.*` code and its `details`; everything else
/// is reported under `fallback_code`.
pub(super) fn render_defi_submit_error(
    error: &stellar_agent_defi::adapter::DefiAdapterError,
    verb: &str,
    fallback_code: &str,
) -> i32 {
    crate::common::render::render_json(&defi_submit_error_envelope(error, verb, fallback_code));
    1
}

/// The refusal envelope a DeFi submit failure is reported in.
///
/// A policy denial reads as this binary's gate denials read, under `verb`. A
/// mainnet refusal reports `network.mainnet_write_forbidden`. A signing refusal
/// keeps its own code, with no transaction to reconcile. An unresolved
/// submission keeps its `submission.*` code and its `details`; everything else
/// is reported under `fallback_code`.
fn defi_submit_error_envelope(
    error: &stellar_agent_defi::adapter::DefiAdapterError,
    verb: &str,
    fallback_code: &str,
) -> Envelope<()> {
    if let stellar_agent_defi::adapter::DefiAdapterError::AfterSignedRequest(inner, request) = error
    {
        return defi_submit_error_envelope(inner, verb, fallback_code)
            .after_signed_request(Some(request));
    }
    if let stellar_agent_defi::adapter::DefiAdapterError::PolicyDenied { reason } = error {
        return denial_envelope(reason, verb);
    }
    if matches!(
        error,
        stellar_agent_defi::adapter::DefiAdapterError::MainnetWriteForbidden
    ) {
        return Envelope::<()>::err(&WalletError::Network(NetworkError::MainnetWriteForbidden));
    }
    if let stellar_agent_defi::adapter::DefiAdapterError::SigningRefusal { wire_code, message } =
        error
    {
        return Envelope::<()>::err_raw(*wire_code, message.clone());
    }
    match UnresolvedSubmission::from_defi(error) {
        Some(unresolved) => unresolved.envelope(RECONCILE_VERB),
        None => Envelope::<()>::err_raw(fallback_code, error.to_string()),
    }
}

/// Renders a submit-path error for a verb whose other submission failures
/// carry their own wire code.
///
/// The three unknown-outcome codes are reported unchanged, with their
/// reconciliation detail: an agent told the submission failed under a
/// verb-specific code would rebuild and re-submit, which is exactly what a
/// transaction that may still apply forbids. A policy denial keeps the
/// criterion's own code, so an agent reads a refused cap as a refused cap.
/// Everything else keeps `fallback_code`.
pub(super) fn error_envelope_with_fallback(
    err: &WalletError,
    signed_xdr: &str,
    verb: &str,
    fallback_code: &str,
) -> Envelope<()> {
    let mut envelope = error_envelope(err, signed_xdr, verb);
    if !matches!(
        err.inner(),
        WalletError::PolicyDenied { .. }
            | WalletError::Submission(
                SubmissionError::TxAlreadySubmitted { .. }
                    | SubmissionError::TxTimeout { .. }
                    | SubmissionError::HashMismatch { .. }
            )
    ) && let Some(error) = &mut envelope.error
    {
        fallback_code.clone_into(&mut error.code);
    }
    envelope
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
    use std::sync::Mutex;
    use stellar_agent_core::audit_log::writer::AuditWriter;

    use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore, ReleaseEvidence};
    use stellar_agent_network::envelope_hash_hex;
    use stellar_agent_network::policy_state::DeliveryReport;

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial]
    async fn recovery_cli_bind_stores_the_minimum_bound_behind_the_primary() {
        cli_bind_stores_the_bound("recovery-bound-behind", Some(600)).await;
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial]
    async fn recovery_cli_bind_stores_the_minimum_bound_ahead_of_the_primary() {
        cli_bind_stores_the_bound("recovery-bound-ahead", Some(2100)).await;
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial]
    async fn recovery_cli_bind_stores_no_bound_without_the_oracle() {
        cli_bind_stores_the_bound("recovery-bound-none", None).await;
    }

    /// The oracle bound read completes before deferred Ledger opening refuses.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn recovery_observation_precedes_deferred_ledger_failure() {
        use crate::commands::pay::tests::protected_full as pay;
        use crate::common::protected_write_fixture::{Spec, install_ledger_double, pay_rule};
        let fixture = Spec::new("recovery-signer-refused")
            .rules(vec![pay_rule("allow", "")])
            .build()
            .await;
        let (_ledger, calls) = install_ledger_double(
            || {
                Err(WalletError::WalletState(
                    stellar_agent_core::error::WalletStateError::HardwareNotFound,
                ))
            },
            || Ok(()),
        );
        let mut args = pay::protected_args(&fixture);
        args.sign_with_ledger = true;
        let run = pay::run(&fixture, &args).await;
        assert_eq!(
            run.envelope["error"]["code"], "wallet_state.hardware_not_found",
            "{}",
            run.envelope
        );
        assert_eq!(*calls.lock().unwrap(), ["construct"]);
        assert!(fixture.sent_envelopes().await.is_empty());
        let oracle = fixture.oracle_methods().await;
        assert!(
            oracle.iter().any(|method| method == "getLatestLedger"),
            "{oracle:?}"
        );
        assert!(
            oracle.iter().any(|method| method == "getLedgers"),
            "{oracle:?}"
        );
    }

    /// An oracle slower than a short authorization lifetime cannot delay the
    /// run past it. The bound read stops at its deadline, stores no bound,
    /// and the payment succeeds.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn recovery_slow_oracle_leaves_a_short_authorization_its_lifetime() {
        use crate::commands::pay::tests::protected_full as pay;
        use crate::common::protected_write_fixture::{Spec, pay_rule};
        use wiremock::{Mock, ResponseTemplate, matchers::body_partial_json};
        let fixture = Spec::new("recovery-slow-oracle")
            .rules(vec![pay_rule("allow", "")])
            .authorization_ttl(10)
            .build()
            .await;
        Mock::given(body_partial_json(
            serde_json::json!({"method":"getLatestLedger"}),
        ))
        .respond_with(move |request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({
                    "jsonrpc":"2.0", "id":body["id"],
                    "result":{"id":"00".repeat(32), "protocolVersion":23, "sequence":2000}
                }))
                .set_delay(std::time::Duration::from_secs(12))
        })
        .with_priority(1)
        .mount(&fixture.oracle)
        .await;
        let run = pay::run(&fixture, &pay::protected_args(&fixture)).await;
        assert_eq!(run.code, 0, "{}", run.envelope);
        let state = fixture.window_body();
        assert_eq!(
            state["operations"]["records"][0]["attempts"][0]["pre_exposure_ledger"],
            serde_json::Value::Null
        );
    }

    /// A full mainnet write of each value verb family sends the primary the
    /// requests it sends without recovery. The oracle gets only the added
    /// bound read: its latest ledger, then one ledger from there.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn recovery_value_verbs_add_only_the_oracle_bound_read() {
        use crate::commands::accounts::create::tests::protected_full as create;
        use crate::commands::claim::tests::protected_full as claim;
        use crate::commands::pay::tests::protected_full as pay;
        use crate::commands::trustline::tests::protected_full as trustline;
        use crate::common::protected_write_fixture::{Spec, pay_rule};
        const BOUND: [&str; 2] = ["getLatestLedger", "getLedgers"];
        let mut lists = Vec::new();
        let fixture = Spec::new("recovery-guard-pay")
            .rules(vec![pay_rule("allow", "")])
            .build()
            .await;
        pay::run(&fixture, &pay::protected_args(&fixture)).await;
        lists.push((
            "pay",
            fixture.primary_methods().await,
            fixture.oracle_methods().await,
        ));
        let fixture = claim::spec("recovery-guard-claim").build().await;
        claim::run(&fixture, &claim::protected_args(&fixture)).await;
        lists.push((
            "claim",
            fixture.primary_methods().await,
            fixture.oracle_methods().await,
        ));
        let fixture = trustline::spec("recovery-guard-trustline").build().await;
        trustline::run(&fixture, &trustline::protected_args(&fixture)).await;
        lists.push((
            "trustline",
            fixture.primary_methods().await,
            fixture.oracle_methods().await,
        ));
        let fixture = Spec::new("recovery-guard-create").build().await;
        create::run(&fixture, &create::protected_args(&fixture)).await;
        lists.push((
            "create",
            fixture.primary_methods().await,
            fixture.oracle_methods().await,
        ));
        // Identity and readiness, a second readiness check before the build
        // (pay, claim and create), the verb's reads, the rebuild's readiness check and
        // source read, the resolver's probe and reads (a claim rereads its
        // balance), the submit probe, the send. A trustline change also reads
        // the existing trustline for the comparison with the second endpoint:
        // once last in the verb's reads, once after the rebuild's source read.
        let fresh = ["getHealth", "getLedgers"];
        let rebuild = ["getHealth", "getLedgers", "getLedgerEntries"];
        let send = [
            "getNetwork",
            "getLedgerEntries",
            "sendTransaction",
            "getTransaction",
        ];
        let start = ["getNetwork", "getHealth", "getLedgers"];
        let primary_of = |checks: &[&str],
                          reads: &[&str],
                          rebuild_reads: &[&str],
                          resolver: &[&str]|
         -> Vec<String> {
            start
                .iter()
                .chain(checks)
                .chain(reads)
                .chain(&rebuild)
                .chain(rebuild_reads)
                .chain(&["getNetwork"])
                .chain(resolver)
                .chain(&send)
                .map(|method| (*method).to_owned())
                .collect()
        };
        let account = ["getLedgerEntries"];
        // The preparation's oracle check, then the rebuild's.
        let cross_check = [
            "getNetwork",
            "getLedgerEntries",
            "getNetwork",
            "getLedgerEntries",
        ];
        let oracle_of = |base: &[&str]| -> Vec<String> {
            base.iter()
                .chain(&BOUND)
                .map(|method| (*method).to_owned())
                .collect()
        };
        let expected = [
            (
                "pay",
                primary_of(
                    &fresh,
                    &["getLedgerEntries", "getLedgerEntries", "getLedgerEntries"],
                    &[],
                    &account,
                ),
                oracle_of(&cross_check),
            ),
            (
                "claim",
                primary_of(
                    &fresh,
                    &["getLedgerEntries", "getLedgerEntries"],
                    &[],
                    &["getLedgerEntries", "getLedgerEntries"],
                ),
                oracle_of(&cross_check),
            ),
            (
                "trustline",
                primary_of(
                    &[],
                    &["getLedgerEntries", "getLedgerEntries", "getLedgerEntries"],
                    &["getLedgerEntries"],
                    &account,
                ),
                oracle_of(&cross_check),
            ),
            (
                "create",
                primary_of(&fresh, &["getLedgerEntries"], &[], &account),
                oracle_of(&[]),
            ),
        ];
        for ((verb, primary, oracle), (expected_verb, base, bound)) in lists.iter().zip(&expected) {
            assert_eq!(verb, expected_verb);
            assert_eq!(primary, base, "{verb}: the primary sees the base requests");
            assert_eq!(oracle, bound, "{verb}: the oracle adds only the bound read");
        }
    }

    /// Runs a mainnet payment whose canonical rebuild report (ledger 2000) is
    /// newer than the pre-build report (ledger 700) and whose oracle stands at
    /// `oracle_ledger`. The exposure stores `min(primary_rebuild, oracle)`, or
    /// `None` when the oracle read fails.
    #[cfg(feature = "mainnet-write")]
    async fn cli_bind_stores_the_bound(name: &'static str, oracle_ledger: Option<u32>) {
        use crate::commands::pay::tests::protected_full::{protected_args, run};
        use crate::common::protected_write_fixture::{Spec, pay_rule};
        use wiremock::{Mock, ResponseTemplate, matchers::body_partial_json};
        let fixture = Spec::new(name)
            .rules(vec![pay_rule("allow", "")])
            .build()
            .await;
        // The check before reconciliation sees 650, the check before the
        // build 700, and the rebuild's check 2000.
        for method in ["getHealth", "getLedgers"] {
            let calls = std::sync::atomic::AtomicUsize::new(0);
            Mock::given(body_partial_json(serde_json::json!({"method":method})))
                .respond_with(move |request: &wiremock::Request| {
                    let latest = match calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) { 0 => 650, 1 => 700, _ => 2000 };
                    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                    let result = if method == "getHealth" {
                        serde_json::json!({"status":"healthy", "latestLedger":latest, "oldestLedger":1, "ledgerRetentionWindow":2000})
                    } else {
                        serde_json::json!({"latestLedger":latest, "oldestLedger":1,
                            "latestLedgerCloseTime":(stellar_agent_core::timefmt::now_unix_ms().unwrap()/1000).to_string(),
                            "oldestLedgerCloseTime":1, "cursor":latest.to_string(), "ledgers":[]})
                    };
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({"jsonrpc":"2.0", "id":body["id"], "result":result}))
                }).with_priority(1).mount(&fixture.primary).await;
        }
        Mock::given(body_partial_json(
            serde_json::json!({"method":"getLatestLedger"}),
        ))
        .respond_with(move |request: &wiremock::Request| {
            let Some(latest) = oracle_ledger else {
                return ResponseTemplate::new(500);
            };
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc":"2.0", "id":body["id"],
                "result":{"id":"00".repeat(32), "protocolVersion":23, "sequence":latest}
            }))
        })
        .with_priority(1)
        .mount(&fixture.oracle)
        .await;
        // The oracle refuses a start beyond its latest ledger, as an RPC endpoint does.
        Mock::given(body_partial_json(serde_json::json!({"method":"getLedgers"})))
            .respond_with(move |request: &wiremock::Request| {
                let Some(latest) = oracle_ledger else { return ResponseTemplate::new(500); };
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                if body["params"]["startLedger"].as_u64() > Some(u64::from(latest)) {
                    return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc":"2.0", "id":body["id"],
                        "error":{"code":-32600, "message":"startLedger must be at most the latest ledger"}
                    }));
                }
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc":"2.0", "id":body["id"], "result":{
                        "latestLedger":latest, "oldestLedger":1,
                        "latestLedgerCloseTime":(stellar_agent_core::timefmt::now_unix_ms().unwrap()/1000).to_string(),
                        "oldestLedgerCloseTime":1, "cursor":latest.to_string(), "ledgers":[]
                    }
                }))
            }).with_priority(1).mount(&fixture.oracle).await;
        let result = run(&fixture, &protected_args(&fixture)).await;
        assert_eq!(result.code, 0, "{}", result.envelope);
        let state = fixture.window_body();
        let exposure = &state["operations"]["records"][0]["attempts"][0];
        assert_eq!(
            exposure["pre_exposure_ledger"],
            serde_json::json!(oracle_ledger.map(|value| value.min(2000)))
        );
        // The submission uses the post-consent canonical rebuild report rather
        // than reusing the stale pre-build report.
        assert_eq!(state["last_observation"]["ledger"], 2000);
    }

    #[test]
    fn submission_error_wire_guard_timeout() {
        let err = WalletError::Submission(SubmissionError::TxTimeout {
            tx_hash: "ab".repeat(32),
            seconds: 30,
        });
        let text = error_envelope(&err, SIGNED_XDR, "pay")
            .to_json_pretty()
            .unwrap();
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
      "reconcile_with": "stellar-agent tx status",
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

    /// The verb's oracle follows retained obligations while the profile is protected.
    #[test]
    #[serial_test::serial]
    fn settlement_oracle_follows_current_protection() {
        use stellar_agent_core::profile::schema::{PrimaryProviderRecord, ProviderRecord};
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let mainnet = Profile::builder_mainnet_named(
            "oracle-wrapper",
            "https://primary.example",
            "s",
            "a",
            "n",
            "a",
        )
        .primary_provider(PrimaryProviderRecord::new("Primary", "primary.example"))
        .oracle_provider_url(url::Url::parse("https://oracle.example").unwrap())
        .oracle_provider(ProviderRecord::new("Oracle", "oracle.example", true))
        .build();
        let mut testnet = mainnet.clone();
        testnet.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;
        testnet.network_passphrase =
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE.to_owned();

        let context = NetworkContext::from_profile(&mainnet);
        assert!(settlement_oracle_in(&mainnet, &context).is_some());
        assert!(settlement_oracle(&mainnet).is_some());
        let context = NetworkContext::from_profile(&testnet);
        assert!(settlement_oracle_in(&testnet, &context).is_none());
        assert!(settlement_oracle(&testnet).is_none());
        use stellar_agent_network::policy_state::{
            IntentSlot, OpenRequest, OperationKind, OperationRecorder, OperationTool,
        };
        let mut protected = Profile::builder_testnet_named("oracle-wrapper", "s", "a", "n", "a")
            .rpc_url(mainnet.rpc_url.clone())
            .oracle_provider_url(mainnet.oracle_provider_url.clone())
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .build();
        protected.providers = mainnet.providers.clone();
        let window = PersistedWindowStore::for_profile("oracle-wrapper");
        let mut writer = AuditWriter::open(dir.path().join("oracle-audit.jsonl"), None).unwrap();
        OperationRecorder::new(&window, &protected, &mut writer, "oracle-test")
            .open(&OpenRequest {
                business_id: Some(
                    stellar_agent_network::policy_state::BusinessId::parse("oracle-test").unwrap(),
                ),
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                intent: IntentSlot::Canonical {
                    intent_digest: [1; 32],
                    intent: serde_json::json!({"fixture": "oracle"}),
                },
                envelope_xdr: None,
                prepared_decision: None,
                rule_ttl_ms: None,
            })
            .unwrap();
        assert!(settlement_oracle_in(&testnet, &context).is_none());
        assert!(settlement_oracle(&testnet).is_none());
        let context = NetworkContext::from_profile(&protected);
        assert!(settlement_oracle_in(&protected, &context).is_some());
        assert!(settlement_oracle(&protected).is_some());
    }

    #[test]
    fn submission_error_wire_guard_policy_denied() {
        let err = WalletError::PolicyDenied {
            reason: Box::new(stellar_agent_core::policy::DenyReason::EvaluationError {
                detail: "guard refusal".to_owned(),
            }),
        };
        let text = error_envelope(&err, SIGNED_XDR, "pay")
            .to_json_pretty()
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let text = text.replace(value["request_id"].as_str().unwrap(), "REQUEST_ID");
        assert_eq!(
            text,
            r#"{
  "ok": false,
  "error": {
    "code": "policy.deny.evaluation_error",
    "message": "pay operation denied by operator policy: guard refusal"
  },
  "request_id": "REQUEST_ID"
}"#
        );
    }

    const SIGNED_XDR: &str = "AAAAAgAAAAA=";

    /// The accounting audit writer applies the binding check of the origin: a
    /// synthesized profile records no binding and refuses a changed one, and a
    /// persisted profile records an absent one.
    #[test]
    #[serial_test::serial]
    fn the_accounting_audit_writer_applies_the_binding_check_of_the_origin() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::AuditBinding;
        use stellar_agent_network::keyring::{KeyringAuditBindingStore, rotate_keyring_secret_32};

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let keyed = |name: &str| {
            let mut profile = Profile::builder_testnet_named(name, "s", name, "n", name).build();
            profile.audit_log_path = dir.path().join(name).join("audit.jsonl");
            let coord = &profile.audit_log_hash_chain_key_id;
            rotate_keyring_secret_32(&coord.service, &coord.account).unwrap();
            profile
        };
        let recorded = |name: &str| {
            KeyringAuditBindingStore::for_profile(name)
                .load_raw()
                .unwrap()
                .is_some()
        };

        let synthesized = keyed("reconcile-synthesized");
        assert!(
            accounting_audit_writer(
                &synthesized,
                "reconcile-synthesized",
                ProfileOrigin::Synthesized
            )
            .is_ok()
        );
        assert!(
            !recorded("reconcile-synthesized"),
            "a synthesized profile records no binding"
        );

        let persisted = keyed("reconcile-persisted");
        assert!(
            accounting_audit_writer(&persisted, "reconcile-persisted", ProfileOrigin::Persisted)
                .is_ok()
        );
        assert!(
            recorded("reconcile-persisted"),
            "a persisted profile records its binding"
        );

        let mut changed = keyed("reconcile-changed");
        KeyringAuditBindingStore::for_profile("reconcile-changed")
            .store(&AuditBinding::for_profile(&changed))
            .unwrap();
        changed.audit_log_path = dir.path().join("repointed").join("audit.jsonl");
        assert!(
            accounting_audit_writer(&changed, "reconcile-changed", ProfileOrigin::Synthesized)
                .is_err(),
            "a changed binding leaves the obligations owed"
        );
        assert!(!dir.path().join("repointed").exists());
    }

    #[test]
    fn timeout_carries_the_full_hash_and_the_recovery_protocol() {
        let hash = "ab".repeat(32);
        let err = WalletError::Submission(SubmissionError::TxTimeout {
            tx_hash: hash.clone(),
            seconds: 30,
        });
        let envelope = error_envelope(&err, SIGNED_XDR, "pay");
        let details = envelope.error.as_ref().unwrap().details.as_ref().unwrap();
        assert_eq!(details["tx_hash"], hash);
        assert_eq!(details["timeout_seconds"], 30);
        assert_eq!(details["outcome"], "unknown");
        assert_eq!(details["reconcile_with"], RECONCILE_VERB);
        assert_eq!(details["envelope_hash"], envelope_hash_hex(SIGNED_XDR));
    }

    #[test]
    fn timeout_message_stays_redacted() {
        let hash = "ab".repeat(32);
        let err = WalletError::Submission(SubmissionError::TxTimeout {
            tx_hash: hash.clone(),
            seconds: 30,
        });
        let envelope = error_envelope(&err, SIGNED_XDR, "pay");
        let message = &envelope.error.as_ref().unwrap().message;
        assert!(!message.contains(&hash), "message must stay redacted");
        assert!(message.contains("..."));
    }

    #[test]
    fn other_errors_carry_no_details() {
        let err = WalletError::Submission(SubmissionError::TxMalformed {
            detail: "txINSUFFICIENT_FEE".to_owned(),
        });
        let envelope = error_envelope(&err, SIGNED_XDR, "pay");
        assert!(envelope.error.as_ref().unwrap().details.is_none());
    }

    /// A DeFi submit failure whose outcome is unknown keeps the submission
    /// code and carries the transaction to reconcile.
    #[test]
    fn a_defi_unresolved_submission_reports_the_submission_code_and_details() {
        let error = stellar_agent_defi::adapter::DefiAdapterError::SubmissionUnresolved {
            wire_code: "submission.tx_timeout",
            message: "transaction 'aaaaaaaa...bbbbbbbb' was not confirmed within 30s".to_owned(),
            tx_hash: Some("ab".repeat(32)),
            envelope_hash: Some("cd".repeat(32)),
            timeout_seconds: Some(30),
        };

        let envelope = defi_submit_error_envelope(&error, "trade", "dex.submit_failed");
        let rendered = envelope.error.as_ref().unwrap();
        assert_eq!(rendered.code, "submission.tx_timeout");
        assert_eq!(
            rendered.details,
            Some(serde_json::json!({
                "tx_hash": "ab".repeat(32),
                "envelope_hash": "cd".repeat(32),
                "timeout_seconds": 30,
                "outcome": "unknown",
                "reconcile_with": "stellar-agent tx status",
            }))
        );
    }

    /// A smart-account submit failure whose outcome is unknown does the same.
    #[test]
    fn a_smart_account_unresolved_submission_reports_the_submission_code() {
        let error = stellar_agent_smart_account::SaError::SubmissionUnresolved {
            kind: stellar_agent_smart_account::SubmissionUnresolvedKind::AlreadySubmitted,
            message: "a pending record already holds this sequence".to_owned(),
            tx_hash: Some("ef".repeat(32)),
            envelope_hash: None,
            timeout_seconds: None,
        };

        let unresolved = unresolved_from_sa(&error).expect("an unresolved submission");
        let envelope = unresolved.envelope(RECONCILE_VERB);
        let rendered = envelope.error.as_ref().unwrap();
        assert_eq!(rendered.code, "submission.tx_already_submitted");
        let details = rendered.details.as_ref().unwrap();
        assert_eq!(details["tx_hash"], "ef".repeat(32));
        assert!(
            details.get("envelope_hash").is_none(),
            "a verb that holds no signed bytes reports the transaction hash alone"
        );
    }

    #[test]
    fn multicall_timeout_preserves_full_hash_in_details() {
        let tx_hash = "ab".repeat(32);
        let envelope_hash = "cd".repeat(32);
        let error = stellar_agent_smart_account::SaError::SubmissionUnresolved {
            kind: stellar_agent_smart_account::SubmissionUnresolvedKind::Timeout,
            message: "transaction 'abababab...abababab' was not confirmed within 2s".to_owned(),
            tx_hash: Some(tx_hash.clone()),
            envelope_hash: Some(envelope_hash.clone()),
            timeout_seconds: Some(2),
        }
        .after_signed_request(Some(456));
        let rendered = serde_json::to_value(
            unresolved_from_sa(&error)
                .expect("typed multicall timeout")
                .envelope(RECONCILE_VERB),
        )
        .unwrap();
        assert_eq!(rendered["error"]["code"], "submission.tx_timeout");
        assert!(
            rendered["error"]["message"]
                .as_str()
                .unwrap()
                .contains("ledger 456")
        );
        assert_eq!(rendered["error"]["details"]["tx_hash"], tx_hash);
        assert_eq!(rendered["error"]["details"]["envelope_hash"], envelope_hash);
        assert_eq!(
            rendered["error"]["details"]["signature_expiration_ledger"],
            456
        );
        assert_eq!(rendered["error"]["details"]["timeout_seconds"], 2);
        assert_eq!(
            rendered["error"]["details"]["reconcile_with"],
            RECONCILE_VERB
        );
        assert!(
            !rendered["error"]["message"]
                .as_str()
                .unwrap()
                .contains(&tx_hash)
        );
    }

    /// Every other failure keeps the surface's own code.
    #[test]
    fn a_failure_that_moved_nothing_is_not_an_unresolved_submission() {
        let error = stellar_agent_defi::adapter::DefiAdapterError::Network {
            reason: "endpoint unreachable".to_owned(),
        };
        assert!(UnresolvedSubmission::from_defi(&error).is_none());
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
        let unresolved = UnresolvedSubmission::from_defi(&error).expect("an unresolved submission");
        let envelope = unresolved.envelope(RECONCILE_VERB);
        let details = envelope.error.as_ref().unwrap().details.as_ref().unwrap();
        assert_eq!(details["timeout_seconds"], 45);
    }

    /// A per-period cap the reservation write refused reports the criterion's
    /// own code and reads as this binary's gate denials read.
    #[test]
    fn a_refused_reservation_reports_the_gate_code_and_wording() {
        let err = WalletError::PolicyDenied {
            reason: Box::new(
                stellar_agent_core::policy::DenyReason::PerPeriodCapExceeded {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                    attempted_stroops: 600,
                    period_used_stroops: 600,
                },
            ),
        };
        let envelope = error_envelope(&err, SIGNED_XDR, "pay");
        let rendered = envelope.error.as_ref().unwrap();
        assert_eq!(rendered.code, "policy.deny.per_period_cap_exceeded");
        assert_eq!(rendered.message, "pay operation denied by operator policy");
        assert!(
            rendered.details.is_none(),
            "nothing was sent, so there is no transaction to reconcile"
        );
    }

    /// Clock refusals identify the host-clock offset on the CLI response.
    #[test]
    fn a_clock_refusal_reports_the_host_clock_offset() {
        let detail = stellar_agent_core::policy::v1::criteria::state_store::StateStoreError::ClockSkewExceeded {
            entry_ts_ms: 1_031_000, now_ms: 1_000_000,
        }.to_string();
        let err = WalletError::PolicyDenied {
            reason: Box::new(stellar_agent_core::policy::DenyReason::EvaluationError { detail }),
        };
        let envelope = error_envelope(&err, SIGNED_XDR, "pay");
        let error = envelope.error.as_ref().unwrap();
        assert_eq!(error.code, "policy.deny.evaluation_error");
        assert!(error.message.contains("host clock is 31000 ms behind"));
    }

    #[test]
    fn a_refused_rate_limited_reservation_reports_the_gate_code() {
        let err = WalletError::PolicyDenied {
            reason: Box::new(stellar_agent_core::policy::DenyReason::RateLimitExceeded {
                window: "1m".to_owned(),
                max_calls: 1,
                calls_in_window: 1,
            }),
        };
        let envelope = error_envelope(&err, SIGNED_XDR, "claim");
        let rendered = envelope.error.as_ref().unwrap();
        assert_eq!(rendered.code, "policy.deny.rate_limit_exceeded");
        assert_eq!(
            rendered.message,
            "claim operation denied by operator policy"
        );
    }

    /// A verb whose other submission failures carry their own code keeps the
    /// denial rather than flattening it into that fallback.
    #[test]
    fn a_verb_with_a_fallback_code_keeps_the_denial() {
        let err = WalletError::PolicyDenied {
            reason: Box::new(
                stellar_agent_core::policy::DenyReason::PerPeriodCapExceeded {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                    attempted_stroops: 600,
                    period_used_stroops: 600,
                },
            ),
        };
        let envelope =
            error_envelope_with_fallback(&err, SIGNED_XDR, "trustline", "trustline.submit_failed");
        let rendered = envelope.error.as_ref().unwrap();
        assert_eq!(
            rendered.code, "policy.deny.per_period_cap_exceeded",
            "a refused cap must not read as a submission failure"
        );
        assert_eq!(
            rendered.message,
            "trustline operation denied by operator policy"
        );
    }

    /// A DeFi verb reports the denial rather than its own submit-failure code.
    #[test]
    fn a_defi_verb_keeps_the_denial_rather_than_its_submit_failure_code() {
        let error = stellar_agent_defi::adapter::DefiAdapterError::PolicyDenied {
            reason: Box::new(
                stellar_agent_core::policy::DenyReason::PerPeriodCapExceeded {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                    attempted_stroops: 600,
                    period_used_stroops: 600,
                },
            ),
        };
        let envelope = defi_submit_error_envelope(&error, "trade", "dex.submit_failed");
        let rendered = envelope.error.as_ref().unwrap();
        assert_eq!(
            rendered.code, "policy.deny.per_period_cap_exceeded",
            "a refused cap must not read as a submit failure"
        );
        assert_eq!(
            rendered.message,
            "trade operation denied by operator policy"
        );
        assert!(rendered.details.is_none());
    }

    /// A DeFi denial that time alone resolves says when to repeat it.
    #[test]
    fn a_defi_denial_shows_the_retry_hint() {
        let error = stellar_agent_defi::adapter::DefiAdapterError::PolicyDenied {
            reason: Box::new(DenyReason::AccountCoveragePending),
        };
        let envelope = defi_submit_error_envelope(&error, "trade", "dex.submit_failed");
        let rendered = envelope.error.as_ref().unwrap();
        assert_eq!(rendered.code, "account.unread");
        assert_eq!(
            rendered.message,
            "trade operation denied by operator policy; the operation can be repeated after 300 \
             seconds"
        );
    }

    /// A DeFi mainnet refusal reports the canonical code, not the verb's
    /// submit-failure code.
    #[test]
    fn a_defi_mainnet_refusal_reports_the_canonical_code() {
        let error = stellar_agent_defi::adapter::DefiAdapterError::MainnetWriteForbidden;
        for (verb, fallback) in [
            ("trade", "dex.submit_failed"),
            ("vault deposit", "vault.submit_failed"),
        ] {
            let envelope = defi_submit_error_envelope(&error, verb, fallback);
            let rendered = envelope.error.as_ref().unwrap();
            assert_eq!(
                rendered.code, "network.mainnet_write_forbidden",
                "verb {verb}"
            );
            assert!(rendered.details.is_none());
        }
    }

    /// A DeFi signing refusal reports its own code on every verb, with no
    /// transaction to reconcile.
    #[test]
    fn a_defi_signing_refusal_reports_its_own_code_without_a_transaction() {
        for code in [
            "smart_account.ledger_witness_unavailable",
            "simulation.divergence.ledger_skew",
            "submission.intent_record_unavailable",
            "submission.intent_binding_mismatch",
        ] {
            let error = stellar_agent_defi::adapter::DefiAdapterError::SigningRefusal {
                wire_code: code,
                message: "fixed".to_owned(),
            };
            for (verb, fallback) in [
                ("trade", "dex.submit_failed"),
                ("vault deposit", "vault.submit_failed"),
            ] {
                let envelope = defi_submit_error_envelope(&error, verb, fallback);
                let rendered = envelope.error.as_ref().unwrap();
                assert_eq!(rendered.code, code, "verb {verb}");
                assert_eq!(rendered.message, "fixed", "verb {verb}");
                assert!(
                    rendered.details.is_none(),
                    "a refusal before signing names no transaction"
                );
            }
        }
    }

    /// Every other DeFi failure still reports under the verb's own code.
    #[test]
    fn a_defi_network_failure_still_reports_the_fallback_code() {
        let error = stellar_agent_defi::adapter::DefiAdapterError::Network {
            reason: "endpoint unreachable".to_owned(),
        };
        let envelope = defi_submit_error_envelope(&error, "trade", "dex.submit_failed");
        assert_eq!(envelope.error.as_ref().unwrap().code, "dex.submit_failed");
    }

    /// A store this binary cannot write still reports a record it could not
    /// make, under the code that names exactly that.
    #[test]
    fn a_record_that_cannot_be_written_is_still_record_unavailable() {
        let err = record_unavailable("the spending-window reservation could not be written");
        let envelope = error_envelope(&err, SIGNED_XDR, "pay");
        let rendered = envelope.error.as_ref().unwrap();
        assert_eq!(rendered.code, "submission.record_unavailable");
        assert_eq!(
            rendered.details.as_ref().unwrap()["envelope_hash"],
            stellar_agent_network::envelope_hash_hex(SIGNED_XDR)
        );
        let fallback = error_envelope_with_fallback(
            &err.after_signed_request(None),
            SIGNED_XDR,
            "trustline",
            "trustline.submit_failed",
        )
        .error
        .unwrap();
        assert_eq!(fallback.code, "trustline.submit_failed");
        assert_eq!(fallback.details, rendered.details);
        assert!(fallback.message.contains("A signed object left"));
    }

    /// A profile whose policy engine cannot be built refuses no-value
    /// admission as an unavailable intent record of class
    /// `policy_unavailable`.
    #[test]
    #[serial_test::serial]
    fn no_value_admission_refuses_an_unbuildable_engine() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile = Profile::builder_testnet_named("unbuilt", "s", "a", "n", "a").build();
        let refused = no_value_admission(&profile, "unbuilt", "stellar_pay", "stellar:testnet", 0)
            .err()
            .unwrap();
        assert!(
            matches!(
                refused,
                WalletError::Submission(SubmissionError::IntentRecordUnavailable {
                    class: "policy_unavailable"
                })
            ),
            "{refused:?}"
        );
    }

    /// A total-budget overflow the recorder reports keeps its code, and a
    /// multibyte diagnostic renders intact.
    #[test]
    fn a_total_overflow_keeps_its_code_and_text() {
        let err = record_unavailable(
            "the spending-window reservation could not be written: policy window-state store file \
             is invalid: a total-budget sum overflows profil \u{e9}t\u{e9} \u{20ac}",
        );
        let envelope = error_envelope(&err, SIGNED_XDR, "pay");
        let rendered = envelope.error.as_ref().unwrap();
        assert_eq!(rendered.code, "submission.record_unavailable");
        assert!(
            rendered.message.contains("a total-budget sum overflows"),
            "{}",
            rendered.message
        );
        assert!(
            rendered.message.contains("\u{e9}t\u{e9} \u{20ac}"),
            "{}",
            rendered.message
        );
        assert_eq!(
            rendered.details.as_ref().unwrap()["envelope_hash"],
            stellar_agent_network::envelope_hash_hex(SIGNED_XDR)
        );
    }

    /// Only verified approval authority contributes a tombstone.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn checked_recorder_tombstones_only_under_approval() {
        use crate::common::protected_confirm::{
            ClassicCliConsumer, ProtectedWriteSummary, cli_protected_authority,
        };
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::name::ResolvedProfileName;
        use stellar_agent_core::protected::decision::{AuthorityScope, ProtectedDecision};

        let name = "recorder-authority";
        let fixture = ProtectedConsentFixture::new(name);
        let chain_key = &fixture.profile().audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &chain_key.service,
            &chain_key.account,
        )
        .unwrap();
        let context = stellar_agent_network::NetworkContext::mainnet_write(
            fixture.profile(),
            &ResolvedProfileName::from_flag(name),
            &fixture.home().join("profiles"),
            stellar_agent_network::CheckedEndpointFlags::default(),
        )
        .unwrap();
        let readiness = stellar_agent_network::checked::audit_readiness::audit_readiness(
            context.profile(),
            context.profile_name(),
        )
        .unwrap();
        let policy = fixture.current_policy();
        let envelope = stellar_agent_test_support::SignedTestEnvelope::builder([8; 32])
            .unsigned()
            .build();
        let summary = ProtectedWriteSummary::from_envelope(
            envelope.envelope_xdr(),
            ClassicCliConsumer::Pay,
            500,
            None,
        )
        .unwrap();
        let _presence = crate::common::presence::driver::install(
            crate::common::presence::driver::fixture_credential(),
        );
        for approval in [false, true] {
            let kind = if approval {
                stellar_agent_core::policy::Decision::RequireApproval(
                    stellar_agent_core::policy::ApprovalRequest::new("fixture".to_owned(), 300),
                )
            } else {
                stellar_agent_core::policy::Decision::Allow
            };
            let decision = ProtectedDecision::for_test(
                kind,
                None,
                policy.digest(),
                policy.sequence(),
                3,
                name,
                context.chain().caip2_str(),
                1_900_000_000_000,
                300_000,
                AuthorityScope::Classic,
            );
            let mut slot = None;
            let operation = crate::common::protected_confirm::tests::prepared_operation(
                &context,
                if approval { "approval" } else { "allow" },
                envelope.envelope_xdr(),
            );
            let authority = cli_protected_authority(
                &decision,
                &summary,
                &context,
                &policy,
                &fixture.store_path(),
                &operation,
                stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                &mut slot,
            )
            .await
            .unwrap();
            let prepared = prepare_checked_recorder(
                &context,
                "stellar_pay",
                if approval {
                    stellar_agent_core::audit_log::PolicyDecision::RequireApproval
                } else {
                    stellar_agent_core::audit_log::PolicyDecision::Allow
                },
                decision.provenance(),
                None,
                &readiness,
                None,
                &authority,
                None,
            )
            .unwrap();
            assert_eq!(
                matches!(authority, ProtectedAuthority::Approval(_)),
                approval
            );
            assert_eq!(prepared.provenance, Some(decision.provenance()));
            match authority {
                ProtectedAuthority::Policy(_) => assert!(prepared.tombstone.is_none()),
                ProtectedAuthority::Approval(witness) => {
                    let tombstone = prepared.tombstone.unwrap();
                    assert_eq!(tombstone.approval_nonce, witness.witness().nonce());
                    assert_eq!(tombstone.profile_name, name);
                    assert_eq!(
                        tombstone.store_dir.join(format!("{name}.toml")),
                        fixture.store_path()
                    );
                }
            }
        }
    }

    /// The fixture destination's G, M0, and maximum-ID forms with the
    /// literal SHA-256 and redaction a payment leg records.
    const HASHED_FORMS: [(&str, &str, &str); 3] = [
        (
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
            "8419e4131cc68b0c89dc835394a978dc8cf090e5118e60af862c515c5b787483",
            "GBPXX...MWIVL",
        ),
        (
            "MBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWAAAAAAAAAAAACKJY",
            "64e93b350686c45c3c01d84623636a6f40323d247be272b220d98744292907b4",
            "MBPXX...ACKJY",
        ),
        (
            "MBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMX77777777777752TU",
            "ce738b37887ec1ae76a1c81c5140596d400dc64a883fccc4f13605822726b99b",
            "MBPXX...752TU",
        ),
    ];

    /// One gate-sized native payment leg of 1 XLM to `destination`.
    fn payment_effects(destination: &str) -> ValueEffects {
        ValueEffects::single(stellar_agent_core::policy::v1::ValueLeg {
            kind: stellar_agent_core::policy::v1::ActionKind::Payment,
            amount: Some(10_000_000),
            asset: Some("native".to_owned()),
            destination: Some(destination.to_owned()),
        })
    }

    #[test]
    fn payment_recorder_hashes_the_complete_destination_and_debit() {
        for tool in ["stellar_pay", "stellar_pay_commit"] {
            for asset in [
                "native",
                "USD:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
            ] {
                for (destination, hash, redacted) in HASHED_FORMS {
                    let mut effects = payment_effects(destination);
                    effects.legs[0].asset = Some(asset.to_owned());
                    let legs = audit_legs(tool, Some(&effects)).unwrap();
                    assert_eq!(legs.len(), 1);
                    assert_eq!(legs[0].destination_sha256.as_deref(), Some(hash));
                    assert_eq!(legs[0].destination_redacted.as_deref(), Some(redacted));
                    assert_eq!(legs[0].amount, Some(10_000_000));
                    assert_eq!(legs[0].asset.as_deref(), Some(asset));
                    assert!(!serde_json::to_string(&legs).unwrap().contains(destination));
                }
            }
        }
    }

    /// An adapter that sends `envelope` under the recorder and keeps the request ID
    /// of its witness, which a real adapter writes to its failure row.
    #[derive(Debug)]
    struct SendingAdapter {
        envelope: String,
        witness_id: Mutex<String>,
    }

    #[async_trait::async_trait]
    impl DefiAdapter for SendingAdapter {
        fn verb(&self) -> &'static str {
            "trade"
        }

        async fn preview(
            &self,
            _args: &(dyn std::any::Any + Send + Sync),
            _ctx: &DefiAdapterCtx<'_>,
        ) -> Result<
            stellar_agent_defi::adapter::DefiPreview,
            stellar_agent_defi::adapter::DefiAdapterError,
        > {
            panic!("the submission asks for no preview")
        }

        async fn submit(
            &self,
            _args: &(dyn std::any::Any + Send + Sync),
            ctx: &DefiAdapterCtx<'_>,
            witness: stellar_agent_defi::dispatch::SubmitWitness,
        ) -> Result<(), stellar_agent_defi::adapter::DefiAdapterError> {
            stellar_agent_network::submit_transaction_and_wait(
                ctx.primary_rpc,
                &self.envelope,
                std::time::Duration::from_secs(5),
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                None,
                ctx.submission_recorder,
            )
            .await
            .expect("the endpoint applies the envelope");
            *self.witness_id.lock().unwrap() = witness.request_id().to_owned();
            Ok(())
        }
    }

    /// The recorder's row and the adapter's witness carry one request ID, and it is
    /// not the address of the contract.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_defi_submission_uses_one_request_id() {
        const NAME: &str = "defi-request-id";
        const SEED: [u8; 32] = [0x9b; 32];
        let (home, _guard) = intent_gate_fixture::home();
        let source = stellar_agent_test_support::signed_envelope::account_id_for_seed(SEED);
        let endpoint = stellar_agent_test_support::auth_tree_rpc::AuthTreeRpc::new(
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            stellar_xdr::ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash([1; 32]))),
        )
        .account(&source)
        .start()
        .await;
        let mut profile =
            crate::test_rpc::witness_profile(NAME, &endpoint.uri(), None, home.path());
        crate::common::identity_fixture::enroll_signer_seed(NAME, &mut profile, SEED);
        let pin = stellar_agent_defi::pins::DefiContractPin::new(
            "soroswap",
            "router-direct",
            "default",
            "stellar:testnet",
            "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD",
            [0; 32],
            "soroswap-core",
        );
        let rpc = StellarRpcClient::new(&endpoint.uri()).unwrap();
        let adapter = SendingAdapter {
            envelope: stellar_agent_test_support::SignedTestEnvelope::builder(SEED)
                .build()
                .envelope_xdr()
                .to_owned(),
            witness_id: Mutex::default(),
        };
        let operation = DefiOperation {
            profile: &profile,
            profile_name: NAME.to_owned(),
            adapter: &adapter,
            ctx: DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None),
            tool: "stellar_dex_trade",
            verb: "trade",
            effects: payment_effects(&source),
        };
        let sent = operation
            .submit_defi(&(), stellar_agent_core::timefmt::now_unix_ms().unwrap())
            .await;
        assert!(sent.is_ok(), "{:?}", sent.map_err(|refusal| refusal.error));

        let rows = crate::test_rpc::audit_rows(&profile, "value_action_pending");
        assert_eq!(rows.len(), 1, "{rows:?}");
        let witness_id = adapter.witness_id.lock().unwrap().clone();
        assert_eq!(rows[0]["request_id"], witness_id);
        assert_ne!(witness_id, pin.contract_address);
    }

    /// `build_recorder` given a payment leg whose destination is lowercase
    /// refuses `validation.address_invalid` before it writes a receipt, a
    /// hold, or an audit row.
    #[test]
    #[serial_test::serial]
    fn a_malformed_payment_leg_refuses_before_exposure() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let name = "recorder-malformed-leg";
        let mut profile = Profile::builder_testnet_named(name, "svc", name, "n-svc", name).build();
        profile.audit_log_path = home.path().join("audit.jsonl");
        let effects = payment_effects(&HASHED_FORMS[0].0.to_lowercase());
        let Err(refused) = build_recorder(SubmitRecord {
            profile: &profile,
            profile_name: name.to_owned(),
            verb: "pay",
            tool: "stellar_pay_commit",
            policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
            chain_id: "stellar:testnet",
            effects: Some(&effects),
            unvalued: None,
            audit: None,
            request_id: "request".to_owned(),
            now_ms: 1_900_000_000_000,
            sac_payment: None,
        }) else {
            panic!("the malformed leg refuses")
        };
        assert_eq!(refused.code(), "validation.address_invalid");
        assert!(open_receipts(name).unwrap().all().unwrap().is_empty());
        assert!(!PersistedWindowStore::for_profile(name).path().exists());
        assert!(!profile.audit_log_path.exists());
    }

    /// The legs `prepare_checked_recorder` records for `effects`, or its
    /// refusal, under a policy authority, with the fixture whose home holds
    /// the run's receipts, window, and audit log.
    #[cfg(feature = "mainnet-write")]
    async fn checked_recorder_legs(
        name: &'static str,
        effects: &ValueEffects,
    ) -> (
        Result<Vec<stellar_agent_core::audit_log::schema::ValueLegRecord>, WalletError>,
        stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture,
    ) {
        use crate::common::protected_confirm::{
            ClassicCliConsumer, ProtectedWriteSummary, cli_protected_authority,
        };
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::name::ResolvedProfileName;
        use stellar_agent_core::protected::decision::{AuthorityScope, ProtectedDecision};

        let fixture = ProtectedConsentFixture::new(name);
        let chain_key = &fixture.profile().audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &chain_key.service,
            &chain_key.account,
        )
        .unwrap();
        let context = stellar_agent_network::NetworkContext::mainnet_write(
            fixture.profile(),
            &ResolvedProfileName::from_flag(name),
            &fixture.home().join("profiles"),
            stellar_agent_network::CheckedEndpointFlags::default(),
        )
        .unwrap();
        let readiness = stellar_agent_network::checked::audit_readiness::audit_readiness(
            context.profile(),
            context.profile_name(),
        )
        .unwrap();
        let policy = fixture.current_policy();
        let envelope = stellar_agent_test_support::SignedTestEnvelope::builder([8; 32])
            .unsigned()
            .build();
        let summary = ProtectedWriteSummary::from_envelope(
            envelope.envelope_xdr(),
            ClassicCliConsumer::Pay,
            500,
            None,
        )
        .unwrap();
        let decision = ProtectedDecision::for_test(
            stellar_agent_core::policy::Decision::Allow,
            None,
            policy.digest(),
            policy.sequence(),
            3,
            name,
            context.chain().caip2_str(),
            1_900_000_000_000,
            300_000,
            AuthorityScope::Classic,
        );
        let mut slot = None;
        let operation = crate::common::protected_confirm::tests::prepared_operation(
            &context,
            "recorder-legs",
            envelope.envelope_xdr(),
        );
        let authority = cli_protected_authority(
            &decision,
            &summary,
            &context,
            &policy,
            &fixture.store_path(),
            &operation,
            stellar_agent_core::audit_log::PolicyDecision::Allow,
            &mut slot,
        )
        .await
        .unwrap();
        let legs = prepare_checked_recorder(
            &context,
            "stellar_pay",
            stellar_agent_core::audit_log::PolicyDecision::Allow,
            decision.provenance(),
            Some(effects),
            &readiness,
            None,
            &authority,
            None,
        )
        .map(|prepared| prepared.legs);
        (legs, fixture)
    }

    /// The mainnet recorder's payment legs for G, M0, and the maximum-ID M
    /// carry the literal SHA-256 and redaction of the complete destination.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn the_checked_recorder_hashes_the_complete_destination() {
        for asset in [
            "native",
            "USD:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
        ] {
            for (index, (destination, sha256, redacted)) in HASHED_FORMS.into_iter().enumerate() {
                let name = if asset == "native" {
                    ["recorder-hash-g", "recorder-hash-m0", "recorder-hash-mmax"][index]
                } else {
                    [
                        "recorder-hash-issued-g",
                        "recorder-hash-issued-m0",
                        "recorder-hash-issued-mmax",
                    ][index]
                };
                let mut effects = payment_effects(destination);
                effects.legs[0].asset = Some(asset.to_owned());
                let (legs, fixture) = checked_recorder_legs(name, &effects).await;
                let legs = legs.unwrap();
                assert_eq!(legs.len(), 1, "{destination}");
                assert_eq!(legs[0].destination_sha256.as_deref(), Some(sha256));
                assert_eq!(legs[0].destination_redacted.as_deref(), Some(redacted));
                assert_eq!(legs[0].amount, Some(10_000_000));
                assert_eq!(legs[0].asset.as_deref(), Some(asset));
                let log = std::fs::read_to_string(&fixture.profile().audit_log_path).unwrap();
                assert!(!log.contains(destination));
            }
        }
    }

    /// The mainnet recorder given a payment leg whose destination is
    /// lowercase refuses `validation.address_invalid` before any receipt,
    /// hold, or audit row. The fixture and its home stay alive through every
    /// check, and a read error of the evidence fails the test.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_malformed_payment_leg_refuses_before_exposure_on_mainnet() {
        let effects = payment_effects(&HASHED_FORMS[2].0.to_lowercase());
        let (refused, fixture) =
            checked_recorder_legs("recorder-malformed-mainnet", &effects).await;
        assert!(
            refused.is_err(),
            "malformed payment leg refuses before exposure"
        );
        assert_eq!(refused.err().unwrap().code(), "validation.address_invalid");
        let name = "recorder-malformed-mainnet";
        let profile = fixture.profile();
        assert!(open_receipts(name).unwrap().all().unwrap().is_empty());
        assert!(
            PersistedWindowStore::for_profile(name)
                .pending_reservations(profile)
                .unwrap()
                .is_empty()
        );
        let log = std::fs::read_to_string(&profile.audit_log_path).unwrap();
        assert!(!log.contains("value_action_pending"), "{log}");
        drop(fixture);
    }

    /// A pre-send refusal without a known envelope hash carries no `details`.
    ///
    /// There is no transaction to reconcile, and `outcome: "unknown"` would
    /// say the opposite of what happened.
    #[test]
    fn a_pre_send_refusal_carries_no_details() {
        let error = stellar_agent_defi::adapter::DefiAdapterError::SubmissionUnresolved {
            wire_code: "submission.record_unavailable",
            message: "the receipt store could not be written".to_owned(),
            tx_hash: None,
            envelope_hash: None,
            timeout_seconds: None,
        };
        let unresolved = UnresolvedSubmission::from_defi(&error).expect("an unresolved submission");
        let envelope = unresolved.envelope(RECONCILE_VERB);
        let rendered = envelope.error.as_ref().unwrap();
        assert_eq!(rendered.code, "submission.record_unavailable");
        assert!(
            rendered.details.is_none(),
            "a pre-send refusal carries no details; got {:?}",
            rendered.details
        );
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
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x53; 32]))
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
        fn writer(&self) -> Arc<Mutex<AuditWriter>> {
            accounting_audit_writer(&self.profile, &self.name, ProfileOrigin::Persisted).unwrap()
        }

        fn drain(&self) -> Result<DeliveryReport, WalletError> {
            stellar_agent_network::policy_state::drain_accounting_obligations(
                &self.window,
                &self.profile,
                &self.name,
                Some(&self.receipts),
                || accounting_audit_writer(&self.profile, &self.name, ProfileOrigin::Persisted),
            )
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
                    .finalize_released(id, ReleaseEvidence::TimeBoundPassed)
                    .unwrap(),
                Some(ReceiptStatus::ClearedByOperator) => {
                    self.receipts
                        .finalize_released(id, ReleaseEvidence::SequenceConsumed)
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
            let now = self.expired_hold(id);
            let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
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

        /// Takes a bounded hold `id` whose accounting horizon has passed, so
        /// the next pass commits its expiry without asking an endpoint.
        /// Returns the time the hold was taken at.
        fn expired_hold(&self, id: &str) -> u64 {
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
            now
        }

        fn rows(&self) -> Vec<serde_json::Value> {
            std::fs::read_to_string(&self.profile.audit_log_path)
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    /// Success and failure receipts leave exactly the original pending row,
    /// with its tool, policy decision and approval nonce unchanged.
    #[test]
    #[serial_test::serial]
    fn settlement_rows_preserve_pending_approval_context() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision};
        for approved in [false, true] {
            for failed in [false, true] {
                let f = drain_fixture(&format!("approval-context-{approved}-{failed}"));
                let envelope = "e1".repeat(32);
                let decision = if approved {
                    PolicyDecision::RequireApproval
                } else {
                    PolicyDecision::Allow
                };
                let nonce = approved.then(|| "approval-binding".to_owned());
                f.writer()
                    .lock()
                    .unwrap()
                    .write_entry(AuditEntry::new_value_action_pending(
                        "stellar_pay_commit",
                        "stellar:testnet",
                        Vec::new(),
                        &envelope,
                        "source",
                        7,
                        decision.clone(),
                        Some(envelope.clone()),
                        None,
                        nonce.clone(),
                        "pending-request",
                        None,
                    ))
                    .unwrap();
                f.receipt(
                    &envelope,
                    Some(if failed {
                        ReceiptStatus::Failed {
                            code: "ledger.failed".to_owned(),
                        }
                    } else {
                        ReceiptStatus::Success
                    }),
                );
                f.drain().unwrap();
                let rows: Vec<_> = f
                    .rows()
                    .into_iter()
                    .filter(|row| row["envelope_hash"] == envelope.as_str())
                    .collect();
                assert_eq!(rows.len(), 1, "{rows:?}");
                assert_eq!(rows[0]["kind"], "value_action_pending");
                assert_eq!(
                    rows[0]["policy_decision"],
                    serde_json::to_value(decision).unwrap()
                );
                assert_eq!(
                    rows[0]["approval_nonce"],
                    serde_json::to_value(nonce).unwrap()
                );
                assert_eq!(rows[0]["tool"], "stellar_pay_commit");
            }
        }
    }

    /// No receipt status selects an audit row: every receipt-only case,
    /// `Failed` included, leaves the log untouched. Delivery of an identifier
    /// the verified window state does not hold refuses before any append.
    #[test]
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
            assert_eq!(f.drain().unwrap(), DeliveryReport::default(), "{label}");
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

    /// An authentic owed expiry over a retained history with a broken
    /// archive link: the drain leaves the audit bytes unchanged, keeps the
    /// obligation, and logs the integrity refusal at WARN with the profile
    /// and its code.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_unreadable_history_leaves_the_expiry_owed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::audit_log::rotation::test_seam::set_rotation_threshold;
        use stellar_agent_core::audit_log::test_helpers::break_newest_archive_link;
        use stellar_agent_core::audit_log::{AuditEntry, NewToolInvocation, PolicyDecision};

        let f = drain_fixture("unreadable-history");
        let decision_id = f.committed_expiry(&"c1".repeat(32)).await;
        let unrelated = |request_id: &str| {
            AuditEntry::new_tool_invocation(NewToolInvocation::new(
                "stellar_balance",
                "stellar:testnet",
                Vec::new(),
                PolicyDecision::Allow,
                request_id,
            ))
        };
        {
            let writer = f.writer();
            let mut guard = writer.lock().unwrap();
            guard.write_entry(unrelated("archived")).unwrap();
            let size = std::fs::metadata(&f.profile.audit_log_path).unwrap().len();
            let threshold = set_rotation_threshold(&f.profile.audit_log_path, size);
            guard.write_entry(unrelated("active")).unwrap();
            drop(threshold);
        }
        break_newest_archive_link(&f.profile.audit_log_path);
        let active = std::fs::read(&f.profile.audit_log_path).unwrap();
        let mut refused = None;
        let logs = stellar_agent_test_support::with_captured_logs(|| {
            refused = Some(f.drain());
        });
        let code = refused.unwrap().map(|_| ()).unwrap_err().code().to_owned();
        assert_eq!(
            std::fs::read(&f.profile.audit_log_path).unwrap(),
            active,
            "no expiry event is written"
        );
        assert_eq!(
            f.window
                .owed_accounting_expiries(&f.profile)
                .unwrap()
                .unacknowledged,
            vec![decision_id],
            "the obligation stays owed"
        );
        let line = logs
            .lines()
            .find(|line| line.contains("accounting delivery refused"));
        assert!(
            line.is_some_and(|line| line.contains("WARN")
                && line.contains("unreadable-history")
                && line.contains(code.as_str())
                && line.contains("audit.")),
            "the refusal is logged with the profile and its code: {logs}"
        );
    }

    /// Receipt-only reconciliation leaves the pending row, with its witness,
    /// as the one row of the submission.
    #[test]
    #[serial_test::serial]
    fn pending_witness_survives_cli_reconciliation() {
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
            f.drain().unwrap();
            let rows: Vec<_> = f
                .rows()
                .into_iter()
                .filter(|row| row["envelope_hash"] == envelope.as_str())
                .collect();
            assert_eq!(rows.len(), 1, "{label}: {rows:?}");
            assert_eq!(rows[0]["kind"], "value_action_pending");
            assert_eq!(rows[0]["witness"], serde_json::to_value(&witness).unwrap());
        }
    }

    /// The gate drain delivers an obligation an earlier pass left even when
    /// its own pass refuses. With the window lock held, the pass cannot commit
    /// the due expiry, and the old event is still appended. Once the lock is
    /// released, the next pass acknowledges it without a second row.
    #[tokio::test]
    #[serial_test::serial]
    async fn the_gate_drain_delivers_an_old_obligation_after_a_refused_pass() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let mut f = drain_fixture("gate-refused-drain");
        f.window = PersistedWindowStore::for_profile(&f.name);
        f.receipts = ReceiptStore::open(&f.name).unwrap();
        let old = f.committed_expiry(&"c1".repeat(32)).await;
        f.expired_hold(&"c2".repeat(32));
        let expiry_rows = |decision_id: &str| {
            f.rows()
                .iter()
                .filter(|row| {
                    row["kind"] == "submission_accounting_expired"
                        && row["decision_id"] == decision_id
                })
                .count()
        };
        let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
        let pass = || async {
            reconcile_open_reservations(
                &f.profile,
                &f.name,
                ProfileOrigin::Persisted,
                &client,
                None,
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                None,
            )
            .await;
        };

        let lock = stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
            f.window.path(),
            &f.profile.policy_window_state_key_id,
        )
        .unwrap();
        pass().await;
        assert_eq!(
            f.window.pending_reservations(&f.profile).unwrap().len(),
            1,
            "the refused pass commits nothing"
        );
        assert_eq!(
            expiry_rows(&old),
            1,
            "the old event is appended after the refused pass"
        );
        assert_eq!(
            f.window
                .owed_accounting_expiries(&f.profile)
                .unwrap()
                .unacknowledged,
            vec![old.clone()],
            "the held lock refuses the acknowledgement"
        );
        drop(lock);

        pass().await;
        assert_eq!(expiry_rows(&old), 1, "no second row");
        assert!(
            f.window
                .pending_reservations(&f.profile)
                .unwrap()
                .is_empty()
        );
        assert!(
            f.window
                .owed_accounting_expiries(&f.profile)
                .unwrap()
                .unacknowledged
                .is_empty()
        );
        assert_eq!(
            f.rows()
                .iter()
                .filter(|row| row["kind"] == "submission_accounting_expired")
                .count(),
            2,
            "each decision has one row"
        );
    }
}

#[cfg(test)]
pub(crate) mod intent_gate_fixture {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test fixture assertions")]
    use super::*;
    use stellar_agent_core::policy::v1::criteria::state_store::StateKey;
    use stellar_agent_core::profile::schema::PolicyEngineKind;
    use stellar_xdr::{OperationBody, TransactionEnvelope};
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

    pub(crate) struct IntentGateState {
        name: String,
        store: PersistedWindowStore,
        endpoint: MockServer,
        clock: stellar_agent_network::clock::TestClockGuard,
        query_clock: stellar_agent_core::policy::v1::criteria::state_store::QueryTimeGuard,
        key: StateKey,
    }

    impl IntentGateState {
        pub(crate) async fn seed(name: &str, profile: &mut Profile) -> Self {
            let descriptor =
                crate::commands::policy_engine::tool_descriptor("*", ToolValueKind::ReadOnly, "");
            Self::seed_for_tool(name, profile, &descriptor).await
        }

        pub(crate) async fn seed_for_tool(
            name: &str,
            profile: &mut Profile,
            descriptor: &stellar_agent_core::policy::ToolDescriptor,
        ) -> Self {
            let clock = stellar_agent_network::clock::set_now_ms_for_test(1000);
            let query_clock =
                stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(
                    1000,
                );
            let endpoint = MockServer::start().await;
            Mock::given(method("POST")).respond_with(|request: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let result = match body["method"].as_str().unwrap() {
                    "getNetwork" => stellar_agent_test_support::signed_envelope::get_network_result(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE),
                    "getLatestLedger" => serde_json::json!({"id": "ab".repeat(32), "sequence": 101, "protocolVersion": 27}),
                    method => panic!("unexpected observation request {method}"),
                };
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"jsonrpc":"2.0", "id":body["id"], "result":result}))
            }).mount(&endpoint).await;
            let profiles = stellar_agent_core::profile::loader::default_profile_dir().unwrap();
            std::fs::create_dir_all(&profiles).unwrap();
            std::fs::write(profiles.join(format!("{name}.toml")), format!(
                "version = 2\nchain_id = \"stellar:testnet\"\nrpc_url = {:?}\nsecondary_rpc_url = {:?}\n",
                endpoint.uri(), stellar_agent_test_support::second_loopback_host(&endpoint.uri()),
            )).unwrap();
            profile.policy.engine = PolicyEngineKind::V1;
            let owner = ed25519_dalek::SigningKey::from_bytes(&[0x57; 32]);
            let owner_key = owner.verifying_key().to_bytes();
            let key = &profile.policy_owner_key_id;
            keyring_core::Entry::new(&key.service, &key.account)
                .unwrap()
                .set_password(
                    &stellar_agent_core::profile::owner_key::encode_owner_public_key(&owner_key),
                )
                .unwrap();
            let mut policy = format!(
                "version = 1\nscope = \"profile:{name}\"\n[[rules]]\nmatch = {{ tool = {:?}, chain = \"*\" }}\ncriteria = [{{ kind = \"rate_limit\", window = \"1w\", max_calls = 1 }}]\ndecision = \"allow\"\n",
                descriptor.name
            );
            if descriptor.name != "*" {
                policy.push_str("[[rules]]\nmatch = { tool = \"*\", chain = \"*\" }\ncriteria = []\ndecision = \"allow\"\n");
            }
            let canonical =
                stellar_agent_core::policy::v1::canonical::canonical_bytes(&policy).unwrap();
            let digest = stellar_agent_core::policy::v1::signature::digest(&canonical);
            let signature = stellar_agent_core::policy::v1::signature::sign(&digest, &owner);
            let owner_g = stellar_strkey::ed25519::PublicKey(owner_key).to_string();
            let signed = format!(
                "{policy}\n[signature]\nowner_id = {:?}\nsig = {:?}\n",
                owner_g.as_str(),
                hex::encode(signature)
            );
            let policies = stellar_agent_core::profile::schema::default_policy_dir().unwrap();
            std::fs::create_dir_all(&policies).unwrap();
            std::fs::write(policies.join(format!("{name}.toml")), signed).unwrap();
            let engine =
                build_v1_policy_engine("fixture", &profile.policy.engine, profile, name).unwrap();
            let sizing = engine.size_no_value(descriptor, profile, 1000).unwrap();
            assert_eq!(sizing.entries().len(), 1);
            let key = sizing.entries()[0].key().clone();
            let (fixture, envelope) =
                stellar_agent_network::signed_intent::test_helpers::intent_fixture_plan(1, 1);
            let TransactionEnvelope::Tx(tx) = envelope else {
                panic!("transaction")
            };
            let OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
                panic!("invoke")
            };
            let plan = fixture
                .classify_purpose(&op.host_function, None)
                .unwrap()
                .with_envelope_max_ledger(100)
                .unwrap();
            let plan = stellar_agent_network::signed_intent::test_helpers::with_legs(
                &plan,
                sizing.entries(),
            );
            let store = PersistedWindowStore::for_profile(name);
            let _exposure = store.admit_signed_intent(profile, &plan).unwrap().expose();
            clock.set(2000);
            query_clock.set(2000);
            Self {
                name: name.into(),
                store,
                endpoint,
                clock,
                query_clock,
                key,
            }
        }

        pub(crate) async fn assert_closed(&self, profile: &Profile, count: u32) {
            let views = self.store.signed_intents(&self.name, profile).unwrap();
            assert_eq!(views.len(), 1);
            assert_eq!(views[0].expiry_observed_at_ms, Some(2000));
            assert_eq!(views[0].accounting_horizon, "604802000");
            let engine =
                build_v1_policy_engine("fixture", &profile.policy.engine, profile, &self.name)
                    .unwrap();
            assert_eq!(
                engine
                    .window_state_store()
                    .unwrap()
                    .query_window(&self.key, if count == 0 { 604802001 } else { 2000 })
                    .unwrap(),
                (i128::from(count), count)
            );
            assert_eq!(self.endpoint.received_requests().await.unwrap().len(), 4);
        }

        pub(crate) fn after_retention(&self) {
            self.clock.set(604802001);
            self.query_clock.set(604802001);
        }

        pub(crate) fn bytes(&self) -> Vec<u8> {
            std::fs::read(self.store.path()).unwrap()
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn early_observation_precedes_window_gate() {
        let (_home, _guard) = home();
        let name = "intent-refresh";
        let mut profile =
            Profile::builder_testnet_named(name, "signer", "account", "nonce", name).build();
        let state = IntentGateState::seed(name, &mut profile).await;
        let engine =
            build_v1_policy_engine("fixture", &profile.policy.engine, &profile, name).unwrap();
        let memory = engine.window_state_store().unwrap();
        assert_eq!(memory.query_window(&state.key, 2000).unwrap(), (1, 1));
        for after in [false, false, true] {
            if after {
                state.after_retention();
            }
            stellar_agent_network::submission_flow::observe_and_refresh_intents(
                &profile,
                name,
                engine.as_ref(),
            )
            .await
            .unwrap();
            let now = if after { 604802001 } else { 2000 };
            let expected = if after { (0, 0) } else { (1, 1) };
            assert_eq!(memory.query_window(&state.key, now).unwrap(), expected);
            state.assert_closed(&profile, u32::from(!after)).await;
        }
    }

    pub(crate) fn home() -> (
        stellar_agent_test_support::sandbox::StateSandbox,
        stellar_agent_test_support::StellarAgentHomeGuard,
    ) {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        (home, guard)
    }
}
