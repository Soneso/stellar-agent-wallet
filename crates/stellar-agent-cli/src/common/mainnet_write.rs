//! The steps every classic CLI verb takes on mainnet from the signer choice
//! to the submit.
//!
//! A verb builds its unsigned envelope, evaluates the verified policy, checks
//! the fee and obtains its witness in its own mainnet pipeline. It then hands
//! the result to [`authorize_and_submit`], which runs the same order for all
//! four verbs:
//!
//! 1. the enrolled signer proof, which reads the identity record and never a
//!    seed;
//! 2. decision authority, with passkey confirmation for approval rules;
//!    an envelope record's summary names the latest ledger from the
//!    operational check, and a canonical record's shows its stored intent;
//! 3. for a canonical record, the rebuild of its envelope from the stored
//!    intent with a fresh sequence, fee, deadline and oracle check;
//! 4. the consent drain, the audit readiness, and the recorder preparation;
//! 5. the authorization mint and the operation attempt, committed as
//!    `Sending` before any signature: a canonical record mints inside the
//!    attempt's begin, an envelope record mints, then begins;
//! 6. the signer, the authorized attach, the submission observation, and the
//!    authorized submit.
//!
//! No step before the mint touches a seed or a device, and no refusal there
//! leaves a record. A refusal after the mint invalidates the open
//! authorization at the stage [`refusal_stage`] selects, and renders the
//! original refusal through [`render_mainnet_refusal`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use stellar_agent_core::approval::witness::ApprovalWitness;
use stellar_agent_core::cross_check::ThresholdSet;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{
    AuthError, FeeSource, InternalError, ValidationError, WalletError,
};
use stellar_agent_core::mainnet::oracle::require_mainnet_oracle;
use stellar_agent_core::profile::Profile;
use stellar_agent_core::profile::name::ResolvedProfileName;
use stellar_agent_network::cross_check::CrossCheckWitness;
use stellar_agent_network::cross_check::{ClassicInputs, CrossCheckOutcome};
use stellar_agent_network::fees::ClassicFeeChoice;
use stellar_agent_network::keyring::{EnrolledRole, enrolled_signer};
use stellar_agent_network::mainnet::audit_readiness::audit_readiness;
use stellar_agent_network::mainnet::resolve::{
    InvalidationStage, TxSignRequest, invalidate_unconsumed, resolve_canonical_tx_sign,
    resolve_tx_sign,
};
use stellar_agent_network::mainnet::{AuthorizationId, MainnetAuthorizationError, MainnetConsumer};
use stellar_agent_network::operation_entry::{
    CanonicalRebuild, CanonicalRebuildRequest, begin_canonical_attempt, begin_classic_attempt,
    next_attempt_link, preparation_intent, rebuild_canonical,
};
use stellar_agent_network::operational::OperationalReport;
use stellar_agent_network::policy_state::{OperationHandle, PersistedWindowStore};
use stellar_agent_network::signing::envelope_signing::attach_signature_authorized;
use stellar_agent_network::submit::SubmissionResult;
use stellar_agent_network::{
    MainnetEndpointFlags, MainnetSubmitGrant, MainnetWriteContext, NetworkContext,
    StellarRpcClient, submit_authorized_transaction_and_wait,
};

use crate::commands::approve::approval_store_dir;
use crate::commands::policy_engine::{MainnetEvaluation, MainnetPolicy, MainnetVerdict};
use crate::commands::submission_record::{error_envelope, prepare_mainnet_recorder};
use crate::commands::value_audit::drain_consent_rows_before_signing;
use crate::common::mainnet_confirm::{
    ConfirmDecision, MainnetWriteSummary, cli_mainnet_authority, render_authority_refusal,
};
use crate::common::signer_ceremony::{MainnetSignerChoice, mainnet_signer};

/// The message of `network.mainnet_authorization_refused` when the signature
/// was withheld.
const WITHHELD_TEXT: &str =
    "the mainnet write was refused; the signature was withheld and nothing was sent";

/// The message of `network.mainnet_authorization_refused` when the submission
/// was refused after signing.
const AFTER_SIGNING_TEXT: &str =
    "the mainnet write was refused; the submission was refused after signing and nothing was sent";

/// The sentence a refusal under [`RenderStage::SignatureWithheld`] gains.
const WITHHELD_SENTENCE: &str = "The signature was withheld and nothing was sent.";

/// The wire code whose message [`render_mainnet_refusal`] replaces.
const AUTHORIZATION_REFUSED: &str = "network.mainnet_authorization_refused";

/// The sentence the enrolled-signer refusal gains for the Ledger choice.
const LEDGER_ENROLLMENT_SENTENCE: &str = "A Ledger key cannot be enrolled as the mainnet signer: \
                                          profile enroll-signer takes --secret-env only.";

/// Checks retained provenance and delivery before readiness or signing.
fn consent_delivered(
    profile: &Profile,
    name: &str,
    witness: Option<&ApprovalWitness>,
) -> Result<(), WalletError> {
    let Some(witness) = witness else {
        return Ok(());
    };
    consent_test::run(profile, name, witness);
    let store = PersistedWindowStore::for_profile(name);
    stellar_agent_network::operation_entry::require_consent_delivery(
        &store,
        profile,
        name,
        witness,
        || {
            crate::commands::value_audit::require_value_audit_writer(profile, name)
                .map(|writer| (writer, ()))
        },
    )
}

/// The directory holding the stored profile files.
///
/// # Errors
///
/// `internal.unexpected_state` when the directory cannot be determined.
pub(crate) fn mainnet_profiles_dir() -> Result<PathBuf, WalletError> {
    stellar_agent_core::profile::schema::default_profile_dir().map_err(|err| {
        WalletError::Internal(InternalError::UnexpectedState {
            detail: format!("could not determine profile directory: {err}"),
        })
    })
}

/// The structural refusal of a build without mainnet writes.
///
/// A verb checks it before the signer choice, so such a build reports one
/// code, `network.mainnet_write_forbidden`, for every mainnet run whatever
/// signer flags it carries. A build with mainnet writes returns `None`.
#[cfg(not(feature = "mainnet-write"))]
pub(crate) fn mainnet_write_build_refusal() -> Option<WalletError> {
    Some(WalletError::Network(
        stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
    ))
}

/// The structural refusal of a build without mainnet writes.
///
/// A verb checks it before the signer choice, so such a build reports one
/// code, `network.mainnet_write_forbidden`, for every mainnet run whatever
/// signer flags it carries. A build with mainnet writes returns `None`.
#[cfg(feature = "mainnet-write")]
pub(crate) fn mainnet_write_build_refusal() -> Option<WalletError> {
    None
}

/// Builds the mainnet write context of the explicitly selected stored
/// profile.
///
/// `profile` is the merged profile the verb loaded. The context holds the
/// stored profile, read without overlays, and every later step takes its
/// profile from the context. Every mainnet verb builds its context here
/// first, so a stored profile without a usable oracle refuses before any
/// endpoint read, keyring read, or signature.
///
/// # Errors
///
/// `network.mainnet_write_forbidden` in a build without mainnet writes and
/// for every refused selection, the loader's code when the stored profile
/// cannot be read, and `profile.mainnet_oracle_required` when the stored
/// profile names no usable oracle.
pub(crate) fn mainnet_context(
    profile: &Profile,
    resolved: &ResolvedProfileName,
    flags: MainnetEndpointFlags,
) -> Result<MainnetWriteContext, WalletError> {
    let profiles_dir = mainnet_profiles_dir()?;
    let context = NetworkContext::mainnet_write(profile, resolved, &profiles_dir, flags)?;
    require_mainnet_oracle(context.profile())?;
    Ok(apply_test_routes(context))
}

/// Refuses an engine other than V1 on mainnet: only the V1 engine yields
/// the verified policy and the enablement the authorization binds.
///
/// # Errors
///
/// `network.mainnet_write_forbidden` naming the profile's engine kind.
pub(crate) fn require_v1_engine(
    verb: &str,
    context: &MainnetWriteContext,
) -> Result<(), Envelope<()>> {
    let kind = &context.profile().policy.engine;
    if matches!(
        kind,
        stellar_agent_core::profile::schema::PolicyEngineKind::V1
    ) {
        return Ok(());
    }
    Err(Envelope::<()>::err_raw(
        "network.mainnet_write_forbidden",
        format!(
            "{verb} on mainnet requires the v1 policy engine; the profile's engine is {kind:?}; \
             set policy.engine to v1, then run profile sign-policy and profile enable-mainnet"
        ),
    ))
}

/// Everything [`authorize_and_submit`] takes from the verb.
pub(crate) struct MainnetWriteRequest<'a> {
    /// The validated stored profile and endpoint.
    pub(crate) context: &'a MainnetWriteContext,
    /// The directory holding the stored profile files.
    pub(crate) profiles_dir: &'a Path,
    /// The verb's name in messages.
    pub(crate) verb: &'static str,
    /// The policy tool of the consumer.
    pub(crate) tool: &'static str,
    /// The verb consuming the authorization.
    pub(crate) consumer: MainnetConsumer,
    /// The unsigned envelope, base64.
    pub(crate) unsigned_xdr: &'a str,
    /// The context's primary client, which served every read.
    pub(crate) client: &'a StellarRpcClient,
    /// The budget of the resolver's endpoint probe.
    pub(crate) probe_deadline: Duration,
    /// The budget of the submission.
    pub(crate) submit_timeout: Duration,
    /// The source account the enrolled signer must be.
    pub(crate) source: &'a str,
    /// The flag that supplies the source account.
    pub(crate) source_flag: &'static str,
    /// The signer the flags chose.
    pub(crate) signer: MainnetSignerChoice,
    /// The verified policy and its enablement.
    pub(crate) policy: &'a MainnetPolicy,
    /// The policy's verdict and the effects it sized.
    pub(crate) evaluation: &'a MainnetEvaluation,
    /// The fee cap the summary shows.
    pub(crate) effective_cap: u32,
    /// The independent witness, when one was obtained.
    pub(crate) witness: Option<&'a CrossCheckWitness>,
    /// What the last operational check before the build observed on
    /// `client`; its deadline bounds the build's pre-send reads. Pay and
    /// claim run that check after reconciliation, the policy reload and the
    /// operation start; trustline and account creation run their only check
    /// before them. The submission observation reuses this report, and an
    /// envelope record's summary names its ledger.
    pub(crate) ledger: OperationalReport,
    /// The operation record the run signs under, opened before the
    /// confirmation; its next attempt opens with the mint and commits
    /// `Sending` before the signature.
    pub(crate) operation: Option<&'a OperationHandle>,
    /// The inputs that rebuild a canonical record's envelope after the
    /// confirmation. Without them the run signs `unsigned_xdr`, which the
    /// resolver refuses for a canonical record.
    pub(crate) rebuild: Option<RebuildInputs<'a>>,
}

/// The verb's inputs to [`rebuild_canonical`] besides the stored intent.
pub(crate) struct RebuildInputs<'a> {
    /// The caller's fee choice.
    pub(crate) fee_choice: ClassicFeeChoice,
    /// The fee per operation a profile-default choice gives.
    pub(crate) default_fee_per_op_stroops: u32,
    /// Where `default_fee_per_op_stroops` comes from, which the rebuild's
    /// fee-cap refusal names.
    pub(crate) default_fee_source: FeeSource,
    /// The oracle observations of the operation; the rebuild's fresh source
    /// read replaces their source observation.
    pub(crate) witness_inputs: ClassicInputs,
    /// The cross-check thresholds.
    pub(crate) thresholds: &'a ThresholdSet<'a>,
}

/// A mainnet submission whose primary endpoint reported success.
/// The receipt remains unresolved until checked status recovery establishes the outcome.
#[derive(Debug)]
pub(crate) struct MainnetSubmitted {
    /// The signed envelope that was sent.
    pub(crate) signed_xdr: String,
    /// What the network answered.
    pub(crate) result: SubmissionResult,
    /// The rebuild the signed envelope came from, for a canonical record.
    pub(crate) rebuilt: Option<CanonicalRebuild>,
}

impl MainnetSubmitted {
    /// The fee per operation of the signed envelope: the rebuild's, else
    /// `stored`, the fee of the record's envelope.
    pub(crate) fn fee_per_op_stroops(&self, stored: u32) -> u32 {
        self.rebuilt
            .as_ref()
            .map_or(stored, |rebuilt| rebuilt.fee_per_op_stroops)
    }

    /// The oracle outcome bound to the signed envelope: the rebuild's, else
    /// `stored`, the one bound to the record's envelope.
    pub(crate) fn cross_check<'a>(
        &'a self,
        stored: &'a CrossCheckOutcome,
    ) -> &'a CrossCheckOutcome {
        self.rebuilt
            .as_ref()
            .map_or(stored, |rebuilt| &rebuilt.cross_check)
    }
}

/// How a refusal from the consent drain on is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenderStage {
    /// The refusal came before a signature left the attach.
    SignatureWithheld,
    /// The submission refused the signed envelope before the send.
    AfterSigning,
}

/// The step of [`authorize_and_submit`] a refusal came from, from the consent
/// drain on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PipelineStep {
    /// The consent drain before the signing key loads.
    ConsentDrain,
    /// The audit readiness proof.
    Readiness,
    /// The recorder preparation.
    RecorderPreparation,
    /// The rebuild of a canonical envelope, or the authorization resolver.
    Resolver,
    /// The operation attempt: after the mint for an envelope record, and
    /// with the mint for a canonical record.
    Attempt,
    /// The signer constructor after the mint.
    SignerConstruction,
    /// The authorized attach.
    Attach {
        /// Whether lazy signer acquisition (the keyring handle or lazy Ledger
        /// open/key check) returned the error.
        handle_failed: bool,
    },
    /// The authorized submit.
    Submit {
        /// Whether the authorized pre-send hook was entered.
        pre_send_entered: bool,
    },
}

/// The render stage and the invalidation stage of a refusal at `step`.
///
/// The steps before the mint invalidate nothing. A refused operation
/// attempt means signing was refused. A failure of the signer constructor,
/// or of lazy signer acquisition (keyring handle or lazy Ledger open/key
/// check) inside the attach, means the signer was unavailable; every other
/// attach refusal means signing was refused. Once the authorization is
/// claimed, invalidation refuses with `NotOpen` and holds stay reserved
/// until expiry. A submit refusal before the pre-send hook is the submit
/// gate's, and one inside it the hook's. No stage is derived from an error
/// code.
#[must_use]
fn refusal_stage(step: PipelineStep) -> (RenderStage, Option<InvalidationStage>) {
    match step {
        PipelineStep::ConsentDrain
        | PipelineStep::Readiness
        | PipelineStep::RecorderPreparation
        | PipelineStep::Resolver => (RenderStage::SignatureWithheld, None),
        PipelineStep::Attempt => (
            RenderStage::SignatureWithheld,
            Some(InvalidationStage::SignRefused),
        ),
        PipelineStep::SignerConstruction => (
            RenderStage::SignatureWithheld,
            Some(InvalidationStage::SignerUnavailable),
        ),
        PipelineStep::Attach { handle_failed } => (
            RenderStage::SignatureWithheld,
            Some(if handle_failed {
                InvalidationStage::SignerUnavailable
            } else {
                InvalidationStage::SignRefused
            }),
        ),
        PipelineStep::Submit { pre_send_entered } => (
            RenderStage::AfterSigning,
            Some(if pre_send_entered {
                InvalidationStage::PreSendRefused
            } else {
                InvalidationStage::SubmitGateRefused
            }),
        ),
    }
}

/// Renders a mainnet refusal from the consent drain on.
///
/// The envelope is the submit path's, so a policy denial keeps its
/// `policy.deny.*` code and an unknown outcome keeps its details. A
/// `network.mainnet_authorization_refused` says whether the signature was
/// withheld or the submission was refused after signing. Every other code
/// keeps its message, and under [`RenderStage::SignatureWithheld`] gains the
/// sentence that nothing was sent, after a period when the message does not
/// already end in one; after signing a submit error may concern a
/// transaction that left, so its message stays.
#[must_use]
fn render_mainnet_refusal(
    err: &WalletError,
    stage: RenderStage,
    signed_xdr: &str,
    verb: &str,
) -> Envelope<()> {
    let mut envelope = error_envelope(err, signed_xdr, verb);
    if let Some(error) = envelope.error.as_mut() {
        if error.code == AUTHORIZATION_REFUSED {
            error.message = match stage {
                RenderStage::SignatureWithheld => WITHHELD_TEXT,
                RenderStage::AfterSigning => AFTER_SIGNING_TEXT,
            }
            .to_owned();
        } else if stage == RenderStage::SignatureWithheld {
            let separator = if error.message.ends_with(['.', '!', '?']) {
                " "
            } else {
                ". "
            };
            error.message.push_str(separator);
            error.message.push_str(WITHHELD_SENTENCE);
        }
    }
    envelope
}

/// The confirmation's decision for `verdict`.
fn confirm_decision(verdict: MainnetVerdict) -> ConfirmDecision {
    match verdict {
        MainnetVerdict::Allow => ConfirmDecision::Allow,
        MainnetVerdict::RequireApproval { ttl_ms } => ConfirmDecision::RequireApproval { ttl_ms },
    }
}

/// Sets `flag`, the verb's own source flag, on an enrolled-identity refusal.
fn name_source_flag(mut err: WalletError, flag: &'static str) -> WalletError {
    if let WalletError::Auth(AuthError::EnrolledIdentityUnusable { source_flag, .. }) = &mut err {
        *source_flag = Some(flag);
    }
    err
}

/// The enrolled-signer refusal, with the Ledger sentence for the Ledger
/// choice.
fn enrollment_refusal(err: &WalletError, choice: &MainnetSignerChoice) -> Envelope<()> {
    let mut envelope = Envelope::<()>::err(err);
    if matches!(choice, MainnetSignerChoice::Ledger { .. })
        && let Some(error) = envelope.error.as_mut()
    {
        error.message.push(' ');
        error.message.push_str(LEDGER_ENROLLMENT_SENTENCE);
    }
    envelope
}

/// The open authorization a refusal after the mint invalidates.
struct Minted<'a> {
    store: &'a PersistedWindowStore,
    context: &'a MainnetWriteContext,
    id: AuthorizationId,
}

/// Renders the refusal `err` at `step`, invalidating the open authorization
/// when the step's stage selects an invalidation.
///
/// The invalidation helper logs its own refusal once; this function adds no
/// log line and always renders the original refusal.
fn refused(
    step: PipelineStep,
    err: &WalletError,
    signed_xdr: &str,
    verb: &str,
    minted: Option<&Minted<'_>>,
) -> Envelope<()> {
    let (render, invalidation) = refusal_stage(step);
    if let (Some(stage), Some(minted)) = (invalidation, minted) {
        let result = invalidate_unconsumed(minted.store, minted.context, minted.id, stage);
        record_invalidation(stage, &result);
    }
    render_mainnet_refusal(err, render, signed_xdr, verb)
}

/// Runs a mainnet write from the signer choice to the submit.
///
/// The enrolled proof and the confirmation run before the rebuild of a
/// canonical record's envelope, the consent drain, the readiness proof, the
/// recorder preparation and the mint, and the signer is constructed only
/// after the mint. The confirmation's challenge is `unsigned_xdr`, the
/// record's stored envelope; for a canonical record it shows and covers the
/// stored intent. A canonical record signs the rebuilt envelope, with the
/// oracle outcome bound to it, and returns the rebuild in
/// [`MainnetSubmitted::rebuilt`].
///
/// # Errors
///
/// A refusal before the rebuild renders with its own code. From the rebuild
/// on, every refusal renders through [`render_mainnet_refusal`] at the stage
/// [`refusal_stage`] selects.
pub(crate) async fn authorize_and_submit(
    req: MainnetWriteRequest<'_>,
) -> Result<MainnetSubmitted, Envelope<()>> {
    Box::pin(authorize_and_submit_inner(req)).await
}

async fn authorize_and_submit_inner(
    req: MainnetWriteRequest<'_>,
) -> Result<MainnetSubmitted, Envelope<()>> {
    let MainnetWriteRequest {
        context,
        profiles_dir,
        verb,
        tool,
        consumer,
        unsigned_xdr,
        client,
        probe_deadline,
        submit_timeout,
        source,
        source_flag,
        signer: choice,
        policy,
        evaluation,
        effective_cap,
        witness: cross_check_witness,
        ledger,
        operation,
        rebuild,
    } = req;
    stellar_agent_network::signing::envelope_signing::check_envelope_address_forms(unsigned_xdr)
        .map_err(|e| Envelope::<()>::err(&e))?;
    let name = context.profile_name();
    let profile = context.profile();

    // The oracle confirms a negative answer of the primary endpoint after the
    // send. A stored oracle URL off the signed oracle host, or one whose
    // client cannot be built, is refused here, before anything is confirmed,
    // recorded or signed. The submit path checks the client against the
    // grant's signed oracle scope again before any oracle request.
    let oracle = context
        .oracle_client(&policy.enablement)
        .map_err(|e| Envelope::<()>::err(&e))?;

    // The enrolled proof reads the identity record, never the seed, and
    // refuses an unenrolled key before any prompt or pending entry.
    let source_key = stellar_strkey::ed25519::PublicKey::from_string(source)
        .map_err(|_| {
            Envelope::<()>::err(&WalletError::Validation(ValidationError::address_argument(
                source_flag,
            )))
        })?
        .0;
    let enrolled = enrolled_signer(
        name,
        profiles_dir,
        profile,
        EnrolledRole::Agent,
        &source_key,
        &policy.verified.owner(),
    )
    .map_err(|e| enrollment_refusal(&name_source_flag(e, source_flag), &choice))?;

    // Both decisions require a valid summary. Approval rules present it
    // during the passkey ceremony, whose store closes before recorder use.
    let summary = MainnetWriteSummary::from_envelope(unsigned_xdr, consumer, effective_cap)
        .map_err(|e| Envelope::<()>::err(&e))?
        .with_ledger(ledger.clone());
    let store_path = approval_store_dir()
        .map_err(|e| Envelope::<()>::err(&e))?
        .join(format!("{name}.toml"));
    let mut witness: Option<ApprovalWitness> = None;
    let authority = cli_mainnet_authority(
        &evaluation.decision,
        confirm_decision(evaluation.verdict),
        &summary,
        context,
        &policy.verified,
        &store_path,
        operation,
        evaluation.verdict.audit_decision(),
        &mut witness,
    )
    .await
    .map_err(|r| render_authority_refusal(verb, r))?;

    // A canonical record signs an envelope rebuilt after the confirmation,
    // so a slow consent leaves no stale sequence, fee, deadline or oracle
    // observation; the confirmation covered the stored intent.
    let canonical = match (operation, rebuild) {
        (Some(handle), Some(inputs)) => preparation_intent(handle, profile, &policy.verified)
            .map_err(|e| refused(PipelineStep::Resolver, &e, "", verb, None))?
            .map(|intent| (handle, intent, inputs)),
        _ => None,
    };
    let (rebuilt, post_consent_report) = match &canonical {
        Some((handle, _intent, inputs)) => {
            let request = CanonicalRebuildRequest {
                policy: &policy.verified,
                client,
                deadline: stellar_agent_network::operational::readiness_deadline(),
                intent: handle.intent(),
                fee_choice: inputs.fee_choice,
                default_fee_per_op_stroops: inputs.default_fee_per_op_stroops,
                default_fee_source: inputs.default_fee_source.clone(),
                fee_cap_stroops: effective_cap,
                witness_inputs: inputs.witness_inputs.clone(),
                thresholds: inputs.thresholds,
                tool,
                // A successor also stays inside the record's execution window,
                // which the first attempt's authority set.
                authority_end_ms: match &authority {
                    stellar_agent_network::mainnet::authority::MainnetAuthority::Approval(
                        approval,
                    ) => approval.expires_at_ms(),
                    stellar_agent_network::mainnet::authority::MainnetAuthority::Policy(policy) => {
                        policy.governing_until_ms()
                    }
                }
                .min(handle.execution_expires_at_ms().unwrap_or(u64::MAX)),
            };
            let rebuilt = rebuild_canonical(context, &request)
                .await
                .map_err(|e| refused(PipelineStep::Resolver, &e, "", verb, None))?;
            let report = rebuilt.report.clone();
            (Some(rebuilt), report)
        }
        None => {
            // Envelope execution acquires a fresh post-consent readiness report
            // before consent drain, mint, or attempt begin; never reuse the
            // pre-consent report across a potentially slow ceremony.
            let report = super::network::check_endpoint_ready(
                client,
                stellar_agent_network::operational::readiness_deadline(),
            )
            .await
            .map_err(|e| refused(PipelineStep::Resolver, &e, "", verb, None))?;
            (None, report)
        }
    };
    let (unsigned_xdr, cross_check_witness) = match &rebuilt {
        Some(rebuilt) => (
            rebuilt.unsigned_envelope_b64.as_str(),
            rebuilt.cross_check.witness(),
        ),
        None => (unsigned_xdr, cross_check_witness),
    };

    drain_consent_rows_before_signing(profile, name)
        .map_err(|e| refused(PipelineStep::ConsentDrain, &e, "", verb, None))?;
    consent_delivered(
        profile,
        name,
        match &authority {
            stellar_agent_network::mainnet::authority::MainnetAuthority::Approval(approval) => {
                Some(approval.witness())
            }
            stellar_agent_network::mainnet::authority::MainnetAuthority::Policy(_) => None,
        },
    )
    .map_err(|e| refused(PipelineStep::ConsentDrain, &e, "", verb, None))?;
    let readiness = audit_readiness(profile, name)
        .map_err(|e| refused(PipelineStep::Readiness, &e, "", verb, None))?;
    let prepared = prepare_mainnet_recorder(
        context,
        tool,
        evaluation.verdict.audit_decision(),
        evaluation.decision.provenance(),
        evaluation.decision.value_effects(),
        &readiness,
        cross_check_witness,
        &authority,
    )
    .map_err(|e| refused(PipelineStep::RecorderPreparation, &e, "", verb, None))?;

    let window_store = PersistedWindowStore::for_profile(name);
    let request = TxSignRequest {
        context,
        consumer,
        unsigned_envelope_xdr: unsigned_xdr,
        client,
        probe_deadline,
        witness: cross_check_witness,
        signer: &enrolled,
        policy: &policy.verified,
        enablement: &policy.enablement,
        authority: &authority,
        audit: readiness,
        store: &window_store,
        operation: operation.map(next_attempt_link),
        restriction: None,
        sac_payment_context: None,
    };
    let resolver_refused = |e: MainnetAuthorizationError| {
        refused(
            PipelineStep::Resolver,
            &WalletError::from(e),
            "",
            verb,
            None,
        )
    };
    // The attempt commits `Sending` with its authorization before any
    // signature, so a crash from here on never reads as a run that signed
    // nothing. A canonical record's mint, approval consumption and attempt
    // commit together, so a refused begin leaves no authorization to
    // invalidate.
    let (auth, attempt) = match &canonical {
        Some((handle, _, _)) => {
            let pending = resolve_canonical_tx_sign(request)
                .await
                .map_err(resolver_refused)?;
            let (attempt, auth) = begin_canonical_attempt(
                prepared.audit_writer(),
                prepared.request_id(),
                handle,
                unsigned_xdr,
                pending,
            )
            .map_err(|e| refused(PipelineStep::Attempt, &e, "", verb, None))?;
            (auth, Some(attempt))
        }
        None => {
            let auth = resolve_tx_sign(request).await.map_err(resolver_refused)?;
            let minted = Minted {
                store: &window_store,
                context,
                id: auth.id(),
            };
            let attempt = operation
                .map(|handle| {
                    begin_classic_attempt(
                        &window_store,
                        profile,
                        prepared.audit_writer(),
                        prepared.request_id(),
                        handle,
                        unsigned_xdr,
                    )
                    .map_err(|e| refused(PipelineStep::Attempt, &e, "", verb, Some(&minted)))
                })
                .transpose()?;
            (auth, attempt)
        }
    };
    let minted = Minted {
        store: &window_store,
        context,
        id: auth.id(),
    };
    let signer = match mainnet_signer(name, &choice, &enrolled, source, source_flag).await {
        Ok(signer) => signer,
        Err(e) => {
            let envelope = refused(
                PipelineStep::SignerConstruction,
                &e,
                "",
                verb,
                Some(&minted),
            );
            let recorder = prepared.bind_authorized(&auth, attempt, Default::default());
            record_bound_recorder(&recorder);
            recorder.end_refused_attempt(e.code());
            return Err(envelope);
        }
    };
    before_attach_test::run(name);
    let signed_xdr = match attach_signature_authorized(
        unsigned_xdr,
        signer.signer(),
        context.network_passphrase(),
        consumer,
        &auth,
    )
    .await
    {
        Ok(signed_xdr) => signed_xdr,
        Err(e) => {
            let envelope = refused(
                PipelineStep::Attach {
                    handle_failed: signer.handle_failed(),
                },
                &e,
                "",
                verb,
                Some(&minted),
            );
            let recorder = prepared.bind_authorized(&auth, attempt, Default::default());
            record_bound_recorder(&recorder);
            recorder.end_refused_attempt(e.code());
            return Err(envelope);
        }
    };
    // The oracle bound read runs after authorized signature attachment and
    // before submission, reusing the post-consent readiness report so the
    // primary sees no added request. Its deadline leaves the authorization
    // most of its lifetime. A failed or late oracle read stores no oracle
    // bound and changes no outcome.
    let observation = stellar_agent_network::policy_state::submission_observation(
        oracle.as_ref(),
        &post_consent_report,
        stellar_agent_network::policy_state::recovery::bound_read_deadline(&auth),
    )
    .await;
    let recorder = prepared.bind_authorized(&auth, attempt, observation);
    record_bound_recorder(&recorder);

    let signer_kind = choice.submission_kind();
    record_submission_kind(signer_kind);
    let result = submit_authorized_transaction_and_wait(
        client,
        oracle.as_ref(),
        &signed_xdr,
        submit_timeout,
        context.network_passphrase(),
        Some(signer_kind),
        &recorder,
        consumer,
        MainnetSubmitGrant::Tx(auth),
    )
    .await
    .map_err(|e| {
        let envelope = refused(
            PipelineStep::Submit {
                pre_send_entered: recorder.pre_send_entered(),
            },
            &e,
            &signed_xdr,
            verb,
            Some(&minted),
        );
        recorder.end_refused_attempt(e.code());
        envelope
    })?;
    emit_observation_guidance(&result.tx_hash);
    Ok(MainnetSubmitted {
        signed_xdr,
        result,
        rebuilt,
    })
}

fn emit_observation_guidance(tx_hash: &str) {
    let line = format!(
        "Primary endpoint reported SUCCESS for {tx_hash}. The mainnet receipt remains unresolved until checked recovery. Inspect it with stellar-agent tx status {tx_hash}."
    );
    record_observation_guidance(&line);
    #[allow(
        clippy::print_stderr,
        reason = "CLI submission observation and recovery guidance"
    )]
    {
        eprintln!("{line}");
    }
}

/// Returns `context` with the test route map of this thread, when a test set
/// one; production keeps every client on the profile's endpoints.
#[cfg(not(test))]
fn apply_test_routes(context: MainnetWriteContext) -> MainnetWriteContext {
    context
}

/// Records the stage and the result of an invalidation for the test seam;
/// production records nothing beyond the helper's own log line.
#[cfg(not(test))]
fn record_invalidation(_stage: InvalidationStage, _result: &Result<(), MainnetAuthorizationError>) {
}

/// Hands the bound recorder to the test seam; production does nothing.
#[cfg(not(test))]
fn record_bound_recorder(_recorder: &crate::commands::submission_record::StageMarkedRecorder<'_>) {}

/// Hands the signer kind the verb passes to the submit call to the test
/// seam; production does nothing.
#[cfg(not(test))]
fn record_submission_kind(_kind: stellar_agent_network::SubmissionSignerKind) {}

/// Records primary-observation guidance emitted on stderr for the test seam;
/// production does nothing beyond printing the line.
#[cfg(not(test))]
fn record_observation_guidance(_line: &str) {}

/// The production hook leaves signature attachment unchanged.
#[cfg(not(test))]
mod before_attach_test {
    pub(super) fn run(_name: &str) {}
}

#[cfg(test)]
pub(crate) mod before_attach_test {
    use std::cell::RefCell;
    pub(crate) type Hook = Box<dyn FnOnce()>;
    thread_local! {
        pub(crate) static HOOK: RefCell<Option<(String, Hook)>> = const { RefCell::new(None) };
    }
    pub(super) fn run(name: &str) {
        let hook = HOOK.with_borrow_mut(|slot| {
            if slot.as_ref().is_some_and(|(armed, _)| armed == name) {
                slot.take()
            } else {
                None
            }
        });
        if let Some((_, hook)) = hook {
            hook();
        }
    }
}

/// The production hook leaves consent delivery unchanged.
#[cfg(not(test))]
mod consent_test {
    pub(super) fn run(_profile: &super::Profile, _name: &str, _witness: &super::ApprovalWitness) {}
}

#[cfg(test)]
pub(crate) mod consent_test {
    use super::*;
    use std::cell::RefCell;
    type Hook = Box<dyn FnOnce(&Profile, &ApprovalWitness)>;
    thread_local! { static HOOK: RefCell<Option<(String, Hook)>> = const { RefCell::new(None) }; }
    pub(crate) struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            HOOK.with_borrow_mut(|hook| *hook = None);
        }
    }
    pub(crate) fn on_witness(
        name: &str,
        hook: impl FnOnce(&Profile, &ApprovalWitness) + 'static,
    ) -> Guard {
        HOOK.with_borrow_mut(|slot| *slot = Some((name.to_owned(), Box::new(hook))));
        Guard
    }
    pub(super) fn run(profile: &Profile, name: &str, witness: &ApprovalWitness) {
        let hook = HOOK.with_borrow_mut(|slot| {
            if slot.as_ref().is_some_and(|(armed, _)| armed == name) {
                slot.take()
            } else {
                None
            }
        });
        if let Some((_, hook)) = hook {
            hook(profile, witness);
        }
    }

    #[test]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, reason = "test assertions")]
    fn consent_delivery_policy_and_unenforced_bypasses_are_explicit() {
        use stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture;
        use stellar_agent_core::approval::witness::{
            ApprovalExpectation, ApprovedKind, verify_approval,
        };
        use stellar_agent_network::policy_state::approvals::{
            ConsentEvidenceDisableGuard, ConsentEvidenceEnforcementGuard,
        };
        let fixture = MainnetConsentFixture::new("delivery-delegate");
        let entry = fixture.payment(300_000);
        let policy = fixture.current_policy();
        let (pending, _) = fixture.consent(&entry);
        let blob = stellar_agent_network::operation_entry::persisted_attestation(
            &pending,
            &entry.approval_nonce,
        )
        .unwrap();
        let witness = verify_approval(
            &pending,
            fixture.profile(),
            fixture.name(),
            &entry.approval_nonce,
            &blob,
            &ApprovalExpectation {
                kind: ApprovedKind::Payment,
                subject: stellar_agent_core::approval::mainnet_consent_subject(
                    &entry,
                    &fixture.binding(),
                )
                .unwrap(),
            },
            &policy,
            stellar_agent_core::timefmt::now_unix_ms().unwrap(),
        )
        .unwrap();
        drop(pending);
        let observed = std::rc::Rc::new(std::cell::Cell::new(false));
        let flag = observed.clone();
        let _hook = on_witness(fixture.name(), move |_, _| flag.set(true));
        consent_delivered(fixture.profile(), fixture.name(), None).unwrap();
        assert!(!observed.get(), "policy authority reads no witness");
        let disabled = ConsentEvidenceDisableGuard::every_kind(fixture.name());
        consent_delivered(fixture.profile(), fixture.name(), Some(&witness)).unwrap();
        assert!(observed.get());
        drop(disabled);
        let _enabled = ConsentEvidenceEnforcementGuard::new(fixture.name(), ApprovedKind::Payment);
        assert_eq!(
            consent_delivered(fixture.profile(), fixture.name(), Some(&witness))
                .unwrap_err()
                .code(),
            "network.mainnet_authorization_refused",
            "an enforced proof cannot fall back to the explicit bypass"
        );
    }
}

#[cfg(test)]
thread_local! {
    /// The `(host, transport URL)` routes a test set on this thread.
    static TEST_ROUTES: std::cell::RefCell<Option<Vec<(String, String)>>> =
        const { std::cell::RefCell::new(None) };
    /// The invalidations of this thread: the stage label and the result.
    static INVALIDATIONS: std::cell::RefCell<Vec<(&'static str, Result<(), MainnetAuthorizationError>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The `Debug` form of every recorder bound on this thread.
    static BOUND_RECORDERS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The signer kind every verb on this thread passed to the submit call.
    static SUBMISSION_KINDS: std::cell::RefCell<Vec<stellar_agent_network::SubmissionSignerKind>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Primary-observation guidance lines emitted on this thread.
    pub(crate) static OBSERVATION_GUIDANCE: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Clears the test routes of this thread when dropped.
#[cfg(test)]
pub(crate) struct TestRoutesGuard(());

#[cfg(test)]
impl Drop for TestRoutesGuard {
    fn drop(&mut self) {
        TEST_ROUTES.with(|routes| routes.borrow_mut().take());
    }
}

/// Routes the clients of network contexts built on this thread by host,
/// until the guard drops. This test transport does not change endpoint identity.
#[cfg(test)]
pub(crate) fn set_test_routes(routes: &[(&str, &str)]) -> TestRoutesGuard {
    TEST_ROUTES.with(|slot| {
        *slot.borrow_mut() = Some(
            routes
                .iter()
                .map(|(host, url)| ((*host).to_owned(), (*url).to_owned()))
                .collect(),
        );
    });
    TestRoutesGuard(())
}

/// Adds a route for `host` to the routes of this thread, which a guard of
/// [`set_test_routes`] keeps until it drops.
#[cfg(all(test, feature = "mainnet-write"))]
pub(crate) fn add_test_route(host: &str, url: &str) {
    TEST_ROUTES.with(|slot| {
        slot.borrow_mut()
            .get_or_insert_with(Vec::new)
            .push((host.to_owned(), url.to_owned()));
    });
}

/// The invalidations recorded on this thread, oldest first.
#[cfg(all(test, feature = "mainnet-write"))]
pub(crate) fn invalidations_on_this_thread()
-> Vec<(&'static str, Result<(), MainnetAuthorizationError>)> {
    INVALIDATIONS.with(|recorded| recorded.borrow().clone())
}

/// The `Debug` forms of the recorders bound on this thread, oldest first.
#[cfg(all(test, feature = "mainnet-write"))]
pub(crate) fn bound_recorders_on_this_thread() -> Vec<String> {
    BOUND_RECORDERS.with(|recorded| recorded.borrow().clone())
}

/// The signer kinds the verbs on this thread passed to the submit call,
/// oldest first.
///
/// It records the argument before the submit runs, not a stored record.
#[cfg(all(test, feature = "mainnet-write"))]
pub(crate) fn submission_kinds_on_this_thread() -> Vec<stellar_agent_network::SubmissionSignerKind>
{
    SUBMISSION_KINDS.with(|recorded| recorded.borrow().clone())
}

/// Returns `context` with the test route map of this thread, when a test set
/// one.
#[cfg(test)]
fn apply_test_routes(context: MainnetWriteContext) -> MainnetWriteContext {
    match TEST_ROUTES.with(|routes| routes.borrow().clone()) {
        Some(routes) => {
            let routes: Vec<(&str, &str)> = routes
                .iter()
                .map(|(host, url)| (host.as_str(), url.as_str()))
                .collect();
            context.with_test_transport_routes(&routes)
        }
        None => context,
    }
}

/// The `(host, transport URL)` routes a test set on this thread, if any.
#[cfg(test)]
pub(crate) fn test_routes_on_this_thread() -> Option<Vec<(String, String)>> {
    TEST_ROUTES.with(|routes| routes.borrow().clone())
}

/// Appends the stage label and the result of an invalidation to this
/// thread's record.
#[cfg(test)]
fn record_invalidation(stage: InvalidationStage, result: &Result<(), MainnetAuthorizationError>) {
    let label = match stage {
        InvalidationStage::SignerUnavailable => "signer_unavailable",
        InvalidationStage::SignRefused => "sign_refused",
        InvalidationStage::PreSendRefused => "pre_send_refused",
        InvalidationStage::SubmitGateRefused => "submit_gate_refused",
        _ => "other",
    };
    INVALIDATIONS.with(|recorded| recorded.borrow_mut().push((label, result.clone())));
}

/// Appends the `Debug` form of the bound recorder to this thread's record.
#[cfg(test)]
fn record_bound_recorder(recorder: &crate::commands::submission_record::StageMarkedRecorder<'_>) {
    BOUND_RECORDERS.with(|recorded| recorded.borrow_mut().push(format!("{recorder:?}")));
}

/// Records the signer kind the verb passes to the submit call for the test
/// seam.
#[cfg(test)]
fn record_submission_kind(kind: stellar_agent_network::SubmissionSignerKind) {
    SUBMISSION_KINDS.with(|recorded| recorded.borrow_mut().push(kind));
}

/// Records the observation guidance line emitted on stderr for the test seam.
#[cfg(test)]
fn record_observation_guidance(line: &str) {
    OBSERVATION_GUIDANCE.with(|recorded| recorded.borrow_mut().push(line.to_owned()));
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test assertions")]

    use super::*;
    use stellar_agent_core::error::{AuthError, NetworkError, SubmissionError};
    use stellar_agent_core::policy::DenyReason;
    use stellar_agent_network::mainnet::MainnetPrecondition;
    use stellar_agent_test_support::WarningCapture;

    /// Summary validation precedes authority selection under either decision.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn summary_validation_refuses_before_authority_for_both_decisions() {
        use crate::commands::policy_engine::load_mainnet_policy_engine;
        use crate::common::mainnet_write_fixture::{AGENT_SEED, Spec};
        use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
        use stellar_agent_core::mainnet::decision::{AuthorityScope, MainnetDecision};
        use stellar_agent_core::policy::{ApprovalRequest, Decision};
        use stellar_agent_core::profile::name::ProfileNameSource;
        use stellar_xdr::*;
        for (name, approval) in [("summary-policy", false), ("summary-approval", true)] {
            let fixture = Spec::new(name).build().await;
            let context = mainnet_context(
                &fixture.profile(),
                &ResolvedProfileName::from_flag(name),
                MainnetEndpointFlags::default(),
            )
            .unwrap();
            let profiles = mainnet_profiles_dir().unwrap();
            let policy = load_mainnet_policy_engine(
                "trustline",
                "policy.engine_unavailable",
                &context,
                ProfileNameSource::Flag,
                &profiles,
            )
            .unwrap();
            let envelope = stellar_agent_test_support::SignedTestEnvelope::builder(AGENT_SEED)
                .unsigned()
                .build();
            let TransactionEnvelope::Tx(mut tx) =
                TransactionEnvelope::from_xdr_base64(envelope.envelope_xdr(), Limits::none())
                    .unwrap()
            else {
                panic!("transaction")
            };
            tx.tx.operations = vec![Operation {
                source_account: None,
                body: OperationBody::ChangeTrust(ChangeTrustOp {
                    line: ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
                        asset_code: AssetCode4([b'U', 0x1b, b'[', 0x07]),
                        issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([7; 32]))),
                    }),
                    limit: 31,
                }),
            }]
            .try_into()
            .unwrap();
            let encoded = TransactionEnvelope::Tx(tx)
                .to_xdr_base64(Limits::none())
                .unwrap();
            let decision = MainnetDecision::for_test(
                if approval {
                    Decision::RequireApproval(ApprovalRequest::new("fixture".to_owned(), 300))
                } else {
                    Decision::Allow
                },
                None,
                policy.verified.digest(),
                policy.verified.sequence(),
                3,
                name,
                context.chain().caip2_str(),
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                if approval { 300_000 } else { 600_000 },
                AuthorityScope::Classic,
            );
            let evaluation = MainnetEvaluation {
                verdict: if approval {
                    MainnetVerdict::RequireApproval { ttl_ms: 300_000 }
                } else {
                    MainnetVerdict::Allow
                },
                decision,
            };
            let before = signer_resolutions_on_this_thread();
            let client = context.primary_client().unwrap();
            let result = authorize_and_submit(MainnetWriteRequest {
                context: &context,
                profiles_dir: &profiles,
                verb: "trustline",
                tool: "stellar_trustline",
                consumer: MainnetConsumer::CliTrustline,
                unsigned_xdr: &encoded,
                client: &client,
                probe_deadline: std::time::Duration::from_secs(2),
                submit_timeout: std::time::Duration::from_secs(2),
                source: &fixture.agent.g,
                source_flag: "--from",
                signer: MainnetSignerChoice::Keyring,
                policy: &policy,
                evaluation: &evaluation,
                effective_cap: 500,
                witness: None,
                ledger: OperationalReport {
                    latest_ledger: 2000,
                    close_time_unix: 1_900_000_000,
                    close_lag_seconds: 0,
                },
                operation: None,
                rebuild: None,
            })
            .await;
            let Err(envelope) = result else {
                panic!("invalid summary must refuse")
            };
            assert_eq!(envelope.error.unwrap().code, "protocol.xdr_codec_failed");
            fixture.assert_no_consent_ceremony();
            assert_eq!(signer_resolutions_on_this_thread(), before);
            assert!(
                fixture
                    .open_authorizations(stellar_agent_core::timefmt::now_unix_ms().unwrap())
                    .is_empty()
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }
    }

    /// The post-send oracle client is built only for the signed oracle host:
    /// a write context whose stored profile names another oracle than the
    /// verified enablement refuses with `network.mainnet_authorization_refused`
    /// before any consent, signer read, authorization or send.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_stored_oracle_off_the_signed_host_refuses_the_write() {
        use crate::commands::policy_engine::load_mainnet_policy_engine;
        use crate::common::mainnet_write_fixture::{AGENT_SEED, Spec};
        use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
        use stellar_agent_core::mainnet::decision::{AuthorityScope, MainnetDecision};
        use stellar_agent_core::policy::Decision;
        use stellar_agent_core::profile::name::ProfileNameSource;
        let name = "oracle-moved";
        let fixture = Spec::new(name).build().await;
        let profiles = mainnet_profiles_dir().unwrap();
        let signed = mainnet_context(
            &fixture.profile(),
            &ResolvedProfileName::from_flag(name),
            MainnetEndpointFlags::default(),
        )
        .unwrap();
        let policy = load_mainnet_policy_engine(
            "pay",
            "policy.engine_unavailable",
            &signed,
            ProfileNameSource::Flag,
            &profiles,
        )
        .unwrap();
        let mut moved = fixture.profile();
        moved.oracle_provider_url =
            Some(url::Url::parse("https://moved-oracle.example.invalid").unwrap());
        moved.providers.as_mut().unwrap().oracle =
            Some(stellar_agent_core::profile::schema::ProviderRecord::new(
                "Moved oracle operator",
                "moved-oracle.example.invalid",
                true,
            ));
        stellar_agent_core::profile::loader::save_to_dir(name, &moved, &profiles).unwrap();
        let context = mainnet_context(
            &moved,
            &ResolvedProfileName::from_flag(name),
            MainnetEndpointFlags::default(),
        )
        .unwrap();
        let envelope = stellar_agent_test_support::SignedTestEnvelope::builder(AGENT_SEED)
            .unsigned()
            .build();
        let evaluation = MainnetEvaluation {
            verdict: MainnetVerdict::Allow,
            decision: MainnetDecision::for_test(
                Decision::Allow,
                None,
                policy.verified.digest(),
                policy.verified.sequence(),
                3,
                name,
                context.chain().caip2_str(),
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                600_000,
                AuthorityScope::Classic,
            ),
        };
        let before = signer_resolutions_on_this_thread();
        let client = context.primary_client().unwrap();
        let (capture, _guard) = WarningCapture::capture(Some("stellar_agent"));
        let result = authorize_and_submit(MainnetWriteRequest {
            context: &context,
            profiles_dir: &profiles,
            verb: "pay",
            tool: "stellar_pay",
            consumer: MainnetConsumer::CliPay,
            unsigned_xdr: envelope.envelope_xdr(),
            client: &client,
            probe_deadline: std::time::Duration::from_secs(2),
            submit_timeout: std::time::Duration::from_secs(2),
            source: &fixture.agent.g,
            source_flag: "--source",
            signer: MainnetSignerChoice::Keyring,
            policy: &policy,
            evaluation: &evaluation,
            effective_cap: 500,
            witness: None,
            ledger: OperationalReport {
                latest_ledger: 2000,
                close_time_unix: 1_900_000_000,
                close_lag_seconds: 0,
            },
            operation: None,
            rebuild: None,
        })
        .await;
        let Err(refusal) = result else {
            panic!("a stored oracle off the signed host must refuse")
        };
        assert_eq!(
            refusal.error.unwrap().code,
            "network.mainnet_authorization_refused"
        );
        assert_eq!(
            crate::common::mainnet_write_fixture::refusal_warnings(
                &capture,
                "mainnet_oracle_client"
            ),
            vec!["\"witness_oracle_unbound\"".to_owned()]
        );
        fixture.assert_no_consent_ceremony();
        assert_eq!(signer_resolutions_on_this_thread(), before);
        assert!(
            fixture
                .open_authorizations(stellar_agent_core::timefmt::now_unix_ms().unwrap())
                .is_empty()
        );
        assert!(fixture.sent_envelopes().await.is_empty());
    }

    /// Every pipeline step selects the render stage and the invalidation
    /// stage the step's place relative to the mint and the send gives it.
    #[test]
    fn each_step_selects_its_render_and_invalidation_stage() {
        use InvalidationStage as I;
        use RenderStage::{AfterSigning, SignatureWithheld};
        let cases = [
            (PipelineStep::ConsentDrain, SignatureWithheld, None),
            (PipelineStep::Readiness, SignatureWithheld, None),
            (PipelineStep::RecorderPreparation, SignatureWithheld, None),
            (PipelineStep::Resolver, SignatureWithheld, None),
            (
                PipelineStep::Attempt,
                SignatureWithheld,
                Some(I::SignRefused),
            ),
            (
                PipelineStep::SignerConstruction,
                SignatureWithheld,
                Some(I::SignerUnavailable),
            ),
            (
                PipelineStep::Attach {
                    handle_failed: true,
                },
                SignatureWithheld,
                Some(I::SignerUnavailable),
            ),
            (
                PipelineStep::Attach {
                    handle_failed: false,
                },
                SignatureWithheld,
                Some(I::SignRefused),
            ),
            (
                PipelineStep::Submit {
                    pre_send_entered: true,
                },
                AfterSigning,
                Some(I::PreSendRefused),
            ),
            (
                PipelineStep::Submit {
                    pre_send_entered: false,
                },
                AfterSigning,
                Some(I::SubmitGateRefused),
            ),
        ];
        for (step, render, invalidation) in cases {
            let (selected_render, selected_invalidation) = refusal_stage(step);
            assert_eq!(selected_render, render, "{step:?}");
            assert_eq!(
                format!("{selected_invalidation:?}"),
                format!("{invalidation:?}"),
                "{step:?}"
            );
        }
    }

    fn rendered(err: &WalletError, stage: RenderStage, signed_xdr: &str) -> (String, String) {
        let envelope = render_mainnet_refusal(err, stage, signed_xdr, "pay");
        let error = envelope.error.unwrap();
        (error.code, error.message)
    }

    /// The generic refusal says the signature was withheld before the
    /// attach returned, and that the submission was refused after signing.
    #[test]
    fn the_generic_refusal_names_the_stage() {
        let err = WalletError::Network(NetworkError::MainnetAuthorizationRefused);
        assert_eq!(
            rendered(&err, RenderStage::SignatureWithheld, ""),
            (
                "network.mainnet_authorization_refused".to_owned(),
                "the mainnet write was refused; the signature was withheld and nothing was sent"
                    .to_owned()
            )
        );
        assert_eq!(
            rendered(&err, RenderStage::AfterSigning, "AAAA"),
            (
                "network.mainnet_authorization_refused".to_owned(),
                "the mainnet write was refused; the submission was refused after signing and \
                 nothing was sent"
                    .to_owned()
            )
        );
    }

    /// Any other code keeps its message, which gains the withheld sentence
    /// before the signature left and stays unchanged after signing.
    #[test]
    fn another_code_keeps_its_message() {
        let err = WalletError::Auth(AuthError::SignerKeyMismatch {
            what: "the expected signing account",
            expected: "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
            got: "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL".to_owned(),
        });
        let message = err.message();
        assert_eq!(
            rendered(&err, RenderStage::SignatureWithheld, ""),
            (
                "auth.signer_key_mismatch".to_owned(),
                format!("{message}. The signature was withheld and nothing was sent.")
            )
        );
        assert_eq!(
            rendered(&err, RenderStage::AfterSigning, "AAAA"),
            ("auth.signer_key_mismatch".to_owned(), message)
        );
    }

    /// A policy denial keeps its `policy.deny.*` code before the signature
    /// left.
    #[test]
    fn a_policy_denial_keeps_its_code() {
        let err = WalletError::PolicyDenied {
            reason: Box::new(DenyReason::ExplicitRuleDeny),
        };
        let (code, message) = rendered(&err, RenderStage::SignatureWithheld, "");
        assert_eq!(code, "policy.deny.explicit_rule_deny");
        assert_eq!(
            message,
            "pay operation denied by operator policy. The signature was withheld and nothing \
             was sent."
        );
    }

    /// A message that already ends in terminal punctuation gains the
    /// withheld sentence after a single space.
    #[test]
    fn a_punctuated_message_gains_the_sentence_after_a_space() {
        for detail in ["the store was locked.", "was the store locked?"] {
            let err = WalletError::Internal(InternalError::UnexpectedState {
                detail: detail.to_owned(),
            });
            let (code, message) = rendered(&err, RenderStage::SignatureWithheld, "");
            assert_eq!(code, "internal.unexpected_state");
            assert_eq!(
                message,
                format!(
                    "unexpected internal state: {detail} The signature was withheld and \
                     nothing was sent."
                )
            );
        }
    }

    /// An unknown-outcome code keeps its details after signing, because
    /// the transaction may have left.
    #[test]
    fn an_unknown_outcome_keeps_its_details() {
        let err = WalletError::Submission(SubmissionError::TxTimeout {
            tx_hash: "ab".repeat(32),
            seconds: 60,
        });
        let envelope = render_mainnet_refusal(&err, RenderStage::AfterSigning, "", "pay");
        let error = envelope.error.unwrap();
        assert_eq!(error.code, "submission.tx_timeout");
        assert_eq!(error.message, err.message());
        let details = error.details.unwrap();
        assert_eq!(details["tx_hash"], "ab".repeat(32));
        assert_eq!(details["outcome"], "unknown");
    }

    /// A refused precondition renders the generic code with no warning
    /// from the surface: the resolver and the helper log it themselves.
    #[test]
    fn a_refused_precondition_maps_to_the_generic_code_without_a_surface_log() {
        let (capture, _guard) = WarningCapture::capture(None);
        let err = WalletError::from(MainnetAuthorizationError::Refused(
            MainnetPrecondition::AuditStale,
        ));
        let (code, _) = rendered(&err, RenderStage::SignatureWithheld, "");
        assert_eq!(code, "network.mainnet_authorization_refused");
        assert!(capture.seen().is_empty(), "{:?}", capture.seen());
    }

    /// A policy denial maps to its criterion's code.
    #[test]
    fn a_policy_denial_maps_to_its_code() {
        let err = WalletError::from(MainnetAuthorizationError::PolicyDenied(Box::new(
            DenyReason::ExplicitRuleDeny,
        )));
        let (code, _) = rendered(&err, RenderStage::SignatureWithheld, "");
        assert_eq!(code, "policy.deny.explicit_rule_deny");
    }

    /// A build without mainnet writes maps to the write refusal.
    #[test]
    fn a_disabled_build_maps_to_the_write_refusal() {
        let err = WalletError::from(MainnetAuthorizationError::FeatureDisabled);
        let (code, _) = rendered(&err, RenderStage::SignatureWithheld, "");
        assert_eq!(code, "network.mainnet_write_forbidden");
    }

    #[derive(Clone, Copy, Debug)]
    enum PublicVerb {
        Pay,
        Claim,
        Trustline,
        CreateAccount,
    }

    impl PublicVerb {
        const ALL: [Self; 4] = [Self::Pay, Self::Claim, Self::Trustline, Self::CreateAccount];
    }

    /// Runs one of the four public CLI value verbs against a persisted profile
    /// and returns `(exit_code, rendered_envelope)`.
    #[allow(
        clippy::too_many_arguments,
        reason = "test helper forwards public CLI verb arguments"
    )]
    async fn run_public_cli_verb(
        verb: PublicVerb,
        profile_name: &str,
        source: &str,
        destination: &str,
        issuer: &str,
        balance_id: &str,
        secret_env: Option<&str>,
        timeout_seconds: Option<u64>,
    ) -> (i32, serde_json::Value) {
        use clap::Parser as _;
        match verb {
            PublicVerb::Pay => {
                #[derive(clap::Parser)]
                struct Wrap {
                    #[command(flatten)]
                    args: crate::commands::pay::PayArgs,
                }
                let mut argv = vec![
                    "pay".to_owned(),
                    "--profile".to_owned(),
                    profile_name.to_owned(),
                    "--source".to_owned(),
                    source.to_owned(),
                    "--output".to_owned(),
                    "json".to_owned(),
                ];
                if let Some(var) = secret_env {
                    argv.extend(["--secret-env".to_owned(), var.to_owned()]);
                }
                if let Some(secs) = timeout_seconds {
                    argv.extend(["--timeout-seconds".to_owned(), secs.to_string()]);
                }
                argv.extend([
                    destination.to_owned(),
                    "1 XLM".to_owned(),
                    "native".to_owned(),
                ]);
                let parsed = Wrap::parse_from(argv);
                let code = crate::commands::pay::run(&parsed.args).await;
                (code, crate::test_rpc::last_rendered())
            }
            PublicVerb::Claim => {
                #[derive(clap::Parser)]
                struct Wrap {
                    #[command(flatten)]
                    args: crate::commands::claim::ClaimArgs,
                }
                let mut argv = vec![
                    "claim".to_owned(),
                    "--profile".to_owned(),
                    profile_name.to_owned(),
                    "--source".to_owned(),
                    source.to_owned(),
                    "--output".to_owned(),
                    "json".to_owned(),
                ];
                if let Some(var) = secret_env {
                    argv.extend(["--secret-env".to_owned(), var.to_owned()]);
                }
                if let Some(secs) = timeout_seconds {
                    argv.extend(["--timeout-seconds".to_owned(), secs.to_string()]);
                }
                argv.push(balance_id.to_owned());
                let parsed = Wrap::parse_from(argv);
                crate::commands::claim::tests::run_capturing(&parsed.args).await
            }
            PublicVerb::Trustline => {
                let args = crate::commands::trustline::TrustlineArgs {
                    profile: Some(profile_name.to_owned()),
                    from: source.to_owned(),
                    asset: format!("USDC:{issuer}"),
                    limit_stroops: Some(1_000_000),
                    classic_base: Some("100".to_owned()),
                    timeout_seconds,
                    business_id: None,
                };
                crate::commands::trustline::tests::run_capturing(&args).await
            }
            PublicVerb::CreateAccount => {
                #[derive(clap::Parser)]
                struct Wrap {
                    #[command(flatten)]
                    args: crate::commands::accounts::create::CreateArgs,
                }
                let mut argv = vec![
                    "create".to_owned(),
                    "--profile".to_owned(),
                    profile_name.to_owned(),
                    "--sponsor".to_owned(),
                    source.to_owned(),
                    "--starting-balance".to_owned(),
                    "2 XLM".to_owned(),
                    "--output".to_owned(),
                    "json".to_owned(),
                ];
                if let Some(var) = secret_env {
                    argv.extend(["--secret-env".to_owned(), var.to_owned()]);
                }
                if let Some(secs) = timeout_seconds {
                    argv.extend(["--timeout-seconds".to_owned(), secs.to_string()]);
                }
                argv.push(destination.to_owned());
                let parsed = Wrap::parse_from(argv);
                let code = crate::commands::accounts::create::run(&parsed.args).await;
                (code, crate::test_rpc::last_rendered())
            }
        }
    }

    fn claimable_balance_entry(claimant: &str, balance_id_bytes: [u8; 32]) -> (String, String) {
        use stellar_xdr::{
            AccountId, Asset, ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt,
            ClaimableBalanceId, Claimant, ClaimantV0, Hash, LedgerEntryData, LedgerKey,
            LedgerKeyClaimableBalance, Limits, PublicKey, Uint256, WriteXdr as _,
        };
        let balance_id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(balance_id_bytes));
        let key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
            balance_id: balance_id.clone(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        let pk = stellar_strkey::ed25519::PublicKey::from_string(claimant).unwrap();
        let entry = LedgerEntryData::ClaimableBalance(ClaimableBalanceEntry {
            balance_id,
            claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                destination: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk.0))),
                predicate: ClaimPredicate::Unconditional,
            })]
            .try_into()
            .unwrap(),
            asset: Asset::Native,
            amount: 50_000_000,
            ext: ClaimableBalanceEntryExt::V0,
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        (key, entry)
    }

    struct ObservedRpc {
        inner: crate::test_rpc::ClassicRpc,
        delay_health: Option<std::time::Duration>,
        arm_clock_fail_on_ledgers: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    }

    impl wiremock::Respond for ObservedRpc {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let method = body["method"].as_str().unwrap_or("");
            if method == "getHealth"
                && let Some(delay) = self.delay_health
            {
                std::thread::sleep(delay);
            }
            if method == "getLedgers"
                && let Some(flag) = &self.arm_clock_fail_on_ledgers
            {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            self.inner.respond(request)
        }
    }

    /// Rule 6/8 CLI matrix (both builds): in a feature-off build, all four CLI
    /// value verbs refuse a mainnet profile with `network.mainnet_write_forbidden`
    /// before any RPC request, signing, or state mutation.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn feature_off_mainnet_readiness_deadline_refusal_matrix() {
        if mainnet_write_build_refusal().is_none() {
            return;
        }
        use stellar_agent_core::profile::loader;
        let _home = crate::test_rpc::zero_config();
        let signer = crate::test_rpc::EnvSigner::new([0x31; 32], "CLI_FEAT_OFF_SIGNER");
        let dest = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x32; 32]);
        let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x33; 32]);
        let balance_id = "ab".repeat(32);

        let rpc = crate::test_rpc::ClassicRpc::testnet(&[&signer.g, &dest, &issuer]);
        let server = rpc.serve().await;
        let _routes = set_test_routes(&[("mainnet.example.invalid", &server.uri())]);
        let name = "cli-feat-off-mainnet";
        let profile = Profile::builder_mainnet_named(
            name,
            "https://mainnet.example.invalid",
            &format!("svc-{name}"),
            &signer.g,
            "nonce-svc",
            name,
        )
        .with_noop_engine()
        .build();
        loader::save_to_dir(
            name,
            &profile,
            &stellar_agent_core::profile::loader::default_profile_dir().unwrap(),
        )
        .unwrap();

        let before_signers = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        for verb in PublicVerb::ALL {
            let (code, envelope) = run_public_cli_verb(
                verb,
                name,
                &signer.g,
                &dest,
                &issuer,
                &balance_id,
                None,
                None,
            )
            .await;
            assert_eq!(code, 1, "{verb:?}: {envelope}");
            assert_eq!(
                envelope["error"]["code"], "network.mainnet_write_forbidden",
                "{verb:?}: {envelope}"
            );
        }
        assert!(
            crate::test_rpc::methods(&server).await.is_empty(),
            "feature-off mainnet refusal must send zero RPC requests"
        );
        assert_eq!(
            crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
            before_signers
        );
        assert!(!profile.audit_log_path.exists());
    }

    /// Feature-off control matrix (both builds): in a build without
    /// `mainnet-write`, all four CLI value verbs refuse a mainnet profile with
    /// `network.mainnet_write_forbidden` before any RPC request, signer
    /// resolution, receipt write, window mutation, or audit row.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn feature_off_mainnet_receipt_safety_refusal_matrix() {
        if mainnet_write_build_refusal().is_none() {
            return;
        }
        use stellar_agent_core::profile::{loader, receipt::ReceiptStore};
        use stellar_agent_network::policy_state::PersistedWindowStore;
        let _home = crate::test_rpc::zero_config();
        let signer = crate::test_rpc::EnvSigner::new([0x34; 32], "CLI_FEAT_OFF_RECEIPT_SK");
        let dest = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x35; 32]);
        let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x36; 32]);
        let balance_id = "cd".repeat(32);

        let rpc = crate::test_rpc::ClassicRpc::testnet(&[&signer.g, &dest, &issuer]);
        let server = rpc.serve().await;
        let _routes = set_test_routes(&[("mainnet.receipt.example.invalid", &server.uri())]);
        let name = "cli-feat-off-receipt-safety";
        let profile = Profile::builder_mainnet_named(
            name,
            "https://mainnet.receipt.example.invalid",
            &format!("svc-{name}"),
            &signer.g,
            "nonce-svc",
            name,
        )
        .with_noop_engine()
        .build();
        loader::save_to_dir(
            name,
            &profile,
            &stellar_agent_core::profile::loader::default_profile_dir().unwrap(),
        )
        .unwrap();

        let before_signers = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        for verb in PublicVerb::ALL {
            let (code, envelope) = run_public_cli_verb(
                verb,
                name,
                &signer.g,
                &dest,
                &issuer,
                &balance_id,
                None,
                None,
            )
            .await;
            assert_eq!(code, 1, "{verb:?}: {envelope}");
            assert_eq!(
                envelope["error"]["code"], "network.mainnet_write_forbidden",
                "{verb:?}: {envelope}"
            );
        }
        assert!(
            crate::test_rpc::methods(&server).await.is_empty(),
            "feature-off mainnet refusal must send zero RPC requests"
        );
        assert_eq!(
            crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
            before_signers
        );
        assert!(!profile.audit_log_path.exists());
        assert!(!PersistedWindowStore::for_profile(name).path().exists());
        assert!(ReceiptStore::open(name).unwrap().all().unwrap().is_empty());
    }

    /// Rule 6/8 CLI matrix (both builds): all four CLI value verbs refuse a
    /// `ProtectionSetting::MainnetEquivalent` testnet profile with
    /// `profile.protected_writes_unavailable` before any RPC, signing, or state effect.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn protected_testnet_public_write_latch_matrix() {
        use stellar_agent_core::profile::{ProtectionSetting, loader};
        let _home = crate::test_rpc::zero_config();
        let signer = crate::test_rpc::EnvSigner::new([0x41; 32], "CLI_PROT_LATCH_SIGNER");
        let dest = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x42; 32]);
        let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x43; 32]);
        let balance_id = "cd".repeat(32);

        let rpc = crate::test_rpc::ClassicRpc::testnet(&[&signer.g, &dest, &issuer]);
        let server = rpc.serve().await;
        let _routes = set_test_routes(&[("protected.example.invalid", &server.uri())]);
        let name = "cli-prot-testnet-latch";
        let profile = Profile::builder_testnet_named(
            name,
            &format!("svc-{name}"),
            &signer.g,
            "nonce-svc",
            name,
        )
        .rpc_url("https://protected.example.invalid")
        .protections(ProtectionSetting::MainnetEquivalent)
        .with_noop_engine()
        .build();
        loader::save_to_dir(
            name,
            &profile,
            &stellar_agent_core::profile::loader::default_profile_dir().unwrap(),
        )
        .unwrap();

        let before_signers = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        for verb in PublicVerb::ALL {
            let (code, envelope) = run_public_cli_verb(
                verb,
                name,
                &signer.g,
                &dest,
                &issuer,
                &balance_id,
                Some(signer.var),
                None,
            )
            .await;
            assert_eq!(code, 1, "{verb:?}: {envelope}");
            assert_eq!(
                envelope["error"]["code"], "profile.protected_writes_unavailable",
                "{verb:?}: {envelope}"
            );
        }
        assert!(
            crate::test_rpc::methods(&server).await.is_empty(),
            "protected-testnet latch must send zero RPC requests"
        );
        assert_eq!(
            crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
            before_signers
        );
        assert!(!profile.audit_log_path.exists());
    }

    /// Rules 1, 3, 6, 7, 8 CLI matrix (both builds): all four public CLI value
    /// verbs on standard testnet delegate to the shared operational readiness gate
    /// and fixed 30s readiness budget — refusing unhealthy, stale, and clock-error
    /// endpoints before account reads/signing/sending, and completing a probe slower
    /// than a 1s submit timeout when ready.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn public_entries_share_readiness_and_deadline_contract() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use stellar_agent_core::profile::loader;

        let _home = crate::test_rpc::zero_config();
        let seed = [0x51; 32];
        let signer = crate::test_rpc::EnvSigner::new(seed, "CLI_STD_CONTRACT_SIGNER");
        let dest = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x52; 32]);
        let issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned();
        let balance_bytes = [0xef; 32];
        let balance_id = hex::encode(balance_bytes);
        let (cb_key, cb_entry) = claimable_balance_entry(&signer.g, balance_bytes);

        let audit_dir = tempfile::tempdir().unwrap();
        let make_profile = |name: &str, url: String| -> Profile {
            let mut wallet = stellar_agent_core::profile::schema::WalletConfig::default();
            wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::Warn;
            wallet.unlock_ttl_seconds = stellar_agent_core::wallet::DEFAULT_TTL_SECONDS;
            let mut profile = Profile::builder_testnet_named(
                name,
                &format!("svc-{name}"),
                &signer.g,
                "stellar-agent-nonce",
                name,
            )
            .policy_engine(stellar_agent_core::profile::schema::PolicyEngineKind::Noop)
            .wallet(wallet)
            .rpc_url(url)
            .audit_log_path(audit_dir.path().join(format!("{name}.audit.jsonl")))
            .build();
            stellar_agent_network::keyring::rotate_keyring_secret_32(
                &profile.audit_log_hash_chain_key_id.service,
                &profile.audit_log_hash_chain_key_id.account,
            )
            .unwrap();
            profile.classic_max_fee_per_op_stroops = Some(1000);
            let secret = stellar_strkey::ed25519::PrivateKey(seed)
                .as_unredacted()
                .to_string()
                .to_string();
            keyring_core::Entry::new(
                &profile.mcp_signer_default.service,
                &profile.mcp_signer_default.account,
            )
            .unwrap()
            .set_password(&secret)
            .unwrap();
            crate::common::identity_fixture::store_signer_identity_of_seed(name, &profile, seed);
            loader::save_to_dir(
                name,
                &profile,
                &stellar_agent_core::profile::loader::default_profile_dir().unwrap(),
            )
            .unwrap();
            profile
        };

        for verb in PublicVerb::ALL {
            let fresh_dest =
                stellar_agent_test_support::signed_envelope::account_id_for_seed([0x62; 32]);
            let base_rpc = || {
                let accounts: Vec<&str> = match verb {
                    PublicVerb::CreateAccount => vec![&signer.g],
                    _ => vec![&signer.g, &dest, &issuer],
                };
                crate::test_rpc::ClassicRpc::testnet(&accounts)
                    .with_entry(cb_key.clone(), cb_entry.clone())
            };
            let target_dest = match verb {
                PublicVerb::CreateAccount => fresh_dest.as_str(),
                _ => dest.as_str(),
            };

            // 1. Unhealthy primary refuses network.endpoint_not_ready before account reads/signing.
            let unhealthy = base_rpc();
            unhealthy.report_health("unhealthy");
            let server = unhealthy.serve().await;
            let name = format!("cli-std-unh-{verb:?}").to_lowercase();
            let _profile = make_profile(&name, server.uri());
            let before_signers =
                crate::common::signer_ceremony::signer_resolutions_on_this_thread();
            let (code, envelope) = run_public_cli_verb(
                verb,
                &name,
                &signer.g,
                target_dest,
                &issuer,
                &balance_id,
                Some(signer.var),
                None,
            )
            .await;
            assert_eq!(code, 1, "{verb:?} unhealthy: {envelope}");
            assert_eq!(
                envelope["error"]["code"], "network.endpoint_not_ready",
                "{verb:?} unhealthy: {envelope}"
            );
            let methods = crate::test_rpc::methods(&server).await;
            assert!(methods.iter().any(|m| m == "getHealth"), "{methods:?}");
            assert!(
                !methods
                    .iter()
                    .any(|m| m == "getLedgerEntries" || m == "sendTransaction"),
                "{verb:?} unhealthy must stop before account reads and sends: {methods:?}"
            );
            assert_eq!(
                crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
                before_signers
            );
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(&name);

            // 2. Healthy-but-stale primary refuses network.endpoint_not_ready before account reads.
            let stale = base_rpc();
            stale.close_ledgers_ago(120);
            let server = stale.serve().await;
            let name = format!("cli-std-stl-{verb:?}").to_lowercase();
            let _profile = make_profile(&name, server.uri());
            let (code, envelope) = run_public_cli_verb(
                verb,
                &name,
                &signer.g,
                target_dest,
                &issuer,
                &balance_id,
                Some(signer.var),
                None,
            )
            .await;
            assert_eq!(code, 1, "{verb:?} stale: {envelope}");
            assert_eq!(
                envelope["error"]["code"], "network.endpoint_not_ready",
                "{verb:?} stale: {envelope}"
            );
            let methods = crate::test_rpc::methods(&server).await;
            assert!(
                methods.iter().any(|m| m == "getHealth")
                    && methods.iter().any(|m| m == "getLedgers"),
                "{methods:?}"
            );
            assert!(
                !methods
                    .iter()
                    .any(|m| m == "getLedgerEntries" || m == "sendTransaction"),
                "{verb:?} stale must stop before account reads and sends: {methods:?}"
            );
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(&name);

            // 3. Clock failure during readiness surfaces wallet.clock_error before account reads.
            let fail_clock = Arc::new(AtomicBool::new(false));
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(ObservedRpc {
                    inner: base_rpc(),
                    delay_health: None,
                    arm_clock_fail_on_ledgers: Some(Arc::clone(&fail_clock)),
                })
                .mount(&server)
                .await;
            let name = format!("cli-std-clk-{verb:?}").to_lowercase();
            let _profile = make_profile(&name, server.uri());
            let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let flag = Arc::clone(&fail_clock);
            let _clock_err = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || {
                    if flag.load(Ordering::SeqCst) {
                        Err(
                            stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                                detail: "clock unavailable".into(),
                                source: None,
                            },
                        )
                    } else {
                        Ok(now_ms)
                    }
                }),
            ));
            let (code, envelope) = run_public_cli_verb(
                verb,
                &name,
                &signer.g,
                target_dest,
                &issuer,
                &balance_id,
                Some(signer.var),
                None,
            )
            .await;
            drop(_clock_err);
            assert_eq!(code, 1, "{verb:?} clock error: {envelope}");
            assert_eq!(
                envelope["error"]["code"], "wallet.clock_error",
                "{verb:?} clock error: {envelope}"
            );
            let methods = crate::test_rpc::methods(&server).await;
            assert!(
                !methods
                    .iter()
                    .any(|m| m == "getLedgerEntries" || m == "sendTransaction"),
                "{verb:?} clock error must stop before account reads and sends: {methods:?}"
            );
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(&name);

            // 4. Ready control with 1s submit timeout and 1.2s health probe succeeds
            // (proves readiness uses the fixed 30s budget, independent of submit timeout).
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(ObservedRpc {
                    inner: base_rpc(),
                    delay_health: Some(std::time::Duration::from_millis(1_200)),
                    arm_clock_fail_on_ledgers: None,
                })
                .mount(&server)
                .await;
            let name = format!("cli-std-ok-{verb:?}").to_lowercase();
            let _profile = make_profile(&name, server.uri());
            let (code, envelope) = run_public_cli_verb(
                verb,
                &name,
                &signer.g,
                target_dest,
                &issuer,
                &balance_id,
                Some(signer.var),
                Some(1),
            )
            .await;
            assert_eq!(code, 0, "{verb:?} slow-health ready control: {envelope}");
            let methods = crate::test_rpc::methods(&server).await;
            assert!(
                methods.iter().any(|m| m == "getHealth")
                    && methods.iter().any(|m| m == "getLedgers")
                    && methods.iter().any(|m| m == "sendTransaction"),
                "{verb:?} ready control must pass readiness and submit: {methods:?}"
            );
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(&name);
        }
    }

    /// Through the CLI `mainnet_signer` Ledger factory seam and
    /// `attach_signature_authorized` in both builds, claim failures (invalidated,
    /// store write failure, replay) never open the Ledger; a valid claim opens
    /// the Ledger only after `claimed_at_ms` is persisted and signs once; and
    /// a mismatched Ledger after the claim refuses with `auth.signer_key_mismatch`
    /// naming `--source`/`--sponsor`, sets `handle_failed`, and leaves the
    /// record Claimed with holds kept (`invalidate_unconsumed` refuses `NotOpen`).
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn claim_failure_never_opens_the_ledger() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use stellar_agent_core::approval::mainnet_fixtures::{
            ALLOWED_DESTINATION, ENABLEMENT_NONCE, MainnetConsentFixture, set_fixture_oracle,
        };
        use stellar_agent_core::asset_id::CanonicalAsset;
        use stellar_agent_core::cross_check::{CrossCheckValue, ThresholdSet};
        use stellar_agent_core::envelope_decode::decode_authoritative_args;
        use stellar_agent_core::mainnet::decision::{
            EvaluationScope, MainnetDecision, MainnetEvaluationRequest, evaluate_mainnet,
        };
        use stellar_agent_core::mainnet::enablement::verify_enablement;
        use stellar_agent_core::policy::{McpToolRegistration, ToolDescriptor, ToolValueKind};
        use stellar_agent_core::profile::ProtectionSetting;
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_core::profile::name::{ProfileNameSource, ResolvedProfileName};
        use stellar_agent_core::profile::schema::{Profile, signer_identity_entry_ref};
        use stellar_agent_core::profile::signer_identity::SignerIdentityRecord;
        use stellar_agent_network::cross_check::{
            AccountObservation, ClassicInputs, DestinationObservation, MemoObservation,
            PayWitnessInputs, obtain_classic_witness_bound,
        };
        use stellar_agent_network::mainnet::authority::MainnetAuthority;
        use stellar_agent_network::mainnet::resolve::{
            InvalidationStage, TxSignRequest, invalidate_unconsumed, resolve_tx_sign,
        };
        use stellar_agent_network::mainnet::{MainnetConsumer, MainnetPrecondition};
        use stellar_agent_network::policy_state::PersistedWindowStore;
        use stellar_agent_network::signing::SoftwareSigningKey;
        use stellar_agent_network::{MainnetEndpointFlags, NetworkContext};
        use stellar_agent_test_support::EchoIdResponder;
        use stellar_agent_test_support::signed_envelope::{
            SignedTestEnvelope, get_network_result, public_key_for_seed,
        };
        use stellar_agent_test_support::webauthn::fixture_authenticator;
        use wiremock::matchers::{body_partial_json, method};

        use crate::common::signer_ceremony::{
            MainnetSignerChoice, mainnet_signer, set_ledger_signer_factory,
        };

        const SEED: [u8; 32] = [0x2a; 32];
        const PASSPHRASE: &str = "Test SDF Network ; September 2015";
        const FIXED_NOW: u64 = 1_800_000_000_000;

        let pubkey = public_key_for_seed(SEED);
        let pubkey_strkey = stellar_strkey::ed25519::PublicKey(pubkey);
        let label = "cli-ld1-claim-before-ledger";
        let f = MainnetConsentFixture::with_profile(label, |p| {
            let audit_path = p.audit_log_path.clone();
            *p = Profile::builder_testnet_named(
                label,
                &format!("stellar-agent-signer-{label}"),
                &pubkey_strkey.to_string(),
                "nonce",
                "default",
            )
            .protections(ProtectionSetting::MainnetEquivalent)
            .rpc_url("https://rpc.example.invalid")
            .build();
            p.audit_log_path = audit_path;
            p.cross_check_threshold_stroops = 0;
            set_fixture_oracle(p);
        });
        let source = SignedTestEnvelope::builder(SEED)
            .network_passphrase(PASSPHRASE)
            .time_bounds(0, FIXED_NOW / 1000 + 100)
            .amount_stroops(10)
            .sequence(2)
            .unsigned()
            .build();
        let approving =
            "decision = \"require_approval\"\nallow_opaque_signing = false\nttl_secs = 3600";
        let raw = f
            .policy_body(2, &[&fixture_authenticator()])
            .replace(ALLOWED_DESTINATION, source.destination())
            .replacen(
                approving,
                "decision = \"allow\"\nallow_opaque_signing = false",
                1,
            );
        f.write_signed(&raw);
        let policy = f.current_policy();
        let enablement = verify_enablement(
            &policy,
            f.name(),
            ProfileNameSource::Flag,
            f.profile(),
            &f.home().join("profiles"),
            &|_| Ok(ENABLEMENT_NONCE.into()),
        )
        .unwrap();

        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "getNetwork"}),
            ))
            .respond_with(EchoIdResponder::new(get_network_result(PASSPHRASE)))
            .mount(&server)
            .await;
        wiremock::Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "getLedgerEntries"}),
            ))
            .respond_with(EchoIdResponder::new(source.ledger_entries_result()))
            .mount(&server)
            .await;

        let context = NetworkContext::testnet_write(
            f.profile(),
            &ResolvedProfileName::from_flag(f.name()),
            &f.home().join("profiles"),
            MainnetEndpointFlags::default(),
        )
        .unwrap()
        .with_test_transport_routes(&[
            ("rpc.example.invalid", &server.uri()),
            ("oracle.example.invalid", &server.uri()),
        ]);
        let client = context.primary_client().unwrap();

        let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let entry = signer_identity_entry_ref(&f.profile().mcp_signer_default);
        let record = SignerIdentityRecord::signed_for_test(pubkey, f.name(), f.profile(), &owner);
        stellar_agent_network::keyring::write_keyring_string(&entry, &record.render().unwrap())
            .unwrap();
        let agent = enrolled_signer(
            f.name(),
            &f.home().join("profiles"),
            f.profile(),
            EnrolledRole::Agent,
            &pubkey,
            &owner.verifying_key().to_bytes(),
        )
        .unwrap();
        let key_ref = &f.profile().policy_window_state_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &key_ref.service,
            &key_ref.account,
        )
        .unwrap();
        let store = PersistedWindowStore::at_path(f.home().join("ld1-window"));
        let clock = stellar_agent_network::clock::set_now_ms_for_test(FIXED_NOW);
        let source_view =
            stellar_agent_network::account::fetch_account(&client, source.source(), &[])
                .await
                .unwrap();
        let witness = obtain_classic_witness_bound(
            context.profile(),
            &context.network_context(),
            CrossCheckValue::Amount {
                asset: &CanonicalAsset::Native,
                base_units: 10,
            },
            ClassicInputs::Pay(PayWitnessInputs {
                source: AccountObservation::from_view(&source_view).unwrap(),
                destination: DestinationObservation::from_view(source.destination(), None),
                memo: MemoObservation::Read(false),
                trustline: None,
            }),
            source.envelope_xdr(),
            &ThresholdSet::from_profile(f.profile()),
            "stellar_pay",
        )
        .await
        .unwrap();
        let mut tool = ToolDescriptor::from_registration(&McpToolRegistration {
            name: "stellar_pay",
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind: ToolValueKind::MovesValue,
        });
        tool.chain_id = Caip2::Testnet.caip2_str().to_owned();
        let args = decode_authoritative_args(source.envelope_xdr(), "stellar_pay_commit").unwrap();
        let decision: MainnetDecision = evaluate_mainnet(
            &policy,
            EvaluationScope::Classic,
            FIXED_NOW,
            MainnetEvaluationRequest {
                chain_id: Caip2::Testnet.caip2_str(),
                tool: &tool,
                args: &args,
                profile: context.profile(),
                value: None,
                account_view: None,
                identity_view: None,
                counterparty_cache: None,
                sep10_sessions: None,
                sep45_sessions: None,
            },
        )
        .unwrap();
        stellar_agent_network::keyring::load_or_mint_secret_32(
            &f.profile().audit_log_hash_chain_key_id,
        )
        .unwrap();

        macro_rules! mint_on {
            ($target_store:expr) => {{
                let authority = MainnetAuthority::from_decision(&decision, None).unwrap();
                let audit = audit_readiness(f.profile(), f.name()).unwrap();
                resolve_tx_sign(TxSignRequest {
                    context: &context,
                    consumer: MainnetConsumer::CliPay,
                    unsigned_envelope_xdr: source.envelope_xdr(),
                    client: &client,
                    probe_deadline: Duration::from_secs(5),
                    witness: witness.witness(),
                    signer: &agent,
                    policy: &policy,
                    enablement: &enablement,
                    authority: &authority,
                    audit,
                    store: $target_store,
                    operation: None,
                    restriction: None,
                    sac_payment_context: None,
                })
                .await
                .unwrap()
            }};
        }

        let opens = Arc::new(AtomicUsize::new(0));
        let opens_cb = Arc::clone(&opens);
        let store_path = store.path().to_path_buf();
        let claimed_at_open = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
        let claimed_cb = Arc::clone(&claimed_at_open);
        let profile_for_open = f.profile().clone();
        let _factory = set_ledger_signer_factory(std::rc::Rc::new(move |_, _| {
            opens_cb.fetch_add(1, Ordering::SeqCst);
            let s = PersistedWindowStore::at_path(store_path.clone());
            let open = s.open_authorizations(&profile_for_open, FIXED_NOW).unwrap();
            claimed_cb
                .lock()
                .unwrap()
                .push(open.iter().any(|entry| entry.claimed_at_ms.is_some()));
            Ok((
                pubkey_strkey,
                Box::new(SoftwareSigningKey::new_from_bytes(SEED)),
            ))
        }));

        let choice = MainnetSignerChoice::Ledger { account_index: 0 };

        // 1. Invalidated authorization refuses at claim with zero Ledger opens.
        let auth_invalidated = mint_on!(&store);
        invalidate_unconsumed(
            &store,
            &context,
            auth_invalidated.id(),
            InvalidationStage::SignRefused,
        )
        .unwrap();
        let signer = mainnet_signer(f.name(), &choice, &agent, source.source(), "--source")
            .await
            .unwrap();
        let err = attach_signature_authorized(
            source.envelope_xdr(),
            signer.signer(),
            PASSPHRASE,
            MainnetConsumer::CliPay,
            &auth_invalidated,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "network.mainnet_authorization_refused");
        assert_eq!(opens.load(Ordering::SeqCst), 0);
        assert!(!signer.handle_failed());

        // 2. Unwritable store (claim fails to persist) refuses with zero Ledger opens.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let auth_unwritable = mint_on!(&store);
            let signer = mainnet_signer(f.name(), &choice, &agent, source.source(), "--source")
                .await
                .unwrap();
            let dir = store.path().parent().unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let err = attach_signature_authorized(
                source.envelope_xdr(),
                signer.signer(),
                PASSPHRASE,
                MainnetConsumer::CliPay,
                &auth_unwritable,
            )
            .await
            .unwrap_err();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(err.code(), "network.mainnet_authorization_refused");
            assert_eq!(opens.load(Ordering::SeqCst), 0);
            assert!(!signer.handle_failed());
            invalidate_unconsumed(
                &store,
                &context,
                auth_unwritable.id(),
                InvalidationStage::SignRefused,
            )
            .unwrap();
        }

        // 3. Valid authorization opens Ledger only after durable claim; replay opens 0 more times.
        let auth_ok = mint_on!(&store);
        let signer = mainnet_signer(f.name(), &choice, &agent, source.source(), "--source")
            .await
            .unwrap();
        assert_eq!(opens.load(Ordering::SeqCst), 0);
        let _signed = attach_signature_authorized(
            source.envelope_xdr(),
            signer.signer(),
            PASSPHRASE,
            MainnetConsumer::CliPay,
            &auth_ok,
        )
        .await
        .unwrap();
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        assert_eq!(*claimed_at_open.lock().unwrap(), [true]);
        assert!(!signer.handle_failed());

        let replay_err = attach_signature_authorized(
            source.envelope_xdr(),
            signer.signer(),
            PASSPHRASE,
            MainnetConsumer::CliPay,
            &auth_ok,
        )
        .await
        .unwrap_err();
        assert_eq!(replay_err.code(), "network.mainnet_authorization_refused");
        assert_eq!(opens.load(Ordering::SeqCst), 1);

        // 4. Wrong Ledger key after claim refuses naming `--sponsor`, sets handle_failed,
        //    and leaves the record Claimed so invalidate_unconsumed returns NotOpen.
        let label_wrong = "cli-ld1-wrong-ledger";
        let f_wrong = MainnetConsentFixture::with_profile(label_wrong, |p| {
            let audit_path = p.audit_log_path.clone();
            *p = Profile::builder_testnet_named(
                label_wrong,
                &format!("stellar-agent-signer-{label_wrong}"),
                &pubkey_strkey.to_string(),
                "nonce",
                "default",
            )
            .protections(ProtectionSetting::MainnetEquivalent)
            .rpc_url("https://rpc.example.invalid")
            .build();
            p.audit_log_path = audit_path;
            p.cross_check_threshold_stroops = 0;
            set_fixture_oracle(p);
        });
        let raw_wrong = f_wrong
            .policy_body(2, &[&fixture_authenticator()])
            .replace(ALLOWED_DESTINATION, source.destination())
            .replacen(
                approving,
                "decision = \"allow\"\nallow_opaque_signing = false",
                1,
            );
        f_wrong.write_signed(&raw_wrong);
        let policy_wrong = f_wrong.current_policy();
        let enablement_wrong = verify_enablement(
            &policy_wrong,
            f_wrong.name(),
            ProfileNameSource::Flag,
            f_wrong.profile(),
            &f_wrong.home().join("profiles"),
            &|_| Ok(ENABLEMENT_NONCE.into()),
        )
        .unwrap();
        let context_wrong = NetworkContext::testnet_write(
            f_wrong.profile(),
            &ResolvedProfileName::from_flag(f_wrong.name()),
            &f_wrong.home().join("profiles"),
            MainnetEndpointFlags::default(),
        )
        .unwrap()
        .with_test_transport_routes(&[
            ("rpc.example.invalid", &server.uri()),
            ("oracle.example.invalid", &server.uri()),
        ]);
        let client_wrong = context_wrong.primary_client().unwrap();
        let entry_wrong = signer_identity_entry_ref(&f_wrong.profile().mcp_signer_default);
        let record_wrong = SignerIdentityRecord::signed_for_test(
            pubkey,
            f_wrong.name(),
            f_wrong.profile(),
            &owner,
        );
        stellar_agent_network::keyring::write_keyring_string(
            &entry_wrong,
            &record_wrong.render().unwrap(),
        )
        .unwrap();
        let agent_wrong = enrolled_signer(
            f_wrong.name(),
            &f_wrong.home().join("profiles"),
            f_wrong.profile(),
            EnrolledRole::Agent,
            &pubkey,
            &owner.verifying_key().to_bytes(),
        )
        .unwrap();
        let key_ref_wrong = &f_wrong.profile().policy_window_state_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &key_ref_wrong.service,
            &key_ref_wrong.account,
        )
        .unwrap();
        let store_wrong = PersistedWindowStore::at_path(f_wrong.home().join("ld1-window-wrong"));
        stellar_agent_network::keyring::load_or_mint_secret_32(
            &f_wrong.profile().audit_log_hash_chain_key_id,
        )
        .unwrap();
        let decision_wrong: MainnetDecision = evaluate_mainnet(
            &policy_wrong,
            EvaluationScope::Classic,
            FIXED_NOW,
            MainnetEvaluationRequest {
                chain_id: Caip2::Testnet.caip2_str(),
                tool: &tool,
                args: &args,
                profile: context_wrong.profile(),
                value: None,
                account_view: None,
                identity_view: None,
                counterparty_cache: None,
                sep10_sessions: None,
                sep45_sessions: None,
            },
        )
        .unwrap();
        let wrong_key = stellar_strkey::ed25519::PublicKey([0x77; 32]);
        let _wrong_factory = set_ledger_signer_factory(std::rc::Rc::new(move |_, _| {
            Ok((
                wrong_key,
                Box::new(SoftwareSigningKey::new_from_bytes([0x77; 32])),
            ))
        }));
        let authority_wrong = MainnetAuthority::from_decision(&decision_wrong, None).unwrap();
        let audit_wrong = audit_readiness(f_wrong.profile(), f_wrong.name()).unwrap();
        let auth_wrong = resolve_tx_sign(TxSignRequest {
            context: &context_wrong,
            consumer: MainnetConsumer::CliPay,
            unsigned_envelope_xdr: source.envelope_xdr(),
            client: &client_wrong,
            probe_deadline: Duration::from_secs(5),
            witness: witness.witness(),
            signer: &agent_wrong,
            policy: &policy_wrong,
            enablement: &enablement_wrong,
            authority: &authority_wrong,
            audit: audit_wrong,
            store: &store_wrong,
            operation: None,
            restriction: None,
            sac_payment_context: None,
        })
        .await
        .unwrap();
        let signer = mainnet_signer(
            f_wrong.name(),
            &choice,
            &agent_wrong,
            source.source(),
            "--sponsor",
        )
        .await
        .unwrap();
        let mismatch = attach_signature_authorized(
            source.envelope_xdr(),
            signer.signer(),
            PASSPHRASE,
            MainnetConsumer::CliPay,
            &auth_wrong,
        )
        .await
        .unwrap_err();
        assert_eq!(mismatch.code(), "auth.signer_key_mismatch");
        assert!(
            mismatch.message().contains("--sponsor"),
            "{}",
            mismatch.message()
        );
        assert!(signer.handle_failed());
        assert!(matches!(
            invalidate_unconsumed(
                &store_wrong,
                &context_wrong,
                auth_wrong.id(),
                InvalidationStage::SignerUnavailable
            ),
            Err(MainnetAuthorizationError::Refused(
                MainnetPrecondition::NotOpen
            ))
        ));
        drop(clock);
    }
}
