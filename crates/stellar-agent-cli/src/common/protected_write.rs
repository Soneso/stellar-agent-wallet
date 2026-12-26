//! The steps every classic CLI verb takes on a protected profile from the
//! signer choice to the submit.
//!
//! [`authorize_and_submit`] takes mainnet and protected testnet through
//! [`CheckedWriteContext`].
//!
//! The envelope arrives unsigned, with its fee checked, its policy evaluated
//! and its witness obtained. [`authorize_and_submit`] then runs the same order
//! for all four verbs:
//!
//! 1. the enrolled signer proof, which reads the identity record and never a
//!    seed;
//! 2. decision authority, with passkey confirmation for approval rules;
//!    an envelope record's summary names the latest ledger from the
//!    operational check, and a canonical record's shows its stored intent;
//! 3. for a canonical record, the rebuild of its envelope from the stored
//!    intent with a fresh sequence, fee, deadline and oracle check;
//! 4. the second read of the verb's own consent, the consent drain, the audit
//!    readiness, and the recorder preparation;
//! 5. the authorization mint and the operation attempt, committed as
//!    `Sending` before any signature: a canonical record mints inside the
//!    attempt's begin, an envelope record mints, then begins;
//! 6. the signer, and then [`sign_and_submit_authorized`].
//!
//! No step before the mint touches a seed or a device, and no refusal there
//! leaves a record. A refusal between the mint and signing invalidates the
//! open authorization at the stage [`refusal_stage`] selects; signing and
//! submission refusals clean up inside [`sign_and_submit_authorized`]; and
//! every refusal renders through [`render_protected_refusal`].

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use stellar_agent_core::approval::witness::ApprovalWitness;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{AuthError, InternalError, ValidationError, WalletError};
use stellar_agent_core::profile::Profile;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::name::{ResolvedProfileName, shell_word, sign_policy_command};
use stellar_agent_core::protected::oracle::require_protected_oracle;
use stellar_agent_core::sac_payment::VerifiedSacPayment;
use stellar_agent_network::checked::audit_readiness::audit_readiness;
use stellar_agent_network::checked::resolve::{
    InvalidationStage, TxSignRequest, invalidate_unconsumed, resolve_canonical_tx_sign,
    resolve_tx_sign,
};
use stellar_agent_network::checked::{AuthorizationId, CheckedAuthorizationError};
use stellar_agent_network::cross_check::CrossCheckOutcome;
use stellar_agent_network::cross_check::CrossCheckWitness;
use stellar_agent_network::keyring::{EnrolledRole, enrolled_signer};
use stellar_agent_network::operation_entry::preparation::RebuildInputs;
use stellar_agent_network::operation_entry::{
    CanonicalRebuild, CanonicalRebuildRequest, begin_canonical_attempt, begin_classic_attempt,
    next_attempt_link, operation_payment_context, preparation_intent, rebuild_canonical,
};
use stellar_agent_network::operational::OperationalReport;
use stellar_agent_network::payment::ConsentRecheck;
use stellar_agent_network::policy_state::{OperationHandle, PersistedWindowStore};
use stellar_agent_network::submission_flow::{
    AuthorizedSubmissionRequest, sign_and_submit_authorized,
};
use stellar_agent_network::submit::SubmissionResult;
use stellar_agent_network::{
    CheckedChain, CheckedEndpointFlags, CheckedWriteContext, RecorderSubmitGrant, StellarRpcClient,
    SubmitGrant,
};

use crate::commands::approve::approval_store_dir;
use crate::commands::policy_engine::{ProtectedEvaluation, ProtectedPolicy};
use crate::commands::submission_record::{
    RECONCILE_VERB, error_envelope, policy_denial_envelope, prepare_checked_recorder,
    status_command,
};
use crate::commands::value_audit::drain_consent_rows_before_signing;
use crate::common::network::mainnet_write_refusal;
use crate::common::protected_confirm::{
    ClassicCliConsumer, ProtectedWriteSummary, cli_protected_authority, render_authority_refusal,
};
use crate::common::signer_ceremony::{ProtectedSignerChoice, protected_signer};

/// The message of `network.protected_authorization_refused` when the signature
/// was withheld.
const WITHHELD_TEXT: &str =
    "the protected write was refused; the signature was withheld and nothing was sent";

/// The message of `network.protected_authorization_refused` when the submission
/// was refused after signing.
const AFTER_SIGNING_TEXT: &str = "the protected write was refused; the submission was refused after signing and nothing was sent";

/// The sentence a refusal under [`RenderStage::SignatureWithheld`] gains.
const WITHHELD_SENTENCE: &str = "The signature was withheld and nothing was sent.";

/// The wire code whose message [`render_protected_refusal`] replaces.
const AUTHORIZATION_REFUSED: &str = "network.protected_authorization_refused";

/// The sentence the enrolled-signer refusal gains for the Ledger choice.
const LEDGER_ENROLLMENT_SENTENCE: &str = "A Ledger key cannot be enrolled as the profile's signer: \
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
pub(crate) fn protected_profiles_dir() -> Result<PathBuf, WalletError> {
    stellar_agent_core::profile::schema::default_profile_dir().map_err(|err| {
        WalletError::Internal(InternalError::UnexpectedState {
            detail: format!("could not determine profile directory: {err}"),
        })
    })
}

/// The structural refusal of `chain` in a build without mainnet writes.
///
/// A verb checks it before the signer choice, so such a build reports one
/// code, `network.mainnet_write_forbidden`, for every mainnet run whatever
/// signer flags it carries. Testnet passes in both builds.
pub(crate) fn mainnet_write_build_refusal(chain: Caip2) -> Option<WalletError> {
    mainnet_write_refusal(chain).filter(|_| !stellar_agent_core::build_info::MAINNET_WRITE)
}

/// The constructor of a chain's checked context.
pub(crate) type SelectContext<C> = fn(
    &Profile,
    &ResolvedProfileName,
    &Path,
    CheckedEndpointFlags,
) -> Result<CheckedWriteContext<C>, WalletError>;

/// Builds the write context of the explicitly selected stored profile with
/// `select`, the constructor of its chain: `NetworkContext::mainnet_write` or
/// `NetworkContext::testnet_write`.
///
/// `profile` is the merged profile the verb loaded. The context holds the
/// stored profile, read without overlays, and every later step takes its
/// profile from the context. Every protected verb builds its context here
/// first, so a stored profile without a usable oracle refuses before any
/// endpoint read, keyring read, or signature.
///
/// # Errors
///
/// The refusals of `select`, and `profile.protected_oracle_required` when the
/// stored profile names no usable oracle.
pub(crate) fn checked_context<C: CheckedChain>(
    select: SelectContext<C>,
    profile: &Profile,
    resolved: &ResolvedProfileName,
    flags: CheckedEndpointFlags,
) -> Result<CheckedWriteContext<C>, WalletError> {
    let profiles_dir = protected_profiles_dir()?;
    let context = select(profile, resolved, &profiles_dir, flags)?;
    require_protected_oracle(context.profile())?;
    Ok(apply_test_routes(context))
}

/// Refuses an engine other than V1 on a protected profile: only the V1 engine
/// yields the verified policy and the enablement the authorization binds.
///
/// # Errors
///
/// `network.protected_write_refused` naming the profile's engine kind.
pub(crate) fn require_v1_engine<C: CheckedChain>(
    verb: &str,
    context: &CheckedWriteContext<C>,
) -> Result<(), Envelope<()>> {
    let kind = &context.profile().policy.engine;
    if matches!(
        kind,
        stellar_agent_core::profile::schema::PolicyEngineKind::V1
    ) {
        return Ok(());
    }
    Err(Envelope::<()>::err_raw(
        "network.protected_write_refused",
        format!(
            "{verb} on a protected profile requires the v1 policy engine; the profile's engine is {kind:?}; \
             set policy.engine to v1, then run `{}` and \
             `stellar-agent profile enable-protections --profile {}` (alias enable-mainnet)",
            sign_policy_command(context.profile_name()),
            shell_word(context.profile_name())
        ),
    ))
}

/// Everything [`authorize_and_submit`] takes from the verb.
pub(crate) struct ProtectedWriteRequest<'a, C: CheckedChain> {
    /// The validated stored profile and endpoint.
    pub(crate) context: &'a CheckedWriteContext<C>,
    /// The directory holding the stored profile files.
    pub(crate) profiles_dir: &'a Path,
    /// The profile of `context` with the input that named it, for the command
    /// that follows the transaction.
    pub(crate) resolved: &'a ResolvedProfileName,
    /// The verb's name in messages.
    pub(crate) verb: &'static str,
    /// The policy tool of the consumer.
    pub(crate) tool: &'static str,
    /// The verb consuming the authorization.
    pub(crate) consumer: ClassicCliConsumer,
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
    pub(crate) signer: ProtectedSignerChoice,
    /// The verified policy and its enablement.
    pub(crate) policy: &'a ProtectedPolicy,
    /// The policy's verdict and the effects it sized.
    pub(crate) evaluation: &'a ProtectedEvaluation,
    /// The fee cap the summary shows.
    pub(crate) effective_cap: u32,
    /// The independent witness, when one was obtained.
    pub(crate) witness: Option<&'a CrossCheckWitness>,
    /// What the last operational check before the build observed on
    /// `client`; its deadline bounds the build's pre-send reads. Pay,
    /// account creation and claim run that check after reconciliation, the
    /// policy reload and the operation start; trustline runs its only check
    /// before them. The submission observation reuses this report, and an
    /// envelope record's summary names its ledger.
    pub(crate) ledger: OperationalReport,
    /// The operation record the run signs under, opened before the
    /// confirmation; its next attempt opens with the mint and commits
    /// `Sending` before the signature.
    pub(crate) operation: &'a OperationHandle,
    /// The inputs that rebuild a canonical record's envelope after the
    /// confirmation. Without them the run signs `unsigned_xdr`, which the
    /// resolver refuses for a canonical record.
    pub(crate) rebuild: Option<RebuildInputs<'a>>,
    /// Reads the verb's own consent again between the rebuild and the mint.
    pub(crate) recheck: Option<&'a ConsentRecheck<'a>>,
}

/// A checked submission whose primary endpoint reported success.
/// The receipt remains unresolved until checked status recovery establishes the outcome.
#[derive(Debug)]
pub(crate) struct ProtectedSubmitted {
    /// The signed envelope that was sent.
    pub(crate) signed_xdr: String,
    /// What the network answered.
    pub(crate) result: SubmissionResult,
    /// The rebuild the signed envelope came from, for a canonical record.
    rebuilt: Option<CanonicalRebuild>,
}

impl ProtectedSubmitted {
    /// The fee per operation of the signed envelope: the rebuild's, else
    /// `stored`, the fee of the record's envelope.
    pub(crate) fn fee_per_op_stroops(&self, stored: u32) -> u32 {
        self.rebuilt
            .as_ref()
            .map_or(stored, |rebuilt| rebuilt.fee_per_op_stroops)
    }

    /// The contract payment of the signed envelope. Only a rebuild signs one.
    pub(crate) fn sac_payment(&self) -> Option<&VerifiedSacPayment> {
        self.rebuilt.as_ref()?.sac_payment.as_ref()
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

/// How a refusal from the post-confirmation rebuild or readiness check on is
/// reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenderStage {
    /// The refusal came before a signature left the attach.
    SignatureWithheld,
    /// The submission refused the signed envelope before the send.
    AfterSigning,
}

/// The step of [`authorize_and_submit`] a refusal came from, from the
/// post-confirmation rebuild or readiness check on.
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
}

/// The invalidation stage of a refusal at `step` before
/// [`sign_and_submit_authorized`].
///
/// The steps before the mint invalidate nothing. A refused operation attempt
/// after an envelope mint means signing was refused. Signer construction
/// prepares a lazy handle; a failure there means the signer was unavailable.
/// Every step here withholds the signature.
#[must_use]
fn refusal_stage(step: PipelineStep) -> Option<InvalidationStage> {
    match step {
        PipelineStep::ConsentDrain
        | PipelineStep::Readiness
        | PipelineStep::RecorderPreparation
        | PipelineStep::Resolver => None,
        PipelineStep::Attempt => Some(InvalidationStage::SignRefused),
        PipelineStep::SignerConstruction => Some(InvalidationStage::SignerUnavailable),
    }
}

/// Renders a protected refusal from the post-confirmation rebuild or readiness
/// check on.
///
/// `envelope` is the submit path's, so a policy denial keeps its
/// `policy.deny.*` code and an unknown outcome keeps its details. A
/// `network.protected_authorization_refused` says whether the signature was
/// withheld or the submission was refused after signing. Every other code
/// keeps its message, and under [`RenderStage::SignatureWithheld`] gains the
/// sentence that nothing was sent; after signing a submit error may concern a
/// transaction that left, so its message stays.
#[must_use]
fn render_protected_refusal(mut envelope: Envelope<()>, stage: RenderStage) -> Envelope<()> {
    if let Some(error) = envelope.error.as_mut() {
        if error.code == AUTHORIZATION_REFUSED {
            error.message = match stage {
                RenderStage::SignatureWithheld => WITHHELD_TEXT,
                RenderStage::AfterSigning => AFTER_SIGNING_TEXT,
            }
            .to_owned();
        } else if stage == RenderStage::SignatureWithheld {
            crate::common::render::push_sentence(&mut error.message, WITHHELD_SENTENCE);
        }
    }
    envelope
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
fn enrollment_refusal(err: &WalletError, choice: &ProtectedSignerChoice) -> Envelope<()> {
    let mut envelope = Envelope::<()>::err(err);
    if matches!(choice, ProtectedSignerChoice::Ledger { .. })
        && let Some(error) = envelope.error.as_mut()
    {
        error.message.push(' ');
        error.message.push_str(LEDGER_ENROLLMENT_SENTENCE);
    }
    envelope
}

/// Renders the refusal `err` at `step` with the signature withheld,
/// invalidating the open authorization `minted` when `refusal_stage` selects a
/// stage.
///
/// [`invalidate_unconsumed`] logs its own refusal once; this function adds no
/// log line and always renders the original refusal.
fn refused(
    context: &CheckedWriteContext<impl CheckedChain>,
    step: PipelineStep,
    err: &WalletError,
    verb: &str,
    minted: Option<AuthorizationId>,
) -> Envelope<()> {
    if let (Some(stage), Some(id)) = (refusal_stage(step), minted) {
        let store = PersistedWindowStore::for_profile(context.profile_name());
        let _ = invalidate_unconsumed(&store, context, id, stage);
    }
    render_protected_refusal(
        error_envelope(err, "", verb),
        RenderStage::SignatureWithheld,
    )
}

/// Runs a checked write from the signer choice to the submit.
///
/// The enrolled proof and the confirmation run before the rebuild of a
/// canonical record's envelope, the consent drain, the readiness proof, the
/// recorder preparation and the mint, and the signer is constructed only
/// after the mint. The confirmation's challenge is `unsigned_xdr`, the
/// record's stored envelope; for a canonical record it shows and covers the
/// stored intent. A canonical record signs the rebuilt envelope, with the
/// oracle outcome bound to it, and returns the rebuild in
/// [`ProtectedSubmitted::rebuilt`].
///
/// # Errors
///
/// A refusal before the rebuild renders with its own code. From the rebuild
/// on, every refusal renders through [`render_protected_refusal`]: with the
/// signature withheld before signing succeeds, and after signing once
/// [`sign_and_submit_authorized`] reports a signed transaction.
pub(crate) async fn authorize_and_submit<C: CheckedChain>(
    req: ProtectedWriteRequest<'_, C>,
) -> Result<ProtectedSubmitted, Envelope<()>>
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    Box::pin(authorize_and_submit_inner(req)).await
}

async fn authorize_and_submit_inner<C: CheckedChain>(
    req: ProtectedWriteRequest<'_, C>,
) -> Result<ProtectedSubmitted, Envelope<()>>
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    let ProtectedWriteRequest {
        context,
        profiles_dir,
        resolved,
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
        recheck,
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
    let contract = operation_payment_context(operation);
    let summary = ProtectedWriteSummary::from_envelope(
        unsigned_xdr,
        consumer,
        effective_cap,
        contract.as_ref(),
    )
    .map_err(|e| Envelope::<()>::err(&e))?
    .with_ledger(ledger);
    let store_path = approval_store_dir()
        .map_err(|e| Envelope::<()>::err(&e))?
        .join(format!("{name}.toml"));
    let mut witness: Option<ApprovalWitness> = None;
    let authority = cli_protected_authority(
        &evaluation.decision,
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
    let canonical = match rebuild {
        Some(inputs) => preparation_intent(operation, profile, &policy.verified)
            .map_err(|e| refused(context, PipelineStep::Resolver, &e, verb, None))?
            .map(|_intent| (operation, inputs)),
        None => None,
    };
    let (rebuilt, post_consent_report) = match &canonical {
        Some((handle, inputs)) => {
            let request = CanonicalRebuildRequest {
                policy: &policy.verified,
                client,
                deadline: stellar_agent_network::operational::readiness_deadline(),
                intent: handle.intent(),
                retained_envelope: handle.envelope_xdr(),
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
                    stellar_agent_network::checked::authority::ProtectedAuthority::Approval(
                        approval,
                    ) => approval.expires_at_ms(),
                    stellar_agent_network::checked::authority::ProtectedAuthority::Policy(
                        policy,
                    ) => policy.governing_until_ms(),
                }
                .min(handle.execution_expires_at_ms().unwrap_or(u64::MAX)),
            };
            let rebuilt = rebuild_canonical(context, &request)
                .await
                .map_err(|e| refused(context, PipelineStep::Resolver, &e, verb, None))?;
            let report = rebuilt.report.clone();
            (Some(rebuilt), report)
        }
        None => {
            // Envelope execution acquires a fresh post-consent readiness report
            // before consent drain, mint, or attempt begin; never reuse the
            // pre-consent report across a potentially slow ceremony.
            let report = stellar_agent_network::operational::operational_check(
                client,
                stellar_agent_network::operational::readiness_deadline(),
            )
            .await
            .map_err(|e| refused(context, PipelineStep::Resolver, &e, verb, None))?;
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

    if let Some(recheck) = recheck {
        recheck(profile, &policy.verified).map_err(|envelope| {
            render_protected_refusal(envelope, RenderStage::SignatureWithheld)
        })?;
    }
    drain_consent_rows_before_signing(profile, name)
        .map_err(|e| refused(context, PipelineStep::ConsentDrain, &e, verb, None))?;
    consent_delivered(
        profile,
        name,
        match &authority {
            stellar_agent_network::checked::authority::ProtectedAuthority::Approval(approval) => {
                Some(approval.witness())
            }
            stellar_agent_network::checked::authority::ProtectedAuthority::Policy(_) => None,
        },
    )
    .map_err(|e| refused(context, PipelineStep::ConsentDrain, &e, verb, None))?;
    let readiness = audit_readiness(profile, name)
        .map_err(|e| refused(context, PipelineStep::Readiness, &e, verb, None))?;
    let prepared = prepare_checked_recorder(
        context,
        tool,
        evaluation.verdict.audit_decision(),
        evaluation.decision.provenance(),
        evaluation.decision.value_effects(),
        &readiness,
        cross_check_witness,
        &authority,
        rebuilt
            .as_ref()
            .and_then(|rebuilt| rebuilt.sac_payment.clone()),
    )
    .map_err(|e| refused(context, PipelineStep::RecorderPreparation, &e, verb, None))?;

    let checked_consumer = consumer.checked_consumer();
    let window_store = PersistedWindowStore::for_profile(name);
    let request = TxSignRequest {
        context,
        consumer: checked_consumer,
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
        operation: Some(next_attempt_link(operation)),
        restriction: None,
        sac_payment_context: contract.as_ref(),
    };
    let resolver_refused = |e: CheckedAuthorizationError| {
        refused(
            context,
            PipelineStep::Resolver,
            &WalletError::from(e),
            verb,
            None,
        )
    };
    // The attempt commits `Sending` with its authorization before any
    // signature, so a crash from here on never reads as a run that signed
    // nothing. A canonical record's mint, approval consumption and attempt
    // commit together, so a refused begin leaves no authorization to
    // invalidate.
    let auth = match &canonical {
        Some((handle, _)) => {
            let pending = resolve_canonical_tx_sign(request)
                .await
                .map_err(resolver_refused)?;
            begin_canonical_attempt(
                &prepared.audit,
                &prepared.request_id,
                handle,
                unsigned_xdr,
                pending,
            )
            .map_err(|e| refused(context, PipelineStep::Attempt, &e, verb, None))?
            .1
        }
        None => {
            let auth = resolve_tx_sign(request).await.map_err(resolver_refused)?;
            begin_classic_attempt(
                &window_store,
                profile,
                &prepared.audit,
                &prepared.request_id,
                operation,
                unsigned_xdr,
            )
            .map_err(|e| refused(context, PipelineStep::Attempt, &e, verb, Some(auth.id())))?;
            auth
        }
    };
    let signer = match protected_signer(name, &choice, &enrolled, source, source_flag).await {
        Ok(signer) => signer,
        Err(e) => {
            let envelope = refused(
                context,
                PipelineStep::SignerConstruction,
                &e,
                verb,
                Some(auth.id()),
            );
            let recorder = prepared.bind_authorized(&auth, Default::default());
            record_bound_recorder(&recorder);
            recorder.end_refused_attempt(e.code());
            return Err(envelope);
        }
    };
    // The oracle bound read runs before the claim and the Ledger opening, which
    // can both still refuse, and reuses the post-consent readiness report (from
    // the canonical rebuild or the fresh envelope post-consent check), so the
    // primary sees no added request. Its deadline leaves the authorization most
    // of its lifetime. A failed or late oracle read stores no oracle bound and
    // changes no outcome.
    let observation = stellar_agent_network::policy_state::submission_observation(
        oracle.as_ref(),
        &post_consent_report,
        stellar_agent_network::policy_state::recovery::bound_read_deadline(&auth),
    )
    .await;
    let recorder = prepared.bind_authorized(&auth, observation);
    record_bound_recorder(&recorder);
    let signer_kind = choice.submission_kind();
    record_submission_kind(signer_kind);
    let (signed_xdr, result) = sign_and_submit_authorized(
        AuthorizedSubmissionRequest {
            context,
            client,
            oracle: oracle.as_ref(),
            consumer: checked_consumer,
            timeout: submit_timeout,
            unsigned_xdr,
            signer: signer.signer(),
            signer_kind,
            recorder: &recorder,
            reconcile_with: RECONCILE_VERB,
        },
        auth,
        |_| {
            if signer.handle_failed() {
                InvalidationStage::SignerUnavailable
            } else {
                InvalidationStage::SignRefused
            }
        },
    )
    .await
    .map_err(|failure| {
        let stage = if failure.signed {
            RenderStage::AfterSigning
        } else {
            RenderStage::SignatureWithheld
        };
        let envelope = policy_denial_envelope(&failure.error, verb).unwrap_or(failure.envelope);
        render_protected_refusal(envelope, stage)
    })?;
    emit_observation_guidance(resolved, &result.tx_hash);
    Ok(ProtectedSubmitted {
        signed_xdr,
        result,
        rebuilt,
    })
}

/// Prints on stderr how to follow the submitted transaction `tx_hash`.
///
/// The transaction is sent, so a stderr that cannot be written changes neither
/// the result nor the exit code.
fn emit_observation_guidance(resolved: &ResolvedProfileName, tx_hash: &str) {
    let line = format!(
        "Primary endpoint reported SUCCESS for {tx_hash}. The protected receipt remains unresolved until checked recovery. Inspect it with `{}`.",
        status_command(resolved, tx_hash)
    );
    record_observation_guidance(&line);
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// Returns `context` with the test route map of this thread, when a test set
/// one; production keeps every client on the profile's endpoints.
#[cfg(not(test))]
fn apply_test_routes<C: CheckedChain>(context: CheckedWriteContext<C>) -> CheckedWriteContext<C> {
    context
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
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::approval::witness::{
            ApprovalExpectation, ApprovedKind, verify_approval,
        };
        use stellar_agent_network::policy_state::approvals::ConsentEvidenceEnforcementGuard;
        let fixture = ProtectedConsentFixture::new("delivery-delegate");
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
                subject: stellar_agent_core::approval::presence_consent_subject(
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
        let mut fixture =
            crate::common::unenforced_fixture::Unenforced::new(&fixture, fixture.name());
        consent_delivered(fixture.profile(), fixture.name(), Some(&witness)).unwrap();
        assert!(observed.get());
        fixture.enforce_listed();
        let _enabled = ConsentEvidenceEnforcementGuard::new(fixture.name(), ApprovedKind::Payment);
        assert_eq!(
            consent_delivered(fixture.profile(), fixture.name(), Some(&witness))
                .unwrap_err()
                .code(),
            "network.protected_authorization_refused",
            "an enforced proof cannot fall back to the explicit bypass"
        );
    }
}

#[cfg(test)]
thread_local! {
    /// The `(host, transport URL)` routes a test set on this thread.
    static TEST_ROUTES: std::cell::RefCell<Option<Vec<(String, String)>>> =
        const { std::cell::RefCell::new(None) };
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
fn apply_test_routes<C: CheckedChain>(context: CheckedWriteContext<C>) -> CheckedWriteContext<C> {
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
    use stellar_agent_network::NetworkContext;
    use stellar_agent_network::checked::CheckedPrecondition;
    use stellar_agent_test_support::WarningCapture;

    /// The guidance of a sent transaction changes nothing when stderr cannot
    /// be written. The test runs itself in a child whose stderr is a pipe
    /// without a reader.
    #[test]
    fn unwritable_guidance_changes_nothing() {
        if crate::common::test_support::passes_with_broken_stderr(
            "common::protected_write::tests::unwritable_guidance_changes_nothing",
        ) {
            return;
        }
        let probe = std::io::stderr().write_all(b"x").unwrap_err();
        assert_eq!(probe.kind(), std::io::ErrorKind::BrokenPipe);
        emit_observation_guidance(&ResolvedProfileName::from_flag("operator"), "ab");
    }

    /// The guidance names a profile that the option or the variable named, and
    /// none without one.
    #[test]
    fn guidance_names_an_explicit_profile() {
        use stellar_agent_core::profile::name::ProfileNameSource;
        for (name, source, named) in [
            ("treasury", ProfileNameSource::Flag, " --profile treasury"),
            (
                stellar_agent_test_support::command_text::NAME_TO_QUOTE,
                ProfileNameSource::Env,
                r" --profile 'it'\''s mine'",
            ),
            ("default", ProfileNameSource::Default, ""),
        ] {
            let resolved = ResolvedProfileName {
                name: name.to_owned(),
                source,
            };
            emit_observation_guidance(&resolved, "ab");
            let guidance =
                OBSERVATION_GUIDANCE.with(|recorded| std::mem::take(&mut *recorded.borrow_mut()));
            assert_eq!(
                guidance,
                [format!(
                    "Primary endpoint reported SUCCESS for ab. The protected receipt remains \
                     unresolved until checked recovery. Inspect it with `stellar-agent tx status \
                     ab{named}`."
                )]
            );
        }
    }

    /// Summary validation precedes authority selection under either decision.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn summary_validation_refuses_before_authority_for_both_decisions() {
        use crate::commands::policy_engine::load_protected_policy_engine;
        use crate::common::protected_write_fixture::{AGENT_SEED, Spec};
        use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
        use stellar_agent_core::policy::{ApprovalRequest, Decision};
        use stellar_agent_core::profile::name::ProfileNameSource;
        use stellar_agent_core::protected::decision::{AuthorityScope, ProtectedDecision};
        use stellar_xdr::*;
        for (name, approval) in [("summary-policy", false), ("summary-approval", true)] {
            let fixture = Spec::new(name).build().await;
            let context = checked_context(
                NetworkContext::mainnet_write,
                &fixture.profile(),
                &ResolvedProfileName::from_flag(name),
                CheckedEndpointFlags::default(),
            )
            .unwrap();
            let profiles = protected_profiles_dir().unwrap();
            let policy = load_protected_policy_engine(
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
            let decision = ProtectedDecision::for_test(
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
            let evaluation = ProtectedEvaluation {
                verdict: if approval {
                    crate::commands::policy_engine::ProtectedVerdict::RequireApproval {
                        ttl_ms: 300_000,
                    }
                } else {
                    crate::commands::policy_engine::ProtectedVerdict::Allow
                },
                decision,
            };
            let before = signer_resolutions_on_this_thread();
            let client = context.primary_client().unwrap();
            let handle = crate::common::protected_confirm::tests::prepared_operation(
                &context,
                &format!("{name}-op"),
                envelope.envelope_xdr(),
            );
            let result = authorize_and_submit(ProtectedWriteRequest {
                context: &context,
                profiles_dir: &profiles,
                resolved: &ResolvedProfileName::from_flag(name),
                verb: "trustline",
                tool: "stellar_trustline",
                consumer: ClassicCliConsumer::Trustline,
                unsigned_xdr: &encoded,
                client: &client,
                probe_deadline: std::time::Duration::from_secs(2),
                submit_timeout: std::time::Duration::from_secs(2),
                source: &fixture.agent.g,
                source_flag: "--from",
                signer: ProtectedSignerChoice::Keyring,
                policy: &policy,
                evaluation: &evaluation,
                effective_cap: 500,
                witness: None,
                ledger: OperationalReport {
                    latest_ledger: 2000,
                    close_time_unix: 1_900_000_000,
                    close_lag_seconds: 0,
                },
                operation: &handle,
                rebuild: None,
                recheck: None,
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
    /// verified enablement refuses with `network.protected_authorization_refused`
    /// before any consent, signer read, authorization or send.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_stored_oracle_off_the_signed_host_refuses_the_write() {
        use crate::commands::policy_engine::load_protected_policy_engine;
        use crate::common::protected_write_fixture::{AGENT_SEED, Spec};
        use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
        use stellar_agent_core::policy::Decision;
        use stellar_agent_core::profile::name::ProfileNameSource;
        use stellar_agent_core::protected::decision::{AuthorityScope, ProtectedDecision};
        let name = "oracle-moved";
        let fixture = Spec::new(name).build().await;
        let profiles = protected_profiles_dir().unwrap();
        let signed = checked_context(
            NetworkContext::mainnet_write,
            &fixture.profile(),
            &ResolvedProfileName::from_flag(name),
            CheckedEndpointFlags::default(),
        )
        .unwrap();
        let policy = load_protected_policy_engine(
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
        let context = checked_context(
            NetworkContext::mainnet_write,
            &moved,
            &ResolvedProfileName::from_flag(name),
            CheckedEndpointFlags::default(),
        )
        .unwrap();
        let envelope = stellar_agent_test_support::SignedTestEnvelope::builder(AGENT_SEED)
            .unsigned()
            .build();
        let evaluation = ProtectedEvaluation {
            verdict: crate::commands::policy_engine::ProtectedVerdict::Allow,
            decision: ProtectedDecision::for_test(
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
        let handle = crate::common::protected_confirm::tests::prepared_operation(
            &context,
            "oracle-moved-op",
            envelope.envelope_xdr(),
        );
        let (capture, _guard) = WarningCapture::capture(Some("stellar_agent"));
        let result = authorize_and_submit(ProtectedWriteRequest {
            context: &context,
            profiles_dir: &profiles,
            resolved: &ResolvedProfileName::from_flag(fixture.name),
            verb: "pay",
            tool: "stellar_pay",
            consumer: ClassicCliConsumer::Pay,
            unsigned_xdr: envelope.envelope_xdr(),
            client: &client,
            probe_deadline: std::time::Duration::from_secs(2),
            submit_timeout: std::time::Duration::from_secs(2),
            source: &fixture.agent.g,
            source_flag: "--source",
            signer: ProtectedSignerChoice::Keyring,
            policy: &policy,
            evaluation: &evaluation,
            effective_cap: 500,
            witness: None,
            ledger: OperationalReport {
                latest_ledger: 2000,
                close_time_unix: 1_900_000_000,
                close_lag_seconds: 0,
            },
            operation: &handle,
            rebuild: None,
            recheck: None,
        })
        .await;
        let Err(refusal) = result else {
            panic!("a stored oracle off the signed host must refuse")
        };
        assert_eq!(
            refusal.error.unwrap().code,
            "network.protected_authorization_refused"
        );
        assert_eq!(
            crate::common::protected_write_fixture::refusal_warnings(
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

    /// Every pipeline step before [`sign_and_submit_authorized`] selects its
    /// invalidation stage from its place relative to the mint.
    #[test]
    fn each_step_selects_its_invalidation_stage() {
        use InvalidationStage as I;
        let cases = [
            (PipelineStep::ConsentDrain, None),
            (PipelineStep::Readiness, None),
            (PipelineStep::RecorderPreparation, None),
            (PipelineStep::Resolver, None),
            (PipelineStep::Attempt, Some(I::SignRefused)),
            (PipelineStep::SignerConstruction, Some(I::SignerUnavailable)),
        ];
        for (step, invalidation) in cases {
            let selected_invalidation = refusal_stage(step);
            assert_eq!(
                format!("{selected_invalidation:?}"),
                format!("{invalidation:?}"),
                "{step:?}"
            );
        }
    }

    fn rendered(err: &WalletError, stage: RenderStage, signed_xdr: &str) -> (String, String) {
        let envelope = render_protected_refusal(error_envelope(err, signed_xdr, "pay"), stage);
        let error = envelope.error.unwrap();
        (error.code, error.message)
    }

    /// The generic refusal says the signature was withheld before the
    /// attach returned, and that the submission was refused after signing.
    #[test]
    fn the_generic_refusal_names_the_stage() {
        let err = WalletError::Network(NetworkError::ProtectedAuthorizationRefused);
        assert_eq!(
            rendered(&err, RenderStage::SignatureWithheld, ""),
            (
                "network.protected_authorization_refused".to_owned(),
                "the protected write was refused; the signature was withheld and nothing was sent"
                    .to_owned()
            )
        );
        assert_eq!(
            rendered(&err, RenderStage::AfterSigning, "AAAA"),
            (
                "network.protected_authorization_refused".to_owned(),
                "the protected write was refused; the submission was refused after signing and \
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
        let envelope =
            render_protected_refusal(error_envelope(&err, "", "pay"), RenderStage::AfterSigning);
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
        let err = WalletError::from(CheckedAuthorizationError::Refused(
            CheckedPrecondition::AuditStale,
        ));
        let (code, _) = rendered(&err, RenderStage::SignatureWithheld, "");
        assert_eq!(code, "network.protected_authorization_refused");
        assert!(capture.seen().is_empty(), "{:?}", capture.seen());
    }

    /// A policy denial maps to its criterion's code.
    #[test]
    fn a_policy_denial_maps_to_its_code() {
        let err = WalletError::from(CheckedAuthorizationError::PolicyDenied(Box::new(
            DenyReason::ExplicitRuleDeny,
        )));
        let (code, _) = rendered(&err, RenderStage::SignatureWithheld, "");
        assert_eq!(code, "policy.deny.explicit_rule_deny");
    }

    /// A build without mainnet writes maps to the write refusal.
    #[test]
    fn a_disabled_build_maps_to_the_write_refusal() {
        let err = WalletError::from(CheckedAuthorizationError::FeatureDisabled);
        let (code, _) = rendered(&err, RenderStage::SignatureWithheld, "");
        assert_eq!(code, "network.mainnet_write_forbidden");
    }

    /// Parses one verb's arguments on their own.
    #[derive(clap::Parser)]
    struct Wrap<A: clap::Args> {
        #[command(flatten)]
        args: A,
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
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn feature_off_mainnet_readiness_deadline_refusal_matrix() {
        if stellar_agent_core::build_info::MAINNET_WRITE {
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
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn feature_off_mainnet_receipt_safety_refusal_matrix() {
        if stellar_agent_core::build_info::MAINNET_WRITE {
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

    fn protected_testnet_admission() {
        use crate::commands::policy_engine::{
            load_protected_policy_engine, reload_protected_policy_engine,
        };
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::name::ProfileNameSource;
        const CODE: &str = "policy.engine_unavailable";
        let mut fixture = ProtectedConsentFixture::on_chain("cli-checked", Caip2::Testnet);
        let selected = ResolvedProfileName::from_flag(fixture.name());
        let profiles = protected_profiles_dir().unwrap();
        let admit = |profile: &Profile| {
            stellar_agent_core::profile::loader::save_to_dir(&selected.name, profile, &profiles)
                .unwrap();
            checked_context(
                NetworkContext::testnet_write,
                profile,
                &selected,
                CheckedEndpointFlags::default(),
            )
        };
        let refusal = |envelope: Envelope<()>| envelope.error.unwrap().code;

        let mut changed = fixture.profile().clone();
        changed.oracle_provider_url = None;
        changed.providers.as_mut().unwrap().oracle = None;
        assert_eq!(
            admit(&changed).unwrap_err().code(),
            "profile.protected_oracle_required"
        );
        let mut changed = fixture.profile().clone();
        changed.policy.engine = stellar_agent_core::profile::schema::PolicyEngineKind::Noop;
        let refused = require_v1_engine("pay", &admit(&changed).unwrap()).unwrap_err();
        let refused = refused.error.unwrap();
        assert_eq!(refused.code, "network.protected_write_refused");
        assert!(
            refused.message.ends_with(&format!(
                "then run `stellar-agent profile sign-policy --profile {name} --secret-env \
                 OWNER_SEED` and `stellar-agent profile enable-protections --profile {name}` \
                 (alias enable-mainnet)",
                name = selected.name
            )),
            "{}",
            refused.message
        );

        let context = admit(fixture.profile()).unwrap();
        require_v1_engine("pay", &context).unwrap();
        let load = |source| load_protected_policy_engine("pay", CODE, &context, source, &profiles);
        assert_eq!(
            refusal(load(ProfileNameSource::Env).err().unwrap()),
            "profile.protections_enablement_invalid"
        );
        let enabled = load(ProfileNameSource::Flag).unwrap();
        assert_eq!(
            enabled.verified.checked_requirements(),
            Some(context.profile().protection_requirements())
        );
        let enabled = reload_protected_policy_engine("pay", CODE, &context, enabled).unwrap();
        fixture.sign_policy(&[&stellar_agent_test_support::webauthn::fixture_authenticator()]);
        assert_eq!(
            refusal(
                reload_protected_policy_engine("pay", CODE, &context, enabled)
                    .err()
                    .unwrap()
            ),
            "network.protected_write_refused"
        );

        // A signed policy without its protections table does not verify here,
        // so the refusal names the table and no enablement step.
        let mut body: toml_edit::DocumentMut = fixture.policy_body(3, &[]).parse().unwrap();
        body.remove("mainnet");
        fixture.write_signed(&body.to_string());
        let refused = load(ProfileNameSource::Flag).err().unwrap().error.unwrap();
        assert_eq!(refused.code, CODE);
        assert!(
            refused.message.contains(
                "(policy.protections_chain_mismatch: the protections table must carry chain = \
                 \"stellar:testnet\"); pay refuses"
            ),
            "{}",
            refused.message
        );
    }

    /// Protected testnet runs the one execution body in both builds. Policy
    /// authority and a passkey approval, whose consent is published before the
    /// mint, each sign and send one testnet transaction.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn protected_testnet_signs_and_submits_through_the_checked_body() {
        use crate::commands::{accounts::create, pay};
        use crate::common::presence::driver;
        use crate::common::profile_access::ProfileOrigin;
        use stellar_agent_core::approval::protected_fixtures::{
            ALLOWED_DESTINATION, ENDPOINT_HOST, ORACLE_HOST, ProtectedConsentFixture,
        };
        use stellar_xdr::{Limits, ReadXdr as _, TransactionEnvelope};
        const SEED: [u8; 32] = [8; 32];
        for (approval, timeout, creates) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let envelope = stellar_agent_test_support::SignedTestEnvelope::builder(SEED)
                .muxed_destination_id(7)
                .time_bounds(
                    0,
                    stellar_agent_network::clock::now_ms().unwrap() / 1000 + 120,
                )
                .build();
            let recipient = stellar_agent_test_support::SignedTestEnvelope::builder(SEED).build();
            let name = format!("cli-testnet-write-{approval}-{timeout}-{creates}");
            let fixture =
                ProtectedConsentFixture::with_chain_profile(&name, Caip2::Testnet, |profile| {
                    profile.mcp_signer_default.account = envelope.source().to_owned();
                    // No oracle witness is due below the threshold for a
                    // destination that names its recipient.
                    profile.cross_check_threshold_stroops = 1_000;
                    profile.submit_timeout_seconds = Some(17);
                });
            let mut body = fixture
                .policy_body(
                    2,
                    &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
                )
                .replace(ALLOWED_DESTINATION, recipient.destination());
            if !approval {
                body = body
                    .replace("\"require_approval\"", "\"allow\"")
                    .replace("ttl_secs = 3600", "");
            }
            if creates {
                body = body
                    .replace("\"stellar_pay\"", "\"stellar_create_account\"")
                    .replace("max_stroops = \"100\"", "max_stroops = \"100000000000\"")
                    .replace("max_stroops = \"200\"", "max_stroops = \"100000000000\"");
            }
            fixture.write_signed(&body);
            let profile = fixture.profile();
            let chain_key = &profile.audit_log_hash_chain_key_id;
            stellar_agent_network::keyring::rotate_keyring_secret_32(
                &chain_key.service,
                &chain_key.account,
            )
            .unwrap();
            fixture.enroll_agent(SEED);
            let rpc = crate::test_rpc::ClassicRpc::testnet(&[envelope.source()]);
            if timeout {
                rpc.stall_after("getTransaction", 0, std::time::Duration::from_secs(3));
            }
            let rpc = rpc.serve().await;
            let _routes =
                set_test_routes(&[(ENDPOINT_HOST, &rpc.uri()), (ORACLE_HOST, &rpc.uri())]);
            let _presence = driver::install(driver::fixture_credential());
            let (capture, _capture) = WarningCapture::capture(Some("stellar_agent"));
            let network = NetworkContext::from_profile(profile);
            let resolved = ResolvedProfileName::from_flag(&name);
            if creates {
                // One id serves every run: only the affordable creation may
                // record an operation, and a later one meets that record
                // before the sponsor read.
                for (account, balance, refusal, reads_sponsor) in [
                    (
                        "--generate",
                        "1 XLM",
                        "accounts.create.generate_refused_on_protected",
                        false,
                    ),
                    (
                        recipient.destination(),
                        "9999 XLM",
                        "ledger.insufficient_balance",
                        true,
                    ),
                    (recipient.destination(), "1 XLM", "", true),
                    (
                        recipient.destination(),
                        "2 XLM",
                        "operation.business_id_conflict",
                        false,
                    ),
                ] {
                    let args = create::tests::try_parse_create(&[
                        "create",
                        account,
                        "--profile",
                        &name,
                        "--sponsor",
                        envelope.source(),
                        "--starting-balance",
                        balance,
                        "--business-id",
                        &name,
                        "--output",
                        "json",
                    ])
                    .unwrap();
                    let start = crate::test_rpc::methods(&rpc).await.len();
                    let code = create::run_admitted(
                        &args,
                        envelope.source(),
                        &resolved,
                        profile,
                        ProfileOrigin::Persisted,
                        &network,
                        || Ok(()),
                    )
                    .await;
                    let response = crate::test_rpc::last_rendered();
                    assert_eq!(
                        code,
                        i32::from(!refusal.is_empty()),
                        "{response} {:?}",
                        capture.seen()
                    );
                    assert_eq!(
                        response["error"]["code"].as_str().unwrap_or_default(),
                        refusal,
                        "{response}"
                    );
                    assert_eq!(
                        crate::test_rpc::methods(&rpc).await[start..]
                            .iter()
                            .any(|m| m == "getLedgerEntries"),
                        reads_sponsor,
                        "{refusal}"
                    );
                }
                let sent = crate::test_rpc::sent_envelopes(&rpc).await;
                let TransactionEnvelope::Tx(tx) = crate::test_rpc::bounds::decode(&sent[0]) else {
                    panic!("expected a V1 transaction")
                };
                let stellar_xdr::OperationBody::CreateAccount(op) = &tx.tx.operations[0].body
                else {
                    panic!("expected an account creation")
                };
                assert_eq!((op.starting_balance, tx.tx.fee), (10_000_000, 100));
                assert!(matches!(tx.tx.cond, stellar_xdr::Preconditions::Time(_)));
                let audit = std::fs::read_to_string(fixture.audit_path()).unwrap();
                assert!(audit.contains("\"stellar_create_account\""), "{audit}");
                continue;
            }
            let mut args = pay::tests::try_parse_pay(&[
                "pay",
                envelope.destination(),
                "0.0000017 XLM",
                "--profile",
                &name,
                "--source",
                envelope.source(),
                "--business-id",
                &name,
                "--fee",
                "100",
                "--timeout-seconds",
                if timeout { "1" } else { "17" },
                "--output",
                "json",
            ])
            .unwrap();
            let run = async |args: &pay::PayArgs| {
                pay::run_admitted(
                    args,
                    &resolved,
                    profile,
                    ProfileOrigin::Persisted,
                    &network,
                    || Ok(()),
                )
                .await
            };
            let code = run(&args).await;
            let response = crate::test_rpc::last_rendered();
            if timeout {
                assert_eq!(
                    response["error"]["details"]["timeout_seconds"], 1,
                    "{response}"
                );
                assert_eq!(code, 1);
                continue;
            }
            assert_eq!(
                code,
                0,
                "approval {approval}: {response} {:?}",
                capture.seen()
            );
            let data = &response["data"];
            let signed = TransactionEnvelope::from_xdr_base64(
                data["envelope_xdr"].as_str().unwrap(),
                Limits::none(),
            )
            .unwrap();
            assert_eq!(
                data["tx_hash"],
                stellar_agent_network::submit::compute_local_tx_hash_hex(
                    &signed,
                    network.network_passphrase()
                )
                .unwrap()
            );
            let TransactionEnvelope::Tx(tx) = &signed else {
                panic!("expected a V1 transaction")
            };
            let stellar_xdr::OperationBody::Payment(op) = &tx.tx.operations[0].body else {
                panic!("expected a payment")
            };
            assert_eq!((op.amount, tx.tx.fee), (17, 100));
            assert_eq!(data["destination"], envelope.destination());

            // A legacy record with a different request identity must stop at
            // lookup, before the next readiness check and account reads.
            let context = checked_context(
                NetworkContext::testnet_write,
                profile,
                &resolved,
                CheckedEndpointFlags::default(),
            )
            .unwrap();
            let id = "foreign-payment";
            crate::common::protected_confirm::tests::prepared_operation(
                &context,
                id,
                envelope.envelope_xdr(),
            );
            args.business_id = Some(id.into());
            let start = crate::test_rpc::methods(&rpc).await.len();
            assert_eq!(run(&args).await, 1);
            let error = crate::test_rpc::last_rendered();
            assert_eq!(
                error["error"]["code"], "operation.business_id_conflict",
                "{error}"
            );
            assert!(
                !crate::test_rpc::methods(&rpc).await[start..]
                    .iter()
                    .any(|m| m == "getLedgerEntries")
            );
            assert_eq!(driver::ceremonies().len(), usize::from(approval));
            let sends = crate::test_rpc::methods(&rpc)
                .await
                .iter()
                .filter(|method| *method == "sendTransaction")
                .count();
            assert_eq!(sends, 1);
            let audit = std::fs::read_to_string(fixture.audit_path()).unwrap();
            assert!(audit.contains("\"value_action_pending\""), "{audit}");
            assert!(!audit.contains("stellar:mainnet"), "{audit}");
        }
    }

    /// Protected writes check the stored oracle before RPC or signer access.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn protected_testnet_requires_write_evidence() {
        use clap::Parser as _;
        use stellar_agent_core::profile::{ProtectionSetting, loader};
        protected_testnet_admission();
        let _home = crate::test_rpc::zero_config();
        let source = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x41; 32]);
        let dest = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x42; 32]);
        let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x43; 32]);
        let balance_bytes = [0xcd; 32];
        let balance_id = hex::encode(balance_bytes);
        let (cb_key, cb_entry) = claimable_balance_entry(&source, balance_bytes);
        let rpc = crate::test_rpc::ClassicRpc::testnet(&[&source, &dest, &issuer])
            .with_entry(cb_key, cb_entry);
        let server = rpc.serve().await;
        let _routes = set_test_routes(&[("protected.example.invalid", &server.uri())]);
        let name = "cli-prot-testnet";
        let profile = Profile::builder_testnet_named(
            name,
            &format!("svc-{name}"),
            &source,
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
            let (code, envelope) =
                run_public_cli_verb(verb, name, &source, &dest, &issuer, &balance_id, None, None)
                    .await;
            assert_eq!(code, 1, "{verb:?}: {envelope}");
            assert_eq!(
                envelope["error"]["code"], "profile.protected_oracle_required",
                "{verb:?}: {envelope}"
            );
        }
        assert!(
            crate::test_rpc::methods(&server).await.is_empty(),
            "no RPC before admission"
        );
        assert_eq!(
            crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
            before_signers
        );
        assert!(!profile.audit_log_path.exists());

        let claim = Wrap::parse_from([
            "claim",
            "--profile",
            name,
            "--source",
            &source,
            "--build-only",
            "--business-id",
            "protected-build-only",
            "--output",
            "json",
            &balance_id,
        ]);
        let (code, envelope) = crate::commands::claim::tests::run_capturing(&claim.args).await;
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "profile.protected_writes_unavailable",
            "{envelope}"
        );
        assert!(crate::test_rpc::methods(&server).await.is_empty());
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
    #[serial_test::serial(clock)]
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
}
