//! `stellar-agent claim` subcommand: claimable-balance claim spine.
//!
//! Claims a Stellar `ClaimClaimableBalance` operation for a balance the agent
//! already holds the id of. Supports the same three execution stages as `pay`:
//!
//! 1. **Build** (`--build-only`): fetch the entry, build a typed preview, run
//!    the claim guards, construct the transaction envelope, and emit unsigned
//!    base64 XDR.
//! 2. **Sign** (`--sign-only <base64-xdr>`): sign a previously-built envelope
//!    and emit signed base64 XDR.
//! 3. **Submit** (`--submit-only <base64-xdr>`): submit a signed envelope and
//!    poll until confirmation.
//!
//! Default (no stage flag): runs all three stages atomically.
//!
//! # Output
//!
//! One JSON envelope on stdout (`--output json`, the default). The build
//! stage's typed preview is rendered once, as a nested `preview` object. It
//! sits in `data.preview` on success. It sits in `error.details.preview` when
//! a later step fails: a claim guard, the fee resolution, the policy gate, the
//! audit pre-flight, signing, or submission. `--sign-only` and `--submit-only`
//! build no preview. `--output table` prints the preview line before the
//! result or error line.
//!
//! # Claim guards
//!
//! Before signing, the build stage enforces the claim guards in order:
//! claimant membership (`claim.not_claimant`), predicate satisfaction
//! (`claim.predicate_not_satisfied`), non-native trustline state
//! (`claim.trustline_*`), and native-XLM fee affordability
//! (`ledger.insufficient_balance`). Claiming credits the account, so the
//! affordability check covers only the transaction fee, not the claimed amount.
//!
//! # Mainnet
//!
//! On a mainnet profile only the full pipeline runs: `--build-only`,
//! `--sign-only` and `--submit-only` refuse with
//! `network.mainnet_write_forbidden` before the write context, the keyring
//! and any request; the profile and the selection variable are read earlier.
//! A build without the `mainnet-write` feature refuses every mainnet run with
//! that code. With the feature, the run takes the stored profile of an
//! explicit `--profile` selection, a verified signed policy with a
//! `[mainnet]` table and its enablement, the enrolled signer, and the
//! independent witness the effective witness rule requires. Under `allow` the
//! run signs with policy authority and no passkey ceremony. An
//! `approval_above` escalation or a `require_approval` rule runs the passkey
//! ceremony, which records consent from an approval credential in the signed
//! policy. The seed is read and the Ledger opened only after
//! the authorization is minted, and the submit layer checks the endpoint and
//! passphrase again.
//!
//! # Endpoint identity
//!
//! A stage that reads from the endpoint builds one client and asks the
//! endpoint which network it serves before its first read. Every later read
//! and the send use that same client. The full pipeline and `--build-only`
//! check after the balance id and the source parse, before the entry read.
//! `--submit-only` checks before the reservation reconcile. `--sign-only`
//! checks before the account read of an envelope it can decode, and signs an
//! envelope it cannot decode without any request. A refusal there carries no
//! preview. The submit layer checks the sending client again before the send.
//!
//! # Signer model
//!
//! Signing follows the `pay` model: `--secret-env VAR` (the shared
//! mlock-protected software signing ceremony via
//! `resolve_software_signer_from_env`) or `--sign-with-ledger` (hardware
//! signer; no seed ever in process memory). The public key derived from the
//! signer is compared against `--source` before any signing. A protected
//! profile refuses `--secret-env` before identity preflight; on mainnet,
//! omitting signer flags signs with the enrolled seed in the keyring.
//!
//! # Operator policy evaluation
//!
//! The profile is resolved (and, when it carries `policy.engine = "v1"`, the
//! platform keyring store is initialised) before any RPC call, in every
//! stage. In the full pipeline and `--build-only`, the claim is evaluated
//! after the build stage (guards, preview, envelope construction) and before
//! signing. `--sign-only` and `--submit-only` gate too: each decodes the
//! supplied envelope through
//! [`stellar_agent_core::envelope_decode::decode_claim_envelope`] (built on
//! the same authoritative decoder the MCP `stellar_claim_commit` path uses)
//! and evaluates it before signing or broadcasting; `--submit-only` gates even though the
//! envelope arrives pre-signed, because broadcasting still spends funds. An
//! envelope the decoder cannot classify into a sized shape follows the
//! opaque-signing posture (`policy.deny.unsizable_value_effect` under a
//! matched value rule, unless the rule sets `allow_opaque_signing = true`).
//! Every stage evaluates against the operator-signed `PolicyEngineV1` (V1
//! profiles) or the permissive `NoopPolicyEngine` (`Noop` profiles), mirroring
//! the `stellar_claim` / `stellar_claim_commit` MCP tools' dispatch gates.
//! When NO profile was named and no persisted `default.toml` file exists, an
//! in-memory `Noop`-engine testnet profile is synthesized (tagged
//! [`crate::common::profile_access::ProfileOrigin::Synthesized`]) so the
//! command keeps working without an authored profile file. A profile the
//! operator NAMED (through `--profile` or `STELLAR_AGENT_PROFILE`) but never
//! authored is refused instead.
//!
//! # Fee cap and cross-check witness
//!
//! After the policy gate, every stage checks the per-operation fee against
//! the profile's `classic_max_fee_per_op_stroops`: the selected fee in the
//! full pipeline and `--build-only`, the decoded envelope fee in
//! `--sign-only` and `--submit-only`. A mainnet profile without the cap
//! refuses. The signing and submitting stages then obtain the cross-check
//! witness, unvalued because a claim credits the source: the full pipeline
//! compares the source account, the claimable-balance record as a whole, and
//! the trustline of an issued asset; the staged stages compare the source
//! account they re-read. Both checks refuse before the audit pre-flight, the
//! signer, and the send; the outcome is the result's `cross_check` field and
//! travels into the pending audit row. `--build-only` obtains no witness.
//!
//! # Audit pre-flight (fail-closed for a persisted profile; fail-open for the
//! synthesized zero-config profile)
//!
//! Every stage that touches a signing key (`--sign-only`, the full pipeline)
//! or submits a transaction (`--submit-only`, the full pipeline) resolves the
//! audit writer via
//! [`crate::commands::value_audit::require_value_audit_writer_for_origin`]
//! BEFORE that signing/submission. For a persisted `<name>.toml` profile this
//! fails closed with `audit.chain_key_unavailable` if the profile's audit
//! chain-root HMAC key is not acquirable; an init-minted profile has no
//! audit key until `stellar-agent profile rotate-audit-key <name>` mints one.
//! For the synthesized zero-config profile the pre-flight stays fail-open
//! (warn-only, no refusal), so an unauthored profile never blocks signing on a
//! key-rotation step the operator never opted into. `--build-only` is exempt:
//! it neither signs nor submits. Where a writer was acquired, the submission
//! recorder reuses it (not re-acquired) for the `value_action_pending` row it
//! writes before the send.

use std::io::Write;

use clap::{ArgGroup, Args};
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{
    AuthError, FeeSource, InternalError, LedgerError, ValidationError, WalletError,
};
use stellar_agent_network::mainnet::MainnetConsumer;
use stellar_agent_network::{MainnetEndpointFlags, NetworkContext};

use stellar_agent_claimable::entry::{fetch_claimable_balance_entry, fetch_trustline_state};
use stellar_agent_claimable::error::ClaimError;
use stellar_agent_claimable::id::BalanceId;
use stellar_agent_claimable::preview::{
    ClaimPreview, check_trustline, require_claimant, require_predicate_satisfied,
};
use stellar_agent_core::policy::PolicyEngine;
use stellar_agent_core::policy::v1::AccountReservesView;
use stellar_agent_core::profile::schema::{PolicyEngineKind, Profile};
use stellar_agent_network::builder::ClassicOpBuilder;
use stellar_agent_network::cross_check::{
    AccountObservation, ClaimWitnessInputs, ClaimableBalanceObservation, CrossCheckOutcome,
    CrossCheckView, claim_trustline_observation, obtain_classic_witness,
    obtain_classic_witness_bound,
};
use stellar_agent_network::fees::{check_classic_fee_cap_signed, classic_fee_source};
use stellar_agent_network::operational::OperationalReport;
use stellar_agent_network::signing::Signer;
use stellar_agent_network::signing::envelope_signing::attach_signature;
use stellar_agent_network::{
    BASE_RESERVE_STROOPS, CLASSIC_SINGLE_OPERATION_COUNT, ClassicFeeChoice, ClassicFeeSelection,
    StellarRpcClient, SubmissionResult, SubmissionSignerKind, check_built_fee_cap,
    check_classic_fee_cap, fetch_account, init_platform_keyring_store, parse_classic_fee_choice,
    resolve_classic_fee_selection, submit_transaction_and_wait,
};

use crate::commands::policy_engine::{
    claim_policy_args, classic_floor_source, effective_classic_fee_cap, envelope_total_fee,
    evaluate_mainnet_policy, evaluate_opaque_signing_policy, evaluate_value_moving_policy,
    floor_error_envelope, load_mainnet_policy_engine, load_policy_engine, mainnet_floor_source,
    reload_mainnet_policy_engine, with_total_fee,
};
use crate::common::business_entry::{
    Bound, ClassicStart, Staging, bind_signing, classic_start, entry_business_id,
    mainnet_business_id, write_replay,
};
use crate::common::mainnet_write::{
    MainnetWriteRequest, authorize_and_submit, mainnet_context, mainnet_profiles_dir,
    mainnet_write_build_refusal, require_v1_engine,
};
use crate::common::network::{
    EndpointFlags, EndpointUrlFlag, TargetNetwork, check_endpoint_identity, check_endpoint_ready,
    mainnet_mode_refusal, network_context_for_command, submit_timeout,
};
use crate::common::profile_access::{
    ProfileOrigin, injected_profile_load, load_profile_or_synthesize_testnet_with,
};
use crate::common::render::{
    WithPreview, exit_code_after_output, sanitize_for_table, with_preview_detail, write_envelope,
};
use crate::common::signer_ceremony::{
    MainnetSignerChoice, SignerCeremonyOutcome, ledger_signer_after_preflight,
    require_enrolled_signer, runtime_env_signer_preflight, runtime_signer_preflight,
    software_signer_after_preflight,
};
use crate::common::{ResolvedProfileName, resolve_profile_name};
use stellar_agent_network::operational::read_within_readiness_deadline;
use stellar_agent_network::policy_state::{
    FloorSource, OperationKind, OperationTool, OperationView,
};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// Default fee per operation in stroops (100 stroops × 1 op = 100 stroops).
const DEFAULT_FEE_STROOPS: u32 = 100;

/// Leading base64 characters of `envelope_xdr` shown in `--output table` for
/// non-submitted claim stages (matches the `pay` table preview width).
const ENVELOPE_XDR_PREVIEW_CHARS: usize = 32;

// ─────────────────────────────────────────────────────────────────────────────
// ClaimResult: the structured success payload
// ─────────────────────────────────────────────────────────────────────────────

/// Structured payload returned in the JSON envelope on a successful claim.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Serialize)]
pub struct ClaimResult {
    /// Base64-encoded (signed or unsigned) `TransactionEnvelope` XDR.
    pub envelope_xdr: String,

    /// Transaction hash (64-character hex), present after submission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,

    /// Ledger sequence number, present after confirmation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<u32>,

    /// The stage that produced this result.
    pub stage: String,

    /// Canonical 72-hex balance id being claimed.
    ///
    /// Present for the build and full-pipeline stages; absent for the
    /// sign-only and submit-only stages, which operate on an opaque envelope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub balance_id_hex72: Option<String>,

    /// Outcome of the cross-check witness a signing or submitting stage
    /// obtained before it signed or sent.
    ///
    /// Absent for `--build-only`, which neither signs nor sends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cross_check: Option<CrossCheckView>,

    /// The business id the run named. Absent when the run named none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub business_id: Option<String>,
}

/// The unsigned envelope plus the metadata produced by the build stage.
#[derive(Debug, Clone)]
struct BuiltClaimEnvelope {
    envelope_xdr: String,
    balance_id_hex72: String,
    /// The balance id the envelope claims.
    id: BalanceId,
    /// The resolved per-operation fee the envelope pays.
    fee_selection: ClassicFeeSelection,
    /// The parsed `--fee` choice the selection came from; it names the fee's
    /// source in a fee-cap refusal.
    fee_choice: ClassicFeeChoice,
    /// The claimable-balance record the preview and the guards read; the
    /// witness compares it whole.
    record: stellar_xdr::ClaimableBalanceEntry,
    /// The raw trustline entry the trustline guard read for an issued
    /// asset; `None` for a native balance or an absent trustline.
    trustline: Option<stellar_xdr::TrustLineEntry>,
    /// The source account state used by the builder and witness.
    /// Policy reuses it unless a matched balance floor supplies a separate
    /// observed source read with retained reservations.
    account_view: stellar_agent_network::AccountView,
    /// The typed preview the build stage computed before the guards ran.
    preview: ClaimPreview,
    /// What the operational check observed before the first read.
    operational: OperationalReport,
}

/// A build-stage failure, with the preview when the failure followed it.
#[derive(Debug)]
struct ClaimBuildFailure {
    error: ClaimError,
    /// `Some` when a claim guard, the fee resolution, or the envelope build
    /// refused after the preview was built. Boxed to keep the failure small.
    preview: Option<Box<ClaimPreview>>,
}

/// What a stage reports: its result and the preview it computed, if any.
///
/// Rendered once, by [`render_claim_outcome`].
struct ClaimOutcome {
    preview: Option<ClaimPreview>,
    result: ClaimEnd,
}

/// How a run ends: with its stage's result, or with the stored state of the
/// operation its business id names.
enum ClaimEnd {
    /// The stage's result.
    Stage(Result<ClaimResult, Envelope<()>>),
    /// The operation needs no further work.
    Replay(Box<OperationView>),
}

impl ClaimOutcome {
    /// A failure before any preview was computed.
    fn failed(envelope: Envelope<()>) -> Self {
        Self {
            preview: None,
            result: ClaimEnd::Stage(Err(envelope)),
        }
    }

    /// A failure after the preview was computed.
    fn failed_after_preview(preview: ClaimPreview, envelope: Envelope<()>) -> Self {
        Self {
            preview: Some(preview),
            result: ClaimEnd::Stage(Err(envelope)),
        }
    }

    /// A successful stage.
    fn succeeded(preview: Option<ClaimPreview>, result: ClaimResult) -> Self {
        Self {
            preview,
            result: ClaimEnd::Stage(Ok(result)),
        }
    }

    /// A build-stage failure, carrying the preview when the failure followed
    /// it.
    fn from_build_failure(failure: ClaimBuildFailure) -> Self {
        Self {
            preview: failure.preview.map(|preview| *preview),
            result: ClaimEnd::Stage(Err(claim_error_envelope(&failure.error))),
        }
    }

    /// The stored state of the operation the run's business id names.
    fn replayed(view: OperationView) -> Self {
        Self {
            preview: None,
            result: ClaimEnd::Replay(Box::new(view)),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ClaimArgs
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `claim` subcommand.
///
/// Stage flags (`--build-only`, `--sign-only`, `--submit-only`) and signer
/// flags (`--secret-env`, `--sign-with-ledger`) are each mutually exclusive via
/// an `ArgGroup`.
#[non_exhaustive]
#[derive(Debug, Args)]
#[command(
    group(ArgGroup::new("stage").args(["build_only", "sign_only", "submit_only"]).required(false)),
    group(ArgGroup::new("signer_group").args(["secret_env", "sign_with_ledger"]).required(false)),
)]
pub struct ClaimArgs {
    /// Profile name to evaluate operator policy against.
    ///
    /// Resolution order: this flag, then `STELLAR_AGENT_PROFILE`, then the
    /// literal `"default"`. When NO profile was named and no `default.toml`
    /// file exists, an in-memory `Noop`-engine testnet profile is synthesized
    /// so the command keeps working without an authored profile file; a named
    /// profile with no file is refused. See
    /// [`crate::common::profile_access::load_profile_or_synthesize_testnet`].
    #[arg(long = "profile", value_name = "NAME")]
    pub profile: Option<String>,

    /// Claimable-balance id: a `B...` strkey, canonical 72-hex id, or bare
    /// 64-hex hash.
    #[arg(value_name = "BALANCE_ID")]
    pub balance_id: String,

    /// Claiming (source) account G-strkey. Also the transaction source.
    #[arg(long, value_name = "G_STRKEY")]
    pub source: String,

    /// Classic fee per operation: `<stroops>`, `auto`, or `auto:pNN`.
    #[arg(long, value_name = "STROOPS|auto[:pNN]")]
    pub fee: Option<String>,

    /// Name of the environment variable that holds the S-strkey secret key.
    /// The value of the variable is never logged. Refused on a mainnet
    /// profile, which signs with the enrolled seed in the keyring.
    #[arg(long, value_name = "VAR", group = "signer_group")]
    pub secret_env: Option<String>,

    /// Sign using the connected Ledger hardware wallet.
    #[arg(long, group = "signer_group")]
    pub sign_with_ledger: bool,

    /// Ledger BIP-44 account index (default 0).
    #[arg(long, default_value_t = 0_u32, value_name = "INDEX")]
    pub account_index: u32,

    /// Build only: emit unsigned envelope XDR and exit.
    #[arg(long, group = "stage")]
    pub build_only: bool,

    /// Sign only: sign the given base64 XDR envelope and emit signed XDR.
    #[arg(long, value_name = "BASE64_XDR", group = "stage")]
    pub sign_only: Option<String>,

    /// Submit only: submit the given signed base64 XDR envelope.
    #[arg(long, value_name = "BASE64_XDR", group = "stage")]
    pub submit_only: Option<String>,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    pub network: Option<TargetNetwork>,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,

    /// Timeout in seconds for the send and the confirmation poll.
    /// Default: the profile's `submit_timeout_seconds`, then 60.
    /// The endpoint checks and the reads before the send run under a fixed
    /// 30-second budget instead.
    #[arg(long, value_name = "SECONDS")]
    pub timeout_seconds: Option<u64>,

    /// The RPC endpoint comes from the profile when absent.
    /// On standard testnet, this flag overrides the profile endpoint.
    /// Protected profiles refuse this flag, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub rpc_url: Option<String>,
    /// Business id naming this value operation: 1 to 64 printable ASCII
    /// characters, no space. Required on mainnet, where a retry with the
    /// same id prints the stored operation instead of doing new work; on
    /// another network it is validated and echoed.
    #[arg(long = "business-id", value_name = "ID")]
    pub business_id: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// run: main dispatch
// ─────────────────────────────────────────────────────────────────────────────

/// Runs the `claim` subcommand.
///
/// Dispatches to the appropriate stage (build, sign, submit, or the default
/// full pipeline) and renders the result per `args.output`.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Panics
///
/// Never panics.
pub async fn run(args: &ClaimArgs) -> i32 {
    run_with_dependencies(
        args,
        injected_profile_load,
        init_platform_keyring_store,
        &mut std::io::stdout(),
    )
    .await
}

/// Testable core of [`run`] with the profile loader, the platform-keyring
/// initializer, and the output writer injected.
///
/// Production callers use [`run`], which supplies the real profile loader,
/// [`init_platform_keyring_store`], and stdout. Tests substitute an in-memory
/// profile and a spy initializer, and read what the command writes from an
/// in-memory writer. They assert the keyring store is registered before the
/// V1 policy gate's owner-key read (see `run_build_only` /
/// `run_full_pipeline`) without touching the OS keychain.
///
/// Writes exactly one rendered outcome to `out`: [`claim_outcome`] renders
/// nothing, and [`render_claim_outcome`] writes its result once.
///
/// # The injected closure LOADS ONLY
///
/// `load_profile` performs the load and nothing else. Whether a `NotFound`
/// may be replaced by the synthesized zero-config profile is decided by
/// [`load_profile_or_synthesize_testnet_with`], which [`claim_outcome`]
/// calls once, at entry, with the resolved name. Every stage receives the
/// loaded profile. The refusal for a named-but-missing profile therefore runs
/// on the injected path exactly as it does in production. A check placed
/// inside the closure would be bypassed by every test that supplies its own.
async fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &ClaimArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
    out: &mut dyn Write,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, stellar_agent_core::profile::loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let outcome = claim_outcome(args, load_profile, init_keyring).await;
    render_claim_outcome(out, args.output, outcome)
}

/// Resolves the profile, then checks mode and build, resolves endpoint flags
/// and the network context, and checks write halt admission before the stage.
async fn claim_outcome<LoadProfile, InitKeyring>(
    args: &ClaimArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> ClaimOutcome
where
    LoadProfile: Fn(&str) -> Result<Profile, stellar_agent_core::profile::loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let resolved = resolve_profile_name(args.profile.as_deref());
    let (profile, origin) = match load_profile_or_synthesize_testnet_with(&resolved, load_profile) {
        Ok(loaded) => loaded,
        Err(e) => {
            return ClaimOutcome::failed(Envelope::<()>::err_raw(e.code(), e.message()));
        }
    };
    claim_outcome_loaded(args, &resolved, &profile, origin, init_keyring).await
}

/// Checks mode and build on the loaded chain, resolves endpoint flags and the
/// network context, then checks write halt admission before stage dispatch.
async fn claim_outcome_loaded<InitKeyring>(
    args: &ClaimArgs,
    resolved: &ResolvedProfileName,
    profile: &Profile,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> ClaimOutcome
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let full_mode = !args.build_only && args.sign_only.is_none() && args.submit_only.is_none();
    if let Some(e) = mainnet_mode_refusal(profile.chain_id, full_mode).or_else(|| {
        profile
            .chain_id
            .is_mainnet()
            .then(mainnet_write_build_refusal)
            .flatten()
    }) {
        return ClaimOutcome::failed(Envelope::<()>::err(&e));
    }

    let context = match network_context_for_command(
        profile,
        &resolved.name,
        EndpointFlags {
            network: args.network,
            rpc_url: args.rpc_url.as_deref(),
            secondary_rpc_url: None,
        },
    ) {
        Ok(context) => context,
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };
    // Testnet build-only keeps its halt exemption after endpoint validation.
    if !args.build_only
        && let Err(e) =
            crate::common::profile_access::ensure_cli_write_admitted(profile, &resolved.name)
    {
        return ClaimOutcome::failed(Envelope::<()>::err(&e));
    }
    // The resolved name and the input that supplied it are logged together:
    // a report of a run signing against the wrong profile is diagnosable only
    // if the log says which name was used and where it came from. Mirrors the
    // MCP server's startup line.
    tracing::debug!(
        profile = %resolved.name,
        profile_source = resolved.source.as_str(),
        "claim: profile resolved"
    );

    if context.chain_id.is_mainnet() {
        return run_mainnet_pipeline(args, resolved, profile, init_keyring).await;
    }
    // Off mainnet a supplied business id is validated and echoed, and no
    // record exists.
    if let Err(e) = entry_business_id(profile, args.business_id.as_deref()) {
        return ClaimOutcome::failed(Envelope::<()>::err(&e));
    }

    // Every gated stage reads the owner key from the keyring through
    // `load_policy_engine` when the resolved profile is V1, including
    // `--sign-only` and `--submit-only`, which gate the decoded envelope before
    // signing or broadcasting. All four stages therefore receive the loaded
    // profile and the keyring initialiser.
    if args.build_only {
        run_build_only(&context, args, resolved, profile, init_keyring).await
    } else if let Some(ref xdr) = args.sign_only {
        run_sign_only(&context, args, resolved, xdr, profile, origin, init_keyring).await
    } else if let Some(ref xdr) = args.submit_only {
        run_submit_only(&context, args, resolved, xdr, profile, origin, init_keyring).await
    } else {
        run_full_pipeline(&context, args, resolved, profile, origin, init_keyring).await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Stage implementations
// ─────────────────────────────────────────────────────────────────────────────

async fn run_build_only<InitKeyring>(
    context: &NetworkContext,
    args: &ClaimArgs,
    resolved: &ResolvedProfileName,
    profile: &Profile,
    init_keyring: InitKeyring,
) -> ClaimOutcome
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    // ── Conditionally initialise the platform keyring ─────────────────────────
    // Must happen before any network build: `load_policy_engine` (invoked
    // from `evaluate_claim_policy` below) loads the verified policy and owner
    // public key for non-`Noop` engines (`V1` and any other variant of
    // `#[non_exhaustive]` `PolicyEngineKind`), so `--build-only` runs this
    // injected initialiser only for those engines. Downstream
    // `load_policy_engine` -> `build_policy_engine` still ensures the platform
    // store and checks enrolled-owner state even for `Noop`.
    if !matches!(profile.policy.engine, PolicyEngineKind::Noop)
        && let Err(e) = init_keyring()
    {
        return ClaimOutcome::failed(Envelope::<()>::err(&e));
    }

    // The balance id and the source need no request, so they are checked
    // before the client is built.
    let id = match claim_inputs(args) {
        Ok(id) => id,
        Err(error) => return ClaimOutcome::failed(claim_error_envelope(&error)),
    };
    let client = match context.primary_client() {
        Ok(client) => client,
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };
    let built = match build_unsigned_envelope(
        &client,
        context,
        profile.protection_requirements(),
        args,
        id,
    )
    .await
    {
        Ok(built) => built,
        Err(failure) => return ClaimOutcome::from_build_failure(failure),
    };
    let chain_id = context.chain_id.caip2_str();
    let total_fee = match envelope_total_fee(&built.envelope_xdr) {
        Ok(fee) => fee,
        Err(e) => {
            return ClaimOutcome::failed_after_preview(built.preview, Envelope::<()>::err(&e));
        }
    };
    // Build-only: gate but do not submit, so the gate-sized effects are
    // not recorded (no confirmed on-chain action to attest).
    if let Err(envelope) = evaluate_claim_policy(
        &client,
        &built,
        chain_id,
        profile,
        &resolved.name,
        total_fee,
    )
    .await
    {
        return ClaimOutcome::failed_after_preview(built.preview, envelope);
    }
    if let Err(e) = check_built_fee_cap(
        built.fee_selection.per_op_stroops,
        built.fee_choice,
        profile,
    ) {
        return ClaimOutcome::failed_after_preview(built.preview, Envelope::<()>::err(&e));
    }
    ClaimOutcome::succeeded(
        Some(built.preview),
        ClaimResult {
            envelope_xdr: built.envelope_xdr,
            tx_hash: None,
            ledger: None,
            stage: "build".to_owned(),
            balance_id_hex72: Some(built.balance_id_hex72),
            cross_check: None,
            business_id: args.business_id.clone(),
        },
    )
}

async fn run_sign_only<InitKeyring>(
    context: &NetworkContext,
    args: &ClaimArgs,
    resolved: &ResolvedProfileName,
    unsigned_xdr: &str,
    profile: &Profile,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> ClaimOutcome
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    if let Err(e) =
        stellar_agent_network::signing::envelope_signing::check_envelope_address_forms(unsigned_xdr)
    {
        return ClaimOutcome::failed(Envelope::<()>::err(&e));
    }
    if let Err(envelope) = init_keyring_for_origin(resolved, origin, init_keyring) {
        return ClaimOutcome::failed(envelope);
    }
    let gate =
        match evaluate_staged_claim_policy(None, context, unsigned_xdr, profile, &resolved.name)
            .await
        {
            Ok(gate) => gate,
            Err(envelope) => return ClaimOutcome::failed(envelope),
        };
    // A decoded claim's fee is checked against the cap and the oracle
    // re-reads the source the gate read, before the audit pre-flight and the
    // signer. An opaque envelope reads nothing and has no witness.
    let cross_check = match &gate.claim {
        Some(claim) => {
            match witness_staged_claim(context, profile, claim, "stellar_claim_commit").await {
                Ok(outcome) => Some(outcome),
                Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
            }
        }
        None => None,
    };
    // Origin-aware pre-flight: prove the audit writer is acquirable AFTER the
    // policy gate (a denial is a clean refusal that signs nothing and needs
    // no audit setup) but BEFORE the signing key below is touched, for a
    // persisted profile (fails closed). The synthesized zero-config profile
    // stays fail-open. `--sign-only` never submits, so the returned writer
    // (if any) is not threaded further here; its only purpose on this stage
    // is the refusal.
    if let Err(e) = crate::commands::value_audit::require_value_audit_writer_for_origin(
        profile,
        &resolved.name,
        origin,
    ) {
        return ClaimOutcome::failed(Envelope::<()>::err(&e));
    }

    match sign_envelope(context, args, unsigned_xdr, profile, &resolved.name).await {
        Ok(signed_xdr) => ClaimOutcome::succeeded(
            None,
            ClaimResult {
                envelope_xdr: signed_xdr,
                tx_hash: None,
                ledger: None,
                stage: "sign".to_owned(),
                balance_id_hex72: None,
                cross_check: cross_check.as_ref().map(CrossCheckOutcome::view),
                business_id: args.business_id.clone(),
            },
        ),
        Err(e) => ClaimOutcome::failed(Envelope::<()>::err(&e)),
    }
}

async fn run_submit_only<InitKeyring>(
    context: &NetworkContext,
    args: &ClaimArgs,
    resolved: &ResolvedProfileName,
    signed_xdr: &str,
    profile: &Profile,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> ClaimOutcome
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    if let Err(e) =
        stellar_agent_network::signing::envelope_signing::check_envelope_address_forms(signed_xdr)
    {
        return ClaimOutcome::failed(Envelope::<()>::err(&e));
    }
    if let Err(envelope) = init_keyring_for_origin(resolved, origin, init_keyring) {
        return ClaimOutcome::failed(envelope);
    }

    // Establish which network `--rpc-url` actually serves before anything
    // else runs, on the client that reconciles, reads the gate's account
    // view, and sends. The staged gate evaluates under the chain id derived
    // from `--network`, so that flag has to describe the endpoint the
    // envelope will reach. The check makes it so, and a mismatch refuses here
    // rather than after a policy decision taken for the wrong chain.
    let client = match checked_client(context, profile.protection_requirements()).await {
        Ok(client) => client,
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };

    // Settle the spending-window reservations that have stood long enough to
    // be settleable, before the gate below counts them. A reservation the
    // chain has since answered for should not hold the operator's cap, and one
    // the chain has not is counted as spend.
    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(v) => v,
        Err(e) => {
            return ClaimOutcome::failed(Envelope::<()>::err_raw(
                "wallet.clock_error",
                e.to_string(),
            ));
        }
    };
    crate::commands::submission_record::reconcile_open_reservations(
        profile,
        &resolved.name,
        origin,
        &client,
        crate::commands::submission_record::settlement_oracle(profile).as_ref(),
        now_ms,
        None,
    )
    .await;

    let chain_id = context.chain_id.caip2_str();
    // The envelope arrives pre-signed, but broadcasting it still spends
    // funds, so gate here even though signing already happened elsewhere.
    let gate = match evaluate_staged_claim_policy(
        Some(&client),
        context,
        signed_xdr,
        profile,
        &resolved.name,
    )
    .await
    {
        Ok(gate) => gate,
        Err(envelope) => return ClaimOutcome::failed(envelope),
    };
    let claim_effects = gate.effects;
    // A decoded claim's fee is checked against the cap and the oracle
    // re-reads the source the gate read, before the audit pre-flight and the
    // send.
    let cross_check = match &gate.claim {
        Some(claim) => {
            match witness_staged_claim(context, profile, claim, "stellar_claim_commit").await {
                Ok(outcome) => Some(outcome),
                Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
            }
        }
        None => None,
    };
    // Origin-aware pre-flight: prove the audit writer is acquirable AFTER the
    // policy gate (a denial is a clean refusal that submits nothing and
    // needs no audit setup) but BEFORE the transaction below is submitted,
    // for a persisted profile (fails closed). The synthesized zero-config
    // profile stays fail-open, yielding `None` when no writer could be
    // acquired. Where `Some`, the submission recorder reuses the writer (not
    // re-acquired) for the pending row it writes before the send.
    let audit_writer = match crate::commands::value_audit::require_value_audit_writer_for_origin(
        profile,
        &resolved.name,
        origin,
    ) {
        Ok(w) => w,
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };

    let recorder = match crate::commands::submission_record::build_recorder(
        crate::commands::submission_record::SubmitRecord {
            unvalued: None,
            policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
            profile,
            profile_name: resolved.name.clone(),
            verb: "claim",
            tool: "stellar_claim_commit",
            chain_id,
            effects: claim_effects.as_ref(),
            audit: audit_writer.clone(),
            now_ms,
        },
    ) {
        Ok(r) => r.with_witness(cross_check.as_ref().and_then(CrossCheckOutcome::witness)),
        Err(e) => {
            return ClaimOutcome::failed(crate::commands::submission_record::error_envelope(
                &e, signed_xdr, "claim",
            ));
        }
    };

    match submit_envelope(
        &client,
        context,
        args,
        profile,
        signed_xdr,
        &recorder,
        submit_transaction_and_wait,
    )
    .await
    {
        Ok((signed_xdr, sub_result)) => ClaimOutcome::succeeded(
            None,
            ClaimResult {
                envelope_xdr: signed_xdr,
                tx_hash: Some(sub_result.tx_hash.clone()),
                ledger: Some(sub_result.ledger),
                stage: "submit".to_owned(),
                balance_id_hex72: None,
                cross_check: cross_check.as_ref().map(CrossCheckOutcome::view),
                business_id: args.business_id.clone(),
            },
        ),
        Err(e) => ClaimOutcome::failed(Envelope::<()>::err(&e)),
    }
}

/// Attempts to initialise the platform keyring store, whatever the policy
/// engine, and decides by the profile's origin whether a failure is fatal.
///
/// The attempt is unconditional, not gated on `profile.policy.engine`. The
/// stages calling this helper (`--sign-only`, `--submit-only`, the full
/// pipeline) next run the policy loader (which checks enrolled-owner state
/// even under `Noop`) and an origin-aware audit pre-flight that reads the
/// profile's audit chain-root HMAC key from the platform keyring regardless of
/// the policy engine.
///
/// The outcome of a failed initialisation attempt is origin-aware:
/// [`ProfileOrigin::Persisted`] treats it as fatal, because an operator who
/// authored a profile file is expected to have a working platform keyring for
/// both the fail-closed audit pre-flight and the keyring-backed owner-key read.
/// [`ProfileOrigin::Synthesized`] (the zero-config quickstart, with no profile
/// file and no keyring ceremony the operator opted into) logs a
/// `tracing::warn!` and continues: the origin-aware audit pre-flight run next
/// already tolerates the SAME acquisition failure for a synthesized profile
/// (see [`crate::commands::value_audit::require_value_audit_writer_for_origin`]),
/// so a host with no platform keyring store (e.g. a container without a
/// Secret Service) never blocks the documented no-setup quickstart.
///
/// # Errors
///
/// Returns the refusal envelope when initialization fails for a persisted
/// profile.
fn init_keyring_for_origin<InitKeyring>(
    resolved: &ResolvedProfileName,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> Result<(), Envelope<()>>
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    if let Err(e) = init_keyring() {
        match origin {
            ProfileOrigin::Persisted => return Err(Envelope::<()>::err(&e)),
            ProfileOrigin::Synthesized => {
                tracing::warn!(
                    profile = %resolved.name,
                    error = %e,
                    "platform keyring store unavailable for the synthesized zero-config \
                     profile; continuing warn-only — the audit pre-flight below already \
                     tolerates this for a synthesized profile"
                );
            }
        }
    }
    Ok(())
}

/// Gates a staged (`--sign-only` / `--submit-only`) envelope before it is
/// signed or broadcast.
///
/// Decodes `envelope_xdr` via the SAME decoder the MCP `stellar_claim_commit`
/// path uses, fetches the source account view, and delegates the decision to
/// [`dispatch_staged_claim_gate`] (the pure, network-free dispatch this
/// function's tests exercise directly). `claim` supplies `identity_view: None`
/// (no destination concept), matching `evaluate_claim_policy`'s established
/// posture.
///
/// `sending_client` is the checked client `--submit-only` sends through, and
/// the view is read on it. `--sign-only` passes `None`: it builds a client and
/// checks its endpoint only when the envelope decodes, so an envelope the
/// decoder cannot classify reaches the opaque-signing posture without any
/// request.
///
/// # Errors
///
/// Returns the refusal envelope when the engine cannot be built, the endpoint
/// check refuses, the source account cannot be fetched, or the gate refuses.
/// On allow, the gate carries the gate-sized effects and, for an envelope the
/// decoder classifies, the decoded fee and the source view it read.
async fn evaluate_staged_claim_policy(
    sending_client: Option<&StellarRpcClient>,
    context: &NetworkContext,
    envelope_xdr: &str,
    profile: &Profile,
    profile_name: &str,
) -> Result<StagedClaimGate, Envelope<()>> {
    let chain_id = context.chain_id.caip2_str();
    let loaded = load_policy_engine("claim", &profile.policy.engine, profile, profile_name)
        .map_err(|msg| Envelope::<()>::err_raw(msg.code(), msg.to_string()))?;

    let decode_result = stellar_agent_core::envelope_decode::decode_claim_envelope(envelope_xdr);

    // The account view is populated only when the decode succeeded: a
    // bounded fetch of the decoded `source` (feeds `minimum_reserve`),
    // matching `claim`'s established posture.
    let mut staged_claim = None;
    let mut checked_client_holder = None;
    let mut read_client = None;
    if let Ok(ref decoded) = decode_result {
        let client = match sending_client {
            Some(client) => client,
            None => checked_client_holder.insert(
                checked_client(context, profile.protection_requirements())
                    .await
                    .map_err(|e| Envelope::<()>::err(&e))?,
            ),
        };
        read_client = Some(client);
        let source_view = fetch_account(client, &decoded.source, &[])
            .await
            .map_err(|e| Envelope::<()>::err(&e))?;
        staged_claim = Some(StagedClaim {
            source_view,
            total_fee_stroops: decoded.total_fee_stroops,
        });
    }
    let source_adapter = staged_claim.as_ref().map(|claim| {
        stellar_agent_network::policy_view::AccountViewAdapter::new(&claim.source_view)
    });

    crate::commands::submission_record::observe_and_refresh_intents(
        profile,
        profile_name,
        loaded.engine.as_ref(),
    )
    .await
    .map_err(|error| {
        Envelope::<()>::err_raw(
            if error.chain_validation_error().is_some() {
                error.submission_code()
            } else {
                "policy.engine_unavailable"
            },
            error.to_string(),
        )
    })?;
    let floor = match (staged_claim.as_ref(), read_client) {
        (Some(claim), Some(client)) => classic_floor_source(
            loaded.v1.as_deref(),
            client,
            profile,
            profile_name,
            chain_id,
            "stellar_claim_commit",
            &claim.source_view.account_id,
        )
        .await
        .map_err(|e| floor_error_envelope(&e, "claim"))?,
        _ => None,
    };
    let effects = dispatch_staged_claim_gate(
        loaded.engine.as_ref(),
        profile,
        chain_id,
        decode_result.map(|decoded| decoded.args),
        source_adapter
            .as_ref()
            .map(|a| FloorSource::view_or(floor.as_ref(), a)),
    )?;
    Ok(StagedClaimGate {
        effects,
        claim: staged_claim,
    })
}

/// The staged claim gate's decision and what it read.
struct StagedClaimGate {
    /// The gate-sized effects (`None` for the no-op engine or an opaque allow).
    effects: Option<stellar_agent_core::policy::v1::ValueEffects>,
    /// The decoded claim and the source view; `None` for an opaque envelope,
    /// which the gate reads nothing for.
    claim: Option<StagedClaim>,
}

/// A decoded staged claim and the original source view for its witness.
/// A matched floor supplies a separate source view for policy evaluation.
///
/// The staged stages re-read only the source: the record and the trustline
/// are checked by the chain at apply time.
struct StagedClaim {
    /// The source account view (decoded G account).
    source_view: stellar_agent_network::AccountView,
    /// The decoded transaction fee in stroops.
    total_fee_stroops: u32,
}

/// Obtains the cross-check witness of a built claim: the source, the record
/// the preview and the guards read (compared whole), and, for an issued
/// asset, the source's trustline the trustline guard read.
///
/// A claim moves no value from the source, so the witness is unvalued.
///
/// # Errors
///
/// Returns `protocol.xdr_codec_failed` for a record asset outside the
/// canonical classic alphabet, the observation build failure, and every
/// refusal of [`obtain_classic_witness`].
async fn witness_built_claim(
    context: &NetworkContext,
    profile: &Profile,
    built: &BuiltClaimEnvelope,
    tool: &'static str,
) -> Result<CrossCheckOutcome, WalletError> {
    obtain_classic_witness(
        profile,
        context,
        stellar_agent_core::cross_check::CrossCheckValue::Unvalued,
        claim_witness_inputs(built)?,
        tool,
    )
    .await
}

/// The observations a built claim's witness compares: the source, the
/// trustline of an issued balance, and the balance record.
///
/// # Errors
///
/// Returns `protocol.xdr_codec_failed` for a balance asset outside the
/// canonical classic alphabet, and the observation build failure.
fn claim_witness_inputs(built: &BuiltClaimEnvelope) -> Result<ClaimWitnessInputs, WalletError> {
    let source = AccountObservation::from_view(&built.account_view)?;
    let trustline = claim_trustline_observation(
        &built.account_view.account_id,
        &built.record.asset,
        built.trustline.as_ref(),
    )?;
    Ok(ClaimWitnessInputs {
        source,
        trustline,
        balance: Some(ClaimableBalanceObservation {
            balance_id: built.id.hash(),
            entry: Some(built.record.clone()),
        }),
    })
}

/// Checks a staged claim's fee against the cap and obtains the witness of
/// the source the gate read.
///
/// # Errors
///
/// Returns the fee-cap refusal, the observation build failure, and the
/// refusals of [`obtain_classic_witness`].
async fn witness_staged_claim(
    context: &NetworkContext,
    profile: &Profile,
    claim: &StagedClaim,
    tool: &'static str,
) -> Result<CrossCheckOutcome, WalletError> {
    check_classic_fee_cap(
        claim.total_fee_stroops / CLASSIC_SINGLE_OPERATION_COUNT,
        stellar_agent_core::error::FeeSource::Envelope,
        profile,
    )?;
    obtain_classic_witness(
        profile,
        context,
        stellar_agent_core::cross_check::CrossCheckValue::Unvalued,
        ClaimWitnessInputs {
            source: AccountObservation::from_view(&claim.source_view)?,
            trustline: None,
            balance: None,
        },
        tool,
    )
    .await
}

/// Pure post-decode dispatch for the staged `claim` gate: no network or
/// keyring access, so it is exercised directly by tests with a hand-built
/// [`PolicyEngineV1`](stellar_agent_core::policy::v1::PolicyEngineV1) and a
/// real (or absent) decode outcome. See `pay::dispatch_staged_pay_gate` for
/// the full mechanism description; `claim` supplies `identity_view: None`
/// unconditionally (no destination concept).
///
/// # Errors
///
/// Returns `Err(envelope)` (a fully-rendered refusal envelope) on deny,
/// approval-required, or an engine error.
fn dispatch_staged_claim_gate(
    policy_engine: &dyn PolicyEngine,
    profile: &Profile,
    chain_id: &str,
    decode_result: Result<
        serde_json::Value,
        stellar_agent_core::envelope_decode::EnvelopeDecodeError,
    >,
    account_view: Option<&dyn AccountReservesView>,
) -> Result<Option<stellar_agent_core::policy::v1::ValueEffects>, Envelope<()>> {
    match decode_result {
        Ok(authoritative_args) => evaluate_value_moving_policy(
            policy_engine,
            profile,
            "stellar_claim_commit",
            stellar_agent_core::policy::ToolValueKind::MovesValue,
            chain_id,
            &authoritative_args,
            "claim",
            account_view,
            None,
        ),
        Err(_decode_err) => evaluate_opaque_signing_policy(
            policy_engine,
            profile,
            "stellar_claim_commit",
            chain_id,
            stellar_agent_core::policy::v1::OpaqueReason::RawTransactionSignature,
            "claim",
        )
        .map(|()| None),
    }
}

async fn run_full_pipeline<InitKeyring>(
    context: &NetworkContext,
    args: &ClaimArgs,
    resolved: &ResolvedProfileName,
    profile: &Profile,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> ClaimOutcome
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    // ── Unconditionally attempt to initialise the platform keyring ────────────
    // Unconditional (see `init_keyring_for_origin`'s rustdoc). The
    // origin-aware audit pre-flight below reads the profile's audit chain-root
    // HMAC key from the platform keyring whatever the policy engine. The store
    // must therefore be registered before that read, even on a `Noop`-engine
    // profile. A failed attempt is fatal for a persisted profile and warn-only
    // for the synthesized zero-config profile, matching the audit pre-flight's
    // fail-open posture for that origin.
    if let Err(envelope) = init_keyring_for_origin(resolved, origin, init_keyring) {
        return ClaimOutcome::failed(envelope);
    }

    // The balance id and the source need no request, so they are checked
    // before the client is built. One client then carries the endpoint
    // check, the build reads, the reconcile, and the send.
    let id = match claim_inputs(args) {
        Ok(id) => id,
        Err(error) => return ClaimOutcome::failed(claim_error_envelope(&error)),
    };
    let client = match context.primary_client() {
        Ok(client) => client,
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };

    // 1. Build (endpoint check, fetch entry, preview, guards).
    let built = match build_unsigned_envelope(
        &client,
        context,
        profile.protection_requirements(),
        args,
        id,
    )
    .await
    {
        Ok(built) => built,
        Err(failure) => return ClaimOutcome::from_build_failure(failure),
    };
    let preview = built.preview.clone();
    let failed = |envelope: Envelope<()>| ClaimOutcome::failed_after_preview(preview, envelope);
    let unsigned_xdr = built.envelope_xdr.clone();

    // Settle the spending-window reservations that have stood long enough to
    // be settleable, before the gate below counts them. A reservation the
    // chain has since answered for should not hold the operator's cap, and one
    // the chain has not is counted as spend.
    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(v) => v,
        Err(e) => {
            return failed(Envelope::<()>::err_raw("wallet.clock_error", e.to_string()));
        }
    };
    crate::commands::submission_record::reconcile_open_reservations(
        profile,
        &resolved.name,
        origin,
        &client,
        crate::commands::submission_record::settlement_oracle(profile).as_ref(),
        now_ms,
        None,
    )
    .await;

    // ── Operator policy evaluation (before signing) ───────────────────────────
    let chain_id = context.chain_id.caip2_str();
    let total_fee = match envelope_total_fee(&built.envelope_xdr) {
        Ok(fee) => fee,
        Err(e) => return failed(Envelope::<()>::err(&e)),
    };
    crate::commands::submission_record::observe_intents(profile, &resolved.name).await;
    let claim_effects = match evaluate_claim_policy(
        &client,
        &built,
        chain_id,
        profile,
        &resolved.name,
        total_fee,
    )
    .await
    {
        Ok(effects) => effects,
        Err(envelope) => return failed(envelope),
    };

    // The fee is checked against the profile cap, then the oracle re-reads
    // the record, the source, and the trustline the decision used. Both
    // refuse before the audit pre-flight, the signer, and the send.
    if let Err(e) = check_built_fee_cap(
        built.fee_selection.per_op_stroops,
        built.fee_choice,
        profile,
    ) {
        return failed(Envelope::<()>::err(&e));
    }
    let cross_check = match witness_built_claim(context, profile, &built, "stellar_claim").await {
        Ok(outcome) => outcome,
        Err(e) => return failed(Envelope::<()>::err(&e)),
    };

    // Origin-aware pre-flight: prove the audit writer is acquirable AFTER the
    // policy gate (a denial is a clean refusal that signs nothing and needs
    // no audit setup) but BEFORE the signing key is touched below (step 2)
    // and BEFORE the transaction is submitted (step 3), for a persisted
    // profile (fails closed). The synthesized zero-config profile stays
    // fail-open, yielding `None` when no writer could be acquired. Where
    // `Some`, the submission recorder reuses the writer (not re-acquired) for
    // the pending row it writes before the send.
    let audit_writer = match crate::commands::value_audit::require_value_audit_writer_for_origin(
        profile,
        &resolved.name,
        origin,
    ) {
        Ok(w) => w,
        Err(e) => return failed(Envelope::<()>::err(&e)),
    };

    // 2. Sign.
    let signed_xdr =
        match sign_envelope(context, args, &unsigned_xdr, profile, &resolved.name).await {
            Ok(xdr) => xdr,
            Err(e) => return failed(Envelope::<()>::err(&e)),
        };

    // 3. Record, then submit. The recorder writes the receipt, the pending
    // audit row and the spending-window reservation before the bytes leave.
    // It records a reported success on the receipt and in the reservation,
    // and every other answer leaves all three standing.
    let recorder = match crate::commands::submission_record::build_recorder(
        crate::commands::submission_record::SubmitRecord {
            unvalued: None,
            policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
            profile,
            profile_name: resolved.name.clone(),
            verb: "claim",
            tool: "stellar_claim",
            chain_id,
            effects: claim_effects.as_ref(),
            audit: audit_writer.clone(),
            now_ms,
        },
    ) {
        Ok(r) => r.with_witness(cross_check.witness()),
        Err(e) => {
            return failed(crate::commands::submission_record::error_envelope(
                &e,
                &signed_xdr,
                "claim",
            ));
        }
    };

    match submit_envelope(
        &client,
        context,
        args,
        profile,
        &signed_xdr,
        &recorder,
        submit_transaction_and_wait,
    )
    .await
    {
        Ok((xdr, sub_result)) => ClaimOutcome::succeeded(
            Some(built.preview),
            ClaimResult {
                envelope_xdr: xdr,
                tx_hash: Some(sub_result.tx_hash.clone()),
                ledger: Some(sub_result.ledger),
                stage: "build+sign+submit".to_owned(),
                balance_id_hex72: Some(built.balance_id_hex72),
                cross_check: Some(cross_check.view()),
                business_id: args.business_id.clone(),
            },
        ),
        Err(e) => failed(crate::commands::submission_record::error_envelope(
            &e,
            &signed_xdr,
            "claim",
        )),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Build helper
// ─────────────────────────────────────────────────────────────────────────────

/// Fetches the entry, builds the typed preview, runs the claim guards, and
/// constructs the unsigned envelope XDR.
///
/// The preview is built before the guards run and travels with every later
/// outcome. It is in the built envelope on success, and in the failure when a
/// guard, the fee resolution, or the envelope build refuses. The operator
/// therefore sees the balance disclosure even when a guard refuses.
///
/// `id` is the balance id [`claim_inputs`] parsed. Every read goes through
/// `client`, whose endpoint [`check_claim_endpoint`] checks before the first
/// of them.
///
/// # Errors
///
/// Returns a [`ClaimBuildFailure`] carrying the preview when the failure
/// followed it, and no preview when the endpoint check, the entry fetch, or
/// the preview itself failed.
async fn build_unsigned_envelope(
    client: &StellarRpcClient,
    context: &NetworkContext,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
    args: &ClaimArgs,
    id: BalanceId,
) -> Result<BuiltClaimEnvelope, ClaimBuildFailure> {
    let checked = check_claim_endpoint(client, context, requirements)
        .await
        .map_err(|error| ClaimBuildFailure {
            error: error.into(),
            preview: None,
        })?;
    build_on_checked_endpoint(client, context, requirements, args, id, checked).await
}

/// [`build_unsigned_envelope`] through `client`, whose endpoint `checked`
/// holds the passed identity and readiness checks of.
///
/// # Errors
///
/// As [`build_unsigned_envelope`], without the endpoint check.
async fn build_on_checked_endpoint(
    client: &StellarRpcClient,
    context: &NetworkContext,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
    args: &ClaimArgs,
    id: BalanceId,
    checked: CheckedEndpoint,
) -> Result<BuiltClaimEnvelope, ClaimBuildFailure> {
    let previewed = fetch_claim_preview(client, args, id, checked)
        .await
        .map_err(|error| ClaimBuildFailure {
            error,
            preview: None,
        })?;
    match guard_and_build(client, context, requirements, args, &previewed).await {
        Ok(guarded) => Ok(BuiltClaimEnvelope {
            envelope_xdr: guarded.envelope_xdr,
            balance_id_hex72: previewed.id.to_hex72(),
            id: previewed.id,
            fee_selection: guarded.fee_selection,
            fee_choice: guarded.fee_choice,
            record: previewed.record,
            trustline: guarded.trustline,
            account_view: previewed.account_view,
            preview: previewed.preview,
            operational: previewed.operational,
        }),
        Err(error) => Err(ClaimBuildFailure {
            error,
            preview: Some(Box::new(previewed.preview)),
        }),
    }
}

/// What the preview stage of the build fetched and computed.
struct PreviewedClaim {
    id: BalanceId,
    account_view: stellar_agent_network::AccountView,
    preview: ClaimPreview,
    /// The claimable-balance record the preview was built from.
    record: stellar_xdr::ClaimableBalanceEntry,
    /// What the operational check observed before the entry read.
    operational: OperationalReport,
}

/// Parses the balance id and validates the source G-strkey: the claim
/// arguments that need no request.
///
/// A stage runs this before it builds its client, so an invalid argument
/// refuses on its own code whatever the endpoint URL holds.
///
/// # Errors
///
/// Returns the balance-id parse refusal, or `validation.address_invalid`
/// when the source is not a G-strkey.
fn claim_inputs(args: &ClaimArgs) -> Result<BalanceId, ClaimError> {
    let id = BalanceId::parse(&args.balance_id)?;
    stellar_strkey::ed25519::PublicKey::from_string(&args.source)
        .map_err(|_| WalletError::Validation(ValidationError::address_argument("--source")))?;
    Ok(id)
}

/// The endpoint checks a claim's reads follow: what the readiness check
/// observed, and its deadline, which bounds the source account read.
struct CheckedEndpoint {
    operational: OperationalReport,
    readiness_deadline: tokio::time::Instant,
}

/// Checks the endpoint of `client` before the claim's first read.
///
/// The identity check gets a
/// [`PRE_SEND_BUDGET`](stellar_agent_network::PRE_SEND_BUDGET), and the
/// readiness check gets a fresh one.
async fn check_claim_endpoint(
    client: &StellarRpcClient,
    context: &NetworkContext,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
) -> Result<CheckedEndpoint, WalletError> {
    check_endpoint_identity(
        client,
        context,
        requirements,
        stellar_agent_network::PRE_SEND_BUDGET,
    )
    .await?;
    let readiness_deadline = stellar_agent_network::operational::readiness_deadline();
    let operational = check_endpoint_ready(client, readiness_deadline).await?;
    Ok(CheckedEndpoint {
        operational,
        readiness_deadline,
    })
}

/// Fetches the entry of the balance `id` and the source account through
/// `client`, whose endpoint `checked` holds the checks of, and builds the
/// typed preview. The source account read runs under the readiness check's
/// deadline.
async fn fetch_claim_preview(
    client: &StellarRpcClient,
    args: &ClaimArgs,
    id: BalanceId,
    checked: CheckedEndpoint,
) -> Result<PreviewedClaim, ClaimError> {
    let CheckedEndpoint {
        operational,
        readiness_deadline,
    } = checked;

    let entry = fetch_claimable_balance_entry(client, &id).await?;

    // Fetch the source account for the sequence number and native balance.
    // Empty trustline-request slice: the trustline guard fetch (below) is a
    // separate call keyed on the balance's own asset.
    let account_view = read_within_readiness_deadline(
        readiness_deadline,
        fetch_account(client, &args.source, &[]),
    )
    .await?;

    let now_secs = current_unix_secs()?;
    let preview = ClaimPreview::build(&entry, &args.source, now_secs)?;
    Ok(PreviewedClaim {
        id,
        account_view,
        preview,
        record: entry,
        operational,
    })
}

/// What the guards read and the build produced.
struct GuardedClaim {
    envelope_xdr: String,
    fee_selection: ClassicFeeSelection,
    fee_choice: ClassicFeeChoice,
    /// The raw trustline entry the trustline guard read; `None` for a native
    /// balance or an absent trustline.
    trustline: Option<stellar_xdr::TrustLineEntry>,
}

/// Runs the claim guards against the preview, resolves the fee, checks its
/// affordability, and builds the unsigned envelope.
async fn guard_and_build(
    client: &StellarRpcClient,
    context: &NetworkContext,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
    args: &ClaimArgs,
    previewed: &PreviewedClaim,
) -> Result<GuardedClaim, ClaimError> {
    let PreviewedClaim {
        id,
        account_view,
        preview,
        ..
    } = previewed;

    // ── Claim guards, in order ────────────────────────────────────────────────
    require_claimant(preview)?;
    require_predicate_satisfied(preview)?;
    let mut trustline = None;
    if let (Some(code), Some(issuer)) = (
        preview.asset_code.as_deref(),
        preview.asset_issuer.as_deref(),
    ) {
        let (state, entry) = fetch_trustline_state(client, &args.source, code, issuer).await?;
        check_trustline(&state, Some(code), Some(issuer), preview.amount_stroops)?;
        trustline = entry;
    }

    // ── Fee resolution + affordability ────────────────────────────────────────
    let fee_choice = parse_classic_fee_choice(args.fee.as_deref())?;
    let fee_selection =
        resolve_classic_fee_selection(client, DEFAULT_FEE_STROOPS, fee_choice).await?;
    let fee_per_op = fee_selection.per_op_stroops;
    // Single-operation transaction: the total fee equals the per-operation fee.
    let fee_stroops = i64::from(fee_per_op);

    let native_balance_stroops = account_view
        .balances
        .first()
        .filter(|b| b.asset.asset_type == stellar_agent_network::AssetType::Native)
        .map(stellar_agent_network::BalanceView::balance_stroops)
        .transpose()?
        .unwrap_or(0);
    let reserves = account_view.reserves_stroops(BASE_RESERVE_STROOPS);
    // Signed saturating_sub: under-reserved accounts yield a negative i64
    // (clamping at i64::MIN instead of overflowing), which is less than
    // fee_stroops and refuses with InsufficientBalance.
    let available = native_balance_stroops.saturating_sub(reserves);
    if available < fee_stroops {
        return Err(ClaimError::from(WalletError::Ledger(
            LedgerError::InsufficientBalance {
                asset: "XLM".to_owned(),
                have: available.to_string(),
                need: fee_stroops.to_string(),
            },
        )));
    }

    // ── Build the unsigned envelope ───────────────────────────────────────────
    // Pass the current on-chain sequence directly; the builder increments it
    // internally (an explicit +1 here would produce CURRENT+2 → TxBadSeq).
    let mut builder = ClassicOpBuilder::new(
        &args.source,
        account_view.sequence_number,
        context.network_passphrase(),
        fee_per_op,
    );
    builder.claim_claimable_balance(&id.to_hex64())?;
    // Effective protection selects fresh bounds; the context retains the actual network.
    builder.with_protection_deadline(requirements)?;
    let envelope_xdr = builder.build()?;

    Ok(GuardedClaim {
        envelope_xdr,
        fee_selection,
        fee_choice,
        trustline,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Operator policy gate
// ─────────────────────────────────────────────────────────────────────────────

/// Evaluates operator policy for the built claim, using the same engine path
/// (and `stellar_claim` value descriptor contract) the `stellar_claim` MCP
/// tool's dispatch gate uses.
///
/// Returns the gate-sized effects when the operation is allowed.
///
/// `profile` is the profile `claim_outcome` loaded at entry and passed
/// to `run_build_only` / `run_full_pipeline`. This function does not
/// re-resolve it. The platform keyring store the caller initialised therefore
/// stays registered for the `load_policy_engine` owner-key read below.
/// `run_build_only` initialises the store only for a non-`Noop` engine;
/// `run_full_pipeline` always does, ahead of its origin-aware audit pre-flight.
///
/// # Errors
///
/// Returns the refusal envelope when the engine cannot be built or the
/// operation must be refused.
async fn evaluate_claim_policy(
    client: &StellarRpcClient,
    built: &BuiltClaimEnvelope,
    chain_id: &str,
    profile: &Profile,
    profile_name: &str,
    total_fee: u32,
) -> Result<Option<stellar_agent_core::policy::v1::ValueEffects>, Envelope<()>> {
    let loaded = load_policy_engine("claim", &profile.policy.engine, profile, profile_name)
        .map_err(|msg| Envelope::<()>::err_raw(msg.code(), msg.to_string()))?;
    let floor = classic_floor_source(
        loaded.v1.as_deref(),
        client,
        profile,
        profile_name,
        chain_id,
        "stellar_claim",
        &built.account_view.account_id,
    )
    .await
    .map_err(|e| floor_error_envelope(&e, "claim"))?;
    // `derive_value_class` ignores args for `stellar_claim` (a non-debit
    // Claim leg is always emitted); `balance_id` is carried for audit parity
    // with the MCP tool's dispatch args and for any future criterion that
    // reads it. The args also carry the built envelope's total fee, which
    // `minimum_reserve` counts: both `--build-only` and the full pipeline
    // gate the envelope they built, so the reserve check sees what that
    // envelope spends once signed.
    let policy_args = with_total_fee(claim_policy_args(&built.balance_id_hex72), total_fee);
    // A matched balance floor supplies the policy's observed source view.
    // Otherwise, policy reuses the builder's source account for minimum_reserve.
    // identity_view is None because a claim has no destination.
    let source_adapter =
        stellar_agent_network::policy_view::AccountViewAdapter::new(&built.account_view);
    evaluate_value_moving_policy(
        loaded.engine.as_ref(),
        profile,
        "stellar_claim",
        stellar_agent_core::policy::ToolValueKind::MovesValue,
        chain_id,
        &policy_args,
        "claim",
        Some(FloorSource::view_or(floor.as_ref(), &source_adapter)),
        None,
    )
}

/// Returns the current Unix time in seconds for predicate evaluation.
fn current_unix_secs() -> Result<u64, ClaimError> {
    let ms = stellar_agent_core::timefmt::now_unix_ms().map_err(|e| {
        WalletError::Internal(InternalError::UnexpectedState {
            detail: format!("system clock unavailable: {e}"),
        })
    })?;
    Ok(ms / 1000)
}

// ─────────────────────────────────────────────────────────────────────────────
// Sign helper
// ─────────────────────────────────────────────────────────────────────────────

/// Signs the given base64 XDR envelope using the configured signer.
///
/// Mirrors the `pay` signer model: `--sign-with-ledger` (hardware; no seed in
/// process memory) or `--secret-env VAR` (the shared mlock-protected software
/// signing ceremony, `resolve_software_signer_from_env`). The public key
/// derived from the signer is compared against `--source` before any signing.
///
/// # Errors
///
/// Propagates `WalletError` from seed parsing, `Wallet::unlock`, the pubkey
/// mismatch check, or the signing call. Returns
/// `ValidationError::SignerSourceRequired` when neither signer flag is provided.
async fn sign_envelope(
    context: &NetworkContext,
    args: &ClaimArgs,
    unsigned_xdr: &str,
    profile: &Profile,
    profile_name: &str,
) -> Result<String, WalletError> {
    let source = args.source.as_str();
    let passphrase = context.network_passphrase();

    let signer: Box<dyn Signer + Send + Sync> =
        match (args.sign_with_ledger, args.secret_env.as_deref()) {
            (true, _) => {
                let identity = runtime_signer_preflight(
                    profile_name,
                    profile,
                    stellar_agent_network::keyring::EnrolledRole::Agent,
                    Some((source, "--source")),
                )?;
                ledger_signer_after_preflight(&identity, args.account_index, source, "--source")
                    .await?
            }
            (false, Some(var_name)) => {
                let identity = runtime_env_signer_preflight(profile)?;
                let SignerCeremonyOutcome {
                    signer,
                    mlock_degradation: _,
                } = software_signer_after_preflight(&identity, var_name, "claim-commit").await?;
                let derived = signer.public_key().await?.to_string().to_string();
                if derived != source {
                    return Err(AuthError::SignerKeyMismatch {
                        what: "--source",
                        expected: source.to_owned(),
                        got: derived,
                    }
                    .into());
                }
                Box::new(signer)
            }
            (false, None) => {
                return Err(ValidationError::SignerSourceRequired {
                    detail:
                        "no signer flag specified; pass --secret-env <VAR> or --sign-with-ledger"
                            .to_owned(),
                }
                .into());
            }
        };
    require_enrolled_signer(profile_name, profile, signer.as_ref()).await?;
    attach_signature(unsigned_xdr, signer.as_ref(), passphrase).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Submit helper
// ─────────────────────────────────────────────────────────────────────────────

/// Builds the client a staged stage reads and sends through, checks that its
/// endpoint serves the network of `context`, then checks that the endpoint is
/// healthy and current. Each check gets a fresh
/// [`PRE_SEND_BUDGET`](stellar_agent_network::PRE_SEND_BUDGET).
///
/// # Errors
///
/// Returns the construction failure or the refusal of
/// [`check_endpoint_identity`] or [`check_endpoint_ready`].
async fn checked_client(
    context: &NetworkContext,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
) -> Result<StellarRpcClient, WalletError> {
    let client = context.primary_client()?;
    let _ = check_claim_endpoint(&client, context, requirements).await?;
    Ok(client)
}

/// Submits `signed_xdr` through `client`, the client the stage checked and
/// read through, with the send and the confirmation poll under
/// [`submit_timeout`].
///
/// `submit_and_wait` is the submission step, with the signature of
/// [`submit_transaction_and_wait`], which production passes.
async fn submit_envelope<S>(
    client: &StellarRpcClient,
    context: &NetworkContext,
    args: &ClaimArgs,
    profile: &Profile,
    signed_xdr: &str,
    recorder: &dyn stellar_agent_network::SubmissionRecorder,
    submit_and_wait: S,
) -> Result<(String, SubmissionResult), WalletError>
where
    S: AsyncFnOnce(
        &StellarRpcClient,
        &str,
        std::time::Duration,
        &str,
        Option<SubmissionSignerKind>,
        Option<&dyn stellar_agent_network::SubmissionRecorder>,
    ) -> Result<SubmissionResult, WalletError>,
{
    let timeout = submit_timeout(args.timeout_seconds, profile);
    let passphrase = context.network_passphrase();
    let result = submit_and_wait(
        client,
        signed_xdr,
        timeout,
        passphrase,
        Some(SubmissionSignerKind::Software),
        Some(recorder),
    )
    .await?;
    Ok((signed_xdr.to_owned(), result))
}

// ─────────────────────────────────────────────────────────────────────────────
// Output helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Builds an error envelope from a [`ClaimError`], preserving its stable
/// `claim.*` / delegated wire code and its (secret-free) display message.
fn claim_error_envelope(err: &ClaimError) -> Envelope<()> {
    Envelope::<()>::err_raw(err.code(), err.to_string())
}

/// Writes `outcome` to `out` per `format` and returns the exit code.
///
/// JSON output is one envelope: the success data carries the preview at
/// `data.preview`, a failure after the preview carries it at
/// `error.details.preview`. Table output prints the preview line before the
/// result or error line. Output that cannot be written or flushed exits `1`
/// with the failure on stderr, whatever the outcome.
fn render_claim_outcome(out: &mut dyn Write, format: OutputFormat, outcome: ClaimOutcome) -> i32 {
    let ClaimOutcome { preview, result } = outcome;
    let result = match result {
        ClaimEnd::Stage(result) => result,
        ClaimEnd::Replay(view) => return write_replay(out, format, &view),
    };
    let exit_code = if result.is_ok() { 0 } else { 1 };
    if format == OutputFormat::Table {
        return exit_code_after_output(
            render_claim_table(out, preview.as_ref(), &result),
            exit_code,
        );
    }
    let preview = preview.as_ref().map(claim_preview_view);
    match result {
        Ok(result) => write_envelope(
            out,
            &Envelope::ok(WithPreview { result, preview }),
            exit_code,
        ),
        Err(envelope) => {
            let envelope = match preview {
                Some(preview) => with_preview_detail(envelope, preview),
                None => envelope,
            };
            write_envelope(out, &envelope, exit_code)
        }
    }
}

/// The typed preview as the nested `preview` object of the output envelope.
fn claim_preview_view(preview: &ClaimPreview) -> serde_json::Value {
    serde_json::json!({
        "balance_id_hex72": &preview.balance_id_hex72,
        "balance_id_strkey": &preview.balance_id_strkey,
        "asset_code": &preview.asset_code,
        "asset_issuer": &preview.asset_issuer,
        "amount_stroops": preview.amount_stroops.to_string(),
        "amount_display": &preview.amount_display,
        "claimants": &preview.claimants,
        "is_claimant": preview.is_claimant,
        "predicate_satisfied": preview.predicate_satisfied,
        "window": &preview.window,
        "clawback_enabled": preview.clawback_enabled,
    })
}

/// Writes the table form of `result`, after the preview line when a preview
/// was computed, and flushes it.
///
/// # Errors
///
/// Returns the I/O error when a line cannot be written or the output cannot
/// be flushed.
fn render_claim_table(
    out: &mut dyn Write,
    preview: Option<&ClaimPreview>,
    result: &Result<ClaimResult, Envelope<()>>,
) -> std::io::Result<()> {
    let mut lines = Vec::new();
    if let Some(preview) = preview {
        lines.push(format!(
            "[preview] balance {}  asset {}  amount {}  is_claimant {}",
            preview.balance_id_strkey,
            preview.asset_code.as_deref().unwrap_or("XLM"),
            preview.amount_display,
            preview.is_claimant
        ));
    }
    let business_id = result
        .as_ref()
        .ok()
        .and_then(|result| result.business_id.as_deref());
    match result {
        Ok(result) => match (&result.tx_hash, &result.ledger) {
            (Some(hash), Some(ledger)) => {
                use stellar_agent_network::submit::redact_tx_hash;
                lines.push(format!(
                    "Claim submitted: tx_hash {}  ledger {}",
                    redact_tx_hash(hash),
                    ledger
                ));
                lines.extend(result.cross_check.as_ref().map(CrossCheckView::text_line));
            }
            _ => {
                let prefix: String = result
                    .envelope_xdr
                    .chars()
                    .take(ENVELOPE_XDR_PREVIEW_CHARS)
                    .collect();
                lines.push(format!(
                    "[{}] envelope_xdr (first {} chars): {}...",
                    result.stage, ENVELOPE_XDR_PREVIEW_CHARS, prefix
                ));
                lines.extend(result.cross_check.as_ref().map(CrossCheckView::text_line));
            }
        },
        Err(envelope) => {
            if let Some(err) = &envelope.error {
                let safe_msg = sanitize_for_table(&err.message);
                lines.push(format!("Error: {} — {}", err.code, safe_msg));
            }
        }
    }
    if let Some(business_id) = business_id {
        lines.push(format!("business_id {business_id}"));
    }
    for line in &lines {
        writeln!(out, "{line}")?;
    }
    out.flush()
}

// ─────────────────────────────────────────────────────────────────────────────
// Mainnet pipeline
// ─────────────────────────────────────────────────────────────────────────────

/// Runs the full pipeline on a mainnet profile.
///
/// The caller refuses builds without `mainnet-write` before invoking this
/// pipeline. The signer choice from the flags runs first and refuses
/// `--secret-env` before anything else runs. The stored profile of the
/// explicit selection replaces the merged one at the write context, and every
/// later step reads it from the context. The endpoint checks and the reconcile
/// run with the context's primary client. The business id lookup follows under
/// the reloaded verified policy. A fresh readiness check then precedes the
/// balance read and the build. The policy evaluation with the selected fee,
/// the signed fee cap, the audit pre-flight, the bound witness, signing
/// binding and retained-intent check follow, and [`authorize_and_submit`] runs
/// the rest.
async fn run_mainnet_pipeline<InitKeyring>(
    args: &ClaimArgs,
    resolved: &ResolvedProfileName,
    profile: &Profile,
    init_keyring: InitKeyring,
) -> ClaimOutcome
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    // The signer comes from the flags alone, before the write context, the
    // keyring and any request, so a refused `--secret-env` writes and sends
    // nothing.
    let signer = match MainnetSignerChoice::from_flags(
        args.sign_with_ledger,
        args.account_index,
        args.secret_env.as_deref(),
    ) {
        Ok(signer) => signer,
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };
    let context = match mainnet_context(
        profile,
        resolved,
        MainnetEndpointFlags {
            network: args.network.map(TargetNetwork::caip2),
            rpc_url: args.rpc_url.is_some(),
            secondary_rpc_url: false,
        },
    ) {
        Ok(context) => context,
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };
    let net_context = context.network_context();
    let profile = context.profile();
    let name = context.profile_name();
    if let Err(envelope) = require_v1_engine("claim", &context) {
        return ClaimOutcome::failed(envelope);
    }
    if let Err(e) = init_keyring() {
        return ClaimOutcome::failed(Envelope::<()>::err(&e));
    }
    let profiles_dir = match mainnet_profiles_dir() {
        Ok(dir) => dir,
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };

    let id = match claim_inputs(args) {
        Ok(id) => id,
        Err(error) => return ClaimOutcome::failed(claim_error_envelope(&error)),
    };
    // The reconcile pass below can settle, so the enablement verifies the
    // snapshot's primary and oracle hosts before any client is built; the
    // engine reloads after the pass, so the evaluation reads the window
    // state the pass left.
    let enabled = match load_mainnet_policy_engine(
        "claim",
        "policy.engine_unavailable",
        &context,
        resolved.source,
        &profiles_dir,
    ) {
        Ok(policy) => policy,
        Err(envelope) => return ClaimOutcome::failed(envelope),
    };
    // One client serves every read, the resolver and the send.
    let client = match context.primary_client() {
        Ok(client) => client,
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };
    // Reconciliation runs only after the endpoint passes readiness.
    if let Err(error) =
        check_claim_endpoint(&client, &net_context, profile.protection_requirements()).await
    {
        return ClaimOutcome::failed(claim_error_envelope(&ClaimError::from(error)));
    }
    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(v) => v,
        Err(e) => {
            return ClaimOutcome::failed(Envelope::<()>::err_raw(
                "wallet.clock_error",
                e.to_string(),
            ));
        }
    };
    crate::commands::submission_record::reconcile_open_reservations(
        profile,
        name,
        ProfileOrigin::Persisted,
        &client,
        crate::commands::submission_record::settlement_oracle_in(profile, &net_context).as_ref(),
        now_ms,
        args.business_id.as_deref(),
    )
    .await;

    // The claim's identity is its balance and claimant, which the arguments
    // name. A retained operation thus answers before the balance read and the
    // claim guards, whose answers change once the claim ran.
    let policy =
        match reload_mainnet_policy_engine("claim", "policy.engine_unavailable", &context, enabled)
        {
            Ok(policy) => policy,
            Err(envelope) => return ClaimOutcome::failed(envelope),
        };
    let fee_choice = match parse_classic_fee_choice(args.fee.as_deref()) {
        Ok(fee_choice) => fee_choice,
        Err(e) => return ClaimOutcome::failed(claim_error_envelope(&ClaimError::from(e))),
    };
    // The id is checked where the run first needs it, after every refusal
    // a run without one gives, so their codes stay.
    let business_id = match mainnet_business_id(args.business_id.as_deref()) {
        Ok(id) => id,
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };
    let operation = match classic_start(
        &context,
        &policy.verified,
        business_id,
        &args.source,
        fee_choice,
        &stellar_xdr::Memo::None,
        stellar_agent_network::operation_entry::IdentityFacts::Claim {
            balance_id: id.to_hex72(),
            claimant: args.source.clone(),
        },
    ) {
        Ok(ClassicStart::Proceed(operation)) => operation,
        Ok(ClassicStart::Replay(view)) => return ClaimOutcome::replayed(view),
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };

    // Keyring waits in reconciliation, policy reload and operation start
    // precede this budget. The source read shares this check's deadline.
    let readiness_deadline = stellar_agent_network::operational::readiness_deadline();
    let operational = match check_endpoint_ready(&client, readiness_deadline).await {
        Ok(report) => report,
        Err(e) => return ClaimOutcome::failed(Envelope::<()>::err(&e)),
    };
    let checked = CheckedEndpoint {
        operational,
        readiness_deadline,
    };
    let built = match build_on_checked_endpoint(
        &client,
        &net_context,
        profile.protection_requirements(),
        args,
        id,
        checked,
    )
    .await
    {
        Ok(built) => built,
        Err(failure) => return ClaimOutcome::from_build_failure(failure),
    };
    let preview = built.preview.clone();
    let failed = |envelope: Envelope<()>| ClaimOutcome::failed_after_preview(preview, envelope);

    let total_fee = match operation.selected_fee(&built.envelope_xdr) {
        Ok(fee) => fee,
        Err(e) => return failed(Envelope::<()>::err(&e)),
    };
    let policy_args = with_total_fee(claim_policy_args(&built.balance_id_hex72), total_fee);
    let floor = match mainnet_floor_source(
        &context,
        &client,
        &policy.verified,
        "stellar_claim",
        &built.account_view.account_id,
    )
    .await
    {
        Ok(floor) => floor,
        Err(e) => return failed(floor_error_envelope(&e, "claim")),
    };
    let source_adapter =
        stellar_agent_network::policy_view::AccountViewAdapter::new(&built.account_view);
    let evaluation = match evaluate_mainnet_policy(
        &policy.verified,
        profile,
        "stellar_claim",
        stellar_agent_core::policy::ToolValueKind::MovesValue,
        context.chain().caip2_str(),
        &policy_args,
        Some(FloorSource::view_or(floor.as_ref(), &source_adapter)),
        None,
    ) {
        Ok(evaluation) => evaluation,
        Err(refusal) => {
            return failed(crate::common::mainnet_confirm::render_authority_refusal(
                "claim", refusal,
            ));
        }
    };
    let body = &policy.body;
    if let Err(e) = check_classic_fee_cap_signed(
        total_fee,
        classic_fee_source(built.fee_choice, FeeSource::CommandDefault),
        profile,
        Some(body.classic_max_fee_per_op_stroops),
    ) {
        return failed(Envelope::<()>::err(&e));
    }
    let effective_cap = effective_classic_fee_cap(profile, body.classic_max_fee_per_op_stroops);
    if let Err(e) = crate::commands::value_audit::require_value_audit_writer_for_origin(
        profile,
        name,
        ProfileOrigin::Persisted,
    ) {
        return failed(Envelope::<()>::err(&e));
    }
    let thresholds = stellar_agent_core::cross_check::ThresholdSet::from_profile_and_signed(
        profile,
        body.cross_check_thresholds.as_ref(),
    );
    let inputs = match claim_witness_inputs(&built) {
        Ok(inputs) => inputs,
        Err(e) => return failed(Envelope::<()>::err(&e)),
    };
    let cross_check = match obtain_classic_witness_bound(
        profile,
        &net_context,
        stellar_agent_core::cross_check::CrossCheckValue::Unvalued,
        inputs.clone(),
        operation.witness_envelope(&built.envelope_xdr),
        &thresholds,
        "stellar_claim",
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => return failed(Envelope::<()>::err(&e)),
    };

    let signing = match stellar_agent_network::mainnet::canonical::witnessed_claim_payload(
        cross_check.witness(),
    )
    .and_then(|payload| {
        bind_signing(
            &context,
            operation,
            Staging {
                policy: &policy.verified,
                tool: OperationTool::CliClaim,
                kind: OperationKind::Claim,
                built: &built.envelope_xdr,
                payload,
                verdict: evaluation.verdict,
            },
        )
    }) {
        Ok(Bound::Sign(signing)) => signing,
        Ok(Bound::Replay(view)) => return ClaimOutcome::replayed(view),
        Err(e) => return failed(Envelope::<()>::err(&e)),
    };
    if let Err(e) = stellar_agent_network::operation_entry::require_retained_witnessed_claim(
        signing.handle(),
        profile,
        &policy.verified,
        cross_check.witness(),
    ) {
        return failed(Envelope::<()>::err(&e));
    }

    match authorize_and_submit(MainnetWriteRequest {
        context: &context,
        profiles_dir: &profiles_dir,
        verb: "claim",
        tool: "stellar_claim",
        consumer: MainnetConsumer::CliClaim,
        unsigned_xdr: signing.stored(),
        client: &client,
        probe_deadline: stellar_agent_network::PRE_SEND_BUDGET,
        submit_timeout: submit_timeout(args.timeout_seconds, profile),
        source: &args.source,
        source_flag: "--source",
        signer,
        policy: &policy,
        evaluation: &evaluation,
        effective_cap,
        witness: cross_check.witness(),
        ledger: built.operational.clone(),
        operation: Some(signing.handle()),
        rebuild: signing.rebuild(
            built.fee_choice,
            (DEFAULT_FEE_STROOPS, FeeSource::CommandDefault),
            inputs,
            &thresholds,
        ),
    })
    .await
    {
        Ok(submitted) => ClaimOutcome::succeeded(
            Some(built.preview),
            ClaimResult {
                cross_check: Some(submitted.cross_check(&cross_check).view()),
                envelope_xdr: submitted.signed_xdr,
                tx_hash: Some(submitted.result.tx_hash.clone()),
                ledger: Some(submitted.result.ledger),
                stage: "build+sign+submit".to_owned(),
                balance_id_hex72: Some(built.balance_id_hex72),
                business_id: args.business_id.clone(),
            },
        ),
        Err(envelope) => failed(envelope),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    #[tokio::test]
    #[serial_test::serial]
    async fn loaded_protection_survives_missing_or_downgraded_profile() {
        use stellar_agent_core::profile::{ProtectionSetting, halt, loader};
        for state in [
            "missing",
            "downgraded",
            "disk-protected",
            "halted",
            "unreadable",
        ] {
            for stage in 0..3 {
                let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
                let profile = Profile::builder_testnet_named("entry", "s", "a", "n", "a")
                    .rpc_url("https://rpc.example.invalid")
                    .protections(if state == "disk-protected" {
                        ProtectionSetting::Standard
                    } else {
                        ProtectionSetting::MainnetEquivalent
                    })
                    .with_noop_engine()
                    .build();
                if state == "downgraded" || state == "disk-protected" {
                    let stored = Profile::builder_testnet_named("entry", "s", "a", "n", "a")
                        .rpc_url("https://rpc.example.invalid")
                        .protections(if state == "downgraded" {
                            ProtectionSetting::Standard
                        } else {
                            ProtectionSetting::MainnetEquivalent
                        })
                        .with_noop_engine()
                        .build();
                    loader::save_to_dir("entry", &stored, &home.path().join("profiles")).unwrap();
                }
                if state == "halted" {
                    halt::write_halt(home.path(), "entry", &halt::HaltMarker::now(None).unwrap())
                        .unwrap();
                } else if state == "unreadable" {
                    std::fs::create_dir_all(home.path().join("profiles/entry.halt")).unwrap();
                }
                let mut args = minimal_args();
                args.profile = Some("entry".into());
                args.business_id = Some("admission-control".into());
                args.network = None;
                args.rpc_url = None;
                args.build_only = false;
                args.sign_only = (stage == 1).then(claim_envelope_b64);
                args.submit_only = (stage == 2).then(claim_envelope_b64);
                let init = std::cell::Cell::new(0);
                let mut output = Vec::new();
                let exit = run_with_dependencies(
                    &args,
                    |_| Ok(profile.clone()),
                    || {
                        init.set(init.get() + 1);
                        Err(WalletError::Network(
                            stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
                        ))
                    },
                    &mut output,
                )
                .await;
                let result: serde_json::Value = serde_json::from_slice(&output).unwrap();
                assert_eq!(exit, 1);
                let expected = match state {
                    "halted" => "profile.halted",
                    "unreadable" => "profile.halt_unreadable",
                    _ => "profile.protected_writes_unavailable",
                };
                assert_eq!(
                    result["error"]["code"], expected,
                    "{state} stage {stage}: {result}"
                );
                assert_eq!(init.get(), 0);
                for path in ["policies", "approvals", "operations", "headless-keyring"] {
                    assert!(
                        !home.path().join(path).exists(),
                        "entry must create no {path}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn classic_structural_refusal_precedes_halt() {
        use stellar_agent_core::profile::halt;
        for stage in 0..4 {
            for bad_flags in [false, true] {
                let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
                let profile = Profile::builder_mainnet_named(
                    "entry",
                    "https://rpc.example.invalid",
                    "s",
                    "a",
                    "n",
                    "a",
                )
                .with_noop_engine()
                .build();
                halt::write_halt(home.path(), "entry", &halt::HaltMarker::now(None).unwrap())
                    .unwrap();
                let mut args = minimal_args();
                args.profile = Some("entry".into());
                args.network = None;
                args.rpc_url = None;
                args.build_only = stage == 3;
                args.sign_only = (stage == 1).then(|| "invalid".into());
                args.submit_only = (stage == 2).then(|| "invalid".into());
                if bad_flags {
                    args.network = Some(TargetNetwork::Testnet);
                    args.rpc_url = Some("http://override.invalid".into());
                }
                let init = std::cell::Cell::new(0);
                let mut output = Vec::new();
                let exit = run_with_dependencies(
                    &args,
                    |_| Ok(profile.clone()),
                    || {
                        init.set(init.get() + 1);
                        Err(WalletError::Network(
                            stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
                        ))
                    },
                    &mut output,
                )
                .await;
                let result: serde_json::Value = serde_json::from_slice(&output).unwrap();
                let structural = stage != 0;
                let expected = if structural || !stellar_agent_core::build_info::MAINNET_WRITE {
                    "network.mainnet_write_forbidden"
                } else if bad_flags {
                    "profile.network_flag_mismatch"
                } else {
                    "profile.halted"
                };
                assert_eq!(exit, 1);
                assert_eq!(
                    result["error"]["code"], expected,
                    "stage {stage}, flags {bad_flags}: {result}"
                );
                if expected == "network.mainnet_write_forbidden" {
                    assert_eq!(
                        result["error"]["message"],
                        "this mainnet write is structurally refused"
                    );
                }
                assert_eq!(init.get(), 0);
            }
        }
    }

    use super::*;

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_claim_helpers_require_supported_endpoint_protocol() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let resolved = ResolvedProfileName::from_flag("claim-probe");
        let args = minimal_args();
        let envelope =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder([0x61; 32])
                .claim_claimable_balance([0xab; 32])
                .build();
        let claim_xdr = envelope.envelope_xdr();

        for version in [29u32, 30, 31] {
            let rpc = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::body_partial_json(
                    serde_json::json!({"method": "getNetwork"}),
                ))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "passphrase": stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                        "protocolVersion": version,
                    }),
                ))
                .mount(&rpc)
                .await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .and(wiremock::matchers::body_partial_json(
                    serde_json::json!({"method": "getHealth"}),
                ))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "status": "unhealthy",
                        "latestLedger": 1,
                        "oldestLedger": 1,
                        "ledgerRetentionWindow": 1,
                    }),
                ))
                .mount(&rpc)
                .await;
            let profile = Profile::builder_testnet_named("claim-probe", "s", "a", "n", "a")
                .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
                .rpc_url("https://rpc.example")
                .with_noop_engine()
                .build();
            let context = NetworkContext::from_profile(&profile)
                .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
            let requirements = profile.protection_requirements();

            let checked = checked_client(&context, requirements).await;
            let client = context.primary_client().unwrap();
            let claim_checked = check_claim_endpoint(&client, &context, requirements).await;
            if version == 31 {
                assert_eq!(
                    checked.err().unwrap().code(),
                    "network.unsupported_protocol_version"
                );
                assert_eq!(
                    claim_checked.err().unwrap().code(),
                    "network.unsupported_protocol_version"
                );
                assert_eq!(
                    crate::test_rpc::methods(&rpc).await,
                    vec!["getNetwork", "getNetwork"]
                );

                for stage in 0..4 {
                    let before = rpc.received_requests().await.unwrap().len();
                    let outcome = match stage {
                        0 => {
                            run_build_only(&context, &args, &resolved, &profile, || {
                                panic!("Noop build must not initialize a keyring")
                            })
                            .await
                        }
                        1 => {
                            run_full_pipeline(
                                &context,
                                &args,
                                &resolved,
                                &profile,
                                ProfileOrigin::Persisted,
                                || Ok(()),
                            )
                            .await
                        }
                        2 => {
                            run_sign_only(
                                &context,
                                &args,
                                &resolved,
                                claim_xdr,
                                &profile,
                                ProfileOrigin::Persisted,
                                || Ok(()),
                            )
                            .await
                        }
                        _ => {
                            run_submit_only(
                                &context,
                                &args,
                                &resolved,
                                claim_xdr,
                                &profile,
                                ProfileOrigin::Persisted,
                                || Ok(()),
                            )
                            .await
                        }
                    };
                    let ClaimEnd::Stage(Err(refusal)) = outcome.result else {
                        panic!("stage {stage} must refuse");
                    };
                    assert_eq!(
                        refusal.error.unwrap().code,
                        "network.unsupported_protocol_version",
                        "stage {stage}"
                    );
                    let all = crate::test_rpc::methods(&rpc).await;
                    assert_eq!(&all[before..], &["getNetwork"], "stage {stage}");
                }
            } else {
                assert_eq!(
                    checked.err().unwrap().code(),
                    "network.endpoint_not_ready",
                    "version {version}"
                );
                assert_eq!(
                    claim_checked.err().unwrap().code(),
                    "network.endpoint_not_ready",
                    "version {version}"
                );
                let methods = crate::test_rpc::methods(&rpc).await;
                assert!(
                    methods.iter().any(|m| m == "getHealth"),
                    "version {version}: {methods:?}"
                );
                let build_before = rpc.received_requests().await.unwrap().len();
                let _ = run_build_only(&context, &args, &resolved, &profile, || {
                    panic!("Noop build must not initialize a keyring")
                })
                .await;
                let build_methods = crate::test_rpc::methods(&rpc).await;
                assert!(
                    build_methods[build_before..]
                        .iter()
                        .any(|m| m == "getHealth"),
                    "version {version}: {build_methods:?}"
                );
            }
        }

        let rpc = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({"method": "getNetwork"}),
            ))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({
                    "passphrase": stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                    "protocolVersion": 31,
                }),
            ))
            .mount(&rpc)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({"method": "getHealth"}),
            ))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({
                    "status": "unhealthy",
                    "latestLedger": 1,
                    "oldestLedger": 1,
                    "ledgerRetentionWindow": 1,
                }),
            ))
            .mount(&rpc)
            .await;
        let standard = Profile::builder_testnet_named("claim-standard", "s", "a", "n", "a")
            .rpc_url("https://rpc.example")
            .with_noop_engine()
            .build();
        let context = NetworkContext::from_profile(&standard)
            .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
        assert_eq!(
            checked_client(&context, standard.protection_requirements())
                .await
                .err()
                .unwrap()
                .code(),
            "network.endpoint_not_ready"
        );
        assert_eq!(
            crate::test_rpc::methods(&rpc).await,
            vec!["getNetwork", "getHealth"]
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn testnet_build_only_keeps_halt_exemption() {
        use stellar_agent_core::profile::{ProtectionSetting, halt};
        for protected in [false, true] {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let profile = Profile::builder_testnet_named("entry", "s", SOURCE_G, "n", "a")
                .rpc_url("https://rpc.example.invalid")
                .protections(if protected {
                    ProtectionSetting::MainnetEquivalent
                } else {
                    ProtectionSetting::Standard
                })
                .build();
            halt::write_halt(home.path(), "entry", &halt::HaltMarker::now(None).unwrap()).unwrap();
            let mut args = minimal_args();
            args.profile = Some("entry".into());
            args.business_id = Some("build-only-control".into());
            args.network = None;
            args.rpc_url = None;
            args.build_only = true;

            let init = std::cell::Cell::new(0);
            let mut output = Vec::new();
            run_with_dependencies(
                &args,
                |_| Ok(profile.clone()),
                || {
                    init.set(init.get() + 1);
                    Err(WalletError::Network(
                        stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
                    ))
                },
                &mut output,
            )
            .await;
            assert_eq!(
                init.get(),
                1,
                "testnet build-only must pass halt and loaded latch"
            );
        }
    }

    use crate::common::signer_ceremony::test_fixtures::{
        EnrolledPin, assert_enrolled_mainnet_signing_outcome, enrolled_mainnet_profile,
        enrolled_test_g,
    };
    use crate::test_rpc::{EnvSigner, absent_profile_file, zero_config};
    use stellar_agent_claimable::entry::TrustlineState;

    const SOURCE_G: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
    const ISSUER_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    const HEX64: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    fn base_args() -> Vec<String> {
        vec![
            "claim".to_owned(),
            HEX64.to_owned(),
            "--source".to_owned(),
            SOURCE_G.to_owned(),
        ]
    }

    /// The timeout the verb's submit step hands the submission for `flag`,
    /// with the profile's `submit_timeout_seconds` set to `configured`.
    async fn forwarded_submit_timeout(
        flag: Option<u64>,
        configured: Option<u64>,
    ) -> std::time::Duration {
        let mut profile = Profile::builder_testnet("claim-timeout", "s", "n", "a").build();
        profile.submit_timeout_seconds = configured;
        let mut args = minimal_args();
        args.timeout_seconds = flag;
        let context = NetworkContext::from_profile(&profile);
        let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
        struct NoopRecorder;
        #[async_trait::async_trait]
        impl stellar_agent_network::SubmissionRecorder for NoopRecorder {
            async fn pre_send(
                &self,
                _intent: &stellar_agent_network::SubmissionIntent,
            ) -> Result<(), WalletError> {
                Ok(())
            }
            async fn outcome(
                &self,
                _intent: &stellar_agent_network::SubmissionIntent,
                _outcome: &stellar_agent_network::SubmissionOutcome,
            ) {
            }
        }
        let recorder = NoopRecorder;
        let seen = std::sync::Mutex::new(None);
        let outcome = submit_envelope(
            &client,
            &context,
            &args,
            &profile,
            "AAAA",
            &recorder,
            async |_client: &StellarRpcClient,
                   _envelope: &str,
                   timeout: std::time::Duration,
                   _passphrase: &str,
                   _signer_kind: Option<SubmissionSignerKind>,
                   recorder: Option<&dyn stellar_agent_network::SubmissionRecorder>| {
                assert!(recorder.is_some(), "submit_envelope must forward recorder");
                *seen.lock().unwrap() = Some(timeout);
                Err(WalletError::Network(
                    stellar_agent_core::error::NetworkError::EndpointIdentityUnavailable {
                        url: "http://127.0.0.1:9".to_owned(),
                    },
                ))
            },
        )
        .await;
        assert!(outcome.is_err(), "the submission step refused");
        seen.into_inner()
            .unwrap()
            .expect("the submit step reaches the submission")
    }

    /// `--timeout-seconds` sets the timeout the submit step hands the
    /// submission; without it the profile's `submit_timeout_seconds` applies,
    /// then 60 seconds.
    #[tokio::test]
    #[serial_test::serial]
    async fn timeout_flag_falls_back_to_the_profile_then_sixty() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_eq!(
            try_parse_claim(
                &[
                    base_args(),
                    vec!["--timeout-seconds".to_owned(), "5".to_owned()]
                ]
                .concat()
            )
            .unwrap()
            .timeout_seconds,
            Some(5)
        );
        assert_eq!(try_parse_claim(&base_args()).unwrap().timeout_seconds, None);
        assert_eq!(
            forwarded_submit_timeout(Some(5), Some(17)).await,
            std::time::Duration::from_secs(5)
        );
        assert_eq!(
            forwarded_submit_timeout(None, Some(17)).await,
            std::time::Duration::from_secs(17)
        );
        assert_eq!(
            forwarded_submit_timeout(None, None).await,
            std::time::Duration::from_secs(60)
        );
    }

    fn try_parse_claim(args: &[String]) -> Result<ClaimArgs, clap::Error> {
        use clap::Parser;
        #[derive(Debug, clap::Parser)]
        struct TestClaim {
            #[command(flatten)]
            args: ClaimArgs,
        }
        TestClaim::try_parse_from(args).map(|t| t.args)
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_resolvers_preflight_before_env_or_device() {
        crate::common::signer_ceremony::test_fixtures::assert_runtime_preflight(
            |profile, hardware, variable, source| {
                Box::pin(async move {
                    let mut args = minimal_args();
                    args.sign_with_ledger = hardware;
                    args.secret_env = variable.map(str::to_owned);
                    args.source = source.into();
                    sign_envelope(
                        &NetworkContext::new(profile.chain_id, profile.rpc_url.clone()),
                        &args,
                        "",
                        profile,
                        "enrolled",
                    )
                    .await
                    .map(|_| ())
                })
            },
            true,
            Some("--source"),
            true,
        )
        .await;
    }

    fn minimal_args() -> ClaimArgs {
        ClaimArgs {
            // Zero-config group: `None` is "no profile named", the path that
            // still synthesizes. `Some("default")` would be an explicitly
            // named profile and would refuse instead.
            profile: None,
            balance_id: HEX64.to_owned(),
            source: SOURCE_G.to_owned(),
            fee: None,
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            build_only: false,
            sign_only: None,
            submit_only: None,
            network: Some(TargetNetwork::Testnet),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
            business_id: None,
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn muxed_contract_staged_claim_refuses_before_keyring() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let args = minimal_args();
        let context = NetworkContext::new(
            TargetNetwork::Testnet.caip2(),
            crate::common::network::TESTNET_RPC_URL.to_owned(),
        );
        let resolved = ResolvedProfileName::from_flag("operator");
        let profile = staged_test_profile();
        let encoded = stellar_agent_test_support::xdr_fixtures::muxed_contract_envelope();
        let accesses = std::cell::Cell::new(0);
        let init = || {
            accesses.set(accesses.get() + 1);
            Err(WalletError::Protocol(
                stellar_agent_core::error::ProtocolError::XdrCodecFailed {
                    detail: "keyring reached".into(),
                },
            ))
        };
        for outcome in [
            run_sign_only(
                &context,
                &args,
                &resolved,
                &encoded,
                &profile,
                ProfileOrigin::Persisted,
                init,
            )
            .await,
            run_submit_only(
                &context,
                &args,
                &resolved,
                &encoded,
                &profile,
                ProfileOrigin::Persisted,
                init,
            )
            .await,
        ] {
            assert_eq!(accesses.get(), 0);
            let ClaimEnd::Stage(Err(envelope)) = outcome.result else {
                panic!("refusal");
            };
            let error = envelope.error.unwrap();
            assert_eq!(error.code, "protocol.xdr_codec_failed");
            assert!(
                error
                    .message
                    .ends_with("a muxed contract address (W) is not accepted on this path")
            );
        }
    }

    // ── Clap three-stage mutual exclusivity ───────────────────────────────────

    #[test]
    fn clap_build_only_and_sign_only_are_mutually_exclusive() {
        let mut args = base_args();
        args.extend([
            "--build-only".to_owned(),
            "--sign-only".to_owned(),
            "AAAA==".to_owned(),
        ]);
        let err = try_parse_claim(&args).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn clap_build_only_and_submit_only_are_mutually_exclusive() {
        let mut args = base_args();
        args.extend([
            "--build-only".to_owned(),
            "--submit-only".to_owned(),
            "AAAA==".to_owned(),
        ]);
        let err = try_parse_claim(&args).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn clap_sign_only_and_submit_only_are_mutually_exclusive() {
        let mut args = base_args();
        args.extend([
            "--sign-only".to_owned(),
            "AAAA==".to_owned(),
            "--submit-only".to_owned(),
            "AAAA==".to_owned(),
        ]);
        let err = try_parse_claim(&args).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn clap_secret_env_and_sign_with_ledger_are_mutually_exclusive() {
        let mut args = base_args();
        args.extend([
            "--secret-env".to_owned(),
            "MY_SECRET".to_owned(),
            "--sign-with-ledger".to_owned(),
        ]);
        let err = try_parse_claim(&args).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn clap_base_args_parse_and_default_to_full_pipeline() {
        let parsed = try_parse_claim(&base_args()).expect("base args must parse");
        assert_eq!(parsed.balance_id, HEX64);
        assert_eq!(parsed.source, SOURCE_G);
        assert!(!parsed.build_only);
        assert!(parsed.sign_only.is_none());
        assert!(parsed.submit_only.is_none());
        assert_eq!(parsed.network, None);
        assert_eq!(parsed.rpc_url, None);
        let mut explicit = base_args();
        explicit.extend(
            ["--network", "mainnet", "--rpc-url", "https://flags.example"].map(str::to_owned),
        );
        let parsed = try_parse_claim(&explicit).expect("explicit endpoint flags parse");
        assert_eq!(parsed.network, Some(TargetNetwork::Mainnet));
        assert_eq!(parsed.rpc_url.as_deref(), Some("https://flags.example"));
    }

    // ── Trustline guard refusal paths (hand-built TrustlineState) ─────────────
    //
    // TrustlineState is a plain (non-exhaustive-free) struct, so the trustline
    // guard's refusal codes are exercised directly here. The claimant and
    // predicate guards operate on `ClaimPreview`, which is `#[non_exhaustive]`
    // and therefore only constructible inside `stellar-agent-claimable`, where
    // those guards are already unit-tested.

    #[test]
    fn check_trustline_missing_refuses() {
        let state = TrustlineState {
            exists: false,
            authorized: false,
            limit: 0,
            balance: 0,
        };
        let err = check_trustline(&state, Some("USDC"), Some(ISSUER_G), 100)
            .expect_err("missing trustline must refuse");
        assert_eq!(err.code(), "claim.trustline_missing");
    }

    #[test]
    fn check_trustline_not_authorized_refuses() {
        let state = TrustlineState {
            exists: true,
            authorized: false,
            limit: 1_000,
            balance: 0,
        };
        let err = check_trustline(&state, Some("USDC"), Some(ISSUER_G), 100)
            .expect_err("unauthorized trustline must refuse");
        assert_eq!(err.code(), "claim.trustline_not_authorized");
    }

    #[test]
    fn check_trustline_limit_refuses() {
        let state = TrustlineState {
            exists: true,
            authorized: true,
            limit: 1_000,
            balance: 950,
        };
        let err = check_trustline(&state, Some("USDC"), Some(ISSUER_G), 100)
            .expect_err("amount over headroom must refuse");
        assert_eq!(err.code(), "claim.trustline_limit");
    }

    // ── Fee-affordability error mapping ───────────────────────────────────────

    #[test]
    fn fee_unaffordable_maps_to_insufficient_balance() {
        let err = ClaimError::from(WalletError::Ledger(LedgerError::InsufficientBalance {
            asset: "XLM".to_owned(),
            have: "0".to_owned(),
            need: "100".to_owned(),
        }));
        assert_eq!(err.code(), "ledger.insufficient_balance");
    }

    // ── Invalid balance id maps to the claim wire code ────────────────────────

    #[test]
    fn invalid_balance_id_error_code() {
        let err = BalanceId::parse("not-a-balance-id").expect_err("must refuse");
        let envelope = claim_error_envelope(&err);
        assert_eq!(
            envelope.error.as_ref().map(|e| e.code.as_str()),
            Some("claim.invalid_balance_id")
        );
    }

    // ── Mainnet rejected at run boundary ──────────────────────────────────────

    /// A mainnet profile is refused before the keyring initializer runs and
    /// before any request reaches an endpoint. Without `mainnet-write` the
    /// entry barrier refuses the build; with it, the injected loader's `http`
    /// endpoint differs from the stored profile's `https` one, so the write
    /// context refuses the merged view. Both refuse with
    /// `network.mainnet_write_forbidden`.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn mainnet_rejected_at_run_boundary() {
        let mut output = Vec::new();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let resolutions = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        let guard_rpc = wiremock::MockServer::start().await;
        let counter =
            stellar_agent_test_support::ConnectionCounter::start().expect("connection counter");
        let (_guard_dir, _guard_home, _guard_env) =
            crate::common::profile_access::test_fixtures::mainnet_guard_fixture(
                &counter.https_uri(),
            );
        let mut args = minimal_args();
        args.network = Some(TargetNetwork::Mainnet);
        args.profile = Some("guard-mainnet".into());
        args.rpc_url = None;
        let exit = run_with_dependencies(
            &args,
            |name| {
                Ok(
                    Profile::builder_mainnet_named(name, guard_rpc.uri(), "s", "default", "n", "a")
                        .build(),
                )
            },
            crate::test_rpc::counting_initializer(&calls),
            &mut output,
        )
        .await;
        assert_eq!(exit, 1, "mainnet must exit with code 1");
        assert_eq!(calls.get(), 0, "the keyring is never initialized");
        assert_eq!(
            crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
            resolutions
        );
        assert!(
            guard_rpc
                .received_requests()
                .await
                .expect("requests")
                .is_empty()
        );
        assert_eq!(
            counter.accepted().expect("connection count"),
            0,
            "no connection may reach the persisted profile's endpoint"
        );
        let rendered: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(rendered["error"]["code"], "network.mainnet_write_forbidden");
    }

    /// `--network mainnet` against an absent profile, which synthesizes a
    /// testnet profile, refuses as a network-flag mismatch before the keyring
    /// initializer runs and before any request reaches `--rpc-url`. It is the
    /// control for the flag check on synthesized testnet, after mode/build checks.
    #[tokio::test]
    #[serial_test::serial]
    async fn mainnet_rejected_at_run_boundary_network_flag_without_profile_refuses() {
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let guard_rpc = wiremock::MockServer::start().await;
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let _guard_env = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let mut args = minimal_args();
        args.network = Some(TargetNetwork::Mainnet);
        args.rpc_url = Some(guard_rpc.uri());
        let exit = run_with_dependencies(
            &args,
            |_| Err(stellar_agent_core::profile::loader::ProfileLoadError::NotFound),
            crate::test_rpc::counting_initializer(&calls),
            &mut std::io::sink(),
        )
        .await;
        assert_eq!(exit, 1, "mainnet must exit with code 1");
        assert_eq!(calls.get(), 0, "the keyring is never initialized");
        assert!(
            guard_rpc
                .received_requests()
                .await
                .expect("requests")
                .is_empty()
        );
    }

    /// A staged mode on a mainnet profile refuses before the keyring and
    /// before any request in a build without mainnet writes. `name` is the
    /// fixture profile of a build with mainnet writes; this build refuses
    /// every mainnet profile and uses the guard fixture's.
    #[cfg(not(feature = "mainnet-write"))]
    async fn assert_mode_refused(name: &'static str, stage: impl FnOnce(&mut ClaimArgs)) {
        let _ = name;
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let resolutions = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        let guard_rpc = wiremock::MockServer::start().await;
        let (_guard_dir, _guard_home, _guard_env) =
            crate::common::profile_access::test_fixtures::mainnet_guard_fixture(
                "https://rpc.example.invalid",
            );
        let mut args = minimal_args();
        args.profile = Some("guard-mainnet".to_owned());
        args.network = None;
        args.rpc_url = None;
        args.secret_env = Some("CLAIM_MODE_REFUSAL_SK".to_owned());
        stage(&mut args);
        let mut output = Vec::new();
        let exit = run_with_dependencies(
            &args,
            crate::test_rpc::ImplicitSelection::loader(&guard_rpc.uri()),
            crate::test_rpc::counting_initializer(&calls),
            &mut output,
        )
        .await;
        assert_eq!(exit, 1);
        let rendered = crate::common::render::single_json_document(&output);
        assert_eq!(rendered["error"]["code"], "network.mainnet_write_forbidden");
        assert_eq!(calls.get(), 0, "the keyring is never initialized");
        assert!(guard_rpc.received_requests().await.unwrap().is_empty());
        assert_eq!(
            crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
            resolutions
        );
    }

    /// A staged mode on the fixture's mainnet profile, whose every proof is
    /// valid and whose full-mode run would submit, refuses before the keyring
    /// and before any request. `name` is the fixture's profile, unique in
    /// the process because the audit writer registry is process-wide.
    #[cfg(feature = "mainnet-write")]
    async fn assert_mode_refused(name: &'static str, stage: impl FnOnce(&mut ClaimArgs)) {
        let fixture = crate::common::mainnet_write_fixture::Spec::new(name)
            .build()
            .await;
        let resolutions = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        let mut args = mainnet_full::mainnet_args(&fixture);
        stage(&mut args);
        let mut output = Vec::new();
        let exit =
            run_with_dependencies(&args, fixture.loader(), fixture.initializer(), &mut output)
                .await;
        let rendered = crate::common::render::single_json_document(&output);
        assert_eq!(exit, 1, "{rendered}");
        assert_eq!(
            rendered["error"]["code"], "network.mainnet_write_forbidden",
            "{rendered}"
        );
        assert_eq!(
            fixture.initializer_calls(),
            0,
            "the keyring is never initialized"
        );
        assert!(fixture.primary_methods().await.is_empty());
        assert!(fixture.oracle_methods().await.is_empty());
        assert_eq!(
            crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
            resolutions
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn build_only_is_refused_on_mainnet() {
        assert_mode_refused("mainnet-claim-build-only", |args| args.build_only = true).await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn sign_only_is_refused_on_mainnet() {
        let envelope =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder([0x61; 32])
                .claim_claimable_balance([0xab; 32])
                .unsigned()
                .build();
        assert_mode_refused("mainnet-claim-sign-only", |args| {
            args.sign_only = Some(envelope.envelope_xdr().to_owned())
        })
        .await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn submit_only_is_refused_on_mainnet() {
        let envelope =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder([0x61; 32])
                .claim_claimable_balance([0xab; 32])
                .build();
        assert_mode_refused("mainnet-claim-submit-only", |args| {
            args.submit_only = Some(envelope.envelope_xdr().to_owned())
        })
        .await;
    }

    /// A mainnet profile selected without `--profile` refuses before the
    /// keyring, in both builds.
    async fn assert_implicit_selection_refused(source: crate::test_rpc::ImplicitSource) {
        let selection = crate::test_rpc::ImplicitSelection::new(source);
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut args = minimal_args();
        args.profile = None;
        args.network = None;
        args.rpc_url = None;
        args.secret_env = Some("CLAIM_IMPLICIT_SK".to_owned());
        let mut output = Vec::new();
        let exit = run_with_dependencies(
            &args,
            crate::test_rpc::ImplicitSelection::loader("https://rpc.example.invalid"),
            crate::test_rpc::counting_initializer(&calls),
            &mut output,
        )
        .await;
        assert_eq!(exit, 1);
        let rendered = crate::common::render::single_json_document(&output);
        assert_eq!(
            rendered["error"]["code"], "profile.mainnet_requires_explicit_profile",
            "{}: {rendered}",
            selection.name
        );
        assert_eq!(calls.get(), 0, "the keyring is never initialized");
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_mainnet_profile_named_by_the_variable_refuses() {
        assert_implicit_selection_refused(crate::test_rpc::ImplicitSource::Env).await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_mainnet_profile_saved_as_default_refuses() {
        assert_implicit_selection_refused(crate::test_rpc::ImplicitSource::Default).await;
    }

    // ── keyring store initialisation ordering (issue #41) ────────────────────

    /// The platform keyring store must be initialised before the V1 policy
    /// gate's owner-key read (`load_policy_engine`), on both gated
    /// stages (`--build-only` here). Both dependencies are injected, so no
    /// OS keychain or on-disk profile is touched and no process-global
    /// keyring store is registered — hence this test needs no `#[serial]`.
    /// The injected initialiser returns an error so the run bails at that
    /// step, before `build_unsigned_envelope` (and its RPC calls) ever runs,
    /// proving the initialisation happens ahead of any network build.
    #[tokio::test]
    #[serial_test::serial]
    async fn run_initialises_keyring_store_before_policy_gate() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let profile_loaded = Arc::new(AtomicBool::new(false));
        let init_invoked = Arc::new(AtomicBool::new(false));

        let loaded_writer = Arc::clone(&profile_loaded);
        let loaded_reader = Arc::clone(&profile_loaded);
        let init_writer = Arc::clone(&init_invoked);

        let mut args = minimal_args();
        args.build_only = true;

        let code = run_with_dependencies(
            &args,
            move |name| {
                loaded_writer.store(true, Ordering::SeqCst);
                // Built under the name it is LOADED BY, as `profile init`
                // writes it: the profile-access choke point refuses a file
                // whose owner coordinate names a different profile, and this
                // test is about the keyring-init ordering, not that refusal.
                let profile = Profile::builder_testnet_named(
                    name,
                    "stellar-agent-signer",
                    name,
                    "stellar-agent-nonce",
                    name,
                )
                .policy_engine(PolicyEngineKind::V1)
                .build();
                Ok(profile)
            },
            move || {
                assert!(
                    loaded_reader.load(Ordering::SeqCst),
                    "profile must be loaded before the keyring store is initialised"
                );
                init_writer.store(true, Ordering::SeqCst);
                Err(WalletError::Auth(AuthError::KeyringNotFound {
                    cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
                }))
            },
            &mut std::io::sink(),
        )
        .await;

        assert!(
            init_invoked.load(Ordering::SeqCst),
            "run must initialise the keyring store before the V1 policy gate's owner-key read"
        );
        assert_eq!(
            code, 1,
            "run must surface the keyring init failure instead of reaching the network build"
        );
    }

    /// For `--build-only` with `PolicyEngineKind::Noop`, this stage skips the
    /// injected keyring initialiser before failing on invalid claim inputs.
    /// Downstream policy loading still checks enrolled-owner state when reached.
    #[tokio::test]
    #[serial_test::serial]
    async fn run_does_not_initialise_keyring_when_engine_is_noop() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let init_invoked = Arc::new(AtomicBool::new(false));
        let init_writer = Arc::clone(&init_invoked);

        // `--build-only` with a syntactically-invalid balance id:
        // `claim_inputs` refuses on `BalanceId::parse` before any RPC client
        // construction, so this stays network-free.
        let mut args = minimal_args();
        args.build_only = true;
        args.balance_id = "not-a-balance-id".to_owned();

        let code = run_with_dependencies(
            &args,
            |name| {
                // Built under the name it is LOADED BY: the profile-access
                // choke point refuses a file whose owner coordinate names a
                // different profile, and this test is about the keyring-init
                // ordering under a Noop engine, not that refusal.
                let profile = Profile::builder_testnet_named(
                    name,
                    "stellar-agent-signer",
                    name,
                    "stellar-agent-nonce",
                    name,
                )
                .policy_engine(PolicyEngineKind::Noop)
                .build();
                Ok(profile)
            },
            move || {
                init_writer.store(true, Ordering::SeqCst);
                Ok(())
            },
            &mut std::io::sink(),
        )
        .await;

        assert!(
            !init_invoked.load(Ordering::SeqCst),
            "the Noop engine must never trigger the keyring store initialisation"
        );
        assert_eq!(
            code, 1,
            "invalid balance id must still refuse (unrelated to the keyring gate)"
        );
    }

    // ── init_keyring_for_origin: origin-aware keyring-init failure ────────────
    //
    // `init_keyring_for_origin` backs `run_sign_only`, `run_submit_only`, and
    // `run_full_pipeline`.
    // These tests call it directly (sync, no RPC or gate involved), because
    // the Synthesized/Persisted split is the whole behavior under test. A
    // direct call pins it without the RPC-mocked surface of a full
    // `--sign-only` run.

    /// A synthesized profile must tolerate a platform keyring-init failure
    /// and return `Ok` — not refuse — matching the zero-config quickstart's
    /// fail-open posture. The tolerance is origin-scoped, not unconditional:
    /// making it fatal for every origin would break `claim --secret-env ...`
    /// with no profile file on any host without a platform keyring (e.g. a
    /// container without a Secret Service).
    ///
    /// The origin is produced by the real choke point, not injected: the
    /// loader reports the file is absent and `minimal_args` names no profile
    /// (zero-config group), so the synthesis decision under test actually runs.
    #[test]
    #[serial_test::serial]
    fn init_keyring_for_origin_synthesized_tolerates_init_failure() {
        // `resolve_profile_name` reads the ambient `STELLAR_AGENT_PROFILE`; an
        // exported value would make the name explicit and turn the synthesis
        // branch under test into a refusal. Process-global, hence `#[serial]`.
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        // The load runs the key-scope check, which lists the profiles
        // directory; keep that read inside a temporary data root.
        let home =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("valid test fixture");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let args = minimal_args();
        let resolved = resolve_profile_name(args.profile.as_deref());
        let (_profile, origin) = load_profile_or_synthesize_testnet_with(&resolved, |_| {
            Err(stellar_agent_core::profile::loader::ProfileLoadError::NotFound)
        })
        .expect("profile");
        let result = init_keyring_for_origin(&resolved, origin, || {
            Err(WalletError::Auth(AuthError::KeyringNotFound {
                cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
            }))
        });
        result.expect("a synthesized zero-config profile must tolerate a keyring-init failure");
        assert_eq!(origin, ProfileOrigin::Synthesized);
    }

    /// The same absent profile file, but NAMED through `--profile`, refuses
    /// before the keyring-init step is ever reached. The injected loader is
    /// byte-identical to the test above: only the provenance of the resolved
    /// name differs, which is exactly what the choke point keys on.
    #[tokio::test]
    #[serial_test::serial]
    async fn named_absent_profile_refuses_before_keyring_init() {
        // Serialised with its sibling above: both mutate/read the same
        // process-global `STELLAR_AGENT_PROFILE`.
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let mut args = minimal_args();
        args.profile = Some("claim-named-never-authored".to_owned());
        let init_invoked = std::cell::Cell::new(false);
        let code = run_with_dependencies(
            &args,
            |_| Err(stellar_agent_core::profile::loader::ProfileLoadError::NotFound),
            || {
                init_invoked.set(true);
                Ok(())
            },
            &mut std::io::sink(),
        )
        .await;
        assert_eq!(code, 1, "a named-but-missing profile must refuse");
        assert!(
            !init_invoked.get(),
            "the refusal must precede the keyring-init step"
        );
    }

    /// A [`ProfileOrigin::Persisted`] profile must refuse with the keyring
    /// error's envelope when the platform keyring store fails to initialize.
    /// An operator who authored a profile file is expected to have a working
    /// platform keyring for the fail-closed audit pre-flight and the
    /// keyring-backed owner-key read, so this failure stays fatal.
    #[test]
    #[serial_test::serial]
    fn init_keyring_for_origin_persisted_fails_on_init_failure() {
        // Serialised with its siblings above for the same reason.
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        // The load runs the key-scope check, which lists the profiles
        // directory; keep that read inside a temporary data root.
        let home =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("valid test fixture");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let args = minimal_args();
        let resolved = resolve_profile_name(args.profile.as_deref());
        let (_profile, origin) = load_profile_or_synthesize_testnet_with(&resolved, |name| {
            Ok(Profile::builder_testnet_named(
                name,
                "stellar-agent-signer",
                name,
                "stellar-agent-nonce",
                name,
            )
            .policy_engine(PolicyEngineKind::Noop)
            .build())
        })
        .expect("profile");
        let result = init_keyring_for_origin(&resolved, origin, || {
            Err(WalletError::Auth(AuthError::KeyringNotFound {
                cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
            }))
        });
        match result {
            Err(envelope) => assert_eq!(
                envelope.error.as_ref().map(|e| e.code.as_str()),
                Some("auth.keyring_not_found"),
                "a persisted profile must refuse with the keyring error when the platform \
                 keyring store cannot be initialised"
            ),
            Ok(_) => panic!(
                "a persisted profile must refuse when the platform keyring store cannot be \
                 initialised, not fall back to the zero-config warn-only posture"
            ),
        }
    }

    // ── staged sign/submit-only gate tests ───────────────────────────────────
    //
    // `dispatch_staged_claim_gate` is network- and keyring-free, so these
    // tests exercise it directly with hand-built XDR fixtures and a
    // hand-built `PolicyEngineV1`. `run_sign_only` and `run_submit_only` both
    // call this SAME function with the SAME arguments (only the subsequent
    // sign-vs-submit action differs), so exercising it once here proves both
    // staged stages gate identically.

    use stellar_agent_core::policy::Decision;
    use stellar_agent_core::policy::v1::PolicyEngineV1;
    use stellar_agent_core::policy::v1::criteria::per_tx_cap::PerTxCapCriterion;
    use stellar_agent_core::policy::v1::loader::{PolicyDocument, PolicyRule, RuleMatch, ScopeId};
    use stellar_xdr::{
        AccountId, ClaimClaimableBalanceOp, ClaimableBalanceId, CreateAccountOp, Hash, Limits,
        MuxedAccount, Operation, OperationBody, Preconditions, PublicKey as XdrPublicKey,
        SequenceNumber, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope,
        Uint256, VecM, WriteXdr,
    };

    fn g_to_bytes(g: &str) -> [u8; 32] {
        stellar_strkey::ed25519::PublicKey::from_string(g)
            .expect("valid G-strkey in test fixture")
            .0
    }

    fn g_to_muxed(g: &str) -> MuxedAccount {
        MuxedAccount::Ed25519(Uint256(g_to_bytes(g)))
    }

    fn g_to_account_id(g: &str) -> AccountId {
        AccountId(XdrPublicKey::PublicKeyTypeEd25519(Uint256(g_to_bytes(g))))
    }

    fn build_envelope_b64(tx_source: &str, op: Operation) -> String {
        let tx = Transaction {
            source_account: g_to_muxed(tx_source),
            fee: 100,
            seq_num: SequenceNumber(101),
            cond: Preconditions::None,
            memo: stellar_xdr::Memo::None,
            operations: vec![op].try_into().expect("single op vec"),
            ext: TransactionExt::V0,
        };
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        });
        env.to_xdr_base64(Limits::none())
            .expect("XDR encoding must succeed")
    }

    /// A `stellar_claim`-shaped envelope: a single `ClaimClaimableBalance`
    /// operation from `SOURCE_G`.
    fn claim_envelope_b64() -> String {
        let op = Operation {
            source_account: None,
            body: OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp {
                balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab_u8; 32])),
            }),
        };
        build_envelope_b64(SOURCE_G, op)
    }

    /// An envelope the claim decoder cannot classify: a `CreateAccount`
    /// operation presented where a `ClaimClaimableBalance` is expected.
    fn unclassifiable_envelope_b64() -> String {
        let op = Operation {
            source_account: None,
            body: OperationBody::CreateAccount(CreateAccountOp {
                destination: g_to_account_id(ISSUER_G),
                starting_balance: 10_000_000,
            }),
        };
        build_envelope_b64(SOURCE_G, op)
    }

    fn per_tx_cap_engine(allow_opaque_signing: bool) -> PolicyEngineV1 {
        // `stellar_claim` derives a non-debit Claim leg (never sized by
        // per_tx_cap), so this rule's presence alone proves the
        // `NotApplicable` vs `Deny(UnsizableValueEffect)` split rather than a
        // cap comparison — the decodable-envelope test asserts Allow, the
        // unclassifiable-envelope tests assert the opaque posture.
        let rule = PolicyRule {
            r#match: RuleMatch {
                tool: "stellar_claim_commit".to_owned(),
                chain: "*".to_owned(),
            },
            criteria: vec![Box::new(PerTxCapCriterion::new(
                "native".to_owned(),
                1_000_000_000_i128,
            ))],
            decision: Decision::Allow,
            allow_opaque_signing,
        };
        let doc = PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            rules: vec![rule],
            signature: None,
        };
        PolicyEngineV1::new(doc, "alice".to_owned())
    }

    fn staged_test_profile() -> Profile {
        Profile::builder_testnet(
            "stellar-agent-signer",
            "alice",
            "stellar-agent-nonce",
            "alice",
        )
        .build()
    }

    fn envelope_code(
        result: &Result<Option<stellar_agent_core::policy::v1::ValueEffects>, Envelope<()>>,
    ) -> &str {
        result
            .as_ref()
            .expect_err("expected a refusal envelope")
            .error
            .as_ref()
            .expect("refusal envelope must carry an error block")
            .code
            .as_str()
    }

    /// A decodable claim envelope under a rule whose criterion does not
    /// apply to the non-debit `Claim` leg allows.
    #[test]
    #[serial_test::serial]
    fn dispatch_staged_claim_gate_decodable_envelope_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = per_tx_cap_engine(false);
        let profile = staged_test_profile();
        let xdr = claim_envelope_b64();
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &xdr,
            "stellar_claim_commit",
        );
        assert!(decode_result.is_ok(), "fixture must decode as a claim");
        let result =
            dispatch_staged_claim_gate(&engine, &profile, "stellar:testnet", decode_result, None);
        assert!(
            result.is_ok(),
            "a decodable claim envelope must allow, got {result:?}"
        );
    }

    /// An envelope the decoder cannot classify, under a matched value rule,
    /// denies `policy.deny.unsizable_value_effect`.
    #[test]
    #[serial_test::serial]
    fn dispatch_staged_claim_gate_unclassifiable_envelope_denies_unsizable() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = per_tx_cap_engine(false);
        let profile = staged_test_profile();
        let xdr = unclassifiable_envelope_b64();
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &xdr,
            "stellar_claim_commit",
        );
        assert!(
            decode_result.is_err(),
            "fixture must be undecodable as a claim"
        );
        let result =
            dispatch_staged_claim_gate(&engine, &profile, "stellar:testnet", decode_result, None);
        assert_eq!(
            envelope_code(&result),
            "policy.deny.unsizable_value_effect",
            "an unclassifiable staged envelope under a matched value rule must deny \
             unsizable, got {result:?}"
        );
    }

    /// The same unclassifiable envelope, under a rule with
    /// `allow_opaque_signing = true`, proceeds (allows).
    #[test]
    #[serial_test::serial]
    fn dispatch_staged_claim_gate_unclassifiable_envelope_with_allow_opaque_signing_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = per_tx_cap_engine(true);
        let profile = staged_test_profile();
        let xdr = unclassifiable_envelope_b64();
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &xdr,
            "stellar_claim_commit",
        );
        let result =
            dispatch_staged_claim_gate(&engine, &profile, "stellar:testnet", decode_result, None);
        assert!(
            result.is_ok(),
            "allow_opaque_signing = true must let the unclassifiable envelope proceed, \
             got {result:?}"
        );
        assert_eq!(
            result.expect("checked is_ok above"),
            None,
            "an opaque allow surfaces no gate-sized effects"
        );
    }

    /// The no-op engine allows every staged flow unconditionally, decodable
    /// or not.
    #[test]
    #[serial_test::serial]
    fn dispatch_staged_claim_gate_noop_engine_allows_regardless_of_decodability() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = stellar_agent_core::policy::NoopPolicyEngine;
        let profile = staged_test_profile();

        let decodable = claim_envelope_b64();
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &decodable,
            "stellar_claim_commit",
        );
        let result =
            dispatch_staged_claim_gate(&engine, &profile, "stellar:testnet", decode_result, None);
        assert!(
            result.is_ok(),
            "Noop engine must allow a decodable envelope"
        );

        let undecodable = unclassifiable_envelope_b64();
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &undecodable,
            "stellar_claim_commit",
        );
        let result =
            dispatch_staged_claim_gate(&engine, &profile, "stellar:testnet", decode_result, None);
        assert!(
            result.is_ok(),
            "Noop engine must allow an undecodable (opaque) envelope too"
        );
    }

    async fn enrolled_signing_case(pin: EnrolledPin) {
        use crate::common::signer_ceremony::{
            set_ledger_signer_factory, test_fixtures::enrolled_test_ledger_factory,
        };

        let g = enrolled_test_g();
        let profile = enrolled_mainnet_profile(pin);
        let calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let observed = calls.clone();
        let base = enrolled_test_ledger_factory();
        let _ledger = set_ledger_signer_factory(std::rc::Rc::new(move |idx, src| {
            observed.set(observed.get() + 1);
            base(idx, src)
        }));
        let server = mount_claim_rpc(&g).await;
        let context = NetworkContext::from_profile(&profile);
        let mut args = minimal_args();
        args.source = g;
        args.sign_with_ledger = true;
        args.fee = Some("100".into());
        args.balance_id = CLAIM_RPC_BALANCE_HEX64.to_owned();
        // The envelope is only the input to the signing step under test. It is
        // built under a testnet context, which the mock's endpoint check
        // accepts; the transaction bytes carry no network.
        let build_context = NetworkContext::new(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            server.uri(),
        );
        let client = StellarRpcClient::new(&build_context.rpc_url).expect("mock client");
        let id = claim_inputs(&args).expect("valid claim arguments");
        let built = build_unsigned_envelope(
            &client,
            &build_context,
            stellar_agent_core::profile::ProtectionRequirements::derive(
                build_context.chain_id,
                None,
            )
            .unwrap(),
            &args,
            id,
        )
        .await
        .expect("build against mock");
        let result =
            sign_envelope(&context, &args, &built.envelope_xdr, &profile, "enrolled").await;
        assert_eq!(
            calls.get(),
            usize::from(matches!(pin, EnrolledPin::Derived))
        );
        assert_enrolled_mainnet_signing_outcome(pin, result);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_signing_equal() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        enrolled_signing_case(EnrolledPin::Derived).await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_signing_placeholder() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        enrolled_signing_case(EnrolledPin::Placeholder).await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_signing_mismatch() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        enrolled_signing_case(EnrolledPin::Other).await;
    }

    /// A source that disagrees with public enrollment refuses before key access,
    /// and the message names `--source`.
    #[tokio::test]
    #[serial_test::serial]
    async fn signer_key_mismatch_names_source() {
        use crate::common::signer_ceremony::{
            set_ledger_signer_factory, signer_resolutions_on_this_thread,
            test_fixtures::enrolled_test_ledger_factory,
        };

        let resolutions = signer_resolutions_on_this_thread();
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let g = enrolled_test_g();
        let other = stellar_strkey::ed25519::PublicKey([7; 32])
            .to_string()
            .to_string();
        let profile = enrolled_mainnet_profile(EnrolledPin::Derived);
        let calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let observed = calls.clone();
        let base = enrolled_test_ledger_factory();
        let _ledger = set_ledger_signer_factory(std::rc::Rc::new(move |idx, src| {
            observed.set(observed.get() + 1);
            base(idx, src)
        }));
        let server = mount_claim_rpc(&g).await;
        let context = NetworkContext::from_profile(&profile);
        let mut args = minimal_args();
        args.source = g.clone();
        args.sign_with_ledger = true;
        args.fee = Some("100".into());
        args.balance_id = CLAIM_RPC_BALANCE_HEX64.to_owned();
        let build_context = NetworkContext::new(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            server.uri(),
        );
        let client = StellarRpcClient::new(&build_context.rpc_url).expect("mock client");
        let id = claim_inputs(&args).expect("valid claim arguments");
        let built = build_unsigned_envelope(
            &client,
            &build_context,
            stellar_agent_core::profile::ProtectionRequirements::derive(
                build_context.chain_id,
                None,
            )
            .unwrap(),
            &args,
            id,
        )
        .await
        .expect("build against mock");
        args.source = other.clone();
        let result =
            sign_envelope(&context, &args, &built.envelope_xdr, &profile, "enrolled").await;
        let err = result.expect_err("a source outside the enrolled evidence must be refused");
        assert_eq!(signer_resolutions_on_this_thread(), resolutions);
        assert_eq!(calls.get(), 0);
        assert!(matches!(
            err,
            WalletError::Auth(AuthError::EnrolledIdentityUnusable {
                reason: "public_key_mismatch",
                source_flag: Some("--source"),
                ..
            })
        ));
    }

    /// The 64-hex hash of the claimable balance [`mount_claim_rpc`] serves.
    const CLAIM_RPC_BALANCE_HEX64: &str =
        "abababababababababababababababababababababababababababababababab";

    /// Returns the ledger key and the entry XDR of an unconditional 10 XLM
    /// native claimable balance with id `CLAIM_RPC_BALANCE_HEX64`, whose one
    /// claimant is `claimant`.
    fn claimable_entry_for(claimant: &str) -> (String, String) {
        claimable_entry_with(claimant, 100_000_000)
    }

    /// Returns the ledger key and the entry XDR of an unconditional native
    /// claimable balance of `amount` stroops with id
    /// `CLAIM_RPC_BALANCE_HEX64`, whose one claimant is `claimant`.
    pub(crate) fn claimable_entry_with(claimant: &str, amount: i64) -> (String, String) {
        use stellar_xdr::{
            ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt, Claimant, ClaimantV0,
            LedgerEntryData, LedgerKey, LedgerKeyClaimableBalance,
        };
        let balance_id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab; 32]));
        let claim_key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
            balance_id: balance_id.clone(),
        })
        .to_xdr_base64(Limits::none())
        .expect("key");
        let entry = ClaimableBalanceEntry {
            balance_id,
            claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                destination: g_to_account_id(claimant),
                predicate: ClaimPredicate::Unconditional,
            })]
            .try_into()
            .expect("claimants"),
            asset: stellar_xdr::Asset::Native,
            amount,
            ext: ClaimableBalanceEntryExt::V0,
        };
        let claim_xdr = LedgerEntryData::ClaimableBalance(entry)
            .to_xdr_base64(Limits::none())
            .expect("claim XDR");
        (claim_key, claim_xdr)
    }

    /// Starts an RPC mock whose `getLedgerEntries` serves the claimable
    /// balance of [`claimable_entry_for`] and a funded `claimant` account, and
    /// whose `getNetwork` reports testnet. Every other method gets an empty
    /// result.
    async fn mount_claim_rpc(claimant: &str) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        let (claim_key, claim_xdr) = claimable_entry_for(claimant);
        let account_xdr = enrolled_account_xdr(claimant);
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(move |request: &wiremock::Request| {
                let value: serde_json::Value =
                    serde_json::from_slice(&request.body).expect("RPC JSON");
                let result = match value["params"]["keys"][0].as_str() {
                    _ if value["method"] == "getNetwork" => {
                        stellar_agent_test_support::signed_envelope::get_network_result(
                            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                        )
                    }
                    Some(key) if value["method"] == "getLedgerEntries" => {
                        let xdr = if key == claim_key {
                            &claim_xdr
                        } else {
                            &account_xdr
                        };
                        serde_json::json!({
                            "entries": [{"key": key, "xdr": xdr, "lastModifiedLedgerSeq": 1000}],
                            "latestLedger": 1001,
                        })
                    }
                    _ => value["method"]
                        .as_str()
                        .and_then(crate::test_rpc::operational_result)
                        .unwrap_or_else(|| serde_json::json!({})),
                };
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": value["id"],
                    "result": result,
                }))
            })
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn protected_claim_build_uses_profile_bounds() {
        use crate::test_rpc::bounds;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let clock = stellar_agent_network::clock::set_now_ms_for_test(bounds::NOW);
        let source = bounds::source();
        let rpc = mount_claim_rpc(&source).await;
        let mut profile = Profile::builder_testnet("s", &source, "n", "a")
            .with_noop_engine()
            .rpc_url("https://rpc.example")
            .build();
        profile.classic_max_fee_per_op_stroops = Some(1000);
        let context = NetworkContext::from_profile(&profile)
            .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
        let client = context.primary_client().unwrap();
        let mut args = minimal_args();
        args.source = source;
        args.balance_id = CLAIM_RPC_BALANCE_HEX64.into();
        args.fee = Some("137".into());
        let id = claim_inputs(&args).unwrap();
        let standard = build_unsigned_envelope(
            &client,
            &context,
            profile.protection_requirements(),
            &args,
            id,
        )
        .await
        .ok()
        .unwrap();
        profile = bounds::profile(true, &args.source, &context.rpc_url);
        let checked = check_claim_endpoint(&client, &context, profile.protection_requirements())
            .await
            .unwrap();
        let protected = build_on_checked_endpoint(
            &client,
            &context,
            profile.protection_requirements(),
            &args,
            id,
            checked,
        )
        .await
        .ok()
        .unwrap();
        bounds::terms(&standard.envelope_xdr, &protected.envelope_xdr);
        stellar_agent_test_support::keyring_mock::install().unwrap();
        args.build_only = true;
        args.profile = Some("bounds".into());
        args.network = None;
        args.rpc_url = None;
        args.business_id = Some("bounds-claim".into());
        let _routes = crate::common::mainnet_write::set_test_routes(&[("rpc.example", &rpc.uri())]);
        let signer_before = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        let public = claim_outcome(
            &args,
            |_| Ok(profile.clone()),
            || panic!("unsigned preparation must not initialize a signer"),
        )
        .await;
        let ClaimEnd::Stage(Ok(result)) = public.result else {
            panic!("protected build-only must succeed")
        };
        bounds::bounds(&result.envelope_xdr, bounds::NOW / 1000 + 120);
        assert_eq!(
            crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
            signer_before
        );
        drop(clock);
        let _failure = stellar_agent_network::clock::set_clock_error_for_test();
        let checked = check_claim_endpoint(&client, &context, profile.protection_requirements())
            .await
            .unwrap();
        let failure = build_on_checked_endpoint(
            &client,
            &context,
            profile.protection_requirements(),
            &args,
            id,
            checked,
        )
        .await
        .err()
        .unwrap();
        assert!(failure.preview.is_some());
        assert!(failure.error.to_string().contains("clock"));
        assert!(
            !received_methods(&rpc)
                .await
                .iter()
                .any(|m| m == "sendTransaction")
        );
    }

    /// The JSON-RPC methods `server` received, in order.
    async fn received_methods(server: &wiremock::MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .expect("request recording")
            .iter()
            .filter_map(|request| {
                serde_json::from_slice::<serde_json::Value>(&request.body)
                    .ok()
                    .and_then(|body| body["method"].as_str().map(str::to_owned))
            })
            .collect()
    }

    /// Arguments for claiming the balance [`mount_claim_rpc`] serves at
    /// `server`, under a persisted `Noop` profile.
    fn one_envelope_args(server: &wiremock::MockServer, fee: &str) -> ClaimArgs {
        let mut args = minimal_args();
        args.profile = Some("claim-one-envelope".to_owned());
        args.balance_id = CLAIM_RPC_BALANCE_HEX64.to_owned();
        args.fee = Some(fee.to_owned());
        args.rpc_url = Some(server.uri());
        args
    }

    /// Loads a persisted `Noop`-engine testnet profile under the requested
    /// name.
    fn noop_profile(
        name: &str,
    ) -> Result<Profile, stellar_agent_core::profile::loader::ProfileLoadError> {
        Ok(Profile::builder_testnet_named(
            name,
            "stellar-agent-signer",
            name,
            "stellar-agent-nonce",
            name,
        )
        .policy_engine(PolicyEngineKind::Noop)
        .build())
    }

    /// A successful `--build-only` claim prints exactly one JSON document:
    /// the result envelope, with the preview nested at `data.preview`.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_built_claim_prints_one_envelope_with_the_preview_in_data() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let server = mount_claim_rpc(SOURCE_G).await;
        let mut args = one_envelope_args(&server, "100");
        args.build_only = true;
        let mut out = Vec::new();
        let code = run_with_dependencies(&args, noop_profile, || Ok(()), &mut out).await;

        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&out));
        let envelope = crate::common::render::single_json_document(&out);
        assert_eq!(envelope["ok"], true, "{envelope}");
        let data = &envelope["data"];
        assert_eq!(data["stage"], "build", "{envelope}");
        assert!(
            data["envelope_xdr"].as_str().is_some_and(|x| !x.is_empty()),
            "{envelope}"
        );
        let balance_id_hex72 = format!("00000000{CLAIM_RPC_BALANCE_HEX64}");
        assert_eq!(data["balance_id_hex72"], balance_id_hex72, "{envelope}");
        assert_eq!(
            data["preview"]["balance_id_hex72"], balance_id_hex72,
            "{envelope}"
        );
        assert_eq!(data["preview"]["is_claimant"], true, "{envelope}");
        assert_eq!(data["preview"]["amount_stroops"], "100000000", "{envelope}");
        assert!(data["preview"].get("stage").is_none(), "{envelope}");
    }

    /// A failure after the preview prints exactly one JSON document: the
    /// error envelope, with the preview nested at `error.details.preview`.
    ///
    /// `--fee bogus` passes the entry fetch, the preview, and the claim
    /// guards against the mock, then fails at the fee parse, before the
    /// fee-statistics request, signing, or any submission.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_failure_after_the_preview_prints_one_envelope_with_the_preview_in_details() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let server = mount_claim_rpc(SOURCE_G).await;
        let args = one_envelope_args(&server, "bogus");
        let mut out = Vec::new();
        let code = run_with_dependencies(&args, noop_profile, || Ok(()), &mut out).await;

        assert_eq!(code, 1, "{}", String::from_utf8_lossy(&out));
        let envelope = crate::common::render::single_json_document(&out);
        assert_eq!(envelope["ok"], false, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "validation.amount_malformed",
            "{envelope}"
        );
        let preview = &envelope["error"]["details"]["preview"];
        assert_eq!(
            preview["balance_id_hex72"],
            format!("00000000{CLAIM_RPC_BALANCE_HEX64}"),
            "{envelope}"
        );
        assert_eq!(preview["is_claimant"], true, "{envelope}");
        let methods = received_methods(&server).await;
        assert_eq!(
            methods.get(..3),
            Some(&["getNetwork", "getHealth", "getLedgers"].map(String::from)[..]),
            "the identity and readiness checks precede every read: {methods:?}"
        );
        assert!(
            methods.len() > 3 && methods[3..].iter().all(|m| m == "getLedgerEntries"),
            "only ledger reads follow the endpoint checks, and the fee parse \
             fails before any later request: {methods:?}"
        );
    }

    /// A failure before the preview prints one envelope without a preview.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_failure_before_the_preview_prints_one_envelope_without_a_preview() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let server = mount_claim_rpc(SOURCE_G).await;
        let mut args = one_envelope_args(&server, "100");
        args.balance_id = "not-a-balance-id".to_owned();
        let mut out = Vec::new();
        let code = run_with_dependencies(&args, noop_profile, || Ok(()), &mut out).await;

        assert_eq!(code, 1);
        let envelope = crate::common::render::single_json_document(&out);
        assert_eq!(
            envelope["error"]["code"], "claim.invalid_balance_id",
            "{envelope}"
        );
        assert!(envelope["error"].get("details").is_none(), "{envelope}");
    }

    /// A successful claim whose output cannot be written or flushed exits
    /// `1`, in JSON and in table output: the result never reached the caller.
    #[test]
    fn a_successful_claim_whose_output_fails_exits_one() {
        use crate::common::render::FailingWriter;
        let built = || {
            ClaimOutcome::succeeded(
                None,
                ClaimResult {
                    envelope_xdr: "AAAA".to_owned(),
                    tx_hash: None,
                    ledger: None,
                    stage: "build".to_owned(),
                    balance_id_hex72: None,
                    cross_check: None,
                    business_id: None,
                },
            )
        };
        for format in [OutputFormat::Json, OutputFormat::Table] {
            for mut writer in [FailingWriter::Write, FailingWriter::Flush] {
                let code = render_claim_outcome(&mut writer, format, built());
                assert_eq!(code, 1, "{format:?} {writer:?}");
            }
            assert_eq!(
                render_claim_outcome(&mut Vec::new(), format, built()),
                0,
                "{format:?}"
            );
        }
    }

    /// Table output prints the preview line, then the error line, for a
    /// failure after the preview.
    #[tokio::test]
    #[serial_test::serial]
    async fn table_output_prints_the_preview_line_before_the_error_line() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let server = mount_claim_rpc(SOURCE_G).await;
        let mut args = one_envelope_args(&server, "bogus");
        args.output = OutputFormat::Table;
        let mut out = Vec::new();
        let code = run_with_dependencies(&args, noop_profile, || Ok(()), &mut out).await;

        assert_eq!(code, 1);
        let text = String::from_utf8(out).expect("UTF-8 table output");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(lines[0].starts_with("[preview] balance B"), "{text}");
        assert!(
            lines[1].starts_with("Error: validation.amount_malformed"),
            "{text}"
        );
    }

    fn enrolled_account_xdr(account_id: &str) -> String {
        use stellar_xdr::{
            AccountEntry, AccountEntryExt, AccountId, LedgerEntryData, Limits, PublicKey,
            SequenceNumber, String32, Thresholds, Uint256, WriteXdr,
        };
        let pk_bytes = stellar_strkey::ed25519::PublicKey::from_string(account_id)
            .expect("valid account_id")
            .0;
        let entry = AccountEntry {
            account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes))),
            balance: 100_000_000_000,
            seq_num: SequenceNumber(100),
            num_sub_entries: 0,
            inflation_dest: None,
            flags: 0,
            home_domain: String32::default(),
            thresholds: Thresholds([1, 0, 0, 0]),
            signers: vec![].try_into().expect("empty signers"),
            ext: AccountEntryExt::V0,
        };
        LedgerEntryData::Account(entry)
            .to_xdr_base64(Limits::none())
            .expect("XDR encoding must succeed")
    }

    // ── Endpoint identity: one client per stage, checked before its reads ──

    /// An endpoint reporting testnet that answers for `claimant`'s account and
    /// for the claimable balance it may claim.
    fn claim_endpoint(claimant: &str) -> crate::test_rpc::ClassicRpc {
        let (key, entry) = claimable_entry_for(claimant);
        crate::test_rpc::ClassicRpc::testnet(&[claimant]).with_entry(key, entry)
    }

    /// Arguments claiming the balance of [`claimable_entry_for`] as
    /// `claimant` through the endpoint at `rpc_url`.
    fn claim_args(claimant: &EnvSigner, rpc_url: &str) -> ClaimArgs {
        let mut args = minimal_args();
        args.balance_id = CLAIM_RPC_BALANCE_HEX64.to_owned();
        args.source = claimant.g.clone();
        args.secret_env = Some(claimant.var.to_owned());
        args.rpc_url = Some(rpc_url.to_owned());
        args
    }

    /// Runs `args` on the zero-config profile, returning the exit code, the
    /// one envelope printed, and the number of clients the run built.
    async fn run_counted(args: &ClaimArgs) -> (i32, serde_json::Value, usize) {
        let mut out = Vec::new();
        let (code, built) = crate::test_rpc::clients_built_by(run_with_dependencies(
            args,
            absent_profile_file,
            || Ok(()),
            &mut out,
        ))
        .await;
        (
            code,
            crate::common::render::single_json_document(&out),
            built,
        )
    }

    /// The full pipeline builds one client: the endpoint check is its first
    /// request, after the balance id and the source parse, and the build
    /// reads, the reconcile, and the send go through it. The submit layer
    /// checks it again, so two `getNetwork` requests.
    #[tokio::test]
    #[serial_test::serial]
    async fn the_full_pipeline_checks_the_endpoint_first_and_sends_through_one_client() {
        let _zero_config = zero_config();
        let claimant = EnvSigner::new([0x71; 32], "CLAIM_ONE_CLIENT_FULL_SK");
        let server = claim_endpoint(&claimant.g).serve().await;

        let (code, envelope, built) = run_counted(&claim_args(&claimant, &server.uri())).await;
        let methods = crate::test_rpc::methods(&server).await;

        assert_eq!(code, 0, "{envelope}");
        assert_eq!(built, 1, "one client reads and sends");
        assert_eq!(methods.first().map(String::as_str), Some("getNetwork"));
        assert_eq!(crate::test_rpc::network_checks(&methods), 2, "{methods:?}");
        assert!(
            methods.iter().any(|m| m == "sendTransaction"),
            "{methods:?}"
        );
    }

    /// `--build-only` builds one client and checks its endpoint once, before
    /// the entry read.
    #[tokio::test]
    #[serial_test::serial]
    async fn build_only_checks_the_endpoint_once_on_its_one_client() {
        let _zero_config = zero_config();
        let claimant = EnvSigner::new([0x72; 32], "CLAIM_ONE_CLIENT_BUILD_SK");
        let server = claim_endpoint(&claimant.g).serve().await;
        let mut args = claim_args(&claimant, &server.uri());
        args.build_only = true;

        let (code, envelope, built) = run_counted(&args).await;
        let methods = crate::test_rpc::methods(&server).await;

        assert_eq!(code, 0, "{envelope}");
        assert_eq!(built, 1);
        assert_eq!(methods.first().map(String::as_str), Some("getNetwork"));
        assert_eq!(crate::test_rpc::network_checks(&methods), 1, "{methods:?}");
    }

    /// `--sign-only` with an envelope it decodes builds one client and checks
    /// its endpoint once, before the account read its gate takes.
    #[tokio::test]
    #[serial_test::serial]
    async fn sign_only_of_a_decoded_envelope_checks_the_endpoint_once() {
        let _zero_config = zero_config();
        let claimant = EnvSigner::new([0x73; 32], "CLAIM_ONE_CLIENT_SIGN_SK");
        let server = claim_endpoint(&claimant.g).serve().await;
        let mut args = claim_args(&claimant, &server.uri());
        args.sign_only = Some(build_envelope_b64(
            &claimant.g,
            Operation {
                source_account: None,
                body: OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp {
                    balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab_u8; 32])),
                }),
            },
        ));

        let (code, envelope, built) = run_counted(&args).await;
        let methods = crate::test_rpc::methods(&server).await;

        assert_eq!(code, 0, "{envelope}");
        assert_eq!(built, 1);
        assert_eq!(methods.first().map(String::as_str), Some("getNetwork"));
        assert_eq!(crate::test_rpc::network_checks(&methods), 1, "{methods:?}");
    }

    /// `--sign-only` with an envelope the decoder cannot classify signs it
    /// under the opaque-signing posture without building a client or making
    /// any request.
    #[tokio::test]
    #[serial_test::serial]
    async fn sign_only_of_an_opaque_envelope_makes_no_request() {
        let _zero_config = zero_config();
        let claimant = EnvSigner::new([0x74; 32], "CLAIM_ONE_CLIENT_OPAQUE_SK");
        let server = claim_endpoint(&claimant.g).serve().await;
        let mut args = claim_args(&claimant, &server.uri());
        args.sign_only = Some(build_envelope_b64(
            &claimant.g,
            Operation {
                source_account: None,
                body: OperationBody::CreateAccount(CreateAccountOp {
                    destination: g_to_account_id(ISSUER_G),
                    starting_balance: 10_000_000,
                }),
            },
        ));

        let (code, envelope, built) = run_counted(&args).await;

        assert_eq!(code, 0, "the opaque envelope is signed: {envelope}");
        assert_eq!(
            built, 0,
            "no client for an envelope the gate reads nothing for"
        );
        assert!(
            crate::test_rpc::methods(&server).await.is_empty(),
            "an opaque envelope is signed without any request"
        );
    }

    /// `--submit-only` builds one client: the endpoint check is its first
    /// request and the send goes through it. The submit layer checks it again.
    #[tokio::test]
    #[serial_test::serial]
    async fn submit_only_checks_the_endpoint_first_and_sends_through_one_client() {
        let _zero_config = zero_config();
        let envelope = stellar_agent_test_support::SignedTestEnvelope::builder([0x75; 32])
            .claim_claimable_balance([0xab; 32])
            .build();
        let server = crate::test_rpc::ClassicRpc::testnet(&[envelope.source()])
            .serve()
            .await;
        let mut args = minimal_args();
        args.balance_id = CLAIM_RPC_BALANCE_HEX64.to_owned();
        args.source = envelope.source().to_owned();
        args.rpc_url = Some(server.uri());
        args.submit_only = Some(envelope.envelope_xdr().to_owned());

        let (code, printed, built) = run_counted(&args).await;
        let methods = crate::test_rpc::methods(&server).await;

        assert_eq!(code, 0, "{printed}");
        assert_eq!(built, 1, "one client reads and sends");
        assert_eq!(methods.first().map(String::as_str), Some("getNetwork"));
        assert_eq!(crate::test_rpc::network_checks(&methods), 2, "{methods:?}");
        assert!(
            methods.iter().any(|m| m == "sendTransaction"),
            "{methods:?}"
        );
    }

    /// An endpoint serving another network refuses the full pipeline,
    /// `--build-only`, and `--sign-only` of a decoded envelope before any
    /// read, with the mismatch code and no preview.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_endpoint_serving_another_network_is_refused_before_any_read() {
        const FUTURENET: &str = "Test SDF Future Network ; October 2022";
        let _zero_config = zero_config();
        let claimant = EnvSigner::new([0x76; 32], "CLAIM_ENDPOINT_MISMATCH_SK");
        let decoded_claim = build_envelope_b64(
            &claimant.g,
            Operation {
                source_account: None,
                body: OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp {
                    balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab_u8; 32])),
                }),
            },
        );
        for (stage, fee) in [
            ("full", None),
            ("full", Some("auto")),
            ("build-only", None),
            ("build-only", Some("auto")),
            ("sign-only", None),
        ] {
            let endpoint = claim_endpoint(&claimant.g);
            endpoint.report(FUTURENET);
            let server = endpoint.serve().await;
            let mut args = claim_args(&claimant, &server.uri());
            args.fee = fee.map(str::to_owned);
            match stage {
                "build-only" => args.build_only = true,
                "sign-only" => args.sign_only = Some(decoded_claim.clone()),
                _ => {}
            }

            let (code, envelope, _built) = run_counted(&args).await;

            assert_eq!(code, 1, "{stage} fee {fee:?}: {envelope}");
            assert_eq!(
                envelope["error"]["code"], "network.endpoint_network_mismatch",
                "{stage} fee {fee:?}: {envelope}"
            );
            assert!(
                envelope["error"].get("details").is_none(),
                "{stage} fee {fee:?}: an endpoint refusal carries no preview: {envelope}"
            );
            assert_eq!(
                crate::test_rpc::methods(&server).await,
                ["getNetwork"],
                "{stage} fee {fee:?}: the endpoint check precedes every read"
            );
        }
    }

    /// The full pipeline and `--build-only` check the balance id and the
    /// source before they build their client. The profile's endpoint URL
    /// passes the endpoint rule the loader applies but fails client
    /// construction, so each invalid argument must still end on its own code.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_invalid_claim_argument_refuses_ahead_of_a_client_the_url_cannot_build() {
        const NAME: &str = "claim-unbuildable-url";
        const URL: &str = "http://127.0.0.1:9/a b";
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let profile = Profile::builder_testnet_named(
            NAME,
            "stellar-agent-signer",
            NAME,
            "stellar-agent-nonce",
            NAME,
        )
        .policy_engine(PolicyEngineKind::Noop)
        .rpc_url(URL)
        .build();
        assert!(
            profile.validate_endpoint_urls().is_ok(),
            "the endpoint rule of the profile loader accepts the URL"
        );
        assert!(
            StellarRpcClient::new(URL).is_err(),
            "client construction refuses the URL"
        );
        stellar_agent_core::profile::loader::save_to_dir(
            NAME,
            &profile,
            &dir.path().join("profiles"),
        )
        .expect("profile saved");
        let claimant = EnvSigner::new([0x77; 32], "CLAIM_UNBUILDABLE_URL_SK");

        for build_only in [false, true] {
            for (label, balance_id, source, expected) in [
                (
                    "valid arguments",
                    CLAIM_RPC_BALANCE_HEX64,
                    claimant.g.as_str(),
                    "network.rpc_unreachable",
                ),
                (
                    "an invalid balance id",
                    "not-a-balance-id",
                    claimant.g.as_str(),
                    "claim.invalid_balance_id",
                ),
                (
                    "an invalid source",
                    CLAIM_RPC_BALANCE_HEX64,
                    "not-a-g-strkey",
                    "validation.address_invalid",
                ),
            ] {
                let mut args = minimal_args();
                args.profile = Some(NAME.to_owned());
                args.network = None;
                args.rpc_url = None;
                args.balance_id = balance_id.to_owned();
                args.source = source.to_owned();
                args.secret_env = Some(claimant.var.to_owned());
                args.build_only = build_only;
                let mut out = Vec::new();

                let code = run_with_dependencies(
                    &args,
                    crate::common::profile_access::injected_profile_load,
                    || Ok(()),
                    &mut out,
                )
                .await;
                let envelope = crate::common::render::single_json_document(&out);

                assert_eq!(code, 1, "build-only {build_only}, {label}: {envelope}");
                assert_eq!(
                    envelope["error"]["code"], expected,
                    "build-only {build_only}, {label}: {envelope}"
                );
            }
        }
    }

    /// The `cross_check` field is omitted when absent, round-trips when set,
    /// and a result written without the field deserializes to `None`.
    #[test]
    fn claim_result_cross_check_field_shape() {
        let mut result = ClaimResult {
            envelope_xdr: "AAAA".to_owned(),
            tx_hash: Some("ab".repeat(32)),
            ledger: Some(7),
            stage: "build+sign+submit".to_owned(),
            balance_id_hex72: Some("00".repeat(36)),
            cross_check: None,
            business_id: None,
        };
        let json = serde_json::to_value(&result).unwrap();
        assert!(json.get("cross_check").is_none(), "{json}");

        result.cross_check = Some(CrossCheckView {
            status: "skipped".to_owned(),
            reason: Some("oracle_not_configured".to_owned()),
            provider: None,
            ledger: None,
        });
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(
            json["cross_check"],
            serde_json::json!({"status": "skipped", "reason": "oracle_not_configured"})
        );
    }

    /// The table renderer prints the cross-check line after the result line
    /// when the outcome carries one.
    #[test]
    fn table_output_prints_the_cross_check_line() {
        let outcome = ClaimOutcome::succeeded(
            None,
            ClaimResult {
                envelope_xdr: "AAAA".to_owned(),
                tx_hash: Some("ab".repeat(32)),
                ledger: Some(7),
                stage: "build+sign+submit".to_owned(),
                balance_id_hex72: None,
                cross_check: Some(CrossCheckView {
                    status: "passed".to_owned(),
                    reason: None,
                    provider: Some("https://oracle.example".to_owned()),
                    ledger: Some(1001),
                }),
                business_id: None,
            },
        );
        let mut out = Vec::new();
        assert_eq!(
            render_claim_outcome(&mut out, OutputFormat::Table, outcome),
            0
        );
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.last().copied(),
            Some("Cross-check: passed (oracle https://oracle.example, ledger 1001)"),
            "{text}"
        );
    }

    /// A sign-stage result prints the cross-check line after the envelope line.
    #[test]
    fn sign_table_output_prints_the_cross_check_line() {
        let outcome = ClaimOutcome::succeeded(
            None,
            ClaimResult {
                envelope_xdr: "AAAA".to_owned(),
                tx_hash: None,
                ledger: None,
                stage: "sign".to_owned(),
                balance_id_hex72: None,
                cross_check: Some(CrossCheckView {
                    status: "passed".to_owned(),
                    reason: None,
                    provider: Some("https://oracle.example".to_owned()),
                    ledger: Some(1001),
                }),
                business_id: None,
            },
        );
        let mut out = Vec::new();
        assert_eq!(
            render_claim_outcome(&mut out, OutputFormat::Table, outcome),
            0
        );
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            text.contains("[sign] envelope_xdr (first 32 chars): AAAA..."),
            "{text}"
        );
        assert_eq!(
            lines.last().copied(),
            Some("Cross-check: passed (oracle https://oracle.example, ledger 1001)"),
            "{text}"
        );
    }

    // ── Cross-check witness ──────────────────────────────────────────────────

    mod witness {
        use super::*;
        use crate::test_rpc::{
            ClassicRpc, account_key, account_xdr, assert_pending_row_carries_witness, audit_rows,
            methods, profile_name_for, sent, signers_resolved_by, trustline_xdr, witness_profile,
        };
        use stellar_xdr::{
            ClaimClaimableBalanceOp, ClaimPredicate, ClaimableBalanceEntry,
            ClaimableBalanceEntryExt, Claimant, ClaimantV0, LedgerEntryData, LedgerKey,
            LedgerKeyClaimableBalance, MuxedAccountMed25519,
        };

        /// The issuer of the USD balances.
        const ISSUER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

        struct Run {
            code: i32,
            envelope: serde_json::Value,
            signers: usize,
        }

        async fn run_stage(args: &ClaimArgs, profile: &Profile) -> Run {
            let (outcome, signers) = signers_resolved_by(claim_outcome_loaded(
                args,
                &resolve_profile_name(args.profile.as_deref()),
                profile,
                ProfileOrigin::Persisted,
                || Ok(()),
            ))
            .await;
            let mut out = Vec::new();
            let code = render_claim_outcome(&mut out, args.output, outcome);
            Run {
                code,
                envelope: crate::common::render::single_json_document(&out),
                signers,
            }
        }

        async fn assert_refused(run: &Run, code: &str, primary: &wiremock::MockServer) {
            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.envelope["error"]["code"], code, "{}", run.envelope);
            assert_eq!(run.signers, 0, "the refusal precedes the signer");
            assert!(!sent(primary).await, "nothing is sent");
        }

        fn args_for(claimant: &EnvSigner, primary: &wiremock::MockServer) -> ClaimArgs {
            let mut args = claim_args(claimant, &primary.uri());
            args.profile = Some(profile_name_for(claimant));
            args
        }

        fn profile_for(
            claimant: &EnvSigner,
            primary: &wiremock::MockServer,
            oracle: Option<&wiremock::MockServer>,
            audit: &tempfile::TempDir,
        ) -> Profile {
            witness_profile(
                &profile_name_for(claimant),
                &primary.uri(),
                oracle.map(wiremock::MockServer::uri).as_deref(),
                audit.path(),
            )
        }

        /// A claimable balance of `amount` in `asset` with id `0xab..`, whose
        /// one claimant is `claimant`.
        fn record(claimant: &str, asset: stellar_xdr::Asset, amount: i64) -> (String, String) {
            let balance_id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab; 32]));
            let key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
                balance_id: balance_id.clone(),
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
            let entry = LedgerEntryData::ClaimableBalance(ClaimableBalanceEntry {
                balance_id,
                claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                    destination: g_to_account_id(claimant),
                    predicate: ClaimPredicate::Unconditional,
                })]
                .try_into()
                .unwrap(),
                asset,
                amount,
                ext: ClaimableBalanceEntryExt::V0,
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
            (key, entry)
        }

        fn usd() -> stellar_xdr::Asset {
            stellar_xdr::Asset::CreditAlphanum4(stellar_xdr::AlphaNum4 {
                asset_code: stellar_xdr::AssetCode4(*b"USD\0"),
                issuer: g_to_account_id(ISSUER),
            })
        }

        /// The claimant's account and a native balance of 10 XLM.
        fn native_ledger(claimant: &str, amount: i64) -> ClassicRpc {
            let (key, entry) = record(claimant, stellar_xdr::Asset::Native, amount);
            ClassicRpc::testnet(&[claimant]).with_entry(key, entry)
        }

        /// The claimant's account, a USD balance, and the claimant's USD
        /// trustline with `balance`.
        fn credit_ledger(claimant: &str, trustline_balance: i64) -> ClassicRpc {
            let (key, entry) = record(claimant, usd(), 50_000_000);
            let (tl_key, tl_entry) = trustline_xdr(
                claimant,
                "USD",
                ISSUER,
                trustline_balance,
                10_000_000_000,
                1,
            );
            ClassicRpc::testnet(&[claimant])
                .with_entry(key, entry)
                .with_entry(tl_key, tl_entry)
        }

        #[tokio::test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn protected_credit_claim_build_uses_profile_bounds() {
            use crate::test_rpc::bounds;
            let _home = zero_config();
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(bounds::NOW);
            let source = bounds::source();
            let rpc = credit_ledger(&source, 0).serve().await;
            let standard_profile = bounds::profile(false, &source, "https://rpc.example");
            let protected_profile = bounds::profile(true, &source, "https://rpc.example");
            let context = NetworkContext::from_profile(&standard_profile)
                .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
            let client = context.primary_client().unwrap();
            let mut args = minimal_args();
            args.source = source;
            args.balance_id = "ab".repeat(32);
            args.fee = Some("137".into());
            let id = claim_inputs(&args).unwrap();
            let standard = build_unsigned_envelope(
                &client,
                &context,
                standard_profile.protection_requirements(),
                &args,
                id,
            )
            .await
            .ok()
            .unwrap();
            let protected = build_unsigned_envelope(
                &client,
                &context,
                protected_profile.protection_requirements(),
                &args,
                id,
            )
            .await
            .ok()
            .unwrap();
            bounds::terms(&standard.envelope_xdr, &protected.envelope_xdr);
            assert!(!sent(&rpc).await);
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_witness_passes_and_rows_carry_it() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xa1; 32], "CLAIM_WITNESS_FULL_PASS_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle = native_ledger(&claimant.g, 100_000_000).serve().await;
            let profile = profile_for(&claimant, &primary, Some(&oracle), &audit);

            let run = run_stage(&args_for(&claimant, &primary), &profile).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let view = &run.envelope["data"]["cross_check"];
            assert_eq!(view["status"], "passed", "{}", run.envelope);
            assert_eq!(view["provider"], oracle.uri());
            assert_eq!(methods(&oracle).await, ["getNetwork", "getLedgerEntries"]);
            assert_pending_row_carries_witness(&profile, &oracle.uri());
            let kinds = &audit_rows(&profile, "value_action_pending")[0]["witness"]["kinds"];
            assert_eq!(
                *kinds,
                serde_json::json!(["source_account", "claimable_balance"])
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_record_disagreement_refuses_before_the_signer() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xa2; 32], "CLAIM_WITNESS_FULL_RECORD_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle = native_ledger(&claimant.g, 100_000_001).serve().await;
            let profile = profile_for(&claimant, &primary, Some(&oracle), &audit);

            let run = run_stage(&args_for(&claimant, &primary), &profile).await;

            assert_refused(&run, "simulation.divergence", &primary).await;
            let message = run.envelope["error"]["message"].as_str().unwrap();
            assert!(message.contains("claimable balance record"), "{message}");
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_trustline_disagreement_refuses_before_the_signer() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xa3; 32], "CLAIM_WITNESS_FULL_TRUSTLINE_SK");
            let primary = credit_ledger(&claimant.g, 1_000).serve().await;
            let oracle = credit_ledger(&claimant.g, 1_001).serve().await;
            let profile = profile_for(&claimant, &primary, Some(&oracle), &audit);

            let run = run_stage(&args_for(&claimant, &primary), &profile).await;

            assert_refused(&run, "simulation.divergence", &primary).await;
            let message = run.envelope["error"]["message"].as_str().unwrap();
            assert!(message.contains("source trustline balance"), "{message}");
        }

        /// A matching credit claim compares the trustline too.
        #[tokio::test]
        #[serial_test::serial]
        async fn full_credit_witness_covers_the_trustline() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xa4; 32], "CLAIM_WITNESS_FULL_CREDIT_SK");
            let primary = credit_ledger(&claimant.g, 1_000).serve().await;
            let oracle = credit_ledger(&claimant.g, 1_000).serve().await;
            let profile = profile_for(&claimant, &primary, Some(&oracle), &audit);

            let run = run_stage(&args_for(&claimant, &primary), &profile).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let kinds = &audit_rows(&profile, "value_action_pending")[0]["witness"]["kinds"];
            assert_eq!(
                *kinds,
                serde_json::json!(["source_account", "source_trustline", "claimable_balance"])
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_without_oracle_skips_on_testnet() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xa5; 32], "CLAIM_WITNESS_FULL_SKIP_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let profile = profile_for(&claimant, &primary, None, &audit);

            let run = run_stage(&args_for(&claimant, &primary), &profile).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(
                run.envelope["data"]["cross_check"],
                serde_json::json!({"status": "skipped", "reason": "oracle_not_configured"})
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_oracle_identity_refusal_is_witness_unavailable() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xa6; 32], "CLAIM_WITNESS_FULL_IDENTITY_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle_rpc = native_ledger(&claimant.g, 100_000_000);
            oracle_rpc.report("Test SDF Future Network ; October 2022");
            let oracle = oracle_rpc.serve().await;
            let profile = profile_for(&claimant, &primary, Some(&oracle), &audit);

            let run = run_stage(&args_for(&claimant, &primary), &profile).await;

            assert_refused(&run, "network.witness_unavailable", &primary).await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_fee_above_cap_refuses_before_the_witness() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xa7; 32], "CLAIM_WITNESS_FULL_CAP_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle = native_ledger(&claimant.g, 100_000_000).serve().await;
            let mut profile = profile_for(&claimant, &primary, Some(&oracle), &audit);
            profile.classic_max_fee_per_op_stroops = Some(50);

            let run = run_stage(&args_for(&claimant, &primary), &profile).await;

            assert_refused(&run, "fees.percentile_exceeds_cap", &primary).await;
            assert_eq!(
                run.envelope["error"]["message"],
                "the default per-operation fee 100 stroops exceeds the profile cap of 50 \
                 stroops; pass an explicit fee within the cap or raise \
                 classic_max_fee_per_op_stroops"
            );
            assert!(methods(&oracle).await.is_empty());
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn build_only_makes_no_oracle_request() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xa8; 32], "CLAIM_WITNESS_BUILD_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle = native_ledger(&claimant.g, 100_000_000).serve().await;
            let mut profile = profile_for(&claimant, &primary, Some(&oracle), &audit);
            let mut args = args_for(&claimant, &primary);
            args.build_only = true;

            let run = run_stage(&args, &profile).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert!(
                run.envelope["data"].get("cross_check").is_none(),
                "{}",
                run.envelope
            );
            assert!(methods(&oracle).await.is_empty());

            profile.classic_max_fee_per_op_stroops = Some(50);
            args.fee = Some("auto:p90".to_owned());
            let run = run_stage(&args, &profile).await;
            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.envelope["error"]["code"], "fees.percentile_exceeds_cap");
            assert!(
                run.envelope["error"]["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("auto-selected per-operation fee 100 stroops (percentile p90)"),
                "{}",
                run.envelope
            );
            assert!(methods(&oracle).await.is_empty());
        }

        // ── staged ──

        fn claim_envelope(source: MuxedAccount, fee: u32) -> String {
            let tx = Transaction {
                source_account: source,
                fee,
                seq_num: SequenceNumber(101),
                cond: Preconditions::None,
                memo: stellar_xdr::Memo::None,
                operations: vec![Operation {
                    source_account: None,
                    body: OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp {
                        balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab; 32])),
                    }),
                }]
                .try_into()
                .unwrap(),
                ext: TransactionExt::V0,
            };
            TransactionEnvelope::Tx(TransactionV1Envelope {
                tx,
                signatures: VecM::default(),
            })
            .to_xdr_base64(Limits::none())
            .unwrap()
        }

        async fn signed(xdr: &str, seed: [u8; 32]) -> String {
            attach_signature(
                xdr,
                &stellar_agent_network::SoftwareSigningKey::new_from_bytes(seed),
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            )
            .await
            .unwrap()
        }

        async fn sign_only(
            claimant: &EnvSigner,
            primary: &wiremock::MockServer,
            profile: &Profile,
            xdr: String,
        ) -> Run {
            let mut args = args_for(claimant, primary);
            args.sign_only = Some(xdr);
            run_stage(&args, profile).await
        }

        async fn submit_only(
            claimant: &EnvSigner,
            primary: &wiremock::MockServer,
            profile: &Profile,
            xdr: String,
        ) -> Run {
            let mut args = args_for(claimant, primary);
            args.secret_env = None;
            args.submit_only = Some(xdr);
            run_stage(&args, profile).await
        }

        /// The staged stages re-read only the source; the oracle answers for
        /// the source alone.
        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_witnesses_the_source_only() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xb1; 32], "CLAIM_WITNESS_SIGN_PASS_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle = ClassicRpc::testnet(&[&claimant.g]).serve().await;
            let profile = profile_for(&claimant, &primary, Some(&oracle), &audit);

            let run = sign_only(
                &claimant,
                &primary,
                &profile,
                claim_envelope(g_to_muxed(&claimant.g), 100),
            )
            .await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(run.signers, 1);
            assert_eq!(run.envelope["data"]["cross_check"]["status"], "passed");
            assert_eq!(methods(&oracle).await, ["getNetwork", "getLedgerEntries"]);
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_source_disagreement_refuses_before_signing() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xb2; 32], "CLAIM_WITNESS_SIGN_DIVERGE_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle = ClassicRpc::testnet(&[])
                .with_entry(
                    account_key(&claimant.g),
                    account_xdr(&claimant.g, 999, 0, ""),
                )
                .serve()
                .await;
            let profile = profile_for(&claimant, &primary, Some(&oracle), &audit);

            let run = sign_only(
                &claimant,
                &primary,
                &profile,
                claim_envelope(g_to_muxed(&claimant.g), 100),
            )
            .await;

            assert_refused(&run, "simulation.divergence", &primary).await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_without_oracle_skips_on_testnet() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xb3; 32], "CLAIM_WITNESS_SIGN_SKIP_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let profile = profile_for(&claimant, &primary, None, &audit);

            let run = sign_only(
                &claimant,
                &primary,
                &profile,
                claim_envelope(g_to_muxed(&claimant.g), 100),
            )
            .await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(
                run.envelope["data"]["cross_check"],
                serde_json::json!({"status": "skipped", "reason": "oracle_not_configured"})
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_oracle_construction_failure_is_witness_unavailable() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xb4; 32], "CLAIM_WITNESS_SIGN_CONSTRUCTION_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let mut profile = profile_for(&claimant, &primary, None, &audit);
            profile.oracle_provider_url = Some(url::Url::parse("ftp://oracle.example").unwrap());

            let run = sign_only(
                &claimant,
                &primary,
                &profile,
                claim_envelope(g_to_muxed(&claimant.g), 100),
            )
            .await;

            assert_refused(&run, "network.witness_unavailable", &primary).await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_fee_above_cap_refuses_before_the_witness() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xb5; 32], "CLAIM_WITNESS_SIGN_CAP_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle = ClassicRpc::testnet(&[&claimant.g]).serve().await;
            let mut profile = profile_for(&claimant, &primary, Some(&oracle), &audit);
            profile.classic_max_fee_per_op_stroops = Some(400);

            let run = sign_only(
                &claimant,
                &primary,
                &profile,
                claim_envelope(g_to_muxed(&claimant.g), 500),
            )
            .await;

            assert_refused(&run, "fees.percentile_exceeds_cap", &primary).await;
            assert_eq!(
                run.envelope["error"]["message"],
                "the envelope's per-operation fee 500 stroops exceeds the profile cap of 400 \
                 stroops; prepare the transaction again with a fee within the cap"
            );
            assert!(methods(&oracle).await.is_empty());
        }

        /// A muxed staged source is witnessed on its G account.
        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_muxed_source_witnesses_the_g_account() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xb6; 32], "CLAIM_WITNESS_SIGN_MUXED_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle = ClassicRpc::testnet(&[&claimant.g]).serve().await;
            let profile = profile_for(&claimant, &primary, Some(&oracle), &audit);
            let muxed = MuxedAccount::MuxedEd25519(MuxedAccountMed25519 {
                id: 11,
                ed25519: Uint256(g_to_bytes(&claimant.g)),
            });

            let run = sign_only(&claimant, &primary, &profile, claim_envelope(muxed, 100)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(run.envelope["data"]["cross_check"]["status"], "passed");
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn submit_only_witness_passes_and_rows_carry_it() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xb7; 32], "CLAIM_WITNESS_SUBMIT_PASS_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle = ClassicRpc::testnet(&[&claimant.g]).serve().await;
            let profile = profile_for(&claimant, &primary, Some(&oracle), &audit);
            let xdr = signed(&claim_envelope(g_to_muxed(&claimant.g), 100), [0xb7; 32]).await;

            let run = submit_only(&claimant, &primary, &profile, xdr).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(run.envelope["data"]["cross_check"]["status"], "passed");
            assert!(sent(&primary).await);
            assert_pending_row_carries_witness(&profile, &oracle.uri());
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn submit_only_source_disagreement_refuses_before_the_send() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xb8; 32], "CLAIM_WITNESS_SUBMIT_DIVERGE_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle = ClassicRpc::testnet(&[])
                .with_entry(
                    account_key(&claimant.g),
                    account_xdr(&claimant.g, 999, 0, ""),
                )
                .serve()
                .await;
            let profile = profile_for(&claimant, &primary, Some(&oracle), &audit);
            let xdr = signed(&claim_envelope(g_to_muxed(&claimant.g), 100), [0xb8; 32]).await;

            let run = submit_only(&claimant, &primary, &profile, xdr).await;

            assert_refused(&run, "simulation.divergence", &primary).await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn submit_only_without_oracle_skips_on_testnet() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xb9; 32], "CLAIM_WITNESS_SUBMIT_SKIP_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let profile = profile_for(&claimant, &primary, None, &audit);
            let xdr = signed(&claim_envelope(g_to_muxed(&claimant.g), 100), [0xb9; 32]).await;

            let run = submit_only(&claimant, &primary, &profile, xdr).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(
                run.envelope["data"]["cross_check"],
                serde_json::json!({"status": "skipped", "reason": "oracle_not_configured"})
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn submit_only_oracle_identity_refusal_is_witness_unavailable() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xba; 32], "CLAIM_WITNESS_SUBMIT_IDENTITY_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle_rpc = ClassicRpc::testnet(&[&claimant.g]);
            oracle_rpc.report("Test SDF Future Network ; October 2022");
            let oracle = oracle_rpc.serve().await;
            let profile = profile_for(&claimant, &primary, Some(&oracle), &audit);
            let xdr = signed(&claim_envelope(g_to_muxed(&claimant.g), 100), [0xba; 32]).await;

            let run = submit_only(&claimant, &primary, &profile, xdr).await;

            assert_refused(&run, "network.witness_unavailable", &primary).await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn submit_only_fee_above_cap_refuses_before_the_witness() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let claimant = EnvSigner::new([0xbb; 32], "CLAIM_WITNESS_SUBMIT_CAP_SK");
            let primary = native_ledger(&claimant.g, 100_000_000).serve().await;
            let oracle = ClassicRpc::testnet(&[&claimant.g]).serve().await;
            let mut profile = profile_for(&claimant, &primary, Some(&oracle), &audit);
            profile.classic_max_fee_per_op_stroops = Some(400);
            let xdr = signed(&claim_envelope(g_to_muxed(&claimant.g), 500), [0xbb; 32]).await;

            let run = submit_only(&claimant, &primary, &profile, xdr).await;

            assert_refused(&run, "fees.percentile_exceeds_cap", &primary).await;
            assert!(methods(&oracle).await.is_empty());
        }
    }

    /// The mainnet pipeline over the fixture's stored profile, ceremony and
    /// routed endpoints.
    #[cfg(feature = "mainnet-write")]
    pub(crate) mod mainnet_full {
        use super::*;
        use std::rc::Rc;

        use serde_json::Value;
        use stellar_agent_test_support::WarningCapture;

        use crate::common::mainnet_write::{
            bound_recorders_on_this_thread, invalidations_on_this_thread,
            submission_kinds_on_this_thread,
        };
        use crate::common::mainnet_write_fixture::{
            AGENT_SEED, AGENT_VAR, CLOCK_LEAD_MS, DESTINATION, ISSUER, MainnetFixture, Spec,
            balance_floor, claim_rule, install_ledger_double, minimum_reserve,
            open_authorizations_of, refusal_warnings,
        };
        use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
        use crate::test_rpc::ClassicRpc;

        /// The native balance the mocked endpoints report for every account.
        const BALANCE: i64 = 100_000_000_000;
        /// The protocol reserve of an account without subentries.
        const RESERVE: i64 = 10_000_000;

        fn agent() -> String {
            stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED)
        }

        /// An endpoint on `passphrase` funding the agent and holding the
        /// agent's claimable balance of `amount` stroops.
        pub(crate) fn ledger(mainnet: bool, amount: i64) -> ClassicRpc {
            let agent = agent();
            let (key, entry) = claimable_entry_with(&agent, amount);
            let rpc = if mainnet {
                ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER])
            } else {
                ClassicRpc::testnet(&[&agent, DESTINATION, ISSUER])
            };
            rpc.with_entry(key, entry)
        }

        /// The fixture `name` whose endpoints hold the agent's 10 XLM
        /// claimable balance.
        pub(crate) fn spec(name: &'static str) -> Spec {
            Spec::new(name)
                .primary(ledger(true, 100_000_000))
                .oracle(ledger(true, 100_000_000))
        }

        /// A claim of the agent's balance on the fixture's profile, with no
        /// signer flag: a mainnet profile signs with the enrolled seed in the
        /// keyring.
        pub(crate) fn mainnet_args(fixture: &MainnetFixture) -> ClaimArgs {
            let mut args = minimal_args();
            args.profile = Some(fixture.name.to_owned());
            args.network = None;
            args.rpc_url = None;
            args.balance_id = CLAIM_RPC_BALANCE_HEX64.to_owned();
            args.source = fixture.agent.g.clone();
            args.business_id = Some(crate::common::business_entry::fresh_business_id());
            args
        }

        /// [`mainnet_args`] on a testnet profile, which signs from the seed
        /// in [`AGENT_VAR`] and names no business id.
        fn testnet_args(fixture: &MainnetFixture) -> ClaimArgs {
            let mut args = mainnet_args(fixture);
            args.secret_env = Some(AGENT_VAR.to_owned());
            args.business_id = None;
            args
        }

        pub(crate) struct Run {
            pub(crate) code: i32,
            pub(crate) envelope: Value,
        }

        impl Run {
            fn code(&self) -> &str {
                self.envelope["error"]["code"].as_str().unwrap_or("")
            }
        }

        pub(crate) async fn run(fixture: &MainnetFixture, args: &ClaimArgs) -> Run {
            let mut out = Vec::new();
            let code =
                run_with_dependencies(args, fixture.loader(), fixture.initializer(), &mut out)
                    .await;
            Run {
                code,
                envelope: crate::common::render::single_json_document(&out),
            }
        }

        /// Runs `args` on the fixture and returns the exit code and the text
        /// the run wrote.
        pub(crate) async fn run_text(fixture: &MainnetFixture, args: &ClaimArgs) -> (i32, String) {
            let mut out = Vec::new();
            let code =
                run_with_dependencies(args, fixture.loader(), fixture.initializer(), &mut out)
                    .await;
            (code, String::from_utf8(out).unwrap())
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn cli_primary_success_keeps_receipt_unresolved() {
            use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
            let oracle = ledger(true, 100_000_000).with_script(|method, _, body| {
                (method == "getTransaction").then(|| {
                    serde_json::json!({
                        "status": "NOT_FOUND",
                        "txHash": body["params"]["hash"],
                        "latestLedger": 2000,
                        "oldestLedger": 1
                    })
                })
            });
            let fixture = Spec::new("claim-primary-observation")
                .primary(ledger(true, 100_000_000))
                .oracle(oracle)
                .rules(vec![claim_rule("allow", "")])
                .build()
                .await;
            let result = run(&fixture, &mainnet_args(&fixture)).await;
            assert_eq!(result.code, 0, "{}", result.envelope);
            let tx_hash = result.envelope["data"]["tx_hash"]
                .as_str()
                .unwrap()
                .to_owned();
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1);
            let receipts = ReceiptStore::open(fixture.name).unwrap().all().unwrap();
            assert_eq!(receipts.len(), 1);
            assert_eq!(receipts[0].status, ReceiptStatus::Pending);
            assert_eq!(receipts[0].ledger, None);
            assert!(receipts[0].submitted);
            assert_eq!(receipts[0].tx_hash, tx_hash);
            assert_eq!(receipts[0].sequence, crate::test_rpc::ACCOUNT_SEQUENCE + 1);
            assert!(receipts[0].unsigned_envelope_sha256.is_some());
            assert_eq!(
                fixture.window_body()["operations"]["records"][0]["state"],
                "sent_outcome_unknown"
            );
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn cli_unresolved_pair_refuses_before_signing() {
            let primary = ledger(true, 100_000_000);
            let oracle = ledger(true, 100_000_000).with_script(|method, _, body| {
                (method == "getTransaction").then(|| {
                    serde_json::json!({
                        "status": "NOT_FOUND",
                        "txHash": body["params"]["hash"],
                        "latestLedger": 2000,
                        "oldestLedger": 1
                    })
                })
            });
            let fixture = Spec::new("claim-unresolved-pair")
                .primary(primary.clone())
                .oracle(oracle)
                .rules(vec![claim_rule("allow", "")])
                .build()
                .await;
            let base_ms = now() + crate::common::mainnet_write_fixture::CLOCK_LEAD_MS;
            let clock = stellar_agent_network::clock::set_now_ms_for_test(base_ms);
            let first = run(&fixture, &mainnet_args(&fixture)).await;
            assert_eq!(first.code, 0, "{}", first.envelope);
            let a_tx_hash = first.envelope["data"]["tx_hash"]
                .as_str()
                .unwrap()
                .to_owned();
            primary.advance_sequence(&agent(), -1);
            clock.set(base_ms + 5_000);
            let signers_before = signer_resolutions_on_this_thread();

            let mut second = mainnet_args(&fixture);
            second.fee = Some("101".to_owned());
            let refused = run(&fixture, &second).await;
            assert_eq!(refused.code, 1, "{}", refused.envelope);
            assert_eq!(
                refused.code(),
                "submission.tx_already_submitted",
                "{}",
                refused.envelope
            );
            assert_eq!(
                refused.envelope["error"]["details"]["tx_hash"], a_tx_hash,
                "{}",
                refused.envelope
            );
            assert!(
                refused.envelope["error"]["details"]
                    .get("envelope_hash")
                    .is_none()
            );
            assert!(
                refused.envelope["error"]["details"]
                    .get("earliest_retry_ms")
                    .is_none()
            );
            assert!(
                refused.envelope["error"]["details"]["recovery"]
                    .get("earliest_retry_ms")
                    .is_none()
            );
            assert_eq!(
                refused.envelope["error"]["details"]["recovery"]["retry_time_unavailable"],
                "MissingBound"
            );
            assert_eq!(signer_resolutions_on_this_thread(), signers_before);
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
        }

        /// A real browser listener gates the signer, authorization, and submission.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn direct_mainnet_confirmation_requires_uv_before_signing() {
            for (name, flags, verdict) in [
                ("claim-browser-no-uv", 1, "allow"),
                ("claim-browser-uv", 5, "allow"),
                ("claim-browser-required-no-uv", 1, "require_approval"),
                ("claim-browser-required-uv", 5, "require_approval"),
            ] {
                let mut fixture = spec(name)
                    .rules(vec![claim_rule(verdict, "")])
                    .build()
                    .await;
                fixture.present_in_browser(flags);
                let before = signer_resolutions_on_this_thread();
                let result = run(&fixture, &mainnet_args(&fixture)).await;
                if verdict == "require_approval" && flags == 1 {
                    assert_eq!(
                        result.code(),
                        "approval.presence_invalid",
                        "{}",
                        result.envelope
                    );
                    assert!(records(&fixture).is_empty());
                    assert!(fixture.sent_envelopes().await.is_empty());
                    assert!(fixture.audit_rows("approval_attested").is_empty());
                    assert_eq!(signer_resolutions_on_this_thread(), before);
                } else {
                    assert_eq!(result.code, 0, "{}", result.envelope);
                    assert_eq!(fixture.sent_envelopes().await.len(), 1);
                    assert_eq!(signer_resolutions_on_this_thread(), before + 1);
                    crate::common::mainnet_authority_tests::assert_authorized(
                        &fixture,
                        verdict == "require_approval",
                        0,
                    )
                    .await;
                }
            }
        }

        fn now() -> u64 {
            stellar_agent_core::timefmt::now_unix_ms().unwrap()
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn claim_witness_binding_preserves_policy_and_consent() {
            for required in [false, true] {
                for changed in [false, true] {
                    let fixture = spec("claim-policy-witness")
                        .rules(vec![claim_rule(
                            if required {
                                "require_approval"
                            } else {
                                "allow"
                            },
                            "",
                        )])
                        .primary(ledger(true, if changed { 200 } else { 100 }))
                        .oracle(ledger(true, 100))
                        .build()
                        .await;
                    let args = mainnet_args(&fixture);
                    let signs = stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
                    let result = run(&fixture, &args).await;
                    if changed {
                        assert_eq!(
                            result.code(),
                            "simulation.divergence",
                            "{}",
                            result.envelope
                        );
                        assert_eq!(stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(), signs);
                        assert!(fixture.sent_envelopes().await.is_empty());
                        assert!(fixture.pending_entries().is_empty());
                        assert!(fixture.summaries().is_empty());
                    } else {
                        assert_eq!(result.code, 0, "{}", result.envelope);
                        let ceremonies = fixture.ceremonies().len();
                        let replay = run(&fixture, &args).await;
                        assert_eq!(replay.code, 1, "{}", replay.envelope);
                        assert_eq!(replay.envelope["ok"], true, "{}", replay.envelope);
                        assert_eq!(
                            replay.envelope["data"]["status"], "replayed",
                            "{}",
                            replay.envelope
                        );
                        assert_eq!(
                            replay.envelope["data"]["operation"]["state"], "sent_outcome_unknown",
                            "{}",
                            replay.envelope
                        );
                        assert_eq!(
                            replay.envelope["data"]["next"], "wait",
                            "{}",
                            replay.envelope
                        );
                        assert_eq!(fixture.ceremonies().len(), ceremonies);
                        assert_eq!(stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(), signs + 1);
                        assert_eq!(fixture.sent_envelopes().await.len(), 1);
                    }
                    if !required {
                        fixture.assert_no_consent_ceremony();
                    }
                }
            }
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn cli_resumed_claim_equivocating_primary_never_signs() {
            use serde_json::json;
            use std::sync::{Arc, Mutex};
            let trace = Arc::new(Mutex::new(Vec::new()));
            let observed = Arc::clone(&trace);
            let (key, _) = claimable_entry_with(&agent(), 100);
            let primary = ledger(true, 100).with_script(move |method, _, body| {
                if method != "getLedgerEntries"
                    || !body["params"]["keys"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(key))
                {
                    return None;
                }
                let mut trace = observed.lock().unwrap();
                let amount = if trace.len() == 1 { 100 } else { 200 };
                trace.push(amount);
                let (_, entry) = claimable_entry_with(&agent(), amount);
                Some(json!({"entries": [{"key": key, "xdr": entry,
                    "lastModifiedLedgerSeq": 1000}], "latestLedger": 1001}))
            });
            let fixture = spec("claim-equivocating-primary")
                .primary(primary)
                .oracle(ledger(true, 100))
                .build()
                .await;
            let args = mainnet_args(&fixture);
            let signs =
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
            let first = run(&fixture, &args).await;
            let second = run(&fixture, &args).await;
            assert_eq!(first.code(), "simulation.divergence", "{}", first.envelope);
            assert_eq!(
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(),
                signs,
                "no signature for an equivocating primary; reads {:?}; retry {}",
                trace.lock().unwrap(),
                second.envelope
            );
            assert!(fixture.sent_envelopes().await.is_empty());
            assert_eq!(*trace.lock().unwrap(), vec![200, 100, 200]);
            assert_eq!(
                second.code(),
                "simulation.divergence",
                "{}",
                second.envelope
            );
        }

        fn records(fixture: &MainnetFixture) -> Vec<Value> {
            if !fixture.window_path().exists() {
                return Vec::new();
            }
            fixture.window_body()["authorizations"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        }

        #[test]
        #[serial_test::serial]
        fn cli_claim_concurrent_different_digest_keeps_business_id_conflict() {
            use crate::common::business_entry::{ClassicStart, bind_envelope, classic_start};
            use stellar_agent_core::approval::{IntentAsset, IntentPayload, MemoFact};
            use stellar_agent_network::fees::ClassicFeeChoice;
            use stellar_agent_network::operation_entry::{
                IdentityFacts, IntentBaseFacts, classic_intent, intent_envelope,
            };
            use stellar_agent_network::policy_state::{BusinessId, OperationKind, OperationTool};
            let (fixture, context, original) =
                crate::common::mainnet_confirm::tests::confirmation_fixture("claim-racing-winner");
            let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
                &original,
                "stellar_pay_commit",
            )
            .unwrap();
            let source = args["source"].as_str().unwrap();
            let policy = fixture.current_policy();
            let payload = |amount| IntentPayload::Claim {
                balance_id: format!("00000000{}", "ab".repeat(32)),
                claimant: source.into(),
                asset: IntentAsset::Native,
                amount_stroops: amount,
            };
            let id = BusinessId::parse("claim-racing-winner").unwrap();
            let start = || match classic_start(
                &context,
                &policy,
                id.clone(),
                source,
                ClassicFeeChoice::Explicit(100),
                &stellar_xdr::Memo::None,
                IdentityFacts::Intent(payload(10)),
            )
            .unwrap()
            {
                ClassicStart::Proceed(op) => op,
                _ => panic!("fresh lookup"),
            };
            let first = start();
            let stale = start();
            let intent = classic_intent(
                IntentBaseFacts::new(
                    context.profile(),
                    source,
                    &policy,
                    ClassicFeeChoice::Explicit(100),
                    MemoFact::None,
                ),
                payload(10),
            )
            .unwrap();
            let envelope = intent_envelope(
                &intent,
                context.network_passphrase(),
                41,
                100,
                now() / 1000 + 90,
            )
            .unwrap();
            let winner = bind_envelope(
                &context,
                &policy,
                first,
                OperationTool::CliClaim,
                OperationKind::Claim,
                &envelope,
                payload(10),
                crate::commands::policy_engine::MainnetVerdict::Allow,
            )
            .unwrap();
            let store = stellar_agent_network::policy_state::PersistedWindowStore::for_profile(
                fixture.name(),
            );
            let before = std::fs::read(store.path()).unwrap();
            let signs =
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
            let error = bind_envelope(
                &context,
                &policy,
                stale,
                OperationTool::CliClaim,
                OperationKind::Claim,
                &envelope,
                payload(20),
                crate::commands::policy_engine::MainnetVerdict::Allow,
            )
            .unwrap_err();
            assert_eq!(error.code(), "operation.business_id_conflict");
            assert_eq!(std::fs::read(store.path()).unwrap(), before);
            assert!(matches!(
                winner,
                crate::common::business_entry::BoundEnvelope::Sign(_)
            ));
            assert_eq!(
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(),
                signs
            );
        }

        async fn retained_claim_mismatch(standalone: u8) {
            use stellar_agent_core::error::{ApprovalFailure, WalletError};
            let mut fixture = spec("retained-claim-value").build().await;
            let args = mainnet_args(&fixture);
            fixture.present_with(|_: &crate::common::mainnet_presence::driver::Ceremony| {
                Err(WalletError::Approval(ApprovalFailure::PresenceCanceled))
            });
            let first = run(&fixture, &args).await;
            assert_eq!(
                first.code(),
                "approval.presence_canceled",
                "{}",
                first.envelope
            );
            let entry = fixture.pending_entries().pop().unwrap();
            for server in [&fixture.primary, &fixture.oracle] {
                wiremock::Mock::given(wiremock::matchers::method("POST"))
                    .respond_with(ledger(true, 200_000_000))
                    .with_priority(1)
                    .mount(server)
                    .await;
            }
            fixture.present_with(crate::common::mainnet_presence::driver::fixture_credential());
            if standalone != 0 {
                let oracle_calls = fixture.oracle_methods().await.len();
                if standalone == 2 {
                    inbox_claim_consent(&fixture, &entry.approval_nonce).await;
                } else {
                    let code = crate::commands::approve::run::run(
                        crate::commands::approve::run::RunArgs {
                            id: Some(entry.approval_nonce),
                            profile: Some(fixture.name.into()),
                            yes: false,
                            open_by_operator: false,
                        },
                    )
                    .await;
                    assert_eq!(code, 0);
                }
                assert_eq!(
                    fixture.oracle_methods().await.len(),
                    oracle_calls,
                    "standalone consent reads no witness"
                );
                assert!(
                    fixture
                        .summaries()
                        .last()
                        .unwrap()
                        .contains("Amount (ledger entry): 100000000 stroops")
                );
            }
            let original = fixture.window_body()["operations"]["records"].clone();
            let approvals = fixture.pending_entries();
            let summaries = fixture.summaries().len();
            let signs =
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
            let retried = run(&fixture, &args).await;
            assert_eq!(
                retried.code(),
                "simulation.divergence",
                "{}",
                retried.envelope
            );
            assert_eq!(fixture.window_body()["operations"]["records"], original);
            assert_eq!(fixture.pending_entries(), approvals);
            assert_eq!(fixture.summaries().len(), summaries);
            assert_eq!(
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(),
                signs
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn resumed_claim_requires_witnessed_intent_equality() {
            retained_claim_mismatch(0).await;
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn resumed_canonical_claim_policy_uses_the_higher_selected_fee() {
            let mut fixture = spec("claim-resume-policy-fee")
                .profile_fee_cap(Some(200))
                .rules(vec![claim_rule(
                    "require_approval",
                    &minimum_reserve(BALANCE - RESERVE - 150),
                )])
                .build()
                .await;
            let mut args = mainnet_args(&fixture);
            args.fee = None;
            fixture.present_with(|_: &crate::common::mainnet_presence::driver::Ceremony| {
                Err(stellar_agent_core::WalletError::Approval(
                    stellar_agent_core::error::ApprovalFailure::PresenceCanceled,
                ))
            });
            let first = run(&fixture, &args).await;
            assert_eq!(
                first.code(),
                "approval.presence_canceled",
                "{}",
                first.envelope
            );
            let original = fixture.window_body()["operations"]["records"].clone();
            let approvals = fixture.pending_entries();
            let oracle = fixture.oracle_methods().await.len();
            let signs =
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
            args.fee = Some("200".into());
            let second = run(&fixture, &args).await;
            assert_eq!(
                second.code(),
                "policy.deny.minimum_reserve_breached",
                "{}",
                second.envelope
            );
            assert_eq!(fixture.oracle_methods().await.len(), oracle);
            assert_eq!(fixture.pending_entries(), approvals);
            assert_eq!(fixture.window_body()["operations"]["records"], original);
            assert_eq!(
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(),
                signs
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn standalone_approve_claim_checks_stored_facts_before_signing() {
            retained_claim_mismatch(1).await;
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn standalone_inbox_claim_checks_stored_facts_before_signing() {
            retained_claim_mismatch(2).await;
        }

        async fn inbox_claim_consent(fixture: &MainnetFixture, nonce: &str) {
            use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
            use stellar_agent_approval_ui::{
                DecisionContext, ServeConfig, presence::test_support::PresenceClient,
            };
            use stellar_agent_core::approval::{ApprovalContext, MainnetApprovalAuthority};
            let profile = fixture.profile();
            let audit = crate::commands::submission_record::accounting_audit_writer(
                &profile,
                fixture.name,
                crate::common::profile_access::ProfileOrigin::Persisted,
            )
            .unwrap();
            let context = DecisionContext::new(
                ApprovalContext::from_profile(fixture.name, &profile),
                fixture.approval_store_path(),
                profile.attestation_key_id.clone(),
                stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
                    fixture.name,
                    &profile,
                ),
                audit,
                None,
            )
            .with_mainnet_authority(MainnetApprovalAuthority::for_profile(fixture.name).unwrap());
            let context =
                crate::commands::approve::serve::tests::canonical_tests::durable_claim_context(
                    context,
                    fixture.name,
                    &profile,
                );
            let (sender, _receiver) = tokio::sync::mpsc::unbounded_channel();
            let handle = stellar_agent_approval_ui::start_serve(ServeConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                context,
                sender,
                false,
            ))
            .await
            .unwrap();
            let browser = PresenceClient::connect_inbox(&handle.bootstrap_url(), nonce)
                .await
                .unwrap();
            assert!(
                browser
                    .html()
                    .contains("<dt>Amount (stroops, ledger entry)</dt><dd>100000000</dd>")
            );
            assert!(
                browser
                    .html()
                    .contains("<dt>Asset (ledger entry)</dt><dd>XLM</dd>")
            );
            assert!(browser.html().contains(&format!(
                "<dt>Claimant (selected source in ledger entry)</dt><dd>{}</dd>",
                fixture.agent.g
            )));
            assert!(!browser.html().contains("second endpoint"));
            let options = browser.challenge().await.unwrap().json();
            let challenge = URL_SAFE_NO_PAD
                .decode(options["challenge"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let assertion = stellar_agent_test_support::webauthn::fixture_authenticator().assert(
                challenge,
                &browser.origin(),
                stellar_agent_core::approval::presence::MAINNET_APPROVAL_RP_ID,
                5,
                7,
            );
            let posted = serde_json::json!({"request_id": options["request_id"], "credential_id_b64url": URL_SAFE_NO_PAD.encode(assertion.credential_id), "authenticator_data_b64url": URL_SAFE_NO_PAD.encode(assertion.authenticator_data), "client_data_json_b64url": URL_SAFE_NO_PAD.encode(assertion.client_data_json), "signature_der_b64url": URL_SAFE_NO_PAD.encode(assertion.signature_der)});
            assert_eq!(
                browser.post("assertion", &posted).await.unwrap().status,
                200
            );
            handle.shutdown().await.unwrap();
            let store = stellar_agent_core::approval::PendingApprovalStore::open(
                fixture.approval_store_path(),
            )
            .unwrap();
            assert!(store.get(nonce).unwrap().attestation_blob_b64.is_some());
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn claim_payload_is_created_only_from_witnessed_record() {
            use std::sync::{Arc, Mutex};
            use stellar_xdr::ReadXdr as _;
            for issued in [false, true] {
                let observed_ledger = || {
                    if issued {
                        let (key, xdr) = claimable_entry_with(&agent(), 100_000_000);
                        let mut data =
                            stellar_xdr::LedgerEntryData::from_xdr_base64(&xdr, Limits::none())
                                .unwrap();
                        let stellar_xdr::LedgerEntryData::ClaimableBalance(entry) = &mut data
                        else {
                            unreachable!()
                        };
                        entry.asset = stellar_xdr::Asset::CreditAlphanum4(stellar_xdr::AlphaNum4 {
                            asset_code: stellar_xdr::AssetCode4(*b"USD\0"),
                            issuer: g_to_account_id(ISSUER),
                        });
                        let (line_key, line) = crate::test_rpc::trustline_xdr(
                            &agent(),
                            "USD",
                            ISSUER,
                            0,
                            10_000_000_000,
                            1,
                        );
                        ClassicRpc::mainnet(&[&agent(), DESTINATION, ISSUER])
                            .with_entry(key, data.to_xdr_base64(Limits::none()).unwrap())
                            .with_entry(line_key, line)
                    } else {
                        ledger(true, 100_000_000)
                    }
                };
                let observations = Arc::new(Mutex::new(Vec::new()));
                let seen = Arc::clone(&observations);
                let oracle = observed_ledger().with_script(move |method, _, _| {
                    if method == "getLedgerEntries" {
                        let store =
                            stellar_agent_network::policy_state::PersistedWindowStore::for_profile(
                                "claim-stage-order",
                            );
                        let staged = match std::fs::read(store.path()) {
                            Ok(state) => {
                                String::from_utf8_lossy(&state).contains("claim-stage-order-id")
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                            Err(error) => panic!("window read: {error}"),
                        };
                        seen.lock().unwrap().push(staged);
                    }
                    None
                });
                let fixture = spec("claim-stage-order")
                    .primary(observed_ledger())
                    .oracle(oracle)
                    .build()
                    .await;
                let mut args = mainnet_args(&fixture);
                args.business_id = Some("claim-stage-order-id".into());
                let result = run(&fixture, &args).await;
                assert_eq!(result.code, 0, "{}", result.envelope);
                assert_eq!(observations.lock().unwrap().first(), Some(&false));
                assert_eq!(fixture.sent_envelopes().await.len(), 1);
                let summaries = fixture.summaries();
                assert!(summaries[0].contains("Amount (ledger entry): 100000000 stroops"));
                assert!(summaries[0].contains(if issued {
                    "Asset (ledger entry): USD"
                } else {
                    "Asset (ledger entry): XLM"
                }));
                if issued {
                    assert!(summaries[0].contains(ISSUER));
                }
                assert!(summaries[0].contains(&format!(
                    "Claimant (selected source in ledger entry): {}",
                    agent()
                )));
            }
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn claim_build_rejects_noncanonical_asset_before_trustline_or_witness() {
            use stellar_xdr::{
                AlphaNum4, AlphaNum12, Asset, AssetCode4, AssetCode12, LedgerEntryData, LedgerKey,
                Limits, ReadXdr as _, WriteXdr as _,
            };
            for code in [
                b"USDC\0\0\0\0\0\0\0\0".to_vec(),
                vec![255; 4],
                vec![0; 4],
                b"A\0B\0".to_vec(),
                b"US$!".to_vec(),
            ] {
                let (key, raw) = claimable_entry_with(&agent(), 100);
                let mut data = LedgerEntryData::from_xdr_base64(&raw, Limits::none()).unwrap();
                let LedgerEntryData::ClaimableBalance(entry) = &mut data else {
                    unreachable!()
                };
                let stellar_xdr::Claimant::ClaimantTypeV0(claimant) = &entry.claimants[0];
                let issuer = claimant.destination.clone();
                entry.asset = if code.len() == 4 {
                    Asset::CreditAlphanum4(AlphaNum4 {
                        asset_code: AssetCode4(code.try_into().unwrap()),
                        issuer,
                    })
                } else {
                    Asset::CreditAlphanum12(AlphaNum12 {
                        asset_code: AssetCode12(code.try_into().unwrap()),
                        issuer,
                    })
                };
                let primary = ClassicRpc::mainnet(&[&agent(), DESTINATION, ISSUER])
                    .with_entry(key, data.to_xdr_base64(Limits::none()).unwrap());
                let fixture = spec("claim-invalid-asset").primary(primary).build().await;
                let signs =
                    stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(
                    );
                let result = run(&fixture, &mainnet_args(&fixture)).await;
                assert_eq!(
                    result.code(),
                    "protocol.xdr_codec_failed",
                    "{}",
                    result.envelope
                );
                assert!(
                    result.envelope["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("the claimable balance asset is not canonical"),
                    "{}",
                    result.envelope
                );
                assert!(fixture.summaries().is_empty());
                assert!(fixture.pending_entries().is_empty());
                assert!(fixture.oracle_methods().await.is_empty());
                for request in fixture.primary.received_requests().await.unwrap() {
                    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                    if let Some(keys) = body["params"]["keys"].as_array() {
                        assert!(keys.iter().all(|key| {
                            !matches!(
                                LedgerKey::from_xdr_base64(key.as_str().unwrap(), Limits::none())
                                    .unwrap(),
                                LedgerKey::Trustline(_)
                            )
                        }));
                    }
                }
                assert_eq!(
                    stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(
                    ),
                    signs
                );
                assert!(fixture.sent_envelopes().await.is_empty());
            }
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn resumed_cli_envelope_checks_stored_cap_and_witness_before_binding() {
            resumed_envelope_order(false).await;
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn resumed_cli_envelope_caps_stored_fee_before_witness_or_binding() {
            resumed_envelope_order(true).await;
        }

        async fn resumed_envelope_order(refuse_cap: bool) {
            use std::sync::{Arc, Mutex, atomic::Ordering};
            use stellar_agent_core::approval::{IntentAsset, IntentPayload, MemoFact};
            use stellar_agent_network::operation_entry::{
                self, IdentityFacts, IntentBaseFacts, Preparation,
            };
            use stellar_agent_network::policy_state::{
                BusinessId, OperationRecorder, PersistedWindowStore,
            };
            let calls = crate::common::business_entry::BIND_CALLS.with(Arc::clone);
            let before = calls.load(Ordering::SeqCst);
            let observations = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&observations);
            let fixture = spec("claim-envelope-witness-order")
                .profile_fee_cap(Some(if refuse_cap { 150 } else { 1000 }))
                .oracle(ledger(true, 100_000_000).with_script(move |method, _, _| {
                    if method == "getLedgerEntries" {
                        seen.lock().unwrap().push(calls.load(Ordering::SeqCst));
                    }
                    None
                }))
                .build()
                .await;
            let mut args = mainnet_args(&fixture);
            let built_fee = if refuse_cap { 100 } else { 200 };
            args.fee = Some(built_fee.to_string());
            let profile = fixture.profile();
            let context = crate::common::mainnet_write::mainnet_context(
                &profile,
                &stellar_agent_core::profile::name::resolve_profile_name(Some(fixture.name)),
                stellar_agent_network::MainnetEndpointFlags::default(),
            )
            .unwrap();
            let policy = crate::commands::policy_engine::load_mainnet_policy_engine(
                "claim",
                "policy.engine_unavailable",
                &context,
                stellar_agent_core::profile::name::ProfileNameSource::Flag,
                &crate::common::mainnet_write::mainnet_profiles_dir().unwrap(),
            )
            .unwrap();
            let balance_id = BalanceId::parse(&args.balance_id).unwrap().to_hex72();
            let base = IntentBaseFacts::new(
                &profile,
                &args.source,
                &policy.verified,
                stellar_agent_network::fees::ClassicFeeChoice::Explicit(built_fee),
                MemoFact::None,
            );
            let identity = operation_entry::operation_identity(
                base.clone(),
                IdentityFacts::Claim {
                    balance_id: balance_id.clone(),
                    claimant: args.source.clone(),
                },
            )
            .unwrap();
            let intent = operation_entry::classic_intent(
                base,
                IntentPayload::Claim {
                    balance_id,
                    claimant: args.source.clone(),
                    asset: IntentAsset::Native,
                    amount_stroops: 100_000_000,
                },
            )
            .unwrap();
            let stored = operation_entry::intent_envelope(
                &intent,
                profile.chain_id.network_passphrase(),
                crate::test_rpc::ACCOUNT_SEQUENCE,
                if refuse_cap { 200 } else { 100 },
                now() / 1000 + 90,
            )
            .unwrap();
            {
                let writer = crate::commands::submission_record::accounting_audit_writer(
                    &profile,
                    fixture.name,
                    crate::common::profile_access::ProfileOrigin::Persisted,
                )
                .unwrap();
                let mut writer = writer.lock().unwrap();
                Preparation::Envelope(identity)
                    .open(
                        &mut OperationRecorder::new(
                            &PersistedWindowStore::for_profile(fixture.name),
                            &profile,
                            &mut *writer,
                            "claim-fixture",
                        ),
                        BusinessId::parse(args.business_id.as_deref().unwrap()).unwrap(),
                        OperationTool::CliClaim,
                        OperationKind::Claim,
                        &stored,
                    )
                    .unwrap();
            }
            let result = run(&fixture, &args).await;
            let observed = observations.lock().unwrap().clone();
            if refuse_cap {
                assert_eq!(
                    result.code(),
                    "fees.percentile_exceeds_cap",
                    "{}",
                    result.envelope
                );
                assert!(observed.is_empty());
                assert_eq!(
                    crate::common::business_entry::BIND_CALLS
                        .with(|calls| calls.load(Ordering::SeqCst)),
                    before
                );
                assert!(fixture.pending_entries().is_empty());
                assert!(fixture.sent_envelopes().await.is_empty());
                return;
            }
            assert!(
                !observed.is_empty(),
                "the oracle compares the stored envelope: {}",
                result.envelope
            );
            assert!(
                observed.iter().all(|count| *count == before),
                "the witness precedes signing binding: {observed:?}; before {before}"
            );
            assert_eq!(result.code, 0, "{}", result.envelope);
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
        }

        async fn assert_refused_before_confirmation(
            fixture: &MainnetFixture,
            run: &Run,
            code: &str,
        ) {
            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.code(), code, "{}", run.envelope);
            assert!(records(fixture).is_empty(), "no authorization record");
            assert!(
                fixture.pending_entries().is_empty(),
                "no confirmation entry"
            );
            assert!(fixture.sent_envelopes().await.is_empty(), "nothing is sent");
        }

        /// The build checks identity and readiness before reconciliation, then
        /// readiness again after the local steps, before reading the claim entry.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_endpoint_checks_precede_the_claim_entry_read() {
            let fixture = Spec::new("mainnet-claim-readiness-order")
                .primary(ledger(true, 100_000_000))
                .oracle(ledger(true, 100_000_000))
                .build()
                .await;

            let _run = run(&fixture, &mainnet_args(&fixture)).await;

            let methods = fixture.primary_methods().await;
            assert_eq!(
                methods.get(..6),
                Some(
                    [
                        "getNetwork",
                        "getHealth",
                        "getLedgers",
                        "getHealth",
                        "getLedgers",
                        "getLedgerEntries"
                    ]
                    .map(str::to_owned)
                    .as_slice()
                ),
                "identity, two readiness checks, then the claim entry read: {methods:?}"
            );
        }

        /// Operational check: a primary whose latest ledger closed beyond the
        /// readiness bound refuses with `network.endpoint_not_ready` before
        /// any account read, before the summary is shown and before an entry
        /// is parked.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_stale_endpoint_refuses_before_the_claim_entry_read() {
            let primary = ledger(true, 100_000_000);
            let fixture = Spec::new("mainnet-claim-readiness-stale")
                .primary(primary.clone())
                .oracle(ledger(true, 100_000_000))
                .build()
                .await;
            primary.close_ledgers_ago(120);

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "network.endpoint_not_ready").await;
            assert!(
                run.envelope["error"]["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("claim.wallet_error: "),
                "{}",
                run.envelope
            );
            assert_eq!(
                fixture.primary_methods().await,
                ["getNetwork", "getHealth", "getLedgers"],
                "a stale endpoint answers no account read"
            );
            fixture.assert_no_consent_ceremony();
        }

        /// A primary client the pipeline cannot build refuses with the
        /// wallet error's own code and message, without the
        /// `claim.wallet_error: ` prefix the endpoint checks carry, before any
        /// request and before the summary is shown.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_primary_client_construction_failure_keeps_the_wallet_envelope() {
            use crate::common::mainnet_write_fixture::{ORACLE_HOST, PRIMARY_HOST};
            const REFUSED_TRANSPORT: &str = "https://archive example.com/rpc";
            let fixture = spec("mainnet-claim-client-construction").build().await;
            let oracle = fixture.oracle.uri();
            let _routes = crate::common::mainnet_write::set_test_routes(&[
                (PRIMARY_HOST, REFUSED_TRANSPORT),
                (ORACLE_HOST, oracle.as_str()),
            ]);
            let expected = NetworkContext::from_profile(&fixture.profile())
                .with_test_transport_routes(&[(PRIMARY_HOST, REFUSED_TRANSPORT)])
                .primary_client()
                .err()
                .expect("the refused transport fails construction");

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "network.rpc_unreachable").await;
            assert_eq!(
                run.envelope["error"]["code"],
                expected.code(),
                "{}",
                run.envelope
            );
            assert_eq!(
                run.envelope["error"]["message"],
                expected.message(),
                "{}",
                run.envelope
            );
            assert!(fixture.primary_methods().await.is_empty());
            fixture.assert_no_consent_ceremony();
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_keychain_wait_between_checks_gets_a_fresh_readiness_budget() {
            use crate::common::mainnet_write_fixture::SlowKeychain;

            let delay = SlowKeychain::default();
            let budget = std::time::Duration::from_millis(500);
            let name = "mainnet-claim-slow-keychain";
            let fixture = spec(name)
                .keyring_read_hooks(delay.hooks(name, budget * 2))
                .primary(delay.on(ledger(true, 100_000_000)))
                .build()
                .await;
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(budget);

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            delay.assert_between_checks(budget);
            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(fixture.summaries().len(), 1, "consent is reached");
            assert_eq!(
                &fixture.primary_methods().await[..7],
                [
                    "getNetwork",
                    "getHealth",
                    "getLedgers",
                    "getHealth",
                    "getLedgers",
                    "getLedgerEntries",
                    "getLedgerEntries",
                ],
                "the balance and account reads follow the fresh check"
            );
            let state = fixture.window_body();
            assert_eq!(
                state["last_observation"]["ledger"], 2000,
                "the submission records the fresh check's ledger"
            );
            assert_eq!(
                state["operations"]["records"][0]["attempts"][0]["pre_exposure_ledger"], 2000,
                "the exposure bound starts from the fresh check's ledger"
            );
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_failed_second_readiness_check_refuses_before_the_account_read() {
            let primary = ledger(true, 100_000_000).with_script(|method, index, _| {
                (method == "getHealth" && index == 1)
                    .then(|| serde_json::json!({"status": "unhealthy"}))
            });
            let fixture = spec("mainnet-claim-second-check-fails")
                .primary(primary)
                .build()
                .await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "network.endpoint_not_ready").await;
            assert_eq!(
                fixture.primary_methods().await,
                ["getNetwork", "getHealth", "getLedgers", "getHealth"]
            );
            fixture.assert_no_consent_ceremony();
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_account_read_past_the_readiness_deadline_refuses_before_the_summary() {
            let primary = ledger(true, 100_000_000);
            let fixture = spec("mainnet-claim-slow-account")
                .primary(primary.clone())
                .build()
                .await;
            let budget = std::time::Duration::from_millis(500);
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(budget);
            let answer_delay = budget * 4;
            primary.stall_after("getLedgerEntries", 1, answer_delay);

            let started = std::time::Instant::now();
            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert!(started.elapsed() >= budget);
            assert!(started.elapsed() < answer_delay);
            assert_refused_before_confirmation(&fixture, &run, "network.endpoint_not_ready").await;
            assert!(
                run.envelope["error"]["message"]
                    .as_str()
                    .unwrap()
                    .ends_with("account read exceeded the readiness deadline"),
                "{}",
                run.envelope
            );
            assert_eq!(
                fixture.primary_methods().await,
                [
                    "getNetwork",
                    "getHealth",
                    "getLedgers",
                    "getHealth",
                    "getLedgers",
                    "getLedgerEntries",
                    "getLedgerEntries",
                ]
            );
            fixture.assert_no_consent_ceremony();
        }

        /// Signer choice: `--secret-env` on a mainnet profile refuses with
        /// `validation.mainnet_secret_env_refused` before anything else
        /// runs, with the variable set: no request, no keyring
        /// initialization, no seed read, no signer, no pending entry, no
        /// authorization record and no audit row.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_secret_env_refuses_before_any_request() {
            let fixture = spec("mainnet-claim-secret-env").build().await;
            assert!(
                std::env::var_os(AGENT_VAR).is_some(),
                "the seed is exported"
            );
            let mut args = mainnet_args(&fixture);
            args.secret_env = Some(AGENT_VAR.to_owned());
            let audit_rows = fixture.audit_row_count();
            let resolutions = signer_resolutions_on_this_thread();

            let run = run(&fixture, &args).await;

            assert_refused_before_confirmation(
                &fixture,
                &run,
                "validation.mainnet_secret_env_refused",
            )
            .await;
            let message = run.envelope["error"]["message"].as_str().unwrap();
            assert!(!message.contains(AGENT_VAR), "{message}");
            assert!(fixture.primary_methods().await.is_empty());
            assert!(fixture.oracle_methods().await.is_empty());
            assert_eq!(fixture.initializer_calls(), 0);
            assert_eq!(signer_resolutions_on_this_thread(), resolutions);
            assert_eq!(fixture.audit_row_count(), audit_rows);
            fixture.assert_no_consent_ceremony();
        }

        /// Signer choice: no signer flag signs with the enrolled seed in the
        /// keyring. With the agent's seed variable removed from the
        /// environment, the claim is sent once, signed by the agent, so the
        /// seed came from the keyring. The submit call receives the keyring
        /// signer kind, and the run resolves one signer, the mainnet signer,
        /// and runs no environment ceremony.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_mainnet_claim_without_a_signer_flag_signs_with_the_keyring() {
            let fixture = spec("mainnet-claim-keyring").build().await;
            let args = mainnet_args(&fixture);
            assert!(args.secret_env.is_none() && !args.sign_with_ledger);
            fixture.remove_agent_seed_variable();
            assert!(std::env::var_os(AGENT_VAR).is_none());
            let resolutions = signer_resolutions_on_this_thread();
            let kinds = submission_kinds_on_this_thread().len();

            let run = run(&fixture, &args).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1);
            fixture.assert_signed_by_agent(&sent[0]);
            assert_eq!(
                submission_kinds_on_this_thread()[kinds..],
                [stellar_agent_network::SubmissionSignerKind::Keyring]
            );
            assert_eq!(
                signer_resolutions_on_this_thread(),
                resolutions + 1,
                "one mainnet signer and no environment ceremony"
            );
        }

        /// Accept: the claim is witnessed through the routed oracle, sent
        /// once with the enrolled key's signature, and settles its
        /// authorization and its confirmation entry.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_claim() {
            let fixture = spec("mainnet-claim-accept").build().await;

            let built_at_ms = stellar_agent_network::clock::now_ms().unwrap() + CLOCK_LEAD_MS;
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(built_at_ms);
            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1);
            fixture.assert_signed_by_agent(&sent[0]);
            crate::common::mainnet_write_fixture::assert_deadline_bound(&sent[0], built_at_ms);
            assert_eq!(
                run.envelope["data"]["envelope_xdr"], sent[0],
                "{}",
                run.envelope
            );
            assert_eq!(run.envelope["data"]["ledger"], 1005, "{}", run.envelope);
            assert!(!fixture.oracle_methods().await.is_empty());
            assert!(fixture.open_authorizations(now()).is_empty());
            assert!(invalidations_on_this_thread().is_empty());
            crate::common::mainnet_authority_tests::assert_consumption_owed(&fixture);
        }

        /// Elapsed bound: a confirmation one second past the prepared
        /// envelope's on-chain deadline covers the stored intent, so the
        /// verb rebuilds the envelope with a deadline from the confirmation
        /// time and the Ledger signs it once; no refusal is logged and
        /// nothing is invalidated.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_claim_elapsed_rebuilds_after_consent() {
            let mut fixture = spec("mainnet-claim-elapsed").build().await;
            let clock = Rc::new(stellar_agent_network::clock::set_now_ms_for_test(
                now() + CLOCK_LEAD_MS,
            ));
            fixture.present_past_the_deadline(Rc::clone(&clock));
            let (_ledger, calls) = install_ledger_double(|| Ok(()), || Ok(()));
            let mut args = mainnet_args(&fixture);
            args.sign_with_ledger = true;
            let resolutions = signer_resolutions_on_this_thread();
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &args).await;

            let confirmed_at_ms = stellar_agent_network::clock::now_ms().unwrap();
            drop(clock);
            assert_eq!(run.code, 0, "{}", run.envelope);
            assert!(refusal_warnings(&capture, "resolve_canonical_tx_sign").is_empty());
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1, "signed once");
            crate::common::mainnet_write_fixture::assert_deadline_bound(&sent[0], confirmed_at_ms);
            assert!(invalidations_on_this_thread().is_empty());
            assert!(calls.lock().unwrap().contains(&"sign_tx_payload"));
            assert_eq!(signer_resolutions_on_this_thread(), resolutions + 1);
        }

        /// Engine kind: a Noop profile refuses at the engine check.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_noop_engine_refuses_before_the_keyring() {
            let fixture = spec("mainnet-claim-noop").noop_engine().build().await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(
                run.code(),
                "network.mainnet_write_forbidden",
                "{}",
                run.envelope
            );
            assert!(
                run.envelope["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("Noop")
            );
            assert_eq!(fixture.initializer_calls(), 0);
            assert!(fixture.primary_methods().await.is_empty());
        }

        /// Engine proofs: a signed policy without a `[mainnet]` table
        /// refuses before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_policy_without_the_mainnet_table_refuses() {
            let fixture = spec("mainnet-claim-pre-enable").pre_enable().build().await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "network.mainnet_write_forbidden")
                .await;
            let message = run.envelope["error"]["message"].as_str().unwrap();
            assert!(message.contains("[mainnet]"), "{message}");
            assert!(message.contains("profile enable-mainnet"), "{message}");
        }

        /// Enrollment: a placeholder pin refuses before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_placeholder_pin_refuses_before_the_confirmation() {
            let fixture = spec("mainnet-claim-unpinned").build().await;
            fixture.unpin_signer();

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "auth.enrolled_signer_unpinned")
                .await;
            fixture.assert_no_consent_ceremony();
        }

        /// Enrollment: a source other than the enrolled key refuses with the
        /// identity rule.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_source_other_than_the_enrolled_key_refuses() {
            let endpoint = || {
                let (key, entry) = claimable_entry_with(DESTINATION, 100_000_000);
                ClassicRpc::mainnet(&[&agent(), DESTINATION]).with_entry(key, entry)
            };
            let fixture = Spec::new("mainnet-claim-other-source")
                .primary(endpoint())
                .oracle(endpoint())
                .build()
                .await;
            let mut args = mainnet_args(&fixture);
            args.source = DESTINATION.to_owned();

            let run = run(&fixture, &args).await;

            assert_refused_before_confirmation(&fixture, &run, "auth.enrolled_identity_unusable")
                .await;
            let message = run.envelope["error"]["message"].as_str().unwrap();
            assert!(message.contains("public_key_mismatch"), "{message}");
            assert!(
                message.contains(&format!(
                    "the enrolled signer is `{}`; pass it as the source with `--source`",
                    fixture.agent.g
                )),
                "must name the enrolled signer address and `--source`: {message}"
            );
            assert!(!message.contains("--repair-identity"), "{message}");
            assert!(!message.contains("bind-signer"), "{message}");
            fixture.assert_no_consent_ceremony();
        }

        /// A Ledger key mismatch names the flag that supplies the account.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn signer_key_mismatch_names_source() {
            let fixture = spec("mainnet-claim-signer-mismatch").build().await;
            let _ledger = crate::common::mainnet_write_fixture::install_mismatched_ledger();
            let mut args = mainnet_args(&fixture);
            args.sign_with_ledger = true;

            let run = run(&fixture, &args).await;

            assert_eq!(run.code(), "auth.signer_key_mismatch", "{}", run.envelope);
            assert_eq!(
                run.envelope["error"]["message"],
                format!(
                    "signing key public key '{DESTINATION}' does not match --source '{}'. \
                     The signature was withheld and nothing was sent.",
                    fixture.agent.g
                )
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// Claim confirmation: the prompt shows the stored intent, with the
        /// amount of the witnessed balance and the fee bound; the
        /// entry the confirmation writes carries the decoded envelope, and
        /// the authorization is minted for the claim before the device opens.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_claim_confirmation_shows_the_stored_value() {
            assert_claim_confirmation().await;
        }

        pub(crate) async fn assert_claim_confirmation() {
            let fixture = spec("mainnet-claim-confirmation").build().await;
            let observed = Rc::new(std::cell::RefCell::new(Vec::new()));
            let seen = Rc::clone(&observed);
            let name = fixture.name;
            let store = fixture.approval_store_path();
            let (_ledger, calls) = install_ledger_double(
                move || {
                    let pending = stellar_agent_core::approval::open_with_retry(
                        &store,
                        stellar_agent_core::approval::DEFAULT_RETRY_ATTEMPTS,
                        stellar_agent_core::approval::DEFAULT_RETRY_BACKOFF,
                    )
                    .unwrap();
                    let entries = pending.snapshot(now());
                    drop(pending);
                    seen.borrow_mut()
                        .push((entries, open_authorizations_of(name, now())));
                    Ok(())
                },
                || Ok(()),
            );
            let mut args = mainnet_args(&fixture);
            args.sign_with_ledger = true;

            let run = run(&fixture, &args).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
            let observed = observed.borrow();
            assert_eq!(observed.len(), 1);
            let (entries, open) = &observed[0];
            assert_eq!(entries.len(), 1, "{entries:?}");
            assert_eq!(entries[0].kind_name, "ClaimSimulated");
            let stellar_agent_core::approval::view::ApprovalSummaryView::Claim {
                balance_id_strkey,
                source,
                fee_stroops,
                ..
            } = &entries[0].summary
            else {
                panic!("{:?}", entries[0].summary);
            };
            assert_eq!(*source, fixture.agent.g);
            assert_eq!(*fee_stroops, 100);
            assert_eq!(open.len(), 1, "{open:?}");
            assert_eq!(open[0].consumer, MainnetConsumer::CliClaim);
            let summaries = fixture.summaries();
            assert_eq!(summaries.len(), 1);
            assert_eq!(fixture.ceremonies().len(), 1);
            let prompt = &summaries[0];
            assert!(prompt.contains(balance_id_strkey.as_str()), "{prompt}");
            assert!(prompt.contains(&fixture.agent.g), "{prompt}");
            assert!(
                prompt.contains("Amount (ledger entry): 100000000 stroops"),
                "{prompt}"
            );
            assert!(prompt.contains("Fee at most: 500 stroops"), "{prompt}");
            assert!(prompt.contains("Asset (ledger entry): XLM"), "{prompt}");
            assert!(
                prompt.contains("Claimant (selected source in ledger entry):"),
                "{prompt}"
            );
            assert!(
                !prompt.contains("not known to the wallet before the claim"),
                "{prompt}"
            );
            assert_eq!(
                *calls.lock().unwrap(),
                ["construct", "public_key", "sign_tx_payload"]
            );
            crate::common::mainnet_authority_tests::assert_consumption_owed(&fixture);
        }

        pub(crate) async fn wrong_balance_before_consent() {
            use stellar_xdr::{LedgerEntryData, Limits, ReadXdr as _, WriteXdr as _};
            let (key, entry) = claimable_entry_with(&agent(), 100_000_000);
            let mut data = LedgerEntryData::from_xdr_base64(&entry, Limits::none()).unwrap();
            let LedgerEntryData::ClaimableBalance(balance) = &mut data else {
                unreachable!()
            };
            balance.balance_id = stellar_xdr::ClaimableBalanceId::ClaimableBalanceIdTypeV0(
                stellar_xdr::Hash([98; 32]),
            );
            let entry = data.to_xdr_base64(Limits::none()).unwrap();
            for resumed in [false, true] {
                let mut fixture = spec("claim-wrong-balance-consent").build().await;
                let args = mainnet_args(&fixture);
                if resumed {
                    fixture.present_with(
                        |_: &crate::common::mainnet_presence::driver::Ceremony| {
                            Err(stellar_agent_core::WalletError::Approval(
                                stellar_agent_core::error::ApprovalFailure::PresenceCanceled,
                            ))
                        },
                    );
                    let parked = run(&fixture, &args).await;
                    assert_eq!(
                        parked.code(),
                        "approval.presence_canceled",
                        "{}",
                        parked.envelope
                    );
                }
                let approvals = fixture.pending_entries();
                let summaries = fixture.summaries().len();
                wiremock::Mock::given(wiremock::matchers::method("POST"))
                    .respond_with(
                        ClassicRpc::mainnet(&[&agent(), DESTINATION, ISSUER])
                            .with_entry(key.clone(), entry.clone()),
                    )
                    .with_priority(1)
                    .mount(&fixture.primary)
                    .await;
                let before =
                    stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(
                    );
                let result = run(&fixture, &args).await;
                assert_eq!(
                    result.code(),
                    "protocol.xdr_codec_failed",
                    "{}",
                    result.envelope
                );
                assert!(
                    result.envelope["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("claimable balance answer carries another kind or balance ID"),
                    "{}",
                    result.envelope
                );
                assert_eq!(fixture.pending_entries(), approvals);
                assert_eq!(fixture.summaries().len(), summaries);
                assert!(fixture.sent_envelopes().await.is_empty());
                assert_eq!(
                    stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(
                    ),
                    before
                );
            }
        }

        /// Pre-flight before the witness: without the audit chain key the
        /// claim refuses before the oracle and before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_audit_preflight_runs_before_the_witness() {
            let fixture = spec("mainnet-claim-audit-preflight").build().await;
            fixture.delete_keyring_entry(&fixture.profile().audit_log_hash_chain_key_id);

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert!(run.code().starts_with("audit."), "{}", run.envelope);
            assert!(fixture.oracle_methods().await.is_empty());
            assert!(fixture.pending_entries().is_empty());
        }

        /// A writer another handle holds on the profile's log refuses with
        /// the writer's code before any signer resolution and any send.
        ///
        /// Held from the start, the writer refuses the business id lookup in
        /// `classic_start`, before any confirmation entry. Taken after that
        /// lookup, on a rerun that resumes a waiting operation, it refuses the build's
        /// audit pre-flight: no summary is shown, no ceremony runs, and the
        /// waiting entry stays as it was.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_audit_preflight_refuses_a_held_writer_before_the_signer() {
            the_preflight_refuses_a_writer_taken_after_the_lookup().await;
            let fixture = spec("mainnet-claim-held-writer").build().await;
            let profile = fixture.profile();
            // The enrollment ceremony left this process's registry holding the
            // writer; dropping that entry leaves the log to the handle below,
            // as a writer of another process would hold it.
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name);
            let _held = crate::commands::value_audit::open_best_effort_audit_writer(
                &profile,
                fixture.name,
                crate::common::profile_access::ProfileOrigin::Persisted,
            )
            .unwrap_or_else(|e| panic!("the test holds the keyed writer: {e}"));
            let resolutions = signer_resolutions_on_this_thread();

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "audit.chain_key_unavailable").await;
            assert!(
                run.envelope.to_string().contains("audit.writer_locked"),
                "{}",
                run.envelope
            );
            assert_eq!(
                signer_resolutions_on_this_thread(),
                resolutions,
                "no signer resolution"
            );
            assert!(fixture.sent_envelopes().await.is_empty(), "nothing is sent");
        }

        /// The second case of
        /// [`the_audit_preflight_refuses_a_held_writer_before_the_signer`]: a
        /// first run cancels its ceremony and leaves the operation waiting,
        /// and another handle takes the writer at the rerun's first entry
        /// read, which follows the lookup in `classic_start`.
        async fn the_preflight_refuses_a_writer_taken_after_the_lookup() {
            use stellar_agent_core::error::{ApprovalFailure, WalletError};
            let late = crate::common::mainnet_write_fixture::LateWriter::default();
            let mut fixture = Spec::new("mainnet-claim-late-writer")
                .primary(late.on(ledger(true, 100_000_000), "getLedgerEntries"))
                .oracle(ledger(true, 100_000_000))
                .build()
                .await;
            let mut args = mainnet_args(&fixture);
            args.business_id = Some("late-writer".to_owned());
            fixture.present_with(|_: &crate::common::mainnet_presence::driver::Ceremony| {
                Err(WalletError::Approval(ApprovalFailure::PresenceCanceled))
            });
            let first = run(&fixture, &args).await;
            assert_eq!(first.code, 1, "canceled: {}", first.envelope);
            let entries = fixture.pending_entries();
            assert_eq!(entries.len(), 1, "{entries:?}");
            let (summaries, ceremonies) = (fixture.summaries().len(), fixture.ceremonies().len());
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name);
            late.arm(&fixture);
            let resolutions = signer_resolutions_on_this_thread();

            let run = run(&fixture, &args).await;

            assert_eq!(late.held(), Ok(true), "the late handle holds the writer");
            assert_eq!(run.code, 1, "late writer: {}", run.envelope);
            assert_eq!(
                run.code(),
                "audit.chain_key_unavailable",
                "late writer: {}",
                run.envelope
            );
            assert!(
                run.envelope.to_string().contains("audit.writer_locked"),
                "late writer: {}",
                run.envelope
            );
            assert_eq!(
                fixture.summaries().len(),
                summaries,
                "late writer: no summary is shown"
            );
            assert_eq!(
                fixture.ceremonies().len(),
                ceremonies,
                "late writer: no ceremony runs"
            );
            assert_eq!(
                fixture.pending_entries(),
                entries,
                "late writer: the waiting entry stays as it was"
            );
            assert_eq!(
                signer_resolutions_on_this_thread(),
                resolutions,
                "late writer: no signer resolution"
            );
            assert!(
                fixture.sent_envelopes().await.is_empty(),
                "late writer: nothing is sent"
            );
        }

        /// Witness divergence: an oracle reporting another balance refuses
        /// with the bound producer's code before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_diverging_witness_refuses_before_the_confirmation() {
            let fixture = Spec::new("mainnet-claim-divergence")
                .primary(ledger(true, 100_000_000))
                .oracle(ledger(true, 100_000_001))
                .build()
                .await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "simulation.divergence").await;
        }

        /// Ledger order: the device is opened after the mint.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_ledger_is_opened_after_the_mint() {
            let fixture = spec("mainnet-claim-ledger-order").build().await;
            let open = Rc::new(std::cell::RefCell::new(Vec::new()));
            let seen = Rc::clone(&open);
            let name = fixture.name;
            let (_ledger, calls) = install_ledger_double(
                move || {
                    seen.borrow_mut().push(open_authorizations_of(name, now()));
                    Ok(())
                },
                || Ok(()),
            );
            let mut args = mainnet_args(&fixture);
            args.sign_with_ledger = true;

            let run = run(&fixture, &args).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let open = open.borrow();
            assert_eq!(open[0].len(), 1);
            assert_eq!(open[0][0].consumer, MainnetConsumer::CliClaim);
            assert_eq!(
                *calls.lock().unwrap(),
                ["construct", "public_key", "sign_tx_payload"]
            );
        }

        /// Sizing: a claim rule whose one window criterion is a rate limit
        /// sizes one entry.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_rate_limited_claim_sizes_one_entry() {
            let fixture = spec("mainnet-claim-sizing").build().await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let bound = bound_recorders_on_this_thread();
            assert_eq!(bound.len(), 1);
            assert!(bound[0].contains("window_entry_count: 1"), "{}", bound[0]);
        }

        /// The margin at which the claim, which debits nothing, passes the
        /// reserve alone and crosses it with any fee.
        const FEE_CROSSING_MARGIN: i64 = BALANCE - RESERVE;

        /// Fee in the policy arguments, mainnet.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_fee_counts_toward_the_reserve_on_mainnet() {
            let fixture = spec("mainnet-claim-fee-reserve")
                .rules(vec![claim_rule(
                    "require_approval",
                    &minimum_reserve(FEE_CROSSING_MARGIN),
                )])
                .build()
                .await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(
                &fixture,
                &run,
                "policy.deny.minimum_reserve_breached",
            )
            .await;
        }

        /// A matched balance floor reads the operating account: the claim's
        /// fee takes the observed balance below a floor at that balance.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_floor_reads_the_observed_account_on_mainnet() {
            let fixture = Spec::new("mainnet-claim-floor")
                .primary(ledger(true, 100_000_000).entries_at_readiness_ledger())
                .oracle(ledger(true, 100_000_000))
                .rules(vec![claim_rule(
                    "require_approval",
                    &balance_floor(BALANCE),
                )])
                .build()
                .await;
            fixture.cover_native_history();

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "account.floor_refused").await;
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_floor_unread_denial_renders_the_claim_policy_envelope_on_mainnet() {
            let fixture = Spec::new("mainnet-claim-floor-unread-wire")
                .primary(ledger(true, 100_000_000).entries_at_readiness_ledger())
                .oracle(ledger(true, 100_000_000))
                .rules(vec![claim_rule("require_approval", &balance_floor(1))])
                .build()
                .await;
            let signs_before =
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
            let (code, raw) = run_text(&fixture, &mainnet_args(&fixture)).await;
            assert_eq!(code, 1, "{raw}");
            assert_eq!(
                crate::test_rpc::normalize_request_id(&raw),
                "{\"ok\":false,\"error\":{\"code\":\"account.unread\",\"message\":\"claim operation denied by operator policy\",\"details\":{\"preview\":{\"amount_display\":\"10.0000000\",\"amount_stroops\":\"100000000\",\"asset_code\":null,\"asset_issuer\":null,\"balance_id_hex72\":\"00000000abababababababababababababababababababababababababababababababab\",\"balance_id_strkey\":\"BAAKXK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK6UVM\",\"claimants\":[{\"destination\":\"GDNZSX7CKFU5CQOKXG53VEV2UAPZ6LQ6ZZ67JSZKYBIZB437ZQPZ2L6I\",\"predicate_kind\":\"Unconditional\"}],\"clawback_enabled\":false,\"is_claimant\":true,\"predicate_satisfied\":true,\"window\":{\"valid_from\":null,\"valid_until\":null}}}},\"request_id\":\"REQUEST_ID\"}\n"
            );
            assert_eq!(
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(),
                signs_before
            );
            assert!(fixture.sent_envelopes().await.is_empty());
            assert!(
                open_authorizations_of(
                    fixture.name,
                    stellar_agent_core::timefmt::now_unix_ms().unwrap()
                )
                .is_empty()
            );
            fixture.assert_no_consent_ceremony();
        }

        /// Fee in the policy arguments, testnet.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_fee_counts_toward_the_reserve_on_testnet() {
            let fixture = Spec::new("testnet-claim-fee-reserve")
                .testnet()
                .primary(ledger(false, 100_000_000))
                .rules(vec![claim_rule(
                    "allow",
                    &minimum_reserve(FEE_CROSSING_MARGIN),
                )])
                .build()
                .await;

            let run = run(&fixture, &testnet_args(&fixture)).await;

            assert_eq!(
                run.code(),
                "policy.deny.minimum_reserve_breached",
                "{}",
                run.envelope
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// The total fee of every envelope the mocked endpoints build: one
        /// operation at the 100-stroop default fee.
        const ENVELOPE_FEE: i64 = 100;

        /// A testnet `--build-only` claim of the agent's balance, under a
        /// `minimum_reserve` rule with `margin_stroops`.
        async fn build_only_under_margin(name: &'static str, margin_stroops: i64) -> Run {
            let fixture = Spec::new(name)
                .testnet()
                .primary(ledger(false, 100_000_000))
                .rules(vec![claim_rule("allow", &minimum_reserve(margin_stroops))])
                .build()
                .await;
            let mut args = mainnet_args(&fixture);
            args.build_only = true;

            let run = run(&fixture, &args).await;
            assert!(fixture.sent_envelopes().await.is_empty(), "nothing is sent");
            run
        }

        /// Asserts a build-only `minimum_reserve` refusal that returned no
        /// envelope.
        fn assert_build_only_reserve_refusal(run: &Run) {
            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(
                run.code(),
                "policy.deny.minimum_reserve_breached",
                "{}",
                run.envelope
            );
            assert!(
                run.envelope["data"].get("envelope_xdr").is_none(),
                "{}",
                run.envelope
            );
        }

        /// Fee in the policy arguments, build-only: the envelope it returns
        /// is signed later and spends its fee, so the same rule denies it.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn build_only_counts_the_fee_toward_the_reserve() {
            let run =
                build_only_under_margin("testnet-claim-build-only-reserve", FEE_CROSSING_MARGIN)
                    .await;

            assert_build_only_reserve_refusal(&run);
        }

        /// Build-only control: a margin lower by exactly the envelope fee
        /// admits the envelope, so the refusal above comes from the fee.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn build_only_admits_the_margin_that_leaves_room_for_the_fee() {
            let run = build_only_under_margin(
                "testnet-claim-build-only-reserve-control",
                FEE_CROSSING_MARGIN - ENVELOPE_FEE,
            )
            .await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let xdr = run.envelope["data"]["envelope_xdr"]
                .as_str()
                .unwrap_or_else(|| panic!("{}", run.envelope));
            assert_eq!(
                i64::from(envelope_total_fee(xdr).unwrap()),
                ENVELOPE_FEE,
                "the returned envelope carries the fee the margin leaves room for"
            );
        }

        /// Build-only boundary: a margin that leaves room for one stroop less
        /// than the envelope fee denies the envelope.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn build_only_refuses_the_margin_one_stroop_short_of_the_fee() {
            let run = build_only_under_margin(
                "testnet-claim-build-only-reserve-deficit",
                FEE_CROSSING_MARGIN - (ENVELOPE_FEE - 1),
            )
            .await;

            assert_build_only_reserve_refusal(&run);
        }

        /// Mainnet `claim` through the shared submission workflow: a primary
        /// `FAILED` the oracle confirms for the requested hash exits with the
        /// oracle's failure after one send and one oracle lookup.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_claim_failure_the_oracle_confirms_exits_with_its_code() {
            let fixture = Spec::new("mainnet-claim-oracle-failed")
                .primary(ledger(true, 100_000_000).with_script(|method, _, _| {
                    (method == "getTransaction").then(|| {
                        serde_json::json!({"status": "FAILED", "latestLedger": 1006,
                            "oldestLedger": 1, "resultXdr": "AAAAAAAAAGT////7AAAAAA=="})
                    })
                }))
                .oracle(ledger(true, 100_000_000).with_script(|method, _, body| {
                    (method == "getTransaction").then(|| {
                        serde_json::json!({"status": "FAILED", "txHash": body["params"]["hash"],
                            "latestLedger": 1006, "oldestLedger": 1,
                            "resultXdr": "AAAAAAAAAGT////3AAAAAA=="})
                    })
                }))
                .build()
                .await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.code(), "ledger.op_failed", "{}", run.envelope);
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
            assert_eq!(
                fixture
                    .oracle_methods()
                    .await
                    .iter()
                    .filter(|method| *method == "getTransaction")
                    .count(),
                1
            );
        }

        /// Mainnet `claim` echoes the run's `business_id` on success.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_claim_success_echoes_business_id() {
            let fixture = spec("mainnet-claim-business-id").build().await;
            let mut args = mainnet_args(&fixture);
            args.business_id = Some("claim-mainnet-bid-1".to_owned());

            let run = run(&fixture, &args).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(
                run.envelope["data"]["business_id"], "claim-mainnet-bid-1",
                "{}",
                run.envelope
            );
        }
    }
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn early_observation_precedes_window_gate() {
        use crate::commands::submission_record::intent_gate_fixture::{IntentGateState, home};
        for staged in [false, true] {
            let (_home, _guard) = home();
            let primary = mount_claim_rpc(SOURCE_G).await;
            let name = "intent-claim";
            let mut profile =
                Profile::builder_testnet_named(name, "signer", SOURCE_G, "nonce", name)
                    .rpc_url(primary.uri())
                    .build();
            let state = IntentGateState::seed(name, &mut profile).await;
            let mut args = one_envelope_args(&primary, "100");
            args.profile = Some(name.into());
            args.build_only = false;
            for after in [false, false, true] {
                if after {
                    state.after_retention();
                }
                let before = state.bytes();
                if staged {
                    let result = evaluate_staged_claim_policy(
                        None,
                        &NetworkContext::from_profile(&profile),
                        &claim_envelope_b64(),
                        &profile,
                        name,
                    )
                    .await;
                    assert_eq!(result.is_ok(), after);
                    if let Err(error) = result {
                        assert_eq!(error.error.unwrap().code, "policy.deny.rate_limit_exceeded");
                    }
                } else {
                    let mut out = Vec::new();
                    let code =
                        run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(()), &mut out)
                            .await;
                    assert_eq!(code, 1);
                    let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
                    assert_eq!(
                        value["error"]["code"],
                        if after {
                            "audit.chain_key_unavailable"
                        } else {
                            "policy.deny.rate_limit_exceeded"
                        }
                    );
                }
                state.assert_closed(&profile, u32::from(!after)).await;
                if after {
                    assert_eq!(state.bytes(), before);
                }
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn staged_claim_policy_load_error_renders_code_and_verb() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let name = "claim-staged-load-err";
        let mut profile =
            Profile::builder_testnet_named(name, "signer", SOURCE_G, "nonce", name).build();
        profile.policy.engine = PolicyEngineKind::Noop;
        let entry = &profile.policy_owner_key_id;
        stellar_agent_test_support::keyring_mock::inject_error(
            &entry.service,
            &entry.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("locked"))),
        )
        .unwrap();
        let err = evaluate_staged_claim_policy(
            None,
            &NetworkContext::from_profile(&profile),
            &claim_envelope_b64(),
            &profile,
            name,
        )
        .await
        .err()
        .expect("unreadable owner keyring must fail closed");
        let detail = err.error.unwrap();
        assert_eq!(detail.code, "auth.keyring_platform_error");
        assert!(
            detail.message.contains("claim") && detail.message.contains("fail closed"),
            "{}",
            detail.message
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn staged_claim_checked_client_error_renders_wallet_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let endpoint = crate::test_rpc::ClassicRpc::testnet(&[SOURCE_G]);
        endpoint.report("Test SDF Future Network ; October 2022");
        let server = endpoint.serve().await;
        let name = "claim-staged-endpoint-err";
        let mut profile = Profile::builder_testnet_named(name, "signer", SOURCE_G, "nonce", name)
            .rpc_url(server.uri())
            .build();
        profile.policy.engine = PolicyEngineKind::Noop;
        let err = evaluate_staged_claim_policy(
            None,
            &NetworkContext::from_profile(&profile),
            &claim_envelope_b64(),
            &profile,
            name,
        )
        .await
        .err()
        .expect("wrong network must fail checked_client");
        assert_eq!(err.error.unwrap().code, "network.endpoint_network_mismatch");
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn staged_claim_refreshes_loaded_engine_before_gate() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use stellar_agent_core::policy::v1::{ActionKind, ValueClass, ValueEffects, ValueLeg};
        use stellar_agent_core::policy::{McpToolRegistration, ToolDescriptor, ToolValueKind};
        use stellar_agent_network::policy_state::PersistedWindowStore;
        use wiremock::{Mock, MockServer, matchers::method};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let name = "claim-staged-refresh";
        let owner = ed25519_dalek::SigningKey::from_bytes(&[0x62; 32]);
        let owner_pk = owner.verifying_key().to_bytes();
        let mut profile =
            Profile::builder_testnet_named(name, "signer", SOURCE_G, "nonce", name).build();
        profile.policy.engine = PolicyEngineKind::V1;
        let key = &profile.policy_owner_key_id;
        keyring_core::Entry::new(&key.service, &key.account)
            .unwrap()
            .set_password(
                &stellar_agent_core::profile::owner_key::encode_owner_public_key(&owner_pk),
            )
            .unwrap();
        let body = format!(
            "version = 1\nscope = \"profile:{name}\"\n[[rules]]\nmatch = {{ tool = \"*\", chain = \"*\" }}\ncriteria = [{{ kind = \"rate_limit\", window = \"1d\", max_calls = 1 }}]\ndecision = \"allow\"\n"
        );
        let digest = stellar_agent_core::policy::v1::signature::digest(
            &stellar_agent_core::policy::v1::canonical::canonical_bytes(&body).unwrap(),
        );
        let sig = stellar_agent_core::policy::v1::signature::sign(&digest, &owner);
        let policies = stellar_agent_core::profile::schema::default_policy_dir().unwrap();
        std::fs::create_dir_all(&policies).unwrap();
        std::fs::write(
            policies.join(format!("{name}.toml")),
            format!(
                "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(owner_pk),
                hex::encode(sig)
            ),
        )
        .unwrap();
        let pre = crate::commands::policy_engine::build_v1_policy_engine(
            "claim",
            &profile.policy.engine,
            &profile,
            name,
        )
        .unwrap();
        let mut descriptor = ToolDescriptor::from_registration(&McpToolRegistration {
            name: "stellar_claim_commit",
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind: ToolValueKind::MovesValue,
        });
        descriptor.chain_id = "stellar:testnet".to_owned();
        let effects = ValueEffects::single(ValueLeg {
            kind: ActionKind::Claim,
            amount: None,
            asset: None,
            destination: None,
        });
        let entries = pre
            .record_confirmed(&descriptor, &profile, &ValueClass::Value(effects))
            .unwrap();

        struct WriteDuringFetch {
            inner: crate::test_rpc::ClassicRpc,
            written: std::sync::Arc<AtomicBool>,
            profile: Profile,
            name: String,
            entries: Vec<stellar_agent_core::policy::v1::criteria::state_store::WindowEntry>,
        }
        impl wiremock::Respond for WriteDuringFetch {
            fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                if body["method"].as_str() == Some("getLedgerEntries")
                    && !self.written.swap(true, Ordering::SeqCst)
                {
                    PersistedWindowStore::for_profile(&self.name)
                        .record_and_persist(&self.profile, &self.entries)
                        .unwrap();
                }
                self.inner.respond(request)
            }
        }
        let written = std::sync::Arc::new(AtomicBool::new(false));
        let primary = MockServer::start().await;
        profile.rpc_url = primary.uri();
        Mock::given(method("POST"))
            .respond_with(WriteDuringFetch {
                inner: crate::test_rpc::ClassicRpc::testnet(&[SOURCE_G]),
                written: std::sync::Arc::clone(&written),
                profile: profile.clone(),
                name: name.to_owned(),
                entries,
            })
            .mount(&primary)
            .await;

        let err = evaluate_staged_claim_policy(
            None,
            &NetworkContext::from_profile(&profile),
            &claim_envelope_b64(),
            &profile,
            name,
        )
        .await
        .err()
        .expect("refreshed engine must see rate-limit entry written during fetch");
        assert!(written.load(Ordering::SeqCst));
        assert_eq!(err.error.unwrap().code, "policy.deny.rate_limit_exceeded");
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn claim_policy_load_error_renders_code_and_verb() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let primary = mount_claim_rpc(SOURCE_G).await;
        let name = "claim-load-err";
        let mut profile = Profile::builder_testnet_named(name, "signer", SOURCE_G, "nonce", name)
            .rpc_url(primary.uri())
            .build();
        profile.policy.engine = PolicyEngineKind::Noop;
        let entry = &profile.policy_owner_key_id;
        stellar_agent_test_support::keyring_mock::inject_error(
            &entry.service,
            &entry.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("locked"))),
        )
        .unwrap();
        let mut args = one_envelope_args(&primary, "100");
        args.profile = Some(name.into());
        args.build_only = true;
        let mut out = Vec::new();
        let code = run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(()), &mut out).await;
        assert_eq!(code, 1);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value["error"]["code"], "auth.keyring_platform_error",
            "{value}"
        );
        let message = value["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("claim") && message.contains("fail closed"),
            "{message}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn classic_floor_refusals_preserve_effect_boundary() {
        use crate::test_rpc::classic_floor_fixture::{CliFloorFixture, FloorCase};
        use stellar_xdr::{
            ClaimClaimableBalanceOp, ClaimPredicate, ClaimableBalanceEntry,
            ClaimableBalanceEntryExt, Claimant, ClaimantV0, LedgerEntryData, LedgerKey,
            LedgerKeyClaimableBalance, Memo, PublicKey,
        };

        let seed = [0x9b; 32];
        let claimant = EnvSigner::new(seed, "CLI_FLOOR_CLAIM_EFFECT_SK");
        let balance_id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab; 32]));
        let cb_key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
            balance_id: balance_id.clone(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        let cb_entry = LedgerEntryData::ClaimableBalance(ClaimableBalanceEntry {
            balance_id: balance_id.clone(),
            claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                destination: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                    stellar_strkey::ed25519::PublicKey::from_string(&claimant.g)
                        .unwrap()
                        .0,
                ))),
                predicate: ClaimPredicate::Unconditional,
            })]
            .try_into()
            .unwrap(),
            asset: stellar_xdr::Asset::Native,
            amount: 100_000_000,
            ext: ClaimableBalanceEntryExt::V0,
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        let source_bytes = stellar_strkey::ed25519::PublicKey::from_string(&claimant.g)
            .unwrap()
            .0;
        let unsigned_xdr = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256(source_bytes)),
                fee: 100,
                seq_num: SequenceNumber(101),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: vec![Operation {
                    source_account: None,
                    body: OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp {
                        balance_id,
                    }),
                }]
                .try_into()
                .unwrap(),
                ext: TransactionExt::V0,
            },
            signatures: VecM::default(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        let signed_xdr = attach_signature(
            &unsigned_xdr,
            &stellar_agent_network::SoftwareSigningKey::new_from_bytes(seed),
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
        )
        .await
        .unwrap();
        let balance_id_hex72 = format!("00000000{}", "ab".repeat(32));

        for stage in ["full", "sign-only", "submit-only"] {
            for case in FloorCase::ALL {
                let name = format!("cli-floor-claim-{stage}-{}", case.label());
                let f = CliFloorFixture::new(
                    name.clone(),
                    &claimant.g,
                    &[],
                    vec![(cb_key.clone(), cb_entry.clone())],
                    case,
                    None,
                )
                .await;
                let mut args = minimal_args();
                args.profile = Some(name);
                args.network = None;
                args.rpc_url = None;
                args.balance_id = balance_id_hex72.clone();
                args.source = claimant.g.clone();
                args.fee = Some("100".to_owned());
                match stage {
                    "full" => {
                        args.secret_env = Some(claimant.var.to_owned());
                    }
                    "sign-only" => {
                        args.secret_env = Some(claimant.var.to_owned());
                        args.sign_only = Some(unsigned_xdr.clone());
                    }
                    "submit-only" => {
                        args.secret_env = None;
                        args.submit_only = Some(signed_xdr.clone());
                    }
                    _ => unreachable!(),
                }

                let before = f.snapshot().await;
                let mut out = Vec::new();
                let rc =
                    run_with_dependencies(&args, |_| Ok(f.profile.clone()), || Ok(()), &mut out)
                        .await;
                let rendered = crate::common::render::single_json_document(&out);

                f.assert_zero_effects(&before).await;
                assert_eq!(rc, 1, "{stage} {case:?}: {rendered}");
                assert_eq!(
                    rendered["error"]["code"],
                    case.expected_code(),
                    "{stage} {case:?}: {rendered}"
                );
            }
        }
    }

    pub(crate) async fn run_capturing(args: &ClaimArgs) -> (i32, serde_json::Value) {
        let mut out = Vec::new();
        let rc = run_with_dependencies(
            args,
            injected_profile_load,
            init_platform_keyring_store,
            &mut out,
        )
        .await;
        (rc, crate::common::render::single_json_document(&out))
    }
}
