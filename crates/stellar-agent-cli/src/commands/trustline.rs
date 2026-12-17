//! `stellar-agent trustline` subcommand: stablecoin `ChangeTrust` verb.
//!
//! # What this command does
//!
//! Builds, signs, and submits a Stellar `ChangeTrust` classic transaction.
//! Enforces the full ordered trust gate before signing:
//!
//! 1. `resolve_denomination`: USDT hard-refusal + known-lookalike denylist +
//!    pinned-issuer-mismatch + unpinned-bare-code.
//! 2. Endpoint identity check on the one client that every later read and the
//!    send use, under the pre-send budget
//!    [`PRE_SEND_BUDGET`](stellar_agent_network::PRE_SEND_BUDGET). An endpoint
//!    serving another network is refused before it answers any read.
//! 3. Live issuer account fetch via `fetch_account` → `AccountFlagsView`
//!    (for the clawback gate).
//! 4. Source account fetch via `fetch_account` for the envelope sequence.
//!    Policy reuses it unless a matched floor requires another observed read.
//! 5. Fee resolution, with the profile's per-operation fee as the default
//!    source, and the unsigned `ChangeTrust` envelope via
//!    `ClassicOpBuilder::change_trust`, so the policy counts the fee.
//! 6. Operator policy evaluation: the shared
//!    [`crate::commands::policy_engine::load_policy_engine`]
//!    (V1 `NoopPolicyEngine` / `PolicyEngineV1`; fail-closed on build
//!    failures), once both views from steps 3-4 are populated, with the
//!    envelope's total fee in the arguments. A denial is a clean refusal that
//!    signs nothing and requires no audit setup.
//! 7. Audit pre-flight (fail-closed): the profile's audit
//!    chain-root key must be acquirable via
//!    [`crate::commands::value_audit::require_value_audit_writer`] before any
//!    later step touches the signer or submits; refuses
//!    `audit.chain_key_unavailable` otherwise. The submission recorder reuses
//!    the acquired writer for the pending row it writes before the send.
//! 8. `clawback_gate(flags, opt_in_present)` where `opt_in_present` is derived
//!    from the wallet-controlled `PendingApprovalStore` (NOT a CLI flag).
//! 9. `TrustlinePreview::build`: the typed preview of the trustline.
//! 10. `RefuseWithWarning` / `Refuse` gate decisions → early return (exit 1).
//! 11. The classic fee cap on the built fee.
//! 12. Cross-check witness of the source account and the issuer, before the
//!     signer loads. A disagreement refuses `simulation.divergence`; an
//!     oracle that cannot serve refuses `network.witness_unavailable`.
//! 13. Sign via keyring → submit → wait for confirmation. The submit layer
//!     checks the endpoint of the sending client again before the send.
//!
//! # Mainnet
//!
//! A build without the `mainnet-write` feature refuses a mainnet profile with
//! `network.mainnet_write_forbidden` before the keyring and any request. With
//! the feature, the run takes the stored profile of an explicit `--profile`
//! selection, a verified signed policy with a `[mainnet]` table and its
//! enablement, the enrolled keyring signer, and the independent witness.
//! Under `allow` the run signs with policy authority and no passkey ceremony.
//! An `approval_above` escalation or a `require_approval` rule runs the
//! passkey ceremony, which records consent from an approval credential in the
//! signed policy. The signed fee cap applies
//! before the audit pre-flight and the clawback gate, and the keyring seed is
//! read only after the authorization is minted.
//!
//! # Policy engine
//!
//! Uses `commands::policy_engine::load_policy_engine`, shared with the
//! classic CLI verbs. Policy evaluation uses
//! `evaluate_value_moving_policy`; `derive_value_class` derives the `Trustline`
//! leg from `policy_args`. `commands::policy_engine::trustline_policy_args`
//! builds those arguments with the MCP `stellar_trustline` tool's
//! `{from, asset}` dispatch fields.
//! A matched balance floor supplies an observed source read with retained
//! reservations and the requested trustline as `account_view`.
//! Otherwise, policy uses the original source read. `identity_view` is `None`
//! (the issuer's on-chain `home_domain` is self-asserted and must not feed
//! allowlist matching, so identity-class criteria configured on this verb
//! fail closed).
//!
//! # Output
//!
//! One JSON envelope on stdout. Returns `0` on success, `1` on error.
//!
//! The typed preview from step 9 is rendered once, as a nested `preview`
//! object, after the step 10 gate decision passes. It sits in `data.preview`
//! beside the submission result on success. It sits in
//! `error.details.preview` when a later stage fails: the fee cap, the
//! witness, signing, or submission. The fee cap and witness refusals keep
//! their own codes. A refusal up to and including the step 10 gate decision
//! carries no preview.
//!
//! # Behavior
//!
//! The denomination resolver pins issuers and refuses USDT. A live issuer-flag
//! fetch feeds a named clawback gate that discloses clawback-enabled issuers.

use std::io::Write;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Args;
use keyring_core::Entry as KeyringEntry;
use serde_json::json;
use stellar_agent_network::NetworkContext;

use stellar_agent_core::DEFAULT_CLASSIC_FEE_STROOPS;
use stellar_agent_core::approval::store::PendingApproval;
use stellar_agent_core::approval::user_id::process_uid_for_attestation;
use stellar_agent_core::approval::{
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, DEFAULT_TTL_MS, open_with_retry,
};
use stellar_agent_core::audit_log::AuditWriter;
use stellar_agent_core::cross_check::CrossCheckValue;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{FeeSource, NetworkError, WalletError};
use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::profile::loader as profile_loader;
use stellar_agent_core::profile::schema::{Profile, default_approval_dir};
use stellar_agent_network::cross_check::{
    AccountObservation, CrossCheckView, IssuerObservation, TrustlineWitnessInputs,
    obtain_classic_witness, obtain_classic_witness_bound,
};
use stellar_agent_network::fees::{
    check_classic_fee_cap, check_classic_fee_cap_signed, classic_fee_source,
};
use stellar_agent_network::mainnet::MainnetConsumer;
use stellar_agent_network::{ClassicFeeChoice, MainnetEndpointFlags};

use crate::commands::policy_engine::{
    FloorRequest, classic_floor_source_requesting, effective_classic_fee_cap, envelope_total_fee,
    evaluate_mainnet_policy, evaluate_value_moving_policy, floor_error_envelope,
    load_mainnet_policy_engine, load_policy_engine, mainnet_floor_source_requesting,
    reload_mainnet_policy_engine, trustline_policy_args, with_total_fee,
};

use stellar_agent_network::{
    AccountView, Asset, ClassicOpBuilder, StellarRpcClient, SubmissionRecorder,
    SubmissionSignerKind, enrolled_keyring_signer, fetch_account, init_platform_keyring_store,
    is_credential_error, parse_classic_fee_choice,
    policy_view::AccountViewAdapter,
    resolve_classic_fee_selection,
    signing::envelope_signing::attach_signature,
    submit::{SubmissionResult, submit_transaction_and_wait},
};

use stellar_agent_network::account::AccountFlagsView;
use stellar_agent_network::keyring::{KeyringOperation, classify_keyring_operation_error};
use stellar_agent_stablecoin::{
    preview::{GateDecisionView, TrustlinePreview},
    resolve::{DenominationInput, ResolvedAsset, resolve_denomination},
};

use crate::common::business_entry::{
    Bound, ClassicStart, Staging, bind_signing, classic_start, entry_business_id,
    mainnet_business_id, write_replay,
};
use crate::common::mainnet_write::{
    MainnetWriteRequest, authorize_and_submit, mainnet_context, mainnet_profiles_dir,
    require_v1_engine,
};
use crate::common::network::{check_endpoint_identity, check_endpoint_ready, submit_timeout};
use crate::common::profile_access::{
    ProfileAccessError, injected_profile_load, reconcile_loaded_profile,
};
use crate::common::render::{WithPreview, with_preview_detail, write_envelope};
use crate::common::resolve_profile_name;
use crate::common::signer_ceremony::MainnetSignerChoice;
use stellar_agent_network::operational::read_within_readiness_deadline;
use stellar_agent_network::policy_state::{FloorSource, OperationKind, OperationTool};

// ─────────────────────────────────────────────────────────────────────────────
// Argument types
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar-agent trustline` subcommand.
///
/// # Ordered trust gate
///
/// 1. Operator policy evaluation (V1 / Noop).
/// 2. `resolve_denomination` — USDT refusal + lookalike denylist +
///    pinned-issuer-mismatch + unpinned-bare-code.
/// 3. Live issuer account fetch. An issuer read error refuses with its own
///    code; an absent issuer yields the gate's `Refuse`.
/// 4. `clawback_gate` — wallet-controlled approval store opt-in lookup.
/// 5. Typed preview, reported in the one output envelope.
/// 6. Fee cap and cross-check witness.
/// 7. Build → sign → submit.
///
/// # Asset grammar
///
/// - Bare code `"USDC"` — resolved via the pin table.
/// - `"CODE:ISSUER"` — explicit code+issuer pair.
/// - `"C…"` (56-char C-strkey SAC address) — deferred (returns a typed error).
///
/// # Examples
///
/// ```text
/// stellar-agent trustline \
///   --from  GABC...ACCT \
///   --asset USDC \
///   --profile default
/// ```
#[derive(Debug, Args)]
pub struct TrustlineArgs {
    /// Profile name to load (default: `STELLAR_AGENT_PROFILE` env var, then `"default"`).
    #[arg(long = "profile", value_name = "NAME")]
    pub profile: Option<String>,

    /// G-strkey of the account that will hold the trustline.
    #[arg(long)]
    pub from: String,

    /// Asset descriptor.
    ///
    /// Grammar:
    /// - `"USDC"` — bare code, resolved via pin table.
    /// - `"USDC:G…ISSUER"` — explicit code+issuer.
    /// - `"C…"` (56-char) — SAC address (deferred; returns a typed error).
    #[arg(long)]
    pub asset: String,

    /// Optional explicit trustline limit in stroops.
    ///
    /// `0` removes the trustline.  Absent → Stellar default (`i64::MAX`, unlimited).
    #[arg(long)]
    pub limit_stroops: Option<i64>,

    /// Classic fee per operation: `<stroops>`, `auto`, or `auto:pNN`.
    ///
    /// Absent → profile's `classic_fee_per_op_stroops` value.
    #[arg(long = "fee")]
    pub classic_base: Option<String>,

    /// Timeout in seconds for the send and the confirmation poll.
    /// Default: the profile's `submit_timeout_seconds`, then 60.
    /// The endpoint checks and the reads before the send run under a fixed
    /// 30-second budget instead.
    #[arg(long, value_name = "SECONDS")]
    pub timeout_seconds: Option<u64>,
    /// Business id naming this value operation: 1 to 64 printable ASCII
    /// characters, no space. Required on mainnet, where a retry with the
    /// same id prints the stored operation instead of doing new work; on
    /// another network it is validated and echoed.
    #[arg(long = "business-id", value_name = "ID")]
    pub business_id: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// run
// ─────────────────────────────────────────────────────────────────────────────

/// Dispatches the `stellar-agent trustline` subcommand.
///
/// Returns `0` on success, `1` on error.
///
/// # Errors
///
/// Returns `1` on any gate failure, denomination error, issuer read error,
/// fee cap or witness refusal, build error, sign error, or submit error.
pub async fn run(args: &TrustlineArgs) -> i32 {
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
/// profile and a spy initializer, and read the one envelope the command
/// writes from an in-memory writer. They assert the keyring store is
/// registered before signer resolution without touching the OS keychain.
async fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &TrustlineArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
    out: &mut dyn Write,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, profile_loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    // ── Resolve the profile name ──────────────────────────────────────────────
    // `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
    let resolved = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved.name.clone();

    // ── Load profile ──────────────────────────────────────────────────────────
    // Reconciliation runs here after every injected loader result, including
    // test loaders.
    //
    // A load failure keeps this verb's own `trustline.profile_load_failed`
    // code. The protected refusals keep their typed codes: a protected
    // overlay, an implicit protected-profile selection, a mainnet profile
    // without `rpc_url`, an endpoint URL that breaks the endpoint rule, an
    // invalid provider attestation, or a `protections` setting or `version`
    // that does not fit the chain.
    // A name mismatch reports the shared `profile.name_mismatch`, the same
    // code every other CLI surface emits for it.
    let profile = match reconcile_loaded_profile(load_profile(&profile_name), &resolved) {
        Ok(p) => p,
        Err(e @ ProfileAccessError::Load(_)) if !e.requires_refusal() => {
            return write_envelope(
                out,
                &Envelope::<()>::err_raw("trustline.profile_load_failed", e.message()),
                1,
            );
        }
        Err(e) => {
            return write_envelope(out, &Envelope::<()>::err_raw(e.code(), e.message()), 1);
        }
    };

    if profile.chain_id.is_mainnet()
        && let Some(e) = crate::common::mainnet_write::mainnet_write_build_refusal()
    {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }
    if let Err(e) =
        crate::common::profile_access::ensure_cli_write_admitted(&profile, &profile_name)
    {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }

    let context = NetworkContext::from_profile(&profile);

    // ── Mainnet: its own pipeline from the write context ─────────────────────
    // Before the keyring store, the signer, and any RPC request.
    if context.chain_id.is_mainnet() {
        return run_mainnet_pipeline(args, &resolved, &profile, init_keyring, out).await;
    }

    run_non_mainnet(context, args, profile_name, profile, init_keyring, out).await
}

async fn run_non_mainnet<InitKeyring>(
    context: NetworkContext,
    args: &TrustlineArgs,
    profile_name: String,
    profile: Profile,
    init_keyring: InitKeyring,
    out: &mut dyn Write,
) -> i32
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    // ── Initialise platform keyring store ─────────────────────────────────────
    // The keyring signer loaded before signing requires the process-global
    // default store.  Ordered after the profile load so a missing profile never
    // triggers the store registration.
    if let Err(e) = init_keyring() {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }

    let network_passphrase = context.network_passphrase();
    let chain_id = context.chain_id.caip2_str();

    // ── Validate G-strkey ─────────────────────────────────────────────────────
    if let Err(envelope) = validate_from_address(&args.from) {
        return write_envelope(out, &envelope, 1);
    }
    // Off mainnet a supplied business id is validated and echoed, and no
    // record exists.
    if let Err(e) = entry_business_id(&profile, args.business_id.as_deref()) {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }

    // ── Denomination resolution ───────────────────────────────────────────────
    let resolved = match resolve_trustline_asset(&args.asset, network_passphrase, Some(chain_id)) {
        Ok(r) => r,
        Err(envelope) => return write_envelope(out, &envelope, 1),
    };

    // ── Primary client and issuer account fetch ───────────────────────────────
    let rpc_client = match init_primary_client(context.primary_client()) {
        Ok(c) => c,
        Err(envelope) => return write_envelope(out, &envelope, 1),
    };

    // The endpoint checks precede the issuer read: the issuer flags feed the
    // clawback gate, and every later read and the send use this client. The
    // identity check and the readiness check each get their own pre-send
    // budget.
    let budget = stellar_agent_network::PRE_SEND_BUDGET;
    if let Err(e) = check_endpoint_identity(
        &rpc_client,
        &context,
        profile.protection_requirements(),
        budget,
    )
    .await
    {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }
    if let Err(e) = check_endpoint_ready(
        &rpc_client,
        stellar_agent_network::operational::readiness_deadline(),
    )
    .await
    {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }

    // Fetch the ISSUER account (not the wallet account) for `issuer_flags`
    // (the clawback gate, below). The issuer account is deliberately NOT
    // supplied as the policy gate's `identity_view`: its on-chain
    // `home_domain` is self-asserted, so feeding it to
    // `counterparty_allowlist` HOME_DOMAIN matching would let an issuer alias
    // an allowlisted domain (see the MCP `stellar_trustline` twin). Flag
    // booleans are third-party public facts; log freely.
    let (issuer_account_view, issuer_flags) =
        match fetch_issuer_account(&rpc_client, &resolved.issuer, true).await {
            Ok(fetched) => fetched,
            Err(envelope) => return write_envelope(out, &envelope, 1),
        };

    // Fetch the source for the envelope sequence and the policy's fallback view.
    // A matched balance floor supplies a separate observed source read.
    let requested = Asset::trustline_request(&resolved.code, &resolved.issuer);
    let source_account_view = match fetch_account(&rpc_client, &args.from, &requested).await {
        Ok(v) => v,
        Err(e) => {
            return write_envelope(
                out,
                &Envelope::<()>::err_raw("trustline.source_account_fetch_failed", e.to_string()),
                1,
            );
        }
    };

    // Settle the spending-window reservations that have stood long enough to
    // be settleable, before the gate below counts them. A reservation the
    // chain has since answered for should not hold the operator's cap, and one
    // the chain has not is counted as spend.
    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(v) => v,
        Err(e) => {
            return write_envelope(
                out,
                &Envelope::<()>::err_raw("wallet.clock_error", e.to_string()),
                1,
            );
        }
    };
    crate::commands::submission_record::reconcile_open_reservations(
        &profile,
        &profile_name,
        crate::common::profile_access::ProfileOrigin::Persisted,
        &rpc_client,
        crate::commands::submission_record::settlement_oracle(&profile).as_ref(),
        now_ms,
        None,
    )
    .await;

    // ── Fee and unsigned ChangeTrust envelope ─────────────────────────────────
    // Built before the gate, so the policy counts the fee the envelope pays.
    let fee_choice = match parse_trustline_fee_choice(args.classic_base.as_deref()) {
        Ok(choice) => choice,
        Err(envelope) => return write_envelope(out, &envelope, 1),
    };
    let built = match build_change_trust(
        args,
        &profile,
        &rpc_client,
        context.chain_id,
        &resolved,
        &source_account_view,
        fee_choice,
    )
    .await
    {
        Ok(built) => built,
        Err(envelope) => return write_envelope(out, &envelope, 1),
    };
    let total_fee = match envelope_total_fee(&built.envelope_xdr) {
        Ok(fee) => fee,
        Err(e) => return write_envelope(out, &Envelope::<()>::err(&e), 1),
    };

    // ── Operator policy evaluation (args-path; mirrors the MCP
    // `stellar_trustline` twin, which derives its `Trustline` leg from the
    // dispatch args via `derive_value_class` rather than a typed builder) ────
    crate::commands::submission_record::observe_intents(&profile, &profile_name).await;
    let loaded =
        match load_policy_engine("trustline", &profile.policy.engine, &profile, &profile_name) {
            Ok(loaded) => loaded,
            Err(msg) => {
                return write_envelope(
                    out,
                    &Envelope::<()>::err_raw(
                        msg.code_or("trustline.policy_engine_unavailable"),
                        msg.to_string(),
                    ),
                    1,
                );
            }
        };
    let floor = match classic_floor_source_requesting(
        loaded.v1.as_deref(),
        FloorRequest {
            client: &rpc_client,
            profile: &profile,
            profile_name: &profile_name,
            chain_id,
            tool_name: "stellar_trustline",
            source: &source_account_view.account_id,
            trustline_assets: &requested,
        },
    )
    .await
    {
        Ok(floor) => floor,
        Err(e) => return write_envelope(out, &floor_error_envelope(&e, "trustline"), 1),
    };
    // The leg names the asset the envelope carries: the resolved code and issuer.
    let leg_asset = format!("{}:{}", resolved.code, resolved.issuer);
    let policy_args = with_total_fee(trustline_policy_args(&args.from, &leg_asset), total_fee);
    // A matched balance floor supplies account_view with the requested trustline.
    // Otherwise, minimum_reserve uses the original source account read.
    // `identity_view` stays `None`, matching the MCP twin: the issuer's
    // self-asserted `home_domain` must not feed allowlist matching, so
    // identity-class criteria configured on this verb fail closed.
    let source_adapter = AccountViewAdapter::new(&source_account_view);
    let trustline_effects = match evaluate_value_moving_policy(
        loaded.engine.as_ref(),
        &profile,
        "stellar_trustline",
        stellar_agent_core::policy::ToolValueKind::MovesValue,
        chain_id,
        &policy_args,
        "trustline",
        Some(FloorSource::view_or(floor.as_ref(), &source_adapter)),
        None,
    ) {
        Ok(effects) => effects,
        Err(envelope) => {
            return write_envelope(out, &envelope, 1);
        }
    };

    // ── Audit pre-flight (fail-closed) ────────────────────────────────────────
    // Proves the profile's audit chain-root key is acquirable AFTER the
    // policy gate but BEFORE the signer is loaded (below) or the transaction
    // is submitted. A policy denial is a clean refusal that signs nothing and
    // needs no audit setup. The submission recorder reuses it (not
    // re-acquired) for the `value_action_pending` row it writes before the
    // send.
    let audit_writer =
        match crate::commands::value_audit::require_value_audit_writer(&profile, &profile_name) {
            Ok(w) => w,
            Err(e) => {
                return write_envelope(out, &Envelope::<()>::err(&e), 1);
            }
        };

    let preview = match clawback_gate(
        out,
        &profile,
        &profile_name,
        context.chain_id,
        &resolved,
        issuer_flags.as_ref(),
        args.limit_stroops,
        None,
    ) {
        Ok(preview) => preview,
        Err(code) => return code,
    };

    // ── Report every later stage in one envelope carrying the preview ────────
    let preview_view = trustline_preview_view(&preview);
    let outcome = sign_and_submit(
        GatedTrustline {
            args,
            profile: &profile,
            profile_name: &profile_name,
            context: &context,
            rpc_client: &rpc_client,
            network_passphrase,
            chain_id,
            resolved: &resolved,
            source: &source_account_view,
            issuer: IssuerObservation::from_view(&resolved.issuer, issuer_account_view.as_ref()),
            built,
            effects: trustline_effects.as_ref(),
            audit_writer: &audit_writer,
            now_ms,
        },
        submit_transaction_and_wait,
    )
    .await;
    render_trustline_outcome(out, preview_view, outcome)
}

// ─────────────────────────────────────────────────────────────────────────────
// Stages after the preview
// ─────────────────────────────────────────────────────────────────────────────

/// The inputs the stages after the preview take from the gates before it.
struct GatedTrustline<'a> {
    args: &'a TrustlineArgs,
    profile: &'a Profile,
    profile_name: &'a str,
    context: &'a NetworkContext,
    rpc_client: &'a StellarRpcClient,
    network_passphrase: &'a str,
    chain_id: &'a str,
    resolved: &'a ResolvedAsset,
    source: &'a AccountView,
    issuer: IssuerObservation,
    built: BuiltTrustline,
    effects: Option<&'a stellar_agent_core::policy::v1::ValueEffects>,
    audit_writer: &'a Arc<Mutex<AuditWriter>>,
    now_ms: u64,
}

/// The success payload of a submitted `ChangeTrust` transaction.
#[derive(Debug, serde::Serialize)]
struct TrustlineSubmitted {
    status: &'static str,
    action: &'static str,
    code: String,
    issuer_redacted: String,
    limit_stroops: Option<String>,
    is_pinned: bool,
    tx_hash: String,
    ledger: u32,
    cross_check: CrossCheckView,
    /// The business id the run named. Absent when the run named none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    business_id: Option<String>,
}

impl TrustlineSubmitted {
    fn new(
        args: &TrustlineArgs,
        asset: &ResolvedAsset,
        tx_hash: String,
        ledger: u32,
        cross_check: CrossCheckView,
    ) -> Self {
        Self {
            status: "submitted",
            action: "change_trust",
            code: asset.code.clone(),
            issuer_redacted: redact_strkey_first5_last5(&asset.issuer),
            limit_stroops: args.limit_stroops.map(|v| v.to_string()),
            is_pinned: asset.is_pinned,
            tx_hash,
            ledger,
            cross_check,
            business_id: args.business_id.clone(),
        }
    }
}

/// Caps the built fee, obtains the cross-check witness of the source and the
/// issuer, then signs, records, and submits the built `ChangeTrust` envelope.
///
/// `submit_and_wait` is the submission step, with the signature of
/// [`submit_transaction_and_wait`], which production passes. It receives
/// `--timeout-seconds`, else the profile's [`Profile::submit_timeout`].
///
/// Renders nothing: the caller reports the returned payload or failure
/// envelope in the one envelope that carries the preview.
async fn sign_and_submit<S>(
    gated: GatedTrustline<'_>,
    submit_and_wait: S,
) -> Result<TrustlineSubmitted, Envelope<()>>
where
    S: AsyncFnOnce(
        &StellarRpcClient,
        &str,
        std::time::Duration,
        &str,
        Option<SubmissionSignerKind>,
        Option<&dyn SubmissionRecorder>,
    ) -> Result<SubmissionResult, WalletError>,
{
    let GatedTrustline {
        args,
        profile,
        profile_name,
        context,
        rpc_client,
        network_passphrase,
        chain_id,
        resolved,
        source,
        issuer,
        built,
        effects,
        audit_writer,
        now_ms,
    } = gated;

    check_classic_fee_cap(
        built.fee_per_op,
        classic_fee_source(built.fee_choice, FeeSource::ProfileDefault),
        profile,
    )
    .map_err(|error| Envelope::<()>::err(&error))?;
    let cross_check = obtain_classic_witness(
        profile,
        context,
        CrossCheckValue::Unvalued,
        TrustlineWitnessInputs {
            source: AccountObservation::from_view(source)
                .map_err(|error| Envelope::<()>::err(&error))?,
            issuer,
        },
        "stellar_trustline",
    )
    .await
    .map_err(|error| Envelope::<()>::err(&error))?;
    let envelope_xdr = built.envelope_xdr;

    // ── Drain the audit outbox before the signing key loads ──────────────────
    // The clawback opt-in was read from the approval store after the audit
    // pre-flight. Re-acquiring the keyed writer is a cache hit, which drains
    // the outbox, so a consent row `stellar-agent approve` queued meanwhile is
    // in the log before the key is touched. Fail closed.
    crate::commands::value_audit::drain_consent_rows_before_signing(profile, profile_name)
        .map_err(|e| Envelope::<()>::err(&e))?;

    // ── Load signer from keyring ──────────────────────────────────────────────
    let expected_g = profile.mcp_signer_default.account.as_str();
    let signer_handle = enrolled_keyring_signer(profile_name, profile, expected_g, None)
        .await
        .map_err(|e| signer_load_failure_envelope(&e))?;

    // ── Sign envelope ─────────────────────────────────────────────────────────
    let signed_xdr = attach_signature(&envelope_xdr, &signer_handle, network_passphrase)
        .await
        .map_err(|e| Envelope::<()>::err_raw("trustline.sign_failed", e.to_string()))?;

    // ── Record, then submit ───────────────────────────────────────────────────
    // The recorder writes the receipt, the pending audit row and the
    // spending-window reservation before the bytes leave. It records a
    // reported success on the receipt and in the reservation, and every other
    // answer leaves all three standing.
    let submission_failure = |e: WalletError| trustline_submission_error(&e, &signed_xdr);
    let recorder = crate::commands::submission_record::build_recorder(
        crate::commands::submission_record::SubmitRecord {
            unvalued: None,
            policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
            profile,
            profile_name: profile_name.to_owned(),
            verb: "trustline",
            tool: "stellar_trustline",
            chain_id,
            effects,
            audit: Some(Arc::clone(audit_writer)),
            now_ms,
        },
    )
    .map_err(submission_failure)?
    .with_witness(cross_check.witness());

    let SubmissionResult {
        tx_hash, ledger, ..
    } = submit_and_wait(
        rpc_client,
        &signed_xdr,
        submit_timeout(args.timeout_seconds, profile),
        network_passphrase,
        Some(SubmissionSignerKind::Keyring),
        Some(&recorder),
    )
    .await
    .map_err(submission_failure)?;

    let tx_hash_redacted = stellar_agent_network::submit::redact_tx_hash(&tx_hash);
    tracing::info!(
        subcommand = "trustline",
        chain = %chain_id,
        code = %resolved.code,
        issuer = %redact_strkey_first5_last5(&resolved.issuer),
        tx_hash = %tx_hash_redacted,
        ledger = ?ledger,
        "ChangeTrust tx submitted"
    );

    Ok(TrustlineSubmitted::new(
        args,
        resolved,
        tx_hash,
        ledger,
        cross_check.view(),
    ))
}

/// Preserves the no-send timeout envelope so callers can distinguish it from
/// an unknown submission outcome.
fn trustline_submission_error(error: &WalletError, signed_xdr: &str) -> Envelope<()> {
    if matches!(
        error,
        WalletError::Network(NetworkError::PreSendTimeout { .. })
    ) {
        return crate::commands::submission_record::error_envelope(error, signed_xdr, "trustline");
    }
    crate::commands::submission_record::error_envelope_with_fallback(
        error,
        signed_xdr,
        "trustline",
        "trustline.submit_failed",
    )
}

/// A built, unsigned `ChangeTrust` envelope and the fee it pays.
struct BuiltTrustline {
    /// The unsigned envelope, base64.
    envelope_xdr: String,
    /// The parsed `--fee` choice, which names the fee's source in a cap
    /// refusal.
    fee_choice: ClassicFeeChoice,
    /// The selected per-operation fee.
    fee_per_op: u32,
}

/// The fee per operation a profile-default fee choice gives: the profile's
/// configured fee, else [`DEFAULT_CLASSIC_FEE_STROOPS`], matching the MCP
/// helper `resolve_classic_fee_per_op_stroops`.
fn default_fee_per_op(profile: &Profile) -> u32 {
    profile
        .classic_fee_per_op_stroops
        .unwrap_or(DEFAULT_CLASSIC_FEE_STROOPS)
}

/// Validates `--from` as a Stellar G-strkey.
fn validate_from_address(from: &str) -> Result<(), Envelope<()>> {
    stellar_strkey::ed25519::PublicKey::from_string(from)
        .map(|_| ())
        .map_err(|err| {
            Envelope::<()>::err_raw(
                "trustline.invalid_from",
                format!("invalid from address (expected G-strkey): {err}"),
            )
        })
}

/// Parses and resolves the trustline asset denomination.
fn resolve_trustline_asset(
    asset: &str,
    network_passphrase: &str,
    log_chain: Option<&str>,
) -> Result<ResolvedAsset, Envelope<()>> {
    resolve_denomination(parse_denomination_input(asset), network_passphrase).map_err(|e| {
        if let Some(chain_id) = log_chain {
            tracing::info!(
                subcommand = "trustline",
                chain = %chain_id,
                error = %e,
                "denomination resolver refused trustline"
            );
        }
        Envelope::<()>::err_raw("trustline.denomination_refused", e.to_string())
    })
}

/// Maps primary-client construction errors: credential errors keep their own
/// code, while transport URL refusals use `trustline.rpc_init_failed`.
fn init_primary_client(
    client_result: Result<StellarRpcClient, WalletError>,
) -> Result<StellarRpcClient, Envelope<()>> {
    match client_result {
        Ok(c) => Ok(c),
        Err(e) if is_credential_error(&e) => Err(Envelope::<()>::err(&e)),
        Err(e) => Err(Envelope::<()>::err_raw(
            "trustline.rpc_init_failed",
            e.to_string(),
        )),
    }
}

/// Fetches the issuer account view and extracts its flags, returning `None`
/// when the issuer account does not exist on chain.
async fn fetch_issuer_account(
    client: &StellarRpcClient,
    issuer: &str,
    log_flags: bool,
) -> Result<(Option<AccountView>, Option<AccountFlagsView>), Envelope<()>> {
    let view = match fetch_account(client, issuer, &[]).await {
        Ok(account_view) => {
            if log_flags {
                let flags_opt = &account_view.account_flags;
                tracing::info!(
                    subcommand = "trustline",
                    issuer = %redact_strkey_first5_last5(issuer),
                    auth_required = ?flags_opt.as_ref().map(|f| f.auth_required),
                    auth_revocable = ?flags_opt.as_ref().map(|f| f.auth_revocable),
                    auth_clawback_enabled = ?flags_opt.as_ref().map(|f| f.auth_clawback_enabled),
                    "issuer flags fetched"
                );
            }
            Some(account_view)
        }
        Err(WalletError::Network(NetworkError::AccountNotFound { .. })) => None,
        Err(error) => return Err(Envelope::<()>::err(&error)),
    };
    let flags = view.as_ref().and_then(|v| v.account_flags.clone());
    Ok((view, flags))
}

/// Parses `--fee` and maps parse failures to `trustline.invalid_fee`.
fn parse_trustline_fee_choice(
    classic_base: Option<&str>,
) -> Result<ClassicFeeChoice, Envelope<()>> {
    parse_classic_fee_choice(classic_base)
        .map_err(|e| Envelope::<()>::err_raw("trustline.invalid_fee", e.code().to_string()))
}

/// Resolves the fee and builds the unsigned `ChangeTrust` envelope of `from`
/// for `resolved`, at the source's current sequence.
///
/// # Errors
///
/// `trustline.fee_resolution_failed`, `trustline.asset_build_failed`, or
/// `trustline.envelope_build_failed`.
async fn build_change_trust(
    args: &TrustlineArgs,
    profile: &Profile,
    rpc_client: &StellarRpcClient,
    chain: stellar_agent_core::profile::caip2::Caip2,
    resolved: &ResolvedAsset,
    source: &AccountView,
    fee_choice: ClassicFeeChoice,
) -> Result<BuiltTrustline, Envelope<()>> {
    let fee_selection =
        resolve_classic_fee_selection(rpc_client, default_fee_per_op(profile), fee_choice)
            .await
            .map_err(|e| {
                Envelope::<()>::err_raw("trustline.fee_resolution_failed", e.to_string())
            })?;
    let fee_per_op = fee_selection.per_op_stroops;

    let asset = Asset::from_code_and_issuer(&resolved.code, &resolved.issuer)
        .map_err(|e| Envelope::<()>::err_raw("trustline.asset_build_failed", e.to_string()))?;
    let envelope_build_failed =
        |e: WalletError| Envelope::<()>::err_raw("trustline.envelope_build_failed", e.to_string());
    let mut builder = ClassicOpBuilder::new(
        &args.from,
        source.sequence_number,
        chain.network_passphrase(),
        fee_per_op,
    );
    builder
        .change_trust(&asset, args.limit_stroops)
        .map_err(envelope_build_failed)?;
    // Effective protection selects fresh bounds; the chain retains the actual network.
    builder
        .with_protection_deadline(profile.protection_requirements())
        .map_err(envelope_build_failed)?;
    let envelope_xdr = builder.build().map_err(envelope_build_failed)?;

    // NEVER log the envelope XDR at info.
    tracing::debug!(
        subcommand = "trustline",
        chain = %chain.caip2_str(),
        "ChangeTrust envelope built (XDR at debug only)"
    );
    Ok(BuiltTrustline {
        envelope_xdr,
        fee_choice,
        fee_per_op,
    })
}

/// Runs the wallet-controlled clawback gate of a trustline to `resolved`.
///
/// Reads the verified opt-in from the approval store, builds the preview,
/// and applies its gate decision. On testnet the opt-in is HMAC-verified; on
/// mainnet, where `mainnet_policy` is the verified policy the write runs
/// under, it must also carry a verified passkey receipt under that policy,
/// still current. A clawback-enabled issuer without a verified opt-in gets an
/// opt-in pending entry and the `clawback_opt_in_required` outcome.
///
/// # Errors
///
/// Returns the exit code after writing the gate's outcome or refusal to
/// `out`.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct input of the clawback gate"
)]
fn clawback_gate(
    out: &mut dyn Write,
    profile: &Profile,
    profile_name: &str,
    chain: stellar_agent_core::profile::caip2::Caip2,
    resolved: &ResolvedAsset,
    issuer_flags: Option<&AccountFlagsView>,
    limit_stroops: Option<i64>,
    mainnet_policy: Option<&stellar_agent_core::mainnet::verified_policy::VerifiedPolicy>,
) -> Result<TrustlinePreview, i32> {
    // ── Wallet-controlled clawback opt-in lookup (HMAC-verified) ─────────────
    //
    // `opt_in_present` is NOT a CLI flag; it is derived from the wallet-controlled
    // approval store only.
    //
    // The lookup MUST be HMAC-verified: `verify_attested_trustline_clawback_opt_in`
    // loads the attestation key from the keyring and calls `verify_attestation`
    // (constant-time HMAC-SHA256).  A presence-only check allows forged blobs.
    //
    // Network key: `chain.caip2_str()` is canonical and consistent across
    // mint, digest, record, and lookup.
    //
    // Keyring unavailable: fail closed, the opt-in is treated as absent.
    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(ms) => ms,
        Err(e) => {
            return Err(write_envelope(
                out,
                &Envelope::<()>::err_raw("trustline.clock_error", e.to_string()),
                1,
            ));
        }
    };
    let network_key = chain.caip2_str();
    let opt_in_present: bool = {
        match load_attestation_key_for_verify(profile, profile_name) {
            Ok(key_bytes) => {
                let attestation_key = zeroize::Zeroizing::new(key_bytes);
                default_approval_dir()
                    .ok()
                    .map(|dir| {
                        let store_path = dir.join(format!("{profile_name}.toml"));
                        open_with_retry(&store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
                            .map(|store| {
                                let binding = stellar_agent_core::approval::AttestationBinding::new(
                                    profile_name,
                                    chain.caip2_str(),
                                );
                                match mainnet_policy {
                                    Some(policy) => store
                                        .verify_mainnet_trustline_clawback_opt_in(
                                            &attestation_key,
                                            &binding,
                                            &resolved.code,
                                            &resolved.issuer,
                                            policy,
                                            now_ms,
                                        )
                                        .unwrap_or(false),
                                    None => store.verify_attested_trustline_clawback_opt_in(
                                        &attestation_key,
                                        &binding,
                                        network_key,
                                        &resolved.code,
                                        &resolved.issuer,
                                        now_ms,
                                    ),
                                }
                            })
                            .unwrap_or(false)
                    })
                    .unwrap_or(false)
            }
            Err(_) => {
                // Keyring unavailable: fail closed, treat the opt-in as absent.
                tracing::debug!(
                    subcommand = "trustline",
                    "attestation key load failed; treating clawback opt-in as absent (fail-closed)"
                );
                false
            }
        }
    };

    // ── Build trustline preview (includes clawback gate decision) ─────────────
    let preview = TrustlinePreview::build(
        resolved.clone(),
        limit_stroops,
        issuer_flags,
        opt_in_present,
    );

    // ── Clawback gate decision (fail-closed) ──────────────────────────────────
    //
    // RefuseWithWarning: `auth_clawback_enabled = true` and no VERIFIED opt-in.
    // Mint a `TrustlineClawbackOptIn` pending entry and tell the operator to run
    // `stellar-agent approve --id <nonce> --profile <name>`.  On the next trustline invocation the
    // HMAC-verified opt-in clears the gate.
    match &preview.gate_decision {
        GateDecisionView::Proceed => {}
        GateDecisionView::RefuseWithWarning { warning } => {
            tracing::info!(
                subcommand = "trustline",
                chain = %chain.caip2_str(),
                code = %resolved.code,
                issuer = %redact_strkey_first5_last5(&resolved.issuer),
                warning = %warning,
                "clawback gate RefuseWithWarning: minting opt-in pending entry"
            );
            // Mint the opt-in pending entry so the operator can approve it.
            let uid = match process_uid_for_attestation() {
                Ok(u) => u,
                Err(e) => {
                    return Err(write_envelope(
                        out,
                        &Envelope::<()>::err_raw("trustline.uid_unavailable", e.to_string()),
                        1,
                    ));
                }
            };
            match default_approval_dir() {
                Ok(dir) => {
                    if let Err(e) = std::fs::create_dir_all(&dir) {
                        tracing::warn!(
                            subcommand = "trustline",
                            error = %e,
                            "approval dir create_all failed; opt-in entry not minted"
                        );
                    } else {
                        let store_path = dir.join(format!("{profile_name}.toml"));
                        match open_with_retry(
                            &store_path,
                            DEFAULT_RETRY_ATTEMPTS,
                            DEFAULT_RETRY_BACKOFF,
                        ) {
                            Ok(mut store) => {
                                match PendingApproval::new_trustline_clawback_opt_in_pending(
                                    network_key.to_owned(),
                                    resolved.code.clone(),
                                    resolved.issuer.clone(),
                                    uid,
                                    DEFAULT_TTL_MS,
                                ) {
                                    Ok(entry) => {
                                        let opt_in_nonce = entry.approval_nonce.clone();
                                        let opt_in_expires = entry.expires_at_unix_ms;
                                        if let Err(e) = store.insert(entry, now_ms) {
                                            tracing::warn!(
                                                subcommand = "trustline",
                                                error = %e,
                                                "opt-in entry insert failed"
                                            );
                                        } else {
                                            return Err(write_envelope(
                                                out,
                                                &Envelope::ok(serde_json::json!({
                                                    "outcome": "clawback_opt_in_required",
                                                    "warning": warning,
                                                    "opt_in_approval": {
                                                        "approval_nonce": opt_in_nonce,
                                                        "expires_at_unix_ms": opt_in_expires,
                                                        "instructions": "Run `stellar-agent approve \
                                                            --id <approval_nonce>` to record the \
                                                            clawback opt-in, then re-invoke trustline.",
                                                    },
                                                })),
                                                1,
                                            ));
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!(
                                            subcommand = "trustline",
                                            error = %e,
                                            "new_trustline_clawback_opt_in_pending failed"
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::warn!(
                                    subcommand = "trustline",
                                    error = %e,
                                    "approval store open failed for opt-in entry"
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        subcommand = "trustline",
                        error = %e,
                        "approval dir resolution failed; opt-in entry not minted"
                    );
                }
            }
            // Fall-through: render a plain refusal if the store mint failed.
            return Err(write_envelope(
                out,
                &Envelope::<()>::err_raw("trustline.clawback_gate_refused", warning),
                1,
            ));
        }
        GateDecisionView::Refuse { reason } => {
            tracing::info!(
                subcommand = "trustline",
                chain = %chain.caip2_str(),
                code = %resolved.code,
                issuer = %redact_strkey_first5_last5(&resolved.issuer),
                reason = %reason,
                "clawback gate Refuse: trustline refused (fail-closed or hard-refusal)"
            );
            return Err(write_envelope(
                out,
                &Envelope::<()>::err_raw("trustline.gate_refused", reason),
                1,
            ));
        }
    }
    Ok(preview)
}

/// The typed preview as the nested `preview` object of the output envelope.
fn trustline_preview_view(preview: &TrustlinePreview) -> serde_json::Value {
    json!({
        "code": &preview.code,
        "issuer": &preview.issuer,
        "issuer_redacted": redact_strkey_first5_last5(&preview.issuer),
        "limit_stroops": preview.limit_stroops.map(|v| v.to_string()),
        "is_pinned": preview.is_pinned,
        "issuer_flags": &preview.issuer_flags,
        "gate_decision": &preview.gate_decision,
    })
}

/// Writes the outcome of the stages after the preview as one envelope and
/// returns the exit code.
///
/// The preview sits in `data.preview` on success and in
/// `error.details.preview` on failure. An envelope that cannot be written or
/// flushed exits `1` with the failure on stderr, whatever the outcome.
fn render_trustline_outcome<T: serde::Serialize>(
    out: &mut dyn Write,
    preview: serde_json::Value,
    outcome: Result<T, Envelope<()>>,
) -> i32 {
    match outcome {
        Ok(result) => write_envelope(
            out,
            &Envelope::ok(WithPreview {
                result,
                preview: Some(preview),
            }),
            0,
        ),
        Err(envelope) => write_envelope(out, &with_preview_detail(envelope, preview), 1),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Denomination-input parser
// ─────────────────────────────────────────────────────────────────────────────

/// Parses the `--asset` CLI string into a `DenominationInput`.
///
/// Grammar:
/// - Starts with `C` and is 56 chars → `SacAddress`
/// - Contains `:` → `CodeAndIssuer { code, issuer }` (split on first `:`)
/// - Otherwise → `BareCode`
fn parse_denomination_input(asset: &str) -> DenominationInput {
    if asset.len() == 56 && asset.starts_with('C') {
        return DenominationInput::SacAddress(asset.to_owned());
    }
    if let Some(colon) = asset.find(':') {
        let (code, rest) = asset.split_at(colon);
        return DenominationInput::CodeAndIssuer {
            code: code.to_owned(),
            issuer: rest[1..].to_owned(),
        };
    }
    DenominationInput::BareCode(asset.to_owned())
}

// ─────────────────────────────────────────────────────────────────────────────
// Attestation key loader (for HMAC-verified opt-in gate)
// ─────────────────────────────────────────────────────────────────────────────

/// Loads the per-profile HMAC-SHA256 attestation key from the platform keyring.
///
/// Returns the raw 32-byte key for use with
/// [`stellar_agent_core::approval::store::PendingApprovalStore::verify_attested_trustline_clawback_opt_in`].
/// The caller MUST wrap the returned bytes in `zeroize::Zeroizing` to
/// guarantee erasure on drop.
///
/// # Errors
///
/// Returns a non-displayable unit error when the keyring entry is missing,
/// base64-decodes to the wrong length, or is unavailable.  The call site treats
/// all failures as fail-closed (opt-in absent).
fn load_attestation_key_for_verify(
    profile: &stellar_agent_core::profile::schema::Profile,
    profile_name: &str,
) -> Result<[u8; 32], ()> {
    use stellar_agent_core::approval::attest::ATTESTATION_KEY_FIELD;
    use stellar_agent_core::profile::owner_key;
    let entry_ref = &profile.attestation_key_id;
    // An owner refusal reads as opt-in absent, like every other failure here;
    // its code is logged at warn because only the operator can fix it.
    let owner_refusal = |e: &WalletError| {
        tracing::warn!(
            profile = %profile_name,
            code = %e.code(),
            "attestation key refused for trustline opt-in verify (fail closed)"
        );
    };
    owner_key::refuse_owner_key_coordinate(entry_ref, ATTESTATION_KEY_FIELD)
        .map_err(|e| owner_refusal(&e))?;
    let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).map_err(|e| {
        // Fail-closed: the outward contract is a non-displayable unit error
        // (opt-in absent). The classified cause is preserved at debug for
        // operator forensics only.
        tracing::debug!(
            cause = ?classify_keyring_operation_error(&e, KeyringOperation::Construct, &entry_ref.service),
            "attestation key entry open failed for trustline opt-in verify (fail-closed)"
        );
    })?;
    let raw = entry.get_password().map_err(|e| {
        tracing::debug!(
            cause = ?classify_keyring_operation_error(&e, KeyringOperation::Read, &entry_ref.service),
            "attestation key read failed for trustline opt-in verify (fail-closed)"
        );
    })?;
    let bytes = URL_SAFE_NO_PAD.decode(raw.trim()).map_err(|_| ())?;
    if bytes.len() != 32 {
        return Err(());
    }
    owner_key::refuse_owner_public_key(
        &bytes,
        &owner_key::OwnerKeyContext::for_profile(profile_name, profile),
        ATTESTATION_KEY_FIELD,
    )
    .map_err(|e| owner_refusal(&e))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// Renders a keyring signer-load error preserving its original code and message.
fn signer_load_failure_envelope(e: &WalletError) -> Envelope<()> {
    Envelope::<()>::err_raw(e.code(), e.to_string())
}

// ─────────────────────────────────────────────────────────────────────────────
// Mainnet pipeline
// ─────────────────────────────────────────────────────────────────────────────

/// Runs the trustline on a mainnet profile.
///
/// The stored profile of the explicit selection replaces the merged one at
/// the write context, and every later step reads it from the context. The
/// verb's own steps run up to the clawback gate and the bound witness, and
/// [`authorize_and_submit`] runs the rest with the enrolled keyring signer,
/// calling the authorized submit directly.
async fn run_mainnet_pipeline<InitKeyring>(
    args: &TrustlineArgs,
    resolved: &crate::common::ResolvedProfileName,
    profile: &Profile,
    init_keyring: InitKeyring,
    out: &mut dyn Write,
) -> i32
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let context = match mainnet_context(profile, resolved, MainnetEndpointFlags::default()) {
        Ok(context) => context,
        Err(e) => return write_envelope(out, &Envelope::<()>::err(&e), 1),
    };
    let net_context = context.network_context();
    let profile = context.profile();
    let name = context.profile_name();
    if let Err(envelope) = require_v1_engine("trustline", &context) {
        return write_envelope(out, &envelope, 1);
    }
    if let Err(e) = init_keyring() {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }
    let profiles_dir = match mainnet_profiles_dir() {
        Ok(dir) => dir,
        Err(e) => return write_envelope(out, &Envelope::<()>::err(&e), 1),
    };
    if let Err(envelope) = validate_from_address(&args.from) {
        return write_envelope(out, &envelope, 1);
    }
    let asset = match resolve_trustline_asset(&args.asset, context.network_passphrase(), None) {
        Ok(asset) => asset,
        Err(envelope) => return write_envelope(out, &envelope, 1),
    };
    // The reconcile pass below can settle, so the enablement verifies the
    // snapshot's primary and oracle hosts before any client is built; the
    // engine reloads after the pass, so the evaluation reads the window
    // state the pass left.
    let enabled = match load_mainnet_policy_engine(
        "trustline",
        "trustline.policy_engine_unavailable",
        &context,
        resolved.source,
        &profiles_dir,
    ) {
        Ok(policy) => policy,
        Err(envelope) => return write_envelope(out, &envelope, 1),
    };

    // One client serves every read, the resolver and the send.
    let client = match init_primary_client(context.primary_client()) {
        Ok(client) => client,
        Err(envelope) => return write_envelope(out, &envelope, 1),
    };
    let budget = stellar_agent_network::PRE_SEND_BUDGET;
    if let Err(e) = check_endpoint_identity(
        &client,
        &net_context,
        context.profile().protection_requirements(),
        budget,
    )
    .await
    {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }
    // The check precedes the issuer and source reads, and the source read
    // runs under the check's deadline; the summary names the ledger the
    // check observed.
    let readiness_deadline = stellar_agent_network::operational::readiness_deadline();
    let operational = match check_endpoint_ready(&client, readiness_deadline).await {
        Ok(report) => report,
        Err(e) => return write_envelope(out, &Envelope::<()>::err(&e), 1),
    };
    let (issuer_account_view, issuer_flags) =
        match fetch_issuer_account(&client, &asset.issuer, false).await {
            Ok(fetched) => fetched,
            Err(envelope) => return write_envelope(out, &envelope, 1),
        };
    let requested = Asset::trustline_request(&asset.code, &asset.issuer);
    let source_account_view = match read_within_readiness_deadline(
        readiness_deadline,
        fetch_account(&client, &args.from, &requested),
    )
    .await
    {
        Ok(view) => view,
        Err(e @ WalletError::Network(NetworkError::EndpointNotReady { .. })) => {
            return write_envelope(out, &Envelope::<()>::err(&e), 1);
        }
        Err(e) => {
            return write_envelope(
                out,
                &Envelope::<()>::err_raw("trustline.source_account_fetch_failed", e.to_string()),
                1,
            );
        }
    };
    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(v) => v,
        Err(e) => {
            return write_envelope(
                out,
                &Envelope::<()>::err_raw("wallet.clock_error", e.to_string()),
                1,
            );
        }
    };
    crate::commands::submission_record::reconcile_open_reservations(
        profile,
        name,
        crate::common::profile_access::ProfileOrigin::Persisted,
        &client,
        crate::commands::submission_record::settlement_oracle_in(profile, &net_context).as_ref(),
        now_ms,
        args.business_id.as_deref(),
    )
    .await;

    // The intent the business id binds needs the verified policy and the
    // request facts only, so a retained operation answers before the
    // envelope is built.
    let policy = match reload_mainnet_policy_engine(
        "trustline",
        "trustline.policy_engine_unavailable",
        &context,
        enabled,
    ) {
        Ok(policy) => policy,
        Err(envelope) => return write_envelope(out, &envelope, 1),
    };
    let fee_choice = match parse_trustline_fee_choice(args.classic_base.as_deref()) {
        Ok(choice) => choice,
        Err(envelope) => return write_envelope(out, &envelope, 1),
    };
    // The id is checked where the run first needs it, after every refusal
    // a run without one gives, so their codes stay.
    let business_id = match mainnet_business_id(args.business_id.as_deref()) {
        Ok(id) => id,
        Err(e) => return write_envelope(out, &Envelope::<()>::err(&e), 1),
    };
    let payload = stellar_agent_core::approval::IntentPayload::Trustline {
        issuer: asset.issuer.clone(),
        code: asset.code.clone(),
        limit_stroops: args.limit_stroops.unwrap_or(i64::MAX),
    };
    let operation = match classic_start(
        &context,
        &policy.verified,
        business_id,
        &args.from,
        fee_choice,
        &stellar_xdr::Memo::None,
        stellar_agent_network::operation_entry::IdentityFacts::Intent(payload.clone()),
    ) {
        Ok(ClassicStart::Proceed(operation)) => operation,
        Ok(ClassicStart::Replay(view)) => {
            return write_replay(out, stellar_agent_core::envelope::OutputFormat::Json, &view);
        }
        Err(e) => return write_envelope(out, &Envelope::<()>::err(&e), 1),
    };

    let built = match build_change_trust(
        args,
        profile,
        &client,
        context.chain(),
        &asset,
        &source_account_view,
        fee_choice,
    )
    .await
    {
        Ok(built) => built,
        Err(envelope) => return write_envelope(out, &envelope, 1),
    };
    let candidate = operation.candidate(&built.envelope_xdr);
    let total_fee = match envelope_total_fee(&candidate) {
        Ok(fee) => fee,
        Err(e) => return write_envelope(out, &Envelope::<()>::err(&e), 1),
    };
    // The leg names the asset the envelope carries: the resolved code and issuer.
    let leg_asset = format!("{}:{}", asset.code, asset.issuer);
    let policy_args = with_total_fee(trustline_policy_args(&args.from, &leg_asset), total_fee);
    let floor = match mainnet_floor_source_requesting(
        &context,
        &client,
        &policy.verified,
        "stellar_trustline",
        &source_account_view.account_id,
        &requested,
    )
    .await
    {
        Ok(floor) => floor,
        Err(e) => return write_envelope(out, &floor_error_envelope(&e, "trustline"), 1),
    };
    let source_adapter = AccountViewAdapter::new(&source_account_view);
    let evaluation = match evaluate_mainnet_policy(
        &policy.verified,
        profile,
        "stellar_trustline",
        stellar_agent_core::policy::ToolValueKind::MovesValue,
        context.chain().caip2_str(),
        &policy_args,
        Some(FloorSource::view_or(floor.as_ref(), &source_adapter)),
        None,
    ) {
        Ok(evaluation) => evaluation,
        Err(refusal) => {
            return write_envelope(
                out,
                &crate::common::mainnet_confirm::render_authority_refusal("trustline", refusal),
                1,
            );
        }
    };
    let signing = match bind_signing(
        &context,
        operation,
        Staging {
            policy: &policy.verified,
            tool: OperationTool::CliTrustline,
            kind: OperationKind::Trustline,
            built: &built.envelope_xdr,
            payload,
            verdict: evaluation.verdict,
        },
    ) {
        Ok(Bound::Sign(signing)) => signing,
        Ok(Bound::Replay(view)) => {
            return write_replay(out, stellar_agent_core::envelope::OutputFormat::Json, &view);
        }
        Err(e) => return write_envelope(out, &Envelope::<()>::err(&e), 1),
    };

    let body = &policy.body;
    if let Err(e) = check_classic_fee_cap_signed(
        signing.fee_per_op_stroops(),
        classic_fee_source(built.fee_choice, FeeSource::ProfileDefault),
        profile,
        Some(body.classic_max_fee_per_op_stroops),
    ) {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }
    let effective_cap = effective_classic_fee_cap(profile, body.classic_max_fee_per_op_stroops);
    if let Err(e) = crate::commands::value_audit::require_value_audit_writer(profile, name) {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }
    // The clawback opt-in is read after the audit pre-flight, as on testnet.
    let preview = match clawback_gate(
        out,
        profile,
        name,
        context.chain(),
        &asset,
        issuer_flags.as_ref(),
        args.limit_stroops,
        Some(&policy.verified),
    ) {
        Ok(preview) => preview,
        Err(code) => return code,
    };
    let preview_view = trustline_preview_view(&preview);

    let thresholds = stellar_agent_core::cross_check::ThresholdSet::from_profile_and_signed(
        profile,
        body.cross_check_thresholds.as_ref(),
    );
    let outcome = async {
        let source = AccountObservation::from_view(&source_account_view)
            .map_err(|error| Envelope::<()>::err(&error))?;
        let inputs = TrustlineWitnessInputs {
            source,
            issuer: IssuerObservation::from_view(&asset.issuer, issuer_account_view.as_ref()),
        };
        let cross_check = obtain_classic_witness_bound(
            profile,
            &net_context,
            CrossCheckValue::Unvalued,
            inputs.clone(),
            signing.checked(),
            &thresholds,
            "stellar_trustline",
        )
        .await
        .map_err(|error| Envelope::<()>::err(&error))?;
        let submitted = authorize_and_submit(MainnetWriteRequest {
            context: &context,
            profiles_dir: &profiles_dir,
            verb: "trustline",
            tool: "stellar_trustline",
            consumer: MainnetConsumer::CliTrustline,
            unsigned_xdr: signing.stored(),
            client: &client,
            probe_deadline: stellar_agent_network::PRE_SEND_BUDGET,
            submit_timeout: submit_timeout(args.timeout_seconds, profile),
            source: &args.from,
            source_flag: "--from",
            signer: MainnetSignerChoice::Keyring,
            policy: &policy,
            evaluation: &evaluation,
            effective_cap,
            witness: cross_check.witness(),
            ledger: operational,
            operation: Some(signing.handle()),
            rebuild: signing.rebuild(
                built.fee_choice,
                (default_fee_per_op(profile), FeeSource::ProfileDefault),
                inputs,
                &thresholds,
            ),
        })
        .await?;
        let cross_check = submitted.cross_check(&cross_check).view();
        let SubmissionResult {
            tx_hash, ledger, ..
        } = submitted.result;
        Ok(TrustlineSubmitted::new(
            args,
            &asset,
            tx_hash,
            ledger,
            cross_check,
        ))
    }
    .await;
    render_trustline_outcome(out, preview_view, outcome)
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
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
            for stage in 0..1 {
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
                let mut args = TrustlineArgs {
                    profile: None,
                    from: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".into(),
                    asset: "USDC".into(),
                    limit_stroops: None,
                    classic_base: None,
                    timeout_seconds: None,
                    business_id: None,
                };
                args.profile = Some("entry".into());
                args.business_id = Some("admission-control".into());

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
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn protected_trustline_build_uses_profile_bounds() {
        use crate::test_rpc::bounds;
        let _home = crate::test_rpc::zero_config();
        let clock = stellar_agent_network::clock::set_now_ms_for_test(bounds::NOW);
        let mut profile = Profile::builder_testnet("s", "a", "n", "a")
            .with_noop_engine()
            .build();
        let from = bounds::source();
        let issuer = bounds::destination();
        let mut args = TrustlineArgs {
            profile: None,
            from: from.clone(),
            asset: format!("USD:{issuer}"),
            limit_stroops: None,
            classic_base: Some("137".into()),
            timeout_seconds: None,
            business_id: None,
        };
        let resolved = resolve_denomination(
            DenominationInput::CodeAndIssuer {
                code: "USD".into(),
                issuer,
            },
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
        )
        .unwrap();
        let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
        let source = AccountView::new(
            from,
            91,
            0,
            vec![],
            stellar_agent_network::ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        );
        let fee_choice = parse_trustline_fee_choice(args.classic_base.as_deref()).unwrap();
        for limit in [None, Some(12345), Some(0)] {
            args.limit_stroops = limit;
            profile = bounds::profile(false, &args.from, "https://rpc.example");
            let standard = build_change_trust(
                &args,
                &profile,
                &client,
                profile.chain_id,
                &resolved,
                &source,
                fee_choice,
            )
            .await
            .unwrap();
            profile = bounds::profile(true, &args.from, "https://rpc.example");
            let protected = build_change_trust(
                &args,
                &profile,
                &client,
                profile.chain_id,
                &resolved,
                &source,
                fee_choice,
            )
            .await
            .unwrap();
            bounds::terms(&standard.envelope_xdr, &protected.envelope_xdr);
        }
        drop(clock);
        let _failure = stellar_agent_network::clock::set_clock_error_for_test();
        let failure = build_change_trust(
            &args,
            &profile,
            &client,
            profile.chain_id,
            &resolved,
            &source,
            fee_choice,
        )
        .await
        .err()
        .unwrap();
        let value = serde_json::to_value(failure).unwrap();
        assert_eq!(value["error"]["code"], "trustline.envelope_build_failed");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn classic_structural_refusal_precedes_halt() {
        use stellar_agent_core::profile::halt;
        for stage in 0..1 {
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
                let mut args = TrustlineArgs {
                    profile: None,
                    from: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".into(),
                    asset: "USDC".into(),
                    limit_stroops: None,
                    classic_base: None,
                    timeout_seconds: None,
                    business_id: None,
                };
                args.profile = Some("entry".into());

                let _ = bad_flags;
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
                let expected = if !stellar_agent_core::build_info::MAINNET_WRITE {
                    "network.mainnet_write_forbidden"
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

    #[test]
    fn pre_send_timeout_preserves_classic_value_envelope() {
        let error = WalletError::Network(NetworkError::PreSendTimeout {
            read: "signer-set read".to_owned(),
            budget_secs: 30,
        });
        let envelope = trustline_submission_error(&error, "");
        let detail = envelope.error.as_ref().unwrap();
        assert_eq!(detail.code, "network.pre_send_timeout");
        assert!(detail.details.is_none());
        for verb in ["pay", "claim", "accounts create"] {
            let mut expected = crate::commands::submission_record::error_envelope(&error, "", verb);
            // Each envelope gets a fresh correlation ID.
            expected.request_id.clone_from(&envelope.request_id);
            assert_eq!(
                serde_json::to_value(&envelope).unwrap(),
                serde_json::to_value(expected).unwrap(),
                "trustline must preserve the same envelope as {verb}"
            );
        }
    }

    // ── attestation-key read is fail-closed ───────────────────────────────────

    /// The trustline opt-in attestation-key read is fail-closed: even a
    /// classified environmental keyring failure (a non-interactive Windows
    /// session) surfaces as the opaque unit error (opt-in absent), never a
    /// distinguishable outward error.
    #[test]
    #[serial_test::serial]
    fn load_attestation_key_for_verify_is_fail_closed_on_environmental_failure() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let profile = Profile::builder_testnet_named(
            "trustline-attest-no-logon-test",
            "stellar-agent-signer",
            "trustline-attest-no-logon-test",
            "stellar-agent-nonce",
            "trustline-attest-no-logon-test",
        )
        .build();
        let entry_ref = &profile.attestation_key_id;
        stellar_agent_test_support::keyring_mock::inject_no_logon_session(
            &entry_ref.service,
            &entry_ref.account,
        )
        .unwrap();
        assert_eq!(
            load_attestation_key_for_verify(&profile, "trustline-attest-no-logon-test"),
            Err(())
        );
    }

    /// The opt-in verify reads a key equal to the owner public key in the
    /// older form as opt-in absent and logs the code at `warn`, without the
    /// raw value. A G-strkey owner value and an owner-namespace coordinate
    /// read as absent too.
    #[test]
    #[serial_test::serial]
    fn load_attestation_key_for_verify_refuses_owner_key_forms() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::KeyringEntryRef;
        stellar_agent_test_support::keyring_mock::install().ok();
        let name = "trustline-attest-owner";
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        let put = |entry_ref: &KeyringEntryRef, value: &str| {
            KeyringEntry::new(&entry_ref.service, &entry_ref.account)
                .unwrap()
                .set_password(value)
                .unwrap();
        };
        let older_form = URL_SAFE_NO_PAD.encode([0x5e_u8; 32]);
        put(&profile.attestation_key_id, &older_form);
        assert!(load_attestation_key_for_verify(&profile, name).is_ok());

        put(&KeyringEntryRef::default_owner_key(name), &older_form);
        let mut result = Ok([0; 32]);
        let logs = stellar_agent_test_support::with_captured_logs(|| {
            result = load_attestation_key_for_verify(&profile, name);
        });
        assert!(result.is_err(), "the owner key reads as opt-in absent");
        assert!(!logs.contains(&older_form), "the raw value is never logged");
        assert!(logs.contains("WARN"), "{logs}");
        assert!(
            logs.contains("validation.key_matches_owner_public_key"),
            "{logs}"
        );

        put(
            &profile.attestation_key_id,
            &stellar_agent_core::profile::owner_key::encode_owner_public_key(&[0x5e; 32]),
        );
        assert!(
            load_attestation_key_for_verify(&profile, name).is_err(),
            "a G-strkey reads as opt-in absent"
        );

        profile.attestation_key_id = KeyringEntryRef::new("stellar-agent-owner-B", "default");
        let logs = stellar_agent_test_support::with_captured_logs(|| {
            result = load_attestation_key_for_verify(&profile, name);
        });
        assert!(
            result.is_err(),
            "an owner coordinate reads as opt-in absent"
        );
        assert!(
            logs.contains("validation.key_matches_owner_public_key"),
            "{logs}"
        );
    }

    // ── parse_denomination_input variants ─────────────────────────────────────

    #[test]
    fn parse_input_bare_code() {
        let input = parse_denomination_input("USDC");
        assert!(
            matches!(input, DenominationInput::BareCode(ref c) if c == "USDC"),
            "expected BareCode, got: {input:?}"
        );
    }

    #[test]
    fn parse_input_code_issuer() {
        let issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
        let asset = format!("USDC:{issuer}");
        let input = parse_denomination_input(&asset);
        assert!(
            matches!(
                &input,
                DenominationInput::CodeAndIssuer { code, issuer: i }
                if code == "USDC" && i == issuer
            ),
            "expected CodeAndIssuer, got: {input:?}"
        );
    }

    #[test]
    fn parse_input_sac_address() {
        let sac = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let input = parse_denomination_input(sac);
        assert!(
            matches!(input, DenominationInput::SacAddress(_)),
            "expected SacAddress, got: {input:?}"
        );
    }

    #[test]
    fn parse_input_short_c_prefix_is_bare_code() {
        let input = parse_denomination_input("CUPS");
        assert!(
            matches!(input, DenominationInput::BareCode(_)),
            "short C-prefixed string must be BareCode, got: {input:?}"
        );
    }

    // ── USDT refused at resolve step ──────────────────────────────────────────

    #[test]
    fn usdt_bare_code_refused_by_resolver() {
        let input = parse_denomination_input("USDT");
        let result = resolve_denomination(input, "Test SDF Network ; September 2015");
        assert!(
            result.is_err(),
            "USDT bare code must be refused by resolver"
        );
        let err = result.unwrap_err();
        assert!(
            matches!(
                err,
                stellar_agent_stablecoin::resolve::ResolveError::UsdtRefused
            ),
            "expected UsdtRefused, got: {err:?}"
        );
        let env = resolve_trustline_asset("USDT", "Test SDF Network ; September 2015", None)
            .expect_err("USDT must produce trustline.denomination_refused");
        assert_eq!(env.error.unwrap().code, "trustline.denomination_refused");
    }

    #[test]
    fn usdt_lowercase_refused_by_resolver() {
        let input = parse_denomination_input("usdt");
        let result = resolve_denomination(input, "Test SDF Network ; September 2015");
        assert!(result.is_err(), "USDT (lowercase) must be refused");
    }

    // ── lookalike denylist ────────────────────────────────────────────────────

    #[test]
    fn eurau_lookalike_1_refused_by_resolver() {
        let input = parse_denomination_input(
            "EURAU:GCMHTNLK3N2QYQENZTJAKO34J3GGNL26BILAWPWVRB37JLV7TXDBHNFT",
        );
        let result = resolve_denomination(input, "Test SDF Network ; September 2015");
        assert!(
            matches!(
                result.unwrap_err(),
                stellar_agent_stablecoin::resolve::ResolveError::LookalikeRefused { .. }
            ),
            "EURAU lookalike must be refused"
        );
    }

    // ── bare unknown code refused ─────────────────────────────────────────────

    #[test]
    fn bare_unknown_code_refused_as_unpinned() {
        let input = parse_denomination_input("FOO");
        let result = resolve_denomination(input, "Test SDF Network ; September 2015");
        assert!(
            matches!(
                result.unwrap_err(),
                stellar_agent_stablecoin::resolve::ResolveError::UnpinnedBareCode { .. }
            ),
            "bare unknown code must be refused as unpinned"
        );
    }

    // ── mainnet refusal ahead of the keyring and the endpoint ────────────────

    /// Runs a trustline on the mainnet profile `trustline-mainnet`, which the
    /// injected loader answers and nothing persists, and returns the exit
    /// code, the rendered envelope, the requests the endpoint received and
    /// the initializer's calls.
    async fn run_unpersisted_mainnet() -> (i32, serde_json::Value, usize, usize) {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _env = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut output = Vec::new();
        let rpc = wiremock::MockServer::start().await;
        let args = TrustlineArgs {
            profile: Some("trustline-mainnet".to_owned()),
            from: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".to_owned(),
            asset: "USDC".to_owned(),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: None,
            business_id: None,
        };
        let code = run_with_dependencies(
            &args,
            crate::test_rpc::ImplicitSelection::loader(&rpc.uri()),
            crate::test_rpc::counting_initializer(&calls),
            &mut output,
        )
        .await;
        let rendered: serde_json::Value = serde_json::from_slice(&output).unwrap();
        let requests = rpc.received_requests().await.unwrap().len();
        (code, rendered, requests, calls.get())
    }

    /// Without `mainnet-write` a mainnet profile is refused at entry,
    /// before halt, the keyring initializer and any request.
    #[cfg(not(feature = "mainnet-write"))]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_refuses_mainnet_before_keyring_and_any_request() {
        let (code, rendered, requests, calls) = run_unpersisted_mainnet().await;
        assert_eq!(code, 1, "a mainnet trustline must exit with code 1");
        assert_eq!(rendered["error"]["code"], "network.mainnet_write_forbidden");
        assert_eq!(requests, 0, "a mainnet trustline must send no request");
        assert_eq!(calls, 0, "the keyring is never initialized");
    }

    /// With `mainnet-write` the write context loads the stored profile, and
    /// an absent profile file refuses before the keyring initializer and
    /// before any request.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_refuses_mainnet_before_keyring_and_any_request() {
        let (code, rendered, requests, calls) = run_unpersisted_mainnet().await;
        assert_eq!(code, 1, "a mainnet trustline must exit with code 1");
        assert_eq!(rendered["error"]["code"], "validation.profile_not_found");
        assert_eq!(requests, 0, "a mainnet trustline must send no request");
        assert_eq!(calls, 0, "the keyring is never initialized");
    }

    /// A mainnet profile selected without `--profile` refuses before the
    /// keyring, in both builds.
    async fn assert_implicit_selection_refused(source: crate::test_rpc::ImplicitSource) {
        let selection = crate::test_rpc::ImplicitSelection::new(source);
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut output = Vec::new();
        let args = TrustlineArgs {
            profile: None,
            from: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".to_owned(),
            asset: "USDC".to_owned(),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: None,
            business_id: None,
        };
        let code = run_with_dependencies(
            &args,
            crate::test_rpc::ImplicitSelection::loader("https://rpc.example.invalid"),
            crate::test_rpc::counting_initializer(&calls),
            &mut output,
        )
        .await;
        assert_eq!(code, 1);
        let rendered: serde_json::Value = serde_json::from_slice(&output).unwrap();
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

    // ── keyring store initialisation ordering ─────────────────────────────────

    #[tokio::test]
    #[serial_test::serial]
    async fn run_initialises_keyring_store_before_signer_resolution() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use stellar_agent_core::error::AuthError;

        // The keyring initialiser must be invoked on the run() path, after the
        // profile load and before the signer is resolved from the keyring.
        // Both dependencies are injected, so no OS keychain or on-disk profile
        // is touched and no process-global keyring store is registered — hence
        // this test needs no `#[serial]`.  The injected initialiser returns an
        // error so the run bails at that step, which proves the store
        // initialisation gates the path ahead of signer resolution.
        let profile_loaded = Arc::new(AtomicBool::new(false));
        let init_invoked = Arc::new(AtomicBool::new(false));

        let loaded_writer = Arc::clone(&profile_loaded);
        let loaded_reader = Arc::clone(&profile_loaded);
        let init_writer = Arc::clone(&init_invoked);

        let args = TrustlineArgs {
            profile: Some("keyring-order-test".to_owned()),
            from: String::new(),
            asset: String::new(),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: None,
            business_id: None,
        };

        let code = run_with_dependencies(
            &args,
            move |_name| {
                loaded_writer.store(true, Ordering::SeqCst);
                Ok(Profile::builder_testnet_named(
                    "keyring-order-test",
                    "stellar-agent-signer",
                    "keyring-order-test",
                    "stellar-agent-nonce",
                    "keyring-order-test",
                )
                .build())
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
            "run must initialise the keyring store before resolving the signer"
        );
        assert_eq!(
            code, 1,
            "run must surface the keyring init failure instead of reaching signer resolution"
        );
    }

    // ── One envelope on stdout ────────────────────────────────────────────────

    const ONE_ENVELOPE_FROM: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    const ONE_ENVELOPE_ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

    /// The preview a `USDC:<issuer>` trustline renders when the issuer sets
    /// no flags.
    fn usdc_preview() -> TrustlinePreview {
        let resolved = resolve_denomination(
            DenominationInput::CodeAndIssuer {
                code: "USDC".to_owned(),
                issuer: ONE_ENVELOPE_ISSUER.to_owned(),
            },
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
        )
        .unwrap();
        TrustlinePreview::build(resolved, None, Some(&AccountFlagsView::from_raw(0)), false)
    }

    /// The success payload of a submitted `USDC` trustline.
    fn submitted_usdc(preview: &TrustlinePreview) -> TrustlineSubmitted {
        TrustlineSubmitted {
            status: "submitted",
            action: "change_trust",
            code: "USDC".to_owned(),
            issuer_redacted: redact_strkey_first5_last5(ONE_ENVELOPE_ISSUER),
            limit_stroops: None,
            is_pinned: preview.is_pinned,
            tx_hash: "ab".repeat(32),
            ledger: 7,
            cross_check: CrossCheckView {
                status: "skipped".to_owned(),
                reason: Some("oracle_not_configured".to_owned()),
                provider: None,
                ledger: None,
            },
            business_id: None,
        }
    }

    /// A submitted trustline prints exactly one JSON document: the result
    /// envelope, with the preview nested at `data.preview`.
    #[test]
    fn a_submitted_trustline_prints_one_envelope_with_the_preview_in_data() {
        let preview = usdc_preview();
        let submitted = submitted_usdc(&preview);
        let mut out = Vec::new();
        let code =
            render_trustline_outcome(&mut out, trustline_preview_view(&preview), Ok(submitted));
        assert_eq!(code, 0);
        let envelope = crate::common::render::single_json_document(&out);
        assert_eq!(envelope["ok"], true, "{envelope}");
        let data = &envelope["data"];
        assert_eq!(data["status"], "submitted", "{envelope}");
        assert_eq!(data["tx_hash"], "ab".repeat(32), "{envelope}");
        assert_eq!(data["ledger"], 7, "{envelope}");
        assert_eq!(
            data["cross_check"],
            json!({"status": "skipped", "reason": "oracle_not_configured"}),
            "{envelope}"
        );
        assert_eq!(data["preview"]["code"], "USDC", "{envelope}");
        assert_eq!(data["preview"]["issuer"], ONE_ENVELOPE_ISSUER, "{envelope}");
        assert_eq!(
            data["preview"]["gate_decision"]["kind"], "proceed",
            "{envelope}"
        );
        assert!(data.get("stage").is_none(), "{envelope}");
    }

    /// A submitted trustline whose envelope cannot be written or flushed
    /// exits `1`: the result never reached the caller.
    #[test]
    fn a_submitted_trustline_whose_output_fails_exits_one() {
        use crate::common::render::FailingWriter;
        let preview = usdc_preview();
        for mut writer in [FailingWriter::Write, FailingWriter::Flush] {
            let code = render_trustline_outcome(
                &mut writer,
                trustline_preview_view(&preview),
                Ok(submitted_usdc(&preview)),
            );
            assert_eq!(code, 1, "{writer:?}");
        }
    }

    /// Returns only the account entries from `accounts` whose ledger keys the
    /// `getLedgerEntries` request `body` asked for.
    fn requested_ledger_entries_for(
        body: &serde_json::Value,
        accounts: &[&str],
    ) -> serde_json::Value {
        let requested: Vec<&str> = body["params"]["keys"]
            .as_array()
            .map(|keys| keys.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        let mut result =
            stellar_agent_test_support::signed_envelope::ledger_entries_result_for(accounts);
        if let Some(entries) = result["entries"].as_array_mut() {
            entries.retain(|entry| {
                entry["key"]
                    .as_str()
                    .is_some_and(|key| requested.contains(&key))
            });
        }
        result
    }

    /// Runs a `USDC` trustline of profile `name` with `--fee fee` against a
    /// mocked endpoint, under a profile fee cap of 1000 stroops, and returns
    /// the one envelope it printed and the methods the endpoint received.
    async fn run_with_fee(name: &str, fee: &str) -> (serde_json::Value, Vec<String>) {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let rpc = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(|request: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let result = match body["method"].as_str().unwrap_or("") {
                    "getLedgerEntries" => requested_ledger_entries_for(
                        &body,
                        &[ONE_ENVELOPE_FROM, ONE_ENVELOPE_ISSUER],
                    ),
                    "getNetwork" => {
                        stellar_agent_test_support::signed_envelope::get_network_result(
                            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                        )
                    }
                    other => crate::test_rpc::operational_result(other)
                        .unwrap_or_else(|| serde_json::json!({})),
                };
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": result,
                }))
            })
            .mount(&rpc)
            .await;
        let mut profile =
            Profile::builder_testnet_named(name, "svc-one-envelope", ONE_ENVELOPE_FROM, "n", "a")
                .with_noop_engine()
                .build();
        profile.rpc_url = rpc.uri();
        profile.classic_max_fee_per_op_stroops = Some(1000);
        profile.audit_log_path = home.path().join("audit").join(format!("{name}.jsonl"));
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let audit_key = &profile.audit_log_hash_chain_key_id;
        KeyringEntry::new(&audit_key.service, &audit_key.account)
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode([0x3a; 32]))
            .unwrap();

        let args = TrustlineArgs {
            profile: Some(name.to_owned()),
            from: ONE_ENVELOPE_FROM.to_owned(),
            asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
            limit_stroops: None,
            classic_base: Some(fee.to_owned()),
            timeout_seconds: None,
            business_id: None,
        };
        let mut out = Vec::new();
        let loaded = profile.clone();
        let code =
            run_with_dependencies(&args, move |_| Ok(loaded.clone()), || Ok(()), &mut out).await;
        assert_eq!(code, 1);
        let envelope = crate::common::render::single_json_document(&out);
        let methods: Vec<String> = rpc
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter_map(|request| {
                serde_json::from_slice::<serde_json::Value>(&request.body)
                    .ok()
                    .and_then(|body| body["method"].as_str().map(str::to_owned))
            })
            .collect();
        (envelope, methods)
    }

    /// A failure after the preview stage prints exactly one JSON document:
    /// the error envelope, with the preview nested at `error.details.preview`.
    ///
    /// `--fee 5000` above the profile's 1000-stroop cap passes every gate up
    /// to the preview and fails at the fee cap check after it, before any
    /// submission.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_failure_after_the_preview_prints_one_envelope_with_the_preview_in_details() {
        let (envelope, methods) = run_with_fee("trustline-one-envelope", "5000").await;

        assert_eq!(envelope["ok"], false, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "fees.percentile_exceeds_cap",
            "{envelope}"
        );
        let preview = &envelope["error"]["details"]["preview"];
        assert_eq!(preview["code"], "USDC", "{envelope}");
        assert_eq!(preview["issuer"], ONE_ENVELOPE_ISSUER, "{envelope}");
        assert_eq!(preview["gate_decision"]["kind"], "proceed", "{envelope}");
        assert!(
            !methods
                .iter()
                .any(|m| m == "getFeeStats" || m == "sendTransaction"),
            "the fee cap check fails before any later request: {methods:?}"
        );
    }

    /// The fee is parsed with the envelope build, before the policy and the
    /// preview, so a malformed fee refuses with one envelope that carries no
    /// preview, before the fee-statistics request or any submission.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_malformed_fee_refuses_before_the_preview() {
        let (envelope, methods) = run_with_fee("trustline-malformed-fee", "bogus").await;

        assert_eq!(envelope["ok"], false, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "trustline.invalid_fee",
            "{envelope}"
        );
        assert!(envelope["error"].get("details").is_none(), "{envelope}");
        assert!(
            !methods
                .iter()
                .any(|m| m == "getFeeStats" || m == "sendTransaction"),
            "the fee parse fails before any later request: {methods:?}"
        );
        let invalid_from = validate_from_address("not-a-g-strkey")
            .expect_err("non-G-strkey must produce trustline.invalid_from");
        assert_eq!(invalid_from.error.unwrap().code, "trustline.invalid_from");
        assert!(validate_from_address(ONE_ENVELOPE_FROM).is_ok());
    }

    // ── Submit timeout ────────────────────────────────────────────────────────

    /// Runs the stages after the preview for a `USDC` trustline of profile
    /// `name`, whose `submit_timeout_seconds` is `configured`, from a seeded
    /// keyring signer with `--timeout-seconds` set to `flag`. The submission
    /// step records the timeout it is handed and refuses, and the helper
    /// returns that timeout.
    ///
    /// The fee comes from the profile default, so no request reaches the
    /// unroutable endpoint the client names. Each call takes its own profile
    /// name: the process-wide audit registry and the keyring tip anchor bind a
    /// profile name to one audit log.
    async fn forwarded_submit_timeout(
        name: &str,
        configured: Option<u64>,
        flag: Option<u64>,
    ) -> std::time::Duration {
        const SEED: [u8; 32] = [0x5c; 32];

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed(SEED);
        let mut profile =
            Profile::builder_testnet_named(name, "svc-submit-timeout", &from, "n", "a")
                .with_noop_engine()
                .build();
        profile.audit_log_path = home.path().join("audit").join(format!("{name}.jsonl"));
        profile.submit_timeout_seconds = configured;

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let audit_key = &profile.audit_log_hash_chain_key_id;
        KeyringEntry::new(&audit_key.service, &audit_key.account)
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode([0x3a; 32]))
            .unwrap();
        let signer = &profile.mcp_signer_default;
        KeyringEntry::new(&signer.service, &signer.account)
            .unwrap()
            .set_password(
                &stellar_agent_test_support::testnet_strkeys::strkey_from_seed(
                    stellar_agent_test_support::testnet_strkeys::VERSION_PRIVATE_KEY,
                    &SEED,
                ),
            )
            .unwrap();
        crate::common::identity_fixture::store_signer_identity_of_seed(name, &profile, SEED);
        let audit_writer =
            crate::commands::value_audit::require_value_audit_writer(&profile, name).unwrap();

        let args = TrustlineArgs {
            profile: Some(name.to_owned()),
            from: from.clone(),
            asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: flag,
            business_id: None,
        };
        let resolved = resolve_denomination(
            DenominationInput::CodeAndIssuer {
                code: "USDC".to_owned(),
                issuer: ONE_ENVELOPE_ISSUER.to_owned(),
            },
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
        )
        .unwrap();
        let rpc_client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
        let context = NetworkContext::from_profile(&profile);
        let source = AccountView::new(
            from.clone(),
            1,
            0,
            vec![stellar_agent_network::BalanceView::new(
                stellar_agent_network::AssetView::native(),
                "100.0000000".to_owned(),
                None,
                "0.0000000".to_owned(),
                "0.0000000".to_owned(),
            )],
            stellar_agent_network::ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        );
        let fee_choice = parse_trustline_fee_choice(args.classic_base.as_deref()).unwrap();
        let built = build_change_trust(
            &args,
            &profile,
            &rpc_client,
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            &resolved,
            &source,
            fee_choice,
        )
        .await
        .unwrap();
        assert_eq!(built.fee_per_op, 100);

        let forwarded = Arc::new(Mutex::new(None));
        let seen = Arc::clone(&forwarded);
        let outcome = sign_and_submit(
            GatedTrustline {
                args: &args,
                profile: &profile,
                profile_name: name,
                context: &context,
                rpc_client: &rpc_client,
                network_passphrase: stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                chain_id: "stellar:testnet",
                resolved: &resolved,
                source: &source,
                issuer: IssuerObservation::from_view(ONE_ENVELOPE_ISSUER, None),
                built,
                effects: None,
                audit_writer: &audit_writer,
                now_ms: stellar_agent_core::timefmt::now_unix_ms().unwrap(),
            },
            async move |_client: &StellarRpcClient,
                        _envelope: &str,
                        timeout: std::time::Duration,
                        _passphrase: &str,
                        _signer_kind: Option<SubmissionSignerKind>,
                        _recorder: Option<&dyn SubmissionRecorder>| {
                *seen.lock().unwrap() = Some(timeout);
                Err(WalletError::Network(
                    stellar_agent_core::error::NetworkError::EndpointIdentityUnavailable {
                        url: "http://127.0.0.1:9".to_owned(),
                    },
                ))
            },
        )
        .await;

        assert!(
            outcome.is_err(),
            "the submission step refused, so the stage must fail"
        );
        let forwarded = *forwarded.lock().unwrap();
        forwarded.expect("the stages must reach the submission step")
    }

    // ── Endpoint identity: one client, checked before the issuer read ──────

    /// A persisted `Noop` profile named `name` whose endpoint is `rpc_url`,
    /// with its audit key and the signer of `SEED` seeded in the mock keyring
    /// store, under a temporary data root. Returns the profile, the signer's
    /// G-strkey, and the guards to hold.
    fn seeded_trustline_profile(
        name: &str,
        rpc_url: &str,
    ) -> (
        Profile,
        String,
        stellar_agent_test_support::sandbox::StateSandbox,
        stellar_agent_test_support::StellarAgentHomeGuard,
    ) {
        const SEED: [u8; 32] = [0x5d; 32];
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed(SEED);
        let mut profile = Profile::builder_testnet_named(name, "svc-endpoint", &from, "n", "a")
            .with_noop_engine()
            .build();
        profile.rpc_url = rpc_url.to_owned();
        profile.audit_log_path = home.path().join("audit").join(format!("{name}.jsonl"));
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let audit_key = &profile.audit_log_hash_chain_key_id;
        KeyringEntry::new(&audit_key.service, &audit_key.account)
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode([0x3a; 32]))
            .unwrap();
        let signer = &profile.mcp_signer_default;
        KeyringEntry::new(&signer.service, &signer.account)
            .unwrap()
            .set_password(
                &stellar_agent_test_support::testnet_strkeys::strkey_from_seed(
                    stellar_agent_test_support::testnet_strkeys::VERSION_PRIVATE_KEY,
                    &SEED,
                ),
            )
            .unwrap();
        crate::common::identity_fixture::store_signer_identity_of_seed(name, &profile, SEED);
        (profile, from, home, home_guard)
    }

    /// A `USDC` trustline builds one client: the endpoint check is its first
    /// request, ahead of the issuer read, and the reads and the send go
    /// through it. The submit layer checks it again, so two `getNetwork`.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_trustline_checks_the_endpoint_first_and_sends_through_one_client() {
        const NAME: &str = "trustline-one-client";
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
        let server = crate::test_rpc::ClassicRpc::testnet(&[&from, ONE_ENVELOPE_ISSUER])
            .serve()
            .await;
        let (profile, from, _home, _home_guard) = seeded_trustline_profile(NAME, &server.uri());
        let args = TrustlineArgs {
            profile: Some(NAME.to_owned()),
            from,
            asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
            limit_stroops: None,
            classic_base: Some("auto".to_owned()),
            timeout_seconds: None,
            business_id: None,
        };
        let mut out = Vec::new();
        let loaded = profile.clone();
        let (code, built) = crate::test_rpc::clients_built_by(run_with_dependencies(
            &args,
            move |_| Ok(loaded.clone()),
            || Ok(()),
            &mut out,
        ))
        .await;
        let envelope = crate::common::render::single_json_document(&out);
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

    /// An endpoint serving another network is refused before the issuer read,
    /// with the mismatch code and no preview.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_endpoint_serving_another_network_is_refused_before_the_issuer_read() {
        const NAME: &str = "trustline-endpoint-mismatch";
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
        let endpoint = crate::test_rpc::ClassicRpc::testnet(&[&from, ONE_ENVELOPE_ISSUER]);
        endpoint.report("Test SDF Future Network ; October 2022");
        let server = endpoint.serve().await;
        let (profile, from, _home, _home_guard) = seeded_trustline_profile(NAME, &server.uri());
        let args = TrustlineArgs {
            profile: Some(NAME.to_owned()),
            from,
            asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: None,
            business_id: None,
        };
        let mut out = Vec::new();
        let loaded = profile.clone();
        let code =
            run_with_dependencies(&args, move |_| Ok(loaded.clone()), || Ok(()), &mut out).await;
        let envelope = crate::common::render::single_json_document(&out);

        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "network.endpoint_network_mismatch",
            "{envelope}"
        );
        assert!(
            envelope["error"].get("details").is_none(),
            "an endpoint refusal carries no preview: {envelope}"
        );
        assert_eq!(
            crate::test_rpc::methods(&server).await,
            ["getNetwork"],
            "the endpoint check precedes the issuer read and every later read"
        );
        let cred_err = init_primary_client(Err(WalletError::Auth(
            stellar_agent_core::error::AuthError::KeyringNotFound {
                cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
            },
        )))
        .err()
        .expect("credential errors keep their own code");
        assert_eq!(cred_err.error.unwrap().code, "auth.keyring_not_found");
        let rpc_err =
            init_primary_client(Err(WalletError::Network(NetworkError::RpcUnreachable {
                url: "http://rpc.invalid".to_owned(),
                reason: "invalid url".to_owned(),
            })))
            .err()
            .expect("transport init errors map to trustline.rpc_init_failed");
        assert_eq!(rpc_err.error.unwrap().code, "trustline.rpc_init_failed");
    }

    /// Runs a `USDC` trustline of the seeded profile `name` against `server`
    /// and returns the exit code and the printed envelope.
    async fn readiness_run(name: &str, server: &wiremock::MockServer) -> (i32, serde_json::Value) {
        let (profile, from, _home, _home_guard) = seeded_trustline_profile(name, &server.uri());
        let args = TrustlineArgs {
            profile: Some(name.to_owned()),
            from,
            asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: None,
            business_id: None,
        };
        let mut out = Vec::new();
        let loaded = profile.clone();
        let code =
            run_with_dependencies(&args, move |_| Ok(loaded.clone()), || Ok(()), &mut out).await;
        (code, crate::common::render::single_json_document(&out))
    }

    /// A trustline checks the endpoint's identity, then its health and the
    /// close time of its latest ledger, and reads the issuer only after both
    /// checks.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_trustline_checks_readiness_before_the_issuer_read() {
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
        let server = crate::test_rpc::ClassicRpc::testnet(&[&from, ONE_ENVELOPE_ISSUER])
            .serve()
            .await;

        let (code, envelope) = readiness_run("trustline-readiness-order", &server).await;
        let methods = crate::test_rpc::methods(&server).await;

        assert_eq!(code, 0, "{envelope}");
        assert_eq!(
            methods[..4],
            ["getNetwork", "getHealth", "getLedgers", "getLedgerEntries"],
            "identity, then readiness, then the issuer read: {methods:?}"
        );
    }

    /// An endpoint whose latest ledger closed beyond the readiness bound is
    /// refused with `network.endpoint_not_ready` before the issuer read.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_stale_endpoint_is_refused_before_the_issuer_read() {
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
        let endpoint = crate::test_rpc::ClassicRpc::testnet(&[&from, ONE_ENVELOPE_ISSUER]);
        endpoint.close_ledgers_ago(120);
        let server = endpoint.serve().await;

        let (code, envelope) = readiness_run("trustline-readiness-stale", &server).await;

        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "network.endpoint_not_ready",
            "{envelope}"
        );
        assert_eq!(
            crate::test_rpc::methods(&server).await,
            ["getNetwork", "getHealth", "getLedgers"],
            "a stale endpoint answers no issuer read"
        );
    }

    /// An endpoint that reports a status other than healthy is refused with
    /// `network.endpoint_not_ready` before its latest ledger and the issuer
    /// are read.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_unhealthy_endpoint_is_refused_before_the_issuer_read() {
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
        let endpoint = crate::test_rpc::ClassicRpc::testnet(&[&from, ONE_ENVELOPE_ISSUER]);
        endpoint.report_health("unhealthy");
        let server = endpoint.serve().await;

        let (code, envelope) = readiness_run("trustline-readiness-unhealthy", &server).await;

        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "network.endpoint_not_ready",
            "{envelope}"
        );
        assert!(
            envelope["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("status \"unhealthy\"")),
            "the refusal names the status: {envelope}"
        );
        assert_eq!(
            crate::test_rpc::methods(&server).await,
            ["getNetwork", "getHealth"],
            "an unhealthy endpoint answers no ledger or issuer read"
        );
    }

    /// `--timeout-seconds` sets the submission timeout; without it the
    /// profile's `submit_timeout_seconds` applies, then 60 seconds.
    #[tokio::test]
    #[serial_test::serial]
    async fn timeout_flag_falls_back_to_the_profile_then_sixty() {
        assert_eq!(
            forwarded_submit_timeout("trustline-timeout-flag", Some(17), Some(5)).await,
            std::time::Duration::from_secs(5)
        );
        assert_eq!(
            forwarded_submit_timeout("trustline-timeout-set", Some(17), None).await,
            std::time::Duration::from_secs(17)
        );
        assert_eq!(
            forwarded_submit_timeout("trustline-timeout-unset", None, None).await,
            std::time::Duration::from_secs(60)
        );
    }

    mod enrolled_failure_tests {
        use super::*;
        use stellar_agent_core::error::AuthError;

        #[test]
        fn signer_load_failure_codes() {
            let cases: [(WalletError, &str); 4] = [
                (
                    WalletError::Auth(AuthError::EnrolledSignerUnpinned {
                        profile: "mainnet".into(),
                        reason: "placeholder",
                    }),
                    "auth.enrolled_signer_unpinned",
                ),
                (
                    WalletError::Auth(AuthError::EnrolledSignerMismatch {
                        profile: "mainnet".into(),
                        enrolled: "A".into(),
                        derived: "B".into(),
                    }),
                    "auth.enrolled_signer_mismatch",
                ),
                (
                    WalletError::Auth(AuthError::KeyringNotFound {
                        cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
                    }),
                    "auth.keyring_not_found",
                ),
                (
                    WalletError::Auth(AuthError::KeyringPlatformError {
                        detail: "credential store unavailable".into(),
                    }),
                    "auth.keyring_platform_error",
                ),
            ];
            for (e, code) in cases {
                let envelope = signer_load_failure_envelope(&e);
                let err = envelope.error.expect("error envelope");
                assert_eq!(err.code, code);
                assert_eq!(err.message, e.to_string());
            }
        }

        // ── A consent row queued after the pre-flight ────────────────────────────

        /// A consent row queued after the audit pre-flight, while the verb reads
        /// the clawback opt-in, is in the log before the signing key loads.
        ///
        /// The writer is cached in-process by an earlier keyed call. A read hook at
        /// the attestation key queues the row during the opt-in read; a read hook
        /// at the signer coordinate records whether the row is in the log when the
        /// signing key loads. No signer is seeded, so the verb refuses there.
        #[tokio::test]
        #[serial_test::serial]
        #[allow(clippy::unwrap_used, reason = "test-only fixture construction")]
        async fn trustline_logs_a_consent_row_queued_after_its_pre_flight_before_the_signer_loads()
        {
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::{Arc, Mutex};

            use base64::Engine as _;
            use stellar_agent_core::audit_log::{AuditEntry, AuditOutbox, AuditWriterRegistry};
            use stellar_agent_test_support::keyring_mock::{ReadHook, install_with_read_hooks};

            const NAME: &str = "trustline-drain";
            const FROM: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
            const ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                home.path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let rpc = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(|request: &wiremock::Request| {
                    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                    let result = match body["method"].as_str().unwrap_or("") {
                        "getLedgerEntries" => requested_ledger_entries_for(&body, &[FROM, ISSUER]),
                        "getNetwork" => {
                            stellar_agent_test_support::signed_envelope::get_network_result(
                                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                            )
                        }
                        "getFeeStats" => serde_json::json!({}),
                        other => crate::test_rpc::operational_result(other)
                            .unwrap_or_else(|| serde_json::json!({})),
                    };
                    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": result,
                    }))
                })
                .mount(&rpc)
                .await;
            let mut profile = Profile::builder_testnet_named(
                NAME,
                "svc-trustline-drain",
                FROM,
                "n-svc",
                "n-acct",
            )
            .with_noop_engine()
            .build();
            profile.rpc_url = rpc.uri();
            profile.audit_log_path = home.path().join("audit").join(format!("{NAME}.jsonl"));
            let log_path = profile.audit_log_path.clone();

            let queued = Arc::new(AtomicBool::new(false));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let queue_hook = {
                let queued = Arc::clone(&queued);
                let log_path = log_path.clone();
                let outbox_store = stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                    &profile.audit_log_hash_chain_key_id,
                    &log_path,
                );
                Arc::new(move || {
                    if queued.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    AuditOutbox::for_log(&log_path, outbox_store.clone())
                        .append(&AuditEntry::new_approval_attested(
                            "TrustlineClawbackOptIn",
                            "stellar_trustline_commit",
                            None,
                            "queued-trustline-consent",
                            "cli",
                            "queued-consent",
                        ))
                        .unwrap();
                }) as Arc<dyn Fn() + Send + Sync>
            };
            let signer_hook = {
                let seen = Arc::clone(&seen);
                let log_path = log_path.clone();
                Arc::new(move || {
                    seen.lock().unwrap().push(
                        std::fs::read_to_string(&log_path)
                            .unwrap_or_default()
                            .contains(r#""kind":"approval_attested""#),
                    );
                }) as Arc<dyn Fn() + Send + Sync>
            };
            install_with_read_hooks(vec![
                ReadHook::new(
                    &profile.attestation_key_id.service,
                    &profile.attestation_key_id.account,
                    queue_hook,
                ),
                ReadHook::new(
                    &profile.mcp_signer_default.service,
                    &profile.mcp_signer_default.account,
                    signer_hook,
                ),
            ])
            .unwrap();
            for coord in [
                &profile.audit_log_hash_chain_key_id,
                &profile.attestation_key_id,
            ] {
                keyring_core::Entry::new(&coord.service, &coord.account)
                    .unwrap()
                    .set_password(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x3a; 32]),
                    )
                    .unwrap();
            }
            crate::common::identity_fixture::store_signer_identity_of_account(NAME, &profile);

            // An earlier keyed call caches the writer in this process.
            let _cached = AuditWriterRegistry::get_or_open_keyed(
                NAME,
                &log_path,
                stellar_agent_network::keyring::keyed_audit_access(
                    &profile,
                    NAME,
                    stellar_agent_core::audit_log::BindingCheck::Enforce,
                )
                .unwrap(),
            )
            .unwrap();

            let args = TrustlineArgs {
                profile: Some(NAME.to_owned()),
                from: FROM.to_owned(),
                asset: format!("USDC:{ISSUER}"),
                limit_stroops: None,
                classic_base: None,
                timeout_seconds: None,
                business_id: None,
            };
            let loaded = profile.clone();
            let code = run_with_dependencies(
                &args,
                move |_| Ok(loaded.clone()),
                || Ok(()),
                &mut std::io::sink(),
            )
            .await;
            assert_eq!(code, 1, "no signer is seeded");
            assert!(
                queued.load(Ordering::SeqCst),
                "the opt-in read loaded the attestation key"
            );
            let seen = seen.lock().unwrap().clone();
            assert!(!seen.is_empty(), "the verb reached the signer load");
            assert!(
                seen.iter().all(|in_log| *in_log),
                "the consent row must be in the log when the signing key loads: {seen:?}"
            );
        }
    }

    mod witness {
        use super::*;
        use crate::test_rpc::{
            ACCOUNT_SEQUENCE, ClassicRpc, PRIMARY_CREDENTIAL, PRIMARY_CREDENTIAL_TOKEN,
            account_key, account_xdr, assert_pending_row_carries_witness, credential_primary,
            fail_read_of_with_text, methods, sent,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use stellar_agent_test_support::keyring_mock::{ReadHook, install_with_read_hooks};

        #[derive(Debug)]
        enum Case {
            Pass,
            Source,
            Issuer,
            Unavailable,
            Invalid,
            Skipped,
            Cap,
            Transport,
            Absent,
        }

        async fn exercise(case: Case) {
            let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
            let primary_rpc = ClassicRpc::testnet(&[&from]);
            let primary_rpc = if matches!(case, Case::Absent) {
                primary_rpc
            } else {
                primary_rpc.with_entry(
                    account_key(ONE_ENVELOPE_ISSUER),
                    account_xdr(ONE_ENVELOPE_ISSUER, 0, 0, ""),
                )
            };
            let primary = primary_rpc.serve().await;
            let oracle_rpc = ClassicRpc::testnet(&[])
                .with_entry(
                    account_key(&from),
                    account_xdr(
                        &from,
                        if matches!(case, Case::Source) {
                            ACCOUNT_SEQUENCE + 9
                        } else {
                            ACCOUNT_SEQUENCE
                        },
                        0,
                        "",
                    ),
                )
                .with_entry(
                    account_key(ONE_ENVELOPE_ISSUER),
                    account_xdr(
                        ONE_ENVELOPE_ISSUER,
                        0,
                        if matches!(case, Case::Issuer) { 2 } else { 0 },
                        "",
                    ),
                );
            if matches!(case, Case::Unavailable) {
                oracle_rpc.report(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE);
            }
            let oracle = oracle_rpc.serve().await;
            let name = format!("trustline-witness-{case:?}").to_ascii_lowercase();
            let (mut profile, from, _dir, _home) = seeded_trustline_profile(&name, &primary.uri());
            profile.oracle_provider_url = if matches!(case, Case::Skipped) {
                None
            } else {
                Some(url::Url::parse(&oracle.uri()).unwrap())
            };
            if matches!(case, Case::Invalid) {
                profile.oracle_provider_url = Some(url::Url::parse("ftp://oracle.test").unwrap());
            }
            if matches!(case, Case::Cap) {
                profile.classic_fee_per_op_stroops = Some(101);
                profile.classic_max_fee_per_op_stroops = Some(100);
            }
            let reads = Arc::new(AtomicUsize::new(0));
            let count = reads.clone();
            install_with_read_hooks(vec![ReadHook::new(
                &profile.mcp_signer_default.service,
                &profile.mcp_signer_default.account,
                Arc::new(move || {
                    count.fetch_add(1, Ordering::SeqCst);
                }),
            )])
            .unwrap();
            if matches!(case, Case::Transport) {
                // The primary carries a configured credential, and the issuer
                // read fails with server text that echoes it beside a URL with
                // a path; the scrub is what keeps both out of the output.
                credential_primary(&mut profile);
                fail_read_of_with_text(
                    &primary,
                    &account_key(ONE_ENVELOPE_ISSUER),
                    format!(
                        "upstream {PRIMARY_CREDENTIAL} refused at https://rpc.test/private-route"
                    ),
                )
                .await;
            }
            KeyringEntry::new(
                &profile.audit_log_hash_chain_key_id.service,
                &profile.audit_log_hash_chain_key_id.account,
            )
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode([0x3a; 32]))
            .unwrap();
            KeyringEntry::new(
                &profile.mcp_signer_default.service,
                &profile.mcp_signer_default.account,
            )
            .unwrap()
            .set_password(
                stellar_strkey::ed25519::PrivateKey([0x5d; 32])
                    .as_unredacted()
                    .to_string()
                    .as_str(),
            )
            .unwrap();
            crate::common::identity_fixture::store_signer_identity_of_seed(
                &name, &profile, [0x5d; 32],
            );
            let args = TrustlineArgs {
                profile: Some(name),
                from,
                asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
                limit_stroops: None,
                classic_base: None,
                timeout_seconds: None,
                business_id: None,
            };
            let mut out = Vec::new();
            let rc =
                run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(()), &mut out).await;
            let value = crate::common::render::single_json_document(&out);
            let refusal = match case {
                Case::Source | Case::Issuer => Some("simulation.divergence"),
                Case::Unavailable | Case::Invalid => Some("network.witness_unavailable"),
                Case::Cap => Some("fees.percentile_exceeds_cap"),
                Case::Transport => Some("network.rpc_unreachable"),
                Case::Absent => Some("trustline.gate_refused"),
                _ => None,
            };
            if let Some(code) = refusal {
                assert_eq!(rc, 1, "{value}");
                assert_eq!(value["error"]["code"], code, "{value}");
                assert_eq!(reads.load(Ordering::SeqCst), 0);
                assert!(!sent(&primary).await);
                if !matches!(case, Case::Transport | Case::Absent) {
                    assert_eq!(value["error"]["details"]["preview"]["code"], "USDC");
                }
                let message = value["error"]["message"].as_str().unwrap();
                if matches!(case, Case::Source) {
                    assert!(
                        message.contains("source account sequence (sequence delta 9)"),
                        "{message}"
                    );
                }
                if matches!(case, Case::Issuer) {
                    assert!(message.contains("issuer account flags"), "{message}");
                }
                if matches!(case, Case::Cap) {
                    assert!(methods(&oracle).await.is_empty());
                    assert!(
                        value["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains("classic_fee_per_op_stroops must not exceed")
                    );
                }
                if matches!(case, Case::Transport) {
                    let rendered = value.to_string();
                    assert!(!rendered.contains(PRIMARY_CREDENTIAL_TOKEN), "{rendered}");
                    assert!(!rendered.contains("private-route"), "{rendered}");
                    // The echoed host remains: the server text reached the
                    // refusal, and the scrub removed the rest.
                    assert!(message.contains("rpc.test"), "{message}");
                }
            } else {
                assert_eq!(rc, 0, "{value}");
                // The signer entry is read twice, both after the witness: once
                // when the signer loads and once when it signs.
                assert_eq!(reads.load(Ordering::SeqCst), 2);
                assert_eq!(
                    value["data"]["cross_check"]["status"],
                    if matches!(case, Case::Skipped) {
                        "skipped"
                    } else {
                        "passed"
                    }
                );
                if matches!(case, Case::Pass) {
                    assert_pending_row_carries_witness(&profile, &oracle.uri());
                } else {
                    assert!(methods(&oracle).await.is_empty());
                }
            }
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn trustline_witness_records_result_and_rows() {
            exercise(Case::Pass).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn source_disagreement_precedes_signer() {
            exercise(Case::Source).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn issuer_disagreement_keeps_preview() {
            exercise(Case::Issuer).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn unavailable_oracle_precedes_signer() {
            exercise(Case::Unavailable).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn invalid_oracle_precedes_signer() {
            exercise(Case::Invalid).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn no_oracle_reports_skipped() {
            exercise(Case::Skipped).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn profile_fee_cap_keeps_preview_before_witness() {
            exercise(Case::Cap).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn issuer_transport_error_is_scrubbed() {
            exercise(Case::Transport).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn absent_issuer_refuses_gate() {
            exercise(Case::Absent).await;
        }
    }

    /// The mainnet pipeline over the fixture's stored profile, ceremony and
    /// routed endpoints.
    #[cfg(feature = "mainnet-write")]
    pub(crate) mod mainnet_full {
        use super::*;
        use std::rc::Rc;
        use std::sync::Arc;

        use serde_json::Value;
        use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        use stellar_agent_test_support::WarningCapture;
        use stellar_agent_test_support::signed_envelope::get_network_result;

        use crate::common::mainnet_write::invalidations_on_this_thread;
        use crate::common::mainnet_write_fixture::{
            AGENT_SEED, CLOCK_LEAD_MS, DESTINATION, ISSUER, MainnetFixture, Spec, TRUSTLINE_ASSET,
            balance_floor, minimum_reserve, refusal_warnings, trustline_rule,
        };
        use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
        use crate::test_rpc::{ACCOUNT_SEQUENCE, ClassicRpc, account_key, account_xdr};

        /// The native balance the mocked endpoints report for every account.
        const BALANCE: i64 = 100_000_000_000;
        /// The protocol reserve of an account without subentries.
        const RESERVE: i64 = 10_000_000;
        /// The issuer flag that enables clawback on the assets it issues.
        const AUTH_CLAWBACK_ENABLED: u32 = 0x8;
        /// The testnet issuer the wallet pins for USDC.
        pub(crate) const TESTNET_ISSUER: &str =
            "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

        fn agent() -> String {
            stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED)
        }

        /// An endpoint funding the agent and the destination, and reporting
        /// the network's USDC issuer with `issuer_flags`.
        pub(crate) fn ledger(mainnet: bool, issuer_flags: u32) -> ClassicRpc {
            let agent = agent();
            let (rpc, issuer) = if mainnet {
                (ClassicRpc::mainnet(&[&agent, DESTINATION]), ISSUER)
            } else {
                (ClassicRpc::testnet(&[&agent, DESTINATION]), TESTNET_ISSUER)
            };
            rpc.with_entry(
                account_key(issuer),
                account_xdr(issuer, ACCOUNT_SEQUENCE, issuer_flags, ""),
            )
        }

        pub(crate) fn spec(name: &'static str) -> Spec {
            Spec::new(name)
                .primary(ledger(true, 0))
                .oracle(ledger(true, 0))
        }

        /// A trustline from the agent to [`TRUSTLINE_ASSET`] on the
        /// fixture's profile.
        pub(crate) fn mainnet_args(fixture: &MainnetFixture) -> TrustlineArgs {
            TrustlineArgs {
                profile: Some(fixture.name.to_owned()),
                from: fixture.agent.g.clone(),
                asset: TRUSTLINE_ASSET.to_owned(),
                limit_stroops: None,
                classic_base: None,
                timeout_seconds: None,
                business_id: Some(crate::common::business_entry::fresh_business_id()),
            }
        }

        pub(crate) struct Run {
            pub(crate) code: i32,
            pub(crate) envelope: Value,
        }

        impl Run {
            fn code(&self) -> &str {
                self.envelope["error"]["code"].as_str().unwrap_or("")
            }
            fn message(&self) -> &str {
                self.envelope["error"]["message"].as_str().unwrap_or("")
            }
        }

        pub(crate) async fn run(fixture: &MainnetFixture, args: &TrustlineArgs) -> Run {
            let mut out = Vec::new();
            let code =
                run_with_dependencies(args, fixture.loader(), fixture.initializer(), &mut out)
                    .await;
            Run {
                code,
                envelope: crate::common::render::single_json_document(&out),
            }
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn cli_primary_success_keeps_receipt_unresolved() {
            use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
            let oracle = ledger(true, 0).with_script(|method, _, body| {
                (method == "getTransaction").then(|| {
                    serde_json::json!({
                        "status": "NOT_FOUND",
                        "txHash": body["params"]["hash"],
                        "latestLedger": 2000,
                        "oldestLedger": 1
                    })
                })
            });
            let fixture = Spec::new("trustline-primary-observation")
                .primary(ledger(true, 0))
                .oracle(oracle)
                .rules(vec![trustline_rule("allow", "")])
                .build()
                .await;
            let result = run(&fixture, &mainnet_args(&fixture)).await;
            assert_eq!(result.code, 0, "{}", result.envelope);
            let tx_hash = result.envelope["data"]["tx_hash"]
                .as_str()
                .unwrap()
                .to_owned();
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
            let receipts = ReceiptStore::open(fixture.name).unwrap().all().unwrap();
            assert_eq!(receipts.len(), 1);
            assert_eq!(receipts[0].status, ReceiptStatus::Pending);
            assert_eq!(receipts[0].ledger, None);
            assert!(receipts[0].submitted);
            assert_eq!(receipts[0].tx_hash, tx_hash);
            assert_eq!(receipts[0].sequence, ACCOUNT_SEQUENCE + 1);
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
            let primary = ledger(true, 0);
            let oracle = ledger(true, 0).with_script(|method, _, body| {
                (method == "getTransaction").then(|| {
                    serde_json::json!({
                        "status": "NOT_FOUND",
                        "txHash": body["params"]["hash"],
                        "latestLedger": 2000,
                        "oldestLedger": 1
                    })
                })
            });
            let fixture = Spec::new("trustline-unresolved-pair")
                .primary(primary.clone())
                .oracle(oracle)
                .rules(vec![trustline_rule("allow", "")])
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
            second.limit_stroops = Some(50_000_000);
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
                ("trustline-browser-no-uv", 1, "allow"),
                ("trustline-browser-uv", 5, "allow"),
                ("trustline-browser-required-no-uv", 1, "require_approval"),
                ("trustline-browser-required-uv", 5, "require_approval"),
            ] {
                let mut fixture = spec(name)
                    .rules(vec![trustline_rule(verdict, "")])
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

        fn records(fixture: &MainnetFixture) -> Vec<Value> {
            if !fixture.window_path().exists() {
                return Vec::new();
            }
            fixture.window_body()["authorizations"]
                .as_array()
                .cloned()
                .unwrap_or_default()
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

        /// The audit writer is acquired before the signing key loads, at the
        /// business id lookup of `classic_start`. With the profile's keyed
        /// audit writer held from the start by another handle, as a writer of
        /// another process holds it, the mainnet trustline refuses with the
        /// writer's refusal before the confirmation: no authorization record,
        /// no confirmation entry, no signer resolution, no consent ceremony,
        /// and nothing sent.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_writer_held_from_the_start_refuses_at_the_lookup_before_the_signer() {
            let fixture = spec("mainnet-trustline-held-writer").build().await;
            let profile = fixture.profile();
            // The enrollment ceremony left this process's registry holding the
            // writer; dropping that entry leaves the log to the handle below.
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
                run.message().contains("audit.writer_locked"),
                "{}",
                run.envelope
            );
            assert_eq!(
                signer_resolutions_on_this_thread(),
                resolutions,
                "no signer resolution"
            );
            fixture.assert_no_consent_ceremony();
        }

        /// The audit writer is acquired before the signing key loads, at the
        /// trustline's own audit preflight. A first run under a business id
        /// cancels its ceremony and leaves the operation waiting. The rerun
        /// under the same id resumes it, so the lookup in `classic_start`
        /// finds the record, and another handle then takes the writer at the
        /// rerun's fee statistics read, which an automatic fee makes in the
        /// build between the lookup and the preflight. The rerun
        /// refuses with the writer's code at the preflight: it shows no
        /// summary, runs no ceremony, leaves the waiting entry as it was,
        /// resolves no signer and sends nothing.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_trustline_preflight_refuses_a_writer_taken_after_the_lookup() {
            use stellar_agent_core::error::{ApprovalFailure, WalletError};
            let late = crate::common::mainnet_write_fixture::LateWriter::default();
            let mut fixture = Spec::new("mainnet-trustline-late-writer")
                .primary(late.on(ledger(true, 0), "getFeeStats"))
                .oracle(ledger(true, 0))
                .build()
                .await;
            let mut args = mainnet_args(&fixture);
            args.business_id = Some("late-writer".to_owned());
            // An automatic fee reads the fee statistics in the build, which
            // follows the lookup and precedes the preflight.
            args.classic_base = Some("auto".to_owned());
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
                run.message().contains("audit.writer_locked"),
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

        /// Operational check: the build checks the primary's identity, then
        /// its health and latest ledger, and reads the issuer only after
        /// both checks.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_endpoint_checks_precede_the_issuer_read() {
            let fixture = Spec::new("mainnet-trustline-readiness-order")
                .primary(ledger(true, 0))
                .oracle(ledger(true, 0))
                .build()
                .await;

            let _run = run(&fixture, &mainnet_args(&fixture)).await;

            let methods = fixture.primary_methods().await;
            assert_eq!(
                methods.get(..4),
                Some(
                    ["getNetwork", "getHealth", "getLedgers", "getLedgerEntries"]
                        .map(str::to_owned)
                        .as_slice()
                ),
                "identity, then readiness, then the issuer read: {methods:?}"
            );
        }

        /// Operational check: a primary whose latest ledger closed beyond the
        /// readiness bound refuses with `network.endpoint_not_ready` before
        /// any account read, before the summary is shown and before an entry
        /// is parked.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_stale_endpoint_refuses_before_the_issuer_read() {
            let primary = ledger(true, 0);
            let fixture = Spec::new("mainnet-trustline-readiness-stale")
                .primary(primary.clone())
                .oracle(ledger(true, 0))
                .build()
                .await;
            primary.close_ledgers_ago(120);

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "network.endpoint_not_ready").await;
            assert_eq!(
                fixture.primary_methods().await,
                ["getNetwork", "getHealth", "getLedgers"],
                "a stale endpoint answers no account read"
            );
            fixture.assert_no_consent_ceremony();
        }

        /// Accept: the trustline is witnessed through the routed oracle,
        /// signed through the keyring handle and sent once.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_trustline() {
            let fixture = spec("mainnet-trustline-accept").build().await;

            let built_at_ms = stellar_agent_network::clock::now_ms().unwrap() + CLOCK_LEAD_MS;
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(built_at_ms);
            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1);
            fixture.assert_signed_by_agent(&sent[0]);
            crate::common::mainnet_write_fixture::assert_deadline_bound(&sent[0], built_at_ms);
            let data = &run.envelope["data"];
            assert_eq!(data["status"], "submitted", "{}", run.envelope);
            assert_eq!(data["action"], "change_trust");
            assert_eq!(data["code"], "USDC");
            assert_eq!(data["ledger"], 1005);
            assert!(!fixture.oracle_methods().await.is_empty());
            assert!(fixture.open_authorizations(now()).is_empty());
            assert!(invalidations_on_this_thread().is_empty());
            crate::common::mainnet_authority_tests::assert_consumption_owed(&fixture);
        }

        /// Elapsed bound: a confirmation one second past the prepared
        /// envelope's on-chain deadline covers the stored intent, so the
        /// verb rebuilds the envelope with a deadline from the confirmation
        /// time and signs it once; no refusal is logged and nothing is
        /// invalidated.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_trustline_elapsed_rebuilds_after_consent() {
            let mut fixture = spec("mainnet-trustline-elapsed").build().await;
            let clock = Rc::new(stellar_agent_network::clock::set_now_ms_for_test(
                now() + CLOCK_LEAD_MS,
            ));
            fixture.present_past_the_deadline(Rc::clone(&clock));
            let args = mainnet_args(&fixture);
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
            assert_eq!(signer_resolutions_on_this_thread(), resolutions + 1);
        }

        /// Engine kind: a Noop profile refuses at the engine check.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_noop_engine_refuses_before_the_keyring() {
            let fixture = spec("mainnet-trustline-noop").noop_engine().build().await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(
                run.code(),
                "network.mainnet_write_forbidden",
                "{}",
                run.envelope
            );
            assert!(run.message().contains("Noop"), "{}", run.message());
            assert_eq!(fixture.initializer_calls(), 0);
            assert!(fixture.primary_methods().await.is_empty());
        }

        /// Engine proofs: a signed policy without a `[mainnet]` table refuses
        /// before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_policy_without_the_mainnet_table_refuses() {
            let fixture = spec("mainnet-trustline-pre-enable")
                .pre_enable()
                .build()
                .await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "network.mainnet_write_forbidden")
                .await;
            assert!(run.message().contains("[mainnet]"), "{}", run.message());
            assert!(
                run.message().contains("profile enable-mainnet"),
                "{}",
                run.message()
            );
        }

        /// Engine proofs: a tampered policy signature fails the engine build
        /// with the trustline's code.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_tampered_policy_signature_refuses() {
            let fixture = spec("mainnet-trustline-tampered").build().await;
            fixture.tamper_policy_signature();

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(
                &fixture,
                &run,
                "trustline.policy_engine_unavailable",
            )
            .await;
        }

        /// Enrollment: a placeholder pin refuses before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_placeholder_pin_refuses_before_the_confirmation() {
            let fixture = spec("mainnet-trustline-unpinned").build().await;
            fixture.unpin_signer();

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "auth.enrolled_signer_unpinned")
                .await;
            fixture.assert_no_consent_ceremony();
        }

        /// Enrollment: a `--from` other than the enrolled key refuses with the
        /// identity rule.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_holder_other_than_the_enrolled_key_refuses() {
            let fixture = spec("mainnet-trustline-other-holder").build().await;
            let mut args = mainnet_args(&fixture);
            args.from = DESTINATION.to_owned();

            let run = run(&fixture, &args).await;

            assert_refused_before_confirmation(&fixture, &run, "auth.enrolled_identity_unusable")
                .await;
            assert!(
                run.message().contains("public_key_mismatch"),
                "{}",
                run.message()
            );
            assert!(
                run.message().contains(&fixture.agent.g),
                "must name the enrolled signer address: {}",
                run.message()
            );
            assert!(
                run.message()
                    .contains("pass it as the source with `--from`"),
                "must tell the operator to pass the enrolled signer with `--from`: {}",
                run.message()
            );
            assert!(
                !run.message().contains("--repair-identity"),
                "must not suggest --repair-identity: {}",
                run.message()
            );
            assert!(
                !run.message().contains("bind-signer"),
                "must not suggest bind-signer: {}",
                run.message()
            );
            fixture.assert_no_consent_ceremony();
        }

        /// Clawback: a clawback-enabled issuer without an opt-in mints the
        /// opt-in entry and reports the outcome, before any mainnet
        /// confirmation or authorization.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_clawback_issuer_requires_the_opt_in_first() {
            let fixture = Spec::new("mainnet-trustline-clawback")
                .primary(ledger(true, AUTH_CLAWBACK_ENABLED))
                .oracle(ledger(true, AUTH_CLAWBACK_ENABLED))
                .build()
                .await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.envelope["ok"], true, "{}", run.envelope);
            assert_eq!(run.envelope["data"]["outcome"], "clawback_opt_in_required");
            let entries = fixture.pending_entries();
            assert_eq!(entries.len(), 1, "{entries:?}");
            assert_eq!(entries[0].kind_name, "TrustlineClawbackOptIn");
            assert!(fixture.open_authorizations(now()).is_empty());
            assert!(records(&fixture).is_empty());
            assert!(fixture.summaries().is_empty(), "no mainnet confirmation");
        }

        /// Clawback: an opt-in entry that cannot be written refuses the
        /// trustline.
        #[cfg(unix)]
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_unwritable_approval_directory_refuses_the_clawback_gate() {
            use std::os::unix::fs::PermissionsExt as _;
            let fixture = Spec::new("mainnet-trustline-clawback-store")
                .primary(ledger(true, AUTH_CLAWBACK_ENABLED))
                .oracle(ledger(true, AUTH_CLAWBACK_ENABLED))
                .build()
                .await;
            let dir = fixture
                .approval_store_path()
                .parent()
                .unwrap()
                .to_path_buf();
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                run.code(),
                "trustline.clawback_gate_refused",
                "{}",
                run.envelope
            );
            assert!(records(&fixture).is_empty());
            assert!(fixture.summaries().is_empty(), "no mainnet confirmation");
        }

        /// Trustline keyring seed: the enrolled proof reads only the identity
        /// record, so a deleted seed entry surfaces at the signing call as
        /// the keyring's refusal, after the claim. The claimed record keeps
        /// its holds, and its invalidation refuses `NotOpen`.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_deleted_seed_entry_is_signer_unavailable() {
            use stellar_agent_network::mainnet::{MainnetAuthorizationError, MainnetPrecondition};
            // The rate limit makes the authorization hold one call.
            let fixture = spec("mainnet-trustline-seed-deleted")
                .rules(vec![trustline_rule(
                    "require_approval",
                    "{ kind = \"rate_limit\", window = \"1d\", max_calls = 10 },\n",
                )])
                .build()
                .await;
            fixture.delete_keyring_entry(&fixture.profile().mcp_signer_default);

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert!(run.code().starts_with("auth."), "{}", run.envelope);
            assert!(
                run.message()
                    .ends_with(" The signature was withheld and nothing was sent."),
                "{}",
                run.message()
            );
            assert_eq!(
                invalidations_on_this_thread(),
                vec![(
                    "signer_unavailable",
                    Err(MainnetAuthorizationError::Refused(
                        MainnetPrecondition::NotOpen
                    ))
                )]
            );
            let auths = records(&fixture);
            assert_eq!(auths.len(), 1, "{auths:?}");
            assert_eq!(auths[0]["state"], "claimed");
            assert!(auths[0]["claimed_ms"].is_u64());
            assert!(auths[0]["invalidation"].is_null());
            let body = fixture.window_body();
            assert!(
                body["holds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|hold| hold["authorization_id"] == auths[0]["id"]
                        && hold["amount"] == "1"),
                "{body}"
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// Rendering: a resolver refusal renders the withheld text under the
        /// generic code, never as a submit failure.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_resolver_refusal_renders_the_withheld_text() {
            let fixture = Spec::new("mainnet-trustline-resolver")
                .primary(ledger(true, 0).with_script(|method, index, _| {
                    (method == "getNetwork" && index == 1)
                        .then(|| get_network_result(TESTNET_PASSPHRASE))
                }))
                .oracle(ledger(true, 0))
                .build()
                .await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(
                run.code(),
                "network.mainnet_authorization_refused",
                "{}",
                run.envelope
            );
            assert_eq!(
                run.message(),
                "the mainnet write was refused; the signature was withheld and nothing was sent"
            );
        }

        /// Rendering: a refusal inside the submit renders the after-signing
        /// text under the generic code.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn a_submit_refusal_renders_the_after_signing_text() {
            let started_at = now();
            let clock = Arc::new(stellar_agent_network::clock::set_now_ms_for_test(
                started_at,
            ));
            let _wall_clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(|| {
                    Ok(stellar_agent_network::clock::now_ms().unwrap())
                }),
            ));
            // The script lives on in the pooled mock server after the test,
            // so it holds the clock weakly: the override ends with `clock`.
            let advance = Arc::downgrade(&clock);
            let endpoint = || {
                ledger(true, 0)
                    .with_close_clock(|| stellar_agent_network::clock::now_ms().unwrap() / 1000)
            };
            let fixture = Spec::new("mainnet-trustline-submit")
                .primary(endpoint().with_script(move |method, index, _| {
                    if method == "getNetwork"
                        && index == 2
                        && let Some(clock) = advance.upgrade()
                    {
                        clock.set(started_at + 3_600_000);
                    }
                    None
                }))
                .oracle(endpoint())
                .build()
                .await;

            // Issuance and authorization share the clock after a delayed setup.
            clock.set(started_at + 6_000);
            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(
                run.code(),
                "network.mainnet_authorization_refused",
                "{}",
                run.envelope
            );
            assert_eq!(
                run.message(),
                "the mainnet write was refused; the submission was refused after signing and \
                 nothing was sent"
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// The base reserve the new trustline adds to the source's reserve.
        const ADDED_RESERVE: i64 = stellar_agent_core::BASE_RESERVE_STROOPS;

        /// The margin at which the trustline, which debits nothing, passes
        /// the reserve it opens alone and crosses it with any fee.
        const FEE_CROSSING_MARGIN: i64 = BALANCE - RESERVE - ADDED_RESERVE;

        /// The envelope fee of the one-operation trustline.
        const TRUSTLINE_FEE: i64 = DEFAULT_CLASSIC_FEE_STROOPS as i64;

        /// The trustline opens a subentry on mainnet: at the raised reserve
        /// plus the fee it signs and sends, and one stroop under it refuses
        /// before any signer is resolved and sends nothing.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_opened_trustline_counts_toward_the_reserve_on_mainnet() {
            let boundary = FEE_CROSSING_MARGIN - TRUSTLINE_FEE;
            for (name, margin) in [
                ("mainnet-trustline-opened-reserve", boundary),
                ("mainnet-trustline-opened-reserve-under", boundary + 1),
            ] {
                let fixture = spec(name)
                    .rules(vec![trustline_rule("allow", &minimum_reserve(margin))])
                    .build()
                    .await;
                let args = mainnet_args(&fixture);
                let before = signer_resolutions_on_this_thread();

                let run = run(&fixture, &args).await;

                if margin == boundary {
                    assert_eq!(run.code, 0, "{}", run.envelope);
                    assert_eq!(fixture.sent_envelopes().await.len(), 1);
                    assert_eq!(signer_resolutions_on_this_thread(), before + 1);
                } else {
                    assert_eq!(
                        run.code(),
                        "policy.deny.minimum_reserve_breached",
                        "{}",
                        run.envelope
                    );
                    assert_eq!(signer_resolutions_on_this_thread(), before);
                    assert!(fixture.sent_envelopes().await.is_empty());
                }
            }
        }

        /// The agent holds one USDC trustline: 1.6 XLM against a reserve of
        /// 1.5 XLM. Removing it with limit 0 at margin 0 opens no subentry,
        /// so it signs and sends on mainnet and on testnet, however the
        /// caller spells the asset the resolver accepts.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn removing_a_held_trustline_adds_no_reserve() {
            let agent = agent();
            // The code as the caller spells it, and whether it names the issuer.
            for (name, mainnet, code, with_issuer) in [
                ("mainnet-trustline-held-removal", true, "USDC", true),
                ("mainnet-trustline-held-lower", true, "usdc", true),
                ("mainnet-trustline-held-bare", true, "usdc", false),
                ("testnet-trustline-held-removal", false, "USDC", true),
                ("testnet-trustline-held-lower", false, "usdc", true),
            ] {
                let issuer = if mainnet { ISSUER } else { TESTNET_ISSUER };
                let spelling = if with_issuer {
                    format!("{code}:{issuer}")
                } else {
                    code.to_owned()
                };
                let (key, entry) = crate::test_rpc::trustline_xdr(&agent, "USDC", issuer, 0, 1, 0);
                let endpoint = || {
                    ledger(mainnet, 0)
                        .with_account(&agent, 16_000_000, 1)
                        .with_entry(key.clone(), entry.clone())
                };
                let asset = format!("USDC:{issuer}");
                let spec = Spec::new(name).primary(endpoint()).rules(vec![
                    trustline_rule("allow", &minimum_reserve(0)).replace(TRUSTLINE_ASSET, &asset),
                ]);
                let fixture = if mainnet {
                    spec.oracle(endpoint())
                } else {
                    spec.testnet()
                }
                .build()
                .await;
                let mut args = mainnet_args(&fixture);
                args.asset = spelling;
                args.limit_stroops = Some(0);

                let run = run(&fixture, &args).await;

                assert_eq!(run.code, 0, "{name}: {}", run.envelope);
                assert_eq!(fixture.sent_envelopes().await.len(), 1, "{name}");
            }
        }

        /// Under a met balance floor the gate and the resolver read the
        /// floor source, which requests the trustline too: removing the
        /// held trustline at 1.6 XLM against 1.5 XLM signs and sends.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn removing_a_held_trustline_under_a_floor_adds_no_reserve() {
            let agent = agent();
            let (key, entry) = crate::test_rpc::trustline_xdr(&agent, "USDC", ISSUER, 0, 1, 0);
            let endpoint = || {
                ledger(true, 0)
                    .with_account(&agent, 16_000_000, 1)
                    .with_entry(key.clone(), entry.clone())
            };
            let criteria = format!("{}{}", minimum_reserve(0), balance_floor(1));
            let fixture = Spec::new("mainnet-trustline-floored-removal")
                .primary(endpoint().entries_at_readiness_ledger())
                .oracle(endpoint())
                .rules(vec![trustline_rule("allow", &criteria)])
                .build()
                .await;
            fixture.cover_native_history();
            let mut args = mainnet_args(&fixture);
            args.limit_stroops = Some(0);

            let run = run(&fixture, &args).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
        }

        /// Fee in the policy arguments, mainnet.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_fee_counts_toward_the_reserve_on_mainnet() {
            let fixture = spec("mainnet-trustline-fee-reserve")
                .rules(vec![trustline_rule(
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

        /// A matched balance floor reads the operating account: the
        /// trustline's fee takes the observed balance below a floor at that
        /// balance.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_floor_reads_the_observed_account_on_mainnet() {
            let fixture = Spec::new("mainnet-trustline-floor")
                .primary(ledger(true, 0).entries_at_readiness_ledger())
                .oracle(ledger(true, 0))
                .rules(vec![trustline_rule(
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
        async fn the_floor_unread_denial_renders_the_trustline_policy_envelope_on_mainnet() {
            let fixture = Spec::new("mainnet-trustline-floor-unread-wire")
                .primary(ledger(true, 0).entries_at_readiness_ledger())
                .oracle(ledger(true, 0))
                .rules(vec![trustline_rule("require_approval", &balance_floor(1))])
                .build()
                .await;
            let signs_before =
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
            let mut out = Vec::new();
            let code = run_with_dependencies(
                &mainnet_args(&fixture),
                fixture.loader(),
                fixture.initializer(),
                &mut out,
            )
            .await;
            let raw = String::from_utf8(out).unwrap();
            assert_eq!(code, 1, "{raw}");
            assert_eq!(
                crate::test_rpc::normalize_request_id(&raw),
                "{\"ok\":false,\"error\":{\"code\":\"account.unread\",\"message\":\"trustline operation denied by operator policy\"},\"request_id\":\"REQUEST_ID\"}\n"
            );
            assert_eq!(
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(),
                signs_before
            );
            assert!(fixture.sent_envelopes().await.is_empty());
            assert!(
                crate::common::mainnet_write_fixture::open_authorizations_of(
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
            let testnet_asset = format!("USDC:{TESTNET_ISSUER}");
            let fixture = Spec::new("testnet-trustline-fee-reserve")
                .testnet()
                .primary(ledger(false, 0))
                .rules(vec![
                    trustline_rule("allow", &minimum_reserve(FEE_CROSSING_MARGIN))
                        .replace(TRUSTLINE_ASSET, &testnet_asset),
                ])
                .build()
                .await;
            let mut args = mainnet_args(&fixture);
            args.asset = testnet_asset;

            let run = run(&fixture, &args).await;

            assert_eq!(
                run.code(),
                "policy.deny.minimum_reserve_breached",
                "{}",
                run.envelope
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// Mainnet `trustline` through the shared submission workflow: a
        /// primary `FAILED` the oracle confirms for the requested hash exits
        /// with the oracle's failure after one send and one oracle lookup.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_trustline_failure_the_oracle_confirms_exits_with_its_code() {
            let fixture = Spec::new("mainnet-trustline-oracle-failed")
                .primary(ledger(true, 0).with_script(|method, _, _| {
                    (method == "getTransaction").then(|| {
                        serde_json::json!({"status": "FAILED", "latestLedger": 1006,
                            "oldestLedger": 1, "resultXdr": "AAAAAAAAAGT////7AAAAAA=="})
                    })
                }))
                .oracle(ledger(true, 0).with_script(|method, _, body| {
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

        /// Mainnet `trustline` echoes the run's `business_id` on success.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_trustline_success_echoes_business_id() {
            let fixture = spec("mainnet-trustline-business-id").build().await;
            let mut args = mainnet_args(&fixture);
            args.business_id = Some("trustline-mainnet-bid-1".to_owned());

            let run = run(&fixture, &args).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(
                run.envelope["data"]["business_id"], "trustline-mainnet-bid-1",
                "{}",
                run.envelope
            );
        }

        /// Mainnet `trustline` refuses an unsupported endpoint protocol before readiness reads.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_trustline_rejects_unsupported_endpoint_protocol() {
            use std::sync::{
                Arc,
                atomic::{AtomicU32, Ordering},
            };
            let version = Arc::new(AtomicU32::new(30));
            let reported = Arc::clone(&version);
            let fixture = spec("mainnet-trustline-proto-31")
                .primary(ledger(true, 0).with_script(move |method, _, _| {
                    (method == "getNetwork").then(|| {
                        serde_json::json!({
                            "passphrase": stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                            "protocolVersion": reported.load(Ordering::Relaxed),
                        })
                    })
                }))
                .build()
                .await;
            let args = mainnet_args(&fixture);

            version.store(31, Ordering::Relaxed);
            let before = fixture.primary.received_requests().await.unwrap().len();
            let refused = run(&fixture, &args).await;
            assert_eq!(refused.code, 1, "{}", refused.envelope);
            assert_eq!(
                refused.code(),
                "network.unsupported_protocol_version",
                "{}",
                refused.envelope
            );
            let methods = crate::test_rpc::methods(&fixture.primary).await;
            assert_eq!(&methods[before..], &["getNetwork"]);
            assert!(fixture.sent_envelopes().await.is_empty());
            fixture.assert_no_consent_ceremony();

            version.store(30, Ordering::Relaxed);
            let allowed = run(&fixture, &args).await;
            assert_eq!(allowed.code, 0, "{}", allowed.envelope);
        }
    }
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn early_observation_precedes_window_gate() {
        use crate::commands::submission_record::intent_gate_fixture::{IntentGateState, home};
        use wiremock::{Mock, MockServer, matchers::method};
        let (_home, _guard) = home();
        let primary = MockServer::start().await;
        let source = stellar_strkey::ed25519::PublicKey([1; 32])
            .to_string()
            .to_string();
        let issuer = stellar_strkey::ed25519::PublicKey([2; 32])
            .to_string()
            .to_string();
        Mock::given(method("POST"))
            .respond_with(crate::test_rpc::ClassicRpc::testnet(&[&source, &issuer]))
            .mount(&primary)
            .await;
        let name = "intent-trustline";
        let mut profile = Profile::builder_testnet_named(name, "signer", &source, "nonce", name)
            .rpc_url(primary.uri())
            .build();
        let state = IntentGateState::seed(name, &mut profile).await;
        let args = TrustlineArgs {
            profile: Some(name.into()),
            from: source,
            asset: format!("USD:{issuer}"),
            limit_stroops: None,
            classic_base: Some("100".into()),
            timeout_seconds: None,
            business_id: None,
        };
        for after in [false, false, true] {
            if after {
                state.after_retention();
            }
            let before = state.bytes();
            let mut out = Vec::new();
            assert_eq!(
                run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(()), &mut out).await,
                1
            );
            let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(
                value["error"]["code"],
                if after {
                    "audit.chain_key_unavailable"
                } else {
                    "policy.deny.rate_limit_exceeded"
                }
            );
            state.assert_closed(&profile, u32::from(!after)).await;
            if after {
                assert_eq!(state.bytes(), before);
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn trustline_policy_load_error_renders_code_and_verb() {
        use stellar_agent_core::profile::schema::PolicyEngineKind;
        use wiremock::{Mock, MockServer, matchers::method};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let primary = MockServer::start().await;
        let source = stellar_strkey::ed25519::PublicKey([1; 32])
            .to_string()
            .to_string();
        let issuer = stellar_strkey::ed25519::PublicKey([2; 32])
            .to_string()
            .to_string();
        Mock::given(method("POST"))
            .respond_with(crate::test_rpc::ClassicRpc::testnet(&[&source, &issuer]))
            .mount(&primary)
            .await;

        let name = "trustline-load-err";
        let mut v1_profile = Profile::builder_testnet_named(name, "signer", &source, "nonce", name)
            .rpc_url(primary.uri())
            .build();
        v1_profile.policy.engine = PolicyEngineKind::V1;
        let args = TrustlineArgs {
            profile: Some(name.into()),
            from: source.clone(),
            asset: format!("USD:{issuer}"),
            limit_stroops: None,
            classic_base: Some("100".into()),
            timeout_seconds: None,
            business_id: None,
        };
        let mut out = Vec::new();
        let code =
            run_with_dependencies(&args, |_| Ok(v1_profile.clone()), || Ok(()), &mut out).await;
        assert_eq!(code, 1);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value["error"]["code"], "trustline.policy_engine_unavailable",
            "{value}"
        );
        let message = value["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("trustline") && message.contains("fail closed"),
            "{message}"
        );

        let mut noop_profile =
            Profile::builder_testnet_named(name, "signer", &source, "nonce", name)
                .rpc_url(primary.uri())
                .build();
        noop_profile.policy.engine = PolicyEngineKind::Noop;
        let entry = &noop_profile.policy_owner_key_id;
        stellar_agent_test_support::keyring_mock::inject_error(
            &entry.service,
            &entry.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("locked"))),
        )
        .unwrap();
        let mut out = Vec::new();
        let code =
            run_with_dependencies(&args, |_| Ok(noop_profile.clone()), || Ok(()), &mut out).await;
        assert_eq!(code, 1);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value["error"]["code"], "auth.keyring_platform_error",
            "{value}"
        );
        let message = value["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("trustline") && message.contains("fail closed"),
            "{message}"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_trustline_rejects_unsupported_endpoint_protocol() {
        use wiremock::{Mock, MockServer, matchers::method};
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let source = stellar_strkey::ed25519::PublicKey([1; 32])
            .to_string()
            .as_str()
            .to_owned();
        let issuer = stellar_strkey::ed25519::PublicKey([2; 32])
            .to_string()
            .as_str()
            .to_owned();
        for (protected, version) in [(true, 29u32), (true, 30), (true, 31), (false, 31)] {
            let rpc = MockServer::start().await;
            Mock::given(method("POST"))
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
            Mock::given(method("POST"))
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
            let mut builder =
                Profile::builder_testnet_named("tl-probe", "signer", &source, "nonce", "tl-probe")
                    .rpc_url("https://rpc.example")
                    .with_noop_engine();
            if protected {
                builder = builder
                    .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent);
            }
            let profile = builder.build();
            let context = NetworkContext::from_profile(&profile)
                .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
            let args = TrustlineArgs {
                profile: Some("tl-probe".into()),
                from: source.clone(),
                asset: format!("USD:{issuer}"),
                limit_stroops: None,
                classic_base: Some("100".into()),
                timeout_seconds: None,
                business_id: Some("tl-probe-bid".into()),
            };
            let mut out = Vec::new();
            let exit = run_non_mainnet(
                context,
                &args,
                "tl-probe".to_owned(),
                profile,
                || Ok(()),
                &mut out,
            )
            .await;
            assert_eq!(exit, 1);
            let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
            let methods = crate::test_rpc::methods(&rpc).await;
            if protected && version == 31 {
                assert_eq!(
                    value["error"]["code"], "network.unsupported_protocol_version",
                    "{value}"
                );
                assert_eq!(methods, vec!["getNetwork"]);
            } else {
                assert!(
                    methods.iter().any(|m| m == "getHealth"),
                    "protected={protected} version={version}: {methods:?}"
                );
            }
        }

        if !stellar_agent_core::build_info::MAINNET_WRITE {
            let profile = Profile::builder_mainnet_named(
                "tl-mainnet-off",
                "https://rpc.example",
                "signer",
                &source,
                "nonce",
                "tl-mainnet-off",
            )
            .build();
            let args = TrustlineArgs {
                profile: Some("tl-mainnet-off".into()),
                from: source,
                asset: format!("USD:{issuer}"),
                limit_stroops: None,
                classic_base: Some("100".into()),
                timeout_seconds: None,
                business_id: None,
            };
            let mut out = Vec::new();
            let exit =
                run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(()), &mut out).await;
            assert_eq!(exit, 1);
            let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(
                value["error"]["code"], "network.mainnet_write_forbidden",
                "{value}"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn classic_floor_refusals_preserve_effect_boundary() {
        use crate::test_rpc::classic_floor_fixture::{CliFloorFixture, FloorCase};
        use crate::test_rpc::{ACCOUNT_SEQUENCE, account_key, account_xdr};

        let seed = [0x9d; 32];
        let source = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
        for case in FloorCase::ALL {
            let name = format!("cli-floor-trustline-{}", case.label());
            let f = CliFloorFixture::new(
                name.clone(),
                &source,
                &[],
                vec![(
                    account_key(ONE_ENVELOPE_ISSUER),
                    account_xdr(ONE_ENVELOPE_ISSUER, ACCOUNT_SEQUENCE, 0, ""),
                )],
                case,
                Some(seed),
            )
            .await;
            let args = TrustlineArgs {
                profile: Some(name),
                from: source.clone(),
                asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
                limit_stroops: None,
                classic_base: Some("100".to_owned()),
                timeout_seconds: None,
                business_id: None,
            };

            let before = f.snapshot().await;
            let mut out = Vec::new();
            let rc =
                run_with_dependencies(&args, |_| Ok(f.profile.clone()), || Ok(()), &mut out).await;
            let rendered = crate::common::render::single_json_document(&out);

            f.assert_zero_effects(&before).await;
            assert_eq!(rc, 1, "{case:?}: {rendered}");
            assert_eq!(
                rendered["error"]["code"],
                case.expected_code(),
                "{case:?}: {rendered}"
            );
        }
    }

    pub(crate) async fn run_capturing(args: &TrustlineArgs) -> (i32, serde_json::Value) {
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
