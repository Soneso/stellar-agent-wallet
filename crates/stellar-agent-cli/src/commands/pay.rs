//! `stellar-agent pay` subcommand: payment spine.
//!
//! Supports three execution stages that may be chained or used independently:
//!
//! 1. **Build** (`--build-only`): constructs the transaction envelope, runs
//!    SEP-29 memo-required enforcement, and emits unsigned base64 XDR.
//! 2. **Sign** (`--sign-only <base64-xdr>`): signs a previously-built envelope
//!    and emits signed base64 XDR.
//! 3. **Submit** (`--submit-only <base64-xdr>`): submits a signed envelope and
//!    polls until confirmation.
//!
//! Default (no stage flag): runs all three stages atomically.
//!
//! # Stage flag mutual exclusivity
//!
//! `--build-only`, `--sign-only`, and `--submit-only` are structurally
//! mutually exclusive via a `clap` argument group. Passing more than one
//! is a parse error before `run` is called.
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
//! policy. The seed is read and the Ledger opened only after the wallet claims
//! the authorization, and the submit layer checks the endpoint and passphrase
//! again.
//!
//! # Endpoint identity
//!
//! A stage that reads from the endpoint builds one client and asks the
//! endpoint which network it serves before its first read. Every later read
//! and the send use that same client. The full pipeline and `--submit-only`
//! check before the reservation reconcile, and `--build-only` before the fee
//! and sequence reads. `--sign-only` checks before the account reads of an
//! envelope it can decode, and signs an envelope it cannot decode without any
//! request. The submit layer checks the sending client again before the send.
//!
//! # Secret-material policy
//!
//! `--secret-env VAR` reads the secret key from the environment variable
//! named `VAR` through the shared
//! [`crate::common::signer_ceremony::resolve_software_signer_from_env`]
//! ceremony: the value is wrapped in `Zeroizing<String>` immediately, loaded
//! into a [`stellar_agent_core::wallet::Wallet`] via
//! [`stellar_agent_core::wallet::Wallet::unlock`], and consumed by
//! [`stellar_agent_network::signing::wallet::signer_from_wallet`].  The
//! signer owns the wallet's stable seed home until drop, which zeroizes
//! before unlocking and freeing it. Testnet retains the signer for the
//! command, which can outlast the unlock TTL. A protected profile refuses
//! `--secret-env` before identity preflight and the write context; mainnet
//! signs with the enrolled seed in the keyring when no signer flag is given.
//!
//! # mlock-protected signing window
//!
//! The `--secret-env` path routes through the shared ceremony
//! (`Wallet::unlock` → `LockedSeed` → `signer_from_wallet`) →
//! `attach_signature` → drop. The `--sign-with-ledger` path uses
//! `signer_from_ledger` (hardware signer; no seed ever in memory).
//!
//! # Operator policy evaluation
//!
//! The profile is resolved (and, when it carries `policy.engine = "v1"`, the
//! platform keyring store is initialised) before any network build, in every
//! stage. In the full pipeline and `--build-only`, the resolved
//! amount/asset/destination are evaluated after the envelope is built and
//! before signing. `--sign-only` and `--submit-only` gate too: each decodes
//! the supplied envelope through
//! [`stellar_agent_core::envelope_decode::decode_pay_envelope`] (built on the
//! same authoritative decoder the MCP `stellar_pay_commit` path uses) and
//! evaluates the decoded fields before signing or broadcasting; `--submit-only`
//! gates even though the envelope arrives pre-signed, because broadcasting still
//! spends funds. An envelope the decoder cannot classify into a sized shape follows
//! the opaque-signing posture (`policy.deny.unsizable_value_effect` under a
//! matched value rule, unless the rule sets `allow_opaque_signing = true`).
//! Every stage evaluates against the operator-signed `PolicyEngineV1` (V1
//! profiles) or the permissive `NoopPolicyEngine` (`Noop` profiles), mirroring
//! the `stellar_pay` / `stellar_pay_commit` MCP tools' dispatch gates. When NO
//! profile was named and no persisted `default.toml` file exists, an in-memory
//! `Noop`-engine testnet profile is synthesized (tagged
//! [`crate::common::profile_access::ProfileOrigin::Synthesized`]) so the
//! command keeps working without an authored profile file. A profile the
//! operator NAMED (through `--profile` or `STELLAR_AGENT_PROFILE`) but never
//! authored is refused instead.
//!
//! # Audit pre-flight (fail-closed for a persisted profile; fail-open for the
//! synthesized zero-config profile)
//!
//! Every stage that touches a signing key (`--sign-only`, the full pipeline)
//! or submits a transaction (`--submit-only`, the full pipeline) resolves the
//! audit writer via
//! [`stellar_agent_network::audit_acquisition::for_origin`]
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
//!
//! # Fee cap and cross-check witness
//!
//! After the policy gate, the per-operation fee is checked against the
//! profile's `classic_max_fee_per_op_stroops`: the selected fee in the full
//! pipeline and `--build-only`, and the decoded envelope fee for decoded
//! payments in `--sign-only` and `--submit-only` (opaque staged envelopes skip
//! this fee cap and witness path). A mainnet profile without the cap refuses.
//! The signing and submitting stages then obtain the cross-check witness for
//! built and decoded payments: the oracle re-reads the source account, the
//! destination, the SEP-29 flag when it was read, and the source trustline of
//! an issued send asset, valued on the source debit leg. A staged envelope's
//! SEP-29 flag is read on the primary only when the decoded transaction
//! carries no memo and pays a plain G destination. Off mainnet, both checks
//! refuse before the audit pre-flight, the signer, and the send; on mainnet,
//! the signed fee cap precedes the audit pre-flight, which precedes the bound
//! witness and signing. The outcome is the result's `cross_check` field and
//! travels into the pending audit row. `--build-only` obtains no witness.
//!
//! # Behavior
//!
//! All network calls go through Stellar RPC. SEP-29 on-chain data-entry
//! enforcement runs before signing. Ledger signing is available via
//! `--sign-with-ledger`. The `--secret-env` path uses an mlock-protected
//! signing window.

use clap::{ArgGroup, Args};
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{AuthError, FeeSource, NetworkError, ValidationError, WalletError};
use stellar_agent_core::payment_accounts::PaymentAccount;
use stellar_agent_core::policy::PolicyEngine;
use stellar_agent_core::policy::v1::{AccountIdentityView, AccountReservesView, PolicyEngineV1};
use stellar_agent_core::{DEFAULT_CLASSIC_FEE_STROOPS, StellarAmount};
use stellar_agent_network::{MainnetEndpointFlags, NetworkContext};
use stellar_xdr::Memo;

use stellar_agent_core::profile::schema::{PolicyEngineKind, Profile};
use stellar_agent_network::builder::{Asset, ClassicOpBuilder};
use stellar_agent_network::counterparty::{CounterpartyCacheSnapshot, resolver_for_profile};
use stellar_agent_network::cross_check::{
    AccountObservation, CrossCheckOutcome, CrossCheckView, DestinationObservation, MemoObservation,
    PayWitnessInputs, TrustlineObservation, obtain_classic_witness, obtain_classic_witness_bound,
};
use stellar_agent_network::fees::{check_classic_fee_cap_signed, classic_fee_source};
use stellar_agent_network::operational::read_within_readiness_deadline;
use stellar_agent_network::signing::Signer;
use stellar_agent_network::signing::envelope_signing::attach_signature;
use stellar_agent_network::{
    CLASSIC_SINGLE_OPERATION_COUNT, ClassicFeeChoice, ClassicFeeSelection, StellarRpcClient,
    SubmissionResult, SubmissionSignerKind, check_built_fee_cap, check_classic_fee_cap,
    init_platform_keyring_store, parse_classic_fee_choice, resolve_classic_fee_selection,
    submit_transaction_and_wait,
};

use crate::commands::policy_engine::{
    classic_floor_source, effective_classic_fee_cap, envelope_total_fee, evaluate_mainnet_policy,
    evaluate_opaque_signing_policy, evaluate_value_moving_policy, floor_error_envelope,
    load_mainnet_policy_engine, load_policy_engine, mainnet_floor_source, pay_policy_args,
    reload_mainnet_policy_engine, with_total_fee,
};
use crate::common::business_entry::{
    Bound, ClassicStart, Staging, bind_signing, classic_start, entry_business_id,
    mainnet_business_id, print_replay,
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
use crate::common::render::{print_table_error, render_json, sanitize_for_table};
use crate::common::signer_ceremony::{
    MainnetSignerChoice, SignerCeremonyOutcome, ledger_signer_after_preflight,
    require_enrolled_signer, runtime_env_signer_preflight, runtime_signer_preflight,
    software_signer_after_preflight,
};
use crate::common::{ResolvedProfileName, resolve_profile_name};
use stellar_agent_core::profile::receipt::{DestinationFields, PaymentDestinations};
use stellar_agent_network::policy_state::{FloorSource, OperationKind, OperationTool};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// AGPL-3.0 disclosure text emitted to stderr when `--use-oz-relayer` is set.
///
/// This is the informed-consent banner. The text is conditional (WOULD subject
/// / links no AGPL code) because the path discloses and then REFUSES (no
/// relayer actually runs at this point). The phrase "links no AGPL code" is
/// legally load-bearing and must not be changed without a decision record.
const RELAYER_AGPL_DISCLOSURE: &str = "\
NOTICE: --use-oz-relayer is the opt-in for routing submission through a \
self-hosted OpenZeppelin Relayer Channels Plugin. That relayer is AGPL-3.0; \
self-hosting it WOULD subject your deployment to AGPL-3.0 source-disclosure \
obligations. This wallet is Apache-2.0 and links no AGPL code. Relayer submission \
is not implemented in this build; the default in-process path requires no such \
dependency \u{2014} re-run without --use-oz-relayer.";

// ─────────────────────────────────────────────────────────────────────────────
// PayResult: the structured success payload
// ─────────────────────────────────────────────────────────────────────────────

/// Structured payload returned in the JSON envelope on a successful payment.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PayResult {
    /// Base64-encoded `TransactionEnvelope` XDR: unsigned for `--build-only`,
    /// and signed for `--sign-only`, `--submit-only`, and the full pipeline.
    envelope_xdr: String,

    /// Transaction hash (64-character hex), present after submission.
    ///
    /// Absent for `--build-only` and `--sign-only`.
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_hash: Option<String>,

    /// Ledger sequence number reported by the endpoint.
    ///
    /// On mainnet this is the primary transport observation while the receipt
    /// remains pending without a final ledger until checked recovery.
    /// Absent for `--build-only` and `--sign-only`.
    #[serde(skip_serializing_if = "Option::is_none")]
    ledger: Option<u32>,

    /// The stage that produced this result.
    stage: String,

    /// The complete destinations of the envelope's payment operations:
    /// `destination` when they share one, `destinations` when they differ,
    /// and neither without a payment operation.
    #[serde(flatten)]
    destinations: DestinationFields,

    /// Selected per-operation fee in stroops.
    ///
    /// Encoded as a decimal string on the wire (`serde(with =
    /// "stellar_agent_core::wire_stroops::u32_opt")`). The Rust field type
    /// stays `Option<u32>`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "stellar_agent_core::wire_stroops::u32_opt"
    )]
    selected_fee_per_op_stroops: Option<u32>,

    /// Fee selection source.
    #[serde(skip_serializing_if = "Option::is_none")]
    selected_fee_percentile: Option<String>,

    /// Outcome of the cross-check witness a signing or submitting stage
    /// obtained before it signed or sent.
    ///
    /// Absent for `--build-only`, which neither signs nor sends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cross_check: Option<CrossCheckView>,

    /// The business id the run named. Absent when the run named none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    business_id: Option<String>,
}

#[derive(Debug, Clone)]
struct BuiltPaymentEnvelope {
    envelope_xdr: String,
    memo: stellar_agent_core::envelope_decode::ClassicMemo,
    fee_selection: ClassicFeeSelection,
    /// The parsed `--fee` choice the selection came from; it names the fee's
    /// source in a fee-cap refusal.
    fee_choice: ClassicFeeChoice,
    /// The parsed asset the payment sends; the source debit leg the witness
    /// values and keys the source trustline to.
    asset: Asset,
    /// The SEP-29 observation of the build: the destination's flag when the
    /// payment carries no memo.
    memo_observation: MemoObservation,
    /// Resolved payment amount in stroops. Feeds the policy gate's
    /// `amount_stroops` field, the same key and value the `stellar_pay` MCP
    /// tool's dispatch args carry.
    amount_stroops: i64,
    /// The asset string exactly as supplied on the CLI (`args.asset`,
    /// unreformatted). The `stellar_pay` MCP tool's dispatch args also carry
    /// the raw caller-supplied asset string; `asset_normalise` performs the
    /// only normalisation either side applies, so passing the raw string here
    /// keeps both sides identical.
    asset_raw: String,
    /// The destination G or M strkey exactly as supplied on the CLI.
    destination: String,
    /// The source account state used by the builder and witness.
    /// Policy reuses it unless a matched balance floor supplies a separate
    /// observed source read with retained reservations.
    source_account_view: stellar_agent_network::AccountView,
    /// The destination account's fetched state, if the destination exists on
    /// chain, feeding the policy gate's `identity_view`. `None` when the
    /// destination does not exist (a not-yet-created account); any other read
    /// error refuses the build (see [`read_destination`]).
    dest_account_view: Option<stellar_agent_network::AccountView>,
}

// ─────────────────────────────────────────────────────────────────────────────
// PayArgs
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `pay` subcommand.
///
/// Stage flags (`--build-only`, `--sign-only`, `--submit-only`) are
/// mutually exclusive via an `ArgGroup`. Memo flags are also mutually
/// exclusive via a separate `ArgGroup`.
#[non_exhaustive]
#[derive(Debug, Args)]
#[command(
    group(ArgGroup::new("stage").args(["build_only", "sign_only", "submit_only"]).required(false)),
    group(ArgGroup::new("memo_group").args(["memo_text", "memo_id", "memo_hash_hex", "memo_return_hex"]).required(false)),
    group(ArgGroup::new("signer_group").args(["secret_env", "sign_with_ledger"]).required(false)),
)]
pub(crate) struct PayArgs {
    /// Profile name to evaluate operator policy against.
    ///
    /// Resolution order: this flag, then `STELLAR_AGENT_PROFILE`, then the
    /// literal `"default"`. When NO profile was named and no `default.toml`
    /// file exists, an in-memory `Noop`-engine testnet profile is synthesized
    /// so the command keeps working without an authored profile file; a named
    /// profile with no file is refused. See
    /// [`crate::common::profile_access::load_profile_or_synthesize_testnet`].
    #[arg(long = "profile", value_name = "NAME")]
    pub(crate) profile: Option<String>,

    /// Destination G account or M address. An M address keeps its mux ID in
    /// the payment. The full payment and `--build-only` refuse a canonical C
    /// contract or W muxed contract destination after the mainnet mode and
    /// feature refusals:
    /// `validation.contract_payment_memo_unsupported`
    /// with a memo flag, otherwise `validation.contract_payment_unavailable`.
    /// `--sign-only` and `--submit-only` skip this check, and the supplied
    /// envelope decides. An envelope holding one contract transfer refuses
    /// with `validation.contract_payment_invalid` for an invalid `ASSET`.
    /// Otherwise it refuses with `validation.contract_payment_memo_unsupported`
    /// when it carries a memo, `validation.contract_payment_unavailable` once
    /// proven for `ASSET`, and `validation.contract_payment_invalid` when not
    /// proven.
    #[arg(value_name = "DESTINATION")]
    destination: String,

    /// Amount to send with explicit units, e.g. `"10 XLM"` or `"10.0000000 XLM"`.
    /// The unit is `XLM` for native and the asset code of `ASSET` for an issued
    /// asset, for example `"10.5 USDC"` with `USDC:<issuer>`.
    /// Raw stroop numeric strings are not accepted.
    #[arg(value_name = "AMOUNT")]
    pub amount: String,

    /// Asset descriptor: `native`, `XLM`, or `CODE:ISSUER_GSTRKEY`.
    /// Defaults to `native`.
    #[arg(value_name = "ASSET", default_value = "native")]
    asset: String,

    /// Memo text (UTF-8, ≤28 bytes).
    #[arg(long, value_name = "STRING", group = "memo_group")]
    pub memo_text: Option<String>,

    /// Memo ID (u64 decimal).
    #[arg(long, value_name = "U64", group = "memo_group")]
    memo_id: Option<u64>,

    /// Memo hash (64 hex characters → 32 bytes).
    #[arg(long = "memo-hash", value_name = "64_HEX", group = "memo_group")]
    memo_hash_hex: Option<String>,

    /// Memo return hash (64 hex characters → 32 bytes).
    #[arg(long = "memo-return", value_name = "64_HEX", group = "memo_group")]
    memo_return_hex: Option<String>,

    /// Classic fee per operation: `<stroops>`, `auto`, or `auto:pNN`.
    #[arg(long, value_name = "STROOPS|auto[:pNN]")]
    pub fee: Option<String>,

    /// Source account G-strkey. Required for signing.
    #[arg(long, value_name = "G_STRKEY")]
    source: Option<String>,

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
    account_index: u32,

    /// Build only: emit unsigned envelope XDR and exit.
    #[arg(long, group = "stage")]
    build_only: bool,

    /// Sign only: sign the given base64 XDR envelope and emit signed XDR.
    #[arg(long, value_name = "BASE64_XDR", group = "stage")]
    sign_only: Option<String>,

    /// Submit only: submit the given signed base64 XDR envelope.
    #[arg(long, value_name = "BASE64_XDR", group = "stage")]
    submit_only: Option<String>,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    network: Option<TargetNetwork>,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,

    /// Timeout in seconds for the send and the confirmation poll.
    /// Default: the profile's `submit_timeout_seconds`, then 60.
    /// The endpoint checks and the reads before the send run under a fixed
    /// 30-second budget instead.
    #[arg(long, value_name = "SECONDS")]
    timeout_seconds: Option<u64>,

    /// The RPC endpoint comes from the profile when absent.
    /// On standard testnet, this flag overrides the profile endpoint.
    /// Protected profiles refuse this flag, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    rpc_url: Option<String>,

    /// Opt in to routing submission through a self-hosted OZ Relayer Channels
    /// Plugin (AGPL-3.0); not implemented in this build — emits an AGPL-3.0
    /// disclosure and declines the operation.
    #[arg(long, default_value_t = false)]
    use_oz_relayer: bool,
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

/// Runs the `pay` subcommand.
///
/// Dispatches to the appropriate stage (build, sign, submit, or the default
/// full pipeline) and renders the result per `args.output`.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Panics
///
/// Never panics.
pub(crate) async fn run(args: &PayArgs) -> i32 {
    run_with_dependencies(args, injected_profile_load, init_platform_keyring_store).await
}

/// Testable core of [`run`] with the profile loader and the platform-keyring
/// initialiser injected.
///
/// Production callers use [`run`], which supplies the real profile loader and
/// [`init_platform_keyring_store`]. Tests substitute an in-memory profile and
/// a spy initialiser to assert the keyring store is registered before the V1
/// policy gate's owner-key read (see `run_build_only` / `run_full_pipeline`)
/// without touching the OS keychain.
///
/// # The injected closure LOADS ONLY
///
/// `load_profile` performs the load and nothing else. Whether a `NotFound`
/// may be replaced by the synthesized zero-config profile is decided by
/// [`load_profile_or_synthesize_testnet_with`], which this function calls once,
/// at entry, with the resolved name. Every stage receives the loaded profile.
/// The refusal for a named-but-missing profile therefore runs on the injected
/// path exactly as it does in production. A check placed inside the closure
/// would be bypassed by every test that supplies its own.
async fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &PayArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, stellar_agent_core::profile::loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let resolved = resolve_profile_name(args.profile.as_deref());
    let (profile, origin) = match load_profile_or_synthesize_testnet_with(&resolved, load_profile) {
        Ok(loaded) => loaded,
        Err(e) => {
            print_error(&Envelope::<()>::err_raw(e.code(), e.message()), args.output);
            return 1;
        }
    };
    run_loaded(args, &resolved, &profile, origin, init_keyring).await
}

/// Checks mode and build on the loaded chain, resolves endpoint flags and the
/// network context, then checks write halt admission before stage dispatch.
async fn run_loaded<InitKeyring>(
    args: &PayArgs,
    resolved: &ResolvedProfileName,
    profile: &Profile,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> i32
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
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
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
        Err(e) => {
            print_error(&Envelope::<()>::err(&e), args.output);
            return 1;
        }
    };
    // Testnet build-only keeps its halt exemption after endpoint validation.
    if !args.build_only
        && let Err(e) =
            crate::common::profile_access::ensure_cli_write_admitted(profile, &resolved.name)
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    // The resolved name and the input that supplied it are logged together:
    // a report of a run signing against the wrong profile is diagnosable only
    // if the log says which name was used and where it came from. Mirrors the
    // MCP server's startup line.
    tracing::debug!(
        profile = %resolved.name,
        profile_source = resolved.source.as_str(),
        "pay: profile resolved"
    );

    if context.chain_id.is_mainnet() {
        return run_mainnet_pipeline(args, resolved, profile, init_keyring).await;
    }

    // ── OZ Relayer opt-in gate ────────────────────────────────────────────────
    // Fires AFTER network-validation but BEFORE any keyring/signer touch or
    // RPC client construction; the refuse path provably loads no secret and
    // makes no network call.
    if let Err(e) = check_relayer_opt_in(args) {
        let envelope = Envelope::<()>::err(&e);
        print_error(&envelope, args.output);
        return 1;
    }
    // Off mainnet a supplied business id is validated and echoed, and no
    // record exists.
    if let Err(e) = entry_business_id(profile, args.business_id.as_deref()) {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    // A built payment refuses a contract destination before the keyring and
    // any request; a staged envelope is classified by its own content.
    if args.sign_only.is_none()
        && args.submit_only.is_none()
        && let Err(e) = contract_destination_refusal(args)
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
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
    args: &PayArgs,
    resolved: &ResolvedProfileName,
    profile: &Profile,
    init_keyring: InitKeyring,
) -> i32
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    // ── Conditionally initialise the platform keyring ─────────────────────────
    // Must happen before any network build: `load_policy_engine` (invoked
    // from `evaluate_pay_policy` below) reads the owner PUBLIC key from the
    // OS keyring only when `profile.policy.engine == V1`, so the platform
    // keyring store is registered here, and only then, ahead of that read.
    // `--build-only` never calls the audit pre-flight (it neither signs nor
    // submits), so the Noop-engine path genuinely never touches the keyring
    // on this stage, unlike the signing/submitting stages below.
    // `PolicyEngineKind` is `#[non_exhaustive]` (a foreign-crate enum), so this
    // cannot be a wildcard-free exhaustive match. `Noop` is the only engine that
    // reads no owner key; every other engine (`V1` and any future variant)
    // needs the keyring store registered before the gate's owner-key read.
    // Default to initialising (fail toward registering the store) so a
    // newly-added engine is never silently left without it.
    if !matches!(profile.policy.engine, PolicyEngineKind::Noop)
        && let Err(e) = init_keyring()
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }

    let built =
        match checked_client_and_build_inputs(context, profile.protection_requirements(), args)
            .await
        {
            Ok((client, inputs)) => {
                build_unsigned_envelope(&client, context, profile, args, inputs, None)
                    .await
                    .map(|built| (client, built))
            }
            Err(e) => Err(e),
        };
    match built {
        Ok((client, built)) => {
            let chain_id = context.chain_id.caip2_str();
            let total_fee = match envelope_total_fee(&built.envelope_xdr) {
                Ok(fee) => fee,
                Err(e) => {
                    print_error(&Envelope::<()>::err(&e), args.output);
                    return 1;
                }
            };
            // Build-only: gate but do not submit, so the gate-sized effects are
            // not recorded (no confirmed on-chain action to attest).
            if let Err(code) = evaluate_pay_policy(
                &client,
                args,
                &built,
                chain_id,
                profile,
                &resolved.name,
                total_fee,
            )
            .await
            {
                return code;
            }
            if let Err(e) = check_built_fee_cap(
                built.fee_selection.per_op_stroops,
                built.fee_choice,
                profile,
            ) {
                print_error(&Envelope::<()>::err(&e), args.output);
                return 1;
            }
            let result = PayResult {
                destinations: result_fields(&built.envelope_xdr),
                envelope_xdr: built.envelope_xdr,
                tx_hash: None,
                ledger: None,
                stage: "build".to_owned(),
                selected_fee_per_op_stroops: Some(built.fee_selection.per_op_stroops),
                selected_fee_percentile: Some(built.fee_selection.selected_fee_percentile),
                cross_check: None,
                business_id: args.business_id.clone(),
            };
            let envelope = Envelope::ok(result);
            print_success(&envelope, args.output);
            0
        }
        Err(e) => {
            let envelope = Envelope::<()>::err(&e);
            print_error(&envelope, args.output);
            1
        }
    }
}

async fn run_sign_only<InitKeyring>(
    context: &NetworkContext,
    args: &PayArgs,
    resolved: &ResolvedProfileName,
    unsigned_xdr: &str,
    profile: &Profile,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> i32
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    if let Err(e) =
        stellar_agent_network::signing::envelope_signing::check_envelope_address_forms(unsigned_xdr)
            .and_then(|()| staged_contract_refusal(context, args, unsigned_xdr))
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    match init_keyring_for_origin(args, resolved, origin, init_keyring) {
        Ok(()) => (),
        Err(code) => return code,
    };
    let gate = match evaluate_staged_pay_policy(
        None,
        context,
        args,
        unsigned_xdr,
        profile,
        &resolved.name,
    )
    .await
    {
        Ok(gate) => gate,
        Err(code) => return code,
    };
    // A decoded payment's fee is checked against the cap and the oracle
    // re-reads what the gate read, before the audit pre-flight and the
    // signer. An opaque envelope reads nothing and has no witness.
    let cross_check = match &gate.payment {
        Some(payment) => {
            match witness_staged_payment(context, profile, unsigned_xdr, payment).await {
                Ok(outcome) => Some(outcome),
                Err(e) => {
                    print_error(&Envelope::<()>::err(&e), args.output);
                    return 1;
                }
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
    if let Err(e) =
        stellar_agent_network::audit_acquisition::for_origin(profile, &resolved.name, origin)
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }

    match sign_envelope(context, args, unsigned_xdr, profile, &resolved.name).await {
        Ok(signed_xdr) => {
            let result = PayResult {
                destinations: result_fields(&signed_xdr),
                envelope_xdr: signed_xdr,
                tx_hash: None,
                ledger: None,
                stage: "sign".to_owned(),
                selected_fee_per_op_stroops: None,
                selected_fee_percentile: None,
                cross_check: cross_check.as_ref().map(CrossCheckOutcome::view),
                business_id: args.business_id.clone(),
            };
            let envelope = Envelope::ok(result);
            print_success(&envelope, args.output);
            0
        }
        Err(e) => {
            let envelope = Envelope::<()>::err(&e);
            print_error(&envelope, args.output);
            1
        }
    }
}

async fn run_submit_only<InitKeyring>(
    context: &NetworkContext,
    args: &PayArgs,
    resolved: &ResolvedProfileName,
    signed_xdr: &str,
    profile: &Profile,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> i32
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    if let Err(e) =
        stellar_agent_network::signing::envelope_signing::check_envelope_address_forms(signed_xdr)
            .and_then(|()| staged_contract_refusal(context, args, signed_xdr))
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    match init_keyring_for_origin(args, resolved, origin, init_keyring) {
        Ok(()) => (),
        Err(code) => return code,
    };
    // Establish which network `--rpc-url` actually serves before anything
    // else runs, on the client that reconciles, reads the gate's account
    // views, and sends. The staged gate evaluates under the chain id derived
    // from `--network`, so that flag has to describe the endpoint the
    // envelope will reach. The check makes it so, and a mismatch refuses here
    // rather than after a policy decision taken for the wrong chain.
    let client = match checked_client(context, profile.protection_requirements()).await {
        Ok(client) => std::sync::Arc::new(client),
        Err(e) => {
            print_error(&Envelope::<()>::err(&e), args.output);
            return 1;
        }
    };

    // Settle the spending-window reservations that have stood long enough to
    // be settleable, before the gate below counts them. A reservation the
    // chain has since answered for should not hold the operator's cap, and one
    // the chain has not is counted as spend.
    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(v) => v,
        Err(e) => {
            print_error(
                &Envelope::<()>::err_raw("wallet.clock_error", e.to_string()),
                args.output,
            );
            return 1;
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
    let gate = match evaluate_staged_pay_policy(
        Some(&client),
        context,
        args,
        signed_xdr,
        profile,
        &resolved.name,
    )
    .await
    {
        Ok(gate) => gate,
        Err(code) => return code,
    };
    let pay_effects = gate.effects;
    // A decoded payment's fee is checked against the cap and the oracle
    // re-reads what the gate read, before the audit pre-flight and the send.
    let cross_check = match &gate.payment {
        Some(payment) => {
            match witness_staged_payment(context, profile, signed_xdr, payment).await {
                Ok(outcome) => Some(outcome),
                Err(e) => {
                    print_error(&Envelope::<()>::err(&e), args.output);
                    return 1;
                }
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
    let audit_writer =
        match stellar_agent_network::audit_acquisition::for_origin(profile, &resolved.name, origin)
        {
            Ok(w) => w,
            Err(e) => {
                print_error(&Envelope::<()>::err(&e), args.output);
                return 1;
            }
        };

    let recorder = match crate::commands::submission_record::build_recorder(
        crate::commands::submission_record::SubmitRecord {
            unvalued: None,
            policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
            profile,
            profile_name: resolved.name.clone(),
            verb: "pay",
            tool: "stellar_pay_commit",
            chain_id,
            effects: pay_effects.as_ref(),
            audit: audit_writer.clone(),
            now_ms,
        },
    ) {
        Ok(r) => r.with_witness(cross_check.as_ref().and_then(CrossCheckOutcome::witness)),
        Err(e) => {
            print_error(
                &crate::commands::submission_record::error_envelope(&e, signed_xdr, "pay"),
                args.output,
            );
            return 1;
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
        Ok(sub_result) => {
            let result = PayResult {
                destinations: result_fields(signed_xdr),
                envelope_xdr: signed_xdr.to_owned(),
                tx_hash: Some(sub_result.tx_hash.clone()),
                ledger: Some(sub_result.ledger),
                stage: "submit".to_owned(),
                selected_fee_per_op_stroops: None,
                selected_fee_percentile: None,
                cross_check: cross_check.as_ref().map(CrossCheckOutcome::view),
                business_id: args.business_id.clone(),
            };
            let envelope = Envelope::ok(result);
            print_success(&envelope, args.output);
            0
        }
        Err(e) => {
            print_error(
                &crate::commands::submission_record::error_envelope(&e, signed_xdr, "pay"),
                args.output,
            );
            1
        }
    }
}

/// Attempts to initialise the platform keyring store, whatever the policy
/// engine, and decides by the profile's origin whether a failure is fatal.
///
/// Unconditional (not gated on `profile.policy.engine`): the origin-aware
/// audit pre-flight all stages calling this helper (`--sign-only`,
/// `--submit-only`, and the full pipeline) run next reads the profile's audit
/// chain-root HMAC key from the platform keyring regardless of the policy
/// engine; a `Noop` engine reads no OWNER key, but the audit key is a
/// separate, engine-independent requirement.
///
/// The outcome of a failed initialisation attempt is origin-aware:
/// [`ProfileOrigin::Persisted`] treats it as fatal, because an operator who
/// authored a profile file is expected to have a working platform keyring for
/// both the fail-closed audit pre-flight and the keyring-backed owner-key read.
/// [`ProfileOrigin::Synthesized`] (the zero-config quickstart, with no profile
/// file and no keyring ceremony the operator opted into) logs a
/// `tracing::warn!` and continues: the origin-aware audit pre-flight run next
/// already tolerates the SAME acquisition failure for a synthesized profile
/// (see [`stellar_agent_network::audit_acquisition::for_origin`]),
/// so a host with no platform keyring store (e.g. a container without a
/// Secret Service) never blocks the documented no-setup quickstart.
fn init_keyring_for_origin<InitKeyring>(
    args: &PayArgs,
    resolved: &ResolvedProfileName,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> Result<(), i32>
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    if let Err(e) = init_keyring() {
        match origin {
            ProfileOrigin::Persisted => {
                print_error(&Envelope::<()>::err(&e), args.output);
                return Err(1);
            }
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
/// Decodes `envelope_xdr` via
/// [`stellar_agent_core::envelope_decode::decode_pay_envelope`] (built on the
/// same authoritative decoder the MCP `stellar_pay_commit` path uses), fetches
/// the account views the decoded fields need, and delegates the decision to
/// [`dispatch_staged_pay_gate`] (the pure, network-free dispatch this
/// function's tests exercise directly). Returns `Ok(gate)` on allow: the
/// gate-sized effects (`Some` when the envelope decoded into a sized shape,
/// `None` for the no-op engine or an opaque allow) and, for an envelope the
/// decoder classifies, the decoded payment with the original account views;
/// returns `Err(exit_code)`, with the refusal envelope already rendered, on
/// any refusal.
///
/// `sending_client` is the checked client `--submit-only` sends through, and
/// the views are read on it. `--sign-only` passes `None`: it builds a client
/// and checks its endpoint only when the envelope decodes, so an envelope the
/// decoder cannot classify reaches the opaque-signing posture without any
/// request. The built client travels in the returned payment, so the stage's
/// witness reads go through it too.
async fn evaluate_staged_pay_policy(
    sending_client: Option<&std::sync::Arc<StellarRpcClient>>,
    context: &NetworkContext,
    args: &PayArgs,
    envelope_xdr: &str,
    profile: &Profile,
    profile_name: &str,
) -> Result<StagedPayGate, i32> {
    let chain_id = context.chain_id.caip2_str();
    let loaded = match load_policy_engine("pay", &profile.policy.engine, profile, profile_name) {
        Ok(loaded) => loaded,
        Err(msg) => {
            print_error(
                &Envelope::<()>::err_raw(msg.code(), msg.to_string()),
                args.output,
            );
            return Err(1);
        }
    };

    let decode_result = stellar_agent_core::envelope_decode::decode_pay_envelope(envelope_xdr);

    // Views are populated only when the decode succeeded: a bounded fetch of
    // the decoded `source` (feeds `minimum_reserve`) and the
    // destination-derived `identity_view` (feeds `home_domain_resolved`),
    // matching `pay`'s established posture (`evaluate_pay_policy`). Held in
    // owned locals so their borrows outlive the `dispatch_staged_pay_gate`
    // call below.
    let mut source_view_holder = None;
    let mut dest_view_holder = None;
    let mut built_client = None;
    if let Ok(ref decoded) = decode_result {
        let client = built_client.insert(match sending_client {
            Some(client) => std::sync::Arc::clone(client),
            None => match checked_client(context, profile.protection_requirements()).await {
                Ok(client) => std::sync::Arc::new(client),
                Err(e) => {
                    print_error(&Envelope::<()>::err(&e), args.output);
                    return Err(1);
                }
            },
        });
        source_view_holder =
            match stellar_agent_network::fetch_account(client, &decoded.source, &[]).await {
                Ok(v) => Some(v),
                Err(e) => {
                    print_error(&Envelope::<()>::err(&e), args.output);
                    return Err(1);
                }
            };
        // An absent destination is not an error, matching
        // `evaluate_pay_policy`; any other read error refuses.
        dest_view_holder = match read_destination(client, &decoded.destination).await {
            Ok(view) => view,
            Err(e) => {
                print_error(&Envelope::<()>::err(&e), args.output);
                return Err(1);
            }
        };
    }
    let source_adapter = source_view_holder
        .as_ref()
        .map(stellar_agent_network::policy_view::AccountViewAdapter::new);
    let dest_adapter = dest_view_holder
        .as_ref()
        .map(stellar_agent_network::policy_view::AccountViewAdapter::new);

    if let Err(error) = crate::commands::submission_record::observe_and_refresh_intents(
        profile,
        profile_name,
        loaded.engine.as_ref(),
    )
    .await
    {
        print_error(
            &Envelope::<()>::err_raw(
                if error.chain_validation_error().is_some() {
                    error.submission_code()
                } else {
                    "policy.engine_unavailable"
                },
                error.to_string(),
            ),
            args.output,
        );
        return Err(1);
    }
    let floor = match (source_view_holder.as_ref(), built_client.as_deref()) {
        (Some(source_view), Some(client)) => match classic_floor_source(
            loaded.v1.as_deref(),
            client,
            profile,
            profile_name,
            chain_id,
            "stellar_pay_commit",
            &source_view.account_id,
        )
        .await
        {
            Ok(floor) => floor,
            Err(e) => {
                print_error(&floor_error_envelope(&e, "pay"), args.output);
                return Err(1);
            }
        },
        _ => None,
    };
    let (gate_decode, typed_payment) = match decode_result {
        Ok(decoded) => (
            Ok(decoded.args),
            Some((
                decoded.destination,
                decoded.asset,
                decoded.amount_stroops,
                decoded.total_fee_stroops,
            )),
        ),
        Err(err) => (Err(err), None),
    };
    let cache = destination_cache(loaded.v1.as_deref(), profile, dest_view_holder.as_ref()).await;
    let effects = match dispatch_staged_pay_gate(
        loaded.engine.as_ref(),
        profile,
        chain_id,
        gate_decode,
        source_adapter
            .as_ref()
            .map(|a| FloorSource::view_or(floor.as_ref(), a)),
        dest_adapter
            .as_ref()
            .map(|a| (a as &dyn AccountIdentityView, cache.as_ref())),
    ) {
        Ok(effects) => effects,
        Err(envelope) => {
            print_error(&envelope, args.output);
            return Err(1);
        }
    };
    let payment = match (typed_payment, source_view_holder, built_client) {
        (
            Some((destination, asset, amount_stroops, total_fee_stroops)),
            Some(source_view),
            Some(client),
        ) => {
            let asset = match Asset::parse(&asset) {
                Ok(asset) => asset,
                Err(e) => {
                    print_error(&Envelope::<()>::err(&e), args.output);
                    return Err(1);
                }
            };
            Some(StagedPayment {
                client,
                source_view,
                dest_view: dest_view_holder,
                destination: payment_account_address(&destination),
                asset,
                amount_stroops,
                total_fee_stroops,
            })
        }
        _ => None,
    };
    Ok(StagedPayGate { effects, payment })
}

/// The staged gate's decision and what it read.
struct StagedPayGate {
    /// The gate-sized effects (`None` for the no-op engine or an opaque allow).
    effects: Option<stellar_agent_core::policy::v1::ValueEffects>,
    /// The decoded payment and its primary views; `None` for an opaque
    /// envelope, which the gate reads nothing for.
    payment: Option<StagedPayment>,
}

/// A decoded staged payment and the original primary views for its witness.
/// A matched floor supplies a separate source view for policy evaluation.
struct StagedPayment {
    /// The client used for the gate's primary reads and the witness reads.
    client: std::sync::Arc<StellarRpcClient>,
    /// The source account view (decoded G account).
    source_view: stellar_agent_network::AccountView,
    /// The destination view, `None` when the destination does not exist.
    dest_view: Option<stellar_agent_network::AccountView>,
    /// The decoded destination G account.
    destination: String,
    /// The decoded send asset: the source debit leg.
    asset: Asset,
    /// The decoded source debit in the send asset's base units.
    amount_stroops: i64,
    /// The decoded transaction fee in stroops.
    total_fee_stroops: u32,
}

/// Checks a staged payment's fee against the cap, reads the destination's
/// SEP-29 flag when the envelope carries no memo, and obtains the witness.
///
/// The memo decision is taken from the decoded transaction: only `Memo::None`
/// with a plain G destination reads the flag. A muxed destination carries
/// its memo in the muxed id, so its flag is not read.
///
/// # Errors
///
/// Returns the fee-cap refusal, `validation.memo_required` when the
/// destination requires a memo the envelope lacks, the primary read errors,
/// and the refusals of [`witness_payment`].
async fn witness_staged_payment(
    context: &NetworkContext,
    profile: &Profile,
    envelope_xdr: &str,
    payment: &StagedPayment,
) -> Result<CrossCheckOutcome, WalletError> {
    const TOOL: &str = "stellar_pay_commit";
    let per_op = payment.total_fee_stroops / CLASSIC_SINGLE_OPERATION_COUNT;
    check_classic_fee_cap(
        per_op,
        stellar_agent_core::error::FeeSource::Envelope,
        profile,
    )?;
    let shape = stellar_agent_core::envelope_decode::payment_memo_shape(envelope_xdr, TOOL)
        .map_err(|e| {
            WalletError::Protocol(stellar_agent_core::error::ProtocolError::XdrCodecFailed {
                detail: e.to_string(),
            })
        })?;
    let memo = if shape.memo == stellar_agent_core::envelope_decode::MemoKind::None
        && !shape.destination_muxed
    {
        stellar_agent_network::sep29::check_memo_required(
            &payment.client,
            &payment.destination,
            false,
        )
        .await?
    } else {
        MemoObservation::NotRead
    };
    witness_payment(
        &payment.client,
        context,
        profile,
        PaymentObservations {
            source_view: &payment.source_view,
            destination: &payment.destination,
            dest_view: payment.dest_view.as_ref(),
            memo,
            asset: &payment.asset,
            amount_stroops: payment.amount_stroops,
        },
        TOOL,
    )
    .await
}

/// Pure post-decode dispatch for the staged `pay` gate: no network or
/// keyring access, so it is exercised directly by tests with a hand-built
/// [`PolicyEngineV1`] and a real (or absent) decode outcome.
///
/// `decode_result` is the `args` outcome of decoding the staged envelope via
/// [`stellar_agent_core::envelope_decode::decode_pay_envelope`] (which decodes
/// under `"stellar_pay_commit"`). `Ok` evaluates
/// the decoded fields through [`evaluate_value_moving_policy`] under the same
/// tool name (the same rule-matching scope and wire codes the commit-phase
/// MCP twin uses, so sizing comes from the ENVELOPE, not caller-supplied
/// args). `Err` (an envelope the decoder cannot classify: not a
/// `TransactionV1`, wrong operation count, or an operation kind other than a
/// payment) follows the opaque-signing posture via
/// [`evaluate_opaque_signing_policy`]: denies
/// `policy.deny.unsizable_value_effect` under a matched value rule unless it
/// sets `allow_opaque_signing = true`.
///
/// # Errors
///
/// Returns `Err(envelope)` (a fully-rendered refusal envelope) on deny,
/// approval-required, or an engine error.
fn dispatch_staged_pay_gate(
    policy_engine: &dyn PolicyEngine,
    profile: &Profile,
    chain_id: &str,
    decode_result: Result<
        serde_json::Value,
        stellar_agent_core::envelope_decode::EnvelopeDecodeError,
    >,
    account_view: Option<&dyn AccountReservesView>,
    identity: Option<(&dyn AccountIdentityView, Option<&CounterpartyCacheSnapshot>)>,
) -> Result<Option<stellar_agent_core::policy::v1::ValueEffects>, Envelope<()>> {
    match decode_result {
        Ok(authoritative_args) => evaluate_value_moving_policy(
            policy_engine,
            profile,
            "stellar_pay_commit",
            stellar_agent_core::policy::ToolValueKind::MovesValue,
            chain_id,
            &authoritative_args,
            "pay",
            account_view,
            identity,
        ),
        Err(_decode_err) => evaluate_opaque_signing_policy(
            policy_engine,
            profile,
            "stellar_pay_commit",
            chain_id,
            stellar_agent_core::policy::v1::OpaqueReason::RawTransactionSignature,
            "pay",
        )
        .map(|()| None),
    }
}

async fn run_full_pipeline<InitKeyring>(
    context: &NetworkContext,
    args: &PayArgs,
    resolved: &ResolvedProfileName,
    profile: &Profile,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> i32
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    // Require both source and a signer for the full pipeline.
    if args.source.is_none() {
        let err =
            WalletError::Validation(stellar_agent_core::error::ValidationError::address_check(
                "--source is required for signing",
            ));
        let envelope = Envelope::<()>::err(&err);
        print_error(&envelope, args.output);
        return 1;
    }

    let (asset, amount) = match parse_asset_and_amount(args) {
        Ok(parsed) => parsed,
        Err(error) => {
            print_error(&Envelope::<()>::err(&error), args.output);
            return 1;
        }
    };

    // ── Unconditionally attempt to initialise the platform keyring ────────────
    // Unconditional (see `init_keyring_for_origin`'s rustdoc). The
    // origin-aware audit pre-flight below reads the profile's audit chain-root
    // HMAC key from the platform keyring whatever the policy engine. The store
    // must therefore be registered before that read, even on a `Noop`-engine
    // profile. A failed attempt is fatal for a persisted profile and warn-only
    // for the synthesized zero-config profile, matching the audit pre-flight's
    // fail-open posture for that origin.
    if let Err(code) = init_keyring_for_origin(args, resolved, origin, init_keyring) {
        return code;
    }

    // Settle the spending-window reservations that have stood long enough to
    // be settleable, before the gate below counts them. A reservation the
    // chain has since answered for should not hold the operator's cap, and one
    // the chain has not is counted as spend.
    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(v) => v,
        Err(e) => {
            print_error(
                &Envelope::<()>::err_raw("wallet.clock_error", e.to_string()),
                args.output,
            );
            return 1;
        }
    };
    // The endpoint check precedes the reconcile, the first request whose
    // answer shapes the policy decision; the same client carries the build
    // reads and the send. The asset and amount refuse before any request. The
    // reconcile handles reservations whatever `--fee` says, so the `--fee`
    // check follows it.
    let client = match checked_client(context, profile.protection_requirements()).await {
        Ok(client) => client,
        Err(e) => {
            print_error(&Envelope::<()>::err(&e), args.output);
            return 1;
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

    // 1. Build (includes SEP-29 check).
    let built = match build_inputs(args, asset, amount) {
        Ok(inputs) => build_unsigned_envelope(&client, context, profile, args, inputs, None).await,
        Err(e) => Err(e),
    };
    let built = match built {
        Ok(built) => built,
        Err(e) => {
            let envelope = Envelope::<()>::err(&e);
            print_error(&envelope, args.output);
            return 1;
        }
    };
    // ── Operator policy evaluation (before signing) ───────────────────────────
    // Runs while `built` is still owned so its fields can be moved out (not
    // cloned) once the gate allows.
    let chain_id = context.chain_id.caip2_str();
    let total_fee = match envelope_total_fee(&built.envelope_xdr) {
        Ok(fee) => fee,
        Err(e) => {
            print_error(&Envelope::<()>::err(&e), args.output);
            return 1;
        }
    };
    crate::commands::submission_record::observe_intents(profile, &resolved.name).await;
    let pay_effects = match evaluate_pay_policy(
        &client,
        args,
        &built,
        chain_id,
        profile,
        &resolved.name,
        total_fee,
    )
    .await
    {
        Ok(effects) => effects,
        Err(code) => return code,
    };

    // The fee is checked against the profile cap, then the oracle re-reads
    // the entries the decision used. Both refuse before the audit pre-flight,
    // the signer, and the send.
    if let Err(e) = check_built_fee_cap(
        built.fee_selection.per_op_stroops,
        built.fee_choice,
        profile,
    ) {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    let cross_check = match witness_payment(
        &client,
        context,
        profile,
        PaymentObservations {
            source_view: &built.source_account_view,
            destination: &built.destination,
            dest_view: built.dest_account_view.as_ref(),
            memo: built.memo_observation,
            asset: &built.asset,
            amount_stroops: built.amount_stroops,
        },
        "stellar_pay",
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            print_error(&Envelope::<()>::err(&e), args.output);
            return 1;
        }
    };

    // Origin-aware pre-flight: prove the audit writer is acquirable AFTER the
    // policy gate (a denial is a clean refusal that signs nothing and needs
    // no audit setup) but BEFORE the signing key is touched below (step 2)
    // and BEFORE the transaction is submitted (step 3), for a persisted
    // profile (fails closed). The synthesized zero-config profile stays
    // fail-open, yielding `None` when no writer could be acquired. Where
    // `Some`, the submission recorder reuses the writer (not re-acquired) for
    // the pending row it writes before the send.
    let audit_writer =
        match stellar_agent_network::audit_acquisition::for_origin(profile, &resolved.name, origin)
        {
            Ok(w) => w,
            Err(e) => {
                print_error(&Envelope::<()>::err(&e), args.output);
                return 1;
            }
        };

    let unsigned_xdr = built.envelope_xdr;
    let fee_selection = built.fee_selection;

    // 2. Sign.
    let signed_xdr =
        match sign_envelope(context, args, &unsigned_xdr, profile, &resolved.name).await {
            Ok(xdr) => xdr,
            Err(e) => {
                let envelope = Envelope::<()>::err(&e);
                print_error(&envelope, args.output);
                return 1;
            }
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
            verb: "pay",
            tool: "stellar_pay",
            chain_id,
            effects: pay_effects.as_ref(),
            audit: audit_writer.clone(),
            now_ms,
        },
    ) {
        Ok(r) => r.with_witness(cross_check.witness()),
        Err(e) => {
            print_error(
                &crate::commands::submission_record::error_envelope(&e, &signed_xdr, "pay"),
                args.output,
            );
            return 1;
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
        Ok(sub_result) => {
            let result = PayResult {
                destinations: result_fields(&signed_xdr),
                envelope_xdr: signed_xdr,
                tx_hash: Some(sub_result.tx_hash.clone()),
                ledger: Some(sub_result.ledger),
                stage: "build+sign+submit".to_owned(),
                selected_fee_per_op_stroops: Some(fee_selection.per_op_stroops),
                selected_fee_percentile: Some(fee_selection.selected_fee_percentile),
                cross_check: Some(cross_check.view()),
                business_id: args.business_id.clone(),
            };
            let envelope = Envelope::ok(result);
            print_success(&envelope, args.output);
            0
        }
        Err(e) => {
            print_error(
                &crate::commands::submission_record::error_envelope(&e, &signed_xdr, "pay"),
                args.output,
            );
            1
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Build helper
// ─────────────────────────────────────────────────────────────────────────────

/// The parsed arguments needed to build a payment.
#[derive(Debug)]
struct BuildInputs<'a> {
    /// The `--source` account.
    source: &'a str,
    /// The parsed `--fee` choice.
    fee_choice: ClassicFeeChoice,
    /// The parsed payment asset.
    asset: Asset,
    /// The amount validated against the asset's unit.
    amount: StellarAmount,
}

/// Checks the build arguments that need no request: `--source` is present and
/// `--fee` parses.
///
/// # Errors
///
/// Returns `validation.address_invalid` when `--source` is absent, or the
/// refusal of [`parse_classic_fee_choice`].
fn build_inputs(
    args: &PayArgs,
    asset: Asset,
    amount: StellarAmount,
) -> Result<BuildInputs<'_>, WalletError> {
    let source = args.source.as_deref().ok_or_else(|| {
        WalletError::Validation(stellar_agent_core::error::ValidationError::address_check(
            "--source is required for building a transaction",
        ))
    })?;
    let fee_choice = parse_classic_fee_choice(args.fee.as_deref())?;
    Ok(BuildInputs {
        source,
        fee_choice,
        asset,
        amount,
    })
}

/// Builds the client a stage reads and sends through, checks that its
/// endpoint serves the network of `context`, then checks that the endpoint
/// is healthy and current. Each check gets a fresh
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
    let budget = stellar_agent_network::PRE_SEND_BUDGET;
    check_endpoint_identity(&client, context, requirements, budget).await?;
    check_endpoint_ready(
        &client,
        stellar_agent_network::operational::readiness_deadline(),
    )
    .await?;
    Ok(client)
}

/// Checks the build arguments, then builds and checks the client of
/// `--build-only`.
///
/// The argument checks need no request, and `--build-only` has no reconcile,
/// so they keep their place ahead of the endpoint check.
///
/// # Errors
///
/// Returns the refusal of [`parse_asset_and_amount`], [`build_inputs`], or [`checked_client`].
async fn checked_client_and_build_inputs<'a>(
    context: &NetworkContext,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
    args: &'a PayArgs,
) -> Result<(StellarRpcClient, BuildInputs<'a>), WalletError> {
    let (asset, amount) = parse_asset_and_amount(args)?;
    let inputs = build_inputs(args, asset, amount)?;
    let client = checked_client(context, requirements).await?;
    Ok((client, inputs))
}

/// Refuses a payment to a canonical C or W contract: an invalid asset or amount
/// with its own code, then `validation.contract_payment_memo_unsupported`
/// with a memo, otherwise `validation.contract_payment_unavailable`.
fn contract_destination_refusal(args: &PayArgs) -> Result<(), WalletError> {
    let memo = args.memo_text.is_some()
        || args.memo_id.is_some()
        || args.memo_hash_hex.is_some()
        || args.memo_return_hex.is_some();
    stellar_agent_core::sac_payment::refuse_contract_destination(&args.destination, memo)
        .map_err(|reason| parse_asset_and_amount(args).err().unwrap_or(reason.into()))
}

/// Refuses a staged contract transfer, proven for the caller's asset on this
/// network. Such a transfer is a payment, never an opaque envelope.
fn staged_contract_refusal(
    context: &NetworkContext,
    args: &PayArgs,
    envelope_xdr: &str,
) -> Result<(), WalletError> {
    let sac_context = Asset::parse(&args.asset).ok().and_then(|asset| {
        stellar_agent_core::sac_payment::SacPaymentContext::new(
            context.chain_id,
            stellar_agent_network::operation_entry::intent_asset(&asset),
        )
        .ok()
    });
    Ok(stellar_agent_core::sac_payment::refuse_contract_transfer(
        envelope_xdr,
        sac_context.as_ref(),
    )?)
}

/// Parses the asset and its human amount before constructing the payment.
fn parse_asset_and_amount(args: &PayArgs) -> Result<(Asset, StellarAmount), WalletError> {
    let asset = Asset::parse(&args.asset)?;
    // A unit refusal names the expected unit; every other amount failure is
    // the CLI's malformed-amount response. Both name `--amount`, never the
    // supplied text.
    let amount = asset
        .parse_amount(&args.amount)
        .map_err(|error| match error {
            WalletError::Validation(ValidationError::AmountUnitMismatch { expected, .. }) => {
                WalletError::Validation(ValidationError::AmountUnitMismatch {
                    field: "--amount".into(),
                    expected,
                })
            }
            _ => WalletError::Validation(ValidationError::AmountMalformed {
                field: "--amount".into(),
            }),
        })?;
    Ok((asset, amount))
}

/// Constructs and returns the unsigned transaction envelope XDR.
///
/// Reads the fee, the source sequence, the SEP-29 data entry, and the
/// destination view through `client`, whose endpoint the caller has checked.
/// Runs SEP-29 memo-required check before building. With
/// `readiness_deadline`, the deadline the caller's readiness check ran
/// under, the source account read runs under that deadline too.
///
/// # Errors
///
/// Returns the first read or build refusal, and `network.endpoint_not_ready`
/// when the source account read is still running at `readiness_deadline`.
async fn build_unsigned_envelope(
    client: &StellarRpcClient,
    context: &NetworkContext,
    profile: &Profile,
    args: &PayArgs,
    inputs: BuildInputs<'_>,
    readiness_deadline: Option<tokio::time::Instant>,
) -> Result<BuiltPaymentEnvelope, WalletError> {
    let BuildInputs {
        source,
        fee_choice,
        asset,
        amount,
    } = inputs;
    let fee_selection =
        resolve_classic_fee_selection(client, DEFAULT_CLASSIC_FEE_STROOPS, fee_choice).await?;

    // Fetch source account to get sequence number and verify it exists.
    // Pass empty slice: pay only needs the account sequence number (native balance
    // is sufficient); no trustlines are queried here.
    let source_read = stellar_agent_network::fetch_account(client, source, &[]);
    let source_account = match readiness_deadline {
        Some(deadline) => read_within_readiness_deadline(deadline, source_read).await?,
        None => source_read.await?,
    };
    // Pass the current on-chain sequence directly; `stellar_baselib::TransactionBuilder::build`
    // calls `Account::increment_sequence_number` internally. An explicit +1
    // here would produce CURRENT+2 → TxBadSeq.
    let sequence_number = source_account.sequence_number;

    // Parse memo.
    let (memo, memo_fact) = parse_memo(args)?;
    let memo_present = !matches!(memo, Memo::None);

    // SEP-29: check memo-required BEFORE signing. The observation feeds the
    // witness, which compares the flag on the oracle.
    let memo_observation =
        stellar_agent_network::sep29::check_memo_required(client, &args.destination, memo_present)
            .await?;

    // Build.
    let mut builder = ClassicOpBuilder::new(
        source,
        sequence_number,
        context.network_passphrase(),
        fee_selection.per_op_stroops,
    );

    builder.payment(&args.destination, amount, &asset)?;
    builder.memo(&memo)?;

    // Effective protection selects fresh bounds; the context retains the actual network.
    builder.with_protection_deadline(profile.protection_requirements())?;
    let envelope_xdr = builder.build()?;

    // Destination-derived identity view for the policy gate's
    // `home_domain_resolved` criterion, read on the SAME client (same RPC
    // timeout budget as the source fetch above). An absent destination is
    // `None`: a not-yet-created destination has no on-chain state to resolve
    // `home_domain` from.
    let dest_account_view = read_destination(client, &args.destination).await?;

    Ok(BuiltPaymentEnvelope {
        envelope_xdr,
        memo: memo_fact,
        fee_selection,
        fee_choice,
        asset,
        memo_observation,
        amount_stroops: amount.as_stroops(),
        asset_raw: args.asset.clone(),
        destination: args.destination.clone(),
        source_account_view: source_account,
        dest_account_view,
    })
}

/// Reads the destination account on the primary.
///
/// Only `AccountNotFound` means absence; any other read error refuses with
/// its own code, so a transient primary failure is never taken for an absent
/// destination and compared against the oracle as such.
///
/// # Errors
///
/// Returns every read error other than `network.account_not_found`.
async fn read_destination(
    client: &StellarRpcClient,
    destination: &str,
) -> Result<Option<stellar_agent_network::AccountView>, WalletError> {
    match stellar_agent_network::fetch_account(client, &payment_account_address(destination), &[])
        .await
    {
        Ok(view) => Ok(Some(view)),
        Err(WalletError::Network(NetworkError::AccountNotFound { .. })) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Account reads and witnesses address the G account underlying an M destination.
///
/// Input that is neither G nor M passes unchanged, so the read refuses it.
fn payment_account_address(destination: &str) -> String {
    PaymentAccount::parse(destination).map_or_else(
        |_| destination.to_owned(),
        |address| address.base_account().to_owned(),
    )
}

/// The primary observations a payment stage's witness compares.
/// A matched floor supplies a separate source view for policy evaluation.
struct PaymentObservations<'a> {
    /// The source account view the build or the staged gate read.
    source_view: &'a stellar_agent_network::AccountView,
    /// The destination as built; the witness observes its G base account.
    destination: &'a str,
    /// The destination view, `None` when the destination does not exist.
    dest_view: Option<&'a stellar_agent_network::AccountView>,
    /// The SEP-29 observation.
    memo: MemoObservation,
    /// The asset the source sends.
    asset: &'a Asset,
    /// The source debit in the send asset's base units.
    amount_stroops: i64,
}

/// Obtains the cross-check witness of a payment stage.
///
/// The witness is valued on the source debit leg, and for an issued send
/// asset it reads the source's trustline on the primary and compares it with
/// the oracle alongside the source, the destination, and the SEP-29 flag.
///
/// # Errors
///
/// Returns `validation.asset_invalid` for a send asset outside the canonical
/// classic alphabet, the primary trustline read's refusal, and every refusal
/// of [`obtain_classic_witness`].
async fn witness_payment(
    client: &StellarRpcClient,
    context: &NetworkContext,
    profile: &Profile,
    observed: PaymentObservations<'_>,
    tool: &'static str,
) -> Result<CrossCheckOutcome, WalletError> {
    let witness = payment_witness_inputs(client, observed).await?;
    obtain_classic_witness(
        profile,
        context,
        stellar_agent_core::cross_check::CrossCheckValue::Amount {
            asset: &witness.asset,
            base_units: witness.base_units,
        },
        witness.inputs,
        tool,
    )
    .await
}

/// What a payment's witness is valued on and compares.
struct PaymentWitness {
    /// The send asset.
    asset: stellar_agent_core::asset_id::CanonicalAsset,
    /// The source debit in the send asset's base units.
    base_units: i128,
    /// The primary observations the oracle compares.
    inputs: PayWitnessInputs,
}

/// Builds the witness inputs of a payment stage, reading the source's
/// trustline of an issued send asset on the primary.
///
/// # Errors
///
/// Returns `validation.asset_invalid` for a send asset outside the canonical
/// classic alphabet, and the primary trustline read's refusal.
async fn payment_witness_inputs(
    client: &StellarRpcClient,
    observed: PaymentObservations<'_>,
) -> Result<PaymentWitness, WalletError> {
    let asset = observed.asset.to_canonical()?;
    let source = AccountObservation::from_view(observed.source_view)?;
    let trustline = TrustlineObservation::read_send_asset(
        client,
        &observed.source_view.account_id,
        observed.asset,
    )
    .await?;
    Ok(PaymentWitness {
        asset,
        base_units: i128::from(observed.amount_stroops),
        inputs: PayWitnessInputs {
            source,
            destination: DestinationObservation::from_view(
                &payment_account_address(observed.destination),
                observed.dest_view,
            ),
            memo: observed.memo,
            trustline,
        },
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Operator policy gate
// ─────────────────────────────────────────────────────────────────────────────

/// Evaluates operator policy for the built payment leg, using the same
/// engine path (and `stellar_pay` value descriptor contract) the
/// `stellar_pay` MCP tool's dispatch gate uses.
///
/// Returns `Ok(effects)` when the policy allows the operation. On a refusal
/// it renders the error envelope and returns `Err(exit_code)`.
///
/// `profile` is the profile `run_with_dependencies` loaded at entry and passed
/// to `run_build_only` / `run_full_pipeline`. This function does not
/// re-resolve it. The platform keyring store the caller initialised therefore
/// stays registered for the `load_policy_engine` owner-key read below.
/// `run_build_only` initialises the store only for a non-`Noop` engine;
/// `run_full_pipeline` always does, ahead of its origin-aware audit pre-flight.
async fn evaluate_pay_policy(
    client: &StellarRpcClient,
    args: &PayArgs,
    built: &BuiltPaymentEnvelope,
    chain_id: &str,
    profile: &Profile,
    profile_name: &str,
    total_fee: u32,
) -> Result<Option<stellar_agent_core::policy::v1::ValueEffects>, i32> {
    let loaded = match load_policy_engine("pay", &profile.policy.engine, profile, profile_name) {
        Ok(loaded) => loaded,
        Err(msg) => {
            print_error(
                &Envelope::<()>::err_raw(msg.code(), msg.to_string()),
                args.output,
            );
            return Err(1);
        }
    };
    let floor = match classic_floor_source(
        loaded.v1.as_deref(),
        client,
        profile,
        profile_name,
        chain_id,
        "stellar_pay",
        &built.source_account_view.account_id,
    )
    .await
    {
        Ok(floor) => floor,
        Err(e) => {
            print_error(&floor_error_envelope(&e, "pay"), args.output);
            return Err(1);
        }
    };
    // The `stellar_pay` value descriptor args (resolved stroops, the raw
    // unreformatted asset string, and the destination) plus the built
    // envelope's total fee, which `minimum_reserve` counts with the debit.
    // Both `--build-only` and the full pipeline gate the envelope they built,
    // so the reserve check sees what that envelope spends once signed.
    let mut policy_args = with_total_fee(
        pay_policy_args(built.amount_stroops, &built.asset_raw, &built.destination),
        total_fee,
    );
    built.memo.insert_policy_fields(&mut policy_args);
    // A matched balance floor supplies the policy's observed source view.
    // Otherwise, policy reuses the builder's source account for minimum_reserve.
    // The destination account supplies identity_view when present.
    let source_adapter =
        stellar_agent_network::policy_view::AccountViewAdapter::new(&built.source_account_view);
    let dest_adapter = built
        .dest_account_view
        .as_ref()
        .map(stellar_agent_network::policy_view::AccountViewAdapter::new);
    let cache = destination_cache(
        loaded.v1.as_deref(),
        profile,
        built.dest_account_view.as_ref(),
    )
    .await;
    match evaluate_value_moving_policy(
        loaded.engine.as_ref(),
        profile,
        "stellar_pay",
        stellar_agent_core::policy::ToolValueKind::MovesValue,
        chain_id,
        &policy_args,
        "pay",
        Some(FloorSource::view_or(floor.as_ref(), &source_adapter)),
        dest_adapter
            .as_ref()
            .map(|a| (a as &dyn AccountIdentityView, cache.as_ref())),
    ) {
        Ok(effects) => Ok(effects),
        Err(envelope) => {
            print_error(&envelope, args.output);
            Err(1)
        }
    }
}

/// The live counterparty bindings a v1 policy checks the home domain of
/// `destination` against. `None` when no check can read them or the cache
/// cannot be listed; criteria that need them then refuse.
async fn destination_cache(
    engine: Option<&PolicyEngineV1>,
    profile: &Profile,
    destination: Option<&stellar_agent_network::AccountView>,
) -> Option<CounterpartyCacheSnapshot> {
    engine?;
    destination?.home_domain.as_ref()?;
    CounterpartyCacheSnapshot::from_resolver(&*resolver_for_profile(profile))
        .await
        .ok()
}

// ─────────────────────────────────────────────────────────────────────────────
// Sign helper
// ─────────────────────────────────────────────────────────────────────────────

/// Signs the given base64 XDR envelope using the configured signer.
///
/// # Signing path selection
///
/// - `--sign-with-ledger`: delegates to `signer_from_ledger` (hardware; no
///   seed ever held in process memory).
/// - `--secret-env VAR`: derives a `SoftwareSigningKey` via the shared
///   [`crate::common::signer_ceremony::resolve_software_signer_from_env`]
///   ceremony (mlock-protected `Wallet` unlock, `signer_from_wallet`, wallet
///   dispose), then calls `attach_signature` once and drops the key.
///
/// # Public-key verification
///
/// For the `--secret-env` path, the public key derived from the seed is
/// compared against `--source` BEFORE any signing or RPC call, mirroring
/// the invariant in `signing::source::signer_from_s_strkey`.
///
/// # Errors
///
/// Propagates `WalletError` from seed parsing, `Wallet::unlock`, signing, or
/// mlock failures. Returns `ValidationError::SignerSourceRequired` when neither
/// signer flag is provided.
async fn sign_envelope(
    context: &NetworkContext,
    args: &PayArgs,
    unsigned_xdr: &str,
    profile: &Profile,
    profile_name: &str,
) -> Result<String, WalletError> {
    let source = args.source.as_deref().ok_or_else(|| {
        WalletError::Validation(stellar_agent_core::error::ValidationError::address_check(
            "--source is required for signing",
        ))
    })?;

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
                let SignerCeremonyOutcome { signer, .. } =
                    software_signer_after_preflight(&identity, var_name, "pay-commit").await?;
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

/// Submits `signed_xdr` through `client`, the client the stage checked and
/// read through, with the send and the confirmation poll under
/// [`submit_timeout`].
///
/// `submit_and_wait` is the submission step, with the signature of
/// [`submit_transaction_and_wait`], which production passes.
async fn submit_envelope<S>(
    client: &StellarRpcClient,
    context: &NetworkContext,
    args: &PayArgs,
    profile: &Profile,
    signed_xdr: &str,
    recorder: &dyn stellar_agent_network::SubmissionRecorder,
    submit_and_wait: S,
) -> Result<SubmissionResult, WalletError>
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
    submit_and_wait(
        client,
        signed_xdr,
        timeout,
        passphrase,
        Some(SubmissionSignerKind::Software),
        Some(recorder),
    )
    .await
}

// ─────────────────────────────────────────────────────────────────────────────
// Memo parsing
// ─────────────────────────────────────────────────────────────────────────────

/// Parses memo arguments into an XDR `Memo` and the policy fact of the same
/// memo.
///
/// Delegates to [`stellar_agent_network::memo::parse_memo_with_fact`], the
/// shared implementation for both the CLI pay command and the `stellar_pay`
/// MCP tool.
fn parse_memo(
    args: &PayArgs,
) -> Result<(Memo, stellar_agent_core::envelope_decode::ClassicMemo), WalletError> {
    stellar_agent_network::memo::parse_memo_with_fact(
        args.memo_text.as_deref(),
        args.memo_id,
        args.memo_hash_hex.as_deref(),
        args.memo_return_hex.as_deref(),
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Relayer opt-in gate
// ─────────────────────────────────────────────────────────────────────────────

/// Checks whether `--use-oz-relayer` was set and, if so, emits the AGPL-3.0
/// disclosure banner to stderr and returns a typed refuse error.
///
/// This function is the **sole** enforcement point for the informed-consent
/// discipline. It must be called AFTER network/arg validation gates (e.g.
/// mainnet reject) but BEFORE any keyring/signer touch or RPC client
/// construction, so that the refuse path provably loads no secret and performs
/// no network call.
///
/// When `args.use_oz_relayer` is `false`, returns `Ok(())` and the call site
/// continues normally.
///
/// # Errors
///
/// Returns `Err(WalletError::Validation(ValidationError::RelayerNotImplemented))`
/// when `args.use_oz_relayer` is `true`.
fn check_relayer_opt_in(args: &PayArgs) -> Result<(), WalletError> {
    if args.use_oz_relayer {
        #[allow(
            clippy::print_stderr,
            reason = "AGPL-3.0 disclosure for the relayer opt-in"
        )]
        {
            eprintln!();
            eprintln!("{}", RELAYER_AGPL_DISCLOSURE);
            eprintln!();
        }
        return Err(WalletError::Validation(
            ValidationError::RelayerNotImplemented,
        ));
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Output helpers
// ─────────────────────────────────────────────────────────────────────────────

fn print_success(envelope: &Envelope<PayResult>, format: OutputFormat) {
    match format {
        OutputFormat::Table => {
            #[allow(clippy::print_stdout, reason = "CLI binary intentional user output")]
            if let Some(result) = &envelope.data {
                match (&result.tx_hash, &result.ledger) {
                    (Some(hash), Some(ledger)) => {
                        // Use redact_tx_hash from stellar-agent-network::submit.
                        use stellar_agent_network::submit::redact_tx_hash;
                        let selected_fee = crate::render::table::render_selected_fee_line(
                            result.selected_fee_per_op_stroops,
                            result.selected_fee_percentile.as_deref(),
                        );
                        println!(
                            "Payment submitted: tx_hash {}  ledger {}\n{}",
                            redact_tx_hash(hash),
                            ledger,
                            selected_fee
                        );
                        if let Some(cross_check) = &result.cross_check {
                            println!("{}", cross_check.text_line());
                        }
                    }
                    _ => {
                        // Build or sign stage. Use chars().take(32) to avoid a
                        // byte-boundary panic on multi-byte UTF-8 input.
                        let prefix: String = result.envelope_xdr.chars().take(32).collect();
                        let selected_fee = crate::render::table::render_selected_fee_line(
                            result.selected_fee_per_op_stroops,
                            result.selected_fee_percentile.as_deref(),
                        );
                        println!(
                            "[{}] envelope_xdr (first 32 chars): {}...\n{}",
                            result.stage, prefix, selected_fee
                        );
                        if let Some(cross_check) = &result.cross_check {
                            println!("{}", cross_check.text_line());
                        }
                    }
                }
                for line in destination_lines(&result.destinations) {
                    println!("{line}");
                }
                if let Some(business_id) = &result.business_id {
                    println!("business_id {business_id}");
                }
            }
        }
        // Json and all unknown formats: delegate to shared render_json.
        _ => render_json(envelope),
    }
}

/// The result members of the payment operations `envelope_xdr` holds.
fn result_fields(envelope_xdr: &str) -> DestinationFields {
    DestinationFields(
        stellar_agent_network::operation_entry::envelope_result_destinations(envelope_xdr),
    )
}

/// The table lines of a result's destinations, escaped for the terminal.
fn destination_lines(destinations: &DestinationFields) -> Vec<String> {
    match &destinations.0 {
        PaymentDestinations::None => Vec::new(),
        PaymentDestinations::Single(destination) => {
            vec![format!("Destination: {}", sanitize_for_table(destination))]
        }
        PaymentDestinations::PerOperation(entries) => entries
            .iter()
            .map(|entry| {
                format!(
                    "Destination (operation {}): {}",
                    entry.operation,
                    sanitize_for_table(&entry.destination)
                )
            })
            .collect(),
    }
}

fn print_error(envelope: &Envelope<()>, format: OutputFormat) {
    match format {
        OutputFormat::Table => {
            if let Some(err) = &envelope.error {
                print_table_error(&err.code, " — ", &sanitize_for_table(&err.message));
            }
        }
        // Json and all unknown formats: delegate to shared render_json.
        _ => render_json(envelope),
    }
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
/// later step reads it from the context. The steps up to the witness are this
/// verb's: the relayer gate, the engine kind, the asset and amount, the
/// keyring, the checked client, the reconcile, the verified-policy reload,
/// and the operation start. A fresh readiness check precedes the build.
/// Policy evaluation with the built fee, the signed fee cap, the audit
/// pre-flight and the bound witness follow.
/// [`authorize_and_submit`] runs the rest.
async fn run_mainnet_pipeline<InitKeyring>(
    args: &PayArgs,
    resolved: &ResolvedProfileName,
    profile: &Profile,
    init_keyring: InitKeyring,
) -> i32
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let fail = |envelope: &Envelope<()>| {
        print_error(envelope, args.output);
        1
    };
    // The signer comes from the flags alone, before the write context, the
    // keyring and any request, so a refused `--secret-env` writes and sends
    // nothing.
    let signer = match MainnetSignerChoice::from_flags(
        args.sign_with_ledger,
        args.account_index,
        args.secret_env.as_deref(),
    ) {
        Ok(signer) => signer,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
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
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let net_context = context.network_context();
    let profile = context.profile();
    let name = context.profile_name();
    if let Err(e) = check_relayer_opt_in(args) {
        return fail(&Envelope::<()>::err(&e));
    }
    if let Err(envelope) = require_v1_engine("pay", &context) {
        return fail(&envelope);
    }
    let (asset, amount) = match parse_asset_and_amount(args) {
        Ok(parsed) => parsed,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    if let Err(e) = contract_destination_refusal(args) {
        return fail(&Envelope::<()>::err(&e));
    }
    if let Err(e) = init_keyring() {
        return fail(&Envelope::<()>::err(&e));
    }
    let profiles_dir = match mainnet_profiles_dir() {
        Ok(dir) => dir,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    // The reconcile pass below can settle, so the enablement verifies the
    // snapshot's primary and oracle hosts before any client is built; the
    // engine reloads after the pass, so the evaluation reads the window
    // state the pass left.
    let enabled = match load_mainnet_policy_engine(
        "pay",
        "policy.engine_unavailable",
        &context,
        resolved.source,
        &profiles_dir,
    ) {
        Ok(policy) => policy,
        Err(envelope) => return fail(&envelope),
    };

    // One checked client serves every read, the resolver and the send;
    // reconciliation runs only after the endpoint passes readiness.
    let client = match checked_client(&net_context, profile.protection_requirements()).await {
        Ok(client) => client,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(v) => v,
        Err(e) => {
            return fail(&Envelope::<()>::err_raw(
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

    // The intent the business id binds needs the verified policy and the
    // request facts only, so a retained operation answers before any
    // account read.
    let inputs = match build_inputs(args, asset, amount) {
        Ok(inputs) => inputs,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let policy =
        match reload_mainnet_policy_engine("pay", "policy.engine_unavailable", &context, enabled) {
            Ok(policy) => policy,
            Err(envelope) => return fail(&envelope),
        };
    let memo = match parse_memo(args) {
        Ok((memo, _)) => memo,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    // The id is checked where the run first needs it, after every refusal
    // a run without one gives, so their codes stay.
    let business_id = match mainnet_business_id(args.business_id.as_deref()) {
        Ok(id) => id,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let payload = stellar_agent_core::approval::IntentPayload::Pay {
        destination: args.destination.clone(),
        asset: stellar_agent_network::operation_entry::intent_asset(&inputs.asset),
        amount_stroops: inputs.amount.as_stroops(),
    };
    let operation = match classic_start(
        &context,
        &policy.verified,
        business_id,
        inputs.source,
        inputs.fee_choice,
        &memo,
        stellar_agent_network::operation_entry::IdentityFacts::Intent(payload.clone()),
    ) {
        Ok(ClassicStart::Proceed(operation)) => operation,
        Ok(ClassicStart::Replay(view)) => return print_replay(&view, args.output),
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };

    // Keyring waits in reconciliation, policy reload and operation start
    // precede this budget. The source read shares this check's deadline.
    let readiness_deadline = stellar_agent_network::operational::readiness_deadline();
    let operational = match check_endpoint_ready(&client, readiness_deadline).await {
        Ok(report) => report,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let source = inputs.source;
    let built = match build_unsigned_envelope(
        &client,
        &net_context,
        profile,
        args,
        inputs,
        Some(readiness_deadline),
    )
    .await
    {
        Ok(built) => built,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let candidate = operation.candidate(&built.envelope_xdr);
    let total_fee = match envelope_total_fee(&candidate) {
        Ok(fee) => fee,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let mut policy_args = with_total_fee(
        pay_policy_args(built.amount_stroops, &built.asset_raw, &built.destination),
        total_fee,
    );
    built.memo.insert_policy_fields(&mut policy_args);
    let floor = match mainnet_floor_source(
        &context,
        &client,
        &policy.verified,
        "stellar_pay",
        &built.source_account_view.account_id,
    )
    .await
    {
        Ok(floor) => floor,
        Err(e) => return fail(&floor_error_envelope(&e, "pay")),
    };
    let source_adapter =
        stellar_agent_network::policy_view::AccountViewAdapter::new(&built.source_account_view);
    let dest_adapter = built
        .dest_account_view
        .as_ref()
        .map(stellar_agent_network::policy_view::AccountViewAdapter::new);
    let chain_id = context.chain().caip2_str();
    let evaluation = match evaluate_mainnet_policy(
        &policy.verified,
        profile,
        "stellar_pay",
        stellar_agent_core::policy::ToolValueKind::MovesValue,
        chain_id,
        &policy_args,
        Some(FloorSource::view_or(floor.as_ref(), &source_adapter)),
        dest_adapter.as_ref().map(|a| a as &dyn AccountIdentityView),
    ) {
        Ok(evaluation) => evaluation,
        Err(refusal) => {
            return fail(&crate::common::mainnet_confirm::render_authority_refusal(
                "pay", refusal,
            ));
        }
    };
    let signing = match bind_signing(
        &context,
        operation,
        Staging {
            policy: &policy.verified,
            tool: OperationTool::CliPay,
            kind: OperationKind::Pay,
            built: &built.envelope_xdr,
            payload,
            verdict: evaluation.verdict,
        },
    ) {
        Ok(Bound::Sign(signing)) => signing,
        Ok(Bound::Replay(view)) => return print_replay(&view, args.output),
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };

    let body = &policy.body;
    if let Err(e) = check_classic_fee_cap_signed(
        signing.fee_per_op_stroops(),
        classic_fee_source(built.fee_choice, FeeSource::CommandDefault),
        profile,
        Some(body.classic_max_fee_per_op_stroops),
    ) {
        return fail(&Envelope::<()>::err(&e));
    }
    let effective_cap = effective_classic_fee_cap(profile, body.classic_max_fee_per_op_stroops);
    if let Err(e) = stellar_agent_network::audit_acquisition::for_origin(
        profile,
        name,
        ProfileOrigin::Persisted,
    ) {
        return fail(&Envelope::<()>::err(&e));
    }
    let thresholds = stellar_agent_core::cross_check::ThresholdSet::from_profile_and_signed(
        profile,
        body.cross_check_thresholds.as_ref(),
    );
    let witness = match payment_witness_inputs(
        &client,
        PaymentObservations {
            source_view: &built.source_account_view,
            destination: &built.destination,
            dest_view: built.dest_account_view.as_ref(),
            memo: built.memo_observation,
            asset: &built.asset,
            amount_stroops: built.amount_stroops,
        },
    )
    .await
    {
        Ok(witness) => witness,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let cross_check = match obtain_classic_witness_bound(
        profile,
        &net_context,
        stellar_agent_core::cross_check::CrossCheckValue::Amount {
            asset: &witness.asset,
            base_units: witness.base_units,
        },
        witness.inputs.clone(),
        signing.checked(),
        &thresholds,
        "stellar_pay",
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };

    match authorize_and_submit(MainnetWriteRequest {
        context: &context,
        profiles_dir: &profiles_dir,
        verb: "pay",
        tool: "stellar_pay",
        consumer: crate::common::mainnet_confirm::ClassicCliConsumer::Pay,
        unsigned_xdr: signing.stored(),
        client: &client,
        probe_deadline: stellar_agent_network::PRE_SEND_BUDGET,
        submit_timeout: submit_timeout(args.timeout_seconds, profile),
        source,
        source_flag: "--source",
        signer,
        policy: &policy,
        evaluation: &evaluation,
        effective_cap,
        witness: cross_check.witness(),
        ledger: operational,
        operation: signing.handle(),
        rebuild: signing.rebuild(
            built.fee_choice,
            (DEFAULT_CLASSIC_FEE_STROOPS, FeeSource::CommandDefault),
            witness.inputs,
            &thresholds,
        ),
    })
    .await
    {
        Ok(submitted) => {
            let result = PayResult {
                destinations: result_fields(&submitted.signed_xdr),
                selected_fee_per_op_stroops: Some(
                    submitted.fee_per_op_stroops(signing.fee_per_op_stroops()),
                ),
                cross_check: Some(submitted.cross_check(&cross_check).view()),
                envelope_xdr: submitted.signed_xdr,
                tx_hash: Some(submitted.result.tx_hash.clone()),
                ledger: Some(submitted.result.ledger),
                stage: "build+sign+submit".to_owned(),
                selected_fee_percentile: Some(built.fee_selection.selected_fee_percentile),
                business_id: args.business_id.clone(),
            };
            print_success(&Envelope::ok(result), args.output);
            0
        }
        Err(envelope) => fail(&envelope),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::panic, reason = "test spies reject keyring access")]
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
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
                args.source = Some(SOURCE_G.into());
                args.destination = DEST_G.into();
                args.network = None;
                args.rpc_url = None;
                args.build_only = false;
                args.sign_only = (stage == 1).then(|| pay_envelope_b64(10_000_000));
                args.submit_only = (stage == 2).then(|| pay_envelope_b64(10_000_000));
                let init = std::cell::Cell::new(0);
                let exit = run_with_dependencies(
                    &args,
                    |_| Ok(profile.clone()),
                    || {
                        init.set(init.get() + 1);
                        Err(WalletError::Network(
                            stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
                        ))
                    },
                )
                .await;
                let result = crate::test_rpc::last_rendered();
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
                let exit = run_with_dependencies(
                    &args,
                    |_| Ok(profile.clone()),
                    || {
                        init.set(init.get() + 1);
                        Err(WalletError::Network(
                            stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
                        ))
                    },
                )
                .await;
                let result = crate::test_rpc::last_rendered();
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

    use std::sync::Arc;

    use super::*;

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
            args.source = Some(SOURCE_G.into());
            args.destination = DEST_G.into();
            let init = std::cell::Cell::new(0);
            run_with_dependencies(
                &args,
                |_| Ok(profile.clone()),
                || {
                    init.set(init.get() + 1);
                    Err(WalletError::Network(
                        stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
                    ))
                },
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
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers::method};

    const SOURCE_G: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
    const DEST_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_build_only_pay_rejects_unsupported_endpoint_protocol() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        for version in [29, 30, 31] {
            let rpc = MockServer::start().await;
            Mock::given(method("POST"))
                .and(wiremock::matchers::body_partial_json(serde_json::json!({"method": "getNetwork"})))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(serde_json::json!({"passphrase": stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE, "protocolVersion": version})))
                .mount(&rpc).await;
            let profile = Profile::builder_testnet_named("probe", "s", "a", "n", "a")
                .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
                .rpc_url("https://rpc.example")
                .with_noop_engine()
                .build();
            let context = NetworkContext::from_profile(&profile)
                .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
            let mut args = minimal_args();
            args.source = Some(SOURCE_G.into());
            args.destination = DEST_G.into();
            args.amount = "1 XLM".into();
            crate::common::render::take_rendered_for_test();
            let result = run_build_only(
                &context,
                &args,
                &ResolvedProfileName::from_flag("probe"),
                &profile,
                || panic!("Noop build must not initialize a keyring"),
            )
            .await;
            assert_eq!(result, 1);
            let requests = rpc.received_requests().await.unwrap();
            let methods: Vec<_> = requests
                .iter()
                .map(|request| {
                    serde_json::from_slice::<serde_json::Value>(&request.body).unwrap()["method"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect();
            if version == 31 {
                assert_eq!(
                    crate::test_rpc::last_rendered()["error"]["code"],
                    "network.unsupported_protocol_version"
                );
                assert_eq!(methods, vec!["getNetwork"]);
                let error = checked_client(&context, profile.protection_requirements())
                    .await
                    .err()
                    .unwrap();
                assert_eq!(error.code(), "network.unsupported_protocol_version");
            } else {
                assert!(methods.iter().any(|method| method == "getHealth"));
            }
        }

        let rpc = MockServer::start().await;
        Mock::given(method("POST"))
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
        let profile = Profile::builder_testnet_named("probe", "s", "a", "n", "a")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .rpc_url("https://rpc.example")
            .with_noop_engine()
            .build();
        let context = NetworkContext::from_profile(&profile)
            .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
        let mut args = minimal_args();
        args.source = Some(SOURCE_G.into());
        args.destination = DEST_G.into();
        args.amount = "1 XLM".into();
        let resolved = ResolvedProfileName::from_flag("probe");
        let envelope =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder([0x61; 32])
                .build();
        let xdr = envelope.envelope_xdr();

        for stage in 0..3 {
            let before = rpc.received_requests().await.unwrap().len();
            crate::common::render::take_rendered_for_test();
            let exit = match stage {
                0 => {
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
                1 => {
                    run_sign_only(
                        &context,
                        &args,
                        &resolved,
                        xdr,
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
                        xdr,
                        &profile,
                        ProfileOrigin::Persisted,
                        || Ok(()),
                    )
                    .await
                }
            };
            assert_eq!(exit, 1, "stage {stage}");
            assert_eq!(
                crate::test_rpc::last_rendered()["error"]["code"],
                "network.unsupported_protocol_version",
                "stage {stage}"
            );
            let after = rpc.received_requests().await.unwrap();
            let stage_methods: Vec<_> = after[before..]
                .iter()
                .map(|r| {
                    serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["method"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect();
            assert_eq!(stage_methods, vec!["getNetwork"], "stage {stage}");
        }
    }

    struct PayBuildRpcResponder {
        account_key_xdr: String,
        account_xdr: String,
        fee_stats: Arc<serde_json::Value>,
    }

    impl PayBuildRpcResponder {
        fn new(account_key_xdr: String, account_xdr: String, fee_stats: serde_json::Value) -> Self {
            Self {
                account_key_xdr,
                account_xdr,
                fee_stats: Arc::new(fee_stats),
            }
        }
    }

    #[async_trait::async_trait]
    impl Respond for PayBuildRpcResponder {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let request_value = serde_json::from_slice::<serde_json::Value>(&request.body)
                .unwrap_or_else(|_| serde_json::json!({}));
            let req_id = request_value
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = request_value
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");

            let result = match method {
                "getNetwork" => stellar_agent_test_support::signed_envelope::get_network_result(
                    stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                ),
                "getFeeStats" => (*self.fee_stats).clone(),
                "getLedgerEntries" => {
                    let body = String::from_utf8_lossy(&request.body);
                    if body.contains(&self.account_key_xdr) {
                        serde_json::json!({
                            "entries": [{
                                "key": self.account_key_xdr,
                                "xdr": self.account_xdr,
                                "lastModifiedLedgerSeq": 1000
                            }],
                            "latestLedger": 1001
                        })
                    } else {
                        serde_json::json!({
                            "entries": [],
                            "latestLedger": 1001
                        })
                    }
                }
                other => crate::test_rpc::operational_result(other)
                    .unwrap_or_else(|| serde_json::json!({})),
            };

            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": result,
                }))
                .insert_header("content-type", "application/json")
        }
    }

    fn account_entry_xdr_with_balance(account_id: &str, balance_stroops: i64) -> String {
        use stellar_xdr::{
            AccountEntry, AccountEntryExt, AccountId, LedgerEntryData, Limits, PublicKey,
            SequenceNumber, String32, Thresholds, Uint256, WriteXdr,
        };
        let pk_bytes = stellar_strkey::ed25519::PublicKey::from_string(account_id)
            .expect("valid account_id")
            .0;
        let entry = AccountEntry {
            account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes))),
            balance: balance_stroops,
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

    fn account_ledger_key_xdr(account_id: &str) -> String {
        use stellar_xdr::{
            AccountId, LedgerKey, LedgerKeyAccount, Limits, PublicKey, Uint256, WriteXdr,
        };
        let pk_bytes = stellar_strkey::ed25519::PublicKey::from_string(account_id)
            .expect("valid account_id")
            .0;
        let key = LedgerKey::Account(LedgerKeyAccount {
            account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes))),
        });
        key.to_xdr_base64(Limits::none())
            .expect("XDR encoding must succeed")
    }

    fn fee_stat_json(p95: &str, p99: &str) -> serde_json::Value {
        serde_json::json!({
            "max": "1000",
            "min": "100",
            "mode": "100",
            "p10": "100",
            "p20": "110",
            "p30": "120",
            "p40": "130",
            "p50": "140",
            "p60": "150",
            "p70": "160",
            "p80": "170",
            "p90": "180",
            "p95": p95,
            "p99": p99,
            "transactionCount": "12",
            "ledgerCount": "5"
        })
    }

    fn fee_stats_result(p95: &str, p99: &str) -> serde_json::Value {
        serde_json::json!({
            "sorobanInclusionFee": fee_stat_json("300", "400"),
            "inclusionFee": fee_stat_json(p95, p99),
            "latestLedger": "12345"
        })
    }

    fn tx_fee_from_envelope_xdr(envelope_xdr: &str) -> u32 {
        use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};

        let envelope = TransactionEnvelope::from_xdr_base64(envelope_xdr, Limits::none())
            .expect("valid transaction envelope");
        assert!(
            matches!(envelope, TransactionEnvelope::Tx(_)),
            "expected v1 transaction envelope"
        );
        if let TransactionEnvelope::Tx(env) = envelope {
            env.tx.fee
        } else {
            0
        }
    }

    /// Builds the envelope through a client of its own, without the endpoint
    /// check a stage runs first: these tests are about what the build reads
    /// and produces.
    async fn build_with_client(
        context: &NetworkContext,
        profile: &Profile,
        args: &PayArgs,
    ) -> Result<BuiltPaymentEnvelope, WalletError> {
        let client = context.primary_client()?;
        let (asset, amount) = parse_asset_and_amount(args)?;
        build_unsigned_envelope(
            &client,
            context,
            profile,
            args,
            build_inputs(args, asset, amount)?,
            None,
        )
        .await
    }

    async fn mount_pay_build_rpc(p95: &str) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(PayBuildRpcResponder::new(
                account_ledger_key_xdr(SOURCE_G),
                account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000),
                fee_stats_result(p95, "999"),
            ))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn protected_pay_build_uses_profile_bounds() {
        use crate::test_rpc::bounds;
        let _home = zero_config();
        let clock = stellar_agent_network::clock::set_now_ms_for_test(bounds::NOW);
        let rpc = mount_pay_build_rpc("137").await;
        let mut profile = Profile::builder_testnet("s", SOURCE_G, "n", "a")
            .with_noop_engine()
            .rpc_url("https://rpc.example")
            .build();
        profile.classic_max_fee_per_op_stroops = Some(1000);
        let context = NetworkContext::from_profile(&profile)
            .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
        let client = context.primary_client().unwrap();
        let mut args = minimal_args();
        args.source = Some(SOURCE_G.into());
        args.destination = DEST_G.into();
        args.amount = "2 XLM".into();
        args.fee = Some("137".into());
        let (asset, amount) = parse_asset_and_amount(&args).unwrap();
        let standard = build_unsigned_envelope(
            &client,
            &context,
            &profile,
            &args,
            build_inputs(&args, asset.clone(), amount).unwrap(),
            None,
        )
        .await
        .unwrap();
        profile = bounds::profile(true, SOURCE_G, &context.rpc_url);
        let protected = build_unsigned_envelope(
            &client,
            &context,
            &profile,
            &args,
            build_inputs(&args, asset.clone(), amount).unwrap(),
            None,
        )
        .await
        .unwrap();
        bounds::terms(&standard.envelope_xdr, &protected.envelope_xdr);
        let base = stellar_strkey::ed25519::PublicKey::from_string(DEST_G)
            .unwrap()
            .0;
        for id in [None, Some(0), Some(u64::MAX)] {
            let destination = id.map_or_else(
                || DEST_G.to_owned(),
                |id| {
                    stellar_strkey::ed25519::MuxedAccount { ed25519: base, id }
                        .to_string()
                        .to_string()
                },
            );
            for denomination in ["native".to_owned(), format!("USD:{DEST_G}")] {
                let mut variant = minimal_args();
                variant.source = Some(SOURCE_G.into());
                variant.destination = destination.clone();
                variant.asset = denomination;
                variant.amount = if variant.asset == "native" {
                    "2 XLM"
                } else {
                    "2 USD"
                }
                .into();
                variant.fee = Some("137".into());
                variant.memo_id = Some(45);
                let (asset, amount) = parse_asset_and_amount(&variant).unwrap();
                let standard_profile = bounds::profile(false, SOURCE_G, &context.rpc_url);
                let standard = build_unsigned_envelope(
                    &client,
                    &context,
                    &standard_profile,
                    &variant,
                    build_inputs(&variant, asset.clone(), amount).unwrap(),
                    None,
                )
                .await
                .unwrap();
                let protected = build_unsigned_envelope(
                    &client,
                    &context,
                    &profile,
                    &variant,
                    build_inputs(&variant, asset, amount).unwrap(),
                    None,
                )
                .await
                .unwrap();
                bounds::terms(&standard.envelope_xdr, &protected.envelope_xdr);
            }
        }
        args.build_only = true;
        args.profile = Some("bounds".into());
        args.network = None;
        args.rpc_url = None;
        args.business_id = Some("bounds-pay".into());
        let _routes = crate::common::mainnet_write::set_test_routes(&[("rpc.example", &rpc.uri())]);
        crate::common::render::take_rendered_for_test();
        let signer_before = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        let code = run_with_dependencies(
            &args,
            |_| Ok(profile.clone()),
            || panic!("unsigned preparation must not initialize a signer"),
        )
        .await;
        let rendered = crate::test_rpc::last_rendered();
        assert_eq!(code, 0, "{rendered}");
        bounds::bounds(
            rendered["data"]["envelope_xdr"].as_str().unwrap(),
            bounds::NOW / 1000 + 120,
        );
        assert_eq!(
            crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
            signer_before
        );
        drop(clock);
        let _failure = stellar_agent_network::clock::set_clock_error_for_test();
        let error = build_unsigned_envelope(
            &client,
            &context,
            &profile,
            &args,
            build_inputs(&args, asset, amount).unwrap(),
            None,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(error.code(), "wallet.clock_error");
        assert!(
            !crate::test_rpc::methods(&rpc)
                .await
                .iter()
                .any(|m| m == "sendTransaction")
        );
    }

    // ── Clap three-stage and memo/signer mutex tests ─────────────────────────

    /// Helper: build a minimal arg list for PayArgs.
    fn base_args() -> Vec<&'static str> {
        vec![
            "pay",
            "GDEST1234567890ABCDEF1234567890ABCDEF1234567890ABCDEFGH",
            "10 XLM",
        ]
    }

    /// Parse `PayArgs` from a vec of string slices via the Command interface.
    fn try_parse_pay(args: &[&str]) -> Result<PayArgs, clap::Error> {
        use clap::Parser;

        // We need a wrapper struct to act as the top-level parser.
        #[derive(Debug, clap::Parser)]
        struct TestPay {
            #[command(flatten)]
            args: PayArgs,
        }

        TestPay::try_parse_from(args).map(|t| t.args)
    }

    /// The timeout the verb's submit step hands the submission for `flag`,
    /// with the profile's `submit_timeout_seconds` set to `configured`.
    async fn forwarded_submit_timeout(
        flag: Option<u64>,
        configured: Option<u64>,
    ) -> std::time::Duration {
        let mut profile = Profile::builder_testnet("pay-timeout", "s", "n", "a").build();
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
            try_parse_pay(&[base_args(), vec!["--timeout-seconds", "5"]].concat())
                .unwrap()
                .timeout_seconds,
            Some(5)
        );
        assert_eq!(try_parse_pay(&base_args()).unwrap().timeout_seconds, None);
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

    #[test]
    fn clap_build_only_and_sign_only_are_mutually_exclusive() {
        let mut args = base_args();
        args.extend(["--build-only", "--sign-only", "AAAAAA=="]);
        let result = try_parse_pay(&args);
        assert!(
            result.is_err(),
            "--build-only + --sign-only must conflict: {result:?}"
        );
        let err = result.unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "expected ArgumentConflict, got: {err}"
        );
    }

    #[test]
    fn clap_build_only_and_submit_only_are_mutually_exclusive() {
        let mut args = base_args();
        args.extend(["--build-only", "--submit-only", "AAAAAA=="]);
        let result = try_parse_pay(&args);
        assert!(
            result.is_err(),
            "--build-only + --submit-only must conflict"
        );
        assert_eq!(
            result.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn clap_sign_only_and_submit_only_are_mutually_exclusive() {
        let mut args = base_args();
        args.extend(["--sign-only", "AAAAAA==", "--submit-only", "AAAAAA=="]);
        let result = try_parse_pay(&args);
        assert!(result.is_err(), "--sign-only + --submit-only must conflict");
        assert_eq!(
            result.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn clap_memo_text_and_memo_id_are_mutually_exclusive() {
        let mut args = base_args();
        args.extend(["--memo-text", "hello", "--memo-id", "42"]);
        let result = try_parse_pay(&args);
        assert!(result.is_err(), "--memo-text + --memo-id must conflict");
        assert_eq!(
            result.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn clap_memo_text_and_memo_hash_are_mutually_exclusive() {
        let mut args = base_args();
        let hash = "0".repeat(64);
        args.push("--memo-text");
        args.push("hello");
        args.push("--memo-hash");
        let args_owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut args_owned2 = args_owned;
        args_owned2.push(hash);
        let result: Result<PayArgs, clap::Error> = {
            use clap::Parser;
            #[derive(Debug, clap::Parser)]
            struct TestPay {
                #[command(flatten)]
                args: PayArgs,
            }
            TestPay::try_parse_from(&args_owned2).map(|t| t.args)
        };
        assert!(result.is_err(), "--memo-text + --memo-hash must conflict");
        assert_eq!(
            result.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn clap_secret_env_and_sign_with_ledger_are_mutually_exclusive() {
        let mut args = base_args();
        args.extend(["--secret-env", "MY_SECRET", "--sign-with-ledger"]);
        let result = try_parse_pay(&args);
        assert!(
            result.is_err(),
            "--secret-env + --sign-with-ledger must conflict"
        );
        assert_eq!(
            result.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    // ── Network / amount tests ────────────────────────────────────────────────

    #[test]
    fn target_network_variant_rejects_unknown_network_string() {
        use std::str::FromStr;
        assert!(TargetNetwork::from_str("futurenet").is_err());
    }

    #[test]
    fn target_network_variant_round_trips() {
        use std::str::FromStr;
        assert_eq!(
            TargetNetwork::from_str("testnet").unwrap(),
            TargetNetwork::Testnet
        );
        assert_eq!(
            TargetNetwork::from_str("TESTNET").unwrap(),
            TargetNetwork::Testnet
        );
        assert_eq!(
            TargetNetwork::from_str("mainnet").unwrap(),
            TargetNetwork::Mainnet
        );
    }

    /// The mainnet-write-forbidden error code is `"network.mainnet_write_forbidden"`.
    ///
    /// This test would fail if the `MainnetWriteForbidden` variant were removed
    /// or its wire code changed, ensuring the refusal produces the correct
    /// structured error downstream tooling relies on.
    #[test]
    fn mainnet_write_forbidden_error_has_correct_code() {
        let err = WalletError::Network(NetworkError::MainnetWriteForbidden);
        assert_eq!(
            err.code(),
            "network.mainnet_write_forbidden",
            "wire code must be 'network.mainnet_write_forbidden'"
        );
        assert!(
            matches!(
                err,
                WalletError::Network(NetworkError::MainnetWriteForbidden)
            ),
            "must be WalletError::Network(NetworkError::MainnetWriteForbidden)"
        );
    }

    /// A mainnet profile is refused before the keyring initializer runs and
    /// before any request reaches an endpoint. Without `mainnet-write` the
    /// entry barrier refuses the build; with it, the injected loader's `http`
    /// endpoint differs from the stored profile's `https` one, so the write
    /// context refuses the merged view. Both refuse with
    /// `network.mainnet_write_forbidden`.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn mainnet_rejected_at_run_boundary() {
        crate::common::render::take_rendered_for_test();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let resolutions = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        let guard_rpc = wiremock::MockServer::start().await;
        let counter =
            stellar_agent_test_support::ConnectionCounter::start().expect("connection counter");
        let (_guard_dir, _guard_home, _guard_env) =
            crate::common::profile_access::test_fixtures::mainnet_guard_fixture(
                &counter.https_uri(),
            );
        let args = PayArgs {
            profile: Some("guard-mainnet".into()),
            destination: "GABC1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCDEFGH".to_owned(),
            amount: "10 XLM".to_owned(),
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            fee: None,
            source: Some("GABC1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCDEFGH".to_owned()),
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            build_only: false,
            sign_only: None,
            submit_only: None,
            network: Some(TargetNetwork::Mainnet),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: None,
            use_oz_relayer: false,
            business_id: None,
        };
        let exit = run_with_dependencies(
            &args,
            |name| {
                Ok(
                    Profile::builder_mainnet_named(name, guard_rpc.uri(), "s", "default", "n", "a")
                        .build(),
                )
            },
            crate::test_rpc::counting_initializer(&calls),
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
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        assert_eq!(
            rendered[0]["error"]["code"],
            "network.mainnet_write_forbidden"
        );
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
        let args = PayArgs {
            profile: None,
            destination: "GABC1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCDEFGH".to_owned(),
            amount: "10 XLM".to_owned(),
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            fee: None,
            source: Some("GABC1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCDEFGH".to_owned()),
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            build_only: false,
            sign_only: None,
            submit_only: None,
            network: Some(TargetNetwork::Mainnet),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(guard_rpc.uri()),
            use_oz_relayer: false,
            business_id: None,
        };
        let exit = run_with_dependencies(
            &args,
            |_| Err(stellar_agent_core::profile::loader::ProfileLoadError::NotFound),
            crate::test_rpc::counting_initializer(&calls),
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
    async fn assert_mode_refused(name: &'static str, stage: impl FnOnce(&mut PayArgs)) {
        let _ = name;
        crate::common::render::take_rendered_for_test();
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
        args.source = Some(SOURCE_G.to_owned());
        args.destination = DEST_G.to_owned();
        args.secret_env = Some("PAY_MODE_REFUSAL_SK".to_owned());
        stage(&mut args);
        let exit = run_with_dependencies(
            &args,
            crate::test_rpc::ImplicitSelection::loader(&guard_rpc.uri()),
            crate::test_rpc::counting_initializer(&calls),
        )
        .await;
        assert_eq!(exit, 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        assert_eq!(
            rendered[0]["error"]["code"],
            "network.mainnet_write_forbidden"
        );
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
    async fn assert_mode_refused(name: &'static str, stage: impl FnOnce(&mut PayArgs)) {
        let fixture = crate::common::mainnet_write_fixture::Spec::new(name)
            .build()
            .await;
        let resolutions = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        let mut args = mainnet_full::mainnet_args(&fixture);
        stage(&mut args);
        let run = mainnet_full::run(&fixture, &args).await;
        assert_eq!(run.code, 1, "{}", run.envelope);
        assert_eq!(
            run.envelope["error"]["code"], "network.mainnet_write_forbidden",
            "{}",
            run.envelope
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
        assert_mode_refused("mainnet-pay-build-only", |args| args.build_only = true).await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn sign_only_is_refused_on_mainnet() {
        let envelope =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder([0x61; 32])
                .unsigned()
                .build();
        assert_mode_refused("mainnet-pay-sign-only", |args| {
            args.sign_only = Some(envelope.envelope_xdr().to_owned())
        })
        .await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn submit_only_is_refused_on_mainnet() {
        let envelope =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::for_source([0x61; 32]);
        assert_mode_refused("mainnet-pay-submit-only", |args| {
            args.submit_only = Some(envelope.envelope_xdr().to_owned())
        })
        .await;
    }

    /// A mainnet profile selected without `--profile` refuses before the
    /// keyring, in both builds.
    async fn assert_implicit_selection_refused(source: crate::test_rpc::ImplicitSource) {
        crate::common::render::take_rendered_for_test();
        let selection = crate::test_rpc::ImplicitSelection::new(source);
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut args = minimal_args();
        args.profile = None;
        args.network = None;
        args.rpc_url = None;
        args.source = Some(SOURCE_G.to_owned());
        args.destination = DEST_G.to_owned();
        args.secret_env = Some("PAY_IMPLICIT_SK".to_owned());
        let exit = run_with_dependencies(
            &args,
            crate::test_rpc::ImplicitSelection::loader("https://rpc.example.invalid"),
            crate::test_rpc::counting_initializer(&calls),
        )
        .await;
        assert_eq!(exit, 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(
            rendered[0]["error"]["code"], "profile.mainnet_requires_explicit_profile",
            "{}: {rendered:?}",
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

    // Note: decode_32_hex_bytes and hex_nibble are now in
    // stellar_agent_network::memo; their unit tests live there.
    // The parse_memo tests below exercise the thin CLI wrapper.

    #[test]
    fn parse_memo_refuses_every_control_range() {
        for &(first, last) in stellar_agent_core::approval::fixtures::MEMO_CONTROL_RANGES {
            for point in first..=last {
                let mut args = minimal_args();
                args.memo_text = Some(format!("a{}b", char::from_u32(point).unwrap()));
                assert_eq!(
                    parse_memo(&args).unwrap_err().code(),
                    "validation.memo_control_character",
                    "U+{point:04X}"
                );
            }
        }
    }

    #[test]
    fn parse_memo_none() {
        let args = minimal_args();
        let (memo, _) = parse_memo(&args).unwrap();
        assert!(matches!(memo, Memo::None));
    }

    #[test]
    fn parse_memo_text() {
        let mut args = minimal_args();
        args.memo_text = Some("hello".to_owned());
        let (memo, _) = parse_memo(&args).unwrap();
        assert!(matches!(memo, Memo::Text(_)));
    }

    #[test]
    fn parse_memo_text_too_long() {
        let mut args = minimal_args();
        args.memo_text = Some("a".repeat(29));
        assert!(parse_memo(&args).is_err());
    }

    #[test]
    fn parse_memo_id() {
        let mut args = minimal_args();
        args.memo_id = Some(42);
        let (memo, _) = parse_memo(&args).unwrap();
        assert!(matches!(memo, Memo::Id(_)));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn pay_cli_explicit_fee_surfaces_metadata() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = mount_pay_build_rpc("333").await;
        let mut args = minimal_args();
        args.source = Some(SOURCE_G.to_owned());
        args.destination = DEST_G.to_owned();
        args.amount = "1 XLM".to_owned();
        args.fee = Some("250".to_owned());
        args.rpc_url = Some(server.uri());

        let built = build_with_client(
            &flag_context(&args),
            &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
            &args,
        )
        .await
        .expect("explicit fee build succeeds");
        assert_eq!(built.fee_selection.per_op_stroops, 250);
        assert_eq!(built.fee_selection.selected_fee_percentile, "explicit");
        assert_eq!(tx_fee_from_envelope_xdr(&built.envelope_xdr), 250);

        let result = PayResult {
            destinations: DestinationFields::default(),
            envelope_xdr: built.envelope_xdr,
            tx_hash: None,
            ledger: None,
            stage: "build".to_owned(),
            selected_fee_per_op_stroops: Some(built.fee_selection.per_op_stroops),
            selected_fee_percentile: Some(built.fee_selection.selected_fee_percentile),
            cross_check: None,
            business_id: None,
        };
        let json = serde_json::to_value(result).expect("PayResult serialises");
        assert_eq!(json["selected_fee_per_op_stroops"], "250");
        assert_eq!(json["selected_fee_percentile"], "explicit");
    }

    #[test]
    fn pay_result_selected_fee_per_op_stroops_none_round_trips() {
        // The `with = "...::u32_opt"` custom deserializer suppresses serde's
        // implicit missing-field-means-None for `Option<T>`; `#[serde(default)]`
        // restores it. Without it, deserializing this None-produced,
        // field-omitted JSON would fail with "missing field
        // `selected_fee_per_op_stroops`".
        let result = PayResult {
            destinations: DestinationFields::default(),
            envelope_xdr: "AAAA".to_owned(),
            tx_hash: None,
            ledger: None,
            stage: "build".to_owned(),
            selected_fee_per_op_stroops: None,
            selected_fee_percentile: None,
            cross_check: None,
            business_id: None,
        };
        let json = serde_json::to_value(&result).expect("PayResult serialises");
        assert!(json.get("selected_fee_per_op_stroops").is_none());

        let round_tripped: PayResult = serde_json::from_value(json)
            .expect("omitted selected_fee_per_op_stroops must deserialize back to None");
        assert_eq!(round_tripped.selected_fee_per_op_stroops, None);
    }

    /// The `cross_check` field is omitted when absent, round-trips when set,
    /// and a result written without the field deserializes to `None`.
    #[test]
    fn pay_result_cross_check_field_shape() {
        let mut result = PayResult {
            destinations: DestinationFields::default(),
            envelope_xdr: "AAAA".to_owned(),
            tx_hash: Some("ab".repeat(32)),
            ledger: Some(7),
            stage: "build+sign+submit".to_owned(),
            selected_fee_per_op_stroops: Some(100),
            selected_fee_percentile: Some("profile_default".to_owned()),
            cross_check: None,
            business_id: None,
        };
        let json = serde_json::to_value(&result).unwrap();
        assert!(json.get("cross_check").is_none(), "{json}");

        result.cross_check = Some(CrossCheckView {
            status: "passed".to_owned(),
            reason: None,
            provider: Some("https://oracle.example".to_owned()),
            ledger: Some(1001),
        });
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(
            json["cross_check"],
            serde_json::json!({"status": "passed", "provider": "https://oracle.example",
                "ledger": 1001})
        );
        let back: PayResult = serde_json::from_value(json).unwrap();
        assert_eq!(back.cross_check, result.cross_check);

        let legacy = serde_json::json!({
            "envelope_xdr": "AAAA",
            "tx_hash": "ab".repeat(32),
            "ledger": 7,
            "stage": "build+sign+submit",
            "selected_fee_per_op_stroops": "100",
            "selected_fee_percentile": "profile_default"
        });
        let legacy: PayResult =
            serde_json::from_value(legacy).expect("a result without cross_check deserializes");
        assert_eq!(legacy.cross_check, None);
        assert_eq!(legacy.ledger, Some(7));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn pay_cli_default_fee_surfaces_profile_default() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = mount_pay_build_rpc("333").await;
        let mut args = minimal_args();
        args.source = Some(SOURCE_G.to_owned());
        args.destination = DEST_G.to_owned();
        args.amount = "1 XLM".to_owned();
        args.rpc_url = Some(server.uri());

        let built = build_with_client(
            &flag_context(&args),
            &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
            &args,
        )
        .await
        .expect("default fee build succeeds");
        assert_eq!(
            built.fee_selection.per_op_stroops,
            DEFAULT_CLASSIC_FEE_STROOPS
        );
        assert_eq!(
            built.fee_selection.selected_fee_percentile,
            "profile_default"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn pay_builder_uses_context_endpoint() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let primary = mount_pay_build_rpc("333").await;
        let ignored = mount_pay_build_rpc("333").await;
        let mut args = minimal_args();
        args.source = Some(SOURCE_G.to_owned());
        args.destination = DEST_G.to_owned();
        args.amount = "1 XLM".to_owned();
        args.rpc_url = Some(ignored.uri());
        let mut profile = stellar_agent_core::profile::Profile::builder_testnet(
            "signer", "default", "nonce", "default",
        )
        .build();
        profile.rpc_url = primary.uri();
        let context = NetworkContext::from_profile(&profile);
        let (client, inputs) =
            checked_client_and_build_inputs(&context, profile.protection_requirements(), &args)
                .await
                .expect("the context endpoint passes the endpoint check");
        build_unsigned_envelope(&client, &context, &profile, &args, inputs, None)
            .await
            .expect("context endpoint builds");
        let methods: Vec<String> = primary
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| {
                serde_json::from_slice::<serde_json::Value>(&request.body).unwrap()["method"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            methods.first().map(String::as_str),
            Some("getNetwork"),
            "the context endpoint must answer the endpoint check first: {methods:?}"
        );
        assert!(
            methods.iter().any(|m| m == "getLedgerEntries"),
            "the context endpoint must receive the account fetch: {methods:?}"
        );
        assert!(
            ignored.received_requests().await.unwrap().is_empty(),
            "the args endpoint must remain unused"
        );
    }

    #[test]
    fn pay_issued_amount_builds_matching_asset_and_quantity() {
        use stellar_agent_core::envelope_decode::decode_authoritative_args;

        let descriptor = format!("TST:{DEST_G}");
        let args = try_parse_pay(&[
            "pay",
            DEST_G,
            "100 TST",
            &descriptor,
            "--source",
            SOURCE_G,
            "--build-only",
        ])
        .expect("documented issued payment form parses");
        let (asset, amount) = parse_asset_and_amount(&args).expect("matching asset unit");
        let context = flag_context(&args);
        let mut builder = ClassicOpBuilder::new(SOURCE_G, 100, context.network_passphrase(), 100);
        builder.payment(DEST_G, amount, &asset).unwrap();
        let envelope = builder.build().unwrap();
        let decoded = decode_authoritative_args(&envelope, "stellar_pay_commit").unwrap();
        assert_eq!(decoded["asset"], descriptor);
        assert_eq!(decoded["amount_stroops"], "1000000000");
    }

    #[test]
    fn pay_issued_amount_refuses_wrong_unit() {
        let mut args = minimal_args();
        args.asset = format!("TST:{DEST_G}");
        for unit in ["XLM", "tst"] {
            args.amount = format!("100 {unit}");
            let error = parse_asset_and_amount(&args).unwrap_err();
            assert_eq!(error.code(), "validation.amount_malformed");
            assert_eq!(
                error.to_string(),
                "--amount has the wrong unit; expected unit 'TST'"
            );
            assert!(!format!("{error:?}").contains(&format!("100 {unit}")));
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn pay_issued_amount_reaches_build_pipeline() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = mount_pay_build_rpc("333").await;
        let mut args = minimal_args();
        args.source = Some(SOURCE_G.to_owned());
        args.destination = DEST_G.to_owned();
        args.asset = format!("TST:{DEST_G}");
        args.amount = "100 TST".to_owned();
        args.rpc_url = Some(server.uri());
        let built = build_with_client(
            &flag_context(&args),
            &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
            &args,
        )
        .await
        .unwrap();
        let decoded = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &built.envelope_xdr,
            "stellar_pay_commit",
        )
        .unwrap();
        assert_eq!(decoded["asset"], args.asset);
        assert_eq!(decoded["amount_stroops"], "1000000000");
        args.amount = "100 XLM".to_owned();
        let error = build_with_client(
            &flag_context(&args),
            &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
            &args,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "validation.amount_malformed");
        assert_eq!(
            error.to_string(),
            "--amount has the wrong unit; expected unit 'TST'"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn pay_cli_auto_fee_surfaces_p95() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = mount_pay_build_rpc("333").await;
        let mut args = minimal_args();
        args.source = Some(SOURCE_G.to_owned());
        args.destination = DEST_G.to_owned();
        args.amount = "1 XLM".to_owned();
        args.fee = Some("auto".to_owned());
        args.rpc_url = Some(server.uri());

        let built = build_with_client(
            &flag_context(&args),
            &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
            &args,
        )
        .await
        .expect("auto fee build succeeds");
        assert_eq!(built.fee_selection.per_op_stroops, 333);
        assert_eq!(built.fee_selection.selected_fee_percentile, "p95");
        assert_eq!(tx_fee_from_envelope_xdr(&built.envelope_xdr), 333);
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
                    args.source = Some(source.into());
                    sign_envelope(&flag_context(&args), &args, "", profile, "enrolled")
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

    /// Constructs a minimal `PayArgs` with default values for fields not under test.
    fn minimal_args() -> PayArgs {
        PayArgs {
            // Zero-config group: `None` is "no profile named", the path that
            // still synthesizes. `Some("default")` would be an explicitly
            // named profile and would refuse instead.
            profile: None,
            destination: "GABC".to_owned(),
            amount: "10 XLM".to_owned(),
            asset: "native".to_owned(),
            memo_text: None,
            memo_id: None,
            memo_hash_hex: None,
            memo_return_hex: None,
            fee: None,
            source: None,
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
            use_oz_relayer: false,
            business_id: None,
        }
    }

    /// The context a testnet profile yields for the endpoint flags of `args`.
    fn flag_context(args: &PayArgs) -> NetworkContext {
        NetworkContext::new(
            args.network.unwrap_or(TargetNetwork::Testnet).caip2(),
            args.rpc_url
                .clone()
                .unwrap_or_else(|| crate::common::network::TESTNET_RPC_URL.to_owned()),
        )
    }

    #[tokio::test]
    async fn muxed_contract_full_pay_without_memo_refuses() {
        let destination =
            stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string();
        let endpoint = format!("http://{}:9", std::net::Ipv4Addr::LOCALHOST);
        let client = stellar_agent_network::StellarRpcClient::new(&endpoint).unwrap();
        let error = stellar_agent_network::account::fetch_data_entry(
            &client,
            &destination,
            "config.memo_required",
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "protocol.xdr_codec_failed");
    }

    #[test]
    fn muxed_contract_full_pay_with_memo_refuses() {
        let destination =
            stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string();
        let source = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
        let mut builder = stellar_agent_network::builder::ClassicOpBuilder::new(
            source.as_str(),
            1,
            "Test SDF Network ; September 2015",
            100,
        );
        let error = builder
            .payment(
                &destination,
                StellarAmount::from_stroops(1),
                &stellar_agent_network::builder::Asset::Native,
            )
            .err()
            .unwrap();
        assert_eq!(error.code(), "validation.address_invalid");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn muxed_contract_staged_pay_refuses_before_keyring() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let args = minimal_args();
        let context = flag_context(&args);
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
        assert_eq!(
            run_sign_only(
                &context,
                &args,
                &resolved,
                &encoded,
                &profile,
                ProfileOrigin::Persisted,
                init
            )
            .await,
            1
        );
        assert_eq!(accesses.get(), 0);
        assert_eq!(
            run_submit_only(
                &context,
                &args,
                &resolved,
                &encoded,
                &profile,
                ProfileOrigin::Persisted,
                init
            )
            .await,
            1
        );
        assert_eq!(accesses.get(), 0);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn muxed_contract_pay_refuses_before_keyring_and_network() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = MockServer::start().await;
        let destination =
            stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string();
        let keyring_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let cases: Vec<(&str, bool, Option<&str>, &str)> = vec![
            (
                "full without memo",
                false,
                None,
                "validation.contract_payment_unavailable",
            ),
            (
                "build-only without memo",
                true,
                None,
                "validation.contract_payment_unavailable",
            ),
            (
                "full with memo_text",
                false,
                Some("text"),
                "validation.contract_payment_memo_unsupported",
            ),
            (
                "full with memo_id",
                false,
                Some("id"),
                "validation.contract_payment_memo_unsupported",
            ),
            (
                "full with memo_hash",
                false,
                Some("hash"),
                "validation.contract_payment_memo_unsupported",
            ),
            (
                "full with memo_return",
                false,
                Some("return"),
                "validation.contract_payment_memo_unsupported",
            ),
            (
                "build-only with memo_text",
                true,
                Some("text"),
                "validation.contract_payment_memo_unsupported",
            ),
        ];

        for (label, build_only, memo_kind, expected_code) in cases {
            let mut args = minimal_args();
            args.source = Some(SOURCE_G.to_owned());
            args.destination = destination.clone();
            args.build_only = build_only;
            args.rpc_url = Some(server.uri());
            match memo_kind {
                Some("text") => args.memo_text = Some("invoice-1".to_owned()),
                Some("id") => args.memo_id = Some(42),
                Some("hash") => args.memo_hash_hex = Some("ab".repeat(32)),
                Some("return") => args.memo_return_hex = Some("cd".repeat(32)),
                _ => {}
            }
            crate::common::render::take_rendered_for_test();
            let calls = std::sync::Arc::clone(&keyring_calls);
            let exit = run_with_dependencies(
                &args,
                |name| {
                    Ok(Profile::builder_testnet_named(
                        name,
                        "stellar-agent-signer",
                        name,
                        "stellar-agent-nonce",
                        name,
                    )
                    .policy_engine(PolicyEngineKind::V1)
                    .build())
                },
                move || {
                    calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    panic!("keyring must not be initialized for W destination");
                },
            )
            .await;
            assert_eq!(exit, 1, "{label}");
            let rendered = crate::test_rpc::last_rendered();
            assert_eq!(
                rendered["error"]["code"], expected_code,
                "{label}: {rendered}"
            );
        }
        assert_eq!(
            keyring_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "keyring must never be initialized"
        );
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "no network request may be sent for W destination"
        );
    }

    // ── --use-oz-relayer opt-in gate ──────────────────────────────────────────

    /// `--use-oz-relayer` parses into `PayArgs.use_oz_relayer == true`.
    #[test]
    fn clap_use_oz_relayer_flag_parses_true() {
        let mut args = base_args();
        args.push("--use-oz-relayer");
        let parsed = try_parse_pay(&args).expect("--use-oz-relayer must parse");
        assert!(parsed.use_oz_relayer, "use_oz_relayer must be true");
    }

    /// Absent `--use-oz-relayer` defaults to `false`.
    #[test]
    fn clap_use_oz_relayer_flag_absent_defaults_false() {
        let args = base_args();
        let parsed = try_parse_pay(&args).expect("base args must parse");
        assert!(
            !parsed.use_oz_relayer,
            "use_oz_relayer must default to false"
        );
    }

    /// `--use-oz-relayer` is NOT mutually exclusive with `--secret-env` or
    /// `--build-only`; it parses successfully alongside them.
    #[test]
    fn clap_use_oz_relayer_not_exclusive_with_signer_flags() {
        let mut args = base_args();
        args.extend(["--use-oz-relayer", "--secret-env", "MY_KEY"]);
        let parsed = try_parse_pay(&args).expect("--use-oz-relayer + --secret-env must parse");
        assert!(parsed.use_oz_relayer);
        assert_eq!(parsed.secret_env.as_deref(), Some("MY_KEY"));
    }

    /// `--use-oz-relayer` is NOT mutually exclusive with `--build-only`.
    #[test]
    fn clap_use_oz_relayer_not_exclusive_with_build_only() {
        let mut args = base_args();
        args.extend(["--use-oz-relayer", "--build-only"]);
        let parsed = try_parse_pay(&args).expect("--use-oz-relayer + --build-only must parse");
        assert!(parsed.use_oz_relayer);
        assert!(parsed.build_only);
    }

    /// When `use_oz_relayer` is set, `check_relayer_opt_in` returns the typed
    /// refuse error without loading any secret or performing any network call.
    #[test]
    fn check_relayer_opt_in_returns_relayer_not_implemented_when_set() {
        let mut args = minimal_args();
        args.use_oz_relayer = true;
        let result = check_relayer_opt_in(&args);
        assert!(
            result.is_err(),
            "must return Err when use_oz_relayer is true"
        );
        let err = result.unwrap_err();
        assert_eq!(
            err.code(),
            "validation.relayer_not_implemented",
            "wire code must be 'validation.relayer_not_implemented'"
        );
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::RelayerNotImplemented)
            ),
            "must be WalletError::Validation(ValidationError::RelayerNotImplemented)"
        );
    }

    /// When `use_oz_relayer` is `false`, `check_relayer_opt_in` returns `Ok(())`.
    #[test]
    fn check_relayer_opt_in_returns_ok_when_not_set() {
        let args = minimal_args();
        assert!(
            check_relayer_opt_in(&args).is_ok(),
            "must return Ok when use_oz_relayer is false"
        );
    }

    /// Relayer opt-in returns its specific refusal before contacting the endpoint.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn relayer_opt_in_exits_nonzero_without_network_call() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = minimal_args();
        args.use_oz_relayer = true;
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.destination = stellar_strkey::ed25519::PublicKey([7; 32])
            .to_string()
            .to_string();
        let exit = run(&args).await;
        assert_eq!(exit, 1, "relayer opt-in must exit with code 1");
        fixture.assert_refusal(
            Some("validation.relayer_not_implemented"),
            &["relayer submission is not implemented"],
        );
    }

    /// The AGPL-3.0 disclosure constant contains the required claims that
    /// must be preserved by any future wording update.
    #[test]
    fn relayer_disclosure_constant_contains_required_claims() {
        assert!(
            RELAYER_AGPL_DISCLOSURE.contains("AGPL-3.0"),
            "disclosure must mention AGPL-3.0"
        );
        assert!(
            RELAYER_AGPL_DISCLOSURE.contains("WOULD subject"),
            "disclosure must use conditional phrasing 'WOULD subject'"
        );
        assert!(
            RELAYER_AGPL_DISCLOSURE.contains("links no AGPL code"),
            "legally load-bearing claim 'links no AGPL code' must be present verbatim"
        );
        assert!(
            RELAYER_AGPL_DISCLOSURE.contains("not implemented in this build"),
            "disclosure must state relayer is not implemented in this build"
        );
    }

    // ── keyring store initialisation ordering (issue #41) ────────────────────

    /// The platform keyring store must be initialised before the V1 policy
    /// gate's owner-key read (`load_policy_engine`), on both gated
    /// stages (`--build-only` here). Both dependencies are injected, so no
    /// OS keychain or on-disk profile is touched and no process-global
    /// keyring store is registered — hence this test needs no `#[serial]`.
    /// The injected initialiser returns an error so the run bails at that
    /// step, before `build_unsigned_envelope` ever runs, proving the
    /// initialisation happens ahead of any network build.
    #[tokio::test]
    #[serial_test::serial]
    async fn run_initialises_keyring_store_before_policy_gate() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::atomic::{AtomicBool, Ordering};

        let profile_loaded = Arc::new(AtomicBool::new(false));
        let init_invoked = Arc::new(AtomicBool::new(false));

        let loaded_writer = Arc::clone(&profile_loaded);
        let loaded_reader = Arc::clone(&profile_loaded);
        let init_writer = Arc::clone(&init_invoked);

        // `--build-only`: reaches `run_build_only`, which resolves the
        // profile and conditionally initialises the keyring store BEFORE
        // `build_unsigned_envelope` is called (`--source` is not consulted
        // until then), so the injected initialiser's error bails the run
        // before any network build.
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

    /// When the resolved profile's engine is `Noop` (the zero-config
    /// default), the keyring initialiser must NOT be invoked — the
    /// `Noop` engine never reads the owner key from the keyring.
    #[tokio::test]
    #[serial_test::serial]
    async fn run_does_not_initialise_keyring_when_engine_is_noop() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::atomic::{AtomicBool, Ordering};

        let init_invoked = Arc::new(AtomicBool::new(false));
        let init_writer = Arc::clone(&init_invoked);

        // `--build-only` with no `--source`: the profile loads (Noop engine)
        // and the keyring gate is skipped, then `build_unsigned_envelope`
        // refuses immediately on the missing `--source` — before any RPC
        // client construction — so this stays network-free.
        let mut args = minimal_args();
        args.build_only = true;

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
        )
        .await;

        assert!(
            !init_invoked.load(Ordering::SeqCst),
            "the Noop engine must never trigger the keyring store initialisation"
        );
        assert_eq!(
            code, 1,
            "missing --source must still refuse (unrelated to the keyring gate)"
        );
    }

    // ── Zero-config quickstart e2e: the synthesized profile stays fail-open ──

    /// Generates a fresh ed25519 keypair and returns `(G-strkey, S-strkey)`.
    fn fresh_keypair_strkeys() -> (String, String) {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
            bytes
        });
        let g_strkey = stellar_strkey::ed25519::PublicKey(signing_key.verifying_key().to_bytes())
            .to_string()
            .to_string();
        let s_strkey = stellar_strkey::ed25519::PrivateKey(signing_key.to_bytes())
            .as_unredacted()
            .to_string()
            .to_string();
        (g_strkey, s_strkey)
    }

    /// The documented no-profile quickstart (`pay --secret-env ...` with no
    /// `<name>.toml` file) keeps working end to end even when the profile's
    /// audit chain-root key was never minted — proving the zero-config
    /// synthesized profile's audit pre-flight stays fail-open (ARCH B-1),
    /// unlike a persisted profile, which fails closed under the identical
    /// condition (see `value_audit::tests::for_origin_persisted_refuses_when_key_unminted`).
    ///
    /// Drives `run_with_dependencies` through `--sign-only` with the injected
    /// loader reporting `NotFound` and NO profile named (`args.profile` is
    /// `None` — the zero-config group), so the synthesis runs in the real
    /// choke point rather than being handed in ready-made: `Noop` engine, no
    /// audit chain-root key ever seeded at its keyring coordinate.
    /// `run_sign_only`'s gate still performs its source/destination account
    /// fetches (mocked here), so this exercises the real gate path, not merely
    /// the pure `dispatch_staged_pay_gate`.
    #[tokio::test]
    #[serial_test::serial]
    async fn zero_config_synthesized_profile_sign_only_succeeds_with_unminted_audit_key() {
        let _isolation = zero_config();
        let (source_g, source_s) = fresh_keypair_strkeys();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(PayBuildRpcResponder::new(
                account_ledger_key_xdr(&source_g),
                account_entry_xdr_with_balance(&source_g, 100_000_000_000),
                fee_stats_result("100", "200"),
            ))
            .mount(&server)
            .await;

        let mut args = minimal_args();
        args.source = Some(source_g.clone());
        args.destination = DEST_G.to_owned();
        args.amount = "1 XLM".to_owned();
        args.rpc_url = Some(server.uri());

        let built = build_with_client(
            &flag_context(&args),
            &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
            &args,
        )
        .await
        .expect("build must succeed against the mocked RPC");

        let var = "PAY_ZERO_CONFIG_E2E_TEST_SK";
        #[allow(
            unsafe_code,
            reason = "test-only process environment mutation; the variable name is unique \
                      to this test"
        )]
        // SAFETY: the variable name is unique to this test; no other test reads or
        // writes it.
        unsafe {
            std::env::set_var(var, &source_s);
        }
        args.secret_env = Some(var.to_owned());
        args.sign_only = Some(built.envelope_xdr);

        // The loader reports the profile file is absent; because no profile
        // was named, the choke point synthesizes the `Noop`-engine testnet
        // profile. Its audit chain-root key is unminted in the in-memory
        // keyring store `isolate_zero_config` installed, so the acquisition
        // genuinely fails and the synthesized-origin pre-flight is exercised
        // on its fail-open branch rather than short-circuiting on a key that
        // happens to exist on the host.
        let code = run_with_dependencies(&args, absent_profile_file, || Ok(())).await;

        #[allow(unsafe_code, reason = "test-only env cleanup")]
        // SAFETY: same as above.
        unsafe {
            std::env::remove_var(var);
        }

        assert_eq!(
            code, 0,
            "the zero-config quickstart must keep signing even though the \
             synthesized profile's audit chain-root key was never minted"
        );
    }

    /// Same zero-config quickstart as
    /// [`zero_config_synthesized_profile_sign_only_succeeds_with_unminted_audit_key`],
    /// but the injected `init_keyring` itself errors — modelling a host with
    /// no platform keyring store at all (e.g. a container without a Secret
    /// Service), not merely an unminted audit key. `init_keyring_for_origin`
    /// warns and continues for a synthesized profile, so the quickstart signs
    /// on a host without a platform keyring.
    #[tokio::test]
    #[serial_test::serial]
    async fn zero_config_synthesized_profile_sign_only_succeeds_when_keyring_init_fails() {
        let _isolation = zero_config();
        let (source_g, source_s) = fresh_keypair_strkeys();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(PayBuildRpcResponder::new(
                account_ledger_key_xdr(&source_g),
                account_entry_xdr_with_balance(&source_g, 100_000_000_000),
                fee_stats_result("100", "200"),
            ))
            .mount(&server)
            .await;

        let mut args = minimal_args();
        args.source = Some(source_g.clone());
        args.destination = DEST_G.to_owned();
        args.amount = "1 XLM".to_owned();
        args.rpc_url = Some(server.uri());

        let built = build_with_client(
            &flag_context(&args),
            &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
            &args,
        )
        .await
        .expect("build must succeed against the mocked RPC");

        let var = "PAY_ZERO_CONFIG_KEYRING_INIT_FAIL_TEST_SK";
        #[allow(
            unsafe_code,
            reason = "test-only process environment mutation; the variable name is unique \
                      to this test"
        )]
        // SAFETY: the variable name is unique to this test; no other test reads or
        // writes it.
        unsafe {
            std::env::set_var(var, &source_s);
        }
        args.secret_env = Some(var.to_owned());
        args.sign_only = Some(built.envelope_xdr);

        let code = run_with_dependencies(&args, absent_profile_file, || {
            Err(WalletError::Auth(AuthError::KeyringNotFound {
                cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
            }))
        })
        .await;

        #[allow(unsafe_code, reason = "test-only env cleanup")]
        // SAFETY: same as above.
        unsafe {
            std::env::remove_var(var);
        }

        assert_eq!(
            code, 0,
            "the zero-config quickstart must keep signing even when the platform \
             keyring store itself fails to initialise, not merely when the audit \
             chain-root key is unminted"
        );
    }

    /// A [`ProfileOrigin::Persisted`] profile's `--sign-only` run refuses when
    /// the platform keyring store cannot be initialised. It is the counterpart
    /// of the two zero-config tests above. An operator who authored a profile
    /// file is expected to have a working platform keyring, so
    /// `init_keyring_for_origin` treats this failure as fatal regardless
    /// of the resolved engine. `init_keyring_for_origin` returns before
    /// the injected `--sign-only` XDR is ever decoded, so the dummy value
    /// below is never parsed and no RPC client is constructed.
    #[tokio::test]
    #[serial_test::serial]
    async fn persisted_profile_sign_only_fails_when_keyring_init_fails() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut args = minimal_args();
        args.sign_only = Some("AAAAAA==".to_owned());

        let code = run_with_dependencies(
            &args,
            |name| {
                Ok(Profile::builder_testnet_named(
                    name,
                    "stellar-agent-signer",
                    name,
                    "stellar-agent-nonce",
                    name,
                )
                .policy_engine(PolicyEngineKind::Noop)
                .build())
            },
            || {
                Err(WalletError::Auth(AuthError::KeyringNotFound {
                    cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
                }))
            },
        )
        .await;

        assert_eq!(
            code, 1,
            "a persisted profile must refuse when the platform keyring store \
             cannot be initialised, even though the resolved engine is Noop"
        );
    }

    // ── staged sign/submit-only gate tests ───────────────────────────────────
    //
    // `dispatch_staged_pay_gate` is network- and keyring-free, so these tests
    // exercise it directly with hand-built XDR fixtures and a hand-built
    // `PolicyEngineV1` — the same construction convention
    // `commands::policy_engine`'s own gate-parity tests use. `run_sign_only`
    // and `run_submit_only` both call this SAME function with the SAME
    // arguments (only the subsequent sign-vs-submit action differs), so
    // exercising it once here proves both staged stages gate identically.

    use stellar_agent_core::policy::Decision;
    use stellar_agent_core::policy::v1::criteria::Criterion;
    use stellar_agent_core::policy::v1::criteria::minimum_reserve::MinimumReserveCriterion;
    use stellar_agent_core::policy::v1::criteria::per_tx_cap::PerTxCapCriterion;
    use stellar_agent_core::policy::v1::loader::{PolicyDocument, PolicyRule, RuleMatch, ScopeId};
    use stellar_agent_network::policy_view::AccountViewAdapter;
    use stellar_agent_network::{AccountView, AssetView, BalanceView, ThresholdsView};
    use stellar_xdr::{
        AccountId, Asset, CreateAccountOp, Limits, MuxedAccount, Operation, OperationBody,
        PaymentOp, Preconditions, PublicKey as XdrPublicKey, SequenceNumber, Transaction,
        TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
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

    fn build_envelope_b64_with_fee(tx_source: &str, op: Operation, fee: u32) -> String {
        let tx = Transaction {
            source_account: g_to_muxed(tx_source),
            fee,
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

    fn build_envelope_b64(tx_source: &str, op: Operation) -> String {
        build_envelope_b64_with_fee(tx_source, op, 100)
    }

    /// A `stellar_pay`-shaped envelope: a single native `Payment` operation
    /// for `amount_stroops` from `SOURCE_G` to `DEST_G`.
    fn pay_envelope_b64(amount_stroops: i64) -> String {
        pay_envelope_b64_with_fee(amount_stroops, 100)
    }

    fn pay_envelope_b64_with_fee(amount_stroops: i64, fee: u32) -> String {
        let op = Operation {
            source_account: None,
            body: OperationBody::Payment(PaymentOp {
                destination: g_to_muxed(DEST_G),
                asset: Asset::Native,
                amount: amount_stroops,
            }),
        };
        build_envelope_b64_with_fee(SOURCE_G, op, fee)
    }

    fn staged_account_view(balance_stroops: i64) -> AccountView {
        AccountView::new(
            SOURCE_G.to_owned(),
            100,
            0,
            vec![BalanceView::new(
                AssetView::native(),
                stellar_agent_core::stroops_to_human(balance_stroops),
                None,
                "0.0000000".to_owned(),
                "0.0000000".to_owned(),
            )],
            ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        )
    }

    /// An envelope the pay decoder cannot classify: a `CreateAccount`
    /// operation presented where a `Payment` is expected.
    fn unclassifiable_envelope_b64() -> String {
        let op = Operation {
            source_account: None,
            body: OperationBody::CreateAccount(CreateAccountOp {
                destination: g_to_account_id(DEST_G),
                starting_balance: 10_000_000,
            }),
        };
        build_envelope_b64(SOURCE_G, op)
    }

    fn staged_policy_engine(
        criterion: impl Criterion + 'static,
        allow_opaque_signing: bool,
    ) -> PolicyEngineV1 {
        let rule = PolicyRule {
            r#match: RuleMatch {
                tool: "stellar_pay_commit".to_owned(),
                chain: "*".to_owned(),
            },
            criteria: vec![Box::new(criterion)],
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

    #[test]
    #[serial_test::serial]
    fn muxed_payment_staged_gate_matches_exact_or_base() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::v1::criteria::counterparty_allowlist::{
            CounterpartyAllowlistCriterion, CounterpartyKind,
        };
        let m = |id| {
            stellar_xdr::MuxedAccount::MuxedEd25519(stellar_xdr::MuxedAccountMed25519 {
                id,
                ed25519: Uint256(g_to_bytes(DEST_G)),
            })
        };
        let xdr = build_envelope_b64(
            SOURCE_G,
            Operation {
                source_account: None,
                body: OperationBody::Payment(PaymentOp {
                    destination: m(7),
                    asset: Asset::Native,
                    amount: 1,
                }),
            },
        );
        for (entry, allowed) in [
            (DEST_G.to_owned(), true),
            (m(7).to_string(), true),
            (m(8).to_string(), false),
        ] {
            let engine = staged_policy_engine(
                CounterpartyAllowlistCriterion::new(vec![CounterpartyKind::GAccount], vec![entry]),
                false,
            );
            let decoded = stellar_agent_core::envelope_decode::decode_authoritative_args(
                &xdr,
                "stellar_pay_commit",
            );
            assert_eq!(
                dispatch_staged_pay_gate(
                    &engine,
                    &staged_test_profile(),
                    "stellar:testnet",
                    decoded,
                    None,
                    None
                )
                .is_ok(),
                allowed
            );
        }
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

    /// A within-cap envelope under a satisfied `per_tx_cap` rule allows.
    #[test]
    #[serial_test::serial]
    fn dispatch_staged_pay_gate_within_cap_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = staged_policy_engine(
            PerTxCapCriterion::new("native".to_owned(), 1_000_000_000),
            false,
        );
        let profile = staged_test_profile();
        let xdr = pay_envelope_b64(500_000_000); // 50 XLM
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &xdr,
            "stellar_pay_commit",
        );
        let result = dispatch_staged_pay_gate(
            &engine,
            &profile,
            "stellar:testnet",
            decode_result,
            None,
            None,
        );
        assert!(
            result.is_ok(),
            "a within-cap staged envelope must allow, got {result:?}"
        );
    }

    /// An over-cap envelope denies with the cap's wire code — proving the
    /// sizing came from the ENVELOPE (the decoded amount), not any
    /// caller-supplied args (none are passed to `dispatch_staged_pay_gate`
    /// at all on the `Ok` branch other than the decoded fields).
    #[test]
    #[serial_test::serial]
    fn dispatch_staged_pay_gate_over_cap_denies_with_envelope_derived_amount() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = staged_policy_engine(
            PerTxCapCriterion::new("native".to_owned(), 1_000_000_000),
            false,
        );
        let profile = staged_test_profile();
        let xdr = pay_envelope_b64(1_500_000_000); // 150 XLM
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &xdr,
            "stellar_pay_commit",
        );
        let result = dispatch_staged_pay_gate(
            &engine,
            &profile,
            "stellar:testnet",
            decode_result,
            None,
            None,
        );
        assert_eq!(
            envelope_code(&result),
            "policy.deny.per_tx_cap_exceeded",
            "an over-cap staged envelope must deny with the cap's wire code, sized from the \
             decoded envelope amount"
        );
    }

    /// The staged gate counts the decoded envelope fee in the minimum-reserve debit.
    #[test]
    #[serial_test::serial]
    fn dispatch_staged_pay_gate_minimum_reserve_counts_envelope_fee() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = staged_policy_engine(MinimumReserveCriterion::new(50_000_000), false);
        let profile = staged_test_profile();
        // Balance 106 XLM; payment 100 XLM leaves exactly the 6 XLM reserve +
        // margin threshold before the envelope fee. The nonzero fee must deny.
        let source_view = staged_account_view(1_060_000_000);
        let account_view = AccountViewAdapter::new(&source_view);
        let xdr = pay_envelope_b64_with_fee(1_000_000_000, 100);
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &xdr,
            "stellar_pay_commit",
        );
        let result = dispatch_staged_pay_gate(
            &engine,
            &profile,
            "stellar:testnet",
            decode_result,
            Some(&account_view),
            None,
        );
        assert_eq!(
            envelope_code(&result),
            "policy.deny.minimum_reserve_breached",
            "the decoded envelope fee must push an exact-boundary payment below the reserve"
        );
    }

    /// The staged gate allows the minimum-reserve boundary when the envelope carries no fee.
    #[test]
    #[serial_test::serial]
    fn dispatch_staged_pay_gate_minimum_reserve_allows_the_boundary_without_a_fee() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = staged_policy_engine(MinimumReserveCriterion::new(50_000_000), false);
        let profile = staged_test_profile();
        let source_view = staged_account_view(1_060_000_000);
        let account_view = AccountViewAdapter::new(&source_view);
        let xdr = pay_envelope_b64_with_fee(1_000_000_000, 0);
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &xdr,
            "stellar_pay_commit",
        );
        let result = dispatch_staged_pay_gate(
            &engine,
            &profile,
            "stellar:testnet",
            decode_result,
            Some(&account_view),
            None,
        );
        assert!(
            result.is_ok(),
            "a staged payment without a fee must allow at the reserve boundary, got {result:?}"
        );
    }

    /// An envelope the decoder cannot classify, under a matched value rule,
    /// denies `policy.deny.unsizable_value_effect`.
    #[test]
    #[serial_test::serial]
    fn dispatch_staged_pay_gate_unclassifiable_envelope_denies_unsizable() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = staged_policy_engine(
            PerTxCapCriterion::new("native".to_owned(), 1_000_000_000),
            false,
        );
        let profile = staged_test_profile();
        let xdr = unclassifiable_envelope_b64();
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &xdr,
            "stellar_pay_commit",
        );
        assert!(
            decode_result.is_err(),
            "fixture must be undecodable as a payment"
        );
        let result = dispatch_staged_pay_gate(
            &engine,
            &profile,
            "stellar:testnet",
            decode_result,
            None,
            None,
        );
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
    fn dispatch_staged_pay_gate_unclassifiable_envelope_with_allow_opaque_signing_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = staged_policy_engine(
            PerTxCapCriterion::new("native".to_owned(), 1_000_000_000),
            true,
        );
        let profile = staged_test_profile();
        let xdr = unclassifiable_envelope_b64();
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &xdr,
            "stellar_pay_commit",
        );
        let result = dispatch_staged_pay_gate(
            &engine,
            &profile,
            "stellar:testnet",
            decode_result,
            None,
            None,
        );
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
    /// or not — matching the default pipeline's conditionality (the gate
    /// only bites under `policy.engine = v1`).
    #[test]
    #[serial_test::serial]
    fn dispatch_staged_pay_gate_noop_engine_allows_regardless_of_decodability() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = stellar_agent_core::policy::NoopPolicyEngine;
        let profile = staged_test_profile();

        let decodable = pay_envelope_b64(1_500_000_000);
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &decodable,
            "stellar_pay_commit",
        );
        let result = dispatch_staged_pay_gate(
            &engine,
            &profile,
            "stellar:testnet",
            decode_result,
            None,
            None,
        );
        assert!(
            result.is_ok(),
            "Noop engine must allow a decodable envelope"
        );

        let undecodable = unclassifiable_envelope_b64();
        let decode_result = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &undecodable,
            "stellar_pay_commit",
        );
        let result = dispatch_staged_pay_gate(
            &engine,
            &profile,
            "stellar:testnet",
            decode_result,
            None,
            None,
        );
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
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(PayBuildRpcResponder::new(
                account_ledger_key_xdr(&g),
                account_entry_xdr_with_balance(&g, 100_000_000_000),
                fee_stats_result("100", "100"),
            ))
            .mount(&server)
            .await;
        let context = NetworkContext::from_profile(&profile)
            .with_test_transport_routes(&[("rpc.example.invalid", &server.uri())]);
        let mut args = minimal_args();
        args.source = Some(g);
        args.destination = DEST_G.into();
        args.sign_with_ledger = true;
        args.fee = Some("100".into());
        let built = build_with_client(&context, &profile, &args)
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
        let profile = enrolled_mainnet_profile(EnrolledPin::Derived);
        let calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let observed = calls.clone();
        let base = enrolled_test_ledger_factory();
        let _ledger = set_ledger_signer_factory(std::rc::Rc::new(move |idx, src| {
            observed.set(observed.get() + 1);
            base(idx, src)
        }));
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(PayBuildRpcResponder::new(
                account_ledger_key_xdr(&g),
                account_entry_xdr_with_balance(&g, 100_000_000_000),
                fee_stats_result("100", "100"),
            ))
            .mount(&server)
            .await;
        let context = NetworkContext::from_profile(&profile)
            .with_test_transport_routes(&[("rpc.example.invalid", &server.uri())]);
        let mut args = minimal_args();
        args.source = Some(g.clone());
        args.destination = DEST_G.into();
        args.sign_with_ledger = true;
        args.fee = Some("100".into());
        let built = build_with_client(&context, &profile, &args)
            .await
            .expect("build against mock");
        args.source = Some(DEST_G.into());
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

    // ── Endpoint identity: one client per stage, checked before its reads ──

    /// Arguments for a 1 XLM payment from `signer` to `DEST_G` through the
    /// endpoint at `rpc_url`.
    fn signed_payment_args(signer: &EnvSigner, rpc_url: &str) -> PayArgs {
        let mut args = minimal_args();
        args.source = Some(signer.g.clone());
        args.destination = DEST_G.to_owned();
        args.amount = "1 XLM".to_owned();
        args.secret_env = Some(signer.var.to_owned());
        args.rpc_url = Some(rpc_url.to_owned());
        args
    }

    #[test]
    #[serial_test::serial]
    fn pay_memo_policy_prepare_commit_parity() {
        use crate::test_rpc::{ClassicRpc, last_rendered, methods, witness_profile};
        use stellar_agent_core::policy::v1::{
            canonical::canonical_bytes,
            signature::{digest, sign},
        };
        use stellar_agent_core::profile::schema::{PolicyEngineKind, default_policy_dir};
        use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope, WriteXdr};

        async fn invoke(args: &PayArgs, profile: &Profile) -> (i32, serde_json::Value, usize) {
            crate::common::render::take_rendered_for_test();
            let (code, signers) = crate::test_rpc::signers_resolved_by(run_with_dependencies(
                args,
                |_| Ok(profile.clone()),
                || Ok(()),
            ))
            .await;
            (code, last_rendered(), signers)
        }

        crate::test_rpc::on_body_stack(|| async {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x5d; 32], "PAY_MEMO_PARITY_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G, SOURCE_G])
                .serve()
                .await;
            let mut profile = witness_profile("memo-parity", &primary.uri(), None, audit.path());
            profile.policy.engine = PolicyEngineKind::V1;
            let owner = ed25519_dalek::SigningKey::from_bytes(&[0x5e; 32]);
            let owner_id =
                stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()).to_string();
            keyring_core::Entry::new(
                &profile.policy_owner_key_id.service,
                &profile.policy_owner_key_id.account,
            )
            .unwrap()
            .set_password(&owner_id)
            .unwrap();
            let body = format!(
                "version = 2\nscope = \"profile:memo-parity\"\nsequence = 1\n[[rules]]\nmatch = {{tool = \"*\", chain = \"stellar:testnet\"}}\ncriteria = [{{kind = \"memo_binding\", bindings = [{{destination = \"{DEST_G}\", kind = \"id\", value = \"18446744073709551615\"}}, {{destination = \"{SOURCE_G}\", kind = \"text\", value = \"支払\"}}]}}]\ndecision = \"allow\"\n"
            );
            let signature = sign(&digest(&canonical_bytes(&body).unwrap()), &owner);
            let policies = default_policy_dir().unwrap();
            std::fs::create_dir_all(&policies).unwrap();
            std::fs::write(
                policies.join("memo-parity.toml"),
                format!(
                    "{body}\n[signature]\nowner_id = \"{owner_id}\"\nsig = \"{}\"\n",
                    stellar_agent_core::hex::encode(&signature)
                ),
            )
            .unwrap();
            let base = stellar_strkey::ed25519::PublicKey::from_string(DEST_G)
                .unwrap()
                .0;
            for id in [None, Some(0), Some(u64::MAX)] {
                let destination = id.map_or_else(
                    || DEST_G.to_owned(),
                    |id| {
                        stellar_strkey::ed25519::MuxedAccount { ed25519: base, id }
                            .to_string()
                            .to_string()
                    },
                );
                let make_args = || {
                    let mut args = signed_payment_args(&signer, &primary.uri());
                    args.profile = Some("memo-parity".into());
                    args.destination = destination.clone();
                    args.memo_id = Some(u64::MAX);
                    args.build_only = true;
                    args
                };
                let mut args = make_args();
                let (code, built, signers) = invoke(&args, &profile).await;
                assert_eq!(code, 0, "memo preparation: {built}");
                assert_eq!(signers, 0);
                let unsigned = built["data"]["envelope_xdr"].as_str().unwrap().to_owned();
                let facts = stellar_agent_core::envelope_decode::decode_authoritative_args(
                    &unsigned,
                    "stellar_pay_commit",
                )
                .unwrap();
                assert_eq!(facts["memo_id"], "18446744073709551615");
                assert_eq!(facts["destination"], destination);

                for build_only in [true, false] {
                    let sends = methods(&primary)
                        .await
                        .iter()
                        .filter(|m| *m == "sendTransaction")
                        .count();
                    let mut wrong = make_args();
                    wrong.build_only = build_only;
                    wrong.memo_id = None;
                    wrong.memo_text = Some(u64::MAX.to_string());
                    let (code, result, signers) = invoke(&wrong, &profile).await;
                    assert_eq!(code, 1, "{result}");
                    assert_eq!(result["error"]["code"], "policy.deny.memo_binding_mismatch");
                    assert!(
                        !result["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains(&u64::MAX.to_string())
                    );
                    assert_eq!(signers, 0);
                    assert_eq!(
                        methods(&primary)
                            .await
                            .iter()
                            .filter(|m| *m == "sendTransaction")
                            .count(),
                        sends
                    );
                }

                // The signed envelope owns the memo even when caller flags disagree.
                let mut staged = make_args();
                staged.build_only = false;
                staged.memo_id = None;
                staged.memo_text = Some("支払".into());
                staged.sign_only = Some(unsigned.clone());
                let (code, signed, _) = invoke(&staged, &profile).await;
                assert_eq!(code, 0, "signed facts: {signed}");
                staged.sign_only = None;
                staged.secret_env = None;
                staged.submit_only = Some(signed["data"]["envelope_xdr"].as_str().unwrap().into());
                let (code, submitted, _) = invoke(&staged, &profile).await;
                assert_eq!(code, 0, "submitted facts: {submitted}");

                let TransactionEnvelope::Tx(mut changed) =
                    TransactionEnvelope::from_xdr_base64(&unsigned, Limits::none()).unwrap()
                else {
                    panic!("v1");
                };
                changed.tx.memo = Memo::Text(u64::MAX.to_string().into_bytes().try_into().unwrap());
                let wrong_xdr = TransactionEnvelope::Tx(changed)
                    .to_xdr_base64(Limits::none())
                    .unwrap();
                for submit in [false, true] {
                    let sends = methods(&primary)
                        .await
                        .iter()
                        .filter(|m| *m == "sendTransaction")
                        .count();
                    let mut forged = make_args();
                    forged.build_only = false;
                    if submit {
                        forged.submit_only = Some(
                            attach_signature(
                                &wrong_xdr,
                                &stellar_agent_network::SoftwareSigningKey::new_from_bytes(
                                    [0x5d; 32],
                                ),
                                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                            )
                            .await
                            .unwrap(),
                        );
                    } else {
                        forged.sign_only = Some(wrong_xdr.clone());
                    }
                    let (code, result, signers) = invoke(&forged, &profile).await;
                    assert_eq!(code, 1, "forged caller memo: {result}");
                    assert_eq!(result["error"]["code"], "policy.deny.memo_binding_mismatch");
                    assert_eq!(signers, 0);
                    assert_eq!(
                        methods(&primary)
                            .await
                            .iter()
                            .filter(|m| *m == "sendTransaction")
                            .count(),
                        sends
                    );
                }

                args.build_only = false;
                args.amount = "2 XLM".into();
                let (code, full, _) = invoke(&args, &profile).await;
                assert_eq!(code, 0, "full payment: {full}");
            }

            // A destination bound to a text memo accepts the bound text: the
            // policy fact is the parsed text the envelope carries.
            let mut text = signed_payment_args(&signer, &primary.uri());
            text.profile = Some("memo-parity".into());
            text.destination = SOURCE_G.to_owned();
            text.memo_text = Some("支払".into());
            text.build_only = true;
            let (code, built, signers) = invoke(&text, &profile).await;
            assert_eq!(code, 0, "bound text memo: {built}");
            assert_eq!(signers, 0);
            let facts = stellar_agent_core::envelope_decode::decode_authoritative_args(
                built["data"]["envelope_xdr"].as_str().unwrap(),
                "stellar_pay_commit",
            )
            .unwrap();
            assert_eq!(facts["memo"], "支払");
        });
    }

    /// An unsigned payment envelope from `signer`, built against an endpoint
    /// of its own so the endpoint under test sees only the stage's requests.
    async fn unsigned_payment_from(signer: &EnvSigner) -> String {
        let fixture = crate::test_rpc::ClassicRpc::testnet(&[&signer.g])
            .serve()
            .await;
        let args = signed_payment_args(signer, &fixture.uri());
        build_with_client(
            &flag_context(&args),
            &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
            &args,
        )
        .await
        .expect("fixture build")
        .envelope_xdr
    }

    /// The full pipeline builds one client: the endpoint check is its first
    /// request, and the build reads and the send go through it. The submit
    /// layer checks it again before the send, so two `getNetwork` requests.
    #[tokio::test]
    #[serial_test::serial]
    async fn the_full_pipeline_checks_the_endpoint_first_and_sends_through_one_client() {
        for fee in [None, Some("auto")] {
            let _isolation = zero_config();
            let signer = EnvSigner::new([0x61; 32], "PAY_ONE_CLIENT_FULL_SK");
            let server = crate::test_rpc::ClassicRpc::testnet(&[&signer.g, DEST_G])
                .serve()
                .await;
            let mut args = signed_payment_args(&signer, &server.uri());
            args.fee = fee.map(str::to_owned);

            let (code, built) = crate::test_rpc::clients_built_by(run_with_dependencies(
                &args,
                absent_profile_file,
                || Ok(()),
            ))
            .await;
            let methods = crate::test_rpc::methods(&server).await;

            assert_eq!(code, 0, "fee {fee:?}: {methods:?}");
            assert_eq!(built, 1, "fee {fee:?}: one client reads and sends");
            assert_eq!(methods.first().map(String::as_str), Some("getNetwork"));
            assert_eq!(crate::test_rpc::network_checks(&methods), 2, "{methods:?}");
            assert!(
                methods.iter().any(|m| m == "sendTransaction"),
                "{methods:?}"
            );
        }
    }

    /// `--build-only` builds one client and checks its endpoint once, before
    /// the fee and sequence reads.
    #[tokio::test]
    #[serial_test::serial]
    async fn build_only_checks_the_endpoint_once_on_its_one_client() {
        for fee in [None, Some("auto")] {
            let _isolation = zero_config();
            let signer = EnvSigner::new([0x62; 32], "PAY_ONE_CLIENT_BUILD_SK");
            let server = crate::test_rpc::ClassicRpc::testnet(&[&signer.g, DEST_G])
                .serve()
                .await;
            let mut args = signed_payment_args(&signer, &server.uri());
            args.fee = fee.map(str::to_owned);
            args.build_only = true;

            let (code, built) = crate::test_rpc::clients_built_by(run_with_dependencies(
                &args,
                absent_profile_file,
                || Ok(()),
            ))
            .await;
            let methods = crate::test_rpc::methods(&server).await;

            assert_eq!(code, 0, "fee {fee:?}: {methods:?}");
            assert_eq!(built, 1, "fee {fee:?}");
            assert_eq!(methods.first().map(String::as_str), Some("getNetwork"));
            assert_eq!(crate::test_rpc::network_checks(&methods), 1, "{methods:?}");
        }
    }

    /// `--sign-only` with an envelope it decodes builds one client and checks
    /// its endpoint once, before the account reads its gate takes.
    #[tokio::test]
    #[serial_test::serial]
    async fn sign_only_of_a_decoded_envelope_checks_the_endpoint_once() {
        let _isolation = zero_config();
        let signer = EnvSigner::new([0x63; 32], "PAY_ONE_CLIENT_SIGN_SK");
        let envelope = unsigned_payment_from(&signer).await;
        let server = crate::test_rpc::ClassicRpc::testnet(&[&signer.g, DEST_G])
            .serve()
            .await;
        let mut args = signed_payment_args(&signer, &server.uri());
        args.sign_only = Some(envelope);

        let (code, built) = crate::test_rpc::clients_built_by(run_with_dependencies(
            &args,
            absent_profile_file,
            || Ok(()),
        ))
        .await;
        let methods = crate::test_rpc::methods(&server).await;

        assert_eq!(code, 0, "{methods:?}");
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
        let _isolation = zero_config();
        let signer = EnvSigner::new([0x64; 32], "PAY_ONE_CLIENT_OPAQUE_SK");
        let server = crate::test_rpc::ClassicRpc::testnet(&[&signer.g, DEST_G])
            .serve()
            .await;
        let mut args = signed_payment_args(&signer, &server.uri());
        args.sign_only = Some(build_envelope_b64(
            &signer.g,
            Operation {
                source_account: None,
                body: OperationBody::CreateAccount(CreateAccountOp {
                    destination: g_to_account_id(DEST_G),
                    starting_balance: 10_000_000,
                }),
            },
        ));

        let (code, built) = crate::test_rpc::clients_built_by(run_with_dependencies(
            &args,
            absent_profile_file,
            || Ok(()),
        ))
        .await;

        assert_eq!(code, 0, "the opaque envelope is signed");
        assert_eq!(
            built, 0,
            "no client for an envelope the gate reads nothing for"
        );
        assert!(
            crate::test_rpc::methods(&server).await.is_empty(),
            "an opaque envelope is signed without any request"
        );
    }

    /// The base64 testnet transfer of one stroop of `asset` from the G account
    /// of key `[1; 32]` to the C contract of key `[2; 32]`.
    fn contract_transfer_b64(asset: stellar_agent_core::approval::IntentAsset) -> String {
        use stellar_xdr::WriteXdr as _;
        let context = stellar_agent_core::sac_payment::SacPaymentContext::new(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            asset,
        )
        .unwrap();
        stellar_xdr::TransactionEnvelope::Tx(stellar_agent_core::approval::fixtures::sac_transfer(
            &context,
        ))
        .to_xdr_base64(stellar_xdr::Limits::none())
        .unwrap()
    }

    /// Every stage refuses a C recipient with its fixed code before the
    /// keyring, any client, or any request. A staged transfer is a payment,
    /// never an opaque envelope: it refuses under the opaque allowance an
    /// unclassifiable envelope signs under. An invalid asset keeps its code,
    /// and mainnet refusals precede the contract refusal as they precede a G.
    #[tokio::test]
    #[serial_test::serial]
    async fn contract_recipients_refuse_on_every_cli_stage() {
        use crate::test_rpc::{ClassicRpc, last_rendered, methods};
        use stellar_agent_core::approval::IntentAsset;
        const UNAVAILABLE: &str = "validation.contract_payment_unavailable";
        let _isolation = zero_config();
        let signer = EnvSigner::new([0x65; 32], "PAY_CONTRACT_RECIPIENT_SK");
        let server = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
        let contract = format!("{}", stellar_strkey::Contract([2; 32]));
        let issuer = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        let usd = IntentAsset::Issued {
            code: "USD".to_owned(),
            issuer: issuer.to_string(),
        };
        let keyring = std::cell::Cell::new(0);
        let run = async |args: PayArgs| {
            let (code, built) = crate::test_rpc::clients_built_by(run_with_dependencies(
                &args,
                absent_profile_file,
                || {
                    keyring.set(keyring.get() + 1);
                    Ok(())
                },
            ))
            .await;
            let rendered = last_rendered();
            assert_eq!(
                (code, built),
                (1, 0),
                "one refusal and no client: {rendered}"
            );
            rendered["error"]["code"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        };
        let request = |change: &dyn Fn(&mut PayArgs)| {
            let mut args = signed_payment_args(&signer, &server.uri());
            args.destination = contract.clone();
            change(&mut args);
            args
        };
        /// A case name, its change to the request, and the expected code.
        type Case<'a> = (&'a str, &'a dyn Fn(&mut PayArgs), &'a str);
        const MEMO: &str = "validation.contract_payment_memo_unsupported";
        let cases: [Case<'_>; 12] = [
            ("full", &|_| {}, UNAVAILABLE),
            ("build", &|a| a.build_only = true, UNAVAILABLE),
            (
                "text memo",
                &|a| a.memo_text = Some("note".to_owned()),
                MEMO,
            ),
            ("id memo", &|a| a.memo_id = Some(1), MEMO),
            (
                "hash memo",
                &|a| a.memo_hash_hex = Some("ab".repeat(32)),
                MEMO,
            ),
            (
                "return memo",
                &|a| {
                    a.build_only = true;
                    a.memo_return_hex = Some("cd".repeat(32));
                },
                MEMO,
            ),
            (
                "asset",
                &|a| a.asset = "USD:BAD".to_owned(),
                "validation.asset_invalid",
            ),
            (
                "sign native",
                &|a| a.sign_only = Some(contract_transfer_b64(IntentAsset::Native)),
                UNAVAILABLE,
            ),
            (
                "submit issued",
                &|a| {
                    a.asset = format!("USD:{issuer}");
                    a.amount = "1 USD".to_owned();
                    a.submit_only = Some(contract_transfer_b64(usd.clone()));
                },
                UNAVAILABLE,
            ),
            (
                "sign wrong asset",
                &|a| a.sign_only = Some(contract_transfer_b64(usd.clone())),
                "validation.contract_payment_invalid",
            ),
            (
                "sign G argument",
                &|a| {
                    a.destination = DEST_G.to_owned();
                    a.sign_only = Some(contract_transfer_b64(IntentAsset::Native));
                },
                UNAVAILABLE,
            ),
            (
                "sign unparsed asset",
                &|a| {
                    a.asset = "USD:BAD".to_owned();
                    a.sign_only = Some(contract_transfer_b64(IntentAsset::Native));
                },
                "validation.contract_payment_invalid",
            ),
        ];
        for (case, change, expected) in cases {
            assert_eq!(run(request(change)).await, expected, "{case}");
            assert_eq!(keyring.get(), 0, "{case} refuses before the keyring");
        }
        assert!(methods(&server).await.is_empty(), "no request");

        for stage in [&(|_: &mut PayArgs| {}) as &dyn Fn(&mut PayArgs), &|a| {
            a.sign_only = Some(contract_transfer_b64(IntentAsset::Native))
        }] {
            let mainnet = |destination: &str| {
                request(&|a: &mut PayArgs| {
                    a.network = Some(TargetNetwork::Mainnet);
                    a.destination = destination.to_owned();
                    stage(a);
                })
            };
            let g_code = run(mainnet(DEST_G)).await;
            assert_eq!(run(mainnet(&contract)).await, g_code, "mainnet precedence");
            assert_ne!(g_code, UNAVAILABLE);
        }
    }

    /// `--submit-only` builds one client: the endpoint check is its first
    /// request, the reconcile and the gate reads follow, and the send goes
    /// through it. The submit layer checks it again before the send.
    #[tokio::test]
    #[serial_test::serial]
    async fn submit_only_checks_the_endpoint_first_and_sends_through_one_client() {
        let _isolation = zero_config();
        let envelope = stellar_agent_test_support::SignedTestEnvelope::for_source([0x61; 32]);
        let server =
            crate::test_rpc::ClassicRpc::testnet(&[envelope.source(), envelope.destination()])
                .serve()
                .await;
        let mut args = minimal_args();
        args.source = Some(envelope.source().to_owned());
        args.destination = envelope.destination().to_owned();
        args.rpc_url = Some(server.uri());
        args.submit_only = Some(envelope.envelope_xdr().to_owned());

        let (code, built) = crate::test_rpc::clients_built_by(run_with_dependencies(
            &args,
            absent_profile_file,
            || Ok(()),
        ))
        .await;
        let methods = crate::test_rpc::methods(&server).await;

        assert_eq!(code, 0, "{methods:?}");
        assert_eq!(built, 1, "one client reads and sends");
        assert_eq!(methods.first().map(String::as_str), Some("getNetwork"));
        assert_eq!(crate::test_rpc::network_checks(&methods), 2, "{methods:?}");
        assert!(
            methods.iter().any(|m| m == "sendTransaction"),
            "{methods:?}"
        );
    }

    // ── Cross-check witness of the full pipeline ──────────────────────────────

    mod witness_full {
        use super::*;
        use crate::test_rpc::{
            ClassicRpc, account_key, account_xdr, assert_pending_row_carries_witness, audit_rows,
            fail_read_of, last_rendered, memo_required_xdr, methods, profile_name_for, sent,
            signers_resolved_by, thresholds, trustline_xdr, witness_profile,
        };

        /// The issuer of the credit asset the credit cases send.
        pub(super) const ISSUER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

        /// One full-pipeline run against `primary` and `oracle`.
        pub(super) struct Run {
            pub(super) code: i32,
            pub(super) envelope: serde_json::Value,
            pub(super) signers: usize,
        }

        pub(super) async fn run_stage(args: &PayArgs, profile: &Profile) -> Run {
            crate::common::render::take_rendered_for_test();
            let (code, signers) = signers_resolved_by(run_loaded(
                args,
                &crate::common::resolve_profile_name(args.profile.as_deref()),
                profile,
                ProfileOrigin::Persisted,
                || Ok(()),
            ))
            .await;
            Run {
                code,
                envelope: last_rendered(),
                signers,
            }
        }

        /// Asserts a refusal with `code` before any signing key was loaded and
        /// before anything was sent.
        pub(super) async fn assert_refused(run: &Run, code: &str, primary: &MockServer) {
            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.envelope["error"]["code"], code, "{}", run.envelope);
            assert_eq!(run.signers, 0, "the refusal precedes the signer");
            assert!(!sent(primary).await, "nothing is sent");
        }

        /// A memo-less 1 XLM payment from `signer` to `DEST_G`, under the
        /// profile named for `signer`.
        pub(super) fn args(signer: &EnvSigner, primary: &MockServer) -> PayArgs {
            let mut args = signed_payment_args(signer, &primary.uri());
            args.profile = Some(profile_name_for(signer));
            args
        }

        /// The witness profile named for `signer`.
        pub(super) fn profile_for(
            signer: &EnvSigner,
            primary: &MockServer,
            oracle: Option<&MockServer>,
            audit: &tempfile::TempDir,
        ) -> Profile {
            witness_profile(
                &profile_name_for(signer),
                &primary.uri(),
                oracle.map(MockServer::uri).as_deref(),
                audit.path(),
            )
        }

        fn credit(args: &mut PayArgs) {
            args.asset = format!("USD:{ISSUER}");
            args.amount = "5 USD".to_owned();
        }

        /// The source's USD trustline as the primary reports it.
        fn source_trustline(
            signer: &EnvSigner,
            balance: i64,
            limit: i64,
            flags: u32,
        ) -> (String, String) {
            trustline_xdr(&signer.g, "USD", ISSUER, balance, limit, flags)
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_witness_passes_and_rows_carry_it() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x71; 32], "PAY_WITNESS_FULL_PASS_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);

            let run = run_stage(&args(&signer, &primary), &profile).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let view = &run.envelope["data"]["cross_check"];
            assert_eq!(view["status"], "passed", "{}", run.envelope);
            assert_eq!(view["provider"], oracle.uri());
            assert_eq!(view["ledger"], 1001);
            assert_eq!(methods(&oracle).await, ["getNetwork", "getLedgerEntries"]);
            assert!(sent(&primary).await);
            assert_pending_row_carries_witness(&profile, &oracle.uri());
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_source_disagreement_refuses_before_the_signer() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x72; 32], "PAY_WITNESS_FULL_DIVERGE_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle = ClassicRpc::testnet(&[DEST_G])
                .with_entry(account_key(&signer.g), account_xdr(&signer.g, 999, 0, ""))
                .serve()
                .await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);

            let run = run_stage(&args(&signer, &primary), &profile).await;

            assert_refused(&run, "simulation.divergence", &primary).await;
            assert!(audit_rows(&profile, "value_action_pending").is_empty());
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_without_oracle_skips_on_testnet() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x73; 32], "PAY_WITNESS_FULL_SKIP_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let profile = profile_for(&signer, &primary, None, &audit);

            let run = run_stage(&args(&signer, &primary), &profile).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(
                run.envelope["data"]["cross_check"],
                serde_json::json!({"status": "skipped", "reason": "oracle_not_configured"})
            );
            let pending = audit_rows(&profile, "value_action_pending");
            assert_eq!(pending.len(), 1);
            assert!(pending[0].get("witness").is_none(), "{}", pending[0]);
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_oracle_identity_refusal_is_witness_unavailable() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x74; 32], "PAY_WITNESS_FULL_IDENTITY_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle_rpc = ClassicRpc::testnet(&[&signer.g, DEST_G]);
            oracle_rpc.report("Test SDF Future Network ; October 2022");
            let oracle = oracle_rpc.serve().await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);

            let run = run_stage(&args(&signer, &primary), &profile).await;

            assert_refused(&run, "network.witness_unavailable", &primary).await;
            assert_eq!(methods(&oracle).await, ["getNetwork"]);
        }

        /// The oracle reports the destination with `home_domain` and `flags`;
        /// the primary reports neither.
        async fn destination_disagreement(
            seed: u8,
            var: &'static str,
            flags: u32,
            domain: &str,
            field: &str,
        ) {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([seed; 32], var);
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle = ClassicRpc::testnet(&[&signer.g])
                .with_entry(account_key(DEST_G), account_xdr(DEST_G, 100, flags, domain))
                .serve()
                .await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);

            let run = run_stage(&args(&signer, &primary), &profile).await;

            assert_refused(&run, "simulation.divergence", &primary).await;
            let message = run.envelope["error"]["message"].as_str().unwrap();
            assert!(
                message.contains(&format!("destination account {field}")),
                "{message}"
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_destination_home_domain_disagreement_refuses() {
            destination_disagreement(
                0x75,
                "PAY_WITNESS_FULL_DOMAIN_SK",
                0,
                "example.org",
                "home domain",
            )
            .await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_destination_flags_disagreement_refuses() {
            destination_disagreement(0x76, "PAY_WITNESS_FULL_FLAGS_SK", 1, "", "flags").await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_memo_flag_disagreement_is_rpc_divergence() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x77; 32], "PAY_WITNESS_FULL_MEMO_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let (memo_key, memo_entry) = memo_required_xdr(DEST_G);
            let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G])
                .with_entry(memo_key, memo_entry)
                .serve()
                .await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);

            let run = run_stage(&args(&signer, &primary), &profile).await;

            assert_refused(&run, "network.rpc_divergence", &primary).await;
        }

        /// The primary and the oracle report the source's USD trustline with
        /// different `(balance, limit, flags)`.
        async fn trustline_disagreement(
            seed: u8,
            var: &'static str,
            oracle_state: (i64, i64, u32),
            field: &str,
        ) {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([seed; 32], var);
            let (key, entry) = source_trustline(&signer, 500_000_000, 10_000_000_000, 1);
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G])
                .with_entry(key, entry)
                .serve()
                .await;
            let (key, entry) =
                source_trustline(&signer, oracle_state.0, oracle_state.1, oracle_state.2);
            let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G])
                .with_entry(key, entry)
                .serve()
                .await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);
            let mut args = args(&signer, &primary);
            credit(&mut args);

            let run = run_stage(&args, &profile).await;

            assert_refused(&run, "simulation.divergence", &primary).await;
            let message = run.envelope["error"]["message"].as_str().unwrap();
            assert!(
                message.contains(&format!("source trustline {field}")),
                "{message}"
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_source_trustline_balance_disagreement_refuses() {
            trustline_disagreement(
                0x78,
                "PAY_WITNESS_FULL_TL_BALANCE_SK",
                (500_000_001, 10_000_000_000, 1),
                "balance",
            )
            .await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_source_trustline_limit_disagreement_refuses() {
            trustline_disagreement(
                0x79,
                "PAY_WITNESS_FULL_TL_LIMIT_SK",
                (500_000_000, 9_000_000_000, 1),
                "limit",
            )
            .await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn full_source_trustline_flags_disagreement_refuses() {
            trustline_disagreement(
                0x7a,
                "PAY_WITNESS_FULL_TL_FLAGS_SK",
                (500_000_000, 10_000_000_000, 0),
                "flags",
            )
            .await;
        }

        /// A payment with a memo is witnessed by value alone: the send leg in
        /// USD reaches the USD threshold and needs the witness, and one base
        /// unit less needs none.
        #[tokio::test]
        #[serial_test::serial]
        async fn full_witness_values_the_send_leg() {
            for (amount, expected, var) in [
                ("5 USD", "passed", "PAY_WITNESS_FULL_VALUE_AT_SK"),
                (
                    "4.9999999 USD",
                    "not_required",
                    "PAY_WITNESS_FULL_VALUE_BELOW_SK",
                ),
            ] {
                let _isolation = zero_config();
                let audit = tempfile::tempdir().unwrap();
                let signer = EnvSigner::new([0x7b; 32], var);
                let (key, entry) = source_trustline(&signer, 500_000_000, 10_000_000_000, 1);
                let primary = ClassicRpc::testnet(&[&signer.g, DEST_G])
                    .with_entry(key.clone(), entry.clone())
                    .serve()
                    .await;
                let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G])
                    .with_entry(key, entry)
                    .serve()
                    .await;
                let mut profile = profile_for(&signer, &primary, Some(&oracle), &audit);
                profile.cross_check_thresholds = thresholds(&format!("USD:{ISSUER}"), 50_000_000);
                let mut args = args(&signer, &primary);
                credit(&mut args);
                args.amount = amount.to_owned();
                args.memo_text = Some("invoice".to_owned());

                let run = run_stage(&args, &profile).await;

                assert_eq!(run.code, 0, "{amount}: {}", run.envelope);
                assert_eq!(
                    run.envelope["data"]["cross_check"]["status"], expected,
                    "{amount}: {}",
                    run.envelope
                );
                let oracle_methods = methods(&oracle).await;
                if expected == "passed" {
                    assert_eq!(oracle_methods, ["getNetwork", "getLedgerEntries"]);
                } else {
                    assert!(oracle_methods.is_empty(), "{oracle_methods:?}");
                }
            }
        }

        /// A fee above the cap refuses before the oracle is asked and before
        /// the signer, with the command-default text when no fee is given.
        #[tokio::test]
        #[serial_test::serial]
        async fn full_fee_above_cap_refuses_before_the_witness() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x7c; 32], "PAY_WITNESS_FULL_CAP_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let mut profile = profile_for(&signer, &primary, Some(&oracle), &audit);
            profile.classic_max_fee_per_op_stroops = Some(50);

            let run = run_stage(&args(&signer, &primary), &profile).await;

            assert_refused(&run, "fees.percentile_exceeds_cap", &primary).await;
            assert_eq!(
                run.envelope["error"]["message"],
                "the default per-operation fee 100 stroops exceeds the profile cap of 50 \
                 stroops; pass an explicit fee within the cap or raise \
                 classic_max_fee_per_op_stroops"
            );
            assert!(
                methods(&oracle).await.is_empty(),
                "the cap precedes the witness"
            );
        }

        /// An explicit fee above the cap states the fee check.
        #[tokio::test]
        #[serial_test::serial]
        async fn full_explicit_fee_above_cap_states_the_fee_check() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x7d; 32], "PAY_WITNESS_FULL_CAP_EXPLICIT_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let mut profile = profile_for(&signer, &primary, None, &audit);
            profile.classic_max_fee_per_op_stroops = Some(150);
            let mut args = args(&signer, &primary);
            args.fee = Some("200".to_owned());

            let run = run_stage(&args, &profile).await;

            assert_refused(&run, "fees.percentile_exceeds_cap", &primary).await;
            assert_eq!(
                run.envelope["error"]["message"],
                "--fee must be a per-operation stroop amount within \
                 classic_max_fee_per_op_stroops; lower --fee or raise \
                 classic_max_fee_per_op_stroops."
            );
        }

        /// A destination read that fails refuses with the read's own code: the
        /// destination is not taken for absent and compared with the oracle.
        #[tokio::test]
        #[serial_test::serial]
        async fn full_destination_read_error_refuses_with_its_code() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x7e; 32], "PAY_WITNESS_FULL_READ_ERROR_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            fail_read_of(&primary, &account_key(DEST_G)).await;
            let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);

            let run = run_stage(&args(&signer, &primary), &profile).await;

            assert_refused(&run, "network.rpc_unreachable", &primary).await;
            assert!(methods(&oracle).await.is_empty());
        }

        /// `--build-only` neither asks the oracle nor reports a cross-check,
        /// and an auto-selected fee above the cap names its percentile.
        #[tokio::test]
        #[serial_test::serial]
        async fn build_only_makes_no_oracle_request() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x7f; 32], "PAY_WITNESS_BUILD_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let mut profile = profile_for(&signer, &primary, Some(&oracle), &audit);
            let mut args = args(&signer, &primary);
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
            args.fee = Some("auto".to_owned());
            let run = run_stage(&args, &profile).await;
            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.envelope["error"]["code"], "fees.percentile_exceeds_cap");
            assert!(
                run.envelope["error"]["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("auto-selected per-operation fee 100 stroops (percentile p95)"),
                "{}",
                run.envelope
            );
            assert!(methods(&oracle).await.is_empty());
        }
    }

    // ── Cross-check witness of the staged stages ──────────────────────────────

    mod witness_staged {
        use super::witness_full::{ISSUER, Run, args, assert_refused, profile_for, run_stage};
        use super::*;
        use crate::test_rpc::{
            ClassicRpc, account_key, account_xdr, assert_pending_row_carries_witness, fail_read_of,
            memo_required_xdr, methods, sent, thresholds, trustline_xdr,
        };
        use stellar_xdr::{
            AccountId as XdrAccountId, AlphaNum4, Asset as XdrAsset, AssetCode4, Hash, Limits,
            Memo, MuxedAccount as XdrMuxed, MuxedAccountMed25519, Operation as XdrOperation,
            OperationBody as XdrBody, PathPaymentStrictReceiveOp, PathPaymentStrictSendOp,
            PaymentOp as XdrPaymentOp, Preconditions as XdrPreconditions, PublicKey as XdrPk,
            SequenceNumber as XdrSeq, Transaction as XdrTransaction,
            TransactionEnvelope as XdrEnvelope, TransactionExt as XdrTxExt,
            TransactionV1Envelope as XdrV1, Uint256 as XdrUint256, VecM as XdrVecM, WriteXdr,
        };

        fn key_bytes(g: &str) -> [u8; 32] {
            stellar_strkey::ed25519::PublicKey::from_string(g)
                .unwrap()
                .0
        }

        pub(super) fn plain(g: &str) -> XdrMuxed {
            XdrMuxed::Ed25519(XdrUint256(key_bytes(g)))
        }

        pub(super) fn muxed(g: &str) -> XdrMuxed {
            XdrMuxed::MuxedEd25519(MuxedAccountMed25519 {
                id: 7,
                ed25519: XdrUint256(key_bytes(g)),
            })
        }

        fn usd() -> XdrAsset {
            XdrAsset::CreditAlphanum4(AlphaNum4 {
                asset_code: AssetCode4(*b"USD\0"),
                issuer: XdrAccountId(XdrPk::PublicKeyTypeEd25519(XdrUint256(key_bytes(ISSUER)))),
            })
        }

        fn payment(destination: XdrMuxed, asset: XdrAsset, amount: i64) -> XdrBody {
            XdrBody::Payment(XdrPaymentOp {
                destination,
                asset,
                amount,
            })
        }

        /// A single-operation v1 envelope from `source`.
        pub(super) fn envelope(source: XdrMuxed, body: XdrBody, memo: Memo, fee: u32) -> String {
            XdrEnvelope::Tx(XdrV1 {
                tx: XdrTransaction {
                    source_account: source,
                    fee,
                    seq_num: XdrSeq(101),
                    cond: XdrPreconditions::None,
                    memo,
                    operations: vec![XdrOperation {
                        source_account: None,
                        body,
                    }]
                    .try_into()
                    .unwrap(),
                    ext: XdrTxExt::V0,
                },
                signatures: XdrVecM::default(),
            })
            .to_xdr_base64(Limits::none())
            .unwrap()
        }

        /// A memo-less 1 XLM payment from the signer to `DEST_G`.
        fn native_envelope(signer: &EnvSigner) -> String {
            envelope(
                plain(&signer.g),
                payment(plain(DEST_G), XdrAsset::Native, 10_000_000),
                Memo::None,
                100,
            )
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
            signer: &EnvSigner,
            primary: &MockServer,
            profile: &Profile,
            xdr: String,
        ) -> Run {
            let mut args = args(signer, primary);
            args.sign_only = Some(xdr);
            run_stage(&args, profile).await
        }

        async fn submit_only(
            signer: &EnvSigner,
            primary: &MockServer,
            profile: &Profile,
            xdr: String,
        ) -> Run {
            let mut args = args(signer, primary);
            args.secret_env = None;
            args.submit_only = Some(xdr);
            run_stage(&args, profile).await
        }

        /// The base64 ledger keys of every `getLedgerEntries` `server` received.
        async fn requested_keys(server: &MockServer) -> Vec<String> {
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter_map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).ok())
                .filter(|body| body["method"] == "getLedgerEntries")
                .flat_map(|body| {
                    body["params"]["keys"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|k| k.as_str().map(str::to_owned))
                })
                .collect()
        }

        // ── --sign-only ──

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_witness_passes_and_reports_it() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x81; 32], "PAY_WITNESS_SIGN_PASS_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);

            let run = sign_only(&signer, &primary, &profile, native_envelope(&signer)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(run.signers, 1);
            let view = &run.envelope["data"]["cross_check"];
            assert_eq!(view["status"], "passed", "{}", run.envelope);
            assert_eq!(view["provider"], oracle.uri());
            assert_eq!(methods(&oracle).await, ["getNetwork", "getLedgerEntries"]);
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_source_disagreement_refuses_before_signing() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x82; 32], "PAY_WITNESS_SIGN_DIVERGE_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle = ClassicRpc::testnet(&[DEST_G])
                .with_entry(account_key(&signer.g), account_xdr(&signer.g, 999, 0, ""))
                .serve()
                .await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);

            let run = sign_only(&signer, &primary, &profile, native_envelope(&signer)).await;

            assert_refused(&run, "simulation.divergence", &primary).await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_without_oracle_skips_on_testnet() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x83; 32], "PAY_WITNESS_SIGN_SKIP_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let profile = profile_for(&signer, &primary, None, &audit);

            let run = sign_only(&signer, &primary, &profile, native_envelope(&signer)).await;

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
            let signer = EnvSigner::new([0x84; 32], "PAY_WITNESS_SIGN_CONSTRUCTION_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let profile =
                witness_profile_with_oracle_url(&signer, &primary, "ftp://oracle.example", &audit);

            let run = sign_only(&signer, &primary, &profile, native_envelope(&signer)).await;

            assert_refused(&run, "network.witness_unavailable", &primary).await;
        }

        /// A profile whose oracle URL the client cannot be built for.
        fn witness_profile_with_oracle_url(
            signer: &EnvSigner,
            primary: &MockServer,
            oracle: &str,
            audit: &tempfile::TempDir,
        ) -> Profile {
            let mut profile = profile_for(signer, primary, None, audit);
            profile.oracle_provider_url = Some(url::Url::parse(oracle).unwrap());
            profile
        }

        async fn sign_only_disagreement(
            seed: u8,
            var: &'static str,
            credit: bool,
            oracle_rpc: impl FnOnce(&str) -> ClassicRpc,
            code: &str,
            message: Option<&str>,
        ) {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([seed; 32], var);
            let (tl_key, tl_entry) =
                trustline_xdr(&signer.g, "USD", ISSUER, 500_000_000, 10_000_000_000, 1);
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G])
                .with_entry(tl_key, tl_entry)
                .serve()
                .await;
            let oracle = oracle_rpc(&signer.g).serve().await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);
            let asset = if credit { usd() } else { XdrAsset::Native };
            let xdr = envelope(
                plain(&signer.g),
                payment(plain(DEST_G), asset, 10_000_000),
                Memo::None,
                100,
            );

            let run = sign_only(&signer, &primary, &profile, xdr).await;

            assert_refused(&run, code, &primary).await;
            if let Some(expected) = message {
                let text = run.envelope["error"]["message"].as_str().unwrap();
                assert!(text.contains(expected), "{text}");
            }
        }

        fn oracle_trustline(source: &str, balance: i64, limit: i64, flags: u32) -> ClassicRpc {
            let (key, entry) = trustline_xdr(source, "USD", ISSUER, balance, limit, flags);
            ClassicRpc::testnet(&[source, DEST_G]).with_entry(key, entry)
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_destination_home_domain_disagreement_refuses() {
            sign_only_disagreement(
                0x85,
                "PAY_WITNESS_SIGN_DOMAIN_SK",
                false,
                |g| {
                    ClassicRpc::testnet(&[g]).with_entry(
                        account_key(DEST_G),
                        account_xdr(DEST_G, 100, 0, "example.org"),
                    )
                },
                "simulation.divergence",
                Some("destination account home domain"),
            )
            .await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_destination_flags_disagreement_refuses() {
            sign_only_disagreement(
                0x86,
                "PAY_WITNESS_SIGN_FLAGS_SK",
                false,
                |g| {
                    ClassicRpc::testnet(&[g])
                        .with_entry(account_key(DEST_G), account_xdr(DEST_G, 100, 1, ""))
                },
                "simulation.divergence",
                Some("destination account flags"),
            )
            .await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_memo_flag_disagreement_is_rpc_divergence() {
            sign_only_disagreement(
                0x87,
                "PAY_WITNESS_SIGN_MEMO_SK",
                false,
                |g| {
                    let (key, entry) = memo_required_xdr(DEST_G);
                    ClassicRpc::testnet(&[g, DEST_G]).with_entry(key, entry)
                },
                "network.rpc_divergence",
                None,
            )
            .await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_source_trustline_balance_disagreement_refuses() {
            sign_only_disagreement(
                0x88,
                "PAY_WITNESS_SIGN_TL_BALANCE_SK",
                true,
                |g| oracle_trustline(g, 500_000_001, 10_000_000_000, 1),
                "simulation.divergence",
                Some("source trustline balance"),
            )
            .await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_source_trustline_limit_disagreement_refuses() {
            sign_only_disagreement(
                0x89,
                "PAY_WITNESS_SIGN_TL_LIMIT_SK",
                true,
                |g| oracle_trustline(g, 500_000_000, 9_000_000_000, 1),
                "simulation.divergence",
                Some("source trustline limit"),
            )
            .await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_source_trustline_flags_disagreement_refuses() {
            sign_only_disagreement(
                0x8a,
                "PAY_WITNESS_SIGN_TL_FLAGS_SK",
                true,
                |g| oracle_trustline(g, 500_000_000, 10_000_000_000, 0),
                "simulation.divergence",
                Some("source trustline flags"),
            )
            .await;
        }

        /// A staged path payment with a memo is witnessed on its send leg:
        /// the USD debit reaches the USD threshold, while the receive leg is
        /// one XLM, far below the native floor. One base unit below the USD
        /// threshold needs no witness.
        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_witness_values_the_send_leg() {
            let receive = |send_max: i64| {
                XdrBody::PathPaymentStrictReceive(PathPaymentStrictReceiveOp {
                    send_asset: usd(),
                    send_max,
                    destination: plain(DEST_G),
                    dest_asset: XdrAsset::Native,
                    dest_amount: 10_000_000,
                    path: XdrVecM::default(),
                })
            };
            let send = |send_amount: i64| {
                XdrBody::PathPaymentStrictSend(PathPaymentStrictSendOp {
                    send_asset: usd(),
                    send_amount,
                    destination: plain(DEST_G),
                    dest_asset: XdrAsset::Native,
                    dest_min: 10_000_000,
                    path: XdrVecM::default(),
                })
            };
            for (body, expected, var) in [
                (
                    receive(50_000_000),
                    "passed",
                    "PAY_WITNESS_SIGN_VALUE_RECEIVE_SK",
                ),
                (send(50_000_000), "passed", "PAY_WITNESS_SIGN_VALUE_SEND_SK"),
                (
                    receive(49_999_999),
                    "not_required",
                    "PAY_WITNESS_SIGN_VALUE_BELOW_SK",
                ),
            ] {
                let _isolation = zero_config();
                let audit = tempfile::tempdir().unwrap();
                let signer = EnvSigner::new([0x8b; 32], var);
                let (key, entry) =
                    trustline_xdr(&signer.g, "USD", ISSUER, 500_000_000, 10_000_000_000, 1);
                let primary = ClassicRpc::testnet(&[&signer.g, DEST_G])
                    .with_entry(key.clone(), entry.clone())
                    .serve()
                    .await;
                let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G])
                    .with_entry(key, entry)
                    .serve()
                    .await;
                let mut profile = profile_for(&signer, &primary, Some(&oracle), &audit);
                profile.cross_check_thresholds = thresholds(&format!("USD:{ISSUER}"), 50_000_000);
                let text: stellar_xdr::StringM<28> = b"invoice".to_vec().try_into().unwrap();
                let xdr = envelope(plain(&signer.g), body, Memo::Text(text), 100);

                let run = sign_only(&signer, &primary, &profile, xdr).await;

                assert_eq!(run.code, 0, "{var}: {}", run.envelope);
                assert_eq!(
                    run.envelope["data"]["cross_check"]["status"], expected,
                    "{var}: {}",
                    run.envelope
                );
                let oracle_methods = methods(&oracle).await;
                if expected == "passed" {
                    assert_eq!(oracle_methods, ["getNetwork", "getLedgerEntries"]);
                } else {
                    assert!(oracle_methods.is_empty(), "{var}: {oracle_methods:?}");
                }
            }
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_fee_above_cap_refuses_before_the_witness() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x8c; 32], "PAY_WITNESS_SIGN_CAP_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let mut profile = profile_for(&signer, &primary, Some(&oracle), &audit);
            profile.classic_max_fee_per_op_stroops = Some(400);
            let xdr = envelope(
                plain(&signer.g),
                payment(plain(DEST_G), XdrAsset::Native, 10_000_000),
                Memo::None,
                500,
            );

            let run = sign_only(&signer, &primary, &profile, xdr).await;

            assert_refused(&run, "fees.percentile_exceeds_cap", &primary).await;
            assert_eq!(
                run.envelope["error"]["message"],
                "the envelope's per-operation fee 500 stroops exceeds the profile cap of 400 \
                 stroops; prepare the transaction again with a fee within the cap"
            );
            assert!(methods(&oracle).await.is_empty());
        }

        /// Only a memo-less envelope paying a plain G destination reads the
        /// destination's SEP-29 flag; a text, id, hash, or return memo, and a
        /// muxed destination, read nothing.
        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_reads_sep29_only_for_a_memo_less_g_destination() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x8d; 32], "PAY_WITNESS_SIGN_MEMO_KINDS_SK");
            let setup = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let profile = profile_for(&signer, &setup, None, &audit);
            let (memo_key, _) = memo_required_xdr(DEST_G);
            let text: stellar_xdr::StringM<28> = b"memo".to_vec().try_into().unwrap();
            for (label, destination, memo, reads) in [
                ("none", plain(DEST_G), Memo::None, true),
                ("text", plain(DEST_G), Memo::Text(text), false),
                ("id", plain(DEST_G), Memo::Id(9), false),
                ("hash", plain(DEST_G), Memo::Hash(Hash([1; 32])), false),
                ("return", plain(DEST_G), Memo::Return(Hash([2; 32])), false),
                ("none, muxed destination", muxed(DEST_G), Memo::None, false),
            ] {
                let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
                let xdr = envelope(
                    plain(&signer.g),
                    payment(destination, XdrAsset::Native, 10_000_000),
                    memo,
                    100,
                );

                let run = sign_only(&signer, &primary, &profile, xdr).await;

                assert_eq!(run.code, 0, "{label}: {}", run.envelope);
                assert_eq!(
                    requested_keys(&primary).await.contains(&memo_key),
                    reads,
                    "{label}"
                );
            }
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_memo_required_refuses_before_signing() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x8e; 32], "PAY_WITNESS_SIGN_MEMO_REQUIRED_SK");
            let (key, entry) = memo_required_xdr(DEST_G);
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G])
                .with_entry(key, entry)
                .serve()
                .await;
            let profile = profile_for(&signer, &primary, None, &audit);

            let run = sign_only(&signer, &primary, &profile, native_envelope(&signer)).await;

            assert_refused(&run, "validation.memo_required", &primary).await;
        }

        /// A muxed source and a muxed destination are witnessed on their G
        /// accounts.
        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_muxed_accounts_witness_on_the_g_accounts() {
            for (label, source_muxed, var) in [
                ("muxed source", true, "PAY_WITNESS_SIGN_MUXED_SOURCE_SK"),
                ("muxed destination", false, "PAY_WITNESS_SIGN_MUXED_DEST_SK"),
            ] {
                let _isolation = zero_config();
                let audit = tempfile::tempdir().unwrap();
                let signer = EnvSigner::new([0x8f; 32], var);
                let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
                let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
                let profile = profile_for(&signer, &primary, Some(&oracle), &audit);
                // The muxed destination carries its memo in the muxed id, so
                // its payment is witnessed by value: 2000 XLM reaches the
                // native floor.
                let xdr = if source_muxed {
                    envelope(
                        muxed(&signer.g),
                        payment(plain(DEST_G), XdrAsset::Native, 10_000_000),
                        Memo::None,
                        100,
                    )
                } else {
                    envelope(
                        plain(&signer.g),
                        payment(muxed(DEST_G), XdrAsset::Native, 20_000_000_000),
                        Memo::None,
                        100,
                    )
                };

                let run = sign_only(&signer, &primary, &profile, xdr).await;

                assert_eq!(run.code, 0, "{label}: {}", run.envelope);
                assert_eq!(
                    run.envelope["data"]["cross_check"]["status"], "passed",
                    "{label}: {}",
                    run.envelope
                );
                let keys = requested_keys(&oracle).await;
                assert!(keys.contains(&account_key(&signer.g)), "{label}");
                assert!(keys.contains(&account_key(DEST_G)), "{label}");
            }
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn sign_only_destination_read_error_refuses_with_its_code() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x90; 32], "PAY_WITNESS_SIGN_READ_ERROR_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            fail_read_of(&primary, &account_key(DEST_G)).await;
            let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);

            let run = sign_only(&signer, &primary, &profile, native_envelope(&signer)).await;

            assert_refused(&run, "network.rpc_unreachable", &primary).await;
            assert!(methods(&oracle).await.is_empty());
        }

        // ── --submit-only ──

        #[tokio::test]
        #[serial_test::serial]
        async fn submit_only_witness_passes_and_rows_carry_it() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x91; 32], "PAY_WITNESS_SUBMIT_PASS_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);
            let xdr = signed(&native_envelope(&signer), [0x91; 32]).await;

            let run = submit_only(&signer, &primary, &profile, xdr).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(run.envelope["data"]["cross_check"]["status"], "passed");
            assert_eq!(
                run.envelope["data"]["cross_check"]["provider"],
                oracle.uri()
            );
            assert!(sent(&primary).await);
            assert_pending_row_carries_witness(&profile, &oracle.uri());
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn submit_only_source_disagreement_refuses_before_the_send() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x92; 32], "PAY_WITNESS_SUBMIT_DIVERGE_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle = ClassicRpc::testnet(&[DEST_G])
                .with_entry(account_key(&signer.g), account_xdr(&signer.g, 999, 0, ""))
                .serve()
                .await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);
            let xdr = signed(&native_envelope(&signer), [0x92; 32]).await;

            let run = submit_only(&signer, &primary, &profile, xdr).await;

            assert_refused(&run, "simulation.divergence", &primary).await;
            assert!(crate::test_rpc::audit_rows(&profile, "value_action_pending").is_empty());
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn submit_only_without_oracle_skips_on_testnet() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x93; 32], "PAY_WITNESS_SUBMIT_SKIP_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let profile = profile_for(&signer, &primary, None, &audit);
            let xdr = signed(&native_envelope(&signer), [0x93; 32]).await;

            let run = submit_only(&signer, &primary, &profile, xdr).await;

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
            let signer = EnvSigner::new([0x94; 32], "PAY_WITNESS_SUBMIT_IDENTITY_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle_rpc = ClassicRpc::testnet(&[&signer.g, DEST_G]);
            oracle_rpc.report("Test SDF Future Network ; October 2022");
            let oracle = oracle_rpc.serve().await;
            let profile = profile_for(&signer, &primary, Some(&oracle), &audit);
            let xdr = signed(&native_envelope(&signer), [0x94; 32]).await;

            let run = submit_only(&signer, &primary, &profile, xdr).await;

            assert_refused(&run, "network.witness_unavailable", &primary).await;
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn submit_only_fee_above_cap_refuses_before_the_witness() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x95; 32], "PAY_WITNESS_SUBMIT_CAP_SK");
            let primary = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let oracle = ClassicRpc::testnet(&[&signer.g, DEST_G]).serve().await;
            let mut profile = profile_for(&signer, &primary, Some(&oracle), &audit);
            profile.classic_max_fee_per_op_stroops = Some(400);
            let unsigned = envelope(
                plain(&signer.g),
                payment(plain(DEST_G), XdrAsset::Native, 10_000_000),
                Memo::None,
                500,
            );
            let xdr = signed(&unsigned, [0x95; 32]).await;

            let run = submit_only(&signer, &primary, &profile, xdr).await;

            assert_refused(&run, "fees.percentile_exceeds_cap", &primary).await;
            assert!(
                run.envelope["error"]["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("the envelope's per-operation fee 500 stroops"),
                "{}",
                run.envelope
            );
            assert!(methods(&oracle).await.is_empty());
        }
    }
    #[tokio::test]
    #[serial_test::serial]
    async fn policy_rollback_keeps_generic_cli_code_and_specific_detail() {
        use stellar_agent_core::{
            policy::{
                pin::{self, Pin, PinScope},
                state_lock::WindowStoreLock,
                v1::{
                    canonical::canonical_bytes,
                    signature::{digest, sign},
                },
            },
            profile::schema::{
                KeyringEntryRef, default_policy_dir, default_policy_window_state_path_for,
            },
        };
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let profile = Profile::builder_testnet_named("operator", "s", "a", "n", "a").build();
        let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let key = owner.verifying_key().to_bytes();
        let coordinate = KeyringEntryRef::default_owner_key("operator");
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(&stellar_strkey::ed25519::PublicKey(key).to_string())
            .unwrap();
        let raw = "version = 2\nscope = \"profile:operator\"\nsequence = 1\n[[rules]]\n\
            match = {tool = \"stellar_pay_commit\", chain = \"*\"}\ncriteria = []\n\
            decision = \"allow\"\n";
        let signature = sign(&digest(&canonical_bytes(raw).unwrap()), &owner);
        let policies = default_policy_dir().unwrap();
        std::fs::create_dir_all(&policies).unwrap();
        std::fs::write(
            policies.join("operator.toml"),
            format!(
                "{raw}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(key),
                stellar_agent_core::hex::encode(&signature)
            ),
        )
        .unwrap();
        let window = default_policy_window_state_path_for("operator");
        std::fs::create_dir_all(window.parent().unwrap()).unwrap();
        let lock =
            WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id).unwrap();
        pin::write_for_test(
            &lock,
            &PinScope::for_profile(&window, &profile),
            &Pin::new(2, [0; 32], key).unwrap(),
        )
        .unwrap();
        drop(lock);
        crate::common::render::take_rendered_for_test();
        let result = evaluate_staged_pay_policy(
            None,
            &NetworkContext::from_profile(&profile),
            &minimal_args(),
            "unused",
            &profile,
            "operator",
        )
        .await;
        assert!(matches!(result, Err(1)));
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0]["error"]["code"], "policy.engine_unavailable");
        assert!(
            rendered[0]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("policy.sequence_rollback")
        );
    }

    /// Owner tests for muxed payment destinations at the CLI surface. Each
    /// owner test uses its own destination key.
    mod muxed_destination {
        use super::witness_full::{ISSUER, Run, args, assert_refused, profile_for, run_stage};
        use super::*;
        use crate::test_rpc::{
            ClassicRpc, account_key, account_xdr, fail_read_of, memo_required_xdr, methods, sent,
            trustline_xdr,
        };
        use stellar_xdr::{
            Limits, MuxedAccount as XdrMuxed, MuxedAccountMed25519, OperationBody, PaymentOp,
            ReadXdr, TransactionEnvelope, Uint256,
        };

        fn g(key: [u8; 32]) -> String {
            format!("{}", stellar_strkey::ed25519::PublicKey(key))
        }

        fn m(key: [u8; 32], id: u64) -> String {
            format!(
                "{}",
                stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }
            )
        }

        /// G, M0 and M17 of `key`, with the XDR each must emit.
        fn forms(key: [u8; 32]) -> [(String, XdrMuxed); 3] {
            let muxed = |id| {
                XdrMuxed::MuxedEd25519(MuxedAccountMed25519 {
                    id,
                    ed25519: Uint256(key),
                })
            };
            [
                (g(key), XdrMuxed::Ed25519(Uint256(key))),
                (m(key, 0), muxed(0)),
                (m(key, 17), muxed(17)),
            ]
        }

        fn payment_of(envelope: &str) -> PaymentOp {
            let TransactionEnvelope::Tx(envelope) =
                TransactionEnvelope::from_xdr_base64(envelope, Limits::none()).unwrap()
            else {
                panic!("a v1 envelope");
            };
            let OperationBody::Payment(payment) = envelope.tx.operations[0].body.clone() else {
                panic!("a payment");
            };
            payment
        }

        /// The payment the endpoint was asked to send.
        async fn sent_payment(server: &MockServer) -> PaymentOp {
            let sends: Vec<serde_json::Value> = server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter_map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).ok())
                .filter(|body| body["method"] == "sendTransaction")
                .collect();
            assert_eq!(sends.len(), 1, "one send");
            payment_of(sends[0]["params"]["transaction"].as_str().unwrap())
        }

        /// Every ledger key `server` was asked to read.
        async fn read_keys(server: &MockServer) -> Vec<String> {
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter_map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).ok())
                .filter(|body| body["method"] == "getLedgerEntries")
                .flat_map(|body| {
                    body["params"]["keys"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|k| k.as_str().map(str::to_owned))
                })
                .collect()
        }

        /// A primary and an oracle that both report the signer, the
        /// destination base when `base` is set, and the signer's USD trustline.
        async fn endpoints(signer: &EnvSigner, base: Option<&str>) -> (MockServer, MockServer) {
            let accounts: Vec<&str> = std::iter::once(signer.g.as_str()).chain(base).collect();
            let (key, entry) = trustline_xdr(&signer.g, "USD", ISSUER, 500_000_000, i64::MAX, 1);
            let primary = ClassicRpc::testnet(&accounts)
                .with_entry(key.clone(), entry.clone())
                .serve()
                .await;
            let oracle = ClassicRpc::testnet(&accounts)
                .with_entry(key, entry)
                .serve()
                .await;
            (primary, oracle)
        }

        /// The test's one witnessing profile, re-pointed at `primary` and
        /// `oracle`. The profile is built once per test, because building it
        /// rotates the profile's audit key.
        fn witnessing(
            profile: &Profile,
            primary: &MockServer,
            oracle: &MockServer,
            _audit: &tempfile::TempDir,
        ) -> Profile {
            let mut profile = profile.clone();
            profile.rpc_url = primary.uri();
            profile.oracle_provider_url = Some(url::Url::parse(&oracle.uri()).unwrap());
            profile
        }

        /// A profile that witnesses every USD payment; native payments of
        /// [`to`] reach the native floor.
        async fn witness_profile_once(signer: &EnvSigner, audit: &tempfile::TempDir) -> Profile {
            let placeholder = ClassicRpc::testnet(&[&signer.g]).serve().await;
            let mut profile = profile_for(signer, &placeholder, Some(&placeholder), audit);
            let usd = stellar_agent_core::asset_id::CanonicalAsset::parse_threshold_key(&format!(
                "USD:{ISSUER}"
            ))
            .unwrap();
            profile.cross_check_thresholds =
                stellar_agent_core::cross_check::CrossCheckThresholds::new(
                    [(usd, 1)].into_iter().collect(),
                )
                .unwrap();
            profile
        }

        fn to(
            signer: &EnvSigner,
            primary: &MockServer,
            destination: &str,
            issued: bool,
        ) -> PayArgs {
            let mut args = args(signer, primary);
            args.destination = destination.to_owned();
            args.amount = "2000 XLM".to_owned();
            if issued {
                args.asset = format!("USD:{ISSUER}");
                args.amount = "5 USD".to_owned();
            }
            args
        }

        fn assert_passed(run: &Run, label: &str) {
            assert_eq!(run.code, 0, "{label}: {}", run.envelope);
            assert_eq!(
                run.envelope["data"]["cross_check"]["status"], "passed",
                "{label}: {}",
                run.envelope
            );
        }

        /// CLI payment works. Build-only, the full pipeline, sign-only
        /// and submit-only pay G, M0 and M17 in native and issued assets; the
        /// decoded XDR keeps the key and ID and the witness passes on the base.
        #[tokio::test]
        #[serial_test::serial]
        async fn cli_muxed_payment_pipeline() {
            let key = [0xA5; 32];
            let base = g(key);
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x5C; 32], "PAY_MUXED_PIPELINE_SK");
            let once = witness_profile_once(&signer, &audit).await;
            for issued in [false, true] {
                for (destination, emitted) in forms(key) {
                    let label = format!("{destination} issued={issued}");

                    // Build-only emits the destination unchanged.
                    let (primary, oracle) = endpoints(&signer, Some(&base)).await;
                    let profile = witnessing(&once, &primary, &oracle, &audit);
                    let mut build = to(&signer, &primary, &destination, issued);
                    build.build_only = true;
                    build.secret_env = None;
                    let built = run_stage(&build, &profile).await;
                    assert_eq!(built.code, 0, "{label}: {}", built.envelope);
                    let unsigned = built.envelope["data"]["envelope_xdr"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    assert_eq!(payment_of(&unsigned).destination, emitted, "{label}");

                    // The full pipeline sends its own amount, so its bytes
                    // differ from the staged flow's, and witnesses the base.
                    let (primary, oracle) = endpoints(&signer, Some(&base)).await;
                    let profile = witnessing(&once, &primary, &oracle, &audit);
                    let mut full = to(&signer, &primary, &destination, issued);
                    full.amount = if issued { "6 USD" } else { "2001 XLM" }.to_owned();
                    let full = run_stage(&full, &profile).await;
                    assert_passed(&full, &label);
                    assert_eq!(sent_payment(&primary).await.destination, emitted, "{label}");
                    assert!(read_keys(&oracle).await.contains(&account_key(&base)));

                    // Sign-only signs the built bytes; submit-only sends them.
                    let (primary, oracle) = endpoints(&signer, Some(&base)).await;
                    let profile = witnessing(&once, &primary, &oracle, &audit);
                    let mut sign = to(&signer, &primary, &destination, issued);
                    sign.sign_only = Some(unsigned.clone());
                    let signed = run_stage(&sign, &profile).await;
                    assert_passed(&signed, &label);
                    let signed_xdr = signed.envelope["data"]["envelope_xdr"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    assert_eq!(payment_of(&signed_xdr).destination, emitted, "{label}");
                    assert!(read_keys(&oracle).await.contains(&account_key(&base)));

                    let (primary, oracle) = endpoints(&signer, Some(&base)).await;
                    let profile = witnessing(&once, &primary, &oracle, &audit);
                    let mut submit = to(&signer, &primary, &destination, issued);
                    submit.secret_env = None;
                    submit.submit_only = Some(signed_xdr);
                    let submitted = run_stage(&submit, &profile).await;
                    assert_passed(&submitted, &label);
                    assert_eq!(sent_payment(&primary).await.destination, emitted, "{label}");
                }
            }
        }

        /// The G base of `[7; 32]`, its M0, and its maximum-ID M address.
        pub(super) const G7: &str = "GADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOZPI";
        pub(super) const M7_ZERO: &str =
            "MADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOAAAAAAAAAAAACMWM";
        pub(super) const M7_MAX: &str =
            "MADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP77777777777754MA";
        /// Another G account, which a staged run names as its caller text.
        pub(super) const G8: &str = "GAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEARIHQ";

        /// Asserts a successful result whose single `destination` is
        /// `destination`, with its table line.
        pub(super) fn assert_result_destination(envelope: &serde_json::Value, destination: &str) {
            let data = &envelope["data"];
            assert_eq!(data["destination"], destination, "{envelope}");
            assert!(data.get("destinations").is_none(), "{envelope}");
            let result: PayResult = serde_json::from_value(data.clone()).unwrap();
            assert_eq!(
                destination_lines(&result.destinations),
                [format!("Destination: {destination}")]
            );
        }

        /// Build, sign, submit, and full results carry the complete G, M0,
        /// and maximum-ID destination decoded from the envelope each stage
        /// outputs, signs, or sends. The staged runs name another account as
        /// their caller destination; the results carry the envelope's.
        #[tokio::test]
        #[serial_test::serial]
        async fn pay_results_carry_the_complete_destination() {
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x5B; 32], "PAY_RESULT_DESTINATION_SK");
            let once = witness_profile_once(&signer, &audit).await;
            for (index, destination) in [G7, M7_ZERO, M7_MAX].into_iter().enumerate() {
                let (primary, oracle) = endpoints(&signer, Some(G7)).await;
                let profile = witnessing(&once, &primary, &oracle, &audit);
                let mut build = to(&signer, &primary, destination, false);
                build.build_only = true;
                build.secret_env = None;
                let built = run_stage(&build, &profile).await;
                assert_eq!(built.code, 0, "{destination}: {}", built.envelope);
                assert_eq!(built.envelope["data"]["stage"], "build");
                assert_result_destination(&built.envelope, destination);
                let unsigned = built.envelope["data"]["envelope_xdr"]
                    .as_str()
                    .unwrap()
                    .to_owned();

                let (primary, oracle) = endpoints(&signer, Some(G7)).await;
                let profile = witnessing(&once, &primary, &oracle, &audit);
                let mut full = to(&signer, &primary, destination, false);
                full.amount = format!("{} XLM", 2001 + index);
                let full = run_stage(&full, &profile).await;
                assert_passed(&full, destination);
                assert_eq!(full.envelope["data"]["stage"], "build+sign+submit");
                assert_result_destination(&full.envelope, destination);

                let (primary, oracle) = endpoints(&signer, Some(G7)).await;
                let profile = witnessing(&once, &primary, &oracle, &audit);
                let mut sign = to(&signer, &primary, G8, false);
                sign.sign_only = Some(unsigned);
                let signed = run_stage(&sign, &profile).await;
                assert_passed(&signed, destination);
                assert_eq!(signed.envelope["data"]["stage"], "sign");
                assert_result_destination(&signed.envelope, destination);
                let signed_xdr = signed.envelope["data"]["envelope_xdr"]
                    .as_str()
                    .unwrap()
                    .to_owned();

                let (primary, oracle) = endpoints(&signer, Some(G7)).await;
                let profile = witnessing(&once, &primary, &oracle, &audit);
                let mut submit = to(&signer, &primary, G8, false);
                submit.secret_env = None;
                submit.submit_only = Some(signed_xdr);
                let submitted = run_stage(&submit, &profile).await;
                assert_passed(&submitted, destination);
                assert_eq!(submitted.envelope["data"]["stage"], "submit");
                assert_result_destination(&submitted.envelope, destination);
            }
        }

        /// Destination reads use the base. The full pipeline
        /// reads the G base of M0 and M17 on the primary and the oracle,
        /// takes an absent base for absent, and refuses another failed read.
        #[tokio::test]
        #[serial_test::serial]
        async fn muxed_destination_reads() {
            let key = [0xA7; 32];
            let base = g(key);
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x5D; 32], "PAY_MUXED_READS_SK");
            let once = witness_profile_once(&signer, &audit).await;
            for destination in [m(key, 0), m(key, 17)] {
                for exists in [true, false] {
                    let (primary, oracle) =
                        endpoints(&signer, exists.then_some(base.as_str())).await;
                    let profile = witnessing(&once, &primary, &oracle, &audit);
                    let mut args = to(&signer, &primary, &destination, false);
                    // Each send needs its own bytes in the shared receipt store.
                    args.amount = if exists { "2000 XLM" } else { "2001 XLM" }.to_owned();
                    let run = run_stage(&args, &profile).await;
                    assert_passed(&run, &format!("{destination} exists={exists}"));
                    for server in [&primary, &oracle] {
                        assert!(read_keys(server).await.contains(&account_key(&base)));
                    }
                }
                let (primary, oracle) = endpoints(&signer, Some(&base)).await;
                fail_read_of(&primary, &account_key(&base)).await;
                let profile = witnessing(&once, &primary, &oracle, &audit);
                let run = run_stage(&to(&signer, &primary, &destination, false), &profile).await;
                assert_refused(&run, "network.rpc_unreachable", &primary).await;
            }
        }

        /// Only SEP-29 is skipped. M0 and M17 without a memo
        /// read no data entry though their base sets the flag; the G base
        /// without a memo refuses and with a memo pays.
        #[tokio::test]
        #[serial_test::serial]
        async fn muxed_sep29_exception() {
            let key = [0xA8; 32];
            let base = g(key);
            let (data_key, data_entry) = memo_required_xdr(&base);
            let serve = |signer: &EnvSigner| {
                ClassicRpc::testnet(&[&signer.g, &base])
                    .with_entry(data_key.clone(), data_entry.clone())
            };
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x5E; 32], "PAY_MUXED_SEP29_SK");
            let once = witness_profile_once(&signer, &audit).await;
            for destination in [m(key, 0), m(key, 17)] {
                let primary = serve(&signer).serve().await;
                let oracle = serve(&signer).serve().await;
                let profile = witnessing(&once, &primary, &oracle, &audit);
                let run = run_stage(&to(&signer, &primary, &destination, false), &profile).await;
                assert_passed(&run, &destination);
                for server in [&primary, &oracle] {
                    assert!(
                        !read_keys(server).await.contains(&data_key),
                        "{destination}"
                    );
                }
            }
            let primary = serve(&signer).serve().await;
            let oracle = serve(&signer).serve().await;
            let profile = witnessing(&once, &primary, &oracle, &audit);
            let run = run_stage(&to(&signer, &primary, &base, false), &profile).await;
            assert_refused(&run, "validation.memo_required", &primary).await;
            let mut with_memo = to(&signer, &primary, &base, false);
            with_memo.memo_id = Some(7);
            assert_passed(&run_stage(&with_memo, &profile).await, "G with a memo");
        }

        /// Safety gates stay. An oracle that disagrees on the
        /// destination base, a primary serving another network, an oracle
        /// that cannot be identified and a fee above the cap refuse M0 and
        /// M17 with the code G gets, before the signer and the send.
        #[tokio::test]
        #[serial_test::serial]
        async fn muxed_destination_safety_parity() {
            let key = [0xB0; 32];
            let base = g(key);
            let mut codes = Vec::new();
            let _isolation = zero_config();
            let audit = tempfile::tempdir().unwrap();
            let signer = EnvSigner::new([0x5F; 32], "PAY_MUXED_SAFETY_SK");
            let once = witness_profile_once(&signer, &audit).await;
            for (destination, _) in forms(key) {
                let mut seen: Vec<String> = Vec::new();
                let refused = |run: &Run| {
                    assert_eq!(run.code, 1, "{}", run.envelope);
                    assert_eq!(run.signers, 0, "the refusal precedes the signer");
                    run.envelope["error"]["code"].as_str().unwrap().to_owned()
                };

                // The oracle reports another home domain on the base.
                let primary = ClassicRpc::testnet(&[&signer.g, &base]).serve().await;
                let oracle = ClassicRpc::testnet(&[&signer.g])
                    .with_entry(
                        account_key(&base),
                        account_xdr(&base, 100, 0, "example.org"),
                    )
                    .serve()
                    .await;
                let profile = witnessing(&once, &primary, &oracle, &audit);
                let run = run_stage(&to(&signer, &primary, &destination, false), &profile).await;
                seen.push(refused(&run));
                assert!(!sent(&primary).await);

                // The primary serves another network.
                let rpc = ClassicRpc::testnet(&[&signer.g, &base]);
                rpc.report("Test SDF Future Network ; October 2022");
                let primary = rpc.serve().await;
                let oracle = ClassicRpc::testnet(&[&signer.g, &base]).serve().await;
                let profile = witnessing(&once, &primary, &oracle, &audit);
                let run = run_stage(&to(&signer, &primary, &destination, false), &profile).await;
                seen.push(refused(&run));
                assert!(!sent(&primary).await);

                // The oracle cannot be identified.
                let primary = ClassicRpc::testnet(&[&signer.g, &base]).serve().await;
                let rpc = ClassicRpc::testnet(&[&signer.g, &base]);
                rpc.report("Test SDF Future Network ; October 2022");
                let oracle = rpc.serve().await;
                let profile = witnessing(&once, &primary, &oracle, &audit);
                let run = run_stage(&to(&signer, &primary, &destination, false), &profile).await;
                seen.push(refused(&run));
                assert_eq!(methods(&oracle).await, ["getNetwork"]);

                // A fee above the profile cap.
                let primary = ClassicRpc::testnet(&[&signer.g, &base]).serve().await;
                let oracle = ClassicRpc::testnet(&[&signer.g, &base]).serve().await;
                let mut profile = witnessing(&once, &primary, &oracle, &audit);
                profile.classic_max_fee_per_op_stroops = Some(100);
                let mut expensive = to(&signer, &primary, &destination, false);
                expensive.fee = Some("5000".to_owned());
                let run = run_stage(&expensive, &profile).await;
                seen.push(refused(&run));
                assert!(!sent(&primary).await);
                codes.push(seen);
            }
            assert_eq!(
                codes[0],
                [
                    "simulation.divergence",
                    "network.endpoint_network_mismatch",
                    "network.witness_unavailable",
                    "fees.percentile_exceeds_cap",
                ],
                "the G refusals"
            );
            assert_eq!(codes[0], codes[1], "M0 refuses as G does");
            assert_eq!(codes[0], codes[2], "M17 refuses as G does");
        }
    }

    /// The mainnet pipeline over the fixture's stored profile, ceremony and
    /// routed endpoints.
    #[cfg(feature = "mainnet-write")]
    pub(crate) mod mainnet_full {
        use super::*;
        use std::rc::Rc;
        use std::sync::Arc;

        use serde_json::{Value, json};
        use stellar_agent_core::error::{ApprovalFailure, AuthError, WalletStateError};
        use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
        use stellar_agent_test_support::WarningCapture;
        use stellar_agent_test_support::signed_envelope::{
            get_network_result, send_transaction_hash_hex,
        };
        use stellar_agent_test_support::xdr_fixtures::{
            account_entry_xdr_with_seq, account_ledger_key_xdr,
        };

        use crate::common::mainnet_presence::driver;
        use crate::common::mainnet_write::{
            bound_recorders_on_this_thread, submission_kinds_on_this_thread,
        };
        use crate::common::mainnet_write_fixture::{
            AGENT_SEED, AGENT_VAR, CLOCK_LEAD_MS, DESTINATION, ISSUER, MainnetFixture, Spec,
            assert_no_invalidation, balance_floor, install_ledger_double, minimum_reserve,
            open_authorizations_of, pay_rule, pay_rule_capped, refusal_warnings,
        };
        use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
        use crate::test_rpc::{ACCOUNT_SEQUENCE, ClassicRpc, last_rendered};

        /// The native balance the mocked endpoints report for every account.
        const BALANCE: i64 = 100_000_000_000;
        /// The protocol reserve of an account without subentries.
        const RESERVE: i64 = 10_000_000;
        /// The amount of [`mainnet_args`]: 1 XLM.
        const AMOUNT: i64 = 10_000_000;

        /// A 1 XLM payment from the agent to the allowlisted destination on
        /// the fixture's profile, with no signer flag: a mainnet profile
        /// signs with the enrolled seed in the keyring.
        pub(crate) fn mainnet_args(fixture: &MainnetFixture) -> PayArgs {
            let mut args = minimal_args();
            args.profile = Some(fixture.name.to_owned());
            args.network = None;
            args.rpc_url = None;
            args.source = Some(fixture.agent.g.clone());
            args.destination = DESTINATION.to_owned();
            args.amount = "1 XLM".to_owned();
            args.business_id = Some(crate::common::business_entry::fresh_business_id());
            args
        }

        /// [`mainnet_args`] with a memo, so no witness is in play below the
        /// threshold.
        fn memo_args(fixture: &MainnetFixture) -> PayArgs {
            let mut args = mainnet_args(fixture);
            args.memo_text = Some("invoice 7".to_owned());
            args
        }

        /// Takes and returns the primary-observation guidance lines emitted on this thread.
        fn take_observation_guidance_on_this_thread() -> Vec<String> {
            crate::common::mainnet_write::OBSERVATION_GUIDANCE
                .with(|recorded| std::mem::take(&mut *recorded.borrow_mut()))
        }

        /// Helper asserting that a pair-conflict refusal carries only the blocking
        /// owner's transaction hash and recovery guidance, with no losing hash,
        /// envelope hash, or losing-operation retry bound.
        fn assert_owner_only_pair_refusal(
            envelope: &Value,
            owner_tx_hash: &str,
            forbidden_substrings: &[&str],
        ) {
            assert_eq!(
                envelope["error"]["code"], "submission.tx_already_submitted",
                "{envelope}"
            );
            assert_eq!(
                envelope["error"]["details"]["tx_hash"], owner_tx_hash,
                "{envelope}"
            );
            assert!(
                envelope["error"]["details"].get("envelope_hash").is_none(),
                "pair refusal must omit losing envelope_hash: {envelope}"
            );
            assert!(
                envelope["error"]["details"]
                    .get("earliest_retry_ms")
                    .is_none()
                    && envelope["error"]["details"]["recovery"]
                        .get("earliest_retry_ms")
                        .is_none(),
                "pair refusal must not derive earliest_retry_ms from losing B: {envelope}"
            );
            assert_eq!(
                envelope["error"]["details"]["recovery"]["retry_time_unavailable"], "MissingBound",
                "pair refusal must report MissingBound rather than B's max_time: {envelope}"
            );
            let serialized = envelope.to_string();
            assert!(
                serialized.contains("tx status") || serialized.contains("reconcile"),
                "pair refusal must keep recovery guidance: {envelope}"
            );
            for forbidden in forbidden_substrings {
                assert!(
                    !serialized.contains(forbidden),
                    "pair refusal leaked losing value {forbidden}: {envelope}"
                );
            }
        }

        #[tokio::test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn cli_primary_success_keeps_receipt_unresolved() {
            use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
            use stellar_agent_network::policy_state::PersistedWindowStore;
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            for (label, verdict, omit_ledger) in [
                ("pay-primary-policy", "allow", false),
                ("pay-primary-approval", "require_approval", false),
                ("pay-primary-absent-ledger", "allow", true),
            ] {
                let primary = if omit_ledger {
                    ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]).with_script(
                        |method, _, body| {
                            (method == "getTransaction").then(|| {
                                json!({
                                    "status": "SUCCESS",
                                    "txHash": body["params"]["hash"],
                                    "latestLedger": 1006,
                                    "oldestLedger": 1
                                })
                            })
                        },
                    )
                } else {
                    ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER])
                };
                let oracle = ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]).with_script(
                    |method, _, body| {
                        (method == "getTransaction").then(|| {
                            json!({
                                "status": "NOT_FOUND",
                                "txHash": body["params"]["hash"],
                                "latestLedger": 2000,
                                "oldestLedger": 1
                            })
                        })
                    },
                );
                let fixture = Spec::new(label)
                    .primary(primary)
                    .oracle(oracle)
                    .rules(vec![
                        pay_rule(verdict, ""),
                        "[[rules]]\nmatch = { tool = \"stellar_transaction_status\", chain = \"stellar:mainnet\" }\ncriteria = []\ndecision = \"allow\"\n".to_owned(),
                    ])
                    .build()
                    .await;
                let args = memo_args(&fixture);
                take_observation_guidance_on_this_thread();
                let result = run(&fixture, &args).await;
                assert_eq!(result.code, 0, "{label}: {}", result.envelope);
                assert_eq!(result.envelope["ok"], true, "{label}: {}", result.envelope);
                let tx_hash = result.envelope["data"]["tx_hash"]
                    .as_str()
                    .expect("tx_hash")
                    .to_owned();
                let guidance = take_observation_guidance_on_this_thread();
                assert_eq!(
                    guidance,
                    vec![format!(
                        "Primary endpoint reported SUCCESS for {tx_hash}. The mainnet receipt remains unresolved until checked recovery. Inspect it with stellar-agent tx status {tx_hash}."
                    )],
                    "{label}: CLI must emit primary-observation guidance naming tx status"
                );
                if omit_ledger {
                    assert_eq!(
                        result.envelope["data"]["ledger"], 0,
                        "{label}: {}",
                        result.envelope
                    );
                }
                assert!(
                    result.envelope["data"].get("checked_finality").is_none(),
                    "{label}: must preserve existing wire response shape"
                );
                let sent = fixture.sent_envelopes().await;
                assert_eq!(sent.len(), 1, "{label}");
                fixture.assert_signed_by_agent(&sent[0]);

                // Reopen receipt and window stores independently.
                let receipts = ReceiptStore::open(fixture.name).unwrap().all().unwrap();
                assert_eq!(receipts.len(), 1, "{label}");
                let receipt = &receipts[0];
                assert_eq!(
                    receipt.status,
                    ReceiptStatus::Pending,
                    "{label}: primary success is not a checked outcome"
                );
                assert_eq!(receipt.ledger, None, "{label}");
                assert!(receipt.submitted, "{label}");
                assert_eq!(receipt.source, agent, "{label}");
                assert_eq!(receipt.sequence, ACCOUNT_SEQUENCE + 1, "{label}");
                assert_eq!(receipt.tx_hash, tx_hash, "{label}");
                assert!(receipt.unsigned_envelope_sha256.is_some(), "{label}");
                assert_eq!(
                    receipt.signed_envelope_sha256.as_deref(),
                    Some(receipt.envelope_hash.as_str()),
                    "{label}"
                );
                if verdict == "require_approval" {
                    assert!(receipt.approval_nonce.is_some(), "{label}");
                }
                let reopened_window = PersistedWindowStore::for_profile(fixture.name);
                let pending = reopened_window
                    .pending_reservations(&fixture.profile())
                    .unwrap();
                assert!(
                    pending.iter().any(|h| h.tx_hash == tx_hash),
                    "{label}: charged accounting must remain held: {pending:?}"
                );
                let body = fixture.window_body();
                assert_eq!(
                    body["operations"]["records"][0]["state"], "sent_outcome_unknown",
                    "{label}: {body}"
                );
                assert!(
                    body["operations"]["records"][0]["attempts"][0]["decision"].is_null(),
                    "{label}: no checked decision before paired recovery"
                );
                // tx status before due time reports UNKNOWN with no final ledger.
                crate::common::render::take_rendered_for_test();
                let status_rc =
                    crate::commands::tx::status::run(&crate::commands::tx::status::StatusArgs {
                        tx_hash: Some(tx_hash.clone()),
                        business_id: None,
                        profile: Some(fixture.name.to_owned()),
                        output: OutputFormat::Json,
                        retry_recovery: false,
                    })
                    .await;
                let status_env = last_rendered();
                assert_eq!(status_rc, 0, "{label}: {status_env}");
                assert_eq!(
                    status_env["data"]["chain_status"], "UNKNOWN",
                    "{label}: {status_env}"
                );
                assert!(
                    status_env["data"]["ledger"].is_null(),
                    "{label}: {status_env}"
                );
            }
        }

        #[tokio::test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn cli_unresolved_pair_refuses_before_signing() {
            use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let primary = ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]);
            let oracle = ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]).with_script(
                |method, _, body| {
                    (method == "getTransaction").then(|| {
                        json!({
                            "status": "NOT_FOUND",
                            "txHash": body["params"]["hash"],
                            "latestLedger": 2000,
                            "oldestLedger": 1
                        })
                    })
                },
            );
            let fixture = Spec::new("pay-unresolved-pair")
                .primary(primary.clone())
                .oracle(oracle)
                .rules(vec![pay_rule("allow", "")])
                .build()
                .await;
            let base_ms = now() + CLOCK_LEAD_MS;
            let clock = stellar_agent_network::clock::set_now_ms_for_test(base_ms);
            let first = run(&fixture, &memo_args(&fixture)).await;
            assert_eq!(first.code, 0, "{}", first.envelope);
            let a_tx_hash = first.envelope["data"]["tx_hash"]
                .as_str()
                .unwrap()
                .to_owned();
            // Keep primary reading stale sequence S so B targets the same S+1.
            primary.advance_sequence(&agent, -1);
            // Advance clock so B builds with a distinct max_time.
            clock.set(base_ms + 5_000);
            let receipts_before = ReceiptStore::open(fixture.name).unwrap().all().unwrap();
            assert_eq!(receipts_before.len(), 1);
            assert_eq!(receipts_before[0].status, ReceiptStatus::Pending);
            let signers_before = signer_resolutions_on_this_thread();

            let mut second = memo_args(&fixture);
            second.memo_text = Some("invoice 8".into());
            let b_bid = second.business_id.clone().unwrap();
            let result = run(&fixture, &second).await;
            assert_eq!(result.code, 1, "{}", result.envelope);
            assert_owner_only_pair_refusal(&result.envelope, &a_tx_hash, &[&b_bid]);
            assert_eq!(
                signer_resolutions_on_this_thread(),
                signers_before,
                "pair refusal must precede signer resolution"
            );
            assert_eq!(fixture.sent_envelopes().await.len(), 1, "zero B sends");

            // Reopen stores: A intact, B has no receipt or exposed attempt.
            let receipts_after = ReceiptStore::open(fixture.name).unwrap().all().unwrap();
            assert_eq!(receipts_after, receipts_before);
            let window = fixture.window_body();
            let ops = window["operations"]["records"].as_array().unwrap();
            let op_a = ops
                .iter()
                .find(|r| r["state"] == "sent_outcome_unknown")
                .expect("A intact");
            assert_eq!(op_a["attempts"].as_array().unwrap().len(), 1);
            assert!(
                open_authorizations_of(fixture.name, base_ms + 5_000).is_empty(),
                "no leaked open authorization after refusal"
            );
            if let Some(op_b) = ops.iter().find(|r| r["business_id"] == b_bid) {
                assert!(
                    op_b.get("attempts")
                        .and_then(|v| v.as_array())
                        .is_none_or(|a| a.is_empty()),
                    "B must have no exposed attempt: {op_b}"
                );
            }
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn cli_primary_success_sequence_counterexample() {
            use std::sync::{
                Arc, Mutex,
                atomic::{AtomicU64, Ordering},
            };
            use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
            use stellar_agent_network::policy_state::PersistedWindowStore;
            // Pin both the mainnet authorization clock and the thread-local wall
            // clock together while holding Tokio time still, so slow hosts cannot
            // let `policy_now_ms()` or `operational_check` drift past the fixed
            // mainnet clock or expire runtime deadlines.
            struct PinnedClock {
                mainnet: stellar_agent_network::clock::TestClockGuard,
                wall_ms: Arc<AtomicU64>,
                _wall: stellar_agent_core::timefmt::test_clock::Guard,
                tokio_hold: Option<stellar_agent_test_support::timing::ClockHold>,
            }
            impl PinnedClock {
                fn new(now_ms: u64) -> Self {
                    let mainnet = stellar_agent_network::clock::set_now_ms_for_test(now_ms);
                    let wall_ms = Arc::new(AtomicU64::new(now_ms));
                    let read_ms = Arc::clone(&wall_ms);
                    let wall = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                        stellar_agent_core::timefmt::MockClock::new(move || {
                            Ok(read_ms.load(Ordering::SeqCst))
                        }),
                    ));
                    tokio::time::pause();
                    let tokio_hold = Some(stellar_agent_test_support::timing::ClockHold::new());
                    Self {
                        mainnet,
                        wall_ms,
                        _wall: wall,
                        tokio_hold,
                    }
                }
                fn set(&self, now_ms: u64) {
                    self.mainnet.set(now_ms);
                    self.wall_ms.store(now_ms, Ordering::SeqCst);
                }
            }
            impl Drop for PinnedClock {
                fn drop(&mut self) {
                    drop(self.tokio_hold.take());
                    tokio::time::resume();
                }
            }
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);

            let status_rule = "[[rules]]\nmatch = { tool = \"stellar_transaction_status\", chain = \"stellar:mainnet\" }\ncriteria = []\ndecision = \"allow\"\n".to_owned();
            let wallet_secs = || stellar_agent_network::clock::now_ms().unwrap() / 1_000;
            let tx_result_ok = || {
                use stellar_xdr::WriteXdr as _;
                stellar_xdr::TransactionResult {
                    fee_charged: 100,
                    result: stellar_xdr::TransactionResultResult::TxSuccess(Default::default()),
                    ext: stellar_xdr::TransactionResultExt::V0,
                }
                .to_xdr_base64(stellar_xdr::Limits::none())
                .unwrap()
            };

            // Part 1 (Steps 1-6a): full A-to-B counterexample including restart/reopen
            // and Step 6a real agreeing inclusion through tx status at due time.
            {
                let answers: Arc<Mutex<[Option<Value>; 2]>> = Arc::default();
                let make_rpc = |role: usize| {
                    let ans = Arc::clone(&answers);
                    ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER])
                        .with_close_clock(wallet_secs)
                        .with_script(move |method, _, _| {
                            if method == "getTransaction" {
                                ans.lock().unwrap()[role].clone()
                            } else {
                                None
                            }
                        })
                };
                let primary = make_rpc(0);
                let oracle = make_rpc(1);
                // Oracle initially returns NOT_FOUND (nonconfirming).
                answers.lock().unwrap()[1] = Some(json!({
                    "status": "NOT_FOUND",
                    "latestLedger": 2000,
                    "oldestLedger": 1
                }));
                let fixture = Spec::new("pay-counterexample-inc")
                    .primary(primary.clone())
                    .oracle(oracle.clone())
                    .rules(vec![pay_rule("allow", ""), status_rule.clone()])
                    .build()
                    .await;
                let base_ms = now() + CLOCK_LEAD_MS;
                let clock = PinnedClock::new(base_ms);

                // Step 2: submit A at S+1=101; primary reports SUCCESS, oracle nonconfirming.
                let first = run(&fixture, &memo_args(&fixture)).await;
                assert_eq!(first.code, 0, "{}", first.envelope);
                let a_tx_hash = first.envelope["data"]["tx_hash"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let a_envelope = fixture.sent_envelopes().await[0].clone();

                // Step 3: before maxTime, receipt Pending, op SentOutcomeUnknown, charges held.
                let receipts = ReceiptStore::open(fixture.name).unwrap().all().unwrap();
                assert_eq!(receipts.len(), 1);
                assert_eq!(receipts[0].status, ReceiptStatus::Pending);
                assert_eq!(receipts[0].ledger, None);
                let body = fixture.window_body();
                assert_eq!(
                    body["operations"]["records"][0]["state"],
                    "sent_outcome_unknown"
                );
                let a_max_time = body["operations"]["records"][0]["attempts"][0]["exposure"]
                    ["identity"]["classic"]["max_time"]
                    .as_u64()
                    .unwrap();
                assert!(
                    PersistedWindowStore::for_profile(fixture.name)
                        .pending_reservations(&fixture.profile())
                        .unwrap()
                        .iter()
                        .any(|h| h.tx_hash == a_tx_hash)
                );

                // Step 4: both endpoints still report S=100; B targets S+1=101 -> refuses pre-sign.
                primary.advance_sequence(&agent, -1);
                clock.set(base_ms + 5_000);
                let signers_before = signer_resolutions_on_this_thread();
                let mut b_args = memo_args(&fixture);
                b_args.memo_text = Some("invoice-b".into());
                let b_refused = run(&fixture, &b_args).await;
                assert_eq!(b_refused.code, 1, "{}", b_refused.envelope);
                assert_owner_only_pair_refusal(&b_refused.envelope, &a_tx_hash, &[]);
                assert_eq!(signer_resolutions_on_this_thread(), signers_before);
                assert_eq!(fixture.sent_envelopes().await.len(), 1);

                // Step 5: restart/reopen process state -> fresh B2 still refuses pre-sign.
                stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name);
                let mut b2_args = memo_args(&fixture);
                b2_args.memo_text = Some("invoice-b2".into());
                let b2_refused = run(&fixture, &b2_args).await;
                assert_eq!(b2_refused.code, 1, "{}", b2_refused.envelope);
                assert_owner_only_pair_refusal(&b2_refused.envelope, &a_tx_hash, &[]);
                assert_eq!(signer_resolutions_on_this_thread(), signers_before);
                assert_eq!(fixture.sent_envelopes().await.len(), 1);

                // Step 6a: supply real agreeing inclusion through tx status at due time.
                let due_ms = (a_max_time + 6) * 1_000;
                clock.set(due_ms);
                let agreed_body = json!({
                    "status": "SUCCESS",
                    "txHash": a_tx_hash,
                    "ledger": 1005,
                    "createdAt": (a_max_time - 5).to_string(),
                    "envelopeXdr": a_envelope,
                    "resultXdr": tx_result_ok(),
                    "latestLedger": 2000,
                    "oldestLedger": 1,
                });
                *answers.lock().unwrap() = [Some(agreed_body.clone()), Some(agreed_body)];
                crate::common::render::take_rendered_for_test();
                let status_rc =
                    crate::commands::tx::status::run(&crate::commands::tx::status::StatusArgs {
                        tx_hash: Some(a_tx_hash.clone()),
                        business_id: None,
                        profile: Some(fixture.name.to_owned()),
                        output: OutputFormat::Json,
                        retry_recovery: false,
                    })
                    .await;
                let status_env = last_rendered();
                assert_eq!(status_rc, 0, "{status_env}");
                assert_eq!(
                    status_env["data"]["chain_status"], "SUCCESS",
                    "{status_env}"
                );
                assert_eq!(status_env["data"]["ledger"], 1005, "{status_env}");
                let projected = ReceiptStore::open(fixture.name).unwrap().all().unwrap();
                assert_eq!(projected[0].status, ReceiptStatus::Success);
                assert_eq!(projected[0].ledger, Some(1005));
                assert_eq!(
                    fixture.window_body()["operations"]["records"][0]["state"],
                    "succeeded"
                );
                // Fresh independent B now proceeds and signs cleanly.
                clock.set(due_ms + CLOCK_LEAD_MS);
                *answers.lock().unwrap() = [None, None];
                let mut b_ok_args = memo_args(&fixture);
                b_ok_args.memo_text = Some("invoice-after-checked".into());
                let b_ok = run(&fixture, &b_ok_args).await;
                assert_eq!(b_ok.code, 0, "{}", b_ok.envelope);
                assert_eq!(fixture.sent_envelopes().await.len(), 2);
            }

            // Part 2 (Step 6b): separate fixture with real paired post-expiry sequence-only
            // release keeps outcome UNKNOWN & holds unchanged while freeing pair (S+1) for B!
            {
                let mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
                let make_seq_rpc = |role: usize| {
                    let mode = Arc::clone(&mode);
                    let agent_id = agent.clone();
                    ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER])
                        .with_close_clock(wallet_secs)
                        .with_script(move |method, _, body| {
                            let m = mode.load(std::sync::atomic::Ordering::SeqCst);
                            if method == "getTransaction" {
                                if m == 0 && role == 1 {
                                    return Some(json!({
                                        "status": "NOT_FOUND",
                                        "latestLedger": 2000,
                                        "oldestLedger": 1
                                    }));
                                }
                                if m == 1 {
                                    let now_s = wallet_secs();
                                    return Some(json!({
                                        "status": "NOT_FOUND",
                                        "latestLedger": 2000,
                                        "oldestLedger": 1995,
                                        "latestLedgerCloseTime": now_s.to_string(),
                                        "oldestLedgerCloseTime": "1"
                                    }));
                                }
                            }
                            if method == "getLedgers" && m == 1 {
                                let start = body["params"]["startLedger"].as_u64().unwrap_or(2000);
                                let now_s = wallet_secs();
                                return Some(json!({
                                    "latestLedger": 2000,
                                    "oldestLedger": 1,
                                    "latestLedgerCloseTime": now_s.to_string(),
                                    "oldestLedgerCloseTime": 1,
                                    "cursor": start.to_string(),
                                    "ledgers": [{
                                        "hash": "00".repeat(32),
                                        "sequence": start,
                                        "ledgerCloseTime": now_s.to_string(),
                                        "headerXdr": "",
                                        "metadataXdr": ""
                                    }]
                                }));
                            }
                            if method == "getLedgerEntries" && m == 1 {
                                // Account sequence already at 101 so account-sequence
                                // NotIncluded is NOT proved; sequence-only release commits
                                // while outcome stays UNKNOWN and holds remain!
                                let key = account_ledger_key_xdr(&agent_id);
                                return Some(json!({
                                    "entries": [{
                                        "key": key,
                                        "xdr": account_entry_xdr_with_seq(
                                            &agent_id,
                                            BALANCE,
                                            0,
                                            ACCOUNT_SEQUENCE + 1,
                                        ),
                                        "lastModifiedLedgerSeq": 2000
                                    }],
                                    "latestLedger": 2000
                                }));
                            }
                            None
                        })
                };
                let primary = make_seq_rpc(0);
                let oracle = make_seq_rpc(1);
                let fixture = Spec::new("pay-counterexample-seq")
                    .primary(primary.clone())
                    .oracle(oracle)
                    .rules(vec![pay_rule("allow", ""), status_rule])
                    .build()
                    .await;
                let base_ms = now() + CLOCK_LEAD_MS;
                let clock = PinnedClock::new(base_ms);
                let first = run(&fixture, &memo_args(&fixture)).await;
                assert_eq!(first.code, 0, "{}", first.envelope);
                let a_tx_hash = first.envelope["data"]["tx_hash"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let a_max_time = fixture.window_body()["operations"]["records"][0]["attempts"][0]
                    ["exposure"]["identity"]["classic"]["max_time"]
                    .as_u64()
                    .unwrap();
                primary.advance_sequence(&agent, -1);

                // Trigger real paired post-expiry sequence-only release via tx status.
                let recovery_ms = (a_max_time + 20) * 1_000;
                clock.set(recovery_ms);
                mode.store(1, std::sync::atomic::Ordering::SeqCst);
                crate::common::render::take_rendered_for_test();
                let status_rc =
                    crate::commands::tx::status::run(&crate::commands::tx::status::StatusArgs {
                        tx_hash: Some(a_tx_hash.clone()),
                        business_id: None,
                        profile: Some(fixture.name.to_owned()),
                        output: OutputFormat::Json,
                        retry_recovery: false,
                    })
                    .await;
                let status_env = last_rendered();
                assert_eq!(status_rc, 0, "{status_env}");
                assert_eq!(
                    status_env["data"]["chain_status"], "UNKNOWN",
                    "{status_env}"
                );
                assert_eq!(
                    fixture.window_body()["operations"]["records"][0]["state"],
                    "sent_outcome_unknown"
                );
                assert!(
                    PersistedWindowStore::for_profile(fixture.name)
                        .pending_reservations(&fixture.profile())
                        .unwrap()
                        .iter()
                        .any(|h| h.tx_hash == a_tx_hash),
                    "sequence-only release must keep holds unchanged"
                );

                // Restore normal endpoint mode at sequence S=100; fresh independent B at S+1=101 signs & sends!
                clock.set(recovery_ms + CLOCK_LEAD_MS);
                mode.store(2, std::sync::atomic::Ordering::SeqCst);
                let mut b_args = memo_args(&fixture);
                b_args.memo_text = Some("invoice-seq-released".into());
                let b_ok = run(&fixture, &b_args).await;
                assert_eq!(b_ok.code, 0, "{}", b_ok.envelope);
                assert_eq!(fixture.sent_envelopes().await.len(), 2);
            }
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn mainnet_pay_memo_policy_prepare_commit_parity() {
            let fixture = Spec::new("pay-memo-mainnet")
                .rules(vec![pay_rule("allow", &format!(
                    "{{kind = \"memo_binding\", bindings = [{{destination = \"{DESTINATION}\", kind = \"id\", value = \"0\"}}]}},"
                ))])
                .build().await;
            let mut args = mainnet_args(&fixture);
            args.memo_text = Some("0".into());
            let refused = run(&fixture, &args).await;
            assert_refused_before_confirmation(
                &fixture,
                &refused,
                "policy.deny.memo_binding_mismatch",
            )
            .await;
            args.memo_text = None;
            args.memo_id = Some(0);
            args.business_id = Some(crate::common::business_entry::fresh_business_id());
            let allowed = run(&fixture, &args).await;
            assert_eq!(allowed.code, 0, "mainnet memo: {}", allowed.envelope);
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1);
            let facts = stellar_agent_core::envelope_decode::decode_authoritative_args(
                &sent[0],
                "stellar_pay_commit",
            )
            .unwrap();
            assert_eq!(facts["memo_id"], "0");
        }

        /// An enabled mainnet profile refuses a C recipient in full mode with
        /// its fixed code before the keyring, any confirmation, record, or
        /// request, and a memo gets the memo code.
        #[tokio::test]
        #[serial_test::serial]
        async fn mainnet_contract_recipient_refuses_before_the_keyring() {
            let fixture = Spec::new("pay-contract-mainnet")
                .rules(vec![pay_rule("allow", "")])
                .build()
                .await;
            const MEMO: &str = "validation.contract_payment_memo_unsupported";
            for (form, code) in [
                ("none", "validation.contract_payment_unavailable"),
                ("text", MEMO),
                ("id", MEMO),
                ("hash", MEMO),
                ("return", MEMO),
            ] {
                let mut args = mainnet_args(&fixture);
                args.destination = format!("{}", stellar_strkey::Contract([2; 32]));
                match form {
                    "text" => args.memo_text = Some("note".to_owned()),
                    "id" => args.memo_id = Some(4),
                    "hash" => args.memo_hash_hex = Some("ab".repeat(32)),
                    "return" => args.memo_return_hex = Some("cd".repeat(32)),
                    _ => {}
                }
                let refused = run(&fixture, &args).await;
                assert_refused_before_confirmation(&fixture, &refused, code).await;
                assert_eq!(fixture.initializer_calls(), 0, "no keyring access");
            }
        }

        /// One run of the verb: its exit code and the envelope it printed.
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

        pub(crate) async fn run(fixture: &MainnetFixture, args: &PayArgs) -> Run {
            crate::common::render::take_rendered_for_test();
            let code = run_with_dependencies(args, fixture.loader(), fixture.initializer()).await;
            Run {
                code,
                envelope: last_rendered(),
            }
        }

        /// Runs `args` on the fixture and returns the exit code alone, for a
        /// run whose output is not one JSON envelope.
        pub(crate) async fn run_code(fixture: &MainnetFixture, args: &PayArgs) -> i32 {
            run_with_dependencies(args, fixture.loader(), fixture.initializer()).await
        }

        fn now() -> u64 {
            stellar_agent_core::timefmt::now_unix_ms().unwrap()
        }

        /// The authorization clock, which a test may hold fixed.
        fn mainnet_now() -> u64 {
            stellar_agent_network::clock::now_ms().unwrap()
        }

        /// Asserts a refusal with `code` that left no authorization record,
        /// no pending entry and nothing sent.
        async fn assert_refused_before_confirmation(
            fixture: &MainnetFixture,
            run: &Run,
            code: &str,
        ) {
            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.code(), code, "{}", run.envelope);
            assert!(
                fixture.authorization_records().is_empty(),
                "no authorization record"
            );
            assert!(
                fixture.pending_entries().is_empty(),
                "no confirmation entry"
            );
            assert!(fixture.sent_envelopes().await.is_empty(), "nothing is sent");
        }

        /// Asserts a refusal with `code` after the confirmation and before
        /// the mint: the withheld sentence, no record, the confirmation entry
        /// pending and not tombstoned, nothing sent.
        async fn assert_withheld_before_the_mint(
            fixture: &MainnetFixture,
            run: &Run,
            code: &str,
            capture: &WarningCapture,
        ) {
            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.code(), code, "{}", run.envelope);
            assert!(
                fixture.authorization_records().is_empty(),
                "no authorization record"
            );
            let entries = fixture.pending_entries();
            assert_eq!(entries.len(), 1, "{entries:?}");
            assert_eq!(entries[0].kind_name, "PaymentSimulated");
            assert!(fixture.sent_envelopes().await.is_empty(), "nothing is sent");
            assert_no_invalidation(fixture, capture);
        }

        fn assert_claim_keeps_spend(fixture: &MainnetFixture, state: &str) {
            let body = fixture.window_body();
            let auths = fixture.authorization_records();
            let amount = AMOUNT.to_string();
            assert_eq!(auths.len(), 1);
            let auth = &auths[0];
            assert_eq!(auth["state"], state);
            assert!(auth["claimed_ms"].is_u64());
            if state == "claimed" {
                let holds = body["holds"].as_array().unwrap();
                assert!(
                    holds
                        .iter()
                        .any(|hold| hold["authorization_id"] == auth["id"]
                            && hold["amount"].as_str() == Some(amount.as_str()))
                );
            } else {
                let entries = body["entries"].as_array().unwrap();
                assert!(
                    entries
                        .iter()
                        .flat_map(|bucket| bucket["records"].as_array().unwrap())
                        .any(|record| record["amount"].as_str() == Some(amount.as_str())
                            && record["ts_ms"] == auth["claimed_ms"])
                );
            }
        }

        /// The agent account at `balance` as `getLedgerEntries` answers it.
        fn agent_entries(balance: i64) -> Value {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            json!({
                "entries": [{
                    "key": account_ledger_key_xdr(&agent),
                    "xdr": account_entry_xdr_with_seq(&agent, balance, 0, ACCOUNT_SEQUENCE),
                    "lastModifiedLedgerSeq": 1000
                }],
                "latestLedger": 1001
            })
        }

        fn accounts() -> ClassicRpc {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER])
        }

        /// Accept: a payment with a memo below the threshold needs no
        /// witness. It is sent once, signed by the enrolled key over the
        /// mainnet payload, consumes its authorization, keeps its
        /// confirmation entry's tombstone owed and never reaches the oracle.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_pay() {
            // The status rule lets `tx status` reconcile the send below.
            let status_rule = "[[rules]]\nmatch = { tool = \"stellar_transaction_status\", \
                               chain = \"stellar:mainnet\" }\ncriteria = []\n\
                               decision = \"allow\"\n";
            // After the run both endpoints report the sent transaction
            // included with a success result, the evidence recovery needs.
            let evidence = std::sync::Arc::new(std::sync::Mutex::new(None::<Value>));
            let reporting = |rpc: ClassicRpc| {
                let evidence = std::sync::Arc::clone(&evidence);
                rpc.with_script(move |method, _, _| {
                    (method == "getTransaction")
                        .then(|| evidence.lock().unwrap().clone())
                        .flatten()
                })
            };
            let endpoints = [reporting(accounts()), reporting(accounts())];
            let fixture = Spec::new("mainnet-pay-accept-memo")
                .rules(vec![
                    pay_rule("require_approval", ""),
                    status_rule.to_owned(),
                ])
                .primary(endpoints[0].clone())
                .oracle(endpoints[1].clone())
                .build()
                .await;

            let built_at_ms = stellar_agent_network::clock::now_ms().unwrap() + CLOCK_LEAD_MS;
            let clock = stellar_agent_network::clock::set_now_ms_for_test(built_at_ms);
            let (capture, _guard) = WarningCapture::capture(None);
            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1);
            fixture.assert_signed_by_agent(&sent[0]);
            crate::common::mainnet_write_fixture::assert_deadline_bound(&sent[0], built_at_ms);
            let data = &run.envelope["data"];
            assert_eq!(data["envelope_xdr"], sent[0]);
            assert_eq!(data["stage"], "build+sign+submit");
            assert_eq!(data["ledger"], 1005);
            assert_eq!(data["tx_hash"].as_str().unwrap().len(), 64);
            assert_eq!(data["selected_fee_per_op_stroops"], "100");
            assert_eq!(data["cross_check"]["status"], "not_required");
            assert!(fixture.open_authorizations(now()).is_empty());
            assert_no_invalidation(&fixture, &capture);
            crate::common::mainnet_authority_tests::assert_consumption_owed(&fixture);
            assert_eq!(
                fixture.oracle_methods().await,
                ["getLatestLedger", "getLedgers"]
            );
            assert_eq!(fixture.initializer_calls(), 1);

            // Inside the consent's execution window, once both endpoints
            // report the transaction included, `tx status` ends the operation
            // and records the owed consumption once; a second call writes
            // nothing.
            *evidence.lock().unwrap() = Some(json!({
                "status": "SUCCESS",
                "ledger": 1005,
                "createdAt": (built_at_ms / 1000 + 5).to_string(),
                "txHash": data["tx_hash"],
                "envelopeXdr": sent[0],
                "resultXdr": stellar_xdr::TransactionResult {
                    fee_charged: 100,
                    result: stellar_xdr::TransactionResultResult::TxSuccess(
                        stellar_xdr::VecM::default(),
                    ),
                    ext: stellar_xdr::TransactionResultExt::V0,
                }
                .to_xdr_base64(stellar_xdr::Limits::none())
                .unwrap(),
                "latestLedger": 1006,
                "oldestLedger": 1,
            }));
            let nonce = fixture.pending_entries()[0].approval_nonce.clone();
            let execution_end =
                stellar_agent_network::policy_state::approvals::ApprovalStatus::new(
                    &stellar_agent_network::policy_state::PersistedWindowStore::for_profile(
                        fixture.name,
                    ),
                    &fixture.profile(),
                )
                .find_by_nonce(&nonce)
                .unwrap()
                .unwrap()
                .record
                .consent
                .unwrap()
                .execution_expires_at_ms;
            let status_at = execution_end - 100_000;
            clock.set(status_at);
            let system_secs = now() / 1000;
            for endpoint in &endpoints {
                endpoint.close_health_ahead(status_at / 1000 + 1 - system_secs);
            }
            let status = || async {
                crate::common::render::take_rendered_for_test();
                crate::commands::tx::status::run(&crate::commands::tx::status::StatusArgs {
                    tx_hash: Some(data["tx_hash"].as_str().unwrap().to_owned()),
                    business_id: None,
                    profile: Some(fixture.name.to_owned()),
                    output: stellar_agent_core::envelope::OutputFormat::Json,
                    retry_recovery: false,
                })
                .await
            };
            assert_eq!(status().await, 0, "{:?}", crate::test_rpc::last_rendered());
            assert_eq!(
                fixture.window_body()["operations"]["records"][0]["state"],
                "succeeded",
                "the evidence ends the operation"
            );
            let entries = fixture.pending_entries();
            assert_eq!(entries.len(), 1, "{entries:?}");
            assert_eq!(entries[0].kind_name, "Consumed", "{entries:?}");
            let state = || {
                (
                    std::fs::read(fixture.approval_store_path()).unwrap(),
                    std::fs::read(fixture.window_path()).unwrap(),
                )
            };
            let before = state();
            assert_eq!(status().await, 0, "{:?}", crate::test_rpc::last_rendered());
            assert!(state() == before, "a second status call writes nothing");
        }

        /// Operational check: a primary whose latest ledger closed beyond the
        /// readiness bound refuses with `network.endpoint_not_ready` before
        /// any account read, before the summary is shown and before an entry
        /// is parked.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_stale_endpoint_refuses_before_the_summary() {
            let primary = accounts();
            let fixture = Spec::new("mainnet-pay-stale-endpoint")
                .primary(primary.clone())
                .build()
                .await;
            primary.close_ledgers_ago(120);

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "network.endpoint_not_ready").await;
            assert!(
                run.message().contains("ledger 2000 closed"),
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

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_keychain_wait_between_checks_gets_a_fresh_readiness_budget() {
            use crate::common::mainnet_write_fixture::SlowKeychain;

            let delay = SlowKeychain::default();
            let budget = std::time::Duration::from_millis(500);
            let name = "mainnet-pay-slow-keychain";
            let fixture = Spec::new(name)
                .keyring_read_hooks(delay.hooks(name, budget * 2))
                .primary(delay.on(accounts()))
                .build()
                .await;
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(budget);
            let mut args = memo_args(&fixture);
            args.fee = Some("auto".to_owned());

            let run = run(&fixture, &args).await;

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
                    "getFeeStats",
                    "getLedgerEntries",
                ],
                "the fee and account reads follow the fresh check"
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
            let primary = accounts().with_script(|method, index, _| {
                (method == "getHealth" && index == 1).then(|| json!({"status": "unhealthy"}))
            });
            let fixture = Spec::new("mainnet-pay-second-check-fails")
                .primary(primary)
                .build()
                .await;
            let mut args = memo_args(&fixture);
            args.fee = Some("auto".to_owned());

            let run = run(&fixture, &args).await;

            assert_refused_before_confirmation(&fixture, &run, "network.endpoint_not_ready").await;
            assert_eq!(
                fixture.primary_methods().await,
                ["getNetwork", "getHealth", "getLedgers", "getHealth"],
                "the refusal precedes the fee read and the account read"
            );
            fixture.assert_no_consent_ceremony();
        }

        /// Operational check: a source account read still running at the
        /// deadline the readiness check ran under, the pre-send budget,
        /// refuses with `network.endpoint_not_ready` before the summary is
        /// shown and before an entry is parked, and the build sends no later
        /// request. A one-second `--timeout-seconds` does not shorten it.
        /// The budget is set to two seconds, longer than the flag.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_account_read_past_the_readiness_deadline_refuses_before_the_summary() {
            let primary = accounts();
            let fixture = Spec::new("mainnet-pay-slow-account")
                .primary(primary.clone())
                .build()
                .await;
            let budget = std::time::Duration::from_secs(2);
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(budget);
            let answer_delay = budget + std::time::Duration::from_secs(3);
            primary.stall_after("getLedgerEntries", 0, answer_delay);
            let mut args = memo_args(&fixture);
            args.timeout_seconds = Some(1);

            let started = std::time::Instant::now();
            let run = run(&fixture, &args).await;

            assert!(
                started.elapsed() < answer_delay,
                "the deadline ends the read before its answer"
            );
            assert!(
                started.elapsed() >= budget,
                "the read runs under the budget, not the timeout flag"
            );
            assert_refused_before_confirmation(&fixture, &run, "network.endpoint_not_ready").await;
            assert!(
                run.message()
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
                ],
                "the refused read is the last request"
            );
            fixture.assert_no_consent_ceremony();
        }

        /// The build checks identity and readiness before reconciliation, then
        /// readiness again after the local steps, before reading the account.
        /// The rebuild checks readiness after confirmation. The confirmation shows
        /// the stored intent with its fee bound, which names no ledger: the
        /// rebuild reads the endpoint again.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_build_and_the_rebuild_check_a_current_endpoint() {
            let fixture = Spec::new("mainnet-pay-summary-ledger").build().await;

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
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
                "identity, two readiness checks, then the account read: {methods:?}"
            );
            for read in ["getHealth", "getLedgers"] {
                assert_eq!(
                    methods.iter().filter(|method| *method == read).count(),
                    3,
                    "two build checks and one rebuild check: {methods:?}"
                );
            }
            let summaries = fixture.summaries();
            assert_eq!(summaries.len(), 1, "{summaries:?}");
            let lines: Vec<&str> = summaries[0].lines().collect();
            assert!(lines.contains(&"Fee at most: 500 stroops"), "{lines:?}");
            assert!(
                !lines.iter().any(|line| line.starts_with("Ledger ")),
                "the intent names no transient ledger: {lines:?}"
            );
            assert_eq!(
                lines.last(),
                Some(&crate::common::mainnet_confirm::CONSENT_LINE),
                "{lines:?}"
            );
        }

        /// Guard of both writer acquisitions of a mainnet payment before its
        /// summary. A writer another handle holds on the profile's log
        /// refuses with the writer's code, before the summary is shown,
        /// before an entry is parked, before any signer resolution and before
        /// any send.
        ///
        /// Held from the start, the writer refuses the business id lookup in
        /// `classic_start`. Taken after that lookup, on a rerun that resumes
        /// a waiting operation and so binds its stored envelope without the
        /// writer, it refuses the build's audit-writer preflight, which
        /// acquires the writer after the policy evaluation and before the
        /// witness.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_writer_preflight_refuses_a_held_audit_writer_before_the_summary() {
            the_preflight_refuses_a_writer_taken_after_the_lookup().await;
            let fixture = Spec::new("mainnet-pay-held-writer").build().await;
            let profile = fixture.profile();
            // The enrollment ceremony left this process's registry holding the
            // writer; dropping that entry leaves the log to the handle below,
            // as a writer of another process would hold it.
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name);
            let _held = stellar_agent_network::audit_acquisition::open_unregistered(
                &profile,
                fixture.name,
                crate::common::profile_access::ProfileOrigin::Persisted,
            )
            .unwrap_or_else(|e| panic!("the test holds the keyed writer: {e}"));
            let resolutions = signer_resolutions_on_this_thread();

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "audit.chain_key_unavailable").await;
            assert_eq!(
                signer_resolutions_on_this_thread(),
                resolutions,
                "no signer resolution"
            );
            assert!(fixture.sent_envelopes().await.is_empty(), "nothing is sent");
            assert!(
                run.message().contains("audit.writer_locked"),
                "{}",
                run.envelope
            );
            fixture.assert_no_consent_ceremony();
        }

        /// The second case of
        /// [`the_writer_preflight_refuses_a_held_audit_writer_before_the_summary`].
        ///
        /// A first run under a business id cancels its ceremony and leaves
        /// the operation waiting. The rerun under the same id resumes it, so
        /// its writer acquisitions before the summary are the lookup in
        /// `classic_start` and the preflight. Another handle takes the
        /// writer at the rerun's first account read, which follows the
        /// lookup. The rerun refuses with the writer's code, shows no
        /// summary, runs no ceremony, leaves the waiting entry as it was,
        /// resolves no signer and sends nothing.
        async fn the_preflight_refuses_a_writer_taken_after_the_lookup() {
            use stellar_agent_core::error::{ApprovalFailure, WalletError};
            let late = crate::common::mainnet_write_fixture::LateWriter::default();
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let mut fixture = Spec::new("mainnet-pay-late-writer")
                .primary(late.on(
                    ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]),
                    "getLedgerEntries",
                ))
                .build()
                .await;
            let mut args = memo_args(&fixture);
            args.business_id = Some("late-writer".to_owned());
            fixture.present_with(|_: &driver::Ceremony| {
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

        /// Accept: a memo-less payment reaches the oracle through the route
        /// map, and the witness passes.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn accept_without_a_memo_reaches_the_oracle() {
            let fixture = Spec::new("mainnet-pay-accept-memoless").build().await;
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1);
            fixture.assert_signed_by_agent(&sent[0]);
            assert_eq!(run.envelope["data"]["cross_check"]["status"], "passed");
            assert!(!fixture.oracle_methods().await.is_empty());
            assert!(fixture.open_authorizations(now()).is_empty());
            assert_no_invalidation(&fixture, &capture);
            crate::common::mainnet_authority_tests::assert_consumption_owed(&fixture);
        }

        /// An enabled profile whose oracle was removed after enablement
        /// refuses a payment below the witness threshold at the write
        /// context with `profile.mainnet_oracle_required`: no keyring
        /// initialization, no endpoint read, no signer, nothing sent.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_oracle_required_refuses_an_enabled_profile_without_its_oracle() {
            let fixture = Spec::new("mainnet-pay-oracle-removed")
                .without_oracle()
                .build()
                .await;
            let resolutions = signer_resolutions_on_this_thread();

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "profile.mainnet_oracle_required")
                .await;
            assert_eq!(
                run.message(),
                stellar_agent_core::error::MainnetOracleGap::UrlMissing.text()
            );
            assert_eq!(fixture.initializer_calls(), 0);
            assert!(fixture.primary_methods().await.is_empty());
            assert!(fixture.oracle_methods().await.is_empty());
            assert_eq!(signer_resolutions_on_this_thread(), resolutions);
            fixture.assert_no_consent_ceremony();
        }

        /// Engine kind: a Noop profile refuses at the engine check, naming the
        /// engine, before the keyring and before any request.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_noop_engine_refuses_before_the_keyring() {
            let fixture = Spec::new("mainnet-pay-noop").noop_engine().build().await;

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 1);
            assert_eq!(run.code(), "network.mainnet_write_forbidden");
            assert!(run.message().contains("Noop"), "{}", run.message());
            assert_eq!(fixture.initializer_calls(), 0);
            assert!(fixture.primary_methods().await.is_empty());
        }

        /// Asset and amount: a unit that does not match the asset refuses
        /// with the detailed unit refusal, before the keyring and before any
        /// request.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_mismatched_amount_unit_refuses_before_the_keyring() {
            let fixture = Spec::new("mainnet-pay-unit-mismatch").build().await;
            let mut args = memo_args(&fixture);
            args.asset = format!("USD:{ISSUER}");
            args.amount = "1 XLM".to_owned();

            let run = run(&fixture, &args).await;

            assert_eq!(run.code, 1);
            assert_eq!(run.code(), "validation.amount_malformed");
            assert_eq!(
                run.message(),
                "--amount has the wrong unit; expected unit 'USD'"
            );
            assert_eq!(fixture.initializer_calls(), 0);
            assert!(fixture.primary_methods().await.is_empty());
        }

        /// Engine proofs: a signed policy without a `[mainnet]` table refuses
        /// with the message naming the table and the ceremony step, before
        /// any confirmation entry.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_policy_without_the_mainnet_table_refuses() {
            let fixture = Spec::new("mainnet-pay-pre-enable")
                .pre_enable()
                .build()
                .await;

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "network.mainnet_write_forbidden")
                .await;
            assert!(run.message().contains("[mainnet]"), "{}", run.message());
            assert!(
                run.message().contains("profile enable-mainnet"),
                "{}",
                run.message()
            );
        }

        /// Engine proofs: without the enablement nonce entry the enablement
        /// does not verify.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_removed_enablement_nonce_refuses() {
            let fixture = Spec::new("mainnet-pay-nonce-removed").build().await;
            let profile = fixture.profile();
            let nonce = stellar_agent_core::profile::schema::mainnet_enablement_entry_ref(
                &profile.policy_window_state_key_id,
            );
            fixture.delete_keyring_entry(&nonce);

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_refused_before_confirmation(
                &fixture,
                &run,
                "profile.mainnet_enablement_invalid",
            )
            .await;
        }

        /// Engine proofs: a tampered policy signature fails the engine build.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_tampered_policy_signature_refuses() {
            let fixture = Spec::new("mainnet-pay-tampered").build().await;
            fixture.tamper_policy_signature();

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "policy.engine_unavailable").await;
        }

        /// Enrollment: a placeholder pin refuses before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_placeholder_pin_refuses_before_the_confirmation() {
            let fixture = Spec::new("mainnet-pay-unpinned").build().await;
            fixture.unpin_signer();

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "auth.enrolled_signer_unpinned")
                .await;
            fixture.assert_no_consent_ceremony();
        }

        /// Enrollment: a `--source` other than the enrolled key refuses with
        /// the identity rule.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_source_other_than_the_enrolled_key_refuses() {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let fixture = Spec::new("mainnet-pay-other-source")
                .primary(ClassicRpc::mainnet(&[&agent, DESTINATION, DEST_G]))
                .build()
                .await;
            let mut args = memo_args(&fixture);
            args.source = Some(DEST_G.to_owned());
            args.destination = DESTINATION.to_owned();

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
                    .contains("pass it as the source with `--source`"),
                "must tell the operator to pass the enrolled signer with `--source`: {}",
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

        /// A Ledger key mismatch names the flag that supplies the account.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn signer_key_mismatch_names_source() {
            let fixture = Spec::new("mainnet-pay-signer-mismatch").build().await;
            let _ledger = crate::common::mainnet_write_fixture::install_mismatched_ledger();
            let args = ledger_args(&fixture);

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

        /// Enrollment: the Ledger choice with an unenrolled key names the
        /// enrollment limit.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_ledger_choice_with_an_unenrolled_key_names_the_limit() {
            let fixture = Spec::new("mainnet-pay-ledger-unpinned").build().await;
            fixture.unpin_signer();
            let mut args = memo_args(&fixture);
            args.sign_with_ledger = true;

            let run = run(&fixture, &args).await;

            assert_refused_before_confirmation(&fixture, &run, "auth.enrolled_signer_unpinned")
                .await;
            assert!(
                run.message()
                    .contains("A Ledger key cannot be enrolled as the mainnet signer"),
                "{}",
                run.message()
            );
        }

        /// Signer choice: no signer flag signs with the enrolled seed in the
        /// keyring. With the agent's seed variable removed from the
        /// environment, the payment is sent once, signed by the agent, so the
        /// seed came from the keyring. The submit call receives the keyring
        /// signer kind, and the run resolves one signer, the mainnet signer,
        /// and runs no environment ceremony.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_mainnet_payment_without_a_signer_flag_signs_with_the_keyring() {
            let fixture = Spec::new("mainnet-pay-keyring").build().await;
            let args = memo_args(&fixture);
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

        /// Signer choice: `--secret-env` on a mainnet profile refuses with
        /// `validation.mainnet_secret_env_refused` before anything else
        /// runs, with the variable set: no request, no keyring
        /// initialization, no seed read, no signer, no pending entry, no
        /// authorization record and no audit row.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_secret_env_refuses_before_any_request() {
            let fixture = Spec::new("mainnet-pay-secret-env").build().await;
            assert!(
                std::env::var_os(AGENT_VAR).is_some(),
                "the seed is exported"
            );
            let mut args = memo_args(&fixture);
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
            assert!(!run.message().contains(AGENT_VAR), "{}", run.message());
            assert!(fixture.primary_methods().await.is_empty());
            assert!(fixture.oracle_methods().await.is_empty());
            assert_eq!(fixture.initializer_calls(), 0);
            assert_eq!(signer_resolutions_on_this_thread(), resolutions);
            assert_eq!(fixture.audit_row_count(), audit_rows);
            fixture.assert_no_consent_ceremony();
        }

        /// Asserts a confirmation refusal with `code`: one ceremony started,
        /// no consent row, the live entry the durable approval record names
        /// kept for a retry, no authorization record, nothing sent.
        async fn assert_confirmation_refused(fixture: &MainnetFixture, run: &Run, code: &str) {
            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.code(), code, "{}", run.envelope);
            assert_eq!(fixture.ceremonies().len(), 1, "the ceremony started");
            assert!(fixture.audit_rows("approval_attested").is_empty());
            let entries = fixture.pending_entries();
            assert_eq!(entries.len(), 1, "the parked entry stays with its record");
            assert!(!entries[0].expired);
            assert!(
                fixture.authorization_records().is_empty(),
                "no authorization record"
            );
            assert!(fixture.sent_envelopes().await.is_empty(), "nothing is sent");
        }

        /// Confirmation: a ceremony without a usable browser refuses with
        /// the browser code; the terminal is never consulted, so a missing
        /// terminal changes nothing.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_confirmation_refuses_a_missing_browser() {
            let mut fixture = Spec::new("mainnet-pay-confirm-browser").build().await;
            fixture.terminal(false, false);
            fixture.present_with(|_| {
                Err(WalletError::Approval(
                    ApprovalFailure::PresenceBrowserRequired,
                ))
            });
            let before = signer_resolutions_on_this_thread();

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_confirmation_refused(&fixture, &run, "approval.presence_browser_required").await;
            assert_eq!(signer_resolutions_on_this_thread(), before);
            assert_eq!(fixture.terminal_checks(), 0);
            assert_eq!(fixture.summaries().len(), 1, "the summary is shown");
        }

        /// Policy and browser refusals preserve the complete stdout envelope.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn pay_mainnet_refusals_render_exact_envelopes() {
            for (case, name) in [
                ("cap", "pay-exact-cap"),
                ("clock", "pay-exact-clock"),
                ("browser", "pay-exact-browser"),
            ] {
                let rule = pay_rule("require_approval", "");
                let rule = if case == "cap" {
                    rule.replace("max_stroops = \"1000000000\"", "max_stroops = \"1\"")
                } else {
                    rule
                };
                let mut fixture = Spec::new(name).rules(vec![rule]).build().await;
                fixture.present_with(|_| {
                    Err(WalletError::Approval(
                        ApprovalFailure::PresenceBrowserRequired,
                    ))
                });
                let _clock = (case == "clock").then(
                    stellar_agent_core::policy::v1::criteria::state_store::set_policy_clock_error_for_test,
                );
                crate::common::render::take_rendered_for_test();
                let exit = run_code(&fixture, &memo_args(&fixture)).await;
                let documents = crate::common::render::take_rendered_for_test();
                assert_eq!(exit, 1, "{documents:?}");
                assert_eq!(documents.len(), 1, "one stdout envelope");
                let mut envelope = documents.into_iter().next().unwrap();
                envelope["request_id"] = json!("guard");
                let expected = match case {
                    "cap" => {
                        r#"{"ok":false,"error":{"code":"policy.deny.per_tx_cap_exceeded","message":"pay operation denied by operator policy"},"request_id":"guard"}"#
                    }
                    "clock" => {
                        r#"{"ok":false,"error":{"code":"wallet.clock_error","message":"system clock error: wallet clock error: policy clock unavailable (test injection)"},"request_id":"guard"}"#
                    }
                    _ => {
                        r#"{"ok":false,"error":{"code":"approval.presence_browser_required","message":"Mainnet consent requires a local browser with WebAuthn user verification; no approval is recorded."},"request_id":"guard"}"#
                    }
                };
                assert_eq!(envelope, serde_json::from_str::<Value>(expected).unwrap());
            }
        }

        /// Confirmation: an assertion over another challenge refuses as
        /// invalid.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_confirmation_refuses_an_assertion_over_another_challenge() {
            let mut fixture = Spec::new("mainnet-pay-confirm-challenge").build().await;
            fixture.present_with(driver::over_another_challenge(driver::fixture_credential()));
            let before = signer_resolutions_on_this_thread();

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_confirmation_refused(&fixture, &run, "approval.presence_invalid").await;
            assert_eq!(signer_resolutions_on_this_thread(), before);
        }

        /// Confirmation: a canceled ceremony refuses as canceled.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_confirmation_refuses_a_canceled_ceremony() {
            let mut fixture = Spec::new("mainnet-pay-confirm-cancel").build().await;
            fixture.present_with(|_| Err(WalletError::Approval(ApprovalFailure::PresenceCanceled)));
            let before = signer_resolutions_on_this_thread();

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_confirmation_refused(&fixture, &run, "approval.presence_canceled").await;
            assert_eq!(signer_resolutions_on_this_thread(), before);
        }

        /// Confirmation: an assertion without user verification, and one of
        /// a credential the signed policy does not list, refuse as invalid.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_confirmation_refuses_an_unverified_or_unpinned_assertion() {
            use stellar_agent_test_support::webauthn::{
                FLAG_UP, FLAG_UV, TestAuthenticator, fixture_authenticator,
            };
            for (index, (authenticator, flags)) in [
                (fixture_authenticator(), FLAG_UP),
                (
                    TestAuthenticator::from_seed([0x33; 32], vec![0x44; 16]),
                    FLAG_UP | FLAG_UV,
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let name: &'static str =
                    ["mainnet-pay-confirm-uv", "mainnet-pay-confirm-pin"][index];
                let mut fixture = Spec::new(name).build().await;
                fixture.present_with(driver::credential(authenticator, flags));
                let before = signer_resolutions_on_this_thread();

                let run = run(&fixture, &memo_args(&fixture)).await;

                assert_confirmation_refused(&fixture, &run, "approval.presence_invalid").await;
                assert_eq!(signer_resolutions_on_this_thread(), before);
            }
        }

        /// A real listener requires user verification before signer resolution.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn direct_mainnet_confirmation_requires_uv_before_signing() {
            for (name, flags, verdict) in [
                ("pay-browser-no-uv", 1, "allow"),
                ("pay-browser-uv", 5, "allow"),
                ("pay-browser-required-no-uv", 1, "require_approval"),
                ("pay-browser-required-uv", 5, "require_approval"),
            ] {
                let mut fixture = Spec::new(name)
                    .rules(vec![pay_rule(verdict, "")])
                    .build()
                    .await;
                fixture.present_in_browser(flags);
                let before = signer_resolutions_on_this_thread();
                let result = run(&fixture, &memo_args(&fixture)).await;
                if verdict == "require_approval" && flags == 1 {
                    assert_eq!(
                        result.code(),
                        "approval.presence_invalid",
                        "{}",
                        result.envelope
                    );
                    assert!(fixture.audit_rows("approval_attested").is_empty());
                    assert!(fixture.authorization_records().is_empty());
                    assert!(fixture.sent_envelopes().await.is_empty());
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

        /// Confirmation: an unwritable approval directory refuses with the
        /// store's code.
        #[cfg(unix)]
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_confirmation_refuses_an_unwritable_approval_directory() {
            use std::os::unix::fs::PermissionsExt as _;
            let fixture = Spec::new("mainnet-pay-confirm-store").build().await;
            let dir = fixture
                .approval_store_path()
                .parent()
                .unwrap()
                .to_path_buf();
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let before = signer_resolutions_on_this_thread();

            let run = run(&fixture, &memo_args(&fixture)).await;

            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(run.code, 1, "{}", run.envelope);
            assert!(run.code().starts_with("approval."), "{}", run.envelope);
            assert!(fixture.authorization_records().is_empty());
            assert!(fixture.sent_envelopes().await.is_empty());
            assert_eq!(signer_resolutions_on_this_thread(), before);
        }

        /// Confirmation origin: the consent row names the mainnet
        /// confirmation and the pay tool.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_consent_row_names_the_confirmation_and_the_pay_tool() {
            let fixture = Spec::new("mainnet-pay-origin").build().await;

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let rows = fixture.audit_rows("approval_attested");
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0]["origin"], "cli-mainnet-confirm");
            assert_eq!(rows[0]["gated_tool"], "stellar_pay");
        }

        /// Pending store scope: the confirmation closes its store, so the
        /// recorder's send outcome reports no failed consumption write; the
        /// canonical entry's tombstone stays owed until the operation ends.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_entry_outlives_the_send_without_a_store_failure() {
            let fixture = Spec::new("mainnet-pay-store-scope").build().await;
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            crate::common::mainnet_authority_tests::assert_consumption_owed(&fixture);
            assert!(
                !capture.seen().iter().any(|event| event
                    .get("message")
                    .is_some_and(|m| m.contains("approval consumption remains owed"))),
                "{:?}",
                capture.seen()
            );
        }

        /// RequireApproval: the confirmation entry lives the rule's TTL and
        /// the pending row carries the decision. The reported success writes
        /// no submitted row.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn require_approval_confirms_with_the_rule_ttl() {
            let fixture = Spec::new("mainnet-pay-require-approval")
                .rules(vec![pay_rule("require_approval", "")])
                .build()
                .await;

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(
                fixture.ceremonies().len(),
                1,
                "the run reached the confirmation"
            );
            let entries = fixture.pending_entries();
            assert_eq!(entries.len(), 1);
            // `governing_ttl_ms` of an evaluation whose one matching rule
            // requires approval is that rule's `ttl_secs`, 300 seconds.
            assert_eq!(
                entries[0].expires_at_unix_ms - entries[0].created_at_unix_ms,
                300_000
            );
            let pending = fixture.audit_rows("value_action_pending");
            assert_eq!(pending.len(), 1, "{pending:?}");
            assert_eq!(pending[0]["policy_decision"], "require_approval");
            let submitted = fixture.audit_rows("value_action_submitted");
            assert!(submitted.is_empty(), "{submitted:?}");
        }

        /// `approval_above` on mainnet: under an allow rule with a 1 XLM
        /// threshold, a 1 XLM payment sends without a confirmation, and a
        /// 1.5 XLM payment escalates to one confirmation, records a
        /// require-approval pending row, and sends.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn approval_above_escalates_to_the_confirmation() {
            let fixture = Spec::new("mainnet-pay-approval-above")
                .rules(vec![pay_rule(
                    "allow",
                    "{ kind = \"approval_above\", asset = \"native\", max_stroops = 10000000 },\n",
                )])
                .build()
                .await;

            let at_threshold = run(&fixture, &memo_args(&fixture)).await;
            assert_eq!(at_threshold.code, 0, "{}", at_threshold.envelope);
            assert!(fixture.ceremonies().is_empty(), "no confirmation at 1 XLM");
            let allowed = fixture.audit_rows("value_action_pending");
            assert_eq!(allowed.len(), 1, "one pending row at 1 XLM: {allowed:?}");
            assert!(
                allowed.iter().all(|row| row["policy_decision"] == "allow"),
                "{allowed:?}"
            );

            let mut above = memo_args(&fixture);
            above.amount = "1.5 XLM".to_owned();
            let escalated = run(&fixture, &above).await;
            assert_eq!(escalated.code, 0, "{}", escalated.envelope);
            assert_eq!(
                fixture.ceremonies().len(),
                1,
                "one confirmation above 1 XLM"
            );
            let pending = fixture.audit_rows("value_action_pending");
            assert_eq!(pending.len(), allowed.len() + 1, "{pending:?}");
            assert_eq!(
                pending[allowed.len()]["policy_decision"],
                "require_approval"
            );
            assert_eq!(fixture.audit_rows("approval_attested").len(), 1);
            assert_eq!(fixture.sent_envelopes().await.len(), 2);
        }

        /// A confirmation beyond the prepared envelope's deadline covers the
        /// stored intent: the verb signs an envelope rebuilt with a deadline
        /// from the confirmation time, once, and logs no refusal.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn a_confirmation_slower_than_the_deadline_signs_a_rebuilt_envelope() {
            let mut fixture = Spec::new("mainnet-pay-slow-confirm").build().await;
            let clock = Rc::new(stellar_agent_network::clock::set_now_ms_for_test(
                now() + CLOCK_LEAD_MS,
            ));
            let advance = Rc::clone(&clock);
            let mut answer = driver::fixture_credential();
            fixture.present_with(move |ceremony| {
                // The operator answers one second past the envelope's
                // on-chain deadline, chosen when the envelope was built.
                let prompted_at = stellar_agent_network::clock::now_ms().unwrap();
                advance.set(
                    prompted_at
                        + (stellar_agent_network::mainnet::resolve::MAINNET_CLASSIC_DEADLINE_SECONDS
                            + 1)
                            * 1000,
                );
                answer(ceremony)
            });

            let (_ledger, calls) = install_ledger_double(|| Ok(()), || Ok(()));
            let (capture, _guard) = WarningCapture::capture(None);
            let run = run(&fixture, &ledger_args(&fixture)).await;

            let confirmed_at_ms = mainnet_now();
            drop(clock);
            assert_eq!(run.code, 0, "{}", run.envelope);
            assert!(refusal_warnings(&capture, "resolve_canonical_tx_sign").is_empty());
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1, "signed once");
            crate::common::mainnet_write_fixture::assert_deadline_bound(&sent[0], confirmed_at_ms);
            assert!(calls.lock().unwrap().contains(&"sign_tx_payload"));
            assert_no_invalidation(&fixture, &capture);
        }

        /// Fee cap: the signed cap below the profile's governs.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_signed_fee_cap_below_the_profile_cap_governs() {
            let fixture = Spec::new("mainnet-pay-fee-cap")
                .profile_fee_cap(Some(1000))
                .signed_fee_cap(200)
                .build()
                .await;
            let mut args = memo_args(&fixture);
            args.fee = Some("500".to_owned());

            let run = run(&fixture, &args).await;

            assert_refused_before_confirmation(&fixture, &run, "fees.percentile_exceeds_cap").await;
            assert_eq!(
                run.message(),
                "--fee must be a per-operation stroop amount within \
                 classic_max_fee_per_op_stroops; lower --fee or raise \
                 classic_max_fee_per_op_stroops."
            );
        }

        /// Initializer failure: its code, before any request.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_initializer_failure_refuses_before_any_request() {
            let fixture = Spec::new("mainnet-pay-init-failure").build().await;
            crate::common::render::take_rendered_for_test();
            let code = run_with_dependencies(&memo_args(&fixture), fixture.loader(), || {
                Err(WalletError::Auth(AuthError::KeyringConfigInvalid {
                    detail: "fixture".to_owned(),
                }))
            })
            .await;
            let envelope = last_rendered();

            assert_eq!(code, 1);
            assert_eq!(envelope["error"]["code"], "auth.keyring_config_invalid");
            assert!(fixture.primary_methods().await.is_empty());
            assert!(fixture.pending_entries().is_empty());
        }

        /// Early probe: another passphrase at the first probe refuses before
        /// the oracle and before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_early_probe_refuses_another_network() {
            let fixture = Spec::new("mainnet-pay-early-probe")
                .primary(accounts().with_script(|method, index, _| {
                    (method == "getNetwork" && index == 0)
                        .then(|| get_network_result(TESTNET_PASSPHRASE))
                }))
                .build()
                .await;

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(
                run.code(),
                "network.endpoint_network_mismatch",
                "{}",
                run.envelope
            );
            assert!(fixture.oracle_methods().await.is_empty());
            assert!(fixture.pending_entries().is_empty());
            assert!(fixture.authorization_records().is_empty());
        }

        /// Replaces the receipt directory with a file, so no receipt store opens.
        fn break_receipt_store() {
            let receipts = stellar_agent_core::profile::receipt::default_receipts_dir().unwrap();
            if receipts.exists() {
                std::fs::remove_dir_all(&receipts).unwrap();
            }
            std::fs::create_dir_all(receipts.parent().unwrap()).unwrap();
            std::fs::write(&receipts, b"not a directory").unwrap();
        }

        /// Under an `Allow` rule, after the decision and before the mint: a
        /// receipt directory the recorder cannot open refuses at the recorder
        /// preparation with the withheld sentence; no ceremony runs, no entry
        /// is parked, no authorization is recorded and nothing is sent.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_unavailable_receipt_store_withholds_the_signature() {
            let fixture = Spec::new("mainnet-pay-receipts")
                .rules(vec![pay_rule("allow", "")])
                .build()
                .await;
            break_receipt_store();

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(
                run.code(),
                "submission.record_unavailable",
                "{}",
                run.envelope
            );
            assert!(
                run.message()
                    .ends_with(" The signature was withheld and nothing was sent."),
                "{}",
                run.message()
            );
            assert!(
                fixture.authorization_records().is_empty(),
                "no authorization record"
            );
            assert!(
                fixture.pending_entries().is_empty(),
                "no confirmation entry"
            );
            assert!(fixture.sent_envelopes().await.is_empty(), "nothing is sent");
        }

        /// Under an approval rule, after the consent commit and before the
        /// consent drain and the mint: a receipt directory that cannot be read
        /// refuses at the committed consent's receipt check, so no signature
        /// is produced, nothing is sent and the entry stays pending.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_unavailable_receipt_store_refuses_the_committed_consent() {
            let fixture = Spec::new("mainnet-pay-receipts-approval").build().await;
            break_receipt_store();
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_withheld_before_the_mint(
                &fixture,
                &run,
                "submission.record_unavailable",
                &capture,
            )
            .await;
            assert!(
                run.message().starts_with(
                    "the submission receipt store could not be read, so nothing was sent: "
                ),
                "{}",
                run.message()
            );
            assert!(
                !run.message().contains("could not be durably recorded"),
                "{}",
                run.message()
            );
        }

        /// After the confirmation, before the mint: the resolver's own probe
        /// meeting another network refuses with the withheld text and one
        /// warning, from the resolver.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_resolver_probe_refuses_another_network() {
            let fixture = Spec::new("mainnet-pay-resolver-probe")
                .primary(accounts().with_script(|method, index, _| {
                    (method == "getNetwork" && index == 1)
                        .then(|| get_network_result(TESTNET_PASSPHRASE))
                }))
                .build()
                .await;
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_withheld_before_the_mint(
                &fixture,
                &run,
                "network.mainnet_authorization_refused",
                &capture,
            )
            .await;
            assert_eq!(
                run.message(),
                "the mainnet write was refused; the signature was withheld and nothing was sent"
            );
            let all: Vec<_> = capture
                .seen()
                .into_iter()
                .filter(|event| {
                    event.get("message").map(String::as_str)
                        == Some("mainnet authorization refused")
                })
                .collect();
            assert_eq!(all.len(), 1, "{all:?}");
            assert_eq!(
                refusal_warnings(&capture, "resolve_canonical_tx_sign"),
                vec!["\"endpoint_not_mainnet\"".to_owned()]
            );
        }

        /// The account read of the resolver: the preparation reads the
        /// source and the destination, and the rebuild the source once more.
        const RESOLVER_ACCOUNT_READ: usize = 3;

        /// Resolver policy denial: the resolver's own source read crosses the
        /// reserve, so it denies with the criterion's code and the withheld
        /// sentence, leaving the entry pending and nothing minted.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_resolver_policy_denial_keeps_the_deny_code() {
            let fixture = Spec::new("mainnet-pay-resolver-deny")
                .rules(vec![pay_rule("require_approval", &minimum_reserve(0))])
                .primary(accounts().with_script(|method, index, _| {
                    (method == "getLedgerEntries" && index == RESOLVER_ACCOUNT_READ)
                        .then(|| agent_entries(RESERVE + AMOUNT))
                }))
                .build()
                .await;
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert!(run.code().starts_with("policy.deny."), "{}", run.envelope);
            assert!(
                run.message()
                    .ends_with(" The signature was withheld and nothing was sent."),
                "{}",
                run.message()
            );
            assert_eq!(fixture.pending_entries()[0].kind_name, "PaymentSimulated");
            assert!(fixture.open_authorizations(now()).is_empty());
            assert!(fixture.authorization_records().is_empty());
            assert_no_invalidation(&fixture, &capture);
        }

        /// A resolver denial under policy authority logs its precondition
        /// and withholds the signature.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_resolver_policy_denial_under_allow_refuses_authorization() {
            let fixture = Spec::new("mainnet-pay-resolver-deny-allow")
                .rules(vec![pay_rule("allow", &minimum_reserve(0))])
                .primary(accounts().with_script(|method, index, _| {
                    (method == "getLedgerEntries" && index == RESOLVER_ACCOUNT_READ)
                        .then(|| agent_entries(RESERVE + AMOUNT))
                }))
                .build()
                .await;
            let (capture, _guard) = WarningCapture::capture(None);
            let before = signer_resolutions_on_this_thread();

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.code(), "network.mainnet_authorization_refused");
            assert_eq!(
                run.message(),
                "the mainnet write was refused; the signature was withheld and nothing was sent"
            );
            assert_eq!(signer_resolutions_on_this_thread(), before);
            assert!(fixture.sent_envelopes().await.is_empty());
            assert!(fixture.pending_entries().is_empty());
            fixture.assert_no_consent_ceremony();
            assert!(fixture.open_authorizations(now()).is_empty());
            assert!(fixture.authorization_records().is_empty());
            assert_no_invalidation(&fixture, &capture);
            assert_eq!(
                refusal_warnings(&capture, "resolve_canonical_tx_sign"),
                vec!["\"fresh_decision_requires_approval\"".to_owned()]
            );
        }

        /// [`memo_args`] signing with the Ledger at index 0.
        fn ledger_args(fixture: &MainnetFixture) -> PayArgs {
            let mut args = memo_args(fixture);
            args.sign_with_ledger = true;
            args
        }

        /// Ledger opening follows the durable claim; its calls construct and sign.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_ledger_is_opened_after_the_claim() {
            let fixture = Spec::new("mainnet-pay-ledger-order").build().await;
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

            let run = run(&fixture, &ledger_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let open = open.borrow();
            assert_eq!(open.len(), 1);
            assert_eq!(open[0].len(), 1, "{:?}", open[0]);
            assert!(open[0][0].claimed_at_ms.is_some());
            assert_eq!(
                open[0][0].consumer,
                stellar_agent_network::mainnet::MainnetConsumer::CliPay
            );
            assert_eq!(*calls.lock().unwrap(), ["construct", "sign_tx_payload"]);
        }

        fn device_error() -> WalletError {
            WalletError::WalletState(WalletStateError::HardwareNotFound)
        }

        /// Ledger refusals: a constructor failure means the signer was
        /// unavailable.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_ledger_constructor_failure_is_signer_unavailable() {
            let fixture = Spec::new("mainnet-pay-ledger-construct")
                .rules(vec![pay_rule_capped("require_approval", AMOUNT, 100)])
                .build()
                .await;
            let (_ledger, _calls) = install_ledger_double(|| Err(device_error()), || Ok(()));
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &ledger_args(&fixture)).await;

            assert_eq!(run.code(), device_error().code(), "{}", run.envelope);
            assert!(
                run.message()
                    .ends_with(" The signature was withheld and nothing was sent.")
            );
            capture.assert_cleanup_warning("not_open", "SignerUnavailable");
            assert_claim_keeps_spend(&fixture, "claimed");
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// Ledger refusals: a refusal on the device means signing was
        /// refused.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_ledger_user_refusal_is_sign_refused() {
            let fixture = Spec::new("mainnet-pay-ledger-refused")
                .rules(vec![pay_rule_capped("require_approval", AMOUNT, 100)])
                .build()
                .await;
            let (_ledger, _calls) = install_ledger_double(
                || Ok(()),
                || Err(WalletError::Auth(AuthError::HardwareUserRefused)),
            );
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &ledger_args(&fixture)).await;

            assert_eq!(run.code(), "auth.hardware_user_refused", "{}", run.envelope);
            capture.assert_cleanup_warning("not_open", "SignRefused");
            assert_claim_keeps_spend(&fixture, "claimed");
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// Expiry at the attach: an authorization that expired before the
        /// signature refuses before the device signs. The invalidation finds
        /// the record already swept to expired, and the store releases its
        /// holds. A pre-claim refusal on an unexpired open authorization
        /// invalidates with `"sign_refused"` before ending the attempt.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn an_expired_authorization_refuses_at_the_attach() {
            let name = "mainnet-pay-expired-attach";
            let clock = Arc::new(stellar_agent_network::clock::set_now_ms_for_test(
                now() + CLOCK_LEAD_MS,
            ));
            let advance = Arc::downgrade(&clock);
            let minted = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let minted_at = Arc::clone(&minted);
            let fixture = Spec::new(name)
                .oracle(accounts().with_script(move |method, _, _| {
                    if method == "getLatestLedger" {
                        let open = open_authorizations_of(name, mainnet_now());
                        minted_at.store(open[0].minted_at_ms, std::sync::atomic::Ordering::SeqCst);
                        advance.upgrade().unwrap().set(open[0].expires_at_ms + 1);
                    }
                    None
                }))
                .build()
                .await;
            let (_ledger, calls) = install_ledger_double(|| Ok(()), || Ok(()));
            let (capture, _guard) = WarningCapture::capture(None);

            let run_expired = run(&fixture, &ledger_args(&fixture)).await;

            assert_eq!(
                run_expired.code(),
                "network.mainnet_authorization_refused",
                "{}",
                run_expired.envelope
            );
            assert_eq!(
                run_expired.message(),
                "the mainnet write was refused; the signature was withheld and nothing was sent"
            );
            assert!(calls.lock().unwrap().is_empty());
            capture.assert_cleanup_warning("not_open", "SignRefused");
            assert!(
                fixture
                    .open_authorizations(minted.load(std::sync::atomic::Ordering::SeqCst))
                    .is_empty()
            );
            let body = fixture.window_body();
            let mut snapshots = vec![body.clone()];
            if let Some(prepared) = body.get("prepared") {
                snapshots.push(prepared.clone());
            }
            let mut listed = 0;
            for snapshot in &snapshots {
                for auth in snapshot["authorizations"].as_array().into_iter().flatten() {
                    assert_eq!(auth["state"], "expired", "{auth}");
                    listed += 1;
                    let holds = snapshot["holds"].as_array().cloned().unwrap_or_default();
                    assert!(
                        !holds
                            .iter()
                            .any(|hold| hold["authorization_id"] == auth["id"]),
                        "{snapshot}"
                    );
                }
            }
            assert!(listed >= 1, "{body}");
            drop((_guard, _ledger, clock));

            // Pre-claim refusal on an unexpired open authorization: invalidation
            // must precede ending the attempt so the stored reason is
            // `"sign_refused"`, not `"released by its operation's end"`.
            let open_name = "mainnet-pay-preclaim-open-attach";
            let pin_entry = Arc::new(std::sync::Mutex::new(
                None::<stellar_agent_core::profile::schema::KeyringEntryRef>,
            ));
            let drop_pin = Arc::clone(&pin_entry);
            let open_fixture = Spec::new(open_name)
                .oracle(accounts().with_script(move |method, _, _| {
                    if method == "getLatestLedger"
                        && let Some(pin) = drop_pin.lock().unwrap().take()
                    {
                        keyring_core::Entry::new(&pin.service, &pin.account)
                            .unwrap()
                            .delete_credential()
                            .unwrap();
                    }
                    None
                }))
                .build()
                .await;
            *pin_entry.lock().unwrap() =
                Some(stellar_agent_core::profile::schema::policy_pin_entry_ref(
                    &open_fixture.profile().policy_window_state_key_id,
                ));
            let (_ledger, open_calls) = install_ledger_double(|| Ok(()), || Ok(()));
            let (open_capture, _open_guard) = WarningCapture::capture(None);

            let open_run = run(&open_fixture, &ledger_args(&open_fixture)).await;

            assert_eq!(
                open_run.code(),
                "network.mainnet_authorization_refused",
                "{}",
                open_run.envelope
            );
            assert!(open_calls.lock().unwrap().is_empty());
            assert!(open_capture.cleanup_warnings().is_empty());
            let open_body = open_fixture.window_body();
            let auths = open_body["authorizations"].as_array().unwrap();
            assert_eq!(auths.len(), 1, "{open_body}");
            assert_eq!(auths[0]["state"], "invalidated", "{open_body}");
            assert_eq!(auths[0]["invalidation"], "sign_refused", "{open_body}");
            assert_eq!(
                open_body["operations"]["records"][0]["state"], "not_sent",
                "{open_body}"
            );
        }

        /// An expiry inside the signer discards its late signature at the attach.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn an_expiry_inside_the_signer_is_the_attach_refusal() {
            let fixture = Spec::new("mainnet-pay-gate-expiry")
                .rules(vec![pay_rule_capped("require_approval", AMOUNT, 100)])
                .build()
                .await;
            let clock = Arc::new(stellar_agent_network::clock::set_now_ms_for_test(
                now() + CLOCK_LEAD_MS,
            ));
            let advance = Arc::clone(&clock);
            let name = fixture.name;
            let (_ledger, _calls) = install_ledger_double(
                || Ok(()),
                move || {
                    let expiry = open_authorizations_of(name, mainnet_now())[0].expires_at_ms;
                    advance.set(expiry + 1);
                    Ok(())
                },
            );
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &ledger_args(&fixture)).await;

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
            capture.assert_cleanup_warning("not_open", "SignRefused");
            assert_claim_keeps_spend(&fixture, "expired");
            assert!(fixture.sent_envelopes().await.is_empty());
            drop(clock);
        }

        /// Same-code submit stages: an expiry inside the pre-send hook is the
        /// hook's refusal.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn an_expiry_inside_the_pre_send_hook_is_the_hooks_refusal() {
            let clock = Arc::new(stellar_agent_network::clock::set_now_ms_for_test(
                now() + CLOCK_LEAD_MS,
            ));
            // The script lives on in the pooled mock server after the test,
            // so it holds the clock weakly: the override ends with `clock`.
            let advance = Arc::downgrade(&clock);
            let fixture = Spec::new("mainnet-pay-hook-expiry")
                .rules(vec![pay_rule_capped("require_approval", AMOUNT, 100)])
                .primary(accounts().with_script(move |method, index, _| {
                    if method == "getNetwork"
                        && index == 2
                        && let Some(clock) = advance.upgrade()
                    {
                        clock.set(now() + 3_600_000);
                    }
                    None
                }))
                .build()
                .await;
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &memo_args(&fixture)).await;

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
            capture.assert_cleanup_warning("not_open", "PreSendRefused");
            assert_claim_keeps_spend(&fixture, "expired");
            assert!(fixture.sent_envelopes().await.is_empty());
            drop(clock);
        }

        /// Submit refusals: another network at the submit's own probe is the
        /// submit gate's refusal, with its own code.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn another_network_at_the_submit_probe_is_the_gate_refusal() {
            let fixture = Spec::new("mainnet-pay-submit-probe")
                .rules(vec![pay_rule_capped("require_approval", AMOUNT, 100)])
                .primary(accounts().with_script(|method, index, _| {
                    (method == "getNetwork" && index == 2)
                        .then(|| get_network_result(TESTNET_PASSPHRASE))
                }))
                .build()
                .await;
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(
                run.code(),
                "network.endpoint_network_mismatch",
                "{}",
                run.envelope
            );
            capture.assert_cleanup_warning("not_open", "SubmitGateRefused");
            assert_claim_keeps_spend(&fixture, "claimed");
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// Submit refusals: a pre-existing unresolved receipt refuses at
        /// pre-sign mint with owner-only details (zero signer calls, zero
        /// minted authorizations); a competing receipt written after signing
        /// and before pre-send is the pre-send hook's refusal and keeps the
        /// claimed spend held.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_claimed_receipt_is_the_pre_send_refusal() {
            // Phase 1: pre-existing unresolved receipt refuses at mint before signing.
            let pre_fixture = Spec::new("mainnet-pay-preexisting-receipt")
                .rules(vec![pay_rule_capped("require_approval", AMOUNT, 100)])
                .build()
                .await;
            let pre_receipts =
                stellar_agent_core::profile::receipt::ReceiptStore::open(pre_fixture.name).unwrap();
            pre_receipts
                .try_begin(
                    &"ab".repeat(32),
                    &"cd".repeat(32),
                    &pre_fixture.agent.g,
                    ACCOUNT_SEQUENCE + 1,
                    0,
                    1000,
                )
                .unwrap();
            let (_ledger, signer_calls) = install_ledger_double(|| Ok(()), || Ok(()));
            let (pre_capture, _pre_guard) = WarningCapture::capture(None);
            let pre_run = run(&pre_fixture, &ledger_args(&pre_fixture)).await;
            assert_eq!(
                pre_run.code(),
                "submission.tx_already_submitted",
                "{}",
                pre_run.envelope
            );
            assert_eq!(
                pre_run.envelope["error"]["details"]["tx_hash"],
                "cd".repeat(32),
                "{}",
                pre_run.envelope
            );
            assert!(
                signer_calls.lock().unwrap().is_empty(),
                "pre-existing receipt must refuse before signer construction"
            );
            assert_no_invalidation(&pre_fixture, &pre_capture);
            assert!(pre_fixture.authorization_records().is_empty());
            assert!(pre_fixture.sent_envelopes().await.is_empty());
            drop((_pre_guard, _ledger));

            // Phase 2: competing receipt written after signing (before pre-send)
            // refuses in the pre-send hook and keeps the claimed authorization held.
            let late_name = "mainnet-pay-claimed-receipt";
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let fixture = Spec::new(late_name)
                .rules(vec![pay_rule_capped("require_approval", AMOUNT, 100)])
                .primary(accounts().with_script(move |method, index, _| {
                    if method == "getNetwork" && index == 2 {
                        let receipts =
                            stellar_agent_core::profile::receipt::ReceiptStore::open(late_name)
                                .unwrap();
                        receipts
                            .try_begin(
                                &"ab".repeat(32),
                                &"cd".repeat(32),
                                &agent,
                                ACCOUNT_SEQUENCE + 1,
                                0,
                                1000,
                            )
                            .unwrap();
                    }
                    None
                }))
                .build()
                .await;
            let (capture, _guard) = WarningCapture::capture(None);

            let late_run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(
                late_run.code(),
                "submission.tx_already_submitted",
                "{}",
                late_run.envelope
            );
            capture.assert_cleanup_warning("not_open", "PreSendRefused");
            assert_claim_keeps_spend(&fixture, "claimed");
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// Failed admission write and cleanup failures through the public CLI
        /// submission path preserve signer and send counts and retained
        /// obligations.
        #[cfg(unix)]
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn admission_write_and_cleanup_faults_preserve_obligations() {
            use std::os::unix::fs::PermissionsExt as _;
            use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
            use stellar_agent_network::policy_state::PersistedWindowStore;

            // 1. Failed admission persistence write on a distinct sequence:
            //    payment A succeeds first (creating the window state and lock),
            //    then payment B runs through bind_signing (persisting its Prepared
            //    operation), and the window directory becomes read-only right
            //    before begin_canonical_attempt so the atomic admission commit
            //    itself fails before any signer runs.
            use std::sync::atomic::{AtomicBool, Ordering};
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let arm_admission_fault = Arc::new(AtomicBool::new(false));
            let fault_triggered = Arc::new(AtomicBool::new(false));
            let fault_window_path: Arc<std::sync::Mutex<Option<std::path::PathBuf>>> =
                Arc::new(std::sync::Mutex::new(None));
            let arm_hook = Arc::clone(&arm_admission_fault);
            let triggered_hook = Arc::clone(&fault_triggered);
            let path_hook = Arc::clone(&fault_window_path);
            let primary = ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]).with_script(
                move |method, _, _| {
                    if method == "getNetwork"
                        && arm_hook.load(Ordering::SeqCst)
                        && !triggered_hook.load(Ordering::SeqCst)
                        && let Some(path) = path_hook.lock().unwrap().clone()
                        && let Ok(bytes) = std::fs::read(&path)
                        && bytes.len() > crate::common::mainnet_write_fixture::WINDOW_HMAC_TAG_BYTES
                        && let Ok(body) = serde_json::from_slice::<Value>(
                            &bytes[crate::common::mainnet_write_fixture::WINDOW_HMAC_TAG_BYTES..],
                        )
                        && body["operations"]["records"].as_array().is_some_and(|ops| {
                            ops.len() == 2 && ops.iter().any(|op| op["state"] == "prepared")
                        })
                    {
                        let dir = path.parent().unwrap();
                        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500))
                            .unwrap();
                        triggered_hook.store(true, Ordering::SeqCst);
                    }
                    None
                },
            );
            let oracle = ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]).with_script(
                |method, _, body| {
                    (method == "getTransaction").then(|| {
                        json!({
                            "status": "NOT_FOUND",
                            "txHash": body["params"]["hash"],
                            "latestLedger": 2000,
                            "oldestLedger": 1
                        })
                    })
                },
            );
            let fixture_a = Spec::new("mainnet-pay-admission-write-fault")
                .primary(primary.clone())
                .oracle(oracle)
                .rules(vec![pay_rule("allow", "")])
                .build()
                .await;
            let first = run(&fixture_a, &memo_args(&fixture_a)).await;
            assert_eq!(first.code, 0, "{}", first.envelope);
            let a_tx_hash = first.envelope["data"]["tx_hash"]
                .as_str()
                .unwrap()
                .to_owned();
            assert_eq!(fixture_a.sent_envelopes().await.len(), 1);
            let receipts_before = ReceiptStore::open(fixture_a.name).unwrap().all().unwrap();
            assert_eq!(receipts_before.len(), 1);
            assert_eq!(receipts_before[0].status, ReceiptStatus::Pending);
            let auths_before = fixture_a.authorization_records();
            let body_before = fixture_a.window_body();
            let entries_before = body_before["entries"].clone();
            let native_amount_before: Vec<&str> = entries_before
                .as_array()
                .unwrap()
                .iter()
                .filter(|b| b["bucket"] == "native")
                .flat_map(|b| b["records"].as_array().unwrap().iter())
                .map(|r| r["amount"].as_str().unwrap())
                .collect();
            let expected_amount = AMOUNT.to_string();
            assert_eq!(
                native_amount_before,
                vec![expected_amount.as_str()],
                "payment A must retain exact 1 XLM exposure amount"
            );
            let call_amount_before: Vec<&str> = entries_before
                .as_array()
                .unwrap()
                .iter()
                .filter(|b| b["bucket"] == "rate_limit")
                .flat_map(|b| b["records"].as_array().unwrap().iter())
                .map(|r| r["amount"].as_str().unwrap())
                .collect();
            assert_eq!(
                call_amount_before,
                vec!["1"],
                "payment A must retain exact 1 call-count exposure"
            );
            let invocations_before = fixture_a.audit_rows("tool_invocation").len();

            // Advance account sequence so B is a distinct sequence whose fresh
            // operation persists in bind_signing, then arm the write fault to
            // hit begin_canonical_attempt during resolve_canonical_tx_sign.
            primary.advance_sequence(&agent, 1);
            let win_dir = fixture_a.window_path().parent().unwrap().to_path_buf();
            *fault_window_path.lock().unwrap() = Some(fixture_a.window_path());
            arm_admission_fault.store(true, Ordering::SeqCst);
            let (_ledger_b, calls_b) = install_ledger_double(|| Ok(()), || Ok(()));
            let mut args_b = ledger_args(&fixture_a);
            args_b.memo_text = Some("distinct-seq-write-fault".into());
            let b_business_id = args_b.business_id.clone().unwrap();
            let (capture_b, _guard_b) = WarningCapture::capture(None);
            let refused_b = run(&fixture_a, &args_b).await;
            std::fs::set_permissions(&win_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            drop(_ledger_b);
            assert!(
                fault_triggered.load(Ordering::SeqCst),
                "fault must fire only after bind_signing persisted B's Prepared operation"
            );
            assert_eq!(refused_b.code, 1, "{}", refused_b.envelope);
            assert_eq!(
                refused_b.code(),
                "submission.record_unavailable",
                "admission commit storage failure must surface submission.record_unavailable: {}",
                refused_b.envelope
            );
            assert!(
                refused_b
                    .message()
                    .contains("The signature was withheld and nothing was sent."),
                "admission-commit failure must traverse PipelineStep::Attempt SignatureWithheld handling: {}",
                refused_b.envelope
            );
            assert_no_invalidation(&fixture_a, &capture_b);
            drop(_guard_b);
            assert!(
                calls_b.lock().unwrap().is_empty(),
                "failed admission write must refuse before signer runs: {:?}",
                *calls_b.lock().unwrap()
            );
            assert_eq!(
                fixture_a.sent_envelopes().await.len(),
                1,
                "failed admission write must send nothing"
            );
            assert_eq!(
                ReceiptStore::open(fixture_a.name).unwrap().all().unwrap(),
                receipts_before,
                "A's receipt must stay intact"
            );
            assert_eq!(
                fixture_a.authorization_records(),
                auths_before,
                "failed admission write must add no authorization and keep A intact"
            );
            let body_after = fixture_a.window_body();
            let ops_after = body_after["operations"]["records"].as_array().unwrap();
            assert_eq!(
                ops_after.len(),
                2,
                "B's Prepared operation from bind_signing must remain persisted alongside A"
            );
            let op_b = ops_after
                .iter()
                .find(|op| op["business_id"].as_str() == Some(b_business_id.as_str()))
                .expect("B's persisted operation record");
            assert_eq!(
                op_b["state"], "prepared",
                "failed admission commit must leave B in prepared state: {op_b}"
            );
            assert!(
                op_b.get("attempts")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty),
                "failed admission commit must record no attempt on B: {op_b}"
            );
            let op_b_id = op_b["id"].as_str().unwrap();
            let op_b_commits: Vec<&str> = op_b["commit_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap())
                .collect();
            assert_eq!(
                body_after["entries"], entries_before,
                "A's exact retained window entries and amounts must be unchanged"
            );
            assert!(
                body_after
                    .get("holds")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty),
                "failed admission commit must leave zero open holds for B"
            );
            assert_eq!(
                body_after["accounting_expiries"], body_before["accounting_expiries"],
                "failed admission commit must preserve accounting expiry obligations"
            );
            let reservations = PersistedWindowStore::for_profile(fixture_a.name)
                .pending_reservations(&fixture_a.profile())
                .unwrap();
            assert_eq!(reservations.len(), 1);
            assert_eq!(reservations[0].tx_hash, a_tx_hash);
            let b_transitions: Vec<Value> = fixture_a
                .audit_rows("operation_transition")
                .into_iter()
                .filter(|row| row["operation_id"].as_str() == Some(op_b_id))
                .collect();
            let prepared_row = b_transitions
                .iter()
                .find(|row| row.get("from_state").is_none() && row["step"] == "prepared")
                .expect("bind_signing must audit B's Prepared opening");
            assert!(
                op_b_commits.contains(&prepared_row["commit_id"].as_str().unwrap()),
                "B's persisted commit_ids must include its committed Prepared row"
            );
            let authorized_row = b_transitions
                .iter()
                .find(|row| row["from_state"] == "prepared" && row["step"] == "authorized")
                .expect(
                    "begin_canonical_attempt must reach Authorized admission audit before storage refusal",
                );
            let sending_row = b_transitions
                .iter()
                .find(|row| row["from_state"] == "authorized" && row["step"] == "sending")
                .expect(
                    "begin_canonical_attempt must reach Sending admission audit before storage refusal",
                );
            assert_eq!(
                authorized_row["commit_id"], sending_row["commit_id"],
                "Authorized and Sending audit rows belong to the same atomic admission commit"
            );
            assert!(
                !op_b_commits.contains(&sending_row["commit_id"].as_str().unwrap()),
                "failed admission commit's Sending audit row must not appear in persisted commit_ids"
            );
            assert!(
                b_transitions.iter().all(|row| !matches!(
                    row["step"].as_str(),
                    Some("sent_outcome_unknown" | "succeeded" | "failed")
                )),
                "failed admission commit must emit no post-send transition for B: {b_transitions:?}"
            );
            assert_eq!(
                fixture_a.audit_rows("tool_invocation").len(),
                invocations_before,
                "failed admission commit must add no submission tool_invocation audit row"
            );

            // 2a. Pre-claim cleanup failure: the oracle observation makes the
            //     window directory read-only after admission. Both the claim
            //     and invalidation cleanup fail before the device opens.
            //     The obligation stays visible and held rather than dropped.
            let cleanup_slot = Arc::new(std::sync::Mutex::new(None::<std::path::PathBuf>));
            let lock_cleanup = Arc::clone(&cleanup_slot);
            let fixture_cleanup = Spec::new("mainnet-pay-preclaim-cleanup-fault")
                .rules(vec![pay_rule_capped("require_approval", AMOUNT, 100)])
                .oracle(accounts().with_script(move |method, _, _| {
                    if method == "getLatestLedger" {
                        let directory = lock_cleanup.lock().unwrap().clone().unwrap();
                        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o500))
                            .unwrap();
                    }
                    None
                }))
                .build()
                .await;
            let cleanup_dir = fixture_cleanup
                .window_path()
                .parent()
                .unwrap()
                .to_path_buf();
            *cleanup_slot.lock().unwrap() = Some(cleanup_dir.clone());
            let (_ledger_c, calls_c) = install_ledger_double(|| Ok(()), || Ok(()));
            let cleanup_run = run(&fixture_cleanup, &ledger_args(&fixture_cleanup)).await;
            std::fs::set_permissions(&cleanup_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            drop(_ledger_c);
            assert_eq!(cleanup_run.code, 1, "{}", cleanup_run.envelope);
            assert!(calls_c.lock().unwrap().is_empty());
            assert!(fixture_cleanup.sent_envelopes().await.is_empty());
            let cleanup_auths = fixture_cleanup.authorization_records();
            assert_eq!(cleanup_auths.len(), 1);
            assert_eq!(cleanup_auths[0]["state"], "open");
            let cleanup_holds = fixture_cleanup.window_body()["holds"]
                .as_array()
                .unwrap()
                .clone();
            assert!(
                cleanup_holds.iter().any(|h| h["bucket"] == "native"
                    && h["amount"].as_str() == Some(expected_amount.as_str())),
                "failed cleanup must retain exact {AMOUNT} stroops native hold: {cleanup_holds:?}"
            );
            assert!(
                fixture_cleanup
                    .audit_rows("operation_transition")
                    .iter()
                    .any(|row| row["from_state"] == "authorized" && row["step"] == "sending"),
                "pre-claim cleanup failure must retain committed Sending transition audit"
            );

            // 2b. Post-claim handoff + cleanup failure: signer succeeds (claim
            //     committed), then receipt persistence fails because the
            //     receipts directory becomes read-only before pre-send; the
            //     claimed obligation remains held and blocks a follow-up send.
            let handoff_name = "mainnet-pay-postclaim-cleanup-fault";
            let locked_receipts_dir: Arc<std::sync::Mutex<Option<std::path::PathBuf>>> =
                Arc::new(std::sync::Mutex::new(None));
            let lock_slot = Arc::clone(&locked_receipts_dir);
            let fixture_handoff = Spec::new(handoff_name)
                .rules(vec![pay_rule_capped("require_approval", AMOUNT, 100)])
                .primary(accounts().with_script(move |method, index, _| {
                    if method == "getNetwork" && index == 2 {
                        let dir =
                            stellar_agent_core::profile::receipt::default_receipts_dir().unwrap();
                        std::fs::create_dir_all(&dir).unwrap();
                        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500))
                            .unwrap();
                        *lock_slot.lock().unwrap() = Some(dir);
                    }
                    None
                }))
                .build()
                .await;
            let (_ledger_h, calls_h) = install_ledger_double(|| Ok(()), || Ok(()));
            let handoff_run = run(&fixture_handoff, &ledger_args(&fixture_handoff)).await;
            if let Some(dir) = locked_receipts_dir.lock().unwrap().take() {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            drop(_ledger_h);
            assert_eq!(handoff_run.code, 1, "{}", handoff_run.envelope);
            assert_eq!(handoff_run.code(), "submission.record_unavailable");
            assert_eq!(
                handoff_run.envelope["error"]["message"],
                "the submission could not be durably recorded, so nothing was sent: the submission receipt could not be written: receipt store I/O error: PermissionDenied"
            );
            let receipts_dir =
                stellar_agent_core::profile::receipt::default_receipts_dir().unwrap();
            let lock_filename = format!("{handoff_name}.json.lock");
            let serialized = serde_json::to_string(&handoff_run.envelope).unwrap();
            for marker in [
                receipts_dir.parent().unwrap().to_str().unwrap(),
                receipts_dir.to_str().unwrap(),
                &lock_filename,
            ] {
                stellar_agent_test_support::rejected_value::assert_no_marker_in_text(
                    &serialized,
                    marker,
                );
            }
            assert_eq!(*calls_h.lock().unwrap(), ["construct", "sign_tx_payload"]);
            assert!(fixture_handoff.sent_envelopes().await.is_empty());
            assert_claim_keeps_spend(&fixture_handoff, "claimed");

            // Follow-up payment at the same (source, sequence) refuses pre-sign
            // without running a second signer.
            let (_ledger_f, calls_f) = install_ledger_double(|| Ok(()), || Ok(()));
            let mut followup_args = ledger_args(&fixture_handoff);
            followup_args.memo_text = Some("after-postclaim-fault".into());
            let followup = run(&fixture_handoff, &followup_args).await;
            drop(_ledger_f);
            assert_eq!(
                followup.code(),
                "submission.tx_already_submitted",
                "{}",
                followup.envelope
            );
            assert!(
                calls_f.lock().unwrap().is_empty(),
                "claimed obligation must refuse follow-up before signer runs"
            );
            assert!(fixture_handoff.sent_envelopes().await.is_empty());
        }

        /// Invalidation failure: a store the invalidation cannot lock is
        /// logged once by the helper, and the device's refusal is what the
        /// operator sees.
        #[cfg(unix)]
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_failed_invalidation_keeps_the_original_refusal() {
            use std::os::unix::fs::PermissionsExt as _;
            let fixture = Spec::new("mainnet-pay-invalidation-failure").build().await;
            let dir = fixture.window_path().parent().unwrap().to_path_buf();
            let locked = dir.clone();
            let (_ledger, calls) = install_ledger_double(
                move || {
                    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
                        .unwrap();
                    Err(device_error())
                },
                || Ok(()),
            );
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &ledger_args(&fixture)).await;

            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                run.code(),
                "wallet_state.hardware_not_found",
                "{}",
                run.envelope
            );
            assert!(!calls.lock().unwrap().contains(&"sign_tx_payload"));
            assert!(fixture.sent_envelopes().await.is_empty());
            capture.assert_cleanup_warning("store_unavailable", "SignerUnavailable");
        }

        /// The `sendTransaction` answer of a transaction the network refused
        /// with a bad sequence.
        fn refused_send(body: &Value) -> Value {
            json!({
                "status": "ERROR",
                "hash": send_transaction_hash_hex(body, MAINNET_PASSPHRASE),
                "latestLedger": 1001,
                "latestLedgerCloseTime": "1700000000",
                "errorResultXdr": "AAAAAAAAAGT////7AAAAAA=="
            })
        }

        /// Consumed record: a receipt mark that fails or a send refused after
        /// the consume finds the record used; the helper logs that once and the
        /// submit's code stays. The failed mark sent nothing, so its answer
        /// carries no details.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_refused_send_after_the_consume_keeps_the_submit_code() {
            let fixture = Spec::new("mainnet-pay-consumed")
                .primary(accounts().with_script(|method, _, body| {
                    (method == "sendTransaction").then(|| refused_send(body))
                }))
                .build()
                .await;
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_ne!(run.code(), "network.mainnet_authorization_refused");
            assert!(run.code().starts_with("submission."), "{}", run.envelope);
            capture.assert_cleanup_warning("not_open", "PreSendRefused");

            let fixture = Spec::new("mainnet-pay-mark-failed").build().await;
            let (capture, _guard) = WarningCapture::capture(None);
            let failed_mark = &stellar_agent_network::submission_record::FAIL_MARK_SUBMITTED;
            failed_mark.store(true, std::sync::atomic::Ordering::SeqCst);
            let run = self::run(&fixture, &memo_args(&fixture)).await;
            failed_mark.store(false, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                run.code(),
                "submission.record_unavailable",
                "{}",
                run.envelope
            );
            assert!(
                run.envelope["error"].get("details").is_none(),
                "{}",
                run.envelope
            );
            capture.assert_cleanup_warning("not_open", "PreSendRefused");
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// Tombstone and holds: a send the primary refuses is a claim no
        /// independent answer confirms, so the payment's window rows stand
        /// and another payment under a cap admitting one is denied.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_refused_send_keeps_its_window_rows() {
            let fixture = Spec::new("mainnet-pay-refused-held")
                .rules(vec![pay_rule_capped("require_approval", AMOUNT, 100)])
                .primary(accounts().with_script(|method, index, body| {
                    (method == "sendTransaction" && index == 0).then(|| refused_send(body))
                }))
                .build()
                .await;

            let first = run(&fixture, &memo_args(&fixture)).await;
            // Another payment, not a resend of the refused bytes, which the
            // receipt gate keeps refusing.
            let mut other = memo_args(&fixture);
            other.memo_text = Some("invoice 8".to_owned());
            let second = run(&fixture, &other).await;

            assert_eq!(first.code(), "submission.tx_timeout", "{}", first.envelope);
            let sent = fixture.sent_envelopes().await;
            let details = &first.envelope["error"]["details"];
            assert_eq!(
                details["envelope_hash"],
                stellar_agent_network::envelope_hash_hex(&sent[0])
            );
            assert_eq!(details["recovery"]["result"], "NeedsEvidence");
            assert!(
                details["recovery"]["earliest_retry_ms"].is_u64(),
                "{details}"
            );
            assert_eq!(fixture.pending_reservations(), 1, "the hold stands");
            assert_eq!(
                second.code(),
                "policy.deny.per_period_cap_exceeded",
                "{}",
                second.envelope
            );
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
        }

        /// A `getTransaction` answer reporting the transaction failed with
        /// a bad sequence.
        fn failed_confirmation() -> Value {
            json!({
                "status": "FAILED",
                "latestLedger": 1006,
                "oldestLedger": 1,
                "resultXdr": "AAAAAAAAAGT////7AAAAAA=="
            })
        }

        /// A confirmation the primary and the oracle both answer `FAILED`
        /// exits with the oracle's failure, and its reservation stands: a
        /// reported failure does not release possible spending. The oracle's
        /// answer names the requested transaction hash, as a real `FAILED`
        /// answer does.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_failed_confirmation_the_oracle_confirms_keeps_the_reservation() {
            let run = oracle_failed_run("mainnet-pay-failed-witnessed", |_, _| {}).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.code(), "ledger.op_failed", "{}", run.envelope);
        }

        /// Runs a payment whose primary answers `FAILED` with a bad sequence
        /// and whose oracle answers `FAILED` with an insufficient fee naming
        /// the requested hash, after `edit` changes the oracle's answer, which
        /// it receives with the requested hash. One send happens, and the
        /// reservation stands whatever the oracle says.
        /// A change to the oracle's answer, given the requested hash.
        type AnswerEdit = fn(&mut Value, &str);

        async fn oracle_failed_run(label: &'static str, edit: AnswerEdit) -> Run {
            let fixture = Spec::new(label)
                .primary(accounts().with_script(|method, _, _| {
                    (method == "getTransaction").then(failed_confirmation)
                }))
                .oracle(accounts().with_script(move |method, _, body| {
                    // The oracle reports an insufficient fee, so the failure
                    // that settles names the oracle's answer.
                    (method == "getTransaction").then(|| {
                        let requested = body["params"]["hash"].as_str().unwrap().to_owned();
                        let mut answer = failed_confirmation();
                        answer["resultXdr"] = json!("AAAAAAAAAGT////3AAAAAA==");
                        answer["txHash"] = json!(requested);
                        edit(&mut answer, &requested);
                        answer
                    })
                }))
                .build()
                .await;
            let run = run(&fixture, &memo_args(&fixture)).await;
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
            assert_eq!(fixture.pending_reservations(), 1, "the reservation stands");
            run
        }

        /// An oracle `FAILED` answer that names another transaction, or no
        /// transaction, confirms nothing: the payment exits with the timeout
        /// shape and its reservation stands.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_oracle_failure_for_another_hash_times_out_and_stands() {
            let other = oracle_failed_run("mainnet-pay-oracle-other-hash", |answer, _| {
                answer["txHash"] = json!("00".repeat(32));
            })
            .await;
            assert_eq!(other.code(), "submission.tx_timeout", "{}", other.envelope);
            let missing = oracle_failed_run("mainnet-pay-oracle-no-hash", |answer, _| {
                answer.as_object_mut().unwrap().remove("txHash");
            })
            .await;
            assert_eq!(
                missing.code(),
                "submission.tx_timeout",
                "{}",
                missing.envelope
            );
        }

        /// An oracle `FAILED` answer for the requested hash whose result is
        /// missing, does not decode, or reports success confirms nothing.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_oracle_failure_without_a_usable_result_times_out_and_stands() {
            let edits: [(&str, AnswerEdit); 3] = [
                ("mainnet-pay-oracle-no-result", |answer, _| {
                    answer.as_object_mut().unwrap().remove("resultXdr");
                }),
                ("mainnet-pay-oracle-bad-result", |answer, _| {
                    answer["resultXdr"] = json!("AAAA");
                }),
                ("mainnet-pay-oracle-success-result", |answer, _| {
                    // A `txSuccess` result without operations.
                    answer["resultXdr"] = json!("AAAAAAAAAGQAAAAAAAAAAAAAAAA=");
                }),
            ];
            for (label, edit) in edits {
                let run = oracle_failed_run(label, edit).await;
                assert_eq!(
                    run.code(),
                    "submission.tx_timeout",
                    "{label}: {}",
                    run.envelope
                );
            }
        }

        /// The oracle's hash is compared as bytes: an uppercase or mixed-case
        /// spelling of the requested hash confirms the oracle's failure.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_oracle_failure_hash_in_any_case_confirms_the_failure() {
            let edits: [(&str, AnswerEdit); 2] = [
                ("mainnet-pay-oracle-upper", |answer, requested| {
                    answer["txHash"] = json!(requested.to_ascii_uppercase());
                }),
                ("mainnet-pay-oracle-mixed", |answer, requested| {
                    let mixed: String = requested
                        .chars()
                        .enumerate()
                        .map(|(i, ch)| {
                            if i % 2 == 0 {
                                ch.to_ascii_uppercase()
                            } else {
                                ch
                            }
                        })
                        .collect();
                    answer["txHash"] = json!(mixed);
                }),
            ];
            for (label, edit) in edits {
                let run = oracle_failed_run(label, edit).await;
                assert_eq!(run.code(), "ledger.op_failed", "{label}: {}", run.envelope);
            }
        }

        /// A confirmation the primary answers `FAILED` and the oracle reports
        /// applied is no failure: the payment exits with the timeout shape
        /// and its reservation stands for reconciliation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_failed_confirmation_the_oracle_reports_applied_stands() {
            let fixture = Spec::new("mainnet-pay-failed-unwitnessed")
                .primary(accounts().with_script(|method, _, _| {
                    (method == "getTransaction").then(failed_confirmation)
                }))
                .build()
                .await;

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.code(), "submission.tx_timeout", "{}", run.envelope);
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
            assert_eq!(fixture.pending_reservations(), 1, "the reservation stands");
            assert!(
                fixture
                    .oracle_methods()
                    .await
                    .iter()
                    .any(|method| method == "getTransaction"),
                "the oracle is asked about the failure"
            );
        }

        /// Sizing: the native-pay rule's amount cap and rate limit each hold
        /// one entry, and the bound recorder carries both.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_bound_recorder_carries_the_amount_and_call_entries() {
            let fixture = Spec::new("mainnet-pay-sizing").build().await;

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let bound = bound_recorders_on_this_thread();
            assert_eq!(bound.len(), 1);
            assert!(bound[0].contains("window_entry_count: 2"), "{}", bound[0]);
        }

        /// Sizing: the amount cap counts each reported payment once, so the
        /// third payment under a two-payment cap is denied. Each reported
        /// success keeps its reservation as possible spending.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_amount_cap_counts_each_payment_once() {
            for (name, decision) in [
                ("mainnet-pay-amount-cap", "require_approval"),
                ("mainnet-pay-amount-cap-allow", "allow"),
            ] {
                let fixture = Spec::new(name)
                    .rules(vec![pay_rule_capped(decision, 2 * AMOUNT, 100)])
                    .build()
                    .await;

                let first = run(&fixture, &memo_args(&fixture)).await;
                assert_eq!(first.code, 0, "{}", first.envelope);
                assert_eq!(
                    fixture.pending_reservations(),
                    1,
                    "the first payment stays reserved"
                );
                let second = run(&fixture, &memo_args(&fixture)).await;
                assert_eq!(second.code, 0, "{}", second.envelope);
                assert_eq!(
                    fixture.pending_reservations(),
                    2,
                    "both payments stay reserved"
                );
                let third = run(&fixture, &memo_args(&fixture)).await;

                assert_eq!(
                    third.code(),
                    "policy.deny.per_period_cap_exceeded",
                    "{}",
                    third.envelope
                );
            }
        }

        /// Sizing: the rate limit counts each reported payment once, so the
        /// third payment under a two-call limit is denied. Each reported
        /// success keeps its reservation as possible spending.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_rate_limit_counts_each_payment_once() {
            for (name, decision) in [
                ("mainnet-pay-rate-limit", "require_approval"),
                ("mainnet-pay-rate-limit-allow", "allow"),
            ] {
                let fixture = Spec::new(name)
                    .rules(vec![pay_rule_capped(decision, 100 * AMOUNT, 2)])
                    .build()
                    .await;

                let first = run(&fixture, &memo_args(&fixture)).await;
                assert_eq!(first.code, 0, "{}", first.envelope);
                assert_eq!(
                    fixture.pending_reservations(),
                    1,
                    "the first payment stays reserved"
                );
                let second = run(&fixture, &memo_args(&fixture)).await;
                assert_eq!(second.code, 0, "{}", second.envelope);
                assert_eq!(
                    fixture.pending_reservations(),
                    2,
                    "both payments stay reserved"
                );
                let third = run(&fixture, &memo_args(&fixture)).await;

                assert_eq!(
                    third.code(),
                    "policy.deny.rate_limit_exceeded",
                    "{}",
                    third.envelope
                );
            }
        }

        /// The margin at which the 1 XLM debit alone passes the reserve and
        /// the debit plus any fee crosses it.
        const FEE_CROSSING_MARGIN: i64 = BALANCE - AMOUNT - RESERVE;

        /// Fee in the policy arguments, mainnet: the fee alone crosses the
        /// reserve, so the policy denies before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_fee_counts_toward_the_reserve_on_mainnet() {
            let fixture = Spec::new("mainnet-pay-fee-reserve")
                .rules(vec![pay_rule(
                    "allow",
                    &minimum_reserve(FEE_CROSSING_MARGIN),
                )])
                .build()
                .await;

            let run = run(&fixture, &memo_args(&fixture)).await;

            assert_refused_before_confirmation(
                &fixture,
                &run,
                "policy.deny.minimum_reserve_breached",
            )
            .await;
        }

        /// A matched balance floor reads the operating account after the
        /// build over a covered window. A balance the debit and fee take
        /// below the floor refuses `account.floor_refused` and neither
        /// confirms, records, nor sends. A funded one signs and sends once,
        /// through the resolver's locked floor admission.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_floor_reads_the_observed_account_on_mainnet() {
            for (name, min_stroops, code) in [
                ("mainnet-pay-floor-low", BALANCE, "account.floor_refused"),
                ("mainnet-pay-floor-funded", 1, ""),
            ] {
                let agent =
                    stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
                let fixture = Spec::new(name)
                    .primary(
                        ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER])
                            .entries_at_readiness_ledger(),
                    )
                    .rules(vec![pay_rule("allow", &balance_floor(min_stroops))])
                    .build()
                    .await;
                fixture.cover_native_history();

                let run = run(&fixture, &memo_args(&fixture)).await;

                if code.is_empty() {
                    assert_eq!(run.code, 0, "{}", run.envelope);
                    assert_eq!(
                        fixture.authorization_records().len(),
                        1,
                        "one authorization record"
                    );
                    assert_eq!(fixture.sent_envelopes().await.len(), 1, "sent once");
                    continue;
                }
                assert_refused_before_confirmation(&fixture, &run, code).await;
                let methods = fixture.primary_methods().await;
                assert_eq!(
                    methods.iter().filter(|m| *m == "getHealth").count(),
                    3,
                    "the floor read checks readiness again, and the refusal precedes signing \
                     resolution: {methods:?}"
                );
            }
            // The floor reads the source, not the payee: a payee holding
            // twice the source's balance would pass this floor.
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let fixture = Spec::new("mainnet-pay-floor-rich-payee")
                .primary(
                    ClassicRpc::mainnet(&[&agent, ISSUER])
                        .with_entry(
                            crate::test_rpc::account_key(DESTINATION),
                            stellar_agent_test_support::xdr_fixtures::account_entry_xdr_with_seq(
                                DESTINATION,
                                2 * BALANCE,
                                0,
                                1,
                            ),
                        )
                        .entries_at_readiness_ledger(),
                )
                .rules(vec![pay_rule("allow", &balance_floor(BALANCE))])
                .build()
                .await;
            fixture.cover_native_history();
            let run = run(&fixture, &memo_args(&fixture)).await;
            assert_refused_before_confirmation(&fixture, &run, "account.floor_refused").await;
            let methods = fixture.primary_methods().await;
            assert_eq!(
                methods.iter().filter(|m| *m == "getHealth").count(),
                3,
                "the source's floor read refuses before signing resolution: {methods:?}"
            );
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_floor_unread_denial_renders_the_pay_policy_envelope_on_mainnet() {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let fixture = Spec::new("mainnet-pay-floor-unread-wire")
                .primary(
                    ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER])
                        .entries_at_readiness_ledger(),
                )
                .rules(vec![pay_rule("allow", &balance_floor(1))])
                .build()
                .await;
            let signs_before =
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
            crate::common::render::take_rendered_for_test();
            let code = run_with_dependencies(
                &memo_args(&fixture),
                fixture.loader(),
                fixture.initializer(),
            )
            .await;
            let raw = crate::test_rpc::last_rendered_raw();
            assert_eq!(code, 1, "{raw}");
            assert_eq!(
                crate::test_rpc::normalize_request_id(&raw),
                r#"{"ok":false,"error":{"code":"account.unread","message":"pay operation denied by operator policy"},"request_id":"REQUEST_ID"}"#
            );
            assert_eq!(
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(),
                signs_before
            );
            assert!(fixture.sent_envelopes().await.is_empty());
            assert!(fixture.authorization_records().is_empty());
            fixture.assert_no_consent_ceremony();
        }

        /// A testnet payment from the fixture's agent through its primary,
        /// naming no business id.
        fn testnet_args(fixture: &MainnetFixture) -> PayArgs {
            let mut args = memo_args(fixture);
            args.network = None;
            args.secret_env = Some(AGENT_VAR.to_owned());
            args.business_id = None;
            args
        }

        /// Fee in the policy arguments, testnet: the same rule denies the
        /// full pipeline before it submits.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_fee_counts_toward_the_reserve_on_testnet() {
            let fixture = Spec::new("testnet-pay-fee-reserve")
                .testnet()
                .primary(ClassicRpc::testnet(&[
                    &stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED),
                    DESTINATION,
                ]))
                .rules(vec![pay_rule(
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

        /// An `approval_above` escalation of an `allow` rule on testnet
        /// refuses the full pipeline with `policy.approval_required` and
        /// points to MCP. It resolves no signer, sends nothing, and parks no
        /// pending entry.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_approval_above_escalation_refuses_on_testnet() {
            let threshold = AMOUNT / 2;
            let fixture = Spec::new("testnet-pay-approval-above")
                .testnet()
                .primary(ClassicRpc::testnet(&[
                    &stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED),
                    DESTINATION,
                ]))
                .rules(vec![pay_rule(
                    "allow",
                    &format!(
                        "{{ kind = \"approval_above\", asset = \"native\", max_stroops = \"{threshold}\" }},\n"
                    ),
                )])
                .build()
                .await;
            let before = signer_resolutions_on_this_thread();

            let run = run(&fixture, &testnet_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.code(), "policy.approval_required", "{}", run.envelope);
            assert_eq!(
                run.message(),
                "pay operation requires approval; use the MCP server for two-phase approval"
            );
            assert_eq!(signer_resolutions_on_this_thread(), before, "no signature");
            assert!(fixture.sent_envelopes().await.is_empty(), "no submission");
            assert!(fixture.pending_entries().is_empty());
            assert!(fixture.audit_rows("value_action_pending").is_empty());
        }

        /// A mainnet and a testnet payment to M0 and M17 of the allowlisted
        /// base each write an audit payment leg whose `destination_sha256` is
        /// the SHA-256 of the complete M address. No audit row holds the
        /// complete address.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn muxed_payment_audit_leg_hashes_the_complete_destination() {
            use sha2::Digest as _;
            let key = stellar_strkey::ed25519::PublicKey::from_string(DESTINATION)
                .unwrap()
                .0;
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            for (name, id, testnet) in [
                ("mainnet-pay-muxed-audit-m0", 0, false),
                ("mainnet-pay-muxed-audit-m17", 17, false),
                ("testnet-pay-muxed-audit-m0", 0, true),
                ("testnet-pay-muxed-audit-m17", 17, true),
            ] {
                let destination = format!(
                    "{}",
                    stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }
                );
                let spec = Spec::new(name).rules(vec![pay_rule("allow", "")]);
                let spec = if testnet {
                    spec.testnet()
                        .primary(ClassicRpc::testnet(&[&agent, DESTINATION]))
                } else {
                    spec
                };
                let fixture = spec.build().await;
                let mut args = if testnet {
                    testnet_args(&fixture)
                } else {
                    mainnet_args(&fixture)
                };
                args.destination = destination.clone();

                let run = run(&fixture, &args).await;

                assert_eq!(run.code, 0, "{name}: {}", run.envelope);
                assert_eq!(fixture.sent_envelopes().await.len(), 1, "{name}");
                let redacted =
                    stellar_agent_core::observability::redact_strkey_first5_last5(&destination);
                let expected =
                    stellar_agent_core::hex::encode(&sha2::Sha256::digest(destination.as_bytes()));
                let rows = fixture.audit_rows("value_action_pending");
                let legs: Vec<&Value> = rows
                    .iter()
                    .filter_map(|row| row["legs"].as_array())
                    .flatten()
                    .collect();
                assert_eq!(legs.len(), 1, "{name}: {rows:?}");
                assert_eq!(legs[0]["action"], "payment", "{name}");
                assert_eq!(legs[0]["destination_redacted"], redacted.as_str(), "{name}");
                assert_eq!(
                    legs[0]["destination_sha256"],
                    expected.as_str(),
                    "{name}: the leg carries the complete destination's SHA-256"
                );
                let log = std::fs::read_to_string(&fixture.profile().audit_log_path).unwrap();
                assert!(
                    !log.contains(&destination),
                    "{name}: no audit row holds the complete destination"
                );
            }
        }

        use crate::common::mainnet_write_fixture::TRUSTLINE_ASSET;

        /// The fixture destination's G base, M0, and maximum-ID M address.
        fn destination_forms() -> [String; 3] {
            let key = stellar_strkey::ed25519::PublicKey::from_string(DESTINATION)
                .unwrap()
                .0;
            let m = |id| {
                format!(
                    "{}",
                    stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }
                )
            };
            [DESTINATION.to_owned(), m(0), m(u64::MAX)]
        }

        /// The literal M0 and maximum-ID forms of the fixture destination.
        const DESTINATION_M0: &str =
            "MBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWAAAAAAAAAAAACKJY";
        const DESTINATION_MMAX: &str =
            "MBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMX77777777777752TU";

        /// Each fixture destination form with the literal SHA-256 and
        /// redaction its audit leg records.
        const HASHED_FORMS: [(&str, &str, &str); 3] = [
            (
                DESTINATION,
                "8419e4131cc68b0c89dc835394a978dc8cf090e5118e60af862c515c5b787483",
                "GBPXX...MWIVL",
            ),
            (
                DESTINATION_M0,
                "64e93b350686c45c3c01d84623636a6f40323d247be272b220d98744292907b4",
                "MBPXX...ACKJY",
            ),
            (
                DESTINATION_MMAX,
                "ce738b37887ec1ae76a1c81c5140596d400dc64a883fccc4f13605822726b99b",
                "MBPXX...752TU",
            ),
        ];

        /// The pay rule for the pinned trustline asset in place of native.
        fn issued_pay_rule() -> String {
            pay_rule("allow", "").replace("\"native\"", &format!("\"{TRUSTLINE_ASSET}\""))
        }

        /// `rule` and its copy for the staged commit tool the staged gate
        /// evaluates.
        fn with_commit_rule(rule: String) -> Vec<String> {
            let commit = rule.replace("tool = \"stellar_pay\"", "tool = \"stellar_pay_commit\"");
            vec![rule, commit]
        }

        /// A testnet fixture whose primary reports the agent, the
        /// destination, and the agent's trustline to the pinned asset.
        async fn testnet_fixture(name: &'static str, rules: Vec<String>) -> MainnetFixture {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let (code, issuer) = TRUSTLINE_ASSET.split_once(':').unwrap();
            let (key, entry) =
                crate::test_rpc::trustline_xdr(&agent, code, issuer, 500_000_000, i64::MAX, 1);
            Spec::new(name)
                .testnet()
                .primary(ClassicRpc::testnet(&[&agent, DESTINATION]).with_entry(key, entry))
                .rules(rules)
                .build()
                .await
        }

        /// Asserts that the one payment leg of the fixture's pending rows
        /// carries the literal SHA-256 and redaction of `destination`, the
        /// gate-sized `amount` and `asset`, and that no row holds the
        /// complete text.
        pub(crate) fn assert_hashed_leg(
            fixture: &MainnetFixture,
            label: &str,
            destination: &str,
            amount: &str,
            asset: &str,
        ) {
            let (_, sha256, redacted) = HASHED_FORMS
                .into_iter()
                .find(|(form, _, _)| *form == destination)
                .unwrap();
            let rows = fixture.audit_rows("value_action_pending");
            let legs: Vec<&Value> = rows
                .iter()
                .filter_map(|row| row["legs"].as_array())
                .flatten()
                .collect();
            assert_eq!(legs.len(), 1, "{label}: {rows:?}");
            assert_eq!(legs[0]["action"], "payment", "{label}");
            assert_eq!(legs[0]["destination_sha256"], sha256, "{label}");
            assert_eq!(legs[0]["destination_redacted"], redacted, "{label}");
            assert_eq!(legs[0]["amount"], amount, "{label}: {}", legs[0]);
            assert_eq!(legs[0]["asset"], asset, "{label}: {}", legs[0]);
            let log = std::fs::read_to_string(&fixture.profile().audit_log_path).unwrap();
            assert!(
                !log.contains(destination),
                "{label}: no row holds the address"
            );
        }

        async fn assert_sent_payment_terms(
            fixture: &MainnetFixture,
            result: &Value,
            destination: &str,
            asset: &str,
        ) {
            use stellar_agent_core::envelope_decode::{
                ClassicOperation, ClassicTransactionKind, classic_summary,
            };
            use stellar_agent_core::profile::receipt::{
                PaymentDestinations, ReceiptStatus, ReceiptStore,
            };
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1, "one endpoint send");
            assert_eq!(
                classic_summary(&sent[0], ClassicTransactionKind::Payment)
                    .unwrap()
                    .operation,
                ClassicOperation::Payment {
                    destination: destination.to_owned(),
                    asset: if asset == "native" { "XLM" } else { asset }.to_owned(),
                    amount_stroops: 10_000_000,
                },
                "the sent XDR retains the complete payment terms"
            );
            assert_eq!(result["data"]["envelope_xdr"], sent[0]);
            let receipts = ReceiptStore::open(fixture.name).unwrap().all().unwrap();
            assert_eq!(receipts.len(), 1);
            if fixture.profile().chain_id.is_mainnet() {
                assert_eq!(receipts[0].status, ReceiptStatus::Pending);
                assert_eq!(receipts[0].ledger, None);
            } else {
                assert_eq!(receipts[0].status, ReceiptStatus::Success);
                assert_eq!(
                    receipts[0].ledger.map(u64::from),
                    result["data"]["ledger"].as_u64()
                );
            }
            assert_eq!(
                receipts[0].tx_hash,
                result["data"]["tx_hash"].as_str().unwrap()
            );
            assert_eq!(
                receipts[0].destinations,
                if destination.starts_with('M') {
                    PaymentDestinations::Single(destination.to_owned())
                } else {
                    PaymentDestinations::None
                }
            );
            let body = fixture.window_body();
            let debits: Vec<_> = body["entries"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|bucket| bucket["records"].as_array().unwrap())
                .filter(|record| record["amount"] == "10000000")
                .collect();
            assert_eq!(debits.len(), 1, "one persisted payment debit: {body}");
            assert_eq!(debits[0]["status"], "exposure");
        }

        /// The CLI staged submit and the full run each record a payment leg
        /// hashing the complete G, M0, and maximum-ID destination, native
        /// and issued, with the literal digest and redaction.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn every_payment_recorder_hashes_the_complete_destination() {
            assert_eq!(destination_forms()[1], DESTINATION_M0);
            assert_eq!(destination_forms()[2], DESTINATION_MMAX);
            let names: [[&'static str; 2]; 6] = [
                ["recorder-g-native-staged", "recorder-g-native-full"],
                ["recorder-m0-native-staged", "recorder-m0-native-full"],
                ["recorder-mmax-native-staged", "recorder-mmax-native-full"],
                ["recorder-g-issued-staged", "recorder-g-issued-full"],
                ["recorder-m0-issued-staged", "recorder-m0-issued-full"],
                ["recorder-mmax-issued-staged", "recorder-mmax-issued-full"],
            ];
            for (index, [staged_name, full_name]) in names.into_iter().enumerate() {
                let issued = index >= 3;
                let destination = &destination_forms()[index % 3];
                let (rules, asset, asset_text) = if issued {
                    (
                        with_commit_rule(issued_pay_rule()),
                        TRUSTLINE_ASSET,
                        "1 USDC",
                    )
                } else {
                    (with_commit_rule(pay_rule("allow", "")), "native", "1 XLM")
                };
                let with_destination = |fixture: &MainnetFixture| {
                    let mut args = testnet_args(fixture);
                    args.destination = destination.clone();
                    args.asset = if issued { TRUSTLINE_ASSET } else { "native" }.to_owned();
                    args.amount = asset_text.to_owned();
                    args
                };

                let fixture = testnet_fixture(staged_name, rules.clone()).await;
                let mut build = with_destination(&fixture);
                build.build_only = true;
                build.secret_env = None;
                let built = run(&fixture, &build).await;
                assert_eq!(built.code, 0, "{staged_name}: {}", built.envelope);
                let mut sign = with_destination(&fixture);
                sign.sign_only = Some(
                    built.envelope["data"]["envelope_xdr"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                );
                let signed = run(&fixture, &sign).await;
                assert_eq!(signed.code, 0, "{staged_name}: {}", signed.envelope);
                assert!(fixture.audit_rows("value_action_pending").is_empty());
                let mut submit = with_destination(&fixture);
                submit.secret_env = None;
                submit.submit_only = Some(
                    signed.envelope["data"]["envelope_xdr"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                );
                let submitted = run(&fixture, &submit).await;
                assert_sent_payment_terms(&fixture, &submitted.envelope, destination, asset).await;
                assert_eq!(submitted.code, 0, "{staged_name}: {}", submitted.envelope);
                assert_eq!(
                    submitted.envelope["data"]["destination"],
                    destination.as_str()
                );
                assert_hashed_leg(&fixture, staged_name, destination, "10000000", asset);

                let fixture = testnet_fixture(full_name, rules).await;
                let full = run(&fixture, &with_destination(&fixture)).await;
                assert_sent_payment_terms(&fixture, &full.envelope, destination, asset).await;
                assert_eq!(full.code, 0, "{full_name}: {}", full.envelope);
                assert_eq!(full.envelope["data"]["destination"], destination.as_str());
                assert_hashed_leg(&fixture, full_name, destination, "10000000", asset);
            }
        }

        /// Native and issued mainnet payments retain the complete G, M0 and
        /// maximum-ID destination in sent terms, results, receipts and audit.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn pay_results_carry_the_complete_destination_on_mainnet() {
            for (name, destination, issued) in [
                ("mainnet-pay-result-g", DESTINATION, false),
                ("mainnet-pay-result-m0", DESTINATION_M0, false),
                ("mainnet-pay-result-mmax", DESTINATION_MMAX, false),
                ("mainnet-pay-result-g-issued", DESTINATION, true),
                ("mainnet-pay-result-m0-issued", DESTINATION_M0, true),
                ("mainnet-pay-result-mmax-issued", DESTINATION_MMAX, true),
            ] {
                let asset = if issued { TRUSTLINE_ASSET } else { "native" };
                let mut spec = Spec::new(name).rules(vec![if issued {
                    issued_pay_rule()
                } else {
                    pay_rule("allow", "")
                }]);
                if issued {
                    let agent = stellar_agent_test_support::signed_envelope::account_id_for_seed(
                        AGENT_SEED,
                    );
                    let (code, issuer) = TRUSTLINE_ASSET.split_once(':').unwrap();
                    let (key, entry) = crate::test_rpc::trustline_xdr(
                        &agent,
                        code,
                        issuer,
                        500_000_000,
                        i64::MAX,
                        1,
                    );
                    let rpc =
                        ClassicRpc::mainnet(&[&agent, DESTINATION, issuer]).with_entry(key, entry);
                    spec = spec.primary(rpc.clone()).oracle(rpc);
                }
                let fixture = spec.build().await;
                let mut args = mainnet_args(&fixture);
                args.destination = destination.to_owned();
                args.asset = asset.to_owned();
                args.amount = if issued { "1 USDC" } else { "1 XLM" }.to_owned();
                let run = run(&fixture, &args).await;
                assert_sent_payment_terms(&fixture, &run.envelope, destination, asset).await;
                assert_eq!(run.code, 0, "{name}: {}", run.envelope);
                assert_eq!(fixture.sent_envelopes().await.len(), 1, "{name}");
                super::muxed_destination::assert_result_destination(&run.envelope, destination);
                assert_hashed_leg(&fixture, name, destination, "10000000", asset);
            }
        }

        /// A staged envelope of `operations` from the fixture's agent.
        fn staged_envelope(operations: Vec<Operation>) -> String {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: Transaction {
                    source_account: g_to_muxed(&agent),
                    fee: 100 * u32::try_from(operations.len()).unwrap(),
                    seq_num: SequenceNumber(101),
                    cond: Preconditions::None,
                    memo: stellar_xdr::Memo::None,
                    operations: operations.try_into().unwrap(),
                    ext: TransactionExt::V0,
                },
                signatures: VecM::default(),
            })
            .to_xdr_base64(Limits::none())
            .unwrap()
        }

        fn native_payment(to: &str) -> Operation {
            Operation {
                source_account: None,
                body: OperationBody::Payment(PaymentOp {
                    destination: stellar_agent_core::payment_accounts::PaymentAccount::parse(to)
                        .unwrap()
                        .to_muxed_account(),
                    asset: Asset::Native,
                    amount: 10_000_000,
                }),
            }
        }

        /// A rate-limited pay rule with the opaque-signing opt-in, which an
        /// envelope the decoder cannot classify matches.
        fn opaque_rule() -> String {
            "[[rules]]\nmatch = { tool = \"stellar_pay\", chain = \"stellar:mainnet\" }\n\
             criteria = [\n{ kind = \"rate_limit\", window = \"1d\", max_calls = 100 },\n]\n\
             decision = \"allow\"\nallow_opaque_signing = true\n"
                .to_owned()
        }

        /// Signs and submits `unsigned` on a testnet fixture under the
        /// opaque-signing rule; returns both results.
        async fn sign_and_submit_opaque(name: &'static str, unsigned: String) -> [Run; 2] {
            let fixture = testnet_fixture(name, with_commit_rule(opaque_rule())).await;
            let mut sign = testnet_args(&fixture);
            sign.sign_only = Some(unsigned);
            let signed = run(&fixture, &sign).await;
            assert_eq!(signed.code, 0, "{name}: {}", signed.envelope);
            let mut submit = testnet_args(&fixture);
            submit.secret_env = None;
            submit.submit_only = Some(
                signed.envelope["data"]["envelope_xdr"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
            let submitted = run(&fixture, &submit).await;
            assert_eq!(submitted.code, 0, "{name}: {}", submitted.envelope);
            assert_eq!(fixture.sent_envelopes().await.len(), 1, "{name}");
            [signed, submitted]
        }

        /// A staged envelope without a payment operation, admitted through
        /// the opaque-signing opt-in, signs and sends; neither result has a
        /// destination member or a destination table line.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_staged_envelope_without_payments_signs_with_no_destination() {
            let unsigned = staged_envelope(vec![Operation {
                source_account: None,
                body: OperationBody::ManageData(stellar_xdr::ManageDataOp {
                    data_name: "k".as_bytes().to_vec().try_into().unwrap(),
                    data_value: None,
                }),
            }]);
            for result in sign_and_submit_opaque("testnet-pay-opaque-no-payment", unsigned).await {
                let data = &result.envelope["data"];
                assert!(data.get("destination").is_none(), "{}", result.envelope);
                assert!(data.get("destinations").is_none(), "{}", result.envelope);
                let parsed: PayResult = serde_json::from_value(data.clone()).unwrap();
                assert!(destination_lines(&parsed.destinations).is_empty());
            }
        }

        /// A staged envelope paying G at operation 0 and the maximum-ID M at
        /// operation 1 lists both on the sign and submit results and their
        /// table lines; two payments to one maximum-ID M give one destination.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn staged_pay_results_list_differing_destinations() {
            let unsigned = staged_envelope(vec![
                native_payment(DESTINATION),
                native_payment(DESTINATION_MMAX),
            ]);
            for result in sign_and_submit_opaque("testnet-pay-opaque-differing", unsigned).await {
                let data = &result.envelope["data"];
                assert_eq!(
                    data["destinations"],
                    serde_json::json!([
                        { "operation": 0, "destination": DESTINATION },
                        { "operation": 1, "destination": DESTINATION_MMAX },
                    ]),
                    "{}",
                    result.envelope
                );
                assert!(data.get("destination").is_none(), "{}", result.envelope);
                let parsed: PayResult = serde_json::from_value(data.clone()).unwrap();
                assert_eq!(
                    destination_lines(&parsed.destinations),
                    [
                        format!("Destination (operation 0): {DESTINATION}"),
                        format!("Destination (operation 1): {DESTINATION_MMAX}"),
                    ]
                );
            }
            let unsigned = staged_envelope(vec![
                native_payment(DESTINATION_MMAX),
                native_payment(DESTINATION_MMAX),
            ]);
            for result in sign_and_submit_opaque("testnet-pay-opaque-shared", unsigned).await {
                super::muxed_destination::assert_result_destination(
                    &result.envelope,
                    DESTINATION_MMAX,
                );
            }
        }

        /// The total fee of every envelope the mocked endpoints build: one
        /// operation at the default classic base fee.
        const ENVELOPE_FEE: i64 = DEFAULT_CLASSIC_FEE_STROOPS as i64;

        /// A testnet `--build-only` payment from the fixture's agent, under
        /// a `minimum_reserve` rule with `margin_stroops`.
        async fn build_only_under_margin(name: &'static str, margin_stroops: i64) -> Run {
            let fixture = Spec::new(name)
                .testnet()
                .primary(ClassicRpc::testnet(&[
                    &stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED),
                    DESTINATION,
                ]))
                .rules(vec![pay_rule("allow", &minimum_reserve(margin_stroops))])
                .build()
                .await;
            let mut args = testnet_args(&fixture);
            args.build_only = true;
            args.secret_env = None;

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
                build_only_under_margin("testnet-pay-build-only-reserve", FEE_CROSSING_MARGIN)
                    .await;

            assert_build_only_reserve_refusal(&run);
        }

        /// Build-only control: a margin lower by exactly the envelope fee
        /// admits the envelope, so the refusal above comes from the fee.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn build_only_admits_the_margin_that_leaves_room_for_the_fee() {
            let run = build_only_under_margin(
                "testnet-pay-build-only-reserve-control",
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
                "testnet-pay-build-only-reserve-deficit",
                FEE_CROSSING_MARGIN - (ENVELOPE_FEE - 1),
            )
            .await;

            assert_build_only_reserve_refusal(&run);
        }

        /// Mainnet `pay` refuses a canonical W destination with and without a
        /// memo before initializing the keyring or contacting any RPC endpoint.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn muxed_contract_mainnet_pay_refuses_before_keyring_and_network() {
            let destination =
                stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string();
            let fixture = Spec::new("mainnet-pay-muxed-contract")
                .rules(vec![pay_rule("allow", "")])
                .build()
                .await;
            let keyring_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            for (label, with_memo, expected_code) in [
                (
                    "mainnet without memo",
                    false,
                    "validation.contract_payment_unavailable",
                ),
                (
                    "mainnet with memo",
                    true,
                    "validation.contract_payment_memo_unsupported",
                ),
            ] {
                let mut args = mainnet_args(&fixture);
                args.destination = destination.clone();
                if with_memo {
                    args.memo_text = Some("memo".to_owned());
                }
                crate::common::render::take_rendered_for_test();
                let profile = fixture.profile().clone();
                let calls = std::sync::Arc::clone(&keyring_calls);
                let exit = run_with_dependencies(
                    &args,
                    move |_| Ok(profile.clone()),
                    move || {
                        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        panic!("keyring must not be initialized for W destination");
                    },
                )
                .await;
                assert_eq!(exit, 1, "{label}");
                let rendered = crate::test_rpc::last_rendered();
                assert_eq!(
                    rendered["error"]["code"], expected_code,
                    "{label}: {rendered}"
                );
            }
            assert_eq!(
                keyring_calls.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "keyring must never be initialized"
            );
            assert!(
                fixture
                    .primary
                    .received_requests()
                    .await
                    .unwrap()
                    .is_empty(),
                "no request may reach the primary fixture for W destination"
            );
            assert!(
                fixture.oracle.received_requests().await.unwrap().is_empty(),
                "no request may reach the oracle fixture for W destination"
            );
        }

        /// Mainnet `pay` echoes the run's `business_id` on success.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_pay_success_echoes_business_id() {
            let fixture = Spec::new("mainnet-pay-business-id")
                .rules(vec![pay_rule("allow", "")])
                .build()
                .await;
            let mut args = mainnet_args(&fixture);
            args.business_id = Some("pay-mainnet-bid-1".to_owned());

            let run = run(&fixture, &args).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(
                run.envelope["data"]["business_id"], "pay-mainnet-bid-1",
                "{}",
                run.envelope
            );
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1);
            fixture.assert_signed_by_agent(&sent[0]);
            let hash = stellar_agent_test_support::signed_envelope::transaction_hash_hex(
                &sent[0],
                MAINNET_PASSPHRASE,
            );
            assert_eq!(run.envelope["data"]["tx_hash"], hash);
            let polls: Vec<Value> = fixture
                .primary
                .received_requests()
                .await
                .unwrap()
                .iter()
                .map(|r| serde_json::from_slice(&r.body).unwrap())
                .filter(|r: &Value| r["method"] == "getTransaction")
                .collect();
            assert!(!polls.is_empty());
            assert!(polls.iter().all(|r| r["params"]["hash"] == hash));
            let receipt = stellar_agent_core::profile::receipt::ReceiptStore::open(fixture.name)
                .unwrap()
                .get(&stellar_agent_network::envelope_hash_hex(&sent[0]))
                .unwrap()
                .unwrap();
            assert_eq!(receipt.tx_hash, hash);
            assert_eq!(receipt.source, fixture.agent.g);
            assert!(receipt.submitted);
            assert_eq!(
                receipt.status,
                stellar_agent_core::profile::receipt::ReceiptStatus::Pending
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
            let primary = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(crate::test_rpc::ClassicRpc::testnet(&[SOURCE_G, DEST_G]))
                .mount(&primary)
                .await;
            let name = "intent-pay";
            let mut profile =
                Profile::builder_testnet_named(name, "signer", SOURCE_G, "nonce", name)
                    .rpc_url(primary.uri())
                    .build();
            let state = IntentGateState::seed(name, &mut profile).await;
            let mut args = minimal_args();
            args.profile = Some(name.into());
            args.source = Some(SOURCE_G.into());
            args.destination = DEST_G.into();
            args.rpc_url = Some(primary.uri());
            args.fee = Some("100".into());
            for after in [false, false, true] {
                if after {
                    state.after_retention();
                }
                let before = state.bytes();
                crate::common::render::take_rendered_for_test();
                if staged {
                    let result = evaluate_staged_pay_policy(
                        None,
                        &NetworkContext::from_profile(&profile),
                        &args,
                        &pay_envelope_b64(10_000_000),
                        &profile,
                        name,
                    )
                    .await;
                    assert_eq!(result.is_ok(), after);
                    if !after {
                        assert_eq!(
                            crate::test_rpc::last_rendered()["error"]["code"],
                            "policy.deny.rate_limit_exceeded"
                        );
                    }
                } else {
                    let code =
                        run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(())).await;
                    assert_eq!(code, 1);
                    assert_eq!(
                        crate::test_rpc::last_rendered()["error"]["code"],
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
    async fn staged_pay_policy_load_error_renders_code_and_verb() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let name = "pay-staged-load-err";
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
        let args = minimal_args();
        crate::common::render::take_rendered_for_test();
        let result = evaluate_staged_pay_policy(
            None,
            &NetworkContext::from_profile(&profile),
            &args,
            &pay_envelope_b64(10_000_000),
            &profile,
            name,
        )
        .await;
        assert_eq!(result.err(), Some(1));
        let rendered = crate::test_rpc::last_rendered();
        assert_eq!(
            rendered["error"]["code"], "auth.keyring_platform_error",
            "{rendered}"
        );
        let message = rendered["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("pay") && message.contains("fail closed"),
            "{message}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn pay_policy_load_error_renders_code_and_verb() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let primary = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(crate::test_rpc::ClassicRpc::testnet(&[SOURCE_G, DEST_G]))
            .mount(&primary)
            .await;
        let name = "pay-load-err";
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
        let mut args = minimal_args();
        args.profile = Some(name.into());
        args.source = Some(SOURCE_G.into());
        args.destination = DEST_G.into();
        args.rpc_url = Some(primary.uri());
        args.fee = Some("100".into());
        args.build_only = true;
        crate::common::render::take_rendered_for_test();
        let code = run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(())).await;
        assert_eq!(code, 1);
        let rendered = crate::test_rpc::last_rendered();
        assert_eq!(
            rendered["error"]["code"], "auth.keyring_platform_error",
            "{rendered}"
        );
        let message = rendered["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("pay") && message.contains("fail closed"),
            "{message}"
        );
    }

    /// A testnet profile whose installed signed policy allows every tool under
    /// `criterion` alone.
    fn signed_policy_profile(name: &str, criterion: &str) -> Profile {
        let mut profile =
            Profile::builder_testnet_named(name, "signer", SOURCE_G, "nonce", name).build();
        profile.policy.engine = PolicyEngineKind::V1;
        let body = format!(
            "version = 1\nscope = \"profile:{name}\"\n[[rules]]\nmatch = {{ tool = \"*\", chain = \"*\" }}\ncriteria = [{criterion}]\ndecision = \"allow\"\n"
        );
        crate::test_rpc::install_signed_policy(&profile, name, &body);
        profile
    }

    /// The staged and the build-only gate read the cache that `counterparty
    /// refresh` wrote. A `home_domain_resolved` rule needs an entry for the
    /// destination's domain, a `HOME_DOMAIN` allowlist needs one that lists the
    /// destination, and both refuse a cache directory that cannot be listed.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn pay_gates_read_the_counterparty_cache() {
        use stellar_agent_network::counterparty::cache::DEFAULT_TTL;
        use stellar_agent_network::{CounterpartyResolver as _, StellarTomlResolver};
        const DOMAIN: &str = "payee.example";
        const UNRESOLVED: Option<&str> = Some("policy.deny.home_domain_not_resolved");
        const DENIED: Option<&str> = Some("policy.deny.counterparty_denied");
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let primary = crate::test_rpc::ClassicRpc::testnet(&[SOURCE_G])
            .with_entry(
                crate::test_rpc::account_key(DEST_G),
                crate::test_rpc::account_xdr(DEST_G, 1, 0, DOMAIN),
            )
            .serve()
            .await;
        let toml = MockServer::start().await;
        let mut args = minimal_args();
        args.source = Some(SOURCE_G.into());
        args.destination = DEST_G.into();
        args.rpc_url = Some(primary.uri());
        args.build_only = true;
        // The refusals without an entry, with one that lists the destination,
        // with one that names no accounts, with one that lists another account,
        // and without a readable directory.
        for (name, criterion, refusals) in [
            (
                "pay-domain-cache",
                "{ kind = \"home_domain_resolved\" }",
                [UNRESOLVED, None, None, None, Some("policy.engine_required")],
            ),
            (
                "pay-domain-allowlist",
                "{ kind = \"counterparty_allowlist\", kinds = [\"HOME_DOMAIN\"], allowlist = [\"payee.example\"] }",
                [DENIED, None, DENIED, DENIED, DENIED],
            ),
        ] {
            let mut profile = signed_policy_profile(name, criterion);
            profile.rpc_url = primary.uri();
            args.profile = Some(name.into());
            let dir =
                stellar_agent_core::profile::schema::default_counterparty_cache_dir(name).unwrap();
            std::fs::create_dir_all(&dir).unwrap();
            let resolver = StellarTomlResolver::with_test_base_url(
                name,
                profile.counterparty_cache_key_id.clone(),
                dir.clone(),
                DEFAULT_TTL,
                reqwest::Client::new(),
                toml.uri(),
            );
            for (state, refusal) in [
                "no entry",
                "listed",
                "no accounts",
                "unlisted",
                "unlistable",
            ]
            .into_iter()
            .zip(refusals)
            {
                match state {
                    "listed" | "no accounts" | "unlisted" => {
                        let accounts = match state {
                            "listed" => format!("ACCOUNTS = [\"{DEST_G}\"]\n"),
                            "unlisted" => format!("ACCOUNTS = [\"{SOURCE_G}\"]\n"),
                            _ => String::new(),
                        };
                        toml.reset().await;
                        Mock::given(method("GET"))
                            .respond_with(
                                ResponseTemplate::new(200)
                                    .set_body_string(format!("VERSION = \"2.0.0\"\n{accounts}")),
                            )
                            .mount(&toml)
                            .await;
                        resolver.refresh(DOMAIN).await.unwrap();
                    }
                    // The enrolled cache key stays valid.
                    "unlistable" => {
                        std::fs::remove_dir_all(&dir).unwrap();
                        std::fs::write(&dir, []).unwrap();
                    }
                    _ => {}
                }
                crate::common::render::take_rendered_for_test();
                let staged = evaluate_staged_pay_policy(
                    None,
                    &NetworkContext::from_profile(&profile),
                    &args,
                    &pay_envelope_b64(10_000_000),
                    &profile,
                    name,
                )
                .await;
                assert_eq!(staged.is_ok(), refusal.is_none(), "staged: {name}, {state}");
                if let Some(refusal) = refusal {
                    assert_eq!(
                        crate::test_rpc::last_rendered()["error"]["code"],
                        refusal,
                        "staged: {name}, {state}"
                    );
                }
                let code = run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(())).await;
                let rendered = crate::test_rpc::last_rendered();
                assert_eq!(
                    (code, rendered["error"]["code"].as_str()),
                    (i32::from(refusal.is_some()), refusal),
                    "build-only: {name}, {state}: {rendered}"
                );
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn staged_pay_refreshes_loaded_engine_before_gate() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use stellar_agent_core::policy::v1::{ActionKind, ValueClass, ValueEffects, ValueLeg};
        use stellar_agent_core::policy::{McpToolRegistration, ToolDescriptor, ToolValueKind};
        use stellar_agent_network::policy_state::PersistedWindowStore;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let name = "pay-staged-refresh";
        let mut profile = signed_policy_profile(
            name,
            "{ kind = \"rate_limit\", window = \"1d\", max_calls = 1 }",
        );
        let pre = crate::commands::policy_engine::build_v1_policy_engine(
            "pay",
            &profile.policy.engine,
            &profile,
            name,
        )
        .unwrap();
        let mut descriptor = ToolDescriptor::from_registration(&McpToolRegistration {
            name: "stellar_pay_commit",
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind: ToolValueKind::MovesValue,
        });
        descriptor.chain_id = "stellar:testnet".to_owned();
        let effects = ValueEffects::single(ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(10_000_000),
            asset: Some("native".to_owned()),
            destination: Some(DEST_G.to_owned()),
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
                inner: crate::test_rpc::ClassicRpc::testnet(&[SOURCE_G, DEST_G]),
                written: std::sync::Arc::clone(&written),
                profile: profile.clone(),
                name: name.to_owned(),
                entries,
            })
            .mount(&primary)
            .await;

        let mut args = minimal_args();
        args.profile = Some(name.into());
        args.source = Some(SOURCE_G.into());
        args.destination = DEST_G.into();
        args.rpc_url = Some(primary.uri());
        crate::common::render::take_rendered_for_test();
        let result = evaluate_staged_pay_policy(
            None,
            &NetworkContext::from_profile(&profile),
            &args,
            &pay_envelope_b64(10_000_000),
            &profile,
            name,
        )
        .await;
        assert!(written.load(Ordering::SeqCst));
        assert_eq!(result.err(), Some(1));
        assert_eq!(
            crate::test_rpc::last_rendered()["error"]["code"],
            "policy.deny.rate_limit_exceeded"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn classic_floor_refusals_preserve_effect_boundary() {
        use crate::test_rpc::EnvSigner;
        use crate::test_rpc::classic_floor_fixture::{CliFloorFixture, FloorCase};
        use stellar_xdr::{
            Asset as XdrAsset, Limits, Memo, MuxedAccount as XdrMuxed, Operation as XdrOperation,
            OperationBody as XdrBody, PaymentOp as XdrPaymentOp, Preconditions as XdrPreconditions,
            SequenceNumber as XdrSeq, Transaction as XdrTransaction,
            TransactionEnvelope as XdrEnvelope, TransactionExt as XdrTxExt,
            TransactionV1Envelope as XdrV1, Uint256 as XdrUint256, VecM as XdrVecM, WriteXdr as _,
        };

        let seed = [0x9a; 32];
        let signer = EnvSigner::new(seed, "CLI_FLOOR_PAY_EFFECT_SK");
        let source_bytes = stellar_strkey::ed25519::PublicKey::from_string(&signer.g)
            .unwrap()
            .0;
        let dest_bytes = stellar_strkey::ed25519::PublicKey::from_string(DEST_G)
            .unwrap()
            .0;
        let unsigned_xdr = XdrEnvelope::Tx(XdrV1 {
            tx: XdrTransaction {
                source_account: XdrMuxed::Ed25519(XdrUint256(source_bytes)),
                fee: 100,
                seq_num: XdrSeq(101),
                cond: XdrPreconditions::None,
                memo: Memo::None,
                operations: vec![XdrOperation {
                    source_account: None,
                    body: XdrBody::Payment(XdrPaymentOp {
                        destination: XdrMuxed::Ed25519(XdrUint256(dest_bytes)),
                        asset: XdrAsset::Native,
                        amount: 10_000_000,
                    }),
                }]
                .try_into()
                .unwrap(),
                ext: XdrTxExt::V0,
            },
            signatures: XdrVecM::default(),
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

        for stage in ["full", "sign-only", "submit-only"] {
            for case in FloorCase::ALL {
                let name = format!("cli-floor-pay-{stage}-{}", case.label());
                let f =
                    CliFloorFixture::new(name.clone(), &signer.g, &[DEST_G], vec![], case, None)
                        .await;
                let mut args = minimal_args();
                args.profile = Some(name);
                args.network = None;
                args.rpc_url = None;
                args.source = Some(signer.g.clone());
                args.destination = DEST_G.to_owned();
                args.amount = "1 XLM".to_owned();
                args.asset = "native".to_owned();
                args.fee = Some("100".to_owned());
                match stage {
                    "full" => {
                        args.secret_env = Some(signer.var.to_owned());
                    }
                    "sign-only" => {
                        args.secret_env = Some(signer.var.to_owned());
                        args.sign_only = Some(unsigned_xdr.clone());
                    }
                    "submit-only" => {
                        args.secret_env = None;
                        args.submit_only = Some(signed_xdr.clone());
                    }
                    _ => unreachable!(),
                }

                let before = f.snapshot().await;
                crate::common::render::take_rendered_for_test();
                let rc = run_with_dependencies(&args, |_| Ok(f.profile.clone()), || Ok(())).await;
                let rendered = crate::test_rpc::last_rendered();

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
}
