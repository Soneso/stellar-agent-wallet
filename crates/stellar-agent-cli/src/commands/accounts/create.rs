//! `stellar-agent accounts create` subcommand — account creation.
//!
//! Creates or funds a Stellar account on-chain in one of two mutually-exclusive
//! modes:
//!
//! ## Mode A — sponsored `CreateAccount`
//!
//! Required flags: `--sponsor <G-strkey>` and `--starting-balance <amount>`.
//! On standard testnet a signer source (`--secret-env <VAR>` or
//! `--sign-with-ledger`) is required. Protected profiles refuse
//! `--secret-env` before identity preflight; on mainnet, omitting signer
//! flags signs with the enrolled seed in the keyring.
//!
//! The new account public key is supplied as a positional `<new-G-strkey>`
//! argument OR generated in-process with `--generate`. The sponsor's public
//! key must match the signer-derived public key (same guard as the `pay`
//! command). Submits a `CreateAccount` op via `ClassicOpBuilder` and the
//! sign + submit pipeline.
//!
//! On a mainnet profile a build without the `mainnet-write` feature refuses
//! with `network.mainnet_write_forbidden`. With the feature, `--generate` is
//! refused with `accounts.create.generate_refused_on_mainnet`, and the run
//! takes the stored profile of an explicit `--profile` selection, a verified
//! signed policy with a `[mainnet]` table and its enablement, the enrolled
//! sponsor signer, and the independent witness the effective witness rule
//! requires. Under `allow` the run signs with policy authority and no passkey
//! ceremony. An `approval_above` escalation or a `require_approval` rule runs
//! the passkey ceremony, which records consent from an approval credential in
//! the signed policy. The seed is
//! read and the Ledger opened only after the authorization is minted.
//!
//! ## Mode B — Friendbot
//!
//! Required flag: `--fund-with-friendbot`. The account public key is
//! supplied as a positional argument or generated with `--generate`.
//! Friendbot creates a missing account and pays an existing account whose
//! balance is below the Friendbot starting balance. At or above the Friendbot
//! starting balance, it refuses funding.
//! `--friendbot-url` is checked against the Friendbot host allow-list inside
//! `fund_with_friendbot` before any network request.
//! Structurally refused on mainnet at two layers:
//!
//! 1. CLI enum: `TargetNetwork::Mainnet` returns
//!    `network.friendbot_mainnet_forbidden` before any HTTP call.
//! 2. Network layer: `fund_with_friendbot` rejects mainnet passphrases and
//!    refuses URLs outside the Friendbot allow-list.
//!
//! ## Keypair generation (`--generate`)
//!
//! When `--generate` is present, a fresh ed25519 keypair is generated
//! in-process: `OsRng` fills a 32-byte seed held in `Zeroizing`, and
//! `SigningKey::from_bytes` builds the key from it. Both the G-strkey
//! (public) and S-strkey (secret) are included in the output envelope's
//! `data.secret_key` field. The S-strkey is NEVER emitted in table-mode
//! output or in any `tracing` event.
//!
//! ## Mutual exclusivity
//!
//! - `--fund-with-friendbot` and `--sponsor` are mutually exclusive
//!   (verified at argument-group level by clap).
//! - `--generate` and the positional `<new-G-strkey>` are mutually exclusive.
//! - Providing neither mode is a missing-required-group parse error.
//!
//! # mlock-protected signing window
//!
//! The `--secret-env` sponsored-mode path routes through the shared
//! `resolve_software_signer_from_env` ceremony (`Wallet::unlock` →
//! `LockedSeed` mlock-protected page → `signer_from_wallet`) →
//! `attach_signature` → drop. The `--sign-with-ledger` path uses
//! `signer_from_ledger` (hardware signer; no seed ever held in process memory).
//!
//! # Operator policy evaluation (sponsored mode only)
//!
//! After `--starting-balance` and the new account's public key are resolved,
//! the profile is resolved (and, when it carries `policy.engine = "v1"`, the
//! platform keyring store is initialised) before `sponsored_create` builds
//! any network request, signs, or submits. The sponsored `CreateAccount` is
//! then evaluated against the operator-signed `PolicyEngineV1` (V1 profiles)
//! or the permissive `NoopPolicyEngine` (`Noop` profiles), mirroring the
//! `stellar_create_account` MCP tool's dispatch gate. When NO profile was
//! named and no persisted `default.toml` file exists, an in-memory
//! `Noop`-engine testnet profile is synthesized (tagged
//! [`crate::common::profile_access::ProfileOrigin::Synthesized`]) so
//! sponsored mode keeps working without an authored profile file; a profile
//! the operator NAMED — through `--profile` or `STELLAR_AGENT_PROFILE` — but
//! never authored is refused instead. Friendbot
//! mode is not gated: it funds an eligible account from the external Friendbot
//! faucet and debits no wallet-held funds, and touches no keyring.
//!
//! # Halted profile (both modes)
//!
//! After structural/build refusal and endpoint validation, a halted profile refuses both modes with
//! `profile.halted`, or `profile.halt_unreadable` for a marker that cannot be
//! read, before any keyring access, signer read, or network request. The MCP
//! `stellar_friendbot` tool also checks halt. Mainnet Friendbot creation
//! refuses before endpoint flags and halt in both builds.
//!
//! # Audit pre-flight (sponsored mode only; fail-closed for a persisted
//! profile, fail-open for the synthesized zero-config profile)
//!
//! Before `sponsored_create` touches the signer or submits, sponsored mode
//! resolves the audit writer via
//! [`crate::commands::value_audit::require_value_audit_writer_for_origin`].
//! For a persisted `<name>.toml` profile this fails closed with
//! `audit.chain_key_unavailable` if the profile's audit chain-root HMAC key
//! is not acquirable — an init-minted profile has no audit key until
//! `stellar-agent profile rotate-audit-key <name>` mints one. For the
//! synthesized zero-config profile the pre-flight stays fail-open (warn-only,
//! no refusal). Friendbot mode signs nothing and emits no audit row, so it is
//! exempt (same rationale as the policy gate above). Where a writer was
//! acquired, the submission recorder reuses it (not re-acquired) for the
//! `value_action_pending` row it writes before the send.
//!
//! # Endpoint identity (sponsored mode)
//!
//! Sponsored mode builds one client and asks the endpoint which network it
//! serves before the sponsor read. That observation feeds the witness and
//! envelope sequence. Policy reuses it unless a matched balance floor
//! supplies another observed sponsor read with retained reservations.
//! The reconcile, fee read, and send use the same client.
//! The submit layer checks the sending
//! client again before the send, and it separately reads the sponsor's signer
//! set to verify the signature binding.
//!
//! # Behavior
//!
//! - All RPC calls go through Stellar RPC.
//! - Ledger signing is available via `--sign-with-ledger`.
//! - The `--secret-env` path holds the seed only inside an mlock-protected
//!   signing window.

use clap::{ArgGroup, Args};
use rand_core::OsRng;
use stellar_agent_core::StellarAmount;
use stellar_agent_core::asset_id::CanonicalAsset;
use stellar_agent_core::cross_check::CrossCheckValue;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{AuthError, FeeSource, NetworkError, ValidationError, WalletError};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::cross_check::{
    AccountObservation, CreateAccountWitnessInputs, CrossCheckView, obtain_classic_witness,
    obtain_classic_witness_bound,
};
use stellar_agent_network::fees::{
    check_built_fee_cap, check_classic_fee_cap_signed, classic_fee_source,
};
use stellar_agent_network::mainnet::MainnetConsumer;
use stellar_agent_network::{MainnetEndpointFlags, NetworkContext};
use zeroize::Zeroizing;

use stellar_agent_network::builder::ClassicOpBuilder;
use stellar_agent_network::signing::Signer;
use stellar_agent_network::signing::envelope_signing::attach_signature;
use stellar_agent_network::{
    ClassicFeeChoice, ClassicFeeSelection, StellarRpcClient, SubmissionResult,
    SubmissionSignerKind, init_platform_keyring_store, parse_classic_fee_choice,
    resolve_classic_fee_selection, submit_transaction_and_wait,
};
use stellar_agent_network::{FriendbotResult, fund_with_friendbot};

use crate::commands::policy_engine::{
    classic_floor_source, create_policy_args, effective_classic_fee_cap, envelope_total_fee,
    evaluate_mainnet_policy, evaluate_value_moving_policy, floor_error_envelope,
    load_mainnet_policy_engine, load_policy_engine, mainnet_floor_source,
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
    network_context_for_command, submit_timeout,
};
use crate::common::profile_access::{
    ProfileOrigin, injected_profile_load, load_profile_or_synthesize_testnet_with,
};
use crate::common::render::{render_json, sanitize_for_table};
use crate::common::signer_ceremony::{
    MainnetSignerChoice, SignerCeremonyOutcome, ledger_signer_after_preflight,
    require_enrolled_signer, runtime_env_signer_preflight, runtime_signer_preflight,
    software_signer_after_preflight,
};
use crate::common::{ResolvedProfileName, resolve_profile_name};
use stellar_agent_network::operational::read_within_readiness_deadline;
use stellar_agent_network::policy_state::{FloorSource, OperationKind, OperationTool};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// Default fee per operation in stroops.
const DEFAULT_FEE_STROOPS: u32 = 100;

/// Default Friendbot URL for testnet (SDF operated).
const DEFAULT_FRIENDBOT_URL: &str = "https://friendbot.stellar.org";

// ─────────────────────────────────────────────────────────────────────────────
// CreateMode — typed mode discriminant (replaces mode: String)
// ─────────────────────────────────────────────────────────────────────────────

/// Discriminant for the account-creation mode used in [`CreateAccountResult`].
///
/// Serialises to `"sponsored"` / `"friendbot"` (lowercase). Round-trip tests
/// verify the serialised form.
///
/// `#[non_exhaustive]` is applied because future modes may be added
/// (e.g. `multisig`, `passkey`). The `print_success` match arm covers the
/// `_` arm for forward-compat with an explicit `render_json` fallback and a
/// comment explaining why.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CreateMode {
    /// Account created via a sponsored `CreateAccount` operation.
    Sponsored,
    /// Account funded via the Stellar Friendbot HTTP endpoint.
    Friendbot,
}

// ─────────────────────────────────────────────────────────────────────────────
// CreateAccountResult — the structured success payload
// ─────────────────────────────────────────────────────────────────────────────

/// Structured payload returned in the JSON envelope on a successful account
/// creation.
///
/// # Secret-key discipline
///
/// `secret_key` is populated only when `--generate` is used. It is captured
/// by the caller from the JSON output; it is **never** emitted in table-mode
/// output and **never** passed through any `tracing` event. The operator is
/// responsible for storing the S-strkey securely after capturing it from the
/// JSON envelope.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CreateAccountResult {
    /// The new account's G-strkey.
    pub account_id: String,

    /// The generated S-strkey for the new account.
    ///
    /// Populated only when `--generate` is passed; `None` when the caller
    /// supplied a positional `<new-G-strkey>`.
    ///
    /// Captured by the caller; never logged.
    ///
    /// # Capture warning
    ///
    /// This field is the operator's only copy of the newly-generated private
    /// key. On its way to the operator it transits multiple non-zeroised
    /// heap allocations (serde serialisation buffers, the `String` passed
    /// to `println!`, OS stdout buffers). Operational consequences:
    ///
    /// - **Terminal scrollback** retains the S-strkey until cleared.
    /// - **Shell history** captures it if the command was run interactively
    ///   without output redirection.
    /// - **Log aggregators** that ingest stdout keep the secret indefinitely.
    /// - **Core dumps** may capture the serialisation buffers verbatim.
    ///
    /// Recommended capture pattern: pipe the JSON output directly to a
    /// restrictive-permission file or a secret-manager CLI, never interactively.
    /// For example, `umask 077 && stellar-agent accounts create --generate ... >
    /// secret.json` places the output under the caller's umask without
    /// touching shell history.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,

    /// Which mode produced this result.
    pub mode: CreateMode,

    /// Transaction hash (64-character hex), present after sponsored
    /// submission or from the Friendbot response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,

    /// Confirmed ledger sequence number (sponsored mode only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<u32>,

    /// The Friendbot endpoint URL that was called (friendbot mode only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub friendbot_url_used: Option<String>,

    /// Selected per-operation fee in stroops for sponsored mode.
    ///
    /// Encoded as a decimal string on the wire (`serde(with =
    /// "stellar_agent_core::wire_stroops::u32_opt")`). The Rust field type
    /// stays `Option<u32>`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "stellar_agent_core::wire_stroops::u32_opt"
    )]
    pub selected_fee_per_op_stroops: Option<u32>,

    /// Fee selection source for sponsored mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_fee_percentile: Option<String>,

    /// Transaction-specific cross-check outcome for sponsored creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_check: Option<CrossCheckView>,

    /// The business id the run named. Absent when the run named none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_id: Option<String>,
}

/// A failed sponsored create. `signed_xdr` is `Some` only once the envelope
/// is signed, so the error details carry an envelope hash only then.
struct SponsoredCreateFailure {
    error: WalletError,
    signed_xdr: Option<String>,
}

impl From<WalletError> for SponsoredCreateFailure {
    fn from(error: WalletError) -> Self {
        Self {
            error,
            signed_xdr: None,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// CreateArgs
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `accounts create` subcommand.
///
/// Two mutually-exclusive mode groups:
/// - **sponsored**: `--sponsor` + (`--secret-env` | `--sign-with-ledger`) +
///   `--starting-balance`. Positional `<new-G-strkey>` or `--generate`.
/// - **friendbot**: `--fund-with-friendbot`. Positional `<new-G-strkey>` or
///   `--generate`.
///
/// The `mode_group` ArgGroup enforces that at least one mode flag is present
/// and that the two modes are mutually exclusive. The `account_group` enforces
/// that exactly one of positional `<new-G-strkey>` or `--generate` is used.
#[non_exhaustive]
#[derive(Debug, Args)]
#[command(
    group(
        ArgGroup::new("mode_group")
            .args(["sponsor", "fund_with_friendbot"])
            .required(true)
    ),
    group(
        ArgGroup::new("account_group")
            .args(["new_account", "generate"])
            .required(true)
    ),
    group(
        ArgGroup::new("signer_group")
            .args(["secret_env", "sign_with_ledger"])
            .required(false)
    ),
)]
pub struct CreateArgs {
    /// Profile supplying the chain and endpoints for either funding mode.
    ///
    /// Resolution order: this flag, then `STELLAR_AGENT_PROFILE`, then the
    /// literal `"default"`. When NO profile was named and no `default.toml`
    /// file exists, an in-memory `Noop`-engine testnet profile is synthesized
    /// so sponsored mode keeps working without an authored profile file; a
    /// named profile with no file is refused. See
    /// [`crate::common::profile_access::load_profile_or_synthesize_testnet`].
    #[arg(long = "profile", value_name = "NAME")]
    pub profile: Option<String>,

    /// New account G-strkey. Mutually exclusive with `--generate`.
    #[arg(value_name = "NEW_G_STRKEY", group = "account_group")]
    pub new_account: Option<String>,

    /// Generate a fresh ed25519 keypair in-process.
    ///
    /// Returns both the G-strkey and S-strkey in the JSON envelope.
    /// Mutually exclusive with the positional `<new-G-strkey>` argument.
    /// Refused on mainnet.
    #[arg(long, group = "account_group")]
    pub generate: bool,

    /// Starting balance for the new account (e.g. `"5 XLM"`).
    ///
    /// Required for sponsored mode. Bare numeric inputs are rejected; units
    /// are mandatory.
    #[arg(long, value_name = "AMOUNT")]
    pub starting_balance: Option<String>,

    /// Sponsor G-strkey — source account for the `CreateAccount` op.
    ///
    /// Required for sponsored mode. Mutually exclusive with
    /// `--fund-with-friendbot`.
    #[arg(long, value_name = "G_STRKEY", group = "mode_group")]
    pub sponsor: Option<String>,

    /// Name of the environment variable holding the sponsor's S-strkey.
    ///
    /// The value is never logged. Refused on a mainnet profile, which signs
    /// with the enrolled seed in the keyring.
    #[arg(long, value_name = "VAR", group = "signer_group")]
    pub secret_env: Option<String>,

    /// Sign using the connected Ledger hardware wallet.
    #[arg(long, group = "signer_group")]
    pub sign_with_ledger: bool,

    /// Ledger BIP-44 account index (default 0).
    #[arg(long, default_value_t = 0_u32, value_name = "INDEX")]
    pub account_index: u32,

    /// Fund using the Stellar Friendbot HTTP endpoint.
    ///
    /// Testnet only. Structurally refused on mainnet.
    /// Mutually exclusive with `--sponsor`.
    #[arg(long, group = "mode_group")]
    pub fund_with_friendbot: bool,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    pub network: Option<TargetNetwork>,

    /// Friendbot endpoint URL. Checked against the Friendbot host allow-list.
    #[arg(
        long,
        default_value = DEFAULT_FRIENDBOT_URL,
        value_name = "URL"
    )]
    pub friendbot_url: String,

    /// Classic fee per operation for sponsored mode: `<stroops>`, `auto`, or `auto:pNN`.
    #[arg(long, value_name = "STROOPS|auto[:pNN]")]
    pub fee: Option<String>,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,

    /// Timeout in seconds for the send and the confirmation poll (sponsored
    /// mode). Default: the profile's `submit_timeout_seconds`, then 60.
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
// run — main dispatch
// ─────────────────────────────────────────────────────────────────────────────

/// Runs the `accounts create` subcommand.
///
/// Dispatches to sponsored mode or Friendbot mode based on the provided flags,
/// then renders the result per `args.output`.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Errors
///
/// Never returns `Err` — all errors are captured into the envelope.
///
/// # Panics
///
/// Never panics.
pub async fn run(args: &CreateArgs) -> i32 {
    run_with_dependencies(args, injected_profile_load, init_platform_keyring_store).await
}

/// Testable core of [`run`] with the profile loader and the platform-keyring
/// initialiser injected.
///
/// Production callers use [`run`], which supplies the real profile loader and
/// [`init_platform_keyring_store`]. Tests substitute an in-memory profile and
/// a spy initialiser to assert the keyring store is registered before the V1
/// policy gate's owner-key read (see `run_sponsored`) without touching the OS
/// keychain. Both arms receive the loaded profile; only the sponsored arm
/// receives the keyring initialiser, because Friendbot mode is not gated (see
/// the module-level doc comment) and touches no keyring.
///
/// # The injected closure LOADS ONLY
///
/// `load_profile` performs the load and nothing else. Whether a `NotFound`
/// may be replaced by the synthesized zero-config profile is decided by
/// [`load_profile_or_synthesize_testnet_with`], which this function calls once,
/// at entry, with the resolved name. The refusal for a named-but-missing
/// profile therefore runs on the injected path exactly as it does in
/// production. A check placed inside the closure would be bypassed by every
/// test that supplies its own.
async fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &CreateArgs,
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
    let structural_refusal = if !profile.chain_id.is_mainnet() {
        None
    } else if args.fund_with_friendbot {
        Some(WalletError::Network(
            NetworkError::FriendbotMainnetForbidden,
        ))
    } else {
        mainnet_write_build_refusal()
    };
    if let Some(e) = structural_refusal {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    let context = match network_context_for_command(
        &profile,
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
    if let Err(e) =
        crate::common::profile_access::ensure_cli_write_admitted(&profile, &resolved.name)
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    tracing::debug!(profile = %resolved.name, profile_source = resolved.source.as_str(), "accounts create: profile resolved");
    // Off mainnet a supplied business id is validated and echoed, and no
    // record exists.
    if !context.chain_id.is_mainnet()
        && let Err(e) = entry_business_id(&profile, args.business_id.as_deref())
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    if args.fund_with_friendbot {
        run_friendbot(&context, args).await
    } else if context.chain_id.is_mainnet() {
        run_mainnet_pipeline(args, &resolved, &profile, init_keyring).await
    } else {
        run_sponsored(&context, args, &resolved, &profile, origin, init_keyring).await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Keypair resolution
// ─────────────────────────────────────────────────────────────────────────────

/// The resolved new-account identity: G-strkey plus an optional S-strkey.
///
/// `secret` is `Some` only when `--generate` was passed. It is handled as a
/// `Zeroizing<String>` so the heap allocation is cleared when this struct
/// drops.
///
/// The hand-written `Debug` prints `g_strkey` and prints `secret` as
/// `Some("[REDACTED]")` or `None`, so `assert!` and `unwrap_err` output never
/// holds the secret. `Zeroizing<String>` derives a plain `Debug` that prints
/// its content, so the derive is not used.
struct NewAccount {
    /// G-strkey of the new account.
    pub g_strkey: String,
    /// S-strkey — present only when generated in-process.
    ///
    /// Captured by the caller; never logged.
    pub secret: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for NewAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAccount")
            .field("g_strkey", &self.g_strkey)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Resolves or generates the new account keypair.
///
/// When `--generate` is set, generates a fresh ed25519 keypair using
/// `OsRng`. Otherwise, parses and validates the positional G-strkey.
///
/// # Errors
///
/// Returns [`WalletError::Validation`] wrapping [`ValidationError::AddressInvalid`]
/// if the positional argument is not a valid G-strkey.
fn resolve_new_account(args: &CreateArgs) -> Result<NewAccount, WalletError> {
    if args.generate {
        // Generate a fresh ed25519 keypair in-process.
        // `SigningKey` is `ZeroizeOnDrop` via ed25519-dalek's `zeroize` feature.
        let mut generated_seed = Zeroizing::new([0u8; 32]);
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut *generated_seed);
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&generated_seed);
        let verifying_key = signing_key.verifying_key();

        let g_strkey = stellar_strkey::ed25519::PublicKey(verifying_key.to_bytes())
            .to_string()
            .to_string();

        // Seed-to-strkey zeroisation — mirrors the pay.rs pattern.
        // stellar-strkey 0.0.16's `PrivateKey` is `Copy` with no `Drop`/
        // `Zeroize` impl. Wrap the seed in `Zeroizing` so the stack copy is
        // cleared on drop; copy into `PrivateKey`; stringify inside
        // `Zeroizing`; then explicitly zeroise the `PrivateKey.0` Copy residue
        // before it falls out of scope.
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(signing_key.to_bytes());
        let mut private_key = stellar_strkey::ed25519::PrivateKey(*seed);
        let s_strkey: Zeroizing<String> =
            Zeroizing::new(private_key.as_unredacted().to_string().as_str().to_owned());
        zeroize::Zeroize::zeroize(&mut private_key.0);
        // signing_key drops here via ZeroizeOnDrop.
        drop(signing_key);

        Ok(NewAccount {
            g_strkey,
            secret: Some(s_strkey),
        })
    } else {
        // Positional arg: the created account is an AccountId, so it must be
        // a plain G-strkey and an M input refuses with that reason.
        let addr = args.new_account.as_deref().unwrap_or(""); // clap enforces account_group required; empty is unreachable.

        stellar_agent_core::classic_address::require_account_id(addr, "new_account")
            .map_err(WalletError::Validation)?;

        Ok(NewAccount {
            g_strkey: addr.to_owned(),
            secret: None,
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Friendbot mode
// ─────────────────────────────────────────────────────────────────────────────

async fn run_friendbot(context: &NetworkContext, args: &CreateArgs) -> i32 {
    // Test hook: compiled only with the `test-loopback` feature, which no
    // product feature enables, and active only when
    // `STELLAR_AGENT_TEST_FRIENDBOT_LOOPBACK` is exactly `1`.
    #[cfg(feature = "test-loopback")]
    if std::env::var_os("STELLAR_AGENT_TEST_FRIENDBOT_LOOPBACK").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        return run_friendbot_with(
            context,
            args,
            stellar_agent_network::friendbot::fund_with_friendbot_allowing_loopback,
        )
        .await;
    }
    run_friendbot_with(context, args, fund_with_friendbot).await
}

async fn run_friendbot_with<F>(context: &NetworkContext, args: &CreateArgs, fund: F) -> i32
where
    F: AsyncFnOnce(&str, &str, &str, &str) -> Result<FriendbotResult, WalletError>,
{
    // No operator-policy gate here: Friendbot mode funds the account from
    // the external testnet faucet and debits no wallet-held funds, so there is
    // no value-moving leg for the policy engine to evaluate.
    // First layer: structural mainnet rejection.
    if context.chain_id.is_mainnet() {
        let err = WalletError::Network(NetworkError::FriendbotMainnetForbidden);
        let envelope = Envelope::<()>::err(&err);
        print_error(&envelope, args.output);
        return 1;
    }

    let new_account = match resolve_new_account(args) {
        Ok(a) => a,
        Err(e) => {
            let envelope = Envelope::<()>::err(&e);
            print_error(&envelope, args.output);
            return 1;
        }
    };

    let passphrase = context.network_passphrase();

    // Second layer: the funding entry rejects mainnet passphrases and checks
    // the Friendbot URL before any network call.
    match fund(
        &args.friendbot_url,
        &new_account.g_strkey,
        passphrase,
        &context.rpc_url,
    )
    .await
    {
        Ok(fb_result) => {
            let mut result = build_friendbot_result(&new_account, &fb_result);
            result.business_id.clone_from(&args.business_id);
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

fn build_friendbot_result(new_account: &NewAccount, fb: &FriendbotResult) -> CreateAccountResult {
    // secret_key: clone out of Zeroizing<String> only for JSON output.
    // The cloned String value is stored in the envelope; the Zeroizing
    // wrapper on `new_account.secret` continues to hold its copy and
    // zeroes it on drop when the NewAccount goes out of scope.
    let secret_key = new_account.secret.as_ref().map(|s| s.as_str().to_owned());

    CreateAccountResult {
        account_id: new_account.g_strkey.clone(),
        secret_key,
        mode: CreateMode::Friendbot,
        tx_hash: Some(fb.tx_hash.clone()),
        ledger: None,
        friendbot_url_used: Some(fb.friendbot_url_used.clone()),
        selected_fee_per_op_stroops: None,
        selected_fee_percentile: None,
        cross_check: None,
        business_id: None,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Operator policy gate (sponsored mode only)
// ─────────────────────────────────────────────────────────────────────────────

/// Evaluates operator policy for the resolved sponsored `CreateAccount`,
/// using the same engine path (and `stellar_create_account` value descriptor
/// contract) the `stellar_create_account` MCP tool's dispatch gate uses.
///
/// Returns `Ok(value_effects)` when the operation is allowed (the caller
/// proceeds to signing) — the gate-sized effects the caller records on
/// confirmed submit (`Some` for the value-moving allow, `None` for the no-op
/// engine); returns `Err(exit_code)` — with the refusal envelope already
/// rendered — when the operation must be refused.
///
/// `profile` is the profile `run_with_dependencies` loaded at entry. This
/// function does not re-resolve it. The platform keyring store that
/// `run_sponsored` initialised ahead of its origin-aware audit pre-flight
/// therefore stays registered for the `load_policy_engine` owner-key read
/// below.
#[allow(
    clippy::too_many_arguments,
    reason = "the gate inputs of sponsored mode, each read by a different earlier step"
)]
async fn evaluate_create_policy(
    client: &StellarRpcClient,
    args: &CreateArgs,
    profile: &Profile,
    profile_name: &str,
    starting_balance_stroops: i64,
    new_account_g_strkey: &str,
    chain_id: &str,
    sponsor_account_view: &stellar_agent_network::AccountView,
    total_fee: u32,
) -> Result<Option<stellar_agent_core::policy::v1::ValueEffects>, i32> {
    let loaded = match load_policy_engine(
        "accounts create",
        &profile.policy.engine,
        profile,
        profile_name,
    ) {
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
        "stellar_create_account",
        &sponsor_account_view.account_id,
    )
    .await
    {
        Ok(floor) => floor,
        Err(e) => {
            print_error(&floor_error_envelope(&e, "accounts create"), args.output);
            return Err(1);
        }
    };
    // `derive_value_class` forces the asset to native for
    // `stellar_create_account`, so no "asset" key is needed here. The
    // envelope's total fee is counted by `minimum_reserve` with the starting
    // balance.
    let policy_args = with_total_fee(
        create_policy_args(starting_balance_stroops, new_account_g_strkey),
        total_fee,
    );
    // `account_view` feeds `minimum_reserve` on the SPONSOR (the source
    // account debited for the starting balance), mirroring the
    // `stellar_create_account` MCP twin. `identity_view` is `None`: the new
    // account does not yet exist, so it has no on-chain `home_domain` to
    // resolve — matching the twin exactly.
    let sponsor_adapter =
        stellar_agent_network::policy_view::AccountViewAdapter::new(sponsor_account_view);
    match evaluate_value_moving_policy(
        loaded.engine.as_ref(),
        profile,
        "stellar_create_account",
        stellar_agent_core::policy::ToolValueKind::MovesValue,
        chain_id,
        &policy_args,
        "accounts create",
        Some(FloorSource::view_or(floor.as_ref(), &sponsor_adapter)),
        None,
    ) {
        Ok(effects) => Ok(effects),
        Err(envelope) => {
            print_error(&envelope, args.output);
            Err(1)
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Sponsored mode
// ─────────────────────────────────────────────────────────────────────────────

/// The sponsored-mode arguments that need no request.
struct SponsoredInputs {
    /// The sponsor G-strkey, the transaction source.
    sponsor: String,
    /// The new account's starting balance.
    starting_balance: StellarAmount,
}

/// Reads `--sponsor` and `--starting-balance`.
///
/// # Errors
///
/// `validation.address_invalid` without `--sponsor`, and
/// `validation.amount_malformed` for an absent or unitless starting balance.
fn sponsored_inputs(args: &CreateArgs) -> Result<SponsoredInputs, WalletError> {
    // clap mode_group enforces at least one of sponsor/fund_with_friendbot, so
    // a missing sponsor here is a dispatch fault, refused rather than ignored.
    let sponsor = args.sponsor.clone().ok_or_else(|| {
        WalletError::Validation(ValidationError::address_check(
            "--sponsor is required for sponsored mode",
        ))
    })?;
    let starting_balance_str = args.starting_balance.as_deref().ok_or_else(|| {
        WalletError::Validation(ValidationError::AmountMalformed {
            field: "--starting-balance (required for sponsored mode)".into(),
        })
    })?;
    // Starting balances use the native XLM unit at this CLI boundary.
    let starting_balance = StellarAmount::parse_with_unit(starting_balance_str).map_err(|_| {
        WalletError::Validation(ValidationError::AmountMalformed {
            field: "--starting-balance".into(),
        })
    })?;
    Ok(SponsoredInputs {
        sponsor,
        starting_balance,
    })
}

async fn run_sponsored<InitKeyring>(
    context: &NetworkContext,
    args: &CreateArgs,
    resolved: &ResolvedProfileName,
    profile: &Profile,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> i32
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let SponsoredInputs {
        sponsor,
        starting_balance,
    } = match sponsored_inputs(args) {
        Ok(inputs) => inputs,
        Err(e) => {
            print_error(&Envelope::<()>::err(&e), args.output);
            return 1;
        }
    };

    let new_account = match resolve_new_account(args) {
        Ok(a) => a,
        Err(e) => {
            let envelope = Envelope::<()>::err(&e);
            print_error(&envelope, args.output);
            return 1;
        }
    };

    // ── Resolve profile & unconditionally attempt to initialise the platform
    // keyring ──────────────────────────────────────────────────────────────
    // Must happen before `sponsored_create`'s network build. Unconditional
    // (not gated on `profile.policy.engine`): the origin-aware audit
    // pre-flight below reads the profile's audit chain-root HMAC key from the
    // platform keyring regardless of the policy engine — a `Noop` engine
    // reads no OWNER key, but the audit key is a separate, engine-independent
    // requirement — so the store must be registered before that read even on
    // a `Noop`-engine profile.
    //
    // A failed initialisation attempt is origin-aware: [`ProfileOrigin::Persisted`]
    // treats it as fatal — an operator who authored a profile file is
    // expected to have a working platform keyring for both the fail-closed
    // audit pre-flight and the keyring-backed owner-key read.
    // [`ProfileOrigin::Synthesized`] (the zero-config quickstart — no profile
    // file, no keyring ceremony the operator opted into) logs a
    // `tracing::warn!` and continues: the origin-aware audit pre-flight run
    // next already tolerates the SAME acquisition failure for a synthesized
    // profile, so a host with no platform keyring store (e.g. a container
    // without a Secret Service) never blocks the documented no-setup
    // quickstart.
    if let Err(e) = init_keyring() {
        match origin {
            ProfileOrigin::Persisted => {
                print_error(&Envelope::<()>::err(&e), args.output);
                return 1;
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

    // The witness and builder share the primary sponsor observation.
    // Policy reuses it unless a matched balance floor requires another read.
    // The checked client also resolves the fee and submits the transaction.
    let client = match context.primary_client() {
        Ok(c) => c,
        Err(e) => {
            print_error(&Envelope::<()>::err(&e), args.output);
            return 1;
        }
    };
    let budget = stellar_agent_network::PRE_SEND_BUDGET;
    if let Err(e) =
        check_endpoint_identity(&client, context, profile.protection_requirements(), budget).await
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    if let Err(e) = check_endpoint_ready(
        &client,
        stellar_agent_network::operational::readiness_deadline(),
    )
    .await
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    let sponsor_account_view =
        match stellar_agent_network::fetch_account(&client, &sponsor, &[]).await {
            Ok(v) => v,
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

    // The fee is selected and the envelope built before the gate, so the
    // policy counts the fee the envelope pays.
    let (fee_choice, fee_selection) = match select_create_fee(&client, args).await {
        Ok(selection) => selection,
        Err(error) => {
            print_error(&Envelope::<()>::err(&error), args.output);
            return 1;
        }
    };
    let envelope_xdr = match build_sponsored_unsigned_envelope(
        context,
        profile,
        &sponsor,
        sponsor_account_view.sequence_number,
        &new_account.g_strkey,
        starting_balance,
        fee_selection.per_op_stroops,
    ) {
        Ok(xdr) => xdr,
        Err(error) => {
            print_error(&Envelope::<()>::err(&error), args.output);
            return 1;
        }
    };
    let total_fee = match envelope_total_fee(&envelope_xdr) {
        Ok(fee) => fee,
        Err(error) => {
            print_error(&Envelope::<()>::err(&error), args.output);
            return 1;
        }
    };

    // ── Operator policy evaluation (before signing/submission) ───────────────
    let chain_id = context.chain_id.caip2_str();
    let starting_balance_stroops = starting_balance.as_stroops();
    crate::commands::submission_record::observe_intents(profile, &resolved.name).await;
    let create_effects = match evaluate_create_policy(
        &client,
        args,
        profile,
        &resolved.name,
        starting_balance_stroops,
        &new_account.g_strkey,
        chain_id,
        &sponsor_account_view,
        total_fee,
    )
    .await
    {
        Ok(effects) => effects,
        Err(code) => return code,
    };

    if let Err(error) = check_built_fee_cap(fee_selection.per_op_stroops, fee_choice, profile) {
        print_error(&Envelope::<()>::err(&error), args.output);
        return 1;
    }
    let source = match AccountObservation::from_view(&sponsor_account_view) {
        Ok(source) => source,
        Err(error) => {
            print_error(&Envelope::<()>::err(&error), args.output);
            return 1;
        }
    };
    let cross_check = match obtain_classic_witness(
        profile,
        context,
        CrossCheckValue::Amount {
            asset: &CanonicalAsset::Native,
            base_units: i128::from(starting_balance_stroops),
        },
        CreateAccountWitnessInputs { source },
        "stellar_create_account",
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            print_error(&Envelope::<()>::err(&error), args.output);
            return 1;
        }
    };

    // ── Audit pre-flight (sponsored mode only; fail-closed for a persisted
    // profile, fail-open for the synthesized zero-config profile) ───────────
    // Friendbot mode signs nothing and is not gated — see the module doc
    // comment. Proves the audit writer is acquirable AFTER the policy gate
    // (a denial is a clean refusal that signs nothing and needs no audit
    // setup) but BEFORE `sponsored_create` touches the signer or submits.
    // Where `Some`, the submission recorder reuses the writer (not
    // re-acquired) for the `value_action_pending` row it writes before the
    // send.
    let audit_writer = match crate::commands::value_audit::require_value_audit_writer_for_origin(
        profile,
        &resolved.name,
        origin,
    ) {
        Ok(w) => w,
        Err(e) => {
            print_error(&Envelope::<()>::err(&e), args.output);
            return 1;
        }
    };

    // Record, then sign and submit. The recorder writes the receipt, the
    // pending audit row and the spending-window reservation before the bytes
    // leave. It records a reported success on the receipt and in the
    // reservation, and every other answer leaves all three standing.
    // Sponsored mode only: the Friendbot path is not policy-gated.
    let recorder = match crate::commands::submission_record::build_recorder(
        crate::commands::submission_record::SubmitRecord {
            unvalued: None,
            policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
            profile,
            profile_name: resolved.name.clone(),
            verb: "accounts create",
            tool: "stellar_create_account",
            chain_id,
            effects: create_effects.as_ref(),
            audit: audit_writer.clone(),
            now_ms,
        },
    ) {
        Ok(r) => r.with_witness(cross_check.witness()),
        Err(e) => {
            print_error(
                &crate::commands::submission_record::error_envelope(&e, "", "accounts create"),
                args.output,
            );
            return 1;
        }
    };

    match sponsored_create(
        &client,
        context,
        args,
        SignedBy {
            profile,
            profile_name: &resolved.name,
        },
        &sponsor,
        &envelope_xdr,
        Some(&recorder),
    )
    .await
    {
        Ok(sub_result) => {
            let secret_key = new_account.secret.as_ref().map(|s| s.as_str().to_owned());

            let result = CreateAccountResult {
                account_id: new_account.g_strkey.clone(),
                secret_key,
                mode: CreateMode::Sponsored,
                tx_hash: Some(sub_result.tx_hash.clone()),
                ledger: Some(sub_result.ledger),
                friendbot_url_used: None,
                selected_fee_per_op_stroops: Some(fee_selection.per_op_stroops),
                selected_fee_percentile: Some(fee_selection.selected_fee_percentile),
                cross_check: Some(cross_check.view()),
                business_id: args.business_id.clone(),
            };
            let envelope = Envelope::ok(result);
            print_success(&envelope, args.output);
            0
        }
        Err(failure) => {
            print_error(
                &crate::commands::submission_record::error_envelope(
                    &failure.error,
                    failure.signed_xdr.as_deref().unwrap_or_default(),
                    "accounts create",
                ),
                args.output,
            );
            1
        }
    }
}

async fn sign_envelope(
    context: &NetworkContext,
    args: &CreateArgs,
    unsigned_xdr: &str,
    sponsor: &str,
    profile: &Profile,
    profile_name: &str,
) -> Result<String, WalletError> {
    let passphrase = context.network_passphrase();

    let signer: Box<dyn Signer + Send + Sync> =
        match (args.sign_with_ledger, args.secret_env.as_deref()) {
            (true, _) => {
                let identity = runtime_signer_preflight(
                    profile_name,
                    profile,
                    stellar_agent_network::keyring::EnrolledRole::Agent,
                    Some((sponsor, "--sponsor")),
                )?;
                ledger_signer_after_preflight(&identity, args.account_index, sponsor, "--sponsor")
                    .await?
            }
            (false, Some(var_name)) => {
                let identity = runtime_env_signer_preflight(profile)?;
                let SignerCeremonyOutcome {
                    signer,
                    mlock_degradation: _,
                } = software_signer_after_preflight(&identity, var_name, "create-account-commit")
                    .await?;
                let derived = signer.public_key().await?.to_string().to_string();
                if derived != sponsor {
                    return Err(AuthError::SignerKeyMismatch {
                        what: "--sponsor",
                        expected: sponsor.to_owned(),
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

/// The loaded profile whose enrolled signer signs the transaction.
#[derive(Clone, Copy)]
struct SignedBy<'a> {
    profile: &'a Profile,
    profile_name: &'a str,
}

/// Signs and submits the built `CreateAccount` transaction `envelope_xdr`,
/// whose source is `sponsor`.
///
/// `client` is the client whose endpoint the caller checked before the
/// sponsor read; the send uses that checked client.
///
/// # Signing path
///
/// - `--sign-with-ledger`: hardware signer; seed never in process memory.
/// - `--secret-env VAR`: mlock-protected signing window. The S-strkey is
///   parsed from the env var and borrowed into a `Wallet`. `signer_from_wallet`
///   transfers the stable seed home into the signer. Drop zeroizes before
///   unlocking and freeing. Testnet keeps the signer for the command, which
///   can outlast the unlock TTL. Mainnet transaction signing uses the
///   enrolled keyring seed or a Ledger.
///
/// # Errors
///
/// Propagates errors from account fetch, signing, or submission.
async fn sponsored_create(
    client: &StellarRpcClient,
    context: &NetworkContext,
    args: &CreateArgs,
    signed_by: SignedBy<'_>,
    sponsor: &str,
    envelope_xdr: &str,
    recorder: Option<&dyn stellar_agent_network::SubmissionRecorder>,
) -> Result<SubmissionResult, SponsoredCreateFailure> {
    let SignedBy {
        profile,
        profile_name,
    } = signed_by;
    let signed_xdr =
        sign_envelope(context, args, envelope_xdr, sponsor, profile, profile_name).await?;
    submit_signed(
        client,
        context,
        args,
        profile,
        &signed_xdr,
        recorder,
        submit_transaction_and_wait,
    )
    .await
    .map_err(|error| SponsoredCreateFailure {
        error,
        signed_xdr: Some(signed_xdr),
    })
}

/// Submits the signed sponsored creation through `client` and waits for its
/// confirmation, with the send and the poll under [`submit_timeout`].
///
/// `submit_and_wait` is the submission step, with the signature of
/// [`submit_transaction_and_wait`], which production passes.
async fn submit_signed<S>(
    client: &StellarRpcClient,
    context: &NetworkContext,
    args: &CreateArgs,
    profile: &Profile,
    signed_xdr: &str,
    recorder: Option<&dyn stellar_agent_network::SubmissionRecorder>,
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
    submit_and_wait(
        client,
        signed_xdr,
        timeout,
        context.network_passphrase(),
        Some(SubmissionSignerKind::Software),
        recorder,
    )
    .await
}

/// Resolves the command's fee choice before the cap and witness.
async fn select_create_fee(
    client: &StellarRpcClient,
    args: &CreateArgs,
) -> Result<(ClassicFeeChoice, ClassicFeeSelection), WalletError> {
    let choice = parse_classic_fee_choice(args.fee.as_deref())?;
    let selection = resolve_classic_fee_selection(client, DEFAULT_FEE_STROOPS, choice).await?;
    Ok((choice, selection))
}

/// Builds with the sponsor observation and fee the command checks before signing.
///
/// `sequence_number` is the sponsor's current sequence: the builder
/// increments it, so passing the sequence plus one yields `TxBadSeq`.
fn build_sponsored_unsigned_envelope(
    context: &NetworkContext,
    profile: &Profile,
    sponsor: &str,
    sequence_number: i64,
    new_account: &str,
    starting_balance: StellarAmount,
    fee_per_op: u32,
) -> Result<String, WalletError> {
    let mut builder = ClassicOpBuilder::new(
        sponsor,
        sequence_number,
        context.network_passphrase(),
        fee_per_op,
    );
    builder.create_account(new_account, starting_balance)?;
    // Effective protection selects fresh bounds; the context retains the actual network.
    builder.with_protection_deadline(profile.protection_requirements())?;
    builder.build()
}

// ─────────────────────────────────────────────────────────────────────────────
// Output helpers
// ─────────────────────────────────────────────────────────────────────────────

fn sponsored_success_lines(result: &CreateAccountResult) -> Vec<String> {
    let hash = result
        .tx_hash
        .as_deref()
        .map(stellar_agent_network::submit::redact_tx_hash)
        .unwrap_or_default();
    let ledger = result.ledger.unwrap_or_default();
    let mut lines = vec![
        format!(
            "Account created (sponsored): {}  tx_hash {hash}  ledger {ledger}",
            result.account_id
        ),
        crate::render::table::render_selected_fee_line(
            result.selected_fee_per_op_stroops,
            result.selected_fee_percentile.as_deref(),
        ),
    ];
    if let Some(cross_check) = &result.cross_check {
        lines.push(cross_check.text_line());
    }
    if let Some(business_id) = &result.business_id {
        lines.push(format!("business_id {business_id}"));
    }
    lines
}

fn print_success(envelope: &Envelope<CreateAccountResult>, format: OutputFormat) {
    match format {
        OutputFormat::Table => {
            #[allow(clippy::print_stdout, reason = "CLI binary intentional user output")]
            if let Some(result) = &envelope.data {
                match &result.mode {
                    CreateMode::Sponsored => {
                        println!("{}", sponsored_success_lines(result).join("\n"));
                    }
                    CreateMode::Friendbot => {
                        use stellar_agent_network::submit::redact_tx_hash;
                        let hash = result
                            .tx_hash
                            .as_deref()
                            .map(redact_tx_hash)
                            .unwrap_or_default();
                        println!(
                            "Account created (friendbot): {}  tx_hash {}",
                            result.account_id, hash
                        );
                        if let Some(business_id) = &result.business_id {
                            println!("business_id {business_id}");
                        }
                        // secret_key is NEVER emitted in table mode.
                    } // `CreateMode` is `#[non_exhaustive]` but defined same-crate;
                      // the compiler enforces exhaustiveness here without a `_` arm.
                      // A future variant added in this crate forces an explicit
                      // table-arm decision rather than silently falling through to
                      // JSON.
                }
            }
        }
        _ => render_json(envelope),
    }
}

fn print_error(envelope: &Envelope<()>, format: OutputFormat) {
    match format {
        OutputFormat::Table =>
        {
            #[allow(clippy::print_stdout, reason = "CLI binary intentional user output")]
            if let Some(err) = &envelope.error {
                let safe_msg = sanitize_for_table(&err.message);
                println!("Error: {} — {}", err.code, safe_msg);
            }
        }
        _ => render_json(envelope),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Mainnet pipeline
// ─────────────────────────────────────────────────────────────────────────────

/// Runs sponsored mode on a mainnet profile.
///
/// A build without mainnet writes refuses first. The signer choice from the
/// flags follows and refuses `--secret-env` before anything else runs. The
/// stored profile of the explicit selection replaces the merged one at the
/// write context, and every later step reads it from the context.
/// `--generate` is refused: a mainnet account is created for a key the
/// operator already holds. The verb's own steps run up to the bound witness,
/// and [`authorize_and_submit`] runs the rest.
async fn run_mainnet_pipeline<InitKeyring>(
    args: &CreateArgs,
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
    if let Some(e) = mainnet_write_build_refusal() {
        return fail(&Envelope::<()>::err(&e));
    }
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
    if args.generate {
        return fail(&Envelope::<()>::err_raw(
            "accounts.create.generate_refused_on_mainnet",
            "accounts create --generate is refused on mainnet; pass the new account's public \
             key (a G-strkey) as the positional argument",
        ));
    }
    let SponsoredInputs {
        sponsor,
        starting_balance,
    } = match sponsored_inputs(args) {
        Ok(inputs) => inputs,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let new_account = match resolve_new_account(args) {
        Ok(account) => account,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    if let Err(envelope) = require_v1_engine("accounts create", &context) {
        return fail(&envelope);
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
        "accounts create",
        "policy.engine_unavailable",
        &context,
        resolved.source,
        &profiles_dir,
    ) {
        Ok(policy) => policy,
        Err(envelope) => return fail(&envelope),
    };

    // One client serves every read, the resolver and the send.
    let client = match context.primary_client() {
        Ok(client) => client,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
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
        return fail(&Envelope::<()>::err(&e));
    }
    // The check precedes the sponsor read, which runs under the check's
    // deadline; the summary names the ledger the check observed.
    let readiness_deadline = stellar_agent_network::operational::readiness_deadline();
    let operational = match check_endpoint_ready(&client, readiness_deadline).await {
        Ok(report) => report,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let sponsor_account_view = match read_within_readiness_deadline(
        readiness_deadline,
        stellar_agent_network::fetch_account(&client, &sponsor, &[]),
    )
    .await
    {
        Ok(view) => view,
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

    let (_, fee_selection) = match select_create_fee(&client, args).await {
        Ok(selection) => selection,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    // The intent the business id binds needs the verified policy and the
    // request facts only, so a retained operation answers before the
    // envelope is built.
    let policy = match reload_mainnet_policy_engine(
        "accounts create",
        "policy.engine_unavailable",
        &context,
        enabled,
    ) {
        Ok(policy) => policy,
        Err(envelope) => return fail(&envelope),
    };
    let fee_choice = match parse_classic_fee_choice(args.fee.as_deref()) {
        Ok(choice) => choice,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    // The id is checked where the run first needs it, after every refusal
    // a run without one gives, so their codes stay.
    let business_id = match mainnet_business_id(args.business_id.as_deref()) {
        Ok(id) => id,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let payload = stellar_agent_core::approval::IntentPayload::CreateAccount {
        destination: new_account.g_strkey.clone(),
        starting_balance_stroops: starting_balance.as_stroops(),
    };
    let operation = match classic_start(
        &context,
        &policy.verified,
        business_id,
        &sponsor,
        fee_choice,
        &stellar_xdr::Memo::None,
        stellar_agent_network::operation_entry::IdentityFacts::Intent(payload.clone()),
    ) {
        Ok(ClassicStart::Proceed(operation)) => operation,
        Ok(ClassicStart::Replay(view)) => return print_replay(&view, args.output),
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };

    let envelope_xdr = match build_sponsored_unsigned_envelope(
        &net_context,
        profile,
        &sponsor,
        sponsor_account_view.sequence_number,
        &new_account.g_strkey,
        starting_balance,
        fee_selection.per_op_stroops,
    ) {
        Ok(xdr) => xdr,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let candidate = operation.candidate(&envelope_xdr);
    let total_fee = match envelope_total_fee(&candidate) {
        Ok(fee) => fee,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let starting_balance_stroops = starting_balance.as_stroops();
    let policy_args = with_total_fee(
        create_policy_args(starting_balance_stroops, &new_account.g_strkey),
        total_fee,
    );
    let floor = match mainnet_floor_source(
        &context,
        &client,
        &policy.verified,
        "stellar_create_account",
        &sponsor_account_view.account_id,
    )
    .await
    {
        Ok(floor) => floor,
        Err(e) => return fail(&floor_error_envelope(&e, "accounts create")),
    };
    let sponsor_adapter =
        stellar_agent_network::policy_view::AccountViewAdapter::new(&sponsor_account_view);
    let evaluation = match evaluate_mainnet_policy(
        &policy.verified,
        profile,
        "stellar_create_account",
        stellar_agent_core::policy::ToolValueKind::MovesValue,
        context.chain().caip2_str(),
        &policy_args,
        Some(FloorSource::view_or(floor.as_ref(), &sponsor_adapter)),
        None,
    ) {
        Ok(evaluation) => evaluation,
        Err(refusal) => {
            return fail(&crate::common::mainnet_confirm::render_authority_refusal(
                "accounts create",
                refusal,
            ));
        }
    };
    let signing = match bind_signing(
        &context,
        operation,
        Staging {
            policy: &policy.verified,
            tool: OperationTool::CliAccountsCreate,
            kind: OperationKind::CreateAccount,
            built: &envelope_xdr,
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
        classic_fee_source(fee_choice, FeeSource::CommandDefault),
        profile,
        Some(body.classic_max_fee_per_op_stroops),
    ) {
        return fail(&Envelope::<()>::err(&e));
    }
    let effective_cap = effective_classic_fee_cap(profile, body.classic_max_fee_per_op_stroops);
    if let Err(e) = crate::commands::value_audit::require_value_audit_writer_for_origin(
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
    let source = match AccountObservation::from_view(&sponsor_account_view) {
        Ok(source) => source,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };
    let cross_check = match obtain_classic_witness_bound(
        profile,
        &net_context,
        CrossCheckValue::Amount {
            asset: &CanonicalAsset::Native,
            base_units: i128::from(starting_balance_stroops),
        },
        CreateAccountWitnessInputs {
            source: source.clone(),
        },
        signing.checked(),
        &thresholds,
        "stellar_create_account",
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => return fail(&Envelope::<()>::err(&e)),
    };

    match authorize_and_submit(MainnetWriteRequest {
        context: &context,
        profiles_dir: &profiles_dir,
        verb: "accounts create",
        tool: "stellar_create_account",
        consumer: MainnetConsumer::CliCreateAccount,
        unsigned_xdr: signing.stored(),
        client: &client,
        probe_deadline: budget,
        submit_timeout: submit_timeout(args.timeout_seconds, profile),
        source: &sponsor,
        source_flag: "--sponsor",
        signer,
        policy: &policy,
        evaluation: &evaluation,
        effective_cap,
        witness: cross_check.witness(),
        ledger: operational,
        operation: Some(signing.handle()),
        rebuild: signing.rebuild(
            fee_choice,
            (DEFAULT_FEE_STROOPS, FeeSource::CommandDefault),
            CreateAccountWitnessInputs { source },
            &thresholds,
        ),
    })
    .await
    {
        Ok(submitted) => {
            let result = CreateAccountResult {
                account_id: new_account.g_strkey.clone(),
                secret_key: None,
                mode: CreateMode::Sponsored,
                tx_hash: Some(submitted.result.tx_hash.clone()),
                ledger: Some(submitted.result.ledger),
                friendbot_url_used: None,
                selected_fee_per_op_stroops: Some(
                    submitted.fee_per_op_stroops(signing.fee_per_op_stroops()),
                ),
                selected_fee_percentile: Some(fee_selection.selected_fee_percentile),
                cross_check: Some(submitted.cross_check(&cross_check).view()),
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
            for stage in 0..2 {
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
                let mut args = minimal_sponsored_args();
                args.profile = Some("entry".into());
                args.business_id = Some("admission-control".into());
                args.network = None;
                args.rpc_url = None;
                args.fund_with_friendbot = stage == 1;
                if args.fund_with_friendbot {
                    args.sponsor = None;
                    args.starting_balance = None;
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
        for stage in 0..2 {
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
                let mut args = minimal_sponsored_args();
                args.profile = Some("entry".into());
                args.network = None;
                args.rpc_url = None;
                args.fund_with_friendbot = stage == 1;
                if args.fund_with_friendbot {
                    args.sponsor = None;
                    args.starting_balance = None;
                }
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
                let expected = if stage == 1 {
                    "network.friendbot_mainnet_forbidden"
                } else if !stellar_agent_core::build_info::MAINNET_WRITE {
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

    use stellar_agent_core::profile::schema::PolicyEngineKind;

    use super::*;
    use crate::common::signer_ceremony::test_fixtures::{
        EnrolledPin, assert_enrolled_mainnet_signing_outcome, enrolled_mainnet_profile,
        enrolled_test_g,
    };
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers::method};

    const SOURCE_G: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
    const DEST_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

    struct CreateBuildRpcResponder {
        account_key_xdr: String,
        account_xdr: String,
        fee_stats: Arc<serde_json::Value>,
    }

    impl CreateBuildRpcResponder {
        fn new(account_key_xdr: String, account_xdr: String, fee_stats: serde_json::Value) -> Self {
            Self {
                account_key_xdr,
                account_xdr,
                fee_stats: Arc::new(fee_stats),
            }
        }
    }

    #[async_trait::async_trait]
    impl Respond for CreateBuildRpcResponder {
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

    async fn mount_create_build_rpc(p95: &str) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(CreateBuildRpcResponder::new(
                account_ledger_key_xdr(SOURCE_G),
                account_entry_xdr_with_balance(SOURCE_G, 100_000_000_000),
                fee_stats_result(p95, "999"),
            ))
            .mount(&server)
            .await;
        server
    }

    // ── Clap mutex tests ─────────────────────────────────────────────────────

    /// Parses `CreateArgs` from a vec of string slices via the Command interface.
    fn try_parse_create(args: &[&str]) -> Result<CreateArgs, clap::Error> {
        use clap::Parser;

        #[derive(Debug, clap::Parser)]
        struct TestCreate {
            #[command(flatten)]
            args: CreateArgs,
        }

        TestCreate::try_parse_from(args).map(|t| t.args)
    }

    /// The timeout the verb's submit step hands the submission for `flag`,
    /// with the profile's `submit_timeout_seconds` set to `configured`.
    async fn forwarded_submit_timeout(
        flag: Option<u64>,
        configured: Option<u64>,
    ) -> std::time::Duration {
        let mut profile = Profile::builder_testnet("create-timeout", "s", "n", "a").build();
        profile.submit_timeout_seconds = configured;
        let mut args = minimal_sponsored_args();
        args.timeout_seconds = flag;
        let context = NetworkContext::from_profile(&profile);
        let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
        let seen = std::sync::Mutex::new(None);
        let outcome = submit_signed(
            &client,
            &context,
            &args,
            &profile,
            "AAAA",
            None,
            async |_client: &StellarRpcClient,
                   _envelope: &str,
                   timeout: std::time::Duration,
                   _passphrase: &str,
                   _signer_kind: Option<SubmissionSignerKind>,
                   _recorder: Option<&dyn stellar_agent_network::SubmissionRecorder>| {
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
            try_parse_create(&[sponsored_args(), vec!["--timeout-seconds", "5"]].concat())
                .unwrap()
                .timeout_seconds,
            Some(5)
        );
        assert_eq!(
            try_parse_create(&sponsored_args()).unwrap().timeout_seconds,
            None
        );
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

    /// Helper: a minimal valid friendbot invocation arg list.
    fn friendbot_args() -> Vec<&'static str> {
        vec![
            "create",
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
            "--fund-with-friendbot",
        ]
    }

    /// Helper: a minimal valid sponsored invocation arg list.
    fn sponsored_args() -> Vec<&'static str> {
        vec![
            "create",
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
            "--sponsor",
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "--secret-env",
            "SPONSOR_SECRET",
            "--starting-balance",
            "5 XLM",
        ]
    }

    #[test]
    fn friendbot_and_sponsor_are_mutually_exclusive() {
        let mut args = friendbot_args();
        args.extend([
            "--sponsor",
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
        ]);
        let result = try_parse_create(&args);
        assert!(
            result.is_err(),
            "--fund-with-friendbot + --sponsor must conflict"
        );
        assert_eq!(
            result.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn generate_and_positional_are_mutually_exclusive() {
        let args = vec![
            "create",
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
            "--generate",
            "--fund-with-friendbot",
        ];
        let result = try_parse_create(&args);
        assert!(result.is_err(), "positional + --generate must conflict");
        assert_eq!(
            result.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn no_mode_flag_is_rejected() {
        // Neither --fund-with-friendbot nor --sponsor → clap missing-required-group.
        let args = vec![
            "create",
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
        ];
        let result = try_parse_create(&args);
        assert!(result.is_err(), "no mode flag must be rejected");
    }

    #[test]
    fn no_account_flag_is_rejected() {
        // Neither positional nor --generate → missing account_group.
        let args = vec!["create", "--fund-with-friendbot"];
        let result = try_parse_create(&args);
        assert!(result.is_err(), "no account source must be rejected");
    }

    #[test]
    fn secret_env_and_sign_with_ledger_are_mutually_exclusive() {
        let mut args = sponsored_args();
        args.push("--sign-with-ledger");
        let result = try_parse_create(&args);
        assert!(
            result.is_err(),
            "--secret-env + --sign-with-ledger must conflict"
        );
        assert_eq!(
            result.unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn friendbot_args_parse_successfully() {
        let args = friendbot_args();
        let parsed = try_parse_create(&args).expect("friendbot args must parse");
        assert!(parsed.fund_with_friendbot);
        assert_eq!(
            parsed.new_account.as_deref(),
            Some("GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL")
        );
    }

    #[test]
    fn sponsored_args_parse_successfully() {
        let args = sponsored_args();
        let parsed = try_parse_create(&args).expect("sponsored args must parse");
        assert_eq!(
            parsed.sponsor.as_deref(),
            Some("GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY")
        );
        assert_eq!(parsed.secret_env.as_deref(), Some("SPONSOR_SECRET"));
        assert_eq!(parsed.starting_balance.as_deref(), Some("5 XLM"));
    }

    // ── Network / mainnet rejection tests ────────────────────────────────────

    /// The friendbot arm on a mainnet profile exits 1 before any request
    /// reaches the profile's endpoint. The binary tests in
    /// `tests/cli/profile_env_var_resolution.rs` pin the refusal's wire code.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn friendbot_mainnet_profile_reaches_no_endpoint() {
        crate::common::render::take_rendered_for_test();
        let guard_rpc = wiremock::MockServer::start().await;
        let counter =
            stellar_agent_test_support::ConnectionCounter::start().expect("connection counter");
        let (_guard_dir, _guard_home, _guard_env) =
            crate::common::profile_access::test_fixtures::mainnet_guard_fixture(
                &counter.https_uri(),
            );
        let args = CreateArgs {
            profile: Some("guard-mainnet".into()),
            new_account: Some(
                "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL".to_owned(),
            ),
            generate: false,
            starting_balance: None,
            sponsor: None,
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: true,
            network: Some(TargetNetwork::Mainnet),
            // Non-routable, so no request leaves the host.
            friendbot_url: "http://127.0.0.1:1".to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: None,
            fee: None,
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
            || panic!("mainnet must not initialize the keyring"),
        )
        .await;
        assert_eq!(exit, 1, "mainnet friendbot must exit with code 1");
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
            "network.friendbot_mainnet_forbidden"
        );
    }

    /// `--network mainnet` with no profile exits 1 on the friendbot arm before
    /// any request reaches the endpoint `--rpc-url` names.
    #[tokio::test]
    #[serial_test::serial]
    async fn friendbot_mainnet_flag_without_profile_reaches_no_endpoint() {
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
        let args = CreateArgs {
            profile: None,
            new_account: Some(
                "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL".to_owned(),
            ),
            generate: false,
            starting_balance: None,
            sponsor: None,
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: true,
            network: Some(TargetNetwork::Mainnet),
            // Non-routable, so no request leaves the host.
            friendbot_url: "http://127.0.0.1:1".to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(guard_rpc.uri()),
            fee: None,
            business_id: None,
        };
        let exit = run_with_dependencies(
            &args,
            |_| Err(stellar_agent_core::profile::loader::ProfileLoadError::NotFound),
            || panic!("network mismatch must not initialize the keyring"),
        )
        .await;
        assert_eq!(exit, 1, "mainnet friendbot must exit with code 1");
        assert!(
            guard_rpc
                .received_requests()
                .await
                .expect("requests")
                .is_empty()
        );
    }

    /// A mainnet profile is refused before the keyring initializer runs and
    /// before any request reaches an endpoint. Without `mainnet-write` the
    /// write context refuses the build; with it, the injected loader's `http`
    /// endpoint differs from the stored profile's `https` one, so the write
    /// context refuses the merged view. Both refuse with
    /// `network.mainnet_write_forbidden`.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn sponsored_mainnet_rejected_before_rpc_call() {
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
        let args = CreateArgs {
            profile: Some("guard-mainnet".into()),
            new_account: Some(
                "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL".to_owned(),
            ),
            generate: false,
            starting_balance: Some("5 XLM".to_owned()),
            sponsor: Some("GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned()),
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: false,
            network: Some(TargetNetwork::Mainnet),
            friendbot_url: "http://127.0.0.1:1".to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: None,
            fee: None,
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
        assert_eq!(exit, 1, "mainnet sponsored must exit with code 1");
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
    async fn sponsored_mainnet_rejected_before_rpc_call_network_flag_without_profile_refuses() {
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
        let args = CreateArgs {
            profile: None,
            new_account: Some(
                "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL".to_owned(),
            ),
            generate: false,
            starting_balance: Some("5 XLM".to_owned()),
            sponsor: Some("GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned()),
            secret_env: Some("SPONSOR_SECRET".to_owned()),
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: false,
            network: Some(TargetNetwork::Mainnet),
            friendbot_url: "http://127.0.0.1:1".to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(guard_rpc.uri()),
            fee: None,
            business_id: None,
        };
        let exit = run_with_dependencies(
            &args,
            |_| Err(stellar_agent_core::profile::loader::ProfileLoadError::NotFound),
            crate::test_rpc::counting_initializer(&calls),
        )
        .await;
        assert_eq!(exit, 1, "mainnet sponsored must exit with code 1");
        assert_eq!(calls.get(), 0, "the keyring is never initialized");
        assert!(
            guard_rpc
                .received_requests()
                .await
                .expect("requests")
                .is_empty()
        );
    }

    /// Sponsored-create arguments naming no profile, for the implicit
    /// selection and generate tests.
    fn mainnet_sponsored_args() -> CreateArgs {
        CreateArgs {
            profile: None,
            new_account: Some(
                "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL".to_owned(),
            ),
            generate: false,
            starting_balance: Some("5 XLM".to_owned()),
            sponsor: Some("GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned()),
            secret_env: Some("SPONSOR_SECRET".to_owned()),
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: false,
            network: None,
            friendbot_url: "http://127.0.0.1:1".to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: None,
            fee: None,
            business_id: None,
        }
    }

    /// A mainnet profile selected without `--profile` refuses before the
    /// keyring, in both builds.
    async fn assert_implicit_selection_refused(source: crate::test_rpc::ImplicitSource) {
        crate::common::render::take_rendered_for_test();
        let selection = crate::test_rpc::ImplicitSelection::new(source);
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let exit = run_with_dependencies(
            &mainnet_sponsored_args(),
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

    /// Without `mainnet-write`, the build refusal precedes the signer choice,
    /// write context and generate check. The run passes `--secret-env` and
    /// receives `network.mainnet_write_forbidden`.
    #[cfg(not(feature = "mainnet-write"))]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn generate_on_mainnet_refuses_in_a_build_without_mainnet_writes() {
        crate::common::render::take_rendered_for_test();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let (_guard_dir, _guard_home, _guard_env) =
            crate::common::profile_access::test_fixtures::mainnet_guard_fixture(
                "https://rpc.example.invalid",
            );
        let mut args = mainnet_sponsored_args();
        args.profile = Some("guard-mainnet".to_owned());
        args.new_account = None;
        args.generate = true;
        let exit = run_with_dependencies(
            &args,
            crate::test_rpc::ImplicitSelection::loader("https://rpc.example.invalid"),
            crate::test_rpc::counting_initializer(&calls),
        )
        .await;
        assert_eq!(exit, 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(
            rendered[0]["error"]["code"],
            "network.mainnet_write_forbidden"
        );
        assert!(!rendered[0].to_string().contains("secret_key"));
        assert_eq!(calls.get(), 0, "the keyring is never initialized");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn accounts_create_cli_explicit_fee_surfaces_metadata() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = mount_create_build_rpc("333").await;
        let mut args = minimal_sponsored_args();
        args.fee = Some("250".to_owned());
        args.rpc_url = Some(server.uri());
        let starting_balance =
            StellarAmount::parse_with_unit("1 XLM").expect("test amount with unit must parse");

        let context = flag_context(&args);
        let client = StellarRpcClient::new(&context.rpc_url).expect("mock client");
        let (_, selection) = select_create_fee(&client, &args).await.unwrap();
        let built = build_sponsored_unsigned_envelope(
            &context,
            &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
            SOURCE_G,
            0,
            DEST_G,
            starting_balance,
            selection.per_op_stroops,
        )
        .expect("explicit fee create-account build succeeds");
        assert_eq!(selection.per_op_stroops, 250);
        assert_eq!(selection.selected_fee_percentile, "explicit");
        assert_eq!(tx_fee_from_envelope_xdr(&built), 250);

        let result = CreateAccountResult {
            account_id: DEST_G.to_owned(),
            secret_key: None,
            mode: CreateMode::Sponsored,
            tx_hash: None,
            ledger: None,
            friendbot_url_used: None,
            selected_fee_per_op_stroops: Some(selection.per_op_stroops),
            selected_fee_percentile: Some(selection.selected_fee_percentile),
            cross_check: None,
            business_id: None,
        };
        let json = serde_json::to_value(result).expect("CreateAccountResult serialises");
        assert_eq!(json["selected_fee_per_op_stroops"], "250");
        assert_eq!(json["selected_fee_percentile"], "explicit");
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn protected_create_build_uses_profile_bounds() {
        use crate::test_rpc::bounds;
        let _home = crate::test_rpc::zero_config();
        let clock = stellar_agent_network::clock::set_now_ms_for_test(bounds::NOW);
        let mut profile = Profile::builder_testnet("signer", "default", "nonce", "default").build();
        let context = NetworkContext::from_profile(&profile);
        let build = |profile: &Profile| {
            build_sponsored_unsigned_envelope(
                &context,
                profile,
                SOURCE_G,
                91,
                DEST_G,
                StellarAmount::from_stroops(20_000_000),
                137,
            )
        };
        let standard = build(&profile).unwrap();
        profile = bounds::profile(true, SOURCE_G, &context.rpc_url);
        let protected = build(&profile).unwrap();
        bounds::terms(&standard, &protected);
        drop(clock);
        let _failure = stellar_agent_network::clock::set_clock_error_for_test();
        assert_eq!(build(&profile).unwrap_err().code(), "wallet.clock_error");
    }

    #[test]
    fn create_account_result_selected_fee_per_op_stroops_none_round_trips() {
        // The `with = "...::u32_opt"` custom deserializer suppresses serde's
        // implicit missing-field-means-None for `Option<T>`; `#[serde(default)]`
        // restores it. Without it, deserializing this None-produced,
        // field-omitted JSON would fail with "missing field
        // `selected_fee_per_op_stroops`".
        let result = CreateAccountResult {
            account_id: DEST_G.to_owned(),
            secret_key: None,
            mode: CreateMode::Sponsored,
            tx_hash: None,
            ledger: None,
            friendbot_url_used: None,
            selected_fee_per_op_stroops: None,
            selected_fee_percentile: None,
            cross_check: None,
            business_id: None,
        };
        let json = serde_json::to_value(&result).expect("CreateAccountResult serialises");
        assert!(json.get("selected_fee_per_op_stroops").is_none());
        assert!(json.get("cross_check").is_none());

        let round_tripped: CreateAccountResult = serde_json::from_value(json)
            .expect("omitted selected_fee_per_op_stroops must deserialize back to None");
        assert_eq!(round_tripped.selected_fee_per_op_stroops, None);
        assert!(round_tripped.cross_check.is_none());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn accounts_create_cli_default_fee_surfaces_profile_default() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = mount_create_build_rpc("333").await;
        let mut args = minimal_sponsored_args();
        args.rpc_url = Some(server.uri());
        let starting_balance =
            StellarAmount::parse_with_unit("1 XLM").expect("test amount with unit must parse");

        let context = flag_context(&args);
        let client = StellarRpcClient::new(&context.rpc_url).expect("mock client");
        let (_, selection) = select_create_fee(&client, &args).await.unwrap();
        let built = build_sponsored_unsigned_envelope(
            &context,
            &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
            SOURCE_G,
            0,
            DEST_G,
            starting_balance,
            selection.per_op_stroops,
        )
        .expect("default fee create-account build succeeds");
        assert_eq!(selection.per_op_stroops, DEFAULT_FEE_STROOPS);
        assert_eq!(tx_fee_from_envelope_xdr(&built), DEFAULT_FEE_STROOPS);
        assert_eq!(selection.selected_fee_percentile, "profile_default");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn accounts_create_cli_auto_fee_surfaces_p95() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = mount_create_build_rpc("333").await;
        let mut args = minimal_sponsored_args();
        args.fee = Some("auto".to_owned());
        args.rpc_url = Some(server.uri());
        let starting_balance =
            StellarAmount::parse_with_unit("1 XLM").expect("test amount with unit must parse");

        let context = flag_context(&args);
        let client = StellarRpcClient::new(&context.rpc_url).expect("mock client");
        let (_, selection) = select_create_fee(&client, &args).await.unwrap();
        let built = build_sponsored_unsigned_envelope(
            &context,
            &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
            SOURCE_G,
            0,
            DEST_G,
            starting_balance,
            selection.per_op_stroops,
        )
        .expect("auto fee create-account build succeeds");
        assert_eq!(selection.per_op_stroops, 333);
        assert_eq!(selection.selected_fee_percentile, "p95");
        assert_eq!(tx_fee_from_envelope_xdr(&built), 333);
    }

    // ── Network FromStr round-trips ──────────────────────────────────────────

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

    // ── Keypair generation ────────────────────────────────────────────────────

    /// `--generate` produces a G/S pair where the secret actually derives the
    /// returned public key.
    ///
    /// This test would fail if `resolve_new_account` returned a mismatched
    /// G/S pair (e.g. generated two independent keypairs and took the public
    /// key from one and the secret from the other).
    #[test]
    fn resolve_new_account_generate_produces_valid_strkeys() {
        let args = CreateArgs {
            // Zero-config group: `None` is "no profile named", the path that
            // still synthesizes. `Some("default")` would be an explicitly
            // named profile and would refuse instead.
            profile: None,
            new_account: None,
            generate: true,
            starting_balance: None,
            sponsor: None,
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: true,
            network: Some(TargetNetwork::Testnet),
            friendbot_url: DEFAULT_FRIENDBOT_URL.to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
            fee: None,
            business_id: None,
        };
        let acc = resolve_new_account(&args).expect("generate must succeed");

        // Decode G-strkey to raw 32-byte public key.
        let pub_key = stellar_strkey::ed25519::PublicKey::from_string(&acc.g_strkey)
            .expect("generated G-strkey must be valid");

        // S-strkey must be present and valid.
        let secret = acc
            .secret
            .expect("secret must be present when --generate is set");
        let priv_key = stellar_strkey::ed25519::PrivateKey::from_string(&secret)
            .expect("generated S-strkey must be valid");

        // Reconstruct the verifying key from the secret seed and confirm it
        // matches the returned G-strkey.  This assertion fails if the returned
        // G/S pair is mismatched (two independent keypairs).
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&priv_key.0);
        assert_eq!(
            signing_key.verifying_key().to_bytes(),
            pub_key.0,
            "secret seed must derive the returned public key"
        );
    }

    #[test]
    fn resolve_new_account_positional_invalid_returns_error() {
        let args = CreateArgs {
            // Zero-config group: `None` is "no profile named", the path that
            // still synthesizes. `Some("default")` would be an explicitly
            // named profile and would refuse instead.
            profile: None,
            new_account: Some("NOTASTRKEY".to_owned()),
            generate: false,
            starting_balance: None,
            sponsor: None,
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: true,
            network: Some(TargetNetwork::Testnet),
            friendbot_url: DEFAULT_FRIENDBOT_URL.to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
            fee: None,
            business_id: None,
        };
        let result = resolve_new_account(&args);
        assert!(result.is_err(), "invalid G-strkey must return an error");
        let err = result.unwrap_err();
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AddressInvalid { .. })
            ),
            "expected AddressInvalid, got: {err:?}"
        );
    }

    /// The created account is an `AccountId`, so an M0 or M17
    /// positional refuses with the field and the reason under the existing
    /// code, and a secret-key-shaped input is not echoed.
    #[test]
    fn destination_plain_field_reason() {
        let key = [0xA4; 32];
        let with = |account: String| CreateArgs {
            profile: None,
            new_account: Some(account),
            generate: false,
            starting_balance: None,
            sponsor: None,
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: true,
            network: Some(TargetNetwork::Testnet),
            friendbot_url: DEFAULT_FRIENDBOT_URL.to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
            fee: None,
            business_id: None,
        };
        let g = format!("{}", stellar_strkey::ed25519::PublicKey(key));
        assert_eq!(resolve_new_account(&with(g.clone())).unwrap().g_strkey, g);
        for id in [0, 17] {
            let m = format!(
                "{}",
                stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }
            );
            let Err(err) = resolve_new_account(&with(m.clone())) else {
                panic!("M{id} must refuse");
            };
            assert_eq!(err.code(), "validation.address_invalid");
            assert_eq!(
                err.message(),
                "new_account requires AccountId; a muxed ID cannot be encoded"
            );
            assert!(!err.message().contains(&m));
        }
        let secret = stellar_strkey::ed25519::PrivateKey(key)
            .as_unredacted()
            .to_string()
            .as_str()
            .to_owned();
        let Err(err) = resolve_new_account(&with(secret.clone())) else {
            panic!("a secret key must refuse");
        };
        assert_eq!(err.code(), "validation.address_invalid");
        assert!(!err.message().contains(&secret));
        assert!(!err.message().contains("muxed ID"));
    }

    /// When `--generate` is not set, the `NewAccount.secret` field is `None`,
    /// which causes `CreateAccountResult.secret_key` to be `None`.
    #[test]
    fn secret_key_absent_when_not_generating() {
        let args = CreateArgs {
            // Zero-config group: `None` is "no profile named", the path that
            // still synthesizes. `Some("default")` would be an explicitly
            // named profile and would refuse instead.
            profile: None,
            new_account: Some(
                "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL".to_owned(),
            ),
            generate: false,
            starting_balance: None,
            sponsor: None,
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: true,
            network: Some(TargetNetwork::Testnet),
            friendbot_url: DEFAULT_FRIENDBOT_URL.to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
            fee: None,
            business_id: None,
        };
        let acc = resolve_new_account(&args).expect("positional G-strkey must resolve");
        assert!(
            acc.secret.is_none(),
            "secret must be None when --generate is not set"
        );
    }

    /// When `--generate` is set, the `NewAccount.secret` field is `Some` and
    /// the secret seed derives the returned G-strkey public key.
    ///
    /// This test would fail if `resolve_new_account` returned a mismatched
    /// G/S pair or if the secret field were absent.
    #[test]
    fn secret_key_present_when_generating() {
        let args = CreateArgs {
            // Zero-config group: `None` is "no profile named", the path that
            // still synthesizes. `Some("default")` would be an explicitly
            // named profile and would refuse instead.
            profile: None,
            new_account: None,
            generate: true,
            starting_balance: None,
            sponsor: None,
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: true,
            network: Some(TargetNetwork::Testnet),
            friendbot_url: DEFAULT_FRIENDBOT_URL.to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
            fee: None,
            business_id: None,
        };
        let acc = resolve_new_account(&args).expect("--generate must succeed");
        assert!(
            acc.secret.is_some(),
            "secret must be Some when --generate is set"
        );

        // Decode both strkeys and verify the secret derives the public key.
        let secret = acc.secret.unwrap();
        let priv_key = stellar_strkey::ed25519::PrivateKey::from_string(&secret)
            .expect("generated S-strkey must be valid");
        let pub_key = stellar_strkey::ed25519::PublicKey::from_string(&acc.g_strkey)
            .expect("generated G-strkey must be valid");

        // Reconstruct the verifying key from the secret seed and confirm it
        // matches the returned G-strkey.  This assertion fails if the returned
        // G/S pair is mismatched (two independent keypairs).
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&priv_key.0);
        assert_eq!(
            signing_key.verifying_key().to_bytes(),
            pub_key.0,
            "secret seed must derive the returned public key"
        );
    }

    // ── CreateMode wire-format round-trip ────────────────────────────────────

    /// `CreateMode` must serialise to exactly `"sponsored"` / `"friendbot"`.
    #[test]
    fn create_mode_serialises_to_lowercase_strings() {
        let sponsored = serde_json::to_string(&CreateMode::Sponsored).unwrap();
        let friendbot = serde_json::to_string(&CreateMode::Friendbot).unwrap();
        assert_eq!(sponsored, "\"sponsored\"");
        assert_eq!(friendbot, "\"friendbot\"");
    }

    /// Round-trip: deserialise the lowercase `"sponsored"` / `"friendbot"`
    /// strings back into `CreateMode`.
    #[test]
    fn create_mode_deserialises_from_lowercase_strings() {
        let sponsored: CreateMode = serde_json::from_str("\"sponsored\"").unwrap();
        let friendbot: CreateMode = serde_json::from_str("\"friendbot\"").unwrap();
        assert!(matches!(sponsored, CreateMode::Sponsored));
        assert!(matches!(friendbot, CreateMode::Friendbot));
    }

    #[test]
    fn sanitize_for_table_strips_control_chars() {
        use crate::common::render::sanitize_for_table;
        let input = "hello\x1b[1mworld\x07";
        let sanitized = sanitize_for_table(input);
        assert!(!sanitized.contains('\x1b'), "escape must be stripped");
        assert!(!sanitized.contains('\x07'), "bell must be stripped");
        assert!(sanitized.contains("hello"), "printable chars must survive");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_resolvers_preflight_before_env_or_device() {
        crate::common::signer_ceremony::test_fixtures::assert_runtime_preflight(
            |profile, hardware, variable, source| {
                Box::pin(async move {
                    let mut args = minimal_sponsored_args();
                    args.sign_with_ledger = hardware;
                    args.secret_env = variable.map(str::to_owned);
                    sign_envelope(&flag_context(&args), &args, "", source, profile, "enrolled")
                        .await
                        .map(|_| ())
                })
            },
            true,
            Some("--sponsor"),
            true,
        )
        .await;
    }

    fn minimal_sponsored_args() -> CreateArgs {
        CreateArgs {
            // Zero-config group: `None` is "no profile named", the path that
            // still synthesizes. `Some("default")` would be an explicitly
            // named profile and would refuse instead.
            profile: None,
            new_account: Some(DEST_G.to_owned()),
            generate: false,
            starting_balance: Some("1 XLM".to_owned()),
            sponsor: Some(SOURCE_G.to_owned()),
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: false,
            network: Some(TargetNetwork::Testnet),
            friendbot_url: DEFAULT_FRIENDBOT_URL.to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
            fee: None,
            business_id: None,
        }
    }

    /// The context a testnet profile yields for the endpoint flags of `args`.
    fn flag_context(args: &CreateArgs) -> NetworkContext {
        NetworkContext::new(
            args.network.unwrap_or(TargetNetwork::Testnet).caip2(),
            args.rpc_url
                .clone()
                .unwrap_or_else(|| crate::common::network::TESTNET_RPC_URL.to_owned()),
        )
    }

    // ── keyring store initialisation ordering (issue #41) ────────────────────

    /// The platform keyring store must be initialised before the V1 policy
    /// gate's owner-key read (`load_policy_engine`), on the sponsored
    /// path (`run_sponsored`). Both dependencies are injected, so no OS
    /// keychain or on-disk profile is touched and no process-global keyring
    /// store is registered. The halt check before the keyring initialiser
    /// reads the marker under the data root, so the test redirects the data
    /// root to a temporary directory and clears the profile variable; both
    /// are process-global, hence `#[serial]`. The injected initialiser returns
    /// an error so the run bails at that step, before `sponsored_create` (and
    /// its RPC calls) ever runs, proving the initialisation happens ahead of
    /// any network build.
    #[tokio::test]
    #[serial_test::serial]
    async fn run_initialises_keyring_store_before_policy_gate() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let profile_loaded = Arc::new(AtomicBool::new(false));
        let init_invoked = Arc::new(AtomicBool::new(false));

        let loaded_writer = Arc::clone(&profile_loaded);
        let loaded_reader = Arc::clone(&profile_loaded);
        let init_writer = Arc::clone(&init_invoked);

        let args = minimal_sponsored_args();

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

    /// Even when the resolved profile's engine is `Noop`, the keyring
    /// initialiser IS invoked — the origin-aware audit pre-flight
    /// (`require_value_audit_writer_for_origin`) reads the profile's audit
    /// chain-root HMAC key from the platform keyring regardless of the policy
    /// engine, so `run_sponsored` registers the store unconditionally. The
    /// halt check reads the marker under the data root, so the data root is a
    /// temporary directory and the profile variable is cleared, under
    /// `#[serial]`.
    #[tokio::test]
    #[serial_test::serial]
    async fn run_initialises_keyring_even_when_engine_is_noop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let init_invoked = Arc::new(AtomicBool::new(false));
        let init_writer = Arc::clone(&init_invoked);

        let args = minimal_sponsored_args();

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
                Err(WalletError::Auth(AuthError::KeyringNotFound {
                    cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
                }))
            },
        )
        .await;

        assert!(
            init_invoked.load(Ordering::SeqCst),
            "a Noop-engine profile must still trigger keyring store initialisation, \
             because the audit pre-flight reads the audit key regardless of engine"
        );
        assert_eq!(
            code, 1,
            "run must surface the keyring init failure instead of reaching the network build"
        );
    }

    /// A synthesized profile's sponsored run must NOT exit
    /// fatally at the keyring-init step: it warns and continues past both the
    /// keyring-init failure and the origin-aware audit pre-flight, reaching
    /// the sponsor-account RPC fetch and the later "no signer configured"
    /// refusal (`ValidationError::SignerSourceRequired`, raised only once
    /// `sponsored_create` reaches its signing branch) — a DIFFERENT, later
    /// error than the injected keyring-init failure
    /// (`AuthError::KeyringNotFound`). The `received_requests` assertion is
    /// what makes this an ordering proof rather than a tautology: if the
    /// keyring-init failure were still unconditionally fatal, the run would
    /// exit before the mock server ever recorded a request. Catches the
    /// regression where this failure was fatal regardless of origin, which
    /// would break the zero-config quickstart on any host without a platform
    /// keyring (e.g. a container without a Secret Service).
    #[tokio::test]
    #[serial_test::serial]
    async fn run_synthesized_profile_tolerates_keyring_init_failure() {
        // The synthesized profile is named by the RESOLVED name, which with no
        // flag and no variable is the literal `default` — so its
        // `audit_log_path` and audit chain-root keyring coordinate are the
        // real `default` profile's. Redirect the data root and the keyring
        // store, and clear the variable the resolver reads, so the run touches
        // neither the operator's audit log nor a host key that would let the
        // pre-flight succeed instead of exercising its fail-open branch.
        // Process-global, hence `#[serial]`.
        let _dir = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            _dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(_dir.path());
        let _profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");

        let server = mount_create_build_rpc("333").await;
        let mut args = minimal_sponsored_args();
        args.rpc_url = Some(server.uri());

        // The loader reports the profile file is absent; `minimal_sponsored_args`
        // names no profile, so the choke point synthesizes (zero-config group).
        let code = run_with_dependencies(
            &args,
            |_| Err(stellar_agent_core::profile::loader::ProfileLoadError::NotFound),
            || {
                Err(WalletError::Auth(AuthError::KeyringNotFound {
                    cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
                }))
            },
        )
        .await;

        assert_eq!(
            code, 1,
            "the run must still refuse for lack of a configured signer, not for the \
             tolerated keyring-init failure"
        );
        let methods: Vec<String> = server
            .received_requests()
            .await
            .expect("request recording is enabled by default")
            .iter()
            .map(|request| {
                serde_json::from_slice::<serde_json::Value>(&request.body).unwrap()["method"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            crate::test_rpc::last_rendered()["error"]["code"],
            "validation.signer_source_required",
        );
        assert_eq!(
            methods,
            ["getNetwork", "getHealth", "getLedgers", "getLedgerEntries"]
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
        let context = NetworkContext::from_profile(&profile);
        let mut args = minimal_sponsored_args();
        args.sponsor = Some(g.clone());
        args.sign_with_ledger = true;
        args.fee = Some("100".into());
        let client = context.primary_client().expect("invalid-host client");
        let (_, selection) = select_create_fee(&client, &args).await.unwrap();
        let built = build_sponsored_unsigned_envelope(
            &context,
            &profile,
            &g,
            0,
            DEST_G,
            StellarAmount::parse_with_unit("1 XLM").expect("amount"),
            selection.per_op_stroops,
        )
        .expect("build with explicit fee");
        let result = sign_envelope(&context, &args, &built, &g, &profile, "enrolled").await;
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

    /// A sponsor that disagrees with public enrollment refuses before key access,
    /// and the message names `--sponsor`.
    #[tokio::test]
    #[serial_test::serial]
    async fn signer_key_mismatch_names_sponsor() {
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
        let context = NetworkContext::from_profile(&profile);
        let mut args = minimal_sponsored_args();
        args.sponsor = Some(g.clone());
        args.sign_with_ledger = true;
        args.fee = Some("100".into());
        let client = context.primary_client().expect("invalid-host client");
        let (_, selection) = select_create_fee(&client, &args).await.unwrap();
        let built = build_sponsored_unsigned_envelope(
            &context,
            &profile,
            &g,
            0,
            DEST_G,
            StellarAmount::parse_with_unit("1 XLM").expect("amount"),
            selection.per_op_stroops,
        )
        .expect("build with explicit fee");
        let result = sign_envelope(&context, &args, &built, &other, &profile, "enrolled").await;
        let err = result.expect_err("a source outside the enrolled evidence must be refused");
        assert_eq!(signer_resolutions_on_this_thread(), resolutions);
        assert_eq!(calls.get(), 0);
        assert!(matches!(
            err,
            WalletError::Auth(AuthError::EnrolledIdentityUnusable {
                reason: "public_key_mismatch",
                source_flag: Some("--sponsor"),
                ..
            })
        ));
    }

    // ── Endpoint identity: one client, checked before the sponsor read ─────

    /// Runs a sponsored creation by the account of `seed` on the zero-config
    /// profile against `server`, with the sponsor's secret in `var`, and
    /// returns the exit code and the number of clients the run built.
    async fn sponsored_run(
        seed: [u8; 32],
        var: &'static str,
        server: &MockServer,
        fee: Option<&str>,
    ) -> (i32, usize) {
        let sponsor = crate::test_rpc::EnvSigner::new(seed, var);
        let mut args = minimal_sponsored_args();
        args.sponsor = Some(sponsor.g.clone());
        args.secret_env = Some(sponsor.var.to_owned());
        args.rpc_url = Some(server.uri());
        args.fee = fee.map(str::to_owned);
        crate::test_rpc::clients_built_by(run_with_dependencies(
            &args,
            crate::test_rpc::absent_profile_file,
            || Ok(()),
        ))
        .await
    }

    /// A sponsored creation builds one client: the endpoint check is its
    /// first request, ahead of the sponsor read, and the reconcile, the build
    /// reads, and the send go through it. The submit layer checks it again,
    /// so two `getNetwork` requests.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_sponsored_creation_checks_the_endpoint_first_and_sends_through_one_client() {
        for fee in [None, Some("auto")] {
            let _zero_config = crate::test_rpc::zero_config();
            let seed = [0x81; 32];
            let sponsor = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
            let server = crate::test_rpc::ClassicRpc::testnet(&[&sponsor])
                .serve()
                .await;

            let (code, built) = sponsored_run(seed, "CREATE_ONE_CLIENT_SK", &server, fee).await;
            let methods = crate::test_rpc::methods(&server).await;

            assert_eq!(code, 0, "fee {fee:?}: {methods:?}");
            assert_eq!(built, 1, "fee {fee:?}: one client reads and sends");
            assert_eq!(methods.first().map(String::as_str), Some("getNetwork"));
            assert_eq!(crate::test_rpc::network_checks(&methods), 2, "{methods:?}");
            assert!(
                methods.iter().any(|m| m == "sendTransaction"),
                "{methods:?}"
            );
            let requests = server.received_requests().await.unwrap();
            let sent = requests
                .iter()
                .map(|request| serde_json::from_slice::<serde_json::Value>(&request.body).unwrap())
                .find(|body| body["method"] == "sendTransaction")
                .unwrap();
            let stellar_xdr::TransactionEnvelope::Tx(envelope) =
                crate::test_rpc::bounds::decode(sent["params"]["transaction"].as_str().unwrap())
            else {
                panic!("classic envelope expected")
            };
            assert_eq!(
                envelope.tx.cond,
                stellar_xdr::Preconditions::None,
                "ordinary sponsored-create must use the loaded standard profile"
            );
        }
    }

    /// An endpoint serving another network refuses a sponsored creation
    /// before the sponsor read, with the fixed fee and the automatic fee.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_sponsored_creation_refuses_another_network_before_any_read() {
        for fee in [None, Some("auto")] {
            let _zero_config = crate::test_rpc::zero_config();
            let seed = [0x82; 32];
            let sponsor = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
            let endpoint = crate::test_rpc::ClassicRpc::testnet(&[&sponsor]);
            endpoint.report("Test SDF Future Network ; October 2022");
            let server = endpoint.serve().await;

            let (code, built) =
                sponsored_run(seed, "CREATE_ENDPOINT_MISMATCH_SK", &server, fee).await;

            assert_eq!(code, 1, "fee {fee:?}");
            assert_eq!(built, 1, "fee {fee:?}");
            assert_eq!(
                crate::test_rpc::methods(&server).await,
                ["getNetwork"],
                "fee {fee:?}: the endpoint check precedes every read"
            );
        }
    }

    /// A sponsored creation checks the endpoint's identity, then its health
    /// and the close time of its latest ledger, and reads the sponsor only
    /// after both checks.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_sponsored_creation_checks_readiness_before_the_sponsor_read() {
        let _zero_config = crate::test_rpc::zero_config();
        let seed = [0x83; 32];
        let sponsor = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
        let server = crate::test_rpc::ClassicRpc::testnet(&[&sponsor])
            .serve()
            .await;

        let (code, _) = sponsored_run(seed, "CREATE_READINESS_ORDER_SK", &server, None).await;
        let methods = crate::test_rpc::methods(&server).await;

        assert_eq!(code, 0, "{methods:?}");
        assert_eq!(
            methods[..4],
            ["getNetwork", "getHealth", "getLedgers", "getLedgerEntries"],
            "identity, then readiness, then the sponsor read: {methods:?}"
        );
    }

    /// An endpoint whose latest ledger closed beyond the readiness bound
    /// refuses a sponsored creation with `network.endpoint_not_ready` before
    /// the sponsor read.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_sponsored_creation_refuses_a_stale_endpoint_before_the_sponsor_read() {
        let _zero_config = crate::test_rpc::zero_config();
        let seed = [0x84; 32];
        let sponsor = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
        let endpoint = crate::test_rpc::ClassicRpc::testnet(&[&sponsor]);
        endpoint.close_ledgers_ago(120);
        let server = endpoint.serve().await;

        crate::common::render::take_rendered_for_test();
        let (code, _) = sponsored_run(seed, "CREATE_READINESS_STALE_SK", &server, None).await;

        assert_eq!(code, 1);
        assert_eq!(
            crate::test_rpc::last_rendered()["error"]["code"],
            "network.endpoint_not_ready"
        );
        assert_eq!(
            crate::test_rpc::methods(&server).await,
            ["getNetwork", "getHealth", "getLedgers"],
            "a stale endpoint answers no account read"
        );
    }
    #[test]
    fn sponsored_text_includes_the_witness() {
        let result: CreateAccountResult = serde_json::from_value(serde_json::json!({
            "account_id": DEST_G, "mode": "sponsored",
            "cross_check": {"status": "passed", "provider": "oracle.test", "ledger": 1001}
        }))
        .unwrap();
        let view = result.cross_check.as_ref().unwrap();
        assert!(sponsored_success_lines(&result).contains(&view.text_line()));
        assert_eq!(
            serde_json::to_value(&result).unwrap()["cross_check"]["status"],
            "passed"
        );
    }

    #[test]
    fn unsigned_failure_has_no_envelope_hash() {
        let failure =
            SponsoredCreateFailure::from(WalletError::Network(NetworkError::AccountNotFound {
                account_id: SOURCE_G.to_owned(),
            }));
        assert!(failure.signed_xdr.is_none());
        let envelope = crate::commands::submission_record::error_envelope(
            &failure.error,
            failure.signed_xdr.as_deref().unwrap_or_default(),
            "accounts create",
        );
        let value = serde_json::to_value(envelope).unwrap();
        assert!(value["error"]["details"].get("envelope_hash").is_none());
    }

    mod witness {
        use super::*;
        use crate::test_rpc::{
            ClassicRpc, EnvSigner, account_key, account_xdr, assert_pending_row_carries_witness,
            last_rendered, methods, sent, signers_resolved_by, witness_profile, zero_config,
        };

        #[derive(Debug)]
        enum Case {
            Pass,
            Divergent,
            Unavailable,
            InvalidOracle,
            Skipped,
            BelowFloor,
            ExplicitCap,
            DefaultCap,
            Timeout,
            Unsigned,
        }

        async fn exercise(case: Case) {
            let _isolation = zero_config();
            let signer = EnvSigner::new([0x71; 32], "CREATE_WITNESS_SIGNER");
            let primary = ClassicRpc::testnet(&[])
                .with_entry(account_key(&signer.g), account_xdr(&signer.g, 44, 0, ""))
                .serve()
                .await;
            let oracle_rpc = ClassicRpc::testnet(&[]).with_entry(
                account_key(&signer.g),
                account_xdr(
                    &signer.g,
                    if matches!(case, Case::Divergent) {
                        45
                    } else {
                        44
                    },
                    0,
                    "",
                ),
            );
            if matches!(case, Case::Unavailable) {
                oracle_rpc.report(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE);
            }
            let oracle = oracle_rpc.serve().await;
            let dir = tempfile::TempDir::new().unwrap();
            let name = format!("create-witness-{case:?}").to_ascii_lowercase();
            let mut profile =
                witness_profile(&name, &primary.uri(), Some(&oracle.uri()), dir.path());
            if matches!(case, Case::Skipped) {
                profile.oracle_provider_url = None;
            }
            if matches!(case, Case::InvalidOracle) {
                profile.oracle_provider_url = Some(url::Url::parse("ftp://oracle.test").unwrap());
            }
            let mut args = minimal_sponsored_args();
            args.profile = Some(name);
            args.sponsor = Some(signer.g.clone());
            args.secret_env = Some(signer.var.to_owned());
            args.starting_balance = Some(
                if matches!(case, Case::BelowFloor) {
                    "999 XLM"
                } else {
                    "1000 XLM"
                }
                .to_owned(),
            );
            args.fee = Some("250".to_owned());
            if matches!(case, Case::ExplicitCap | Case::DefaultCap) {
                profile.classic_max_fee_per_op_stroops = Some(99);
            }
            if matches!(case, Case::DefaultCap) {
                args.fee = None;
            }
            if matches!(case, Case::Unsigned) {
                args.secret_env = None;
            }
            if matches!(case, Case::Timeout) {
                args.timeout_seconds = Some(1);
                Mock::given(method("POST"))
                    .and(wiremock::matchers::body_partial_json(serde_json::json!({
                        "method": "getTransaction"
                    })))
                    .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0", "id": 1, "result": {
                            "status": "NOT_FOUND", "latestLedger": 1006, "oldestLedger": 1,
                            "latestLedgerCloseTime": "1700000005",
                            "oldestLedgerCloseTime": "1700000000"
                        }
                    })))
                    .with_priority(1)
                    .mount(&primary)
                    .await;
            }
            crate::common::render::take_rendered_for_test();
            let context = NetworkContext::from_profile(&profile);
            let (rc, resolutions) = signers_resolved_by(run_sponsored(
                &context,
                &args,
                &resolve_profile_name(args.profile.as_deref()),
                &profile,
                ProfileOrigin::Persisted,
                || Ok(()),
            ))
            .await;
            let value = last_rendered();
            let refusal = match case {
                Case::Divergent => Some("simulation.divergence"),
                Case::Unavailable | Case::InvalidOracle => Some("network.witness_unavailable"),
                Case::ExplicitCap | Case::DefaultCap => Some("fees.percentile_exceeds_cap"),
                Case::Timeout => Some("submission.tx_timeout"),
                Case::Unsigned => Some("validation.signer_source_required"),
                _ => None,
            };
            // Before signing, the primary answers the endpoint identity and
            // readiness checks and one sponsor read, which feeds the policy,
            // the witness and the builder. A run that signs then reaches the
            // submit layer, which checks the endpoint again and reads the
            // signer set to verify the signature binding before the send.
            let primary_methods = methods(&primary).await;
            let signed = matches!(
                case,
                Case::Pass | Case::Skipped | Case::BelowFloor | Case::Timeout
            );
            if signed {
                assert_eq!(
                    primary_methods[..7],
                    [
                        "getNetwork",
                        "getHealth",
                        "getLedgers",
                        "getLedgerEntries",
                        "getNetwork",
                        "getLedgerEntries",
                        "sendTransaction"
                    ],
                    "the sponsor is read once before signing: {primary_methods:?}"
                );
                assert!(
                    primary_methods.len() > 7
                        && primary_methods[7..].iter().all(|m| m == "getTransaction"),
                    "{primary_methods:?}"
                );
            } else {
                assert_eq!(
                    primary_methods,
                    ["getNetwork", "getHealth", "getLedgers", "getLedgerEntries"],
                    "the sponsor is read once and nothing is sent"
                );
            }
            if let Some(code) = refusal {
                assert_eq!(rc, 1, "{value}");
                assert_eq!(value["error"]["code"], code, "{value}");
                if matches!(case, Case::Divergent) {
                    let message = value["error"]["message"].as_str().unwrap();
                    assert!(
                        message.contains("source account sequence (sequence delta 1)"),
                        "{message}"
                    );
                }
                if matches!(case, Case::Timeout) {
                    let requests = primary.received_requests().await.unwrap();
                    let body: serde_json::Value = requests
                        .iter()
                        .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
                        .find(|v| v["method"] == "sendTransaction")
                        .unwrap();
                    let signed = body["params"]["transaction"].as_str().unwrap();
                    assert_eq!(
                        value["error"]["details"]["envelope_hash"],
                        stellar_agent_network::submit::envelope_hash_hex(signed)
                    );
                    assert!(!value.to_string().contains(signed));
                } else {
                    assert_eq!(resolutions, 0, "{value}");
                    assert!(!sent(&primary).await);
                    assert!(value["error"]["details"].get("envelope_hash").is_none());
                }
                if matches!(case, Case::ExplicitCap | Case::DefaultCap) {
                    assert!(methods(&oracle).await.is_empty());
                    let text = value["error"]["message"].as_str().unwrap();
                    assert!(
                        text.contains(if matches!(case, Case::DefaultCap) {
                            "default per-operation fee"
                        } else {
                            "--fee must be a per-operation stroop amount within \
                             classic_max_fee_per_op_stroops; lower --fee or raise \
                             classic_max_fee_per_op_stroops."
                        }),
                        "{text}"
                    );
                }
            } else {
                assert_eq!(rc, 0, "{value}");
                assert_eq!(resolutions, 1);
                let status = match case {
                    Case::Skipped => "skipped",
                    Case::BelowFloor => "not_required",
                    _ => "passed",
                };
                assert_eq!(value["data"]["cross_check"]["status"], status, "{value}");
                if status == "passed" {
                    assert_pending_row_carries_witness(&profile, &oracle.uri());
                } else {
                    assert!(methods(&oracle).await.is_empty());
                }
                let requests = primary.received_requests().await.unwrap();
                let body: serde_json::Value = requests
                    .iter()
                    .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
                    .find(|v| v["method"] == "sendTransaction")
                    .unwrap();
                use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};
                let envelope = TransactionEnvelope::from_xdr_base64(
                    body["params"]["transaction"].as_str().unwrap(),
                    Limits::none(),
                )
                .unwrap();
                let TransactionEnvelope::Tx(tx) = envelope else {
                    panic!("v1 envelope")
                };
                assert_eq!(tx.tx.seq_num.0, 45);
                assert_eq!(tx.tx.fee, 250);
            }
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn create_witness_at_floor_records_and_forwards_sequence_and_fee() {
            exercise(Case::Pass).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn divergent_sponsor_refuses_before_signing() {
            exercise(Case::Divergent).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn unavailable_oracle_refuses_before_signing() {
            exercise(Case::Unavailable).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn invalid_oracle_refuses_before_signing() {
            exercise(Case::InvalidOracle).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn missing_oracle_reports_skipped() {
            exercise(Case::Skipped).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn below_floor_makes_no_oracle_request() {
            exercise(Case::BelowFloor).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn explicit_fee_cap_precedes_witness() {
            exercise(Case::ExplicitCap).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn command_default_fee_cap_precedes_witness() {
            exercise(Case::DefaultCap).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn signed_timeout_reports_only_the_envelope_hash() {
            exercise(Case::Timeout).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn unsigned_refusal_reports_no_envelope_hash() {
            exercise(Case::Unsigned).await;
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
            invalidations_on_this_thread, submission_kinds_on_this_thread,
        };
        use crate::common::mainnet_write_fixture::{
            AGENT_SEED, AGENT_VAR, CLOCK_LEAD_MS, DESTINATION, ISSUER, MainnetFixture, NEW_ACCOUNT,
            Spec, balance_floor, create_rule, install_ledger_double, minimum_reserve,
            open_authorizations_of, refusal_warnings,
        };
        use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
        use crate::test_rpc::{ClassicRpc, last_rendered};

        /// The native balance the mocked endpoints report for every account.
        const BALANCE: i64 = 100_000_000_000;
        /// The protocol reserve of an account without subentries.
        const RESERVE: i64 = 10_000_000;
        /// The starting balance of [`mainnet_args`]: 2 XLM.
        const STARTING_BALANCE: i64 = 20_000_000;

        /// The fixture's default primary: an endpoint funding the agent, the
        /// destination and the issuer.
        fn sponsor_ledger() -> ClassicRpc {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER])
        }

        /// A sponsored create of [`NEW_ACCOUNT`] with 2 XLM, sponsored by the
        /// agent, with no signer flag: a mainnet profile signs with the
        /// enrolled seed in the keyring.
        pub(crate) fn mainnet_args(fixture: &MainnetFixture) -> CreateArgs {
            CreateArgs {
                profile: Some(fixture.name.to_owned()),
                new_account: Some(NEW_ACCOUNT.to_owned()),
                generate: false,
                starting_balance: Some("2 XLM".to_owned()),
                sponsor: Some(fixture.agent.g.clone()),
                secret_env: None,
                sign_with_ledger: false,
                account_index: 0,
                fund_with_friendbot: false,
                network: None,
                friendbot_url: "http://127.0.0.1:1".to_owned(),
                output: OutputFormat::Json,
                timeout_seconds: None,
                rpc_url: None,
                fee: None,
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
        }

        pub(crate) async fn run(fixture: &MainnetFixture, args: &CreateArgs) -> Run {
            crate::common::render::take_rendered_for_test();
            let code = run_with_dependencies(args, fixture.loader(), fixture.initializer()).await;
            Run {
                code,
                envelope: last_rendered(),
            }
        }

        /// Runs `args` on the fixture and returns the exit code alone, for a
        /// run whose output is not one JSON envelope.
        pub(crate) async fn run_code(fixture: &MainnetFixture, args: &CreateArgs) -> i32 {
            run_with_dependencies(args, fixture.loader(), fixture.initializer()).await
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn cli_primary_success_keeps_receipt_unresolved() {
            use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let oracle = ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]).with_script(
                |method, _, body| {
                    (method == "getTransaction").then(|| {
                        serde_json::json!({
                            "status": "NOT_FOUND",
                            "txHash": body["params"]["hash"],
                            "latestLedger": 2000,
                            "oldestLedger": 1
                        })
                    })
                },
            );
            let fixture = Spec::new("create-primary-observation")
                .primary(ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]))
                .oracle(oracle)
                .rules(vec![create_rule("allow", "")])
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
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let primary = ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]);
            let oracle = ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]).with_script(
                |method, _, body| {
                    (method == "getTransaction").then(|| {
                        serde_json::json!({
                            "status": "NOT_FOUND",
                            "txHash": body["params"]["hash"],
                            "latestLedger": 2000,
                            "oldestLedger": 1
                        })
                    })
                },
            );
            let fixture = Spec::new("create-unresolved-pair")
                .primary(primary.clone())
                .oracle(oracle)
                .rules(vec![create_rule("allow", "")])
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
            primary.advance_sequence(&agent, -1);
            clock.set(base_ms + 5_000);
            let signers_before = signer_resolutions_on_this_thread();

            let mut second = mainnet_args(&fixture);
            second.starting_balance = Some("3 XLM".to_owned());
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
                ("create-browser-no-uv", 1, "allow"),
                ("create-browser-uv", 5, "allow"),
                ("create-browser-required-no-uv", 1, "require_approval"),
                ("create-browser-required-uv", 5, "require_approval"),
            ] {
                let mut fixture = Spec::new(name)
                    .rules(vec![create_rule(verdict, "")])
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
        /// another process holds it, the mainnet create refuses with the
        /// writer's refusal before the confirmation: no authorization record,
        /// no confirmation entry, no signer resolution, no consent ceremony,
        /// and nothing sent.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_writer_held_from_the_start_refuses_at_the_lookup_before_the_signer() {
            let fixture = Spec::new("mainnet-create-held-writer")
                .primary(sponsor_ledger())
                .build()
                .await;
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
                run.envelope.to_string().contains("audit.writer_locked"),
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
        /// create's own audit preflight. A matched balance floor makes the
        /// run read its operating account between the lookup and the
        /// preflight. A first run under a business id cancels its ceremony
        /// and leaves the operation waiting. The rerun under the same id
        /// resumes it, so the lookup in `classic_start` finds the record,
        /// and another handle then takes the writer at the floor's account
        /// read, which follows the lookup. The rerun
        /// refuses with the writer's code at the preflight: it shows no
        /// summary, runs no ceremony, leaves the waiting entry as it was,
        /// resolves no signer and sends nothing.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_create_preflight_refuses_a_writer_taken_after_the_lookup() {
            use stellar_agent_core::error::{ApprovalFailure, WalletError};
            let late = crate::common::mainnet_write_fixture::LateWriter::default();
            let mut fixture = Spec::new("mainnet-create-late-writer")
                .primary(late.on(
                    sponsor_ledger().entries_at_readiness_ledger(),
                    "getLedgerEntries",
                ))
                .rules(vec![create_rule("require_approval", &balance_floor(1))])
                .build()
                .await;
            fixture.cover_native_history();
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
            // The rerun reads the sponsor before the lookup and the floor's
            // operating account after it; the take runs at the second read.
            late.arm_after(&fixture, 1);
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

        /// Operational check: the build checks the primary's identity, then
        /// its health and latest ledger, and reads the sponsor only after
        /// both checks.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_endpoint_checks_precede_the_sponsor_read() {
            let fixture = Spec::new("mainnet-create-readiness-order")
                .primary(sponsor_ledger())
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
                "identity, then readiness, then the sponsor read: {methods:?}"
            );
        }

        /// Operational check: a primary whose latest ledger closed beyond the
        /// readiness bound refuses with `network.endpoint_not_ready` before
        /// any account read, before the summary is shown and before an entry
        /// is parked.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_stale_endpoint_refuses_before_the_sponsor_read() {
            let primary = sponsor_ledger();
            let fixture = Spec::new("mainnet-create-readiness-stale")
                .primary(primary.clone())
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

        /// Signer choice: `--secret-env` on a mainnet profile refuses with
        /// `validation.mainnet_secret_env_refused` before anything else
        /// runs, with the variable set: no request, no keyring
        /// initialization, no seed read, no signer, no pending entry, no
        /// authorization record and no audit row.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_secret_env_refuses_before_any_request() {
            let fixture = Spec::new("mainnet-create-secret-env").build().await;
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
        /// environment, the create is sent once, signed by the agent, so the
        /// seed came from the keyring. The submit call receives the keyring
        /// signer kind, and the run resolves one signer, the mainnet signer,
        /// and runs no environment ceremony.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_mainnet_create_without_a_signer_flag_signs_with_the_keyring() {
            let fixture = Spec::new("mainnet-create-keyring").build().await;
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

        /// Accept: a sponsored create below the threshold needs no witness,
        /// is sent once with the enrolled key's signature, and settles its
        /// authorization and its confirmation entry.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_sponsored_accounts_create() {
            let fixture = Spec::new("mainnet-create-accept").build().await;

            let built_at_ms = stellar_agent_network::clock::now_ms().unwrap() + CLOCK_LEAD_MS;
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(built_at_ms);
            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1);
            fixture.assert_signed_by_agent(&sent[0]);
            crate::common::mainnet_write_fixture::assert_deadline_bound(&sent[0], built_at_ms);
            let data = &run.envelope["data"];
            assert_eq!(data["account_id"], NEW_ACCOUNT, "{}", run.envelope);
            assert_eq!(data["mode"], "sponsored");
            assert_eq!(data["ledger"], 1005);
            assert_eq!(data["cross_check"]["status"], "not_required");
            assert!(data.get("secret_key").is_none_or(Value::is_null));
            assert_eq!(
                fixture.oracle_methods().await,
                ["getLatestLedger", "getLedgers"]
            );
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
        async fn mainnet_time_bounds_sponsored_accounts_create_elapsed_rebuilds_after_consent() {
            let mut fixture = Spec::new("mainnet-create-elapsed").build().await;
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
            let fixture = Spec::new("mainnet-create-noop").noop_engine().build().await;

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

        /// Engine proofs: a signed policy without a `[mainnet]` table refuses
        /// before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_policy_without_the_mainnet_table_refuses() {
            let fixture = Spec::new("mainnet-create-pre-enable")
                .pre_enable()
                .build()
                .await;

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
            let fixture = Spec::new("mainnet-create-unpinned").build().await;
            fixture.unpin_signer();

            let run = run(&fixture, &mainnet_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "auth.enrolled_signer_unpinned")
                .await;
            fixture.assert_no_consent_ceremony();
        }

        /// Enrollment: a sponsor other than the enrolled key refuses with the
        /// identity rule.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_sponsor_other_than_the_enrolled_key_refuses() {
            let fixture = Spec::new("mainnet-create-other-sponsor").build().await;
            let mut args = mainnet_args(&fixture);
            args.sponsor = Some(DESTINATION.to_owned());

            let run = run(&fixture, &args).await;

            assert_refused_before_confirmation(&fixture, &run, "auth.enrolled_identity_unusable")
                .await;
            let message = run.envelope["error"]["message"].as_str().unwrap();
            assert!(message.contains("public_key_mismatch"), "{message}");
            assert!(
                message.contains(&format!(
                    "the enrolled signer is `{}`; pass it as the source with `--sponsor`",
                    fixture.agent.g
                )),
                "must name the enrolled signer address and `--sponsor`: {message}"
            );
            assert!(!message.contains("--repair-identity"), "{message}");
            assert!(!message.contains("bind-signer"), "{message}");
            fixture.assert_no_consent_ceremony();
        }

        /// A Ledger key mismatch names the flag that supplies the account.
        /// Under lazy Ledger acquisition after the claim, the record stays
        /// Claimed with holds kept.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn signer_key_mismatch_names_sponsor() {
            let fixture = Spec::new("mainnet-create-signer-mismatch").build().await;
            let _ledger = crate::common::mainnet_write_fixture::install_mismatched_ledger();
            let mut args = mainnet_args(&fixture);
            args.sign_with_ledger = true;

            let run = run(&fixture, &args).await;

            assert_eq!(run.code(), "auth.signer_key_mismatch", "{}", run.envelope);
            assert_eq!(
                run.envelope["error"]["message"],
                format!(
                    "signing key public key '{DESTINATION}' does not match --sponsor '{}'. \
                     The signature was withheld and nothing was sent.",
                    fixture.agent.g
                )
            );
            let body = fixture.window_body();
            let auths = body["authorizations"].as_array().unwrap();
            assert_eq!(auths.len(), 1, "{body}");
            assert_eq!(auths[0]["state"], "claimed", "{body}");
            assert!(
                !body["holds"].as_array().unwrap().is_empty(),
                "post-claim mismatch must keep holds: {body}"
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// `--generate`: refused on mainnet before the keyring, with no key
        /// in the output.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn generate_is_refused_on_mainnet() {
            let fixture = Spec::new("mainnet-create-generate").build().await;
            let mut args = mainnet_args(&fixture);
            args.new_account = None;
            args.generate = true;

            let run = run(&fixture, &args).await;

            assert_eq!(
                run.code(),
                "accounts.create.generate_refused_on_mainnet",
                "{}",
                run.envelope
            );
            assert!(
                !run.envelope.to_string().contains("secret_key"),
                "{}",
                run.envelope
            );
            assert_eq!(fixture.initializer_calls(), 0);
            assert!(fixture.primary_methods().await.is_empty());
        }

        /// Ledger order: the device is opened after the durable claim and
        /// signs directly without a separate `public_key` call.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_ledger_is_opened_after_the_mint() {
            let fixture = Spec::new("mainnet-create-ledger-order").build().await;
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
            assert_eq!(
                open[0][0].consumer,
                stellar_agent_network::mainnet::MainnetConsumer::CliCreateAccount
            );
            assert!(
                open[0][0].claimed_at_ms.is_some(),
                "Ledger must open after the authorization is durably claimed: {:?}",
                open[0][0]
            );
            assert_eq!(*calls.lock().unwrap(), ["construct", "sign_tx_payload"]);
        }

        /// The margin at which the 2 XLM starting balance alone passes the
        /// reserve and the debit plus any fee crosses it.
        const FEE_CROSSING_MARGIN: i64 = BALANCE - STARTING_BALANCE - RESERVE;

        /// Fee in the policy arguments, mainnet.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_fee_counts_toward_the_reserve_on_mainnet() {
            let fixture = Spec::new("mainnet-create-fee-reserve")
                .rules(vec![create_rule(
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

        /// A matched balance floor reads the sponsoring operating account:
        /// the starting balance and the fee take the observed balance below a
        /// floor at that balance.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_floor_reads_the_observed_account_on_mainnet() {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let fixture = Spec::new("mainnet-create-floor")
                .primary(
                    ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER])
                        .entries_at_readiness_ledger(),
                )
                .rules(vec![create_rule(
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
        async fn the_floor_unread_denial_renders_the_create_policy_envelope_on_mainnet() {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let fixture = Spec::new("mainnet-create-floor-unread-wire")
                .primary(
                    ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER])
                        .entries_at_readiness_ledger(),
                )
                .rules(vec![create_rule("require_approval", &balance_floor(1))])
                .build()
                .await;
            let signs_before =
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
            crate::common::render::take_rendered_for_test();
            let code = run_with_dependencies(
                &mainnet_args(&fixture),
                fixture.loader(),
                fixture.initializer(),
            )
            .await;
            let raw = crate::test_rpc::last_rendered_raw();
            assert_eq!(code, 1, "{raw}");
            assert_eq!(
                crate::test_rpc::normalize_request_id(&raw),
                r#"{"ok":false,"error":{"code":"account.unread","message":"accounts create operation denied by operator policy"},"request_id":"REQUEST_ID"}"#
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
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let fixture = Spec::new("testnet-create-fee-reserve")
                .testnet()
                .primary(ClassicRpc::testnet(&[&agent, DESTINATION, ISSUER]))
                .rules(vec![create_rule(
                    "allow",
                    &minimum_reserve(FEE_CROSSING_MARGIN),
                )])
                .build()
                .await;
            let mut args = mainnet_args(&fixture);
            args.secret_env = Some(AGENT_VAR.to_owned());

            let run = run(&fixture, &args).await;

            assert_eq!(
                run.code(),
                "policy.deny.minimum_reserve_breached",
                "{}",
                run.envelope
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// Mainnet `accounts create` through the shared submission workflow:
        /// a primary `FAILED` the oracle confirms for the requested hash exits
        /// with the oracle's failure after one send and one oracle lookup.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_create_account_failure_the_oracle_confirms_exits_with_its_code() {
            let fixture = Spec::new("mainnet-create-oracle-failed")
                .primary(sponsor_ledger().with_script(|method, _, _| {
                    (method == "getTransaction").then(|| {
                        serde_json::json!({"status": "FAILED", "latestLedger": 1006,
                            "oldestLedger": 1, "resultXdr": "AAAAAAAAAGT////7AAAAAA=="})
                    })
                }))
                .oracle(sponsor_ledger().with_script(|method, _, body| {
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
            assert_eq!(fixture.pending_reservations(), 1, "the reservation stands");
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

        /// Mainnet `accounts create` echoes the run's `business_id` on success.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_create_account_success_echoes_business_id() {
            let fixture = Spec::new("mainnet-create-business-id").build().await;
            let mut args = mainnet_args(&fixture);
            args.business_id = Some("create-mainnet-bid-1".to_owned());

            let run = run(&fixture, &args).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            assert_eq!(
                run.envelope["data"]["business_id"], "create-mainnet-bid-1",
                "{}",
                run.envelope
            );
        }

        /// Mainnet sponsored creation refuses an unsupported endpoint protocol before readiness reads.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_sponsored_create_rejects_unsupported_endpoint_protocol() {
            use std::sync::{
                Arc,
                atomic::{AtomicU32, Ordering},
            };
            let version = Arc::new(AtomicU32::new(30));
            let reported = Arc::clone(&version);
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let fixture = Spec::new("mainnet-create-proto-31")
                .primary(
                    ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]).with_script(
                        move |method, _, _| {
                            (method == "getNetwork").then(|| {
                                serde_json::json!({
                                    "passphrase": stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                                    "protocolVersion": reported.load(Ordering::Relaxed),
                                })
                            })
                        },
                    ),
                )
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

    use stellar_agent_test_support::rejected_value::assert_no_marker;
    #[test]
    fn a_seed_as_new_account_is_not_echoed() {
        let marker = stellar_agent_test_support::rejected_value::seed_marker();
        let args = CreateArgs {
            // Zero-config group: `None` is "no profile named", the path that
            // still synthesizes. `Some("default")` would be an explicitly
            // named profile and would refuse instead.
            profile: None,
            new_account: Some(marker.clone()),
            generate: false,
            starting_balance: None,
            sponsor: None,
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: true,
            network: Some(TargetNetwork::Testnet),
            friendbot_url: DEFAULT_FRIENDBOT_URL.to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
            fee: None,
            business_id: None,
        };
        let result = resolve_new_account(&args);
        assert!(result.is_err(), "invalid G-strkey must return an error");
        let err = result.unwrap_err();
        assert_no_marker(&err, &marker);
        let json = serde_json::to_string(&Envelope::<()>::err(&err)).unwrap();
        assert!(!json.contains(&marker));
        assert!(json.contains("new_account"));
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AddressInvalid { .. })
            ),
            "expected AddressInvalid, got: {err:?}"
        );
    }
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn early_observation_precedes_window_gate() {
        use crate::commands::submission_record::intent_gate_fixture::{IntentGateState, home};
        let (_home, _guard) = home();
        let primary = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(crate::test_rpc::ClassicRpc::testnet(&[SOURCE_G]))
            .mount(&primary)
            .await;
        let name = "intent-create";
        let mut profile = Profile::builder_testnet_named(name, "signer", SOURCE_G, "nonce", name)
            .rpc_url(primary.uri())
            .build();
        let state = IntentGateState::seed(name, &mut profile).await;
        let mut args = minimal_sponsored_args();
        args.profile = Some(name.into());
        args.rpc_url = Some(primary.uri());
        args.fee = Some("100".into());
        for after in [false, false, true] {
            if after {
                state.after_retention();
            }
            let before = state.bytes();
            crate::common::render::take_rendered_for_test();
            assert_eq!(
                run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(())).await,
                1
            );
            assert_eq!(
                crate::test_rpc::last_rendered()["error"]["code"],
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
    async fn create_policy_load_error_renders_code_and_verb() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let primary = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(crate::test_rpc::ClassicRpc::testnet(&[SOURCE_G]))
            .mount(&primary)
            .await;
        let name = "create-load-err";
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
        let mut args = minimal_sponsored_args();
        args.profile = Some(name.into());
        args.rpc_url = Some(primary.uri());
        args.fee = Some("100".into());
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
            message.contains("accounts create") && message.contains("fail closed"),
            "{message}"
        );
    }

    #[test]
    fn default_friendbot_url_matches_network_default() {
        use stellar_agent_core::profile::caip2::Caip2;
        assert_eq!(
            DEFAULT_FRIENDBOT_URL,
            stellar_agent_network::default_friendbot_url(Caip2::Testnet).unwrap()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_friendbot_with_renders_result_propagates_errors_and_refuses_mainnet() {
        use std::sync::Mutex;
        use stellar_agent_core::profile::caip2::{Caip2, TESTNET_PASSPHRASE};

        let expected_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let rpc_url = "https://rpc.testnet.example.invalid";
        let context = NetworkContext::new(Caip2::Testnet, rpc_url.to_owned());
        let args = CreateArgs {
            profile: None,
            new_account: Some(DEST_G.to_owned()),
            generate: false,
            starting_balance: None,
            sponsor: None,
            secret_env: None,
            sign_with_ledger: false,
            account_index: 0,
            fund_with_friendbot: true,
            network: Some(TargetNetwork::Testnet),
            friendbot_url: DEFAULT_FRIENDBOT_URL.to_owned(),
            output: OutputFormat::Json,
            timeout_seconds: None,
            rpc_url: Some(rpc_url.to_owned()),
            fee: None,
            business_id: Some("create-friendbot-bid-1".to_owned()),
        };

        let recorded: Mutex<Vec<(String, String, String, String)>> = Mutex::new(Vec::new());
        let fixture: FriendbotResult = serde_json::from_value(serde_json::json!({
            "tx_hash": expected_hash,
            "account_id": DEST_G,
            "friendbot_url_used": DEFAULT_FRIENDBOT_URL,
            "funding_confirmed_after_ms": 12,
        }))
        .expect("FriendbotResult fixture");

        crate::common::render::take_rendered_for_test();
        let exit = run_friendbot_with(&context, &args, async |url, account, passphrase, rpc| {
            recorded.lock().unwrap().push((
                url.to_owned(),
                account.to_owned(),
                passphrase.to_owned(),
                rpc.to_owned(),
            ));
            Ok(fixture)
        })
        .await;
        assert_eq!(exit, 0);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        assert_eq!(rendered[0]["ok"], true);
        assert_eq!(rendered[0]["data"]["mode"], "friendbot");
        assert_eq!(rendered[0]["data"]["tx_hash"], expected_hash);
        assert_eq!(
            rendered[0]["data"]["friendbot_url_used"],
            DEFAULT_FRIENDBOT_URL
        );
        assert_eq!(rendered[0]["data"]["business_id"], "create-friendbot-bid-1");
        let calls = recorded.into_inner().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0],
            (
                DEFAULT_FRIENDBOT_URL.to_owned(),
                DEST_G.to_owned(),
                TESTNET_PASSPHRASE.to_owned(),
                rpc_url.to_owned(),
            )
        );

        crate::common::render::take_rendered_for_test();
        let err_exit = run_friendbot_with(&context, &args, async |_, _, _, _| {
            Err(WalletError::Network(NetworkError::RpcUnreachable {
                url: "the friendbot endpoint".to_owned(),
                reason: "the friendbot URL must use HTTPS".to_owned(),
            }))
        })
        .await;
        assert_eq!(err_exit, 1);
        let err_rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(err_rendered.len(), 1, "{err_rendered:?}");
        assert_eq!(err_rendered[0]["ok"], false);
        assert_eq!(err_rendered[0]["error"]["code"], "network.rpc_unreachable");

        let mainnet_context =
            NetworkContext::new(Caip2::Mainnet, "https://rpc.mainnet.example.invalid".into());
        let mainnet_called = Mutex::new(false);
        crate::common::render::take_rendered_for_test();
        let mainnet_exit = run_friendbot_with(&mainnet_context, &args, async |_, _, _, _| {
            *mainnet_called.lock().unwrap() = true;
            Err(WalletError::Network(
                NetworkError::FriendbotMainnetForbidden,
            ))
        })
        .await;
        assert_eq!(mainnet_exit, 1);
        assert!(!*mainnet_called.lock().unwrap());
        let mainnet_rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(mainnet_rendered.len(), 1, "{mainnet_rendered:?}");
        assert_eq!(
            mainnet_rendered[0]["error"]["code"],
            "network.friendbot_mainnet_forbidden"
        );
    }

    /// Two `--generate` calls give different accounts, and neither is the
    /// account of the all-zero seed. This detects an omitted RNG fill.
    #[test]
    fn generate_draws_a_fresh_random_seed() {
        let args = try_parse_create(&["create", "--generate", "--fund-with-friendbot"]).unwrap();
        let zero_seed_g = format!(
            "{}",
            stellar_strkey::ed25519::PublicKey(
                ed25519_dalek::SigningKey::from_bytes(&[0u8; 32])
                    .verifying_key()
                    .to_bytes(),
            )
        );
        let first = resolve_new_account(&args).unwrap();
        let second = resolve_new_account(&args).unwrap();
        assert!(first.secret.is_some() && second.secret.is_some());
        assert_ne!(
            first.g_strkey, second.g_strkey,
            "two generated accounts must differ"
        );
        assert_ne!(
            first.g_strkey, zero_seed_g,
            "first account must not use the zero seed"
        );
        assert_ne!(
            second.g_strkey, zero_seed_g,
            "second account must not use the zero seed"
        );
    }

    /// The `Debug` output of a `NewAccount` never contains the secret.
    #[test]
    fn new_account_debug_redacts_the_secret() {
        let account = NewAccount {
            g_strkey: SOURCE_G.to_owned(),
            secret: Some(Zeroizing::new("sentinel".to_owned())),
        };
        let rendered = format!("{account:?}");
        assert!(!rendered.contains("sentinel"), "{rendered}");
        assert_eq!(
            rendered,
            format!("NewAccount {{ g_strkey: \"{SOURCE_G}\", secret: Some(\"[REDACTED]\") }}")
        );
    }

    /// A `NewAccount` without a secret prints `secret: None`.
    #[test]
    fn new_account_debug_prints_none_without_a_secret() {
        let account = NewAccount {
            g_strkey: SOURCE_G.to_owned(),
            secret: None,
        };
        assert_eq!(
            format!("{account:?}"),
            format!("NewAccount {{ g_strkey: \"{SOURCE_G}\", secret: None }}")
        );
    }

    /// Protected sponsored creation rejects unsupported protocol versions before readiness reads.
    #[tokio::test]
    #[serial_test::serial]
    async fn protected_accounts_create_rejects_unsupported_endpoint_protocol() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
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
            let mut builder = Profile::builder_testnet_named("create-probe", "s", "a", "n", "a")
                .rpc_url("https://rpc.example")
                .with_noop_engine();
            if protected {
                builder = builder
                    .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent);
            }
            let profile = builder.build();
            let context = NetworkContext::from_profile(&profile)
                .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
            let mut args = minimal_sponsored_args();
            args.sponsor = Some(SOURCE_G.into());
            args.new_account = Some(DEST_G.into());
            crate::common::render::take_rendered_for_test();
            let exit = run_sponsored(
                &context,
                &args,
                &ResolvedProfileName::from_flag("create-probe"),
                &profile,
                ProfileOrigin::Persisted,
                || Ok(()),
            )
            .await;
            assert_eq!(exit, 1);
            let methods = crate::test_rpc::methods(&rpc).await;
            if protected && version == 31 {
                assert_eq!(
                    crate::test_rpc::last_rendered()["error"]["code"],
                    "network.unsupported_protocol_version"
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
            let rpc = MockServer::start().await;
            let profile = Profile::builder_mainnet_named(
                "create-mainnet-off",
                "https://rpc.example",
                "s",
                "a",
                "n",
                "a",
            )
            .build();
            let mut args = minimal_sponsored_args();
            args.profile = Some("create-mainnet-off".into());
            args.network = None;
            args.rpc_url = None;
            crate::common::render::take_rendered_for_test();
            let exit = run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(())).await;
            assert_eq!(exit, 1);
            assert_eq!(
                crate::test_rpc::last_rendered()["error"]["code"],
                "network.mainnet_write_forbidden"
            );
            assert!(rpc.received_requests().await.unwrap().is_empty());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn classic_floor_refusals_preserve_effect_boundary() {
        use crate::test_rpc::EnvSigner;
        use crate::test_rpc::classic_floor_fixture::{CliFloorFixture, FloorCase};

        let sponsor = EnvSigner::new([0x9c; 32], "CLI_FLOOR_CREATE_EFFECT_SK");
        for case in FloorCase::ALL {
            let name = format!("cli-floor-create-{}", case.label());
            let f = CliFloorFixture::new(name.clone(), &sponsor.g, &[], vec![], case, None).await;
            let mut args = minimal_sponsored_args();
            args.profile = Some(name);
            args.network = None;
            args.rpc_url = None;
            args.sponsor = Some(sponsor.g.clone());
            args.secret_env = Some(sponsor.var.to_owned());
            args.starting_balance = Some("1 XLM".to_owned());
            args.fee = Some("100".to_owned());

            let before = f.snapshot().await;
            crate::common::render::take_rendered_for_test();
            let rc = run_with_dependencies(&args, |_| Ok(f.profile.clone()), || Ok(())).await;
            let rendered = crate::test_rpc::last_rendered();

            f.assert_zero_effects(&before).await;
            assert_eq!(rc, 1, "{case:?}: {rendered}");
            assert_eq!(
                rendered["error"]["code"],
                case.expected_code(),
                "{case:?}: {rendered}"
            );
        }
    }
}
