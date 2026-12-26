//! `stellar-agent accounts create` subcommand: account creation.
//!
//! Creates or funds a Stellar account on-chain in one of two mutually-exclusive
//! modes:
//!
//! ## Mode A: sponsored `CreateAccount`
//!
//! Required flags: `--sponsor <G-strkey>` and `--starting-balance <amount>`.
//! On standard testnet a signer source (`--secret-env <VAR>` or
//! `--sign-with-ledger`) is required. Protected profiles refuse
//! `--secret-env` before identity preflight, and sign with the enrolled seed
//! in the keyring when no signer flag is given. They also require
//! `--business-id`. A retry with the same id resumes an operation that can
//! still go on, or returns its stored state.
//!
//! The new account public key is supplied as a positional `<new-G-strkey>`
//! argument OR generated in-process with `--generate`. The sponsor's public
//! key must match the signer-derived public key (same guard as the `pay`
//! command). The creation runs through the payment workflow of
//! `stellar_agent_network::payment`, which `pay` shares. The starting balance
//! is at least two base reserves, and the sponsor must be able to spend it and
//! the fee above its own reserve.
//!
//! On a mainnet profile a build without the `mainnet-write` feature refuses
//! with `network.mainnet_write_forbidden`. A protected profile refuses
//! `--generate` with `accounts.create.generate_refused_on_protected`. The run
//! takes the stored profile of an explicit `--profile` selection, a verified
//! signed policy with a `[protections]` or `[mainnet]` table and its
//! enablement, the enrolled sponsor signer, and the independent witness the
//! effective witness rule requires. Under `allow` the run signs with policy
//! authority and no passkey ceremony. An `approval_above` escalation or a
//! `require_approval` rule runs the passkey ceremony, which records consent
//! from an approval credential in the signed policy. The seed is read and the
//! Ledger opened only after the wallet claims the authorization.
//!
//! ## Mode B: Friendbot
//!
//! Required flag: `--fund-with-friendbot`. The account public key is
//! supplied as a positional argument or generated with `--generate`.
//! Friendbot creates a missing account and pays an existing account whose
//! balance is below the Friendbot starting balance. At or above the Friendbot
//! starting balance, it refuses funding.
//! `--friendbot-url` is checked against the Friendbot host allow-list inside
//! `fund_with_friendbot` before any network request.
//! A protected testnet profile refuses with
//! `profile.protected_writes_unavailable` before any HTTP call or key.
//! Structurally refused on mainnet at two layers:
//!
//! 1. Profile chain: a mainnet profile returns
//!    `network.friendbot_mainnet_forbidden` before any HTTP call. A
//!    `--network` flag that differs from the profile's chain refuses
//!    separately with `profile.network_flag_mismatch`.
//! 2. Network layer: `fund_with_friendbot` rejects mainnet passphrases and
//!    refuses URLs outside the Friendbot allow-list.
//!
//! ## Keypair generation (`--generate`)
//!
//! When `--generate` is present, a fresh ed25519 keypair is generated
//! in-process: `OsRng` fills a 32-byte seed held in `Zeroizing`, and
//! `SigningKey::from_bytes` builds the key from it. The output envelope
//! carries the G-strkey (public) in `data.account_id` and the S-strkey
//! (secret) in `data.secret_key`. A failure after the send or the Friendbot
//! request can leave a created account, so its envelope carries both in
//! `error.details`; an earlier failure carries neither. An interrupted run and
//! a stdout that cannot be written still lose the key. The S-strkey is NEVER
//! emitted in table-mode output or in any `tracing` event, so `--generate` with
//! `--output table` refuses with `accounts.create.generate_requires_json`
//! before the profile is loaded.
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
//! After the `--generate` output check the profile is resolved. Sponsored mode
//! then validates `--starting-balance`, `--sponsor` and the new account's public
//! key before the keyring and any network request. A protected profile then
//! refuses the `Noop` engine; a standard profile initialises the platform keyring
//! store under either engine. The sponsored `CreateAccount` is then evaluated
//! against the operator-signed `PolicyEngineV1` (V1 profiles) or the permissive
//! `NoopPolicyEngine` (`Noop` profiles), mirroring the `stellar_create_account`
//! MCP tool's dispatch gate. When NO profile was
//! named and no persisted `default.toml` file exists, an in-memory
//! `Noop`-engine testnet profile is synthesized (tagged
//! [`crate::common::profile_access::ProfileOrigin::Synthesized`]) so
//! sponsored mode keeps working without an authored profile file; a profile
//! the operator NAMED (through `--profile` or `STELLAR_AGENT_PROFILE`) but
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
//! Before the workflow touches the signer or submits, it resolves the audit
//! writer via
//! [`stellar_agent_network::audit_acquisition::for_origin`].
//! For a persisted `<name>.toml` profile this fails closed with
//! `audit.chain_key_unavailable` if the profile's audit chain-root HMAC key
//! is not acquirable. `stellar-agent profile init` creates the key. For the
//! synthesized zero-config profile the pre-flight stays fail-open (warn-only,
//! no refusal). Friendbot mode signs nothing and emits no audit row, so it is
//! exempt (same rationale as the policy gate above). Where a writer was
//! acquired, the submission recorder reuses it (not re-acquired) for the
//! `value_action_pending` row it writes before the send.
//!
//! # Endpoint identity (sponsored mode)
//!
//! Sponsored mode builds one client and asks the endpoint which network it
//! serves before the sponsor read. On a protected profile the reconcile and the
//! business id lookup precede that read. The read feeds the witness and the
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

use std::{cell::Cell, ops::ControlFlow};

use clap::{ArgGroup, Args};
use rand_core::OsRng;
use stellar_agent_core::StellarAmount;
use stellar_agent_core::classic_address::require_account_id;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{NetworkError, ValidationError, WalletError, details_object};
use stellar_agent_core::profile::protections::refuse_unsupported_write;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::cross_check::{CrossCheckOutcome, CrossCheckView};
use stellar_agent_network::payment::{Creation, PaymentError, Request};
use stellar_agent_network::{
    FriendbotError, FriendbotResult, NetworkContext, fund_with_friendbot,
    init_platform_keyring_store,
};
use zeroize::Zeroizing;

use crate::commands::pay::{PaymentFlags, payment_error, run_payment};
use crate::commands::submission_record::status_command;
use crate::common::business_entry::{entry_business_id, print_replay};
use crate::common::help;
use crate::common::network::{
    EndpointFlags, EndpointUrlFlag, TargetNetwork, network_context_for_command,
};
use crate::common::profile_access::{
    ProfileOrigin, injected_profile_load, load_profile_or_synthesize_testnet_with,
};
use crate::common::protected_write::mainnet_write_build_refusal;
use crate::common::render::{print_error, print_success, push_sentence, render_json};
use crate::common::{ResolvedProfileName, resolve_profile_name};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// Default Friendbot URL for testnet (SDF operated).
const DEFAULT_FRIENDBOT_URL: &str = "https://friendbot.stellar.org";

// ─────────────────────────────────────────────────────────────────────────────
// CreateMode: typed mode discriminant
// ─────────────────────────────────────────────────────────────────────────────

/// Discriminant for the account-creation mode used in [`CreateAccountResult`].
///
/// Serialises to `"sponsored"` / `"friendbot"` (lowercase). Round-trip tests
/// verify the serialised form.
///
/// `render_table` matches every variant without a `_` arm, so a new variant
/// needs its own table rendering.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum CreateMode {
    /// Account created via a sponsored `CreateAccount` operation.
    Sponsored,
    /// Account funded via the Stellar Friendbot HTTP endpoint.
    Friendbot,
}

// ─────────────────────────────────────────────────────────────────────────────
// CreateAccountResult: the structured success payload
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
struct CreateAccountResult {
    /// The new account's G-strkey.
    account_id: String,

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
    /// heap allocations (this field, the serialized JSON, its escaped copy,
    /// the stdout buffer). Operational consequences:
    ///
    /// - **Terminal scrollback** retains the S-strkey until cleared.
    /// - **Log aggregators** that ingest stdout keep the secret indefinitely.
    /// - **Core dumps** may capture the serialisation buffers verbatim.
    ///
    /// Recommended capture pattern: pipe the JSON output directly to a
    /// restrictive-permission file or a secret-manager CLI, never interactively.
    /// For example, `umask 077 && stellar-agent accounts create --generate ... >
    /// secret.json` places the output in a file the caller's umask restricts.
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_key: Option<String>,

    /// Which mode produced this result.
    mode: CreateMode,

    /// Transaction hash (64-character hex), present after sponsored
    /// submission or from the Friendbot response.
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_hash: Option<String>,

    /// Confirmed ledger sequence number (sponsored mode only).
    #[serde(skip_serializing_if = "Option::is_none")]
    ledger: Option<u32>,

    /// The Friendbot endpoint URL that was called (friendbot mode only).
    #[serde(skip_serializing_if = "Option::is_none")]
    friendbot_url_used: Option<String>,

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
    selected_fee_per_op_stroops: Option<u32>,

    /// Fee selection source for sponsored mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    selected_fee_percentile: Option<String>,

    /// Transaction-specific cross-check outcome for sponsored creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cross_check: Option<CrossCheckView>,

    /// The business id the run named. Absent when the run named none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    business_id: Option<String>,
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
#[command(
    after_help = "Example:\n  stellar-agent accounts create GNEW --sponsor GSPONSOR --starting-balance \"5 XLM\" --secret-env SPONSOR_KEY"
)]
pub struct CreateArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE_OR_TESTNET)]
    pub(super) profile: Option<String>,

    /// G address of the new account.
    #[arg(value_name = "NEW_G_STRKEY", group = "account_group")]
    new_account: Option<String>,

    /// Make a new key; standard testnet only. Its secret key appears only once, in the JSON
    /// output: store it. `--output table` is refused.
    #[arg(long, group = "account_group")]
    generate: bool,

    /// First balance with its unit, for example `"5 XLM"`; at least 1 XLM. Required with
    /// `--sponsor`.
    #[arg(long, value_name = "AMOUNT")]
    pub starting_balance: Option<String>,

    /// G address of the account that pays.
    #[arg(long, value_name = "G_STRKEY", group = "mode_group")]
    sponsor: Option<String>,

    #[arg(long, value_name = "VAR", group = "signer_group", help = help::SECRET_ENV)]
    pub secret_env: Option<String>,

    #[arg(long, group = "signer_group", help = help::SIGN_WITH_LEDGER)]
    sign_with_ledger: bool,

    #[arg(long, default_value_t = 0_u32, value_name = "INDEX", help = help::LEDGER_ACCOUNT_INDEX)]
    account_index: u32,

    /// Let Friendbot fund the account; standard testnet only.
    #[arg(long, group = "mode_group")]
    fund_with_friendbot: bool,

    #[arg(long, value_name = "NETWORK", help = help::NETWORK)]
    network: Option<TargetNetwork>,

    /// Address of a known Friendbot.
    #[arg(
        long,
        default_value = DEFAULT_FRIENDBOT_URL,
        value_name = "URL"
    )]
    friendbot_url: String,

    #[arg(long, value_name = "STROOPS|auto[:pNN]", help = help::FEE)]
    pub fee: Option<String>,

    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    pub output: OutputFormat,

    #[arg(long, value_name = "SECONDS", help = help::TIMEOUT)]
    timeout_seconds: Option<u64>,

    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag, help = help::RPC_URL)]
    rpc_url: Option<String>,
    #[arg(long = "business-id", value_name = "ID", help = help::BUSINESS_ID)]
    pub business_id: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// run: main dispatch
// ─────────────────────────────────────────────────────────────────────────────

/// Runs the `accounts create` subcommand.
///
/// Dispatches to sponsored mode or Friendbot mode based on the provided flags,
/// then renders the result per `args.output`.
///
/// Returns an exit code: `0` on success, `1` on any error.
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
/// policy gate's owner-key read without touching the OS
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
    if args.generate && args.output == OutputFormat::Table {
        print_error(
            &Envelope::<()>::err_raw(
                "accounts.create.generate_requires_json",
                "the secret key of the new account is printed only as JSON; omit --output table",
            ),
            args.output,
        );
        return 1;
    }
    let resolved = resolve_profile_name(args.profile.as_deref());
    let (profile, origin) = match load_profile_or_synthesize_testnet_with(&resolved, load_profile) {
        Ok(loaded) => loaded,
        Err(e) => {
            print_error(&Envelope::<()>::err_raw(e.code(), e.message()), args.output);
            return 1;
        }
    };
    let structural_refusal = if profile.chain_id.is_mainnet() && args.fund_with_friendbot {
        Some(WalletError::Network(
            NetworkError::FriendbotMainnetForbidden,
        ))
    } else {
        mainnet_write_build_refusal(profile.chain_id)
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
        stellar_agent_core::profile::halt::ensure_write_admitted(&profile, &resolved.name)
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    tracing::debug!(profile = %resolved.name, profile_source = resolved.source.as_str(), "accounts create: profile resolved");
    // On standard testnet a supplied business id is validated and echoed, and
    // no record exists.
    if !profile.protection_requirements().is_protected()
        && let Err(e) = entry_business_id(&profile, args.business_id.as_deref())
    {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
    // clap's `mode_group` names exactly one of `--sponsor` and
    // `--fund-with-friendbot`, so a run without a sponsor is a Friendbot run.
    match args.sponsor.as_deref() {
        None => run_friendbot(&context, args, &profile, &resolved).await,
        Some(sponsor) => {
            run_admitted(
                args,
                sponsor,
                &resolved,
                &profile,
                origin,
                &context,
                init_keyring,
            )
            .await
        }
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
#[derive(Default)]
struct NewAccount {
    /// G-strkey of the new account.
    g_strkey: String,
    /// S-strkey, present only when generated in-process.
    ///
    /// Captured by the caller; never logged.
    secret: Option<Zeroizing<String>>,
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
/// Parses and validates the positional G-strkey. Without one, clap's
/// `account_group` has required `--generate`, and a fresh ed25519 keypair is
/// generated using `OsRng`.
///
/// # Errors
///
/// Returns [`WalletError::Validation`] wrapping [`ValidationError::AddressInvalid`]
/// if the positional argument is not a valid G-strkey.
fn resolve_new_account(args: &CreateArgs) -> Result<NewAccount, WalletError> {
    if let Some(addr) = args.new_account.as_deref() {
        // Positional arg: the created account is an AccountId, so it must be
        // a plain G-strkey and an M input refuses with that reason.
        require_account_id(addr, "new_account").map_err(WalletError::Validation)?;

        return Ok(NewAccount {
            g_strkey: addr.to_owned(),
            secret: None,
        });
    }
    // Generate a fresh ed25519 keypair in-process.
    // `SigningKey` is `ZeroizeOnDrop` via ed25519-dalek's `zeroize` feature.
    let mut generated_seed = Zeroizing::new([0u8; 32]);
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut *generated_seed);
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&generated_seed);
    let verifying_key = signing_key.verifying_key();

    let g_strkey = stellar_strkey::ed25519::PublicKey(verifying_key.to_bytes())
        .to_string()
        .to_string();

    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(signing_key.to_bytes());
    let mut private_key = stellar_strkey::ed25519::PrivateKey(*seed);
    let mut encoded = Zeroizing::new(Default::default());
    private_key.as_unredacted().write_string(&mut encoded);
    let mut s_strkey = Zeroizing::new(String::with_capacity(encoded.len()));
    s_strkey.push_str(&encoded);
    zeroize::Zeroize::zeroize(&mut private_key.0);
    // signing_key drops here via ZeroizeOnDrop.
    drop(signing_key);

    Ok(NewAccount {
        g_strkey,
        secret: Some(s_strkey),
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Friendbot mode
// ─────────────────────────────────────────────────────────────────────────────

/// Friendbot serves no profile with mainnet protections.
async fn run_friendbot(
    context: &NetworkContext,
    args: &CreateArgs,
    profile: &Profile,
    resolved: &ResolvedProfileName,
) -> i32 {
    if let Err(e) = refuse_unsupported_write(&resolved.name, profile.protection_requirements()) {
        print_error(&Envelope::<()>::err(&e), args.output);
        return 1;
    }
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
            resolved,
            stellar_agent_network::friendbot::fund_with_friendbot_allowing_loopback,
        )
        .await;
    }
    run_friendbot_with(context, args, resolved, fund_with_friendbot).await
}

async fn run_friendbot_with<F>(
    context: &NetworkContext,
    args: &CreateArgs,
    resolved: &ResolvedProfileName,
    fund: F,
) -> i32
where
    F: AsyncFnOnce(&str, &str, &str, &str) -> Result<FriendbotResult, FriendbotError>,
{
    // No operator-policy gate here: Friendbot mode funds the account from
    // the external testnet faucet and debits no wallet-held funds, so there is
    // no value-moving leg for the policy engine to evaluate.
    // `run_with_dependencies` refuses a mainnet profile before this point.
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
            print_success(&mut std::io::stdout(), result, args.output, render_table)
        }
        Err(FriendbotError {
            error,
            request_sent,
        }) => {
            let envelope = Envelope::<()>::err(&error);
            if request_sent {
                print_unsettled_failure(envelope, &new_account, resolved, args.output)
            } else {
                print_error(&envelope, args.output);
                1
            }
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

impl CreateArgs {
    fn flags<'a>(&'a self, sponsor: &'a str) -> PaymentFlags<'a> {
        PaymentFlags {
            source: Some(sponsor),
            source_flag: "--sponsor",
            sign_with_ledger: self.sign_with_ledger,
            secret_env: self.secret_env.as_deref(),
            account_index: self.account_index,
            network: self.network,
            rpc_url: self.rpc_url.is_some(),
            timeout_seconds: self.timeout_seconds,
            use_oz_relayer: false,
        }
    }

    /// Refuses `--generate` on a protected profile, and leaves the resolved
    /// new account in `made`.
    fn creation<'a>(
        &'a self,
        sponsor: &'a str,
        profile: &'a Profile,
        made: &'a Cell<NewAccount>,
    ) -> Creation<'a> {
        let malformed = |field: &'static str| {
            Envelope::err(&WalletError::Validation(ValidationError::AmountMalformed {
                field: field.into(),
            }))
        };
        Creation {
            business_id: self.business_id.as_deref(),
            source: sponsor,
            fee: self.fee.as_deref(),
            balance: Box::new(move || {
                if self.generate && profile.protection_requirements().is_protected() {
                    return Err(Envelope::err_raw(
                        "accounts.create.generate_refused_on_protected",
                        "accounts create --generate is refused on a profile with mainnet \
                         protections; pass the new account's public key (a G-strkey) as the \
                         positional argument",
                    ));
                }
                let balance = self
                    .starting_balance
                    .as_deref()
                    .ok_or_else(|| malformed("--starting-balance (required for sponsored mode)"))?;
                StellarAmount::parse_with_unit(balance).map_err(|_| malformed("--starting-balance"))
            }),
            account: Box::new(|| {
                let account = resolve_new_account(self).map_err(|e| Envelope::err(&e))?;
                let g_strkey = account.g_strkey.clone();
                made.set(account);
                Ok(g_strkey)
            }),
        }
    }
}

/// Runs sponsored mode through the payment workflow and prints its result.
///
/// The caller must enforce the halt marker, the mainnet refusal in builds without `mainnet-write` and endpoint
/// flag validation before dispatch.
pub(crate) async fn run_admitted(
    args: &CreateArgs,
    sponsor: &str,
    resolved: &ResolvedProfileName,
    profile: &Profile,
    origin: ProfileOrigin,
    context: &NetworkContext,
    init_keyring: impl Fn() -> Result<(), WalletError>,
) -> i32 {
    let made = Cell::default();
    let outcome = run_payment(
        &args.flags(sponsor),
        Request::Create(&args.creation(sponsor, profile, &made)),
        resolved,
        profile,
        origin,
        context,
        init_keyring,
    )
    .await;
    match outcome {
        Ok(ControlFlow::Break(view)) => print_replay(&view, args.output),
        Ok(ControlFlow::Continue(created)) => {
            let account = made.take();
            let (fee_per_op, fee_percentile) = created
                .fee
                .map(|fee| (fee.per_op_stroops, fee.selected_fee_percentile))
                .unzip();
            let (tx_hash, ledger) = created
                .submitted
                .map(|sent| (sent.tx_hash, sent.ledger))
                .unzip();
            let result = CreateAccountResult {
                account_id: account.g_strkey,
                secret_key: account.secret.map(|secret| secret.as_str().to_owned()),
                mode: CreateMode::Sponsored,
                tx_hash,
                ledger,
                friendbot_url_used: None,
                selected_fee_per_op_stroops: fee_per_op,
                selected_fee_percentile: fee_percentile,
                cross_check: created.cross_check.as_ref().map(CrossCheckOutcome::view),
                business_id: args.business_id.clone(),
            };
            print_success(&mut std::io::stdout(), result, args.output, render_table)
        }
        Err(error) => {
            // From the send on, every failure names the signed envelope. A
            // refusal or a FAILED report is one endpoint's word, so it counts
            // as unsettled too.
            let sent = matches!(
                &error,
                PaymentError::Submission(e, _)
                    if e.signed_request().is_some_and(|request| request.envelope_hash.is_some())
            );
            let envelope = payment_error(error, "accounts create");
            if sent {
                print_unsettled_failure(envelope, &made.take(), resolved, args.output)
            } else {
                print_error(&envelope, args.output);
                1
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Output helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Renders a result as its `--output table` lines, with the transaction hash
/// as first-8-last-8. The secret key is never among them.
fn render_table(result: &CreateAccountResult) -> std::io::Result<String> {
    let hash = result
        .tx_hash
        .as_deref()
        .map(stellar_agent_network::submit::redact_tx_hash)
        .unwrap_or_default();
    let mut lines = match result.mode {
        CreateMode::Sponsored => vec![
            format!(
                "Account created (sponsored): {}  tx_hash {hash}  ledger {}",
                result.account_id,
                result.ledger.unwrap_or_default()
            ),
            crate::render::table::render_selected_fee_line(
                result.selected_fee_per_op_stroops,
                result.selected_fee_percentile.as_deref(),
            ),
        ],
        CreateMode::Friendbot => vec![format!(
            "Account created (friendbot): {}  tx_hash {hash}",
            result.account_id
        )],
    };
    if let Some(cross_check) = &result.cross_check {
        lines.push(cross_check.text_line());
    }
    if let Some(business_id) = &result.business_id {
        lines.push(format!("business_id {business_id}"));
    }
    Ok(lines.join("\n"))
}

/// Prints the failure `envelope` of a run that asked for the account to be
/// created, and returns the exit code `1`.
///
/// The request can still take effect, so a key that `--generate` made goes
/// out with the failure, in `error.details`, and the message says to store
/// it. The key is added to a serialized copy: [`Envelope`] derives `Debug`,
/// so the key never enters one. No event may carry that copy.
fn print_unsettled_failure(
    mut envelope: Envelope<()>,
    account: &NewAccount,
    resolved: &ResolvedProfileName,
    output: OutputFormat,
) -> i32 {
    let (Some(secret), Some(error)) = (&account.secret, envelope.error.as_mut()) else {
        print_error(&envelope, output);
        return 1;
    };
    let details = details_object(error.details.take());
    let next = match details.get("tx_hash").and_then(serde_json::Value::as_str) {
        Some(hash) => format!("run `{}`", status_command(resolved, hash)),
        None => "check the transaction or the account".to_owned(),
    };
    push_sentence(
        &mut error.message,
        &format!(
            "The transaction can still take effect. Store `error.details.secret_key` now, then \
             {next}. A new run creates another key."
        ),
    );
    error.details = Some(details.into());
    let mut failure = serde_json::json!(envelope);
    let details = &mut failure["error"]["details"];
    details["account_id"] = account.g_strkey.as_str().into();
    details["secret_key"] = secret.as_str().into();
    // `--generate` refuses table output, so a run with a key prints JSON.
    render_json(&failure);
    1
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
                    "missing" if stage == 0 => "validation.profile_not_found",
                    "disk-protected" => "profile.protections_enablement_invalid",
                    "downgraded" if stage == 0 => "validation.config_invalid",
                    _ => "profile.protected_writes_unavailable",
                };
                assert_eq!(
                    result["error"]["code"], expected,
                    "{state} stage {stage}: {result}"
                );
                assert_eq!(init.get(), 0);
                for path in [
                    "policies",
                    "policy",
                    "approvals",
                    "operations",
                    "headless-keyring",
                ] {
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

    use stellar_agent_core::error::AuthError;
    use stellar_agent_core::profile::schema::PolicyEngineKind;
    use stellar_agent_network::signing::envelope_signing::attach_signature;

    use super::*;
    use crate::commands::pay::{payment_signer, tests::fee_stats_result};
    use crate::common::signer_ceremony::test_fixtures::{
        EnrolledPin, assert_enrolled_mainnet_signing_outcome, enrolled_mainnet_profile,
        enrolled_test_g,
    };
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

    const SOURCE_G: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
    const DEST_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

    // ── Clap mutex tests ─────────────────────────────────────────────────────

    /// Parses `CreateArgs` from a vec of string slices via the Command interface.
    pub(crate) fn try_parse_create(args: &[&str]) -> Result<CreateArgs, clap::Error> {
        use clap::Parser;

        #[derive(Debug, clap::Parser)]
        struct TestCreate {
            #[command(flatten)]
            args: CreateArgs,
        }

        TestCreate::try_parse_from(args).map(|t| t.args)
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
        assert_eq!(parsed.timeout_seconds, None);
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
            rendered[0]["error"]["code"], "profile.protected_requires_explicit_profile",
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
                    payment_signer(
                        &args.flags(source),
                        profile,
                        "enrolled",
                        "create-account-commit",
                    )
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

    /// `--generate` with table output would lose the secret key, so both modes
    /// refuse it before the profile, the key store and any request.
    #[tokio::test]
    #[serial_test::serial]
    async fn generate_with_table_output_refuses_before_any_effect() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        for friendbot in [false, true] {
            let mut args = minimal_sponsored_args();
            args.new_account = None;
            args.generate = true;
            args.output = OutputFormat::Table;
            args.rpc_url = Some(fixture.rpc.https_uri());
            args.friendbot_url = fixture.rpc.https_uri();
            if friendbot {
                args.sponsor = None;
                args.starting_balance = None;
                args.fund_with_friendbot = true;
            }
            crate::common::render::take_rendered_raw_for_test();
            let exit = run_with_dependencies(
                &args,
                |_| panic!("the profile is not loaded"),
                || panic!("the key store is not opened"),
            )
            .await;
            assert_eq!(exit, 1);
            assert_eq!(
                crate::common::render::take_rendered_raw_for_test(),
                [
                    "Error: accounts.create.generate_requires_json — the secret key of the new \
                     account is printed only as JSON; omit --output table"
                ]
            );
            assert_eq!(fixture.rpc.accepted().unwrap(), 0);
        }
    }

    // ── keyring store initialisation ordering ────────────────────────────────

    /// The platform keyring store must be initialised before the V1 policy
    /// gate's owner-key read (`load_policy_engine`), on the sponsored
    /// path. Both dependencies are injected, so no OS
    /// keychain or on-disk profile is touched and no process-global keyring
    /// store is registered. The halt check before the keyring initialiser
    /// reads the marker under the data root, so the test redirects the data
    /// root to a temporary directory and clears the profile variable; both
    /// are process-global, hence `#[serial]`. The injected initialiser returns
    /// an error so the run bails at that step, before any RPC call, proving the
    /// initialisation happens ahead of any network build.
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
    /// initialiser IS invoked: the origin-aware audit pre-flight
    /// (`stellar_agent_network::audit_acquisition::for_origin`) reads the profile's audit
    /// chain-root HMAC key from the platform keyring regardless of the policy
    /// engine, so sponsored mode registers the store unconditionally. The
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
    /// the workflow asks for the signer), a DIFFERENT, later
    /// error than the injected keyring-init failure
    /// (`AuthError::KeyringNotFound`). The `received_requests` assertion
    /// shows the run passed the keyring-init step: a fatal failure there
    /// exits before the mock server records a request, which would break the
    /// zero-config quickstart on any host without a platform keyring (e.g. a
    /// container without a Secret Service).
    #[tokio::test]
    #[serial_test::serial]
    async fn run_synthesized_profile_tolerates_keyring_init_failure() {
        // The synthesized profile is named by the RESOLVED name, which with no
        // flag and no variable is the literal `default`, so its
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

        let server = crate::test_rpc::ClassicRpc::testnet(&[SOURCE_G])
            .serve()
            .await;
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

    /// Signs a creation by `sponsor` with the Ledger enrolled for `profile`.
    async fn signed_for_sponsor(profile: &Profile, sponsor: &str) -> Result<String, WalletError> {
        let passphrase = NetworkContext::from_profile(profile).network_passphrase();
        let mut builder = stellar_agent_network::ClassicOpBuilder::new(sponsor, 0, passphrase, 100);
        builder.create_account(DEST_G, StellarAmount::from_stroops(10_000_000))?;
        let unsigned = builder.build()?;
        let mut args = minimal_sponsored_args();
        args.sign_with_ledger = true;
        let flags = args.flags(sponsor);
        let (signer, _) =
            payment_signer(&flags, profile, "enrolled", "create-account-commit").await?;
        attach_signature(&unsigned, signer.as_ref(), passphrase).await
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
        let result = signed_for_sponsor(&profile, &g).await;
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
        let result = signed_for_sponsor(&profile, &other).await;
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
    /// so two `getNetwork` requests. A generated account's secret is kept in
    /// the success payload.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_sponsored_creation_checks_the_endpoint_first_and_sends_through_one_client() {
        for (fee, label, stroops) in [(None, "built_in_default", 100), (Some("auto"), "p95", 333)] {
            let _zero_config = crate::test_rpc::zero_config();
            let seed = [0x81; 32];
            let sponsor = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
            let server = crate::test_rpc::ClassicRpc::testnet(&[&sponsor])
                .with_script(|method, _, _| {
                    (method == "getFeeStats").then(|| fee_stats_result("333", "999"))
                })
                .serve()
                .await;

            let (code, built) = sponsored_run(seed, "CREATE_ONE_CLIENT_SK", &server, fee).await;
            let methods = crate::test_rpc::methods(&server).await;

            assert_eq!(code, 0, "fee {fee:?}: {methods:?}");
            assert_eq!(
                crate::test_rpc::last_rendered()["data"]["selected_fee_percentile"],
                label
            );
            assert_eq!(built, 1, "fee {fee:?}: one client reads and sends");
            assert_eq!(methods.first().map(String::as_str), Some("getNetwork"));
            assert_eq!(crate::test_rpc::network_checks(&methods), 2, "{methods:?}");
            assert!(
                methods.iter().any(|m| m == "sendTransaction"),
                "{methods:?}"
            );
            let sent = crate::test_rpc::sent_envelopes(&server).await;
            let stellar_xdr::TransactionEnvelope::Tx(envelope) =
                crate::test_rpc::bounds::decode(&sent[0])
            else {
                panic!("classic envelope expected")
            };
            assert_eq!(envelope.tx.fee, stroops);
            assert_eq!(
                envelope.tx.cond,
                stellar_xdr::Preconditions::None,
                "ordinary sponsored-create must use the loaded standard profile"
            );
        }

        // A generated account's secret reaches the success payload and
        // derives the funded account, which the payload names.
        let _zero_config = crate::test_rpc::zero_config();
        let seed = [0x85; 32];
        let sponsor = crate::test_rpc::EnvSigner::new(seed, "CREATE_GENERATED_SK");
        let sponsor_id = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
        let server = crate::test_rpc::ClassicRpc::testnet(&[&sponsor_id])
            .serve()
            .await;
        let mut args = minimal_sponsored_args();
        args.new_account = None;
        args.generate = true;
        args.sponsor = Some(sponsor.g.clone());
        args.secret_env = Some(sponsor.var.to_owned());
        args.rpc_url = Some(server.uri());
        crate::common::render::take_rendered_for_test();
        let code =
            run_with_dependencies(&args, crate::test_rpc::absent_profile_file, || Ok(())).await;
        let data = &crate::test_rpc::last_rendered()["data"];
        assert_eq!(code, 0, "{data}");
        assert_carries_the_key(data);
        let sent = crate::test_rpc::sent_envelopes(&server).await;
        assert_eq!(funded_account(&sent[0]), data["account_id"]);
    }

    /// Asserts that `value` names an account and the secret key that opens it.
    fn assert_carries_the_key(value: &serde_json::Value) {
        let secret = value["secret_key"].as_str().expect("the generated secret");
        let secret = stellar_strkey::ed25519::PrivateKey::from_string(secret).unwrap();
        let account = value["account_id"].as_str().unwrap();
        let account = stellar_strkey::ed25519::PublicKey::from_string(account).unwrap();
        let derived = ed25519_dalek::SigningKey::from_bytes(&secret.0).verifying_key();
        assert_eq!(derived.to_bytes(), account.0);
    }

    /// Runs a failing `--generate` command under a capture of every event, and
    /// returns its envelope. No event holds the key the envelope carries.
    fn logged_failure<F: Future<Output = i32>>(run: impl FnOnce() -> F) -> serde_json::Value {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        crate::common::render::take_rendered_for_test();
        let mut code = 0;
        let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            code = runtime.block_on(run());
        });
        let value = crate::test_rpc::last_rendered();
        assert_eq!(code, 1, "{value}");
        if let Some(secret) = value["error"]["details"]["secret_key"].as_str() {
            assert!(!logs.is_empty(), "the capture sees the events of the run");
            assert!(!logs.contains(secret), "an event holds the key");
        }
        value
    }

    /// Asserts whether the failure `value` keeps the generated key, and that
    /// its message says to store it, then to take the step `next`.
    fn assert_failure_keeps_the_key(case: &str, value: &serde_json::Value, next: Option<&str>) {
        let error = &value["error"];
        let message = error["message"].as_str().unwrap();
        let Some(next) = next else {
            assert!(
                error["details"].get("secret_key").is_none(),
                "{case}: {message}"
            );
            assert!(!message.contains("secret_key"), "{case}: {message}");
            return;
        };
        assert_carries_the_key(&error["details"]);
        assert!(
            message.ends_with(&format!(
                ". The transaction can still take effect. Store `error.details.secret_key` now, \
                 then {next}. A new run creates another key."
            )),
            "{case}: {message}"
        );
    }

    /// Every failure from the send on keeps the generated key: a timeout, and
    /// a refusal or a `FAILED` report, which are one endpoint's word. The
    /// submission's own endpoint check and signer read precede the send, and
    /// their failures end as `PaymentError::Submission` too, but keep no key.
    #[test]
    #[serial_test::serial]
    fn a_sponsored_failure_keeps_the_key_from_the_send_on() {
        use serde_json::json;
        use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        use stellar_agent_test_support::signed_envelope::{
            send_transaction_hash_hex, transaction_hash_hex,
        };

        /// The request of the submission after the one of the build, which
        /// asks the same method first.
        const IN_SUBMISSION: usize = 1;

        let seed = [0x86; 32];
        let answers = [
            (
                "getTransaction",
                0,
                json!({ "status": "NOT_FOUND", "latestLedger": 1006, "oldestLedger": 1 }),
                "submission.tx_timeout",
                true,
            ),
            (
                "sendTransaction",
                0,
                json!({ "status": "ERROR", "latestLedger": 1001,
                    "latestLedgerCloseTime": "1700000000",
                    // `txBAD_SEQ`
                    "errorResultXdr": "AAAAAAAAAGT////7AAAAAA==" }),
                "submission.tx_malformed",
                true,
            ),
            (
                "getTransaction",
                0,
                json!({ "status": "FAILED", "ledger": 1005, "latestLedger": 1006,
                    "oldestLedger": 1 }),
                "ledger.op_failed",
                true,
            ),
            (
                "getNetwork",
                IN_SUBMISSION,
                json!({}),
                "network.endpoint_identity_unavailable",
                false,
            ),
            (
                "getLedgerEntries",
                IN_SUBMISSION,
                json!({}),
                "network.rpc_unreachable",
                false,
            ),
        ];
        // Only the timeout names the hash, so it also runs with the profile from
        // the option and from the variable, which the named command repeats.
        let timeout = answers[0].clone();
        let named_runs = [
            (Some("treasury"), None, " --profile treasury"),
            (
                None,
                Some(stellar_agent_test_support::command_text::NAME_TO_QUOTE),
                r" --profile 'it'\''s mine'",
            ),
        ]
        .map(|selection| (timeout.clone(), selection));
        for ((method, first, answer, code, sent), (flag, variable, named)) in answers
            .map(|answer| (answer, (None, None, "")))
            .into_iter()
            .chain(named_runs)
        {
            let _zero_config = crate::test_rpc::zero_config();
            let _variable = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
                stellar_agent_core::profile::PROFILE_ENV_VAR,
                variable.map(std::ffi::OsStr::new),
            );
            let sponsor = crate::test_rpc::EnvSigner::new(seed, "CREATE_KEPT_KEY_SK");
            let mut args = minimal_sponsored_args();
            args.profile = flag.map(str::to_owned);
            args.new_account = None;
            args.generate = true;
            args.sponsor = Some(sponsor.g.clone());
            args.secret_env = Some(sponsor.var.to_owned());
            args.timeout_seconds = Some(1);
            let mut requested = Vec::new();
            let mut envelopes = Vec::new();
            let value = logged_failure(async || {
                let server = crate::test_rpc::ClassicRpc::testnet(&[&sponsor.g])
                    .with_script(move |asked, index, body| {
                        (asked == method && index >= first).then(|| {
                            let mut answer = answer.clone();
                            if asked == "sendTransaction" {
                                answer["hash"] =
                                    send_transaction_hash_hex(body, TESTNET_PASSPHRASE).into();
                            }
                            answer
                        })
                    })
                    .serve()
                    .await;
                args.rpc_url = Some(server.uri());
                let stored = flag.or(variable).map(|name| {
                    let profile = crate::common::profile_access::cli_first_run_profile(name);
                    crate::test_rpc::mint_audit_key(&profile);
                    profile
                });
                let load = |name: &str| match &stored {
                    Some(profile) => Ok(profile.clone()),
                    None => crate::test_rpc::absent_profile_file(name),
                };
                let code = run_with_dependencies(&args, load, || Ok(())).await;
                requested = crate::test_rpc::methods(&server).await;
                envelopes = crate::test_rpc::sent_envelopes(&server).await;
                code
            });
            assert_eq!(value["error"]["code"], code, "{method}: {value}");
            assert_eq!(!envelopes.is_empty(), sent, "{method}: {requested:?}");
            let details = &value["error"]["details"];
            let hash = (code == "submission.tx_timeout")
                .then(|| transaction_hash_hex(&envelopes[0], TESTNET_PASSPHRASE));
            assert_eq!(details["tx_hash"].as_str(), hash.as_deref(), "{method}");
            let next = hash.map_or_else(
                || "check the transaction or the account".to_owned(),
                |hash| format!("run `stellar-agent tx status {hash}{named}`"),
            );
            assert_failure_keeps_the_key(method, &value, sent.then_some(next.as_str()));
            if sent {
                assert_eq!(funded_account(&envelopes[0]), details["account_id"]);
            }
        }
    }

    /// A Friendbot failure keeps the generated key unless the Friendbot
    /// cannot have received the request.
    #[test]
    #[serial_test::serial]
    fn a_friendbot_failure_keeps_the_key_once_the_request_is_out() {
        use serde_json::json;
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_network::friendbot::fund_with_friendbot_unchecked_development;

        /// A port no server listens on.
        const CLOSED: &str = "http://127.0.0.1:1";
        /// Refused as an endpoint before any connection.
        const NO_URL: &str = "not a URL";

        let answer = |status: u16| ResponseTemplate::new(status);
        let hash = "ab".repeat(32);
        for (case, answer, url, kept) in [
            ("HTTP 500", Some(answer(500)), "", true),
            ("bad body", Some(answer(200).set_body_string("{")), "", true),
            (
                "redirect",
                Some(answer(302).insert_header("location", CLOSED)),
                "",
                true,
            ),
            (
                "already funded",
                Some(answer(400).set_body_json(json!({
                    "detail": "account already funded to starting balance"
                }))),
                "",
                true,
            ),
            // The run then fails on the RPC endpoint.
            (
                "valid hash",
                Some(answer(200).set_body_json(json!({ "hash": hash }))),
                "",
                true,
            ),
            ("refused URL", None, NO_URL, false),
            ("closed port", None, CLOSED, false),
        ] {
            let value = logged_failure(async || {
                let server = MockServer::start().await;
                let mut friendbot_url = url.to_owned();
                if let Some(answer) = answer {
                    Mock::given(method("GET"))
                        .respond_with(answer)
                        .expect(1)
                        .mount(&server)
                        .await;
                    friendbot_url = server.uri();
                }
                let args = try_parse_create(&[
                    "create",
                    "--generate",
                    "--fund-with-friendbot",
                    "--friendbot-url",
                    &friendbot_url,
                ])
                .unwrap();
                let context = NetworkContext::new(Caip2::Testnet, NO_URL.to_owned());
                run_friendbot_with(
                    &context,
                    &args,
                    &resolve_profile_name(None),
                    fund_with_friendbot_unchecked_development,
                )
                .await
            });
            assert_failure_keeps_the_key(
                case,
                &value,
                kept.then_some("check the transaction or the account"),
            );
        }

        // The funding deadline is too long for a test. The network crate shows
        // that a request it ends counts as sent.
        let value = logged_failure(async || {
            let args =
                try_parse_create(&["create", "--generate", "--fund-with-friendbot"]).unwrap();
            let context = NetworkContext::new(Caip2::Testnet, NO_URL.to_owned());
            run_friendbot_with(
                &context,
                &args,
                &resolve_profile_name(None),
                async |_, _, _, _| {
                    tracing::debug!("the request timed out");
                    Err(FriendbotError {
                        error: WalletError::Network(NetworkError::RpcUnreachable {
                            url: DEFAULT_FRIENDBOT_URL.to_owned(),
                            reason: "the request timed out".to_owned(),
                        }),
                        request_sent: true,
                    })
                },
            )
            .await
        });
        assert_failure_keeps_the_key(
            "timeout",
            &value,
            Some("check the transaction or the account"),
        );
    }

    /// The account that the creation in `envelope` funds.
    fn funded_account(envelope: &str) -> String {
        let stellar_xdr::TransactionEnvelope::Tx(envelope) =
            crate::test_rpc::bounds::decode(envelope)
        else {
            panic!("classic envelope expected")
        };
        let stellar_xdr::OperationBody::CreateAccount(op) = &envelope.tx.operations[0].body else {
            panic!("an account creation expected")
        };
        op.destination.to_string()
    }

    /// A sponsor that is no plain account, a negative starting balance and one
    /// below two base reserves refuse before the new account is resolved, the
    /// keyring and any request. A new account that is no plain account refuses
    /// before the keyring and any request too.
    #[tokio::test]
    #[serial_test::serial]
    async fn invalid_terms_refuse_before_the_keyring_and_any_request() {
        let muxed = stellar_strkey::ed25519::MuxedAccount {
            ed25519: [0xA4; 32],
            id: 7,
        }
        .to_string()
        .to_string();
        for (sponsor, balance, code) in [
            (
                SOURCE_G,
                "-1 XLM",
                "validation.starting_balance_below_reserve",
            ),
            (
                SOURCE_G,
                "0 XLM",
                "validation.starting_balance_below_reserve",
            ),
            (
                SOURCE_G,
                "0.9999999 XLM",
                "validation.starting_balance_below_reserve",
            ),
            (muxed.as_str(), "1 XLM", "validation.address_invalid"),
            ("not-an-account", "1 XLM", "validation.address_invalid"),
            (SOURCE_G, "1 XLM", "validation.address_invalid"),
        ] {
            let _zero_config = crate::test_rpc::zero_config();
            let server = crate::test_rpc::ClassicRpc::testnet(&[SOURCE_G])
                .serve()
                .await;
            // The new account is resolved, or its key generated, last.
            let args = try_parse_create(&[
                "create",
                "not-a-new-account",
                "--sponsor",
                sponsor,
                &format!("--starting-balance={balance}"),
                "--rpc-url",
                &server.uri(),
            ])
            .unwrap();
            let calls = std::rc::Rc::new(std::cell::Cell::new(0));
            let exit = run_with_dependencies(
                &args,
                crate::test_rpc::absent_profile_file,
                crate::test_rpc::counting_initializer(&calls),
            )
            .await;
            let rendered = crate::test_rpc::last_rendered();
            assert_eq!(exit, 1);
            assert_eq!(rendered["error"]["code"], code, "{sponsor} {balance}");
            let names_account = rendered.to_string().contains("new_account");
            assert_eq!(names_account, (sponsor, balance) == (SOURCE_G, "1 XLM"));
            assert_eq!(calls.get(), 0, "{rendered}");
            assert!(crate::test_rpc::methods(&server).await.is_empty());
        }

        // A caller of the workflow whose `account` returns no plain account.
        for account in [muxed.as_str(), "not-an-account"] {
            let _zero_config = crate::test_rpc::zero_config();
            let server = crate::test_rpc::ClassicRpc::testnet(&[SOURCE_G])
                .serve()
                .await;
            let profile = crate::test_rpc::bounds::profile(false, SOURCE_G, &server.uri());
            let args = minimal_sponsored_args();
            let made = Cell::default();
            let mut creation = args.creation(SOURCE_G, &profile, &made);
            creation.account = Box::new(|| Ok(account.to_owned()));
            let calls = std::rc::Rc::new(std::cell::Cell::new(0));
            let refused = run_payment(
                &args.flags(SOURCE_G),
                Request::Create(&creation),
                &ResolvedProfileName::from_flag("bounds"),
                &profile,
                ProfileOrigin::Persisted,
                &NetworkContext::from_profile(&profile),
                crate::test_rpc::counting_initializer(&calls),
            )
            .await;
            let refusal = payment_error(refused.err().unwrap(), "accounts create");
            assert_eq!(refusal.error.unwrap().code, "validation.address_invalid");
            assert_eq!(calls.get(), 0);
            assert!(crate::test_rpc::methods(&server).await.is_empty());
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
    /// and the close time of its latest ledger, reads the sponsor only after
    /// both checks, and reads the fee statistics after the sponsor.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_sponsored_creation_checks_readiness_before_the_sponsor_read() {
        let _zero_config = crate::test_rpc::zero_config();
        let seed = [0x83; 32];
        let sponsor = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
        let server = crate::test_rpc::ClassicRpc::testnet(&[&sponsor])
            .serve()
            .await;

        let (code, _) =
            sponsored_run(seed, "CREATE_READINESS_ORDER_SK", &server, Some("auto")).await;
        let methods = crate::test_rpc::methods(&server).await;

        assert_eq!(code, 0, "{methods:?}");
        assert_eq!(
            methods[..5],
            [
                "getNetwork",
                "getHealth",
                "getLedgers",
                "getLedgerEntries",
                "getFeeStats"
            ],
            "identity, readiness, the sponsor read, then the fee read: {methods:?}"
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
        assert!(
            render_table(&result)
                .unwrap()
                .lines()
                .any(|line| line == view.text_line())
        );
        assert_eq!(
            serde_json::to_value(&result).unwrap()["cross_check"]["status"],
            "passed"
        );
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
            ProfileTimeout,
            Unsigned,
            NoReceipts,
            Unaffordable,
            Overflow,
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
                profile.classic_fee_per_op_stroops = Some(250);
            }
            if matches!(case, Case::InvalidOracle) {
                profile.oracle_provider_url = Some(url::Url::parse("ftp://oracle.test").unwrap());
            }
            let mut args = minimal_sponsored_args();
            args.profile = Some(name);
            args.sponsor = Some(signer.g.clone());
            args.secret_env = Some(signer.var.to_owned());
            // The sponsor holds 10,000 XLM. `Skipped` spends all of it above
            // the reserve and the fee, and `Unaffordable` one stroop more.
            // `Overflow` leaves no room for the fee in the amount type.
            args.starting_balance = Some(
                match case {
                    Case::BelowFloor => "999 XLM",
                    Case::Skipped => "9998.9999750 XLM",
                    Case::Unaffordable => "9998.9999751 XLM",
                    Case::Overflow => "922337203685.4775807 XLM",
                    _ => "1000 XLM",
                }
                .to_owned(),
            );
            args.fee = (!matches!(case, Case::Skipped)).then(|| "250".to_owned());
            // `Unaffordable` also exceeds the cap, and the balance answers first.
            if matches!(
                case,
                Case::ExplicitCap | Case::DefaultCap | Case::Unaffordable
            ) {
                profile.classic_max_fee_per_op_stroops = Some(99);
            }
            if matches!(case, Case::DefaultCap) {
                args.fee = None;
            }
            if matches!(case, Case::Unsigned) {
                args.secret_env = None;
            }
            if matches!(case, Case::NoReceipts) {
                let receipts = stellar_agent_core::profile::receipt::default_receipts_dir();
                std::fs::write(receipts.unwrap(), "").unwrap();
            }
            if matches!(case, Case::Timeout | Case::ProfileTimeout) {
                (profile.submit_timeout_seconds, args.timeout_seconds) = match case {
                    Case::Timeout => (Some(17), Some(1)),
                    _ => (Some(1), None),
                };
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
            let (rc, resolutions) = signers_resolved_by(run_admitted(
                &args,
                args.sponsor.as_deref().unwrap(),
                &resolve_profile_name(args.profile.as_deref()),
                &profile,
                ProfileOrigin::Persisted,
                &context,
                || Ok(()),
            ))
            .await;
            let value = last_rendered();
            let refusal = match case {
                Case::Divergent => Some("simulation.divergence"),
                Case::Unavailable | Case::InvalidOracle => Some("network.witness_unavailable"),
                Case::ExplicitCap | Case::DefaultCap => Some("fees.percentile_exceeds_cap"),
                Case::Timeout | Case::ProfileTimeout => Some("submission.tx_timeout"),
                Case::Unsigned => Some("validation.signer_source_required"),
                Case::NoReceipts => Some("submission.record_unavailable"),
                Case::Unaffordable => Some("ledger.insufficient_balance"),
                Case::Overflow => Some("validation.amount_out_of_range"),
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
                Case::Pass
                    | Case::Skipped
                    | Case::BelowFloor
                    | Case::Timeout
                    | Case::ProfileTimeout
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
                if signed {
                    let sent = crate::test_rpc::sent_envelopes(&primary).await;
                    let signed = sent[0].as_str();
                    assert_eq!(
                        value["error"]["details"]["envelope_hash"],
                        stellar_agent_network::submit::envelope_hash_hex(signed)
                    );
                    assert!(!value.to_string().contains(signed));
                    assert_eq!(value["error"]["details"]["timeout_seconds"], 1);
                } else {
                    assert_eq!(resolutions, 0, "{value}");
                    assert!(!sent(&primary).await);
                    assert!(value["error"]["details"].get("envelope_hash").is_none());
                }
                if matches!(case, Case::Unaffordable) {
                    assert!(methods(&oracle).await.is_empty());
                }
                if matches!(case, Case::Overflow) {
                    let text = value["error"]["message"].as_str().unwrap();
                    assert!(text.contains("the amount and the fee"), "{text}");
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
                assert_eq!(value["data"]["selected_fee_per_op_stroops"], "250");
                assert_eq!(
                    value["data"]["selected_fee_percentile"],
                    if matches!(case, Case::Skipped) {
                        "profile_default"
                    } else {
                        "explicit"
                    }
                );
                if status == "passed" {
                    assert_pending_row_carries_witness(&profile, &oracle.uri());
                } else {
                    assert!(methods(&oracle).await.is_empty());
                }
                let sent = crate::test_rpc::sent_envelopes(&primary).await;
                let stellar_xdr::TransactionEnvelope::Tx(tx) =
                    crate::test_rpc::bounds::decode(&sent[0])
                else {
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
            exercise(Case::ProfileTimeout).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn unsigned_refusal_reports_no_envelope_hash() {
            exercise(Case::Unsigned).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn unavailable_receipts_refuse_before_the_signer() {
            exercise(Case::NoReceipts).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn an_unaffordable_creation_refuses_before_the_witness() {
            exercise(Case::Unaffordable).await;
            exercise(Case::Overflow).await;
        }

        /// A sponsor that signs on a Ledger is recorded with that signer.
        #[tokio::test]
        #[serial_test::serial]
        async fn a_ledger_sponsor_is_recorded_as_a_hardware_signer() {
            use crate::common::signer_ceremony::{
                set_ledger_signer_factory, test_fixtures::enrolled_test_ledger_factory,
            };
            let _isolation = zero_config();
            let _ledger = set_ledger_signer_factory(enrolled_test_ledger_factory());
            let sponsor = enrolled_test_g();
            let primary = ClassicRpc::testnet(&[&sponsor]).serve().await;
            let audit = tempfile::tempdir().unwrap();
            let name = "create-ledger";
            let profile = witness_profile(name, &primary.uri(), None, audit.path());
            let mut args = minimal_sponsored_args();
            args.sign_with_ledger = true;
            let made = Cell::default();
            let created = run_payment(
                &args.flags(&sponsor),
                Request::Create(&args.creation(&sponsor, &profile, &made)),
                &ResolvedProfileName::from_flag(name),
                &profile,
                ProfileOrigin::Persisted,
                &NetworkContext::from_profile(&profile),
                || Ok(()),
            )
            .await
            .map_err(|error| payment_error(error, "accounts create"))
            .unwrap()
            .continue_value()
            .unwrap();
            assert_eq!(
                created.submitted.unwrap().signer_kind,
                Some(stellar_agent_network::SubmissionSignerKind::Hardware)
            );
        }
    }

    /// The mainnet pipeline over the fixture's stored profile, ceremony and
    /// routed endpoints.
    #[cfg(feature = "mainnet-write")]
    pub(crate) mod protected_full {
        use super::*;
        use std::{rc::Rc, sync::Arc};

        use serde_json::Value;
        use stellar_agent_core::DEFAULT_CLASSIC_FEE_STROOPS;
        use stellar_agent_test_support::WarningCapture;

        use crate::common::protected_write::submission_kinds_on_this_thread;
        use crate::common::protected_write_fixture::{
            AGENT_SEED, AGENT_VAR, DESTINATION, ISSUER, NEW_ACCOUNT, PinnedClock,
            ProtectedWriteFixture, Spec, assert_no_invalidation, balance_floor, create_rule,
            install_ledger_double, minimum_reserve, open_authorizations_of, refusal_warnings,
        };
        use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
        use crate::test_rpc::{ClassicRpc, last_rendered};

        /// The native balance the mocked endpoints report for every account.
        const BALANCE: i64 = 100_000_000_000;
        /// The protocol reserve of an account without subentries.
        const RESERVE: i64 = 10_000_000;
        /// The starting balance of [`protected_args`]: 2 XLM.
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
        pub(crate) fn protected_args(fixture: &ProtectedWriteFixture) -> CreateArgs {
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

        pub(crate) async fn run(fixture: &ProtectedWriteFixture, args: &CreateArgs) -> Run {
            crate::common::render::take_rendered_for_test();
            let code = run_with_dependencies(args, fixture.loader(), fixture.initializer()).await;
            Run {
                code,
                envelope: last_rendered(),
            }
        }

        /// Runs `args` on the fixture and returns the exit code alone, for a
        /// run whose output is not one JSON envelope.
        pub(crate) async fn run_code(fixture: &ProtectedWriteFixture, args: &CreateArgs) -> i32 {
            run_with_dependencies(args, fixture.loader(), fixture.initializer()).await
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(clock)]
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
            let result = run(&fixture, &protected_args(&fixture)).await;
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
        #[serial_test::serial(clock)]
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
            let base_ms = now();
            let clock = PinnedClock::new(base_ms);
            let first = run(&fixture, &protected_args(&fixture)).await;
            assert_eq!(first.code, 0, "{}", first.envelope);
            let a_tx_hash = first.envelope["data"]["tx_hash"]
                .as_str()
                .unwrap()
                .to_owned();
            primary.advance_sequence(&agent, -1);
            clock.hand.set(base_ms + 5_000);
            let signers_before = signer_resolutions_on_this_thread();

            let mut second = protected_args(&fixture);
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
                let result = run(&fixture, &protected_args(&fixture)).await;
                if verdict == "require_approval" && flags == 1 {
                    assert_eq!(
                        result.code(),
                        "approval.presence_invalid",
                        "{}",
                        result.envelope
                    );
                    assert!(fixture.authorization_records().is_empty());
                    assert!(fixture.sent_envelopes().await.is_empty());
                    assert!(fixture.audit_rows("approval_attested").is_empty());
                    assert_eq!(signer_resolutions_on_this_thread(), before);
                } else {
                    assert_eq!(result.code, 0, "{}", result.envelope);
                    assert_eq!(fixture.sent_envelopes().await.len(), 1);
                    assert_eq!(signer_resolutions_on_this_thread(), before + 1);
                    crate::common::protected_authority_tests::assert_authorized(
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

        async fn assert_refused_before_confirmation(
            fixture: &ProtectedWriteFixture,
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
            let _held = stellar_agent_network::audit_acquisition::open_unregistered(
                &profile,
                fixture.name,
                crate::common::profile_access::ProfileOrigin::Persisted,
            )
            .unwrap_or_else(|e| panic!("the test holds the keyed writer: {e}"));
            let resolutions = signer_resolutions_on_this_thread();

            let run = run(&fixture, &protected_args(&fixture)).await;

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
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn the_create_preflight_refuses_a_writer_taken_after_the_lookup() {
            use stellar_agent_core::error::{ApprovalFailure, WalletError};
            let late = crate::common::protected_write_fixture::LateWriter::default();
            let mut fixture = Spec::new("mainnet-create-late-writer")
                .primary(late.on(
                    sponsor_ledger().entries_at_readiness_ledger(),
                    "getLedgerEntries",
                ))
                .rules(vec![create_rule("require_approval", &balance_floor(1))])
                .build()
                .await;
            fixture.cover_native_history();
            let mut args = protected_args(&fixture);
            args.business_id = Some("late-writer".to_owned());
            fixture.present_with(|_: &crate::common::presence::driver::Ceremony| {
                Err(WalletError::Approval(ApprovalFailure::PresenceCanceled))
            });
            let first = run(&fixture, &args).await;
            assert_eq!(first.code, 1, "canceled: {}", first.envelope);
            let entries = fixture.pending_entries();
            assert_eq!(entries.len(), 1, "{entries:?}");
            let (summaries, ceremonies) = (fixture.summaries().len(), fixture.ceremonies().len());
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name);
            // The rerun reads the sponsor and then the floor's operating
            // account, both after the lookup; the take runs at the second read.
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

        /// Operational check: the run checks the primary's identity, its health
        /// and latest ledger, looks the business id up, checks readiness again
        /// and only then reads the sponsor.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_endpoint_checks_precede_the_sponsor_read() {
            let fixture = Spec::new("mainnet-create-readiness-order")
                .primary(sponsor_ledger())
                .build()
                .await;

            let _run = run(&fixture, &protected_args(&fixture)).await;

            let methods = fixture.primary_methods().await;
            assert_eq!(
                methods[..6],
                [
                    "getNetwork",
                    "getHealth",
                    "getLedgers",
                    "getHealth",
                    "getLedgers",
                    "getLedgerEntries"
                ],
                "identity, readiness twice, then the sponsor read: {methods:?}"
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

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "network.endpoint_not_ready").await;
            assert_eq!(
                fixture.primary_methods().await,
                ["getNetwork", "getHealth", "getLedgers"],
                "a stale endpoint answers no account read"
            );
            fixture.assert_no_consent_ceremony();
        }

        /// Signer choice: `--secret-env` on a mainnet profile refuses with
        /// `validation.protected_secret_env_refused` before anything else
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
            let mut args = protected_args(&fixture);
            args.secret_env = Some(AGENT_VAR.to_owned());
            let audit_rows = fixture.audit_row_count();
            let resolutions = signer_resolutions_on_this_thread();

            let run = run(&fixture, &args).await;

            assert_refused_before_confirmation(
                &fixture,
                &run,
                "validation.protected_secret_env_refused",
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
            let args = protected_args(&fixture);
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
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_sponsored_accounts_create() {
            for (name, fee, stroops) in [
                ("mainnet-create-accept", None, DEFAULT_CLASSIC_FEE_STROOPS),
                ("mainnet-create-accept-auto", Some("auto"), 333),
            ] {
                let fixture = Spec::new(name)
                    .primary(sponsor_ledger().with_script(|method, _, _| {
                        (method == "getFeeStats").then(|| fee_stats_result("333", "999"))
                    }))
                    .build()
                    .await;
                let mut args = protected_args(&fixture);
                args.fee = fee.map(str::to_owned);

                let built_at_ms = now();
                let _clock = PinnedClock::new(built_at_ms);
                let (capture, _guard) = WarningCapture::capture(None);
                let run = run(&fixture, &args).await;

                assert_eq!(run.code, 0, "{}", run.envelope);
                let sent = fixture.sent_envelopes().await;
                assert_eq!(sent.len(), 1);
                fixture.assert_signed_by_agent(&sent[0]);
                crate::common::protected_write_fixture::assert_deadline_bound(
                    &sent[0],
                    built_at_ms,
                );
                let stellar_xdr::TransactionEnvelope::Tx(envelope) =
                    crate::test_rpc::bounds::decode(&sent[0])
                else {
                    panic!("classic envelope expected")
                };
                assert_eq!(envelope.tx.fee, stroops);
                let data = &run.envelope["data"];
                assert_eq!(data["account_id"], NEW_ACCOUNT, "{}", run.envelope);
                assert_eq!(funded_account(&sent[0]), NEW_ACCOUNT);
                assert_eq!(data["mode"], "sponsored");
                assert_eq!(data["ledger"], 1005);
                assert_eq!(data["selected_fee_per_op_stroops"], stroops.to_string());
                assert_eq!(data["cross_check"]["status"], "not_required");
                assert!(data.get("secret_key").is_none_or(Value::is_null));
                assert_eq!(
                    fixture.oracle_methods().await,
                    ["getLatestLedger", "getLedgers"]
                );
                assert!(fixture.open_authorizations(now()).is_empty());
                assert_no_invalidation(&fixture, &capture);
                crate::common::protected_authority_tests::assert_consumption_owed(&fixture);
            }
        }

        /// Elapsed bound: a confirmation one second past the prepared
        /// envelope's on-chain deadline covers the stored intent, so the
        /// verb rebuilds the envelope with a deadline from the confirmation
        /// time and the Ledger signs it once; no refusal is logged and
        /// nothing is invalidated.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_sponsored_accounts_create_elapsed_rebuilds_after_consent() {
            let mut fixture = Spec::new("mainnet-create-elapsed").build().await;
            let clock = PinnedClock::new(now());
            fixture.present_past_the_deadline(Arc::clone(&clock.hand));
            let (_ledger, calls) = install_ledger_double(|| Ok(()), || Ok(()));
            let mut args = protected_args(&fixture);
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
            crate::common::protected_write_fixture::assert_deadline_bound(
                &sent[0],
                confirmed_at_ms,
            );
            assert_no_invalidation(&fixture, &capture);
            assert!(calls.lock().unwrap().contains(&"sign_tx_payload"));
            assert_eq!(signer_resolutions_on_this_thread(), resolutions + 1);
        }

        /// Engine kind: a Noop profile refuses at the engine check.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_noop_engine_refuses_before_the_keyring() {
            let fixture = Spec::new("mainnet-create-noop").noop_engine().build().await;

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_eq!(
                run.code(),
                "network.protected_write_refused",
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

            let run = run(&fixture, &protected_args(&fixture)).await;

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

            let run = run(&fixture, &protected_args(&fixture)).await;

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
            let mut args = protected_args(&fixture);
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
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn signer_key_mismatch_names_sponsor() {
            let fixture = Spec::new("mainnet-create-signer-mismatch").build().await;
            let _ledger = crate::common::protected_write_fixture::install_mismatched_ledger();
            let mut args = protected_args(&fixture);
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
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// `--generate`, an invalid `--sponsor` and a starting balance that is
        /// negative or below two base reserves: refused on mainnet before the
        /// engine check and the keyring, with no key in the output.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn invalid_terms_are_refused_on_mainnet() {
            let fixture = Spec::new("mainnet-create-terms")
                .noop_engine()
                .build()
                .await;
            let mut generate = protected_args(&fixture);
            generate.new_account = None;
            generate.generate = true;
            let mut sponsor = protected_args(&fixture);
            sponsor.sponsor = Some("not-an-account".to_owned());
            let balance = |amount: &str| {
                try_parse_create(&[
                    "create",
                    NEW_ACCOUNT,
                    "--profile",
                    fixture.name,
                    "--sponsor",
                    &fixture.agent.g,
                    &format!("--starting-balance={amount}"),
                    "--business-id",
                    "mainnet-create-terms",
                ])
                .unwrap()
            };
            for (args, code) in [
                (generate, "accounts.create.generate_refused_on_protected"),
                (sponsor, "validation.address_invalid"),
                (
                    balance("-1 XLM"),
                    "validation.starting_balance_below_reserve",
                ),
                (
                    balance("0 XLM"),
                    "validation.starting_balance_below_reserve",
                ),
                (
                    balance("0.9999999 XLM"),
                    "validation.starting_balance_below_reserve",
                ),
            ] {
                let run = run(&fixture, &args).await;

                assert_eq!(run.code(), code, "{}", run.envelope);
                assert!(
                    !run.envelope.to_string().contains("secret_key"),
                    "{}",
                    run.envelope
                );
                assert_eq!(fixture.initializer_calls(), 0);
                assert!(fixture.primary_methods().await.is_empty());
            }
        }

        /// A sponsor one stroop short of the starting balance and the fee
        /// above its reserve refuses before the fee cap and before the
        /// operation is recorded, so the business id stays free. With that
        /// stroop the creation is sent.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_unaffordable_creation_leaves_no_operation() {
            use stellar_agent_network::policy_state::{
                BusinessId, OperationKind, OperationStatus, PersistedWindowStore,
            };
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let need = STARTING_BALANCE + RESERVE + i64::from(DEFAULT_CLASSIC_FEE_STROOPS);
            for (name, short, cap) in [
                ("mainnet-create-short", 1, 1000),
                ("mainnet-create-short-capped", 1, 99),
                ("mainnet-create-enough", 0, 1000),
            ] {
                let fixture = Spec::new(name)
                    .profile_fee_cap(Some(cap))
                    .primary(sponsor_ledger().with_account(&agent, need - short, 0, 0))
                    .rules(vec![create_rule("allow", "")])
                    .build()
                    .await;
                let args = protected_args(&fixture);

                let run = run(&fixture, &args).await;

                let id = BusinessId::parse(args.business_id.as_deref().unwrap()).unwrap();
                let store = PersistedWindowStore::for_profile(name);
                let operation = OperationStatus::new(&store, &fixture.profile())
                    .view(&id)
                    .unwrap();
                if short > 0 {
                    assert_refused_before_confirmation(
                        &fixture,
                        &run,
                        "ledger.insufficient_balance",
                    )
                    .await;
                    assert!(operation.is_none());
                } else {
                    assert_eq!(run.code, 0, "{}", run.envelope);
                    assert_eq!(operation.unwrap().kind, Some(OperationKind::CreateAccount));
                }
            }
        }

        /// Ledger opening follows the durable claim.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_ledger_is_opened_after_the_claim() {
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
            let mut args = protected_args(&fixture);
            args.sign_with_ledger = true;

            let run = run(&fixture, &args).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let open = open.borrow();
            assert_eq!(open[0].len(), 1);
            assert!(open[0][0].claimed_at_ms.is_some());
            assert_eq!(
                open[0][0].consumer,
                stellar_agent_network::checked::CheckedConsumer::CliCreateAccount
            );
            assert_eq!(*calls.lock().unwrap(), ["construct", "sign_tx_payload"]);
        }

        /// The margin at which the 2 XLM starting balance alone passes the
        /// reserve and the debit plus any fee crosses it.
        pub(crate) const FEE_CROSSING_MARGIN: i64 = BALANCE - STARTING_BALANCE - RESERVE;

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

            let run = run(&fixture, &protected_args(&fixture)).await;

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
        #[serial_test::serial(clock)]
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

            let run = run(&fixture, &protected_args(&fixture)).await;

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
                &protected_args(&fixture),
                fixture.loader(),
                fixture.initializer(),
            )
            .await;
            let raw = crate::test_rpc::last_rendered_raw();
            assert_eq!(code, 1, "{raw}");
            assert_eq!(
                crate::test_rpc::normalize_request_id(&raw),
                r#"{"ok":false,"error":{"code":"account.unread","message":"accounts create operation denied by operator policy; the operation can be repeated after 300 seconds"},"request_id":"REQUEST_ID"}"#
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
            let mut args = protected_args(&fixture);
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

            let run = run(&fixture, &protected_args(&fixture)).await;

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
            let args = protected_args(&fixture);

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
    #[serial_test::serial(clock)]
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
        let exit = run_friendbot_with(
            &context,
            &args,
            &resolve_profile_name(None),
            async |url, account, passphrase, rpc| {
                recorded.lock().unwrap().push((
                    url.to_owned(),
                    account.to_owned(),
                    passphrase.to_owned(),
                    rpc.to_owned(),
                ));
                Ok(fixture)
            },
        )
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
        let err_exit = run_friendbot_with(
            &context,
            &args,
            &resolve_profile_name(None),
            async |_, _, _, _| {
                Err(FriendbotError {
                    error: WalletError::Network(NetworkError::RpcUnreachable {
                        url: "the friendbot endpoint".to_owned(),
                        reason: "the friendbot URL must use HTTPS".to_owned(),
                    }),
                    request_sent: false,
                })
            },
        )
        .await;
        assert_eq!(err_exit, 1);
        let err_rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(err_rendered.len(), 1, "{err_rendered:?}");
        assert_eq!(err_rendered[0]["ok"], false);
        assert_eq!(err_rendered[0]["error"]["code"], "network.rpc_unreachable");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn friendbot_refuses_a_protected_testnet_profile() {
        let _isolation = crate::test_rpc::zero_config();
        let args = try_parse_create(&[
            "create",
            "--generate",
            "--fund-with-friendbot",
            "--friendbot-url",
            "http://127.0.0.1:1",
        ])
        .unwrap();
        for (protected, code) in [
            (true, "profile.protected_writes_unavailable"),
            (false, "network.rpc_unreachable"),
        ] {
            let profile =
                crate::test_rpc::bounds::profile(protected, SOURCE_G, "https://rpc.example");
            crate::common::render::take_rendered_for_test();
            let context = NetworkContext::from_profile(&profile);
            assert_eq!(
                run_friendbot(
                    &context,
                    &args,
                    &profile,
                    &ResolvedProfileName::from_flag("faucet")
                )
                .await,
                1
            );
            assert_eq!(crate::test_rpc::last_rendered()["error"]["code"], code);
        }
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
        use stellar_agent_core::approval::protected_fixtures::{
            ENDPOINT_HOST, ORACLE_HOST, ProtectedConsentFixture,
        };
        use stellar_agent_core::profile::caip2::Caip2;
        let name = "create-probe";
        let fixture = ProtectedConsentFixture::on_chain(name, Caip2::Testnet);
        fixture.write_signed(&fixture.policy_body(
            2,
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
        ));
        for (protected, version) in [(true, 29), (true, 30), (true, 31), (false, 31)] {
            let rpc = crate::test_rpc::ClassicRpc::testnet(&[]).serve().await;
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
                .with_priority(1)
                .mount(&rpc)
                .await;
            let uri = rpc.uri();
            let _routes = crate::common::protected_write::set_test_routes(&[
                (ENDPOINT_HOST, &uri),
                (ORACLE_HOST, &uri),
            ]);
            let standard = Profile::builder_testnet_named(name, "s", "a", "n", "a")
                .rpc_url(&uri)
                .with_noop_engine()
                .build();
            let mut args = minimal_sponsored_args();
            (args.network, args.rpc_url) = (None, None);
            let profile = if protected {
                fixture.profile()
            } else {
                &standard
            };
            crate::common::render::take_rendered_for_test();
            let exit = run_admitted(
                &args,
                SOURCE_G,
                &ResolvedProfileName::from_flag(name),
                profile,
                ProfileOrigin::Persisted,
                &NetworkContext::from_profile(profile),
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
    #[serial_test::serial(clock)]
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
