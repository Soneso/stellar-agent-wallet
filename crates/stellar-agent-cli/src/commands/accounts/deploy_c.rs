//! `stellar-agent accounts deploy-c` subcommand: smart-account deployment.
//!
//! Deploys a new OpenZeppelin smart-account (C-account) contract instance on Soroban
//! via `CreateContractV2`. Supports two mutually-exclusive deployer-source modes:
//!
//! ## Mode A: `--deployer-secret-env <VAR>`
//!
//! Reads the deployer S-strkey from the named environment variable. The deployer
//! G-strkey is derived from the secret; must be pre-funded with at least the
//! deployment fee.
//!
//! ## Mode B: `--sign-with-ledger`
//!
//! Uses a Ledger hardware wallet at the specified `--account-index`. The Ledger
//! device must have the Stellar app open.
//!
//! ## Mainnet rejection
//!
//! Deployment on mainnet is structurally refused at two layers:
//!
//! 1. The resolved profile's chain: a mainnet profile returns
//!    `MainnetWriteForbidden` before any key access, RPC, or signing call.
//! 2. Network passphrase: `submit_transaction_and_wait` will reject mainnet
//!    passphrases at the ledger level.
//!
//! ## Dry-run mode (`--dry-run`)
//!
//! Computes the derived C-strkey without any network access. Returns the JSON
//! envelope with `tx_hash: null`, `ledger: null`. Useful for interop
//! verification: the same deployer + salt recovers the same C-strkey.
//!
//! # Behavior
//!
//! - Deploys a C-account contract instance (CLI verb).
//! - `--dry-run` performs deterministic address derivation without network
//!   access.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{ArgGroup, Args};
use rand_core::{OsRng, RngCore};
use stellar_agent_core::DEFAULT_CLASSIC_FEE_STROOPS;
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{InternalError, NetworkError, ValidationError, WalletError};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::NetworkContext;
use stellar_agent_network::keyring::init_platform_keyring_store;
use stellar_agent_network::{
    StellarRpcClient, parse_classic_fee_choice, resolve_classic_fee_selection,
};
use stellar_agent_smart_account::DEFAULT_TIMEOUT_SECONDS;
use stellar_agent_smart_account::deployment::{
    DeploymentArgs, DeploymentResult, ResolvedFeePerOp, deploy_smart_account,
};
use stellar_agent_smart_account::managers::credentials::{
    CredentialsManager, webauthn_signer_key_data,
};
use stellar_agent_smart_account::managers::rules::parse_c_strkey_to_smart_account;
use stellar_agent_smart_account::managers::signers::build_external_signer_scval;
use tracing::info;
use uuid::Uuid;

use crate::commands::smart_account::common::{
    ED25519_VERIFIER_ADDRESS_INVALID, VERIFIER_REGISTRY_ADDRESS_INVALID, open_verifier_registry,
};
use crate::common::network::{
    EndpointFlags, EndpointUrlFlag, TargetNetwork, network_context_for_command,
};
use crate::common::profile_access::{
    ensure_cli_write_admitted, injected_profile_load, load_profile_or_synthesize_testnet_with,
};
use crate::common::render::{print_error, render_json};
use crate::common::signer_ceremony::{record_mlock_degradation, resolve_deployer_keypair};
use crate::common::{resolve_profile_name, validate_path_component_ascii_safe};

// ─────────────────────────────────────────────────────────────────────────────
// DeployCArgs
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `accounts deploy-c` subcommand.
///
/// Two mutually-exclusive deployer-source modes; one required (clap enforces).
/// One required initial-signer flag. Optional salt override; default is fresh-random.
///
/// # Clap arg-groups
///
/// - `deployer_group`: exactly one of `--deployer-secret-env`,
///   `--sign-with-ledger`. Required.
/// - `salt_group`: at most one of `--salt-hex`, `--salt-random`
///   (default `--salt-random` if neither is specified).
#[non_exhaustive]
#[derive(Debug, Args)]
#[command(
    group(
        ArgGroup::new("deployer_group")
            .args(["deployer_secret_env", "sign_with_ledger"])
            .required(true)
    ),
    group(
        ArgGroup::new("salt_group")
            .args(["salt_hex", "salt_random"])
            .required(false)
    ),
    group(
        ArgGroup::new("genesis_signer_source")
            .args(["initial_signer", "signer_webauthn", "signer_ed25519", "signer_external"])
            .required(true)
            .multiple(false)
    ),
)]
pub(super) struct DeployCArgs {
    /// Initial signer G-strkey to install via `__constructor`.
    ///
    /// This G-strkey becomes the `Signer::Delegated(Address)` argument in the
    /// OZ `__constructor(signers, policies)` call. Any funded ed25519 G-strkey
    /// is accepted. Mutually exclusive with `--signer-webauthn`,
    /// `--signer-ed25519`, and `--signer-external`.
    #[arg(long, value_name = "G_STRKEY", group = "genesis_signer_source")]
    initial_signer: Option<String>,

    /// Credential name from the local passkeys registry to install as the
    /// GENESIS signer.
    ///
    /// Encodes as OZ `Signer::External(verifier, key_data)`. The verifier
    /// contract address resolves from the `VerifierRegistry` for the target
    /// network (deploy one via `smart-account deploy-webauthn-verifier`).
    /// Mutually exclusive with `--initial-signer`, `--signer-ed25519`, and
    /// `--signer-external`. Implies the `--accept-no-delegated-fallback`
    /// guard (see below) unless the fallback is otherwise satisfied — a
    /// passkey-only genesis has no CLI secret-env signing path.
    #[arg(long, value_name = "CREDENTIAL_NAME", group = "genesis_signer_source")]
    signer_webauthn: Option<String>,

    /// 64-hex-character raw Ed25519 public key of a first-class external
    /// signer to install as the GENESIS signer.
    ///
    /// Encodes as OZ `Signer::External(verifier, key_data)` where `key_data`
    /// is the raw 32-byte public key. The verifier resolves from `--verifier`
    /// when supplied, else from the `VerifierRegistry`'s registered Ed25519
    /// verifier for the target network. Mutually exclusive with
    /// `--initial-signer`, `--signer-webauthn`, and `--signer-external`.
    #[arg(long, value_name = "HEX_PUBKEY_64", group = "genesis_signer_source")]
    signer_ed25519: Option<String>,

    /// Ed25519 verifier contract C-strkey override for `--signer-ed25519`.
    ///
    /// Only meaningful with `--signer-ed25519`.
    #[arg(long, value_name = "C_STRKEY", requires = "signer_ed25519")]
    verifier: Option<String>,

    /// C-strkey of the deployed verifier contract for a raw External genesis
    /// signer (escape hatch).
    ///
    /// Must be paired with `--signer-key-data`. Mutually exclusive with
    /// `--initial-signer`, `--signer-webauthn`, and `--signer-ed25519`.
    #[arg(
        long,
        value_name = "C_STRKEY",
        requires = "signer_key_data",
        group = "genesis_signer_source"
    )]
    signer_external: Option<String>,

    /// Hex-encoded raw key-data for the raw External genesis signer.
    ///
    /// Required when `--signer-external` is supplied.
    #[arg(long, value_name = "HEX", requires = "signer_external")]
    signer_key_data: Option<String>,

    /// Acknowledge that the genesis signer has no delegated (ed25519)
    /// fallback and the passkey/external authenticator is the sole signing
    /// authority for the account's first rule.
    ///
    /// Required when `--signer-webauthn`, `--signer-ed25519`, or
    /// `--signer-external` is chosen for the genesis signer (mirrors
    /// `smart-account rules create`'s external-only refusal). If omitted, the
    /// command is refused before any RPC or signing call.
    #[arg(long)]
    accept_no_delegated_fallback: bool,

    /// Name of the environment variable holding the deployer S-strkey.
    ///
    /// Mutually exclusive with `--sign-with-ledger`.
    /// The deployer G-strkey is derived from the S-strkey; the deployer account
    /// must be pre-funded.
    #[arg(long, value_name = "VAR", group = "deployer_group")]
    deployer_secret_env: Option<String>,

    /// Use the connected Ledger hardware wallet as the deployer.
    ///
    /// Mutually exclusive with `--deployer-secret-env`.
    /// The Ledger device must have the Stellar app open.
    #[arg(long, group = "deployer_group")]
    sign_with_ledger: bool,

    /// BIP-44 account index for Ledger derivation path (default 0).
    #[arg(long, default_value_t = 0_u32, value_name = "INDEX")]
    account_index: u32,

    /// 32-byte salt in 64-char lowercase hex. Mutually exclusive with `--salt-random`.
    ///
    /// Used to re-deploy at a known C-strkey (migration / recovery flows). Must be
    /// exactly 64 hex characters (32 bytes).
    #[arg(long, value_name = "HEX64", group = "salt_group")]
    salt_hex: Option<String>,

    /// Profile supplying the network, endpoints, and wallet controls.
    /// The audit writer opens only when this flag is supplied.
    #[arg(long, value_name = "NAME")]
    pub(super) profile: Option<String>,

    /// Generate a fresh random 32-byte salt (default when `--salt-hex` is absent).
    ///
    /// Each invocation with `--salt-random` produces a distinct C-strkey. Mutually
    /// exclusive with `--salt-hex`.
    #[arg(long, group = "salt_group")]
    pub salt_random: bool,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    network: Option<TargetNetwork>,

    /// The RPC endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    rpc_url: Option<String>,

    /// Base fee per operation in stroops, or `auto` / `auto:pNN` for `getFeeStats`
    /// automatic selection.
    ///
    /// Accepts:
    /// - `<integer>` — use that value as the explicit per-op fee in stroops.
    /// - `auto` — fetch `getFeeStats` and use the p95 percentile.
    /// - `auto:p50` / `auto:p75` / `auto:p95` / `auto:p99` — explicit percentile.
    /// - absent — use the profile default (100 stroops; Soroban resource fees
    ///   are set by simulation and are additional to this base).
    ///
    /// The base fee is applied before simulation. `prepare_transaction` adds the
    /// Soroban resource fee on top; the effective on-chain fee is always at least
    /// the simulated resource fee regardless of this value.
    #[arg(long, value_name = "STROOPS|auto[:pNN]")]
    fee: Option<String>,

    /// Submission timeout in seconds. Default: 60.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECONDS, value_name = "SECONDS")]
    timeout_seconds: u64,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    output: OutputFormat,

    /// Compute the derived C-strkey without any network access.
    ///
    /// Returns a JSON envelope with `smart_account`, `salt_hex`,
    /// `deployer_pubkey`, `wasm_hash`, and `initial_signer` populated.
    /// `tx_hash` and `ledger` are `null`. No signing, no RPC traffic.
    ///
    /// Primary interop-verification tool: the same deployer + salt re-derives
    /// the same C-strkey.
    #[arg(long)]
    dry_run: bool,
}

// ─────────────────────────────────────────────────────────────────────────────
// run: main dispatch
// ─────────────────────────────────────────────────────────────────────────────

/// Runs the `accounts deploy-c` subcommand.
///
/// Validates inputs, resolves the deployer keypair, resolves the salt, then
/// delegates to `deploy_smart_account`. Renders the result per `args.output`.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Panics
///
/// Never panics.
pub(super) async fn run(args: &DeployCArgs) -> i32 {
    run_with_dependencies(args, injected_profile_load, init_platform_keyring_store).await
}

async fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &DeployCArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, stellar_agent_core::profile::loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let resolved = resolve_profile_name(args.profile.as_deref());
    let (profile, _origin) = match load_profile_or_synthesize_testnet_with(&resolved, load_profile)
    {
        Ok(loaded) => loaded,
        Err(e) => {
            print_error(&Envelope::<()>::err_raw(e.code(), e.message()), args.output);
            return 1;
        }
    };
    // Halt check: before the keyring, the deployer key and any RPC request.
    if let Err(e) = ensure_cli_write_admitted(&profile, &resolved.name) {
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
    // First layer: structural mainnet rejection before any key access.
    if context.chain_id.is_mainnet() {
        let err = WalletError::Network(NetworkError::MainnetWriteForbidden);
        let envelope = Envelope::<()>::err(&err);
        print_error(&envelope, args.output);
        return 1;
    }

    // GUARD: an External-only genesis signer set (no delegated fallback) has
    // no CLI secret-env signing path for the account's first rule. Checked
    // directly against the args (before any registry/credential resolution)
    // so the refusal fires fast and independent of whether the referenced
    // verifier/credential actually resolves. Mirrors the `smart-account
    // rules create` external-only refusal precedent: a hard refusal, not a
    // warning.
    let genesis_is_external_shaped = args.signer_webauthn.is_some()
        || args.signer_ed25519.is_some()
        || args.signer_external.is_some();
    if genesis_is_external_shaped && !args.accept_no_delegated_fallback {
        let err = WalletError::Validation(ValidationError::PasskeyOnlyRuleNoDelegatedFallback {
            credential_count: 1,
        });
        let envelope = Envelope::<()>::err(&err);
        print_error(&envelope, args.output);
        return 1;
    }

    // ── Resolve the genesis signer source ─────────────────────────────────────
    //
    // Exactly one of `initial_signer` / `signer_webauthn` / `signer_ed25519` /
    // `signer_external` is non-None, enforced by the `genesis_signer_source`
    // ArgGroup at parse time.
    let (initial_signer_display, genesis_signer_scval_override) =
        match resolve_genesis_signer_source(args, &context, &resolved.name) {
            Ok(pair) => pair,
            Err(e) => {
                let envelope = Envelope::<()>::err(&e);
                print_error(&envelope, args.output);
                return 1;
            }
        };

    // Resolve the 32-byte salt.
    let salt = match resolve_salt(args) {
        Ok(s) => s,
        Err(e) => {
            let envelope = Envelope::<()>::err(&e);
            print_error(&envelope, args.output);
            return 1;
        }
    };

    let audit_writer_arc = match resolve_audit_writer(
        args.profile.as_ref().map(|_| &profile),
        &resolved.name,
        init_keyring,
    ) {
        Ok(writer) => writer,
        Err(e) => {
            let envelope = Envelope::<()>::err(&e);
            print_error(&envelope, args.output);
            return 1;
        }
    };

    // Resolve the deployer keypair under the enrolled-signer rule.
    let (deployer, deployer_mlock_degradation) = match resolve_deployer_keypair(
        args.deployer_secret_env.as_deref(),
        args.sign_with_ledger,
        args.account_index,
        "deploy-c",
        &profile,
        &resolved.name,
    )
    .await
    {
        Ok(d) => d,
        Err(e) => {
            let envelope = Envelope::<()>::err(&e);
            print_error(&envelope, args.output);
            return 1;
        }
    };

    let passphrase = context.network_passphrase();

    // Resolve the fee via ClassicFeeChoice. For dry-run mode we skip the RPC call
    // (no network access) and fall back to the profile default.
    let resolved_fee = if args.dry_run {
        // dry-run: no network access; fee resolution skipped.
        ResolvedFeePerOp {
            stroops: DEFAULT_CLASSIC_FEE_STROOPS,
            percentile_label: "profile_default".to_owned(),
        }
    } else {
        let fee_choice = match parse_classic_fee_choice(args.fee.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                let envelope = Envelope::<()>::err(&e);
                print_error(&envelope, args.output);
                return 1;
            }
        };

        // Only construct the RPC client when needed (non-dry-run). This avoids an
        // unnecessary network dependency in dry-run mode.
        let fee_client = match StellarRpcClient::new(&context.rpc_url) {
            Ok(c) => c,
            Err(e) => {
                let envelope = Envelope::<()>::err(&e);
                print_error(&envelope, args.output);
                return 1;
            }
        };

        match resolve_classic_fee_selection(&fee_client, DEFAULT_CLASSIC_FEE_STROOPS, fee_choice)
            .await
        {
            Ok(sel) => ResolvedFeePerOp {
                stroops: sel.per_op_stroops,
                percentile_label: sel.selected_fee_percentile,
            },
            Err(e) => {
                let envelope = Envelope::<()>::err(&e);
                print_error(&envelope, args.output);
                return 1;
            }
        }
    };

    let deploy_args = DeploymentArgs {
        deployer,
        initial_signer: initial_signer_display,
        salt,
        network_passphrase: passphrase.to_owned(),
        rpc_url: context.rpc_url.clone(),
        timeout: Duration::from_secs(args.timeout_seconds),
        fee: resolved_fee,
        dry_run: args.dry_run,
        genesis_signer_scval_override,
    };

    // Record any `mlock` degradation from the deployer ceremony now, before
    // `guard` below takes an exclusive lock on the same writer (recording
    // after that point would deadlock on the non-reentrant Mutex).
    if let Some(writer) = &audit_writer_arc {
        record_mlock_degradation(
            writer,
            deployer_mlock_degradation.as_ref(),
            &resolved.name,
            &Uuid::new_v4().to_string(),
        );
    }

    // Lock the Arc<Mutex<AuditWriter>> for the duration of the deployment call
    // so we can pass `Option<&mut AuditWriter>` to `deploy_smart_account`.
    let mut guard = match audit_writer_arc.as_ref().map(|arc| arc.lock()).transpose() {
        Ok(g) => g,
        Err(_poison) => {
            let e = WalletError::Internal(InternalError::UnexpectedState {
                detail: "audit.writer_mutex_poisoned".to_owned(),
            });
            let envelope = Envelope::<()>::err(&e);
            print_error(&envelope, args.output);
            return 1;
        }
    };
    let audit_writer_ref: Option<&mut AuditWriter> = guard.as_deref_mut();

    match deploy_smart_account(deploy_args, audit_writer_ref).await {
        Ok(result) => {
            // Emit tracing info with redacted fields.
            info!(
                smart_account = %stellar_agent_core::observability::redact_strkey_first5_last5(&result.smart_account),
                deployer = %stellar_agent_core::observability::redact_strkey_first5_last5(&result.deployer_pubkey),
                wasm_hash = %stellar_agent_core::hex::redact_hex_first8_last8(&result.wasm_hash),
                wasm_uploaded = result.wasm_uploaded,
                dry_run = args.dry_run,
                "deploy-c: smart-account deployment complete"
            );
            print_success(result, args.output);
            0
        }
        Err(e) => {
            // Map SaError to WalletError::SmartAccount, preserving the typed
            // wire code in the JSON envelope. WalletError::SmartAccount carries
            // wire_code: &'static str from SaError::wire_code(), so the envelope
            // emits "sa.deployment_failed" (or any other sa.* code) in the
            // "error.code" field.
            let err = WalletError::SmartAccount {
                wire_code: e.wire_code(),
                message: e.to_string(),
            };
            let envelope = Envelope::<()>::err(&err);
            print_error(&envelope, args.output);
            1
        }
    }
}

// -----------------------------------------------------------------------------
// Audit writer resolution
// -----------------------------------------------------------------------------

/// Resolves the optional profile-backed audit writer for deploy-c.
///
/// The smart-account deployment substrate emits `SaRawInvocation` on non-dry-run
/// success and failure, and `SmartAccountDeployed` on non-dry-run success. The
/// CLI supplies a writer only when `--profile <name>` is provided.
/// The network and signer controls always use the resolved profile.
///
/// Delegates to [`stellar_agent_network::audit_acquisition::acquire_keyed`] so
/// the same `Arc<Mutex<AuditWriter>>` is returned for every call with the same
/// `profile_name` within the process, preventing multiple writers from racing
/// to open the same file (single-writer invariant).
fn resolve_audit_writer<InitKeyring>(
    profile: Option<&Profile>,
    profile_name: &str,
    init_keyring: InitKeyring,
) -> Result<Option<Arc<Mutex<AuditWriter>>>, WalletError>
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let Some(profile) = profile else {
        return Ok(None);
    };
    // `profile` is `Some` only with `--profile`, and an explicitly named
    // profile is never synthesized, so it is always a persisted file.
    init_keyring()?;
    open_profile_audit_writer_via_registry(profile_name, profile).map(Some)
}

/// Opens or retrieves the cached audit writer for `profile_name` through
/// [`stellar_agent_network::audit_acquisition::acquire_keyed`].
///
/// Using the shared acquisition owner preserves the single-writer invariant: if
/// another call site in the same process already holds an
/// `Arc<Mutex<AuditWriter>>` for this profile, the same handle is returned
/// rather than a second open attempt that would receive `FileLocked`.
fn open_profile_audit_writer_via_registry(
    profile_name: &str,
    profile: &Profile,
) -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
    stellar_agent_network::audit_acquisition::acquire_keyed(
        profile,
        profile_name,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    )
    .map_err(|error| match error {
        stellar_agent_network::audit_acquisition::KeyedAcquireError::KeyUnavailable(e)
        | stellar_agent_network::audit_acquisition::KeyedAcquireError::BindingChanged(e) => e,
        stellar_agent_network::audit_acquisition::KeyedAcquireError::Writer(e) => {
            tracing::debug!(error = %e, "deploy-c audit writer open failed");
            WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("audit.writer_open_failed: {e}"),
            })
        }
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Genesis-signer resolution
// ─────────────────────────────────────────────────────────────────────────────

/// Resolves the GENESIS signer source into a display label and, for the
/// External-shaped modes, a pre-built `Signer::External(verifier, key_data)`
/// `ScVal` override for [`DeploymentArgs::genesis_signer_scval_override`].
///
/// Returns `(display_label, None)` for `--initial-signer` (the existing
/// `Signer::Delegated` path, built downstream from `initial_signer` as
/// before) and `(display_label, Some(scval))` for the three External-shaped
/// modes (`--signer-webauthn`, `--signer-ed25519`, `--signer-external`).
///
/// # Errors
///
/// Returns [`WalletError::Validation`] for a malformed G-strkey, credential
/// lookup failure, or missing verifier registration; wraps
/// [`SaError`](stellar_agent_smart_account::error::SaError) encode failures
/// as [`WalletError::SmartAccount`].
fn resolve_genesis_signer_source(
    args: &DeployCArgs,
    context: &NetworkContext,
    profile_name: &str,
) -> Result<(String, Option<stellar_xdr::ScVal>), WalletError> {
    if let Some(g_strkey) = &args.initial_signer {
        if let Err(e) = stellar_strkey::ed25519::PublicKey::from_string(g_strkey) {
            return Err(WalletError::Validation(ValidationError::address_check(
                format!("--initial-signer: {e}"),
            )));
        }
        return Ok((g_strkey.clone(), None));
    }

    if let Some(credential_name) = &args.signer_webauthn {
        let verifier_registry = open_verifier_registry()?;
        let network_passphrase = context.network_passphrase();
        let verifier_entry = verifier_registry
            .webauthn_verifier_for(network_passphrase)
            .ok_or_else(|| {
                WalletError::Validation(ValidationError::address_check("network: no WebAuthn verifier deployed; run: smart-account deploy-webauthn-verifier"))
            })?;
        let verifier_sc_addr =
            parse_c_strkey_to_smart_account(&verifier_entry.address).map_err(|e| {
                WalletError::SmartAccount {
                    wire_code: e.wire_code(),
                    message: VERIFIER_REGISTRY_ADDRESS_INVALID.to_owned(),
                }
            })?;

        validate_path_component_ascii_safe(profile_name).map_err(|reason| {
            WalletError::Validation(ValidationError::address_check(format!(
                "the profile name is not a valid profile name: {reason}"
            )))
        })?;
        let creds_mgr = CredentialsManager::from_defaults_readonly(profile_name, "localhost")
            .map_err(|e| {
                WalletError::Validation(ValidationError::address_check(format!(
                    "could not open passkeys registry: {e}"
                )))
            })?;
        let metadata = creds_mgr.show(credential_name).map_err(|_| {
            WalletError::Validation(ValidationError::address_check("--signer-webauthn names a passkey credential that cannot be read; `stellar-agent credentials list` shows the registered credentials"))
        })?;
        let key_data = webauthn_signer_key_data(&metadata).map_err(|error| {
            WalletError::Validation(ValidationError::address_check(format!(
                "--signer-webauthn: {error}"
            )))
        })?;

        let scval = build_external_signer_scval(verifier_sc_addr, &key_data).map_err(|e| {
            WalletError::SmartAccount {
                wire_code: e.wire_code(),
                message: format!("--signer-webauthn ScVal encode: {e}"),
            }
        })?;
        return Ok((credential_name.clone(), Some(scval)));
    }

    if let Some(hex_pubkey) = &args.signer_ed25519 {
        let key_data = hex::decode(hex_pubkey).map_err(|_| {
            WalletError::Validation(ValidationError::address_check(
                "--signer-ed25519 is not valid hex",
            ))
        })?;
        if key_data.len() != 32 {
            return Err(WalletError::Validation(ValidationError::address_check(
                format!(
                    "--signer-ed25519 must decode to exactly 32 bytes (a raw Ed25519 public \
                     key), got {} bytes",
                    key_data.len()
                ),
            )));
        }

        let verifier_c_strkey = if let Some(explicit) = &args.verifier {
            explicit.clone()
        } else {
            let verifier_registry = open_verifier_registry()?;
            let network_passphrase = context.network_passphrase();
            verifier_registry
                .ed25519_verifier_for(network_passphrase)
                .map(|entry| entry.address.clone())
                .ok_or_else(|| {
                    WalletError::Validation(ValidationError::address_check("network: no Ed25519 verifier registered; run: smart-account deploy-ed25519-verifier (or pass --verifier)"))
                })?
        };
        let verifier_sc_addr =
            parse_c_strkey_to_smart_account(&verifier_c_strkey).map_err(|e| {
                WalletError::SmartAccount {
                    wire_code: e.wire_code(),
                    message: ED25519_VERIFIER_ADDRESS_INVALID.to_owned(),
                }
            })?;
        let scval = build_external_signer_scval(verifier_sc_addr, &key_data).map_err(|e| {
            WalletError::SmartAccount {
                wire_code: e.wire_code(),
                message: format!("--signer-ed25519 ScVal encode: {e}"),
            }
        })?;
        return Ok((hex_pubkey.clone(), Some(scval)));
    }

    if let Some(verifier_c_strkey) = &args.signer_external {
        let key_data_hex = args.signer_key_data.as_deref().unwrap_or("");
        let key_data = hex::decode(key_data_hex).map_err(|_| {
            WalletError::Validation(ValidationError::address_check(
                "--signer-key-data is not valid hex",
            ))
        })?;
        if key_data.is_empty() {
            return Err(WalletError::Validation(ValidationError::address_check(
                "--signer-key-data must be non-empty",
            )));
        }
        let verifier_sc_addr = parse_c_strkey_to_smart_account(verifier_c_strkey).map_err(|e| {
            WalletError::SmartAccount {
                wire_code: e.wire_code(),
                message: format!("--signer-external: {e}"),
            }
        })?;
        let scval = build_external_signer_scval(verifier_sc_addr, &key_data).map_err(|e| {
            WalletError::SmartAccount {
                wire_code: e.wire_code(),
                message: format!("--signer-external ScVal encode: {e}"),
            }
        })?;
        return Ok((verifier_c_strkey.clone(), Some(scval)));
    }

    // Unreachable: the `genesis_signer_source` ArgGroup requires exactly one
    // of the four flags above.
    Err(WalletError::Validation(ValidationError::address_check(
        "no genesis signer source supplied",
    )))
}

// ─────────────────────────────────────────────────────────────────────────────
// Salt resolution
// ─────────────────────────────────────────────────────────────────────────────

/// Resolves the 32-byte salt from `--salt-hex` or generates a fresh-random one.
///
/// # Errors
///
/// Returns [`WalletError::Validation`] wrapping [`ValidationError::ConfigInvalid`]
/// if `--salt-hex` is provided but is not valid 64-char lowercase hex.
fn resolve_salt(args: &DeployCArgs) -> Result<[u8; 32], WalletError> {
    if let Some(hex) = &args.salt_hex {
        stellar_agent_core::hex::decode_hex32(hex).map_err(|_| {
            WalletError::Validation(ValidationError::ConfigInvalid {
                component: "--salt-hex",
                reason: format!(
                    "must be exactly 64 lowercase hex characters (32 bytes); got {} input bytes",
                    hex.len()
                ),
            })
        })
    } else {
        // Fresh-random salt via OS CSPRNG.
        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        Ok(salt)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Output helpers
// ─────────────────────────────────────────────────────────────────────────────

fn print_success(result: DeploymentResult, format: OutputFormat) {
    match format {
        OutputFormat::Table => {
            use stellar_agent_core::observability::redact_strkey_first5_last5;
            use stellar_agent_network::submit::redact_tx_hash;

            #[allow(clippy::print_stdout, reason = "CLI binary intentional user output")]
            {
                let smart_account = redact_strkey_first5_last5(&result.smart_account);
                let deployer = redact_strkey_first5_last5(&result.deployer_pubkey);
                println!("Smart account deployed: {smart_account}  (deployer {deployer})");

                // Redact salt to first-8-last-8. When salt is derived as
                // SHA256(credential_id) it is privacy-sensitive.
                let salt_display =
                    stellar_agent_core::hex::redact_hex_first8_last8(&result.salt_hex);
                println!("  salt_hex   {salt_display}");

                let wasm_display =
                    stellar_agent_core::hex::redact_hex_first8_last8(&result.wasm_hash);
                let uploaded = if result.wasm_uploaded { "yes" } else { "no" };
                println!("  wasm_hash  {wasm_display}  (uploaded: {uploaded})");

                if let Some(ref upload_tx) = result.upload_tx_hash {
                    println!("  upload_tx  {}", redact_tx_hash(upload_tx));
                }

                if let Some(ref tx_hash) = result.tx_hash {
                    println!("  tx_hash    {}", redact_tx_hash(tx_hash));
                } else {
                    println!("  tx_hash    (dry-run)");
                }

                if let Some(ledger) = result.ledger {
                    println!("  ledger     {ledger}");
                } else {
                    println!("  ledger     (dry-run)");
                }

                println!(
                    "  fee/op     {} stroops  ({})",
                    result.selected_fee_per_op_stroops, result.selected_fee_percentile
                );
            }
        }
        _ => render_json(&Envelope::ok(result)),
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use std::fs;
    use std::path::{Path, PathBuf};

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::Value;
    use serial_test::serial;
    use stellar_agent_core::profile::schema::Profile;
    use tempfile::TempDir;

    use super::*;
    use base64::Engine as _;

    const INITIAL_SIGNER_G: &str = "GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N";

    fn profile_with_audit_path(name: &str, audit_path: PathBuf) -> Profile {
        Profile::builder_testnet_named(
            name,
            "stellar-agent-signer",
            name,
            "stellar-agent-nonce",
            name,
        )
        .audit_log_path(audit_path)
        .build()
    }

    fn install_audit_key(profile: &Profile) {
        let entry_ref = &profile.audit_log_hash_chain_key_id;
        let entry = keyring_core::Entry::new(&entry_ref.service, &entry_ref.account).unwrap();
        entry
            .set_password(&URL_SAFE_NO_PAD.encode([0x42u8; 32]))
            .unwrap();
    }

    fn audit_key_test_profile(name: &str) -> Profile {
        Profile::builder_testnet_named(
            name,
            "stellar-agent-signer",
            name,
            "stellar-agent-nonce",
            name,
        )
        .build()
    }

    /// A non-interactive Windows session (the `ERROR_NO_SUCH_LOGON_SESSION`
    /// shape injected at the audit-key coordinates) must surface as
    /// `auth.keyring_interactive_session_required`, not `auth.keyring_not_found`.
    #[test]
    #[serial]
    fn load_audit_hmac_key_surfaces_interactive_session_required() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let profile = audit_key_test_profile("deploy-c-audit-no-logon-test");
        let entry_ref = &profile.audit_log_hash_chain_key_id;
        stellar_agent_test_support::keyring_mock::inject_no_logon_session(
            &entry_ref.service,
            &entry_ref.account,
        )
        .unwrap();

        let err = stellar_agent_network::keyring::keyed_audit_access(
            &profile,
            "deploy-c-audit-no-logon-test",
            stellar_agent_core::audit_log::BindingCheck::Enforce,
        )
        .unwrap_err();
        assert_eq!(err.code(), "auth.keyring_interactive_session_required");
    }

    /// A platform-store failure at the audit-key coordinates must surface as
    /// `auth.keyring_platform_error`, not `auth.keyring_not_found`.
    #[test]
    #[serial]
    fn load_audit_hmac_key_surfaces_platform_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let profile = audit_key_test_profile("deploy-c-audit-platform-err-test");
        let entry_ref = &profile.audit_log_hash_chain_key_id;
        stellar_agent_test_support::keyring_mock::inject_error(
            &entry_ref.service,
            &entry_ref.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                "simulated platform failure",
            ))),
        )
        .unwrap();

        let err = stellar_agent_network::keyring::keyed_audit_access(
            &profile,
            "deploy-c-audit-platform-err-test",
            stellar_agent_core::audit_log::BindingCheck::Enforce,
        )
        .unwrap_err();
        assert_eq!(err.code(), "auth.keyring_platform_error");
    }

    const TEST_DEPLOYER_ENV_VAR: &str = "__STELLAR_AGENT_TEST_DEPLOY_C_SKEY";

    // A deterministic, testnet-only deployer S-strkey derived at runtime from a
    // fixed seed, so no secret-shaped literal is committed to source. The
    // deploy_c dry-run only needs a valid source key; it does not assert any
    // specific deployer address.
    fn test_deployer_skey() -> String {
        stellar_strkey::ed25519::PrivateKey::from_payload(&[0x42u8; 32])
            .expect("32-byte test seed must encode as S-strkey")
            .as_unredacted()
            .to_string()
            .as_str()
            .to_owned()
    }

    /// RAII guard that sets an environment variable for the duration of a test
    /// and removes it on drop.  Tests using this guard must be annotated with
    /// `#[serial]` to prevent concurrent env mutation.
    struct EnvGuard {
        var: &'static str,
    }

    #[allow(
        unsafe_code,
        reason = "test-only process environment override; #[serial] prevents sibling mutation"
    )]
    impl EnvGuard {
        fn set(var: &'static str, value: &str) -> Self {
            // SAFETY: serialised by #[serial]; no concurrent env access.
            unsafe {
                std::env::set_var(var, value);
            }
            Self { var }
        }
    }

    #[allow(
        unsafe_code,
        reason = "test-only environment cleanup; panic-safe via Drop"
    )]
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // SAFETY: same as set(); serialised by #[serial].
            unsafe {
                std::env::remove_var(self.var);
            }
        }
    }

    fn deploy_args(profile: Option<String>, dry_run: bool) -> (DeployCArgs, EnvGuard) {
        let guard = EnvGuard::set(TEST_DEPLOYER_ENV_VAR, &test_deployer_skey());
        let args = DeployCArgs {
            initial_signer: Some(INITIAL_SIGNER_G.to_owned()),
            signer_webauthn: None,
            signer_ed25519: None,
            verifier: None,
            signer_external: None,
            signer_key_data: None,
            accept_no_delegated_fallback: false,
            deployer_secret_env: Some(TEST_DEPLOYER_ENV_VAR.to_owned()),
            sign_with_ledger: false,
            account_index: 0,
            salt_hex: Some("11".repeat(32)),
            profile,
            salt_random: false,
            network: Some(TargetNetwork::Testnet),
            rpc_url: Some("http://127.0.0.1:9".to_owned()),
            fee: Some("100".to_owned()),
            timeout_seconds: 1,
            output: OutputFormat::DEFAULT,
            dry_run,
        };
        (args, guard)
    }

    fn read_jsonl(path: &Path) -> Vec<Value> {
        let content = fs::read_to_string(path).unwrap_or_default();
        content
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// `--signer-ed25519` (External-shaped genesis) without
    /// `--accept-no-delegated-fallback` is refused before any RPC, registry,
    /// or credential lookup.
    #[tokio::test]
    #[serial]
    async fn deploy_c_external_genesis_without_ack_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let (mut args, _env_guard) = deploy_args(None, true);
        args.initial_signer = None;
        args.signer_ed25519 = Some("11".repeat(32));
        args.accept_no_delegated_fallback = false;

        let code = run_with_dependencies(
            &args,
            |_| Ok(Profile::builder_testnet("signer", "default", "nonce", "default").build()),
            || Ok(()),
        )
        .await;
        assert_eq!(
            code, 1,
            "External-only genesis without the ack flag must be refused"
        );
    }

    /// A `--salt-hex` of 64 hex characters decodes to its 32 bytes; any other
    /// value refuses with `validation.config_invalid`.
    #[test]
    #[serial]
    fn resolve_salt_decodes_or_refuses_the_salt_hex() {
        let (mut args, _env_guard) = deploy_args(None, true);
        assert_eq!(resolve_salt(&args).unwrap(), [0x11; 32]);
        args.salt_hex = Some("zz".repeat(32));
        let error = resolve_salt(&args).unwrap_err();
        assert_eq!(error.code(), "validation.config_invalid");
    }

    /// A multibyte `--salt-hex` reports its input length in bytes, not
    /// characters.
    #[test]
    #[serial]
    fn salt_hex_length_error_counts_bytes() {
        let (mut args, _env_guard) = deploy_args(None, true);
        args.salt_hex = Some(format!("é{}", "a".repeat(61)));
        let error = resolve_salt(&args).unwrap_err();
        assert_eq!(
            error.to_string(),
            "configuration invalid for '--salt-hex': must be exactly 64 lowercase hex characters \
             (32 bytes); got 63 input bytes"
        );
    }

    /// `--signer-external` without `--signer-key-data` is a clap grammar
    /// error (the `requires` constraint), not a runtime refusal.
    #[test]
    fn deploy_c_args_signer_external_requires_key_data() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Harness {
            #[command(flatten)]
            args: DeployCArgs,
        }
        let result = Harness::try_parse_from([
            "test",
            "--signer-external",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--accept-no-delegated-fallback",
            "--deployer-secret-env",
            "__STELLAR_AGENT_DEPLOY_C_DUMMY",
        ]);
        assert!(
            result.is_err(),
            "--signer-external without --signer-key-data must be a clap parse error"
        );
    }

    /// The `genesis_signer_source` ArgGroup refuses supplying both
    /// `--initial-signer` and `--signer-ed25519`.
    #[test]
    fn deploy_c_args_genesis_signer_source_is_mutually_exclusive() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Harness {
            #[command(flatten)]
            args: DeployCArgs,
        }
        let result = Harness::try_parse_from([
            "test",
            "--initial-signer",
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "--signer-ed25519",
            "11".repeat(32).as_str(),
            "--accept-no-delegated-fallback",
            "--deployer-secret-env",
            "__STELLAR_AGENT_DEPLOY_C_DUMMY",
        ]);
        assert!(
            result.is_err(),
            "--initial-signer and --signer-ed25519 must be mutually exclusive"
        );
    }

    #[test]
    #[serial]
    fn open_profile_audit_writer_uses_profile_keyring_and_path() {
        stellar_agent_test_support::keyring_mock::install().ok();

        let dir = TempDir::new().unwrap();
        let profile_name = "deploy-c-audit-open-test";
        let profile =
            profile_with_audit_path(profile_name, dir.path().join("deploy-c-audit.jsonl"));
        install_audit_key(&profile);

        let writer = open_profile_audit_writer_via_registry(profile_name, &profile).unwrap();
        drop(writer);

        assert!(
            profile.audit_log_path.exists(),
            "audit writer should create the profile audit log path"
        );
    }

    #[test]
    #[serial]
    fn open_profile_audit_writer_preserves_access_and_writer_error_mapping() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();

        let dir = TempDir::new().unwrap();
        let unminted_name = "deploy-c-unminted-key";
        let unminted_profile =
            profile_with_audit_path(unminted_name, dir.path().join("unminted.jsonl"));
        let expected_code = stellar_agent_network::keyring::keyed_audit_access(
            &unminted_profile,
            unminted_name,
            stellar_agent_core::audit_log::BindingCheck::Enforce,
        )
        .unwrap_err()
        .code();
        let err =
            open_profile_audit_writer_via_registry(unminted_name, &unminted_profile).unwrap_err();
        assert_eq!(err.code(), expected_code);

        let bound_name = "deploy-c-binding-changed";
        let mut bound_profile = profile_with_audit_path(bound_name, dir.path().join("bound.jsonl"));
        install_audit_key(&bound_profile);
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(bound_name)
            .store(&stellar_agent_core::audit_log::AuditBinding::for_profile(
                &bound_profile,
            ))
            .unwrap();
        bound_profile.audit_log_path = dir.path().join("repointed").join("bound.jsonl");
        let binding_err =
            open_profile_audit_writer_via_registry(bound_name, &bound_profile).unwrap_err();
        assert_eq!(binding_err.code(), "audit.log_binding_changed");

        let locked_name = "deploy-c-locked-writer";
        let locked_profile = profile_with_audit_path(locked_name, dir.path().join("locked.jsonl"));
        install_audit_key(&locked_profile);
        let access = stellar_agent_network::keyring::keyed_audit_access(
            &locked_profile,
            locked_name,
            stellar_agent_core::audit_log::BindingCheck::Enforce,
        )
        .unwrap();
        let _holder =
            AuditWriter::open(locked_profile.audit_log_path.clone(), Some(access)).unwrap();
        let locked_err =
            open_profile_audit_writer_via_registry(locked_name, &locked_profile).unwrap_err();
        assert!(
            locked_err.message().contains("audit.writer_open_failed"),
            "{locked_err}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn deploy_c_dry_run_with_profile_opens_writer_but_emits_no_entries() {
        stellar_agent_test_support::keyring_mock::install().ok();

        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let profile = profile_with_audit_path(
            "deploy-c-audit-dry-run-test",
            dir.path().join("deploy-c-dry-run.jsonl"),
        );
        install_audit_key(&profile);

        let (args, _env_guard) = deploy_args(Some("deploy-c-audit-dry-run-test".to_owned()), true);
        let profile_for_loader = profile.clone();
        crate::common::render::take_rendered_for_test();
        let code = run_with_dependencies(
            &args,
            move |name| {
                assert_eq!(name, "deploy-c-audit-dry-run-test");
                Ok(profile_for_loader.clone())
            },
            || Ok(()),
        )
        .await;

        assert_eq!(code, 0);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        assert_eq!(rendered[0]["data"]["salt_hex"], "11".repeat(32));
        assert!(
            profile.audit_log_path.exists(),
            "profile-backed dry-run should still open the audit writer"
        );
        // The keyed writer opens the log with its entry-tag boundary row; the
        // dry-run itself appends nothing.
        let entries = read_jsonl(&profile.audit_log_path);
        assert!(
            entries.len() == 1 && entries[0]["kind"] == "audit_entry_tags_started",
            "deploy_smart_account dry-run invariant remains no audit entries: {entries:#?}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn deploy_c_profile_writer_emits_sa_raw_invocation_on_rpc_failure() {
        stellar_agent_test_support::keyring_mock::install().ok();

        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let profile = profile_with_audit_path(
            "deploy-c-audit-failure-test",
            dir.path().join("deploy-c-failure.jsonl"),
        );
        install_audit_key(&profile);

        let (args, _env_guard) = deploy_args(Some("deploy-c-audit-failure-test".to_owned()), false);
        let profile_for_loader = profile.clone();
        let code = run_with_dependencies(
            &args,
            move |name| {
                assert_eq!(name, "deploy-c-audit-failure-test");
                Ok(profile_for_loader.clone())
            },
            || Ok(()),
        )
        .await;

        assert_eq!(code, 1);
        let entries = read_jsonl(&profile.audit_log_path);
        let raw_invocations: Vec<_> = entries
            .iter()
            .filter(|entry| entry["kind"] == "sa_raw_invocation")
            .collect();
        assert_eq!(
            raw_invocations.len(),
            1,
            "profile writer should receive exactly one failure audit entry: {entries:#?}"
        );
        assert_eq!(raw_invocations[0]["result"], "pre_submission_refused");
        assert!(
            raw_invocations[0]["wire_code"]
                .as_str()
                .is_some_and(|wire_code| wire_code.starts_with("sa.")),
            "wire_code should preserve the smart-account error namespace"
        );
    }
    #[tokio::test]
    #[serial]
    async fn deploy_c_loads_once_with_and_without_profile() {
        stellar_agent_test_support::keyring_mock::install().ok();
        let _env = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        for selected in [None, Some("load-once".to_owned())] {
            let name = selected.as_deref().unwrap_or("default");
            let profile = profile_with_audit_path(name, dir.path().join(format!("{name}.jsonl")));
            install_audit_key(&profile);
            let calls = std::cell::Cell::new(0);
            let (args, _seed) = deploy_args(selected, true);
            let code = run_with_dependencies(
                &args,
                |_| {
                    calls.set(calls.get() + 1);
                    Ok(profile.clone())
                },
                || Ok(()),
            )
            .await;
            assert_eq!(calls.get(), 1, "the command loads its profile exactly once");
            assert_eq!(code, 0);
        }

        // A protected profile whose file is gone keeps its latch.
        let profile = Profile::builder_testnet_named("latched", "s", "a", "n", "a")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .build();
        let (args, _seed) = deploy_args(Some("latched".to_owned()), true);
        crate::common::render::take_rendered_for_test();
        let code = run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(())).await;
        assert_eq!(code, 1);
        assert_eq!(
            crate::common::render::take_rendered_for_test()[0]["error"]["code"],
            "profile.protected_writes_unavailable"
        );
    }

    #[test]
    #[serial]
    fn deploy_c_webauthn_source_enforces_key_and_id_bounds() {
        use stellar_agent_smart_account::verifiers::VerifierRegistry;
        use stellar_xdr::{ScBytes, ScVal, ScVec};

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile_name = "deploy-c-bounds";
        let profile = audit_key_test_profile(profile_name);
        let net_ctx = NetworkContext::from_profile(&profile);
        let verifier_str = stellar_strkey::Contract([0x35; 32])
            .to_string()
            .as_str()
            .to_owned();
        let expected_verifier = parse_c_strkey_to_smart_account(&verifier_str).unwrap();

        let mut registry = VerifierRegistry::open_at(sandbox.path().join("networks.toml")).unwrap();
        registry
            .record_webauthn_verifier(net_ctx.network_passphrase(), verifier_str, "h".into())
            .unwrap();
        registry.persist().unwrap();

        let write_cred = |key_b64: Option<&str>, id_b64: &str| {
            let dir = sandbox.path().join("passkeys");
            fs::create_dir_all(&dir).unwrap();
            let mut toml = format!(
                "[[credentials]]\ncredential_name = \"genesis-pk\"\ncredential_id_b64url = \
                 \"{id_b64}\"\nrp_id = \"localhost\"\ntransports = \"\"\nregistered_at_unix_ms = 0\n"
            );
            if let Some(key) = key_b64 {
                toml.push_str(&format!("public_key_sec1_b64 = \"{key}\"\n"));
            }
            fs::write(dir.join(format!("{profile_name}.toml")), toml).unwrap();
        };

        let (mut args, _seed) = deploy_args(Some(profile_name.to_owned()), true);
        args.initial_signer = None;
        args.signer_webauthn = Some("genesis-pk".to_owned());

        let mut valid_key = [0x55_u8; 65];
        valid_key[0] = 0x04;
        let valid_key_b64 = URL_SAFE_NO_PAD.encode(valid_key);

        for id_len in [1_usize, 191_usize] {
            let id = vec![0x68_u8; id_len];
            let id_b64 = URL_SAFE_NO_PAD.encode(&id);
            let expected_bytes = [valid_key.as_slice(), id.as_slice()].concat();
            write_cred(Some(&valid_key_b64), &id_b64);

            let (label, scval_opt) =
                resolve_genesis_signer_source(&args, &net_ctx, profile_name).unwrap();
            assert_eq!(label, "genesis-pk");
            let elems = match scval_opt.expect("External ScVal") {
                ScVal::Vec(Some(ScVec(elems))) => Some(elems),
                _ => None,
            }
            .expect("deploy-c External signer must be ScVal::Vec");
            assert!(
                matches!(&elems[0], ScVal::Symbol(s) if s.to_utf8_string_lossy() == "External")
            );
            assert!(matches!(&elems[1], ScVal::Address(a) if *a == expected_verifier));
            assert!(
                matches!(&elems[2], ScVal::Bytes(ScBytes(b)) if b.as_slice() == expected_bytes.as_slice()),
                "deploy-c id_len={id_len}"
            );
        }

        let bad_marker = {
            let mut k = [0x55_u8; 65];
            k[0] = 0x02;
            URL_SAFE_NO_PAD.encode(k)
        };
        let id_16 = URL_SAFE_NO_PAD.encode([0x68_u8; 16]);
        let id_192 = URL_SAFE_NO_PAD.encode([0x68_u8; 192]);
        for (key_b64, id_b64, expected_text) in [
            (
                None,
                id_16.as_str(),
                "credential is missing public_key_sec1_b64 (delete and re-register)",
            ),
            (
                Some(bad_marker.as_str()),
                id_16.as_str(),
                "public_key_sec1_b64 is not an uncompressed SEC1 point (first byte must be 0x04)",
            ),
            (
                Some(valid_key_b64.as_str()),
                "",
                "credential_id_b64url is empty (corrupted credential store entry; delete and re-register)",
            ),
            (
                Some(valid_key_b64.as_str()),
                id_192.as_str(),
                "resolved pubkey_data is 257 bytes, max is 256 (OZ MAX_EXTERNAL_KEY_SIZE)",
            ),
        ] {
            write_cred(key_b64, id_b64);
            let err = resolve_genesis_signer_source(&args, &net_ctx, profile_name)
                .expect_err("deploy-c must reject malformed passkey");
            assert_eq!(err.code(), "validation.address_invalid");
            assert_eq!(
                err.to_string(),
                format!("--signer-webauthn: {expected_text}")
            );
        }
    }
}
