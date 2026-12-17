//! `stellar-agent smart-account deploy-webauthn-verifier` subcommand.
//!
//! Deploys the vendored OZ WebAuthn-verifier contract WASM to a Stellar network and
//! records the resulting contract address in the wallet-local verifier registry
//! (`<canonical_data_root>/networks.toml`).
//!
//! # Signer modes
//!
//! ## Mode A (`--deployer-secret-env <VAR>`)
//!
//! Reads the deployer S-strkey from the named environment variable. The deployer
//! G-strkey is derived from the secret; must be pre-funded with at least the
//! deployment fee.
//!
//! ## Mode B (`--sign-with-ledger`)
//!
//! Uses a Ledger hardware wallet at the specified `--account-index`. The Ledger
//! device must have the Stellar app open.
//!
//! # Mainnet rejection
//!
//! Deployment on mainnet is structurally refused at the CLI layer before any RPC
//! or signing call. A mainnet profile returns `MainnetWriteForbidden` as soon
//! as its network context is built.
//!
//! # Dry-run mode (`--dry-run`)
//!
//! Computes the derived verifier C-strkey without any network access. Returns a
//! JSON envelope with `status: "dry_run"`, populated `verifier_address` and
//! `verifier_wasm_sha256`, and `null` for `tx_hash` / `ledger`.
//!
//! # Idempotency
//!
//! If the registry already contains an entry for the target network with the same
//! `wasm_sha256`, the command returns immediately with `status: "already_deployed"`
//! and no RPC traffic.
//!
//! This is the verifier bootstrap CLI verb for WebAuthn signers.

use std::time::Duration;

use clap::{ArgGroup, Args};
use stellar_agent_core::envelope::OutputFormat;
use stellar_agent_smart_account::DEFAULT_TIMEOUT_SECONDS;
use stellar_agent_smart_account::deployment::{
    WebAuthnVerifierDeployArgs, deploy_webauthn_verifier,
};
use tracing::info;

use super::deploy::{DeployFlags, DeployedContract, Preflight, Refusal, preflight, print_success};
use crate::common::network::{EndpointUrlFlag, TargetNetwork};

// ─────────────────────────────────────────────────────────────────────────────
// DeployWebAuthnVerifierArgs
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `smart-account deploy-webauthn-verifier` subcommand.
///
/// Two mutually-exclusive deployer-source modes; one required (clap enforces via
/// the `deployer_group` arg-group).
///
/// # Clap arg-groups
///
/// - `deployer_group` — exactly one of `--deployer-secret-env`,
///   `--sign-with-ledger`. Required.
#[non_exhaustive]
#[derive(Debug, Args)]
#[command(
    group(
        ArgGroup::new("deployer_group")
            .args(["deployer_secret_env", "sign_with_ledger"])
            .required(true)
    ),
)]
pub struct DeployWebAuthnVerifierArgs {
    /// Profile name; falls back to the environment, then the default profile.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,
    /// Name of the environment variable holding the deployer S-strkey.
    ///
    /// Mutually exclusive with `--sign-with-ledger`.
    /// The deployer G-strkey is derived from the S-strkey; the deployer account
    /// must be pre-funded.
    #[arg(long, value_name = "VAR", group = "deployer_group")]
    pub deployer_secret_env: Option<String>,

    /// Use the connected Ledger hardware wallet as the deployer.
    ///
    /// Mutually exclusive with `--deployer-secret-env`.
    /// The Ledger device must have the Stellar app open.
    #[arg(long, group = "deployer_group")]
    pub sign_with_ledger: bool,

    /// BIP-44 account index for Ledger derivation path (default 0).
    #[arg(long, default_value_t = 0_u32, value_name = "INDEX")]
    pub account_index: u32,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    pub network: Option<TargetNetwork>,

    /// The RPC endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub rpc_url: Option<String>,

    /// Base fee per operation in stroops, or `auto` / `auto:pNN` for `getFeeStats`
    /// automatic selection.
    ///
    /// Accepts:
    /// - `<integer>` — use that value as the explicit per-op fee in stroops.
    /// - `auto` — fetch `getFeeStats` and use the p95 percentile.
    /// - `auto:p50` / `auto:p75` / `auto:p95` / `auto:p99` — explicit percentile.
    /// - absent — use the profile default (100 stroops; Soroban resource fees
    ///   are set by simulation and are additional to this base).
    #[arg(long, value_name = "STROOPS|auto[:pNN]")]
    pub fee: Option<String>,

    /// Submission timeout in seconds. Default: 60.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECONDS, value_name = "SECONDS")]
    pub timeout_seconds: u64,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,

    /// Compute the derived verifier C-strkey without any network access.
    ///
    /// Returns a JSON envelope with `verifier_address`, `verifier_wasm_sha256`,
    /// and `status: "dry_run"`. `tx_hash` and `ledger` are absent. No signing,
    /// no RPC traffic.
    #[arg(long)]
    pub dry_run: bool,
}

/// Runs the `smart-account deploy-webauthn-verifier` subcommand.
///
/// Runs the shared deploy preflight, then delegates to
/// `deploy_webauthn_verifier`. Renders the result per `args.output`.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Errors
///
/// Never returns `Err`; all errors are captured into the envelope and the exit code.
///
/// # Panics
///
/// Never panics.
pub async fn run(args: &DeployWebAuthnVerifierArgs) -> i32 {
    let Preflight {
        deployer,
        context,
        fee,
    } = match preflight(DeployFlags {
        verb: "deploy-webauthn-verifier",
        profile: args.profile.as_deref(),
        deployer_secret_env: args.deployer_secret_env.as_deref(),
        sign_with_ledger: args.sign_with_ledger,
        account_index: args.account_index,
        network: args.network,
        rpc_url: args.rpc_url.as_deref(),
        fee: args.fee.as_deref(),
        dry_run: args.dry_run,
    })
    .await
    {
        Ok(ready) => ready,
        Err(refusal) => return refusal.print(args.output),
    };

    let deploy_args = WebAuthnVerifierDeployArgs {
        deployer,
        network_passphrase: context.network_passphrase().to_owned(),
        rpc_url: context.rpc_url.clone(),
        timeout: Duration::from_secs(args.timeout_seconds),
        fee,
        dry_run: args.dry_run,
        registry_path_override: None,
    };

    // Deploy actions write no profile audit log.
    match deploy_webauthn_verifier(deploy_args, None).await {
        Ok(result) => {
            info!(
                verifier = %stellar_agent_core::observability::redact_strkey_first5_last5(
                    &result.verifier_address),
                wasm_sha256 = %stellar_agent_core::hex::redact_hex_first8_last8(
                    &result.verifier_wasm_sha256),
                status = result.status,
                dry_run = args.dry_run,
                "deploy-webauthn-verifier: complete"
            );
            let contract = DeployedContract {
                subject: "WebAuthn verifier",
                address: &result.verifier_address,
                wasm_sha256: &result.verifier_wasm_sha256,
                status: result.status,
                tx_hash: result.tx_hash.as_deref(),
                ledger: result.ledger,
            };
            print_success(&result, &contract, args.output)
        }
        Err(e) => Refusal::from(&e).print(args.output),
    }
}
