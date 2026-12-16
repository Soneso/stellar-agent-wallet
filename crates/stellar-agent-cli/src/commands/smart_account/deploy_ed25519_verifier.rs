//! `stellar-agent smart-account deploy-ed25519-verifier` subcommand.
//!
//! Deploys the vendored OZ Ed25519-verifier contract WASM to a Stellar network and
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
//! If the registry already contains an Ed25519-verifier entry for the target
//! network with the same `wasm_sha256`, the command returns immediately with
//! `status: "already_deployed"` and no RPC traffic.
//!
//! This is the verifier bootstrap CLI verb for first-class Ed25519 external
//! signers (`smart-account signers add --signer-ed25519`).

use std::time::Duration;

use clap::{ArgGroup, Args};
use stellar_agent_core::envelope::OutputFormat;
use stellar_agent_smart_account::DEFAULT_TIMEOUT_SECONDS;
use stellar_agent_smart_account::deployment::{Ed25519VerifierDeployArgs, deploy_ed25519_verifier};
use tracing::info;

use super::deploy::{DeployFlags, DeployedContract, Preflight, Refusal, preflight, print_success};
use crate::common::network::{EndpointUrlFlag, TargetNetwork};

// ─────────────────────────────────────────────────────────────────────────────
// DeployEd25519VerifierArgs
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `smart-account deploy-ed25519-verifier` subcommand.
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
pub struct DeployEd25519VerifierArgs {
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

/// Runs the `smart-account deploy-ed25519-verifier` subcommand.
///
/// Runs the shared deploy preflight, then delegates to
/// `deploy_ed25519_verifier`. Renders the result per `args.output`.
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
pub async fn run(args: &DeployEd25519VerifierArgs) -> i32 {
    let Preflight {
        deployer,
        context,
        fee,
    } = match preflight(DeployFlags {
        verb: "deploy-ed25519-verifier",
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

    let deploy_args = Ed25519VerifierDeployArgs {
        deployer,
        network_passphrase: context.network_passphrase().to_owned(),
        rpc_url: context.rpc_url.clone(),
        timeout: Duration::from_secs(args.timeout_seconds),
        fee,
        dry_run: args.dry_run,
        registry_path_override: None,
    };

    // Deploy actions write no profile audit log.
    match deploy_ed25519_verifier(deploy_args, None).await {
        Ok(result) => {
            info!(
                verifier = %stellar_agent_core::observability::redact_strkey_first5_last5(
                    &result.verifier_address),
                wasm_sha256 = %stellar_agent_core::hex::redact_hex_first8_last8(
                    &result.verifier_wasm_sha256),
                status = result.status,
                dry_run = args.dry_run,
                "deploy-ed25519-verifier: complete"
            );
            let contract = DeployedContract {
                subject: "Ed25519 verifier",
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

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    #![allow(clippy::expect_used, reason = "test-only")]
    #![allow(clippy::panic, reason = "test-only")]

    use serial_test::serial;

    use super::*;

    const TEST_DEPLOYER_ENV_VAR: &str = "__STELLAR_AGENT_TEST_DEPLOY_ED25519_SKEY";

    /// A deterministic, testnet-only deployer S-strkey derived at runtime from a
    /// fixed seed, so no secret-shaped literal is committed to source. The
    /// dry-run only needs a valid source key; it does not assert any specific
    /// deployer address.
    fn test_deployer_skey() -> String {
        stellar_strkey::ed25519::PrivateKey::from_payload(&[0x42u8; 32])
            .expect("32-byte test seed must encode as S-strkey")
            .as_unredacted()
            .to_string()
            .as_str()
            .to_owned()
    }

    /// RAII guard that sets an environment variable for the duration of a test
    /// and removes it on drop. Tests using this guard must be `#[serial]`.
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

    fn dry_run_args() -> DeployEd25519VerifierArgs {
        DeployEd25519VerifierArgs {
            profile: None,
            deployer_secret_env: Some(TEST_DEPLOYER_ENV_VAR.to_owned()),
            sign_with_ledger: false,
            account_index: 0,
            network: Some(TargetNetwork::Testnet),
            rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
            fee: None,
            timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
            output: OutputFormat::Json,
            dry_run: true,
        }
    }

    /// A mainnet profile exits 1 before any request reaches its endpoint.
    /// The binary tests in `tests/cli/profile_env_var_resolution.rs` pin the
    /// refusal's wire code.
    #[tokio::test]
    #[serial_test::serial]
    async fn mainnet_profile_reaches_no_endpoint() {
        let guard_rpc =
            stellar_agent_test_support::ConnectionCounter::start().expect("connection counter");
        let (_guard_dir, _guard_home, _guard_env) =
            crate::common::profile_access::test_fixtures::mainnet_guard_fixture(
                &guard_rpc.https_uri(),
            );
        let mut args = dry_run_args();
        args.network = Some(TargetNetwork::Mainnet);
        // No seed variable is set. This test observes exit 1 and an untouched
        // endpoint; the binary tests pin which stage refused.
        args.profile = Some("guard-mainnet".into());
        args.rpc_url = None;
        let code = run(&args).await;
        assert_eq!(code, 1, "a mainnet deploy must exit 1");
        assert_eq!(
            guard_rpc.accepted().expect("connection count"),
            0,
            "no connection may reach the profile's endpoint"
        );
    }

    /// `--network mainnet` with no profile exits 1 before any request reaches
    /// the endpoint `--rpc-url` names. The binary tests pin the wire code.
    #[tokio::test]
    #[serial_test::serial]
    async fn mainnet_flag_without_profile_reaches_no_endpoint() {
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
        let mut args = dry_run_args();
        args.network = Some(TargetNetwork::Mainnet);
        args.rpc_url = Some(guard_rpc.uri());
        let code = run(&args).await;
        assert_eq!(code, 1, "a mainnet deploy must exit 1");
        assert!(
            guard_rpc
                .received_requests()
                .await
                .expect("requests")
                .is_empty()
        );
    }

    /// The dry-run path derives the verifier address offline (no RPC, no
    /// registry write, no fee request even with `--fee auto`) and returns
    /// exit code 0.
    #[tokio::test]
    #[serial]
    async fn dry_run_derives_address_without_network() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _guard = EnvGuard::set(TEST_DEPLOYER_ENV_VAR, &test_deployer_skey());
        let rpc =
            stellar_agent_test_support::ConnectionCounter::start().expect("connection counter");
        let mut args = dry_run_args();
        args.rpc_url = Some(rpc.https_uri());
        args.fee = Some("auto".to_owned());
        let _ = crate::common::render::take_rendered_for_test();
        let code = run(&args).await;
        assert_eq!(code, 0, "dry-run must succeed offline with exit code 0");
        assert_eq!(rpc.accepted().expect("connection count"), 0);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "one envelope: {rendered:?}");
        assert_eq!(rendered[0]["data"]["status"], "dry_run");
    }
}
