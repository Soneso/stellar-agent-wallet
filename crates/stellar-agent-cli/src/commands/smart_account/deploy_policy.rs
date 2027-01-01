//! `stellar-agent smart-account deploy-policy` subcommand.
//!
//! Unified deploy verb for the three OZ policy contracts this wallet
//! vendors: `--kind simple-threshold`, `--kind spending-limit`, `--kind
//! weighted-threshold`. Each kind is a per-network singleton: one deployed
//! instance serves every account and context rule on the network.
//!
//! `--kind spending-limit` routes to the same substrate as the standalone
//! `smart-account deploy-spending-limit-policy` verb (which remains
//! available unchanged); the two are equivalent for that kind.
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
//! # Protected profiles
//!
//! Deployment refuses mainnet and protected testnet before building the
//! network context, including on a dry run.
//!
//! # Dry-run mode (`--dry-run`)
//!
//! Computes the derived policy C-strkey without any network access.
//!
//! # Idempotency
//!
//! If the registry already contains an entry for the target network + kind
//! with the same `wasm_sha256`, the command returns immediately with
//! `status: "already_deployed"` and no RPC traffic.

use std::time::Duration;

use clap::{ArgGroup, Args};
use stellar_agent_core::envelope::OutputFormat;
use stellar_agent_smart_account::DEFAULT_TIMEOUT_SECONDS;
use stellar_agent_smart_account::deployment::{PolicyDeployArgs, PolicyDeployKind, deploy_policy};
use tracing::info;

use super::deploy::{DeployFlags, DeployedContract, Preflight, Refusal, preflight, print_success};
use crate::common::network::{EndpointUrlFlag, TargetNetwork};

// ─────────────────────────────────────────────────────────────────────────────
// PolicyKindArg: the CLI `--kind` value enum
// ─────────────────────────────────────────────────────────────────────────────

/// Selects which policy contract `smart-account deploy-policy` deploys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum PolicyKindArg {
    /// OZ `multisig-threshold-policy-example` (unweighted signer-count threshold).
    #[value(name = "simple-threshold")]
    SimpleThreshold,
    /// OZ `multisig-spending-limit-policy-example`. Routes to the same
    /// substrate as `smart-account deploy-spending-limit-policy`.
    #[value(name = "spending-limit")]
    SpendingLimit,
    /// OZ `multisig-weighted-threshold-policy-example` (weighted-signer quorum).
    #[value(name = "weighted-threshold")]
    WeightedThreshold,
}

impl From<PolicyKindArg> for PolicyDeployKind {
    fn from(arg: PolicyKindArg) -> Self {
        match arg {
            PolicyKindArg::SimpleThreshold => Self::SimpleThreshold,
            PolicyKindArg::SpendingLimit => Self::SpendingLimit,
            PolicyKindArg::WeightedThreshold => Self::WeightedThreshold,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// DeployPolicyArgs
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `smart-account deploy-policy` subcommand.
///
/// Two mutually-exclusive deployer-source modes; one required (clap enforces
/// via the `deployer_group` arg-group).
#[non_exhaustive]
#[derive(Debug, Args)]
#[command(
    group(
        ArgGroup::new("deployer_group")
            .args(["deployer_secret_env", "sign_with_ledger"])
            .required(true)
    ),
)]
pub(super) struct DeployPolicyArgs {
    /// Profile name; falls back to the environment, then the default profile.
    #[arg(long, value_name = "NAME")]
    pub(super) profile: Option<String>,
    /// Which policy contract to deploy.
    #[arg(
        long,
        value_enum,
        value_name = "simple-threshold|spending-limit|weighted-threshold"
    )]
    kind: PolicyKindArg,

    /// Name of the environment variable holding the deployer S-strkey.
    ///
    /// Mutually exclusive with `--sign-with-ledger`.
    #[arg(long, value_name = "VAR", group = "deployer_group")]
    deployer_secret_env: Option<String>,

    /// Use the connected Ledger hardware wallet as the deployer.
    ///
    /// Mutually exclusive with `--deployer-secret-env`.
    #[arg(long, group = "deployer_group")]
    sign_with_ledger: bool,

    /// BIP-44 account index for Ledger derivation path (default 0).
    #[arg(long, default_value_t = 0_u32, value_name = "INDEX")]
    account_index: u32,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    network: Option<TargetNetwork>,

    /// The RPC endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    rpc_url: Option<String>,

    /// Base fee per operation in stroops, or `auto` / `auto:pNN` for `getFeeStats`
    /// automatic selection. Defaults to 100 stroops.
    #[arg(long, value_name = "STROOPS|auto[:pNN]")]
    fee: Option<String>,

    /// Submission timeout in seconds. Default: 60.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECONDS, value_name = "SECONDS")]
    timeout_seconds: u64,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    output: OutputFormat,

    /// Compute the derived policy C-strkey without any network access.
    #[arg(long)]
    dry_run: bool,
}

/// Runs the `smart-account deploy-policy` subcommand.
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
pub(super) async fn run(args: &DeployPolicyArgs) -> i32 {
    let Preflight {
        deployer,
        context,
        fee,
    } = match preflight(DeployFlags {
        verb: "deploy-policy",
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

    let deploy_args = PolicyDeployArgs {
        kind: args.kind.into(),
        deployer,
        network_passphrase: context.network_passphrase().to_owned(),
        rpc_url: context.rpc_url.clone(),
        timeout: Duration::from_secs(args.timeout_seconds),
        fee,
        dry_run: args.dry_run,
        registry_path_override: None,
    };

    // Deploy actions write no profile audit log.
    match deploy_policy(deploy_args, None).await {
        Ok(result) => {
            info!(
                kind = result.kind,
                policy = %stellar_agent_core::observability::redact_strkey_first5_last5(
                    &result.policy_address),
                wasm_sha256 = %stellar_agent_core::hex::redact_hex_first8_last8(
                    &result.policy_wasm_sha256),
                status = result.status,
                dry_run = args.dry_run,
                "deploy-policy: complete"
            );
            let subject = format!("Policy ({})", result.kind);
            let contract = DeployedContract {
                subject: &subject,
                address: &result.policy_address,
                wasm_sha256: &result.policy_wasm_sha256,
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

    use clap::Parser;
    use serial_test::serial;

    use super::*;

    #[derive(Parser)]
    struct DeployPolicyArgsHarness {
        #[command(flatten)]
        args: DeployPolicyArgs,
    }

    const TEST_DEPLOYER_ENV_VAR: &str = "__STELLAR_AGENT_TEST_DEPLOY_POLICY_SKEY";

    fn test_deployer_skey() -> String {
        stellar_strkey::ed25519::PrivateKey::from_payload(&[0x43u8; 32])
            .expect("32-byte test seed must encode as S-strkey")
            .as_unredacted()
            .to_string()
            .as_str()
            .to_owned()
    }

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

    fn dry_run_args(kind: PolicyKindArg) -> DeployPolicyArgs {
        DeployPolicyArgs {
            profile: None,
            kind,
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
        let mut args = dry_run_args(PolicyKindArg::SimpleThreshold);
        args.network = Some(TargetNetwork::Mainnet);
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
        let mut args = dry_run_args(PolicyKindArg::SimpleThreshold);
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

    #[tokio::test]
    #[serial]
    async fn deployment_uses_the_builtin_fee_even_with_a_profile_fee() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _guard = EnvGuard::set(TEST_DEPLOYER_ENV_VAR, &test_deployer_skey());
        let mut profile = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
            "deploy", "s", "a", "n", "a",
        )
        .build();
        profile.classic_fee_per_op_stroops = Some(250);
        stellar_agent_core::profile::loader::save_to_dir(
            "deploy",
            &profile,
            &stellar_agent_core::profile::schema::default_profile_dir().unwrap(),
        )
        .unwrap();
        for dry_run in [true, false] {
            let ready = preflight(DeployFlags {
                verb: "deploy-policy",
                profile: Some("deploy"),
                deployer_secret_env: Some(TEST_DEPLOYER_ENV_VAR),
                sign_with_ledger: false,
                account_index: 0,
                network: None,
                rpc_url: None,
                fee: None,
                dry_run,
            })
            .await
            .ok()
            .expect("deployment preflight failed");
            assert_eq!(ready.fee.stroops, 100);
            assert_eq!(ready.fee.percentile_label, "built_in_default");
        }
    }

    /// The dry-run path derives the policy address offline (no RPC, no
    /// registry write) for each of the three kinds.
    #[tokio::test]
    #[serial]
    async fn dry_run_derives_address_without_network_for_each_kind() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _guard = EnvGuard::set(TEST_DEPLOYER_ENV_VAR, &test_deployer_skey());
        for kind in [
            PolicyKindArg::SimpleThreshold,
            PolicyKindArg::SpendingLimit,
            PolicyKindArg::WeightedThreshold,
        ] {
            let args = dry_run_args(kind);
            let code = run(&args).await;
            assert_eq!(code, 0, "dry-run must succeed offline for {kind:?}");
        }
    }

    /// An unrecognised `--kind` value is a clap grammar error, not a runtime
    /// refusal.
    #[test]
    fn deploy_policy_args_unknown_kind_is_grammar_error() {
        let result = DeployPolicyArgsHarness::try_parse_from([
            "test",
            "--kind",
            "not-a-real-kind",
            "--deployer-secret-env",
            "__STELLAR_AGENT_TEST_DEPLOY_POLICY_GRAMMAR_DUMMY",
        ]);
        assert!(
            result.is_err(),
            "an unrecognised --kind value must be a clap parse error"
        );
    }

    /// Each of the three valid `--kind` values parses successfully.
    #[test]
    fn deploy_policy_args_kind_grammar_accepts_all_values() {
        for label in ["simple-threshold", "spending-limit", "weighted-threshold"] {
            let parsed = DeployPolicyArgsHarness::try_parse_from([
                "test",
                "--kind",
                label,
                "--deployer-secret-env",
                "__STELLAR_AGENT_TEST_DEPLOY_POLICY_GRAMMAR_DUMMY",
            ]);
            assert!(parsed.is_ok(), "--kind {label} must parse");
        }
    }

    /// `PolicyKindArg` converts to the matching `PolicyDeployKind` label.
    #[test]
    fn kind_arg_converts_to_deploy_kind() {
        assert_eq!(
            PolicyDeployKind::from(PolicyKindArg::SimpleThreshold).label(),
            "simple-threshold"
        );
        assert_eq!(
            PolicyDeployKind::from(PolicyKindArg::SpendingLimit).label(),
            "spending-limit"
        );
        assert_eq!(
            PolicyDeployKind::from(PolicyKindArg::WeightedThreshold).label(),
            "weighted-threshold"
        );
    }
}
