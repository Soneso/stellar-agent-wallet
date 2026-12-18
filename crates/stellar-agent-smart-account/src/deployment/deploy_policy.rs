//! Unified `smart-account deploy-policy --kind <...>` deploy substrate.
//!
//! One verb, three policy kinds:
//!
//! - `simple-threshold`: deploys the vendored OZ
//!   `multisig-threshold-policy-example` WASM (embedded at
//!   [`crate::signers::policy_identification::THRESHOLD_POLICY_WASM`]).
//! - `spending-limit`: routes to
//!   [`mod@crate::deployment::deploy_spending_limit_policy`].
//! - `weighted-threshold`: deploys the vendored OZ
//!   `multisig-weighted-threshold-policy-example` WASM
//!   ([`crate::weighted_threshold_policy::WEIGHTED_THRESHOLD_POLICY_WASM`]).
//!
//! All three kinds share the same per-network-singleton deploy flow: runtime
//! SHA gate, idempotency check against the [`VerifierRegistry`](crate::verifiers::VerifierRegistry),
//! `UploadContractWasm` (conditional) + `CreateContractV2` (no
//! `__constructor` args, as none of the three policy contracts has one),
//! post-deploy wasm-hash verification, and registry recording. This mirrors
//! `deploy_spending_limit_policy.rs`'s deploy flow exactly; see that module's
//! rustdoc for the step-by-step narrative.
//!
//! # Deterministic salt
//!
//! Each kind uses its OWN salt domain prefix, so the three kinds derive
//! different contract addresses on the same network even for the same
//! deployer:
//! - simple-threshold: `"oz-simple-threshold-policy-v0.7.2-"`
//! - weighted-threshold: `"oz-weighted-threshold-policy-v0.7.2-"`
//! - spending-limit: `"oz-spending-limit-policy-v0.7.2-"` (defined in
//!   `deploy_spending_limit_policy.rs`).

use std::time::Duration;

use stellar_agent_core::audit_log::writer::AuditWriter;

use crate::SaError;
use crate::deployment::deploy::{DeployerKeypair, ResolvedFeePerOp, to_hex};
use crate::deployment::deploy_spending_limit_policy::{
    SpendingLimitPolicyDeployArgs, deploy_spending_limit_policy,
};
use crate::deployment::pipeline::{
    DeployLogSink, SingletonDeployInput, SingletonDeploySpec, run_singleton_deploy,
};
use crate::signers::policy_identification::{THRESHOLD_POLICY_WASM, THRESHOLD_POLICY_WASM_HASHES};
use crate::submit::refuse_mainnet_sa;
use crate::weighted_threshold_policy::{
    WEIGHTED_THRESHOLD_POLICY_WASM, WEIGHTED_THRESHOLD_POLICY_WASM_SHA256,
};

/// Salt-domain prefix for the simple-threshold-policy deploy.
///
/// Mirrors `POLICY_SALT_DOMAIN_PREFIX` in `deploy_spending_limit_policy.rs`:
/// the version suffix pins the salt to the OZ WASM version, so a future
/// policy bump produces a different address even on the same network with
/// the same deployer.
const SIMPLE_THRESHOLD_SALT_DOMAIN_PREFIX: &str = "oz-simple-threshold-policy-v0.7.2-";

/// Salt-domain prefix for the weighted-threshold-policy deploy.
const WEIGHTED_THRESHOLD_SALT_DOMAIN_PREFIX: &str = "oz-weighted-threshold-policy-v0.7.2-";

// ── Public types ──────────────────────────────────────────────────────────────

/// Selects which policy contract `deploy_policy` deploys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyDeployKind {
    /// OZ `multisig-threshold-policy-example` (unweighted signer-count threshold).
    SimpleThreshold,
    /// OZ `multisig-spending-limit-policy-example` (delegates to
    /// `deploy_spending_limit_policy`).
    SpendingLimit,
    /// OZ `multisig-weighted-threshold-policy-example` (weighted-signer quorum).
    WeightedThreshold,
}

impl PolicyDeployKind {
    /// Returns the CLI-facing kebab-case label (`--kind` value) for this kind.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::SimpleThreshold => "simple-threshold",
            Self::SpendingLimit => "spending-limit",
            Self::WeightedThreshold => "weighted-threshold",
        }
    }
}

/// Arguments for [`deploy_policy`].
pub struct PolicyDeployArgs {
    /// Which policy contract to deploy.
    pub kind: PolicyDeployKind,
    /// Deployer keypair (same three-mode shape as `DeploymentArgs::deployer`).
    pub deployer: DeployerKeypair,
    /// Stellar network passphrase.
    pub network_passphrase: String,
    /// Soroban RPC endpoint URL.
    pub rpc_url: String,
    /// Polling timeout for `submit_transaction_and_wait`.
    pub timeout: Duration,
    /// Pre-resolved base fee per operation in stroops.
    pub fee: ResolvedFeePerOp,
    /// If `true`, compute and return the derived contract address without any network access.
    pub dry_run: bool,
    /// Path override for the [`VerifierRegistry`](crate::verifiers::VerifierRegistry) (uses default OS path when `None`).
    pub registry_path_override: Option<std::path::PathBuf>,
}

/// Result of a successful [`deploy_policy`] call.
#[derive(Debug, Clone, serde::Serialize)]
#[non_exhaustive]
pub struct PolicyDeployResult {
    /// Which policy contract was (or would be) deployed.
    pub kind: &'static str,
    /// Deployed (or existing) policy contract C-strkey.
    pub policy_address: String,
    /// SHA-256 of the deployed WASM, 64-char lowercase hex.
    pub policy_wasm_sha256: String,
    /// Stellar network passphrase for which the policy was deployed.
    pub network_passphrase: String,
    /// Transaction hash of the `CreateContractV2` deploy transaction.
    ///
    /// `None` when `already_deployed` or `dry_run`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    /// Confirmed ledger sequence. `None` when `already_deployed` or `dry_run`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<u32>,
    /// Outcome label: `"deployed"`, `"already_deployed"`, or `"dry_run"`.
    pub status: &'static str,
}

// ── Public entry point ────────────────────────────────────────────────────────

/// Deploys the policy contract selected by `args.kind` and records the
/// address in the wallet-local [`VerifierRegistry`](crate::verifiers::VerifierRegistry).
///
/// `--kind spending-limit` delegates to [`deploy_spending_limit_policy`]
/// (including its own audit-log emission); the other two kinds run through the
/// shared per-network-singleton deploy substrate and emit their
/// `SaRawInvocation` audit row there.
///
/// # Errors
///
/// - [`SaError::MainnetWriteForbidden`]: `args.network_passphrase` names
///   mainnet or `args.rpc_url` is a mainnet-pattern endpoint; refused at
///   entry, before the deployer key is read, any request and any audit row,
///   dry runs included.
/// - [`SaError::SimpleThresholdPolicyProvenanceMismatch`] /
///   [`SaError::WeightedThresholdPolicyProvenanceMismatch`]: runtime SHA
///   gate failed.
/// - [`SaError::SimpleThresholdPolicySha256Drift`] /
///   [`SaError::WeightedThresholdPolicySha256Drift`]: registry has a
///   different sha256 for network.
/// - [`SaError::SpendingLimitPolicyProvenanceMismatch`] /
///   [`SaError::SpendingLimitPolicySha256Drift`]: for `--kind spending-limit`.
/// - [`SaError::NetworksTomlIo`] / [`SaError::NetworksTomlParse`]: registry
///   read/write failed.
/// - [`SaError::DeploymentFailed`]: Soroban deployment failed at one of the
///   canonical phases.
///
/// # Panics
///
/// Never panics.
pub async fn deploy_policy(
    args: PolicyDeployArgs,
    audit_writer: Option<&mut AuditWriter>,
) -> Result<PolicyDeployResult, SaError> {
    refuse_mainnet_sa(&args.network_passphrase, &args.rpc_url)?;

    match args.kind {
        PolicyDeployKind::SpendingLimit => {
            let inner = SpendingLimitPolicyDeployArgs {
                deployer: args.deployer,
                network_passphrase: args.network_passphrase,
                rpc_url: args.rpc_url,
                timeout: args.timeout,
                fee: args.fee,
                dry_run: args.dry_run,
                registry_path_override: args.registry_path_override,
            };
            let result = deploy_spending_limit_policy(inner, audit_writer).await?;
            Ok(PolicyDeployResult {
                kind: PolicyDeployKind::SpendingLimit.label(),
                policy_address: result.policy_address,
                policy_wasm_sha256: result.policy_wasm_sha256,
                network_passphrase: result.network_passphrase,
                tx_hash: result.tx_hash,
                ledger: result.ledger,
                status: result.status,
            })
        }
        PolicyDeployKind::SimpleThreshold => {
            let kind_label = PolicyDeployKind::SimpleThreshold.label();
            let spec = SingletonDeploySpec {
                log_sink: DeployLogSink::Policy(kind_label),
                wasm: THRESHOLD_POLICY_WASM,
                wasm_sha256: to_hex(&THRESHOLD_POLICY_WASM_HASHES[0]),
                salt_domain_prefix: SIMPLE_THRESHOLD_SALT_DOMAIN_PREFIX,
                address_derivation_prefix: "policy",
                provenance_mismatch: |expected, actual| {
                    SaError::SimpleThresholdPolicyProvenanceMismatch { expected, actual }
                },
                sha256_drift: |network, attempted| SaError::SimpleThresholdPolicySha256Drift {
                    network,
                    attempted,
                },
                existing_entry: |reg, net| {
                    reg.simple_threshold_policy_for(net)
                        .map(|e| (e.address.clone(), e.wasm_sha256.clone()))
                },
                record: |reg, net, addr, sha| reg.record_simple_threshold_policy(net, addr, sha),
            };
            deploy_wasm_policy(&spec, kind_label, args, audit_writer).await
        }
        PolicyDeployKind::WeightedThreshold => {
            let kind_label = PolicyDeployKind::WeightedThreshold.label();
            let spec = SingletonDeploySpec {
                log_sink: DeployLogSink::Policy(kind_label),
                wasm: WEIGHTED_THRESHOLD_POLICY_WASM,
                wasm_sha256: WEIGHTED_THRESHOLD_POLICY_WASM_SHA256.to_owned(),
                salt_domain_prefix: WEIGHTED_THRESHOLD_SALT_DOMAIN_PREFIX,
                address_derivation_prefix: "policy",
                provenance_mismatch: |expected, actual| {
                    SaError::WeightedThresholdPolicyProvenanceMismatch { expected, actual }
                },
                sha256_drift: |network, attempted| SaError::WeightedThresholdPolicySha256Drift {
                    network,
                    attempted,
                },
                existing_entry: |reg, net| {
                    reg.weighted_threshold_policy_for(net)
                        .map(|e| (e.address.clone(), e.wasm_sha256.clone()))
                },
                record: |reg, net, addr, sha| reg.record_weighted_threshold_policy(net, addr, sha),
            };
            deploy_wasm_policy(&spec, kind_label, args, audit_writer).await
        }
    }
}

async fn deploy_wasm_policy(
    spec: &SingletonDeploySpec,
    kind_label: &'static str,
    args: PolicyDeployArgs,
    audit_writer: Option<&mut AuditWriter>,
) -> Result<PolicyDeployResult, SaError> {
    let outcome = run_singleton_deploy(
        spec,
        SingletonDeployInput {
            deployer: args.deployer,
            network_passphrase: args.network_passphrase,
            rpc_url: args.rpc_url,
            timeout: args.timeout,
            fee: args.fee,
            dry_run: args.dry_run,
            registry_path_override: args.registry_path_override,
        },
        audit_writer,
    )
    .await?;

    Ok(PolicyDeployResult {
        kind: kind_label,
        policy_address: outcome.address,
        policy_wasm_sha256: outcome.wasm_sha256,
        network_passphrase: outcome.network_passphrase,
        tx_hash: outcome.tx_hash,
        ledger: outcome.ledger,
        status: outcome.status,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    #![allow(clippy::expect_used, reason = "test-only")]

    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::deployment::address::derive_smart_account_address;
    use crate::verifiers::VerifierRegistry;

    /// `PolicyDeployKind::label()` returns the exact `--kind` CLI value for
    /// each variant.
    #[test]
    fn kind_label_matches_cli_grammar() {
        assert_eq!(
            PolicyDeployKind::SimpleThreshold.label(),
            "simple-threshold"
        );
        assert_eq!(PolicyDeployKind::SpendingLimit.label(), "spending-limit");
        assert_eq!(
            PolicyDeployKind::WeightedThreshold.label(),
            "weighted-threshold"
        );
    }

    /// The simple-threshold and weighted-threshold salt domains differ from
    /// each other and from the spending-limit domain (defined in the sibling
    /// module), so the three kinds derive distinct addresses for the same
    /// deployer + network.
    #[test]
    fn salt_domains_are_distinct() {
        let passphrase = "Test SDF Network ; September 2015";
        let simple = format!("{SIMPLE_THRESHOLD_SALT_DOMAIN_PREFIX}{passphrase}");
        let weighted = format!("{WEIGHTED_THRESHOLD_SALT_DOMAIN_PREFIX}{passphrase}");
        let spending_limit = format!("oz-spending-limit-policy-v0.7.2-{passphrase}");

        assert_ne!(simple, weighted);
        assert_ne!(simple, spending_limit);
        assert_ne!(weighted, spending_limit);

        let simple_salt: [u8; 32] = Sha256::digest(simple.as_bytes()).into();
        let weighted_salt: [u8; 32] = Sha256::digest(weighted.as_bytes()).into();
        let spending_limit_salt: [u8; 32] = Sha256::digest(spending_limit.as_bytes()).into();
        assert_ne!(simple_salt, weighted_salt);
        assert_ne!(simple_salt, spending_limit_salt);
        assert_ne!(weighted_salt, spending_limit_salt);
    }

    /// The runtime SHA gate for the simple-threshold WASM passes for the
    /// embedded bytes (positive-path unit check; the negative path is
    /// exercised end-to-end by the deploy body's error return).
    #[test]
    fn simple_threshold_runtime_sha_gate_passes_for_embedded_wasm() {
        let mut h = Sha256::new();
        h.update(THRESHOLD_POLICY_WASM);
        let actual = to_hex(&h.finalize());
        assert_eq!(actual, to_hex(&THRESHOLD_POLICY_WASM_HASHES[0]));
    }

    /// The runtime SHA gate for the weighted-threshold WASM passes for the
    /// embedded bytes.
    #[test]
    fn weighted_threshold_runtime_sha_gate_passes_for_embedded_wasm() {
        let mut h = Sha256::new();
        h.update(WEIGHTED_THRESHOLD_POLICY_WASM);
        let actual = to_hex(&h.finalize());
        assert_eq!(actual, WEIGHTED_THRESHOLD_POLICY_WASM_SHA256);
    }

    /// `DeployerKeypair::from_signer` wrapping a fixed-seed software signer;
    /// returns `(g_strkey, deployer)`.
    async fn fixed_seed_deployer(seed: [u8; 32], label: &str) -> (String, DeployerKeypair) {
        use stellar_agent_network::{Signer as _, SoftwareSigningKey};
        use zeroize::Zeroizing;

        let signer = SoftwareSigningKey::new_from_zeroizing(Zeroizing::new(seed));
        // `.to_string()` on `stellar_strkey::ed25519::PublicKey` resolves to a
        // heapless `StringInner` in this workspace (multiple `stellar-strkey`
        // versions coexist); `.as_str().to_owned()` forces the real
        // `std::string::String`.
        let g_strkey = signer
            .public_key()
            .await
            .expect("public_key must succeed")
            .to_string()
            .as_str()
            .to_owned();
        (
            g_strkey,
            DeployerKeypair::from_signer(label.to_owned(), Box::new(signer)),
        )
    }

    /// `already_deployed` MUST return the registry's recorded address, not a
    /// freshly re-derived one: the salt derivation is keyed on the CALLING
    /// deployer, so a different deployer re-running `deploy_policy` against a
    /// registry populated by the FIRST deployer would otherwise get back an
    /// address that was never actually deployed on-chain.
    #[tokio::test]
    async fn already_deployed_returns_registry_address_not_caller_derived_address_on_deployer_mismatch()
     {
        let passphrase = "Test SDF Network ; September 2015";
        let (deployer_a_g, _deployer_a) = fixed_seed_deployer([0x11u8; 32], "deployer-a").await;
        let (_deployer_b_g, deployer_b) = fixed_seed_deployer([0x22u8; 32], "deployer-b").await;

        let wasm_sha256 = to_hex(&THRESHOLD_POLICY_WASM_HASHES[0]);
        let salt_input = format!("{SIMPLE_THRESHOLD_SALT_DOMAIN_PREFIX}{passphrase}");
        let salt: [u8; 32] = Sha256::digest(salt_input.as_bytes()).into();
        let deployer_a_address = derive_smart_account_address(&deployer_a_g, &salt, passphrase)
            .expect("deployer A address derivation must succeed");

        let tmp = tempfile::tempdir().expect("tempdir must succeed");
        let registry_path = tmp.path().join("networks.toml");
        {
            let mut registry = VerifierRegistry::open_at(registry_path.clone())
                .expect("registry open must succeed");
            registry
                .record_simple_threshold_policy(
                    passphrase,
                    deployer_a_address.clone(),
                    wasm_sha256.clone(),
                )
                .expect("recording deployer A's entry must succeed");
            registry.persist().expect("registry persist must succeed");
        }

        let result = deploy_policy(
            PolicyDeployArgs {
                kind: PolicyDeployKind::SimpleThreshold,
                deployer: deployer_b,
                network_passphrase: passphrase.to_owned(),
                rpc_url: "http://127.0.0.1:1".to_owned(),
                timeout: Duration::from_secs(1),
                fee: ResolvedFeePerOp {
                    stroops: 1_000_000,
                    percentile_label: "explicit".to_owned(),
                },
                dry_run: false,
                registry_path_override: Some(registry_path),
            },
            None,
        )
        .await
        .expect("already_deployed path must succeed without any network access");

        assert_eq!(
            result.status, "already_deployed",
            "matching sha256 must short-circuit to already_deployed"
        );
        assert_eq!(
            result.policy_address, deployer_a_address,
            "already_deployed must return the REGISTRY's recorded address (deployer A's), \
             not one re-derived from deployer B's (the caller's) pubkey"
        );
    }

    // ── Mainnet refusal before the deployer and the endpoint ────────────────

    #[tokio::test]
    async fn deployment_simulates_retry_busy() {
        crate::deployment::deploy::tests::check_deployment_busy(
            ("submit", "submit"),
            |url, timeout| async move {
                let registry = tempfile::TempDir::new().unwrap();
                let signer =
                    stellar_agent_network::signing::test_doubles::CountingSigner::new([0x61; 32]);
                deploy_policy(
                    PolicyDeployArgs {
                        deployer: crate::deployment::deploy::DeployerKeypair::from_signer(
                            "counting".to_owned(),
                            Box::new(signer),
                        ),
                        network_passphrase: stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE
                            .to_owned(),
                        rpc_url: url,
                        timeout,
                        fee: ResolvedFeePerOp {
                            stroops: 100,
                            percentile_label: "profile_default".to_owned(),
                        },
                        dry_run: false,
                        registry_path_override: Some(registry.path().join("networks.toml")),
                        kind: PolicyDeployKind::SimpleThreshold,
                    },
                    None,
                )
                .await
                .map(|_| ())
            },
        )
        .await;
    }

    /// Runs the deployment for `network_passphrase` with a counting deployer
    /// and a mock endpoint that answers nothing. Returns the result, the
    /// deployer's key accesses and the requests the endpoint received.
    async fn deploy_on(
        network_passphrase: &str,
        dry_run: bool,
    ) -> (Result<PolicyDeployResult, SaError>, usize, usize) {
        let server = wiremock::MockServer::start().await;
        let registry = tempfile::TempDir::new().unwrap();
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x61; 32]);
        let result = deploy_policy(
            PolicyDeployArgs {
                kind: PolicyDeployKind::SimpleThreshold,
                deployer: DeployerKeypair::from_signer(
                    "counting".to_owned(),
                    Box::new(signer.clone()),
                ),
                network_passphrase: network_passphrase.to_owned(),
                rpc_url: server.uri(),
                timeout: Duration::from_secs(1),
                fee: ResolvedFeePerOp {
                    stroops: 100,
                    percentile_label: "profile_default".to_owned(),
                },
                dry_run,
                registry_path_override: Some(registry.path().join("networks.toml")),
            },
            None,
        )
        .await;
        let requests = server.received_requests().await.unwrap().len();
        (result, signer.key_accesses(), requests)
    }

    #[tokio::test]
    async fn a_testnet_dry_run_reads_the_deployer_key_and_sends_nothing() {
        let (result, key_accesses, requests) =
            deploy_on(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE, true).await;

        assert_eq!(result.unwrap().status, "dry_run");
        assert_eq!(
            key_accesses, 1,
            "the dry run reads the deployer's public key"
        );
        assert_eq!(requests, 0);
    }

    #[tokio::test]
    async fn a_mainnet_deployment_is_refused_before_the_deployer_and_the_endpoint() {
        let (result, key_accesses, requests) = deploy_on(
            stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
            false,
        )
        .await;

        assert!(
            matches!(result, Err(SaError::MainnetWriteForbidden)),
            "{result:?}"
        );
        assert_eq!(key_accesses, 0);
        assert_eq!(requests, 0);
    }
}
