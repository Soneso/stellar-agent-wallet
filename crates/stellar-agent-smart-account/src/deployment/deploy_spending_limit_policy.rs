//! Spending-limit-policy contract deployment via Soroban `CreateContractV2`.
//!
//! Deploys the vendored OZ `multisig_spending_limit_policy_example.wasm` to a
//! Stellar network and records the resulting contract address in the wallet-local
//! [`VerifierRegistry`](crate::verifiers::VerifierRegistry) (`<canonical_data_root>/networks.toml`).
//!
//! # Per-network singleton
//!
//! The OZ policy keys all state by
//! `SpendingLimitStorageKey::AccountContext(smart_account, context_rule_id)`
//! (`packages/accounts/src/policies/spending_limit.rs:145-147`, SHA `a9c4216`),
//! so one deployed instance serves every account and every context rule on the
//! network.  The wallet deploys exactly one per network and re-uses it for every
//! typed `add-policy --kind spending-limit` install.
//!
//! # Deploy flow
//!
//! 1. **Runtime SHA gate**: re-verify
//!    `sha256(SPENDING_LIMIT_POLICY_WASM) == SPENDING_LIMIT_POLICY_WASM_SHA256`
//!    before any submission.  Refuses with
//!    [`SaError::SpendingLimitPolicyProvenanceMismatch`] on mismatch.  The
//!    `include_bytes!`-baked `&'static [u8]` is the same slice passed to
//!    `UploadContractWasm`; no TOCTOU window exists.
//! 2. **Idempotency check**: open the [`VerifierRegistry`](crate::verifiers::VerifierRegistry); if a
//!    spending-limit-policy entry already exists for the target network with the
//!    same `wasm_sha256`, return immediately with `status: "already_deployed"` and
//!    no RPC traffic.
//! 3. **Deploy**: `UploadContractWasm` (conditional on WASM not already on-chain) +
//!    `CreateContractV2(args: [])`.  The policy has no `__constructor`; no
//!    constructor args required.  Confirmed from OZ
//!    `examples/multisig-smart-account/spending-limit-policy/src/contract.rs`
//!    (SHA `a9c4216`) and `vendor/oz-spending-limit-policy/v0.7.2/PROVENANCE.md`,
//!    which export only the `Policy` trait methods (`enforce`, `install`,
//!    `uninstall`, `get_spending_limit_data`, `set_spending_limit`).
//! 4. **Record**: invoke [`VerifierRegistry::record_spending_limit_policy`](crate::verifiers::VerifierRegistry::record_spending_limit_policy) + persist.
//! 5. **Audit-log**: emit `SaRawInvocation` with `operation: "deploy_spending_limit_policy"`.
//!
//! # Deterministic salt
//!
//! Salt = `SHA256("oz-spending-limit-policy-v0.7.2-" || network_passphrase)`.
//! Using the WASM version string + passphrase as a salt domain means the same
//! deployer + WASM version will always produce the same contract address for a
//! given network.  A future WASM version bump changes the domain and thus the
//! address.
//!
//! # Mainnet guard
//!
//! The CLI handler structurally refuses mainnet BEFORE calling this function.
//! An additional passphrase check fires at `submit_transaction_and_wait`.
//!
//! # Reference cross-check
//!
//! - OZ `examples/multisig-smart-account/spending-limit-policy/src/contract.rs`
//!   (SHA `a9c4216`): the contract whose WASM this deploys; no `__constructor`.
//! - `deployment/pipeline.rs`: shared two-transaction upload/deploy substrate,
//!   post-deploy verification, and singleton registry/audit wrapper.

use std::time::Duration;

use stellar_agent_core::audit_log::writer::AuditWriter;

use crate::SaError;
use crate::deployment::deploy::{DeployerKeypair, ResolvedFeePerOp};
use crate::deployment::pipeline::{
    DeployLogSink, SingletonDeployInput, SingletonDeploySpec, run_singleton_deploy,
};
use crate::spending_limit_policy::{SPENDING_LIMIT_POLICY_WASM, SPENDING_LIMIT_POLICY_WASM_SHA256};

/// Deterministic-salt domain-prefix string for the spending-limit-policy deploy.
///
/// The deterministic salt is `SHA256(POLICY_SALT_DOMAIN_PREFIX || network_passphrase)`.
/// The version suffix in the prefix pins the salt to the OZ WASM version, so a
/// future policy bump produces a different address even on the same network with
/// the same deployer.  Pinned to a single `const` so a version bump touches one
/// site.
const POLICY_SALT_DOMAIN_PREFIX: &str = "oz-spending-limit-policy-v0.7.2-";

// ── Public types ──────────────────────────────────────────────────────────────

/// Arguments for [`deploy_spending_limit_policy`].
pub struct SpendingLimitPolicyDeployArgs {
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
    ///
    /// Populated by CLI tests via `STELLAR_AGENT_NETWORKS_TOML` env-var; production callers
    /// leave this `None` and rely on the env-var / OS-convention resolution inside
    /// [`VerifierRegistry::open`](crate::verifiers::VerifierRegistry::open).
    pub registry_path_override: Option<std::path::PathBuf>,
}

/// Result of a successful [`deploy_spending_limit_policy`] call.
#[derive(Debug, Clone, serde::Serialize)]
#[non_exhaustive]
pub struct SpendingLimitPolicyDeployResult {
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
    /// Confirmed ledger sequence.  `None` when `already_deployed` or `dry_run`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<u32>,
    /// Outcome label: `"deployed"`, `"already_deployed"`, or `"dry_run"`.
    pub status: &'static str,
}

// ── Public entry point ────────────────────────────────────────────────────────

/// Deploys the vendored OZ spending-limit-policy contract and records the address
/// in the wallet-local [`VerifierRegistry`](crate::verifiers::VerifierRegistry).
///
/// See the module-level documentation for the full deploy flow.
///
/// # Errors
///
/// - [`SaError::MainnetWriteForbidden`]: `args.network_passphrase` names
///   mainnet or `args.rpc_url` is a mainnet-pattern endpoint; refused at
///   entry, before the deployer key is read, any request and any audit row,
///   dry runs included.
/// - [`SaError::SpendingLimitPolicyProvenanceMismatch`]: runtime SHA gate failed.
/// - [`SaError::NetworksTomlIo`]: registry read/write failed.
/// - [`SaError::NetworksTomlParse`]: registry TOML invalid.
/// - [`SaError::SpendingLimitPolicySha256Drift`]: registry has different sha256 for network.
/// - [`SaError::DeploymentFailed`]: Soroban deployment failed at one of the 7 canonical phases.
///
/// # Panics
///
/// Never panics.
pub async fn deploy_spending_limit_policy(
    args: SpendingLimitPolicyDeployArgs,
    audit_writer: Option<&mut AuditWriter>,
) -> Result<SpendingLimitPolicyDeployResult, SaError> {
    let spec = SingletonDeploySpec {
        log_sink: DeployLogSink::SpendingLimitPolicy,
        wasm: SPENDING_LIMIT_POLICY_WASM,
        wasm_sha256: SPENDING_LIMIT_POLICY_WASM_SHA256.to_owned(),
        salt_domain_prefix: POLICY_SALT_DOMAIN_PREFIX,
        address_derivation_prefix: "policy",
        provenance_mismatch: |expected, actual| SaError::SpendingLimitPolicyProvenanceMismatch {
            expected,
            actual,
        },
        sha256_drift: |network, attempted| SaError::SpendingLimitPolicySha256Drift {
            network,
            attempted,
        },
        existing_entry: |reg, net| {
            reg.spending_limit_policy_for(net)
                .map(|e| (e.address.clone(), e.wasm_sha256.clone()))
        },
        record: |reg, net, addr, sha| reg.record_spending_limit_policy(net, addr, sha),
    };
    let outcome = run_singleton_deploy(
        &spec,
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

    Ok(SpendingLimitPolicyDeployResult {
        policy_address: outcome.address,
        policy_wasm_sha256: outcome.wasm_sha256,
        network_passphrase: outcome.network_passphrase,
        tx_hash: outcome.tx_hash,
        ledger: outcome.ledger,
        status: outcome.status,
    })
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    #![allow(clippy::expect_used, reason = "test-only")]

    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::deployment::deploy::to_hex;
    use crate::spending_limit_policy::{
        SPENDING_LIMIT_POLICY_WASM, SPENDING_LIMIT_POLICY_WASM_SHA256,
    };

    /// Asserts the runtime SHA gate fires correctly when the in-memory WASM
    /// bytes match the pinned const.  This is the positive-path assertion;
    /// the negative path is tested via the full deploy flow integration test.
    ///
    /// Uses the same logic as the gate in `pipeline::run_singleton_deploy_body`
    /// (reached from `deploy_spending_limit_policy` via
    /// `pipeline::run_singleton_deploy`) to provide a unit-level confidence check.
    #[test]
    fn runtime_sha_gate_passes_for_embedded_wasm() {
        let mut h = Sha256::new();
        h.update(SPENDING_LIMIT_POLICY_WASM);
        let actual = to_hex(&h.finalize());
        assert_eq!(
            actual, SPENDING_LIMIT_POLICY_WASM_SHA256,
            "runtime sha gate must pass for the embedded WASM bytes"
        );
    }

    /// Asserts the spending-limit-policy salt domain prefix differs from both
    /// verifier prefixes, so the policy derives a distinct address from the
    /// verifiers for the same deployer + network.
    #[test]
    fn salt_domain_prefix_differs_from_verifiers() {
        let passphrase = "Test SDF Network ; September 2015";
        let policy_domain = format!("{POLICY_SALT_DOMAIN_PREFIX}{passphrase}");
        let ed25519_domain = format!("oz-ed25519-verifier-v0.7.2-{passphrase}");
        let webauthn_domain = format!("oz-webauthn-verifier-v0.7.2-{passphrase}");

        let policy_salt: [u8; 32] = Sha256::digest(policy_domain.as_bytes()).into();
        let ed25519_salt: [u8; 32] = Sha256::digest(ed25519_domain.as_bytes()).into();
        let webauthn_salt: [u8; 32] = Sha256::digest(webauthn_domain.as_bytes()).into();

        assert_ne!(
            policy_salt, ed25519_salt,
            "policy vs ed25519 salt must differ"
        );
        assert_ne!(
            policy_salt, webauthn_salt,
            "policy vs webauthn salt must differ"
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
                deploy_spending_limit_policy(
                    SpendingLimitPolicyDeployArgs {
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
    ) -> (
        Result<SpendingLimitPolicyDeployResult, SaError>,
        usize,
        usize,
    ) {
        let server = wiremock::MockServer::start().await;
        let registry = tempfile::TempDir::new().unwrap();
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x61; 32]);
        let result = deploy_spending_limit_policy(
            SpendingLimitPolicyDeployArgs {
                deployer: crate::deployment::deploy::DeployerKeypair::from_signer(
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
