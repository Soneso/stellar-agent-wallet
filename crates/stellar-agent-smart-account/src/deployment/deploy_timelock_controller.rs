//! OZ `timelock-controller-example` v0.7.2 contract deployment.
//!
//! Deploys the vendored OZ `timelock_controller_example.wasm`
//! to a Stellar network. Unlike the WebAuthn-verifier deploy, the timelock controller
//! has a `__constructor` with role-setup arguments and is not recorded in a registry
//! (each deployment is distinct per role set + passphrase).
//!
//! # Deploy flow
//!
//! 1. **Runtime SHA gate**: re-verify `sha256(TIMELOCK_CONTROLLER_WASM) ==
//!    TIMELOCK_CONTROLLER_WASM_SHA256` before any submission.
//! 2. **Salt derivation**: `SHA256("oz-timelock-controller-v0.7.2-" || network_passphrase
//!    || first_proposer_strkey_or_empty)`. Including the first proposer in the domain
//!    separates deployments per-role-set on the same network and deployer.
//! 3. **Idempotency check**: attempt `getLedgerEntries` on the derived contract address.
//!    If the contract instance already exists, return `already_deployed` immediately.
//! 4. **Upload WASM** (conditional on WASM not already on-chain) via
//!    `HostFunction::UploadContractWasm`. Calls `simulate_transaction_envelope`,
//!    then assembles the final transaction with resource fee and `SorobanTransactionData`
//!    injected from the simulation response before signing and submitting.
//! 5. **Deploy** via `HostFunction::CreateContractV2` with constructor args:
//!    `(min_delay: u32, proposers: Vec<Address>, executors: Vec<Address>,
//!    admin: Option<Address>)`.
//! 6. **Return** the derived C-strkey.
//!
//! # Constructor args (OZ timelock-controller v0.7.2)
//!
//! Per `examples/timelock-controller/src/contract.rs:242-265` (SHA `a9c4216`):
//! - `min_delay: u32`: minimum ledger delay before ops can execute.
//! - `proposers: Vec<Address>`: accounts granted PROPOSER + CANCELLER roles.
//! - `executors: Vec<Address>`: accounts granted EXECUTOR role; empty = open execution.
//! - `admin: Option<Address>`: initial admin for role management; `None` = no external admin.
//!
//! # ScVal encoding (byte-layout citations)
//!
//! - `u32` → `ScVal::U32` per XDR `Stellar-types.x` (soroban-sdk `IntoVal<Env, Val>` for `u32`).
//! - `Vec<Address>` → `ScVal::Vec(Some(ScVec([ScVal::Address(...), ...])))` per soroban-sdk
//!   `IntoVal` for `Vec<T>`.
//! - `Option<Address>` → `ScVal::Address(...)` for `Some(a)`, `ScVal::Void` for `None`
//!   (soroban stdlib `Option<T>` Val ABI; NOT the contracttype enum form).
//!

use std::time::Duration;

use sha2::{Digest as _, Sha256};
use stellar_agent_core::rpc_budget::bound_stage;
use stellar_strkey::Contract as ContractStrkey;
use stellar_xdr::{
    AccountId, ContractDataDurability, ContractId, Hash, LedgerKey, LedgerKeyContractData,
    PublicKey as XdrPublicKey, ScAddress, ScVal, ScVec, Uint256, VecM,
};
use tracing::info;

use crate::SaError;
use crate::deployment::address::derive_smart_account_address;
use crate::deployment::deploy::{ResolvedFeePerOp, to_hex};
use crate::deployment::pipeline::{
    CreateContractParams, DeployClients, DeployTxProfile, UploadWasmParams, ensure_wasm_uploaded,
    execute_create_contract_v2, fetch_deployer_account,
};
use crate::managers::rules::parse_c_strkey_to_smart_account;
use crate::submit::refuse_mainnet_sa;

// ── Embedded WASM ─────────────────────────────────────────────────────────────

/// Vendored OZ `timelock-controller-example` v0.7.2 WASM.
///
/// Built from SHA `a9c4216` via `vendor/oz-timelock-controller/v0.7.2/build.sh`.
/// New timelock deployments use these v0.7.2 bytes; the ABI is unchanged from
/// v0.7.1.
pub const TIMELOCK_CONTROLLER_WASM: &[u8] =
    include_bytes!("../../vendor/oz-timelock-controller/v0.7.2/timelock_controller_example.wasm");

/// SHA-256 of [`TIMELOCK_CONTROLLER_WASM`], 64-char lowercase hex.
///
/// Pinned here, in the `timelock_controller_example.wasm` row of `WASM_PINS`
/// in `build.rs`, and in
/// `vendor/oz-timelock-controller/v0.7.2/PROVENANCE.md`. `build.rs` fails every
/// build unless the vendored file hashes to its row, the tests in
/// `src/vendored_wasm_tests.rs` fail unless this constant is the file's
/// sha256, and [`deploy_timelock_controller`] refuses unless
/// [`TIMELOCK_CONTROLLER_WASM`] hashes to it.
pub const TIMELOCK_CONTROLLER_WASM_SHA256: &str =
    "ef360d61a44648176f0aae923b9884c6ac5e5a9229af5eb8ab120e81cc4cc1f4";

/// Salt domain-separator prefix for the deterministic deploy salt.
///
/// Salt = `SHA256(TIMELOCK_SALT_DOMAIN_PREFIX || network_passphrase || first_proposer_or_empty)`.
/// Including the first proposer separates deployments per role-set on the same network.
///
/// The version suffix pins the salt to the vendored OZ WASM version, so a version bump
/// derives a different address even for the same network + deployer + role-set. This
/// keeps a new v0.7.2 deployment from colliding on-chain with a v0.7.1 timelock the same
/// deployer already deployed at the v0.7.1-domain address, and leaves that v0.7.1
/// timelock valid on-chain. Bumping the vendored WASM version bumps this literal.
const TIMELOCK_SALT_DOMAIN_PREFIX: &str = "oz-timelock-controller-v0.7.2-";

// ── Public types ──────────────────────────────────────────────────────────────

/// Arguments for [`deploy_timelock_controller`].
pub struct TimelockControllerDeployArgs {
    /// Deployer keypair (same three-mode shape as `DeploymentArgs::deployer`).
    pub deployer: crate::deployment::deploy::DeployerKeypair,
    /// Stellar network passphrase.
    pub network_passphrase: String,
    /// Soroban RPC endpoint URL.
    pub rpc_url: String,
    /// Polling timeout for `submit_transaction_and_wait`.
    pub timeout: Duration,
    /// Pre-resolved base fee per operation in stroops.
    pub fee: ResolvedFeePerOp,
    /// Minimum ledger delay before operations can execute.
    ///
    /// 0 = operations become executable immediately after scheduling.
    pub min_delay: u32,
    /// Accounts to grant PROPOSER + CANCELLER roles.
    ///
    /// Provide as G-strkeys; they will be encoded as `ScVal::Address`.
    pub proposers: Vec<String>,
    /// Accounts to grant EXECUTOR role.
    ///
    /// Empty vec = open execution (anyone can execute ready operations).
    /// Provide as G-strkeys or C-strkeys.
    pub executors: Vec<String>,
    /// Optional admin account for initial role management.
    ///
    /// `None` = no external admin (the contract governs itself from deploy).
    /// Provide as a G-strkey when `Some`.
    pub admin: Option<String>,
    /// If `true`, compute and return the derived contract address without network access.
    pub dry_run: bool,
}

/// Result of a successful [`deploy_timelock_controller`] call.
#[derive(Debug, Clone, serde::Serialize)]
#[non_exhaustive]
pub struct TimelockControllerDeployResult {
    /// Deployed (or existing) timelock controller contract C-strkey.
    pub contract_address: String,
    /// SHA-256 of the deployed WASM, 64-char lowercase hex.
    pub wasm_sha256: String,
    /// Stellar network passphrase for which the controller was deployed.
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

/// Deploys the vendored OZ `timelock-controller-example` v0.7.2 contract.
///
/// See the module-level documentation for the full deploy flow.
///
/// # Errors
///
/// - [`SaError::MainnetWriteForbidden`]: `args.network_passphrase` names
///   mainnet or `args.rpc_url` is a mainnet-pattern endpoint; refused at
///   entry, before the deployer key is read and any request, dry runs
///   included.
/// - [`SaError::DeploymentFailed`]: runtime SHA gate mismatch, encoding failure,
///   or Soroban deployment failed at one of the 7 canonical phases.
///
/// # Panics
///
/// Never panics. The runtime SHA gate returns `Err` on mismatch. The `build.rs`
/// gate fails the build unless the vendored file hashes to its `WASM_PINS` row,
/// and the tests in `src/vendored_wasm_tests.rs` bind the embedded bytes and
/// [`TIMELOCK_CONTROLLER_WASM_SHA256`] to that file.
pub async fn deploy_timelock_controller(
    args: TimelockControllerDeployArgs,
) -> Result<TimelockControllerDeployResult, SaError> {
    refuse_mainnet_sa(&args.network_passphrase, &args.rpc_url)?;

    // ── Step 1: Runtime SHA gate ──────────────────────────────────────────────
    let wasm_hash_bytes: [u8; 32] = Sha256::digest(TIMELOCK_CONTROLLER_WASM).into();
    let actual = to_hex(&wasm_hash_bytes);
    if actual != TIMELOCK_CONTROLLER_WASM_SHA256 {
        return Err(SaError::DeploymentFailed {
            phase: "build",
            redacted_reason: format!(
                "timelock-controller WASM SHA256 mismatch: expected \
                 {TIMELOCK_CONTROLLER_WASM_SHA256}, got {actual}"
            ),
        });
    }

    // ── Step 2: Resolve deployer G-strkey ─────────────────────────────────────
    let deployer_pubkey =
        args.deployer
            .deployer_pubkey()
            .await
            .map_err(|e| SaError::DeploymentFailed {
                phase: "build",
                redacted_reason: format!("failed to obtain deployer pubkey: {e}"),
            })?;

    // ── Step 3: Deterministic salt ────────────────────────────────────────────
    //
    // Salt = SHA256("oz-timelock-controller-v0.7.2-" || network_passphrase ||
    //               first_proposer_or_empty).
    // Including the first proposer separates deployments per role-set on the same
    // network + deployer.
    let first_proposer = args.proposers.first().map(String::as_str).unwrap_or("");
    let salt_input = format!(
        "{TIMELOCK_SALT_DOMAIN_PREFIX}{}{}",
        args.network_passphrase, first_proposer
    );
    let salt: [u8; 32] = Sha256::digest(salt_input.as_bytes()).into();
    let salt_hex = to_hex(&salt);

    // ── Step 4: Derive expected contract C-strkey ─────────────────────────────
    let derived_address =
        derive_smart_account_address(&deployer_pubkey, &salt, &args.network_passphrase).map_err(
            |e| SaError::DeploymentFailed {
                phase: "build",
                redacted_reason: format!("timelock address derivation failed: {e}"),
            },
        )?;

    // ── Dry-run path ──────────────────────────────────────────────────────────
    if args.dry_run {
        return Ok(TimelockControllerDeployResult {
            contract_address: derived_address,
            wasm_sha256: TIMELOCK_CONTROLLER_WASM_SHA256.to_owned(),
            network_passphrase: args.network_passphrase,
            tx_hash: None,
            ledger: None,
            status: "dry_run",
        });
    }

    // ── Step 5: Idempotency check ─────────────────────────────────────────────
    let clients = DeployClients::new(&args.rpc_url, args.timeout)?;

    let c_strkey =
        ContractStrkey::from_string(&derived_address).map_err(|e| SaError::DeploymentFailed {
            phase: "build",
            redacted_reason: format!("c-strkey decode failed: {e}"),
        })?;
    let instance_key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: ScAddress::Contract(ContractId(Hash(c_strkey.0))),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    });
    if let Ok(Ok(resp)) = bound_stage(
        clients.budget,
        "idempotency_get_ledger_entries",
        clients.rpc_server.get_ledger_entries(&[instance_key]),
    )
    .await
        && resp.entries.as_ref().is_some_and(|e| !e.is_empty())
    {
        info!(
            contract = %stellar_agent_core::observability::redact_strkey_first5_last5(
                &derived_address),
            network = &args.network_passphrase,
            "deploy_timelock_controller: already deployed; returning existing entry"
        );
        return Ok(TimelockControllerDeployResult {
            contract_address: derived_address,
            wasm_sha256: TIMELOCK_CONTROLLER_WASM_SHA256.to_owned(),
            network_passphrase: args.network_passphrase,
            tx_hash: None,
            ledger: None,
            status: "already_deployed",
        });
    }

    // ── Step 6: Fetch deployer account and conditional WASM upload ────────────
    let mut deployer_account = fetch_deployer_account(&clients, &deployer_pubkey, false).await?;
    async {
        let _ = ensure_wasm_uploaded(
            &mut deployer_account,
            UploadWasmParams {
                profile: DeployTxProfile::TIMELOCK,
                clients: &clients,
                deployer: &args.deployer,
                deployer_pubkey: &deployer_pubkey,
                network_passphrase: &args.network_passphrase,
                timeout: args.timeout,
                base_fee: args.fee.stroops,
                wasm: TIMELOCK_CONTROLLER_WASM,
                wasm_hash_bytes,
                wasm_hash_hex: TIMELOCK_CONTROLLER_WASM_SHA256,
            },
        )
        .await?;

        // ── Step 7: Build constructor args ─────────────────────────────────────────
        //
        // OZ __constructor(e, min_delay: u32, proposers: Vec<Address>,
        //                  executors: Vec<Address>, admin: Option<Address>)
        // examples/timelock-controller/src/contract.rs:242-265 (SHA a9c4216).
        let proposers_scval = encode_address_vec_scval(&args.proposers, "proposer")?;
        let executors_scval = encode_address_vec_scval(&args.executors, "executor")?;

        // admin: Option<Address>
        // Soroban stdlib Option<T> ABI: Some(v) = raw inner ScVal, None = ScVal::Void
        let admin_scval = match &args.admin {
            Some(g) => {
                let pk = stellar_strkey::ed25519::PublicKey::from_string(g).map_err(|e| {
                    SaError::DeploymentFailed {
                        phase: "build",
                        redacted_reason: format!("admin strkey parse failed: {e:?}"),
                    }
                })?;
                ScVal::Address(ScAddress::Account(AccountId(
                    XdrPublicKey::PublicKeyTypeEd25519(Uint256(pk.0)),
                )))
            }
            None => ScVal::Void,
        };

        let constructor_args: VecM<ScVal> = vec![
            ScVal::U32(args.min_delay),
            proposers_scval,
            executors_scval,
            admin_scval,
        ]
        .try_into()
        .map_err(|e| SaError::DeploymentFailed {
            phase: "build",
            redacted_reason: format!("constructor_args VecM encoding failed: {e:?}"),
        })?;

        // ── Step 8: Build, simulate, sign, and submit CreateContractV2 ───────────
        let submission = execute_create_contract_v2(
            &mut deployer_account,
            CreateContractParams {
                profile: DeployTxProfile::TIMELOCK,
                clients: &clients,
                deployer: &args.deployer,
                deployer_pubkey: &deployer_pubkey,
                network_passphrase: &args.network_passphrase,
                timeout: args.timeout,
                base_fee: args.fee.stroops,
                salt,
                salt_hex: &salt_hex,
                wasm_hash_bytes,
                wasm_hash_hex: TIMELOCK_CONTROLLER_WASM_SHA256,
                constructor_args,
            },
        )
        .await?;

        info!(
            contract = %stellar_agent_core::observability::redact_strkey_first5_last5(&derived_address),
            tx_hash = %stellar_agent_network::redact_tx_hash(&submission.tx_hash),
            ledger = submission.ledger,
            "deploy_timelock_controller: deployment confirmed"
        );

        Ok(TimelockControllerDeployResult {
            contract_address: derived_address,
            wasm_sha256: TIMELOCK_CONTROLLER_WASM_SHA256.to_owned(),
            network_passphrase: args.network_passphrase,
            tx_hash: Some(submission.tx_hash),
            ledger: Some(submission.ledger),
            status: "deployed",
        })
    }.await.map_err(|error| clients.failure(error))
}

/// Encodes a slice of C-strkeys or G-strkeys as `ScVal::Vec(Some(ScVec([ScVal::Address(..)])))`.
fn encode_address_vec_scval(addresses: &[String], role: &str) -> Result<ScVal, SaError> {
    let scvals: Vec<ScVal> = addresses
        .iter()
        .map(|s| {
            parse_c_strkey_to_smart_account(s)
                .map(ScVal::Address)
                .or_else(|_| {
                    stellar_strkey::ed25519::PublicKey::from_string(s)
                        .map_err(|e| SaError::DeploymentFailed {
                            phase: "build",
                            redacted_reason: format!("{role} strkey parse failed: {e:?}"),
                        })
                        .map(|pk| {
                            ScVal::Address(ScAddress::Account(AccountId(
                                XdrPublicKey::PublicKeyTypeEd25519(Uint256(pk.0)),
                            )))
                        })
                })
        })
        .collect::<Result<_, _>>()?;
    let vecm: VecM<ScVal> = scvals.try_into().map_err(|e| SaError::DeploymentFailed {
        phase: "build",
        redacted_reason: format!("{role}s VecM encoding failed: {e:?}"),
    })?;
    Ok(ScVal::Vec(Some(ScVec(vecm))))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]

    use sha2::Sha256;

    use super::*;

    /// Asserts the runtime SHA gate passes for the embedded WASM.
    #[test]
    fn runtime_sha_gate_passes_for_embedded_wasm() {
        let mut h = Sha256::new();
        h.update(TIMELOCK_CONTROLLER_WASM);
        let actual = to_hex(&h.finalize());
        assert_eq!(
            actual, TIMELOCK_CONTROLLER_WASM_SHA256,
            "runtime sha gate must pass for the embedded WASM bytes"
        );
    }

    #[test]
    fn encode_address_vec_scval_handles_contract_account_and_invalid_strkey() {
        let contract = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned();
        let account = "GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N".to_owned();
        let encoded = encode_address_vec_scval(&[contract, account], "proposer").unwrap();
        assert!(matches!(
            encoded,
            ScVal::Vec(Some(ScVec(ref items)))
                if items.len() == 2
                    && matches!(items[0], ScVal::Address(ScAddress::Contract(_)))
                    && matches!(items[1], ScVal::Address(ScAddress::Account(_)))
        ));

        let err = encode_address_vec_scval(&["not-a-strkey".to_owned()], "executor").unwrap_err();
        assert!(
            matches!(
                err,
                SaError::DeploymentFailed {
                    phase: "build",
                    ref redacted_reason,
                } if redacted_reason.starts_with("executor strkey parse failed: ")
            ),
            "{err:?}"
        );
    }

    // ── Mainnet refusal before the deployer and the endpoint ────────────────

    #[tokio::test]
    async fn deployment_simulates_retry_busy() {
        crate::deployment::deploy::tests::check_deployment_busy(
            ("upload", "deploy"),
            |url, timeout| async move {
                let signer =
                    stellar_agent_network::signing::test_doubles::CountingSigner::new([0x61; 32]);
                deploy_timelock_controller(TimelockControllerDeployArgs {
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
                    min_delay: 0,
                    proposers: vec![
                        stellar_agent_test_support::signed_envelope::account_id_for_seed(
                            [0x61; 32],
                        ),
                    ],
                    executors: vec![],
                    admin: None,
                })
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
        Result<TimelockControllerDeployResult, SaError>,
        usize,
        usize,
    ) {
        let server = wiremock::MockServer::start().await;
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x61; 32]);
        let result = deploy_timelock_controller(TimelockControllerDeployArgs {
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
            min_delay: 0,
            proposers: vec!["GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N".to_owned()],
            executors: vec![],
            admin: None,
            dry_run,
        })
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
