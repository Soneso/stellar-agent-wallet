//! Shared Soroban upload, `CreateContractV2` deploy, post-deploy verification,
//! and per-network singleton deployment substrate.

use std::path::PathBuf;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use stellar_agent_core::audit_log::entry::AuditEntry;
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::error::{SubmissionError, WalletError};
use stellar_agent_core::rpc_budget::{
    SequentialRpcBudget, SequentialRpcBudgetElapsed, bound_stage,
};
use stellar_agent_network::retry::{BusyRetryError, retry_preflight_busy};
use stellar_agent_network::simulated_resources::{
    FeeCeiling, check_simulated_resources, decode_simulation_results,
};
use stellar_agent_network::{
    StellarRpcClient, SubmissionResult, fetch_account, quote_server_text,
    signing::envelope_signing::attach_signature, submit_transaction_and_wait,
};
use stellar_baselib::account::{Account as BaselibAccount, AccountBehavior};
use stellar_baselib::transaction::{Transaction, TransactionBehavior};
use stellar_baselib::transaction_builder::{TransactionBuilder, TransactionBuilderBehavior};
use stellar_rpc_client::Client;
use stellar_strkey::Contract as ContractStrkey;
use stellar_xdr::{
    AccountId, BytesM, ContractDataDurability, ContractExecutable, ContractId, ContractIdPreimage,
    ContractIdPreimageFromAddress, CreateContractArgsV2, Hash, HostFunction, InvokeHostFunctionOp,
    LedgerKey, LedgerKeyContractCode, LedgerKeyContractData, Limits, Operation, OperationBody,
    PublicKey as XdrPublicKey, ScAddress, ScVal, SorobanAuthorizationEntry, Uint256, VecM,
    WriteXdr,
};

use crate::SaError;
use crate::deployment::address::derive_smart_account_address;
use crate::deployment::deploy::{
    DeployerKeypair, ResolvedFeePerOp, caip2_chain_id_for_passphrase, map_sa_invocation_result,
    random_request_id_hex, redact_wasm_hash, to_hex, verify_post_deploy_wasm_hash,
};
use crate::deployment::map_budget_elapsed;
use crate::managers::rules::simulated_resources_refusal;
use crate::submit::refuse_mainnet_sa;
use crate::verifiers::{RecordOutcome, VerifierRegistry};

/// Identifies which deployment module owns each emitted tracing event so moved
/// log sites keep their original `target:` and structured fields.
#[derive(Clone, Copy)]
pub(super) enum DeployLogSink {
    SmartAccount,
    Ed25519Verifier,
    WebAuthnVerifier,
    SpendingLimitPolicy,
    Policy(&'static str),
    TimelockController,
}

impl DeployLogSink {
    fn log_audit_write_failed(self, error: &impl std::fmt::Display) {
        match self {
            Self::Ed25519Verifier => tracing::warn!(
                target: "stellar_agent_smart_account::deployment::deploy_ed25519_verifier",
                error = %error,
                "deploy_ed25519_verifier: SaRawInvocation audit write failed"
            ),
            Self::WebAuthnVerifier => tracing::warn!(
                target: "stellar_agent_smart_account::deployment::deploy_webauthn_verifier",
                error = %error,
                "deploy_webauthn_verifier: SaRawInvocation audit write failed"
            ),
            Self::SpendingLimitPolicy => tracing::warn!(
                target: "stellar_agent_smart_account::deployment::deploy_spending_limit_policy",
                error = %error,
                "deploy_spending_limit_policy: SaRawInvocation audit write failed"
            ),
            Self::Policy(kind) => tracing::warn!(
                target: "stellar_agent_smart_account::deployment::deploy_policy",
                error = %error,
                kind = kind,
                "deploy_policy: SaRawInvocation audit write failed"
            ),
            Self::SmartAccount | Self::TimelockController => {}
        }
    }

    fn log_already_deployed(self, address: &str, network: &str) {
        let redacted = stellar_agent_core::observability::redact_strkey_first5_last5(address);
        match self {
            Self::Ed25519Verifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_ed25519_verifier",
                verifier = %redacted,
                network = network,
                "deploy_ed25519_verifier: already deployed; returning existing entry"
            ),
            Self::WebAuthnVerifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_webauthn_verifier",
                verifier = %redacted,
                network = network,
                "deploy_webauthn_verifier: already deployed; returning existing entry"
            ),
            Self::SpendingLimitPolicy => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_spending_limit_policy",
                policy = %redacted,
                network = network,
                "deploy_spending_limit_policy: already deployed; returning existing entry"
            ),
            Self::Policy(kind) => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_policy",
                kind = kind,
                network = network,
                "deploy_policy: already deployed; returning existing entry"
            ),
            Self::SmartAccount | Self::TimelockController => {}
        }
    }

    fn log_wasm_already_on_chain(self, wasm_hash_hex: &str) {
        let wasm_hash = redact_wasm_hash(wasm_hash_hex);
        match self {
            Self::SmartAccount => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy",
                wasm_hash = %wasm_hash,
                "deploy_smart_account: WASM already on-chain; skipping upload"
            ),
            Self::Ed25519Verifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_ed25519_verifier",
                wasm_hash = %wasm_hash,
                "deploy_ed25519_verifier: WASM already on-chain; skipping upload"
            ),
            Self::WebAuthnVerifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_webauthn_verifier",
                wasm_hash = %wasm_hash,
                "deploy_webauthn_verifier: WASM already on-chain; skipping upload"
            ),
            Self::SpendingLimitPolicy => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_spending_limit_policy",
                wasm_hash = %wasm_hash,
                "deploy_spending_limit_policy: WASM already on-chain; skipping upload"
            ),
            Self::Policy(kind) => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_policy",
                kind = kind,
                wasm_hash = %wasm_hash,
                "deploy_policy: WASM already on-chain; skipping upload"
            ),
            Self::TimelockController => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_timelock_controller",
                wasm_hash = %wasm_hash,
                "deploy_timelock_controller: WASM already on-chain; skipping upload"
            ),
        }
    }

    fn log_wasm_uploading(self, wasm_hash_hex: &str) {
        let wasm_hash = redact_wasm_hash(wasm_hash_hex);
        match self {
            Self::SmartAccount => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy",
                wasm_hash = %wasm_hash,
                "deploy_smart_account: WASM not on-chain; will upload in deployment tx"
            ),
            Self::Ed25519Verifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_ed25519_verifier",
                wasm_hash = %wasm_hash,
                "deploy_ed25519_verifier: uploading WASM"
            ),
            Self::WebAuthnVerifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_webauthn_verifier",
                wasm_hash = %wasm_hash,
                "deploy_webauthn_verifier: uploading WASM"
            ),
            Self::SpendingLimitPolicy => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_spending_limit_policy",
                wasm_hash = %wasm_hash,
                "deploy_spending_limit_policy: uploading WASM"
            ),
            Self::Policy(kind) => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_policy",
                kind = kind,
                wasm_hash = %wasm_hash,
                "deploy_policy: uploading WASM"
            ),
            Self::TimelockController => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_timelock_controller",
                wasm_hash = %wasm_hash,
                "deploy_timelock_controller: uploading WASM"
            ),
        }
    }

    fn log_submitting_upload(self, deployer_pubkey: &str, wasm_hash_hex: &str) {
        if matches!(self, Self::SmartAccount) {
            tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy",
                deployer = %stellar_agent_core::observability::redact_strkey_first5_last5(deployer_pubkey),
                wasm_hash = %redact_wasm_hash(wasm_hash_hex),
                "deploy_smart_account: submitting WASM upload transaction"
            );
        }
    }

    fn log_wasm_uploaded(self, tx_hash: &str, ledger: u32) {
        let upload_tx_hash = stellar_agent_network::redact_tx_hash(tx_hash);
        match self {
            Self::SmartAccount => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy",
                upload_tx_hash = %upload_tx_hash,
                ledger = ledger,
                "deploy_smart_account: WASM uploaded successfully"
            ),
            Self::Ed25519Verifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_ed25519_verifier",
                upload_tx_hash = %upload_tx_hash,
                ledger = ledger,
                "deploy_ed25519_verifier: WASM uploaded"
            ),
            Self::WebAuthnVerifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_webauthn_verifier",
                upload_tx_hash = %upload_tx_hash,
                ledger = ledger,
                "deploy_webauthn_verifier: WASM uploaded"
            ),
            Self::SpendingLimitPolicy => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_spending_limit_policy",
                upload_tx_hash = %upload_tx_hash,
                ledger = ledger,
                "deploy_spending_limit_policy: WASM uploaded"
            ),
            Self::Policy(kind) => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_policy",
                kind = kind,
                upload_tx_hash = %upload_tx_hash,
                ledger = ledger,
                "deploy_policy: WASM uploaded"
            ),
            Self::TimelockController => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_timelock_controller",
                upload_tx_hash = %upload_tx_hash,
                ledger = ledger,
                "deploy_timelock_controller: WASM uploaded"
            ),
        }
    }

    fn log_submitting_deploy(
        self,
        deployer_pubkey: &str,
        deployer_mode: &str,
        salt_hex: &str,
        wasm_hash_hex: &str,
    ) {
        let deployer =
            stellar_agent_core::observability::redact_strkey_first5_last5(deployer_pubkey);
        let salt = stellar_agent_core::hex::redact_hex_first8_last8(salt_hex);
        let wasm_hash = redact_wasm_hash(wasm_hash_hex);
        match self {
            Self::SmartAccount => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy",
                deployer = %deployer,
                deployer_mode = deployer_mode,
                salt = %salt,
                wasm_hash = %wasm_hash,
                "deploy_smart_account: submitting deploy transaction"
            ),
            Self::Ed25519Verifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_ed25519_verifier",
                deployer = %deployer,
                salt = %salt,
                wasm_hash = %wasm_hash,
                "deploy_ed25519_verifier: submitting deploy transaction"
            ),
            Self::WebAuthnVerifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_webauthn_verifier",
                deployer = %deployer,
                salt = %salt,
                wasm_hash = %wasm_hash,
                "deploy_webauthn_verifier: submitting deploy transaction"
            ),
            Self::SpendingLimitPolicy => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_spending_limit_policy",
                deployer = %deployer,
                salt = %salt,
                wasm_hash = %wasm_hash,
                "deploy_spending_limit_policy: submitting deploy transaction"
            ),
            Self::Policy(kind) => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_policy",
                kind = kind,
                deployer = %deployer,
                salt = %salt,
                wasm_hash = %wasm_hash,
                "deploy_policy: submitting deploy transaction"
            ),
            Self::TimelockController => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_timelock_controller",
                deployer = %deployer,
                salt = %salt,
                wasm_hash = %wasm_hash,
                "deploy_timelock_controller: submitting deploy transaction"
            ),
        }
    }

    fn log_deployment_verified(self, address: &str, tx_hash: &str, ledger: u32) {
        let redacted = stellar_agent_core::observability::redact_strkey_first5_last5(address);
        let tx = stellar_agent_network::redact_tx_hash(tx_hash);
        match self {
            Self::Ed25519Verifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_ed25519_verifier",
                verifier = %redacted,
                tx_hash = %tx,
                ledger = ledger,
                "deploy_ed25519_verifier: deployment verified"
            ),
            Self::WebAuthnVerifier => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_webauthn_verifier",
                verifier = %redacted,
                tx_hash = %tx,
                ledger = ledger,
                "deploy_webauthn_verifier: deployment verified"
            ),
            Self::SpendingLimitPolicy => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_spending_limit_policy",
                policy = %redacted,
                tx_hash = %tx,
                ledger = ledger,
                "deploy_spending_limit_policy: deployment verified"
            ),
            Self::Policy(kind) => tracing::info!(
                target: "stellar_agent_smart_account::deployment::deploy_policy",
                kind = kind,
                policy = %redacted,
                tx_hash = %tx,
                ledger = ledger,
                "deploy_policy: deployment verified"
            ),
            Self::SmartAccount | Self::TimelockController => {}
        }
    }
}

/// Per-deployer messaging and error-classification parameters for the shared
/// upload and `CreateContractV2` transaction pipeline.
#[derive(Clone, Copy)]
pub(super) struct DeployTxProfile {
    pub(super) log_sink: DeployLogSink,
    pub(super) wasm_too_large_msg: &'static str,
    pub(super) empty_sim_suffix: &'static str,
    pub(super) classify_submit_errors: bool,
    pub(super) deployer_reparse_msg: &'static str,
}

impl DeployTxProfile {
    pub(super) const SMART_ACCOUNT: Self = Self {
        log_sink: DeployLogSink::SmartAccount,
        wasm_too_large_msg: "WASM exceeds BytesM maximum length",
        empty_sim_suffix: " (no error field and no min_resource_fee/transaction_data)",
        classify_submit_errors: true,
        deployer_reparse_msg: "deployer G-strkey parse failed after fetch_account succeeded \
                               (unexpected internal inconsistency)",
    };

    pub(super) const TIMELOCK: Self = Self {
        log_sink: DeployLogSink::TimelockController,
        wasm_too_large_msg: "TIMELOCK_CONTROLLER_WASM exceeds BytesM maximum length",
        empty_sim_suffix: "",
        classify_submit_errors: false,
        deployer_reparse_msg: "deployer G-strkey parse failed after fetch_account succeeded",
    };

    pub(super) const fn singleton(log_sink: DeployLogSink) -> Self {
        Self {
            log_sink,
            wasm_too_large_msg: "WASM exceeds BytesM maximum length",
            empty_sim_suffix: "",
            classify_submit_errors: true,
            deployer_reparse_msg: "deployer G-strkey parse failed after fetch_account succeeded",
        }
    }

    pub(super) const fn is_smart_account(self) -> bool {
        matches!(self.log_sink, DeployLogSink::SmartAccount)
    }
}

/// RPC clients and shared wall-clock budget for one deployment run.
///
/// All sequential RPC stages (account fetch, WASM pre-flight, simulate,
/// submit-and-wait, post-deploy verification) share this single deadline so
/// total wall time stays bounded by `timeout`.
pub(super) struct DeployClients {
    pub(super) rpc_server: Client,
    pub(super) network_client: StellarRpcClient,
    pub(super) budget: SequentialRpcBudget,
}

impl DeployClients {
    pub(super) fn failure(&self, error: SaError) -> SaError {
        match (error, self.network_client.sent_envelope()) {
            (error @ SaError::AfterSignedRequest(..), _) | (error, None) => error,
            (error, hash) => SaError::AfterSignedRequest(
                Box::new(error),
                stellar_agent_core::error::SignedRequest {
                    ledger: None,
                    tx_hash: None,
                    envelope_hash: hash,
                },
            ),
        }
    }

    pub(super) fn new(rpc_url: &str, timeout: Duration) -> Result<Self, SaError> {
        let rpc_server = Client::new(rpc_url).map_err(|e| SaError::DeploymentFailed {
            phase: "build",
            redacted_reason: format!(
                "rpc-server construction failed: {}",
                quote_server_text(&e.to_string())
            ),
        })?;
        let mut network_client =
            StellarRpcClient::new(rpc_url).map_err(|e| SaError::DeploymentFailed {
                phase: "build",
                redacted_reason: format!("StellarRpcClient construction failed: {e}"),
            })?;
        network_client.track_submissions();
        Ok(Self {
            rpc_server,
            network_client,
            budget: SequentialRpcBudget::new(timeout),
        })
    }
}

/// Fetches the deployer account sequence number and builds a `BaselibAccount`.
pub(super) async fn fetch_deployer_account(
    clients: &DeployClients,
    deployer_pubkey: &str,
    post_upload: bool,
) -> Result<BaselibAccount, SaError> {
    let (stage, fetch_err, baselib_err) = if post_upload {
        (
            "fetch_deployer_account_post_upload",
            "deployer account re-fetch after upload failed",
            "BaselibAccount::new (post-upload) failed",
        )
    } else {
        (
            "fetch_deployer_account",
            "deployer account fetch failed",
            "BaselibAccount::new failed",
        )
    };
    let view = bound_stage(
        clients.budget,
        stage,
        fetch_account(&clients.network_client, deployer_pubkey, &[]),
    )
    .await
    .map_err(|elapsed| map_budget_elapsed(elapsed, "build"))?
    .map_err(|e| SaError::DeploymentFailed {
        phase: "build",
        redacted_reason: format!("{fetch_err}: {e}"),
    })?;
    BaselibAccount::new(deployer_pubkey, &view.sequence_number.to_string()).map_err(|e| {
        SaError::DeploymentFailed {
            phase: "build",
            redacted_reason: format!("{baselib_err}: {e:?}"),
        }
    })
}

#[derive(Clone, Copy)]
enum TxStep<'a> {
    Upload,
    Deploy { salt_hex: &'a str },
}

impl TxStep<'_> {
    const fn label(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Deploy { .. } => "deploy",
        }
    }

    const fn sim_stage(self) -> &'static str {
        match self {
            Self::Upload => "upload_simulate",
            Self::Deploy { .. } => "deploy_simulate",
        }
    }

    const fn submit_stage(self) -> &'static str {
        match self {
            Self::Upload => "upload_submit_and_wait",
            Self::Deploy { .. } => "deploy_submit_and_wait",
        }
    }
}

struct SubmitTxParams<'a> {
    step: TxStep<'a>,
    profile: DeployTxProfile,
    clients: &'a DeployClients,
    deployer: &'a DeployerKeypair,
    deployer_pubkey: &'a str,
    network_passphrase: &'a str,
    timeout: Duration,
    base_fee: u32,
    host_function: HostFunction,
    wasm_hash_hex: &'a str,
}

/// Builds, simulates, prepares, signs, and submits one single-op
/// `InvokeHostFunction` transaction (`UploadContractWasm` or `CreateContractV2`).
async fn simulate_prepare_sign_submit(
    deployer_account: &mut BaselibAccount,
    params: SubmitTxParams<'_>,
) -> Result<SubmissionResult, SaError> {
    let step_label = params.step.label();
    let op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: params.host_function,
            auth: VecM::default(),
        }),
    };

    let mut tx_builder = TransactionBuilder::new(deployer_account, params.network_passphrase, None);
    tx_builder.fee(params.base_fee);
    tx_builder.add_operation(op);
    let tx: Transaction = tx_builder.build_for_simulation();

    let envelope_pre = tx.to_envelope().map_err(|e| SaError::DeploymentFailed {
        phase: "build",
        redacted_reason: format!("{step_label} to_envelope (pre-sim) failed: {e}"),
    })?;
    let sim_stage = params.step.sim_stage();
    let sim = bound_stage(
        params.clients.budget,
        sim_stage,
        retry_preflight_busy(Some(params.clients.budget.deadline), || {
            params
                .clients
                .rpc_server
                .simulate_transaction_envelope(&envelope_pre, None)
        }),
    )
    .await
    .map_err(|elapsed| map_budget_elapsed(elapsed, "simulate"))?
    .map_err(|e| match e {
        BusyRetryError::Rpc(_) => SaError::DeploymentFailed {
            phase: "simulate",
            redacted_reason: format!("{step_label} simulate_transaction_envelope failed: {e}"),
        },
        BusyRetryError::Expired => map_budget_elapsed(
            SequentialRpcBudgetElapsed {
                stage: sim_stage,
                total_secs: params.clients.budget.total.as_secs(),
            },
            "simulate",
        ),
    })?;

    if let Some(sim_error) = &sim.error {
        return Err(SaError::DeploymentFailed {
            phase: "simulate",
            redacted_reason: format!(
                "{step_label} simulation returned error: {}",
                crate::managers::rules::refusal_text(sim_error, &sim.events, &envelope_pre)
            ),
        });
    }
    let resources = check_simulated_resources(&sim, params.base_fee, FeeCeiling::Deployment)
        .map_err(|error| {
            simulated_resources_refusal(
                &error,
                &format!("{step_label} simulation"),
                format!(
                    "{step_label} rpc returned response without simulation result{}",
                    params.profile.empty_sim_suffix
                ),
            )
        })?;

    // CreateContractV2 from the deployer address requires the SourceAccount-credential
    // authorization entry computed by simulation.
    let sim_auth: Option<VecM<SorobanAuthorizationEntry>> = match params.step {
        TxStep::Upload => None,
        TxStep::Deploy { .. } => Some(
            decode_simulation_results(&sim)
                .map_err(|error| SaError::DeploymentFailed {
                    phase: "simulate",
                    redacted_reason: format!(
                        "{step_label} simulation: results decode failed: {error}"
                    ),
                })?
                .into_iter()
                .next()
                .map(|r| r.auth)
                .unwrap_or_default()
                .try_into()
                .map_err(|e| SaError::DeploymentFailed {
                    phase: "build",
                    redacted_reason: format!("deploy auth VecM encode failed: {e:?}"),
                })?,
        ),
    };

    let mut prepared = tx.clone();
    prepared.fee = resources.total_fee;
    prepared.soroban_data = Some(resources.transaction_data);
    if let Some(deploy_sim_auth) = sim_auth
        && let Some(op) = prepared.operations.as_mut().and_then(|ops| ops.get_mut(0))
        && let OperationBody::InvokeHostFunction(ihf) = &mut op.body
    {
        ihf.auth = deploy_sim_auth;
    }

    let signed_xdr = attach_signature(
        &prepared
            .to_envelope()
            .map_err(|e| SaError::DeploymentFailed {
                phase: "build",
                redacted_reason: format!("{step_label} to_envelope failed: {e}"),
            })?
            .to_xdr_base64(Limits::none())
            .map_err(|e| SaError::DeploymentFailed {
                phase: "build",
                redacted_reason: format!("{step_label} XDR encode failed: {e}"),
            })?,
        params.deployer.signer(),
        params.network_passphrase,
    )
    .await
    .map_err(|e| SaError::DeploymentFailed {
        phase: "build",
        redacted_reason: format!("{step_label} signing failed: {e}"),
    })?;

    match params.step {
        TxStep::Upload => {
            params
                .profile
                .log_sink
                .log_submitting_upload(params.deployer_pubkey, params.wasm_hash_hex);
        }
        TxStep::Deploy { salt_hex } => {
            params.profile.log_sink.log_submitting_deploy(
                params.deployer_pubkey,
                params.deployer.description(),
                salt_hex,
                params.wasm_hash_hex,
            );
        }
    }

    bound_stage(
        params.clients.budget,
        params.step.submit_stage(),
        submit_transaction_and_wait(
            &params.clients.network_client,
            &signed_xdr,
            params.timeout,
            params.network_passphrase,
            None,
            None,
        ),
    )
    .await
    .map_err(|elapsed| map_budget_elapsed(elapsed, step_label))?
    .map_err(|e| {
        // `sendTransaction` errors (including TxBadSeq and TxBadAuth) arrive as
        // `SubmissionError::TxMalformed`; confirmed `FAILED` TxBadSeq answers
        // map to `SubmissionError::SequenceNumberStale`. Audited deployers map
        // both `TxMalformed` and `SequenceNumberStale` to phase "submit" on
        // both steps. Timelock keeps every error on the step's phase.
        let reason = if params.clients.network_client.sent_envelope().is_some() {
            e.signed_request_message()
        } else {
            e.to_string()
        };
        let phase = if params.profile.classify_submit_errors {
            match e.inner() {
                WalletError::Submission(
                    SubmissionError::TxMalformed { .. } | SubmissionError::SequenceNumberStale,
                ) => "submit",
                _ => step_label,
            }
        } else {
            step_label
        };
        params.clients.failure(SaError::DeploymentFailed {
            phase,
            redacted_reason: format!("{step_label} submission failed: {reason}"),
        })
    })
}

/// Outcome of the conditional `UploadContractWasm` step.
pub(super) struct UploadOutcome {
    pub(super) wasm_already_on_chain: bool,
    pub(super) upload_tx_hash: Option<String>,
}

/// Parameters for [`ensure_wasm_uploaded`].
pub(super) struct UploadWasmParams<'a> {
    pub(super) profile: DeployTxProfile,
    pub(super) clients: &'a DeployClients,
    pub(super) deployer: &'a DeployerKeypair,
    pub(super) deployer_pubkey: &'a str,
    pub(super) network_passphrase: &'a str,
    pub(super) timeout: Duration,
    pub(super) base_fee: u32,
    pub(super) wasm: &'a [u8],
    pub(super) wasm_hash_bytes: [u8; 32],
    pub(super) wasm_hash_hex: &'a str,
}

/// Checks whether `wasm_hash_bytes` is already on-chain and uploads it via
/// `UploadContractWasm` if absent, refreshing `deployer_account` afterward.
pub(super) async fn ensure_wasm_uploaded(
    deployer_account: &mut BaselibAccount,
    params: UploadWasmParams<'_>,
) -> Result<UploadOutcome, SaError> {
    let wasm_key = LedgerKey::ContractCode(LedgerKeyContractCode {
        hash: Hash(params.wasm_hash_bytes),
    });
    let wasm_query_resp = bound_stage(
        params.clients.budget,
        "wasm_preflight_get_ledger_entries",
        params.clients.rpc_server.get_ledger_entries(&[wasm_key]),
    )
    .await
    .map_err(|elapsed| map_budget_elapsed(elapsed, "build"))?
    .map_err(|e| SaError::DeploymentFailed {
        phase: "build",
        redacted_reason: format!(
            "getLedgerEntries (wasm pre-flight) failed: {}",
            quote_server_text(&e.to_string())
        ),
    })?;

    let wasm_already_on_chain = wasm_query_resp
        .entries
        .as_ref()
        .is_some_and(|entries| !entries.is_empty());

    if wasm_already_on_chain {
        params
            .profile
            .log_sink
            .log_wasm_already_on_chain(params.wasm_hash_hex);
        return Ok(UploadOutcome {
            wasm_already_on_chain: true,
            upload_tx_hash: None,
        });
    }

    params
        .profile
        .log_sink
        .log_wasm_uploading(params.wasm_hash_hex);

    let wasm_bytes: BytesM =
        params
            .wasm
            .to_vec()
            .try_into()
            .map_err(|_| SaError::DeploymentFailed {
                phase: "build",
                redacted_reason: params.profile.wasm_too_large_msg.to_owned(),
            })?;

    let upload_submission = simulate_prepare_sign_submit(
        deployer_account,
        SubmitTxParams {
            step: TxStep::Upload,
            profile: params.profile,
            clients: params.clients,
            deployer: params.deployer,
            deployer_pubkey: params.deployer_pubkey,
            network_passphrase: params.network_passphrase,
            timeout: params.timeout,
            base_fee: params.base_fee,
            host_function: HostFunction::UploadContractWasm(wasm_bytes),
            wasm_hash_hex: params.wasm_hash_hex,
        },
    )
    .await?;

    params
        .profile
        .log_sink
        .log_wasm_uploaded(&upload_submission.tx_hash, upload_submission.ledger);

    *deployer_account =
        fetch_deployer_account(params.clients, params.deployer_pubkey, true).await?;

    Ok(UploadOutcome {
        wasm_already_on_chain: false,
        upload_tx_hash: Some(upload_submission.tx_hash),
    })
}

/// Parameters for [`execute_create_contract_v2`].
pub(super) struct CreateContractParams<'a> {
    pub(super) profile: DeployTxProfile,
    pub(super) clients: &'a DeployClients,
    pub(super) deployer: &'a DeployerKeypair,
    pub(super) deployer_pubkey: &'a str,
    pub(super) network_passphrase: &'a str,
    pub(super) timeout: Duration,
    pub(super) base_fee: u32,
    pub(super) salt: [u8; 32],
    pub(super) salt_hex: &'a str,
    pub(super) wasm_hash_bytes: [u8; 32],
    pub(super) wasm_hash_hex: &'a str,
    pub(super) constructor_args: VecM<ScVal>,
}

/// Builds, simulates, prepares, signs, and submits the `CreateContractV2`
/// deployment transaction.
pub(super) async fn execute_create_contract_v2(
    deployer_account: &mut BaselibAccount,
    params: CreateContractParams<'_>,
) -> Result<SubmissionResult, SaError> {
    let deployer_pk = stellar_strkey::ed25519::PublicKey::from_string(params.deployer_pubkey)
        .map_err(|_| SaError::DeploymentFailed {
            phase: "build",
            redacted_reason: params.profile.deployer_reparse_msg.to_owned(),
        })?;
    let deployer_sc_address = ScAddress::Account(AccountId(XdrPublicKey::PublicKeyTypeEd25519(
        Uint256(deployer_pk.0),
    )));

    let host_function = HostFunction::CreateContractV2(CreateContractArgsV2 {
        contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
            address: deployer_sc_address,
            salt: Uint256(params.salt),
        }),
        executable: ContractExecutable::Wasm(Hash(params.wasm_hash_bytes)),
        constructor_args: params.constructor_args,
    });

    simulate_prepare_sign_submit(
        deployer_account,
        SubmitTxParams {
            step: TxStep::Deploy {
                salt_hex: params.salt_hex,
            },
            profile: params.profile,
            clients: params.clients,
            deployer: params.deployer,
            deployer_pubkey: params.deployer_pubkey,
            network_passphrase: params.network_passphrase,
            timeout: params.timeout,
            base_fee: params.base_fee,
            host_function,
            wasm_hash_hex: params.wasm_hash_hex,
        },
    )
    .await
}

/// Verifies that the newly deployed contract instance at `derived_address`
/// runs the expected WASM digest.
pub(super) async fn verify_deployed_instance(
    clients: &DeployClients,
    derived_address: &str,
    expected_hash_hex: &str,
    profile: DeployTxProfile,
) -> Result<(), SaError> {
    let c_strkey_decoded =
        ContractStrkey::from_string(derived_address).map_err(|e| SaError::DeploymentFailed {
            phase: "post_deploy_verification",
            redacted_reason: format!("c-strkey decode failed: {e}"),
        })?;

    let instance_key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: ScAddress::Contract(ContractId(Hash(c_strkey_decoded.0))),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    });

    let post_deploy_resp = bound_stage(
        clients.budget,
        "post_deploy_get_ledger_entries",
        clients.rpc_server.get_ledger_entries(&[instance_key]),
    )
    .await
    .map_err(|elapsed| map_budget_elapsed(elapsed, "post_deploy_verification"))?
    .map_err(|e| SaError::DeploymentFailed {
        phase: "post_deploy_verification",
        redacted_reason: format!(
            "{} failed: {}",
            if profile.is_smart_account() {
                "get_ledger_entries (post-deploy)"
            } else {
                "getLedgerEntries (post-deploy verify)"
            },
            quote_server_text(&e.to_string())
        ),
    })?;

    let entries = post_deploy_resp.entries.unwrap_or_default();
    let entry = entries.first().ok_or_else(|| SaError::DeploymentFailed {
        phase: "post_deploy_verification",
        redacted_reason: if profile.is_smart_account() {
            format!(
                "rpc returned no contract-instance entry for newly-deployed account {}",
                stellar_agent_core::observability::redact_strkey_first5_last5(derived_address)
            )
        } else {
            "post-deploy getLedgerEntries returned no entries".to_owned()
        },
    })?;

    verify_post_deploy_wasm_hash(entry, expected_hash_hex, derived_address)
}

/// Per-contract configuration for the four per-network singleton deployers
/// (Ed25519 verifier, WebAuthn verifier, spending-limit policy, and the
/// simple/weighted threshold policies).
pub(super) struct SingletonDeploySpec {
    pub(super) log_sink: DeployLogSink,
    pub(super) wasm: &'static [u8],
    pub(super) wasm_sha256: String,
    pub(super) salt_domain_prefix: &'static str,
    pub(super) address_derivation_prefix: &'static str,
    pub(super) provenance_mismatch: fn(expected: String, actual: String) -> SaError,
    pub(super) sha256_drift: fn(network: String, attempted: String) -> SaError,
    /// Returns the registry's recorded `(address, wasm_sha256)` for this slot.
    ///
    /// Returns the actual deployed contract address rather than re-deriving
    /// from the caller's deployer keypair, because salt derivation is
    /// deployer-keyed while registry idempotency is sha256-keyed.
    pub(super) existing_entry: fn(&VerifierRegistry, &str) -> Option<(String, String)>,
    pub(super) record:
        fn(&mut VerifierRegistry, &str, String, String) -> Result<RecordOutcome, SaError>,
}

/// Caller-supplied arguments shared by every singleton deployer.
pub(super) struct SingletonDeployInput {
    pub(super) deployer: DeployerKeypair,
    pub(super) network_passphrase: String,
    pub(super) rpc_url: String,
    pub(super) timeout: Duration,
    pub(super) fee: ResolvedFeePerOp,
    pub(super) dry_run: bool,
    pub(super) registry_path_override: Option<PathBuf>,
}

/// Outcome returned by [`run_singleton_deploy`] before mapping into each
/// module's public result struct.
pub(super) struct SingletonDeployOutcome {
    pub(super) address: String,
    pub(super) wasm_sha256: String,
    pub(super) network_passphrase: String,
    pub(super) tx_hash: Option<String>,
    pub(super) ledger: Option<u32>,
    pub(super) status: &'static str,
}

/// Executes a per-network singleton deployment with mainnet refusal and
/// `SaRawInvocation` audit emission.
pub(super) async fn run_singleton_deploy(
    spec: &SingletonDeploySpec,
    input: SingletonDeployInput,
    audit_writer: Option<&mut AuditWriter>,
) -> Result<SingletonDeployOutcome, SaError> {
    refuse_mainnet_sa(&input.network_passphrase, &input.rpc_url)?;

    let chain_id = caip2_chain_id_for_passphrase(&input.network_passphrase);
    let is_dry_run = input.dry_run;

    let outcome = run_singleton_deploy_body(spec, input).await;

    if let Some(writer) = audit_writer {
        if is_dry_run {
            return outcome;
        }

        let request_id = random_request_id_hex();
        let sa_result = map_sa_invocation_result(&outcome);
        let (wire_code, contract_for_audit) = match &outcome {
            Ok(result) => (
                "sa.ok",
                stellar_agent_core::observability::redact_strkey_first5_last5(&result.address),
            ),
            Err(e) => (e.wire_code(), "unknown".to_owned()),
        };

        let ra_entry = AuditEntry::new_sa_raw_invocation(
            contract_for_audit,
            wire_code,
            None,
            0,
            sa_result,
            &chain_id,
            &request_id,
        );
        if let Err(e) = writer.write_entry(ra_entry) {
            spec.log_sink.log_audit_write_failed(&e);
        }
    }

    outcome
}

async fn run_singleton_deploy_body(
    spec: &SingletonDeploySpec,
    input: SingletonDeployInput,
) -> Result<SingletonDeployOutcome, SaError> {
    // Runtime SHA gate: hash the in-memory WASM bytes once and reuse the
    // digest bytes for LedgerKey and CreateContractV2 construction.
    let wasm_hash_bytes: [u8; 32] = Sha256::digest(spec.wasm).into();
    let actual = to_hex(&wasm_hash_bytes);
    if actual != spec.wasm_sha256 {
        return Err((spec.provenance_mismatch)(spec.wasm_sha256.clone(), actual));
    }

    let deployer_pubkey =
        input
            .deployer
            .deployer_pubkey()
            .await
            .map_err(|e| SaError::DeploymentFailed {
                phase: "build",
                redacted_reason: format!("failed to obtain deployer pubkey: {e}"),
            })?;

    let salt_input = format!("{}{}", spec.salt_domain_prefix, input.network_passphrase);
    let salt: [u8; 32] = Sha256::digest(salt_input.as_bytes()).into();
    let salt_hex = to_hex(&salt);

    let derived_address =
        derive_smart_account_address(&deployer_pubkey, &salt, &input.network_passphrase).map_err(
            |e| SaError::DeploymentFailed {
                phase: "build",
                redacted_reason: format!(
                    "{} address derivation failed: {e}",
                    spec.address_derivation_prefix
                ),
            },
        )?;

    if input.dry_run {
        return Ok(SingletonDeployOutcome {
            address: derived_address,
            wasm_sha256: spec.wasm_sha256.clone(),
            network_passphrase: input.network_passphrase,
            tx_hash: None,
            ledger: None,
            status: "dry_run",
        });
    }

    let mut registry = match input.registry_path_override {
        Some(ref p) => VerifierRegistry::open_at(p.clone()),
        None => VerifierRegistry::open(),
    }?;

    if let Some((existing_address, existing_sha256)) =
        (spec.existing_entry)(&registry, &input.network_passphrase)
    {
        if existing_sha256 == spec.wasm_sha256 {
            spec.log_sink
                .log_already_deployed(&existing_address, &input.network_passphrase);
            return Ok(SingletonDeployOutcome {
                address: existing_address,
                wasm_sha256: existing_sha256,
                network_passphrase: input.network_passphrase,
                tx_hash: None,
                ledger: None,
                status: "already_deployed",
            });
        }
        return Err((spec.sha256_drift)(
            input.network_passphrase,
            spec.wasm_sha256.clone(),
        ));
    }

    let clients = DeployClients::new(&input.rpc_url, input.timeout)?;
    let mut deployer_account = fetch_deployer_account(&clients, &deployer_pubkey, false).await?;
    let profile = DeployTxProfile::singleton(spec.log_sink);

    async {
        let _ = ensure_wasm_uploaded(
            &mut deployer_account,
            UploadWasmParams {
                profile,
                clients: &clients,
                deployer: &input.deployer,
                deployer_pubkey: &deployer_pubkey,
                network_passphrase: &input.network_passphrase,
                timeout: input.timeout,
                base_fee: input.fee.stroops,
                wasm: spec.wasm,
                wasm_hash_bytes,
                wasm_hash_hex: &spec.wasm_sha256,
            },
        )
        .await?;

        let submission = execute_create_contract_v2(
            &mut deployer_account,
            CreateContractParams {
                profile,
                clients: &clients,
                deployer: &input.deployer,
                deployer_pubkey: &deployer_pubkey,
                network_passphrase: &input.network_passphrase,
                timeout: input.timeout,
                base_fee: input.fee.stroops,
                salt,
                salt_hex: &salt_hex,
                wasm_hash_bytes,
                wasm_hash_hex: &spec.wasm_sha256,
                constructor_args: VecM::default(),
            },
        )
        .await?;

        verify_deployed_instance(&clients, &derived_address, &spec.wasm_sha256, profile).await?;

        spec.log_sink.log_deployment_verified(
            &derived_address,
            &submission.tx_hash,
            submission.ledger,
        );

        let _ = (spec.record)(
            &mut registry,
            &input.network_passphrase,
            derived_address.clone(),
            spec.wasm_sha256.clone(),
        )?;
        registry.persist()?;

        Ok(SingletonDeployOutcome {
            address: derived_address,
            wasm_sha256: spec.wasm_sha256.clone(),
            network_passphrase: input.network_passphrase,
            tx_hash: Some(submission.tx_hash),
            ledger: Some(submission.ledger),
            status: "deployed",
        })
    }
    .await
    .map_err(|error| clients.failure(error))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    #![allow(clippy::expect_used, reason = "test-only")]
    #![allow(
        clippy::panic,
        reason = "test-only: panics are the correct failure mode"
    )]

    use std::path::PathBuf;
    use std::time::Duration;

    use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
    use stellar_agent_network::signing::test_doubles::CountingSigner;
    use stellar_agent_network::simulated_resources::test_helpers::truncated_authorization;
    use stellar_baselib::account::{Account as BaselibAccount, AccountBehavior as _};
    use stellar_xdr::{
        ContractDataDurability, ContractDataEntry, ContractExecutable, ContractId, ExtensionPoint,
        Hash, LedgerEntryData, Limits, ScAddress, ScContractInstance, ScMap, ScVal, VecM, WriteXdr,
    };

    use super::{
        CreateContractParams, DeployClients, DeployLogSink, DeployTxProfile, UploadWasmParams,
        ensure_wasm_uploaded, execute_create_contract_v2, verify_deployed_instance,
    };
    use crate::SaError;
    use crate::deployment::deploy::tests::{
        DeployRpcMockConfig, MockContractDataBehavior, MockSendBehavior, MockSimBehavior,
        mount_deploy_rpc_mock,
    };
    use crate::deployment::deploy::{DeployerKeypair, ResolvedFeePerOp, decode_hex32, to_hex};
    use crate::deployment::deploy_ed25519_verifier::{
        Ed25519VerifierDeployArgs, deploy_ed25519_verifier,
    };
    use crate::deployment::deploy_policy::{PolicyDeployArgs, PolicyDeployKind, deploy_policy};
    use crate::deployment::deploy_spending_limit_policy::{
        SpendingLimitPolicyDeployArgs, deploy_spending_limit_policy,
    };
    use crate::deployment::deploy_webauthn_verifier::{
        WebAuthnVerifierDeployArgs, deploy_webauthn_verifier,
    };
    use crate::ed25519_verifier::ED25519_VERIFIER_WASM_SHA256;
    use crate::managers::rules::event_reason_tests::quoted_long_error;
    use crate::signers::policy_identification::THRESHOLD_POLICY_WASM_HASHES;
    use crate::spending_limit_policy::SPENDING_LIMIT_POLICY_WASM_SHA256;
    use crate::verifiers::VerifierRegistry;
    use crate::webauthn_verifier::WEBAUTHN_VERIFIER_WASM_SHA256;
    use crate::weighted_threshold_policy::WEIGHTED_THRESHOLD_POLICY_WASM_SHA256;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum SingletonKind {
        Ed25519Verifier,
        WebAuthnVerifier,
        SpendingLimit,
        SimpleThreshold,
        WeightedThreshold,
    }

    const ALL_SINGLETONS: [SingletonKind; 5] = [
        SingletonKind::Ed25519Verifier,
        SingletonKind::WebAuthnVerifier,
        SingletonKind::SpendingLimit,
        SingletonKind::SimpleThreshold,
        SingletonKind::WeightedThreshold,
    ];

    impl SingletonKind {
        fn expected_sha256(self) -> String {
            match self {
                Self::Ed25519Verifier => ED25519_VERIFIER_WASM_SHA256.to_owned(),
                Self::WebAuthnVerifier => WEBAUTHN_VERIFIER_WASM_SHA256.to_owned(),
                Self::SpendingLimit => SPENDING_LIMIT_POLICY_WASM_SHA256.to_owned(),
                Self::SimpleThreshold => to_hex(&THRESHOLD_POLICY_WASM_HASHES[0]),
                Self::WeightedThreshold => WEIGHTED_THRESHOLD_POLICY_WASM_SHA256.to_owned(),
            }
        }

        fn seed(self, registry: &mut VerifierRegistry, net: &str, addr: String, sha: String) {
            match self {
                Self::Ed25519Verifier => {
                    registry.record_ed25519_verifier(net, addr, sha).unwrap();
                }
                Self::WebAuthnVerifier => {
                    registry.record_webauthn_verifier(net, addr, sha).unwrap();
                }
                Self::SpendingLimit => {
                    registry
                        .record_spending_limit_policy(net, addr, sha)
                        .unwrap();
                }
                Self::SimpleThreshold => {
                    registry
                        .record_simple_threshold_policy(net, addr, sha)
                        .unwrap();
                }
                Self::WeightedThreshold => {
                    registry
                        .record_weighted_threshold_policy(net, addr, sha)
                        .unwrap();
                }
            }
        }

        fn read_slot(self, registry: &VerifierRegistry, net: &str) -> Option<(String, String)> {
            match self {
                Self::Ed25519Verifier => registry
                    .ed25519_verifier_for(net)
                    .map(|e| (e.address.clone(), e.wasm_sha256.clone())),
                Self::WebAuthnVerifier => registry
                    .webauthn_verifier_for(net)
                    .map(|e| (e.address.clone(), e.wasm_sha256.clone())),
                Self::SpendingLimit => registry
                    .spending_limit_policy_for(net)
                    .map(|e| (e.address.clone(), e.wasm_sha256.clone())),
                Self::SimpleThreshold => registry
                    .simple_threshold_policy_for(net)
                    .map(|e| (e.address.clone(), e.wasm_sha256.clone())),
                Self::WeightedThreshold => registry
                    .weighted_threshold_policy_for(net)
                    .map(|e| (e.address.clone(), e.wasm_sha256.clone())),
            }
        }

        fn is_matching_drift(self, err: &SaError) -> bool {
            match self {
                Self::Ed25519Verifier => matches!(err, SaError::Ed25519VerifierSha256Drift { .. }),
                Self::WebAuthnVerifier => {
                    matches!(err, SaError::WebAuthnVerifierSha256Drift { .. })
                }
                Self::SpendingLimit => {
                    matches!(err, SaError::SpendingLimitPolicySha256Drift { .. })
                }
                Self::SimpleThreshold => {
                    matches!(err, SaError::SimpleThresholdPolicySha256Drift { .. })
                }
                Self::WeightedThreshold => {
                    matches!(err, SaError::WeightedThresholdPolicySha256Drift { .. })
                }
            }
        }

        async fn deploy(
            self,
            rpc_url: String,
            registry_path: PathBuf,
            base_fee: u32,
        ) -> Result<(String, &'static str), SaError> {
            let deployer = DeployerKeypair::from_signer(
                "counting".to_owned(),
                Box::new(CountingSigner::new([0x61; 32])),
            );
            let fee = ResolvedFeePerOp {
                stroops: base_fee,
                percentile_label: "profile_default".to_owned(),
            };
            let timeout = Duration::from_secs(10);
            let network_passphrase = TESTNET_PASSPHRASE.to_owned();
            match self {
                Self::Ed25519Verifier => {
                    let r = deploy_ed25519_verifier(
                        Ed25519VerifierDeployArgs {
                            deployer,
                            network_passphrase,
                            rpc_url,
                            timeout,
                            fee,
                            dry_run: false,
                            registry_path_override: Some(registry_path),
                        },
                        None,
                    )
                    .await?;
                    Ok((r.verifier_address, r.status))
                }
                Self::WebAuthnVerifier => {
                    let r = deploy_webauthn_verifier(
                        WebAuthnVerifierDeployArgs {
                            deployer,
                            network_passphrase,
                            rpc_url,
                            timeout,
                            fee,
                            dry_run: false,
                            registry_path_override: Some(registry_path),
                        },
                        None,
                    )
                    .await?;
                    Ok((r.verifier_address, r.status))
                }
                Self::SpendingLimit => {
                    let r = deploy_spending_limit_policy(
                        SpendingLimitPolicyDeployArgs {
                            deployer,
                            network_passphrase,
                            rpc_url,
                            timeout,
                            fee,
                            dry_run: false,
                            registry_path_override: Some(registry_path),
                        },
                        None,
                    )
                    .await?;
                    Ok((r.policy_address, r.status))
                }
                Self::SimpleThreshold => {
                    let r = deploy_policy(
                        PolicyDeployArgs {
                            kind: PolicyDeployKind::SimpleThreshold,
                            deployer,
                            network_passphrase,
                            rpc_url,
                            timeout,
                            fee,
                            dry_run: false,
                            registry_path_override: Some(registry_path),
                        },
                        None,
                    )
                    .await?;
                    Ok((r.policy_address, r.status))
                }
                Self::WeightedThreshold => {
                    let r = deploy_policy(
                        PolicyDeployArgs {
                            kind: PolicyDeployKind::WeightedThreshold,
                            deployer,
                            network_passphrase,
                            rpc_url,
                            timeout,
                            fee,
                            dry_run: false,
                            registry_path_override: Some(registry_path),
                        },
                        None,
                    )
                    .await?;
                    Ok((r.policy_address, r.status))
                }
            }
        }
    }

    #[tokio::test]
    async fn singleton_already_deployed_and_drift_across_all_five_kinds() {
        let seeded_addr = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned();
        let drifted_sha = "11".repeat(32);

        for kind in ALL_SINGLETONS {
            // Matching sha256 in the kind's own slot short-circuits offline
            // and returns the recorded address rather than the caller-derived one.
            let tmp = tempfile::tempdir().unwrap();
            let registry_path = tmp.path().join("networks.toml");
            {
                let mut reg = VerifierRegistry::open_at(registry_path.clone()).unwrap();
                kind.seed(
                    &mut reg,
                    TESTNET_PASSPHRASE,
                    seeded_addr.clone(),
                    kind.expected_sha256(),
                );
                reg.persist().unwrap();
            }
            let (addr, status) = kind
                .deploy("http://127.0.0.1:1".to_owned(), registry_path, 100)
                .await
                .unwrap_or_else(|e| panic!("{kind:?} already_deployed must succeed: {e:?}"));
            assert_eq!(status, "already_deployed", "{kind:?}");
            assert_eq!(addr, seeded_addr, "{kind:?}");

            // Mismatched sha256 in the kind's own slot refuses with the
            // kind-specific Sha256Drift variant.
            let drift_tmp = tempfile::tempdir().unwrap();
            let drift_path = drift_tmp.path().join("networks.toml");
            {
                let mut reg = VerifierRegistry::open_at(drift_path.clone()).unwrap();
                kind.seed(
                    &mut reg,
                    TESTNET_PASSPHRASE,
                    seeded_addr.clone(),
                    drifted_sha.clone(),
                );
                reg.persist().unwrap();
            }
            let err = kind
                .deploy("http://127.0.0.1:1".to_owned(), drift_path, 100)
                .await
                .unwrap_err();
            assert!(
                kind.is_matching_drift(&err),
                "{kind:?} expected its Sha256Drift variant, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn singleton_deploy_records_own_registry_slot_across_all_five_kinds() {
        for kind in ALL_SINGLETONS {
            let expected_sha = kind.expected_sha256();
            let wasm_hash_bytes = decode_hex32(&expected_sha).unwrap();
            let instance_xdr = LedgerEntryData::ContractData(ContractDataEntry {
                ext: ExtensionPoint::V0,
                contract: ScAddress::Contract(ContractId(Hash([0xCD; 32]))),
                key: ScVal::LedgerKeyContractInstance,
                durability: ContractDataDurability::Persistent,
                val: ScVal::ContractInstance(ScContractInstance {
                    executable: ContractExecutable::Wasm(Hash(wasm_hash_bytes)),
                    storage: Some(ScMap::default()),
                }),
            })
            .to_xdr_base64(Limits::none())
            .unwrap();

            for verify in [false, true] {
                let server = wiremock::MockServer::start().await;
                mount_deploy_rpc_mock(
                    &server,
                    DeployRpcMockConfig {
                        wasm_on_chain: Some(verify),
                        contract_data: if verify {
                            MockContractDataBehavior::Entry(instance_xdr.clone())
                        } else {
                            MockContractDataBehavior::RpcError
                        },
                        simulate: MockSimBehavior::reporting(1000),
                        send: MockSendBehavior::Pending,
                    },
                )
                .await;

                let tmp = tempfile::tempdir().unwrap();
                let registry_path = tmp.path().join("networks.toml");
                let outcome = kind.deploy(server.uri(), registry_path.clone(), 100).await;
                if !verify {
                    let error = outcome.unwrap_err();
                    assert!(
                        matches!(
                            error.inner(),
                            SaError::DeploymentFailed {
                                phase: "post_deploy_verification",
                                ..
                            }
                        ),
                        "{error:?}"
                    );
                    assert!(error.to_string().contains("A signed object left"));
                    assert!(
                        matches!(error,SaError::AfterSignedRequest(_,request) if request.envelope_hash.is_some())
                    );
                    continue;
                }
                let (addr, status) =
                    outcome.unwrap_or_else(|e| panic!("{kind:?} deploy must succeed: {e:?}"));
                assert_eq!(status, "deployed", "{kind:?}");

                let reg = VerifierRegistry::open_at(registry_path).unwrap();
                for slot in ALL_SINGLETONS {
                    if slot == kind {
                        assert_eq!(
                            slot.read_slot(&reg, TESTNET_PASSPHRASE),
                            Some((addr.clone(), expected_sha.clone())),
                            "{kind:?} must record its own registry slot"
                        );
                    } else {
                        assert_eq!(
                            slot.read_slot(&reg, TESTNET_PASSPHRASE),
                            None,
                            "{kind:?} must not write into {slot:?}'s slot"
                        );
                    }
                }
            }
        }
    }

    /// The upload and the creation each pay the caller's base fee plus the
    /// resource fee of their own simulation and carry its data. The endpoint
    /// embeds zero, and the data embeds the resource fee.
    #[tokio::test]
    async fn each_step_sends_the_base_fee_and_the_resource_fee() {
        use stellar_agent_test_support::echo_id_responder::{rpc_requests, sent_envelopes};
        use stellar_xdr::{ReadXdr as _, TransactionEnvelope, TransactionExt};

        for (base_fee, resource_fee, total) in
            [(250, 1000, 1250), (100_000_000, 100_000_000, 200_000_000)]
        {
            let server = wiremock::MockServer::start().await;
            mount_deploy_rpc_mock(
                &server,
                DeployRpcMockConfig {
                    wasm_on_chain: Some(false),
                    contract_data: MockContractDataBehavior::RpcError,
                    simulate: MockSimBehavior::reporting(resource_fee),
                    send: MockSendBehavior::Pending,
                },
            )
            .await;
            let tmp = tempfile::tempdir().unwrap();
            let error = SingletonKind::Ed25519Verifier
                .deploy(server.uri(), tmp.path().join("networks.toml"), base_fee)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error.inner(),
                    SaError::DeploymentFailed {
                        phase: "post_deploy_verification",
                        ..
                    }
                ),
                "both steps confirm: {error:?}"
            );
            let requests = rpc_requests(&server).await;
            let sent: Vec<_> = sent_envelopes(&requests)
                .map(|envelope| {
                    let TransactionEnvelope::Tx(envelope) =
                        TransactionEnvelope::from_xdr_base64(envelope, Limits::none()).unwrap()
                    else {
                        panic!("v1 envelope")
                    };
                    (envelope.tx.fee, envelope.tx.ext)
                })
                .collect();
            let expected = [1, 2].map(|simulation| {
                let data = crate::signing::recovery_test_fixtures::numbered_transaction_data(
                    simulation,
                    resource_fee.try_into().unwrap(),
                );
                (total, TransactionExt::V1(data))
            });
            assert_eq!(sent, expected, "the upload and the creation at {base_fee}");
        }
    }

    #[tokio::test]
    async fn stale_sequence_reports_submit_phase() {
        use stellar_agent_core::error::{SubmissionError, WalletError};
        use stellar_xdr::{TransactionResult, TransactionResultExt, TransactionResultResult};

        let stale = TransactionResult {
            fee_charged: 100,
            result: TransactionResultResult::TxBadSeq,
            ext: TransactionResultExt::V0,
        }
        .to_xdr_base64(Limits::none())
        .unwrap();
        let server = wiremock::MockServer::start().await;
        mount_deploy_rpc_mock(
            &server,
            DeployRpcMockConfig {
                wasm_on_chain: Some(false),
                contract_data: MockContractDataBehavior::Empty,
                simulate: MockSimBehavior::reporting(1000),
                send: MockSendBehavior::PendingThenFailed { result_xdr: stale },
            },
        )
        .await;

        let deployer = DeployerKeypair::from_signer(
            "counting".to_owned(),
            Box::new(CountingSigner::new([0x61; 32])),
        );
        let deployer_pubkey = deployer.deployer_pubkey().await.unwrap();
        let timeout = Duration::from_secs(5);
        let clients = DeployClients::new(&server.uri(), timeout).unwrap();
        let wasm = b"\0asm\x01\0\0\0";
        let wasm_hash_bytes = [0xAA; 32];
        let wasm_hash_hex = "aa".repeat(32);
        let salt_hex = "bb".repeat(32);

        let cases = [
            (
                "smart_account",
                DeployTxProfile::SMART_ACCOUNT,
                "submit",
                "submit",
            ),
            ("timelock", DeployTxProfile::TIMELOCK, "upload", "deploy"),
            (
                "singleton",
                DeployTxProfile::singleton(DeployLogSink::Ed25519Verifier),
                "submit",
                "submit",
            ),
        ];
        for (name, profile, upload_phase, deploy_phase) in cases {
            let mut acct = BaselibAccount::new(&deployer_pubkey, "1").unwrap();
            let err = ensure_wasm_uploaded(
                &mut acct,
                UploadWasmParams {
                    profile,
                    clients: &clients,
                    deployer: &deployer,
                    deployer_pubkey: &deployer_pubkey,
                    network_passphrase: TESTNET_PASSPHRASE,
                    timeout,
                    base_fee: 100,
                    wasm,
                    wasm_hash_bytes,
                    wasm_hash_hex: &wasm_hash_hex,
                },
            )
            .await
            .err()
            .expect("a stale upload sequence must fail");
            assert!(err.to_string().contains("A signed object left the wallet"));
            assert!(
                matches!(&err,SaError::AfterSignedRequest(_,request) if request.envelope_hash.is_some() && request.ledger.is_none())
            );
            match err.inner() {
                SaError::DeploymentFailed {
                    phase,
                    redacted_reason,
                } => {
                    assert_eq!(*phase, upload_phase, "{name}: upload phase");
                    assert_eq!(
                        redacted_reason,
                        &format!(
                            "upload submission failed: {}",
                            WalletError::Submission(SubmissionError::SequenceNumberStale)
                        ),
                        "{name}: upload reason {redacted_reason}"
                    );
                }
                other => panic!("{name}: upload error {other:?}"),
            }

            let mut acct = BaselibAccount::new(&deployer_pubkey, "1").unwrap();
            let err = execute_create_contract_v2(
                &mut acct,
                CreateContractParams {
                    profile,
                    clients: &clients,
                    deployer: &deployer,
                    deployer_pubkey: &deployer_pubkey,
                    network_passphrase: TESTNET_PASSPHRASE,
                    timeout,
                    base_fee: 100,
                    salt: [0xBB; 32],
                    salt_hex: &salt_hex,
                    wasm_hash_bytes,
                    wasm_hash_hex: &wasm_hash_hex,
                    constructor_args: VecM::default(),
                },
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("A signed object left the wallet"));
            assert!(
                matches!(&err,SaError::AfterSignedRequest(_,request) if request.envelope_hash.is_some() && request.ledger.is_none())
            );
            match err.inner() {
                SaError::DeploymentFailed {
                    phase,
                    redacted_reason,
                } => {
                    assert_eq!(*phase, deploy_phase, "{name}: deploy phase");
                    assert_eq!(
                        redacted_reason,
                        &format!(
                            "deploy submission failed: {}",
                            WalletError::Submission(SubmissionError::SequenceNumberStale)
                        ),
                        "{name}: deploy reason {redacted_reason}"
                    );
                }
                other => panic!("{name}: deploy error {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn deploy_tx_profile_texts_per_deployer() {
        struct PostDeployTexts {
            rpc_err_prefix: &'static str,
            empty_msg: &'static str,
        }

        struct ProfileCase {
            name: &'static str,
            profile: DeployTxProfile,
            wasm_too_large_msg: &'static str,
            empty_sim_suffix: &'static str,
            deployer_reparse_msg: &'static str,
            post_deploy: Option<PostDeployTexts>,
        }

        let derived_address = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let cases = [
            ProfileCase {
                name: "smart_account",
                profile: DeployTxProfile::SMART_ACCOUNT,
                wasm_too_large_msg: "WASM exceeds BytesM maximum length",
                empty_sim_suffix: " (no error field and no min_resource_fee/transaction_data)",
                deployer_reparse_msg: "deployer G-strkey parse failed after fetch_account succeeded \
                                       (unexpected internal inconsistency)",
                post_deploy: Some(PostDeployTexts {
                    rpc_err_prefix: "get_ledger_entries (post-deploy) failed: ",
                    empty_msg: "rpc returned no contract-instance entry for \
                                newly-deployed account CAAAA...AD2KM",
                }),
            },
            ProfileCase {
                name: "timelock",
                profile: DeployTxProfile::TIMELOCK,
                wasm_too_large_msg: "TIMELOCK_CONTROLLER_WASM exceeds BytesM maximum length",
                empty_sim_suffix: "",
                deployer_reparse_msg: "deployer G-strkey parse failed after fetch_account succeeded",
                post_deploy: None,
            },
            ProfileCase {
                name: "singleton",
                profile: DeployTxProfile::singleton(DeployLogSink::Ed25519Verifier),
                wasm_too_large_msg: "WASM exceeds BytesM maximum length",
                empty_sim_suffix: "",
                deployer_reparse_msg: "deployer G-strkey parse failed after fetch_account succeeded",
                post_deploy: Some(PostDeployTexts {
                    rpc_err_prefix: "getLedgerEntries (post-deploy verify) failed: ",
                    empty_msg: "post-deploy getLedgerEntries returned no entries",
                }),
            },
        ];

        let empty_server = wiremock::MockServer::start().await;
        mount_deploy_rpc_mock(
            &empty_server,
            DeployRpcMockConfig {
                wasm_on_chain: Some(false),
                contract_data: MockContractDataBehavior::Empty,
                simulate: MockSimBehavior::EmptyResult,
                send: MockSendBehavior::Pending,
            },
        )
        .await;

        let [
            above_ceiling_server,
            honest_server,
            failing_server,
            undecodable_auth_server,
        ] = [
            wiremock::MockServer::start().await,
            wiremock::MockServer::start().await,
            wiremock::MockServer::start().await,
            wiremock::MockServer::start().await,
        ];
        for (server, wasm_on_chain, simulate) in [
            (
                &above_ceiling_server,
                Some(false),
                MockSimBehavior::reporting(100_000_001),
            ),
            (
                &honest_server,
                Some(false),
                MockSimBehavior::reporting(1000),
            ),
            (&failing_server, None, MockSimBehavior::reporting(1000)),
            (
                &undecodable_auth_server,
                Some(false),
                MockSimBehavior::Normal {
                    busy: 0,
                    delayed: false,
                    auth_b64: Some(truncated_authorization()),
                    calls: std::sync::Arc::default(),
                    min_resource_fee: 1000,
                },
            ),
        ] {
            mount_deploy_rpc_mock(
                server,
                DeployRpcMockConfig {
                    wasm_on_chain,
                    contract_data: MockContractDataBehavior::RpcError,
                    simulate,
                    send: MockSendBehavior::Pending,
                },
            )
            .await;
        }

        let signer = CountingSigner::new([0x61; 32]);
        let deployer =
            DeployerKeypair::from_signer("counting".to_owned(), Box::new(signer.clone()));
        let deployer_pubkey = deployer.deployer_pubkey().await.unwrap();
        let timeout = Duration::from_secs(5);
        let wasm = b"\0asm\x01\0\0\0";
        let wasm_hash_bytes = [0xAA; 32];
        let wasm_hash_hex = "aa".repeat(32);
        let salt = [0xBB; 32];
        let salt_hex = "bb".repeat(32);

        fn assert_deployment_failed(
            err: SaError,
            expected_phase: &str,
            expected_reason: &str,
            ctx: &str,
        ) {
            match err {
                SaError::DeploymentFailed {
                    phase,
                    redacted_reason,
                } => {
                    assert_eq!(phase, expected_phase, "{ctx}: phase");
                    assert_eq!(redacted_reason, expected_reason, "{ctx}: redacted_reason");
                }
                other => panic!("{ctx}: expected DeploymentFailed, got {other:?}"),
            }
        }

        for case in cases {
            assert_eq!(
                case.profile.wasm_too_large_msg, case.wasm_too_large_msg,
                "{}: wasm_too_large_msg",
                case.name
            );

            let empty_clients = DeployClients::new(&empty_server.uri(), timeout).unwrap();
            let above_ceiling_clients =
                DeployClients::new(&above_ceiling_server.uri(), timeout).unwrap();
            let honest_clients = DeployClients::new(&honest_server.uri(), timeout).unwrap();
            let failing_clients = DeployClients::new(&failing_server.uri(), timeout).unwrap();

            // 1. Upload simulation without min_resource_fee -> empty_sim_suffix.
            let mut acct = BaselibAccount::new(&deployer_pubkey, "1").unwrap();
            let err = ensure_wasm_uploaded(
                &mut acct,
                UploadWasmParams {
                    profile: case.profile,
                    clients: &empty_clients,
                    deployer: &deployer,
                    deployer_pubkey: &deployer_pubkey,
                    network_passphrase: TESTNET_PASSPHRASE,
                    timeout,
                    base_fee: 100,
                    wasm,
                    wasm_hash_bytes,
                    wasm_hash_hex: &wasm_hash_hex,
                },
            )
            .await
            .err()
            .expect("upload without min_resource_fee must fail");
            assert_deployment_failed(
                err,
                "simulate",
                &format!(
                    "upload rpc returned response without simulation result{}",
                    case.empty_sim_suffix
                ),
                &format!("{}: upload empty_sim_suffix", case.name),
            );

            // 2. Deploy simulation without min_resource_fee -> empty_sim_suffix, and
            // one with a valid fee, valid transaction data, and an authorization
            // that declares more bytes than its text holds.
            for (server, expected_reason, check) in [
                (
                    &empty_server,
                    format!(
                        "deploy rpc returned response without simulation result{}",
                        case.empty_sim_suffix
                    ),
                    "empty_sim_suffix",
                ),
                (
                    &undecodable_auth_server,
                    "deploy simulation: results decode failed: xdr processing error: length \
                     limit exceeded"
                        .to_owned(),
                    "undecodable authorization",
                ),
            ] {
                let clients = DeployClients::new(&server.uri(), timeout).unwrap();
                let mut acct = BaselibAccount::new(&deployer_pubkey, "1").unwrap();
                let err = execute_create_contract_v2(
                    &mut acct,
                    CreateContractParams {
                        profile: case.profile,
                        clients: &clients,
                        deployer: &deployer,
                        deployer_pubkey: &deployer_pubkey,
                        network_passphrase: TESTNET_PASSPHRASE,
                        timeout,
                        base_fee: 100,
                        salt,
                        salt_hex: &salt_hex,
                        wasm_hash_bytes,
                        wasm_hash_hex: &wasm_hash_hex,
                        constructor_args: VecM::default(),
                    },
                )
                .await
                .unwrap_err();
                assert_deployment_failed(
                    err,
                    "simulate",
                    &expected_reason,
                    &format!("{}: deploy {check}", case.name),
                );
            }

            // 3. A resource fee or a base fee above the ceiling, on each step.
            for (clients, base_fee, check) in [
                (&above_ceiling_clients, 100, "the minimum resource fee"),
                (&honest_clients, 100_000_001, "the base fee"),
            ] {
                let mut acct = BaselibAccount::new(&deployer_pubkey, "1").unwrap();
                let upload_err = ensure_wasm_uploaded(
                    &mut acct,
                    UploadWasmParams {
                        profile: case.profile,
                        clients,
                        deployer: &deployer,
                        deployer_pubkey: &deployer_pubkey,
                        network_passphrase: TESTNET_PASSPHRASE,
                        timeout,
                        base_fee,
                        wasm,
                        wasm_hash_bytes,
                        wasm_hash_hex: &wasm_hash_hex,
                    },
                )
                .await
                .err()
                .expect("an upload fee above the ceiling must fail");
                let mut acct = BaselibAccount::new(&deployer_pubkey, "1").unwrap();
                let deploy_err = execute_create_contract_v2(
                    &mut acct,
                    CreateContractParams {
                        profile: case.profile,
                        clients,
                        deployer: &deployer,
                        deployer_pubkey: &deployer_pubkey,
                        network_passphrase: TESTNET_PASSPHRASE,
                        timeout,
                        base_fee,
                        salt,
                        salt_hex: &salt_hex,
                        wasm_hash_bytes,
                        wasm_hash_hex: &wasm_hash_hex,
                        constructor_args: VecM::default(),
                    },
                )
                .await
                .unwrap_err();
                for (step, err) in [("upload", upload_err), ("deploy", deploy_err)] {
                    assert_deployment_failed(
                        err,
                        "simulate",
                        &format!(
                            "{step} simulation: {check} exceeds the wallet's ceiling of \
                             100000000 stroops"
                        ),
                        &format!("{}: {step} {check}", case.name),
                    );
                }
            }
            assert_eq!(signer.sign_calls(), 0, "{}: nothing is signed", case.name);

            // The pre-flight read of the Wasm entry fails with the endpoint's text,
            // quoted and bounded.
            let mut acct = BaselibAccount::new(&deployer_pubkey, "1").unwrap();
            let err = ensure_wasm_uploaded(
                &mut acct,
                UploadWasmParams {
                    profile: case.profile,
                    clients: &failing_clients,
                    deployer: &deployer,
                    deployer_pubkey: &deployer_pubkey,
                    network_passphrase: TESTNET_PASSPHRASE,
                    timeout,
                    base_fee: 100,
                    wasm,
                    wasm_hash_bytes,
                    wasm_hash_hex: &wasm_hash_hex,
                },
            )
            .await
            .err()
            .expect("a failed pre-flight read must fail");
            assert_deployment_failed(
                err,
                "build",
                &format!(
                    "getLedgerEntries (wasm pre-flight) failed: {}",
                    quoted_long_error(-32000)
                ),
                &format!("{}: pre-flight RPC error", case.name),
            );

            // 4. Invalid deployer strkey on CreateContractV2 -> deployer_reparse_msg.
            let mut acct = BaselibAccount::new(&deployer_pubkey, "1").unwrap();
            let err = execute_create_contract_v2(
                &mut acct,
                CreateContractParams {
                    profile: case.profile,
                    clients: &empty_clients,
                    deployer: &deployer,
                    deployer_pubkey: "not-a-valid-g-strkey",
                    network_passphrase: TESTNET_PASSPHRASE,
                    timeout,
                    base_fee: 100,
                    salt,
                    salt_hex: &salt_hex,
                    wasm_hash_bytes,
                    wasm_hash_hex: &wasm_hash_hex,
                    constructor_args: VecM::default(),
                },
            )
            .await
            .unwrap_err();
            assert_deployment_failed(
                err,
                "build",
                case.deployer_reparse_msg,
                &format!("{}: deployer_reparse_msg", case.name),
            );

            if let Some(post_deploy) = case.post_deploy {
                // 5. Empty contract-instance entry -> is_smart_account() empty-entry text.
                let err = verify_deployed_instance(
                    &empty_clients,
                    derived_address,
                    &wasm_hash_hex,
                    case.profile,
                )
                .await
                .unwrap_err();
                assert_deployment_failed(
                    err,
                    "post_deploy_verification",
                    post_deploy.empty_msg,
                    &format!("{}: post_deploy empty entry", case.name),
                );

                // 6. Post-deploy getLedgerEntries RPC error -> is_smart_account() RPC error prefix
                // and the endpoint's text, quoted and bounded.
                let err = verify_deployed_instance(
                    &honest_clients,
                    derived_address,
                    &wasm_hash_hex,
                    case.profile,
                )
                .await
                .unwrap_err();
                assert_deployment_failed(
                    err,
                    "post_deploy_verification",
                    &format!(
                        "{}{}",
                        post_deploy.rpc_err_prefix,
                        quoted_long_error(-32000)
                    ),
                    &format!("{}: post_deploy RPC error", case.name),
                );
            }
        }
    }
}
