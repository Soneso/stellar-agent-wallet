//! DeFindex `DefiAdapter` implementation for the `vault` verb.
//!
//! # What this module does
//!
//! Implements `stellar_agent_defi::adapter::DefiAdapter` for the DeFindex
//! vault protocol, exposing the `vault` verb through the dispatch seam.
//!
//! The adapter handles both `deposit` and `withdraw` sub-actions, dispatched
//! by the presence of `VaultDepositArgs` vs `VaultWithdrawArgs` at downcast time.
//!
//! # Ordered trust gate enforcement (inline in submit)
//!
//! The ordered trust gate runs INLINE inside `submit_deposit` and
//! `submit_withdraw`, AFTER structural validation and BEFORE ScVal encoding.
//! The gate steps are enforced in order via `?`-early-return (fail-closed):
//!
//! 1. **PIN-VERIFY**: `verify_defindex_vault_wasm` confirms the vault's
//!    on-chain WASM hash matches the pinned DeFindex vault hash (two-RPC check).
//! 2. **Upgradable flag**: `read_vault_upgradable_flag` reads the
//!    `DataKey::Upgradable` value from instance storage.
//! 3. **Roles + management mode**: `read_vault_roles` reads all four role
//!    addresses; `management_mode` is computed from the on-chain snapshot.
//! 4. **Upgradable refusal**: `UpgradableEvalExt::evaluate` refuses when
//!    the vault is upgradable and the management mode is not self-managed,
//!    unless `override_upgradable = true`.
//! 5. **Asset-count validation**: `read_vault_assets` reads the on-chain
//!    asset count (bounded by `MAX_VAULT_ASSETS`); `validate_against_asset_count`
//!    confirms the caller's amounts vectors match.
//!
//! The dispatch site (MCP/CLI) builds the RICH `VaultOperationPreview` (role
//! disclosure, Blend-strategy detection) from its own gate run before it calls
//! `submit`. `submit` runs the gate again, because the vault can change between
//! that preview and the signature. The REFUSALS (upgradable,
//! pin, counts) are enforced here in submit, not delegated to the dispatch site.
//!
//! # Signed invocation tree
//!
//! The wallet signs the vault call this adapter built as the root of its
//! authorization, never a root the simulation returns. A deposit declares, per
//! vault asset, `transfer(from = wallet, to = vault, amount)` calls totaling at
//! most that asset's `amounts_desired` entry; a withdraw declares no
//! sub-invocations, since its asset transfers are the vault's to authorize.
//! A simulated tree outside the declaration is refused before signing with
//! `simulation.divergence.auth_contexts`.
//!
//! # Witness consumption
//!
//! [`DefindexVaultAdapter::submit`] consumes the [`SubmitWitness`] by logging,
//! then drops it.  The witness is held until after `submit_signed_invoke`
//! returns; a submit that errors still consumed a witness (the gate ran).
//!
//! # Fail-closed `Any` downcast
//!
//! The `args: &dyn Any` downcast is fail-closed: a cast miss returns
//! `DefiAdapterError::InvalidArguments`, never `.unwrap()` or panic.

use std::any::Any;

use async_trait::async_trait;

use stellar_agent_core::ContextRuleId;
use stellar_agent_core::profile::schema::DEFAULT_SUBMIT_TIMEOUT_SECS;
use stellar_agent_defi::adapter::{DefiAdapter, DefiAdapterCtx, DefiAdapterError, DefiPreview};
use stellar_agent_defi::dispatch::SubmitWitness;
use stellar_agent_defi::scval::contract_strkey_to_sc_address;
use stellar_agent_network::refuse_mainnet_write;
use stellar_agent_smart_account::submit::{
    DeclaredSubInvocations, DeclaredTransfer, SubmitInvokeArgs, submit_signed_invoke,
};

use crate::abi::{VaultDepositArgs, VaultWithdrawArgs, WalletAssetStrategySet};
use crate::scval::{
    VaultScValError, args_to_vecm, encode_c_strkey_address, encode_vault_deposit_args,
    encode_vault_withdraw_args,
};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// DeFindex vault `deposit` function name.
///
/// Matches the DeFindex vault contract interface.
const DEFINDEX_DEPOSIT_FN: &str = "deposit";

/// DeFindex vault `withdraw` function name.
///
/// Matches the DeFindex vault contract interface.
const DEFINDEX_WITHDRAW_FN: &str = "withdraw";

/// Operation label for `submit_signed_invoke` observability logs.
const DEFINDEX_SUBMIT_OP_LABEL: &str = "defindex_vault";

// ─────────────────────────────────────────────────────────────────────────────
// DefindexVaultAdapter
// ─────────────────────────────────────────────────────────────────────────────

/// DeFindex vault adapter implementing [`DefiAdapter`].
///
/// Exposes the `"vault"` verb through the DeFi dispatch seam.
/// Handles both deposit and withdraw sub-actions, dispatching on arg type
/// at downcast time.
#[derive(Debug)]
pub struct DefindexVaultAdapter;

impl DefindexVaultAdapter {
    /// Constructs a new `DefindexVaultAdapter`.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Default for DefindexVaultAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DefiAdapter for DefindexVaultAdapter {
    fn verb(&self) -> &'static str {
        "vault"
    }

    /// Produces a minimal [`DefiPreview`] from `VaultDepositArgs` or `VaultWithdrawArgs`.
    ///
    /// This preview checks the arguments, the source address and the mainnet
    /// refusal. It does NOT fetch on-chain data (roles, assets, Blend detection).  The rich `VaultOperationPreview`
    /// with roles, Blend-strategy disclosure, and management mode is built at
    /// the dispatch site (MCP/CLI) and its `summary()` is included in the submit
    /// response.  The REFUSALS (pin, upgradable, asset-count) are enforced
    /// inline in `submit`, not in `preview`.
    ///
    /// # Errors
    ///
    /// Returns [`DefiAdapterError::InvalidArguments`] when:
    /// - `args` cannot be downcast to `VaultDepositArgs` or `VaultWithdrawArgs`.
    /// - Structural validation of the args fails.
    /// - `from_address` is not a C-strkey.
    ///
    /// Returns [`DefiAdapterError::MainnetWriteForbidden`] for a mainnet
    /// passphrase or a mainnet-pattern endpoint.
    async fn preview(
        &self,
        args: &(dyn Any + Send + Sync),
        ctx: &DefiAdapterCtx<'_>,
    ) -> Result<DefiPreview, DefiAdapterError> {
        // Try deposit first, then withdraw.  Fail-closed on miss.
        if let Some(deposit_args) = args.downcast_ref::<VaultDepositArgs>() {
            return self.preview_deposit(deposit_args, ctx).await;
        }
        if let Some(withdraw_args) = args.downcast_ref::<VaultWithdrawArgs>() {
            return self.preview_withdraw(withdraw_args, ctx).await;
        }
        Err(DefiAdapterError::InvalidArguments {
            reason:
                "expected VaultDepositArgs or VaultWithdrawArgs; downcast failed (programmer error)"
                    .to_owned(),
        })
    }

    /// Executes the DeFindex vault `deposit` or `withdraw` call via
    /// `submit_signed_invoke`, consuming the [`SubmitWitness`].
    ///
    /// # Submit flow
    ///
    /// 1. Downcast `args` to `VaultDepositArgs` or `VaultWithdrawArgs`.
    /// 2. Refuse a context without a submission recorder, validate structural
    ///    constraints, and refuse a context without a signer, a passphrase or a
    ///    chain id. Then refuse an invalid source address, and a mainnet passphrase
    ///    or endpoint. No request is sent before step 3.
    /// 3. Run the ordered trust gate (fail-closed, in order):
    ///    a. PIN-VERIFY vault WASM hash.
    ///    b. Read `DataKey::Upgradable` flag.
    ///    c. Read roles + compute management mode.
    ///    d. Evaluate upgradable refusal (exempt for self-managed, refused for
    ///       delegated/not-manager unless `override_upgradable = true`).
    ///    e. Read on-chain asset list and validate amounts-vector lengths.
    /// 4. Encode args as `ScVal` argument vector (positional, per ABI).
    /// 5. Build `HostFunction::InvokeContract`.
    /// 6. Call `submit_signed_invoke`.
    /// 7. Drop witness after submit completes.
    ///
    /// # Errors
    ///
    /// Returns [`DefiAdapterError`] when:
    /// - Downcast fails.
    /// - Submit context fields absent, including the recorder.
    /// - `from_address` is not a C-strkey.
    /// - The passphrase or the endpoint is mainnet
    ///   ([`DefiAdapterError::MainnetWriteForbidden`]).
    /// - Any ordered-gate step fails (pin, upgradable refusal, asset count mismatch).
    /// - ScVal encoding fails.
    /// - `submit_signed_invoke` returns an error.
    async fn submit(
        &self,
        args: &(dyn Any + Send + Sync),
        ctx: &DefiAdapterCtx<'_>,
        witness: SubmitWitness,
    ) -> Result<(), DefiAdapterError> {
        // Try deposit first, then withdraw.
        if let Some(deposit_args) = args.downcast_ref::<VaultDepositArgs>() {
            let deposit_args = deposit_args.clone();
            return self.submit_deposit(&deposit_args, ctx, witness).await;
        }
        if let Some(withdraw_args) = args.downcast_ref::<VaultWithdrawArgs>() {
            let withdraw_args = withdraw_args.clone();
            return self.submit_withdraw(&withdraw_args, ctx, witness).await;
        }
        // Witness is consumed here (drop) even on type mismatch, because the gate ran.
        drop(witness);
        Err(DefiAdapterError::InvalidArguments {
            reason: "expected VaultDepositArgs or VaultWithdrawArgs in submit; downcast failed"
                .to_owned(),
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Private preview helpers
// ─────────────────────────────────────────────────────────────────────────────

impl DefindexVaultAdapter {
    async fn preview_deposit(
        &self,
        deposit_args: &VaultDepositArgs,
        ctx: &DefiAdapterCtx<'_>,
    ) -> Result<DefiPreview, DefiAdapterError> {
        // Structural validation.
        deposit_args
            .validate_structure()
            .map_err(|e| DefiAdapterError::InvalidArguments {
                reason: format!("deposit args invalid: {e}"),
            })?;
        refuse_target(&deposit_args.from_address, ctx)?;

        // Built from the caller arguments and contract pin alone.
        let network = ctx.pin.network.clone();
        let vault_redacted = ctx.pin.redacted_address();
        let summary = format!(
            "vault=deposit vault={vault_redacted} network={network} amounts={:?} min={:?} invest={}",
            deposit_args.amounts_desired, deposit_args.amounts_min, deposit_args.invest
        );

        Ok(DefiPreview::new(
            "defindex",
            self.verb(),
            network.as_str(),
            vault_redacted,
            summary,
        ))
    }

    async fn preview_withdraw(
        &self,
        withdraw_args: &VaultWithdrawArgs,
        ctx: &DefiAdapterCtx<'_>,
    ) -> Result<DefiPreview, DefiAdapterError> {
        withdraw_args
            .validate_structure()
            .map_err(|e| DefiAdapterError::InvalidArguments {
                reason: format!("withdraw args invalid: {e}"),
            })?;
        refuse_target(&withdraw_args.from_address, ctx)?;

        let network = ctx.pin.network.clone();
        let vault_redacted = ctx.pin.redacted_address();
        let summary = format!(
            "vault=withdraw vault={vault_redacted} network={network} shares={} min_out={:?}",
            withdraw_args.withdraw_shares, withdraw_args.min_amounts_out
        );

        Ok(DefiPreview::new(
            "defindex",
            self.verb(),
            network.as_str(),
            vault_redacted,
            summary,
        ))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Private submit helpers
// ─────────────────────────────────────────────────────────────────────────────

impl DefindexVaultAdapter {
    async fn run_ordered_trust_gate(
        vault_address: &str,
        from_address: &str,
        override_upgradable: bool,
        ctx: &DefiAdapterCtx<'_>,
    ) -> Result<Vec<WalletAssetStrategySet>, DefiAdapterError> {
        // 3a. PIN-VERIFY: confirm vault WASM hash against the pinned DeFindex hash.
        crate::pins::verify_defindex_vault_wasm(vault_address, ctx.primary_rpc, ctx.secondary_rpc)
            .await
            .map_err(|e| DefiAdapterError::PinFailed {
                reason: format!("vault WASM pin-verify failed: {e}"),
            })?;

        // 3b. Read the upgradable flag from instance storage.
        let is_upgradable =
            crate::storage::read_vault_upgradable_flag(vault_address, ctx.primary_rpc)
                .await
                .map_err(|e| DefiAdapterError::Network {
                    reason: format!("vault upgradable-flag read failed: {e}"),
                })?;

        // 3c. Read roles and compute management mode.
        let roles = crate::roles::read_vault_roles(vault_address, ctx.primary_rpc)
            .await
            .map_err(|e| DefiAdapterError::Network {
                reason: format!("vault roles read failed: {e}"),
            })?;
        let mode = roles.management_mode(from_address);

        // 3d. Upgradable refusal (self-managed exempt; delegated/not-manager refused
        //     unless override_upgradable = true).
        crate::criteria::upgradable::UpgradableEvalExt::evaluate(
            is_upgradable,
            override_upgradable,
            &mode,
        )
        .map_err(|denial| DefiAdapterError::InvalidArguments {
            reason: denial.to_string(),
        })?;

        // 3e. Read on-chain asset list (bounded by MAX_VAULT_ASSETS).
        crate::storage::read_vault_assets(vault_address, ctx.primary_rpc)
            .await
            .map_err(|e| DefiAdapterError::Network {
                reason: format!("vault assets read failed: {e}"),
            })
    }

    #[allow(clippy::too_many_arguments)]
    async fn submit_invoke_and_audit(
        &self,
        action: &'static str,
        submitting_msg: &'static str,
        succeeded_msg: &'static str,
        vault_address: &str,
        from_address: &str,
        host_function: stellar_xdr::HostFunction,
        sub_invocations: DeclaredSubInvocations<'_>,
        ctx: &DefiAdapterCtx<'_>,
        signer: &(dyn stellar_agent_network::Signer + Send + Sync),
        network_passphrase: &str,
        chain_id: &str,
        timeout: std::time::Duration,
        recorder: &dyn stellar_agent_network::SubmissionRecorder,
        witness: SubmitWitness,
    ) -> Result<(), DefiAdapterError> {
        let secondary_rpc_url = ctx
            .secondary_rpc
            .map(stellar_agent_network::StellarRpcClient::url);

        tracing::info!(
            verb = self.verb(),
            action,
            vault_redacted = ctx.pin.redacted_address(),
            from_redacted =
                stellar_agent_core::observability::redact_strkey_first5_last5(from_address),
            request_id = witness.request_id(),
            "{submitting_msg}"
        );

        let submit_result = submit_signed_invoke(
            SubmitInvokeArgs::builder()
                .target_contract(vault_address)
                .auth_address(from_address)
                // Rule 0 only: the bootstrap rule has no pins, so the
                // submission carries no pinned-hash drift check (`pin_check`
                // stays `None`); any other rule would be refused without one.
                .auth_rule_ids(&[ContextRuleId::new(0)])
                .host_function(host_function)
                .sub_invocations(sub_invocations)
                .signer(signer)
                .primary_rpc_url(ctx.primary_rpc.url())
                .maybe_secondary_rpc_url(secondary_rpc_url)
                .network_passphrase(network_passphrase)
                .chain_id(chain_id)
                .timeout(timeout)
                .op_label(DEFINDEX_SUBMIT_OP_LABEL)
                .emit_observability_logs(true)
                .maybe_sequence_floor(ctx.sequence_floor)
                .admission(stellar_agent_network::SigningAdmission::Recorded(recorder))
                .build(),
        )
        .await;

        let request_id = witness.request_id().to_owned();
        drop(witness);

        match submit_result {
            Ok(result) => {
                let tx_hash_redacted = stellar_agent_network::redact_tx_hash(&result.tx_hash);
                tracing::info!(
                    verb = self.verb(),
                    action,
                    request_id = %request_id,
                    tx_hash_redacted = %tx_hash_redacted,
                    "{succeeded_msg}"
                );
                // The recorder wrote the pending row before the send; a
                // reported success writes no further row.
                Ok(())
            }
            Err(e) => {
                if let Some(writer) = ctx.audit_writer.as_ref() {
                    let smart_account_redacted =
                        stellar_agent_core::observability::redact_strkey_first5_last5(from_address);
                    stellar_agent_smart_account::submit::emit_sa_raw_invocation_failure(
                        writer,
                        &smart_account_redacted,
                        &e,
                        1,
                        ctx.chain_id,
                        &request_id,
                    );
                }
                Err(DefiAdapterError::from(&e))
            }
        }
    }

    async fn submit_deposit(
        &self,
        deposit_args: &VaultDepositArgs,
        ctx: &DefiAdapterCtx<'_>,
        witness: SubmitWitness,
    ) -> Result<(), DefiAdapterError> {
        let recorder = require_recorder(ctx)?;

        // ── Step 1: Structural validation ────────────────────────────────────
        deposit_args
            .validate_structure()
            .map_err(|e| DefiAdapterError::InvalidArguments {
                reason: format!("deposit args invalid at submit: {e}"),
            })?;

        // ── Step 2: Extract submit context ───────────────────────────────────
        let (signer, network_passphrase, chain_id, timeout) = extract_submit_ctx(ctx)?;
        refuse_target(&deposit_args.from_address, ctx)?;

        // ── Steps 3a-3e: Ordered trust gate (fail-closed, in order) ─────────
        let vault_assets = Self::run_ordered_trust_gate(
            &deposit_args.vault_address,
            &deposit_args.from_address,
            deposit_args.override_upgradable,
            ctx,
        )
        .await?;
        deposit_args
            .validate_against_asset_count(vault_assets.len())
            .map_err(|e| DefiAdapterError::InvalidArguments {
                reason: format!("amounts length mismatch: {e}"),
            })?;

        tracing::debug!(
            verb = "vault",
            action = "deposit",
            vault_redacted = ctx.pin.redacted_address(),
            "DeFindex vault: ordered trust gate passed (pin/upgradable/roles/asset-count)"
        );

        // ── Step 4: Encode vault address and deposit args ────────────────────
        let vault_sc_addr =
            contract_strkey_to_sc_address(&deposit_args.vault_address).map_err(|e| {
                DefiAdapterError::InvalidArguments {
                    reason: format!("invalid vault_address: invalid address (not a C-strkey): {e}"),
                }
            })?;

        let deposit_scvals =
            encode_vault_deposit_args(deposit_args).map_err(|e| encoding_failed(&e))?;

        let invoke_args =
            build_invoke_contract_args(&vault_sc_addr, DEFINDEX_DEPOSIT_FN, deposit_scvals)?;
        let host_function = stellar_xdr::HostFunction::InvokeContract(invoke_args);

        // ── Declared sub-invocations ─────────────────────────────────────────
        // Any simulated subtree other than the deposit's transfers of the vault
        // assets to the vault is refused before signing.
        let declared_transfers = declared_deposit_transfers(
            &vault_sc_addr,
            vault_assets
                .iter()
                .map(|a| a.address.as_str())
                .zip(deposit_args.amounts_desired.iter().copied()),
        )?;

        self.submit_invoke_and_audit(
            "deposit",
            "DeFindex vault: submitting deposit via smart-account submit path",
            "DeFindex vault deposit: submit succeeded",
            &deposit_args.vault_address,
            &deposit_args.from_address,
            host_function,
            DeclaredSubInvocations::TokenTransfers(&declared_transfers),
            ctx,
            signer,
            network_passphrase,
            chain_id,
            timeout,
            recorder,
            witness,
        )
        .await
    }

    async fn submit_withdraw(
        &self,
        withdraw_args: &VaultWithdrawArgs,
        ctx: &DefiAdapterCtx<'_>,
        witness: SubmitWitness,
    ) -> Result<(), DefiAdapterError> {
        let recorder = require_recorder(ctx)?;

        // ── Step 1: Structural validation ────────────────────────────────────
        withdraw_args
            .validate_structure()
            .map_err(|e| DefiAdapterError::InvalidArguments {
                reason: format!("withdraw args invalid at submit: {e}"),
            })?;

        // ── Step 2: Extract submit context ───────────────────────────────────
        let (signer, network_passphrase, chain_id, timeout) = extract_submit_ctx(ctx)?;
        refuse_target(&withdraw_args.from_address, ctx)?;

        // ── Steps 3a-3e: Ordered trust gate (fail-closed, in order) ─────────
        let vault_assets = Self::run_ordered_trust_gate(
            &withdraw_args.vault_address,
            &withdraw_args.from_address,
            withdraw_args.override_upgradable,
            ctx,
        )
        .await?;
        withdraw_args
            .validate_against_asset_count(vault_assets.len())
            .map_err(|e| DefiAdapterError::InvalidArguments {
                reason: format!("amounts length mismatch: {e}"),
            })?;

        tracing::debug!(
            verb = "vault",
            action = "withdraw",
            vault_redacted = ctx.pin.redacted_address(),
            "DeFindex vault: ordered trust gate passed (pin/upgradable/roles/asset-count)"
        );

        // ── Step 4: Encode vault address and withdraw args ───────────────────
        let vault_sc_addr =
            contract_strkey_to_sc_address(&withdraw_args.vault_address).map_err(|e| {
                DefiAdapterError::InvalidArguments {
                    reason: format!("invalid vault_address: invalid address (not a C-strkey): {e}"),
                }
            })?;

        let withdraw_scvals =
            encode_vault_withdraw_args(withdraw_args).map_err(|e| encoding_failed(&e))?;

        let invoke_args =
            build_invoke_contract_args(&vault_sc_addr, DEFINDEX_WITHDRAW_FN, withdraw_scvals)?;
        let host_function = stellar_xdr::HostFunction::InvokeContract(invoke_args);

        // The withdraw's asset transfers move from the vault to the wallet and
        // are the vault's to authorize: the wallet signs the `withdraw` call
        // alone, with no sub-invocations.
        self.submit_invoke_and_audit(
            "withdraw",
            "DeFindex vault: submitting withdraw via smart-account submit path",
            "DeFindex vault withdraw: submit succeeded",
            &withdraw_args.vault_address,
            &withdraw_args.from_address,
            host_function,
            DeclaredSubInvocations::None,
            ctx,
            signer,
            network_passphrase,
            chain_id,
            timeout,
            recorder,
            witness,
        )
        .await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// submit helper functions
// ─────────────────────────────────────────────────────────────────────────────

fn require_recorder<'a>(
    ctx: &'a DefiAdapterCtx<'_>,
) -> Result<&'a dyn stellar_agent_network::SubmissionRecorder, DefiAdapterError> {
    ctx.submission_recorder.ok_or_else(|| {
        DefiAdapterError::from(
            &stellar_agent_smart_account::SaError::IntentRecordUnavailable {
                class: "missing_recorder",
            },
        )
    })
}

fn extract_submit_ctx<'a>(
    ctx: &'a DefiAdapterCtx<'_>,
) -> Result<
    (
        &'a (dyn stellar_agent_network::Signer + Send + Sync),
        &'a str,
        &'a str,
        std::time::Duration,
    ),
    DefiAdapterError,
> {
    let signer = ctx
        .signer
        .ok_or_else(|| DefiAdapterError::InvalidArguments {
            reason: "submit ctx missing signer (use DefiAdapterCtx::new_with_submit_ctx)"
                .to_owned(),
        })?;
    let network_passphrase =
        ctx.network_passphrase
            .ok_or_else(|| DefiAdapterError::InvalidArguments {
                reason: "submit ctx missing network_passphrase".to_owned(),
            })?;
    let chain_id = ctx
        .chain_id
        .ok_or_else(|| DefiAdapterError::InvalidArguments {
            reason: "submit ctx missing chain_id".to_owned(),
        })?;
    let timeout = ctx
        .timeout
        .unwrap_or_else(|| std::time::Duration::from_secs(DEFAULT_SUBMIT_TIMEOUT_SECS));
    Ok((signer, network_passphrase, chain_id, timeout))
}

/// Refuses an invalid source address, then a mainnet passphrase or endpoint.
///
/// The function sends no request.
fn refuse_target(from_address: &str, ctx: &DefiAdapterCtx<'_>) -> Result<(), DefiAdapterError> {
    encode_c_strkey_address(from_address).map_err(|e| encoding_failed(&e))?;
    refuse_mainnet_write(
        ctx.network_passphrase.unwrap_or_default(),
        ctx.primary_rpc.url(),
    )
    .map_err(|_| DefiAdapterError::MainnetWriteForbidden)
}

fn encoding_failed(error: &VaultScValError) -> DefiAdapterError {
    DefiAdapterError::InvalidArguments {
        reason: format!("ScVal encoding failed: {error}"),
    }
}

/// The sub-invocations a deposit authorizes under the vault call.
///
/// The vault's `deposit` calls `from.require_auth()` and moves each deposited
/// asset with `transfer(from = wallet, to = vault, amount)`. The wallet
/// authorizes, per vault asset, such transfers to the vault totaling at most
/// the asset's `amounts_desired` entry.
///
/// # Errors
///
/// [`DefiAdapterError::InvalidArguments`] when an asset address is not a
/// C-strkey.
fn declared_deposit_transfers<'a>(
    vault: &stellar_xdr::ScAddress,
    asset_amounts: impl IntoIterator<Item = (&'a str, i128)>,
) -> Result<Vec<DeclaredTransfer>, DefiAdapterError> {
    asset_amounts
        .into_iter()
        .map(|(asset_address, amount)| {
            Ok(DeclaredTransfer {
                token: contract_strkey_to_sc_address(asset_address).map_err(|e| {
                    DefiAdapterError::InvalidArguments {
                        reason: format!("invalid vault asset address: {e}"),
                    }
                })?,
                to: Some(vault.clone()),
                max_amount: amount,
            })
        })
        .collect()
}

fn build_invoke_contract_args(
    contract_sc_addr: &stellar_xdr::ScAddress,
    fn_name: &str,
    scval_args: Vec<stellar_xdr::ScVal>,
) -> Result<stellar_xdr::InvokeContractArgs, DefiAdapterError> {
    let fn_sym: stellar_xdr::StringM<32> =
        fn_name
            .try_into()
            .map_err(|_| DefiAdapterError::InvalidArguments {
                reason: format!("function name '{fn_name}' too long for ScSymbol"),
            })?;

    Ok(stellar_xdr::InvokeContractArgs {
        contract_address: contract_sc_addr.clone(),
        function_name: stellar_xdr::ScSymbol(fn_sym),
        args: args_to_vecm(scval_args),
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use super::*;
    use crate::abi::{VaultDepositArgs, VaultWithdrawArgs};
    use stellar_agent_defi::pins::DefiContractPin;
    use stellar_agent_network::StellarRpcClient;

    /// A deposit declares one transfer per vault asset, to the vault, bounded
    /// by the asset's desired amount, in vault-asset order.
    #[test]
    fn a_deposit_declares_one_bounded_transfer_per_vault_asset_to_the_vault() {
        let vault = "CCLV4H7WTLJQ7ATLHBBQV2WW3OINF3FOY5XZ7VPHZO7NH3D2ZS4GFSF6";
        let assets = [
            "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
            "CB3TLW74NBIOT3BUWOZ3TUM6RFDF6A4GVIRUQRQZABG5KPOUL4JJOV2F",
        ]
        .map(|address| WalletAssetStrategySet {
            address: address.to_owned(),
            strategies: Vec::new(),
        });
        let vault_address = contract_strkey_to_sc_address(vault).unwrap();
        let declared = declared_deposit_transfers(
            &vault_address,
            assets.iter().map(|a| a.address.as_str()).zip([70, 0]),
        )
        .unwrap();
        assert_eq!(declared.len(), 2);
        for (entry, (asset, amount)) in declared.iter().zip(assets.iter().zip([70, 0])) {
            assert_eq!(
                entry.token,
                contract_strkey_to_sc_address(&asset.address).unwrap()
            );
            assert_eq!(entry.to.as_ref(), Some(&vault_address));
            assert_eq!(entry.max_amount, amount);
        }
    }

    fn test_pin() -> DefiContractPin {
        DefiContractPin::new(
            "defindex",
            "v1",
            "default",
            "stellar:testnet",
            "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN",
            crate::pins::DEFINDEX_VAULT_WASM_HASH,
            "defindex-vault",
        )
    }

    fn test_rpc() -> StellarRpcClient {
        StellarRpcClient::new("https://soroban-testnet.stellar.org").expect("valid URL")
    }

    fn deposit_args() -> VaultDepositArgs {
        VaultDepositArgs {
            vault_address: "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN".to_owned(),
            amounts_desired: vec![1_000_000_000i128],
            amounts_min: vec![900_000_000i128],
            from_address: "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD".to_owned(),
            invest: false,
            override_upgradable: false,
        }
    }

    fn withdraw_args() -> VaultWithdrawArgs {
        VaultWithdrawArgs {
            vault_address: "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN".to_owned(),
            withdraw_shares: 5_000_000i128,
            min_amounts_out: vec![4_500_000i128],
            from_address: "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD".to_owned(),
            override_upgradable: false,
        }
    }

    /// Every refusal the wallet can decide alone leaves the endpoint untouched,
    /// in the preview and in the submission. Each case names both texts.
    #[tokio::test]
    async fn a_refusal_the_wallet_decides_alone_precedes_the_first_request() {
        use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
        use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};

        const TESTNET: Option<&str> = Some(TESTNET_PASSPHRASE);
        const MAINNET: [&str; 2] = ["this mainnet write is structurally refused"; 2];
        const SOURCE: [&str; 2] = ["invalid adapter arguments: ScVal encoding failed: invalid \
                                    address (not a C-strkey): ";
            2];
        const DEPOSIT: [&str; 2] = ["invalid adapter arguments: deposit args invalid"; 2];
        const WITHDRAW: [&str; 2] = ["invalid adapter arguments: withdraw args invalid"; 2];
        const G_STRKEY: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        type Case = (
            Box<dyn Any + Send + Sync>,
            Option<&'static str>,
            &'static str,
            [&'static str; 2],
        );
        let deposit = |edit: fn(&mut VaultDepositArgs)| {
            let mut args = deposit_args();
            edit(&mut args);
            Box::new(args) as Box<dyn Any + Send + Sync>
        };
        let withdraw = |edit: fn(&mut VaultWithdrawArgs)| {
            let mut args = withdraw_args();
            edit(&mut args);
            Box::new(args) as Box<dyn Any + Send + Sync>
        };
        let cases: [Case; 12] = [
            (deposit(|_| {}), Some(MAINNET_PASSPHRASE), "", MAINNET),
            (withdraw(|_| {}), Some(MAINNET_PASSPHRASE), "", MAINNET),
            (deposit(|_| {}), TESTNET, "/pubnet", MAINNET),
            (withdraw(|_| {}), TESTNET, "/pubnet", MAINNET),
            (
                deposit(|_| {}),
                None,
                "/pubnet",
                [
                    MAINNET[0],
                    "invalid adapter arguments: submit ctx missing network_passphrase",
                ],
            ),
            (
                deposit(|args| args.from_address = G_STRKEY.to_owned()),
                TESTNET,
                "",
                SOURCE,
            ),
            (
                withdraw(|args| args.from_address = G_STRKEY.to_owned()),
                TESTNET,
                "",
                SOURCE,
            ),
            // With both faults, the source address is reported.
            (
                deposit(|args| args.from_address = G_STRKEY.to_owned()),
                Some(MAINNET_PASSPHRASE),
                "",
                SOURCE,
            ),
            (
                deposit(|args| args.amounts_desired.clear()),
                TESTNET,
                "",
                DEPOSIT,
            ),
            (
                deposit(|args| args.amounts_min.clear()),
                TESTNET,
                "",
                DEPOSIT,
            ),
            (
                withdraw(|args| args.withdraw_shares = 0),
                TESTNET,
                "",
                WITHDRAW,
            ),
            (
                withdraw(|args| args.min_amounts_out.clear()),
                TESTNET,
                "",
                WITHDRAW,
            ),
        ];

        let endpoint = stellar_agent_test_support::ConnectionCounter::start().unwrap();
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x61; 32]);
        let pin = test_pin();
        for (args, passphrase, url_suffix, texts) in cases {
            let url = format!("{}{url_suffix}", endpoint.https_uri());
            let rpc = StellarRpcClient::new(&url).unwrap();
            let mut ctx = DefiAdapterCtx::new_with_submit_ctx(
                &pin,
                &rpc,
                Some(&signer),
                passphrase,
                Some("stellar:testnet"),
                None,
                None,
            );
            ctx.submission_recorder =
                Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);

            let adapter = DefindexVaultAdapter::new();
            let Ok(GateOutcome::Allow(witness)) = dispatch_gate("vault", "early-refusal") else {
                panic!("the vault verb is registered")
            };
            let refusals = [
                adapter.preview(args.as_ref(), &ctx).await.map(drop),
                adapter.submit(args.as_ref(), &ctx, witness).await,
            ];
            for (refused, text) in refusals.into_iter().zip(texts) {
                let refusal = refused.unwrap_err().to_string();
                assert!(refusal.starts_with(text), "{refusal}");
            }
            assert_eq!(endpoint.accepted().unwrap(), 0, "no request: {texts:?}");
        }
    }

    // ── Verb identity ────────────────────────────────────────────────────────

    #[test]
    fn verb_is_vault() {
        let adapter = DefindexVaultAdapter::new();
        assert_eq!(adapter.verb(), "vault");
    }

    // ── Preview with valid deposit args ─────────────────────────────────────

    #[tokio::test]
    async fn preview_deposit_with_valid_args_succeeds() {
        let adapter = DefindexVaultAdapter::new();
        let pin = test_pin();
        let rpc = test_rpc();
        let ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);
        let args = deposit_args();

        let result = adapter
            .preview(&args as &(dyn Any + Send + Sync), &ctx)
            .await;
        assert!(result.is_ok(), "preview must succeed: {result:?}");
        let preview = result.unwrap();
        assert_eq!(preview.protocol, "defindex");
        assert_eq!(preview.verb, "vault");
    }

    // ── Preview with valid withdraw args ─────────────────────────────────────

    #[tokio::test]
    async fn preview_withdraw_with_valid_args_succeeds() {
        let adapter = DefindexVaultAdapter::new();
        let pin = test_pin();
        let rpc = test_rpc();
        let ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);
        let args = withdraw_args();

        let result = adapter
            .preview(&args as &(dyn Any + Send + Sync), &ctx)
            .await;
        assert!(result.is_ok(), "preview must succeed: {result:?}");
    }

    // ── Fail-closed downcast ──────────────────────────────────────────────────

    #[tokio::test]
    async fn preview_wrong_args_type_returns_invalid_arguments() {
        let adapter = DefindexVaultAdapter::new();
        let pin = test_pin();
        let rpc = test_rpc();
        let ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);

        let wrong_args = String::from("not vault args");
        let result = adapter
            .preview(&wrong_args as &(dyn Any + Send + Sync), &ctx)
            .await;
        assert!(
            matches!(result, Err(DefiAdapterError::InvalidArguments { .. })),
            "wrong type must return InvalidArguments; got {result:?}"
        );
    }

    // ── Submit returns InvalidArguments when signer absent ───────────────────

    #[tokio::test]
    async fn submit_deposit_without_signer_returns_invalid_arguments() {
        use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};

        let adapter = DefindexVaultAdapter::new();
        let pin = test_pin();
        let rpc = test_rpc();
        let mut ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);
        ctx.submission_recorder =
            Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);
        let args = deposit_args();

        let gate_result = dispatch_gate("vault", "test-req-1");
        let witness = match gate_result {
            Ok(GateOutcome::Allow(w)) => w,
            other => panic!("expected Allow; got {other:?}"),
        };

        let result = adapter
            .submit(&args as &(dyn Any + Send + Sync), &ctx, witness)
            .await;
        assert!(
            matches!(result, Err(DefiAdapterError::InvalidArguments { .. })),
            "missing signer must return InvalidArguments; got {result:?}"
        );
    }

    // ── Submit wrong type drops witness correctly ─────────────────────────────

    #[tokio::test]
    async fn submit_wrong_args_type_drops_witness_and_returns_error() {
        use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};

        let adapter = DefindexVaultAdapter::new();
        let pin = test_pin();
        let rpc = test_rpc();
        let mut ctx = DefiAdapterCtx::new_with_submit_ctx(&pin, &rpc, None, None, None, None, None);
        ctx.submission_recorder =
            Some(&stellar_agent_smart_account::signing::intent_test_helpers::NoLimitRecorder);

        let gate_result = dispatch_gate("vault", "test-req-2");
        let witness = match gate_result {
            Ok(GateOutcome::Allow(w)) => w,
            other => panic!("expected Allow; got {other:?}"),
        };

        let wrong_args = 42u32;
        let result = adapter
            .submit(&wrong_args as &(dyn Any + Send + Sync), &ctx, witness)
            .await;
        assert!(
            matches!(result, Err(DefiAdapterError::InvalidArguments { .. })),
            "wrong type must return InvalidArguments on submit; got {result:?}"
        );
    }
}
