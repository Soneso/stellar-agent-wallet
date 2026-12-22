//! The one inspection of a vault: code hash, upgradable flag, roles, assets.
//!
//! The callers of the `vault` verb run [`inspect_vault`] as the first inspection.
//! It supplies the preview and the assets that the policy sizes for a deposit; the
//! policy of a withdrawal sees only the shares.
//! [`crate::adapter::DefindexVaultAdapter`] reads the vault again before it signs,
//! because the vault's manager can change the vault between the two.
//!
//! One `getLedgerEntries` request returns the contract instance, so the flag,
//! the roles and the assets of one inspection come from one ledger. The primary
//! endpoint alone answers it. The secondary endpoint confirms the code hash.

use stellar_agent_core::rpc_budget::{SequentialRpcBudget, bound_stage};
use stellar_agent_defi::adapter::{DefiAdapterCtx, DefiAdapterError};
use stellar_agent_network::{WasmHashFetch, fetch_contract_wasm_hash};

use crate::abi::{VaultAbiError, VaultCall, WalletAssetStrategySet};
use crate::criteria::upgradable::{UpgradableDenialReason, UpgradableEvalExt};
use crate::pins::{DefindexPinError, is_blend_strategy, verify_defindex_vault_wasm};
use crate::roles::{VaultManagementMode, VaultRolesSnapshot, read_vault_roles};
use crate::storage::{
    VaultStorageFetchError, fetch_vault_instance_storage, read_vault_assets,
    read_vault_upgradable_flag,
};
use stellar_agent_defi::adapter::phase_timeout;

/// What one inspection read from a vault that runs the pinned code.
#[derive(Debug, Clone)]
pub struct VaultInspection {
    /// The upgradable flag. An absent flag reads as `true`.
    pub is_upgradable: bool,
    /// The four role addresses.
    pub roles: VaultRolesSnapshot,
    /// The management mode of the call's source address under `roles`.
    pub management_mode: VaultManagementMode,
    /// The assets with their strategies, in the vault's order. Their count
    /// matches the call's amounts.
    pub assets: Vec<WalletAssetStrategySet>,
}

impl VaultInspection {
    /// Refuses a vault that `call` may not enter while it is upgradable.
    ///
    /// The callers run it after the policy gate. It logs nothing: the submission
    /// evaluates the vault it signs for and logs an accepted override there, once
    /// per call.
    ///
    /// # Errors
    ///
    /// Returns [`UpgradableDenialReason`] as [`UpgradableEvalExt::evaluate`] does.
    pub fn refuse_upgradable<C: VaultCall>(&self, call: &C) -> Result<(), UpgradableDenialReason> {
        if call.override_upgradable() {
            return Ok(());
        }
        UpgradableEvalExt::evaluate(self.is_upgradable, false, &self.management_mode)
    }
}

/// The step an inspection failed at.
#[derive(Debug, thiserror::Error)]
pub enum VaultInspectionError {
    /// The code hash is not the pinned one, or could not be read.
    #[error("vault WASM pin-verify failed: {0}")]
    Pin(DefindexPinError),
    /// The contract instance could not be read, or its flag is malformed.
    #[error("vault upgradable-flag read failed: {0}")]
    UpgradableFlag(VaultStorageFetchError),
    /// A role value is malformed.
    #[error("vault roles read failed: {0}")]
    Roles(VaultStorageFetchError),
    /// The asset set is absent or malformed, or the time ended during the lookup
    /// of a strategy.
    #[error("vault assets read failed: {0}")]
    Assets(VaultStorageFetchError),
    /// The call's amounts do not match the vault's asset count.
    #[error("amounts length mismatch: {0}")]
    AssetCount(VaultAbiError),
}

impl From<VaultInspectionError> for DefiAdapterError {
    fn from(error: VaultInspectionError) -> Self {
        let reason = error.to_string();
        match error {
            VaultInspectionError::Pin(_) => Self::PinFailed { reason },
            VaultInspectionError::AssetCount(_) => Self::InvalidArguments { reason },
            VaultInspectionError::UpgradableFlag(_)
            | VaultInspectionError::Roles(_)
            | VaultInspectionError::Assets(_) => Self::Network { reason },
        }
    }
}

/// Inspects the vault of `call` for the caller's checks and the preview.
///
/// The timeout of `ctx` bounds the whole sequence of requests. Each strategy is
/// compared with the pinned Blend hash. A strategy whose lookup fails counts as no
/// Blend strategy. When the timeout elapses during a lookup, the inspection fails
/// with [`VaultInspectionError::Assets`], so the preview hides no strategy.
///
/// # Errors
///
/// [`VaultInspectionError`] for the first step that fails.
pub async fn inspect_vault<C: VaultCall>(
    call: &C,
    ctx: &DefiAdapterCtx<'_>,
) -> Result<VaultInspection, VaultInspectionError> {
    let budget = SequentialRpcBudget::new(phase_timeout(ctx));
    let mut inspection = read_vault(call, ctx, budget).await?;
    let chain_id = ctx.chain_id.unwrap_or_default();
    for asset in &mut inspection.assets {
        for strategy in &mut asset.strategies {
            let lookup = bound_stage(
                budget,
                "vault_strategy",
                fetch_contract_wasm_hash(ctx.primary_rpc, ctx.secondary_rpc, &strategy.address),
            )
            .await
            .map_err(|elapsed| {
                VaultInspectionError::Assets(VaultStorageFetchError::LedgerFetchFailed {
                    reason: elapsed.to_string(),
                })
            })?;
            strategy.is_blend_strategy = matches!(
                lookup,
                Ok(WasmHashFetch::Wasm(hash)) if is_blend_strategy(&hash, chain_id)
            );
        }
    }
    Ok(inspection)
}

/// Confirms the vault's code hash, then reads its flag, roles and assets.
///
/// No storage value is read before the code hash matches the pin.
pub(crate) async fn read_vault<C: VaultCall>(
    call: &C,
    ctx: &DefiAdapterCtx<'_>,
    budget: SequentialRpcBudget,
) -> Result<VaultInspection, VaultInspectionError> {
    bound_stage(
        budget,
        "vault_pin",
        verify_defindex_vault_wasm(call.vault_address(), ctx.primary_rpc, ctx.secondary_rpc),
    )
    .await
    .unwrap_or_else(|elapsed| {
        Err(DefindexPinError::FetchFailed {
            reason: elapsed.to_string(),
        })
    })
    .map_err(VaultInspectionError::Pin)?;
    let storage = bound_stage(
        budget,
        "vault_instance",
        fetch_vault_instance_storage(call.vault_address(), ctx.primary_rpc),
    )
    .await
    .unwrap_or_else(|elapsed| {
        Err(VaultStorageFetchError::LedgerFetchFailed {
            reason: elapsed.to_string(),
        })
    })
    .map_err(VaultInspectionError::UpgradableFlag)?;
    let is_upgradable =
        read_vault_upgradable_flag(&storage).map_err(VaultInspectionError::UpgradableFlag)?;
    let roles = read_vault_roles(&storage).map_err(VaultInspectionError::Roles)?;
    let assets = read_vault_assets(&storage).map_err(VaultInspectionError::Assets)?;
    call.validate_against_asset_count(assets.len())
        .map_err(VaultInspectionError::AssetCount)?;
    Ok(VaultInspection {
        is_upgradable,
        management_mode: roles.management_mode(call.source_address()),
        roles,
        assets,
    })
}
