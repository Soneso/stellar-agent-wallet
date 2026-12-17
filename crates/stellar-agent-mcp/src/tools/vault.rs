//! `stellar_defindex_vault_deposit` and `stellar_defindex_vault_withdraw` MCP tools.
//!
//! # What these tools do
//!
//! Implement the `vault` verb for DeFindex vaults, exposing typed `deposit` and
//! `withdraw` operations.  Both tools enforce the **ORDERED TRUST GATE**:
//!
//! 1. `verify_defindex_vault_wasm`: two-RPC WASM-hash pin check against the
//!    pinned DeFindex vault hash set.
//! 2. `read_vault_upgradable_flag`: read `DataKey::Upgradable` from instance
//!    storage.
//! 3. `read_vault_roles`: read the four role addresses and compute management
//!    mode (self-managed vs delegated).
//! 4. `read_vault_assets`: read vault asset+strategy set; validate arg lengths;
//!    run Blend-strategy WASM-hash detection per strategy.
//! 5. `UpgradableEvalExt::evaluate`: refuse if `upgradable:true` for delegated
//!    or not-manager vaults (self-managed exempt; opt-in override).
//!
//! Only after all gate steps pass, `dispatch_gate("vault", ...)` produces a
//! `SubmitWitness`; the `DefindexVaultAdapter::submit` is called with it.
//! There is NO duplicated `HostFunction` build or `submit_signed_invoke` call in
//! this file; that logic lives exclusively in the adapter.
//!
//! # Upgradable posture
//!
//! Default: refuse `upgradable:true` vaults for delegated and not-manager modes.
//! Self-managed vaults (depositor == Manager, no third-party EM/RM) are EXEMPT.
//! Set `override_upgradable = true` to bypass for non-self-managed vaults; a
//! distinct `vault.upgradable_override` audit event is emitted unconditionally
//! (EMIT-THEN-RETURN pattern).  The WASM-pin refusal is NON-overridable.
//!
//! # min_out requirement
//!
//! `amounts_min` (deposit) and `min_amounts_out` (withdraw) are REQUIRED typed
//! fields.  A missing or length-mismatched field is a structural error pre-sign.
//! Length is ALSO validated against the PIN-VERIFIED on-chain asset count from
//! `read_vault_assets`.
//!
//! # Policy evaluation
//!
//! Both tools run `WalletServer::dispatch_gate_with_value` before signing,
//! carrying typed [`stellar_agent_core::policy::v1::ValueLeg`]s
//! (`vault_deposit_value_legs` / `vault_withdraw_value_leg`).  The withdraw
//! gate runs immediately after decode (no vault-asset addresses are needed for
//! its single non-debit leg).  The deposit gate runs AFTER ordered-trust-gate
//! step 4 (`read_vault_assets`): a `VaultDeposit` leg's `asset` is the
//! deposited token's on-chain address, which is not present in the wire args
//! and can only be resolved from that read. The legs still zip 1:1 against
//! the SAME `amounts_desired` vector later signed inside `VaultDepositArgs`
//! (single-decode invariant).
//!
//! # Behavior
//!
//! - Typed preview plus submit for deposit and withdraw.
//! - Role disclosure for the vault's management roles.
//! - Upgradable posture enforced per management mode.
//! - `min_out` fields are required.
//! - Both tools expose a typed argument surface.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use stellar_agent_core::audit_log::ValueLegRecord;
use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::policy::v1::{ValueClass, ValueEffects};
use stellar_agent_defi::adapter::{DefiAdapter, DefiAdapterCtx};
use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};
use stellar_agent_defi::pins::DefiContractPin;
use stellar_agent_defindex::{
    abi::{VaultAbiError, VaultDepositArgs, VaultWithdrawArgs, WalletAssetStrategySet},
    adapter::DefindexVaultAdapter,
    criteria::upgradable::UpgradableEvalExt,
    pins::{DEFINDEX_VAULT_WASM_HASH, is_blend_strategy, verify_defindex_vault_wasm},
    preview::VaultOperationPreview,
    roles::{VaultManagementMode, VaultRolesSnapshot, read_vault_roles},
    storage::{read_vault_assets, read_vault_upgradable_flag},
    value::{vault_deposit_value_legs, vault_withdraw_value_leg},
};
use stellar_agent_network::{
    StellarRpcClient, WasmHashFetch, enrolled_keyring_signer, fetch_contract_wasm_hash,
};

use crate::server::WalletServer;
use crate::tools::common::{DispatchOutcome, ToolError, business_error_result};

// ─────────────────────────────────────────────────────────────────────────────
// Argument types: deposit
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_defindex_vault_deposit` MCP tool.
///
/// Exposes typed arguments; `amounts_min` is a required field.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct VaultDepositMcpArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    pub chain_id: String,
    /// The DeFindex vault contract address (C-strkey).
    pub vault_address: String,
    /// The wallet smart-account address submitting the deposit (C-strkey).
    pub from_address: String,
    /// Desired deposit amounts per asset (i128), in declaration order, each
    /// as a decimal string (e.g. `"250000000"`). A raw JSON number is
    /// rejected — `serde_json::from_value` backs numbers with `f64`, which
    /// cannot represent an i128 exactly above `2^53`.
    ///
    /// Length must match the number of assets in the vault (`get_assets().len()`).
    /// Absence is a structural pre-sign refuse.
    pub amounts_desired: Vec<String>,
    /// Minimum accepted deposit amounts per asset (i128), same length as
    /// `amounts_desired`, each as a decimal string. Zero floor = no slippage
    /// protection; the wallet does NOT default this to zero.
    pub amounts_min: Vec<String>,
    /// Whether to auto-invest immediately after deposit (`invest` arg in ABI).
    #[serde(default)]
    pub invest: bool,
    /// Override the upgradable-vault refusal.
    ///
    /// When `true`, the operation proceeds on an `upgradable:true` vault;
    /// a distinct `vault.upgradable_override` audit event is emitted
    /// unconditionally.  The WASM-pin refusal is NON-overridable.
    #[serde(default)]
    pub override_upgradable: bool,
    /// On testnet, overrides the profile secondary endpoint; absence uses that endpoint.
    /// Mainnet refuses an input value, including an equal value.
    /// URL credentials are refused.
    #[serde(default)]
    pub secondary_rpc_url: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Argument types: withdraw
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_defindex_vault_withdraw` MCP tool.
///
/// Exposes typed arguments; `min_amounts_out` is a required field.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct VaultWithdrawMcpArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    pub chain_id: String,
    /// The DeFindex vault contract address (C-strkey).
    pub vault_address: String,
    /// The wallet smart-account address submitting the withdrawal (C-strkey).
    pub from_address: String,
    /// Number of vault shares to redeem (i128 raw on-chain value), as a
    /// decimal string. A raw JSON number is rejected (see
    /// `VaultDepositMcpArgs.amounts_desired`).
    ///
    /// This is the `df_amount` / `withdraw_shares` first arg of the vault
    /// `withdraw` function.
    pub withdraw_shares: String,
    /// Minimum amounts to receive per asset (i128), in `total_managed_funds`
    /// order, each as a decimal string. Absence is a structural pre-sign
    /// refuse. Zero floor = no slippage protection; the wallet does NOT
    /// default to zero.
    pub min_amounts_out: Vec<String>,
    /// Override the upgradable-vault refusal.
    #[serde(default)]
    pub override_upgradable: bool,
    /// On testnet, overrides the profile secondary endpoint; absence uses that endpoint.
    /// Mainnet refuses an input value, including an equal value.
    /// URL credentials are refused.
    #[serde(default)]
    pub secondary_rpc_url: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

#[mcp_tool_router]
#[tool_router(router = vault_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Deposit assets into a DeFindex vault.
    ///
    /// Runs the full ordered trust gate before signing.  Refuses `upgradable:true`
    /// vaults for delegated and not-manager modes by default; self-managed vaults
    /// are exempt.
    ///
    /// # Ordered trust gate
    ///
    /// 1. `verify_defindex_vault_wasm`: two-RPC pin check.
    /// 2. `read_vault_upgradable_flag`: read the flag.
    /// 3. `read_vault_roles`: read roles, compute self-managed/delegated mode.
    /// 4. `read_vault_assets`: read assets+strategies; validate `amounts_min`
    ///    length against on-chain asset count; detect Blend strategies by
    ///    WASM-hash match.
    /// 5. `UpgradableEvalExt::evaluate`: refuse if `upgradable:true`
    ///    (self-managed exempt).
    ///
    /// Only after all steps pass, `dispatch_gate("vault", ...)` is called and the
    /// `SubmitWitness` is passed to `DefindexVaultAdapter::submit`.
    ///
    /// # Tool annotations
    ///
    /// - `destructive_hint = true`: signs and submits a transaction.
    /// - `read_only_hint = false`: modifies on-chain state.
    ///
    /// # Errors
    ///
    /// Returns a tool-level error when:
    /// - The vault WASM hash does not match the pinned DeFindex set.
    /// - The vault is `upgradable:true` and `override_upgradable = false`.
    /// - `amounts_desired` / `amounts_min` are absent or length-mismatched.
    /// - The policy engine returns `Deny`.
    /// - The smart-account submit fails.
    #[mcp_tool_item(
        name = "stellar_defindex_vault_deposit",
        destructive_hint = true,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_defindex_vault_deposit",
        description = "Deposit assets into a DeFindex vault. Testnet only. A mainnet profile \
                       refuses with network.mainnet_write_forbidden at entry. Enforces ordered trust gate: vault \
                       WASM-hash pin (two-RPC), upgradable-flag check (self-managed exempt), \
                       role disclosure, asset-count validation, Blend-strategy detection. \
                       Refuses upgradable=true non-self-managed vaults by default \
                       (override_upgradable opt-in). amounts_min required (no default-zero). \
                       destructive_hint=true, read_only_hint=false.",
        annotations(destructive_hint = true, read_only_hint = false)
    )]
    async fn stellar_defindex_vault_deposit(
        &self,
        Parameters(args): Parameters<VaultDepositMcpArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // Structural mainnet refusal, keyed on the server's profile context:
        // before the policy gate, any key access, and any RPC request.
        if self.context.chain_id.is_mainnet() {
            return Ok(crate::tools::common::mainnet_write_forbidden_result());
        }
        let secondary_rpc_url = self.secondary_override(args.secondary_rpc_url.as_deref())?;
        if let Err(refusal) = validate_vault_addresses(&args.vault_address, &args.from_address) {
            return Ok(refusal);
        }
        // ── Parse decimal-string amount fields (single decode; feeds BOTH the
        // value-carrying policy gate below and `VaultDepositArgs` handed to
        // the adapter further down) ───────────────────────────────────────────
        let amounts_desired = crate::tools::amount_wire::parse_i128_vec_field(
            "amounts_desired",
            &args.amounts_desired,
        )?;
        let amounts_min =
            crate::tools::amount_wire::parse_i128_vec_field("amounts_min", &args.amounts_min)?;

        // ── Structural validation ────────────────────────────────────────────
        let vault_args = VaultDepositArgs {
            vault_address: args.vault_address.clone(),
            amounts_desired,
            amounts_min,
            from_address: args.from_address.clone(),
            invest: args.invest,
            override_upgradable: args.override_upgradable,
        };
        if let Err(e) = vault_args.validate_structure() {
            return Ok(business_error_result("vault.invalid_args", e.to_string()));
        }

        let (primary_rpc, secondary_rpc) =
            vault_rpcs(&self.context.rpc_url, secondary_rpc_url.as_deref())?;
        let gate = match read_vault_gate(
            &args.vault_address,
            &args.from_address,
            &args.chain_id,
            &primary_rpc,
            secondary_rpc.as_ref(),
            |count| vault_args.validate_against_asset_count(count),
        )
        .await
        {
            Ok(gate) => gate,
            Err(refusal) => return Ok(refusal),
        };

        // ── Policy gate (value-carrying; MCP server dispatch_gate
        // prerequisite) ───────────────────────────────────────────────────────
        // Deferred until AFTER ordered-trust-gate step 4: the per-asset
        // addresses a `VaultDeposit` leg needs are read on-chain by
        // `read_vault_assets`, not present in the wire args, so they cannot be
        // resolved from `args` alone. `asset_addresses` zips 1:1 against
        // `vault_args.amounts_desired`, the SAME vector `validate_against_asset_count`
        // just confirmed is equal length, and the SAME vector later placed into
        // the `VaultDepositArgs` signed by the adapter (single-decode
        // invariant: no second amounts/asset parse). `account_view` /
        // `identity_view` are `None` and stay `None`: `from_address` is a
        // smart-account contract (C-strkey), which has no classic
        // `AccountEntry`. `minimum_reserve`'s classic reserve formula is
        // inapplicable to this account model, and the DeFi counterparty (the
        // vault) is a contract, so home-domain identity is unanswerable. A
        // rule that configures `minimum_reserve` or an identity-class
        // criterion on this tool fails closed by design.
        let asset_addresses: Vec<String> = gate.assets.iter().map(|a| a.address.clone()).collect();
        let value_legs = vault_deposit_value_legs(
            &vault_args.amounts_desired,
            &asset_addresses,
            &args.vault_address,
        );
        // Capture the gate-derived legs as audit records before the descriptor
        // moves into the gate (single-derivation invariant).
        let audit_legs: Vec<ValueLegRecord> = value_legs.iter().map(Into::into).collect();
        // Also retain an owned clone for the window-state record after
        // confirmed submit (single-derivation invariant on the recording
        // side too); `value_legs` itself moves into `ValueEffects::new` below.
        let value_legs_for_record = value_legs.clone();
        let dispatch_outcome = match self
            .vault_policy_gate(
                "stellar_defindex_vault_deposit",
                &args.chain_id,
                &args.vault_address,
                &args.from_address,
                ValueClass::Value(ValueEffects::new(value_legs)),
            )
            .await
        {
            Ok(o) => o,
            Err(e) => return e.into_result(),
        };

        if let Err(refusal) = check_upgradable(
            gate.is_upgradable,
            args.override_upgradable,
            &gate.management_mode,
            &args.vault_address,
        ) {
            return Ok(refusal);
        }

        // ── Build VaultOperationPreview for rich gate-passed summary ─────────
        let preview_summary = VaultOperationPreview::from_deposit(
            &vault_args,
            &args.chain_id,
            gate.is_upgradable,
            gate.roles.clone(),
            gate.assets,
        )
        .summary();

        self.submit_vault(VaultSubmit {
            tool: "stellar_defindex_vault_deposit",
            action: "deposit",
            chain_id: &args.chain_id,
            vault_address: &args.vault_address,
            from_address: &args.from_address,
            dispatch_outcome,
            audit_legs,
            value_class: ValueClass::Value(ValueEffects::new(value_legs_for_record)),
            primary_rpc: &primary_rpc,
            secondary_rpc: secondary_rpc.as_ref(),
            management_mode: gate.management_mode,
            roles_summary: gate.roles_summary,
            is_upgradable: gate.is_upgradable,
            preview_summary,
            vault_args: &vault_args,
        })
        .await
    }

    #[mcp_tool_item(
        name = "stellar_defindex_vault_withdraw",
        destructive_hint = true,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_defindex_vault_withdraw",
        description = "Withdraw assets from a DeFindex vault by redeeming shares. Testnet \
                       only. A mainnet profile refuses with network.mainnet_write_forbidden at \
                       entry. Enforces \
                       ordered trust gate: vault WASM-hash pin (two-RPC), upgradable-flag check \
                       (self-managed exempt), role disclosure, asset-count validation, \
                       Blend-strategy detection. Refuses upgradable=true non-self-managed \
                       vaults by default (override_upgradable opt-in). min_amounts_out required \
                       (no default-zero). destructive_hint=true, read_only_hint=false.",
        annotations(destructive_hint = true, read_only_hint = false)
    )]
    async fn stellar_defindex_vault_withdraw(
        &self,
        Parameters(args): Parameters<VaultWithdrawMcpArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // Structural mainnet refusal, keyed on the server's profile context:
        // before the policy gate, any key access, and any RPC request.
        if self.context.chain_id.is_mainnet() {
            return Ok(crate::tools::common::mainnet_write_forbidden_result());
        }
        let secondary_rpc_url = self.secondary_override(args.secondary_rpc_url.as_deref())?;
        if let Err(refusal) = validate_vault_addresses(&args.vault_address, &args.from_address) {
            return Ok(refusal);
        }
        // ── Parse decimal-string amount fields (single decode; feeds BOTH the
        // value-carrying policy gate below and `VaultWithdrawArgs` handed to
        // the adapter further down) ───────────────────────────────────────────
        let withdraw_shares =
            crate::tools::amount_wire::parse_i128_field("withdraw_shares", &args.withdraw_shares)?;
        let min_amounts_out = crate::tools::amount_wire::parse_i128_vec_field(
            "min_amounts_out",
            &args.min_amounts_out,
        )?;

        // ── Structural validation ────────────────────────────────────────────
        let vault_args = VaultWithdrawArgs {
            vault_address: args.vault_address.clone(),
            withdraw_shares,
            min_amounts_out,
            from_address: args.from_address.clone(),
            override_upgradable: args.override_upgradable,
        };
        if let Err(e) = vault_args.validate_structure() {
            return Ok(business_error_result("vault.invalid_args", e.to_string()));
        }

        // ── Policy gate (value-carrying; MCP server dispatch_gate
        // prerequisite) ───────────────────────────────────────────────────────
        // A withdrawal redeems shares for a basket of underlying assets
        // (`min_amounts_out` spans the vault's whole asset set), so no single
        // token id is the leg's `asset`; the vault-share token id itself is out
        // of scope for this step, so `asset` is `None` (see
        // `vault_withdraw_value_leg`). `VaultWithdraw` is a non-debit
        // `ActionKind` (a redemption returns funds), so leaving `asset` unset
        // does not affect `minimum_reserve` sizing. `account_view` /
        // `identity_view` are `None` and stay `None`: `from_address` is a
        // smart-account contract (C-strkey), which has no classic
        // `AccountEntry`. `minimum_reserve`'s classic reserve formula is
        // inapplicable to this account model, and the DeFi counterparty (the
        // vault) is a contract, so home-domain identity is unanswerable. A
        // rule that configures `minimum_reserve` or an identity-class
        // criterion on this tool fails closed by design.
        let value_leg = vault_withdraw_value_leg(vault_args.withdraw_shares, &args.vault_address);
        // Capture the gate-derived leg as an audit record before the descriptor
        // moves into the gate (single-derivation invariant).
        let audit_legs = vec![ValueLegRecord::from(&value_leg)];
        // Also retain an owned clone for the window-state record after
        // confirmed submit (single-derivation invariant on the recording
        // side too); `value_leg` itself moves into `ValueClass::single` below.
        let value_leg_for_record = value_leg.clone();
        let dispatch_outcome = match self
            .vault_policy_gate(
                "stellar_defindex_vault_withdraw",
                &args.chain_id,
                &args.vault_address,
                &args.from_address,
                ValueClass::single(value_leg),
            )
            .await
        {
            Ok(o) => o,
            Err(e) => return e.into_result(),
        };

        let (primary_rpc, secondary_rpc) =
            vault_rpcs(&self.context.rpc_url, secondary_rpc_url.as_deref())?;
        let gate = match read_vault_gate(
            &args.vault_address,
            &args.from_address,
            &args.chain_id,
            &primary_rpc,
            secondary_rpc.as_ref(),
            |count| vault_args.validate_against_asset_count(count),
        )
        .await
        {
            Ok(gate) => gate,
            Err(refusal) => return Ok(refusal),
        };
        if let Err(refusal) = check_upgradable(
            gate.is_upgradable,
            args.override_upgradable,
            &gate.management_mode,
            &args.vault_address,
        ) {
            return Ok(refusal);
        }

        // ── Build VaultOperationPreview for rich gate-passed summary ─────────
        let preview_summary = VaultOperationPreview::from_withdraw(
            &vault_args,
            &args.chain_id,
            gate.is_upgradable,
            gate.roles.clone(),
            gate.assets,
        )
        .summary();

        self.submit_vault(VaultSubmit {
            tool: "stellar_defindex_vault_withdraw",
            action: "withdraw",
            chain_id: &args.chain_id,
            vault_address: &args.vault_address,
            from_address: &args.from_address,
            dispatch_outcome,
            audit_legs,
            value_class: ValueClass::single(value_leg_for_record),
            primary_rpc: &primary_rpc,
            secondary_rpc: secondary_rpc.as_ref(),
            management_mode: gate.management_mode,
            roles_summary: gate.roles_summary,
            is_upgradable: gate.is_upgradable,
            preview_summary,
            vault_args: &vault_args,
        })
        .await
    }
}

/// What ordered trust gate steps 1 to 4 read from a vault.
struct VaultGate {
    is_upgradable: bool,
    roles: VaultRolesSnapshot,
    management_mode: VaultManagementMode,
    roles_summary: String,
    assets: Vec<WalletAssetStrategySet>,
}

/// What a vault handler hands the shared submit tail once its gates pass.
struct VaultSubmit<'a> {
    tool: &'static str,
    action: &'static str,
    chain_id: &'a str,
    vault_address: &'a str,
    from_address: &'a str,
    dispatch_outcome: DispatchOutcome,
    audit_legs: Vec<ValueLegRecord>,
    value_class: ValueClass,
    primary_rpc: &'a StellarRpcClient,
    secondary_rpc: Option<&'a StellarRpcClient>,
    management_mode: VaultManagementMode,
    roles_summary: String,
    is_upgradable: bool,
    preview_summary: String,
    vault_args: &'a (dyn std::any::Any + Send + Sync),
}

impl WalletServer {
    /// Runs the value-carrying policy gate of a vault tool. A single-shot DeFi
    /// tool supports no approval, so `RequireApproval` refuses.
    async fn vault_policy_gate(
        &self,
        tool: &'static str,
        chain_id: &str,
        vault_address: &str,
        from_address: &str,
        value_class: ValueClass,
    ) -> Result<DispatchOutcome, ToolError> {
        let args_value = json!({
            "chain_id": chain_id,
            "vault_address": vault_address,
            "from_address": from_address,
        });
        let dispatch_outcome = self
            .dispatch_gate_with_value(tool, &args_value, chain_id, value_class, None, None)
            .await?;
        if matches!(dispatch_outcome, DispatchOutcome::RequireApproval(_)) {
            return Err(ToolError::Business(
                crate::tools::common::single_shot_require_approval_error(),
            ));
        }
        Ok(dispatch_outcome)
    }

    /// The shared tail of both vault tools: audit pre-flight, DeFi dispatch
    /// gate, signer, submission recorder, adapter submit and response.
    async fn submit_vault(
        &self,
        submit: VaultSubmit<'_>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // ── Audit pre-flight (fail-closed) ────────────────────────────────────
        // Proves the profile's audit chain-root key is acquirable BEFORE the
        // dispatch gate below is consumed, the signer is loaded, or the
        // operation is submitted. Reused (not re-acquired) for
        // `DefiAdapterCtx::audit_writer`.
        let audit_profile_name = self.profile_name_for_approval();
        let audit_writer = match crate::tools::value_audit::require_value_audit_writer(
            &self.profile,
            &audit_profile_name,
            self.audit_binding,
        ) {
            Ok(w) => w,
            Err(err) => return Ok(business_error_result(err.code(), err.to_string())),
        };

        // ── DeFi dispatch gate ────────────────────────────────────────────────
        // "vault" is a live verb, for which the gate always returns Allow.
        let Ok(GateOutcome::Allow(witness)) = dispatch_gate("vault", submit.vault_address) else {
            return Err(rmcp::ErrorData::internal_error("vault.gate_error", None));
        };

        // ── Load signer ───────────────────────────────────────────────────────
        let signer_handle = match enrolled_keyring_signer(
            &self.profile_name_for_approval(),
            &self.profile,
            &self.profile.mcp_signer_default.account,
            self.established_owner().as_ref(),
        )
        .await
        {
            Ok(h) => h,
            Err(err) => {
                if matches!(&err, stellar_agent_core::error::WalletError::Auth(_)) {
                    return Ok(business_error_result(err.code(), err.to_string()));
                }
                return Ok(business_error_result(
                    "vault.signer_load_failed",
                    "could not load signer from keyring",
                ));
            }
        };

        // WASM hash already verified at step 1; use the real hash so the pin
        // carries a meaningful value for audit and downstream checks.
        let vault_pin = DefiContractPin::new(
            "defindex",
            "v1",
            "default",
            submit.chain_id,
            submit.vault_address,
            DEFINDEX_VAULT_WASM_HASH,
            "defindex-vault", // abi_source_provenance
        );

        let sequence_floor_hook = crate::sequence_floor::hook(&self.sequence_floor);
        let mut ctx = DefiAdapterCtx::new_with_submit_ctx(
            "default",
            &vault_pin,
            submit.primary_rpc,
            Some(&signer_handle as &(dyn stellar_agent_network::Signer + Send + Sync)),
            Some(self.context.network_passphrase()),
            Some(submit.chain_id),
            submit.secondary_rpc,
            Some(crate::tools::common::submit_timeout(&self.profile)),
        );
        // Thread the shared confirmed-sequence floor so this adapter's own
        // account fetch benefits from the same bounded catch-up poll the
        // classic commit verbs use, and its confirmed submit advances the
        // same floor.
        ctx.sequence_floor = Some(&sequence_floor_hook);
        // Thread the pre-flight-acquired audit writer + gate-derived legs into
        // the adapter context. The attached submission recorder owns the
        // submission's audit rows, so a confirmed submit writes no
        // ValueActionSubmitted row; the pre-flight above is what fails closed.
        ctx.audit_writer = Some(std::sync::Arc::clone(&audit_writer));
        ctx.audit_legs = Some(&submit.audit_legs);
        ctx.audit_tool = Some(submit.tool);

        // Record the submission before the bytes leave: the receipt, the
        // pending audit row and the spending-window reservation. The recorder
        // records a reported success on the receipt and in the reservation
        // when the policy made one, leaves them standing on every other
        // answer, and writes no row for a reported success.
        let now_ms = stellar_agent_core::timefmt::now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;
        let recorder = match crate::tools::submission_record::build_recorder(
            crate::tools::submission_record::CommitRecord {
                policy_decision: submit.dispatch_outcome.audit_decision(),
                profile: &self.profile,
                profile_name: audit_profile_name,
                tool: submit.tool,
                chain_id: submit.chain_id.to_owned(),
                legs: submit.audit_legs.clone(),
                engine: self.policy_engine.as_ref(),
                registry: &self.tool_registry,
                value_class: submit.value_class,
                audit: std::sync::Arc::clone(&audit_writer),
                nonce_id: None,
                approval_nonce: None,
                approval_dir: None,
                now_ms,
                provenance: None,
            },
            Some(&sequence_floor_hook),
        ) {
            Ok(r) => r,
            Err(err) => return Ok(business_error_result(err.code(), err.message())),
        };
        ctx.submission_recorder = Some(&recorder);

        let vault_redacted = redact_strkey_first5_last5(submit.vault_address);
        let from_redacted = redact_strkey_first5_last5(submit.from_address);
        tracing::info!(
            verb = "vault",
            action = submit.action,
            vault_redacted = vault_redacted,
            from_redacted = from_redacted,
            management_mode = ?submit.management_mode,
            roles = %submit.roles_summary,
            upgradable = submit.is_upgradable,
            preview = %submit.preview_summary,
            request_id = witness.request_id(),
            "DeFindex vault: ordered gate passed, submitting {} via adapter",
            submit.action
        );

        // ── Delegate to DefindexVaultAdapter::submit ──────────────────────────
        let submit_result = DefindexVaultAdapter::new()
            .submit(submit.vault_args, &ctx, witness)
            .await;

        match submit_result {
            Ok(()) => {
                let resp = json!({
                    "status": "submitted",
                    "action": submit.action,
                    "vault_address_redacted": vault_redacted,
                    "from_address_redacted": from_redacted,
                    "preview": submit.preview_summary,
                    "roles": submit.roles_summary,
                    "management_mode": format!("{:?}", submit.management_mode),
                    "upgradable": submit.is_upgradable,
                });
                let json_str =
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_owned());
                Ok(CallToolResult::success(vec![Content::text(json_str)]))
            }
            Err(e) => Ok(crate::tools::submission_record::defi_submit_error_result(
                &e,
                "vault.submit_failed",
            )),
        }
    }
}

/// Builds the primary RPC client and, when the call names one, the secondary.
fn vault_rpcs(
    rpc_url: &str,
    secondary_rpc_url: Option<&str>,
) -> Result<(StellarRpcClient, Option<StellarRpcClient>), rmcp::ErrorData> {
    let primary_rpc = StellarRpcClient::new(rpc_url).map_err(|e| {
        rmcp::ErrorData::internal_error(format!("vault.rpc_init_failed: {e}"), None)
    })?;
    let secondary_rpc = secondary_rpc_url
        .map(|url| {
            StellarRpcClient::new(url).map_err(|e| {
                rmcp::ErrorData::internal_error(
                    format!("vault.secondary_rpc_init_failed: {e}"),
                    None,
                )
            })
        })
        .transpose()?;
    Ok((primary_rpc, secondary_rpc))
}

/// Runs ordered trust gate steps 1 to 4 on `vault_address`: the two-RPC WASM
/// pin, the upgradable flag, the roles with the management-mode disclosure
/// event for `from_address`, and the assets, whose count `check_count`
/// validates before Blend strategies are detected by pinned WASM hash.
async fn read_vault_gate(
    vault_address: &str,
    from_address: &str,
    chain_id: &str,
    primary_rpc: &StellarRpcClient,
    secondary_rpc: Option<&StellarRpcClient>,
    check_count: impl FnOnce(usize) -> Result<(), VaultAbiError>,
) -> Result<VaultGate, CallToolResult> {
    let vault_redacted = redact_strkey_first5_last5(vault_address);

    // ── ORDERED TRUST GATE step 1: verify vault WASM hash ───────────────
    // The vault WASM hash is identical on testnet and pubnet.
    if let Err(e) = verify_defindex_vault_wasm(vault_address, primary_rpc, secondary_rpc).await {
        tracing::warn!(event = "vault.wasm_pin_failed", vault_redacted = vault_redacted, error = %e);
        return Err(business_error_result(
            "vault.wasm_pin_failed",
            "vault WASM hash does not match the pinned DeFindex set",
        ));
    }

    // ── ORDERED TRUST GATE step 2: read upgradable flag ─────────────────
    let is_upgradable = read_vault_upgradable_flag(vault_address, primary_rpc)
        .await
        .map_err(|e| {
            tracing::warn!(
                event = "vault.upgradable_read_failed",
                vault_redacted = vault_redacted,
                error = %e,
            );
            business_error_result(
                "vault.upgradable_read_failed",
                "could not read vault upgradable flag (fail-safe: treating as upgradable=true)",
            )
        })?;

    // ── ORDERED TRUST GATE step 3: read roles ────────────────────────────
    let roles = read_vault_roles(vault_address, primary_rpc)
        .await
        .map_err(|e| {
            tracing::warn!(event = "vault.roles_read_failed", vault_redacted = vault_redacted, error = %e);
            business_error_result("vault.roles_read_failed", "could not read vault roles")
        })?;
    let management_mode = roles.management_mode(from_address);
    let roles_summary = roles.disclosure_summary();

    // Emit management-mode disclosure warnings.
    match &management_mode {
        VaultManagementMode::SelfManaged => {
            tracing::info!(
                event = "vault.self_managed",
                vault_redacted = vault_redacted,
                roles = %roles_summary,
            );
        }
        VaultManagementMode::Delegated {
            third_party_emergency_manager,
            third_party_rebalance_manager,
        } => {
            tracing::warn!(
                event = "vault.delegated_roles_present",
                vault_redacted = vault_redacted,
                third_party_emergency_manager = third_party_emergency_manager,
                third_party_rebalance_manager = third_party_rebalance_manager,
                roles = %roles_summary,
            );
        }
        VaultManagementMode::NotManager => {
            tracing::info!(event = "vault.not_manager", vault_redacted = vault_redacted);
        }
    }

    // ── ORDERED TRUST GATE step 4: read assets + validate + detect ──────
    let mut assets = read_vault_assets(vault_address, primary_rpc)
        .await
        .map_err(|e| {
            tracing::warn!(event = "vault.assets_read_failed", vault_redacted = vault_redacted, error = %e);
            business_error_result(
                "vault.assets_read_failed",
                "could not read vault assets (ordered gate step 4 failed)",
            )
        })?;

    // Validate the amount vectors against the PIN-VERIFIED on-chain asset count.
    check_count(assets.len())
        .map_err(|e| business_error_result("vault.asset_count_mismatch", e.to_string()))?;

    // Blend-strategy detection via WASM-hash match (per strategy address).
    for asset in &mut assets {
        for strategy in &mut asset.strategies {
            // SAC, external reference, absent, or fetch failure → not a
            // Blend strategy (detection is by pinned Wasm hash only).
            strategy.is_blend_strategy = matches!(
                fetch_contract_wasm_hash(primary_rpc, secondary_rpc, &strategy.address).await,
                Ok(WasmHashFetch::Wasm(hash)) if is_blend_strategy(&hash, chain_id)
            );
        }
    }

    Ok(VaultGate {
        is_upgradable,
        roles,
        management_mode,
        roles_summary,
        assets,
    })
}

/// ORDERED TRUST GATE step 5: the mode-aware upgradable evaluation.
fn check_upgradable(
    is_upgradable: bool,
    override_upgradable: bool,
    management_mode: &VaultManagementMode,
    vault_address: &str,
) -> Result<(), CallToolResult> {
    UpgradableEvalExt::evaluate(is_upgradable, override_upgradable, management_mode).map_err(
        |reason| {
            tracing::warn!(
                event = "vault.upgradable_refused",
                vault_redacted = redact_strkey_first5_last5(vault_address),
                reason = %reason,
            );
            business_error_result("vault.upgradable_refused", reason.to_string())
        },
    )
}

/// Refuses a `vault_address` or `from_address` that is not a C-strkey.
///
/// Every later event names both addresses by their first and last five
/// characters, which is a safe rendering of a contract strkey only, so the
/// handlers call this before any event. A refusal names the field and the
/// expected form, never the argument.
fn validate_vault_addresses(vault_address: &str, from_address: &str) -> Result<(), CallToolResult> {
    if stellar_strkey::Contract::from_string(vault_address).is_err() {
        return Err(business_error_result(
            "vault.wasm_pin_failed",
            "vault_address must be a C-strkey (contract)",
        ));
    }
    if stellar_strkey::Contract::from_string(from_address).is_err() {
        return Err(business_error_result(
            "vault.submit_failed",
            "from_address must be a C-strkey (contract)",
        ));
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls the deposit handler for integration tests without the transport.
    #[doc(hidden)]
    pub async fn call_stellar_defindex_vault_deposit(
        &self,
        args: VaultDepositMcpArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_defindex_vault_deposit(Parameters(args)).await
    }

    /// Calls the withdrawal handler for integration tests without the transport.
    #[doc(hidden)]
    pub async fn call_stellar_defindex_vault_withdraw(
        &self,
        args: VaultWithdrawMcpArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_defindex_vault_withdraw(Parameters(args)).await
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]
    use super::{VaultDepositMcpArgs, VaultWithdrawMcpArgs};

    // ── VaultDepositMcpArgs: decimal-string wire ──────────────────────────────

    #[test]
    fn vault_deposit_args_deserialises_string_amounts_above_2_pow_53() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "vault_address": "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN",
            "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
            "amounts_desired": ["9007199254740993"],
            "amounts_min": ["1"],
        });
        let args: VaultDepositMcpArgs = serde_json::from_value(json).expect("deserialise");
        assert_eq!(
            args.amounts_desired[0].parse::<i128>().expect("parse"),
            9_007_199_254_740_993_i128
        );
    }

    #[test]
    fn vault_deposit_args_rejects_raw_json_number_in_amounts_desired() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "vault_address": "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN",
            "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
            "amounts_desired": [1_000_000_000],
            "amounts_min": ["1"],
        });
        let result: Result<VaultDepositMcpArgs, _> = serde_json::from_value(json);
        assert!(
            result.is_err(),
            "a raw JSON number inside amounts_desired must be rejected (String-typed field)"
        );
    }

    #[test]
    fn vault_deposit_args_round_trips_through_serde_json_from_value() {
        let value = serde_json::json!({
            "chain_id": "stellar:testnet",
            "vault_address": "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN",
            "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
            "amounts_desired": ["170141183460469231731687303715884105727"],
            "amounts_min": ["0"],
        });
        let args: VaultDepositMcpArgs =
            serde_json::from_value(value).expect("from_value must succeed");
        assert_eq!(
            args.amounts_desired[0].parse::<i128>().expect("parse"),
            i128::MAX
        );
    }

    #[test]
    fn vault_deposit_amounts_vec_index_error_names_the_failing_entry() {
        let v = vec!["1".to_owned(), "not-a-number".to_owned()];
        let err = crate::tools::amount_wire::parse_i128_vec_field("amounts_min", &v).unwrap_err();
        let msg = err.message.to_string();
        assert!(
            msg.contains("amounts_min[1]"),
            "error must name the failing index: {msg}"
        );
    }

    // ── VaultWithdrawMcpArgs: decimal-string wire ─────────────────────────────

    #[test]
    fn vault_withdraw_args_deserialises_string_shares_above_2_pow_53() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "vault_address": "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN",
            "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
            "withdraw_shares": "9007199254740993",
            "min_amounts_out": ["1"],
        });
        let args: VaultWithdrawMcpArgs = serde_json::from_value(json).expect("deserialise");
        assert_eq!(
            args.withdraw_shares.parse::<i128>().expect("parse"),
            9_007_199_254_740_993_i128
        );
    }

    #[test]
    fn vault_withdraw_args_rejects_raw_json_number_for_withdraw_shares() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "vault_address": "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN",
            "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
            "withdraw_shares": 5_000_000,
            "min_amounts_out": ["1"],
        });
        let result: Result<VaultWithdrawMcpArgs, _> = serde_json::from_value(json);
        assert!(
            result.is_err(),
            "a raw JSON number for withdraw_shares must be rejected (String-typed field)"
        );
    }

    #[test]
    fn vault_withdraw_args_round_trips_through_serde_json_from_value() {
        let value = serde_json::json!({
            "chain_id": "stellar:testnet",
            "vault_address": "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN",
            "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
            "withdraw_shares": "170141183460469231731687303715884105727",
            "min_amounts_out": ["0"],
        });
        let args: VaultWithdrawMcpArgs =
            serde_json::from_value(value).expect("from_value must succeed");
        assert_eq!(
            args.withdraw_shares.parse::<i128>().expect("parse"),
            i128::MAX
        );
    }
}

#[cfg(test)]
mod secondary_rule_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "test assertions")]
    use super::*;
    use stellar_agent_core::profile::{Profile, caip2::Caip2};

    /// A server on a mainnet or testnet profile whose context is forced to
    /// mainnet. Both context endpoints are the mock, so every request a
    /// handler makes is counted.
    ///
    /// Construction reads the keyring and registers the platform store when
    /// none is registered, so the helper installs a fresh mock store and
    /// every caller holds the `keyring` serial key.
    fn server(mainnet: bool, rpc: &str) -> WalletServer {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let profile = if mainnet {
            Profile::builder_mainnet_named("secondary", rpc, "s", "default", "n", "a")
        } else {
            Profile::builder_testnet_named("secondary", "s", "default", "n", "a").rpc_url(rpc)
        }
        .with_noop_engine()
        .build();
        let mut server = WalletServer::new(profile).unwrap();
        server.context = stellar_agent_network::NetworkContext::new(Caip2::Mainnet, rpc.into())
            .with_secondary(Some(rpc.into()));
        server
    }

    /// A testnet server whose context comes from its profile, over a fresh
    /// mock keyring store, as [`server`] installs it.
    fn testnet_server(rpc: &str) -> WalletServer {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let profile = Profile::builder_testnet_named("secondary", "s", "default", "n", "a")
            .rpc_url(rpc)
            .with_noop_engine()
            .build();
        WalletServer::new(profile).unwrap()
    }

    /// A credentialed secondary endpoint that dials the mock server.
    fn credentialed(rpc: &wiremock::MockServer) -> String {
        format!("http://agent:secret@{}", rpc.address())
    }

    fn deposit_args(chain_id: &str, secondary: Option<&str>) -> VaultDepositMcpArgs {
        serde_json::from_value(serde_json::json!({
            "chain_id": chain_id, "secondary_rpc_url": secondary, "vault_address": "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN", "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD", "amounts_desired": ["1"], "amounts_min": ["0"]
        }))
        .unwrap()
    }

    fn withdraw_args(chain_id: &str, secondary: Option<&str>) -> VaultWithdrawMcpArgs {
        serde_json::from_value(serde_json::json!({
            "chain_id": chain_id, "secondary_rpc_url": secondary, "vault_address": "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN", "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD", "withdraw_shares": "1", "min_amounts_out": ["0"]
        }))
        .unwrap()
    }

    /// A testnet profile under a mainnet context refuses with the canonical
    /// code: the refusal keys on the context, not on the profile or the
    /// argument.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn defindex_vault_deposit_refuses_mainnet_at_entry_divergent_context() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let server = server(false, &rpc.uri());
        let args = deposit_args("stellar:testnet", Some(rpc.uri().as_str()));
        let result = server.call_stellar_defindex_vault_deposit(args).await;
        let result = result.expect("the mainnet refusal is a business envelope");
        crate::tools::common::assert_mainnet_write_forbidden(&result);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    /// A mainnet profile on the Noop engine refuses with the canonical code
    /// ahead of the secondary-endpoint refusal.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn defindex_vault_deposit_refuses_mainnet_at_entry_mainnet_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let server = server(true, &rpc.uri());
        let args = deposit_args("stellar:mainnet", Some(rpc.uri().as_str()));
        let result = server.call_stellar_defindex_vault_deposit(args).await;
        let result = result.expect("the mainnet refusal is a business envelope");
        crate::tools::common::assert_mainnet_write_forbidden(&result);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    /// The refusal precedes the policy gate: an engine that allows every call
    /// changes nothing.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn defindex_vault_deposit_refuses_mainnet_under_allow_all_engine() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let mut server = server(true, &rpc.uri());
        server.policy_engine = std::sync::Arc::new(crate::tools::common::AllowAllPolicyEngine);
        let args = deposit_args("stellar:mainnet", None);
        let result = server.call_stellar_defindex_vault_deposit(args).await;
        let result = result.expect("the mainnet refusal is a business envelope");
        crate::tools::common::assert_mainnet_write_forbidden(&result);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    /// On testnet the handler still resolves the caller's secondary endpoint:
    /// a credentialed URL is refused before any lookup or RPC.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn defindex_vault_deposit_refuses_credentialed_secondary_on_testnet() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let server = testnet_server(&rpc.uri());
        let args = deposit_args("stellar:testnet", Some(credentialed(&rpc).as_str()));
        let result = server.call_stellar_defindex_vault_deposit(args).await;
        let err = result.expect_err("a credentialed secondary endpoint is refused");
        assert!(
            err.message
                .contains(stellar_agent_core::redact::CREDENTIALED_URL_INPUT_REFUSAL),
            "{err:?}"
        );
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn defindex_vault_withdraw_refuses_mainnet_at_entry_divergent_context() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let server = server(false, &rpc.uri());
        let args = withdraw_args("stellar:testnet", Some(rpc.uri().as_str()));
        let result = server.call_stellar_defindex_vault_withdraw(args).await;
        let result = result.expect("the mainnet refusal is a business envelope");
        crate::tools::common::assert_mainnet_write_forbidden(&result);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn defindex_vault_withdraw_refuses_mainnet_at_entry_mainnet_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let server = server(true, &rpc.uri());
        let args = withdraw_args("stellar:mainnet", Some(rpc.uri().as_str()));
        let result = server.call_stellar_defindex_vault_withdraw(args).await;
        let result = result.expect("the mainnet refusal is a business envelope");
        crate::tools::common::assert_mainnet_write_forbidden(&result);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn defindex_vault_withdraw_refuses_mainnet_under_allow_all_engine() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let mut server = server(true, &rpc.uri());
        server.policy_engine = std::sync::Arc::new(crate::tools::common::AllowAllPolicyEngine);
        let args = withdraw_args("stellar:mainnet", None);
        let result = server.call_stellar_defindex_vault_withdraw(args).await;
        let result = result.expect("the mainnet refusal is a business envelope");
        crate::tools::common::assert_mainnet_write_forbidden(&result);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn defindex_vault_withdraw_refuses_credentialed_secondary_on_testnet() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let server = testnet_server(&rpc.uri());
        let args = withdraw_args("stellar:testnet", Some(credentialed(&rpc).as_str()));
        let result = server.call_stellar_defindex_vault_withdraw(args).await;
        let err = result.expect_err("a credentialed secondary endpoint is refused");
        assert!(
            err.message
                .contains(stellar_agent_core::redact::CREDENTIALED_URL_INPUT_REFUSAL),
            "{err:?}"
        );
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    /// Both vault tools refuse a non-contract `vault_address` or
    /// `from_address` before any event or request, by the field and the
    /// expected form, without the argument.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn vault_address_marker_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        let rpc = wiremock::MockServer::start().await;
        let server = testnet_server(&rpc.uri());
        let capture = stellar_agent_test_support::log_capture::CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(capture.clone())
            .finish();
        let _inert = stellar_agent_test_support::log_capture::inert_dispatcher();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let cases = [
            (
                "vault_address",
                "vault.wasm_pin_failed",
                "vault_address must be a C-strkey (contract)",
            ),
            (
                "from_address",
                "vault.submit_failed",
                "from_address must be a C-strkey (contract)",
            ),
        ];
        for (field, expected_code, expected) in cases {
            let mut deposit = serde_json::json!({
                "chain_id": "stellar:testnet",
                "vault_address": "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN",
                "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
                "amounts_desired": ["1"],
                "amounts_min": ["0"],
            });
            deposit[field] = serde_json::Value::String(CREDENTIAL_MARKER.to_owned());
            let err = server
                .call_stellar_defindex_vault_deposit(serde_json::from_value(deposit).unwrap())
                .await
                .expect("the deposit refusal is a business envelope");
            let (code, message, text) = crate::tools::common::assert_business_envelope(&err);
            assert_eq!(code, expected_code);
            assert_eq!(message, expected, "deposit {field}");
            assert_no_marker_in_text(&text, CREDENTIAL_MARKER);
            assert_no_marker_in_text(&format!("{err:?}"), CREDENTIAL_MARKER);

            let mut withdraw = serde_json::json!({
                "chain_id": "stellar:testnet",
                "vault_address": "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN",
                "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
                "withdraw_shares": "1",
                "min_amounts_out": ["0"],
            });
            withdraw[field] = serde_json::Value::String(CREDENTIAL_MARKER.to_owned());
            let err = server
                .call_stellar_defindex_vault_withdraw(serde_json::from_value(withdraw).unwrap())
                .await
                .expect("the withdrawal refusal is a business envelope");
            let (code, message, text) = crate::tools::common::assert_business_envelope(&err);
            assert_eq!(code, expected_code);
            assert_eq!(message, expected, "withdraw {field}");
            assert_no_marker_in_text(&text, CREDENTIAL_MARKER);
            assert_no_marker_in_text(&format!("{err:?}"), CREDENTIAL_MARKER);
        }
        assert_no_marker_in_text(&capture.captured_str(), CREDENTIAL_MARKER);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn withdraw_shares_marker_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let capture = stellar_agent_test_support::log_capture::CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(capture.clone())
            .finish();
        let _inert = stellar_agent_test_support::log_capture::inert_dispatcher();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker, assert_no_marker_in_text,
        };
        let server = testnet_server("http://127.0.0.1:1");
        for shares in [CREDENTIAL_MARKER, "-7777777", "0"] {
            let args = serde_json::json!({
                "chain_id": "stellar:testnet",
                "vault_address": "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN",
                "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
                "withdraw_shares": shares, "min_amounts_out": ["0"],
            });
            let result = server
                .call_stellar_defindex_vault_withdraw(serde_json::from_value(args).unwrap())
                .await;
            assert_no_marker_in_text(&format!("{result:?}"), CREDENTIAL_MARKER);
            assert_no_marker_in_text(&format!("{result:?}"), "-7777777");
            if shares == CREDENTIAL_MARKER {
                let error = result.unwrap_err();
                assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                assert_eq!(error.message, "withdraw_shares: not a valid decimal i128");
            } else {
                let result = result.expect("the structural refusal is a business envelope");
                let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(code, "vault.invalid_args");
                assert_eq!(message, "withdraw: withdraw_shares must be positive");
                assert_no_marker_in_text(&text, "-7777777");
                let error = VaultWithdrawArgs {
                    vault_address: String::new(),
                    from_address: String::new(),
                    withdraw_shares: shares.parse().unwrap(),
                    min_amounts_out: vec![0],
                    override_upgradable: false,
                }
                .validate_structure()
                .unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "withdraw: withdraw_shares must be positive"
                );
                assert_no_marker(&error, "-7777777");
            }
        }
        stellar_agent_test_support::rejected_value::assert_no_marker_in_text(
            &capture.captured_str(),
            "CREDMARKER7",
        );
    }
}

#[cfg(test)]
mod shared_step_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]
    use super::*;
    use crate::tools::common::assert_business_envelope;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use stellar_agent_core::policy::v1::{
        AccountIdentityView, AccountReservesView, CounterpartyCacheView, Sep10SessionView,
        Sep45SessionView,
    };
    use stellar_agent_core::policy::{
        ApprovalRequest, Decision, PolicyEngine, PolicyError, ToolDescriptor,
    };
    use stellar_agent_core::profile::schema::Profile;
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers::method};

    const VAULT: &str = "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN";
    const FROM: &str = "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD";

    fn asset() -> String {
        stellar_strkey::Contract([0x66; 32]).to_string().to_string()
    }

    /// The vault's instance entry, as `(key, entry)` XDR: the pinned WASM
    /// hash, `Upgradable = false`, no roles, and one asset without strategies.
    fn vault_instance() -> (String, String) {
        use stellar_agent_defindex::storage::build_unit_variant_scval_key;
        use stellar_xdr::{
            ContractDataDurability, ContractDataEntry, ContractExecutable, ContractId,
            ExtensionPoint, Hash, LedgerEntryData, LedgerKey, LedgerKeyContractData, Limits,
            ScAddress, ScContractInstance, ScMap, ScMapEntry, ScSymbol, ScVal, WriteXdr,
        };
        let contract = |strkey: &str| {
            ScAddress::Contract(ContractId(Hash(
                stellar_strkey::Contract::from_string(strkey).unwrap().0,
            )))
        };
        let symbol = |s: &str| ScVal::Symbol(ScSymbol(s.try_into().unwrap()));
        let entry = |key, val| ScMapEntry { key, val };
        let asset_set = ScVal::Map(Some(ScMap(
            vec![
                entry(symbol("address"), ScVal::Address(contract(&asset()))),
                entry(symbol("strategies"), ScVal::Vec(None)),
            ]
            .try_into()
            .unwrap(),
        )));
        let storage = ScMap(
            vec![
                entry(
                    build_unit_variant_scval_key("Upgradable").unwrap(),
                    ScVal::Bool(false),
                ),
                entry(
                    build_unit_variant_scval_key("TotalAssets").unwrap(),
                    ScVal::U32(1),
                ),
                entry(
                    ScVal::Vec(Some(
                        vec![symbol("AssetStrategySet"), ScVal::U32(0)]
                            .try_into()
                            .unwrap(),
                    )),
                    asset_set,
                ),
            ]
            .try_into()
            .unwrap(),
        );
        let key = LedgerKey::ContractData(LedgerKeyContractData {
            contract: contract(VAULT),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
        });
        let data = LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: contract(VAULT),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: ScVal::ContractInstance(ScContractInstance {
                executable: ContractExecutable::Wasm(Hash(DEFINDEX_VAULT_WASM_HASH)),
                storage: Some(storage),
            }),
        });
        (
            key.to_xdr_base64(Limits::none()).unwrap(),
            data.to_xdr_base64(Limits::none()).unwrap(),
        )
    }

    /// Answers the first `answered` `getLedgerEntries` requests with the vault
    /// instance and every later request with a JSON-RPC error.
    struct GateRpc {
        answered: usize,
        seen: AtomicUsize,
        instance: (String, String),
    }

    impl Respond for GateRpc {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let mut reply = if body["method"] == "getLedgerEntries"
                && self.seen.fetch_add(1, Ordering::SeqCst) < self.answered
            {
                json!({"result": {"entries": [{
                    "key": self.instance.0, "xdr": self.instance.1, "lastModifiedLedgerSeq": 1000
                }], "latestLedger": 1001}})
            } else {
                json!({"error": {"code": -32603, "message": "fixture fault"}})
            };
            reply["jsonrpc"] = json!("2.0");
            reply["id"] = body["id"].clone();
            ResponseTemplate::new(200).set_body_json(reply)
        }
    }

    async fn gate_rpc(answered: usize) -> MockServer {
        let rpc = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(GateRpc {
                answered,
                seen: AtomicUsize::new(0),
                instance: vault_instance(),
            })
            .mount(&rpc)
            .await;
        rpc
    }

    /// Runs steps 1 to 4 against an endpoint that answers `answered` reads;
    /// returns the refusal and the number of requests made.
    async fn gate_refusal(
        answered: usize,
        check: impl FnOnce(usize) -> Result<(), VaultAbiError>,
    ) -> (String, String, usize) {
        let rpc = gate_rpc(answered).await;
        let primary = StellarRpcClient::new(&rpc.uri()).unwrap();
        let Err(refusal) =
            read_vault_gate(VAULT, FROM, "stellar:testnet", &primary, None, check).await
        else {
            panic!("the gate must refuse after {answered} answered reads");
        };
        let (code, message, _) = assert_business_envelope(&refusal);
        (code, message, rpc.received_requests().await.unwrap().len())
    }

    #[tokio::test]
    async fn read_vault_gate_refuses_a_failed_pin_read() {
        assert_eq!(
            gate_refusal(0, |_| Ok(())).await,
            (
                "vault.wasm_pin_failed".to_owned(),
                "vault WASM hash does not match the pinned DeFindex set".to_owned(),
                1
            )
        );
    }

    #[tokio::test]
    async fn read_vault_gate_refuses_a_failed_upgradable_read() {
        assert_eq!(
            gate_refusal(1, |_| Ok(())).await,
            (
                "vault.upgradable_read_failed".to_owned(),
                "could not read vault upgradable flag (fail-safe: treating as upgradable=true)"
                    .to_owned(),
                2
            )
        );
    }

    #[tokio::test]
    async fn read_vault_gate_refuses_a_failed_roles_read() {
        assert_eq!(
            gate_refusal(2, |_| Ok(())).await,
            (
                "vault.roles_read_failed".to_owned(),
                "could not read vault roles".to_owned(),
                3
            )
        );
    }

    #[tokio::test]
    async fn read_vault_gate_refuses_a_failed_assets_read() {
        assert_eq!(
            gate_refusal(3, |_| Ok(())).await,
            (
                "vault.assets_read_failed".to_owned(),
                "could not read vault assets (ordered gate step 4 failed)".to_owned(),
                4
            )
        );
    }

    #[tokio::test]
    async fn read_vault_gate_refuses_an_asset_count_mismatch() {
        let args = stellar_agent_defindex::abi::VaultWithdrawArgs {
            vault_address: VAULT.to_owned(),
            withdraw_shares: 1,
            min_amounts_out: vec![0, 0],
            from_address: FROM.to_owned(),
            override_upgradable: false,
        };
        let expected = args
            .validate_against_asset_count(1)
            .unwrap_err()
            .to_string();
        assert_eq!(
            gate_refusal(usize::MAX, |count| args.validate_against_asset_count(count)).await,
            ("vault.asset_count_mismatch".to_owned(), expected, 4)
        );
    }

    /// Steps 1 to 4 return what they read, and the count check sees the
    /// on-chain asset count.
    #[tokio::test]
    async fn read_vault_gate_returns_what_it_read() {
        let rpc = gate_rpc(usize::MAX).await;
        let primary = StellarRpcClient::new(&rpc.uri()).unwrap();
        let mut counted = None;
        let Ok(gate) = read_vault_gate(VAULT, FROM, "stellar:testnet", &primary, None, |count| {
            counted = Some(count);
            Ok(())
        })
        .await
        else {
            panic!("the fixture vault passes steps 1 to 4");
        };
        assert_eq!(counted, Some(1));
        assert!(!gate.is_upgradable);
        assert_eq!(gate.management_mode, VaultManagementMode::NotManager);
        assert_eq!(gate.roles_summary, gate.roles.disclosure_summary());
        assert_eq!(gate.assets.len(), 1);
        assert_eq!(gate.assets[0].address, asset());
        assert_eq!(rpc.received_requests().await.unwrap().len(), 4);
    }

    /// Step 5 refuses an upgradable vault unless it is self-managed or the
    /// caller overrides the refusal.
    #[test]
    fn check_upgradable_refuses_an_upgradable_vault_by_mode() {
        let delegated = VaultManagementMode::Delegated {
            third_party_emergency_manager: true,
            third_party_rebalance_manager: false,
        };
        for mode in [&VaultManagementMode::NotManager, &delegated] {
            let refusal = check_upgradable(true, false, mode, VAULT).unwrap_err();
            let (code, message, _) = assert_business_envelope(&refusal);
            assert_eq!(code, "vault.upgradable_refused");
            assert_eq!(
                message,
                "vault.upgradable_refused: vault is marked upgradable=true (use \
                 override_upgradable=true to proceed)"
            );
            assert!(check_upgradable(true, true, mode, VAULT).is_ok());
            assert!(check_upgradable(false, false, mode, VAULT).is_ok());
        }
        assert!(check_upgradable(true, false, &VaultManagementMode::SelfManaged, VAULT).is_ok());
    }

    #[test]
    fn vault_rpcs_builds_the_primary_and_the_named_secondary() {
        let (_, secondary) = vault_rpcs("http://127.0.0.1:1", None).unwrap();
        assert!(secondary.is_none());
        let (primary, secondary) =
            vault_rpcs("http://127.0.0.1:1", Some("http://127.0.0.1:2")).unwrap();
        assert_eq!(primary.url(), "http://127.0.0.1:1");
        assert_eq!(secondary.unwrap().url(), "http://127.0.0.1:2");
    }

    #[test]
    fn vault_rpcs_refuses_an_unusable_primary() {
        let Err(error) = vault_rpcs("not a url", None) else {
            panic!("an unusable primary URL is refused");
        };
        assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert!(
            error.message.starts_with("vault.rpc_init_failed: "),
            "{}",
            error.message
        );
    }

    #[test]
    fn vault_rpcs_refuses_an_unusable_secondary() {
        let Err(error) = vault_rpcs("http://127.0.0.1:1", Some("not a url")) else {
            panic!("an unusable secondary URL is refused");
        };
        assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert!(
            error
                .message
                .starts_with("vault.secondary_rpc_init_failed: "),
            "{}",
            error.message
        );
    }

    struct RequireApprovalEngine;

    impl PolicyEngine for RequireApprovalEngine {
        fn evaluate(
            &self,
            _tool: &ToolDescriptor,
            _args: &serde_json::Value,
            _profile: &Profile,
            _account_view: Option<&dyn AccountReservesView>,
            _identity_view: Option<&dyn AccountIdentityView>,
            _counterparty_cache: Option<&dyn CounterpartyCacheView>,
            _sep10_sessions: Option<&dyn Sep10SessionView>,
            _sep45_sessions: Option<&dyn Sep45SessionView>,
            _now_ms: u64,
        ) -> Result<Decision, PolicyError> {
            Ok(Decision::RequireApproval(ApprovalRequest::new(
                "vault-nonce".into(),
                120,
            )))
        }
    }

    /// A single-shot vault tool refuses a `RequireApproval` verdict: the
    /// withdrawal before any read, the deposit after steps 1 to 4.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn both_vault_tools_refuse_require_approval() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let rpc = gate_rpc(usize::MAX).await;
        let mut profile = fixture.profile.clone();
        profile.rpc_url = rpc.uri();
        profile.secondary_rpc_url = None;
        let mut server = WalletServer::new(profile).unwrap();
        server.policy_engine = std::sync::Arc::new(RequireApprovalEngine);
        let withdraw = server
            .call_stellar_defindex_vault_withdraw(VaultWithdrawMcpArgs {
                chain_id: "stellar:testnet".to_owned(),
                vault_address: VAULT.to_owned(),
                from_address: FROM.to_owned(),
                withdraw_shares: "1".to_owned(),
                min_amounts_out: vec!["0".to_owned()],
                override_upgradable: false,
                secondary_rpc_url: None,
            })
            .await
            .unwrap();
        assert_eq!(
            assert_business_envelope(&withdraw).0,
            "policy.approval_required_unsupported"
        );
        assert!(rpc.received_requests().await.unwrap().is_empty());
        let deposit = server
            .call_stellar_defindex_vault_deposit(VaultDepositMcpArgs {
                chain_id: "stellar:testnet".to_owned(),
                vault_address: VAULT.to_owned(),
                from_address: FROM.to_owned(),
                amounts_desired: vec!["1".to_owned()],
                amounts_min: vec!["0".to_owned()],
                invest: false,
                override_upgradable: false,
                secondary_rpc_url: None,
            })
            .await
            .unwrap();
        assert_eq!(
            assert_business_envelope(&deposit).0,
            "policy.approval_required_unsupported"
        );
        assert_eq!(rpc.received_requests().await.unwrap().len(), 4);
    }

    /// The policy gate's answer for a withdrawal the Noop engine allows.
    async fn allowed(server: &WalletServer) -> DispatchOutcome {
        let leg = vault_withdraw_value_leg(1, VAULT);
        let Ok(outcome) = server
            .vault_policy_gate(
                "stellar_defindex_vault_withdraw",
                "stellar:testnet",
                VAULT,
                FROM,
                ValueClass::single(leg),
            )
            .await
        else {
            panic!("the Noop engine allows the withdrawal");
        };
        outcome
    }

    /// Calls the shared submit tail for that withdrawal.
    async fn submit(server: &WalletServer, dispatch_outcome: DispatchOutcome) -> CallToolResult {
        let leg = vault_withdraw_value_leg(1, VAULT);
        let primary = StellarRpcClient::new("http://127.0.0.1:1").unwrap();
        let vault_args = VaultWithdrawArgs {
            vault_address: VAULT.to_owned(),
            withdraw_shares: 1,
            min_amounts_out: vec![0],
            from_address: FROM.to_owned(),
            override_upgradable: false,
        };
        server
            .submit_vault(VaultSubmit {
                tool: "stellar_defindex_vault_withdraw",
                action: "withdraw",
                chain_id: "stellar:testnet",
                vault_address: VAULT,
                from_address: FROM,
                dispatch_outcome,
                audit_legs: vec![ValueLegRecord::from(&leg)],
                value_class: ValueClass::single(leg),
                primary_rpc: &primary,
                secondary_rpc: None,
                management_mode: VaultManagementMode::SelfManaged,
                roles_summary: String::new(),
                is_upgradable: false,
                preview_summary: String::new(),
                vault_args: &vault_args,
            })
            .await
            .unwrap()
    }

    /// Without the audit chain-root key the submit tail refuses before the
    /// signer loads.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn submit_vault_refuses_without_the_audit_key() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let server = fixture.server();
        let result = submit(&server, allowed(&server).await).await;
        assert_eq!(
            assert_business_envelope(&result).0,
            "audit.chain_key_unavailable"
        );
    }

    /// A submission the wallet cannot record is refused before the send.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn submit_vault_refuses_an_unrecordable_submission() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        fixture.seed_signer();
        fixture.seed_audit();
        let mut server = fixture.server();
        let outcome = allowed(&server).await;
        server.tool_registry = std::sync::Arc::new(std::collections::HashMap::new());
        let result = submit(&server, outcome).await;
        let (code, message, _) = assert_business_envelope(&result);
        assert_eq!(code, "submission.record_unavailable");
        assert!(
            message.contains("stellar_defindex_vault_withdraw has no registry entry"),
            "{message}"
        );
    }
}
