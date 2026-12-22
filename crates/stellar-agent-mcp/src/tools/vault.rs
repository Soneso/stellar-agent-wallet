//! `stellar_defindex_vault_deposit` and `stellar_defindex_vault_withdraw` MCP tools.
//!
//! # What these tools do
//!
//! Implement the `vault` verb for DeFindex vaults, exposing typed `deposit` and
//! `withdraw` operations.  Both tools run one path:
//!
//! 1. `inspect_vault`: the two-RPC WASM-hash pin check against the pinned
//!    DeFindex vault hash, then one read of the upgradable flag, the roles and
//!    the assets, with the arg lengths validated against the asset count and
//!    Blend strategies detected by WASM hash.
//! 2. The value-carrying policy gate, for a withdrawal before the inspection.
//! 3. `VaultInspection::refuse_upgradable`: refuse if `upgradable:true` for delegated
//!    or not-manager vaults (self-managed exempt; opt-in override).
//!
//! Only after these steps pass, `dispatch_gate("vault", ...)` produces a
//! `SubmitWitness`; the `DefindexVaultAdapter::submit` is called with it, which
//! reads the vault again before it signs.
//! There is NO duplicated `HostFunction` build or `submit_signed_invoke` call in
//! this file; that logic lives exclusively in the adapter.
//!
//! # Upgradable posture
//!
//! Default: refuse `upgradable:true` vaults for delegated and not-manager modes.
//! Self-managed vaults (depositor == Manager, no third-party EM/RM) are EXEMPT.
//! Set `override_upgradable = true` to bypass for non-self-managed vaults; the
//! submission logs one `vault.upgradable_override` warning.  The WASM-pin refusal is NON-overridable.
//!
//! # min_out requirement
//!
//! `amounts_min` (deposit) and `min_amounts_out` (withdraw) are REQUIRED typed
//! fields.  A missing or length-mismatched field is a structural error pre-sign.
//! Length is ALSO validated against the PIN-VERIFIED on-chain asset count.
//!
//! # Policy evaluation
//!
//! Both tools run `WalletServer::dispatch_gate_with_value` before signing,
//! carrying the legs of `VaultCall::value_legs`.  The withdraw gate runs before
//! any read (its single non-debit leg names no vault asset).  The deposit gate
//! runs after the inspection: a `VaultDeposit` leg's `asset` is the deposited
//! token's on-chain address, which is not present in the wire args. The legs zip
//! 1:1 against the SAME `amounts_desired` vector later signed (single-decode
//! invariant).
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

use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::policy::v1::{ValueClass, ValueEffects};
use stellar_agent_core::profile::caip2::validate_chain_id_matches_profile;
use stellar_agent_defi::adapter::{DefiAdapter, DefiAdapterCtx};
use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};
use stellar_agent_defindex::{
    abi::{VaultCall, VaultDepositArgs, VaultWithdrawArgs, WalletAssetStrategySet},
    adapter::{DefindexVaultAdapter, refuse_request},
    inspection::{VaultInspection, VaultInspectionError, inspect_vault},
    pins::vault_contract_pin,
    roles::VaultManagementMode,
};
use stellar_agent_network::{StellarRpcClient, enrolled_keyring_signer};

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
    /// CAIP-2 chain identifier of the active profile: `stellar:testnet`.
    pub chain_id: String,
    /// The DeFindex vault contract address (C-strkey).
    pub vault_address: String,
    /// The wallet smart-account address submitting the deposit (C-strkey).
    pub from_address: String,
    /// Desired deposit amounts per asset (i128), in declaration order, each
    /// as a decimal string (e.g. `"250000000"`). A raw JSON number is
    /// rejected — `serde_json::from_value` backs numbers with `f64`, which
    /// cannot represent an i128 exactly above `2^53`. None is negative, and one
    /// is positive.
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
    /// the submission logs one `vault.upgradable_override` warning.  The WASM-pin refusal is NON-overridable.
    #[serde(default)]
    pub override_upgradable: bool,
    /// This overrides the profile secondary endpoint.
    /// If omitted, the tool uses the profile endpoint.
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
    /// CAIP-2 chain identifier of the active profile: `stellar:testnet`.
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
    /// This overrides the profile secondary endpoint.
    /// If omitted, the tool uses the profile endpoint.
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
        description = "Deposit assets into a DeFindex vault. Standard testnet only. At entry, mainnet \
                       refuses with network.mainnet_write_forbidden and protected testnet with \
                       profile.protected_writes_unavailable. Enforces ordered trust gate: vault \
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
        if let Some(refusal) =
            self.unsupported_write_refusal(crate::tools::common::mainnet_write_forbidden_result)
        {
            return Ok(refusal);
        }
        let secondary_rpc_url = self.secondary_override(args.secondary_rpc_url.as_deref())?;
        if let Err(refusal) = validate_vault_addresses(&args.vault_address, &args.from_address) {
            return Ok(refusal);
        }
        // Single decode: `VaultDepositArgs` feeds BOTH the value-carrying policy
        // gate and the adapter.
        let amounts_desired = crate::tools::amount_wire::parse_i128_vec_field(
            "amounts_desired",
            &args.amounts_desired,
        )?;
        let amounts_min =
            crate::tools::amount_wire::parse_i128_vec_field("amounts_min", &args.amounts_min)?;

        let vault_args = VaultDepositArgs {
            vault_address: args.vault_address.clone(),
            amounts_desired,
            amounts_min,
            from_address: args.from_address.clone(),
            invest: args.invest,
            override_upgradable: args.override_upgradable,
        };
        self.run_vault_tool(&args.chain_id, secondary_rpc_url.as_deref(), vault_args)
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
        description = "Withdraw assets from a DeFindex vault by redeeming shares. Standard \
                       testnet only. At entry, mainnet refuses with \
                       network.mainnet_write_forbidden and protected testnet with \
                       profile.protected_writes_unavailable. Enforces \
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
        if let Some(refusal) =
            self.unsupported_write_refusal(crate::tools::common::mainnet_write_forbidden_result)
        {
            return Ok(refusal);
        }
        let secondary_rpc_url = self.secondary_override(args.secondary_rpc_url.as_deref())?;
        if let Err(refusal) = validate_vault_addresses(&args.vault_address, &args.from_address) {
            return Ok(refusal);
        }
        // Single decode: `VaultWithdrawArgs` feeds BOTH the value-carrying policy
        // gate and the adapter.
        let withdraw_shares =
            crate::tools::amount_wire::parse_i128_field("withdraw_shares", &args.withdraw_shares)?;
        let min_amounts_out = crate::tools::amount_wire::parse_i128_vec_field(
            "min_amounts_out",
            &args.min_amounts_out,
        )?;

        let vault_args = VaultWithdrawArgs {
            vault_address: args.vault_address.clone(),
            withdraw_shares,
            min_amounts_out,
            from_address: args.from_address.clone(),
            override_upgradable: args.override_upgradable,
        };
        self.run_vault_tool(&args.chain_id, secondary_rpc_url.as_deref(), vault_args)
            .await
    }
}

impl WalletServer {
    /// The path of both vault tools after their arguments decode: structure,
    /// the refusals that need no request, inspection, policy gate, upgradable
    /// evaluation and submission.
    ///
    /// The policy gate of a withdrawal runs before the inspection: its one leg
    /// names no vault asset, so a denial costs no request. A deposit's legs name
    /// the token addresses the inspection reads.
    async fn run_vault_tool<Call: VaultCall>(
        &self,
        chain_id: &str,
        secondary_rpc_url: Option<&str>,
        call: Call,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Err(e) = call.validate_structure() {
            return Ok(business_error_result("vault.invalid_args", e.to_string()));
        }
        // The policy gate repeats this check, for a deposit after the inspection.
        validate_chain_id_matches_profile(chain_id, self.security_profile()).map_err(|e| {
            rmcp::ErrorData::invalid_params(format!("chain_id mismatch: {e}"), None)
        })?;
        let (primary_rpc, secondary_rpc) = vault_rpcs(&self.context.rpc_url, secondary_rpc_url)?;
        let vault_pin = vault_contract_pin(call.vault_address(), chain_id);
        let ctx = DefiAdapterCtx::new_with_submit_ctx(
            &vault_pin,
            &primary_rpc,
            None,
            Some(self.context.network_passphrase()),
            Some(chain_id),
            secondary_rpc.as_ref(),
            Some(self.profile.submit_timeout()),
        );

        if let Err(e) = refuse_request(call.source_address(), &ctx) {
            return Ok(crate::tools::submission_record::defi_submit_error_result(
                &e,
                "vault.submit_failed",
            ));
        }

        let early_gate = if Call::LEGS_NAME_ASSETS {
            None
        } else {
            match self.vault_policy_gate(&call, chain_id, &[]).await {
                Ok(gate) => Some(gate),
                Err(e) => return e.into_result(),
            }
        };
        let inspection = match inspect_for_tool(&call, &ctx).await {
            Ok(inspection) => inspection,
            Err(refusal) => return Ok(refusal),
        };
        let (dispatch_outcome, effects) = match early_gate {
            Some(gate) => gate,
            None => match self
                .vault_policy_gate(&call, chain_id, &inspection.assets)
                .await
            {
                Ok(gate) => gate,
                Err(e) => return e.into_result(),
            },
        };
        if let Err(reason) = inspection.refuse_upgradable(&call) {
            tracing::warn!(
                event = "vault.upgradable_refused",
                vault_redacted = redact_strkey_first5_last5(call.vault_address()),
                reason = %reason,
            );
            return Ok(business_error_result(
                "vault.upgradable_refused",
                reason.to_string(),
            ));
        }
        self.submit_vault(&call, chain_id, ctx, &inspection, dispatch_outcome, effects)
            .await
    }

    /// Runs the value-carrying policy gate of a vault tool and returns its
    /// outcome with the effects it sized, which the submission record keeps
    /// (single-derivation invariant). A single-shot DeFi tool supports no
    /// approval, so `RequireApproval` refuses.
    ///
    /// The account and identity views stay `None`: `from_address` is a contract,
    /// which has no classic `AccountEntry`, and the vault is a contract, which
    /// has no home domain. A rule that configures `minimum_reserve` or an
    /// identity-class criterion on these tools fails closed by design.
    async fn vault_policy_gate<Call: VaultCall>(
        &self,
        call: &Call,
        chain_id: &str,
        assets: &[WalletAssetStrategySet],
    ) -> Result<(DispatchOutcome, ValueEffects), ToolError> {
        let args_value = json!({
            "chain_id": chain_id,
            "vault_address": call.vault_address(),
            "from_address": call.source_address(),
        });
        let effects = ValueEffects::new(call.value_legs(assets));
        let dispatch_outcome = self
            .dispatch_gate_with_value(
                Call::TOOL,
                &args_value,
                chain_id,
                ValueClass::Value(effects.clone()),
                None,
                None,
            )
            .await?;
        if matches!(dispatch_outcome, DispatchOutcome::RequireApproval(_)) {
            return Err(ToolError::Business(
                crate::tools::common::single_shot_require_approval_error(),
            ));
        }
        Ok((dispatch_outcome, effects))
    }

    /// The shared tail of both vault tools: audit pre-flight, DeFi dispatch
    /// gate, signer, submission recorder, adapter submit and response.
    async fn submit_vault<Call: VaultCall>(
        &self,
        call: &Call,
        chain_id: &str,
        ctx: DefiAdapterCtx<'_>,
        inspection: &VaultInspection,
        dispatch_outcome: DispatchOutcome,
        effects: ValueEffects,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // Shortens the context's lifetime to the borrows added below.
        let mut ctx: DefiAdapterCtx<'_> = ctx;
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
        let Ok(GateOutcome::Allow(witness)) = dispatch_gate("vault", call.vault_address()) else {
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

        ctx.signer = Some(&signer_handle);
        let sequence_floor_hook = crate::sequence_floor::hook(&self.sequence_floor);
        // Thread the shared confirmed-sequence floor so this adapter's own
        // account fetch benefits from the same bounded catch-up poll the
        // classic commit verbs use, and its confirmed submit advances the
        // same floor.
        ctx.sequence_floor = Some(&sequence_floor_hook);
        // Thread the pre-flight-acquired audit writer into the adapter
        // context. The attached submission recorder owns the submission's
        // audit rows, so a confirmed submit writes no ValueActionSubmitted
        // row; the pre-flight above is what fails closed.
        ctx.audit_writer = Some(std::sync::Arc::clone(&audit_writer));

        // Record the submission before the bytes leave: the receipt, the
        // pending audit row and the spending-window reservation. The recorder
        // records a reported success on the receipt and in the reservation
        // when the policy made one, leaves them standing on every other
        // answer, and writes no row for a reported success.
        let now_ms = stellar_agent_core::timefmt::now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;
        let recorder = match crate::tools::submission_record::build_recorder(
            crate::tools::submission_record::CommitRecord {
                policy_decision: dispatch_outcome.audit_decision(),
                profile: &self.profile,
                profile_name: audit_profile_name,
                tool: Call::TOOL,
                chain_id: chain_id.to_owned(),
                legs: effects.legs().iter().map(Into::into).collect(),
                engine: self.policy_engine.as_ref(),
                registry: &self.tool_registry,
                value_class: ValueClass::Value(effects),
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

        let vault_redacted = redact_strkey_first5_last5(call.vault_address());
        let from_redacted = redact_strkey_first5_last5(call.source_address());
        let roles_summary = inspection.roles.disclosure_summary();
        let preview_summary = call.preview(chain_id, inspection).summary();
        tracing::info!(
            verb = "vault",
            action = Call::ACTION,
            vault_redacted = vault_redacted,
            from_redacted = from_redacted,
            management_mode = ?inspection.management_mode,
            roles = %roles_summary,
            upgradable = inspection.is_upgradable,
            preview = %preview_summary,
            request_id = witness.request_id(),
            "DeFindex vault: ordered gate passed, submitting {} via adapter",
            Call::ACTION
        );

        // ── Delegate to DefindexVaultAdapter::submit ──────────────────────────
        let submit_result = DefindexVaultAdapter::new(&inspection.assets)
            .submit(call, &ctx, witness)
            .await;

        match submit_result {
            Ok(()) => {
                let resp = json!({
                    "status": "submitted",
                    "action": Call::ACTION,
                    "vault_address_redacted": vault_redacted,
                    "from_address_redacted": from_redacted,
                    "preview": preview_summary,
                    "roles": roles_summary,
                    "management_mode": format!("{:?}", inspection.management_mode),
                    "upgradable": inspection.is_upgradable,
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

/// Inspects the vault of `call`, answers a failed step in this surface's fixed
/// words, and discloses the management mode.
async fn inspect_for_tool<Call: VaultCall>(
    call: &Call,
    ctx: &DefiAdapterCtx<'_>,
) -> Result<VaultInspection, CallToolResult> {
    let vault_redacted = redact_strkey_first5_last5(call.vault_address());
    let inspection = inspect_vault(call, ctx).await.map_err(|error| {
        let (code, message) = match &error {
            VaultInspectionError::Pin(_) => (
                "vault.wasm_pin_failed",
                "vault WASM hash does not match the pinned DeFindex set".to_owned(),
            ),
            VaultInspectionError::UpgradableFlag(_) => (
                "vault.upgradable_read_failed",
                "could not read vault upgradable flag (fail-safe: treating as upgradable=true)"
                    .to_owned(),
            ),
            VaultInspectionError::Roles(_) => (
                "vault.roles_read_failed",
                "could not read vault roles".to_owned(),
            ),
            VaultInspectionError::Assets(_) => (
                "vault.assets_read_failed",
                "could not read vault assets".to_owned(),
            ),
            VaultInspectionError::AssetCount(e) => ("vault.asset_count_mismatch", e.to_string()),
        };
        tracing::warn!(event = code, vault_redacted = vault_redacted, error = %error);
        business_error_result(code, message)
    })?;

    let roles_summary = inspection.roles.disclosure_summary();
    match &inspection.management_mode {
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
    Ok(inspection)
}

/// Refuses a `vault_address` or `from_address` that is not a C-strkey.
///
/// Later events name an address by its first and last five characters, which is
/// a safe rendering of a contract strkey only, so the handlers call this before
/// the first of them. A refusal names the field and the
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
    use stellar_agent_core::profile::Profile;

    /// A server on a mainnet profile whose endpoint is the mock, so every
    /// request a handler makes is counted.
    ///
    /// Construction reads the keyring and registers the platform store when
    /// none is registered, so the helper installs a fresh mock store and
    /// every caller holds the `keyring` serial key.
    fn mainnet_server(rpc: &str) -> WalletServer {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let profile = Profile::builder_mainnet_named("secondary", rpc, "s", "default", "n", "a")
            .with_noop_engine()
            .build();
        WalletServer::new(profile).unwrap()
    }

    /// A testnet server on the mock endpoint, over a fresh mock keyring store,
    /// as [`mainnet_server`] installs it.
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
        let server = mainnet_server(&rpc.uri());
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
        let mut server = mainnet_server(&rpc.uri());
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
    async fn defindex_vault_withdraw_refuses_mainnet_at_entry_mainnet_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let server = mainnet_server(&rpc.uri());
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
        let mut server = mainnet_server(&rpc.uri());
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
    use std::time::Duration;
    use stellar_agent_core::policy::v1::{
        AccountIdentityView, AccountReservesView, CounterpartyCacheView, Sep10SessionView,
        Sep45SessionView,
    };
    use stellar_agent_core::policy::{
        ApprovalRequest, Decision, PolicyEngine, PolicyError, ToolDescriptor,
    };
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_defindex::pins::DEFINDEX_VAULT_WASM_HASH;
    use stellar_agent_defindex::storage::build_unit_variant_scval_key;
    use stellar_agent_test_support::echo_id_responder::KeyedLedgerEntriesResponder;
    use stellar_agent_test_support::xdr_fixtures::{
        contract_instance_responder, defindex_vault_storage,
    };

    const VAULT: &str = "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN";
    const FROM: &str = "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD";

    fn asset() -> String {
        stellar_strkey::Contract([0x66; 32]).to_string().to_string()
    }

    /// An endpoint that reports the vault with the pinned code, no roles and one
    /// asset with `strategies`, with `replaced` over the value of the named key.
    fn gate_rpc(
        strategies: &[&str],
        replaced: Option<(&str, stellar_xdr::ScVal)>,
    ) -> KeyedLedgerEntriesResponder {
        let mut storage = defindex_vault_storage(Some(false), &[(&asset(), strategies)])
            .0
            .into_vec();
        if let Some((name, val)) = replaced {
            let key = build_unit_variant_scval_key(name).unwrap();
            storage.retain(|entry| entry.key != key);
            storage.push(stellar_xdr::ScMapEntry { key, val });
        }
        let storage = stellar_xdr::ScMap(storage.try_into().unwrap());
        contract_instance_responder(VAULT, DEFINDEX_VAULT_WASM_HASH, storage)
    }

    /// The profile of `fixture` with `rpc` as both of its endpoints.
    fn gate_profile(
        fixture: &crate::tools::message_signing_tests::Fixture,
        rpc: &wiremock::MockServer,
    ) -> Profile {
        let mut profile = fixture.profile.clone();
        profile.rpc_url = rpc.uri();
        profile.secondary_rpc_url =
            Some(stellar_agent_test_support::second_loopback_host(&rpc.uri()));
        profile
    }

    /// The refusal codes of a valid deposit and a valid withdrawal.
    async fn refusal_codes(server: &WalletServer, override_upgradable: bool) -> [String; 2] {
        let deposit = json!({
            "chain_id": "stellar:testnet", "vault_address": VAULT, "from_address": FROM,
            "amounts_desired": ["1"], "amounts_min": ["0"],
            "override_upgradable": override_upgradable,
        });
        let withdraw = json!({
            "chain_id": "stellar:testnet", "vault_address": VAULT, "from_address": FROM,
            "withdraw_shares": "1", "min_amounts_out": ["0"],
            "override_upgradable": override_upgradable,
        });
        [
            server
                .call_stellar_defindex_vault_deposit(serde_json::from_value(deposit).unwrap())
                .await,
            server
                .call_stellar_defindex_vault_withdraw(serde_json::from_value(withdraw).unwrap())
                .await,
        ]
        .map(|result| assert_business_envelope(&result.unwrap()).0)
    }

    fn withdrawal(min_amounts_out: Vec<i128>) -> VaultWithdrawArgs {
        VaultWithdrawArgs {
            vault_address: VAULT.to_owned(),
            withdraw_shares: 1,
            min_amounts_out,
            from_address: FROM.to_owned(),
            override_upgradable: false,
        }
    }

    /// Each failed step of the inspection keeps its own code and text, and the
    /// flag, the roles and the assets take one request after the pin's.
    #[tokio::test]
    async fn inspect_for_tool_names_each_failed_step() {
        use stellar_xdr::ScVal;
        let one_floor = withdrawal(vec![0]);
        let two_floors = withdrawal(vec![0, 0]);
        let count_mismatch = two_floors.validate_against_asset_count(1).unwrap_err();
        for (answered, replaced, call, code, text, requests) in [
            (
                0,
                None,
                &one_floor,
                "vault.wasm_pin_failed",
                "vault WASM hash does not match the pinned DeFindex set",
                1,
            ),
            (
                1,
                None,
                &one_floor,
                "vault.upgradable_read_failed",
                "could not read vault upgradable flag (fail-safe: treating as upgradable=true)",
                2,
            ),
            (
                2,
                Some(("Manager", ScVal::Void)),
                &one_floor,
                "vault.roles_read_failed",
                "could not read vault roles",
                2,
            ),
            (
                2,
                Some(("TotalAssets", ScVal::Void)),
                &one_floor,
                "vault.assets_read_failed",
                "could not read vault assets",
                2,
            ),
            (
                2,
                None,
                &two_floors,
                "vault.asset_count_mismatch",
                count_mismatch.to_string().as_str(),
                2,
            ),
        ] {
            let rpc = gate_rpc(&[], replaced)
                .answering(answered, Duration::ZERO)
                .serve()
                .await;
            let primary = StellarRpcClient::new(&rpc.uri()).unwrap();
            let refusal = inspect_for_tool(
                call,
                &context(&vault_contract_pin(VAULT, "stellar:testnet"), &primary),
            )
            .await
            .unwrap_err();
            let (got_code, got_text, _) = assert_business_envelope(&refusal);
            assert_eq!((got_code.as_str(), got_text.as_str()), (code, text));
            assert_eq!(
                rpc.received_requests().await.unwrap().len(),
                requests,
                "{code}"
            );
        }
    }

    /// A testnet context without a secondary endpoint or a signer.
    fn context<'a>(
        pin: &'a stellar_agent_defi::pins::DefiContractPin,
        primary: &'a StellarRpcClient,
    ) -> DefiAdapterCtx<'a> {
        DefiAdapterCtx::new_with_submit_ctx(
            pin,
            primary,
            None,
            Some(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE),
            Some("stellar:testnet"),
            None,
            None,
        )
    }

    /// The inspection returns what it read. A strategy whose lookup fails is
    /// disclosed as no Blend strategy.
    #[tokio::test]
    async fn inspect_for_tool_returns_what_it_read() {
        let pin = vault_contract_pin(VAULT, "stellar:testnet");
        let rpc = gate_rpc(&[FROM], None)
            .answering(2, Duration::ZERO)
            .serve()
            .await;
        let primary = StellarRpcClient::new(&rpc.uri()).unwrap();
        let inspection = inspect_for_tool(&withdrawal(vec![0]), &context(&pin, &primary))
            .await
            .unwrap();
        assert!(!inspection.is_upgradable);
        assert_eq!(inspection.management_mode, VaultManagementMode::NotManager);
        assert_eq!(inspection.assets.len(), 1);
        assert_eq!(inspection.assets[0].address, asset());
        assert_eq!(inspection.assets[0].strategies.len(), 1);
        assert!(!inspection.assets[0].strategies[0].is_blend_strategy);
        assert_eq!(rpc.received_requests().await.unwrap().len(), 3);
    }

    /// The profile's submit timeout ends the inspection of both tools. The endpoint
    /// falls silent before it answers for the deposit's strategy, so the withdrawal
    /// after it waits for the pin.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn the_profile_timeout_bounds_the_inspection() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let rpc = gate_rpc(&[FROM], None)
            .answering(3, Duration::from_secs(30))
            .serve()
            .await;
        let mut profile = gate_profile(&fixture, &rpc);
        profile.submit_timeout_seconds = Some(1);
        let server = WalletServer::new(profile).unwrap();
        let codes = tokio::time::timeout(Duration::from_secs(20), refusal_codes(&server, false))
            .await
            .expect("the profile timeout ends both inspections");
        assert_eq!(codes, ["vault.assets_read_failed", "vault.wasm_pin_failed"]);
    }

    /// Under a policy that allows, both tools refuse an upgradable vault that
    /// `FROM` does not manage, before the audit pre-flight. An override passes
    /// the refusal and reaches the pre-flight.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn both_vault_tools_refuse_an_upgradable_vault_without_override() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let upgradable = Some(("Upgradable", stellar_xdr::ScVal::Bool(true)));
        let rpc = gate_rpc(&[], upgradable).serve().await;
        let server = WalletServer::new(gate_profile(&fixture, &rpc)).unwrap();
        for (override_upgradable, code) in [
            (false, "vault.upgradable_refused"),
            (true, "audit.chain_key_unavailable"),
        ] {
            assert_eq!(refusal_codes(&server, override_upgradable).await, [code; 2]);
        }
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
    /// withdrawal before any read, the deposit after the inspection.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn both_vault_tools_refuse_require_approval() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let rpc = gate_rpc(&[], None).serve().await;
        let mut server = WalletServer::new(gate_profile(&fixture, &rpc)).unwrap();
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
        // The pin on both endpoints, then one read of the instance.
        assert_eq!(rpc.received_requests().await.unwrap().len(), 3);
    }

    /// What the wallet decides alone is refused by both tools before the policy
    /// gate, which would answer `policy.approval_required_unsupported`, and
    /// before the first request.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn both_vault_tools_refuse_before_the_gate_and_the_first_request() {
        const WITNESS: &str = "smart_account.ledger_witness_unavailable";
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let rpc = gate_rpc(&[], None).serve().await;
        let mut profile = fixture.profile.clone();
        profile.rpc_url = rpc.uri();
        profile.secondary_rpc_url = None;
        let mut server = WalletServer::new(profile).unwrap();
        server.policy_engine = std::sync::Arc::new(RequireApprovalEngine);
        let other_host = stellar_agent_test_support::second_loopback_host(&rpc.uri());
        let mainnet_host = format!("{other_host}/pubnet");
        for (chain_id, amount, floor, secondary, code) in [
            (
                "stellar:testnet",
                "0",
                "0",
                Some(&other_host),
                Some("vault.invalid_args"),
            ),
            (
                "stellar:testnet",
                "-1",
                "0",
                Some(&other_host),
                Some("vault.invalid_args"),
            ),
            (
                "stellar:testnet",
                "1",
                "-1",
                Some(&other_host),
                Some("vault.invalid_args"),
            ),
            ("stellar:testnet", "1", "0", None, Some(WITNESS)),
            ("stellar:testnet", "1", "0", Some(&rpc.uri()), Some(WITNESS)),
            (
                "stellar:testnet",
                "1",
                "0",
                Some(&mainnet_host),
                Some("network.mainnet_write_forbidden"),
            ),
            ("stellar:mainnet", "1", "0", Some(&other_host), None),
        ] {
            let deposit = json!({
                "chain_id": chain_id, "vault_address": VAULT, "from_address": FROM,
                "amounts_desired": [amount], "amounts_min": [floor], "secondary_rpc_url": secondary,
            });
            let withdraw = json!({
                "chain_id": chain_id, "vault_address": VAULT, "from_address": FROM,
                "withdraw_shares": amount, "min_amounts_out": [floor], "secondary_rpc_url": secondary,
            });
            for result in [
                server
                    .call_stellar_defindex_vault_deposit(serde_json::from_value(deposit).unwrap())
                    .await,
                server
                    .call_stellar_defindex_vault_withdraw(serde_json::from_value(withdraw).unwrap())
                    .await,
            ] {
                match code {
                    Some(code) => {
                        assert_eq!(assert_business_envelope(&result.unwrap()).0, code);
                    }
                    None => {
                        let error = result.unwrap_err();
                        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                        assert!(
                            error.message.starts_with("chain_id mismatch: "),
                            "{error:?}"
                        );
                    }
                }
            }
            assert!(
                rpc.received_requests().await.unwrap().is_empty(),
                "{code:?}"
            );
        }
    }

    /// The policy gate's answer for a withdrawal the Noop engine allows.
    async fn allowed(server: &WalletServer) -> (DispatchOutcome, ValueEffects) {
        let Ok(gate) = server
            .vault_policy_gate(&withdrawal(vec![0]), "stellar:testnet", &[])
            .await
        else {
            panic!("the Noop engine allows the withdrawal");
        };
        gate
    }

    /// Calls the shared submit tail for that withdrawal.
    async fn submit(
        server: &WalletServer,
        (outcome, effects): (DispatchOutcome, ValueEffects),
    ) -> CallToolResult {
        let primary = StellarRpcClient::new("http://127.0.0.1:1").unwrap();
        let pin = vault_contract_pin(VAULT, "stellar:testnet");
        server
            .submit_vault(
                &withdrawal(vec![0]),
                "stellar:testnet",
                context(&pin, &primary),
                &VaultInspection {
                    is_upgradable: false,
                    roles: stellar_agent_defindex::roles::read_vault_roles(
                        &stellar_xdr::ScMap::default(),
                    )
                    .unwrap(),
                    management_mode: VaultManagementMode::SelfManaged,
                    assets: Vec::new(),
                },
                outcome,
                effects,
            )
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
