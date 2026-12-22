//! `stellar-agent vault` subcommand: DeFindex vault deposit and withdraw.
//!
//! # What this command does
//!
//! Submits a deposit or withdraw operation to a DeFindex vault through the
//! wallet's smart-account.  Enforces the ordered trust gate: vault WASM-hash
//! pin, role disclosure, upgradable-flag check.
//!
//! # Order of the checks
//!
//! 1. `inspect_vault`: the two-RPC pin check against the pinned DeFindex vault
//!    WASM hash, then one read of the upgradable flag, the roles and the assets.
//! 2. The operator policy, sized from the inspected assets.
//! 3. `VaultInspection::refuse_upgradable`: refuse an upgradable vault.
//!
//! Only after these steps pass, the `vault` verb is dispatched via
//! `dispatch_gate` and `DefindexVaultAdapter::submit` is called, which reads the
//! vault again before it signs.
//!
//! # Upgradable posture
//!
//! Default: refuse `upgradable:true` vaults.  Use `--override-upgradable` to
//! proceed; the submission logs one `vault.upgradable_override` warning.
//!
//! # min_out requirement
//!
//! `--amounts-min` (deposit) and `--min-amounts-out` (withdraw) are REQUIRED
//! arguments.  Absent = structural pre-sign refuse.
//!
//! # Operator policy evaluation
//!
//! Mirrors the MCP `dispatch_gate_with_value` policy path: loads the
//! operator-signed `PolicyEngineV1` (if `policy.engine = "v1"`) or
//! `NoopPolicyEngine` (if `"noop"`), then evaluates value-carrying via
//! `evaluate_with_value` with the legs of `VaultCall::value_legs`, the SAME
//! ones the MCP twins use.  Fail-closed: a configured-but-unbuildable policy
//! refuses the value-moving vault op.
//!
//! # Audit pre-flight (fail-closed)
//!
//! Before the signer is loaded or the deposit/withdraw is submitted, both
//! actions require the profile's audit chain-root HMAC key to be acquirable
//! via [`crate::commands::value_audit::require_value_audit_writer`], refusing
//! with `audit.chain_key_unavailable` if not. `vault` always loads a
//! persisted `<name>.toml` profile (no zero-config synthesis), so the
//! pre-flight fails closed unconditionally, unlike `pay` / `claim` /
//! `accounts create`. The acquired writer is reused (not re-acquired) for
//! `DefiAdapterCtx::audit_writer`.
//!
//! # Output
//!
//! JSON by default.  Returns `0` on success, `1` on error.

use clap::{Args, Subcommand};
use serde_json::json;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::policy::v1::{ValueClass, ValueEffects};
use stellar_agent_core::profile::loader as profile_loader;
use stellar_agent_core::profile::schema::Profile;

use stellar_agent_defi::adapter::{DefiAdapter, DefiAdapterCtx};
use stellar_agent_defi::dispatch::{GateOutcome, dispatch_gate};
use stellar_agent_defindex::{
    abi::{VaultCall, VaultDepositArgs, VaultWithdrawArgs},
    adapter::{DefindexVaultAdapter, refuse_request},
    inspection::{VaultInspectionError, inspect_vault},
    pins::vault_contract_pin,
};
use stellar_agent_network::{
    StellarRpcClient, enrolled_keyring_signer, init_platform_keyring_store,
};

use crate::commands::policy_engine::{
    build_v1_policy_engine, evaluate_value_moving_policy_with_value,
};
use crate::common::network::{EndpointFlags, EndpointUrlFlag, network_context_for_command};
use crate::common::profile_access::{injected_profile_load, reconcile_loaded_profile};
use crate::common::render::render_json;
use crate::common::resolve_profile_name;

// ─────────────────────────────────────────────────────────────────────────────
// Argument types
// ─────────────────────────────────────────────────────────────────────────────

/// Top-level arguments for the `stellar-agent vault` subcommand.
#[derive(Debug, Args)]
pub(crate) struct VaultArgs {
    /// Sub-action: deposit or withdraw.
    #[command(subcommand)]
    action: VaultAction,
}

/// Sub-actions under `stellar-agent vault`.
#[derive(Debug, Subcommand)]
enum VaultAction {
    /// Deposit assets into a DeFindex vault.
    Deposit(VaultDepositCliArgs),
    /// Withdraw assets from a DeFindex vault by redeeming shares.
    Withdraw(VaultWithdrawCliArgs),
}

/// Arguments for `stellar-agent vault deposit`.
#[derive(Debug, Args)]
struct VaultDepositCliArgs {
    /// Profile name to load (default: `STELLAR_AGENT_PROFILE` env var, then `"default"`).
    #[arg(long = "profile", value_name = "NAME")]
    profile: Option<String>,

    /// The DeFindex vault contract address (C-strkey).
    #[arg(long)]
    vault: String,

    /// The wallet smart-account address submitting the deposit (C-strkey).
    #[arg(long)]
    from: String,

    /// Desired deposit amounts per asset in declaration order (i128, one per
    /// asset). None is negative, and one is positive.  Pass multiple values: `--amounts-desired 100 200`.
    #[arg(long, num_args = 1..)]
    amounts_desired: Vec<i128>,

    /// Minimum accepted amounts per asset (i128, same length as
    /// `amounts_desired`).  Absence = structural pre-sign refuse.  Zero floor =
    /// no slippage protection.
    #[arg(long, num_args = 1..)]
    amounts_min: Vec<i128>,

    /// Auto-invest immediately after deposit.
    #[arg(long, default_value_t = false)]
    invest: bool,

    /// Override the upgradable-vault refusal.
    ///
    /// When set, the operation proceeds on an `upgradable:true` vault; the
    /// submission logs one `vault.upgradable_override` warning.
    #[arg(long, default_value_t = false)]
    override_upgradable: bool,

    /// The secondary endpoint comes from the profile when absent.
    /// This flag overrides the profile endpoint.
    /// URL credentials are refused.
    #[arg(long, value_parser = EndpointUrlFlag)]
    secondary_rpc_url: Option<String>,
}

/// Arguments for `stellar-agent vault withdraw`.
#[derive(Debug, Args)]
struct VaultWithdrawCliArgs {
    /// Profile name to load (default: `STELLAR_AGENT_PROFILE` env var, then `"default"`).
    #[arg(long = "profile", value_name = "NAME")]
    profile: Option<String>,

    /// The DeFindex vault contract address (C-strkey).
    #[arg(long)]
    vault: String,

    /// The wallet smart-account address submitting the withdrawal (C-strkey).
    #[arg(long)]
    from: String,

    /// Number of vault shares to redeem (i128 raw on-chain value).
    #[arg(long)]
    shares: i128,

    /// Minimum amounts to receive per asset (i128, one per asset).
    /// Absence = structural pre-sign refuse.
    #[arg(long, num_args = 1..)]
    min_amounts_out: Vec<i128>,

    /// Override the upgradable-vault refusal.
    #[arg(long, default_value_t = false)]
    override_upgradable: bool,

    /// The secondary endpoint comes from the profile when absent.
    /// This flag overrides the profile endpoint.
    /// URL credentials are refused.
    #[arg(long, value_parser = EndpointUrlFlag)]
    secondary_rpc_url: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Run
// ─────────────────────────────────────────────────────────────────────────────

/// Dispatches the `vault` subcommand.
///
/// Returns `0` on success, `1` on error.
pub(crate) async fn run(args: &VaultArgs) -> i32 {
    match &args.action {
        VaultAction::Deposit(deposit_args) => {
            run_deposit_with_dependencies(
                deposit_args,
                injected_profile_load,
                init_platform_keyring_store,
            )
            .await
        }
        VaultAction::Withdraw(withdraw_args) => {
            run_withdraw_with_dependencies(
                withdraw_args,
                injected_profile_load,
                init_platform_keyring_store,
            )
            .await
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Deposit and withdraw paths
// ─────────────────────────────────────────────────────────────────────────────

/// Runs `vault deposit` with the profile loader and the platform-keyring
/// initialiser injected.
///
/// [`run`] supplies the real profile loader and
/// [`init_platform_keyring_store`]. Tests substitute an in-memory
/// profile and a spy initialiser to assert the keyring store is registered
/// before signer resolution without touching the OS keychain.
async fn run_deposit_with_dependencies<LoadProfile, InitKeyring>(
    args: &VaultDepositCliArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, profile_loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let flags = VaultFlags {
        profile: args.profile.as_deref(),
        secondary_rpc_url: args.secondary_rpc_url.as_deref(),
    };
    let operation = VaultDepositArgs {
        vault_address: args.vault.clone(),
        amounts_desired: args.amounts_desired.clone(),
        amounts_min: args.amounts_min.clone(),
        from_address: args.from.clone(),
        invest: args.invest,
        override_upgradable: args.override_upgradable,
    };
    run_operation_with_dependencies(&flags, &operation, load_profile, init_keyring).await
}

/// Runs `vault withdraw` with the profile loader and the platform-keyring
/// initialiser injected.
///
/// [`run`] supplies the real profile loader and
/// [`init_platform_keyring_store`]. Tests substitute an in-memory
/// profile and a spy initialiser to assert the keyring store is registered
/// before signer resolution without touching the OS keychain.
async fn run_withdraw_with_dependencies<LoadProfile, InitKeyring>(
    args: &VaultWithdrawCliArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, profile_loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let flags = VaultFlags {
        profile: args.profile.as_deref(),
        secondary_rpc_url: args.secondary_rpc_url.as_deref(),
    };
    let operation = VaultWithdrawArgs {
        vault_address: args.vault.clone(),
        withdraw_shares: args.shares,
        min_amounts_out: args.min_amounts_out.clone(),
        from_address: args.from.clone(),
        override_upgradable: args.override_upgradable,
    };
    run_operation_with_dependencies(&flags, &operation, load_profile, init_keyring).await
}

/// The flags `vault deposit` and `vault withdraw` share outside their call.
struct VaultFlags<'a> {
    profile: Option<&'a str>,
    secondary_rpc_url: Option<&'a str>,
}

/// The pipeline of `vault deposit` and `vault withdraw`, with the profile
/// loader and the platform-keyring initializer injected.
async fn run_operation_with_dependencies<Call, LoadProfile, InitKeyring>(
    args: &VaultFlags<'_>,
    call: &Call,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    Call: VaultCall,
    LoadProfile: Fn(&str) -> Result<Profile, profile_loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    // ── Resolve the profile name ──────────────────────────────────────────────
    // `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
    let resolved = resolve_profile_name(args.profile);
    let profile_name = resolved.name.clone();

    // ── Load profile ──────────────────────────────────────────────────────────
    // Reconciliation runs here, after either the production loader or an
    // injected test loader returns.
    let profile = match reconcile_loaded_profile(load_profile(&profile_name), &resolved) {
        Ok(p) => p,
        Err(e) => {
            render_json(&Envelope::<()>::err_raw(e.code(), e.message()));
            return 1;
        }
    };

    // ── Write admission ───────────────────────────────────────────────────────
    // Standard testnet only. Before the flags, the keyring store, the signer,
    // and any RPC request.
    if let Err(e) =
        crate::common::profile_access::ensure_cli_write_supported(&profile, &profile_name)
    {
        render_json(&Envelope::<()>::err(&e));
        return 1;
    }

    // ── Network context ───────────────────────────────────────────────────────
    // Built from the loaded profile before the keyring store is registered, so
    // a refused endpoint input never initialises it.
    let context = match network_context_for_command(
        &profile,
        &profile_name,
        EndpointFlags {
            network: None,
            rpc_url: None,
            secondary_rpc_url: args.secondary_rpc_url,
        },
    ) {
        Ok(context) => context,
        Err(e) => {
            render_json(&Envelope::<()>::err(&e));
            return 1;
        }
    };

    let rpc_url = context.rpc_url.as_str();
    let network_passphrase = context.network_passphrase();
    let chain_id = context.chain_id.caip2_str();

    // ── Structural validation ─────────────────────────────────────────────────
    if let Err(e) = call.validate_structure() {
        render_json(&Envelope::<()>::err_raw(
            "vault.invalid_args",
            format!("{e}"),
        ));
        return 1;
    }

    // ── Build RPCs ────────────────────────────────────────────────────────────
    let primary_rpc = match StellarRpcClient::new(rpc_url) {
        Ok(r) => r,
        Err(e) => {
            render_json(&Envelope::<()>::err_raw("rpc.init_failed", format!("{e}")));
            return 1;
        }
    };
    let secondary_rpc: Option<StellarRpcClient> = match context
        .secondary_rpc_url
        .as_deref()
        .map(StellarRpcClient::new)
        .transpose()
    {
        Ok(s) => s,
        Err(e) => {
            render_json(&Envelope::<()>::err_raw(
                "rpc.secondary_init_failed",
                format!("{e}"),
            ));
            return 1;
        }
    };

    // ── Adapter context, for the inspection and the submission ────────────────
    let vault_pin = vault_contract_pin(call.vault_address(), chain_id);
    let mut ctx = DefiAdapterCtx::new_with_submit_ctx(
        &vault_pin,
        &primary_rpc,
        None,
        Some(network_passphrase),
        Some(chain_id),
        secondary_rpc.as_ref(),
        Some(profile.submit_timeout()),
    );

    // ── Refusals the wallet decides alone, before any request ─────────────────
    if let Err(e) = refuse_request(call.source_address(), &ctx) {
        return crate::commands::submission_record::render_defi_submit_error(
            &e,
            "vault",
            "vault.submit_failed",
        );
    }

    // ── Initialise platform keyring store ─────────────────────────────────────
    // The reconciliation pass, the policy engine, the audit pre-flight and the
    // signer require the process-global default store. A refused input never
    // registers it.
    if let Err(e) = init_keyring() {
        render_json(&Envelope::<()>::err(&e));
        return 1;
    }

    // ── Inspection: code hash, then flag, roles, assets and their count ───────
    let inspection = match inspect_vault(call, &ctx).await {
        Ok(inspection) => inspection,
        Err(e) => {
            let (code, message) = match e {
                VaultInspectionError::Pin(e) => (
                    "vault.wasm_pin_failed",
                    format!("vault WASM hash mismatch: {e}"),
                ),
                VaultInspectionError::UpgradableFlag(e) => (
                    "vault.upgradable_read_failed",
                    format!("could not read upgradable flag: {e}"),
                ),
                VaultInspectionError::Roles(e) => (
                    "vault.roles_read_failed",
                    format!("could not read vault roles: {e}"),
                ),
                VaultInspectionError::Assets(e) => (
                    "vault.assets_read_failed",
                    format!("could not read vault assets: {e}"),
                ),
                VaultInspectionError::AssetCount(e) => {
                    ("vault.asset_count_mismatch", e.to_string())
                }
            };
            render_json(&Envelope::<()>::err_raw(code, message));
            return 1;
        }
    };

    // Run the bounded reconciliation pass before the gate below counts the
    // spending-window reservations: it expires the accounting holds past
    // their horizon and records the outcomes it observes, while an unexpired
    // reservation keeps its exposure.
    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(v) => v,
        Err(e) => {
            render_json(&Envelope::<()>::err_raw(
                "wallet.clock_error",
                e.to_string(),
            ));
            return 1;
        }
    };
    crate::commands::submission_record::reconcile_open_reservations(
        &profile,
        &profile_name,
        crate::common::profile_access::ProfileOrigin::Persisted,
        &primary_rpc,
        crate::commands::submission_record::settlement_oracle(&profile).as_ref(),
        now_ms,
        None,
    )
    .await;

    // ── Operator policy evaluation (value-carrying; mirrors the MCP
    // vault deposit and withdraw twins' `dispatch_gate_with_value`
    // mechanism) ──────────────────────────────────────────────────────────
    // The legs of a deposit come from the SAME inspected assets whose count matched
    // the amounts above, and all legs from the SAME `call` the adapter submits
    // (single-decode invariant).
    crate::commands::submission_record::observe_intents(&profile, &profile_name).await;
    let policy_engine =
        match build_v1_policy_engine("vault", &profile.policy.engine, &profile, &profile_name) {
            Ok(pe) => pe,
            Err(msg) => {
                render_json(&Envelope::<()>::err_raw(msg.code(), msg.to_string()));
                return 1;
            }
        };
    // The SAME effects the gate is about to size, kept for the submission
    // record (single-derivation invariant).
    let effects = ValueEffects::new(call.value_legs(&inspection.assets));
    let policy_args = json!({
        "vault_address": call.vault_address(),
        "from_address": call.source_address(),
    });
    if let Err(envelope) = evaluate_value_moving_policy_with_value(
        policy_engine.as_ref(),
        &profile,
        Call::TOOL,
        chain_id,
        &policy_args,
        ValueClass::Value(effects.clone()),
        Call::VERB,
    ) {
        render_json(&envelope);
        return 1;
    }

    // ── Mode-aware upgradable evaluation ──────────────────────────────────────
    if let Err(reason) = inspection.refuse_upgradable(call) {
        render_json(&Envelope::<()>::err_raw(
            "vault.upgradable_refused",
            reason.to_string(),
        ));
        return 1;
    }

    // ── DeFi dispatch gate (capability-witness seam) ──────────────────────────
    let witness = match dispatch_gate("vault", call.vault_address()) {
        Ok(GateOutcome::Allow(w)) => w,
        Err(e) => {
            render_json(&Envelope::<()>::err_raw("vault.gate_error", format!("{e}")));
            return 1;
        }
    };

    // ── Audit pre-flight (fail-closed) ────────────────────────────────────────
    // Proves the profile's audit chain-root key is acquirable BEFORE the
    // signer is loaded (below) or the operation is submitted. Reused (not
    // re-acquired) for `DefiAdapterCtx::audit_writer`.
    let audit_writer =
        match crate::commands::value_audit::require_value_audit_writer(&profile, &profile_name) {
            Ok(w) => w,
            Err(e) => {
                render_json(&Envelope::<()>::err(&e));
                return 1;
            }
        };

    // ── Load signer ───────────────────────────────────────────────────────────
    let signer_entry_ref = &profile.mcp_signer_default;
    let expected_g = signer_entry_ref.account.as_str();
    let signer_handle =
        match enrolled_keyring_signer(&profile_name, &profile, expected_g, None).await {
            Ok(s) => s,
            Err(e) => {
                render_json(&Envelope::<()>::err(&e));
                return 1;
            }
        };

    ctx.signer = Some(&signer_handle);
    // Thread the pre-flight-acquired audit writer into the context. With a
    // recorder attached, the adapter emits no `ValueActionSubmitted` row on
    // success. Failure paths emit `SaRawInvocation` when an audit writer is
    // available. The audit pre-flight fails closed.
    ctx.audit_writer = Some(std::sync::Arc::clone(&audit_writer));

    // Record the submission before the bytes leave: the receipt, the pending
    // audit row and the spending-window reservation. A reported success
    // updates the receipt and keeps the exposure open through its accounting
    // horizon or, without a time bound, until an operator clears it. The
    // pending audit row stays open.
    let recorder = match crate::commands::submission_record::build_recorder(
        crate::commands::submission_record::SubmitRecord {
            unvalued: None,
            policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
            profile: &profile,
            profile_name: profile_name.clone(),
            verb: Call::VERB,
            tool: Call::TOOL,
            chain_id,
            effects: Some(&effects),
            audit: Some(std::sync::Arc::clone(&audit_writer)),
            now_ms,
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            render_json(&crate::commands::submission_record::error_envelope(
                &e, "", "vault",
            ));
            return 1;
        }
    };
    ctx.submission_recorder = Some(&recorder);

    // ── Delegate to DefindexVaultAdapter::submit ──────────────────────────────
    let adapter = DefindexVaultAdapter::new(&inspection.assets);
    let submit_result = adapter
        .submit(call as &(dyn std::any::Any + Send + Sync), &ctx, witness)
        .await;

    match submit_result {
        Ok(()) => {
            render_json(&Envelope::ok(json!({
                "status": "submitted",
                "action": Call::ACTION,
                "vault_address_redacted": stellar_agent_core::observability::redact_strkey_first5_last5(call.vault_address()),
                "from_address_redacted": stellar_agent_core::observability::redact_strkey_first5_last5(call.source_address()),
                "preview": call.preview(chain_id, &inspection).summary(),
                "roles": inspection.roles.disclosure_summary(),
                "management_mode": format!("{:?}", inspection.management_mode),
                "upgradable": inspection.is_upgradable,
            })));
            0
        }
        Err(e) => crate::commands::submission_record::render_defi_submit_error(
            &e,
            "vault",
            "vault.submit_failed",
        ),
    }
}

impl VaultArgs {
    /// The profile name this invocation operates on, as the selected subcommand
    /// resolves it.
    ///
    /// `None` means the subcommand supplied no name, so
    /// [`resolve_profile_name`] falls through
    /// to `STELLAR_AGENT_PROFILE` and then `"default"`, the same fall-through the
    /// subcommand itself performs. The startup advisory consumes this so it scans
    /// the audit log of the profile the command uses.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.action {
            VaultAction::Deposit(a) => a.profile.as_deref(),
            VaultAction::Withdraw(a) => a.profile.as_deref(),
        }
    }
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
        reason = "test-only assertions"
    )]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use stellar_agent_core::error::AuthError;
    use stellar_agent_core::profile::schema::PolicyEngineKind;

    use super::*;
    use clap::Parser as _;
    use stellar_agent_defindex::pins::DEFINDEX_VAULT_WASM_HASH;
    use stellar_agent_test_support::echo_id_responder::KeyedLedgerEntriesResponder;
    use stellar_agent_test_support::second_loopback_host;
    use stellar_agent_test_support::xdr_fixtures::{
        contract_instance_responder, defindex_vault_storage,
    };
    use wiremock::MockServer;

    fn test_profile() -> Profile {
        Profile::builder_testnet_named(
            "keyring-order-test",
            "stellar-agent-signer",
            "keyring-order-test",
            "stellar-agent-nonce",
            "keyring-order-test",
        )
        .build()
    }

    // ── entry refusals ahead of the keyring and the endpoint ─────────────────

    const VAULT_C: &str = "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN";
    const FROM_C: &str = "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD";

    fn deposit_args(profile: &str) -> VaultDepositCliArgs {
        VaultDepositCliArgs {
            profile: Some(profile.to_owned()),
            vault: VAULT_C.to_owned(),
            from: FROM_C.to_owned(),
            amounts_desired: vec![1],
            amounts_min: vec![0],
            invest: false,
            override_upgradable: false,
            secondary_rpc_url: None,
        }
    }

    fn withdraw_args(profile: &str) -> VaultWithdrawCliArgs {
        VaultWithdrawCliArgs {
            profile: Some(profile.to_owned()),
            vault: VAULT_C.to_owned(),
            from: FROM_C.to_owned(),
            shares: 1,
            min_amounts_out: vec![0],
            override_upgradable: false,
            secondary_rpc_url: None,
        }
    }

    /// A mainnet profile is refused with exit 1 before the endpoint flag, which
    /// mainnet refuses, before the keyring initialiser, which panics if called,
    /// and before any request reaches the profile's endpoint.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_deposit_refuses_mainnet_before_keyring_and_any_request() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        crate::common::render::take_rendered_for_test();
        let rpc = wiremock::MockServer::start().await;
        let mut args = deposit_args("vault-mainnet");
        args.secondary_rpc_url = Some(rpc.uri());
        let code = run_deposit_with_dependencies(
            &args,
            |name| {
                Ok(
                    Profile::builder_mainnet_named(name, rpc.uri(), "s", "default", "n", "a")
                        .build(),
                )
            },
            || panic!("a mainnet profile must not initialise the keyring"),
        )
        .await;
        assert_eq!(code, 1, "a mainnet deposit must exit with code 1");
        assert!(
            rpc.received_requests().await.unwrap().is_empty(),
            "a mainnet deposit must send no request"
        );
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        assert_eq!(
            rendered[0]["error"]["code"],
            "network.mainnet_write_forbidden"
        );
    }

    /// The withdraw twin of the deposit refusal test.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_withdraw_refuses_mainnet_before_keyring_and_any_request() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        crate::common::render::take_rendered_for_test();
        let rpc = wiremock::MockServer::start().await;
        let code = run_withdraw_with_dependencies(
            &withdraw_args("vault-mainnet"),
            |name| {
                Ok(
                    Profile::builder_mainnet_named(name, rpc.uri(), "s", "default", "n", "a")
                        .build(),
                )
            },
            || panic!("a mainnet profile must not initialise the keyring"),
        )
        .await;
        assert_eq!(code, 1, "a mainnet withdrawal must exit with code 1");
        assert!(
            rpc.received_requests().await.unwrap().is_empty(),
            "a mainnet withdrawal must send no request"
        );
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        assert_eq!(
            rendered[0]["error"]["code"],
            "network.mainnet_write_forbidden"
        );
    }

    /// A loaded protected profile refuses before the keyring initialiser and
    /// any request, although the stored file reads standard by then.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_keeps_loaded_protection_over_a_downgraded_file() {
        let mut fixture =
            crate::common::selection_fixture::TestnetFixture::new("vault-downgraded", true).await;
        let loaded = fixture.profile.clone();
        fixture.set_protected(false);
        let load = |_: &str| Ok(loaded.clone());
        let keyring = || panic!("a refused call must not initialise the keyring");
        for withdrawing in [false, true] {
            let code = if withdrawing {
                run_withdraw_with_dependencies(&withdraw_args(&fixture.name), load, keyring).await
            } else {
                run_deposit_with_dependencies(&deposit_args(&fixture.name), load, keyring).await
            };
            let envelope = crate::test_rpc::last_rendered();
            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "profile.protected_writes_unavailable",
                "{envelope}"
            );
        }
        assert_eq!(fixture.requests().await, Vec::<String>::new());
    }

    /// The texts that refuse the amounts of a deposit and the shares of a withdrawal.
    const NOT_POSITIVE: [&str; 2] = [
        "deposit: amounts_desired must hold a positive amount and no negative one",
        "withdraw: withdraw_shares must be positive",
    ];

    /// What the wallet decides alone is refused, for either operation, before the
    /// keyring initialiser and the first request. Each case names the code and the text
    /// of the deposit and of the withdrawal.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_refusal_the_wallet_decides_alone_sends_no_request() {
        const WITNESS: &str = "smart_account.ledger_witness_unavailable";
        const ARGS: &str = "vault.invalid_args";
        const FLOOR: &str = "the minimum amounts must not be negative";
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let rpc = MockServer::start().await;
        let other_host = Some(second_loopback_host(&rpc.uri()));
        let mainnet_host = other_host.as_ref().map(|host| format!("{host}/pubnet"));
        for (from, amount, floor, secondary, code, texts) in [
            (
                "invalid",
                1,
                0,
                &other_host,
                "vault.submit_failed",
                ["invalid address"; 2],
            ),
            (FROM_C, 0, 0, &other_host, ARGS, NOT_POSITIVE),
            (FROM_C, -1, 0, &other_host, ARGS, NOT_POSITIVE),
            (FROM_C, 1, -1, &other_host, ARGS, [FLOOR; 2]),
            (
                FROM_C,
                1,
                0,
                &None,
                WITNESS,
                ["no secondary RPC endpoint is configured"; 2],
            ),
            (
                FROM_C,
                1,
                0,
                &Some(rpc.uri()),
                WITNESS,
                ["on a host other than the primary's"; 2],
            ),
            (
                FROM_C,
                1,
                0,
                &mainnet_host,
                "network.mainnet_write_forbidden",
                ["structurally refused"; 2],
            ),
        ] {
            let load = |name: &str| {
                Ok(
                    Profile::builder_testnet_named(name, "s", "default", "n", "a")
                        .rpc_url(rpc.uri())
                        .build(),
                )
            };
            let deposit = VaultDepositCliArgs {
                from: from.to_owned(),
                amounts_desired: vec![amount],
                amounts_min: vec![floor],
                secondary_rpc_url: secondary.clone(),
                ..deposit_args("vault-early")
            };
            let withdraw = VaultWithdrawCliArgs {
                from: from.to_owned(),
                shares: amount,
                min_amounts_out: vec![floor],
                secondary_rpc_url: secondary.clone(),
                ..withdraw_args("vault-early")
            };
            let keyring = || panic!("a refused input must not initialise the keyring");
            for (withdrawing, text) in [false, true].into_iter().zip(texts) {
                let exit = if withdrawing {
                    run_withdraw_with_dependencies(&withdraw, load, keyring).await
                } else {
                    run_deposit_with_dependencies(&deposit, load, keyring).await
                };
                let envelope = crate::test_rpc::last_rendered();
                assert_eq!(exit, 1, "{envelope}");
                assert_eq!(envelope["error"]["code"], code, "{envelope}");
                let message = envelope["error"]["message"].as_str().unwrap();
                assert!(message.contains(text), "{message}");
                assert!(rpc.received_requests().await.unwrap().is_empty(), "{code}");
            }
        }
    }

    /// A negative amount never passes the command line: as a separate word the
    /// parser reads it as an unknown flag, and joined to its flag the operation
    /// refuses it.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_negative_amount_is_refused_from_the_command_line() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let load = |_: &str| Ok(test_profile());
        let keyring = || panic!("a refused input must not initialise the keyring");
        for ((operation, amount, floor), text) in [
            ("deposit", "--amounts-desired", "--amounts-min"),
            ("withdraw", "--shares", "--min-amounts-out"),
        ]
        .into_iter()
        .zip(NOT_POSITIVE)
        {
            let joined = format!("{amount}=-1");
            let parse = |amount: &[&str]| {
                let shared = ["stellar-agent", "vault", operation, "--vault", VAULT_C];
                let rest = [
                    "--profile",
                    "keyring-order-test",
                    "--from",
                    FROM_C,
                    floor,
                    "0",
                ];
                crate::Cli::try_parse_from(shared.iter().chain(&rest).chain(amount))
            };
            let exit = crate::report_parse_error(&parse(&[amount, "-1"]).unwrap_err());
            let envelope = crate::test_rpc::last_rendered();
            assert_eq!(exit, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "validation.usage_error",
                "{envelope}"
            );

            let crate::Commands::Vault(parsed) = parse(&[&joined]).unwrap().command else {
                panic!("the vault command is parsed")
            };
            let exit = match &parsed.action {
                VaultAction::Deposit(args) => {
                    run_deposit_with_dependencies(args, load, keyring).await
                }
                VaultAction::Withdraw(args) => {
                    run_withdraw_with_dependencies(args, load, keyring).await
                }
            };
            let envelope = crate::test_rpc::last_rendered();
            assert_eq!(exit, 1, "{envelope}");
            assert_eq!(envelope["error"]["code"], "vault.invalid_args");
            assert_eq!(envelope["error"]["message"], text);
        }
    }

    // ── keyring store initialisation ordering (deposit) ───────────────────────

    #[tokio::test]
    #[serial_test::serial]
    async fn run_deposit_initialises_keyring_store_before_signer_resolution() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        // The keyring initialiser must be invoked on the deposit path, after
        // the profile load and before the signer is resolved from the keyring.
        // Injected dependencies refuse initialization before signer resolution.
        // The marked home isolates state lookups before that refusal.
        let profile_loaded = Arc::new(AtomicBool::new(false));
        let init_invoked = Arc::new(AtomicBool::new(false));

        let loaded_writer = Arc::clone(&profile_loaded);
        let loaded_reader = Arc::clone(&profile_loaded);
        let init_writer = Arc::clone(&init_invoked);

        let args = VaultDepositCliArgs {
            secondary_rpc_url: Some("https://secondary.example.invalid".to_owned()),
            ..deposit_args("keyring-order-test")
        };

        let code = run_deposit_with_dependencies(
            &args,
            move |_name| {
                loaded_writer.store(true, Ordering::SeqCst);
                Ok(test_profile())
            },
            move || {
                assert!(
                    loaded_reader.load(Ordering::SeqCst),
                    "profile must be loaded before the keyring store is initialised"
                );
                init_writer.store(true, Ordering::SeqCst);
                Err(WalletError::Auth(AuthError::KeyringNotFound {
                    cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
                }))
            },
        )
        .await;

        assert!(
            init_invoked.load(Ordering::SeqCst),
            "deposit must initialise the keyring store before resolving the signer"
        );
        assert_eq!(
            code, 1,
            "deposit must surface the keyring init failure instead of reaching signer resolution"
        );
    }

    // ── keyring store initialisation ordering (withdraw) ──────────────────────

    #[tokio::test]
    #[serial_test::serial]
    async fn run_withdraw_initialises_keyring_store_before_signer_resolution() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile_loaded = Arc::new(AtomicBool::new(false));
        let init_invoked = Arc::new(AtomicBool::new(false));

        let loaded_writer = Arc::clone(&profile_loaded);
        let loaded_reader = Arc::clone(&profile_loaded);
        let init_writer = Arc::clone(&init_invoked);

        let args = VaultWithdrawCliArgs {
            secondary_rpc_url: Some("https://secondary.example.invalid".to_owned()),
            ..withdraw_args("keyring-order-test")
        };

        let code = run_withdraw_with_dependencies(
            &args,
            move |_name| {
                loaded_writer.store(true, Ordering::SeqCst);
                Ok(test_profile())
            },
            move || {
                assert!(
                    loaded_reader.load(Ordering::SeqCst),
                    "profile must be loaded before the keyring store is initialised"
                );
                init_writer.store(true, Ordering::SeqCst);
                Err(WalletError::Auth(AuthError::KeyringNotFound {
                    cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
                }))
            },
        )
        .await;

        assert!(
            init_invoked.load(Ordering::SeqCst),
            "withdraw must initialise the keyring store before resolving the signer"
        );
        assert_eq!(
            code, 1,
            "withdraw must surface the keyring init failure instead of reaching signer resolution"
        );
    }

    // ── Audit pre-flight (fail-closed) after the inspection ──────────────────
    //
    // The audit pre-flight runs after the inspection, so these helpers mock a
    // vault that passes it: the pinned WASM hash, `upgradable:false` and one
    // well-formed asset without strategies. Every role is absent, which is
    // harmless: `UpgradableEvalExt::evaluate` passes a vault that is not
    // upgradable before it consults the management mode.

    /// An endpoint that reports `vault` with the pinned code and one asset with
    /// `strategies`.
    fn vault_rpc(
        vault: &str,
        upgradable: bool,
        asset: &str,
        strategies: &[&str],
    ) -> KeyedLedgerEntriesResponder {
        let storage = defindex_vault_storage(Some(upgradable), &[(asset, strategies)]);
        contract_instance_responder(vault, DEFINDEX_VAULT_WASM_HASH, storage)
    }

    /// Proves the deposit audit pre-flight is still wired into
    /// `run_deposit_with_dependencies`'s production path AFTER the inspection. The
    /// run refuses there (`audit.chain_key_unavailable`) because the profile's
    /// audit chain-root key was never minted at its unique keyring coordinate.
    /// The request count separates a skipped inspection from a repeated read.
    #[tokio::test]
    #[serial_test::serial]
    async fn run_deposit_refuses_after_ordered_trust_gate_when_audit_key_unminted() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");

        let vault_c = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let asset_c = "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN";
        let server = vault_rpc(vault_c, false, asset_c, &[]).serve().await;
        let rpc_url = server.uri();

        let args = VaultDepositCliArgs {
            profile: Some("vault-deposit-audit-preflight-test".to_owned()),
            vault: vault_c.to_owned(),
            from: asset_c.to_owned(),
            amounts_desired: vec![1_000_000],
            amounts_min: vec![900_000],
            invest: false,
            override_upgradable: false,
            secondary_rpc_url: None,
        };

        let code = run_deposit_with_dependencies(
            &args,
            move |_name| {
                let mut profile = Profile::builder_testnet_named(
                    "vault-deposit-audit-preflight-test",
                    "stellar-agent-signer",
                    "vault-deposit-audit-preflight-test",
                    "stellar-agent-nonce",
                    "vault-deposit-audit-preflight-test",
                )
                .policy_engine(PolicyEngineKind::Noop)
                .build();
                profile.rpc_url = rpc_url.clone();
                profile.secondary_rpc_url = Some(second_loopback_host(&rpc_url));
                Ok(profile)
            },
            || Ok(()),
        )
        .await;

        assert_eq!(
            code, 1,
            "deposit must refuse when the audit chain-root key is unminted, even \
             after the inspection passes"
        );
        let requests = server
            .received_requests()
            .await
            .expect("request recording is enabled by default");
        assert_eq!(
            requests.len(),
            3,
            "the inspection must complete (WASM pin on both endpoints, then flag, \
             roles and assets in one getLedgerEntries call) BEFORE the audit pre-flight refuses; \
             a different count means the inspection was bypassed, \
             short-circuited, or read the instance more than once"
        );
    }

    /// The policy decides before the upgradable refusal: without a signed policy
    /// the V1 engine's answer stands, and under the Noop engine the vault's.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn the_policy_decides_before_the_upgradable_refusal() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let server = vault_rpc(VAULT_C, true, FROM_C, &[]).serve().await;
        let mut codes = Vec::new();
        for engine in [PolicyEngineKind::V1, PolicyEngineKind::Noop] {
            let code = run_deposit_with_dependencies(
                &deposit_args("vault-order"),
                |name| {
                    Ok(
                        Profile::builder_testnet_named(name, "s", "default", "n", "a")
                            .rpc_url(server.uri())
                            .secondary_rpc_url(Some(second_loopback_host(&server.uri())))
                            .policy_engine(engine)
                            .build(),
                    )
                },
                || Ok(()),
            )
            .await;
            assert_eq!(code, 1);
            let envelope = crate::test_rpc::last_rendered();
            codes.push(envelope["error"]["code"].as_str().unwrap().to_owned());
        }
        assert_eq!(
            codes,
            ["policy.engine_unavailable", "vault.upgradable_refused"]
        );
    }

    /// The profile's submit timeout ends an inspection whose endpoint falls
    /// silent after the pin, or before it answers for the vault's strategy.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn the_profile_timeout_bounds_the_inspection() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        for (answered, stage, expected) in [
            (2, "vault_instance", "vault.upgradable_read_failed"),
            (3, "vault_strategy", "vault.assets_read_failed"),
        ] {
            let server = vault_rpc(VAULT_C, false, FROM_C, &[FROM_C])
                .answering(answered, std::time::Duration::from_secs(30))
                .serve()
                .await;
            let args = deposit_args("vault-timeout");
            let run = run_deposit_with_dependencies(
                &args,
                |name| {
                    let mut profile =
                        Profile::builder_testnet_named(name, "s", "default", "n", "a")
                            .rpc_url(server.uri())
                            .secondary_rpc_url(Some(second_loopback_host(&server.uri())))
                            .build();
                    profile.submit_timeout_seconds = Some(1);
                    Ok(profile)
                },
                || Ok(()),
            );
            let code = tokio::time::timeout(std::time::Duration::from_secs(20), run)
                .await
                .expect("the profile timeout ends the inspection");
            let envelope = crate::test_rpc::last_rendered();
            assert_eq!(code, 1, "{envelope}");
            assert_eq!(envelope["error"]["code"], expected, "{envelope}");
            let message = envelope["error"]["message"].as_str().unwrap();
            assert!(message.contains("budget of 1s elapsed"), "{message}");
            assert!(message.contains(stage), "{message}");
        }
    }

    /// Withdraw counterpart of
    /// `run_deposit_refuses_after_ordered_trust_gate_when_audit_key_unminted`;
    /// see that test's doc comment for the full rationale. Proves
    /// `run_withdraw_with_dependencies` reaches the audit pre-flight call site
    /// of the pipeline it shares with deposit.
    #[tokio::test]
    #[serial_test::serial]
    async fn run_withdraw_refuses_after_ordered_trust_gate_when_audit_key_unminted() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");

        let vault_c = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let asset_c = "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN";
        let server = vault_rpc(vault_c, false, asset_c, &[]).serve().await;
        let rpc_url = server.uri();

        let args = VaultWithdrawCliArgs {
            profile: Some("vault-withdraw-audit-preflight-test".to_owned()),
            vault: vault_c.to_owned(),
            from: asset_c.to_owned(),
            shares: 1_000_000,
            min_amounts_out: vec![900_000],
            override_upgradable: false,
            secondary_rpc_url: None,
        };

        let code = run_withdraw_with_dependencies(
            &args,
            move |_name| {
                let mut profile = Profile::builder_testnet_named(
                    "vault-withdraw-audit-preflight-test",
                    "stellar-agent-signer",
                    "vault-withdraw-audit-preflight-test",
                    "stellar-agent-nonce",
                    "vault-withdraw-audit-preflight-test",
                )
                .policy_engine(PolicyEngineKind::Noop)
                .build();
                profile.rpc_url = rpc_url.clone();
                profile.secondary_rpc_url = Some(second_loopback_host(&rpc_url));
                Ok(profile)
            },
            || Ok(()),
        )
        .await;

        assert_eq!(
            code, 1,
            "withdraw must refuse when the audit chain-root key is unminted, even \
             after the inspection passes"
        );
        let requests = server
            .received_requests()
            .await
            .expect("request recording is enabled by default");
        assert_eq!(
            requests.len(),
            3,
            "the inspection must complete (WASM pin on both endpoints, then flag, \
             roles and assets in one getLedgerEntries call) BEFORE the audit pre-flight refuses; \
             a different count means the inspection was bypassed, \
             short-circuited, or read the instance more than once"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn early_observation_precedes_window_gate() {
        use crate::commands::submission_record::intent_gate_fixture::{IntentGateState, home};
        for withdraw in [false, true] {
            let (_home, _guard) = home();
            let vault = stellar_strkey::Contract([1; 32]).to_string().to_string();
            let asset = stellar_strkey::Contract([2; 32]).to_string().to_string();
            let primary = vault_rpc(&vault, false, &asset, &[]).serve().await;
            let name = "intent-vault";
            let mut profile =
                Profile::builder_testnet_named(name, "signer", "account", "nonce", name)
                    .rpc_url(primary.uri())
                    .secondary_rpc_url(Some(second_loopback_host(&primary.uri())))
                    .build();
            let state = IntentGateState::seed(name, &mut profile).await;
            for after in [false, false, true] {
                if after {
                    state.after_retention();
                }
                let before = state.bytes();
                crate::common::render::take_rendered_for_test();
                let code = if withdraw {
                    run_withdraw_with_dependencies(
                        &VaultWithdrawCliArgs {
                            profile: Some(name.into()),
                            vault: vault.clone(),
                            from: asset.clone(),
                            shares: 1_000_000,
                            min_amounts_out: vec![900_000],
                            override_upgradable: false,
                            secondary_rpc_url: None,
                        },
                        |_| Ok(profile.clone()),
                        || Ok(()),
                    )
                    .await
                } else {
                    run_deposit_with_dependencies(
                        &VaultDepositCliArgs {
                            profile: Some(name.into()),
                            vault: vault.clone(),
                            from: asset.clone(),
                            amounts_desired: vec![1_000_000],
                            amounts_min: vec![900_000],
                            invest: false,
                            override_upgradable: false,
                            secondary_rpc_url: None,
                        },
                        |_| Ok(profile.clone()),
                        || Ok(()),
                    )
                    .await
                };
                assert_eq!(code, 1);
                assert_eq!(
                    crate::test_rpc::last_rendered()["error"]["code"],
                    if after {
                        "audit.chain_key_unavailable"
                    } else {
                        "policy.deny.rate_limit_exceeded"
                    }
                );
                state.assert_closed(&profile, u32::from(!after)).await;
                if after {
                    assert_eq!(state.bytes(), before);
                }
            }
        }
    }
}
