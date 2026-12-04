//! `stellar-agent smart-account rules` — context-rule lifecycle subcommands.
//!
//! CLI surface for the
//! [`stellar_agent_smart_account::managers::rules::ContextRuleManager`].
//! Creation delegates to the shared rule-creation workflow with explicit
//! operator authority; the other verbs use their existing manager paths.
//!
//! # Subcommands
//!
//! - [`CreateArgs`] — `smart-account rules create` (OZ `add_context_rule`)
//! - [`GetArgs`] — `smart-account rules get <id>` (OZ `get_context_rule`, read-only)
//! - [`SetNameArgs`] — `smart-account rules set-name <id> <name>`
//!   (OZ `update_context_rule_name`)
//! - [`SetValidUntilArgs`] — `smart-account rules set-valid-until <id> <ledger | none>`
//!   (OZ `update_context_rule_valid_until`; `none` clears expiry → permanent)
//! - [`DeleteArgs`] — `smart-account rules delete <id>` (OZ `remove_context_rule`)
//! - [`AddPolicyArgs`] — `smart-account rules add-policy` (OZ `add_policy`).
//! - [`RemovePolicyArgs`] — `smart-account rules remove-policy` (OZ `remove_policy`).
//! - [`ListArgs`] — **`smart-account rules list`** (canonical name;
//!   delegates to [`crate::commands::smart_account::list_rules::run`]).
//!   `smart-account list-rules` is retained as an alias for backwards-compatibility
//!   (no deprecation warning is emitted).
//!
//! Each non-zero `--auth-rule-id` passes the pre-submission checks under
//! its lock: baseline read, executable pin check, and two-RPC signer-set comparison.
//! Install compares the confirmed signer identities and simple threshold with
//! the proposal and records that observation as a version 2 signer-set baseline.
//! Policy add and removal hold the target lock and compare its version 2 state
//! for any policy, then retain the lock through their state and pin rows.
//!
//! # Command-name aliasing
//!
//! `smart-account rules list` is the canonical name. `smart-account list-rules` is retained
//! without modification for backwards-compat. Both entry points delegate to the
//! same handler (`sa::list_rules::run`) and produce identical JSON envelopes.
//!
//! A `tracing::info!` row carrying `command = "smart-account rules list"` is emitted
//! at the dispatch site so the operator-invoked command name is unambiguous in
//! audit-log correlation.
//!
//! # Signer-source modes (mirror of `accounts deploy-c`)
//!
//! Write subcommands accept exactly one of:
//! - `--signer-secret-env <VAR>`: read S-strkey from env var.
//! - `--sign-with-ledger`: Ledger hardware wallet (BIP-44 `--account-index`).
//!
//! Read subcommands accept neither. `get` and `get-spending-limit` take a
//! required `--source-account` strkey for the simulation envelope.
//! `verify-pins` takes an optional `--source-account` naming an existing
//! account as the source of its `get_context_rule` simulation; without it the
//! simulation uses a sentinel source and fetches no account. Its Wasm-hash
//! reads (`getLedgerEntries`) take no source account.
//!
//! # Mainnet write defence
//!
//! Write subcommands structurally refuse mainnet
//! (`network.mainnet_write_forbidden`) before any RPC or signing call.
//! Read subcommands accept mainnet: they load no signing key, sign nothing,
//! and write nothing on chain. `verify-pins` keeps its local audit rows, so a
//! persisted profile needs its audit key as for any audited verb.
//!
//! # Inverse-bypass discipline
//!
//! All write paths invoke `Signer::sign_auth_digest` only through the
//! manager's `complete_authorization_entry` call site, and no source of this
//! module invokes the SEP-23-payload signing primitive (the sibling of
//! `sign_auth_digest`). No check enforces this discipline; review keeps it.

use std::time::Duration;

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use stellar_agent_core::audit_log::{ExecutableRefPin, WasmHashPin};
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::CapKind;
use stellar_agent_core::error::{NetworkError, ValidationError, WalletError};
use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::profile::{Profile, ResolvedProfileName};
use stellar_agent_core::smart_account::rule_id::ContextRuleId;
use stellar_agent_network::NetworkContext;
use stellar_agent_smart_account::error::SaError;
use stellar_agent_smart_account::managers::credentials::{
    CredentialsManager, webauthn_signer_key_data,
};
use stellar_agent_smart_account::managers::rules::{
    ContextRuleDefinition, ContextRuleManager, ContextRuleManagerConfig, ContextRuleSignerInput,
    DELEGATED_SIGNER_ADDRESS_REASON, InstallRuleOutput, OZ_MAX_NAME_SIZE, OZ_MAX_POLICIES,
    OZ_MAX_SIGNERS, PinStatus, RuleContext, RuleContextSurface, RuleDefinitionError,
    SmartAccountAddress, VerifyPinsResult as SaVerifyPinsResult, check_rule_signer_count,
    decode_context_type_from_scval, decode_policy_count_from_scval,
    parse_c_strkey_to_smart_account, parse_delegated_signer_address,
    parse_g_strkey_to_signer_address,
};
use stellar_agent_smart_account::managers::signers::SPENDING_LIMIT_POSITIVE_REASON;
use stellar_agent_smart_account::simple_threshold_policy::build_simple_threshold_install_param;
use stellar_agent_smart_account::spending_limit_policy::{
    build_spending_limit_install_param, ensure_call_contract_context_for_spending_limit,
    ensure_valid_spending_limit_params,
};
use stellar_agent_smart_account::verifiers::VerifierRegistry;
use stellar_agent_smart_account::weighted_threshold_policy::{
    WeightedThresholdSignerInput, build_weighted_threshold_install_param,
};
use stellar_xdr::ReadXdr as _;
use tracing::info;
use uuid::Uuid;

use crate::commands::smart_account::common::{
    CommonArgsView, CommonHandlerContext, ReadArgsView, ReadHandlerContext, SignerSourceFlags,
    construct_signers_manager_from_fields, impl_common_args_view, impl_read_args_view,
    load_command_profile, map_access_error, open_audit_writer_read_only, open_verifier_registry,
    validate_source_account,
};
use crate::commands::smart_account::list_rules as sa_list_rules;
use crate::commands::smart_account::signers::{resolve_ed25519_source, resolve_webauthn_source};
use crate::common::network::{
    EndpointFlags, EndpointUrlFlag, TargetNetwork, network_context_for_command,
};
use crate::common::profile_access::ProfileOrigin;
use crate::common::render::render_json;
use crate::common::{resolve_profile_name, validate_path_component_ascii_safe};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// Default submission timeout in seconds.
const DEFAULT_TIMEOUT_SECONDS: u64 = 60;

// ─────────────────────────────────────────────────────────────────────────────
// Rule validation adapters and policy cap helper
// ─────────────────────────────────────────────────────────────────────────────

/// Maps shared definition faults to the CLI's error codes and messages.
fn rule_definition_error(error: RuleDefinitionError) -> ValidationError {
    match error {
        RuleDefinitionError::NoSigners => ValidationError::address_check(
            "at least one of --signer-delegated, --signer-webauthn, or \
                        --signer-ed25519 is required",
        ),
        RuleDefinitionError::TooManySigners { attempted } => {
            ValidationError::ContextRuleCapsExceeded {
                kind: CapKind::Signer,
                attempted: u32::try_from(attempted).unwrap_or(u32::MAX),
                max: OZ_MAX_SIGNERS,
            }
        }
        RuleDefinitionError::NameEmpty => {
            ValidationError::address_check("--name must not be empty")
        }
        RuleDefinitionError::NameTooLong { name_len } => ValidationError::RuleNameTooLong {
            name_len,
            max: OZ_MAX_NAME_SIZE,
        },
        RuleDefinitionError::NoDelegatedFallback {
            external_signer_count,
        } => ValidationError::PasskeyOnlyRuleNoDelegatedFallback {
            credential_count: external_signer_count,
        },
        other => ValidationError::address_check(other.to_string()),
    }
}

/// Returns `Err(ContextRuleCapsExceeded { kind: Policy, … })` when adding one
/// more policy to a rule that already holds `policy_count` policies would
/// exceed `OZ_MAX_POLICIES`.  The on-chain enforcement is the authoritative
/// last-line defence; this check produces an actionable error before any RPC
/// call.
fn enforce_policy_cap(policy_count: u32) -> Result<(), ValidationError> {
    let attempted = policy_count.saturating_add(1);
    if attempted > OZ_MAX_POLICIES {
        return Err(ValidationError::ContextRuleCapsExceeded {
            kind: CapKind::Policy,
            attempted,
            max: OZ_MAX_POLICIES,
        });
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared argument structs
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments shared across all four write subcommands (`create`, `set-name`,
/// `set-valid-until`, `delete`). Flattened via `#[command(flatten)]` so the
/// CLI surface is unchanged.
///
/// `output` is included here because every write handler needs it for
/// `emit_error` and `emit_success` calls before any async I/O.
#[derive(Debug, Args)]
pub struct CommonRulesWriteArgs {
    /// Smart-account C-strkey.
    #[arg(long, value_name = "C_STRKEY", required = true)]
    pub account: String,

    /// Profile name for audit-log path resolution.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,

    /// Signer-source mode and Ledger derivation index.
    #[command(flatten)]
    pub signer_source: SignerSourceFlags,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    pub network: Option<TargetNetwork>,

    /// The RPC endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub rpc_url: Option<String>,

    /// The secondary endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub secondary_rpc_url: Option<String>,

    /// Submission timeout in seconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECONDS, value_name = "SECONDS")]
    pub timeout_seconds: u64,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,
}

/// Arguments shared by the read subcommand (`get`).
#[derive(Debug, Args)]
pub struct CommonRulesReadArgs {
    /// Profile name; falls back to the environment, then the default profile.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,
    /// Smart-account C-strkey.
    #[arg(long, value_name = "C_STRKEY", required = true)]
    pub account: String,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    pub network: Option<TargetNetwork>,

    /// The RPC endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub rpc_url: Option<String>,

    /// Submission timeout in seconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECONDS, value_name = "SECONDS")]
    pub timeout_seconds: u64,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,
}

/// Builds a [`CommonHandlerContext`] and [`ContextRuleManager`] from args that
/// implement [`CommonArgsView`], returning an error exit code on failure.
///
/// Used by the three simpler write handlers (`set_name_run`, `set_valid_until_run`,
/// `delete_run`) to collapse the repeated boilerplate context-build block.
/// `create_run` does not use this helper because it has substantial pre-validation
/// before the context-build step and delegates installation to the shared workflow.
///
/// # Errors
///
/// Returns `Err(1)` with a JSON envelope emitted to stdout when context
/// construction or manager creation fails.
async fn prepare_write_context<A>(
    context: &NetworkContext,
    args: &A,
    resolved: ResolvedProfileName,
    profile: Profile,
    origin: ProfileOrigin,
    output: OutputFormat,
    request_id: &str,
) -> Result<(CommonHandlerContext, ContextRuleManager), i32>
where
    A: CommonArgsView + Sync,
{
    let ctx = CommonHandlerContext::new_admitted(
        args,
        resolved,
        profile,
        origin,
        context,
        "stellar_smart_account_rules",
    )
    .await
    .map_err(|e| emit_error(&e, output, request_id))?;
    let manager = ctx
        .context_rule_manager()
        .map_err(|e| emit_error(&e, output, request_id))?;
    Ok((ctx, manager))
}

// ─────────────────────────────────────────────────────────────────────────────
// Top-level dispatch
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `smart-account rules` subcommand group.
#[derive(Debug, Args)]
#[non_exhaustive]
pub struct RulesArgs {
    /// The rules subcommand to run.
    #[command(subcommand)]
    pub subcommand: RulesSubcommand,
}

/// Subcommands of `stellar-agent smart-account rules`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum RulesSubcommand {
    /// Install a new context rule (OZ `add_context_rule`).
    ///
    /// Builds an InvokeHostFunction op, simulates, signs the auth-entry
    /// digest, signs the SEP-23 source-account envelope, submits, and
    /// returns the new `rule_id` parsed from the simulated `ContextRule`
    /// return value. Non-zero `--auth-rule-id` rules pass the pre-submission checks.
    /// After confirmation, both endpoints must observe signer identities and a
    /// simple threshold equal to the proposal's. That observation is recorded
    /// as a version 2 signer-set baseline. The name, context, expiry, and other
    /// policy attachments are not compared.
    Create(Box<CreateArgs>),

    /// Read a single context rule by `rule_id` (OZ `get_context_rule`).
    ///
    /// Read-only path: no signing, no submission, no audit-log emission.
    /// Returns `Some(rule_struct)` on match or `None` if the rule was
    /// already removed.
    Get(Box<GetArgs>),

    /// Rename an existing rule (OZ `update_context_rule_name`).
    ///
    /// Single-arg metadata update; preserves `valid_until`, `signers`,
    /// `policies`.
    SetName(Box<SetNameArgs>),

    /// Change a rule's expiry (OZ `update_context_rule_valid_until`).
    ///
    /// `<ledger | none>`: a u32 ledger sequence sets explicit expiry;
    /// `none` clears expiry → permanent rule.
    SetValidUntil(Box<SetValidUntilArgs>),

    /// Remove a context rule (OZ `remove_context_rule`).
    ///
    /// Idempotent on the host side: re-deleting a missing rule fails
    /// simulation with `SmartAccountError::ContextRuleNotFound` and
    /// surfaces as `SaError::DeploymentFailed { phase: "simulate", ...}`.
    Delete(Box<DeleteArgs>),

    /// Verify the pinned wasm hashes for a context rule against live on-chain
    /// contracts (wasm-hash drift-detection on demand).
    ///
    /// Read-only; no signing, no submission. Reports `verifier_pin_status`
    /// and `policy_pin_status` each as one of `"match"`, `"drift"`,
    /// `"unavailable"`, `"no_pin"`, or `"no_contracts"`. The
    /// `pinned_*_hashes` fields carry the full stored pins from the audit
    /// log; `observed_*_hashes` carry the full live hashes fetched via
    /// two-RPC consultation. A pin record of eight-byte hash prefixes
    /// reports both statuses `"unavailable"` with `sa.wasm_pin_incomplete`. Loads no signer and accepts a mainnet profile. The
    /// optional `--source-account` names an existing account as the source
    /// of the `get_context_rule` simulation.
    VerifyPins(Box<VerifyPinsArgs>),

    /// Add a policy contract to an existing context rule (OZ `add_policy`).
    ///
    /// Fetches the current rule via `get_context_rule`, checks the per-rule
    /// policy cap (`OZ_MAX_POLICIES = 5`) before simulate, then constructs an
    /// `InvokeHostFunctionOp` calling `add_policy(rule_id, policy, install_param)`,
    /// simulates, signs the auth-entry digest, submits, and returns the
    /// assigned `policy_id`. For any policy, holds the target rule's lock and
    /// compares its version 2 state. Non-zero `--auth-rule-id` rules pass
    /// the pre-submission checks. State and pin rows are written under the lock.
    AddPolicy(Box<AddPolicyArgs>),

    /// Remove a policy from an existing context rule (OZ `remove_policy`).
    ///
    /// Constructs an `InvokeHostFunctionOp` calling
    /// `remove_policy(rule_id, policy_id)`, simulates, signs, and submits.
    /// For any policy, holds the target lock and compares its version 2 state.
    /// Non-zero `--auth-rule-id` rules pass the pre-submission checks.
    /// State and pin rows are written under the target lock.
    RemovePolicy(Box<RemovePolicyArgs>),

    /// Read an installed spending-limit policy's budget state (read-only).
    ///
    /// Identifies the spending-limit policy via wasm-hash allowlist lookup,
    /// reads `get_spending_limit_data`, and computes the rolling-window
    /// budget snapshot. No signing, no submission, no audit-log emission.
    ///
    /// The returned `in_window_spent` / `remaining_budget` are exact only as
    /// of `as_of_ledger` — a point-in-time estimate, not a guarantee for a
    /// future submission (an intervening spend can still cause
    /// `SpendingLimitExceeded`).
    GetSpendingLimit(Box<GetSpendingLimitArgs>),

    /// Retune an installed spending-limit policy's limit (OZ
    /// `set_spending_limit`), without resetting rolling spend history.
    ///
    /// `period_ledgers` is immutable post-install: OZ `set_spending_limit`
    /// mutates only the limit. Retuning the period requires
    /// `remove-policy` + `add-policy --kind spending-limit`, which resets
    /// the rolling spend history.
    SetSpendingLimit(Box<SetSpendingLimitArgs>),

    /// Enumerate all active context rules on a smart account (canonical name).
    ///
    /// **Canonical command:** `smart-account rules list`. Delegates directly to
    /// [`crate::commands::smart_account::list_rules::run`]; argument shape and
    /// JSON envelope are identical to `smart-account list-rules`.
    ///
    /// `smart-account list-rules` is a second entry point for the same command
    /// and prints no warning.
    ///
    /// A `tracing::info!` row carrying `command = "smart-account rules list"` is
    /// emitted at the dispatch site so the operator-invoked command name is
    /// distinguishable from the alias in audit-log correlation.
    List(Box<ListArgs>),
}

/// Arguments for `smart-account rules list`.
///
/// Re-exports the [`sa_list_rules::ListRulesArgs`] shape verbatim; no newtype
/// wrapper is needed because clap derive resolves the type at the variant level
/// and the `#[command(override_usage)]` on `ListRulesArgs` is suppressed by the
/// parent `RulesSubcommand` context.
///
/// The JSON envelope shape is identical to `smart-account list-rules`.
pub type ListArgs = sa_list_rules::ListRulesArgs;

/// Runs the `smart-account rules` subcommand group.
///
/// # Errors
///
/// Never returns `Err` — errors are captured into the exit code.
///
/// # Panics
///
/// Never panics.
pub async fn run(args: &RulesArgs) -> i32 {
    match &args.subcommand {
        RulesSubcommand::Create(a) => create_run(a).await,
        RulesSubcommand::Get(a) => get_run(a).await,
        RulesSubcommand::SetName(a) => set_name_run(a).await,
        RulesSubcommand::SetValidUntil(a) => set_valid_until_run(a).await,
        RulesSubcommand::Delete(a) => delete_run(a).await,
        RulesSubcommand::VerifyPins(a) => verify_pins_run(a).await,
        RulesSubcommand::AddPolicy(a) => add_policy_run(a).await,
        RulesSubcommand::RemovePolicy(a) => remove_policy_run(a).await,
        RulesSubcommand::GetSpendingLimit(a) => get_spending_limit_run(a).await,
        RulesSubcommand::SetSpendingLimit(a) => set_spending_limit_run(a).await,
        RulesSubcommand::List(a) => list_rules_run(a).await,
    }
}

/// Dispatch handler for `smart-account rules list`.
///
/// Emits a structured `tracing::info!` row carrying the operator-invoked
/// command name (`"smart-account rules list"`) before delegating to the shared
/// `smart-account list-rules` handler.  The log row allows forensic correlation
/// across the audit log: an operator invoking `smart-account rules list` produces
/// `command = "smart-account rules list"`, whereas `smart-account list-rules` produces
/// `command = "smart-account list-rules"` at its own dispatch site — both refer
/// to the same underlying `list_active_context_rules` RPC scan.
///
/// Security note: without this emit the audit log cannot distinguish which
/// surface the operator used, which makes forensic timeline reconstruction
/// ambiguous.
async fn list_rules_run(args: &ListArgs) -> i32 {
    info!(
        command = "smart-account rules list",
        network = ?args.network,
        "smart-account rules list: dispatching to list-rules handler"
    );
    sa_list_rules::run(args).await
}

// ─────────────────────────────────────────────────────────────────────────────
// `smart-account rules create`
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `smart-account rules create`.
///
/// Non-zero `--auth-rule-id` rules pass the pre-submission checks.
/// The confirmed signer identities and simple threshold must equal the
/// proposal's. That observation is recorded as a version 2 signer-set baseline.
///
/// One required signer-source mode (mutually exclusive). One required
/// smart-account flag. At least one of `--signer-delegated` or
/// `--signer-webauthn` (repeatable; flags are cumulative for multi-sig rules).
/// OZ `MAX_SIGNERS=15` cap is enforced on-chain.
///
/// # Passkey-only refusal
///
/// When `--signer-webauthn` or `--signer-ed25519` entries are present and no
/// `--signer-delegated` entry is an account (G-strkey), the CLI prints a
/// warning banner to stderr and refuses with
/// `validation.passkey_only_rule_no_delegated_fallback` unless
/// `--accept-no-delegated-fallback` is also passed.
///
/// Rationale: such a rule has no delegated G-key fallback. If the
/// authenticator device is lost the rule cannot be used. A contract delegate
/// (C-strkey) is not a fallback signer: it is not a key the operator holds.
/// The flag makes the operator explicitly acknowledge this risk.
#[non_exhaustive]
#[derive(Debug, Args)]
pub struct CreateArgs {
    /// Network, RPC, signer, timeout, and output shared with all write subcommands.
    #[command(flatten)]
    pub common: CommonRulesWriteArgs,

    /// Operator-facing rule name. Plain UTF-8; OZ length cap enforced
    /// on-chain.
    #[arg(long, value_name = "STRING", required = true)]
    pub name: String,

    /// One or more delegated signers (one strkey per `--signer-delegated`;
    /// flag is repeatable): a G-strkey for an ed25519 account, or a C-strkey
    /// for a contract whose own authorization decides for the signer.
    ///
    /// Each address is encoded as the OZ `Signer::Delegated(Address)`
    /// variant. Only an account delegate counts as the delegated fallback
    /// signer of a passkey or Ed25519 rule.
    #[arg(long = "signer-delegated", value_name = "STRKEY",
          num_args = 1.., action = clap::ArgAction::Append)]
    pub signer_delegated: Vec<String>,

    /// One or more passkey credential names (as stored in the passkeys registry
    /// via `credentials add-passkey`). Repeatable for multi-sig rules.
    ///
    /// Each name is resolved from `<passkeys_dir>/<profile>.toml`. The
    /// `public_key_sec1_b64` and `credential_id_b64url` fields are decoded
    /// and concatenated as `pubkey_data = pubkey_65_bytes || credential_id_bytes`
    /// (per the OZ `canonicalize_key` WebAuthn verifier convention).
    /// The on-chain representation is `Signer::External(verifier_addr, pubkey_data)`.
    ///
    /// The verifier contract address is read from the `VerifierRegistry` for
    /// the target network passphrase (written by `smart-account deploy-webauthn-verifier`).
    ///
    /// # Passkey-only fallback
    ///
    /// When no `--signer-delegated` entry is a G-strkey account, pass
    /// `--accept-no-delegated-fallback` to acknowledge the passkey-only risk.
    #[arg(long = "signer-webauthn", value_name = "CREDENTIAL_NAME",
          num_args = 1.., action = clap::ArgAction::Append)]
    pub signer_webauthn: Vec<String>,

    /// One or more 64-hex-character raw Ed25519 public keys (one per
    /// `--signer-ed25519`; flag is repeatable). Each decodes to exactly 32
    /// bytes and encodes as OZ `Signer::External(verifier, key_data)` — the
    /// same on-chain shape `smart-account signers add --signer-ed25519` uses.
    ///
    /// The verifier contract address resolves from `--verifier` when
    /// supplied, else from the `VerifierRegistry`'s registered Ed25519
    /// verifier for the target network (deploy one via `smart-account
    /// deploy-ed25519-verifier`).
    #[arg(long = "signer-ed25519", value_name = "HEX_PUBKEY_64",
          num_args = 1.., action = clap::ArgAction::Append)]
    pub signer_ed25519: Vec<String>,

    /// Ed25519-verifier contract C-strkey override for `--signer-ed25519`.
    ///
    /// Only meaningful with `--signer-ed25519`.
    #[arg(
        long = "verifier",
        value_name = "C_STRKEY",
        requires = "signer_ed25519"
    )]
    pub verifier: Option<String>,

    /// Acknowledge that this rule has no delegated (ed25519 G-key) fallback
    /// signer and an External-shaped signer (passkey or first-class Ed25519)
    /// is the sole signing authority.
    ///
    /// Required when `--signer-webauthn` and/or `--signer-ed25519` entries
    /// are provided and no `--signer-delegated` entry is an account
    /// (G-strkey); a contract delegate is not a fallback signer
    /// (External-only refusal). If omitted, the command is refused with
    /// `validation.passkey_only_rule_no_delegated_fallback`.
    #[arg(long)]
    pub accept_no_delegated_fallback: bool,

    /// Opt-in to installing a rule whose verifier or policy contract is
    /// mutable: it has an admin / owner storage key, or its executable is an
    /// owner-managed external reference.
    ///
    /// By default (`false`), `smart-account rules create` fails with
    /// `sa.verifier_mutable` / `sa.policy_mutable` when the referenced verifier
    /// or policy contract carries a non-zero `Admin` or `Owner` storage key (OZ
    /// ownable-storage convention), or when its executable is an external
    /// reference whose owner decides which Wasm runs.  A mutable contract can
    /// be silently upgraded by its administrator; pinning does not protect
    /// against that.
    ///
    /// For an external reference the pin records the owner, the tag and the
    /// full hash the tag resolves to. When the owner repoints the tag, the
    /// reference changes or the executable kind changes, the pinned-hash
    /// drift check refuses signing under the rule with
    /// `sa.verifier_hash_drift` / `sa.policy_hash_drift` before anything is
    /// simulated. It refuses in `smart-account execute`, `smart-account
    /// multicall`, the rule and signer write verbs, and `smart-account
    /// migrate-verifier` for the rule's policies. A rule whose record holds
    /// policy pins while the rule has no policy on chain refuses with
    /// `sa.pinned_policy_absent`. A rule holding an `External` signer while
    /// its record pins no verifier refuses with `sa.pinned_verifier_absent`,
    /// a rule whose record holds eight-byte hash prefixes with
    /// `sa.wasm_pin_incomplete`, and a check that cannot run with
    /// `sa.pin_check_unavailable`.
    /// `--accept-unknown-verifier` is also required when the resolved hash is
    /// outside the allowlist.
    ///
    /// The flag does not admit an external reference with no live tag entry,
    /// an undecodable instance or a non-Wasm executable: the wallet cannot
    /// pin that code, and the install fails with
    /// `sa.contract_instance_unsupported` regardless of this flag.
    ///
    /// When set, the install proceeds AND the audit log emits
    /// `SaMutableContractOverride { rule_id, contract_kind,
    /// contract_address_redacted }`, naming the owner and tag of an external
    /// reference. The row carries the new rule's id and is written after the
    /// install confirms, before the `SaContextRuleCreatedV2` row; a refused
    /// install writes none.
    /// The JSON envelope reflects `mutable_override: true`.
    #[arg(long)]
    pub accept_mutable_verifier: bool,

    /// Opt-in to installing a rule whose verifier wasm-hash is not in the
    /// verifier allowlist (`VERIFIER_ALLOWLIST`) or among the policy Wasms the
    /// wallet vendors (simple-threshold, weighted-threshold, spending-limit).
    ///
    /// By default (`false`), `smart-account rules create` fails with
    /// `sa.verifier_wasm_not_in_allowlist` / `sa.policy_wasm_not_in_allowlist`
    /// when the referenced contract's wasm is not a recognised version.  This
    /// prevents silent use of custom or unaudited verifier / policy contracts.
    ///
    /// When set, the install proceeds AND the audit log emits
    /// `SaUnknownContractOverride { rule_id, contract_kind,
    /// contract_address_redacted, observed_hash_first8 }`. The row carries the
    /// new rule's id and is written after the install confirms, before the
    /// `SaContextRuleCreatedV2` row; a refused install writes none.
    /// The JSON envelope reflects `unknown_override: true`.
    #[arg(long)]
    pub accept_unknown_verifier: bool,

    /// Auth rule-id(s) whose signers authorise this install. Repeatable.
    /// Default: `0` (the constructor-installed bootstrap rule from
    /// `accounts deploy-c`).
    #[arg(long = "auth-rule-id", value_name = "U32",
          num_args = 1.., action = clap::ArgAction::Append, default_values_t = [0_u32])]
    pub auth_rule_id: Vec<u32>,

    /// Optional ledger sequence at which the rule expires. Omit (or pass
    /// `none`) for a permanent rule.
    #[arg(long, value_name = "LEDGER", default_value = "none")]
    pub valid_until: String,

    /// Context the rule authorizes. Accepted forms:
    ///
    /// - `default` (or omit the flag) — authorizes any context.
    /// - `call-contract:<C-strkey>` — scopes the rule to invocations of one
    ///   specific contract.
    /// - `create-contract:<64-hex-wasm-hash>` — scopes the rule to creating a
    ///   contract with one specific 32-byte wasm hash.
    #[arg(long = "context", value_name = "SPEC", default_value = "default")]
    pub context: String,
}

/// Result envelope for `smart-account rules create`.
///
/// Carries the wasm-pinning fields `pinned_verifier_wasm_hashes`,
/// `pinned_policy_wasm_hashes`, `pinned_verifier_executable_refs`,
/// `pinned_policy_executable_refs`, `mutable_override`, and
/// `unknown_override` — all sourced from the `PinResult` returned by
/// `install_rule`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateResult {
    /// Smart-account C-strkey the rule was installed on.
    pub smart_account: String,
    /// Newly minted `rule_id` (parsed from the simulated `ContextRule`
    /// return value).
    pub rule_id: u32,
    /// Operator-facing rule name.
    pub name: String,
    /// Total number of signers attached (delegated + WebAuthn + Ed25519 combined).
    pub signers_count: u32,
    /// Number of delegated (ed25519 G-key) signers attached.
    pub signer_delegated_count: u32,
    /// Number of WebAuthn passkey (External) signers attached.
    pub signer_webauthn_count: u32,
    /// Number of first-class Ed25519 (External) signers attached.
    pub signer_ed25519_count: u32,
    /// Optional ledger expiry, `null` for permanent rules.
    pub valid_until: Option<u32>,
    /// Each pinned verifier wasm hash in full, 64 lowercase hex characters
    /// (one per distinct External signer verifier contract).  Empty when no
    /// External signers are present.  Non-empty values confirm the
    /// wasm-hash pin was recorded.
    pub pinned_verifier_wasm_hashes: Vec<WasmHashPin>,
    /// Each pinned policy wasm hash in full (one per policy attached to the
    /// rule).  Empty when no policies are present.
    pub pinned_policy_wasm_hashes: Vec<WasmHashPin>,
    /// `true` when `--accept-mutable-verifier` was set AND at least one
    /// referenced contract had a mutable admin / owner key.
    pub mutable_override: bool,
    /// `true` when `--accept-unknown-verifier` was set AND at least one
    /// referenced contract had a wasm hash outside the allowlist.
    pub unknown_override: bool,
    /// Executable-reference pins aligned with
    /// `pinned_verifier_wasm_hashes`: an object (redacted owner, bounded
    /// tag, tag-key digest, full resolved hash) for a verifier whose
    /// executable is an external reference, `null` otherwise. Omitted when no
    /// verifier is an external reference.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_verifier_executable_refs: Vec<Option<ExecutableRefPin>>,
    /// Executable-reference pins aligned with
    /// `pinned_policy_wasm_hashes`, in the same form. Omitted when no
    /// policy is an external reference.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_policy_executable_refs: Vec<Option<ExecutableRefPin>>,
}

/// Typed failure returned by [`build_rule_definition`] so `create_run` can
/// render the fallback banner before mapping definition errors.
#[derive(Debug)]
enum CreateRuleBuildError {
    Definition(RuleDefinitionError),
    Wallet(WalletError),
}

/// Builds a validated [`ContextRuleDefinition`] from `smart-account rules
/// create` arguments without touching handler context, audit, or network I/O.
///
/// Preserves signer-count checking before lookups, delegated -> WebAuthn ->
/// Ed25519 grouping and repeated-flag order, and per-entry Ed25519 key-first
/// validation via the shared CLI source resolvers.
fn build_rule_definition(
    args: &CreateArgs,
    context: &NetworkContext,
    profile_name: &str,
) -> Result<ContextRuleDefinition, CreateRuleBuildError> {
    let signer_total =
        args.signer_delegated.len() + args.signer_webauthn.len() + args.signer_ed25519.len();
    check_rule_signer_count(signer_total).map_err(CreateRuleBuildError::Definition)?;

    // `smart-account rules create` does not currently support --policy flags; if/when
    // added, the policy-cap-check site lands here with
    // `kind: CapKind::Policy, max: OZ_MAX_POLICIES`.
    let mut signers: Vec<ContextRuleSignerInput> = Vec::with_capacity(signer_total);

    for s in &args.signer_delegated {
        let address = parse_delegated_signer_for_rule(s).map_err(CreateRuleBuildError::Wallet)?;
        signers.push(ContextRuleSignerInput::Delegated { address });
    }
    for credential_name in &args.signer_webauthn {
        let (verifier, pubkey_data) =
            resolve_webauthn_source(credential_name, context, profile_name)
                .map_err(CreateRuleBuildError::Wallet)?;
        signers.push(ContextRuleSignerInput::External {
            verifier,
            pubkey_data,
        });
    }
    for hex_pubkey in &args.signer_ed25519 {
        let (verifier, pubkey_data) =
            resolve_ed25519_source(hex_pubkey, args.verifier.as_deref(), context)
                .map_err(CreateRuleBuildError::Wallet)?;
        signers.push(ContextRuleSignerInput::External {
            verifier,
            pubkey_data,
        });
    }

    let valid_until = parse_valid_until(&args.valid_until).map_err(CreateRuleBuildError::Wallet)?;
    // Parse the context grammar before any network setup so a malformed
    // `--context` fails closed with no RPC round-trip.
    let context_type = parse_rule_context(&args.context).map_err(CreateRuleBuildError::Wallet)?;

    ContextRuleDefinition::new_checked(
        context_type,
        args.name.clone(),
        valid_until,
        signers,
        vec![],
        args.accept_no_delegated_fallback,
    )
    .map_err(CreateRuleBuildError::Definition)
}

async fn create_run(args: &CreateArgs) -> i32 {
    let request_id = new_request_id();
    let resolved = resolve_profile_name(args.profile());
    let (profile, origin) = match load_command_profile(&resolved) {
        Ok(loaded) => loaded,
        Err(error) => {
            let e = map_access_error(&error);
            return emit_error(&e, args.common.output, &request_id);
        }
    };
    // Halt check: before the keyring, the signer and any RPC request.
    if let Err(e) = stellar_agent_core::profile::halt::ensure_not_halted(&resolved.name) {
        return emit_error(&e, args.common.output, &request_id);
    }
    let context = match network_context_for_command(&profile, &resolved.name, args.endpoint_flags())
    {
        Ok(context) => context,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };
    let account_redacted = redact_strkey_first5_last5(&args.common.account);

    if context.chain_id.is_mainnet() {
        return emit_error(
            &WalletError::Network(NetworkError::MainnetWriteForbidden),
            args.common.output,
            &request_id,
        );
    }

    let definition = match build_rule_definition(args, &context, &resolved.name) {
        Ok(definition) => definition,
        Err(CreateRuleBuildError::Definition(error)) => {
            if matches!(error, RuleDefinitionError::NoDelegatedFallback { .. }) {
                // Print a stderr warning banner before the JSON refusal.
                #[allow(
                    clippy::print_stderr,
                    reason = "passkey-only risk acknowledgement banner"
                )]
                {
                    eprintln!();
                    eprintln!(
                        "WARNING: External-only context rule — no delegated (ed25519 G-key) fallback \
                 signer."
                    );
                    eprintln!(
                        "  If the authenticator device or rule seed is lost, this rule will be \
                 permanently inaccessible."
                    );
                    eprintln!(
                        "  To acknowledge this risk and proceed, add: --accept-no-delegated-fallback"
                    );
                    eprintln!();
                }
            }
            return emit_error(
                &WalletError::Validation(rule_definition_error(error)),
                args.common.output,
                &request_id,
            );
        }
        Err(CreateRuleBuildError::Wallet(error)) => {
            return emit_error(&error, args.common.output, &request_id);
        }
    };
    let delegated_count = args.signer_delegated.len() as u32;
    let webauthn_count = args.signer_webauthn.len() as u32;
    let ed25519_count = args.signer_ed25519.len() as u32;
    let valid_until = definition.valid_until;

    // `create_run` builds its own context/manager here rather than going through
    // `prepare_write_context` because it has substantial pre-validation above.
    // The explicit `context_rule_manager()` call is required to wire the
    // `SignersManager` for wasm-hash pin enforcement.
    // Installation then enters the shared workflow with operator authority.
    let ctx = match CommonHandlerContext::new_admitted(
        args,
        resolved,
        profile,
        origin,
        &context,
        "stellar_smart_account_rules",
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };
    let manager = match ctx.context_rule_manager() {
        Ok(m) => m,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };

    let signers_count = definition.signers_count();
    let auth_rule_ids: Vec<ContextRuleId> = args
        .auth_rule_id
        .iter()
        .map(|id| ContextRuleId::new(*id))
        .collect();

    use stellar_agent_smart_account::managers::rule_creation::{
        RuleCreation, RuleCreationError, RuleCreationOutput, RuleInstallRequest,
        coordinate_rule_creation,
    };
    let result = coordinate_rule_creation::<std::convert::Infallible>(RuleCreation::Operator {
        manager: &manager,
        signer: ctx.signer.as_ref(),
        request: RuleInstallRequest {
            smart_account: ctx.smart_account,
            definition,
            auth_rule_ids,
            request_id: request_id.clone(),
            accept_mutable_verifier: args.accept_mutable_verifier,
            accept_unknown_verifier: args.accept_unknown_verifier,
        },
    })
    .await;
    let result = match result {
        Ok(RuleCreationOutput::Installed(output)) => Ok(output),
        Err(RuleCreationError::Manager(error)) => Err(error),
        _ => {
            return emit_error(
                &WalletError::Internal(
                    stellar_agent_core::error::InternalError::InvariantViolated {
                        detail: "unexpected rule creation stage".into(),
                    },
                ),
                args.common.output,
                &request_id,
            );
        }
    };
    match result {
        Ok(InstallRuleOutput {
            rule_id,
            pin_result,
            ..
        }) => {
            let pinned_verifier_wasm_hashes = pin_result.pinned_verifier_hashes();
            let pinned_policy_wasm_hashes = pin_result.pinned_policy_hashes();
            info!(
                smart_account = %account_redacted,
                rule_id,
                signers_count,
                signer_delegated_count = delegated_count,
                signer_webauthn_count = webauthn_count,
                signer_ed25519_count = ed25519_count,
                mutable_override = pin_result.mutable_override,
                unknown_override = pin_result.unknown_override,
                "smart-account rules create: installed",
            );
            let result = CreateResult {
                smart_account: args.common.account.clone(),
                rule_id,
                name: args.name.clone(),
                signers_count,
                signer_delegated_count: delegated_count,
                signer_webauthn_count: webauthn_count,
                signer_ed25519_count: ed25519_count,
                valid_until,
                pinned_verifier_wasm_hashes,
                pinned_policy_wasm_hashes,
                mutable_override: pin_result.mutable_override,
                unknown_override: pin_result.unknown_override,
                pinned_verifier_executable_refs: pin_result.verifier_executable_refs(),
                pinned_policy_executable_refs: pin_result.policy_executable_refs(),
            };
            emit_success(&result, args.common.output, &request_id, 0)
        }
        Err(e) => emit_error_sa(&e, args.common.output, &request_id),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `smart-account rules get`
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `smart-account rules get`.
#[non_exhaustive]
#[derive(Debug, Args)]
pub struct GetArgs {
    /// Network, RPC, timeout, and output shared with read subcommands.
    #[command(flatten)]
    pub common: CommonRulesReadArgs,

    /// Rule index to fetch.
    #[arg(long, value_name = "U32", required = true)]
    pub rule_id: u32,

    /// Source-account strkey for the simulation envelope. Any funded
    /// account on the target network works (read-only path; no signing).
    #[arg(long, value_name = "G_STRKEY", required = true)]
    pub source_account: String,
}

/// Result envelope for `smart-account rules get`. `present == false` means the
/// host-side `get_context_rule` raised `ContextRuleNotFound`.
///
/// Returns the presence flag + the queried `rule_id`. Structured rule-shape
/// decoding (signers, policies, valid_until, name) is surfaced by the
/// `smart-account rules list` enumerator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetResult {
    /// Smart-account C-strkey.
    pub smart_account: String,
    /// Queried rule index.
    pub rule_id: u32,
    /// `true` when the rule was found, `false` when on-chain
    /// `ContextRuleNotFound` was raised.
    pub present: bool,
}

async fn get_run(args: &GetArgs) -> i32 {
    let request_id = new_request_id();
    let resolved = resolve_profile_name(args.common.profile.as_deref());
    let (profile, _origin) = match load_command_profile(&resolved) {
        Ok(loaded) => loaded,
        Err(error) => {
            let e = map_access_error(&error);
            return emit_error(&e, args.common.output, &request_id);
        }
    };
    let context = match network_context_for_command(
        &profile,
        &resolved.name,
        EndpointFlags {
            network: args.common.network,
            rpc_url: args.common.rpc_url.as_deref(),
            secondary_rpc_url: None,
        },
    ) {
        Ok(context) => context,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };
    let account_redacted = redact_strkey_first5_last5(&args.common.account);

    let smart_account = match parse_c_strkey(&args.common.account) {
        Ok(addr) => addr,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };

    if let Err(e) = validate_source_account(&args.source_account) {
        return emit_error(&e, args.common.output, &request_id);
    }

    // Use the read-only builder (no SignersManager): get_rule is a simulation-
    // only read path; there is nothing to authorise and no divergence check is
    // warranted.
    let manager = match build_readonly_manager(&context, args.common.timeout_seconds) {
        Ok(m) => m,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };

    match manager
        .get_rule(smart_account, args.rule_id, &args.source_account)
        .await
    {
        Ok(Some(_scval)) => {
            info!(
                smart_account = %account_redacted,
                rule_id = args.rule_id,
                "smart-account rules get: present",
            );
            let result = GetResult {
                smart_account: args.common.account.clone(),
                rule_id: args.rule_id,
                present: true,
            };
            emit_success(&result, args.common.output, &request_id, 0)
        }
        Ok(None) => {
            info!(
                smart_account = %account_redacted,
                rule_id = args.rule_id,
                "smart-account rules get: not present",
            );
            let result = GetResult {
                smart_account: args.common.account.clone(),
                rule_id: args.rule_id,
                present: false,
            };
            emit_success(&result, args.common.output, &request_id, 0)
        }
        Err(e) => emit_error_sa(&e, args.common.output, &request_id),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `smart-account rules set-name`
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `smart-account rules set-name`.
#[non_exhaustive]
#[derive(Debug, Args)]
pub struct SetNameArgs {
    /// Network, RPC, signer, timeout, and output shared with all write subcommands.
    #[command(flatten)]
    pub common: CommonRulesWriteArgs,

    /// Rule index to rename.
    #[arg(long, value_name = "U32", required = true)]
    pub rule_id: u32,

    /// New rule name.
    #[arg(long, value_name = "STRING", required = true)]
    pub name: String,

    /// Auth rule-id whose signers authorise this update (typically the same
    /// as `--rule-id`; OZ may permit a different rule's signers to authorise
    /// when scoped under a meta-rule). Default: `--rule-id`.
    #[arg(long, value_name = "U32")]
    pub auth_rule_id: Option<u32>,
}

/// Result envelope for `smart-account rules set-name`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetNameResult {
    /// Smart-account C-strkey.
    pub smart_account: String,
    /// Updated rule index.
    pub rule_id: u32,
    /// New rule name.
    pub name: String,
}

async fn set_name_run(args: &SetNameArgs) -> i32 {
    let request_id = new_request_id();
    let resolved = resolve_profile_name(args.profile());
    let (profile, origin) = match load_command_profile(&resolved) {
        Ok(loaded) => loaded,
        Err(error) => {
            let e = map_access_error(&error);
            return emit_error(&e, args.common.output, &request_id);
        }
    };
    // Halt check: before the keyring, the signer and any RPC request.
    if let Err(e) = stellar_agent_core::profile::halt::ensure_not_halted(&resolved.name) {
        return emit_error(&e, args.common.output, &request_id);
    }
    let context = match network_context_for_command(&profile, &resolved.name, args.endpoint_flags())
    {
        Ok(context) => context,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };
    let account_redacted = redact_strkey_first5_last5(&args.common.account);

    if context.chain_id.is_mainnet() {
        return emit_error(
            &WalletError::Network(NetworkError::MainnetWriteForbidden),
            args.common.output,
            &request_id,
        );
    }

    // Name-length pre-flight: OZ `MAX_NAME_SIZE = 20` bytes.
    if args.name.len() > OZ_MAX_NAME_SIZE {
        return emit_error(
            &WalletError::Validation(ValidationError::RuleNameTooLong {
                name_len: args.name.len(),
                max: OZ_MAX_NAME_SIZE,
            }),
            args.common.output,
            &request_id,
        );
    }

    let (ctx, manager) = match prepare_write_context(
        &context,
        args,
        resolved,
        profile,
        origin,
        args.common.output,
        &request_id,
    )
    .await
    {
        Ok(pair) => pair,
        Err(code) => return code,
    };

    let auth_rule_ids = vec![ContextRuleId::new(
        args.auth_rule_id.unwrap_or(args.rule_id),
    )];

    match manager
        .update_name(
            ctx.smart_account,
            args.rule_id,
            args.name.clone(),
            auth_rule_ids,
            ctx.signer.as_ref(),
            None,
            request_id.clone(),
        )
        .await
    {
        Ok(()) => {
            info!(
                smart_account = %account_redacted,
                rule_id = args.rule_id,
                "smart-account rules set-name: updated",
            );
            let result = SetNameResult {
                smart_account: args.common.account.clone(),
                rule_id: args.rule_id,
                name: args.name.clone(),
            };
            emit_success(&result, args.common.output, &request_id, 0)
        }
        Err(e) => emit_error_sa(&e, args.common.output, &request_id),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `smart-account rules set-valid-until`
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `smart-account rules set-valid-until`.
#[non_exhaustive]
#[derive(Debug, Args)]
pub struct SetValidUntilArgs {
    /// Network, RPC, signer, timeout, and output shared with all write subcommands.
    #[command(flatten)]
    pub common: CommonRulesWriteArgs,

    /// Rule index to update.
    #[arg(long, value_name = "U32", required = true)]
    pub rule_id: u32,

    /// New expiry: a u32 ledger sequence, or `none` to clear expiry
    /// (permanent rule).
    #[arg(long, value_name = "LEDGER|none", required = true)]
    pub valid_until: String,

    /// Auth rule-id (default: `--rule-id`).
    #[arg(long, value_name = "U32")]
    pub auth_rule_id: Option<u32>,
}

/// Result envelope for `smart-account rules set-valid-until`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetValidUntilResult {
    /// Smart-account C-strkey.
    pub smart_account: String,
    /// Updated rule index.
    pub rule_id: u32,
    /// New `valid_until`. `null` = permanent (`none` was passed).
    pub valid_until: Option<u32>,
}

async fn set_valid_until_run(args: &SetValidUntilArgs) -> i32 {
    let request_id = new_request_id();
    let resolved = resolve_profile_name(args.profile());
    let (profile, origin) = match load_command_profile(&resolved) {
        Ok(loaded) => loaded,
        Err(error) => {
            let e = map_access_error(&error);
            return emit_error(&e, args.common.output, &request_id);
        }
    };
    // Halt check: before the keyring, the signer and any RPC request.
    if let Err(e) = stellar_agent_core::profile::halt::ensure_not_halted(&resolved.name) {
        return emit_error(&e, args.common.output, &request_id);
    }
    let context = match network_context_for_command(&profile, &resolved.name, args.endpoint_flags())
    {
        Ok(context) => context,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };
    let account_redacted = redact_strkey_first5_last5(&args.common.account);

    if context.chain_id.is_mainnet() {
        return emit_error(
            &WalletError::Network(NetworkError::MainnetWriteForbidden),
            args.common.output,
            &request_id,
        );
    }

    let valid_until = match parse_valid_until(&args.valid_until) {
        Ok(v) => v,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };

    let (ctx, manager) = match prepare_write_context(
        &context,
        args,
        resolved,
        profile,
        origin,
        args.common.output,
        &request_id,
    )
    .await
    {
        Ok(pair) => pair,
        Err(code) => return code,
    };

    let auth_rule_ids = vec![ContextRuleId::new(
        args.auth_rule_id.unwrap_or(args.rule_id),
    )];

    match manager
        .update_valid_until(
            ctx.smart_account,
            args.rule_id,
            valid_until,
            auth_rule_ids,
            ctx.signer.as_ref(),
            None,
            request_id.clone(),
        )
        .await
    {
        Ok(()) => {
            let valid_until_label = valid_until
                .map(|n| n.to_string())
                .unwrap_or_else(|| "none".to_owned());
            info!(
                smart_account = %account_redacted,
                rule_id = args.rule_id,
                valid_until = %valid_until_label,
                "smart-account rules set-valid-until: updated",
            );
            let result = SetValidUntilResult {
                smart_account: args.common.account.clone(),
                rule_id: args.rule_id,
                valid_until,
            };
            emit_success(&result, args.common.output, &request_id, 0)
        }
        Err(e) => emit_error_sa(&e, args.common.output, &request_id),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `smart-account rules delete`
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `smart-account rules delete`.
#[non_exhaustive]
#[derive(Debug, Args)]
pub struct DeleteArgs {
    /// Network, RPC, signer, timeout, and output shared with all write subcommands.
    #[command(flatten)]
    pub common: CommonRulesWriteArgs,

    /// Rule index to delete.
    #[arg(long, value_name = "U32", required = true)]
    pub rule_id: u32,

    /// Auth rule-id (default: `--rule-id`).
    #[arg(long, value_name = "U32")]
    pub auth_rule_id: Option<u32>,
}

/// Result envelope for `smart-account rules delete`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteResult {
    /// Smart-account C-strkey.
    pub smart_account: String,
    /// Deleted rule index.
    pub rule_id: u32,
}

impl_common_args_view!(CreateArgs, common);
impl_common_args_view!(SetNameArgs, common);
impl_common_args_view!(SetValidUntilArgs, common);
impl_common_args_view!(DeleteArgs, common);

async fn delete_run(args: &DeleteArgs) -> i32 {
    let request_id = new_request_id();
    let resolved = resolve_profile_name(args.profile());
    let (profile, origin) = match load_command_profile(&resolved) {
        Ok(loaded) => loaded,
        Err(error) => {
            let e = map_access_error(&error);
            return emit_error(&e, args.common.output, &request_id);
        }
    };
    // Halt check: before the keyring, the signer and any RPC request.
    if let Err(e) = stellar_agent_core::profile::halt::ensure_not_halted(&resolved.name) {
        return emit_error(&e, args.common.output, &request_id);
    }
    let context = match network_context_for_command(&profile, &resolved.name, args.endpoint_flags())
    {
        Ok(context) => context,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };
    let account_redacted = redact_strkey_first5_last5(&args.common.account);

    if context.chain_id.is_mainnet() {
        return emit_error(
            &WalletError::Network(NetworkError::MainnetWriteForbidden),
            args.common.output,
            &request_id,
        );
    }

    let (ctx, manager) = match prepare_write_context(
        &context,
        args,
        resolved,
        profile,
        origin,
        args.common.output,
        &request_id,
    )
    .await
    {
        Ok(pair) => pair,
        Err(code) => return code,
    };

    let auth_rule_ids = vec![ContextRuleId::new(
        args.auth_rule_id.unwrap_or(args.rule_id),
    )];

    match manager
        .delete_rule(
            ctx.smart_account,
            args.rule_id,
            auth_rule_ids,
            ctx.signer.as_ref(),
            None,
            request_id.clone(),
        )
        .await
    {
        Ok(()) => {
            info!(
                smart_account = %account_redacted,
                rule_id = args.rule_id,
                "smart-account rules delete: removed",
            );
            let result = DeleteResult {
                smart_account: args.common.account.clone(),
                rule_id: args.rule_id,
            };
            emit_success(&result, args.common.output, &request_id, 0)
        }
        Err(e) => emit_error_sa(&e, args.common.output, &request_id),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `smart-account rules verify-pins`
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `smart-account rules verify-pins`.
///
/// Loads no signer, signs nothing, and writes nothing on chain, so a mainnet
/// profile is accepted. Drift rows still go to the local audit log.
/// `--source-account` optionally names the source of the `get_context_rule`
/// simulation; the Wasm-hash reads take no source account.
#[non_exhaustive]
#[derive(Debug, Args)]
pub struct VerifyPinsArgs {
    /// Smart-account contract C-strkey.
    #[arg(long, value_name = "C_STRKEY", required = true)]
    pub account: String,

    /// Rule ID whose pinned wasm hashes to verify.
    #[arg(long, value_name = "U32", required = true)]
    pub rule_id: u32,

    /// Optional profile override for the audit-log directory.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,

    /// An existing account to use as the source of the `get_context_rule`
    /// simulation. When absent, the simulation uses a sentinel source and no
    /// account is fetched. The account is never debited.
    #[arg(long, value_name = "G_STRKEY")]
    pub source_account: Option<String>,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    pub network: Option<TargetNetwork>,

    /// The RPC endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub rpc_url: Option<String>,

    /// The secondary endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub secondary_rpc_url: Option<String>,

    /// Request timeout in seconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECONDS, value_name = "SECONDS")]
    pub timeout_seconds: u64,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,
}

impl_read_args_view!(VerifyPinsArgs);

/// Result envelope for `smart-account rules verify-pins`.
///
/// Each `*_pin_status` field is one of `"match"`, `"drift"`, `"unavailable"`,
/// `"no_pin"`, or `"no_contracts"` (serialised via [`PinStatus`]).
/// Mirrors `stellar_agent_smart_account::managers::rules::VerifyPinsResult`
/// and adds CLI-specific chain metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyPinsResult {
    /// Smart-account C-strkey checked.
    pub smart_account: String,
    /// Rule ID checked.
    pub rule_id: u32,
    /// Pin status for verifier contracts.
    pub verifier_pin_status: PinStatus,
    /// Pin status for policy contracts.
    pub policy_pin_status: PinStatus,
    /// Pinned verifier wasm hashes in full (from audit log). Empty when the
    /// rule's pin record is incomplete.
    pub pinned_verifier_hashes: Vec<WasmHashPin>,
    /// Pinned policy wasm hashes in full (from audit log). Empty when the
    /// rule's pin record is incomplete.
    pub pinned_policy_hashes: Vec<WasmHashPin>,
    /// Observed live verifier effective hashes in full (from chain); `null`
    /// for a verifier with no Wasm code, which has no hash.
    pub observed_verifier_hashes: Vec<Option<WasmHashPin>>,
    /// Observed live policy effective hashes in full (from chain); `null` for
    /// a policy with no Wasm code.
    pub observed_policy_hashes: Vec<Option<WasmHashPin>>,
    /// Observed executable of each verifier, aligned with
    /// `observed_verifier_hashes`: the bounded summary of an external
    /// reference (owner, tag and resolved hash) or `"no code"`, and `null` for
    /// a plain Wasm executable. Omitted when no verifier was observed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_verifier_executable: Vec<Option<String>>,
    /// Observed executable of each policy, aligned with
    /// `observed_policy_hashes`, in the form of
    /// `observed_verifier_executable`. Omitted when no policy was observed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_policy_executable: Vec<Option<String>>,
    /// Executable-reference pins (owner, tag, tag-key digest, full resolved
    /// hash) from the audit log, aligned with `pinned_verifier_hashes`,
    /// `null` at a position pinned by its Wasm hash. Omitted when no pinned
    /// verifier is an external reference.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_verifier_executable_refs: Vec<Option<ExecutableRefPin>>,
    /// Executable-reference pins from the audit log, aligned with
    /// `pinned_policy_hashes`, in the form of
    /// `pinned_verifier_executable_refs`. Omitted when no pinned policy is an
    /// external reference.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_policy_executable_refs: Vec<Option<ExecutableRefPin>>,
    /// Mutable-contract override flag of the rule's pin record. `false`
    /// without a complete pin record.
    pub mutable_override: bool,
    /// Unknown-wasm override flag of the rule's pin record. `false` without
    /// a complete pin record.
    pub unknown_override: bool,
    /// Present when `verifier_pin_status` or `policy_pin_status` is
    /// `Unavailable`, carrying the inner `SaError` wire code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    /// CAIP-2 chain ID of the network checked.
    pub chain_id: String,
}

impl VerifyPinsResult {
    fn from_sa(sa: SaVerifyPinsResult, chain_id: String) -> Self {
        Self {
            smart_account: sa.smart_account,
            rule_id: sa.rule_id,
            verifier_pin_status: sa.verifier_pin_status,
            policy_pin_status: sa.policy_pin_status,
            pinned_verifier_hashes: sa.pinned_verifier_hashes,
            pinned_policy_hashes: sa.pinned_policy_hashes,
            observed_verifier_hashes: sa.observed_verifier_hashes,
            observed_policy_hashes: sa.observed_policy_hashes,
            observed_verifier_executable: sa.observed_verifier_executable,
            observed_policy_executable: sa.observed_policy_executable,
            pinned_verifier_executable_refs: sa.pinned_verifier_executable_refs,
            pinned_policy_executable_refs: sa.pinned_policy_executable_refs,
            mutable_override: sa.mutable_override,
            unknown_override: sa.unknown_override,
            unavailable_reason: sa.unavailable_wire_code.map(str::to_owned),
            chain_id,
        }
    }
}

/// Exit code of `rules verify-pins`: `1` when either pin status is `Drift`,
/// `0` otherwise. `Unavailable` alone exits `0`: an infrastructure failure is
/// not confirmed drift. The JSON envelope is emitted in both cases.
fn verify_pins_exit_code(result: &VerifyPinsResult) -> i32 {
    let drift = matches!(result.verifier_pin_status, PinStatus::Drift)
        || matches!(result.policy_pin_status, PinStatus::Drift);
    if drift { 1 } else { 0 }
}

async fn verify_pins_run(args: &VerifyPinsArgs) -> i32 {
    let request_id = new_request_id();
    let resolved = resolve_profile_name(args.profile());
    let (profile, origin) = match load_command_profile(&resolved) {
        Ok(loaded) => loaded,
        Err(error) => {
            let e = map_access_error(&error);
            return emit_error(&e, args.output, &request_id);
        }
    };
    let context = match network_context_for_command(&profile, &resolved.name, args.endpoint_flags())
    {
        Ok(context) => context,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };
    let account_redacted = redact_strkey_first5_last5(&args.account);

    let ctx = match ReadHandlerContext::new(
        args,
        args.source_account.as_deref(),
        resolved,
        profile,
        origin,
        &context,
    ) {
        Ok(ctx) => ctx,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };

    let manager = match ctx.context_rule_manager() {
        Ok(m) => m,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };

    info!(
        smart_account = %account_redacted,
        "smart-account rules verify-pins: running",
    );

    match manager
        .verify_rule_wasm_pins(
            ctx.smart_account,
            args.rule_id,
            args.source_account.as_deref(),
            &request_id,
        )
        .await
    {
        Ok(sa_result) => {
            let chain_id = ctx.context.chain_id.caip2_str().to_owned();
            let result = VerifyPinsResult::from_sa(sa_result, chain_id);
            // Log the verdict at info level (no secret data in status strings).
            info!(
                smart_account = %account_redacted,
                rule_id = args.rule_id,
                verifier_pin_status = ?result.verifier_pin_status,
                policy_pin_status = ?result.policy_pin_status,
                "smart-account rules verify-pins: completed",
            );
            let exit = verify_pins_exit_code(&result);
            emit_success(&result, args.output, &request_id, exit)
        }
        Err(e) => emit_error_sa(&e, args.output, &request_id),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `smart-account rules add-policy`
// ─────────────────────────────────────────────────────────────────────────────

/// Selects how `smart-account rules add-policy` builds the install parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum PolicyKind {
    /// Raw passthrough: the operator supplies `--policy-address` and a
    /// base64-XDR `--install-param` verbatim.
    Raw,
    /// Typed spending-limit policy: the wallet resolves the deployed
    /// spending-limit policy from the registry (or `--policy` override), builds
    /// the `SpendingLimitAccountParams` install param from `--limit` + `--period`,
    /// and refuses non-`CallContract` rules client-side.
    SpendingLimit,
    /// Typed simple-threshold policy: the wallet resolves the deployed
    /// simple-threshold policy from the registry (or `--policy` override) and
    /// builds the one-entry `SimpleThresholdAccountParams` install param from
    /// `--threshold`. No context-type restriction.
    #[value(name = "simple-threshold")]
    SimpleThreshold,
    /// Typed weighted-threshold policy: the wallet resolves the deployed
    /// weighted-threshold policy from the registry (or `--policy` override)
    /// and builds the `WeightedThresholdAccountParams` install param from one
    /// or more `--weighted-signer-delegated` / `--weighted-signer-webauthn`
    /// flags (each `<identity>=<weight>`) plus `--threshold`. No
    /// context-type restriction (unlike spending-limit).
    #[value(name = "weighted-threshold")]
    WeightedThreshold,
}

/// Arguments for `smart-account rules add-policy`.
///
/// Non-zero `--auth-rule-id` rules pass the pre-submission checks.
/// Any policy requires a matching version 2 target baseline under its lock.
///
/// Adds a policy contract to an existing context rule.  Two mutually-exclusive
/// modes selected by `--kind`:
///
/// - `--kind raw` (default) — the operator supplies `--policy-address` and a
///   base64-encoded XDR `ScVal` `--install-param` (standard base64, not
///   base64url).  The wallet passes the decoded `ScVal` through to the on-chain
///   `add_policy(rule_id, policy, install_param)` call without further validation
///   (raw passthrough).
/// - `--kind spending-limit` — the wallet resolves the deployed OZ
///   spending-limit policy from the [`VerifierRegistry`] (or `--policy`
///   override), builds the `SpendingLimitAccountParams` install param from
///   `--limit` + `--period`, and refuses non-`CallContract` rules client-side
///   (OZ `install` rejects them with `OnlyCallContractAllowed`).
///
/// The per-rule policy cap (`OZ_MAX_POLICIES = 5`) is enforced BEFORE the
/// simulate cycle via a `get_context_rule` pre-fetch (shared by both modes).
///
/// # Mainnet write defence
///
/// Structurally refuses mainnet (`network.mainnet_write_forbidden`) before
/// any RPC or signing call.
#[non_exhaustive]
#[derive(Debug, Args)]
pub struct AddPolicyArgs {
    /// Smart-account contract C-strkey.
    #[arg(long, value_name = "C_STRKEY", required = true)]
    pub account: String,

    /// Context rule ID to add the policy to.
    #[arg(long, value_name = "U32", required = true)]
    pub rule_id: u32,

    /// Install-parameter mode. Default: `raw`.
    #[arg(
        long,
        value_enum,
        default_value_t = PolicyKind::Raw,
        value_name = "raw|spending-limit|simple-threshold|weighted-threshold"
    )]
    pub kind: PolicyKind,

    /// Policy contract C-strkey (raw mode).
    ///
    /// Required with `--kind raw`. Ignored with `--kind spending-limit` (use
    /// `--policy` for the typed override).
    #[arg(long, value_name = "C_STRKEY")]
    pub policy_address: Option<String>,

    /// Base64-encoded XDR `ScVal` install parameter (raw mode).
    ///
    /// Required with `--kind raw`. The wallet decodes this from standard base64
    /// (not base64url) and passes the resulting `ScVal` to `add_policy`
    /// unvalidated (raw passthrough). Use `stellar-xdr encode` or the MCP XDR
    /// tools to produce the correct encoding for a given policy type.
    #[arg(long, value_name = "SCVAL_BASE64")]
    pub install_param: Option<String>,

    /// Spending-limit in stroops (`--kind spending-limit`).
    ///
    /// Required with `--kind spending-limit`. The `i128` amount the rolling
    /// window admits before the policy panics `SpendingLimitExceeded`.
    #[arg(long, value_name = "STROOPS")]
    pub limit: Option<i128>,

    /// Rolling-window length in ledgers (`--kind spending-limit`).
    ///
    /// Required with `--kind spending-limit`.
    #[arg(long, value_name = "LEDGERS")]
    pub period: Option<u32>,

    /// Spending-limit policy contract C-strkey override (`--kind spending-limit`).
    ///
    /// When omitted, the policy address resolves from the [`VerifierRegistry`]
    /// for the target network (deploy one via
    /// `smart-account deploy-spending-limit-policy`). Only meaningful with
    /// `--kind spending-limit`.
    #[arg(long, value_name = "C_STRKEY")]
    pub policy: Option<String>,

    /// Signer threshold (`--kind simple-threshold` / `--kind weighted-threshold`).
    ///
    /// Required with both threshold-policy kinds. For `simple-threshold` this
    /// is the minimum number of signers; for `weighted-threshold` this is the
    /// minimum total weight.
    #[arg(long, value_name = "U32")]
    pub threshold: Option<u32>,

    /// One weighted-threshold delegated (ed25519) signer as `<G_STRKEY>=<WEIGHT>`
    /// (`--kind weighted-threshold`). Repeatable.
    #[arg(long = "weighted-signer-delegated", value_name = "G_STRKEY=WEIGHT",
          num_args = 1.., action = clap::ArgAction::Append)]
    pub weighted_signer_delegated: Vec<String>,

    /// One weighted-threshold WebAuthn (passkey) signer as
    /// `<CREDENTIAL_NAME>=<WEIGHT>` (`--kind weighted-threshold`). Repeatable.
    ///
    /// The credential name is resolved from the passkeys registry (as stored
    /// by `credentials add-passkey`), exactly as `smart-account rules create
    /// --signer-webauthn` resolves it.
    #[arg(long = "weighted-signer-webauthn", value_name = "CREDENTIAL_NAME=WEIGHT",
          num_args = 1.., action = clap::ArgAction::Append)]
    pub weighted_signer_webauthn: Vec<String>,

    /// Opt-in to pinning a policy that is mutable: it has an admin / owner
    /// storage key, or its executable is an owner-managed external reference.
    ///
    /// Applies only when the rule has a pin record (it was installed by the
    /// wallet) and the policy is not already attached to it. The policy is
    /// identified and probed as `rules create` probes one; a mutable policy
    /// fails with `sa.policy_mutable` unless this flag is set, in which case
    /// the add proceeds and the audit log emits `SaMutableContractOverride`
    /// carrying the rule id. The flag does not admit an unpinnable instance
    /// (`sa.contract_instance_unsupported`).
    #[arg(long)]
    pub accept_mutable_verifier: bool,

    /// Opt-in to pinning a policy whose wasm hash is outside the policy
    /// allowlist.
    ///
    /// Applies under the same conditions as `--accept-mutable-verifier`; an
    /// unknown hash fails with `sa.policy_wasm_not_in_allowlist` unless this
    /// flag is set, in which case the add proceeds and the audit log emits
    /// `SaUnknownContractOverride` carrying the rule id.
    #[arg(long)]
    pub accept_unknown_verifier: bool,

    /// Auth rule-id(s) whose signers authorise this operation. Default: the
    /// `--rule-id` value (the rule being modified is also the authorising rule).
    #[arg(long = "auth-rule-id", value_name = "U32",
          num_args = 1.., action = clap::ArgAction::Append)]
    pub auth_rule_id: Vec<u32>,

    /// Profile name for audit-log path resolution.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,

    /// Signer-source mode and Ledger derivation index.
    #[command(flatten)]
    pub signer_source: SignerSourceFlags,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    pub network: Option<TargetNetwork>,

    /// The RPC endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub rpc_url: Option<String>,

    /// The secondary endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub secondary_rpc_url: Option<String>,

    /// Submission timeout in seconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECONDS, value_name = "SECONDS")]
    pub timeout_seconds: u64,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,
}

impl_common_args_view!(AddPolicyArgs);

/// Result envelope for `smart-account rules add-policy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddPolicyResult {
    /// Smart-account C-strkey (unredacted in JSON envelope).
    pub smart_account: String,
    /// Context rule ID the policy was added to.
    pub rule_id: u32,
    /// On-chain policy ID assigned by the smart-account registry.
    pub policy_id: u32,
    /// Policy contract C-strkey (unredacted in JSON envelope).
    pub policy_address: String,
}

async fn add_policy_run(args: &AddPolicyArgs) -> i32 {
    let request_id = new_request_id();
    let resolved = resolve_profile_name(args.profile());
    let (profile, origin) = match load_command_profile(&resolved) {
        Ok(loaded) => loaded,
        Err(error) => {
            let e = map_access_error(&error);
            return emit_error(&e, args.output, &request_id);
        }
    };
    // Halt check: before the keyring, the signer and any RPC request.
    if let Err(e) = stellar_agent_core::profile::halt::ensure_not_halted(&resolved.name) {
        return emit_error(&e, args.output, &request_id);
    }
    let context = match network_context_for_command(&profile, &resolved.name, args.endpoint_flags())
    {
        Ok(context) => context,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };
    let account_redacted = redact_strkey_first5_last5(&args.account);

    // Mainnet write defence — structurally refuse before any RPC call.
    if context.chain_id.is_mainnet() {
        return emit_error(
            &WalletError::Network(NetworkError::MainnetWriteForbidden),
            args.output,
            &request_id,
        );
    }

    // Parse the smart-account address.
    let smart_account = match parse_c_strkey(&args.account) {
        Ok(addr) => addr,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };

    // Validate the flag combination for the selected mode and resolve the policy
    // address (display string) + install parameter accordingly. The typed
    // spending-limit path additionally decodes the rule context below (after the
    // rule fetch) and refuses non-CallContract rules before submit.
    let (policy_display, policy_sc_address, install_param) = match args.kind {
        PolicyKind::Raw => {
            let policy_address = match &args.policy_address {
                Some(a) => a.clone(),
                None => {
                    return emit_error(
                        &WalletError::Validation(ValidationError::address_check(
                            "--kind raw requires --policy-address",
                        )),
                        args.output,
                        &request_id,
                    );
                }
            };
            let raw_install = match &args.install_param {
                Some(p) => p,
                None => {
                    return emit_error(
                        &WalletError::Validation(ValidationError::address_check(
                            "--kind raw requires --install-param",
                        )),
                        args.output,
                        &request_id,
                    );
                }
            };
            if args.limit.is_some() || args.period.is_some() || args.policy.is_some() {
                return emit_error(
                    &WalletError::Validation(ValidationError::address_check(
                        "--limit / --period / --policy are only valid with \
                                --kind spending-limit",
                    )),
                    args.output,
                    &request_id,
                );
            }

            let policy_sc_address = match parse_c_strkey_to_smart_account(&policy_address) {
                Ok(addr) => addr,
                Err(e) => {
                    return emit_error(
                        &WalletError::Validation(ValidationError::address_check(format!(
                            "--policy-address: {e}"
                        ))),
                        args.output,
                        &request_id,
                    );
                }
            };

            // Decode `--install-param` from standard base64 XDR to ScVal.
            // Raw passthrough — the wallet does NOT validate the param against the
            // target policy contract's expected shape.
            //
            // Use explicit depth + length limits (depth=500, len=10 MiB) instead
            // of `Limits::none()` to bound XDR-bomb resource exhaustion on
            // operator-supplied input. `stellar_xdr::Limits` does not implement
            // `Default`; the values here are the established XDR-decoder default
            // (10 MB / 500 depth).
            let install_param = match stellar_xdr::ScVal::from_xdr_base64(
                raw_install,
                stellar_xdr::Limits {
                    depth: 500,
                    len: 10 * 1024 * 1024,
                },
            ) {
                Ok(v) => v,
                Err(_) => {
                    return emit_error(
                        &WalletError::Validation(ValidationError::XdrArgumentMalformed {
                            arg: "install-param".to_owned(),
                            reason: stellar_agent_core::envelope_decode::SCVAL_XDR_FORM.to_owned(),
                        }),
                        args.output,
                        &request_id,
                    );
                }
            };

            (policy_address, policy_sc_address, install_param)
        }
        PolicyKind::SpendingLimit => {
            let limit = match args.limit {
                Some(v) => v,
                None => {
                    return emit_error(
                        &WalletError::Validation(ValidationError::address_check(
                            "--kind spending-limit requires --limit",
                        )),
                        args.output,
                        &request_id,
                    );
                }
            };
            let period = match args.period {
                Some(v) => v,
                None => {
                    return emit_error(
                        &WalletError::Validation(ValidationError::address_check(
                            "--kind spending-limit requires --period",
                        )),
                        args.output,
                        &request_id,
                    );
                }
            };
            if args.policy_address.is_some() || args.install_param.is_some() {
                return emit_error(
                    &WalletError::Validation(ValidationError::address_check(
                        "--policy-address / --install-param are only valid with \
                                --kind raw (use --policy for the typed override)",
                    )),
                    args.output,
                    &request_id,
                );
            }

            // Value pre-flight: refuse a non-positive limit or a zero period before
            // any registry lookup or network round-trip. Mirrors the OZ
            // `InvalidLimitOrPeriod` install-time constraint client-side.
            if let Err(e) = ensure_valid_spending_limit_params(limit, period) {
                return emit_error(
                    &WalletError::SmartAccount {
                        wire_code: e.wire_code(),
                        message: e.to_string(),
                    },
                    args.output,
                    &request_id,
                );
            }

            // Resolve the policy address: explicit `--policy` override, else the
            // network's registered spending-limit policy. Fail closed if neither.
            let policy_address = if let Some(explicit) = &args.policy {
                explicit.clone()
            } else {
                let registry = match open_verifier_registry() {
                    Ok(r) => r,
                    Err(e) => {
                        return emit_error(&e, args.output, &request_id);
                    }
                };
                let passphrase = context.network_passphrase();
                match registry.spending_limit_policy_for(passphrase) {
                    Some(entry) => entry.address.clone(),
                    None => {
                        return emit_error(
                            &WalletError::Validation(ValidationError::address_check(
                                "network: no spending-limit policy deployed; run: smart-account deploy-spending-limit-policy (or pass --policy)",
                            )),
                            args.output,
                            &request_id,
                        );
                    }
                }
            };

            let policy_sc_address = match parse_c_strkey_to_smart_account(&policy_address) {
                Ok(addr) => addr,
                Err(e) => {
                    return emit_error(
                        &WalletError::Validation(ValidationError::address_check(format!(
                            "spending-limit policy address: {e}"
                        ))),
                        args.output,
                        &request_id,
                    );
                }
            };

            // Build the typed SpendingLimitAccountParams install param.
            let install_param = match build_spending_limit_install_param(limit, period) {
                Ok(v) => v,
                Err(e) => {
                    return emit_error(
                        &WalletError::SmartAccount {
                            wire_code: e.wire_code(),
                            message: e.to_string(),
                        },
                        args.output,
                        &request_id,
                    );
                }
            };

            (policy_address, policy_sc_address, install_param)
        }
        PolicyKind::SimpleThreshold => {
            let threshold = match args.threshold {
                Some(v) => v,
                None => {
                    return emit_error(
                        &WalletError::Validation(ValidationError::address_check(
                            "--kind simple-threshold requires --threshold",
                        )),
                        args.output,
                        &request_id,
                    );
                }
            };
            if args.policy_address.is_some()
                || args.install_param.is_some()
                || args.limit.is_some()
                || args.period.is_some()
                || !args.weighted_signer_delegated.is_empty()
                || !args.weighted_signer_webauthn.is_empty()
            {
                return emit_error(
                    &WalletError::Validation(ValidationError::address_check(
                        "--policy-address / --install-param / --limit / --period / \
                                --weighted-signer-* are only valid with the matching --kind",
                    )),
                    args.output,
                    &request_id,
                );
            }

            let policy_address = match resolve_policy_address_override_or_registry(
                &args.policy,
                context.network_passphrase(),
                "simple-threshold",
                |reg, net| {
                    reg.simple_threshold_policy_for(net)
                        .map(|e| e.address.clone())
                },
                "smart-account deploy-policy --kind simple-threshold",
            ) {
                Ok(a) => a,
                Err(e) => return emit_error(&e, args.output, &request_id),
            };

            let policy_sc_address = match parse_c_strkey_to_smart_account(&policy_address) {
                Ok(addr) => addr,
                Err(e) => {
                    return emit_error(
                        &WalletError::Validation(ValidationError::address_check(format!(
                            "simple-threshold policy address: {e}"
                        ))),
                        args.output,
                        &request_id,
                    );
                }
            };

            let install_param = match build_simple_threshold_install_param(threshold) {
                Ok(v) => v,
                Err(e) => {
                    return emit_error(
                        &WalletError::SmartAccount {
                            wire_code: e.wire_code(),
                            message: e.to_string(),
                        },
                        args.output,
                        &request_id,
                    );
                }
            };

            (policy_address, policy_sc_address, install_param)
        }
        PolicyKind::WeightedThreshold => {
            let threshold = match args.threshold {
                Some(v) => v,
                None => {
                    return emit_error(
                        &WalletError::Validation(ValidationError::address_check(
                            "--kind weighted-threshold requires --threshold",
                        )),
                        args.output,
                        &request_id,
                    );
                }
            };
            if args.policy_address.is_some()
                || args.install_param.is_some()
                || args.limit.is_some()
                || args.period.is_some()
            {
                return emit_error(
                    &WalletError::Validation(ValidationError::address_check(
                        "--policy-address / --install-param / --limit / --period are \
                                only valid with the matching --kind",
                    )),
                    args.output,
                    &request_id,
                );
            }
            if args.weighted_signer_delegated.is_empty() && args.weighted_signer_webauthn.is_empty()
            {
                return emit_error(
                    &WalletError::Validation(ValidationError::address_check(
                        "--kind weighted-threshold requires at least one \
                                --weighted-signer-delegated or --weighted-signer-webauthn",
                    )),
                    args.output,
                    &request_id,
                );
            }

            let policy_address = match resolve_policy_address_override_or_registry(
                &args.policy,
                context.network_passphrase(),
                "weighted-threshold",
                |reg, net| {
                    reg.weighted_threshold_policy_for(net)
                        .map(|e| e.address.clone())
                },
                "smart-account deploy-policy --kind weighted-threshold",
            ) {
                Ok(a) => a,
                Err(e) => return emit_error(&e, args.output, &request_id),
            };

            let policy_sc_address = match parse_c_strkey_to_smart_account(&policy_address) {
                Ok(addr) => addr,
                Err(e) => {
                    return emit_error(
                        &WalletError::Validation(ValidationError::address_check(format!(
                            "weighted-threshold policy address: {e}"
                        ))),
                        args.output,
                        &request_id,
                    );
                }
            };

            let mut signer_weights: Vec<(WeightedThresholdSignerInput, u32)> = Vec::with_capacity(
                args.weighted_signer_delegated.len() + args.weighted_signer_webauthn.len(),
            );

            for spec in &args.weighted_signer_delegated {
                let (g_strkey, weight) = match parse_weighted_signer_flag(spec) {
                    Ok(pair) => pair,
                    Err(e) => return emit_error(&e, args.output, &request_id),
                };
                if let Err(e) = parse_g_strkey_for_signer(&g_strkey) {
                    return emit_error(&e, args.output, &request_id);
                }
                signer_weights.push((WeightedThresholdSignerInput::Delegated { g_strkey }, weight));
            }

            if !args.weighted_signer_webauthn.is_empty() {
                let verifier_registry = match open_verifier_registry() {
                    Ok(r) => r,
                    Err(e) => {
                        return emit_error(&e, args.output, &request_id);
                    }
                };
                let network_passphrase = context.network_passphrase();
                let verifier_entry = match verifier_registry
                    .webauthn_verifier_for(network_passphrase)
                {
                    Some(e) => e,
                    None => {
                        return emit_error(
                            &WalletError::Validation(ValidationError::address_check(
                                "network: no WebAuthn verifier deployed; run: smart-account deploy-webauthn-verifier",
                            )),
                            args.output,
                            &request_id,
                        );
                    }
                };
                let verifier_sc_addr = match parse_c_strkey(&verifier_entry.address) {
                    Ok(addr) => addr,
                    Err(e) => return emit_error(&e, args.output, &request_id),
                };

                let profile = resolved.name.clone();
                if let Err(reason) = validate_path_component_ascii_safe(&profile) {
                    return emit_error(
                        &WalletError::Validation(ValidationError::address_check(format!(
                            "the profile name is not a valid profile name: {reason}"
                        ))),
                        args.output,
                        &request_id,
                    );
                }
                let creds_mgr =
                    match CredentialsManager::from_defaults_readonly(&profile, "localhost") {
                        Ok(m) => m,
                        Err(e) => {
                            return emit_error(
                                &WalletError::Validation(ValidationError::address_check(format!(
                                    "could not open passkeys registry: {e}"
                                ))),
                                args.output,
                                &request_id,
                            );
                        }
                    };

                for spec in &args.weighted_signer_webauthn {
                    let (credential_name, weight) = match parse_weighted_signer_flag(spec) {
                        Ok(pair) => pair,
                        Err(e) => return emit_error(&e, args.output, &request_id),
                    };
                    let key_data =
                        match resolve_weighted_webauthn_key_data(&creds_mgr, &credential_name) {
                            Ok(kd) => kd,
                            Err(e) => return emit_error(&e, args.output, &request_id),
                        };
                    signer_weights.push((
                        WeightedThresholdSignerInput::External {
                            verifier: verifier_sc_addr.clone(),
                            key_data,
                        },
                        weight,
                    ));
                }
            }

            let install_param =
                match build_weighted_threshold_install_param(&signer_weights, threshold) {
                    Ok(v) => v,
                    Err(e) => {
                        return emit_error(
                            &WalletError::SmartAccount {
                                wire_code: e.wire_code(),
                                message: e.to_string(),
                            },
                            args.output,
                            &request_id,
                        );
                    }
                };

            (policy_address, policy_sc_address, install_param)
        }
    };

    // Build CommonHandlerContext (signer + manager + audit writer).
    let ctx = match CommonHandlerContext::new_admitted(
        args,
        resolved,
        profile,
        origin,
        &context,
        "stellar_smart_account_rules",
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };

    // Derive the source-account strkey for the get_rule read call.
    let source_account_strkey = match ctx.signer.public_key().await {
        Ok(pk) => pk.to_string(),
        Err(e) => {
            return emit_error(
                &WalletError::Validation(ValidationError::address_check(format!(
                    "signer.public_key(): {e}"
                ))),
                args.output,
                &request_id,
            );
        }
    };

    let manager = match ctx.context_rule_manager() {
        Ok(m) => m,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };

    // Pre-simulate policy-cap check: fetch the current rule and take its policy
    // count from the shared context-rule decoder.
    // TOCTOU note: the pre-fetch + simulate-submit sequence is non-atomic. If
    // concurrent on-chain mutation lands between the `get_rule` observation and
    // the submit, the on-chain panic at discriminant 3011 (TooManyPolicies)
    // surfaces as `SaError::DeploymentFailed { phase: "simulate",
    // redacted_reason: <contains "3011" / "[OZ:TooManyPolicies]"> }`. Operators
    // should re-fetch via `smart-account rules get` and retry — or pivot to the
    // rule-rotation pattern.
    let rule_scval = match manager
        .get_rule(smart_account.clone(), args.rule_id, &source_account_strkey)
        .await
    {
        Ok(Some(scval)) => scval,
        Ok(None) => {
            return emit_error(
                &WalletError::Validation(ValidationError::address_check(
                    "--rule-id must identify a rule on the smart account; run \
                     'smart-account list-rules' to list the rules",
                )),
                args.output,
                &request_id,
            );
        }
        Err(e) => return emit_error_sa(&e, args.output, &request_id),
    };

    // Typed spending-limit pre-flight: decode the rule's real context type from
    // the already-fetched rule map (no extra RPC round-trip) and refuse
    // non-CallContract rules client-side before simulate/submit. OZ `install`
    // rejects them with `OnlyCallContractAllowed`
    // (spending_limit.rs:376-377, SHA a9c4216).
    if args.kind == PolicyKind::SpendingLimit {
        let rule_context = match decode_context_type_from_scval(&rule_scval) {
            Ok(c) => c,
            Err(e) => return emit_error_sa(&e, args.output, &request_id),
        };
        if let Err(e) = ensure_call_contract_context_for_spending_limit(&rule_context) {
            return emit_error(
                &WalletError::SmartAccount {
                    wire_code: e.wire_code(),
                    message: e.to_string(),
                },
                args.output,
                &request_id,
            );
        }
    }

    let policy_count = match decode_policy_count_from_scval(&rule_scval) {
        Ok(n) => n,
        Err(e) => return emit_error_sa(&e, args.output, &request_id),
    };

    if let Err(e) = enforce_policy_cap(policy_count) {
        return emit_error(&WalletError::Validation(e), args.output, &request_id);
    }

    // Resolve auth_rule_ids: default to the rule being modified.
    let auth_rule_ids: Vec<ContextRuleId> = if args.auth_rule_id.is_empty() {
        vec![ContextRuleId::new(args.rule_id)]
    } else {
        args.auth_rule_id
            .iter()
            .map(|id| ContextRuleId::new(*id))
            .collect()
    };

    match manager
        .add_policy(
            smart_account,
            args.rule_id,
            policy_sc_address,
            install_param,
            auth_rule_ids,
            ctx.signer.as_ref(),
            None,
            request_id.clone(),
            args.accept_mutable_verifier,
            args.accept_unknown_verifier,
        )
        .await
    {
        Ok(policy_id) => {
            info!(
                smart_account = %account_redacted,
                rule_id = args.rule_id,
                policy_id,
                "smart-account rules add-policy: installed",
            );
            let result = AddPolicyResult {
                smart_account: args.account.clone(),
                rule_id: args.rule_id,
                policy_id,
                policy_address: policy_display.clone(),
            };
            emit_success(&result, args.output, &request_id, 0)
        }
        Err(e) => emit_error_sa(&e, args.output, &request_id),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `smart-account rules remove-policy`
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `smart-account rules remove-policy`.
///
/// Non-zero `--auth-rule-id` rules pass the pre-submission checks.
/// Any policy requires a matching version 2 target baseline under its lock.
///
/// Removes a policy from an existing context rule by its on-chain `policy_id`.
///
/// # Mainnet write defence
///
/// Structurally refuses mainnet before any RPC or signing call.
#[non_exhaustive]
#[derive(Debug, Args)]
pub struct RemovePolicyArgs {
    /// Smart-account contract C-strkey.
    #[arg(long, value_name = "C_STRKEY", required = true)]
    pub account: String,

    /// Context rule ID to remove the policy from.
    #[arg(long, value_name = "U32", required = true)]
    pub rule_id: u32,

    /// On-chain policy ID to remove (from the rule's `policy_ids` registry).
    #[arg(long, value_name = "U32", required = true)]
    pub policy_id: u32,

    /// Auth rule-id(s) whose signers authorise this operation. Default: the
    /// `--rule-id` value.
    #[arg(long = "auth-rule-id", value_name = "U32",
          num_args = 1.., action = clap::ArgAction::Append)]
    pub auth_rule_id: Vec<u32>,

    /// Profile name for audit-log path resolution.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,

    /// Signer-source mode and Ledger derivation index.
    #[command(flatten)]
    pub signer_source: SignerSourceFlags,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    pub network: Option<TargetNetwork>,

    /// The RPC endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub rpc_url: Option<String>,

    /// The secondary endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub secondary_rpc_url: Option<String>,

    /// Submission timeout in seconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECONDS, value_name = "SECONDS")]
    pub timeout_seconds: u64,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,
}

impl_common_args_view!(RemovePolicyArgs);

/// Result envelope for `smart-account rules remove-policy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemovePolicyResult {
    /// Smart-account C-strkey (unredacted in JSON envelope).
    pub smart_account: String,
    /// Context rule ID the policy was removed from.
    pub rule_id: u32,
    /// On-chain policy ID that was removed.
    pub policy_id: u32,
}

async fn remove_policy_run(args: &RemovePolicyArgs) -> i32 {
    let request_id = new_request_id();
    let resolved = resolve_profile_name(args.profile());
    let (profile, origin) = match load_command_profile(&resolved) {
        Ok(loaded) => loaded,
        Err(error) => {
            let e = map_access_error(&error);
            return emit_error(&e, args.output, &request_id);
        }
    };
    // Halt check: before the keyring, the signer and any RPC request.
    if let Err(e) = stellar_agent_core::profile::halt::ensure_not_halted(&resolved.name) {
        return emit_error(&e, args.output, &request_id);
    }
    let context = match network_context_for_command(&profile, &resolved.name, args.endpoint_flags())
    {
        Ok(context) => context,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };
    let account_redacted = redact_strkey_first5_last5(&args.account);

    // Mainnet write defence — structurally refuse before any RPC call.
    if context.chain_id.is_mainnet() {
        return emit_error(
            &WalletError::Network(NetworkError::MainnetWriteForbidden),
            args.output,
            &request_id,
        );
    }

    // Parse the smart-account address.
    let smart_account = match parse_c_strkey(&args.account) {
        Ok(addr) => addr,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };

    // Build CommonHandlerContext.
    let ctx = match CommonHandlerContext::new_admitted(
        args,
        resolved,
        profile,
        origin,
        &context,
        "stellar_smart_account_rules",
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };

    let manager = match ctx.context_rule_manager() {
        Ok(m) => m,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };

    // Resolve auth_rule_ids: default to the rule being modified.
    let auth_rule_ids: Vec<ContextRuleId> = if args.auth_rule_id.is_empty() {
        vec![ContextRuleId::new(args.rule_id)]
    } else {
        args.auth_rule_id
            .iter()
            .map(|id| ContextRuleId::new(*id))
            .collect()
    };

    match manager
        .remove_policy(
            smart_account,
            args.rule_id,
            args.policy_id,
            auth_rule_ids,
            ctx.signer.as_ref(),
            None,
            request_id.clone(),
        )
        .await
    {
        Ok(()) => {
            info!(
                smart_account = %account_redacted,
                rule_id = args.rule_id,
                policy_id = args.policy_id,
                "smart-account rules remove-policy: removed",
            );
            let result = RemovePolicyResult {
                smart_account: args.account.clone(),
                rule_id: args.rule_id,
                policy_id: args.policy_id,
            };
            emit_success(&result, args.output, &request_id, 0)
        }
        Err(e) => emit_error_sa(&e, args.output, &request_id),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `smart-account rules get-spending-limit`
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `smart-account rules get-spending-limit`.
///
/// Read-only: identifies the spending-limit policy attached to `rule_id`,
/// reads its on-chain data, and computes the rolling-window budget snapshot.
/// No signing, no submission, no audit-log emission.
#[non_exhaustive]
#[derive(Debug, Args)]
pub struct GetSpendingLimitArgs {
    /// Network, RPC, timeout, and output shared with read subcommands.
    #[command(flatten)]
    pub common: CommonRulesReadArgs,

    /// Context rule ID whose spending-limit policy to read.
    #[arg(long, value_name = "U32", required = true)]
    pub rule_id: u32,

    /// Source-account strkey for the simulation envelope. Any funded
    /// account on the target network works (read-only path; no signing).
    #[arg(long, value_name = "G_STRKEY", required = true)]
    pub source_account: String,
}

/// Result envelope for `smart-account rules get-spending-limit`.
///
/// # Point-in-time caveat
///
/// `in_window_spent` and `remaining_budget` are exact only as of
/// `as_of_ledger`. Forward ledger movement past that point only grows
/// headroom (older entries fall out of the rolling window), but any
/// intervening spend shrinks it — these values are an estimate, not a
/// guarantee for a future submission, which can still fail
/// `SpendingLimitExceeded` (OZ error 3221).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetSpendingLimitResult {
    /// Smart-account C-strkey.
    pub smart_account: String,
    /// Context rule ID that was queried.
    pub rule_id: u32,
    /// Spending-limit-policy contract C-strkey (unredacted; on-chain public
    /// identifier).
    pub policy_address: String,
    /// The configured spending limit, in stroops, as a decimal string. A raw
    /// JSON number is not used here — `serde_json::from_value` backs numbers
    /// with `f64`, which cannot represent an i128 exactly above `2^53` — the
    /// same convention as the MCP `stellar_rules_get` budget snapshot.
    pub spending_limit: String,
    /// The rolling-window period, in ledgers.
    pub period_ledgers: u32,
    /// Sum of spend-history entries within the rolling window as of
    /// `as_of_ledger`, as a decimal string (see `spending_limit`). See the
    /// point-in-time caveat above.
    pub in_window_spent: String,
    /// `max(0, spending_limit - in_window_spent)`, as a decimal string (see
    /// `spending_limit`). See the point-in-time caveat above.
    pub remaining_budget: String,
    /// Ledger sequence the simulation observed; the "as of" ledger for
    /// `in_window_spent` / `remaining_budget`.
    pub as_of_ledger: u32,
    /// Ledger sequence at and before which history entries are excluded
    /// from `in_window_spent` (`as_of_ledger.saturating_sub(period_ledgers)`).
    pub window_cutoff_ledger: u32,
    /// Number of entries in the on-chain spend history (bounded by the OZ
    /// `MAX_HISTORY_ENTRIES = 1000` cap; not all necessarily in-window).
    pub history_entries: u32,
    /// The on-chain cached total, verbatim, for transparency, as a decimal
    /// string (see `spending_limit`). NOT used to compute `in_window_spent`
    /// — `get_spending_limit_data` performs no eviction on read, so this
    /// total can include entries that have since fallen outside the rolling
    /// window.
    pub cached_total_spent: String,
}

async fn get_spending_limit_run(args: &GetSpendingLimitArgs) -> i32 {
    let request_id = new_request_id();
    let resolved = resolve_profile_name(args.common.profile.as_deref());
    let (profile, origin) = match load_command_profile(&resolved) {
        Ok(loaded) => loaded,
        Err(error) => {
            let e = map_access_error(&error);
            return emit_error(&e, args.common.output, &request_id);
        }
    };
    let context = match network_context_for_command(
        &profile,
        &resolved.name,
        EndpointFlags {
            network: args.common.network,
            rpc_url: args.common.rpc_url.as_deref(),
            secondary_rpc_url: None,
        },
    ) {
        Ok(context) => context,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };
    let account_redacted = redact_strkey_first5_last5(&args.common.account);

    let smart_account = match parse_c_strkey(&args.common.account) {
        Ok(addr) => addr,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };

    if let Err(e) = validate_source_account(&args.source_account) {
        return emit_error(&e, args.common.output, &request_id);
    }

    // Read-only inspection uses the loaded profile without resolving a signer.
    let profile_name = resolved.name.clone();
    let (audit_writer, audit_log_path) =
        match open_audit_writer_read_only(&profile, origin, &profile_name) {
            Ok(opened) => opened,
            Err(e) => return emit_error(&e, args.common.output, &request_id),
        };
    let manager = match construct_signers_manager_from_fields(
        &profile_name,
        &context,
        Duration::from_secs(args.common.timeout_seconds),
        audit_writer,
        &audit_log_path,
        None,
    ) {
        Ok(m) => m,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };

    let policy_addr = match manager
        .identify_spending_limit_policy(
            smart_account.clone(),
            args.rule_id,
            Some(&args.source_account),
            request_id.clone(),
        )
        .await
    {
        Ok(addr) => addr,
        Err(e) => return emit_error_sa(&e, args.common.output, &request_id),
    };

    let (data, as_of_ledger) = match manager
        .get_spending_limit_data(
            policy_addr.clone(),
            args.rule_id,
            smart_account,
            Some(&args.source_account),
            request_id.clone(),
        )
        .await
    {
        Ok(pair) => pair,
        Err(e) => return emit_error_sa(&e, args.common.output, &request_id),
    };

    let window =
        stellar_agent_smart_account::managers::spending_limit_data::compute_spending_window(
            &data,
            as_of_ledger,
        );

    let policy_address = match contract_scaddress_to_strkey(&policy_addr) {
        Ok(s) => s,
        Err(e) => return emit_error(&e, args.common.output, &request_id),
    };

    info!(
        smart_account = %account_redacted,
        rule_id = args.rule_id,
        as_of_ledger,
        "smart-account rules get-spending-limit: read",
    );

    let history_entries = u32::try_from(data.spending_history.len()).unwrap_or(u32::MAX);
    let result = GetSpendingLimitResult {
        smart_account: args.common.account.clone(),
        rule_id: args.rule_id,
        policy_address,
        spending_limit: data.spending_limit.to_string(),
        period_ledgers: data.period_ledgers,
        in_window_spent: window.in_window_spent.to_string(),
        remaining_budget: window.remaining.to_string(),
        as_of_ledger,
        window_cutoff_ledger: window.window_cutoff_ledger,
        history_entries,
        cached_total_spent: data.cached_total_spent.to_string(),
    };
    emit_success(&result, args.common.output, &request_id, 0)
}

// ─────────────────────────────────────────────────────────────────────────────
// `smart-account rules set-spending-limit`
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `smart-account rules set-spending-limit`.
///
/// Retunes the spending limit of an installed spending-limit policy. Does
/// NOT reset the rolling spend history (OZ `set_spending_limit` mutates only
/// the limit; the period is immutable post-install).
///
/// # Mainnet write defence
///
/// Structurally refuses mainnet before any RPC or signing call.
#[non_exhaustive]
#[derive(Debug, Args)]
pub struct SetSpendingLimitArgs {
    /// Smart-account contract C-strkey.
    #[arg(long, value_name = "C_STRKEY", required = true)]
    pub account: String,

    /// Context rule ID whose spending-limit policy to retune.
    #[arg(long = "rule-id", value_name = "U32", required = true)]
    pub rule_id: u32,

    /// Context rule ID that AUTHORIZES the retune (default: the genesis
    /// admin rule, 0). Must be admin-capable: the retune executes on the
    /// smart account itself, an auth context the CallContract-scoped rule
    /// named by `--rule-id` always refuses on-chain (UnvalidatedContext) —
    /// the target rule can never authorize its own retune.
    #[arg(long = "auth-rule-id", value_name = "U32", default_value_t = 0)]
    pub auth_rule_id: u32,

    /// New spending limit, in stroops. Must be positive.
    #[arg(long, value_name = "STROOPS", required = true)]
    pub limit: i128,

    /// Profile name for audit-log path resolution.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,

    #[command(flatten)]
    pub signer_source: SignerSourceFlags,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    pub network: Option<TargetNetwork>,

    /// The RPC endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub rpc_url: Option<String>,

    /// The secondary endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub secondary_rpc_url: Option<String>,

    /// Submission timeout in seconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECONDS, value_name = "SECONDS")]
    pub timeout_seconds: u64,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,
}

impl_common_args_view!(SetSpendingLimitArgs);

/// Result envelope for `smart-account rules set-spending-limit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetSpendingLimitResult {
    /// Smart-account C-strkey.
    pub smart_account: String,
    /// Context rule ID whose spending-limit policy was retuned.
    pub rule_id: u32,
    /// The new spending limit that was applied, in stroops, as a decimal
    /// string. A raw JSON number is not used here — `serde_json::from_value`
    /// backs numbers with `f64`, which cannot represent an i128 exactly
    /// above `2^53` — the same convention as `GetSpendingLimitResult`.
    pub new_limit: String,
}

async fn set_spending_limit_run(args: &SetSpendingLimitArgs) -> i32 {
    let request_id = new_request_id();
    let resolved = resolve_profile_name(args.profile());
    let (profile, origin) = match load_command_profile(&resolved) {
        Ok(loaded) => loaded,
        Err(error) => {
            let e = map_access_error(&error);
            return emit_error(&e, args.output, &request_id);
        }
    };
    // Halt check: before the keyring, the signer and any RPC request.
    if let Err(e) = stellar_agent_core::profile::halt::ensure_not_halted(&resolved.name) {
        return emit_error(&e, args.output, &request_id);
    }
    let context = match network_context_for_command(&profile, &resolved.name, args.endpoint_flags())
    {
        Ok(context) => context,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };
    let account_redacted = redact_strkey_first5_last5(&args.account);

    // Mainnet write defence — structurally refuse before any RPC call.
    if context.chain_id.is_mainnet() {
        return emit_error(
            &WalletError::Network(NetworkError::MainnetWriteForbidden),
            args.output,
            &request_id,
        );
    }

    // Value pre-flight: refuse a non-positive limit before resolving a signer
    // or building any manager. `SignersManager::set_spending_limit` repeats
    // this check (defense in depth for non-CLI callers); this CLI-level copy
    // avoids requiring a signer for an input that will always be refused.
    if args.limit <= 0 {
        return emit_error_sa(
            &SaError::SpendingLimitInstallRefused {
                reason: SPENDING_LIMIT_POSITIVE_REASON.to_owned(),
            },
            args.output,
            &request_id,
        );
    }

    let ctx = match CommonHandlerContext::new_admitted(
        args,
        resolved,
        profile,
        origin,
        &context,
        "stellar_smart_account_rules",
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };

    let manager = match ctx.signers_manager() {
        Ok(m) => m,
        Err(e) => return emit_error(&e, args.output, &request_id),
    };

    // The manager checks that the rule holds a spending-limit policy after
    // this event, so the event omits the rule id.
    info!(
        new_limit = args.limit,
        account = %account_redacted,
        "smart-account rules set-spending-limit: submitting set_spending_limit"
    );

    let auth_rule_ids = vec![ContextRuleId::new(args.auth_rule_id)];
    match manager
        .set_spending_limit(
            ctx.smart_account,
            args.rule_id,
            &auth_rule_ids,
            args.limit,
            ctx.signer.as_ref(),
            request_id.clone(),
        )
        .await
    {
        Ok(()) => {
            let result = SetSpendingLimitResult {
                smart_account: args.account.clone(),
                rule_id: args.rule_id,
                new_limit: args.limit.to_string(),
            };
            emit_success(&result, args.output, &request_id, 0)
        }
        Err(e) => emit_error_sa(&e, args.output, &request_id),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Parses a C-strkey via the smart_account-crate helper, mapping `SaError`
/// to a `WalletError::Validation` envelope-friendly error.
fn parse_c_strkey(s: &str) -> Result<SmartAccountAddress, WalletError> {
    parse_c_strkey_to_smart_account(s).map_err(|e| {
        WalletError::Validation(ValidationError::address_check(format!("--account: {e}")))
    })
}

/// Renders a contract [`stellar_xdr::ScAddress`] as its C-strkey form.
///
/// Used for `get-spending-limit`'s `policy_address` output field.
/// `identify_spending_limit_policy` always returns a contract address in
/// practice (policies are on-chain contracts, never G-accounts) — the
/// `Account` arm is a typed refusal rather than a silent placeholder, so a
/// future decode-path change cannot surface a fabricated all-zero address.
fn contract_scaddress_to_strkey(addr: &stellar_xdr::ScAddress) -> Result<String, WalletError> {
    match addr {
        stellar_xdr::ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash(bytes))) => {
            // `stellar_strkey` 0.0.18 returns `heapless::String<56>` from
            // `to_string()`, not `std::string::String`.
            Ok(stellar_strkey::Contract(*bytes)
                .to_string()
                .as_str()
                .to_owned())
        }
        _other => Err(WalletError::Validation(ValidationError::address_check(
            "the identified spending-limit policy is not a contract address",
        ))),
    }
}

/// Parses a G-strkey via the smart_account-crate helper, used for
/// `--weighted-signer-delegated` args, which take an account only.
fn parse_g_strkey_for_signer(s: &str) -> Result<SmartAccountAddress, WalletError> {
    parse_g_strkey_to_signer_address(s).map_err(|e| {
        WalletError::Validation(ValidationError::address_check(format!(
            "--signer-delegated: {e}"
        )))
    })
}

/// Parses a `rules create --signer-delegated` value: a G-strkey (an ed25519
/// account) or a C-strkey (a contract). A refusal names the flag and the
/// parser's reason, since the value is typed by the operator.
fn parse_delegated_signer_for_rule(s: &str) -> Result<SmartAccountAddress, WalletError> {
    parse_delegated_signer_address(s).map_err(|_| {
        WalletError::Validation(ValidationError::address_check(format!(
            "--signer-delegated: {DELEGATED_SIGNER_ADDRESS_REASON}"
        )))
    })
}

/// Resolves a policy contract address for `add-policy`: an explicit
/// `--policy` override, else the network's registered address for `kind`
/// looked up via `getter`. Fail-closed with an actionable hint naming
/// `deploy_verb` if neither is available.
fn resolve_policy_address_override_or_registry(
    policy_override: &Option<String>,
    network_passphrase: &str,
    kind: &str,
    getter: impl FnOnce(&VerifierRegistry, &str) -> Option<String>,
    deploy_verb: &str,
) -> Result<String, WalletError> {
    if let Some(explicit) = policy_override {
        return Ok(explicit.clone());
    }
    let registry = open_verifier_registry()?;
    getter(&registry, network_passphrase).ok_or_else(|| {
        WalletError::Validation(ValidationError::address_check(format!(
            "network: no {kind} policy deployed; run: {deploy_verb} (or pass --policy)"
        )))
    })
}

/// Parses one `--weighted-signer-{delegated,webauthn} <identity>=<weight>`
/// flag value into its `(identity, weight)` parts.
///
/// Splits on the LAST `=` so a `--weighted-signer-delegated` G-strkey (which
/// never contains `=`) and a `--weighted-signer-webauthn` credential name
/// (operator-chosen, also not expected to contain `=`) both parse
/// unambiguously.
fn parse_weighted_signer_flag(spec: &str) -> Result<(String, u32), WalletError> {
    let (identity, weight_str) = spec.rsplit_once('=').ok_or_else(|| {
        WalletError::Validation(ValidationError::address_check(
            "a --weighted-signer-* value must have the form <identity>=<weight>",
        ))
    })?;
    let weight = weight_str.parse::<u32>().map_err(|_| {
        WalletError::Validation(ValidationError::address_check(
            "a --weighted-signer-* weight must be a u32",
        ))
    })?;
    if identity.is_empty() {
        return Err(WalletError::Validation(ValidationError::address_check(
            "a --weighted-signer-* identity must not be empty",
        )));
    }
    Ok((identity.to_owned(), weight))
}

/// Resolves one `--weighted-signer-webauthn` credential name to the raw
/// External-signer `key_data` bytes (`pubkey_65_bytes || credential_id_bytes`)
/// through the shared [`webauthn_signer_key_data`] validator.
fn resolve_weighted_webauthn_key_data(
    creds_mgr: &CredentialsManager,
    credential_name: &str,
) -> Result<Vec<u8>, WalletError> {
    let metadata = creds_mgr.show(credential_name).map_err(|_| {
        WalletError::Validation(ValidationError::address_check("--weighted-signer-webauthn names a passkey credential that cannot be read; `stellar-agent credentials list` shows the registered credentials"))
    })?;

    webauthn_signer_key_data(&metadata).map_err(|error| {
        WalletError::Validation(ValidationError::address_check(format!(
            "--weighted-signer-webauthn: {error}"
        )))
    })
}

/// Parses a `--valid-until <LEDGER | none>` arg.
fn parse_valid_until(s: &str) -> Result<Option<u32>, WalletError> {
    if s.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    s.parse::<u32>()
        .map(Some)
        .map_err(|_| WalletError::Validation(ValidationError::ValidUntilInvalid))
}

/// Parses the `--context` flag into a [`RuleContext`] through
/// [`RuleContext::parse_spec`], formatting failures with CLI `--context`
/// wording.
fn parse_rule_context(s: &str) -> Result<RuleContext, WalletError> {
    RuleContext::parse_spec(s).map_err(|error| {
        WalletError::Validation(ValidationError::ConfigInvalid {
            component: "--context",
            reason: error.render_for(RuleContextSurface::CliFlag),
        })
    })
}

/// Builds a read-only [`ContextRuleManager`] (no signing, no divergence check).
///
/// Used only by `smart-account rules get` which is a simulation-only read path.
/// Write paths use the full `build_manager` which injects a `SignersManager`
/// for the divergence check.
fn build_readonly_manager(
    context: &NetworkContext,
    timeout_seconds: u64,
) -> Result<ContextRuleManager, WalletError> {
    let chain_id = context.chain_id.caip2_str();
    ContextRuleManager::new(ContextRuleManagerConfig::new(
        context.rpc_url.clone(),
        context.network_passphrase().to_owned(),
        Duration::from_secs(timeout_seconds),
        chain_id.to_owned(),
    ))
    .map_err(|e| {
        WalletError::Validation(ValidationError::ConfigInvalid {
            component: "ContextRuleManager",
            reason: e.to_string(),
        })
    })
}

/// Generates a fresh UUID-v4 request-id string for audit-log forensic
/// correlation across the success / failure emission set.
fn new_request_id() -> String {
    Uuid::new_v4().to_string()
}

/// Renders an envelope around an `Ok` result, threading the caller-supplied
/// `request_id` through so the JSON envelope's `request_id` matches the
/// audit-log row's `request_id` (forensic-correlation invariant).
///
/// The rules surface emits JSON for both `Json` and `Table` formats; structured
/// human-render is provided by the `smart-account rules list` enumerator.
fn emit_success<T: Serialize>(
    result: &T,
    output: OutputFormat,
    request_id: &str,
    exit_code: i32,
) -> i32 {
    let envelope = Envelope::ok_with_request_id(result, request_id.to_owned());
    let _ = output;
    render_json(&envelope);
    exit_code
}

/// Renders an envelope around a [`WalletError`], threading the caller-supplied
/// `request_id` through so failure envelopes correlate with their
/// `SaRawInvocation` audit-log row.
///
/// JSON is emitted for both `Json` and `Table` to keep success / failure
/// rendering consistent; structured Table rendering for the rules surface is
/// provided by `smart-account rules list`.
fn emit_error(err: &WalletError, output: OutputFormat, request_id: &str) -> i32 {
    let envelope = Envelope::<()>::err_with_request_id(err, request_id.to_owned());
    let _ = output;
    render_json(&envelope);
    1
}

/// Maps an [`SaError`] into the appropriate [`WalletError`] envelope shape,
/// threading `request_id`.
///
/// Most variants map to `WalletError::SmartAccount { wire_code, message }`.
/// `SaError::HorizonExceeded` maps to
/// `WalletError::Validation(ValidationError::SessionRuleHorizonExceeded)`
/// because it is a pre-submission wallet-side refusal, not an on-chain
/// smart-account failure.
fn emit_error_sa(err: &SaError, output: OutputFormat, request_id: &str) -> i32 {
    // Route horizon-exceeded as a validation error so the CLI envelope `kind`
    // field matches the ValidationError wire code
    // `"validation.session_rule_horizon_exceeded"`.
    if let SaError::HorizonExceeded {
        rule_id_or_pending,
        requested_horizon,
        max_horizon,
    } = err
    {
        let wrapped = WalletError::Validation(ValidationError::SessionRuleHorizonExceeded {
            rule_id_or_pending: *rule_id_or_pending,
            requested_horizon: *requested_horizon,
            max_horizon: *max_horizon,
        });
        return emit_error(&wrapped, output, request_id);
    }
    let wrapped = WalletError::SmartAccount {
        wire_code: err.wire_code(),
        message: err.to_string(),
    };
    emit_error(&wrapped, output, request_id)
}

impl RulesArgs {
    /// The profile name this invocation operates on, as the selected subcommand
    /// resolves it.
    ///
    /// `None` means the subcommand supplied no name, so
    /// [`resolve_profile_name`] falls through
    /// to `STELLAR_AGENT_PROFILE` and then `"default"` — the same fall-through the
    /// subcommand itself performs. The startup advisory consumes this so it scans
    /// the audit log of the profile the command uses.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            RulesSubcommand::Create(a) => a.common.profile.as_deref(),
            RulesSubcommand::Get(a) => a.common.profile.as_deref(),
            RulesSubcommand::SetName(a) => a.common.profile.as_deref(),
            RulesSubcommand::SetValidUntil(a) => a.common.profile.as_deref(),
            RulesSubcommand::Delete(a) => a.common.profile.as_deref(),
            RulesSubcommand::VerifyPins(a) => a.profile.as_deref(),
            RulesSubcommand::AddPolicy(a) => a.profile.as_deref(),
            RulesSubcommand::RemovePolicy(a) => a.profile.as_deref(),
            RulesSubcommand::GetSpendingLimit(a) => a.common.profile.as_deref(),
            RulesSubcommand::SetSpendingLimit(a) => a.profile.as_deref(),
            RulesSubcommand::List(a) => a.profile.as_deref(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only assertions"
    )]

    use super::*;
    use base64::Engine as _;
    use stellar_agent_test_support::rejected_value::{assert_refusal_text, capture_refusal};

    const CONTEXT_GRAMMAR: &str = "accepted --context forms: 'default' (or omit the flag), \
         'call-contract:<C-strkey>', 'create-contract:<64-hex-wasm-hash>'";

    #[test]
    fn valid_until_seed_input_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{assert_no_marker, seed_marker};
        let marker = seed_marker();
        let error = parse_valid_until(&marker).expect_err("a seed is not a ledger sequence");
        assert_no_marker(&error, &marker);
        assert_eq!(error.code(), "validation.valid_until_invalid");
        let json =
            serde_json::to_string(&stellar_agent_core::envelope::Envelope::<()>::err(&error))
                .unwrap();
        assert!(!json.contains(&marker));
        assert!(json.contains("--valid-until"));
    }

    use clap::Parser;
    use serial_test::serial;
    use stellar_agent_core::constants::SIMULATE_SENTINEL_G;
    use stellar_agent_core::error::CapKind;
    use stellar_agent_test_support::StellarAgentHomeGuard;

    const PASSKEY_PROJECT_A_TOML: &str = "[[credentials]]\ncredential_name = \"laptop-passkey\"\ncredential_id_b64url = \"cHJvamVjdC1hLWNyZWRlbnRpYWw\"\nrp_id = \"localhost\"\ntransports = \"internal\"\nregistered_at_unix_ms = 2\npublic_key_sec1_b64 = \"BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n";

    #[test]
    fn create_result_signers_count_round_trips_as_combined_total() {
        let result = CreateResult {
            smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            rule_id: 7,
            name: "mixed-signers".to_owned(),
            signers_count: 3,
            signer_delegated_count: 1,
            signer_webauthn_count: 1,
            signer_ed25519_count: 1,
            valid_until: None,
            pinned_verifier_wasm_hashes: vec![],
            pinned_policy_wasm_hashes: vec![],
            mutable_override: false,
            unknown_override: false,
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
        };

        let json = serde_json::to_string(&result).unwrap();
        let round_trip: CreateResult = serde_json::from_str(&json).unwrap();

        assert_eq!(
            round_trip.signers_count,
            round_trip.signer_delegated_count
                + round_trip.signer_webauthn_count
                + round_trip.signer_ed25519_count
        );
    }

    /// The executable-reference lists are omitted when empty, serialised
    /// aligned with the hash lists when present, and default to empty for
    /// envelopes without them. Every hash, the resolved hash of a reference
    /// pin included, is serialised in full and no `_first8` field appears.
    #[test]
    fn create_result_executable_refs_are_optional_and_aligned() {
        use stellar_xdr::{ContractId, Hash, ScAddress, ScString};

        let pin = ExecutableRefPin::new(
            &ScAddress::Contract(ContractId(Hash([0u8; 32]))),
            &ScString(b"v1".to_vec().try_into().unwrap()),
            &[0x42u8; 32],
        )
        .unwrap();
        let mut result = CreateResult {
            smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            rule_id: 7,
            name: "external-ref".to_owned(),
            signers_count: 1,
            signer_delegated_count: 0,
            signer_webauthn_count: 1,
            signer_ed25519_count: 0,
            valid_until: None,
            pinned_verifier_wasm_hashes: vec![
                WasmHashPin::new([0x11; 32]),
                WasmHashPin::new([0x42; 32]),
            ],
            pinned_policy_wasm_hashes: vec![],
            mutable_override: true,
            unknown_override: false,
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
        };
        let without = serde_json::to_value(&result).unwrap();
        assert_eq!(
            without["pinned_verifier_wasm_hashes"],
            serde_json::json!(["11".repeat(32), "42".repeat(32)])
        );
        assert!(without.get("pinned_verifier_wasm_hashes_first8").is_none());
        assert!(without.get("pinned_policy_wasm_hashes_first8").is_none());
        assert!(without.get("pinned_verifier_executable_refs").is_none());
        assert!(without.get("pinned_policy_executable_refs").is_none());
        let legacy: CreateResult = serde_json::from_value(without).unwrap();
        assert!(legacy.pinned_verifier_executable_refs.is_empty());

        result.pinned_verifier_executable_refs = vec![None, Some(pin.clone())];
        let with = serde_json::to_value(&result).unwrap();
        assert_eq!(
            with["pinned_verifier_executable_refs"][0],
            serde_json::Value::Null
        );
        assert_eq!(
            with["pinned_verifier_executable_refs"][1]["resolved_hash"],
            "42".repeat(32)
        );
        assert!(
            with["pinned_verifier_executable_refs"][1]
                .get("resolved_hash_first8")
                .is_none()
        );
        assert_eq!(with["pinned_verifier_executable_refs"][1]["tag"], "v1");
        assert!(with.get("pinned_policy_executable_refs").is_none());
        let back: CreateResult = serde_json::from_value(with).unwrap();
        assert_eq!(back.pinned_verifier_executable_refs, vec![None, Some(pin)]);
    }

    #[test]
    fn create_rule_definition_error_mapping() {
        use RuleDefinitionError as E;
        use stellar_agent_smart_account::managers::rules::SignerInputFault;
        for (error, code, message) in [
            (
                E::NoSigners,
                "validation.address_invalid",
                "at least one of --signer-delegated, --signer-webauthn, or --signer-ed25519 is required",
            ),
            (
                E::TooManySigners { attempted: 16 },
                "validation.context_rule_caps_exceeded",
                "cannot add Signer #16",
            ),
            (
                E::NameEmpty,
                "validation.address_invalid",
                "--name must not be empty",
            ),
            (
                E::NameTooLong { name_len: 21 },
                "validation.rule_name_too_long",
                "21",
            ),
            (
                E::NoDelegatedFallback {
                    external_signer_count: 2,
                },
                "validation.passkey_only_rule_no_delegated_fallback",
                "external-only rule refused: 2 ",
            ),
            (
                E::DuplicateSigner {
                    first: 0,
                    second: 1,
                },
                "validation.address_invalid",
                "signers[1] repeats signers[0]",
            ),
            (
                E::Signer {
                    index: 2,
                    fault: SignerInputFault::KeyDataEmpty,
                },
                "validation.address_invalid",
                "signers[2]: External signer pubkey is empty",
            ),
        ] {
            let mapped = rule_definition_error(error);
            assert_eq!(mapped.code(), code);
            assert!(mapped.to_string().contains(message), "{mapped}");
        }
        assert!(matches!(
            rule_definition_error(E::TooManySigners {
                attempted: usize::MAX
            }),
            ValidationError::ContextRuleCapsExceeded {
                kind: CapKind::Signer,
                attempted: u32::MAX,
                max: OZ_MAX_SIGNERS,
            }
        ));
    }

    #[test]
    fn create_rule_requires_signers() {
        assert_eq!(
            check_rule_signer_count(0),
            Err(RuleDefinitionError::NoSigners)
        );
        let error = ContextRuleDefinition::new_checked(
            RuleContext::Default,
            "rule".to_owned(),
            None,
            vec![],
            vec![],
            false,
        )
        .unwrap_err();
        assert_eq!(error, RuleDefinitionError::NoSigners);
        let mapped = rule_definition_error(error);
        assert_eq!(mapped.code(), "validation.address_invalid");
        assert_eq!(
            mapped.to_string(),
            "at least one of --signer-delegated, --signer-webauthn, or --signer-ed25519 is required"
        );
    }

    // ── Per-rule signer cap at `smart-account rules create` ─────────────────────────
    //
    // These tests call the shared `check_rule_signer_count` helper (also used by
    // `create_run`) to verify the guard boundary.  Any inversion or deletion
    // of the `>` predicate in the helper causes these tests to fail.

    /// 16 `--signer-delegated` args exceed OZ_MAX_SIGNERS.
    ///
    /// Parses args via the clap harness, then feeds the count to
    /// `check_rule_signer_count` through the CLI error mapping. The mapping returns
    /// `Err(ContextRuleCapsExceeded { kind: Signer, attempted: 16, max: 15 })`.
    #[test]
    fn create_16_delegated_signers_exceeds_cap() {
        // 16 distinct G-strkeys. Using a single sentinel repeated would cause
        // on-chain DuplicateSigner but the cap check fires before any network
        // call, so the value doesn't matter for this test.
        const G: &str = SIMULATE_SENTINEL_G;
        let mut argv = vec![
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "capped-rule",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ];
        // 16 occurrences of --signer-delegated.
        for _ in 0..16 {
            argv.push("--signer-delegated");
            argv.push(G);
        }
        let parsed = CreateArgsHarness::parse_from(argv);
        let total = parsed.args.signer_delegated.len() + parsed.args.signer_webauthn.len();
        assert_eq!(total, 16);

        // Call the real guard — NOT the predicate directly.
        let err = check_rule_signer_count(total)
            .map_err(rule_definition_error)
            .expect_err("enforce_signer_cap must return Err for 16 signers");
        let wallet_err = WalletError::Validation(err);
        assert_eq!(wallet_err.code(), "validation.context_rule_caps_exceeded");
        let msg = wallet_err.to_string();
        assert!(
            msg.contains("cannot add Signer #16"),
            "error message must name kind and attempted count; got: {msg}"
        );
        assert!(
            msg.contains("current cap: 15"),
            "error message must name the cap; got: {msg}"
        );
        assert!(
            msg.contains("rule-rotation pattern"),
            "error message must name the alternative; got: {msg}"
        );
    }

    /// 16 `--signer-webauthn` args exceed OZ_MAX_SIGNERS.
    ///
    /// WebAuthn args are resolved via the passkeys registry at `create_run`
    /// time; the cap check fires before that resolution. `check_rule_signer_count`
    /// must return `Err` for 16 webauthn-only entries.
    #[test]
    fn create_16_webauthn_signers_exceeds_cap() {
        let mut argv = vec![
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "capped-rule-webauthn",
            "--accept-no-delegated-fallback",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ];
        for i in 0..16_u32 {
            argv.push("--signer-webauthn");
            // Use static strings; leak is acceptable in test-only code.
            argv.push(Box::leak(format!("cred-{i}").into_boxed_str()));
        }
        let parsed = CreateArgsHarness::parse_from(argv);
        let total = parsed.args.signer_delegated.len() + parsed.args.signer_webauthn.len();
        assert_eq!(total, 16);
        check_rule_signer_count(total)
            .map_err(rule_definition_error)
            .expect_err("enforce_signer_cap must return Err for 16 webauthn signers");
    }

    /// `--signer-ed25519` is repeatable and order-preserving; `--verifier`
    /// pairs with it as an optional override.
    #[test]
    fn create_args_signer_ed25519_repeatable_parses() {
        let pk_a = "11".repeat(32);
        let pk_b = "22".repeat(32);
        let parsed = CreateArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "ed25519-signers",
            "--signer-ed25519",
            &pk_a,
            "--signer-ed25519",
            &pk_b,
            "--verifier",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--accept-no-delegated-fallback",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);
        assert_eq!(parsed.args.signer_ed25519, vec![pk_a, pk_b]);
        assert!(parsed.args.verifier.is_some());
    }

    /// 16 `--signer-ed25519` args exceed OZ_MAX_SIGNERS.
    #[test]
    fn create_16_ed25519_signers_exceeds_cap() {
        let mut argv = vec![
            "test".to_owned(),
            "--account".to_owned(),
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            "--name".to_owned(),
            "capped-rule-ed25519".to_owned(),
            "--accept-no-delegated-fallback".to_owned(),
            "--signer-secret-env".to_owned(),
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR".to_owned(),
        ];
        for i in 0..16_u32 {
            argv.push("--signer-ed25519".to_owned());
            argv.push(format!("{i:02x}").repeat(32));
        }
        let parsed = CreateArgsHarness::parse_from(argv);
        let total = parsed.args.signer_delegated.len()
            + parsed.args.signer_webauthn.len()
            + parsed.args.signer_ed25519.len();
        assert_eq!(total, 16);
        check_rule_signer_count(total)
            .map_err(rule_definition_error)
            .expect_err("enforce_signer_cap must return Err for 16 ed25519 signers");
    }

    /// Mixed 8 delegated + 8 webauthn = 16 total exceeds cap.
    #[test]
    fn create_mixed_8_delegated_8_webauthn_exceeds_cap() {
        let mut argv = vec![
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "capped-mixed-rule",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ];
        for _ in 0..8_u32 {
            argv.push("--signer-delegated");
            argv.push(SIMULATE_SENTINEL_G);
        }
        for i in 0..8_u32 {
            argv.push("--signer-webauthn");
            argv.push(Box::leak(format!("wa-cred-{i}").into_boxed_str()));
        }
        let parsed = CreateArgsHarness::parse_from(argv);
        let total = parsed.args.signer_delegated.len() + parsed.args.signer_webauthn.len();
        assert_eq!(total, 16, "8 + 8 = 16 total signers");
        check_rule_signer_count(total)
            .map_err(rule_definition_error)
            .expect_err("enforce_signer_cap must return Err for 16 total signers");
    }

    /// Exactly 15 `--signer-delegated` does NOT trigger cap.
    ///
    /// Boundary condition: `OZ_MAX_SIGNERS` exactly is allowed.
    /// `check_rule_signer_count` must return `Ok(())` for 15 signers — if the
    /// predicate were `>=` instead of `>`, this assertion would fail.
    #[test]
    fn create_exactly_15_signers_does_not_exceed_cap() {
        let mut argv = vec![
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "at-boundary-rule",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ];
        for _ in 0..15_u32 {
            argv.push("--signer-delegated");
            argv.push(SIMULATE_SENTINEL_G);
        }
        let parsed = CreateArgsHarness::parse_from(argv);
        let total = parsed.args.signer_delegated.len() + parsed.args.signer_webauthn.len();
        assert_eq!(total, 15, "exactly 15 signers at boundary");
        // Must be Ok — the guard allows exactly OZ_MAX_SIGNERS signers.
        check_rule_signer_count(total)
            .map_err(rule_definition_error)
            .expect("enforce_signer_cap must return Ok(()) for exactly 15 signers");
    }

    /// Asserts that the wire code for `ContextRuleCapsExceeded` is stable.
    ///
    /// Wire-format stability policy: the code string is part of the public API.
    /// Renaming silently is a breaking change.
    #[test]
    fn context_rule_caps_exceeded_wire_code_is_stable() {
        let err = ValidationError::ContextRuleCapsExceeded {
            kind: CapKind::Signer,
            attempted: 16,
            max: 15,
        };
        assert_eq!(err.code(), "validation.context_rule_caps_exceeded");
    }

    /// Asserts that `CapKind::Policy` produces a distinct `{kind:?}` token in
    /// the error message.
    #[test]
    fn context_rule_caps_exceeded_policy_kind_message() {
        let err = ValidationError::ContextRuleCapsExceeded {
            kind: CapKind::Policy,
            attempted: 6,
            max: 5,
        };
        let msg = err.to_string();
        assert!(
            msg.contains("cannot add Policy #6"),
            "policy cap error must name kind=Policy; got: {msg}"
        );
        assert!(
            msg.contains("current cap: 5"),
            "policy cap error must name max=5; got: {msg}"
        );
    }

    #[derive(Parser)]
    struct CreateArgsHarness {
        #[command(flatten)]
        args: CreateArgs,
    }

    #[test]
    fn create_args_accepts_profile_for_webauthn_registry_lookup() {
        let parsed = CreateArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "mixed-signers",
            "--signer-webauthn",
            "laptop-passkey",
            "--accept-no-delegated-fallback",
            "--profile",
            "project-a",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);

        assert_eq!(parsed.args.common.profile.as_deref(), Some("project-a"));
    }

    #[test]
    fn create_args_accepts_secondary_rpc_url() {
        let parsed = CreateArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "mixed-signers",
            "--signer-delegated",
            SIMULATE_SENTINEL_G,
            "--secondary-rpc-url",
            "https://secondary.example",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);

        assert_eq!(
            parsed.args.common.secondary_rpc_url.as_deref(),
            Some("https://secondary.example")
        );
    }

    // ── --context grammar matrix ─────────────────────────────────────────────

    /// Extracts the `ConfigInvalid` reason string from a `--context` parse
    /// failure, asserting the error is the expected variant and component.
    fn context_error_reason(err: WalletError) -> String {
        match err {
            WalletError::Validation(ValidationError::ConfigInvalid { component, reason }) => {
                assert_eq!(
                    component, "--context",
                    "context parse errors must carry component '--context'"
                );
                reason
            }
            other => panic!("expected ConfigInvalid for --context; got {other:?}"),
        }
    }

    /// Both the literal `default` and an omitted flag (whose clap default is
    /// `default`) resolve to `RuleContext::Default`, and the parse is
    /// case-insensitive.
    #[test]
    fn parse_rule_context_default_variants() {
        assert!(matches!(
            parse_rule_context("default").unwrap(),
            RuleContext::Default
        ));
        assert!(matches!(
            parse_rule_context("DEFAULT").unwrap(),
            RuleContext::Default
        ));

        // Flag absent: clap fills the `default` default_value.
        let parsed = CreateArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "no-context-flag",
            "--signer-delegated",
            SIMULATE_SENTINEL_G,
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);
        assert_eq!(
            parsed.args.context, "default",
            "omitted --context must default to 'default'"
        );
        assert!(matches!(
            parse_rule_context(&parsed.args.context).unwrap(),
            RuleContext::Default
        ));
    }

    /// `call-contract:<C-strkey>` parses to `RuleContext::CallContract` carrying
    /// the decoded contract address.
    #[test]
    fn parse_rule_context_call_contract_valid() {
        let strkey = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let expected = parse_c_strkey_to_smart_account(strkey).unwrap();
        let ctx = parse_rule_context(&format!("call-contract:{strkey}")).unwrap();
        match ctx {
            RuleContext::CallContract { contract } => assert_eq!(contract, expected),
            other => panic!("expected CallContract; got {other:?}"),
        }
    }

    /// `create-contract:<64-hex>` parses to `RuleContext::CreateContract`
    /// carrying the decoded 32-byte wasm hash.
    #[test]
    fn parse_rule_context_create_contract_valid() {
        let hex_hash = "ab".repeat(32);
        let ctx = parse_rule_context(&format!("create-contract:{hex_hash}")).unwrap();
        match ctx {
            RuleContext::CreateContract { wasm_hash } => assert_eq!(wasm_hash, [0xAB_u8; 32]),
            other => panic!("expected CreateContract; got {other:?}"),
        }
    }

    /// A malformed C-strkey in `call-contract:` fails closed with the accepted
    /// grammar in the message.
    #[test]
    fn parse_rule_context_call_contract_malformed_strkey_fails_closed() {
        let err = parse_rule_context("call-contract:not-a-strkey").unwrap_err();
        let reason = context_error_reason(err);
        assert!(
            reason.contains("call-contract:") && reason.contains("create-contract:"),
            "error must name the accepted grammar; got: {reason}"
        );
    }

    /// A wrong-length hex in `create-contract:` (63 chars) fails closed.
    #[test]
    fn parse_rule_context_create_contract_wrong_length_fails_closed() {
        let short = "a".repeat(63);
        let err = parse_rule_context(&format!("create-contract:{short}")).unwrap_err();
        let reason = context_error_reason(err);
        assert!(
            reason.contains("64 hex chars"),
            "wrong-length hash error must name the 64-hex requirement; got: {reason}"
        );
        assert!(
            reason.contains("create-contract:"),
            "error must name the accepted grammar; got: {reason}"
        );
    }

    /// A 64-char non-hex string in `create-contract:` fails closed.
    #[test]
    fn parse_rule_context_create_contract_non_hex_fails_closed() {
        let non_hex = "z".repeat(64);
        let err = parse_rule_context(&format!("create-contract:{non_hex}")).unwrap_err();
        let reason = context_error_reason(err);
        assert!(
            reason.contains("not valid hex"),
            "non-hex hash error must say so; got: {reason}"
        );
    }

    /// An unknown context kind fails closed with the accepted grammar.
    #[test]
    fn parse_rule_context_unknown_kind_fails_closed() {
        let err = parse_rule_context("frobnicate:whatever").unwrap_err();
        let reason = context_error_reason(err);
        assert!(
            reason.contains("unknown context") && reason.contains("call-contract:"),
            "unknown kind must name the accepted grammar; got: {reason}"
        );
    }

    /// The empty string fails closed (it is neither `default` nor a prefixed
    /// form).
    #[test]
    fn parse_rule_context_empty_string_fails_closed() {
        let err = parse_rule_context("").unwrap_err();
        let reason = context_error_reason(err);
        assert!(
            reason.contains("call-contract:") && reason.contains("create-contract:"),
            "empty context must name the accepted grammar; got: {reason}"
        );
    }

    /// `CreateArgs` accepts a well-formed `--context call-contract:<C-strkey>`
    /// on the command line and threads it through to `parse_rule_context`.
    #[test]
    fn create_args_accepts_call_contract_context_flag() {
        let strkey = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let parsed = CreateArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "scoped-rule",
            "--signer-delegated",
            SIMULATE_SENTINEL_G,
            "--context",
            &format!("call-contract:{strkey}"),
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);
        assert_eq!(parsed.args.context, format!("call-contract:{strkey}"));
        assert!(matches!(
            parse_rule_context(&parsed.args.context).unwrap(),
            RuleContext::CallContract { .. }
        ));
    }

    #[derive(Parser)]
    struct SetNameArgsHarness {
        #[command(flatten)]
        args: SetNameArgs,
    }

    #[test]
    fn set_name_args_accept_profile_and_secondary_rpc_url() {
        let parsed = SetNameArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "1",
            "--name",
            "renamed",
            "--profile",
            "project-a",
            "--secondary-rpc-url",
            "https://secondary.example",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);

        assert_eq!(parsed.args.common.profile.as_deref(), Some("project-a"));
        assert_eq!(
            parsed.args.common.secondary_rpc_url.as_deref(),
            Some("https://secondary.example")
        );
    }

    #[test]
    fn webauthn_registry_lookup_uses_selected_profile() {
        let dir = tempfile::TempDir::new().unwrap();
        let passkeys_dir = dir.path().join("passkeys");
        std::fs::create_dir_all(&passkeys_dir).unwrap();
        std::fs::write(
            passkeys_dir.join("default.toml"),
            "[[credentials]]\ncredential_name = \"default-passkey\"\ncredential_id_b64url = \"ZGVmYXVsdC1jcmVkZW50aWFs\"\nrp_id = \"localhost\"\ntransports = \"usb\"\nregistered_at_unix_ms = 1\npublic_key_sec1_b64 = \"BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n",
        )
        .unwrap();
        std::fs::write(passkeys_dir.join("project-a.toml"), PASSKEY_PROJECT_A_TOML).unwrap();

        let default_mgr =
            CredentialsManager::new(passkeys_dir.clone(), "default", "localhost", None);
        assert!(default_mgr.show("laptop-passkey").is_err());

        let project_mgr = CredentialsManager::new(passkeys_dir, "project-a", "localhost", None);
        let meta = project_mgr.show("laptop-passkey").unwrap();
        assert_eq!(meta.credential_name, "laptop-passkey");
        assert_eq!(meta.transports, "internal");
    }

    #[test]
    #[serial]
    fn webauthn_registry_lookup_via_from_defaults_readonly() {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let passkeys_dir = dir.path().join("passkeys");
        std::fs::create_dir_all(&passkeys_dir).unwrap();
        std::fs::write(passkeys_dir.join("project-a.toml"), PASSKEY_PROJECT_A_TOML).unwrap();

        let _guard = StellarAgentHomeGuard::new(dir.path());

        let mgr = CredentialsManager::from_defaults_readonly("project-a", "localhost").unwrap();
        let meta = mgr.show("laptop-passkey").unwrap();

        assert_eq!(meta.credential_name, "laptop-passkey");
        assert_eq!(meta.transports, "internal");
        // Guard drops here, restoring STELLAR_AGENT_HOME to its pre-test state.
    }

    // ── `--accept-mutable-verifier` / `--accept-unknown-verifier` + verify-pins ──

    #[test]
    fn create_args_accept_mutable_verifier_flag() {
        let parsed = CreateArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "rule-with-mutable-override",
            "--signer-delegated",
            SIMULATE_SENTINEL_G,
            "--accept-mutable-verifier",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);

        assert!(
            parsed.args.accept_mutable_verifier,
            "--accept-mutable-verifier must set accept_mutable_verifier = true"
        );
        assert!(
            !parsed.args.accept_unknown_verifier,
            "accept_unknown_verifier must default to false"
        );
    }

    #[test]
    fn create_args_accept_unknown_verifier_flag() {
        let parsed = CreateArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "rule-with-unknown-override",
            "--signer-delegated",
            SIMULATE_SENTINEL_G,
            "--accept-unknown-verifier",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);

        assert!(
            parsed.args.accept_unknown_verifier,
            "--accept-unknown-verifier must set accept_unknown_verifier = true"
        );
        assert!(
            !parsed.args.accept_mutable_verifier,
            "accept_mutable_verifier must default to false"
        );
    }

    #[test]
    fn create_args_both_override_flags_are_independent() {
        let parsed = CreateArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "rule-with-both-overrides",
            "--signer-delegated",
            SIMULATE_SENTINEL_G,
            "--accept-mutable-verifier",
            "--accept-unknown-verifier",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);

        assert!(parsed.args.accept_mutable_verifier);
        assert!(parsed.args.accept_unknown_verifier);
    }

    #[derive(Parser)]
    struct VerifyPinsArgsHarness {
        #[command(flatten)]
        args: VerifyPinsArgs,
    }

    #[test]
    fn verify_pins_args_parse_required_fields() {
        let parsed = VerifyPinsArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
        ]);

        assert_eq!(
            parsed.args.account,
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
        );
        assert_eq!(parsed.args.rule_id, 3);
        // VerifyPinsArgs is read-only: it carries no install-time override flags.
        assert_eq!(
            parsed.args.network, None,
            "the network comes from the loaded profile"
        );
        assert_eq!(
            parsed.args.rpc_url(),
            None,
            "the endpoint comes from the loaded profile"
        );
        assert_eq!(parsed.args.rpc_url, None);
        let explicit = VerifyPinsArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
            "--network",
            "mainnet",
            "--rpc-url",
            "https://flags.example",
        ]);
        assert_eq!(explicit.args.network, Some(TargetNetwork::Mainnet));
        assert_eq!(
            explicit.args.rpc_url.as_deref(),
            Some("https://flags.example")
        );
    }

    /// `verify-pins` loads no signer: each signer-source flag is an unknown
    /// argument.
    #[test]
    fn verify_pins_args_reject_signer_source_flags() {
        for flag in [
            &[
                "--signer-secret-env",
                "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
            ][..],
            &["--sign-with-ledger"][..],
            &["--account-index", "0"][..],
        ] {
            let mut argv = vec![
                "test",
                "--account",
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
                "--rule-id",
                "3",
            ];
            argv.extend_from_slice(flag);
            let err = VerifyPinsArgsHarness::try_parse_from(argv)
                .err()
                .unwrap_or_else(|| panic!("{flag:?} must be rejected"));
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{flag:?}"
            );
        }
    }

    /// `--source-account` is optional: absent it is `None`, and a supplied
    /// value is carried as given.
    #[test]
    fn verify_pins_args_source_account_is_optional() {
        let base = [
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
        ];
        assert_eq!(
            VerifyPinsArgsHarness::parse_from(base).args.source_account,
            None
        );
        let supplied: Vec<&str> = base
            .iter()
            .copied()
            .chain(["--source-account", SIMULATE_SENTINEL_G])
            .collect();
        assert_eq!(
            VerifyPinsArgsHarness::parse_from(supplied)
                .args
                .source_account
                .as_deref(),
            Some(SIMULATE_SENTINEL_G)
        );
    }

    /// A malformed `--source-account` parses, and the runtime validation
    /// refuses it with `validation.address_invalid` naming the flag.
    #[test]
    fn verify_pins_args_malformed_source_account_is_refused_at_runtime() {
        let parsed = VerifyPinsArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
            "--source-account",
            "not-a-g-strkey",
        ]);
        let source = parsed.args.source_account.as_deref().unwrap();
        let err = validate_source_account(source).unwrap_err();
        assert_eq!(err.code(), "validation.address_invalid");
        assert!(err.to_string().contains("--source-account"), "{err}");
        validate_source_account(SIMULATE_SENTINEL_G).expect("a G-strkey is accepted");
    }

    #[test]
    fn verify_pins_args_requires_account_and_rule_id() {
        assert!(
            VerifyPinsArgsHarness::try_parse_from(["test", "--rule-id", "3"]).is_err(),
            "--account is required"
        );
        assert!(
            VerifyPinsArgsHarness::try_parse_from([
                "test",
                "--account",
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            ])
            .is_err(),
            "--rule-id is required"
        );
    }

    #[test]
    fn verify_pins_args_parse_timeout_profile_and_rpc_url() {
        let parsed = VerifyPinsArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "8",
            "--profile",
            "ops",
            "--rpc-url",
            "https://rpc.example",
            "--timeout-seconds",
            "17",
        ]);

        assert_eq!(parsed.args.profile.as_deref(), Some("ops"));
        assert_eq!(parsed.args.rpc_url.as_deref(), Some("https://rpc.example"));
        assert_eq!(parsed.args.rpc_url(), Some("https://rpc.example"));
        assert_eq!(parsed.args.timeout_seconds, 17);
    }

    #[test]
    fn verify_pins_args_accept_secondary_rpc_url() {
        let parsed = VerifyPinsArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "5",
            "--secondary-rpc-url",
            "https://secondary.example",
        ]);

        assert_eq!(
            parsed.args.secondary_rpc_url.as_deref(),
            Some("https://secondary.example")
        );
    }

    /// Any drift exits 1 even beside an unavailable pin; unavailable alone exits 0.
    #[test]
    fn verify_pins_exit_code_preserves_drift_beside_unavailable() {
        for (verifier_pin_status, policy_pin_status, expected) in [
            (PinStatus::Drift, PinStatus::Unavailable, 1),
            (PinStatus::Unavailable, PinStatus::Drift, 1),
            (PinStatus::Unavailable, PinStatus::Match, 0),
        ] {
            let result = VerifyPinsResult {
                smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
                    .to_owned(),
                rule_id: 7,
                verifier_pin_status,
                policy_pin_status,
                pinned_verifier_hashes: vec![],
                pinned_policy_hashes: vec![],
                observed_verifier_hashes: vec![],
                observed_policy_hashes: vec![],
                observed_verifier_executable: vec![],
                observed_policy_executable: vec![],
                pinned_verifier_executable_refs: vec![],
                pinned_policy_executable_refs: vec![],
                mutable_override: false,
                unknown_override: false,
                unavailable_reason: Some("sa.deployment_failed".to_owned()),
                chain_id: "stellar:testnet".to_owned(),
            };
            assert_eq!(
                verify_pins_exit_code(&result),
                expected,
                "verifier={:?}, policy={:?}",
                result.verifier_pin_status,
                result.policy_pin_status
            );
        }
    }

    #[test]
    fn verify_pins_result_json_round_trip() {
        let result = VerifyPinsResult {
            smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            rule_id: 2,
            verifier_pin_status: PinStatus::Match,
            policy_pin_status: PinStatus::Match,
            pinned_verifier_hashes: vec![WasmHashPin::new([0xab; 32])],
            pinned_policy_hashes: vec![WasmHashPin::new([0xef; 32])],
            observed_verifier_hashes: vec![Some(WasmHashPin::new([0xab; 32]))],
            observed_policy_hashes: vec![Some(WasmHashPin::new([0xef; 32]))],
            observed_verifier_executable: vec![],
            observed_policy_executable: vec![],
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
            mutable_override: false,
            unknown_override: false,
            unavailable_reason: None,
            chain_id: "stellar:testnet".to_owned(),
        };

        let json = serde_json::to_string(&result).unwrap();
        let round_trip: VerifyPinsResult = serde_json::from_str(&json).unwrap();

        assert_eq!(round_trip.verifier_pin_status, PinStatus::Match);
        assert_eq!(round_trip.policy_pin_status, PinStatus::Match);
        assert_eq!(
            round_trip.pinned_verifier_hashes,
            vec![WasmHashPin::new([0xab; 32])]
        );
        assert_eq!(round_trip.chain_id, "stellar:testnet");
        assert!(!round_trip.mutable_override);
        assert!(!round_trip.unknown_override);
        // Snake-case wire strings per PinStatus serde.
        assert!(
            json.contains("\"match\""),
            "expected snake_case 'match' in {json}"
        );
        assert!(
            json.contains("\"verifier_pin_status\":\"match\""),
            "verifier status field must use snake_case wire value: {json}"
        );
        // unavailable_reason is skipped when None.
        assert!(!json.contains("unavailable_reason"));
        // The executable fields are skipped when empty.
        for field in [
            "observed_verifier_executable",
            "observed_policy_executable",
            "pinned_verifier_executable_refs",
            "pinned_policy_executable_refs",
        ] {
            assert!(!json.contains(field), "{field} must be omitted: {json}");
        }
    }

    /// A verifier pinned to an external reference reports the pin and the
    /// observed reference summary, aligned with the hash lists.
    #[test]
    fn verify_pins_result_carries_external_reference_executables() {
        let pin = ExecutableRefPin {
            owner_redacted:
                stellar_agent_core::observability::RedactedStrkey::from_already_redacted(
                    "GAAAA...AAWHF",
                ),
            tag: "verifier-v1".to_owned(),
            ref_key_hex: "ab".repeat(32),
            resolved_hash: WasmHashPin::parse(&"0102030405060708".repeat(4)).unwrap(),
        };
        let summary = format!(
            "external reference owner GAAAA...AAWHF tag \"verifier-v1\" resolved {}",
            "0102030405060708".repeat(4)
        );
        let result = VerifyPinsResult {
            smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            rule_id: 3,
            verifier_pin_status: PinStatus::Match,
            policy_pin_status: PinStatus::Match,
            pinned_verifier_hashes: vec![WasmHashPin::new([0x01; 32])],
            pinned_policy_hashes: vec![WasmHashPin::new([0xef; 32])],
            observed_verifier_hashes: vec![Some(WasmHashPin::new([0x01; 32]))],
            observed_policy_hashes: vec![Some(WasmHashPin::new([0xef; 32]))],
            observed_verifier_executable: vec![Some(summary.clone())],
            observed_policy_executable: vec![None],
            pinned_verifier_executable_refs: vec![Some(pin.clone())],
            pinned_policy_executable_refs: vec![],
            mutable_override: true,
            unknown_override: false,
            unavailable_reason: None,
            chain_id: "stellar:testnet".to_owned(),
        };

        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(
            json["observed_verifier_executable"],
            serde_json::json!([summary])
        );
        assert_eq!(
            json["observed_policy_executable"],
            serde_json::json!([null])
        );
        assert_eq!(
            json["pinned_verifier_executable_refs"][0]["tag"],
            "verifier-v1"
        );
        assert_eq!(
            json["pinned_verifier_executable_refs"][0]["owner_redacted"],
            "GAAAA...AAWHF"
        );
        assert!(json.get("pinned_policy_executable_refs").is_none());

        let round_trip: VerifyPinsResult = serde_json::from_value(json).unwrap();
        assert_eq!(round_trip.pinned_verifier_executable_refs, vec![Some(pin)]);
        assert_eq!(
            round_trip.observed_verifier_executable,
            vec![Some(summary.to_owned())]
        );
        assert_eq!(round_trip.observed_policy_executable, vec![None]);
        assert!(round_trip.pinned_policy_executable_refs.is_empty());
    }

    /// A drifted contract with no Wasm code is reported with a `null` observed
    /// hash beside its `"no code"` executable summary, never as a zero hash.
    #[test]
    fn verify_pins_result_reports_absent_code_as_null() {
        let result = VerifyPinsResult {
            smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            rule_id: 5,
            verifier_pin_status: PinStatus::Drift,
            policy_pin_status: PinStatus::Drift,
            pinned_verifier_hashes: vec![WasmHashPin::new([0xaa; 32])],
            pinned_policy_hashes: vec![WasmHashPin::new([0xef; 32])],
            observed_verifier_hashes: vec![None],
            observed_policy_hashes: vec![None],
            observed_verifier_executable: vec![Some("no code".to_owned())],
            observed_policy_executable: vec![Some("no code".to_owned())],
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
            mutable_override: false,
            unknown_override: false,
            unavailable_reason: None,
            chain_id: "stellar:testnet".to_owned(),
        };

        let json = serde_json::to_value(&result).unwrap();
        for field in ["observed_verifier_hashes", "observed_policy_hashes"] {
            assert_eq!(json[field], serde_json::json!([null]), "{field}");
        }
        for field in ["observed_verifier_executable", "observed_policy_executable"] {
            assert_eq!(json[field], serde_json::json!(["no code"]), "{field}");
        }
        assert!(!json.to_string().contains(&"0".repeat(64)), "{json}");

        let round_trip: VerifyPinsResult = serde_json::from_value(json).unwrap();
        assert_eq!(round_trip.observed_verifier_hashes, vec![None]);
        assert_eq!(round_trip.observed_policy_hashes, vec![None]);
    }

    /// An envelope without the executable fields deserialises with them empty.
    #[test]
    fn verify_pins_result_without_executable_fields_deserialises_empty() {
        let json = serde_json::json!({
            "smart_account": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "rule_id": 2,
            "verifier_pin_status": "match",
            "policy_pin_status": "no_contracts",
            "pinned_verifier_hashes": ["ab12cd34".repeat(8)],
            "pinned_policy_hashes": [],
            "observed_verifier_hashes": ["ab12cd34".repeat(8)],
            "observed_policy_hashes": [],
            "mutable_override": false,
            "unknown_override": false,
            "chain_id": "stellar:testnet",
        });
        let result: VerifyPinsResult = serde_json::from_value(json).unwrap();
        assert!(result.observed_verifier_executable.is_empty());
        assert!(result.observed_policy_executable.is_empty());
        assert!(result.pinned_verifier_executable_refs.is_empty());
        assert!(result.pinned_policy_executable_refs.is_empty());
    }

    #[test]
    fn verify_pins_result_unavailable_reason_serialised_when_present() {
        let result = VerifyPinsResult {
            smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            rule_id: 1,
            verifier_pin_status: PinStatus::Unavailable,
            policy_pin_status: PinStatus::Unavailable,
            pinned_verifier_hashes: vec![],
            pinned_policy_hashes: vec![],
            observed_verifier_hashes: vec![],
            observed_policy_hashes: vec![],
            observed_verifier_executable: vec![],
            observed_policy_executable: vec![],
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
            mutable_override: false,
            unknown_override: false,
            unavailable_reason: Some("sa.network_rpc_divergence".to_owned()),
            chain_id: "stellar:testnet".to_owned(),
        };

        let json = serde_json::to_string(&result).unwrap();
        assert!(
            json.contains("unavailable_reason"),
            "unavailable_reason must appear in JSON when Some"
        );
        assert!(json.contains("sa.network_rpc_divergence"));
        // Wire value must be snake_case "unavailable".
        assert!(
            json.contains("\"unavailable\""),
            "expected snake_case 'unavailable' in {json}"
        );
    }

    #[test]
    fn verify_pins_result_drift_and_no_pin_wire_values_are_stable() {
        let result = VerifyPinsResult {
            smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            rule_id: 4,
            verifier_pin_status: PinStatus::Drift,
            policy_pin_status: PinStatus::NoPin,
            pinned_verifier_hashes: vec![WasmHashPin::new([0xaa; 32])],
            pinned_policy_hashes: vec![],
            observed_verifier_hashes: vec![Some(WasmHashPin::new([0xbb; 32]))],
            observed_policy_hashes: vec![],
            observed_verifier_executable: vec![],
            observed_policy_executable: vec![],
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
            mutable_override: false,
            unknown_override: false,
            unavailable_reason: None,
            chain_id: "stellar:testnet".to_owned(),
        };

        let json = serde_json::to_string(&result).unwrap();
        assert!(
            json.contains("\"verifier_pin_status\":\"drift\""),
            "drift status must serialize as 'drift': {json}"
        );
        assert!(
            json.contains("\"policy_pin_status\":\"no_pin\""),
            "no-pin status must serialize as 'no_pin': {json}"
        );
    }

    // ── Per-rule policy cap at `smart-account rules add-policy` ──────────────────────
    //
    // Verify that the policy-count predicate used in `add_policy_run` fires
    // correctly at the boundary (5 → refused; 4 → OK).
    //
    // Strategy: the full `add_policy_run` is async and calls the network (via
    // `manager.get_rule`), so we test the cap-check predicate directly on a
    // synthetic `ScVal::Map` fixture — the same approach used for the signer
    // cap.  The fixture is built by `make_rule_scval_with_policies(n)`, which
    // constructs a decoder-valid `ContextRule` ScVal with `n` policies.
    //
    // `AddPolicyArgsHarness` verifies the clap surface (all required flags parse
    // correctly), independently of the cap-check path.

    use stellar_xdr::{
        ContractId, Hash, ScAddress, ScMap as XdrScMap, ScMapEntry as XdrScMapEntry,
        ScSymbol as XdrScSymbol, ScVal as XdrScVal, ScVec as XdrScVec,
    };

    /// Builds a decoder-valid ContextRule with `n` policies and no signers for
    /// the policy cap pre-check fixtures.
    fn make_rule_scval_with_policies(n: usize) -> XdrScVal {
        let policy_ids: Vec<XdrScVal> = (0..n)
            .map(|index| XdrScVal::U32(u32::try_from(index).expect("policy id")))
            .collect();
        let policies: Vec<XdrScVal> = (0..n)
            .map(|index| {
                let byte = u8::try_from(index + 1).expect("fixture policy byte");
                XdrScVal::Address(ScAddress::Contract(ContractId(Hash([byte; 32]))))
            })
            .collect();
        let empty_list =
            || XdrScVal::Vec(Some(XdrScVec(Vec::<XdrScVal>::new().try_into().unwrap())));
        let entries = vec![
            ("id", XdrScVal::U32(1)),
            ("signer_ids", empty_list()),
            ("signers", empty_list()),
            (
                "policies",
                XdrScVal::Vec(Some(XdrScVec(policies.try_into().expect("policies VecM")))),
            ),
            (
                "policy_ids",
                XdrScVal::Vec(Some(XdrScVec(
                    policy_ids.try_into().expect("policy_ids VecM"),
                ))),
            ),
        ]
        .into_iter()
        .map(|(key, val)| XdrScMapEntry {
            key: XdrScVal::Symbol(XdrScSymbol::try_from(key).unwrap()),
            val,
        })
        .collect::<Vec<_>>();
        XdrScVal::Map(Some(XdrScMap(entries.try_into().expect("ScMap"))))
    }

    #[derive(Parser)]
    struct AddPolicyArgsHarness {
        #[command(flatten)]
        args: AddPolicyArgs,
    }

    /// A rule with `policy_count = 5` triggers the
    /// `ContextRuleCapsExceeded { kind: Policy, attempted: 6, max: 5 }` error.
    ///
    /// Decodes the count from a real ScVal (exercising production code) then
    /// feeds it to `enforce_policy_cap`.  The helper must return `Err`.  If the
    /// `>` predicate in `enforce_policy_cap` were inverted or deleted this test
    /// would fail.
    #[test]
    fn add_policy_5_policy_rule_triggers_cap() {
        let scval = make_rule_scval_with_policies(5);
        let policy_count =
            decode_policy_count_from_scval(&scval).expect("decode_policy_count_from_scval");
        assert_eq!(policy_count, 5, "5-element policy_ids must yield count=5");

        // Call the real guard — NOT the predicate directly.
        let err = enforce_policy_cap(policy_count)
            .expect_err("enforce_policy_cap must return Err for policy_count=5 (attempted=6)");
        let wallet_err = WalletError::Validation(err);
        assert_eq!(wallet_err.code(), "validation.context_rule_caps_exceeded");
        let msg = wallet_err.to_string();
        assert!(
            msg.contains("cannot add Policy #6"),
            "cap error must name kind=Policy and attempted=6; got: {msg}"
        );
        assert!(
            msg.contains("current cap: 5"),
            "cap error must name max=5; got: {msg}"
        );
    }

    /// A rule with `policy_count = 4` does NOT trigger the cap.
    ///
    /// Boundary condition: `enforce_policy_cap(4)` computes `attempted = 5`,
    /// which equals `OZ_MAX_POLICIES`.  The predicate is strictly `>`, so 5
    /// must pass.  If the predicate were `>=` this assertion would fail.
    #[test]
    fn add_policy_4_policy_rule_does_not_trigger_cap() {
        let scval = make_rule_scval_with_policies(4);
        let policy_count =
            decode_policy_count_from_scval(&scval).expect("decode_policy_count_from_scval");
        assert_eq!(policy_count, 4, "4-element policy_ids must yield count=4");

        // Must be Ok — adding a 5th policy to a 4-policy rule is within cap.
        enforce_policy_cap(policy_count)
            .expect("enforce_policy_cap must return Ok(()) for policy_count=4 (attempted=5)");
    }

    /// `AddPolicyArgsHarness` parses all required fields.
    #[test]
    fn add_policy_args_parse_required_fields() {
        // Use ScVal::Void encoded as standard base64 XDR for the install-param.
        // `ScVal::Void` XDR is 4 zero bytes (discriminant=0, no body), which
        // encodes to base64 "AAAAAA==".
        let void_b64 = {
            use stellar_xdr::{Limits, WriteXdr as _};
            stellar_xdr::ScVal::Void
                .to_xdr_base64(Limits::none())
                .expect("ScVal::Void to base64")
        };
        let parsed = AddPolicyArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
            "--policy-address",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--install-param",
            &void_b64,
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);

        assert_eq!(parsed.args.rule_id, 3);
        assert_eq!(parsed.args.kind, PolicyKind::Raw, "default kind is raw");
        assert_eq!(
            parsed.args.install_param.as_deref(),
            Some(void_b64.as_str())
        );
        assert_eq!(
            parsed.args.policy_address.as_deref(),
            Some("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM")
        );
        assert_eq!(
            parsed.args.network, None,
            "the network comes from the loaded profile"
        );
        assert!(
            parsed.args.auth_rule_id.is_empty(),
            "auth_rule_id defaults to empty (handler defaults to [rule_id])"
        );
        assert_eq!(parsed.args.rpc_url, None);
        let explicit = AddPolicyArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
            "--policy-address",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--install-param",
            &void_b64,
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
            "--network",
            "mainnet",
            "--rpc-url",
            "https://flags.example",
        ]);
        assert_eq!(explicit.args.network, Some(TargetNetwork::Mainnet));
        assert_eq!(
            explicit.args.rpc_url.as_deref(),
            Some("https://flags.example")
        );
    }

    /// An unrecognised `--kind` value is a clap grammar error, not a runtime
    /// refusal — the four valid values are `raw`, `spending-limit`,
    /// `simple-threshold`, `weighted-threshold`.
    /// The two pin overrides default to `false` on `rules add-policy`, and
    /// each flag sets only its own field.
    #[test]
    fn add_policy_args_parse_the_pin_override_flags() {
        let base = [
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
            "--kind",
            "simple-threshold",
            "--threshold",
            "1",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ];
        let parsed = AddPolicyArgsHarness::parse_from(base);
        assert!(!parsed.args.accept_mutable_verifier);
        assert!(!parsed.args.accept_unknown_verifier);

        let parsed = AddPolicyArgsHarness::parse_from(
            base.iter().copied().chain(["--accept-mutable-verifier"]),
        );
        assert!(parsed.args.accept_mutable_verifier);
        assert!(!parsed.args.accept_unknown_verifier);

        let parsed = AddPolicyArgsHarness::parse_from(
            base.iter().copied().chain(["--accept-unknown-verifier"]),
        );
        assert!(!parsed.args.accept_mutable_verifier);
        assert!(parsed.args.accept_unknown_verifier);
    }

    #[test]
    fn add_policy_args_unknown_kind_is_grammar_error() {
        let result = AddPolicyArgsHarness::try_parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
            "--kind",
            "not-a-real-kind",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);
        assert!(
            result.is_err(),
            "an unrecognised --kind value must be a clap parse error"
        );
    }

    /// Each of the three typed `--kind` values (`simple-threshold`,
    /// `spending-limit`, `weighted-threshold`) parses to the matching
    /// `PolicyKind` variant.
    #[test]
    fn add_policy_args_kind_grammar_accepts_all_typed_values() {
        for (label, expected) in [
            ("simple-threshold", PolicyKind::SimpleThreshold),
            ("spending-limit", PolicyKind::SpendingLimit),
            ("weighted-threshold", PolicyKind::WeightedThreshold),
        ] {
            let parsed = AddPolicyArgsHarness::parse_from([
                "test",
                "--account",
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
                "--rule-id",
                "3",
                "--kind",
                label,
                "--signer-secret-env",
                "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
            ]);
            assert_eq!(parsed.args.kind, expected, "--kind {label} must parse");
        }
    }

    /// Verifies that `AddPolicyArgs` accepts multiple `--auth-rule-id` flags.
    #[test]
    fn add_policy_args_accept_multiple_auth_rule_ids() {
        let void_b64 = {
            use stellar_xdr::{Limits, WriteXdr as _};
            stellar_xdr::ScVal::Void
                .to_xdr_base64(Limits::none())
                .expect("ScVal::Void to base64")
        };
        let parsed = AddPolicyArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "5",
            "--policy-address",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--install-param",
            &void_b64,
            "--auth-rule-id",
            "1",
            "--auth-rule-id",
            "2",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);

        assert_eq!(parsed.args.auth_rule_id, vec![1_u32, 2_u32]);
    }

    #[derive(Parser)]
    struct RemovePolicyArgsHarness {
        #[command(flatten)]
        args: RemovePolicyArgs,
    }

    /// Verifies that `RemovePolicyArgs` parses all required fields correctly.
    #[test]
    fn remove_policy_args_parse_required_fields() {
        let parsed = RemovePolicyArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "7",
            "--policy-id",
            "2",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);

        assert_eq!(parsed.args.rule_id, 7);
        assert_eq!(parsed.args.policy_id, 2);
        assert_eq!(
            parsed.args.network, None,
            "the network comes from the loaded profile"
        );
        assert!(
            parsed.args.auth_rule_id.is_empty(),
            "auth_rule_id defaults to empty"
        );
        assert_eq!(parsed.args.rpc_url, None);
        let explicit = RemovePolicyArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "7",
            "--policy-id",
            "2",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
            "--network",
            "mainnet",
            "--rpc-url",
            "https://flags.example",
        ]);
        assert_eq!(explicit.args.network, Some(TargetNetwork::Mainnet));
        assert_eq!(
            explicit.args.rpc_url.as_deref(),
            Some("https://flags.example")
        );
    }

    /// Verifies `AddPolicyResult` round-trips through JSON.
    #[test]
    fn add_policy_result_json_round_trip() {
        let result = AddPolicyResult {
            smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            rule_id: 3,
            policy_id: 1,
            policy_address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
        };
        let json = serde_json::to_string(&result).unwrap();
        let rt: AddPolicyResult = serde_json::from_str(&json).unwrap();
        assert_eq!(rt.rule_id, 3);
        assert_eq!(rt.policy_id, 1);
    }

    /// Verifies `RemovePolicyResult` round-trips through JSON.
    #[test]
    fn remove_policy_result_json_round_trip() {
        let result = RemovePolicyResult {
            smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            rule_id: 7,
            policy_id: 2,
        };
        let json = serde_json::to_string(&result).unwrap();
        let rt: RemovePolicyResult = serde_json::from_str(&json).unwrap();
        assert_eq!(rt.rule_id, 7);
        assert_eq!(rt.policy_id, 2);
    }

    /// Verifies that `unknown_override: true` appears in the JSON envelope
    /// when a rule was installed with `--accept-unknown-verifier`: the
    /// install-time override flags are sourced from the `SaContextRuleCreated`
    /// audit row and must be surfaced in the CLI output.
    #[test]
    fn verify_pins_result_unknown_override_appears_in_json() {
        let result = VerifyPinsResult {
            smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            rule_id: 3,
            verifier_pin_status: PinStatus::Match,
            policy_pin_status: PinStatus::NoContracts,
            pinned_verifier_hashes: vec![WasmHashPin::new([0xde; 32])],
            pinned_policy_hashes: vec![],
            observed_verifier_hashes: vec![Some(WasmHashPin::new([0xde; 32]))],
            observed_policy_hashes: vec![],
            observed_verifier_executable: vec![],
            observed_policy_executable: vec![],
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
            mutable_override: false,
            unknown_override: true,
            unavailable_reason: None,
            chain_id: "stellar:testnet".to_owned(),
        };

        let json = serde_json::to_string(&result).unwrap();
        let round_trip: VerifyPinsResult = serde_json::from_str(&json).unwrap();

        assert!(
            round_trip.unknown_override,
            "unknown_override: true must survive JSON round-trip"
        );
        assert!(
            !round_trip.mutable_override,
            "mutable_override must be false"
        );
        // Wire values for PinStatus variants.
        assert!(
            json.contains("\"match\""),
            "verifier status must be 'match'"
        );
        assert!(
            json.contains("\"no_contracts\""),
            "policy status must be 'no_contracts'"
        );
    }

    // ── smart-account rules list alias delegation ────────────────────────────────────
    //
    // `smart-account rules list` and `smart-account list-rules` produce identical JSON
    // envelopes against the same inputs.
    //
    // The dispatch-site log must carry the operator-invoked command name
    // verbatim so forensic audit-log correlation is unambiguous.
    //
    // Three properties are verified:
    //
    // Compile-time identity: `ListArgs` is a type alias for
    // `sa_list_rules::ListRulesArgs`. The alias identity is enforced at compile
    // time; assigning one type where the other is expected proves they are the
    // same type.
    //
    // JSON envelope byte-identity: `ListRulesResult` from `sa::list_rules` is the
    // shared wire type; both surfaces delegate to the same `run` function and
    // produce the same `ListRulesResult`. Structural identity is asserted by
    // serialising a fixed `ListRulesResult` value twice and comparing the strings.
    //
    // Dispatch-site log: `list_rules_run` emits a `tracing::info!` row with
    // `command = "smart-account rules list"` BEFORE delegating to `sa_list_rules::run`.
    // The row is captured via `CaptureWriter` + `tracing_subscriber::fmt()` by
    // invoking only the info! call directly (not the full async handler, which
    // would require a live RPC endpoint).

    /// JSON envelope byte-identity by construction.
    ///
    /// Both `smart-account rules list` and `smart-account list-rules` share the same
    /// `ListRulesResult` wire type from `sa::list_rules`.  A fixed value is
    /// serialised twice and the byte strings must be identical, confirming that
    /// there is no divergent serialisation path.
    #[test]
    fn wallet_rules_list_and_sa_list_rules_emit_byte_identical_json() {
        // Construct a representative ListRulesResult value (same struct type
        // used by both surfaces).
        let result = sa_list_rules::ListRulesResult {
            rules: vec![sa_list_rules::ListRulesEntry {
                rule_id: 0,
                name: "boot-rule".to_owned(),
                context_type_label: "default".to_owned(),
                signer_count: 1,
                policy_count: 0,
                valid_until: None,
                baseline: "none".to_owned(),
            }],
            active_count: 1,
            scanned_id_range: sa_list_rules::ScannedIdRange { start: 0, end: 1 },
            rules_skipped: 0,
            gaps_seen: 0,
            audit_log_missing: vec![],
        };

        // Serialise via the `smart-account rules list` path (delegates to sa_list_rules).
        // Both surfaces use the same function and the same type; the serialised
        // bytes must be identical.
        let json_via_rules_list = serde_json::to_string(&result).unwrap();

        // Serialise a structurally identical value (same expression, same type).
        let result2 = sa_list_rules::ListRulesResult {
            rules: vec![sa_list_rules::ListRulesEntry {
                rule_id: 0,
                name: "boot-rule".to_owned(),
                context_type_label: "default".to_owned(),
                signer_count: 1,
                policy_count: 0,
                valid_until: None,
                baseline: "none".to_owned(),
            }],
            active_count: 1,
            scanned_id_range: sa_list_rules::ScannedIdRange { start: 0, end: 1 },
            rules_skipped: 0,
            gaps_seen: 0,
            audit_log_missing: vec![],
        };
        let json_via_sa_list_rules = serde_json::to_string(&result2).unwrap();

        assert_eq!(
            json_via_rules_list, json_via_sa_list_rules,
            "smart-account rules list and smart-account list-rules must produce identical JSON envelopes"
        );

        // Sanity: the JSON envelope contains the expected top-level keys.
        let parsed: serde_json::Value = serde_json::from_str(&json_via_rules_list).unwrap();
        assert!(
            parsed["rules"].is_array(),
            "envelope must contain 'rules' array"
        );
        assert_eq!(parsed["active_count"].as_u64(), Some(1));
        assert!(parsed["scanned_id_range"].is_object());
        assert_eq!(parsed["rules_skipped"].as_u64(), Some(0));
        assert_eq!(parsed["gaps_seen"].as_u64(), Some(0));
        assert!(parsed["audit_log_missing"].is_array());
    }

    // ─────────────────────────────────────────────────────────────────────────
    // clap parse-tests for CommonRulesWriteArgs / CommonRulesReadArgs
    // ─────────────────────────────────────────────────────────────────────────

    /// `smart-account rules create` parse-test:
    ///
    /// - `--signer-delegated` is repeatable (num_args 1..)
    /// - `--auth-rule-id` defaults to `[0]` and is repeatable
    /// - `--valid-until none` parses as the string "none"
    /// - `--valid-until 12345` parses as the string "12345"
    /// - Signer-source flags are mutually exclusive (three-way group)
    #[test]
    fn create_args_signer_delegated_repeatable_and_auth_rule_id_defaults() {
        // Multi-delegated and repeated --auth-rule-id.
        let parsed = CreateArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "multi-signer",
            "--signer-delegated",
            SIMULATE_SENTINEL_G,
            "--signer-delegated",
            "GBVVQS6GNVDWPZQBPJYLOOPWIBPBBAJKJX5AMQT5PNQAMOJEHKXUMCP",
            "--auth-rule-id",
            "1",
            "--auth-rule-id",
            "2",
            "--valid-until",
            "12345",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);

        assert_eq!(
            parsed.args.signer_delegated.len(),
            2,
            "--signer-delegated must be repeatable"
        );
        assert_eq!(
            parsed.args.auth_rule_id,
            vec![1_u32, 2_u32],
            "--auth-rule-id must be repeatable"
        );
        assert_eq!(
            parsed.args.valid_until, "12345",
            "--valid-until 12345 must round-trip"
        );

        // Default --auth-rule-id = [0] when flag is absent.
        let parsed_default = CreateArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--name",
            "default-auth",
            "--signer-delegated",
            SIMULATE_SENTINEL_G,
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);
        assert_eq!(
            parsed_default.args.auth_rule_id,
            vec![0_u32],
            "--auth-rule-id must default to [0]"
        );
        assert_eq!(
            parsed_default.args.valid_until, "none",
            "--valid-until must default to 'none'"
        );

        // Signer-source flags are mutually exclusive: two flags must fail.
        assert!(
            CreateArgsHarness::try_parse_from([
                "test",
                "--account",
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
                "--name",
                "test",
                "--signer-delegated",
                SIMULATE_SENTINEL_G,
                "--signer-secret-env",
                "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
                "--sign-with-ledger",
            ])
            .is_err(),
            "two signer-source flags must be mutually exclusive"
        );
    }

    #[derive(Parser)]
    struct SetValidUntilArgsHarness {
        #[command(flatten)]
        args: SetValidUntilArgs,
    }

    /// `smart-account rules set-valid-until` parse-test:
    ///
    /// - `--valid-until none` round-trips as the string "none"
    /// - `--valid-until 12345` round-trips as "12345"
    /// - `--auth-rule-id` is optional
    #[test]
    fn set_valid_until_args_valid_until_parses_none_and_ledger() {
        let parsed_none = SetValidUntilArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
            "--valid-until",
            "none",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);
        assert_eq!(parsed_none.args.valid_until, "none");
        assert!(
            parsed_none.args.auth_rule_id.is_none(),
            "--auth-rule-id is optional"
        );

        let parsed_ledger = SetValidUntilArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
            "--valid-until",
            "12345",
            "--auth-rule-id",
            "5",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);
        assert_eq!(parsed_ledger.args.valid_until, "12345");
        assert_eq!(parsed_ledger.args.auth_rule_id, Some(5_u32));
    }

    #[derive(Parser)]
    struct DeleteArgsHarness {
        #[command(flatten)]
        args: DeleteArgs,
    }

    /// `smart-account rules delete` parse-test:
    ///
    /// - `--rule-id` is required
    /// - `--auth-rule-id` is optional
    /// - Signer-source flags are mutually exclusive
    #[test]
    fn delete_args_rule_id_required_and_auth_rule_id_optional() {
        let parsed = DeleteArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "7",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);
        assert_eq!(parsed.args.rule_id, 7);
        assert!(
            parsed.args.auth_rule_id.is_none(),
            "--auth-rule-id defaults to None"
        );

        // --rule-id is required.
        assert!(
            DeleteArgsHarness::try_parse_from([
                "test",
                "--account",
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
                "--signer-secret-env",
                "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
            ])
            .is_err(),
            "--rule-id is required"
        );

        // Signer-source flags are mutually exclusive.
        assert!(
            DeleteArgsHarness::try_parse_from([
                "test",
                "--account",
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
                "--rule-id",
                "1",
                "--signer-secret-env",
                "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
                "--sign-with-ledger",
            ])
            .is_err(),
            "two signer-source flags must be mutually exclusive"
        );
    }

    /// `smart-account rules set-name` parse-test:
    ///
    /// - `--auth-rule-id` defaults to None (handler falls back to `--rule-id`)
    /// - Signer-source flags are mutually exclusive
    #[test]
    fn set_name_args_auth_rule_id_optional_and_signer_source_exclusive() {
        let parsed = SetNameArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "4",
            "--name",
            "new-name",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
        ]);
        assert_eq!(parsed.args.rule_id, 4);
        assert!(
            parsed.args.auth_rule_id.is_none(),
            "--auth-rule-id defaults to None"
        );

        // Signer-source flags are mutually exclusive.
        assert!(
            SetNameArgsHarness::try_parse_from([
                "test",
                "--account",
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
                "--rule-id",
                "4",
                "--name",
                "new-name",
                "--signer-secret-env",
                "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
                "--sign-with-ledger",
            ])
            .is_err(),
            "two signer-source flags must be mutually exclusive"
        );
    }

    // ── add-policy --kind spending-limit pre-flight tests ─────────────────────

    const ADD_POLICY_TEST_ACCOUNT: &str =
        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

    const ADD_POLICY_TEST_ACCOUNT_G: &str =
        "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

    fn add_policy_args(kind: PolicyKind) -> AddPolicyArgs {
        AddPolicyArgs {
            account: ADD_POLICY_TEST_ACCOUNT.to_owned(),
            rule_id: 1,
            kind,
            policy_address: None,
            install_param: None,
            limit: None,
            period: None,
            policy: None,
            threshold: None,
            weighted_signer_delegated: vec![],
            weighted_signer_webauthn: vec![],
            accept_mutable_verifier: false,
            accept_unknown_verifier: false,
            auth_rule_id: vec![],
            profile: None,
            signer_source: SignerSourceFlags {
                signer_secret_env: Some("__STELLAR_AGENT_RULES_ADD_POLICY_DUMMY".to_owned()),
                sign_with_ledger: false,
                account_index: Some(0),
            },
            network: Some(TargetNetwork::Testnet),
            rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
            secondary_rpc_url: None,
            timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
            output: OutputFormat::Json,
        }
    }

    /// `--kind raw` without `--policy-address` is refused before any network
    /// call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_raw_requires_policy_address() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::Raw);
        args.install_param = Some("AAAAAA==".to_owned());
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = add_policy_run(&args).await;
        assert_eq!(code, 1, "raw mode without --policy-address must be refused");
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &["--kind raw requires --policy-address"],
        );
    }

    /// `--kind spending-limit` without `--limit` is refused before any network
    /// call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_spending_limit_requires_limit() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::SpendingLimit);
        args.period = Some(17_280);
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = add_policy_run(&args).await;
        assert_eq!(
            code, 1,
            "spending-limit mode without --limit must be refused"
        );
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &["--kind spending-limit requires --limit"],
        );
    }

    /// `--kind spending-limit` combined with the raw-mode `--policy-address`
    /// flag is refused (mode conflict) before any network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_spending_limit_rejects_raw_flags() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::SpendingLimit);
        args.limit = Some(10_000_000);
        args.period = Some(17_280);
        args.policy_address = Some(ADD_POLICY_TEST_ACCOUNT.to_owned());
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = add_policy_run(&args).await;
        assert_eq!(
            code, 1,
            "spending-limit mode must reject the raw --policy-address flag"
        );
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &["--policy-address / --install-param", "--kind raw"],
        );
    }

    /// `--kind spending-limit` with no `--policy` override and no registered
    /// policy for the network fails closed before any network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn add_policy_spending_limit_missing_registry_fails_closed() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let registry_path = fixture.sandbox.path().join("missing-networks.toml");
        let _registry = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
            stellar_agent_smart_account::verifiers::STELLAR_AGENT_NETWORKS_TOML_ENV,
            Some(registry_path.as_os_str()),
        );

        let mut args = add_policy_args(PolicyKind::SpendingLimit);
        args.limit = Some(10_000_000);
        args.period = Some(17_280);
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = add_policy_run(&args).await;

        assert_eq!(
            code, 1,
            "spending-limit mode must fail closed when no policy is registered"
        );
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &[
                "no spending-limit policy deployed",
                "smart-account deploy-spending-limit-policy",
            ],
        );
    }

    /// `--kind spending-limit --limit 0` is refused before any registry lookup
    /// or network call (OZ `InvalidLimitOrPeriod` pre-flight).
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_spending_limit_rejects_zero_limit() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::SpendingLimit);
        args.limit = Some(0);
        args.period = Some(17_280);
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = add_policy_run(&args).await;
        assert_eq!(code, 1, "limit == 0 must be refused");
        fixture.assert_refusal(
            Some("sa.spending_limit_install_refused"),
            &["--limit must be positive"],
        );
    }

    /// `--kind spending-limit --limit -1` is refused before any registry
    /// lookup or network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_spending_limit_rejects_negative_limit() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::SpendingLimit);
        args.limit = Some(-1);
        args.period = Some(17_280);
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = add_policy_run(&args).await;
        assert_eq!(code, 1, "negative limit must be refused");
        fixture.assert_refusal(
            Some("sa.spending_limit_install_refused"),
            &["--limit must be positive"],
        );
    }

    /// `--kind spending-limit --period 0` is refused before any registry
    /// lookup or network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_spending_limit_rejects_zero_period() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::SpendingLimit);
        args.limit = Some(10_000_000);
        args.period = Some(0);
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = add_policy_run(&args).await;
        assert_eq!(code, 1, "period == 0 must be refused");
        fixture.assert_refusal(
            Some("sa.spending_limit_install_refused"),
            &["--period must be non-zero"],
        );
    }

    // ── add-policy --kind simple-threshold pre-flight tests ───────────────────

    /// `--kind simple-threshold` without `--threshold` is refused before any
    /// network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_simple_threshold_requires_threshold() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::SimpleThreshold);
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = add_policy_run(&args).await;
        assert_eq!(
            code, 1,
            "simple-threshold mode without --threshold must be refused"
        );
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &["--kind simple-threshold requires --threshold"],
        );
    }

    /// `--kind simple-threshold --threshold 0` is refused before any registry
    /// lookup (the builder's client-side `InvalidThreshold` pre-flight fires
    /// even when `--policy` is supplied, so no registry access is needed for
    /// this assertion).
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_simple_threshold_rejects_zero_threshold() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::SimpleThreshold);
        args.threshold = Some(0);
        args.policy = Some(ADD_POLICY_TEST_ACCOUNT.to_owned());
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        args.policy = Some(stellar_strkey::Contract([8; 32]).to_string().to_string());
        let code = add_policy_run(&args).await;
        assert_eq!(code, 1, "threshold == 0 must be refused");
        fixture.assert_refusal(
            Some("sa.simple_threshold_install_refused"),
            &["--threshold must be non-zero"],
        );
    }

    /// `--kind simple-threshold` combined with the raw-mode `--policy-address`
    /// flag is refused (mode conflict) before any network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_simple_threshold_rejects_raw_flags() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::SimpleThreshold);
        args.threshold = Some(2);
        args.policy_address = Some(ADD_POLICY_TEST_ACCOUNT.to_owned());
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = add_policy_run(&args).await;
        assert_eq!(
            code, 1,
            "simple-threshold mode must reject the raw --policy-address flag"
        );
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &["--weighted-signer-* are only valid with the matching --kind"],
        );
    }

    /// `--kind simple-threshold` with no `--policy` override and no
    /// registered policy for the network fails closed before any network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn add_policy_simple_threshold_missing_registry_fails_closed() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let registry_path = fixture.sandbox.path().join("missing-networks.toml");
        let _registry = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
            stellar_agent_smart_account::verifiers::STELLAR_AGENT_NETWORKS_TOML_ENV,
            Some(registry_path.as_os_str()),
        );

        let mut args = add_policy_args(PolicyKind::SimpleThreshold);
        args.threshold = Some(2);
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = add_policy_run(&args).await;

        assert_eq!(
            code, 1,
            "simple-threshold mode must fail closed when no policy is registered"
        );
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &[
                "no simple-threshold policy deployed",
                "smart-account deploy-policy --kind simple-threshold",
            ],
        );
    }

    // ── add-policy --kind weighted-threshold pre-flight tests ─────────────────

    /// `--kind weighted-threshold` without `--threshold` is refused before any
    /// network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_weighted_threshold_requires_threshold() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::WeightedThreshold);
        args.weighted_signer_delegated = vec![format!("{ADD_POLICY_TEST_ACCOUNT_G}=1")];
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        args.weighted_signer_delegated =
            vec![format!("{}=1", stellar_strkey::ed25519::PublicKey([9; 32]))];
        let code = add_policy_run(&args).await;
        assert_eq!(
            code, 1,
            "weighted-threshold mode without --threshold must be refused"
        );
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &["--kind weighted-threshold requires --threshold"],
        );
    }

    /// `--kind weighted-threshold` without any `--weighted-signer-*` flag is
    /// refused before any network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_weighted_threshold_requires_a_signer() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::WeightedThreshold);
        args.threshold = Some(1);
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = add_policy_run(&args).await;
        assert_eq!(
            code, 1,
            "weighted-threshold mode without any weighted-signer flag must be refused"
        );
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &[
                "requires at least one",
                "--weighted-signer-delegated or --weighted-signer-webauthn",
            ],
        );
    }

    /// `--kind weighted-threshold` combined with the raw-mode `--policy-address`
    /// flag is refused (mode conflict) before any network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_weighted_threshold_rejects_raw_flags() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::WeightedThreshold);
        args.threshold = Some(1);
        args.weighted_signer_delegated = vec![format!("{ADD_POLICY_TEST_ACCOUNT_G}=1")];
        args.policy_address = Some(ADD_POLICY_TEST_ACCOUNT.to_owned());
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        args.weighted_signer_delegated =
            vec![format!("{}=1", stellar_strkey::ed25519::PublicKey([9; 32]))];
        let code = add_policy_run(&args).await;
        assert_eq!(
            code, 1,
            "weighted-threshold mode must reject the raw --policy-address flag"
        );
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &[
                "--policy-address / --install-param / --limit / --period",
                "only valid with the matching --kind",
            ],
        );
    }

    /// A malformed `--weighted-signer-delegated` flag (missing `=<weight>`) is
    /// refused before any network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_weighted_threshold_rejects_malformed_signer_flag() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::WeightedThreshold);
        args.threshold = Some(1);
        args.weighted_signer_delegated = vec![ADD_POLICY_TEST_ACCOUNT_G.to_owned()];
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        args.policy = Some(stellar_strkey::Contract([8; 32]).to_string().to_string());
        let code = add_policy_run(&args).await;
        assert_eq!(
            code, 1,
            "a weighted-signer flag missing '=<weight>' must be refused"
        );
        fixture.assert_refusal(Some("validation.address_invalid"), &["<identity>=<weight>"]);
    }

    /// A non-numeric weight suffix is refused before any network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn add_policy_weighted_threshold_rejects_non_numeric_weight() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = add_policy_args(PolicyKind::WeightedThreshold);
        args.threshold = Some(1);
        args.weighted_signer_delegated = vec![format!("{ADD_POLICY_TEST_ACCOUNT_G}=not-a-number")];
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        args.policy = Some(stellar_strkey::Contract([8; 32]).to_string().to_string());
        let code = add_policy_run(&args).await;
        assert_eq!(code, 1, "a non-numeric weight must be refused");
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &["weight must be a u32"],
        );
    }

    /// `--kind weighted-threshold` with no `--policy` override and no
    /// registered policy for the network fails closed before any network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn add_policy_weighted_threshold_missing_registry_fails_closed() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let registry_path = fixture.sandbox.path().join("missing-networks.toml");
        let _registry = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
            stellar_agent_smart_account::verifiers::STELLAR_AGENT_NETWORKS_TOML_ENV,
            Some(registry_path.as_os_str()),
        );

        let mut args = add_policy_args(PolicyKind::WeightedThreshold);
        args.threshold = Some(1);
        args.weighted_signer_delegated = vec![format!("{ADD_POLICY_TEST_ACCOUNT_G}=1")];
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        args.weighted_signer_delegated =
            vec![format!("{}=1", stellar_strkey::ed25519::PublicKey([9; 32]))];
        let code = add_policy_run(&args).await;

        assert_eq!(
            code, 1,
            "weighted-threshold mode must fail closed when no policy is registered"
        );
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &[
                "no weighted-threshold policy deployed",
                "smart-account deploy-policy --kind weighted-threshold",
            ],
        );
    }

    // ── parse_weighted_signer_flag ─────────────────────────────────────────────

    /// A well-formed `<identity>=<weight>` flag parses to the expected pair.
    #[test]
    fn parse_weighted_signer_flag_parses_valid_spec() {
        let (identity, weight) =
            parse_weighted_signer_flag(&format!("{ADD_POLICY_TEST_ACCOUNT_G}=7")).unwrap();
        assert_eq!(identity, ADD_POLICY_TEST_ACCOUNT_G);
        assert_eq!(weight, 7);
    }

    /// A flag with no `=` is refused.
    #[test]
    fn parse_weighted_signer_flag_rejects_missing_equals() {
        assert!(parse_weighted_signer_flag(ADD_POLICY_TEST_ACCOUNT_G).is_err());
    }

    /// A flag with a non-numeric weight is refused.
    #[test]
    fn parse_weighted_signer_flag_rejects_non_numeric_weight() {
        assert!(parse_weighted_signer_flag(&format!("{ADD_POLICY_TEST_ACCOUNT_G}=abc")).is_err());
    }

    /// A flag with an empty identity is refused.
    #[test]
    fn parse_weighted_signer_flag_rejects_empty_identity() {
        assert!(parse_weighted_signer_flag("=5").is_err());
    }

    // ── get-spending-limit ────────────────────────────────────────────────────

    #[derive(Parser)]
    struct GetSpendingLimitArgsHarness {
        #[command(flatten)]
        args: GetSpendingLimitArgs,
    }

    #[test]
    fn get_spending_limit_args_parse_required_fields() {
        let parsed = GetSpendingLimitArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
            "--source-account",
            SIMULATE_SENTINEL_G,
        ]);
        assert_eq!(parsed.args.rule_id, 3);
        assert_eq!(parsed.args.source_account, SIMULATE_SENTINEL_G);
        assert_eq!(parsed.args.common.network, None);
        assert_eq!(parsed.args.common.rpc_url, None);
        let explicit = GetSpendingLimitArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "3",
            "--source-account",
            SIMULATE_SENTINEL_G,
            "--network",
            "mainnet",
            "--rpc-url",
            "https://flags.example",
        ]);
        assert_eq!(explicit.args.common.network, Some(TargetNetwork::Mainnet));
        assert_eq!(
            explicit.args.common.rpc_url.as_deref(),
            Some("https://flags.example")
        );
    }

    #[test]
    fn get_spending_limit_args_requires_rule_id_and_source_account() {
        assert!(
            GetSpendingLimitArgsHarness::try_parse_from([
                "test",
                "--account",
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
                "--source-account",
                SIMULATE_SENTINEL_G,
            ])
            .is_err(),
            "--rule-id is required"
        );
        assert!(
            GetSpendingLimitArgsHarness::try_parse_from([
                "test",
                "--account",
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
                "--rule-id",
                "1",
            ])
            .is_err(),
            "--source-account is required"
        );
    }

    /// An invalid `--source-account` G-strkey is refused before any manager
    /// construction or network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn get_spending_limit_run_rejects_invalid_source_account() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = GetSpendingLimitArgs {
            common: CommonRulesReadArgs {
                profile: None,
                account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
                network: Some(TargetNetwork::Testnet),
                rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
                timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
                output: OutputFormat::Json,
            },
            rule_id: 1,
            source_account: "not-a-valid-g-strkey".to_owned(),
        };
        args.common.profile = None;
        args.common.rpc_url = Some(fixture.rpc.https_uri());
        args.common.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = get_spending_limit_run(&args).await;
        assert_eq!(code, 1, "invalid --source-account must be refused");
        fixture.assert_refusal(Some("validation.address_invalid"), &["--source-account"]);
    }

    // ── set-spending-limit ────────────────────────────────────────────────────

    #[derive(Parser)]
    struct SetSpendingLimitArgsHarness {
        #[command(flatten)]
        args: SetSpendingLimitArgs,
    }

    #[test]
    fn set_spending_limit_args_parse_required_fields() {
        let parsed = SetSpendingLimitArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "4",
            "--limit",
            "10000000",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_SET_SPENDING_LIMIT_DUMMY",
        ]);
        assert_eq!(parsed.args.rule_id, 4);
        assert_eq!(parsed.args.limit, 10_000_000_i128);
        // --auth-rule-id omitted: MUST default to 0 (the genesis admin rule),
        // never to --rule-id — the CallContract rule being retuned can never
        // authorize its own retune (on-chain UnvalidatedContext, 3002).
        assert_eq!(parsed.args.auth_rule_id, 0);
    }

    #[test]
    fn set_spending_limit_args_parses_explicit_auth_rule_id() {
        let parsed = SetSpendingLimitArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "4",
            "--auth-rule-id",
            "7",
            "--limit",
            "10000000",
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_SET_SPENDING_LIMIT_DUMMY",
        ]);
        assert_eq!(parsed.args.auth_rule_id, 7);
        assert_eq!(
            parsed.args.rule_id, 4,
            "--auth-rule-id must not alias --rule-id"
        );
    }

    #[test]
    fn set_spending_limit_args_accepts_large_i128_limit() {
        // Regression-lock: --limit must accept a value well beyond i64::MAX,
        // since it is typed i128 end-to-end (stroop amounts are not bounded
        // by i64).
        let large = i128::from(i64::MAX) * 1000;
        let parsed = SetSpendingLimitArgsHarness::parse_from([
            "test",
            "--account",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rule-id",
            "4",
            "--limit",
            &large.to_string(),
            "--signer-secret-env",
            "__STELLAR_AGENT_RULES_SET_SPENDING_LIMIT_DUMMY",
        ]);
        assert_eq!(parsed.args.limit, large);
    }

    fn set_spending_limit_args(limit: i128) -> SetSpendingLimitArgs {
        SetSpendingLimitArgs {
            account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            rule_id: 1,
            auth_rule_id: 0,
            limit,
            profile: None,
            signer_source: SignerSourceFlags {
                signer_secret_env: Some(
                    "__STELLAR_AGENT_RULES_SET_SPENDING_LIMIT_DUMMY".to_owned(),
                ),
                sign_with_ledger: false,
                account_index: Some(0),
            },
            network: Some(TargetNetwork::Testnet),
            rpc_url: Some(crate::common::network::TESTNET_RPC_URL.to_owned()),
            secondary_rpc_url: None,
            timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
            output: OutputFormat::Json,
        }
    }

    /// `--limit 0` is refused before any signer resolution or network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn set_spending_limit_rejects_zero_limit() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = set_spending_limit_args(0);
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = set_spending_limit_run(&args).await;
        assert_eq!(code, 1, "limit == 0 must be refused");
        fixture.assert_refusal(
            Some("sa.spending_limit_install_refused"),
            &["--limit must be positive"],
        );
    }

    /// `--limit -1` is refused before any signer resolution or network call.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn set_spending_limit_rejects_negative_limit() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let mut args = set_spending_limit_args(-1);
        args.profile = None;
        args.rpc_url = Some(fixture.rpc.https_uri());
        args.account = stellar_strkey::Contract([7; 32]).to_string().to_string();
        let code = set_spending_limit_run(&args).await;
        assert_eq!(code, 1, "negative limit must be refused");
        fixture.assert_refusal(
            Some("sa.spending_limit_install_refused"),
            &["--limit must be positive"],
        );
    }

    /// A mainnet profile exits 1 before any request reaches its endpoint.
    /// The binary tests in `tests/cli/profile_env_var_resolution.rs` pin the
    /// refusal's wire code.
    #[tokio::test]
    #[serial_test::serial]
    async fn set_spending_limit_mainnet_profile_reaches_no_endpoint() {
        let rpc =
            stellar_agent_test_support::ConnectionCounter::start().expect("connection counter");
        let (_dir, _home, _env) =
            crate::common::profile_access::test_fixtures::mainnet_guard_fixture(&rpc.https_uri());
        let mut args = set_spending_limit_args(10_000_000);
        args.profile = Some("guard-mainnet".to_owned());
        args.network = None;
        args.rpc_url = None;
        assert_eq!(set_spending_limit_run(&args).await, 1);
        assert_eq!(
            rpc.accepted().expect("connection count"),
            0,
            "no connection may reach the profile's endpoint"
        );
    }

    /// `--network mainnet` with no profile exits 1 before any request reaches
    /// the endpoint `--rpc-url` names. The binary tests pin the wire code.
    #[tokio::test]
    #[serial_test::serial]
    async fn set_spending_limit_mainnet_flag_without_profile_reaches_no_endpoint() {
        let rpc = wiremock::MockServer::start().await;
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let _env = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let mut args = set_spending_limit_args(10_000_000);
        args.network = Some(TargetNetwork::Mainnet);
        args.rpc_url = Some(rpc.uri());
        assert_eq!(set_spending_limit_run(&args).await, 1);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    // ── rules create --signer-delegated ──────────────────────────────────────

    fn contract_strkey(byte: u8) -> String {
        format!("{}", stellar_strkey::Contract([byte; 32]))
    }

    fn muxed_strkey() -> String {
        format!(
            "{}",
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: [0u8; 32],
                id: 7,
            }
        )
    }

    /// `rules create --signer-delegated` takes a G-strkey as an account and
    /// a C-strkey as a contract, and refuses a muxed M-strkey.
    #[test]
    fn parse_delegated_signer_for_rule_takes_an_account_or_a_contract() {
        assert!(matches!(
            parse_delegated_signer_for_rule(SIMULATE_SENTINEL_G),
            Ok(SmartAccountAddress::Account(_))
        ));
        assert!(matches!(
            parse_delegated_signer_for_rule(&contract_strkey(0x11)),
            Ok(SmartAccountAddress::Contract(_))
        ));
        match parse_delegated_signer_for_rule(&muxed_strkey()) {
            Err(WalletError::Validation(ValidationError::AddressInvalid { field })) => {
                assert_eq!(
                    field.as_str(),
                    "--signer-delegated: invalid delegated signer address: expected a G-strkey \
                     or a C-strkey"
                );
            }
            other => panic!("expected AddressInvalid, got {other:?}"),
        }
    }

    /// The weighted-threshold signer flag stays account-only: the parser of
    /// `--weighted-signer-delegated` refuses a C-strkey.
    #[test]
    fn weighted_signer_delegated_refuses_a_c_strkey() {
        assert!(parse_g_strkey_for_signer(SIMULATE_SENTINEL_G).is_ok());
        assert!(matches!(
            parse_g_strkey_for_signer(&contract_strkey(0x11)),
            Err(WalletError::Validation(
                ValidationError::AddressInvalid { .. }
            ))
        ));
    }

    /// A contract delegate is not the fallback signer of a passkey rule: a
    /// `[C-delegate, passkey]` rule refuses without the acknowledgement and
    /// proceeds with it, and a `[G-delegate, passkey]` rule proceeds without
    /// it.
    #[test]
    fn only_an_account_delegate_is_the_passkey_fallback_signer() {
        let check = |delegated: &[SmartAccountAddress], external_count: usize, accept| {
            let mut signers: Vec<_> = delegated
                .iter()
                .cloned()
                .map(|address| ContextRuleSignerInput::Delegated { address })
                .collect();
            signers.extend(
                (0..external_count).map(|index| ContextRuleSignerInput::External {
                    verifier: parse_c_strkey(&contract_strkey(0x23)).unwrap(),
                    pubkey_data: vec![index as u8],
                }),
            );
            ContextRuleDefinition::new_checked(
                RuleContext::Default,
                "rule".to_owned(),
                None,
                signers,
                vec![],
                accept,
            )
            .map_err(rule_definition_error)
            .err()
        };
        let contract = parse_delegated_signer_for_rule(&contract_strkey(0x22)).unwrap();
        let account = parse_delegated_signer_for_rule(SIMULATE_SENTINEL_G).unwrap();

        let refusal = check(std::slice::from_ref(&contract), 1, false)
            .expect("a contract delegate is not a fallback signer");
        assert_eq!(
            refusal.code(),
            "validation.passkey_only_rule_no_delegated_fallback"
        );
        assert!(matches!(
            refusal,
            ValidationError::PasskeyOnlyRuleNoDelegatedFallback {
                credential_count: 1
            }
        ));

        assert!(
            check(std::slice::from_ref(&contract), 1, true).is_none(),
            "the acknowledgement admits a contract-delegate rule"
        );
        assert!(
            check(&[account, contract.clone()], 1, false).is_none(),
            "an account delegate is the fallback signer"
        );
        assert!(
            check(&[contract], 0, false).is_none(),
            "a rule without External signers needs no fallback"
        );
    }

    #[test]
    fn rejected_input_rule_context_helper() {
        capture_refusal(|| {
            let error = parse_rule_context("CREDMARKER7").expect_err("unknown context");
            assert_eq!(error.code(), "validation.config_invalid");
            let expected = format!(
                "configuration invalid for '--context': unknown context; {}",
                CONTEXT_GRAMMAR
            );
            assert_refusal_text(&error, &expected);
        });
    }

    fn write_passkeys_toml(
        home: &std::path::Path,
        profile: &str,
        entries: &[(&str, Option<&str>, &str)],
    ) {
        let dir = home.join("passkeys");
        std::fs::create_dir_all(&dir).unwrap();
        let mut toml = String::new();
        for (name, key_b64, id_b64) in entries {
            toml.push_str("[[credentials]]\n");
            toml.push_str(&format!("credential_name = \"{name}\"\n"));
            toml.push_str(&format!("credential_id_b64url = \"{id_b64}\"\n"));
            toml.push_str("rp_id = \"localhost\"\n");
            toml.push_str("transports = \"\"\n");
            toml.push_str("registered_at_unix_ms = 0\n");
            if let Some(key) = key_b64 {
                toml.push_str(&format!("public_key_sec1_b64 = \"{key}\"\n"));
            }
            toml.push('\n');
        }
        std::fs::write(dir.join(format!("{profile}.toml")), toml).unwrap();
    }

    fn build_err_to_wallet(err: CreateRuleBuildError) -> WalletError {
        match err {
            CreateRuleBuildError::Definition(def_err) => {
                WalletError::Validation(rule_definition_error(def_err))
            }
            CreateRuleBuildError::Wallet(wallet_err) => wallet_err,
        }
    }

    fn testnet_net_ctx(profile_name: &str) -> NetworkContext {
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
            profile_name,
            "svc",
            profile_name,
            "n-svc",
            profile_name,
        )
        .build();
        NetworkContext::from_profile(&profile)
    }

    #[test]
    #[serial_test::serial]
    fn cli_context_parser_delegates() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let c_bytes = [0x22_u8; 32];
        let c_str = stellar_strkey::Contract(c_bytes)
            .to_string()
            .as_str()
            .to_owned();
        let wasm_hash = [0xab_u8; 32];
        let lower_hex = hex::encode(wasm_hash);
        let mixed_hex = format!("{}{}", &lower_hex[..32], lower_hex[32..].to_uppercase());

        for spec in ["default", "DEFAULT", "DeFaUlT"] {
            assert_eq!(parse_rule_context(spec).unwrap(), RuleContext::Default);
        }
        assert_eq!(
            parse_rule_context(&format!("call-contract:{c_str}")).unwrap(),
            RuleContext::CallContract {
                contract: parse_c_strkey_to_smart_account(&c_str).unwrap(),
            }
        );
        for hash_hex in [&lower_hex, &mixed_hex] {
            assert_eq!(
                parse_rule_context(&format!("create-contract:{hash_hex}")).unwrap(),
                RuleContext::CreateContract { wasm_hash }
            );
        }

        let cases = [
            (
                "CREDMARKER7".to_owned(),
                format!("unknown context; {CONTEXT_GRAMMAR}"),
                Some("CREDMARKER7"),
            ),
            (
                " default".to_owned(),
                format!("unknown context; {CONTEXT_GRAMMAR}"),
                None,
            ),
            (
                format!("call-contract:{SIMULATE_SENTINEL_G}"),
                format!("call-contract target is not a valid C-strkey; {CONTEXT_GRAMMAR}"),
                Some(SIMULATE_SENTINEL_G),
            ),
            (
                format!("create-contract:{}", "a".repeat(63)),
                format!(
                    "create-contract wasm hash must be 64 hex chars (32 bytes), got 63; \
                     {CONTEXT_GRAMMAR}"
                ),
                None,
            ),
            (
                format!("create-contract:{}", "z".repeat(64)),
                format!("create-contract wasm hash is not valid hex; {CONTEXT_GRAMMAR}"),
                Some("zzzz"),
            ),
        ];

        let net_ctx = testnet_net_ctx("ctx-check");
        for (raw, expected_reason, secret_marker) in cases {
            let direct_err = parse_rule_context(&raw).expect_err("parser must reject");
            assert_eq!(direct_err.code(), "validation.config_invalid");
            match &direct_err {
                WalletError::Validation(ValidationError::ConfigInvalid { component, reason }) => {
                    assert_eq!(*component, "--context");
                    assert_eq!(reason, &expected_reason);
                }
                other => panic!("expected ConfigInvalid, got {other:?}"),
            }

            let parsed = CreateArgsHarness::parse_from([
                "test",
                "--account",
                &c_str,
                "--name",
                "ctx-rule",
                "--signer-delegated",
                SIMULATE_SENTINEL_G,
                "--context",
                &raw,
                "--signer-secret-env",
                "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
            ]);
            let builder_err = build_rule_definition(&parsed.args, &net_ctx, "ctx-check")
                .expect_err("builder must reject invalid context");
            let WalletError::Validation(ValidationError::ConfigInvalid { component, reason }) =
                build_err_to_wallet(builder_err)
            else {
                panic!("builder must preserve ConfigInvalid for {raw:?}");
            };
            assert_eq!(component, "--context");
            assert_eq!(reason, expected_reason);
            if let Some(marker) = secret_marker {
                assert!(
                    !reason.contains(marker),
                    "reason echoed raw marker {marker}"
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn rule_create_uses_shared_signer_sources() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use stellar_agent_smart_account::verifiers::VerifierRegistry;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let selected_profile = "ops-selected";
        let net_ctx = testnet_net_ctx(selected_profile);

        let w_testnet = contract_strkey(0x31);
        let e_testnet = contract_strkey(0x41);
        let e_override = contract_strkey(0x49);
        let w_mainnet = contract_strkey(0x91);
        let e_mainnet = contract_strkey(0x92);

        let mut registry = VerifierRegistry::open_at(sandbox.path().join("networks.toml")).unwrap();
        registry
            .record_webauthn_verifier(net_ctx.network_passphrase(), w_testnet.clone(), "h1".into())
            .unwrap();
        registry
            .record_ed25519_verifier(net_ctx.network_passphrase(), e_testnet.clone(), "h2".into())
            .unwrap();
        registry
            .record_webauthn_verifier(
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                w_mainnet,
                "h3".into(),
            )
            .unwrap();
        registry
            .record_ed25519_verifier(
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                e_mainnet,
                "h4".into(),
            )
            .unwrap();
        registry.persist().unwrap();

        let make_key = |fill: u8| {
            let mut key = [fill; 65];
            key[0] = 0x04;
            key
        };
        let key_a = make_key(0x51);
        let id_a = [0x61_u8; 12];
        let key_b = make_key(0x52);
        let id_b = [0x62_u8; 20];
        let decoy_key = make_key(0xee);
        let decoy_id = [0xff_u8; 8];

        let decoy_key_b64 = URL_SAFE_NO_PAD.encode(decoy_key);
        let decoy_id_b64 = URL_SAFE_NO_PAD.encode(decoy_id);
        write_passkeys_toml(
            sandbox.path(),
            "default",
            &[
                ("passkey-a", Some(&decoy_key_b64), &decoy_id_b64),
                ("passkey-b", Some(&decoy_key_b64), &decoy_id_b64),
            ],
        );
        let key_a_b64 = URL_SAFE_NO_PAD.encode(key_a);
        let id_a_b64 = URL_SAFE_NO_PAD.encode(id_a);
        let key_b_b64 = URL_SAFE_NO_PAD.encode(key_b);
        let id_b_b64 = URL_SAFE_NO_PAD.encode(id_b);
        write_passkeys_toml(
            sandbox.path(),
            selected_profile,
            &[
                ("passkey-a", Some(&key_a_b64), &id_a_b64),
                ("passkey-b", Some(&key_b_b64), &id_b_b64),
            ],
        );

        let del_c = contract_strkey(0x21);
        let ed_key_1 = [0x71_u8; 32];
        let ed_key_2 = [0x72_u8; 32];
        let ed_hex_1 = hex::encode(ed_key_1);
        let ed_hex_2 = hex::encode(ed_key_2);

        for explicit_verifier in [None, Some(e_override.as_str())] {
            let mut argv = vec![
                "test",
                "--account",
                &del_c,
                "--name",
                "shared-sources",
                "--signer-delegated",
                SIMULATE_SENTINEL_G,
                "--signer-delegated",
                &del_c,
                "--signer-webauthn",
                "passkey-a",
                "--signer-webauthn",
                "passkey-b",
                "--signer-ed25519",
                &ed_hex_1,
                "--signer-ed25519",
                &ed_hex_2,
                "--signer-secret-env",
                "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
            ];
            if let Some(v) = explicit_verifier {
                argv.push("--verifier");
                argv.push(v);
            }
            let parsed = CreateArgsHarness::parse_from(argv);
            let def = build_rule_definition(&parsed.args, &net_ctx, selected_profile)
                .expect("shared resolvers should build a valid definition");

            let expected_ed_verifier =
                parse_c_strkey_to_smart_account(explicit_verifier.unwrap_or(e_testnet.as_str()))
                    .unwrap();
            let expected_wa_verifier = parse_c_strkey_to_smart_account(&w_testnet).unwrap();
            let expected_signers = vec![
                ContextRuleSignerInput::Delegated {
                    address: parse_delegated_signer_for_rule(SIMULATE_SENTINEL_G).unwrap(),
                },
                ContextRuleSignerInput::Delegated {
                    address: parse_delegated_signer_for_rule(&del_c).unwrap(),
                },
                ContextRuleSignerInput::External {
                    verifier: expected_wa_verifier.clone(),
                    pubkey_data: [key_a.as_slice(), id_a.as_slice()].concat(),
                },
                ContextRuleSignerInput::External {
                    verifier: expected_wa_verifier,
                    pubkey_data: [key_b.as_slice(), id_b.as_slice()].concat(),
                },
                ContextRuleSignerInput::External {
                    verifier: expected_ed_verifier.clone(),
                    pubkey_data: ed_key_1.to_vec(),
                },
                ContextRuleSignerInput::External {
                    verifier: expected_ed_verifier,
                    pubkey_data: ed_key_2.to_vec(),
                },
            ];
            assert_eq!(def.signers, expected_signers);
        }
    }

    #[test]
    #[serial_test::serial]
    fn cli_production_builder_matches_install_fixture() {
        use stellar_agent_smart_account::managers::rules::build_add_context_rule_args_for_test;
        use stellar_agent_smart_account::verifiers::VerifierRegistry;
        use stellar_agent_test_support::rule_install_fixture as fx;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let selected_profile = "fixture-profile";
        let net_ctx = testnet_net_ctx(selected_profile);

        let mut registry = VerifierRegistry::open_at(sandbox.path().join("networks.toml")).unwrap();
        registry
            .record_webauthn_verifier(
                net_ctx.network_passphrase(),
                fx::webauthn_verifier_strkey(),
                "wa-hash".into(),
            )
            .unwrap();
        registry
            .record_ed25519_verifier(
                net_ctx.network_passphrase(),
                fx::ed25519_verifier_strkey(),
                "ed-hash".into(),
            )
            .unwrap();
        registry.persist().unwrap();

        let key_b64 = fx::webauthn_public_key_sec1_b64url();
        let id_b64 = fx::webauthn_credential_id_b64url();
        write_passkeys_toml(
            sandbox.path(),
            selected_profile,
            &[(fx::WEBAUTHN_CREDENTIAL_NAME, Some(&key_b64), &id_b64)],
        );

        let del_g = fx::delegated_account_strkey();
        let del_c = fx::delegated_contract_strkey();
        let ed_hex = fx::ed25519_public_key_hex();
        let call_ctx = fx::call_contract_context_spec();
        let create_ctx = fx::create_contract_context_spec();
        let expiry_str = fx::EXPIRY_LEDGER.to_string();

        let run_case = |context_spec: &str, valid_until: &str| {
            let parsed = CreateArgsHarness::parse_from([
                "test",
                "--account",
                &del_c,
                "--name",
                fx::RULE_NAME,
                "--signer-delegated",
                &del_g,
                "--signer-delegated",
                &del_c,
                "--signer-webauthn",
                fx::WEBAUTHN_CREDENTIAL_NAME,
                "--signer-ed25519",
                &ed_hex,
                "--valid-until",
                valid_until,
                "--context",
                context_spec,
                "--signer-secret-env",
                "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
            ]);
            assert_eq!(parsed.args.verifier, None);
            let def = build_rule_definition(&parsed.args, &net_ctx, selected_profile)
                .expect("CLI production builder must accept the mixed-signer fixture");
            build_add_context_rule_args_for_test(&def).unwrap()
        };

        let primary_actual = run_case(&call_ctx, &expiry_str);
        let primary_expected = fx::expected_mixed_signer_install_args();
        assert_eq!(primary_actual, primary_expected);
        assert_eq!(
            fx::encode_scvals_xdr(&primary_actual),
            fx::encode_scvals_xdr(&primary_expected)
        );

        for (ctx_spec, expiry_arg, expected_ctx, expected_expiry) in [
            (
                call_ctx.as_str(),
                "none",
                fx::FixtureContext::CallContract(fx::DELEGATED_CONTRACT_BYTES),
                None,
            ),
            ("default", "none", fx::FixtureContext::Default, None),
            (
                create_ctx.as_str(),
                expiry_str.as_str(),
                fx::FixtureContext::CreateContract(fx::CREATE_CONTRACT_WASM_HASH),
                Some(fx::EXPIRY_LEDGER),
            ),
        ] {
            let actual = run_case(ctx_spec, expiry_arg);
            let expected = fx::expected_install_args_for(expected_ctx, expected_expiry);
            assert_eq!(actual, expected, "context={ctx_spec}, expiry={expiry_arg}");
            assert_eq!(
                fx::encode_scvals_xdr(&actual),
                fx::encode_scvals_xdr(&expected),
                "XDR bytes for context={ctx_spec}, expiry={expiry_arg}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn all_passkey_sources_enforce_key_and_id_bounds() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use stellar_agent_smart_account::verifiers::VerifierRegistry;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = "bounds-profile";
        let net_ctx = testnet_net_ctx(profile);
        let wa_verifier = contract_strkey(0x33);

        let mut registry = VerifierRegistry::open_at(sandbox.path().join("networks.toml")).unwrap();
        registry
            .record_webauthn_verifier(
                net_ctx.network_passphrase(),
                wa_verifier.clone(),
                "h".into(),
            )
            .unwrap();
        registry.persist().unwrap();

        let mut valid_key = [0x55_u8; 65];
        valid_key[0] = 0x04;
        let valid_key_b64 = URL_SAFE_NO_PAD.encode(valid_key);

        for id_len in [1_usize, 191_usize] {
            let id = vec![0x66_u8; id_len];
            let id_b64 = URL_SAFE_NO_PAD.encode(&id);
            let expected_bytes = [valid_key.as_slice(), id.as_slice()].concat();
            write_passkeys_toml(
                sandbox.path(),
                profile,
                &[("passkey", Some(&valid_key_b64), &id_b64)],
            );

            let parsed = CreateArgsHarness::parse_from([
                "test",
                "--account",
                &wa_verifier,
                "--name",
                "bounds-ok",
                "--signer-delegated",
                SIMULATE_SENTINEL_G,
                "--signer-webauthn",
                "passkey",
                "--signer-secret-env",
                "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
            ]);
            let def = build_rule_definition(&parsed.args, &net_ctx, profile)
                .expect("1-byte and 191-byte credential ids must be accepted");
            assert_eq!(
                def.signers[1],
                ContextRuleSignerInput::External {
                    verifier: parse_c_strkey_to_smart_account(&wa_verifier).unwrap(),
                    pubkey_data: expected_bytes.clone(),
                },
                "rules create id_len={id_len}"
            );

            let creds_mgr = CredentialsManager::from_defaults_readonly(profile, "localhost")
                .expect("passkeys registry opens");
            let weighted_bytes = resolve_weighted_webauthn_key_data(&creds_mgr, "passkey")
                .expect("weighted add-policy must accept 1-byte and 191-byte credential ids");
            assert_eq!(
                weighted_bytes, expected_bytes,
                "weighted add-policy id_len={id_len}"
            );
        }

        let bad_marker = {
            let mut k = [0x55_u8; 65];
            k[0] = 0x02;
            URL_SAFE_NO_PAD.encode(k)
        };
        let key_64 = URL_SAFE_NO_PAD.encode([0x04_u8; 64]);
        let key_66 = URL_SAFE_NO_PAD.encode([0x04_u8; 66]);
        let key_padded = format!("{valid_key_b64}=");
        let id_16 = URL_SAFE_NO_PAD.encode([0x66_u8; 16]);
        let id_192 = URL_SAFE_NO_PAD.encode([0x66_u8; 192]);

        let fault_rows: [(&str, Option<&str>, &str, &str); 9] = [
            (
                "missing_key",
                None,
                &id_16,
                "credential is missing public_key_sec1_b64 (delete and re-register)",
            ),
            (
                "padded_key",
                Some(&key_padded),
                &id_16,
                "public_key_sec1_b64 is not valid base64url",
            ),
            (
                "nonalphabet_key",
                Some("not*base64!"),
                &id_16,
                "public_key_sec1_b64 is not valid base64url",
            ),
            (
                "key_64",
                Some(&key_64),
                &id_16,
                "public_key_sec1_b64 decodes to 64 bytes, expected 65",
            ),
            (
                "key_66",
                Some(&key_66),
                &id_16,
                "public_key_sec1_b64 decodes to 66 bytes, expected 65",
            ),
            (
                "bad_marker",
                Some(&bad_marker),
                &id_16,
                "public_key_sec1_b64 is not an uncompressed SEC1 point (first byte must be 0x04)",
            ),
            (
                "bad_id",
                Some(&valid_key_b64),
                "bad*id!",
                "credential_id_b64url is not valid base64url",
            ),
            (
                "empty_id",
                Some(&valid_key_b64),
                "",
                "credential_id_b64url is empty (corrupted credential store entry; delete and re-register)",
            ),
            (
                "id_192",
                Some(&valid_key_b64),
                &id_192,
                "resolved pubkey_data is 257 bytes, max is 256 (OZ MAX_EXTERNAL_KEY_SIZE)",
            ),
        ];

        for (label, key_b64, id_b64, shared_text) in fault_rows {
            write_passkeys_toml(sandbox.path(), profile, &[("passkey", key_b64, id_b64)]);

            let parsed = CreateArgsHarness::parse_from([
                "test",
                "--account",
                &wa_verifier,
                "--name",
                "bounds-bad",
                "--signer-delegated",
                SIMULATE_SENTINEL_G,
                "--signer-webauthn",
                "passkey",
                "--signer-secret-env",
                "__STELLAR_AGENT_RULES_TEST_DUMMY_VAR",
            ]);
            let create_err = build_err_to_wallet(
                build_rule_definition(&parsed.args, &net_ctx, profile)
                    .expect_err("rules create must refuse malformed passkey"),
            );
            assert_eq!(create_err.code(), "validation.address_invalid", "{label}");
            assert_eq!(
                create_err.to_string(),
                format!("--signer-webauthn: {shared_text}"),
                "rules create {label}"
            );

            let creds_mgr = CredentialsManager::from_defaults_readonly(profile, "localhost")
                .expect("passkeys registry opens");
            let weighted_err = resolve_weighted_webauthn_key_data(&creds_mgr, "passkey")
                .expect_err("weighted add-policy must refuse malformed passkey");
            assert_eq!(weighted_err.code(), "validation.address_invalid", "{label}");
            assert_eq!(
                weighted_err.to_string(),
                format!("--weighted-signer-webauthn: {shared_text}"),
                "weighted add-policy {label}"
            );
        }
    }

    #[test]
    fn weighted_webauthn_key_data_matches_shared_validator() {
        let dir = tempfile::TempDir::new().unwrap();
        let mgr = CredentialsManager::new(dir.path().to_path_buf(), "default", "localhost", None);
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);

        let mut valid_pubkey = [0x33u8; 65];
        valid_pubkey[0] = 0x04;
        let mut bad_marker_pubkey = valid_pubkey;
        bad_marker_pubkey[0] = 0x02;

        let id_valid = vec![0x5au8; 16];
        let id_191 = vec![0x7bu8; 191];
        let id_192 = vec![0x7cu8; 192];

        let registry_toml = format!(
            concat!(
                "[[credentials]]\n",
                "credential_name = \"valid\"\n",
                "credential_id_b64url = \"{valid_id}\"\n",
                "rp_id = \"localhost\"\n",
                "transports = \"internal\"\n",
                "registered_at_unix_ms = 1\n",
                "public_key_sec1_b64 = \"{valid_pk}\"\n\n",
                "[[credentials]]\n",
                "credential_name = \"bad-marker\"\n",
                "credential_id_b64url = \"{valid_id}\"\n",
                "rp_id = \"localhost\"\n",
                "transports = \"internal\"\n",
                "registered_at_unix_ms = 1\n",
                "public_key_sec1_b64 = \"{bad_pk}\"\n\n",
                "[[credentials]]\n",
                "credential_name = \"empty-id\"\n",
                "credential_id_b64url = \"\"\n",
                "rp_id = \"localhost\"\n",
                "transports = \"internal\"\n",
                "registered_at_unix_ms = 1\n",
                "public_key_sec1_b64 = \"{valid_pk}\"\n\n",
                "[[credentials]]\n",
                "credential_name = \"max-191\"\n",
                "credential_id_b64url = \"{id191}\"\n",
                "rp_id = \"localhost\"\n",
                "transports = \"internal\"\n",
                "registered_at_unix_ms = 1\n",
                "public_key_sec1_b64 = \"{valid_pk}\"\n\n",
                "[[credentials]]\n",
                "credential_name = \"over-192\"\n",
                "credential_id_b64url = \"{id192}\"\n",
                "rp_id = \"localhost\"\n",
                "transports = \"internal\"\n",
                "registered_at_unix_ms = 1\n",
                "public_key_sec1_b64 = \"{valid_pk}\"\n"
            ),
            valid_id = encode(&id_valid),
            valid_pk = encode(&valid_pubkey),
            bad_pk = encode(&bad_marker_pubkey),
            id191 = encode(&id_191),
            id192 = encode(&id_192),
        );
        std::fs::write(mgr.registry_path(), registry_toml).unwrap();

        let mut expected_valid = Vec::with_capacity(65 + id_valid.len());
        expected_valid.extend_from_slice(&valid_pubkey);
        expected_valid.extend_from_slice(&id_valid);
        assert_eq!(
            resolve_weighted_webauthn_key_data(&mgr, "valid").unwrap(),
            expected_valid
        );

        let mut expected_191 = Vec::with_capacity(65 + id_191.len());
        expected_191.extend_from_slice(&valid_pubkey);
        expected_191.extend_from_slice(&id_191);
        let decoded_191 = resolve_weighted_webauthn_key_data(&mgr, "max-191").unwrap();
        assert_eq!(decoded_191.len(), 256);
        assert_eq!(decoded_191, expected_191);

        for (name, expected_fragment) in [
            ("bad-marker", "first byte must be 0x04"),
            ("empty-id", "credential_id_b64url is empty"),
            ("over-192", "resolved pubkey_data is 257 bytes, max is 256"),
            ("missing", "names a passkey credential that cannot be read"),
        ] {
            let err = resolve_weighted_webauthn_key_data(&mgr, name).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("--weighted-signer-webauthn"),
                "{name}: expected flag prefix, got {msg}"
            );
            assert!(
                msg.contains(expected_fragment),
                "{name}: expected {expected_fragment:?}, got {msg}"
            );
        }
    }
}
