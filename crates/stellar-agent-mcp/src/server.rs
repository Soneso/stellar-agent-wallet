//! MCP server handler, tool registry, and transport construction.
//!
//! This module wires together:
//!
//! - `WalletServer`, the rmcp `ServerHandler` implementation.
//! - Tool dispatch via the merged `ToolRouter` built from tool-family sub-routers
//!   (one per tool family in `tools/`).
//! - Policy-engine dispatch gate.
//! - MCP resource registration (`mcp-resource://usage.md`).
//! - `#[mcp_tool_router]`/`#[mcp_tool_item]`-driven tool registry (fail-closed).
//!
//! # Tool registry
//!
//! Every tool fn is annotated with both rmcp's `#[tool(...)]` and the wallet-owned
//! `#[mcp_tool_item(...)]` fn-level marker inside a `#[mcp_tool_router]` impl block.
//! The `#[mcp_tool_router]` expansion emits
//! `inventory::submit!{ McpToolRegistration { ... } }` items at module scope.
//! `WalletServer::new` calls `build_tool_registry()` which iterates
//! `inventory::iter::<McpToolRegistration>()` and builds a
//! `HashMap<&'static str, ToolDescriptor>`.
//!
//! `WalletServer::new` is **fallible** (returns `Result`). If two registrations
//! claim the same tool name, `build_tool_registry()` returns
//! `Err(BuildRegistryError::DuplicateRegistration)` and the server refuses to start.
//! This is the fail-closed contract: duplicate names cannot shadow
//! `destructive_hint` values and thereby bypass the mainnet gate.
//!
//! # Transport construction
//!
//! Transport construction (the `BoundedStdioTransport` and the `run` fn) lives
//! in [`crate::transport`].
//!
//! # Policy-engine gate
//!
//! Every `tools/call` path unconditionally routes through `dispatch_gate`,
//! which calls `policy_engine.evaluate(...)`.  The call site is in production
//! code (not behind a feature flag) so the policy-engine impl can be swapped
//! without changing the dispatch path.
//!
//! # Nonce wiring
//!
//! `WalletServer` holds an `Arc<NonceMint>` (per-profile HMAC minter) and an
//! `Arc<TokioMutex<ReplayWindow>>` (in-memory single-use tracker).  Both are
//! constructed at startup via `WalletServer::new`.  The `stellar_create_account`
//! simulate step mints a nonce; `stellar_create_account_commit` verifies it.
//!
//! The `ToolCatalogueAdapter` implements
//! [`stellar_agent_nonce::ToolCatalogue`] over the `tool_registry` `HashMap` so
//! `NonceMint::mint` can validate tool names without depending on the MCP
//! framework types.
//!
//! # MCP resources
//!
//! - `mcp-resource://accounts/<G>` - public-key directory for enrolled
//!   G-strkey accounts.
//! - `mcp-resource://profiles/<name>` - non-secret profile metadata.

use std::{
    borrow::Cow,
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use ed25519_dalek::PUBLIC_KEY_LENGTH;
use rmcp::serde::Serialize;
use rmcp::{
    RoleServer, ServerHandler,
    handler::server::router::tool::ToolRouter,
    model::{
        CallToolResponse, CustomRequest, CustomResult, ErrorCode, Implementation, InitializeResult,
        ListResourcesResult, PaginatedRequestParams, ProtocolVersion, ReadResourceRequestParams,
        ReadResourceResponse, ReadResourceResult, Resource, ResourceContents, ServerCapabilities,
    },
    service::RequestContext,
    tool_handler,
};
use serde_json::json;
// `OWNER_KEY_SERVICE_PREFIX` is defined in `stellar-agent-core` beside
// `derive_profile_name_from_owner_key` and formatted here in derivation errors.
use stellar_agent_core::profile::name::OWNER_KEY_SERVICE_PREFIX;
use stellar_agent_core::{
    audit_log::BindingCheck,
    observability::redact::untrusted_display_bounded,
    policy::{BuildRegistryError, PolicyEngine, ToolDescriptor, ToolValueKind},
    profile::halt::{self, HaltState},
    profile::loader,
    profile::schema::{KeyringEntryRef, PolicyEngineKind, Profile},
    timefmt::{Clock, default_clock},
};
use stellar_agent_network::CounterpartyResolver;
use stellar_agent_network::counterparty::resolver_for_profile;
use stellar_agent_network::keyring::{KeyringOperation, map_keyring_operation_error};
use stellar_agent_nonce::{NonceMint, ReplayWindow};
use stellar_agent_toolsets_runtime::{matrix::resolve_action, resolve_gated_action};
use tokio::sync::Mutex as TokioMutex;

use crate::tools::common::{ToolCatalogueAdapter, build_tool_registry};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

const USAGE_RESOURCE_URI: &str = "mcp-resource://usage.md";
const PROFILE_RESOURCE_PREFIX: &str = "mcp-resource://profiles/";
const ACCOUNT_RESOURCE_PREFIX: &str = "mcp-resource://accounts/";

/// The MCP revisions the server offers, oldest first.
///
/// The list is explicit, so an rmcp update that knows a further revision does
/// not add it here. `initialize` negotiates the revisions before `2026-07-28`;
/// `server/discover` and requests without a session name any of them.
const SUPPORTED_PROTOCOL_VERSIONS: &[ProtocolVersion] = &[
    ProtocolVersion::V_2024_11_05,
    ProtocolVersion::V_2025_03_26,
    ProtocolVersion::V_2025_06_18,
    ProtocolVersion::V_2025_11_25,
    ProtocolVersion::V_2026_07_28,
];

/// The label a halt-refusal warning logs in place of a name the client chose
/// that has no descriptor.
const UNREGISTERED_TOOL_LABEL: &str = "unregistered tool";

#[derive(Debug, Serialize)]
#[serde(crate = "rmcp::serde")]
struct ProfileMetadataResource {
    chain_id: String,
    rpc_url: String,
    network_passphrase: String,
    mcp_disabled: bool,
    /// Whether agent actions on the profile refuse: a halt marker exists,
    /// valid or not.
    halted: bool,
    /// The marker's `halted_at`, when a valid marker exists.
    halted_at: Option<String>,
    cross_check_threshold_stroops: u64,
}

#[derive(Debug, Serialize)]
#[serde(crate = "rmcp::serde")]
struct AccountDirectoryResource {
    account_id: String,
    chain_id: String,
    network_passphrase: String,
}

impl AccountDirectoryResource {
    fn new(account_id: &str, profile: &Profile) -> Self {
        Self {
            account_id: account_id.to_owned(),
            chain_id: profile.chain_id.caip2_str().to_owned(),
            network_passphrase: profile.network_passphrase.clone(),
        }
    }
}

impl ProfileMetadataResource {
    fn new(profile: &Profile, halt: &HaltState) -> Self {
        Self {
            chain_id: profile.chain_id.caip2_str().to_owned(),
            rpc_url: stellar_agent_core::redact::redact_url_authority(&profile.rpc_url),
            network_passphrase: profile.network_passphrase.clone(),
            mcp_disabled: profile.mcp_disabled,
            halted: halt.is_halted(),
            halted_at: halt.halted_at().map(str::to_owned),
            cross_check_threshold_stroops: profile.cross_check_threshold_stroops,
        }
    }
}

/// Whether a call of the tool runs the halt check.
///
/// Only a tool that declares itself read-only on both axes, `read_only_hint`
/// and a [`ToolValueKind::ReadOnly`] value kind, skips the check. Every other
/// tool signs, submits, writes wallet state, or asks a service to act, and a
/// name with no descriptor is treated the same way.
#[must_use]
pub(crate) fn halt_check_applies(descriptor: Option<&ToolDescriptor>) -> bool {
    descriptor.is_none_or(|descriptor| {
        !(descriptor.read_only_hint && descriptor.value_kind == ToolValueKind::ReadOnly)
    })
}

/// The toolset dispatcher, whose halt check is decided by the tool its
/// `action` argument routes to.
///
/// The dispatcher is destructive so that a protected profile on the Noop engine
/// refuses it, yet a read-only routed action stays usable on a halted
/// profile with another engine.
const ROUTED_HALT_CHECK_TOOL: &str = "stellar_toolset_invoke";

/// The name of the tool whose descriptor decides the halt check of a call of
/// `tool` with `arguments`.
///
/// For [`ROUTED_HALT_CHECK_TOOL`] with a string `action` this is that action
/// exactly as sent, the name the dispatcher routes by; a name with no
/// descriptor is refused like any unknown tool. Every other call, a
/// dispatcher call without a string `action` included, is decided by `tool`
/// itself.
pub(crate) fn halt_checked_tool_name<'a>(
    tool: &'a str,
    arguments: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Cow<'a, str> {
    if tool == ROUTED_HALT_CHECK_TOOL
        && let Some(action) = arguments
            .and_then(|arguments| arguments.get("action"))
            .and_then(serde_json::Value::as_str)
    {
        return Cow::Owned(action.to_owned());
    }
    Cow::Borrowed(tool)
}

/// Start of the text rmcp returns for a tool call whose arguments fail to
/// deserialize. The rest of that text is the `serde_json` message, which quotes
/// the supplied value.
const ARGUMENT_DESERIALIZATION_PREFIX: &str = "failed to deserialize parameters:";

/// Replaces rmcp's argument deserialization text in `result` with a fixed
/// refusal naming `tool`.
///
/// rmcp reports this failure only for a route it matched, so `tool` is a
/// registered name. Every other result passes unchanged.
fn fixed_argument_refusal(
    tool: &str,
    result: rmcp::model::CallToolResult,
) -> rmcp::model::CallToolResult {
    let deserialization_failed = result.is_error == Some(true)
        && result
            .content
            .first()
            .and_then(|content| content.as_text())
            .is_some_and(|text| text.text.starts_with(ARGUMENT_DESERIALIZATION_PREFIX));
    if !deserialization_failed {
        return result;
    }
    argument_refusal(tool)
}

/// The attestation field that only `stellar_rule_create_commit` takes.
const ATTESTATION_FIELD: &str = "approval_attestation";

/// The tool result for arguments of `tool` with the unknown `field`. The client
/// chose that name, so it is escaped and bounded. For the attestation field it
/// adds what a tool with an approval takes instead.
fn unknown_field_result(
    tool: &str,
    field: &str,
    allowed: Option<&rmcp::model::JsonObject>,
) -> rmcp::model::CallToolResult {
    let hint = if field == ATTESTATION_FIELD
        && allowed.is_some_and(|allowed| allowed.contains_key(crate::tools::common::SENDS_NONCE))
    {
        format!(
            ". The wallet reads the recorded approval itself; send {} only.",
            crate::tools::common::SENDS_NONCE
        )
    } else {
        String::new()
    };
    let field = untrusted_display_bounded(field.as_bytes());
    let fields = match allowed.filter(|allowed| !allowed.is_empty()) {
        Some(allowed) => {
            let names: Vec<&str> = allowed.keys().map(String::as_str).collect();
            format!("allowed fields: {}", names.join(", "))
        }
        None => "takes no fields".to_owned(),
    };
    rmcp::model::CallToolResult::error(vec![rmcp::model::ContentBlock::text(format!(
        "{tool}: unknown field \"{field}\"; {fields}{hint}"
    ))])
}

/// The fixed tool result for arguments of `tool` with a missing field or a
/// field of the wrong type or value.
pub(crate) fn argument_refusal(tool: &str) -> rmcp::model::CallToolResult {
    rmcp::model::CallToolResult::error(vec![rmcp::model::ContentBlock::text(format!(
        "{tool}: the arguments have a missing field or a field of the wrong type or value"
    ))])
}

fn profile_resource_uri(name: &str) -> String {
    format!("{PROFILE_RESOURCE_PREFIX}{name}")
}

fn profile_resource_name_from_uri(uri: &str) -> Option<&str> {
    let name = uri.strip_prefix(PROFILE_RESOURCE_PREFIX)?;
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        return None;
    }
    Some(name)
}

fn profile_resource_for_name(name: &str) -> Resource {
    Resource::new(
        profile_resource_uri(name),
        format!("Non-secret metadata for profile `{name}`"),
    )
}

fn profile_metadata_json(profile: &Profile, halt: &HaltState) -> Result<String, rmcp::ErrorData> {
    serde_json::to_string_pretty(&ProfileMetadataResource::new(profile, halt))
        .map_err(|_| rmcp::ErrorData::internal_error("profile_resource_serialize_failed", None))
}

fn profile_resource_load_error(name: &str) -> rmcp::ErrorData {
    rmcp::ErrorData::internal_error(
        "profile_resource_unloadable",
        Some(json!({ "profile": name })),
    )
}

/// The refusal of a URI that names no resource. It leaves the client's URI out.
fn resource_not_found() -> rmcp::ErrorData {
    rmcp::ErrorData::resource_not_found("resource_not_found", None)
}

fn account_resource_uri(account_id: &str) -> String {
    format!("{ACCOUNT_RESOURCE_PREFIX}{account_id}")
}

fn account_resource_id_from_uri(uri: &str) -> Result<&str, rmcp::ErrorData> {
    let account_id = uri
        .strip_prefix(ACCOUNT_RESOURCE_PREFIX)
        .ok_or_else(resource_not_found)?;
    if account_id.is_empty() || account_id.contains('/') || account_id.contains('\\') {
        return Err(account_resource_invalid_account_id());
    }
    stellar_agent_core::payment_accounts::PaymentAccount::parse(account_id)
        .map_err(|_| account_resource_invalid_account_id())?;
    Ok(account_id)
}

/// The G account that a G or M account resource id names.
///
/// Enrolled accounts are plain G signing accounts, so an M resource id
/// matches the enrollment of its base account.
fn account_resource_base(account_id: &str) -> Option<String> {
    stellar_agent_core::payment_accounts::PaymentAccount::parse(account_id)
        .ok()
        .map(|address| address.base_account().to_owned())
}

/// The refusal of an account URI without a valid account id. It leaves the
/// client's URI out.
fn account_resource_invalid_account_id() -> rmcp::ErrorData {
    rmcp::ErrorData::invalid_params("invalid_account_resource_id", None)
}

fn profile_enrolled_account_id(profile: &Profile) -> Option<&str> {
    let account = profile.mcp_signer_default.account.as_str();
    stellar_strkey::ed25519::PublicKey::from_string(account)
        .is_ok()
        .then_some(account)
}

fn enrolled_account_ids_from_profiles<'a, I>(profiles: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a Profile>,
{
    let mut account_ids = profiles
        .into_iter()
        .filter_map(profile_enrolled_account_id)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    account_ids.sort();
    account_ids.dedup();
    account_ids
}

fn enrolled_account_ids(active_profile: &Profile) -> Vec<String> {
    let mut account_ids = enrolled_account_ids_from_profiles([active_profile]);

    if let Ok(profile_names) = loader::list_profiles() {
        for name in profile_names {
            if let Ok(profile) = loader::load(&name, None)
                && let Some(account_id) = profile_enrolled_account_id(&profile)
            {
                account_ids.push(account_id.to_owned());
            }
        }
    }

    account_ids.sort();
    account_ids.dedup();
    account_ids
}

fn account_resource_for_id(account_id: &str) -> Resource {
    Resource::new(
        account_resource_uri(account_id),
        format!("Public account directory entry for `{account_id}`"),
    )
}

fn account_directory_json(account_id: &str, profile: &Profile) -> Result<String, rmcp::ErrorData> {
    serde_json::to_string_pretty(&AccountDirectoryResource::new(account_id, profile))
        .map_err(|_| rmcp::ErrorData::internal_error("account_resource_serialize_failed", None))
}

// ─────────────────────────────────────────────────────────────────────────────
// Public re-exports (`stellar_agent_mcp::server::*`)
// ─────────────────────────────────────────────────────────────────────────────

/// Resource content generator for `mcp-resource://usage.md`.
pub use crate::resources::usage_md_content;
/// Argument types and trustline cap for `stellar_balances`.
pub use crate::tools::balances::{
    MAX_TRUSTLINE_ASSETS_PER_CALL, StellarBalancesArgs, TrustlineAssetArg,
};
/// Argument types for `stellar_claim` and `stellar_claim_commit`.
pub use crate::tools::claim::{StellarClaimArgs, StellarClaimCommitArgs};
/// Re-exported for integration-test coverage of registry duplicate checks.
pub use crate::tools::common::check_duplicate_registrations;
/// Argument types for `stellar_create_account` and `stellar_create_account_commit`.
pub use crate::tools::create_account::{StellarCreateAccountArgs, StellarCreateAccountCommitArgs};
/// Re-exported for integration tests: argument types for `stellar_dex_quote`
/// (the MCP-tool-layer decimal-string wire acceptance test) and
/// `stellar_dex_trade` (the submission-record harness).
pub use crate::tools::dex_trade::{DexQuoteArgs, DexTradeArgs};
/// Argument type for `stellar_fee_stats`.
pub use crate::tools::fee_stats::StellarFeeStatsArgs;
/// Re-exported for integration tests: argument types for
/// `stellar_defindex_vault_deposit` and `stellar_defindex_vault_withdraw`.
pub use crate::tools::vault::{VaultDepositMcpArgs, VaultWithdrawMcpArgs};

/// Argument type for `stellar_friendbot`.
pub use crate::tools::friendbot::StellarFriendbotArgs;
/// Argument types for `stellar_pay` and `stellar_pay_commit`.
pub use crate::tools::pay::{StellarPayArgs, StellarPayCommitArgs};
/// Re-exported for testnet acceptance tests: argument and signer/policy grammar
/// types for `stellar_rule_create` / `stellar_rule_create_commit`.
pub use crate::tools::rule_create::{
    RuleCreatePolicyArg, RuleCreateSignerArg, StellarRuleCreateArgs, StellarRuleCreateCommitArgs,
};
/// Re-exported for testnet acceptance tests: argument types for
/// `stellar_rules_list` / `stellar_rules_get`.
pub use crate::tools::rules::{StellarRulesGetArgs, StellarRulesListArgs};
/// Re-exported for testnet acceptance and integration tests.
pub use crate::tools::sep43_sign_and_submit_transaction::Sep43SignAndSubmitTransactionArgs;
/// Re-exported for integration tests: argument type for `stellar_sep47_discover`.
pub use crate::tools::sep47_discover::Sep47DiscoverArgs;
/// Re-exported for integration tests: argument type for
/// `stellar_sep48_preview_invocation`.
pub use crate::tools::sep48_preview_invocation::Sep48PreviewInvocationArgs;
pub use crate::tools::toolsets::StellarToolsetInvokeArgs;
/// Argument type for `stellar_transaction_status`.
pub use crate::tools::transaction_status::StellarTransactionStatusArgs;
/// Argument types for `stellar_trustline` and `stellar_trustline_commit`.
pub use crate::tools::trustline::{StellarTrustlineArgs, StellarTrustlineCommitArgs};
/// Re-exported for testnet acceptance and integration tests: x402 authenticated-payment args.
pub use crate::tools::x402_authenticated_payment::X402AuthenticatedPaymentArgs;
/// Re-exported for integration tests: x402 create-payment args.
pub use crate::tools::x402_create_payment::X402CreatePaymentArgs;
/// Re-exported for integration tests: x402 parse-receipt args.
pub use crate::tools::x402_parse_receipt::X402ParseReceiptArgs;

// ─────────────────────────────────────────────────────────────────────────────
// Policy engine construction helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Fetches the owner public key (ed25519) from the keyring entry
/// `stellar-agent-owner-<profile_name>` / `"default"`.
///
/// The stored value is the key's G-strkey, or URL-safe base64 of its 32 bytes
/// in the older form. Only the G-strkey is accepted; older entries require
/// enrollment of the owner public key again and stay unchanged.
///
/// # Errors
///
/// - [`BuildRegistryError::OwnerKeyringEntryUnreadable`] if `keyring_core::Entry::new`
///   fails (e.g. the keyring store is not initialised).
/// - [`BuildRegistryError::OwnerKeyAbsent`] if the entry exists but has no
///   stored value.
/// - [`BuildRegistryError::OwnerKeyDecodeFailed`] if the stored value is
///   neither a G-strkey nor the older form.
/// - [`BuildRegistryError::OwnerKeyOlderForm`] if the entry is older base64.
fn fetch_owner_pubkey_from_keyring(
    profile_name: &str,
) -> Result<[u8; PUBLIC_KEY_LENGTH], BuildRegistryError> {
    use keyring_core::Entry as KeyringEntry;

    let entry_ref = KeyringEntryRef::default_owner_key(profile_name);
    let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).map_err(|e| {
        BuildRegistryError::OwnerKeyringEntryUnreadable {
            profile: profile_name.to_owned(),
            detail: map_keyring_operation_error(
                &e,
                KeyringOperation::Construct,
                &entry_ref.service,
            )
            .message(),
        }
    })?;

    let raw = entry
        .get_password()
        .map(zeroize::Zeroizing::new)
        .map_err(|e| match &e {
            // Absence keeps the OwnerKeyAbsent contract; any other cause is
            // classified and surfaced so a non-interactive Windows session is not
            // misreported as an absent key.
            keyring_core::Error::NoEntry => BuildRegistryError::OwnerKeyAbsent {
                profile: profile_name.to_owned(),
                detail: "No matching credential found".to_owned(),
            },
            other => {
                let classified =
                    map_keyring_operation_error(other, KeyringOperation::Read, &entry_ref.service);
                BuildRegistryError::OwnerKeyringReadFailed {
                    profile: profile_name.to_owned(),
                    code: classified.code(),
                    detail: classified.message(),
                }
            }
        })?;

    use stellar_agent_core::profile::owner_key;
    owner_key::decode_owner_public_key(&raw).map_err(|error| match error {
        owner_key::OwnerKeyDecodeError::OlderForm => BuildRegistryError::OwnerKeyOlderForm {
            profile: profile_name.to_owned(),
        },
        _ => BuildRegistryError::OwnerKeyDecodeFailed {
            profile: profile_name.to_owned(),
            detail: "the entry is neither a G-strkey nor the older form".to_owned(),
        },
    })
}

/// Derives the profile name from `profile.policy_owner_key_id.service` by
/// stripping the [`OWNER_KEY_SERVICE_PREFIX`].
///
/// [`KeyringEntryRef::default_owner_key(name)`] sets:
///
/// - `service = "stellar-agent-owner-<name>"`
/// - `account = "default"` (literal, not the profile name)
///
/// Using `account` directly would always produce `"default"`, causing every
/// profile to share the same policy file path and scope name.  Stripping the
/// service prefix recovers the actual profile name.
///
/// # Errors
///
/// Returns [`BuildRegistryError::PolicyEngineError`] when the `service` field
/// does not start with [`OWNER_KEY_SERVICE_PREFIX`], which indicates the
/// profile was constructed without using `KeyringEntryRef::default_owner_key`.
fn profile_name_from_key_ref(profile: &Profile) -> Result<String, BuildRegistryError> {
    // The refusal names the field and the expected prefix; the service text is
    // the profile-file value the check refuses.
    stellar_agent_core::profile::name::derive_profile_name_from_owner_key(profile)
        .map(ToOwned::to_owned)
        .ok_or_else(|| BuildRegistryError::PolicyEngineError {
            detail: format!(
                "policy_owner_key_id.service does not start with expected prefix \
                 '{OWNER_KEY_SERVICE_PREFIX}'; cannot derive profile name for policy engine \
                 construction"
            ),
        })
}

/// Constructs the concrete [`PolicyEngine`] for the given profile.
///
/// Dispatches on `profile.policy.engine`:
///
/// - [`PolicyEngineKind::Noop`] → [`stellar_agent_core::policy::NoopPolicyEngine`].
/// - [`PolicyEngineKind::V1`] → derives the profile name from the owner-key
///   service entry (stripping [`OWNER_KEY_SERVICE_PREFIX`]), fetches the
///   owner public key from the keyring, and loads the owner-signed policy
///   file from `<state_dir>/policies/<profile_name>.toml`, or from an injected
///   policy directory in tests.
/// - Unknown variants → [`BuildRegistryError::UnsupportedEngineKind`]
///   (fail-closed).
///
/// `selection` is the startup's name source and profile directory; `None`
/// builds without installation verification and resolves no profile
/// directory. The derived name serves as the selected name, the policy file
/// stem, and the window-state store name.
///
/// # Errors
///
/// - [`BuildRegistryError::PolicyEngineError`]: profile name cannot be
///   derived from `policy_owner_key_id.service`, the window state does not
///   load, or the installation binding fails.
/// - [`BuildRegistryError::OwnerKeyringEntryUnreadable`]: keyring entry
///   could not be opened.
/// - [`BuildRegistryError::OwnerKeyAbsent`]: owner key not in keyring.
/// - [`BuildRegistryError::OwnerKeyDecodeFailed`]: entry cannot be decoded.
/// - [`BuildRegistryError::OwnerKeyOlderForm`]: entry is older base64.
/// - [`BuildRegistryError::PolicyDirResolutionFailed`]: OS state directory
///   could not be determined.
/// - [`BuildRegistryError::PolicyFileLoadFailed`]: policy file I/O,
///   signature verification, the minimum protected policy, or the pin
///   comparison failed.
/// - [`BuildRegistryError::UnsupportedEngineKind`]: the profile names an
///   unknown `PolicyEngineKind` variant.
fn build_policy_engine(
    profile: &Profile,
    policy_dir_override: Option<&Path>,
    selection: Option<(stellar_agent_core::profile::name::ProfileNameSource, &Path)>,
) -> Result<
    (
        stellar_agent_network::policy_engine::BuiltPolicyEngine,
        Option<PathBuf>,
    ),
    BuildRegistryError,
> {
    use stellar_agent_core::policy::v1::verified::OwnerKeySource;
    use stellar_agent_network::policy_engine::{
        PolicyEngineBuildError, ProfileSelection, build_policy_engine as build_engine,
    };
    let (name, owner, policy_dir) = if profile.policy.engine == PolicyEngineKind::V1 {
        let name = profile_name_from_key_ref(profile)?;
        let owner = fetch_owner_pubkey_from_keyring(&name)?;
        let policy_dir = match policy_dir_override {
            Some(dir) => dir.to_path_buf(),
            None => stellar_agent_core::profile::schema::default_policy_dir()
                .map_err(|_| BuildRegistryError::PolicyDirResolutionFailed)?,
        };
        (name, owner, Some(policy_dir))
    } else {
        (
            stellar_agent_core::profile::name::derive_profile_name_from_owner_key(profile)
                .unwrap_or_default()
                .to_owned(),
            [0; 32],
            policy_dir_override.map(Path::to_path_buf),
        )
    };
    let built = build_engine(
        profile,
        selection.map(|(source, profile_dir)| ProfileSelection {
            name: &name,
            source,
            profile_dir,
        }),
        &name,
        policy_dir.as_deref(),
        owner,
        OwnerKeySource::Keyring,
    )
    .map_err(|error| match error {
        PolicyEngineBuildError::OwnerKeyring(error) => BuildRegistryError::OwnerKeyringReadFailed {
            profile: name.clone(),
            code: error.code(),
            detail: error.to_string(),
        },
        PolicyEngineBuildError::Policy(source) => BuildRegistryError::PolicyFileLoadFailed {
            profile: name.clone(),
            source,
        },
        PolicyEngineBuildError::UnsupportedEngineKind { kind } => {
            BuildRegistryError::UnsupportedEngineKind {
                kind: format!("{kind:?}"),
            }
        }
        other => BuildRegistryError::PolicyEngineError {
            detail: other.to_string(),
        },
    })?;
    if let Some(verified) = &built.verified {
        stellar_agent_core::policy::advisory::warn_if_transaction_status_unmatched(
            &verified.engine(),
            &name,
        );
    }
    let policy_path = built.policy_path.clone();
    Ok((built, policy_path))
}

// ─────────────────────────────────────────────────────────────────────────────
// WalletServer
// ─────────────────────────────────────────────────────────────────────────────

/// MCP server handler for the Stellar agent wallet.
///
/// Holds the active profile, the policy engine, the tool registry built from
/// `#[mcp_tool_item]`-annotated fns, the nonce minter, and the replay window.
///
/// Tool dispatch routes through `policy_engine.evaluate(...)` before calling
/// the network layer.
///
/// # Tool registry
///
/// `WalletServer::new` calls `build_tool_registry` which iterates
/// `inventory::iter::<McpToolRegistration>()`.  The registry is consulted at
/// every `tools/call` dispatch to produce the `ToolDescriptor` for the policy
/// engine, as a single source of truth without duplicating `#[tool]` and
/// `#[mcp_tool_item]` annotations on the same fn.
///
/// The constructor is **fallible**: if two `McpToolRegistration` values claim the
/// same tool name, `WalletServer::new` returns
/// `Err(BuildRegistryError::DuplicateRegistration)`.  Callers must propagate or
/// handle this error; the server is fail-closed on duplicate registration.
///
/// # Nonce fields
///
/// `nonce_mint` holds the per-profile `NonceMint` used by simulate tools.
/// `replay_window` is the in-memory single-use tracker wrapped in a
/// `TokioMutex` for async-safe access across `tools/call` dispatch points.
/// Both are `Arc`-wrapped for the `Clone` requirement on `WalletServer`.
#[derive(Clone)]
pub struct WalletServer {
    pub(crate) profile: Arc<Profile>,
    /// The audit binding check stored at startup from the profile's origin.
    ///
    /// [`BindingCheck::Enforce`] for a profile loaded from its file, and
    /// [`BindingCheck::CheckOnly`] for the synthesized first-run profile. Every
    /// keyed audit acquisition passes it to `keyed_audit_access`.
    pub(crate) audit_binding: BindingCheck,
    /// Network identity shared by all transaction tools.
    pub(crate) context: stellar_agent_network::NetworkContext,
    pub(crate) policy_engine: Arc<dyn PolicyEngine>,
    pub(crate) write_context: Option<Arc<WriteContext>>,
    pub(crate) verified_policy:
        Option<Arc<stellar_agent_core::protected::verified_policy::VerifiedPolicy>>,
    pub(crate) enablement: Option<Arc<stellar_agent_core::protected::enablement::EnablementRecord>>,
    pub(crate) selection: Option<stellar_agent_core::profile::name::ResolvedProfileName>,
    pub(crate) profiles_dir: Option<PathBuf>,
    pub(crate) policy_path: Option<PathBuf>,
    pub(crate) window_store: stellar_agent_network::policy_state::PersistedWindowStore,
    /// Tool registry built from `#[mcp_tool_item]` attributes at startup.
    ///
    /// Maps tool name → [`ToolDescriptor`]; used by `tools/call` dispatch to
    /// retrieve the descriptor for the policy-engine gate without duplicating
    /// annotation values.
    pub(crate) tool_registry: Arc<HashMap<&'static str, ToolDescriptor>>,
    /// Adapter over [`Self::tool_registry`] for nonce minting.
    ///
    /// Built once at startup so simulate handlers can borrow it without
    /// constructing a fresh adapter on every call.
    pub(crate) tool_catalogue: Arc<ToolCatalogueAdapter>,
    /// Per-profile nonce minter.
    ///
    /// Holds only the non-secret keyring coordinate pair.  The HMAC key is
    /// lazy-loaded from the platform keyring on every `mint` / `verify` call
    /// and zeroised immediately after (see `stellar-agent-nonce` crate docs).
    pub(crate) nonce_mint: Arc<NonceMint>,
    /// In-memory single-use nonce tracker.
    ///
    /// Guarded by `TokioMutex` for async dispatch handlers. The lock is held
    /// only for the `verify` call, with no `.await` inside.
    pub(crate) replay_window: Arc<TokioMutex<ReplayWindow>>,
    #[cfg(all(test, feature = "mainnet-write"))]
    pub(crate) payment_proof_barrier: Option<(
        Arc<tokio::sync::Barrier>,
        Arc<std::sync::atomic::AtomicUsize>,
    )>,
    /// Issued payment nonces and their retained operation facts.
    pub(crate) prepared_payments:
        Arc<TokioMutex<HashMap<String, crate::tools::pay::PreparedPaymentNonce>>>,
    /// In-process per-source-account confirmed-sequence floor.
    ///
    /// Populated by confirmed-submit sites, consulted by build-time
    /// `fetch_account` calls via
    /// `stellar_agent_network::sequence_floor` to wait out
    /// avoidable read-after-write propagation lag. `TokioMutex` for the same
    /// reason as [`Self::replay_window`]. The lock is held only for a brief,
    /// non-blocking map read or write, never across a network `.await`.
    pub(crate) sequence_floor: Arc<TokioMutex<crate::sequence_floor::SequenceFloorTracker>>,
    /// Per-profile counterparty resolver used to build a frozen cache snapshot
    /// for policy evaluation at each MCP dispatch.
    pub(crate) counterparty_resolver: Arc<dyn CounterpartyResolver>,
    /// Merged tool router built once at server construction and reused by rmcp dispatch.
    pub(crate) tool_router: ToolRouter<WalletServer>,
    /// Wall-clock source for approval-expiry checks.
    pub(crate) clock: Arc<dyn Clock>,
    /// Test-only override for the approval-store directory.
    ///
    /// `None` in production: `verify_attestation_gate` resolves the directory
    /// via `stellar_agent_core::profile::schema::default_approval_dir()`.
    ///
    /// Set via [`WalletServer::set_approval_dir_for_test`] (gated on
    /// `#[cfg(any(test, feature = "test-helpers"))]`) to route integration tests
    /// away from `~/Library/Application Support/Soneso.stellar-agent/approvals/`
    /// and into a per-test `tempfile::TempDir`.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) approval_dir_override: Option<std::path::PathBuf>,
    /// Test-only protected spent record backend.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) rule_approval_spent_store_override:
        Option<Arc<dyn stellar_agent_core::approval::RuleApprovalSpentStore>>,
    /// Test-only window-state path that places the spent-record lock in a
    /// per-test directory, away from the operator's real policy-state directory.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) policy_window_state_path_override: Option<std::path::PathBuf>,

    /// Test-only override for the toolset-grant store path.
    ///
    /// `None` in production: `resolve_toolset_gated` resolves
    /// the path via `default_toolset_grants_path`.  Set via
    /// [`WalletServer::set_grant_store_path_for_test`] so integration tests
    /// write to a per-test `tempfile::TempDir`.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) grant_store_path_override: Option<std::path::PathBuf>,

    /// Test-only override for the toolsets root directory.
    ///
    /// `None` in production: `stellar_toolset_invoke` resolves the toolsets root
    /// via `default_toolsets_dir()`.  Set via
    /// [`WalletServer::set_toolsets_root_for_test`] so integration tests write to
    /// a per-test `tempfile::TempDir` without touching the real toolsets dir.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) toolsets_root_override: Option<std::path::PathBuf>,

    /// Test-only toolset pin key.
    ///
    /// `None` reads the installation's pin key from the platform keyring at
    /// every toolset call, as production does.  Set via
    /// [`WalletServer::set_toolset_pin_key_for_test`] so integration tests
    /// verify the records they write without a keyring entry.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) toolset_pin_key_override: Option<stellar_agent_toolsets_runtime::PinKey>,

    /// Test-only probe a payment commit's toolset restriction runs as it
    /// drops, while its grant lease still holds its locks. Set via
    /// [`WalletServer::set_toolset_lease_release_probe_for_test`].
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) toolset_lease_release_probe: Option<Arc<dyn Fn() + Send + Sync>>,

    /// Test-only stand-in for the SEP-10 counterparty-identity gate of
    /// `stellar_x402_authenticated_payment`: the JWT, the subject, and the
    /// declared accounts of the session the gate would return.
    ///
    /// `None` in production, where the gate always runs. Set via
    /// [`WalletServer::set_x402_identity_session_for_test`].
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) x402_identity_session_override: Option<(String, String, Vec<String>)>,

    /// Test-only hook called right at the SEP-10 counterparty-identity gate of
    /// `stellar_x402_authenticated_payment` so integration tests can record
    /// exact ordering relative to primary RPCs or inject an offline failure.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) x402_identity_probe: Option<X402IdentityProbe>,

    /// Test-only transport of the authorized SEP-10 counterparty gate of
    /// `stellar_x402_authenticated_payment` on a protected profile: the
    /// stellar.toml base URL, the HTTP client, and the web auth endpoint the
    /// gate uses after its same-domain bind.
    ///
    /// `None` in production, where the gate fetches the home domain's
    /// stellar.toml over HTTPS. Set via
    /// [`WalletServer::set_x402_identity_transport_for_test`].
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) x402_identity_transport_override: Option<X402IdentityTransport>,
}

/// Test-only hook invoked at the SEP-10 counterparty-identity gate.
#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub type X402IdentityProbe = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// The transport the authorized counterparty gate uses in a test build.
///
/// It holds transport configuration and no authority: the prepare step, the
/// message authorization and the signature run unchanged under it.
#[cfg(any(test, feature = "test-helpers"))]
#[derive(Clone)]
pub(crate) struct X402IdentityTransport {
    /// The base URL the stellar.toml is fetched from.
    pub(crate) toml_base_url: String,
    /// The client of the stellar.toml fetch.
    pub(crate) http: reqwest::Client,
    /// The web auth endpoint the SEP-10 requests go to after the bind.
    pub(crate) web_auth_override: Option<String>,
}

impl WalletServer {
    /// Constructs a `WalletServer` with the given profile.
    ///
    /// Builds the tool registry from `inventory::iter::<McpToolRegistration>()`
    /// (populated by `#[mcp_tool_item]` attributes at link time) and wraps it
    /// in an `Arc` for `Clone` sharing.
    ///
    /// Constructs the `NonceMint` from the profile (non-failing; defers keyring
    /// load to mint/verify time) and an empty `ReplayWindow`.
    ///
    /// The policy engine is selected by `build_policy_engine` per
    /// `profile.policy.engine`: `Noop` →
    /// [`stellar_agent_core::policy::NoopPolicyEngine`]; `V1` →
    /// [`stellar_agent_core::policy::v1::PolicyEngineV1`] loaded from the
    /// OS-conventional policy directory, without installation verification.
    /// Newly-minted profiles default to `V1`.
    ///
    /// `init_platform_keyring_store` MUST be called before `WalletServer::new`
    /// when the server is used in production; see `entry::serve` for the correct
    /// startup order.  Tests call `stellar_agent_test_support::keyring_mock::install`
    /// instead.
    ///
    /// # Errors
    ///
    /// Returns [`BuildRegistryError::DuplicateRegistration`] if two
    /// `McpToolRegistration` values with the same `name` are present in the
    /// `inventory` registry.  This indicates a compile-time authoring error
    /// (two fns declared with the same `#[mcp_tool_item(name = "...")]`).
    /// The server is fail-closed: it MUST NOT start with an ambiguous registry
    /// because duplicate names allow `destructive_hint` shadowing.
    ///
    /// # Panics
    ///
    /// Never panics.
    pub fn new(profile: Profile) -> Result<Self, BuildRegistryError> {
        Self::new_with_selection_inner(
            profile,
            None,
            None,
            #[cfg(any(test, feature = "test-helpers"))]
            &[],
        )
    }

    /// Constructs the server for the startup's profile selection: `source` is
    /// how the profile name was selected and `profile_dir` holds the profile
    /// file. Both builds verify installation bindings for protected profiles
    /// with a verified protections table. Evidence is retained for read access.
    /// Enabled protected profiles check the stored endpoints and enrolled signer.
    /// Mainnet requires the build capability for these checks.
    /// Selected Noop construction tolerates unavailable owner-name derivation,
    /// like unselected Noop; V1 still requires a valid derived namespace.
    ///
    /// # Errors
    /// Returns the errors of [`WalletServer::new`], and
    /// [`BuildRegistryError::PolicyEngineError`] when the installation binding
    /// fails or the enabled profile fails its context or signer check.
    pub fn new_with_selection(
        profile: Profile,
        source: stellar_agent_core::profile::name::ProfileNameSource,
        profile_dir: &Path,
    ) -> Result<Self, BuildRegistryError> {
        Self::new_with_selection_inner(
            profile,
            None,
            Some((source, profile_dir)),
            #[cfg(any(test, feature = "test-helpers"))]
            &[],
        )
    }

    fn new_with_selection_inner(
        profile: Profile,
        policy_dir_override: Option<&Path>,
        selection: Option<(stellar_agent_core::profile::name::ProfileNameSource, &Path)>,
        #[cfg(any(test, feature = "test-helpers"))] routes: &[(&str, &str)],
    ) -> Result<Self, BuildRegistryError> {
        let resolved = selection
            .map(|(source, _)| {
                let name = match profile_name_from_key_ref(&profile) {
                    Ok(name) => name,
                    Err(_) if profile.policy.engine == PolicyEngineKind::Noop => return Ok(None),
                    Err(error) => return Err(error),
                };
                Ok(Some(
                    stellar_agent_core::profile::name::ResolvedProfileName { name, source },
                ))
            })
            .transpose()?
            .flatten();
        let (built, policy_path) = build_policy_engine(&profile, policy_dir_override, selection)?;
        let write_context = if (stellar_agent_core::build_info::MAINNET_WRITE
            || !profile.chain_id.is_mainnet())
            && profile.protection_requirements().is_protected()
            && built.enablement.is_some()
        {
            let (resolved, directory) = resolved
                .as_ref()
                .zip(selection.map(|(_, dir)| dir))
                .ok_or_else(|| BuildRegistryError::PolicyEngineError {
                    detail: "enabling protected writes requires explicit profile selection"
                        .to_owned(),
                })?;
            use stellar_agent_network::{CheckedEndpointFlags, NetworkContext};
            let flags = CheckedEndpointFlags::default();
            let context = if profile.chain_id.is_mainnet() {
                NetworkContext::mainnet_write(&profile, resolved, directory, flags)
                    .map(WriteContext::Mainnet)
            } else {
                NetworkContext::testnet_write(&profile, resolved, directory, flags)
                    .map(WriteContext::Testnet)
            }
            .map_err(|error| BuildRegistryError::PolicyEngineError {
                detail: error.to_string(),
            })?;
            #[cfg(any(test, feature = "test-helpers"))]
            let context = match context {
                WriteContext::Mainnet(c) => {
                    WriteContext::Mainnet(c.with_test_transport_routes(routes))
                }
                WriteContext::Testnet(c) => {
                    WriteContext::Testnet(c.with_test_transport_routes(routes))
                }
            };
            Some(Arc::new(context))
        } else {
            None
        };
        if let Some(context) = &write_context {
            stellar_agent_network::keyring::read_and_check_signer_binding(
                context.profile_name(),
                context.profile(),
                built
                    .verified
                    .as_ref()
                    .map(|policy| policy.owner())
                    .as_ref(),
            )
            .map_err(|error| BuildRegistryError::PolicyEngineError {
                detail: error.to_string(),
            })?;
        }
        let context = write_context.as_ref().map_or_else(
            || {
                let context = stellar_agent_network::NetworkContext::from_profile(&profile);
                #[cfg(any(test, feature = "test-helpers"))]
                let context = context.with_test_transport_routes(routes);
                context
            },
            |context| context.network_context(),
        );
        let security_profile = write_context
            .as_ref()
            .map_or(&profile, |context| context.profile());
        let nonce_mint = NonceMint::from_profile(
            security_profile,
            &stellar_agent_core::profile::name::profile_name_for_approval(security_profile),
        )
        .map_err(|e| BuildRegistryError::NonceMintInit {
            detail: e.to_string(),
        })?;
        let window_store = stellar_agent_network::policy_state::PersistedWindowStore::for_profile(
            &stellar_agent_core::profile::name::profile_name_for_approval(&profile),
        );
        let window_store = match selection {
            Some((_, dir)) => window_store.with_profile_dir(dir.to_path_buf()),
            None => window_store,
        };

        let tool_registry = Arc::new(build_tool_registry()?);
        let tool_catalogue = Arc::new(ToolCatalogueAdapter::new(Arc::clone(&tool_registry)));
        let counterparty_resolver = resolver_for_profile(security_profile);

        Ok(Self {
            context,
            profile: Arc::new(profile),
            audit_binding: BindingCheck::Enforce,
            policy_engine: built.engine,
            write_context,
            verified_policy: built.verified.map(Arc::new),
            enablement: built.enablement.map(Arc::new),
            selection: resolved,
            profiles_dir: selection.map(|(_, dir)| dir.to_path_buf()),
            policy_path,
            window_store,
            tool_registry,
            tool_catalogue,
            nonce_mint: Arc::new(nonce_mint),
            replay_window: Arc::new(TokioMutex::new(ReplayWindow::new())),
            #[cfg(all(test, feature = "mainnet-write"))]
            payment_proof_barrier: None,
            prepared_payments: Arc::new(TokioMutex::new(HashMap::new())),
            sequence_floor: Arc::new(TokioMutex::new(
                crate::sequence_floor::SequenceFloorTracker::new(),
            )),
            counterparty_resolver,
            tool_router: Self::merged_tool_router(),
            clock: default_clock(),
            #[cfg(any(test, feature = "test-helpers"))]
            approval_dir_override: None,
            #[cfg(any(test, feature = "test-helpers"))]
            rule_approval_spent_store_override: None,
            #[cfg(any(test, feature = "test-helpers"))]
            policy_window_state_path_override: None,
            #[cfg(any(test, feature = "test-helpers"))]
            grant_store_path_override: None,
            #[cfg(any(test, feature = "test-helpers"))]
            toolsets_root_override: None,
            #[cfg(any(test, feature = "test-helpers"))]
            toolset_pin_key_override: None,
            #[cfg(any(test, feature = "test-helpers"))]
            toolset_lease_release_probe: None,
            #[cfg(any(test, feature = "test-helpers"))]
            x402_identity_session_override: None,
            #[cfg(any(test, feature = "test-helpers"))]
            x402_identity_probe: None,
            #[cfg(any(test, feature = "test-helpers"))]
            x402_identity_transport_override: None,
        })
    }

    /// Returns a reference to the `ToolDescriptor` for the given tool name from
    /// the built-at-startup registry, or `None` if the tool is not registered.
    ///
    /// Used by `registry_walk.rs` integration tests to verify that the
    /// `#[mcp_tool_item]` annotation values flow through correctly to the
    /// policy-engine dispatch site.
    #[must_use]
    pub fn tool_registry_descriptor(&self, name: &str) -> Option<&ToolDescriptor> {
        self.tool_registry.get(name)
    }

    /// Returns the names of all tools registered in the merged rmcp `ToolRouter`.
    ///
    /// Used by `registry_walk.rs` to cross-check the router entries against the
    /// inventory registry for router ↔ registry parity.
    #[must_use]
    pub fn router_tool_names() -> Vec<String> {
        Self::merged_tool_router()
            .list_all()
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect()
    }

    /// Returns every registered tool's full rmcp `Tool` descriptor, including
    /// its JSON Schema `input_schema`.
    ///
    /// Used by `registry_walk.rs`'s wire-format drift guard, which walks every
    /// tool's input schema for integer/number-typed properties whose names
    /// match a value-denominated pattern (see that test for the allowlist).
    #[cfg(any(test, feature = "test-helpers"))]
    #[doc(hidden)]
    #[must_use]
    pub fn all_registered_tools() -> Vec<rmcp::model::Tool> {
        Self::merged_tool_router().list_all()
    }

    /// Single source of truth for sub-router composition.
    ///
    /// Consumed by [`WalletServer::new`] (initial `tool_router` field
    /// population) and [`WalletServer::router_tool_names`] (test parity check).
    /// Runtime dispatch uses the prebuilt `self.tool_router` field through the
    /// `#[tool_handler(router = self.tool_router)]` macro attribute. Adding a
    /// tool family means editing this method only.
    fn merged_tool_router() -> ToolRouter<WalletServer> {
        let mut router = Self::balances_tool_router();
        router.merge(Self::fee_stats_tool_router());
        router.merge(Self::transaction_status_tool_router());
        router.merge(Self::approval_status_tool_router());
        router.merge(Self::signed_intents_tool_router());
        router.merge(Self::friendbot_tool_router());
        router.merge(Self::create_account_tool_router());
        router.merge(Self::pay_tool_router());
        router.merge(Self::mpp_tool_router());
        // SEP-43 ModuleInterface tools.
        router.merge(Self::sep43_get_address_tool_router());
        router.merge(Self::sep43_get_network_tool_router());
        router.merge(Self::sep43_sign_transaction_tool_router());
        router.merge(Self::sep43_sign_auth_entry_tool_router());
        router.merge(Self::sep43_sign_message_tool_router());
        // SEP-43 sign-and-submit (WC v2 stellar_signAndSubmitXDR).
        router.merge(Self::sep43_sign_and_submit_transaction_tool_router());
        // x402 Exact Stellar payment scheme tools.
        router.merge(Self::x402_create_payment_tool_router());
        router.merge(Self::x402_parse_receipt_tool_router());
        // SEP-48 typed-preview + SEP-47 claim-discovery.
        router.merge(Self::sep48_preview_invocation_tool_router());
        router.merge(Self::sep47_discover_tool_router());
        // SEP-53 prefixed message sign/verify.
        router.merge(Self::sep53_sign_message_tool_router());
        router.merge(Self::sep53_verify_message_tool_router());
        // SEP-7 inbound URI parse + verify.
        router.merge(Self::sep7_parse_uri_tool_router());
        // SEP-6 discovery + SEP-24 interactive hand-off.
        router.merge(Self::sep6_deposit_info_tool_router());
        router.merge(Self::sep24_interactive_url_tool_router());
        // x402 authenticated payment (SEP-10 identity gate).
        router.merge(Self::x402_authenticated_payment_tool_router());
        // Generic toolset-invocation surface (list + invoke).
        router.merge(Self::toolsets_tool_router());
        // DeFindex vault adapter: vault deposit and withdraw.
        router.merge(Self::vault_tool_router());
        // Soroswap DEX swap adapter: trade and quote verbs.
        router.merge(Self::dex_trade_tool_router());
        // Stablecoin substrate: trustline verb.
        router.merge(Self::trustline_tool_router());
        router.merge(Self::claim_tool_router());
        // Smart-account rules observability (read-only).
        router.merge(Self::rules_tool_router());
        router.merge(Self::rules_get_tool_router());
        // Agent-proposed context rules.
        router.merge(Self::rule_create_tool_router());
        for route in router.map.values_mut() {
            Arc::make_mut(&mut route.attr.input_schema)
                .insert("additionalProperties".to_owned(), false.into());
        }
        router
    }

    /// The refusal of `arguments` with a field that the input schema of `tool`
    /// does not name. An unregistered `tool` gets none; the router refuses it.
    fn unknown_field_refusal(
        &self,
        tool: &str,
        arguments: Option<&rmcp::model::JsonObject>,
    ) -> Option<rmcp::model::CallToolResult> {
        let allowed = self
            .tool_router
            .get(tool)?
            .input_schema
            .get("properties")
            .and_then(serde_json::Value::as_object);
        let field = arguments?
            .keys()
            .find(|field| allowed.is_none_or(|allowed| !allowed.contains_key(*field)))?;
        Some(unknown_field_result(tool, field, allowed))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Approval-spine helpers
// ─────────────────────────────────────────────────────────────────────────────

impl WalletServer {
    /// Derives the profile name string for approval-store path construction.
    ///
    /// Uses `stellar_agent_core::profile::name::derive_profile_name_from_owner_key`,
    /// the same derivation `profile_name_from_key_ref` applies.  Falls back to
    /// `"default"` if the service field does not start with the expected prefix
    /// so that approval-store paths are always well-formed even when called on
    /// a profile built without `KeyringEntryRef::default_owner_key`.
    ///
    /// That fallback is why an absent prefix is a startup REFUSAL rather than a
    /// tolerated shape (`transport::profile_name_mismatch_refusal`): a profile
    /// that reached this method with no derivable name would write its
    /// approvals into the `default` profile's store.
    ///
    /// The returned string is used to construct the pending-approval store path:
    /// `~/.local/share/stellar-agent/approvals/<profile_name>.toml`.
    ///
    /// Exposed as `pub` (not `pub(crate)`) because integration tests in
    /// `tests/mcp/approval_spine_integration.rs` need to verify the name-derivation
    /// logic.  The method derives only a non-secret string (the profile name);
    /// there is no security concern with public visibility.
    pub fn profile_name_for_approval(&self) -> String {
        stellar_agent_core::profile::name::profile_name_for_approval(&self.profile)
    }

    /// Sets the audit binding check every keyed audit acquisition applies.
    ///
    /// [`WalletServer::new`] stores [`BindingCheck::Enforce`]. Startup passes
    /// the check the profile's origin implies, so the synthesized first-run
    /// profile uses [`BindingCheck::CheckOnly`].
    #[must_use]
    pub fn with_audit_binding_check(mut self, binding: BindingCheck) -> Self {
        self.audit_binding = binding;
        self
    }

    /// Resolves an agent's secondary endpoint against the command context.
    ///
    /// Signing through a supplied secondary endpoint does not give that endpoint authority to close retained intents.
    ///
    /// On a protected profile a supplied value is refused with
    /// `profile.non_overlayable_field`; a value with credentials is refused on
    /// every chain. An absent value yields the context's secondary endpoint.
    ///
    /// The DeFi signing tools refuse both mainnet and protected testnet
    /// before they call this method. Its protected arm guards other callers.
    pub(crate) fn secondary_override(
        &self,
        requested: Option<&str>,
    ) -> Result<Option<String>, rmcp::ErrorData> {
        if requested.is_some() && (self.context.chain_id.is_mainnet() || self.protected()) {
            let refusal = stellar_agent_core::error::ValidationError::ProfileNonOverlayableField {
                field: "secondary_rpc_url",
            };
            return Err(rmcp::ErrorData::invalid_params(
                format!("{}: {refusal}", refusal.code()),
                None,
            ));
        }
        if let Some(value) = requested {
            let url = url::Url::parse(value).map_err(|error| {
                rmcp::ErrorData::invalid_params(format!("secondary_rpc_url: {error}"), None)
            })?;
            if !url.username().is_empty() || url.password().is_some() {
                return Err(rmcp::ErrorData::invalid_params(
                    format!(
                        "the `secondary_rpc_url` input {}",
                        stellar_agent_core::redact::CREDENTIALED_URL_INPUT_REFUSAL
                    ),
                    None,
                ));
            }
        }
        Ok(requested
            .map(str::to_owned)
            .or_else(|| self.context.secondary_rpc_url.clone()))
    }

    /// Applies structural build refusal to the classic and x402 entries and
    /// the two toolset payment actions, then the descriptor halt check.
    /// The shared admission and freshness entries use their own names; their
    /// absent descriptors conservatively require the write halt check.
    /// Only internal calls omit routing context for these names; transport
    /// supplies the checked name, preserving unknown-tool behavior.
    /// Routing uses the original tool and action names.
    pub(crate) fn write_entry_refusal(
        &self,
        tool: &str,
        action: Option<&str>,
    ) -> Option<rmcp::model::CallToolResult> {
        let build_checked = match tool {
            "mainnet_write_admission" | "verify_mainnet_freshness" => action.is_none(),
            "stellar_pay"
            | "stellar_pay_commit"
            | "stellar_create_account"
            | "stellar_create_account_commit"
            | "stellar_claim"
            | "stellar_claim_commit"
            | "stellar_trustline"
            | "stellar_trustline_commit"
            | "stellar_x402_create_payment"
            | "stellar_x402_authenticated_payment" => true,
            ROUTED_HALT_CHECK_TOOL => matches!(action, Some("stellar_pay" | "stellar_pay_commit")),
            _ => false,
        };
        if build_checked
            && self.security_profile().chain_id.is_mainnet()
            && !stellar_agent_core::build_info::MAINNET_WRITE
        {
            return Some(crate::tools::common::mainnet_write_forbidden_result());
        }
        let checked = if tool == ROUTED_HALT_CHECK_TOOL {
            action.unwrap_or(tool)
        } else {
            tool
        };
        self.halt_refusal_for_tool(checked)
    }

    /// Each unsupported tool keeps its own mainnet message.
    pub(crate) fn unsupported_write_refusal(
        &self,
        mainnet: impl FnOnce() -> rmcp::model::CallToolResult,
    ) -> Option<rmcp::model::CallToolResult> {
        let requirements = self.security_profile().protection_requirements();
        let error = stellar_agent_core::profile::protections::refuse_unsupported_write(
            &self.profile_name_for_approval(),
            requirements,
        )
        .err()?;
        Some(if requirements.chain().is_mainnet() {
            mainnet()
        } else {
            crate::tools::common::business_error_result(error.code(), error.to_string())
        })
    }

    /// The registered name equal to `name`, or a fixed label.
    ///
    /// A halt refusal logs the name it checks. A name the client chose passes
    /// here first, so the log repeats no client text. The label has no
    /// descriptor either, so the checks decide it like the unknown name.
    pub(crate) fn registered_tool_name(&self, name: &str) -> &'static str {
        self.tool_registry
            .get_key_value(name)
            .map_or(UNREGISTERED_TOOL_LABEL, |(registered, _)| *registered)
    }

    fn halt_refusal_for_tool(&self, tool_name: &str) -> Option<rmcp::model::CallToolResult> {
        if !halt_check_applies(self.tool_registry.get(tool_name)) {
            return None;
        }
        let name = self.profile_name_for_approval();
        halt::ensure_write_admitted(self.security_profile(), &name)
            .err()
            .map(|error| {
                tracing::warn!(
                    tool = %tool_name,
                    code = error.code(),
                    "stellar-agent-mcp: tool call refused"
                );
                crate::tools::common::business_error_result(error.code(), error.to_string())
            })
    }

    /// Resolves the pending-approval store directory, honoring the test-only
    /// override so integration tests never write into the operator's real
    /// approval directory.
    pub(crate) fn resolve_approval_dir(
        &self,
    ) -> Result<std::path::PathBuf, stellar_agent_core::profile::schema::StateDirError> {
        #[cfg(any(test, feature = "test-helpers"))]
        if let Some(ref override_dir) = self.approval_dir_override {
            return Ok(override_dir.clone());
        }
        stellar_agent_core::profile::schema::default_approval_dir()
    }

    /// Resolves this profile's window-state path, whose directory holds the
    /// lock of the spent rule approval record, honoring the test-only override.
    pub(crate) fn resolve_policy_window_state_path(&self) -> std::path::PathBuf {
        #[cfg(any(test, feature = "test-helpers"))]
        if let Some(ref override_path) = self.policy_window_state_path_override {
            return override_path.clone();
        }
        stellar_agent_core::profile::schema::default_policy_window_state_path_for(
            &self.profile_name_for_approval(),
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Sets the clock used by the attestation lifetime gate.
    #[doc(hidden)]
    pub fn set_clock_for_test(&mut self, clock: Arc<dyn Clock>) {
        self.clock = clock;
    }

    /// Constructs a selected server with host-bound test transports.
    ///
    /// Routes preserve the stored HTTPS endpoint identities and every proof check.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::new_with_selection`].
    #[doc(hidden)]
    pub fn new_with_selection_and_routes_for_test(
        profile: Profile,
        source: stellar_agent_core::profile::name::ProfileNameSource,
        profile_dir: &Path,
        routes: &[(&str, &str)],
    ) -> Result<Self, BuildRegistryError> {
        Self::new_with_selection_inner(profile, None, Some((source, profile_dir)), routes)
    }

    /// Replaces the active [`PolicyEngine`] for integration testing.
    ///
    /// The integration test in `tests/mcp/policy_v1_integration.rs` builds a
    /// real [`stellar_agent_core::policy::v1::PolicyEngineV1`] from a signed
    /// temp policy file and substitutes it here so the dispatch gate can be
    /// exercised end-to-end without touching the OS-conventional policy
    /// directory or the keyring.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub fn set_policy_engine_for_test(&mut self, engine: Arc<dyn PolicyEngine>) {
        self.write_context = None;
        self.verified_policy = None;
        self.enablement = None;
        self.policy_engine = engine;
    }

    /// Replaces the local cache provider for acquisition-count fixtures.
    #[doc(hidden)]
    pub fn set_counterparty_resolver_for_test(&mut self, resolver: Arc<dyn CounterpartyResolver>) {
        self.counterparty_resolver = resolver;
    }

    /// Supplies signed fixture provenance when a synthetic engine queues payment consent.
    #[doc(hidden)]
    pub fn set_payment_recovery_policy_for_test(
        &mut self,
        policy: stellar_agent_core::protected::verified_policy::VerifiedPolicy,
    ) {
        self.verified_policy = Some(Arc::new(policy));
    }

    /// Constructs a [`WalletServer`] with a test-local policy directory.
    ///
    /// Production construction passes `None` to [`build_policy_engine`], which
    /// preserves the OS-conventional
    /// [`stellar_agent_core::profile::schema::default_policy_dir`] behavior.
    /// This helper passes `Some(policy_dir)` so integration tests can exercise
    /// the full V1 policy-engine startup path without writing to operator
    /// state.
    ///
    /// The caller must keep the backing `tempfile::TempDir` alive for at least
    /// as long as construction can read the policy file.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`WalletServer::new`].
    #[doc(hidden)]
    pub fn new_with_policy_dir_for_test(
        profile: Profile,
        policy_dir: &Path,
    ) -> Result<Self, BuildRegistryError> {
        Self::new_with_selection_inner(profile, Some(policy_dir), None, &[])
    }

    /// Overrides the approval-store directory used by the attestation gate.
    ///
    /// In production `verify_attestation_gate` resolves the directory via
    /// `stellar_agent_core::profile::schema::default_approval_dir()`, which
    /// returns `~/Library/Application Support/Soneso.stellar-agent/approvals/`
    /// on macOS.  Without this override, integration tests that exercise the
    /// attestation gate pollute the developer's real wallet state.
    ///
    /// Each test must pass a `tempfile::TempDir` bound to a local variable that
    /// outlives the server; the `PathBuf` stored here is derived from the dir.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub fn set_approval_dir_for_test(&mut self, dir: std::path::PathBuf) {
        self.approval_dir_override = Some(dir);
    }

    /// Overrides the toolset-grant store path used by the gated resolver.
    ///
    /// In production the path is resolved via `default_toolset_grants_path`.
    /// Integration tests set this to a path inside a `tempfile::TempDir`.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub fn set_grant_store_path_for_test(&mut self, path: std::path::PathBuf) {
        self.grant_store_path_override = Some(path);
    }

    /// Replaces the SEP-10 counterparty-identity gate of
    /// `stellar_x402_authenticated_payment` with a session carrying `jwt`,
    /// `sub`, and `accounts`, so a test can drive the payment against a mock
    /// RPC without a SEP-10 server.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub fn set_x402_identity_session_for_test(
        &mut self,
        jwt: String,
        sub: String,
        accounts: Vec<String>,
    ) {
        self.x402_identity_session_override = Some((jwt, sub, accounts));
    }

    /// Installs a hook invoked when `stellar_x402_authenticated_payment`
    /// reaches its SEP-10 counterparty-identity gate. Returning `Err(authority)`
    /// simulates `IdentityError::HomeDomainUnresolvable` without network I/O.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub fn set_x402_identity_probe_for_test(&mut self, probe: X402IdentityProbe) {
        self.x402_identity_probe = Some(probe);
    }

    /// Points the authorized SEP-10 counterparty gate of
    /// `stellar_x402_authenticated_payment` at a test transport: the
    /// stellar.toml at `toml_base_url` over `http`, and the SEP-10 requests
    /// to `web_auth_override` after the same-domain bind.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub fn set_x402_identity_transport_for_test(
        &mut self,
        toml_base_url: String,
        http: reqwest::Client,
        web_auth_override: Option<String>,
    ) {
        self.x402_identity_transport_override = Some(X402IdentityTransport {
            toml_base_url,
            http,
            web_auth_override,
        });
    }

    /// Overrides the toolsets root directory used by `stellar_toolset_invoke`.
    ///
    /// In production the toolsets root is resolved via `default_toolsets_dir()`.
    /// Integration tests set this to a path inside a `tempfile::TempDir` so the
    /// tests do not read or write the real installed toolsets.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub fn set_toolsets_root_for_test(&mut self, path: std::path::PathBuf) {
        self.toolsets_root_override = Some(path);
    }

    /// Sets the toolset pin key the toolset tools verify install records
    /// under, in place of the key in the platform keyring.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub fn set_toolset_pin_key_for_test(&mut self, key: stellar_agent_toolsets_runtime::PinKey) {
        self.toolset_pin_key_override = Some(key);
    }

    /// Sets the probe a payment commit's toolset restriction runs as it
    /// drops, before its grant lease releases its locks.
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub fn set_toolset_lease_release_probe_for_test(&mut self, probe: Arc<dyn Fn() + Send + Sync>) {
        self.toolset_lease_release_probe = Some(probe);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ServerHandler implementation
// ─────────────────────────────────────────────────────────────────────────────

#[tool_handler(router = self.tool_router)]
impl ServerHandler for WalletServer {
    /// Dispatches one `tools/call` request.
    ///
    /// Every tool call passes here. Applicable build refusal precedes the halt
    /// check. A halt or unreadable marker refuses before any keyring access. An
    /// unknown field refuses next, before the tool's handler. A toolset call uses the
    /// descriptor of the tool its action routes to. The server checks before
    /// dispatch. The toolset handler checks the routed action again before its
    /// gates. The marker and on-disk profile are read at each check, so a halt
    /// or resume takes effect without a restart.
    ///
    /// rmcp calls this method for a request of a session and for one without a
    /// session alike, so both pass the halt check here, and the policy and the
    /// write admission in the tool's own handler.
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, rmcp::ErrorData> {
        let checked = halt_checked_tool_name(&request.name, request.arguments.as_ref());
        if let Some(refusal) = self.write_entry_refusal(
            self.registered_tool_name(&request.name),
            Some(self.registered_tool_name(&checked)),
        ) {
            return Ok(refusal.into());
        }
        let arguments = request.arguments.as_ref();
        // An action outside both matrices, or `args` that is no object, passes
        // on to the refusal of the dispatcher.
        let routed = (request.name == ROUTED_HALT_CHECK_TOOL)
            .then(|| resolve_action(&checked).or_else(|_| resolve_gated_action(&checked)))
            .and_then(Result::ok);
        if let Some(refusal) = self
            .unknown_field_refusal(&request.name, arguments)
            .or_else(|| {
                let (action, _) = routed?;
                self.unknown_field_refusal(action, arguments?.get("args")?.as_object())
            })
        {
            return Ok(refusal.into());
        }
        let tool = request.name.clone();
        let call = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
        Ok(match self.tool_router.call(call).await? {
            CallToolResponse::Complete(result) => fixed_argument_refusal(&tool, result).into(),
            other => other,
        })
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(SUPPORTED_PROTOCOL_VERSIONS)
    }

    /// Refuses a method the server does not know with a fixed text. rmcp's
    /// default returns the client's method name as the message.
    async fn on_custom_request(
        &self,
        _request: CustomRequest,
        _context: RequestContext<RoleServer>,
    ) -> Result<CustomResult, rmcp::ErrorData> {
        Err(rmcp::ErrorData::new(
            ErrorCode::METHOD_NOT_FOUND,
            "method not found",
            None,
        ))
    }

    fn get_info(&self) -> InitializeResult {
        // The static portion of the instructions string describing tools and resources.
        const INSTRUCTIONS_STATIC: &str = "Stellar agent wallet MCP server. \
             Tools: stellar_balances (fetch native XLM balance and optional \
             trustline balances for a Stellar account, read-only); \
             stellar_friendbot (fund a testnet account via Friendbot, \
             testnet-only, destructive); \
             stellar_create_account (simulate step: build CreateAccount envelope \
             and mint nonce, returns envelope_xdr+nonce+expires_at_unix_ms); \
             stellar_create_account_commit (commit step: re-check envelope, \
             verify nonce except for a stored protected intent, sign via keyring, \
             submit; destructive, and with mainnet protections \
             only under the checked authorization); \
             stellar_pay (simulate step: build Payment envelope for native or \
             non-native assets, runs SEP-29 memo-required check, mints nonce); \
             stellar_pay_commit (commit step: re-check envelope, verify any required nonce, \
             sign via keyring, submit; destructive, and with mainnet protections only \
             under the checked authorization); \
             stellar_sep43_get_address (SEP-43 getAddress: returns the active \
             wallet address, read-only); \
             stellar_sep43_get_network (SEP-43 getNetwork: returns active network \
             name and passphrase, read-only); \
             stellar_sep43_sign_transaction (SEP-43 signTransaction: signs a \
             TransactionEnvelope XDR, returns signedTxXdr + signerAddress, \
             NOT destructive, does not submit; testnet only, a mainnet or \
             protected testnet profile refuses at entry; an approval requirement \
             returns approval first, and the repeat passes approval_nonce); \
             stellar_sep43_sign_auth_entry (SEP-43 signAuthEntry: signs the \
             base64 HashIdPreimage of a Soroban authorization entry, envelope \
             type 9 or 10, for the signing G-key, returns the raw signature as \
             signedAuthEntry + signerAddress, NOT destructive, does not submit; \
             testnet only, a mainnet or protected testnet profile refuses at entry); \
             stellar_sep43_sign_message (SEP-43 signMessage: signs the SEP-53 \
             digest SHA-256('Stellar Signed Message:\\n' + message) with \
             ed25519, returns signedMessage (base64) + signerAddress, NOT \
             destructive; a mainnet or protected testnet profile refuses at entry); \
             stellar_sep43_sign_and_submit_transaction (SEP-43 signAndSubmit / \
             WC v2 stellar_signAndSubmitXDR: signs and submits a \
             TransactionEnvelope XDR, returns signedTxXdr + txHash + status, \
             destructive; testnet only, a mainnet or protected testnet profile \
             refuses at entry; an approval requirement returns approval first, and the repeat passes \
             approval_nonce); \
             stellar_x402_create_payment (x402 v2 Exact Stellar payer: construct \
             and sign a PAYMENT-SIGNATURE payload from a PaymentRequirements \
             object, returns paymentSignature + payer + asset + amount + payTo + \
             network, read_only=false, not destructive — wallet does not submit); \
             stellar_x402_parse_receipt (x402 v2 receipt decode: parse a \
             PAYMENT-RESPONSE header value into a structured SettleResponse, \
             returns success + transaction + payer + network + errorReason, \
             read_only=true); \
             stellar_sep48_preview_invocation (SEP-48 typed-preview: fetch the \
             on-chain contract spec and render typed arg names + JSON values for \
             an InvokeHostFunction invocation, supply transaction_xdr or \
             contract_id+function, read_only=true); \
             stellar_sep47_discover (SEP-47 Contract Interface Discovery: read \
             the contractmetav0 sep meta entry and return the list of SEPs the \
             contract claims to implement, returns supported_seps:[...], \
             read_only=true); \
             stellar_sep53_sign_message (refuses mainnet and protected testnet; \
             SEP-53 prefixed message signing: \
             SHA-256('Stellar Signed Message:\\n' + message) → ed25519, accepts \
             utf8 or base64 message_encoding, returns signature (base64) + \
             signer_public_key, read_only=false, not destructive); \
             stellar_sep53_verify_message (SEP-53 message verification: verify \
             a base64 signature against a G-strkey public key and message, \
             returns { valid: true } or an error, read_only=true); \
             stellar_sep7_parse_uri (SEP-7 inbound URI parse + verify: parse a \
             web+stellar:tx/pay?... URI into a structured preview, optionally \
             performs fresh stellar.toml fetch + ed25519 signature verification, \
             returns operation/fields/callback-authority/signature_status/ \
             origin_verified, NEVER auto-signs or auto-POSTs, read_only=true); \
             stellar_sep6_deposit_info (SEP-6 anchor capability discovery: \
             GET /info ONLY, returns decoded anchor capabilities including \
             authentication_required per asset, NEVER calls /deposit or /withdraw \
             or any KYC endpoint, read_only=true); \
             stellar_sep24_interactive_url (SEP-24 interactive deposit/withdraw \
             hand-off: resolve TRANSFER_SERVER_SEP0024, POST \
             /transactions/{deposit|withdraw}/interactive with SEP-10/45 JWT, \
             returns interactive_url + transaction_id + handoff_note, wallet \
             NEVER opens/scrapes the URL, NEVER transmits KYC fields, \
             read_only=false, not destructive); \
             stellar_x402_authenticated_payment (x402 v2 Exact Stellar payer with \
             SEP-10 identity gate: resolves home_domain stellar.toml → \
             WEB_AUTH_ENDPOINT + SIGNING_KEY → SSRF bind → ephemeral SEP-10 \
             challenge/response → JWT, then constructs PAYMENT-SIGNATURE, returns \
             paymentSignature + authorization (Bearer JWT) + payer + asset + \
             amount + payTo + home_domain + network + payto_anchored, gate aborts \
             BEFORE payment on any identity failure, read_only=false, not destructive); \
             stellar_mpp_charge_prepare (MPP sponsored charge prepare: strictly \
             validate an HTTP/native-MCP Payment challenge, simulate, evaluate \
             exact value policy, and persist a testnet authorization; never signs); \
             stellar_mpp_charge_commit (MPP sponsored charge commit: verify the \
             stored authorization, nonce, approval, and exact value policy; sign and \
             return one credential, destructive and never retryable); \
             stellar_mpp_record_receipt (record a trusted-host MPP receipt digest \
             without treating it as settlement proof); \
             stellar_mpp_reconcile_transaction (independently verify the exact MPP \
             transaction, payer authorization, transfer, and ledger outcome); \
             stellar_mpp_authorization_status (read redacted MPP lifecycle, receipt, \
             accounting, and ledger-outcome state); \
             stellar_fee_stats (fetch network fee statistics for fee estimation, \
             read-only); \
             stellar_signed_intents_list (read authenticated smart-account intent charges without writing state); \
             stellar_approval_status (inspect retained approval state and consent by public nonce, read-only); \
             stellar_transaction_status (reconcile one submitted transaction against \
             the chain and, for an ordinary testnet exposure, record a reported \
             success; the way out of submission.tx_timeout, never re-simulate); \
             stellar_defindex_vault_deposit (DeFindex vault deposit via \
             smart-account submit, destructive); \
             stellar_defindex_vault_withdraw (DeFindex vault withdraw via \
             smart-account submit, destructive); \
             stellar_dex_trade (Soroswap ROUTER-DIRECT swap with venue allowlist, \
             router WASM-hash pin, and on-chain slippage re-verify, then \
             smart-account submit, destructive); \
             stellar_dex_quote (on-chain Soroswap get_amounts_out quote, \
             read-only); \
             stellar_trustline (simulate step: check issuer consent and fee balance, \
             build ChangeTrust envelope, mint nonce); \
             stellar_trustline_commit (commit step: recheck issuer and envelope, \
             verify any required nonce, sign via keyring, submit, destructive); \
             stellar_claim (simulate step: read the balance and source, preview the claim, \
             select the fee, check policy and claim guards, build the envelope and mint a nonce); \
             stellar_claim_commit (commit step: recheck the balance, policy and guards, \
             verify the envelope and any required nonce, sign via keyring and submit, destructive); \
             stellar_toolset_list (enumerate installed toolsets and their invocable \
             actions, read-only); \
             stellar_toolset_invoke (invoke a named action of an installed toolset, \
             routed to a trusted tool through capability enforcement, destructive); \
             stellar_rules_list (enumerate active context rules on a smart account: \
             rule_id, name, context_type_label, valid_until, signer_count, \
             policy_count, baseline (none, v1, v2, unreadable, or unknown), \
             plus as_of_ledger, read_only=true); \
             stellar_rules_get (read a single context rule's metadata, baseline \
             (none, v1, v2, unreadable, or unknown), and its policies \
             with best-effort identified_kind classification, and — when exactly \
             one attached policy identifies as spending-limit — the budget \
             snapshot (spending_limit, period_ledgers, in_window_spent, \
             remaining_budget, as_of_ledger); in_window_spent/remaining_budget are \
             exact only as of as_of_ledger, read_only=true); \
             stellar_rule_create (propose step, refuses mainnet and protected testnet: \
             resolve signers \
             (delegated, raw external, or webauthn passkey by credential name — \
             resolved to bytes at propose time), policies (raw or typed \
             spending-limit), context, name, expiry, and auth_rule_ids; simulate \
             the add_context_rule installation, mint a domain-separated proposal \
             digest, and park the full resolved definition as a pending \
             approval, returns approval_nonce+expires_at_unix_ms+summary); \
             stellar_rule_create_commit (commit step, refuses mainnet and protected testnet: \
             ALWAYS \
             requires operator attestation regardless of the policy verdict — \
             the agent never holds rule-write authority; verify the operator's \
             attestation over the resolved definition via a dedicated gate, \
             recompute the digest from the stored snapshot. Every non-zero \
             auth_rule_ids entry passes the rule lock, baseline read, executable \
             pin check, and two-RPC signer-set comparison before signing. \
             After confirmation, the observed rule's signer identities and simple \
             threshold must equal the proposal's. Record that observation as the \
             signer-set baseline. The name, context, expiry, and other policy \
             attachments are not compared; destructive). \
             Resources: mcp-resource://usage.md (tool documentation), \
             mcp-resource://profiles/<name> (non-secret profile metadata), \
             mcp-resource://accounts/<G> (public account directory). \
             Chain IDs: stellar:testnet, stellar:mainnet.";

        InitializeResult::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .build(),
        )
        .with_server_info(Implementation::new(
            "stellar-agent-mcp",
            env!("CARGO_PKG_VERSION"),
        ))
        .with_protocol_version(ProtocolVersion::V_2024_11_05)
        .with_instructions(INSTRUCTIONS_STATIC)
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, rmcp::ErrorData> {
        let profile_names = loader::list_profiles()
            .map_err(|_| rmcp::ErrorData::internal_error("profile_resource_list_failed", None))?;
        let mut resources = vec![Resource::new(
            USAGE_RESOURCE_URI,
            "Tool usage documentation",
        )];
        resources.extend(
            profile_names
                .iter()
                .map(|name| profile_resource_for_name(name)),
        );
        resources.extend(
            enrolled_account_ids(&self.profile)
                .iter()
                .map(|account_id| account_resource_for_id(account_id)),
        );

        Ok(ListResourcesResult::with_all_items(resources))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, rmcp::ErrorData> {
        match request.uri.as_str() {
            USAGE_RESOURCE_URI => {
                let content = usage_md_content();
                Ok(ReadResourceResult::new(vec![ResourceContents::text(
                    content,
                    USAGE_RESOURCE_URI,
                )])
                .into())
            }
            uri if uri.starts_with(PROFILE_RESOURCE_PREFIX) => {
                let Some(name) = profile_resource_name_from_uri(uri) else {
                    return Err(resource_not_found());
                };
                let profile_names = loader::list_profiles().map_err(|_| {
                    rmcp::ErrorData::internal_error("profile_resource_list_failed", None)
                })?;
                if !profile_names
                    .iter()
                    .any(|profile_name| profile_name == name)
                {
                    return Err(resource_not_found());
                }

                let profile =
                    loader::load(name, None).map_err(|_| profile_resource_load_error(name))?;
                let content = profile_metadata_json(&profile, &halt::halt_state(name))?;
                Ok(ReadResourceResult::new(vec![
                    ResourceContents::text(content, uri).with_mime_type("application/json"),
                ])
                .into())
            }
            uri if uri.starts_with(ACCOUNT_RESOURCE_PREFIX) => {
                let account_id = account_resource_id_from_uri(uri)?;
                let base = account_resource_base(account_id);
                if !enrolled_account_ids(&self.profile)
                    .iter()
                    .any(|enrolled| base.as_deref() == Some(enrolled.as_str()))
                {
                    return Err(resource_not_found());
                }

                let content = account_directory_json(account_id, &self.profile)?;
                Ok(ReadResourceResult::new(vec![
                    ResourceContents::text(content, uri).with_mime_type("application/json"),
                ])
                .into())
            }
            _ => Err(resource_not_found()),
        }
    }
}

pub(crate) enum WriteContext {
    Mainnet(stellar_agent_network::MainnetWriteContext),
    Testnet(stellar_agent_network::CheckedWriteContext<stellar_agent_network::Testnet>),
}

impl WriteContext {
    pub(crate) fn profile(&self) -> &Profile {
        match self {
            Self::Mainnet(c) => c.profile(),
            Self::Testnet(c) => c.profile(),
        }
    }
    pub(crate) fn profile_name(&self) -> &str {
        match self {
            Self::Mainnet(c) => c.profile_name(),
            Self::Testnet(c) => c.profile_name(),
        }
    }
    pub(crate) fn network_context(&self) -> stellar_agent_network::NetworkContext {
        match self {
            Self::Mainnet(c) => c.network_context(),
            Self::Testnet(c) => c.network_context(),
        }
    }
}

/// The checked context and startup evidence of an admitted protected write.
pub(crate) struct ProtectedWriteGuard<'a, T = stellar_agent_network::MainnetWriteContext> {
    context: &'a T,
    profile: &'a Profile,
    pub(crate) policy: &'a stellar_agent_core::protected::verified_policy::VerifiedPolicy,
    pub(crate) enablement: &'a stellar_agent_core::protected::enablement::EnablementRecord,
    profiles_dir: &'a Path,
}

impl<'a, T> ProtectedWriteGuard<'a, T> {
    /// Read-only outside this module, so the context stays with its evidence.
    pub(crate) fn context(&self) -> &'a T {
        self.context
    }
}

pub(crate) type ClassicWriteGuard<'a> = ProtectedWriteGuard<'a, WriteContext>;

impl<'a> ClassicWriteGuard<'a> {
    /// The same evidence with the mainnet context, for a write that runs only
    /// on mainnet. A payment commit takes either context from [`Self::for_chain`].
    ///
    /// # Errors
    /// Refuses a testnet context with `network.mainnet_write_forbidden`.
    pub(crate) fn execution(&self) -> Result<ProtectedWriteGuard<'a>, rmcp::model::CallToolResult> {
        self.for_chain(|context| match context {
            WriteContext::Mainnet(context) => Some(context),
            WriteContext::Testnet(_) => None,
        })
        .ok_or_else(crate::tools::common::mainnet_write_forbidden_result)
    }

    /// The same evidence with the context of the chain that `select` picks.
    /// The higher-ranked lifetime admits no context of another guard.
    pub(crate) fn for_chain<T>(
        &self,
        select: impl for<'b> FnOnce(&'b WriteContext) -> Option<&'b T>,
    ) -> Option<ProtectedWriteGuard<'a, T>> {
        Some(ProtectedWriteGuard {
            context: select(self.context)?,
            profile: self.profile,
            policy: self.policy,
            enablement: self.enablement,
            profiles_dir: self.profiles_dir,
        })
    }
}

impl WalletServer {
    pub(crate) fn protected(&self) -> bool {
        self.security_profile()
            .protection_requirements()
            .is_protected()
    }

    pub(crate) fn security_profile(&self) -> &Profile {
        self.write_context
            .as_ref()
            .map_or(&self.profile, |context| context.profile())
    }

    /// Builds the settlement oracle through this server's network context for checked recovery alongside the primary RPC.
    ///
    /// `None` without current protection, retained recovery obligations or a
    /// configured oracle.
    /// A client that cannot be built is logged and also yields `None`.
    /// The legacy reconciliation pass sends no chain request on mainnet and keeps unexpired reservations pending.
    pub(crate) fn settlement_oracle(&self) -> Option<stellar_agent_network::StellarRpcClient> {
        stellar_agent_network::submission_flow::settlement_oracle(
            &self.window_store,
            self.security_profile(),
            &self.context,
        )
    }

    /// Whether this call may run settlement steps: the reconcile pass, the
    /// recovery stage and its release. This is the profile-level answer the
    /// dispatch gate uses; a status lookup of a selected target uses
    /// [`Self::settlement_allowed_for`].
    ///
    /// Standard profiles may settle. Protected profiles need fresh startup evidence.
    ///
    /// # Errors
    /// The build, halt or freshness refusal the value tools give.
    pub(crate) fn settlement_allowed(&self) -> Result<bool, rmcp::model::CallToolResult> {
        if !self.protected() {
            return Ok(true);
        }
        let Ok(guard) = self.write_evidence() else {
            return Ok(false);
        };
        self.verify_protected_freshness(&guard)?;
        Ok(true)
    }

    /// Whether this call may run settlement steps for a selected status
    /// target whose opening requirements are `requirements`.
    ///
    /// A standard profile cannot settle a protected target, even after a
    /// profile downgrade.
    ///
    /// # Errors
    /// The refusals of [`Self::settlement_allowed`].
    pub(crate) fn settlement_allowed_for(
        &self,
        requirements: stellar_agent_core::profile::ProtectionRequirements,
    ) -> Result<bool, rmcp::model::CallToolResult> {
        if requirements.is_protected() && !self.protected() {
            return Ok(false);
        }
        self.settlement_allowed()
    }

    #[cfg(test)]
    pub(crate) fn mainnet_write_admission(
        &self,
        surface: stellar_agent_network::checked::CheckedConsumer,
    ) -> Result<ProtectedWriteGuard<'_>, rmcp::model::CallToolResult> {
        self.write_admission(surface)?.execution()
    }

    pub(crate) fn write_admission(
        &self,
        surface: stellar_agent_network::checked::CheckedConsumer,
    ) -> Result<ClassicWriteGuard<'_>, rmcp::model::CallToolResult> {
        use stellar_agent_network::checked::CheckedConsumer;
        if let Some(refusal) = self.write_entry_refusal("mainnet_write_admission", None) {
            return Err(refusal);
        }
        if !matches!(
            surface,
            CheckedConsumer::McpPay
                | CheckedConsumer::McpClaim
                | CheckedConsumer::McpCreateAccount
                | CheckedConsumer::McpTrustline
                | CheckedConsumer::X402Create
                | CheckedConsumer::X402Authenticated
        ) {
            return Err(crate::tools::common::business_error_result(
                "network.protected_write_refused",
                "network.protected_write_refused: this tool has no protected write authority",
            ));
        }
        self.write_evidence()
    }

    pub(crate) fn write_evidence(
        &self,
    ) -> Result<ClassicWriteGuard<'_>, rmcp::model::CallToolResult> {
        use crate::tools::common::business_error_result;
        let refuse = |detail: &str| {
            business_error_result(
                "network.protected_write_refused",
                format!("network.protected_write_refused: {detail}"),
            )
        };
        if self.profile.policy.engine != PolicyEngineKind::V1 {
            return Err(refuse("protected writes require the V1 policy engine"));
        }
        let policy = self
            .verified_policy
            .as_deref()
            .filter(|policy| policy.protections().is_some())
            .ok_or_else(|| {
                refuse("protected writes require a verified policy for this protection level")
            })?;
        let enablement = self
            .enablement
            .as_deref()
            .ok_or_else(|| refuse("protected writes require verified enablement"))?;
        let context = self
            .write_context
            .as_deref()
            .ok_or_else(|| refuse("protected writes require the enabled profile context"))?;
        let profile = context.profile();
        if self.context.chain_id != profile.chain_id
            || policy.checked_requirements() != Some(profile.protection_requirements())
        {
            return Err(refuse(
                "protected writes require matching policy and profile",
            ));
        }
        stellar_agent_core::protected::oracle::require_protected_oracle(profile)
            .map_err(|error| business_error_result(error.code(), error.to_string()))?;
        let profiles_dir = self
            .profiles_dir
            .as_deref()
            .ok_or_else(|| refuse("protected writes require the selected profiles directory"))?;
        Ok(ProtectedWriteGuard {
            profile,
            context,
            policy,
            enablement,
            profiles_dir,
        })
    }

    pub(crate) fn verify_protected_freshness(
        &self,
        guard: &ProtectedWriteGuard<'_, impl Sized>,
    ) -> Result<(), rmcp::model::CallToolResult> {
        if let Some(refusal) = self.write_entry_refusal("verify_mainnet_freshness", None) {
            return Err(refusal);
        }
        self.compare_startup(guard)
    }

    fn compare_startup(
        &self,
        guard: &ProtectedWriteGuard<'_, impl Sized>,
    ) -> Result<(), rmcp::model::CallToolResult> {
        use stellar_agent_core::policy::v1::{
            PolicyStateStore,
            verified::{PinMode, PolicyLoad, load_verified_policy},
        };
        use stellar_agent_core::protected::enablement::{read_enablement_nonce, verify_enablement};
        let refuse = || {
            crate::tools::common::business_error_result(
                "network.protected_write_refused",
                "enablement or policy changed, restart the server",
            )
        };
        let selection = self.selection.as_ref().ok_or_else(refuse)?;
        let path = self.policy_path.as_deref().ok_or_else(refuse)?;
        // The same owner entry startup read: the selected profile's default
        // owner coordinate.
        let owner = fetch_owner_pubkey_from_keyring(&selection.name).map_err(|_| refuse())?;
        let fresh = load_verified_policy(
            &PolicyLoad {
                path,
                profile: guard.profile,
                profile_name: &selection.name,
                owner_pubkey: &owner,
                owner_source: stellar_agent_core::policy::v1::verified::OwnerKeySource::Keyring,
                window_path: self.window_store.path(),
            },
            PolicyStateStore::new(),
            PinMode::CompareOnly,
        )
        .map_err(|_| refuse())?;
        let enablement = verify_enablement(
            &fresh,
            &selection.name,
            selection.source,
            guard.profile,
            guard.profiles_dir,
            &read_enablement_nonce,
        )
        .map_err(|_| refuse())?;
        if fresh.fact_digest() != guard.policy.fact_digest()
            || enablement.fact_digest() != guard.enablement.fact_digest()
        {
            return Err(refuse());
        }
        Ok(())
    }

    /// The startup protected policy, when the signed policy and enablement on
    /// disk still verify to the startup facts; `None` on a server without
    /// protected admission state or after any change.
    pub(crate) fn current_protected_policy(
        &self,
    ) -> Option<&stellar_agent_core::protected::verified_policy::VerifiedPolicy> {
        let guard = self.write_evidence().ok()?;
        self.verify_protected_freshness(&guard).ok()?;
        Some(guard.policy)
    }

    /// The owner of the policy the server verified, which a protected
    /// profile's signer identity record must name; `None` without a verified
    /// policy.
    pub(crate) fn established_owner(&self) -> Option<[u8; 32]> {
        self.verified_policy.as_ref().map(|policy| policy.owner())
    }

    pub(crate) fn protected_enrolled_signer(
        &self,
        guard: &ProtectedWriteGuard<'_, impl Sized>,
    ) -> Result<stellar_agent_network::keyring::EnrolledSigner, stellar_agent_core::WalletError>
    {
        let pin = stellar_strkey::ed25519::PublicKey::from_string(
            &guard.profile.mcp_signer_default.account,
        )
        .map_err(|_| stellar_agent_core::AuthError::EnrolledSignerUnpinned {
            profile: guard.enablement.profile().to_owned(),
            reason: "malformed",
        })?;
        stellar_agent_network::keyring::enrolled_signer(
            guard.enablement.profile(),
            guard.profiles_dir,
            guard.profile,
            stellar_agent_network::keyring::EnrolledRole::Agent,
            &pin.0,
            &guard.policy.owner(),
        )
    }

    /// The primary RPC client a write tool reads and submits through.
    ///
    /// In builds without `mainnet-write`, the four classic prepares refuse a
    /// mainnet profile at entry, before client construction or endpoint requests.
    /// An admitted protected write uses the checked context client. Other
    /// routes reaching this helper use the profile's client. Without admission,
    /// [`Self::probe_write_endpoint`] refuses that client with
    /// `network.mainnet_write_forbidden` when its endpoint reports mainnet,
    /// before action reads. Both refusals are tool results.
    pub(crate) fn write_primary_client(
        &self,
    ) -> Result<stellar_agent_network::StellarRpcClient, stellar_agent_core::WalletError> {
        match &self.write_context {
            Some(context) => context.network_context().primary_client(),
            None => self.context.primary_client(),
        }
    }

    /// Checks the endpoint of `client` before the first read of a write tool,
    /// under `deadline`.
    ///
    /// The classic value tools pass a deadline
    /// [`PRE_SEND_BUDGET`](stellar_agent_network::PRE_SEND_BUDGET) ahead, so a
    /// short profile submit timeout never cuts the probe.
    pub(crate) async fn probe_write_endpoint(
        &self,
        client: &stellar_agent_network::StellarRpcClient,
        deadline: tokio::time::Instant,
    ) -> Result<(), stellar_agent_core::WalletError> {
        if self.write_context.is_some() {
            client
                .probe_endpoint(self.profile.protection_requirements(), deadline)
                .await
                .map(|_| ())
        } else {
            crate::tools::common::probe_endpoint_network(
                client,
                &self.context,
                self.profile.protection_requirements(),
                deadline,
            )
            .await
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use serde_json::Value;
    use stellar_agent_core::profile::schema::{MINIMUM_FLOOR, Profile};

    use super::*;

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn probe_write_endpoint_preserves_absolute_deadline() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        use stellar_agent_network::client::take_identity_deadlines_for_test;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        async fn spawn_stalled(
            first_500: bool,
        ) -> (
            String,
            Arc<AtomicUsize>,
            Arc<tokio::sync::Notify>,
            tokio::task::JoinHandle<()>,
        ) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepted = Arc::new(AtomicUsize::new(0));
            let stalled = Arc::new(tokio::sync::Notify::new());
            let counter = Arc::clone(&accepted);
            let stalled_tx = Arc::clone(&stalled);
            let task = tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((mut stream, _)) = listener.accept().await {
                    let index = counter.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    if first_500 && index == 0 {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.shutdown().await;
                    } else {
                        stalled_tx.notify_one();
                        held.push(stream);
                    }
                }
            });
            (format!("http://{addr}"), accepted, stalled, task)
        }

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        for setting in [
            stellar_agent_core::profile::ProtectionSetting::Standard,
            stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent,
        ] {
            let profile = Profile::builder_testnet_named("deadline", "s", "a", "n", "a")
                .protections(setting)
                .rpc_url("https://rpc.example")
                .with_noop_engine()
                .build();
            let server = WalletServer::new(profile).unwrap();
            for via_server in [true, false] {
                for (first_500, expected_attempts) in [(false, 1usize), (true, 2usize)] {
                    let (url, accepted, stalled, task) = spawn_stalled(first_500).await;
                    let client = stellar_agent_network::StellarRpcClient::new(&url).unwrap();
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                    take_identity_deadlines_for_test();
                    let probe = async {
                        if via_server {
                            server.probe_write_endpoint(&client, deadline).await
                        } else {
                            crate::tools::common::probe_endpoint_network(
                                &client,
                                &server.context,
                                server.profile.protection_requirements(),
                                deadline,
                            )
                            .await
                        }
                    };
                    tokio::pin!(probe);
                    let stalled_reached = tokio::select! {
                        result = &mut probe => {
                            let _ = result;
                            false
                        }
                        () = stalled.notified() => true,
                    };
                    assert!(stalled_reached);
                    assert!(tokio::time::Instant::now() < deadline);
                    tokio::time::pause();
                    let result = probe.await;
                    let finished = tokio::time::Instant::now();
                    tokio::time::resume();
                    task.abort();
                    let error = result.unwrap_err();
                    assert_eq!(error.code(), "network.endpoint_identity_unavailable");
                    assert!(finished >= deadline);
                    assert!(
                        finished <= deadline + Duration::from_millis(5),
                        "probe finished {:?} past deadline",
                        finished.saturating_duration_since(deadline),
                    );
                    assert_eq!(accepted.load(Ordering::SeqCst), expected_attempts);
                    assert_eq!(take_identity_deadlines_for_test(), vec![deadline]);
                }

                let (url, accepted, _stalled, task) = spawn_stalled(false).await;
                let client = stellar_agent_network::StellarRpcClient::new(&url).unwrap();
                let started = tokio::time::Instant::now();
                let deadline = started - Duration::from_secs(1);
                take_identity_deadlines_for_test();
                let error = if via_server {
                    server.probe_write_endpoint(&client, deadline).await
                } else {
                    crate::tools::common::probe_endpoint_network(
                        &client,
                        &server.context,
                        server.profile.protection_requirements(),
                        deadline,
                    )
                    .await
                }
                .unwrap_err();
                let elapsed = started.elapsed();
                task.abort();
                assert_eq!(error.code(), "network.endpoint_identity_unavailable");
                assert!(elapsed < Duration::from_millis(500));
                assert!(accepted.load(Ordering::SeqCst) <= 1);
                assert_eq!(take_identity_deadlines_for_test(), vec![deadline]);
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn profile_endpoint_adapters_preserve_requirements_and_admission() {
        use ed25519_dalek::SigningKey;
        use sha2::Digest as _;
        use stellar_agent_core::policy::v1::canonical::canonical_bytes;
        use stellar_agent_core::profile::ProtectionSetting;
        use stellar_agent_core::profile::loader::default_profile_dir;
        use stellar_agent_core::profile::name::ProfileNameSource;
        use stellar_agent_core::profile::schema::{
            default_policy_dir, protections_enablement_entry_ref,
        };
        use stellar_agent_test_support::EchoIdResponder;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        for (protected, version) in [(true, 29u32), (true, 30), (true, 31), (false, 31)] {
            let rpc = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(EchoIdResponder::new(serde_json::json!({
                    "passphrase": stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                    "protocolVersion": version,
                })))
                .mount(&rpc)
                .await;
            let mut builder = Profile::builder_testnet_named("probe", "s", "a", "n", "a")
                .rpc_url("https://rpc.example")
                .with_noop_engine();
            if protected {
                builder = builder.protections(ProtectionSetting::MainnetEquivalent);
            }
            let profile = builder.build();
            let server = WalletServer::new(profile).unwrap();
            let context = stellar_agent_network::NetworkContext::from_profile(&server.profile)
                .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
            let client = context.primary_client().unwrap();
            let result = server
                .probe_write_endpoint(
                    &client,
                    tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                )
                .await;
            if protected && version == 31 {
                assert_eq!(
                    result.unwrap_err().code(),
                    "network.unsupported_protocol_version"
                );
            } else {
                result.unwrap();
            }
            assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
        }

        let mainnet_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _mainnet_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(mainnet_home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let account = stellar_strkey::ed25519::PublicKey([21; 32]).to_string();
        let mut mainnet_profile = Profile::builder_mainnet_named(
            "operator",
            "https://rpc.example.invalid",
            "stellar-agent-signer-operator",
            &account,
            "n",
            "a",
        )
        .build();
        stellar_agent_core::approval::protected_fixtures::set_fixture_oracle(&mut mainnet_profile);
        let profiles = default_profile_dir().unwrap();
        stellar_agent_core::profile::loader::save_to_dir("operator", &mainnet_profile, &profiles)
            .unwrap();
        let key = SigningKey::from_bytes(&[11; 32]);
        let owner = mainnet_profile.policy_owner_key_id.clone();
        keyring_core::Entry::new(&owner.service, &owner.account)
            .unwrap()
            .set_password(
                &stellar_strkey::ed25519::PublicKey(key.verifying_key().to_bytes()).to_string(),
            )
            .unwrap();
        let identity = stellar_agent_core::profile::schema::signer_identity_entry_ref(
            &mainnet_profile.mcp_signer_default,
        );
        let record =
            stellar_agent_core::profile::signer_identity::SignerIdentityRecord::signed_for_test(
                [21; 32],
                "operator",
                &mainnet_profile,
                &key,
            );
        keyring_core::Entry::new(&identity.service, &identity.account)
            .unwrap()
            .set_password(&record.render().unwrap())
            .unwrap();
        let mut body = include_str!("../../stellar-agent-core/tests/fixtures/policy-v2.toml")
            .replace(
                &"0".repeat(64),
                &stellar_agent_core::hex::encode(&sha2::Sha256::digest(b"installation-nonce")),
            );
        body.push_str("\n[[rules]]\nmatch = { chain = \"stellar:mainnet\", tool = \"stellar_sep43_get_network\" }\ncriteria = []\ndecision = \"allow\"\n");
        let signature = stellar_agent_core::policy::v1::signature::sign(
            &stellar_agent_core::policy::v1::signature::digest(&canonical_bytes(&body).unwrap()),
            &key,
        );
        let policies = default_policy_dir().unwrap();
        std::fs::create_dir_all(&policies).unwrap();
        std::fs::write(
            policies.join("operator.toml"),
            format!(
                "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(key.verifying_key().to_bytes()),
                stellar_agent_core::hex::encode(&signature)
            ),
        )
        .unwrap();
        drop(WalletServer::new(mainnet_profile.clone()).unwrap());
        let nonce = protections_enablement_entry_ref(&mainnet_profile.policy_window_state_key_id);
        keyring_core::Entry::new(&nonce.service, &nonce.account)
            .unwrap()
            .set_password("installation-nonce")
            .unwrap();

        for (passphrase, version, expected_code) in [
            (
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                29u32,
                None,
            ),
            (
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                30,
                None,
            ),
            (
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                31,
                Some("network.unsupported_protocol_version"),
            ),
            (
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                30,
                Some("network.endpoint_network_mismatch"),
            ),
        ] {
            let rpc = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(EchoIdResponder::new(serde_json::json!({
                    "passphrase": passphrase,
                    "protocolVersion": version,
                })))
                .mount(&rpc)
                .await;
            let server = WalletServer::new_with_selection_and_routes_for_test(
                mainnet_profile.clone(),
                ProfileNameSource::Flag,
                &profiles,
                &[
                    ("rpc.example.invalid", &rpc.uri()),
                    ("oracle.example.invalid", &rpc.uri()),
                ],
            )
            .unwrap();
            assert_eq!(
                server.write_context.is_some(),
                stellar_agent_core::build_info::MAINNET_WRITE
            );
            if stellar_agent_core::build_info::MAINNET_WRITE {
                let client = server.context.primary_client().unwrap();
                let result = server
                    .probe_write_endpoint(
                        &client,
                        tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                    )
                    .await;
                match expected_code {
                    None => result.unwrap(),
                    Some(code) => assert_eq!(result.unwrap_err().code(), code),
                }
                assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
            } else {
                let refusal = server.write_entry_refusal("stellar_pay", None).unwrap();
                let text = refusal.content[0].as_text().unwrap().text.as_str();
                assert!(text.contains("network.mainnet_write_forbidden"), "{text}");
                assert_eq!(rpc.received_requests().await.unwrap().len(), 0);
            }
        }
    }

    /// A server on a halted profile, with the home that holds its marker.
    fn halted_server() -> (
        stellar_agent_test_support::sandbox::StateSandbox,
        stellar_agent_test_support::StellarAgentHomeGuard,
        WalletServer,
    ) {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let server = WalletServer::new(
            Profile::builder_testnet_named("entry", "s", "a", "n", "a")
                .with_noop_engine()
                .build(),
        )
        .unwrap();
        let marker = halt::HaltMarker::now(None).unwrap();
        halt::write_halt(sandbox.path(), "entry", &marker).unwrap();
        (sandbox, home, server)
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn admission_refusal_records_its_own_entry_name() {
        let (_sandbox, _home, server) = halted_server();
        let (capture, _guard) =
            stellar_agent_test_support::log_capture::WarningCapture::capture(None);
        assert!(
            server
                .mainnet_write_admission(stellar_agent_network::checked::CheckedConsumer::McpPay)
                .is_err()
        );
        let events = capture.seen();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["tool"], "mainnet_write_admission");
    }

    /// The toolset handler repeats the halt check with the client's action. It
    /// logs a registered action by its name and another one by the fixed label.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn the_toolset_handler_logs_no_unknown_action() {
        let (_sandbox, _home, server) = halted_server();
        for (action, logged) in [
            ("credmarker7", "unregistered tool"),
            ("stellar_pay_commit", "stellar_pay_commit"),
        ] {
            let (capture, _guard) =
                stellar_agent_test_support::log_capture::WarningCapture::capture(None);
            let result = crate::tools::mainnet_entry_refusal_tests::call_direct(
                &server,
                "stellar_toolset_invoke",
                serde_json::json!({"toolset":"absent","action":action,"args":{}}),
            )
            .await;
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                "profile.halted"
            );
            let events = capture.seen();
            assert_eq!(events.len(), 1, "{events:?}");
            assert_eq!(events[0]["tool"], logged);
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn ordinary_mainnet_context_retains_endpoint_refusal() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let rpc = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(serde_json::json!({"passphrase": stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE, "protocolVersion": 30})))
            .mount(&rpc).await;
        let server = WalletServer::new(
            Profile::builder_mainnet_named("ordinary", "https://rpc.example", "s", "a", "n", "a")
                .with_noop_engine()
                .build(),
        )
        .unwrap();
        assert!(server.write_context.is_none());
        let client = stellar_agent_network::StellarRpcClient::new(&rpc.uri()).unwrap();
        let error = server
            .probe_write_endpoint(
                &client,
                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "network.mainnet_write_forbidden");
        assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn freshness_entry_retains_build_precedence() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let server = WalletServer::new(
            Profile::builder_mainnet_named(
                "entry",
                "https://rpc.example.invalid",
                "s",
                "a",
                "n",
                "a",
            )
            .with_noop_engine()
            .build(),
        )
        .unwrap();
        halt::write_halt(home.path(), "entry", &halt::HaltMarker::now(None).unwrap()).unwrap();
        let result = server
            .write_entry_refusal("verify_mainnet_freshness", None)
            .unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            if stellar_agent_core::build_info::MAINNET_WRITE {
                "profile.halted"
            } else {
                "network.mainnet_write_forbidden"
            }
        );
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn internal_entry_names_keep_unknown_tool_transport_behavior() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let server = WalletServer::new(
            Profile::builder_mainnet_named(
                "entry",
                "https://rpc.example.invalid",
                "s",
                "a",
                "n",
                "a",
            )
            .with_noop_engine()
            .build(),
        )
        .unwrap();
        halt::write_halt(home.path(), "entry", &halt::HaltMarker::now(None).unwrap()).unwrap();
        for tool in ["mainnet_write_admission", "verify_mainnet_freshness"] {
            let response = call_over_transport(server.clone(), tool, serde_json::json!({})).await;
            let result = serde_json::from_value(response["result"].clone()).unwrap();
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                "profile.halted",
                "{tool}: {response}"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn standard_server_refuses_pay_after_stored_profile_gains_protections() {
        use crate::tools::mainnet_entry_refusal_tests::startup_write_cases;
        use stellar_agent_core::profile::{ProtectionSetting, loader};

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let rpc = stellar_agent_test_support::ConnectionCounter::start().unwrap();
        let profile = |setting| {
            Profile::builder_testnet_named("entry", "s", "a", "n", "a")
                .protections(setting)
                .rpc_url(rpc.https_uri())
                .with_noop_engine()
                .build()
        };
        let profiles = home.path().join("profiles");
        let standard = profile(ProtectionSetting::Standard);
        loader::save_to_dir("entry", &standard, &profiles).unwrap();
        let server = WalletServer::new(standard).unwrap();
        loader::save_to_dir(
            "entry",
            &profile(ProtectionSetting::MainnetEquivalent),
            &profiles,
        )
        .unwrap();
        let (tool, args) = startup_write_cases("stellar:testnet")
            .into_iter()
            .find(|(name, _)| *name == "stellar_pay")
            .unwrap();
        let response = call_over_transport(server, tool, args).await;
        let result = serde_json::from_value(response["result"].clone()).unwrap();
        let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "profile.protections_enablement_invalid");
        assert!(
            message.contains("stored profile now has mainnet protections"),
            "{message}"
        );
        assert!(
            message.contains("Restart the command or server"),
            "{message}"
        );
        assert_eq!(rpc.accepted().unwrap(), 0);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn classic_x402_and_toolset_entries_share_build_halt_precedence() {
        use crate::tools::mainnet_entry_refusal_tests::{
            entry_arguments, entry_read_hooks, entry_state, startup_write_cases,
        };
        use std::sync::atomic::Ordering;
        use stellar_agent_core::profile::{ProtectionSetting, halt};
        for (mainnet, protected, downgraded) in [
            (true, false, false),
            (false, false, false),
            (false, true, false),
            (false, true, true),
        ] {
            for (tool, args) in startup_write_cases(if mainnet {
                "stellar:mainnet"
            } else {
                "stellar:testnet"
            }) {
                if matches!(
                    tool,
                    "stellar_rule_create_commit" | "stellar_sep43_sign_and_submit_transaction"
                ) {
                    continue;
                }
                let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
                stellar_agent_test_support::keyring_mock::install().unwrap();
                let profile = if mainnet {
                    Profile::builder_mainnet_named(
                        "entry",
                        "https://rpc.example.invalid",
                        "s",
                        "a",
                        "n",
                        "a",
                    )
                    .with_noop_engine()
                    .build()
                } else {
                    Profile::builder_testnet_named("entry", "s", "a", "n", "a")
                        .protections(if protected {
                            ProtectionSetting::MainnetEquivalent
                        } else {
                            ProtectionSetting::Standard
                        })
                        .with_noop_engine()
                        .build()
                };
                let reads = entry_read_hooks(&profile);
                let server = WalletServer::new(profile).unwrap();
                if downgraded {
                    let standard = Profile::builder_testnet_named("entry", "s", "a", "n", "a")
                        .with_noop_engine()
                        .build();
                    stellar_agent_core::profile::loader::save_to_dir(
                        "entry",
                        &standard,
                        &home.path().join("profiles"),
                    )
                    .unwrap();
                }
                halt::write_halt(home.path(), "entry", &halt::HaltMarker::now(None).unwrap())
                    .unwrap();
                reads.store(0, Ordering::SeqCst);
                let state = entry_state(home.path());
                let clients = stellar_agent_network::client::constructions_on_this_thread();
                let mutations =
                    stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
                for args in entry_arguments(tool, &args) {
                    let response = call_over_transport(server.clone(), tool, args).await;
                    let result = serde_json::from_value(response["result"].clone()).unwrap();
                    let (code, message, _) =
                        crate::tools::common::assert_business_envelope(&result);
                    let expected = if mainnet && !stellar_agent_core::build_info::MAINNET_WRITE {
                        "network.mainnet_write_forbidden"
                    } else {
                        "profile.halted"
                    };
                    assert_eq!(code, expected, "{tool}: {response}");
                    if expected == "network.mainnet_write_forbidden" {
                        assert_eq!(message, "this mainnet write is structurally refused");
                    }
                    assert_eq!(reads.load(Ordering::SeqCst), 0, "{tool}");
                    assert_eq!(entry_state(home.path()), state, "{tool}");
                    assert!(mutations.mutations().is_empty(), "{tool}");
                    assert_eq!(
                        stellar_agent_network::client::constructions_on_this_thread(),
                        clients,
                        "{tool}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn transport_entry_precedes_the_argument_checks() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let server = WalletServer::new(
            Profile::builder_mainnet_named(
                "entry",
                "https://rpc.example.invalid",
                "s",
                "a",
                "n",
                "a",
            )
            .with_noop_engine()
            .build(),
        )
        .unwrap();
        stellar_agent_core::profile::halt::write_halt(
            home.path(),
            "entry",
            &stellar_agent_core::profile::halt::HaltMarker::now(None).unwrap(),
        )
        .unwrap();
        for (tool, arguments) in [
            ("stellar_pay", serde_json::json!({})),
            ("stellar_pay", serde_json::json!({ "memo": "invoice-42" })),
            (
                "stellar_toolset_invoke",
                serde_json::json!({
                    "toolset": "any-toolset",
                    "action": "stellar_pay",
                    "args": { "memo": "invoice-42" },
                }),
            ),
        ] {
            let response = call_over_transport(server.clone(), tool, arguments).await;
            assert!(
                response.get("error").is_none(),
                "admission must precede the argument checks: {response}"
            );
            let result = serde_json::from_value(response["result"].clone()).unwrap();
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                if stellar_agent_core::build_info::MAINNET_WRITE {
                    "profile.halted"
                } else {
                    "network.mainnet_write_forbidden"
                }
            );
        }
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn settlement_and_current_policy_preserve_missing_evidence_fallbacks() {
        use crate::tools::mainnet_entry_refusal_tests::entry_read_hooks;
        use std::sync::atomic::Ordering;
        use stellar_agent_core::profile::{ProtectionSetting, halt};
        for (mainnet, protected) in [(true, true), (false, true), (false, false)] {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let profile = if mainnet {
                Profile::builder_mainnet_named(
                    "entry",
                    "https://rpc.example.invalid",
                    "s",
                    "a",
                    "n",
                    "a",
                )
                .with_noop_engine()
                .build()
            } else {
                Profile::builder_testnet_named("entry", "s", "a", "n", "a")
                    .protections(if protected {
                        ProtectionSetting::MainnetEquivalent
                    } else {
                        ProtectionSetting::Standard
                    })
                    .with_noop_engine()
                    .build()
            };
            let reads = entry_read_hooks(&profile);
            let server = WalletServer::new(profile).unwrap();
            reads.store(0, Ordering::SeqCst);
            for halted in [false, true] {
                if halted {
                    halt::write_halt(home.path(), "entry", &halt::HaltMarker::now(None).unwrap())
                        .unwrap();
                }
                assert_eq!(server.settlement_allowed().unwrap(), !protected);
                assert_target_settlement(&server, protected);
                assert!(server.current_protected_policy().is_none());
                assert_eq!(reads.load(Ordering::SeqCst), 0);
            }
        }
    }

    /// Servers without protected evidence defer protected targets.
    fn assert_target_settlement(server: &WalletServer, protected: bool) {
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting};
        let requirements = |chain, setting| ProtectionRequirements::derive(chain, setting).unwrap();
        let profile_level = server.settlement_allowed().unwrap();
        assert!(
            !server
                .settlement_allowed_for(requirements(
                    Caip2::Testnet,
                    Some(ProtectionSetting::MainnetEquivalent)
                ))
                .unwrap(),
            "a protected testnet target is deferred"
        );
        assert_eq!(
            server
                .settlement_allowed_for(requirements(
                    Caip2::Testnet,
                    Some(ProtectionSetting::Standard)
                ))
                .unwrap(),
            profile_level
        );
        assert!(
            !server
                .settlement_allowed_for(requirements(Caip2::Mainnet, None))
                .unwrap()
        );
        if !protected {
            assert!(profile_level, "an ordinary testnet target settles");
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn entry_barrier_preserves_preparation_and_read_exceptions() {
        use stellar_agent_core::profile::halt;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let profile = Profile::builder_mainnet_named(
            "entry",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "a",
        )
        .with_noop_engine()
        .build();
        let server = WalletServer::new(profile).unwrap();
        for tool in [
            "stellar_pay",
            "stellar_claim",
            "stellar_trustline",
            "stellar_create_account",
        ] {
            assert_eq!(
                server.write_entry_refusal(tool, None).is_none(),
                stellar_agent_core::build_info::MAINNET_WRITE,
                "{tool}: preparation needs no context"
            );
        }
        halt::write_halt(home.path(), "entry", &halt::HaltMarker::now(None).unwrap()).unwrap();
        for action in [
            None,
            Some("unknown"),
            Some("stellar_claim"),
            Some("stellar_create_account"),
            Some("stellar_trustline"),
            Some("stellar_x402_create_payment"),
            Some("stellar_x402_authenticated_payment"),
            Some("stellar_pay\n"),
            Some("stellar_sep43_get_network\n"),
        ] {
            let result = server.write_entry_refusal("stellar_toolset_invoke", action);
            assert!(
                result.is_some(),
                "{action:?}: conservative halt refusal required"
            );
            let result = result.unwrap();
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                "profile.halted",
                "{action:?}"
            );
            if let Some(action) = action {
                let response = call_over_transport(
                    server.clone(),
                    "stellar_toolset_invoke",
                    serde_json::json!({"toolset":"absent","action":action,"args":{}}),
                )
                .await;
                let result = serde_json::from_value(response["result"].clone()).unwrap();
                assert_eq!(
                    crate::tools::common::assert_business_envelope(&result).0,
                    "profile.halted",
                    "transport action {action}"
                );
                let result = crate::tools::mainnet_entry_refusal_tests::call_direct(
                    &server,
                    "stellar_toolset_invoke",
                    serde_json::json!({"toolset":"absent","action":action,"args":{}}),
                )
                .await;
                assert_eq!(
                    crate::tools::common::assert_business_envelope(&result).0,
                    "profile.halted"
                );
            }
        }
        assert!(
            server
                .write_entry_refusal("stellar_sep43_get_network", None)
                .is_none()
        );
        for arguments in [
            serde_json::json!({"toolset":"absent","args":{}}),
            serde_json::json!({"toolset":"absent","action":null,"args":{}}),
            serde_json::json!({"toolset":"absent","action":7,"args":{}}),
        ] {
            let response =
                call_over_transport(server.clone(), "stellar_toolset_invoke", arguments).await;
            let result = serde_json::from_value(response["result"].clone()).unwrap();
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                "profile.halted"
            );
        }
        assert!(
            server
                .write_entry_refusal("stellar_toolset_invoke", Some("stellar_sep43_get_network"))
                .is_none()
        );
        let response = call_over_transport(
            server.clone(),
            "stellar_sep43_get_network",
            serde_json::json!({}),
        )
        .await;
        assert!(response.get("error").is_none(), "{response}");
        assert_ne!(response["result"]["isError"], true, "{response}");
        halt::clear_halt(home.path(), "entry").unwrap();
        for action in [
            "stellar_claim",
            "stellar_create_account",
            "stellar_trustline",
            "stellar_x402_create_payment",
            "stellar_x402_authenticated_payment",
            "unknown",
            "stellar_rule_create_commit",
            "stellar_sep43_sign_and_submit_transaction",
        ] {
            assert!(
                server
                    .write_entry_refusal("stellar_toolset_invoke", Some(action))
                    .is_none(),
                "{action}: unrelated actions retain routing"
            );
            let result = crate::tools::mainnet_entry_refusal_tests::call_direct(
                &server,
                "stellar_toolset_invoke",
                serde_json::json!({"toolset":"absent","action":action,"args":{}}),
            )
            .await;
            let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(
                code,
                if action == "stellar_rule_create_commit" {
                    "network.mainnet_write_forbidden"
                } else {
                    "policy.engine_required"
                },
                "{action}"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn selected_noop_startup_tolerates_unavailable_owner_namespace() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut profile = Profile::builder_testnet_named("operator", "s", "a", "n", "a")
            .with_noop_engine()
            .build();
        profile.policy_owner_key_id.service = "custom".to_owned();
        assert!(WalletServer::new(profile.clone()).is_ok());
        let server = WalletServer::new_with_selection(
            profile.clone(),
            stellar_agent_core::profile::name::ProfileNameSource::Flag,
            &home.path().join("profiles"),
        )
        .expect("selected Noop tolerates the same unavailable namespace as unselected Noop");
        assert!(server.verified_policy.is_none());
        assert!(server.enablement.is_none());
        assert!(server.write_context.is_none());
        let result =
            call_over_transport(server, "stellar_sep43_get_network", serde_json::json!({})).await;
        assert_ne!(result["result"]["isError"], true);
        assert!(result.get("error").is_none(), "{result}");
        profile.policy.engine = PolicyEngineKind::V1;
        assert!(
            WalletServer::new_with_selection(
                profile,
                stellar_agent_core::profile::name::ProfileNameSource::Flag,
                &home.path().join("profiles"),
            )
            .is_err()
        );
    }

    pub(crate) async fn call_over_transport(
        server: WalletServer,
        tool: &str,
        arguments: Value,
    ) -> Value {
        use rmcp::ServiceExt as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
        let (client, transport) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(async move {
            server
                .serve(tokio::io::split(transport))
                .await
                .unwrap()
                .waiting()
                .await
                .unwrap();
        });
        let (read, mut write) = tokio::io::split(client);
        let mut lines = BufReader::new(read).lines();
        let mut result = Value::Null;
        for request in [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"entry-test","version":"1"}
            }}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":tool,"arguments":arguments}}),
        ] {
            let mut bytes = serde_json::to_vec(&request).unwrap();
            bytes.push(b'\n');
            write.write_all(&bytes).await.unwrap();
            if request.get("id").is_some() {
                loop {
                    let line =
                        tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
                            .await
                            .unwrap()
                            .unwrap()
                            .unwrap();
                    let response: Value = serde_json::from_str(&line).unwrap();
                    if response["id"] == request["id"] {
                        result = response;
                        break;
                    }
                }
            }
        }
        drop(write);
        drop(lines);
        tokio::time::timeout(std::time::Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap();
        result
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn selected_enabled_profiles_preserve_read_only_startup() {
        selected_profiles_startup(false, None).await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn every_mcp_write_has_a_protected_profile_path() {
        use crate::tools::mainnet_entry_refusal_tests::{
            SOURCE_G, entry_read_hooks, entry_state, protected_write_cases,
        };
        use crate::tools::{claim, x402_create_payment};
        use stellar_agent_test_support::{EchoIdResponder, KeyedLedgerEntriesResponder};
        use stellar_agent_toolsets_runtime::matrix;

        // A group is its error code and its members.
        // `tool:action` names an action routed through the toolset dispatcher.
        let groups: [(Option<&str>, &[&str]); 3] = [
            // The route refuses by itself.
            (
                Some("profile.protected_writes_unavailable"),
                &[
                    "stellar_defindex_vault_deposit",
                    "stellar_defindex_vault_withdraw",
                    "stellar_dex_trade",
                    "stellar_friendbot",
                    "stellar_mpp_charge_commit",
                    "stellar_mpp_charge_prepare",
                    "stellar_mpp_reconcile_transaction",
                    "stellar_mpp_record_receipt",
                    "stellar_rule_create",
                    "stellar_rule_create_commit",
                    "stellar_sep43_sign_and_submit_transaction",
                    "stellar_sep43_sign_auth_entry",
                    "stellar_sep43_sign_message",
                    "stellar_sep43_sign_transaction",
                    "stellar_sep53_sign_message",
                    "stellar_toolset_invoke:stellar_claim",
                    "stellar_toolset_invoke:stellar_rule_create",
                    "stellar_toolset_invoke:stellar_rule_create_commit",
                ],
            ),
            // The route supports the profile and lacks the evidence of an enablement.
            (
                Some("network.protected_write_refused"),
                &[
                    "stellar_claim",
                    "stellar_claim_commit",
                    "stellar_create_account",
                    "stellar_create_account_commit",
                    "stellar_trustline",
                    "stellar_trustline_commit",
                    "stellar_pay",
                    "stellar_pay_commit",
                    "stellar_sep24_interactive_url",
                    "stellar_toolset_invoke:stellar_pay",
                    "stellar_toolset_invoke:stellar_pay_commit",
                    "stellar_x402_authenticated_payment",
                    "stellar_x402_create_payment",
                ],
            ),
            // A lookup without a record to settle answers.
            (None, &["stellar_transaction_status"]),
        ];

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        // The context's clients reach `rpc`; a request to the endpoint or the
        // anchor by any other client reaches `other`.
        let rpc = wiremock::MockServer::start().await;
        x402_create_payment::approval_tests::mount_rpc(&rpc, SOURCE_G).await;
        let (balance, xdr) = claim::tests::claimable_balance_ledger(
            [7; 32],
            SOURCE_G,
            stellar_xdr::ClaimPredicate::Unconditional,
        );
        let ledger = stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[
            SOURCE_G,
            stellar_agent_stablecoin::pins::USDC_TESTNET_ISSUER,
        ])["entries"]
            .as_array()
            .unwrap()
            .iter()
            .cloned()
            .chain([serde_json::json!({"key": balance, "xdr": xdr, "lastModifiedLedgerSeq": 1})])
            .fold(
                KeyedLedgerEntriesResponder::new(),
                KeyedLedgerEntriesResponder::with_entry,
            );
        let calls = |method: &str| {
            wiremock::Mock::given(wiremock::matchers::body_partial_json(
                serde_json::json!({ "method": method }),
            ))
        };
        calls("getLedgerEntries")
            .respond_with(ledger)
            .with_priority(1)
            .mount(&rpc)
            .await;
        calls("getTransaction")
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "status": "NOT_FOUND", "latestLedger": 1000, "oldestLedger": 1,
                "latestLedgerCloseTime": "1700000000", "oldestLedgerCloseTime": "1",
            })))
            .with_priority(1)
            .mount(&rpc)
            .await;
        let other = stellar_agent_test_support::ConnectionCounter::start().unwrap();
        let profile = Profile::builder_testnet_named("entry", "s", "a", "n", "a")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .rpc_url(other.https_uri())
            .classic_max_fee_per_op_stroops(Some(1_000))
            .with_noop_engine()
            .build();
        let reads = entry_read_hooks(&profile);
        let mut server = WalletServer::new(profile).unwrap();
        server.context = server
            .context
            .clone()
            .with_test_transport_routes(&[("127.0.0.1", &rpc.uri())]);

        let mut expected = std::collections::BTreeMap::new();
        for (code, names) in groups {
            for name in names {
                let first = expected.insert((*name).to_owned(), code);
                assert!(first.is_none(), "{name} is in two groups");
            }
        }
        let is_write = |name: &str| halt_check_applies(server.tool_registry.get(name));
        let actions = matrix::ALL_MATRIX_ENTRIES
            .iter()
            .map(|(action, _)| *action)
            .chain(
                matrix::GATED_MATRIX_ENTRIES
                    .iter()
                    .flat_map(|(_, actions)| actions.iter().copied()),
            )
            .filter(|action| is_write(action))
            .map(|action| format!("{ROUTED_HALT_CHECK_TOOL}:{action}"));
        let writes: std::collections::BTreeSet<String> = WalletServer::router_tool_names()
            .into_iter()
            .filter(|tool| is_write(tool) && tool != ROUTED_HALT_CHECK_TOOL)
            .chain(actions)
            .collect();
        assert_eq!(
            writes,
            expected.keys().cloned().collect(),
            "every write is in one group"
        );

        let mut called = std::collections::BTreeSet::new();
        reads.store(0, std::sync::atomic::Ordering::SeqCst);
        let state = entry_state(home.path());
        let mutations = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
        let mut premature_requests = Vec::new();
        for (tool, args) in protected_write_cases("entry", &other.https_uri()) {
            let name = match args["action"].as_str() {
                Some(action) => format!("{tool}:{action}"),
                None => tool.to_owned(),
            };
            let code = expected[&name];
            let before = rpc.received_requests().await.unwrap().len();
            let clients = stellar_agent_network::client::constructions_on_this_thread();
            let response = call_over_transport(server.clone(), tool, args).await;
            let result: rmcp::model::CallToolResult =
                serde_json::from_value(response["result"].clone()).unwrap();
            match code {
                Some(code) => assert_eq!(
                    crate::tools::common::assert_business_envelope(&result).0,
                    code,
                    "{name}: {response}"
                ),
                None => {
                    assert_eq!(result.is_error, Some(false), "{name}: {response}");
                    let body = x402_create_payment::approval_tests::value(&result);
                    assert_eq!(body["ok"], true, "{name}: {body}");
                    assert!(body.get("error").is_none(), "{name}: {body}");
                }
            }
            if code.is_some()
                && (rpc.received_requests().await.unwrap().len() != before
                    || stellar_agent_network::client::constructions_on_this_thread() != clients)
            {
                premature_requests.push(name.clone());
            }
            assert_eq!(other.accepted().unwrap(), 0, "{name}");
            assert_eq!(
                reads.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{name} reads a signer"
            );
            assert_eq!(entry_state(home.path()), state, "{name} changes a file");
            assert!(mutations.mutations().is_empty(), "{name}");
            called.insert(name);
        }
        assert_eq!(called, writes, "every write is called");
        assert!(
            premature_requests.is_empty(),
            "RPC before admission: {premature_requests:?}"
        );
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn selected_enabled_profiles_make_no_write_rpc() {
        selected_profiles_startup(true, None).await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn selected_mainnet_without_identity_checks_binding_only_with_write_context() {
        selected_profiles_startup(false, Some((true, false, true))).await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn selected_mainnet_without_enablement_has_no_write_context() {
        selected_profiles_startup(false, Some((true, false, false))).await;
    }

    /// A server started with [`WalletServer::new_with_selection`] from a
    /// standard testnet profile in a non-default directory reads that selected
    /// directory when classifying exposures on both `window_store` and
    /// `stellar_transaction_status`: if the selected profile file later
    /// becomes protected or unreadable while the default directory still holds
    /// a standard file, an unlinked hold stays ambiguous and unsettled.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn selected_profile_dir_protects_stale_startup_exposures() {
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::name::ProfileNameSource;
        use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
        use stellar_agent_core::profile::schema::default_profile_dir;
        use stellar_agent_core::profile::{ProtectionSetting, loader};
        use stellar_agent_network::policy_state::{ChainScope, ExposureOrigin, SubmissionHold};
        use wiremock::matchers::{body_partial_json, method};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct SuccessTxResponder;
        impl Respond for SuccessTxResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                let body: serde_json::Value = request.body_json().unwrap();
                let id = body["id"].clone();
                let hash = body["params"]["hash"].as_str().unwrap_or_default();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "status": "SUCCESS",
                        "txHash": hash,
                        "ledger": 1005,
                        "createdAt": "1700000000",
                        "latestLedger": 1006,
                        "oldestLedger": 1,
                    }
                }))
            }
        }

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();

        let rpc = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({ "method": "getTransaction" }),
            ))
            .respond_with(SuccessTxResponder)
            .mount(&rpc)
            .await;

        let name = "selected-stale";
        let selected_dir = tempfile::TempDir::new().unwrap();
        let default_dir = default_profile_dir().unwrap();
        let build = |setting| {
            Profile::builder_testnet_named(name, "s-stale", "acct", "n-svc", "n-acct")
                .protections(setting)
                .rpc_url(rpc.uri())
                .audit_log_path(home.path().join(format!("{name}.jsonl")))
                .with_noop_engine()
                .build()
        };
        let standard = build(ProtectionSetting::Standard);
        let protected = build(ProtectionSetting::MainnetEquivalent);

        // Put a standard profile in the default directory so any fallback away
        // from `selected_dir` reads standard instead of the selected file.
        loader::save_to_dir(name, &standard, &default_dir).unwrap();
        loader::save_to_dir(name, &standard, selected_dir.path()).unwrap();

        let server = WalletServer::new_with_selection(
            standard.clone(),
            ProfileNameSource::Flag,
            selected_dir.path(),
        )
        .unwrap();

        let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let seed_unlinked = |byte: u8, seq: i64| -> (String, String) {
            let tx_hash = stellar_agent_core::hex::encode(&[byte; 32]);
            let envelope_hash = stellar_agent_core::hex::encode(&[byte ^ 0xff; 32]);
            let receipts = ReceiptStore::open(name).unwrap();
            receipts
                .try_begin(&envelope_hash, &tx_hash, ACCOUNT_G, seq, 0, 1_000)
                .unwrap();
            receipts.mark_submitted(&envelope_hash).unwrap();
            server
                .window_store
                .record_pending(
                    &standard,
                    &[WindowEntry::new(
                        StateKey::new(name, 1, "native", 86_400),
                        now_ms,
                        75,
                        WindowLimit::Amount {
                            asset: "native".to_owned(),
                            window: "1d".to_owned(),
                            max_stroops: 1_000_000,
                        },
                    )],
                    &SubmissionHold {
                        destinations: Default::default(),
                        chain_scope: ChainScope::for_chain(standard.chain_id),
                        id: envelope_hash.clone(),
                        tx_hash: tx_hash.clone(),
                        source: ACCOUNT_G.to_owned(),
                        sequence: seq,
                        max_time: 0,
                        pending_since_ms: now_ms.saturating_sub(600_000),
                        submission_ledger: 1_000,
                        submission_anchor: None,
                        operator_required: false,
                    },
                )
                .unwrap();
            (tx_hash, envelope_hash)
        };
        let call_status = |tx_hash: &str| {
            let server = server.clone();
            let tx_hash = tx_hash.to_owned();
            async move {
                let result = server
                    .call_stellar_transaction_status(StellarTransactionStatusArgs {
                        chain_id: "stellar:testnet".to_owned(),
                        tx_hash: Some(tx_hash),
                        business_id: None,
                        retry_recovery: false,
                    })
                    .await
                    .unwrap();
                let text = &result.content[0].as_text().unwrap().text;
                serde_json::from_str::<serde_json::Value>(text).unwrap()
            }
        };

        // 1. Selected file becomes protected while default_dir stays standard.
        let (tx_protected, env_protected) = seed_unlinked(0x31, 10);
        loader::save_to_dir(name, &protected, selected_dir.path()).unwrap();
        assert_eq!(
            server
                .window_store
                .exposure_origin(&server.profile, &tx_protected, &env_protected)
                .unwrap(),
            ExposureOrigin::Ambiguous,
            "selected file becoming protected classifies unlinked hold as ambiguous"
        );
        let status = call_status(&tx_protected).await;
        assert_eq!(status["ok"], true, "{status}");
        assert_eq!(
            status["data"]["record"]["status"], "pending",
            "status reuses selected profile dir and does not settle ambiguous hold: {status}"
        );
        assert_eq!(
            status["data"]["record"]["reservation_open"], true,
            "{status}"
        );
        assert_eq!(
            ReceiptStore::open(name)
                .unwrap()
                .get(&env_protected)
                .unwrap()
                .unwrap()
                .status,
            ReceiptStatus::Pending
        );

        // 2. Selected file becomes unreadable while default_dir stays standard.
        let (tx_corrupt, env_corrupt) = seed_unlinked(0x32, 11);
        std::fs::write(
            selected_dir.path().join(format!("{name}.toml")),
            "version = [",
        )
        .unwrap();
        assert_eq!(
            server
                .window_store
                .exposure_origin(&server.profile, &tx_corrupt, &env_corrupt)
                .unwrap(),
            ExposureOrigin::Ambiguous,
            "unreadable selected file classifies unlinked hold as ambiguous"
        );
        let status = call_status(&tx_corrupt).await;
        assert_eq!(status["ok"], true, "{status}");
        assert_eq!(
            status["data"]["record"]["status"], "pending",
            "status reuses selected profile dir on unreadable selected file: {status}"
        );
        assert_eq!(
            status["data"]["record"]["reservation_open"], true,
            "{status}"
        );

        // 3. Ordinary control: restoring standard in selected_dir settles the hold.
        let (tx_ordinary, env_ordinary) = seed_unlinked(0x33, 12);
        loader::save_to_dir(name, &standard, selected_dir.path()).unwrap();
        assert!(
            server
                .window_store
                .exposure_origin(&server.profile, &tx_ordinary, &env_ordinary)
                .unwrap()
                .is_ordinary(),
            "standard selected file classifies unlinked hold as ordinary"
        );
        let status = call_status(&tx_ordinary).await;
        assert_eq!(status["ok"], true, "{status}");
        assert_eq!(status["data"]["chain_status"], "SUCCESS", "{status}");
        assert_eq!(
            status["data"]["record"]["status"], "success",
            "ordinary control records primary SUCCESS: {status}"
        );
        assert_eq!(
            ReceiptStore::open(name)
                .unwrap()
                .get(&env_ordinary)
                .unwrap()
                .unwrap()
                .status,
            ReceiptStatus::Success
        );
    }

    async fn selected_profiles_startup(count_rpc: bool, only_case: Option<(bool, bool, bool)>) {
        use crate::tools::sep10_double::{HOME, Sep10Double};
        use ed25519_dalek::SigningKey;
        use sha2::Digest as _;
        use std::sync::atomic::Ordering;
        use stellar_agent_core::policy::v1::canonical::canonical_bytes;
        use stellar_agent_core::profile::{
            ProtectionSetting,
            name::ProfileNameSource,
            schema::{default_policy_dir, default_profile_dir, protections_enablement_entry_ref},
        };
        fn fixture_state(root: &Path) -> Vec<(std::path::PathBuf, [u8; 32])> {
            let mut image = Vec::new();
            for entry in std::fs::read_dir(root).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    image.extend(fixture_state(&path));
                } else {
                    image.push((
                        path.clone(),
                        sha2::Sha256::digest(std::fs::read(&path).unwrap()).into(),
                    ));
                }
            }
            image.sort();
            image
        }
        const X402_TOOLS: [&str; 2] = [
            "stellar_x402_create_payment",
            "stellar_x402_authenticated_payment",
        ];
        for (mainnet, identity_written, enabled) in [
            (false, true, true),
            (false, false, true),
            (true, true, true),
            (true, false, true),
            (true, false, false),
        ] {
            if only_case.is_some_and(|case| case != (mainnet, identity_written, enabled)) {
                continue;
            }
            let counter =
                count_rpc.then(|| stellar_agent_test_support::ConnectionCounter::start().unwrap());
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let signer = SigningKey::from_bytes(&[21; 32]);
            let public = signer.verifying_key().to_bytes();
            let account = stellar_strkey::ed25519::PublicKey(public).to_string();
            let mut profile = if mainnet {
                Profile::builder_mainnet_named(
                    "operator",
                    "https://rpc.example.invalid",
                    "stellar-agent-signer-operator",
                    &account,
                    "n",
                    "a",
                )
                .build()
            } else {
                Profile::builder_testnet_named(
                    "operator",
                    "stellar-agent-signer-operator",
                    &account,
                    "n",
                    "a",
                )
                .protections(ProtectionSetting::MainnetEquivalent)
                .rpc_url("https://rpc.example.invalid")
                .classic_max_fee_per_op_stroops(Some(600))
                .build()
            };
            stellar_agent_core::approval::protected_fixtures::set_fixture_oracle(&mut profile);
            let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let enablement_ref =
                protections_enablement_entry_ref(&profile.policy_window_state_key_id);
            let hooks = [
                &profile.policy_owner_key_id,
                &enablement_ref,
                &profile.mcp_signer_default,
                &profile.mcp_nonce_key_alias,
                &profile.attestation_key_id,
                &profile.policy_window_state_key_id,
                &profile.audit_log_hash_chain_key_id,
            ]
            .into_iter()
            .map(|entry| {
                let reads = reads.clone();
                stellar_agent_test_support::keyring_mock::ReadHook::new(
                    &entry.service,
                    &entry.account,
                    Arc::new(move || {
                        reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }),
                )
            })
            .collect();
            stellar_agent_test_support::keyring_mock::install_with_read_hooks(hooks).unwrap();
            let profiles = default_profile_dir().unwrap();
            stellar_agent_core::profile::loader::save_to_dir("operator", &profile, &profiles)
                .unwrap();
            let key = SigningKey::from_bytes(&[11; 32]);
            let owner = profile.policy_owner_key_id.clone();
            keyring_core::Entry::new(&owner.service, &owner.account)
                .unwrap()
                .set_password(
                    &stellar_strkey::ed25519::PublicKey(key.verifying_key().to_bytes()).to_string(),
                )
                .unwrap();
            let identity = stellar_agent_core::profile::schema::signer_identity_entry_ref(
                &profile.mcp_signer_default,
            );
            let record =
                stellar_agent_core::profile::signer_identity::SignerIdentityRecord::signed_for_test(
                    public, "operator", &profile, &key,
                );
            if identity_written {
                keyring_core::Entry::new(&identity.service, &identity.account)
                    .unwrap()
                    .set_password(&record.render().unwrap())
                    .unwrap();
            }
            let mut body = include_str!("../../stellar-agent-core/tests/fixtures/policy-v2.toml")
                .replace(
                    &"0".repeat(64),
                    &stellar_agent_core::hex::encode(&sha2::Sha256::digest(b"installation-nonce")),
                );
            if !mainnet {
                body = body
                    .replace("stellar:mainnet", "stellar:testnet")
                    .replace("[mainnet]", "[mainnet]\nchain = \"stellar:testnet\"");
            }
            let chain = profile.chain_id.caip2_str();
            if !enabled {
                let mut document: toml_edit::DocumentMut = body.parse().unwrap();
                document.remove("mainnet");
                body = document.to_string();
            }
            body.push_str(&format!("\n[[rules]]\nmatch = {{ chain = \"{chain}\", tool = \"stellar_sep43_get_network\" }}\ncriteria = []\ndecision = \"allow\"\n"));
            let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
            let rpc = if !mainnet && enabled && identity_written && !count_rpc {
                body = body.replace("max_calls = 10", "max_calls = 20");
                let rule = body
                    .split_once("[[rules]]")
                    .unwrap()
                    .1
                    .split_once("decision =")
                    .unwrap()
                    .0
                    .replace(
                        "criteria = [",
                        r#"criteria = [
    { kind = "minimum_reserve", margin_stroops = 1 },
    { kind = "approval_above", asset = "native", max_stroops = "10" },"#,
                    );
                for tool in X402_TOOLS.into_iter().chain(["stellar_pay_commit"]) {
                    let rule = rule.replace("stellar_pay", tool);
                    body.push_str(&format!("\n[[rules]]{rule}decision = \"allow\"\n"));
                }
                // Without `minimum_reserve` the balance check after the policy decides.
                for tool in ["stellar_create_account", "stellar_create_account_commit"] {
                    let rule = rule
                        .replace("{ kind = \"minimum_reserve\", margin_stroops = 1 },", "")
                        .replace("stellar_pay", tool)
                        .replace("max_stroops = \"100\"", "max_stroops = \"10000000\"")
                        .replace("max_stroops = \"200\"", "max_stroops = \"100000000\"");
                    body.push_str(&format!("\n[[rules]]{rule}decision = \"allow\"\n"));
                }
                for tool in [
                    "stellar_claim",
                    "stellar_claim_commit",
                    "stellar_trustline",
                    "stellar_trustline_commit",
                ] {
                    let assets = if tool.starts_with("stellar_trustline") {
                        format!(r#"{{kind = "asset_allowlist", assets = ["USD:{issuer}"]}}, "#)
                    } else {
                        String::new()
                    };
                    body.push_str(&format!(
                        r#"
[[rules]]
match = {{ chain = "{chain}", tool = "{tool}" }}
criteria = [{assets}{{ kind = "minimum_reserve", margin_stroops = 1 }}, {{kind = "rate_limit", window = "1d", max_calls = 100}}]
decision = "require_approval"
ttl_secs = 3600
reason = "operator review"
"#
                    ));
                }
                body = body.replacen(
                    "criteria = [",
                    r#"criteria = [
    { kind = "minimum_reserve", margin_stroops = 1 },"#,
                    1,
                );
                Some(wiremock::MockServer::start().await)
            } else {
                None
            };
            let install = |body: &str| {
                let signature = stellar_agent_core::policy::v1::signature::sign(
                    &stellar_agent_core::policy::v1::signature::digest(
                        &canonical_bytes(body).unwrap(),
                    ),
                    &key,
                );
                let policies = default_policy_dir().unwrap();
                std::fs::create_dir_all(&policies).unwrap();
                std::fs::write(
                    policies.join("operator.toml"),
                    format!(
                        "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                        stellar_strkey::ed25519::PublicKey(key.verifying_key().to_bytes()),
                        stellar_agent_core::hex::encode(&signature)
                    ),
                )
                .unwrap();
            };
            install(&body);
            if enabled {
                drop(WalletServer::new(profile.clone()).unwrap());
            }
            let nonce = protections_enablement_entry_ref(&profile.policy_window_state_key_id);
            if enabled {
                keyring_core::Entry::new(&nonce.service, &nonce.account)
                    .unwrap()
                    .set_password("installation-nonce")
                    .unwrap();
            }
            let endpoint = counter
                .as_ref()
                .map(|counter| counter.https_uri())
                .or_else(|| rpc.as_ref().map(wiremock::MockServer::uri));
            let server = if let Some(endpoint) = endpoint {
                WalletServer::new_with_selection_and_routes_for_test(
                    profile.clone(),
                    ProfileNameSource::Flag,
                    &profiles,
                    &[
                        ("rpc.example.invalid", &endpoint),
                        ("oracle.example.invalid", &endpoint),
                    ],
                )
            } else {
                WalletServer::new_with_selection(
                    profile.clone(),
                    ProfileNameSource::Flag,
                    &profiles,
                )
            };
            if enabled
                && !identity_written
                && (!mainnet || stellar_agent_core::build_info::MAINNET_WRITE)
            {
                let error = server
                    .err()
                    .expect("a write context requires signer identity");
                assert!(error.to_string().contains("signer"), "{error}");
                continue;
            }
            let mut server = server.unwrap();
            assert!(server.verified_policy.is_some());
            assert_eq!(
                server
                    .selection
                    .as_ref()
                    .map(|selection| selection.name.as_str()),
                Some("operator")
            );
            assert_eq!(
                server.enablement.as_ref().map(|record| record.profile()),
                enabled.then_some("operator")
            );
            assert_eq!(
                server.write_context.is_some(),
                enabled && (!mainnet || stellar_agent_core::build_info::MAINNET_WRITE)
            );
            if !mainnet && enabled {
                let standard = stellar_agent_core::profile::ProtectionRequirements::derive(
                    profile.chain_id,
                    None,
                )
                .unwrap();
                assert!(server.settlement_allowed_for(standard).unwrap());
                assert!(
                    server
                        .settlement_allowed_for(profile.protection_requirements())
                        .unwrap()
                );
                let sep10 = Sep10Double::start().await;
                sep10.control.testnet.store(true, Ordering::SeqCst);
                sep10.install(&mut server);
                use crate::tools::mainnet_entry_refusal_tests::{call_direct, startup_write_cases};
                if !count_rpc {
                    let rpc = wiremock::MockServer::start().await;
                    wiremock::Mock::given(wiremock::matchers::method("POST"))
                        .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                            serde_json::json!({
                                "passphrase": profile.network_passphrase, "protocolVersion": 30
                            }),
                        ))
                        .expect(1)
                        .mount(&rpc)
                        .await;
                    let routed = WalletServer::new_with_selection_and_routes_for_test(
                        profile.clone(),
                        ProfileNameSource::Flag,
                        &profiles,
                        &[
                            ("rpc.example.invalid", &rpc.uri()),
                            ("oracle.example.invalid", &rpc.uri()),
                        ],
                    )
                    .unwrap();
                    let (_, mut pay) = startup_write_cases(chain)
                        .into_iter()
                        .find(|(name, _)| *name == "stellar_pay")
                        .unwrap();
                    pay["business_id"] = "protected-prepare".into();
                    pay["fee"] = "invalid".into();
                    let result = routed
                        .call_stellar_pay(serde_json::from_value(pay).unwrap())
                        .await;
                    assert!(
                        matches!(&result, Err(error) if error.message.starts_with("invalid fee:")),
                        "protected preparation binds the fee before account reads: {result:?}"
                    );
                }
                Arc::make_mut(&mut server.profile)
                    .mcp_signer_default
                    .account
                    .clear();
                let guard = server.write_evidence().unwrap();
                server.compare_startup(&guard).unwrap();
                server.protected_enrolled_signer(&guard).unwrap();
                assert!(server.secondary_override(Some(&profile.rpc_url)).is_err());
                for (installation, sequence) in [("changed", 7), ("installation-nonce", 8)] {
                    keyring_core::Entry::new(&nonce.service, &nonce.account)
                        .unwrap()
                        .set_password(installation)
                        .unwrap();
                    install(&body.replace("sequence = 7", &format!("sequence = {sequence}")));
                    for (tool, args) in startup_write_cases(chain) {
                        if matches!(
                            tool,
                            "stellar_pay"
                                | "stellar_pay_commit"
                                | "stellar_claim"
                                | "stellar_claim_commit"
                                | "stellar_trustline"
                                | "stellar_trustline_commit"
                                | "stellar_create_account"
                                | "stellar_create_account_commit"
                                | "stellar_toolset_invoke"
                                | "stellar_x402_create_payment"
                                | "stellar_x402_authenticated_payment"
                        ) {
                            let refusal = call_direct(&server, tool, args).await;
                            let (code, message, _) =
                                crate::tools::common::assert_business_envelope(&refusal);
                            assert_eq!(code, "network.protected_write_refused", "{tool}");
                            assert_eq!(
                                message, "enablement or policy changed, restart the server",
                                "{tool}"
                            );
                        }
                    }
                }
                install(&body);
                if rpc.is_some() {
                    let coord = &profile.mcp_signer_default;
                    keyring_core::Entry::new(&coord.service, &coord.account)
                        .unwrap()
                        .set_password(
                            &stellar_strkey::ed25519::PrivateKey(signer.to_bytes())
                                .as_unredacted()
                                .to_string(),
                        )
                        .unwrap();
                    for key in [
                        &profile.policy_window_state_key_id,
                        &profile.audit_log_hash_chain_key_id,
                        &profile.attestation_key_id,
                        &profile.mcp_nonce_key_alias,
                    ] {
                        stellar_agent_network::keyring::rotate_keyring_secret_32(
                            &key.service,
                            &key.account,
                        )
                        .unwrap();
                    }
                }
                let authorized = || {
                    use stellar_agent_core::audit_log::{
                        EventKind, test_helpers::verified_audit_entries_from_path,
                    };
                    verified_audit_entries_from_path(&profile.audit_log_path)
                        .iter()
                        .filter(|row| {
                            matches!(
                                row.event_kind,
                                EventKind::X402PaymentAuthorized {
                                    policy_sequence: Some(7),
                                    ..
                                }
                            )
                        })
                        .count()
                };
                let minted = |domain: &str| -> Vec<Value> {
                    let store = server.window_store.path();
                    let Some(state) = crate::tools::common::tests::window_state(store) else {
                        return Vec::new();
                    };
                    let mut records = state["authorizations"].as_array().unwrap().clone();
                    records.retain(|record| record["domain"] == domain);
                    records
                };
                let used = |domain: &str| {
                    let records = minted(domain);
                    records
                        .iter()
                        .filter(|record| record["state"] == "used")
                        .count()
                };
                let assert_paid = |paid: &Value, authenticated: bool| {
                    assert!(paid["data"]["paymentSignature"].is_string(), "{paid}");
                    if authenticated {
                        let token = sep10.control.tokens.lock().unwrap().last().cloned();
                        assert_eq!(
                            paid["data"]["authorization"],
                            format!("Bearer {}", token.unwrap())
                        );
                        assert_eq!(paid["data"]["home_domain"], HOME);
                        assert_eq!(paid["data"]["payto_anchored"], "unknown");
                        assert_eq!(
                            minted("soroban").last().unwrap()["parent"],
                            minted("message").last().unwrap()["id"],
                            "the payment names its sign-in"
                        );
                    } else {
                        assert!(paid["data"].get("authorization").is_none(), "{paid}");
                    }
                };
                let mut earlier = 0;
                for (rpc, tool) in rpc
                    .iter()
                    .flat_map(|rpc| X402_TOOLS.map(|tool| (rpc, tool)))
                {
                    use crate::tools::x402_create_payment::approval_tests::{mount_rpc, value};
                    let authenticated = tool == "stellar_x402_authenticated_payment";
                    rpc.reset().await;
                    let simulations = mount_rpc(rpc, &account).await;
                    let (_, mut args) = startup_write_cases(chain)
                        .into_iter()
                        .find(|(name, _)| *name == tool)
                        .unwrap();
                    args["business_id"] = tool.into();
                    if authenticated {
                        args["home_domain"] = HOME.into();
                    }
                    let mut terms: Value =
                        serde_json::from_str(args["payment_required"].as_str().unwrap()).unwrap();
                    terms["amount"] = "10".into();
                    terms["asset"] = stellar_agent_core::asset_id::CanonicalAsset::Native
                        .sac_contract_id(&profile.network_passphrase)
                        .unwrap()
                        .into();
                    terms["payTo"] =
                        "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".into();
                    args["payment_required"] = terms.to_string().into();
                    for missing in [true, false] {
                        let mut invalid = server.clone();
                        let reason = if missing {
                            invalid.write_context = None;
                            "protected writes require the enabled profile context"
                        } else {
                            invalid.context.chain_id =
                                stellar_agent_core::profile::caip2::Caip2::Mainnet;
                            "protected writes require matching policy and profile"
                        };
                        let refusal = value(&call_direct(&invalid, tool, args.clone()).await);
                        assert_eq!(refusal["error"]["code"], "network.protected_write_refused");
                        assert_eq!(
                            refusal["error"]["message"],
                            format!("network.protected_write_refused: {reason}")
                        );
                    }
                    assert!(rpc.received_requests().await.unwrap().is_empty());
                    let mut incomplete = args.clone();
                    incomplete["business_id"] = Value::Null;
                    let missing = value(&call_direct(&server, tool, incomplete).await);
                    assert_eq!(missing["error"]["code"], "validation.business_id_required");
                    if authenticated {
                        // A failed sign-in authorizes, simulates and records no payment.
                        // The challenge for another account (n = 0) is refused before the
                        // mint; every later case uses one message authorization.
                        let intents = minted("soroban").len();
                        let control = &sep10.control;
                        *control.other_account.lock().unwrap() = Some([0x77; 32]);
                        for (n, code) in [
                            "identity.sep10_auth_failed",
                            "identity.sep10_auth_failed",
                            "identity.sep10_auth_failed",
                            "identity.sep10_auth_failed",
                            "network.protected_write_refused",
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            control.post_fails.store(n == 1, Ordering::SeqCst);
                            control.other_sub.store(n == 2, Ordering::SeqCst);
                            control.expired_token.store(n == 3, Ordering::SeqCst);
                            if n == 4 {
                                // The enablement changes while the sign-in runs.
                                let nonce = nonce.clone();
                                *control.on_post.lock().unwrap() = Some(Box::new(move || {
                                    keyring_core::Entry::new(&nonce.service, &nonce.account)
                                        .unwrap()
                                        .set_password("changed")
                                        .unwrap();
                                }));
                            }
                            let mut failing = args.clone();
                            failing["business_id"] = format!("failed-sign-in-{n}").into();
                            let failed = value(&call_direct(&server, tool, failing).await);
                            assert_eq!(failed["error"]["code"], code, "{n}: {failed}");
                            if n == 0 {
                                assert!(
                                    failed["error"]["message"]
                                        .as_str()
                                        .unwrap()
                                        .contains("it is for another account than requested"),
                                    "{failed}"
                                );
                                assert_eq!(sep10.posts().await, 0);
                                assert!(minted("message").is_empty());
                                *control.other_account.lock().unwrap() = None;
                            }
                            assert!(!failed.to_string().contains("paymentSignature"));
                            assert_eq!(used("message"), n);
                        }
                        keyring_core::Entry::new(&nonce.service, &nonce.account)
                            .unwrap()
                            .set_password("installation-nonce")
                            .unwrap();
                        assert_eq!(minted("soroban").len(), intents);
                        assert_eq!(simulations.load(Ordering::SeqCst), 0);
                        assert_eq!(authorized(), earlier);
                    }
                    let counts = ["message", "soroban", "x402_submit"].map(used);
                    let paid = value(&call_direct(&server, tool, args.clone()).await);
                    assert_paid(&paid, authenticated);
                    assert_eq!(
                        ["message", "soroban", "x402_submit"].map(used),
                        [
                            counts[0] + usize::from(authenticated),
                            counts[1] + 1,
                            counts[2] + 1
                        ]
                    );
                    let requests = sep10.requests().await;
                    let replay = value(&call_direct(&server, tool, args.clone()).await);
                    assert_eq!(
                        sep10.requests().await,
                        requests,
                        "a replay signs in to nothing"
                    );
                    assert_eq!(
                        replay["data"]["operation"]["state"], "payload_released",
                        "{replay}"
                    );
                    assert!(replay["data"].get("paymentSignature").is_none());
                    assert_eq!(authorized(), earlier + 1);
                    terms["amount"] = "11".into();
                    args["payment_required"] = terms.to_string().into();
                    let conflict = value(&call_direct(&server, tool, args.clone()).await);
                    assert_eq!(conflict["error"]["code"], "operation.business_id_conflict");
                    use crate::tools::x402_create_payment::approval_tests::{
                        RECORD_FAILURES, check_record_fault,
                    };
                    use stellar_agent_network::policy_state::{ApprovalState, ApprovalStatus};
                    for (n, fault) in std::iter::once(None)
                        .chain(RECORD_FAILURES.map(Some))
                        .enumerate()
                    {
                        let id = format!("{tool}-{n}");
                        let mut args = args.clone();
                        args["business_id"] = id.clone().into();
                        terms["amount"] = (11 + n).to_string().into();
                        args["payment_required"] = terms.to_string().into();
                        let pending = value(&call_direct(&server, tool, args.clone()).await);
                        let nonce = pending["data"]["approval"]["approval_nonce"].as_str();
                        assert!(nonce.is_some(), "{pending}");
                        let nonce = nonce.unwrap();
                        if fault.is_none() {
                            let retry = value(&call_direct(&server, tool, args.clone()).await);
                            assert_eq!(
                                retry["data"]["approval"]["approval_nonce"], nonce,
                                "{retry}"
                            );
                            assert_eq!(simulations.load(std::sync::atomic::Ordering::SeqCst), 2);
                        }
                        let entry = stellar_agent_core::approval::PendingApprovalStore::open(
                            server.resolve_approval_dir().unwrap().join("operator.toml"),
                        )
                        .unwrap()
                        .get(nonce)
                        .unwrap()
                        .clone();
                        args["approval_nonce"] = nonce.into();
                        crate::tools::common::tests::attest_with(&server, &entry, chain, true);
                        let payment =
                            async { value(&call_direct(&server, tool, args.clone()).await) };
                        if let Some(expected) = fault {
                            check_record_fault(&server, &id, expected, payment).await;
                        } else {
                            let paid = payment.await;
                            assert_paid(&paid, authenticated);
                            // The id belongs to its tool and its home domain.
                            let requests = rpc.received_requests().await.unwrap().len();
                            let sign_ins = sep10.requests().await;
                            for (other, domain) in [
                                (X402_TOOLS[0], None),
                                (X402_TOOLS[1], Some(HOME)),
                                (X402_TOOLS[1], Some("other.example.com")),
                            ] {
                                if (other, domain) == (tool, authenticated.then_some(HOME)) {
                                    continue;
                                }
                                let mut retry = args.clone();
                                let fields = retry.as_object_mut().unwrap();
                                fields.remove("approval_nonce");
                                fields.remove("home_domain");
                                if let Some(domain) = domain {
                                    fields.insert("home_domain".to_owned(), domain.into());
                                }
                                let refused = value(&call_direct(&server, other, retry).await);
                                assert_eq!(
                                    refused["error"]["code"], "operation.business_id_conflict",
                                    "{tool} retried as {other} for {domain:?}: {refused}"
                                );
                            }
                            assert_eq!(rpc.received_requests().await.unwrap().len(), requests);
                            assert_eq!(sep10.requests().await, sign_ins);
                            let replay = value(&call_direct(&server, tool, args).await);
                            assert_eq!(
                                replay["data"]["operation"]["state"], "payload_released",
                                "{replay}"
                            );
                        }
                        assert_eq!(authorized(), earlier + n + 2);
                        assert_eq!(
                            ApprovalStatus::new(&server.window_store, server.security_profile())
                                .find_by_nonce(nonce)
                                .unwrap()
                                .unwrap()
                                .record
                                .state,
                            ApprovalState::Consumed
                        );
                    }
                    earlier = authorized();
                }
                if let Some(rpc) = &rpc {
                    use crate::tools::x402_create_payment::approval_tests::{mount_rpc, value};
                    rpc.reset().await;
                    use stellar_agent_test_support::{
                        EchoIdResponder, KeyedLedgerEntriesResponder, xdr_fixtures,
                    };
                    use wiremock::{Mock, Respond, matchers::body_partial_json};
                    // Leave 160 stroops after reserve, enough for the debit and 100 but not 200.
                    let balance = 2 * stellar_agent_core::BASE_RESERVE_STROOPS + 160;
                    let (key, xdr) = crate::tools::claim::tests::claimable_balance_ledger(
                        [0xcd; 32],
                        &account,
                        stellar_xdr::ClaimPredicate::Unconditional,
                    );
                    let entries = KeyedLedgerEntriesResponder::new()
                        .with_entry(serde_json::json!({"key":xdr_fixtures::account_ledger_key_xdr(&issuer),"xdr":xdr_fixtures::account_entry_xdr_with_balance(&issuer,balance),"lastModifiedLedgerSeq":1}))
                        .with_entry(serde_json::json!({"key":xdr_fixtures::trustline_ledger_key_xdr(&account,"USD",&issuer),"xdr":xdr_fixtures::trustline_entry_xdr(&account,"USD",&issuer,0),"lastModifiedLedgerSeq":1}))
                        .with_entry(serde_json::json!({"key":key,"xdr":xdr,"lastModifiedLedgerSeq":1}))
                        .with_entry(serde_json::json!({
                        "key": xdr_fixtures::account_ledger_key_xdr(&account),
                        "xdr": xdr_fixtures::account_entry_xdr_with_seq(&account, balance, 0, 1),
                        "lastModifiedLedgerSeq": 1
                    }));
                    let ledger_read = || {
                        Mock::given(body_partial_json(
                            serde_json::json!({"method":"getLedgerEntries"}),
                        ))
                    };
                    ledger_read().respond_with(entries.clone()).mount(rpc).await;
                    let mut fees = crate::tools::fee_stats::tests::fee_stats_payload(1000);
                    fees["inclusionFee"]["p99"] = "600".into();
                    Mock::given(body_partial_json(
                        serde_json::json!({"method":"getFeeStats"}),
                    ))
                    .respond_with(EchoIdResponder::new(fees))
                    .mount(rpc)
                    .await;
                    mount_rpc(rpc, &account).await;
                    let args = serde_json::json!({"chain_id":chain, "source":account.as_str(),
                        "destination":"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
                        "amount_in_stroops":"10","asset":"native","fee":"auto:p10","memo_id":7,"business_id":"protected-prepare"});
                    let first = value(&call_direct(&server, "stellar_pay", args.clone()).await);
                    assert_eq!(first["ok"], true, "{first}");
                    let nonce = first["data"]["approval"]["approval_nonce"]
                        .as_str()
                        .unwrap();
                    let mut retry_args = args.clone();
                    retry_args["fee"] = "auto:p99".into();
                    let (warnings, capture) =
                        stellar_agent_test_support::log_capture::WarningCapture::capture(Some(
                            "stellar_agent_network::fees",
                        ));
                    let retry =
                        value(&call_direct(&server, "stellar_pay", retry_args.clone()).await);
                    drop(capture);
                    assert_eq!(warnings.seen().len(), 1, "check the stored fee once");
                    assert_eq!(retry["data"]["simulation"]["fee_stroops"], "100", "{retry}");
                    assert_eq!(
                        retry["data"]["simulation"]["selected_fee_percentile"],
                        "p99"
                    );
                    assert_eq!(
                        retry["data"]["approval"]["approval_nonce"], nonce,
                        "{retry}"
                    );
                    assert_eq!(server.prepared_payments.lock().await.len(), 2);

                    retry_args["fee"] = "500".into();
                    let explicit =
                        value(&call_direct(&server, "stellar_pay", retry_args.clone()).await);
                    let simulation = &explicit["data"]["simulation"];
                    assert_eq!(simulation["fee_stroops"], "100", "{explicit}");
                    assert_eq!(simulation["selected_fee_percentile"], "explicit");
                    let issued = server.prepared_payments.lock().await.len();
                    assert_eq!(issued, 3);

                    retry_args["fee"] = "101".into();
                    let conflict = value(&call_direct(&server, "stellar_pay", retry_args).await);
                    assert_eq!(
                        conflict["error"]["code"], "operation.business_id_conflict",
                        "{conflict}"
                    );
                    use stellar_agent_core::approval::intent::ClassicIntent;
                    use stellar_agent_network::{
                        operation_entry::{
                            Preparation, intent_envelope, operation_refusal, preparation_intent,
                        },
                        policy_state::{BusinessId, LookupOutcome, OperationKind, OperationTool},
                    };
                    let intent_for = |name: &str| {
                        let original = BusinessId::parse(name).unwrap();
                        let Some(LookupOutcome::Resumable(handle)) = server
                            .operation_step(|recorder| {
                                recorder.lookup(&original).map_err(operation_refusal)
                            })
                            .unwrap()
                        else {
                            unreachable!("expected a waiting operation")
                        };
                        preparation_intent(&handle, server.security_profile(), guard.policy)
                            .unwrap()
                            .unwrap()
                    };
                    let envelope = |intent: &ClassicIntent, fee| {
                        intent_envelope(
                            intent,
                            profile.network_passphrase.as_str(),
                            2,
                            fee,
                            stellar_agent_network::clock::now_ms().unwrap() / 1000 + 120,
                        )
                        .unwrap()
                    };
                    let open = |server: &WalletServer,
                                id: &str,
                                (tool, kind),
                                preparation: Preparation,
                                xdr: &str| {
                        server
                            .operation_step(|recorder| {
                                preparation.open(
                                    recorder,
                                    BusinessId::parse(id).unwrap(),
                                    tool,
                                    kind,
                                    xdr,
                                )
                            })
                            .unwrap();
                    };
                    let race =
                        |id: String,
                         action,
                         intent,
                         xdr: String,
                         entries: &KeyedLedgerEntriesResponder| {
                            // Ledger lookup is after the id miss and before this candidate opens.
                            let other = server.clone();
                            let winner = Preparation::Canonical {
                                intent: Box::new(intent),
                                decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
                                rule_ttl_ms: None,
                            };
                            let entries = entries.clone();
                            ledger_read()
                                .respond_with(move |req: &wiremock::Request| {
                                    open(&other, &id, action, winner.clone(), &xdr);
                                    entries.respond(req)
                                })
                                .with_priority(1)
                                .up_to_n_times(1)
                                .expect(1)
                        };
                    let inbox = server.resolve_approval_dir().unwrap().join("operator.toml");
                    let approvals = stellar_agent_network::policy_state::ApprovalStatus::new(
                        &server.window_store,
                        server.security_profile(),
                    );
                    let operations = stellar_agent_network::policy_state::OperationStatus::new(
                        &server.window_store,
                        server.security_profile(),
                    );
                    // The fee of the stored or winning envelope decides policy and cap.
                    let cases = [
                        ("reserve", 200, "policy.deny.minimum_reserve_breached"),
                        ("cap", 501, "fees.percentile_exceeds_cap"),
                        ("race", 501, "fees.percentile_exceeds_cap"),
                        ("balance", 158, "ledger.insufficient_balance"),
                    ];
                    let stored_fee =
                        async |action,
                               tool: &str,
                               mut request: Value,
                               cases: &[(&str, u32, &str)],
                               entries: &KeyedLedgerEntriesResponder| {
                            let prepared = request["business_id"].clone();
                            let intent = intent_for(prepared.as_str().unwrap());
                            let issued = server.prepared_payments.lock().await.len();
                            for &(name, fee, code) in cases {
                                let id = format!("{tool}-{name}");
                                let xdr = envelope(&intent, fee);
                                request["business_id"] = id.clone().into();
                                if name == "race" {
                                    race(id.clone(), action, intent.clone(), xdr, entries)
                                        .mount(rpc)
                                        .await;
                                } else {
                                    open(
                                        &server,
                                        &id,
                                        action,
                                        Preparation::Envelope(*intent.digest().as_bytes()),
                                        &xdr,
                                    );
                                }
                                let pending = std::fs::read(&inbox).unwrap();
                                let durable = approvals.states_by_nonce().unwrap();
                                let business_id = BusinessId::parse(&id).unwrap();
                                let stored = operations.view(&business_id).unwrap();
                                let refused =
                                    value(&call_direct(&server, tool, request.clone()).await);
                                assert_eq!(refused["error"]["code"], code, "{id}: {refused}");
                                if fee > 500 {
                                    assert!(
                                        refused["error"]["message"]
                                            .as_str()
                                            .unwrap()
                                            .contains("envelope")
                                    );
                                }
                                if name == "balance" {
                                    // The need holds the stored bid, not the 100 of the call.
                                    assert_eq!(
                                        refused["error"]["message"],
                                        "insufficient balance: have 1.0000155 XLM, need 1.0000158 XLM"
                                    );
                                }
                                // The race opens its record during the call.
                                if name != "race" {
                                    assert_eq!(
                                        operations.view(&business_id).unwrap(),
                                        stored,
                                        "{id}"
                                    );
                                }
                                assert_eq!(server.prepared_payments.lock().await.len(), issued);
                                assert_eq!(approvals.states_by_nonce().unwrap(), durable, "{id}");
                                assert!(
                                    std::fs::read(&inbox).unwrap() == pending,
                                    "{id}: inbox changed"
                                );
                            }
                            request.as_object_mut().unwrap().remove("fee");
                            let commit = format!("{tool}_commit");
                            request["business_id"] = prepared;
                            let refused = value(&call_direct(&server, &commit, request).await);
                            assert_eq!(
                                refused["error"]["code"], "policy.approval_required",
                                "{commit}: {refused}"
                            );
                        };
                    let pay = (OperationTool::StellarPay, OperationKind::Pay);
                    stored_fee(pay, "stellar_pay", args, &cases[..3], &entries).await;
                    let mut line = serde_json::json!({"chain_id":chain,"from":account.as_str(),
                        "asset":format!("USD:{issuer}"),"limit_stroops":"0","business_id":"protected-line","fee":"auto:p10"});
                    let first =
                        value(&call_direct(&server, "stellar_trustline", line.clone()).await);
                    assert_eq!(first["ok"], true, "{first}");
                    line["fee"] = "auto:p99".into();
                    let retry =
                        value(&call_direct(&server, "stellar_trustline", line.clone()).await);
                    assert_eq!(retry["data"]["simulation"]["fee_stroops"], "100", "{retry}");
                    assert_eq!(
                        retry["data"]["simulation"]["selected_fee_percentile"],
                        "p99"
                    );
                    assert_eq!(retry["data"]["approval"], first["data"]["approval"]);
                    assert_eq!(retry["data"]["envelope_xdr"], first["data"]["envelope_xdr"]);
                    let intent = intent_for("protected-line");
                    let legacy = envelope(&intent, 200);
                    for (id, xdr, record, expected) in [
                        (
                            "line-over-cap",
                            envelope(&intent, 501),
                            Preparation::Canonical {
                                intent: Box::new(intent.clone()),
                                decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
                                rule_ttl_ms: None,
                            },
                            "fees.percentile_exceeds_cap",
                        ),
                        (
                            "legacy-line",
                            legacy.clone(),
                            Preparation::Envelope(*intent.digest().as_bytes()),
                            "policy.deny.minimum_reserve_breached",
                        ),
                    ] {
                        open(
                            &server,
                            id,
                            (OperationTool::StellarTrustline, OperationKind::Trustline),
                            record,
                            &xdr,
                        );
                        line["business_id"] = id.into();
                        line["fee"] = "auto:p10".into();
                        let refused =
                            value(&call_direct(&server, "stellar_trustline", line.clone()).await);
                        assert_eq!(refused["error"]["code"], expected, "{refused}");
                    }
                    for (args, expected) in [
                        (
                            serde_json::json!({"chain_id":chain,"from":account.as_str(),"business_id":"protected-line"}),
                            "policy.approval_required",
                        ),
                        (
                            serde_json::json!({"chain_id":chain,"from":account.as_str(),"business_id":"legacy-line","envelope_xdr":legacy,"nonce":"invalid","expires_at_unix_ms":1}),
                            "policy.deny.minimum_reserve_breached",
                        ),
                    ] {
                        let denied =
                            value(&call_direct(&server, "stellar_trustline_commit", args).await);
                        assert_eq!(denied["error"]["code"], expected, "{denied}");
                    }
                    let hash = "cd".repeat(32);
                    let mut claim = serde_json::json!({
                        "chain_id": chain, "source_account": account.as_str(),
                        "balance_id": hash, "business_id": "protected-claim", "fee": "auto:p10"
                    });
                    let first = value(&call_direct(&server, "stellar_claim", claim.clone()).await);
                    assert_eq!(first["ok"], true, "{first}");
                    let approved = &first["data"]["approval"];
                    assert_eq!(
                        approved["summary"]["simulated_fee_stroops"], "100",
                        "{first}"
                    );
                    claim["fee"] = "auto:p99".into();
                    let retry = value(&call_direct(&server, "stellar_claim", claim.clone()).await);
                    assert_eq!(retry["data"]["approval"], *approved, "{retry}");
                    assert_eq!(retry["data"]["envelope_xdr"], first["data"]["envelope_xdr"]);
                    let intent = intent_for("protected-claim");
                    let xdr = envelope(&intent, 501);
                    race(
                        "claim-race".to_owned(),
                        (OperationTool::StellarClaim, OperationKind::Claim),
                        intent,
                        xdr,
                        &entries,
                    )
                    .mount(rpc)
                    .await;
                    let mut loser = claim.clone();
                    loser["business_id"] = "claim-race".into();
                    loser["fee"] = "auto:p10".into();
                    let refused = value(&call_direct(&server, "stellar_claim", loser).await);
                    assert_eq!(
                        refused["error"]["code"], "fees.percentile_exceeds_cap",
                        "{refused}"
                    );

                    claim["fee"] = "151".into();
                    claim["business_id"] = "claim-explicit".into();
                    let explicit =
                        value(&call_direct(&server, "stellar_claim", claim.clone()).await);
                    assert_eq!(
                        explicit["data"]["approval"]["summary"]["simulated_fee_stroops"], "151",
                        "{explicit}"
                    );
                    claim["business_id"] = "protected-claim".into();
                    // Both commit routes require approval even when the predicate has expired.
                    let (key, xdr) = crate::tools::claim::tests::claimable_balance_ledger(
                        [0xcd; 32],
                        &account,
                        stellar_xdr::ClaimPredicate::BeforeAbsoluteTime(1),
                    );
                    ledger_read()
                        .and(body_partial_json(
                            serde_json::json!({"params":{"keys":[key]}}),
                        ))
                        .respond_with(KeyedLedgerEntriesResponder::new().with_entry(
                            serde_json::json!({"key":key,"xdr":xdr,"lastModifiedLedgerSeq":1}),
                        ))
                        .with_priority(1)
                        .expect(2)
                        .mount(rpc)
                        .await;
                    claim.as_object_mut().unwrap().remove("fee");
                    let canonical =
                        value(&call_direct(&server, "stellar_claim_commit", claim).await);
                    // A legacy record takes the presented route under the same guard.
                    let mut builder = stellar_agent_network::ClassicOpBuilder::new(
                        account.as_str(),
                        1,
                        profile.network_passphrase.as_str(),
                        137,
                    );
                    builder.claim_claimable_balance(&hash).unwrap();
                    builder.with_time_bounds(
                        0,
                        stellar_agent_network::clock::now_ms().unwrap() / 1000 + 120,
                    );
                    let xdr = builder.build().unwrap();
                    let identity = stellar_agent_network::operation_entry::commit_identities(
                        server.security_profile(),
                        guard.policy,
                        OperationKind::Claim,
                        &xdr,
                    )[0];
                    server
                        .operation_step(|recorder| {
                            Preparation::Envelope(identity).open(
                                recorder,
                                BusinessId::parse("legacy-claim").unwrap(),
                                OperationTool::StellarClaim,
                                OperationKind::Claim,
                                &xdr,
                            )
                        })
                        .unwrap();
                    let presented = serde_json::json!({
                        "chain_id": chain, "business_id":"legacy-claim", "envelope_xdr": xdr,
                        "nonce": first["data"]["nonce"], "expires_at_unix_ms": first["data"]["expires_at_unix_ms"]
                    });
                    let legacy =
                        value(&call_direct(&server, "stellar_claim_commit", presented).await);
                    assert_eq!(
                        [&canonical["error"]["code"], &legacy["error"]["code"]],
                        ["policy.approval_required"; 2],
                        "{canonical} {legacy}"
                    );
                    // The store holds 16 waiting operations. End those above.
                    let later = stellar_agent_network::clock::now_ms().unwrap() + 86_400_000;
                    let clock = stellar_agent_network::clock::set_now_ms_for_test(later);
                    server
                        .operation_step(|recorder| {
                            recorder.expire_due(later).map_err(operation_refusal)
                        })
                        .unwrap();
                    drop(clock);
                    // A creation of 1 XLM leaves the same 160 stroops as the payment. Selling
                    // liabilities hold 5 of them, which the balance check subtracts.
                    use stellar_xdr::{
                        AccountEntryExt, AccountEntryExtensionV1, AccountEntryExtensionV1Ext,
                        LedgerEntryData, Liabilities, Limits, ReadXdr as _, WriteXdr as _,
                    };
                    let xdr = xdr_fixtures::account_entry_xdr_with_seq(
                        &account,
                        balance + 10_000_000,
                        0,
                        1,
                    );
                    let Ok(LedgerEntryData::Account(mut source)) =
                        LedgerEntryData::from_xdr_base64(xdr, Limits::none())
                    else {
                        unreachable!("expected an account entry")
                    };
                    source.ext = AccountEntryExt::V1(AccountEntryExtensionV1 {
                        liabilities: Liabilities {
                            buying: 0,
                            selling: 5,
                        },
                        ext: AccountEntryExtensionV1Ext::V0,
                    });
                    let funded = KeyedLedgerEntriesResponder::new().with_entry(serde_json::json!({
                        "key": xdr_fixtures::account_ledger_key_xdr(&account),
                        "xdr": LedgerEntryData::Account(source).to_xdr_base64(Limits::none()).unwrap(),
                        "lastModifiedLedgerSeq": 1
                    }));
                    ledger_read()
                        .respond_with(funded.clone())
                        .with_priority(2)
                        .mount(rpc)
                        .await;
                    let tool = "stellar_create_account";
                    let mut create = serde_json::json!({
                        "chain_id": chain, "source": account.as_str(),
                        "destination":"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
                        "starting_balance": "1 XLM", "business_id": "protected-create", "fee": "auto:p10"
                    });
                    let first = value(&call_direct(&server, tool, create.clone()).await);
                    assert_eq!(first["data"]["simulation"]["fee_stroops"], "100", "{first}");
                    create["fee"] = "auto:p99".into();
                    let retry = value(&call_direct(&server, tool, create.clone()).await);
                    assert_eq!(retry["data"]["envelope_xdr"], first["data"]["envelope_xdr"]);
                    assert_eq!(
                        retry["data"]["approval"], first["data"]["approval"],
                        "{retry}"
                    );
                    assert_eq!(retry["data"]["simulation"]["fee_stroops"], "100", "{retry}");
                    create["fee"] = "auto:p10".into();
                    let action = (
                        OperationTool::StellarCreateAccount,
                        OperationKind::CreateAccount,
                    );
                    stored_fee(action, tool, create, &cases[1..], &funded).await;
                }
                let mut overlay = profile.clone();
                overlay.secondary_rpc_url = Some("https://override.example.invalid".into());
                assert!(
                    WalletServer::new_with_selection(overlay, ProfileNameSource::Flag, &profiles)
                        .is_err()
                );
                install(&body.replace("sequence = 7", "sequence = 8"));
                let next = WalletServer::new_with_selection(
                    profile.clone(),
                    ProfileNameSource::Flag,
                    &profiles,
                )
                .unwrap();
                let mut mixed = next.write_evidence().unwrap();
                mixed.policy = guard.policy;
                assert!(server.compare_startup(&mixed).is_err());
                mixed.policy = next.verified_policy.as_deref().unwrap();
                mixed.enablement = guard.enablement;
                assert!(server.compare_startup(&mixed).is_err());
            }
            if server.write_context.is_none() {
                reads.store(0, std::sync::atomic::Ordering::SeqCst);
                assert!(!server.settlement_allowed().unwrap());
                assert_target_settlement(&server, true);
                assert!(server.current_protected_policy().is_none());
                assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
            }
            use rmcp::ServiceExt as _;
            use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
            let (client_io, server_io) = tokio::io::duplex(1 << 20);
            let task = tokio::spawn(async move {
                server
                    .serve(tokio::io::split(server_io))
                    .await
                    .unwrap()
                    .waiting()
                    .await
                    .unwrap();
            });
            let (read, mut write) = tokio::io::split(client_io);
            let mut lines = BufReader::new(read).lines();
            async fn request(
                write: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
                lines: &mut tokio::io::Lines<
                    BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
                >,
                id: u64,
                method: &str,
                params: Value,
            ) -> Value {
                let mut bytes = serde_json::to_vec(&serde_json::json!({
                    "jsonrpc": "2.0", "id": id, "method": method, "params": params
                }))
                .unwrap();
                bytes.push(b'\n');
                write.write_all(&bytes).await.unwrap();
                loop {
                    let line =
                        tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
                            .await
                            .unwrap()
                            .unwrap()
                            .unwrap();
                    let value: Value = serde_json::from_str(&line).unwrap();
                    if value["id"] == id {
                        return value;
                    }
                }
            }
            let initialized = request(
                &mut write,
                &mut lines,
                1,
                "initialize",
                serde_json::json!({
                    "protocolVersion": "2024-11-05", "capabilities": {},
                    "clientInfo": {"name": "startup-regression", "version": "0"}
                }),
            )
            .await;
            assert!(initialized.get("result").is_some(), "{initialized}");
            write
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
                .await
                .unwrap();
            let read = request(
                &mut write,
                &mut lines,
                2,
                "tools/call",
                serde_json::json!({
                    "name": "stellar_sep43_get_network", "arguments": {"chain_id": chain}
                }),
            )
            .await;
            assert_eq!(read["result"]["isError"], false, "{read}");
            let value: Value =
                serde_json::from_str(read["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(
                value["data"]["network"],
                if mainnet { "PUBLIC" } else { "TESTNET" }
            );
            assert_eq!(
                value["data"]["networkPassphrase"],
                profile.network_passphrase
            );
            if mainnet && !stellar_agent_core::build_info::MAINNET_WRITE {
                reads.store(0, std::sync::atomic::Ordering::SeqCst);
                let state = fixture_state(home.path());
                let connections = counter.as_ref().map(|counter| counter.accepted().unwrap());
                for (index, (name, arguments)) in
                    crate::tools::mainnet_entry_refusal_tests::startup_write_cases(chain)
                        .into_iter()
                        .enumerate()
                {
                    let response = request(
                        &mut write,
                        &mut lines,
                        index as u64 + 3,
                        "tools/call",
                        serde_json::json!({
                            "name": name, "arguments": arguments
                        }),
                    )
                    .await;
                    let value: Value = serde_json::from_str(
                        response["result"]["content"][0]["text"].as_str().unwrap(),
                    )
                    .unwrap();
                    assert_eq!(
                        value["error"]["code"], "network.mainnet_write_forbidden",
                        "{name}: {value}"
                    );
                    assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0, "{name}");
                    assert_eq!(
                        fixture_state(home.path()),
                        state,
                        "{name}: persisted state changed"
                    );
                    assert_eq!(
                        counter.as_ref().map(|counter| counter.accepted().unwrap()),
                        connections,
                        "{name}"
                    );
                }
            }
            drop(write);
            drop(lines);
            task.await.unwrap();
        }
    }

    #[test]
    fn the_halt_selector_uses_the_routed_action_as_sent() {
        let arguments = |action: Value| {
            let Value::Object(map) = serde_json::json!({ "toolset": "t", "action": action }) else {
                unreachable!()
            };
            map
        };
        for action in [
            "stellar_balances",
            "\x1b[0mstellar_balances",
            "stellar_balances\x1b[0m",
            "\x1b]0;t\x07stellar_pay_commit",
            "STELLAR_BALANCES",
        ] {
            let selected = halt_checked_tool_name(
                ROUTED_HALT_CHECK_TOOL,
                Some(&arguments(Value::String(action.to_owned()))),
            );
            assert_eq!(selected, action);
        }
        assert_eq!(
            halt_checked_tool_name(ROUTED_HALT_CHECK_TOOL, Some(&arguments(Value::Null))),
            ROUTED_HALT_CHECK_TOOL
        );
        assert_eq!(
            halt_checked_tool_name("stellar_pay_commit", Some(&arguments(Value::from("x")))),
            "stellar_pay_commit"
        );
        assert!(halt_check_applies(None), "an unknown name is halted");
        for read_only_hint in [false, true] {
            for value_kind in [ToolValueKind::ReadOnly, ToolValueKind::MovesValue] {
                let descriptor = ToolDescriptor::from_registration(
                    &stellar_agent_core::policy::McpToolRegistration {
                        name: "selector-control",
                        destructive_hint: false,
                        read_only_hint,
                        chain_id_required: false,
                        value_kind,
                    },
                );
                assert_eq!(
                    halt_check_applies(Some(&descriptor)),
                    !(read_only_hint && value_kind == ToolValueKind::ReadOnly),
                    "both descriptor axes must permit the bypass: {descriptor:?}"
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "mainnet-write")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn a_mainnet_server_with_an_unbound_signer_does_not_start() {
        let f = crate::tools::common::tests::mainnet::Fixture::new(|raw| raw);
        let profile = (*f.server.profile).clone();
        let identity = stellar_agent_core::profile::schema::signer_identity_entry_ref(
            &profile.mcp_signer_default,
        );
        let raw = format!(
            r#"{{"v":1,"public_key":"{}","role":"agent"}}"#,
            profile.mcp_signer_default.account
        );
        stellar_agent_network::keyring::write_keyring_string(&identity, &raw).unwrap();
        let error = WalletServer::new_with_selection(
            profile,
            stellar_agent_core::profile::name::ProfileNameSource::Flag,
            &stellar_agent_core::profile::schema::default_profile_dir().unwrap(),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("unbound"), "{error}");
        assert_eq!(f.seed_reads.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    const ACCOUNT_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

    fn test_profile() -> Profile {
        Profile::builder_testnet(
            "stellar-agent-signer-alice",
            "default",
            "stellar-agent-nonce-alice",
            "default",
        )
        .with_profile_name("alice")
        .cross_check_threshold_stroops(MINIMUM_FLOOR + 42)
        .build()
    }

    fn test_account_profile() -> Profile {
        Profile::builder_testnet(
            "stellar-agent-signer-alice",
            ACCOUNT_G,
            "stellar-agent-nonce-alice",
            "default",
        )
        .with_profile_name("alice")
        .build()
    }

    /// Server construction reads the keyring and registers the platform
    /// store when none is registered, so the test holds the keyring key and
    /// installs a fresh mock store first.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn server_context_copies_mainnet_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let profile = Profile::builder_mainnet_named(
            "context",
            "https://mainnet.example",
            "s",
            "a",
            "n",
            "a",
        )
        .with_noop_engine()
        .build();
        let server = WalletServer::new(profile).unwrap();
        assert_eq!(server.context.chain_id, server.profile.chain_id);
        assert_eq!(server.context.rpc_url, server.profile.rpc_url);
    }

    /// The server builds the configured oracle for a mainnet profile and none
    /// for a testnet profile with the same oracle configuration.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn settlement_oracle_follows_the_profile_chain() {
        use stellar_agent_core::profile::schema::{PrimaryProviderRecord, ProviderRecord};
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let mainnet = Profile::builder_mainnet_named(
            "oracle-wrapper",
            "https://primary.example",
            "s",
            "a",
            "n",
            "a",
        )
        .primary_provider(PrimaryProviderRecord::new("Primary", "primary.example"))
        .oracle_provider_url(url::Url::parse("https://oracle.example").unwrap())
        .oracle_provider(ProviderRecord::new("Oracle", "oracle.example", true))
        .with_noop_engine()
        .build();
        let mut testnet = mainnet.clone();
        testnet.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;

        let server = WalletServer::new(mainnet).unwrap();
        assert!(server.settlement_oracle().is_some());
        let server = WalletServer::new(testnet).unwrap();
        assert!(server.settlement_oracle().is_none());
    }

    /// The owner key being absent keeps the `OwnerKeyAbsent` contract.
    #[test]
    #[serial_test::serial(keyring)]
    fn fetch_owner_pubkey_reports_absent_on_no_entry() {
        stellar_agent_test_support::keyring_mock::install().ok();
        let err = fetch_owner_pubkey_from_keyring("mcp-owner-absent-test").unwrap_err();
        assert!(
            matches!(err, BuildRegistryError::OwnerKeyAbsent { .. }),
            "absence must map to OwnerKeyAbsent, got {err:?}"
        );
    }

    /// A non-interactive Windows session is surfaced through the classified
    /// `OwnerKeyringReadFailed` variant, not misreported as `OwnerKeyAbsent`.
    #[test]
    #[serial_test::serial(keyring)]
    fn fetch_owner_pubkey_surfaces_interactive_session_required() {
        stellar_agent_test_support::keyring_mock::install().ok();
        let profile_name = "mcp-owner-no-logon-test";
        let coord = KeyringEntryRef::default_owner_key(profile_name);
        stellar_agent_test_support::keyring_mock::inject_no_logon_session(
            &coord.service,
            &coord.account,
        )
        .unwrap();
        let err = fetch_owner_pubkey_from_keyring(profile_name).unwrap_err();
        assert!(
            matches!(
                &err,
                BuildRegistryError::OwnerKeyringReadFailed { code, .. }
                    if *code == "auth.keyring_interactive_session_required"
            ),
            "expected OwnerKeyringReadFailed with the interactive-session code, got {err:?}"
        );
    }

    fn put_owner(profile_name: &str, value: &str) {
        let coord = KeyringEntryRef::default_owner_key(profile_name);
        keyring_core::Entry::new(&coord.service, &coord.account)
            .unwrap()
            .set_password(value)
            .unwrap();
    }

    fn get_owner(profile_name: &str) -> String {
        let coord = KeyringEntryRef::default_owner_key(profile_name);
        keyring_core::Entry::new(&coord.service, &coord.account)
            .unwrap()
            .get_password()
            .unwrap()
    }

    /// Older entries refuse unchanged; G-strkey entries supply their key.
    #[test]
    #[serial_test::serial(keyring)]
    fn fetch_owner_pubkey_refuses_the_older_form() {
        use base64::Engine as _;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let owner = [0x31_u8; 32];
        let older = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(owner);
        put_owner("mcp-owner-older", &older);
        assert!(matches!(
            fetch_owner_pubkey_from_keyring("mcp-owner-older"),
            Err(BuildRegistryError::OwnerKeyOlderForm { .. })
        ));
        assert_eq!(get_owner("mcp-owner-older"), older);
        let strkey = stellar_agent_core::profile::owner_key::encode_owner_public_key(&owner);
        put_owner("mcp-owner-older", &strkey);
        assert_eq!(
            fetch_owner_pubkey_from_keyring("mcp-owner-older").unwrap(),
            owner
        );
        assert_eq!(get_owner("mcp-owner-older"), strkey);
    }

    #[test]
    fn profile_resource_uri_rejects_path_shapes() {
        assert_eq!(
            profile_resource_name_from_uri("mcp-resource://profiles/alice"),
            Some("alice")
        );
        assert!(profile_resource_name_from_uri("mcp-resource://profiles/").is_none());
        assert!(profile_resource_name_from_uri("mcp-resource://profiles/../alice").is_none());
        assert!(profile_resource_name_from_uri("mcp-resource://profiles/a/b").is_none());
        assert!(profile_resource_name_from_uri("mcp-resource://profiles/a\\b").is_none());
    }

    #[test]
    fn profile_resource_for_name_uses_profile_uri() {
        let resource = profile_resource_for_name("alice");
        assert_eq!(resource.uri, "mcp-resource://profiles/alice");
        assert_eq!(resource.name, "Non-secret metadata for profile `alice`");
    }

    #[test]
    #[serial_test::serial]
    fn profile_metadata_json_is_exact_allowlist() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let text = profile_metadata_json(&test_profile(), &HaltState::Running)
            .expect("metadata serializes");
        let value: Value = serde_json::from_str(&text).expect("valid json");
        let object = value.as_object().expect("metadata object");
        let mut keys = object.keys().map(String::as_str).collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "chain_id",
                "cross_check_threshold_stroops",
                "halted",
                "halted_at",
                "mcp_disabled",
                "network_passphrase",
                "rpc_url",
            ]
        );
        assert_eq!(value["chain_id"], "stellar:testnet");
        assert_eq!(value["mcp_disabled"], false);
        assert_eq!(value["halted"], false);
        assert!(value["halted_at"].is_null());
        assert_eq!(value["cross_check_threshold_stroops"], MINIMUM_FLOOR + 42);

        assert!(!text.contains("stellar-agent-signer"));
        assert!(!text.contains("stellar-agent-nonce"));
        assert!(!text.contains("mcp_signer_default"));
        assert!(!text.contains("mcp_nonce_key_alias"));
        assert!(!text.contains("policy_owner_key_id"));
        assert!(!text.contains("audit_log_hash_chain_key_id"));
        assert!(!text.contains("attestation_key_id"));
        assert!(!text.contains("counterparty_cache_key_id"));

        let profile = Profile::builder_testnet("svc", "acct", "nonce", "acct")
            .rpc_url("https://user:SENTINEL-CRED@rpc.example:8443/SENTINEL-PATH?key=SENTINEL-QUERY")
            .build();
        let text =
            profile_metadata_json(&profile, &HaltState::Running).expect("metadata serializes");
        let value: Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(value["rpc_url"], "https://rpc.example:8443");
        assert!(!text.contains("SENTINEL"), "{text}");
    }

    #[test]
    #[serial_test::serial]
    fn profile_metadata_reports_the_halt_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let marker = halt::HaltMarker::new(
            "2026-10-31T12:00:00Z".to_owned(),
            Some("incident".to_owned()),
        )
        .unwrap();
        let text = profile_metadata_json(&test_profile(), &HaltState::Halted(marker))
            .expect("metadata serializes");
        let value: Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(value["halted"], true);
        assert_eq!(value["halted_at"], "2026-10-31T12:00:00Z");
        assert!(
            !text.contains("incident"),
            "the reason is not a resource field: {text}"
        );

        let text = profile_metadata_json(
            &test_profile(),
            &HaltState::Unreadable("is a directory".to_owned()),
        )
        .expect("metadata serializes");
        let value: Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(value["halted"], true);
        assert!(value["halted_at"].is_null());
    }

    #[test]
    #[serial_test::serial]
    fn account_resource_uri_round_trips_g_strkey() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let uri = account_resource_uri(ACCOUNT_G);
        assert_eq!(uri, format!("mcp-resource://accounts/{ACCOUNT_G}"));
        assert_eq!(account_resource_id_from_uri(&uri).unwrap(), ACCOUNT_G);

        let resources = enrolled_account_ids_from_profiles([&test_account_profile()]);
        assert_eq!(resources, [ACCOUNT_G]);
        let resource = account_resource_for_id(ACCOUNT_G);
        assert_eq!(resource.uri, uri);
        assert_eq!(
            resource.name,
            format!("Public account directory entry for `{ACCOUNT_G}`")
        );
    }

    /// An M0 or M17 account resource id is accepted as
    /// given and matches the enrollment of its G base; C, W and secret-key
    /// ids are refused.
    #[test]
    #[serial_test::serial]
    fn muxed_destination_reads() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let key = stellar_strkey::ed25519::PublicKey::from_string(ACCOUNT_G)
            .unwrap()
            .0;
        for id in [0, 17] {
            let muxed = format!(
                "{}",
                stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }
            );
            let uri = account_resource_uri(&muxed);
            assert_eq!(account_resource_id_from_uri(&uri).unwrap(), muxed);
            assert_eq!(account_resource_base(&muxed).as_deref(), Some(ACCOUNT_G));
        }
        assert_eq!(account_resource_base(ACCOUNT_G).as_deref(), Some(ACCOUNT_G));
        for refused in [
            format!("{}", stellar_strkey::Contract(key)),
            format!(
                "{}",
                stellar_strkey::MuxedContract {
                    contract_id: key,
                    id: 17
                }
            ),
            stellar_strkey::ed25519::PrivateKey(key)
                .as_unredacted()
                .to_string()
                .as_str()
                .to_owned(),
        ] {
            let err = account_resource_id_from_uri(&account_resource_uri(&refused)).unwrap_err();
            assert_eq!(err.message, "invalid_account_resource_id");
        }
        // Enrollment stays a plain G signing account.
        assert_eq!(
            enrolled_account_ids_from_profiles([&test_account_profile()]),
            [ACCOUNT_G]
        );
    }

    #[test]
    fn account_resource_uri_rejects_invalid_g_strkey() {
        let err =
            account_resource_id_from_uri("mcp-resource://accounts/not-a-g-strkey").unwrap_err();
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(err.message, "invalid_account_resource_id");

        assert!(
            account_resource_id_from_uri("mcp-resource://accounts/").is_err(),
            "empty account resource must be rejected"
        );
        assert!(
            account_resource_id_from_uri("mcp-resource://accounts/../alice").is_err(),
            "path-like account resource must be rejected"
        );
    }

    #[test]
    #[serial_test::serial]
    fn account_directory_json_is_exact_allowlist() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = test_account_profile();
        let text = account_directory_json(ACCOUNT_G, &profile).expect("account json serializes");
        let value: Value = serde_json::from_str(&text).expect("valid json");
        let object = value.as_object().expect("account metadata object");
        let mut keys = object.keys().map(String::as_str).collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(keys, ["account_id", "chain_id", "network_passphrase"]);
        assert_eq!(value["account_id"], ACCOUNT_G);
        assert_eq!(value["chain_id"], "stellar:testnet");

        assert!(!text.contains("stellar-agent-signer"));
        assert!(!text.contains("stellar-agent-nonce"));
        assert!(!text.contains("mcp_signer_default"));
        assert!(!text.contains("mcp_nonce_key_alias"));
        assert!(!text.contains("policy_owner_key_id"));
        assert!(!text.contains("audit_log_hash_chain_key_id"));
        assert!(!text.contains("attestation_key_id"));
        assert!(!text.contains("counterparty_cache_key_id"));
    }

    /// A V1 profile whose owner-key service lacks the owner prefix refuses
    /// server construction by the field and the expected prefix, without the
    /// service text.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn owner_service_marker_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};

        stellar_agent_test_support::keyring_mock::install().ok();
        let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct").build();
        profile.policy.engine = PolicyEngineKind::V1;
        profile.policy_owner_key_id = KeyringEntryRef::new(CREDENTIAL_MARKER, "default");
        let error = WalletServer::new(profile)
            .err()
            .expect("a service without the owner prefix must refuse");
        assert_eq!(
            error.to_string(),
            format!(
                "policy engine construction failed at startup: policy_owner_key_id.service does \
                 not start with expected prefix '{OWNER_KEY_SERVICE_PREFIX}'; cannot derive \
                 profile name for policy engine construction"
            )
        );
        assert_no_marker(&error, CREDENTIAL_MARKER);
    }
}
