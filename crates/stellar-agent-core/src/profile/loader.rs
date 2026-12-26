//! figment-backed profile loader.
//!
//! The profile file is the record the operator audits, and a profile's trust
//! roots come from that file only. An overlay may set a fixed allowlist of
//! operational fields. `submit_timeout_seconds` is overlayable on every chain.
//! The endpoint, signer, fee, threshold, and scan-bound fields are overlayable
//! on a testnet profile with standard protections only. `mcp_disabled` accepts
//! only `true`. Naming any other profile key, `chain_id`, `protections`, and
//! aliases included, is refused even with an equal value, because an overlay
//! can hide a later edit to that record.
//!
//! Loads the permitted fields from three sources in priority order:
//!
//! 1. **Programmatic overlay**: key/value pairs a library caller passes to
//!    [`load_with_overlay`] (highest priority).
//! 2. **Environment variables**: `STELLAR_AGENT_<FIELD>` prefixed variables.
//! 3. **TOML file**: `<profile_dir>/<name>.toml` (lowest priority).
//!
//! # Path resolution
//!
//! Production builds resolve `<profile_dir>` as `<data_root>/profiles`
//! through [`crate::profile::schema::canonical_data_root`]:
//!
//! | Platform | Path |
//! |----------|------|
//! | Linux    | `$XDG_DATA_HOME/stellar-agent/profiles/<name>.toml` (default `~/.local/share/stellar-agent/profiles/<name>.toml`) |
//! | macOS    | `~/Library/Application Support/Soneso.stellar-agent/profiles/<name>.toml` |
//! | Windows  | `%LOCALAPPDATA%\Soneso\stellar-agent\data\profiles\<name>.toml` |
//!
//! Under `cfg(test)` or the `test-helpers` feature,
//! [`crate::profile::schema::canonical_data_root`] requires a marked
//! `STELLAR_AGENT_HOME` directory instead of consulting platform paths.
//!
//! # Name safety
//!
//! The profile name becomes a path component, so every read and write entry
//! point validates it with
//! [`crate::profile::name::validate_path_component_ascii_safe`] **before** the
//! join, refusing with [`ProfileLoadError::InvalidName`] or
//! [`ProfileSaveError::InvalidName`]. The guard sits at the join rather than at
//! each caller so that a caller which does not validate still cannot address a
//! file outside the profile directory.
//!
//! # Version enforcement
//!
//! Before reading any overlay, the loader checks `version`, `chain_id`, and
//! `protections` from the file alone. Any `version` other than `2` or `3`
//! returns [`ProfileLoadError::VersionUnsupported`]. A profile at version `1`
//! must first be migrated via `stellar-agent profile migrate <name>`. A
//! protected testnet profile requires `version = 3`; standard testnet and
//! mainnet profiles require `version = 2`. A mismatch returns
//! [`ProfileLoadError::ProtectionsVersionMismatch`]. A wallet binary that knows
//! only version `2` refuses a version `3` file.
//!
//! # Loader dependency choice
//!
//! `figment` is used instead of the `config` crate because its source-merging
//! API is more idiomatic for the three-layer model used here.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use figment::{
    Figment, Provider,
    providers::{Env, Format, Serialized, Toml},
};

use super::name::{shell_word, validate_path_component_ascii_safe};
use super::protections::{
    PROTECTED_SCHEMA_VERSION, ProtectionRequirements, ProtectionSetting, STANDARD_SCHEMA_VERSION,
};
use super::schema::{
    KeyringEntryRef, MAX_SERVED_PAGE_DISPLAY_NAME_CHARS, PrimaryProviderRecord, Profile,
    ProviderAttestationError, ProviderAttestationRejection, ProviderRecord, ProviderRole,
    Providers, RpcCredentialPlacement, SIGNER_PLACEHOLDER_ACCOUNT, WALLET_KEY_REFERENCE_FIELDS,
    check_provider_credential, check_provider_operator_distinct,
    check_provider_record_independence, check_provider_record_operator_and_host,
    check_rpc_credential_endpoint, check_rpc_credential_entry, check_rpc_credential_placement,
    default_audit_log_path_for, profile_state_path, rpc_credential_entry_is_reserved,
};
pub use super::schema::{default_approval_dir, default_policy_dir, default_profile_dir};
use crate::audit_log::outbox::{sync_file, sync_parent_dir};
use crate::error::PROFILE_BUSY_REASON;
use crate::file_lock::{FileIdentity, HeldFileLock};
use crate::policy::state_lock::with_retry;
use crate::profile::caip2::Caip2;
use crate::regular_file::{FileAccess, FinalLink, open_regular_file, read_regular_file};
use crate::{asset_id::CanonicalAsset, cross_check::CrossCheckThresholds};

/// A safe reference to the part of `[cross_check_thresholds]` a refusal
/// names, without any rejected input.
///
/// An entry is named by its position, never by its key: a key the loader
/// refuses, and a key whose entry the loader refuses, are both refused input.
#[derive(Debug, Clone)]
pub enum Entry {
    /// The field itself, when its value is not a table.
    Field,
    /// One-based position in lexicographic key order.
    Position(usize),
}

impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Field => f.write_str("the field"),
            Self::Position(n) => write!(f, "entry {n} in key order"),
        }
    }
}

/// Mirror of `stellar_agent_smart_account::managers::rules::UPPER_BOUND_MAX_SCAN_ID`.
///
/// Upper bound on `smart_account_max_context_rule_scan_id`, enforced when
/// loading a profile. The canonical constant lives in
/// `stellar-agent-smart-account`; this mirror avoids a crate-dependency cycle
/// because that crate depends on `stellar-agent-core`.
///
/// **Drift-protection:** an integration test in
/// `crates/stellar-agent-smart-account/tests/smart_account/upper_bound_max_scan_id_parity_test.rs`
/// asserts `MIRRORED_UPPER_BOUND_MAX_SCAN_ID == UPPER_BOUND_MAX_SCAN_ID`
/// across crate boundaries: if either side changes, the parity test fails.
pub const MIRRORED_UPPER_BOUND_MAX_SCAN_ID: u32 = 10_000;

/// Mirror of
/// `stellar_agent_smart_account::managers::rules::UPPER_BOUND_HORIZON_LEDGERS`.
///
/// Upper bound on `session_rule_max_horizon_ledgers`, enforced when loading a
/// profile. The canonical constant lives in `stellar-agent-smart-account`;
/// this mirror avoids a crate-dependency cycle because that crate depends on
/// `stellar-agent-core`.
///
/// **Drift-protection:** the integration test
/// `crates/stellar-agent-smart-account/tests/smart_account/horizon_bound_parity_test.rs`
/// asserts `MIRRORED_UPPER_BOUND_HORIZON_LEDGERS == UPPER_BOUND_HORIZON_LEDGERS`
/// across crate boundaries.
pub const MIRRORED_UPPER_BOUND_HORIZON_LEDGERS: u32 = 10_000;

/// Default maximum number of inner operations in a single multicall bundle:
/// the policy engine's hard floor,
/// [`DEFAULT_INNER_INVOCATION_COUNT_CAP`](crate::policy::v1::criteria::inner_invocation_count_cap::DEFAULT_INNER_INVOCATION_COUNT_CAP).
///
/// `stellar_agent_smart_account::multicall::MULTICALL_BUNDLE_CAP` is this
/// value and enforces it at bundle build time; the profile loader does not
/// read it.
pub const MIRRORED_MULTICALL_BUNDLE_CAP: u32 =
    crate::policy::v1::criteria::inner_invocation_count_cap::DEFAULT_INNER_INVOCATION_COUNT_CAP;

/// Absolute ceiling on multicall bundle size: the OZ
/// `MAX_SIGNERS × MAX_POLICIES = 75` storage-entry upper bound.
///
/// `stellar_agent_smart_account::multicall::UPPER_BOUND_MULTICALL_BUNDLE_CAP`
/// is this value and enforces it; the profile loader does not read it.
pub const MIRRORED_UPPER_BOUND_MULTICALL_BUNDLE_CAP: u32 = 75;

// ─────────────────────────────────────────────────────────────────────────────
// MulticallRegistryHook
// ─────────────────────────────────────────────────────────────────────────────

/// Trait-object hook for checking whether a multicall router is registered for
/// a given network passphrase.
///
/// This trait exists to avoid a crate-dependency cycle:
/// `stellar-agent-smart-account` depends on `stellar-agent-core`; making the
/// profile loader directly depend on `stellar-agent-smart-account::multicall`
/// would create a cycle.  Instead, the smart-account crate implements this
/// opaque presence-check trait on `MulticallRegistry` (or a thin wrapper) and
/// the caller wires the two together at the application layer.
///
/// The method returns `Some(())` if a registry entry exists for the given
/// network passphrase, `None` otherwise.  No entry data is returned: only
/// presence.  This is the minimum surface needed for the profile-load guard.
///
/// # Wiring path
///
/// ```text
/// stellar-agent-smart-account::multicall::MulticallRegistry
///   └─ impl MulticallRegistryHook → load_from_path(name, path, Some(&registry))
///         └─ ProfileLoadError::MulticallRequiresSecondaryRpc when:
///              hook.lookup(profile.network_passphrase).is_some()
///              && profile.secondary_rpc_url.is_none()
/// ```
///
/// CLI callers that know they don't use multicall pass `None`.
pub trait MulticallRegistryHook: Send + Sync {
    /// Returns `Some(())` if a multicall router entry exists for
    /// `network_passphrase`, `None` otherwise.
    ///
    /// Intentionally opaque: no entry data is leaked through this interface.
    fn lookup(&self, network_passphrase: &str) -> Option<()>;
}

/// The environment-variable prefix used to override profile fields.
///
/// On a testnet profile with standard protections,
/// `STELLAR_AGENT_RPC_URL=https://...` overrides `rpc_url`.
/// [`OVERLAY_CLASSES`] lists the keys an overlay may set and under which
/// protection requirements. `chain_id` and `protections` are always refused.
/// A variable whose suffix names no profile key, such as `STELLAR_AGENT_HOME`,
/// is not an overlay and is ignored.
const ENV_PREFIX: &str = "STELLAR_AGENT_";

/// The environment-variable prefix of profile overrides, `STELLAR_AGENT_`,
/// for tests that keep such variables out of a child process.
///
/// Compiled only with the `test-helpers` feature.
#[cfg(feature = "test-helpers")]
#[must_use]
pub const fn env_prefix() -> &'static str {
    ENV_PREFIX
}

/// How an environment or programmatic overlay may set one profile key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverlayClass {
    /// Any value, on every chain.
    EveryChain,
    /// Any value on a testnet profile with standard protections; refused on
    /// protected testnet profiles and on mainnet.
    TestnetOnly,
    /// Only the boolean `true`, on every chain, so an overlay can tighten the
    /// profile and never loosen it.
    TightenOnly,
    /// Refused on every chain. The value comes from the profile file only.
    Never,
}

/// Every serde key `PartialProfile` accepts, field names and aliases alike,
/// with its overlay class.
///
/// The loader checks overlay keys in this table's order, so the key a refusal
/// names is deterministic. A key absent from this table is not a profile key,
/// and an overlay naming it is ignored.
const OVERLAY_CLASSES: &[(&str, OverlayClass)] = &[
    ("version", OverlayClass::Never),
    ("rpc_url", OverlayClass::TestnetOnly),
    ("mcp_signer_default", OverlayClass::TestnetOnly),
    ("mcp_nonce_key_alias", OverlayClass::Never),
    ("cross_check_threshold_stroops", OverlayClass::TestnetOnly),
    ("cross_check_thresholds", OverlayClass::TestnetOnly),
    ("usd_threshold", OverlayClass::TestnetOnly),
    ("classic_fee_per_op_stroops", OverlayClass::TestnetOnly),
    ("classic_max_fee_per_op_stroops", OverlayClass::TestnetOnly),
    ("submit_timeout_seconds", OverlayClass::EveryChain),
    ("audit_log_path", OverlayClass::Never),
    ("mcp_disabled", OverlayClass::TightenOnly),
    ("audit_log_hash_chain_key_id", OverlayClass::Never),
    ("policy_owner_key_id", OverlayClass::Never),
    ("attestation_key_id", OverlayClass::Never),
    ("counterparty_cache_key_id", OverlayClass::Never),
    ("oracle_provider_url", OverlayClass::TestnetOnly),
    ("providers", OverlayClass::Never),
    ("policy", OverlayClass::Never),
    ("wallet", OverlayClass::Never),
    (
        "smart_account_max_context_rule_scan_id",
        OverlayClass::TestnetOnly,
    ),
    (
        "session_rule_max_horizon_ledgers",
        OverlayClass::TestnetOnly,
    ),
    ("secondary_rpc_url", OverlayClass::TestnetOnly),
    ("pool_master_key_id", OverlayClass::Never),
    ("pool_config", OverlayClass::Never),
    ("pool_initialization", OverlayClass::Never),
    ("remote_approval", OverlayClass::Never),
    ("served_pages", OverlayClass::Never),
    ("policy_window_state_key_id", OverlayClass::Never),
];

/// Refuses an overlay that names a key forbidden under `requirements`.
///
/// `chain_id` is checked first and `protections` second, on every chain and
/// for every value, then each row of [`OVERLAY_CLASSES`] in order. A nested
/// key reaches the check through its top-level name, so
/// `wallet.mlock_required` is checked as `wallet`.
fn check_overlay_keys(
    overlay_data: &figment::value::Map<figment::Profile, figment::value::Dict>,
    requirements: ProtectionRequirements,
) -> Result<(), ProfileLoadError> {
    fn named<'a>(
        overlay_data: &'a figment::value::Map<figment::Profile, figment::value::Dict>,
        key: &'a str,
    ) -> impl Iterator<Item = &'a figment::value::Value> + 'a {
        overlay_data.values().filter_map(move |dict| dict.get(key))
    }
    if named(overlay_data, "chain_id").next().is_some() {
        return Err(ProfileLoadError::NonOverlayableField { field: "chain_id" });
    }
    if named(overlay_data, "protections").next().is_some() {
        return Err(ProfileLoadError::NonOverlayableField {
            field: "protections",
        });
    }
    for &(field, class) in OVERLAY_CLASSES {
        let mut values = named(overlay_data, field).peekable();
        if values.peek().is_none() {
            continue;
        }
        match class {
            OverlayClass::EveryChain => {}
            OverlayClass::TestnetOnly => {
                if !requirements.overlay_allowed_testnet_only() {
                    return Err(ProfileLoadError::NonOverlayableField { field });
                }
            }
            OverlayClass::TightenOnly => {
                if !values.all(|value| matches!(value, figment::value::Value::Bool(_, true))) {
                    return Err(ProfileLoadError::OverlayMayOnlyTighten { field });
                }
            }
            OverlayClass::Never => {
                return Err(ProfileLoadError::NonOverlayableField { field });
            }
        }
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Errors
// ─────────────────────────────────────────────────────────────────────────────

/// Errors produced when loading a profile.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileLoadError {
    /// An interrupted deletion blocks loads and synthesis.
    #[error("deletion record {record} blocks this profile; resume with profile delete")]
    DeletionPending {
        /// Validated record basename; no document text.
        record: String,
    },
    /// A cross-check threshold has an invalid identity, value, or duplicate SAC.
    #[error("profile '{name}': [cross_check_thresholds] {entry} {reason}")]
    InvalidCrossCheckThreshold {
        /// Validated profile name.
        name: String,
        /// Safe entry reference.
        entry: Entry,
        /// Fixed explanation containing no rejected input.
        reason: String,
    },
    /// An overlay names a field whose value belongs to the profile file.
    #[error(
        "profile field `{field}` is read from the profile file only; remove it from the environment, the overlay, or the command line"
    )]
    NonOverlayableField {
        /// The non-overlayable field named by the overlay.
        field: &'static str,
    },

    /// An overlay sets a tighten-only field to a value other than `true`.
    ///
    /// Shares the wire code `profile.non_overlayable_field` with
    /// [`ProfileLoadError::NonOverlayableField`].
    #[error(
        "profile field `{field}` may only be set to `true` outside the profile file; set it in the profile file, or remove it from the environment and the overlay"
    )]
    OverlayMayOnlyTighten {
        /// The tighten-only field named by the overlay.
        field: &'static str,
    },

    /// A protected profile was selected without an explicit `--profile` flag.
    #[error(
        "profile `{name}` carries mainnet protections and loads only with `--profile {word}`; {}",
        named_by.selection_description(),
        word = shell_word(name)
    )]
    ProtectedRequiresExplicitProfile {
        /// The selected profile name.
        name: String,
        /// The input that supplied the profile name.
        named_by: crate::profile::ProfileNameSource,
    },

    /// No profile file exists for the requested name. Neither the name nor
    /// the path, which ends in the name, is kept.
    #[error("the requested profile was not found in the wallet configuration")]
    NotFound,

    /// The profile name is not safe to use as a filesystem path component.
    ///
    /// Every entry point that turns a name into `<dir>/<name>.toml` validates
    /// it first, so a traversal attempt (`../../etc/passwd`) or a name carrying
    /// path separators or control characters is refused before any path is
    /// joined and before any file is touched. Callers do not have to remember
    /// to validate: the join sites do it.
    ///
    /// # Fix
    ///
    /// Use a profile name of at most 64 printable-ASCII characters containing
    /// no `/`, `\`, `:`, or `..`.
    #[error("the profile name is not a valid profile name: {reason}")]
    InvalidName {
        /// Why it was rejected.
        reason: &'static str,
    },

    /// The OS-conventional state directory could not be determined.
    #[error("could not determine profile directory: {0}")]
    NoStateDir(#[from] super::schema::StateDirError),

    /// The profiles directory or one of its entries cannot be read, so the
    /// stored profiles cannot be listed. The path is not kept.
    #[error("the profiles directory cannot be read: {kind:?}")]
    ProfilesDirUnreadable {
        /// The kind of the I/O error.
        kind: std::io::ErrorKind,
    },

    /// The profile's `version` field is not supported by this wallet.
    ///
    /// Fail-fast forward-compatibility: a profile written by a newer wallet is
    /// rejected rather than silently applying stale defaults.
    /// The version found in the file is not shown.
    #[error(
        "the profile file has an unsupported version; \
         this wallet supports version {supported}"
    )]
    VersionUnsupported {
        /// The highest version this wallet supports.
        supported: u32,
    },

    /// A mainnet profile file sets `protections = "standard"`.
    #[error(
        "profile '{name}': a mainnet profile always carries mainnet protections; \
         remove `protections = \"standard\"` from the profile file"
    )]
    MainnetRequiresProtections {
        /// The profile name as supplied by the caller.
        name: String,
    },

    /// The profile file's `version` does not match its chain and `protections` setting.
    #[error(
        "profile '{name}': the profile file's `version` must be {required} for its chain and \
         `protections` setting"
    )]
    ProtectionsVersionMismatch {
        /// The profile name as supplied by the caller.
        name: String,
        /// The schema version required for the stored chain and setting.
        required: u32,
    },

    /// A mainnet profile file names no `rpc_url`.
    ///
    /// Mainnet has no default endpoint, so the file must name one.
    ///
    /// # Fix
    ///
    /// Set `rpc_url` in the profile file to the HTTPS endpoint of a trusted
    /// mainnet RPC provider.
    #[error(
        "mainnet profile '{name}' names no RPC endpoint; set `rpc_url` in the profile file, \
         because mainnet has no default endpoint"
    )]
    MainnetRpcUrlRequired {
        /// The profile name as supplied by the caller.
        name: String,
    },

    /// An endpoint field (`rpc_url`, `secondary_rpc_url`, or
    /// `oracle_provider_url`) breaks the endpoint rule of
    /// [`super::schema::check_endpoint_url_for_requirements`].
    ///
    /// The message names the field and the rule, never the URL.
    #[error("profile '{name}': {source}")]
    InvalidEndpointUrl {
        /// The profile name as supplied by the caller.
        name: String,
        /// The field and the check it failed.
        #[source]
        source: super::schema::EndpointUrlError,
    },

    /// A provider attestation is invalid. The source contains no file values.
    #[error("profile '{name}': {source}")]
    InvalidProviderAttestation {
        /// The profile name supplied by the caller.
        name: String,
        /// The field and repair.
        #[source]
        source: ProviderAttestationError,
    },

    /// A v2 or v3 profile omitted the required `[policy]` TOML section.
    ///
    /// Profiles at schema version 2 or 3 must explicitly choose
    /// `engine = "noop"` or `engine = "v1"` so hand-edited files cannot
    /// silently inherit `PolicyEngineKind::V1` and crash later at server
    /// construction.
    #[error("profile at '{path}' is missing required [policy] section")]
    MissingPolicySection {
        /// The profile path that omitted `[policy]`.
        path: PathBuf,
    },

    /// The on-disk `[mcp_signer_default]` reference could not be read
    /// verbatim (I/O, TOML parse, or missing table/keys).
    ///
    /// Produced by [`read_signer_ref_on_disk`], which reads the stored
    /// document without environment or CLI overlays.
    #[error("profile signer reference unreadable: {detail}")]
    SignerRefUnreadable {
        /// Human-readable failure detail (path and cause; no secrets).
        detail: String,
    },

    /// The stored chain, protection identity, or RPC endpoint fields of a
    /// profile file could not be read or validated directly from disk without
    /// environment or CLI overlays.
    #[error("profile chain and endpoint unreadable: {detail}")]
    EnablementViewUnreadable {
        /// Human-readable failure detail (path and cause; no secrets).
        detail: String,
    },

    /// The profile file contains invalid TOML syntax.
    #[error("the profile file is not valid TOML: {position}")]
    TomlSyntax {
        /// The line and column, without source text.
        position: String,
    },

    /// The profile document does not match the schema.
    ///
    /// Schema field names may appear; values never appear. Operator key
    /// segments outside the safe identifier grammar appear as `<key>`.
    #[error("the profile document is not valid: {class}{}{}",
        key.as_ref().map(|key| format!(" at `{key}`")).unwrap_or_default(),
        if *count > 1 { format!(" (and {} more)", count - 1) } else { String::new() })]
    Extraction {
        /// A fixed description of the validation class.
        class: &'static str,
        /// The sanitized schema key path, if the error identifies one.
        key: Option<String>,
        /// The number of extraction errors.
        count: usize,
    },

    /// The `smart_account_max_context_rule_scan_id` field exceeds the
    /// safety cap (`UPPER_BOUND_MAX_SCAN_ID = 10_000`).
    ///
    /// A value beyond the cap would allow an attacker who can edit the profile
    /// TOML to DoS the wallet's `smart-account list-rules` / `migrate-verifier`
    /// path by triggering up to ~4.3B simulate calls (u32::MAX iterations).
    ///
    /// # Fix
    ///
    /// Lower `smart_account_max_context_rule_scan_id` in the profile TOML to a
    /// value ≤ 10,000.
    #[error(
        "smart_account_max_context_rule_scan_id exceeds upper bound {upper_bound} \
         (DoS-defence cap)"
    )]
    InvalidScanIdBound {
        /// The safety cap (`UPPER_BOUND_MAX_SCAN_ID`).
        upper_bound: u32,
    },

    /// The `session_rule_max_horizon_ledgers` field exceeds the safety cap
    /// (`UPPER_BOUND_HORIZON_LEDGERS = 10_000`).
    ///
    /// A value beyond the cap would allow an attacker who can edit the profile
    /// TOML to set an arbitrarily large horizon, extending the in-flight
    /// envelope race window. The 10,000-ledger cap (about 13.9 hours at 5
    /// seconds per ledger) bounds the worst-case exposure.
    ///
    /// # Fix
    ///
    /// Lower `session_rule_max_horizon_ledgers` in the profile TOML to a
    /// value ≤ 10,000, or remove the field to use the 1000-ledger default.
    #[error(
        "session_rule_max_horizon_ledgers exceeds upper bound {upper_bound} \
         (DoS-defence cap)"
    )]
    InvalidHorizonBound {
        /// The safety cap (`UPPER_BOUND_HORIZON_LEDGERS`).
        upper_bound: u32,
    },

    /// `[served_pages] display_name` is longer than the render bound.
    ///
    /// The served pages truncate a name to
    /// [`MAX_SERVED_PAGE_DISPLAY_NAME_CHARS`] characters, so a longer value
    /// would render as a prefix of what the operator wrote without saying so.
    ///
    /// # Fix
    ///
    /// Shorten `display_name` to at most
    /// [`MAX_SERVED_PAGE_DISPLAY_NAME_CHARS`] characters, or remove the field
    /// to serve pages with no name.
    #[error(
        "profile '{name}': [served_pages] display_name is {chars} characters, \
         exceeding the {upper_bound}-character bound the served pages render"
    )]
    InvalidServedPageDisplayName {
        /// The profile name as supplied by the caller.
        name: String,
        /// The rejected value's length in characters.
        chars: usize,
        /// The render bound (`MAX_SERVED_PAGE_DISPLAY_NAME_CHARS`).
        upper_bound: usize,
    },

    /// A multicall router is registered for this profile's network but the profile
    /// does not supply a `secondary_rpc_url`.
    ///
    /// Cross-RPC trust-anchor verification requires a second independent RPC
    /// endpoint.  When a multicall entry is present and no `secondary_rpc_url`
    /// is configured, the wallet refuses to load rather than proceeding without
    /// the cross-verification guard.
    ///
    /// # Fix
    ///
    /// Add `secondary_rpc_url = "https://..."` to the profile TOML, pointing to
    /// an RPC node operated independently of the primary node.
    #[error(
        "profile '{profile_name}' has a multicall rule for network '{network_safename}' \
         but no secondary_rpc_url is set; cross-RPC trust-anchor verification requires \
         a second independent RPC endpoint"
    )]
    MulticallRequiresSecondaryRpc {
        /// The profile name as supplied by the caller.
        profile_name: String,
        /// Loader-derived network label formatted from
        /// `profile.network_passphrase` for the error message.
        network_safename: String,
    },
}

/// How an operator-facing surface must report a [`ProfileLoadError`].
///
/// Surfaces render their own wording. One embeds a path it must redact;
/// another names the verb that refused. The disposition is decided here,
/// so a single malformed profile cannot draw one
/// wire code from `profile show` and a different one from every other verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileLoadDisposition {
    /// No profile of that name exists.
    NotFound,
    /// The operator can repair this without a code change, by editing the
    /// profile file, choosing a different name, or fixing the environment that
    /// supplies the state directory.
    OperatorCorrectable,
}

impl ProfileLoadError {
    /// Maps a loader refusal to its operator-facing validation error.
    /// Absolute paths are redacted once in the generic configuration message.
    #[must_use]
    pub fn to_validation_error(&self) -> crate::error::ValidationError {
        use crate::error::ValidationError;
        match self {
            Self::NonOverlayableField { field } => {
                ValidationError::ProfileNonOverlayableField { field }
            }
            Self::OverlayMayOnlyTighten { field } => {
                ValidationError::ProfileOverlayMayOnlyTighten { field }
            }
            Self::ProtectedRequiresExplicitProfile { name, named_by } => {
                ValidationError::ProtectedRequiresExplicitProfile {
                    name: name.clone(),
                    named_by: *named_by,
                }
            }
            Self::NotFound => ValidationError::ProfileNotFound,
            Self::DeletionPending { record } => ValidationError::ProfileDeletionPending {
                record: record.clone(),
            },
            Self::MainnetRpcUrlRequired { .. } => ValidationError::MainnetRpcUrlRequired,
            // The refusal concerns every profile, not the requested one.
            Self::ProfilesDirUnreadable { .. } => ValidationError::ConfigInvalid {
                component: "profile",
                reason: self.to_string(),
            },
            Self::InvalidProviderAttestation { name, source } => {
                ValidationError::ProviderAttestationInvalid {
                    name: name.clone(),
                    source: source.clone(),
                }
            }
            _ => ValidationError::ConfigInvalid {
                component: "profile",
                reason: crate::observability::redact_path_in_message(&format!(
                    "the requested profile failed to load: {self}"
                )),
            },
        }
    }

    /// The disposition an operator-facing surface reports this failure under.
    ///
    /// The match is exhaustive and lives in the crate that owns the enum, so a
    /// new variant fails to compile here until it is classified. That is the
    /// point: [`ProfileLoadError`] is `#[non_exhaustive]`, so a consumer crate
    /// cannot match it exhaustively and a variant added without a matching arm
    /// would silently fall into whatever that consumer's catch-all reports.
    ///
    /// No variant is a wallet defect. Every way a profile load can fail is
    /// either a missing file or something the operator controls, so none of
    /// them may be reported as an internal error.
    #[must_use]
    pub fn disposition(&self) -> ProfileLoadDisposition {
        match self {
            Self::NotFound => ProfileLoadDisposition::NotFound,
            // Operator-authored input: the name, the file's syntax, its
            // version, or a field whose value is out of bounds.
            Self::DeletionPending { .. }
            | Self::NonOverlayableField { .. }
            | Self::OverlayMayOnlyTighten { .. }
            | Self::ProtectedRequiresExplicitProfile { .. }
            | Self::InvalidName { .. }
            | Self::VersionUnsupported { .. }
            | Self::MainnetRequiresProtections { .. }
            | Self::ProtectionsVersionMismatch { .. }
            | Self::MainnetRpcUrlRequired { .. }
            | Self::InvalidEndpointUrl { .. }
            | Self::InvalidProviderAttestation { .. }
            | Self::InvalidCrossCheckThreshold { .. }
            | Self::MissingPolicySection { .. }
            | Self::SignerRefUnreadable { .. }
            | Self::EnablementViewUnreadable { .. }
            | Self::Extraction { .. }
            | Self::TomlSyntax { .. }
            | Self::InvalidScanIdBound { .. }
            | Self::InvalidHorizonBound { .. }
            | Self::InvalidServedPageDisplayName { .. }
            | Self::MulticallRequiresSecondaryRpc { .. } => {
                ProfileLoadDisposition::OperatorCorrectable
            }
            // The environment supplies no state directory, or the profiles
            // directory denies the read. Not the profile's contents, but still
            // the operator's to fix and still not a defect.
            Self::NoStateDir(_) | Self::ProfilesDirUnreadable { .. } => {
                ProfileLoadDisposition::OperatorCorrectable
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Path-component guards
// ─────────────────────────────────────────────────────────────────────────────

/// Refuses a profile name that is unsafe as a filesystem path component.
///
/// Called by every entry point that builds a path from a profile name, before
/// the join. Placing the guard at the join rather than at each caller is what
/// makes the rule hold for all of them: a caller that forgets to validate still
/// cannot reach outside the directory.
pub(super) fn guard_name_for_load(name: &str) -> Result<(), ProfileLoadError> {
    validate_path_component_ascii_safe(name)
        .map_err(|reason| ProfileLoadError::InvalidName { reason })
}

// ─────────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────────

/// Loads the named profile from its TOML file, applying env-var overlays.
///
/// Profile files live at `<profile_dir>/<name>.toml`. `<profile_dir>` is
/// resolved through [`default_profile_dir`] and
/// [`crate::profile::schema::canonical_data_root`] (platform paths via
/// `directories::ProjectDirs` in production, or a marked `STELLAR_AGENT_HOME`
/// under `cfg(test)` or `test-helpers`).
///
/// Steps:
/// 1. Resolve the profile-file path via `default_profile_dir()`.
/// 2. Fail fast if the file does not exist or cannot be inspected; a dangling
///    link counts as a file that cannot be read, never as an absent one.
/// 3. From the file body alone, verify `version` is `2` or `3`
///    ([`ProfileLoadError::VersionUnsupported`]), derive
///    [`ProtectionRequirements`] from `chain_id` and `protections`
///    ([`ProfileLoadError::MainnetRequiresProtections`]), and verify `version`
///    matches `requirements.schema_version()`
///    ([`ProfileLoadError::ProtectionsVersionMismatch`]).
/// 4. Refuse an overlay that names `chain_id` or `protections`, then check
///    every other overlay key against its class under the derived
///    [`ProtectionRequirements`]. `submit_timeout_seconds` is overlayable on
///    every chain. `rpc_url`, `secondary_rpc_url`, `oracle_provider_url`,
///    `mcp_signer_default`, `cross_check_threshold_stroops` (alias
///    `usd_threshold`), `cross_check_thresholds`, the two classic fee fields,
///    `smart_account_max_context_rule_scan_id`, and
///    `session_rule_max_horizon_ledgers` are overlayable on a testnet profile
///    with standard protections only. `mcp_disabled` accepts only `true`,
///    refusing any other value with
///    [`ProfileLoadError::OverlayMayOnlyTighten`]. Every other profile key
///    refuses with [`ProfileLoadError::NonOverlayableField`]. A variable that
///    names no profile key is ignored.
/// 5. Merge sources: TOML file, then the permitted env-var overlay (env wins).
/// 6. Resolve the testnet `rpc_url` default if the TOML omitted it; a mainnet
///    file without `rpc_url` refuses with
///    [`ProfileLoadError::MainnetRpcUrlRequired`].
/// 7. Resolve `network_passphrase` from `chain_id` (always derived; not
///    overridable from profile config).
/// 8. Resolve `audit_log_path` default if the TOML omitted it.
/// 9. Check `rpc_url`, `secondary_rpc_url`, and `oracle_provider_url` against
///    the endpoint rule of [`super::schema::check_endpoint_url_for_requirements`], refusing
///    with [`ProfileLoadError::InvalidEndpointUrl`].
///
/// # Multicall guard
///
/// Pass `multicall_hook: Some(&registry)` when the caller has a
/// [`MulticallRegistryHook`] instance (e.g. `MulticallRegistry` from the
/// smart-account crate). The loader will refuse with
/// [`ProfileLoadError::MulticallRequiresSecondaryRpc`] if a multicall entry
/// exists for the profile's network but `secondary_rpc_url` is not set.
/// Pass `None` when multicall is not in use, including first-run fallback and migration.
///
/// # Errors
///
/// See [`ProfileLoadError`] for the full list of failure modes.
pub fn load(
    name: &str,
    multicall_hook: Option<&dyn MulticallRegistryHook>,
) -> Result<Profile, ProfileLoadError> {
    load_from_dir(name, &default_profile_dir()?, multicall_hook)
}

/// Loads the named profile from an explicit directory path.
///
/// Identical to [`load`] except the profile-directory path is caller-supplied.
///
/// # Errors
///
/// See [`ProfileLoadError`] for the full list of failure modes.
pub fn load_from_dir(
    name: &str,
    profile_dir: &Path,
    multicall_hook: Option<&dyn MulticallRegistryHook>,
) -> Result<Profile, ProfileLoadError> {
    load_from_path(
        name,
        &stored_profile_path(name, profile_dir)?,
        multicall_hook,
    )
}

/// The path of the named profile's file in `profile_dir`, after the name
/// guard, refusing a pending deletion and a file that does not exist.
///
/// # Errors
///
/// [`ProfileLoadError::NotFound`] only when [`stands_at`] finds the file
/// absent, so that a file nobody can read never selects a fallback.
pub(super) fn stored_profile_path(
    name: &str,
    profile_dir: &Path,
) -> Result<PathBuf, ProfileLoadError> {
    ensure_no_deletion_record(name, profile_dir)?;
    let path = profile_dir.join(format!("{name}.{PROFILE_FILE_EXTENSION}"));
    match stands_at(&path) {
        Ok(true) => Ok(path),
        Ok(false) => Err(ProfileLoadError::NotFound),
        Err(_) => Err(unreadable_profile_file()),
    }
}

/// Whether something stands at `path`, a dangling link included.
///
/// `Ok(false)` holds only when the nearest ancestor that exists resolves to a
/// directory. Below a dangling link or a file nothing can be found either, and
/// that says nothing about what the path held.
///
/// # Errors
///
/// The I/O error that keeps the question open.
pub(super) fn stands_at(path: &Path) -> std::io::Result<bool> {
    for (depth, place) in path.ancestors().enumerate() {
        match std::fs::symlink_metadata(place) {
            Ok(_) if depth == 0 => return Ok(true),
            Ok(_) if std::fs::metadata(place)?.is_dir() => return Ok(false),
            Ok(_) => return Err(std::io::ErrorKind::NotADirectory.into()),
            Err(error) if means_absent(&error) => {}
            Err(error) => return Err(error),
        }
    }
    // A relative path below the current directory.
    Ok(false)
}

/// The refusal of a profile file that cannot be inspected or read.
fn unreadable_profile_file() -> ProfileLoadError {
    ProfileLoadError::Extraction {
        class: "the profile file cannot be read",
        key: None,
        count: 1,
    }
}

/// Loads and validates the stored profile without environment overlays.
///
/// # Errors
/// Returns [`ProfileLoadError`] for a missing or invalid profile.
pub fn load_from_dir_without_overlays(
    name: &str,
    profile_dir: &Path,
    multicall_hook: Option<&dyn MulticallRegistryHook>,
) -> Result<Profile, ProfileLoadError> {
    load_from_path_with_overlays(
        name,
        &stored_profile_path(name, profile_dir)?,
        figment::Figment::new(),
        multicall_hook,
    )
}

/// Loads a profile from an explicit file path, applying env-var overlays.
///
/// # Multicall guard
///
/// When `multicall_hook` is `Some`, the loader checks whether a multicall
/// router is registered for the profile's resolved `network_passphrase`.
/// If so and `secondary_rpc_url` is `None`, loading fails with
/// [`ProfileLoadError::MulticallRequiresSecondaryRpc`].
///
/// Cross-RPC trust-anchor verification requires an independent secondary RPC.
///
/// # Errors
///
/// See [`ProfileLoadError`] for the full list of failure modes.
pub fn load_from_path(
    name: &str,
    path: &Path,
    multicall_hook: Option<&dyn MulticallRegistryHook>,
) -> Result<Profile, ProfileLoadError> {
    load_from_path_with_overlays(name, path, Env::prefixed(ENV_PREFIX), multicall_hook)
}

// The wallet bounds schema-key segments rendered in extraction diagnostics.
const MAX_SCHEMA_KEY_SEGMENT_BYTES: usize = 64;

/// Converts extraction errors to classes and sanitized schema paths.
/// Schema field names may appear; rejected values never appear.
///
/// A `figment::Error` is its own first error, so the head of the chain is the
/// first error and [`figment::Error::count`] counts the whole chain. A missing
/// field is named by its full key path: the path of the table it belongs to
/// followed by the field.
pub(super) fn extraction_error(e: figment::Error) -> ProfileLoadError {
    use figment::error::Kind;
    let count = e.count();
    let (class, path) = match e.kind {
        Kind::MissingField(field) => {
            let mut path = e.path;
            path.push(field.into_owned());
            ("a required field is missing", path)
        }
        Kind::InvalidType(..) => ("a value has the wrong type", e.path),
        Kind::InvalidValue(..) => ("a value is out of range", e.path),
        Kind::InvalidLength(..) => ("a value has the wrong length", e.path),
        Kind::UnknownField(..) => {
            let mut parent = e.path;
            parent.pop();
            ("an unknown field", parent)
        }
        _ => ("the profile document does not match the schema", Vec::new()),
    };
    let key = (!path.is_empty()).then(|| {
        path.iter()
            .map(|segment| {
                let bytes = segment.as_bytes();
                if (1..=MAX_SCHEMA_KEY_SEGMENT_BYTES).contains(&bytes.len())
                    && bytes[0].is_ascii_lowercase()
                    && bytes
                        .iter()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
                {
                    segment.as_str()
                } else {
                    "<key>"
                }
            })
            .collect::<Vec<_>>()
            .join(".")
    });
    ProfileLoadError::Extraction { class, key, count }
}

/// Reads one profile document and checks syntax without retaining parser errors.
///
/// # Errors
///
/// [`ProfileLoadError::Extraction`] when the file cannot be read, a missing
/// file, a dangling link and a directory included, and
/// [`ProfileLoadError::TomlSyntax`].
pub(super) fn read_profile_toml(path: &Path) -> Result<String, ProfileLoadError> {
    let body = std::fs::read_to_string(path).map_err(|_| unreadable_profile_file())?;
    check_toml_syntax(&body)?;
    Ok(body)
}

/// Refuses `body` when it is not valid TOML, keeping only the error position.
fn check_toml_syntax(body: &str) -> Result<(), ProfileLoadError> {
    toml::from_str::<toml::Value>(body)
        .map(drop)
        .map_err(|e| toml_syntax_error(body, e.span()))
}

/// Parses `body` for an edit that keeps its layout and comments.
fn parse_toml_document(body: &str) -> Result<toml_edit::DocumentMut, ProfileLoadError> {
    body.parse::<toml_edit::DocumentMut>()
        .map_err(|e| toml_syntax_error(body, e.span()))
}

/// The refusal of invalid TOML in `body`, naming the start of `span` only.
fn toml_syntax_error(body: &str, span: Option<std::ops::Range<usize>>) -> ProfileLoadError {
    ProfileLoadError::TomlSyntax {
        position: super::toml_diagnostic::toml_error_position(body, span.map(|s| s.start)),
    }
}

/// Reads the stored version, chain, and protection setting from `body` alone,
/// deriving the profile's immutable [`ProtectionRequirements`].
fn stored_identity(
    name: &str,
    body: &str,
) -> Result<(OnDiskIdentity, ProtectionRequirements), ProfileLoadError> {
    let raw: RawVersion = Figment::new()
        .merge(Toml::string(body))
        .extract()
        .map_err(extraction_error)?;

    if !matches!(
        raw.version,
        STANDARD_SCHEMA_VERSION | PROTECTED_SCHEMA_VERSION
    ) {
        return Err(ProfileLoadError::VersionUnsupported {
            supported: PROTECTED_SCHEMA_VERSION,
        });
    }

    let on_disk: OnDiskIdentity = Figment::new()
        .merge(Toml::string(body))
        .extract()
        .map_err(extraction_error)?;
    let requirements = ProtectionRequirements::derive(on_disk.chain_id, on_disk.protections)
        .map_err(|_| ProfileLoadError::MainnetRequiresProtections {
            name: name.to_owned(),
        })?;
    let required = requirements.schema_version();
    if raw.version != required {
        return Err(ProfileLoadError::ProtectionsVersionMismatch {
            name: name.to_owned(),
            required,
        });
    }
    Ok((on_disk, requirements))
}

/// Derives the profile's [`ProtectionRequirements`] from its file body alone.
///
/// # Errors
/// Refuses malformed stored version, chain, or protection settings.
pub fn stored_requirements(
    name: &str,
    body: &str,
) -> Result<ProtectionRequirements, ProfileLoadError> {
    stored_identity(name, body).map(|(_, requirements)| requirements)
}

/// Reads the profile file at `path` and checks it with [`check_profile_text`].
fn load_from_path_with_overlays(
    name: &str,
    path: &Path,
    overlays: impl Provider,
    multicall_hook: Option<&dyn MulticallRegistryHook>,
) -> Result<Profile, ProfileLoadError> {
    ensure_no_deletion_record(name, path.parent().unwrap_or_else(|| Path::new(".")))?;
    let body = read_profile_toml(path)?;
    check_profile_text(name, path, &body, overlays, multicall_hook)
}

/// Builds the profile that `body`, the text of the file at `path`, states.
///
/// Reads identity from the text before applying permitted overlays.
/// The file is the operator's audited record. An overlay key is checked
/// against `chain_id`, then `protections`, then [`OVERLAY_CLASSES`], after
/// stored version and requirements validation and before any merge.
/// `path` only names the file in a refusal; nothing is read from it.
fn check_profile_text(
    name: &str,
    path: &Path,
    body: &str,
    overlays: impl Provider,
    multicall_hook: Option<&dyn MulticallRegistryHook>,
) -> Result<Profile, ProfileLoadError> {
    // ── Step 1: validate stored version, chain, and protections before any overlay is read.
    let (on_disk, requirements) = stored_identity(name, body)?;

    // ── Step 2: refuse non-overlayable keys and extract the profile. The
    // source is read once, so the values checked are the values merged.
    let overlays = Figment::from(overlays);
    let overlay_data = overlays.data().map_err(extraction_error)?;
    check_overlay_keys(&overlay_data, requirements)?;
    let overlaid_fields = OVERLAY_CLASSES
        .iter()
        .filter_map(|&(field, _)| {
            overlay_data
                .values()
                .any(|dict| dict.contains_key(field))
                .then_some(field)
        })
        .collect();
    let partial: PartialProfile = Figment::new()
        .merge(Toml::string(body))
        .merge(overlays)
        .extract()
        .map_err(extraction_error)?;
    let policy = require_policy_section(partial.policy, path)?;

    // ── Step 3: resolve derived fields.  Only testnet has a default endpoint;
    // a mainnet file that names none is refused.
    let chain_id = on_disk.chain_id;
    let rpc_url = match (partial.rpc_url, chain_id.default_rpc_url()) {
        (Some(explicit), _) => explicit,
        (None, Some(default)) => default.to_owned(),
        (None, None) => {
            return Err(ProfileLoadError::MainnetRpcUrlRequired {
                name: name.to_owned(),
            });
        }
    };
    let network_passphrase = chain_id.network_passphrase().to_owned();
    // Unset audit_log_path resolves to the PER-PROFILE location the field's
    // contract documents (`<root>/audit/<name>.jsonl`), never a host-global
    // shared file: hash-chained logs from unrelated profiles must not
    // interleave.
    let audit_log_path = partial
        .audit_log_path
        .unwrap_or_else(|| default_audit_log_path_for(name));
    let policy_window_state_key_id = partial
        .policy_window_state_key_id
        .clone()
        .unwrap_or_else(|| super::schema::KeyringEntryRef::default_policy_window_state_key(name));

    if let Some(scan_id) = partial.smart_account_max_context_rule_scan_id
        && scan_id > MIRRORED_UPPER_BOUND_MAX_SCAN_ID
    {
        return Err(ProfileLoadError::InvalidScanIdBound {
            upper_bound: MIRRORED_UPPER_BOUND_MAX_SCAN_ID,
        });
    }

    if let Some(horizon) = partial.session_rule_max_horizon_ledgers
        && horizon > MIRRORED_UPPER_BOUND_HORIZON_LEDGERS
    {
        return Err(ProfileLoadError::InvalidHorizonBound {
            upper_bound: MIRRORED_UPPER_BOUND_HORIZON_LEDGERS,
        });
    }

    // Validate the served-page display name's length bound. The renderer
    // truncates, so an over-long value would silently render as a prefix of
    // what the operator wrote; refusing at load says so instead.
    if let Some(name_value) = partial
        .served_pages
        .as_ref()
        .and_then(|cfg| cfg.display_name.as_deref())
    {
        let chars = name_value.chars().count();
        if chars > MAX_SERVED_PAGE_DISPLAY_NAME_CHARS {
            return Err(ProfileLoadError::InvalidServedPageDisplayName {
                name: name.to_owned(),
                chars,
                upper_bound: MAX_SERVED_PAGE_DISPLAY_NAME_CHARS,
            });
        }
    }

    // ── Step 4: check the three endpoint fields against the endpoint rule.
    // The raw strings are checked, so the endpoint rule also reports a
    // malformed `oracle_provider_url`.
    let invalid_endpoint = |source| ProfileLoadError::InvalidEndpointUrl {
        name: name.to_owned(),
        source,
    };
    super::schema::check_endpoint_url_for_requirements("rpc_url", &rpc_url, requirements)
        .map_err(invalid_endpoint)?;
    if let Some(secondary) = partial.secondary_rpc_url.as_deref() {
        super::schema::check_endpoint_url_for_requirements(
            "secondary_rpc_url",
            secondary,
            requirements,
        )
        .map_err(invalid_endpoint)?;
    }
    let oracle_provider_url = partial
        .oracle_provider_url
        .as_deref()
        .map(|oracle| {
            super::schema::check_endpoint_url_for_requirements(
                "oracle_provider_url",
                oracle,
                requirements,
            )
        })
        .transpose()
        .map_err(invalid_endpoint)?;

    // The provider credential rules compare against the wallet key references
    // of the merged profile and of the file alone, because a standard testnet
    // overlay can replace `mcp_signer_default`.
    let file_key_refs = wallet_key_references_from_toml(body)?;
    let mut profile = Profile {
        overlaid_fields,
        version: partial.version,
        chain_id,
        protections: on_disk.protections,
        rpc_url,
        network_passphrase,
        mcp_signer_default: partial.mcp_signer_default,
        mcp_nonce_key_alias: partial.mcp_nonce_key_alias,
        cross_check_threshold_stroops: partial.cross_check_threshold_stroops,
        cross_check_thresholds: parse_cross_check_thresholds(
            name,
            partial.cross_check_thresholds,
            chain_id.network_passphrase(),
        )?,
        classic_fee_per_op_stroops: partial.classic_fee_per_op_stroops,
        classic_max_fee_per_op_stroops: partial.classic_max_fee_per_op_stroops,
        submit_timeout_seconds: partial.submit_timeout_seconds,
        audit_log_path,
        mcp_disabled: partial.mcp_disabled,
        audit_log_hash_chain_key_id: partial.audit_log_hash_chain_key_id,
        policy_owner_key_id: partial.policy_owner_key_id,
        attestation_key_id: partial.attestation_key_id,
        counterparty_cache_key_id: partial.counterparty_cache_key_id,
        oracle_provider_url,
        providers: None,
        policy,
        wallet: partial.wallet,
        smart_account_max_context_rule_scan_id: partial.smart_account_max_context_rule_scan_id,
        session_rule_max_horizon_ledgers: partial.session_rule_max_horizon_ledgers,
        secondary_rpc_url: partial.secondary_rpc_url,
        pool_master_key_id: partial.pool_master_key_id,
        pool_config: partial.pool_config,
        pool_initialization: partial.pool_initialization,
        remote_approval: partial.remote_approval,
        served_pages: partial.served_pages,
        policy_window_state_key_id,
    };
    let providers = validate_providers(
        partial.providers.as_ref(),
        requirements,
        &RoleUrls {
            primary: &profile.rpc_url,
            secondary: profile.secondary_rpc_url.as_deref(),
            oracle: partial.oracle_provider_url.as_deref(),
        },
        &wallet_refs_with_file(&profile, &file_key_refs),
    )
    .map_err(|source| ProfileLoadError::InvalidProviderAttestation {
        name: name.to_owned(),
        source,
    })?;
    profile.providers = providers;

    // ── Step 5: multicall guard.  When the caller wires in a
    // `MulticallRegistryHook` and the registry has an entry for the profile's
    // network, a missing `secondary_rpc_url` is a load-time error rather than
    // a silent misconfiguration that would surface only at multicall submit time.
    if let Some(hook) = multicall_hook
        && hook.lookup(&profile.network_passphrase).is_some()
        && profile.secondary_rpc_url.is_none()
    {
        return Err(ProfileLoadError::MulticallRequiresSecondaryRpc {
            profile_name: name.to_owned(),
            network_safename: network_safename_from_passphrase(&profile.network_passphrase),
        });
    }

    Ok(profile)
}

/// Derives the network name used in loader errors.
///
/// Lowercases a network passphrase for an error message, replacing non-alphanumeric
/// characters with underscores and collapsing consecutive underscores.
fn network_safename_from_passphrase(passphrase: &str) -> String {
    let raw: String = passphrase
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .collect();
    let mut result = String::with_capacity(raw.len());
    let mut prev_under = false;
    for c in raw.chars() {
        if c == '_' {
            if !prev_under {
                result.push('_');
            }
            prev_under = true;
        } else {
            result.push(c);
            prev_under = false;
        }
    }
    result
}

/// Lists profile names available in the default profile directory.
///
/// Returns a sorted `Vec<String>` of profile names (without the `.toml`
/// extension).  Returns an empty vector when the directory does not exist.
///
/// # Errors
///
/// [`ProfileLoadError::NoStateDir`] if the OS-conventional state directory
/// cannot be determined, and the error of [`list_profiles_in_dir`].
pub fn list_profiles() -> Result<Vec<String>, ProfileLoadError> {
    list_profiles_in_dir(&default_profile_dir()?)
}

/// Lists profiles in an explicit directory.
///
/// # Errors
///
/// [`ProfileLoadError::ProfilesDirUnreadable`] if the directory or one of its
/// entries cannot be read. A short list would hide a profile.
pub fn list_profiles_in_dir(dir: &Path) -> Result<Vec<String>, ProfileLoadError> {
    names_in_dir(dir, PROFILE_FILE_EXTENSION)
}

/// The extension of a profile file, after the name of the profile. The file holds
/// TOML.
pub const PROFILE_FILE_EXTENSION: &str = "toml";

/// The extension of the record that a deletion of a profile leaves beside its
/// file, under the name of the profile, until it is finished.
pub const DELETION_RECORD_EXTENSION: &str = "delete.json";

/// The sorted profile names of the files `<name>.<extension>` in `dir`, with the
/// errors of [`list_profiles_in_dir`].
fn names_in_dir(dir: &Path, extension: &str) -> Result<Vec<String>, ProfileLoadError> {
    let list = || {
        if !stands_at(dir)? {
            return Ok(Vec::new());
        }
        profile_names(
            std::fs::read_dir(dir)?.map(|entry| entry.map(|entry| entry.path())),
            extension,
        )
    };
    list().map_err(
        |error: std::io::Error| ProfileLoadError::ProfilesDirUnreadable { kind: error.kind() },
    )
}

/// The sorted profile names of the files `<name>.<extension>` among `entries`,
/// or the first error.
fn profile_names(
    entries: impl Iterator<Item = std::io::Result<PathBuf>>,
    extension: &str,
) -> std::io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in entries {
        let path = entry?;
        if let Some(name) = path
            .file_name()
            .and_then(|file| file.to_str()?.strip_suffix(extension)?.strip_suffix('.'))
            .filter(|name| !name.is_empty())
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

// ─────────────────────────────────────────────────────────────────────────────
// Profile lock
// ─────────────────────────────────────────────────────────────────────────────

/// The lock file that every write to the profile file `name` in `dir` holds.
///
/// The name is the state-file stem of the profile, which two profile names can
/// share. The lock then covers both, so that two creations cannot both find the
/// stem free.
#[must_use]
pub fn profile_lock_path(dir: &Path, name: &str) -> PathBuf {
    // `dir` is the directory of the lock file itself, so no subdirectory follows.
    profile_state_path(dir, "", name, "profile.lock")
}

/// Takes the profile lock of `name` in `dir` for a deletion.
///
/// A resumed deletion already has its record, so this does not refuse one.
/// Every other writer takes the lock through `lock_profile`. The lock comes
/// last in the lock order: pool initialization, policy authoring, policy state,
/// profile. Its holder takes no other lock, asks no question and sends nothing.
///
/// # Errors
///
/// - [`ProfileSaveError::InvalidName`] when `name` is not safe as a path
///   component.
/// - [`ProfileSaveError::Busy`] when the lock stays held through the last
///   attempt, and on Windows when another process keeps the lock file from being
///   opened that long.
/// - [`ProfileSaveError::LockUnusable`] when the lock file cannot be opened or is
///   no regular file. A link at its place is refused and its target stays as it
///   is.
pub fn lock_profile_for_deletion(name: &str, dir: &Path) -> Result<HeldFileLock, ProfileSaveError> {
    guard_name_for_load(name)?;
    with_retry(is_busy, || try_lock_profile(name, dir))
}

/// Takes the profile lock of `name` in `dir` for a write that `check` allows,
/// and returns what `check` found under the lock.
///
/// # Errors
///
/// Those of [`lock_profile_for_deletion`], and the refusals of `check`.
fn lock_profile<T>(
    name: &str,
    dir: &Path,
    check: impl Fn() -> Result<T, ProfileLoadError>,
) -> Result<(HeldFileLock, T), ProfileSaveError> {
    with_retry(is_busy, || {
        // Before the open, so that a mistyped name and a writer that waited for
        // a deletion leave no lock file behind.
        check()?;
        let lock = try_lock_profile(name, dir)?;
        let found = check()?;
        Ok((lock, found))
    })
}

/// Whether another command holds the profile lock.
fn is_busy(error: &ProfileSaveError) -> bool {
    matches!(error, ProfileSaveError::Busy)
}

/// Tries once to take the profile lock.
fn try_lock_profile(name: &str, dir: &Path) -> Result<HeldFileLock, ProfileSaveError> {
    let path = profile_lock_path(dir, name);
    let file = open_regular_file(&path, FinalLink::Refuse, FileAccess::Lock)
        .map_err(|error| unopened_lock(&error.into()))?;
    let lock = HeldFileLock::try_lock(file).map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => ProfileSaveError::Busy,
        std::fs::TryLockError::Error(error) => unusable_lock(&error),
    })?;
    check_lock_is_current(&lock, &path)?;
    Ok(lock)
}

/// Checks that `path` still names the file that `lock` holds.
///
/// A deletion removes the lock file while a writer can already have it open.
/// The next writer then locks another file, so the first lock excludes nobody
/// and counts as [`ProfileSaveError::Busy`]. On Windows the open handle keeps the
/// file in its place, so the check always passes there.
fn check_lock_is_current(lock: &HeldFileLock, path: &Path) -> Result<(), ProfileSaveError> {
    let named = match open_regular_file(path, FinalLink::Refuse, FileAccess::Read)
        .map_err(std::io::Error::from)
    {
        Ok(file) => FileIdentity::of_file(&file).map_err(|error| unusable_lock(&error))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ProfileSaveError::Busy);
        }
        Err(error) => return Err(unusable_lock(&error)),
    };
    if named == lock.identity().map_err(|error| unusable_lock(&error))? {
        Ok(())
    } else {
        Err(ProfileSaveError::Busy)
    }
}

/// The Windows error of an open that conflicts with the access or the share mode
/// of another handle. The standard library gives it no [`std::io::ErrorKind`] of
/// its own.
#[cfg(windows)]
const ERROR_SHARING_VIOLATION: i32 = 32;

/// The error of a lock file that cannot be opened.
///
/// Windows refuses the open while another process removes the file or keeps it to
/// itself. Both pass, so the lock counts as busy.
fn unopened_lock(error: &std::io::Error) -> ProfileSaveError {
    #[cfg(windows)]
    if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
        return ProfileSaveError::Busy;
    }
    unusable_lock(error)
}

/// The error of a lock file that cannot be opened, locked or inspected.
fn unusable_lock(error: &std::io::Error) -> ProfileSaveError {
    ProfileSaveError::LockUnusable { kind: error.kind() }
}

/// Creates `dir` when it is absent and takes the profile lock of `name` in it,
/// refusing a pending deletion.
fn lock_profile_for_save(name: &str, dir: &Path) -> Result<HeldFileLock, ProfileSaveError> {
    guard_name_for_load(name)?;
    std::fs::create_dir_all(dir).map_err(ProfileSaveError::Io)?;
    lock_profile(name, dir, || ensure_no_deletion_record(name, dir)).map(|(lock, ())| lock)
}

/// Takes the profile lock of an existing profile and reads its file under it.
///
/// The lock must stay held until the changed file is written.
///
/// # Errors
///
/// The refusals of [`stored_profile_path`] and [`read_profile_toml`], and those
/// of [`lock_profile`].
pub(super) fn lock_stored_profile(
    name: &str,
    dir: &Path,
) -> Result<(HeldFileLock, PathBuf, String), ProfileSaveError> {
    let (lock, path) = lock_profile(name, dir, || stored_profile_path(name, dir))?;
    let body = read_profile_toml(&path)?;
    Ok((lock, path, body))
}

// ─────────────────────────────────────────────────────────────────────────────
// Saving
// ─────────────────────────────────────────────────────────────────────────────

/// Saves a profile to its canonical path in the default profile directory.
///
/// Creates the directory if it does not exist, takes the profile lock and
/// writes the file as `write_profile_text` describes.
///
/// **Atomicity caveat:** `rename` is atomic on single-host POSIX filesystems.
/// Networked filesystem mounts (NFSv3, SMB, FUSE) have weaker rename
/// semantics. On Windows, `tempfile`'s `persist()` uses
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`, which is not strictly atomic
/// against a crash between write and rename.
///
/// # Errors
///
/// - [`ProfileSaveError::InvalidName`] when `name` is not safe as a path
///   component; refused before the destination path is built.
/// - [`ProfileSaveError::Busy`] while another command holds the profile lock.
/// - Any other [`ProfileSaveError`] on I/O or serialization failure.
pub fn save(name: &str, profile: &Profile) -> Result<PathBuf, ProfileSaveError> {
    save_to_dir(
        name,
        profile,
        &default_profile_dir().map_err(ProfileSaveError::NoStateDir)?,
    )
}

/// The text of the file that a save of `profile` writes.
fn profile_file_text(profile: &Profile) -> Result<String, ProfileSaveError> {
    toml::to_string_pretty(profile).map_err(ProfileSaveError::Serialize)
}

/// What [`write_profile_text`] does with a file that is already there.
#[derive(Clone, Copy)]
enum WriteMode {
    /// Replaces it.
    Replace,
    /// Keeps it and refuses with [`ProfileSaveError::AlreadyExists`].
    New,
}

/// Writes `text` to the file of the profile `name` in `dir`.
///
/// The caller holds the profile lock. The text goes into a temporary file in
/// `dir`, which is flushed to disk and renamed to its place, so a reader sees
/// either the old file or the new one. On Unix the directory is flushed as
/// well, so the rename survives a crash. An error of that last flush leaves the
/// new file in place.
fn write_profile_text(
    name: &str,
    dir: &Path,
    text: &str,
    mode: WriteMode,
) -> Result<PathBuf, ProfileSaveError> {
    let dest = dir.join(format!("{name}.{PROFILE_FILE_EXTENSION}"));
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(ProfileSaveError::Io)?;
    std::io::Write::write_all(&mut tmp, text.as_bytes()).map_err(ProfileSaveError::Io)?;
    sync_file(tmp.as_file(), &dest).map_err(ProfileSaveError::Io)?;
    let placed = match mode {
        WriteMode::Replace => tmp.persist(&dest),
        WriteMode::New => tmp.persist_noclobber(&dest),
    };
    placed.map_err(|e| match mode {
        WriteMode::New if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
            ProfileSaveError::AlreadyExists { path: dest.clone() }
        }
        _ => ProfileSaveError::Io(e.error),
    })?;
    sync_parent_dir(&dest).map_err(ProfileSaveError::Io)?;
    Ok(dest)
}

/// Replaces the file of the profile `name` in `dir`. The caller holds the
/// profile lock.
pub(super) fn replace_profile_file(
    name: &str,
    profile: &Profile,
    dir: &Path,
) -> Result<PathBuf, ProfileSaveError> {
    write_profile_text(name, dir, &profile_file_text(profile)?, WriteMode::Replace)
}

/// Saves a profile to an explicit directory.
///
/// # Errors
///
/// Those of [`save`].
pub fn save_to_dir(name: &str, profile: &Profile, dir: &Path) -> Result<PathBuf, ProfileSaveError> {
    let _lock = lock_profile_for_save(name, dir)?;
    replace_profile_file(name, profile, dir)
}

/// Saves a NEW profile to an explicit directory, refusing atomically when the
/// destination already exists.
///
/// [`save_to_dir`]'s rename-based persist replaces an existing destination;
/// creation paths use this variant so the no-overwrite guarantee holds even
/// against a file appearing between an existence check and the write.
///
/// # Errors
///
/// - [`ProfileSaveError::AlreadyExists`] when `<name>.toml` exists in `dir`.
/// - The refusals of [`check_state_name_in_dir`].
/// - Any other error of [`save`].
pub fn save_new_to_dir(
    name: &str,
    profile: &Profile,
    dir: &Path,
) -> Result<PathBuf, ProfileSaveError> {
    let _lock = lock_profile_for_save(name, dir)?;
    write_new_profile_file(name, dir, &profile_file_text(profile)?)
}

/// Writes the file of a new profile. The caller holds the profile lock, so no
/// other creation can take the state-file stem between the check and the write.
fn write_new_profile_file(name: &str, dir: &Path, text: &str) -> Result<PathBuf, ProfileSaveError> {
    check_state_name_in_dir(name, dir)?;
    write_profile_text(name, dir, text, WriteMode::New)
}

/// Saves a new profile as [`save_new_to_dir`] does, or keeps the file that is
/// already there when it equals the one this save would write.
///
/// The write never replaces a file, so one that appears between
/// [`check_new_or_equal_in_dir`] and this call gets the same comparison. A kept
/// file is flushed to disk with its directory, because the run that wrote it
/// can have failed after its rename.
///
/// # Errors
///
/// - [`ProfileSaveError::AlreadyExists`] when `<name>.toml` exists in `dir`
///   with other content or is no regular file.
/// - Any other error of [`save_new_to_dir`].
pub fn save_new_or_equal_to_dir(
    name: &str,
    profile: &Profile,
    dir: &Path,
) -> Result<PathBuf, ProfileSaveError> {
    let _lock = lock_profile_for_save(name, dir)?;
    let text = profile_file_text(profile)?;
    match write_new_profile_file(name, dir, &text) {
        Err(ProfileSaveError::AlreadyExists { path }) if holds_exactly(&path, text.as_bytes()) => {
            std::fs::OpenOptions::new()
                .read(true)
                // The flush needs write access on Windows. Elsewhere it does
                // not, and a read-only file stays usable.
                .write(cfg!(windows))
                .open(&path)
                .and_then(|file| sync_file(&file, &path))
                .and_then(|()| sync_parent_dir(&path))
                .map_err(ProfileSaveError::Io)?;
            Ok(path)
        }
        saved => saved,
    }
}

/// Checks that no other profile in `dir`, and no unfinished deletion of one,
/// uses the state files of the new profile `name`.
///
/// The audit log and the policy window are named by a stem that several profile
/// names can share: `a.b` and `a_b` both use `a_b`. The names are compared under
/// the case rule of the platform. An existing `<name>.toml` passes, so a pair
/// that is already there stays usable.
///
/// # Errors
///
/// - [`ProfileSaveError::DeletionPending`] when a profile with the stem has a
///   deletion record: the state files belong to that deletion until it ends.
/// - [`ProfileSaveError::StateNameTaken`] when another profile has the stem.
/// - [`ProfileSaveError::InvalidName`] when `name` is not safe as a path
///   component.
/// - [`ProfileSaveError::Load`] when the profiles cannot be listed, and
///   [`ProfileSaveError::Io`] when the place of the file cannot be inspected.
pub fn check_state_name_in_dir(name: &str, dir: &Path) -> Result<(), ProfileSaveError> {
    guard_name_for_load(name)?;
    if stands_at(&dir.join(format!("{name}.{PROFILE_FILE_EXTENSION}")))
        .map_err(ProfileSaveError::Io)?
    {
        return Ok(());
    }
    let place = profile_lock_path(dir, name);
    let holder = |names: Vec<String>| {
        // A file whose name is no profile name never loads and owns no state files.
        names.into_iter().find(|other| {
            guard_name_for_load(other).is_ok()
                && super::ownership::same_path(&profile_lock_path(dir, other), &place)
        })
    };
    if let Some(other) = holder(names_in_dir(dir, DELETION_RECORD_EXTENSION)?) {
        ensure_no_deletion_record(&other, dir)?;
    }
    match holder(list_profiles_in_dir(dir)?) {
        Some(other) => Err(ProfileSaveError::StateNameTaken { other }),
        None => Ok(()),
    }
}

/// Checks, without writing, that [`save_new_or_equal_to_dir`] finds no file
/// for `name` in `dir`, or an equal one.
///
/// # Errors
///
/// - [`ProfileSaveError::InvalidName`] when `name` is not safe as a path
///   component; refused before the destination path is built.
/// - [`ProfileSaveError::AlreadyExists`] when something else stands at the
///   destination, or when the destination cannot be inspected.
/// - [`ProfileSaveError::Serialize`] when `profile` cannot be serialized.
pub fn check_new_or_equal_in_dir(
    name: &str,
    profile: &Profile,
    dir: &Path,
) -> Result<(), ProfileSaveError> {
    guard_name_for_load(name)?;
    let path = dir.join(format!("{name}.{PROFILE_FILE_EXTENSION}"));
    let absent = matches!(stands_at(&path), Ok(false));
    if absent || holds_exactly(&path, profile_file_text(profile)?.as_bytes()) {
        Ok(())
    } else {
        Err(ProfileSaveError::AlreadyExists { path })
    }
}

/// Whether an inspection of a path failed because nothing can be found there.
/// [`stands_at`] decides whether that proves the path absent.
fn means_absent(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// Whether `path` is a regular file that holds exactly `expected`.
///
/// A file that cannot be opened or read counts as different, because nothing
/// then shows that it is equal. At most one byte more than `expected` is read.
fn holds_exactly(path: &Path, expected: &[u8]) -> bool {
    read_regular_file(path, FinalLink::Refuse, expected.len() as u64)
        .ok()
        .flatten()
        .is_some_and(|found| found == expected)
}

/// Canonical-directory wrapper for [`read_signer_ref_on_disk`].
///
/// # Errors
///
/// See [`read_signer_ref_on_disk`]; additionally
/// [`ProfileLoadError::NoStateDir`] when the OS-conventional profile
/// directory cannot be determined.
pub fn read_signer_ref(name: &str) -> Result<super::schema::KeyringEntryRef, ProfileLoadError> {
    read_signer_ref_on_disk(name, &default_profile_dir()?)
}

/// Canonical-directory wrapper for [`pin_signer_account_on_disk`].
///
/// # Errors
///
/// See [`pin_signer_account_on_disk`]; additionally
/// [`ProfileSaveError::NoStateDir`] when the OS-conventional profile
/// directory cannot be determined.
pub fn pin_signer_account(name: &str, account: &str) -> Result<PathBuf, ProfileSaveError> {
    pin_signer_account_on_disk(
        name,
        &default_profile_dir().map_err(ProfileSaveError::NoStateDir)?,
        account,
    )
}

/// Canonical-directory wrapper for [`set_pool_state_on_disk`].
///
/// # Errors
///
/// See [`set_pool_state_on_disk`]; additionally
/// [`ProfileSaveError::NoStateDir`] when the OS-conventional profile
/// directory cannot be determined.
pub fn set_pool_state(
    name: &str,
    pool_master_key_id: &super::schema::KeyringEntryRef,
    pool_config: &super::schema::PoolConfig,
) -> Result<PathBuf, ProfileSaveError> {
    set_pool_state_on_disk(
        name,
        &default_profile_dir().map_err(ProfileSaveError::NoStateDir)?,
        pool_master_key_id,
        pool_config,
    )
}

/// Records the pool initialization checkpoint `pending` and the keyring
/// coordinate of the pool seed in the stored document, or removes the
/// checkpoint when `pending` is `None`.
///
/// `[pool_config]` is removed while the creation is pending, so no command uses
/// a pool that does not exist yet; a checkpoint with a completion ledger, and
/// the removal of the checkpoint, keep it. The caller serializes the pool
/// lifecycle across processes.
///
/// # Errors
///
/// Those of `edit_profile_on_disk`, and [`ProfileSaveError::NoStateDir`] when
/// the profile directory cannot be determined.
pub fn set_pool_initialization(
    name: &str,
    master: &super::schema::KeyringEntryRef,
    pending: Option<&super::schema::PoolInitialization>,
) -> Result<PathBuf, ProfileSaveError> {
    let mut tables = toml::Table::new();
    tables.insert(POOL_MASTER_KEY.to_owned(), toml::Value::try_from(master)?);
    if let Some(pending) = pending {
        tables.insert(
            POOL_INITIALIZATION_KEY.to_owned(),
            toml::Value::try_from(pending)?,
        );
    }
    let removed = match pending {
        None => Some(POOL_INITIALIZATION_KEY),
        Some(pending) if pending.completion_ledger.is_none() => Some(POOL_CONFIG_KEY),
        Some(_) => None,
    };
    edit_profile_on_disk(name, &default_profile_dir()?, None, |doc| {
        if let Some(key) = removed {
            remove_table(doc, key);
        }
        place_fragment(doc, &pool_fragment(&tables)?);
        Ok(())
    })
    .map(|(path, _)| path)
}

/// The profile key of the pool seed's keyring reference.
const POOL_MASTER_KEY: &str = "pool_master_key_id";
/// The profile key of the finished pool.
const POOL_CONFIG_KEY: &str = "pool_config";
/// The profile key of the checkpoint of a pool that is not finished.
const POOL_INITIALIZATION_KEY: &str = "pool_initialization";

/// The pool tables as a document, with a blank line before the first one.
fn pool_fragment(tables: &toml::Table) -> Result<toml_edit::DocumentMut, ProfileSaveError> {
    let text = format!("\n{}", toml::to_string_pretty(tables)?);
    Ok(parse_toml_document(&text)?)
}

/// Reads the `[mcp_signer_default]` keyring reference exactly as stored in
/// the profile's on-disk TOML, with NO environment or CLI overlays applied.
///
/// The signer reference is part of the persistent trust root: enrollment
/// decisions (placeholder vs pinned identity) and the on-disk pin written by
/// `profile enroll-signer` are derived from the stored document alone, so a
/// transient `STELLAR_AGENT_*` environment overlay can never influence what
/// gets persisted. Environment overlays remain load-time-only ([`load`]).
///
/// # Errors
///
/// - [`ProfileLoadError::InvalidName`] when `name` is not safe as a path
///   component; refused before the path is built.
/// - [`ProfileLoadError::NotFound`] when the profile file does not exist.
/// - [`ProfileLoadError::SignerRefUnreadable`] on I/O or TOML parse failure,
///   or when the table or its `service`/`account` string keys are absent.
pub fn read_signer_ref_on_disk(
    name: &str,
    dir: &Path,
) -> Result<super::schema::KeyringEntryRef, ProfileLoadError> {
    let path = stored_profile_path(name, dir)?;
    let failure = |detail: String| ProfileLoadError::SignerRefUnreadable { detail };
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| failure(format!("failed to read the profile file: {e}")))?;
    let doc: toml::Value = toml::from_str(&raw).map_err(|e| {
        failure(format!(
            "the profile file is not valid TOML: {}",
            super::toml_diagnostic::toml_error_position(&raw, e.span().map(|s| s.start))
        ))
    })?;
    let table = doc
        .get("mcp_signer_default")
        .ok_or_else(|| failure("the profile file has no [mcp_signer_default] table".to_owned()))?;
    let service = table
        .get("service")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| {
            failure(
                "the profile file's [mcp_signer_default] has no string 'service' key".to_owned(),
            )
        })?;
    let account = table
        .get("account")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| {
            failure(
                "the profile file's [mcp_signer_default] has no string 'account' key".to_owned(),
            )
        })?;
    Ok(super::schema::KeyringEntryRef::new(service, account))
}

/// The enablement fields read directly from the profile file, without overlays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnDiskEnablementView {
    /// The stored chain identity.
    pub chain_id: super::caip2::Caip2,
    /// The stored RPC endpoint.
    pub rpc_url: String,
    /// The stored oracle endpoint, when the file sets one.
    pub oracle_provider_url: Option<String>,
}

/// Reads the stored chain, endpoint, and oracle endpoint without applying
/// environment overlays. A missing oracle endpoint reads as `None`. An omitted
/// testnet RPC URL uses the normal chain default without writing it.
///
/// # Errors
///
/// - [`ProfileLoadError::InvalidName`] for a name the loader refuses.
/// - [`ProfileLoadError::NotFound`] when the profile file is absent.
/// - [`ProfileLoadError::EnablementViewUnreadable`] on I/O or TOML parse
///   failure, an invalid chain or RPC field, an omitted mainnet RPC URL, or an
///   oracle endpoint that is not a string.
pub fn read_enablement_view_on_disk(
    name: &str,
    dir: &Path,
) -> Result<OnDiskEnablementView, ProfileLoadError> {
    let path = stored_profile_path(name, dir)?;
    let failure = |detail: String| ProfileLoadError::EnablementViewUnreadable { detail };
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| failure(format!("failed to read the profile file: {e}")))?;
    let doc: toml::Value = toml::from_str(&raw).map_err(|e| {
        failure(format!(
            "the profile file is not valid TOML: {}",
            super::toml_diagnostic::toml_error_position(&raw, e.span().map(|s| s.start))
        ))
    })?;
    let field = |key: &'static str| {
        doc.get(key)
            .and_then(toml::Value::as_str)
            .ok_or_else(|| failure(format!("the profile file has no string '{key}' key")))
    };
    let chain_id: super::caip2::Caip2 = field("chain_id")?
        .parse()
        .map_err(|_| failure("chain_id must be stellar:testnet or stellar:mainnet".to_owned()))?;
    let rpc_url = match doc.get("rpc_url") {
        Some(_) => field("rpc_url")?,
        None => chain_id
            .default_rpc_url()
            .ok_or_else(|| failure("the profile file has no string 'rpc_url' key".to_owned()))?,
    }
    .to_owned();
    let oracle_provider_url = match doc.get("oracle_provider_url") {
        Some(_) => Some(field("oracle_provider_url")?.to_owned()),
        None => None,
    };
    Ok(OnDiskEnablementView {
        chain_id,
        rpc_url,
        oracle_provider_url,
    })
}

/// Reads the stored version, chain, and `protections` setting from the profile
/// file alone and derives its effective [`ProtectionRequirements`], without
/// applying overlays or validating other fields.
///
/// # Errors
///
/// - [`ProfileLoadError::InvalidName`] for a name the loader refuses.
/// - [`ProfileLoadError::NotFound`] only when no directory entry exists at the
///   profile path. A lookup that fails for any other reason, such as a
///   directory without search permission or a dangling link to the profiles
///   directory, returns [`ProfileLoadError::Extraction`].
/// - [`ProfileLoadError::TomlSyntax`] or [`ProfileLoadError::Extraction`] when
///   the file cannot be read or parsed, a dangling symlink included.
/// - [`ProfileLoadError::VersionUnsupported`],
///   [`ProfileLoadError::MainnetRequiresProtections`], or
///   [`ProfileLoadError::ProtectionsVersionMismatch`] when the stored version,
///   chain, and `protections` setting are invalid.
pub fn read_protections_on_disk(
    name: &str,
    dir: &Path,
) -> Result<ProtectionRequirements, ProfileLoadError> {
    let body = read_profile_toml(&stored_profile_path(name, dir)?)?;
    stored_requirements(name, &body)
}

/// Reads the stored [`ProtectionRequirements`] of `name` in `dir`, returning
/// `Ok(None)` when no directory entry exists at `<dir>/<name>.toml`.
///
/// Every other refusal of [`read_protections_on_disk`] is returned unchanged,
/// so a file that cannot be looked up, read, parsed, or validated fails closed.
///
/// # Errors
///
/// As for [`read_protections_on_disk`], except [`ProfileLoadError::NotFound`].
pub fn read_stored_protections_on_disk(
    name: &str,
    dir: &Path,
) -> Result<Option<ProtectionRequirements>, ProfileLoadError> {
    match read_protections_on_disk(name, dir) {
        Ok(requirements) => Ok(Some(requirements)),
        Err(ProfileLoadError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The stored chain and endpoints, without environment or programmatic overlays.
#[derive(Clone, PartialEq, Eq)]
pub struct OnDiskRpcEndpoints {
    /// The stored chain identity.
    pub chain_id: super::caip2::Caip2,
    /// The complete stored primary URL.
    pub rpc_url: String,
    /// The complete stored secondary URL, when configured.
    pub secondary_rpc_url: Option<String>,
}

/// Reads both endpoint roles directly from the selected profile file.
///
/// # Errors
/// Refuses an invalid name, an absent or unreadable file, malformed TOML,
/// invalid stored version/protection identity, or invalid endpoint fields.
pub fn read_rpc_endpoints_on_disk(
    name: &str,
    dir: &Path,
) -> Result<OnDiskRpcEndpoints, ProfileLoadError> {
    let path = stored_profile_path(name, dir)?;
    let failure = || ProfileLoadError::EnablementViewUnreadable {
        detail: "the stored RPC endpoint configuration is unreadable".into(),
    };
    let raw = std::fs::read_to_string(path).map_err(|_| failure())?;
    let doc: toml::Value = toml::from_str(&raw).map_err(|_| failure())?;
    let (_, requirements) = stored_identity(name, &raw).map_err(|_| failure())?;
    let chain_id = requirements.chain();
    let rpc_url = match doc.get("rpc_url") {
        Some(value) => value.as_str().ok_or_else(failure)?,
        None => chain_id.default_rpc_url().ok_or_else(failure)?,
    }
    .to_owned();
    let secondary_rpc_url = doc
        .get("secondary_rpc_url")
        .map(|value| value.as_str().map(str::to_owned).ok_or_else(failure))
        .transpose()?;
    for (field, url) in std::iter::once(("rpc_url", rpc_url.as_str())).chain(
        secondary_rpc_url
            .as_deref()
            .map(|url| ("secondary_rpc_url", url)),
    ) {
        super::schema::check_endpoint_url_for_requirements(field, url, requirements)
            .map_err(|_| failure())?;
    }
    Ok(OnDiskRpcEndpoints {
        chain_id,
        rpc_url,
        secondary_rpc_url,
    })
}

/// Changes the stored file of the profile `name` in `dir` with `edit` and
/// returns its path and the profile the new text states.
///
/// The one way to change an existing file. It holds the profile lock from the
/// read to the write, so that no edit of another command is lost, and `edit`
/// gets the parsed document itself, so that comments, key order and layout of
/// the rest of the file stay. It does NOT round-trip through [`load`] +
/// [`save`]: that pair would merge `STELLAR_AGENT_*` environment overlays and
/// materialize derived defaults into the stored document, turning transient
/// overrides into persistent trust-root state.
///
/// The new text must load without overlays, because a file that loads only
/// under the environment of this command would refuse every other one. It is
/// checked before a temporary file exists.
///
/// The line endings follow the file. When every line of the file ends in CRLF,
/// every written line does too. Any other file is written as `toml_edit`
/// renders it, which ends every line in LF.
///
/// # Errors
///
/// - [`ProfileSaveError::InvalidName`] when `name` is not safe as a path
///   component; refused before the path is built.
/// - [`ProfileSaveError::DeletionPending`] when a deletion of the profile is
///   not finished.
/// - [`ProfileSaveError::Busy`] while another command holds the profile lock.
/// - [`ProfileSaveError::Load`] when the file is absent or cannot be read or
///   parsed, or when the new text does not load.
/// - The error of `edit`.
/// - [`ProfileSaveError::LockUnusable`] when the lock file cannot be used.
/// - [`ProfileSaveError::Io`] when the profile file cannot be written.
///
/// Every error leaves the file unchanged, except a failed flush of the directory
/// after the rename.
fn edit_profile_on_disk(
    name: &str,
    dir: &Path,
    multicall_hook: Option<&dyn MulticallRegistryHook>,
    edit: impl FnOnce(&mut toml_edit::DocumentMut) -> Result<(), ProfileSaveError>,
) -> Result<(PathBuf, Profile), ProfileSaveError> {
    let (_lock, path, raw) = lock_stored_profile(name, dir)?;
    let mut doc = parse_toml_document(&raw)?;
    edit(&mut doc)?;
    let text = restore_line_endings(&raw, doc.to_string());
    let profile = check_profile_text(name, &path, &text, Figment::new(), multicall_hook)?;
    let path = write_profile_text(name, dir, &text, WriteMode::Replace)?;
    Ok((path, profile))
}

/// Sets ONLY `mcp_signer_default.account` in the profile's on-disk TOML
/// document, through `edit_profile_on_disk`.
///
/// This is the persistence half of `profile enroll-signer`'s
/// placeholder-population step. It replaces only the placeholder: an account
/// that is already pinned is the signer identity of the profile. The same
/// address is accepted, so an interrupted enrollment can continue.
///
/// # Errors
///
/// - [`ProfileSaveError::SignerAlreadyPinned`] when the file names another
///   account.
/// - [`ProfileSaveError::Load`] when the file has no string
///   `mcp_signer_default.account`.
/// - The errors of `edit_profile_on_disk`.
pub fn pin_signer_account_on_disk(
    name: &str,
    dir: &Path,
    account: &str,
) -> Result<PathBuf, ProfileSaveError> {
    edit_profile_on_disk(name, dir, None, |doc| {
        let stored = doc
            .get_mut("mcp_signer_default")
            .and_then(|table| table.get_mut("account"))
            .and_then(toml_edit::Item::as_value_mut)
            .filter(|value| value.is_str())
            .ok_or_else(|| ProfileLoadError::SignerRefUnreadable {
                detail: "the profile file's [mcp_signer_default] has no string 'account' key"
                    .to_owned(),
            })?;
        match stored.as_str() {
            Some(current) if current == account => {}
            Some(SIGNER_PLACEHOLDER_ACCOUNT) => {
                let mut pinned = toml_edit::Value::from(account);
                *pinned.decor_mut() = stored.decor().clone();
                *stored = pinned;
            }
            _ => return Err(ProfileSaveError::SignerAlreadyPinned),
        }
        Ok(())
    })
    .map(|(path, _)| path)
}

/// Sets ONLY `pool_master_key_id` and `[pool_config]` in the profile's
/// on-disk TOML document, through `edit_profile_on_disk`.
///
/// This is the persistence half of `pool init`. Both keys are replaced
/// wholesale: a re-initialization (`pool init --force`) overwrites any previous
/// pool bookkeeping rather than merging with it.
///
/// # Errors
///
/// - [`ProfileSaveError::Serialize`] on TOML value conversion failure.
/// - The errors of `edit_profile_on_disk`.
pub fn set_pool_state_on_disk(
    name: &str,
    dir: &Path,
    pool_master_key_id: &super::schema::KeyringEntryRef,
    pool_config: &super::schema::PoolConfig,
) -> Result<PathBuf, ProfileSaveError> {
    let mut tables = toml::Table::new();
    tables.insert(
        POOL_MASTER_KEY.to_owned(),
        toml::Value::try_from(pool_master_key_id)?,
    );
    tables.insert(
        POOL_CONFIG_KEY.to_owned(),
        toml::Value::try_from(pool_config)?,
    );
    edit_profile_on_disk(name, dir, None, |doc| {
        place_fragment(doc, &pool_fragment(&tables)?);
        Ok(())
    })
    .map(|(path, _)| path)
}

/// Canonical-directory wrapper for [`set_provider_credential_on_disk`].
///
/// # Errors
///
/// See [`set_provider_credential_on_disk`]; additionally
/// [`ProfileSaveError::NoStateDir`] when the OS-conventional profile
/// directory cannot be determined.
pub fn set_provider_credential(
    name: &str,
    role: ProviderRole,
    credential: &KeyringEntryRef,
    placement: &RpcCredentialPlacement,
) -> Result<PathBuf, ProfileSaveError> {
    set_provider_credential_on_disk(
        name,
        &default_profile_dir().map_err(ProfileSaveError::NoStateDir)?,
        role,
        credential,
        placement,
    )
}

/// Adds ONLY `credential` and `placement` to the `[providers.<role>]` table
/// of the profile's on-disk TOML document, through `edit_profile_on_disk`.
///
/// This is the persistence half of `profile enroll-rpc-credential`. The two
/// keys follow the record's last key as inline tables: `credential = { service
/// = "...", account = "..." }` and `placement = { kind = "...", name = "..." }`,
/// with no `name` for a path placement.
///
/// The record may be a `[providers.<role>]` table or an inline table. It
/// must exist and hold neither key: the command adds a reference to a record
/// the operator wrote and never replaces one.
///
/// # Errors
///
/// - [`ProfileSaveError::ProviderRecordRefused`] when the file lacks
///   `[providers.<role>]` or already sets `credential` or `placement`.
/// - The errors of `edit_profile_on_disk`.
pub fn set_provider_credential_on_disk(
    name: &str,
    dir: &Path,
    role: ProviderRole,
    credential: &KeyringEntryRef,
    placement: &RpcCredentialPlacement,
) -> Result<PathBuf, ProfileSaveError> {
    let refused = |problem| ProfileSaveError::ProviderRecordRefused {
        field: role.record_field(),
        problem,
    };
    edit_profile_on_disk(name, dir, None, |doc| {
        let record = doc
            .get_mut("providers")
            .and_then(|providers| providers.get_mut(role.as_str()))
            .filter(|record| record.is_table_like())
            .ok_or_else(|| {
                refused(
                    "is missing from the profile file; add it with operator and host, then run \
                     the command again",
                )
            })?;
        let names_credential = record.as_table_like().is_some_and(|table| {
            table.contains_key("credential") || table.contains_key("placement")
        });
        if names_credential {
            return Err(refused(
                "already names a credential or a placement; run the command again",
            ));
        }
        let credential = credential_inline_table(credential);
        let placement = placement_inline_table(placement);
        if let Some(inline) = record.as_inline_table_mut() {
            // The space before an inline table's closing brace is the suffix of
            // its last value; it moves to the new last value so the existing
            // pairs keep their exact text.
            let closing = inline.iter_mut().last().and_then(|(_, value)| {
                let decor = value.decor_mut();
                let suffix = decor.suffix().cloned();
                decor.set_suffix("");
                suffix
            });
            inline.insert("credential", credential.into());
            inline.insert("placement", placement.into());
            if let (Some(closing), Some(last)) = (closing, inline.get_mut("placement")) {
                last.decor_mut().set_suffix(closing);
            }
        } else if let Some(table) = record.as_table_like_mut() {
            table.insert("credential", toml_edit::value(credential));
            table.insert("placement", toml_edit::value(placement));
        }
        Ok(())
    })
    .map(|(path, _)| path)
}

/// Gives `rendered` the line endings of `raw`, as [`edit_profile_on_disk`]
/// describes.
fn restore_line_endings(raw: &str, rendered: String) -> String {
    if uses_crlf_throughout(raw) {
        rendered.replace("\r\n", "\n").replace('\n', "\r\n")
    } else {
        rendered
    }
}

/// Whether `text` holds at least one CRLF and no LF without a CR before it.
fn uses_crlf_throughout(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut saw_crlf = false;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' {
            if index == 0 || bytes[index - 1] != b'\r' {
                return false;
            }
            saw_crlf = true;
        }
    }
    saw_crlf
}

/// A credential reference as the inline table the loader decodes:
/// `{ service = "...", account = "..." }`.
fn credential_inline_table(credential: &KeyringEntryRef) -> toml_edit::InlineTable {
    let mut table = toml_edit::InlineTable::new();
    table.insert("service", credential.service.as_str().into());
    table.insert("account", credential.account.as_str().into());
    table
}

/// A placement as the inline table of its serde form: `kind`, then `name`
/// for a header or query placement.
fn placement_inline_table(placement: &RpcCredentialPlacement) -> toml_edit::InlineTable {
    let (kind, name) = match placement {
        RpcCredentialPlacement::Header { name } => ("header", Some(name)),
        RpcCredentialPlacement::Query { name } => ("query", Some(name)),
        RpcCredentialPlacement::Path {} => ("path", None),
    };
    let mut table = toml_edit::InlineTable::new();
    table.insert("kind", kind.into());
    if let Some(name) = name {
        table.insert("name", name.as_str().into());
    }
    table
}

/// A refusal or I/O failure while applying a profile fragment.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileFragmentError {
    /// The fragment contains a key outside the allowed set.
    #[error("the fragment names a protected profile field")]
    KeyRefused,
    /// The fragment is not valid TOML.
    #[error("the profile fragment is not valid TOML")]
    Syntax,
    /// The stored file cannot be loaded or changed, or the candidate fails the
    /// profile loader.
    #[error("the candidate profile fails validation: {0}")]
    Load(#[from] ProfileLoadError),
    /// Another command holds the profile lock.
    #[error("{PROFILE_BUSY_REASON}; run the command again")]
    Busy,
    /// The profile cannot be saved for a reason that no other variant names.
    #[error("the profile fragment cannot be persisted: {0}")]
    Save(#[source] ProfileSaveError),
}

impl From<ProfileSaveError> for ProfileFragmentError {
    fn from(error: ProfileSaveError) -> Self {
        match error {
            ProfileSaveError::Busy => Self::Busy,
            ProfileSaveError::Load(error) | ProfileSaveError::DeletionPending(error) => {
                Self::Load(error)
            }
            ProfileSaveError::InvalidName { reason } => {
                Self::Load(ProfileLoadError::InvalidName { reason })
            }
            error => Self::Save(error),
        }
    }
}

/// Replaces allowed fields with a fragment through `edit_profile_on_disk`.
///
/// Only `oracle_provider_url`, `providers`, and `remote_approval` are accepted.
/// Each supplied field replaces its whole stored value. Other text stays intact.
/// The returned profile is what the written file states, without runtime
/// overlays.
///
/// # Errors
/// Refuses malformed TOML, protected keys, loader failures, a held profile
/// lock, and filesystem errors.
pub fn apply_fragment_on_disk(
    name: &str,
    dir: &Path,
    fragment: &str,
    multicall_hook: Option<&dyn MulticallRegistryHook>,
) -> Result<Profile, ProfileFragmentError> {
    let fragment = fragment
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| ProfileFragmentError::Syntax)?;
    if fragment
        .iter()
        .any(|(key, _)| !matches!(key, "oracle_provider_url" | "providers" | "remote_approval"))
    {
        return Err(ProfileFragmentError::KeyRefused);
    }
    let (_, profile) = edit_profile_on_disk(name, dir, multicall_hook, |doc| {
        place_fragment(doc, &fragment);
        Ok(())
    })?;
    Ok(profile)
}

/// Replaces each top-level key of `doc` that `fragment` names with the value
/// the fragment gives it.
///
/// Comments of the stored file stay: those before a replaced value, unless both
/// are tables and the fragment brings its own, and those at the end of the
/// file, which come before a table that is added behind them.
fn place_fragment(doc: &mut toml_edit::DocumentMut, fragment: &toml_edit::DocumentMut) {
    let adds_table = fragment
        .iter()
        .any(|(key, value)| value.is_table() && !doc.contains_key(key));
    let mut trailing = adds_table.then(|| {
        let trailing = doc.trailing().as_str().unwrap_or_default().to_owned();
        doc.set_trailing("");
        trailing
    });
    for (key, value) in fragment.iter() {
        let mut replacement = value.clone();
        let mut comment = comment_before(doc, key);
        if let Some(table) = replacement.as_table_mut() {
            let brings_own = comment_before(fragment, key).is_some();
            match doc.get(key).and_then(toml_edit::Item::as_table) {
                Some(_) if brings_own => comment = None,
                Some(stored) if !stored.is_implicit() && !table.is_implicit() => {
                    *table.decor_mut() = stored.decor().clone();
                    comment = None;
                }
                // The comment stands at the key and is written before the header.
                None if !table.is_implicit() && comment.is_some() => {
                    if !brings_own {
                        table.decor_mut().set_prefix("");
                    }
                    comment = None;
                }
                _ => {}
            }
        }
        let before_header = if doc.contains_key(key) {
            &mut comment
        } else {
            &mut trailing
        };
        place_fragment_tables(&mut replacement, before_header);
        doc[key] = replacement;
        // No header took the comment, so it stands before the key.
        if let (Some(comment), Some(mut key)) = (comment, doc.key_mut(key)) {
            *key.leaf_decor_mut() = toml_edit::Decor::new(comment, " ");
        }
    }
}

/// The text before the top-level entry `key` of `doc`, when it holds a comment.
/// It stands before the first header of a table and before the key of another
/// value.
fn comment_before(doc: &toml_edit::DocumentMut, key: &str) -> Option<String> {
    let (key, item) = doc.get_key_value(key)?;
    let text = match item.as_table() {
        Some(table) => table_prefix(first_header(table)?),
        None => key.leaf_decor().prefix()?.as_str()?,
    };
    text.contains('#').then(|| text.to_owned())
}

/// The first table in `table` that has a header in the file: `table` itself, or
/// a table below it when only that one is written, as `[providers.primary]`.
fn first_header(table: &toml_edit::Table) -> Option<&toml_edit::Table> {
    if !table.is_implicit() {
        return Some(table);
    }
    table
        .iter()
        .find_map(|(_, child)| first_header(child.as_table()?))
}

/// The text before the header of `table`: blank lines and comments.
fn table_prefix(table: &toml_edit::Table) -> &str {
    table
        .decor()
        .prefix()
        .and_then(toml_edit::RawString::as_str)
        .unwrap_or_default()
}

/// Removes the table `key` from `doc`.
///
/// Comments before it move to the end of the file: [`place_fragment`] can have
/// put the last comments of the operator there.
fn remove_table(doc: &mut toml_edit::DocumentMut, key: &str) {
    let comment = comment_before(doc, key);
    doc.remove(key);
    if let Some(comment) = comment {
        let trailing = doc.trailing().as_str().unwrap_or_default();
        doc.set_trailing(format!("{comment}{trailing}"));
    }
}

/// Clears the position every table in `item` had in its fragment, so that it
/// renders where its key stands, and puts `trailing` before the first header.
fn place_fragment_tables(item: &mut toml_edit::Item, trailing: &mut Option<String>) {
    match item {
        toml_edit::Item::Table(table) => place_fragment_table(table, trailing),
        toml_edit::Item::ArrayOfTables(tables) => {
            for table in tables.iter_mut() {
                place_fragment_table(table, trailing);
            }
        }
        _ => {}
    }
}

/// [`place_fragment_tables`] for one table and the tables in it.
fn place_fragment_table(table: &mut toml_edit::Table, trailing: &mut Option<String>) {
    table.set_position(None);
    if !table.is_implicit()
        && let Some(trailing) = trailing.take()
    {
        let prefix = format!("{trailing}{}", table_prefix(table));
        table.decor_mut().set_prefix(prefix);
    }
    for (_, child) in table.iter_mut() {
        place_fragment_tables(child, trailing);
    }
}

/// Errors produced when saving a profile.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileSaveError {
    /// A deletion record prevents recreating or changing this profile.
    #[error(transparent)]
    DeletionPending(ProfileLoadError),
    /// The profile name is not safe to use as a filesystem path component.
    ///
    /// The write half enforces the same rule as the read half
    /// ([`ProfileLoadError::InvalidName`]): a name is validated before it is
    /// joined into a destination path, so no file outside the profile
    /// directory can be created or patched.
    #[error("the profile name is not a valid profile name: {reason}")]
    InvalidName {
        /// Why it was rejected. The rejected name is not kept.
        reason: &'static str,
    },
    /// The OS-conventional state directory could not be determined.
    #[error("could not determine profile directory: {0}")]
    NoStateDir(#[from] super::schema::StateDirError),
    /// Serialization to TOML failed.
    #[error("failed to serialize profile to TOML: {0}")]
    Serialize(#[from] toml::ser::Error),
    /// An I/O error occurred.
    #[error("I/O error writing profile: {0}")]
    Io(std::io::Error),
    /// The lock file of the profile cannot be opened, locked or inspected, or
    /// something other than a regular file stands at its place. Nothing is
    /// written.
    #[error("the lock file `<name>.profile.lock` of the profile cannot be used: {kind}")]
    LockUnusable {
        /// The kind of the I/O error. Its text is not kept.
        kind: std::io::ErrorKind,
    },
    /// Another command holds the profile lock.
    #[error("{PROFILE_BUSY_REASON}; run the command again")]
    Busy,
    /// The stored file or the text a change would write does not load, or the
    /// profiles cannot be listed. Nothing is written.
    #[error(transparent)]
    Load(ProfileLoadError),
    /// The file names a signer other than the one to pin.
    #[error("the profile already names another signer")]
    SignerAlreadyPinned,
    /// The provider record that a credential reference goes into is missing, or
    /// it already names a credential or a placement. Nothing is written.
    #[error("[{field}] {problem}")]
    ProviderRecordRefused {
        /// The table of the record, such as `providers.primary`.
        field: &'static str,
        /// What is wrong with it and what to do. Holds no text of the file.
        problem: &'static str,
    },
    /// Another profile uses the state files that belong to the new name.
    #[error(
        "profile `{other}` already uses the state files this name would use; choose another --profile name"
    )]
    StateNameTaken {
        /// The profile that uses them.
        other: String,
    },
    /// The destination profile file already exists.
    ///
    /// Produced by [`save_new_to_dir`], whose no-clobber persist makes the
    /// refusal atomic (no check-then-write window). [`save_new_or_equal_to_dir`]
    /// and [`check_new_or_equal_in_dir`] return it only for a destination that
    /// differs from the file the save would write.
    #[error("profile file already exists at '{path}'")]
    AlreadyExists {
        /// The destination path that already exists.
        path: PathBuf,
    },
}

impl From<ProfileLoadError> for ProfileSaveError {
    fn from(error: ProfileLoadError) -> Self {
        match error {
            ProfileLoadError::DeletionPending { .. } => Self::DeletionPending(error),
            ProfileLoadError::InvalidName { reason } => Self::InvalidName { reason },
            error => Self::Load(error),
        }
    }
}

impl ProfileSaveError {
    /// Maps a refusal that the operator can resolve to its validation error, a
    /// loader refusal under the loader's own code.
    ///
    /// `None` is an unknown profile directory, an unusable lock file, a failed
    /// write or a failed serialization. [`Self::to_wallet_error`] reports it with the operation.
    #[must_use]
    pub fn to_validation_error(&self) -> Option<crate::error::ValidationError> {
        use crate::error::ValidationError;
        match self {
            Self::DeletionPending(error) | Self::Load(error) => Some(error.to_validation_error()),
            Self::InvalidName { reason } => {
                Some(ProfileLoadError::InvalidName { reason }.to_validation_error())
            }
            Self::Busy => Some(ValidationError::ProfileBusy),
            Self::SignerAlreadyPinned => Some(ValidationError::ProfileSignerAlreadyPinned),
            Self::StateNameTaken { other } => Some(ValidationError::ProfileStateNameTaken {
                other: other.clone(),
            }),
            Self::AlreadyExists { .. } => Some(ValidationError::ProfileAlreadyExists),
            Self::ProviderRecordRefused { .. } => Some(ValidationError::ConfigInvalid {
                component: "profile",
                reason: self.to_string(),
            }),
            Self::NoStateDir(_) | Self::Serialize(_) | Self::Io(_) | Self::LockUnusable { .. } => {
                None
            }
        }
    }

    /// The error a command reports when `operation`, which saves a profile,
    /// fails.
    ///
    /// A refusal of [`Self::to_validation_error`] comes back unchanged. Any other
    /// error reads `<operation>: <cause>`. A failed write, an unusable lock file
    /// and an unknown profile directory report `io.profile_save`, a failed
    /// serialization `internal.unexpected_state`. A failed write does not show that the old
    /// file is still in place: the flush of the directory follows the rename.
    #[must_use]
    pub fn to_wallet_error(&self, operation: &str) -> crate::error::WalletError {
        use crate::error::{InternalError, IoSource, WalletError};
        if let Some(refusal) = self.to_validation_error() {
            return WalletError::Validation(refusal);
        }
        match self {
            Self::Io(_) | Self::LockUnusable { .. } | Self::NoStateDir(_) => WalletError::Io {
                source_kind: IoSource::ProfileSave,
                message: format!("{operation}: {}", self.cause()).into(),
            },
            // Only `Serialize` gets here: the refusals returned above. They are
            // named so that a new variant does not compile without a decision.
            Self::Serialize(_)
            | Self::DeletionPending(_)
            | Self::InvalidName { .. }
            | Self::Busy
            | Self::Load(_)
            | Self::SignerAlreadyPinned
            | Self::ProviderRecordRefused { .. }
            | Self::StateNameTaken { .. }
            | Self::AlreadyExists { .. } => WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("{operation}: {}", self.cause()),
            }),
        }
    }

    /// Why the save failed, for a message that names the operation itself: the
    /// kind of an I/O error, a fixed text for [`Self::NoStateDir`], otherwise the
    /// text of the error.
    #[must_use]
    pub fn cause(&self) -> String {
        match self {
            // The error's own text can name the full path of the temporary file.
            Self::Io(error) => error.kind().to_string(),
            Self::NoStateDir(_) => "could not determine the profile directory".to_owned(),
            _ => self.to_string(),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// CLI overlay support
// ─────────────────────────────────────────────────────────────────────────────

/// Loads a profile with an additional programmatic overlay map (highest
/// priority source).
///
/// The overlay keys pass the same class check as the environment overlay,
/// described in [`load`].
///
/// # Multicall guard
///
/// Pass `multicall_hook: Some(&registry)` when the caller has a
/// [`MulticallRegistryHook`] instance.  The same guard as in [`load`] applies.
/// Pass `None` when multicall is not in use.
///
/// # Errors
///
/// See [`ProfileLoadError`] for the full list of failure modes.
pub fn load_with_overlay(
    name: &str,
    overlay: HashMap<&'static str, serde_json::Value>,
    multicall_hook: Option<&dyn MulticallRegistryHook>,
) -> Result<Profile, ProfileLoadError> {
    load_with_overlay_from_dir(name, &default_profile_dir()?, overlay, multicall_hook)
}

/// Loads a profile from an explicit directory with a CLI overlay.
///
/// The environment and programmatic overlays are checked together against the
/// overlay classes described in [`load`].
///
/// # Multicall guard
///
/// Pass `multicall_hook: Some(&registry)` when the caller has a
/// [`MulticallRegistryHook`] instance.  The same guard as in [`load_from_path`] applies.
/// Pass `None` when multicall is not in use.
///
/// # Errors
///
/// See [`ProfileLoadError`] for the full list of failure modes.
pub fn load_with_overlay_from_dir(
    name: &str,
    profile_dir: &Path,
    overlay: HashMap<&'static str, serde_json::Value>,
    multicall_hook: Option<&dyn MulticallRegistryHook>,
) -> Result<Profile, ProfileLoadError> {
    let path = stored_profile_path(name, profile_dir)?;

    load_from_path_with_overlays(
        name,
        &path,
        Figment::new()
            .merge(Env::prefixed(ENV_PREFIX))
            .merge(Serialized::defaults(overlay)),
        multicall_hook,
    )
}

/// Loads the `default` profile, or returns a synthetic testnet profile if no
/// profile file exists yet.
///
/// This is the startup convenience path for `stellar-agent-mcp`.  On first run,
/// before the operator has created any profile, the MCP server falls back to a
/// minimal testnet configuration so that it can still serve `stellar_balances`
/// requests against the testnet RPC endpoint.
///
/// The fallback is the testnet profile that `Profile::builder_testnet` builds
/// for the name `default` with the default keyring coordinates, with the
/// [`crate::profile::schema::PolicyEngineKind::Noop`] policy engine.
///
/// The returned [`ProfileOrigin`] says which arm answered: a `default.toml`
/// that exists is [`ProfileOrigin::Persisted`], and only the synthesized
/// fallback is [`ProfileOrigin::Synthesized`]. The audit binding check keys
/// on it through [`ProfileOrigin::binding_check`].
///
/// # Errors
///
/// Returns [`ProfileLoadError::NoStateDir`] if [`default_profile_dir`] cannot
/// determine the profile directory (see
/// [`crate::profile::schema::canonical_data_root`] for production and
/// `test`/`test-helpers` rules), or any other [`ProfileLoadError`] if
/// `default.toml` exists and fails to load.
pub fn load_default_or_testnet_fallback() -> Result<(Profile, ProfileOrigin), ProfileLoadError> {
    load_default_or_testnet_fallback_from_dir(&default_profile_dir()?)
}

/// [`load_default_or_testnet_fallback`] over an explicit profile directory.
///
/// # Errors
///
/// Returns an error if the `default.toml` in `profile_dir` exists but fails to
/// load.
pub fn load_default_or_testnet_fallback_from_dir(
    profile_dir: &Path,
) -> Result<(Profile, ProfileOrigin), ProfileLoadError> {
    // No multicall registry is available on the testnet-fallback path.
    match load_from_dir("default", profile_dir, None) {
        Ok(profile) => Ok((profile, ProfileOrigin::Persisted)),
        Err(ProfileLoadError::NotFound) => Ok((
            synthesise_default_first_run_profile(),
            ProfileOrigin::Synthesized,
        )),
        Err(e) => Err(e),
    }
}

/// Where a loaded profile came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileOrigin {
    /// Loaded from a profile file.
    Persisted,
    /// Synthesized in memory because no profile file exists.
    Synthesized,
}

impl ProfileOrigin {
    /// The audit binding check a keyed writer applies to a profile of this
    /// origin.
    ///
    /// A persisted profile records an absent binding; a synthesized one only
    /// compares, so a profile held only in memory leaves the coordinate
    /// unrecorded.
    #[must_use]
    pub fn binding_check(self) -> crate::audit_log::BindingCheck {
        match self {
            Self::Persisted => crate::audit_log::BindingCheck::Enforce,
            Self::Synthesized => crate::audit_log::BindingCheck::CheckOnly,
        }
    }
}

/// Synthesises the first-run testnet fallback profile.
///
/// Returns a profile with `policy.engine = Noop` so that `WalletServer::new`
/// can succeed without an owner-key keyring entry.  See
/// [`load_default_or_testnet_fallback`].
///
/// The asymmetry between this fallback and a newly-minted profile is
/// intentional: newly-minted profiles default to `V1`, but the synthesised
/// first-run fallback retains `Noop` because no owner-key has been minted yet.
/// V1 setup requires an enrolled owner key, an attestation key, and an
/// existing policy file signed with `sign-policy`. MCP payment simulation
/// requires a nonce key. MCP signing requires an audit key and an enrolled signer.
/// The CLI reference's `profile init` entry links the complete setup sequence.
///
/// # Design note
///
/// The synthesised profile is never persisted: it is in-memory only for the
/// duration of the current process.  A newly-initialised deployment creates
/// an explicit `default.toml` via `stellar-agent profile init` (which writes
/// `engine = "v1"` by default, or `engine = "noop"` with `--engine noop`);
/// from that point the fallback arm is no longer taken.
pub(super) fn synthesise_default_first_run_profile() -> Profile {
    let signer = super::schema::KeyringEntryRef::default_signer("default");
    let nonce = super::schema::KeyringEntryRef::default_nonce("default");
    Profile::builder_testnet(
        &signer.service,
        &signer.account,
        &nonce.service,
        &nonce.account,
    )
    .with_profile_name("default")
    .with_noop_engine()
    .build()
}

// ─────────────────────────────────────────────────────────────────────────────
// Internal deserialization helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Lightweight version-check struct for pre-validation before full extraction.
#[derive(serde::Deserialize)]
struct RawVersion {
    version: u32,
}

/// The chain and protection setting read from the profile file alone; overlays
/// never reach them.
#[derive(serde::Deserialize)]
struct OnDiskIdentity {
    chain_id: Caip2,
    #[serde(default)]
    protections: Option<ProtectionSetting>,
}

/// Reads the wallet key references the profile file names, without overlays.
///
/// Each field of [`WALLET_KEY_REFERENCE_FIELDS`] is decoded on its own and a
/// malformed one is skipped, so this read never refuses a file the merged
/// extraction accepts.
fn file_wallet_key_references(path: &Path) -> Result<Vec<KeyringEntryRef>, ProfileLoadError> {
    let body = read_profile_toml(path)?;
    wallet_key_references_from_toml(&body)
}

fn wallet_key_references_from_toml(body: &str) -> Result<Vec<KeyringEntryRef>, ProfileLoadError> {
    let fields: serde_json::Map<String, serde_json::Value> = Figment::new()
        .merge(Toml::string(body))
        .extract()
        .map_err(extraction_error)?;
    Ok(WALLET_KEY_REFERENCE_FIELDS
        .iter()
        .filter_map(|field| fields.get(*field))
        .filter_map(|value| serde_json::from_value(value.clone()).ok())
        .collect())
}

/// The wallet key references the provider credential rules compare against:
/// those of `profile` followed by those the file alone names.
fn wallet_refs_with_file<'a>(
    profile: &'a Profile,
    file_refs: &'a [KeyringEntryRef],
) -> Vec<&'a KeyringEntryRef> {
    profile
        .wallet_key_references()
        .into_iter()
        .flatten()
        .chain(file_refs)
        .collect()
}

/// Canonical-directory wrapper for [`check_provider_credential_for_write_in_dir`].
///
/// # Errors
///
/// See [`check_provider_credential_for_write_in_dir`]; additionally
/// [`ProfileLoadError::NoStateDir`] when the OS-conventional profile directory
/// cannot be determined.
pub fn check_provider_credential_for_write(
    name: &str,
    profile: &Profile,
    role: ProviderRole,
    credential: &KeyringEntryRef,
    placement: &RpcCredentialPlacement,
) -> Result<(), ProfileLoadError> {
    check_provider_credential_for_write_in_dir(
        name,
        &default_profile_dir()?,
        profile,
        role,
        credential,
        placement,
    )
}

/// Runs the loader's credential checks on a provider record of `role` that a
/// caller is about to write into the profile file `name` in `dir`.
///
/// `profile` is the loaded profile. The checks are the loader's credential
/// checks in the loader's order, against the role's merged endpoint URL and
/// the wallet key references of both the loaded profile and the file alone,
/// the same references the loader compares. A record that passes loads.
///
/// # Errors
///
/// - [`ProfileLoadError::InvalidName`] when `name` is not safe as a path
///   component.
/// - [`ProfileLoadError::TomlSyntax`] when the file is not valid TOML.
/// - [`ProfileLoadError::Extraction`] when the file cannot be read or does not
///   match the schema.
/// - [`ProfileLoadError::InvalidProviderAttestation`] with the refused field,
///   including [`ProviderAttestationRejection::UrlRequired`] when the role has
///   no endpoint URL.
pub fn check_provider_credential_for_write_in_dir(
    name: &str,
    dir: &Path,
    profile: &Profile,
    role: ProviderRole,
    credential: &KeyringEntryRef,
    placement: &RpcCredentialPlacement,
) -> Result<(), ProfileLoadError> {
    guard_name_for_load(name)?;
    ensure_no_deletion_record(name, dir)?;
    let file_refs =
        file_wallet_key_references(&dir.join(format!("{name}.{PROFILE_FILE_EXTENSION}")))?;
    let invalid = |source| ProfileLoadError::InvalidProviderAttestation {
        name: name.to_owned(),
        source,
    };
    let url = profile.role_url(role).ok_or_else(|| {
        invalid(ProviderAttestationError {
            field: role.record_field(),
            reason: ProviderAttestationRejection::UrlRequired {
                url_field: role.url_field(),
            },
        })
    })?;
    check_provider_credential(
        role,
        credential,
        placement,
        url,
        &wallet_refs_with_file(profile, &file_refs),
    )
    .map_err(invalid)
}

/// The merged endpoint URLs of the three roles.
struct RoleUrls<'a> {
    primary: &'a str,
    secondary: Option<&'a str>,
    oracle: Option<&'a str>,
}

/// One provider record as the file states it, before the role checks.
struct DecodedRecord {
    operator: String,
    host: String,
    independent_of_primary: bool,
    credential: Option<KeyringEntryRef>,
    placement: Option<RpcCredentialPlacement>,
}

/// Checks the `providers` table and returns the validated records.
///
/// The checks run in a fixed order and the first refusal wins:
///
/// 1. The container is a table with no key besides `primary`, `secondary`,
///    and `oracle`.
/// 2. The primary record: its decode, the credential pairing, the
///    reserved-entry rule, its operator, its host against `rpc_url`, and the
///    credential endpoint rules.
/// 3. For the secondary, then the oracle record: its decode, the credential
///    pairing, the reserved-entry rule, the endpoint presence, its operator,
///    its host, the credential endpoint rules, the protected independence
///    assertion, and the distinct primary host.
/// 4. On protected profiles, a primary record when a secondary or oracle URL is set.
/// 5. On protected profiles, a secondary or oracle operator other than the primary's.
fn validate_providers(
    raw: Option<&serde_json::Value>,
    requirements: ProtectionRequirements,
    urls: &RoleUrls<'_>,
    wallet_refs: &[&KeyringEntryRef],
) -> Result<Option<Providers>, ProviderAttestationError> {
    use ProviderAttestationRejection as Reason;
    let reject = |field, reason| ProviderAttestationError { field, reason };
    let table = raw
        .map(|value| {
            value
                .as_object()
                .ok_or_else(|| reject("providers", Reason::InvalidContainer))
        })
        .transpose()?;
    if let Some(table) = table
        && table
            .keys()
            .any(|key| !matches!(key.as_str(), "primary" | "secondary" | "oracle"))
    {
        return Err(reject("providers", Reason::InvalidContainer));
    }
    let record_of = |role: ProviderRole| {
        table
            .and_then(|table| table.get(role.as_str()))
            .map(|value| decode_provider_record(value, role))
            .transpose()
    };

    let mut primary = None;
    if let Some(record) = record_of(ProviderRole::Primary)? {
        check_record_credential(&record, ProviderRole::Primary, wallet_refs)?;
        check_record_endpoint(&record, ProviderRole::Primary, urls.primary)?;
        primary = Some(PrimaryProviderRecord {
            operator: record.operator,
            host: record.host,
            credential: record.credential,
            placement: record.placement,
        });
    }

    let mut providers = Providers {
        primary,
        ..Providers::default()
    };
    for (role, url, slot) in [
        (
            ProviderRole::Secondary,
            urls.secondary,
            &mut providers.secondary,
        ),
        (ProviderRole::Oracle, urls.oracle, &mut providers.oracle),
    ] {
        let record = record_of(role)?;
        if let Some(record) = &record {
            check_record_credential(record, role, wallet_refs)?;
        }
        let url_field = role.url_field();
        let (record, url) = match (record, url) {
            (None, None) => continue,
            (Some(_), None) => {
                return Err(reject(
                    role.record_field(),
                    Reason::UrlRequired { url_field },
                ));
            }
            (None, Some(_)) if requirements.is_protected() => {
                return Err(reject(
                    role.record_field(),
                    Reason::MissingRecord { url_field },
                ));
            }
            (None, Some(_)) => continue,
            (Some(record), Some(url)) => (record, url),
        };
        check_record_endpoint(&record, role, url)?;
        check_provider_record_independence(
            role,
            record.independent_of_primary,
            url,
            urls.primary,
            requirements,
        )?;
        *slot = Some(ProviderRecord {
            operator: record.operator,
            host: record.host,
            independent_of_primary: record.independent_of_primary,
            credential: record.credential,
            placement: record.placement,
        });
    }

    if requirements.is_protected() {
        let Some(primary) = &providers.primary else {
            if urls.secondary.is_some() || urls.oracle.is_some() {
                return Err(reject("providers.primary", Reason::PrimaryRecordRequired));
            }
            return Ok(raw.map(|_| providers));
        };
        for (role, record) in [
            (ProviderRole::Secondary, &providers.secondary),
            (ProviderRole::Oracle, &providers.oracle),
        ] {
            if let Some(record) = record {
                check_provider_operator_distinct(role, &record.operator, &primary.operator)?;
            }
        }
    }
    Ok(raw.map(|_| providers))
}

/// Checks that a record names a credential and a placement together, and
/// that the credential is no wallet key's entry.
fn check_record_credential(
    record: &DecodedRecord,
    role: ProviderRole,
    wallet_refs: &[&KeyringEntryRef],
) -> Result<(), ProviderAttestationError> {
    use ProviderAttestationRejection as Reason;
    let reject = |field, reason| ProviderAttestationError { field, reason };
    match (&record.credential, &record.placement) {
        (Some(_), None) => Err(reject(
            role.credential_field(),
            Reason::IncompleteCredential {
                missing_field: "placement",
            },
        )),
        (None, Some(_)) => Err(reject(
            role.placement_field(),
            Reason::IncompleteCredential {
                missing_field: "credential",
            },
        )),
        (Some(credential), Some(_))
            if rpc_credential_entry_is_reserved(credential, wallet_refs) =>
        {
            Err(reject(
                role.credential_field(),
                Reason::ReservedCredentialEntry,
            ))
        }
        _ => Ok(()),
    }
}

/// Checks a record's operator and host against the role's endpoint URL, then
/// the endpoint rules of a record that names a credential.
fn check_record_endpoint(
    record: &DecodedRecord,
    role: ProviderRole,
    url: &str,
) -> Result<(), ProviderAttestationError> {
    check_provider_record_operator_and_host(role, &record.operator, &record.host, url)?;
    if let (Some(_), Some(placement)) = (&record.credential, &record.placement) {
        check_rpc_credential_endpoint(role, url, placement)?;
    }
    Ok(())
}

// Decode each member without carrying serde's input-bearing diagnostics.
fn decode_provider_record(
    value: &serde_json::Value,
    role: ProviderRole,
) -> Result<DecodedRecord, ProviderAttestationError> {
    use ProviderAttestationRejection as Reason;
    let reject = |field, reason| ProviderAttestationError { field, reason };
    let shape = || reject(role.record_field(), Reason::InvalidShape);
    let table = value.as_object().ok_or_else(shape)?;
    if table.keys().any(|key| {
        !matches!(
            key.as_str(),
            "operator" | "host" | "independent_of_primary" | "credential" | "placement"
        )
    }) {
        return Err(shape());
    }
    let text = |key: &str| match table.get(key) {
        Some(value) => value.as_str().map(str::to_owned).ok_or_else(shape),
        None => Ok(String::new()),
    };
    let operator = text("operator")?;
    let host = text("host")?;
    let independent_of_primary = match (role, table.get("independent_of_primary")) {
        (_, None) => false,
        (ProviderRole::Primary, Some(_)) => {
            return Err(reject(
                role.independence_field(),
                Reason::PrimaryIndependence,
            ));
        }
        (_, Some(value)) => value.as_bool().ok_or_else(shape)?,
    };
    let credential = table
        .get("credential")
        .map(|value| {
            decode_credential(value).map_err(|reason| reject(role.credential_field(), reason))
        })
        .transpose()?;
    let placement = table
        .get("placement")
        .map(|value| {
            decode_placement(value).map_err(|reason| reject(role.placement_field(), reason))
        })
        .transpose()?;
    if let Some(placement) = &placement {
        check_rpc_credential_placement(placement)
            .map_err(|reason| reject(role.placement_name_field(), reason))?;
    }
    Ok(DecodedRecord {
        operator,
        host,
        independent_of_primary,
        credential,
        placement,
    })
}

/// Decodes a credential reference: a table with exactly the string keys
/// `service` and `account`, both passing [`check_rpc_credential_entry`].
fn decode_credential(
    value: &serde_json::Value,
) -> Result<KeyringEntryRef, ProviderAttestationRejection> {
    let invalid = || ProviderAttestationRejection::InvalidCredential;
    let table = value.as_object().ok_or_else(invalid)?;
    if table.len() != 2 {
        return Err(invalid());
    }
    let text = |key: &str| {
        table
            .get(key)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(invalid)
    };
    let entry = KeyringEntryRef::new(text("service")?, text("account")?);
    check_rpc_credential_entry(&entry)?;
    Ok(entry)
}

/// Decodes a placement: `kind = "header"` or `kind = "query"` with a string
/// `name`, or `kind = "path"` alone.
fn decode_placement(
    value: &serde_json::Value,
) -> Result<RpcCredentialPlacement, ProviderAttestationRejection> {
    let invalid = || ProviderAttestationRejection::InvalidPlacement;
    let table = value.as_object().ok_or_else(invalid)?;
    let kind = table
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(invalid)?;
    let name = || {
        if table.len() != 2 {
            return Err(invalid());
        }
        table
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(invalid)
    };
    match kind {
        "header" => Ok(RpcCredentialPlacement::Header { name: name()? }),
        "query" => Ok(RpcCredentialPlacement::Query { name: name()? }),
        "path" if table.len() == 1 => Ok(RpcCredentialPlacement::Path {}),
        _ => Err(invalid()),
    }
}

/// Partial profile with optional fields that have derived defaults.
///
/// `audit_log_path` is optional in the TOML and resolves from OS conventions
/// at load time.  `rpc_url` is optional on testnet, which resolves the chain's
/// default endpoint; a mainnet file must set it.  `network_passphrase` is NOT
/// present in the TOML: it is always derived from `chain_id`.
///
/// The security-substrate key fields (`audit_log_hash_chain_key_id`,
/// `policy_owner_key_id`, `attestation_key_id`, `counterparty_cache_key_id`)
/// are required in v2 and v3 profiles; `migrate_v1_to_v2` populates them with
/// default-derived names.  `oracle_provider_url` defaults to `None` and is read
/// as a string, so the endpoint rule reports a malformed value.
/// `[policy]` is required; omitting it returns `MissingPolicySection`.
/// `classic_fee_per_op_stroops`, `classic_max_fee_per_op_stroops`, and
/// `submit_timeout_seconds` default to `None`.
#[derive(serde::Deserialize)]
struct PartialProfile {
    version: u32,
    rpc_url: Option<String>,
    mcp_signer_default: super::schema::KeyringEntryRef,
    mcp_nonce_key_alias: super::schema::KeyringEntryRef,
    #[serde(default, alias = "usd_threshold")]
    cross_check_threshold_stroops: u64,
    #[serde(default)]
    cross_check_thresholds: Option<figment::value::Value>,
    #[serde(default)]
    classic_fee_per_op_stroops: Option<u32>,
    #[serde(default)]
    classic_max_fee_per_op_stroops: Option<u32>,
    #[serde(default)]
    submit_timeout_seconds: Option<u64>,
    audit_log_path: Option<PathBuf>,
    #[serde(default)]
    mcp_disabled: bool,
    audit_log_hash_chain_key_id: super::schema::KeyringEntryRef,
    policy_owner_key_id: super::schema::KeyringEntryRef,
    attestation_key_id: super::schema::KeyringEntryRef,
    counterparty_cache_key_id: super::schema::KeyringEntryRef,
    #[serde(default)]
    oracle_provider_url: Option<String>,
    #[serde(default)]
    providers: Option<serde_json::Value>,
    policy: Option<super::schema::PolicyConfig>,
    #[serde(default)]
    wallet: super::schema::WalletConfig,
    /// Optional override for the maximum rule-ID scan bound.  Validated at
    /// load time against `UPPER_BOUND_MAX_SCAN_ID`.
    #[serde(default)]
    smart_account_max_context_rule_scan_id: Option<u32>,
    /// Optional override for the maximum session-rule lookahead window.
    /// Validated at load time against `MIRRORED_UPPER_BOUND_HORIZON_LEDGERS`.
    #[serde(default)]
    session_rule_max_horizon_ledgers: Option<u32>,
    /// Secondary (trust-anchor) RPC URL for cross-RPC multicall verification.
    /// Required when a supplied hook reports a registered router; otherwise optional.
    #[serde(default)]
    secondary_rpc_url: Option<String>,
    /// Keyring entry reference for the channel-account pool master seed.
    /// `None` when the pool has not been initialised for this profile.
    #[serde(default)]
    pool_master_key_id: Option<super::schema::KeyringEntryRef>,
    /// Persisted channel-account pool configuration (public bookkeeping only).
    /// `None` when the pool has not been initialised.
    #[serde(default)]
    pool_config: Option<super::schema::PoolConfig>,
    #[serde(default)]
    pool_initialization: Option<super::schema::PoolInitialization>,
    /// Remote-approval HTTP surface configuration; defaults to `None` (off).
    #[serde(default)]
    remote_approval: Option<super::schema::RemoteApprovalConfig>,
    /// Served-page identity. Absent means the pages carry no identity.
    #[serde(default)]
    served_pages: Option<super::schema::ServedPagesConfig>,
    /// Keyring entry for the persisted policy-window-state HMAC key.
    /// The loader derives the conventional per-profile coordinate when `None`.
    #[serde(default)]
    policy_window_state_key_id: Option<super::schema::KeyringEntryRef>,
}

/// Refuses any present deletion record, including unreadable or corrupt records.
///
/// # Errors
///
/// - [`ProfileLoadError::InvalidName`] when `name` is not safe as a path
///   component.
/// - [`ProfileLoadError::DeletionPending`] when a record stands in `dir`.
/// - [`ProfileLoadError::Extraction`] when the place of the record cannot be
///   inspected, as without search permission for `dir`.
///
/// `Ok` means that no record can be found. When `dir` is a link without a target
/// or no directory, that says nothing about a deletion, and the profile file
/// cannot be found there either: the caller's look at that file refuses.
pub fn ensure_no_deletion_record(name: &str, dir: &Path) -> Result<(), ProfileLoadError> {
    guard_name_for_load(name)?;
    let record = format!("{name}.{DELETION_RECORD_EXTENSION}");
    match std::fs::symlink_metadata(dir.join(&record)) {
        Err(error) if means_absent(&error) => Ok(()),
        Ok(_) => Err(ProfileLoadError::DeletionPending { record }),
        Err(_) => Err(ProfileLoadError::Extraction {
            class: "the deletion record cannot be inspected",
            key: None,
            count: 1,
        }),
    }
}

/// Lists every field of [`PartialProfile`] once.
///
/// The list expands into a destructure with no rest pattern, so a field added
/// to the struct and missing here fails to compile. The test build also gets
/// the field names, which a test compares with the field rows of
/// [`OVERLAY_CLASSES`].
macro_rules! partial_profile_fields {
    ($($field:ident),+ $(,)?) => {
        const _: fn(PartialProfile) = |PartialProfile { $($field: _),+ }| {};

        #[cfg(test)]
        const PARTIAL_PROFILE_FIELD_NAMES: &[&str] = &[$(stringify!($field)),+];
    };
}

partial_profile_fields!(
    version,
    rpc_url,
    mcp_signer_default,
    mcp_nonce_key_alias,
    cross_check_threshold_stroops,
    cross_check_thresholds,
    classic_fee_per_op_stroops,
    classic_max_fee_per_op_stroops,
    submit_timeout_seconds,
    audit_log_path,
    mcp_disabled,
    audit_log_hash_chain_key_id,
    policy_owner_key_id,
    attestation_key_id,
    counterparty_cache_key_id,
    oracle_provider_url,
    providers,
    policy,
    wallet,
    smart_account_max_context_rule_scan_id,
    session_rule_max_horizon_ledgers,
    secondary_rpc_url,
    pool_master_key_id,
    pool_config,
    pool_initialization,
    remote_approval,
    served_pages,
    policy_window_state_key_id,
);

#[allow(
    clippy::expect_used,
    reason = "the parser establishes the constructor invariants"
)]
fn parse_cross_check_thresholds(
    name: &str,
    raw: Option<figment::value::Value>,
    passphrase: &str,
) -> Result<CrossCheckThresholds, ProfileLoadError> {
    use figment::value::Value;
    let failure = |entry, reason: String| ProfileLoadError::InvalidCrossCheckThreshold {
        name: name.to_owned(),
        entry,
        reason,
    };
    let Some(raw) = raw else {
        return Ok(CrossCheckThresholds::default());
    };
    let Value::Dict(_, entries) = raw else {
        return Err(failure(
            Entry::Field,
            "is not a table of asset identities and thresholds".to_owned(),
        ));
    };
    let mut result = std::collections::BTreeMap::new();
    let mut positions = std::collections::BTreeMap::new();
    for (index, (key, raw_value)) in entries.into_iter().enumerate() {
        let position = index + 1;
        let asset = CanonicalAsset::parse_threshold_key(&key)
            .map_err(|error| failure(Entry::Position(position), error.to_string()))?;
        let value_text = match raw_value {
            Value::String(_, text) => Some(text),
            Value::Num(_, num) => num.to_u128_lossy().map(|n| n.to_string()),
            _ => None,
        };
        let value = value_text
            .as_deref()
            .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|text| text.parse::<i128>().ok())
            .ok_or_else(|| {
                failure(
                    Entry::Position(position),
                    "has a threshold that is not a non-negative integer".to_owned(),
                )
            })?;
        positions.entry(asset.clone()).or_insert(position);
        result.insert(asset, value);
    }
    // Conflicts only name identities inserted into both maps above.
    let entry_of = |asset: &CanonicalAsset| Entry::Position(positions[asset]);
    if let Some(conflict) =
        threshold_identity_conflict(&result.keys().cloned().collect::<Vec<_>>(), passphrase)
    {
        return Err(match conflict {
            ThresholdIdentityConflict::NativeContract { asset } => failure(
                entry_of(&asset),
                "names the native asset's contract; set cross_check_threshold_stroops instead"
                    .to_owned(),
            ),
            ThresholdIdentityConflict::SameAsset { asset, other } => failure(
                entry_of(&asset),
                format!("names the same asset as {}", entry_of(&other)),
            ),
        });
    }
    // Parsing above admits only non-native identities and nonnegative thresholds.
    Ok(CrossCheckThresholds::new(result).expect("validated threshold identities and values"))
}

/// Two threshold entries that name one asset under the network passphrase.
pub(crate) enum ThresholdIdentityConflict {
    /// `asset` is the native asset's contract, which the native threshold
    /// already covers.
    NativeContract {
        /// The contract entry.
        asset: CanonicalAsset,
    },
    /// `asset` is the contract of the classic asset `other`.
    SameAsset {
        /// The contract entry.
        asset: CanonicalAsset,
        /// The classic entry the contract wraps.
        other: CanonicalAsset,
    },
}

/// Returns the first contract entry that aliases the native asset or another
/// entry's classic asset, so each caller can name the conflict in its own
/// configuration terms.
pub(crate) fn threshold_identity_conflict(
    assets: &[CanonicalAsset],
    passphrase: &str,
) -> Option<ThresholdIdentityConflict> {
    for asset in assets {
        if let CanonicalAsset::Contract(id) = asset {
            if CanonicalAsset::Native.sac_contract_id(passphrase).as_ref() == Some(id) {
                return Some(ThresholdIdentityConflict::NativeContract {
                    asset: asset.clone(),
                });
            }
            if let Some(other) = assets
                .iter()
                .find(|other| other.sac_contract_id(passphrase).as_ref() == Some(id))
            {
                return Some(ThresholdIdentityConflict::SameAsset {
                    asset: asset.clone(),
                    other: other.clone(),
                });
            }
        }
    }
    None
}

fn require_policy_section(
    policy: Option<super::schema::PolicyConfig>,
    path: &Path,
) -> Result<super::schema::PolicyConfig, ProfileLoadError> {
    policy.ok_or_else(|| ProfileLoadError::MissingPolicySection {
        path: path.to_path_buf(),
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
        reason = "test-only"
    )]

    use super::*;
    use crate::profile::schema::sentinel::{self, assert_no_sentinel};
    use crate::profile::schema::{EndpointUrlError, EndpointUrlRejection, MINIMUM_FLOOR};
    use stellar_agent_test_support::rejected_value::{
        CREDENTIAL_MARKER, assert_no_marker, seed_marker,
    };

    #[test]
    #[serial_test::serial]
    fn thresholds_refuse_native_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for key in ["native", "NATIVE", "xlm", "XlM"] {
            let input = format!(
                "{}\n[cross_check_thresholds]\n\"{key}\" = 1",
                minimal_toml()
            );
            let (dir, name) = write_profile(&input);
            let error = load_from_dir(&name, dir.path(), None).unwrap_err();
            assert!(matches!(
                error,
                ProfileLoadError::InvalidCrossCheckThreshold { .. }
            ));
            assert!(error.to_string().contains("is the native asset"));
        }
    }

    #[test]
    #[serial_test::serial]
    fn thresholds_invalid_inputs_never_reach_operator_text() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let issuer = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        let key = format!("USD:{issuer}");
        let hostile = "https://user:credential-marker@example.invalid/private?token=secret-marker";
        let cases = [
            format!("[cross_check_thresholds]\n\"{hostile}\" = 1"),
            "[cross_check_thresholds]\n\"credential-marker\" = 1".to_owned(),
            format!("[cross_check_thresholds]\n\"{key}\" = true"),
            format!("[cross_check_thresholds]\n\"{key}\" = \"credential-marker\""),
            "cross_check_thresholds = \"credential-marker\"".to_owned(),
            "cross_check_thresholds = [\"credential-marker\"]".to_owned(),
        ];
        for input in cases {
            let field_form = !input.starts_with('[');
            let input = if field_form {
                minimal_toml_with_extra(&input)
            } else {
                format!("{}\n{input}", minimal_toml())
            };
            let (dir, name) = write_profile(&input);
            let error = load_from_dir(&name, dir.path(), None).unwrap_err();
            assert!(
                matches!(error, ProfileLoadError::InvalidCrossCheckThreshold { .. }),
                "{error:?}"
            );
            if field_form {
                assert_eq!(
                    error.to_string(),
                    format!(
                        "profile '{name}': [cross_check_thresholds] the field is not a table \
                         of asset identities and thresholds"
                    )
                );
            }
            let mapped = error.to_validation_error();
            assert_eq!(mapped.code(), "validation.config_invalid");
            let text = mapped.to_string();
            for forbidden in [
                hostile,
                "credential-marker",
                "secret-marker",
                "true",
                "private?",
            ] {
                assert!(!text.contains(forbidden), "{text}");
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn thresholds_validate_values_and_sac_duplicates() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let issuer = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        let classic = CanonicalAsset::classic("USD", &issuer).unwrap();
        let other = stellar_strkey::Contract([9; 32]).to_string();
        let input = format!(
            "{}\n[cross_check_thresholds]\n\"{classic}\" = 5\n\
            \"{other}\" = \"{}\"",
            minimal_toml(),
            i128::MAX
        );
        let (dir, name) = write_profile(&input);
        let profile = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(profile.cross_check_thresholds.get(&classic), Some(5));
        assert_eq!(
            profile
                .cross_check_thresholds
                .get(&CanonicalAsset::contract(&other).unwrap()),
            Some(i128::MAX)
        );
        for value in [
            "-1",
            "1.0",
            "true",
            "\"+1\"",
            "\" 1\"",
            "\"\"",
            "\"170141183460469231731687303715884105728\"",
        ] {
            let input = format!(
                "{}\n[cross_check_thresholds]\n\"{classic}\" = {value}",
                minimal_toml()
            );
            let (dir, name) = write_profile(&input);
            let error = load_from_dir(&name, dir.path(), None).unwrap_err();
            assert!(matches!(
                error,
                ProfileLoadError::InvalidCrossCheckThreshold { .. }
            ));
            assert!(error.to_string().contains("not a non-negative integer"));
        }
        // Entries are named by their one-based position in key order, so the
        // expected text is computed from the sorted keys.
        let position_of = |key: &str, other: &str| if key < other { 1 } else { 2 };
        for asset in [CanonicalAsset::Native, classic.clone()] {
            let sac = asset
                .sac_contract_id(Caip2::Testnet.network_passphrase())
                .unwrap();
            let classic_text = classic.to_string();
            let sac_position = position_of(&sac, &classic_text);
            let reason = if asset == CanonicalAsset::Native {
                "names the native asset's contract; set cross_check_threshold_stroops instead"
                    .to_owned()
            } else {
                format!(
                    "names the same asset as entry {} in key order",
                    position_of(&classic_text, &sac)
                )
            };
            let input = format!(
                "{}\n[cross_check_thresholds]\n\"{classic}\" = 1\n\
                \"{sac}\" = 2",
                minimal_toml()
            );
            let (dir, name) = write_profile(&input);
            let error = load_from_dir(&name, dir.path(), None).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "profile '{name}': [cross_check_thresholds] entry {sac_position} in key \
                     order {reason}"
                )
            );
            assert!(!error.to_string().contains(&sac), "{error}");
            assert!(!error.to_string().contains(&classic_text), "{error}");
        }
    }

    /// A threshold entry whose key parses is still refused by its position:
    /// neither a refused value nor an identity conflict names the key.
    #[test]
    #[serial_test::serial]
    fn cross_check_threshold_marker_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let issuer = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        let classic = CanonicalAsset::classic(CREDENTIAL_MARKER, &issuer).unwrap();
        let sac = classic
            .sac_contract_id(Caip2::Testnet.network_passphrase())
            .unwrap();
        let (sac_position, classic_position) = if sac < classic.to_string() {
            (1, 2)
        } else {
            (2, 1)
        };
        let cases = [
            (
                format!("\"{classic}\" = true"),
                "entry 1 in key order has a threshold that is not a non-negative integer"
                    .to_owned(),
            ),
            (
                format!("\"{classic}\" = 1\n\"{sac}\" = 2"),
                format!(
                    "entry {sac_position} in key order names the same asset as entry \
                     {classic_position} in key order"
                ),
            ),
        ];
        for (table, expected) in cases {
            let input = format!("{}\n[cross_check_thresholds]\n{table}", minimal_toml());
            let (dir, name) = write_profile(&input);
            let error = load_from_dir(&name, dir.path(), None).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("profile '{name}': [cross_check_thresholds] {expected}")
            );
            assert_no_marker(&error, CREDENTIAL_MARKER);
            assert_no_marker(&error, &sac);
        }
    }

    /// The on-disk chain and endpoint reader reports its own error kind,
    /// naming the missing field and not the file path, which embeds the name.
    #[test]
    fn protected_view_failure_names_the_field() {
        let (dir, name) = write_profile("chain_id = \"stellar:mainnet\"\n");
        let error = read_enablement_view_on_disk(&name, dir.path()).unwrap_err();
        assert!(
            matches!(
                &error,
                ProfileLoadError::EnablementViewUnreadable { detail }
                    if detail == "the profile file has no string 'rpc_url' key"
            ),
            "{error:?}"
        );
    }

    #[test]
    fn enablement_disk_view_uses_chain_default() {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let path = dir.path().join("scope.toml");
        let body =
            "version = 3\nchain_id = \"stellar:testnet\"\nprotections = \"mainnet-equivalent\"\n";
        std::fs::write(&path, body).unwrap();
        let omitted = read_enablement_view_on_disk("scope", dir.path()).unwrap();
        assert_eq!(
            omitted.rpc_url,
            super::super::caip2::Caip2::Testnet
                .default_rpc_url()
                .unwrap()
        );
        std::fs::write(&path, format!("{body}rpc_url = {:?}\n", omitted.rpc_url)).unwrap();
        assert_eq!(
            omitted,
            read_enablement_view_on_disk("scope", dir.path()).unwrap()
        );
        for invalid in [
            format!("{body}rpc_url = 12\n"),
            "chain_id = \"stellar:mainnet\"\n".into(),
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(read_enablement_view_on_disk("scope", dir.path()).is_err());
        }
    }

    /// A stored `chain_id` the reader refuses is named by the accepted values;
    /// the stored text is absent from the error, its Debug and the wallet
    /// error it converts to.
    #[test]
    fn protected_view_refuses_an_unknown_chain_without_echoing_it() {
        let (dir, name) = write_profile(&format!(
            "chain_id = \"{CREDENTIAL_MARKER}\"\nrpc_url = \"https://rpc.example\"\n"
        ));
        let error = read_enablement_view_on_disk(&name, dir.path()).unwrap_err();
        assert!(
            matches!(
                &error,
                ProfileLoadError::EnablementViewUnreadable { detail }
                    if detail == "chain_id must be stellar:testnet or stellar:mainnet"
            ),
            "{error:?}"
        );
        assert_no_marker(&error, CREDENTIAL_MARKER);
        let converted = crate::error::WalletError::Validation(error.to_validation_error());
        assert_no_marker(&converted, CREDENTIAL_MARKER);
    }

    /// One constructed value per [`ProfileLoadError`] variant.
    ///
    /// Adding a variant without extending this list leaves it unpinned, so the
    /// count assertion in [`every_variant_is_pinned`] is what makes the
    /// disposition tests below exhaustive in practice: `disposition`'s own
    /// match already forces the classification decision at compile time.
    fn one_of_every_variant() -> Vec<ProfileLoadError> {
        vec![
            ProfileLoadError::DeletionPending {
                record: "p.delete.json".to_owned(),
            },
            ProfileLoadError::InvalidCrossCheckThreshold {
                name: "p".to_owned(),
                entry: Entry::Position(1),
                reason: "invalid".to_owned(),
            },
            ProfileLoadError::InvalidProviderAttestation {
                name: "p".into(),
                source: ProviderAttestationError {
                    field: "providers",
                    reason: ProviderAttestationRejection::InvalidContainer,
                },
            },
            ProfileLoadError::NonOverlayableField { field: "chain_id" },
            ProfileLoadError::OverlayMayOnlyTighten {
                field: "mcp_disabled",
            },
            ProfileLoadError::ProtectedRequiresExplicitProfile {
                name: "p".to_owned(),
                named_by: crate::profile::ProfileNameSource::Env,
            },
            ProfileLoadError::NotFound,
            ProfileLoadError::InvalidName {
                reason: "must not contain '..'",
            },
            ProfileLoadError::NoStateDir(crate::profile::schema::StateDirError),
            ProfileLoadError::ProfilesDirUnreadable {
                kind: std::io::ErrorKind::PermissionDenied,
            },
            ProfileLoadError::MainnetRpcUrlRequired {
                name: "p".to_owned(),
            },
            ProfileLoadError::InvalidEndpointUrl {
                name: "p".to_owned(),
                source: crate::profile::schema::EndpointUrlError {
                    field: "rpc_url",
                    reason: EndpointUrlRejection::Unparseable(
                        url::ParseError::RelativeUrlWithoutBase,
                    ),
                },
            },
            ProfileLoadError::Extraction {
                class: "the profile document does not match the schema",
                key: None,
                count: 1,
            },
            ProfileLoadError::TomlSyntax {
                position: "line 1, column 1".into(),
            },
            ProfileLoadError::VersionUnsupported { supported: 3 },
            ProfileLoadError::MainnetRequiresProtections {
                name: "p".to_owned(),
            },
            ProfileLoadError::ProtectionsVersionMismatch {
                name: "p".to_owned(),
                required: 3,
            },
            ProfileLoadError::MissingPolicySection {
                path: PathBuf::from("/tmp/p.toml"),
            },
            ProfileLoadError::SignerRefUnreadable {
                detail: "missing [mcp_signer_default]".to_owned(),
            },
            ProfileLoadError::EnablementViewUnreadable {
                detail: "missing chain_id".to_owned(),
            },
            ProfileLoadError::InvalidScanIdBound { upper_bound: 0 },
            ProfileLoadError::InvalidHorizonBound { upper_bound: 0 },
            ProfileLoadError::InvalidServedPageDisplayName {
                name: "p".to_owned(),
                chars: 200,
                upper_bound: 64,
            },
            ProfileLoadError::MulticallRequiresSecondaryRpc {
                profile_name: "p".to_owned(),
                network_safename: "testnet".to_owned(),
            },
        ]
    }

    /// Only an absent file is `NotFound`; everything else is the operator's to
    /// repair. A variant drifting into `NotFound` would make a malformed
    /// profile indistinguishable from a missing one.
    #[test]
    fn only_a_missing_file_is_not_found() {
        for err in one_of_every_variant() {
            let expected = match err {
                ProfileLoadError::NotFound => ProfileLoadDisposition::NotFound,
                _ => ProfileLoadDisposition::OperatorCorrectable,
            };
            assert_eq!(err.disposition(), expected, "wrong disposition for {err:?}");
        }
    }

    /// Guards the fixture list against a variant added without a pin.
    ///
    /// Counting the list against itself would prove nothing: it would still
    /// pass with a variant added and unpinned. So the count comes from the enum
    /// declaration in this file's own source. `disposition`'s match already
    /// fails to compile on an unclassified variant; this catches the other
    /// half, a variant classified but never exercised by the tests above.
    #[test]
    fn every_variant_is_pinned() {
        let source = include_str!("loader.rs");
        let enum_body = source
            .split_once("pub enum ProfileLoadError {")
            .expect("the enum declaration is in this file")
            .1
            .split_once("\n}")
            .expect("the enum declaration terminates")
            .0;

        // Variant declarations are the only lines at exactly four-space indent
        // that start with an uppercase letter; doc comments and attributes at
        // that indent start with `/` or `#`, and field lines sit deeper.
        let declared = enum_body
            .lines()
            .filter(|line| {
                line.strip_prefix("    ")
                    .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_uppercase()))
            })
            .count();

        assert!(
            declared > 0,
            "variant scan matched nothing; the pattern broke"
        );
        assert_eq!(
            one_of_every_variant().len(),
            declared,
            "one_of_every_variant covers {} of {declared} ProfileLoadError variants; \
             classify the new one in `disposition` and add it to the fixture list",
            one_of_every_variant().len()
        );
    }

    /// Writes the supplied content and returns the temp-directory handle and profile name.
    fn write_profile(content: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let name = "test-profile";
        let path = dir.path().join(format!("{name}.toml"));
        std::fs::write(&path, content).unwrap();
        (dir, name.to_owned())
    }

    fn provider_load(
        toml: &str,
        field: &'static str,
        value: serde_json::Value,
    ) -> Result<Profile, ProfileLoadError> {
        let (dir, name) = write_profile(toml);
        load_from_path_with_overlays(
            &name,
            &dir.path().join(format!("{name}.toml")),
            Serialized::defaults(HashMap::from([(field, value)])),
            None,
        )
    }

    #[test]
    fn protected_chain_overlay_refuses_different_value() {
        let result = provider_load(
            minimal_toml(),
            "chain_id",
            serde_json::json!("stellar:mainnet"),
        );
        assert!(
            matches!(
                result,
                Err(ProfileLoadError::NonOverlayableField { field: "chain_id" })
            ),
            "{result:?}"
        );
    }

    #[test]
    fn protected_chain_overlay_refuses_equal_value() {
        let result = provider_load(
            minimal_toml(),
            "chain_id",
            serde_json::json!("stellar:testnet"),
        );
        assert!(
            matches!(
                result,
                Err(ProfileLoadError::NonOverlayableField { field: "chain_id" })
            ),
            "{result:?}"
        );
    }

    #[test]
    fn protected_chain_overlay_public_entry_refuses() {
        let (dir, name) = write_profile(minimal_toml());
        let result = load_with_overlay_from_dir(
            &name,
            dir.path(),
            HashMap::from([("chain_id", serde_json::json!("stellar:mainnet"))]),
            None,
        );
        assert!(
            matches!(
                result,
                Err(ProfileLoadError::NonOverlayableField { field: "chain_id" })
            ),
            "{result:?}"
        );
    }

    fn mainnet_toml() -> String {
        minimal_toml()
            .replace("stellar:testnet", "stellar:mainnet")
            .replace(
                "version = 2",
                "version = 2\nrpc_url = \"https://file.example\"",
            )
    }

    #[test]
    fn protected_rpc_overlay_refuses_equal_value() {
        let result = provider_load(
            &mainnet_toml(),
            "rpc_url",
            serde_json::json!("https://file.example"),
        );
        assert!(
            matches!(
                result,
                Err(ProfileLoadError::NonOverlayableField { field: "rpc_url" })
            ),
            "{result:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn testnet_mcp_signer_default_overlay_loads() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = provider_load(
            minimal_toml(),
            "mcp_signer_default",
            serde_json::json!({"account": "overlay-account"}),
        )
        .unwrap();
        assert_eq!(profile.mcp_signer_default.account, "overlay-account");
        assert!(profile.is_overlaid("mcp_signer_default"));
        assert!(!profile.is_overlaid("rpc_url"));
        let encoded = toml::to_string(&profile).unwrap();
        assert!(!encoded.contains("overlaid_fields"));
        let decoded: Profile = toml::from_str(&encoded).unwrap();
        assert!(!decoded.is_overlaid("mcp_signer_default"));
    }

    /// The file of [`mainnet_toml`] with an oracle endpoint.
    fn mainnet_oracle_toml() -> String {
        mainnet_toml().replace(
            "version = 2",
            "version = 2\noracle_provider_url = \"https://oracle.example/\"",
        )
    }

    #[test]
    fn protected_oracle_provider_url_overlay_refuses_different_value() {
        let result = provider_load(
            &mainnet_oracle_toml(),
            "oracle_provider_url",
            serde_json::json!("https://overlay.example/"),
        );
        assert!(
            matches!(
                result,
                Err(ProfileLoadError::NonOverlayableField {
                    field: "oracle_provider_url"
                })
            ),
            "{result:?}"
        );
    }

    #[test]
    fn protected_oracle_provider_url_overlay_refuses_equal_value() {
        let result = provider_load(
            &mainnet_oracle_toml(),
            "oracle_provider_url",
            serde_json::json!("https://oracle.example/"),
        );
        assert!(
            matches!(
                result,
                Err(ProfileLoadError::NonOverlayableField {
                    field: "oracle_provider_url"
                })
            ),
            "{result:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_unprotected_overlay_loads() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile =
            provider_load(&mainnet_toml(), "mcp_disabled", serde_json::json!(true)).unwrap();
        assert!(profile.mcp_disabled);
        assert_eq!(profile.chain_id, Caip2::Mainnet);
    }

    /// A well-typed overlay value for every testnet-only key, with the field
    /// of [`Profile`] it lands in rendered for comparison.
    fn testnet_only_overlays() -> Vec<(&'static str, serde_json::Value)> {
        vec![
            ("rpc_url", serde_json::json!("https://overlay.example")),
            (
                "secondary_rpc_url",
                serde_json::json!("https://secondary.example"),
            ),
            (
                "oracle_provider_url",
                serde_json::json!("https://oracle-overlay.example/"),
            ),
            (
                "mcp_signer_default",
                serde_json::json!({"account": "overlay-account"}),
            ),
            ("cross_check_threshold_stroops", serde_json::json!(123_457)),
            ("cross_check_thresholds", serde_json::json!({})),
            ("usd_threshold", serde_json::json!(765_431)),
            ("classic_fee_per_op_stroops", serde_json::json!(211)),
            ("classic_max_fee_per_op_stroops", serde_json::json!(5_011)),
            (
                "smart_account_max_context_rule_scan_id",
                serde_json::json!(57),
            ),
            ("session_rule_max_horizon_ledgers", serde_json::json!(503)),
        ]
    }

    /// Reads the profile field a testnet-only overlay key sets.
    fn testnet_only_field(profile: &Profile, key: &str) -> serde_json::Value {
        match key {
            "rpc_url" => serde_json::json!(profile.rpc_url),
            "secondary_rpc_url" => serde_json::json!(profile.secondary_rpc_url),
            "oracle_provider_url" => {
                serde_json::json!(profile.oracle_provider_url.as_ref().map(url::Url::as_str))
            }
            "mcp_signer_default" => serde_json::json!({
                "account": profile.mcp_signer_default.account
            }),
            "cross_check_threshold_stroops" | "usd_threshold" => {
                serde_json::json!(profile.cross_check_threshold_stroops)
            }
            "cross_check_thresholds" => serde_json::json!(profile.cross_check_thresholds),
            "classic_fee_per_op_stroops" => serde_json::json!(profile.classic_fee_per_op_stroops),
            "classic_max_fee_per_op_stroops" => {
                serde_json::json!(profile.classic_max_fee_per_op_stroops)
            }
            "smart_account_max_context_rule_scan_id" => {
                serde_json::json!(profile.smart_account_max_context_rule_scan_id)
            }
            "session_rule_max_horizon_ledgers" => {
                serde_json::json!(profile.session_rule_max_horizon_ledgers)
            }
            other => panic!("no testnet-only key {other}"),
        }
    }

    /// A well-typed overlay value for every never-overlayable key, so a
    /// missing refusal shows up as an accepted load rather than a type error.
    fn never_overlays() -> Vec<(&'static str, serde_json::Value)> {
        let coordinate = serde_json::json!({"service": "overlay-svc", "account": "overlay"});
        vec![
            ("providers", serde_json::json!({})),
            ("version", serde_json::json!(2)),
            ("mcp_nonce_key_alias", coordinate.clone()),
            ("audit_log_path", serde_json::json!("/tmp/overlay.jsonl")),
            ("audit_log_hash_chain_key_id", coordinate.clone()),
            ("policy_owner_key_id", coordinate.clone()),
            ("attestation_key_id", coordinate.clone()),
            ("counterparty_cache_key_id", coordinate.clone()),
            ("policy", serde_json::json!({"engine": "noop"})),
            ("wallet", serde_json::json!({"mlock_required": "false"})),
            ("pool_master_key_id", coordinate.clone()),
            (
                "pool_config",
                serde_json::json!({"pool_size": 0, "channels": []}),
            ),
            (
                "pool_initialization",
                serde_json::json!({
                    "id": "overlay",
                    "network_passphrase": "Test SDF Network ; September 2015",
                    "funder": "GOVERLAY",
                    "channels": [],
                    "seed_ready": false,
                    "attempt": 1
                }),
            ),
            (
                "remote_approval",
                serde_json::json!({"enabled": true, "bind": "0.0.0.0:8443"}),
            ),
            (
                "served_pages",
                serde_json::json!({"display_name": "overlay"}),
            ),
            ("policy_window_state_key_id", coordinate),
        ]
    }

    fn protected_testnet_toml() -> String {
        protected_testnet_file(minimal_toml())
    }

    fn standard_testnet_toml() -> String {
        minimal_toml().replace("version = 2", "version = 2\nprotections = \"standard\"")
    }

    #[test]
    fn mainnet_with_standard_protections_refuses_to_load() {
        let toml = mainnet_toml().replace("version = 2", "version = 2\nprotections = \"standard\"");
        let (dir, name) = write_profile(&toml);
        for err in [
            load_from_dir(&name, dir.path(), None).unwrap_err(),
            load_from_dir_without_overlays(&name, dir.path(), None).unwrap_err(),
        ] {
            assert!(
                matches!(err, ProfileLoadError::MainnetRequiresProtections { ref name } if name == "test-profile"),
                "{err:?}"
            );
            assert_eq!(
                err.to_validation_error().code(),
                "validation.config_invalid"
            );
            assert_eq!(
                err.disposition(),
                ProfileLoadDisposition::OperatorCorrectable
            );
        }
    }

    #[test]
    fn the_mainnet_protections_refusal_precedes_the_overlay_check() {
        let toml = mainnet_toml().replace("version = 2", "version = 2\nprotections = \"standard\"");
        let err = provider_load(
            &toml,
            "rpc_url",
            serde_json::json!("https://overlay.example"),
        )
        .unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::MainnetRequiresProtections { .. }),
            "{err:?}"
        );

        let v4_toml = toml.replace("version = 2", "version = 4");
        let err = provider_load(
            &v4_toml,
            "rpc_url",
            serde_json::json!("https://overlay.example"),
        )
        .unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::VersionUnsupported { supported: 3 }),
            "{err:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_with_explicit_mainnet_equivalent_loads_protected() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = mainnet_toml().replace(
            "version = 2",
            "version = 2\nprotections = \"mainnet-equivalent\"",
        );
        let (dir, name) = write_profile(&toml);
        let profile = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(profile.version, 2);
        assert!(profile.protection_requirements().is_protected());
        assert_eq!(
            profile.stored_protections(),
            Some(ProtectionSetting::MainnetEquivalent)
        );
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_without_the_key_loads_protected() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(&mainnet_toml());
        let profile = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(profile.version, 2);
        assert!(profile.protection_requirements().is_protected());
        assert_eq!(profile.stored_protections(), None);
    }

    #[test]
    #[serial_test::serial]
    fn a_protected_testnet_file_needs_version_3() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(&protected_testnet_toml());
        let profile = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(profile.version, 3);
        assert!(profile.protection_requirements().is_protected());
        assert_eq!(
            profile.stored_protections(),
            Some(ProtectionSetting::MainnetEquivalent)
        );

        let v2_protected = protected_testnet_toml().replace("version = 3", "version = 2");
        let (dir2, name2) = write_profile(&v2_protected);
        let err = load_from_dir(&name2, dir2.path(), None).unwrap_err();
        assert!(
            matches!(
                err,
                ProfileLoadError::ProtectionsVersionMismatch { required: 3, .. }
            ),
            "{err:?}"
        );
        assert_eq!(
            err.to_validation_error().code(),
            "validation.config_invalid"
        );
        assert_eq!(
            err.disposition(),
            ProfileLoadDisposition::OperatorCorrectable
        );

        let v3_mainnet = mainnet_toml().replace("version = 2", "version = 3");
        let (dir3, name3) = write_profile(&v3_mainnet);
        let err = load_from_dir(&name3, dir3.path(), None).unwrap_err();
        assert!(
            matches!(
                err,
                ProfileLoadError::ProtectionsVersionMismatch { required: 2, .. }
            ),
            "{err:?}"
        );
        assert_eq!(
            err.to_validation_error().code(),
            "validation.config_invalid"
        );
        assert_eq!(
            err.disposition(),
            ProfileLoadDisposition::OperatorCorrectable
        );
    }

    #[test]
    fn the_version_rule_precedes_the_overlay_check() {
        let v2_protected = protected_testnet_toml().replace("version = 3", "version = 2");
        let err = provider_load(
            &v2_protected,
            "rpc_url",
            serde_json::json!("https://overlay.example"),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ProfileLoadError::ProtectionsVersionMismatch { required: 3, .. }
            ),
            "{err:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn testnet_only_overlays_refuse_on_protected_testnet() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixtures = [
            ("minimal_testnet", minimal_toml().to_owned(), true),
            ("standard_testnet", standard_testnet_toml(), true),
            ("protected_testnet", protected_testnet_toml(), false),
            ("mainnet", mainnet_toml(), false),
        ];
        for (label, file, should_load) in fixtures {
            for (key, value) in testnet_only_overlays() {
                if should_load {
                    let profile = provider_load(&file, key, value.clone())
                        .unwrap_or_else(|e| panic!("{label} overlay of {key} must load: {e:?}"));
                    assert_eq!(testnet_only_field(&profile, key), value, "{label} {key}");
                } else {
                    let result = provider_load(&file, key, value);
                    assert!(
                        matches!(
                            result,
                            Err(ProfileLoadError::NonOverlayableField { field }) if field == key
                        ),
                        "{label} {key}: {result:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn a_protections_overlay_is_refused_for_every_value() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for file in [standard_testnet_toml(), protected_testnet_toml()] {
            for value in ["standard", "mainnet-equivalent"] {
                let err =
                    provider_load(&file, "protections", serde_json::json!(value)).unwrap_err();
                assert!(
                    matches!(
                        err,
                        ProfileLoadError::NonOverlayableField {
                            field: "protections"
                        }
                    ),
                    "{value}: {err:?}"
                );
            }
        }
        let (dir, name) = write_profile(&protected_testnet_toml());
        let err = load_from_path_with_overlays(
            &name,
            &dir.path().join(format!("{name}.toml")),
            Serialized::defaults(HashMap::from([
                ("protections", serde_json::json!("standard")),
                ("chain_id", serde_json::json!("stellar:testnet")),
            ])),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ProfileLoadError::NonOverlayableField { field: "chain_id" }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn an_unknown_protections_value_refuses() {
        for line in ["protections = \"strict\"", "protections = 1"] {
            let toml = minimal_toml().replace("version = 2", &format!("version = 2\n{line}"));
            let (dir, name) = write_profile(&toml);
            let err = load_from_dir(&name, dir.path(), None).unwrap_err();
            assert!(
                matches!(err, ProfileLoadError::Extraction { .. }),
                "{line}: {err:?}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn the_setting_round_trips_through_the_file() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();

        let protected = Profile::builder_testnet_named("prot", "s", "a", "n", "a")
            .protections(ProtectionSetting::MainnetEquivalent)
            .audit_log_path(dir.path().join("prot.jsonl"))
            .build();
        let path = save_to_dir("prot", &protected, dir.path()).unwrap();
        let doc: toml::Table = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["version"].as_integer(), Some(3));
        assert_eq!(doc["protections"].as_str(), Some("mainnet-equivalent"));
        let loaded = load_from_dir("prot", dir.path(), None).unwrap();
        assert_eq!(loaded.version, 3);
        assert!(loaded.protection_requirements().is_protected());
        assert_eq!(
            loaded.stored_protections(),
            Some(ProtectionSetting::MainnetEquivalent)
        );

        let default_testnet = Profile::builder_testnet_named("std", "s", "a", "n", "a")
            .audit_log_path(dir.path().join("std.jsonl"))
            .build();
        let path = save_to_dir("std", &default_testnet, dir.path()).unwrap();
        let doc: toml::Table = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["version"].as_integer(), Some(2));
        assert!(!doc.contains_key("protections"));

        let mainnet =
            Profile::builder_mainnet_named("main", "https://rpc.example", "s", "a", "n", "a")
                .audit_log_path(dir.path().join("main.jsonl"))
                .build();
        let path = save_to_dir("main", &mainnet, dir.path()).unwrap();
        let doc: toml::Table = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["version"].as_integer(), Some(2));
        assert!(!doc.contains_key("protections"));
    }

    #[test]
    #[serial_test::serial]
    fn a_whole_file_rewrite_keeps_the_version_and_the_setting() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let protected = Profile::builder_testnet_named("pin-prot", "s", "default", "n", "a")
            .protections(ProtectionSetting::MainnetEquivalent)
            .audit_log_path(dir.path().join("pin.jsonl"))
            .build();
        let path = save_to_dir("pin-prot", &protected, dir.path()).unwrap();

        pin_signer_account_on_disk(
            "pin-prot",
            dir.path(),
            "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
        )
        .unwrap();

        let doc: toml::Table = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["version"].as_integer(), Some(3));
        assert_eq!(doc["protections"].as_str(), Some("mainnet-equivalent"));
        let loaded = load_from_dir("pin-prot", dir.path(), None).unwrap();
        assert_eq!(loaded.version, 3);
        assert!(loaded.protection_requirements().is_protected());
        assert_eq!(
            loaded.mcp_signer_default.account,
            "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"
        );
    }

    #[test]
    #[serial_test::serial]
    fn read_protections_on_disk_reads_stored_identity_without_overlays() {
        let dir = tempfile::tempdir().unwrap();

        assert!(matches!(
            read_protections_on_disk("absent", dir.path()),
            Err(ProfileLoadError::NotFound)
        ));
        assert!(matches!(
            read_protections_on_disk("../bad", dir.path()),
            Err(ProfileLoadError::InvalidName { .. })
        ));

        std::fs::write(dir.path().join("standard.toml"), standard_testnet_toml()).unwrap();
        std::fs::write(dir.path().join("protected.toml"), protected_testnet_toml()).unwrap();
        std::fs::write(dir.path().join("mainnet.toml"), mainnet_toml()).unwrap();
        std::fs::write(dir.path().join("invalid.toml"), "not valid toml [").unwrap();
        std::fs::write(
            dir.path().join("mainnet-std.toml"),
            mainnet_toml().replace("version = 2", "version = 2\nprotections = \"standard\""),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("v2-prot.toml"),
            protected_testnet_toml().replace("version = 3", "version = 2"),
        )
        .unwrap();

        let std_req = read_protections_on_disk("standard", dir.path()).unwrap();
        assert_eq!(std_req.chain(), Caip2::Testnet);
        assert!(!std_req.is_protected());

        let prot_req = read_protections_on_disk("protected", dir.path()).unwrap();
        assert_eq!(prot_req.chain(), Caip2::Testnet);
        assert!(prot_req.is_protected());

        let main_req = read_protections_on_disk("mainnet", dir.path()).unwrap();
        assert_eq!(main_req.chain(), Caip2::Mainnet);
        assert!(main_req.is_protected());

        // An rpc_url environment overlay does not interfere with the on-disk read.
        let _rpc_env = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
            "STELLAR_AGENT_RPC_URL",
            Some(std::ffi::OsStr::new("https://overlay.example")),
        );
        assert_eq!(
            read_protections_on_disk("protected", dir.path()).unwrap(),
            prot_req
        );
        drop(_rpc_env);

        let err = read_protections_on_disk("invalid", dir.path()).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::TomlSyntax { .. }),
            "{err:?}"
        );

        assert!(matches!(
            read_protections_on_disk("mainnet-std", dir.path()),
            Err(ProfileLoadError::MainnetRequiresProtections { .. })
        ));
        assert!(matches!(
            read_protections_on_disk("v2-prot", dir.path()),
            Err(ProfileLoadError::ProtectionsVersionMismatch { required: 3, .. })
        ));
    }

    /// Only a missing directory entry reads as absent. A path below a
    /// directory without search permission, a symlink into such a directory,
    /// and a dangling symlink are unreadable profiles.
    #[cfg(unix)]
    #[test]
    #[allow(
        clippy::print_stderr,
        reason = "the skip notice tells the runner why the permission test asserted nothing"
    )]
    fn read_protections_on_disk_reports_absence_only_for_a_missing_entry() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let locked = root.path().join("locked");
        let profiles = root.path().join("profiles");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::create_dir_all(&profiles).unwrap();
        std::fs::write(locked.join("p.toml"), protected_testnet_toml()).unwrap();
        std::os::unix::fs::symlink(locked.join("p.toml"), profiles.join("p.toml")).unwrap();
        std::os::unix::fs::symlink(root.path().join("gone.toml"), profiles.join("q.toml")).unwrap();

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A process with CAP_DAC_OVERRIDE searches the directory despite its mode.
        let searchable = std::fs::metadata(locked.join("p.toml")).is_ok();
        let below = read_protections_on_disk("p", &locked);
        let linked = read_protections_on_disk("p", &profiles);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        if searchable {
            eprintln!("skipped: the test runs with permission to search a mode 000 directory");
            return;
        }
        for result in [below, linked] {
            let error = result.unwrap_err();
            assert!(
                matches!(error, ProfileLoadError::Extraction { .. }),
                "{error:?}"
            );
            assert_eq!(
                error.to_validation_error().code(),
                "validation.config_invalid"
            );
        }

        let dangling = read_protections_on_disk("q", &profiles).unwrap_err();
        assert!(
            matches!(dangling, ProfileLoadError::Extraction { .. }),
            "{dangling:?}"
        );
    }

    /// The alias is its own key: accepted on testnet over a file that sets
    /// neither spelling, refused on mainnet whether the file uses the alias
    /// or neither spelling.
    #[test]
    #[serial_test::serial]
    fn usd_threshold_alias_follows_the_testnet_only_class() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert!(!minimal_toml().contains("threshold"));
        let profile = provider_load(minimal_toml(), "usd_threshold", serde_json::json!(4_242))
            .expect("testnet alias overlay loads");
        assert_eq!(profile.cross_check_threshold_stroops, 4_242);

        let with_alias = mainnet_toml().replace("version = 2", "version = 2\nusd_threshold = 1000");
        for file in [mainnet_toml(), with_alias] {
            let result = provider_load(&file, "usd_threshold", serde_json::json!(4_242));
            assert!(
                matches!(
                    result,
                    Err(ProfileLoadError::NonOverlayableField {
                        field: "usd_threshold"
                    })
                ),
                "{result:?}"
            );
        }
    }

    #[test]
    fn never_overlays_refuse_on_every_chain() {
        for file in [minimal_toml().to_owned(), mainnet_toml()] {
            for (key, value) in never_overlays() {
                let result = provider_load(&file, key, value);
                assert!(
                    matches!(
                        result,
                        Err(ProfileLoadError::NonOverlayableField { field }) if field == key
                    ),
                    "{key}: {result:?}"
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn submit_timeout_overlay_loads_on_every_chain() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (file, timeout) in [
            (minimal_toml().to_owned(), 47),
            (mainnet_toml(), 47),
            (protected_testnet_toml(), 45),
        ] {
            let profile =
                provider_load(&file, "submit_timeout_seconds", serde_json::json!(timeout))
                    .expect("submit_timeout_seconds is overlayable on every chain");
            assert_eq!(profile.submit_timeout_seconds, Some(timeout));
        }
    }

    #[test]
    #[serial_test::serial]
    fn mcp_disabled_overlay_may_only_tighten() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for file in [
            minimal_toml().to_owned(),
            mainnet_toml(),
            protected_testnet_toml(),
        ] {
            let profile = provider_load(&file, "mcp_disabled", serde_json::json!(true))
                .expect("an overlay may set mcp_disabled to true");
            assert!(profile.mcp_disabled);

            let file_disabled = edit_file(&file, |value| {
                value
                    .as_table_mut()
                    .unwrap()
                    .insert("mcp_disabled".into(), true.into());
            });
            assert!(
                file_disabled.contains("mcp_disabled = true"),
                "{file_disabled}"
            );
            for value in [
                serde_json::json!(false),
                serde_json::json!("off"),
                serde_json::json!(0),
            ] {
                for toml in [file.as_str(), file_disabled.as_str()] {
                    let result = provider_load(toml, "mcp_disabled", value.clone());
                    assert!(
                        matches!(
                            result,
                            Err(ProfileLoadError::OverlayMayOnlyTighten {
                                field: "mcp_disabled"
                            })
                        ),
                        "{value}: {result:?}"
                    );
                }
            }
        }
    }

    /// The keys `Env::prefixed` yields for the non-profile `STELLAR_AGENT_*`
    /// variables name no profile key, so the class check ignores them.
    #[test]
    #[serial_test::serial]
    fn non_profile_overlay_keys_are_ignored() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(&mainnet_toml());
        let overlay = HashMap::from([
            ("home", serde_json::json!("/tmp/home")),
            ("profile", serde_json::json!("mainnet")),
            ("keyring_backend", serde_json::json!("headless-env")),
            ("headless_keyring_key", serde_json::json!("not-a-key")),
            ("log", serde_json::json!("debug")),
        ]);
        let profile = load_from_path_with_overlays(
            &name,
            &dir.path().join(format!("{name}.toml")),
            Serialized::defaults(overlay),
            None,
        )
        .expect("non-profile keys are ignored");
        assert_eq!(profile.chain_id, Caip2::Mainnet);
    }

    /// Two refused keys report the one listed first in the class table, not
    /// the alphabetically first one.
    #[test]
    fn the_first_refused_key_in_table_order_is_reported() {
        let (dir, name) = write_profile(minimal_toml());
        let overlay = HashMap::from([
            ("attestation_key_id", serde_json::json!({"account": "x"})),
            ("policy_owner_key_id", serde_json::json!({"account": "y"})),
        ]);
        let position = |key: &str| OVERLAY_CLASSES.iter().position(|(k, _)| *k == key);
        assert!(position("policy_owner_key_id") < position("attestation_key_id"));
        let result = load_from_path_with_overlays(
            &name,
            &dir.path().join(format!("{name}.toml")),
            Serialized::defaults(overlay),
            None,
        );
        assert!(
            matches!(
                result,
                Err(ProfileLoadError::NonOverlayableField {
                    field: "policy_owner_key_id"
                })
            ),
            "{result:?}"
        );
    }

    /// The programmatic overlay passes the same class check.
    #[test]
    #[serial_test::serial]
    fn programmatic_overlay_applies_the_class_table() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(minimal_toml());
        let refused = load_with_overlay_from_dir(
            &name,
            dir.path(),
            HashMap::from([("audit_log_path", serde_json::json!("/tmp/x.jsonl"))]),
            None,
        );
        assert!(
            matches!(
                refused,
                Err(ProfileLoadError::NonOverlayableField {
                    field: "audit_log_path"
                })
            ),
            "{refused:?}"
        );
        let loosened = load_with_overlay_from_dir(
            &name,
            dir.path(),
            HashMap::from([("mcp_disabled", serde_json::json!(false))]),
            None,
        );
        assert!(
            matches!(
                loosened,
                Err(ProfileLoadError::OverlayMayOnlyTighten {
                    field: "mcp_disabled"
                })
            ),
            "{loosened:?}"
        );
        let accepted = load_with_overlay_from_dir(
            &name,
            dir.path(),
            HashMap::from([("rpc_url", serde_json::json!("https://overlay.example"))]),
            None,
        )
        .expect("testnet rpc_url overlay loads");
        assert_eq!(accepted.rpc_url, "https://overlay.example");
    }

    /// The `PartialProfile` source between its attributes and its closing
    /// brace, with CRLF normalized.
    fn partial_profile_source() -> String {
        let source = include_str!("loader.rs").replace("\r\n", "\n");
        let start = source
            .find("struct PartialProfile {")
            .expect("PartialProfile is declared in this file");
        let attrs_start = source[..start].rfind("\n\n").map_or(0, |blank| blank + 2);
        let mut depth = 0usize;
        let mut end = None;
        for (offset, ch) in source[start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(start + offset + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        source[attrs_start..end.expect("PartialProfile closes")].to_owned()
    }

    /// Every serde alias or rename spelled in the `PartialProfile` block.
    fn partial_profile_serde_aliases(block: &str) -> Vec<String> {
        let mut aliases = Vec::new();
        for marker in ["alias = \"", "rename = \"", "rename(deserialize = \""] {
            let mut rest = block;
            while let Some(at) = rest.find(marker) {
                let after = &rest[at + marker.len()..];
                let close = after.find('"').expect("the attribute string closes");
                aliases.push(after[..close].to_owned());
                rest = &after[close..];
            }
        }
        aliases
    }

    /// The field rows of the class table are exactly `PartialProfile`'s
    /// fields; the remaining rows are its serde aliases.
    #[test]
    fn class_table_field_rows_equal_the_partial_profile_fields() {
        use std::collections::BTreeSet;
        let aliases: BTreeSet<String> = partial_profile_serde_aliases(&partial_profile_source())
            .into_iter()
            .collect();
        let field_rows: BTreeSet<&str> = OVERLAY_CLASSES
            .iter()
            .map(|(key, _)| *key)
            .filter(|key| !aliases.contains(*key))
            .collect();
        let fields: BTreeSet<&str> = PARTIAL_PROFILE_FIELD_NAMES.iter().copied().collect();
        assert_eq!(field_rows, fields);
        assert_eq!(
            OVERLAY_CLASSES.len(),
            fields.len() + aliases.len(),
            "every table key appears once"
        );
    }

    /// Every alias or rename in the `PartialProfile` block has a table row,
    /// and no attribute in the block renames or merges keys wholesale.
    #[test]
    fn every_partial_profile_alias_has_a_class_row() {
        let block = partial_profile_source();
        assert!(block.contains("struct PartialProfile {"));
        for forbidden in ["rename_all", "flatten", "untagged"] {
            assert!(
                !block.contains(forbidden),
                "PartialProfile uses `{forbidden}`, which the class table cannot list"
            );
        }
        let aliases = partial_profile_serde_aliases(&block);
        assert!(aliases.contains(&"usd_threshold".to_owned()));
        for alias in aliases {
            assert!(
                OVERLAY_CLASSES.iter().any(|(key, _)| *key == alias),
                "serde key `{alias}` has no overlay class row"
            );
        }
    }

    #[test]
    fn version_check_precedes_identity_and_overlay_checks() {
        let result = provider_load(
            "version = 99",
            "chain_id",
            serde_json::json!("stellar:mainnet"),
        );
        assert!(
            matches!(
                result,
                Err(ProfileLoadError::VersionUnsupported { supported: 3 })
            ),
            "{result:?}"
        );
    }

    #[test]
    fn validation_mapping_preserves_protected_codes_and_redacts_paths() {
        for err in one_of_every_variant() {
            let validation = err.to_validation_error();
            let expected = match &err {
                ProfileLoadError::NonOverlayableField { .. }
                | ProfileLoadError::OverlayMayOnlyTighten { .. } => "profile.non_overlayable_field",
                ProfileLoadError::ProtectedRequiresExplicitProfile { .. } => {
                    "profile.protected_requires_explicit_profile"
                }
                ProfileLoadError::NotFound => "validation.profile_not_found",
                ProfileLoadError::DeletionPending { .. } => "profile.deletion_pending",
                ProfileLoadError::MainnetRpcUrlRequired { .. } => {
                    "validation.mainnet_rpc_url_required"
                }
                ProfileLoadError::InvalidProviderAttestation { .. } => {
                    "validation.provider_attestation_invalid"
                }
                _ => "validation.config_invalid",
            };
            assert_eq!(validation.code(), expected, "{err:?}");
        }
        let home = std::env::var("HOME").expect("HOME is set in the test environment");
        let error = ProfileLoadError::MissingPolicySection {
            path: PathBuf::from(&home).join("mapping-sentinel.toml"),
        };
        let message = error.to_validation_error().to_string();
        assert!(message.contains("<HOME>"), "home prefix must be redacted");
        assert!(!message.contains(home.as_str()));
        assert!(message.contains("mapping-sentinel.toml"));
    }

    /// A command reports a refusal unchanged and any other save error with the
    /// operation, without the path that an I/O error can hold.
    #[test]
    fn a_save_error_names_the_operation_and_no_path() {
        let unserializable = || toml::to_string(&()).unwrap_err();
        for (error, code, message) in [
            (
                ProfileSaveError::Io(std::io::Error::new(
                    std::io::ErrorKind::StorageFull,
                    "/path-sentinel/.tmp1",
                )),
                "io.profile_save",
                "io (profile save): saving failed: no storage space".to_owned(),
            ),
            (
                ProfileSaveError::NoStateDir(crate::profile::schema::StateDirError),
                "io.profile_save",
                "io (profile save): saving failed: could not determine the profile directory"
                    .to_owned(),
            ),
            (
                ProfileSaveError::Serialize(unserializable()),
                "internal.unexpected_state",
                format!(
                    "unexpected internal state: saving failed: {}",
                    ProfileSaveError::Serialize(unserializable())
                ),
            ),
            (
                ProfileSaveError::Busy,
                "profile.busy",
                crate::error::ValidationError::ProfileBusy.to_string(),
            ),
        ] {
            let reported = error.to_wallet_error("saving failed");
            assert_eq!(
                (reported.code(), reported.to_string()),
                (code, message),
                "{error:?}"
            );
        }
    }

    fn minimal_toml() -> &'static str {
        static MINIMAL_TOML: std::sync::LazyLock<String> =
            std::sync::LazyLock::new(|| minimal_toml_with_extra(""));
        MINIMAL_TOML.as_str()
    }

    #[test]
    #[serial_test::serial]
    fn load_minimal_valid_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(minimal_toml());
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(p.version, 2);
        assert_eq!(p.chain_id, crate::profile::caip2::Caip2::Testnet);
        assert_eq!(p.network_passphrase, "Test SDF Network ; September 2015");
        // rpc_url defaults to testnet default
        assert!(!p.rpc_url.is_empty());
        // v2 fields present
        assert_eq!(
            p.audit_log_hash_chain_key_id.service,
            "stellar-agent-audit-test-profile"
        );
        // V2 profiles must carry an explicit `[policy]` section; this fixture
        // opts into V1 directly.
        assert_eq!(
            p.policy.engine,
            crate::profile::schema::PolicyEngineKind::V1
        );
        assert_eq!(p.oracle_provider_url, None);
        // The omitted window-state coordinate is derived from the profile name.
        assert_eq!(
            p.policy_window_state_key_id.service,
            "stellar-agent-policy-window-test-profile"
        );
        assert_eq!(p.policy_window_state_key_id.account, "default");
    }

    /// A profile TOML that explicitly sets `[policy_window_state_key_id]`
    /// overrides the name-derived default.
    #[test]
    #[serial_test::serial]
    fn load_explicit_policy_window_state_key_id_overrides_derived_default() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = format!(
            "{}\n[policy_window_state_key_id]\nservice = \"custom-window-service\"\naccount = \"custom-account\"\n",
            minimal_toml()
        );
        let (dir, name) = write_profile(&toml);
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(
            p.policy_window_state_key_id.service,
            "custom-window-service"
        );
        assert_eq!(p.policy_window_state_key_id.account, "custom-account");
    }

    fn version_only_profile_toml(version: u32) -> String {
        format!(
            "\nversion = {version}\nchain_id = \"stellar:testnet\"\n\n\
             [mcp_signer_default]\nservice = \"s\"\naccount = \"a\"\n\n\
             [mcp_nonce_key_alias]\nservice = \"n\"\naccount = \"a\"\n"
        )
    }

    fn v2_profile_toml(
        extra_top_level: &str,
        signer: (&str, &str),
        nonce: (&str, &str),
        profile_suffix: &str,
        include_policy: bool,
    ) -> String {
        let mut out = String::from("version = 2\nchain_id = \"stellar:testnet\"\n");
        if !extra_top_level.is_empty() {
            out.push_str(extra_top_level);
            if !extra_top_level.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str(&format!(
            "\n[mcp_signer_default]\nservice = \"{}\"\naccount = \"{}\"\n\
             \n[mcp_nonce_key_alias]\nservice = \"{}\"\naccount = \"{}\"\n\
             \n[audit_log_hash_chain_key_id]\nservice = \"stellar-agent-audit-{profile_suffix}\"\naccount = \"default\"\n\
             \n[policy_owner_key_id]\nservice = \"stellar-agent-owner-{profile_suffix}\"\naccount = \"default\"\n\
             \n[attestation_key_id]\nservice = \"stellar-agent-attestation-{profile_suffix}\"\naccount = \"default\"\n\
             \n[counterparty_cache_key_id]\nservice = \"stellar-agent-counterparty-{profile_suffix}\"\naccount = \"default\"\n",
            signer.0, signer.1, nonce.0, nonce.1
        ));
        if include_policy {
            out.push_str("\n[policy]\nengine = \"v1\"\n");
        }
        out
    }

    #[test]
    fn load_rejects_v2_profile_missing_policy_section() {
        let toml = v2_profile_toml(
            "",
            ("stellar-agent-signer", "test"),
            ("stellar-agent-nonce", "test"),
            "test-profile",
            false,
        );
        let (dir, name) = write_profile(&toml);
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();

        assert!(
            matches!(err, ProfileLoadError::MissingPolicySection { .. }),
            "expected MissingPolicySection, got {err}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn load_accepts_v2_profile_with_explicit_noop_policy() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = minimal_toml().replace("engine = \"v1\"", "engine = \"noop\"");
        let (dir, name) = write_profile(&toml);
        let p = load_from_dir(&name, dir.path(), None).unwrap();

        assert_eq!(
            p.policy.engine,
            crate::profile::schema::PolicyEngineKind::Noop
        );
    }

    #[test]
    #[serial_test::serial]
    fn load_rpc_url_defaults_from_chain_id() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::profile::caip2::TESTNET_RPC_URL;
        let (dir, name) = write_profile(minimal_toml());
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(p.rpc_url, TESTNET_RPC_URL);
    }

    /// A mainnet file without `rpc_url` refuses: mainnet has no default
    /// endpoint, so the file must name one.
    #[test]
    fn mainnet_file_without_rpc_url_refuses() {
        let toml = minimal_toml().replace("stellar:testnet", "stellar:mainnet");
        let (dir, name) = write_profile(&toml);
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();
        assert!(
            matches!(&err, ProfileLoadError::MainnetRpcUrlRequired { name: refused } if refused == &name),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            err.to_validation_error().code(),
            "validation.mainnet_rpc_url_required"
        );
    }

    // ── Endpoint rule ────────────────────────────────────────────────────────

    /// A valid mainnet primary endpoint for rows that vary another field.
    const RULE_MAINNET_RPC: &str = "https://rpc.example.invalid";

    /// The endpoint fields of one rule-table row.
    #[derive(Clone, Copy)]
    struct Endpoints<'a> {
        rpc_url: Option<&'a str>,
        secondary_rpc_url: Option<&'a str>,
        oracle_provider_url: Option<&'a str>,
    }

    impl<'a> Endpoints<'a> {
        /// The endpoints with `field` set to `value` over the base `rpc_url`.
        fn with(rpc_url: Option<&'a str>, field: &str, value: &'a str) -> Self {
            let mut endpoints = Self {
                rpc_url,
                secondary_rpc_url: None,
                oracle_provider_url: None,
            };
            match field {
                "rpc_url" => endpoints.rpc_url = Some(value),
                "secondary_rpc_url" => endpoints.secondary_rpc_url = Some(value),
                "oracle_provider_url" => endpoints.oracle_provider_url = Some(value),
                other => panic!("no endpoint field `{other}`"),
            }
            endpoints
        }
    }

    /// A profile TOML on `chain_id` carrying the given endpoint fields.
    fn endpoint_toml(chain_id: &str, endpoints: Endpoints<'_>) -> String {
        let mut lines = vec!["version = 2".to_owned()];
        for (field, value) in [
            ("rpc_url", endpoints.rpc_url),
            ("secondary_rpc_url", endpoints.secondary_rpc_url),
            ("oracle_provider_url", endpoints.oracle_provider_url),
        ] {
            if let Some(value) = value {
                lines.push(format!("{field} = \"{value}\""));
            }
        }
        minimal_toml()
            .replace("stellar:testnet", chain_id)
            .replace("version = 2", &lines.join("\n"))
    }

    /// The exact parse failure `url` reports for `raw`.
    fn parse_failure(raw: &str) -> EndpointUrlRejection {
        EndpointUrlRejection::Unparseable(url::Url::parse(raw).unwrap_err())
    }

    /// Every refusal of the endpoint rule, on both chains and all three
    /// fields, with the exact field and reason, and no sentinel component in
    /// the error's `Display`, its `Debug`, or the rendered envelope.
    #[test]
    #[serial_test::serial]
    fn endpoint_rule_refuses_each_field_with_its_exact_reason() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut rows: Vec<(&str, Endpoints<'_>, &str, EndpointUrlRejection)> = Vec::new();
        for field in ["rpc_url", "secondary_rpc_url", "oracle_provider_url"] {
            let base = (field != "rpc_url").then_some(RULE_MAINNET_RPC);
            for (value, reason) in [
                (sentinel::UNPARSEABLE, parse_failure(sentinel::UNPARSEABLE)),
                (sentinel::FTP, EndpointUrlRejection::UnsupportedScheme),
                (sentinel::HTTP, EndpointUrlRejection::ProtectedRequiresHttps),
                (
                    "http://127.0.0.1:8000",
                    EndpointUrlRejection::ProtectedRequiresHttps,
                ),
                (
                    "http://localhost:8000",
                    EndpointUrlRejection::ProtectedRequiresHttps,
                ),
                (
                    sentinel::HTTPS,
                    EndpointUrlRejection::ProtectedCredentialInUrl,
                ),
            ] {
                rows.push((
                    "stellar:mainnet",
                    Endpoints::with(base, field, value),
                    field,
                    reason,
                ));
            }
            for (value, reason) in [
                (sentinel::UNPARSEABLE, parse_failure(sentinel::UNPARSEABLE)),
                (sentinel::FTP, EndpointUrlRejection::UnsupportedScheme),
                (
                    "ftp://host.invalid/",
                    EndpointUrlRejection::UnsupportedScheme,
                ),
            ] {
                rows.push((
                    "stellar:testnet",
                    Endpoints::with(None, field, value),
                    field,
                    reason,
                ));
            }
        }

        for (chain_id, endpoints, field, reason) in rows {
            let (dir, name) = write_profile(&endpoint_toml(chain_id, endpoints));
            let err = load_from_dir(&name, dir.path(), None).unwrap_err();
            match &err {
                ProfileLoadError::InvalidEndpointUrl { source, .. } => assert_eq!(
                    source,
                    &EndpointUrlError { field, reason },
                    "{chain_id} `{field}`"
                ),
                other => panic!("{chain_id} `{field}` ({reason:?}): unexpected {other:?}"),
            }
            assert_no_sentinel(&err.to_string());
            assert_no_sentinel(&format!("{err:?}"));
            let validation = err.to_validation_error();
            assert_eq!(validation.code(), "validation.config_invalid");
            let envelope = crate::envelope::Envelope::<()>::err(
                &crate::error::WalletError::Validation(validation),
            );
            assert_no_sentinel(&serde_json::to_string(&envelope).unwrap());
        }
    }

    /// Standard testnet accepts plaintext loopback and userinfo in all three fields.
    #[test]
    #[serial_test::serial]
    fn endpoint_rule_accepts_testnet_plaintext_and_userinfo() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for value in [
            "http://127.0.0.1:8000",
            "https://user:pass@rpc.example.invalid/",
        ] {
            let endpoints = Endpoints {
                rpc_url: Some(value),
                secondary_rpc_url: Some(value),
                oracle_provider_url: Some(value),
            };
            let (dir, name) = write_profile(&endpoint_toml("stellar:testnet", endpoints));
            let profile = load_from_dir(&name, dir.path(), None).unwrap();
            assert_eq!(profile.rpc_url, value);
            assert_eq!(profile.secondary_rpc_url.as_deref(), Some(value));
            assert_eq!(
                profile.oracle_provider_url,
                Some(url::Url::parse(value).unwrap())
            );
        }
    }

    /// The loader reports the first broken field in the order `rpc_url`,
    /// `secondary_rpc_url`, `oracle_provider_url`.
    #[test]
    #[serial_test::serial]
    fn endpoint_rule_reports_the_first_broken_field() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (rpc_url, expected) in [
            ("http://rpc.example.invalid", "rpc_url"),
            (RULE_MAINNET_RPC, "secondary_rpc_url"),
        ] {
            let endpoints = Endpoints {
                rpc_url: Some(rpc_url),
                secondary_rpc_url: Some("http://secondary.example.invalid"),
                oracle_provider_url: Some("https://user:pass@oracle.example.invalid/"),
            };
            let (dir, name) = write_profile(&endpoint_toml("stellar:mainnet", endpoints));
            match load_from_dir(&name, dir.path(), None) {
                Err(ProfileLoadError::InvalidEndpointUrl { source, .. }) => {
                    assert_eq!(source.field, expected, "rpc_url `{rpc_url}`");
                }
                other => panic!("rpc_url `{rpc_url}`: unexpected {other:?}"),
            }
        }
    }

    /// A mainnet file whose three endpoints pass the rule loads them as
    /// written, including an HTTPS loopback endpoint.
    #[test]
    #[serial_test::serial]
    fn endpoint_rule_accepts_mainnet_https_endpoints() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let endpoints = Endpoints {
            rpc_url: Some("https://127.0.0.1:8443"),
            secondary_rpc_url: Some("https://secondary.example.invalid"),
            oracle_provider_url: Some("https://oracle.example.invalid/"),
        };
        let mut file = endpoint_toml("stellar:mainnet", endpoints);
        file.push_str(
            &toml::to_string(&serde_json::json!({"providers": {
                "secondary": provider_record("secondary.example.invalid", true),
                "oracle": provider_record("oracle.example.invalid", true)
            }}))
            .unwrap(),
        );
        let file = with_primary_record(&file, "127.0.0.1");
        let (dir, name) = write_profile(&file);
        let profile = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(profile.rpc_url, "https://127.0.0.1:8443");
        assert_eq!(
            profile.secondary_rpc_url.as_deref(),
            Some("https://secondary.example.invalid")
        );
        assert_eq!(
            profile.oracle_provider_url.as_ref().map(url::Url::as_str),
            Some("https://oracle.example.invalid/")
        );
    }

    #[test]
    #[serial_test::serial]
    fn load_explicit_rpc_url_overrides_default() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = v2_profile_toml(
            "rpc_url = \"https://custom-rpc.example.com\"",
            ("s", "a"),
            ("n", "a"),
            "test",
            true,
        );
        let (dir, name) = write_profile(&toml);
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(p.rpc_url, "https://custom-rpc.example.com");
    }

    #[test]
    #[serial_test::serial]
    fn load_explicit_oracle_provider_url_parses_url() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = v2_profile_toml(
            "oracle_provider_url = \"https://oracle-rpc.example.com\"",
            ("s", "a"),
            ("n", "a"),
            "test",
            true,
        );
        let (dir, name) = write_profile(&toml);
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(
            p.oracle_provider_url.as_ref().map(url::Url::as_str),
            Some("https://oracle-rpc.example.com/")
        );
    }

    #[test]
    fn load_version_unsupported_fails_fast() {
        let toml = version_only_profile_toml(9);
        let (dir, name) = write_profile(&toml);
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::VersionUnsupported { supported: 3 }),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn load_not_found_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = load_from_dir("nonexistent", dir.path(), None).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::NotFound),
            "unexpected error: {err}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn load_invalid_rpc_url_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = v2_profile_toml("rpc_url = \"not-a-url\"", ("s", "a"), ("n", "a"), "t", true);
        let (dir, name) = write_profile(&toml);
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();
        assert!(
            matches!(
                err,
                ProfileLoadError::InvalidEndpointUrl {
                    source: EndpointUrlError {
                        field: "rpc_url",
                        reason: EndpointUrlRejection::Unparseable(_),
                    },
                    ..
                }
            ),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn save_and_reload_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "nonce-svc", "nonce-acct")
            .with_profile_name("round-trip")
            .audit_log_path(dir.path().join("audit.log"))
            .build();
        save_to_dir("round-trip", &profile, dir.path()).unwrap();

        let loaded = load_from_dir("round-trip", dir.path(), None).unwrap();
        assert_eq!(loaded.chain_id, profile.chain_id);
        assert_eq!(loaded.rpc_url, profile.rpc_url);
        assert_eq!(loaded.network_passphrase, profile.network_passphrase);
        assert_eq!(
            loaded.mcp_signer_default.service,
            profile.mcp_signer_default.service
        );
        assert_eq!(
            loaded.mcp_nonce_key_alias.service,
            profile.mcp_nonce_key_alias.service
        );
        assert_eq!(
            loaded.cross_check_threshold_stroops,
            profile.cross_check_threshold_stroops
        );
        assert!(!loaded.mcp_disabled);
        // v2 fields round-trip
        assert_eq!(
            loaded.audit_log_hash_chain_key_id.service,
            profile.audit_log_hash_chain_key_id.service
        );
        assert_eq!(
            loaded.policy_owner_key_id.service,
            profile.policy_owner_key_id.service
        );
        assert_eq!(
            loaded.attestation_key_id.service,
            profile.attestation_key_id.service
        );
        assert_eq!(
            loaded.counterparty_cache_key_id.service,
            profile.counterparty_cache_key_id.service
        );
        assert_eq!(loaded.policy.engine, profile.policy.engine);
    }

    #[test]
    fn list_profiles_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let names = list_profiles_in_dir(dir.path()).unwrap();
        assert!(names.is_empty());
    }

    #[test]
    fn list_profiles_nonexistent_dir() {
        let dir = std::path::PathBuf::from("/nonexistent/path/that/does/not/exist");
        let names = list_profiles_in_dir(&dir).unwrap();
        assert!(names.is_empty());
    }

    #[test]
    fn list_profiles_multiple_sorted() {
        let dir = tempfile::tempdir().unwrap();
        for name in &["zebra", "alpha", "middle"] {
            let path = dir.path().join(format!("{name}.toml"));
            std::fs::write(path, minimal_toml()).unwrap();
        }
        let names = list_profiles_in_dir(dir.path()).unwrap();
        assert_eq!(names, vec!["alpha", "middle", "zebra"]);
    }

    #[test]
    #[serial_test::serial]
    fn cross_check_threshold_stroops_defaults_to_minimum_floor_on_load() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // A profile TOML with no cross_check_threshold_stroops field should
        // default to 0 (the serde default), and
        // effective_cross_check_threshold_stroops() returns MINIMUM_FLOOR.
        let (dir, name) = write_profile(minimal_toml());
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        // raw value is 0 (omitted), effective is MINIMUM_FLOOR
        assert_eq!(p.effective_cross_check_threshold_stroops(), MINIMUM_FLOOR);
    }

    #[test]
    fn load_version_1_fails_fast_with_unsupported() {
        // v1 profiles must be migrated first; the loader rejects them directly.
        let toml = version_only_profile_toml(1);
        let (dir, name) = write_profile(&toml);
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::VersionUnsupported { supported: 3 }),
            "expected VersionUnsupported for v1 profile, got {err}"
        );
    }

    /// The fallback reports a synthesized profile as `Synthesized` and an existing
    /// `default.toml` as `Persisted`, with the binding check each origin implies.
    #[test]
    #[serial_test::serial]
    fn load_default_or_testnet_fallback_reports_the_origin() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let (synthesized, origin) = load_default_or_testnet_fallback_from_dir(dir.path()).unwrap();
        assert_eq!(origin, ProfileOrigin::Synthesized);
        assert_eq!(
            origin.binding_check(),
            crate::audit_log::BindingCheck::CheckOnly
        );
        assert_eq!(synthesized.chain_id, Caip2::Testnet);

        std::fs::write(
            dir.path().join("default.toml"),
            minimal_toml().replace("test-profile", "default"),
        )
        .unwrap();
        let (persisted, origin) = load_default_or_testnet_fallback_from_dir(dir.path()).unwrap();
        assert_eq!(origin, ProfileOrigin::Persisted);
        assert_eq!(
            origin.binding_check(),
            crate::audit_log::BindingCheck::Enforce
        );
        assert_eq!(
            persisted.audit_log_hash_chain_key_id.service,
            "stellar-agent-audit-default"
        );
    }

    /// The synthesised first-run profile must use `policy.engine = Noop`, not `V1`.
    ///
    /// The synthesised profile is never persisted and has no owner-key entry in
    /// the keyring.  If the engine were `V1` (`PolicyEngineKind::default()`),
    /// `WalletServer::new` would call `fetch_owner_pubkey_from_keyring("default")`
    /// and return `BuildRegistryError::OwnerKeyAbsent`, crashing the MCP server
    /// on first run before the operator has initialised any profile.
    ///
    /// The first-run MCP startup path must not crash when no profile file exists.
    ///
    /// Newly-minted profiles default to V1; the loader fallback synthesised for
    /// first-run is exempt because it is transient and keyring-less.
    ///
    /// The synthesized first-run profile uses the Noop engine.
    #[test]
    #[serial_test::serial]
    fn load_default_or_testnet_fallback_synthesised_profile_retains_noop_engine() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::profile::schema::PolicyEngineKind;

        let synthesised = super::synthesise_default_first_run_profile();

        assert_eq!(
            synthesised.policy.engine,
            PolicyEngineKind::Noop,
            "synthesise_default_first_run_profile must return Noop engine; \
             got {:?}; deleting .with_noop_engine() from the helper body will \
             crash WalletServer::new on first run",
            synthesised.policy.engine
        );
    }

    // ── Multicall guard tests ─────────────────────────────────────────────────

    /// Minimal `MulticallRegistryHook` stub that unconditionally reports a
    /// registry entry present, regardless of the passphrase.
    struct AlwaysPresentHook;

    impl MulticallRegistryHook for AlwaysPresentHook {
        fn lookup(&self, _network_passphrase: &str) -> Option<()> {
            Some(())
        }
    }

    /// Minimal hook that always reports no registry entry.
    struct NeverPresentHook;

    impl MulticallRegistryHook for NeverPresentHook {
        fn lookup(&self, _network_passphrase: &str) -> Option<()> {
            None
        }
    }

    /// When a multicall registry entry exists for the profile's network AND the
    /// profile has no `secondary_rpc_url`, `load_from_dir` must refuse with
    /// `ProfileLoadError::MulticallRequiresSecondaryRpc`.
    #[test]
    #[serial_test::serial]
    fn profile_load_refuses_when_multicall_registered_without_secondary_rpc_url() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // minimal_toml() has no secondary_rpc_url: it will trigger the guard.
        let (dir, name) = write_profile(minimal_toml());
        let hook = AlwaysPresentHook;

        let err = load_from_dir(&name, dir.path(), Some(&hook)).unwrap_err();

        assert!(
            matches!(err, ProfileLoadError::MulticallRequiresSecondaryRpc { .. }),
            "expected MulticallRequiresSecondaryRpc, got: {err}"
        );

        if let ProfileLoadError::MulticallRequiresSecondaryRpc {
            ref profile_name,
            ref network_safename,
        } = err
        {
            assert_eq!(profile_name, &name, "profile_name field must match");
            // testnet passphrase "Test SDF Network ; September 2015" →
            // "test_sdf_network_september_2015"
            assert!(
                !network_safename.is_empty(),
                "network_safename must be non-empty"
            );
            assert!(
                network_safename
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_'),
                "network_safename must contain only alphanumeric + underscore; got: {network_safename}"
            );
        }

        let msg = err.to_string();
        assert!(
            msg.contains("secondary_rpc_url"),
            "error message must mention secondary_rpc_url; got: {msg}"
        );
    }

    /// When a multicall registry entry exists AND the profile has a
    /// `secondary_rpc_url`, loading must succeed (the guard must not fire).
    #[test]
    #[serial_test::serial]
    fn profile_load_accepts_when_multicall_registered_with_secondary_rpc_url() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // The secondary URL is a root field before any section headers.
        let toml = minimal_toml_with_extra("secondary_rpc_url = \"https://secondary.example.com\"");
        let (dir, name) = write_profile(&toml);
        let hook = AlwaysPresentHook;

        let profile = load_from_dir(&name, dir.path(), Some(&hook)).unwrap();
        assert_eq!(
            profile.secondary_rpc_url.as_deref(),
            Some("https://secondary.example.com"),
            "secondary_rpc_url must be preserved after load"
        );
    }

    /// When no multicall registry entry exists (`NeverPresentHook`), the guard
    /// must not fire even when `secondary_rpc_url` is absent.
    #[test]
    #[serial_test::serial]
    fn profile_load_accepts_when_no_multicall_registry_entry() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(minimal_toml());
        let hook = NeverPresentHook;

        // Should succeed: hook reports no entry, guard is skipped.
        let profile = load_from_dir(&name, dir.path(), Some(&hook)).unwrap();
        assert!(
            profile.secondary_rpc_url.is_none(),
            "secondary_rpc_url should be None (not set in minimal_toml)"
        );
    }

    /// `network_safename_from_passphrase` must produce a safe name for the
    /// known Stellar network passphrases.
    #[test]
    fn network_safename_from_passphrase_known_networks() {
        assert_eq!(
            network_safename_from_passphrase("Test SDF Network ; September 2015"),
            "test_sdf_network_september_2015"
        );
        assert_eq!(
            network_safename_from_passphrase("Public Global Stellar Network ; September 2015"),
            "public_global_stellar_network_september_2015"
        );
    }

    // ── scan_id_bound / horizon_bound validation ──────────────────────────────

    /// [`minimal_toml`] with the signer placeholder that a pin replaces.
    fn unpinned_toml() -> String {
        minimal_toml().replacen(
            "service = \"stellar-agent-signer\"\naccount = \"test\"",
            "service = \"stellar-agent-signer\"\naccount = \"default\"",
            1,
        )
    }

    /// Asserts that a change left no temporary file beside the profile.
    fn assert_only_profile_and_lock(dir: &Path, name: &str) {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [format!("{name}.profile.lock"), format!("{name}.toml")]
        );
    }

    fn minimal_toml_with_extra(extra_kv: &str) -> String {
        v2_profile_toml(
            extra_kv,
            ("stellar-agent-signer", "test"),
            ("stellar-agent-nonce", "test"),
            "test-profile",
            true,
        )
    }

    /// `smart_account_max_context_rule_scan_id` at exactly the upper bound
    /// (10_000) must be accepted.
    #[test]
    #[serial_test::serial]
    fn load_scan_id_at_upper_bound_is_accepted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = minimal_toml_with_extra(&format!(
            "smart_account_max_context_rule_scan_id = {MIRRORED_UPPER_BOUND_MAX_SCAN_ID}"
        ));
        let (dir, name) = write_profile(&toml);
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(
            p.smart_account_max_context_rule_scan_id,
            Some(MIRRORED_UPPER_BOUND_MAX_SCAN_ID)
        );
    }

    /// `smart_account_max_context_rule_scan_id` exceeding the upper bound
    /// (10_001) must be rejected with `ProfileLoadError::InvalidScanIdBound`.
    #[test]
    #[serial_test::serial]
    fn load_scan_id_above_upper_bound_is_rejected() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = minimal_toml_with_extra(&format!(
            "smart_account_max_context_rule_scan_id = {}",
            MIRRORED_UPPER_BOUND_MAX_SCAN_ID + 1
        ));
        let (dir, name) = write_profile(&toml);
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();

        assert!(
            matches!(
                err,
                ProfileLoadError::InvalidScanIdBound {
                    upper_bound: MIRRORED_UPPER_BOUND_MAX_SCAN_ID,
                }
            ),
            "expected InvalidScanIdBound with the configured cap, got: {err}"
        );
        let msg = err.to_string();
        assert!(
            !msg.contains(&(MIRRORED_UPPER_BOUND_MAX_SCAN_ID + 1).to_string()),
            "error message must not repeat the rejected value; got: {msg}"
        );
        assert!(
            msg.contains(&MIRRORED_UPPER_BOUND_MAX_SCAN_ID.to_string()),
            "error message must include the cap; got: {msg}"
        );
    }

    /// A large `smart_account_max_context_rule_scan_id` (u32::MAX) is rejected.
    #[test]
    #[serial_test::serial]
    fn load_scan_id_max_u32_is_rejected() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = minimal_toml_with_extra(&format!(
            "smart_account_max_context_rule_scan_id = {}",
            u32::MAX
        ));
        let (dir, name) = write_profile(&toml);
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::InvalidScanIdBound { .. }),
            "expected InvalidScanIdBound for u32::MAX, got: {err}"
        );
    }

    /// `session_rule_max_horizon_ledgers` at exactly the upper bound (10_000)
    /// must be accepted.
    #[test]
    #[serial_test::serial]
    fn load_horizon_at_upper_bound_is_accepted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = minimal_toml_with_extra(&format!(
            "session_rule_max_horizon_ledgers = {MIRRORED_UPPER_BOUND_HORIZON_LEDGERS}"
        ));
        let (dir, name) = write_profile(&toml);
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(
            p.session_rule_max_horizon_ledgers,
            Some(MIRRORED_UPPER_BOUND_HORIZON_LEDGERS)
        );
    }

    /// `session_rule_max_horizon_ledgers` exceeding the upper bound (10_001)
    /// must be rejected with `ProfileLoadError::InvalidHorizonBound`.
    #[test]
    #[serial_test::serial]
    fn load_horizon_above_upper_bound_is_rejected() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = minimal_toml_with_extra(&format!(
            "session_rule_max_horizon_ledgers = {}",
            MIRRORED_UPPER_BOUND_HORIZON_LEDGERS + 1
        ));
        let (dir, name) = write_profile(&toml);
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();

        assert!(
            matches!(
                err,
                ProfileLoadError::InvalidHorizonBound {
                    upper_bound: MIRRORED_UPPER_BOUND_HORIZON_LEDGERS,
                }
            ),
            "expected InvalidHorizonBound with the configured cap, got: {err}"
        );
        let msg = err.to_string();
        assert!(
            !msg.contains(&(MIRRORED_UPPER_BOUND_HORIZON_LEDGERS + 1).to_string()),
            "error message must not repeat the rejected value; got: {msg}"
        );
    }

    /// A large `session_rule_max_horizon_ledgers` (u32::MAX) is rejected.
    #[test]
    #[serial_test::serial]
    fn load_horizon_max_u32_is_rejected() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml =
            minimal_toml_with_extra(&format!("session_rule_max_horizon_ledgers = {}", u32::MAX));
        let (dir, name) = write_profile(&toml);
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::InvalidHorizonBound { .. }),
            "expected InvalidHorizonBound for u32::MAX, got: {err}"
        );
    }

    // ── [served_pages] ───────────────────────────────────────────────────────

    /// A profile with no `[served_pages]` block loads with no served-page
    /// identity: the pages render neutral rather than falling back to the
    /// project's own name and mark.
    #[test]
    #[serial_test::serial]
    fn load_without_served_pages_block_yields_no_identity() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(minimal_toml());
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert!(p.served_pages.is_none());
    }

    #[test]
    #[serial_test::serial]
    fn load_served_pages_block_carries_the_name_and_the_mark_flag() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = minimal_toml_with_extra(
            "[served_pages]\ndisplay_name = \"Acme Ops\"\nshow_project_mark = true",
        );
        let (dir, name) = write_profile(&toml);
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        let cfg = p.served_pages.expect("[served_pages] must load");
        assert_eq!(cfg.display_name.as_deref(), Some("Acme Ops"));
        assert!(cfg.show_project_mark);
    }

    /// A `display_name` at exactly the render bound is accepted.
    #[test]
    #[serial_test::serial]
    fn load_served_page_display_name_at_bound_is_accepted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = minimal_toml_with_extra(&format!(
            "[served_pages]\ndisplay_name = \"{}\"",
            "n".repeat(MAX_SERVED_PAGE_DISPLAY_NAME_CHARS)
        ));
        let (dir, name) = write_profile(&toml);
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(
            p.served_pages
                .and_then(|cfg| cfg.display_name)
                .map(|n| n.chars().count()),
            Some(MAX_SERVED_PAGE_DISPLAY_NAME_CHARS)
        );
    }

    /// A `display_name` past the render bound is refused rather than silently
    /// rendered as a prefix of what the operator wrote.
    #[test]
    #[serial_test::serial]
    fn load_served_page_display_name_above_bound_is_rejected() {
        assert_eq!(MAX_SERVED_PAGE_DISPLAY_NAME_CHARS, 64);
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = minimal_toml_with_extra(&format!(
            "[served_pages]\ndisplay_name = \"{}\"",
            "n".repeat(MAX_SERVED_PAGE_DISPLAY_NAME_CHARS + 1)
        ));
        let (dir, name) = write_profile(&toml);
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();
        assert!(
            matches!(
                err,
                ProfileLoadError::InvalidServedPageDisplayName {
                    chars,
                    upper_bound: MAX_SERVED_PAGE_DISPLAY_NAME_CHARS,
                    ..
                } if chars == MAX_SERVED_PAGE_DISPLAY_NAME_CHARS + 1
            ),
            "expected InvalidServedPageDisplayName above the cap, got: {err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains(&(MAX_SERVED_PAGE_DISPLAY_NAME_CHARS + 1).to_string()),
            "{msg}"
        );
        assert!(
            msg.contains(&MAX_SERVED_PAGE_DISPLAY_NAME_CHARS.to_string()),
            "{msg}"
        );
    }

    /// The bound counts characters, so a multi-byte name is measured the way
    /// the renderer truncates it.
    #[test]
    #[serial_test::serial]
    fn load_served_page_display_name_bound_counts_characters() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = minimal_toml_with_extra(&format!(
            "[served_pages]\ndisplay_name = \"{}\"",
            "\u{4E2D}".repeat(MAX_SERVED_PAGE_DISPLAY_NAME_CHARS)
        ));
        let (dir, name) = write_profile(&toml);
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert!(
            p.served_pages.is_some(),
            "a 64-character name must load regardless of its byte length"
        );
    }

    /// When both bounds are at (or below) the limit, the profile loads successfully.
    #[test]
    #[serial_test::serial]
    fn load_both_bounds_within_limits_accepted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let toml = minimal_toml_with_extra(
            "smart_account_max_context_rule_scan_id = 100\nsession_rule_max_horizon_ledgers = 1000",
        );
        let (dir, name) = write_profile(&toml);
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(p.smart_account_max_context_rule_scan_id, Some(100));
        assert_eq!(p.session_rule_max_horizon_ledgers, Some(1000));
    }

    // ── mcp_disabled field ────────────────────────────────────────────────────

    /// `mcp_disabled = true` round-trips through save + reload.
    #[test]
    fn mcp_disabled_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("disabled-test")
            .audit_log_path(dir.path().join("audit.log"))
            .mcp_disabled()
            .build();
        profile.mcp_disabled = true;

        save_to_dir("disabled-test", &profile, dir.path()).unwrap();
        let loaded = load_from_dir("disabled-test", dir.path(), None).unwrap();
        assert!(
            loaded.mcp_disabled,
            "mcp_disabled=true must survive a round-trip"
        );
    }

    // ── classic fee fields round-trip ─────────────────────────────────────────

    /// `classic_fee_per_op_stroops` and `classic_max_fee_per_op_stroops` round-trip.
    #[test]
    fn classic_fee_fields_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("fee-test")
            .audit_log_path(dir.path().join("audit.log"))
            .classic_fee_per_op_stroops(Some(200))
            .classic_max_fee_per_op_stroops(Some(1000))
            .build();

        save_to_dir("fee-test", &profile, dir.path()).unwrap();
        let loaded = load_from_dir("fee-test", dir.path(), None).unwrap();
        assert_eq!(loaded.classic_fee_per_op_stroops, Some(200));
        assert_eq!(loaded.classic_max_fee_per_op_stroops, Some(1000));
    }

    /// When `classic_fee_per_op_stroops` is `None`, it is omitted from the
    /// serialised TOML and reloads as `None`.
    #[test]
    fn classic_fee_none_round_trips_as_none() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("fee-none")
            .audit_log_path(dir.path().join("audit.log"))
            .build();

        save_to_dir("fee-none", &profile, dir.path()).unwrap();
        let loaded = load_from_dir("fee-none", dir.path(), None).unwrap();
        assert_eq!(loaded.classic_fee_per_op_stroops, None);
        assert_eq!(loaded.classic_max_fee_per_op_stroops, None);
    }

    // ── pool_config absent in fresh profile ───────────────────────────────────

    /// A freshly-built profile has `pool_config = None` and `pool_master_key_id = None`.
    #[test]
    fn fresh_profile_has_no_pool_config() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("pool-test")
            .audit_log_path(dir.path().join("audit.log"))
            .build();

        save_to_dir("pool-test", &profile, dir.path()).unwrap();
        let loaded = load_from_dir("pool-test", dir.path(), None).unwrap();
        assert!(
            loaded.pool_config.is_none(),
            "pool_config must be None in fresh profile"
        );
        assert!(
            loaded.pool_master_key_id.is_none(),
            "pool_master_key_id must be None in fresh profile"
        );
    }

    // ── set_pool_state_on_disk raw-document patch ─────────────────────────────

    /// Builds a pool-state fixture: a master keyring reference plus a
    /// two-channel config. The channel public keys are bookkeeping strings
    /// (never parsed as strkeys by the loader), so elided placeholders are
    /// sufficient.
    fn pool_state_fixture() -> (
        crate::profile::schema::KeyringEntryRef,
        crate::profile::schema::PoolConfig,
    ) {
        use crate::profile::schema::{KeyringEntryRef, PoolChannelRecord, PoolConfig};
        (
            KeyringEntryRef::new("stellar-agent-pool-test-profile", "default"),
            PoolConfig::new(
                2,
                vec![
                    PoolChannelRecord::new(1, "GABC...CH1"),
                    PoolChannelRecord::new(2, "GDEF...CH2"),
                ],
            ),
        )
    }

    /// The raw-document patch writes exactly the two pool keys and leaves the
    /// rest of the stored document semantically identical. In particular the
    /// loader-derived fields (`rpc_url`, `network_passphrase`,
    /// `audit_log_path`, `policy_window_state_key_id`) that a [`load`] +
    /// [`save`] round trip would materialise must NOT appear: the fixture
    /// TOML omits them, and they must still be absent after the patch.
    #[test]
    #[serial_test::serial]
    fn set_pool_state_on_disk_patches_only_the_pool_keys() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(minimal_toml());
        let before: toml::Value = toml::from_str(minimal_toml()).unwrap();
        let (master_ref, cfg) = pool_state_fixture();

        set_pool_state_on_disk(&name, dir.path(), &master_ref, &cfg).unwrap();

        let written = std::fs::read_to_string(dir.path().join(format!("{name}.toml"))).unwrap();
        let mut after: toml::Value = toml::from_str(&written).unwrap();
        let table = after.as_table_mut().unwrap();

        let got_ref: crate::profile::schema::KeyringEntryRef = table
            .remove("pool_master_key_id")
            .expect("pool_master_key_id must be written")
            .try_into()
            .unwrap();
        let got_cfg: crate::profile::schema::PoolConfig = table
            .remove("pool_config")
            .expect("pool_config must be written")
            .try_into()
            .unwrap();
        assert_eq!(got_ref, master_ref);
        assert_eq!(got_cfg, cfg);

        for derived in [
            "rpc_url",
            "network_passphrase",
            "audit_log_path",
            "policy_window_state_key_id",
        ] {
            assert!(
                !table.contains_key(derived),
                "loader-derived field '{derived}' must not be materialised \
                 into the stored document; got:\n{written}"
            );
        }
        assert_eq!(
            after, before,
            "with the pool keys removed, the patched document must equal the \
             original; got:\n{written}"
        );
    }

    /// Keys the profile schema does not model retain their values after the patch.
    #[test]
    #[serial_test::serial]
    fn set_pool_state_on_disk_preserves_unmodelled_keys() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let toml_with_extra = format!("{}\nx_unmodelled_key = \"keep-me\"\n", minimal_toml());
        let (dir, name) = write_profile(&toml_with_extra);
        let (master_ref, cfg) = pool_state_fixture();

        set_pool_state_on_disk(&name, dir.path(), &master_ref, &cfg).unwrap();

        let written = std::fs::read_to_string(dir.path().join(format!("{name}.toml"))).unwrap();
        assert!(
            written.contains("x_unmodelled_key = \"keep-me\""),
            "keys outside the schema must survive the raw-document patch; got:\n{written}"
        );
        let profiles = default_profile_dir().unwrap();
        std::fs::create_dir_all(&profiles).unwrap();
        std::fs::write(profiles.join(format!("{name}.toml")), &written).unwrap();
        let mut checkpoint_master = master_ref.clone();
        checkpoint_master.account.push_str("-checkpoint");
        let checkpoint = set_pool_initialization(&name, &checkpoint_master, None).unwrap();
        let checkpoint_doc: toml::Value =
            toml::from_str(&std::fs::read_to_string(checkpoint).unwrap()).unwrap();
        let mut expected: toml::Value = toml::from_str(&written).unwrap();
        expected["pool_master_key_id"] = toml::Value::try_from(&checkpoint_master).unwrap();
        assert_eq!(checkpoint_doc, expected);
    }

    /// A second `set_pool_state_on_disk` (the `pool init --force` shape)
    /// replaces the previous pool bookkeeping wholesale.
    #[test]
    #[serial_test::serial]
    fn set_pool_state_on_disk_overwrites_previous_pool_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::profile::schema::{KeyringEntryRef, PoolChannelRecord, PoolConfig};
        let (dir, name) = write_profile(minimal_toml());
        let (master_ref, first_cfg) = pool_state_fixture();
        set_pool_state_on_disk(&name, dir.path(), &master_ref, &first_cfg).unwrap();

        let second_ref = KeyringEntryRef::new("stellar-agent-pool-test-profile", "rotated");
        let second_cfg = PoolConfig::new(1, vec![PoolChannelRecord::new(1, "GXYZ...NEW")]);
        set_pool_state_on_disk(&name, dir.path(), &second_ref, &second_cfg).unwrap();

        let loaded = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(loaded.pool_master_key_id, Some(second_ref));
        let cfg = loaded.pool_config.expect("pool_config must be present");
        assert_eq!(cfg, second_cfg);
        assert_eq!(
            cfg.channels.len(),
            1,
            "channels must be replaced, not appended"
        );
    }

    /// The patched document loads through the normal loader and yields the
    /// pool state as typed schema values (serde-shape parity with
    /// [`save`]'s full-profile serialisation).
    #[test]
    #[serial_test::serial]
    fn set_pool_state_on_disk_round_trips_through_load() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(minimal_toml());
        let (master_ref, cfg) = pool_state_fixture();
        set_pool_state_on_disk(&name, dir.path(), &master_ref, &cfg).unwrap();

        let loaded = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(loaded.pool_master_key_id, Some(master_ref));
        assert_eq!(loaded.pool_config, Some(cfg));
    }

    /// A TOML that omits `audit_log_path` loads with the PER-PROFILE default
    /// the field's contract documents (`<root>/audit/<name>.jsonl`), keyed by
    /// the profile name the loader was asked for: never a host-global
    /// shared file.
    #[test]
    #[serial_test::serial]
    fn load_unset_audit_log_path_defaults_per_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(minimal_toml());
        let loaded = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(
            loaded.audit_log_path,
            crate::profile::schema::default_audit_log_path_for(&name),
            "unset audit_log_path must resolve per-profile"
        );
        assert_eq!(
            loaded.audit_log_path.file_name().unwrap(),
            format!("{name}.jsonl").as_str()
        );
    }

    /// A missing profile file is refused, not silently created: pool state is
    /// only ever patched into an existing profile document.
    #[test]
    fn set_pool_state_on_disk_missing_profile_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let (master_ref, cfg) = pool_state_fixture();
        let err = set_pool_state_on_disk("absent", dir.path(), &master_ref, &cfg).unwrap_err();
        assert!(
            matches!(err, ProfileSaveError::Load(ProfileLoadError::NotFound)),
            "{err:?}"
        );
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "a failed patch creates neither a profile file nor a lock file"
        );
    }

    // ── list_profiles_in_dir ignores non-.toml files ──────────────────────────

    /// `list_profiles_in_dir` ignores files without a `.toml` extension and
    /// only returns names whose file has `.toml` extension.
    #[test]
    fn list_profiles_ignores_non_toml_files() {
        let dir = tempfile::tempdir().unwrap();

        std::fs::write(dir.path().join("alpha.toml"), minimal_toml()).unwrap();
        std::fs::write(dir.path().join("config.json"), "{}").unwrap();
        std::fs::write(dir.path().join("notes.txt"), "notes").unwrap();

        let names = list_profiles_in_dir(dir.path()).unwrap();
        assert_eq!(names, vec!["alpha"], "must return only .toml stems");
    }

    // ── load_with_overlay_from_dir ────────────────────────────────────────────
    /// An overlay replaces the default `false` value of `mcp_disabled`.
    #[test]
    #[serial_test::serial]
    fn load_with_overlay_overrides_mcp_disabled() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(minimal_toml());

        let mut overlay: HashMap<&'static str, serde_json::Value> = HashMap::new();
        overlay.insert("mcp_disabled", serde_json::Value::Bool(true));

        let p = load_with_overlay_from_dir(&name, dir.path(), overlay, None).unwrap();
        assert!(p.mcp_disabled, "overlay must override mcp_disabled to true");
    }

    /// `load_with_overlay_from_dir` returns `NotFound` when the profile file
    /// does not exist.
    #[test]
    fn load_with_overlay_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let overlay: HashMap<&'static str, serde_json::Value> = HashMap::new();
        let err = load_with_overlay_from_dir("ghost", dir.path(), overlay, None).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::NotFound),
            "expected NotFound, got: {err}"
        );
    }

    /// `load_with_overlay_from_dir` rejects an unsupported version even with an
    /// overlay supplied.
    #[test]
    fn load_with_overlay_rejects_wrong_version() {
        let bad_version_toml = version_only_profile_toml(9);
        let (dir, name) = write_profile(&bad_version_toml);
        let overlay: HashMap<&'static str, serde_json::Value> = HashMap::new();
        let err = load_with_overlay_from_dir(&name, dir.path(), overlay, None).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::VersionUnsupported { supported: 3 }),
            "expected VersionUnsupported, got: {err}"
        );
    }

    // ── network_safename edge cases ───────────────────────────────────────────

    /// `network_safename_from_passphrase` collapses consecutive non-alphanumeric
    /// runs into a single underscore.
    #[test]
    fn network_safename_collapses_consecutive_separators() {
        let result = network_safename_from_passphrase("foo   ;   bar");
        assert_eq!(result, "foo_bar");
    }

    /// `network_safename_from_passphrase` output contains only alphanumeric
    /// characters and underscores.
    #[test]
    fn network_safename_output_chars_are_safe() {
        let passphrases = [
            "Test SDF Network ; September 2015",
            "Public Global Stellar Network ; September 2015",
            "Standalone Network ; February 2017",
        ];
        for p in &passphrases {
            let safe = network_safename_from_passphrase(p);
            assert!(
                safe.chars().all(|c| c.is_alphanumeric() || c == '_'),
                "safename must contain only alphanumeric and underscore; got: {safe}"
            );
        }
    }

    // ── mirrored constants ────────────────────────────────────────────────────

    /// Module-level mirrored constants must equal their declared values.
    #[test]
    fn mirrored_constants_have_expected_values() {
        assert_eq!(MIRRORED_UPPER_BOUND_MAX_SCAN_ID, 10_000);
        assert_eq!(MIRRORED_UPPER_BOUND_HORIZON_LEDGERS, 10_000);
        assert_eq!(MIRRORED_MULTICALL_BUNDLE_CAP, 50);
        assert_eq!(MIRRORED_UPPER_BOUND_MULTICALL_BUNDLE_CAP, 75);
    }

    // ── multicall guard with None hook ────────────────────────────────────────

    /// When `multicall_hook` is `None`, the multicall guard is not evaluated
    /// regardless of profile content (no secondary_rpc_url required).
    #[test]
    #[serial_test::serial]
    fn multicall_guard_skipped_when_hook_is_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // minimal_toml has no secondary_rpc_url: would fail if guard fires.
        let (dir, name) = write_profile(minimal_toml());
        // Passing None should bypass the guard.
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert!(
            p.secondary_rpc_url.is_none(),
            "secondary_rpc_url must be None when not set in TOML"
        );
    }

    // ── save_to_dir + list round-trip ─────────────────────────────────────────

    /// A profile saved via `save_to_dir` appears in `list_profiles_in_dir`.
    #[test]
    fn save_to_dir_then_list_includes_name() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("saved-profile")
            .audit_log_path(dir.path().join("audit.log"))
            .build();

        let saved_path = save_to_dir("saved-profile", &profile, dir.path()).unwrap();
        assert!(saved_path.exists(), "saved file must exist after save");

        let names = list_profiles_in_dir(dir.path()).unwrap();
        assert!(
            names.contains(&"saved-profile".to_owned()),
            "saved profile must appear in list; got: {names:?}"
        );
    }

    // ── cross_check_threshold_stroops above MINIMUM_FLOOR ────────────────────

    /// When `cross_check_threshold_stroops` in the TOML exceeds
    /// `MINIMUM_FLOOR`, the raw value is preserved and
    /// `effective_cross_check_threshold_stroops()` returns that higher value.
    /// The saved file carries only the current key: the legacy `usd_threshold`
    /// name is a deserialize-only alias and must never be written.
    #[test]
    fn cross_check_threshold_stroops_above_floor_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let above_floor = MINIMUM_FLOOR + 1;
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("cross-check-test")
            .audit_log_path(dir.path().join("audit.log"))
            .cross_check_threshold_stroops(above_floor)
            .build();

        save_to_dir("cross-check-test", &profile, dir.path()).unwrap();

        let written = std::fs::read_to_string(dir.path().join("cross-check-test.toml")).unwrap();
        assert!(
            written.contains("cross_check_threshold_stroops ="),
            "saved profile must serialize the current key; got:\n{written}"
        );
        assert!(
            !written.contains("usd_threshold"),
            "saved profile must not serialize the legacy key; got:\n{written}"
        );

        let loaded = load_from_dir("cross-check-test", dir.path(), None).unwrap();
        assert_eq!(loaded.cross_check_threshold_stroops, above_floor);
        assert_eq!(
            loaded.effective_cross_check_threshold_stroops(),
            above_floor
        );
    }

    // ── save_new_to_dir / read_signer_ref_on_disk / pin_signer_account ──────

    /// `save_new_to_dir` writes a fresh profile and refuses an existing
    /// destination atomically, leaving the existing file byte-identical.
    #[test]
    fn save_new_to_dir_refuses_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("fresh")
            .audit_log_path(dir.path().join("audit.log"))
            .build();

        let dest = save_new_to_dir("fresh", &profile, dir.path()).unwrap();
        let original = std::fs::read_to_string(&dest).unwrap();

        let second = save_new_to_dir("fresh", &profile, dir.path());
        assert!(
            matches!(second, Err(ProfileSaveError::AlreadyExists { .. })),
            "second save_new_to_dir must refuse; got: {second:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&dest).unwrap(),
            original,
            "the existing file must be byte-identical after the refusal"
        );
    }

    /// A second save of the same profile keeps the file, and the check before
    /// the write agrees. A changed field, a longer file, and a path that is no
    /// regular file are other content: both refuse and leave it as it is.
    #[test]
    fn save_new_or_equal_accepts_only_the_bytes_it_would_write() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("again")
            .audit_log_path(dir.path().join("audit.log"))
            .build();
        let refuses = |what: &str| {
            for result in [
                check_new_or_equal_in_dir("again", &profile, dir.path()),
                save_new_or_equal_to_dir("again", &profile, dir.path()).map(drop),
            ] {
                assert!(
                    matches!(result, Err(ProfileSaveError::AlreadyExists { .. })),
                    "{what}: {result:?}"
                );
            }
        };

        check_new_or_equal_in_dir("again", &profile, dir.path()).unwrap();
        let dest = save_new_or_equal_to_dir("again", &profile, dir.path()).unwrap();
        let written = std::fs::read_to_string(&dest).unwrap();
        check_new_or_equal_in_dir("again", &profile, dir.path()).unwrap();
        assert_eq!(
            save_new_or_equal_to_dir("again", &profile, dir.path()).unwrap(),
            dest
        );
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), written);

        for (what, content) in [
            ("a changed byte", written.replacen("svc", "svd", 1)),
            ("a longer file", format!("{written}\n")),
        ] {
            std::fs::write(&dest, &content).unwrap();
            refuses(what);
            assert_eq!(std::fs::read_to_string(&dest).unwrap(), content, "{what}");
        }

        std::fs::remove_file(&dest).unwrap();
        std::fs::create_dir(&dest).unwrap();
        refuses("a directory");
        assert!(dest.is_dir());
        #[cfg(unix)]
        {
            let target = dir.path().join("target.toml");
            std::fs::write(&target, &written).unwrap();
            std::fs::remove_dir(&dest).unwrap();
            std::os::unix::fs::symlink(&target, &dest).unwrap();
            refuses("a link to an equal file");
        }
    }

    /// `read_signer_ref_on_disk` returns the stored service/account verbatim.
    #[test]
    fn read_signer_ref_on_disk_reads_raw_values() {
        let (dir, name) = write_profile(minimal_toml());
        let raw_ref = read_signer_ref_on_disk(&name, dir.path()).unwrap();
        assert_eq!(raw_ref.service, "stellar-agent-signer");
        assert_eq!(raw_ref.account, "test");
    }

    /// A missing profile file surfaces as `NotFound`.
    #[test]
    fn read_signer_ref_on_disk_missing_profile_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let result = read_signer_ref_on_disk("absent", dir.path());
        assert!(
            matches!(result, Err(ProfileLoadError::NotFound)),
            "missing profile must be NotFound; got: {result:?}"
        );
    }

    /// `pin_signer_account_on_disk` patches exactly one key: every other
    /// stored key retains its value, including keys the loader does not
    /// model, and no derived field (`network_passphrase`,
    /// `policy_window_state_key_id`, explicit `rpc_url`) is materialised
    /// into the document.
    #[test]
    #[serial_test::serial]
    fn pin_signer_account_on_disk_patches_only_the_account() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        const PINNED_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let toml = format!("future_key = \"kept\"\n{}", unpinned_toml());
        let (dir, name) = write_profile(&toml);

        pin_signer_account_on_disk(&name, dir.path(), PINNED_G).unwrap();

        let written = std::fs::read_to_string(dir.path().join(format!("{name}.toml"))).unwrap();
        assert!(
            written.contains(&format!("account = \"{PINNED_G}\"")),
            "the signer account must be pinned; got:\n{written}"
        );
        assert!(
            written.contains("service = \"stellar-agent-signer\""),
            "the signer service must be preserved; got:\n{written}"
        );
        assert!(
            written.contains("future_key = \"kept\""),
            "unknown stored keys must survive the patch verbatim; got:\n{written}"
        );
        assert!(
            !written.contains("network_passphrase"),
            "derived fields must not be materialised into the document; got:\n{written}"
        );
        assert!(
            !written.contains("policy_window_state_key_id"),
            "derived key refs must not be materialised into the document; got:\n{written}"
        );

        let loaded = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(loaded.mcp_signer_default.account, PINNED_G);
        assert_eq!(loaded.mcp_signer_default.service, "stellar-agent-signer");
    }

    const REMOTE_APPROVAL_FRAGMENT: &str = "[remote_approval]\nenabled = true\nbind = \"0.0.0.0:8443\"\nrp_id = \"approve.example.invalid\"\ncert_path = \"remote/cert.pem\"\nkey_path = \"remote/key.pem\"\n";

    const PROVIDERS_FRAGMENT: &str = "oracle_provider_url = \"https://oracle.example.invalid\"\n\n[providers.primary]\noperator = \"primary\"\nhost = \"file.example\"\n\n[providers.oracle]\noperator = \"oracle\"\nhost = \"oracle.example.invalid\"\nindependent_of_primary = true\n";

    #[test]
    #[serial_test::serial]
    fn apply_fragment_merges_allowed_keys_through_the_loader() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for crlf in [false, true] {
            let raw = format!(
                "# retained comment\nfuture_key = 'retained' # retained suffix\n{}",
                mainnet_toml()
            );
            let raw = if crlf { raw.replace('\n', "\r\n") } else { raw };
            let (dir, name) = write_profile(&raw);
            let loaded =
                apply_fragment_on_disk(&name, dir.path(), PROVIDERS_FRAGMENT, None).unwrap();
            assert_eq!(
                loaded.oracle_provider_url.as_ref().map(url::Url::as_str),
                Some("https://oracle.example.invalid/")
            );
            let path = dir.path().join(format!("{name}.toml"));
            let written = std::fs::read_to_string(&path).unwrap();
            for line in raw.lines() {
                assert!(
                    written.lines().any(|stored| stored == line),
                    "unchanged stored line: {line}"
                );
            }
            assert!(!written.contains("network_passphrase"));
            if crlf {
                assert!(uses_crlf_throughout(&written));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            let with_credential = PROVIDERS_FRAGMENT.replace("[providers.primary]", "[providers.primary]\ncredential = { service = 'provider', account = 'key' }\nplacement = { kind = 'header', name = 'X-Provider-Key' }");
            apply_fragment_on_disk(&name, dir.path(), &with_credential, None).unwrap();
            let loaded =
                apply_fragment_on_disk(&name, dir.path(), PROVIDERS_FRAGMENT, None).unwrap();
            assert!(
                loaded
                    .providers
                    .unwrap()
                    .primary
                    .unwrap()
                    .credential
                    .is_none(),
                "whole providers replacement removes stale fields"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn apply_fragment_refuses_loader_failures_unchanged() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(&mainnet_toml());
        let path = dir.path().join(format!("{name}.toml"));
        let before = std::fs::read(&path).unwrap();
        let cases = [
            PROVIDERS_FRAGMENT.replace(
                "oracle_provider_url = \"https://oracle.example.invalid\"\n",
                "",
            ),
            PROVIDERS_FRAGMENT.replace("https://oracle", "http://oracle"),
            PROVIDERS_FRAGMENT.replace("operator = \"oracle\"", "operator = \"\""),
            PROVIDERS_FRAGMENT.replace(
                "host = \"oracle.example.invalid\"",
                "host = \"wrong.example.invalid\"",
            ),
            PROVIDERS_FRAGMENT.replace("independent_of_primary = true\n", ""),
            PROVIDERS_FRAGMENT.replace("oracle.example.invalid", "file.example"),
            PROVIDERS_FRAGMENT.replace("operator = \"oracle\"", "operator = \"primary\""),
        ];
        for fragment in cases {
            let error = apply_fragment_on_disk(&name, dir.path(), &fragment, None).unwrap_err();
            assert!(matches!(error, ProfileFragmentError::Load(_)), "{error}");
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert_only_profile_and_lock(dir.path(), &name);
        }
    }

    #[test]
    fn apply_fragment_refuses_other_keys() {
        let (dir, name) = write_profile(&mainnet_toml());
        let path = dir.path().join(format!("{name}.toml"));
        let before = std::fs::read(&path).unwrap();
        for key in [
            "rpc_url",
            "network_passphrase",
            "mcp_signer_default",
            "audit_log_path",
        ] {
            let error =
                apply_fragment_on_disk(&name, dir.path(), &format!("{key} = 'protected'\n"), None)
                    .unwrap_err();
            assert!(matches!(error, ProfileFragmentError::KeyRefused), "{error}");
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
        assert!(matches!(
            apply_fragment_on_disk(&name, dir.path(), "[", None),
            Err(ProfileFragmentError::Syntax)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    #[serial_test::serial]
    fn apply_fragment_remote_approval_keeps_path_fields() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let raw = mainnet_toml();
        let (dir, name) = write_profile(&raw);
        let fragment = REMOTE_APPROVAL_FRAGMENT;
        let loaded = apply_fragment_on_disk(&name, dir.path(), fragment, None).unwrap();
        assert!(loaded.chain_id.is_mainnet());
        assert!(loaded.remote_approval.unwrap().enabled);
        let written = std::fs::read_to_string(dir.path().join(format!("{name}.toml"))).unwrap();
        assert!(
            written.contains(fragment),
            "path fields and fragment formatting survive: {written}"
        );
        assert!(
            written.starts_with(&raw),
            "raw: {raw:?}; written: {written:?}"
        );
    }

    /// Pinning against a missing profile file errors instead of creating one.
    #[test]
    fn pin_signer_account_on_disk_missing_file_errors() {
        let dir = tempfile::tempdir().unwrap();
        let result = pin_signer_account_on_disk("absent", dir.path(), "GABC");
        assert!(
            matches!(
                result,
                Err(ProfileSaveError::Load(ProfileLoadError::NotFound))
            ),
            "pinning a missing profile must error; got: {result:?}"
        );
    }

    /// A TOML carrying BOTH the legacy `usd_threshold` key and the current
    /// `cross_check_threshold_stroops` key is refused at load (serde rejects
    /// the alias collision as a duplicate field): fail-closed rather than
    /// picking one value.
    #[test]
    fn both_threshold_keys_present_refuses_to_load() {
        let toml = minimal_toml_with_extra(&format!(
            "usd_threshold = {}\ncross_check_threshold_stroops = {}",
            MINIMUM_FLOOR + 3,
            MINIMUM_FLOOR + 5
        ));
        let (dir, name) = write_profile(&toml);
        let result = load_from_dir(&name, dir.path(), None);
        assert!(
            result.is_err(),
            "a profile carrying both threshold keys must refuse to load; got: {result:?}"
        );
    }

    /// A v2 profile TOML written with the legacy `usd_threshold` key still
    /// loads via `#[serde(alias = "usd_threshold")]`, and the value populates
    /// `cross_check_threshold_stroops`.
    #[test]
    #[serial_test::serial]
    fn legacy_usd_threshold_key_alias_loads_into_cross_check_threshold_stroops() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let above_floor = MINIMUM_FLOOR + 7;
        let toml = minimal_toml_with_extra(&format!("usd_threshold = {above_floor}"));
        let (dir, name) = write_profile(&toml);
        let loaded = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(loaded.cross_check_threshold_stroops, above_floor);
        assert_eq!(
            loaded.effective_cross_check_threshold_stroops(),
            above_floor
        );
    }

    /// A v2 profile TOML written with the current `cross_check_threshold_stroops`
    /// key loads identically to the legacy-key form.
    #[test]
    #[serial_test::serial]
    fn current_cross_check_threshold_stroops_key_loads() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let above_floor = MINIMUM_FLOOR + 7;
        let toml =
            minimal_toml_with_extra(&format!("cross_check_threshold_stroops = {above_floor}"));
        let (dir, name) = write_profile(&toml);
        let loaded = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(loaded.cross_check_threshold_stroops, above_floor);
        assert_eq!(
            loaded.effective_cross_check_threshold_stroops(),
            above_floor
        );
    }

    // ── Mainnet profile round-trip ────────────────────────────────────────────

    /// A mainnet profile saved and reloaded has the correct `chain_id` and
    /// the mainnet network passphrase.
    #[test]
    fn mainnet_profile_round_trip() {
        use crate::profile::caip2::{Caip2, MAINNET_PASSPHRASE};
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_mainnet(
            "https://rpc.example.invalid",
            "svc",
            "acct",
            "n-svc",
            "n-acct",
        )
        .with_profile_name("mainnet-profile")
        .audit_log_path(dir.path().join("mainnet-audit.log"))
        .build();

        save_to_dir("mainnet-profile", &profile, dir.path()).unwrap();
        let loaded = load_from_dir("mainnet-profile", dir.path(), None).unwrap();
        assert_eq!(loaded.chain_id, Caip2::Mainnet);
        assert_eq!(loaded.network_passphrase, MAINNET_PASSPHRASE);
        assert_eq!(loaded.rpc_url, "https://rpc.example.invalid");
    }

    // ── MulticallRequiresSecondaryRpc error message content ───────────────────

    /// The `MulticallRequiresSecondaryRpc` error message contains the profile
    /// name and the network safe-name derived from the testnet passphrase.
    #[test]
    #[serial_test::serial]
    fn multicall_error_message_contains_profile_and_network() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(minimal_toml());
        let hook = AlwaysPresentHook;
        let err = load_from_dir(&name, dir.path(), Some(&hook)).unwrap_err();

        let msg = err.to_string();
        assert!(
            msg.contains(&name),
            "error must contain the profile name '{name}'; got: {msg}"
        );
        // The testnet passphrase → "test_sdf_network_september_2015"
        assert!(
            msg.contains("test_sdf_network"),
            "error must contain part of the network safename; got: {msg}"
        );
    }

    // ── Schema versions 2 and 3 ───────────────────────────────────────────────

    /// Standard profiles accept version 2 and refuse unsupported versions.
    /// The protected-profile test covers the version-3 requirement.
    #[test]
    #[serial_test::serial]
    fn supported_versions_are_2_and_3() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(minimal_toml());
        let p = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(p.version, 2);

        let v3_toml = minimal_toml().replace("version = 2", "version = 3");
        let (dir3, name3) = write_profile(&v3_toml);
        let err = load_from_dir(&name3, dir3.path(), None).unwrap_err();
        assert!(
            matches!(
                err,
                ProfileLoadError::ProtectionsVersionMismatch { required: 2, .. }
            ),
            "expected ProtectionsVersionMismatch required=2, got: {err}"
        );

        let v4_toml = minimal_toml().replace("version = 2", "version = 4");
        let (dir4, name4) = write_profile(&v4_toml);
        let err = load_from_dir(&name4, dir4.path(), None).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::VersionUnsupported { supported: 3 }),
            "expected VersionUnsupported supported=3, got: {err}"
        );
    }

    // ── Path-component guard on the name ──────────────────────────────────────
    //
    // The name is joined into `<dir>/<name>.toml` by every entry point below.
    // The guard lives at the join, so a caller that does not validate still
    // cannot address a file outside `dir`. These tests are the pin for that: if
    // the guard is removed, the traversal name reaches the filesystem and the
    // error becomes `NotFound` (or the write succeeds outside `dir`).

    #[test]
    fn load_from_dir_refuses_a_traversal_name_before_touching_the_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let err = load_from_dir("../foo", dir.path(), None).unwrap_err();
        assert_no_marker(&err, "../foo");
        assert!(
            err.to_string()
                .starts_with("the profile name is not a valid profile name:")
        );
        match err {
            ProfileLoadError::InvalidName { reason } => {
                assert!(!reason.is_empty(), "the refusal must carry a reason");
            }
            other => panic!("expected InvalidName, got: {other}"),
        }

        // A traversal that carries no path separator is refused by the `..`
        // rule rather than the separator rule.
        let err = load_from_dir("foo..bar", dir.path(), None).unwrap_err();
        match err {
            ProfileLoadError::InvalidName { reason, .. } => assert!(
                reason.contains(".."),
                "reason must name the traversal rule: {reason}"
            ),
            other => panic!("expected InvalidName, got: {other}"),
        }
    }

    #[test]
    fn load_from_dir_refuses_a_name_carrying_a_path_separator() {
        let dir = tempfile::tempdir().unwrap();
        let err = load_from_dir("nested/profile", dir.path(), None).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::InvalidName { .. }),
            "expected InvalidName, got: {err}"
        );
    }

    #[test]
    fn load_with_overlay_from_dir_refuses_a_traversal_name() {
        let dir = tempfile::tempdir().unwrap();
        let err =
            load_with_overlay_from_dir("../foo", dir.path(), HashMap::new(), None).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::InvalidName { .. }),
            "expected InvalidName, got: {err}"
        );
    }

    #[test]
    fn read_signer_ref_on_disk_refuses_a_traversal_name() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_signer_ref_on_disk("../foo", dir.path()).unwrap_err();
        assert!(
            matches!(err, ProfileLoadError::InvalidName { .. }),
            "expected InvalidName, got: {err}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn save_to_dir_refuses_a_traversal_name_and_writes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let root = tempfile::tempdir().unwrap();
        let profile_dir = root.path().join("profiles");
        std::fs::create_dir_all(&profile_dir).unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct").build();

        let err = save_to_dir("../escaped", &profile, &profile_dir).unwrap_err();
        assert!(
            matches!(err, ProfileSaveError::InvalidName { .. }),
            "expected InvalidName, got: {err}"
        );
        assert!(
            !root.path().join("escaped.toml").exists(),
            "the write must not land outside the profile directory"
        );
        let blocked = root.path().join("blocked");
        std::fs::write(&blocked, b"not a directory").unwrap();
        let expected = std::fs::create_dir_all(&blocked).unwrap_err().kind();
        assert!(matches!(
            save_to_dir("valid", &profile, &blocked),
            Err(ProfileSaveError::Io(error)) if error.kind() == expected
        ));
    }

    #[test]
    #[serial_test::serial]
    fn save_new_to_dir_refuses_a_traversal_name_and_writes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let root = tempfile::tempdir().unwrap();
        let profile_dir = root.path().join("profiles");
        std::fs::create_dir_all(&profile_dir).unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct").build();

        let err = save_new_to_dir("../escaped", &profile, &profile_dir).unwrap_err();
        assert!(
            matches!(err, ProfileSaveError::InvalidName { .. }),
            "expected InvalidName, got: {err}"
        );
        assert!(!root.path().join("escaped.toml").exists());
    }

    #[test]
    fn on_disk_patch_helpers_refuse_a_traversal_name() {
        let dir = tempfile::tempdir().unwrap();
        let err = pin_signer_account_on_disk("../foo", dir.path(), "GABC").unwrap_err();
        assert!(
            matches!(err, ProfileSaveError::InvalidName { .. }),
            "expected InvalidName from pin_signer_account_on_disk, got: {err}"
        );

        let pool_key = super::super::schema::KeyringEntryRef::new("svc", "master");
        let pool_config = super::super::schema::PoolConfig::new(0, Vec::new());
        let err =
            set_pool_state_on_disk("../foo", dir.path(), &pool_key, &pool_config).unwrap_err();
        assert!(
            matches!(err, ProfileSaveError::InvalidName { .. }),
            "expected InvalidName from set_pool_state_on_disk, got: {err}"
        );
    }

    fn protected_testnet_file(file: &str) -> String {
        let mut doc: toml::Value = toml::from_str(file).unwrap();
        doc["version"] = 3.into();
        doc.as_table_mut()
            .unwrap()
            .insert("protections".into(), "mainnet-equivalent".into());
        toml::to_string(&doc).unwrap()
    }

    #[test]
    #[serial_test::serial]
    fn protected_profile_urls_refuse_in_every_validation_entry() {
        use super::super::schema::check_endpoint_url_for_requirements;
        use super::super::{ProtectionRequirements, ProtectionSetting};
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let unparseable =
            EndpointUrlRejection::Unparseable(url::Url::parse("://SECRET_SENTINEL").unwrap_err());
        for (chain, protected) in [
            ("stellar:testnet", true),
            ("stellar:mainnet", true),
            ("stellar:testnet", false),
        ] {
            let caip2 = if chain == "stellar:mainnet" {
                Caip2::Mainnet
            } else {
                Caip2::Testnet
            };
            let requirements = ProtectionRequirements::derive(
                caip2,
                if chain == "stellar:mainnet" {
                    None
                } else if protected {
                    Some(ProtectionSetting::MainnetEquivalent)
                } else {
                    Some(ProtectionSetting::Standard)
                },
            )
            .unwrap();
            for field in ["rpc_url", "secondary_rpc_url", "oracle_provider_url"] {
                let cases = [
                    ("://SECRET_SENTINEL", Some(unparseable)),
                    (
                        "ftp://user:SECRET_SENTINEL@example.com",
                        Some(EndpointUrlRejection::UnsupportedScheme),
                    ),
                    (
                        "http://SECRET_SENTINEL.example",
                        protected.then_some(EndpointUrlRejection::ProtectedRequiresHttps),
                    ),
                    (
                        "http://user:SECRET_SENTINEL@example.com",
                        protected.then_some(EndpointUrlRejection::ProtectedRequiresHttps),
                    ),
                    (
                        "https://SECRET_SENTINEL@example.com",
                        protected.then_some(EndpointUrlRejection::ProtectedCredentialInUrl),
                    ),
                    (
                        "https://:SECRET_SENTINEL@example.com",
                        protected.then_some(EndpointUrlRejection::ProtectedCredentialInUrl),
                    ),
                ];
                for (url, expected) in cases {
                    let base = provider_file(chain, "https://primary.example", None, None, None);
                    let file = if chain == "stellar:testnet" && protected {
                        protected_testnet_file(&base)
                    } else {
                        base
                    };
                    let mut doc: toml::Value = toml::from_str(&file).unwrap();
                    doc.as_table_mut().unwrap().insert(field.into(), url.into());
                    let file = toml::to_string(&doc).unwrap();
                    let (dir, name) = write_profile(&file);
                    let load_results = [
                        load_from_dir(&name, dir.path(), None),
                        load_from_dir_without_overlays(&name, dir.path(), None),
                        load_from_path(&name, &dir.path().join(format!("{name}.toml")), None),
                        load_with_overlay_from_dir(&name, dir.path(), HashMap::new(), None),
                    ];
                    let mut profile = if chain == "stellar:mainnet" {
                        Profile::builder_mainnet("https://primary.example", "s", "a", "n", "a")
                            .build()
                    } else {
                        let mut builder = Profile::builder_testnet("s", "a", "n", "a")
                            .rpc_url("https://primary.example");
                        if protected {
                            builder = builder.protections(ProtectionSetting::MainnetEquivalent);
                        }
                        builder.build()
                    };
                    match field {
                        "rpc_url" => profile.rpc_url = url.into(),
                        "secondary_rpc_url" => profile.secondary_rpc_url = Some(url.into()),
                        _ => {
                            if let Ok(parsed) = url.parse() {
                                profile.oracle_provider_url = Some(parsed);
                            }
                        }
                    }
                    if let Some(reason) = expected {
                        for result in load_results {
                            let error = result.unwrap_err();
                            assert!(!format!("{error:?} {error}").contains("SECRET_SENTINEL"));
                            if matches!(
                                reason,
                                EndpointUrlRejection::ProtectedRequiresHttps
                                    | EndpointUrlRejection::ProtectedCredentialInUrl
                            ) {
                                assert!(error.to_string().contains("protected profile"));
                                assert!(!error.to_string().contains("mainnet"));
                            }
                            assert!(
                                matches!(error, ProfileLoadError::InvalidEndpointUrl { source, .. }
                                if source.field == field && source.reason == reason)
                            );
                        }
                        if field != "oracle_provider_url" {
                            let Err(err) = read_rpc_endpoints_on_disk(&name, dir.path()) else {
                                panic!("expected EnablementViewUnreadable");
                            };
                            assert!(matches!(
                                err,
                                ProfileLoadError::EnablementViewUnreadable { .. }
                            ));
                            assert!(!format!("{err:?} {err}").contains("SECRET_SENTINEL"));
                        }
                        let direct = check_endpoint_url_for_requirements(field, url, requirements)
                            .unwrap_err();
                        assert_eq!(direct, EndpointUrlError { field, reason });
                        assert!(!format!("{direct:?} {direct}").contains("SECRET_SENTINEL"));
                        if field != "oracle_provider_url" || url::Url::parse(url).is_ok() {
                            assert_eq!(
                                profile.validate_endpoint_urls().unwrap_err(),
                                EndpointUrlError { field, reason }
                            );
                        }
                    } else {
                        for result in load_results {
                            assert!(result.is_ok(), "{chain} {field} {url}");
                        }
                        if field != "oracle_provider_url" {
                            assert!(read_rpc_endpoints_on_disk(&name, dir.path()).is_ok());
                        }
                        assert!(
                            check_endpoint_url_for_requirements(field, url, requirements).is_ok()
                        );
                        assert!(profile.validate_endpoint_urls().is_ok());
                    }
                    assert_eq!(
                        std::fs::read_to_string(dir.path().join(format!("{name}.toml"))).unwrap(),
                        file
                    );
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn protected_provider_rules_cover_all_configured_roles() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let assert_provider_refusal =
            |file: &str, field: &str, reason: ProviderAttestationRejection| {
                assert_provider_refusal(file, field, reason);
                let (dir, name) = write_profile(file);
                for result in [
                    load_from_dir_without_overlays(&name, dir.path(), None),
                    load_from_path(&name, &dir.path().join(format!("{name}.toml")), None),
                    load_with_overlay_from_dir(&name, dir.path(), HashMap::new(), None),
                ] {
                    let error = result.unwrap_err();
                    assert!(!format!("{error:?} {error}").contains("SECRET_SENTINEL"));
                    assert!(
                        matches!(error, ProfileLoadError::InvalidProviderAttestation { source, .. }
                    if source.field == field && source.reason == reason)
                    );
                }
                assert_eq!(
                    std::fs::read_to_string(dir.path().join(format!("{name}.toml"))).unwrap(),
                    file
                );
                let message = reason.to_string();
                assert!(message.contains("protected profile"), "{message}");
                assert!(!message.contains("mainnet"), "{message}");
                assert!(!message.contains("SECRET_SENTINEL"), "{message}");
            };
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            let wrap = |file: String| {
                if chain == "stellar:testnet" {
                    protected_testnet_file(&file)
                } else {
                    file
                }
            };
            for (role, url_field) in [
                ("secondary", "secondary_rpc_url"),
                ("oracle", "oracle_provider_url"),
            ] {
                let with_secret_primary = |file: String| {
                    file.replace(
                        "https://primary.example\"",
                        "https://primary.example/rpc?k=SECRET_SENTINEL\"",
                    )
                };
                let other_url = "https://other.example/path?k=SECRET_SENTINEL";
                let missing = wrap(with_secret_primary(role_file(
                    chain,
                    role,
                    Some(other_url),
                    None,
                )));
                assert_provider_refusal(
                    &missing,
                    &format!("providers.{role}"),
                    ProviderAttestationRejection::MissingRecord { url_field },
                );
                let no_independence = wrap(with_secret_primary(role_file(
                    chain,
                    role,
                    Some(other_url),
                    Some(provider_record("other.example", false)),
                )));
                assert_provider_refusal(
                    &no_independence,
                    &format!("providers.{role}.independent_of_primary"),
                    ProviderAttestationRejection::IndependenceRequired,
                );
                let valid = wrap(with_secret_primary(role_file(
                    chain,
                    role,
                    Some(other_url),
                    Some(provider_record("other.example", true)),
                )));
                assert_provider_refusal(
                    &valid,
                    "providers.primary",
                    ProviderAttestationRejection::PrimaryRecordRequired,
                );
                let valid = with_primary_record(&valid, "primary.example");
                assert!(load_provider_file(&valid).is_ok());
                let shared = valid.replace("Independent organization", "  PRIMARY operator  ");
                assert_provider_refusal(
                    &shared,
                    &format!("providers.{role}.operator"),
                    ProviderAttestationRejection::SharedOperator,
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn protected_provider_hosts_and_optional_roles_preserve_contract() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            let protected = |file: String| {
                if chain == "stellar:testnet" {
                    protected_testnet_file(&file)
                } else {
                    file
                }
            };
            let record = provider_record("SHARED.EXAMPLE.", true);
            let file = protected(with_primary_record(
                &provider_file(
                    chain,
                    "https://primary.example/rpc?k=SECRET_SENTINEL",
                    Some("https://shared.example:8443/path?q=SECRET_SENTINEL"),
                    Some("https://shared.example/oracle?q=SECRET_SENTINEL"),
                    Some(serde_json::json!({"secondary":record, "oracle":record})),
                ),
                "PRIMARY.EXAMPLE.",
            ));
            assert!(load_provider_file(&file).is_ok());
            for role in ["primary", "secondary", "oracle"] {
                let mut doc: toml::Value = toml::from_str(&file).unwrap();
                doc["providers"][role]["host"] = "wrong.example".into();
                let field = parse_provider_role(role).url_field();
                assert_provider_refusal(
                    &toml::to_string(&doc).unwrap(),
                    &format!("providers.{role}.host"),
                    ProviderAttestationRejection::HostMismatch { url_field: field },
                );
            }
            for role in ["secondary", "oracle"] {
                let mut doc: toml::Value = toml::from_str(&file).unwrap();
                doc["providers"][role]["host"] = "primary.example".into();
                let (field, record_field) = if role == "secondary" {
                    ("secondary_rpc_url", "providers.secondary")
                } else {
                    ("oracle_provider_url", "providers.oracle")
                };
                doc[field] = "https://primary.example:8443/different?key=SECRET_SENTINEL".into();
                assert_provider_refusal(
                    &toml::to_string(&doc).unwrap(),
                    field,
                    ProviderAttestationRejection::SamePrimaryHost { record_field },
                );
            }

            let idna_other = provider_record("XN--MNCHEN-3YA.EXAMPLE.", true);
            let idna_valid = protected(with_primary_record(
                &provider_file(
                    chain,
                    "https://xn--bcher-kva.example/rpc?k=SECRET_SENTINEL",
                    Some("https://M\u{00dc}NCHEN.EXAMPLE.:8443/sec?k=SECRET_SENTINEL"),
                    Some("https://m\u{00fc}nchen.example/oracle?k=SECRET_SENTINEL"),
                    Some(serde_json::json!({"secondary": idna_other, "oracle": idna_other})),
                ),
                "B\u{00dc}CHER.Example.",
            ));
            assert!(load_provider_file(&idna_valid).is_ok());
            for (role, field, record_field) in [
                ("secondary", "secondary_rpc_url", "providers.secondary"),
                ("oracle", "oracle_provider_url", "providers.oracle"),
            ] {
                let mut doc: toml::Value = toml::from_str(&idna_valid).unwrap();
                doc["providers"][role]["host"] = "B\u{00dc}CHER.Example.".into();
                doc[field] = "https://b\u{00fc}cher.example:8443/other?k=SECRET_SENTINEL".into();
                assert_provider_refusal(
                    &toml::to_string(&doc).unwrap(),
                    field,
                    ProviderAttestationRejection::SamePrimaryHost { record_field },
                );
            }
        }

        for role in ["primary", "secondary", "oracle"] {
            let mut record = provider_record(
                if role == "primary" {
                    "primary.example"
                } else {
                    "other.example"
                },
                true,
            );
            if role == "primary" {
                record
                    .as_object_mut()
                    .unwrap()
                    .remove("independent_of_primary");
            }
            let make_file = |record: serde_json::Value| {
                let role_url = match role {
                    "secondary" => Some("https://other.example/sec?k=SECRET_SENTINEL"),
                    "oracle" => Some("https://other.example/orc?k=SECRET_SENTINEL"),
                    _ => None,
                };
                let raw = protected_testnet_file(&role_provider_file(
                    "stellar:testnet",
                    "https://primary.example/rpc?k=SECRET_SENTINEL",
                    role,
                    role_url,
                    Some(record),
                    (role != "primary").then(default_primary_record),
                ));
                with_signer(&raw, "stellar-agent-signer-p", "default")
            };

            let mut only_cred = record.clone();
            only_cred["credential"] = serde_json::json!({
                "service": "stellar-agent-rpc-p",
                "account": role
            });
            assert_provider_refusal(
                &make_file(only_cred),
                &format!("providers.{role}.credential"),
                ProviderAttestationRejection::IncompleteCredential {
                    missing_field: "placement",
                },
            );

            let mut only_place = record.clone();
            only_place["placement"] = serde_json::json!({"kind": "header", "name": "X-API-Key"});
            assert_provider_refusal(
                &make_file(only_place),
                &format!("providers.{role}.placement"),
                ProviderAttestationRejection::IncompleteCredential {
                    missing_field: "credential",
                },
            );

            let mut reserved = record.clone();
            reserved["credential"] = serde_json::json!({
                "service": "stellar-agent-signer-p",
                "account": "default"
            });
            reserved["placement"] = serde_json::json!({"kind": "header", "name": "X-API-Key"});
            assert_provider_refusal(
                &make_file(reserved),
                &format!("providers.{role}.credential"),
                ProviderAttestationRejection::ReservedCredentialEntry,
            );

            let mut bad_header = record.clone();
            bad_header["credential"] = serde_json::json!({
                "service": "stellar-agent-rpc-p",
                "account": role
            });
            bad_header["placement"] =
                serde_json::json!({"kind": "header", "name": "bad header SECRET_SENTINEL"});
            assert_provider_refusal(
                &make_file(bad_header),
                &format!("providers.{role}.placement.name"),
                ProviderAttestationRejection::InvalidHeaderName,
            );

            let mut bad_query = record.clone();
            bad_query["credential"] = serde_json::json!({
                "service": "stellar-agent-rpc-p",
                "account": role
            });
            bad_query["placement"] =
                serde_json::json!({"kind": "query", "name": "bad=SECRET_SENTINEL"});
            assert_provider_refusal(
                &make_file(bad_query),
                &format!("providers.{role}.placement.name"),
                ProviderAttestationRejection::InvalidQueryParameterName,
            );

            let mut valid_cred = record;
            valid_cred["credential"] = serde_json::json!({
                "service": "stellar-agent-rpc-p",
                "account": role
            });
            valid_cred["placement"] = serde_json::json!({"kind": "header", "name": "X-API-Key"});
            assert!(load_provider_file(&make_file(valid_cred)).is_ok());
        }
    }

    #[test]
    fn stored_rpc_reader_validates_protection_identity() {
        let file = protected_testnet_file(&provider_file(
            "stellar:testnet",
            "https://primary.example",
            None,
            None,
            None,
        ));
        for (version, protections, valid) in [
            (Some(3), Some("mainnet-equivalent"), true),
            (Some(2), Some("standard"), true),
            (Some(4), Some("mainnet-equivalent"), false),
            (None, Some("mainnet-equivalent"), false),
            (Some(2), Some("mainnet-equivalent"), false),
            (Some(3), Some("standard"), false),
            (Some(3), Some("SECRET_SENTINEL"), false),
        ] {
            let mut doc: toml::Value = toml::from_str(&file).unwrap();
            doc.as_table_mut().unwrap().remove("version");
            if let Some(version) = version {
                doc.as_table_mut()
                    .unwrap()
                    .insert("version".into(), version.into());
            }
            if let Some(protections) = protections {
                doc["protections"] = protections.into();
            }
            let (dir, name) = write_profile(&toml::to_string(&doc).unwrap());
            let result = read_rpc_endpoints_on_disk(&name, dir.path());
            assert_eq!(
                result.is_ok(),
                valid,
                "version={version:?}, protections={protections:?}"
            );
            if let Err(error) = result {
                assert!(matches!(
                    error,
                    ProfileLoadError::EnablementViewUnreadable { .. }
                ));
                assert!(!format!("{error:?} {error}").contains("SECRET_SENTINEL"));
            }
        }
    }

    fn provider_record(host: &str, independent: bool) -> serde_json::Value {
        serde_json::json!({"operator": "Independent organization", "host": host, "independent_of_primary": independent})
    }

    /// Appends a `[providers.primary]` record for `host` under an operator of
    /// its own, which a protected profile with a second endpoint requires.
    /// The requirement applies to testnet and mainnet in both builds.
    fn with_primary_record(file: &str, host: &str) -> String {
        format!("{file}\n[providers.primary]\noperator = \"Primary operator\"\nhost = \"{host}\"\n")
    }

    fn provider_file(
        chain: &str,
        primary: &str,
        secondary: Option<&str>,
        oracle: Option<&str>,
        providers: Option<serde_json::Value>,
    ) -> String {
        let file = endpoint_toml(
            chain,
            Endpoints {
                rpc_url: Some(primary),
                secondary_rpc_url: secondary,
                oracle_provider_url: oracle,
            },
        );
        let mut value: toml::Value = toml::from_str(&file).unwrap();
        if let Some(providers) = providers {
            value.as_table_mut().unwrap().insert(
                "providers".into(),
                toml::Value::try_from(providers).unwrap(),
            );
        }
        toml::to_string(&value).unwrap()
    }

    fn parse_provider_role(role: &str) -> super::super::schema::ProviderRole {
        match role {
            "primary" => super::super::schema::ProviderRole::Primary,
            "secondary" => super::super::schema::ProviderRole::Secondary,
            "oracle" => super::super::schema::ProviderRole::Oracle,
            other => panic!("unknown provider role {other}"),
        }
    }

    fn default_primary_record() -> serde_json::Value {
        serde_json::json!({"operator": "Primary operator", "host": "primary.example"})
    }

    /// Rewrites a profile file through `edit` on its parsed TOML.
    fn edit_file(file: &str, edit: impl FnOnce(&mut toml::Value)) -> String {
        let mut value: toml::Value = toml::from_str(file).unwrap();
        edit(&mut value);
        toml::to_string(&value).unwrap()
    }

    /// Sets the `[mcp_signer_default]` reference of a profile file.
    fn with_signer(file: &str, service: &str, account: &str) -> String {
        edit_file(file, |value| {
            value["mcp_signer_default"] =
                toml::Value::try_from(serde_json::json!({"service": service, "account": account}))
                    .unwrap();
        })
    }

    fn load_named(name: &str, file: &str) -> Result<Profile, ProfileLoadError> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(format!("{name}.toml")), file).unwrap();
        load_from_dir(name, dir.path(), None)
    }

    fn load_provider_file(file: &str) -> Result<Profile, ProfileLoadError> {
        load_named("test-profile", file)
    }

    fn role_provider_file(
        chain: &str,
        primary_url: &str,
        role: &str,
        role_url: Option<&str>,
        role_record: Option<serde_json::Value>,
        primary_record: Option<serde_json::Value>,
    ) -> String {
        let mut providers = serde_json::Map::new();
        if let Some(record) = role_record {
            providers.insert(role.to_owned(), record);
        }
        if let Some(primary) = primary_record {
            providers.entry("primary".to_owned()).or_insert(primary);
        }
        let providers = (!providers.is_empty()).then_some(serde_json::Value::Object(providers));
        provider_file(
            chain,
            primary_url,
            (role == "secondary").then_some(role_url).flatten(),
            (role == "oracle").then_some(role_url).flatten(),
            providers,
        )
    }

    fn role_file(
        chain: &str,
        role: &str,
        url: Option<&str>,
        record: Option<serde_json::Value>,
    ) -> String {
        role_provider_file(chain, "https://primary.example", role, url, record, None)
    }

    fn assert_provider_refusal(file: &str, field: &str, reason: ProviderAttestationRejection) {
        let err = load_provider_file(file).unwrap_err();
        let ProfileLoadError::InvalidProviderAttestation { source, .. } = &err else {
            panic!("{err:?}");
        };
        assert_eq!(source.field, field);
        assert_eq!(source.reason, reason);
        assert_eq!(
            err.disposition(),
            ProfileLoadDisposition::OperatorCorrectable
        );
        let validation = err.to_validation_error();
        assert_eq!(validation.code(), "validation.provider_attestation_invalid");
        assert!(validation.to_string().contains(field));
        assert!(validation.to_string().contains("profile file"));
        let wallet: crate::error::WalletError = validation.into();
        let envelope = crate::envelope::Envelope::<()>::err(&wallet)
            .to_json_pretty()
            .unwrap();
        assert!(envelope.contains("validation.provider_attestation_invalid"));
        for text in [
            err.to_string(),
            format!("{err:?}"),
            wallet.to_string(),
            format!("{wallet:?}"),
            envelope,
        ] {
            assert!(!text.contains("SECRET_SENTINEL"), "{text}");
        }
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_provider_records_are_required_per_configured_role() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (role, field) in [
            ("secondary", "secondary_rpc_url"),
            ("oracle", "oracle_provider_url"),
        ] {
            assert_provider_refusal(
                &role_file("stellar:mainnet", role, Some("https://other.example"), None),
                &format!("providers.{role}"),
                ProviderAttestationRejection::MissingRecord { url_field: field },
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn testnet_missing_provider_records_are_allowed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (secondary, oracle) in [
            (Some("https://primary.example/second"), None),
            (None, Some("https://primary.example/oracle")),
            (
                Some("https://primary.example/second"),
                Some("https://primary.example/oracle"),
            ),
        ] {
            assert!(
                load_provider_file(&provider_file(
                    "stellar:testnet",
                    "https://primary.example",
                    secondary,
                    oracle,
                    None
                ))
                .unwrap()
                .providers
                .is_none()
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn provider_operator_must_name_an_organization() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            for role in ["secondary", "oracle"] {
                for operator in [None, Some(""), Some(" \t\n")] {
                    let mut record = provider_record("other.example", true);
                    record.as_object_mut().unwrap().remove("operator");
                    if let Some(operator) = operator {
                        record["operator"] = operator.into();
                    }
                    assert_provider_refusal(
                        &role_file(chain, role, Some("https://other.example"), Some(record)),
                        &format!("providers.{role}.operator"),
                        ProviderAttestationRejection::EmptyOperator,
                    );
                }
                let mut record = provider_record("other.example", true);
                record["operator"] = "  Meaningful organization  ".into();
                let loaded = load_provider_file(&with_primary_record(
                    &role_file(chain, role, Some("https://other.example"), Some(record)),
                    "primary.example",
                ))
                .unwrap();
                let providers = loaded.providers.unwrap();
                let record = if role == "secondary" {
                    providers.secondary
                } else {
                    providers.oracle
                }
                .unwrap();
                assert_eq!(record.operator, "  Meaningful organization  ");
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn provider_host_must_match_exactly() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            for (role, url_field) in [
                ("secondary", "secondary_rpc_url"),
                ("oracle", "oracle_provider_url"),
            ] {
                for (url, host) in [
                    ("https://other.example", "OTHER.Example"),
                    ("https://other.example", "other.example."),
                    ("https://xn--bcher-kva.example", "BÜCHER.Example"),
                    ("https://127.0.0.1", "127.1"),
                    ("https://[2001:db8::1]", "[2001:0DB8::1]"),
                ] {
                    let loaded = load_provider_file(&with_primary_record(
                        &role_file(chain, role, Some(url), Some(provider_record(host, true))),
                        "primary.example",
                    ))
                    .unwrap();
                    let providers = loaded.providers.unwrap();
                    let record = if role == "secondary" {
                        providers.secondary
                    } else {
                        providers.oracle
                    }
                    .unwrap();
                    assert_eq!(record.host, host);
                }
                for host in [
                    Some("stale.example"),
                    Some("other.example:443"),
                    Some("https://other.example"),
                    Some("other.example/path"),
                    Some("user@other.example"),
                    Some(" other.example"),
                    Some("other.example\t"),
                    Some(""),
                    None,
                ] {
                    let mut record = provider_record(host.unwrap_or_default(), true);
                    if host.is_none() {
                        record.as_object_mut().unwrap().remove("host");
                    }
                    assert_provider_refusal(
                        &role_file(chain, role, Some("https://other.example"), Some(record)),
                        &format!("providers.{role}.host"),
                        ProviderAttestationRejection::HostMismatch { url_field },
                    );
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn provider_host_requires_two_usable_hosts() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            for (role, url_field) in [
                ("secondary", "secondary_rpc_url"),
                ("oracle", "oracle_provider_url"),
            ] {
                for host in ["", ".", "::1", "a b", "example.com"] {
                    assert_provider_refusal(
                        &role_file(
                            chain,
                            role,
                            Some("https://./"),
                            Some(provider_record(host, true)),
                        ),
                        &format!("providers.{role}.host"),
                        ProviderAttestationRejection::HostMismatch { url_field },
                    );
                }
            }
        }
        assert_provider_refusal(
            &provider_file(
                "stellar:mainnet",
                "https://./",
                Some("https://./"),
                None,
                Some(serde_json::json!({"secondary": provider_record(".", true)})),
            ),
            "providers.secondary.host",
            ProviderAttestationRejection::HostMismatch {
                url_field: "secondary_rpc_url",
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_provider_independence_must_be_true() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for role in ["secondary", "oracle"] {
            for omitted in [false, true] {
                let mut record = provider_record("primary.example", false);
                if omitted {
                    record
                        .as_object_mut()
                        .unwrap()
                        .remove("independent_of_primary");
                }
                assert_provider_refusal(
                    &role_file(
                        "stellar:mainnet",
                        role,
                        Some("https://primary.example"),
                        Some(record),
                    ),
                    &format!("providers.{role}.independent_of_primary"),
                    ProviderAttestationRejection::IndependenceRequired,
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn testnet_provider_independence_may_be_false() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for role in ["secondary", "oracle"] {
            for omitted in [false, true] {
                let mut record = provider_record("primary.example", false);
                if omitted {
                    record
                        .as_object_mut()
                        .unwrap()
                        .remove("independent_of_primary");
                }
                assert!(
                    load_provider_file(&role_file(
                        "stellar:testnet",
                        role,
                        Some("https://primary.example"),
                        Some(record)
                    ))
                    .is_ok()
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_provider_must_differ_from_primary() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (role, field, record_field) in [
            ("secondary", "secondary_rpc_url", "providers.secondary"),
            ("oracle", "oracle_provider_url", "providers.oracle"),
        ] {
            for (primary, other, host) in [
                (
                    "https://PRIMARY.example.",
                    "https://primary.example:8443/path?key=SECRET_SENTINEL#fragment",
                    "primary.example",
                ),
                ("https://127.1", "https://127.0.0.1", "127.0.0.1"),
            ] {
                let file = role_file(
                    "stellar:mainnet",
                    role,
                    Some(other),
                    Some(provider_record(host, true)),
                )
                .replace("https://primary.example\"", &format!("{primary}\""));
                assert_provider_refusal(
                    &file,
                    field,
                    ProviderAttestationRejection::SamePrimaryHost { record_field },
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn provider_true_attestation_refuses_on_the_primary_host() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            for (role, field, record_field) in [
                ("secondary", "secondary_rpc_url", "providers.secondary"),
                ("oracle", "oracle_provider_url", "providers.oracle"),
            ] {
                assert_provider_refusal(
                    &role_file(
                        chain,
                        role,
                        Some("https://primary.example/other"),
                        Some(provider_record("PRIMARY.EXAMPLE.", true)),
                    ),
                    field,
                    ProviderAttestationRejection::SamePrimaryHost { record_field },
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn provider_records_accept_distinct_hosts() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            for role in ["secondary", "oracle"] {
                for host in ["other.example", "child.primary.example"] {
                    let file = role_file(
                        chain,
                        role,
                        Some(&format!("https://{host}")),
                        Some(provider_record(host, true)),
                    );
                    assert!(
                        load_provider_file(&with_primary_record(&file, "primary.example")).is_ok()
                    );
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn secondary_and_oracle_may_share_a_provider() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (chain, protected) in [
            ("stellar:testnet", false),
            ("stellar:testnet", true),
            ("stellar:mainnet", false),
        ] {
            let record = provider_record("shared.example", true);
            let file = provider_file(
                chain,
                "https://primary.example",
                Some("https://shared.example/secondary"),
                Some("https://shared.example/oracle"),
                Some(serde_json::json!({"secondary": record, "oracle": record})),
            );
            let file = if protected {
                protected_testnet_file(&file)
            } else {
                file
            };
            assert!(load_provider_file(&with_primary_record(&file, "primary.example")).is_ok());
        }
    }

    #[test]
    #[serial_test::serial]
    fn provider_url_absence_stays_optional() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (chain, protected) in [
            ("stellar:testnet", false),
            ("stellar:testnet", true),
            ("stellar:mainnet", false),
        ] {
            for providers in [None, Some(serde_json::json!({}))] {
                let file = provider_file(chain, "https://primary.example", None, None, providers);
                let file = if protected {
                    protected_testnet_file(&file)
                } else {
                    file
                };
                assert!(load_provider_file(&file).is_ok());
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn provider_record_requires_its_url() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            for (role, url_field) in [
                ("secondary", "secondary_rpc_url"),
                ("oracle", "oracle_provider_url"),
            ] {
                assert_provider_refusal(
                    &role_file(
                        chain,
                        role,
                        None,
                        Some(provider_record("other.example", true)),
                    ),
                    &format!("providers.{role}"),
                    ProviderAttestationRejection::UrlRequired { url_field },
                );
                assert!(load_provider_file(&role_file(chain, role, None, None)).is_ok());
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn provider_shape_errors_name_fields_without_values() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            for value in [
                serde_json::json!("SECRET_SENTINEL"),
                serde_json::json!(false),
                serde_json::json!(["SECRET_SENTINEL"]),
                serde_json::json!({"SECRET_SENTINEL": "SECRET_SENTINEL"}),
            ] {
                assert_provider_refusal(
                    &provider_file(chain, "https://primary.example", None, None, Some(value)),
                    "providers",
                    ProviderAttestationRejection::InvalidContainer,
                );
            }
            for role in ["primary", "secondary", "oracle"] {
                for record in [
                    serde_json::json!("SECRET_SENTINEL"),
                    serde_json::json!({"SECRET_SENTINEL": 1}),
                    serde_json::json!({"operator": 1}),
                    serde_json::json!({"host": ["SECRET_SENTINEL"]}),
                    serde_json::json!({"independent_of_primary": "SECRET_SENTINEL"}),
                ] {
                    if role == "primary" && record.get("independent_of_primary").is_some() {
                        continue;
                    }
                    assert_provider_refusal(
                        &role_file(
                            chain,
                            role,
                            Some("https://other.example/SECRET_SENTINEL"),
                            Some(record),
                        ),
                        &format!("providers.{role}"),
                        ProviderAttestationRejection::InvalidShape,
                    );
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn provider_checks_follow_endpoint_checks() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let file = provider_file(
            "stellar:mainnet",
            "http://primary.example",
            Some("https://other.example"),
            None,
            Some(serde_json::json!({"primary": {}, "secondary": "bad", "oracle": "bad"})),
        );
        assert!(matches!(
            load_provider_file(&file),
            Err(ProfileLoadError::InvalidEndpointUrl { .. })
        ));
        let file = file.replace("http://primary.example", "https://primary.example");
        assert_provider_refusal(
            &file,
            "providers.primary.operator",
            ProviderAttestationRejection::EmptyOperator,
        );
        let file = provider_file(
            "stellar:mainnet",
            "https://primary.example",
            Some("https://other.example"),
            Some("https://other.example"),
            Some(serde_json::json!({"secondary": {}, "oracle": "bad"})),
        );
        assert_provider_refusal(
            &file,
            "providers.secondary.operator",
            ProviderAttestationRejection::EmptyOperator,
        );
        let file = file.replace(
            "[providers.secondary]",
            "[providers.secondary]\noperator = 'Valid'",
        );
        assert_provider_refusal(
            &file,
            "providers.secondary.host",
            ProviderAttestationRejection::HostMismatch {
                url_field: "secondary_rpc_url",
            },
        );
        let file = file.replace(
            "operator = 'Valid'",
            "operator = 'Valid'\nhost = 'other.example'",
        );
        assert_provider_refusal(
            &file,
            "providers.secondary.independent_of_primary",
            ProviderAttestationRejection::IndependenceRequired,
        );
        let file = file.replace(
            "host = 'other.example'",
            "host = 'other.example'\nindependent_of_primary = true",
        );
        assert_provider_refusal(
            &file,
            "providers.oracle",
            ProviderAttestationRejection::InvalidShape,
        );
    }

    #[test]
    fn provider_errors_preserve_typed_wire_code_and_text() {
        use ProviderAttestationRejection as R;
        for reason in [
            R::InvalidContainer,
            R::InvalidShape,
            R::PrimaryIndependence,
            R::IncompleteCredential {
                missing_field: "placement",
            },
            R::InvalidCredential,
            R::InvalidPlacement,
            R::InvalidHeaderName,
            R::InvalidQueryParameterName,
            R::ReservedCredentialEntry,
            R::UserinfoWithCredential,
            R::InsecureCredentialEndpoint,
            R::PrimaryRecordRequired,
            R::SharedOperator,
            R::UrlRequired {
                url_field: "oracle_provider_url",
            },
            R::MissingRecord {
                url_field: "oracle_provider_url",
            },
            R::EmptyOperator,
            R::HostMismatch {
                url_field: "oracle_provider_url",
            },
            R::IndependenceRequired,
            R::SamePrimaryHost {
                record_field: "providers.oracle",
            },
        ] {
            let source = ProviderAttestationError {
                field: "providers.oracle",
                reason,
            };
            let error = ProfileLoadError::InvalidProviderAttestation {
                name: "fixture".into(),
                source: source.clone(),
            };
            let validation = error.to_validation_error();
            assert_eq!(validation.code(), "validation.provider_attestation_invalid");
            assert_eq!(validation.to_string(), error.to_string());
            assert!(
                matches!(validation, crate::error::ValidationError::ProviderAttestationInvalid { source: got, .. } if got == source)
            );
            assert_eq!(
                error.disposition(),
                ProfileLoadDisposition::OperatorCorrectable
            );
        }
    }

    #[test]
    fn provider_overlays_refuse_on_every_chain() {
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            let file = role_file(
                chain,
                "oracle",
                Some("https://other.example"),
                Some(provider_record("other.example", true)),
            );
            for value in [
                serde_json::json!({}),
                serde_json::json!("bad"),
                serde_json::json!({"oracle": provider_record("other.example", true)}),
                serde_json::json!({"oracle": {"host": "changed.example"}}),
            ] {
                assert!(matches!(
                    provider_load(&file, "providers", value),
                    Err(ProfileLoadError::NonOverlayableField { field: "providers" })
                ));
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn testnet_url_overlay_revalidates_provider_host() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (role, field) in [
            ("secondary", "secondary_rpc_url"),
            ("oracle", "oracle_provider_url"),
        ] {
            let file = role_file(
                "stellar:testnet",
                role,
                Some("https://other.example"),
                Some(provider_record("other.example", true)),
            );
            assert!(
                provider_load(
                    &file,
                    field,
                    serde_json::json!("https://other.example/path")
                )
                .is_ok()
            );
            assert!(matches!(
                provider_load(&file, "rpc_url", serde_json::json!("https://other.example")),
                Err(ProfileLoadError::InvalidProviderAttestation {
                    source: ProviderAttestationError {
                        reason: ProviderAttestationRejection::SamePrimaryHost { .. },
                        ..
                    },
                    ..
                })
            ));
            assert!(matches!(
                provider_load(&file, field, serde_json::json!("https://changed.example")),
                Err(ProfileLoadError::InvalidProviderAttestation {
                    source: ProviderAttestationError {
                        reason: ProviderAttestationRejection::HostMismatch { .. },
                        ..
                    },
                    ..
                })
            ));
        }
    }

    /// Provider records of all three roles that name a keyring credential, the
    /// primary record, and the mainnet operator rule.
    mod provider_credentials {
        use super::*;

        const CHAINS: [&str; 2] = ["stellar:testnet", "stellar:mainnet"];
        const ROLES: [&str; 3] = ["primary", "secondary", "oracle"];

        fn url_field(role: &str) -> &'static str {
            parse_provider_role(role).url_field()
        }

        fn field(role: &str, suffix: &str) -> String {
            if suffix.is_empty() {
                format!("providers.{role}")
            } else {
                format!("providers.{role}.{suffix}")
            }
        }

        fn header(name: &str) -> serde_json::Value {
            serde_json::json!({"kind": "header", "name": name})
        }

        fn query(name: &str) -> serde_json::Value {
            serde_json::json!({"kind": "query", "name": name})
        }

        fn entry(service: &str, account: &str) -> serde_json::Value {
            serde_json::json!({"service": service, "account": account})
        }

        fn default_entry(role: &str) -> serde_json::Value {
            entry("stellar-agent-rpc-test-profile", role)
        }

        /// A record for `role` on `host` naming `credential` and `placement`.
        fn credential_record(
            role: &str,
            host: &str,
            credential: serde_json::Value,
            placement: serde_json::Value,
        ) -> serde_json::Value {
            let mut record = provider_record(host, true);
            if role == "primary" {
                record
                    .as_object_mut()
                    .unwrap()
                    .remove("independent_of_primary");
            }
            record["credential"] = credential;
            record["placement"] = placement;
            record
        }

        /// A profile on `chain` whose `role` endpoint is `url` and whose `role`
        /// record is `record`. Secondary and oracle files use the primary
        /// endpoint `https://primary.example` with a primary record of
        /// another operator.
        fn role_credential_file(
            chain: &str,
            role: &str,
            url: Option<&str>,
            record: serde_json::Value,
        ) -> String {
            let primary_url = if role == "primary" {
                url.unwrap()
            } else {
                "https://primary.example"
            };
            role_provider_file(
                chain,
                primary_url,
                role,
                url,
                Some(record),
                (role != "primary").then(default_primary_record),
            )
        }

        /// The role hostname: `primary.example` for primary, otherwise `other.example`.
        fn role_host(role: &str) -> &'static str {
            if role == "primary" {
                "primary.example"
            } else {
                "other.example"
            }
        }

        fn refusal(
            result: Result<Profile, ProfileLoadError>,
        ) -> (&'static str, ProviderAttestationRejection) {
            match result {
                Err(ProfileLoadError::InvalidProviderAttestation { source, .. }) => {
                    (source.field, source.reason)
                }
                other => panic!("expected a provider refusal, got {other:?}"),
            }
        }

        #[test]
        #[serial_test::serial]
        fn primary_record_loads_on_both_chains() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for chain in CHAINS {
                let file = provider_file(
                    chain,
                    "https://primary.example/rpc",
                    None,
                    None,
                    Some(serde_json::json!({"primary": {
                        "operator": "Primary RPC Ltd",
                        "host": "PRIMARY.example."
                    }})),
                );
                let providers = load_provider_file(&file).unwrap().providers.unwrap();
                assert_eq!(
                    providers.primary,
                    Some(PrimaryProviderRecord::new(
                        "Primary RPC Ltd",
                        "PRIMARY.example."
                    ))
                );
                assert_eq!(providers.secondary, None);
                assert_eq!(providers.oracle, None);

                let record = credential_record(
                    "primary",
                    "primary.example",
                    default_entry("primary"),
                    header("X-API-Key"),
                );
                let file =
                    role_credential_file(chain, "primary", Some("https://primary.example"), record);
                let primary = load_provider_file(&file)
                    .unwrap()
                    .providers
                    .unwrap()
                    .primary
                    .unwrap();
                assert_eq!(
                    primary,
                    PrimaryProviderRecord::new("Independent organization", "primary.example")
                        .with_credential(
                            KeyringEntryRef::new("stellar-agent-rpc-test-profile", "primary"),
                            RpcCredentialPlacement::Header {
                                name: "X-API-Key".to_owned()
                            },
                        )
                );
            }
        }

        #[test]
        #[serial_test::serial]
        fn primary_record_host_must_match_rpc_url() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let record =
                serde_json::json!({"operator": "Primary RPC Ltd", "host": "primary.example"});
            for chain in CHAINS {
                for url in ["https://other.example", "https://child.primary.example"] {
                    assert_provider_refusal(
                        &provider_file(
                            chain,
                            url,
                            None,
                            None,
                            Some(serde_json::json!({"primary": record})),
                        ),
                        "providers.primary.host",
                        ProviderAttestationRejection::HostMismatch {
                            url_field: "rpc_url",
                        },
                    );
                }
            }

            // A testnet file without `rpc_url` checks against the default endpoint.
            let mut defaulted: toml::Value = toml::from_str(&endpoint_toml(
                "stellar:testnet",
                Endpoints {
                    rpc_url: None,
                    secondary_rpc_url: None,
                    oracle_provider_url: None,
                },
            ))
            .unwrap();
            defaulted.as_table_mut().unwrap().insert(
                "providers".into(),
                toml::Value::try_from(serde_json::json!({"primary": record})).unwrap(),
            );
            assert_provider_refusal(
                &toml::to_string(&defaulted).unwrap(),
                "providers.primary.host",
                ProviderAttestationRejection::HostMismatch {
                    url_field: "rpc_url",
                },
            );
            let default_host = url::Url::parse(Caip2::Testnet.default_rpc_url().unwrap())
                .unwrap()
                .host_str()
                .unwrap()
                .to_owned();
            defaulted["providers"]["primary"]["host"] = toml::Value::String(default_host);
            assert!(load_provider_file(&toml::to_string(&defaulted).unwrap()).is_ok());

            // A testnet overlay of `rpc_url` is checked against the record.
            let file = provider_file(
                "stellar:testnet",
                "https://primary.example",
                None,
                None,
                Some(serde_json::json!({"primary": record})),
            );
            assert!(
                provider_load(
                    &file,
                    "rpc_url",
                    serde_json::json!("https://primary.example/v2")
                )
                .is_ok()
            );
            assert_eq!(
                refusal(provider_load(
                    &file,
                    "rpc_url",
                    serde_json::json!("https://changed.example")
                )),
                (
                    "providers.primary.host",
                    ProviderAttestationRejection::HostMismatch {
                        url_field: "rpc_url"
                    }
                )
            );
        }

        #[test]
        #[serial_test::serial]
        fn primary_record_requires_an_operator() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for chain in CHAINS {
                for operator in [None, Some(""), Some(" \t\n")] {
                    let mut record = serde_json::json!({"host": "primary.example"});
                    if let Some(operator) = operator {
                        record["operator"] = operator.into();
                    }
                    assert_provider_refusal(
                        &provider_file(
                            chain,
                            "https://primary.example",
                            None,
                            None,
                            Some(serde_json::json!({"primary": record})),
                        ),
                        "providers.primary.operator",
                        ProviderAttestationRejection::EmptyOperator,
                    );
                }
            }
        }

        #[test]
        #[serial_test::serial]
        fn primary_record_refuses_independent_of_primary() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for chain in CHAINS {
                for value in [
                    serde_json::json!(true),
                    serde_json::json!(false),
                    serde_json::json!("SECRET_SENTINEL"),
                ] {
                    let record = serde_json::json!({
                        "operator": "Primary RPC Ltd",
                        "host": "primary.example",
                        "independent_of_primary": value
                    });
                    assert_provider_refusal(
                        &provider_file(
                            chain,
                            "https://primary.example",
                            None,
                            None,
                            Some(serde_json::json!({"primary": record})),
                        ),
                        "providers.primary.independent_of_primary",
                        ProviderAttestationRejection::PrimaryIndependence,
                    );
                }
            }
        }

        #[test]
        #[serial_test::serial]
        fn primary_record_is_required_on_mainnet() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let secondary = provider_record("secondary.example", true);
            let oracle = provider_record("oracle.example", true);
            for (secondary_url, oracle_url, providers) in [
                (
                    Some("https://secondary.example"),
                    None,
                    serde_json::json!({"secondary": secondary}),
                ),
                (
                    None,
                    Some("https://oracle.example"),
                    serde_json::json!({"oracle": oracle}),
                ),
                (
                    Some("https://secondary.example"),
                    Some("https://oracle.example"),
                    serde_json::json!({"secondary": secondary, "oracle": oracle}),
                ),
            ] {
                for chain in CHAINS {
                    let file = provider_file(
                        chain,
                        "https://primary.example",
                        secondary_url,
                        oracle_url,
                        Some(providers.clone()),
                    );
                    if chain == "stellar:mainnet" {
                        assert_provider_refusal(
                            &file,
                            "providers.primary",
                            ProviderAttestationRejection::PrimaryRecordRequired,
                        );
                    } else {
                        assert!(load_provider_file(&file).is_ok());
                    }
                    assert!(
                        load_provider_file(&with_primary_record(&file, "primary.example")).is_ok()
                    );
                }
            }
        }

        #[test]
        #[serial_test::serial]
        fn provider_credential_and_placement_come_together() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for chain in CHAINS {
                for role in ROLES {
                    let url = format!("https://{}", role_host(role));
                    let mut record = credential_record(
                        role,
                        role_host(role),
                        default_entry(role),
                        header("X-API-Key"),
                    );
                    record.as_object_mut().unwrap().remove("placement");
                    assert_provider_refusal(
                        &role_credential_file(chain, role, Some(&url), record),
                        &field(role, "credential"),
                        ProviderAttestationRejection::IncompleteCredential {
                            missing_field: "placement",
                        },
                    );
                    let mut record = credential_record(
                        role,
                        role_host(role),
                        default_entry(role),
                        header("X-API-Key"),
                    );
                    record.as_object_mut().unwrap().remove("credential");
                    assert_provider_refusal(
                        &role_credential_file(chain, role, Some(&url), record),
                        &field(role, "placement"),
                        ProviderAttestationRejection::IncompleteCredential {
                            missing_field: "credential",
                        },
                    );
                }
            }
        }

        #[test]
        #[serial_test::serial]
        fn provider_credential_reference_shape_is_exact() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for chain in CHAINS {
                for role in ROLES {
                    let url = format!("https://{}", role_host(role));
                    for credential in [
                        serde_json::json!("stellar-agent-rpc-test-profile"),
                        serde_json::json!({"service": "stellar-agent-rpc-test-profile"}),
                        serde_json::json!({"account": "primary"}),
                        serde_json::json!({"service": 1, "account": "primary"}),
                        serde_json::json!({"service": "stellar-agent-rpc-p", "account": true}),
                        serde_json::json!({
                            "service": "stellar-agent-rpc-p",
                            "account": "primary",
                            "extra": "x"
                        }),
                        serde_json::json!({"service": "stellar-agent-rpc-p", "extra": "x"}),
                        entry("", "primary"),
                        entry("stellar-agent-rpc-p", ""),
                    ] {
                        assert_provider_refusal(
                            &role_credential_file(
                                chain,
                                role,
                                Some(&url),
                                credential_record(
                                    role,
                                    role_host(role),
                                    credential,
                                    header("X-API-Key"),
                                ),
                            ),
                            &field(role, "credential"),
                            ProviderAttestationRejection::InvalidCredential,
                        );
                    }
                }
            }
        }

        /// The reference bytes are printable ASCII without a leading or
        /// trailing space; a space inside is allowed.
        #[test]
        #[serial_test::serial]
        fn provider_credential_reference_is_printable_ascii() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for role in ROLES {
                let url = format!("https://{}", role_host(role));
                for credential in [
                    entry("\u{17f}tellar-agent-signer-p", "default"),
                    entry("stellar-agent-rpc-p", "prim\u{131}ry"),
                    entry("stellar-agent-rpc-p", "prim\u{7}ary"),
                    entry("stellar-agent-rpc-p", "primary\u{7f}"),
                    entry("stellar-agent-rpc-p\n", "primary"),
                    entry(" stellar-agent-rpc-p", "primary"),
                    entry("stellar-agent-rpc-p ", "primary"),
                    entry("stellar-agent-rpc-p", " primary"),
                    entry("stellar-agent-rpc-p", "primary "),
                    entry(" ", "primary"),
                ] {
                    assert_provider_refusal(
                        &role_credential_file(
                            "stellar:testnet",
                            role,
                            Some(&url),
                            credential_record(role, role_host(role), credential, header("X-Key")),
                        ),
                        &field(role, "credential"),
                        ProviderAttestationRejection::InvalidCredential,
                    );
                }
                let file = role_credential_file(
                    "stellar:testnet",
                    role,
                    Some(&url),
                    credential_record(
                        role,
                        role_host(role),
                        entry("stellar-agent-rpc-my prod", role),
                        header("X-Key"),
                    ),
                );
                assert!(load_provider_file(&file).is_ok());
            }
        }

        #[test]
        #[serial_test::serial]
        fn provider_placement_shapes_are_exact() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for chain in CHAINS {
                for role in ROLES {
                    let url = format!("https://{}", role_host(role));
                    for placement in [
                        serde_json::json!("header"),
                        serde_json::json!({"name": "X-API-Key"}),
                        serde_json::json!({"kind": 1, "name": "X-API-Key"}),
                        serde_json::json!({"kind": "cookie", "name": "X-API-Key"}),
                        serde_json::json!({"kind": "header"}),
                        serde_json::json!({"kind": "query"}),
                        serde_json::json!({"kind": "header", "name": 1}),
                        serde_json::json!({"kind": "path", "name": "key"}),
                        serde_json::json!({"kind": "path", "extra": true}),
                        serde_json::json!({"kind": "query", "name": "apikey", "extra": 1}),
                        serde_json::json!({"kind": "header", "value": "X-API-Key"}),
                    ] {
                        assert_provider_refusal(
                            &role_credential_file(
                                chain,
                                role,
                                Some(&url),
                                credential_record(
                                    role,
                                    role_host(role),
                                    default_entry(role),
                                    placement,
                                ),
                            ),
                            &field(role, "placement"),
                            ProviderAttestationRejection::InvalidPlacement,
                        );
                    }
                    for placement in [
                        header("X-API-Key"),
                        query("apikey"),
                        serde_json::json!({"kind": "path"}),
                    ] {
                        let file = role_credential_file(
                            chain,
                            role,
                            Some(&url),
                            credential_record(
                                role,
                                role_host(role),
                                default_entry(role),
                                placement,
                            ),
                        );
                        assert!(load_provider_file(&file).is_ok(), "{file}");
                    }
                }
            }
        }

        fn assert_placement_name(placement: &serde_json::Value, refused: bool) {
            for role in ROLES {
                let url = format!("https://{}", role_host(role));
                let file = role_credential_file(
                    "stellar:mainnet",
                    role,
                    Some(&url),
                    credential_record(
                        role,
                        role_host(role),
                        default_entry(role),
                        placement.clone(),
                    ),
                );
                if !refused {
                    assert!(load_provider_file(&file).is_ok(), "{placement}");
                    continue;
                }
                let reason = if placement["kind"] == "header" {
                    ProviderAttestationRejection::InvalidHeaderName
                } else {
                    ProviderAttestationRejection::InvalidQueryParameterName
                };
                assert_provider_refusal(&file, &field(role, "placement.name"), reason);
            }
        }

        #[test]
        #[serial_test::serial]
        fn provider_header_names_follow_the_token_rule() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for name in [
                "",
                "X API",
                "X:Key",
                "X-K\u{e9}y",
                "X(Key)",
                "X/Key",
                "X\"Key",
            ] {
                assert_placement_name(&header(name), true);
            }
            for name in [
                "X-API-Key",
                "Authorization",
                "x-token",
                "Drpc-Key",
                "a!#$%&'*+.^_`|~9",
            ] {
                assert_placement_name(&header(name), false);
            }
        }

        #[test]
        #[serial_test::serial]
        fn provider_header_names_refuse_transport_headers() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for name in [
                "HOST",
                "Content-Type",
                "content-LENGTH",
                "Accept",
                "Connection",
                "Transfer-Encoding",
                "TE",
                "Trailer",
                "Upgrade",
                "Keep-Alive",
            ] {
                assert_placement_name(&header(name), true);
            }
        }

        #[test]
        #[serial_test::serial]
        fn provider_query_names_are_unreserved_characters() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for name in ["a b", "a&b", "=", "", "\u{e4}", "a+b", "a%20b", "a#b"] {
                assert_placement_name(&query(name), true);
            }
            for name in ["apikey", "x_Api-key.1~"] {
                assert_placement_name(&query(name), false);
            }
        }

        /// A query placement repeats no parameter of the endpoint URL,
        /// compared byte for byte after decoding.
        #[test]
        #[serial_test::serial]
        fn query_placement_must_not_repeat_a_url_parameter() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for chain in CHAINS {
                for role in ROLES {
                    let host = role_host(role);
                    for url in [
                        format!("https://{host}/?apikey=old"),
                        format!("https://{host}/v1?x=1&apikey"),
                        format!("https://{host}/?api%6Bey=1"),
                    ] {
                        assert_provider_refusal(
                            &role_credential_file(
                                chain,
                                role,
                                Some(&url),
                                credential_record(role, host, default_entry(role), query("apikey")),
                            ),
                            &field(role, "placement.name"),
                            ProviderAttestationRejection::InvalidQueryParameterName,
                        );
                    }
                    for (url, placement) in [
                        (format!("https://{host}/?APIKEY=1"), query("apikey")),
                        (format!("https://{host}/?x=apikey"), query("apikey")),
                        (format!("https://{host}/?apikey=1"), header("apikey")),
                        (
                            format!("https://{host}/?apikey=1"),
                            serde_json::json!({"kind": "path"}),
                        ),
                    ] {
                        let file = role_credential_file(
                            chain,
                            role,
                            Some(&url),
                            credential_record(role, host, default_entry(role), placement),
                        );
                        assert!(load_provider_file(&file).is_ok(), "{file}");
                    }
                }
            }
        }

        /// A record that names a credential needs an https endpoint unless
        /// the host is a loopback address, from the file and from a testnet
        /// overlay alike.
        #[test]
        #[serial_test::serial]
        fn credential_endpoint_must_use_https() {
            for role in [
                ProviderRole::Primary,
                ProviderRole::Secondary,
                ProviderRole::Oracle,
            ] {
                let error = check_rpc_credential_endpoint(
                    role,
                    "not a URL",
                    &RpcCredentialPlacement::Path {},
                )
                .unwrap_err();
                assert_eq!(error.field, role.url_field());
                assert_eq!(
                    error.reason,
                    ProviderAttestationRejection::InsecureCredentialEndpoint
                );
            }
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for role in ROLES {
                let role_url = format!("http://{}:8000/rpc", role_host(role));
                for (url, host) in [
                    (role_url.as_str(), role_host(role)),
                    ("http://localhost.example", "localhost.example"),
                    ("http://127.example", "127.example"),
                    ("http://[::2]:8000", "[::2]"),
                ] {
                    assert_provider_refusal(
                        &role_credential_file(
                            "stellar:testnet",
                            role,
                            Some(url),
                            credential_record(role, host, default_entry(role), header("X-Key")),
                        ),
                        url_field(role),
                        ProviderAttestationRejection::InsecureCredentialEndpoint,
                    );
                    let mut plain = credential_record(role, host, default_entry(role), header("X"));
                    plain.as_object_mut().unwrap().remove("credential");
                    plain.as_object_mut().unwrap().remove("placement");
                    assert!(
                        load_provider_file(&role_credential_file(
                            "stellar:testnet",
                            role,
                            Some(url),
                            plain
                        ))
                        .is_ok()
                    );
                }
                for (url, host) in [
                    ("http://localhost:8000", "localhost"),
                    ("http://127.0.0.2:8000/rpc", "127.0.0.2"),
                    ("http://[::1]:8000", "[::1]"),
                ] {
                    let file = role_credential_file(
                        "stellar:testnet",
                        role,
                        Some(url),
                        credential_record(role, host, default_entry(role), header("X-Key")),
                    );
                    assert!(load_provider_file(&file).is_ok(), "{file}");
                }
                let host = role_host(role);
                let file = role_credential_file(
                    "stellar:testnet",
                    role,
                    Some(&format!("https://{host}")),
                    credential_record(role, host, default_entry(role), header("X-Key")),
                );
                assert!(load_provider_file(&file).is_ok());
                assert!(
                    provider_load(
                        &file,
                        url_field(role),
                        serde_json::json!(format!("https://{host}:8443/v2"))
                    )
                    .is_ok()
                );
                assert_eq!(
                    refusal(provider_load(
                        &file,
                        url_field(role),
                        serde_json::json!(format!("http://{host}:8080"))
                    )),
                    (
                        url_field(role),
                        ProviderAttestationRejection::InsecureCredentialEndpoint
                    )
                );
            }
        }

        /// A record that names a credential refuses an endpoint URL with a
        /// username or password: on testnet through this rule, on mainnet
        /// through the endpoint rule, which runs first.
        #[test]
        #[serial_test::serial]
        fn credential_endpoint_refuses_userinfo() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for role in ROLES {
                let host = role_host(role);
                for url in [
                    format!("https://user:SECRET_SENTINEL@{host}"),
                    format!("https://SECRET_SENTINEL@{host}/rpc"),
                    format!("https://:SECRET_SENTINEL@{host}"),
                ] {
                    let record =
                        credential_record(role, host, default_entry(role), header("X-Key"));
                    assert_provider_refusal(
                        &role_credential_file("stellar:testnet", role, Some(&url), record.clone()),
                        url_field(role),
                        ProviderAttestationRejection::UserinfoWithCredential,
                    );
                    let error = load_provider_file(&role_credential_file(
                        "stellar:mainnet",
                        role,
                        Some(&url),
                        record,
                    ))
                    .unwrap_err();
                    let ProfileLoadError::InvalidEndpointUrl { source, .. } = error else {
                        panic!("expected the endpoint rule, got {error:?}");
                    };
                    assert_eq!(source.field, url_field(role));
                    assert_eq!(
                        source.reason,
                        EndpointUrlRejection::ProtectedCredentialInUrl
                    );
                    let mut plain = provider_record(host, true);
                    if role == "primary" {
                        plain
                            .as_object_mut()
                            .unwrap()
                            .remove("independent_of_primary");
                    }
                    assert!(
                        load_provider_file(&role_credential_file(
                            "stellar:testnet",
                            role,
                            Some(&url),
                            plain
                        ))
                        .is_ok()
                    );
                }
            }
        }

        /// The service namespace of the wallet's own keys is reserved, in any
        /// ASCII case and in any `.`-separated part; the RPC namespace is not.
        #[test]
        #[serial_test::serial]
        fn provider_credentials_refuse_the_wallet_key_namespace() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for chain in CHAINS {
                for role in ROLES {
                    let url = format!("https://{}", role_host(role));
                    for credential in [
                        entry("stellar-agent-signer-p", "default"),
                        entry("Stellar-Agent-Signer-p", "default"),
                        entry("STELLAR-AGENT-OWNER-p", "x"),
                        entry("stellar-agent-", "x"),
                        entry("main", "GABC.stellar-agent-signer-alice"),
                        entry("x.stellar-agent-audit-q", "y"),
                        entry("x. stellar-agent-audit-q", "y"),
                    ] {
                        assert_provider_refusal(
                            &role_credential_file(
                                chain,
                                role,
                                Some(&url),
                                credential_record(
                                    role,
                                    role_host(role),
                                    credential,
                                    header("X-Key"),
                                ),
                            ),
                            &field(role, "credential"),
                            ProviderAttestationRejection::ReservedCredentialEntry,
                        );
                    }
                    for credential in [
                        entry("stellar-agent-rpc-p", "primary"),
                        entry("Stellar-Agent-RPC-p", "oracle"),
                        entry("acme-keys", "x"),
                        entry("stellar-agentx", "y"),
                    ] {
                        let file = role_credential_file(
                            chain,
                            role,
                            Some(&url),
                            credential_record(role, role_host(role), credential, header("X-Key")),
                        );
                        assert!(load_provider_file(&file).is_ok(), "{file}");
                    }
                }
            }
        }

        /// A credential with the service of a wallet key reference refuses,
        /// outside the wallet key namespace too and in any ASCII case.
        #[test]
        #[serial_test::serial]
        fn provider_credentials_refuse_a_wallet_key_service() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for chain in CHAINS {
                for role in ROLES {
                    let url = format!("https://{}", role_host(role));
                    for credential in [
                        entry("acme-wallet-keys", "primary"),
                        entry("ACME-Wallet-Keys", "other"),
                    ] {
                        let file = edit_file(
                            &role_credential_file(
                                chain,
                                role,
                                Some(&url),
                                credential_record(
                                    role,
                                    role_host(role),
                                    credential,
                                    header("X-Key"),
                                ),
                            ),
                            |value| {
                                value["audit_log_hash_chain_key_id"]["service"] =
                                    "acme-wallet-keys".into();
                            },
                        );
                        assert_provider_refusal(
                            &file,
                            &field(role, "credential"),
                            ProviderAttestationRejection::ReservedCredentialEntry,
                        );
                    }
                }
            }
        }

        /// A credential whose `account.service` form equals a wallet key's
        /// refuses, so a store that joins the two with a `.` cannot be
        /// pointed at the wallet key under a dotted profile name.
        #[test]
        #[serial_test::serial]
        fn provider_credentials_refuse_a_dotted_alias_of_a_wallet_key() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for (signer_service, alias) in [
                (
                    "stellar-agent-signer-alice.main",
                    entry("main", "GABC.stellar-agent-signer-alice"),
                ),
                ("acme-signer.main", entry("main", "GABC.acme-signer")),
                ("acme-signer.main", entry("MAIN", "gabc.ACME-signer")),
                ("acme.signer.main", entry("signer.main", "GABC.acme")),
            ] {
                for role in ROLES {
                    let url = format!("https://{}", role_host(role));
                    let file = with_signer(
                        &role_credential_file(
                            "stellar:testnet",
                            role,
                            Some(&url),
                            credential_record(
                                role,
                                role_host(role),
                                alias.clone(),
                                header("X-Key"),
                            ),
                        ),
                        signer_service,
                        "GABC",
                    );
                    let (refused, reason) = refusal(load_named("alice.main", &file));
                    assert_eq!(refused, field(role, "credential"));
                    assert_eq!(
                        reason,
                        ProviderAttestationRejection::ReservedCredentialEntry
                    );
                }
            }
        }

        /// The wallet key references are taken from the file as well as from
        /// the merged profile, so a testnet overlay of `mcp_signer_default`
        /// does not free the file's signer entry.
        #[test]
        #[serial_test::serial]
        fn provider_credentials_refuse_the_file_signer_under_an_overlay() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for role in ROLES {
                let url = format!("https://{}", role_host(role));
                let file = with_signer(
                    &role_credential_file(
                        "stellar:testnet",
                        role,
                        Some(&url),
                        credential_record(
                            role,
                            role_host(role),
                            entry("acme-signer", "GABC"),
                            header("X-Key"),
                        ),
                    ),
                    "acme-signer",
                    "GABC",
                );
                assert_eq!(
                    refusal(load_provider_file(&file)).1,
                    ProviderAttestationRejection::ReservedCredentialEntry
                );
                assert_eq!(
                    refusal(provider_load(
                        &file,
                        "mcp_signer_default",
                        serde_json::json!({"service": "other-signer", "account": "x"})
                    ))
                    .1,
                    ProviderAttestationRejection::ReservedCredentialEntry
                );
            }
        }

        /// Default references load under dotted profile names and profile
        /// names with a space, and all three roles may name one entry.
        #[test]
        #[serial_test::serial]
        fn provider_credentials_allow_the_default_entries() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for name in ["a.b", "alice.main", "my prod", "Alice.Main"] {
                let service = format!("stellar-agent-rpc-{name}");
                for chain in CHAINS {
                    let file = |accounts: [&str; 3]| {
                        let mut primary = credential_record(
                            "primary",
                            "primary.example",
                            entry(&service, accounts[0]),
                            header("X-API-Key"),
                        );
                        primary["operator"] = "Primary operator".into();
                        let secondary = credential_record(
                            "secondary",
                            "secondary.example",
                            entry(&service, accounts[1]),
                            query("apikey"),
                        );
                        let oracle = credential_record(
                            "oracle",
                            "oracle.example",
                            entry(&service, accounts[2]),
                            serde_json::json!({"kind": "path"}),
                        );
                        provider_file(
                            chain,
                            "https://primary.example",
                            Some("https://secondary.example"),
                            Some("https://oracle.example"),
                            Some(serde_json::json!({
                                "primary": primary,
                                "secondary": secondary,
                                "oracle": oracle
                            })),
                        )
                    };
                    let providers = load_named(name, &file(["primary", "secondary", "oracle"]))
                        .unwrap()
                        .providers
                        .unwrap();
                    for role in [
                        ProviderRole::Primary,
                        ProviderRole::Secondary,
                        ProviderRole::Oracle,
                    ] {
                        assert_eq!(
                            providers.credential(role).unwrap().0,
                            &KeyringEntryRef::new(service.clone(), role.as_str())
                        );
                    }
                    assert!(load_named(name, &file(["primary", "primary", "primary"])).is_ok());
                }
            }
        }

        #[test]
        #[serial_test::serial]
        fn mainnet_secondary_and_oracle_operators_differ_from_primary() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for role in ["secondary", "oracle"] {
                for operator in ["Primary operator", "  primary OPERATOR\t"] {
                    let mut record = provider_record("other.example", true);
                    record["operator"] = operator.into();
                    assert_provider_refusal(
                        &role_credential_file(
                            "stellar:mainnet",
                            role,
                            Some("https://other.example"),
                            record,
                        ),
                        &field(role, "operator"),
                        ProviderAttestationRejection::SharedOperator,
                    );
                }
            }
            let shared = provider_record("shared.example", true);
            let file = provider_file(
                "stellar:mainnet",
                "https://primary.example",
                Some("https://shared.example/a"),
                Some("https://shared.example/b"),
                Some(serde_json::json!({"secondary": shared, "oracle": shared})),
            );
            assert_provider_refusal(
                &file,
                "providers.primary",
                ProviderAttestationRejection::PrimaryRecordRequired,
            );
            assert!(load_provider_file(&with_primary_record(&file, "primary.example")).is_ok());
        }

        #[test]
        #[serial_test::serial]
        fn provider_operator_comparison_trims_and_folds_case() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for (primary, other, shared) in [
                ("  Example RPC ", "EXAMPLE rpc", true),
                ("Stra\u{df}e", "STRASSE", true),
                ("\u{fb01}ne RPC", "FINE rpc", true),
                ("Example Inc.", "Example", false),
                ("Example  RPC", "Example RPC", false),
            ] {
                let mut record = provider_record("other.example", true);
                record["operator"] = other.into();
                let file = edit_file(
                    &role_credential_file(
                        "stellar:mainnet",
                        "secondary",
                        Some("https://other.example"),
                        record,
                    ),
                    |value| value["providers"]["primary"]["operator"] = primary.into(),
                );
                if shared {
                    assert_provider_refusal(
                        &file,
                        "providers.secondary.operator",
                        ProviderAttestationRejection::SharedOperator,
                    );
                } else {
                    assert!(load_provider_file(&file).is_ok(), "{file}");
                }
            }
        }

        #[test]
        #[serial_test::serial]
        fn testnet_shared_operator_loads() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            for role in ["secondary", "oracle"] {
                let mut record = provider_record("other.example", true);
                record["operator"] = "Primary operator".into();
                let file = role_credential_file(
                    "stellar:testnet",
                    role,
                    Some("https://other.example"),
                    record,
                );
                let providers = load_provider_file(&file).unwrap().providers.unwrap();
                assert_eq!(providers.primary.unwrap().operator, "Primary operator");
            }
        }

        /// After profile URL validation, provider checks run in this order:
        /// decode, pairing, reserved entry, endpoint presence, operator, host,
        /// credential endpoint rules, then protected independence and operator rules.
        /// Protected rules apply to testnet and mainnet in both builds.
        /// This test covers standard testnet and mainnet records.
        #[test]
        #[serial_test::serial]
        fn provider_credential_checks_follow_record_checks() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            use ProviderAttestationRejection as R;
            let reserved = entry("stellar-agent-signer-p", "default");
            for chain in CHAINS {
                let mainnet = chain == "stellar:mainnet";
                for role in ROLES {
                    let host = role_host(role);
                    let mut record = credential_record(
                        role,
                        "wrong.example",
                        serde_json::json!("bad"),
                        serde_json::json!("bad"),
                    );
                    record["operator"] = "".into();
                    record["SECRET_SENTINEL"] = 1.into();
                    let bad_url = if mainnet {
                        format!("https://{host}/?apikey=1")
                    } else {
                        format!("http://user@{host}/?apikey=1")
                    };
                    let mut steps: Vec<(serde_json::Value, String, R)> = Vec::new();
                    let mut step = |record: &serde_json::Value, suffix: &str, reason: R| {
                        steps.push((record.clone(), field(role, suffix), reason));
                    };
                    step(&record, "", R::InvalidShape);
                    record.as_object_mut().unwrap().remove("SECRET_SENTINEL");
                    if role == "primary" {
                        record["independent_of_primary"] = true.into();
                        step(&record, "independent_of_primary", R::PrimaryIndependence);
                        record
                            .as_object_mut()
                            .unwrap()
                            .remove("independent_of_primary");
                    }
                    step(&record, "credential", R::InvalidCredential);
                    record.as_object_mut().unwrap().remove("placement");
                    step(&record, "credential", R::InvalidCredential);
                    record["credential"] = reserved.clone();
                    step(
                        &record,
                        "credential",
                        R::IncompleteCredential {
                            missing_field: "placement",
                        },
                    );
                    record["placement"] = serde_json::json!("bad");
                    step(&record, "placement", R::InvalidPlacement);
                    record["placement"] = header("Host");
                    step(&record, "placement.name", R::InvalidHeaderName);
                    record["placement"] = query("apikey");
                    step(&record, "credential", R::ReservedCredentialEntry);
                    record["credential"] = default_entry(role);
                    if role != "primary" {
                        let file = role_credential_file(chain, role, None, record.clone());
                        assert_provider_refusal(
                            &file,
                            &field(role, ""),
                            R::UrlRequired {
                                url_field: url_field(role),
                            },
                        );
                    }
                    step(&record, "operator", R::EmptyOperator);
                    record["operator"] = "Independent organization".into();
                    step(
                        &record,
                        "host",
                        R::HostMismatch {
                            url_field: url_field(role),
                        },
                    );
                    record["host"] = host.into();
                    for (record, field, reason) in steps {
                        assert_provider_refusal(
                            &role_credential_file(chain, role, Some(&bad_url), record),
                            &field,
                            reason,
                        );
                    }
                    let file = |url: &str, record: &serde_json::Value| {
                        role_credential_file(chain, role, Some(url), record.clone())
                    };
                    if !mainnet {
                        assert_provider_refusal(
                            &file(&format!("http://user@{host}/?apikey=1"), &record),
                            url_field(role),
                            R::UserinfoWithCredential,
                        );
                        assert_provider_refusal(
                            &file(&format!("http://{host}/?apikey=1"), &record),
                            url_field(role),
                            R::InsecureCredentialEndpoint,
                        );
                    }
                    assert_provider_refusal(
                        &file(&format!("https://{host}/?apikey=1"), &record),
                        &field(role, "placement.name"),
                        R::InvalidQueryParameterName,
                    );
                    let good_url = format!("https://{host}/?x=1");
                    if mainnet && role != "primary" {
                        record["independent_of_primary"] = false.into();
                        record["operator"] = "Primary operator".into();
                        assert_provider_refusal(
                            &file(&good_url, &record),
                            &field(role, "independent_of_primary"),
                            R::IndependenceRequired,
                        );
                        record["independent_of_primary"] = true.into();
                        assert_provider_refusal(
                            &file(&good_url, &record),
                            &field(role, "operator"),
                            R::SharedOperator,
                        );
                        record["operator"] = "Independent organization".into();
                    }
                    assert!(load_provider_file(&file(&good_url, &record)).is_ok());
                }
            }
        }

        /// No refusal echoes a value of the file: header and query names,
        /// service, account, operator, and URL parts stay out of every
        /// rendering, and the code stays the provider attestation code.
        #[test]
        #[serial_test::serial]
        fn provider_credential_errors_echo_no_file_value() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            use ProviderAttestationRejection as R;
            for chain in CHAINS {
                for role in ROLES {
                    let host = role_host(role);
                    let url = format!("https://{host}/?SECRET_SENTINEL=1");
                    let cases = [
                        (
                            credential_record(
                                role,
                                host,
                                default_entry(role),
                                header("SECRET_SENTINEL:"),
                            ),
                            "placement.name",
                            R::InvalidHeaderName,
                        ),
                        (
                            credential_record(
                                role,
                                host,
                                default_entry(role),
                                query("SECRET_SENTINEL&"),
                            ),
                            "placement.name",
                            R::InvalidQueryParameterName,
                        ),
                        (
                            credential_record(
                                role,
                                host,
                                default_entry(role),
                                query("SECRET_SENTINEL"),
                            ),
                            "placement.name",
                            R::InvalidQueryParameterName,
                        ),
                        (
                            credential_record(
                                role,
                                host,
                                entry("\u{17f}SECRET_SENTINEL", "a"),
                                header("X-Key"),
                            ),
                            "credential",
                            R::InvalidCredential,
                        ),
                        (
                            credential_record(
                                role,
                                host,
                                entry("svc", "SECRET_SENTINEL\u{1}"),
                                header("X-Key"),
                            ),
                            "credential",
                            R::InvalidCredential,
                        ),
                        (
                            credential_record(
                                role,
                                host,
                                entry("stellar-agent-signer-SECRET_SENTINEL", "a"),
                                header("X-Key"),
                            ),
                            "credential",
                            R::ReservedCredentialEntry,
                        ),
                        (
                            credential_record(
                                role,
                                host,
                                default_entry(role),
                                serde_json::json!({"kind": "SECRET_SENTINEL"}),
                            ),
                            "placement",
                            R::InvalidPlacement,
                        ),
                    ];
                    for (record, suffix, reason) in cases {
                        assert_provider_refusal(
                            &role_credential_file(chain, role, Some(&url), record),
                            &field(role, suffix),
                            reason,
                        );
                    }
                }
                if chain == "stellar:mainnet" {
                    let mut record = provider_record("other.example", true);
                    record["operator"] = "SECRET_SENTINEL Ops".into();
                    let file = edit_file(
                        &role_credential_file(
                            chain,
                            "oracle",
                            Some("https://other.example"),
                            record,
                        ),
                        |value| {
                            value["providers"]["primary"]["operator"] =
                                " SECRET_SENTINEL OPS ".into();
                        },
                    );
                    assert_provider_refusal(&file, "providers.oracle.operator", R::SharedOperator);
                } else {
                    let record = credential_record(
                        "primary",
                        "primary.example",
                        default_entry("primary"),
                        header("X-Key"),
                    );
                    assert_provider_refusal(
                        &role_credential_file(
                            chain,
                            "primary",
                            Some(concat!(
                                "http://SECRET_SENTINEL:SECRET_SENTINEL@",
                                "primary.example/SECRET_SENTINEL"
                            )),
                            record,
                        ),
                        "rpc_url",
                        R::UserinfoWithCredential,
                    );
                }
            }
        }

        /// A testnet profile file whose oracle record has comments before
        /// and inside it, a trailing comment, uneven spacing, and tables
        /// after it. It is split into the text before the record, the
        /// record, and the text after it.
        fn oracle_record_fixture() -> (String, &'static str, String) {
            let base = endpoint_toml(
                "stellar:testnet",
                Endpoints {
                    rpc_url: Some("https://primary.example"),
                    secondary_rpc_url: None,
                    oracle_provider_url: Some("https://other.example"),
                },
            );
            let (head, tail) = base.split_at(base.find("[mcp_signer_default]").unwrap());
            let record = "# The oracle provider, attested by the operator.\n\
                          [providers.oracle]\n\
                          operator = \"Oracle operator\"\n\
                          # Reviewed with the provider's operations team.\n\
                          host   =   \"other.example\"  # the host of oracle_provider_url\n\
                          independent_of_primary = false\n";
            (head.to_owned(), record, tail.to_owned())
        }

        /// The two lines the patch adds for the default oracle reference of
        /// the profile `p` with a path placement.
        const ORACLE_PATH_RECORD_LINES: &str = concat!(
            "credential = { service = \"stellar-agent-rpc-p\", account = \"oracle\" }\n",
            "placement = { kind = \"path\" }\n",
        );

        /// The on-disk patch adds the reference and the placement after the
        /// record's last key and keeps every other byte of the file. It
        /// refuses a missing record, or one that already names either key,
        /// without touching the file.
        #[test]
        #[serial_test::serial]
        fn set_provider_credential_patches_only_the_record() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let (head, record, tail) = oracle_record_fixture();
            let file = format!("{head}{record}\n{tail}");
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("p.toml");
            std::fs::write(&path, &file).unwrap();
            let credential = KeyringEntryRef::default_rpc_credential("p", ProviderRole::Oracle);
            let placement = RpcCredentialPlacement::Path {};

            let missing = set_provider_credential_on_disk(
                "p",
                dir.path(),
                ProviderRole::Primary,
                &credential,
                &placement,
            )
            .unwrap_err();
            assert_eq!(
                missing.to_wallet_error("unused").to_string(),
                "configuration invalid for 'profile': [providers.primary] is missing from the \
                 profile file; add it with operator and host, then run the command again"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), file);

            set_provider_credential_on_disk(
                "p",
                dir.path(),
                ProviderRole::Oracle,
                &credential,
                &placement,
            )
            .unwrap();
            let written = std::fs::read_to_string(&path).unwrap();
            let expected_text = format!("{head}{record}{ORACLE_PATH_RECORD_LINES}\n{tail}");
            assert_eq!(written, expected_text);

            let patched: toml::Value = toml::from_str(&written).unwrap();
            let mut expected: toml::Value = toml::from_str(&file).unwrap();
            let oracle = expected["providers"]["oracle"].as_table_mut().unwrap();
            oracle.insert(
                "credential".into(),
                toml::Value::try_from(&credential).unwrap(),
            );
            oracle.insert(
                "placement".into(),
                toml::Value::try_from(&placement).unwrap(),
            );
            assert_eq!(patched, expected);
            let loaded = load_from_dir("p", dir.path(), None).unwrap();
            assert_eq!(
                loaded.providers.unwrap().credential(ProviderRole::Oracle),
                Some((&credential, &placement))
            );

            let before = std::fs::read_to_string(&path).unwrap();
            let again = set_provider_credential_on_disk(
                "p",
                dir.path(),
                ProviderRole::Oracle,
                &credential,
                &placement,
            )
            .unwrap_err();
            assert_eq!(
                again.to_wallet_error("unused").to_string(),
                "configuration invalid for 'profile': [providers.oracle] already names a \
                 credential or a placement; run the command again"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
            assert!(matches!(
                set_provider_credential_on_disk(
                    "../p",
                    dir.path(),
                    ProviderRole::Oracle,
                    &credential,
                    &placement
                ),
                Err(ProfileSaveError::InvalidName { .. })
            ));
        }

        /// A file whose lines all end in CRLF keeps CRLF on every line: the
        /// patch yields the original text with the two record lines
        /// inserted, each ending in CRLF, and the result loads.
        #[test]
        #[serial_test::serial]
        fn set_provider_credential_keeps_crlf_line_endings() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let (head, record, tail) = oracle_record_fixture();
            let crlf = |text: &str| text.replace('\n', "\r\n");
            let file = crlf(&format!("{head}{record}\n{tail}"));
            assert!(!file.replace("\r\n", "").contains('\n'));
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("p.toml");
            std::fs::write(&path, &file).unwrap();
            let credential = KeyringEntryRef::default_rpc_credential("p", ProviderRole::Oracle);
            let placement = RpcCredentialPlacement::Path {};

            set_provider_credential_on_disk(
                "p",
                dir.path(),
                ProviderRole::Oracle,
                &credential,
                &placement,
            )
            .unwrap();
            let written = std::fs::read_to_string(&path).unwrap();
            let expected_text = crlf(&format!("{head}{record}{ORACLE_PATH_RECORD_LINES}\n{tail}"));
            assert_eq!(written, expected_text);
            let loaded = load_from_dir("p", dir.path(), None).unwrap();
            assert_eq!(
                loaded.providers.unwrap().credential(ProviderRole::Oracle),
                Some((&credential, &placement))
            );
        }

        /// A text uses CRLF throughout only when it holds a CRLF and every
        /// LF in it follows a CR.
        #[test]
        fn uses_crlf_throughout_requires_crlf_on_every_line() {
            assert!(uses_crlf_throughout("a\r\nb\r\n"));
            assert!(!uses_crlf_throughout("a\r\nb\n"));
            assert!(!uses_crlf_throughout("\na\r\n"));
            assert!(!uses_crlf_throughout("a\nb\n"));
            assert!(!uses_crlf_throughout(""));
        }

        /// A record written as an inline table gains the two keys inside
        /// that inline table, in the form the loader reads, and each
        /// placement kind is written in its serde form.
        #[test]
        #[serial_test::serial]
        fn set_provider_credential_patches_an_inline_record() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let base = endpoint_toml(
                "stellar:testnet",
                Endpoints {
                    rpc_url: Some("https://primary.example"),
                    secondary_rpc_url: None,
                    oracle_provider_url: None,
                },
            );
            let (head, tail) = base.split_at(base.find("[mcp_signer_default]").unwrap());
            let file = format!(
                "{head}[providers]\n\
                 primary = {{ operator = \"Primary operator\", host = \"primary.example\" }}\n\n\
                 {tail}"
            );
            for (placement, rendered) in [
                (
                    RpcCredentialPlacement::Header {
                        name: "X-API-Key".to_owned(),
                    },
                    "{ kind = \"header\", name = \"X-API-Key\" }",
                ),
                (
                    RpcCredentialPlacement::Query {
                        name: "apikey".to_owned(),
                    },
                    "{ kind = \"query\", name = \"apikey\" }",
                ),
                (RpcCredentialPlacement::Path {}, "{ kind = \"path\" }"),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("p.toml");
                std::fs::write(&path, &file).unwrap();
                let credential =
                    KeyringEntryRef::default_rpc_credential("p", ProviderRole::Primary);
                set_provider_credential_on_disk(
                    "p",
                    dir.path(),
                    ProviderRole::Primary,
                    &credential,
                    &placement,
                )
                .unwrap();
                let written = std::fs::read_to_string(&path).unwrap();
                let expected_text = format!(
                    "{head}[providers]\n\
                     primary = {{ operator = \"Primary operator\", host = \"primary.example\", \
                     credential = {{ service = \"stellar-agent-rpc-p\", account = \"primary\" }}, \
                     placement = {rendered} }}\n\n\
                     {tail}"
                );
                assert_eq!(written, expected_text, "{placement:?}");
                let loaded = load_from_dir("p", dir.path(), None).unwrap();
                assert_eq!(
                    loaded.providers.unwrap().credential(ProviderRole::Primary),
                    Some((&credential, &placement))
                );
            }
        }

        /// The write-side check runs the loader's credential rules against
        /// the loaded profile and the file's own wallet key references.
        #[test]
        #[serial_test::serial]
        fn write_check_applies_the_loader_rules() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let file = with_signer(
                &provider_file(
                    "stellar:testnet",
                    "http://primary.example/?apikey=1",
                    None,
                    None,
                    Some(serde_json::json!({"primary": {
                        "operator": "Primary operator",
                        "host": "primary.example"
                    }})),
                ),
                "acme-signer",
                "GABC",
            );
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("p.toml"), &file).unwrap();
            let profile = provider_load(
                &file,
                "mcp_signer_default",
                serde_json::json!({"service": "other-signer", "account": "x"}),
            )
            .unwrap();
            let check = |credential: &KeyringEntryRef, placement: &RpcCredentialPlacement| {
                match check_provider_credential_for_write_in_dir(
                    "p",
                    dir.path(),
                    &profile,
                    ProviderRole::Primary,
                    credential,
                    placement,
                ) {
                    Ok(()) => None,
                    Err(ProfileLoadError::InvalidProviderAttestation { source, .. }) => {
                        Some((source.field, source.reason))
                    }
                    Err(other) => panic!("{other:?}"),
                }
            };
            let header = RpcCredentialPlacement::Header {
                name: "X-Key".to_owned(),
            };
            let default = KeyringEntryRef::default_rpc_credential("p", ProviderRole::Primary);
            assert_eq!(
                check(&default, &header),
                Some((
                    "rpc_url",
                    ProviderAttestationRejection::InsecureCredentialEndpoint
                ))
            );
            assert_eq!(
                check(&KeyringEntryRef::new("acme-signer", "GABC"), &header),
                Some((
                    "providers.primary.credential",
                    ProviderAttestationRejection::ReservedCredentialEntry
                ))
            );
            assert_eq!(
                check(&KeyringEntryRef::new("other-signer", "x"), &header),
                Some((
                    "providers.primary.credential",
                    ProviderAttestationRejection::ReservedCredentialEntry
                ))
            );
            assert_eq!(
                check(&KeyringEntryRef::new(" svc", "a"), &header),
                Some((
                    "providers.primary.credential",
                    ProviderAttestationRejection::InvalidCredential
                ))
            );
            assert_eq!(
                check(
                    &default,
                    &RpcCredentialPlacement::Header {
                        name: "Host".to_owned()
                    }
                ),
                Some((
                    "providers.primary.placement.name",
                    ProviderAttestationRejection::InvalidHeaderName
                ))
            );
            assert_eq!(
                check_provider_credential_for_write_in_dir(
                    "p",
                    dir.path(),
                    &profile,
                    ProviderRole::Secondary,
                    &default,
                    &header,
                )
                .map_err(|error| error.to_string()),
                Err(
                    "profile 'p': profile field `providers.secondary` has no configured \
                     endpoint; set `secondary_rpc_url` or remove this provider table in the \
                     profile file"
                        .to_owned()
                )
            );
        }

        /// All three placements serialize as tables with a `kind` key and
        /// load back equal.
        #[test]
        #[serial_test::serial]
        fn provider_credentials_round_trip_through_toml() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let providers = Providers {
                primary: Some(
                    PrimaryProviderRecord::new("Primary RPC Ltd", "primary.example")
                        .with_credential(
                            KeyringEntryRef::new("stellar-agent-rpc-test-profile", "primary"),
                            RpcCredentialPlacement::Header {
                                name: "Authorization".to_owned(),
                            },
                        ),
                ),
                secondary: Some(
                    ProviderRecord::new("Secondary RPC Ltd", "secondary.example", true)
                        .with_credential(
                            KeyringEntryRef::new("stellar-agent-rpc-test-profile", "secondary"),
                            RpcCredentialPlacement::Query {
                                name: "apikey".to_owned(),
                            },
                        ),
                ),
                oracle: Some(
                    ProviderRecord::new("Oracle RPC Ltd", "oracle.example", true).with_credential(
                        KeyringEntryRef::new("acme-keys", "oracle"),
                        RpcCredentialPlacement::Path {},
                    ),
                ),
            };
            let serialized = toml::to_string(&serde_json::json!({"providers": providers})).unwrap();
            for line in ["kind = \"header\"", "kind = \"query\"", "kind = \"path\""] {
                assert!(serialized.contains(line), "{serialized}");
            }
            let file = provider_file(
                "stellar:mainnet",
                "https://primary.example",
                Some("https://secondary.example/v1"),
                Some("https://oracle.example/"),
                Some(serde_json::to_value(&providers).unwrap()),
            );
            assert_eq!(
                load_provider_file(&file).unwrap().providers,
                Some(providers)
            );
        }
    }

    #[test]
    fn stored_testnet_endpoints_default_primary() {
        let file = format!(
            "secondary_rpc_url = \"https://secondary.example/rpc\"\n{}",
            minimal_toml()
        );
        let (dir, name) = write_profile(&file);
        let endpoints = read_rpc_endpoints_on_disk(&name, dir.path()).unwrap();
        assert_eq!(endpoints.chain_id, super::super::caip2::Caip2::Testnet);
        assert_eq!(
            endpoints.rpc_url,
            endpoints.chain_id.default_rpc_url().unwrap()
        );
        assert_eq!(
            endpoints.secondary_rpc_url.as_deref(),
            Some("https://secondary.example/rpc")
        );
        std::fs::write(
            dir.path().join(format!("{name}.toml")),
            "version = 2\nchain_id = \"stellar:mainnet\"\n",
        )
        .unwrap();
        assert!(read_rpc_endpoints_on_disk(&name, dir.path()).is_err());
    }

    /// Runs `test_name` in an isolated child process with `marker` and `envs` set,
    /// returning `true` in the parent after asserting one passing test and `false`
    /// in the child so the test body executes there.
    fn run_env_test_in_child(
        test_name: &str,
        marker: &str,
        envs: &[(&str, &str)],
        extra_args: &[&str],
    ) -> bool {
        if std::env::var_os(marker).is_some() {
            return false;
        }
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", test_name])
            .args(extra_args)
            .env(marker, "1");
        for &(key, value) in envs {
            cmd.env(key, value);
        }
        let output = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("test result: ok. 1 passed;"), "{stdout}");
        true
    }

    #[test]
    #[serial_test::serial]
    fn stored_endpoints_ignore_environment_and_overlay() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        if run_env_test_in_child(
            "profile::loader::tests::stored_endpoints_ignore_environment_and_overlay",
            "STORED_ENDPOINTS_CHILD",
            &[
                ("STELLAR_AGENT_RPC_URL", "https://env-primary.example"),
                (
                    "STELLAR_AGENT_SECONDARY_RPC_URL",
                    "https://env-secondary.example",
                ),
            ],
            &[],
        ) {
            return;
        }
        let file = format!(
            "rpc_url = \"https://stored-primary.example\"\nsecondary_rpc_url = \"https://stored-secondary.example/path?key=fixture\"\n{}",
            minimal_toml()
        );
        let (dir, name) = write_profile(&file);
        let stored = read_rpc_endpoints_on_disk(&name, dir.path()).unwrap();
        let loaded = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(loaded.rpc_url, "https://env-primary.example");
        assert_eq!(
            loaded.secondary_rpc_url.as_deref(),
            Some("https://env-secondary.example")
        );
        assert_ne!(stored.rpc_url, loaded.rpc_url);
        assert_eq!(
            stored.secondary_rpc_url.as_deref(),
            Some("https://stored-secondary.example/path?key=fixture")
        );
        let overlay = HashMap::from([
            (
                "rpc_url",
                serde_json::json!("https://overlay-primary.example"),
            ),
            (
                "secondary_rpc_url",
                serde_json::json!("https://overlay-secondary.example"),
            ),
        ]);
        let merged = load_with_overlay_from_dir(&name, dir.path(), overlay, None).unwrap();
        assert_eq!(merged.rpc_url, "https://overlay-primary.example");
        assert_eq!(
            merged.secondary_rpc_url.as_deref(),
            Some("https://overlay-secondary.example")
        );
        let again = read_rpc_endpoints_on_disk(&name, dir.path()).unwrap();
        assert!(stored == again);
        let missing_secondary = format!(
            "rpc_url = \"https://stored-primary.example\"\n{}",
            minimal_toml()
        );
        let (missing_dir, missing_name) = write_profile(&missing_secondary);
        assert!(
            read_rpc_endpoints_on_disk(&missing_name, missing_dir.path())
                .unwrap()
                .secondary_rpc_url
                .is_none()
        );
        for field in ["rpc_url", "secondary_rpc_url"] {
            let valid_primary = if field == "secondary_rpc_url" {
                "rpc_url = \"https://primary.example\"\n"
            } else {
                ""
            };
            let malformed = format!(
                "version = 2\nchain_id = \"stellar:testnet\"\n{valid_primary}{field} = [\"https://secret.example\"]\n"
            );
            std::fs::write(dir.path().join(format!("{name}.toml")), malformed).unwrap();
            let error = read_rpc_endpoints_on_disk(&name, dir.path()).err().unwrap();
            assert!(!error.to_string().contains("secret.example"));
        }
    }

    #[test]
    #[serial_test::serial]
    fn load_without_overlays_ignores_env() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        if run_env_test_in_child(
            "profile::loader::tests::load_without_overlays_ignores_env",
            "OVERLAY_LOADER_CHILD",
            &[("STELLAR_AGENT_RPC_URL", "https://overlay.example.invalid")],
            &[],
        ) {
            return;
        }
        let (dir, name) = write_profile(minimal_toml());
        let stored = load_from_dir_without_overlays(&name, dir.path(), None).unwrap();
        let merged = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(merged.rpc_url, "https://overlay.example.invalid");
        assert_ne!(stored.rpc_url, merged.rpc_url);
    }

    #[test]
    #[serial_test::parallel]
    #[serial_test::serial]
    fn environment_signer_overlay_is_ephemeral() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        if run_env_test_in_child(
            "profile::loader::tests::environment_signer_overlay_is_ephemeral",
            "MESSAGE_OVERLAY_TEST_CHILD",
            &[(
                "STELLAR_AGENT_MCP_SIGNER_DEFAULT",
                r#"{account="overlay-account"}"#,
            )],
            &["--nocapture"],
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("message.toml"), minimal_toml()).unwrap();
        let plain = load_from_dir_without_overlays("message", dir.path(), None).unwrap();
        assert!(!plain.is_overlaid("mcp_signer_default"));
        let loaded = load_from_dir("message", dir.path(), None).unwrap();
        assert!(loaded.is_overlaid("mcp_signer_default"));
        assert_eq!(loaded.mcp_signer_default.account, "overlay-account");
        let encoded = toml::to_string(&loaded).unwrap();
        assert!(!encoded.contains("overlaid_fields"));
        let forged = format!(
            "overlaid_fields = [\"mcp_signer_default\"]\n{}",
            minimal_toml()
        );
        std::fs::write(dir.path().join("message.toml"), forged).unwrap();
        let loaded = load_from_dir_without_overlays("message", dir.path(), None).unwrap();
        assert!(!loaded.is_overlaid("mcp_signer_default"));
    }

    const MALFORMED_PROFILE: &str = "version = 2\nchain_id = \"stellar:testnet\"\n\nrpc_url = \"https://user:CREDMARKER7@rpc.example";

    #[test]
    fn an_invalid_profile_name_is_not_echoed() {
        let marker = seed_marker();
        let dir = tempfile::tempdir().unwrap();
        let err = load_from_dir(&format!("{marker}/"), dir.path(), None).unwrap_err();
        assert!(
            err.to_string()
                .contains("the profile name is not a valid profile name")
        );
        assert_no_marker(&err, &marker);
    }

    /// A save under a refused name states the rule with the load half's
    /// message and never the name.
    #[test]
    #[serial_test::serial]
    fn a_refused_save_name_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let marker = seed_marker();
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("s", "a", "n", "a").build();
        let err = save_to_dir(&format!("{marker}/x"), &profile, dir.path()).unwrap_err();
        assert!(
            matches!(err, ProfileSaveError::InvalidName { .. }),
            "{err:?}"
        );
        assert!(
            err.to_string()
                .starts_with("the profile name is not a valid profile name: "),
            "{err}"
        );
        assert_no_marker(&err, &marker);
    }

    /// An absent profile is reported without the requested name or the path
    /// that embeds it, before any conversion to a wallet error.
    #[test]
    fn an_absent_profile_names_neither_the_name_nor_the_path() {
        let marker = seed_marker();
        let dir = tempfile::tempdir().unwrap();
        let err = load_from_dir(&marker, dir.path(), None).unwrap_err();
        assert!(matches!(err, ProfileLoadError::NotFound), "{err:?}");
        assert_eq!(
            err.to_string(),
            "the requested profile was not found in the wallet configuration"
        );
        assert_no_marker(&err, &marker);
        assert_no_marker(&err, &dir.path().display().to_string());
    }

    /// The version and bound refusals state the supported version or the cap,
    /// never the profile name or the stored value.
    #[test]
    #[serial_test::serial]
    fn version_and_bound_refusals_name_no_profile_or_value() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let marker = seed_marker();
        let dir = tempfile::tempdir().unwrap();
        for (body, expected) in [
            (
                "version = 31337\n".to_owned(),
                "the profile file has an unsupported version; this wallet supports version 3",
            ),
            (
                minimal_toml_with_extra("smart_account_max_context_rule_scan_id = 31337"),
                "",
            ),
            (
                minimal_toml_with_extra("session_rule_max_horizon_ledgers = 31337"),
                "",
            ),
        ] {
            std::fs::write(dir.path().join(format!("{marker}.toml")), &body).unwrap();
            let err = load_from_dir(&marker, dir.path(), None).unwrap_err();
            assert!(
                matches!(
                    err,
                    ProfileLoadError::VersionUnsupported { .. }
                        | ProfileLoadError::InvalidScanIdBound { .. }
                        | ProfileLoadError::InvalidHorizonBound { .. }
                ),
                "{err:?}"
            );
            if !expected.is_empty() {
                assert_eq!(err.to_string(), expected);
            }
            assert_no_marker(&err, &marker);
            assert_no_marker(&err, "31337");
        }
    }

    #[test]
    fn a_syntax_error_reports_line_and_column_only() {
        let (dir, name) = write_profile(MALFORMED_PROFILE);
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();
        assert_no_marker(&err, "CREDMARKER7");
        assert!(err.to_string().contains("line 4, column"));
        assert!(std::error::Error::source(&err).is_none());
    }

    #[test]
    fn a_type_error_names_the_key_not_the_value() {
        let (dir, name) = write_profile(&format!(
            "{}\n[wallet]\nunlock_ttl_seconds = \"CREDMARKER7\"\n",
            minimal_toml()
        ));
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();
        assert_no_marker(&err, "CREDMARKER7");
        assert!(
            err.to_string()
                .contains("a value has the wrong type at `wallet.unlock_ttl_seconds`"),
            "{err}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn an_unknown_field_names_only_its_parent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, name) = write_profile(&format!(
            "{}\n[providers.oracle]\nCREDMARKER7 = 1\n",
            minimal_toml()
        ));
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();
        assert_no_marker(&err, "CREDMARKER7");
        assert!(err.to_string().contains("providers.oracle"));
        #[derive(serde::Deserialize, Debug)]
        struct ProviderDocument {
            #[serde(rename = "providers")]
            _providers: std::collections::BTreeMap<String, super::super::schema::ProviderRecord>,
        }
        let raw = Figment::new()
            .merge(Toml::string("[providers.oracle]\nCREDMARKER7 = 1\n"))
            .extract::<ProviderDocument>()
            .unwrap_err();
        let err = extraction_error(raw);
        assert_no_marker(&err, "CREDMARKER7");
        assert!(
            err.to_string()
                .contains("an unknown field at `providers.oracle`"),
            "{err}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn the_direct_readers_report_position_only() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let dir = default_profile_dir().unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("position.toml"), MALFORMED_PROFILE).unwrap();
        let err = read_signer_ref_on_disk("position", &dir).unwrap_err();
        assert_no_marker(&err, "CREDMARKER7");
        assert!(err.to_string().contains("line 4, column"));
        let key = super::super::schema::KeyringEntryRef {
            service: "test".into(),
            account: "test".into(),
        };
        let err = set_pool_initialization("position", &key, None).unwrap_err();
        assert_no_marker(&err, "CREDMARKER7");
        assert!(err.to_string().contains("line 4, column"));
    }

    #[test]
    fn extraction_classes_and_keys_contain_no_values() {
        use figment::error::Kind;
        let cases = [
            (
                Kind::MissingField("version".into()),
                "a required field is missing",
                Some("wallet.<key>.limit.version"),
            ),
            (
                Kind::InvalidValue(
                    figment::error::Actual::Str("CREDMARKER7".into()),
                    "expected".into(),
                ),
                "a value is out of range",
                Some("wallet.<key>.limit"),
            ),
            (
                Kind::InvalidLength(7, "CREDMARKER7".into()),
                "a value has the wrong length",
                Some("wallet.<key>.limit"),
            ),
            (
                Kind::UnknownVariant("CREDMARKER7".into(), &[]),
                "the profile document does not match the schema",
                None,
            ),
            (
                Kind::Message("CREDMARKER7".into()),
                "the profile document does not match the schema",
                None,
            ),
        ];
        for (kind, expected_class, expected_key) in cases {
            let err =
                extraction_error(figment::Error::from(kind).with_path("wallet.CREDMARKER7.limit"));
            assert_no_marker(&err, "CREDMARKER7");
            let ProfileLoadError::Extraction { class, key, count } = err else {
                panic!("expected extraction error")
            };
            assert_eq!(class, expected_class);
            assert_eq!(key.as_deref(), expected_key);
            assert_eq!(count, 1);
        }
        let single = extraction_error(figment::Error::from("CREDMARKER7"));
        assert_no_marker(&single, "CREDMARKER7");
    }

    /// A key segment is shown only when it has the form of a schema key: one
    /// to 64 bytes, a lowercase ASCII letter first, then lowercase letters,
    /// digits or underscores. Every other segment is shown as `<key>`.
    #[test]
    fn extraction_key_segments_follow_the_schema_key_grammar() {
        use figment::error::Kind;
        assert_eq!(MAX_SCHEMA_KEY_SEGMENT_BYTES, 64);
        let at_64 = format!("a{}", "b".repeat(MAX_SCHEMA_KEY_SEGMENT_BYTES - 1));
        let at_65 = format!("a{}", "b".repeat(MAX_SCHEMA_KEY_SEGMENT_BYTES));
        let cases: [(&str, &str); 10] = [
            ("wallet..limit", "wallet.<key>.limit"),
            ("wallet.9lives.limit", "wallet.<key>.limit"),
            ("wallet._lead.limit", "wallet.<key>.limit"),
            ("wallet.a-b.limit", "wallet.<key>.limit"),
            ("wallet.a b.limit", "wallet.<key>.limit"),
            ("wallet.Upper.limit", "wallet.<key>.limit"),
            ("wallet.caf\u{e9}.limit", "wallet.<key>.limit"),
            ("wallet.a1_b2.limit", "wallet.a1_b2.limit"),
            (
                &format!("wallet.{at_64}.limit"),
                &format!("wallet.{at_64}.limit"),
            ),
            (&format!("wallet.{at_65}.limit"), "wallet.<key>.limit"),
        ];
        for (path, expected) in cases {
            let mut raw = figment::Error::from(Kind::InvalidLength(1, "x".into()));
            raw.path = path.split('.').map(str::to_owned).collect();
            let err = extraction_error(raw);
            let ProfileLoadError::Extraction { key, .. } = &err else {
                panic!("expected extraction error, got {err:?}")
            };
            assert_eq!(key.as_deref(), Some(expected), "{path:?}");
        }
    }

    /// An empty profile file is reported by its first missing field.
    #[test]
    fn an_empty_profile_file_names_the_missing_version() {
        let (dir, name) = write_profile("");
        let err = load_from_dir(&name, dir.path(), None).unwrap_err();
        assert!(
            matches!(
                &err,
                ProfileLoadError::Extraction { class, key, .. }
                    if *class == "a required field is missing" && key.as_deref() == Some("version")
            ),
            "{err:?}"
        );
    }

    #[test]
    fn extraction_reports_the_first_class_and_total_count() {
        let first = figment::Error::from(figment::error::Kind::MissingField("version".into()));
        let err = extraction_error(figment::Error::from("CREDMARKER7").chain(first));
        assert_eq!(
            err.to_string(),
            "the profile document is not valid: a required field is missing at `version` (and 1 more)"
        );
        assert_no_marker(&err, "CREDMARKER7");
    }

    // ── One answer to "is there a profile file" ──────────────────────────────

    /// Asserts that every reader refuses the profile `default` in `dir` as
    /// unreadable, and that none takes it for an absent file.
    fn assert_default_is_unreadable(dir: &Path) {
        let migrated = crate::profile::migrate::migrate("default", dir).unwrap_err();
        let crate::profile::migrate::MigrateError::Load { source } = migrated else {
            panic!("expected a load refusal, got {migrated:?}");
        };
        for (reader, error) in [
            (
                "fallback",
                load_default_or_testnet_fallback_from_dir(dir).unwrap_err(),
            ),
            (
                "protections",
                read_protections_on_disk("default", dir).unwrap_err(),
            ),
            ("migrate", *source),
        ] {
            assert!(
                matches!(
                    error,
                    ProfileLoadError::Extraction {
                        class: "the profile file cannot be read",
                        ..
                    }
                ),
                "{reader}: {error:?}"
            );
        }
        assert!(matches!(
            read_rpc_endpoints_on_disk("default", dir),
            Err(ProfileLoadError::EnablementViewUnreadable { .. }
                | ProfileLoadError::Extraction { .. })
        ));
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .audit_log_path(dir.join("audit.log"))
            .build();
        assert!(matches!(
            check_new_or_equal_in_dir("default", &profile, dir),
            Err(ProfileSaveError::AlreadyExists { .. })
        ));
    }

    #[test]
    fn a_directory_at_the_profile_path_is_no_absent_profile() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("default.toml")).unwrap();
        assert_default_is_unreadable(dir.path());
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_dangling_link_is_no_absent_profile_and_a_working_link_loads() {
        use std::os::unix::fs::symlink;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("file.toml");
        let profiles = root.path().join("profiles");
        std::fs::create_dir(&profiles).unwrap();
        symlink(&file, profiles.join("default.toml")).unwrap();
        assert_default_is_unreadable(&profiles);

        std::fs::write(&file, minimal_toml()).unwrap();
        let (_, origin) = load_default_or_testnet_fallback_from_dir(&profiles).unwrap();
        assert_eq!(origin, ProfileOrigin::Persisted);

        let linked = root.path().join("linked");
        symlink(root.path().join("gone"), &linked).unwrap();
        assert_default_is_unreadable(&linked);
        assert!(matches!(
            list_profiles_in_dir(&linked),
            Err(ProfileLoadError::ProfilesDirUnreadable { .. })
        ));
        std::fs::create_dir(root.path().join("gone")).unwrap();
        assert!(list_profiles_in_dir(&linked).unwrap().is_empty());
    }

    // ── Writing, locking and editing ─────────────────────────────────────────

    const PINNED_ADDRESS: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

    /// A profile that every editor accepts, with comments before, inside and
    /// after its tables, and an order that no serializer produces.
    fn editable_toml() -> String {
        format!(
            "# head\n{}\n# before the record\n[providers.primary] # record\nhost = \"soroban-testnet.stellar.org\"\noperator = \"primary\"\n\n# end of file\n",
            unpinned_toml().replacen("account = \"default\"", "account = \"default\" # signer", 1)
        )
    }

    fn pending_pool(completion_ledger: Option<u32>) -> crate::profile::schema::PoolInitialization {
        crate::profile::schema::PoolInitialization {
            id: "init".to_owned(),
            network_passphrase: "Test SDF Network ; September 2015".to_owned(),
            funder: PINNED_ADDRESS.to_owned(),
            channels: pool_state_fixture().1.channels,
            seed_ready: true,
            attempt: 0,
            submission: None,
            completion_ledger,
        }
    }

    type Edit = fn(&str, &Path) -> Result<(), ProfileSaveError>;

    /// Every function that edits a stored profile. The pool checkpoint setter
    /// takes no directory, so a test passes the default one.
    const EDITS: [(&str, Edit); 5] = [
        ("pin", |name, dir| {
            pin_signer_account_on_disk(name, dir, PINNED_ADDRESS).map(drop)
        }),
        ("pool state", |name, dir| {
            let (master, config) = pool_state_fixture();
            set_pool_state_on_disk(name, dir, &master, &config).map(drop)
        }),
        ("pool checkpoint", |name, _| {
            set_pool_initialization(name, &pool_state_fixture().0, Some(&pending_pool(None)))
                .map(drop)
        }),
        ("credential", |name, dir| {
            set_provider_credential_on_disk(
                name,
                dir,
                ProviderRole::Primary,
                &KeyringEntryRef::new("provider", "key"),
                &RpcCredentialPlacement::Header {
                    name: "X-API-Key".to_owned(),
                },
            )
            .map(drop)
        }),
        ("fragment", |name, dir| {
            match apply_fragment_on_disk(name, dir, REMOTE_APPROVAL_FRAGMENT, None) {
                Ok(_) => Ok(()),
                Err(ProfileFragmentError::Busy) => Err(ProfileSaveError::Busy),
                Err(ProfileFragmentError::Load(error)) => Err(error.into()),
                Err(ProfileFragmentError::Save(error)) => Err(error),
                Err(error) => panic!("{error}"),
            }
        }),
    ];

    /// Creates the default profile directory with the profile `edited`.
    fn write_editable(text: &str) -> (PathBuf, PathBuf) {
        let dir = default_profile_dir().unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("edited.toml");
        std::fs::write(&path, text).unwrap();
        (dir, path)
    }

    #[test]
    #[serial_test::serial]
    fn every_edit_keeps_comments_order_and_line_endings() {
        for (what, edit) in EDITS {
            for crlf in [false, true] {
                let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
                let raw = editable_toml();
                let raw = if crlf { raw.replace('\n', "\r\n") } else { raw };
                let (dir, path) = write_editable(&raw);
                edit("edited", &dir).unwrap();

                let written = std::fs::read_to_string(&path).unwrap();
                assert_ne!(written, raw, "{what}");
                assert_eq!(uses_crlf_throughout(&written), crlf, "{what}");
                let mut after = written.lines();
                for line in raw.lines().filter(|line| !line.is_empty()) {
                    let kept = if what == "pin" {
                        line.replace(
                            "\"default\" # signer",
                            &format!("\"{PINNED_ADDRESS}\" # signer"),
                        )
                    } else {
                        line.to_owned()
                    };
                    assert!(
                        after.any(|stored| stored == kept),
                        "{what}: `{kept}` is missing or out of order in:\n{written}"
                    );
                }
                load_from_dir("edited", &dir, None).unwrap();
            }
        }
    }

    /// Every edit changes an inline table in its place, or replaces it by a
    /// table and keeps the comment before it.
    #[test]
    #[serial_test::serial]
    fn every_edit_accepts_inline_tables_and_keeps_the_comments_before_them() {
        let signer = "mcp_signer_default = { service = \"stellar-agent-signer\", account = \"default\" } # signer";
        let record = "{ host = \"soroban-testnet.stellar.org\", operator = \"primary\"";
        let config = toml::Value::try_from(pool_state_fixture().1).unwrap();
        let raw = format!(
            "# signer line\n{signer}\n# providers line\nproviders = {{ primary = {record} }} }}\n\
             # pool line\npool_config = {config}\n\
             # remote line\nremote_approval = {{ bind = \"127.0.0.1:8443\", rp_id = \"approve.example.invalid\", cert_path = \"cert.pem\", key_path = \"key.pem\" }}\n{}",
            unpinned_toml().replacen(
                "[mcp_signer_default]\nservice = \"stellar-agent-signer\"\naccount = \"default\"\n",
                "",
                1,
            )
        );
        let provider_fragment: Edit = |name, dir| {
            let fragment = "[providers.primary]\nhost = \"soroban-testnet.stellar.org\"\noperator = \"primary\"\n";
            apply_fragment_on_disk(name, dir, fragment, None).unwrap();
            Ok(())
        };
        for (what, edit) in EDITS
            .into_iter()
            .chain([("provider fragment", provider_fragment)])
        {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let (dir, path) = write_editable(&raw);
            edit("edited", &dir).unwrap_or_else(|error| panic!("{what}: {error:?}"));
            let written = std::fs::read_to_string(&path).unwrap();
            for comment in raw.lines().filter(|line| line.starts_with('#')) {
                assert_eq!(written.matches(comment).count(), 1, "{what}:\n{written}");
            }
            let changed = match what {
                "pin" => signer.replace("\"default\"", &format!("\"{PINNED_ADDRESS}\"")),
                "credential" => format!(
                    "providers = {{ primary = {record}, credential = {{ service = \"provider\", account = \"key\" }}, \
                     placement = {{ kind = \"header\", name = \"X-API-Key\" }} }} }}"
                ),
                "provider fragment" => "# providers line\n[providers.primary]".to_owned(),
                "pool state" => "# pool line\n[pool_config]".to_owned(),
                _ => signer.to_owned(),
            };
            assert!(written.contains(&changed), "{what}:\n{written}");
            load_from_dir("edited", &dir, None).unwrap();
        }

        // The other way: an inline table replaces a table.
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (dir, path) = write_editable(&format!(
            "{}\n# remote line\n{REMOTE_APPROVAL_FRAGMENT}",
            editable_toml()
        ));
        let inline = raw
            .lines()
            .find(|line| line.starts_with("remote_approval"))
            .unwrap();
        apply_fragment_on_disk("edited", &dir, inline, None).unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains(&format!("# remote line\n{inline}")),
            "{written}"
        );
    }

    /// `[providers.primary]` alone stands in the file, so `[providers]` has no
    /// header that carries the comment.
    #[test]
    #[serial_test::serial]
    fn a_comment_before_a_table_without_its_own_header_stays() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fields = "host = \"soroban-testnet.stellar.org\"\noperator = \"other\"\n";
        let own = format!("# own\n[providers.primary]\n{fields}");
        for (fragment, after_comment) in [
            (
                format!("[providers.primary]\n{fields}"),
                "[providers.primary]\n",
            ),
            (
                format!("[providers]\n[providers.primary]\n{fields}"),
                "[providers]\n",
            ),
            (
                "providers = { primary = { host = \"soroban-testnet.stellar.org\", operator = \"other\" } }".to_owned(),
                "providers = {",
            ),
        ] {
            let (dir, path) = write_editable(&editable_toml());
            // The second run finds what the first one wrote.
            for _ in 0..2 {
                apply_fragment_on_disk("edited", &dir, &fragment, None).unwrap();
                let written = std::fs::read_to_string(&path).unwrap();
                assert!(
                    written.contains(&format!("# before the record\n{after_comment}")),
                    "{written}"
                );
                assert_eq!(written.matches("# before the record").count(), 1, "{written}");
            }
        }

        let (dir, path) = write_editable(&editable_toml());
        for _ in 0..2 {
            apply_fragment_on_disk("edited", &dir, &own, None).unwrap();
            let written = std::fs::read_to_string(&path).unwrap();
            assert_eq!(written.matches("# own").count(), 1, "{written}");
            assert!(!written.contains("# before the record"), "{written}");
        }
    }

    #[test]
    #[serial_test::serial]
    fn pool_tables_follow_their_key_and_keep_the_comments_around_them() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (dir, path) = write_editable(&editable_toml());
        let (master, config) = pool_state_fixture();
        let read = || std::fs::read_to_string(&path).unwrap();

        set_pool_initialization("edited", &master, Some(&pending_pool(None))).unwrap();
        assert!(!read().contains("[pool_config]"));
        set_pool_initialization("edited", &master, Some(&pending_pool(Some(7)))).unwrap();
        set_pool_state_on_disk("edited", &dir, &master, &config).unwrap();
        let both = read();
        assert!(both.contains("[pool_initialization]"));
        let header = both.find("[pool_config]").unwrap();
        let channels = both.find("[[pool_config.channels]]").unwrap();
        assert!(header < channels, "{both}");
        assert_eq!(
            load_from_dir("edited", &dir, None).unwrap().pool_config,
            Some(config.clone())
        );

        // A comment before the table stays when the table is replaced.
        std::fs::write(
            &path,
            both.replace("[pool_config]", "# pool\n[pool_config]"),
        )
        .unwrap();
        set_pool_state_on_disk("edited", &dir, &master, &config).unwrap();
        set_pool_initialization("edited", &master, None).unwrap();
        let finished = read();
        assert!(!finished.contains("pool_initialization"), "{finished}");
        assert!(finished.contains("# pool\n[pool_config]"), "{finished}");
        assert_eq!(finished.matches("# end of file").count(), 1, "{finished}");

        // A pending creation removes the finished pool.
        set_pool_initialization("edited", &master, Some(&pending_pool(None))).unwrap();
        assert!(!read().contains("pool_config"));
    }

    /// The second edit starts between the read and the write of the first.
    #[test]
    #[serial_test::serial]
    fn two_edits_at_once_both_survive() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (dir, _) = write_editable(&editable_toml());
        let (master, config) = pool_state_fixture();
        let second = || set_pool_state_on_disk("edited", &dir, &master, &config);
        edit_profile_on_disk("edited", &dir, None, |doc| {
            std::thread::scope(|scope| {
                let result = scope.spawn(second).join().unwrap();
                assert!(matches!(result, Err(ProfileSaveError::Busy)), "{result:?}");
            });
            doc["future_key"] = toml_edit::value("first");
            Ok(())
        })
        .unwrap();
        second().unwrap();

        let written = std::fs::read_to_string(dir.join("edited.toml")).unwrap();
        assert!(written.contains("future_key = \"first\""), "{written}");
        assert_eq!(
            load_from_dir("edited", &dir, None).unwrap().pool_config,
            Some(config)
        );
    }

    #[test]
    #[serial_test::serial]
    fn a_held_profile_lock_refuses_every_writer_and_changes_nothing() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (dir, path) = write_editable(&editable_toml());
        let profile = load_from_dir("edited", &dir, None).unwrap();
        let before = std::fs::read(&path).unwrap();
        let _held = lock_profile_for_deletion("edited", &dir).unwrap();
        for (what, edit) in EDITS {
            let error = edit("edited", &dir).unwrap_err();
            assert!(matches!(error, ProfileSaveError::Busy), "{what}: {error:?}");
            assert_eq!(
                error.to_validation_error().unwrap().code(),
                "profile.busy",
                "{what}"
            );
        }
        for (what, result) in [
            ("save", save_to_dir("edited", &profile, &dir)),
            ("new", save_new_to_dir("edited", &profile, &dir)),
            ("equal", save_new_or_equal_to_dir("edited", &profile, &dir)),
        ] {
            assert!(
                matches!(result, Err(ProfileSaveError::Busy)),
                "{what}: {result:?}"
            );
        }
        let migrated = crate::profile::migrate::migrate("edited", &dir).unwrap_err();
        assert!(
            matches!(
                migrated,
                crate::profile::migrate::MigrateError::Save {
                    source: ProfileSaveError::Busy
                }
            ),
            "{migrated:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_only_profile_and_lock(&dir, "edited");
    }

    /// A lock file that a deletion removed is no lock for the writers after it.
    /// Windows removes no lock file that is open.
    #[cfg(unix)]
    #[test]
    fn a_lock_counts_only_while_its_path_names_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = profile_lock_path(dir.path(), "p");
        let first = lock_profile_for_deletion("p", dir.path()).unwrap();
        check_lock_is_current(&first, &path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            check_lock_is_current(&first, &path),
            Err(ProfileSaveError::Busy)
        ));
        let second = lock_profile_for_deletion("p", dir.path()).unwrap();
        check_lock_is_current(&second, &path).unwrap();
        assert!(matches!(
            check_lock_is_current(&first, &path),
            Err(ProfileSaveError::Busy)
        ));
    }

    /// The handle has the access and the share mode of a removal in progress.
    #[cfg(windows)]
    #[test]
    fn a_lock_file_that_another_process_removes_is_busy() {
        use std::os::windows::fs::OpenOptionsExt as _;
        const DELETE: u32 = 0x0001_0000;
        let dir = tempfile::tempdir().unwrap();
        drop(try_lock_profile("p", dir.path()).unwrap());
        let removal = std::fs::OpenOptions::new()
            .access_mode(DELETE)
            .open(profile_lock_path(dir.path(), "p"))
            .unwrap();
        let result = try_lock_profile("p", dir.path());
        assert!(matches!(result, Err(ProfileSaveError::Busy)), "{result:?}");
        drop(removal);
        drop(try_lock_profile("p", dir.path()).unwrap());
    }

    /// The deletion ends between the first and the second attempt of an edit.
    #[test]
    fn an_edit_that_waited_for_a_deletion_leaves_no_lock_file() {
        let (dir, name) = write_profile(minimal_toml());
        let lock = profile_lock_path(dir.path(), &name);
        let held =
            std::cell::Cell::new(Some(lock_profile_for_deletion(&name, dir.path()).unwrap()));
        let first = std::cell::Cell::new(true);
        let result = lock_profile(&name, dir.path(), || {
            if !first.replace(false)
                && let Some(held) = held.take()
            {
                std::fs::remove_file(dir.path().join(format!("{name}.toml"))).unwrap();
                drop(held);
                std::fs::remove_file(&lock).unwrap();
            }
            stored_profile_path(&name, dir.path())
        });
        assert!(
            matches!(
                result,
                Err(ProfileSaveError::Load(ProfileLoadError::NotFound))
            ),
            "{result:?}"
        );
        assert!(!lock.exists());
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_link_at_the_lock_path_is_refused_and_its_target_is_left_alone() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (dir, path) = write_editable(&editable_toml());
        let before = std::fs::read(&path).unwrap();
        let lock = profile_lock_path(&dir, "edited");
        let target = sandbox.path().join("target");
        std::os::unix::fs::symlink(&target, &lock).unwrap();
        for exists in [false, true] {
            if exists {
                std::fs::write(&target, "target").unwrap();
            }
            for (what, edit) in EDITS {
                let error = edit("edited", &dir).unwrap_err();
                assert!(
                    matches!(error, ProfileSaveError::LockUnusable { .. })
                        && error.to_string().contains(".profile.lock"),
                    "{what}: {error:?}"
                );
            }
            let error =
                apply_fragment_on_disk("edited", &dir, REMOTE_APPROVAL_FRAGMENT, None).unwrap_err();
            let source = std::error::Error::source(&error)
                .and_then(|source| source.downcast_ref::<ProfileSaveError>());
            assert!(
                matches!(source, Some(ProfileSaveError::LockUnusable { .. })),
                "{error:?}"
            );
            assert_eq!(target.exists(), exists);
        }
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "target");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    #[serial_test::serial]
    fn a_pin_refuses_another_pinned_address_and_accepts_its_own() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (dir, path) = write_editable(&editable_toml());
        for _ in 0..2 {
            pin_signer_account_on_disk("edited", &dir, PINNED_ADDRESS).unwrap();
        }
        let pinned = std::fs::read(&path).unwrap();
        let other = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        let error = pin_signer_account_on_disk("edited", &dir, &other).unwrap_err();
        assert!(
            matches!(error, ProfileSaveError::SignerAlreadyPinned),
            "{error:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), pinned);
    }

    #[test]
    #[serial_test::serial]
    fn every_save_reports_a_failed_flush() {
        use crate::audit_log::outbox::test_seam::{SyncStep, arm_sync_failure};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let dir = default_profile_dir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("edited")
            .audit_log_path(sandbox.path().join("audit.log"))
            .build();
        type Save = fn(&str, &Profile, &Path) -> Result<PathBuf, ProfileSaveError>;
        // The last row finds the equal file that the row before it wrote.
        let saves: [(&str, Save); 4] = [
            ("new", save_new_to_dir),
            ("replace", save_to_dir),
            ("new or equal", save_new_or_equal_to_dir),
            ("equal", save_new_or_equal_to_dir),
        ];
        let path = dir.join("edited.toml");
        for step in [SyncStep::File, SyncStep::Directory] {
            for (what, save) in saves {
                if what.starts_with("new") && path.exists() {
                    std::fs::remove_file(&path).unwrap();
                }
                arm_sync_failure(&path, step);
                let result = save("edited", &profile, &dir);
                assert!(
                    matches!(result, Err(ProfileSaveError::Io(_))),
                    "{what}, {step:?}: {result:?}"
                );
                save("edited", &profile, &dir).map_or_else(
                    |error| assert!(matches!(error, ProfileSaveError::AlreadyExists { .. })),
                    drop,
                );
                assert_only_profile_and_lock(&dir, "edited");
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn a_fragment_refusal_names_the_profile_file() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let raw = editable_toml().replace("[policy]\nengine = \"v1\"\n", "");
        let (dir, path) = write_editable(&raw);
        let error =
            apply_fragment_on_disk("edited", &dir, REMOTE_APPROVAL_FRAGMENT, None).unwrap_err();
        assert!(
            matches!(
                &error,
                ProfileFragmentError::Load(ProfileLoadError::MissingPolicySection { path: named })
                    if *named == path
            ),
            "{error:?}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
    }

    #[test]
    #[serial_test::serial]
    fn an_overlay_is_read_once_so_the_checked_value_is_the_merged_one() {
        /// Answers each read with another value.
        struct Changing(std::cell::Cell<u32>);
        impl Provider for Changing {
            fn metadata(&self) -> figment::Metadata {
                figment::Metadata::named("changing")
            }
            fn data(
                &self,
            ) -> Result<figment::value::Map<figment::Profile, figment::value::Dict>, figment::Error>
            {
                self.0.set(self.0.get() + 1);
                Serialized::default("submit_timeout_seconds", self.0.get()).data()
            }
        }
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (dir, name) = write_profile(minimal_toml());
        let loaded = load_from_path_with_overlays(
            &name,
            &dir.path().join(format!("{name}.toml")),
            Changing(std::cell::Cell::new(0)),
            None,
        )
        .unwrap();
        assert_eq!(loaded.submit_timeout_seconds, Some(1));
    }

    // ── Listing and names ────────────────────────────────────────────────────

    #[test]
    fn an_unreadable_directory_or_entry_gives_no_short_list() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("profiles");
        std::fs::write(&file, "no directory").unwrap();
        let error = list_profiles_in_dir(&file).unwrap_err();
        assert!(
            matches!(error, ProfileLoadError::ProfilesDirUnreadable { .. }),
            "{error:?}"
        );
        assert!(
            error
                .to_string()
                .starts_with("the profiles directory cannot be read: ")
        );
        let entries = [
            Ok(PathBuf::from("a.toml")),
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        ];
        assert_eq!(
            profile_names(entries.into_iter(), "toml")
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn the_enablement_view_refuses_an_oracle_url_that_is_no_string() {
        let (dir, name) = write_profile(&minimal_toml_with_extra("oracle_provider_url = 7"));
        let error = read_enablement_view_on_disk(&name, dir.path()).unwrap_err();
        assert!(error.to_string().contains("oracle_provider_url"), "{error}");
    }

    #[test]
    fn a_new_name_whose_state_files_are_taken_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .audit_log_path(dir.path().join("audit.log"))
            .build();
        save_new_to_dir("a.b", &profile, dir.path()).unwrap();
        for result in [
            check_state_name_in_dir("a_b", dir.path()),
            save_new_to_dir("a_b", &profile, dir.path()).map(drop),
            save_new_or_equal_to_dir("a_b", &profile, dir.path()).map(drop),
        ] {
            assert!(
                matches!(&result, Err(ProfileSaveError::StateNameTaken { other }) if other == "a.b"),
                "{result:?}"
            );
        }
        assert!(!dir.path().join("a_b.toml").exists());

        // An interrupted deletion keeps the state files until it is finished.
        std::fs::rename(
            dir.path().join("a.b.toml"),
            dir.path().join("a.b.delete.json"),
        )
        .unwrap();
        for result in [
            check_state_name_in_dir("a_b", dir.path()),
            save_new_to_dir("a_b", &profile, dir.path()).map(drop),
        ] {
            assert!(
                matches!(
                    &result,
                    Err(ProfileSaveError::DeletionPending(ProfileLoadError::DeletionPending { record }))
                        if record == "a.b.delete.json"
                ),
                "{result:?}"
            );
        }
        assert!(!dir.path().join("a_b.toml").exists());

        // A pair that is already there stays usable, and its rerun continues.
        save_to_dir("a_b", &profile, dir.path()).unwrap();
        check_state_name_in_dir("a_b", dir.path()).unwrap();
        save_new_or_equal_to_dir("a_b", &profile, dir.path()).unwrap();
    }

    #[test]
    fn of_two_creations_with_one_state_name_one_wins() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .audit_log_path(dir.path().join("audit.log"))
            .build();
        let start = std::sync::Barrier::new(2);
        let create = |name: &'static str| {
            start.wait();
            loop {
                match save_new_to_dir(name, &profile, dir.path()) {
                    Err(ProfileSaveError::Busy) => {}
                    result => break result,
                }
            }
        };
        let results = std::thread::scope(|scope| {
            let other = scope.spawn(|| create("a_b"));
            [create("a.b"), other.join().unwrap()]
        });
        assert_eq!(
            results.iter().filter(|result| result.is_ok()).count(),
            1,
            "{results:?}"
        );
        assert!(
            results
                .iter()
                .any(|result| matches!(result, Err(ProfileSaveError::StateNameTaken { .. }))),
            "{results:?}"
        );
    }
}
