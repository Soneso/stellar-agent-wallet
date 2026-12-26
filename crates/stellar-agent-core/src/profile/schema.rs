//! Profile configuration schema (versions 2 and 3).
//!
//! The [`Profile`] struct is the single source of truth for per-profile
//! configuration. It is loaded by [`super::loader`], migrated by
//! [`super::migrate`], and consumed by the MCP server, CLI commands, and the
//! policy engine.
//!
//! # Schema versioning
//!
//! Every profile TOML carries a top-level `version` field. The loader
//! dispatches on this field so binaries that know only older versions fail
//! fast with `ProfileLoadError::VersionUnsupported` rather than silently
//! using defaults.
//!
//! Supported versions:
//! - `1`: baseline schema (must be migrated with `profile migrate`).
//! - `2`: standard testnet profiles and mainnet profiles. Adds
//!   `audit_log_hash_chain_key_id`, `policy_owner_key_id`,
//!   `attestation_key_id`, `counterparty_cache_key_id`, `oracle_provider_url`,
//!   `policy.engine`, `classic_fee_per_op_stroops`, and
//!   `classic_max_fee_per_op_stroops`.
//! - `3`: protected testnet profiles (`protections = "mainnet-equivalent"`).
//!   A wallet binary that knows only version `2` refuses a version `3` file.
//!
//! # Secret-material discipline
//!
//! The profile TOML **never** holds secret material.  The nonce key, signer
//! seed, and all HMAC keys live in the platform keyring (macOS Keychain /
//! Linux Secret Service / Windows Credential Manager).
//! [`KeyringEntryRef`] is an opaque reference (`service` + `account`) used to
//! look up those entries.  The lookup itself happens in
//! `stellar-agent-network::keyring`.

use crate::cross_check::CrossCheckThresholds;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use url::Url;

use super::caip2::Caip2;
use super::name::{OWNER_KEY_SERVICE_PREFIX, windows_reserved_device_refusal};
use super::protections::{ProtectionRequirements, ProtectionSetting, STANDARD_SCHEMA_VERSION};

// ─────────────────────────────────────────────────────────────────────────────
// MINIMUM_FLOOR
// ─────────────────────────────────────────────────────────────────────────────

/// Native profile-threshold floor and unsigned protected fallback, in stroops.
///
/// Represents 1 000 XLM × 10 000 000 stroops/XLM = 10 000 000 000 stroops.
///
/// The profile accessor returns `max(profile.cross_check_threshold_stroops, MINIMUM_FLOOR)`.
/// Witness selection also applies signed thresholds and effective protections.
/// A protected native threshold cannot exceed its signed value, or this fallback
/// when no signed value exists. A signed value below this floor still governs.
///
/// # Security note
///
/// Amount equality with the composed threshold requires an independent witness.
/// Memo checks and unvalued operations also require one.
/// The constant is `10_000_000_000` (10^10 stroops = 1 000 XLM).
pub const MINIMUM_FLOOR: u64 = 10_000_000_000; // 1 000 XLM in stroops

/// The submit timeout, in seconds, of a profile whose
/// [`Profile::submit_timeout_seconds`] is unset.
///
/// Every surface that reads the profile field resolves it through
/// [`Profile::submit_timeout`], so an unset field means the same budget on
/// each of them.
pub const DEFAULT_SUBMIT_TIMEOUT_SECS: u64 = 60;

// The cross-check floor is 1,000 XLM in stroops.
const _: () = {
    assert!(
        MINIMUM_FLOOR == 10_000_000_000,
        "MINIMUM_FLOOR must equal 1 000 XLM in stroops (10^10)"
    );
};

// ─────────────────────────────────────────────────────────────────────────────
// KeyringEntryRef
// ─────────────────────────────────────────────────────────────────────────────

/// Opaque reference to a platform-keyring entry.
///
/// Holds the `service` + `account` pair used to look up a secret from the
/// platform keyring (macOS Keychain, Linux Secret Service, Windows Credential
/// Manager). The lookup helpers live in `stellar_agent_network::keyring`.
///
/// **Never** includes the secret itself: only the addressing coordinates.
/// This type is safe to persist in the profile TOML.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::KeyringEntryRef;
///
/// let entry = KeyringEntryRef::new("stellar-agent-signer", "my-profile-default");
/// assert_eq!(entry.service, "stellar-agent-signer");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct KeyringEntryRef {
    /// Keyring service name (e.g. `"stellar-agent-signer-my-profile"`).
    pub service: String,
    /// Keyring account name (e.g. `"default"` or a G-strkey public key).
    pub account: String,
}

/// Account value used before signer enrollment.
pub const SIGNER_PLACEHOLDER_ACCOUNT: &str = "default";

/// Keyring service of the installation's toolset pin key.
///
/// Every profile coordinate is `stellar-agent-<kind>-<profile>` with a
/// non-empty profile name, so this service lies outside every profile's
/// default coordinate space.
pub const TOOLSET_PIN_KEY_SERVICE: &str = "stellar-agent-toolsets";

/// Keyring account of the installation's toolset pin key.
pub const TOOLSET_PIN_KEY_ACCOUNT: &str = "pin-key";

/// File name of the installation pin-key lock in [`canonical_data_root`].
pub const TOOLSET_PIN_KEY_LOCK_FILE_NAME: &str = ".toolset-pin-key.lock";

impl KeyringEntryRef {
    /// Returns whether this reference still names the enrollment placeholder.
    #[must_use]
    pub fn is_signer_placeholder(&self) -> bool {
        self.account == SIGNER_PLACEHOLDER_ACCOUNT
    }

    /// Constructs a new keyring entry reference.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::new("stellar-agent-signer", "alice");
    /// assert_eq!(r.service, "stellar-agent-signer");
    /// assert_eq!(r.account, "alice");
    /// ```
    #[must_use]
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
        }
    }

    /// Constructs the default MCP-signer keyring entry reference for a
    /// profile.
    ///
    /// Entry name: `stellar-agent-signer-<profile>` / `default`. The
    /// `account` is the placeholder that `profile enroll-signer` pins to the
    /// signer's derived G-strkey at first enrollment; until then no keyring
    /// entry exists at this coordinate.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::default_signer("alice");
    /// assert_eq!(r.service, "stellar-agent-signer-alice");
    /// assert_eq!(r.account, "default");
    /// ```
    #[must_use]
    pub fn default_signer(profile_name: &str) -> Self {
        Self::new(
            format!("stellar-agent-signer-{profile_name}"),
            SIGNER_PLACEHOLDER_ACCOUNT,
        )
    }

    /// Constructs the default HMAC nonce-key keyring entry reference for a
    /// profile.
    ///
    /// Entry name: `stellar-agent-nonce-<profile>` / `default`. The `account`
    /// is a coordinate label only (no identity semantics).
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::default_nonce("alice");
    /// assert_eq!(r.service, "stellar-agent-nonce-alice");
    /// assert_eq!(r.account, "default");
    /// ```
    #[must_use]
    pub fn default_nonce(profile_name: &str) -> Self {
        Self::new(format!("stellar-agent-nonce-{profile_name}"), "default")
    }

    /// Constructs the default audit-key keyring entry reference for a profile.
    ///
    /// Entry name: `stellar-agent-audit-<profile>` / `default`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::default_audit_key("alice");
    /// assert_eq!(r.service, "stellar-agent-audit-alice");
    /// assert_eq!(r.account, "default");
    /// ```
    #[must_use]
    pub fn default_audit_key(profile_name: &str) -> Self {
        Self::new(format!("stellar-agent-audit-{profile_name}"), "default")
    }

    /// Constructs the default owner-key keyring entry reference for a profile.
    ///
    /// Entry name: `stellar-agent-owner-<profile>` / `default`.
    ///
    /// Both binaries recover the profile name from this coordinate using
    /// [`OWNER_KEY_SERVICE_PREFIX`].
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::default_owner_key("alice");
    /// assert_eq!(r.service, "stellar-agent-owner-alice");
    /// assert_eq!(r.account, "default");
    /// ```
    #[must_use]
    pub fn default_owner_key(profile_name: &str) -> Self {
        Self::new(
            format!("{OWNER_KEY_SERVICE_PREFIX}{profile_name}"),
            "default",
        )
    }

    /// Constructs the default attestation-key keyring entry reference for a
    /// profile.
    ///
    /// Entry name: `stellar-agent-attestation-<profile>` / `default`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::default_attestation_key("alice");
    /// assert_eq!(r.service, "stellar-agent-attestation-alice");
    /// assert_eq!(r.account, "default");
    /// ```
    #[must_use]
    pub fn default_attestation_key(profile_name: &str) -> Self {
        Self::new(
            format!("stellar-agent-attestation-{profile_name}"),
            "default",
        )
    }

    /// Constructs the default pool-master-key keyring entry reference for a
    /// profile.
    ///
    /// Entry name: `stellar-agent-pool-<profile>` / `"master"`.
    ///
    /// The pool master BIP-39 seed lives in the OS keyring under this entry.
    /// Channel private keys are re-derived from it + index at runtime.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::default_pool_master_key("alice");
    /// assert_eq!(r.service, "stellar-agent-pool-alice");
    /// assert_eq!(r.account, "master");
    /// ```
    #[must_use]
    pub fn default_pool_master_key(profile_name: &str) -> Self {
        Self::new(format!("stellar-agent-pool-{profile_name}"), "master")
    }

    /// Constructs the default counterparty-cache-key keyring entry reference
    /// for a profile.
    ///
    /// Entry name: `stellar-agent-counterparty-<profile>` / `default`.
    ///
    /// Used for the `stellar.toml` cache-integrity HMAC.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::default_counterparty_key("alice");
    /// assert_eq!(r.service, "stellar-agent-counterparty-alice");
    /// assert_eq!(r.account, "default");
    /// ```
    #[must_use]
    pub fn default_counterparty_key(profile_name: &str) -> Self {
        Self::new(
            format!("stellar-agent-counterparty-{profile_name}"),
            "default",
        )
    }

    /// Constructs the default policy-window-state HMAC key keyring entry
    /// reference for a profile.
    ///
    /// Entry name: `stellar-agent-policy-window-<profile>` / `default`.
    ///
    /// Used to authenticate the persisted per-profile sliding-window store
    /// (`per_period_cap` / `rate_limit` / `bundle_per_period_cap` /
    /// `bundle_rate_limit` accumulated history) against post-write local
    /// tampering.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::default_policy_window_state_key("alice");
    /// assert_eq!(r.service, "stellar-agent-policy-window-alice");
    /// assert_eq!(r.account, "default");
    /// ```
    #[must_use]
    pub fn default_policy_window_state_key(profile_name: &str) -> Self {
        Self::new(
            format!("stellar-agent-policy-window-{profile_name}"),
            "default",
        )
    }

    /// Constructs the default MPP authorization-state HMAC key reference.
    ///
    /// Entry name: `stellar-agent-mpp-state-<profile>` / `default`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::default_mpp_state_key("alice");
    /// assert_eq!(r.service, "stellar-agent-mpp-state-alice");
    /// assert_eq!(r.account, "default");
    /// ```
    #[must_use]
    pub fn default_mpp_state_key(profile_name: &str) -> Self {
        Self::new(format!("stellar-agent-mpp-state-{profile_name}"), "default")
    }

    /// Constructs the audit-binding keyring entry reference for a profile.
    ///
    /// Entry name: `stellar-agent-auditbinding-<profile>` / `default`. It
    /// holds the [`crate::audit_log::binding::AuditBinding`] the profile's
    /// keyed audit writer last recorded. The coordinate derives from the
    /// selected profile name only, never from a profile field. No other
    /// `stellar-agent-<kind>-` service prefix extends it or is extended by it,
    /// so no profile name makes it equal another profile's coordinate.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::default_audit_binding("alice");
    /// assert_eq!(r.service, "stellar-agent-auditbinding-alice");
    /// assert_eq!(r.account, "default");
    /// ```
    #[must_use]
    pub fn default_audit_binding(profile_name: &str) -> Self {
        Self::new(
            format!("stellar-agent-auditbinding-{profile_name}"),
            "default",
        )
    }

    /// Constructs the keyring entry reference of the installation's toolset
    /// pin key.
    ///
    /// Entry name: [`TOOLSET_PIN_KEY_SERVICE`] / [`TOOLSET_PIN_KEY_ACCOUNT`].
    /// The toolsets directory and its commands carry no profile, so the key
    /// is one per installation. It holds the 32-byte HMAC key that
    /// authenticates every toolset install record; the first toolset install
    /// mints it. A profile document naming this coordinate as one of its own
    /// keys is a key-scope finding.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    ///
    /// let r = KeyringEntryRef::toolset_pin_key();
    /// assert_eq!(r.service, "stellar-agent-toolsets");
    /// assert_eq!(r.account, "pin-key");
    /// ```
    #[must_use]
    pub fn toolset_pin_key() -> Self {
        Self::new(TOOLSET_PIN_KEY_SERVICE, TOOLSET_PIN_KEY_ACCOUNT)
    }

    /// Constructs the default keyring entry reference of an RPC provider
    /// credential for one role of a profile.
    ///
    /// Entry name: `stellar-agent-rpc-<profile>` / `<role>`. The three roles
    /// share the service and differ in the account. The `rpc` kind is no
    /// prefix of another `stellar-agent-<kind>-` service, and no other kind is
    /// a prefix of it.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::{KeyringEntryRef, ProviderRole};
    ///
    /// let r = KeyringEntryRef::default_rpc_credential("alice", ProviderRole::Oracle);
    /// assert_eq!(r.service, "stellar-agent-rpc-alice");
    /// assert_eq!(r.account, "oracle");
    /// ```
    #[must_use]
    pub fn default_rpc_credential(profile_name: &str, role: ProviderRole) -> Self {
        Self::new(
            format!("{RPC_CREDENTIAL_SERVICE_PREFIX}{profile_name}"),
            role.as_str(),
        )
    }
}

/// The service prefix of RPC provider credential entries.
///
/// A provider credential reference may name a service in the
/// `stellar-agent-` namespace only under this prefix.
const RPC_CREDENTIAL_SERVICE_PREFIX: &str = "stellar-agent-rpc-";

/// The namespace of the wallet's own keyring services.
pub(super) const WALLET_SERVICE_NAMESPACE: &str = "stellar-agent-";

// ─────────────────────────────────────────────────────────────────────────────
// PolicyEngineKind
// ─────────────────────────────────────────────────────────────────────────────

/// Selects which policy-engine implementation is active for a profile.
///
/// Newly-minted profiles default to `V1` (the typed-criteria engine).
/// Profiles migrated from schema version 1 have `engine = "noop"` set
/// explicitly by `migrate_v1_to_v2` so that existing wallets retain the
/// mainnet gate until the operator completes the `enroll-owner-key`,
/// `rotate-attestation-key`, and `rotate-audit-key` sequence.  The asymmetry
/// is intentional: new profiles are minted with the policy-engine
/// infrastructure already in place; migrated profiles require an explicit
/// operator opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PolicyEngineKind {
    /// No-op policy engine: refuses destructive operations on every protected
    /// profile.
    ///
    /// Assigned explicitly by `migrate_v1_to_v2` so that profiles migrated
    /// from schema v1 retain the mainnet gate until the operator opts in to V1
    /// by completing the rotate-key ceremony.
    ///
    /// **This variant is NOT the `Default`.**  New profiles created via
    /// `Profile::builder_testnet` / `Profile::builder_mainnet` receive `V1`.
    Noop,

    /// V1 typed-criteria policy engine.
    ///
    /// Default for newly-minted profiles.  The `PolicyEngineV1` evaluates a
    /// signed `PolicyDocument` against typed criteria before permitting any
    /// destructive tool on mainnet.
    ///
    /// Operators set `[policy]\nengine = "v1"` explicitly in migrated profiles
    /// after completing the `enroll-owner-key`, `rotate-attestation-key`, and
    /// `rotate-audit-key` runbook steps.
    #[default]
    V1,
}

impl fmt::Display for PolicyEngineKind {
    /// Renders the wire-format engine name (`"noop"` or `"v1"`): the same
    /// strings the TOML `[policy] engine` field and [`FromStr::from_str`]
    /// accept.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Noop => "noop",
            Self::V1 => "v1",
        })
    }
}

impl FromStr for PolicyEngineKind {
    type Err = PolicyEngineKindParseError;

    /// Parses a policy-engine name, case-insensitively.
    ///
    /// Accepted values: `"noop"`, `"v1"`. Used by `clap` to parse the
    /// `stellar-agent profile init --engine` flag via `#[arg(default_value_t
    /// = ...)]`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyEngineKindParseError`] for any other input.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "noop" => Ok(Self::Noop),
            "v1" => Ok(Self::V1),
            _ => Err(PolicyEngineKindParseError::Unknown),
        }
    }
}

/// Error returned by [`PolicyEngineKind::from_str`] for an unrecognised
/// engine name.
///
/// The error names the accepted values and never the refused text.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyEngineKindParseError {
    /// The supplied string is not `"noop"` or `"v1"`.
    #[error("unknown policy engine; supported values: noop, v1")]
    Unknown,
}

// ─────────────────────────────────────────────────────────────────────────────
// PolicyConfig
// ─────────────────────────────────────────────────────────────────────────────

/// Per-profile policy-engine configuration.
///
/// Embedded as `[policy]` in the profile TOML, this holds the engine selector.
/// The full `PolicyEngineV1` configuration lives in a separate TOML file under
/// [`default_policy_dir`], which honors `XDG_DATA_HOME` on Linux.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PolicyConfig {
    /// Active policy engine for this profile.
    /// With an enrolled owner, this matches the verified signed policy selector.
    /// An omitted signed selector means `v1`; explicit selectors require policy version 2.
    ///
    /// Default for newly-minted profiles is `V1`.  Profiles migrated from
    /// schema v1 have `Noop` set explicitly by `migrate_v1_to_v2`; they
    /// retain the mainnet gate until the operator opts in by completing the
    /// rotate-key ceremony.
    #[serde(default)]
    pub engine: PolicyEngineKind,
}

// ─────────────────────────────────────────────────────────────────────────────
// WalletConfig
// ─────────────────────────────────────────────────────────────────────────────

/// Per-profile short-in-memory-unlock-window configuration.
///
/// Embedded as `[wallet]` in the profile TOML.  Controls the [`Wallet`]
/// substrate's `mlock(2)` posture and unlock-window TTL.
///
/// [`Wallet`]: crate::wallet::Wallet
///
/// # TOML shape
///
/// ```toml
/// [wallet]
/// mlock_required = true       # default on Linux/macOS; "warn" on Windows
/// unlock_ttl_seconds = 30     # default; any value in (0, 600] is accepted
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WalletConfig {
    /// `mlock(2)` failure posture: see [`crate::wallet::MlockRequired`].
    ///
    /// Linux/macOS default to `True` (fail-closed); Windows defaults to
    /// `Warn` (degraded-but-operable).  Operators opting out of memory
    /// pinning accept the residual swap-disclosure risk.
    #[serde(default)]
    pub mlock_required: crate::wallet::MlockRequired,

    /// Unlock-window TTL in seconds.  Default: 30.
    ///
    /// The clock refuses wallet seed access and transfer after this window.
    /// The seed remains in its stable home until its wallet or signer drops.
    /// Profiles with mainnet protections refuse environment signers for runtime
    /// transactions, while an owner ceremony keeps its page for its operation.
    /// Standard testnet environment signers keep it for their command, which
    /// can outlast the TTL.
    ///
    /// Passed directly to [`crate::wallet::Wallet::unlock`], which enforces
    /// `(0, MAX_TTL_SECONDS]` (`MAX_TTL_SECONDS` = 600 seconds): a value of
    /// `0` or greater than 600 is refused at unlock time rather than
    /// silently clamped.
    #[serde(default = "default_unlock_ttl_seconds")]
    pub unlock_ttl_seconds: u32,
}

impl Default for WalletConfig {
    fn default() -> Self {
        Self {
            mlock_required: crate::wallet::MlockRequired::default(),
            unlock_ttl_seconds: default_unlock_ttl_seconds(),
        }
    }
}

/// Default TTL for the short-in-memory-unlock window: 30 seconds.
///
/// The cap is enforced at handle-construction time.
#[must_use]
const fn default_unlock_ttl_seconds() -> u32 {
    30
}

// ─────────────────────────────────────────────────────────────────────────────
// Profile
// ─────────────────────────────────────────────────────────────────────────────

/// Per-profile wallet configuration (schema versions 2 and 3).
///
/// Every profile maps a CAIP-2 chain ID and protection level to an RPC URL,
/// network passphrase, signer keyring reference, nonce-key keyring reference,
/// and behavioral thresholds.
///
/// The struct is `#[non_exhaustive]`, so downstream crates construct it
/// through [`ProfileBuilder`] and use `..` in struct patterns, allowing future
/// fields without breaking callers. Optional fields use `#[serde(default)]`
/// for deserialization compatibility.
///
/// # Schema versioning
///
/// `version` MUST be `2` for a standard testnet profile or a mainnet profile,
/// and `3` for a protected testnet profile
/// (`protections = "mainnet-equivalent"`). A TOML file with `version = 1` is
/// migrated via `migrate_v1_to_v2` before loading. A TOML file with any
/// version other than `2` or `3` returns `ProfileLoadError::VersionUnsupported`,
/// and a mismatch between `version`, `chain_id`, and `protections` returns
/// `ProfileLoadError::ProtectionsVersionMismatch`.
///
/// # Secret-material note
///
/// No field in this struct holds a key. All `*_key_id` fields are
/// [`KeyringEntryRef`] values: they name a keyring entry without holding its
/// secret. Endpoint URLs can still embed credentials, such as userinfo on
/// standard testnet profiles without a provider credential.
///
/// # Examples
///
/// ```toml
/// version = 2
/// chain_id = "stellar:testnet"
/// rpc_url = "https://soroban-testnet.stellar.org"
/// cross_check_threshold_stroops = 50000000000
/// mcp_disabled = false
/// classic_fee_per_op_stroops = 100
/// # Include this only when an independent RPC is configured.
/// oracle_provider_url = "https://independent-rpc.example.com"
///
/// [mcp_signer_default]
/// service = "stellar-agent-signer"
/// account = "my-profile"
///
/// [mcp_nonce_key_alias]
/// service = "stellar-agent-nonce"
/// account = "my-profile"
///
/// [audit_log_hash_chain_key_id]
/// service = "stellar-agent-audit-my-profile"
/// account = "default"
///
/// [policy_owner_key_id]
/// service = "stellar-agent-owner-my-profile"
/// account = "default"
///
/// [attestation_key_id]
/// service = "stellar-agent-attestation-my-profile"
/// account = "default"
///
/// [counterparty_cache_key_id]
/// service = "stellar-agent-counterparty-my-profile"
/// account = "default"
///
/// [policy]
/// engine = "v1"
/// ```
/// `Debug` redacts every URL-typed field: `rpc_url`, `secondary_rpc_url`,
/// and `oracle_provider_url`. Other persisted fields use their derived `Debug` output.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Profile {
    /// Top-level fields supplied by the loader overlay; never persisted.
    #[serde(skip)]
    pub(super) overlaid_fields: Vec<&'static str>,

    /// Schema version: `2` for standard testnet and mainnet profiles; `3` for
    /// protected testnet profiles (`protections = "mainnet-equivalent"`).
    ///
    /// A wallet binary that knows only version `2` refuses a version `3` file
    /// rather than reading it as a standard profile.
    pub version: u32,

    /// CAIP-2 chain identifier (`stellar:testnet` or `stellar:mainnet`).
    ///
    /// Drives network-passphrase resolution and the mainnet write-tools gate.
    pub chain_id: Caip2,

    /// Stored protection setting from the profile file, if present.
    ///
    /// Call [`Profile::protection_requirements`] for the effective protection
    /// rules derived from `chain_id` and this setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) protections: Option<ProtectionSetting>,

    /// Soroban RPC endpoint URL.
    ///
    /// A testnet profile that omits `rpc_url` in the TOML uses
    /// [`Caip2::default_rpc_url`].  Mainnet has no default: a mainnet profile
    /// file without `rpc_url` refuses to load with
    /// [`ProfileLoadError::MainnetRpcUrlRequired`](crate::profile::loader::ProfileLoadError::MainnetRpcUrlRequired).
    ///
    /// The loader checks the value with [`check_endpoint_url_for_requirements`] and refuses a
    /// value that breaks the endpoint rule with
    /// [`ProfileLoadError::InvalidEndpointUrl`](crate::profile::loader::ProfileLoadError::InvalidEndpointUrl).
    pub rpc_url: String,

    /// Stellar network passphrase.
    ///
    /// Resolved from `chain_id` at load time; cannot be overridden from
    /// profile config.  Included here so callers don't need to re-derive it.
    pub network_passphrase: String,

    /// Default signer keyring entry reference.
    ///
    /// Identifies the keyring entry for the MCP signer. The keyring module of
    /// `stellar_agent_network` resolves this entry to a signer.
    pub mcp_signer_default: KeyringEntryRef,

    /// Nonce-key keyring entry reference.
    ///
    /// The HMAC nonce key lives in the keyring, not in this TOML file.
    /// This field names the keyring entry.  Never expose or log the
    /// `service` / `account` pair in contexts where it could leak key
    /// location information.
    pub mcp_nonce_key_alias: KeyringEntryRef,

    /// Native cross-check threshold in stroops; the witness runs at or above the effective value.
    ///
    /// [`Profile::effective_cross_check_threshold_stroops`] supplies the profile
    /// threshold as `max(cross_check_threshold_stroops, MINIMUM_FLOOR)`.
    /// Witness selection uses [`crate::cross_check::ThresholdSet::threshold_for_requirements`]
    /// to combine it with signed thresholds and effective protections.
    ///
    /// The profile floor ([`MINIMUM_FLOOR`]) is 1 000 XLM (10^10 stroops).
    /// A lower signed threshold still governs. MCP payment and account-creation
    /// commits at or above the composed threshold require a witness.
    /// Memo-less payments with an oracle require one at any value.
    /// Standard testnet warns when a required oracle is absent.
    /// Protected profiles refuse a required missing oracle and require its
    /// provider attestation and a `[providers.primary]` record when consumed.
    #[serde(alias = "usd_threshold")]
    pub cross_check_threshold_stroops: u64,

    /// Per-asset witness thresholds in base units.
    #[serde(default, skip_serializing_if = "CrossCheckThresholds::is_empty")]
    pub cross_check_thresholds: CrossCheckThresholds,

    /// Optional classic-operation base fee override, in stroops per operation.
    ///
    /// Stellar classic transaction builders take a per-operation base fee and
    /// multiply it by the operation count when producing `Transaction.fee`.
    /// With no explicit selection, classic CLI and MCP operations use this fee
    /// or, for `None`,
    /// [`crate::DEFAULT_CLASSIC_FEE_STROOPS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classic_fee_per_op_stroops: Option<u32>,

    /// Optional classic-operation maximum fee, in stroops per operation.
    ///
    /// When set, classic-operation tools fail before envelope construction if
    /// the selected fee exceeds this cap. This is a guardrail, not a silent
    /// clamp, because silent underpricing during surge can strand transactions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classic_max_fee_per_op_stroops: Option<u32>,

    /// Submit timeout in seconds.
    ///
    /// The wallet polls for transaction confirmation up to this duration.
    /// Defaults to [`DEFAULT_SUBMIT_TIMEOUT_SECS`] when absent from the
    /// profile TOML; [`Profile::submit_timeout`] resolves the effective value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit_timeout_seconds: Option<u64>,

    /// Path to the structured audit-log file.
    ///
    /// When not set explicitly, [`ProfileBuilder::build`] resolves this via
    /// [`default_audit_log_path_for`] using the profile name, yielding
    /// `<canonical_data_root>/audit/<profile>.jsonl` so each profile has its
    /// own audit log.
    pub audit_log_path: PathBuf,

    /// Disables the MCP server when `true`.
    ///
    /// When `true`, `stellar-agent mcp` refuses to start with typed error
    /// `mcp.disabled_per_profile`.  Defaults to `false`.
    #[serde(default)]
    pub mcp_disabled: bool,

    /// Keyring entry for the hash-chain audit-log root signature key.
    ///
    /// A per-profile 32-byte HMAC key used to sign the first entry per audit
    /// log file (the chain root).  Subsequent entries chain off the previous
    /// hash without per-entry signature.  Operator rotates via
    /// `stellar-agent profile rotate-audit-key <profile>`.
    ///
    /// The default name is `stellar-agent-audit-<profile>`. `profile init`
    /// creates the key. Migration sets only the name, and `rotate-audit-key`
    /// then creates the key. No other command creates it.
    pub audit_log_hash_chain_key_id: KeyringEntryRef,

    /// Keyring entry for the enrolled policy-file owner ed25519 public key.
    ///
    /// Every signed policy file carries an ed25519 signature over its canonical
    /// form, produced by an external signing ceremony (`profile sign-policy`).
    /// This field names the keyring entry holding only the owner's G-strkey
    /// public key for verification; the private key is not stored here. Policy
    /// files signed by a previous owner key (after rotation) are rejected on
    /// load.
    ///
    /// Lazy-enroll semantics: the field is populated at migration time with
    /// `stellar-agent-owner-<profile>`, and `enroll-owner-key` stores the owner
    /// public key there.
    pub policy_owner_key_id: KeyringEntryRef,

    /// Keyring entry for the wallet-owned approval spine attestation key.
    ///
    /// A per-profile 32-byte key for the versioned approval HMAC.
    /// The input binds the profile name, CAIP-2 chain id, nonce, digest, and UID.
    /// See [`crate::approval::compute_attestation`] for the canonical byte layout.
    /// Rotating the key invalidates existing attestation blobs.
    ///
    /// The default name is `stellar-agent-attestation-<profile>`. `profile
    /// init` creates the key. Migration sets only the name, and
    /// `rotate-attestation-key` then creates the key.
    pub attestation_key_id: KeyringEntryRef,

    /// Keyring entry for the `stellar.toml` cache-integrity HMAC key.
    ///
    /// A per-profile 32-byte HMAC key used to protect the local
    /// `stellar.toml` cache against post-fetch file-write tampering.
    /// Rotating this key invalidates all cached `stellar.toml` entries,
    /// operator must re-fetch after rotation.
    ///
    /// Lazy-mint semantics: `profile init` and migration populate this field
    /// with `stellar-agent-counterparty-<profile>`.  When no key is stored at
    /// the entry this field names, the first `counterparty refresh` or
    /// `counterparty warm-up` mints one there.  `profile rotate-counterparty-key`
    /// and `counterparty rotate-hmac-key` write a fresh key at the same entry.
    pub counterparty_cache_key_id: KeyringEntryRef,

    /// Oracle RPC endpoint for high-value native-XLM rebuilds and MCP SEP-29 reads.
    /// Protected profiles require a matching `providers.oracle` record asserting independent
    /// administration and a host distinct from the primary, and a
    /// `[providers.primary]` record.
    /// An absent URL skips these second-endpoint checks at load. The
    /// enablement and every write of a protected profile refuse a profile
    /// without the URL and its record; see
    /// [`require_protected_oracle`](crate::protected::oracle::require_protected_oracle).
    /// A high-value rebuild mismatch reports `simulation.divergence`.
    ///
    /// The loader checks a configured value with [`check_endpoint_url_for_requirements`].
    /// Protected testnet and mainnet require HTTPS without userinfo in both builds.
    /// Both read it from the profile file only. Debug redacts the URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle_provider_url: Option<Url>,

    /// File-only provider records for the three RPC roles. Operator, host,
    /// credential reference, and placement are public metadata. The
    /// credential value lives only in the keyring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub providers: Option<Providers>,

    /// Policy-engine selection and configuration.
    ///
    /// Newly-minted profiles default to `V1`.  Migrated profiles retain `Noop`
    /// until the operator completes the `enroll-owner-key`,
    /// `rotate-attestation-key`, and `rotate-audit-key` runbook.
    #[serde(default)]
    pub policy: PolicyConfig,

    /// Short-in-memory-unlock-window configuration.
    ///
    /// Controls `mlock(2)` posture and unlock-window TTL for the
    /// [`crate::wallet::Wallet`] substrate.  Default values are
    /// platform-aware: Linux/macOS default to `mlock_required = true`;
    /// Windows defaults to `mlock_required = "warn"`.
    #[serde(default)]
    pub wallet: WalletConfig,

    /// Optional override for the maximum rule-ID scan bound in
    /// `list_active_context_rules`. Defaults to
    /// `stellar_agent_smart_account::managers::rules::DEFAULT_MAX_SCAN_ID`
    /// (50) when `None`.
    ///
    /// Operators with active-rule counts approaching the default raise this
    /// to a higher bound; the scan cost is RTT × `max_scan_id` so the override
    /// is a deliberate latency-vs-coverage decision.
    ///
    /// **Bounded:** values exceeding `UPPER_BOUND_MAX_SCAN_ID` (10,000) are
    /// rejected at profile-load with
    /// [`crate::profile::loader::ProfileLoadError::InvalidScanIdBound`].
    /// This caps a profile-write threat vector where an attacker who can edit
    /// the profile TOML sets the field to `u32::MAX` and triggers up to ~4.3B
    /// simulate calls on any `smart-account list-rules` / `migrate-verifier`
    /// invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_account_max_context_rule_scan_id: Option<u32>,

    /// Optional override for the maximum session-rule lookahead window
    /// (`valid_until - current_ledger`) in ledgers.
    ///
    /// Defaults to
    /// `stellar_agent_smart_account::managers::rules::DEFAULT_SESSION_RULE_HORIZON_LEDGERS`
    /// (1000 ledgers ≈ 80 minutes at 5 s ledger times) when `None`.
    ///
    /// Operators running scheduler-bound rules with longer windows may raise
    /// this override; the cap bounds the in-flight envelope race window.
    ///
    /// **Bounded:** values exceeding
    /// [`crate::profile::loader::MIRRORED_UPPER_BOUND_HORIZON_LEDGERS`]
    /// (10,000 ledgers; about 13.9 hours at 5 seconds per ledger) are rejected
    /// at profile-load with
    /// [`crate::profile::loader::ProfileLoadError::InvalidHorizonBound`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_rule_max_horizon_ledgers: Option<u32>,

    /// Secondary endpoint for cross-RPC trust-anchor checks.
    /// Required when the loader's multicall registry hook finds an entry for
    /// the profile's network; absence returns
    /// [`crate::profile::loader::ProfileLoadError::MulticallRequiresSecondaryRpc`].
    ///
    /// Protected profiles require `providers.secondary`, its independence assertion,
    /// and a host distinct from the primary, and a `[providers.primary]` record.
    /// Host difference is a naming convention; the operator attests separate administration.
    /// The loader applies [`check_endpoint_url_for_requirements`]. Protected URLs are file-only.
    /// Debug redacts the URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_rpc_url: Option<String>,

    /// Keyring entry for the channel-account pool master BIP-39 seed.
    ///
    /// `None` when the channel-account pool has not been initialised for this
    /// profile.  Set by `pool init`; used by `pool list` / `pool status` to
    /// load the master seed for channel re-derivation.
    ///
    /// A per-profile reference to the OS keyring entry that holds the BIP-39
    /// mnemonic (or equivalent 64-byte seed) used to deterministically derive
    /// channel account keypairs via `stellar-agent-sep5`
    /// (`Sep5Wallet::from_bip39_seed`, path `m/44'/148'/<index>'`).
    ///
    /// Channel private keys are never persisted individually; they are
    /// re-derived on demand from this keyring entry + the channel index,
    /// keeping the pool deterministically rebuildable.
    ///
    /// Lazy-mint semantics: populated by `pool init` when the pool is first
    /// created.  Rotate via `pool rotate-master-key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_master_key_id: Option<KeyringEntryRef>,

    /// Persisted channel-account pool configuration.
    ///
    /// `None` when the pool has not been initialised.  Written by `pool init`
    /// (atomically via `loader::set_pool_state`, which patches only the pool
    /// keys on the raw on-disk document) and read by `pool list` /
    /// `pool status`.
    ///
    /// Contains only public-safe data (pool size, channel G-strkeys, BIP-44
    /// indices).  The pool master seed lives separately in the OS keyring under
    /// `pool_master_key_id`; no secrets are stored in this struct.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_config: Option<PoolConfig>,

    /// Recoverable initialization state. Only public identities are stored;
    /// the seed remains in the pool master keyring entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_initialization: Option<PoolInitialization>,

    /// Remote-approval HTTP surface configuration.
    ///
    /// `None` (the default) means remote approval is off: `approve serve`
    /// stays bound to loopback regardless of any other flag. Configuring
    /// this block is necessary but not sufficient to expose the surface
    /// beyond loopback: `approve serve --remote` additionally requires an
    /// explicit process-level consent flag at start time, matching the
    /// `--confirm-*` pattern used for other risky-write exceptions. A
    /// profile alone cannot silently turn on network exposure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_approval: Option<RemoteApprovalConfig>,

    /// Served-page identity for this deployment's operator-facing web pages.
    ///
    /// `None` (the default) means the pages carry no identity: a plain title,
    /// no display name, and no project mark. The wallet is a self-hosted
    /// runtime, so an identity default would put the project's name and mark
    /// inside a third party's deployment.
    ///
    /// This block cannot change what a page SAYS about a transaction: see
    /// [`ServedPagesConfig`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served_pages: Option<ServedPagesConfig>,

    /// Keyring entry for the persisted policy-window-state HMAC key.
    ///
    /// A per-profile 32-byte HMAC key authenticating the on-disk sliding-window
    /// store (`<state>/policy/<profile>.window`) that backs the `per_period_cap`,
    /// `rate_limit`, `bundle_per_period_cap`, and `bundle_rate_limit` criteria.
    /// Rotating this key invalidates the existing store file's tag; `profile
    /// rotate-policy-state-key` re-signs the file under the new key so
    /// accumulated history is not lost.
    ///
    /// Optional in TOML. When omitted, the loader derives the keyring coordinate
    /// `stellar-agent-policy-window-<profile>` from the profile name.
    /// Key material is created on the first store write.
    ///
    /// Resolved by the loader (mirroring `rpc_url` / `audit_log_path`), not by
    /// a serde field default: the conventional coordinate is derived from the
    /// profile name, which is not available to a per-field serde default.
    pub policy_window_state_key_id: KeyringEntryRef,
}

/// Operator-facing view of a profile.
/// URL fields carry scheme, host, and port only. Userinfo, path, query and
/// fragment are omitted because they may contain provider credentials.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct RedactedProfile {
    /// Operator-facing value of [`Profile::version`].
    pub version: u32,
    /// Operator-facing value of [`Profile::chain_id`].
    pub chain_id: Caip2,
    /// Effective protection level derived from [`Profile::protection_requirements`].
    pub protections: ProtectionSetting,
    /// Scheme, host, and port of [`Profile::rpc_url`].
    pub rpc_url: String,
    /// Operator-facing value of [`Profile::network_passphrase`].
    pub network_passphrase: String,
    /// Operator-facing value of [`Profile::mcp_signer_default`].
    pub mcp_signer_default: KeyringEntryRef,
    /// Operator-facing value of [`Profile::mcp_nonce_key_alias`].
    pub mcp_nonce_key_alias: KeyringEntryRef,
    /// Operator-facing value of [`Profile::cross_check_threshold_stroops`].
    pub cross_check_threshold_stroops: u64,

    /// Per-asset witness thresholds in base units.
    #[serde(default, skip_serializing_if = "CrossCheckThresholds::is_empty")]
    pub cross_check_thresholds: CrossCheckThresholds,
    /// Operator-facing value of [`Profile::classic_fee_per_op_stroops`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classic_fee_per_op_stroops: Option<u32>,
    /// Operator-facing value of [`Profile::classic_max_fee_per_op_stroops`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classic_max_fee_per_op_stroops: Option<u32>,
    /// Operator-facing value of [`Profile::submit_timeout_seconds`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submit_timeout_seconds: Option<u64>,
    /// Operator-facing value of [`Profile::audit_log_path`].
    pub audit_log_path: PathBuf,
    /// Operator-facing value of [`Profile::mcp_disabled`].
    pub mcp_disabled: bool,
    /// Operator-facing value of [`Profile::audit_log_hash_chain_key_id`].
    pub audit_log_hash_chain_key_id: KeyringEntryRef,
    /// Operator-facing value of [`Profile::policy_owner_key_id`].
    pub policy_owner_key_id: KeyringEntryRef,
    /// Operator-facing value of [`Profile::attestation_key_id`].
    pub attestation_key_id: KeyringEntryRef,
    /// Operator-facing value of [`Profile::counterparty_cache_key_id`].
    pub counterparty_cache_key_id: KeyringEntryRef,
    /// Scheme, host, and port of [`Profile::oracle_provider_url`], or `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oracle_provider_url: Option<String>,
    /// Operator-facing value of [`Profile::providers`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub providers: Option<Providers>,
    /// Operator-facing value of [`Profile::policy`].
    pub policy: PolicyConfig,
    /// Operator-facing value of [`Profile::wallet`].
    pub wallet: WalletConfig,
    /// Operator-facing value of [`Profile::smart_account_max_context_rule_scan_id`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smart_account_max_context_rule_scan_id: Option<u32>,
    /// Operator-facing value of [`Profile::session_rule_max_horizon_ledgers`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_rule_max_horizon_ledgers: Option<u32>,
    /// Scheme, host, and port of [`Profile::secondary_rpc_url`], or `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_rpc_url: Option<String>,
    /// Operator-facing value of [`Profile::pool_master_key_id`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_master_key_id: Option<KeyringEntryRef>,
    /// Operator-facing value of [`Profile::pool_config`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_config: Option<PoolConfig>,
    /// Operator-facing value of [`Profile::pool_initialization`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_initialization: Option<PoolInitialization>,
    /// Operator-facing value of [`Profile::remote_approval`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_approval: Option<RemoteApprovalConfig>,
    /// Operator-facing value of [`Profile::served_pages`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub served_pages: Option<ServedPagesConfig>,
    /// Operator-facing value of [`Profile::policy_window_state_key_id`].
    pub policy_window_state_key_id: KeyringEntryRef,
}

/// A single channel record within the channel-account pool.
///
/// Stores the BIP-44 derivation index and the `G...` Stellar strkey.  No
/// secret material is stored here; the channel private key is re-derived on
/// demand from the pool master seed in the OS keyring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PoolChannelRecord {
    /// BIP-44 account index (`m/44'/148'/index'`).
    ///
    /// Pool channels occupy indices `1..=N` (index `0` is reserved for the
    /// wallet's primary account).
    pub index: u32,

    /// The `G...` Stellar strkey of this channel's public key.
    ///
    /// Persisted for display and on-chain verification.
    pub public_key: String,
}

impl PoolChannelRecord {
    /// Constructs a new `PoolChannelRecord`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::PoolChannelRecord;
    ///
    /// let rec = PoolChannelRecord::new(1, "GABC...XYZ");
    /// assert_eq!(rec.index, 1);
    /// ```
    #[must_use]
    pub fn new(index: u32, public_key: impl Into<String>) -> Self {
        Self {
            index,
            public_key: public_key.into(),
        }
    }
}

/// Persisted channel-account pool configuration.
///
/// Stored as `[pool_config]` in the profile TOML via
/// `Profile.pool_config: Option<PoolConfig>`.  Contains only public-safe data;
/// the pool master seed lives in the OS keyring under
/// `Profile.pool_master_key_id`.
///
/// # Secret discipline
///
/// No secrets here.  Channel private keys are re-derived on demand from the
/// keyring master at `m/44'/148'/<index>'` via `stellar-agent-sep5`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PoolConfig {
    /// Total number of channels in this pool (`1..=33`).
    pub pool_size: usize,

    /// Per-channel public bookkeeping records (index + public key).
    ///
    /// Length MUST equal `pool_size`.
    pub channels: Vec<PoolChannelRecord>,
}

impl PoolConfig {
    /// Constructs a new `PoolConfig`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::{PoolChannelRecord, PoolConfig};
    ///
    /// let cfg = PoolConfig::new(2, vec![
    ///     PoolChannelRecord::new(1, "GABC..."),
    ///     PoolChannelRecord::new(2, "GDEF..."),
    /// ]);
    /// assert_eq!(cfg.pool_size, 2);
    /// ```
    #[must_use]
    pub fn new(pool_size: usize, channels: Vec<PoolChannelRecord>) -> Self {
        Self {
            pool_size,
            channels,
        }
    }
}

/// Public checkpoints for a sponsored pool initialization.
///
/// Seed preparation precedes submission. A submission with `send_started`
/// false is durably known not to have left; true keeps its outcome unknown
/// until the chain answers. Completion stays pending until config and audit
/// persistence have both finished.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolInitialization {
    /// Stable identity for deduplicating the initialization audit event.
    pub id: String,
    /// Network identity to which the channel creation is bound.
    pub network_passphrase: String,
    /// Account paying the fees and sponsoring the reserves.
    pub funder: String,
    /// Public keys derived from the one persisted seed.
    pub channels: Vec<PoolChannelRecord>,
    /// The keyring seed has been persisted and checked against the channels.
    pub seed_ready: bool,
    /// Memo ID distinguishing a proven retry from its failed envelope.
    pub attempt: u64,
    /// Identity saved before the submission can leave.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission: Option<PoolInitSubmission>,
    /// Ledger observation establishing that every channel exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_ledger: Option<u32>,
}

/// The transaction associated with one pool initialization attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolInitSubmission {
    /// Hash of the signed envelope, indexing its receipt.
    pub envelope_hash: String,
    /// Locally computed transaction hash used for chain lookup.
    pub tx_hash: String,
    /// Sequence number consumed by this attempt.
    pub sequence: i64,
    /// Whether bytes may have left the process.
    pub send_started: bool,
}

/// Configuration for the network-exposed remote-approval HTTP surface.
///
/// Stored as `[remote_approval]` in the profile TOML via
/// `Profile.remote_approval: Option<RemoteApprovalConfig>`. Absent by
/// default: remote approval is off unless the operator explicitly writes
/// this block.
///
/// ```toml
/// [remote_approval]
/// enabled = true
/// bind = "0.0.0.0:8443"
/// rp_id = "wallet.internal"
/// allowed_credentials = ["<credential_id_b64url>"]
/// ```
///
/// # Security
///
/// This block only carries configuration; on its own it does not expose
/// anything to the network. `approve serve --remote` additionally requires
/// an explicit process-level consent flag before binding beyond loopback.
///
/// On standard testnet, `allowed_credentials` is the local allowlist that
/// [`crate::approval::user_id::ApproverIdentity::is_authorized_for_entry`]
/// consults for a `PasskeyCredential` identity. An assertion for a credential
/// ID absent from this list is refused regardless of what the HTTP layer
/// verified. Signed-origin mainnet consent instead trusts only the current
/// signed policy's approval credentials, not this list.
///
/// `rp_id` MUST be a DNS hostname, never an IP literal: WebAuthn Level 2
/// §5.1.2 forbids IP-literal Relying Party IDs.
///
/// # Debug redaction
///
/// `Debug` is hand-implemented: credential identifiers appear in
/// first-5-last-5 form, the TLS certificate and key paths are omitted, and the
/// other settings appear verbatim.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RemoteApprovalConfig {
    /// Enables the remote-approval HTTP surface when `true`.
    ///
    /// `approve serve --remote` refuses to bind beyond loopback unless this
    /// is `true` AND the operator passes the process's explicit consent
    /// flag. Defaults to `false` when omitted, so a `[remote_approval]`
    /// block written without this key is off by default rather than
    /// silently enabled.
    #[serde(default)]
    pub enabled: bool,

    /// Socket address the remote-approval listener binds to (e.g.
    /// `"0.0.0.0:8443"`).
    pub bind: String,

    /// WebAuthn Relying Party ID: a DNS hostname, never an IP literal.
    ///
    /// The operator must give the wallet host a resolvable name from the
    /// approving device. Testnet uses `https://<rp_id>:<port>`.
    /// Mainnet requires the signed origin's host and uses its public port.
    pub rp_id: String,

    /// PEM certificate chain, with the served leaf first. Mainnet requires this path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_path: Option<PathBuf>,

    /// PEM private key. Mainnet requires this path and private file permissions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<PathBuf>,

    /// Base64url WebAuthn credential IDs admitted by testnet remote approval.
    /// An omitted list is empty and admits no testnet credentials.
    /// Testnet reads this list and enrollment at each login, decision and commit.
    /// Removing an ID revokes its uncommitted approvals.
    /// Revoke here before removing enrollment with `approve operator remove`.
    /// Signed-origin mainnet consent trusts only current policy credentials.
    /// This list and enrollment rows neither grant nor withhold that trust.
    #[serde(default)]
    pub allowed_credentials: Vec<String>,
}

impl std::fmt::Debug for RemoteApprovalConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_credentials: Vec<String> = self
            .allowed_credentials
            .iter()
            .map(|c| crate::redact_first5_last5(c))
            .collect();
        f.debug_struct("RemoteApprovalConfig")
            .field("enabled", &self.enabled)
            .field("bind", &self.bind)
            .field("rp_id", &self.rp_id)
            .field("allowed_credentials", &redacted_credentials)
            .finish()
    }
}

/// Identity for the operator-facing pages this deployment serves.
///
/// Stored as `[served_pages]` in the profile TOML via
/// `Profile.served_pages: Option<ServedPagesConfig>`. Absent by default, and
/// absent means neutral pages: never a fallback to the project's own name or
/// mark.
///
/// ```toml
/// [served_pages]
/// display_name = "Acme Ops"
/// show_project_mark = false
/// ```
///
/// # What this can and cannot change
///
/// It changes the identity block only: the page title, the name above a card's
/// heading, and the header bar's left-hand cell. It cannot change the page
/// design, and it cannot reach the transaction-detail block: the amount, the
/// destination, the facts grid, the approve and reject controls, the caution
/// line, and the expiry sentence are rendered from the approval entry alone.
///
/// That boundary is deliberate. The approval page is a consent surface: its
/// purpose is the faithful display of what is about to be signed. Configured
/// CSS, markup, or asset URLs would let anything able to write this file make
/// the page misstate the transaction without touching a signing key, which is
/// a strictly easier bar than patching the binary. So the configurable surface
/// is a name and a boolean, and the name is escaped and length-bounded before
/// it renders.
///
/// # Bounds
///
/// `display_name` is limited to
/// [`MAX_SERVED_PAGE_DISPLAY_NAME_CHARS`] characters; a longer value is
/// refused at profile load with
/// [`crate::profile::loader::ProfileLoadError::InvalidServedPageDisplayName`].
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServedPagesConfig {
    /// The name the served pages announce.
    ///
    /// Absent, empty, or whitespace-only means the pages carry no name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,

    /// Renders the project mark on the served pages when `true`.
    ///
    /// Defaults to `false`. The project's own demo and documentation captures
    /// set it; a third-party deployment has no reason to.
    #[serde(default)]
    pub show_project_mark: bool,
}

impl ServedPagesConfig {
    /// Constructs a served-page identity block.
    ///
    /// `#[non_exhaustive]` blocks external struct-literal construction; this
    /// is the entry point for callers outside this crate.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::profile::schema::ServedPagesConfig;
    ///
    /// let cfg = ServedPagesConfig::new(Some("Acme Ops".to_owned()), false);
    /// assert_eq!(cfg.display_name.as_deref(), Some("Acme Ops"));
    /// assert!(!cfg.show_project_mark);
    /// ```
    #[must_use]
    pub const fn new(display_name: Option<String>, show_project_mark: bool) -> Self {
        Self {
            display_name,
            show_project_mark,
        }
    }
}

/// Maximum length, in characters, of
/// [`ServedPagesConfig::display_name`].
///
/// Mirrors `stellar_agent_loopback_http::brand::MAX_DISPLAY_NAME_CHARS`, which
/// is where the bound is enforced at render time. The value is duplicated
/// rather than imported because this crate does not depend on the HTTP-surface
/// crate; `stellar-agent-cli`'s
/// `served_page_display_name_bound_matches_the_renderer` test asserts the two
/// stay equal.
pub const MAX_SERVED_PAGE_DISPLAY_NAME_CHARS: usize = 64;

impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Every URL-typed field is redacted: a URL may embed credentials.
        f.debug_struct("Profile")
            .field("version", &self.version)
            .field("chain_id", &self.chain_id)
            .field("protections", &self.protections)
            .field("rpc_url", &"[redacted]")
            .field("network_passphrase", &self.network_passphrase)
            .field("mcp_signer_default", &self.mcp_signer_default)
            .field("mcp_nonce_key_alias", &self.mcp_nonce_key_alias)
            .field(
                "cross_check_threshold_stroops",
                &self.cross_check_threshold_stroops,
            )
            .field("cross_check_thresholds", &self.cross_check_thresholds)
            .field(
                "classic_fee_per_op_stroops",
                &self.classic_fee_per_op_stroops,
            )
            .field(
                "classic_max_fee_per_op_stroops",
                &self.classic_max_fee_per_op_stroops,
            )
            .field("submit_timeout_seconds", &self.submit_timeout_seconds)
            .field("audit_log_path", &self.audit_log_path)
            .field("mcp_disabled", &self.mcp_disabled)
            .field(
                "audit_log_hash_chain_key_id",
                &self.audit_log_hash_chain_key_id,
            )
            .field("policy_owner_key_id", &self.policy_owner_key_id)
            .field("attestation_key_id", &self.attestation_key_id)
            .field("counterparty_cache_key_id", &self.counterparty_cache_key_id)
            .field(
                "oracle_provider_url",
                &self.oracle_provider_url.as_ref().map(|_| "[redacted]"),
            )
            .field("providers", &self.providers)
            .field("policy", &self.policy)
            .field("wallet", &self.wallet)
            .field(
                "smart_account_max_context_rule_scan_id",
                &self.smart_account_max_context_rule_scan_id,
            )
            .field(
                "session_rule_max_horizon_ledgers",
                &self.session_rule_max_horizon_ledgers,
            )
            .field(
                "secondary_rpc_url",
                &self.secondary_rpc_url.as_deref().map(|_| "[redacted]"),
            )
            .field("pool_master_key_id", &self.pool_master_key_id)
            .field("pool_config", &self.pool_config)
            .field("pool_initialization", &self.pool_initialization)
            .field(
                "policy_window_state_key_id",
                &self.policy_window_state_key_id,
            )
            .field("remote_approval", &self.remote_approval)
            .field("served_pages", &self.served_pages)
            .finish()
    }
}

/// The profile fields that hold the wallet's own keyring entry references,
/// in the order [`Profile::wallet_key_references`] yields them.
///
/// The reserved-entry rule of provider credentials compares a credential
/// reference with each of them, read from the loaded profile and, by these
/// names, from the profile file alone.
pub(super) const WALLET_KEY_REFERENCE_FIELDS: [&str; 8] = [
    "mcp_signer_default",
    "mcp_nonce_key_alias",
    "audit_log_hash_chain_key_id",
    "policy_owner_key_id",
    "attestation_key_id",
    "counterparty_cache_key_id",
    "pool_master_key_id",
    "policy_window_state_key_id",
];

impl Profile {
    /// Returns the effective protection requirements derived from `chain_id`
    /// and the stored `protections` setting.
    ///
    /// A mainnet chain is always protected, whatever the stored field holds.
    #[must_use]
    pub fn protection_requirements(&self) -> ProtectionRequirements {
        ProtectionRequirements::effective(self.chain_id, self.protections)
    }

    /// Returns the `protections` value stored in the profile file, if any.
    #[must_use]
    pub fn stored_protections(&self) -> Option<ProtectionSetting> {
        self.protections
    }

    /// Whether a loader overlay (environment or programmatic) set this top-level
    /// key; an alias is reported as written.
    #[must_use]
    pub fn is_overlaid(&self, field: &str) -> bool {
        self.overlaid_fields.contains(&field)
    }

    /// The endpoint URL of `role`: `rpc_url`, `secondary_rpc_url`, or
    /// `oracle_provider_url`, as the profile holds it. `None` when the role
    /// has no URL.
    #[must_use]
    pub fn role_url(&self, role: ProviderRole) -> Option<&str> {
        match role {
            ProviderRole::Primary => Some(self.rpc_url.as_str()),
            ProviderRole::Secondary => self.secondary_rpc_url.as_deref(),
            ProviderRole::Oracle => self.oracle_provider_url.as_ref().map(Url::as_str),
        }
    }

    /// The wallet key references of the profile, one per field of
    /// [`WALLET_KEY_REFERENCE_FIELDS`] and in that order; `None` for an unset
    /// `pool_master_key_id`.
    pub(super) fn wallet_key_references(
        &self,
    ) -> [Option<&KeyringEntryRef>; WALLET_KEY_REFERENCE_FIELDS.len()] {
        [
            Some(&self.mcp_signer_default),
            Some(&self.mcp_nonce_key_alias),
            Some(&self.audit_log_hash_chain_key_id),
            Some(&self.policy_owner_key_id),
            Some(&self.attestation_key_id),
            Some(&self.counterparty_cache_key_id),
            self.pool_master_key_id.as_ref(),
            Some(&self.policy_window_state_key_id),
        ]
    }

    /// Returns the operator-facing view with URL credentials and paths removed.
    #[must_use]
    pub fn redacted(&self) -> RedactedProfile {
        let effective_protections = self.protection_requirements().setting();
        // Persisted fields are cloned with URL redaction. Overlay provenance stays internal.
        let Self {
            overlaid_fields: _,
            version,
            chain_id,
            protections: _,
            rpc_url,
            network_passphrase,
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
        } = self;
        RedactedProfile {
            version: *version,
            chain_id: *chain_id,
            protections: effective_protections,
            rpc_url: crate::redact::redact_url_authority(rpc_url),
            network_passphrase: network_passphrase.clone(),
            mcp_signer_default: mcp_signer_default.clone(),
            mcp_nonce_key_alias: mcp_nonce_key_alias.clone(),
            cross_check_threshold_stroops: *cross_check_threshold_stroops,
            cross_check_thresholds: cross_check_thresholds.clone(),
            classic_fee_per_op_stroops: *classic_fee_per_op_stroops,
            classic_max_fee_per_op_stroops: *classic_max_fee_per_op_stroops,
            submit_timeout_seconds: *submit_timeout_seconds,
            audit_log_path: audit_log_path.clone(),
            mcp_disabled: *mcp_disabled,
            audit_log_hash_chain_key_id: audit_log_hash_chain_key_id.clone(),
            policy_owner_key_id: policy_owner_key_id.clone(),
            attestation_key_id: attestation_key_id.clone(),
            counterparty_cache_key_id: counterparty_cache_key_id.clone(),
            oracle_provider_url: oracle_provider_url
                .as_ref()
                .map(|url| crate::redact::redact_url_authority(url.as_str())),
            providers: providers.clone(),
            policy: policy.clone(),
            wallet: wallet.clone(),
            smart_account_max_context_rule_scan_id: *smart_account_max_context_rule_scan_id,
            session_rule_max_horizon_ledgers: *session_rule_max_horizon_ledgers,
            secondary_rpc_url: secondary_rpc_url
                .as_deref()
                .map(crate::redact::redact_url_authority),
            pool_master_key_id: pool_master_key_id.clone(),
            pool_config: pool_config.clone(),
            pool_initialization: pool_initialization.clone(),
            remote_approval: remote_approval.clone(),
            served_pages: served_pages.clone(),
            policy_window_state_key_id: policy_window_state_key_id.clone(),
        }
    }

    /// Returns the effective cross-check threshold, enforcing the minimum floor.
    ///
    /// Returns `max(self.cross_check_threshold_stroops, MINIMUM_FLOOR)`.
    /// Callers MUST use this method rather than reading
    /// `cross_check_threshold_stroops` directly.
    ///
    /// A profile with `cross_check_threshold_stroops = 0` behaves as if the
    /// threshold were [`MINIMUM_FLOOR`].
    ///
    /// # Examples
    ///
    /// ```
    /// # #[serial_test::serial]
    /// # fn main() {
    /// # let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    /// # let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    /// use stellar_agent_core::profile::schema::{Profile, MINIMUM_FLOOR};
    ///
    /// let mut p = Profile::builder_testnet("svc", "acct", "nonce-svc", "nonce-acct").build();
    /// p.cross_check_threshold_stroops = 0;
    /// assert_eq!(p.effective_cross_check_threshold_stroops(), MINIMUM_FLOOR);
    ///
    /// p.cross_check_threshold_stroops = u64::MAX;
    /// assert_eq!(p.effective_cross_check_threshold_stroops(), u64::MAX);
    /// # }
    /// ```
    #[must_use]
    pub fn effective_cross_check_threshold_stroops(&self) -> u64 {
        self.cross_check_threshold_stroops.max(MINIMUM_FLOOR)
    }

    /// Returns the submit timeout: the configured
    /// [`submit_timeout_seconds`](Self::submit_timeout_seconds), or
    /// [`DEFAULT_SUBMIT_TIMEOUT_SECS`] when the field is unset.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[serial_test::serial]
    /// # fn main() {
    /// # let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    /// # let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    /// use std::time::Duration;
    /// use stellar_agent_core::profile::schema::{Profile, DEFAULT_SUBMIT_TIMEOUT_SECS};
    ///
    /// let mut p = Profile::builder_testnet("svc", "acct", "nonce-svc", "nonce-acct").build();
    /// p.submit_timeout_seconds = None;
    /// assert_eq!(p.submit_timeout(), Duration::from_secs(DEFAULT_SUBMIT_TIMEOUT_SECS));
    ///
    /// p.submit_timeout_seconds = Some(15);
    /// assert_eq!(p.submit_timeout(), Duration::from_secs(15));
    /// # }
    /// ```
    #[must_use]
    pub fn submit_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.submit_timeout_seconds
                .unwrap_or(DEFAULT_SUBMIT_TIMEOUT_SECS),
        )
    }

    /// Checks the three endpoint fields against the endpoint rule of
    /// [`check_endpoint_url_for_requirements`] for this profile: `rpc_url`, then
    /// `secondary_rpc_url` and `oracle_provider_url` when present.
    ///
    /// `profile init` and `profile migrate` apply this check before they write
    /// a profile; the loader applies the same rule to the raw file values.
    /// The builders and direct deserialization do not, so a `Profile` value
    /// carries no guarantee that it passes.
    ///
    /// # Errors
    ///
    /// Returns the [`EndpointUrlError`] of the first field, in the order
    /// above, that breaks the rule.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[serial_test::serial]
    /// # fn main() {
    /// # let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    /// # let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    /// use stellar_agent_core::profile::schema::Profile;
    ///
    /// let mut p = Profile::builder_mainnet("https://rpc.example", "s", "a", "n", "a").build();
    /// assert!(p.validate_endpoint_urls().is_ok());
    ///
    /// p.secondary_rpc_url = Some("http://secondary.example".to_owned());
    /// let err = p.validate_endpoint_urls().unwrap_err();
    /// assert_eq!(err.field, "secondary_rpc_url");
    /// # }
    /// ```
    pub fn validate_endpoint_urls(&self) -> Result<(), EndpointUrlError> {
        let requirements = self.protection_requirements();
        check_endpoint_url_for_requirements("rpc_url", &self.rpc_url, requirements)?;
        if let Some(secondary) = self.secondary_rpc_url.as_deref() {
            check_endpoint_url_for_requirements("secondary_rpc_url", secondary, requirements)?;
        }
        if let Some(oracle) = &self.oracle_provider_url {
            check_endpoint_url_for_requirements(
                "oracle_provider_url",
                oracle.as_str(),
                requirements,
            )?;
        }
        Ok(())
    }

    /// Convenience builder for testnet profiles.
    ///
    /// Returns a [`ProfileBuilder`] pre-configured for `stellar:testnet` with
    /// the default testnet RPC URL.  The v2 keyring entry references are
    /// derived from the `signer_account` value as the profile-name component
    /// (e.g. `stellar-agent-audit-<signer_account>`).  Call
    /// [`ProfileBuilder::with_profile_name`] to override the derivation base
    /// if `signer_account` is not a profile name.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[serial_test::serial]
    /// # fn main() {
    /// # let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    /// # let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    /// use stellar_agent_core::profile::schema::Profile;
    ///
    /// let p = Profile::builder_testnet(
    ///     "stellar-agent-signer",
    ///     "my-profile",
    ///     "stellar-agent-nonce",
    ///     "my-profile",
    /// )
    /// .build();
    /// assert_eq!(p.chain_id.caip2_str(), "stellar:testnet");
    /// assert_eq!(p.version, 2);
    /// # }
    /// ```
    pub fn builder_testnet(
        signer_service: impl Into<String>,
        signer_account: impl Into<String>,
        nonce_service: impl Into<String>,
        nonce_account: impl Into<String>,
    ) -> ProfileBuilder {
        use super::caip2::TESTNET_RPC_URL;
        ProfileBuilder::for_chain(
            Caip2::Testnet,
            TESTNET_RPC_URL.to_owned(),
            KeyringEntryRef::new(signer_service, signer_account),
            KeyringEntryRef::new(nonce_service, nonce_account),
        )
    }

    /// Constructs a testnet [`ProfileBuilder`] with an explicit profile name.
    ///
    /// Use this when the signer account differs from the intended profile name
    /// (common in multi-profile setups). The existing four-argument
    /// [`Profile::builder_testnet`] derives v2 keyring entry names from
    /// `signer_account`; this variant takes the derivation base explicitly.
    pub fn builder_testnet_named(
        profile_name: &str,
        signer_service: &str,
        signer_account: &str,
        nonce_service: &str,
        nonce_account: &str,
    ) -> ProfileBuilder {
        Self::builder_testnet(signer_service, signer_account, nonce_service, nonce_account)
            .with_profile_name(profile_name)
    }

    /// Convenience builder for mainnet profiles.
    ///
    /// Returns a [`ProfileBuilder`] pre-configured for `stellar:mainnet` with
    /// the supplied RPC URL: mainnet has no default endpoint, so the caller
    /// names one.  The builder does not check the URL;
    /// [`Profile::validate_endpoint_urls`] applies the endpoint rule.  See
    /// [`Profile::builder_testnet`] for the v2 key-derivation note.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[serial_test::serial]
    /// # fn main() {
    /// # let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    /// # let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    /// use stellar_agent_core::profile::schema::Profile;
    ///
    /// let p = Profile::builder_mainnet(
    ///     "https://rpc.example",
    ///     "stellar-agent-signer",
    ///     "my-profile",
    ///     "stellar-agent-nonce",
    ///     "my-profile",
    /// )
    /// .build();
    /// assert_eq!(p.chain_id.caip2_str(), "stellar:mainnet");
    /// assert_eq!(p.rpc_url, "https://rpc.example");
    /// # }
    /// ```
    pub fn builder_mainnet(
        rpc_url: impl Into<String>,
        signer_service: impl Into<String>,
        signer_account: impl Into<String>,
        nonce_service: impl Into<String>,
        nonce_account: impl Into<String>,
    ) -> ProfileBuilder {
        ProfileBuilder::for_chain(
            Caip2::Mainnet,
            rpc_url.into(),
            KeyringEntryRef::new(signer_service, signer_account),
            KeyringEntryRef::new(nonce_service, nonce_account),
        )
    }

    /// Mainnet equivalent of [`Profile::builder_testnet_named`], taking the RPC
    /// URL [`Profile::builder_mainnet`] requires.
    pub fn builder_mainnet_named(
        profile_name: &str,
        rpc_url: impl Into<String>,
        signer_service: &str,
        signer_account: &str,
        nonce_service: &str,
        nonce_account: &str,
    ) -> ProfileBuilder {
        Self::builder_mainnet(
            rpc_url,
            signer_service,
            signer_account,
            nonce_service,
            nonce_account,
        )
        .with_profile_name(profile_name)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Endpoint URL rule
// ─────────────────────────────────────────────────────────────────────────────

/// Checks one profile endpoint URL against the endpoint rule and returns the
/// parsed URL.
///
/// The rule applies to `rpc_url`, `secondary_rpc_url`, and
/// `oracle_provider_url`, with these checks in order:
///
/// 1. the value parses as an absolute URL
///    ([`EndpointUrlRejection::Unparseable`]);
/// 2. the scheme is `http` or `https`
///    ([`EndpointUrlRejection::UnsupportedScheme`]);
/// 3. on mainnet, the scheme is `https`
///    ([`EndpointUrlRejection::ProtectedRequiresHttps`]);
/// 4. on mainnet, the URL carries no username and no password
///    ([`EndpointUrlRejection::ProtectedCredentialInUrl`]).
///
/// No separate host check exists: the `url` crate refuses an `http` or
/// `https` URL with an empty host at parse time, so every URL that passes the
/// first two checks has a host. Mainnet has no plaintext exception, loopback
/// included. This chain-only compatibility API uses standard protections for
/// testnet, allowing HTTP and userinfo. Profile callers use
/// [`check_endpoint_url_for_requirements`] to enforce effective protections.
///
/// `field` names the profile field in the error.  The error never carries the
/// URL or any part of it, because the URL may hold a credential.
///
/// # Errors
///
/// Returns an [`EndpointUrlError`] naming `field` and the first check the URL
/// fails.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::caip2::Caip2;
/// use stellar_agent_core::profile::schema::{EndpointUrlRejection, check_endpoint_url};
///
/// assert!(check_endpoint_url("rpc_url", "http://127.0.0.1:8000", Caip2::Testnet).is_ok());
///
/// let err = check_endpoint_url("rpc_url", "http://127.0.0.1:8000", Caip2::Mainnet).unwrap_err();
/// assert_eq!(err.field, "rpc_url");
/// assert_eq!(err.reason, EndpointUrlRejection::ProtectedRequiresHttps);
/// ```
pub fn check_endpoint_url(
    field: &'static str,
    raw: &str,
    chain: Caip2,
) -> Result<Url, EndpointUrlError> {
    check_endpoint_url_for_requirements(field, raw, ProtectionRequirements::effective(chain, None))
}

/// Checks a profile endpoint against its effective protection requirements.
///
/// Protected profiles require HTTPS without userinfo. All profiles require
/// an absolute HTTP or HTTPS URL. Errors contain no part of the URL.
///
/// # Errors
/// Returns the first parse, scheme, HTTPS, or userinfo refusal, in that order.
pub fn check_endpoint_url_for_requirements(
    field: &'static str,
    raw: &str,
    requirements: ProtectionRequirements,
) -> Result<Url, EndpointUrlError> {
    let reject = |reason| EndpointUrlError { field, reason };
    let url = Url::parse(raw).map_err(|error| reject(EndpointUrlRejection::Unparseable(error)))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(reject(EndpointUrlRejection::UnsupportedScheme));
    }
    if requirements.is_protected() {
        if url.scheme() != "https" {
            return Err(reject(EndpointUrlRejection::ProtectedRequiresHttps));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(reject(EndpointUrlRejection::ProtectedCredentialInUrl));
        }
    }
    Ok(url)
}

/// Returns the URL crate's host with exactly one trailing dot removed.
/// Invalid URLs, hostless URLs, and empty hosts have no provider host.
#[must_use]
pub fn provider_host(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    let host = url.host_str()?;
    let host = host.strip_suffix('.').unwrap_or(host);
    (!host.is_empty()).then(|| host.to_owned())
}

/// Compares normalized URL hosts, ignoring all other URL components.
/// Subdomains remain distinct. Invalid or hostless URLs never compare equal.
/// This naming convention does not establish independent administration.
#[must_use]
pub fn same_provider_host(left: &str, right: &str) -> bool {
    matches!(
        (provider_host(left), provider_host(right)),
        (Some(left), Some(right)) if left == right
    )
}

/// The RPC role an endpoint and its provider record serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProviderRole {
    /// The endpoint of `rpc_url`, which every command reads and sends through.
    Primary,
    /// The endpoint of `secondary_rpc_url`, the trust anchor of cross-RPC checks.
    Secondary,
    /// The endpoint of `oracle_provider_url`, read by the high-value
    /// cross-check and the SEP-29 memo check.
    Oracle,
}

impl ProviderRole {
    /// The role's name: `primary`, `secondary`, or `oracle`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Secondary => "secondary",
            Self::Oracle => "oracle",
        }
    }

    /// The profile field holding the role's endpoint URL.
    #[must_use]
    pub const fn url_field(self) -> &'static str {
        match self {
            Self::Primary => "rpc_url",
            Self::Secondary => "secondary_rpc_url",
            Self::Oracle => "oracle_provider_url",
        }
    }

    /// The profile table holding the role's provider record.
    #[must_use]
    pub const fn record_field(self) -> &'static str {
        match self {
            Self::Primary => "providers.primary",
            Self::Secondary => "providers.secondary",
            Self::Oracle => "providers.oracle",
        }
    }

    /// The record's `operator` field.
    #[must_use]
    const fn operator_field(self) -> &'static str {
        match self {
            Self::Primary => "providers.primary.operator",
            Self::Secondary => "providers.secondary.operator",
            Self::Oracle => "providers.oracle.operator",
        }
    }

    /// The record's `host` field.
    #[must_use]
    const fn host_field(self) -> &'static str {
        match self {
            Self::Primary => "providers.primary.host",
            Self::Secondary => "providers.secondary.host",
            Self::Oracle => "providers.oracle.host",
        }
    }

    /// The record's `independent_of_primary` field.
    #[must_use]
    pub(super) const fn independence_field(self) -> &'static str {
        match self {
            Self::Primary => "providers.primary.independent_of_primary",
            Self::Secondary => "providers.secondary.independent_of_primary",
            Self::Oracle => "providers.oracle.independent_of_primary",
        }
    }

    /// The record's `credential` field.
    #[must_use]
    pub(super) const fn credential_field(self) -> &'static str {
        match self {
            Self::Primary => "providers.primary.credential",
            Self::Secondary => "providers.secondary.credential",
            Self::Oracle => "providers.oracle.credential",
        }
    }

    /// The record's `placement` field.
    #[must_use]
    pub(super) const fn placement_field(self) -> &'static str {
        match self {
            Self::Primary => "providers.primary.placement",
            Self::Secondary => "providers.secondary.placement",
            Self::Oracle => "providers.oracle.placement",
        }
    }

    /// The `name` key of the record's `placement`.
    #[must_use]
    pub(super) const fn placement_name_field(self) -> &'static str {
        match self {
            Self::Primary => "providers.primary.placement.name",
            Self::Secondary => "providers.secondary.placement.name",
            Self::Oracle => "providers.oracle.placement.name",
        }
    }
}

impl fmt::Display for ProviderRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where an RPC request carries the provider credential.
///
/// The TOML form is a table with a `kind` key:
/// `{ kind = "header", name = "X-API-Key" }`, `{ kind = "query", name = "apikey" }`,
/// or `{ kind = "path" }`. A key other than the ones of its kind refuses.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::RpcCredentialPlacement;
///
/// let placement: RpcCredentialPlacement =
///     toml::from_str(r#"kind = "header"
/// name = "X-API-Key""#).unwrap();
/// assert_eq!(placement, RpcCredentialPlacement::Header { name: "X-API-Key".to_owned() });
/// assert!(toml::from_str::<RpcCredentialPlacement>(r#"kind = "path"
/// name = "key""#).is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum RpcCredentialPlacement {
    /// The stored value is the value of the request header `name`, a scheme
    /// prefix included, for example `Bearer abc` for `Authorization`.
    Header {
        /// The header name.
        name: String,
    },
    /// The stored value is appended to the endpoint URL's query as the
    /// parameter `name`, form-urlencoded.
    Query {
        /// The query parameter name.
        name: String,
    },
    /// The stored value is appended to the endpoint URL's path as one
    /// percent-encoded segment. A configured path ending in `/`, a bare host
    /// included, keeps its trailing slash after the segment.
    //
    // A struct variant without fields, not a unit variant: serde ignores the
    // remaining keys of an internally tagged unit variant even under
    // `deny_unknown_fields`, so only this form refuses `name` beside it.
    Path {},
}

/// An operator's statement about the organization administering an endpoint.
/// Operator, host, credential reference, and placement are public metadata;
/// the credential value lives only in the keyring.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ProviderRecord {
    /// Organization administering the endpoint.
    pub operator: String,
    /// Endpoint host, normalized for comparison during profile loading.
    pub host: String,
    /// Whether the operator attests separate administration from the primary.
    pub independent_of_primary: bool,
    /// Keyring entry holding the credential the endpoint requires.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<KeyringEntryRef>,
    /// Where requests to the endpoint carry the credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placement: Option<RpcCredentialPlacement>,
}

impl ProviderRecord {
    /// Constructs a provider statement without a credential. The profile
    /// loader validates it.
    #[must_use]
    pub fn new(
        operator: impl Into<String>,
        host: impl Into<String>,
        independent_of_primary: bool,
    ) -> Self {
        Self {
            operator: operator.into(),
            host: host.into(),
            independent_of_primary,
            credential: None,
            placement: None,
        }
    }

    /// Names the keyring entry of the endpoint's credential and where
    /// requests carry it.
    #[must_use]
    pub fn with_credential(
        mut self,
        credential: KeyringEntryRef,
        placement: RpcCredentialPlacement,
    ) -> Self {
        self.credential = Some(credential);
        self.placement = Some(placement);
        self
    }
}

/// The operator's statement about the organization administering the
/// primary endpoint, `rpc_url`.
///
/// It has no independence assertion, which has no meaning for the primary.
/// Operator, host, credential reference, and placement are public metadata;
/// the credential value lives only in the keyring.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct PrimaryProviderRecord {
    /// Organization administering the endpoint.
    pub operator: String,
    /// Endpoint host, normalized for comparison during profile loading.
    pub host: String,
    /// Keyring entry holding the credential the endpoint requires.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<KeyringEntryRef>,
    /// Where requests to the endpoint carry the credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placement: Option<RpcCredentialPlacement>,
}

impl PrimaryProviderRecord {
    /// Constructs a primary provider statement without a credential. The
    /// profile loader validates it.
    #[must_use]
    pub fn new(operator: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            operator: operator.into(),
            host: host.into(),
            credential: None,
            placement: None,
        }
    }

    /// Names the keyring entry of the endpoint's credential and where
    /// requests carry it.
    #[must_use]
    pub fn with_credential(
        mut self,
        credential: KeyringEntryRef,
        placement: RpcCredentialPlacement,
    ) -> Self {
        self.credential = Some(credential);
        self.placement = Some(placement);
        self
    }
}

/// File-only provider records for the three RPC roles.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct Providers {
    /// Record for `rpc_url`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<PrimaryProviderRecord>,
    /// Attestation for `secondary_rpc_url`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary: Option<ProviderRecord>,
    /// Attestation for `oracle_provider_url`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oracle: Option<ProviderRecord>,
}

impl Providers {
    /// The record of `role`, or `None` when the profile has none.
    #[must_use]
    pub fn record_for(&self, role: ProviderRole) -> Option<ProviderRecordView<'_>> {
        match role {
            ProviderRole::Primary => self.primary.as_ref().map(ProviderRecordView::from),
            ProviderRole::Secondary => self.secondary.as_ref().map(ProviderRecordView::from),
            ProviderRole::Oracle => self.oracle.as_ref().map(ProviderRecordView::from),
        }
    }

    /// Returns the credential reference and placement the role's record
    /// names, or `None` when the record is absent or names no credential.
    #[must_use]
    pub fn credential(
        &self,
        role: ProviderRole,
    ) -> Option<(&KeyringEntryRef, &RpcCredentialPlacement)> {
        let record = self.record_for(role)?;
        Some((record.credential?, record.placement?))
    }
}

/// The credential fields every role's provider record holds, borrowed from
/// a [`PrimaryProviderRecord`] or a [`ProviderRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProviderRecordView<'a> {
    /// Keyring entry holding the credential the endpoint requires.
    pub credential: Option<&'a KeyringEntryRef>,
    /// Where requests to the endpoint carry the credential.
    pub placement: Option<&'a RpcCredentialPlacement>,
}

impl<'a> From<&'a PrimaryProviderRecord> for ProviderRecordView<'a> {
    fn from(record: &'a PrimaryProviderRecord) -> Self {
        Self {
            credential: record.credential.as_ref(),
            placement: record.placement.as_ref(),
        }
    }
}

impl<'a> From<&'a ProviderRecord> for ProviderRecordView<'a> {
    fn from(record: &'a ProviderRecord) -> Self {
        Self {
            credential: record.credential.as_ref(),
            placement: record.placement.as_ref(),
        }
    }
}

/// Compares two provider operator names after trimming Unicode white space
/// and folding case.
///
/// The fold is an upper-case pass followed by a lower-case pass, so `ß`
/// equals `SS` and ligatures expand. It applies no Unicode normalization and
/// keeps internal white space and punctuation: `Example Inc.` differs from
/// `Example`. Equal names are a strong sign of one operator; different names
/// prove no independence, which the operator attests.
#[must_use]
pub fn same_provider_operator(left: &str, right: &str) -> bool {
    provider_operator_fold(left) == provider_operator_fold(right)
}

/// Trims Unicode white space and folds a provider operator name through
/// upper case then lower case, preserving internal spacing and punctuation.
#[must_use]
pub fn provider_operator_fold(name: &str) -> String {
    name.trim().to_uppercase().to_lowercase()
}

/// Normalizes a provider record `host` string with one trailing dot removed.
fn normalized_record_host(raw: &str) -> Option<String> {
    let host = url::Host::parse(raw).ok()?.to_string();
    let host = host.strip_suffix('.').unwrap_or(&host);
    (!host.is_empty()).then(|| host.to_owned())
}

const fn attestation_err(
    field: &'static str,
    reason: ProviderAttestationRejection,
) -> ProviderAttestationError {
    ProviderAttestationError { field, reason }
}

/// Checks a provider record's operator and host against its endpoint URL.
pub(super) fn check_provider_record_operator_and_host(
    role: ProviderRole,
    operator: &str,
    host: &str,
    url: &str,
) -> Result<(), ProviderAttestationError> {
    if operator.trim().is_empty() {
        return Err(attestation_err(
            role.operator_field(),
            ProviderAttestationRejection::EmptyOperator,
        ));
    }
    if !matches!(
        (normalized_record_host(host), provider_host(url)),
        (Some(record_host), Some(url_host)) if record_host == url_host
    ) {
        return Err(attestation_err(
            role.host_field(),
            ProviderAttestationRejection::HostMismatch {
                url_field: role.url_field(),
            },
        ));
    }
    Ok(())
}

/// Checks independence and distinct primary host for a secondary or oracle record.
pub(super) fn check_provider_record_independence(
    role: ProviderRole,
    independent_of_primary: bool,
    url: &str,
    primary_url: &str,
    requirements: ProtectionRequirements,
) -> Result<(), ProviderAttestationError> {
    if requirements.is_protected() && !independent_of_primary {
        return Err(attestation_err(
            role.independence_field(),
            ProviderAttestationRejection::IndependenceRequired,
        ));
    }
    if independent_of_primary && same_provider_host(url, primary_url) {
        return Err(attestation_err(
            role.url_field(),
            ProviderAttestationRejection::SamePrimaryHost {
                record_field: role.record_field(),
            },
        ));
    }
    Ok(())
}

/// Checks that a secondary or oracle record names an operator distinct from primary.
pub(super) fn check_provider_operator_distinct(
    role: ProviderRole,
    operator: &str,
    primary_operator: &str,
) -> Result<(), ProviderAttestationError> {
    if same_provider_operator(operator, primary_operator) {
        return Err(attestation_err(
            role.operator_field(),
            ProviderAttestationRejection::SharedOperator,
        ));
    }
    Ok(())
}

/// Refusal from validating a profile's URLs and provider records for one role.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RoleProviderValidationError {
    /// An endpoint URL breaks the profile's endpoint rule.
    #[error(transparent)]
    EndpointUrl(#[from] EndpointUrlError),
    /// A provider record breaks the protected provider rules.
    #[error(transparent)]
    ProviderAttestation(#[from] ProviderAttestationError),
}

impl RoleProviderValidationError {
    /// Maps this refusal to its operator-facing [`crate::error::ValidationError`].
    #[must_use]
    pub fn to_validation_error(&self, profile_name: &str) -> crate::error::ValidationError {
        match self {
            Self::EndpointUrl(error) => error.to_validation_error(),
            Self::ProviderAttestation(source) => {
                crate::error::ValidationError::ProviderAttestationInvalid {
                    name: profile_name.to_owned(),
                    source: source.clone(),
                }
            }
        }
    }
}

/// Validates endpoint URLs and protected provider records for one consumed role.
///
/// Always validates `profile.rpc_url`. For [`ProviderRole::Primary`],
/// `role_url` is ignored; on protected profiles, an existing
/// `[providers.primary]` record is checked against `profile.rpc_url` and an
/// absent one is accepted. For [`ProviderRole::Secondary`] and
/// [`ProviderRole::Oracle`], validates `role_url` and, on protected profiles,
/// requires both that role's record and `[providers.primary]` with independent
/// hosts and operators.
///
/// # Errors
/// Returns [`RoleProviderValidationError::EndpointUrl`] or
/// [`RoleProviderValidationError::ProviderAttestation`] on the first violation.
pub fn check_profile_role_provider(
    profile: &Profile,
    role: ProviderRole,
    role_url: &str,
) -> Result<(), RoleProviderValidationError> {
    use ProviderAttestationRejection as Reason;
    let requirements = profile.protection_requirements();
    check_endpoint_url_for_requirements("rpc_url", &profile.rpc_url, requirements)?;
    if role != ProviderRole::Primary {
        check_endpoint_url_for_requirements(role.url_field(), role_url, requirements)?;
    }
    if !requirements.is_protected() {
        return Ok(());
    }
    let providers = profile.providers.as_ref();
    let primary = providers.and_then(|p| p.primary.as_ref());
    if let Some(p) = primary {
        check_provider_record_operator_and_host(
            ProviderRole::Primary,
            &p.operator,
            &p.host,
            &profile.rpc_url,
        )?;
    }
    let record = match role {
        ProviderRole::Primary => return Ok(()),
        ProviderRole::Secondary => providers.and_then(|p| p.secondary.as_ref()),
        ProviderRole::Oracle => providers.and_then(|p| p.oracle.as_ref()),
    };
    let record = record.ok_or_else(|| {
        attestation_err(
            role.record_field(),
            Reason::MissingRecord {
                url_field: role.url_field(),
            },
        )
    })?;
    check_provider_record_operator_and_host(role, &record.operator, &record.host, role_url)?;
    check_provider_record_independence(
        role,
        record.independent_of_primary,
        role_url,
        &profile.rpc_url,
        requirements,
    )?;
    let primary = primary
        .ok_or_else(|| attestation_err("providers.primary", Reason::PrimaryRecordRequired))?;
    check_provider_operator_distinct(role, &record.operator, &primary.operator)?;
    Ok(())
}

/// The most bytes an RPC credential value may hold.
pub const MAX_RPC_CREDENTIAL_BYTES: usize = 1024;

/// Why an RPC credential value, or its use with an endpoint, is refused.
///
/// No variant holds any part of the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RpcCredentialDefect {
    /// The value is empty.
    #[error("is empty")]
    Empty,
    /// The value holds more than [`MAX_RPC_CREDENTIAL_BYTES`] bytes.
    #[error("is longer than 1024 bytes")]
    TooLong,
    /// The value holds a byte below 0x20 or the byte 0x7F.
    #[error("holds a control character")]
    ControlCharacter,
    /// The placement breaks the name rules of
    /// [`check_rpc_credential_placement`].
    #[error("names an invalid placement")]
    Placement,
    /// The endpoint URL carries a username or password.
    #[error("would travel with a username or password in the URL")]
    Userinfo,
    /// The value of a path placement is `.` or `..`.
    #[error("is only dots, which a URL path drops")]
    DotSegment,
}

/// Checks an RPC credential value: not empty, at most
/// [`MAX_RPC_CREDENTIAL_BYTES`] bytes, and no byte below 0x20 or equal to
/// 0x7F, checked in that order.
///
/// # Errors
///
/// Returns the first [`RpcCredentialDefect`] the value has:
/// [`RpcCredentialDefect::Empty`], [`RpcCredentialDefect::TooLong`], or
/// [`RpcCredentialDefect::ControlCharacter`].
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::{RpcCredentialDefect, check_rpc_credential_value};
///
/// assert!(check_rpc_credential_value("Bearer abc").is_ok());
/// assert_eq!(check_rpc_credential_value(""), Err(RpcCredentialDefect::Empty));
/// assert_eq!(check_rpc_credential_value("a\tb"), Err(RpcCredentialDefect::ControlCharacter));
/// ```
pub fn check_rpc_credential_value(value: &str) -> Result<(), RpcCredentialDefect> {
    if value.is_empty() {
        return Err(RpcCredentialDefect::Empty);
    }
    if value.len() > MAX_RPC_CREDENTIAL_BYTES {
        return Err(RpcCredentialDefect::TooLong);
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(RpcCredentialDefect::ControlCharacter);
    }
    Ok(())
}

/// Checks an RPC credential value for the placement that carries it.
///
/// The value passes [`check_rpc_credential_value`]. A path placement also
/// refuses `.` and `..`: a URL path drops both segments, so the request would
/// go out without the credential.
///
/// # Errors
///
/// Returns the first [`RpcCredentialDefect`] of
/// [`check_rpc_credential_value`], or [`RpcCredentialDefect::DotSegment`].
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::{
///     RpcCredentialDefect, RpcCredentialPlacement, check_placed_rpc_credential,
/// };
///
/// let path = RpcCredentialPlacement::Path {};
/// assert!(check_placed_rpc_credential("a.b", &path).is_ok());
/// assert_eq!(
///     check_placed_rpc_credential("..", &path),
///     Err(RpcCredentialDefect::DotSegment)
/// );
/// ```
pub fn check_placed_rpc_credential(
    value: &str,
    placement: &RpcCredentialPlacement,
) -> Result<(), RpcCredentialDefect> {
    check_rpc_credential_value(value)?;
    if matches!(placement, RpcCredentialPlacement::Path {}) && matches!(value, "." | "..") {
        return Err(RpcCredentialDefect::DotSegment);
    }
    Ok(())
}

/// Header names a credential placement may not use, compared ASCII
/// case-insensitively.
///
/// The JSON-RPC transport sets `Content-Type` and `Accept` and lets an added
/// header replace them. A `Host` header would route the request to another
/// virtual host than the attested one. The rest frame the HTTP message.
const TRANSPORT_HEADER_NAMES: [&str; 10] = [
    "host",
    "content-type",
    "content-length",
    "accept",
    "connection",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "keep-alive",
];

/// Whether `byte` is an RFC 9110 token character.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Checks the name of a credential placement.
///
/// A header name is non-empty, consists of RFC 9110 token characters, and is
/// none of the transport header names (`Host`, `Content-Type`,
/// `Content-Length`, `Accept`, `Connection`, `Transfer-Encoding`, `TE`,
/// `Trailer`, `Upgrade`, `Keep-Alive`, in any case). `Authorization` is
/// allowed. A query parameter name is non-empty and consists of ASCII
/// letters, digits, `-`, `.`, `_`, and `~`. A path placement has no name.
///
/// # Errors
///
/// Returns [`ProviderAttestationRejection::InvalidHeaderName`] or
/// [`ProviderAttestationRejection::InvalidQueryParameterName`].
pub fn check_rpc_credential_placement(
    placement: &RpcCredentialPlacement,
) -> Result<(), ProviderAttestationRejection> {
    match placement {
        RpcCredentialPlacement::Header { name } => {
            let valid = !name.is_empty()
                && name.bytes().all(is_token_byte)
                && !TRANSPORT_HEADER_NAMES
                    .iter()
                    .any(|reserved| reserved.eq_ignore_ascii_case(name));
            if valid {
                Ok(())
            } else {
                Err(ProviderAttestationRejection::InvalidHeaderName)
            }
        }
        RpcCredentialPlacement::Query { name } => {
            let valid = !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte));
            if valid {
                Ok(())
            } else {
                Err(ProviderAttestationRejection::InvalidQueryParameterName)
            }
        }
        RpcCredentialPlacement::Path {} => Ok(()),
    }
}

/// Checks the `service` and `account` of a credential reference: each is a
/// non-empty string of printable ASCII (bytes 0x20 to 0x7E) whose first and
/// last byte is not a space.
///
/// A space inside is allowed, because a profile name may contain one. The
/// rule keeps out control characters and non-ASCII letters that a credential
/// store could fold onto an ASCII name.
///
/// # Errors
///
/// Returns [`ProviderAttestationRejection::InvalidCredential`].
pub(super) fn check_rpc_credential_entry(
    entry: &KeyringEntryRef,
) -> Result<(), ProviderAttestationRejection> {
    let printable = |part: &str| {
        let bytes = part.as_bytes();
        !bytes.is_empty()
            && bytes.iter().all(|byte| (0x20..=0x7E).contains(byte))
            && bytes.first() != Some(&b' ')
            && bytes.last() != Some(&b' ')
    };
    if printable(&entry.service) && printable(&entry.account) {
        Ok(())
    } else {
        Err(ProviderAttestationRejection::InvalidCredential)
    }
}

/// The case-insensitive target name used by keyring stores that join both parts.
#[must_use]
pub fn keyring_entry_alias(entry: &KeyringEntryRef) -> String {
    format!("{}.{}", entry.account, entry.service).to_ascii_lowercase()
}

/// Derives the generation account beside an authenticated store's HMAC entry.
#[must_use]
pub fn generation_account(account: &str) -> String {
    format!("{account}-generation")
}

/// Returns the account of the MPP generation intent counter beside the HMAC
/// entry `account`.
#[must_use]
pub fn generation_intent_account(account: &str) -> String {
    intent_account(&generation_account(account))
}

/// Derives the intent counter account beside the committed counter account
/// `generation_account`.
#[must_use]
pub fn intent_account(generation_account: &str) -> String {
    format!("{generation_account}-intent")
}

/// The keyring account suffix of the policy pin beside the window-state key.
pub(super) const POLICY_PIN_SUFFIX: &str = "-policy-pin";

/// The keyring account suffix of the mainnet enablement nonce beside the
/// window-state key.
const PROTECTIONS_ENABLEMENT_SUFFIX: &str = "-mainnet-enablement";

/// The keyring account that holds the enrolled signer's identity record,
/// under the signer's own service.
pub const SIGNER_IDENTITY_ACCOUNT: &str = "enrolled-identity";

/// The keyring coordinate of the policy pin: the window-state key's service
/// and its account suffixed `-policy-pin`.
///
/// Derived from the coordinate itself, so an operator-overridden window-state
/// coordinate keeps its pin beside it.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::{KeyringEntryRef, policy_pin_entry_ref};
///
/// let window = KeyringEntryRef::default_policy_window_state_key("alice");
/// let pin = policy_pin_entry_ref(&window);
/// assert_eq!(pin.service, "stellar-agent-policy-window-alice");
/// assert_eq!(pin.account, "default-policy-pin");
/// ```
#[must_use]
pub fn policy_pin_entry_ref(window_key: &KeyringEntryRef) -> KeyringEntryRef {
    KeyringEntryRef::new(
        window_key.service.clone(),
        format!("{}{POLICY_PIN_SUFFIX}", window_key.account),
    )
}

/// The spent rule approval coordinate beside the attestation key.
///
/// The service matches the attestation key and the account has the suffix
/// `-rule-approvals-spent`, including for operator-overridden coordinates.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::{KeyringEntryRef, rule_approval_spent_entry_ref};
/// let key = KeyringEntryRef::default_attestation_key("unit");
/// let spent = rule_approval_spent_entry_ref(&key);
/// assert_eq!(spent.service, "stellar-agent-attestation-unit");
/// assert_eq!(spent.account, "default-rule-approvals-spent");
/// ```
#[must_use]
pub fn rule_approval_spent_entry_ref(attestation_key: &KeyringEntryRef) -> KeyringEntryRef {
    KeyringEntryRef::new(
        attestation_key.service.clone(),
        format!("{}-rule-approvals-spent", attestation_key.account),
    )
}

/// The keyring coordinate of the mainnet enablement nonce: the window-state
/// key's service and its account suffixed `-mainnet-enablement`.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::{KeyringEntryRef, protections_enablement_entry_ref};
///
/// let window = KeyringEntryRef::default_policy_window_state_key("alice");
/// let nonce = protections_enablement_entry_ref(&window);
/// assert_eq!(nonce.service, "stellar-agent-policy-window-alice");
/// assert_eq!(nonce.account, "default-mainnet-enablement");
/// ```
#[must_use]
pub fn protections_enablement_entry_ref(window_key: &KeyringEntryRef) -> KeyringEntryRef {
    KeyringEntryRef::new(
        window_key.service.clone(),
        format!("{}{PROTECTIONS_ENABLEMENT_SUFFIX}", window_key.account),
    )
}

/// The keyring coordinate of the enrolled signer's identity record: the
/// signer's service and the account [`SIGNER_IDENTITY_ACCOUNT`].
///
/// The record holds the enrolled public key, role, profile, chain and owner
/// binding, never the seed. The seed stays at the signer coordinate itself.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::{KeyringEntryRef, signer_identity_entry_ref};
///
/// let signer = KeyringEntryRef::default_signer("alice");
/// let identity = signer_identity_entry_ref(&signer);
/// assert_eq!(identity.service, "stellar-agent-signer-alice");
/// assert_eq!(identity.account, "enrolled-identity");
/// ```
#[must_use]
pub fn signer_identity_entry_ref(signer: &KeyringEntryRef) -> KeyringEntryRef {
    KeyringEntryRef::new(signer.service.clone(), SIGNER_IDENTITY_ACCOUNT)
}

/// Whether a credential reference names a keyring entry another wallet key
/// uses or that lies in a wallet key namespace.
///
/// `wallet_refs` are the profile's wallet key references. The entry is
/// reserved when any of these holds:
///
/// - its ASCII-lowercased `account.service` equals that form of a wallet key
///   reference, which covers a store that names an entry by joining account
///   and service with a `.`;
/// - its service equals a wallet key reference's service, ASCII
///   case-insensitively, which covers accounts derived from that service;
/// - a `.`-separated part of the lowercased `account.service`, trimmed of
///   spaces, starts with `stellar-agent-` but not with `stellar-agent-rpc-`.
///
/// Another provider record's credential is no wallet key reference, so two
/// roles may name the same entry.
#[must_use]
pub(super) fn rpc_credential_entry_is_reserved(
    entry: &KeyringEntryRef,
    wallet_refs: &[&KeyringEntryRef],
) -> bool {
    let candidate = keyring_entry_alias(entry);
    if wallet_refs
        .iter()
        .any(|wallet| keyring_entry_alias(wallet) == candidate)
    {
        return true;
    }
    if wallet_refs
        .iter()
        .any(|wallet| wallet.service.eq_ignore_ascii_case(&entry.service))
    {
        return true;
    }
    candidate
        .split('.')
        .map(|part| part.trim_matches(' '))
        .any(|part| {
            part.starts_with(WALLET_SERVICE_NAMESPACE)
                && !part.starts_with(RPC_CREDENTIAL_SERVICE_PREFIX)
        })
}

/// Whether the URL's host is a loopback address: `localhost`, an IPv4
/// address in `127.0.0.0/8`, or `[::1]`.
fn is_loopback_endpoint(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

/// Checks the endpoint URL of a role whose record names a credential, in
/// this order: the URL carries no username and no password, it uses
/// `https` unless its host is a loopback address, and a query placement's
/// name repeats no parameter of the URL's query, compared byte for byte
/// after decoding.
/// This pure check accesses no wallet file, secret, client or request and runs in
/// acceptance preflight before credential resolution.
///
/// # Errors
///
/// Returns [`ProviderAttestationRejection::UserinfoWithCredential`] or
/// [`ProviderAttestationRejection::InsecureCredentialEndpoint`] on the role's
/// URL field, or [`ProviderAttestationRejection::InvalidQueryParameterName`]
/// on the placement name. A URL that does not parse refuses as insecure.
pub fn check_rpc_credential_endpoint(
    role: ProviderRole,
    url: &str,
    placement: &RpcCredentialPlacement,
) -> Result<(), ProviderAttestationError> {
    // An unparseable URL cannot establish an HTTPS endpoint.
    let Ok(parsed) = Url::parse(url) else {
        return Err(attestation_err(
            role.url_field(),
            ProviderAttestationRejection::InsecureCredentialEndpoint,
        ));
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(attestation_err(
            role.url_field(),
            ProviderAttestationRejection::UserinfoWithCredential,
        ));
    }
    if parsed.scheme() != "https" && !is_loopback_endpoint(&parsed) {
        return Err(attestation_err(
            role.url_field(),
            ProviderAttestationRejection::InsecureCredentialEndpoint,
        ));
    }
    if let RpcCredentialPlacement::Query { name } = placement
        && parsed.query_pairs().any(|(key, _)| key == name.as_str())
    {
        return Err(attestation_err(
            role.placement_name_field(),
            ProviderAttestationRejection::InvalidQueryParameterName,
        ));
    }
    Ok(())
}

/// Runs the profile loader's credential checks for a provider record of
/// `role` that names `credential` and `placement`, against the role's
/// endpoint URL `role_url` and the profile's wallet key references
/// `wallet_refs`.
///
/// The checks run in the loader's order: the reference bytes
/// ([`check_rpc_credential_entry`]), the placement name
/// ([`check_rpc_credential_placement`]), the reserved-entry rule
/// ([`rpc_credential_entry_is_reserved`]), and the endpoint rules
/// ([`check_rpc_credential_endpoint`]). A command that writes a record runs
/// this first, so it never writes a record the loader refuses.
///
/// # Errors
///
/// Returns the first refusal as a [`ProviderAttestationError`] naming the
/// field.
pub(super) fn check_provider_credential(
    role: ProviderRole,
    credential: &KeyringEntryRef,
    placement: &RpcCredentialPlacement,
    role_url: &str,
    wallet_refs: &[&KeyringEntryRef],
) -> Result<(), ProviderAttestationError> {
    check_rpc_credential_entry(credential)
        .map_err(|reason| attestation_err(role.credential_field(), reason))?;
    check_rpc_credential_placement(placement)
        .map_err(|reason| attestation_err(role.placement_name_field(), reason))?;
    if rpc_credential_entry_is_reserved(credential, wallet_refs) {
        return Err(attestation_err(
            role.credential_field(),
            ProviderAttestationRejection::ReservedCredentialEntry,
        ));
    }
    check_rpc_credential_endpoint(role, role_url, placement)
}

/// A refused provider field and its repair, containing no rejected values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("profile field `{field}` {reason}")]
pub struct ProviderAttestationError {
    /// Static name of the refused field.
    pub field: &'static str,
    /// The failed check and its repair.
    pub reason: ProviderAttestationRejection,
}

/// Provider validation failures containing only fixed field names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProviderAttestationRejection {
    /// The container is malformed or holds an unsupported role.
    #[error(
        "must hold only the `primary`, `secondary`, and `oracle` tables; remove any other \
         key under `providers` in the profile file"
    )]
    InvalidContainer,
    /// A role record has unknown fields or incorrect field types.
    #[error(
        "must be a table holding only this record's fields; correct the table and its \
         fields in the profile file"
    )]
    InvalidShape,
    /// The primary record carries an independence assertion.
    #[error("does not apply to the primary record; remove it from the profile file")]
    PrimaryIndependence,
    /// A record names a credential without a placement, or the reverse.
    #[error(
        "needs `{missing_field}` in the same record; add it, or remove this field, in the \
         profile file"
    )]
    IncompleteCredential {
        /// Static name of the absent sibling field.
        missing_field: &'static str,
    },
    /// The credential reference is not a well-formed keyring entry name.
    #[error(
        "must be a table with exactly the keys `service` and `account`, each a non-empty \
         string of printable ASCII without leading or trailing spaces; correct it in the \
         profile file"
    )]
    InvalidCredential,
    /// The placement table is malformed.
    #[error(
        "must be a table with kind = \"header\" or kind = \"query\" and a `name`, or \
         kind = \"path\" alone; correct it in the profile file"
    )]
    InvalidPlacement,
    /// A header placement names an invalid or transport-owned header.
    #[error(
        "must be an HTTP header name of letters, digits, and !#$%&'*+-.^_`|~ that the \
         transport does not set itself; correct it in the profile file"
    )]
    InvalidHeaderName,
    /// A query placement names an invalid or repeated parameter.
    #[error(
        "must use only ASCII letters, digits, '-', '.', '_', and '~' and must not repeat a \
         parameter of the endpoint URL; correct it in the profile file"
    )]
    InvalidQueryParameterName,
    /// The credential reference names a wallet key's keyring entry.
    #[error(
        "names a keyring entry that another wallet key uses or that lies in a wallet key \
         namespace; choose a service and account of their own, for example a service \
         starting with `stellar-agent-rpc-`, in the profile file"
    )]
    ReservedCredentialEntry,
    /// A record has no corresponding endpoint.
    #[error(
        "has no configured endpoint; set `{url_field}` or remove this provider table \
         in the profile file"
    )]
    UrlRequired {
        /// Static name of the endpoint field.
        url_field: &'static str,
    },
    /// A protected profile endpoint has no corresponding record.
    #[error(
        "is required on a protected profile while `{url_field}` is set; add this table with \
         operator, host, and independent_of_primary = true in the profile file"
    )]
    MissingRecord {
        /// Static name of the endpoint field.
        url_field: &'static str,
    },
    /// The operator is absent or whitespace-only.
    #[error(
        "must name the organization that runs the endpoint; set a non-empty operator \
         in the profile file"
    )]
    EmptyOperator,
    /// The record's host differs from its endpoint's host.
    #[error(
        "must equal the host of `{url_field}`; correct the host in the profile file, \
         or the endpoint URL where it is set"
    )]
    HostMismatch {
        /// Static name of the endpoint field.
        url_field: &'static str,
    },
    /// An endpoint whose record names a credential carries userinfo.
    #[error(
        "carries a username or password while its provider record names a credential; \
         remove one of them in the profile file or the environment overlay"
    )]
    UserinfoWithCredential,
    /// An endpoint whose record names a credential uses plain http.
    #[error(
        "must use https while its provider record names a credential (a loopback host may \
         use http); correct the URL in the profile file or the environment overlay"
    )]
    InsecureCredentialEndpoint,
    /// A protected profile record does not attest independence.
    #[error(
        "must be true on a protected profile; confirm separate administration from the primary, \
         then set this field in the profile file"
    )]
    IndependenceRequired,
    /// An asserted independent role shares the primary host.
    #[error(
        "has the same provider host as `rpc_url`; choose an independently \
         administered endpoint on another host and update `{record_field}` in the profile file"
    )]
    SamePrimaryHost {
        /// Static name of the provider table.
        record_field: &'static str,
    },
    /// A protected profile with a second endpoint has no primary record.
    #[error(
        "is required on a protected profile while `secondary_rpc_url` or `oracle_provider_url` is set; \
         add this table with operator and host in the profile file"
    )]
    PrimaryRecordRequired,
    /// A protected profile secondary or oracle record names the primary's operator.
    #[error(
        "names the operator of the primary endpoint; on a protected profile this endpoint needs another \
         operator: choose such an endpoint, or correct the operator, in the profile file"
    )]
    SharedOperator,
}

/// A profile endpoint field that breaks the endpoint rule of
/// [`check_endpoint_url_for_requirements`].
///
/// Names the field and the check it failed.  Neither `Display` nor `Debug`
/// echoes the URL or any part of it: the URL may carry a credential.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("profile field `{field}` {reason}")]
pub struct EndpointUrlError {
    /// The profile field that holds the refused URL.
    pub field: &'static str,
    /// The check the URL failed.
    pub reason: EndpointUrlRejection,
}

impl EndpointUrlError {
    /// Maps this URL error to `validation.config_invalid` with fixed field and
    /// rule text, omitting the URL, userinfo, query, and parser diagnostic.
    #[must_use]
    pub fn to_validation_error(&self) -> crate::error::ValidationError {
        let summary = match self.reason {
            EndpointUrlRejection::Unparseable(_) => "is not a valid URL",
            EndpointUrlRejection::UnsupportedScheme => "must be an http or https URL",
            EndpointUrlRejection::ProtectedRequiresHttps => {
                "must be an https URL on a protected profile"
            }
            EndpointUrlRejection::ProtectedCredentialInUrl => {
                "carries a username or password, which a protected profile does not accept"
            }
        };
        crate::error::ValidationError::ConfigInvalid {
            component: "profile",
            reason: format!("profile field `{}` {summary}", self.field),
        }
    }
}

/// The check an endpoint URL failed; see [`check_endpoint_url_for_requirements`].
///
/// No variant holds any part of the refused URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EndpointUrlRejection {
    /// The value does not parse as an absolute URL.  The parse error names
    /// the syntax problem and holds no part of the input.
    #[error("is not a valid URL ({0})")]
    Unparseable(url::ParseError),
    /// The scheme is neither `http` nor `https`.
    #[error("must be an http or https URL")]
    UnsupportedScheme,
    /// A protected profile endpoint uses a scheme other than `https`.
    #[error("must be an https URL on a protected profile")]
    ProtectedRequiresHttps,
    /// A protected profile endpoint carries a username or a password.
    #[error(
        "carries a username or password, which a protected profile does not accept; \
         remove the userinfo from the URL in the profile file"
    )]
    ProtectedCredentialInUrl,
}

// ─────────────────────────────────────────────────────────────────────────────
// ProfileBuilder
// ─────────────────────────────────────────────────────────────────────────────

/// Builder for [`Profile`] values used in tests and the loader.
///
/// Obtain a builder via [`Profile::builder_testnet`] or
/// [`Profile::builder_mainnet`].
#[must_use]
pub struct ProfileBuilder {
    chain_id: Caip2,
    protections: Option<ProtectionSetting>,
    rpc_url: String,
    network_passphrase: String,
    mcp_signer_default: KeyringEntryRef,
    mcp_nonce_key_alias: KeyringEntryRef,
    cross_check_threshold_stroops: u64,
    cross_check_thresholds: CrossCheckThresholds,
    classic_fee_per_op_stroops: Option<u32>,
    classic_max_fee_per_op_stroops: Option<u32>,
    submit_timeout_seconds: Option<u64>,
    audit_log_path: Option<PathBuf>,
    mcp_disabled: bool,
    audit_log_hash_chain_key_id: KeyringEntryRef,
    policy_owner_key_id: KeyringEntryRef,
    attestation_key_id: KeyringEntryRef,
    counterparty_cache_key_id: KeyringEntryRef,
    policy_window_state_key_id: KeyringEntryRef,
    oracle_provider_url: Option<Url>,
    providers: Option<Providers>,
    policy: PolicyConfig,
    wallet: WalletConfig,
    smart_account_max_context_rule_scan_id: Option<u32>,
    session_rule_max_horizon_ledgers: Option<u32>,
    secondary_rpc_url: Option<String>,
    profile_name: String,
}

impl ProfileBuilder {
    /// Shared default initialization for both chain builders.
    fn for_chain(
        chain_id: Caip2,
        rpc_url: String,
        signer: KeyringEntryRef,
        nonce: KeyringEntryRef,
    ) -> Self {
        let derived_name = signer.account.clone();
        Self {
            chain_id,
            protections: None,
            rpc_url,
            network_passphrase: chain_id.network_passphrase().to_owned(),
            mcp_signer_default: signer,
            mcp_nonce_key_alias: nonce,
            cross_check_threshold_stroops: MINIMUM_FLOOR,
            cross_check_thresholds: CrossCheckThresholds::default(),
            classic_fee_per_op_stroops: None,
            classic_max_fee_per_op_stroops: None,
            submit_timeout_seconds: None,
            audit_log_path: None,
            mcp_disabled: false,
            audit_log_hash_chain_key_id: KeyringEntryRef::default_audit_key(&derived_name),
            policy_owner_key_id: KeyringEntryRef::default_owner_key(&derived_name),
            attestation_key_id: KeyringEntryRef::default_attestation_key(&derived_name),
            counterparty_cache_key_id: KeyringEntryRef::default_counterparty_key(&derived_name),
            policy_window_state_key_id: KeyringEntryRef::default_policy_window_state_key(
                &derived_name,
            ),
            oracle_provider_url: None,
            providers: None,
            policy: PolicyConfig::default(),
            wallet: WalletConfig::default(),
            smart_account_max_context_rule_scan_id: None,
            session_rule_max_horizon_ledgers: None,
            secondary_rpc_url: None,
            profile_name: derived_name,
        }
    }

    /// Sets or clears the stored protection level.
    ///
    /// The builder does not validate the combination of chain and setting;
    /// the loader and `profile init` refuse `Standard` on mainnet.
    #[must_use = "builder setters return the updated builder by value"]
    pub fn protections(mut self, setting: impl Into<Option<ProtectionSetting>>) -> Self {
        self.protections = setting.into();
        self
    }

    /// Re-derives the v2 keyring entry references from an explicit profile name.
    ///
    /// Use this when the profile name differs from the `signer_account` value
    /// that was passed to [`Profile::builder_testnet`] or
    /// [`Profile::builder_mainnet`].
    ///
    /// # Examples
    ///
    /// ```
    /// # #[serial_test::serial]
    /// # fn main() {
    /// # let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    /// # let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    /// use stellar_agent_core::profile::schema::Profile;
    ///
    /// let p = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
    ///     .with_profile_name("my-named-profile")
    ///     .build();
    /// assert_eq!(
    ///     p.audit_log_hash_chain_key_id.service,
    ///     "stellar-agent-audit-my-named-profile"
    /// );
    /// # }
    /// ```
    #[must_use = "builder setters return the updated builder by value"]
    pub fn with_profile_name(mut self, profile_name: impl AsRef<str>) -> Self {
        let name = profile_name.as_ref();
        self.audit_log_hash_chain_key_id = KeyringEntryRef::default_audit_key(name);
        self.policy_owner_key_id = KeyringEntryRef::default_owner_key(name);
        self.attestation_key_id = KeyringEntryRef::default_attestation_key(name);
        self.counterparty_cache_key_id = KeyringEntryRef::default_counterparty_key(name);
        self.policy_window_state_key_id = KeyringEntryRef::default_policy_window_state_key(name);
        self.profile_name = name.to_owned();
        self
    }

    /// Overrides the RPC URL.
    #[must_use = "builder setters return the updated builder by value"]
    pub fn rpc_url(mut self, url: impl Into<String>) -> Self {
        self.rpc_url = url.into();
        self
    }

    /// Overrides the cross-check threshold, in stroops.
    #[must_use = "builder setters return the updated builder by value"]
    pub fn cross_check_threshold_stroops(mut self, threshold: u64) -> Self {
        self.cross_check_threshold_stroops = threshold;
        self
    }

    /// Overrides the classic-operation base fee, in stroops per operation.
    #[must_use = "builder setters return the updated builder by value"]
    pub fn classic_fee_per_op_stroops(mut self, fee_per_op_stroops: Option<u32>) -> Self {
        self.classic_fee_per_op_stroops = fee_per_op_stroops;
        self
    }

    /// Overrides the classic-operation maximum fee, in stroops per operation.
    #[must_use = "builder setters return the updated builder by value"]
    pub fn classic_max_fee_per_op_stroops(mut self, cap_per_op_stroops: Option<u32>) -> Self {
        self.classic_max_fee_per_op_stroops = cap_per_op_stroops;
        self
    }

    /// Overrides the audit-log path.
    #[must_use = "builder setters return the updated builder by value"]
    pub fn audit_log_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.audit_log_path = Some(path.into());
        self
    }

    /// Sets `mcp_disabled = true`.
    #[must_use = "builder setters return the updated builder by value"]
    pub fn mcp_disabled(mut self) -> Self {
        self.mcp_disabled = true;
        self
    }

    /// Overrides the oracle-provider URL (for high-value RPC cross-check).
    #[must_use = "builder setters return the updated builder by value"]
    pub fn oracle_provider_url(mut self, url: impl Into<Option<Url>>) -> Self {
        self.oracle_provider_url = url.into();
        self
    }

    /// Overrides the policy configuration.
    #[must_use = "builder setters return the updated builder by value"]
    pub fn policy(mut self, policy: PolicyConfig) -> Self {
        self.policy = policy;
        self
    }

    /// Sets `policy.engine = Noop` on this builder.
    ///
    /// Use this when:
    ///
    /// - (a) An operator explicitly chooses the `Noop` engine for a
    ///   freshly-built profile, so that it needs no owner key and no signed
    ///   policy file.
    /// - (b) The loader fallback synthesises a first-run testnet profile that
    ///   must run without an owner-key keyring entry.  Since
    ///   `PolicyEngineKind::default()` is `V1`, `WalletServer::new` would
    ///   otherwise fail with `BuildRegistryError::OwnerKeyAbsent` on first run
    ///   before any profile file has been created.
    ///
    /// Calling this method opts the profile out of `PolicyEngineV1` rule
    /// evaluation.  `NoopPolicyEngine` enforces only one refusal (destructive
    /// operations on a protected profile); it does NOT
    /// evaluate per-tx caps, per-period caps, counterparty allowlists,
    /// oracle staleness, or owner-signature validation.  Use this method only
    /// when the `Noop` contract is sufficient for the deployment: see
    /// [`crate::policy::v1`] for the V1 evaluator's typed criteria.
    ///
    /// Returns the builder by value to preserve the chained-builder idiom.
    ///
    /// This helper also avoids the `#[non_exhaustive]` struct-literal
    /// restriction on [`PolicyConfig`] when constructing from outside the
    /// defining crate.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[serial_test::serial]
    /// # fn main() {
    /// # let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    /// # let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    /// use stellar_agent_core::profile::schema::{Profile, PolicyEngineKind};
    ///
    /// let p = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
    ///     .with_noop_engine()
    ///     .build();
    /// assert_eq!(p.policy.engine, PolicyEngineKind::Noop);
    /// # }
    /// ```
    #[must_use = "builder setters return the updated builder by value"]
    pub fn with_noop_engine(mut self) -> Self {
        self.policy.engine = PolicyEngineKind::Noop;
        self
    }

    /// Overrides the `policy.engine` field to the supplied [`PolicyEngineKind`].
    ///
    /// [`Self::with_noop_engine`] sets the Noop engine.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[serial_test::serial]
    /// # fn main() {
    /// # let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    /// # let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    /// use stellar_agent_core::profile::schema::{Profile, PolicyEngineKind};
    ///
    /// let p = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
    ///     .policy_engine(PolicyEngineKind::V1)
    ///     .build();
    /// assert_eq!(p.policy.engine, PolicyEngineKind::V1);
    /// # }
    /// ```
    #[must_use = "builder setters return the updated builder by value"]
    pub fn policy_engine(mut self, kind: PolicyEngineKind) -> Self {
        self.policy.engine = kind;
        self
    }

    /// Overrides the wallet (mlock + unlock-window) configuration.
    #[must_use = "builder setters return the updated builder by value"]
    pub fn wallet(mut self, wallet: WalletConfig) -> Self {
        self.wallet = wallet;
        self
    }

    /// Overrides `session_rule_max_horizon_ledgers`.
    ///
    /// Sets the maximum session-rule lookahead window in ledgers.  Values
    /// exceeding `UPPER_BOUND_HORIZON_LEDGERS` (10,000) are rejected at
    /// profile-load; this setter does not validate the bound (the loader does).
    #[must_use = "builder setters return the updated builder by value"]
    pub fn session_rule_max_horizon_ledgers(mut self, ledgers: Option<u32>) -> Self {
        self.session_rule_max_horizon_ledgers = ledgers;
        self
    }

    /// Sets the secondary (trust-anchor) RPC URL for cross-RPC multicall
    /// verification.
    ///
    /// When set, the multicall submit path fetches the on-chain WASM hash of
    /// the multicall registry entry from both the primary and secondary RPC
    /// nodes and asserts byte-exact agreement before allowing the bundle to
    /// proceed.  The URL is redacted in [`Debug`] output.
    ///
    /// Pass `None` (or `impl Into<Option<String>>` resolving to `None`) to
    /// clear a previously set value.
    ///
    /// [`Debug`]: std::fmt::Debug
    #[must_use = "builder setters return the updated builder by value"]
    pub fn secondary_rpc_url(mut self, url: impl Into<Option<String>>) -> Self {
        self.secondary_rpc_url = url.into();
        self
    }

    /// Sets or clears the primary provider record, preserving the other roles.
    pub fn primary_provider(mut self, record: impl Into<Option<PrimaryProviderRecord>>) -> Self {
        let providers = self.providers.get_or_insert_with(Providers::default);
        providers.primary = record.into();
        self.clear_empty_providers();
        self
    }

    /// Sets or clears the secondary provider attestation, preserving the other roles.
    pub fn secondary_provider(mut self, record: impl Into<Option<ProviderRecord>>) -> Self {
        let providers = self.providers.get_or_insert_with(Providers::default);
        providers.secondary = record.into();
        self.clear_empty_providers();
        self
    }

    /// Sets or clears the oracle provider attestation, preserving the other roles.
    pub fn oracle_provider(mut self, record: impl Into<Option<ProviderRecord>>) -> Self {
        let providers = self.providers.get_or_insert_with(Providers::default);
        providers.oracle = record.into();
        self.clear_empty_providers();
        self
    }

    /// Drops the provider container once no role holds a record.
    fn clear_empty_providers(&mut self) {
        if self.providers.as_ref().is_some_and(|providers| {
            providers.primary.is_none()
                && providers.secondary.is_none()
                && providers.oracle.is_none()
        }) {
            self.providers = None;
        }
    }

    /// Builds the [`Profile`], using the default audit-log path if not set.
    ///
    /// If `audit_log_path` was not supplied via [`ProfileBuilder::audit_log_path`],
    /// the method resolves the per-profile location via
    /// [`default_audit_log_path_for`]. Production retains the relative fallback
    /// when the OS-conventional directory cannot be determined.
    ///
    /// # Panics
    /// Isolated builds require a marked home when the audit path is not supplied.
    pub fn build(self) -> Profile {
        // Unset audit_log_path resolves to the PER-PROFILE location the
        // field's contract documents (`<root>/audit/<name>.jsonl`), never a
        // host-global shared file: hash-chained logs from unrelated profiles
        // must not interleave.
        let audit_log_path = self
            .audit_log_path
            .unwrap_or_else(|| default_audit_log_path_for(&self.profile_name));
        let version = ProtectionRequirements::derive(self.chain_id, self.protections).map_or(
            STANDARD_SCHEMA_VERSION,
            ProtectionRequirements::schema_version,
        );
        Profile {
            overlaid_fields: Vec::new(),
            version,
            chain_id: self.chain_id,
            protections: self.protections,
            rpc_url: self.rpc_url,
            network_passphrase: self.network_passphrase,
            mcp_signer_default: self.mcp_signer_default,
            mcp_nonce_key_alias: self.mcp_nonce_key_alias,
            cross_check_threshold_stroops: self.cross_check_threshold_stroops,
            cross_check_thresholds: self.cross_check_thresholds,
            classic_fee_per_op_stroops: self.classic_fee_per_op_stroops,
            classic_max_fee_per_op_stroops: self.classic_max_fee_per_op_stroops,
            submit_timeout_seconds: self.submit_timeout_seconds,
            audit_log_path,
            mcp_disabled: self.mcp_disabled,
            audit_log_hash_chain_key_id: self.audit_log_hash_chain_key_id,
            policy_owner_key_id: self.policy_owner_key_id,
            attestation_key_id: self.attestation_key_id,
            counterparty_cache_key_id: self.counterparty_cache_key_id,
            oracle_provider_url: self.oracle_provider_url,
            providers: self.providers,
            policy: self.policy,
            wallet: self.wallet,
            smart_account_max_context_rule_scan_id: self.smart_account_max_context_rule_scan_id,
            session_rule_max_horizon_ledgers: self.session_rule_max_horizon_ledgers,
            secondary_rpc_url: self.secondary_rpc_url,
            // Pool not yet initialised in newly-built profiles.
            pool_master_key_id: None,
            pool_config: None,
            pool_initialization: None,
            // Remote approval is off by default; the operator opts in by
            // writing a `[remote_approval]` block to the profile TOML.
            remote_approval: None,
            // Served pages are neutral by default; the operator opts in by
            // writing a `[served_pages]` block to the profile TOML.
            served_pages: None,
            policy_window_state_key_id: self.policy_window_state_key_id,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// OS-conventional state directory helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Error returned when the OS-conventional state directory cannot be
/// determined.
#[derive(Debug, thiserror::Error)]
#[error("could not determine OS-conventional state directory for stellar-agent")]
pub struct StateDirError;

/// Returns the canonical OS-conventional data root under which every
/// `stellar-agent` wallet-state subsystem stores its files.
///
/// Every per-subsystem path helper below joins a subsystem-specific leaf
/// (`profiles`, `policies`, `audit`, `policy`, `networks.toml`, ...) onto this
/// root; none derives `directories::ProjectDirs`/`BaseDirs` independently. A
/// crate that cannot depend on `stellar-agent-core` without introducing a
/// dependency cycle (`stellar-agent-headless-keyring`) replicates this derivation.
/// A source test pins the identical provider calls without resolving real directories.
///
/// Isolated builds require an absolute, marked `STELLAR_AGENT_HOME` directory and never consult the platform resolver.
///
/// Platform roots (`directories` v6.0.0; verified against
/// `directories-6.0.0/src/{lin,mac,win}.rs`: `ProjectDirs::from("", "Soneso",
/// "stellar-agent").data_local_dir()`):
///
/// - Linux: `$XDG_DATA_HOME/stellar-agent` (default
///   `~/.local/share/stellar-agent`). The `organization` qualifier
///   (`"Soneso"`) is dropped by `directories` on Linux: only `application`
///   (`"stellar-agent"`) appears in the path.
/// - macOS: `~/Library/Application Support/Soneso.stellar-agent`.
/// - Windows: `%LOCALAPPDATA%\Soneso\stellar-agent\data`.
///
/// # Errors
///
/// Returns [`StateDirError`] when the platform directories library cannot
/// determine the user's data-local directory (rare; CI containers without
/// `$HOME`).
/// Isolated builds also return this error when the sandbox is missing or invalid.
pub fn canonical_data_root() -> Result<PathBuf, StateDirError> {
    #[cfg(any(test, feature = "test-helpers"))]
    {
        let root = std::env::var_os("STELLAR_AGENT_HOME")
            .map(PathBuf::from)
            .ok_or(StateDirError)?;
        marked_sandbox(&root).then_some(root).ok_or(StateDirError)
    }
    #[cfg(not(any(test, feature = "test-helpers")))]
    production_data_root()
}

#[cfg(not(any(test, feature = "test-helpers")))]
fn production_data_root() -> Result<PathBuf, StateDirError> {
    let dirs =
        directories::ProjectDirs::from("", "Soneso", "stellar-agent").ok_or(StateDirError)?;
    Ok(dirs.data_local_dir().to_path_buf())
}

/// Identifies symbolic links and Windows reparse points, including junctions.
/// Pass metadata obtained without following the path's leaf.
#[must_use]
pub fn is_link(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Windows File Attribute Constants: FILE_ATTRIBUTE_REPARSE_POINT.
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

#[cfg(any(test, feature = "test-helpers"))]
fn ordinary_metadata(path: &std::path::Path) -> Option<std::fs::Metadata> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    (!is_link(&meta)).then_some(meta)
}

#[cfg(any(test, feature = "test-helpers"))]
fn marked_sandbox(path: &std::path::Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
        && ordinary_metadata(path).is_some_and(|meta| meta.is_dir())
        && ordinary_metadata(&path.join(".stellar-agent-test-sandbox"))
            .is_some_and(|meta| meta.is_file())
}

/// Returns an environment override confined to a marked fixture directory.
#[cfg(any(test, feature = "test-helpers"))]
#[must_use]
pub fn sandboxed_override(variable: &str) -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os(variable)?);
    if !path.is_absolute()
        || path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return None;
    }
    for ancestor in path.ancestors() {
        match std::fs::symlink_metadata(ancestor) {
            Ok(_) if ordinary_metadata(ancestor).is_none() => return None,
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return None,
            _ => {}
        }
        if marked_sandbox(ancestor) {
            return Some(path);
        }
    }
    None
}

/// Returns the OS-conventional audit-log file path for `profile_name`.
///
/// `<canonical_data_root>/audit/<profile_name>.jsonl`: see
/// [`canonical_data_root`] for the per-platform root.
///
/// Production falls back to `./stellar-agent/audit/<profile_name>.jsonl` if the
/// canonical root cannot be determined (rare; CI containers without `$HOME`).
/// Isolated builds panic when the marked sandbox is missing.
///
/// `profile_name` is normalised to a filename-safe stem before `.jsonl` is
/// appended. ASCII letters, digits, `-`, and `_` are preserved; all other
/// characters become `_`. Empty input uses `default`. Windows-reserved device
/// stems such as `CON`, `PRN`, `AUX`, `NUL`, `COM1`, and `LPT1` are prefixed
/// with `_`.
///
/// Used by audit-writer registry construction that needs the per-profile
/// path convention from one public schema-level helper.
///
/// # Panics
/// Isolated builds panic when the marked sandbox is missing.
#[must_use]
pub fn default_audit_log_path_for(profile_name: &str) -> PathBuf {
    default_profile_state_path("audit", profile_name, "jsonl")
}

/// Returns the OS-conventional policy-window-state file path for
/// `profile_name`.
///
/// `<canonical_data_root>/policy/<profile_name>.window`: see
/// [`canonical_data_root`] for the per-platform root (mirroring
/// [`default_audit_log_path_for`]'s per-profile file-naming convention (same
/// `profile_name` sanitisation) with a sibling `policy/` leaf distinct from
/// the `policies/` directory [`default_policy_dir`] returns for signed policy
/// rule-set TOML files): this path holds accumulated runtime window state,
/// not policy configuration.
///
/// In isolated builds this joins the marked `STELLAR_AGENT_HOME` root;
/// see [`canonical_data_root`].
///
/// # Panics
/// Isolated builds panic when the marked sandbox is missing.
#[must_use]
pub fn default_policy_window_state_path_for(profile_name: &str) -> PathBuf {
    default_profile_state_path("policy", profile_name, "window")
}

#[allow(
    clippy::panic,
    reason = "isolated wallet paths require a marked sandbox"
)]
fn default_profile_state_path(subdir: &str, profile_name: &str, ext: &str) -> PathBuf {
    canonical_data_root()
        .ok()
        .map(|root| profile_state_path(&root, subdir, profile_name, ext))
        .unwrap_or_else(|| {
            #[cfg(any(test, feature = "test-helpers"))]
            panic!("STELLAR_AGENT_TEST_STORAGE_ISOLATED: wallet state requires a marked STELLAR_AGENT_HOME");
            #[cfg(not(any(test, feature = "test-helpers")))]
            PathBuf::from(format!("stellar-agent/{subdir}")).join(format!("{}.{ext}", audit_log_file_stem(profile_name)))
        })
}

/// Derives a profile state path beneath the supplied root using the shared file stem.
#[must_use]
pub fn profile_state_path(root: &Path, subdir: &str, profile_name: &str, ext: &str) -> PathBuf {
    root.join(subdir)
        .join(format!("{}.{ext}", audit_log_file_stem(profile_name)))
}

/// Reduces `profile_name` to a file stem that is safe on every platform.
///
/// Characters outside `[A-Za-z0-9_-]` become `_`, an empty result becomes
/// `default`, and a stem naming a Windows reserved device is prefixed with `_`.
///
/// This sanitises where
/// [`crate::profile::name::validate_path_component_ascii_safe`] refuses: these
/// paths are derived for whatever name a profile was loaded under, including
/// names read from a serialized field, so they must always yield a usable path.
/// Both consult one reserved-name table, so the two answers can differ in
/// disposition but never in what counts as reserved. The stem handed to the
/// table carries no `.` and no trailing space, so the extension split and the
/// trailing-trim inside it never fire here.
fn audit_log_file_stem(profile_name: &str) -> String {
    let mut stem: String = profile_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();

    if stem.is_empty() {
        stem = "default".to_owned();
    }

    if windows_reserved_device_refusal(&stem).is_some() {
        stem.insert(0, '_');
    }

    stem
}

/// Returns the OS-conventional profile directory.
///
/// Profile TOML files are stored as `<profile_dir>/<name>.toml`.
///
/// `<canonical_data_root>/profiles`: see [`canonical_data_root`] for the
/// per-platform root.
///
/// In isolated builds this joins the marked `STELLAR_AGENT_HOME` root;
/// see [`canonical_data_root`].
///
/// # Errors
///
/// Returns [`StateDirError`] when the platform directories library cannot
/// determine the user's state directory.
pub fn default_profile_dir() -> Result<PathBuf, StateDirError> {
    Ok(canonical_data_root()?.join("profiles"))
}

/// Returns the OS-conventional policy directory.
///
/// Owner-signed policy TOML files are stored as `<policy_dir>/<profile_name>.toml`.
///
/// `<canonical_data_root>/policies`: see [`canonical_data_root`] for the
/// per-platform root.
///
/// In isolated builds this joins the marked `STELLAR_AGENT_HOME` root;
/// see [`canonical_data_root`].
///
/// # Errors
///
/// Returns [`StateDirError`] when the platform directories library cannot
/// determine the user's state directory.
pub fn default_policy_dir() -> Result<PathBuf, StateDirError> {
    Ok(canonical_data_root()?.join("policies"))
}

/// Returns the OS-conventional approvals directory.
///
/// Pending-approval TOML files are stored as
/// `<approvals_dir>/<profile_name>.toml`.  The sidecar lock files are stored
/// alongside as `<profile_name>.toml.lock`.
///
/// `<canonical_data_root>/approvals`: see [`canonical_data_root`] for the
/// per-platform root.
///
/// In isolated builds this joins the marked `STELLAR_AGENT_HOME` root;
/// see [`canonical_data_root`].
///
/// # Errors
///
/// Returns [`StateDirError`] when the platform directories library cannot
/// determine the user's state directory.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::default_approval_dir;
///
/// # #[serial_test::serial]
/// # fn main() {
/// // Production resolves the platform data directory; isolated builds use a marked sandbox.
/// #[cfg(any(test, feature = "test-helpers"))]
/// let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
/// #[cfg(any(test, feature = "test-helpers"))]
/// let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
/// if let Ok(dir) = default_approval_dir() {
///     assert!(dir.ends_with("approvals"));
/// }
/// # }
/// ```
pub fn default_approval_dir() -> Result<PathBuf, StateDirError> {
    Ok(canonical_data_root()?.join("approvals"))
}

/// Returns the OS-conventional passkeys registry directory.
///
/// Per-profile passkey credential registries are stored as
/// `<passkeys_dir>/<profile_name>.toml`.
///
/// `<canonical_data_root>/passkeys`: see [`canonical_data_root`] for the
/// per-platform root.
///
/// In isolated builds this joins the marked `STELLAR_AGENT_HOME` root;
/// see [`canonical_data_root`].
///
/// # Errors
///
/// Returns [`StateDirError`] when the platform directories library cannot
/// determine the user's data-local directory.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::default_passkeys_dir;
///
/// # #[serial_test::serial]
/// # fn main() {
/// // Production resolves the platform data directory; isolated builds use a marked sandbox.
/// #[cfg(any(test, feature = "test-helpers"))]
/// let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
/// #[cfg(any(test, feature = "test-helpers"))]
/// let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
/// if let Ok(dir) = default_passkeys_dir() {
///     assert!(dir.ends_with("passkeys"));
/// }
/// # }
/// ```
pub fn default_passkeys_dir() -> Result<PathBuf, StateDirError> {
    Ok(canonical_data_root()?.join("passkeys"))
}

/// Returns the OS-conventional toolsets root directory.
///
/// `<canonical_data_root>/toolsets`: see [`canonical_data_root`] for the
/// per-platform root.
///
/// Toolset packages are installed as one sub-directory per package under this
/// root.  The `stellar-agent-toolsets-install` crate resolves this path once
/// per install/uninstall operation and never trusts caller-supplied path
/// arguments for the root.
///
/// In isolated builds this joins the marked `STELLAR_AGENT_HOME` root;
/// see [`canonical_data_root`].
///
/// # Errors
///
/// Returns [`StateDirError`] when the platform directories library cannot
/// determine the user's data-local directory.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::default_toolsets_dir;
///
/// # #[serial_test::serial]
/// # fn main() {
/// // Production resolves the platform data directory; isolated builds use a marked sandbox.
/// #[cfg(any(test, feature = "test-helpers"))]
/// let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
/// #[cfg(any(test, feature = "test-helpers"))]
/// let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
/// if let Ok(dir) = default_toolsets_dir() {
///     assert!(dir.ends_with("toolsets"));
/// }
/// # }
/// ```
pub fn default_toolsets_dir() -> Result<PathBuf, StateDirError> {
    Ok(canonical_data_root()?.join("toolsets"))
}

/// Returns the OS-conventional operator-approval credential registry
/// directory.
///
/// Per-profile operator-approval credential registries are stored as
/// `<dir>/<profile_name>.toml`. This is a distinct directory from
/// [`default_passkeys_dir`]: the two registries hold credentials for
/// different trust roles (smart-account transaction signing vs. consenting
/// to a pending wallet-controlled approval from a remote device) and must
/// never be conflated by sharing storage.
///
/// `<canonical_data_root>/operator-approval-credentials`: see
/// [`canonical_data_root`] for the per-platform root.
///
/// In isolated builds this joins the marked `STELLAR_AGENT_HOME` root;
/// see [`canonical_data_root`].
///
/// # Errors
///
/// Returns [`StateDirError`] when the platform directories library cannot
/// determine the user's data-local directory.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::schema::default_operator_approval_credentials_dir;
///
/// # #[serial_test::serial]
/// # fn main() {
/// // Production resolves the platform data directory; isolated builds use a marked sandbox.
/// #[cfg(any(test, feature = "test-helpers"))]
/// let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
/// #[cfg(any(test, feature = "test-helpers"))]
/// let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
/// if let Ok(dir) = default_operator_approval_credentials_dir() {
///     assert!(dir.ends_with("operator-approval-credentials"));
/// }
/// # }
/// ```
pub fn default_operator_approval_credentials_dir() -> Result<PathBuf, StateDirError> {
    Ok(canonical_data_root()?.join("operator-approval-credentials"))
}

/// Returns the OS-conventional counterparty cache directory for `profile_name`.
///
/// `<canonical_data_root>/counterparty/<profile_name>`, joining the marked
/// `STELLAR_AGENT_HOME` root in isolated builds; see [`canonical_data_root`]
/// for the per-platform root.
///
/// # Errors
///
/// - [`ProfileLoadError::InvalidName`](super::loader::ProfileLoadError::InvalidName)
///   when `profile_name` is not safe as a path component.
/// - [`ProfileLoadError::NoStateDir`](super::loader::ProfileLoadError::NoStateDir)
///   when the platform directories library cannot determine the user's
///   data-local directory.
pub fn default_counterparty_cache_dir(
    profile_name: &str,
) -> Result<PathBuf, super::loader::ProfileLoadError> {
    super::loader::guard_name_for_load(profile_name)?;
    Ok(canonical_data_root()?
        .join("counterparty")
        .join(profile_name))
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

/// Sentinel URLs for the endpoint-rule tests of the profile modules.
///
/// No component of any of them may reach an error's `Display`, its `Debug`,
/// or a rendered envelope.
#[cfg(test)]
pub(crate) mod sentinel {
    /// An unparseable URL whose every component is a sentinel.
    pub(crate) const UNPARSEABLE: &str =
        "https://SENTINEL-USER:SENTINEL-PASS@[sentinel/SENTINEL-PATH?k=SENTINEL-QUERY";
    /// A parseable URL with an unsupported scheme.
    pub(crate) const FTP: &str =
        "ftp://SENTINEL-USER:SENTINEL-PASS@sentinel-host.invalid/SENTINEL-PATH?k=SENTINEL-QUERY";
    /// A plaintext URL with userinfo.
    pub(crate) const HTTP: &str =
        "http://SENTINEL-USER:SENTINEL-PASS@sentinel-host.invalid/SENTINEL-PATH?k=SENTINEL-QUERY";
    /// An HTTPS URL with userinfo.
    pub(crate) const HTTPS: &str =
        "https://SENTINEL-USER:SENTINEL-PASS@sentinel-host.invalid/SENTINEL-PATH?k=SENTINEL-QUERY";

    /// Asserts that no sentinel component reaches `text`. The comparison is
    /// case-insensitive because the `url` crate lowercases the host.
    pub(crate) fn assert_no_sentinel(text: &str) {
        assert!(
            !text.to_ascii_lowercase().contains("sentinel"),
            "a sentinel URL component leaked: {text}"
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::sentinel::assert_no_sentinel;
    use super::*;
    use crate::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};

    #[test]
    #[serial_test::serial]
    fn isolated_root_requires_a_marked_sandbox() {
        use stellar_agent_test_support::{env_guard::ScopedEnvVar, sandbox::mark_sandbox};
        let temporary = tempfile::tempdir().unwrap();
        for value in [
            None,
            Some(std::ffi::OsStr::new("relative")),
            Some(temporary.path().as_os_str()),
        ] {
            let _env = ScopedEnvVar::new("STELLAR_AGENT_HOME", value);
            assert!(canonical_data_root().is_err(), "unmarked root must refuse");
        }
        mark_sandbox(temporary.path()).unwrap();
        let _env = ScopedEnvVar::new("STELLAR_AGENT_HOME", Some(temporary.path().as_os_str()));
        assert_eq!(canonical_data_root().unwrap(), temporary.path());
        std::fs::create_dir(temporary.path().join("child")).unwrap();
        let traversal = temporary.path().join("child/..");
        let _env = ScopedEnvVar::new("STELLAR_AGENT_HOME", Some(traversal.as_os_str()));
        assert!(canonical_data_root().is_err());
        #[cfg(unix)]
        {
            let links = tempfile::tempdir().unwrap();
            let link = links.path().join("root");
            std::os::unix::fs::symlink(temporary.path(), &link).unwrap();
            let _env = ScopedEnvVar::new("STELLAR_AGENT_HOME", Some(link.as_os_str()));
            assert!(canonical_data_root().is_err());
            std::os::unix::fs::symlink(
                temporary.path().join(".stellar-agent-test-sandbox"),
                links.path().join(".stellar-agent-test-sandbox"),
            )
            .unwrap();
            let _env = ScopedEnvVar::new("STELLAR_AGENT_HOME", Some(links.path().as_os_str()));
            assert!(canonical_data_root().is_err());
        }
    }

    #[test]
    #[serial_test::serial]
    fn a_counterparty_cache_name_that_leaves_the_directory_is_refused() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        assert!(matches!(
            default_counterparty_cache_dir("../x"),
            Err(crate::profile::loader::ProfileLoadError::InvalidName { .. })
        ));
        assert_eq!(
            default_counterparty_cache_dir("x").unwrap(),
            sandbox.path().join("counterparty").join("x")
        );
    }

    #[test]
    #[serial_test::serial]
    fn infallible_wallet_paths_require_a_marked_sandbox() {
        use stellar_agent_test_support::{StellarAgentHomeGuard, env_guard::ScopedEnvVar};
        let temporary = tempfile::tempdir().unwrap();
        for helper in [
            default_audit_log_path_for,
            default_policy_window_state_path_for,
        ] {
            for value in [None, Some(temporary.path().as_os_str())] {
                let _env = ScopedEnvVar::new("STELLAR_AGENT_HOME", value);
                let panic = std::panic::catch_unwind(|| helper("isolated"))
                    .expect_err("an unmarked root must not yield a wallet path");
                let reason = panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap();
                assert_eq!(
                    reason,
                    "STELLAR_AGENT_TEST_STORAGE_ISOLATED: wallet state requires a marked STELLAR_AGENT_HOME"
                );
            }
        }
        let _home = StellarAgentHomeGuard::new(temporary.path());
        // The guard and the helpers resolve the canonical home, and a
        // verbatim path takes only separate components, so the expected
        // paths join each component onto the canonical temporary path.
        let home = temporary.path().canonicalize().unwrap();
        assert_eq!(
            default_audit_log_path_for("isolated"),
            home.join("audit").join("isolated.jsonl")
        );
        assert_eq!(
            default_policy_window_state_path_for("isolated"),
            home.join("policy").join("isolated.window")
        );
    }

    /// An in-memory mainnet endpoint for fixtures that never reach a network.
    const MAINNET_FIXTURE_RPC: &str = "https://rpc.example.invalid";

    fn make_testnet_profile() -> Profile {
        Profile::builder_testnet(
            "stellar-agent-signer",
            "test-profile",
            "stellar-agent-nonce",
            "test-profile",
        )
        .build()
    }

    /// The top-level profile fields that hold a keyring entry reference are
    /// exactly the wallet key reference fields, and `wallet_key_references`
    /// yields each field's value at that field's position.
    #[test]
    #[serial_test::serial]
    fn wallet_key_reference_fields_match_the_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let distinct = |name: &str| KeyringEntryRef::new(name, format!("{name}-account"));
        let mut profile = make_testnet_profile();
        profile.mcp_signer_default = distinct("signer");
        profile.mcp_nonce_key_alias = distinct("nonce");
        profile.audit_log_hash_chain_key_id = distinct("audit");
        profile.policy_owner_key_id = distinct("owner");
        profile.attestation_key_id = distinct("attestation");
        profile.counterparty_cache_key_id = distinct("counterparty");
        profile.pool_master_key_id = Some(distinct("pool"));
        profile.policy_window_state_key_id = distinct("window");
        profile.providers = Some(Providers {
            primary: Some(
                PrimaryProviderRecord::new("Primary", "primary.example")
                    .with_credential(distinct("rpc"), RpcCredentialPlacement::Path {}),
            ),
            ..Providers::default()
        });

        // No `..`: a field added to `Profile` fails to compile here until its
        // author binds it as a wallet key reference or ignores it with `_`.
        let Profile {
            overlaid_fields: _,
            version: _,
            chain_id: _,
            protections: _,
            rpc_url: _,
            network_passphrase: _,
            mcp_signer_default,
            mcp_nonce_key_alias,
            cross_check_threshold_stroops: _,
            cross_check_thresholds: _,
            classic_fee_per_op_stroops: _,
            classic_max_fee_per_op_stroops: _,
            submit_timeout_seconds: _,
            audit_log_path: _,
            mcp_disabled: _,
            audit_log_hash_chain_key_id,
            policy_owner_key_id,
            attestation_key_id,
            counterparty_cache_key_id,
            oracle_provider_url: _,
            providers: _,
            policy: _,
            wallet: _,
            smart_account_max_context_rule_scan_id: _,
            session_rule_max_horizon_ledgers: _,
            secondary_rpc_url: _,
            pool_master_key_id,
            pool_config: _,
            pool_initialization: _,
            remote_approval: _,
            served_pages: _,
            policy_window_state_key_id,
        } = &profile;
        assert_eq!(
            [
                Some(mcp_signer_default),
                Some(mcp_nonce_key_alias),
                Some(audit_log_hash_chain_key_id),
                Some(policy_owner_key_id),
                Some(attestation_key_id),
                Some(counterparty_cache_key_id),
                pool_master_key_id.as_ref(),
                Some(policy_window_state_key_id),
            ],
            profile.wallet_key_references()
        );

        let serialized = serde_json::to_value(&profile).unwrap();
        let fields = serialized.as_object().unwrap();
        let reference_fields: std::collections::BTreeSet<&str> = fields
            .iter()
            .filter(|(_, value)| {
                serde_json::from_value::<KeyringEntryRef>((*value).clone()).is_ok()
            })
            .map(|(field, _)| field.as_str())
            .collect();
        assert_eq!(
            reference_fields,
            WALLET_KEY_REFERENCE_FIELDS.into_iter().collect()
        );
        for (field, reference) in WALLET_KEY_REFERENCE_FIELDS
            .into_iter()
            .zip(profile.wallet_key_references())
        {
            let stored: KeyringEntryRef = serde_json::from_value(fields[field].clone()).unwrap();
            assert_eq!(reference, Some(&stored), "{field}");
        }

        profile.pool_master_key_id = None;
        let position = WALLET_KEY_REFERENCE_FIELDS
            .iter()
            .position(|field| *field == "pool_master_key_id")
            .unwrap();
        assert_eq!(profile.wallet_key_references()[position], None);
    }

    /// `role_url` returns each role's URL as the profile holds it.
    #[test]
    #[serial_test::serial]
    fn role_url_follows_the_role() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = make_testnet_profile();
        profile.rpc_url = "https://primary.example/rpc".to_owned();
        assert_eq!(profile.role_url(ProviderRole::Secondary), None);
        assert_eq!(profile.role_url(ProviderRole::Oracle), None);
        profile.secondary_rpc_url = Some("https://secondary.example".to_owned());
        profile.oracle_provider_url = Some(Url::parse("https://oracle.example").unwrap());
        assert_eq!(
            profile.role_url(ProviderRole::Primary),
            Some("https://primary.example/rpc")
        );
        assert_eq!(
            profile.role_url(ProviderRole::Secondary),
            Some("https://secondary.example")
        );
        assert_eq!(
            profile.role_url(ProviderRole::Oracle),
            Some("https://oracle.example/")
        );
    }

    /// `Profile::builder_testnet` and `Profile::builder_mainnet` set the
    /// expected default network identity, version, derived keyring coordinates,
    /// policy engine, wallet unlock TTL, and absent optional fields.
    #[test]
    #[serial_test::serial]
    fn testnet_and_mainnet_builder_defaults() {
        type DefaultCheck = fn(&Profile, &str);
        let testnet_cases: &[(&str, DefaultCheck)] = &[
            ("chain_id", |p, case| {
                assert_eq!(
                    p.chain_id,
                    crate::profile::caip2::Caip2::Testnet,
                    "case {case}"
                );
                assert!(!p.chain_id.is_mainnet(), "case {case}");
            }),
            ("passphrase_derived_from_chain_id", |p, case| {
                assert_eq!(p.network_passphrase, TESTNET_PASSPHRASE, "case {case}");
            }),
            ("mcp_disabled_default_false", |p, case| {
                assert!(!p.mcp_disabled, "case {case}");
            }),
            ("classic_fee_per_op_default_none", |p, case| {
                assert_eq!(p.classic_fee_per_op_stroops, None, "case {case}");
            }),
            ("version_is_2", |p, case| {
                assert_eq!(p.version, 2, "case {case}");
            }),
            ("audit_key_default_derived_name", |p, case| {
                assert_eq!(
                    p.audit_log_hash_chain_key_id.service, "stellar-agent-audit-test-profile",
                    "case {case}"
                );
                assert_eq!(
                    p.audit_log_hash_chain_key_id.account, "default",
                    "case {case}"
                );
            }),
            ("owner_key_default_derived_name", |p, case| {
                assert_eq!(
                    p.policy_owner_key_id.service, "stellar-agent-owner-test-profile",
                    "case {case}"
                );
                assert_eq!(p.policy_owner_key_id.account, "default", "case {case}");
            }),
            ("attestation_key_default_derived_name", |p, case| {
                assert_eq!(
                    p.attestation_key_id.service, "stellar-agent-attestation-test-profile",
                    "case {case}"
                );
                assert_eq!(p.attestation_key_id.account, "default", "case {case}");
            }),
            ("counterparty_key_default_derived_name", |p, case| {
                assert_eq!(
                    p.counterparty_cache_key_id.service, "stellar-agent-counterparty-test-profile",
                    "case {case}"
                );
                assert_eq!(
                    p.counterparty_cache_key_id.account, "default",
                    "case {case}"
                );
            }),
            ("oracle_provider_url_default_none", |p, case| {
                assert_eq!(p.oracle_provider_url, None, "case {case}");
            }),
            ("policy_engine_default_v1_for_new_profiles", |p, case| {
                assert_eq!(
                    p.policy.engine,
                    PolicyEngineKind::V1,
                    "case {case}: new profiles must default to V1"
                );
            }),
            ("wallet_config_default_unlock_ttl_is_30", |p, case| {
                assert_eq!(p.wallet.unlock_ttl_seconds, 30, "case {case}");
            }),
            ("pool_fields_none_in_new_profile", |p, case| {
                assert!(
                    p.pool_master_key_id.is_none(),
                    "case {case}: pool_master_key_id must be None in a newly built profile"
                );
                assert!(
                    p.pool_config.is_none(),
                    "case {case}: pool_config must be None in a newly built profile"
                );
            }),
            ("smart_account_max_scan_id_defaults_to_none", |p, case| {
                assert_eq!(
                    p.smart_account_max_context_rule_scan_id, None,
                    "case {case}"
                );
            }),
        ];
        let mainnet_cases: &[(&str, DefaultCheck)] = &[
            ("mainnet_passphrase_and_rpc_url", |p, case| {
                assert_eq!(
                    p.chain_id,
                    crate::profile::caip2::Caip2::Mainnet,
                    "case {case}"
                );
                assert!(p.chain_id.is_mainnet(), "case {case}");
                assert_eq!(p.network_passphrase, MAINNET_PASSPHRASE, "case {case}");
                assert_eq!(p.rpc_url, MAINNET_FIXTURE_RPC, "case {case}");
            }),
            (
                "policy_engine_default_v1_for_new_mainnet_profiles",
                |p, case| {
                    assert_eq!(
                        p.policy.engine,
                        PolicyEngineKind::V1,
                        "case {case}: new mainnet profiles must also default to V1"
                    );
                },
            ),
        ];

        struct BuilderSuite<'a> {
            name: &'static str,
            build: fn() -> Profile,
            cases: &'a [(&'static str, DefaultCheck)],
        }
        let builders = [
            BuilderSuite {
                name: "testnet",
                build: make_testnet_profile,
                cases: testnet_cases,
            },
            BuilderSuite {
                name: "mainnet",
                build: || Profile::builder_mainnet(MAINNET_FIXTURE_RPC, "s", "a", "n", "a").build(),
                cases: mainnet_cases,
            },
        ];

        for suite in builders {
            for &(case, check) in suite.cases {
                let sandbox_msg =
                    format!("builder {} case {case}: create state sandbox", suite.name);
                let storage_sandbox =
                    stellar_agent_test_support::sandbox::StateSandbox::new().expect(&sandbox_msg);
                let _storage_home =
                    stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
                let p = (suite.build)();
                check(&p, case);
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn named_builders_derive_v2_keys_from_explicit_name() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (name, expected_chain, expected_rpc, p) in [
            (
                "alice",
                crate::profile::caip2::Caip2::Testnet,
                None,
                Profile::builder_testnet_named(
                    "alice",
                    "stellar-agent-signer",
                    "alice-signer",
                    "stellar-agent-nonce",
                    "alice-nonce",
                )
                .build(),
            ),
            (
                "bob",
                crate::profile::caip2::Caip2::Mainnet,
                Some(MAINNET_FIXTURE_RPC),
                Profile::builder_mainnet_named(
                    "bob",
                    MAINNET_FIXTURE_RPC,
                    "stellar-agent-signer",
                    "bob-signer",
                    "stellar-agent-nonce",
                    "bob-nonce",
                )
                .build(),
            ),
        ] {
            assert_eq!(p.chain_id, expected_chain, "{name}");
            if let Some(rpc_url) = expected_rpc {
                assert_eq!(p.rpc_url, rpc_url, "{name}");
            }
            assert_eq!(
                p.audit_log_hash_chain_key_id.service,
                format!("stellar-agent-audit-{name}")
            );
            assert_eq!(
                p.policy_owner_key_id.service,
                format!("stellar-agent-owner-{name}")
            );
            assert_eq!(
                p.attestation_key_id.service,
                format!("stellar-agent-attestation-{name}")
            );
            assert_eq!(
                p.counterparty_cache_key_id.service,
                format!("stellar-agent-counterparty-{name}")
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn builder_testnet_named_matches_manual_with_profile_name_chain() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let named = Profile::builder_testnet_named(
            "alice",
            "stellar-agent-signer",
            "alice-signer",
            "stellar-agent-nonce",
            "alice-nonce",
        )
        .build();
        let manual = Profile::builder_testnet(
            "stellar-agent-signer",
            "alice-signer",
            "stellar-agent-nonce",
            "alice-nonce",
        )
        .with_profile_name("alice")
        .build();

        assert_eq!(named.chain_id, manual.chain_id);
        assert_eq!(named.rpc_url, manual.rpc_url);
        assert_eq!(named.network_passphrase, manual.network_passphrase);
        assert_eq!(named.mcp_signer_default, manual.mcp_signer_default);
        assert_eq!(named.mcp_nonce_key_alias, manual.mcp_nonce_key_alias);
        assert_eq!(
            named.audit_log_hash_chain_key_id,
            manual.audit_log_hash_chain_key_id
        );
        assert_eq!(named.policy_owner_key_id, manual.policy_owner_key_id);
        assert_eq!(named.attestation_key_id, manual.attestation_key_id);
        assert_eq!(
            named.counterparty_cache_key_id,
            manual.counterparty_cache_key_id
        );
    }

    #[test]
    #[serial_test::serial]
    fn effective_cross_check_threshold_stroops_floor_on_zero() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut p = make_testnet_profile();
        p.cross_check_threshold_stroops = 0;
        assert_eq!(p.effective_cross_check_threshold_stroops(), MINIMUM_FLOOR);
    }

    #[test]
    #[serial_test::serial]
    fn effective_cross_check_threshold_stroops_floor_on_below_minimum() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut p = make_testnet_profile();
        p.cross_check_threshold_stroops = MINIMUM_FLOOR - 1;
        assert_eq!(p.effective_cross_check_threshold_stroops(), MINIMUM_FLOOR);
    }

    #[test]
    #[serial_test::serial]
    fn effective_cross_check_threshold_stroops_above_floor_passes_through() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut p = make_testnet_profile();
        p.cross_check_threshold_stroops = MINIMUM_FLOOR + 500;
        assert_eq!(
            p.effective_cross_check_threshold_stroops(),
            MINIMUM_FLOOR + 500
        );
    }

    #[test]
    #[serial_test::serial]
    fn effective_cross_check_threshold_stroops_max_passthrough() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut p = make_testnet_profile();
        p.cross_check_threshold_stroops = u64::MAX;
        assert_eq!(p.effective_cross_check_threshold_stroops(), u64::MAX);
    }

    #[test]
    #[serial_test::serial]
    fn validate_endpoint_urls_valid() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = make_testnet_profile();
        assert_eq!(p.validate_endpoint_urls(), Ok(()));
    }

    #[test]
    fn chain_only_endpoint_url_keeps_default_requirements() {
        assert!(check_endpoint_url("rpc_url", "http://user@example.com", Caip2::Testnet).is_ok());
        assert_eq!(
            check_endpoint_url("rpc_url", "http://user@example.com", Caip2::Mainnet)
                .unwrap_err()
                .reason,
            EndpointUrlRejection::ProtectedRequiresHttps
        );
        assert_eq!(
            check_endpoint_url("rpc_url", "https://user@example.com", Caip2::Mainnet)
                .unwrap_err()
                .reason,
            EndpointUrlRejection::ProtectedCredentialInUrl
        );
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            assert!(check_endpoint_url("rpc_url", "https://example.com", chain).is_ok());
        }
    }

    #[test]
    #[serial_test::serial]
    fn validate_endpoint_urls_invalid() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut p = make_testnet_profile();
        p.rpc_url = "not-a-url".to_owned();
        assert_eq!(
            p.validate_endpoint_urls(),
            Err(EndpointUrlError {
                field: "rpc_url",
                reason: EndpointUrlRejection::Unparseable(url::ParseError::RelativeUrlWithoutBase),
            })
        );
    }

    /// `validate_endpoint_urls` reaches the two optional fields as well as
    /// `rpc_url`: `profile init` and `profile migrate` rely on it for all three.
    #[test]
    #[serial_test::serial]
    fn validate_endpoint_urls_checks_the_optional_fields() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let base = Profile::builder_mainnet(MAINNET_FIXTURE_RPC, "s", "a", "n", "a").build();
        assert_eq!(base.validate_endpoint_urls(), Ok(()));

        let mut secondary = base.clone();
        secondary.secondary_rpc_url = Some("http://secondary.example.invalid".to_owned());
        assert_eq!(
            secondary.validate_endpoint_urls(),
            Err(EndpointUrlError {
                field: "secondary_rpc_url",
                reason: EndpointUrlRejection::ProtectedRequiresHttps,
            })
        );

        let mut oracle = base;
        oracle.oracle_provider_url =
            Some(Url::parse("https://user:pass@oracle.example.invalid").unwrap());
        assert_eq!(
            oracle.validate_endpoint_urls(),
            Err(EndpointUrlError {
                field: "oracle_provider_url",
                reason: EndpointUrlRejection::ProtectedCredentialInUrl,
            })
        );

        // With every field broken, the first in field order is reported.
        let mut all_broken = oracle;
        all_broken.rpc_url = "http://rpc.example.invalid".to_owned();
        all_broken.secondary_rpc_url = Some("http://secondary.example.invalid".to_owned());
        assert_eq!(
            all_broken.validate_endpoint_urls().map_err(|e| e.field),
            Err("rpc_url")
        );
        all_broken.rpc_url = MAINNET_FIXTURE_RPC.to_owned();
        assert_eq!(
            all_broken.validate_endpoint_urls().map_err(|e| e.field),
            Err("secondary_rpc_url")
        );
    }

    /// The endpoint rule has no host check of its own because the pinned
    /// `url` crate refuses an empty `http` or `https` host at parse time. Each
    /// input either fails to parse or yields a non-empty host.
    #[test]
    fn url_crate_refuses_an_empty_http_host() {
        for raw in ["http://", "https://", "http:///path"] {
            match Url::parse(raw) {
                Err(_) => {}
                Ok(url) => assert!(
                    url.host_str().is_some_and(|host| !host.is_empty()),
                    "`{raw}` parsed without a host"
                ),
            }
            for chain in [Caip2::Testnet, Caip2::Mainnet] {
                if let Ok(url) = check_endpoint_url("rpc_url", raw, chain) {
                    assert!(
                        url.host_str().is_some_and(|host| !host.is_empty()),
                        "`{raw}` passed the endpoint rule without a host"
                    );
                }
            }
        }
    }

    #[test]
    fn keyring_entry_ref_new() {
        let r = KeyringEntryRef::new("svc", "acct");
        assert_eq!(r.service, "svc");
        assert_eq!(r.account, "acct");
    }

    #[test]
    #[serial_test::serial]
    fn mcp_disabled_builder() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .mcp_disabled()
            .build();
        assert!(p.mcp_disabled);
    }

    #[test]
    #[serial_test::serial]
    fn classic_fee_per_op_serde_round_trip() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .classic_fee_per_op_stroops(Some(250))
            .build();
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            toml_str.contains("classic_fee_per_op_stroops = 250"),
            "profile TOML must persist the per-op fee override, got: {toml_str}"
        );

        let restored: Profile = toml::from_str(&toml_str).unwrap();
        assert_eq!(restored.classic_fee_per_op_stroops, Some(250));
    }

    #[test]
    #[serial_test::serial]
    fn classic_fee_per_op_absent_deserializes_to_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = make_testnet_profile();
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            !toml_str.contains("classic_fee_per_op_stroops"),
            "None fee override should be omitted from profile TOML"
        );

        let restored: Profile = toml::from_str(&toml_str).unwrap();
        assert_eq!(restored.classic_fee_per_op_stroops, None);
    }

    #[test]
    #[serial_test::serial]
    fn submit_timeout_seconds_defaults_to_none_when_absent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = make_testnet_profile();
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            !toml_str.contains("submit_timeout_seconds"),
            "None submit timeout should be omitted from profile TOML"
        );

        let restored: Profile = toml::from_str(&toml_str).unwrap();
        assert_eq!(restored.submit_timeout_seconds, None);
    }

    #[test]
    #[serial_test::serial]
    fn submit_timeout_seconds_round_trips() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut p = make_testnet_profile();
        p.submit_timeout_seconds = Some(120);
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            toml_str.contains("submit_timeout_seconds = 120"),
            "profile TOML must persist submit timeout override, got: {toml_str}"
        );

        let restored: Profile = toml::from_str(&toml_str).unwrap();
        assert_eq!(restored.submit_timeout_seconds, Some(120));
    }

    /// An unset submit timeout resolves to the 60-second default and a
    /// configured one to its own value.
    #[test]
    #[serial_test::serial]
    fn submit_timeout_resolves_the_default_and_the_configured_value() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut p = make_testnet_profile();
        p.submit_timeout_seconds = None;
        assert_eq!(DEFAULT_SUBMIT_TIMEOUT_SECS, 60);
        assert_eq!(
            p.submit_timeout(),
            std::time::Duration::from_secs(DEFAULT_SUBMIT_TIMEOUT_SECS)
        );

        p.submit_timeout_seconds = Some(7);
        assert_eq!(p.submit_timeout(), std::time::Duration::from_secs(7));
    }

    #[test]
    #[serial_test::serial]
    fn default_audit_log_path_for_appends_profile_log_under_audit() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let path = default_audit_log_path_for("alice");

        assert_eq!(path.file_name().unwrap(), "alice.jsonl");
        assert_eq!(path.parent().unwrap().file_name().unwrap(), "audit");
    }

    #[test]
    #[serial_test::serial]
    fn default_audit_log_path_for_sanitises_profile_name() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let path = default_audit_log_path_for("../alice\\bob");

        assert_eq!(path.file_name().unwrap(), "___alice_bob.jsonl");
        assert_eq!(path.parent().unwrap().file_name().unwrap(), "audit");
    }

    #[test]
    #[serial_test::serial]
    fn default_audit_log_path_for_empty_profile_uses_default_stem() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let path = default_audit_log_path_for("");

        assert_eq!(path.file_name().unwrap(), "default.jsonl");
    }

    #[test]
    #[serial_test::serial]
    fn default_audit_log_path_for_prefixes_windows_reserved_stems() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let path = default_audit_log_path_for("CON");

        assert_eq!(path.file_name().unwrap(), "_CON.jsonl");
    }

    #[test]
    #[serial_test::serial]
    fn default_audit_log_path_for_joins_marked_root() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            sandbox
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let path = default_audit_log_path_for("profile/fixture");
        assert_eq!(path, sandbox.path().join("audit/profile_fixture.jsonl"));
    }

    #[test]
    #[serial_test::serial]
    fn policy_engine_builder_sets_noop_for_testnet_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .policy_engine(PolicyEngineKind::Noop)
            .build();

        assert_eq!(p.policy.engine, PolicyEngineKind::Noop);
    }

    #[test]
    #[serial_test::serial]
    fn policy_engine_builder_sets_v1_for_mainnet_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = Profile::builder_mainnet(MAINNET_FIXTURE_RPC, "s", "a", "n", "b")
            .policy_engine(PolicyEngineKind::V1)
            .build();

        assert_eq!(p.policy.engine, PolicyEngineKind::V1);
    }

    #[test]
    #[serial_test::serial]
    fn policy_engine_builder_overrides_prior_noop_choice() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .with_noop_engine()
            .policy_engine(PolicyEngineKind::V1)
            .build();

        assert_eq!(p.policy.engine, PolicyEngineKind::V1);
    }

    #[test]
    #[serial_test::serial]
    fn with_noop_engine_overrides_prior_policy_engine_choice() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .policy_engine(PolicyEngineKind::V1)
            .with_noop_engine()
            .build();

        assert_eq!(p.policy.engine, PolicyEngineKind::Noop);
    }

    #[test]
    fn policy_engine_kind_serde_round_trip() {
        let cfg = PolicyConfig {
            engine: PolicyEngineKind::V1,
        };
        let toml_str = toml::to_string(&cfg).unwrap();
        let restored: PolicyConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(restored.engine, PolicyEngineKind::V1);
    }

    #[test]
    fn policy_engine_kind_noop_serde() {
        let cfg = PolicyConfig {
            engine: PolicyEngineKind::Noop,
        };
        let toml_str = toml::to_string(&cfg).unwrap();
        assert!(toml_str.contains("noop"), "noop must serialise as 'noop'");
    }

    #[test]
    fn policy_engine_kind_from_str_round_trips() {
        assert_eq!(
            PolicyEngineKind::from_str("v1").unwrap(),
            PolicyEngineKind::V1
        );
        assert_eq!(
            PolicyEngineKind::from_str("V1").unwrap(),
            PolicyEngineKind::V1
        );
        assert_eq!(
            PolicyEngineKind::from_str("noop").unwrap(),
            PolicyEngineKind::Noop
        );
        assert_eq!(
            PolicyEngineKind::from_str("NOOP").unwrap(),
            PolicyEngineKind::Noop
        );
        assert!(PolicyEngineKind::from_str("v2").is_err());
        assert!(PolicyEngineKind::from_str("").is_err());
    }

    /// An unknown engine name is refused by the accepted values, and the
    /// error carries none of the supplied text.
    #[test]
    fn policy_engine_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};

        let error = PolicyEngineKind::from_str(CREDENTIAL_MARKER).unwrap_err();
        assert_eq!(
            error.to_string(),
            "unknown policy engine; supported values: noop, v1"
        );
        assert_no_marker(&error, CREDENTIAL_MARKER);
        // The refused text is lowercased before matching; the lowercase form
        // stays out of the error as well.
        assert_no_marker(&error, &CREDENTIAL_MARKER.to_ascii_lowercase());
    }

    #[test]
    fn policy_engine_kind_display_matches_wire_strings() {
        assert_eq!(PolicyEngineKind::V1.to_string(), "v1");
        assert_eq!(PolicyEngineKind::Noop.to_string(), "noop");
    }

    #[test]
    fn keyring_entry_ref_default_helpers() {
        let audit = KeyringEntryRef::default_audit_key("prof");
        assert_eq!(audit.service, "stellar-agent-audit-prof");

        let owner = KeyringEntryRef::default_owner_key("prof");
        assert_eq!(owner.service, "stellar-agent-owner-prof");

        let attest = KeyringEntryRef::default_attestation_key("prof");
        assert_eq!(attest.service, "stellar-agent-attestation-prof");

        let counter = KeyringEntryRef::default_counterparty_key("prof");
        assert_eq!(counter.service, "stellar-agent-counterparty-prof");

        // A changed name loses the key of an installed wallet.
        for (entry, service, account) in [
            (
                KeyringEntryRef::default_signer("alice"),
                "stellar-agent-signer-alice",
                "default",
            ),
            (
                KeyringEntryRef::default_nonce("alice"),
                "stellar-agent-nonce-alice",
                "default",
            ),
            (
                KeyringEntryRef::default_mpp_state_key("alice"),
                "stellar-agent-mpp-state-alice",
                "default",
            ),
            (
                KeyringEntryRef::default_audit_binding("alice"),
                "stellar-agent-auditbinding-alice",
                "default",
            ),
            (
                KeyringEntryRef::toolset_pin_key(),
                "stellar-agent-toolsets",
                "pin-key",
            ),
        ] {
            assert_eq!(entry.service, service);
            assert_eq!(entry.account, account, "{service}");
        }
    }

    /// With `STELLAR_AGENT_HOME` set, `default_profile_dir` and
    /// `default_policy_dir` redirect to `$STELLAR_AGENT_HOME/profiles` and
    /// `$STELLAR_AGENT_HOME/policies` respectively, mirroring the
    /// `default_passkeys_dir` / `default_toolsets_dir` override contract.
    ///
    /// `#[serial]` because `STELLAR_AGENT_HOME` is a process-global env var;
    /// a concurrently-running sibling test that reads or sets it would race.
    #[test]
    #[serial_test::serial]
    fn stellar_agent_home_override_redirects_profile_and_policy_dirs() {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());

        let profile_dir = default_profile_dir().expect("default_profile_dir must succeed");
        assert_eq!(profile_dir, dir.path().join("profiles"));

        let policy_dir = default_policy_dir().expect("default_policy_dir must succeed");
        assert_eq!(policy_dir, dir.path().join("policies"));

        let counterparty_dir = default_counterparty_cache_dir("alice")
            .expect("default_counterparty_cache_dir must succeed");
        assert_eq!(
            counterparty_dir,
            dir.path().join("counterparty").join("alice")
        );
    }

    /// The marked sandbox supplies the root; the directory has a `passkeys` leaf.
    ///
    /// `#[serial]`: `default_passkeys_dir` honours the process-global
    /// `STELLAR_AGENT_HOME` override; serialising avoids a race against
    /// `stellar_agent_home_override_redirects_profile_and_policy_dirs` and the
    /// other `STELLAR_AGENT_HOME`-sensitive tests in this module.
    #[test]
    #[serial_test::serial]
    fn default_passkeys_dir_ends_with_passkeys_component() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            sandbox
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let path = default_passkeys_dir().unwrap();
        assert_eq!(path, sandbox.path().join("passkeys"));
    }

    /// `default_operator_approval_credentials_dir` returns a path ending with
    /// the `operator-approval-credentials` component, distinct from
    /// `default_passkeys_dir`.
    ///
    /// `#[serial]`: both dir functions honour the `STELLAR_AGENT_HOME`
    /// override; see `default_passkeys_dir_ends_with_passkeys_component`.
    #[test]
    #[serial_test::serial]
    fn default_operator_approval_credentials_dir_ends_with_expected_component() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            sandbox
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let path = default_operator_approval_credentials_dir().unwrap();
        assert_eq!(path, sandbox.path().join("operator-approval-credentials"));
        assert_ne!(path, default_passkeys_dir().unwrap());
    }

    // ── KeyringEntryRef helpers ───────────────────────────────────────────────

    #[test]
    fn keyring_entry_ref_default_pool_master_key() {
        let r = KeyringEntryRef::default_pool_master_key("carol");
        assert_eq!(r.service, "stellar-agent-pool-carol");
        assert_eq!(r.account, "master");
    }

    #[test]
    fn keyring_entry_ref_clone_and_equality() {
        let a = KeyringEntryRef::new("svc", "acct");
        let b = a.clone();
        assert_eq!(a, b);
        let c = KeyringEntryRef::new("svc", "other");
        assert_ne!(a, c);
    }

    // ── PoolChannelRecord and PoolConfig ─────────────────────────────────────

    #[test]
    fn pool_channel_record_new_stores_fields() {
        let rec = PoolChannelRecord::new(7, "GABC123");
        assert_eq!(rec.index, 7);
        assert_eq!(rec.public_key, "GABC123");
    }

    #[test]
    fn pool_channel_record_serde_round_trip() {
        let rec = PoolChannelRecord::new(3, "GDEF456");
        let json = serde_json::to_string(&rec).unwrap();
        let restored: PoolChannelRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.index, 3);
        assert_eq!(restored.public_key, "GDEF456");
    }

    #[test]
    fn pool_config_new_stores_fields() {
        let channels = vec![
            PoolChannelRecord::new(1, "GAAA"),
            PoolChannelRecord::new(2, "GBBB"),
        ];
        let cfg = PoolConfig::new(2, channels.clone());
        assert_eq!(cfg.pool_size, 2);
        assert_eq!(cfg.channels.len(), 2);
        assert_eq!(cfg.channels[0].index, 1);
        assert_eq!(cfg.channels[1].public_key, "GBBB");
    }

    #[test]
    fn pool_config_serde_round_trip() {
        let cfg = PoolConfig::new(1, vec![PoolChannelRecord::new(1, "GCCC")]);
        let json = serde_json::to_string(&cfg).unwrap();
        let restored: PoolConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.pool_size, 1);
        assert_eq!(restored.channels[0].index, 1);
        assert_eq!(restored.channels[0].public_key, "GCCC");
    }

    // ── Profile::Debug redaction ──────────────────────────────────────────────

    #[test]
    #[serial_test::serial]
    fn redacted_profile_hides_every_url_field() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = Profile::builder_testnet("svc", "acct", "nonce", "acct")
            .protections(ProtectionSetting::MainnetEquivalent)
            .rpc_url("https://user:SENTINEL-PRIMARY@primary.example:8443/v1/SENTINEL-PRIMARY-PATH?key=SENTINEL-PRIMARY-QUERY")
            .oracle_provider_url(Url::parse("https://user:SENTINEL-ORACLE@oracle.example/SENTINEL-ORACLE-PATH?key=SENTINEL-ORACLE-QUERY").unwrap())
            .build();
        profile.classic_fee_per_op_stroops = Some(100);
        profile.classic_max_fee_per_op_stroops = Some(500);
        profile.submit_timeout_seconds = Some(60);
        profile.smart_account_max_context_rule_scan_id = Some(50);
        profile.session_rule_max_horizon_ledgers = Some(1000);
        profile.secondary_rpc_url = Some("https://user:SENTINEL-SECONDARY@secondary.example/SENTINEL-SECONDARY-PATH?key=SENTINEL-SECONDARY-QUERY".to_owned());
        profile.pool_master_key_id = Some(KeyringEntryRef::new("pool", "acct"));
        profile.pool_config = Some(PoolConfig::new(1, vec![PoolChannelRecord::new(1, "GABC")]));
        profile.pool_initialization = Some(PoolInitialization {
            id: "init".to_owned(),
            network_passphrase: profile.network_passphrase.clone(),
            funder: "GABC".to_owned(),
            channels: vec![PoolChannelRecord::new(1, "GABC")],
            seed_ready: true,
            attempt: 1,
            submission: None,
            completion_ledger: None,
        });
        profile.remote_approval = Some(RemoteApprovalConfig {
            enabled: false,
            cert_path: None,
            key_path: None,
            bind: "127.0.0.1:8443".to_owned(),
            rp_id: "wallet.example".to_owned(),
            allowed_credentials: vec![],
        });
        profile.served_pages = Some(ServedPagesConfig::new(Some("Wallet".to_owned()), false));

        let debug = format!("{profile:?}");
        assert!(!debug.contains("SENTINEL"), "{debug}");
        let redacted = profile.redacted();
        let json = serde_json::to_string(&redacted).unwrap();
        assert!(!json.contains("SENTINEL"), "{json}");
        assert_eq!(redacted.rpc_url, "https://primary.example:8443");
        assert_eq!(
            redacted.secondary_rpc_url.as_deref(),
            Some("https://secondary.example")
        );
        assert_eq!(
            redacted.oracle_provider_url.as_deref(),
            Some("https://oracle.example")
        );
        let full = serde_json::to_value(&profile).unwrap();
        let view = serde_json::to_value(&redacted).unwrap();
        assert_eq!(
            full.as_object().unwrap().keys().collect::<Vec<_>>(),
            view.as_object().unwrap().keys().collect::<Vec<_>>()
        );
    }

    #[test]
    #[serial_test::serial]
    fn profile_debug_redacts_rpc_url() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut p = Profile::builder_testnet(
            "stellar-agent-signer",
            "dbg-profile",
            "stellar-agent-nonce",
            "dbg-profile",
        )
        .rpc_url("https://user:secret-password@rpc.example.com/api")
        .build();
        p.secondary_rpc_url = Some("https://user:other-secret@secondary.example.com".to_owned());
        p.oracle_provider_url =
            Some(Url::parse("https://user:SENTINEL-ORACLE@oracle.example/path").unwrap());

        let dbg = format!("{p:?}");

        assert!(
            !dbg.contains("secret-password"),
            "rpc_url credentials must be redacted from Debug output; got: {dbg}"
        );
        assert!(
            !dbg.contains("other-secret"),
            "secondary_rpc_url credentials must be redacted from Debug output; got: {dbg}"
        );
        assert!(
            !dbg.contains("SENTINEL-ORACLE"),
            "oracle URL must be redacted: {dbg}"
        );

        assert!(
            dbg.contains("[redacted]"),
            "Debug output must contain '[redacted]' placeholder; got: {dbg}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn profile_debug_secondary_rpc_url_none_shows_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = make_testnet_profile();
        let dbg = format!("{p:?}");
        assert!(
            dbg.contains("secondary_rpc_url: None"),
            "secondary_rpc_url None must render as None in Debug; got: {dbg}"
        );
    }

    // ── EndpointUrlError display ──────────────────────────────────────────────

    /// Neither `Display` nor `Debug` of an endpoint refusal echoes any part of
    /// the URL, for an unparseable value and for each mainnet refusal.
    #[test]
    #[serial_test::serial]
    fn endpoint_url_error_display_and_debug_omit_the_url() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let cases = [
            (sentinel::UNPARSEABLE, Caip2::Testnet),
            (sentinel::FTP, Caip2::Testnet),
            (sentinel::HTTP, Caip2::Mainnet),
            (sentinel::HTTPS, Caip2::Mainnet),
        ];
        for (raw, chain) in cases {
            let mut p = make_testnet_profile();
            p.chain_id = chain;
            p.rpc_url = raw.to_owned();
            let err = p.validate_endpoint_urls().unwrap_err();
            let message = err.to_string();
            assert!(message.starts_with("profile field `rpc_url` "), "{message}");
            assert_no_sentinel(&message);
            assert_no_sentinel(&format!("{err:?}"));
        }
    }

    // ── ProfileBuilder setters ────────────────────────────────────────────────

    #[test]
    #[serial_test::serial]
    fn builder_rpc_url_override() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let custom_url = "https://custom-rpc.example.com";
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .rpc_url(custom_url)
            .build();
        assert_eq!(p.rpc_url, custom_url);
    }

    #[test]
    #[serial_test::serial]
    fn builder_cross_check_threshold_stroops_override() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .cross_check_threshold_stroops(999_999_999_999)
            .build();
        assert_eq!(p.cross_check_threshold_stroops, 999_999_999_999);
    }

    #[test]
    #[serial_test::serial]
    fn builder_classic_max_fee_per_op_stroops_some_and_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p_some = Profile::builder_testnet("s", "a", "n", "b")
            .classic_max_fee_per_op_stroops(Some(500))
            .build();
        assert_eq!(p_some.classic_max_fee_per_op_stroops, Some(500));

        let p_none = Profile::builder_testnet("s", "a", "n", "b")
            .classic_max_fee_per_op_stroops(None)
            .build();
        assert_eq!(p_none.classic_max_fee_per_op_stroops, None);
    }

    #[test]
    #[serial_test::serial]
    fn classic_max_fee_per_op_stroops_serde_round_trip() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .classic_max_fee_per_op_stroops(Some(750))
            .build();
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            toml_str.contains("classic_max_fee_per_op_stroops = 750"),
            "profile TOML must persist the max-fee cap, got: {toml_str}"
        );
        let restored: Profile = toml::from_str(&toml_str).unwrap();
        assert_eq!(restored.classic_max_fee_per_op_stroops, Some(750));
    }

    #[test]
    #[serial_test::serial]
    fn classic_max_fee_per_op_none_absent_from_toml() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = make_testnet_profile();
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            !toml_str.contains("classic_max_fee_per_op_stroops"),
            "None max-fee cap must be omitted from profile TOML"
        );
    }

    #[test]
    fn builder_audit_log_path_override() {
        let custom = std::path::PathBuf::from("/tmp/stellar-agent/my-audit.log");
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .audit_log_path(custom.clone())
            .build();
        assert_eq!(p.audit_log_path, custom);
    }

    #[test]
    #[serial_test::serial]
    fn builder_oracle_provider_url_some_and_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use url::Url;

        let url = Url::parse("https://oracle.example.com/rpc").unwrap();
        let p_some = Profile::builder_testnet("s", "a", "n", "b")
            .oracle_provider_url(url.clone())
            .build();
        assert_eq!(p_some.oracle_provider_url, Some(url));

        let p_none = Profile::builder_testnet("s", "a", "n", "b")
            .oracle_provider_url(None)
            .build();
        assert_eq!(p_none.oracle_provider_url, None);
    }

    #[test]
    #[serial_test::serial]
    fn oracle_provider_url_serde_round_trip() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use url::Url;

        let url = Url::parse("https://oracle.example.com/rpc").unwrap();
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .oracle_provider_url(url.clone())
            .build();
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            toml_str.contains("oracle_provider_url"),
            "oracle_provider_url must appear in profile TOML when set"
        );
        let restored: Profile = toml::from_str(&toml_str).unwrap();
        assert_eq!(restored.oracle_provider_url, Some(url));
    }

    #[test]
    #[serial_test::serial]
    fn builder_wallet_override() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let cfg = WalletConfig {
            mlock_required: crate::wallet::MlockRequired::False,
            unlock_ttl_seconds: 15,
        };
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .wallet(cfg)
            .build();
        assert_eq!(p.wallet.mlock_required, crate::wallet::MlockRequired::False);
        assert_eq!(p.wallet.unlock_ttl_seconds, 15);
    }

    #[test]
    #[serial_test::serial]
    fn wallet_config_serde_round_trip() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .wallet(WalletConfig {
                mlock_required: crate::wallet::MlockRequired::Warn,
                unlock_ttl_seconds: 20,
            })
            .build();
        let toml_str = toml::to_string(&p).unwrap();
        let restored: Profile = toml::from_str(&toml_str).unwrap();
        assert_eq!(
            restored.wallet.mlock_required,
            crate::wallet::MlockRequired::Warn
        );
        assert_eq!(restored.wallet.unlock_ttl_seconds, 20);
    }

    #[test]
    #[serial_test::serial]
    fn builder_session_rule_max_horizon_ledgers_some_and_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p_some = Profile::builder_testnet("s", "a", "n", "b")
            .session_rule_max_horizon_ledgers(Some(500))
            .build();
        assert_eq!(p_some.session_rule_max_horizon_ledgers, Some(500));

        let p_none = Profile::builder_testnet("s", "a", "n", "b")
            .session_rule_max_horizon_ledgers(None)
            .build();
        assert_eq!(p_none.session_rule_max_horizon_ledgers, None);
    }

    #[test]
    #[serial_test::serial]
    fn session_rule_max_horizon_ledgers_serde_round_trip() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .session_rule_max_horizon_ledgers(Some(2000))
            .build();
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            toml_str.contains("session_rule_max_horizon_ledgers = 2000"),
            "session_rule_max_horizon_ledgers must appear in TOML when set; got: {toml_str}"
        );
        let restored: Profile = toml::from_str(&toml_str).unwrap();
        assert_eq!(restored.session_rule_max_horizon_ledgers, Some(2000));
    }

    #[test]
    #[serial_test::serial]
    fn builder_secondary_rpc_url_some_and_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p_some = Profile::builder_testnet("s", "a", "n", "b")
            .secondary_rpc_url(Some("https://secondary.example.com".to_owned()))
            .build();
        assert_eq!(
            p_some.secondary_rpc_url.as_deref(),
            Some("https://secondary.example.com")
        );

        let p_none = Profile::builder_testnet("s", "a", "n", "b")
            .secondary_rpc_url(None)
            .build();
        assert_eq!(p_none.secondary_rpc_url, None);
    }

    #[test]
    #[serial_test::serial]
    fn secondary_rpc_url_omitted_from_toml_when_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = make_testnet_profile();
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            !toml_str.contains("secondary_rpc_url"),
            "None secondary_rpc_url must be absent from profile TOML"
        );
    }

    #[test]
    #[serial_test::serial]
    fn secondary_rpc_url_serde_round_trip_when_set() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .secondary_rpc_url("https://secondary.example.com".to_owned())
            .build();
        let toml_str = toml::to_string(&p).unwrap();
        let restored: Profile = toml::from_str(&toml_str).unwrap();
        assert_eq!(
            restored.secondary_rpc_url.as_deref(),
            Some("https://secondary.example.com")
        );
    }

    // ── remote_approval is None by default, and round-trips when set ─────────

    #[test]
    #[serial_test::serial]
    fn remote_approval_none_in_new_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = make_testnet_profile();
        assert!(
            p.remote_approval.is_none(),
            "remote_approval must be None in a newly built profile"
        );
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            !toml_str.contains("remote_approval"),
            "absent remote_approval must be omitted from serialised TOML: {toml_str}"
        );
    }

    #[test]
    fn remote_approval_without_tls_paths_loads_unchanged() {
        let text = "enabled = true\nbind = \"0.0.0.0:8443\"\nrp_id = \"wallet.internal\"\nallowed_credentials = [\"credential\"]\n";
        let config: RemoteApprovalConfig = toml::from_str(text).unwrap();
        assert!(config.cert_path.is_none());
        assert!(config.key_path.is_none());
        assert_eq!(toml::to_string(&config).unwrap(), text);
    }

    #[test]
    fn remote_tls_paths_round_trip_when_set() {
        let text = "enabled = true\nbind = \"0.0.0.0:8443\"\nrp_id = \"wallet.internal\"\ncert_path = \"remote/cert.pem\"\nkey_path = \"remote/key.pem\"\n";
        let config: RemoteApprovalConfig = toml::from_str(text).unwrap();
        let restored: RemoteApprovalConfig =
            toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
        assert_eq!(restored.cert_path, Some(PathBuf::from("remote/cert.pem")));
        assert_eq!(restored.key_path, Some(PathBuf::from("remote/key.pem")));
    }

    #[test]
    #[serial_test::serial]
    fn remote_approval_serde_round_trip_when_set() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut p = make_testnet_profile();
        p.remote_approval = Some(RemoteApprovalConfig {
            enabled: true,
            cert_path: None,
            key_path: None,
            bind: "0.0.0.0:8443".to_owned(),
            rp_id: "wallet.internal".to_owned(),
            allowed_credentials: vec!["AABBCCDDEEFFGGHHIIJJKK".to_owned()],
        });
        let toml_str = toml::to_string(&p).unwrap();
        let restored: Profile = toml::from_str(&toml_str).unwrap();
        let cfg = restored
            .remote_approval
            .expect("remote_approval must round-trip");
        assert!(cfg.enabled);
        assert_eq!(cfg.bind, "0.0.0.0:8443");
        assert_eq!(cfg.rp_id, "wallet.internal");
        assert_eq!(cfg.allowed_credentials, vec!["AABBCCDDEEFFGGHHIIJJKK"]);
    }

    #[test]
    fn remote_approval_enabled_defaults_to_false_when_omitted() {
        let toml_str = "bind = \"0.0.0.0:8443\"\nrp_id = \"wallet.internal\"\n";
        let cfg: RemoteApprovalConfig = toml::from_str(toml_str).unwrap();
        assert!(!cfg.enabled, "enabled must default to false when omitted");
        assert!(
            cfg.allowed_credentials.is_empty(),
            "allowed_credentials must default to empty when omitted"
        );
    }

    // ── served_pages defaults to absent, and round-trips when set ────────────

    /// A newly built profile serves neutral pages, and writes no
    /// `[served_pages]` block: a deployment that asked for nothing gets no
    /// identity rather than the project's own.
    #[test]
    #[serial_test::serial]
    fn served_pages_none_in_new_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = make_testnet_profile();
        assert!(
            p.served_pages.is_none(),
            "served_pages must be None in a newly built profile"
        );
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            !toml_str.contains("served_pages"),
            "absent served_pages must be omitted from serialised TOML: {toml_str}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn served_pages_serde_round_trip_when_set() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut p = make_testnet_profile();
        p.served_pages = Some(ServedPagesConfig::new(Some("Acme Ops".to_owned()), true));
        let toml_str = toml::to_string(&p).unwrap();
        let restored: Profile = toml::from_str(&toml_str).unwrap();
        let cfg = restored.served_pages.expect("served_pages must round-trip");
        assert_eq!(cfg.display_name.as_deref(), Some("Acme Ops"));
        assert!(cfg.show_project_mark);
    }

    #[test]
    fn served_pages_fields_default_to_neutral_when_omitted() {
        let cfg: ServedPagesConfig = toml::from_str("").unwrap();
        assert_eq!(cfg.display_name, None, "no name unless one is written");
        assert!(
            !cfg.show_project_mark,
            "the project mark must be off unless the deployment asks for it"
        );
    }

    /// `Debug` output for `RemoteApprovalConfig` must redact allowlisted
    /// credential IDs, matching the redaction discipline used for credential
    /// IDs elsewhere in the wallet.
    #[test]
    fn remote_approval_config_debug_redacts_credential_ids() {
        let cfg = RemoteApprovalConfig {
            enabled: true,
            cert_path: None,
            key_path: None,
            bind: "0.0.0.0:8443".to_owned(),
            rp_id: "wallet.internal".to_owned(),
            allowed_credentials: vec!["AABBCCDDEEFFGGHHIIJJKK".to_owned()],
        };
        let debug_str = format!("{cfg:?}");
        assert!(
            !debug_str.contains("AABBCCDDEEFFGGHHIIJJKK"),
            "full credential ID must not appear in Debug output: {debug_str}"
        );
        assert!(
            debug_str.contains("wallet.internal"),
            "rp_id is not secret and should appear verbatim: {debug_str}"
        );
    }

    // ── PolicyEngineKind::default is V1 ──────────────────────────────────────

    #[test]
    fn policy_engine_kind_default_is_v1() {
        assert_eq!(
            PolicyEngineKind::default(),
            PolicyEngineKind::V1,
            "PolicyEngineKind::default must be V1"
        );
    }

    // ── OS-conventional directory helpers ─────────────────────────────────────

    /// An unset `audit_log_path` resolves to the PER-PROFILE location the
    /// field's contract documents: never a host-global shared file whose
    /// hash-chained rows would interleave across profiles.
    #[test]
    #[serial_test::serial]
    fn builder_unset_audit_log_path_resolves_per_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("alice")
            .build();
        assert_eq!(
            profile.audit_log_path,
            default_audit_log_path_for("alice"),
            "unset audit_log_path must resolve to the per-profile default"
        );
        assert_eq!(profile.audit_log_path.file_name().unwrap(), "alice.jsonl");
    }

    /// Without `with_profile_name`, the audit path derives from the same
    /// signer-account name base the v2 keyring references derive from.
    #[test]
    #[serial_test::serial]
    fn builder_unnamed_audit_path_derives_from_signer_account() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct").build();
        assert_eq!(profile.audit_log_path, default_audit_log_path_for("acct"));
    }

    /// An explicit `audit_log_path` is never overridden by the per-profile
    /// default resolution.
    #[test]
    fn builder_explicit_audit_log_path_is_respected() {
        let explicit = std::path::PathBuf::from("/tmp/stellar-agent/explicit-audit.jsonl");
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("alice")
            .audit_log_path(explicit.clone())
            .build();
        assert_eq!(profile.audit_log_path, explicit);
    }

    #[test]
    #[serial_test::serial]
    fn default_approval_dir_ends_with_approvals() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            sandbox
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let path = default_approval_dir().unwrap();
        assert_eq!(path, sandbox.path().join("approvals"));
    }

    /// `#[serial]`: see `default_passkeys_dir_ends_with_passkeys_component`.
    #[test]
    #[serial_test::serial]
    fn default_toolsets_dir_ends_with_toolsets() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            sandbox
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let path = default_toolsets_dir().unwrap();
        assert_eq!(path, sandbox.path().join("toolsets"));
    }

    // ── audit_log_file_stem: Windows-reserved names (COM / LPT variants) ─────

    #[test]
    #[serial_test::serial]
    fn audit_log_file_stem_prefixes_all_com_variants() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for name in &[
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        ] {
            let path = default_audit_log_path_for(name);
            let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
            assert!(
                stem.starts_with('_'),
                "Windows-reserved name {name} must be prefixed with '_'; got stem: {stem}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn audit_log_file_stem_prefixes_all_lpt_variants() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for name in &[
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        ] {
            let path = default_audit_log_path_for(name);
            let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
            assert!(
                stem.starts_with('_'),
                "Windows-reserved name {name} must be prefixed with '_'; got stem: {stem}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn audit_log_file_stem_prefixes_prn_aux_nul() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for name in &["PRN", "AUX", "NUL"] {
            let path = default_audit_log_path_for(name);
            let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
            assert!(
                stem.starts_with('_'),
                "Windows-reserved name {name} must be prefixed with '_'; got stem: {stem}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn audit_log_file_stem_prefixes_reserved_names_case_insensitive() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        for name in &["con", "prn", "aux", "nul", "com1", "lpt9"] {
            let path = default_audit_log_path_for(name);
            let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
            assert!(
                stem.starts_with('_'),
                "Lowercase reserved name {name} must be prefixed with '_'; got stem: {stem}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn audit_log_file_stem_reduces_the_console_device_names_to_ordinary_stems() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // `$` is outside `[A-Za-z0-9_-]`, so `CONIN$` sanitises to `CONIN_`,
        // which names no device on any platform. The validator's exact-match
        // console refusal therefore has nothing to answer on this path, and
        // this pins the sanitiser's result.
        for (name, expected) in [("CONIN$", "CONIN_"), ("CONOUT$", "CONOUT_")] {
            let path = default_audit_log_path_for(name);
            let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
            assert_eq!(stem, expected, "'{name}' must sanitise to '{expected}'");
            assert!(
                !stem.starts_with('_'),
                "a sanitised console name is not reserved and must not be prefixed: {stem}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn audit_log_file_stem_allows_normal_names() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        for name in &[
            "connect",
            "prolog",
            "auxiliary",
            "nullify",
            "combo",
            "laptop",
        ] {
            let path = default_audit_log_path_for(name);
            let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
            assert!(
                !stem.starts_with('_'),
                "Non-reserved name {name} must not be prefixed with '_'; got stem: {stem}"
            );
        }
    }

    // ── ProfileBuilder::policy setter ─────────────────────────────────────────

    #[test]
    #[serial_test::serial]
    fn builder_policy_setter_overrides_default() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let cfg = PolicyConfig {
            engine: PolicyEngineKind::Noop,
        };
        let p = Profile::builder_testnet("s", "a", "n", "b")
            .policy(cfg)
            .build();
        assert_eq!(p.policy.engine, PolicyEngineKind::Noop);
    }

    // ── smart_account_max_context_rule_scan_id ────────────────────────────────

    #[test]
    #[serial_test::serial]
    fn smart_account_max_scan_id_serde_round_trip() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut p = make_testnet_profile();
        p.smart_account_max_context_rule_scan_id = Some(200);
        let toml_str = toml::to_string(&p).unwrap();
        assert!(
            toml_str.contains("smart_account_max_context_rule_scan_id = 200"),
            "scan id override must appear in TOML; got: {toml_str}"
        );
        let restored: Profile = toml::from_str(&toml_str).unwrap();
        assert_eq!(restored.smart_account_max_context_rule_scan_id, Some(200));
    }

    /// No two `default_*` coordinates are equal, across profile names chosen
    /// to collide with the audit-binding prefix.
    #[test]
    fn default_coordinates_never_collide_across_profiles() {
        type Constructor = fn(&str) -> KeyringEntryRef;
        let constructors: [(&str, Constructor); 10] = [
            ("signer", KeyringEntryRef::default_signer),
            ("nonce", KeyringEntryRef::default_nonce),
            ("audit_key", KeyringEntryRef::default_audit_key),
            ("owner_key", KeyringEntryRef::default_owner_key),
            ("attestation_key", KeyringEntryRef::default_attestation_key),
            ("pool_master_key", KeyringEntryRef::default_pool_master_key),
            (
                "counterparty_key",
                KeyringEntryRef::default_counterparty_key,
            ),
            (
                "policy_window_state_key",
                KeyringEntryRef::default_policy_window_state_key,
            ),
            ("mpp_state_key", KeyringEntryRef::default_mpp_state_key),
            ("audit_binding", KeyringEntryRef::default_audit_binding),
        ];
        let names = ["x", "binding-x", "auditbinding-x", "audit-x", "default"];
        let mut seen: Vec<(String, KeyringEntryRef)> = Vec::new();
        for (label, constructor) in constructors {
            for name in names {
                let coordinate = constructor(name);
                let collision = seen.iter().find(|(_, c)| *c == coordinate);
                assert!(
                    collision.is_none(),
                    "{label}({name}) equals {collision:?}: {coordinate:?}"
                );
                seen.push((format!("{label}({name})"), coordinate));
            }
        }
        assert_eq!(seen.len(), constructors.len() * names.len());
    }

    #[test]
    fn provider_host_idna_and_case() {
        for url in ["https://BÜCHER.Example", "http://XN--BCHER-KVA.Example"] {
            assert_eq!(provider_host(url).as_deref(), Some("xn--bcher-kva.example"));
        }
    }

    #[test]
    fn provider_host_removes_one_trailing_dot() {
        assert_eq!(
            provider_host("https://rpc.example.").as_deref(),
            Some("rpc.example")
        );
        assert_eq!(
            provider_host("https://rpc.example..").as_deref(),
            Some("rpc.example.")
        );
    }

    #[test]
    fn provider_host_canonicalizes_ip_text() {
        for url in ["https://127.1", "http://127.0.0.1"] {
            assert_eq!(provider_host(url).as_deref(), Some("127.0.0.1"));
        }
        for url in ["https://[2001:0DB8:0:0:0:0:0:1]", "http://[2001:db8::1]"] {
            assert_eq!(provider_host(url).as_deref(), Some("[2001:db8::1]"));
        }
    }

    #[test]
    fn same_provider_keeps_subdomains_distinct() {
        for other in [
            "https://example.com",
            "https://b.example.com",
            "https://child.a.example.com",
        ] {
            assert!(!same_provider_host("https://a.example.com", other));
        }
    }

    #[test]
    fn same_provider_ignores_non_host_components() {
        for other in [
            "http://rpc.example",
            "https://rpc.example:443",
            "https://rpc.example:8443",
            "https://user:pass@rpc.example",
            "https://rpc.example/other",
            "https://rpc.example?key=other",
            "https://rpc.example#fragment",
        ] {
            assert!(same_provider_host("https://rpc.example", other), "{other}");
        }
    }

    #[test]
    fn same_provider_requires_two_hosts() {
        for invalid in [
            "not a URL",
            "mailto:operator@example.com",
            "file:///tmp/path",
            "https://.",
        ] {
            assert_eq!(provider_host(invalid), None, "{invalid}");
            assert!(!same_provider_host(invalid, invalid));
            assert!(!same_provider_host(invalid, "https://rpc.example"));
            assert!(!same_provider_host("https://rpc.example", invalid));
        }
    }

    #[test]
    #[serial_test::serial]
    fn provider_records_round_trip_and_omit_unset_roles() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let secondary = ProviderRecord::new("Secondary operator", "secondary.example", true);
        let oracle = ProviderRecord::new("Oracle operator", "oracle.example", false);
        let profile = Profile::builder_testnet("s", "a", "n", "a")
            .secondary_provider(secondary.clone())
            .oracle_provider(oracle.clone())
            .build();
        let toml = toml::to_string(&profile).unwrap();
        let decoded: Profile = toml::from_str(&toml).unwrap();
        assert_eq!(
            decoded.providers.as_ref().unwrap().secondary,
            Some(secondary)
        );
        assert_eq!(decoded.providers.as_ref().unwrap().oracle, Some(oracle));
        let bare = Profile::builder_testnet("s", "a", "n", "a").build();
        let toml = toml::to_string(&bare).unwrap();
        assert!(!toml.contains("providers"));
        assert!(
            toml::from_str::<Profile>(&toml)
                .unwrap()
                .providers
                .is_none()
        );
        let single = Profile::builder_testnet("s", "a", "n", "a")
            .oracle_provider(ProviderRecord::default())
            .build();
        let toml = toml::to_string(&single).unwrap();
        assert!(toml.contains("[providers.oracle]"));
        assert!(!toml.contains("[providers.secondary]"));
    }

    /// `record_for` borrows each role's record, and `credential` reads the
    /// reference and placement through it only when the record names both.
    #[test]
    fn provider_records_are_read_per_role() {
        let primary_entry = KeyringEntryRef::default_rpc_credential("p", ProviderRole::Primary);
        let oracle_entry = KeyringEntryRef::default_rpc_credential("p", ProviderRole::Oracle);
        let providers = Providers {
            primary: Some(
                PrimaryProviderRecord::new("Primary", "primary.example")
                    .with_credential(primary_entry.clone(), RpcCredentialPlacement::Path {}),
            ),
            secondary: Some(ProviderRecord::new("Secondary", "secondary.example", true)),
            oracle: Some(
                ProviderRecord::new("Oracle", "oracle.example", true).with_credential(
                    oracle_entry.clone(),
                    RpcCredentialPlacement::Query {
                        name: "apikey".to_owned(),
                    },
                ),
            ),
        };
        let primary = providers.record_for(ProviderRole::Primary).unwrap();
        assert_eq!(
            (primary.credential, primary.placement),
            (Some(&primary_entry), Some(&RpcCredentialPlacement::Path {}))
        );
        let secondary = providers.record_for(ProviderRole::Secondary).unwrap();
        assert_eq!((secondary.credential, secondary.placement), (None, None));
        let oracle = providers.record_for(ProviderRole::Oracle).unwrap();
        assert_eq!(
            (oracle.credential, oracle.placement),
            (
                Some(&oracle_entry),
                Some(&RpcCredentialPlacement::Query {
                    name: "apikey".to_owned()
                })
            )
        );
        assert_eq!(
            providers.credential(ProviderRole::Primary),
            Some((&primary_entry, &RpcCredentialPlacement::Path {}))
        );
        assert_eq!(providers.credential(ProviderRole::Secondary), None);
        assert_eq!(
            providers.credential(ProviderRole::Oracle),
            Some((
                &oracle_entry,
                &RpcCredentialPlacement::Query {
                    name: "apikey".to_owned()
                }
            ))
        );
        let empty = Providers::default();
        for role in [
            ProviderRole::Primary,
            ProviderRole::Secondary,
            ProviderRole::Oracle,
        ] {
            assert_eq!(empty.record_for(role), None, "{role}");
            assert_eq!(empty.credential(role), None, "{role}");
        }
    }

    #[test]
    #[serial_test::serial]
    fn provider_builder_sets_and_clears_three_roles() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let primary = PrimaryProviderRecord::new("Primary operator", "primary.example")
            .with_credential(
                KeyringEntryRef::new("stellar-agent-rpc-p", "primary"),
                RpcCredentialPlacement::Path {},
            );
        for builder in [
            Profile::builder_testnet("s", "a", "n", "a"),
            Profile::builder_mainnet("https://primary.example", "s", "a", "n", "a"),
        ] {
            let record = ProviderRecord::new("Operator", "rpc.example", true);
            let profile = builder
                .primary_provider(primary.clone())
                .secondary_provider(record.clone())
                .oracle_provider(record.clone())
                .build();
            let providers = profile.providers.unwrap();
            assert_eq!(providers.primary, Some(primary.clone()));
            assert_eq!(providers.secondary, Some(record.clone()));
            assert_eq!(providers.oracle, Some(record));
        }
        for builder in [
            Profile::builder_testnet("s", "a", "n", "a"),
            Profile::builder_mainnet("https://primary.example", "s", "a", "n", "a"),
        ] {
            let profile = builder
                .primary_provider(PrimaryProviderRecord::default())
                .secondary_provider(ProviderRecord::default())
                .oracle_provider(ProviderRecord::default())
                .secondary_provider(None)
                .oracle_provider(None)
                .primary_provider(None)
                .build();
            assert!(profile.providers.is_none());
        }
        let primary_only = Profile::builder_testnet("s", "a", "n", "a")
            .primary_provider(primary.clone())
            .oracle_provider(ProviderRecord::default())
            .oracle_provider(None)
            .build();
        assert_eq!(
            primary_only.providers.unwrap().primary,
            Some(primary.clone())
        );
        let without_primary = Profile::builder_testnet("s", "a", "n", "a")
            .primary_provider(primary)
            .secondary_provider(ProviderRecord::default())
            .primary_provider(None)
            .build();
        let providers = without_primary.providers.unwrap();
        assert_eq!(providers.primary, None);
        assert_eq!(providers.secondary, Some(ProviderRecord::default()));
        let record = ProviderRecord::new("Operator", "rpc.example", true);
        let secondary_only = Profile::builder_testnet("s", "a", "n", "a")
            .secondary_provider(record.clone())
            .oracle_provider(record.clone())
            .oracle_provider(None)
            .build();
        assert_eq!(
            secondary_only.providers.unwrap().secondary,
            Some(record.clone())
        );
        let oracle_only = Profile::builder_mainnet("https://primary.example", "s", "a", "n", "a")
            .oracle_provider(record.clone())
            .secondary_provider(record.clone())
            .secondary_provider(None)
            .build();
        assert_eq!(oracle_only.providers.unwrap().oracle, Some(record));
    }

    #[test]
    fn default_rpc_credential_names_profile_and_role() {
        for (role, account) in [
            (ProviderRole::Primary, "primary"),
            (ProviderRole::Secondary, "secondary"),
            (ProviderRole::Oracle, "oracle"),
        ] {
            assert_eq!(
                KeyringEntryRef::default_rpc_credential("alice.main", role),
                KeyringEntryRef::new("stellar-agent-rpc-alice.main", account)
            );
            assert_eq!(role.as_str(), account);
            assert_eq!(role.to_string(), account);
        }
        assert_eq!(ProviderRole::Primary.url_field(), "rpc_url");
        assert_eq!(ProviderRole::Secondary.url_field(), "secondary_rpc_url");
        assert_eq!(ProviderRole::Oracle.url_field(), "oracle_provider_url");
        assert_eq!(
            ProviderRole::Oracle.placement_name_field(),
            "providers.oracle.placement.name"
        );
    }

    /// The reference and the placement are public metadata and print in
    /// `Debug`, in the redacted view, and in its serialization.
    #[test]
    #[serial_test::serial]
    fn profile_debug_prints_credential_reference_and_placement() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = Profile::builder_testnet("s", "a", "n", "a")
            .primary_provider(
                PrimaryProviderRecord::new("Primary operator", "primary.example").with_credential(
                    KeyringEntryRef::new("SERVICE_SENTINEL", "ACCOUNT_SENTINEL"),
                    RpcCredentialPlacement::Header {
                        name: "HEADER_SENTINEL".to_owned(),
                    },
                ),
            )
            .oracle_provider(
                ProviderRecord::new("Oracle operator", "oracle.example", true).with_credential(
                    KeyringEntryRef::new("ORACLE_SERVICE", "oracle"),
                    RpcCredentialPlacement::Query {
                        name: "QUERY_SENTINEL".to_owned(),
                    },
                ),
            )
            .build();
        for rendered in [
            format!("{profile:?}"),
            format!("{:?}", profile.redacted()),
            serde_json::to_string(&profile.redacted()).unwrap(),
        ] {
            for expected in [
                "SERVICE_SENTINEL",
                "ACCOUNT_SENTINEL",
                "HEADER_SENTINEL",
                "ORACLE_SERVICE",
                "QUERY_SENTINEL",
            ] {
                assert!(rendered.contains(expected), "{expected}: {rendered}");
            }
        }
    }

    /// Programmatic deserialization of a placement refuses a key its kind
    /// does not have, `name` beside `kind = "path"` included.
    #[test]
    fn rpc_credential_placement_serde_refuses_extra_keys() {
        for (text, expected) in [
            (
                "kind = \"header\"\nname = \"X-API-Key\"",
                RpcCredentialPlacement::Header {
                    name: "X-API-Key".to_owned(),
                },
            ),
            (
                "kind = \"query\"\nname = \"apikey\"",
                RpcCredentialPlacement::Query {
                    name: "apikey".to_owned(),
                },
            ),
            ("kind = \"path\"", RpcCredentialPlacement::Path {}),
        ] {
            assert_eq!(
                toml::from_str::<RpcCredentialPlacement>(text).unwrap(),
                expected
            );
            let serialized = toml::to_string(&expected).unwrap();
            assert_eq!(
                toml::from_str::<RpcCredentialPlacement>(&serialized).unwrap(),
                expected
            );
        }
        for text in [
            "kind = \"path\"\nname = \"key\"",
            "kind = \"header\"\nname = \"X\"\nextra = 1",
            "kind = \"header\"",
            "kind = \"cookie\"\nname = \"X\"",
            "name = \"X\"",
        ] {
            assert!(
                toml::from_str::<RpcCredentialPlacement>(text).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn rpc_credential_value_rules_apply_in_order() {
        assert_eq!(MAX_RPC_CREDENTIAL_BYTES, 1024);
        assert_eq!(
            check_rpc_credential_value(""),
            Err(RpcCredentialDefect::Empty)
        );
        assert_eq!(
            check_rpc_credential_value(&"a".repeat(MAX_RPC_CREDENTIAL_BYTES)),
            Ok(())
        );
        assert_eq!(
            check_rpc_credential_value(&"a".repeat(MAX_RPC_CREDENTIAL_BYTES + 1)),
            Err(RpcCredentialDefect::TooLong)
        );
        assert_eq!(
            check_rpc_credential_value(&format!("{}\n", "a".repeat(MAX_RPC_CREDENTIAL_BYTES + 76))),
            Err(RpcCredentialDefect::TooLong)
        );
        for value in ["a\nb", "a\tb", "\u{7f}", "a\u{0}", "\r"] {
            assert_eq!(
                check_rpc_credential_value(value),
                Err(RpcCredentialDefect::ControlCharacter),
                "{value:?}"
            );
        }
        for value in ["Bearer abc", "k\u{e9}y", "a b+c/d%e", "~"] {
            assert_eq!(check_rpc_credential_value(value), Ok(()), "{value:?}");
        }
    }

    /// Only a path placement refuses `.` and `..`, after the value rules.
    #[test]
    fn a_path_placement_refuses_dot_segments() {
        let path = RpcCredentialPlacement::Path {};
        let query = RpcCredentialPlacement::Query {
            name: "key".to_owned(),
        };
        for value in [".", ".."] {
            assert_eq!(
                check_placed_rpc_credential(value, &path),
                Err(RpcCredentialDefect::DotSegment)
            );
            assert_eq!(check_placed_rpc_credential(value, &query), Ok(()));
        }
        for value in ["...", ".a", "%2e"] {
            assert_eq!(check_placed_rpc_credential(value, &path), Ok(()), "{value}");
        }
        assert_eq!(
            check_placed_rpc_credential("", &path),
            Err(RpcCredentialDefect::Empty)
        );
    }

    #[test]
    #[serial_test::serial]
    fn provider_metadata_is_visible_in_show_and_debug() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = Profile::builder_testnet("s", "a", "n", "a")
            .rpc_url(concat!(
                "https://USER_SECRET:PASS_SECRET@primary.example/",
                "PATH_SECRET?QUERY_SECRET#FRAGMENT_SECRET",
            ))
            .secondary_provider(ProviderRecord::new(
                "OPERATOR_SENTINEL",
                "secondary.example",
                false,
            ))
            .oracle_provider(ProviderRecord::new(
                "ORACLE_OPERATOR_SENTINEL",
                "oracle.example",
                true,
            ))
            .build();
        let providers = profile.providers.as_ref().unwrap();
        for (rendered, flag) in [
            (
                serde_json::to_string(&profile.redacted()).unwrap(),
                r#""independent_of_primary":false"#,
            ),
            (format!("{profile:?}"), "independent_of_primary: false"),
            (
                format!("{:?}", profile.redacted()),
                "independent_of_primary: false",
            ),
            (format!("{providers:?}"), "independent_of_primary: false"),
            (
                format!("{:?}", providers.secondary.as_ref().unwrap()),
                "independent_of_primary: false",
            ),
        ] {
            assert!(rendered.contains("OPERATOR_SENTINEL"), "{rendered}");
            assert!(rendered.contains("independent_of_primary"), "{rendered}");
            assert!(rendered.contains(flag), "{rendered}");
            for secret in [
                "USER_SECRET",
                "PASS_SECRET",
                "PATH_SECRET",
                "QUERY_SECRET",
                "FRAGMENT_SECRET",
            ] {
                assert!(!rendered.contains(secret), "{rendered}");
            }
        }
    }
    #[test]
    #[serial_test::serial]
    fn cross_check_thresholds_are_visible_in_show_and_debug() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::asset_id::CanonicalAsset;
        use crate::cross_check::CrossCheckThresholds;
        let issuer = stellar_strkey::ed25519::PublicKey([7; 32])
            .to_string()
            .to_string();
        let contract = stellar_strkey::Contract([9; 32]).to_string().to_string();
        let classic = CanonicalAsset::classic("USD", &issuer).unwrap();
        let token = CanonicalAsset::contract(&contract).unwrap();
        let mut profile = Profile::builder_testnet("s", "a", "n", "a").build();
        let shown = serde_json::to_value(profile.redacted()).unwrap();
        assert!(shown.get("cross_check_thresholds").is_none(), "{shown}");
        profile.cross_check_thresholds = CrossCheckThresholds::new(
            [(classic.clone(), 5), (token.clone(), 70_000_000_000)]
                .into_iter()
                .collect(),
        )
        .unwrap();
        let shown = serde_json::to_value(profile.redacted()).unwrap();
        assert_eq!(
            shown["cross_check_thresholds"],
            serde_json::json!({ classic.to_string(): "5", contract.clone(): "70000000000" })
        );
        let table = format!("{:?}", profile.cross_check_thresholds);
        for part in [
            issuer.as_str(),
            "USD",
            contract.as_str(),
            "5",
            "70000000000",
        ] {
            assert!(table.contains(part), "{table}");
        }
        for rendered in [format!("{profile:?}"), format!("{:?}", profile.redacted())] {
            assert!(
                rendered.contains(&format!("cross_check_thresholds: {table}")),
                "{rendered}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn the_two_chain_builders_differ_only_in_chain_fields() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let url = "https://shared-rpc.example";
        let testnet = Profile::builder_testnet("sig-svc", "acct", "nonce-svc", "nonce-acct")
            .rpc_url(url)
            .build();
        let mainnet =
            Profile::builder_mainnet(url, "sig-svc", "acct", "nonce-svc", "nonce-acct").build();

        let mut testnet_doc: toml::Table =
            toml::from_str(&toml::to_string(&testnet).unwrap()).unwrap();
        let mut mainnet_doc: toml::Table =
            toml::from_str(&toml::to_string(&mainnet).unwrap()).unwrap();
        for key in ["chain_id", "network_passphrase"] {
            assert!(testnet_doc.remove(key).is_some(), "missing {key}");
            assert!(mainnet_doc.remove(key).is_some(), "missing {key}");
        }
        assert_eq!(testnet_doc, mainnet_doc);
    }

    #[test]
    #[serial_test::serial]
    fn the_builder_sets_the_version_from_the_setting() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let protected_testnet = Profile::builder_testnet("s", "a", "n", "a")
            .protections(ProtectionSetting::MainnetEquivalent)
            .build();
        assert_eq!(protected_testnet.version, 3);
        assert_eq!(
            protected_testnet.stored_protections(),
            Some(ProtectionSetting::MainnetEquivalent)
        );
        assert!(protected_testnet.protection_requirements().is_protected());

        let standard_testnet = Profile::builder_testnet("s", "a", "n", "a")
            .protections(ProtectionSetting::Standard)
            .build();
        assert_eq!(standard_testnet.version, 2);
        assert_eq!(
            standard_testnet.stored_protections(),
            Some(ProtectionSetting::Standard)
        );
        assert!(!standard_testnet.protection_requirements().is_protected());

        let default_testnet = Profile::builder_testnet("s", "a", "n", "a").build();
        assert_eq!(default_testnet.version, 2);
        assert_eq!(default_testnet.stored_protections(), None);

        let default_mainnet =
            Profile::builder_mainnet("https://rpc.example", "s", "a", "n", "a").build();
        assert_eq!(default_mainnet.version, 2);
        assert_eq!(default_mainnet.stored_protections(), None);

        let explicit_mainnet = Profile::builder_mainnet("https://rpc.example", "s", "a", "n", "a")
            .protections(ProtectionSetting::MainnetEquivalent)
            .build();
        assert_eq!(explicit_mainnet.version, 2);
        assert_eq!(
            explicit_mainnet.stored_protections(),
            Some(ProtectionSetting::MainnetEquivalent)
        );

        let invalid_mainnet = Profile::builder_mainnet("https://rpc.example", "s", "a", "n", "a")
            .protections(ProtectionSetting::Standard)
            .build();
        assert_eq!(invalid_mainnet.version, 2);
        assert_eq!(
            invalid_mainnet.stored_protections(),
            Some(ProtectionSetting::Standard)
        );
        assert!(invalid_mainnet.protection_requirements().is_protected());
    }

    #[test]
    #[serial_test::serial]
    fn redacted_profile_reports_the_effective_protections() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let default_testnet = Profile::builder_testnet("s", "a", "n", "a").build();
        assert_eq!(
            default_testnet.redacted().protections,
            ProtectionSetting::Standard
        );
        assert!(format!("{default_testnet:?}").contains("protections: None"));

        let protected_testnet = Profile::builder_testnet("s", "a", "n", "a")
            .protections(ProtectionSetting::MainnetEquivalent)
            .build();
        assert_eq!(
            protected_testnet.redacted().protections,
            ProtectionSetting::MainnetEquivalent
        );
        assert!(format!("{protected_testnet:?}").contains("protections: Some(MainnetEquivalent)"));

        let mainnet = Profile::builder_mainnet("https://rpc.example", "s", "a", "n", "a").build();
        assert_eq!(
            mainnet.redacted().protections,
            ProtectionSetting::MainnetEquivalent
        );
    }

    #[test]
    #[serial_test::serial]
    fn protected_role_provider_validation_matrix() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let valid_profile = |chain: Caip2| {
            let mut p = if chain == Caip2::Mainnet {
                Profile::builder_mainnet_named(
                    "prot",
                    "https://PRIMARY.example:8443/v1/rpc",
                    "s",
                    "a",
                    "n",
                    "a",
                )
                .build()
            } else {
                Profile::builder_testnet_named("prot", "s", "a", "n", "a")
                    .protections(ProtectionSetting::MainnetEquivalent)
                    .rpc_url("https://PRIMARY.example:8443/v1/rpc")
                    .build()
            };
            p.secondary_rpc_url = Some("https://shared.example./rpc".to_owned());
            p.oracle_provider_url = Some("https://shared.example/oracle".parse().unwrap());
            p.providers = Some(Providers {
                primary: Some(PrimaryProviderRecord::new("Primary Op", "primary.example.")),
                secondary: Some(ProviderRecord::new("Shared Op", "SHARED.EXAMPLE", true)),
                oracle: Some(ProviderRecord::new("Shared Op", "shared.example.", true)),
            });
            p
        };

        // Positive controls: case, trailing dot, port, path, and secondary/oracle sharing pass.
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            let profile = valid_profile(chain);
            assert!(
                check_profile_role_provider(
                    &profile,
                    ProviderRole::Secondary,
                    profile.secondary_rpc_url.as_deref().unwrap()
                )
                .is_ok()
            );
            assert!(
                check_profile_role_provider(
                    &profile,
                    ProviderRole::Oracle,
                    profile.oracle_provider_url.as_ref().unwrap().as_str()
                )
                .is_ok()
            );
        }

        // URL rule checks with secret sentinel scrubbed from Display and Debug.
        let url_cases = [
            (
                sentinel::UNPARSEABLE,
                EndpointUrlRejection::Unparseable(Url::parse(sentinel::UNPARSEABLE).unwrap_err()),
            ),
            (sentinel::FTP, EndpointUrlRejection::UnsupportedScheme),
            (sentinel::HTTP, EndpointUrlRejection::ProtectedRequiresHttps),
            (
                sentinel::HTTPS,
                EndpointUrlRejection::ProtectedCredentialInUrl,
            ),
        ];
        for (bad_url, expected) in &url_cases {
            for role in [ProviderRole::Secondary, ProviderRole::Oracle] {
                let profile = valid_profile(Caip2::Testnet);
                let err = check_profile_role_provider(&profile, role, bad_url).unwrap_err();
                assert!(
                    matches!(
                        &err,
                        RoleProviderValidationError::EndpointUrl(EndpointUrlError {
                            field,
                            reason,
                        }) if *field == role.url_field() && reason == expected
                    ),
                    "unexpected {err:?}"
                );
                let validation = err.to_validation_error("prot");
                assert_eq!(validation.code(), "validation.config_invalid");
                assert_no_sentinel(&validation.to_string());
                assert_no_sentinel(&format!("{validation:?}"));
            }
            // Primary URL is also validated before provider records.
            let mut primary_bad = valid_profile(Caip2::Testnet);
            primary_bad.rpc_url = (*bad_url).to_owned();
            let err = check_profile_role_provider(
                &primary_bad,
                ProviderRole::Oracle,
                "https://shared.example/oracle",
            )
            .unwrap_err();
            assert!(matches!(
                err,
                RoleProviderValidationError::EndpointUrl(EndpointUrlError {
                    field: "rpc_url",
                    ..
                })
            ));
        }

        // Provider attestation matrix on protected testnet and mainnet.
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            for role in [ProviderRole::Secondary, ProviderRole::Oracle] {
                let url = if role == ProviderRole::Secondary {
                    "https://shared.example/rpc"
                } else {
                    "https://shared.example/oracle"
                };

                // Missing consumed role record.
                let mut p = valid_profile(chain);
                if role == ProviderRole::Secondary {
                    p.providers.as_mut().unwrap().secondary = None;
                } else {
                    p.providers.as_mut().unwrap().oracle = None;
                }
                let err = check_profile_role_provider(&p, role, url).unwrap_err();
                assert_eq!(
                    err,
                    RoleProviderValidationError::ProviderAttestation(ProviderAttestationError {
                        field: role.record_field(),
                        reason: ProviderAttestationRejection::MissingRecord {
                            url_field: role.url_field(),
                        },
                    })
                );
                let val = err.to_validation_error("prot");
                assert_eq!(val.code(), "validation.provider_attestation_invalid");

                // Empty operator on primary and on consumed role.
                let mut p = valid_profile(chain);
                p.providers
                    .as_mut()
                    .unwrap()
                    .primary
                    .as_mut()
                    .unwrap()
                    .operator = " \t ".into();
                let err = check_profile_role_provider(&p, role, url).unwrap_err();
                assert_eq!(
                    err,
                    RoleProviderValidationError::ProviderAttestation(ProviderAttestationError {
                        field: "providers.primary.operator",
                        reason: ProviderAttestationRejection::EmptyOperator,
                    })
                );

                let mut p = valid_profile(chain);
                let rec = if role == ProviderRole::Secondary {
                    p.providers.as_mut().unwrap().secondary.as_mut().unwrap()
                } else {
                    p.providers.as_mut().unwrap().oracle.as_mut().unwrap()
                };
                rec.operator = "   ".into();
                let err = check_profile_role_provider(&p, role, url).unwrap_err();
                assert_eq!(
                    err,
                    RoleProviderValidationError::ProviderAttestation(ProviderAttestationError {
                        field: role.operator_field(),
                        reason: ProviderAttestationRejection::EmptyOperator,
                    })
                );

                // Host mismatch on consumed role and on primary.
                let mut p = valid_profile(chain);
                let rec = if role == ProviderRole::Secondary {
                    p.providers.as_mut().unwrap().secondary.as_mut().unwrap()
                } else {
                    p.providers.as_mut().unwrap().oracle.as_mut().unwrap()
                };
                rec.host = "other.example".into();
                let err = check_profile_role_provider(&p, role, url).unwrap_err();
                assert_eq!(
                    err,
                    RoleProviderValidationError::ProviderAttestation(ProviderAttestationError {
                        field: role.host_field(),
                        reason: ProviderAttestationRejection::HostMismatch {
                            url_field: role.url_field(),
                        },
                    })
                );

                let mut p = valid_profile(chain);
                p.providers.as_mut().unwrap().primary.as_mut().unwrap().host =
                    "other.example".into();
                let err = check_profile_role_provider(&p, role, url).unwrap_err();
                assert_eq!(
                    err,
                    RoleProviderValidationError::ProviderAttestation(ProviderAttestationError {
                        field: "providers.primary.host",
                        reason: ProviderAttestationRejection::HostMismatch {
                            url_field: "rpc_url",
                        },
                    })
                );

                // IndependenceRequired.
                let mut p = valid_profile(chain);
                let rec = if role == ProviderRole::Secondary {
                    p.providers.as_mut().unwrap().secondary.as_mut().unwrap()
                } else {
                    p.providers.as_mut().unwrap().oracle.as_mut().unwrap()
                };
                rec.independent_of_primary = false;
                let err = check_profile_role_provider(&p, role, url).unwrap_err();
                assert_eq!(
                    err,
                    RoleProviderValidationError::ProviderAttestation(ProviderAttestationError {
                        field: role.independence_field(),
                        reason: ProviderAttestationRejection::IndependenceRequired,
                    })
                );

                // SamePrimaryHost (with case + trailing dot normalization).
                let mut p = valid_profile(chain);
                let rec = if role == ProviderRole::Secondary {
                    p.providers.as_mut().unwrap().secondary.as_mut().unwrap()
                } else {
                    p.providers.as_mut().unwrap().oracle.as_mut().unwrap()
                };
                rec.host = "primary.example".into();
                let err = check_profile_role_provider(&p, role, "https://primary.example/alt")
                    .unwrap_err();
                assert_eq!(
                    err,
                    RoleProviderValidationError::ProviderAttestation(ProviderAttestationError {
                        field: role.url_field(),
                        reason: ProviderAttestationRejection::SamePrimaryHost {
                            record_field: role.record_field(),
                        },
                    })
                );

                // PrimaryRecordRequired.
                let mut p = valid_profile(chain);
                p.providers.as_mut().unwrap().primary = None;
                let err = check_profile_role_provider(&p, role, url).unwrap_err();
                assert_eq!(
                    err,
                    RoleProviderValidationError::ProviderAttestation(ProviderAttestationError {
                        field: "providers.primary",
                        reason: ProviderAttestationRejection::PrimaryRecordRequired,
                    })
                );

                // SharedOperator (with whitespace and case/sharp-s folding).
                let mut p = valid_profile(chain);
                p.providers
                    .as_mut()
                    .unwrap()
                    .primary
                    .as_mut()
                    .unwrap()
                    .operator = "Straße Ops".into();
                let rec = if role == ProviderRole::Secondary {
                    p.providers.as_mut().unwrap().secondary.as_mut().unwrap()
                } else {
                    p.providers.as_mut().unwrap().oracle.as_mut().unwrap()
                };
                rec.operator = "  STRASSE OPS  ".into();
                let err = check_profile_role_provider(&p, role, url).unwrap_err();
                assert_eq!(
                    err,
                    RoleProviderValidationError::ProviderAttestation(ProviderAttestationError {
                        field: role.operator_field(),
                        reason: ProviderAttestationRejection::SharedOperator,
                    })
                );
            }
        }

        // Standard testnet control permits HTTP/userinfo and omits provider records.
        let std_profile = Profile::builder_testnet_named("std", "s", "a", "n", "a")
            .rpc_url("http://user:pw@127.0.0.1:8000")
            .build();
        assert!(
            check_profile_role_provider(
                &std_profile,
                ProviderRole::Oracle,
                "http://user:pw@127.0.0.1:8000"
            )
            .is_ok()
        );
    }
}
