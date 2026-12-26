//! Profile-config schema migration.
//!
//! The migration mechanism is invoked by `stellar-agent profile migrate <name>`.
//! It reads the profile at version N, applies the chain of migration functions to
//! reach the current supported version, then writes back atomically (temp-file +
//! rename).
//!
//! # Atomicity contract
//!
//! The file is written as every save of a profile is; see
//! [`crate::profile::loader::save`] for the guarantee and its limit on
//! networked filesystems and Windows. A refused migration leaves the original
//! file in place, because the rename comes after the migration function
//! completes. After a failed save the file can be the old or the new one: the
//! flush of the directory follows the rename.
//!
//! # Unknown keys
//!
//! A version 1 file that holds a key version 1 does not have is refused, because
//! the migration would drop the key. The refusal comes before anything is
//! written and shows no key from the file.
//!
//! # Concurrent commands
//!
//! [`migrate`] holds the profile lock from the read of the file to its write,
//! so it cannot overwrite an edit of another wallet command. A program that
//! does not take the lock, such as an editor, is not held back.
//!
//! # Supported migrations
//!
//! | From → To | Function |
//! |-----------|----------|
//! | v1 → v2   | `migrate_v1_to_v2` |

use std::path::{Path, PathBuf};

use super::loader::{
    ProfileLoadError, ProfileSaveError, lock_stored_profile, replace_profile_file,
};
use super::protections::{PROTECTED_SCHEMA_VERSION, STANDARD_SCHEMA_VERSION};
use super::schema::{KeyringEntryRef, PolicyConfig, PolicyEngineKind, Profile};

// ─────────────────────────────────────────────────────────────────────────────
// Internal: v1-only partial loader used exclusively by migrate_v1_to_v2.
//
// The main loader accepts only schema versions 2 and 3.  To migrate a v1
// profile we need a loader that accepts version 1 without requiring the
// v2-specific fields.  This partial struct and the associated figment
// extraction are intentionally private to this module.
// ─────────────────────────────────────────────────────────────────────────────

/// The schema version this module migrates from.
const V1_SCHEMA_VERSION: u32 = 1;

/// The top-level keys of a version 1 file: `version` and the fields of
/// [`PartialV1Profile`].
const V1_KEYS: [&str; 8] = [
    "version",
    "chain_id",
    "rpc_url",
    V1_SIGNER_TABLE,
    V1_NONCE_TABLE,
    "usd_threshold",
    "audit_log_path",
    "mcp_disabled",
];

/// The table of a version 1 file that names the signer entry.
const V1_SIGNER_TABLE: &str = "mcp_signer_default";

/// The table of a version 1 file that names the nonce key entry.
const V1_NONCE_TABLE: &str = "mcp_nonce_key_alias";

/// The keys of [`V1_SIGNER_TABLE`] and [`V1_NONCE_TABLE`]: the fields of
/// [`KeyringEntryRef`].
const V1_ENTRY_KEYS: [&str; 2] = ["service", "account"];

/// The fields of a version 1 file. [`V1_KEYS`] names them all.
#[derive(serde::Deserialize)]
struct PartialV1Profile {
    chain_id: super::caip2::Caip2,
    rpc_url: Option<String>,
    mcp_signer_default: KeyringEntryRef,
    mcp_nonce_key_alias: KeyringEntryRef,
    /// `usd_threshold` is the v1 wire key name; it maps onto the v2
    /// `Profile::cross_check_threshold_stroops` field during migration.
    #[serde(default)]
    usd_threshold: u64,
    audit_log_path: Option<std::path::PathBuf>,
    #[serde(default)]
    mcp_disabled: bool,
}

/// Extracts a v1 profile from the profile body, bypassing the loader version
/// check.
///
/// This is the ONLY call site that should accept version `1`; the production
/// loader accepts only versions `2` and `3`.
///
/// # Errors
///
/// Returns [`ProfileLoadError`] on figment extraction failure.
fn load_v1(body: &str) -> Result<PartialV1Profile, ProfileLoadError> {
    use figment::{
        Figment,
        providers::{Format, Toml},
    };

    Figment::new()
        .merge(Toml::string(body))
        .extract()
        .map_err(super::loader::extraction_error)
}

// ─────────────────────────────────────────────────────────────────────────────
// Public types
// ─────────────────────────────────────────────────────────────────────────────

/// Errors produced during profile migration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MigrateError {
    /// The profile could not be loaded, or the migrated profile breaks a load
    /// rule.
    ///
    /// The outer message adds no profile name, though the formatted `source`
    /// still includes the supplied profile name for
    /// [`ProfileLoadError::MainnetRpcUrlRequired`] and
    /// [`ProfileLoadError::InvalidEndpointUrl`].
    #[error("migration failed to load the profile: {source}")]
    Load {
        /// The underlying load error (boxed to keep the enum variant small).
        #[source]
        source: Box<ProfileLoadError>,
    },

    /// Another command holds the profile lock, or the profile could not be
    /// saved after migration.
    #[error("migration failed to save the profile: {source}")]
    Save {
        /// The underlying save error.
        #[source]
        source: ProfileSaveError,
    },

    /// The profile file's `version` is neither already supported (`2` or `3`)
    /// nor a version with a migration path (`1`).
    ///
    /// Returned directly after reading the file's `version` field when no
    /// migration step matches it (for example, version `0` or version `4`).
    /// The text never states the version found in the file.
    #[error(
        "this wallet reads profile versions {STANDARD_SCHEMA_VERSION} and \
         {PROTECTED_SCHEMA_VERSION} and migrates version {V1_SCHEMA_VERSION}"
    )]
    UnknownVersion,

    /// A version 1 file holds keys that version 1 does not have. Nothing is
    /// written.
    ///
    /// The text shows no unknown key and no value: a misplaced key can be
    /// secret text.
    #[error(
        "the profile file holds {count} unknown key(s) {}; version 1 has {} there. Correct or \
         remove the unknown keys, then run the command again",
        table.map_or_else(|| "at the top level".to_owned(), |table| format!("in [{table}]")),
        known.join(", ")
    )]
    UnknownKeys {
        /// The table that holds them, or `None` for the top level.
        table: Option<&'static str>,
        /// How many keys of that table are unknown.
        count: usize,
        /// The keys version 1 has in that table.
        known: &'static [&'static str],
    },
}

/// Result of a migration attempt.
///
/// Callers match every variant without a wildcard arm, so a new outcome fails
/// their build instead of being reported as another one.
#[derive(Debug)]
pub enum MigrateOutcome {
    /// The profile is already at a supported schema version (2 or 3); the file
    /// was not touched.
    NoOp {
        /// The profile's current schema version (`2` or `3`).
        version: u32,
    },
    /// The profile was migrated from `from_version` to `to_version`.
    Migrated {
        /// The schema version before migration.
        from_version: u32,
        /// The schema version after migration.
        to_version: u32,
        /// The path to the migrated profile file.
        path: PathBuf,
    },
}

/// Target schema version for v1 profile migration.
const CURRENT_VERSION: u32 = STANDARD_SCHEMA_VERSION;

// ─────────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────────

/// Migrates a v1 profile in the given directory to schema version 2.
///
/// If the profile is already at schema version 2 or 3, returns
/// [`MigrateOutcome::NoOp`] without touching the file.
///
/// On success, the original file is atomically replaced with the migrated
/// content (temp-file + rename).  Every refusal before the save leaves the
/// original file in place.  A failed save can come after the replacement,
/// when the flush of the directory fails.
///
/// # Errors
///
/// - [`MigrateError::Load`] if the profile file does not exist
///   ([`ProfileLoadError::NotFound`]), cannot be read, is being deleted, names no `rpc_url` on
///   mainnet ([`ProfileLoadError::MainnetRpcUrlRequired`]), or carries an
///   endpoint URL that breaks
///   [`check_endpoint_url`](super::schema::check_endpoint_url)
///   ([`ProfileLoadError::InvalidEndpointUrl`]).  Nothing is written, and the
///   file stays as it was.
/// - [`MigrateError::Save`]: another command holds the profile lock
///   ([`ProfileSaveError::Busy`]), or the migrated profile could not be saved.
/// - [`MigrateError::UnknownKeys`]: a version 1 file holds a key that version 1
///   does not have.
/// - [`MigrateError::UnknownVersion`]: no migration path exists from the
///   profile's current version (can only happen when the profile is at a
///   version the wallet does not know how to migrate from).
pub fn migrate(name: &str, profile_dir: &Path) -> Result<MigrateOutcome, MigrateError> {
    // The file is read once; the version peek and the v1 extraction both
    // work on this body, so they cannot observe two different files.
    let (_lock, _, body) = lock_stored_profile(name, profile_dir).map_err(|error| match error {
        ProfileSaveError::Load(source) | ProfileSaveError::DeletionPending(source) => {
            load_refusal(source)
        }
        ProfileSaveError::InvalidName { reason } => {
            load_refusal(ProfileLoadError::InvalidName { reason })
        }
        source => MigrateError::Save { source },
    })?;

    // Peek at the version field without requiring v2-specific fields.
    let raw_version = peek_version(&body)?;

    if matches!(
        raw_version,
        STANDARD_SCHEMA_VERSION | PROTECTED_SCHEMA_VERSION
    ) {
        return Ok(MigrateOutcome::NoOp {
            version: raw_version,
        });
    }

    let from_version = raw_version;

    let migrated = apply_migrations(name, &body, from_version)?;

    let dest = replace_profile_file(name, &migrated, profile_dir)
        .map_err(|source| MigrateError::Save { source })?;

    Ok(MigrateOutcome::Migrated {
        from_version,
        to_version: CURRENT_VERSION,
        path: dest,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Wraps a load refusal as [`MigrateError::Load`].
fn load_refusal(source: ProfileLoadError) -> MigrateError {
    MigrateError::Load {
        source: Box::new(source),
    }
}

/// Reads only the `version` field from the profile body without requiring
/// any other fields to be present.
fn peek_version(body: &str) -> Result<u32, MigrateError> {
    use figment::{
        Figment,
        providers::{Format, Toml},
    };

    #[derive(serde::Deserialize)]
    struct VersionOnly {
        version: u32,
    }

    Figment::new()
        .merge(Toml::string(body))
        .extract::<VersionOnly>()
        .map(|v| v.version)
        .map_err(|e| load_refusal(super::loader::extraction_error(e)))
}

/// Applies the chain of migration functions from `from_version` to
/// [`CURRENT_VERSION`], taking the v1 fields from the profile `body`.
fn apply_migrations(name: &str, body: &str, from_version: u32) -> Result<Profile, MigrateError> {
    match from_version {
        V1_SCHEMA_VERSION => {
            refuse_unknown_v1_keys(body)?;
            let v1 = load_v1(body).map_err(load_refusal)?;
            migrate_v1_to_v2(name, v1)
        }
        _ => Err(MigrateError::UnknownVersion),
    }
}

/// Refuses the first table of a version 1 `body` that holds keys version 1 does
/// not have, the top level first.
///
/// A missing keyring table, or a value in its place that is no table, passes:
/// [`load_v1`] names it.
fn refuse_unknown_v1_keys(body: &str) -> Result<(), MigrateError> {
    use figment::{
        Figment,
        providers::{Format, Toml},
        value::{Dict, Value},
    };

    let check = |table, keys: &Dict, known: &'static [&'static str]| {
        let count = keys
            .keys()
            .filter(|key| !known.contains(&key.as_str()))
            .count();
        if count == 0 {
            Ok(())
        } else {
            Err(MigrateError::UnknownKeys {
                table,
                count,
                known,
            })
        }
    };
    let document: Dict = Figment::new()
        .merge(Toml::string(body))
        .extract()
        .map_err(|e| load_refusal(super::loader::extraction_error(e)))?;
    check(None, &document, &V1_KEYS)?;
    for table in [V1_SIGNER_TABLE, V1_NONCE_TABLE] {
        if let Some(Value::Dict(_, keys)) = document.get(table) {
            check(Some(table), keys, &V1_ENTRY_KEYS)?;
        }
    }
    Ok(())
}

/// Migrates a v1 profile to v2.
///
/// All v1 fields are preserved unchanged.  The lazy-mint v2 fields are
/// populated with default-derived keyring entry references and unset values.
/// `classic_fee_per_op_stroops` and `classic_max_fee_per_op_stroops` are
/// initialized to `None` so migrated profiles keep using the protocol default
/// per-operation classic fee with no cap. No key material is created here;
/// actual key material is created by the rotate-key CLI commands.
///
/// # Lazy-mint semantics
///
/// | New field | Default value | Key minted by |
/// |-----------|---------------|---------------|
/// | `audit_log_hash_chain_key_id` | `stellar-agent-audit-<name>/default` | `rotate-audit-key` |
/// | `policy_owner_key_id` | `stellar-agent-owner-<name>/default` | `enroll-owner-key` |
/// | `attestation_key_id` | `stellar-agent-attestation-<name>/default` | `rotate-attestation-key` |
/// | `counterparty_cache_key_id` | `stellar-agent-counterparty-<name>/default` | `rotate-counterparty-key` |
/// | `policy_window_state_key_id` | `stellar-agent-policy-window-<name>/default` | lazy-mint on first store write, or `rotate-policy-state-key` |
/// | `oracle_provider_url` | `None` | operator action |
/// | `policy.engine` | `Noop` | operator action |
/// | `classic_fee_per_op_stroops` | `None` | operator action |
/// | `classic_max_fee_per_op_stroops` | `None` | operator action |
///
/// # Endpoint
///
/// An explicit v1 `rpc_url` is carried verbatim; a testnet file without one
/// receives the testnet default.  Mainnet has no default, so a mainnet file
/// without `rpc_url` refuses with [`ProfileLoadError::MainnetRpcUrlRequired`].
/// The migrated profile must pass [`Profile::validate_endpoint_urls`]; a URL
/// that breaks the endpoint rule refuses with
/// [`ProfileLoadError::InvalidEndpointUrl`].  Both refusals happen before
/// anything is written.
///
/// # Idempotency
///
/// The public [`migrate`] function guards on schema versions 2 and 3 before
/// calling into [`apply_migrations`], so re-running on a v2 or v3 profile
/// returns `MigrateOutcome::NoOp` without ever reaching this function.
///
fn migrate_v1_to_v2(profile_name: &str, v1: PartialV1Profile) -> Result<Profile, MigrateError> {
    use super::schema::default_audit_log_path_for;

    // Unset v1 audit_log_path migrates to the PER-PROFILE v2 location the
    // field's contract documents; an explicit v1 value is carried verbatim.
    let audit_log_path = v1
        .audit_log_path
        .unwrap_or_else(|| default_audit_log_path_for(profile_name));

    let chain_id = v1.chain_id;
    let rpc_url = match (v1.rpc_url, chain_id.default_rpc_url()) {
        (Some(explicit), _) => explicit,
        (None, Some(default)) => default.to_owned(),
        (None, None) => {
            return Err(load_refusal(ProfileLoadError::MainnetRpcUrlRequired {
                name: profile_name.to_owned(),
            }));
        }
    };
    let network_passphrase = chain_id.network_passphrase().to_owned();

    let profile = Profile {
        overlaid_fields: Vec::new(),
        version: STANDARD_SCHEMA_VERSION,
        chain_id,
        protections: None,
        rpc_url,
        network_passphrase,
        mcp_signer_default: v1.mcp_signer_default,
        mcp_nonce_key_alias: v1.mcp_nonce_key_alias,
        cross_check_threshold_stroops: v1.usd_threshold,
        cross_check_thresholds: Default::default(),
        classic_fee_per_op_stroops: None,
        classic_max_fee_per_op_stroops: None,
        submit_timeout_seconds: None,
        audit_log_path,
        mcp_disabled: v1.mcp_disabled,
        // ── Lazy-mint defaults for new v2 fields ─────────────────────────────
        audit_log_hash_chain_key_id: KeyringEntryRef::default_audit_key(profile_name),
        policy_owner_key_id: KeyringEntryRef::default_owner_key(profile_name),
        attestation_key_id: KeyringEntryRef::default_attestation_key(profile_name),
        counterparty_cache_key_id: KeyringEntryRef::default_counterparty_key(profile_name),
        policy_window_state_key_id: KeyringEntryRef::default_policy_window_state_key(profile_name),
        oracle_provider_url: None,
        providers: None,
        policy: PolicyConfig {
            engine: PolicyEngineKind::Noop,
        },
        wallet: crate::profile::schema::WalletConfig::default(),
        smart_account_max_context_rule_scan_id: None,
        session_rule_max_horizon_ledgers: None,
        secondary_rpc_url: None,
        // Pool not yet initialized in v1→v2 migrations.
        pool_master_key_id: None,
        pool_config: None,
        pool_initialization: None,
        // Remote approval is off by default for migrated profiles.
        remote_approval: None,
        // Served pages stay neutral for migrated profiles.
        served_pages: None,
    };

    profile.validate_endpoint_urls().map_err(|source| {
        load_refusal(ProfileLoadError::InvalidEndpointUrl {
            name: profile_name.to_owned(),
            source,
        })
    })?;
    Ok(profile)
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
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use crate::profile::loader::{load_from_dir, save_to_dir};
    use crate::profile::schema::{MINIMUM_FLOOR, Profile};
    use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};

    // ── Helpers ──────────────────────────────────────────────────────────────

    /// Writes a v2 profile using the builder and returns the profile name.
    fn make_v2_profile(dir: &Path, name: &str) -> String {
        let profile = Profile::builder_testnet("svc", "acct", "nonce-svc", "nonce-acct")
            .with_profile_name(name)
            .audit_log_path(dir.join("audit.log"))
            .build();
        save_to_dir(name, &profile, dir).unwrap();
        name.to_owned()
    }

    /// Writes a minimal v1 TOML on `chain_id` with optional `rpc_url` and
    /// `usd_threshold`, and returns its path.
    fn write_v1_fixture(
        dir: &Path,
        name: &str,
        chain_id: &str,
        rpc_url: Option<&str>,
        usd_threshold: Option<u64>,
    ) -> PathBuf {
        let mut extra = String::new();
        if let Some(url) = rpc_url {
            extra.push_str(&format!("rpc_url = \"{url}\"\n"));
        }
        if let Some(threshold) = usd_threshold {
            extra.push_str(&format!("usd_threshold = {threshold}\n"));
        }
        let toml = format!(
            r#"version = 1
chain_id = "{chain_id}"
{extra}
[mcp_signer_default]
service = "stellar-agent-signer"
account = "{name}"

[mcp_nonce_key_alias]
service = "stellar-agent-nonce"
account = "{name}"
"#
        );
        let path = dir.join(format!("{name}.toml"));
        std::fs::write(&path, toml).unwrap();
        path
    }

    /// Writes a minimal v1 testnet TOML directly (bypasses the builder which emits v2).
    fn write_v1_toml(dir: &Path, name: &str) -> String {
        write_v1_fixture(dir, name, "stellar:testnet", None, None);
        name.to_owned()
    }

    // ── migrate_v2_is_noop ────────────────────────────────────────────────────

    #[test]
    fn pending_deletion_refuses_every_migration_version_without_writes() {
        for version in [1, 2, 3] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("pending.toml");
            let body = format!("version = {version}\n");
            std::fs::write(&path, &body).unwrap();
            std::fs::write(dir.path().join("pending.delete.json"), "{}").unwrap();
            let MigrateError::Load { source } = migrate("pending", dir.path()).unwrap_err() else {
                panic!("expected pending deletion")
            };
            assert_eq!(
                source.to_validation_error().code(),
                "profile.deletion_pending"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        }
    }

    /// A profile already at version 2 returns NoOp without touching the file.
    #[test]
    fn migrate_v2_is_noop() {
        let dir = tempfile::tempdir().unwrap();
        let name = make_v2_profile(dir.path(), "noop-test");

        let outcome = migrate(&name, dir.path()).unwrap();
        assert!(
            matches!(outcome, MigrateOutcome::NoOp { version: 2 }),
            "expected NoOp {{ version: 2 }}, got {outcome:?}"
        );
    }

    #[test]
    fn migrate_v2_noop_leaves_file_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let name = make_v2_profile(dir.path(), "noop-unchanged");
        let path = dir.path().join(format!("{name}.toml"));

        let before = std::fs::read_to_string(&path).unwrap();
        migrate(&name, dir.path()).unwrap();
        let after = std::fs::read_to_string(&path).unwrap();

        assert_eq!(before, after, "NoOp migration must not modify the file");
    }

    // ── migrate_v1_to_v2_round_trip ───────────────────────────────────────────

    /// A v1 TOML migrates to v2; all new fields are present at expected defaults.
    #[test]
    #[serial_test::serial]
    fn migrate_v1_to_v2_round_trip() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let name = write_v1_toml(dir.path(), "round-trip");

        let outcome = migrate(&name, dir.path()).unwrap();
        assert!(
            matches!(
                outcome,
                MigrateOutcome::Migrated {
                    from_version: 1,
                    to_version: 2,
                    ..
                }
            ),
            "expected Migrated 1→2, got {outcome:?}"
        );

        // Reload through the standard loader (requires v2).
        let loaded = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(loaded.version, 2);
        assert_eq!(
            loaded.audit_log_hash_chain_key_id.service,
            format!("stellar-agent-audit-{name}")
        );
        assert_eq!(loaded.audit_log_hash_chain_key_id.account, "default");
        assert_eq!(
            loaded.policy_owner_key_id.service,
            format!("stellar-agent-owner-{name}")
        );
        assert_eq!(loaded.policy_owner_key_id.account, "default");
        assert_eq!(
            loaded.attestation_key_id.service,
            format!("stellar-agent-attestation-{name}")
        );
        assert_eq!(loaded.attestation_key_id.account, "default");
        assert_eq!(
            loaded.counterparty_cache_key_id.service,
            format!("stellar-agent-counterparty-{name}")
        );
        assert_eq!(loaded.counterparty_cache_key_id.account, "default");
        assert_eq!(loaded.oracle_provider_url, None);
        assert_eq!(loaded.classic_fee_per_op_stroops, None);
        assert_eq!(
            loaded.policy.engine,
            crate::profile::schema::PolicyEngineKind::Noop
        );
        // A v1 profile without an explicit audit_log_path migrates to the
        // PER-PROFILE v2 location, never a host-global shared file.
        assert_eq!(
            loaded.audit_log_path,
            crate::profile::schema::default_audit_log_path_for(&name),
            "unset v1 audit_log_path must migrate to the per-profile default"
        );
    }

    // ── migrate_v1_to_v2_idempotent ───────────────────────────────────────────

    /// Running migrate twice on a v1 profile: first run migrates (1→2), second
    /// run returns NoOp (already at v2).
    #[test]
    #[serial_test::serial]
    fn migrate_v1_to_v2_idempotent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let name = write_v1_toml(dir.path(), "idempotent");

        let first = migrate(&name, dir.path()).unwrap();
        assert!(
            matches!(
                first,
                MigrateOutcome::Migrated {
                    from_version: 1,
                    to_version: 2,
                    ..
                }
            ),
            "first run must migrate"
        );

        let second = migrate(&name, dir.path()).unwrap();
        assert!(
            matches!(second, MigrateOutcome::NoOp { version: 2 }),
            "second run must be NoOp, got {second:?}"
        );
    }

    // ── migrate_v1_to_v2_preserves_existing_fields ────────────────────────────

    /// All v1 fields are unchanged after migration.
    #[test]
    #[serial_test::serial]
    fn migrate_v1_to_v2_preserves_existing_fields() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let name = write_v1_toml(dir.path(), "preserve-fields");

        migrate(&name, dir.path()).unwrap();

        let loaded = load_from_dir(&name, dir.path(), None).unwrap();

        // v1 field values as written by write_v1_toml.
        assert_eq!(loaded.mcp_signer_default.service, "stellar-agent-signer");
        assert_eq!(loaded.mcp_signer_default.account, name);
        assert_eq!(loaded.mcp_nonce_key_alias.service, "stellar-agent-nonce");
        assert_eq!(loaded.mcp_nonce_key_alias.account, name);
        assert_eq!(loaded.chain_id, crate::profile::caip2::Caip2::Testnet);
        // usd_threshold (v1 wire key) was not set in v1 TOML → defaults to 0
        // (effective = MINIMUM_FLOOR)
        assert_eq!(
            loaded.effective_cross_check_threshold_stroops(),
            MINIMUM_FLOOR
        );
        assert!(!loaded.mcp_disabled);
    }

    /// An explicit v1 `usd_threshold` value is carried into
    /// `cross_check_threshold_stroops`, and the migrated file on disk is
    /// written with the current key only (never the v1 wire key).
    #[test]
    #[serial_test::serial]
    fn migrate_v1_carries_explicit_usd_threshold_value() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let name = "carry-threshold";
        let above_floor = crate::profile::schema::MINIMUM_FLOOR + 11;
        write_v1_fixture(dir.path(), name, "stellar:testnet", None, Some(above_floor));

        migrate(name, dir.path()).unwrap();

        let written = std::fs::read_to_string(dir.path().join(format!("{name}.toml"))).unwrap();
        assert!(
            written.contains("cross_check_threshold_stroops ="),
            "migrated profile must serialize the current key; got:\n{written}"
        );
        assert!(
            !written.contains("usd_threshold"),
            "migrated profile must not serialize the v1 wire key; got:\n{written}"
        );

        let loaded = load_from_dir(name, dir.path(), None).unwrap();
        assert_eq!(loaded.cross_check_threshold_stroops, above_floor);
        assert_eq!(
            loaded.effective_cross_check_threshold_stroops(),
            above_floor
        );
    }

    // ── migrate_not_found ─────────────────────────────────────────────────────

    #[test]
    fn migrate_not_found_returns_load_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = migrate("nonexistent", dir.path()).unwrap_err();
        assert!(
            matches!(
                &err,
                MigrateError::Load { source }
                    if matches!(source.as_ref(), ProfileLoadError::NotFound)
            ),
            "expected a NotFound load error, got {err:?}"
        );
    }

    /// Missing-file and unknown-version migration errors do not repeat a
    /// seed-like profile name.
    #[test]
    fn a_seed_as_the_profile_name_is_not_echoed() {
        let seed = stellar_agent_test_support::rejected_value::seed_marker();
        let dir = tempfile::tempdir().unwrap();
        let err = migrate(&seed, dir.path()).unwrap_err();
        stellar_agent_test_support::rejected_value::assert_no_marker(&err, &seed);

        std::fs::write(
            dir.path().join(format!("{seed}.toml")),
            "version = 99\nchain_id = \"stellar:testnet\"\n",
        )
        .unwrap();
        let err = migrate(&seed, dir.path()).unwrap_err();
        assert!(
            matches!(err, MigrateError::UnknownVersion),
            "expected UnknownVersion, got {err:?}"
        );
        stellar_agent_test_support::rejected_value::assert_no_marker(&err, &seed);
    }

    // ── Endpoint rule ────────────────────────────────────────────────────────

    /// A v1 mainnet file that names no endpoint, a plaintext one, or one with
    /// userinfo refuses with the typed load error, and the file stays
    /// byte-identical. The error names no part of the URL.
    #[test]
    #[serial_test::serial]
    fn migrate_v1_mainnet_endpoint_refusals_leave_the_file_unchanged() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::profile::schema::sentinel::{self, assert_no_sentinel};
        use crate::profile::schema::{EndpointUrlError, EndpointUrlRejection};

        // `None` expects the missing-endpoint refusal; `Some` the endpoint
        // rule's refusal of `rpc_url` for that reason.
        let cases = [
            (None, None),
            (
                Some(sentinel::HTTP),
                Some(EndpointUrlRejection::ProtectedRequiresHttps),
            ),
            (
                Some(sentinel::HTTPS),
                Some(EndpointUrlRejection::ProtectedCredentialInUrl),
            ),
        ];
        for (rpc_url, endpoint_reason) in cases {
            let dir = tempfile::tempdir().unwrap();
            let path = write_v1_fixture(dir.path(), "mainnet-v1", "stellar:mainnet", rpc_url, None);
            let before = std::fs::read(&path).unwrap();

            let err = migrate("mainnet-v1", dir.path()).unwrap_err();
            let MigrateError::Load { source, .. } = &err else {
                panic!("{rpc_url:?}: expected a load refusal, got {err:?}");
            };
            match (source.as_ref(), endpoint_reason) {
                (ProfileLoadError::MainnetRpcUrlRequired { name }, None) => {
                    assert_eq!(name, "mainnet-v1");
                }
                (ProfileLoadError::InvalidEndpointUrl { source, .. }, Some(reason)) => {
                    assert_eq!(
                        source,
                        &EndpointUrlError {
                            field: "rpc_url",
                            reason,
                        }
                    );
                }
                (other, _) => panic!("{rpc_url:?}: unexpected {other:?}"),
            }
            assert_no_sentinel(&format!("{err} {err:?}"));
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "{rpc_url:?}: a refused migration must leave the v1 file byte-identical"
            );
        }
    }

    /// A v1 testnet file without `rpc_url` migrates to the testnet default.
    #[test]
    #[serial_test::serial]
    fn migrate_v1_testnet_without_rpc_url_takes_the_testnet_default() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        write_v1_fixture(dir.path(), "testnet-v1", "stellar:testnet", None, None);

        migrate("testnet-v1", dir.path()).unwrap();

        let loaded = load_from_dir("testnet-v1", dir.path(), None).unwrap();
        assert_eq!(loaded.rpc_url, crate::profile::caip2::TESTNET_RPC_URL);
    }

    /// A v1 mainnet file with an HTTPS endpoint migrates and keeps it.
    #[test]
    #[serial_test::serial]
    fn migrate_v1_mainnet_with_https_rpc_url_migrates() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        write_v1_fixture(
            dir.path(),
            "mainnet-v1-ok",
            "stellar:mainnet",
            Some("https://rpc.example.invalid"),
            None,
        );

        migrate("mainnet-v1-ok", dir.path()).unwrap();

        let loaded = load_from_dir("mainnet-v1-ok", dir.path(), None).unwrap();
        assert_eq!(loaded.chain_id, crate::profile::caip2::Caip2::Mainnet);
        assert_eq!(loaded.rpc_url, "https://rpc.example.invalid");
    }

    // ── migrate_unknown_version ───────────────────────────────────────────────

    #[test]
    fn migrate_unknown_version_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let toml = r#"version = 99
chain_id = "stellar:testnet"

[mcp_signer_default]
service = "s"
account = "a"

[mcp_nonce_key_alias]
service = "n"
account = "a"
"#;
        std::fs::write(dir.path().join("future.toml"), toml).unwrap();
        let err = migrate("future", dir.path()).unwrap_err();
        assert!(
            matches!(err, MigrateError::UnknownVersion),
            "expected UnknownVersion, got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "this wallet reads profile versions 2 and 3 and migrates version 1"
        );
    }

    // ── Unknown keys ──────────────────────────────────────────────────────────

    /// A version 1 file with every key that version 1 has.
    const EVERY_V1_KEY: &str = r#"version = 1
chain_id = "stellar:testnet"
rpc_url = "https://rpc.example.invalid"
usd_threshold = 7
audit_log_path = "/data/audit.jsonl"
mcp_disabled = true

[mcp_signer_default]
service = "s"
account = "a"

[mcp_nonce_key_alias]
service = "n"
account = "a"
"#;

    #[test]
    fn a_file_with_every_version_1_key_migrates() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("every.toml"), EVERY_V1_KEY).unwrap();
        migrate("every", dir.path()).unwrap();
        let loaded = load_from_dir("every", dir.path(), None).unwrap();
        assert_eq!(loaded.rpc_url, "https://rpc.example.invalid");
        assert_eq!(loaded.cross_check_threshold_stroops, 7);
        assert_eq!(loaded.audit_log_path, Path::new("/data/audit.jsonl"));
        assert!(loaded.mcp_disabled);
    }

    /// An unknown key refuses before any write. The text counts the keys of the
    /// table and names those of version 1, never the key or its value.
    #[test]
    fn an_unknown_version_1_key_refuses_without_naming_it() {
        const SECRET_WORD: &str = "correcthorsebatterystaple";
        let planted = format!("{SECRET_WORD} = \"{CREDENTIAL_MARKER}\"\n");
        let top_keys = "version, chain_id, rpc_url, mcp_signer_default, mcp_nonce_key_alias, \
                        usd_threshold, audit_log_path, mcp_disabled";
        let after = |header: &str| EVERY_V1_KEY.replace(header, &format!("{header}{planted}"));
        for (body, count, place, known) in [
            (after("version = 1\n"), 1, "at the top level", top_keys),
            (
                after("version = 1\n").replace("rpc_url", "rpc_uri"),
                2,
                "at the top level",
                top_keys,
            ),
            (
                after("[mcp_signer_default]\n"),
                1,
                "in [mcp_signer_default]",
                "service, account",
            ),
            (
                after("[mcp_nonce_key_alias]\n"),
                1,
                "in [mcp_nonce_key_alias]",
                "service, account",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("extra.toml");
            std::fs::write(&path, &body).unwrap();
            let err = migrate("extra", dir.path()).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "the profile file holds {count} unknown key(s) {place}; version 1 has {known} \
                     there. Correct or remove the unknown keys, then run the command again"
                )
            );
            assert_no_marker(&err, SECRET_WORD);
            assert_no_marker(&err, CREDENTIAL_MARKER);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
        }
    }

    /// A keyring table that is missing or no table is named by the loader.
    #[test]
    fn a_missing_version_1_table_is_named_by_the_loader() {
        for (signer, class) in [
            ("", "a required field is missing"),
            ("mcp_signer_default = 1\n", "a value has the wrong type"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let body = format!(
                "version = 1\nchain_id = \"stellar:testnet\"\n{signer}\
                 [mcp_nonce_key_alias]\nservice = \"n\"\naccount = \"a\"\n"
            );
            std::fs::write(dir.path().join("table.toml"), body).unwrap();
            let err = migrate("table", dir.path()).unwrap_err();
            assert!(matches!(err, MigrateError::Load { .. }), "{err:?}");
            let text = err.to_string();
            assert!(
                text.contains(class) && text.contains("mcp_signer_default"),
                "{text}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn migration_leaves_provider_records_absent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            let dir = tempfile::tempdir().unwrap();
            let name = "provider-migration";
            let path = write_v1_fixture(
                dir.path(),
                name,
                chain,
                Some("https://primary.example"),
                None,
            );
            migrate(name, dir.path()).unwrap();
            let file = std::fs::read_to_string(&path).unwrap();
            assert!(!file.contains("providers"));
            assert!(
                load_from_dir(name, dir.path(), None)
                    .unwrap()
                    .providers
                    .is_none()
            );
        }
    }

    #[test]
    fn a_migration_read_reports_position_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("position.toml");
        std::fs::write(&path, format!("version = 1\nchain_id = \"stellar:testnet\"\n\nrpc_url = \"https://user:{CREDENTIAL_MARKER}@rpc.example")).unwrap();
        let err = migrate("position", dir.path()).unwrap_err();
        assert_no_marker(&err, CREDENTIAL_MARKER);
        assert!(err.to_string().contains("line 4, column"), "{err}");
        let body = std::fs::read_to_string(&path).unwrap();
        let err = load_v1(&body).err().unwrap();
        assert_no_marker(&err, CREDENTIAL_MARKER);
    }

    #[test]
    #[serial_test::serial]
    fn a_version_3_profile_is_a_no_op() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet_named("protected-v3", "svc", "acct", "n", "a")
            .protections(crate::profile::ProtectionSetting::MainnetEquivalent)
            .audit_log_path(dir.path().join("audit.log"))
            .build();
        assert_eq!(profile.version, 3);
        let path = save_to_dir("protected-v3", &profile, dir.path()).unwrap();
        let before = std::fs::read(&path).unwrap();

        let outcome = migrate("protected-v3", dir.path()).unwrap();
        assert!(
            matches!(outcome, MigrateOutcome::NoOp { version: 3 }),
            "expected NoOp version 3, got {outcome:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}
