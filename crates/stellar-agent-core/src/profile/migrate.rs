//! Profile-config schema migration.
//!
//! The migration mechanism is invoked by `stellar-agent profile migrate <name>`.
//! It reads the profile at version N, applies the chain of migration functions to
//! reach the current supported version, then writes back atomically (temp-file +
//! rename).
//!
//! # Atomicity contract
//!
//! Atomic write uses `tempfile::NamedTempFile::persist` which resolves to
//! `rename(2)` on POSIX.  A failed migration leaves the original file in place
//! because the rename only occurs after the migration function completes
//! successfully.
//!
//! **Networked filesystem caveat:** `rename(2)` is atomic on single-host POSIX
//! filesystems (local ext4, APFS, NTFS via WSL).  NFSv3 and SMB mounts may
//! have weaker rename semantics; NFSv4 typically provides atomic rename but
//! client-cache races can still occur.  Operators using such mounts for the
//! stellar-agent state directory assume the same threat regime as the unchained
//! audit log — the keyring, not the TOML file, is the actual defence for
//! secret material.  On Windows, `tempfile::persist` uses
//! `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` which is not strictly atomic
//! against a crash between write and rename; see also the identical caveat on
//! [`super::loader::save`](`crate::profile::loader::save`) which documents the
//! Windows NTFS behaviour and the secret-material mitigating note.
//!
//! # TOCTOU accepted limitation
//!
//! The migration path contains a time-of-check / time-of-use window: the
//! profile file is read once at step 1, its version and v1 fields are taken
//! from that one body at step 2, and the result is written at step 3 (save).
//! A concurrent writer replacing the file between steps 1 and 3 is
//! overwritten by a migration derived from the body read at step 1.
//!
//! **Accepted limitation:** `stellar-agent profile migrate` is an
//! operator-driven CLI command, invoked interactively or in a maintenance
//! script.  Concurrent profile writes during a deliberate, attended migration
//! are outside the operational threat model.  Adding `flock` or advisory
//! locking here is deferred; operators who run migrations against shared
//! state directories should ensure single-writer discipline at the
//! infrastructure level.
//!
//! # Supported migrations
//!
//! | From → To | Function |
//! |-----------|----------|
//! | v1 → v2   | `migrate_v1_to_v2` |

use std::path::{Path, PathBuf};

use super::loader::{ProfileLoadError, ProfileSaveError, save_to_dir};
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

#[derive(serde::Deserialize)]
struct PartialV1Profile {
    // figment accepts unknown keys; `version` is not used after deserialization
    // because `peek_version` already extracted it.  The field is retained so
    // serde round-trips cleanly without a custom Deserialize impl, but is
    // intentionally unnamed at call sites.
    #[serde(rename = "version")]
    _version: u32,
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
    /// The message names no profile: the caller supplied the name and the
    /// source error states the refusal.
    #[error("migration failed to load the profile: {source}")]
    Load {
        /// The underlying load error (boxed to keep the enum variant small).
        #[source]
        source: Box<ProfileLoadError>,
    },

    /// The profile could not be saved after migration.
    #[error("migration failed to save the profile: {source}")]
    Save {
        /// The underlying save error.
        #[source]
        source: ProfileSaveError,
    },

    /// The profile version is not known to this migration chain.
    ///
    /// The production loader's version guard fires first in normal operation;
    /// this variant is a safety net for versions the migration chain cannot
    /// handle (for example, a v4 profile).  The message states the supported
    /// version and never the one the file holds.
    #[error(
        "the profile version has no migration path in this wallet version \
         (supports up to {supported})"
    )]
    UnknownVersion {
        /// The highest version this wallet can migrate.
        supported: u32,
    },
}

/// Result of a migration attempt.
#[derive(Debug)]
#[non_exhaustive]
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
/// content (temp-file + rename).  A failure during migration leaves the
/// original file in place.
///
/// # Errors
///
/// - [`MigrateError::Load`] if the profile file does not exist
///   ([`ProfileLoadError::NotFound`]), cannot be read, names no `rpc_url` on
///   mainnet ([`ProfileLoadError::MainnetRpcUrlRequired`]), or carries an
///   endpoint URL that breaks
///   [`check_endpoint_url`](super::schema::check_endpoint_url)
///   ([`ProfileLoadError::InvalidEndpointUrl`]).  Nothing is written, and the
///   file stays as it was.
/// - [`MigrateError::Save`] — the migrated profile could not be saved.
/// - [`MigrateError::UnknownVersion`] — no migration path exists from the
///   profile's current version (can only happen when the profile is at a
///   version the wallet does not know how to migrate from).
pub fn migrate(name: &str, profile_dir: &Path) -> Result<MigrateOutcome, MigrateError> {
    let path = profile_dir.join(format!("{name}.toml"));

    // A missing file is a NotFound refusal, distinct from an unreadable one.
    if !path.exists() {
        return Err(load_refusal(ProfileLoadError::NotFound));
    }

    // The file is read once; the version peek and the v1 extraction both
    // work on this body, so they cannot observe two different files.
    let body = super::loader::read_profile_toml(&path).map_err(load_refusal)?;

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

    // Dispatch on the from-version.
    let migrated = apply_migrations(name, &body, from_version)?;

    let dest = save_to_dir(name, &migrated, profile_dir)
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
        1 => {
            let v1 = load_v1(body).map_err(load_refusal)?;
            migrate_v1_to_v2(name, v1)
        }
        _ => Err(MigrateError::UnknownVersion {
            supported: CURRENT_VERSION,
        }),
    }
}

/// Migrates a v1 profile to v2.
///
/// All v1 fields are preserved unchanged.  The lazy-mint v2 fields are
/// populated with default-derived keyring entry references and unset values.
/// `classic_fee_per_op_stroops` and `classic_max_fee_per_op_stroops` are
/// initialised to `None` so migrated profiles keep using the protocol default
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
        // Pool not yet initialised in v1→v2 migrations.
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

    /// Writes a minimal v1 TOML directly (bypasses the builder which emits v2).
    fn write_v1_toml(dir: &Path, name: &str) -> String {
        let toml = format!(
            r#"version = 1
chain_id = "stellar:testnet"

[mcp_signer_default]
service = "stellar-agent-signer"
account = "{name}"

[mcp_nonce_key_alias]
service = "stellar-agent-nonce"
account = "{name}"
"#
        );
        std::fs::write(dir.join(format!("{name}.toml")), toml).unwrap();
        name.to_owned()
    }

    // ── migrate_v2_is_noop ────────────────────────────────────────────────────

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
        let toml = format!(
            r#"version = 1
chain_id = "stellar:testnet"
usd_threshold = {above_floor}

[mcp_signer_default]
service = "stellar-agent-signer"
account = "{name}"

[mcp_nonce_key_alias]
service = "stellar-agent-nonce"
account = "{name}"
"#
        );
        std::fs::write(dir.path().join(format!("{name}.toml")), toml).unwrap();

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

    /// A profile name that holds a secret seed reaches the migration only as
    /// a file name; no migration error repeats it.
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
            matches!(err, MigrateError::UnknownVersion { supported: 2 }),
            "expected UnknownVersion, got {err:?}"
        );
        stellar_agent_test_support::rejected_value::assert_no_marker(&err, &seed);
    }

    // ── Endpoint rule ────────────────────────────────────────────────────────

    /// Writes a v1 TOML on `chain_id` with an optional `rpc_url` and returns
    /// its path.
    fn write_v1_endpoint_toml(
        dir: &Path,
        name: &str,
        chain_id: &str,
        rpc_url: Option<&str>,
    ) -> PathBuf {
        let rpc_line = rpc_url.map_or_else(String::new, |url| format!("rpc_url = \"{url}\"\n"));
        let toml = format!(
            r#"version = 1
chain_id = "{chain_id}"
{rpc_line}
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
                Some(EndpointUrlRejection::MainnetRequiresHttps),
            ),
            (
                Some(sentinel::HTTPS),
                Some(EndpointUrlRejection::MainnetCredentialInUrl),
            ),
        ];
        for (rpc_url, endpoint_reason) in cases {
            let dir = tempfile::tempdir().unwrap();
            let path = write_v1_endpoint_toml(dir.path(), "mainnet-v1", "stellar:mainnet", rpc_url);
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
        write_v1_endpoint_toml(dir.path(), "testnet-v1", "stellar:testnet", None);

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
        write_v1_endpoint_toml(
            dir.path(),
            "mainnet-v1-ok",
            "stellar:mainnet",
            Some("https://rpc.example.invalid"),
        );

        migrate("mainnet-v1-ok", dir.path()).unwrap();

        let loaded = load_from_dir("mainnet-v1-ok", dir.path(), None).unwrap();
        assert_eq!(loaded.chain_id, crate::profile::caip2::Caip2::Mainnet);
        assert_eq!(loaded.rpc_url, "https://rpc.example.invalid");
    }

    // ── migrate_v1_to_v2_produces_noop_engine ────────────────────────────────

    /// `migrate_v1_to_v2` MUST set `policy.engine = "noop"` on migrated profiles,
    /// regardless of `PolicyEngineKind::default()` (which is `V1` for
    /// newly-minted profiles).
    ///
    /// A migrated profile must retain the mainnet gate until the operator
    /// explicitly opts in to V1.
    #[test]
    #[serial_test::serial]
    fn migrate_v1_to_v2_produces_noop_engine() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let name = write_v1_toml(dir.path(), "noop-engine-asymmetry");

        migrate(&name, dir.path()).unwrap();

        let loaded = load_from_dir(&name, dir.path(), None).unwrap();
        assert_eq!(
            loaded.policy.engine,
            crate::profile::schema::PolicyEngineKind::Noop,
            "migrate_v1_to_v2 must set engine = Noop regardless of PolicyEngineKind::default()"
        );
    }

    // ── migrate_unknown_version ───────────────────────────────────────────────

    #[test]
    fn migrate_unknown_version_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        // Write a TOML with version = 99.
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
            matches!(err, MigrateError::UnknownVersion { supported: 2 }),
            "expected UnknownVersion, got {err:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn migration_leaves_provider_records_absent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for chain in ["stellar:testnet", "stellar:mainnet"] {
            let dir = tempfile::tempdir().unwrap();
            let name = write_v1_toml(dir.path(), "provider-migration");
            let path = dir.path().join(format!("{name}.toml"));
            let file = std::fs::read_to_string(&path)
                .unwrap()
                .replace("stellar:testnet", chain)
                .replace(
                    "version = 1",
                    "version = 1\nrpc_url = 'https://primary.example'",
                );
            std::fs::write(&path, file).unwrap();
            migrate(&name, dir.path()).unwrap();
            let file = std::fs::read_to_string(&path).unwrap();
            assert!(!file.contains("providers"));
            assert!(
                load_from_dir(&name, dir.path(), None)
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
