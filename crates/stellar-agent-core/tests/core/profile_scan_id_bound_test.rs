//! Unit tests for `smart_account_max_context_rule_scan_id` profile-field bounds enforcement.
//!
//! # Purpose
//!
//! `ProfileLoadError::InvalidScanIdBound` is emitted by `load_from_path`
//! (and `load_with_overlay_from_dir`) when the TOML field
//! `smart_account_max_context_rule_scan_id` exceeds
//! `MIRRORED_UPPER_BOUND_MAX_SCAN_ID`.
//!
//! This is a DoS-defense cap: an attacker who can edit the profile TOML cannot
//! force up to ~4.3B simulate calls by setting the field to `u32::MAX`.
//!
//! # Tests
//!
//! - Value `u32::MAX` (4,294,967,295) → `InvalidScanIdBound`.
//! - Field absent → accepted (defaults to `None`).
//!
//! # Gating
//!
//! No feature flags required. Runs under default `cargo test`.
//!
//! ```text
//! cargo test -p stellar-agent-core --test core profile_scan_id_bound_test
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps acceptable in integration tests"
)]

use std::io::Write as _;
use stellar_agent_core::profile::loader::{
    MIRRORED_UPPER_BOUND_MAX_SCAN_ID, ProfileLoadError, load_from_path,
};

// ── Helper ────────────────────────────────────────────────────────────────────

/// Minimal profile TOML boilerplate (all required fields).
///
/// Based on the `minimal_toml()` fixture in `src/profile/loader.rs` tests.
const MINIMAL_TOML_BASE: &str = r#"version = 2
chain_id = "stellar:testnet"

[mcp_signer_default]
service = "stellar-agent-signer"
account = "test"

[mcp_nonce_key_alias]
service = "stellar-agent-nonce"
account = "test"

[audit_log_hash_chain_key_id]
service = "stellar-agent-audit-test-profile"
account = "default"

[policy_owner_key_id]
service = "stellar-agent-owner-test-profile"
account = "default"

[attestation_key_id]
service = "stellar-agent-attestation-test-profile"
account = "default"

[counterparty_cache_key_id]
service = "stellar-agent-counterparty-test-profile"
account = "default"

[policy]
engine = "v1"
"#;

/// Returns a minimal valid profile TOML with the `smart_account_max_context_rule_scan_id`
/// field set to `scan_id_value`.
///
/// Uses u64 to allow writing u32::MAX (4,294,967,295) without overflow.
/// The field is placed before any `[section]` headers to ensure it is parsed as
/// a top-level field (TOML: key-value pairs after a section header belong to that section).
fn toml_with_scan_id(scan_id_value: u64) -> String {
    format!(
        r#"version = 2
chain_id = "stellar:testnet"
smart_account_max_context_rule_scan_id = {scan_id_value}

[mcp_signer_default]
service = "stellar-agent-signer"
account = "test"

[mcp_nonce_key_alias]
service = "stellar-agent-nonce"
account = "test"

[audit_log_hash_chain_key_id]
service = "stellar-agent-audit-test-profile"
account = "default"

[policy_owner_key_id]
service = "stellar-agent-owner-test-profile"
account = "default"

[attestation_key_id]
service = "stellar-agent-attestation-test-profile"
account = "default"

[counterparty_cache_key_id]
service = "stellar-agent-counterparty-test-profile"
account = "default"

[policy]
engine = "v1"
"#
    )
}

/// Returns a minimal valid profile TOML WITHOUT the `smart_account_max_context_rule_scan_id` field.
fn toml_without_scan_id() -> &'static str {
    MINIMAL_TOML_BASE
}

/// Writes `content` to a new `NamedTempFile` and returns `(file, path)`.
///
/// The caller holds `file` for the duration of the test, because dropping it
/// deletes the file.
fn write_temp_toml(content: &str) -> (tempfile::NamedTempFile, std::path::PathBuf) {
    let mut file = tempfile::NamedTempFile::new().expect("tempfile::NamedTempFile must succeed");
    file.write_all(content.as_bytes())
        .expect("write_all must succeed");
    let path = file.path().to_owned();
    (file, path)
}

// ── u32::MAX → InvalidScanIdBound ────────────────────────────────────────────

/// `smart_account_max_context_rule_scan_id = 4294967295` (u32::MAX) is
/// rejected at profile-load time with `ProfileLoadError::InvalidScanIdBound`.
///
/// u32::MAX would cause ~4.3B simulate calls per `smart-account list-rules` invocation.
/// The bounds check prevents this at profile-load, never reaching the manager layer.
#[test]
#[serial_test::serial]
fn t10a_u32_max_scan_id_rejected() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let toml = toml_with_scan_id(u32::MAX as u64);
    let (_file, path) = write_temp_toml(&toml);

    let result = load_from_path("test-profile", &path, None);

    let err = result.expect_err("u32::MAX scan_id must be rejected");
    assert!(
        matches!(err, ProfileLoadError::InvalidScanIdBound { .. }),
        "error must be InvalidScanIdBound; got: {err:?}"
    );

    if let ProfileLoadError::InvalidScanIdBound { upper_bound } = err {
        assert_eq!(
            upper_bound, MIRRORED_UPPER_BOUND_MAX_SCAN_ID,
            "upper_bound must equal MIRRORED_UPPER_BOUND_MAX_SCAN_ID"
        );
    }

    let msg = err.to_string();
    assert!(
        !msg.contains(&u32::MAX.to_string()) && !msg.contains("test-profile"),
        "error message must name neither the value nor the profile; got: {msg}"
    );
    let expected_bound = MIRRORED_UPPER_BOUND_MAX_SCAN_ID.to_string();
    assert!(
        msg.contains(&expected_bound),
        "error message must reference upper_bound {expected_bound}; got: {msg}"
    );
}

// ── field absent → accepted (None) ───────────────────────────────────────────

/// A profile TOML without `smart_account_max_context_rule_scan_id` is
/// accepted; the field defaults to `None`.
#[test]
#[serial_test::serial]
fn t10e_field_absent_defaults_to_none() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let toml = toml_without_scan_id();
    let (_file, path) = write_temp_toml(toml);

    let profile = load_from_path("test-profile", &path, None)
        .expect("profile without scan_id field must be accepted");

    assert_eq!(
        profile.smart_account_max_context_rule_scan_id, None,
        "profile.smart_account_max_context_rule_scan_id must be None when absent"
    );
}
