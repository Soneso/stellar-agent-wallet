//! Unit tests for `session_rule_max_horizon_ledgers` profile-field bounds enforcement.
//!
//! # Purpose
//!
//! `ProfileLoadError::InvalidHorizonBound` is emitted by `load_from_path`
//! (and `load_with_overlay_from_dir`) when the TOML field
//! `session_rule_max_horizon_ledgers` exceeds
//! `MIRRORED_UPPER_BOUND_HORIZON_LEDGERS`.
//!
//! This is a DoS-defense cap: an attacker who can edit the profile TOML cannot
//! force a ~4.3B-ledger horizon window by setting the field to `u32::MAX`.
//!
//! # Tests
//!
//! - Value `u32::MAX` (4,294,967,295) → `InvalidHorizonBound`.
//! - Field absent → accepted (defaults to `None`).
//!
//! # Gating
//!
//! No feature flags required. Runs under default `cargo test`.
//!
//! ```text
//! cargo test -p stellar-agent-core --test core profile_horizon_bound_test
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps acceptable in integration tests"
)]

use std::io::Write as _;
use stellar_agent_core::profile::loader::{
    MIRRORED_UPPER_BOUND_HORIZON_LEDGERS, ProfileLoadError, load_from_path,
};

// ── Helper ────────────────────────────────────────────────────────────────────

/// Returns a minimal valid profile TOML with the `session_rule_max_horizon_ledgers`
/// field set to `horizon_value`.
///
/// Uses u64 to allow writing u32::MAX (4,294,967,295) without overflow.
fn toml_with_horizon(horizon_value: u64) -> String {
    format!(
        r#"version = 2
chain_id = "stellar:testnet"
session_rule_max_horizon_ledgers = {horizon_value}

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

/// Returns a minimal valid profile TOML WITHOUT the `session_rule_max_horizon_ledgers` field.
const TOML_WITHOUT_HORIZON: &str = r#"version = 2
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

/// Writes `content` to a temp file and returns `(file, path)`.
///
/// Caller must hold `_file` for the duration of the test (drop = delete).
fn write_temp_toml(content: &str) -> (tempfile::NamedTempFile, std::path::PathBuf) {
    let mut file = tempfile::NamedTempFile::new().expect("tempfile::NamedTempFile must succeed");
    file.write_all(content.as_bytes())
        .expect("write_all must succeed");
    let path = file.path().to_owned();
    (file, path)
}

// ── u32::MAX → InvalidHorizonBound ───────────────────────────────────────────

/// `session_rule_max_horizon_ledgers = 4294967295` (u32::MAX) is rejected
/// at profile-load time with `ProfileLoadError::InvalidHorizonBound`.
///
/// u32::MAX would permit a ~4.3B-ledger lookahead window, enabling a trivially
/// revocable session key that can sign for millennia. The bounds check prevents
/// this at profile-load, never reaching the manager layer.
#[test]
#[serial_test::serial]
fn t7a_u32_max_horizon_rejected() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let toml = toml_with_horizon(u32::MAX as u64);
    let (_file, path) = write_temp_toml(&toml);

    let result = load_from_path("test-profile", &path, None);

    let err = result.expect_err("u32::MAX horizon must be rejected");
    assert!(
        matches!(err, ProfileLoadError::InvalidHorizonBound { .. }),
        "error must be InvalidHorizonBound; got: {err:?}"
    );

    if let ProfileLoadError::InvalidHorizonBound { upper_bound } = err {
        assert_eq!(
            upper_bound, MIRRORED_UPPER_BOUND_HORIZON_LEDGERS,
            "upper_bound must equal MIRRORED_UPPER_BOUND_HORIZON_LEDGERS"
        );
    }

    let msg = err.to_string();
    assert!(
        !msg.contains(&u32::MAX.to_string()) && !msg.contains("test-profile"),
        "error message must name neither the value nor the profile; got: {msg}"
    );
    let expected_bound = MIRRORED_UPPER_BOUND_HORIZON_LEDGERS.to_string();
    assert!(
        msg.contains(&expected_bound),
        "error message must reference upper_bound {expected_bound}; got: {msg}"
    );
}

// ── field absent → accepted (None) ───────────────────────────────────────────

/// A profile TOML without `session_rule_max_horizon_ledgers` is accepted;
/// the field defaults to `None` (callers use `DEFAULT_SESSION_RULE_HORIZON_LEDGERS`).
#[test]
#[serial_test::serial]
fn t7e_field_absent_defaults_to_none() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let (_file, path) = write_temp_toml(TOML_WITHOUT_HORIZON);

    let profile = load_from_path("test-profile", &path, None)
        .expect("profile without horizon field must be accepted");

    assert_eq!(
        profile.session_rule_max_horizon_ledgers, None,
        "profile.session_rule_max_horizon_ledgers must be None when absent"
    );
}
