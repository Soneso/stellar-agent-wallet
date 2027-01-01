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

use stellar_agent_core::profile::loader::{
    MIRRORED_UPPER_BOUND_MAX_SCAN_ID, ProfileLoadError, load_from_path,
};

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
    let toml = super::minimal_profile_toml_with_field(
        "smart_account_max_context_rule_scan_id",
        u64::from(u32::MAX),
    );
    let (_file, path) = super::write_temp_toml(&toml);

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
    let (_file, path) = super::write_temp_toml(super::MINIMAL_PROFILE_TOML_BASE);

    let profile = load_from_path("test-profile", &path, None)
        .expect("profile without scan_id field must be accepted");

    assert_eq!(
        profile.smart_account_max_context_rule_scan_id, None,
        "profile.smart_account_max_context_rule_scan_id must be None when absent"
    );
}
