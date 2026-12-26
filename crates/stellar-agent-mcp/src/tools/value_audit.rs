//! The audit rows of the value-moving tools. The order in which a tool
//! acquires its writer and signs decides what the log can miss.
//!
//! A tool acquires the writer before it loads a signing key, so a signature
//! exists only when the log was usable just before. The acquisition also
//! drains the audit outbox. A consent row that `stellar-agent approve` queued
//! is then in the log before the key is read, unless the drain defers it. A
//! writer is therefore no proof that a consent was delivered. For enforced
//! kinds, a protected commit proves that with
//! [`require_consent_delivery`](stellar_agent_network::operation_entry::require_consent_delivery).
//!
//! A submission writes its row before the send, through
//! [`submission_record`](super::submission_record). The x402 tools and
//! `stellar_mpp_charge_commit` write theirs before the signed authorization
//! leaves the wallet, and withhold it when the row fails. A sign-only tool
//! writes its row after the signature, through
//! [`emit_value_audit_row_with_writer`].
//!
//! [`stellar_agent_network::audit_acquisition`] owns the refusals and their
//! wire codes, shared with the CLI.

use std::sync::{Arc, Mutex};

use stellar_agent_core::audit_log::{AuditEntry, AuditWriter, BindingCheck};
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::audit_acquisition;

/// Acquires the profile's keyed audit writer, or refuses before the caller
/// signs. See [`audit_acquisition::require_keyed`] for the refusals.
pub(super) fn require_value_audit_writer(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
) -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
    audit_acquisition::require_keyed(profile, profile_name, binding)
}

/// Writes the row of a signature that already exists.
///
/// A failure logs a warning and leaves the tool's result unchanged: the
/// signature cannot be withdrawn, and a refusal would hide it from the caller.
pub(super) fn emit_value_audit_row_with_writer(
    writer: &Arc<Mutex<AuditWriter>>,
    profile_name: &str,
    entry: AuditEntry,
) {
    match writer.lock() {
        Ok(mut guard) => {
            if let Err(e) = guard.write_entry(entry) {
                tracing::warn!(
                    profile = %profile_name,
                    error = %e,
                    "value audit: write_entry failed; row NOT emitted"
                );
            }
        }
        Err(_) => {
            tracing::warn!(
                profile = %profile_name,
                "value audit: audit writer mutex poisoned; row NOT emitted"
            );
        }
    }
}

/// Writes a row and refuses when it fails, so the caller can withhold what
/// the row records. See [`audit_acquisition::write_strict`].
pub(super) fn emit_value_audit_row_strict(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
    entry: AuditEntry,
) -> Result<(), WalletError> {
    audit_acquisition::write_strict(profile, profile_name, binding, entry)
}

/// As [`emit_value_audit_row_strict`], and also refuses when the log's tip
/// anchor is not current before and after the row. See
/// [`audit_acquisition::write_anchored_strict`].
pub(super) fn emit_anchored_value_audit_row_strict(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
    entry: AuditEntry,
    after_unanchored_row: impl FnOnce(&mut AuditWriter),
) -> Result<(), WalletError> {
    audit_acquisition::write_anchored_strict(
        profile,
        profile_name,
        binding,
        entry,
        after_unanchored_row,
    )
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only"
)]
mod tests {
    use super::*;

    fn sample_row() -> AuditEntry {
        AuditEntry::new_value_action_submitted(
            "stellar_pay",
            "stellar:testnet",
            Vec::new(),
            "abcd1234…wxyz5678",
            1,
            stellar_agent_core::audit_log::PolicyDecision::Allow,
            None,
            None,
            None,
            "req-mcp-delegate",
            None,
        )
    }

    /// The MCP value-audit delegates surface `audit.chain_key_unavailable` on
    /// an unminted key under `BindingCheck::Enforce`, matching the shared owner.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn delegates_refuse_unminted_key_with_chain_key_unavailable() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut profile =
            Profile::builder_testnet_named("mcp-delegate-nokey", "s", "a", "n", "a").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");

        let err = require_value_audit_writer(&profile, "mcp-delegate-nokey", BindingCheck::Enforce)
            .expect_err("an unminted key refuses");
        assert_eq!(err.code(), "audit.chain_key_unavailable", "{err}");
        assert!(
            matches!(
                err,
                WalletError::Validation(
                    stellar_agent_core::error::ValidationError::AuditChainKeyUnavailable { .. }
                )
            ),
            "expected AuditChainKeyUnavailable, got {err:?}"
        );

        let err = emit_value_audit_row_strict(
            &profile,
            "mcp-delegate-nokey",
            BindingCheck::Enforce,
            sample_row(),
        )
        .expect_err("strict delegate refuses unminted key");
        assert_eq!(err.code(), "audit.chain_key_unavailable", "{err}");
        assert!(
            matches!(
                err,
                WalletError::Validation(
                    stellar_agent_core::error::ValidationError::AuditChainKeyUnavailable { .. }
                )
            ),
            "expected AuditChainKeyUnavailable, got {err:?}"
        );

        let err = emit_anchored_value_audit_row_strict(
            &profile,
            "mcp-delegate-nokey",
            BindingCheck::Enforce,
            sample_row(),
            |_| panic!("callback must not run when acquisition refuses"),
        )
        .expect_err("anchored delegate refuses unminted key");
        assert_eq!(err.code(), "audit.chain_key_unavailable", "{err}");
        assert!(
            matches!(
                err,
                WalletError::Validation(
                    stellar_agent_core::error::ValidationError::AuditChainKeyUnavailable { .. }
                )
            ),
            "expected AuditChainKeyUnavailable, got {err:?}"
        );
    }
}
