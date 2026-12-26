//! Shared audit emission delegates for value-moving MCP tools.
//!
//! Acquisition, refusal mapping, and strict row delivery live in
//! [`stellar_agent_network::audit_acquisition`]. Every helper here except
//! [`emit_value_audit_row_with_writer`] delegates directly to that owner so the
//! MCP server, CLI, and MPP store and service share one wire mapping and
//! refusal order.
//!
//! Value verbs (pay, create_account, claim, trustline, the DeFi adapters, and
//! the opaque sep43 submit) write their hash-chained, HMAC-signed
//! `ValueActionPending` row through the submission recorder before the send.
//! A confirmed submit writes no further value row. The sign-only tools
//! write their row through [`emit_value_audit_row_with_writer`] after the
//! signature is produced. That emission is NON-FATAL: the signature already
//! exists, so a row-write failure logs a `tracing::warn!` and never changes
//! the tool result or exit path.
//!
//! The MPP commit writes its authorization row through
//! [`stellar_agent_mpp::service::commit_with_audit`] before the credential is
//! released. The x402 transmit gate writes its row through
//! [`emit_anchored_value_audit_row_strict`] before the signed authorization
//! leaves the wallet, with a current tip anchor required before and after the
//! row. A failure in either withholds it.
//!
//! The legs carried in a row are the SAME `ValueEffects` the policy gate sized
//! (single-derivation invariant); this module only serializes what the caller
//! supplies and never derives value.
//!
//! # Pre-flight (fail-closed) vs. rows after the act (fail-open)
//!
//! [`require_value_audit_writer`] is the fail-closed pre-flight every
//! value-moving commit/submit tool calls BEFORE any signing key is touched or
//! transaction submitted: it proves the audit writer is acquirable, refusing
//! with `audit.chain_key_unavailable` if not. A value tool then hands the
//! returned writer to its submission recorder, which appends the pending row
//! through it before the send. A sign-only tool threads it into
//! [`emit_value_audit_row_with_writer`] for the row it writes after signing,
//! with no second acquisition.
//!
//! Every keyed acquisition also drains the audit outbox: consent rows that
//! `stellar-agent approve` queued while this server held the writer enter the
//! log there. A commit that consumes an approval acquires the writer after it
//! reads the approval and before it loads the signing key, so the consent row
//! is in the log before the key is touched, unless the drain defers the batch;
//! a protected commit then refuses. `stellar_mpp_charge_commit` makes that
//! acquisition after `open_and_verify_approval`, and its delivery gate
//! writes through [`audit_acquisition::write_strict`] inside
//! [`stellar_agent_mpp::service::commit_with_audit`].

use std::sync::{Arc, Mutex};

use stellar_agent_core::audit_log::{AuditEntry, AuditWriter, BindingCheck};
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::audit_acquisition;

/// Requires the per-profile keyed audit writer before signing or submitting.
///
/// Delegates to [`audit_acquisition::require_keyed`]. The MCP server and CLI
/// share that single owner and therefore produce identical wire codes and
/// refusal order.
///
/// # Errors
///
/// Returns every [`WalletError`] reported by [`audit_acquisition::require_keyed`].
pub(super) fn require_value_audit_writer(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
) -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
    audit_acquisition::require_keyed(profile, profile_name, binding)
}

/// Writes `entry` through an audit writer the caller already acquired (via
/// [`require_value_audit_writer`]).
///
/// Non-fatal: the write has nothing left to gate, since the transaction or the
/// sign-only signature it records already committed. A failure to take the
/// lock or append the row logs a `tracing::warn!` and returns without
/// disturbing the caller. Callers construct `entry` from facts already in
/// hand, for example [`AuditEntry::new_opaque_payload_signed`].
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

/// Writes an authorization audit row strictly while the caller can still
/// withhold the artifact.
///
/// Delegates to [`audit_acquisition::write_strict`].
///
/// # Errors
///
/// Returns every [`WalletError`] reported by [`audit_acquisition::write_strict`].
pub(super) fn emit_value_audit_row_strict(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
    entry: AuditEntry,
) -> Result<(), WalletError> {
    audit_acquisition::write_strict(profile, profile_name, binding, entry)
}

/// Writes an authorization row under one writer guard between two tip-anchor
/// checks and fails closed on every refusal.
///
/// Delegates to [`audit_acquisition::write_anchored_strict`].
///
/// # Errors
///
/// Returns every [`WalletError`] reported by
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
