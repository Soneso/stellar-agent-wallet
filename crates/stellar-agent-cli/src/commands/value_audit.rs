//! Shared audit emission delegates for value-moving CLI commands.
//!
//! Acquisition, refusal mapping, and strict row delivery live in
//! [`stellar_agent_network::audit_acquisition`]. Every helper here except
//! [`write_row_logged`] delegates directly to that owner so the CLI, MCP
//! server, and MPP store and service share one wire mapping and refusal order.
//!
//! Value verbs (pay, claim, create-account, trustline, trade) write their
//! hash-chained, HMAC-signed `ValueActionPending` row through the submission
//! recorder before the send, and a confirmed submit writes no further value
//! row. A row [`write_row_logged`] appends after the act it records is
//! NON-FATAL: a row-write failure logs at `error` and never changes the
//! command result or exit code.
//!
//! The legs carried in a row are the SAME `ValueEffects` the policy gate sized
//! (single-derivation invariant); this module only serializes what the caller
//! supplies and never derives value. Rows are written under the profile's audit
//! chain-root HMAC key so `stellar-agent audit verify` covers them.
//!
//! # Pre-flight (fail-closed) vs. rows after the act (fail-open)
//!
//! [`require_value_audit_writer`] is the fail-closed pre-flight every
//! value-moving signing verb calls BEFORE any signing key is touched or
//! transaction submitted: it proves the audit writer is acquirable, refusing
//! with `audit.chain_key_unavailable` if not. A value verb then hands the
//! returned writer to its submission recorder, which appends the pending row
//! through it before the send. A row that records an act already done goes
//! through [`write_row_logged`] on a guard of the writer.
//!
//! The reset ceremony acquires the keyed writer before locking the window
//! store. Its recorder uses the strict append mapping through that writer.
//!
//! # Origin-aware pre-flight for the zero-config classic verbs
//!
//! `pay`, `claim`, and `accounts create` accept a profile that is either
//! persisted (an authored `<name>.toml` file) or synthesized in-memory when no
//! such file exists (see
//! [`crate::common::profile_access::load_profile_or_synthesize_testnet`]).
//! [`stellar_agent_network::audit_acquisition::for_origin`] applies the
//! pre-flight only to the persisted case; the synthesized zero-config profile
//! keeps the warn-only emission path so the documented zero-config quickstart
//! is never blocked by a fail-closed audit-key requirement the operator never
//! opted into. A changed audit binding refuses on both origins, before any
//! signing.

use std::sync::{Arc, Mutex};

use stellar_agent_core::audit_log::{AuditEntry, AuditWriter, BindingCheck};
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::audit_acquisition;

/// Requires the per-profile keyed audit writer before signing or submitting.
///
/// Delegates to [`audit_acquisition::require_keyed`] with
/// [`BindingCheck::Enforce`]. The CLI and MCP surfaces share that single owner
/// and therefore produce identical wire codes and refusal order.
///
/// # Errors
///
/// Returns every [`WalletError`] reported by [`audit_acquisition::require_keyed`].
pub(crate) fn require_value_audit_writer(
    profile: &Profile,
    profile_name: &str,
) -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
    audit_acquisition::require_keyed(profile, profile_name, BindingCheck::Enforce)
}

/// Acquires the keyed audit writer after a verb reads an approval and before it
/// loads the signing key, draining the audit outbox and discarding the handle.
///
/// Delegates to [`audit_acquisition::require_keyed`] with
/// [`BindingCheck::Enforce`].
///
/// # Errors
///
/// Returns every [`WalletError`] reported by [`audit_acquisition::require_keyed`].
pub(crate) fn drain_consent_rows_before_signing(
    profile: &Profile,
    profile_name: &str,
) -> Result<(), WalletError> {
    audit_acquisition::require_keyed(profile, profile_name, BindingCheck::Enforce).map(|_writer| ())
}

/// Appends `entry` through `writer`, logging a poisoned writer mutex or a
/// refused append at `error` with `event_kind`.
///
/// For a row whose absence does not change the command's result: the act it
/// records already happened or was already refused. The absence is never
/// silent.
pub(crate) fn write_row_logged(
    writer: &Arc<Mutex<AuditWriter>>,
    entry: AuditEntry,
    event_kind: &'static str,
    request_id: &str,
) {
    let Ok(mut guard) = writer.lock() else {
        tracing::error!(
            event_kind,
            request_id,
            "audit writer mutex poisoned; the row was not written"
        );
        return;
    };
    if let Err(e) = guard.write_entry(entry) {
        tracing::error!(
            event_kind,
            request_id,
            error = %e,
            "audit write failed; the row was not written"
        );
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only"
)]
mod tests {
    use serial_test::serial;
    use stellar_agent_core::audit_log::AuditEntry;
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_test_support::keyring_mock;

    use super::*;

    /// A row that is not written is never silent: a poisoned writer mutex and
    /// a refused append are each logged at `error` with the row's event kind.
    #[test]
    fn write_row_logged_logs_a_poisoned_mutex_and_a_refused_append_at_error() {
        use stellar_agent_core::audit_log::tip_anchor::{InMemoryTipAnchorStore, TipAnchorStore};
        use stellar_agent_test_support::log_capture::with_captured_logs;

        let row = || {
            AuditEntry::new_approval_rejected(
                "PaymentSimulated",
                "AAAAAAAAAAAAAAAAAAAAAA",
                "cli",
                "row-request",
            )
        };
        let dir = tempfile::tempdir().unwrap();

        let poisoned = Arc::new(Mutex::new(
            AuditWriter::open(dir.path().join("poisoned.jsonl"), None).unwrap(),
        ));
        let held = Arc::clone(&poisoned);
        let _ = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            panic!("poison the audit writer mutex");
        })
        .join();
        let logs = with_captured_logs(|| {
            write_row_logged(&poisoned, row(), "test_poisoned_kind", "req-poisoned");
        });
        assert!(logs.contains("ERROR"), "{logs}");
        assert!(logs.contains("test_poisoned_kind"), "{logs}");
        assert!(logs.contains("req-poisoned"), "{logs}");
        assert!(logs.contains("mutex poisoned"), "{logs}");

        // An anchored writer over a log rolled back underneath it refuses
        // every append.
        let anchored_path = dir.path().join("anchored.jsonl");
        let mut anchored = AuditWriter::open_with_tip_anchor(
            anchored_path.clone(),
            None,
            Arc::new(InMemoryTipAnchorStore::new()) as Arc<dyn TipAnchorStore>,
            stellar_agent_core::audit_log::BindingHistory::NotRecorded,
        )
        .unwrap();
        anchored.write_entry(row()).unwrap();
        std::fs::write(&anchored_path, b"").unwrap();
        let refusing = Arc::new(Mutex::new(anchored));
        let logs = with_captured_logs(|| {
            write_row_logged(&refusing, row(), "test_refused_kind", "req-refused");
        });
        assert!(logs.contains("ERROR"), "{logs}");
        assert!(logs.contains("test_refused_kind"), "{logs}");
        assert!(logs.contains("req-refused"), "{logs}");
        assert!(logs.contains("audit write failed"), "{logs}");
        assert_eq!(std::fs::read(&anchored_path).unwrap(), b"", "no row lands");
    }

    #[test]
    #[serial]
    fn require_value_audit_writer_delegates_error_code_from_owner() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        let dir = tempfile::tempdir().expect("tmp dir");
        let mut profile =
            Profile::builder_testnet("cli-delegate-unminted", "acct", "n-svc", "n-acct").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");

        let owner_err = audit_acquisition::require_keyed(
            &profile,
            "cli-delegate-unminted",
            BindingCheck::Enforce,
        )
        .expect_err("owner refuses unminted key");
        let delegate_err = require_value_audit_writer(&profile, "cli-delegate-unminted")
            .expect_err("delegate refuses unminted key");
        assert_eq!(delegate_err.code(), owner_err.code());
        assert_eq!(delegate_err.code(), "audit.chain_key_unavailable");
        assert_eq!(delegate_err.message(), owner_err.message());

        let drain_err = drain_consent_rows_before_signing(&profile, "cli-delegate-unminted")
            .expect_err("drain delegate refuses unminted key");
        assert_eq!(drain_err.code(), owner_err.code());
        assert_eq!(drain_err.message(), owner_err.message());
    }

    /// The two-argument pre-flight delegates run under `BindingCheck::Enforce`:
    /// on a persisted profile with a seeded key, each records the absent audit
    /// binding.
    #[test]
    #[serial]
    fn the_pre_flight_delegates_record_an_absent_binding() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock keyring store");

        type Delegate = fn(&Profile, &str) -> Result<(), WalletError>;
        let delegates: [(&str, Delegate); 2] = [
            ("cli-preflight-binding", |profile, name| {
                require_value_audit_writer(profile, name).map(|_writer| ())
            }),
            ("cli-drain-binding", drain_consent_rows_before_signing),
        ];
        for (name, delegate) in delegates {
            let dir = tempfile::tempdir().expect("tmp dir");
            let mut profile = Profile::builder_testnet(name, "acct", "n-svc", "n-acct").build();
            profile.audit_log_path = dir.path().join("audit.jsonl");
            let coord = &profile.audit_log_hash_chain_key_id;
            stellar_agent_network::keyring::rotate_keyring_secret_32(
                &coord.service,
                &coord.account,
            )
            .expect("seed audit key");

            delegate(&profile, name).expect("a seeded key proceeds");
            assert_eq!(
                stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(name)
                    .load_raw()
                    .expect("read binding"),
                Some(
                    stellar_agent_core::audit_log::AuditBinding::for_profile(&profile)
                        .to_keyring_value()
                ),
                "{name}: the pre-flight records an absent binding"
            );
        }
    }
}
