//! `stellar-agent profile rotate-policy-state-key <name>`: rotate the
//! persisted policy-window-state HMAC key.
//!
//! Generates 32 bytes from `OsRng`, encodes as URL-safe base64 (no padding),
//! and replaces the keyring entry identified by
//! `profile.policy_window_state_key_id`.
//!
//! # Impact on the window-state store
//!
//! The window-state store file (`<state>/stellar-agent/policy/<profile>.window`)
//! is HMAC-tagged under this key. [`PersistedWindowStore::rotate_key`] replaces
//! the key and the tag under one hold of the store's write lock, so the
//! accumulated `per_period_cap` / `rate_limit` history stays readable. A running
//! wallet process cannot write the file between the two steps.
//!
//! # Tampered state
//!
//! A new tag over an unverified body would turn a tampered file into valid
//! history. The rotation therefore verifies the file under the old key first
//! and refuses a mismatch without changing the key. No verb recovers such
//! state; create a profile under a new name. A missing key beside an existing
//! file also refuses, and so does a stored key that is malformed or unreadable.
//!
//! # A failure after the key write
//!
//! The command exits `1` and the message names the stored key:
//!
//! - The new key is stored and verifies the state. Nothing more is to do.
//! - The old key is stored. Run the rotation again.
//! - The state may not verify. Run the rotation once more: it changes nothing
//!   if the state does not verify. If it refuses, create a profile under a new
//!   name.
//!
//! The audit log gets the row of the key write whenever the new key is or may
//! be the stored one.
//!
//! # Output (JSON envelope)
//!
//! On success:
//!
//! ```json
//! {
//!   "ok": true,
//!   "data": {
//!     "profile": "default",
//!     "rotated": true,
//!     "key_kind": "hmac_32_bytes"
//!   },
//!   "request_id": "..."
//! }
//! ```
//!
//! # Errors
//!
//! Returns exit code `1` when the profile cannot be loaded, the key place is
//! reserved, or the rotation fails. `rotation_refusal` names the codes.

use clap::{ArgGroup, Args};
use serde::Serialize;
use stellar_agent_core::audit_log::KeyPurpose;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{InternalError, SubmissionError, WalletError};
use stellar_agent_core::profile::{Profile, ResolvedProfileName, loader};
use stellar_agent_network::keyring::init_platform_keyring_store;
use stellar_agent_network::policy_state::{
    POLICY_STATE_KEY_FIELD, PersistedWindowStore, RotateKeyError, StoredKey,
};
use uuid::Uuid;

use crate::common::help;
use crate::common::profile_access::injected_profile_load;
use crate::common::render;

use super::audit_emit::emit_keyring_key_written;
use super::key_ops::prepare_key_rotation;
use super::profile_target;

/// Arguments for `stellar-agent profile rotate-policy-state-key`.
#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct RotatePolicyStateKeyArgs {
    #[arg(value_name = "NAME", help = help::PROFILE_NAME)]
    name: Option<String>,

    #[arg(long, value_name = "NAME", help = help::PROFILE_INSTEAD_OF_NAME)]
    profile: Option<String>,
}

impl RotatePolicyStateKeyArgs {
    /// Returns the resolved profile name.
    pub(super) fn profile_name(&self) -> &str {
        profile_target(self.name.as_deref(), self.profile.as_deref())
    }
}

/// Success payload for the `rotate-policy-state-key` envelope.
#[derive(Debug, Serialize)]
struct RotatePolicyStateKeyData {
    /// Name of the profile whose policy-window-state key was rotated.
    profile: String,
    /// Always `true` on success.
    rotated: bool,
    /// Cryptographic primitive kind: `"hmac_32_bytes"` identifies the stored
    /// bytes as a 32-byte HMAC key (not an ed25519 seed).
    key_kind: &'static str,
}

/// Runs `stellar-agent profile rotate-policy-state-key <name>`.
///
/// Returns `0` on success, `1` on error.
///
/// # Panics
///
/// Never panics.
pub(super) fn run(args: &RotatePolicyStateKeyArgs) -> i32 {
    run_with_dependencies(args, injected_profile_load, init_platform_keyring_store)
}

/// Runs the rotation with profile loading and keyring initialization supplied.
fn run_with_dependencies(
    args: &RotatePolicyStateKeyArgs,
    load_profile: impl FnOnce(&str) -> Result<Profile, loader::ProfileLoadError>,
    init_keyring: impl FnOnce() -> Result<(), WalletError>,
) -> i32 {
    let resolved = ResolvedProfileName::from_flag(args.profile_name());
    let profile = match prepare_key_rotation(
        &resolved,
        load_profile,
        init_keyring,
        |p| &p.policy_window_state_key_id,
        POLICY_STATE_KEY_FIELD,
    ) {
        Ok(p) => p,
        Err(e) => {
            render::render_json(
                &e.into_envelope(|err| tracing::debug!(error = %err, "profile access refused")),
            );
            return 1;
        }
    };

    let rotated = PersistedWindowStore::for_profile(args.profile_name()).rotate_key(&profile);
    if matches!(
        rotated,
        Ok(())
            | Err(RotateKeyError::KeyWrite(_)
                | RotateKeyError::NewKeyStored { .. }
                | RotateKeyError::RestoreFailed {
                    stored: StoredKey::New | StoredKey::OldOrNew,
                    ..
                })
    ) {
        emit_keyring_key_written(
            &profile,
            args.profile_name(),
            "profile_rotate_policy_state_key",
            KeyPurpose::PolicyWindowStateHmac,
            &profile.policy_window_state_key_id,
            None,
            &Uuid::new_v4().to_string(),
        );
    }
    if let Err(error) = rotated {
        tracing::error!(%error, "policy-state key rotation failed");
        render::render_json(&Envelope::err(&rotation_refusal(error)));
        return 1;
    }

    tracing::info!(
        "policy-window-state key rotated; the accumulated window-state store was re-signed \
         under the new key"
    );
    render::render_json(&Envelope::ok(RotatePolicyStateKeyData {
        profile: args.profile_name().to_owned(),
        rotated: true,
        key_kind: "hmac_32_bytes",
    }));
    0
}

/// What a refusal before the key write says about the key.
const REFUSED_BEFORE_KEY_WRITE: &str = "rotation refused before changing the key";

/// The error the command reports for a failed rotation.
///
/// - A key refusal, and a failed key write without a store file, keep their own
///   code, such as `auth.keyring_platform_error` or
///   `validation.key_matches_owner_public_key`.
/// - State that names another network, or no verifiable one, reports the code of
///   that refusal, and other unverifiable state `submission.record_unavailable`.
/// - A held lock, a failed tag, every failure after the key write and, when a
///   store file exists, a failed key write report `internal.unexpected_state`
///   with a `policy_window_state.*` text.
fn rotation_refusal(error: RotateKeyError) -> WalletError {
    let detail = match error {
        RotateKeyError::Key(error) | RotateKeyError::KeyWrite(error) => return error,
        RotateKeyError::State(error) => {
            return match error.chain_validation_error() {
                Some(refusal) => WalletError::Validation(refusal),
                None => WalletError::Submission(SubmissionError::RecordUnavailable {
                    // Some store texts end with a sentence.
                    detail: format!(
                        "{}; {REFUSED_BEFORE_KEY_WRITE}",
                        error.to_string().trim_end_matches('.')
                    ),
                }),
            };
        }
        RotateKeyError::OldTag(error) => error.with_recovery_notice(format!(
            "policy_window_state.pre_rotation_verify_failed: {error}; {REFUSED_BEFORE_KEY_WRITE}"
        )),
        RotateKeyError::Lock(error) => format!(
            "policy_window_state.rotation_refused: {error}; the old key is stored; retry the rotation"
        ),
        error @ (RotateKeyError::NewKeyStored { .. }
        | RotateKeyError::OldKeyStored { .. }
        | RotateKeyError::RestoreFailed { .. }) => error.to_string(),
    };
    WalletError::Internal(InternalError::UnexpectedState { detail })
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

    use clap::Parser;
    use clap::error::ErrorKind;
    use serial_test::serial;

    use super::*;

    /// Local flatten wrapper so the `RotatePolicyStateKeyArgs` clap contract
    /// can be parsed in isolation from the full command tree.
    #[derive(Debug, Parser)]
    struct Wrap {
        #[command(flatten)]
        args: RotatePolicyStateKeyArgs,
    }

    /// Accepts a positional profile name or `--profile`, and rejects both or neither.
    #[test]
    fn profile_selector_accepts_positional_or_flag_and_rejects_conflict_or_missing() {
        let cases: [(&str, &[&str], Result<&str, ErrorKind>); 4] = [
            ("positional_name", &["prog", "acme"], Ok("acme")),
            ("profile_flag", &["prog", "--profile", "acme"], Ok("acme")),
            (
                "both_positional_and_flag",
                &["prog", "acme", "--profile", "other"],
                Err(ErrorKind::ArgumentConflict),
            ),
            (
                "neither_positional_nor_flag",
                &["prog"],
                Err(ErrorKind::MissingRequiredArgument),
            ),
        ];

        for (name, argv, expected) in cases {
            let parsed = Wrap::try_parse_from(argv);
            match expected {
                Ok(want) => {
                    assert!(parsed.is_ok(), "case {name}: parse failed: {parsed:?}");
                    if let Ok(w) = parsed {
                        assert_eq!(w.args.profile_name(), want, "case {name}");
                    }
                }
                Err(want_kind) => {
                    assert!(
                        parsed.is_err(),
                        "case {name}: expected {want_kind:?}: {parsed:?}"
                    );
                    if let Err(err) = parsed {
                        assert_eq!(err.kind(), want_kind, "case {name}");
                    }
                }
            }
        }
    }

    // Defensive #[serial] (see enroll_signer.rs for full rationale): the
    // test binary observes a flaky race during parallel execution that
    // clobbers sibling #[serial] keyring tests' mock store.
    #[test]
    #[serial]
    fn rotate_policy_state_key_nonexistent_profile_returns_exit_1() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let args = RotatePolicyStateKeyArgs {
            name: Some("__nonexistent_rotate_policy_state_key__".to_owned()),
            profile: None,
        };
        let code = run(&args);
        assert_eq!(code, 1);
        fixture.assert_refusal(
            Some("validation.profile_not_found"),
            &["the requested profile was not found"],
        );
    }

    fn put_raw(entry_ref: &stellar_agent_core::profile::schema::KeyringEntryRef, value: &str) {
        keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
            .unwrap()
            .set_password(value)
            .unwrap();
    }

    /// Installation coordinates refuse on testnet before the keyring opens.
    #[tokio::test]
    #[serial]
    async fn installation_coordinate_refuses_without_writing() {
        crate::common::installation_key_fixture::assert_installation_profile_refusal(
            |profile| &mut profile.policy_window_state_key_id,
            async |fixture, profile, name| {
                let args = RotatePolicyStateKeyArgs {
                    name: Some(name.to_owned()),
                    profile: None,
                };
                run_with_dependencies(&args, |_| Ok(profile.clone()), || fixture.init())
            },
        )
        .await;
    }

    /// An owner coordinate in another spelling refuses before the keyring opens.
    #[test]
    #[serial]
    fn an_owner_coordinate_refuses_before_the_keyring_opens() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (service, account) in [
            ("Stellar-Agent-Owner-x", "default"),
            ("v1", "default.stellar-agent-owner-prod"),
        ] {
            let (dir, mut profile, _) = rotation_fixture("owner-spelling");
            let place = stellar_agent_core::profile::schema::KeyringEntryRef::new(service, account);
            put_raw(&place, "untouched");
            profile.policy_window_state_key_id = place.clone();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
            let args = RotatePolicyStateKeyArgs {
                name: Some("owner-spelling".to_owned()),
                profile: None,
            };
            render::take_rendered_for_test();
            let code = run_with_dependencies(
                &args,
                |_| Ok(profile.clone()),
                || panic!("the refusal precedes the keyring"),
            );
            assert_eq!(code, 1);
            assert_eq!(
                render::take_rendered_for_test()[0]["error"]["code"],
                "validation.key_matches_owner_public_key"
            );
            assert_eq!(stored(&place).as_deref(), Some("untouched"));
        }
    }

    /// A profile named `name` with a window-state file and an audit key. The audit
    /// writer registry of the process goes by profile name, so each test uses its own.
    fn rotation_fixture(
        name: &str,
    ) -> (
        stellar_agent_test_support::sandbox::StateSandbox,
        stellar_agent_core::profile::schema::Profile,
        PersistedWindowStore,
    ) {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let mut profile = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
            name, "s", "a", "n", "a",
        )
        .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        let store = PersistedWindowStore::at_path(dir.path().join(format!("policy/{name}.window")));
        store.record_and_persist(&profile, &[]).unwrap();
        // The audit writer needs its key, or it records no rotation.
        let audit_key = &profile.audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &audit_key.service,
            &audit_key.account,
        )
        .unwrap();
        (dir, profile, store)
    }

    fn stored(entry: &stellar_agent_core::profile::schema::KeyringEntryRef) -> Option<String> {
        keyring_core::Entry::new(&entry.service, &entry.account)
            .unwrap()
            .get_password()
            .ok()
    }

    /// Runs the command and returns its exit code and its envelope.
    fn rotate(
        dir: &stellar_agent_test_support::sandbox::StateSandbox,
        profile: &stellar_agent_core::profile::schema::Profile,
    ) -> (i32, serde_json::Value) {
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let args = RotatePolicyStateKeyArgs {
            name: Some(stellar_agent_core::profile::name::profile_name_for_approval(profile)),
            profile: None,
        };
        render::take_rendered_for_test();
        let code = run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(()));
        let mut rendered = render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        (code, rendered.remove(0))
    }

    /// Runs a rotation that must change neither key, generation nor file, and
    /// returns its error.
    fn assert_rotation_refuses(
        dir: &stellar_agent_test_support::sandbox::StateSandbox,
        profile: &stellar_agent_core::profile::schema::Profile,
        store: &PersistedWindowStore,
    ) -> serde_json::Value {
        let key = &profile.policy_window_state_key_id;
        let generation = stellar_agent_core::profile::schema::KeyringEntryRef::new(
            &key.service,
            format!("{}-generation", key.account),
        );
        let state = || {
            (
                stored(key),
                stored(&generation),
                std::fs::read(store.path()).ok(),
            )
        };
        let before = state();
        let (code, mut envelope) = rotate(dir, profile);
        assert_eq!(code, 1);
        assert!(state() == before, "a refusal changes nothing");
        assert!(audited_rotations(profile) == 0);
        envelope["error"].take()
    }

    /// How many key writes of this command the audit log of `profile` holds.
    fn audited_rotations(profile: &stellar_agent_core::profile::schema::Profile) -> usize {
        std::fs::read_to_string(&profile.audit_log_path)
            .unwrap_or_default()
            .matches("profile_rotate_policy_state_key")
            .count()
    }

    #[test]
    #[serial]
    fn rotation_with_a_loadable_key_checks_scope() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, mut profile, store) = rotation_fixture("rotate-scope");
        profile.chain_id = stellar_agent_core::profile::caip2::Caip2::Mainnet;
        assert_eq!(
            assert_rotation_refuses(&dir, &profile, &store)["code"],
            "policy.window_chain_mismatch"
        );
    }

    #[test]
    #[serial]
    fn rotation_with_an_unloadable_key_and_file_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, store) = rotation_fixture("rotate-unloadable");
        put_raw(&profile.policy_window_state_key_id, "invalid-key");
        let error = assert_rotation_refuses(&dir, &profile, &store);
        assert_eq!(error["code"], "internal.unexpected_state");
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("keyring.key_decode_failed"),
            "{error}"
        );

        keyring_core::Entry::new(
            &profile.policy_window_state_key_id.service,
            &profile.policy_window_state_key_id.account,
        )
        .unwrap()
        .delete_credential()
        .unwrap();
        let error = assert_rotation_refuses(&dir, &profile, &store);
        assert_eq!(error["code"], "submission.record_unavailable");
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .ends_with("under a new name; rotation refused before changing the key"),
            "{error}"
        );
    }

    #[test]
    #[serial]
    fn rotation_without_key_or_file_refuses_protected_history() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, store) = rotation_fixture("rotate-history");
        std::fs::remove_file(store.path()).unwrap();
        keyring_core::Entry::new(
            &profile.policy_window_state_key_id.service,
            &profile.policy_window_state_key_id.account,
        )
        .unwrap()
        .delete_credential()
        .unwrap();
        assert_eq!(
            assert_rotation_refuses(&dir, &profile, &store)["code"],
            "submission.record_unavailable"
        );
    }

    /// Rotation passes with nothing recorded yet, and on a verified file it
    /// leaves the store readable under the new key alone.
    #[test]
    #[serial]
    fn rotation_passes_on_first_use_and_on_a_verified_file() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, store) = rotation_fixture("rotate-verified");
        let key_ref = &profile.policy_window_state_key_id;
        let old_key = stellar_agent_network::keyring::load_hmac_key_32(key_ref).unwrap();
        assert_eq!(rotate(&dir, &profile).0, 0);
        let new_key = stellar_agent_network::keyring::load_hmac_key_32(key_ref).unwrap();
        assert!(*new_key != *old_key);
        store.verify_tag(&new_key).unwrap();
        assert!(store.verify_tag(&old_key).is_err());
        assert_eq!(audited_rotations(&profile), 1);
        store
            .load_into(
                "rotate-verified",
                &profile,
                &stellar_agent_core::policy::v1::criteria::state_store::PolicyStateStore::new(),
            )
            .unwrap();

        // Without key, generation and file the rotation writes the first key.
        std::fs::remove_file(store.path()).unwrap();
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let (code, envelope) = rotate(&dir, &profile);
        assert_eq!(code, 0, "{envelope}");
        assert!(stored(key_ref).is_some());
        assert!(!store.path().exists());
    }

    /// A held lock keeps key and file, and the message says what to do.
    #[test]
    #[serial]
    fn rotation_under_a_held_lock_changes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, store) = rotation_fixture("rotate-locked");
        let _lock = stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
            store.path(),
            &profile.policy_window_state_key_id,
        )
        .unwrap();
        let error = assert_rotation_refuses(&dir, &profile, &store);
        assert_eq!(error["code"], "internal.unexpected_state");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains("policy_window_state.rotation_refused: "));
        assert!(message.ends_with("; the old key is stored; retry the rotation"));
    }

    /// A failure before the rename keeps the old key and writes no audit row. A
    /// failure after it keeps the new key, exits 1 and records the key write,
    /// also when the file cannot be read to confirm that key.
    #[test]
    #[serial]
    fn rotation_failures_exit_1_and_audit_only_a_new_key() {
        use stellar_agent_network::policy_state::store::commit_faults::{
            WRITE_FAULT_AFTER_RENAME, arm_accounting_fault, fail_next_tag_read,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, store) = rotation_fixture("rotate-failing");

        // A directory at the temporary path fails the file write.
        let blocker = store.path().with_extension("window.tmp");
        std::fs::create_dir(&blocker).unwrap();
        let error = assert_rotation_refuses(&dir, &profile, &store);
        assert_eq!(error["code"], "internal.unexpected_state");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains("policy_window_state.resign_failed: "));
        assert!(message.ends_with("; the old key is stored; retry the rotation"));
        std::fs::remove_dir(&blocker).unwrap();

        let old = stored(&profile.policy_window_state_key_id);
        let _armed = arm_accounting_fault(WRITE_FAULT_AFTER_RENAME);
        let (code, envelope) = rotate(&dir, &profile);
        assert_eq!(code, 1);
        assert_eq!(envelope["error"]["code"], "internal.unexpected_state");
        let message = envelope["error"]["message"].as_str().unwrap();
        assert!(message.contains("policy_window_state.resign_failed: "));
        assert!(message.ends_with("; the new key is stored and verifies the state"));
        assert!(stored(&profile.policy_window_state_key_id) != old);
        assert_eq!(audited_rotations(&profile), 1);
        let new =
            stellar_agent_network::keyring::load_hmac_key_32(&profile.policy_window_state_key_id)
                .unwrap();
        store.verify_tag(&new).unwrap();

        let new = stored(&profile.policy_window_state_key_id);
        let _armed = arm_accounting_fault(WRITE_FAULT_AFTER_RENAME);
        let _unreadable = fail_next_tag_read();
        let (code, envelope) = rotate(&dir, &profile);
        assert_eq!(code, 1);
        let message = envelope["error"]["message"].as_str().unwrap();
        assert!(message.contains("; the new key is stored; the state may not verify"));
        assert!(stored(&profile.policy_window_state_key_id) != new);
        assert_eq!(audited_rotations(&profile), 2);
    }

    /// A failed key write without a store file reports the code of the key
    /// store and is recorded, because the key store may have kept the new key.
    #[test]
    #[serial]
    fn a_failed_first_key_write_is_audited() {
        use stellar_agent_test_support::keyring_mock;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, store) = rotation_fixture("rotate-first-write");
        std::fs::remove_file(store.path()).unwrap();
        let place = &profile.policy_window_state_key_id;
        keyring_mock::install_with_write_error(
            &place.service,
            &place.account,
            None,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("write failed"))),
        )
        .unwrap();
        let audit_key = &profile.audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &audit_key.service,
            &audit_key.account,
        )
        .unwrap();
        let (code, envelope) = rotate(&dir, &profile);
        assert_eq!(code, 1);
        assert_eq!(envelope["error"]["code"], "auth.keyring_platform_error");
        assert_eq!(audited_rotations(&profile), 1);
    }

    #[test]
    #[serial]
    fn rotation_checks_the_tag_before_scope() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, mut profile, store) = rotation_fixture("rotate-tag");
        profile.chain_id = stellar_agent_core::profile::caip2::Caip2::Mainnet;
        let mut bytes = std::fs::read(store.path()).unwrap();
        bytes[0] ^= 1;
        std::fs::write(store.path(), bytes).unwrap();
        let error = assert_rotation_refuses(&dir, &profile, &store);
        assert_eq!(error["code"], "internal.unexpected_state");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains("policy_window_state.pre_rotation_verify_failed"));
        assert!(message.contains("rotation refused before changing the key"));
    }
}
