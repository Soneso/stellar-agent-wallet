//! `stellar-agent profile rotate-counterparty-key <name>`: rotate the
//! `stellar.toml` cache-integrity HMAC key.
//!
//! Generates 32 bytes from `OsRng`, encodes as URL-safe base64 (no padding),
//! and atomically replaces the keyring entry identified by
//! `profile.counterparty_cache_key_id`, while it holds the lock of the cache.
//!
//! # Impact on cached stellar.toml files
//!
//! The cache-integrity key is used to HMAC-protect each cached
//! `stellar.toml` response against post-fetch file-write tampering.
//! **After rotation, all cached
//! `stellar.toml` entries are immediately invalidated** because their stored
//! HMAC tags were computed with the old key.  The listing skips them, so the
//! policy criteria that read the cache see no entry until a refresh rewrites
//! it.  `counterparty refresh <domain>` rewrites the entry for that domain.
//! `counterparty warm-up` refreshes only the `HOME_DOMAIN` entries of the
//! policy allowlist.
//!
//! See `docs/cli-reference/profile-and-governance.md` for the command
//! reference.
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
//!     "key_kind": "hmac_32_bytes",
//!     "cache_invalidated": true
//!   },
//!   "request_id": "..."
//! }
//! ```
//!
//! # Errors
//!
//! Returns exit code `1` when the profile cannot be loaded, the key place is
//! reserved, a refresh holds the cache lock (`counterparty.writer_locked`), or
//! the keyring operation fails. Each of them keeps the stored key.

use clap::{ArgGroup, Args};
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::profile::{ResolvedProfileName, loader, name::shell_word};
use stellar_agent_network::keyring::init_platform_keyring_store;

use crate::common::help;
use crate::common::profile_access::injected_profile_load;
use crate::common::render;

use super::key_ops::{log_hmac_rotation_failure, rotate_counterparty_cache_key};
use super::profile_target;

/// Arguments for `stellar-agent profile rotate-counterparty-key`.
#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct RotateCounterpartyKeyArgs {
    #[arg(value_name = "NAME", help = help::PROFILE_NAME)]
    name: Option<String>,

    #[arg(long, value_name = "NAME", help = help::PROFILE_INSTEAD_OF_NAME)]
    profile: Option<String>,
}

impl RotateCounterpartyKeyArgs {
    /// Returns the resolved profile name.
    pub(super) fn profile_name(&self) -> &str {
        profile_target(self.name.as_deref(), self.profile.as_deref())
    }
}

/// Success payload for the `rotate-counterparty-key` envelope.
#[derive(Debug, Serialize)]
struct RotateCounterpartyKeyData {
    /// Name of the profile whose counterparty key was rotated.
    profile: String,
    /// Always `true` on success.
    rotated: bool,
    /// Cryptographic primitive kind: `"hmac_32_bytes"` identifies the stored
    /// bytes as a 32-byte HMAC key (not an ed25519 seed).
    key_kind: &'static str,
    /// Indicates that all cached `stellar.toml` entries are now invalid.
    cache_invalidated: bool,
}

/// Runs `stellar-agent profile rotate-counterparty-key <name>`.
///
/// Returns `0` on success, `1` on error.
///
/// # Panics
///
/// Never panics.
pub(super) fn run(args: &RotateCounterpartyKeyArgs) -> i32 {
    run_with_dependencies(args, injected_profile_load, init_platform_keyring_store)
}

/// Testable core of [`run`] with the profile loader and the platform-keyring
/// initializer injected.
///
/// Production callers use [`run`], which supplies the real profile loader and
/// [`init_platform_keyring_store`]. Tests substitute an in-memory profile and
/// a spy initializer over a mock keyring store.
fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &RotateCounterpartyKeyArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: FnOnce(&str) -> Result<Profile, loader::ProfileLoadError>,
    InitKeyring: FnOnce() -> Result<(), WalletError>,
{
    let resolved = ResolvedProfileName::from_flag(args.profile_name());
    if let Err(envelope) = rotate_counterparty_cache_key(
        "profile_rotate_counterparty_key",
        &resolved,
        load_profile,
        init_keyring,
        |err| tracing::debug!(error = %err, "profile access refused"),
        |err| log_hmac_rotation_failure(err, "rotate_counterparty_key"),
    ) {
        render::render_json(&envelope);
        return 1;
    }
    // Info-level log omits the keyring service name to avoid leaking it.
    // After HMAC key rotation the operator must re-fetch every cached
    // stellar.toml because the stored HMAC tags were computed under the
    // old key.
    tracing::info!(
        "after rotation, run `stellar-agent counterparty refresh HOME_DOMAIN --profile {}` \
         for each home domain you previously cached, OR delete the cache directory \
         at <canonical_data_root>/counterparty/<profile>/",
        shell_word(&resolved.name)
    );
    render::render_json(&Envelope::ok(RotateCounterpartyKeyData {
        profile: args.profile_name().to_owned(),
        rotated: true,
        key_kind: "hmac_32_bytes",
        cache_invalidated: true,
    }));
    0
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use clap::Parser;
    use clap::error::ErrorKind;
    use serial_test::serial;

    use super::*;

    /// Local flatten wrapper so the `RotateCounterpartyKeyArgs` clap contract
    /// can be parsed in isolation from the full command tree.
    #[derive(Debug, Parser)]
    struct Wrap {
        #[command(flatten)]
        args: RotateCounterpartyKeyArgs,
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
    fn rotate_counterparty_key_nonexistent_profile_returns_exit_1() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let args = RotateCounterpartyKeyArgs {
            name: Some("__nonexistent_rotate_counterparty_key__".to_owned()),
            profile: None,
        };
        let code = run(&args);
        assert_eq!(code, 1);
        fixture.assert_refusal(
            Some("validation.profile_not_found"),
            &["the requested profile was not found"],
        );
    }

    /// A counterparty-key coordinate in the owner key namespace refuses
    /// before the keyring opens, and the owner entry is not overwritten.
    #[test]
    #[serial]
    fn an_owner_namespace_coordinate_refuses_the_rotation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::KeyringEntryRef;

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let name = "rotate-counterparty-owner";
        let owner = KeyringEntryRef::default_owner_key(name);
        let owner_value =
            stellar_agent_core::profile::owner_key::encode_owner_public_key(&[0x5c; 32]);
        keyring_core::Entry::new(&owner.service, &owner.account)
            .unwrap()
            .set_password(&owner_value)
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        profile.counterparty_cache_key_id = owner.clone();

        let args = RotateCounterpartyKeyArgs {
            name: Some(name.to_owned()),
            profile: None,
        };
        let init_calls = std::cell::Cell::new(0_u32);
        let code = run_with_dependencies(
            &args,
            move |_name| Ok(profile),
            || {
                init_calls.set(init_calls.get() + 1);
                Ok(())
            },
        );
        assert!(
            keyring_core::Entry::new(&owner.service, &owner.account)
                .unwrap()
                .get_password()
                .ok()
                == Some(owner_value),
            "the owner entry is not overwritten"
        );
        assert_eq!(init_calls.get(), 0, "the refusal precedes the keyring");
        assert_eq!(code, 1);
    }

    /// The rotation writes one audit row under this command's tool name, and
    /// its log names the command that fetches a file again for this profile.
    #[test]
    #[serial]
    fn rotation_writes_one_key_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let name = "rotate-counterparty-row";
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.audit_log_path = storage_sandbox.path().join("audit.jsonl");
        let audit_key = &profile.audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &audit_key.service,
            &audit_key.account,
        )
        .unwrap();

        let args = RotateCounterpartyKeyArgs {
            name: Some(name.to_owned()),
            profile: None,
        };
        let mut code = 1;
        let logs = stellar_agent_test_support::log_capture::with_captured_logs(|| {
            code = run_with_dependencies(&args, |_name| Ok(profile.clone()), || Ok(()));
        });
        assert_eq!(code, 0);
        assert!(
            logs.contains(
                "run `stellar-agent counterparty refresh HOME_DOMAIN --profile \
                 rotate-counterparty-row` for each"
            ),
            "{logs}"
        );
        let rows = crate::test_rpc::audit_rows(&profile, "keyring_key_written");
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0]["tool"], "profile_rotate_counterparty_key");
    }

    /// Installation coordinates refuse on testnet before the keyring opens.
    #[tokio::test]
    #[serial]
    async fn installation_coordinate_refuses_without_writing() {
        crate::common::installation_key_fixture::assert_installation_profile_refusal(
            |profile| &mut profile.counterparty_cache_key_id,
            async |fixture, profile, name| {
                let args = RotateCounterpartyKeyArgs {
                    name: Some(name.to_owned()),
                    profile: None,
                };
                run_with_dependencies(&args, |_| Ok(profile.clone()), || fixture.init())
            },
        )
        .await;
    }

    /// A protected-testnet key-scope conflict refuses before keyring initialization.
    #[test]
    #[serial]
    fn protected_testnet_key_scope_conflict_refuses_before_keyring_init() {
        use stellar_agent_core::profile::{
            ProtectionSetting,
            schema::{KeyringEntryRef, PrimaryProviderRecord},
        };

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profiles_dir = storage_sandbox.path().join("profiles");
        for name in ["alice", "bob"] {
            let signer = KeyringEntryRef::default_signer(name);
            let nonce = KeyringEntryRef::default_nonce(name);
            let mut profile = Profile::builder_testnet_named(
                name,
                &signer.service,
                &signer.account,
                &nonce.service,
                &nonce.account,
            )
            .rpc_url("https://rpc.example")
            .primary_provider(PrimaryProviderRecord::new("primary-op", "rpc.example"))
            .protections(ProtectionSetting::MainnetEquivalent)
            .with_noop_engine()
            .audit_log_path(storage_sandbox.path().join(format!("{name}.jsonl")))
            .build();
            profile.attestation_key_id = KeyringEntryRef::default_attestation_key("alice");
            loader::save_to_dir(name, &profile, &profiles_dir).unwrap();
        }

        let args = RotateCounterpartyKeyArgs {
            name: Some("alice".to_owned()),
            profile: None,
        };
        let init_calls = std::cell::Cell::new(0_u32);
        render::take_rendered_for_test();
        let code = run_with_dependencies(
            &args,
            |name| loader::load_from_dir(name, &profiles_dir, None),
            || {
                init_calls.set(init_calls.get() + 1);
                Ok(())
            },
        );
        assert_eq!(code, 1);
        assert_eq!(
            init_calls.get(),
            0,
            "protected key-scope conflict must refuse before keyring initialization"
        );
        let rendered = render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0]["error"]["code"], "profile.key_scope_conflict");
    }
}
