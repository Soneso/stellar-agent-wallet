//! `stellar-agent profile rotate-counterparty-key <name>` — rotate the
//! `stellar.toml` cache-integrity HMAC key.
//!
//! Generates 32 bytes from `OsRng`, encodes as URL-safe base64 (no padding),
//! and atomically replaces the keyring entry identified by
//! `profile.counterparty_cache_key_id`.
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
//! Returns exit code `1` when the profile cannot be loaded or the keyring
//! operation fails.

use clap::{ArgGroup, Args};
use serde::Serialize;
use stellar_agent_core::audit_log::KeyPurpose;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::profile::{ResolvedProfileName, loader, owner_key};
use stellar_agent_network::keyring::init_platform_keyring_store;
use uuid::Uuid;

use crate::common::profile_access::{
    injected_profile_load, profile_access_envelope, reconcile_loaded_profile,
};
use crate::common::render;

use super::audit_emit::emit_keyring_key_written;
use super::key_ops::{COUNTERPARTY_KEY_FIELD, rotate_hmac_like_key};

/// Arguments for `stellar-agent profile rotate-counterparty-key`.
#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct RotateCounterpartyKeyArgs {
    /// Profile name whose counterparty cache-integrity key should be rotated,
    /// positional form.
    ///
    /// Exactly one of this positional `NAME` or the `--profile <NAME>` flag is
    /// required; supplying both, or neither, is a usage error.
    #[arg(value_name = "NAME")]
    pub(crate) name: Option<String>,

    /// Profile name whose counterparty cache-integrity key should be rotated,
    /// flag form; an alternative to the positional `NAME`.
    ///
    /// Exactly one of the positional `NAME` or this `--profile <NAME>` flag is
    /// required; supplying both, or neither, is a usage error.
    #[arg(long, value_name = "NAME")]
    pub(crate) profile: Option<String>,
}

impl RotateCounterpartyKeyArgs {
    /// Returns the resolved profile name.
    ///
    /// The clap arg group over the positional `NAME` and `--profile` is
    /// `required` and mutually exclusive, so a parsed invocation sets exactly
    /// one of the two fields; this returns whichever was supplied.
    pub(super) fn profile_name(&self) -> &str {
        self.name
            .as_deref()
            .or(self.profile.as_deref())
            .unwrap_or_default()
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
/// # Errors
///
/// Never returns `Err` — errors are captured into the exit code.
///
/// # Panics
///
/// Never panics.
pub async fn run(args: &RotateCounterpartyKeyArgs) -> i32 {
    run_with_dependencies(args, injected_profile_load, init_platform_keyring_store).await
}

/// Testable core of [`run`] with the profile loader and the platform-keyring
/// initialiser injected.
///
/// Production callers use [`run`], which supplies the real profile loader and
/// [`init_platform_keyring_store`]. Tests substitute an in-memory profile and
/// a spy initialiser over a mock keyring store.
async fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &RotateCounterpartyKeyArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: FnOnce(&str) -> Result<Profile, loader::ProfileLoadError>,
    InitKeyring: FnOnce() -> Result<(), WalletError>,
{
    // ── Step 1: load the profile FIRST so a nonexistent profile never reaches
    // the keyring init.  Eliminates the process-global keyring-store race.
    // Reconciled in the CALLER of the injected loader: a check inside the
    // closure would be bypassed by every test that supplies its own.
    let profile = match reconcile_loaded_profile(
        load_profile(args.profile_name()),
        &ResolvedProfileName::from_flag(args.profile_name()),
    ) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(error = %e, "profile access refused");
            render::render_json(&profile_access_envelope(&e));
            return 1;
        }
    };

    // ── Step 2: a coordinate in the owner key namespace refuses before the
    // keyring opens, so the rotation never writes over an owner entry.
    let entry_ref = &profile.counterparty_cache_key_id;
    if let Err(e) = owner_key::refuse_installation_key_coordinate(entry_ref, COUNTERPARTY_KEY_FIELD)
    {
        render::render_json(&Envelope::err(&e));
        return 1;
    }
    if let Err(e) = owner_key::refuse_owner_key_coordinate(entry_ref, COUNTERPARTY_KEY_FIELD) {
        render::render_json(&Envelope::err(&e));
        return 1;
    }

    // ── Step 3: initialise the platform keyring store.
    if let Err(e) = init_keyring() {
        render::render_json(&Envelope::err(&e));
        return 1;
    }

    match rotate_hmac_like_key(entry_ref, "rotate_counterparty_key") {
        Ok(()) => {
            let request_id = Uuid::new_v4().to_string();
            emit_keyring_key_written(
                &profile,
                args.profile_name(),
                "profile_rotate_counterparty_key",
                KeyPurpose::CounterpartyCacheHmac,
                entry_ref,
                None,
                &request_id,
            );
            // Info-level log omits the keyring service name to avoid leaking it.
            // After HMAC key rotation the operator must re-fetch every cached
            // stellar.toml because the stored HMAC tags were computed under the
            // old key.
            tracing::info!(
                "after rotation, run `stellar-agent counterparty refresh <home-domain>` \
                 for each home domain you previously cached, OR delete the cache directory \
                 at <canonical_data_root>/counterparty/<profile>/"
            );
            render::render_json(&Envelope::ok(RotateCounterpartyKeyData {
                profile: args.profile_name().to_owned(),
                rotated: true,
                key_kind: "hmac_32_bytes",
                cache_invalidated: true,
            }));
            0
        }
        Err(e) => {
            render::render_json(&Envelope::err(&e));
            1
        }
    }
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

    // Defensive #[serial] — see enroll_signer.rs for full rationale; the
    // test binary observes a flaky race during parallel execution that
    // clobbers sibling #[serial] keyring tests' mock store.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn rotate_counterparty_key_nonexistent_profile_returns_exit_1() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let args = RotateCounterpartyKeyArgs {
            name: Some("__nonexistent_rotate_counterparty_key__".to_owned()),
            profile: None,
        };
        let code = run(&args).await;
        assert_eq!(code, 1);
        fixture.assert_refusal(
            Some("validation.profile_not_found"),
            &["the requested profile was not found"],
        );
    }

    /// A counterparty-key coordinate in the owner key namespace refuses
    /// before the keyring opens, and the owner entry is not overwritten.
    #[tokio::test]
    #[serial]
    async fn an_owner_namespace_coordinate_refuses_the_rotation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::KeyringEntryRef;

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let name = "rotate-counterparty-owner";
        let owner = KeyringEntryRef::default_owner_key(name);
        let owner_value = owner_key::encode_owner_public_key(&[0x5c; 32]);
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
        )
        .await;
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
                run_with_dependencies(&args, |_| Ok(profile.clone()), || fixture.init()).await
            },
        )
        .await;
    }

    /// A protected-testnet key-scope conflict refuses before keyring initialization.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn protected_testnet_key_scope_conflict_refuses_before_keyring_init() {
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
        )
        .await;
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
