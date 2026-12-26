//! `stellar-agent profile rotate-attestation-key <name>`: rotate the
//! wallet-owned approval spine attestation HMAC key.
//!
//! Generates 32 bytes from `OsRng`, encodes as URL-safe base64 (no padding),
//! and atomically replaces the keyring entry identified by
//! `profile.attestation_key_id`.
//!
//! # Impact on pending approvals
//!
//! Rotation changes the HMAC key used to sign attestation blobs at
//! `stellar-agent approve` time.  Attestations minted under the old key fail
//! HMAC verify at commit time, returning `policy.approval_required`; the
//! operator (or the issuing agent) re-initiates the simulation + approval
//! round trip for them.  Unattested pending requests can still be approved
//! under the new key: a pending request carries no key binding, and
//! `stellar-agent approve` attests it with the key that is current at that
//! time.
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
//! Returns exit code `1` when the profile cannot be loaded or the keyring
//! operation fails.

use clap::{ArgGroup, Args};
use serde::Serialize;
use stellar_agent_core::approval::attest::ATTESTATION_KEY_FIELD;
use stellar_agent_core::audit_log::KeyPurpose;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::profile::{ResolvedProfileName, loader};
use stellar_agent_network::keyring::init_platform_keyring_store;
use uuid::Uuid;

use crate::common::profile_access::injected_profile_load;
use crate::common::render;

use super::audit_emit::emit_keyring_key_written;
use super::key_ops::{prepare_key_rotation, rotate_hmac_like_key};
use super::profile_target;

/// Arguments for `stellar-agent profile rotate-attestation-key`.
#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct RotateAttestationKeyArgs {
    /// Profile name whose attestation key should be rotated, positional form.
    ///
    /// Exactly one of this positional `NAME` or the `--profile <NAME>` flag is
    /// required; supplying both, or neither, is a usage error.
    #[arg(value_name = "NAME")]
    pub(crate) name: Option<String>,

    /// Profile name whose attestation key should be rotated, flag form; an
    /// alternative to the positional `NAME`.
    ///
    /// Exactly one of the positional `NAME` or this `--profile <NAME>` flag is
    /// required; supplying both, or neither, is a usage error.
    #[arg(long, value_name = "NAME")]
    pub(crate) profile: Option<String>,
}

impl RotateAttestationKeyArgs {
    /// Returns the resolved profile name.
    pub(super) fn profile_name(&self) -> &str {
        profile_target(self.name.as_deref(), self.profile.as_deref())
    }
}

/// Success payload for the `rotate-attestation-key` envelope.
#[derive(Debug, Serialize)]
struct RotateAttestationKeyData {
    /// Name of the profile whose attestation key was rotated.
    profile: String,
    /// Always `true` on success.
    rotated: bool,
    /// Cryptographic primitive kind: `"hmac_32_bytes"` identifies the stored
    /// bytes as a 32-byte HMAC key (not an ed25519 seed).
    key_kind: &'static str,
}

/// Runs `stellar-agent profile rotate-attestation-key <name>`.
///
/// Returns `0` on success, `1` on error.
///
/// # Panics
///
/// Never panics.
pub(crate) fn run(args: &RotateAttestationKeyArgs) -> i32 {
    run_with_dependencies(args, injected_profile_load, init_platform_keyring_store)
}

/// Testable core of [`run`] with the profile loader and the platform-keyring
/// initializer injected.
///
/// Production callers use [`run`], which supplies the real profile loader and
/// [`init_platform_keyring_store`]. Tests substitute an in-memory profile and
/// a spy initializer over a mock keyring store.
fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &RotateAttestationKeyArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: FnOnce(&str) -> Result<Profile, loader::ProfileLoadError>,
    InitKeyring: FnOnce() -> Result<(), WalletError>,
{
    let resolved = ResolvedProfileName::from_flag(args.profile_name());
    let profile = match prepare_key_rotation(
        &resolved,
        load_profile,
        init_keyring,
        |p| &p.attestation_key_id,
        ATTESTATION_KEY_FIELD,
    ) {
        Ok(p) => p,
        Err(e) => {
            render::render_json(&e.into_envelope(|err| {
                tracing::debug!(error = %err, "profile access refused");
            }));
            return 1;
        }
    };

    match write_attestation_key(
        &profile,
        args.profile_name(),
        "profile_rotate_attestation_key",
    ) {
        Ok(()) => {
            // Info-level log omits the keyring service name to avoid leaking it.
            tracing::info!(
                "attestation key rotated; attestations minted under the old key fail verification at commit"
            );
            render::render_json(&Envelope::ok(RotateAttestationKeyData {
                profile: args.profile_name().to_owned(),
                rotated: true,
                key_kind: "hmac_32_bytes",
            }));
            0
        }
        Err(e) => {
            render::render_json(&Envelope::err(&e));
            1
        }
    }
}

/// Writes a new attestation key at the coordinate of `profile` and records it
/// in the audit log under `tool`.
///
/// Attestations minted under a key it replaces no longer verify.
pub(super) fn write_attestation_key(
    profile: &Profile,
    profile_name: &str,
    tool: &str,
) -> Result<(), WalletError> {
    let entry_ref = &profile.attestation_key_id;
    rotate_hmac_like_key(entry_ref, tool)?;
    emit_keyring_key_written(
        profile,
        profile_name,
        tool,
        KeyPurpose::AttestationHmac,
        entry_ref,
        None,
        &Uuid::new_v4().to_string(),
    );
    Ok(())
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

    /// Local flatten wrapper so the `RotateAttestationKeyArgs` clap contract
    /// can be parsed in isolation from the full command tree.
    #[derive(Debug, Parser)]
    struct Wrap {
        #[command(flatten)]
        args: RotateAttestationKeyArgs,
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
    fn rotate_attestation_key_nonexistent_profile_returns_exit_1() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let args = RotateAttestationKeyArgs {
            name: Some("__nonexistent_rotate_attestation_key__".to_owned()),
            profile: None,
        };
        let code = run(&args);
        assert_eq!(code, 1);
        fixture.assert_refusal(
            Some("validation.profile_not_found"),
            &["the requested profile was not found"],
        );
    }

    /// An attestation-key coordinate in the owner key namespace refuses
    /// before the keyring opens, and the owner entry is not overwritten.
    #[test]
    #[serial]
    fn an_owner_namespace_coordinate_refuses_the_rotation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::KeyringEntryRef;

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let name = "rotate-attestation-owner";
        let owner = KeyringEntryRef::default_owner_key(name);
        let owner_value =
            stellar_agent_core::profile::owner_key::encode_owner_public_key(&[0x5b; 32]);
        keyring_core::Entry::new(&owner.service, &owner.account)
            .unwrap()
            .set_password(&owner_value)
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        profile.attestation_key_id = owner.clone();

        let args = RotateAttestationKeyArgs {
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

    /// Installation coordinates refuse on testnet before the keyring opens.
    #[tokio::test]
    #[serial]
    async fn installation_coordinate_refuses_without_writing() {
        crate::common::installation_key_fixture::assert_installation_profile_refusal(
            |profile| &mut profile.attestation_key_id,
            async |fixture, profile, name| {
                let args = RotateAttestationKeyArgs {
                    name: Some(name.to_owned()),
                    profile: None,
                };
                run_with_dependencies(&args, |_| Ok(profile.clone()), || fixture.init())
            },
        )
        .await;
    }
}
