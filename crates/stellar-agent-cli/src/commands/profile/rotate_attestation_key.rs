//! `profile rotate-attestation-key`: replaces the key that authenticates
//! approvals.
//!
//! Approvals given under the old key fail at commit with
//! `policy.approval_required` and must be requested again. A request that
//! nobody has approved yet stays usable: it is bound to no key, and `approve`
//! attests it with the key that is current then.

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

use crate::common::help;
use crate::common::profile_access::injected_profile_load;
use crate::common::render;

use super::audit_emit::emit_keyring_key_written;
use super::key_ops::{prepare_key_rotation, rotate_hmac_like_key};
use super::profile_target;

#[derive(Debug, Args)]
#[non_exhaustive]
#[command(group(ArgGroup::new("profile_target").args(["name", "profile"]).required(true)))]
pub(crate) struct RotateAttestationKeyArgs {
    #[arg(value_name = "NAME", help = help::PROFILE_NAME)]
    pub(crate) name: Option<String>,

    #[arg(long, value_name = "NAME", help = help::PROFILE_INSTEAD_OF_NAME)]
    pub(crate) profile: Option<String>,
}

impl RotateAttestationKeyArgs {
    pub(super) fn profile_name(&self) -> &str {
        profile_target(self.name.as_deref(), self.profile.as_deref())
    }
}

#[derive(Debug, Serialize)]
struct RotateAttestationKeyData {
    profile: String,
    rotated: bool,
    key_kind: &'static str,
}

pub(crate) fn run(args: &RotateAttestationKeyArgs) -> i32 {
    run_with_dependencies(args, injected_profile_load, init_platform_keyring_store)
}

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

/// Writes a new attestation key and records it in the audit log under `tool`.
///
/// Open the keyring store first. The audit row is best effort, so `Ok` proves
/// the key write alone.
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
