//! `stellar-agent counterparty rotate-hmac-key [--profile <name>]`: rotate the
//! per-profile counterparty cache HMAC key.
//!
//! After rotation, existing cache files fail HMAC verification.
//! `stellar-agent counterparty refresh <home-domain>` rewrites the file of one
//! domain, and `stellar-agent counterparty warm-up` those of the `HOME_DOMAIN`
//! entries in the policy's `counterparty_allowlist` criteria.
//!
//! `profile rotate-counterparty-key` rotates the same key through the same
//! function. Each command writes a `keyring_key_written` audit row under its
//! own tool name.

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::keyring::init_platform_keyring_store;

use crate::commands::profile::key_ops::rotate_counterparty_cache_key;
use crate::common::help;
use crate::common::profile_access::injected_profile_load;
use crate::common::{render, resolve_profile_name};

/// Arguments for `stellar-agent counterparty rotate-hmac-key`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(super) struct RotateHmacKeyArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    pub(super) profile: Option<String>,
}

#[derive(Debug, Serialize)]
struct RotateHmacKeyData {
    profile: String,
    rotated: bool,
    key_kind: &'static str,
    cache_invalidated: bool,
    note: &'static str,
}

fn rotate_hmac_key_envelope(profile: &str) -> Envelope<RotateHmacKeyData> {
    Envelope::ok(RotateHmacKeyData {
        profile: profile.to_owned(),
        rotated: true,
        key_kind: "hmac_32_bytes",
        cache_invalidated: true,
        note: "existing counterparty cache files must be refreshed",
    })
}

/// Runs `stellar-agent counterparty rotate-hmac-key [--profile <name>]`.
///
/// Returns `0` on success, `1` when the profile cannot be loaded, the key place
/// is reserved, the platform keyring cannot be initialized, a refresh holds the
/// cache lock, or the keyring write fails.
pub(super) async fn run(args: &RotateHmacKeyArgs) -> i32 {
    run_with_dependencies(args, injected_profile_load, init_platform_keyring_store).await
}

/// Testable core of [`run`] with the profile loader and the platform-keyring
/// initializer injected.
///
/// Production callers use [`run`], which supplies the real profile loader and
/// [`init_platform_keyring_store`]. Tests substitute an in-memory profile and
/// a spy initializer over a mock keyring store.
async fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &RotateHmacKeyArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: FnOnce(&str) -> Result<Profile, loader::ProfileLoadError>,
    InitKeyring: FnOnce() -> Result<(), WalletError>,
{
    // `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
    let resolved_profile = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved_profile.name.clone();

    if let Err(envelope) = rotate_counterparty_cache_key(
        "counterparty_rotate_hmac_key",
        &resolved_profile,
        load_profile,
        init_keyring,
        |err| tracing::debug!(error = %err, "profile access refused"),
        |err| tracing::debug!(error = %err, "counterparty HMAC key rotation failed"),
    ) {
        render::render_json(&envelope);
        return 1;
    }

    tracing::info!("counterparty HMAC key rotated; cached stellar.toml entries must be refreshed");
    render::render_json(&rotate_hmac_key_envelope(&profile_name));
    0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]

    use super::*;
    use clap::Parser;
    use serial_test::serial;

    #[derive(Debug, Parser)]
    struct RotateHmacKeyArgsHarness {
        #[command(flatten)]
        args: RotateHmacKeyArgs,
    }

    #[test]
    fn parse_rotate_hmac_key_args() {
        let parsed = RotateHmacKeyArgsHarness::parse_from(["test", "--profile", "alice"]);
        assert_eq!(parsed.args.profile.as_deref(), Some("alice"));
    }

    #[test]
    fn rotate_hmac_key_envelope_shape() {
        let env = rotate_hmac_key_envelope("alice");
        assert!(env.ok);
        let data = env.data.unwrap();
        assert_eq!(data.profile, "alice");
        assert!(data.rotated);
        assert_eq!(data.key_kind, "hmac_32_bytes");
        assert!(data.cache_invalidated);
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
        let name = "counterparty-rotate-owner";
        let owner = KeyringEntryRef::default_owner_key(name);
        let owner_value =
            stellar_agent_core::profile::owner_key::encode_owner_public_key(&[0x5e; 32]);
        keyring_core::Entry::new(&owner.service, &owner.account)
            .unwrap()
            .set_password(&owner_value)
            .unwrap();
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.counterparty_cache_key_id = owner.clone();

        let args = RotateHmacKeyArgs {
            profile: Some(name.to_owned()),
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
                let args = RotateHmacKeyArgs {
                    profile: Some(name.to_owned()),
                };
                run_with_dependencies(&args, |_| Ok(profile.clone()), || fixture.init()).await
            },
        )
        .await;
    }

    /// Rotating a profile's counterparty HMAC key replaces the stored keyring
    /// value with a fresh 32-byte key, writes one audit row under this
    /// command's tool name, and exits 0.
    #[tokio::test]
    #[serial]
    async fn rotation_replaces_the_stored_key_value() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();

        let name = "counterparty-rotate-success";
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.audit_log_path = storage_sandbox.path().join("audit.jsonl");
        let audit_key = &profile.audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &audit_key.service,
            &audit_key.account,
        )
        .unwrap();
        let coord = profile.counterparty_cache_key_id.clone();
        let prior_key = URL_SAFE_NO_PAD.encode([0x11_u8; 32]);
        keyring_core::Entry::new(&coord.service, &coord.account)
            .unwrap()
            .set_password(&prior_key)
            .unwrap();

        let args = RotateHmacKeyArgs {
            profile: Some(name.to_owned()),
        };
        let code = run_with_dependencies(&args, |_name| Ok(profile.clone()), || Ok(())).await;
        assert_eq!(code, 0);
        let rows = crate::test_rpc::audit_rows(&profile, "keyring_key_written");
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0]["tool"], "counterparty_rotate_hmac_key");
        assert_eq!(rows[0]["key_purpose"], "counterparty_cache_hmac");

        let stored = keyring_core::Entry::new(&coord.service, &coord.account)
            .unwrap()
            .get_password()
            .unwrap();
        assert_ne!(stored, prior_key, "rotation must replace the stored key");
        assert_eq!(
            URL_SAFE_NO_PAD.decode(stored.as_bytes()).unwrap().len(),
            32,
            "rotated key must be 32 bytes"
        );
    }
}
