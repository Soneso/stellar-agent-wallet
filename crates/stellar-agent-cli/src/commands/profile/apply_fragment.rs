//! `profile apply-fragment`: replaces provisioning settings of a profile from
//! TOML on standard input.
//!
//! `scripts/deploy/provision` runs this command. It tells exit code `65` from
//! the others and reads the last line of standard error after a success.
//!
//! [`apply_fragment_on_disk`] owns the list of settings that a fragment may
//! replace, and validates the result before it replaces the file.

use crate::common::help;
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::render::render_json;
use clap::Args;
use std::io::Read as _;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_core::profile::{
    ResolvedProfileName,
    loader::{ProfileFragmentError, ProfileSaveError, apply_fragment_on_disk, default_profile_dir},
    schema::{Profile, ProviderRole},
};

const KEY_REFUSED: (&str, &str) = (
    "profile.fragment_key_refused",
    "The fragment names a protected profile field.",
);
/// Other commands report a failed save as `io.profile_save`. This code stays,
/// because callers can depend on it.
const IO_FAILED: &str = "profile.fragment_io_failed";

#[derive(Debug, Args)]
pub(crate) struct ApplyFragmentArgs {
    #[arg(long, value_name = "NAME", help = help::PROFILE_REQUIRED)]
    pub(super) profile: String,
}

/// Builds the line that tells `scripts/deploy/provision` which providers need a
/// credential file.
///
/// The script matches the whole line, so keep its form when you change it.
fn credential_roles_line(profile: &Profile) -> String {
    let mut line = String::from("credential-roles:");
    for role in [
        ProviderRole::Primary,
        ProviderRole::Secondary,
        ProviderRole::Oracle,
    ] {
        if profile
            .providers
            .as_ref()
            .and_then(|providers| providers.record_for(role))
            .is_some_and(|record| record.credential.is_some())
        {
            line.push(' ');
            line.push_str(role.as_str());
        }
    }
    line
}

/// Prints the outcome and returns the exit code.
///
/// The roles line must stay the last output on standard error.
#[allow(clippy::print_stderr, reason = "CLI wrapper protocol")]
fn report(result: Result<Profile, ProfileFragmentError>) -> i32 {
    match result {
        Ok(profile) => {
            render_json(&Envelope::ok(serde_json::json!({"applied": true})));
            eprintln!("{}", credential_roles_line(&profile));
            0
        }
        Err(ProfileFragmentError::Save(error)) => io_failed(&error.cause()),
        Err(ProfileFragmentError::KeyRefused) => refused(
            KEY_REFUSED.0,
            &Envelope::<()>::err_raw(KEY_REFUSED.0, KEY_REFUSED.1),
        ),
        Err(ProfileFragmentError::Busy) => {
            render_json(&Envelope::<()>::err(&WalletError::Validation(
                ValidationError::ProfileBusy,
            )));
            1
        }
        Err(ProfileFragmentError::Load(error)) => {
            let error = WalletError::Validation(error.to_validation_error());
            refused(error.code(), &Envelope::<()>::err(&error))
        }
        Err(ProfileFragmentError::Syntax) => {
            let error = WalletError::Validation(ValidationError::ConfigInvalid {
                component: "profile",
                reason: "The profile fragment is not valid TOML.".into(),
            });
            refused(error.code(), &Envelope::<()>::err(&error))
        }
        // Required by the non-exhaustive enum; every present variant is above.
        Err(error) => io_failed(&error.to_string()),
    }
}

/// Reports refused input with the exit code that means "the profile is
/// unchanged".
#[allow(clippy::print_stderr, reason = "CLI wrapper protocol")]
fn refused(code: &str, envelope: &Envelope<()>) -> i32 {
    eprintln!("refused: {code}");
    render_json(envelope);
    super::INVALID_INPUT_EXIT_CODE
}

fn io_failed(cause: &str) -> i32 {
    render_json(&Envelope::<()>::err_raw(
        IO_FAILED,
        format!("The profile fragment cannot be read or persisted: {cause}."),
    ));
    1
}

/// Runs the subcommand.
///
/// The profile is loaded before standard input is read, so a profile that names
/// another owner coordinate is refused before its file is touched.
pub(super) fn run(args: &ApplyFragmentArgs) -> i32 {
    if let Err(error) = load_profile_reconciled(&ResolvedProfileName::from_flag(&args.profile)) {
        render_json(&profile_access_envelope(&error));
        return 1;
    }
    let dir = match default_profile_dir() {
        Ok(dir) => dir,
        Err(error) => return io_failed(&ProfileSaveError::NoStateDir(error).cause()),
    };
    let mut body = String::new();
    if let Err(error) = std::io::stdin().read_to_string(&mut body) {
        return io_failed(&error.kind().to_string());
    }
    report(apply_fragment_on_disk(&args.profile, &dir, &body, None))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "test assertions")]
    use super::*;
    use crate::common::test_support::capture;

    const FRAGMENT: &str = "oracle_provider_url = \"https://oracle.example.invalid\"\n\n[providers.primary]\noperator = \"primary\"\nhost = \"rpc.example.invalid\"\n\n[providers.secondary]\noperator = \"secondary\"\nhost = \"secondary.example.invalid\"\nindependent_of_primary = true\n\n[providers.oracle]\noperator = \"oracle\"\nhost = \"oracle.example.invalid\"\nindependent_of_primary = true\n";

    fn profile(dir: &std::path::Path) -> std::path::PathBuf {
        let profile = Profile::builder_mainnet_named(
            "main",
            "https://rpc.example.invalid",
            "signer",
            "account",
            "nonce",
            "account",
        )
        .secondary_rpc_url(Some("https://secondary.example.invalid".to_owned()))
        .build();
        stellar_agent_core::profile::loader::save_to_dir("main", &profile, dir).unwrap()
    }

    #[test]
    #[serial_test::serial]
    fn apply_fragment_credential_roles_line() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        if let Some((_, stderr)) = capture(
            "commands::profile::apply_fragment::tests::apply_fragment_credential_roles_line",
        ) {
            assert_eq!(
                stderr.lines().collect::<Vec<_>>(),
                [
                    "credential-roles:",
                    "credential-roles: primary",
                    "credential-roles: primary secondary oracle"
                ]
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        profile(dir.path());
        for roles in [
            &[][..],
            &["primary"][..],
            &["primary", "secondary", "oracle"][..],
        ] {
            let mut fragment = FRAGMENT.to_owned();
            for role in roles {
                fragment = fragment.replace(&format!("[providers.{role}]"), &format!("[providers.{role}]\ncredential = {{ service = 'provider-{role}', account = 'key' }}\nplacement = {{ kind = 'header', name = 'X-Provider-Key' }}"));
            }
            assert_eq!(
                report(apply_fragment_on_disk("main", dir.path(), &fragment, None)),
                0
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn apply_fragment_refuses_loader_failures_unchanged() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        if let Some((_, stderr)) = capture(
            "commands::profile::apply_fragment::tests::apply_fragment_refuses_loader_failures_unchanged",
        ) {
            assert_eq!(
                stderr.lines().collect::<Vec<_>>(),
                [
                    "refused: validation.provider_attestation_invalid",
                    "refused: validation.config_invalid",
                    "refused: validation.provider_attestation_invalid",
                    "refused: validation.provider_attestation_invalid",
                    "refused: validation.provider_attestation_invalid",
                    "refused: validation.provider_attestation_invalid",
                    "refused: validation.provider_attestation_invalid",
                ]
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = profile(dir.path());
        let before = std::fs::read(&path).unwrap();
        for fragment in [
            FRAGMENT.replace(
                "oracle_provider_url = \"https://oracle.example.invalid\"\n",
                "",
            ),
            FRAGMENT.replace("https://oracle", "http://oracle"),
            FRAGMENT.replace("operator = \"oracle\"", "operator = \"\""),
            FRAGMENT.replace(
                "host = \"oracle.example.invalid\"",
                "host = \"wrong.example.invalid\"",
            ),
            FRAGMENT.replace("independent_of_primary = true\n", ""),
            FRAGMENT.replace("oracle.example.invalid", "rpc.example.invalid"),
            FRAGMENT.replace("operator = \"oracle\"", "operator = \"primary\""),
        ] {
            assert_eq!(
                report(apply_fragment_on_disk("main", dir.path(), &fragment, None)),
                super::super::INVALID_INPUT_EXIT_CODE
            );
            assert_eq!(std::fs::read(&path).unwrap(), before);
            // The profile and its lock file: no candidate stays.
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        }
    }

    #[test]
    #[serial_test::serial]
    fn apply_fragment_refuses_other_keys() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        if let Some((_, stderr)) =
            capture("commands::profile::apply_fragment::tests::apply_fragment_refuses_other_keys")
        {
            assert_eq!(
                stderr
                    .lines()
                    .filter(|line| *line == "refused: profile.fragment_key_refused")
                    .count(),
                4
            );
            assert_eq!(
                stderr.lines().last(),
                Some("refused: validation.config_invalid")
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = profile(dir.path());
        let before = std::fs::read(&path).unwrap();
        for fragment in [
            "rpc_url = 'protected'",
            "network_passphrase = 'protected'",
            "mcp_signer_default = 'protected'",
            "audit_log_path = 'protected'",
            "[",
        ] {
            assert_eq!(
                report(apply_fragment_on_disk("main", dir.path(), fragment, None)),
                super::super::INVALID_INPUT_EXIT_CODE
            );
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }

    /// A file that loads only under a variable of this process is refused: every
    /// other command would refuse what the edit writes.
    #[test]
    #[serial_test::serial]
    fn apply_fragment_refuses_a_file_that_only_a_variable_makes_valid() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        if let Some((stdout, _)) = crate::common::test_support::capture_with_env(
            "apply_fragment_refuses_a_file_that_only_a_variable_makes_valid",
            &[("STELLAR_AGENT_RPC_URL", "https://rpc.example.invalid")],
        ) {
            assert!(stdout.contains("validation.config_invalid"), "{stdout}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut stored = Profile::builder_testnet("signer", "account", "nonce", "account").build();
        stored.rpc_url = "not an endpoint".to_owned();
        let path =
            stellar_agent_core::profile::loader::save_to_dir("main", &stored, dir.path()).unwrap();
        stellar_agent_core::profile::loader::load_from_dir("main", dir.path(), None).unwrap();
        let before = std::fs::read(&path).unwrap();
        let result = apply_fragment_on_disk("main", dir.path(), "[providers]\n", None);
        assert_eq!(report(result), super::super::INVALID_INPUT_EXIT_CODE);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    #[serial_test::serial]
    fn a_held_profile_lock_reports_busy_with_exit_code_1() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        if let Some((stdout, _)) = capture(
            "commands::profile::apply_fragment::tests::a_held_profile_lock_reports_busy_with_exit_code_1",
        ) {
            assert!(stdout.contains("\"profile.busy\""), "{stdout}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        profile(dir.path());
        let _held =
            stellar_agent_core::profile::loader::lock_profile_for_deletion("main", dir.path())
                .unwrap();
        assert_eq!(
            report(apply_fragment_on_disk("main", dir.path(), FRAGMENT, None)),
            1
        );
    }

    /// A failed save keeps its code and names the cause, without the path that an
    /// I/O error can hold.
    #[test]
    #[serial_test::serial]
    fn a_failed_save_names_its_cause_and_no_path() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        if let Some((stdout, _)) = capture(
            "commands::profile::apply_fragment::tests::a_failed_save_names_its_cause_and_no_path",
        ) {
            assert_eq!(stdout.matches("\"profile.fragment_io_failed\"").count(), 2);
            for cause in [
                "the lock file `<name>.profile.lock` of the profile cannot be used: invalid input \
                 parameter",
                "no storage space",
            ] {
                let message =
                    format!("\"The profile fragment cannot be read or persisted: {cause}.\"");
                assert!(stdout.contains(&message), "{message}: {stdout}");
            }
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        profile(dir.path());
        crate::common::test_support::obstruct_profile_write(dir.path(), "main");
        let full = ProfileSaveError::Io(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "/path-sentinel/.tmp1",
        ));
        for result in [
            apply_fragment_on_disk("main", dir.path(), FRAGMENT, None),
            Err(full.into()),
        ] {
            assert_eq!(report(result), 1);
        }
    }

    #[test]
    #[serial_test::serial]
    fn apply_fragment_ignores_environment_overlays() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        if crate::common::test_support::capture_with_env(
            "apply_fragment_ignores_environment_overlays",
            &[("STELLAR_AGENT_SUBMIT_TIMEOUT_SECONDS", "41")],
        )
        .is_some()
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = profile(dir.path());
        let before: toml::Value = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let loaded = apply_fragment_on_disk("main", dir.path(), FRAGMENT, None).unwrap();
        assert_eq!(loaded.submit_timeout_seconds, None);
        let after: toml::Value = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            after.get("submit_timeout_seconds"),
            before.get("submit_timeout_seconds")
        );
    }
}
