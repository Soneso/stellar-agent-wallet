//! The CLI's profile-access choke point.
//!
//! A command that acts under a profile gets it from this module. Two rules are
//! applied here, once for all commands: when a missing file may be replaced by
//! the built-in testnet profile, and whether the loaded file is the profile
//! that the operator named.
//!
//! The source scan `profile_reconciliation_discipline` in the CLI tests
//! enforces this. Outside this module, only `commands/profile/show.rs` calls
//! the loader directly.
//!
//! # A profile that names another profile is refused
//!
//! The field `policy_owner_key_id.service` names the profile that a file
//! belongs to. If `--profile alice` finds a copy of `default.toml`, the command
//! would otherwise read the signed policy of `default` and enroll keys for it,
//! while every message names `alice`.
//!
//! # A missing file is replaced only when no name was given
//!
//! The built-in profile serves a first run without any setup. It is used only
//! when neither `--profile` nor `STELLAR_AGENT_PROFILE` names a profile. The
//! source of the name decides, not the name: `--profile default` without a
//! `default.toml` is refused. A mistyped name thus never runs under a profile
//! without a policy. The MCP server applies the same rule at startup.
//!
//! # Injected loaders
//!
//! Some commands take their loader as a parameter, so that tests can supply a
//! profile. Such a loader only loads. Every rule above runs on its result, in
//! production code that the tests cannot replace.

use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_core::observability::redact_path_in_message;
use stellar_agent_core::profile::key_scope::{self, KeyScopeConflict};
use stellar_agent_core::profile::loader as profile_loader;
use stellar_agent_core::profile::name::{
    ProfileNameMismatch, ProfileStateLayout, ResolvedProfileName, check_explicit_selection,
    profile_name_mismatch_refusal,
};
use stellar_agent_core::profile::schema::{PolicyEngineKind, Profile};

/// Refuses a write that the profile does not admit.
///
/// The halt marker is checked first, so that a halted profile reports the halt
/// and not another reason.
pub(crate) fn ensure_cli_write_supported(profile: &Profile, name: &str) -> Result<(), WalletError> {
    stellar_agent_core::profile::halt::ensure_write_admitted(profile, name)?;
    stellar_agent_core::profile::protections::refuse_unsupported_write(
        name,
        profile.protection_requirements(),
    )
}

/// The wire code of a name mismatch, for commands that render a raw code. A
/// test keeps it equal to the code of [`ValidationError::ProfileNameMismatch`].
const PROFILE_NAME_MISMATCH_CODE: &str = "profile.name_mismatch";

/// How a name mismatch would split the state of this program.
///
/// The message of the refusal depends on it. The CLI finds the policy file and
/// the owner key by the name in the file. It finds approvals and window state
/// by the requested name. The variant explains why the audit log is in neither
/// group.
const CLI_STATE_LAYOUT: ProfileStateLayout = ProfileStateLayout::PolicyDerivedStateRequested;

/// Why a profile is not available to a command.
#[derive(Debug)]
pub(crate) enum ProfileAccessError {
    /// The loader refused, or a protected profile was not selected with `--profile`.
    Load(profile_loader::ProfileLoadError),
    /// The file belongs to a profile other than the requested one.
    NameMismatch(ProfileNameMismatch),
    /// A protected profile names a keyring entry outside its own scope.
    KeyScopeConflict(KeyScopeConflict),
}

impl ProfileAccessError {
    /// The wire code, for commands that render a raw code.
    ///
    /// A failure for which [`Self::requires_refusal`] is true keeps its own
    /// code. This is the code of [`Self::to_wallet_error`], so both ways to
    /// render the failure agree. Every other load failure is
    /// `profile.load_failed`.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Load(e) if self.requires_refusal() => e.to_validation_error().code(),
            Self::Load(_) => "profile.load_failed",
            Self::NameMismatch(_) => PROFILE_NAME_MISMATCH_CODE,
            Self::KeyScopeConflict(conflict) => ValidationError::from(conflict.clone()).code(),
        }
    }

    /// The typed error, for commands that render an [`Envelope`] from it.
    ///
    /// A missing file and a malformed file have different codes, because the
    /// operator repairs them differently.
    pub(crate) fn to_wallet_error(&self) -> WalletError {
        match self {
            Self::Load(load_err) => WalletError::Validation(load_err.to_validation_error()),
            Self::KeyScopeConflict(conflict) => WalletError::Validation(conflict.clone().into()),
            Self::NameMismatch(_) => {
                WalletError::Validation(ValidationError::ProfileNameMismatch {
                    detail: self.message(),
                })
            }
        }
    }

    /// The message for the operator, with absolute paths redacted, because it
    /// goes to stdout.
    pub(crate) fn message(&self) -> String {
        let rendered = match self {
            Self::Load(e) => format!("the requested profile failed to load: {e}"),
            Self::NameMismatch(mismatch) => mismatch.message(CLI_STATE_LAYOUT),
            Self::KeyScopeConflict(conflict) => return conflict.detail.clone(),
        };
        redact_path_in_message(&rendered)
    }

    /// Whether a command that can continue without a profile must still stop.
    ///
    /// These failures mean that the profile exists but must not be used, that its
    /// deletion is unfinished, or that the wrong profile is selected. A command
    /// that treated them as a missing profile would run without the protections
    /// that the operator configured.
    pub(crate) fn requires_refusal(&self) -> bool {
        matches!(
            self,
            Self::NameMismatch(_)
                | Self::KeyScopeConflict(_)
                | Self::Load(
                    profile_loader::ProfileLoadError::DeletionPending { .. }
                        | profile_loader::ProfileLoadError::NonOverlayableField { .. }
                        | profile_loader::ProfileLoadError::OverlayMayOnlyTighten { .. }
                        | profile_loader::ProfileLoadError::ProtectedRequiresExplicitProfile { .. }
                        | profile_loader::ProfileLoadError::MainnetRpcUrlRequired { .. }
                        | profile_loader::ProfileLoadError::InvalidEndpointUrl { .. }
                        | profile_loader::ProfileLoadError::MainnetRequiresProtections { .. }
                        | profile_loader::ProfileLoadError::ProtectionsVersionMismatch { .. }
                        | profile_loader::ProfileLoadError::InvalidProviderAttestation { .. }
                )
        )
    }
}

impl std::fmt::Display for ProfileAccessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Load(e) => write!(f, "{e}"),
            Self::KeyScopeConflict(conflict) => f.write_str(&conflict.detail),
            Self::NameMismatch(mismatch) => {
                f.write_str(&redact_path_in_message(&mismatch.message(CLI_STATE_LAYOUT)))
            }
        }
    }
}

/// Loads the profile that `resolved` names and applies every check of
/// [`reconcile`].
///
/// # Errors
///
/// A missing file is an error here, because this function never uses the
/// built-in profile.
pub(crate) fn load_profile_reconciled(
    resolved: &ResolvedProfileName,
) -> Result<Profile, ProfileAccessError> {
    let profile = profile_loader::load(&resolved.name, None).map_err(ProfileAccessError::Load)?;
    reconcile(profile, resolved)
}

/// The production loader for commands that take a loader as a parameter.
///
/// The result is unchecked. The caller must pass it to
/// [`reconcile_loaded_profile`] or load through
/// [`load_profile_or_synthesize_testnet_with`].
pub(crate) fn injected_profile_load(
    name: &str,
) -> Result<Profile, profile_loader::ProfileLoadError> {
    profile_loader::load(name, None)
}

/// Applies the checks of [`reconcile`] to the result of an injected loader.
///
/// Call it outside the loader, so that a test loader cannot skip the checks.
pub(crate) fn reconcile_loaded_profile(
    loaded: Result<Profile, profile_loader::ProfileLoadError>,
    resolved: &ResolvedProfileName,
) -> Result<Profile, ProfileAccessError> {
    reconcile(loaded.map_err(ProfileAccessError::Load)?, resolved)
}

/// Refuses a loaded profile that must not govern the command.
///
/// - Its owner key coordinate must name the requested profile.
/// - A protected profile must be selected with `--profile`. The environment
///   variable and the default do not select it.
/// - A protected profile must not name a keyring entry outside its own scope. On
///   a standard testnet profile this is only logged at `warn`.
///
/// The built-in profile needs only the last check. It is built from the
/// requested name, but another profile file can still name its entries.
fn reconcile(
    profile: Profile,
    resolved: &ResolvedProfileName,
) -> Result<Profile, ProfileAccessError> {
    if let Some(mismatch) = profile_name_mismatch_refusal(&profile, &resolved.name) {
        return Err(ProfileAccessError::NameMismatch(mismatch));
    }
    check_explicit_selection(&profile, resolved).map_err(ProfileAccessError::Load)?;
    key_scope::enforce_key_scope(&profile, &resolved.name)
        .map_err(ProfileAccessError::KeyScopeConflict)?;
    Ok(profile)
}

/// The error envelope of a profile that is not available.
pub(crate) fn profile_access_envelope(err: &ProfileAccessError) -> Envelope<()> {
    Envelope::err(&err.to_wallet_error())
}

/// Where a profile came from.
///
/// The built-in profile must work on a host without a platform keyring, such as
/// a container. A failed keyring initialization and a missing audit key are
/// therefore only logged for it. For a profile from a file both are errors,
/// because `profile init` created a keyring entry for the audit key.
pub(crate) use stellar_agent_core::profile::loader::ProfileOrigin;

/// Initializes the keyring store as strictly as `origin` requires.
///
/// # Errors
///
/// Only a profile from a file reports the failure. For the built-in profile it
/// is logged, and the command continues without a keyring.
pub(crate) fn init_keyring_for_origin<InitKeyring>(
    resolved: &ResolvedProfileName,
    origin: ProfileOrigin,
    init_keyring: InitKeyring,
) -> Result<(), WalletError>
where
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    if let Err(e) = init_keyring() {
        match origin {
            ProfileOrigin::Persisted => return Err(e),
            ProfileOrigin::Synthesized => {
                tracing::warn!(
                    profile = %resolved.name,
                    error = %e,
                    "platform keyring store unavailable for the synthesized zero-config \
                     profile; continuing warn-only — the audit pre-flight below already \
                     tolerates this for a synthesized profile"
                );
            }
        }
    }
    Ok(())
}

/// Loads the profile that `resolved` names, or the built-in testnet profile
/// when no name was given and no file exists.
///
/// The built-in profile has the `Noop` engine. The default engine would require
/// an owner key and a policy file that the operator never created. The returned
/// [`ProfileOrigin`] tells the caller which case applies, and the audit check
/// before a write depends on it.
///
/// # Errors
///
/// A deletion record for the name is refused, and so is an unknown profile
/// directory. A file that exists is subject to [`reconcile`], and any failure
/// to load it is an error.
pub(crate) fn load_profile_or_synthesize_testnet(
    resolved: &ResolvedProfileName,
) -> Result<(Profile, ProfileOrigin), ProfileAccessError> {
    load_profile_or_synthesize_testnet_with(resolved, injected_profile_load)
}

/// [`load_profile_or_synthesize_testnet`] with an injected loader.
///
/// The deletion record is checked before `load` runs. Without this check, an
/// interrupted deletion of `default` would look like a first run.
pub(crate) fn load_profile_or_synthesize_testnet_with<Load>(
    resolved: &ResolvedProfileName,
    load: Load,
) -> Result<(Profile, ProfileOrigin), ProfileAccessError>
where
    Load: FnOnce(&str) -> Result<Profile, profile_loader::ProfileLoadError>,
{
    let name = resolved.name.as_str();
    profile_loader::ensure_no_deletion_record(
        name,
        &stellar_agent_core::profile::schema::default_profile_dir().map_err(|e| {
            ProfileAccessError::Load(profile_loader::ProfileLoadError::NoStateDir(e))
        })?,
    )
    .map_err(ProfileAccessError::Load)?;
    match load(name) {
        // A file of another profile is refused here. It must never count as a
        // missing file, because the fallback below runs without a policy.
        Ok(profile) => reconcile(profile, resolved).map(|p| (p, ProfileOrigin::Persisted)),
        Err(profile_loader::ProfileLoadError::NotFound) if !resolved.source.is_explicit() => {
            let profile = cli_first_run_profile(name);
            key_scope::enforce_key_scope(&profile, name)
                .map_err(ProfileAccessError::KeyScopeConflict)?;
            Ok((profile, ProfileOrigin::Synthesized))
        }
        Err(e) => Err(ProfileAccessError::Load(e)),
    }
}

/// Reads what a stored profile owns, for `profile delete`.
///
/// Environment overlays are left out, because the deletion must follow the
/// file. The result is not reconciled and must not govern a command.
pub(crate) fn read_profile_ownership(
    name: &str,
    dir: &std::path::Path,
) -> Result<
    stellar_agent_core::profile::ownership::OwnershipDocument,
    stellar_agent_core::profile::ownership::OwnershipError,
> {
    use stellar_agent_core::profile::ownership as profile_ownership;
    profile_ownership::read_ownership_document(name, dir)
}

/// The built-in testnet profile of the CLI.
///
/// `profile delete` uses it too, to learn which keyring entries a first run
/// without a profile file uses.
pub(crate) fn cli_first_run_profile(name: &str) -> Profile {
    Profile::builder_testnet_named(
        name,
        "stellar-agent-signer",
        name,
        "stellar-agent-nonce",
        name,
    )
    .policy_engine(PolicyEngineKind::Noop)
    .wallet({
        let mut wallet = stellar_agent_core::profile::schema::WalletConfig::default();
        wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::Warn;
        wallet.unlock_ttl_seconds = stellar_agent_core::wallet::DEFAULT_TTL_SECONDS;
        wallet
    })
    .build()
}

#[cfg(test)]
/// One value per refusal that optional profile reads must preserve.
pub(crate) fn protected_load_errors_for_test() -> Vec<ProfileAccessError> {
    use stellar_agent_core::profile::schema::{
        EndpointUrlError, EndpointUrlRejection, ProviderAttestationError,
        ProviderAttestationRejection,
    };

    vec![
        ProfileAccessError::Load(profile_loader::ProfileLoadError::DeletionPending {
            record: "default.delete.json".to_owned(),
        }),
        ProfileAccessError::KeyScopeConflict(KeyScopeConflict {
            profile: "mainnet".to_owned(),
            kind: "shared_with_sibling",
            detail: "bounded finding".to_owned(),
        }),
        ProfileAccessError::Load(
            profile_loader::ProfileLoadError::InvalidProviderAttestation {
                name: "mainnet".to_owned(),
                source: ProviderAttestationError {
                    field: "providers.oracle",
                    reason: ProviderAttestationRejection::InvalidShape,
                },
            },
        ),
        ProfileAccessError::Load(profile_loader::ProfileLoadError::NonOverlayableField {
            field: "chain_id",
        }),
        ProfileAccessError::Load(profile_loader::ProfileLoadError::OverlayMayOnlyTighten {
            field: "mcp_disabled",
        }),
        ProfileAccessError::Load(
            profile_loader::ProfileLoadError::ProtectedRequiresExplicitProfile {
                name: "mainnet".to_owned(),
                named_by: stellar_agent_core::profile::ProfileNameSource::Env,
            },
        ),
        ProfileAccessError::Load(profile_loader::ProfileLoadError::MainnetRpcUrlRequired {
            name: "mainnet".to_owned(),
        }),
        ProfileAccessError::Load(profile_loader::ProfileLoadError::InvalidEndpointUrl {
            name: "mainnet".to_owned(),
            source: EndpointUrlError {
                field: "rpc_url",
                reason: EndpointUrlRejection::ProtectedRequiresHttps,
            },
        }),
        ProfileAccessError::Load(
            profile_loader::ProfileLoadError::MainnetRequiresProtections {
                name: "mainnet".to_owned(),
            },
        ),
        ProfileAccessError::Load(
            profile_loader::ProfileLoadError::ProtectionsVersionMismatch {
                name: "staging".to_owned(),
                required: 3,
            },
        ),
    ]
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use stellar_agent_core::profile::name::ProfileNameSource;

    use super::*;

    fn mainnet_fixture(name: &str) -> Profile {
        Profile::builder_mainnet_named(name, "https://rpc.example.invalid", "s", "a", "n", "a")
            .with_noop_engine()
            .build()
    }

    #[test]
    fn protected_load_codes_match_typed_and_raw_routes() {
        for error in protected_load_errors_for_test() {
            if let ProfileAccessError::Load(ref load) = error {
                assert_eq!(error.code(), load.to_validation_error().code());
            } else {
                assert_eq!(error.code(), "profile.key_scope_conflict");
            }
            assert_eq!(error.to_wallet_error().code(), error.code());
            let value =
                serde_json::to_value(profile_access_envelope(&error)).expect("valid test fixture");
            assert_eq!(value["error"]["code"], error.code());
        }
    }

    /// The two protection refusals keep `validation.config_invalid` on the raw
    /// route and survive an optional profile read.
    #[test]
    fn protection_load_errors_report_config_invalid() {
        let protection_errors: Vec<_> = protected_load_errors_for_test()
            .into_iter()
            .filter(|error| {
                matches!(
                    error,
                    ProfileAccessError::Load(
                        profile_loader::ProfileLoadError::MainnetRequiresProtections { .. }
                            | profile_loader::ProfileLoadError::ProtectionsVersionMismatch { .. }
                    )
                )
            })
            .collect();
        assert_eq!(protection_errors.len(), 2);
        for error in &protection_errors {
            assert_eq!(error.code(), "validation.config_invalid", "{error:?}");
            assert!(error.requires_refusal(), "{error:?}");
        }
    }

    /// Every protected refusal survives an optional profile read, the two
    /// endpoint refusals among them; an ordinary load failure does not.
    #[test]
    fn protected_load_errors_require_refusal() {
        let protected = protected_load_errors_for_test();
        for (label, present) in [
            (
                "InvalidProviderAttestation",
                protected.iter().any(|error| {
                    matches!(
                        error,
                        ProfileAccessError::Load(
                            profile_loader::ProfileLoadError::InvalidProviderAttestation { .. }
                        )
                    )
                }),
            ),
            (
                "MainnetRpcUrlRequired",
                protected.iter().any(|error| {
                    matches!(
                        error,
                        ProfileAccessError::Load(
                            profile_loader::ProfileLoadError::MainnetRpcUrlRequired { .. }
                        )
                    )
                }),
            ),
            (
                "InvalidEndpointUrl",
                protected.iter().any(|error| {
                    matches!(
                        error,
                        ProfileAccessError::Load(
                            profile_loader::ProfileLoadError::InvalidEndpointUrl { .. }
                        )
                    )
                }),
            ),
        ] {
            assert!(present, "the protected fixture list must carry {label}");
        }
        for error in &protected {
            assert!(
                error.requires_refusal(),
                "{error:?} must survive an optional read"
            );
        }
        let not_found = ProfileAccessError::Load(profile_loader::ProfileLoadError::NotFound);
        assert!(!not_found.requires_refusal());
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_environment_refuses_through_all_load_routes() {
        let home =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("valid test fixture");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let resolved = resolved("mainnet", ProfileNameSource::Env);
        let profile = mainnet_fixture("mainnet");
        profile_loader::save_to_dir("mainnet", &profile, &home.path().join("profiles"))
            .expect("valid test fixture");
        for result in [
            load_profile_reconciled(&resolved),
            reconcile_loaded_profile(Ok(profile.clone()), &resolved),
            load_profile_or_synthesize_testnet_with(&resolved, |_| Ok(profile.clone()))
                .map(|(p, _)| p),
        ] {
            let error = result.expect_err("implicit mainnet selection refuses");
            assert_eq!(error.code(), "profile.protected_requires_explicit_profile");
        }
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_flag_loads_through_all_load_routes() {
        let home =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("valid test fixture");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let resolved = resolved("mainnet", ProfileNameSource::Flag);
        let profile = mainnet_fixture("mainnet");
        profile_loader::save_to_dir("mainnet", &profile, &home.path().join("profiles"))
            .expect("valid test fixture");
        for result in [
            load_profile_reconciled(&resolved),
            reconcile_loaded_profile(Ok(profile.clone()), &resolved),
            load_profile_or_synthesize_testnet_with(&resolved, |_| Ok(profile.clone()))
                .map(|(p, _)| p),
        ] {
            assert!(result.expect("valid test fixture").chain_id.is_mainnet());
        }
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_default_file_refuses_without_flag() {
        let home =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("valid test fixture");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile = mainnet_fixture("default");
        profile_loader::save_to_dir("default", &profile, &home.path().join("profiles"))
            .expect("valid test fixture");
        let error =
            load_profile_or_synthesize_testnet(&resolved("default", ProfileNameSource::Default))
                .expect_err("implicit mainnet selection refuses");
        assert_eq!(error.code(), "profile.protected_requires_explicit_profile");
    }

    fn resolved(name: &str, source: ProfileNameSource) -> ResolvedProfileName {
        ResolvedProfileName {
            name: name.to_owned(),
            source,
        }
    }

    /// A malformed profile TOML file must return `Err`, NOT the permissive
    /// `Noop` synthesis, which is reserved for the file-absent case only.
    #[test]
    #[serial_test::serial]
    fn malformed_profile_toml_returns_err_not_noop_synthesis() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let profiles_dir = home.path().join("profiles");
        std::fs::create_dir_all(&profiles_dir).expect("create profiles dir");
        std::fs::write(
            profiles_dir.join("malformed-hazard.toml"),
            "this is not { valid toml [[[",
        )
        .expect("write malformed profile");

        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());

        let result = load_profile_or_synthesize_testnet(&resolved(
            "malformed-hazard",
            ProfileNameSource::Default,
        ));
        assert!(
            result.is_err(),
            "a malformed profile TOML must return Err, not synthesize Noop"
        );
    }

    /// No name supplied and no `default.toml`: the zero-config quickstart
    /// still synthesizes the in-memory `Noop`-engine profile tagged
    /// [`ProfileOrigin::Synthesized`], the tag the audit pre-flight relies on
    /// to stay fail-open.
    #[test]
    #[serial_test::serial]
    fn unnamed_absent_profile_still_synthesizes_noop_tagged_synthesized() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());

        let (profile, origin) =
            load_profile_or_synthesize_testnet(&resolved("default", ProfileNameSource::Default))
                .expect("an unnamed absent profile must synthesize, not error");
        assert_eq!(
            origin,
            ProfileOrigin::Synthesized,
            "an unnamed absent profile must resolve as Synthesized"
        );
        assert!(
            matches!(profile.policy.engine, PolicyEngineKind::Noop),
            "the synthesized profile must force the Noop engine regardless of \
             Profile::builder_testnet's own default"
        );
    }

    /// A profile the operator NAMED but never authored must refuse. The
    /// synthesized fallback is a testnet, `Noop`-engine configuration, so
    /// substituting it for a named-but-missing profile would answer under a
    /// policy gate the operator never chose.
    #[test]
    #[serial_test::serial]
    fn named_absent_profile_refuses_from_the_flag() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());

        let err = load_profile_or_synthesize_testnet(&resolved(
            "never-authored",
            ProfileNameSource::Flag,
        ))
        .expect_err("a profile named through --profile must not be synthesized");
        let message = err.message();
        assert!(!message.contains("default"));
        assert!(
            message.contains("the requested profile was not found in the wallet configuration"),
            "the refusal must state that the requested profile is absent: {message}"
        );
        assert!(
            !message.contains("never-authored"),
            "the refusal must not repeat the requested name: {message}"
        );
        assert_eq!(err.code(), "profile.load_failed");
    }

    /// The refusal message carries neither the requested name nor any part of
    /// the profile path.
    ///
    /// `pay`, `claim` and `accounts create` render this string straight into
    /// an operator envelope on stdout, and the profile path under the home
    /// directory ends in the requested name.
    #[test]
    #[serial_test::serial]
    fn the_refusal_message_does_not_leak_the_home_directory() {
        let home =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("temporary home");
        let _h = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
            "HOME",
            Some(home.path().as_os_str()),
        );
        let home_dir = home.path().to_string_lossy();
        // The profile directory the loader reports lives under $HOME on every
        // platform this suite runs on, so a leak would surface that prefix.
        let store = home.path().join("stellar-agent-redaction-probe");
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(&store);

        let err = load_profile_or_synthesize_testnet(&resolved(
            "redaction-probe",
            ProfileNameSource::Flag,
        ))
        .expect_err("a named profile with no file must refuse");
        let message = err.message();
        assert!(!message.contains("default"));
        assert!(
            message.contains("the requested profile was not found in the wallet configuration"),
            "the refusal must state that the requested profile is absent: {message}"
        );
        assert!(
            !message.contains(home_dir.as_ref()),
            "the refusal must not carry the operator's home directory: {message}"
        );
        assert!(
            !message.contains("redaction-probe"),
            "the refusal must not repeat the requested name or the store directory: {message}"
        );
        assert!(
            !message.contains(".toml"),
            "the refusal must not carry the profile file path: {message}"
        );
    }

    /// The same refusal when the name came from `STELLAR_AGENT_PROFILE`. The
    /// variable is an explicit input wherever it is set, so a stale value in a
    /// shell rc or a CI job selects a profile as firmly as a typed flag does
    /// and is refused on the same terms.
    #[test]
    #[serial_test::serial]
    fn named_absent_profile_refuses_from_the_environment() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());

        let err =
            load_profile_or_synthesize_testnet(&resolved("never-authored", ProfileNameSource::Env))
                .expect_err("a profile named through the environment must not be synthesized");
        let message = err.message();
        assert!(!message.contains("default"));
        assert!(
            message.contains("the requested profile was not found in the wallet configuration"),
            "the refusal must state that the requested profile is absent: {message}"
        );
        assert!(
            !message.contains("never-authored"),
            "the refusal must not repeat the requested name: {message}"
        );
    }

    /// `--profile default` on a host with no `default.toml` refuses. This is
    /// the case a string comparison against `"default"` gets wrong: the name
    /// is identical to the fallback, and only the provenance distinguishes an
    /// explicitly-named profile from an absent one.
    #[test]
    #[serial_test::serial]
    fn explicitly_named_default_refuses_when_the_file_is_absent() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());

        let err = load_profile_or_synthesize_testnet(&resolved("default", ProfileNameSource::Flag))
            .expect_err("an explicitly-named `default` must not be synthesized");
        let message = err.message();
        assert!(!message.contains("default"));
        assert!(
            message.contains("the requested profile was not found in the wallet configuration"),
            "the refusal must state that the requested profile is absent: {message}"
        );
        assert_eq!(err.code(), "profile.load_failed");
    }

    /// The decision runs in the caller of the injected loader: a closure that
    /// reports `NotFound` for an explicitly-named profile is refused even
    /// though the closure itself performs no check.
    #[test]
    #[serial_test::serial]
    fn the_injected_loader_is_not_where_the_decision_lives() {
        // The synthesized branch lists the profiles directory for its
        // key-scope check; keep that read inside a temporary data root.
        let home =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("valid test fixture");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let not_found = |_: &str| Err(profile_loader::ProfileLoadError::NotFound);

        let err = load_profile_or_synthesize_testnet_with(
            &resolved("seam-named", ProfileNameSource::Flag),
            not_found,
        )
        .expect_err("an explicitly-named profile must refuse through the seam too");
        let message = err.message();
        assert!(!message.contains("default"));
        assert!(
            message.contains("the requested profile was not found in the wallet configuration"),
            "the refusal must state that the requested profile is absent: {message}"
        );
        assert!(
            !message.contains("seam-named"),
            "the refusal must not repeat the requested name: {message}"
        );

        let (_profile, origin) = load_profile_or_synthesize_testnet_with(
            &resolved("default", ProfileNameSource::Default),
            not_found,
        )
        .expect("an unnamed profile must still synthesize through the seam");
        assert_eq!(origin, ProfileOrigin::Synthesized);
    }

    // ── Reconciliation ───────────────────────────────────────────────────────

    /// A profile whose owner-key coordinate names ANOTHER profile is refused
    /// through the synthesis helper, with the mismatch's own wire code.
    ///
    /// The refusal must beat the synthesis fallback: the file exists, so
    /// treating it as absent and substituting the permissive zero-config
    /// profile would answer under a policy gate the operator never chose.
    #[test]
    #[serial_test::serial]
    fn a_mismatched_profile_refuses_through_the_synthesis_helper() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let copied = |_name: &str| {
            Ok(Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_profile_name("default")
                .build())
        };

        let err = load_profile_or_synthesize_testnet_with(
            &resolved("alice", ProfileNameSource::Flag),
            copied,
        )
        .expect_err("a file naming 'default' must not serve as 'alice'");

        assert!(matches!(err, ProfileAccessError::NameMismatch(_)));
        assert_eq!(err.code(), "profile.name_mismatch");
        let message = err.message();
        assert!(
            message.contains("policy_owner_key_id.service names a different profile"),
            "the refusal must name the offending field: {message}"
        );
        assert!(
            !message.contains("alice"),
            "the refusal must not repeat the selected name: {message}"
        );
        assert!(
            !message.contains("stellar-agent-owner-default"),
            "the refusal must not repeat the stored service: {message}"
        );
    }

    /// The same file, requested under an UNNAMED resolution: still refused,
    /// never replaced by the synthesized profile. `Default` provenance governs
    /// the absent-file fallback only; a file that exists and names another
    /// profile is a refusal on every provenance.
    #[test]
    #[serial_test::serial]
    fn a_mismatched_profile_is_not_replaced_by_synthesis_when_unnamed() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let copied = |_name: &str| {
            Ok(Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_profile_name("someone-else")
                .build())
        };

        let err = load_profile_or_synthesize_testnet_with(
            &resolved("default", ProfileNameSource::Default),
            copied,
        )
        .expect_err("a mismatched file must refuse even with no name supplied");
        assert!(matches!(err, ProfileAccessError::NameMismatch(_)));
    }

    /// A self-consistent profile passes: the control that proves the refusal
    /// above is not firing on every load.
    #[test]
    #[serial_test::serial]
    fn a_self_consistent_profile_is_not_refused() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let own = |name: &str| {
            Ok(Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_profile_name(name)
                .build())
        };

        let (profile, origin) = load_profile_or_synthesize_testnet_with(
            &resolved("alice", ProfileNameSource::Flag),
            own,
        )
        .expect("a profile that names itself must load");
        assert_eq!(origin, ProfileOrigin::Persisted);
        assert_eq!(
            profile.policy_owner_key_id.service,
            "stellar-agent-owner-alice"
        );
    }

    /// The synthesized zero-config profile reconciles against the name it was
    /// synthesized for, so the fallback is never refused by its own check.
    #[test]
    #[serial_test::serial]
    fn the_synthesized_profile_reconciles_against_its_own_name() {
        let home =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("valid test fixture");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let not_found = |_: &str| Err(profile_loader::ProfileLoadError::NotFound);

        let (profile, origin) = load_profile_or_synthesize_testnet_with(
            &resolved("default", ProfileNameSource::Default),
            not_found,
        )
        .expect("the zero-config fallback must still fire");
        assert_eq!(origin, ProfileOrigin::Synthesized);
        assert_eq!(
            stellar_agent_core::profile::name::profile_name_mismatch_refusal(&profile, "default"),
            None,
            "the synthesized profile must be self-consistent by construction"
        );
    }

    /// The synthesized profile runs the key-scope check: a sibling file that
    /// names one of its default entries is logged at `warn` on target
    /// `profile.key_scope`, and the testnet profile still loads.
    #[test]
    #[serial_test::serial]
    fn synthesized_profile_warns_when_a_sibling_names_its_default_entry() {
        use stellar_agent_core::profile::schema::KeyringEntryRef;
        use stellar_agent_test_support::CaptureWriter;
        let home =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("valid test fixture");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let own_entry = KeyringEntryRef::default_attestation_key("default");
        let mut sibling = Profile::builder_testnet_named(
            "bob",
            "stellar-agent-signer",
            "bob",
            "stellar-agent-nonce",
            "bob",
        )
        .build();
        sibling.attestation_key_id = own_entry.clone();
        profile_loader::save_to_dir("bob", &sibling, &home.path().join("profiles"))
            .expect("valid test fixture");
        let not_found = |_: &str| Err(profile_loader::ProfileLoadError::NotFound);

        let capture = CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(capture.clone())
            .finish();
        let result = tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            load_profile_or_synthesize_testnet_with(
                &resolved("default", ProfileNameSource::Default),
                not_found,
            )
        });

        let (profile, origin) = result.expect("a testnet finding only warns");
        assert_eq!(origin, ProfileOrigin::Synthesized);
        assert_eq!(profile.attestation_key_id, own_entry);
        let output = capture.captured_str();
        assert!(output.contains("profile.key_scope"), "{output}");
        assert!(
            output.contains(
                "profile 'selected': its entry for attestation_key_id is also named by \
                 profile 'bob' as attestation_key_id"
            ),
            "{output}"
        );
        stellar_agent_test_support::rejected_value::assert_no_marker_in_text(
            &output,
            "profile 'default'",
        );
    }

    /// The reconciliation runs in the CALLER of an injected loader, so a
    /// closure that returns a mismatched profile without checking anything is
    /// still refused.
    #[test]
    #[serial_test::serial]
    fn the_injected_loader_is_not_where_the_reconciliation_lives() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let unchecked = |_name: &str| {
            Ok(Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_profile_name("default")
                .build())
        };

        let err = reconcile_loaded_profile(
            unchecked("ignored"),
            &ResolvedProfileName::from_flag("alice"),
        )
        .expect_err("the caller reconciles what the closure returns");
        assert_eq!(err.code(), "profile.name_mismatch");
    }

    /// A `service` field without the owner-key prefix refuses rather than
    /// resolving to `default`. The MCP approval-store derivation resolves a
    /// prefix-less coordinate to the literal `"default"`; treating it as a
    /// valid name here would let a hand-written profile operate on the default
    /// profile's state under any requested name.
    #[test]
    #[serial_test::serial]
    fn a_service_without_the_prefix_refuses_rather_than_defaulting() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let hand_written = |_name: &str| {
            let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_profile_name("default")
                .build();
            profile.policy_owner_key_id = stellar_agent_core::profile::schema::KeyringEntryRef::new(
                "hand-written",
                "default",
            );
            Ok(profile)
        };

        for requested in ["default", "alice"] {
            let err = load_profile_or_synthesize_testnet_with(
                &resolved(requested, ProfileNameSource::Flag),
                hand_written,
            )
            .expect_err("a prefix-less owner coordinate must refuse");
            assert_eq!(err.code(), "profile.name_mismatch");
            assert!(
                err.message()
                    .contains("does not carry the 'stellar-agent-owner-' prefix"),
                "the refusal must explain the absent prefix"
            );
        }
    }

    /// The CLI renders the refusal under ITS state layout, not the MCP's.
    ///
    /// This binary keys the approval store, audit log, and window state on the
    /// requested name while the signed policy and owner key follow the derived
    /// one; a message claiming all state moves to the derived name would be
    /// untrue here.
    #[test]
    #[serial_test::serial]
    fn the_cli_refusal_states_the_cli_state_layout() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let copied = |_name: &str| {
            Ok(Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_profile_name("default")
                .build())
        };

        let err = load_profile_or_synthesize_testnet_with(
            &resolved("alice", ProfileNameSource::Flag),
            copied,
        )
        .expect_err("mismatch must refuse");
        let message = err.message();
        assert!(
            message.contains("stay keyed on the selected name"),
            "the CLI message must name the state that follows the selected name: {message}"
        );
        assert!(
            !message.contains("read and written under the name that field derives"),
            "the CLI must not ship the MCP's state-layout claim: {message}"
        );
        assert!(
            message.contains("profile init --profile NAME"),
            "the recovery text is shared by both surfaces: {message}"
        );
    }

    /// The named constant and the typed variant's own code are the same string.
    ///
    /// The constant exists so the raw-code verbs do not have to build a
    /// throwaway `ValidationError` to read it; this keeps the two from drifting
    /// apart, which would split the wire code across the two rendering paths.
    #[test]
    fn the_mismatch_code_matches_the_typed_variant() {
        assert_eq!(
            PROFILE_NAME_MISMATCH_CODE,
            ValidationError::ProfileNameMismatch {
                detail: String::new()
            }
            .code()
        );
    }

    /// The mismatch message never renders the stored service.
    ///
    /// `policy_owner_key_id.service` is operator-editable, so a home-directory
    /// path pasted into it must not reach stdout through the refusal, in the
    /// message or in the `Display` rendering.
    #[test]
    #[serial_test::serial]
    fn the_mismatch_message_omits_a_path_in_the_service_field() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let home_dir = std::env::var("HOME").expect("HOME is set in the test environment");
        let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name("alice")
            .build();
        profile.policy_owner_key_id = stellar_agent_core::profile::schema::KeyringEntryRef::new(
            format!("{home_dir}/leaked/owner"),
            "default",
        );

        let err = reconcile_loaded_profile(Ok(profile), &ResolvedProfileName::from_flag("alice"))
            .expect_err("a prefix-less coordinate must refuse");
        let message = err.message();
        assert!(
            message.contains("does not carry the 'stellar-agent-owner-' prefix"),
            "the refusal must name the broken rule: {message}"
        );
        for rendered in [message, err.to_string()] {
            assert!(
                !rendered.contains(&home_dir),
                "the refusal must not carry the operator's home directory: {rendered}"
            );
            assert!(
                !rendered.contains("leaked/owner"),
                "the refusal must not carry the stored service: {rendered}"
            );
        }
    }

    /// The mismatch keeps its own wire code through the typed-envelope path
    /// as well as the raw-code path, so an agent sees one code either way.
    #[test]
    #[serial_test::serial]
    fn the_mismatch_code_is_the_same_on_both_rendering_paths() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let copied = |_name: &str| {
            Ok(Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_profile_name("default")
                .build())
        };
        let err = load_profile_or_synthesize_testnet_with(
            &resolved("alice", ProfileNameSource::Flag),
            copied,
        )
        .expect_err("mismatch must refuse");

        let envelope = profile_access_envelope(&err);
        let rendered = envelope.error.as_ref().expect("error envelope");
        assert_eq!(rendered.code, "profile.name_mismatch");
        assert_eq!(rendered.code, err.code());
    }

    #[test]
    #[serial_test::serial]
    fn protected_testnet_profile_requires_explicit_flag_in_reconcile() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = Profile::builder_testnet_named("staging", "svc", "acct", "n-svc", "n-acct")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .build();

        let err = reconcile_loaded_profile(
            Ok(profile.clone()),
            &resolved("staging", ProfileNameSource::Env),
        )
        .expect_err("env selection must refuse protected testnet profile");
        assert!(matches!(
            err,
            ProfileAccessError::Load(
                profile_loader::ProfileLoadError::ProtectedRequiresExplicitProfile {
                    ref name,
                    named_by: ProfileNameSource::Env,
                }
            ) if name == "staging"
        ));
        assert_eq!(err.code(), "profile.protected_requires_explicit_profile");

        let ok = reconcile_loaded_profile(Ok(profile), &ResolvedProfileName::from_flag("staging"))
            .expect("flag selection must accept protected testnet profile");
        assert!(ok.protection_requirements().is_protected());
    }
}

#[cfg(test)]
mod synthesis_posture_tests {
    #![allow(clippy::expect_used, reason = "test fixture assertions")]
    #[test]
    #[serial_test::serial]
    fn synthesized_profile_uses_warn_posture() {
        use super::*;
        let home =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("valid test fixture");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let resolved = ResolvedProfileName {
            name: "default".into(),
            source: stellar_agent_core::profile::ProfileNameSource::Default,
        };
        let result = load_profile_or_synthesize_testnet_with(&resolved, |_| {
            Err(profile_loader::ProfileLoadError::NotFound)
        });
        let (profile, origin) = result.expect("synthesis");
        assert_eq!(origin, ProfileOrigin::Synthesized);
        assert_eq!(
            profile.wallet.mlock_required,
            stellar_agent_core::wallet::MlockRequired::Warn
        );
        assert_eq!(
            profile.wallet.unlock_ttl_seconds,
            stellar_agent_core::wallet::DEFAULT_TTL_SECONDS
        );
    }
    use stellar_agent_test_support::rejected_value::assert_no_marker;

    #[test]
    fn profile_access_messages_carry_no_source_text() {
        let dir = tempfile::tempdir().expect("temporary profile directory");
        std::fs::write(dir.path().join("position.toml"), "version = 2\nchain_id = \"stellar:testnet\"\n\nrpc_url = \"https://user:CREDMARKER7@rpc.example").expect("profile fixture");
        let err = super::profile_loader::load_from_dir("position", dir.path(), None)
            .expect_err("invalid TOML");
        let err = super::ProfileAccessError::Load(err);
        let message = err.message();
        assert!(!message.contains("CREDMARKER7"));
        assert!(message.contains("the requested profile failed to load"));
        assert!(message.contains("line 4, column"));
        assert!(!format!("{err} {err:?}").contains("CREDMARKER7"));
        if let super::ProfileAccessError::Load(source) = &err {
            assert_no_marker(source, "CREDMARKER7");
        }
    }

    /// An absent profile named by a secret seed is reported, before any
    /// conversion to a wallet error, without the seed or the path that ends
    /// in it.
    #[test]
    fn an_absent_profile_access_error_names_no_profile() {
        let seed = stellar_agent_test_support::rejected_value::seed_marker();
        let dir = tempfile::tempdir().expect("temporary profile directory");
        let err = super::profile_loader::load_from_dir(&seed, dir.path(), None)
            .expect_err("no profile file");
        let err = super::ProfileAccessError::Load(err);
        let rendered = format!("{err} {err:?}");
        assert!(
            !rendered.contains(&seed),
            "the access error repeats the name"
        );
        if let super::ProfileAccessError::Load(source) = &err {
            assert_no_marker(source, &seed);
        }
        let message = err.message();
        assert!(!message.contains(&seed), "the message repeats the name");
        assert!(
            message.contains("the requested profile was not found in the wallet configuration"),
            "{message}"
        );
        let converted = err.to_wallet_error();
        assert_eq!(converted.code(), "validation.profile_not_found");
        assert_no_marker(&converted, &seed);
    }
}

/// Profile fixtures shared by the command test modules.
#[cfg(test)]
pub(crate) mod test_fixtures {
    #![allow(clippy::expect_used, reason = "test fixture setup")]

    use super::{Profile, profile_loader};

    /// Persists a mainnet profile named `guard-mainnet` whose `rpc_url` is
    /// `rpc_url` under a temporary home, and clears `STELLAR_AGENT_PROFILE`.
    ///
    /// The loader refuses a plaintext mainnet endpoint, so a caller that
    /// asserts a later guard passes an `https://` URL; one that asserts no
    /// endpoint contact passes a `ConnectionCounter`'s URL and checks its
    /// count.
    ///
    /// The returned guards keep the home redirect and the cleared variable in
    /// force; the caller holds them for the test's duration under `#[serial]`.
    pub(crate) fn mainnet_guard_fixture(
        rpc_url: &str,
    ) -> (
        stellar_agent_test_support::sandbox::StateSandbox,
        stellar_agent_test_support::StellarAgentHomeGuard,
        stellar_agent_test_support::ProfileEnvVarGuard,
    ) {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().expect("guard home");
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let env = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let profile =
            Profile::builder_mainnet_named("guard-mainnet", rpc_url, "s", "default", "n", "a")
                .audit_log_path(dir.path().join("audit.jsonl"))
                .with_noop_engine()
                .build();
        profile_loader::save_new_to_dir("guard-mainnet", &profile, &dir.path().join("profiles"))
            .expect("persist mainnet fixture");
        (dir, home, env)
    }
}
