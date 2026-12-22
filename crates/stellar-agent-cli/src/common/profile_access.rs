//! The CLI's profile-access choke point.
//!
//! Every production profile load in this crate runs through this module, so
//! the two rules that decide whether a profile may govern a command have
//! exactly one implementation each: when a missing file may be replaced by the
//! synthesised zero-config profile, and whether the loaded file is the profile
//! the operator actually named.
//!
//! `crates/stellar-agent-cli/tests/cli/profile_reconciliation_discipline.rs`
//! enforces the routing as a source scan: outside this module, only
//! `commands/profile/show.rs` may call the loader directly.
//!
//! # A profile that names another profile is refused
//!
//! [`load_profile_reconciled`] loads and then reconciles: a file whose
//! `policy_owner_key_id.service` names a different profile is refused rather
//! than used. Without that check, `--profile alice` on a copy of `default.toml`
//! reads `default`'s signed policy and enrols into `default`'s owner-key
//! coordinate while every message names `alice`.
//!
//! The refusal is rendered under [`CLI_STATE_LAYOUT`], because this binary
//! splits per-profile state across the two names: the signed policy file and
//! the owner-key keyring entry follow the DERIVED name, while the
//! pending-approval store, the audit log, and the policy-window state key on
//! the REQUESTED one. `stellar-agent-mcp` keys all of it on the derived name
//! and renders the same refusal under its own layout.
//!
//! # Synthesis is keyed on PROVENANCE, never on the name
//!
//! [`load_profile_or_synthesize_testnet`] synthesises only when the operator
//! named no profile at all ([`stellar_agent_core::profile::name::ProfileNameSource::Default`]),
//! the case the zero-config quickstart exists for. A name that came from
//! `--profile` or `STELLAR_AGENT_PROFILE` is honoured as given: if its file
//! does not exist the loader's `NotFound` is returned as an error and the
//! command refuses.
//!
//! `--profile default` on a host with no `default.toml` is therefore a named
//! profile and refuses. This is the predicate `stellar-agent-mcp`'s
//! `load_selected_profile` already applies at startup.
//!
//! # The dependency-injection seam
//!
//! `pay`, `claim`, and `accounts create` inject their loader through a
//! `run_with_dependencies` seam so their tests can supply an in-memory profile
//! without touching the profile directory. The injected closure LOADS ONLY:
//! the provenance decision lives in [`load_profile_or_synthesize_testnet_with`],
//! which is production code on both the injected and the real path.
//!
//! The provenance decision, reconciliation and the key-scope check run in the
//! caller of the closure, after the injected or real load returns and before
//! the profile reaches the command.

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

/// Checks the current disk halt and protection state, then the loaded profile's
/// write latch. A changed or missing file cannot weaken loaded protection.
pub(crate) fn ensure_cli_write_admitted(profile: &Profile, name: &str) -> Result<(), WalletError> {
    stellar_agent_core::profile::halt::ensure_not_halted(name)?;
    stellar_agent_core::profile::protections::runtime_write_latch(
        name,
        profile.protection_requirements(),
    )
}

/// Checks write admission first so a halted profile keeps its halt refusal.
pub(crate) fn ensure_cli_write_supported(profile: &Profile, name: &str) -> Result<(), WalletError> {
    ensure_cli_write_admitted(profile, name)?;
    stellar_agent_core::profile::protections::refuse_unsupported_write(
        name,
        profile.protection_requirements(),
    )
}

/// The wire code a name mismatch carries, on every surface and both rendering
/// paths.
///
/// Owned by [`ValidationError::ProfileNameMismatch`]; named here so the
/// `err_raw` verbs can report it without constructing a throwaway error value
/// just to read its code. `the_mismatch_code_matches_the_typed_variant` pins
/// the two together.
const PROFILE_NAME_MISMATCH_CODE: &str = "profile.name_mismatch";

/// The state layout a [`ProfileNameMismatch`] refusal is rendered under on this
/// surface.
///
/// The signed policy file (`commands::policy_engine::build_v1_policy_engine`)
/// and the owner-key keyring entry (`profile enroll-owner-key`) resolve through
/// the name derived from `policy_owner_key_id.service`; the pending-approval
/// store and the policy-window state FILE key on the requested name. A mismatch
/// therefore splits this binary's state across two profiles instead of moving
/// all of it to one, and the refusal says so.
///
/// The audit log is deliberately not claimed either way: `audit_log_path` is a
/// serialized profile field, so a copied file carries the SOURCE profile's path
/// and the rows follow the file rather than the requested name.
const CLI_STATE_LAYOUT: ProfileStateLayout = ProfileStateLayout::PolicyDerivedStateRequested;

/// Why a profile could not be made available to a command.
///
/// Load failures retain their typed cause. Name mismatches retain which rule
/// the stored owner-key coordinate breaks, so each command can render the
/// required recovery without repeating a profile name.
#[derive(Debug)]
pub(crate) enum ProfileAccessError {
    /// The loader refused: the file is absent, malformed, carries an
    /// unsupported schema version, or the name is not a usable path component.
    ///
    /// Carries the loader's own error so call sites keep the per-variant
    /// envelopes they already emit.
    Load(profile_loader::ProfileLoadError),
    /// The file loaded, but its `policy_owner_key_id.service` names a different
    /// profile than the one selected.
    NameMismatch(ProfileNameMismatch),
    /// A mainnet profile's keyring references conflict with their host-local
    /// scope.
    KeyScopeConflict(KeyScopeConflict),
}

impl ProfileAccessError {
    /// The wire code for this failure on the surfaces that render a raw code.
    ///
    /// Refused overlays, implicit protected-profile selections, a mainnet
    /// profile without `rpc_url`, an invalid provider attestation, an
    /// endpoint URL that breaks the endpoint rule, and a `protections` setting
    /// or `version` that does not fit the chain keep their typed codes.
    /// These codes come from [`ProfileLoadError::to_validation_error`], so the
    /// raw and typed routes agree.
    /// Other load failures keep `profile.load_failed`.
    /// A name mismatch reports `profile.name_mismatch`.
    /// A key-scope conflict reports `profile.key_scope_conflict`.
    ///
    /// [`ProfileLoadError::to_validation_error`]: profile_loader::ProfileLoadError::to_validation_error
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Load(e) if self.requires_refusal() => e.to_validation_error().code(),
            Self::Load(_) => "profile.load_failed",
            Self::NameMismatch(_) => PROFILE_NAME_MISMATCH_CODE,
            Self::KeyScopeConflict(conflict) => ValidationError::from(conflict.clone()).code(),
        }
    }

    /// This failure as the typed error the CLI's `Envelope::err` path renders.
    ///
    /// The mapping is the one [`profile_access_envelope`] documents; call sites
    /// that already return a [`WalletError`] use this form so the mismatch
    /// keeps its own wire code through their existing rendering.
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

    /// The operator-facing message, with any absolute path redacted.
    ///
    /// Callers render this string into an envelope on stdout. Neither a
    /// loader refusal nor a name mismatch repeats the requested name or a
    /// value from the profile file; the redaction covers any absolute path a
    /// loader message still holds.
    pub(crate) fn message(&self) -> String {
        let rendered = match self {
            Self::Load(e) => format!("the requested profile failed to load: {e}"),
            Self::NameMismatch(mismatch) => mismatch.message(CLI_STATE_LAYOUT),
            Self::KeyScopeConflict(conflict) => return conflict.detail.clone(),
        };
        redact_path_in_message(&rendered)
    }

    /// Whether an optional profile read must preserve this refusal.
    ///
    /// These refusals reach the caller of an optional read, so a profile whose
    /// selection, overlay, or endpoint configuration is wrong never reads as
    /// absent or neutral. They include a mainnet profile without `rpc_url`,
    /// an endpoint URL that breaks the endpoint rule, an invalid provider
    /// attestation, and a `protections` setting or `version` that does not fit
    /// the chain.
    pub(crate) fn requires_refusal(&self) -> bool {
        matches!(
            self,
            Self::NameMismatch(_)
                | Self::KeyScopeConflict(_)
                | Self::Load(
                    profile_loader::ProfileLoadError::DeletionPending { .. }
                        | profile_loader::ProfileLoadError::NonOverlayableField { .. }
                        | profile_loader::ProfileLoadError::OverlayMayOnlyTighten { .. }
                        | profile_loader::ProfileLoadError::MainnetRequiresExplicitProfile { .. }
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

/// Loads the resolved profile and reconciles it.
///
/// The owner-key coordinate must name the requested profile, and the explicit
/// selection rule applies to protected profiles. The keyring references must
/// stay within the profile's host-local scope. A mainnet conflict refuses, and
/// a testnet conflict warns on target `profile.key_scope`.
///
/// The resolved name retains the input that selected the profile.
///
/// # Errors
///
/// Returns [`ProfileAccessError::Load`] for any loader failure and for a
/// refused protected-profile selection. A `NotFound` stays a load error,
/// because this function never replaces it with a synthesised profile. Returns
/// [`ProfileAccessError::NameMismatch`] when the file names another profile,
/// and [`ProfileAccessError::KeyScopeConflict`] when a mainnet profile names a
/// keyring entry outside its scope (`profile.key_scope_conflict`).
pub(crate) fn load_profile_reconciled(
    resolved: &ResolvedProfileName,
) -> Result<Profile, ProfileAccessError> {
    let profile = profile_loader::load(&resolved.name, None).map_err(ProfileAccessError::Load)?;
    reconcile(profile, resolved)
}

/// The load step the `run_with_dependencies` seams inject in production.
///
/// Performs NO reconciliation: the commands that inject it reconcile in the
/// caller of the closure, through [`reconcile_loaded_profile`] or
/// [`load_profile_or_synthesize_testnet_with`].
///
/// It exists so `profile::loader::load` keeps exactly one call site in this
/// crate and the discipline scan stays a structural rule rather than a
/// per-command allowlist that would have to grow with each new seam.
///
/// # Errors
///
/// The loader's error, unchanged.
pub(crate) fn injected_profile_load(
    name: &str,
) -> Result<Profile, profile_loader::ProfileLoadError> {
    profile_loader::load(name, None)
}

/// Reconciles a profile a caller has already loaded through an injected
/// dependency seam.
///
/// The `run_with_dependencies` commands replace the loader in tests. This
/// function is called in the CALLER of the closure, on its result, so injected
/// and real loads reconcile alike before the profile is returned.
///
/// # Errors
///
/// [`ProfileAccessError::Load`] carries `loaded`'s error unchanged, or a
/// refused protected-profile selection; [`ProfileAccessError::NameMismatch`]
/// when the loaded file names another profile;
/// [`ProfileAccessError::KeyScopeConflict`] when a mainnet profile names a
/// keyring entry outside its scope.
pub(crate) fn reconcile_loaded_profile(
    loaded: Result<Profile, profile_loader::ProfileLoadError>,
    resolved: &ResolvedProfileName,
) -> Result<Profile, ProfileAccessError> {
    reconcile(loaded.map_err(ProfileAccessError::Load)?, resolved)
}

/// Refuses `profile` when its owner-key coordinate names a profile other than
/// `resolved.name`, or when the explicit selection rule refuses a protected
/// profile. It also refuses when the key-scope check finds a mainnet conflict
/// ([`ProfileAccessError::KeyScopeConflict`]). A testnet conflict is logged at
/// `warn` on target `profile.key_scope`, and the profile loads.
///
/// Every LOADED profile in this module funnels through here, so no caller can
/// obtain a profile read from disk that has not been reconciled. The synthesis
/// branch of [`load_profile_or_synthesize_testnet_with`] does not call it, and
/// must not: that profile is built from the requested name by
/// [`Profile::builder_testnet_named`] and is self-consistent by construction.
/// That branch runs the key-scope check on its own, because sibling files can
/// still name the synthesized profile's default entries.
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

/// Renders a [`ProfileAccessError`] as the CLI's error envelope.
///
/// This is the mapping for the TYPED-envelope path, and it is uniform across
/// every command that uses it:
///
/// - an absent file keeps `validation.profile_not_found`;
/// - any other loader failure (malformed TOML, unsupported schema version, an
///   out-of-bounds field, a name that is not a path component) is
///   `validation.config_invalid` with the cause in the message. It is operator
///   input, so it is not `internal.*`, and the cause is carried rather than
///   flattened into "not found";
/// - a name mismatch gets [`PROFILE_NAME_MISMATCH_CODE`], because its recovery
///   is unrelated to either of the above.
///
/// Some verbs render a raw code instead: `pay`, `claim`, `accounts create`,
/// `accounts deploy-c`, `trade`, `vault`, `trustline`, and the four
/// `smart-account deploy-*` commands. They share the Load half only for the
/// refusals [`ProfileAccessError::code`] keeps typed.
/// These are a refused overlay, an implicit protected-profile selection, a
/// mainnet profile without `rpc_url`, an endpoint URL that breaks the endpoint
/// rule, an invalid provider attestation, and a `protections` setting or
/// `version` that does not fit the chain.
/// Every other loader failure
/// collapses to `profile.load_failed` (`trustline` to
/// `trustline.profile_load_failed`). The mismatch code is uniform across both
/// paths.
pub(crate) fn profile_access_envelope(err: &ProfileAccessError) -> Envelope<()> {
    Envelope::err(&err.to_wallet_error())
}

/// Origin of a profile resolved by [`load_profile_or_synthesize_testnet`].
///
/// These origin-aware behaviors key off this distinction, none engine-aware:
/// - Platform keyring store initialisation logs a `tracing::warn!` and
///   continues past a failed attempt for a `ProfileOrigin::Synthesized`
///   profile. A host with no platform keyring store, such as a container
///   without a Secret Service, therefore never blocks the zero-config
///   quickstart's signing. Both `pay` and `claim` call [`init_keyring_for_origin`].
///   Sponsored `accounts create` handles the failure inline.
/// - The smart-account signing opener
///   ([`crate::commands::smart_account::common::open_audit_writer`]) returns a
///   keyring store registration failure for a `ProfileOrigin::Persisted`
///   profile and logs it at `warn` for a `ProfileOrigin::Synthesized` one. The
///   read-only opener logs the failure at `warn` for either origin and
///   continues.
/// - The audit pre-flight (see
///   [`stellar_agent_network::audit_acquisition::for_origin`])
///   stays fail-open (warn-only) for a `ProfileOrigin::Synthesized` profile
///   when the audit chain-root key is unavailable. A changed audit binding
///   refuses on both origins.
/// - The audit binding check, [`ProfileOrigin::binding_check`]: a persisted
///   profile records an absent binding, and a synthesized one only compares.
///
/// A `ProfileOrigin::Persisted` profile fails closed on the first three
/// conditions instead. An operator who authored a profile file, under either
/// policy engine, is expected to have a working platform keyring and to have
/// run `stellar-agent profile rotate-audit-key <name>`.
pub(crate) use stellar_agent_core::profile::loader::ProfileOrigin;

/// A persisted profile needs the platform keyring for audit and owner reads.
/// Zero-config profiles tolerate the same failure here and at audit preflight.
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

/// Loads the resolved profile, falling back to an in-memory `Noop`-engine
/// testnet profile only when no profile was named and no `<name>.toml` file
/// exists.
///
/// `pay`, `claim`, and `accounts create` operate against testnet without
/// requiring an authored profile file (see the "Set up a profile" section of
/// the getting-started guide). The zero-config invariant is bounded by two
/// conditions, both required: the permissive fallback fires ONLY on
/// [`profile_loader::ProfileLoadError::NotFound`] AND only when
/// `resolved.source` is not explicit. It is forced to
/// [`PolicyEngineKind::Noop`] regardless of [`Profile::builder_testnet`]'s own
/// default (`V1`), so an unauthored profile never triggers an
/// owner-key/policy-file requirement the operator never opted into. Once an
/// operator persists a real profile (`V1` or `Noop`), that file's configured
/// engine governs instead.
///
/// Returns the resolved profile alongside its [`ProfileOrigin`], so callers
/// can apply origin-aware policy to the audit pre-flight (see
/// [`stellar_agent_network::audit_acquisition::for_origin`])
/// without re-deriving which branch fired.
///
/// A loaded [`ProfileOrigin::Persisted`] profile is reconciled against the
/// requested name exactly as [`load_profile_reconciled`] reconciles it. A
/// [`ProfileOrigin::Synthesized`] one is not, because
/// [`Profile::builder_testnet_named`] derives its owner coordinate from the
/// same name it is built under and is self-consistent by construction. It
/// runs the key-scope check alone: a sibling file that names one of its
/// default entries is logged at `warn` on target `profile.key_scope`, as the
/// MCP server's synthesized fallback reports it.
///
/// # Errors
///
/// Returns [`ProfileAccessError::Load`] for any profile-load failure other
/// than an unnamed-profile `NotFound`: a malformed TOML file, an unsupported
/// schema version, and a `NotFound` for a profile the operator named through
/// `--profile` or `STELLAR_AGENT_PROFILE`. Returns
/// [`ProfileAccessError::NameMismatch`] for a file whose owner-key coordinate
/// names a different profile, and [`ProfileAccessError::KeyScopeConflict`]
/// for a mainnet profile that names a keyring entry outside its scope.
pub(crate) fn load_profile_or_synthesize_testnet(
    resolved: &ResolvedProfileName,
) -> Result<(Profile, ProfileOrigin), ProfileAccessError> {
    load_profile_or_synthesize_testnet_with(resolved, injected_profile_load)
}

/// [`load_profile_or_synthesize_testnet`] with the load step injected.
///
/// The synthesis decision and the reconciliation both run HERE, after `load`
/// returns, whether `load` is the production loader or a test-supplied
/// closure. See the module docs.
///
/// # Errors
///
/// Identical to [`load_profile_or_synthesize_testnet`].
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
        // A file that exists and names another profile is refused, never
        // treated as absent: the synthesis fallback below answers only for a
        // profile that was neither named nor authored.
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

/// Reads stored ownership for deletion and sibling sharing checks, without overlays.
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

/// The exact CLI first-run configuration, shared with the ownership inventory.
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
            profile_loader::ProfileLoadError::MainnetRequiresExplicitProfile {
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
                reason: EndpointUrlRejection::MainnetRequiresHttps,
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
            assert_eq!(error.code(), "profile.mainnet_requires_explicit_profile");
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
        assert_eq!(error.code(), "profile.mainnet_requires_explicit_profile");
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
            message.contains("profile init --profile <name>"),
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
                profile_loader::ProfileLoadError::MainnetRequiresExplicitProfile {
                    ref name,
                    named_by: ProfileNameSource::Env,
                }
            ) if name == "staging"
        ));
        assert_eq!(err.code(), "profile.mainnet_requires_explicit_profile");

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
