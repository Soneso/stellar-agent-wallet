//! Shared V1 policy-engine builder for value-moving CLI verbs.
//!
//! # What this module does
//!
//! Provides [`load_policy_engine`] for `trustline`, `pay`, `claim`, and
//! sponsored `accounts create`. It retains the concrete V1 engine for floor reads.
//! [`build_v1_policy_engine`] wraps that loader for callers needing only the
//! policy trait, including `vault` and `trade`. Both fail closed.
//! Its V1 branch is [`load_v1_policy_engine`], which `smart-account multicall`
//! calls directly: the bundle gate is inherent to `PolicyEngineV1`, and
//! multicall refuses every other engine kind.
//!
//! Also provides [`evaluate_value_moving_policy`] for shared policy evaluation
//! and refusal-envelope construction. The
//! zero-config profile resolution `pay`/`claim`/`accounts create` use instead
//! of a hard `--profile` requirement lives in
//! [`crate::common::profile_access`].
//!
//! # Fail-closed invariant
//!
//! Every failure path returns `Err(message)`.  The caller MUST refuse the
//! value-moving operation and return exit code 1.  It MUST NOT fall back to a
//! permissive engine: silently dropping to `NoopPolicyEngine` on a load failure
//! would defeat the operator's configured policy on a value-moving path.
//!
//! # Invariants preserved
//!
//! - `PolicyEngineKind::Noop` checks enrollment and verifies the signed engine
//!   selection when an owner exists. An ownerless standard testnet profile stays
//!   permissive; on a protected profile the no-op engine refuses destructive tools.
//! - `PolicyEngineKind::V1` → [`load_v1_policy_engine`]: full owner-key fetch,
//!   G-strkey decode, OS-state-dir resolve, window-state
//!   hydration, and the verified signed-policy load with its pin comparison;
//!   every failure arm returns `Err`.
//! - Unknown engine kinds → `Err` (fail-closed), matching the MCP server.
//! - The `verb` argument appears verbatim in every `Err` message so callers
//!   can attribute the failure to the right operation.
//!
//! # Owner PUBLIC key source (production vs. test)
//!
//! [`load_v1_policy_engine`] resolves the owner **PUBLIC** key through
//! [`owner_pubkey_raw`], which reads it from the OS keyring in production. A
//! test-only file source, gated behind `#[cfg(any(test, feature =
//! "test-helpers"))]` and armed only when `STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE`
//! is set, exists solely so a subprocess testnet-acceptance test can supply the
//! owner public key without touching the OS keyring. There is no file-based
//! owner **seed**/secret-key source anywhere in this codebase.

use std::sync::Arc;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{WalletError, WalletStateError};
use stellar_agent_core::mainnet::decision::{
    EvaluationScope, MainnetDecision, MainnetEvaluationRequest, MainnetRefusal, evaluate_mainnet,
};
use stellar_agent_core::policy::v1::{
    AccountIdentityView, AccountReservesView, CounterpartyCacheView, PolicyEngineV1,
};
use stellar_agent_core::policy::{
    Decision, McpToolRegistration, PolicyEngine, ToolDescriptor, ToolValueKind, policy_now_ms,
};
use stellar_agent_core::wallet::WalletLifecycleError;
// `OWNER_KEY_SERVICE_PREFIX` and the strip that inverts it are owned by
// `stellar-agent-core`, beside `KeyringEntryRef::default_owner_key`, which is
// the only writer of the coordinate. Both binaries import them, so the
// construction and its inverse cannot drift apart.
use stellar_agent_core::mainnet::enablement::EnablementRecord;
use stellar_agent_core::mainnet::verified_policy::{MainnetBody, VerifiedPolicy};
use stellar_agent_core::policy::v1::verified::OwnerKeySource;
use stellar_agent_core::profile::name::{
    OWNER_KEY_SERVICE_PREFIX, ProfileNameSource, derive_profile_name_from_owner_key,
};
use stellar_agent_core::profile::owner_key::{OwnerKeyDecodeError, decode_owner_public_key};
use stellar_agent_core::profile::schema::{PolicyEngineKind, Profile, default_policy_dir};
use stellar_agent_network::policy_engine::{
    BuiltPolicyEngine, PolicyEngineBuildError, ProfileSelection, build_policy_engine,
};
use stellar_agent_network::policy_state::{
    ClassicFloorRequest, FloorSource, read_classic_floor, refuse_uncovered_floor,
};
use stellar_agent_network::{
    CheckedChain, CheckedWriteContext, CounterpartyCacheSnapshot, MainnetWriteContext,
};

use crate::common::mainnet_confirm::{CliAuthorityRefusal, render_authority_refusal};

/// A policy build refusal with its stable business code.
#[derive(Debug)]
pub(super) struct EngineLoadError {
    code: &'static str,
    message: String,
}

impl EngineLoadError {
    pub(super) fn code(&self) -> &'static str {
        self.code
    }
    pub(super) fn code_or(&self, fallback: &'static str) -> &'static str {
        if self.code == "policy.engine_unavailable" {
            fallback
        } else {
            self.code
        }
    }
}

impl From<String> for EngineLoadError {
    fn from(message: String) -> Self {
        Self {
            code: "policy.engine_unavailable",
            message,
        }
    }
}

impl std::fmt::Display for EngineLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Constructs the [`PolicyEngine`] for a value-moving CLI verb from the
/// profile's `policy.engine` kind.
///
/// `verb` is the operation name, such as `"vault"`, `"trade"`, or `"trustline"`.
/// It appears in every error message to attribute the failure.
///
/// `requested_profile_name` is the name the operator selected (`--profile`,
/// `STELLAR_AGENT_PROFILE`, or the fallback), already resolved. It selects the
/// policy-window-state FILE, and nothing else; see [`load_v1_policy_engine`].
///
/// - [`PolicyEngineKind::Noop`] returns the authorized Noop engine.
/// - [`PolicyEngineKind::V1`] → [`load_v1_policy_engine`], shared through `Arc`.
/// - Any failure for `V1` → `Err(human-readable message)`. The caller MUST
///   refuse the value-moving operation (render the error, exit non-zero).
///   It MUST NOT fall back to a permissive engine.
/// - Unknown engine kinds → `Err` (fail-closed), matching the MCP server.
///
/// # Errors
///
/// Returns `Err(human-readable message)` on any V1 build failure or unknown
/// engine kind. The message names the verb, profile, and cause but carries no
/// secret material or account address.
pub(super) fn build_v1_policy_engine(
    verb: &str,
    kind: &PolicyEngineKind,
    profile: &stellar_agent_core::profile::schema::Profile,
    requested_profile_name: &str,
) -> Result<Arc<dyn PolicyEngine>, EngineLoadError> {
    load_policy_engine(verb, kind, profile, requested_profile_name).map(|loaded| loaded.engine)
}

pub(super) struct LoadedPolicyEngine {
    pub(super) engine: Arc<dyn PolicyEngine>,
    pub(super) v1: Option<Arc<PolicyEngineV1>>,
}

/// Classifies build error codes shared across policy-engine loaders,
/// returning `fallback` for all other variants.
fn common_build_error_code(error: &PolicyEngineBuildError, fallback: &'static str) -> &'static str {
    match error {
        PolicyEngineBuildError::OwnerKeyring(error) => error.code(),
        PolicyEngineBuildError::Policy(
            error @ stellar_agent_core::policy::PolicyError::EngineSelectionUnsigned { .. },
        ) => error.wire_code(),
        _ => fallback,
    }
}

pub(super) fn load_policy_engine(
    verb: &str,
    kind: &PolicyEngineKind,
    profile: &stellar_agent_core::profile::schema::Profile,
    requested_profile_name: &str,
) -> Result<LoadedPolicyEngine, EngineLoadError> {
    match kind {
        PolicyEngineKind::Noop => build_policy_engine(
            profile,
            None,
            requested_profile_name,
            None,
            [0; 32],
            OwnerKeySource::Keyring,
        )
        .map(|built| LoadedPolicyEngine {
            engine: built.engine,
            v1: None,
        })
        .map_err(|error| EngineLoadError {
            code: common_build_error_code(&error, "policy.engine_unavailable"),
            message: format!("{error}; {verb} refuses (fail closed)"),
        }),
        PolicyEngineKind::V1 => {
            let v1 = load_v1_policy_engine(verb, profile, requested_profile_name)?;
            let engine: Arc<dyn PolicyEngine> = Arc::clone(&v1) as Arc<dyn PolicyEngine>;
            Ok(LoadedPolicyEngine {
                engine,
                v1: Some(v1),
            })
        }
        _ => Err(
            format!("unsupported policy engine kind {kind:?}; {verb} refuses (fail closed)").into(),
        ),
    }
}

/// Loads the operator-signed V1 policy for `profile` and hydrates its
/// persisted window state.
///
/// Derives the profile name from the owner-key service entry by stripping
/// [`OWNER_KEY_SERVICE_PREFIX`], and fetches the owner public key from the OS
/// keyring. Verifies the signed policy file in the OS state directory, then
/// loads the rolling-window store selected by `requested_profile_name`. The
/// caller selects this loader for a `v1` profile; it does not read
/// `profile.policy.engine`.
///
/// `verb` appears in every error message to attribute the failure.
///
/// # Which name keys the window state
///
/// The rolling-window store is READ from the file for
/// `requested_profile_name`, because that is the name every CLI writer of this
/// store already uses: `record_authorized_window_state` takes the caller's
/// resolved name, `profile reset-window-state` resets that file, and
/// `profile rotate-policy-state-key` re-signs it. Reading under the derived
/// name would hydrate caps from a file no CLI writer ever appends to.
///
/// The MCP server keys the same store on the DERIVED name, on both its read
/// and its write. The two surfaces cannot disagree in practice, because
/// neither one operates on a profile whose derived and requested names differ:
/// both reconcile the selected name against
/// `policy_owner_key_id.service` before any state path is built: the server at
/// startup, this binary at `crate::common::profile_access`. For every profile
/// either surface acts on, the two names are the same string, so which of them
/// keys the store is unobservable. This loader keeps the CLI keying; unifying
/// the keying across both binaries is a separate decision.
///
/// Only the FILE moves. The name attached to each hydrated entry
/// (`load_into`) and the engine's own `StateKey` namespace (`new_with_store`)
/// stay derived and stay EQUAL TO EACH OTHER: the wire format does not persist
/// the name, so the load re-attaches it, and an entry hydrated under a
/// namespace the engine never queries would read as a permanently empty
/// window with every cap silently unbound.
///
/// ## What a copied profile file does to the window
///
/// The store's HMAC and anti-rollback generation keys come from the loaded
/// profile's `policy_window_state_key_id`, and the loader derives that
/// coordinate from the name the file was LOADED BY when the TOML omits the
/// field. Copying `<a>.toml` to `<b>.toml` therefore has two outcomes:
///
/// - The copy carries the field (everything `profile init` writes does): the
///   coordinate still names `a`, so `b` shares `a`'s generation counter while
///   reading a `<b>.window` file that does not exist. That is a rollback by
///   the store's own definition and every value-moving command fails closed
///   with `GenerationMismatch`. No verb recovers such state;
///   create a profile under a new name.
/// - The copy omits the field: the coordinate is derived as `b`'s, so `b`
///   starts a FRESH window with no accumulated history, and `a`'s spend does
///   not carry over. Copying a profile file is not a way to inherit a spend
///   window, and `docs/profiles.md` says so.
///
/// # Errors
///
/// Returns `Err(human-readable message)` when the owner key, the signed
/// policy, or the window store cannot be read or verified. The caller MUST
/// refuse the operation and MUST NOT fall back to a permissive engine. The
/// message names the verb, profile, and cause but carries no secret material
/// or account address.
pub(super) fn load_v1_policy_engine(
    verb: &str,
    profile: &stellar_agent_core::profile::schema::Profile,
    requested_profile_name: &str,
) -> Result<Arc<PolicyEngineV1>, EngineLoadError> {
    let owner = resolve_owner_key(verb, profile)?;

    // The CLI selects no profile for installation verification, so no profile
    // directory is resolved. The owner-key source travels into the verified
    // load. Both builds refuse the test-only source when the verified bytes
    // require protected-policy minimums.
    let built = build_policy_engine(
        profile,
        None,
        requested_profile_name,
        Some(&owner.policy_dir),
        owner.public_key,
        owner.source,
    )
    .map_err(|error| {
        let code = match &error {
            PolicyEngineBuildError::WindowState { source, .. }
                if source.chain_validation_error().is_some()
                    || source.operation_error().is_some() =>
            {
                source.submission_code()
            }
            _ => common_build_error_code(&error, "policy.engine_unavailable"),
        };
        EngineLoadError {
            code,
            message: build_error_message(error, verb, &owner.policy_path),
        }
    })?;
    built
        .verified
        .map(|verified| verified.engine())
        .ok_or_else(|| {
            format!(
                "policy.engine is 'v1' but no verified policy was built; {verb} refuses \
                 (fail closed)"
            )
            .into()
        })
}

/// The owner public key a V1 engine verifies its signed policy under, and
/// where that policy lives.
struct OwnerKeyPrelude {
    /// The owner's 32-byte ed25519 public key.
    public_key: [u8; 32],
    /// Where the key was read from.
    source: OwnerKeySource,
    /// The OS policy state directory.
    policy_dir: std::path::PathBuf,
    /// The signed policy file of the profile's owner-key namespace.
    policy_path: std::path::PathBuf,
    /// The owner-key namespace the policy file and the owner key resolve
    /// through.
    profile_name: String,
}

/// Derives the owner-key namespace of `profile`, reads and decodes the owner
/// public key as a G-strkey, and resolves the policy directory.
///
/// Every V1 loader runs this before it builds its engine, so the testnet and
/// the mainnet loader verify the signed policy under the same key.
///
/// # Errors
///
/// Returns `Err(human-readable message)` naming `verb` when the owner-key
/// service lacks its prefix, the key cannot be read or decoded, or the policy
/// directory is unavailable.
fn resolve_owner_key(
    verb: &str,
    profile: &stellar_agent_core::profile::schema::Profile,
) -> Result<OwnerKeyPrelude, String> {
    // Derive profile name from the service field (strips prefix).
    // `account` is always the literal "default", so we MUST use `service`.
    let service = &profile.policy_owner_key_id.service;
    let profile_name = match derive_profile_name_from_owner_key(profile) {
        Some(n) => n.to_owned(),
        None => {
            return Err(format!(
                "policy.engine is 'v1' but the owner-key service '{service}' does not \
                 start with the expected prefix '{OWNER_KEY_SERVICE_PREFIX}'; \
                 {verb} refuses (fail closed)"
            ));
        }
    };

    let (raw_key, source) = owner_pubkey_raw(&profile_name, verb)?;
    let public_key = match decode_owner_public_key(&raw_key) {
        Ok(key) => key,
        Err(OwnerKeyDecodeError::OlderForm) => {
            return Err(format!(
                "policy.engine is 'v1' but the owner key entry of profile '{profile_name}' is in \
                 the older base64 form, which owner readers refuse; enroll the owner public key \
                 again with `stellar-agent profile enroll-owner-key --profile {profile_name} \
                 --force`; {verb} refuses (fail closed)"
            ));
        }
        Err(_) => {
            return Err(format!(
                "policy.engine is 'v1' but the owner key for profile '{profile_name}' is neither \
                 a G-strkey nor the older form; {verb} refuses (fail closed)"
            ));
        }
    };

    // Resolve the policy directory.
    let policy_dir = match default_policy_dir() {
        Ok(d) => d,
        Err(e) => {
            return Err(format!(
                "policy.engine is 'v1' but the OS policy state directory is \
                 unavailable ({e}); {verb} refuses (fail closed)"
            ));
        }
    };
    let policy_path = policy_dir.join(format!("{profile_name}.toml"));
    Ok(OwnerKeyPrelude {
        public_key,
        source,
        policy_dir,
        policy_path,
        profile_name,
    })
}

/// The human-readable message for an engine build failure, naming `verb`.
fn build_error_message(
    error: PolicyEngineBuildError,
    verb: &str,
    policy_path: &std::path::Path,
) -> String {
    match error {
        PolicyEngineBuildError::Policy(e) => format!(
            "policy.engine is 'v1' but the policy file at {} failed to \
             load/verify ({e}); {verb} refuses (fail closed)",
            policy_path.display()
        ),
        PolicyEngineBuildError::WindowState { source, .. }
            if source.chain_validation_error().is_some() =>
        {
            source.to_string()
        }
        PolicyEngineBuildError::WindowState { store_name, source } => {
            source.with_recovery_notice(format!(
                "policy.engine is 'v1' but the policy-window-state store for profile \
                 '{store_name}' failed to load ({source}); {verb} refuses (fail closed)"
            ))
        }
        PolicyEngineBuildError::UnsupportedEngineKind { kind } => {
            format!("unsupported policy engine kind {kind:?}; {verb} refuses (fail closed)")
        }
        other => format!("policy.engine is 'v1' but {other}; {verb} refuses (fail closed)"),
    }
}

/// The engine, the verified signed policy and the installation's enablement
/// a protected write is evaluated and authorized under.
pub(crate) struct MainnetPolicy {
    /// The verified signed policy, which has a `[protections]` or
    /// `[mainnet]` table.
    pub(crate) verified: VerifiedPolicy,
    /// The verified policy's `[protections]` or `[mainnet]` table.
    pub(super) body: MainnetBody,
    /// The enablement bound to the verified policy and the explicit selection.
    pub(crate) enablement: EnablementRecord,
}

/// Loads the verified V1 policy of the context's stored profile, with the
/// installation's enablement bound to the operator's explicit selection.
///
/// The owner key, the policy directory and the window state are resolved as
/// [`load_v1_policy_engine`] resolves them. The selection makes the builder
/// verify the enablement against the stored profile in `profile_dir`.
///
/// # Errors
///
/// - `profile.mainnet_enablement_invalid` when the enablement does not verify.
/// - `engine_code` with the build failure's message for every other build
///   failure: `policy.engine_unavailable` for pay, claim and accounts create,
///   `trustline.policy_engine_unavailable` for trustline.
/// - `network.mainnet_write_forbidden` naming the next ceremony step when the
///   verified policy has no `[protections]` or `[mainnet]` table or no
///   enablement was built.
pub(crate) fn load_mainnet_policy_engine<C: CheckedChain>(
    verb: &'static str,
    engine_code: &'static str,
    context: &CheckedWriteContext<C>,
    source: ProfileNameSource,
    profile_dir: &std::path::Path,
) -> Result<MainnetPolicy, Envelope<()>> {
    let built = build_mainnet_engine(
        verb,
        engine_code,
        context,
        Some(ProfileSelection {
            name: context.profile_name(),
            source,
            profile_dir,
        }),
    )?;
    mainnet_policy_from(built, verb)
}

/// Rebuilds the engine of `enabled` over the window state as it stands now,
/// for a verb whose reconcile pass ran after [`load_mainnet_policy_engine`]
/// verified the enablement.
///
/// The verb verifies the enablement before its pass and evaluates after it,
/// so the evaluation reads the window state the pass left. The rebuild runs no
/// second enablement verification and keeps `enabled`'s record.
///
/// # Errors
///
/// - The build errors of [`load_mainnet_policy_engine`].
/// - `network.mainnet_write_forbidden` when the signed policy's facts differ
///   from the ones `enabled` verified.
pub(crate) fn reload_mainnet_policy_engine<C: CheckedChain>(
    verb: &'static str,
    engine_code: &'static str,
    context: &CheckedWriteContext<C>,
    enabled: MainnetPolicy,
) -> Result<MainnetPolicy, Envelope<()>> {
    let built = build_mainnet_engine(verb, engine_code, context, None)?;
    match built.verified {
        Some(verified) if verified.fact_digest() == enabled.verified.fact_digest() => {
            Ok(MainnetPolicy {
                verified,
                body: enabled.body,
                enablement: enabled.enablement,
            })
        }
        _ => Err(Envelope::<()>::err_raw(
            MAINNET_WRITE_FORBIDDEN,
            format!(
                "the signed policy changed after {verb} verified the mainnet enablement; run \
                 {verb} again"
            ),
        )),
    }
}

/// Builds the engine of the context's stored profile, verifying the
/// enablement when `selection` is given, and maps a build failure to the
/// verb's envelope.
fn build_mainnet_engine<C: CheckedChain>(
    verb: &'static str,
    engine_code: &'static str,
    context: &CheckedWriteContext<C>,
    selection: Option<ProfileSelection<'_>>,
) -> Result<BuiltPolicyEngine, Envelope<()>> {
    let profile = context.profile();
    let owner = resolve_owner_key(verb, profile)
        .map_err(|msg| Envelope::<()>::err_raw(engine_code, msg))?;
    build_policy_engine(
        profile,
        selection,
        context.profile_name(),
        Some(&owner.policy_dir),
        owner.public_key,
        owner.source,
    )
    .map_err(|error| {
        let code = common_build_error_code(&error, engine_code);
        match error {
            PolicyEngineBuildError::OwnerKeyring(error) => {
                Envelope::<()>::err_raw(code, error.message())
            }
            PolicyEngineBuildError::Policy(
                error @ stellar_agent_core::policy::PolicyError::EngineSelectionUnsigned { .. },
            ) => Envelope::<()>::err_raw(code, error.to_string()),
            PolicyEngineBuildError::WindowState { source, .. }
                if source.chain_validation_error().is_some()
                    || source.operation_error().is_some() =>
            {
                Envelope::<()>::err_raw(source.submission_code(), source.to_string())
            }
            PolicyEngineBuildError::Enablement(e) => {
                Envelope::<()>::err(&stellar_agent_core::error::WalletError::Validation(e))
            }
            other => {
                Envelope::<()>::err_raw(code, build_error_message(other, verb, &owner.policy_path))
            }
        }
    })
}

/// Verifies the enablement of a protected profile for a verb that
/// runs settlement steps outside a value write: `tx status` and
/// `tx receipt clear`.
///
/// The signed policy loads compare-only over an empty window image, so the
/// check writes no pin and hydrates no state. A verb runs settlement steps on
/// `Ok(Some(_))` only, with clients built from `profile`, whose primary and
/// oracle hosts the record binds.
///
/// Returns `Ok(None)` when the profile holds no enablement record: the
/// verified policy has no `[protections]` or `[mainnet]` table, or the owner
/// key or the signed policy does not load and the installation holds no enablement nonce.
///
/// # Errors
///
/// - `policy.engine_unavailable` when the owner key does not load on an
///   installation that holds or cannot read its enablement nonce.
/// - The load's own `policy.*` code, such as
///   `policy.owner_signature_invalid`, when the signed policy does not load on
///   such an installation.
/// - `profile.mainnet_enablement_invalid` when the policy has a `[protections]`
///   or `[mainnet]` table and [`verify_enablement`] refuses.
/// - `internal.unexpected_state` when the profiles directory is unavailable.
///
/// [`verify_enablement`]: stellar_agent_core::mainnet::enablement::verify_enablement
pub(super) fn settlement_enablement(
    verb: &str,
    resolved: &stellar_agent_core::profile::name::ResolvedProfileName,
    profile: &Profile,
    window_path: &std::path::Path,
) -> Result<Option<EnablementRecord>, Envelope<()>> {
    use stellar_agent_core::mainnet::enablement::{
        has_enablement_nonce, read_enablement_nonce, verify_enablement,
    };
    use stellar_agent_core::policy::v1::PolicyStateStore;
    use stellar_agent_core::policy::v1::verified::{PinMode, PolicyLoad, load_verified_policy};
    let loaded = resolve_owner_key(verb, profile)
        .map_err(|message| Envelope::<()>::err_raw("policy.engine_unavailable", message))
        .and_then(|owner| {
            load_verified_policy(
                &PolicyLoad {
                    path: &owner.policy_path,
                    profile,
                    profile_name: &owner.profile_name,
                    owner_pubkey: &owner.public_key,
                    owner_source: owner.source,
                    window_path,
                },
                PolicyStateStore::new(),
                PinMode::CompareOnly,
            )
            .map_err(|error| {
                let code = error.wire_code();
                Envelope::<()>::err_raw(
                    code,
                    build_error_message(
                        PolicyEngineBuildError::Policy(error),
                        verb,
                        &owner.policy_path,
                    ),
                )
            })
        });
    let verified = match loaded {
        Ok(verified) => verified,
        // An installation without an enablement nonce was never enabled, so
        // its load failure leaves it without a record. Every other load
        // failure refuses with its own code.
        Err(_) if matches!(has_enablement_nonce(profile), Ok(false)) => return Ok(None),
        Err(refusal) => return Err(refusal),
    };
    if verified.mainnet().is_none() {
        return Ok(None);
    }
    let profiles_dir = crate::common::mainnet_write::mainnet_profiles_dir()
        .map_err(|error| Envelope::<()>::err(&error))?;
    verify_enablement(
        &verified,
        &resolved.name,
        resolved.source,
        profile,
        &profiles_dir,
        &read_enablement_nonce,
    )
    .map(Some)
    .map_err(|error| Envelope::<()>::err(&WalletError::Validation(error)))
}

/// Requires a built engine to carry a verified policy with a `[protections]` or
/// `[mainnet]` table and an enablement, and returns that table with the policy.
///
/// # Errors
///
/// `network.mainnet_write_forbidden` with the message naming the missing
/// precondition and the ceremony step that supplies it.
fn mainnet_policy_from(
    built: BuiltPolicyEngine,
    verb: &str,
) -> Result<MainnetPolicy, Envelope<()>> {
    let BuiltPolicyEngine {
        engine: _,
        verified,
        enablement,
        policy_path: _,
    } = built;
    let Some((verified, body)) = verified.and_then(|verified| {
        let body = verified.mainnet()?.clone();
        Some((verified, body))
    }) else {
        return Err(Envelope::<()>::err_raw(
            MAINNET_WRITE_FORBIDDEN,
            format!(
                "{verb} on mainnet requires a signed policy with a [mainnet] table; run profile \
                 enable-mainnet, complete the [mainnet] table, then run profile sign-policy"
            ),
        ));
    };
    let Some(enablement) = enablement else {
        return Err(Envelope::<()>::err_raw(
            MAINNET_WRITE_FORBIDDEN,
            format!(
                "{verb} on mainnet requires the profile's mainnet enablement; run profile \
                 enable-mainnet, then profile sign-policy"
            ),
        ));
    };
    Ok(MainnetPolicy {
        verified,
        body,
        enablement,
    })
}

/// The wire code of a refused mainnet write.
const MAINNET_WRITE_FORBIDDEN: &str = "network.mainnet_write_forbidden";

/// Returns `args` with `"total_fee_stroops"` set to `fee` as a JSON number.
///
/// The full-mode argument maps, and those of `pay --build-only` and
/// `claim --build-only`, carry the unsigned envelope's total fee, the value
/// `minimum_reserve` adds to the debit. The decoder of a staged
/// envelope writes the same key with the same type.
#[must_use]
pub(super) fn with_total_fee(
    mut args: serde_json::Map<String, serde_json::Value>,
    fee: u32,
) -> serde_json::Value {
    args.insert("total_fee_stroops".to_owned(), serde_json::Value::from(fee));
    serde_json::Value::Object(args)
}

/// The total fee of an unsigned version 1 transaction envelope, `tx.fee`.
///
/// # Errors
///
/// `protocol.xdr_codec_failed` when `envelope_xdr` is not a version 1
/// transaction envelope.
pub(super) fn envelope_total_fee(
    envelope_xdr: &str,
) -> Result<u32, stellar_agent_core::error::WalletError> {
    use stellar_xdr::{ReadXdr as _, TransactionEnvelope};
    let codec = |detail: String| {
        stellar_agent_core::error::WalletError::Protocol(
            stellar_agent_core::error::ProtocolError::XdrCodecFailed { detail },
        )
    };
    match TransactionEnvelope::from_xdr_base64(
        envelope_xdr,
        stellar_agent_xdr_limits::untrusted_decode_limits(envelope_xdr.len()),
    )
    .map_err(|e| codec(e.to_string()))?
    {
        TransactionEnvelope::Tx(tx) => Ok(tx.tx.fee),
        _ => Err(codec(
            "the built envelope is not a version 1 transaction envelope".to_owned(),
        )),
    }
}

/// The cap a mainnet summary shows: the tighter of the profile's classic fee
/// cap and the signed one, the cap [`check_classic_fee_cap_signed`] enforces.
///
/// [`check_classic_fee_cap_signed`]: stellar_agent_network::fees::check_classic_fee_cap_signed
pub(crate) use stellar_agent_network::fees::effective_classic_fee_cap;

/// A mainnet policy verdict: the decisions a mainnet write proceeds under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MainnetVerdict {
    /// The policy allows the write without a confirmation ceremony.
    Allow,
    /// The policy requires approval; the confirmation lives `ttl_ms`.
    RequireApproval {
        /// The approval lifetime the evaluated rule permits, in milliseconds.
        ttl_ms: u64,
    },
}

impl MainnetVerdict {
    /// The policy decision the submission's audit rows carry.
    ///
    /// The arms are those of the MCP server's dispatch outcome: an allow
    /// records `Allow`, an approval requirement records `RequireApproval`.
    #[must_use]
    pub(crate) fn audit_decision(self) -> stellar_agent_core::audit_log::PolicyDecision {
        match self {
            Self::Allow => stellar_agent_core::audit_log::PolicyDecision::Allow,
            Self::RequireApproval { .. } => {
                stellar_agent_core::audit_log::PolicyDecision::RequireApproval
            }
        }
    }
}

/// What a mainnet policy evaluation decided and sized.
pub(crate) struct MainnetEvaluation {
    /// The decision the write proceeds under.
    pub(crate) verdict: MainnetVerdict,
    /// The provenance-bearing decision; its value effects are the
    /// recorder's legs.
    pub(crate) decision: MainnetDecision,
}

/// Evaluates operator policy for a mainnet write, with the inputs of
/// [`evaluate_value_moving_policy`].
///
/// Allow grants policy authority. An approval requirement runs confirmation
/// under the rule's lifetime. A denial grants no authority.
///
/// The evaluation reads one instant, sampled through [`policy_now_ms`], and
/// covers the [`EvaluationScope::Classic`] scope of a write whose authority
/// binds to its own transaction.
///
/// # Errors
///
/// Typed denial, engine, and clock refusals travel to the CLI boundary.
/// An unknown decision returns an internal authority error.
#[allow(
    clippy::result_large_err,
    reason = "the shared authority refusal preserves typed gate errors"
)]
#[allow(
    clippy::too_many_arguments,
    reason = "the evaluation requires the policy, tool, arguments, and account views"
)]
pub(crate) fn evaluate_mainnet_policy(
    policy: &VerifiedPolicy,
    profile: &Profile,
    tool_name: &'static str,
    value_kind: ToolValueKind,
    chain_id: &str,
    policy_args: &serde_json::Value,
    account_view: Option<&dyn AccountReservesView>,
    identity_view: Option<&dyn AccountIdentityView>,
) -> Result<MainnetEvaluation, CliAuthorityRefusal> {
    use stellar_agent_network::mainnet::authority::MainnetAuthority;
    let tool_descriptor = tool_descriptor(tool_name, value_kind, chain_id);
    let decision = policy_now_ms()
        .map_err(MainnetRefusal::Clock)
        .and_then(|now_ms| {
            evaluate_mainnet(
                policy,
                EvaluationScope::Classic,
                now_ms,
                MainnetEvaluationRequest {
                    chain_id,
                    tool: &tool_descriptor,
                    args: policy_args,
                    profile,
                    value: None,
                    account_view,
                    identity_view,
                    counterparty_cache: None,
                    sep10_sessions: None,
                    sep45_sessions: None,
                },
            )
        })
        .and_then(|decision| refuse_uncovered_floor(policy, decision, account_view))
        .map_err(CliAuthorityRefusal::Refusal)?;
    let verdict = match decision.decision() {
        Decision::Allow => MainnetVerdict::Allow,
        Decision::RequireApproval(_) => MainnetVerdict::RequireApproval {
            ttl_ms: decision.governing_ttl_ms(),
        },
        _ => {
            #[allow(
                clippy::unwrap_used,
                reason = "the factory rejects every decision except Allow and RequireApproval, which are matched above"
            )]
            let error = MainnetAuthority::from_decision(&decision, None).unwrap_err();
            return Err(CliAuthorityRefusal::Internal(error));
        }
    };
    Ok(MainnetEvaluation { verdict, decision })
}

/// The observed source facts of a classic mainnet `tool_name` evaluation:
/// `Some` when the first rule matching the tool carries a balance floor.
/// The read runs before [`evaluate_mainnet_policy`] samples its instant.
///
/// # Errors
///
/// The readiness, account read, and native exposure refusals of
/// [`FloorSource::read`].
pub(super) async fn mainnet_floor_source(
    context: &MainnetWriteContext,
    client: &stellar_agent_network::StellarRpcClient,
    policy: &VerifiedPolicy,
    tool_name: &'static str,
    source: &str,
) -> Result<Option<FloorSource>, WalletError> {
    mainnet_floor_source_requesting(context, client, policy, tool_name, source, &[]).await
}

pub(super) struct FloorRequest<'a> {
    pub(super) client: &'a stellar_agent_network::StellarRpcClient,
    pub(super) profile: &'a Profile,
    pub(super) profile_name: &'a str,
    pub(super) chain_id: &'a str,
    pub(super) tool_name: &'static str,
    pub(super) source: &'a str,
    pub(super) trustline_assets: &'a [stellar_agent_network::Asset],
}

#[cfg(test)]
#[path = "../../../stellar-agent-network/tests/support/classic_floor_cases.rs"]
mod classic_floor_cases;

async fn read_floor_source(
    engine: &PolicyEngineV1,
    request: FloorRequest<'_>,
) -> Result<Option<FloorSource>, WalletError> {
    let tool = tool_descriptor(
        request.tool_name,
        ToolValueKind::MovesValue,
        request.chain_id,
    );
    let store = stellar_agent_network::policy_state::PersistedWindowStore::for_profile(
        request.profile_name,
    );
    read_classic_floor(ClassicFloorRequest {
        client: request.client,
        source: request.source,
        trustline_assets: request.trustline_assets,
        store: &store,
        profile: request.profile,
        engine,
        tools: &[tool],
        deadline: stellar_agent_network::operational::readiness_deadline(),
    })
    .await
    .map_err(WalletError::from)
}

pub(super) fn floor_error_envelope(err: &WalletError, verb: &str) -> Envelope<()> {
    crate::commands::submission_record::policy_denial_envelope(err, verb)
        .unwrap_or_else(|| Envelope::<()>::err(err))
}

pub(super) async fn classic_floor_source(
    engine: Option<&PolicyEngineV1>,
    client: &stellar_agent_network::StellarRpcClient,
    profile: &Profile,
    profile_name: &str,
    chain_id: &str,
    tool_name: &'static str,
    source: &str,
) -> Result<Option<FloorSource>, WalletError> {
    classic_floor_source_requesting(
        engine,
        FloorRequest {
            client,
            profile,
            profile_name,
            chain_id,
            tool_name,
            source,
            trustline_assets: &[],
        },
    )
    .await
}

pub(super) async fn classic_floor_source_requesting(
    engine: Option<&PolicyEngineV1>,
    request: FloorRequest<'_>,
) -> Result<Option<FloorSource>, WalletError> {
    let Some(engine) = engine else {
        return Ok(None);
    };
    read_floor_source(engine, request).await
}

/// [`mainnet_floor_source`] whose account read also requests the trustlines
/// of `trustline_assets`.
///
/// # Errors
///
/// The errors of [`mainnet_floor_source`].
pub(super) async fn mainnet_floor_source_requesting(
    context: &MainnetWriteContext,
    client: &stellar_agent_network::StellarRpcClient,
    policy: &VerifiedPolicy,
    tool_name: &'static str,
    source: &str,
    trustline_assets: &[stellar_agent_network::Asset],
) -> Result<Option<FloorSource>, WalletError> {
    read_floor_source(
        &policy.engine(),
        FloorRequest {
            client,
            profile: context.profile(),
            profile_name: context.profile_name(),
            chain_id: context.chain().caip2_str(),
            tool_name,
            source,
            trustline_assets,
        },
    )
    .await
}

/// The refusal of a policy evaluation whose instant cannot be read.
pub(crate) fn clock_refusal(error: &WalletLifecycleError) -> Envelope<()> {
    Envelope::<()>::err(&WalletError::WalletState(WalletStateError::clock_error(
        error,
    )))
}

/// The one instant an off-mainnet policy evaluation reads.
fn evaluation_instant() -> Result<u64, Envelope<()>> {
    policy_now_ms().map_err(|error| clock_refusal(&error))
}

/// The refusal of a policy decision this build does not know.
fn unexpected_decision() -> Envelope<()> {
    Envelope::<()>::err_raw(
        "policy.unexpected_decision",
        "unexpected policy decision; operation refused (fail-closed)",
    )
}

/// The descriptor of a CLI tool gated or accounted on `chain_id`.
pub(super) fn tool_descriptor(
    tool_name: &'static str,
    value_kind: ToolValueKind,
    chain_id: &str,
) -> ToolDescriptor {
    let reg = McpToolRegistration {
        name: tool_name,
        destructive_hint: true,
        read_only_hint: false,
        chain_id_required: true,
        value_kind,
    };
    let mut tool_descriptor = ToolDescriptor::from_registration(&reg);
    tool_descriptor.chain_id = chain_id.to_owned();
    tool_descriptor
}

/// Resolves the operator's owner **PUBLIC** key, as stored, for
/// `profile_name`, for `PolicyEngineV1`'s owner-signature verification step
/// only.
///
/// This function supplies a PUBLIC key exclusively. It is used solely to
/// verify the operator's ed25519 signature over the policy document; there is
/// no file-based owner **seed**/secret-key source anywhere in this codebase,
/// and there must never be one. Owner seeds are only ever read from the OS
/// keyring (`enroll-owner-key`) or a `--secret-env` variable at signing time
/// (`profile sign-policy`), never from a caller-supplied file path at
/// verification time.
///
/// # Test-only file override
///
/// When the environment variable `STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE` is
/// set, the owner public key is read from the file at that path instead of
/// the OS keyring. This branch is gated behind
/// `#[cfg(any(test, feature = "test-helpers"))]`: production release builds
/// never compile this branch, so `STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE` has no
/// effect in a released binary (closing the env-injection owner-key-swap
/// surface for the policy-signature verification path). Absent the env var (or
/// outside a test/`test-helpers` build), this function reads the owner public
/// key from the OS keyring.
///
/// The caller accepts only a G-strkey and refuses older base64 entries.
/// The source tracks whether the key came from the keyring or the test file.
///
/// # Errors
///
/// Returns `Err(human-readable message)`, naming `verb` and carrying no
/// secret material, when the file (test-only path) or keyring (production
/// path) cannot be read.
fn owner_pubkey_raw(
    profile_name: &str,
    verb: &str,
) -> Result<(zeroize::Zeroizing<String>, OwnerKeySource), String> {
    #[cfg(any(test, feature = "test-helpers"))]
    if let Some(path) = stellar_agent_core::profile::schema::sandboxed_override(
        "STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE",
    ) {
        return std::fs::read_to_string(&path)
            .map(zeroize::Zeroizing::new)
            .map(|raw| {
                (
                    zeroize::Zeroizing::new(raw.trim().to_owned()),
                    OwnerKeySource::TestFile,
                )
            })
            .map_err(|e| {
                format!(
                    "policy.engine is 'v1' but the test-only owner_pubkey file at {} could not \
                     be read ({e}); {verb} refuses (fail closed)",
                    path.display()
                )
            });
    }

    use keyring_core::Entry as KeyringEntry;
    use stellar_agent_network::keyring::{KeyringOperation, classify_keyring_operation_error};

    let entry_ref =
        stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key(profile_name);
    let failure = |e: keyring_core::Error, operation| {
        let classified = classify_keyring_operation_error(&e, operation, &entry_ref.service);
        tracing::debug!(cause = ?classified, profile = %profile_name, "owner key access failed for the v1 policy gate");
        format!(
            "policy.engine is 'v1' but the owner key for profile '{profile_name}' could not \
             be read from the keyring ({classified}); {verb} refuses (fail closed)"
        )
    };
    let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account)
        .map_err(|e| failure(e, KeyringOperation::Construct))?;
    entry
        .get_password()
        .map(|raw| (zeroize::Zeroizing::new(raw), OwnerKeySource::Keyring))
        .map_err(|e| failure(e, KeyringOperation::Read))
}

fn args_object<const N: usize>(
    entries: [(&'static str, serde_json::Value); N],
) -> serde_json::Map<String, serde_json::Value> {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

/// Builds the `stellar_pay` policy args the dispatch gate derives the value
/// descriptor from.
///
/// Single source of truth shared by the `pay` verb call site and its parity
/// tests, byte-identical to the `stellar_pay` MCP twin's dispatch args: the
/// resolved amount as a decimal stroop string, the raw (unreformatted)
/// caller-supplied asset string (`derive_value_class` normalises it), and the
/// destination.
#[must_use]
pub(crate) fn pay_policy_args(
    amount_stroops: i64,
    asset_raw: &str,
    destination: &str,
) -> serde_json::Map<String, serde_json::Value> {
    args_object([
        ("amount_stroops", amount_stroops.to_string().into()),
        ("asset", asset_raw.into()),
        ("destination", destination.into()),
    ])
}

/// Builds the `stellar_create_account` policy args for sponsored `create`.
///
/// `derive_value_class` forces the asset to native for account creation, so
/// only the resolved starting balance (decimal stroop string) and the
/// destination are supplied. Shared by the verb call site and its parity tests.
#[must_use]
pub(crate) fn create_policy_args(
    starting_balance_stroops: i64,
    destination: &str,
) -> serde_json::Map<String, serde_json::Value> {
    args_object([
        (
            "starting_balance_stroops",
            starting_balance_stroops.to_string().into(),
        ),
        ("destination", destination.into()),
        ("memo_kind", "none".into()),
        ("memo", serde_json::Value::Null),
    ])
}

/// Builds the `stellar_claim` policy args.
///
/// `derive_value_class` ignores the args for `stellar_claim` (a claim is always
/// a non-debit `Claim` leg); the balance id is carried for audit parity with
/// the MCP twin. Shared by the verb call site and its parity tests.
#[must_use]
pub(crate) fn claim_policy_args(balance_id: &str) -> serde_json::Map<String, serde_json::Value> {
    args_object([("balance_id", balance_id.into())])
}

/// Builds the `stellar_trustline` / `stellar_trustline_commit` policy args.
///
/// `derive_value_class` reads only the `asset` field for the trustline arm
/// (a `Trustline` leg carries no debit); `from` is carried for audit parity
/// with the MCP `stellar_trustline` twin's dispatch args, which supplies
/// `{chain_id, from, asset}` (`chain_id` is applied separately via
/// [`ToolDescriptor::chain_id`](stellar_agent_core::policy::ToolDescriptor),
/// so it is not duplicated here). Shared by the `trustline` CLI verb call
/// site and its parity tests.
#[must_use]
pub(crate) fn trustline_policy_args(
    from: &str,
    asset: &str,
) -> serde_json::Map<String, serde_json::Value> {
    args_object([("from", from.into()), ("asset", asset.into())])
}

/// Maps a policy-engine evaluation result to value effects or a refusal
/// envelope.
fn evaluation_to_result(
    result: Result<stellar_agent_core::policy::Evaluation, stellar_agent_core::policy::PolicyError>,
    verb: &str,
    include_mcp_approval_hint: bool,
) -> Result<Option<stellar_agent_core::policy::v1::ValueEffects>, Envelope<()>> {
    match result {
        Ok(evaluation) => match evaluation.decision {
            Decision::Allow => Ok(evaluation.value_effects),
            Decision::Deny(reason) => Err(Envelope::<()>::err_raw(
                reason.wire_code(),
                format!("{verb} operation denied by operator policy"),
            )),
            Decision::RequireApproval(_) => {
                let message = if include_mcp_approval_hint {
                    format!(
                        "{verb} operation requires approval; use the MCP server for two-phase approval"
                    )
                } else {
                    format!("{verb} operation requires approval")
                };
                Err(Envelope::<()>::err_raw("policy.approval_required", message))
            }
            _ => Err(unexpected_decision()),
        },
        Err(e) => Err(render_authority_refusal(
            verb,
            CliAuthorityRefusal::Refusal(MainnetRefusal::Engine(e)),
        )),
    }
}

/// Evaluates operator policy for `pay`, `claim`, sponsored `accounts create`,
/// and `trustline` through [`PolicyEngine::evaluate_full`].
///
/// Constructs the [`ToolDescriptor`] from `tool_name`, `value_kind`, and
/// `chain_id`, then evaluates `policy_args` against `profile`.
/// On [`Decision::Allow`], returns `Ok(value_effects)` with the value descriptor
/// derived from `policy_args`. A value-moving allow carries `Some`; a
/// read-only allow or the Noop engine carries `None`. Callers record exactly
/// the legs the gate evaluated. Other outcomes return `Err(envelope)` with a
/// rendered refusal. V1 denials carry the same wire code as the corresponding
/// MCP tool for the same rule.
///
/// Callers render the envelope with their own `print_error` (JSON vs table)
/// and exit `1`.
///
/// All four verbs supply the operating source as `account_view`, matching
/// their MCP twins. A matched balance floor supplies an observed read with
/// retained reservations; otherwise the caller supplies its original account view.
/// Only `pay` supplies `identity`: the destination account with the captured
/// counterparty cache its home domain is checked against.
/// Claim, sponsored creation, and trustline pass `None` for identity.
/// Trustline includes the requested trustline in its source read.
///
/// # Errors
///
/// Returns `Err(envelope)` on `Decision::Deny`, `Decision::RequireApproval`,
/// an unexpected `Decision` variant, or a policy-engine evaluation error,
/// and `wallet.clock_error` when the evaluation instant cannot be read.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors evaluate_full's parameter set (engine, profile, descriptor \
              inputs, both policy views) plus verb/output-format context every \
              caller already threads individually; collapsing into a struct would \
              hide the per-call-site view-population contract this function's \
              rustdoc documents (which view is Some/None per verb)"
)]
pub(super) fn evaluate_value_moving_policy(
    policy_engine: &dyn PolicyEngine,
    profile: &Profile,
    tool_name: &'static str,
    value_kind: ToolValueKind,
    chain_id: &str,
    policy_args: &serde_json::Value,
    verb: &str,
    account_view: Option<&dyn AccountReservesView>,
    identity: Option<(&dyn AccountIdentityView, Option<&CounterpartyCacheSnapshot>)>,
) -> Result<Option<stellar_agent_core::policy::v1::ValueEffects>, Envelope<()>> {
    let tool_descriptor = tool_descriptor(tool_name, value_kind, chain_id);
    let now_ms = evaluation_instant()?;

    evaluation_to_result(
        policy_engine.evaluate_full(
            &tool_descriptor,
            policy_args,
            profile,
            account_view,
            identity.map(|(view, _)| view),
            identity
                .and_then(|(_, cache)| cache)
                .map(|cache| cache as &dyn CounterpartyCacheView),
            None,
            None,
            now_ms,
        ),
        verb,
        true,
    )
}

/// Evaluates operator policy for `trade` and `vault` using a supplied value
/// descriptor, matching the MCP DeFi tools'
/// `WalletServer::dispatch_gate_with_value` mechanism.
///
/// Constructs the same [`ToolDescriptor`] shape as
/// [`evaluate_value_moving_policy`], with `ToolValueKind::MovesValue` and the
/// selected `chain_id`. Evaluates through [`PolicyEngine::evaluate_with_value_full`]
/// using the caller-supplied `value_class`. The CLI derives this descriptor
/// from the same parsed requirements it signs. Returns `Ok(())` on
/// [`Decision::Allow`]; returns `Err(envelope)` for every other outcome,
/// mirroring the `evaluate_value_moving_policy` deny messages verbatim so a
/// V1-engine deny produces the identical wire code the MCP twin returns for
/// the same rule. The approval-required message names only the requirement,
/// because the MCP server has no approval path for `trade` or `vault`.
///
/// Callers render the envelope with their own `print_error` (JSON vs table)
/// and exit `1`.
///
/// # Errors
///
/// Returns `Err(envelope)` on `Decision::Deny`, `Decision::RequireApproval`,
/// an unexpected `Decision` variant, or a policy-engine evaluation error,
/// and `wallet.clock_error` when the evaluation instant cannot be read.
pub(super) fn evaluate_value_moving_policy_with_value(
    policy_engine: &dyn PolicyEngine,
    profile: &Profile,
    tool_name: &'static str,
    chain_id: &str,
    policy_args: &serde_json::Value,
    value_class: stellar_agent_core::policy::v1::ValueClass,
    verb: &str,
) -> Result<(), Envelope<()>> {
    let tool_descriptor = tool_descriptor(tool_name, ToolValueKind::MovesValue, chain_id);

    // Dispatch through the value-surfacing method so no production dispatch path
    // calls the decision-only `evaluate_with_value` view. The caller supplies the
    // value descriptor and retains it for its own audit row (single-decode
    // invariant), so the effects the engine echoes here are not re-read.
    let now_ms = evaluation_instant()?;
    evaluation_to_result(
        policy_engine.evaluate_with_value_full(
            &tool_descriptor,
            policy_args,
            profile,
            value_class,
            None,
            None,
            None,
            None,
            None,
            now_ms,
        ),
        verb,
        false,
    )
    .map(|_| ())
}

/// Evaluates operator policy for a call whose value effect cannot be sized:
/// an envelope [`stellar_agent_core::envelope_decode::decode_pay_envelope`]
/// or [`stellar_agent_core::envelope_decode::decode_claim_envelope`]
/// could not classify into a sized shape (staged `--sign-only` /
/// `--submit-only` XDR the decoder does not recognise).
///
/// Mirrors the MCP `stellar_sep43_sign_transaction` / `stellar_sep43_sign_auth_entry`
/// opaque-signing posture exactly: builds a [`ToolDescriptor`] with
/// `value_kind: ToolValueKind::OpaqueSign` (NOT `MovesValue`, because
/// [`PolicyEngineV1`]'s population guard debug-asserts a `MovesValue`
/// descriptor always carries a resolved [`stellar_agent_core::policy::v1::ValueClass::Value`],
/// so an opaque call must use the `OpaqueSign` tool-kind instead) and
/// evaluates through [`PolicyEngine::evaluate_with_value_full`] with
/// `ValueClass::Opaque(reason)`. Under a matched value rule this denies
/// `policy.deny.unsizable_value_effect` unless the rule sets
/// `allow_opaque_signing = true` (the same code and rule flag, with no new
/// taxonomy).
///
/// Returns `Ok(())` on [`Decision::Allow`]; returns `Err(envelope)` (a
/// fully-rendered refusal envelope) for every other outcome, mirroring
/// [`evaluate_value_moving_policy`]'s refusal-message shapes verbatim.
///
/// # Errors
///
/// Returns `Err(envelope)` on `Decision::Deny`, `Decision::RequireApproval`,
/// an unexpected `Decision` variant, or a policy-engine evaluation error,
/// and `wallet.clock_error` when the evaluation instant cannot be read.
pub(super) fn evaluate_opaque_signing_policy(
    policy_engine: &dyn PolicyEngine,
    profile: &Profile,
    tool_name: &'static str,
    chain_id: &str,
    reason: stellar_agent_core::policy::v1::OpaqueReason,
    verb: &str,
) -> Result<(), Envelope<()>> {
    let tool_descriptor = tool_descriptor(tool_name, ToolValueKind::OpaqueSign, chain_id);

    // No structured args are available because the envelope did not decode
    // into a recognised shape, so there is nothing to carry beyond the opaque
    // classification itself.
    let policy_args = serde_json::json!({});
    let now_ms = evaluation_instant()?;

    evaluation_to_result(
        policy_engine.evaluate_with_value_full(
            &tool_descriptor,
            &policy_args,
            profile,
            stellar_agent_core::policy::v1::ValueClass::Opaque(reason),
            None,
            None,
            None,
            None,
            None,
            now_ms,
        ),
        verb,
        true,
    )
    .map(|_| ())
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
        reason = "test-only fixture construction"
    )]

    use stellar_agent_core::profile::schema::{PolicyEngineKind, Profile};

    use super::*;
    use stellar_agent_network::policy_state::PersistedWindowStore;

    /// Constructs a minimal testnet `Profile` whose `policy_owner_key_id.service`
    /// is set to `service`.
    ///
    /// Uses `Profile::builder_testnet` + `with_profile_name` (the only non-`#[non_exhaustive]`
    /// construction path available outside the defining crate) and then patches
    /// the service field directly on the returned profile, since the builder
    /// always derives the service name from the profile-name parameter via
    /// `KeyringEntryRef::default_owner_key`.
    fn make_profile(engine: PolicyEngineKind, service: &str) -> Profile {
        // Build a minimally valid testnet profile then override the two fields
        // the tests depend on — `policy.engine` and `policy_owner_key_id.service`.
        let mut profile = Profile::builder_testnet(
            "stellar-agent-signer",
            "default",
            "stellar-agent-nonce",
            "default",
        )
        .policy_engine(engine)
        .build();
        // Override the service name directly (the field is `pub` on Profile).
        profile.policy_owner_key_id.service = service.to_owned();
        profile
    }

    /// Records a confirmed value-moving contribution the way the submission
    /// recorder does: the policy engine accounts for the action, and the
    /// resulting entries are persisted to the profile's window-state file.
    ///
    /// The tests below pin that the persisted file is what a FRESH engine
    /// hydrates from, so they drive the same two steps production drives
    /// rather than a shape of their own.
    fn record_confirmed_to_window_file(
        verb: &str,
        profile: &Profile,
        profile_name: &str,
        tool_name: &'static str,
        chain_id: &str,
        effects: &stellar_agent_core::policy::v1::ValueEffects,
    ) {
        let engine = build_v1_policy_engine(verb, &profile.policy.engine, profile, profile_name)
            .expect("policy engine must rebuild for the record step");
        let descriptor = tool_descriptor(tool_name, ToolValueKind::MovesValue, chain_id);
        let entries = engine
            .record_confirmed(&descriptor, profile, &ValueClass::Value(effects.clone()))
            .expect("the engine must account for the action");
        stellar_agent_network::policy_state::PersistedWindowStore::for_profile(profile_name)
            .record_and_persist(profile, &entries)
            .expect("the window-state file must accept the recorded entries");
    }

    // Helper: extract the error string from a Result without requiring T: Debug.
    fn err_msg<T>(result: Result<T, EngineLoadError>) -> String {
        match result {
            Ok(_) => panic!("expected Err, got Ok"),
            Err(msg) => msg.to_string(),
        }
    }

    // ── Noop path ────────────────────────────────────────────────────────────

    /// A Noop profile without an enrolled owner builds its engine for every verb.
    #[test]
    #[serial_test::serial]
    fn noop_engine_succeeds_for_all_verbs() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        for verb in ["lend", "vault", "trade", "bridge", "trustline"] {
            let profile = make_profile(
                PolicyEngineKind::Noop,
                &format!("{OWNER_KEY_SERVICE_PREFIX}default"),
            );
            assert!(
                build_v1_policy_engine(verb, &PolicyEngineKind::Noop, &profile, "default").is_ok(),
                "Noop engine must succeed for verb '{verb}'"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn engine_selection_refuses_unreadable_owner_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let profile = make_profile(PolicyEngineKind::Noop, "stellar-agent-owner-unreadable");
        let entry = &profile.policy_owner_key_id;
        stellar_agent_test_support::keyring_mock::inject_error(
            &entry.service,
            &entry.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("locked"))),
        )
        .unwrap();
        let error = build_v1_policy_engine("pay", &profile.policy.engine, &profile, "unreadable")
            .err()
            .unwrap();
        assert_eq!(error.code(), "auth.keyring_platform_error");
    }

    #[test]
    #[serial_test::serial]
    fn unsigned_engine_selection_refuses_before_payment() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let name = "engine-selection";
        let key = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let public = key.verifying_key().to_bytes();
        put_owner_entry(
            name,
            &stellar_agent_core::profile::owner_key::encode_owner_public_key(&public),
        );
        let body = format!(
            "version = 2\nsequence = 1\nscope = \"profile:{name}\"\n[[rules]]\nmatch = {{tool = \"stellar_pay\", chain = \"*\"}}\ncriteria = [{{kind = \"per_tx_cap\", asset = \"native\", max_stroops = \"1\"}}]\ndecision = \"allow\"\n"
        );
        let digest = stellar_agent_core::policy::v1::signature::digest(
            &stellar_agent_core::policy::v1::canonical::canonical_bytes(&body).unwrap(),
        );
        let signature = stellar_agent_core::policy::v1::signature::sign(&digest, &key);
        let directory = stellar_agent_core::profile::schema::default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(format!("{name}.toml")),
            format!(
                "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(public),
                stellar_agent_core::hex::encode(&signature)
            ),
        )
        .unwrap();
        let mut profile = make_profile(
            PolicyEngineKind::V1,
            &format!("{OWNER_KEY_SERVICE_PREFIX}{name}"),
        );
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, name).unwrap();
        profile.policy.engine = PolicyEngineKind::Noop;
        let error = build_v1_policy_engine("pay", &profile.policy.engine, &profile, name)
            .err()
            .unwrap();
        assert_eq!(error.code(), "policy.engine_selection_unsigned");
        let rendered = error.to_string();
        assert!(rendered.contains("engine selection 'noop'"), "{rendered}");
        assert_eq!(
            rendered.matches("policy.engine_selection_unsigned").count(),
            1,
            "wire code must appear once: {rendered}"
        );
        assert!(
            !stellar_agent_core::profile::schema::default_policy_window_state_path_for(name)
                .exists()
        );
    }

    #[test]
    #[serial_test::serial]
    fn engine_selection_refusal_preserves_typed_code() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let name = "typed-selection";
        let key = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let public = key.verifying_key().to_bytes();
        put_owner_entry(
            name,
            &stellar_agent_core::profile::owner_key::encode_owner_public_key(&public),
        );
        let body = format!(
            "version = 2\nengine = \"noop\"\nsequence = 1\nscope = \"profile:{name}\"\n[[rules]]\nmatch = {{tool = \"stellar_pay\", chain = \"*\"}}\ncriteria = [{{kind = \"per_tx_cap\", asset = \"native\", max_stroops = \"1\"}}]\ndecision = \"allow\"\n"
        );
        let digest = stellar_agent_core::policy::v1::signature::digest(
            &stellar_agent_core::policy::v1::canonical::canonical_bytes(&body).unwrap(),
        );
        let signature = stellar_agent_core::policy::v1::signature::sign(&digest, &key);
        let directory = stellar_agent_core::profile::schema::default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(format!("{name}.toml")),
            format!(
                "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(public),
                stellar_agent_core::hex::encode(&signature)
            ),
        )
        .unwrap();
        let profile = make_profile(
            PolicyEngineKind::V1,
            &format!("{OWNER_KEY_SERVICE_PREFIX}{name}"),
        );
        let error = build_v1_policy_engine("pay", &profile.policy.engine, &profile, name)
            .err()
            .unwrap();
        assert_eq!(error.code(), "policy.engine_selection_unsigned");
        let rendered = error.to_string();
        assert!(rendered.contains("engine selection 'v1'"), "{rendered}");
        assert_eq!(
            rendered.matches("policy.engine_selection_unsigned").count(),
            1,
            "wire code must appear once: {rendered}"
        );
        assert!(
            !stellar_agent_core::profile::schema::default_policy_window_state_path_for(name)
                .exists()
        );
    }

    // ── Fail-closed: service prefix mismatch ─────────────────────────────────

    /// When the service field does not carry `OWNER_KEY_SERVICE_PREFIX`, the
    /// builder returns `Err` and the message names the verb.
    #[test]
    #[serial_test::serial]
    fn v1_wrong_prefix_returns_err_naming_verb() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for verb in ["lend", "vault", "trade", "bridge", "trustline"] {
            let profile = make_profile(PolicyEngineKind::V1, "wrong-prefix-default");
            let result = build_v1_policy_engine(verb, &PolicyEngineKind::V1, &profile, "default");
            assert!(
                result.is_err(),
                "wrong prefix must return Err for verb '{verb}'"
            );
            let msg = err_msg(result);
            assert!(
                msg.contains(verb),
                "error for verb '{verb}' must mention the verb; got: {msg}"
            );
            assert!(
                msg.contains("fail closed"),
                "error must say fail closed; got: {msg}"
            );
        }
    }

    // ── Fail-closed: keyring unavailable ────────────────────────────────────

    /// When the service prefix is correct but the OS keyring has no entry, the
    /// builder returns `Err` containing the verb name and "fail closed".
    ///
    /// `#[serial]`: `build_v1_policy_engine` -> `owner_pubkey_raw` reads the
    /// process-global `STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE` env var when set;
    /// serialising avoids a race against the hazard tests below that set it.
    #[test]
    #[serial_test::serial]
    fn v1_missing_keyring_returns_err_naming_verb() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // Use a random profile name so the test is independent of any real
        // keyring state on the test machine.
        let profile_name = "test-nonexistent-profile-9f2a";
        for verb in ["lend", "vault", "trade", "bridge", "trustline"] {
            let service = format!("{OWNER_KEY_SERVICE_PREFIX}{profile_name}");
            let profile = make_profile(PolicyEngineKind::V1, &service);
            let result =
                build_v1_policy_engine(verb, &PolicyEngineKind::V1, &profile, profile_name);
            assert!(
                result.is_err(),
                "missing keyring entry must return Err for verb '{verb}'"
            );
            let msg = err_msg(result);
            assert!(
                msg.contains(verb),
                "error for verb '{verb}' must mention the verb; got: {msg}"
            );
            assert!(
                msg.contains("fail closed"),
                "error must say fail closed; got: {msg}"
            );
        }
    }

    // ── Fail-closed: unknown engine kind ─────────────────────────────────────

    // Note: `PolicyEngineKind` is `#[non_exhaustive]` so we cannot construct a
    // foreign variant here.  The `_` arm is tested indirectly by the fact that
    // the match compiles with a catch-all that returns Err.

    // ── Error messages carry no secret material ───────────────────────────────

    #[test]
    #[serial_test::serial]
    fn v1_wrong_prefix_error_carries_no_key_material() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = make_profile(PolicyEngineKind::V1, "wrong-prefix-default");
        let msg = err_msg(build_v1_policy_engine(
            "lend",
            &PolicyEngineKind::V1,
            &profile,
            "default",
        ));
        // The error must not echo any strkey-shaped token (56-char base32 run,
        // the shape of S/G secret and account keys).
        let has_strkey_shaped_token = msg.split(|c: char| !c.is_ascii_alphanumeric()).any(|tok| {
            tok.len() == 56
                && tok
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c))
        });
        assert!(
            !has_strkey_shaped_token,
            "error must not contain a strkey-shaped token: {msg}"
        );
        // Message length is bounded — not a huge data dump.
        assert!(
            msg.len() < 512,
            "error message unexpectedly long ({} chars): {msg}",
            msg.len()
        );
    }

    // ── CLI-verb / MCP-twin parity (issue #19) ───────────────────────────────
    //
    // These tests drive `evaluate_value_moving_policy` directly against a
    // `PolicyEngineV1` built from a literal `PolicyDocument` (the same
    // construction convention as
    // `stellar-agent-core/tests/core/policy_descriptor_equivalence.rs`'s
    // `engine_derives_descriptor_and_denies_over_cap_pay`), rather than through
    // `build_v1_policy_engine`'s keyring/file-backed loader. The `policy_args`
    // literals below MUST stay byte-for-byte in sync with the shapes built by
    // `crate::commands::pay::evaluate_pay_policy`,
    // `crate::commands::claim::evaluate_claim_policy`, and
    // `crate::commands::accounts::create::evaluate_create_policy` — that
    // identity is exactly what proves the CLI verb gates like its MCP twin.

    use stellar_agent_core::policy::DenyReason;
    use stellar_agent_core::policy::v1::criteria::per_tx_cap::PerTxCapCriterion;
    use stellar_agent_core::policy::v1::loader::{PolicyDocument, PolicyRule, RuleMatch, ScopeId};

    const PARITY_DEST_G: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

    fn parity_profile() -> stellar_agent_core::profile::schema::Profile {
        // The engine's scope resolution uses the `profile_name` bound at
        // `PolicyEngineV1::new` construction, not any field read off this
        // `Profile` value — any structurally-valid profile works here.
        Profile::builder_testnet(
            "stellar-agent-signer",
            "alice",
            "stellar-agent-nonce",
            "alice",
        )
        .build()
    }

    fn per_tx_cap_engine(tool: &str, max_stroops: i64) -> PolicyEngineV1 {
        let rule = PolicyRule {
            r#match: RuleMatch {
                tool: tool.to_owned(),
                chain: "*".to_owned(),
            },
            criteria: vec![Box::new(PerTxCapCriterion::new(
                "native".to_owned(),
                i128::from(max_stroops),
            ))],
            decision: Decision::Allow,
            allow_opaque_signing: false,
        };
        let doc = PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            rules: vec![rule],
            signature: None,
        };
        PolicyEngineV1::new(doc, "alice".to_owned())
    }

    fn envelope_code<T: std::fmt::Debug>(result: &Result<T, Envelope<()>>) -> &str {
        result
            .as_ref()
            .expect_err("expected a refusal envelope")
            .error
            .as_ref()
            .expect("refusal envelope must carry an error block")
            .code
            .as_str()
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn profile_chain_signed_cap_cli_mcp_parity() {
        use base64::Engine as _;
        use ed25519_dalek::SigningKey;
        use serde_json::{Value, json};
        use stellar_agent_mcp::server::{StellarPayArgs, WalletServer};
        use stellar_agent_test_support::xdr_fixtures::{
            account_entry_xdr_with_seq, account_ledger_key_xdr,
        };
        use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock};
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

        const NAME: &str = "chain-parity";
        const SOURCE: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("isolated home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().expect("mock keyring");
        let rpc = MockServer::start().await;
        let entries: Vec<_> = [SOURCE, PARITY_DEST_G]
            .iter()
            .map(|account| {
                (
                    account_ledger_key_xdr(account),
                    account_entry_xdr_with_seq(account, 500_000_000_000, 0, 42),
                )
            })
            .collect();
        Mock::given(method("POST"))
            .respond_with(move |request: &wiremock::Request| {
                let body: Value = serde_json::from_slice(&request.body).expect("JSON-RPC");
                let result = match body["method"].as_str().expect("method") {
                    "getNetwork" => {
                        stellar_agent_test_support::signed_envelope::get_network_result(
                            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                        )
                    }
                    "getLedgerEntries" => {
                        let keys = body["params"]["keys"].as_array().expect("ledger keys");
                        let found: Vec<_> = entries
                            .iter()
                            .filter(|(key, _)| keys.contains(&json!(key)))
                            .map(|(key, xdr)| {
                                json!({
                                    "key": key, "xdr": xdr, "lastModifiedLedgerSeq": 1000
                                })
                            })
                            .collect();
                        json!({ "entries": found, "latestLedger": 1001 })
                    }
                    "getFeeStats" => {
                        let fees = json!({
                            "max": "100", "min": "100", "mode": "100", "p10": "100", "p20": "100",
                            "p30": "100", "p40": "100", "p50": "100", "p60": "100", "p70": "100",
                            "p80": "100", "p90": "100", "p95": "100", "p99": "100",
                            "transactionCount": "10", "ledgerCount": 5
                        });
                        json!({
                            "inclusionFee": fees, "sorobanInclusionFee": fees, "latestLedger": 1001
                        })
                    }
                    other => crate::test_rpc::operational_result(other)
                        .unwrap_or_else(|| panic!("unexpected RPC method: {other}")),
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": body["id"], "result": result
                }))
            })
            .mount(&rpc)
            .await;
        let mut profile =
            Profile::builder_testnet_named(NAME, "chain-signer", SOURCE, "chain-nonce", NAME)
                .build();
        profile.rpc_url = rpc.uri();
        profile.audit_log_path = home.path().join("audit.jsonl");
        let owner = SigningKey::from_bytes(&[0x74; 32]);
        let owner_address = stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes())
            .to_string()
            .to_string();
        keyring_core::Entry::new(
            &profile.policy_owner_key_id.service,
            &profile.policy_owner_key_id.account,
        )
        .expect("owner key entry")
        .set_password(&owner_address)
        .expect("owner key");
        keyring_core::Entry::new(
            &profile.mcp_nonce_key_alias.service,
            &profile.mcp_nonce_key_alias.account,
        )
        .expect("nonce entry")
        .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9; 32]))
        .expect("nonce key");
        let body = format!(
            r#"version = 1
scope = "profile:{NAME}"
[[rules]]
match = {{ tool = "stellar_pay", chain = "stellar:testnet" }}
criteria = [{{ kind = "per_tx_cap", asset = "native", max_stroops = 100000000 }}]
decision = "allow"
[[rules]]
match = {{ tool = "*", chain = "*" }}
criteria = []
decision = "allow"
"#
        );
        let canonical = stellar_agent_core::policy::v1::canonical::canonical_bytes(&body)
            .expect("canonical policy");
        let digest = stellar_agent_core::policy::v1::signature::digest(&canonical);
        let signature = hex::encode(stellar_agent_core::policy::v1::signature::sign(
            &digest, &owner,
        ));
        let policies = home.path().join("policies");
        std::fs::create_dir_all(&policies).expect("policy directory");
        std::fs::write(
            policies.join(format!("{NAME}.toml")),
            format!("{body}\n[signature]\nowner_id = \"{owner_address}\"\nsig = \"{signature}\"\n"),
        )
        .expect("signed policy");
        let cli = build_v1_policy_engine("pay", &profile.policy.engine, &profile, NAME)
            .expect("CLI signed policy");
        let server = WalletServer::new_with_policy_dir_for_test(profile.clone(), &policies)
            .expect("MCP signed policy");
        for amount in [50_000_000, 150_000_000] {
            let (_, memo) =
                stellar_agent_network::memo::parse_memo_with_fact(None, Some(u64::MAX), None, None)
                    .expect("parsed memo");
            // Both halves read this one map: the comparison pins the core
            // derivation, and each surface's own map has its own test.
            let mut policy_args = Value::Object(pay_policy_args(amount, "native", PARITY_DEST_G));
            memo.insert_policy_fields(&mut policy_args);
            let cli_result = evaluate_value_moving_policy(
                cli.as_ref(),
                &profile,
                "stellar_pay",
                ToolValueKind::MovesValue,
                profile.chain_id.caip2_str(),
                &policy_args,
                "pay",
                None,
                None,
            );
            let args: StellarPayArgs = serde_json::from_value(json!({
                "chain_id": profile.chain_id.caip2_str(),
                "source": SOURCE, "destination": PARITY_DEST_G,
                "amount_in_stroops": amount.to_string(), "asset": "native", "memo_id": u64::MAX
            }))
            .expect("payment arguments");
            let mcp_result = server.call_stellar_pay(args).await.expect("MCP response");
            let mcp: Value =
                serde_json::from_str(&mcp_result.content[0].as_text().expect("text response").text)
                    .expect("JSON response");
            if amount < 100_000_000 {
                assert!(cli_result.is_ok(), "{cli_result:?}");
                assert_eq!(mcp["ok"], true, "{mcp}");
                assert!(mcp["data"]["nonce"].as_str().is_some());
                assert_eq!(
                    cli_result.as_ref().unwrap().as_ref().unwrap().memo(),
                    Some(&memo)
                );
                let decoded = stellar_agent_core::envelope_decode::decode_authoritative_args(
                    mcp["data"]["envelope_xdr"].as_str().unwrap(),
                    "stellar_pay_commit",
                )
                .expect("prepared memo");
                assert_eq!(decoded["memo_id"], "18446744073709551615");
            } else {
                assert_eq!(
                    envelope_code(&cli_result),
                    "policy.deny.per_tx_cap_exceeded"
                );
                assert_eq!(mcp["error"]["code"], envelope_code(&cli_result), "{mcp}");
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn pay_gate_under_cap_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = per_tx_cap_engine("stellar_pay", 1_000_000_000); // 100 XLM cap
        let profile = parity_profile();
        // Mirrors `crate::commands::pay::evaluate_pay_policy`'s policy_args shape.
        let policy_args =
            serde_json::Value::Object(pay_policy_args(500_000_000, "native", PARITY_DEST_G));
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_pay",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "pay",
            None,
            None,
        );
        // The allow path must surface EXACTLY the effects `derive_value_class`
        // sizes for the same (tool, args) — the single-derivation invariant the
        // post-submit audit row relies on (the legs it records are these).
        let stellar_agent_core::policy::v1::ValueClass::Value(expected) =
            stellar_agent_core::policy::v1::value::derive_value_class("stellar_pay", &policy_args)
        else {
            panic!("stellar_pay must derive a value-moving descriptor");
        };
        assert_eq!(
            result.expect("50 XLM under a 100 XLM cap must allow"),
            Some(expected),
            "the gate must return the SAME ValueEffects derive_value_class produces"
        );
    }

    #[test]
    #[serial_test::serial]
    fn pay_gate_over_cap_denies_with_mcp_wire_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = per_tx_cap_engine("stellar_pay", 1_000_000_000); // 100 XLM cap
        let profile = parity_profile();
        let policy_args =
            serde_json::Value::Object(pay_policy_args(1_500_000_000, "native", PARITY_DEST_G));
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_pay",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "pay",
            None,
            None,
        );
        assert_eq!(
            envelope_code(&result),
            "policy.deny.per_tx_cap_exceeded",
            "150 XLM over a 100 XLM cap must deny with the same wire code the MCP \
             `stellar_pay` twin returns for the identical rule"
        );
    }

    #[test]
    #[serial_test::serial]
    fn pay_gate_floor_without_account_read_refuses_with_account_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::v1::criteria::balance_floor::BalanceFloorCriterion;
        let rule = PolicyRule {
            r#match: RuleMatch {
                tool: "stellar_pay".to_owned(),
                chain: "*".to_owned(),
            },
            criteria: vec![Box::new(BalanceFloorCriterion::new(20_000_000))],
            decision: Decision::Allow,
            allow_opaque_signing: false,
        };
        let doc = PolicyDocument {
            version: 2,
            scope: ScopeId::AllProfiles,
            rules: vec![rule],
            signature: None,
        };
        let engine = PolicyEngineV1::new(doc, "alice".to_owned());
        let result = evaluate_value_moving_policy(
            &engine,
            &parity_profile(),
            "stellar_pay",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &serde_json::Value::Object(pay_policy_args(10_000_000, "native", PARITY_DEST_G)),
            "pay",
            None,
            None,
        );
        assert_eq!(
            envelope_code(&result),
            "account.unread",
            "a floor without an account read refuses with its account code, unprefixed"
        );
    }

    #[test]
    #[serial_test::serial]
    fn create_gate_under_cap_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = per_tx_cap_engine("stellar_create_account", 1_000_000_000); // 100 XLM cap
        let profile = parity_profile();
        // Mirrors `crate::commands::accounts::create::evaluate_create_policy`'s
        // policy_args shape.
        let policy_args = serde_json::Value::Object(create_policy_args(500_000_000, PARITY_DEST_G));
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_create_account",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "accounts_create",
            None,
            None,
        );
        // Single-derivation invariant: the allow path returns EXACTLY the effects
        // `derive_value_class` sizes for the same (tool, args) — the create leg
        // the post-submit audit row records.
        let stellar_agent_core::policy::v1::ValueClass::Value(expected) =
            stellar_agent_core::policy::v1::value::derive_value_class(
                "stellar_create_account",
                &policy_args,
            )
        else {
            panic!("stellar_create_account must derive a value-moving descriptor");
        };
        assert_eq!(
            expected.memo(),
            Some(&stellar_agent_core::envelope_decode::ClassicMemo::None)
        );
        assert_eq!(
            result.expect("50 XLM starting balance under a 100 XLM cap must allow"),
            Some(expected),
            "the gate must return the SAME ValueEffects derive_value_class produces"
        );
    }

    #[test]
    #[serial_test::serial]
    fn create_gate_over_cap_denies_with_mcp_wire_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = per_tx_cap_engine("stellar_create_account", 1_000_000_000); // 100 XLM cap
        let profile = parity_profile();
        let policy_args =
            serde_json::Value::Object(create_policy_args(1_500_000_000, PARITY_DEST_G));
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_create_account",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "accounts_create",
            None,
            None,
        );
        assert_eq!(
            envelope_code(&result),
            "policy.deny.per_tx_cap_exceeded",
            "150 XLM starting balance over a 100 XLM cap must deny with the same wire \
             code the MCP `stellar_create_account` twin returns for the identical rule"
        );
    }

    #[test]
    #[serial_test::serial]
    fn claim_gate_per_tx_cap_not_applicable_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // stellar_claim derives a non-debit Claim leg (`derive_value_class`), so
        // a per_tx_cap rule never matches it — parity with the MCP twin, which
        // is equally not-applicable for the same reason.
        let engine = per_tx_cap_engine("stellar_claim", 1_000_000_000);
        let profile = parity_profile();
        // Mirrors `crate::commands::claim::evaluate_claim_policy`'s policy_args
        // shape.
        let policy_args = serde_json::Value::Object(claim_policy_args(&"0".repeat(72)));
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_claim",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "claim",
            None,
            None,
        );
        // Single-derivation invariant: the allow path returns EXACTLY the
        // non-debit Claim leg `derive_value_class` sizes — the leg the
        // post-submit audit row records.
        let stellar_agent_core::policy::v1::ValueClass::Value(expected) =
            stellar_agent_core::policy::v1::value::derive_value_class(
                "stellar_claim",
                &policy_args,
            )
        else {
            panic!("stellar_claim must derive a value-moving descriptor");
        };
        assert_eq!(
            result.expect("a per_tx_cap rule must not apply to a non-debit claim leg"),
            Some(expected),
            "the gate must return the SAME ValueEffects derive_value_class produces"
        );
    }

    #[test]
    #[serial_test::serial]
    fn noop_engine_allow_surfaces_no_gate_sized_effects() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // The no-op engine allows every call but sizes no value, so the gate
        // returns `Ok(None)`; the value-verb handlers then record an audit row
        // with no legs rather than re-deriving them from args.
        let engine = stellar_agent_core::policy::NoopPolicyEngine;
        let profile = parity_profile();
        let policy_args =
            serde_json::Value::Object(pay_policy_args(500_000_000, "native", PARITY_DEST_G));
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_pay",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "pay",
            None,
            None,
        );
        assert_eq!(
            result.expect("the no-op engine allows"),
            None,
            "the no-op engine allows but surfaces no gate-sized effects"
        );
    }

    #[test]
    #[serial_test::serial]
    fn claim_gate_explicit_deny_rule_denies_with_wire_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // Proves the claim verb is genuinely wired to the engine: an explicit
        // deny-decision rule matching `stellar_claim` (no criteria — an
        // unconditional deny) must refuse the CLI call with that rule's wire
        // code, exactly as it would refuse the MCP `stellar_claim` twin.
        let rule = PolicyRule {
            r#match: RuleMatch {
                tool: "stellar_claim".to_owned(),
                chain: "*".to_owned(),
            },
            criteria: vec![],
            decision: Decision::Deny(DenyReason::RateLimitExceeded {
                window: "rolling_1h".to_owned(),
                max_calls: 0,
                calls_in_window: 1,
            }),
            allow_opaque_signing: false,
        };
        let doc = PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            rules: vec![rule],
            signature: None,
        };
        let engine = PolicyEngineV1::new(doc, "alice".to_owned());
        let profile = parity_profile();
        let policy_args = serde_json::Value::Object(claim_policy_args(&"0".repeat(72)));
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_claim",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "claim",
            None,
            None,
        );
        assert_eq!(
            envelope_code(&result),
            "policy.deny.rate_limit_exceeded",
            "an explicit deny rule matching stellar_claim must refuse with its wire code"
        );
    }

    // ── CLI classic-verb account-view parity matrix ─────────────────────────────
    //
    // Pins that each CLI classic verb populates `account_view` / `identity_view`
    // exactly as its MCP twin does: `pay` supplies both (source `account_view`,
    // destination-derived `identity_view`); `claim`, `accounts create`, and
    // `trustline` supply only the source `account_view`.
    // Trustline leaves identity absent because the issuer's domain is self-asserted.
    // Exercises the
    // REAL `MinimumReserveCriterion` / `HomeDomainResolvedCriterion` against a
    // synthesised `AccountView`, not a mock engine — proving the injected view
    // actually feeds the criterion, not just that a non-`None` value was passed.

    use stellar_agent_core::policy::v1::criteria::{
        HomeDomainResolvedCriterion, MinimumReserveCriterion,
    };
    use stellar_agent_network::policy_view::AccountViewAdapter;
    use stellar_agent_network::{AccountView, AssetView, BalanceView, ThresholdsView};

    /// A structurally-valid `AccountView` with the given native balance and
    /// subentry count; `home_domain` is set when `domain` is `Some`.
    fn parity_account_view(
        balance_stroops: i64,
        subentry_count: u32,
        domain: Option<&str>,
    ) -> AccountView {
        let balance = stellar_agent_core::stroops_to_human(balance_stroops);
        AccountView::new(
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
            100,
            subentry_count,
            vec![BalanceView::new(
                AssetView::native(),
                balance,
                None,
                "0.0000000".to_owned(),
                "0.0000000".to_owned(),
            )],
            ThresholdsView::new(1, 0, 0, 0),
            vec![],
            domain.map(str::to_owned),
            None,
        )
    }

    fn minimum_reserve_engine(tool: &str, margin_stroops: i64) -> PolicyEngineV1 {
        let rule = PolicyRule {
            r#match: RuleMatch {
                tool: tool.to_owned(),
                chain: "*".to_owned(),
            },
            criteria: vec![Box::new(MinimumReserveCriterion::new(margin_stroops))],
            decision: Decision::Allow,
            allow_opaque_signing: false,
        };
        let doc = PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            rules: vec![rule],
            signature: None,
        };
        PolicyEngineV1::new(doc, "alice".to_owned())
    }

    fn home_domain_engine(tool: &str) -> PolicyEngineV1 {
        let rule = PolicyRule {
            r#match: RuleMatch {
                tool: tool.to_owned(),
                chain: "*".to_owned(),
            },
            criteria: vec![Box::new(HomeDomainResolvedCriterion::new())],
            decision: Decision::Allow,
            allow_opaque_signing: false,
        };
        let doc = PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            rules: vec![rule],
            signature: None,
        };
        PolicyEngineV1::new(doc, "alice".to_owned())
    }

    /// `pay`: a `minimum_reserve` rule the source account satisfies allows —
    /// pins that the gate receives a populated `account_view` (without one,
    /// the criterion returns `CriterionEvaluationFailed` and every call with
    /// the criterion configured denies).
    #[test]
    #[serial_test::serial]
    fn pay_gate_minimum_reserve_satisfied_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = minimum_reserve_engine("stellar_pay", 0);
        let profile = parity_profile();
        let policy_args = with_total_fee(pay_policy_args(500_000_000, "native", PARITY_DEST_G), 0);
        // 100 XLM native balance, 0 subentries: reserve floor is
        // (2+0)*5_000_000 = 10_000_000 stroops — comfortably satisfied.
        let source_view = parity_account_view(1_000_000_000, 0, None);
        let source_adapter = AccountViewAdapter::new(&source_view);
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_pay",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "pay",
            Some(&source_adapter),
            None,
        );
        assert!(
            result.is_ok(),
            "a satisfied minimum_reserve rule must allow with account_view supplied; \
             got {result:?}"
        );
    }

    /// `pay`: a `minimum_reserve` rule the source account does NOT satisfy
    /// denies with the criterion's own wire code — proving the view actually
    /// feeds the criterion, not merely that a non-`None` value was passed.
    #[test]
    #[serial_test::serial]
    fn pay_gate_minimum_reserve_violated_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = minimum_reserve_engine("stellar_pay", 0);
        let profile = parity_profile();
        let policy_args = with_total_fee(pay_policy_args(500_000_000, "native", PARITY_DEST_G), 0);
        // Zero balance, 0 subentries: reserve floor 10_000_000 stroops is not met.
        let source_view = parity_account_view(0, 0, None);
        let source_adapter = AccountViewAdapter::new(&source_view);
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_pay",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "pay",
            Some(&source_adapter),
            None,
        );
        assert_eq!(
            envelope_code(&result),
            "policy.deny.minimum_reserve_breached",
            "an unsatisfied minimum_reserve rule must deny with the criterion's own wire \
             code when account_view is supplied"
        );
    }

    /// `pay`: a `home_domain_resolved` rule reads the destination-derived
    /// `identity_view` — the second view `pay`'s MCP twin supplies that
    /// `claim` / `accounts create` do not.
    ///
    /// Without a captured cache the refusal names the missing cache and the
    /// domain read from the destination account.
    #[test]
    #[serial_test::serial]
    fn pay_gate_home_domain_resolved_reads_identity_view() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = home_domain_engine("stellar_pay");
        let profile = parity_profile();
        let policy_args =
            serde_json::Value::Object(pay_policy_args(500_000_000, "native", PARITY_DEST_G));
        let source_view = parity_account_view(1_000_000_000, 0, None);
        let dest_view = parity_account_view(1_000_000_000, 0, Some("circle.com"));
        let source_adapter = AccountViewAdapter::new(&source_view);
        let dest_adapter = AccountViewAdapter::new(&dest_view);
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_pay",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "pay",
            Some(&source_adapter),
            Some((&dest_adapter, None)),
        );
        let err =
            result.expect_err("home_domain_resolved must fail closed without a captured cache");
        let message = err
            .error
            .as_ref()
            .expect("refusal envelope must carry an error block")
            .message
            .as_str();
        assert!(
            message.contains("counterparty_cache was not populated"),
            "the resolved identity_view must shift the failure to the \
             counterparty_cache gap, not an identity_view gap; got: {message}"
        );
        assert!(
            message.contains("circle.com"),
            "the failure message must embed the home_domain read FROM identity_view, \
             proving it was consulted; got: {message}"
        );
    }

    /// `claim`: a `minimum_reserve` rule the source account does NOT satisfy
    /// denies — `claim` supplies `account_view` (no `identity_view`; claim has
    /// no destination concept), mirroring its MCP twin.
    #[test]
    #[serial_test::serial]
    fn claim_gate_minimum_reserve_violated_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = minimum_reserve_engine("stellar_claim", 0);
        let profile = parity_profile();
        let policy_args = with_total_fee(claim_policy_args(&"0".repeat(72)), 0);
        let source_view = parity_account_view(0, 0, None);
        let source_adapter = AccountViewAdapter::new(&source_view);
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_claim",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "claim",
            Some(&source_adapter),
            None,
        );
        assert_eq!(
            envelope_code(&result),
            "policy.deny.minimum_reserve_breached",
            "claim must deny on an unsatisfied minimum_reserve rule when account_view is \
             supplied"
        );
    }

    /// `accounts create` (sponsored): a `minimum_reserve` rule the sponsor
    /// account does NOT satisfy denies — `accounts create` supplies
    /// `account_view` for the SPONSOR (no `identity_view`; the new account
    /// does not yet exist), mirroring its MCP twin.
    #[test]
    #[serial_test::serial]
    fn create_gate_minimum_reserve_violated_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = minimum_reserve_engine("stellar_create_account", 0);
        let profile = parity_profile();
        let policy_args = with_total_fee(create_policy_args(500_000_000, PARITY_DEST_G), 0);
        let sponsor_view = parity_account_view(0, 0, None);
        let sponsor_adapter = AccountViewAdapter::new(&sponsor_view);
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_create_account",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "accounts_create",
            Some(&sponsor_adapter),
            None,
        );
        assert_eq!(
            envelope_code(&result),
            "policy.deny.minimum_reserve_breached",
            "accounts create must deny on an unsatisfied minimum_reserve rule when \
             account_view is supplied"
        );
    }

    /// `trustline`: a `minimum_reserve` rule the source account satisfies
    /// allows — `trustline` supplies `account_view` (the source), matching
    /// its MCP twin.
    #[test]
    #[serial_test::serial]
    fn trustline_gate_minimum_reserve_satisfied_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = minimum_reserve_engine("stellar_trustline", 0);
        let profile = parity_profile();
        let policy_args = with_total_fee(trustline_policy_args(PARITY_DEST_G, "native"), 0);
        let source_view = parity_account_view(1_000_000_000, 0, None);
        let source_adapter = AccountViewAdapter::new(&source_view);
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_trustline",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "trustline",
            Some(&source_adapter),
            None,
        );
        assert!(
            result.is_ok(),
            "a satisfied minimum_reserve rule must allow with account_view supplied; \
             got {result:?}"
        );
    }

    /// `trustline`: a `minimum_reserve` rule the source account does NOT
    /// satisfy denies with the criterion's own wire code — proving the view
    /// actually feeds the criterion.
    #[test]
    #[serial_test::serial]
    fn trustline_gate_minimum_reserve_violated_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = minimum_reserve_engine("stellar_trustline", 0);
        let profile = parity_profile();
        let policy_args = with_total_fee(trustline_policy_args(PARITY_DEST_G, "native"), 0);
        let source_view = parity_account_view(0, 0, None);
        let source_adapter = AccountViewAdapter::new(&source_view);
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_trustline",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "trustline",
            Some(&source_adapter),
            None,
        );
        assert_eq!(
            envelope_code(&result),
            "policy.deny.minimum_reserve_breached",
            "trustline must deny on an unsatisfied minimum_reserve rule when \
             account_view is supplied"
        );
    }

    /// `trustline`: identity-class criteria fail closed — the verb supplies
    /// `identity_view: None` by design (the asset issuer's on-chain
    /// `home_domain` is self-asserted; feeding it to allowlist matching would
    /// let an issuer alias an allowlisted domain), so a `home_domain_resolved`
    /// rule configured on this verb denies with the identity_view gap.
    #[test]
    #[serial_test::serial]
    fn trustline_gate_identity_class_criterion_fails_closed_without_identity_view() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = home_domain_engine("stellar_trustline");
        let profile = parity_profile();
        let policy_args = serde_json::Value::Object(trustline_policy_args(PARITY_DEST_G, "native"));
        let source_view = parity_account_view(1_000_000_000, 0, None);
        let source_adapter = AccountViewAdapter::new(&source_view);
        let result = evaluate_value_moving_policy(
            &engine,
            &profile,
            "stellar_trustline",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &policy_args,
            "trustline",
            Some(&source_adapter),
            None,
        );
        let err = result
            .expect_err("an identity-class criterion on trustline must fail closed, not allow");
        let message = err
            .error
            .as_ref()
            .expect("refusal envelope must carry an error block")
            .message
            .as_str();
        assert!(
            message.contains("identity_view was not populated"),
            "the deny must name the identity_view gap; got: {message}"
        );
    }

    // ── evaluate_value_moving_policy_with_value: single-shot DeFi verb parity ──
    //
    // These tests evaluate a synthetic `stellar_dex_trade` rule with an
    // explicit `ValueClass`. The `trade` and `vault` CLI verbs share this
    // `evaluate_with_value_full` path with their MCP twins.

    use stellar_agent_core::policy::v1::{ActionKind, ValueClass, ValueLeg};

    fn dex_trade_leg(amount: i128) -> ValueClass {
        ValueClass::single(ValueLeg {
            kind: ActionKind::DexTrade,
            amount: Some(amount),
            asset: Some("native".to_owned()),
            destination: Some(PARITY_DEST_G.to_owned()),
        })
    }

    #[test]
    #[serial_test::serial]
    fn with_value_gate_under_cap_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = per_tx_cap_engine("stellar_dex_trade", 1_000_000_000); // 100 XLM cap
        let profile = parity_profile();
        let policy_args = serde_json::json!({ "from_address": PARITY_DEST_G });
        let result = evaluate_value_moving_policy_with_value(
            &engine,
            &profile,
            "stellar_dex_trade",
            "stellar:testnet",
            &policy_args,
            dex_trade_leg(500_000_000),
            "trade",
        );
        assert!(result.is_ok(), "50 XLM under a 100 XLM cap must allow");
    }

    #[test]
    #[serial_test::serial]
    fn with_value_gate_over_cap_denies_with_mcp_wire_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = per_tx_cap_engine("stellar_dex_trade", 1_000_000_000); // 100 XLM cap
        let profile = parity_profile();
        let policy_args = serde_json::json!({ "from_address": PARITY_DEST_G });
        let result = evaluate_value_moving_policy_with_value(
            &engine,
            &profile,
            "stellar_dex_trade",
            "stellar:testnet",
            &policy_args,
            dex_trade_leg(1_500_000_000),
            "trade",
        );
        assert_eq!(
            envelope_code(&result),
            "policy.deny.per_tx_cap_exceeded",
            "150 XLM over a 100 XLM cap must deny with the same wire code the MCP \
             `stellar_dex_trade` twin returns for the identical rule"
        );
    }

    // ── Testnet approval refusals ────────────────────────────────────────────

    /// The code and message of a refusal envelope.
    fn refusal<T: std::fmt::Debug>(result: &Result<T, Envelope<()>>) -> (&str, &str) {
        let error = result
            .as_ref()
            .expect_err("expected a refusal envelope")
            .error
            .as_ref()
            .expect("refusal envelope must carry an error block");
        (error.code.as_str(), error.message.as_str())
    }

    /// One rule for `tool` on every chain with `criteria` and `decision`.
    fn rule_engine(
        tool: &str,
        criteria: Vec<Box<dyn stellar_agent_core::policy::v1::criteria::Criterion>>,
        decision: Decision,
    ) -> PolicyEngineV1 {
        let rule = PolicyRule {
            r#match: RuleMatch {
                tool: tool.to_owned(),
                chain: "*".to_owned(),
            },
            criteria,
            decision,
            allow_opaque_signing: false,
        };
        let doc = PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            rules: vec![rule],
            signature: None,
        };
        PolicyEngineV1::new(doc, "alice".to_owned())
    }

    /// An `approval_above` rule over 10 XLM of native for `tool`.
    fn approval_above_engine(tool: &str) -> PolicyEngineV1 {
        use stellar_agent_core::policy::v1::criteria::approval_above::ApprovalAboveCriterion;
        rule_engine(
            tool,
            vec![Box::new(ApprovalAboveCriterion::new(
                "native".to_owned(),
                100_000_000,
            ))],
            Decision::Allow,
        )
    }

    /// Testnet `pay` and `accounts create` gates allow at the `approval_above`
    /// threshold and refuse above it with `policy.approval_required`. The
    /// message points to the MCP server, which approves both verbs.
    #[test]
    #[serial_test::serial]
    fn testnet_approval_above_refuses_pay_and_create_above_the_threshold() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = parity_profile();
        for (tool, verb) in [
            ("stellar_pay", "pay"),
            ("stellar_create_account", "accounts create"),
        ] {
            let args = |amount| {
                serde_json::Value::Object(if tool == "stellar_pay" {
                    pay_policy_args(amount, "native", PARITY_DEST_G)
                } else {
                    create_policy_args(amount, PARITY_DEST_G)
                })
            };
            let engine = approval_above_engine(tool);
            let evaluate = |amount| {
                evaluate_value_moving_policy(
                    &engine,
                    &profile,
                    tool,
                    ToolValueKind::MovesValue,
                    "stellar:testnet",
                    &args(amount),
                    verb,
                    None,
                    None,
                )
            };
            assert!(
                evaluate(100_000_000).is_ok(),
                "{tool}: the threshold amount allows"
            );
            assert_eq!(
                refusal(&evaluate(100_000_001)),
                (
                    "policy.approval_required",
                    format!(
                        "{verb} operation requires approval; use the MCP server for two-phase \
                         approval"
                    )
                    .as_str()
                ),
                "{tool}: one stroop above the threshold requires approval"
            );
        }
    }

    /// Testnet `claim` and `trustline` gates refuse a require-approval rule
    /// with `policy.approval_required`, pointing to the MCP server.
    #[test]
    #[serial_test::serial]
    fn testnet_require_approval_refuses_claim_and_trustline() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = parity_profile();
        for (tool, verb, args) in [
            (
                "stellar_claim",
                "claim",
                serde_json::Value::Object(claim_policy_args(&"0".repeat(72))),
            ),
            (
                "stellar_trustline",
                "trustline",
                serde_json::Value::Object(trustline_policy_args(PARITY_DEST_G, "native")),
            ),
        ] {
            let engine = rule_engine(
                tool,
                Vec::new(),
                Decision::RequireApproval(stellar_agent_core::policy::ApprovalRequest::new(
                    "testnet".to_owned(),
                    300,
                )),
            );
            let result = evaluate_value_moving_policy(
                &engine,
                &profile,
                tool,
                ToolValueKind::MovesValue,
                "stellar:testnet",
                &args,
                verb,
                None,
                None,
            );
            assert_eq!(
                refusal(&result),
                (
                    "policy.approval_required",
                    format!(
                        "{verb} operation requires approval; use the MCP server for two-phase \
                         approval"
                    )
                    .as_str()
                ),
                "{tool}"
            );
        }
    }

    /// Testnet `trade` and `vault` gates refuse an `approval_above` excess
    /// with `policy.approval_required` and a message that names only the
    /// requirement: the MCP server has no approval path for either verb.
    #[test]
    #[serial_test::serial]
    fn testnet_trade_and_vault_approval_names_only_the_requirement() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = parity_profile();
        for (tool, verb) in [
            ("stellar_dex_trade", "trade"),
            ("stellar_defindex_vault_deposit", "vault_deposit"),
            ("stellar_defindex_vault_withdraw", "vault_withdraw"),
        ] {
            let engine = approval_above_engine(tool);
            let result = evaluate_value_moving_policy_with_value(
                &engine,
                &profile,
                tool,
                "stellar:testnet",
                &serde_json::json!({ "from_address": PARITY_DEST_G }),
                dex_trade_leg(150_000_000),
                verb,
            );
            assert_eq!(
                refusal(&result),
                (
                    "policy.approval_required",
                    format!("{verb} operation requires approval").as_str()
                ),
                "{tool}"
            );
        }
    }

    // ── trustline_policy_args: field-shape parity with the MCP twin ──────────

    #[test]
    fn trustline_policy_args_carries_from_and_asset_only() {
        let value = trustline_policy_args(PARITY_DEST_G, "USDC");
        assert_eq!(value["from"], PARITY_DEST_G);
        assert_eq!(value["asset"], "USDC");
        assert!(
            value.get("chain_id").is_none(),
            "chain_id is applied via ToolDescriptor::chain_id, not duplicated in policy_args"
        );
    }

    // ── Decision-1 hazard: fail-closed on corruption ─────────────────────────
    //
    // A policy file with a forged/corrupted signature must refuse (`Err`)
    // rather than silently falling through to an allow-everything engine.
    // (The synthesis rule itself — permissive `Noop` only for an unnamed,
    // absent profile — is pinned in `crate::common::profile_access`.) These
    // tests use the `STELLAR_AGENT_HOME` env-var override
    // (`stellar-agent-core`'s `default_profile_dir` / `default_policy_dir`,
    // active here via that crate's `test-helpers` dev-dependency feature) to
    // isolate `default_profile_dir` / `default_policy_dir` in a tempdir, and
    // the `STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE` override on
    // `owner_pubkey_raw` (active here via this crate's own `#[cfg(test)]`) to
    // supply the owner public key without touching the OS keyring.

    /// RAII guard for an arbitrary env var, mirroring
    /// `crate::commands::profile::sign_policy`'s test-only `EnvGuard`.
    struct TestEnvVarGuard {
        var: &'static str,
    }
    impl TestEnvVarGuard {
        fn set(var: &'static str, value: &std::ffi::OsStr) -> Self {
            #[allow(
                unsafe_code,
                reason = "test-only env mutation; serialised by #[serial]"
            )]
            // SAFETY: serialised by the caller's `#[serial]`; restored on Drop.
            unsafe {
                std::env::set_var(var, value);
            }
            Self { var }
        }
    }
    impl Drop for TestEnvVarGuard {
        fn drop(&mut self) {
            #[allow(unsafe_code, reason = "test-only env cleanup")]
            // SAFETY: same as `set`; serialised by the caller's `#[serial]`.
            unsafe {
                std::env::remove_var(self.var);
            }
        }
    }

    /// Writes a minimal, valid v2 profile TOML for `name` with
    /// `policy.engine = "v1"` into `<home>/profiles/<name>.toml`.
    fn write_v1_profile_toml(home: &std::path::Path, name: &str) {
        write_v1_profile_toml_owned_by(home, name, name);
    }

    /// [`write_v1_profile_toml`] with the owner coordinate pointed at a
    /// DIFFERENT profile, so `build_v1_policy_engine`'s derived name and the
    /// requested name diverge — the #114 condition.
    fn write_v1_profile_toml_owned_by(home: &std::path::Path, name: &str, owner_profile: &str) {
        let dir = home.join("profiles");
        std::fs::create_dir_all(&dir).expect("create profiles dir");
        let toml = format!(
            "version = 2\n\
             chain_id = \"stellar:testnet\"\n\n\
             [mcp_signer_default]\n\
             service = \"stellar-agent-signer\"\n\
             account = \"default\"\n\n\
             [mcp_nonce_key_alias]\n\
             service = \"stellar-agent-nonce\"\n\
             account = \"default\"\n\n\
             [audit_log_hash_chain_key_id]\n\
             service = \"stellar-agent-audit-{name}\"\n\
             account = \"default\"\n\n\
             [policy_owner_key_id]\n\
             service = \"{OWNER_KEY_SERVICE_PREFIX}{owner_profile}\"\n\
             account = \"default\"\n\n\
             [attestation_key_id]\n\
             service = \"stellar-agent-attestation-{name}\"\n\
             account = \"default\"\n\n\
             [counterparty_cache_key_id]\n\
             service = \"stellar-agent-counterparty-{name}\"\n\
             account = \"default\"\n\n\
             [policy]\n\
             engine = \"v1\"\n"
        );
        std::fs::write(dir.join(format!("{name}.toml")), toml).expect("write profile toml");
    }

    fn owner_entry(name: &str) -> Option<String> {
        let coordinate =
            stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key(name);
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .get_password()
            .ok()
    }

    fn put_owner_entry(name: &str, value: &str) {
        let coordinate =
            stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key(name);
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(value)
            .unwrap();
    }

    #[test]
    #[serial_test::serial]
    fn owner_pubkey_override_outside_a_sandbox_is_ignored() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let temporary = tempfile::tempdir().unwrap();
        let file = temporary.path().join("owner.txt");
        std::fs::write(&file, "file-owner").unwrap();
        put_owner_entry("isolated-owner", "keyring-owner");
        let _env = TestEnvVarGuard::set("STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE", file.as_os_str());
        let (raw, source) = owner_pubkey_raw("isolated-owner", "pay").unwrap();
        assert_eq!(source, OwnerKeySource::Keyring);
        assert_eq!(raw.as_str(), "keyring-owner");
    }

    /// An older-form entry refuses the build and stays byte-identical.
    #[test]
    #[serial_test::serial]
    fn the_engine_builder_refuses_an_older_form_keyring_entry() {
        use base64::Engine as _;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let name = "engine-rewrite";
        write_v1_profile_toml(home.path(), name);
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let owner = [0x61_u8; 32];
        put_owner_entry(
            name,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(owner),
        );
        let profile = stellar_agent_core::profile::loader::load(name, None).unwrap();
        let error = build_v1_policy_engine("pay", &profile.policy.engine, &profile, name)
            .err()
            .unwrap();
        assert!(error.to_string().contains("older base64 form"), "{error}");
        assert!(
            error.to_string().contains(
                "stellar-agent profile enroll-owner-key --profile engine-rewrite --force"
            ),
            "{error}"
        );
        assert!(
            owner_entry(name)
                == Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(owner)),
            "the older-form entry stays byte-identical"
        );
    }

    /// The test-only owner file source is read and never rewritten, and the
    /// keyring entry is left as it is.
    #[test]
    #[serial_test::serial]
    fn the_engine_builder_refuses_an_older_form_test_owner_file() {
        use base64::Engine as _;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let name = "engine-file";
        write_v1_profile_toml(home.path(), name);
        let older_form = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x62_u8; 32]);
        let pubkey_file = home.path().join("owner_pubkey.txt");
        std::fs::write(&pubkey_file, &older_form).unwrap();
        put_owner_entry(name, &older_form);
        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _pubkey_guard = TestEnvVarGuard::set(
            "STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE",
            pubkey_file.as_os_str(),
        );
        let profile = stellar_agent_core::profile::loader::load(name, None).unwrap();
        let error = build_v1_policy_engine("pay", &profile.policy.engine, &profile, name)
            .err()
            .unwrap();
        assert!(error.to_string().contains("older base64 form"), "{error}");
        assert!(
            error
                .to_string()
                .contains("enroll-owner-key --profile engine-file --force"),
            "{error}"
        );
        assert!(
            std::fs::read_to_string(&pubkey_file).unwrap() == older_form,
            "the test file is never rewritten"
        );
        assert!(
            owner_entry(name) == Some(older_form),
            "the keyring entry is left"
        );
    }

    /// A v1 profile whose policy file carries a signature that does not
    /// verify under the enrolled owner key (forged/corrupted) must refuse via
    /// `Err` from `build_v1_policy_engine` — the engine must not silently
    /// disable enforcement on a corrupted root-of-trust document.
    #[test]
    #[serial_test::serial]
    fn build_v1_policy_engine_forged_signature_fails_closed() {
        use ed25519_dalek::SigningKey;
        use rand_core::OsRng;

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let name = "forged-hazard";
        write_v1_profile_toml(home.path(), name);

        // The enrolled (correct) owner keypair — its PUBLIC key is what
        // `build_v1_policy_engine` verifies against via the gated
        // owner_pubkey file source below.
        let owner_sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let owner_pk = owner_sk.verifying_key().to_bytes();

        // A DIFFERENT keypair, used only to forge a signature that must NOT
        // verify under `owner_pk`.
        let attacker_sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });

        let policy_body = format!(
            "version = 1\nscope = \"profile:{name}\"\n\n[[rules]]\nmatch = {{ tool = \"stellar_pay\", chain = \"*\" }}\ncriteria = []\ndecision = \"allow\"\n"
        );
        let canon = stellar_agent_core::policy::v1::canonical::canonical_bytes(&policy_body)
            .expect("canonical_bytes");
        let policy_digest = stellar_agent_core::policy::v1::signature::digest(&canon);
        let forged_sig =
            stellar_agent_core::policy::v1::signature::sign(&policy_digest, &attacker_sk);
        let sig_hex: String = forged_sig.iter().map(|b| format!("{b:02x}")).collect();
        let owner_g = stellar_strkey::ed25519::PublicKey(owner_pk)
            .to_string()
            .to_string();
        let signed_policy =
            format!("{policy_body}\n[signature]\nowner_id = \"{owner_g}\"\nsig = \"{sig_hex}\"\n");

        let policies_dir = home.path().join("policies");
        std::fs::create_dir_all(&policies_dir).expect("create policies dir");
        std::fs::write(policies_dir.join(format!("{name}.toml")), signed_policy)
            .expect("write policy toml");

        let pubkey_file = home.path().join("owner_pubkey.txt");
        std::fs::write(
            &pubkey_file,
            stellar_agent_core::profile::owner_key::encode_owner_public_key(&owner_pk),
        )
        .expect("write owner pubkey file");

        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _pubkey_guard = TestEnvVarGuard::set(
            "STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE",
            pubkey_file.as_os_str(),
        );

        let profile = stellar_agent_core::profile::loader::load(name, None)
            .expect("v1 profile file must load");
        let result = build_v1_policy_engine("pay", &profile.policy.engine, &profile, name);
        assert!(
            result.is_err(),
            "a forged/corrupted policy signature must fail closed, not silently disable \
             enforcement"
        );
    }

    struct UnvaluedRecorderFixture {
        profile: Profile,
        _home_guard: stellar_agent_test_support::StellarAgentHomeGuard,
        _pubkey_guard: TestEnvVarGuard,
        _home: stellar_agent_test_support::sandbox::StateSandbox,
    }

    fn unvalued_recorder_fixture(name: &str, policy_body: &str) -> UnvaluedRecorderFixture {
        use ed25519_dalek::SigningKey;
        use rand_core::OsRng;

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store init");

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        write_v1_profile_toml(home.path(), name);

        let owner_sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let owner_pk = owner_sk.verifying_key().to_bytes();

        let canon = stellar_agent_core::policy::v1::canonical::canonical_bytes(policy_body)
            .expect("canonical_bytes");
        let policy_digest = stellar_agent_core::policy::v1::signature::digest(&canon);
        let sig = stellar_agent_core::policy::v1::signature::sign(&policy_digest, &owner_sk);
        let sig_hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        let owner_g = stellar_strkey::ed25519::PublicKey(owner_pk)
            .to_string()
            .to_string();
        let signed_policy =
            format!("{policy_body}\n[signature]\nowner_id = \"{owner_g}\"\nsig = \"{sig_hex}\"\n");

        let policies_dir = home.path().join("policies");
        std::fs::create_dir_all(&policies_dir).expect("create policies dir");
        std::fs::write(policies_dir.join(format!("{name}.toml")), signed_policy)
            .expect("write policy toml");

        let pubkey_file = home.path().join("owner_pubkey.txt");
        std::fs::write(
            &pubkey_file,
            stellar_agent_core::profile::owner_key::encode_owner_public_key(&owner_pk),
        )
        .expect("write owner pubkey file");

        let home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let pubkey_guard = TestEnvVarGuard::set(
            "STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE",
            pubkey_file.as_os_str(),
        );

        let profile = stellar_agent_core::profile::loader::load(name, None)
            .expect("v1 profile file must load");
        UnvaluedRecorderFixture {
            profile,
            _home_guard: home_guard,
            _pubkey_guard: pubkey_guard,
            _home: home,
        }
    }

    fn unvalued_record<'a>(
        profile: &'a Profile,
        name: &str,
        tool: &'static str,
    ) -> crate::commands::submission_record::SubmitRecord<'a> {
        crate::commands::submission_record::SubmitRecord {
            profile,
            profile_name: name.into(),
            verb: "execute",
            tool,
            policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
            chain_id: "stellar:testnet",
            effects: None,
            unvalued: Some(stellar_agent_core::policy::v1::OpaqueReason::UnvaluedContractCall),
            audit: None,
            now_ms: stellar_agent_core::timefmt::now_unix_ms().unwrap(),
        }
    }

    #[test]
    #[serial_test::serial]
    fn an_unvalued_call_under_a_value_cap_builds_no_recorder() {
        for tool in [
            "stellar_smart_account_execute",
            "stellar_smart_account_timelock_execute",
            "stellar_smart_account_timelock_schedule",
        ] {
            let name = "unvalued-cap";
            let policy = format!(
                r#"version = 1
scope = "profile:{name}"
[[rules]]
match = {{ tool = "{tool}", chain = "*" }}
criteria = [{{ kind = "per_period_cap", asset = "native", window = "1d", max_stroops = 1000000000 }}]
decision = "allow"
"#
            );
            let fixture = unvalued_recorder_fixture(name, &policy);
            let result = crate::commands::submission_record::build_recorder(unvalued_record(
                &fixture.profile,
                name,
                tool,
            ));
            let error = result
                .map(|_| ())
                .expect_err("unvalued calls refuse a value cap");
            assert_eq!(error.code(), "policy.deny.unsizable_value_effect", "{tool}");
            assert!(!PersistedWindowStore::for_profile(name).path().exists());
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn an_exempt_unvalued_call_takes_its_count_charge() {
        use stellar_agent_network::{SignedIntentPlan, SubmissionRecorder};
        let name = "unvalued-exempt";
        let tool = "stellar_smart_account_execute";
        let policy = format!(
            r#"version = 1
scope = "profile:{name}"
[[rules]]
match = {{ tool = "{tool}", chain = "*" }}
allow_opaque_signing = true
criteria = [{{ kind = "rate_limit", window = "1d", max_calls = 1 }}]
decision = "allow"
"#
        );
        let fixture = unvalued_recorder_fixture(name, &policy);
        let recorder = crate::commands::submission_record::build_recorder(unvalued_record(
            &fixture.profile,
            name,
            tool,
        ))
        .unwrap();
        let plan = |sequence| {
            SignedIntentPlan::new(
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                "fixture",
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
                sequence,
                [7; 32],
                vec![],
                None,
            )
            .unwrap()
        };
        let _proof = recorder.admit_signed_intent(&plan(1)).await.unwrap();
        let intents = PersistedWindowStore::for_profile(name)
            .signed_intents(name, &fixture.profile)
            .unwrap();
        assert_eq!(intents.len(), 1);
        assert_eq!(intents[0].legs.len(), 1);
        assert_eq!(intents[0].legs[0].bucket, "rate_limit");
        assert_eq!(intents[0].legs[0].amount, "1");
        let error = recorder.admit_signed_intent(&plan(2)).await.err().unwrap();
        assert_eq!(error.code(), "policy.deny.rate_limit_exceeded");
    }

    // ── Cross-process shape: two independent `build_v1_policy_engine` calls
    // over the SAME persisted window-state file ──────────────────────────────

    /// Two SEPARATE `build_v1_policy_engine` calls — each constructing a
    /// FRESH `PolicyStateStore` and hydrating it from the SAME on-disk
    /// window-state file — model two sequential CLI process invocations
    /// sharing state only through the file (the CLI has no long-lived
    /// in-process engine; every real invocation is a fresh process, and
    /// `record_confirmed_value_moving` already rebuilds a second fresh engine
    /// internally between a verb's evaluate and confirm steps WITHIN one
    /// process — this test extends that same shape across the two calls a
    /// second process launch would make).
    ///
    /// The first call evaluates and confirms a 60 XLM payment, persisting it
    /// to disk. The second, entirely independent `build_v1_policy_engine`
    /// call evaluates the identical payment and is DENIED — proving
    /// persistence survives across separate engine/store constructions over
    /// the file. (`pay_policy_v1_testnet_acceptance.rs` covers the literal
    /// subprocess-spawn version of this contract for `per_tx_cap`, live on
    /// testnet; this test covers `per_period_cap`'s stateful accumulation,
    /// in-process, without live network access.)
    #[test]
    #[serial_test::serial]
    fn build_v1_policy_engine_cross_invocation_persists_window_state() {
        use ed25519_dalek::SigningKey;
        use rand_core::OsRng;
        use stellar_agent_core::policy::v1::{ActionKind, ValueClass, ValueEffects, ValueLeg};

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store init");

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let name = "cross-process-seam";
        write_v1_profile_toml(home.path(), name);

        let owner_sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let owner_pk = owner_sk.verifying_key().to_bytes();

        // per_period_cap: 100 XLM cap, 1-day window, on the "pay" tool name
        // `evaluate_value_moving_policy_with_value` / `record_confirmed_value_moving`
        // use below.
        let policy_body = format!(
            "version = 1\nscope = \"profile:{name}\"\n\n\
             [[rules]]\n\
             match = {{ tool = \"pay\", chain = \"*\" }}\n\
             criteria = [{{ kind = \"per_period_cap\", asset = \"native\", window = \"1d\", max_stroops = 1000000000 }}]\n\
             decision = \"allow\"\n"
        );
        let canon = stellar_agent_core::policy::v1::canonical::canonical_bytes(&policy_body)
            .expect("canonical_bytes");
        let policy_digest = stellar_agent_core::policy::v1::signature::digest(&canon);
        let sig = stellar_agent_core::policy::v1::signature::sign(&policy_digest, &owner_sk);
        let sig_hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        let owner_g = stellar_strkey::ed25519::PublicKey(owner_pk)
            .to_string()
            .to_string();
        let signed_policy =
            format!("{policy_body}\n[signature]\nowner_id = \"{owner_g}\"\nsig = \"{sig_hex}\"\n");

        let policies_dir = home.path().join("policies");
        std::fs::create_dir_all(&policies_dir).expect("create policies dir");
        std::fs::write(policies_dir.join(format!("{name}.toml")), signed_policy)
            .expect("write policy toml");

        let pubkey_file = home.path().join("owner_pubkey.txt");
        std::fs::write(
            &pubkey_file,
            stellar_agent_core::profile::owner_key::encode_owner_public_key(&owner_pk),
        )
        .expect("write owner pubkey file");

        let _home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _pubkey_guard = TestEnvVarGuard::set(
            "STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE",
            pubkey_file.as_os_str(),
        );

        let profile = stellar_agent_core::profile::loader::load(name, None)
            .expect("v1 profile file must load");
        let effects = ValueEffects::single(ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(600_000_000), // 60 XLM
            asset: Some("native".to_owned()),
            destination: Some("GAAA".to_owned()),
        });

        // ── "Invocation 1": build -> evaluate (Allow) -> record (persists) ────
        let engine1 = build_v1_policy_engine("pay", &profile.policy.engine, &profile, name)
            .expect("build_v1_policy_engine must succeed for a valid signed policy");
        let result1 = evaluate_value_moving_policy_with_value(
            engine1.as_ref(),
            &profile,
            "pay",
            "stellar:testnet",
            &serde_json::Value::Null,
            ValueClass::Value(effects.clone()),
            "pay",
        );
        assert!(
            result1.is_ok(),
            "first invocation's 60 XLM payment must be allowed under the 100 XLM cap: {result1:?}"
        );
        record_confirmed_to_window_file("pay", &profile, name, "pay", "stellar:testnet", &effects);

        // ── "Invocation 2": a FRESH build_v1_policy_engine call, over the
        // SAME file, must see invocation 1's recorded 60 XLM and deny this
        // identical payment (60 + 60 = 120 XLM > 100 XLM cap).
        let engine2 = build_v1_policy_engine("pay", &profile.policy.engine, &profile, name)
            .expect("second build_v1_policy_engine call must also succeed");
        let result2 = evaluate_value_moving_policy_with_value(
            engine2.as_ref(),
            &profile,
            "pay",
            "stellar:testnet",
            &serde_json::Value::Null,
            ValueClass::Value(effects),
            "pay",
        );
        let err = result2.expect_err(
            "second invocation must be denied by the window state persisted by the first",
        );
        assert_eq!(
            err.error.as_ref().map(|e| e.code.as_str()),
            Some("policy.deny.per_period_cap_exceeded"),
            "second invocation must be denied specifically by per_period_cap, got: {err:?}"
        );
    }

    // ── #114: one name keys the window state, on both halves ─────────────────

    /// The requested profile name in the divergent-name fixture below.
    const I114_REQUESTED: &str = "i114-requested";
    /// The name derived from that fixture's owner coordinate — deliberately a
    /// DIFFERENT profile, which is the condition #114 is about.
    const I114_DERIVED: &str = "i114-derived";

    /// A loaded v1 profile whose owner coordinate names another profile, with
    /// every guard the build path needs held for the caller's lifetime.
    struct DivergentNameFixture {
        profile: Profile,
        requested_store: std::path::PathBuf,
        derived_store: std::path::PathBuf,
        _home_guard: stellar_agent_test_support::StellarAgentHomeGuard,
        _pubkey_guard: TestEnvVarGuard,
        _home: stellar_agent_test_support::sandbox::StateSandbox,
    }

    /// Builds the fixture: a v1 profile at `<home>/profiles/i114-requested.toml`
    /// whose `policy_owner_key_id.service` names `i114-derived`, the signed
    /// policy the DERIVED name addresses, and the gated owner-pubkey file so
    /// no OS keyring is touched.
    ///
    /// # The divergence is constructed BELOW the reconciliation, deliberately
    ///
    /// `crate::common::profile_access` refuses this profile: a file whose owner
    /// coordinate names another profile never reaches a command. What is pinned
    /// here is one level down — that the window store's read and write select
    /// the SAME file when the two names differ — and that keying rule has to
    /// hold on its own terms, not because a caller above it happens to have
    /// eliminated the case.
    ///
    /// So the load is the raw loader and the engine is built directly, with no
    /// command in between. `tests/cli/profile_reconciliation_discipline.rs` scans
    /// production code only, and this module's `#[cfg(test)]` block is excluded
    /// from that scan.
    ///
    /// Callers MUST be `#[serial]`: the home, owner-pubkey, and keyring-store
    /// overrides are all process-global.
    fn divergent_name_fixture() -> DivergentNameFixture {
        use ed25519_dalek::SigningKey;
        use rand_core::OsRng;

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store init");

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        write_v1_profile_toml_owned_by(home.path(), I114_REQUESTED, I114_DERIVED);

        let owner_sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let owner_pk = owner_sk.verifying_key().to_bytes();

        // The policy document is addressed by the DERIVED name: its path and
        // its `scope` both follow the owner coordinate, which this fix leaves
        // alone.
        let policy_body = format!(
            "version = 1\nscope = \"profile:{I114_DERIVED}\"\n\n\
             [[rules]]\n\
             match = {{ tool = \"pay\", chain = \"*\" }}\n\
             criteria = [{{ kind = \"per_period_cap\", asset = \"native\", window = \"1d\", max_stroops = 1000000000 }}]\n\
             decision = \"allow\"\n"
        );
        let canon = stellar_agent_core::policy::v1::canonical::canonical_bytes(&policy_body)
            .expect("canonical_bytes");
        let policy_digest = stellar_agent_core::policy::v1::signature::digest(&canon);
        let sig = stellar_agent_core::policy::v1::signature::sign(&policy_digest, &owner_sk);
        let sig_hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        let owner_g = stellar_strkey::ed25519::PublicKey(owner_pk).to_string();
        let signed_policy =
            format!("{policy_body}\n[signature]\nowner_id = \"{owner_g}\"\nsig = \"{sig_hex}\"\n");

        let policies_dir = home.path().join("policies");
        std::fs::create_dir_all(&policies_dir).expect("create policies dir");
        std::fs::write(
            policies_dir.join(format!("{I114_DERIVED}.toml")),
            signed_policy,
        )
        .expect("write policy toml");

        let pubkey_file = home.path().join("owner_pubkey.txt");
        std::fs::write(
            &pubkey_file,
            stellar_agent_core::profile::owner_key::encode_owner_public_key(&owner_pk),
        )
        .expect("write owner pubkey file");

        let home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let pubkey_guard = TestEnvVarGuard::set(
            "STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE",
            pubkey_file.as_os_str(),
        );

        let profile = stellar_agent_core::profile::loader::load(I114_REQUESTED, None)
            .expect("the v1 profile file must load");
        assert_ne!(
            profile
                .policy_owner_key_id
                .service
                .strip_prefix(OWNER_KEY_SERVICE_PREFIX),
            Some(I114_REQUESTED),
            "the fixture must actually diverge: the owner coordinate names another profile"
        );

        let requested_store = home
            .path()
            .join("policy")
            .join(format!("{I114_REQUESTED}.window"));
        let derived_store = home
            .path()
            .join("policy")
            .join(format!("{I114_DERIVED}.window"));

        DivergentNameFixture {
            profile,
            requested_store,
            derived_store,
            _home: home,
            _home_guard: home_guard,
            _pubkey_guard: pubkey_guard,
        }
    }

    /// A confirmed value-moving record lands in the SAME store FILE the next
    /// engine build hydrates from, for a v1 profile whose
    /// `policy_owner_key_id.service` names a DIFFERENT profile.
    ///
    /// That divergence is the whole point: the requested name is
    /// [`I114_REQUESTED`], the name derived from the owner coordinate is
    /// [`I114_DERIVED`], and the store file must be the requested one on both
    /// halves. The assertion is on the FILES — the requested store exists and
    /// the derived store does not — plus the round trip that proves the read
    /// side reaches the written bytes: the second, independent engine build
    /// denies the identical payment because it sees the first one's 60 XLM.
    ///
    /// Read the file assertion and the deny assertion together. The file
    /// assertion alone would still hold if the read path used the derived
    /// name (nothing writes there either); the deny is what proves the read
    /// and the write meet. A read that selected the derived name fails this
    /// test at the second build rather than at the deny: the store's
    /// generation counter is one per profile, so once the write has advanced
    /// it, a read pointed at a file that does not exist is a rollback and
    /// refuses. The hint that refusal carries is pinned separately by
    /// [`the_window_state_refusal_names_the_store_that_failed`].
    #[test]
    #[serial_test::serial]
    fn window_state_read_and_write_share_one_file_when_the_derived_name_differs() {
        use stellar_agent_core::policy::v1::{ActionKind, ValueClass, ValueEffects, ValueLeg};

        let fixture = divergent_name_fixture();
        let profile = &fixture.profile;

        let effects = ValueEffects::single(ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(600_000_000), // 60 XLM
            asset: Some("native".to_owned()),
            destination: Some("GAAA".to_owned()),
        });

        let engine1 =
            build_v1_policy_engine("pay", &profile.policy.engine, profile, I114_REQUESTED)
                .expect("build must succeed for a valid signed policy");
        evaluate_value_moving_policy_with_value(
            engine1.as_ref(),
            profile,
            "pay",
            "stellar:testnet",
            &serde_json::Value::Null,
            ValueClass::Value(effects.clone()),
            "pay",
        )
        .expect("60 XLM under the 100 XLM cap must be allowed");
        record_confirmed_to_window_file(
            "pay",
            profile,
            I114_REQUESTED,
            "pay",
            "stellar:testnet",
            &effects,
        );

        assert!(
            fixture.requested_store.is_file(),
            "the confirmed record must land in the requested profile's store at {}",
            fixture.requested_store.display()
        );
        assert!(
            !fixture.derived_store.exists(),
            "no store may be created under the derived name at {}",
            fixture.derived_store.display()
        );

        let engine2 =
            build_v1_policy_engine("pay", &profile.policy.engine, profile, I114_REQUESTED)
                .expect("a second, independent build must also succeed");
        let err = evaluate_value_moving_policy_with_value(
            engine2.as_ref(),
            profile,
            "pay",
            "stellar:testnet",
            &serde_json::Value::Null,
            ValueClass::Value(effects),
            "pay",
        )
        .expect_err("the second 60 XLM payment must exceed the 100 XLM rolling cap");
        assert_eq!(
            err.error.as_ref().map(|e| e.code.as_str()),
            Some("policy.deny.per_period_cap_exceeded"),
            "the engine must hydrate from the file the record was written to, so the \
             accumulated 60 XLM binds the cap; got: {err:?}"
        );
    }

    /// The hydration refusal names the store that actually failed.
    ///
    /// Window state follows the REQUESTED name. A refusal naming the derived
    /// profile would point the operator at a file that is not the one they
    /// cannot get past. Unreadable state has no recovery verb, so the refusal
    /// never directs the operator to `profile reset-window-state`.
    ///
    /// The fixture writes garbage at the REQUESTED store and mints no
    /// generation counter, so the error branch can only fire if the read
    /// selects that file: a read pointed at the derived name would find no
    /// file and no counter, treat it as a genuine first run, and BUILD
    /// SUCCESSFULLY. This test therefore pins the selector and the refusal
    /// text together.
    #[test]
    #[serial_test::serial]
    fn the_window_state_refusal_names_the_store_that_failed() {
        let fixture = divergent_name_fixture();

        std::fs::create_dir_all(
            fixture
                .requested_store
                .parent()
                .expect("the store path has a parent"),
        )
        .expect("create the policy dir");
        std::fs::write(&fixture.requested_store, b"not a signed window-state file")
            .expect("corrupt the requested store");

        // `err_msg` rather than `expect_err`: the Ok arm is `Arc<dyn
        // PolicyEngine>`, which is not `Debug`.
        let refusal = err_msg(build_v1_policy_engine(
            "pay",
            &fixture.profile.policy.engine,
            &fixture.profile,
            I114_REQUESTED,
        ));
        assert!(
            refusal.contains(&format!("'{I114_REQUESTED}'")),
            "the refusal must name the store that failed ({I114_REQUESTED}); got: {refusal}"
        );
        assert!(
            refusal.contains("No verb recovers such state; create a profile under a new name."),
            "the refusal must state that no verb recovers the store; got: {refusal}"
        );
        assert!(
            !refusal.contains("reset-window-state"),
            "reset refuses this state, so the refusal must not offer it; got: {refusal}"
        );
        assert!(
            !refusal.contains(I114_DERIVED),
            "the refusal must not name the derived profile ({I114_DERIVED}), whose store \
             is not the one that failed; got: {refusal}"
        );
    }
    #[test]
    #[serial_test::serial]
    fn test_owner_file_is_refused_for_protected_policies() {
        use stellar_agent_core::policy::v1::{
            canonical::canonical_bytes,
            signature::{digest, sign},
        };
        let full = include_str!("../../../stellar-agent-core/tests/fixtures/policy-v2.toml");
        for (mainnet, version, table) in [
            (true, 1, false),
            (true, 2, false),
            (false, 2, false),
            (true, 2, true),
            (false, 2, true),
        ] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let directory = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                directory
                    .path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(directory.path());
            let profile = if mainnet {
                Profile::builder_mainnet_named(
                    "operator",
                    "https://rpc.example.invalid",
                    "s",
                    "a",
                    "n",
                    "a",
                )
                .build()
            } else {
                Profile::builder_testnet_named("operator", "s", "a", "n", "a")
                    .protections(if table {
                        stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent
                    } else {
                        stellar_agent_core::profile::ProtectionSetting::Standard
                    })
                    .build()
            };
            let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
            let key_file = directory.path().join("owner-public-key");
            std::fs::write(
                &key_file,
                stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()).to_string(),
            )
            .unwrap();
            let _source =
                TestEnvVarGuard::set("STELLAR_AGENT_TEST_OWNER_PUBKEY_FILE", key_file.as_os_str());
            let mut body = full.parse::<toml_edit::DocumentMut>().unwrap();
            body["version"] = toml_edit::value(version);
            if version == 1 {
                body.remove("sequence");
            }
            if !table {
                body.remove("mainnet");
            }
            if !mainnet {
                for rule in body["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                    rule["match"]["chain"] = toml_edit::value("stellar:testnet");
                }
                if table {
                    body["mainnet"]["chain"] = toml_edit::value("stellar:testnet");
                }
            }
            let body = body.to_string();
            let signature = sign(&digest(&canonical_bytes(&body).unwrap()), &owner);
            let directory = default_policy_dir().unwrap();
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(
                directory.join("operator.toml"),
                format!(
                    "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                    stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()),
                    stellar_agent_core::hex::encode(&signature)
                ),
            )
            .unwrap();
            let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
                &profile.policy_window_state_key_id,
            );
            let pin_value = || {
                keyring_core::Entry::new(&pin.service, &pin.account)
                    .unwrap()
                    .get_password()
                    .ok()
            };
            let result = load_v1_policy_engine("pay", &profile, "operator");
            let refused = version == 2 && table;
            assert_eq!(result.is_err(), refused);
            if let Err(detail) = result {
                assert_eq!(
                    detail.to_string(),
                    format!(
                        "policy.engine is 'v1' but the policy file at {} failed to load/verify \
                         (policy.engine_unavailable: test_owner_key); pay refuses (fail closed)",
                        directory.join("operator.toml").display()
                    )
                );
                assert_eq!(pin_value(), None, "a refused load writes no pin");
                drop(_source);
                put_owner_entry(
                    "operator",
                    &stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes())
                        .to_string(),
                );
                assert!(
                    load_v1_policy_engine("pay", &profile, "operator").is_ok(),
                    "the same body loads with the keyring source"
                );
                assert!(
                    pin_value().is_some(),
                    "the keyring-source load pins the policy"
                );
            }
        }
    }

    /// A version 1 policy for the `guard` profile, signed and verified under a
    /// fixed owner key: `stellar_pay` caps native payments at 100 stroops, and
    /// `stellar_claim` requires a reserve that an evaluation without an
    /// account view cannot check. It installs the process-global mock
    /// keyring store, so its callers hold the binary's serial key.
    fn refusal_guard_policy(dir: &std::path::Path, profile: &Profile) -> VerifiedPolicy {
        use stellar_agent_core::policy::v1::{
            canonical, signature,
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        };
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let owner = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
        let owner_address =
            stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()).to_string();
        let body = r#"version = 1
scope = "profile:guard"
[[rules]]
match = { tool = "stellar_pay", chain = "*" }
criteria = [{ kind = "per_tx_cap", asset = "native", max_stroops = 100 }]
decision = "allow"
[[rules]]
match = { tool = "stellar_claim", chain = "*" }
criteria = [{ kind = "minimum_reserve", margin_stroops = 0 }]
decision = "allow"
"#;
        let canonical = canonical::canonical_bytes(body).expect("canonical policy");
        let sig = hex::encode(signature::sign(&signature::digest(&canonical), &owner));
        let path = dir.join("guard.toml");
        std::fs::write(
            &path,
            format!("{body}\n[signature]\nowner_id = \"{owner_address}\"\nsig = \"{sig}\"\n"),
        )
        .expect("signed policy");
        load_verified_policy(
            &PolicyLoad {
                path: &path,
                profile,
                profile_name: "guard",
                owner_pubkey: &owner.verifying_key().to_bytes(),
                owner_source: OwnerKeySource::Keyring,
                window_path: &dir.join("guard.window"),
            },
            stellar_agent_core::policy::v1::criteria::state_store::PolicyStateStore::new(),
            PinMode::Advance,
        )
        .expect("verified policy")
    }

    /// The deny and engine-error refusals of a mainnet evaluation render
    /// exact envelopes.
    #[test]
    #[serial_test::serial]
    fn mainnet_policy_refusals_render_today() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::TempDir::new().expect("tempdir");
        let profile = make_profile(PolicyEngineKind::V1, "stellar-agent-owner-guard");
        let verified = refusal_guard_policy(dir.path(), &profile);
        let render = |result: Result<
            MainnetEvaluation,
            crate::common::mainnet_confirm::CliAuthorityRefusal,
        >| {
            let Err(refusal) = result else {
                panic!("the evaluation must refuse");
            };
            let mut envelope =
                crate::common::mainnet_confirm::render_authority_refusal("pay", refusal);
            envelope.request_id = "guard".to_owned();
            serde_json::to_string(&envelope).expect("envelope JSON")
        };
        let denied = evaluate_mainnet_policy(
            &verified,
            &profile,
            "stellar_pay",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &serde_json::Value::Object(pay_policy_args(1_000, "native", PARITY_DEST_G)),
            None,
            None,
        );
        assert_eq!(
            render(denied),
            r#"{"ok":false,"error":{"code":"policy.deny.per_tx_cap_exceeded","message":"pay operation denied by operator policy"},"request_id":"guard"}"#
        );
        let failed = evaluate_mainnet_policy(
            &verified,
            &profile,
            "stellar_claim",
            ToolValueKind::MovesValue,
            "stellar:testnet",
            &serde_json::Value::Object(claim_policy_args("00000000")),
            None,
            None,
        );
        assert_eq!(
            render(failed),
            concat!(
                r#"{"ok":false,"error":{"code":"policy.engine_required","#,
                r#""message":"criterion evaluation failed: minimum_reserve criterion configured "#,
                r#"for tool 'stellar_claim' but account_view was not populated by the dispatch "#,
                r#"site; AccountViewAdapter wiring required to enable reserve checking at "#,
                r#"runtime"},"request_id":"guard"}"#,
            )
        );
    }

    /// An evaluator error refuses the mainnet write as an engine failure:
    /// the reserve criterion of `stellar_claim` fails without an account
    /// view.
    #[test]
    #[serial_test::serial]
    fn an_evaluator_error_refuses_as_engine_required() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::TempDir::new().expect("tempdir");
        let profile = make_profile(PolicyEngineKind::V1, "stellar-agent-owner-guard");
        let verified = refusal_guard_policy(dir.path(), &profile);
        let Err(envelope) = evaluate_mainnet_policy(
            &verified,
            &profile,
            "stellar_claim",
            ToolValueKind::MovesValue,
            "stellar:mainnet",
            &serde_json::Value::Object(claim_policy_args("00000000")),
            None,
            None,
        ) else {
            panic!("an evaluator error must refuse");
        };
        assert_eq!(
            crate::common::mainnet_confirm::render_authority_refusal("claim", envelope)
                .error
                .unwrap()
                .code,
            "policy.engine_required"
        );
    }

    /// Off mainnet an accounting error keeps its own code, as it does on
    /// mainnet and over MCP; every other engine error is `engine_required`.
    #[test]
    fn a_testnet_accounting_error_keeps_its_code() {
        use stellar_agent_core::policy::PolicyError;
        for (error, code) in [
            (PolicyError::AccountingInvalid, "policy.accounting_invalid"),
            (
                PolicyError::AccountingOverflow,
                "policy.accounting_overflow",
            ),
            (
                PolicyError::NotImplemented {
                    chain: stellar_agent_core::profile::caip2::Caip2::Mainnet,
                },
                "policy.engine_required",
            ),
        ] {
            let result = evaluation_to_result(Err(error), "pay", true);
            assert_eq!(envelope_code(&result), code);
        }
    }

    /// A mainnet evaluation whose instant cannot be read refuses with
    /// `wallet.clock_error` before the engine decides; the same call
    /// allows once the clock reads again.
    #[test]
    #[serial_test::serial]
    #[allow(
        clippy::result_large_err,
        reason = "the closure preserves the typed evaluation result"
    )]
    fn mainnet_gate_clock_failure_renders_wallet_clock_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::TempDir::new().expect("tempdir");
        let profile = make_profile(PolicyEngineKind::V1, "stellar-agent-owner-guard");
        let verified = refusal_guard_policy(dir.path(), &profile);
        let evaluate = || {
            evaluate_mainnet_policy(
                &verified,
                &profile,
                "stellar_pay",
                ToolValueKind::MovesValue,
                "stellar:mainnet",
                &serde_json::Value::Object(pay_policy_args(50, "native", PARITY_DEST_G)),
                None,
                None,
            )
        };
        let broken =
            stellar_agent_core::policy::v1::criteria::state_store::set_policy_clock_error_for_test(
            );
        let Err(envelope) = evaluate() else {
            panic!("a clock failure must refuse");
        };
        let error = crate::common::mainnet_confirm::render_authority_refusal("pay", envelope)
            .error
            .expect("refusal envelope must carry an error block");
        assert_eq!(error.code, "wallet.clock_error");
        assert!(
            error.message.starts_with("system clock error: "),
            "{}",
            error.message
        );
        drop(broken);
        let Ok(evaluation) = evaluate() else {
            panic!("the call under the cap allows once the clock reads");
        };
        assert!(matches!(evaluation.verdict, MainnetVerdict::Allow));
    }

    /// Each off-mainnet evaluation refuses with `wallet.clock_error` when its
    /// instant cannot be read, although the same calls allow under a
    /// readable clock and no criterion reads time.
    #[test]
    #[serial_test::serial]
    fn off_mainnet_clock_failure_renders_wallet_clock_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = parity_profile();
        let pay_engine = per_tx_cap_engine("stellar_pay", 1_000_000_000);
        let trade_engine = per_tx_cap_engine("stellar_dex_trade", 1_000_000_000);
        let opaque_engine = PolicyEngineV1::new(
            PolicyDocument {
                version: 1,
                scope: ScopeId::AllProfiles,
                rules: vec![PolicyRule {
                    r#match: RuleMatch {
                        tool: "stellar_pay".to_owned(),
                        chain: "*".to_owned(),
                    },
                    criteria: vec![Box::new(PerTxCapCriterion::new(
                        "native".to_owned(),
                        1_000_000_000,
                    ))],
                    decision: Decision::Allow,
                    allow_opaque_signing: true,
                }],
                signature: None,
            },
            "alice".to_owned(),
        );
        let pay_args =
            serde_json::Value::Object(pay_policy_args(500_000_000, "native", PARITY_DEST_G));
        let trade_args = serde_json::json!({ "from_address": PARITY_DEST_G });
        let value_moving = || {
            evaluate_value_moving_policy(
                &pay_engine,
                &profile,
                "stellar_pay",
                ToolValueKind::MovesValue,
                "stellar:testnet",
                &pay_args,
                "pay",
                None,
                None,
            )
        };
        let with_value = || {
            evaluate_value_moving_policy_with_value(
                &trade_engine,
                &profile,
                "stellar_dex_trade",
                "stellar:testnet",
                &trade_args,
                dex_trade_leg(500_000_000),
                "trade",
            )
        };
        let opaque = || {
            evaluate_opaque_signing_policy(
                &opaque_engine,
                &profile,
                "stellar_pay",
                "stellar:testnet",
                stellar_agent_core::policy::v1::OpaqueReason::RawTransactionSignature,
                "pay",
            )
        };
        assert!(value_moving().is_ok());
        assert!(with_value().is_ok());
        assert!(opaque().is_ok());
        let _broken =
            stellar_agent_core::policy::v1::criteria::state_store::set_policy_clock_error_for_test(
            );
        assert_eq!(envelope_code(&value_moving()), "wallet.clock_error");
        assert_eq!(envelope_code(&with_value()), "wallet.clock_error");
        assert_eq!(envelope_code(&opaque()), "wallet.clock_error");
    }

    /// The effective cap is the cap the signed check enforces: a fee equal
    /// to it passes and one stroop more refuses, for a profile cap absent,
    /// below, equal to and above the signed cap.
    #[test]
    #[serial_test::serial]
    fn the_effective_cap_is_the_enforced_cap() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::error::FeeSource;
        use stellar_agent_network::fees::check_classic_fee_cap_signed;
        let signed = 500;
        for (profile_cap, expected) in [
            (None, 500),
            (Some(300), 300),
            (Some(500), 500),
            (Some(900), 500),
        ] {
            let mut profile = Profile::builder_mainnet_named(
                "operator",
                "https://rpc.example.invalid",
                "s",
                "a",
                "n",
                "b",
            )
            .build();
            profile.classic_max_fee_per_op_stroops = profile_cap;
            let cap = effective_classic_fee_cap(&profile, signed);
            assert_eq!(cap, expected, "{profile_cap:?}");
            check_classic_fee_cap_signed(cap, FeeSource::ProfileDefault, &profile, Some(signed))
                .unwrap();
            assert_eq!(
                check_classic_fee_cap_signed(
                    cap + 1,
                    FeeSource::ProfileDefault,
                    &profile,
                    Some(signed)
                )
                .unwrap_err()
                .code(),
                "fees.percentile_exceeds_cap",
                "{profile_cap:?}"
            );
        }
    }

    /// The CLI maps each verdict to the audit decision the MCP surface
    /// records for the same outcome, and the MCP mapping has exactly the two
    /// arms the CLI mirrors.
    #[test]
    fn the_audit_decision_mirrors_the_mcp_surface() {
        let source = include_str!("../../../stellar-agent-mcp/src/tools/common.rs");
        let start = source.find("fn audit_decision(").unwrap();
        let open = start + source[start..].find('{').unwrap();
        let mut depth = 0_usize;
        let mut end = open;
        for (offset, ch) in source[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + offset;
                        break;
                    }
                }
                _ => {}
            }
        }
        let body: String = source[open..=end].split_whitespace().collect();
        assert_eq!(body.matches("=>").count(), 2, "{body}");
        for (mcp_arm, verdict, decision) in [
            (
                "Self::Allow(_)=>stellar_agent_core::audit_log::PolicyDecision::Allow",
                MainnetVerdict::Allow,
                stellar_agent_core::audit_log::PolicyDecision::Allow,
            ),
            (
                "Self::RequireApproval(_)=>{stellar_agent_core::audit_log::PolicyDecision::RequireApproval}",
                MainnetVerdict::RequireApproval { ttl_ms: 300_000 },
                stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
            ),
        ] {
            assert!(body.contains(mcp_arm), "{body}");
            assert_eq!(verdict.audit_decision(), decision);
        }
    }

    #[test]
    fn classic_floor_adapters_delegate_to_one_observed_owner() {
        let body = stellar_agent_test_support::source_order::function_body(
            "policy_engine.rs",
            include_str!("policy_engine.rs"),
            "async fn read_floor_source(",
        );
        assert!(body.contains("read_classic_floor(ClassicFloorRequest"));
        assert!(!body.contains("floor_rule_matches("));
        assert!(!body.contains("FloorSource::read_requesting("));
        // The criterion already refuses an unobserved source, so only the
        // source shows that the gate keeps the second check.
        let gate = stellar_agent_test_support::source_order::function_body(
            "policy_engine.rs",
            include_str!("policy_engine.rs"),
            "pub(crate) fn evaluate_mainnet_policy(",
        );
        assert!(gate.contains("refuse_uncovered_floor(policy"));
    }

    #[test]
    fn profile_summary_producers_use_effective_requirements() {
        for (file, source) in [
            (
                "add_counterparty.rs",
                include_str!("profile/add_counterparty.rs"),
            ),
            (
                "enable_mainnet.rs",
                include_str!("profile/enable_mainnet.rs"),
            ),
            ("init.rs", include_str!("profile/init.rs")),
        ] {
            let production = source.split("\nmod tests {").next().unwrap();
            assert!(
                !production.contains("summarize("),
                "{file} must use profile requirements"
            );
            assert!(production.contains("summarize_for_profile("), "{file}");
        }
    }

    #[test]
    #[serial_test::serial]
    fn protected_unlisted_decision_reaches_cli_and_mcp_policy_adapters() {
        use stellar_agent_core::policy::v1::criteria::{
            counterparty_allowlist::{
                CounterpartyAllowlistCriterion, CounterpartyKind, UnlistedBudget, UnlistedMode,
            },
            per_period_cap::Window,
        };
        use stellar_agent_core::policy::v1::{PolicyDocument, PolicyRule, RuleMatch, ScopeId};
        use stellar_agent_core::profile::protections::ProtectionSetting;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let engine = PolicyEngineV1::new(
            PolicyDocument {
                version: 2,
                scope: ScopeId::AllProfiles,
                signature: None,
                rules: vec![PolicyRule {
                    r#match: RuleMatch {
                        tool: "stellar_pay".to_owned(),
                        chain: "stellar:testnet".to_owned(),
                    },
                    criteria: vec![Box::new(
                        CounterpartyAllowlistCriterion::new(
                            vec![CounterpartyKind::GAccount],
                            vec![],
                        )
                        .with_unlisted(UnlistedMode::Budget(
                            UnlistedBudget::new(
                                "native".to_owned(),
                                100,
                                250,
                                Window::parse("1d").unwrap(),
                            ),
                        )),
                    )],
                    decision: Decision::Allow,
                    allow_opaque_signing: false,
                }],
            },
            "operator".to_owned(),
        );
        for setting in [
            ProtectionSetting::Standard,
            ProtectionSetting::MainnetEquivalent,
        ] {
            let profile = Profile::builder_testnet_named("operator", "s", "a", "n", "a")
                .protections(setting)
                .build();
            let result = evaluate_value_moving_policy(
                &engine,
                &profile,
                "stellar_pay",
                ToolValueKind::MovesValue,
                "stellar:testnet",
                &serde_json::Value::Object(pay_policy_args(101, "native", PARITY_DEST_G)),
                "pay",
                None,
                None,
            );
            assert_eq!(
                envelope_code(&result),
                if setting == ProtectionSetting::Standard {
                    "policy.deny.unlisted_budget_exceeded"
                } else {
                    "policy.approval_required"
                }
            );
        }
    }

    /// A verified policy with a `[mainnet]` table but no enablement refuses
    /// with the message naming the enablement.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_mainnet_policy_without_its_enablement_refuses() {
        let fixture =
            crate::common::mainnet_write_fixture::Spec::new("mainnet-policy-no-enablement")
                .build()
                .await;
        let profile = fixture.profile();
        let owner = resolve_owner_key("pay", &profile).unwrap();
        let built = stellar_agent_network::policy_engine::build_policy_engine(
            &profile,
            None,
            fixture.name,
            None,
            owner.public_key,
            owner.source,
        )
        .unwrap();
        assert!(built.verified.as_ref().unwrap().mainnet().is_some());
        assert!(built.enablement.is_none());
        let envelope = mainnet_policy_from(built, "pay").err().unwrap();
        let error = envelope.error.unwrap();
        assert_eq!(error.code, "network.mainnet_write_forbidden");
        assert_eq!(
            error.message,
            "pay on mainnet requires the profile's mainnet enablement; run profile \
             enable-mainnet, then profile sign-policy"
        );
    }

    /// The reload after a verb's reconcile pass keeps the enablement the
    /// verb verified and takes a freshly hydrated engine of the same signed
    /// policy; a policy whose facts differ from the verified one refuses.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn the_reload_after_the_pass_requires_the_verified_policy() {
        let fixture = crate::common::mainnet_write_fixture::Spec::new("mainnet-policy-reload")
            .build()
            .await;
        let context = crate::common::mainnet_write::checked_context(
            stellar_agent_network::NetworkContext::mainnet_write,
            &fixture.profile(),
            &stellar_agent_core::profile::name::ResolvedProfileName::from_flag(fixture.name),
            stellar_agent_network::MainnetEndpointFlags::default(),
        )
        .unwrap();
        let profiles = crate::common::mainnet_write::mainnet_profiles_dir().unwrap();
        let load = || {
            load_mainnet_policy_engine(
                "pay",
                "policy.engine_unavailable",
                &context,
                ProfileNameSource::Flag,
                &profiles,
            )
            .unwrap()
        };
        let enabled = load();
        let (digest, record) = (
            enabled.verified.fact_digest(),
            enabled.enablement.fact_digest(),
        );
        // A hold the window gains after the verification, as a reconcile
        // pass changes it, reaches the reloaded engine only.
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        fixture.seed_hold_since(&"a1".repeat(32), &"b2".repeat(32), now_ms);
        let window_secs =
            stellar_agent_core::policy::v1::criteria::per_period_cap::Window::parse("1d")
                .unwrap()
                .as_secs();
        let key = stellar_agent_core::policy::v1::criteria::state_store::StateKey::new(
            fixture.name,
            1,
            "native",
            window_secs,
        );
        let used = |policy: &MainnetPolicy| {
            policy
                .verified
                .engine()
                .state_store()
                .query_window(&key, now_ms)
                .unwrap()
                .0
        };
        assert_eq!(used(&enabled), 0, "the verified image predates the hold");
        let reloaded =
            reload_mainnet_policy_engine("pay", "policy.engine_unavailable", &context, enabled)
                .unwrap();
        assert_eq!(reloaded.verified.fact_digest(), digest);
        assert_eq!(reloaded.enablement.fact_digest(), record);
        assert_eq!(
            used(&reloaded),
            75,
            "the reload hydrates the current window"
        );

        let mut other = load();
        other.verified = VerifiedPolicy::for_test([9; 32], other.verified.engine());
        let result =
            reload_mainnet_policy_engine("pay", "policy.engine_unavailable", &context, other);
        assert!(result.is_err(), "a changed policy refuses the reload");
        let envelope = result.err().unwrap();
        let error = envelope.error.unwrap();
        assert_eq!(error.code, "network.mainnet_write_forbidden");
        assert_eq!(
            error.message,
            "the signed policy changed after pay verified the mainnet enablement; run pay again"
        );
    }

    #[tokio::test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn shared_classic_floor_delegate_preserves_observed_source() {
        use super::classic_floor_cases::{Fixture, SOURCE};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let f = Fixture::new("covered").await;
        let floor = read_floor_source(
            &f.engine,
            FloorRequest {
                client: &f.client,
                profile: &f.profile,
                profile_name: "floor-read",
                chain_id: "stellar:testnet",
                tool_name: "stellar_pay",
                source: SOURCE,
                trustline_assets: &f.assets(),
            },
        )
        .await
        .unwrap()
        .unwrap();
        f.assert_source(&floor).await;
    }

    #[tokio::test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn shared_classic_floor_delegate_refusal_codes() {
        use super::classic_floor_cases::{Fixture, SOURCE};
        for (case, expected) in [
            ("readiness", "network.endpoint_not_ready"),
            ("deadline", "network.endpoint_not_ready"),
            ("read", "network.account_not_found"),
            ("missing-coverage", "account.unread"),
            ("old-coverage", "account.unread"),
            ("unknown-amounts", "account.unread"),
            ("covered", ""),
        ] {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let f = Fixture::new(case).await;
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
                std::time::Duration::from_millis(if case == "deadline" { 100 } else { 5000 }),
            );
            for tool_name in [
                "stellar_pay",
                "stellar_pay_commit",
                "stellar_claim",
                "stellar_claim_commit",
                "stellar_create_account",
                "stellar_trustline",
            ] {
                let result = classic_floor_source_requesting(
                    Some(&f.engine),
                    FloorRequest {
                        client: &f.client,
                        profile: &f.profile,
                        profile_name: "floor-read",
                        chain_id: "stellar:testnet",
                        tool_name,
                        source: SOURCE,
                        trustline_assets: &f.assets(),
                    },
                )
                .await;
                if case == "covered" {
                    f.assert_floor_boundaries(&result.unwrap().unwrap());
                } else {
                    let error = result.expect_err("a failed floor read must stop the delegate");
                    assert_eq!(error.code(), expected, "{case} {tool_name}");
                    assert_eq!(
                        floor_error_envelope(&error, "floor-test")
                            .error
                            .unwrap()
                            .code,
                        expected
                    );
                }
            }
        }
    }

    fn balance_floor_engine(tool: &str) -> PolicyEngineV1 {
        use stellar_agent_core::policy::v1::criteria::balance_floor::BalanceFloorCriterion;
        use stellar_agent_core::policy::v1::{PolicyDocument, PolicyRule, RuleMatch, ScopeId};
        PolicyEngineV1::new(
            PolicyDocument {
                version: 2,
                scope: ScopeId::AllProfiles,
                rules: vec![PolicyRule {
                    r#match: RuleMatch {
                        tool: tool.to_owned(),
                        chain: "*".to_owned(),
                    },
                    criteria: vec![Box::new(BalanceFloorCriterion::new(1))],
                    decision: Decision::Allow,
                    allow_opaque_signing: false,
                }],
                signature: None,
            },
            "floor-read".to_owned(),
        )
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn read_floor_source_propagates_non_policy_read_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let source = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        let rpc = crate::test_rpc::ClassicRpc::testnet(&[source]);
        rpc.report_health("unhealthy");
        let server = rpc.serve().await;
        let client = stellar_agent_network::StellarRpcClient::new(&server.uri()).unwrap();
        let profile = make_profile(
            PolicyEngineKind::V1,
            &format!("{OWNER_KEY_SERVICE_PREFIX}floor-err"),
        );
        let engine = balance_floor_engine("stellar_pay");

        let err = classic_floor_source(
            Some(&engine),
            &client,
            &profile,
            "floor-err",
            "stellar:testnet",
            "stellar_pay",
            source,
        )
        .await
        .expect_err("unhealthy endpoint must refuse the floor read");
        assert_eq!(err.code(), "network.endpoint_not_ready");
        let rendered = floor_error_envelope(&err, "pay").error.unwrap();
        assert_eq!(rendered.code, "network.endpoint_not_ready");
        assert!(
            !rendered.message.contains("denied by operator policy"),
            "{}",
            rendered.message
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn read_floor_source_honors_readiness_deadline() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let source = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(200))
                    .set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {"status": "healthy", "latestLedger": 1001, "oldestLedger": 1, "ledgerRetentionWindow": 1000}
                    })),
            )
            .mount(&server)
            .await;
        let client = stellar_agent_network::StellarRpcClient::new(&server.uri()).unwrap();
        let profile = make_profile(
            PolicyEngineKind::V1,
            &format!("{OWNER_KEY_SERVICE_PREFIX}floor-deadline"),
        );
        let engine = balance_floor_engine("stellar_pay");
        let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
            std::time::Duration::from_millis(20),
        );

        let err = classic_floor_source(
            Some(&engine),
            &client,
            &profile,
            "floor-deadline",
            "stellar:testnet",
            "stellar_pay",
            source,
        )
        .await
        .expect_err("delayed readiness check must exceed the readiness deadline");
        assert_eq!(err.code(), "network.endpoint_not_ready");
        assert!(
            err.to_string().contains("exceeded the readiness deadline"),
            "{err}"
        );
    }
}
