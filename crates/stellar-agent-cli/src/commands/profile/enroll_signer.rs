//! `stellar-agent profile enroll-signer`: import an operator-held ed25519
//! seed into the profile's MCP signer keyring entry.
//!
//! Every MCP fund-movement tool and the keyring-signing CLI verbs resolve their
//! signer via `signer_from_keyring(&profile.mcp_signer_default, …)`.  That entry
//! stores the seed as an `S…` ed25519 secret-key strkey, the exact form
//! `signer_from_keyring` parses back with `PrivateKey::from_string`.  Only this
//! command and `profile init`, through [`enroll`], write it; without it all MCP
//! signing fails.  The enrolled-signer loader reports `auth.enrolled_identity_unusable`
//! (`missing`) when the identity record is absent.  After the record passes
//! validation, a missing seed reports `auth.keyring_not_found`.  This command
//! reads the operator's S-strkey from a named environment variable, derives the
//! public address, and stores the S-strkey at the profile's
//! `mcp_signer_default` coordinate.
//!
//! # Account-as-identity
//!
//! The `mcp_signer_default` coordinate's `account` field is both the keyring
//! account name and the G-strkey identity that `signer_from_keyring` verifies
//! the loaded seed against.  `stellar-agent profile init` writes new profiles
//! with the literal placeholder account `"default"`, because the signer's
//! G-strkey is not known until a seed is enrolled.  Enrollment
//! classifies the coordinate from its RAW ON-DISK value
//! (`loader::read_signer_ref`), never from the environment-merged load, so a
//! transient `STELLAR_AGENT_*` overlay cannot influence what gets persisted
//! into the trust root. It resolves three cases:
//!
//! - **Placeholder** (`account` is exactly the literal `"default"`): this is
//!   the coordinate's first enrollment.  `loader::pin_signer_account` patches
//!   ONLY `mcp_signer_default.account` in the on-disk document to the derived
//!   G-strkey (every other line survives verbatim), BEFORE the keyring
//!   write, so `signer_from_keyring` resolves correctly the moment the
//!   profile is next loaded.  Persisting the account first keeps the flow
//!   convergent: if the process dies between the two writes, the account
//!   already equals the derived address, so re-running enroll-signer takes
//!   the "pinned" branch below and simply retries the keyring write.  The pin
//!   refuses with `profile.signer_already_pinned` when another command pinned
//!   a different address after this run read the coordinate, and with
//!   `io.profile_save` when the profile file cannot be saved.  Every
//!   local identity refusal precedes the pin. Later storage failures can leave
//!   a pinned account or an incomplete enrollment, as described below.
//! - **Pinned** (`account` parses as a G-strkey, set by a prior enrollment
//!   or by an operator who hand-edited the TOML): enrollment refuses unless
//!   the supplied seed derives to that exact address, printing the address to
//!   set `account` to.  A different secret can never silently redirect an
//!   already-established signer identity, and the profile TOML is never
//!   rewritten in this branch.
//! - **Malformed** (anything else: a typo'd or truncated strkey, an
//!   M-strkey, stray whitespace): refused with
//!   `enroll_signer.account_malformed` rather than treated as a placeholder:
//!   a broken pin is surfaced to the operator, never silently replaced.
//!
//! `EnrollSignerData::account_populated` reports which branch a given run took.
//!
//! # Identity record
//!
//! After the seed write, enrollment writes the signer identity record
//! with its profile and chain at the signer's service,
//! account `enrolled-identity`, and records a `signer_identity_enrolled` audit
//! row. Protected authorization reads the enrolled key from that record, never
//! from the seed. Success is reported only after the record is written. When
//! the record write fails, the seed and the pin stay as written, and the run
//! reports `profile.enroll_signer_identity_incomplete` with the remedy.
//!
//! A `--force` replacement removes the old record before it writes the seed.
//! If the removal succeeds and the seed write fails, the run reports the same
//! code and leaves the seed coordinate unchanged. A previous seed kept there
//! can be repaired with `--repair-identity` when it derives to the pin, or
//! replaced by a re-run with `--force`. With no previous seed, a plain re-run
//! enrolls. When the removal finds no record, a failed seed write keeps its
//! keyring error code.
//!
//! `--repair-identity` is that remedy. It classifies the one stored record
//! snapshot before reading the existing seed through the zeroizing keyring
//! loader, requires the seed to derive to the on-disk pin, and
//! writes only the identity record. A version 2 record is left unchanged only
//! when it names this profile, chain and pinned key; any other stored record
//! refuses. A version 1 record requires a new enrollment with `--force` on
//! standard testnet or `profile bind-signer` on a protected profile. The seed and the pin are never
//! written by a repair. Seed possession does not prove an owner binding.
//!
//! # Secret handling
//!
//! The environment is read once into a zeroizing snapshot. The shared ceremony
//! derives the public key from that snapshot, and enrollment writes those same
//! bytes to the platform keyring. Wallet seed memory follows the profile's mlock
//! setting; the input string itself is zeroizing, not memory-locked.
//! The seed is never returned, logged, or placed in the JSON envelope; only
//! the derived public address (G-strkey) and the keyring coordinate are
//! reported.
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
//!     "enrolled": true,
//!     "public_address": "G...",
//!     "keyring_service": "stellar-agent-signer-default",
//!     "keyring_account": "G...",
//!     "replaced": false,
//!     "account_populated": true,
//!     "identity_keyring_account": "enrolled-identity"
//!   },
//!   "request_id": "..."
//! }
//! ```
//!
//! A protected profile adds `next_steps` with the `bind-signer` command, and a
//! `--force` replacement adds `previous_address`.

use std::path::PathBuf;

use clap::Args;
use serde::Serialize;
use zeroize::Zeroizing;

use stellar_agent_core::audit_log::KeyPurpose;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{AuthError, InternalError, ValidationError, WalletError};
use stellar_agent_core::observability::{RedactedStrkey, redact_path_in_message};
use stellar_agent_core::profile::name::{bind_signer_command, shell_word};
use stellar_agent_core::profile::schema::{KeyringEntryRef, Profile, signer_identity_entry_ref};
use stellar_agent_core::profile::signer_identity::{
    SignerIdentityRecord, SignerIdentityRecordError,
};
use stellar_agent_core::profile::{loader, owner_key};
use stellar_agent_network::keyring::{
    KeyringOperation, init_platform_keyring_store, map_keyring_operation_error,
    read_keyring_string, signer_from_keyring, write_keyring_string,
};
use uuid::Uuid;

use crate::common::help;
use crate::common::profile_access::{
    injected_profile_load, profile_access_envelope, reconcile_loaded_profile,
};
use crate::common::signer_ceremony::resolve_software_signer_from_snapshot;
use crate::common::{render, resolve_profile_name};

use super::audit_emit::{emit_keyring_key_written, emit_signer_identity_enrolled};
use super::key_ops::{check_expected_address, probe_keyring_entry};

/// The literal placeholder account minted by `profile init` and the first-run
/// fallback. Only this exact value is populated at enrollment; any other
/// non-G-strkey value is refused as a malformed pin.
use stellar_agent_core::profile::schema::SIGNER_PLACEHOLDER_ACCOUNT as PLACEHOLDER_ACCOUNT;

/// The name the audit rows and the memory-lock warning of this command carry.
const ENROLL_SIGNER_TOOL: &str = "profile_enroll_signer";

/// The wire code of a signer identity that serves another profile or chain.
pub(super) const IDENTITY_BOUND_ELSEWHERE: &str = "enroll_signer.identity_bound_elsewhere";

/// The wire code of a seed that is already enrolled and may not be replaced.
pub(super) const ENTRY_EXISTS: &str = "enroll_signer.entry_exists";

/// The wire code of an enrollment that ends without an identity record.
pub(super) const IDENTITY_INCOMPLETE: &str = "profile.enroll_signer_identity_incomplete";

/// The options that enroll a key where none is stored. `SIGNER_SEED` stands for
/// the environment variable with the signer's secret key.
pub(super) const ENROLL_OPTIONS: &str = "--secret-env SIGNER_SEED";

/// The options that write the identity record of the stored key.
const REPAIR_OPTIONS: &str = "--repair-identity";

/// The `enroll-signer` command for `profile_name`, in backticks, as the messages
/// print it. The name is quoted for a POSIX shell.
pub(super) fn enroll_signer_command(profile_name: &str, options: &str) -> String {
    format!(
        "`stellar-agent profile enroll-signer --profile {} {options}`",
        shell_word(profile_name)
    )
}

/// The [`enroll_signer_command`] that replaces the stored key.
fn replace_signer_command(profile_name: &str) -> String {
    enroll_signer_command(profile_name, &format!("{ENROLL_OPTIONS} --force"))
}

/// The profile field a refused signer coordinate names.
const SIGNER_FIELD: &str = "mcp_signer_default";

/// Arguments for `stellar-agent profile enroll-signer`.
#[derive(Debug, Args)]
struct RawEnrollSignerArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    profile: Option<String>,

    /// Name of the environment variable that holds the secret key to store, never the key
    /// itself.
    #[arg(
        long,
        value_name = "VAR",
        required_unless_present = "repair_identity",
        conflicts_with = "repair_identity"
    )]
    secret_env: Option<String>,

    #[arg(long, value_name = "G_STRKEY", help = help::EXPECTED_ADDRESS)]
    expected_address: Option<String>,

    #[arg(long, default_value_t = false, conflicts_with = "repair_identity", help = help::REPLACE_KEY)]
    force: bool,

    /// Repair an enrollment that stopped halfway. Uses the stored key and changes neither key
    /// nor address.
    #[arg(long, default_value_t = false)]
    repair_identity: bool,
}

/// Parsed mode of `stellar-agent profile enroll-signer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EnrollSignerMode {
    /// Enroll a seed from the named environment variable, optionally replacing
    /// an existing entry (`--force`).
    Enroll {
        /// Name of the environment variable that holds the signer S-strkey.
        secret_env: String,
        /// Replace an already-enrolled entry.
        force: bool,
    },
    /// Write only the signer identity record of an existing enrollment.
    RepairIdentity,
}

/// Arguments for `stellar-agent profile enroll-signer`.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) struct EnrollSignerArgs {
    /// Profile whose MCP signer entry should be enrolled.
    pub(crate) profile: Option<String>,
    /// Expected signer public address (G-strkey).
    pub(crate) expected_address: Option<String>,
    /// Normal enrollment or identity-record repair mode.
    pub(crate) mode: EnrollSignerMode,
}

impl clap::Args for EnrollSignerArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        RawEnrollSignerArgs::augment_args(cmd)
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        RawEnrollSignerArgs::augment_args_for_update(cmd)
    }
}

impl clap::FromArgMatches for EnrollSignerArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        let raw = RawEnrollSignerArgs::from_arg_matches(matches)?;
        let mode = if raw.repair_identity {
            EnrollSignerMode::RepairIdentity
        } else {
            let secret_env = raw.secret_env.ok_or_else(|| {
                clap::Error::raw(
                    clap::error::ErrorKind::MissingRequiredArgument,
                    "--secret-env is required unless --repair-identity is given",
                )
            })?;
            EnrollSignerMode::Enroll {
                secret_env,
                force: raw.force,
            }
        };
        Ok(Self {
            profile: raw.profile,
            expected_address: raw.expected_address,
            mode,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

/// Success payload for the `enroll-signer` envelope.
#[derive(Debug, Serialize)]
pub(super) struct EnrollSignerData {
    /// Name of the profile whose signer was enrolled.
    profile: String,
    /// Always `true` on success.
    enrolled: bool,
    /// The G-strkey the enrolled seed derives to.
    pub(super) public_address: String,
    /// Keyring service coordinate the seed was written to.
    keyring_service: String,
    /// Keyring account coordinate the seed was written to (equals
    /// `public_address`).
    keyring_account: String,
    /// `true` when an existing entry was replaced (`--force`).
    replaced: bool,
    /// The public address the replaced entry resolved to, when a prior entry
    /// existed and its stored value could be parsed.  Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_address: Option<String>,
    /// `true` when the profile's on-disk `mcp_signer_default.account` was the
    /// literal placeholder `"default"` and this run pinned it to the derived
    /// public address (patching only that key in the profile file).  `false`
    /// when the account already pinned a G-strkey identity (see
    /// "Account-as-identity" in the module documentation).
    account_populated: bool,
    /// Keyring account of the signer identity record written beside the seed.
    identity_keyring_account: String,
    /// The owner ceremony needed before protected signing; absent on standard testnet.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    next_steps: Vec<String>,
}

/// Success payload for the `enroll-signer --repair-identity` envelope.
#[derive(Debug, Serialize)]
struct RepairIdentityData {
    /// Name of the profile whose identity record was repaired.
    profile: String,
    /// The pinned signer address the existing seed derives to.
    public_address: String,
    /// Keyring service of the identity record.
    keyring_service: String,
    /// Keyring account of the identity record.
    keyring_account: String,
    /// `true` when this run wrote the record; `false` when a matching record
    /// was already stored.
    written: bool,
}

/// Success payload of either mode, rendered as the payload itself.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum EnrollSignerOutcome {
    Enrolled(EnrollSignerData),
    Repaired(RepairIdentityData),
}

/// Runs `stellar-agent profile enroll-signer`.
///
/// Returns `0` on success, `1` on error.
///
/// # Panics
///
/// Never panics.
pub(crate) async fn run(args: &EnrollSignerArgs) -> i32 {
    run_with_dependencies(
        args,
        injected_profile_load,
        loader::read_signer_ref,
        loader::pin_signer_account,
        init_platform_keyring_store,
        |name| std::env::var(name),
        write_keyring_string,
        &mut std::io::stdout(),
    )
    .await
}

/// Enrollment with profile access, keyring initialization, the sole secret
/// snapshot acquisition, and output injected. Production uses the real environment read and
/// raw profile patch; tests can observe refusals against a temporary profile.
#[allow(
    clippy::too_many_arguments,
    reason = "each injected dependency is a seam the tests drive on its own"
)]
async fn run_with_dependencies<
    LoadProfile,
    ReadRawSignerRef,
    PinSigner,
    InitKeyring,
    ReadSecret,
    WriteIdentity,
>(
    args: &EnrollSignerArgs,
    load_profile: LoadProfile,
    read_raw_signer_ref: ReadRawSignerRef,
    pin_signer: PinSigner,
    init_keyring: InitKeyring,
    read_secret: ReadSecret,
    write_identity: WriteIdentity,
    out: &mut dyn std::io::Write,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
    ReadRawSignerRef: Fn(&str) -> Result<KeyringEntryRef, loader::ProfileLoadError>,
    PinSigner: Fn(&str, &str) -> Result<PathBuf, loader::ProfileSaveError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
    ReadSecret: Fn(&str) -> Result<String, std::env::VarError>,
    WriteIdentity: Fn(&KeyringEntryRef, &str) -> Result<(), WalletError>,
{
    // `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
    let resolved = resolve_profile_name(args.profile.as_deref());
    let outcome: Result<EnrollSignerOutcome, Envelope<()>> = async {
        // The reconciled profile drives protection requirements, wallet policy,
        // identity-chain checks, and audit context; signer coordinate
        // classification and pinning use the raw on-disk signer reference so
        // environment overlays cannot rewrite the persisted coordinate.
        // Reconciled in the CALLER of the injected loader: several test
        // closures ignore the name they are handed, so a check placed inside
        // one would be bypassed by every test that supplies it.
        let profile =
            reconcile_loaded_profile(load_profile(&resolved.name), &resolved).map_err(|e| {
                tracing::debug!(error = %e, "profile access refused");
                profile_access_envelope(&e)
            })?;
        let signer_ref = stored_signer_ref(&resolved.name, read_raw_signer_ref)?;
        check_signer_coordinate(&profile, &resolved.name, &signer_ref)?;
        let target = EnrollmentTarget {
            profile: &profile,
            profile_name: &resolved.name,
            signer_ref: &signer_ref,
            tool: ENROLL_SIGNER_TOOL,
        };
        match &args.mode {
            EnrollSignerMode::RepairIdentity => {
                check_repair_target(&target, args.expected_address.as_deref())?;
                init_keyring().map_err(|e| Envelope::err(&e))?;
                repair_identity(&target, write_identity)
                    .await
                    .map(EnrollSignerOutcome::Repaired)
            }
            EnrollSignerMode::Enroll { secret_env, force } => {
                let signer =
                    signer_from_secret_env(secret_env, read_secret, &profile, ENROLL_SIGNER_TOOL)
                        .await
                        .map_err(|e| Envelope::err(&e))?;
                // Refuses a mismatch before any write.
                check_expected_address(
                    "enroll_signer",
                    args.expected_address.as_deref(),
                    &signer.address,
                    &format!("the seed in '{secret_env}'"),
                )?;
                check_signer_account(&target, &signer.address)?;
                init_keyring().map_err(|e| Envelope::err(&e))?;
                enroll(&target, signer, *force, pin_signer, write_identity)
                    .await
                    .map(EnrollSignerOutcome::Enrolled)
            }
        }
    }
    .await;
    match outcome {
        Ok(data) => render::write_envelope(out, &Envelope::ok(data), 0),
        Err(refusal) => render::write_envelope(out, &refusal, 1),
    }
}

/// The profile an enrollment or a repair works on, and the name its audit rows
/// carry.
pub(super) struct EnrollmentTarget<'a> {
    /// The loaded or just written profile.
    pub(super) profile: &'a Profile,
    /// The name of the profile file.
    pub(super) profile_name: &'a str,
    /// The signer reference as [`stored_signer_ref`] read it from the file.
    pub(super) signer_ref: &'a KeyringEntryRef,
    /// The command the audit rows name.
    pub(super) tool: &'static str,
}

/// A signer secret that parses, with the key and the address it derives to.
///
/// It implements no `Debug`, so the secret cannot reach a log through it.
pub(super) struct CheckedSigner {
    secret: Zeroizing<String>,
    public_key: [u8; 32],
    address: String,
}

/// Derives the key of `secret` under the wallet settings of `profile`.
///
/// Enrollment persists the same zeroizing input that is checked here. `tool`
/// is the command that runs. The warning about a refused memory lock names it.
///
/// # Errors
///
/// `ValidationError::SecretEnvInvalid` for a value that is no S-strkey, and
/// the refusals of the wallet unlock.
pub(super) async fn check_signer_secret(
    secret: Zeroizing<String>,
    profile: &Profile,
    tool: &str,
) -> Result<CheckedSigner, WalletError> {
    let outcome = resolve_software_signer_from_snapshot(&secret, tool, profile).await?;
    Ok(CheckedSigner {
        secret,
        public_key: outcome.public_key.0,
        address: outcome.public_key.to_string().to_string(),
    })
}

/// Reads the signer secret from the variable `secret_env` once and checks it.
///
/// # Errors
///
/// `ValidationError::SecretEnvNotSet` for a variable that is not set or not
/// readable as text, and the errors of [`check_signer_secret`].
pub(super) async fn signer_from_secret_env(
    secret_env: &str,
    read_secret: impl Fn(&str) -> Result<String, std::env::VarError>,
    profile: &Profile,
    tool: &str,
) -> Result<CheckedSigner, WalletError> {
    let secret = read_secret(secret_env)
        .map(Zeroizing::new)
        .map_err(|_| WalletError::Validation(ValidationError::SecretEnvNotSet))?;
    check_signer_secret(secret, profile, tool).await
}

/// Reads the signer reference of the stored profile file.
///
/// Classification (placeholder or pinned) and the pin operate on the stored
/// document alone: a `STELLAR_AGENT_MCP_SIGNER_DEFAULT` environment overlay can
/// redirect a load, but must never influence what enrollment persists into the
/// trust root.
pub(super) fn stored_signer_ref(
    profile_name: &str,
    read_raw_signer_ref: impl Fn(&str) -> Result<KeyringEntryRef, loader::ProfileLoadError>,
) -> Result<KeyringEntryRef, Envelope<()>> {
    read_raw_signer_ref(profile_name).map_err(|error| {
        let refusal = match error {
            loader::ProfileLoadError::DeletionPending { .. } => error.to_validation_error(),
            loader::ProfileLoadError::NotFound => ValidationError::ProfileNotFound,
            // An unreadable or malformed stored document is operator-correctable
            // input, not a wallet defect, so it stays in the validation class
            // with its cause carried, following the same rule as a profile load.
            e => ValidationError::ConfigInvalid {
                component: "profile",
                reason: redact_path_in_message(&format!(
                    "failed to read the on-disk signer reference for profile \
                     '{profile_name}': {e}"
                )),
            },
        };
        Envelope::<()>::err(&WalletError::Validation(refusal))
    })
}

/// Refuses a coordinate no signer may be enrolled at.
fn check_signer_coordinate(
    profile: &Profile,
    profile_name: &str,
    signer_ref: &KeyringEntryRef,
) -> Result<(), Envelope<()>> {
    owner_key::refuse_reserved_key_coordinate(signer_ref, SIGNER_FIELD)
        .map_err(|e| Envelope::<()>::err(&e))?;
    if profile.protection_requirements().is_protected()
        && signer_ref.service != KeyringEntryRef::default_signer(profile_name).service
    {
        return Err(Envelope::<()>::err_raw(
            "enroll_signer.coordinate_not_canonical",
            "enrollment for a profile with mainnet protections requires the profile's canonical signer service",
        ));
    }
    Ok(())
}

/// Refuses a repair of a profile that pins no signer address, or another one
/// than `--expected-address`.
fn check_repair_target(
    target: &EnrollmentTarget<'_>,
    expected_address: Option<&str>,
) -> Result<(), Envelope<()>> {
    let EnrollmentTarget {
        profile_name,
        signer_ref,
        ..
    } = target;
    if signer_ref.is_signer_placeholder()
        || stellar_strkey::ed25519::PublicKey::from_string(&signer_ref.account).is_err()
    {
        return Err(Envelope::<()>::err_raw(
            "enroll_signer.repair_unpinned",
            format!(
                "profile '{profile_name}' pins no signer address at \
                 `mcp_signer_default.account`, so there is no enrollment to repair. Enroll the \
                 signer with {}.",
                enroll_signer_command(profile_name, ENROLL_OPTIONS)
            ),
        ));
    }
    check_expected_address(
        "enroll_signer",
        expected_address,
        &signer_ref.account,
        "the pinned signer",
    )
}

/// Refuses a signer whose address the stored account does not allow.
///
/// See "Account-as-identity" in the module documentation, evaluated on the RAW
/// on-disk value: the literal placeholder `"default"` (the value `profile init`
/// and the first-run fallback mint) is populated; a valid G-strkey is a pinned
/// identity (refuse on mismatch, never rewrite); any other value is a malformed
/// pin and is refused rather than replaced.
fn check_signer_account(
    target: &EnrollmentTarget<'_>,
    derived_g: &str,
) -> Result<(), Envelope<()>> {
    let EnrollmentTarget {
        profile_name,
        signer_ref,
        ..
    } = target;
    let account_is_pinned_identity =
        stellar_strkey::ed25519::PublicKey::from_string(&signer_ref.account).is_ok();

    if account_is_pinned_identity && signer_ref.account != derived_g {
        return Err(Envelope::<()>::err_raw(
            "enroll_signer.account_identity_mismatch",
            format!(
                "profile '{profile_name}' enrolls the MCP signer at account '{}', but the \
                 supplied seed derives to '{derived_g}'. Set the profile's mcp_signer_default \
                 account to '{derived_g}' (or supply the seed whose address is '{}') and \
                 re-run; no entry was written.",
                signer_ref.account, signer_ref.account
            ),
        ));
    }

    if !account_is_pinned_identity && !signer_ref.is_signer_placeholder() {
        return Err(Envelope::<()>::err_raw(
            "enroll_signer.account_malformed",
            format!(
                "profile '{profile_name}' names a mcp_signer_default account that is \
                 neither the placeholder '{PLACEHOLDER_ACCOUNT}' nor a valid G-strkey; a \
                 malformed pin is refused rather than replaced. Set the profile's \
                 mcp_signer_default account to '{PLACEHOLDER_ACCOUNT}' (to enroll fresh) or to \
                 the signer's G-strkey, then re-run; no entry was written and the profile was \
                 not modified."
            ),
        ));
    }
    Ok(())
}

/// Reads the identity record at the signer service of `target` and refuses one
/// that is bound to another profile or chain.
///
/// Runs before seed access, a deletion or a write.
fn stored_identity(
    target: &EnrollmentTarget<'_>,
) -> Result<Option<Result<SignerIdentityRecord, SignerIdentityRecordError>>, Envelope<()>> {
    let stored = read_keyring_string(&signer_identity_entry_ref(target.signer_ref))
        .map_err(|e| Envelope::<()>::err(&e))?;
    let identity = stored.as_deref().map(SignerIdentityRecord::parse);
    if let Some(Ok(record)) = &identity
        && record.binding.as_ref().is_some_and(|binding| {
            binding.profile != target.profile_name || binding.chain != target.profile.chain_id
        })
    {
        return Err(Envelope::<()>::err_raw(
            IDENTITY_BOUND_ELSEWHERE,
            "the signer identity serves another profile or chain",
        ));
    }
    Ok(identity)
}

/// Enrolls `signer` for `target`: the pin, the seed, the identity record and
/// their audit rows.
///
/// The keyring store must be initialized. An existing seed is replaced only
/// with `force`.
///
/// # Errors
///
/// The refusal envelope to print. Refusals before the pin change nothing.
pub(super) async fn enroll<PinSigner, WriteIdentity>(
    target: &EnrollmentTarget<'_>,
    signer: CheckedSigner,
    force: bool,
    pin_signer: PinSigner,
    write_identity: WriteIdentity,
) -> Result<EnrollSignerData, Envelope<()>>
where
    PinSigner: Fn(&str, &str) -> Result<PathBuf, loader::ProfileSaveError>,
    WriteIdentity: Fn(&KeyringEntryRef, &str) -> Result<(), WalletError>,
{
    let EnrollmentTarget {
        profile,
        profile_name,
        signer_ref,
        tool,
    } = *target;
    let CheckedSigner {
        secret,
        public_key,
        address,
    } = signer;
    stored_identity(target)?;
    let account_populated = signer_ref.is_signer_placeholder();

    let entry_ref = KeyringEntryRef::new(signer_ref.service.clone(), address.clone());

    // ── Overwrite protection ──────────────────────────────────────────────────
    // The probe retrieves the value to test for existence; for an
    // already-enrolled entry that is a live S-strkey. `keyring_core` 1.0.0
    // has no non-retrieving probe, so wrap the retrieved secret in
    // `Zeroizing` to clear the heap allocation instead of dropping a plain
    // `String`.
    let (entry, existing_present) = probe_keyring_entry(
        &entry_ref,
        |existing| drop(Zeroizing::new(existing)),
        |detail| tracing::debug!("enroll-signer: {detail}"),
    )
    .map_err(|e| Envelope::<()>::err(&e))?;

    if existing_present && !force {
        // The repair refuses a profile that pins no signer address.
        let repair = if account_populated {
            String::new()
        } else {
            format!(
                " After an interrupted enrollment, run {} to write what is missing for the stored \
                 key.",
                enroll_signer_command(profile_name, REPAIR_OPTIONS)
            )
        };
        return Err(Envelope::<()>::err_raw(
            ENTRY_EXISTS,
            format!(
                "an entry is already enrolled at keyring service '{}' account '{}'.{repair} \
                 To replace the stored key, run {}.",
                entry_ref.service,
                entry_ref.account,
                replace_signer_command(profile_name),
            ),
        ));
    }

    // Derive the address the replaced entry resolves to for the envelope. Reuses
    // the real keyring consumer path; addresses only, never the seed.
    let previous_address: Option<String> = if existing_present {
        match keyring_seed_public_key(&entry_ref, &entry_ref.account).await {
            Ok(pk) => Some(pk.to_string().to_string()),
            Err(WalletError::Auth(AuthError::SignerKeyMismatch { got, .. })) => Some(got),
            Err(_) => None,
        }
    } else {
        None
    };

    // Every local input and identity refusal, including an unset secret
    // variable, precedes the pin and leaves the profile unmodified. The pin
    // precedes the keyring write so a failed write leaves the pinned address
    // and a re-run retries that write; later storage failures (identity
    // deletion, seed write, or identity write) leave the pin in place.
    // Only `mcp_signer_default.account` changes in the stored document.
    if account_populated {
        pin_signer(profile_name, &address).map_err(|e| {
            Envelope::<()>::err(&e.to_wallet_error(&format!(
                "failed to persist the derived signer address into profile '{profile_name}'"
            )))
        })?;
    }

    // A replacement removes the old identity before changing the seed, so a
    // partial enrollment leaves no record naming a different seed.
    let identity_ref = signer_identity_entry_ref(&entry_ref);
    let mut identity_removed = false;
    if force {
        let deletion = keyring_core::Entry::new(&identity_ref.service, &identity_ref.account)
            .and_then(|entry| entry.delete_credential());
        match deletion {
            Ok(()) => identity_removed = true,
            Err(keyring_core::Error::NoEntry) => {}
            Err(error) => {
                return Err(Envelope::<()>::err(&map_keyring_operation_error(
                    &error,
                    KeyringOperation::Write,
                    &identity_ref.service,
                )));
            }
        }
    }

    // ── Write the S-strkey verbatim to the keyring coordinate ─────────────────
    let written = entry.set_password(&secret);
    drop(secret);
    if let Err(e) = written {
        tracing::debug!("enroll-signer: set_password failed");
        // Classify the write failure: a non-interactive Windows session must
        // surface as auth.keyring_interactive_session_required, not "not
        // found".
        let error = map_keyring_operation_error(&e, KeyringOperation::Write, &entry_ref.service);
        return Err(if identity_removed {
            identity_removed_before_failed_seed(
                profile_name,
                &entry_ref,
                &identity_ref,
                existing_present,
                &error,
            )
        } else {
            Envelope::<()>::err(&error)
        });
    }

    let request_id = Uuid::new_v4().to_string();
    emit_keyring_key_written(
        profile,
        profile_name,
        tool,
        KeyPurpose::McpSignerSeed,
        &entry_ref,
        Some(RedactedStrkey::from_full(&address)),
        &request_id,
    );

    // ── The identity record beside the seed ───────────────────────────────────
    // The seed and the pin are committed. A failed record write leaves both,
    // and the operator writes the record alone with `--repair-identity`.
    let rendered = render_identity(&SignerIdentityRecord::agent(
        public_key,
        profile_name,
        profile.chain_id,
    ))?;
    write_identity(&identity_ref, &rendered).map_err(|error| {
        tracing::debug!(error = %error, "enroll-signer: identity record write failed");
        identity_incomplete(profile_name, &entry_ref, &identity_ref, &error)
    })?;
    emit_signer_identity_enrolled(
        profile,
        profile_name,
        tool,
        &identity_ref,
        RedactedStrkey::from_full(&address),
        &request_id,
    );

    // Info-level log omits the address and coordinate to avoid leaking operator
    // topology; the JSON envelope carries the full detail.
    tracing::info!("MCP signer enrolled for profile '{profile_name}'");
    Ok(EnrollSignerData {
        profile: profile_name.to_owned(),
        enrolled: true,
        public_address: address,
        keyring_service: entry_ref.service,
        keyring_account: entry_ref.account,
        replaced: existing_present,
        previous_address,
        account_populated,
        identity_keyring_account: identity_ref.account,
        next_steps: if profile.protection_requirements().is_protected() {
            vec![bind_signer_command(profile_name)]
        } else {
            Vec::new()
        },
    })
}

/// The public key the seed stored at `entry_ref` derives to, loaded through the
/// zeroizing keyring loader, which refuses a seed that does not derive to
/// `expected`. Public key only, never the seed.
async fn keyring_seed_public_key(
    entry_ref: &KeyringEntryRef,
    expected: &str,
) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
    // `KeyringSignHandle::public_key` returns the cached derived public key
    // synchronously and infallibly.
    signer_from_keyring(entry_ref, expected)
        .await
        .map(|handle| handle.public_key())
}

/// The stored form of the owner-free record `record`.
fn render_identity(record: &SignerIdentityRecord) -> Result<String, Envelope<()>> {
    record.render().map_err(|error| {
        Envelope::<()>::err(&WalletError::Internal(InternalError::UnexpectedState {
            detail: format!("the signer identity record cannot be rendered: {error}"),
        }))
    })
}

/// The partial-enrollment refusal: the seed and the pin are written, the
/// identity record is not.
fn identity_incomplete(
    profile_name: &str,
    seed_ref: &KeyringEntryRef,
    identity_ref: &KeyringEntryRef,
    error: &WalletError,
) -> Envelope<()> {
    Envelope::<()>::err_raw(
        IDENTITY_INCOMPLETE,
        format!(
            "the signer seed of profile '{profile_name}' is enrolled at keyring service '{}' \
             account '{}', but its identity record at account '{}' could not be written ({}). \
             The seed and the pin are kept. Run {} to write the record.",
            seed_ref.service,
            seed_ref.account,
            identity_ref.account,
            error.code(),
            enroll_signer_command(profile_name, REPAIR_OPTIONS),
        ),
    )
}

/// The refusal of a `--force` replacement whose seed write failed after the
/// identity record was removed: the record is gone, the seed coordinate holds
/// what it held before, and the remedy depends on whether that is a seed.
///
/// The code is `profile.enroll_signer_identity_incomplete`, as for a failed
/// record write, because the run ends with no identity record; the message
/// carries the code of the keyring failure.
fn identity_removed_before_failed_seed(
    profile_name: &str,
    seed_ref: &KeyringEntryRef,
    identity_ref: &KeyringEntryRef,
    previous_seed_kept: bool,
    error: &WalletError,
) -> Envelope<()> {
    let state = if previous_seed_kept {
        format!(
            "The previous seed is kept. Re-run with `--force` to replace it, or run {} \
             to write the record for the kept seed when it derives to the pinned address.",
            enroll_signer_command(profile_name, REPAIR_OPTIONS)
        )
    } else {
        "No seed was stored there. Re-run the command to enroll the seed.".to_owned()
    };
    Envelope::<()>::err_raw(
        IDENTITY_INCOMPLETE,
        format!(
            "the replacement seed of profile '{profile_name}' could not be written to keyring \
             service '{}' account '{}' ({}). The identity record at account '{}' was removed \
             before the write. {state}",
            seed_ref.service,
            seed_ref.account,
            error.code(),
            identity_ref.account,
        ),
    )
}

/// Writes the identity record of an existing enrollment, as
/// `--repair-identity` asks.
///
/// The on-disk pin must name a G-strkey, and the seed stored at that
/// coordinate must derive to it. A version 2 record that names this profile,
/// chain and pinned key is left as it is; any other stored record refuses.
/// Writes only the record.
async fn repair_identity<WriteIdentity>(
    target: &EnrollmentTarget<'_>,
    write_identity: WriteIdentity,
) -> Result<RepairIdentityData, Envelope<()>>
where
    WriteIdentity: Fn(&KeyringEntryRef, &str) -> Result<(), WalletError>,
{
    let EnrollmentTarget {
        profile,
        profile_name,
        signer_ref,
        tool,
    } = *target;
    let existing_identity = stored_identity(target)?;
    if let Some(Ok(record)) = &existing_identity
        && record.binding.is_none()
    {
        let remedy = if profile.protection_requirements().is_protected() {
            format!(
                "a version 1 record needs `{}`",
                bind_signer_command(profile_name)
            )
        } else {
            format!(
                "a version 1 record needs a new enrollment: {}",
                replace_signer_command(profile_name)
            )
        };
        return Err(Envelope::<()>::err_raw(
            "enroll_signer.identity_conflict",
            remedy,
        ));
    }

    let pinned = &signer_ref.account;
    let identity_ref = signer_identity_entry_ref(signer_ref);
    if let Some(stored) = &existing_identity
        && !stored
            .as_ref()
            .is_ok_and(|record| record.public_key_strkey() == *pinned)
    {
        return Err(Envelope::<()>::err_raw(
            "enroll_signer.identity_conflict",
            format!(
                "keyring service '{}' account '{}' holds an identity record that \
                 does not name the pinned signer {pinned} as the agent key; the \
                 repair writes nothing. Remove that entry, then run the repair again.",
                identity_ref.service, identity_ref.account
            ),
        ));
    }

    let derived_key = keyring_seed_public_key(signer_ref, pinned)
        .await
        .map_err(|e| Envelope::<()>::err(&e))?;
    let derived = derived_key.to_string().to_string();
    let written = existing_identity.is_none();
    if written {
        let rendered = render_identity(&SignerIdentityRecord::agent(
            derived_key.0,
            profile_name,
            profile.chain_id,
        ))?;
        write_identity(&identity_ref, &rendered).map_err(|e| Envelope::<()>::err(&e))?;
        emit_signer_identity_enrolled(
            profile,
            profile_name,
            tool,
            &identity_ref,
            RedactedStrkey::from_full(&derived),
            &Uuid::new_v4().to_string(),
        );
    }
    tracing::info!("signer identity record repaired for profile '{profile_name}'");
    Ok(RepairIdentityData {
        profile: profile_name.to_owned(),
        public_address: derived,
        keyring_service: identity_ref.service,
        keyring_account: identity_ref.account,
        written,
    })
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
        reason = "test-only assertions"
    )]

    use keyring_core::Entry as KeyringEntry;
    use serial_test::serial;
    use stellar_agent_test_support::keyring_mock;

    use super::*;

    const SIGNER_SERVICE: &str = "stellar-agent-signer-enroll-test";

    /// Deterministic `(S-strkey, derived G-strkey)` for a fixed 32-byte seed.
    fn seed_material(seed: [u8; 32]) -> (String, String) {
        let s_strkey = stellar_strkey::ed25519::PrivateKey(seed)
            .as_unredacted()
            .to_string()
            .to_string();
        let verifying = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        let g = stellar_strkey::ed25519::PublicKey(verifying.to_bytes())
            .to_string()
            .to_string();
        (s_strkey, g)
    }

    /// Builds an in-memory testnet profile whose `mcp_signer_default` account is
    /// `account`, under the test signer service.
    fn profile_with_signer_account(account: &str) -> Profile {
        Profile::builder_testnet_named(
            "enroll-signer-test",
            SIGNER_SERVICE,
            account,
            "stellar-agent-nonce-enroll-test",
            "enroll-signer-test",
        )
        .build()
    }

    fn identity_profile(account: &str, posture: u8) -> Profile {
        let signer_service = "stellar-agent-signer-enroll-signer-test";
        let nonce_service = "stellar-agent-nonce-enroll-signer-test";
        let mut profile = if posture == 2 {
            Profile::builder_mainnet_named(
                "enroll-signer-test",
                "https://rpc.example.invalid",
                signer_service,
                account,
                nonce_service,
                "default",
            )
            .build()
        } else {
            Profile::builder_testnet_named(
                "enroll-signer-test",
                signer_service,
                account,
                nonce_service,
                "default",
            )
            .protections(
                (posture == 1)
                    .then_some(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent),
            )
            .build()
        };
        profile.wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::False;
        profile
    }

    use crate::common::test_support::{EnvGuard, obstruct_profile_write};

    fn args(secret_env: &str, expected: Option<&str>, force: bool) -> EnrollSignerArgs {
        EnrollSignerArgs {
            profile: Some("enroll-signer-test".to_owned()),
            expected_address: expected.map(str::to_owned),
            mode: EnrollSignerMode::Enroll {
                secret_env: secret_env.to_owned(),
                force,
            },
        }
    }

    fn unique_var(tag: &str) -> String {
        format!("ENROLL_SIGNER_TEST_{tag}_{}", std::process::id())
    }

    #[tokio::test]
    #[serial]
    async fn a_refused_signer_pin_keeps_its_code() {
        type Pin = fn(&str, &str) -> Result<PathBuf, loader::ProfileSaveError>;
        fn deletion_pending() -> loader::ProfileLoadError {
            loader::ProfileLoadError::DeletionPending {
                record: "enroll-signer-test.delete.json".into(),
            }
        }
        // `None` refuses the read before the pin. The third column is the message
        // of a failed save.
        let pins: [(Option<Pin>, &str, Option<&str>); 6] = [
            (None, "profile.deletion_pending", None),
            (
                Some(|_, _| Err(deletion_pending().into())),
                "profile.deletion_pending",
                None,
            ),
            (
                Some(|_, _| Err(loader::ProfileSaveError::Busy)),
                "profile.busy",
                None,
            ),
            (
                Some(|_, _| Err(loader::ProfileSaveError::SignerAlreadyPinned)),
                "profile.signer_already_pinned",
                None,
            ),
            (
                Some(|_, _| Err(loader::ProfileLoadError::NotFound.into())),
                "validation.profile_not_found",
                None,
            ),
            (
                Some(|name, account| {
                    obstruct_profile_write(&loader::default_profile_dir().unwrap(), name);
                    loader::pin_signer_account(name, account)
                }),
                "io.profile_save",
                Some(
                    "io (profile save): failed to persist the derived signer address into \
                     profile 'enroll-signer-test': the lock file `<name>.profile.lock` of the \
                     profile cannot be used: invalid input parameter",
                ),
            ),
        ];
        for (pin, code, message) in pins {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            keyring_mock::install().unwrap();
            let (secret, _) = seed_material([0x71; 32]);
            let profile = profile_with_signer_account("default");
            loader::save_to_dir(
                "enroll-signer-test",
                &profile,
                &loader::default_profile_dir().unwrap(),
            )
            .unwrap();
            let mutations = keyring_mock::record_mutations().unwrap();
            let mut out = Vec::new();
            let status = run_with_dependencies(
                &args("UNUSED", None, false),
                |_| Ok(profile.clone()),
                |_| {
                    if pin.is_none() {
                        Err(deletion_pending())
                    } else {
                        Ok(profile.mcp_signer_default.clone())
                    }
                },
                |name, account| pin.unwrap()(name, account),
                || Ok(()),
                |_| Ok(secret.clone()),
                write_keyring_string,
                &mut out,
            )
            .await;
            assert_eq!(status, 1);
            let refusal = render::single_json_document(&out);
            assert_eq!(refusal["error"]["code"], code);
            if let Some(message) = message {
                assert_eq!(refusal["error"]["message"], message);
            }
            assert!(mutations.mutations().is_empty());
        }
    }

    #[tokio::test]
    #[serial]
    async fn enrollment_persists_the_validated_seed_snapshot() {
        for posture in 0..3 {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let (candidate, address) = seed_material([0x71; 32]);
            let (other, _) = seed_material([0x72; 32]);
            let var = unique_var("SNAPSHOT");
            let _env = EnvGuard::set(var.clone(), &other);
            for (force, second) in [false, true]
                .into_iter()
                .flat_map(|force| (0..3).map(move |second| (force, second)))
            {
                keyring_mock::install().unwrap();
                let profile = identity_profile("default", posture);
                let dir = tempfile::tempdir().unwrap();
                loader::save_to_dir("enroll-signer-test", &profile, dir.path()).unwrap();
                if force {
                    let target =
                        KeyringEntryRef::new(&profile.mcp_signer_default.service, &address);
                    write_keyring_string(&target, &other).unwrap();
                    write_keyring_string(
                        &signer_identity_entry_ref(&target),
                        &SignerIdentityRecord::agent(
                            stellar_strkey::ed25519::PublicKey::from_string(&address)
                                .unwrap()
                                .0,
                            "enroll-signer-test",
                            profile.chain_id,
                        )
                        .render()
                        .unwrap(),
                    )
                    .unwrap();
                }
                let reads = std::cell::Cell::new(0);
                let mut output = Vec::new();
                let status = run_with_dependencies(
                    &args(&var, None, force),
                    |_| Ok(profile.clone()),
                    |name| loader::read_signer_ref_on_disk(name, dir.path()),
                    |name, account| loader::pin_signer_account_on_disk(name, dir.path(), account),
                    || Ok(()),
                    |_| {
                        reads.set(reads.get() + 1);
                        if reads.get() == 1 {
                            Ok(candidate.clone())
                        } else {
                            match second {
                                0 => Ok(other.clone()),
                                1 => Ok("invalid second snapshot".to_owned()),
                                _ => Err(std::env::VarError::NotPresent),
                            }
                        }
                    },
                    write_keyring_string,
                    &mut output,
                )
                .await;
                assert_eq!(status, 0);
                assert_eq!(reads.get(), 1);
                assert_eq!(
                    render::single_json_document(&output)["data"]["public_address"],
                    address
                );
                let pinned =
                    loader::read_signer_ref_on_disk("enroll-signer-test", dir.path()).unwrap();
                assert_eq!(pinned.account, address);
                let stored = Zeroizing::new(
                    KeyringEntry::new(&pinned.service, &pinned.account)
                        .unwrap()
                        .get_password()
                        .unwrap(),
                );
                assert!(
                    *stored == candidate,
                    "only the validated input may be stored"
                );
                assert_eq!(
                    keyring_seed_public_key(&pinned, &address)
                        .await
                        .unwrap()
                        .to_string()
                        .to_string(),
                    address
                );
                let record = read_keyring_string(&signer_identity_entry_ref(&pinned))
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    SignerIdentityRecord::parse(&record)
                        .unwrap()
                        .public_key_strkey(),
                    address
                );
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_malformed() {
        repair_public_identity_case("malformed").await;
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_foreign_profile() {
        repair_public_identity_case("foreign_profile").await;
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_foreign_chain() {
        repair_public_identity_case("foreign_chain").await;
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_malformed_key() {
        repair_public_identity_case("malformed_key").await;
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_legacy() {
        repair_public_identity_case("legacy").await;
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_absent() {
        repair_public_identity_case("absent").await;
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_matching() {
        repair_public_identity_case("matching").await;
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_absent_wrong_seed() {
        repair_public_identity_case("absent_wrong_seed").await;
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_matching_wrong_seed() {
        repair_public_identity_case("matching_wrong_seed").await;
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_unsupported_version() {
        repair_public_identity_case("unsupported_version").await;
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_unsupported_role() {
        repair_public_identity_case("unsupported_role").await;
    }

    #[tokio::test]
    #[serial]
    async fn repair_public_identity_wrong_key() {
        repair_public_identity_case("wrong_key").await;
    }

    async fn repair_public_identity_case(case: &str) {
        use std::cell::Cell;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        for posture in 0..3 {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let (seed, address) = seed_material([0x73; 32]);
            let profile = identity_profile(&address, posture);
            let public = stellar_strkey::ed25519::PublicKey::from_string(&address)
                .unwrap()
                .0;
            let matching =
                SignerIdentityRecord::agent(public, "enroll-signer-test", profile.chain_id)
                    .render()
                    .unwrap();
            let record = match case {
                "malformed" => Some("malformed".to_owned()),
                "unsupported_version" => Some(format!(
                    r#"{{"v":3,"public_key":"{address}","role":"agent"}}"#
                )),
                "unsupported_role" => Some(format!(
                    r#"{{"v":1,"public_key":"{address}","role":"other"}}"#
                )),
                "malformed_key" => {
                    Some(r#"{"v":1,"public_key":"invalid","role":"agent"}"#.to_owned())
                }
                "legacy" => Some(format!(
                    r#"{{"v":1,"public_key":"{address}","role":"agent"}}"#
                )),
                "wrong_key" => Some(
                    SignerIdentityRecord::agent([0x74; 32], "enroll-signer-test", profile.chain_id)
                        .render()
                        .unwrap(),
                ),
                "foreign_profile" => Some(
                    SignerIdentityRecord::agent(public, "another-profile", profile.chain_id)
                        .render()
                        .unwrap(),
                ),
                "foreign_chain" => Some(
                    SignerIdentityRecord::agent(
                        public,
                        "enroll-signer-test",
                        if profile.chain_id.is_mainnet() {
                            stellar_agent_core::profile::caip2::Caip2::Testnet
                        } else {
                            stellar_agent_core::profile::caip2::Caip2::Mainnet
                        },
                    )
                    .render()
                    .unwrap(),
                ),
                "absent" | "absent_wrong_seed" => None,
                "matching" | "matching_wrong_seed" => Some(matching.clone()),
                _ => panic!("unknown repair case"),
            };
            let permits_seed = matches!(
                case,
                "absent" | "matching" | "absent_wrong_seed" | "matching_wrong_seed"
            );
            {
                let reads = Arc::new(AtomicUsize::new(0));
                let observed = Arc::clone(&reads);
                keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                    &profile.mcp_signer_default.service,
                    &address,
                    Arc::new(move || {
                        observed.fetch_add(1, Ordering::SeqCst);
                    }),
                )])
                .unwrap();
                let identity = signer_identity_entry_ref(&profile.mcp_signer_default);
                if let Some(record) = &record {
                    write_keyring_string(&identity, record).unwrap();
                }
                let stored_seed = if case.ends_with("wrong_seed") {
                    seed_material([0x75; 32]).0
                } else {
                    seed.clone()
                };
                write_keyring_string(&profile.mcp_signer_default, &stored_seed).unwrap();
                let constructions = Arc::new(AtomicUsize::new(0));
                let guard = keyring_mock::count_entry_constructions(
                    &profile.mcp_signer_default.service,
                    &address,
                    constructions.clone(),
                );
                let writes = Cell::new(0);
                let mut output = Vec::new();
                let status = run_with_dependencies(
                    &repair_args(),
                    |_| Ok(profile.clone()),
                    raw_ref_of(&profile),
                    pin_signer_must_not_be_called,
                    || Ok(()),
                    |_| panic!("repair reads no candidate"),
                    |entry, value| {
                        writes.set(writes.get() + 1);
                        write_keyring_string(entry, value)
                    },
                    &mut output,
                )
                .await;
                let success = matches!(case, "absent" | "matching");
                assert_eq!(status, i32::from(!success), "{case} posture={posture}");
                let envelope = render::single_json_document(&output);
                if success {
                    assert_eq!(envelope["data"]["written"], case == "absent");
                } else {
                    assert_eq!(
                        envelope["error"]["code"],
                        match case {
                            "foreign_profile" | "foreign_chain" =>
                                "enroll_signer.identity_bound_elsewhere",
                            "absent_wrong_seed" | "matching_wrong_seed" =>
                                "auth.signer_key_mismatch",
                            _ => "enroll_signer.identity_conflict",
                        },
                        "{case} posture={posture}"
                    );
                }
                assert_eq!(
                    reads.load(Ordering::SeqCst),
                    usize::from(permits_seed),
                    "{case}"
                );
                assert_eq!(
                    constructions.load(Ordering::SeqCst),
                    usize::from(permits_seed),
                    "{case}"
                );
                assert_eq!(writes.get(), usize::from(case == "absent"), "{case}");
                drop(guard);
                assert_eq!(
                    read_keyring_string(&identity).unwrap(),
                    if case == "absent" {
                        Some(matching)
                    } else {
                        record
                    }
                );
                assert!(
                    read_keyring_string(&profile.mcp_signer_default)
                        .unwrap()
                        .as_deref()
                        == Some(stored_seed.as_str()),
                    "seed stays unchanged"
                );
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn enrollment_identity_refusals_precede_keyring_init() {
        for posture in 0..3 {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let (seed, address) = seed_material([0x61; 32]);
            let (_, other) = seed_material([0x62; 32]);
            let var = unique_var("EARLY_IDENTITY");
            let _env = EnvGuard::set(var.clone(), &seed);
            for force in [false, true] {
                for (account, expected, repair, code) in [
                    (
                        "default",
                        Some("invalid"),
                        false,
                        "enroll_signer.expected_address_invalid",
                    ),
                    (
                        "default",
                        Some(other.as_str()),
                        false,
                        "enroll_signer.expected_address_mismatch",
                    ),
                    ("invalid", None, false, "enroll_signer.account_malformed"),
                    (
                        other.as_str(),
                        None,
                        false,
                        "enroll_signer.account_identity_mismatch",
                    ),
                    ("default", None, true, "enroll_signer.repair_unpinned"),
                    ("invalid", None, true, "enroll_signer.repair_unpinned"),
                    (
                        address.as_str(),
                        Some("invalid"),
                        true,
                        "enroll_signer.expected_address_invalid",
                    ),
                    (
                        address.as_str(),
                        Some(other.as_str()),
                        true,
                        "enroll_signer.expected_address_mismatch",
                    ),
                ] {
                    let profile = identity_profile(account, posture);
                    let mut args = args(&var, expected, force);
                    if repair {
                        args.mode = EnrollSignerMode::RepairIdentity;
                    }
                    let init = std::cell::Cell::new(0);
                    let mut output = Vec::new();
                    let status = run_with_dependencies(
                        &args,
                        |_| Ok(profile.clone()),
                        raw_ref_of(&profile),
                        pin_signer_must_not_be_called,
                        || {
                            init.set(init.get() + 1);
                            Err(ValidationError::SecretEnvNotSet.into())
                        },
                        |_| Ok(seed.clone()),
                        write_identity_must_not_be_called,
                        &mut output,
                    )
                    .await;
                    assert_eq!(status, 1);
                    assert_eq!(render::single_json_document(&output)["error"]["code"], code);
                    assert_eq!(
                        init.get(),
                        0,
                        "local identity refusal must precede initialization"
                    );
                }
            }
        }
    }

    /// Local coordinate refusals precede backend setup.
    #[tokio::test]
    #[serial]
    async fn canonical_service_and_missing_seed_flag_precede_keyring_init() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (_, address) = seed_material([0x61; 32]);
        for mode in [
            EnrollSignerMode::Enroll {
                secret_env: "UNUSED".to_owned(),
                force: false,
            },
            EnrollSignerMode::Enroll {
                secret_env: "UNUSED".to_owned(),
                force: true,
            },
            EnrollSignerMode::RepairIdentity,
        ] {
            let mut profile = identity_profile(&address, 2);
            profile.mcp_signer_default.service = "stellar-agent-signer-legacy".into();
            let input = EnrollSignerArgs {
                profile: Some("enroll-signer-test".to_owned()),
                expected_address: None,
                mode,
            };
            let init = std::cell::Cell::new(0);
            let mut output = Vec::new();
            let status = run_with_dependencies(
                &input,
                |_| Ok(profile.clone()),
                raw_ref_of(&profile),
                pin_signer_must_not_be_called,
                || {
                    init.set(init.get() + 1);
                    Err(ValidationError::SecretEnvNotSet.into())
                },
                |_| Err(std::env::VarError::NotPresent),
                write_identity_must_not_be_called,
                &mut output,
            )
            .await;
            assert_eq!(status, 1);
            assert_eq!(
                render::single_json_document(&output)["error"]["code"],
                "enroll_signer.coordinate_not_canonical"
            );
            assert_eq!(init.get(), 0);
        }
    }

    #[tokio::test]
    #[serial]
    async fn protected_enrollment_requires_canonical_service_before_init() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (seed, address) = seed_material([0x65; 32]);
        for posture in [1u8, 2u8] {
            for (force, repair) in [(false, false), (true, false), (false, true)] {
                let mut profile = identity_profile(&address, posture);
                profile.mcp_signer_default.service = "stellar-agent-signer-legacy".into();
                let dir = tempfile::tempdir().unwrap();
                loader::save_to_dir("enroll-signer-test", &profile, dir.path()).unwrap();
                let path = dir.path().join("enroll-signer-test.toml");
                let before_bytes = std::fs::read(&path).unwrap();
                let metadata_reads = Arc::new(AtomicUsize::new(0));
                let observed_reads = Arc::clone(&metadata_reads);
                let identity = signer_identity_entry_ref(&profile.mcp_signer_default);
                keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                    &identity.service,
                    &identity.account,
                    Arc::new(move || {
                        observed_reads.fetch_add(1, Ordering::SeqCst);
                    }),
                )])
                .unwrap();
                write_keyring_string(
                    &identity,
                    &SignerIdentityRecord::agent(
                        stellar_strkey::ed25519::PublicKey::from_string(&address)
                            .unwrap()
                            .0,
                        "enroll-signer-test",
                        profile.chain_id,
                    )
                    .render()
                    .unwrap(),
                )
                .unwrap();
                let init_calls = std::cell::Cell::new(0usize);
                let env_reads = std::cell::Cell::new(0usize);
                let pin_writes = std::cell::Cell::new(0usize);
                let id_writes = std::cell::Cell::new(0usize);
                let mut input = args("UNUSED_CANONICAL_SEED", None, force);
                if repair {
                    input.mode = EnrollSignerMode::RepairIdentity;
                }
                let mut output = Vec::new();
                let status = run_with_dependencies(
                    &input,
                    |_| Ok(profile.clone()),
                    |name| loader::read_signer_ref_on_disk(name, dir.path()),
                    |name, account| {
                        pin_writes.set(pin_writes.get() + 1);
                        loader::pin_signer_account_on_disk(name, dir.path(), account)
                    },
                    || {
                        init_calls.set(init_calls.get() + 1);
                        Ok(())
                    },
                    |_| {
                        env_reads.set(env_reads.get() + 1);
                        Ok(seed.clone())
                    },
                    |_, _| {
                        id_writes.set(id_writes.get() + 1);
                        Ok(())
                    },
                    &mut output,
                )
                .await;
                assert_eq!(status, 1, "posture={posture} force={force} repair={repair}");
                let json = render::single_json_document(&output);
                assert_eq!(
                    json["error"]["code"], "enroll_signer.coordinate_not_canonical",
                    "{json}"
                );
                assert_eq!(
                    json["error"]["message"],
                    "enrollment for a profile with mainnet protections requires the profile's canonical signer service"
                );
                assert_eq!(init_calls.get(), 0);
                assert_eq!(env_reads.get(), 0);
                assert_eq!(metadata_reads.load(Ordering::SeqCst), 0);
                assert_eq!(pin_writes.get(), 0);
                assert_eq!(id_writes.get(), 0);
                assert_eq!(std::fs::read(&path).unwrap(), before_bytes);
            }
        }
        // Standard testnet keeps explicit noncanonical service compatibility.
        let mut standard = identity_profile(&address, 0);
        standard.mcp_signer_default.service = "stellar-agent-signer-custom".into();
        keyring_mock::install().unwrap();
        let mut output = Vec::new();
        let status = run_with_dependencies(
            &args("STD_CUSTOM_SEED", None, false),
            |_| Ok(standard.clone()),
            raw_ref_of(&standard),
            pin_signer_must_not_be_called,
            || Ok(()),
            |_| Ok(seed.clone()),
            write_keyring_string,
            &mut output,
        )
        .await;
        assert_eq!(status, 0, "{}", String::from_utf8_lossy(&output));
    }

    #[tokio::test]
    #[serial]
    async fn protected_enrollment_binding_guidance() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (seed, address) = seed_material([0x66; 32]);
        let expected_bind = "stellar-agent profile bind-signer --profile enroll-signer-test --owner-secret-env OWNER_SEED";

        for posture in [0u8, 1u8, 2u8] {
            let protected = posture != 0;
            // v1 repair conflict remedy.
            keyring_mock::install().unwrap();
            let profile = identity_profile(&address, posture);
            let identity = signer_identity_entry_ref(&profile.mcp_signer_default);
            write_keyring_string(
                &identity,
                &format!(r#"{{"v":1,"public_key":"{address}","role":"agent"}}"#),
            )
            .unwrap();
            let mut output = Vec::new();
            let status = run_with_dependencies(
                &repair_args(),
                |_| Ok(profile.clone()),
                raw_ref_of(&profile),
                pin_signer_must_not_be_called,
                || Ok(()),
                |_| panic!("repair reads no env"),
                write_identity_must_not_be_called,
                &mut output,
            )
            .await;
            assert_eq!(status, 1);
            let json = render::single_json_document(&output);
            assert_eq!(json["error"]["code"], "enroll_signer.identity_conflict");
            let message = json["error"]["message"].as_str().unwrap();
            if protected {
                assert!(
                    message.contains(expected_bind),
                    "posture={posture}: {message}"
                );
                assert!(!message.contains("--force"), "posture={posture}: {message}");
            } else {
                assert!(message.contains("--force"), "posture={posture}: {message}");
                assert!(
                    !message.contains("bind-signer"),
                    "posture={posture}: {message}"
                );
            }

            // Normal and --force enrollment next_steps.
            for force in [false, true] {
                keyring_mock::install().unwrap();
                let mut output = Vec::new();
                let status = run_with_dependencies(
                    &args("GUIDANCE_SEED", None, force),
                    |_| Ok(profile.clone()),
                    raw_ref_of(&profile),
                    pin_signer_must_not_be_called,
                    || Ok(()),
                    |_| Ok(seed.clone()),
                    write_keyring_string,
                    &mut output,
                )
                .await;
                assert_eq!(
                    status,
                    0,
                    "posture={posture} force={force}: {}",
                    String::from_utf8_lossy(&output)
                );
                let json = render::single_json_document(&output);
                if protected {
                    assert_eq!(
                        json["data"]["next_steps"],
                        serde_json::json!([expected_bind]),
                        "posture={posture} force={force}: {json}"
                    );
                } else {
                    assert!(
                        json["data"].get("next_steps").is_none(),
                        "standard testnet omits next_steps: {json}"
                    );
                }
            }
        }

        // Shared identity-error Display text has unqualified bind-signer advice with no stale unavailable claim.
        for reason in ["unbound", "owner_mismatch", "binding_signature_invalid"] {
            let err = AuthError::EnrolledIdentityUnusable {
                profile: "ops".to_owned(),
                reason,
                enrolled: None,
                source_flag: None,
            };
            let msg = err.to_string();
            assert_eq!(
                msg,
                format!(
                    "the enrolled signer identity of profile `ops` cannot be used ({reason}); \
                     run `stellar-agent profile bind-signer --profile ops --owner-secret-env OWNER_SEED`"
                )
            );
            assert!(!msg.contains("unavailable"), "{msg}");
            assert!(!msg.contains("on mainnet"), "{msg}");
        }
    }

    /// A `pin_signer` stub that panics if invoked.
    ///
    /// Used by every fixture whose `mcp_signer_default.account` already pins a
    /// G-strkey identity (and by refusal fixtures), asserting those paths
    /// never write the profile TOML (see "Account-as-identity" in the module
    /// documentation).
    fn pin_signer_must_not_be_called(
        _name: &str,
        _account: &str,
    ) -> Result<PathBuf, loader::ProfileSaveError> {
        panic!(
            "pin_signer must not be called when the account already pins a \
             G-strkey identity or the run refuses"
        );
    }

    /// The next step of an enrollment and the refusal of a repair write the
    /// profile name as one shell argument.
    #[tokio::test]
    #[serial]
    async fn printed_commands_quote_the_profile_name() {
        use stellar_agent_test_support::command_text::{
            NAME_TO_QUOTE, assert_commands_quote_the_name,
        };
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().unwrap();
        let (seed, address) = seed_material([0x67; 32]);
        let mut profile = Profile::builder_testnet_named(
            NAME_TO_QUOTE,
            &format!("stellar-agent-signer-{NAME_TO_QUOTE}"),
            &address,
            "stellar-agent-nonce",
            "default",
        )
        .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
        .build();
        profile.wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::False;
        let run = async |mut args: EnrollSignerArgs| {
            args.profile = Some(NAME_TO_QUOTE.to_owned());
            let mut output = Vec::new();
            run_with_dependencies(
                &args,
                |_| Ok(profile.clone()),
                raw_ref_of(&profile),
                pin_signer_must_not_be_called,
                || Ok(()),
                |_| Ok(seed.clone()),
                write_keyring_string,
                &mut output,
            )
            .await;
            render::single_json_document(&output)
        };
        let enrolled = run(args("QUOTED_SEED", None, false)).await;
        let next_step = enrolled["data"]["next_steps"][0].as_str();
        assert_commands_quote_the_name(next_step.unwrap_or_else(|| panic!("{enrolled}")));
        write_keyring_string(
            &signer_identity_entry_ref(&profile.mcp_signer_default),
            &format!(r#"{{"v":1,"public_key":"{address}","role":"agent"}}"#),
        )
        .unwrap();
        let refused = run(repair_args()).await;
        assert_eq!(refused["error"]["code"], "enroll_signer.identity_conflict");
        assert_commands_quote_the_name(refused["error"]["message"].as_str().unwrap());
    }

    /// Builds the raw-signer-ref injection for a profile fixture: the raw
    /// on-disk view in these unit tests is the fixture's own signer ref.
    fn raw_ref_of(
        profile: &Profile,
    ) -> impl Fn(&str) -> Result<KeyringEntryRef, loader::ProfileLoadError> + 'static {
        let r = profile.mcp_signer_default.clone();
        move |_n| Ok(r.clone())
    }

    #[tokio::test]
    #[serial]
    async fn enroll_happy_path_writes_entry_and_produces_working_signer() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let (s_strkey, derived_g) = seed_material([0x11u8; 32]);
        let var = unique_var("HAPPY");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);

        let profile = profile_with_signer_account(&derived_g);
        let entry_ref = profile.mcp_signer_default.clone();

        let raw = raw_ref_of(&profile);
        let code = run_with_dependencies(
            &args(&var, None, false),
            move |_n| Ok(profile.clone()),
            raw,
            pin_signer_must_not_be_called,
            || Ok(()),
            |name| std::env::var(name),
            write_keyring_string,
            &mut Vec::new(),
        )
        .await;
        assert_eq!(code, 0, "enroll must succeed on a clean coordinate");

        // The verbatim S-strkey is stored at the coordinate. Compare via a
        // boolean so a failure never prints the secret.
        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        let stored = entry.get_password().expect("entry must be present");
        assert!(
            stored == s_strkey,
            "the stored value must be the verbatim S-strkey"
        );

        // #25 acceptance: the real consumer path resolves a WORKING signer whose
        // derived address matches the enrolled account identity.
        let handle = signer_from_keyring(&entry_ref, &entry_ref.account)
            .await
            .expect("signer_from_keyring must succeed after enroll");
        assert_eq!(handle.public_key().to_string().to_string(), derived_g);
    }

    #[tokio::test]
    #[serial]
    async fn expected_address_mismatch_refuses_without_writing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let (s_strkey, derived_g) = seed_material([0x22u8; 32]);
        let var = unique_var("EXPECTED");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);

        let profile = profile_with_signer_account(&derived_g);
        let entry_ref = profile.mcp_signer_default.clone();

        // A different, valid G-strkey as the wrong expectation.
        let (_other_s, other_g) = seed_material([0x33u8; 32]);

        let raw = raw_ref_of(&profile);
        let code = run_with_dependencies(
            &args(&var, Some(&other_g), false),
            move |_n| Ok(profile.clone()),
            raw,
            pin_signer_must_not_be_called,
            || Ok(()),
            |name| std::env::var(name),
            write_keyring_string,
            &mut Vec::new(),
        )
        .await;
        assert_eq!(code, 1, "a mismatched --expected-address must refuse");

        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        assert!(
            entry.get_password().is_err(),
            "no entry must be written on expected-address mismatch"
        );
    }

    /// A malformed and a mismatched `--expected-address`, a malformed signer
    /// account in the profile, and a repair of an unpinned account refuse by
    /// the flag or the field, and no refusal repeats the refused value.
    #[tokio::test]
    #[serial]
    async fn enroll_signer_marker_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        let (s_strkey, derived_g) = seed_material([0x24u8; 32]);
        let (_other_s, other_g) = seed_material([0x35u8; 32]);
        let var = unique_var("MARKER");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);
        let cases = [
            (
                args(&var, Some(CREDENTIAL_MARKER), false),
                derived_g.clone(),
                CREDENTIAL_MARKER.to_owned(),
                "enroll_signer.expected_address_invalid",
            ),
            (
                args(&var, Some(&other_g), false),
                derived_g.clone(),
                other_g.clone(),
                "enroll_signer.expected_address_mismatch",
            ),
            (
                args(&var, None, false),
                CREDENTIAL_MARKER.to_owned(),
                CREDENTIAL_MARKER.to_owned(),
                "enroll_signer.account_malformed",
            ),
            (
                repair_args(),
                CREDENTIAL_MARKER.to_owned(),
                CREDENTIAL_MARKER.to_owned(),
                "enroll_signer.repair_unpinned",
            ),
        ];
        for (arguments, account, marker, code) in cases {
            keyring_mock::install().unwrap();
            let profile = profile_with_signer_account(&account);
            let loaded = profile.clone();
            let mut output = Vec::new();
            let status = run_with_dependencies(
                &arguments,
                move |_n| Ok(loaded.clone()),
                raw_ref_of(&profile),
                pin_signer_must_not_be_called,
                || Ok(()),
                |name| std::env::var(name),
                write_identity_must_not_be_called,
                &mut output,
            )
            .await;
            assert_eq!(status, 1, "{code}");
            let rendered = render::single_json_document(&output);
            assert_eq!(rendered["error"]["code"], code, "{rendered}");
            assert_no_marker_in_text(&rendered.to_string(), &marker);
        }
    }

    #[tokio::test]
    #[serial]
    async fn account_identity_mismatch_refuses_without_writing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let (s_strkey, _derived_g) = seed_material([0x44u8; 32]);
        let var = unique_var("IDENTITY");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);

        // Profile's signer account is a DIFFERENT address than the seed derives
        // to (the "account = default / placeholder" failure mode).
        let (_other_s, wrong_account) = seed_material([0x55u8; 32]);
        let profile = profile_with_signer_account(&wrong_account);
        let entry_ref = profile.mcp_signer_default.clone();

        let raw = raw_ref_of(&profile);
        let code = run_with_dependencies(
            &args(&var, None, false),
            move |_n| Ok(profile.clone()),
            raw,
            pin_signer_must_not_be_called,
            || Ok(()),
            |name| std::env::var(name),
            write_keyring_string,
            &mut Vec::new(),
        )
        .await;
        assert_eq!(code, 1, "an account-identity mismatch must refuse");

        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        assert!(
            entry.get_password().is_err(),
            "no entry must be written on account-identity mismatch"
        );
    }

    #[tokio::test]
    #[serial]
    async fn overwrite_without_force_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let (s_strkey, derived_g) = seed_material([0x11u8; 32]);
        let var = unique_var("NOFORCE");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);

        let profile = profile_with_signer_account(&derived_g);
        let entry_ref = profile.mcp_signer_default.clone();

        // Pre-seed the coordinate.
        let pre = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        pre.set_password("preexisting-sentinel").unwrap();

        let raw = raw_ref_of(&profile);
        let mut output = Vec::new();
        let code = run_with_dependencies(
            &args(&var, None, false),
            move |_n| Ok(profile.clone()),
            raw,
            pin_signer_must_not_be_called,
            || Ok(()),
            |name| std::env::var(name),
            write_keyring_string,
            &mut output,
        )
        .await;
        assert_eq!(code, 1, "enroll must refuse to overwrite without --force");
        assert_eq!(
            render::single_json_document(&output)["error"]["message"],
            format!(
                "an entry is already enrolled at keyring service '{SIGNER_SERVICE}' account \
                 '{derived_g}'. After an interrupted enrollment, run `stellar-agent profile \
                 enroll-signer --profile enroll-signer-test --repair-identity` to write what is \
                 missing for the stored key. To replace the stored key, run `stellar-agent \
                 profile enroll-signer --profile enroll-signer-test --secret-env SIGNER_SEED --force`."
            )
        );

        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        assert_eq!(
            entry.get_password().unwrap(),
            "preexisting-sentinel",
            "the existing entry must be left untouched"
        );
    }

    #[tokio::test]
    #[serial]
    async fn force_replaces_existing_entry() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let (s_strkey, derived_g) = seed_material([0x11u8; 32]);
        let var = unique_var("FORCE");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);

        let profile = profile_with_signer_account(&derived_g);
        let entry_ref = profile.mcp_signer_default.clone();

        // Pre-seed with a different valid S-strkey (deriving to another address)
        // so the previous-address derivation exercises the mismatch branch.
        let (other_s, _other_g) = seed_material([0x66u8; 32]);
        let pre = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        pre.set_password(&other_s).unwrap();

        let raw = raw_ref_of(&profile);
        let code = run_with_dependencies(
            &args(&var, None, true),
            move |_n| Ok(profile.clone()),
            raw,
            pin_signer_must_not_be_called,
            || Ok(()),
            |name| std::env::var(name),
            write_keyring_string,
            &mut Vec::new(),
        )
        .await;
        assert_eq!(code, 0, "--force must replace the existing entry");

        // Compare via a boolean so a failure never prints the secret.
        let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).unwrap();
        let stored = entry.get_password().unwrap();
        assert!(
            stored == s_strkey,
            "the coordinate must now hold the newly enrolled S-strkey"
        );
    }

    /// The completeness round trip a `profile init`-minted profile requires:
    /// the on-disk `mcp_signer_default.account` starts as the literal
    /// placeholder `"default"`, so enrollment must pin it to the derived
    /// G-strkey BEFORE writing the keyring secret, and the keyring write
    /// itself must land at the DERIVED coordinate, not the placeholder one.
    /// The pin closure asserts the ordering: when it runs, the keyring
    /// coordinate must still be empty. Without this flow, an `init`-created
    /// profile could never enroll a working signer (see "Account-as-identity"
    /// in the module documentation).
    #[tokio::test]
    #[serial]
    async fn enroll_on_placeholder_account_populates_profile_before_keyring_write() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let (s_strkey, derived_g) = seed_material([0x77u8; 32]);
        let var = unique_var("PLACEHOLDER");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);

        // The literal placeholder `profile init` mints.
        let profile = profile_with_signer_account("default");
        let signer_service = profile.mcp_signer_default.service.clone();
        let raw = raw_ref_of(&profile);

        let pinned: std::sync::Arc<std::sync::Mutex<Option<(String, String)>>> =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        let pinned_for_closure = pinned.clone();
        let service_for_closure = signer_service.clone();

        let code = run_with_dependencies(
            &args(&var, None, false),
            move |_n| Ok(profile.clone()),
            raw,
            move |name, account| {
                // Ordering pin: the keyring write must not have happened yet
                // when the profile pin runs (TOML-before-keyring convergence).
                let probe = KeyringEntry::new(&service_for_closure, account).unwrap();
                assert!(
                    probe.get_password().is_err(),
                    "the keyring coordinate must still be empty when the pin runs"
                );
                *pinned_for_closure.lock().unwrap() = Some((name.to_owned(), account.to_owned()));
                Ok(PathBuf::from("/unused-in-test/default.toml"))
            },
            || Ok(()),
            |name| std::env::var(name),
            write_keyring_string,
            &mut Vec::new(),
        )
        .await;
        assert_eq!(code, 0, "enroll must succeed against a placeholder account");

        let (pinned_name, pinned_account) = pinned
            .lock()
            .unwrap()
            .clone()
            .expect("pin_signer must have been called for a placeholder account");
        assert_eq!(pinned_name, "enroll-signer-test");
        assert_eq!(
            pinned_account, derived_g,
            "the pin must carry the derived G-strkey"
        );

        // The keyring secret itself lands at the DERIVED coordinate, not the
        // placeholder: the exact coordinate a subsequent profile load (which
        // now carries the derived account) resolves via `signer_from_keyring`.
        let entry = KeyringEntry::new(&signer_service, &derived_g).unwrap();
        let stored = entry
            .get_password()
            .expect("entry must be present at the derived coordinate");
        assert!(
            stored == s_strkey,
            "the stored value must be the verbatim S-strkey"
        );

        let entry_ref = KeyringEntryRef::new(signer_service, derived_g.clone());
        let handle = signer_from_keyring(&entry_ref, &derived_g)
            .await
            .expect("signer_from_keyring must succeed after enroll");
        assert_eq!(handle.public_key().to_string().to_string(), derived_g);
    }

    /// An on-disk account that is neither the literal placeholder nor a valid
    /// G-strkey (a typo'd pin) is refused: nothing is pinned and no keyring
    /// entry is written. A broken pin must be surfaced, never replaced.
    #[tokio::test]
    #[serial]
    async fn malformed_account_pin_refuses_without_writing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let (s_strkey, derived_g) = seed_material([0x88u8; 32]);
        let var = unique_var("MALFORMED");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);

        // A truncated G-strkey: not the placeholder, not a valid strkey.
        let profile = profile_with_signer_account("GAQAA5L65LSYH7CQ3VTJ7F3HHLG");
        let signer_service = profile.mcp_signer_default.service.clone();
        let raw = raw_ref_of(&profile);

        let code = run_with_dependencies(
            &args(&var, None, false),
            move |_n| Ok(profile.clone()),
            raw,
            pin_signer_must_not_be_called,
            || Ok(()),
            |name| std::env::var(name),
            write_keyring_string,
            &mut Vec::new(),
        )
        .await;
        assert_eq!(code, 1, "a malformed account pin must refuse");

        let entry = KeyringEntry::new(&signer_service, &derived_g).unwrap();
        assert!(
            entry.get_password().is_err(),
            "no keyring entry must be written on a malformed-pin refusal"
        );
    }

    /// End-to-end environment immunity through the PRODUCTION loader
    /// functions: a `STELLAR_AGENT_MCP_SIGNER_DEFAULT` overlay must neither
    /// influence the enrollment classification nor leak into the pinned
    /// on-disk document. The profile lives in a real temp dir; the raw read
    /// and the pin are the production `read_signer_ref_on_disk` /
    /// `pin_signer_account_on_disk` over that dir.
    #[tokio::test]
    #[serial]
    async fn env_overlay_never_reaches_the_on_disk_pin() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().expect("mock store");
        let (s_strkey, derived_g) = seed_material([0x99u8; 32]);
        let var = unique_var("ENVIMMUNE");
        let _seed_guard = EnvGuard::set(var.clone(), &s_strkey);
        // An overlay that would redirect the signer ref on an env-merged load.
        let _overlay_guard = EnvGuard::set(
            "STELLAR_AGENT_MCP_SIGNER_DEFAULT".to_owned(),
            r#"{service="env-injected-svc",account="default"}"#,
        );

        let dir = tempfile::tempdir().unwrap();
        let profile = profile_with_signer_account("default");
        loader::save_to_dir("enroll-signer-test", &profile, dir.path()).unwrap();

        let dir_for_read = dir.path().to_path_buf();
        let dir_for_pin = dir.path().to_path_buf();
        let profile_for_load = profile.clone();
        let code = run_with_dependencies(
            &args(&var, None, false),
            move |_n| Ok(profile_for_load.clone()),
            move |n| loader::read_signer_ref_on_disk(n, &dir_for_read),
            move |n, g| loader::pin_signer_account_on_disk(n, &dir_for_pin, g),
            || Ok(()),
            |name| std::env::var(name),
            write_keyring_string,
            &mut Vec::new(),
        )
        .await;
        assert_eq!(code, 0, "enroll must succeed with the overlay set");

        let written = std::fs::read_to_string(dir.path().join("enroll-signer-test.toml")).unwrap();
        assert!(
            written.contains(&format!("account = \"{derived_g}\"")),
            "the on-disk pin must carry the derived G-strkey; got:\n{written}"
        );
        assert!(
            written.contains(&format!("service = \"{SIGNER_SERVICE}\"")),
            "the on-disk service must be the stored one; got:\n{written}"
        );
        assert!(
            !written.contains("env-injected-svc"),
            "no environment overlay value may leak into the stored document; got:\n{written}"
        );

        // The keyring write landed at the ON-DISK service, not the env one.
        let entry = KeyringEntry::new(SIGNER_SERVICE, &derived_g).unwrap();
        assert!(
            entry.get_password().is_ok(),
            "the secret must be stored at the on-disk service coordinate"
        );
    }

    #[tokio::test]
    #[serial]
    async fn initially_unset_secret_refuses_before_pin() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let var = unique_var("INITIALLY_UNSET");
        assert!(std::env::var(&var).is_err());
        let profile = profile_with_signer_account("default");
        let mut output = Vec::new();
        let code = run_with_dependencies(
            &args(&var, None, false),
            |_| Ok(profile.clone()),
            raw_ref_of(&profile),
            pin_signer_must_not_be_called,
            || Ok(()),
            |_| Err(std::env::VarError::NotPresent),
            write_keyring_string,
            &mut output,
        )
        .await;
        assert_eq!(code, 1);
        assert_eq!(
            render::single_json_document(&output)["error"]["code"],
            "validation.secret_env_not_set"
        );
    }

    // Real `run()`: a nonexistent profile bails at the profile-load arm (mapped
    // to `ProfileNotFound`, matching the sibling rotate commands) before any
    // keyring or environment access. Defensive `#[serial]`: even though `run()`
    // early-exits before `init_platform_keyring_store()`, the test binary
    // observes a flaky race (~1 in 30 runs) where an `Arc<CredentialStore>` swap
    // during parallel execution clobbers a sibling `#[serial]` test's mock
    // store, surfacing as `Auth(KeyringNotFound)` for the sibling. Serialising
    // defensively eliminates the cross-test interference at trivial cost.
    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn enroll_nonexistent_profile_returns_exit_1() {
        if let Some((stdout, _)) = crate::common::test_support::capture(
            "commands::profile::enroll_signer::tests::enroll_nonexistent_profile_returns_exit_1",
        ) {
            let envelopes: Vec<serde_json::Value> = stdout
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .collect();
            crate::common::refusal_fixture::assert_refusal_envelopes(
                &envelopes,
                Some("validation.profile_not_found"),
                &["the requested profile was not found"],
            );
            return;
        }
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let args = EnrollSignerArgs {
            profile: Some("__nonexistent_enroll_signer__".to_owned()),
            expected_address: None,
            mode: EnrollSignerMode::Enroll {
                secret_env: "__UNSET_ENROLL_SIGNER_VAR__".to_owned(),
                force: false,
            },
        };
        let code = run(&args).await;
        assert_eq!(code, 1);
        assert_eq!(fixture.rpc.accepted().unwrap(), 0);
    }

    // ── identity record and repair ──────────────────────────────────────

    fn identity_ref() -> KeyringEntryRef {
        KeyringEntryRef::new(SIGNER_SERVICE, "enrolled-identity")
    }

    fn stored_identity() -> Option<String> {
        stellar_agent_network::keyring::read_keyring_string(&identity_ref()).unwrap()
    }

    fn agent_record_of(g: &str) -> String {
        SignerIdentityRecord::agent(
            stellar_strkey::ed25519::PublicKey::from_string(g)
                .unwrap()
                .0,
            "enroll-signer-test",
            stellar_agent_core::profile::caip2::Caip2::Testnet,
        )
        .render()
        .unwrap()
    }

    fn repair_args() -> EnrollSignerArgs {
        EnrollSignerArgs {
            profile: Some("enroll-signer-test".to_owned()),
            expected_address: None,
            mode: EnrollSignerMode::RepairIdentity,
        }
    }

    fn write_identity_must_not_be_called(
        _entry: &KeyringEntryRef,
        _value: &str,
    ) -> Result<(), WalletError> {
        panic!("the identity record must not be written");
    }

    #[tokio::test]
    #[serial]
    async fn enrollment_writes_the_identity_record_after_the_seed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let (s_strkey, derived_g) = seed_material([0x41; 32]);
        let var = unique_var("IDENTITY");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);
        let profile = profile_with_signer_account(&derived_g);
        let seed_ref = profile.mcp_signer_default.clone();
        let raw = raw_ref_of(&profile);
        let mut output = Vec::new();
        let code = run_with_dependencies(
            &args(&var, None, false),
            move |_n| Ok(profile.clone()),
            raw,
            pin_signer_must_not_be_called,
            || Ok(()),
            |name| std::env::var(name),
            |entry: &KeyringEntryRef, value: &str| {
                assert!(
                    KeyringEntry::new(&seed_ref.service, &seed_ref.account)
                        .unwrap()
                        .get_password()
                        .is_ok(),
                    "the seed is written before the identity record"
                );
                write_keyring_string(entry, value)
            },
            &mut output,
        )
        .await;
        assert_eq!(code, 0);
        let json = render::single_json_document(&output);
        assert_eq!(
            json["data"]["identity_keyring_account"],
            "enrolled-identity"
        );
        assert_eq!(stored_identity(), Some(agent_record_of(&derived_g)));
    }

    #[tokio::test]
    #[serial]
    async fn enrollment_writes_a_profile_bound_record() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let (secret, address) = seed_material([0x61; 32]);
        let var = unique_var("BOUND");
        let _env = EnvGuard::set(var.clone(), &secret);
        let profile = profile_with_signer_account(&address);
        let mut output = Vec::new();
        let code = run_with_dependencies(
            &args(&var, None, false),
            |_| Ok(profile.clone()),
            raw_ref_of(&profile),
            pin_signer_must_not_be_called,
            || Ok(()),
            |name| std::env::var(name),
            write_keyring_string,
            &mut output,
        )
        .await;
        assert_eq!(code, 0);
        let record = SignerIdentityRecord::parse(&stored_identity().unwrap()).unwrap();
        let binding = record.binding.unwrap();
        assert_eq!(binding.profile, "enroll-signer-test");
        assert_eq!(binding.chain, profile.chain_id);
        assert_eq!(binding.owner, None);
        let json = render::single_json_document(&output);
        assert!(json["data"].get("next_steps").is_none(), "{json}");
    }

    /// A mainnet profile for these tests, at the canonical signer service.
    fn mainnet_profile_with_signer_account(account: &str) -> Profile {
        let signer = KeyringEntryRef::default_signer("enroll-signer-test");
        Profile::builder_mainnet_named(
            "enroll-signer-test",
            "https://rpc.example.invalid",
            &signer.service,
            account,
            "stellar-agent-nonce-enroll-test",
            "enroll-signer-test",
        )
        .build()
    }

    #[tokio::test]
    #[serial]
    async fn mainnet_enrollment_names_the_bind_signer_step() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().unwrap();
        let (secret, address) = seed_material([0x65; 32]);
        let var = unique_var("MAINNET_NEXT");
        let _env = EnvGuard::set(var.clone(), &secret);
        let profile = mainnet_profile_with_signer_account(&address);
        let mut output = Vec::new();
        let code = run_with_dependencies(
            &args(&var, None, false),
            |_| Ok(profile.clone()),
            raw_ref_of(&profile),
            pin_signer_must_not_be_called,
            || Ok(()),
            |name| std::env::var(name),
            write_keyring_string,
            &mut output,
        )
        .await;
        let json = render::single_json_document(&output);
        assert_eq!(code, 0, "{json}");
        assert_eq!(
            json["data"]["next_steps"],
            serde_json::json!([
                "stellar-agent profile bind-signer --profile enroll-signer-test --owner-secret-env OWNER_SEED"
            ])
        );
        let stored = read_keyring_string(&signer_identity_entry_ref(&profile.mcp_signer_default))
            .unwrap()
            .unwrap();
        let binding = SignerIdentityRecord::parse(&stored)
            .unwrap()
            .binding
            .unwrap();
        assert_eq!(binding.chain, profile.chain_id);
        assert_eq!(binding.owner, None);
    }

    #[tokio::test]
    #[serial]
    async fn force_never_removes_a_record_bound_elsewhere() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for force in [true, false] {
            keyring_mock::install().unwrap();
            let (secret, address) = seed_material([0x62; 32]);
            let var = unique_var("FOREIGN");
            let _env = EnvGuard::set(var.clone(), &secret);
            let profile = profile_with_signer_account(&address);
            let record = SignerIdentityRecord::agent([0x63; 32], "v", profile.chain_id)
                .render()
                .unwrap();
            write_keyring_string(&identity_ref(), &record).unwrap();
            let mut output = Vec::new();
            let code = run_with_dependencies(
                &args(&var, None, force),
                |_| Ok(profile.clone()),
                raw_ref_of(&profile),
                pin_signer_must_not_be_called,
                || Ok(()),
                |name| std::env::var(name),
                write_keyring_string,
                &mut output,
            )
            .await;
            assert_eq!(code, 1);
            assert_eq!(
                render::single_json_document(&output)["error"]["code"],
                "enroll_signer.identity_bound_elsewhere"
            );
            assert_eq!(stored_identity(), Some(record));
            assert!(
                read_keyring_string(&profile.mcp_signer_default)
                    .unwrap()
                    .is_none()
            );
        }
    }

    /// A stored v1 record refuses the repair on both chains, unchanged, and
    /// the refusal names the chain's remedy for the selected profile: a new
    /// enrollment on testnet, the owner binding on mainnet.
    #[tokio::test]
    #[serial]
    async fn repair_does_not_upgrade_a_v1_record() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (secret, address) = seed_material([0x64; 32]);
        for (profile, remedy) in [
            (
                profile_with_signer_account(&address),
                "stellar-agent profile enroll-signer --profile enroll-signer-test --secret-env SIGNER_SEED --force",
            ),
            (
                mainnet_profile_with_signer_account(&address),
                "stellar-agent profile bind-signer --profile enroll-signer-test --owner-secret-env OWNER_SEED",
            ),
        ] {
            keyring_mock::install().unwrap();
            let identity = signer_identity_entry_ref(&profile.mcp_signer_default);
            write_keyring_string(&profile.mcp_signer_default, &secret).unwrap();
            let record = format!(r#"{{"v":1,"public_key":"{address}","role":"agent"}}"#);
            write_keyring_string(&identity, &record).unwrap();
            let mut output = Vec::new();
            let code = run_with_dependencies(
                &repair_args(),
                |_| Ok(profile.clone()),
                raw_ref_of(&profile),
                pin_signer_must_not_be_called,
                || Ok(()),
                |_| panic!("repair reads no environment seed"),
                write_keyring_string,
                &mut output,
            )
            .await;
            assert_eq!(code, 1);
            let json = render::single_json_document(&output);
            assert_eq!(json["error"]["code"], "enroll_signer.identity_conflict");
            let message = json["error"]["message"].as_str().unwrap();
            assert!(message.contains(remedy), "{message}");
            assert_eq!(
                read_keyring_string(&identity).unwrap(),
                Some(record),
                "the v1 record stays as it is"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn a_failed_identity_write_reports_a_partial_enrollment() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let (s_strkey, derived_g) = seed_material([0x42; 32]);
        let var = unique_var("PARTIAL");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);
        let profile = profile_with_signer_account("default");
        let pinned = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let pinned_for_closure = pinned.clone();
        let raw = raw_ref_of(&profile);
        let mut output = Vec::new();
        let code = run_with_dependencies(
            &args(&var, None, false),
            move |_n| Ok(profile.clone()),
            raw,
            move |_name, account| {
                *pinned_for_closure.lock().unwrap() = Some(account.to_owned());
                Ok(PathBuf::from("/dev/null"))
            },
            || Ok(()),
            |name| std::env::var(name),
            |_entry: &KeyringEntryRef, _value: &str| {
                Err(WalletError::Auth(AuthError::KeyringLocked))
            },
            &mut output,
        )
        .await;
        assert_eq!(code, 1);
        let json = render::single_json_document(&output);
        assert_eq!(
            json["error"]["code"],
            "profile.enroll_signer_identity_incomplete"
        );
        let message = json["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(
                "stellar-agent profile enroll-signer --profile enroll-signer-test --repair-identity"
            ),
            "{message}"
        );
        assert!(message.contains("auth.keyring_locked"), "{message}");
        assert_eq!(pinned.lock().unwrap().as_deref(), Some(derived_g.as_str()));
        assert!(
            KeyringEntry::new(SIGNER_SERVICE, &derived_g)
                .unwrap()
                .get_password()
                .unwrap()
                == s_strkey,
            "the seed is kept"
        );
        assert_eq!(stored_identity(), None);
    }

    #[tokio::test]
    #[serial]
    async fn a_repair_writes_only_the_identity_record_and_is_idempotent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let (s_strkey, derived_g) = seed_material([0x43; 32]);
        KeyringEntry::new(SIGNER_SERVICE, &derived_g)
            .unwrap()
            .set_password(&s_strkey)
            .unwrap();
        let profile = profile_with_signer_account(&derived_g);
        for (written, writer) in [
            (
                true,
                write_keyring_string as fn(&KeyringEntryRef, &str) -> Result<(), WalletError>,
            ),
            (false, write_identity_must_not_be_called),
        ] {
            let loaded = profile.clone();
            let mut output = Vec::new();
            let code = run_with_dependencies(
                &repair_args(),
                move |_n| Ok(loaded.clone()),
                raw_ref_of(&profile),
                pin_signer_must_not_be_called,
                || Ok(()),
                |_| panic!("a repair reads no secret variable"),
                writer,
                &mut output,
            )
            .await;
            assert_eq!(code, 0, "{}", String::from_utf8_lossy(&output));
            let json = render::single_json_document(&output);
            assert_eq!(json["data"]["written"], written);
            assert_eq!(json["data"]["public_address"], derived_g);
            assert_eq!(json["data"]["keyring_account"], "enrolled-identity");
            assert_eq!(stored_identity(), Some(agent_record_of(&derived_g)));
        }
        assert!(
            KeyringEntry::new(SIGNER_SERVICE, &derived_g)
                .unwrap()
                .get_password()
                .unwrap()
                == s_strkey,
            "the seed is unchanged"
        );
    }

    #[tokio::test]
    #[serial]
    async fn a_repair_refuses_a_conflicting_record_or_seed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // Another key's record is a conflict and stays as it is.
        keyring_mock::install().unwrap();
        let (s_strkey, derived_g) = seed_material([0x44; 32]);
        let (_, other_g) = seed_material([0x45; 32]);
        KeyringEntry::new(SIGNER_SERVICE, &derived_g)
            .unwrap()
            .set_password(&s_strkey)
            .unwrap();
        write_keyring_string(&identity_ref(), &agent_record_of(&other_g)).unwrap();
        let profile = profile_with_signer_account(&derived_g);
        let loaded = profile.clone();
        let mut output = Vec::new();
        let code = run_with_dependencies(
            &repair_args(),
            move |_n| Ok(loaded.clone()),
            raw_ref_of(&profile),
            pin_signer_must_not_be_called,
            || Ok(()),
            |_| panic!("a repair reads no secret variable"),
            write_identity_must_not_be_called,
            &mut output,
        )
        .await;
        assert_eq!(code, 1);
        assert_eq!(
            render::single_json_document(&output)["error"]["code"],
            "enroll_signer.identity_conflict"
        );
        assert_eq!(stored_identity(), Some(agent_record_of(&other_g)));

        // A seed that derives to another address than the pin refuses.
        keyring_mock::install().unwrap();
        KeyringEntry::new(SIGNER_SERVICE, &other_g)
            .unwrap()
            .set_password(&s_strkey)
            .unwrap();
        let mismatched = profile_with_signer_account(&other_g);
        let loaded = mismatched.clone();
        let mut output = Vec::new();
        let code = run_with_dependencies(
            &repair_args(),
            move |_n| Ok(loaded.clone()),
            raw_ref_of(&mismatched),
            pin_signer_must_not_be_called,
            || Ok(()),
            |_| panic!("a repair reads no secret variable"),
            write_identity_must_not_be_called,
            &mut output,
        )
        .await;
        assert_eq!(code, 1);
        assert_eq!(
            render::single_json_document(&output)["error"]["code"],
            "auth.signer_key_mismatch"
        );
        assert_eq!(stored_identity(), None);

        // No seed, or no pin, leaves nothing to repair.
        for (account, name) in [
            (other_g.as_str(), "enroll-signer-test"),
            ("default", "second wallet"),
        ] {
            keyring_mock::install().unwrap();
            let unpinned = Profile::builder_testnet_named(
                name,
                SIGNER_SERVICE,
                account,
                "stellar-agent-nonce-enroll-test",
                name,
            )
            .build();
            let loaded = unpinned.clone();
            let mut output = Vec::new();
            let code = run_with_dependencies(
                &EnrollSignerArgs {
                    profile: Some(name.to_owned()),
                    ..repair_args()
                },
                move |_n| Ok(loaded.clone()),
                raw_ref_of(&unpinned),
                pin_signer_must_not_be_called,
                || Ok(()),
                |_| panic!("a repair reads no secret variable"),
                write_identity_must_not_be_called,
                &mut output,
            )
            .await;
            assert_eq!(code, 1, "{account}");
            let expected = if account == "default" {
                "enroll_signer.repair_unpinned"
            } else {
                "auth.keyring_not_found"
            };
            let json = render::single_json_document(&output);
            assert_eq!(json["error"]["code"], expected);
            if account == "default" {
                assert_eq!(
                    json["error"]["message"],
                    "profile 'second wallet' pins no signer address at \
                     `mcp_signer_default.account`, so there is no enrollment to repair. Enroll \
                     the signer with `stellar-agent profile enroll-signer --profile 'second \
                     wallet' --secret-env SIGNER_SEED`."
                );
            }
            assert_eq!(stored_identity(), None);
        }
    }

    #[derive(Debug, clap::Parser)]
    struct Wrap {
        #[command(flatten)]
        args: EnrollSignerArgs,
    }

    #[test]
    fn the_repair_flag_excludes_the_secret_and_the_replacement() {
        use clap::Parser as _;
        use clap::error::ErrorKind;
        let repair = Wrap::try_parse_from(["prog", "--repair-identity"]).unwrap();
        assert_eq!(repair.args.mode, EnrollSignerMode::RepairIdentity);
        for conflicting in [
            vec!["prog", "--repair-identity", "--secret-env", "VAR"],
            vec!["prog", "--repair-identity", "--force"],
        ] {
            assert_eq!(
                Wrap::try_parse_from(conflicting).unwrap_err().kind(),
                ErrorKind::ArgumentConflict
            );
        }
        assert_eq!(
            Wrap::try_parse_from(["prog"]).unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
        let enroll = Wrap::try_parse_from(["prog", "--secret-env", "VAR"]).unwrap();
        assert_eq!(
            enroll.args.mode,
            EnrollSignerMode::Enroll {
                secret_env: "VAR".to_owned(),
                force: false,
            }
        );
        let expected_g = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let full = Wrap::try_parse_from([
            "prog",
            "--profile",
            "ops",
            "--secret-env",
            "VAR",
            "--expected-address",
            expected_g,
            "--force",
        ])
        .unwrap();
        assert_eq!(full.args.profile.as_deref(), Some("ops"));
        assert_eq!(full.args.expected_address.as_deref(), Some(expected_g));
        assert_eq!(
            full.args.mode,
            EnrollSignerMode::Enroll {
                secret_env: "VAR".to_owned(),
                force: true,
            }
        );
    }

    #[tokio::test]
    #[serial]
    async fn a_force_replacement_removes_the_old_identity_before_a_failed_write() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let (s_strkey, derived_g) = seed_material([0x42; 32]);
        let var = unique_var("PARTIAL");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);
        let profile = profile_with_signer_account(&derived_g);
        KeyringEntry::new(SIGNER_SERVICE, &derived_g)
            .unwrap()
            .set_password(&s_strkey)
            .unwrap();
        write_keyring_string(&identity_ref(), &agent_record_of(&derived_g)).unwrap();
        let pinned = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let pinned_for_closure = pinned.clone();
        let raw = raw_ref_of(&profile);
        let mut output = Vec::new();
        let code = run_with_dependencies(
            &args(&var, None, true),
            move |_n| Ok(profile.clone()),
            raw,
            move |_name, account| {
                *pinned_for_closure.lock().unwrap() = Some(account.to_owned());
                Ok(PathBuf::from("/dev/null"))
            },
            || Ok(()),
            |name| std::env::var(name),
            |_entry: &KeyringEntryRef, _value: &str| {
                Err(WalletError::Auth(AuthError::KeyringLocked))
            },
            &mut output,
        )
        .await;
        assert_eq!(code, 1);
        let json = render::single_json_document(&output);
        assert_eq!(
            json["error"]["code"],
            "profile.enroll_signer_identity_incomplete"
        );
        let message = json["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(
                "stellar-agent profile enroll-signer --profile enroll-signer-test --repair-identity"
            ),
            "{message}"
        );
        assert!(message.contains("auth.keyring_locked"), "{message}");
        assert_eq!(pinned.lock().unwrap().as_deref(), None);
        assert!(
            KeyringEntry::new(SIGNER_SERVICE, &derived_g)
                .unwrap()
                .get_password()
                .unwrap()
                == s_strkey,
            "the seed is kept"
        );
        assert_eq!(stored_identity(), None);
    }

    /// A `--force` replacement whose seed write fails after the identity
    /// record was removed reports the removal and what the seed coordinate
    /// still holds, and leaves no record.
    #[tokio::test]
    #[serial]
    async fn a_failed_seed_write_after_the_removal_reports_the_removed_record() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (s_strkey, derived_g) = seed_material([0x45; 32]);
        let (old_seed, _) = seed_material([0x46; 32]);
        for previous in [Some(old_seed.as_str()), None] {
            keyring_mock::install_with_write_error(
                SIGNER_SERVICE,
                &derived_g,
                previous,
                keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("seed"))),
            )
            .unwrap();
            write_keyring_string(&identity_ref(), &agent_record_of(&derived_g)).unwrap();
            let var = unique_var("SEED_AFTER_REMOVAL");
            let _guard = EnvGuard::set(var.clone(), &s_strkey);
            let profile = profile_with_signer_account(&derived_g);
            let raw = raw_ref_of(&profile);
            let mut output = Vec::new();
            let code = run_with_dependencies(
                &args(&var, None, true),
                move |_n| Ok(profile.clone()),
                raw,
                pin_signer_must_not_be_called,
                || Ok(()),
                |name| std::env::var(name),
                write_identity_must_not_be_called,
                &mut output,
            )
            .await;
            assert_eq!(code, 1);
            let json = render::single_json_document(&output);
            assert_eq!(
                json["error"]["code"],
                "profile.enroll_signer_identity_incomplete"
            );
            let message = json["error"]["message"].as_str().unwrap();
            assert!(message.contains("auth.keyring_platform_error"), "{message}");
            assert!(
                message.contains(
                    "The identity record at account 'enrolled-identity' was removed before the \
                     write."
                ),
                "{message}"
            );
            assert_eq!(stored_identity(), None);
            let stored = KeyringEntry::new(SIGNER_SERVICE, &derived_g)
                .unwrap()
                .get_password();
            match previous {
                Some(seed) => {
                    assert!(
                        message.contains("The previous seed is kept. Re-run with `--force`"),
                        "{message}"
                    );
                    assert!(
                        message.contains(
                            "stellar-agent profile enroll-signer --profile enroll-signer-test \
                             --repair-identity"
                        ),
                        "{message}"
                    );
                    assert!(
                        stored.unwrap() == seed,
                        "the previous seed is kept at the coordinate"
                    );
                }
                None => {
                    assert!(
                        message.contains("No seed was stored there. Re-run the command"),
                        "{message}"
                    );
                    assert!(
                        matches!(stored, Err(keyring_core::Error::NoEntry)),
                        "no seed is written"
                    );
                }
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn a_repair_refuses_a_malformed_identity_record() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // A malformed record is a conflict and stays as it is.
        keyring_mock::install().unwrap();
        let (s_strkey, derived_g) = seed_material([0x44; 32]);

        KeyringEntry::new(SIGNER_SERVICE, &derived_g)
            .unwrap()
            .set_password(&s_strkey)
            .unwrap();
        write_keyring_string(&identity_ref(), "malformed identity").unwrap();
        let profile = profile_with_signer_account(&derived_g);
        let loaded = profile.clone();
        let mut output = Vec::new();
        let code = run_with_dependencies(
            &repair_args(),
            move |_n| Ok(loaded.clone()),
            raw_ref_of(&profile),
            pin_signer_must_not_be_called,
            || Ok(()),
            |_| panic!("a repair reads no secret variable"),
            write_identity_must_not_be_called,
            &mut output,
        )
        .await;
        assert_eq!(code, 1);
        assert_eq!(
            render::single_json_document(&output)["error"]["code"],
            "enroll_signer.identity_conflict"
        );
        assert_eq!(stored_identity(), Some("malformed identity".to_owned()));
    }

    #[tokio::test]
    #[serial]
    async fn repair_identity_records_the_enrollment_audit_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let (seed, public) = seed_material([0x49; 32]);
        KeyringEntry::new(SIGNER_SERVICE, &public)
            .unwrap()
            .set_password(&seed)
            .unwrap();
        let mut profile = profile_with_signer_account(&public);
        profile.audit_log_path = dir.path().join("audit.jsonl");
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("enroll-signer-test");
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &profile.audit_log_hash_chain_key_id.service,
            &profile.audit_log_hash_chain_key_id.account,
        )
        .unwrap();
        let loaded = profile.clone();
        let mut output = Vec::new();
        let code = run_with_dependencies(
            &repair_args(),
            move |_| Ok(loaded.clone()),
            raw_ref_of(&profile),
            pin_signer_must_not_be_called,
            || Ok(()),
            |_| panic!("no secret variable"),
            write_keyring_string,
            &mut output,
        )
        .await;
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&output));
        let log = std::fs::read_to_string(&profile.audit_log_path).unwrap();
        assert!(log.contains("signer_identity_enrolled"), "{log}");
        assert!(log.contains("enrolled-identity"));
        assert!(!log.contains(&seed));
    }

    /// Both signer enrollment forms refuse a policy pin and an owner key before
    /// keyring access.
    #[tokio::test]
    #[serial]
    async fn policy_pin_or_owner_coordinate_refuses_without_writing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (_, public_key) = seed_material([0x35; 32]);
        const PIN: &str = "validation.policy_pin_coordinate";
        const OWNER: &str = "validation.key_matches_owner_public_key";
        for (service, account, refusal) in [
            ("custom", "default-PoLiCy-PiN", PIN),
            ("custom-policy-pin.alias", public_key.as_str(), PIN),
            ("stellar-agent-toolsets", "default-policy-pin", PIN),
            ("Stellar-Agent-Owner-x", public_key.as_str(), OWNER),
            ("v1", "default.stellar-agent-owner-prod", OWNER),
        ] {
            let coordinate = KeyringEntryRef::new(service, account);
            for repair in [false, true] {
                for initial in [None, Some("untouched")] {
                    keyring_mock::install().unwrap();
                    let entry =
                        KeyringEntry::new(&coordinate.service, &coordinate.account).unwrap();
                    if let Some(value) = initial {
                        entry.set_password(value).unwrap();
                    }
                    let profile = profile_with_signer_account(&public_key);
                    let mut args = args("UNUSED_PIN_SEED", None, true);
                    if repair {
                        args.mode = EnrollSignerMode::RepairIdentity;
                    }
                    let mut output = Vec::new();
                    let code = run_with_dependencies(
                        &args,
                        |_| Ok(profile.clone()),
                        |_| Ok(coordinate.clone()),
                        pin_signer_must_not_be_called,
                        || panic!("a reserved place refuses before keyring initialization"),
                        |_| panic!("a reserved place refuses before seed access"),
                        write_identity_must_not_be_called,
                        &mut output,
                    )
                    .await;
                    assert_eq!(code, 1);
                    let output: serde_json::Value = serde_json::from_slice(&output).unwrap();
                    assert_eq!(output["error"]["code"], refusal);
                    assert!(
                        output["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains("mcp_signer_default")
                    );
                    match initial {
                        Some(value) => assert_eq!(entry.get_password().unwrap(), value),
                        None => assert!(matches!(
                            entry.get_password(),
                            Err(keyring_core::Error::NoEntry)
                        )),
                    }
                }
            }
        }
    }

    /// Both signer enrollment forms refuse a raw installation coordinate.
    #[tokio::test]
    #[serial]
    async fn installation_coordinate_refuses_without_writing() {
        use crate::common::installation_key_fixture::InstallationKeyFixture;
        for repair in [false, true] {
            let fixture = InstallationKeyFixture::new("stellar-agent-toolsets");
            let profile = profile_with_signer_account("default");
            let mut args = args("UNUSED_PIN_SEED", None, true);
            if repair {
                args.mode = EnrollSignerMode::RepairIdentity;
            }
            let mut output = Vec::new();
            let code = run_with_dependencies(
                &args,
                |_| Ok(profile.clone()),
                |_| Ok(fixture.coordinate.clone()),
                pin_signer_must_not_be_called,
                || fixture.init(),
                |_| Err(std::env::VarError::NotPresent),
                write_keyring_string,
                &mut output,
            )
            .await;
            fixture.assert_refused(code);
            let output: serde_json::Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(
                output["error"]["code"],
                "validation.installation_key_coordinate"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn secret_env_name_marker_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let capture = stellar_agent_test_support::log_capture::CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(capture.clone())
            .finish();
        let _inert = stellar_agent_test_support::log_capture::inert_dispatcher();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker, assert_no_marker_in_text,
        };
        let (seed, account) = seed_material([0x24u8; 32]);
        keyring_mock::install().unwrap();
        for value in [None, Some(seed.as_str()), Some(CREDENTIAL_MARKER)] {
            let invalid = value == Some(CREDENTIAL_MARKER);
            let _seed = value.map(|value| EnvGuard::set(CREDENTIAL_MARKER.to_owned(), value));
            let profile = profile_with_signer_account(&account);
            let loaded = profile.clone();
            let mut output = Vec::new();
            let status = run_with_dependencies(
                &args(CREDENTIAL_MARKER, None, false),
                move |_n| Ok(loaded.clone()),
                raw_ref_of(&profile),
                pin_signer_must_not_be_called,
                || Ok(()),
                |_| {
                    value
                        .map(str::to_owned)
                        .ok_or(std::env::VarError::NotPresent)
                },
                |_, _| Err(AuthError::KeyringLocked.into()),
                &mut output,
            )
            .await;
            assert_eq!(status, 1);
            let rendered = render::single_json_document(&output);
            assert_eq!(
                rendered["error"]["code"],
                if value == Some(seed.as_str()) {
                    "profile.enroll_signer_identity_incomplete"
                } else if invalid {
                    "validation.secret_env_invalid"
                } else {
                    "validation.secret_env_not_set"
                }
            );
            if value != Some(seed.as_str()) {
                assert_eq!(
                    rendered["error"]["message"],
                    if invalid {
                        "the secret environment variable named by the argument must contain a valid S-strkey"
                    } else {
                        "the secret environment variable named by the argument is not set"
                    }
                );
            }
            assert_no_marker_in_text(&rendered.to_string(), CREDENTIAL_MARKER);
            if invalid {
                let error = stellar_agent_network::signing::source::signer_from_env(
                    CREDENTIAL_MARKER,
                    &account,
                )
                .await
                .err()
                .unwrap();
                assert_eq!(error.code(), "validation.secret_env_invalid");
                assert_no_marker(&error, CREDENTIAL_MARKER);
            }
        }
        let error =
            stellar_agent_network::signing::source::signer_from_env(CREDENTIAL_MARKER, &account)
                .await
                .err()
                .unwrap();
        assert_no_marker(&error, CREDENTIAL_MARKER);
        stellar_agent_test_support::rejected_value::assert_no_marker_in_text(
            &capture.captured_str(),
            "CREDMARKER7",
        );
    }
}
