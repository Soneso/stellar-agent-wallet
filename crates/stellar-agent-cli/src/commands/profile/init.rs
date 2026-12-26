//! `stellar-agent profile init`: create a profile, the keys only the wallet
//! uses, and, with a secret key at hand, its signer.
//!
//! Docs and the MCP server's first-run guidance reference this command as the
//! way to move past the in-memory testnet fallback (see
//! [`stellar_agent_core::profile::loader::load_default_or_testnet_fallback`]).
//! It builds a version-2 profile (or version-3 for a protected testnet profile
//! created with `--protections mainnet-equivalent`) with the
//! per-profile-derived keyring entry references
//! [`Profile::builder_testnet_named`] / [`Profile::builder_mainnet_named`]
//! produce, then writes it to `<profile_dir>/<name>.toml`.
//!
//! # Keyring references
//!
//! The signer and nonce coordinates come from
//! [`KeyringEntryRef::default_signer`] / [`KeyringEntryRef::default_nonce`]
//! (`stellar-agent-signer-<name>` / `stellar-agent-nonce-<name>`), the same
//! derivations `load_default_or_testnet_fallback`'s in-memory fallback
//! profile uses. Both accounts are seeded with the placeholder `"default"`:
//! the signer's G-strkey identity is not known until a seed is enrolled (see
//! "Account-as-identity" in `enroll_signer.rs`'s module documentation for how
//! an enrollment pins it). The five security-substrate references
//! (`audit_log_hash_chain_key_id`, `policy_owner_key_id`, `attestation_key_id`,
//! `counterparty_cache_key_id`, `policy_window_state_key_id`) are derived from
//! the profile name by [`Profile::builder_testnet_named`] /
//! [`Profile::builder_mainnet_named`].
//!
//! # Keys
//!
//! After the profile file is written, `init` creates the audit key, the
//! commit-nonce key and the attestation key, in this order and on every engine.
//! No signing verb proceeds without the audit key, MCP payment simulation needs
//! the nonce key, and an approval needs the attestation key. The audit key
//! comes first, so the `keyring_key_written` rows of the others have a keyed
//! log. Every row `init` writes names `profile_init`.
//!
//! A key that exists stays: a new audit key would need a rekey of its log, and
//! a new nonce or attestation key would void what the old one signed. One that
//! exists and cannot be used refuses. `init` works on the profile it built and
//! never loads it again, so neither a changed file nor an environment variable
//! can send a key to another coordinate.
//!
//! The owner key is not created here: its secret does not belong on the
//! machine of the agent.
//!
//! # Signer
//!
//! `--secret-env <VAR>` names the variable that holds the signer's secret key.
//! Without the flag, and with a terminal on stdin and stderr, `init` asks for
//! it without echo; an empty answer or the end of input leaves the enrollment
//! to `enroll-signer`. Without a terminal nothing is asked. The secret is
//! checked before the first write and enrolled after the keys, by the
//! enrollment of [`super::enroll_signer`]. An enrolled key is never replaced.
//!
//! # Engine default
//!
//! `--engine` defaults to `v1`; [`PolicyEngineKind::default`] is `V1`.
//! V1 setup requires an enrolled owner key and an existing policy file signed
//! with `sign-policy`. For a standard testnet profile the operator writes a
//! version 1 file; for a protected profile `init` generates a version 2 file to
//! review. The CLI reference's `profile init` entry links the complete setup
//! sequence. A standard testnet `--engine noop` profile serves reads and
//! payment simulation at once, and signs once its signer is enrolled. The Noop
//! engine restricts a protected profile to non-destructive calls.
//! `smart-account multicall` requires `v1` and refuses a Noop profile with
//! `policy.engine_required`.
//!
//! # Endpoint rule
//!
//! Mainnet has no default endpoint, so `init` refuses `--network mainnet`
//! without `--rpc-url`. Testnet does not require the flag: an omitted
//! `--rpc-url` takes the built-in testnet endpoint.
//!
//! The resolved `rpc_url` must pass the endpoint rule the profile loader
//! applies ([`stellar_agent_core::profile::schema::check_endpoint_url_for_requirements`]): an
//! `http` or `https` URL on every chain, and on protected profiles an `https` URL with no
//! username or password. `init` therefore never writes a file the loader
//! would refuse.
//!
//! # Fee cap
//!
//! Mainnet profiles and protected testnet V1 profiles store
//! `classic_max_fee_per_op_stroops = 10000`. This provisioning cap does not
//! change transaction fee defaults or grant verified consent.
//!
//! # Protected presets
//!
//! For a protected V1 profile, `init` also writes the unsigned
//! `version = 2` policy body of a spending preset to
//! `<policy_dir>/<name>.toml`. `--preset` names it (default `api-day`),
//! `--asset` picks USDC or XLM, and XLM takes `--tolerated-loss` and
//! `--typical-payment`. `--unlisted-budget` chooses one budget for
//! unlisted recipients, shared by every payment tool, and `--total-budget`
//! a non-renewing total for the signed policy's digest (see
//! `stellar_agent_core::policy::v1::presets::TOTAL_BUDGET_ALLOCATION_RULE`).
//! These flags and `--output` apply to protected V1 profiles only.
//! USDC uses the repository pin for the actual chain; XLM keeps its amount inputs.
//!
//! At a terminal (stdin and stderr), `init` asks for a missing XLM amount,
//! for a missing unlisted choice of an api preset, and for a missing total
//! budget choice. Without a terminal the total budget is chosen, and any
//! other missing input refuses with `profile.preset_input_required`.
//!
//! Before any write, `init` writes the spending preview to stderr. It holds
//! the summary of the body, with `authority_status = "draft"`, and the
//! funding plan, as one JSON line or, with `--output table`, a table. The policy
//! file follows, then the profile, the keys and the signer, then the envelope,
//! whose `data` carries `spending_summary` and `plan`. The policy file is
//! written without replacing a file: an existing file of equal bytes is kept,
//! so a rerun continues, and other content refuses. Every refusal after the
//! preview carries it at `error.details.preview`.
//!
//! # Refusal order
//!
//! The flag parser refuses a malformed `--rpc-url`, and one that carries
//! userinfo, before the command runs: exit code `1` with one
//! `validation.usage_error` envelope on stdout, whose message never repeats
//! the rejected value. After the arguments parse, `init` refuses in this
//! order: an unsafe profile name, a pending deletion record,
//! `--network mainnet --protections standard`,
//! mainnet without `--rpc-url`, a name whose keys would sit at the place of an
//! owner key, a destination that holds anything but the file this run would
//! write, a new name whose state files another profile uses, and an endpoint
//! that breaks the endpoint rule. Then
//! come a spending flag outside protected V1, the variable of `--secret-env`, a
//! refused preset input, a generated body that does not load, the answer to the
//! signer prompt, and an unwritable preview. Nothing is written before these.
//! The policy file, the profile write, the keys and the enrollment follow.
//!
//! # Second run
//!
//! `init` keeps an existing `<name>.toml` whose bytes equal the file it would
//! write and continues with the keys that are missing, so the same command
//! finishes an interrupted setup. Other content refuses, and the refusal names
//! none of it. A profile with an enrolled signer always differs, because the
//! enrollment pins the address in the file. The write goes through
//! [`stellar_agent_core::profile::loader::save_new_or_equal_to_dir`], which
//! never replaces a file: one that appears between the check and the write gets
//! the same comparison.
//!
//! A refusal after the profile write says what exists and what to run next,
//! unless it names its own remedy or a rerun would meet it again.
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
//!     "path": "/home/user/.local/share/stellar-agent/profiles/default.toml",
//!     "chain_id": "stellar:testnet",
//!     "protections": "standard",
//!     "rpc_url": "https://soroban-testnet.stellar.org",
//!     "engine": "v1",
//!     "next_steps": [
//!       "Run `stellar-agent profile enroll-signer --profile default --secret-env SIGNER_SEED` to register the MCP signer seed.",
//!       "Run `stellar-agent profile enroll-owner-key --profile default --secret-env OWNER_SEED` to enroll the policy-file owner key.",
//!       "Create the V1 policy file `policies/default.toml` in the wallet's state directory, with `version = 1` and `scope = \"profile:default\"` (see \"Create the V1 policy file\" in the getting-started guide).",
//!       "Run `stellar-agent profile sign-policy --profile default --secret-env OWNER_SEED` to sign `policies/default.toml`."
//!     ]
//!   },
//!   "request_id": "..."
//! }
//! ```
//!
//! After an enrollment `data` carries `signer_address`, and `next_steps` no
//! longer names `enroll-signer`.
//!
//! # Errors
//!
//! Returns exit code `1`, with these refusals in this order:
//!
//! - `io.profile_save` when no profile directory can be determined.
//! - `validation.config_invalid` when the profile name is not a safe path
//!   component.
//! - `profile.deletion_pending` when a deletion record of the name exists.
//! - `validation.config_invalid` when `--network mainnet` is combined with
//!   `--protections standard`.
//! - `validation.mainnet_rpc_url_required` when `--network mainnet` is
//!   selected without `--rpc-url`.
//! - `validation.key_matches_owner_public_key` when a later part of the name
//!   starts with `stellar-agent-owner-`, as in `a.stellar-agent-owner-b`: the
//!   keys of such a profile would sit at the place of an owner key.
//! - `validation.profile_already_exists` when the file of `--profile <NAME>`
//!   exists with other content or is no regular file.
//! - `validation.profile_state_name_taken` when the profile is new and another
//!   profile uses the state files of its name: `a.b` and `a_b` share them.
//!   `profile.deletion_pending` when an unfinished deletion still holds them.
//! - `validation.config_invalid` when the profiles directory cannot be read.
//! - `validation.config_invalid` when the resolved `rpc_url` breaks the
//!   endpoint rule.
//! - `validation.usage_error` when a spending flag or `--output` is given
//!   outside protected V1 initialization. The message names the flags,
//!   never their values.
//! - `validation.secret_env_not_set` and `validation.secret_env_invalid` for
//!   the variable of `--secret-env`.
//! - `profile.preset_invalid` for an unknown preset, a malformed amount, or
//!   an amount flag on a USDC preset. It also covers `--unlisted-budget yes`
//!   on a preset other than api, a derived limit of zero, and an answer that
//!   is not yes or no.
//! - `profile.preset_input_required` for a missing XLM amount or a missing
//!   unlisted choice of an api preset that no terminal can supply.
//! - `internal.unexpected_state` when the generated policy body does not
//!   load.
//! - `profile.signer_prompt_unreadable` when the terminal cannot be written or
//!   read, and `profile.signer_secret_invalid` for an answer that is no secret
//!   key.
//! - `profile.spending_preview_unwritable` when the preview cannot be
//!   written to stderr; nothing is written.
//! - `profile.policy_already_exists` when the policy file holds other
//!   content, and `profile.preset_write_failed` when it cannot be written;
//!   the profile is not written.
//! - `validation.profile_already_exists` when a profile file with other content
//!   appears before the no-clobber write, `validation.profile_state_name_taken`
//!   when a profile that shares the state files appears before it, and
//!   `profile.busy` while another command holds the profile lock.
//! - `io.profile_save` when the profile write itself fails (I/O error,
//!   unwritable directory). When only the last flush of the directory failed,
//!   the profile file is in place, and a second run keeps it.
//! - The refusals of the key writes and of the enrollment, under the codes of
//!   `rotate-audit-key`, `rotate-nonce-key`, `rotate-attestation-key` and
//!   `enroll-signer`; `nonce.*` and `approval.*` for an existing key that
//!   cannot be used.

use std::env::VarError;
use std::future::Future;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use serde::Serialize;

use stellar_agent_core::approval::attest::{ATTESTATION_KEY_FIELD, load_attestation_key};
use stellar_agent_core::audit_log::BindingCheck;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{
    AuthError, InternalError, KeyringMissingCause, PROFILE_SIGNER_ALREADY_PINNED, ValidationError,
    WalletError,
};
use stellar_agent_core::policy::v1::presets::{
    self, Archetype, AuthorityStatus, DEFAULT_PRESET, DerivedSpending,
    PRESET_FEE_PER_OPERATION_STROOPS, PresetAsset, PresetError, PresetInput, PresetPlan,
    SpendingSummary,
};
use stellar_agent_core::policy::v1::validate_unsigned_policy_document;
#[cfg(test)]
use stellar_agent_core::profile::caip2::{Caip2, MAINNET_PASSPHRASE};
use stellar_agent_core::profile::loader::{self, ProfileSaveError};
use stellar_agent_core::profile::name::{
    ENROLL_SIGNER_OPTIONS, bind_signer_command, enroll_owner_key_command, enroll_signer_command,
    shell_word, sign_policy_command,
};
use stellar_agent_core::profile::owner_key::{OwnerKeyContext, refuse_reserved_key_coordinate};
use stellar_agent_core::profile::protections::{ProtectionRequirements, ProtectionSetting};
use stellar_agent_core::profile::schema::{
    KeyringEntryRef, PolicyEngineKind, Profile, default_policy_dir,
};
use stellar_agent_core::redact::redact_url_authority;
use stellar_agent_network::keyring::{
    AUDIT_KEY_FIELD, check_audit_binding, init_platform_keyring_store, write_keyring_string,
};
use stellar_agent_nonce::mint::NONCE_KEY_FIELD;
use stellar_agent_nonce::{NonceError, NonceMint};
use stellar_agent_stablecoin::pins::{USDC_MAINNET_ISSUER, USDC_TESTNET_ISSUER};

use super::PROVISIONING_CLASSIC_FEE_CAP_STROOPS;
use super::enroll_signer::{
    CheckedSigner, ENTRY_EXISTS, EnrollmentTarget, IDENTITY_BOUND_ELSEWHERE, IDENTITY_INCOMPLETE,
    check_signer_secret, enroll, signer_from_secret_env, stored_signer_ref,
};
use super::rotate_attestation_key::write_attestation_key;
use super::rotate_audit_key::{
    LOST_AUDIT_KEY_RUNBOOK, RotateRefusal, existing_audit_key, refusal_envelope, write_audit_key,
};
use super::rotate_nonce_key::write_nonce_key;
use crate::common::network::{EndpointUrlFlag, TargetNetwork};
use crate::common::spending_preview::{SpendingPreview, with_shown_preview};
use crate::common::tty::{
    HiddenLine, read_hidden_line, read_line_from_terminal, stdin_and_stderr_are_terminals,
};
use crate::common::{render, resolve_profile_name, validate_path_component_ascii_safe};

/// The name every audit row of `init` carries, also the rows of the key writes
/// and the enrollment it shares with other commands. The warning about a refused
/// memory lock for the signer's secret key names it too.
const INIT_TOOL: &str = "profile_init";

/// The prompt for the signer's secret key, written to stderr.
const SIGNER_PROMPT: &str = "Secret key of the account that signs payments (S..., not shown). \
                             Press Enter to enroll it later: ";

/// What a refusal of a missing key adds when a rerun creates that key. The rerun
/// keeps the equal profile file and the keys that exist.
const MISSING_KEYS_REMEDY: &str =
    "The profile is written. Run the same command again to create the missing keys.";

/// The remedy for a profile name that puts the derived keys at the place of an
/// owner key. `init` takes every coordinate from the name, so the operator
/// cannot point the field elsewhere, as the refusal itself suggests.
const RESERVED_NAME_REMEDY: &str =
    "`profile init` derives that entry from the profile name, so choose another name.";

/// The sub-code that leads the detail of a log that shows entry tags or other
/// keyed history while the store holds no audit key. The unusable-log error has
/// one wire code for every condition, so only its detail tells them apart.
const LOST_AUDIT_KEY_SUB_CODE: &str = "audit.chain_key_unavailable:";

/// The operation that a failed write of the profile file names. It holds no
/// profile name, because the refusal must not repeat a name that was typed.
const WRITE_OPERATION: &str = "failed to write the profile";

/// The enrollment refusals that name their own remedy, or that every
/// enrollment of this signer meets again.
const FINAL_ENROLLMENT_REFUSALS: [&str; 4] = [
    IDENTITY_INCOMPLETE,
    ENTRY_EXISTS,
    IDENTITY_BOUND_ELSEWHERE,
    PROFILE_SIGNER_ALREADY_PINNED,
];

/// The payment asset of a spending preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PresetAssetArg {
    /// USDC of the issuer that the wallet knows for the network.
    #[value(name = "USDC")]
    Usdc,
    /// The currency of the Stellar network itself.
    #[value(name = "XLM")]
    Xlm,
}

impl PresetAssetArg {
    /// The code the prompts name.
    const fn code(self) -> &'static str {
        match self {
            Self::Usdc => "USDC",
            Self::Xlm => "XLM",
        }
    }
}

/// The answer of `--unlisted-budget` and `--total-budget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum YesNo {
    Yes,
    No,
}

/// Arguments for `stellar-agent profile init`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct InitArgs {
    /// Name of the profile to create. Default: `STELLAR_AGENT_PROFILE`, then `default`.
    #[arg(long = "profile", value_name = "NAME")]
    pub(super) profile: Option<String>,

    /// Network of the profile: `testnet` or `mainnet`.
    #[arg(long, default_value_t = TargetNetwork::Testnet, value_name = "NETWORK")]
    network: TargetNetwork,

    /// `mainnet-equivalent` makes a protected profile: it sends only with a confirmed signer, a
    /// second RPC endpoint and protections switched on, and you approve with a passkey. `standard`
    /// needs none of these and is for tests. Default: `standard` on testnet; mainnet is always
    /// `mainnet-equivalent`.
    #[arg(long, value_name = "LEVEL")]
    protections: Option<ProtectionSetting>,

    /// RPC endpoint of the profile. Default on testnet: the public one. Mainnet needs this option,
    /// and a protected profile needs `https`. It must not contain a user name or password.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    rpc_url: Option<String>,

    /// Name of the environment variable that holds the signer's secret key, never the key itself.
    /// Without it, a terminal asks; without a terminal, no signer is stored.
    #[arg(long, value_name = "VAR")]
    secret_env: Option<String>,

    /// `v1` acts only within rules that the owner signed. `noop` checks no rules, and a protected
    /// profile cannot send with it.
    #[arg(long, default_value_t = PolicyEngineKind::V1, value_name = "ENGINE")]
    engine: PolicyEngineKind,

    /// Ready set of spending rules to start from: `api`, `compute`, `shop` or `business` for what
    /// the agent pays, then `-day`, `-week` or `-2weeks` for how long you leave it alone. Default:
    /// `api-day`.
    #[arg(long, value_name = "NAME")]
    preset: Option<String>,

    /// Asset that the agent pays with. Default: `USDC`.
    #[arg(long, value_enum, value_name = "USDC|XLM")]
    asset: Option<PresetAssetArg>,

    /// XLM that you accept to lose during the time in the preset's name. Needed with `XLM`, where
    /// a terminal asks; refused with `USDC`, where the preset fixes it.
    #[arg(long, value_name = "AMOUNT")]
    tolerated_loss: Option<String>,

    /// XLM of a usual payment. Needed with `XLM`, where a terminal asks; refused with `USDC`, where
    /// the preset fixes it.
    #[arg(long, value_name = "AMOUNT")]
    typical_payment: Option<String>,

    /// With `yes`, the agent may also pay addresses that your rules do not list, up to a limit per
    /// payment and per day that all payment tools share; above it, each payment needs your
    /// approval. Needed with an `api` preset, where a terminal asks; the others refuse `yes`.
    #[arg(long, value_enum, value_name = "yes|no")]
    unlisted_budget: Option<YesNo>,

    /// With `yes`, all payments together stay within the tolerated loss. Each signature of the rules
    /// starts a new count. A terminal asks. Default: `yes`.
    #[arg(long, value_enum, value_name = "yes|no")]
    total_budget: Option<YesNo>,

    /// Format of the preview on stderr: `json` or `table`. Default: `json`. The output on stdout is
    /// always JSON.
    #[arg(long, value_name = "FORMAT")]
    output: Option<OutputFormat>,
}

/// Success payload for the `profile init` envelope.
#[derive(Debug, Serialize)]
struct InitData {
    /// Name of the profile that was created.
    profile: String,
    /// Path the profile TOML was written to.
    path: String,
    /// CAIP-2 chain id (`"stellar:testnet"` or `"stellar:mainnet"`).
    chain_id: String,
    /// Effective protection level (`"standard"` or `"mainnet-equivalent"`).
    protections: String,
    /// Resolved Soroban RPC endpoint as scheme, host, and port only.
    rpc_url: String,
    /// Selected policy engine (`"v1"` or `"noop"`).
    engine: String,
    /// The address of the signer this run enrolled.
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_address: Option<String>,
    /// Operator-facing guidance: the steps left before the profile can sign,
    /// in order. See [`next_steps_for_requirements`].
    next_steps: Vec<String>,
    /// The bounds of the generated policy body, on protected V1 profiles.
    #[serde(skip_serializing_if = "Option::is_none")]
    spending_summary: Option<SpendingSummary>,
    /// The funding plan of the preset, on protected V1 profiles.
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<PresetPlan>,
}

/// Runs `stellar-agent profile init`.
///
/// Returns `0` on success, `1` on error.
///
/// # Panics
///
/// Never panics.
pub(super) async fn run(args: &InitArgs) -> i32 {
    let profile_dir = match loader::default_profile_dir() {
        Ok(dir) => dir,
        Err(e) => {
            render::render_json(&Envelope::<()>::err(
                &ProfileSaveError::NoStateDir(e).to_wallet_error(WRITE_OPERATION),
            ));
            return 1;
        }
    };
    let policy_dir = match default_policy_dir() {
        Ok(dir) => dir,
        Err(e) => {
            render::render_json(&internal_refusal(format!(
                "could not determine policy directory: {e}"
            )));
            return 1;
        }
    };
    run_with_dependencies(
        args,
        Dependencies {
            profile_dir: &profile_dir,
            policy_dir: &policy_dir,
            stderr: &mut std::io::stderr(),
            read_line: || read_line_from_terminal("profile-init-answer"),
            read_hidden: read_hidden_line,
            read_secret: |name: &str| std::env::var(name),
            init_keyring: init_platform_keyring_store,
            pin_signer: |name: &str, account: &str| {
                loader::pin_signer_account_on_disk(name, &profile_dir, account)
            },
        },
    )
    .await
}

/// The directories, streams, readers and stores of [`run_with_dependencies`].
struct Dependencies<'a, ReadLine, ReadHidden, ReadSecret, InitKeyring, PinSigner> {
    /// The directory of the profile file.
    profile_dir: &'a Path,
    /// The directory of the policy file.
    policy_dir: &'a Path,
    /// The stream of the prompts and the spending preview.
    stderr: &'a mut dyn Write,
    /// Reads the answer to a preset question.
    read_line: ReadLine,
    /// Writes the signer prompt and reads the answer without echo.
    read_hidden: ReadHidden,
    /// Reads the variable of `--secret-env`.
    read_secret: ReadSecret,
    /// Initializes the platform keyring store.
    init_keyring: InitKeyring,
    /// Pins the signer's address in the profile file.
    pin_signer: PinSigner,
}

/// Network target validated by [`validate_init`]: mainnet always carries its
/// explicit RPC endpoint.
#[derive(Debug, Clone, Copy)]
enum ValidatedInitNetwork<'a> {
    Testnet { rpc_url: Option<&'a str> },
    Mainnet { rpc_url: &'a str },
}

/// First-stage typed refusals, evaluated before any build or write work.
///
/// Pinned by unit tests via the wire codes, in this order:
/// `validation.config_invalid` (unsafe profile name),
/// `profile.deletion_pending` (deletion record present),
/// `validation.config_invalid` (`--network mainnet --protections standard`),
/// and `validation.mainnet_rpc_url_required` (mainnet without `--rpc-url`).
/// [`prepare_profile`] continues with the refusals that need the built profile.
fn validate_init<'a>(
    args: &'a InitArgs,
    profile_name: &str,
    profile_dir: &Path,
) -> Result<ValidatedInitNetwork<'a>, WalletError> {
    // The name becomes a path component (`<profile_dir>/<name>.toml`);
    // reject path traversal / control characters before any filesystem access.
    // `ConfigInvalid` is the profile-resolution validation code `profile show`
    // reports for the same input class.
    if let Err(reason) = validate_path_component_ascii_safe(profile_name) {
        return Err(WalletError::Validation(ValidationError::ConfigInvalid {
            component: "profile",
            reason: format!("the profile name is not a valid profile name: {reason}"),
        }));
    }

    loader::ensure_no_deletion_record(profile_name, profile_dir)
        .map_err(|error| WalletError::Validation(error.to_validation_error()))?;

    if let Err(err) = ProtectionRequirements::derive(args.network.caip2(), args.protections) {
        return Err(WalletError::Validation(ValidationError::ConfigInvalid {
            component: "protections",
            reason: err.to_string(),
        }));
    }

    let network = match args.network {
        TargetNetwork::Testnet => ValidatedInitNetwork::Testnet {
            rpc_url: args.rpc_url.as_deref(),
        },
        TargetNetwork::Mainnet => {
            let rpc_url = args.rpc_url.as_deref().ok_or(WalletError::Validation(
                ValidationError::MainnetRpcUrlRequired,
            ))?;
            ValidatedInitNetwork::Mainnet { rpc_url }
        }
    };
    Ok(network)
}

/// Builds the profile `init` writes, after every refusal that needs no input
/// from the operator.
///
/// # Errors
///
/// The refusals of [`validate_init`], then:
///
/// - The refusal of [`refuse_reserved_key_coordinate`] when the name puts a key
///   that [`create_missing_keys`] creates at a reserved place.
/// - `validation.profile_already_exists` when the destination holds anything
///   but the file this run would write.
/// - `validation.profile_state_name_taken` when the profile is new and another
///   profile uses the state files of its name, `profile.deletion_pending` when
///   an unfinished deletion holds them, and `validation.config_invalid` when
///   the profiles directory cannot be read.
/// - `validation.config_invalid` for the `rpc_url` component when the URL
///   breaks the endpoint rule. The message names the field and the rule,
///   never the URL.
fn prepare_profile(
    args: &InitArgs,
    profile_name: &str,
    profile_dir: &Path,
) -> Result<Profile, WalletError> {
    let network = validate_init(args, profile_name, profile_dir)?;
    let profile = build_profile(args, network, profile_name);
    for (coordinate, field) in [
        (&profile.audit_log_hash_chain_key_id, AUDIT_KEY_FIELD),
        (&profile.mcp_nonce_key_alias, NONCE_KEY_FIELD),
        (&profile.attestation_key_id, ATTESTATION_KEY_FIELD),
    ] {
        refuse_reserved_key_coordinate(coordinate, field)?;
    }
    loader::check_new_or_equal_in_dir(profile_name, &profile, profile_dir)
        .and_then(|()| loader::check_state_name_in_dir(profile_name, profile_dir))
        .map_err(|error| error.to_wallet_error(WRITE_OPERATION))?;
    // The same rule the loader applies at load time, so `init` never persists
    // a file the loader would then refuse.
    profile.validate_endpoint_urls().map_err(|e| {
        WalletError::Validation(ValidationError::ConfigInvalid {
            component: "rpc_url",
            reason: e.to_string(),
        })
    })?;
    Ok(profile)
}

/// Builds the profile `init` writes.
///
/// Signer and nonce references come from the shared
/// [`KeyringEntryRef::default_signer`] / [`KeyringEntryRef::default_nonce`]
/// derivations. These are the helpers the loader's synthesized first-run
/// fallback uses, with the placeholder `"default"` account; the named builders
/// derive the five security-substrate references from `profile_name`.
fn build_profile(
    args: &InitArgs,
    network: ValidatedInitNetwork<'_>,
    profile_name: &str,
) -> Profile {
    let signer = KeyringEntryRef::default_signer(profile_name);
    let nonce = KeyringEntryRef::default_nonce(profile_name);

    let mut builder = match network {
        ValidatedInitNetwork::Testnet { rpc_url } => {
            let builder = Profile::builder_testnet_named(
                profile_name,
                &signer.service,
                &signer.account,
                &nonce.service,
                &nonce.account,
            )
            .protections(args.protections);
            match rpc_url {
                Some(url) => builder.rpc_url(url),
                None => builder,
            }
        }
        ValidatedInitNetwork::Mainnet { rpc_url } => Profile::builder_mainnet_named(
            profile_name,
            rpc_url,
            &signer.service,
            &signer.account,
            &nonce.service,
            &nonce.account,
        )
        .protections(None)
        .classic_max_fee_per_op_stroops(Some(PROVISIONING_CLASSIC_FEE_CAP_STROOPS)),
    };
    if args.engine == PolicyEngineKind::Noop {
        builder = builder.with_noop_engine();
    } else if args.network == TargetNetwork::Testnet
        && args.protections == Some(ProtectionSetting::MainnetEquivalent)
    {
        builder =
            builder.classic_max_fee_per_op_stroops(Some(PROVISIONING_CLASSIC_FEE_CAP_STROOPS));
    }
    builder.build()
}

/// The spending flags given in `args`, in help order.
fn spending_flags(args: &InitArgs) -> Vec<&'static str> {
    [
        ("--preset", args.preset.is_some()),
        ("--asset", args.asset.is_some()),
        ("--tolerated-loss", args.tolerated_loss.is_some()),
        ("--typical-payment", args.typical_payment.is_some()),
        ("--unlisted-budget", args.unlisted_budget.is_some()),
        ("--total-budget", args.total_budget.is_some()),
        ("--output", args.output.is_some()),
    ]
    .into_iter()
    .filter_map(|(flag, given)| given.then_some(flag))
    .collect()
}

/// Refuses spending flags outside protected V1 initialization, where
/// no policy body is generated. The message names the flags, never their
/// values.
fn spending_flag_refusal(args: &InitArgs) -> Option<Envelope<()>> {
    let flags = spending_flags(args);
    (!flags.is_empty()).then(|| {
        Envelope::err_raw(
            "validation.usage_error",
            format!(
                "{}: these flags apply only to protected profiles with --engine v1",
                flags.join(", ")
            ),
        )
    })
}

/// The envelope of a refused preset input. An input that a terminal could
/// supply names its flag and the prompt.
fn preset_refusal(error: &PresetError) -> Envelope<()> {
    let message = match error {
        PresetError::InputRequired(name) => format!(
            "{error}; pass --{}, or run at a terminal to answer its prompt",
            name.replace('_', "-")
        ),
        PresetError::Invalid(_) => error.to_string(),
    };
    Envelope::err_raw(error.code(), message)
}

/// The envelope of an internal failure.
fn internal_refusal(detail: String) -> Envelope<()> {
    Envelope::err(&WalletError::Internal(InternalError::UnexpectedState {
        detail,
    }))
}

/// Asks the operator at a terminal, or refuses without one.
struct Prompter<'a, F> {
    terminal: bool,
    stderr: &'a mut dyn Write,
    read_line: &'a mut F,
}

impl<F, Fut> Prompter<'_, F>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<Option<String>>>,
{
    /// Writes `prompt` to stderr, flushes, and reads one answer.
    ///
    /// The answer loses its line ending, `\r\n` from a Windows terminal
    /// included, and then its surrounding spaces.
    ///
    /// # Errors
    ///
    /// [`PresetError::InputRequired`] naming `input` without a terminal, and
    /// when the prompt cannot be written or the answer cannot be read, end
    /// of input included.
    async fn ask(&mut self, prompt: &str, input: &'static str) -> Result<String, PresetError> {
        let required = || PresetError::InputRequired(input);
        if !self.terminal {
            return Err(required());
        }
        self.stderr
            .write_all(prompt.as_bytes())
            .and_then(|()| self.stderr.flush())
            .map_err(|_| required())?;
        match (self.read_line)().await {
            Ok(Some(line)) => Ok(line
                .trim_end_matches(['\r', '\n'])
                .trim_matches(' ')
                .to_owned()),
            Ok(None) | Err(_) => Err(required()),
        }
    }
}

/// Builds the `total_budget` question of `profile init`.
fn total_budget_prompt(loss_stroops: i128, code: &str) -> String {
    format!(
        "Limit total spending to {} {code} for this policy? {} [Y/n]: ",
        presets::format_amount(loss_stroops),
        presets::TOTAL_BUDGET_ALLOCATION_RULE
    )
}

/// Resolves the preset inputs from the flags and, at a terminal, the
/// prompts, and derives the limits.
///
/// The flags are checked before any prompt: an input [`presets::derive`]
/// refuses as invalid never reaches a prompt. The prompts then ask for a
/// missing XLM tolerated loss and typical payment, in that order. A missing
/// unlisted choice of an api preset follows, then a missing total budget
/// choice. Without a terminal the total budget is chosen and every
/// other missing input refuses.
async fn preset_spending<F, Fut>(
    args: &InitArgs,
    stderr: &mut dyn Write,
    read_line: &mut F,
) -> Result<DerivedSpending, PresetError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<Option<String>>>,
{
    let preset = presets::find_preset(args.preset.as_deref().unwrap_or(DEFAULT_PRESET))?;
    let asset_arg = args.asset.unwrap_or(PresetAssetArg::Usdc);
    let code = asset_arg.code();
    let amount = |flag: &Option<String>| flag.as_deref().map(presets::parse_amount).transpose();
    let mut input = PresetInput {
        preset,
        asset: match asset_arg {
            PresetAssetArg::Usdc => PresetAsset::Usdc {
                issuer: match args.network {
                    TargetNetwork::Mainnet => USDC_MAINNET_ISSUER,
                    TargetNetwork::Testnet => USDC_TESTNET_ISSUER,
                }
                .to_owned(),
            },
            PresetAssetArg::Xlm => PresetAsset::Native,
        },
        tolerated_loss_stroops: amount(&args.tolerated_loss)?,
        typical_payment_stroops: amount(&args.typical_payment)?,
        unlisted_budget: args.unlisted_budget == Some(YesNo::Yes),
        total_budget: args.total_budget != Some(YesNo::No),
    };
    if let Err(error @ PresetError::Invalid(_)) = presets::derive(&input) {
        return Err(error);
    }
    let mut prompter = Prompter {
        terminal: stdin_and_stderr_are_terminals(),
        stderr,
        read_line,
    };
    if input.asset == PresetAsset::Native {
        if input.tolerated_loss_stroops.is_none() {
            let answer = prompter
                .ask("Tolerated loss in XLM: ", "tolerated_loss")
                .await?;
            input.tolerated_loss_stroops = Some(presets::parse_amount(&answer)?);
        }
        if input.typical_payment_stroops.is_none() {
            let answer = prompter
                .ask("Typical payment in XLM: ", "typical_payment")
                .await?;
            input.typical_payment_stroops = Some(presets::parse_amount(&answer)?);
        }
    }
    if preset.archetype == Archetype::Api && args.unlisted_budget.is_none() {
        let budget = presets::derive_unlisted_budget(&input)?;
        let question = format!(
            "Allow payments to unlisted recipients up to {} {code} per rolling day, shared by \
             all payment tools, at most {} {code} per payment? [yes/no]: ",
            presets::format_amount(budget.per_day_stroops),
            presets::format_amount(budget.per_payment_stroops)
        );
        let answer = prompter.ask(&question, "unlisted_budget").await?;
        input.unlisted_budget = if answer.eq_ignore_ascii_case("yes") {
            true
        } else if answer.eq_ignore_ascii_case("no") {
            false
        } else {
            return Err(PresetError::Invalid(
                "the unlisted budget answer must be yes or no".to_owned(),
            ));
        };
    }
    if args.total_budget.is_none() && prompter.terminal {
        let loss = input
            .tolerated_loss_stroops
            .unwrap_or(preset.tolerated_loss_stroops);
        let question = total_budget_prompt(loss, code);
        let answer = prompter.ask(&question, "total_budget").await?;
        input.total_budget = match answer.to_ascii_lowercase().as_str() {
            "" | "y" | "yes" => true,
            "n" | "no" => false,
            _ => {
                return Err(PresetError::Invalid(
                    "the total budget answer must be y, yes, n, or no".to_owned(),
                ));
            }
        };
    }
    presets::derive(&input)
}

/// The generated policy body of a protected V1 profile with its preview.
struct GeneratedPolicy {
    body: String,
    summary: SpendingSummary,
    plan: PresetPlan,
}

/// Derives the preset, writes its body, and checks that the body loads.
async fn generate_policy<F, Fut>(
    args: &InitArgs,
    profile_name: &str,
    profile: &Profile,
    stderr: &mut dyn Write,
    read_line: &mut F,
) -> Result<GeneratedPolicy, Envelope<()>>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<Option<String>>>,
{
    let derived = preset_spending(args, stderr, read_line)
        .await
        .map_err(|error| preset_refusal(&error))?;
    let mut body = presets::policy_body(profile_name, profile.chain_id, &derived);
    if !profile.chain_id.is_mainnet() {
        body.push_str("\n[protections]\nchain = \"stellar:testnet\"\n");
    }
    let does_not_load = |detail: String| {
        internal_refusal(format!("the generated policy body does not load: {detail}"))
    };
    let document =
        validate_unsigned_policy_document(&body, profile_name, &profile.network_passphrase)
            .map_err(|error| does_not_load(error.to_string()))?;
    Ok(GeneratedPolicy {
        summary: presets::summarize_for_profile(&document, profile, AuthorityStatus::Draft),
        plan: presets::plan(&derived),
        body,
    })
}

/// Writes the generated body to `{policy_dir}/{profile_name}.toml` without
/// replacing a file.
///
/// The body goes to a temporary file in the directory, is synced, and is
/// then persisted only where no file exists. An existing file of equal
/// bytes is kept, so a rerun after a failed profile write continues.
///
/// # Errors
///
/// `profile.policy_already_exists` for an existing file of other or
/// unreadable content, and `profile.preset_write_failed` for any other I/O
/// failure. Neither writes the profile.
fn write_policy_file(
    policy_dir: &Path,
    profile_name: &str,
    body: &str,
) -> Result<(), Envelope<()>> {
    let path = policy_dir.join(format!("{profile_name}.toml"));
    let failed = |error: &dyn std::fmt::Display| {
        Envelope::err_raw(
            "profile.preset_write_failed",
            format!(
                "the policy file {} could not be written: {error}; the profile was not written",
                path.display()
            ),
        )
    };
    std::fs::create_dir_all(policy_dir).map_err(|e| failed(&e))?;
    let mut file = tempfile::NamedTempFile::new_in(policy_dir).map_err(|e| failed(&e))?;
    file.write_all(body.as_bytes()).map_err(|e| failed(&e))?;
    file.as_file().sync_all().map_err(|e| failed(&e))?;
    match file.persist_noclobber(&path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            match std::fs::read(&path) {
                Ok(existing) if existing == body.as_bytes() => Ok(()),
                _ => Err(Envelope::err_raw(
                    "profile.policy_already_exists",
                    format!(
                        "the policy file {} holds other content; the profile was not written",
                        path.display()
                    ),
                )),
            }
        }
        Err(error) => Err(failed(&error.error)),
    }
}

/// Asks for the signer's secret key and checks the answer. An empty answer and
/// the end of input leave the enrollment to `enroll-signer`.
///
/// # Errors
///
/// `profile.signer_prompt_unreadable` when the terminal cannot be written or
/// read, `profile.signer_secret_invalid` for an answer that is no secret key,
/// and the refusals of the wallet unlock. Nothing is written before them.
async fn prompted_signer(
    profile: &Profile,
    stderr: &mut dyn Write,
    read_hidden: impl FnOnce(&str, &mut dyn Write) -> HiddenLine,
) -> Result<Option<CheckedSigner>, Envelope<()>> {
    let answer = read_hidden(SIGNER_PROMPT, stderr).map_err(|error| {
        Envelope::err_raw(
            "profile.signer_prompt_unreadable",
            format!(
                "the terminal could not be used to ask for the signer's secret key: {error}. \
                 Nothing was written."
            ),
        )
    })?;
    let Some(secret) = answer.filter(|answer| !answer.is_empty()) else {
        return Ok(None);
    };
    check_signer_secret(secret, profile, INIT_TOOL)
        .await
        .map(Some)
        .map_err(|error| match error {
            WalletError::Validation(ValidationError::SecretEnvInvalid) => Envelope::err_raw(
                "profile.signer_secret_invalid",
                "The answer is not a secret key (S...). Nothing was written.",
            ),
            error => Envelope::err(&error),
        })
}

/// `refusal` with `remedy` as the last sentence of its message.
fn with_remedy(mut refusal: Envelope<()>, remedy: &str) -> Envelope<()> {
    if let Some(error) = refusal.error.as_mut() {
        error.message = format!("{}. {remedy}", error.message.trim_end_matches('.'));
    }
    refusal
}

/// The envelope of a refused audit key write, with the remedy that fits it.
///
/// - The key store refused: [`write_audit_key`] reports a store error only from
///   before the key write, so the key is still missing and a rerun creates it.
/// - A log that takes rows only under the key that is lost: a rerun meets the
///   refusal again until that key is back or the log is moved aside.
/// - Every other refusal stays as it is. It names its own remedy, or a rerun
///   does not cure it. After `audit.resign_incomplete` the new key exists, so a
///   rerun would keep it and succeed without the repair.
fn audit_key_refusal(refusal: &RotateRefusal) -> Envelope<()> {
    let envelope = refusal_envelope(refusal);
    match refusal {
        RotateRefusal::Wallet(WalletError::Auth(_)) => with_remedy(envelope, MISSING_KEYS_REMEDY),
        RotateRefusal::Wallet(WalletError::Validation(ValidationError::AuditLogUnusable {
            detail,
            ..
        })) if detail.starts_with(LOST_AUDIT_KEY_SUB_CODE) => with_remedy(
            envelope,
            &format!(
                "The profile is written, but the existing audit log accepts rows only under its \
                 original key. Restore that key and run the same command again, or move the log \
                 aside: {LOST_AUDIT_KEY_RUNBOOK}."
            ),
        ),
        _ => envelope,
    }
}

/// Creates the audit, commit-nonce and attestation keys that the store does not
/// hold yet, in this order.
///
/// The audit key comes first: its write must open the first audit writer of the
/// process, and the rows of the other two keys are written under it. A key that
/// exists stays, because a replacement would void what it signed. `profile`
/// comes from [`prepare_profile`], which refuses the reserved key places.
///
/// # Errors
///
/// An existing key that cannot be used refuses as it is, and so does a changed
/// audit binding: a rerun would meet both again. A failed store operation on
/// the read of the audit key names its own remedy, which [`existing_audit_key`]
/// adds. A refused audit key write ends as [`audit_key_refusal`] decides, and
/// every other refusal ends with [`MISSING_KEYS_REMEDY`].
fn create_missing_keys(
    profile: &Profile,
    profile_name: &str,
    init_keyring: impl FnOnce() -> Result<(), WalletError>,
) -> Result<(), Envelope<()>> {
    let final_refusal = |error: WalletError| Envelope::<()>::err(&error);
    let retry = |error: WalletError| with_remedy(Envelope::err(&error), MISSING_KEYS_REMEDY);

    init_keyring().map_err(retry)?;

    check_audit_binding(profile, profile_name, BindingCheck::CheckOnly).map_err(
        |error| match error {
            WalletError::Validation(ValidationError::AuditLogBindingChanged { .. }) => {
                final_refusal(error)
            }
            error => retry(error),
        },
    )?;
    if existing_audit_key(profile, profile_name)
        .map_err(|error| match error {
            // Its message holds the remedy of `existing_audit_key` already.
            WalletError::Auth(AuthError::KeyringPlatformError { .. }) => final_refusal(error),
            WalletError::Auth(_) => retry(error),
            error => final_refusal(error),
        })?
        .is_none()
    {
        write_audit_key(profile, profile_name, INIT_TOOL)
            .map_err(|refusal| audit_key_refusal(&refusal))?;
    }

    let nonce_key_exists = NonceMint::from_profile(profile, profile_name)
        .and_then(|mint| mint.has_usable_key())
        .map_err(|error| match error {
            NonceError::KeyringError(error) => retry(WalletError::Auth(error)),
            error => Envelope::err_raw(error.wire_code(), error.to_string()),
        })?;
    if !nonce_key_exists {
        write_nonce_key(profile, profile_name, INIT_TOOL).map_err(retry)?;
    }

    let owner = OwnerKeyContext::for_profile(profile_name, profile);
    match load_attestation_key(&profile.attestation_key_id, &owner) {
        Ok(_) => Ok(()),
        Err(WalletError::Auth(AuthError::KeyringNotFound {
            cause: KeyringMissingCause::MissingEntry,
        })) => write_attestation_key(profile, profile_name, INIT_TOOL).map_err(retry),
        Err(error @ WalletError::Auth(_)) => Err(retry(error)),
        Err(error) => Err(final_refusal(error)),
    }
}

/// Enrolls `signer` in the profile this run wrote and returns its address.
///
/// # Errors
///
/// The refusals of [`enroll`], and `internal.unexpected_state` when the file no
/// longer holds the signer reference this run wrote: an enrollment would then
/// go to a coordinate that `init` did not build. Every refusal outside
/// [`FINAL_ENROLLMENT_REFUSALS`] ends with the command that enrolls the signer.
async fn enroll_new_signer(
    profile: &Profile,
    profile_name: &str,
    profile_dir: &Path,
    signer: CheckedSigner,
    pin_signer: impl Fn(&str, &str) -> Result<PathBuf, ProfileSaveError>,
) -> Result<String, Envelope<()>> {
    let enrolled = async {
        let signer_ref = stored_signer_ref(profile_name, |name| {
            loader::read_signer_ref_on_disk(name, profile_dir)
        })?;
        if signer_ref != profile.mcp_signer_default {
            return Err(internal_refusal(
                "The profile file changed before the signer was enrolled.".to_owned(),
            ));
        }
        let target = EnrollmentTarget {
            profile,
            profile_name,
            signer_ref: &signer_ref,
            tool: INIT_TOOL,
        };
        enroll(&target, signer, false, pin_signer, write_keyring_string).await
    }
    .await;
    enrolled
        .map(|enrolled| enrolled.public_address)
        .map_err(|refusal| {
            let is_final = refusal
                .error
                .as_ref()
                .is_some_and(|error| FINAL_ENROLLMENT_REFUSALS.contains(&error.code.as_str()));
            if is_final {
                return refusal;
            }
            with_remedy(
                refusal,
                &format!(
                    "The profile and its keys are ready. Enroll the signer with `{}`.",
                    enroll_signer_command(profile_name, ENROLL_SIGNER_OPTIONS)
                ),
            )
        })
}

/// Testable core of [`run`] with its [`Dependencies`] injected.
///
/// Production callers use [`run`], which resolves the real OS-conventional
/// directories, the terminal, the environment and the platform keyring. Tests
/// inject temporary directories and a mock store, so unit tests never read or
/// write the canonical data root or the keyring of the machine.
async fn run_with_dependencies<ReadLine, Line, ReadHidden, ReadSecret, InitKeyring, PinSigner>(
    args: &InitArgs,
    dependencies: Dependencies<'_, ReadLine, ReadHidden, ReadSecret, InitKeyring, PinSigner>,
) -> i32
where
    ReadLine: FnMut() -> Line,
    Line: Future<Output = io::Result<Option<String>>>,
    ReadHidden: FnOnce(&str, &mut dyn Write) -> HiddenLine,
    ReadSecret: Fn(&str) -> Result<String, VarError>,
    InitKeyring: FnOnce() -> Result<(), WalletError>,
    PinSigner: Fn(&str, &str) -> Result<PathBuf, ProfileSaveError>,
{
    match initialize(args, dependencies).await {
        Ok(data) => {
            render::render_json(&Envelope::ok(data));
            0
        }
        Err(refusal) => {
            render::render_json(&refusal);
            1
        }
    }
}

/// Sets up the profile and returns the payload or the refusal to print.
///
/// Every question and every check of an answer comes before the first write.
/// The writes follow in this order: on a protected V1 profile the generated
/// policy file, then the profile, the keys, and the signer. The preview of the
/// policy reaches stderr before them, and every refusal after it carries it at
/// `error.details.preview`.
async fn initialize<ReadLine, Line, ReadHidden, ReadSecret, InitKeyring, PinSigner>(
    args: &InitArgs,
    dependencies: Dependencies<'_, ReadLine, ReadHidden, ReadSecret, InitKeyring, PinSigner>,
) -> Result<InitData, Envelope<()>>
where
    ReadLine: FnMut() -> Line,
    Line: Future<Output = io::Result<Option<String>>>,
    ReadHidden: FnOnce(&str, &mut dyn Write) -> HiddenLine,
    ReadSecret: Fn(&str) -> Result<String, VarError>,
    InitKeyring: FnOnce() -> Result<(), WalletError>,
    PinSigner: Fn(&str, &str) -> Result<PathBuf, ProfileSaveError>,
{
    let Dependencies {
        profile_dir,
        policy_dir,
        stderr,
        mut read_line,
        read_hidden,
        read_secret,
        init_keyring,
        pin_signer,
    } = dependencies;
    // `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
    let profile_name = resolve_profile_name(args.profile.as_deref()).name;
    let profile = prepare_profile(args, &profile_name, profile_dir).map_err(|error| {
        let refusal = Envelope::<()>::err(&error);
        match error {
            WalletError::Validation(ValidationError::KeyMatchesOwnerPublicKey { .. }) => {
                with_remedy(refusal, RESERVED_NAME_REMEDY)
            }
            _ => refusal,
        }
    })?;

    let requirements = profile.protection_requirements();
    let protected_v1 = requirements.is_protected() && args.engine == PolicyEngineKind::V1;
    if !protected_v1 && let Some(refusal) = spending_flag_refusal(args) {
        return Err(refusal);
    }

    let mut signer = match args.secret_env.as_deref() {
        Some(variable) => Some(
            signer_from_secret_env(variable, read_secret, &profile, INIT_TOOL)
                .await
                .map_err(|error| Envelope::<()>::err(&error))?,
        ),
        None => None,
    };
    let generated = if protected_v1 {
        Some(generate_policy(args, &profile_name, &profile, &mut *stderr, &mut read_line).await?)
    } else {
        None
    };
    if args.secret_env.is_none() && stdin_and_stderr_are_terminals() {
        signer = prompted_signer(&profile, &mut *stderr, read_hidden).await?;
    }

    let mut preview = SpendingPreview::new(stderr);
    if let Some(generated) = &generated {
        preview
            .show(
                Some(&generated.summary),
                Some(&generated.plan),
                args.output.unwrap_or(OutputFormat::Json),
            )
            .map_err(|(code, message)| Envelope::<()>::err_raw(code, message))?;
    }

    let (written_path, signer_address) = async {
        if let Some(generated) = &generated {
            write_policy_file(policy_dir, &profile_name, &generated.body)?;
        }
        let path = loader::save_new_or_equal_to_dir(&profile_name, &profile, profile_dir)
            .map_err(|error| Envelope::<()>::err(&error.to_wallet_error(WRITE_OPERATION)))?;
        create_missing_keys(&profile, &profile_name, init_keyring)?;
        let address = match signer {
            Some(signer) => Some(
                enroll_new_signer(&profile, &profile_name, profile_dir, signer, pin_signer).await?,
            ),
            None => None,
        };
        Ok((path, address))
    }
    .await
    .map_err(|refusal| with_shown_preview(refusal, preview.shown()))?;

    tracing::info!(
        profile = %profile_name,
        chain_id = %profile.chain_id,
        engine = %profile.policy.engine,
        "profile initialized"
    );
    let next_steps = next_steps_for_requirements(
        &profile_name,
        args.engine,
        requirements,
        signer_address.is_some(),
    );
    let (spending_summary, plan) = generated.map_or((None, None), |generated| {
        (Some(generated.summary), Some(generated.plan))
    });
    Ok(InitData {
        path: written_path.display().to_string(),
        chain_id: profile.chain_id.caip2_str().to_owned(),
        protections: requirements.setting().to_string(),
        rpc_url: redact_url_authority(&profile.rpc_url),
        engine: profile.policy.engine.to_string(),
        profile: profile_name,
        signer_address,
        next_steps,
        spending_summary,
        plan,
    })
}

/// Names a dedicated profile when the default cannot be enabled.
fn next_steps_for_requirements(
    profile_name: &str,
    engine: PolicyEngineKind,
    requirements: ProtectionRequirements,
    signer_enrolled: bool,
) -> Vec<String> {
    let protected = requirements.is_protected();
    let mut steps = Vec::new();
    if protected && profile_name == "default" {
        steps.push("Create a dedicated nondefault profile with the same network and protection settings. Replace NAME below with that profile's name. The default profile cannot be enabled.".into());
        // The dedicated profile has no signer yet, whatever this run enrolled.
        steps.extend(next_steps("NAME", engine, protected, false));
    } else {
        steps.extend(next_steps(profile_name, engine, protected, signer_enrolled));
    }
    steps
}

/// The steps `init` leaves to the operator, in the order they must run.
///
/// Both engines list `enroll-signer` when this run enrolled no signer. The V1
/// list then names owner enrollment, the policy file `sign-policy` reads, and
/// policy signing, in that order. On standard testnet the operator
/// creates a version 1 policy file; for protected profiles `init` generates a version 2
/// body to review. Protected V1 guidance adds signer binding, providers,
/// credential enrollment, signing, enablement, re-signing, check and consent.
fn next_steps(
    profile_name: &str,
    engine: PolicyEngineKind,
    protected: bool,
    signer_enrolled: bool,
) -> Vec<String> {
    let word = shell_word(profile_name);
    let mut steps = Vec::new();
    if !signer_enrolled {
        steps.push(format!(
            "Run `{}` to register the MCP signer seed.",
            enroll_signer_command(profile_name, ENROLL_SIGNER_OPTIONS)
        ));
    }
    if engine == PolicyEngineKind::V1 {
        steps.push(format!(
            "Run `{}` to enroll the policy-file owner key.",
            enroll_owner_key_command(profile_name)
        ));
        steps.push(if protected {
            format!(
                "Review the generated policy file `policies/{profile_name}.toml` in the wallet's \
                 state directory, with `version = 2` and `scope = \"profile:{profile_name}\"` \
                 (see \"Set up mainnet writes\" in the getting-started guide)."
            )
        } else {
            format!(
                "Create the V1 policy file `policies/{profile_name}.toml` in the wallet's state \
                 directory, with `version = 1` and `scope = \"profile:{profile_name}\"` (see \
                 \"Create the V1 policy file\" in the getting-started guide)."
            )
        });
        if protected {
            steps.push(format!(
                "Run `{}` to bind the signer to its owner.",
                bind_signer_command(profile_name)
            ));
            steps.push(format!(
                "Set `oracle_provider_url`, `[providers.oracle]`, and `[providers.primary]` in \
                 the profile file. Choose an independently administered endpoint on a different \
                 host; `stellar-agent profile enable-protections --profile {word}` refuses a \
                 protected profile without `oracle_provider_url` with \
                 `profile.protected_oracle_required`."
            ));
            steps.push(format!("Enroll a real passkey with `stellar-agent approve credential enroll --profile {word}` (add --origin-from ORIGIN_FILE for a signed origin), add its public entry and a reviewed classic_max_fee_per_op_stroops cap (normally {PRESET_FEE_PER_OPERATION_STROOPS}) to the policy's protections table before signing."));
        }
        steps.push(format!(
            "Run `{}` to sign `policies/{profile_name}.toml`.",
            sign_policy_command(profile_name)
        ));
        if protected {
            steps.push(format!("Run `stellar-agent profile enable-protections --profile {word}` (alias enable-mainnet), then `{}` to sign the installation binding.", sign_policy_command(profile_name)));
            steps.push(format!("Run `stellar-agent profile enable-protections --profile {word} --check`, which lists what is still missing."));
            steps.push(format!("Use `stellar-agent approve serve --profile {word} --open-by-operator` for local consent, or --remote --confirm-remote-exposure for the signed origin. Provisioning and consent grant no runtime write permission."));
        }
    }
    steps
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(super) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use std::path::PathBuf;

    use crate::common::test_support::obstruct_profile_write;
    use stellar_agent_core::profile::loader::load_from_dir;
    use stellar_agent_core::profile::schema::signer_identity_entry_ref;
    use stellar_agent_network::keyring::read_keyring_string;
    use stellar_agent_test_support::StellarAgentHomeGuard;
    use stellar_agent_test_support::keyring_mock;
    use stellar_agent_test_support::sandbox::StateSandbox;

    use super::*;

    fn args(profile: &str) -> InitArgs {
        InitArgs {
            profile: Some(profile.to_owned()),
            network: TargetNetwork::Testnet,
            protections: None,
            rpc_url: None,
            engine: PolicyEngineKind::V1,
            preset: None,
            asset: None,
            tolerated_loss: None,
            typical_payment: None,
            unlisted_budget: None,
            total_budget: None,
            output: None,
            secret_env: None,
        }
    }

    /// An isolated wallet home and a fresh mock keyring store.
    ///
    /// The process pins one audit writer to each profile name, so a test that
    /// creates two wallets gives their profiles different names.
    struct TestWallet {
        // Declared first: the home variable is restored before the directory
        // it names is removed.
        _home: StellarAgentHomeGuard,
        _sandbox: StateSandbox,
    }

    impl TestWallet {
        fn new() -> Self {
            keyring_mock::install().unwrap();
            let sandbox = StateSandbox::new().unwrap();
            Self {
                _home: StellarAgentHomeGuard::new(sandbox.path()),
                _sandbox: sandbox,
            }
        }
    }

    /// Drives [`init_into`] on a current-thread runtime with `dir` as the
    /// profile directory, no terminal, and a reader at end of input.
    fn run_init(args: &InitArgs, dir: &Path) -> i32 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(init_into(
                args,
                (dir, &dir.join("policies")),
                false,
                &mut Vec::new(),
                queue(&[]),
            ))
            .0
    }

    /// The name `run_with_dependencies` resolves for these args (always the
    /// explicit one, since `args` always sets it).
    fn resolved_name(args: &InitArgs) -> String {
        resolve_profile_name(args.profile.as_deref()).name
    }

    /// Sentinel URLs whose every component must stay out of a refusal.
    const SENTINEL_HTTP: &str =
        "http://SENTINEL-USER:SENTINEL-PASS@sentinel-host.invalid/SENTINEL-PATH?k=SENTINEL-QUERY";
    const SENTINEL_HTTPS: &str =
        "https://SENTINEL-USER:SENTINEL-PASS@sentinel-host.invalid/SENTINEL-PATH?k=SENTINEL-QUERY";

    /// Asserts that no sentinel component reaches `text`. Case-insensitive,
    /// because the `url` crate lowercases the host.
    fn assert_no_sentinel(text: &str) {
        assert!(
            !text.to_ascii_lowercase().contains("sentinel"),
            "a sentinel URL component leaked: {text}"
        );
    }

    /// Asserts `err` and its rendered envelope carry no sentinel component.
    fn assert_refusal_omits_the_url(err: &WalletError) {
        assert_no_sentinel(&err.to_string());
        assert_no_sentinel(&format!("{err:?}"));
        assert_no_sentinel(&serde_json::to_string(&Envelope::<()>::err(err)).unwrap());
    }

    /// The test-gated `STELLAR_AGENT_HOME` override reaches the audit-path
    /// resolution: with the variable set, the per-profile audit default
    /// resolves under the redirected root, so tests that follow the
    /// documented override never write audit rows to the real host location.
    #[test]
    #[serial_test::serial]
    fn audit_path_resolution_honors_the_test_home_override() {
        let home = tempfile::tempdir().unwrap();
        let _guard = StellarAgentHomeGuard::new(home.path());

        let path = stellar_agent_core::profile::schema::default_audit_log_path_for("override-x");
        assert!(
            path.starts_with(home.path().canonicalize().unwrap()),
            "audit path must resolve under the overridden home; got: {path:?}"
        );
        assert_eq!(path.file_name().unwrap(), "override-x.jsonl");
        assert_eq!(path.parent().unwrap().file_name().unwrap(), "audit");
    }

    #[test]
    #[serial_test::serial]
    fn init_on_clean_dir_creates_a_loadable_v1_profile_with_derived_refs() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let code = run_init(&args("acceptance"), dir.path());
        assert_eq!(code, 0, "init must succeed on a clean directory");

        let path = dir.path().join("acceptance.toml");
        assert!(path.exists(), "profile file must be created");

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            raw.contains("version = 2"),
            "must carry version = 2:\n{raw}"
        );
        assert!(
            raw.contains("[policy]"),
            "must carry a [policy] block:\n{raw}"
        );
        assert!(
            raw.contains("engine = \"v1\""),
            "default engine must be v1:\n{raw}"
        );
        assert!(
            raw.contains("stellar-agent-signer-acceptance"),
            "signer service must be derived from the profile name:\n{raw}"
        );
        assert!(
            raw.contains("stellar-agent-nonce-acceptance"),
            "nonce service must be derived from the profile name:\n{raw}"
        );
        assert!(
            raw.contains("stellar-agent-audit-acceptance"),
            "audit key ref must be derived from the profile name:\n{raw}"
        );
        assert!(
            raw.contains("stellar-agent-owner-acceptance"),
            "owner key ref must be derived from the profile name:\n{raw}"
        );
        assert!(
            raw.contains("stellar-agent-attestation-acceptance"),
            "attestation key ref must be derived from the profile name:\n{raw}"
        );
        assert!(
            raw.contains("stellar-agent-counterparty-acceptance"),
            "counterparty key ref must be derived from the profile name:\n{raw}"
        );

        // Loadable through the real loader, not just readable as text.
        let loaded = load_from_dir("acceptance", dir.path(), None).unwrap();
        assert_eq!(loaded.version, 2);
        assert_eq!(loaded.policy.engine, PolicyEngineKind::V1);
        assert_eq!(loaded.mcp_signer_default.account, "default");
    }

    #[test]
    #[serial_test::serial]
    fn init_default_name_is_loadable_without_the_synthesised_fallback() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let code = run_init(&args("default"), dir.path());
        assert_eq!(code, 0);

        // The synthesized fallback is only reached on `ProfileLoadError::NotFound`
        // (see `load_default_or_testnet_fallback`); asserting `load_from_dir`
        // succeeds directly proves the persisted file, not the fallback, is
        // what a subsequent load resolves.
        let loaded = load_from_dir("default", dir.path(), None)
            .expect("the persisted default.toml must load directly, not via NotFound + fallback");
        assert_eq!(
            loaded.mcp_signer_default.service,
            "stellar-agent-signer-default"
        );
    }

    /// A profile file that differs from the one this run would write refuses
    /// and stays: a changed field, a longer file, a file with an enrolled
    /// signer, and something that is no regular file.
    #[test]
    #[serial_test::serial]
    fn init_refuses_a_profile_with_other_content_and_leaves_it_untouched() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dup.toml");
        assert_eq!(run_init(&args("dup"), dir.path()), 0);
        let written = std::fs::read_to_string(&path).unwrap();

        loader::pin_signer_account_on_disk("dup", dir.path(), &signer(1).1).unwrap();
        let enrolled = std::fs::read_to_string(&path).unwrap();
        for (what, content) in [
            ("a changed field", written.replacen("v1", "noop", 1)),
            ("a longer file", format!("{written}\n")),
            ("an enrolled signer", enrolled),
        ] {
            assert_ne!(content, written, "{what}");
            std::fs::write(&path, &content).unwrap();
            assert_eq!(run_init(&args("dup"), dir.path()), 1, "{what}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), content, "{what}");
        }

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(run_init(&args("dup"), dir.path()), 1);
        assert!(path.is_dir());
    }

    #[test]
    fn init_mainnet_without_rpc_url_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args("mainnet-guard");
        a.network = TargetNetwork::Mainnet;
        a.rpc_url = None;

        let code = run_init(&a, dir.path());
        assert_eq!(code, 1, "mainnet without --rpc-url must refuse");
        assert!(
            !dir.path().join("mainnet-guard.toml").exists(),
            "a refused mainnet init must not write a file"
        );
    }

    // ── Typed refusal pins (prepare_profile) ─────────────────
    // The run()-level tests above prove the exit code end to end; these pin
    // the SPECIFIC typed refusal so a guard swap cannot pass unnoticed behind
    // an unrelated exit-1 path.

    /// Mainnet without `--rpc-url` refuses with its exact wire code.
    #[test]
    fn refusal_mainnet_without_rpc_url_yields_typed_code() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args("pin-mainnet");
        a.network = TargetNetwork::Mainnet;
        a.rpc_url = None;
        let err = prepare_profile(&a, &resolved_name(&a), dir.path()).unwrap_err();
        assert_eq!(err.code(), "validation.mainnet_rpc_url_required");
    }

    /// A plaintext mainnet endpoint breaks the endpoint rule and refuses with
    /// the config-invalid code.
    #[test]
    #[serial_test::serial]
    fn build_mainnet_plaintext_rpc_url_yields_typed_code() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = args("pin-plaintext");
        a.network = TargetNetwork::Mainnet;
        a.rpc_url = Some("http://mainnet.example.com/rpc".to_owned());
        let err = prepare_profile(&a, &resolved_name(&a), dir.path()).expect_err("must refuse");
        assert_eq!(err.code(), "validation.config_invalid");
        assert!(
            err.to_string()
                .contains("must be an https URL on a protected profile"),
            "{err}"
        );
    }

    /// The plaintext refusal names no part of the URL, so a credential in it
    /// never reaches the envelope.
    #[test]
    #[serial_test::serial]
    fn build_mainnet_plaintext_rpc_url_omits_the_url() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = args("redact-plaintext");
        a.network = TargetNetwork::Mainnet;
        a.rpc_url = Some(SENTINEL_HTTP.to_owned());
        let err = prepare_profile(&a, &resolved_name(&a), dir.path()).expect_err("must refuse");
        assert_eq!(err.code(), "validation.config_invalid");
        assert_refusal_omits_the_url(&err);
    }

    /// The flag parser accepts an `ftp://` URL; the endpoint rule refuses it
    /// on every chain.
    #[test]
    #[serial_test::serial]
    fn build_unsupported_scheme_yields_typed_code() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        for network in [TargetNetwork::Testnet, TargetNetwork::Mainnet] {
            let mut a = args("pin-ftp");
            a.network = network;
            a.rpc_url = Some("ftp://mainnet.example.com".to_owned());
            let err = prepare_profile(&a, &resolved_name(&a), dir.path()).expect_err("must refuse");
            assert_eq!(err.code(), "validation.config_invalid", "{network}");
            assert!(
                err.to_string().contains("must be an http or https URL"),
                "{network}: {err}"
            );
        }
    }

    /// Userinfo in a mainnet URL breaks the endpoint rule. The flag parser
    /// refuses such a URL before the command runs; this pins the rule itself
    /// for a URL that reaches `build_profile`.
    #[test]
    #[serial_test::serial]
    fn build_mainnet_rpc_url_with_userinfo_yields_typed_code() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        for (network, protections) in [
            (TargetNetwork::Mainnet, None),
            (
                TargetNetwork::Testnet,
                Some(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent),
            ),
        ] {
            let mut a = args("pin-userinfo");
            a.network = network;
            a.protections = protections;
            a.rpc_url = Some(SENTINEL_HTTPS.to_owned());
            let err = prepare_profile(&a, &resolved_name(&a), dir.path()).expect_err("must refuse");
            assert_eq!(err.code(), "validation.config_invalid", "{network}");
            assert!(err.to_string().contains("username or password"), "{err}");
            assert!(err.to_string().contains("protected profile"), "{err}");
            assert_refusal_omits_the_url(&err);
        }
    }

    /// Each endpoint-rule refusal on the command path exits 1 and writes no
    /// file.
    #[test]
    #[serial_test::serial]
    fn init_endpoint_rule_refusals_write_no_file() {
        let _wallet = TestWallet::new();
        for (network, url) in [
            (TargetNetwork::Testnet, "ftp://mainnet.example.com"),
            (TargetNetwork::Mainnet, "ftp://mainnet.example.com"),
            (TargetNetwork::Mainnet, "http://mainnet.example.com/rpc"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut a = args("endpoint-refused");
            a.network = network;
            a.rpc_url = Some(url.to_owned());
            let code = run_init(&a, dir.path());
            assert_eq!(code, 1, "{network} `{url}` must be refused");
            assert!(
                !dir.path().join("endpoint-refused.toml").exists(),
                "{network} `{url}`: a refused init must not write a file"
            );
        }
    }

    /// An existing destination refuses before the endpoint rule runs: a
    /// parser-accepted `http://` mainnet URL still reports
    /// `validation.profile_already_exists`, and the file is untouched.
    #[test]
    #[serial_test::serial]
    fn init_refusal_reports_an_existing_destination_before_the_endpoint_rule() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pin-order.toml");
        std::fs::write(&path, "version = 2\n").unwrap();
        let mut a = args("pin-order");
        a.network = TargetNetwork::Mainnet;
        a.rpc_url = Some("http://mainnet.example.com/rpc".to_owned());

        let err = prepare_profile(&a, &resolved_name(&a), dir.path()).unwrap_err();
        assert_eq!(err.code(), "validation.profile_already_exists");

        assert_eq!(run_init(&a, dir.path()), 1);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "version = 2\n");
    }

    /// An existing destination refuses with its exact wire code.
    #[test]
    #[serial_test::serial]
    fn refusal_existing_profile_yields_typed_code() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pin-exists.toml"), "version = 2\n").unwrap();
        let a = args("pin-exists");
        let err = prepare_profile(&a, &resolved_name(&a), dir.path()).unwrap_err();
        assert_eq!(err.code(), "validation.profile_already_exists");
    }

    /// An unsafe profile name refuses with its exact wire code, naming the
    /// `profile` component so it is distinguishable from the other
    /// `validation.config_invalid` refusal this command emits, and no refusal
    /// fires for a clean state (the gate passes through).
    #[test]
    #[serial_test::serial]
    fn refusal_unsafe_name_yields_typed_code_and_clean_state_passes() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let unsafe_name = args("../escape");
        let err = prepare_profile(&unsafe_name, &resolved_name(&unsafe_name), dir.path())
            .expect_err("must refuse");
        assert_eq!(err.code(), "validation.config_invalid");
        let message = err.to_string();
        assert!(
            message.contains("configuration invalid for 'profile'"),
            "the refusal must name the profile component: {message}"
        );
        assert!(
            message.contains("the profile name is not a valid profile name: "),
            "the refusal must state the rule the name breaks: {message}"
        );
        assert!(
            !message.contains("../escape"),
            "the refusal must not repeat the refused name: {message}"
        );
        let clean = args("clean-name");
        assert!(
            prepare_profile(&clean, &resolved_name(&clean), dir.path()).is_ok(),
            "a clean state must pass the refusal gate"
        );
    }

    #[test]
    #[serial_test::serial]
    fn init_mainnet_with_rpc_url_writes_the_supplied_url() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = args("mainnet-ok");
        a.network = TargetNetwork::Mainnet;
        a.rpc_url = Some("https://mainnet.example.com/rpc".to_owned());
        a.unlisted_budget = Some(YesNo::No);

        let code = run_init(&a, dir.path());
        assert_eq!(code, 0, "mainnet with --rpc-url must succeed");

        let loaded = load_from_dir("mainnet-ok", dir.path(), None).unwrap();
        assert_eq!(loaded.chain_id.caip2_str(), "stellar:mainnet");
        assert_eq!(loaded.rpc_url, "https://mainnet.example.com/rpc");
    }

    /// A mainnet profile is written with the per-operation fee cap; a testnet
    /// profile without one.
    #[test]
    #[serial_test::serial]
    fn profile_init_mainnet_writes_fee_cap() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = args("mainnet-cap");
        a.network = TargetNetwork::Mainnet;
        a.rpc_url = Some("https://mainnet.example.com/rpc".to_owned());
        a.unlisted_budget = Some(YesNo::No);
        assert_eq!(run_init(&a, dir.path()), 0);

        let raw = std::fs::read_to_string(dir.path().join("mainnet-cap.toml")).unwrap();
        assert!(
            raw.lines()
                .any(|line| line.trim() == "classic_max_fee_per_op_stroops = 10000"),
            "raw toml:\n{raw}"
        );
        let loaded = load_from_dir("mainnet-cap", dir.path(), None).unwrap();
        assert_eq!(loaded.classic_max_fee_per_op_stroops, Some(10_000));

        assert_eq!(run_init(&args("testnet-cap"), dir.path()), 0);
        let raw = std::fs::read_to_string(dir.path().join("testnet-cap.toml")).unwrap();
        assert!(
            !raw.contains("classic_max_fee_per_op_stroops"),
            "raw toml:\n{raw}"
        );
        let loaded = load_from_dir("testnet-cap", dir.path(), None).unwrap();
        assert_eq!(loaded.classic_max_fee_per_op_stroops, None);
    }

    #[test]
    #[serial_test::serial]
    fn init_engine_flag_default_writes_v1() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let code = run_init(&args("engine-default"), dir.path());
        assert_eq!(code, 0);

        let raw = std::fs::read_to_string(dir.path().join("engine-default.toml")).unwrap();
        assert!(raw.contains("engine = \"v1\""), "raw toml:\n{raw}");
    }

    #[test]
    #[serial_test::serial]
    fn init_engine_noop_writes_noop() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = args("engine-noop");
        a.engine = PolicyEngineKind::Noop;

        let code = run_init(&a, dir.path());
        assert_eq!(code, 0);

        let raw = std::fs::read_to_string(dir.path().join("engine-noop.toml")).unwrap();
        assert!(raw.contains("engine = \"noop\""), "raw toml:\n{raw}");

        let loaded = load_from_dir("engine-noop", dir.path(), None).unwrap();
        assert_eq!(loaded.policy.engine, PolicyEngineKind::Noop);
    }

    #[test]
    fn init_invalid_profile_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let code = run_init(&args("../escape"), dir.path());
        assert_eq!(code, 1, "a path-traversal profile name must be refused");
    }

    #[test]
    #[serial_test::serial]
    fn init_testnet_default_rpc_url_when_omitted() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let code = run_init(&args("testnet-default-rpc"), dir.path());
        assert_eq!(code, 0);

        let loaded = load_from_dir("testnet-default-rpc", dir.path(), None).unwrap();
        assert_eq!(
            loaded.rpc_url,
            stellar_agent_core::profile::caip2::TESTNET_RPC_URL
        );
    }

    #[test]
    #[serial_test::serial]
    fn init_testnet_explicit_rpc_url_overrides_default() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = args("testnet-explicit-rpc");
        a.rpc_url = Some("https://custom-testnet-rpc.example.com".to_owned());

        let code = run_init(&a, dir.path());
        assert_eq!(code, 0);

        let loaded = load_from_dir("testnet-explicit-rpc", dir.path(), None).unwrap();
        assert_eq!(loaded.rpc_url, "https://custom-testnet-rpc.example.com");
    }

    /// Standard testnet accepts a plaintext endpoint; protected profiles require HTTPS.
    #[test]
    #[serial_test::serial]
    fn init_testnet_plaintext_rpc_url_is_accepted() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = args("testnet-plaintext-rpc");
        a.rpc_url = Some("http://127.0.0.1:8000".to_owned());

        let code = run_init(&a, dir.path());
        assert_eq!(code, 0);

        let loaded = load_from_dir("testnet-plaintext-rpc", dir.path(), None).unwrap();
        assert_eq!(loaded.rpc_url, "http://127.0.0.1:8000");
    }

    #[test]
    #[serial_test::serial]
    fn init_malformed_rpc_url_is_refused_before_write() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = args("malformed-rpc");
        a.rpc_url = Some("not a url".to_owned());

        let code = run_init(&a, dir.path());
        assert_eq!(code, 1, "a malformed --rpc-url must be refused");
        assert!(
            !dir.path().join("malformed-rpc.toml").exists(),
            "a refused init must not write a file"
        );
    }

    /// Asserts each step names the matching marker, in order, and that no
    /// step is left over.
    fn assert_steps_in_order(steps: &[String], markers: &[&str]) {
        assert_eq!(steps.len(), markers.len(), "{steps:#?}");
        for (step, marker) in steps.iter().zip(markers) {
            assert!(step.contains(marker), "expected `{marker}` in: {step}");
        }
    }

    /// A `noop` profile lists the signer that is left to enroll, and nothing of
    /// the V1 setup.
    #[test]
    fn next_steps_for_noop_list_only_the_skipped_signer() {
        let steps = next_steps("alpha", PolicyEngineKind::Noop, false, false);
        assert_steps_in_order(&steps, &["profile enroll-signer --profile alpha "]);
        assert_eq!(
            next_steps("alpha", PolicyEngineKind::Noop, false, true),
            Vec::<String>::new()
        );
    }

    /// A V1 profile adds owner enrollment, the policy file, and policy signing,
    /// with the policy file right before `sign-policy`.
    #[test]
    fn next_steps_for_v1_create_the_policy_file_before_signing_it() {
        let steps = next_steps("alpha", PolicyEngineKind::V1, false, false);
        assert_steps_in_order(
            &steps,
            &[
                "profile enroll-signer --profile alpha ",
                "profile enroll-owner-key --profile alpha ",
                "`policies/alpha.toml` in the wallet's state directory",
                "profile sign-policy --profile alpha ",
            ],
        );
        assert!(
            steps[2].contains("`scope = \"profile:alpha\"`"),
            "{}",
            steps[2]
        );
    }

    /// Protected V1 guidance orders bootstrap, binding and consent separately from runtime writes.
    #[test]
    fn next_steps_for_protected_v1_set_the_oracle_before_signing_the_policy() {
        let steps = next_steps("alpha", PolicyEngineKind::V1, true, false);
        assert_steps_in_order(
            &steps,
            &[
                "enroll-signer",
                "enroll-owner-key",
                "version = 2",
                "bind-signer",
                "oracle_provider_url",
                "credential enroll",
                "sign-policy",
                "enable-protections",
                "--check",
                "approve serve",
            ],
        );
        assert!(steps[4].contains("`[providers.oracle]`"));
        assert!(steps[4].contains("`[providers.primary]`"));
        assert!(steps[4].contains("different host"));
        assert!(steps[4].contains("profile.protected_oracle_required"));
        assert!(steps[4].contains("`stellar-agent profile enable-protections --profile alpha`"));
        assert!(steps[5].contains("(add --origin-from ORIGIN_FILE for a signed origin)"));
        assert_eq!(
            steps[7..9],
            [
                "Run `stellar-agent profile enable-protections --profile alpha` (alias \
                 enable-mainnet), then `stellar-agent profile sign-policy --profile alpha \
                 --secret-env OWNER_SEED` to sign the installation binding.",
                "Run `stellar-agent profile enable-protections --profile alpha --check`, which \
                 lists what is still missing.",
            ]
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn init_requested_name_marker_is_not_echoed() {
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
        let home = tempfile::tempdir().unwrap();
        let _guard = StellarAgentHomeGuard::new(home.path());
        let _tty = crate::common::tty::tests::test_tty(false, false);
        let mut input = args(CREDENTIAL_MARKER);
        input.network = TargetNetwork::Mainnet;
        render::take_rendered_for_test();
        assert_eq!(run(&input).await, 1);
        let output = render::take_rendered_for_test();
        assert_eq!(
            output[0]["error"]["code"],
            "validation.mainnet_rpc_url_required"
        );
        assert_eq!(
            output[0]["error"]["message"],
            "the mainnet profile requires an explicit RPC endpoint; set rpc_url in the profile file, or pass --rpc-url to profile init"
        );
        assert_no_marker_in_text(&format!("{output:?}"), CREDENTIAL_MARKER);
        let error = prepare_profile(&input, CREDENTIAL_MARKER, &home.path().join("profiles"))
            .expect_err("the command's typed refusal is available");
        assert_no_marker(&error, CREDENTIAL_MARKER);
        input.network = TargetNetwork::Testnet;
        let profiles_dir = home.path().join("profiles");
        let occupied = profiles_dir.join(format!("{CREDENTIAL_MARKER}.toml"));
        std::fs::create_dir_all(&occupied).unwrap();
        assert_eq!(run(&input).await, 1);
        let output = render::take_rendered_for_test();
        assert_eq!(
            output[0]["error"]["code"],
            "validation.profile_already_exists"
        );
        assert_eq!(
            output[0]["error"]["message"],
            "a file for this profile already exists with other content, or the place of the file cannot be read; if only its signer is missing, run `stellar-agent profile enroll-signer --profile NAME --secret-env SIGNER_SEED`, otherwise choose a different --profile name, or check the file before you remove it"
        );
        assert_no_marker_in_text(&format!("{output:?}"), CREDENTIAL_MARKER);
        let error = prepare_profile(&input, CREDENTIAL_MARKER, &profiles_dir).unwrap_err();
        assert_no_marker(&error, CREDENTIAL_MARKER);
        std::fs::remove_dir(&occupied).unwrap();
        obstruct_profile_write(&profiles_dir, CREDENTIAL_MARKER);
        assert_eq!(run(&input).await, 1);
        let output = render::take_rendered_for_test();
        assert_eq!(output[0]["error"]["code"], "io.profile_save");
        let profile = prepare_profile(&input, CREDENTIAL_MARKER, &profiles_dir).unwrap();
        let error =
            loader::save_new_to_dir(CREDENTIAL_MARKER, &profile, &home.path().join("profiles"))
                .unwrap_err();
        assert_no_marker(&error, CREDENTIAL_MARKER);
        assert_eq!(
            output[0]["error"]["message"],
            "io (profile save): failed to write the profile: the lock file `<name>.profile.lock` of the profile cannot be used: invalid input parameter"
        );
        assert_no_marker_in_text(&format!("{output:?}"), CREDENTIAL_MARKER);
        stellar_agent_test_support::rejected_value::assert_no_marker_in_text(
            &capture.captured_str(),
            "CREDMARKER7",
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_init_presets_and_outputs_use_actual_chain() {
        let _wallet = TestWallet::new();
        let mut case = 0;
        for network in [TargetNetwork::Mainnet, TargetNetwork::Testnet] {
            for preset in presets::PRESETS {
                for asset in [PresetAssetArg::Usdc, PresetAssetArg::Xlm] {
                    for table_output in [false, true] {
                        keyring_mock::install().unwrap();
                        case += 1;
                        let name = format!("matrix-{case}");
                        let dir = tempfile::tempdir().unwrap();
                        let mut a = mainnet(&name);
                        a.network = network;
                        a.protections = Some(ProtectionSetting::MainnetEquivalent);
                        a.preset = Some(preset.name.to_owned());
                        a.asset = Some(asset);
                        let unlisted = preset.archetype == Archetype::Api && !table_output;
                        a.unlisted_budget = Some(if unlisted { YesNo::Yes } else { YesNo::No });
                        a.total_budget = Some(if table_output { YesNo::No } else { YesNo::Yes });
                        if matches!(asset, PresetAssetArg::Xlm) {
                            a.tolerated_loss = Some("10".into());
                            a.typical_payment = Some("0.01".into());
                        }
                        if table_output {
                            a.output = Some(OutputFormat::Table);
                        }
                        let out = init_at(&a, dir.path(), false, queue(&[])).await;
                        assert_eq!(
                            out.code, 0,
                            "{network:?} {} {asset:?}: {}",
                            preset.name, out.envelope
                        );
                        assert!(out.stderr.contains("before_write"));
                        let raw = std::fs::read_to_string(policy_path(dir.path(), &name)).unwrap();
                        let profile =
                            load_from_dir(&name, &dir.path().join("profiles"), None).unwrap();
                        assert_eq!(profile.chain_id, network.caip2());
                        assert_eq!(
                            profile.classic_max_fee_per_op_stroops,
                            Some(PROVISIONING_CLASSIC_FEE_CAP_STROOPS)
                        );
                        assert_eq!(
                            out.envelope["data"]["spending_summary"]["authority_status"],
                            "draft"
                        );
                        assert_eq!(out.envelope["data"]["plan"]["preset"], preset.name);
                        if network == TargetNetwork::Testnet {
                            let body: toml_edit::DocumentMut = raw.parse().unwrap();
                            assert_eq!(
                                body["protections"]["chain"].as_str(),
                                Some("stellar:testnet")
                            );
                            assert!(!body.to_string().contains("stellar:mainnet"));
                        } else if matches!(asset, PresetAssetArg::Usdc) {
                            assert_eq!(
                                raw,
                                usdc_body(
                                    Caip2::Mainnet,
                                    &name,
                                    preset.name,
                                    unlisted,
                                    !table_output
                                )
                            );
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_init_failures_preserve_preview_and_no_clobber() {
        struct RacingWriter(PathBuf);
        impl Write for RacingWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                std::fs::create_dir_all(self.0.parent().unwrap())?;
                if !self.0.exists() {
                    std::fs::write(&self.0, "concurrent profile")?;
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let _wallet = TestWallet::new();
        for network in [TargetNetwork::Mainnet, TargetNetwork::Testnet] {
            let mut a = mainnet("failure");
            a.network = network;
            a.protections = Some(ProtectionSetting::MainnetEquivalent);
            a.unlisted_budget = Some(YesNo::No);
            for obstruction in ["policies", "profiles"] {
                let dir = tempfile::tempdir().unwrap();
                if obstruction == "profiles" {
                    obstruct_profile_write(&dir.path().join("profiles"), "failure");
                } else {
                    std::fs::write(dir.path().join(obstruction), "obstruction").unwrap();
                }
                let out = init_at(&a, dir.path(), false, queue(&[])).await;
                assert_eq!(out.code, 1);
                assert!(out.stderr.contains("before_write"), "{}", out.envelope);
                assert!(!profile_path(dir.path(), "failure").exists());
                assert_eq!(
                    policy_path(dir.path(), "failure").exists(),
                    obstruction == "profiles"
                );
                if obstruction == "profiles" {
                    let before = std::fs::read(policy_path(dir.path(), "failure")).unwrap();
                    let (code, envelope) = init_into(
                        &a,
                        (&dir.path().join("retry"), &dir.path().join("policies")),
                        false,
                        &mut Vec::new(),
                        queue(&[]),
                    )
                    .await;
                    assert_eq!(code, 0, "{envelope}");
                    assert_eq!(
                        std::fs::read(policy_path(dir.path(), "failure")).unwrap(),
                        before
                    );
                }
            }
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("policies")).unwrap();
            std::fs::write(policy_path(dir.path(), "failure"), "different policy").unwrap();
            let out = init_at(&a, dir.path(), false, queue(&[])).await;
            assert_eq!(out.code, 1);
            assert_eq!(
                std::fs::read_to_string(policy_path(dir.path(), "failure")).unwrap(),
                "different policy"
            );
            assert!(!profile_path(dir.path(), "failure").exists());
            for deleting in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let mut writer = RacingWriter(if deleting {
                    profile_path(dir.path(), "failure").with_extension("delete.json")
                } else {
                    profile_path(dir.path(), "failure")
                });
                let (code, envelope) = init_into(
                    &a,
                    (&dir.path().join("profiles"), &dir.path().join("policies")),
                    false,
                    &mut writer,
                    queue(&[]),
                )
                .await;
                assert_eq!(code, 1);
                assert_eq!(
                    envelope["error"]["code"],
                    if deleting {
                        "profile.deletion_pending"
                    } else {
                        "validation.profile_already_exists"
                    }
                );
                assert_eq!(
                    std::fs::read_to_string(&writer.0).unwrap(),
                    "concurrent profile"
                );
                assert!(policy_path(dir.path(), "failure").exists());
            }
            for mut writer in [render::FailingWriter::Write, render::FailingWriter::Flush] {
                let dir = tempfile::tempdir().unwrap();
                let (code, envelope) = init_into(
                    &a,
                    (&dir.path().join("profiles"), &dir.path().join("policies")),
                    false,
                    &mut writer,
                    queue(&[]),
                )
                .await;
                assert_eq!(code, 1);
                assert_eq!(
                    envelope["error"]["code"],
                    "profile.spending_preview_unwritable"
                );
                assert_nothing_written(dir.path(), "failure");
            }
        }
    }

    /// A mainnet V1 profile on a valid endpoint.
    fn mainnet(profile: &str) -> InitArgs {
        let mut a = args(profile);
        a.network = TargetNetwork::Mainnet;
        a.rpc_url = Some("https://mainnet.example.com/rpc".to_owned());
        a
    }

    /// A reader that answers from `answers` in order, then reports end of
    /// input.
    fn queue(
        answers: &[&str],
    ) -> impl FnMut() -> std::future::Ready<io::Result<Option<String>>> + use<> {
        let mut answers: std::collections::VecDeque<String> =
            answers.iter().map(|a| (*a).to_owned()).collect();
        move || std::future::ready(Ok(answers.pop_front()))
    }

    /// What one init run printed and wrote.
    struct Outcome {
        code: i32,
        stderr: String,
        envelope: serde_json::Value,
    }

    impl Outcome {
        fn error_code(&self) -> &str {
            self.envelope["error"]["code"].as_str().unwrap_or("")
        }

        fn message(&self) -> &str {
            self.envelope["error"]["message"].as_str().unwrap_or("")
        }

        /// The JSON preview line on stderr, the last line written there.
        fn preview(&self) -> serde_json::Value {
            serde_json::from_str(self.stderr.lines().last().unwrap()).unwrap()
        }
    }

    /// Runs init with `profiles` and `policies` as the directories, the
    /// terminal state `terminal` for both streams, and `stderr` as the
    /// captured stream.
    async fn init_into<F, Fut>(
        a: &InitArgs,
        directories: (&Path, &Path),
        terminal: bool,
        stderr: &mut dyn Write,
        reader: F,
    ) -> (i32, serde_json::Value)
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = io::Result<Option<String>>>,
    {
        init_with(a, directories, terminal, stderr, reader, Seams::default()).await
    }

    /// The signer prompt, the environment, the keyring initializer and the pin
    /// of one init run.
    struct Seams<'a> {
        read_hidden: HiddenReader<'a>,
        read_secret: SecretReader<'a>,
        init_keyring: Box<dyn FnOnce() -> Result<(), WalletError> + 'a>,
        /// Replaces the pin in the profile file of the run.
        pin_signer: Option<Box<dyn Fn() -> ProfileSaveError + 'a>>,
    }

    type HiddenReader<'a> = Box<dyn FnOnce(&str, &mut dyn Write) -> HiddenLine + 'a>;

    type SecretReader<'a> = Box<dyn Fn(&str) -> Result<String, VarError> + 'a>;

    impl Default for Seams<'_> {
        /// A signer prompt at end of input that writes nothing, no variable, a
        /// ready store and the real pin.
        fn default() -> Self {
            Self {
                read_hidden: Box::new(|_, _| Ok(None)),
                read_secret: Box::new(|_| Err(VarError::NotPresent)),
                init_keyring: Box::new(|| Ok(())),
                pin_signer: None,
            }
        }
    }

    /// [`init_into`] with `seams`.
    async fn init_with<F, Fut>(
        a: &InitArgs,
        (profiles, policies): (&Path, &Path),
        terminal: bool,
        stderr: &mut dyn Write,
        read_line: F,
        seams: Seams<'_>,
    ) -> (i32, serde_json::Value)
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = io::Result<Option<String>>>,
    {
        let _tty = crate::common::tty::tests::test_tty(terminal, terminal);
        let Seams {
            read_hidden,
            read_secret,
            init_keyring,
            pin_signer,
        } = seams;
        render::take_rendered_for_test();
        let code = run_with_dependencies(
            a,
            Dependencies {
                profile_dir: profiles,
                policy_dir: policies,
                stderr,
                read_line,
                read_hidden,
                read_secret,
                init_keyring,
                pin_signer: |name: &str, account: &str| match &pin_signer {
                    Some(refusal) => Err(refusal()),
                    None => loader::pin_signer_account_on_disk(name, profiles, account),
                },
            },
        )
        .await;
        let mut rendered = render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        (code, rendered.remove(0))
    }

    /// Runs init with `dir/profiles` and `dir/policies` and a captured
    /// stderr.
    async fn init_at<F, Fut>(a: &InitArgs, dir: &Path, terminal: bool, reader: F) -> Outcome
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = io::Result<Option<String>>>,
    {
        let mut stderr = Vec::new();
        let (code, envelope) = init_into(
            a,
            (&dir.join("profiles"), &dir.join("policies")),
            terminal,
            &mut stderr,
            reader,
        )
        .await;
        Outcome {
            code,
            stderr: String::from_utf8(stderr).unwrap(),
            envelope,
        }
    }

    fn policy_path(dir: &Path, name: &str) -> PathBuf {
        dir.join("policies").join(format!("{name}.toml"))
    }

    fn profile_path(dir: &Path, name: &str) -> PathBuf {
        dir.join("profiles").join(format!("{name}.toml"))
    }

    /// The body that `init` generates for a USDC preset on `chain`, without
    /// the protections table of a protected testnet profile.
    pub(in crate::commands::profile) fn usdc_body(
        chain: Caip2,
        name: &str,
        preset: &str,
        unlisted_budget: bool,
        total_budget: bool,
    ) -> String {
        let derived = presets::derive(&PresetInput {
            preset: presets::find_preset(preset).unwrap(),
            asset: PresetAsset::Usdc {
                issuer: if chain.is_mainnet() {
                    USDC_MAINNET_ISSUER
                } else {
                    USDC_TESTNET_ISSUER
                }
                .to_owned(),
            },
            tolerated_loss_stroops: None,
            typical_payment_stroops: None,
            unlisted_budget,
            total_budget,
        })
        .unwrap();
        presets::policy_body(name, chain, &derived)
    }

    /// Writes the profile file that `init` builds, without its checks and keys.
    fn save_built_profile(a: &InitArgs, name: &str, profiles: &Path) {
        let network = validate_init(a, name, profiles).unwrap();
        let profile = build_profile(a, network, name);
        loader::save_to_dir(name, &profile, profiles).unwrap();
    }

    /// Asserts that a refused run wrote neither the policy file nor the
    /// profile.
    fn assert_nothing_written(dir: &Path, name: &str) {
        assert!(!policy_path(dir, name).exists(), "policy file written");
        assert!(!profile_path(dir, name).exists(), "profile written");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn omitted_preset_flag_uses_api_day() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = mainnet("preset-default");
        a.unlisted_budget = Some(YesNo::No);
        let out = init_at(&a, dir.path(), false, queue(&[])).await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        assert_eq!(out.envelope["data"]["plan"]["preset"], "api-day");
        assert_eq!(
            std::fs::read_to_string(policy_path(dir.path(), "preset-default")).unwrap(),
            usdc_body(Caip2::Mainnet, "preset-default", "api-day", false, true)
        );
        assert!(profile_path(dir.path(), "preset-default").exists());
        let written = std::fs::read_to_string(policy_path(dir.path(), "preset-default")).unwrap();
        let parsed = written.parse::<toml_edit::DocumentMut>().unwrap();
        assert_eq!(
            parsed
                .get("contract_transfer_max_fee_stroops")
                .and_then(toml_edit::Item::as_integer),
            Some(1_000_000)
        );
        assert!(!parsed.contains_key("signature"));
        assert!(
            stellar_agent_core::policy::v1::loader::load_signed_policy_text(
                &written,
                "preset-default",
                &[0; 32],
                MAINNET_PASSPHRASE,
            )
            .is_err()
        );
    }

    /// An api preset needs an explicit unlisted choice. Init refuses and
    /// writes nothing without a terminal, at end of input, after a read
    /// error, and for any answer but yes or no.
    #[tokio::test]
    #[serial_test::serial]
    async fn api_question_requires_explicit_choice() {
        let _wallet = TestWallet::new();
        let required = "the unlisted_budget input is required; pass --unlisted-budget, or run \
                        at a terminal to answer its prompt";
        let dir = tempfile::tempdir().unwrap();
        let a = mainnet("api-choice");
        let out = init_at(&a, dir.path(), false, queue(&["yes"])).await;
        assert_eq!(
            (out.code, out.error_code(), out.message()),
            (1, "profile.preset_input_required", required)
        );
        assert_eq!(out.stderr, "", "no prompt without a terminal");
        assert_nothing_written(dir.path(), "api-choice");

        let out = init_at(&a, dir.path(), true, queue(&[])).await;
        assert_eq!(
            (out.code, out.error_code(), out.message()),
            (1, "profile.preset_input_required", required)
        );
        assert!(out.stderr.starts_with("Allow payments"), "{}", out.stderr);
        assert_nothing_written(dir.path(), "api-choice");

        let failing = || std::future::ready(Err(io::Error::other("read refused")));
        let out = init_at(&a, dir.path(), true, failing).await;
        assert_eq!(
            (out.code, out.error_code(), out.message()),
            (1, "profile.preset_input_required", required)
        );
        assert_nothing_written(dir.path(), "api-choice");

        for answer in ["maybe", "y", ""] {
            let out = init_at(&a, dir.path(), true, queue(&[answer, ""])).await;
            assert_eq!(
                (out.code, out.error_code(), out.message()),
                (
                    1,
                    "profile.preset_invalid",
                    "the unlisted budget answer must be yes or no"
                ),
                "{answer:?}"
            );
            assert_nothing_written(dir.path(), "api-choice");
        }
    }

    /// The api question states the shared budget and its bounds, and a yes
    /// puts one budget on every payment rule.
    #[tokio::test]
    #[serial_test::serial]
    async fn api_question_states_shared_budget() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let a = mainnet("api-shared");
        let out = init_at(&a, dir.path(), true, queue(&[" YES\r\n", "\r\n"])).await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        assert!(
            out.stderr.starts_with(
                "Allow payments to unlisted recipients up to 0.5 USDC per rolling day, shared \
                 by all payment tools, at most 0.1 USDC per payment? [yes/no]: Limit total \
                 spending to 2 USDC"
            ),
            "{}",
            out.stderr
        );
        assert_eq!(
            std::fs::read_to_string(policy_path(dir.path(), "api-shared")).unwrap(),
            usdc_body(Caip2::Mainnet, "api-shared", "api-day", true, true)
        );
        let limits = &out.envelope["data"]["spending_summary"]["limits"][0];
        assert_eq!(
            limits["unlisted_mode"],
            serde_json::json!({"uniform": "budget"})
        );
        assert_eq!(
            limits["unlisted_tools"],
            serde_json::json!([
                "stellar_pay",
                "stellar_pay_commit",
                "stellar_x402_create_payment",
                "stellar_x402_authenticated_payment"
            ])
        );

        let mut a = mainnet("api-shared-week");
        a.preset = Some("api-week".to_owned());
        a.total_budget = Some(YesNo::Yes);
        let out = init_at(&a, dir.path(), true, queue(&["no"])).await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        assert!(
            out.stderr.starts_with(
                "Allow payments to unlisted recipients up to 1.25 USDC per rolling day, shared \
                 by all payment tools, at most 0.25 USDC per payment? [yes/no]: {"
            ),
            "{}",
            out.stderr
        );
        assert_eq!(
            std::fs::read_to_string(policy_path(dir.path(), "api-shared-week")).unwrap(),
            usdc_body(Caip2::Mainnet, "api-shared-week", "api-week", false, true)
        );
    }

    /// The total budget question defaults to yes at a terminal, without a
    /// terminal the total budget is chosen without a question, and the `init`
    /// envelope carries the version 2 allocation note.
    #[tokio::test]
    #[serial_test::serial]
    async fn total_budget_prompt_defaults_to_yes() {
        let _wallet = TestWallet::new();
        let question = "Limit total spending to 2 USDC for this policy? Version 1 policies refuse total_budget; every signing of a version 2 body gives it a new sequence, a new digest, and a new allocation. [Y/n]: ";
        let v2_note = "Every signing of a version 2 body gives it a new sequence, a new digest, \
                       and a new total_budget allocation.";
        let dir = tempfile::tempdir().unwrap();
        for (n, (answer, total)) in [
            ("", true),
            ("\r\n", true),
            ("Y", true),
            ("yes", true),
            (" n \r\n", false),
            ("NO", false),
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("total-{n}");
            let mut a = mainnet(&name);
            a.unlisted_budget = Some(YesNo::No);
            let out = init_at(&a, dir.path(), true, queue(&[answer])).await;
            assert_eq!(out.code, 0, "{answer:?}: {}", out.envelope);
            assert!(out.stderr.starts_with(question), "{}", out.stderr);
            assert!(
                out.envelope["data"]["spending_summary"]["notes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|note| note.as_str() == Some(v2_note)),
                "{answer:?}: {}",
                out.envelope["data"]["spending_summary"]["notes"]
            );
            assert_eq!(
                std::fs::read_to_string(policy_path(dir.path(), &name)).unwrap(),
                usdc_body(Caip2::Mainnet, &name, "api-day", false, total),
                "{answer:?}"
            );
        }

        let mut a = mainnet("total-other");
        a.unlisted_budget = Some(YesNo::No);
        let out = init_at(&a, dir.path(), true, queue(&["maybe"])).await;
        assert_eq!(
            (out.code, out.error_code(), out.message()),
            (
                1,
                "profile.preset_invalid",
                "the total budget answer must be y, yes, n, or no"
            )
        );
        assert_nothing_written(dir.path(), "total-other");

        let mut a = mainnet("total-unattended");
        a.unlisted_budget = Some(YesNo::No);
        let out = init_at(&a, dir.path(), false, queue(&["n"])).await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        assert!(out.stderr.starts_with("{\"phase\""), "{}", out.stderr);
        assert_eq!(out.stderr.lines().count(), 1);
        assert_eq!(
            std::fs::read_to_string(policy_path(dir.path(), "total-unattended")).unwrap(),
            usdc_body(Caip2::Mainnet, "total-unattended", "api-day", false, true)
        );
    }

    /// XLM takes its amounts from the flags or, at a terminal, from the
    /// prompts in order; without a terminal a missing amount refuses.
    #[tokio::test]
    #[serial_test::serial]
    async fn xlm_inputs_from_flags_and_prompts() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let xlm = |name: &str, loss: Option<&str>, typical: Option<&str>| {
            let mut a = mainnet(name);
            a.preset = Some("shop-day".to_owned());
            a.asset = Some(PresetAssetArg::Xlm);
            a.tolerated_loss = loss.map(str::to_owned);
            a.typical_payment = typical.map(str::to_owned);
            a.total_budget = Some(YesNo::Yes);
            a
        };
        let amounts = |out: &Outcome| {
            let plan = &out.envelope["data"]["plan"];
            (
                plan["asset"].as_str().unwrap().to_owned(),
                plan["tolerated_loss"].as_str().unwrap().to_owned(),
                plan["typical_payment"].as_str().unwrap().to_owned(),
            )
        };
        let expected = ("XLM".to_owned(), "10".to_owned(), "5".to_owned());

        let out = init_at(
            &xlm("xlm-flags", Some("10"), Some("5")),
            dir.path(),
            false,
            queue(&[]),
        )
        .await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        assert_eq!(amounts(&out), expected);
        let body = std::fs::read_to_string(policy_path(dir.path(), "xlm-flags")).unwrap();
        assert!(body.contains("assets = [\"native\"]"), "{body}");

        let out = init_at(
            &xlm("xlm-prompts", None, None),
            dir.path(),
            true,
            queue(&["10\r\n", " 5\n"]),
        )
        .await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        assert_eq!(amounts(&out), expected);
        assert!(
            out.stderr
                .starts_with("Tolerated loss in XLM: Typical payment in XLM: {"),
            "{}",
            out.stderr
        );

        let out = init_at(
            &xlm("xlm-mixed", Some("10"), None),
            dir.path(),
            true,
            queue(&["5"]),
        )
        .await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        assert_eq!(amounts(&out), expected);
        assert!(
            out.stderr.starts_with("Typical payment in XLM: {"),
            "{}",
            out.stderr
        );

        let out = init_at(
            &xlm("xlm-missing", None, Some("5")),
            dir.path(),
            false,
            queue(&["10"]),
        )
        .await;
        assert_eq!(
            (out.code, out.error_code(), out.message()),
            (
                1,
                "profile.preset_input_required",
                "the tolerated_loss input is required; pass --tolerated-loss, or run at a \
                 terminal to answer its prompt"
            )
        );
        assert_nothing_written(dir.path(), "xlm-missing");

        let out = init_at(
            &xlm("xlm-malformed", None, None),
            dir.path(),
            true,
            queue(&["1,5"]),
        )
        .await;
        assert_eq!((out.code, out.error_code()), (1, "profile.preset_invalid"));
        assert_nothing_written(dir.path(), "xlm-malformed");
    }

    /// Flag combinations the preset refuses fail before any prompt and
    /// write nothing.
    #[tokio::test]
    #[serial_test::serial]
    async fn preset_flag_combinations_refuse() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut compute = mainnet("combo-compute");
        compute.preset = Some("compute-week".to_owned());
        compute.unlisted_budget = Some(YesNo::Yes);
        let mut usdc_amount = mainnet("combo-usdc");
        usdc_amount.tolerated_loss = Some("5".to_owned());
        usdc_amount.unlisted_budget = Some(YesNo::No);
        let mut unknown = mainnet("combo-unknown");
        unknown.preset = Some("api-month".to_owned());
        let mut malformed = mainnet("combo-malformed");
        malformed.asset = Some(PresetAssetArg::Xlm);
        malformed.tolerated_loss = Some("-1".to_owned());
        for (a, message) in [
            (
                &compute,
                "an unlisted budget applies to api presets only, not compute-week",
            ),
            (
                &usdc_amount,
                "a USDC preset fixes its tolerated loss and typical payment; these inputs apply \
                 to XLM only",
            ),
            (&unknown, "unknown preset api-month; presets: "),
            (&malformed, "amount \"-1\" must be a decimal number"),
        ] {
            let name = a.profile.clone().unwrap();
            let out = init_at(a, dir.path(), true, queue(&["yes", "yes", "yes"])).await;
            assert_eq!(
                (out.code, out.error_code()),
                (1, "profile.preset_invalid"),
                "{name}"
            );
            assert!(
                out.message().starts_with(message),
                "{name}: {}",
                out.message()
            );
            assert_eq!(out.stderr, "", "{name}: no prompt");
            assert_nothing_written(dir.path(), &name);
        }
    }

    /// The spending flags and `--output` refuse outside protected V1, after
    /// the existing refusals, naming the flags in help order and never their
    /// values.
    #[tokio::test]
    #[serial_test::serial]
    async fn spending_flags_outside_protected_v1_refuse() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut testnet = args("flags-testnet");
        testnet.preset = Some("MARKER-VALUE".to_owned());
        let mut every = args("flags-every");
        every.output = Some(OutputFormat::Table);
        every.total_budget = Some(YesNo::No);
        every.unlisted_budget = Some(YesNo::Yes);
        every.typical_payment = Some("MARKER-VALUE".to_owned());
        every.tolerated_loss = Some("MARKER-VALUE".to_owned());
        every.asset = Some(PresetAssetArg::Xlm);
        every.preset = Some("MARKER-VALUE".to_owned());
        let mut noop = mainnet("flags-noop");
        noop.engine = PolicyEngineKind::Noop;
        noop.output = Some(OutputFormat::Json);
        for (a, flags) in [
            (&testnet, "--preset"),
            (
                &every,
                "--preset, --asset, --tolerated-loss, --typical-payment, --unlisted-budget, \
                 --total-budget, --output",
            ),
            (&noop, "--output"),
        ] {
            let name = a.profile.clone().unwrap();
            let out = init_at(a, dir.path(), false, queue(&[])).await;
            assert_eq!(
                (out.code, out.error_code(), out.message().to_owned()),
                (
                    1,
                    "validation.usage_error",
                    format!(
                        "{flags}: these flags apply only to protected profiles with --engine v1"
                    )
                ),
                "{name}"
            );
            assert!(!out.envelope.to_string().contains("MARKER"), "{name}");
            assert_eq!(out.stderr, "");
            assert_nothing_written(dir.path(), &name);
        }

        // An existing profile refuses first.
        std::fs::create_dir_all(dir.path().join("profiles")).unwrap();
        std::fs::write(profile_path(dir.path(), "flags-testnet"), "version = 2\n").unwrap();
        let out = init_at(&testnet, dir.path(), false, queue(&[])).await;
        assert_eq!(
            (out.code, out.error_code()),
            (1, "validation.profile_already_exists")
        );

        // Without the flags, testnet and noop write no policy and carry no
        // preview, summary, or plan.
        for a in [args("plain-testnet"), {
            let mut a = mainnet("plain-noop");
            a.engine = PolicyEngineKind::Noop;
            a
        }] {
            let name = a.profile.clone().unwrap();
            let out = init_at(&a, dir.path(), true, queue(&[])).await;
            assert_eq!(out.code, 0, "{}", out.envelope);
            assert_eq!(out.stderr, "");
            assert!(!policy_path(dir.path(), &name).exists());
            let data = out.envelope["data"].as_object().unwrap();
            assert!(!data.contains_key("spending_summary") && !data.contains_key("plan"));
        }
    }

    /// The envelope carries the draft summary and the plan, equal to the
    /// preview on stderr; `--output table` writes the table form there.
    #[tokio::test]
    #[serial_test::serial]
    async fn mainnet_init_envelope_carries_summary_and_plan() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = mainnet("envelope");
        a.unlisted_budget = Some(YesNo::Yes);
        let out = init_at(&a, dir.path(), false, queue(&[])).await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        let data = &out.envelope["data"];
        assert_eq!(data["spending_summary"]["authority_status"], "draft");
        assert_eq!(data["plan"]["preset"], "api-day");
        assert_eq!(data["plan"]["recommended_balance_xlm"], "2");
        let preview = out.preview();
        assert_eq!(preview["phase"], "before_write");
        assert_eq!(preview["spending_summary"], data["spending_summary"]);
        assert_eq!(preview["plan"], data["plan"]);

        let mut a = mainnet("envelope-table");
        a.unlisted_budget = Some(YesNo::No);
        a.output = Some(OutputFormat::Table);
        let out = init_at(&a, dir.path(), false, queue(&[])).await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        assert!(
            out.stderr
                .starts_with("phase: before_write\nSpending summary\nauthority_status: draft\n"),
            "{}",
            out.stderr
        );
        assert!(
            out.stderr.contains("\nPlan\npreset: api-day\n"),
            "{}",
            out.stderr
        );
        assert!(
            out.stderr.contains("\nFloor M: 1.7 XLM\n"),
            "{}",
            out.stderr
        );
        assert_eq!(out.envelope["data"]["plan"]["preset"], "api-day");
    }

    /// The summary `init` previews equals, field by field, the summary of
    /// the bytes `sign-policy` signs from the written file. Signing assigns
    /// the next sequence, so that field is one past the written body's.
    #[tokio::test]
    #[serial_test::serial]
    async fn init_preview_summarizes_the_signed_body() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = mainnet("signed");
        a.unlisted_budget = Some(YesNo::Yes);
        let out = init_at(&a, dir.path(), false, queue(&[])).await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        let written = std::fs::read_to_string(policy_path(dir.path(), "signed")).unwrap();
        let profile = load_from_dir("signed", &dir.path().join("profiles"), None).unwrap();
        let signed = super::super::sign_policy::prepare_policy(
            &written,
            &profile,
            "signed",
            &policy_path(dir.path(), "signed"),
            &dir.path().join("state.window"),
        )
        .unwrap();
        let summary = serde_json::to_value(presets::summarize(
            &signed.raw.parse::<toml_edit::DocumentMut>().unwrap(),
            MAINNET_PASSPHRASE,
            AuthorityStatus::Draft,
        ))
        .unwrap();
        let preview = out.preview();
        let shown = preview["spending_summary"].as_object().unwrap();
        let summary = summary.as_object().unwrap();
        assert_eq!(
            shown.keys().collect::<Vec<_>>(),
            summary.keys().collect::<Vec<_>>()
        );
        for (field, value) in summary {
            if field == "sequence" {
                assert_eq!(
                    (&shown[field], value),
                    (&serde_json::json!(1), &serde_json::json!(2))
                );
            } else {
                assert_eq!(&shown[field], value, "{field}");
            }
        }
        // Apart from the sequence line the signed body is the written one.
        assert_eq!(
            signed.raw.replacen("sequence = 2", "sequence = 1", 1),
            written
        );
    }

    /// A stderr writer that records, at each write and flush, whether the
    /// policy file and the profile exist.
    struct Observer {
        policy: PathBuf,
        profile: PathBuf,
        seen: Vec<(bool, bool)>,
        bytes: Vec<u8>,
    }

    impl Write for Observer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.seen
                .push((self.policy.exists(), self.profile.exists()));
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.seen
                .push((self.policy.exists(), self.profile.exists()));
            Ok(())
        }
    }

    /// Every prompt and the whole preview reach stderr before the policy
    /// file and the profile exist.
    #[tokio::test]
    #[serial_test::serial]
    async fn preview_precedes_every_write() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let a = mainnet("observed");
        let mut observer = Observer {
            policy: policy_path(dir.path(), "observed"),
            profile: profile_path(dir.path(), "observed"),
            seen: Vec::new(),
            bytes: Vec::new(),
        };
        let (code, envelope) = init_into(
            &a,
            (&dir.path().join("profiles"), &dir.path().join("policies")),
            true,
            &mut observer,
            queue(&["no", ""]),
        )
        .await;
        assert_eq!(code, 0, "{envelope}");
        assert!(observer.policy.exists() && observer.profile.exists());
        assert!(observer.seen.len() >= 5, "{:?}", observer.seen);
        assert!(
            observer.seen.iter().all(|seen| *seen == (false, false)),
            "{:?}",
            observer.seen
        );
        let text = String::from_utf8(observer.bytes).unwrap();
        // The answers end the prompt lines at a terminal; the captured
        // stderr holds the prompts and then the preview line.
        let (prompts, preview) = text
            .split_once("{\"phase\"")
            .expect("the preview follows the prompts");
        assert!(prompts.starts_with("Allow payments to unlisted recipients"));
        assert!(prompts.ends_with("[Y/n]: "), "{prompts}");
        let preview: serde_json::Value =
            serde_json::from_str(&format!("{{\"phase\"{preview}")).unwrap();
        assert_eq!(preview["phase"], "before_write");
        assert!(preview["spending_summary"].is_object());
        assert!(preview["plan"].is_object());
    }

    /// A preview that cannot be written refuses with its code, and nothing
    /// is written.
    #[tokio::test]
    #[serial_test::serial]
    async fn preview_output_failure_prevents_write() {
        let _wallet = TestWallet::new();
        for (n, writer) in [render::FailingWriter::Write, render::FailingWriter::Flush]
            .into_iter()
            .enumerate()
        {
            let dir = tempfile::tempdir().unwrap();
            let name = format!("unwritable-{n}");
            let mut a = mainnet(&name);
            a.unlisted_budget = Some(YesNo::No);
            let mut out = writer;
            let (code, envelope) = init_into(
                &a,
                (&dir.path().join("profiles"), &dir.path().join("policies")),
                false,
                &mut out,
                queue(&[]),
            )
            .await;
            assert_eq!(code, 1);
            assert_eq!(
                envelope["error"]["code"],
                "profile.spending_preview_unwritable"
            );
            assert!(envelope["error"]["details"].is_null(), "{envelope}");
            assert_nothing_written(dir.path(), &name);
        }
    }

    /// A new name whose state files another profile uses is refused before any
    /// prompt and any write. A pair that is already there stays usable.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_name_with_the_state_files_of_another_profile_is_refused_before_a_prompt() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let profiles = dir.path().join("profiles");
        save_built_profile(&args("a.b"), "a.b", &profiles);
        let no_prompt = || -> std::future::Ready<io::Result<Option<String>>> {
            panic!("the refusal comes before the prompt")
        };
        // A mainnet profile asks for the unlisted budget at a terminal.
        let out = init_at(&mainnet("a_b"), dir.path(), true, no_prompt).await;
        assert_eq!(
            (out.code, out.error_code()),
            (1, "validation.profile_state_name_taken")
        );
        assert!(out.message().contains("`a.b`"), "{}", out.message());
        assert!(out.stderr.is_empty(), "{}", out.stderr);
        assert_nothing_written(dir.path(), "a_b");

        save_built_profile(&args("a_b"), "a_b", &profiles);
        let out = init_at(&args("a_b"), dir.path(), false, queue(&[])).await;
        assert_eq!(out.code, 0, "{}", out.envelope);
    }

    /// A name that puts the keys at the place of an owner key is refused before
    /// a prompt and before any write, also when the same file is already there.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_name_in_the_owner_key_namespace_is_refused_before_a_prompt() {
        let _wallet = TestWallet::new();
        let name = "a.stellar-agent-owner-b";
        let dir = tempfile::tempdir().unwrap();
        let refuse = async || {
            let no_prompt = || -> std::future::Ready<io::Result<Option<String>>> {
                panic!("the refusal comes before the prompt")
            };
            let out = init_at(&mainnet(name), dir.path(), true, no_prompt).await;
            assert_eq!(
                (out.code, out.error_code()),
                (1, "validation.key_matches_owner_public_key")
            );
            assert!(
                out.message().ends_with(RESERVED_NAME_REMEDY),
                "{}",
                out.message()
            );
            assert!(out.stderr.is_empty(), "{}", out.stderr);
        };
        refuse().await;
        assert_nothing_written(dir.path(), name);

        save_built_profile(&mainnet(name), name, &dir.path().join("profiles"));
        refuse().await;
        assert!(!policy_path(dir.path(), name).exists());
    }

    /// Where no profile file can be found or read, the refusal says so and
    /// nothing is written, also when `profiles` is a link without a target.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_unusable_place_of_the_profile_file_refuses() {
        use stellar_agent_test_support::profile_fixtures::UnusableDefaultProfile;
        let _wallet = TestWallet::new();
        for state in UnusableDefaultProfile::ALL.iter().copied() {
            let dir = tempfile::tempdir().unwrap();
            state.create(dir.path()).unwrap();
            let before = crate::common::test_support::tree(dir.path());
            let out = init_at(&args("default"), dir.path(), false, queue(&[])).await;
            assert_eq!(
                (out.code, out.error_code()),
                (1, "validation.profile_already_exists"),
                "{state:?}"
            );
            assert!(
                out.message()
                    .contains("the place of the file cannot be read"),
                "{state:?}: {}",
                out.message()
            );
            assert_eq!(crate::common::test_support::tree(dir.path()), before);
        }
    }

    /// `init` does not create a profile beside others that it cannot list.
    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    #[allow(
        clippy::print_stderr,
        reason = "the skip notice tells the runner why the permission test asserted nothing"
    )]
    async fn an_unreadable_profiles_directory_refuses() {
        use std::os::unix::fs::PermissionsExt as _;
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let profiles = dir.path().join("profiles");
        std::fs::create_dir(&profiles).unwrap();
        // Search permission without read permission: a file can be looked up,
        // and the names cannot be listed.
        std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o300)).unwrap();
        // A process with CAP_DAC_OVERRIDE lists the directory despite its mode.
        let listable = std::fs::read_dir(&profiles).is_ok();
        let out = init_at(&args("new"), dir.path(), false, queue(&[])).await;
        std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o700)).unwrap();
        if listable {
            eprintln!("skipped: the test runs with permission to list a mode 300 directory");
            return;
        }
        assert_eq!(
            (out.code, out.error_code()),
            (1, "validation.config_invalid")
        );
        assert!(
            out.message().contains("profiles directory cannot be read"),
            "{}",
            out.message()
        );
        assert_nothing_written(dir.path(), "new");
    }

    /// Without a state folder there is no profile directory to write to.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_missing_state_folder_reports_the_profile_save_code() {
        let _home = crate::common::test_support::EnvGuard::cleared("STELLAR_AGENT_HOME".into());
        render::take_rendered_for_test();
        assert_eq!(run(&args("unplaced")).await, 1);
        let output = render::take_rendered_for_test();
        assert_eq!(output[0]["error"]["code"], "io.profile_save");
        assert_eq!(
            output[0]["error"]["message"],
            "io (profile save): failed to write the profile: could not determine the profile \
             directory"
        );
    }

    /// The policy file is written before the profile: when the profile
    /// cannot be written, the policy file exists and the refusal carries the
    /// preview.
    #[tokio::test]
    #[serial_test::serial]
    async fn policy_written_before_profile() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        obstruct_profile_write(&dir.path().join("profiles"), "ordered");
        let mut a = mainnet("ordered");
        a.unlisted_budget = Some(YesNo::No);
        let out = init_at(&a, dir.path(), false, queue(&[])).await;
        assert_eq!((out.code, out.error_code()), (1, "io.profile_save"));
        assert!(
            out.message()
                .starts_with("io (profile save): failed to write the profile: "),
            "{}",
            out.message()
        );
        assert_eq!(
            std::fs::read_to_string(policy_path(dir.path(), "ordered")).unwrap(),
            usdc_body(Caip2::Mainnet, "ordered", "api-day", false, true)
        );
        let written = std::fs::read_to_string(policy_path(dir.path(), "ordered")).unwrap();
        let parsed = written.parse::<toml_edit::DocumentMut>().unwrap();
        assert_eq!(
            parsed
                .get("contract_transfer_max_fee_stroops")
                .and_then(toml_edit::Item::as_integer),
            Some(1_000_000)
        );
        assert!(
            stellar_agent_core::policy::v1::loader::load_signed_policy_text(
                &written,
                "ordered",
                &[0; 32],
                MAINNET_PASSPHRASE,
            )
            .is_err()
        );
        let (code, restarted) = init_into(
            &a,
            (
                &dir.path().join("restarted-profiles"),
                &dir.path().join("policies"),
            ),
            false,
            &mut Vec::new(),
            queue(&[]),
        )
        .await;
        assert_eq!(code, 0, "{restarted}");
        assert_eq!(
            std::fs::read_to_string(policy_path(dir.path(), "ordered")).unwrap(),
            written
        );
        assert_eq!(
            out.envelope["error"]["details"]["preview"]["phase"],
            "before_write"
        );
        assert_eq!(out.envelope["error"]["details"]["preview"], out.preview());
    }

    /// A rerun after a failed profile write finds its own policy file and
    /// continues.
    #[tokio::test]
    #[serial_test::serial]
    async fn rerun_with_identical_policy_continues() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let policies = dir.path().join("policies");
        let mut a = mainnet("rerun");
        a.unlisted_budget = Some(YesNo::No);
        for profiles in ["first", "second"] {
            let (code, envelope) = init_into(
                &a,
                (&dir.path().join(profiles), &policies),
                false,
                &mut Vec::new(),
                queue(&[]),
            )
            .await;
            assert_eq!(code, 0, "{profiles}: {envelope}");
            assert!(dir.path().join(profiles).join("rerun.toml").exists());
        }
        assert_eq!(
            std::fs::read_to_string(policy_path(dir.path(), "rerun")).unwrap(),
            usdc_body(Caip2::Mainnet, "rerun", "api-day", false, true)
        );
    }

    /// A policy file of other content, or one that cannot be written,
    /// refuses with the preview, leaves the file, and writes no profile.
    #[tokio::test]
    #[serial_test::serial]
    async fn rerun_with_other_policy_refuses() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let path = policy_path(dir.path(), "other");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "version = 2\n# authored\n").unwrap();
        let mut a = mainnet("other");
        a.unlisted_budget = Some(YesNo::No);
        let out = init_at(&a, dir.path(), false, queue(&[])).await;
        assert_eq!(
            (out.code, out.error_code(), out.message().to_owned()),
            (
                1,
                "profile.policy_already_exists",
                format!(
                    "the policy file {} holds other content; the profile was not written",
                    path.display()
                )
            )
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "version = 2\n# authored\n"
        );
        assert!(!profile_path(dir.path(), "other").exists());
        assert_eq!(out.envelope["error"]["details"]["preview"], out.preview());

        let blocked = tempfile::tempdir().unwrap();
        std::fs::write(blocked.path().join("policies"), "a regular file").unwrap();
        let out = init_at(&a, blocked.path(), false, queue(&[])).await;
        assert_eq!(
            (out.code, out.error_code()),
            (1, "profile.preset_write_failed")
        );
        assert!(
            out.message().ends_with("; the profile was not written"),
            "{}",
            out.message()
        );
        assert!(!profile_path(blocked.path(), "other").exists());
        assert_eq!(out.envelope["error"]["details"]["preview"], out.preview());
    }

    #[test]
    fn protected_default_next_steps_require_a_dedicated_profile() {
        use stellar_agent_core::profile::{
            ProtectionRequirements, ProtectionSetting, caip2::Caip2,
        };
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            let requirements =
                ProtectionRequirements::derive(chain, Some(ProtectionSetting::MainnetEquivalent))
                    .unwrap();
            for engine in [PolicyEngineKind::V1, PolicyEngineKind::Noop] {
                let steps = next_steps_for_requirements("default", engine, requirements, true);
                let text = steps.join("\n");
                assert!(text.contains("default profile cannot be enabled"));
                assert!(text.contains("enroll-signer --profile NAME "));
                assert!(!text.contains("--profile default"));
                assert_eq!(
                    text.contains("profile enable-protections --profile NAME`"),
                    engine == PolicyEngineKind::V1
                );
                assert!(!text.contains("profile.protected_writes_unavailable"));
            }
        }
    }

    /// A mainnet V1 profile reviews the generated version 2 body.
    #[test]
    fn next_steps_for_protected_v1_require_policy_body_version_2() {
        let steps = next_steps("alpha", PolicyEngineKind::V1, true, false);
        assert_eq!(steps.len(), 10, "{steps:#?}");
        for marker in [
            "policies/alpha.toml",
            "`version = 2`",
            "Set up mainnet writes",
        ] {
            assert!(steps[2].contains(marker), "{marker}: {}", steps[2]);
        }
        let testnet = next_steps("alpha", PolicyEngineKind::V1, false, false);
        assert!(testnet[2].contains("`version = 1`"), "{}", testnet[2]);
    }

    /// On both mainnet and testnet, `profile init` names the policy file to
    /// sign by its `policies/<name>.toml` path, and mainnet never calls it
    /// "the V1 policy file".
    #[tokio::test]
    #[serial_test::serial]
    async fn profile_init_sign_step_names_policy_file_path() {
        let _wallet = TestWallet::new();

        let mainnet_dir = tempfile::tempdir().unwrap();
        let mut protected_args = mainnet("alpha");
        protected_args.unlisted_budget = Some(YesNo::No);
        let mainnet_out = init_at(&protected_args, mainnet_dir.path(), false, queue(&[])).await;
        assert_eq!(mainnet_out.code, 0, "{}", mainnet_out.envelope);
        let mainnet_steps: Vec<&str> = mainnet_out.envelope["data"]["next_steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| step.as_str().unwrap())
            .collect();
        assert!(
            mainnet_steps
                .iter()
                .all(|step| !step.contains("the V1 policy file")),
            "mainnet next_steps must not say 'the V1 policy file': {mainnet_steps:#?}"
        );
        assert_eq!(
            mainnet_steps[6],
            "Run `stellar-agent profile sign-policy --profile alpha --secret-env OWNER_SEED` to sign \
             `policies/alpha.toml`."
        );

        let testnet_dir = tempfile::tempdir().unwrap();
        let testnet_out = init_at(&args("beta"), testnet_dir.path(), false, queue(&[])).await;
        assert_eq!(testnet_out.code, 0, "{}", testnet_out.envelope);
        let testnet_steps: Vec<&str> = testnet_out.envelope["data"]["next_steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| step.as_str().unwrap())
            .collect();
        assert_eq!(
            testnet_steps[3],
            "Run `stellar-agent profile sign-policy --profile beta --secret-env OWNER_SEED` to sign \
             `policies/beta.toml`."
        );
    }

    /// The user-facing spending preview for a version 1 policy states that
    /// version 1 policies refuse total_budget, so this policy has no total_budget allocation.
    #[test]
    fn spending_summary_allocation_note_version_1() {
        let doc: toml_edit::DocumentMut = "version = 1\nscope = \"profile:v1-alloc\"\n"
            .parse()
            .unwrap();
        let summary = presets::summarize(&doc, MAINNET_PASSPHRASE, AuthorityStatus::Draft);
        assert_eq!(summary.policy_version, Some(1));
        let mut out = Vec::new();
        SpendingPreview::new(&mut out)
            .show(Some(&summary), None, OutputFormat::Table)
            .unwrap();
        let table = String::from_utf8(out).unwrap();
        let expected = "Version 1 policies refuse total_budget, so this policy has no total_budget allocation.";
        assert!(
            summary.notes.iter().any(|n| n == expected),
            "v1 summary notes: {:#?}",
            summary.notes
        );
        assert!(table.contains(expected), "{table}");
        assert!(
            !table.contains("Signing the same policy body again keeps"),
            "{table}"
        );
        assert!(
            !table.contains("Every signing of a version 2 body"),
            "{table}"
        );
    }

    /// The user-facing spending preview for a version 2 policy states that
    /// every signing gives it a new sequence, digest, and allocation.
    #[test]
    fn spending_summary_allocation_note_version_2() {
        let doc: toml_edit::DocumentMut =
            usdc_body(Caip2::Mainnet, "v2-alloc", "api-day", false, true)
                .parse()
                .unwrap();
        let summary = presets::summarize(&doc, MAINNET_PASSPHRASE, AuthorityStatus::Draft);
        assert_eq!(summary.policy_version, Some(2));
        let mut out = Vec::new();
        SpendingPreview::new(&mut out)
            .show(Some(&summary), None, OutputFormat::Table)
            .unwrap();
        let table = String::from_utf8(out).unwrap();
        let expected = "Every signing of a version 2 body gives it a new sequence, a new digest, \
                        and a new total_budget allocation.";
        assert!(
            summary.notes.iter().any(|n| n == expected),
            "v2 summary notes: {:#?}",
            summary.notes
        );
        assert!(table.contains(expected), "{table}");
        assert!(
            !table.contains("Signing the same policy body again keeps"),
            "{table}"
        );
    }

    /// A policy body with no recognized version states the full per-version
    /// allocation rule in its spending preview.
    #[test]
    fn spending_summary_allocation_note_unknown_version() {
        let doc: toml_edit::DocumentMut = "scope = \"profile:no-version\"\n".parse().unwrap();
        let summary = presets::summarize(&doc, MAINNET_PASSPHRASE, AuthorityStatus::Draft);
        assert_eq!(summary.policy_version, None);
        let mut out = Vec::new();
        SpendingPreview::new(&mut out)
            .show(Some(&summary), None, OutputFormat::Table)
            .unwrap();
        let table = String::from_utf8(out).unwrap();
        let expected = "Version 1 policies refuse total_budget; every signing of a version 2 body gives it a new sequence, a new digest, and a new allocation.";
        assert!(
            summary.notes.iter().any(|n| n == expected),
            "unknown-version summary notes: {:#?}",
            summary.notes
        );
        assert!(table.contains(expected), "{table}");
    }

    #[test]
    #[serial_test::serial]
    fn protections_flag_refusal_builder_version_and_next_steps() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();

        let mut mainnet_std = mainnet("main-std");
        mainnet_std.protections = Some(ProtectionSetting::Standard);
        let err = prepare_profile(&mainnet_std, "main-std", dir.path()).unwrap_err();
        assert!(matches!(
            err,
            WalletError::Validation(ValidationError::ConfigInvalid {
                component: "protections",
                ref reason,
            }) if reason == "a mainnet profile always carries mainnet protections"
        ));

        let mut mainnet_prot = mainnet("main-prot");
        mainnet_prot.protections = Some(ProtectionSetting::MainnetEquivalent);
        let built_mainnet = prepare_profile(&mainnet_prot, "main-prot", dir.path()).unwrap();
        assert_eq!(built_mainnet.stored_protections(), None);
        assert_eq!(built_mainnet.version, 2);
        assert!(built_mainnet.protection_requirements().is_protected());

        let mut testnet_prot = args("test-prot");
        testnet_prot.protections = Some(ProtectionSetting::MainnetEquivalent);
        let built_testnet = prepare_profile(&testnet_prot, "test-prot", dir.path()).unwrap();
        assert_eq!(
            built_testnet.stored_protections(),
            Some(ProtectionSetting::MainnetEquivalent)
        );
        assert_eq!(built_testnet.version, 3);
        assert!(built_testnet.protection_requirements().is_protected());

        let steps = next_steps_for_requirements(
            "test-prot",
            PolicyEngineKind::Noop,
            built_testnet.protection_requirements(),
            false,
        );
        assert_eq!(
            steps,
            next_steps("test-prot", PolicyEngineKind::Noop, true, false)
        );

        let mainnet_steps = next_steps_for_requirements(
            "main-prot",
            PolicyEngineKind::Noop,
            built_mainnet.protection_requirements(),
            false,
        );
        assert_eq!(
            mainnet_steps,
            next_steps("main-prot", PolicyEngineKind::Noop, true, false)
        );
    }

    #[test]
    fn standard_and_mainnet_policy_guidance_names_the_body_version() {
        let standard =
            ProtectionRequirements::derive(Caip2::Testnet, Some(ProtectionSetting::Standard))
                .unwrap();
        let standard_steps =
            next_steps_for_requirements("p", PolicyEngineKind::V1, standard, false);
        assert!(
            standard_steps[2].contains("`version = 1`"),
            "{}",
            standard_steps[2]
        );

        let mainnet = ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap();
        let mainnet_steps = next_steps_for_requirements("p", PolicyEngineKind::V1, mainnet, false);
        assert_eq!(
            mainnet_steps[2],
            "Review the generated policy file `policies/p.toml` in the wallet's state directory, \
             with `version = 2` and `scope = \"profile:p\"` (see \"Set up mainnet writes\" in the \
             getting-started guide)."
        );
    }

    // ── Keys and signer ──────────────────────────────────────────────────────

    /// The secret key and the address of a fixed test signer.
    fn signer(seed: u8) -> (String, String) {
        (
            keyring_mock::sstrkey_for_seed([seed; 32]),
            keyring_mock::gstrkey_for_seed([seed; 32]),
        )
    }

    /// The value the store holds at `coordinate`.
    fn stored(coordinate: &KeyringEntryRef) -> Option<String> {
        read_keyring_string(coordinate).unwrap()
    }

    /// The coordinates of the audit, nonce and attestation key of a profile
    /// named `name`, in creation order.
    fn key_coordinates(name: &str) -> [KeyringEntryRef; 3] {
        [
            KeyringEntryRef::default_audit_key(name),
            KeyringEntryRef::default_nonce(name),
            KeyringEntryRef::default_attestation_key(name),
        ]
    }

    /// The rows of the audit log of the profile named `name`.
    fn audit_rows(name: &str) -> Vec<serde_json::Value> {
        let log = stellar_agent_core::profile::schema::default_audit_log_path_for(name);
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// Asserts that the log of the profile named `name` verifies in full under
    /// its stored audit key.
    fn assert_log_verifies(name: &str) {
        let [audit, ..] = key_coordinates(name);
        let key = stellar_agent_network::keyring::load_hmac_key_32(&audit).unwrap();
        let log = stellar_agent_core::profile::schema::default_audit_log_path_for(name);
        let verified = stellar_agent_core::audit_log::verify_log(&log, Some(&key)).unwrap();
        assert!(verified.hmac_verified, "{verified:?}");
    }

    /// A terminal whose owner types `answer` at the signer prompt.
    fn typed(answer: &str) -> HiddenReader<'static> {
        let answer = answer.to_owned();
        Box::new(move |prompt, out| {
            crate::common::tty::read_hidden_line_with(prompt, out, || Ok(answer))
        })
    }

    /// [`init_at`] at a terminal that ends every preset question, with `seams`.
    async fn init_at_terminal(a: &InitArgs, dir: &Path, seams: Seams<'_>) -> Outcome {
        let mut stderr = Vec::new();
        let (code, envelope) = init_with(
            a,
            (&dir.join("profiles"), &dir.join("policies")),
            true,
            &mut stderr,
            queue(&[""]),
            seams,
        )
        .await;
        Outcome {
            code,
            stderr: String::from_utf8(stderr).unwrap(),
            envelope,
        }
    }

    /// A new profile of either engine has its three keys, one audit row for
    /// each under the name of `init`, a log that verifies, and no key command
    /// left to run.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_new_profile_gets_its_keys_and_their_audit_rows() {
        let _wallet = TestWallet::new();
        for (name, engine) in [
            ("keys-noop", PolicyEngineKind::Noop),
            ("keys-v1", PolicyEngineKind::V1),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut a = args(name);
            a.engine = engine;
            let out = init_at(&a, dir.path(), false, queue(&[])).await;
            assert_eq!(out.code, 0, "{}", out.envelope);
            for coordinate in key_coordinates(name) {
                assert!(stored(&coordinate).is_some(), "{coordinate:?}");
            }
            let written: Vec<_> = audit_rows(name)
                .iter()
                .filter(|row| row["kind"] == "keyring_key_written")
                .map(|row| (row["tool"].clone(), row["key_purpose"].clone()))
                .collect();
            assert_eq!(
                written,
                ["audit_hash_chain_hmac", "nonce_hmac", "attestation_hmac"]
                    .map(|purpose| (INIT_TOOL.into(), purpose.into())),
                "{engine}"
            );
            assert_log_verifies(name);
            let steps = out.envelope["data"]["next_steps"].to_string();
            assert!(!steps.contains("rotate-"), "{steps}");
        }
    }

    /// Keys that exist keep their bytes, also when the same command runs again,
    /// and the log keeps verifying.
    #[tokio::test]
    #[serial_test::serial]
    async fn existing_keys_keep_their_bytes() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let [audit, nonce, attestation] = key_coordinates("kept");
        for coordinate in [&nonce, &attestation] {
            stellar_agent_network::keyring::rotate_keyring_secret_32(
                &coordinate.service,
                &coordinate.account,
            )
            .unwrap();
        }
        let before = [stored(&nonce), stored(&attestation)];
        let out = init_at(&args("kept"), dir.path(), false, queue(&[])).await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        assert_eq!([stored(&nonce), stored(&attestation)], before);

        let first_audit_key = stored(&audit);
        let rows = audit_rows("kept");
        let out = init_at(&args("kept"), dir.path(), false, queue(&[])).await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        assert_eq!(stored(&audit), first_audit_key);
        assert_eq!([stored(&nonce), stored(&attestation)], before);
        assert_eq!(audit_rows("kept"), rows);
        assert_log_verifies("kept");
    }

    /// The answer at the terminal, or the variable of `--secret-env`, enrolls
    /// the signer; its seed reaches no output and no log. An empty answer and
    /// the end of input skip the enrollment, and without a terminal nothing is
    /// asked.
    #[test]
    #[serial_test::serial]
    fn a_secret_key_enrolls_the_signer_and_an_empty_answer_skips_it() {
        let _wallet = TestWallet::new();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (secret, address) = signer(2);
        for from_variable in [false, true] {
            let name = if from_variable {
                "signer-env"
            } else {
                "signer-typed"
            };
            let dir = tempfile::tempdir().unwrap();
            let mut a = args(name);
            let mut seams = Seams {
                read_hidden: typed(&secret),
                ..Seams::default()
            };
            if from_variable {
                a.secret_env = Some("SIGNER_VAR".to_owned());
                seams.read_hidden = Box::new(|_, _| panic!("the variable answers the question"));
                seams.read_secret = Box::new(|variable| {
                    assert_eq!(variable, "SIGNER_VAR");
                    Ok(secret.clone())
                });
            }
            let mut outcome = None;
            let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
                outcome = Some(runtime.block_on(init_at_terminal(&a, dir.path(), seams)));
            });
            let out = outcome.unwrap();
            assert_eq!(out.code, 0, "{}", out.envelope);
            assert_eq!(
                out.stderr == SIGNER_PROMPT,
                !from_variable,
                "{}",
                out.stderr
            );
            assert_eq!(out.envelope["data"]["signer_address"], address);
            let steps = out.envelope["data"]["next_steps"].to_string();
            assert!(!steps.contains("enroll-signer"), "{steps}");

            let pinned = load_from_dir(name, &dir.path().join("profiles"), None)
                .unwrap()
                .mcp_signer_default;
            assert_eq!(pinned.account, address);
            assert_eq!(stored(&pinned).as_deref(), Some(secret.as_str()));
            let record = stored(&signer_identity_entry_ref(&pinned)).unwrap();
            assert!(record.contains(&address), "{record}");
            let named: Vec<_> = audit_rows(name)
                .iter()
                .filter(|row| row["tool"] == INIT_TOOL)
                .map(|row| row["kind"].clone())
                .collect();
            assert_eq!(
                named[3..],
                ["keyring_key_written", "signer_identity_enrolled"],
                "{named:?}"
            );
            assert_log_verifies(name);
            for text in [&out.stderr, &out.envelope.to_string(), &logs] {
                assert!(!text.contains(&secret), "the seed leaked");
            }
        }

        for (name, answer) in [("skip-enter", Some("")), ("skip-end", None)] {
            let dir = tempfile::tempdir().unwrap();
            let seams = Seams {
                read_hidden: answer.map_or_else(|| Seams::default().read_hidden, typed),
                ..Seams::default()
            };
            let out = runtime.block_on(init_at_terminal(&args(name), dir.path(), seams));
            assert_eq!(out.code, 0, "{}", out.envelope);
            assert!(out.envelope["data"].get("signer_address").is_none());
            let first = out.envelope["data"]["next_steps"][0].as_str().unwrap();
            assert!(first.contains("enroll-signer"), "{first}");
        }

        let dir = tempfile::tempdir().unwrap();
        let (code, envelope) = runtime.block_on(init_with(
            &args("no-terminal"),
            (&dir.path().join("profiles"), &dir.path().join("policies")),
            false,
            &mut Vec::new(),
            queue(&[]),
            Seams {
                read_hidden: Box::new(|_, _| panic!("no question without a terminal")),
                ..Seams::default()
            },
        ));
        assert_eq!(code, 0, "{envelope}");
    }

    /// The warning about a refused memory lock names the command that runs.
    #[test]
    #[serial_test::serial]
    fn the_memory_lock_warning_names_init() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut profile =
            prepare_profile(&args("lock-warning"), "lock-warning", dir.path()).unwrap();
        profile.wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::Warn;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        stellar_agent_core::wallet::mlock::force_lock_failure_for_test(true);
        let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            let checked = runtime.block_on(prompted_signer(
                &profile,
                &mut Vec::new(),
                typed(&signer(7).0),
            ));
            assert!(matches!(checked, Ok(Some(_))));
        });
        assert!(
            logs.contains("wallet.mlock_failed") && logs.contains(&format!("profile={INIT_TOOL}")),
            "{logs}"
        );
    }

    /// A secret that is no key, a variable that is not set and a terminal that
    /// cannot be read refuse before the first write. The variable is checked
    /// before the first preset question.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_refused_secret_leaves_no_file_and_no_key() {
        let _wallet = TestWallet::new();
        let mutations = keyring_mock::record_mutations().unwrap();
        let mut a = mainnet("refused-secret");
        a.unlisted_budget = Some(YesNo::No);
        let padded = format!("{} ", signer(3).0);
        for answer in ["not a key", "   ", padded.as_str()] {
            let dir = tempfile::tempdir().unwrap();
            let seams = Seams {
                read_hidden: typed(answer),
                ..Seams::default()
            };
            let out = init_at_terminal(&a, dir.path(), seams).await;
            assert_eq!(
                (out.code, out.error_code(), out.message()),
                (
                    1,
                    "profile.signer_secret_invalid",
                    "The answer is not a secret key (S...). Nothing was written."
                ),
                "{answer:?}"
            );
            assert_nothing_written(dir.path(), "refused-secret");
        }

        let dir = tempfile::tempdir().unwrap();
        let seams = Seams {
            read_hidden: Box::new(|_, _| Err(io::Error::other("terminal gone"))),
            ..Seams::default()
        };
        let out = init_at_terminal(&a, dir.path(), seams).await;
        assert_eq!(
            (out.code, out.error_code()),
            (1, "profile.signer_prompt_unreadable")
        );
        assert!(out.message().contains("terminal gone"), "{}", out.message());
        assert_nothing_written(dir.path(), "refused-secret");

        a.secret_env = Some("SIGNER_VAR".to_owned());
        for (value, code) in [
            (Err(VarError::NotPresent), "validation.secret_env_not_set"),
            (Ok("not a key".to_owned()), "validation.secret_env_invalid"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let seams = Seams {
                read_secret: Box::new(move |_| value.clone()),
                ..Seams::default()
            };
            let out = init_at_terminal(&a, dir.path(), seams).await;
            assert_eq!((out.code, out.error_code()), (1, code));
            assert_eq!(out.stderr, "", "the variable precedes the questions");
            assert_nothing_written(dir.path(), "refused-secret");
        }
        assert!(mutations.mutations().is_empty());
    }

    /// A key that exists and cannot be used refuses under its own code, names
    /// no rerun, and stays.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_unusable_existing_key_refuses_and_stays() {
        let _wallet = TestWallet::new();
        // Base64 of five bytes, where a key has 32.
        const SHORT_KEY: &str = "c2hvcnQ";
        for (index, name, code) in [
            (0, "bad-audit", "internal.unexpected_state"),
            (1, "bad-nonce", "nonce.key_too_short"),
            (2, "bad-attestation", "approval.key_length_error"),
        ] {
            let coordinate = &key_coordinates(name)[index];
            write_keyring_string(coordinate, SHORT_KEY).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let out = init_at(&args(name), dir.path(), false, queue(&[])).await;
            assert_eq!((out.code, out.error_code()), (1, code), "{}", out.envelope);
            assert!(
                !out.message().contains(MISSING_KEYS_REMEDY),
                "{}",
                out.message()
            );
            assert_eq!(stored(coordinate).as_deref(), Some(SHORT_KEY));
        }
    }

    /// An audit key whose log binding changed refuses, names no rerun, and no
    /// other key is created.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_changed_audit_binding_refuses_beside_an_existing_key() {
        let _wallet = TestWallet::new();
        let name = "bound-elsewhere";
        let dir = tempfile::tempdir().unwrap();
        let mut elsewhere =
            prepare_profile(&args(name), name, &dir.path().join("profiles")).unwrap();
        elsewhere.audit_log_path = dir.path().join("elsewhere.jsonl");
        let [audit, nonce, attestation] = key_coordinates(name);
        stellar_agent_network::keyring::rotate_keyring_secret_32(&audit.service, &audit.account)
            .unwrap();
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(name)
            .store(&stellar_agent_core::audit_log::AuditBinding::for_profile(
                &elsewhere,
            ))
            .unwrap();
        let audit_key = stored(&audit);

        let out = init_at(&args(name), dir.path(), false, queue(&[])).await;
        assert_eq!(
            (out.code, out.error_code()),
            (1, "audit.log_binding_changed"),
            "{}",
            out.envelope
        );
        assert!(
            !out.message().contains(MISSING_KEYS_REMEDY),
            "{}",
            out.message()
        );
        assert_eq!(stored(&audit), audit_key);
        assert_eq!([stored(&nonce), stored(&attestation)], [None, None]);
    }

    /// A log that takes rows only under a lost key names that key and the
    /// runbook, and no key is created. With the key back, the same command
    /// finishes.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_lost_audit_key_names_its_restore_and_the_runbook() {
        let _wallet = TestWallet::new();
        let name = "lost-audit";
        let dir = tempfile::tempdir().unwrap();
        let profile = prepare_profile(&args(name), name, &dir.path().join("profiles")).unwrap();
        // The second write opens the log under the first key, which puts entry
        // tags in force.
        for _ in 0..2 {
            assert!(write_audit_key(&profile, name, INIT_TOOL).is_ok());
        }
        let coordinates = key_coordinates(name);
        let audit_key = stored(&coordinates[0]).unwrap();
        keyring_core::Entry::new(&coordinates[0].service, &coordinates[0].account)
            .unwrap()
            .delete_credential()
            .unwrap();

        let out = init_at(&args(name), dir.path(), false, queue(&[])).await;
        assert_eq!(
            (out.code, out.error_code()),
            (1, "audit.chain_key_unavailable"),
            "{}",
            out.envelope
        );
        assert!(
            out.message().ends_with(
                ". The profile is written, but the existing audit log accepts rows only under \
                 its original key. Restore that key and run the same command again, or move the \
                 log aside: see docs/maintainers/audit-log-recovery.md section 10."
            ),
            "{}",
            out.message()
        );
        assert!(profile_path(dir.path(), name).exists());
        assert_eq!(coordinates.each_ref().map(stored), [None, None, None]);

        write_keyring_string(&coordinates[0], &audit_key).unwrap();
        let out = init_at(&args(name), dir.path(), false, queue(&[])).await;
        assert_eq!(out.code, 0, "{}", out.envelope);
        assert_eq!(stored(&coordinates[0]), Some(audit_key));
        assert_log_verifies(name);
    }

    /// A refusal after the audit key is written names no rerun: the rerun would
    /// keep the key and succeed without the repair of the log.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_refusal_after_the_audit_key_write_names_no_rerun() {
        let _wallet = TestWallet::new();
        for (name, reload_fails, step) in [
            ("resign-incomplete", false, "chain-root re-sign"),
            ("reload-refused", true, "reading the new key back"),
        ] {
            let [audit, nonce, attestation] = key_coordinates(name);
            let log = stellar_agent_core::profile::schema::default_audit_log_path_for(name);
            let hooked = audit.clone();
            let fired = std::sync::atomic::AtomicBool::new(false);
            // The log exists once the writer is open, so the next read of the
            // key is the reload that follows its write.
            let hook = move || {
                if !log.exists() || fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                if reload_fails {
                    keyring_mock::inject_error(
                        &hooked.service,
                        &hooked.account,
                        keyring_core::Error::PlatformFailure("reload refused".into()),
                    )
                    .unwrap();
                } else {
                    // A directory in its place refuses the new sidecar.
                    std::fs::create_dir(stellar_agent_core::audit_log::writer::sidecar_path(
                        &log,
                        ".root_hmac",
                    ))
                    .unwrap();
                }
            };
            keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                &audit.service,
                &audit.account,
                std::sync::Arc::new(hook),
            )])
            .unwrap();
            let dir = tempfile::tempdir().unwrap();
            let out = init_at(&args(name), dir.path(), false, queue(&[])).await;
            assert_eq!(
                (out.code, out.error_code()),
                (1, "internal.unexpected_state"),
                "{}",
                out.envelope
            );
            assert!(
                out.message().contains(&format!(
                    "audit.resign_incomplete: audit key rotated but {step} failed ("
                )) && out
                    .message()
                    .ends_with("; re-run rotate-audit-key to converge"),
                "{}",
                out.message()
            );
            assert!(stored(&audit).is_some(), "the key is written");
            assert_eq!([stored(&nonce), stored(&attestation)], [None, None]);
        }
    }

    /// A store that refuses before the audit key is written keeps its code and
    /// names the rerun: at the first read of all, at the read of the key, and at
    /// the write of the key while every later read fails too.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_store_refusal_before_the_audit_key_write_names_the_rerun() {
        use keyring_core::Error;

        let _wallet = TestWallet::new();
        let locked = || Error::NoStorageAccess(Box::new(io::Error::other("locked")));
        for (name, at_binding, refusal, code) in [
            (
                "store-locked",
                true,
                locked(),
                "auth.keyring_platform_error",
            ),
            (
                "store-absent",
                false,
                Error::NoDefaultStore,
                "auth.keyring_not_found",
            ),
            (
                "store-session",
                false,
                Error::NoStorageAccess(Box::new(io::Error::other(
                    keyring_mock::WINDOWS_NO_LOGON_SESSION_TEXT,
                ))),
                "auth.keyring_interactive_session_required",
            ),
        ] {
            // The binding record is the first entry that `init` reads.
            let coordinate = if at_binding {
                KeyringEntryRef::default_audit_binding(name)
            } else {
                KeyringEntryRef::default_audit_key(name)
            };
            keyring_mock::inject_error(&coordinate.service, &coordinate.account, refusal).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let out = init_at(&args(name), dir.path(), false, queue(&[])).await;
            assert_store_refusal_names_the_rerun(&out, code);
            assert_eq!(
                key_coordinates(name).each_ref().map(stored),
                [None, None, None]
            );
        }

        let name = "store-lost";
        let audit = KeyringEntryRef::default_audit_key(name);
        let binding = KeyringEntryRef::default_audit_binding(name);
        let log = stellar_agent_core::profile::schema::default_audit_log_path_for(name);
        let refused = audit.clone();
        // The log exists once the writer is open. From then on the next operation
        // on the key fails: its write, armed by the read of the binding record
        // that precedes it, and each read.
        let hook: std::sync::Arc<dyn Fn() + Send + Sync> = std::sync::Arc::new(move || {
            if log.exists() {
                keyring_mock::inject_error(&refused.service, &refused.account, locked()).unwrap();
            }
        });
        keyring_mock::install_with_read_hooks(
            [&audit, &binding]
                .map(|entry| {
                    keyring_mock::ReadHook::new(&entry.service, &entry.account, hook.clone())
                })
                .to_vec(),
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let out = init_at(&args(name), dir.path(), false, queue(&[])).await;
        assert_store_refusal_names_the_rerun(&out, "auth.keyring_platform_error");
        assert!(out.message().contains(" write "), "{}", out.message());
    }

    /// Asserts that `out` refused under `code` and ends with the rerun hint.
    fn assert_store_refusal_names_the_rerun(out: &Outcome, code: &str) {
        assert_eq!((out.code, out.error_code()), (1, code), "{}", out.envelope);
        assert!(
            out.message().ends_with(&format!(". {MISSING_KEYS_REMEDY}")),
            "{}",
            out.message()
        );
    }

    /// A store that refuses the first or the second key keeps its code and names
    /// the rerun. The same command then finishes, and a key that exists keeps
    /// its bytes.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_rerun_finishes_after_the_store_refused_a_key() {
        let _wallet = TestWallet::new();
        for (refused, name) in [(0, "resumed-audit"), (1, "resumed-nonce")] {
            let coordinates = key_coordinates(name);
            let failing = keyring_mock::install_with_write_failure_switch(
                &coordinates[refused].service,
                &coordinates[refused].account,
            )
            .unwrap();
            failing.store(true, std::sync::atomic::Ordering::SeqCst);
            let dir = tempfile::tempdir().unwrap();
            let out = init_at(&args(name), dir.path(), false, queue(&[])).await;
            assert_store_refusal_names_the_rerun(&out, "auth.keyring_platform_error");
            assert!(profile_path(dir.path(), name).exists());
            let after_refusal = coordinates.each_ref().map(stored);
            for (index, key) in after_refusal.iter().enumerate() {
                assert_eq!(key.is_some(), index < refused, "{name} {index}");
            }

            failing.store(false, std::sync::atomic::Ordering::SeqCst);
            let out = init_at(&args(name), dir.path(), false, queue(&[])).await;
            assert_eq!(out.code, 0, "{}", out.envelope);
            let finished = coordinates.each_ref().map(stored);
            assert!(finished.iter().all(Option::is_some));
            assert_eq!(finished[..refused], after_refusal[..refused]);
        }
    }

    /// A profile file that appears between the check and the write is kept when
    /// it equals the one this run writes, and refused when it differs.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_profile_that_appears_meanwhile_gets_the_same_comparison() {
        let _wallet = TestWallet::new();
        for (name, equal) in [("race-equal", true), ("race-other", false)] {
            let dir = tempfile::tempdir().unwrap();
            let profiles = dir.path().join("profiles");
            let mut appearing = prepare_profile(&args(name), name, &profiles).unwrap();
            if !equal {
                appearing.rpc_url = "https://other.example.com".to_owned();
            }
            let seams = Seams {
                read_hidden: Box::new(|_, _| {
                    loader::save_new_to_dir(name, &appearing, &profiles).unwrap();
                    Ok(None)
                }),
                ..Seams::default()
            };
            let out = init_at_terminal(&args(name), dir.path(), seams).await;
            assert_eq!(out.code, i32::from(!equal), "{}", out.envelope);
            if !equal {
                assert_eq!(out.error_code(), "validation.profile_already_exists");
            }
            assert_eq!(
                load_from_dir(name, &profiles, None).unwrap().rpc_url,
                appearing.rpc_url
            );
        }
    }

    /// The next steps and the remedy of a failed enrollment write the profile
    /// name as one shell argument.
    #[tokio::test]
    #[serial_test::serial]
    async fn printed_commands_quote_the_profile_name() {
        use stellar_agent_test_support::command_text::{
            NAME_TO_QUOTE, assert_commands_quote_the_name,
        };
        let steps = next_steps(NAME_TO_QUOTE, PolicyEngineKind::V1, true, false);
        assert_commands_quote_the_name(&steps.join("\n"));
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = mainnet(NAME_TO_QUOTE);
        a.unlisted_budget = Some(YesNo::No);
        let seams = Seams {
            read_hidden: typed(&signer(4).0),
            pin_signer: Some(Box::new(|| {
                ProfileSaveError::Io(io::Error::other("disk full"))
            })),
            ..Seams::default()
        };
        let out = init_at_terminal(&a, dir.path(), seams).await;
        assert_commands_quote_the_name(out.message());
    }

    /// On a protected profile the signer prompt follows the preset questions
    /// and precedes the preview. A failed enrollment carries that preview and
    /// names the command that is left.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_failed_enrollment_carries_the_preview_and_its_remedy() {
        let _wallet = TestWallet::new();
        let dir = tempfile::tempdir().unwrap();
        let mut a = mainnet("late-refusal");
        a.unlisted_budget = Some(YesNo::No);
        let seams = Seams {
            read_hidden: typed(&signer(4).0),
            pin_signer: Some(Box::new(|| {
                ProfileSaveError::Io(io::ErrorKind::StorageFull.into())
            })),
            ..Seams::default()
        };
        let out = init_at_terminal(&a, dir.path(), seams).await;
        assert_eq!((out.code, out.error_code()), (1, "io.profile_save"));
        assert!(
            out.message()
                .contains("no storage space. The profile and its keys are ready.")
                && out.message().ends_with(
                    " Enroll the signer with `stellar-agent profile enroll-signer --profile \
                     late-refusal --secret-env SIGNER_SEED`."
                ),
            "{}",
            out.message()
        );
        let position = |text: &str| out.stderr.find(text).unwrap();
        assert!(position("Limit total spending") < position(SIGNER_PROMPT));
        assert!(position(SIGNER_PROMPT) < position("before_write"));
        assert_eq!(
            out.envelope["error"]["details"]["preview"]["phase"],
            "before_write"
        );
        for coordinate in key_coordinates("late-refusal") {
            assert!(stored(&coordinate).is_some(), "{coordinate:?}");
        }
    }

    /// `init` never replaces the key of an enrolled signer.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_enrolled_signer_is_never_replaced() {
        let _wallet = TestWallet::new();
        let (secret, address) = signer(5);
        let coordinate = KeyringEntryRef::new(
            KeyringEntryRef::default_signer("second wallet").service,
            address.clone(),
        );
        write_keyring_string(&coordinate, "the enrolled seed").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let seams = Seams {
            read_hidden: typed(&secret),
            ..Seams::default()
        };
        let out = init_at_terminal(&args("second wallet"), dir.path(), seams).await;
        assert_eq!(
            (out.code, out.error_code()),
            (1, "enroll_signer.entry_exists")
        );
        assert_eq!(
            out.message(),
            format!(
                "an entry is already enrolled at keyring service 'stellar-agent-signer-second \
                 wallet' account '{address}'. To replace the stored key, run `stellar-agent \
                 profile enroll-signer --profile 'second wallet' --secret-env SIGNER_SEED --force`."
            )
        );
        assert_eq!(stored(&coordinate).as_deref(), Some("the enrolled seed"));
    }

    /// A signer reference that changed after the write refuses the enrollment,
    /// so no seed goes to a coordinate this run did not build.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_changed_signer_reference_refuses_the_enrollment() {
        let _wallet = TestWallet::new();
        let (secret, address) = signer(6);
        let dir = tempfile::tempdir().unwrap();
        let profiles = dir.path().join("profiles");
        let seams = Seams {
            read_hidden: typed(&secret),
            // Runs between the profile write and the enrollment.
            init_keyring: Box::new(|| {
                loader::pin_signer_account_on_disk("moved", &profiles, &address).unwrap();
                Ok(())
            }),
            ..Seams::default()
        };
        let out = init_at_terminal(&args("moved"), dir.path(), seams).await;
        assert_eq!(
            (out.code, out.error_code()),
            (1, "internal.unexpected_state")
        );
        assert!(
            out.message()
                .contains("The profile file changed before the signer was enrolled."),
            "{}",
            out.message()
        );
        let service = KeyringEntryRef::default_signer("moved").service;
        assert_eq!(stored(&KeyringEntryRef::new(service, address)), None);
    }
}
