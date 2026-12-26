//! `stellar-agent profile` subcommand group.
//!
//! Parent module for all profile-management subcommands.  Provides:
//!
//! - [`init`]: create a profile file, the audit, commit-nonce and attestation
//!   keys, and, with a secret key at hand, enroll the signer.
//! - [`list`]: list known profile names from the OS-conventional profile directory.
//! - [`show`]: print a profile's resolved configuration (excluding keyring
//!   secrets, which are never stored in the TOML).
//! - [`migrate`]: invoke the schema migration for a named profile.
//! - [`enroll_signer`]: import an operator-held ed25519 seed into the
//!   profile's MCP signer keyring entry.
//! - [`enroll_owner_key`]: enroll the policy-file owner ed25519 PUBLIC key.
//! - [`enroll_rpc_credential`]: store an RPC provider key in the keyring and
//!   name it in the role's provider record.
//! - [`sign_policy`]: sign a V1 policy file with the owner key.
//! - [`add_counterparty`]: add one payment recipient to a profile's policy.
//! - [`rotate_nonce_key`]: rotate the HMAC nonce key for a profile.
//! - [`rotate_attestation_key`]: rotate the approval-spine attestation HMAC
//!   key.
//! - [`rotate_audit_key`]: rotate the hash-chain audit-log root-signature
//!   HMAC key.
//! - [`rotate_counterparty_key`]: rotate the `stellar.toml` cache-integrity
//!   HMAC key.
//! - [`halt`]: `halt` and `resume`, the per-profile emergency stop.
//!
//! # Dispatch
//!
//! [`ProfileArgs`] is a `clap` [`Args`] struct with a nested [`ProfileSubcommand`]
//! enum.  The top-level [`crate::main`] function routes `Commands::Profile(args)`
//! to [`run`], which delegates to the appropriate subcommand handler.

mod add_counterparty;
mod apply_fragment;
pub(super) mod audit_emit;
pub(crate) mod bind_signer;
mod delete;
pub(crate) mod enable_protections;
pub(crate) mod enroll_owner_key;
mod enroll_rpc_credential;
pub(crate) mod enroll_signer;
mod halt;
mod init;
pub(super) mod key_ops;
mod list;
mod migrate;
mod owner_seed;
mod policy_authoring;
pub(crate) mod policy_check;
mod reset_mpp_state;
mod reset_window_state;
pub(crate) mod rotate_attestation_key;
pub(crate) mod rotate_audit_key;
mod rotate_counterparty_key;
pub(crate) mod rotate_nonce_key;
mod rotate_policy_state_key;
mod show;
pub(crate) mod sign_policy;

use clap::{Args, Subcommand};

use crate::common::help;

/// Exit code for refused invalid input in `profile policy-check` and
/// `profile apply-fragment` (documented in
/// `docs/cli-reference/profile-and-governance.md`).
pub(super) const INVALID_INPUT_EXIT_CODE: i32 = 65;

/// Provisioning classic per-operation fee cap stored for mainnet and protected
/// testnet V1, derived from
/// [`stellar_agent_core::policy::v1::presets::PRESET_FEE_PER_OPERATION_STROOPS`].
///
/// A mainnet classic stage refuses to sign or send without a cap, so a
/// freshly initialized protected V1 profile carries one; the operator raises or
/// lowers it in the profile file.
pub(super) const PROVISIONING_CLASSIC_FEE_CAP_STROOPS: u32 = {
    const CAP: i128 = stellar_agent_core::policy::v1::presets::PRESET_FEE_PER_OPERATION_STROOPS;
    const _: () = assert!(CAP >= 0 && CAP <= u32::MAX as i128);
    CAP as u32
};

/// Returns the selected profile name from a required mutually-exclusive
/// positional `NAME` / `--profile <NAME>` clap arg group.
pub(super) fn profile_target<'a>(name: Option<&'a str>, profile: Option<&'a str>) -> &'a str {
    name.or(profile).unwrap_or_default()
}

/// Arguments for the `profile` subcommand group.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct ProfileArgs {
    /// The profile subcommand to run.
    #[command(subcommand)]
    pub(crate) subcommand: ProfileSubcommand,
}

/// Subcommands of `stellar-agent profile`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub(crate) enum ProfileSubcommand {
    /// Delete a profile with its keys, rules and records.
    ///
    /// The wallet lists what goes and what stays, then asks you to type the name in the
    /// terminal. This cannot be undone: without a copy of the secret key, you can no longer use
    /// the signer's account. After an interruption, run the command again.
    Delete(delete::DeleteArgs),
    /// Check a draft of the rules before you sign it.
    ///
    /// Reads the draft from stdin and changes nothing. Exit code 65 means that the draft is
    /// invalid, and 1 that the profile or the input could not be read. With `--origin`, a valid
    /// draft that names an approval address ends with exit code 3.
    PolicyCheck(policy_check::PolicyCheckArgs),
    /// Change single entries in the rules of a profile.
    Policy(PolicyArgs),
    /// Change settings of a profile from a TOML snippet on stdin.
    ///
    /// Only certain settings can be changed this way, and an invalid snippet changes nothing.
    /// Exit code 65 means that the snippet was refused, and 1 that the profile could not be read
    /// or written. Notes about the change appear on stderr.
    ApplyFragment(apply_fragment::ApplyFragmentArgs),
    /// Let the owner confirm the enrolled signer of a protected profile.
    ///
    /// The owner signs a statement that this signer works for this profile. Enroll the owner key
    /// and the signer first. A protected profile cannot send without it.
    BindSigner(bind_signer::BindSignerArgs),
    /// Switch on the protections of a protected profile.
    ///
    /// Ties the rules to this installation and to the endpoints of the profile, so that a copy
    /// does not work elsewhere. Needed first: the owner key, the confirmed signer, signed rules
    /// and the endpoint `oracle_provider_url` in the profile. The rules change, so sign them
    /// again with `profile sign-policy`.
    ///
    /// `--state` ends with exit code 0 when the protections are on and 3 when they are not.
    /// `--check` ends with exit code 1 when a check fails, although the answer has `ok: true`.
    #[command(visible_alias = "enable-mainnet")]
    EnableProtections(enable_protections::EnableProtectionsArgs),
    /// Create a profile with its wallet keys and, optionally, its signer.
    ///
    /// A protected profile with the engine `v1` gets unsigned spending rules, shown on stderr
    /// first. The output lists the next steps in order.
    ///
    /// When input and error output are a terminal, the wallet asks for the signer's secret key,
    /// not shown, and for options marked needed; Enter skips the key. Otherwise, use `--secret-env`
    /// and those options.
    ///
    /// After an interruption, run the same command with the same answers. It creates what is
    /// missing and replaces no key; a message can name another command to run first.
    ///
    /// A protected profile that sends needs a name other than `default`. The options from
    /// `--preset` to `--output` need a protected profile with `v1`.
    Init(init::InitArgs),
    /// List the names of all profiles.
    List(list::ListArgs),
    /// Show the settings of a profile and whether it is halted.
    ///
    /// Keys are never shown, and endpoints appear without their path.
    Show(show::ShowArgs),
    /// Update a profile file to the current format.
    ///
    /// A file that is already current stays as it is.
    Migrate(migrate::MigrateArgs),
    /// Store the key that signs payments for the agent.
    ///
    /// The secret key goes from an environment variable into the system keyring, and the profile
    /// remembers its address. The first key fixes that address: another key is refused until you
    /// change the address in the profile file. On a protected profile, run `profile
    /// bind-signer` afterwards; the owner must be registered (`profile enroll-owner-key`).
    EnrollSigner(enroll_signer::EnrollSignerArgs),
    /// Register the owner, whose signature makes the rules valid.
    ///
    /// Only the public key is stored. Keep the secret key away from the agent: whoever has it
    /// can change the rules. To replace the owner of a profile with signed rules, first sign
    /// them with `profile sign-policy --previous-owner-secret-env`, then run this with
    /// `--force`.
    EnrollOwnerKey(enroll_owner_key::EnrollOwnerKeyArgs),
    /// Store the access key of an RPC provider.
    ///
    /// The profile must already have the endpoint and its `[providers]` section. You type the
    /// key at a hidden prompt or pass it with `--stdin`. It goes into the system keyring, and
    /// the profile remembers only where requests carry it.
    EnrollRpcCredential(enroll_rpc_credential::EnrollRpcCredentialArgs),
    /// Sign the rules of a profile with the owner key.
    ///
    /// Changed rules count only once they are signed, so run this after every change to the rules
    /// file. The command refuses rules that the wallet could not use and a key that is not the
    /// enrolled owner. Once a protected profile has used the new rules, it no longer accepts an
    /// earlier version.
    SignPolicy(sign_policy::SignPolicyArgs),
    /// Replace the key that protects prepared transactions.
    ///
    /// What the agent has prepared but not sent becomes invalid; it must prepare it again.
    RotateNonceKey(rotate_nonce_key::RotateNonceKeyArgs),
    /// Replace the key that protects given approvals.
    ///
    /// An approval that you gave and that is not used yet can become invalid; the agent must then
    /// ask again. Waiting approvals can still be answered.
    RotateAttestationKey(rotate_attestation_key::RotateAttestationKeyArgs),
    /// Replace the key that signs the audit log.
    ///
    /// The existing log is signed again with the new key and stays valid. Stop the MCP server of
    /// the profile first. After an interruption, run the command again.
    RotateAuditKey(rotate_audit_key::RotateAuditKeyArgs),
    #[command(about = help::ROTATE_COUNTERPARTY_KEY, long_about = help::ROTATE_COUNTERPARTY_KEY_LONG)]
    RotateCounterpartyKey(rotate_counterparty_key::RotateCounterpartyKeyArgs),
    /// Replace the key that protects the spending history.
    ///
    /// The history stays, and the limits of the rules count on. A history that was changed from
    /// outside is refused and cannot be repaired: create a new profile then.
    RotatePolicyStateKey(rotate_policy_state_key::RotatePolicyStateKeyArgs),
    /// Clear the spending history, so that the limits start again.
    ///
    /// Stop the MCP server first. A profile with an owner needs `--owner-secret-env`. The
    /// command refuses while a payment or an approval is open. Limits on a total amount keep
    /// their count. A history that was changed from outside cannot be reset: create a new
    /// profile then.
    ResetWindowState(reset_window_state::ResetWindowStateArgs),
    /// Repair the stored `mpp` authorizations.
    ///
    /// Use it when the wallet reports that it cannot read them. Readable records stay, and
    /// authorizations that were not finished are closed. When the file is older than the last known
    /// state, the newer records are lost, and the answer warns you. When nothing is readable, all records
    /// are lost, and the wallet no longer knows which payments were settled.
    ResetMppState(reset_mpp_state::ResetMppStateArgs),
    /// Stop the agent from signing and sending on a profile at once.
    ///
    /// From the next action on, no transaction is signed or sent for this profile, not even by a
    /// running MCP server. Reading, approving and changing the rules still work. `profile resume`
    /// ends the stop.
    Halt(halt::HaltArgs),
    /// Let a halted profile act again.
    ///
    /// When the command refuses, the profile stays halted. A profile that is not halted stays as
    /// it is.
    Resume(halt::ResumeArgs),
}

/// Arguments for the `profile policy` subcommand group.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct PolicyArgs {
    /// The policy subcommand to run.
    #[command(subcommand)]
    subcommand: PolicySubcommand,
}

/// Subcommands of `stellar-agent profile policy`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
enum PolicySubcommand {
    /// Allow payments to one more address.
    ///
    /// Signed rules are shown with the change, and the terminal asks for the owner's secret key
    /// to sign them again. Unsigned rules are only edited: sign them with `profile sign-policy`.
    /// An address that is already allowed changes nothing.
    AddCounterparty(add_counterparty::AddCounterpartyArgs),
}

/// Runs the `profile` subcommand group.
///
/// Dispatches to the appropriate subcommand handler.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Panics
///
/// Never panics.
pub(crate) async fn run(args: &ProfileArgs) -> i32 {
    match &args.subcommand {
        ProfileSubcommand::PolicyCheck(a) => policy_check::run(a),
        ProfileSubcommand::Policy(policy) => match &policy.subcommand {
            PolicySubcommand::AddCounterparty(a) => add_counterparty::run(a).await,
        },
        ProfileSubcommand::ApplyFragment(a) => apply_fragment::run(a),
        ProfileSubcommand::BindSigner(a) => bind_signer::run(a).await,
        ProfileSubcommand::EnableProtections(a) => enable_protections::run(a),
        ProfileSubcommand::Init(a) => init::run(a).await,
        ProfileSubcommand::Delete(a) => delete::run(&a.name, a.protected).await,
        ProfileSubcommand::List(a) => list::run(a),
        ProfileSubcommand::Show(a) => show::run(a),
        ProfileSubcommand::Migrate(a) => migrate::run(a),
        ProfileSubcommand::EnrollSigner(a) => enroll_signer::run(a).await,
        ProfileSubcommand::EnrollOwnerKey(a) => enroll_owner_key::run(a).await,
        ProfileSubcommand::EnrollRpcCredential(a) => enroll_rpc_credential::run(a),
        ProfileSubcommand::SignPolicy(a) => sign_policy::run(a).await,
        ProfileSubcommand::RotateNonceKey(a) => rotate_nonce_key::run(a),
        ProfileSubcommand::RotateAttestationKey(a) => rotate_attestation_key::run(a),
        ProfileSubcommand::RotateAuditKey(a) => rotate_audit_key::run(a),
        ProfileSubcommand::RotateCounterpartyKey(a) => rotate_counterparty_key::run(a),
        ProfileSubcommand::RotatePolicyStateKey(a) => rotate_policy_state_key::run(a),
        ProfileSubcommand::ResetWindowState(a) => reset_window_state::run(a).await,
        ProfileSubcommand::ResetMppState(a) => reset_mpp_state::run(a),
        ProfileSubcommand::Halt(a) => halt::run_halt(a),
        ProfileSubcommand::Resume(a) => halt::run_resume(a),
    }
}

impl ProfileArgs {
    /// The profile name this invocation operates on, as the selected subcommand
    /// resolves it.
    ///
    /// `None` means the subcommand supplied no name, so
    /// [`resolve_profile_name`](crate::common::resolve_profile_name) falls through
    /// to `STELLAR_AGENT_PROFILE` and then `"default"`, the same fall-through the
    /// subcommand itself performs. The startup advisory consumes this so it scans
    /// the audit log of the profile the command uses.
    ///
    /// The positional-or-flag subcommands (`show`, `migrate`, the `rotate-*`
    /// family, `reset-window-state`) always have a name: their clap group is
    /// `required`, so their accessor is returned directly.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            ProfileSubcommand::PolicyCheck(a) => Some(&a.profile),
            ProfileSubcommand::Policy(policy) => match &policy.subcommand {
                PolicySubcommand::AddCounterparty(a) => Some(&a.profile),
            },
            ProfileSubcommand::ApplyFragment(a) => Some(&a.profile),
            ProfileSubcommand::BindSigner(a) => Some(&a.profile),
            ProfileSubcommand::EnableProtections(a) => a.profile.as_deref(),
            ProfileSubcommand::Init(a) => a.profile.as_deref(),
            ProfileSubcommand::EnrollSigner(a) => a.profile.as_deref(),
            ProfileSubcommand::EnrollOwnerKey(a) => a.profile.as_deref(),
            ProfileSubcommand::EnrollRpcCredential(a) => a.profile.as_deref(),
            ProfileSubcommand::SignPolicy(a) => a.profile.as_deref(),
            ProfileSubcommand::List(_) | ProfileSubcommand::Delete(_) => None,
            ProfileSubcommand::Show(a) => Some(a.profile_name()),
            ProfileSubcommand::Migrate(a) => Some(a.profile_name()),
            ProfileSubcommand::RotateNonceKey(a) => Some(a.profile_name()),
            ProfileSubcommand::RotateAttestationKey(a) => Some(a.profile_name()),
            ProfileSubcommand::RotateAuditKey(a) => Some(a.profile_name()),
            ProfileSubcommand::RotateCounterpartyKey(a) => Some(a.profile_name()),
            ProfileSubcommand::RotatePolicyStateKey(a) => Some(a.profile_name()),
            ProfileSubcommand::ResetWindowState(a) => Some(a.profile_name()),
            ProfileSubcommand::ResetMppState(a) => Some(a.profile_name()),
            ProfileSubcommand::Halt(a) => Some(a.profile_name()),
            ProfileSubcommand::Resume(a) => Some(a.profile_name()),
        }
    }
}
