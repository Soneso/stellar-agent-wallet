//! `profile` subcommands: the setup, protection, repair and removal of a wallet
//! profile.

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
mod usage;
pub(super) use policy_authoring::{EnrollmentChanges, EnrollmentPolicy};
pub(crate) mod policy_check;
mod reset_mpp_state;
mod reset_window_state;
pub(crate) mod rotate_attestation_key;
pub(crate) mod rotate_audit_key;
mod rotate_counterparty_key;
pub(crate) mod rotate_nonce_key;
mod rotate_policy_state_key;
mod set_limit;
mod show;
pub(crate) mod sign_policy;

use clap::{Args, Subcommand};

use crate::common::help;

/// Exit code of `profile policy-check` and `profile apply-fragment` for refused
/// input. Scripts tell it from `1`, which means that the profile or the input
/// could not be read.
pub(super) const INVALID_INPUT_EXIT_CODE: i32 = 65;

/// Returns the profile name of a command that takes it as `NAME` or
/// `--profile`.
///
/// The clap group of the command must be `required`. An empty name comes back
/// otherwise.
pub(super) fn profile_target<'a>(name: Option<&'a str>, profile: Option<&'a str>) -> &'a str {
    name.or(profile).unwrap_or_default()
}

#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct ProfileArgs {
    /// The profile subcommand to run.
    #[command(subcommand)]
    pub(crate) subcommand: ProfileSubcommand,
}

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
    /// Reads the draft from stdin and changes nothing. It does not check the signature.
    /// Exit code 65 means that the draft is invalid, and 1 that the profile or the input could
    /// not be read. With `--origin`, a valid draft that names an approval address ends with exit code 3.
    PolicyCheck(policy_check::PolicyCheckArgs),
    /// Check spending against limits or edit the rules of a profile.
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
    /// does not work elsewhere. Enroll the owner key and a passkey, confirm the signer,
    /// and set `oracle_provider_url` first. Review the final version 2 rules and type yes
    /// to sign them. First use and `--rotate` require `--secret-env`.
    ///
    /// `--state` ends with exit code 0 when the protections are on and 3 when they are not.
    /// An unreadable state or a failed `--check` ends with 1, although the answer has `ok: true`.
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
    /// `--preset` to `--total-budget` need a protected profile with `v1`.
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
    /// Review the rules shown on stderr and type yes to sign. Without a terminal on stdin and
    /// stderr, pass `--yes` to skip the question. The preview still appears.
    ///
    /// Changed rules count only once they are signed, so run this after every change to the rules
    /// file. The command refuses rules that the wallet could not use and a key that is not the
    /// enrolled owner. Once a protected profile has used the new rules, it no longer accepts an
    /// earlier version. On a protected profile, an action prepared before this signature can
    /// no longer be sent.
    SignPolicy(sign_policy::SignPolicyArgs),
    /// Replace the key that protects prepared transactions.
    ///
    /// On a standard profile, what the agent has prepared but not sent becomes invalid; it must
    /// prepare it again. A protected profile can still send it; `stellar-agent profile halt`
    /// stops that.
    RotateNonceKey(rotate_nonce_key::RotateNonceKeyArgs),
    /// Replace the key that protects given approvals.
    ///
    /// An approval that you gave and that is not used yet can become invalid; the agent must then
    /// ask again, on a protected profile with another business ID. Waiting approvals can still be
    /// answered.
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

#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct PolicyArgs {
    /// The policy subcommand to run.
    #[command(subcommand)]
    subcommand: PolicySubcommand,
}

#[derive(Debug, Subcommand)]
#[non_exhaustive]
enum PolicySubcommand {
    /// Show how much of each rolling limit and total budget is used and left.
    Usage(usage::UsageArgs),
    /// Allow payments to one more address.
    ///
    /// Signed rules are shown with the change, and the terminal asks for the owner key
    /// to sign them again. For a draft, follow the signing step in the answer.
    /// An address that is already allowed changes nothing.
    AddCounterparty(add_counterparty::AddCounterpartyArgs),
    /// Change a payment limit in the asset named by the rules.
    ///
    /// For signed rules, review the summary and enter the owner key in the terminal.
    /// For a draft, follow the signing step in the answer. A new signature resets the total budget.
    /// The command can add total or approval-above. It never removes a limit.
    SetLimit(set_limit::SetLimitArgs),
}

/// Runs the selected subcommand and returns its exit code.
///
/// `0` is success and `1` a refusal or failure. `policy-check` and
/// `apply-fragment` add [`INVALID_INPUT_EXIT_CODE`]. Exit code `3` reports a
/// state, not an error: `policy-check --origin` and
/// `enable-protections --state` use it.
pub(crate) async fn run(args: &ProfileArgs) -> i32 {
    match &args.subcommand {
        ProfileSubcommand::PolicyCheck(a) => policy_check::run(a),
        ProfileSubcommand::Policy(policy) => match &policy.subcommand {
            PolicySubcommand::Usage(a) => usage::run(a),
            PolicySubcommand::AddCounterparty(a) => policy_authoring::run(a).await,
            PolicySubcommand::SetLimit(a) => policy_authoring::run(a).await,
        },
        ProfileSubcommand::ApplyFragment(a) => apply_fragment::run(a),
        ProfileSubcommand::BindSigner(a) => bind_signer::run(a).await,
        ProfileSubcommand::EnableProtections(a) => Box::pin(enable_protections::run(a)).await,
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
    /// Returns the profile name that the invocation gives, for the startup
    /// advisory, which scans the audit log of that profile.
    ///
    /// On `None`, resolve the name through
    /// [`resolve_profile_name`](crate::common::resolve_profile_name), as the
    /// subcommand does. Two subcommands return `None` for another reason:
    /// `list` works on no profile, and `delete` runs without the advisory.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            ProfileSubcommand::PolicyCheck(a) => Some(&a.profile),
            ProfileSubcommand::Policy(policy) => match &policy.subcommand {
                PolicySubcommand::Usage(a) => Some(&a.profile),
                PolicySubcommand::AddCounterparty(a) => Some(&a.profile),
                PolicySubcommand::SetLimit(a) => Some(&a.profile),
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
