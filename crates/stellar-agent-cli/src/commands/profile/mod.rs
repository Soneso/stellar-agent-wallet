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
    /// Permanently remove a named profile after typed terminal confirmation.
    Delete(delete::DeleteArgs),
    /// Validate a policy body from standard input without checking its signature.
    PolicyCheck(policy_check::PolicyCheckArgs),
    /// Author the policy of a profile.
    Policy(PolicyArgs),
    /// Replace allowed profile fields with a validated standard-input fragment.
    ApplyFragment(apply_fragment::ApplyFragmentArgs),
    /// Bind the enrolled signer of a protected profile to its profile and established owner.
    BindSigner(bind_signer::BindSignerArgs),
    /// Bind a named protected profile to this installation and signed policy.
    #[command(visible_alias = "enable-mainnet")]
    EnableProtections(enable_protections::EnableProtectionsArgs),
    /// Create a profile with its wallet keys and, optionally, its signer.
    ///
    /// Writes `<profile_dir>/<name>.toml` with per-profile keyring entry
    /// references, then creates the audit, commit-nonce and attestation keys the
    /// keyring does not hold yet. `--secret-env`, or the hidden prompt at a
    /// terminal, also enrolls the signer. The same command finishes an
    /// interrupted run. Refuses if the named profile already exists with other
    /// content, or if `--network mainnet` is selected without an explicit
    /// `--rpc-url`. Protected testnet uses schema 3; other profiles use schema 2.
    /// For protected V1 profiles it also writes the
    /// policy body of a spending preset and previews its bounds on stderr
    /// first.
    Init(init::InitArgs),
    /// List known profile names.
    ///
    /// Reads the OS-conventional profile directory and prints a JSON envelope
    /// containing an alphabetically sorted array of profile names.
    List(list::ListArgs),
    /// Print a profile's resolved configuration.
    ///
    /// Outputs the profile as JSON to stdout.  Keyring secrets are never
    /// stored in the TOML and therefore never printed here.
    Show(show::ShowArgs),
    /// Migrate a profile's schema to the current version.
    ///
    /// Reads the named profile, applies any pending migrations atomically
    /// (temp-file + rename), and prints the outcome.
    Migrate(migrate::MigrateArgs),
    /// Enroll the MCP signer seed for a profile.
    ///
    /// Reads an `S...` ed25519 secret-key strkey from the environment variable
    /// named by `--secret-env`, derives its public address, and stores it at the
    /// profile's `mcp_signer_default` keyring coordinate so MCP tools and the
    /// keyring-signing CLI verbs can resolve a working signer.  The seed is never
    /// printed; only the derived public address and keyring coordinate are
    /// reported.
    EnrollSigner(enroll_signer::EnrollSignerArgs),
    /// Enroll the policy-file owner PUBLIC key for a profile.
    ///
    /// Derives the owner ed25519 public key from an operator-held `S...` seed
    /// (read from a named environment variable through the mlock-protected
    /// ceremony) and stores the PUBLIC key in the platform keyring entry the V1
    /// policy engine verifies against.  The seed is never stored; the operator
    /// keeps it offline and signs policy files with `sign-policy`.
    EnrollOwnerKey(enroll_owner_key::EnrollOwnerKeyArgs),
    /// Store an RPC provider key in the keyring for one provider role.
    ///
    /// Reads the key from a hidden terminal prompt, or from standard input
    /// with `--stdin`, and stores it at the keyring entry the role's provider
    /// record names. A record without a reference gains the default reference
    /// and the placement; nothing else in the profile file changes. The key is
    /// never printed.
    EnrollRpcCredential(enroll_rpc_credential::EnrollRpcCredentialArgs),
    /// Sign a V1 policy file with the owner key.
    ///
    /// Computes the canonical digest the engine verifies, signs it with the
    /// owner seed (read from a named environment variable), and writes the
    /// `[signature]` table into the policy file.  Refuses when the seed does
    /// not match the enrolled owner key.
    SignPolicy(sign_policy::SignPolicyArgs),
    /// Rotate the HMAC nonce key for a profile.
    ///
    /// Generates 32 bytes from `OsRng` and stores them in the platform
    /// keyring entry for the profile's `mcp_nonce_key_alias`.  All
    /// outstanding nonces minted with the old key are invalidated.
    RotateNonceKey(rotate_nonce_key::RotateNonceKeyArgs),
    /// Rotate the approval-spine attestation HMAC key for a profile.
    ///
    /// Generates 32 bytes from `OsRng` and stores them in the platform
    /// keyring entry for `attestation_key_id`.  All pending approvals
    /// (outstanding `stellar-agent approve` sessions) are immediately
    /// invalidated.
    RotateAttestationKey(rotate_attestation_key::RotateAttestationKeyArgs),
    /// Rotate the hash-chain audit-log chain-root HMAC key for a profile.
    ///
    /// Generates 32 bytes from `OsRng` and stores them in the platform
    /// keyring entry for `audit_log_hash_chain_key_id`. Re-signs every existing
    /// per-file chain-root sidecar with the new key while holding the audit
    /// writer's exclusive lock. New audit log files use the new key too.
    RotateAuditKey(rotate_audit_key::RotateAuditKeyArgs),
    /// Rotate the `stellar.toml` cache-integrity HMAC key for a profile.
    ///
    /// Generates 32 bytes from `OsRng` and stores them in the platform
    /// keyring entry for `counterparty_cache_key_id`.  All cached
    /// `stellar.toml` entries are immediately invalidated and read as absent
    /// until a refresh rewrites them.  `counterparty refresh <domain>`
    /// rewrites the entry for that domain.  `counterparty warm-up` refreshes
    /// only the `HOME_DOMAIN` entries of the policy allowlist.
    RotateCounterpartyKey(rotate_counterparty_key::RotateCounterpartyKeyArgs),
    /// Rotate the persisted policy-window-state HMAC key for a profile.
    ///
    /// Generates 32 bytes from `OsRng` and stores them in the platform
    /// keyring entry for `policy_window_state_key_id`. The accumulated
    /// `per_period_cap` / `rate_limit` window-state store is re-signed under
    /// the new key so its history is preserved (not invalidated) by
    /// rotation.
    RotatePolicyStateKey(rotate_policy_state_key::RotatePolicyStateKeyArgs),
    /// Clear verified policy-window history.
    ///
    /// An absent file with no protected generation establishes an empty store.
    /// A profile with a policy pin or an enrolled owner requires
    /// `--owner-secret-env <VAR>` holding that owner's seed.
    /// Unverifiable state refuses. No verb recovers unverifiable window state;
    /// create a profile under a new name instead. The reset is audited.
    ResetWindowState(reset_window_state::ResetWindowStateArgs),
    /// Recover MPP state with an explicit acknowledgement and an audit row.
    ///
    /// Carries the records of the snapshot that authenticates and closes
    /// charges not yet committed; discards the replay history only when no
    /// snapshot authenticates.
    ResetMppState(reset_mpp_state::ResetMppStateArgs),
    /// Halt every agent action on a profile until `profile resume` lifts it.
    ///
    /// Writes the halt marker beside the profile file. From the next call on,
    /// every MCP tool that is not read-only and every CLI verb that signs or
    /// submits refuses with `profile.halted`, on a running MCP server too; no
    /// restart, key change, or policy change is needed. Operator ceremonies,
    /// approvals, and read-only commands keep working. Writes a
    /// `profile_halted` audit row after the marker.
    Halt(halt::HaltArgs),
    /// Lift a halt set by `profile halt`.
    ///
    /// Reads the halt marker, writes a `profile_resumed` audit row, then
    /// removes the marker. A marker that cannot be read, a row that cannot be
    /// written, or a marker that cannot be removed exits `1` and leaves the
    /// profile halted. A profile that is not halted is left unchanged and the
    /// command exits `0`.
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
    /// Add one payment recipient to the profile's policy.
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
