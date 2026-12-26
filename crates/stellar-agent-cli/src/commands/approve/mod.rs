//! `stellar-agent approve` subcommand group.
//!
//! Wallet-owned approval spine: CLI half.
//!
//! Provides:
//! - `stellar-agent approve --id <approval-nonce> --profile <name>`: interactive y/n for a
//!   pending approval.  Computes the HMAC attestation and writes back to the
//!   pending-approvals store.
//! - `stellar-agent approve --id <approval-nonce> --profile <name> --yes`: non-interactive
//!   auto-approve for scripting and tests.  Bypasses the tty prompt; use only
//!   in trusted automation flows.
//! - `stellar-agent approve gc`: evict expired pending approvals.
//! - `stellar-agent approve gc --profile <name>`: per-profile gc.
//! - `stellar-agent approve gc --include-consumed`: also evict consumed
//!   approvals before their TTL elapses, with independent consumption evidence.
//! - `stellar-agent approve list`: enumerate pending approvals (read-only).
//! - `stellar-agent approve serve`: local web UI for the pending-approval
//!   queue (loopback HTTP; approve/reject in a browser).
//! - `stellar-agent approve credential enroll --profile <name>`: enroll a
//!   WebAuthn approval credential for the owner-signed protected policy.
//!
//! # Dispatch
//!
//! [`ApproveArgs`] is a `clap` [`Args`] struct with:
//!
//! - A flattened [`run::RunArgs`] for the bare `approve --id <nonce> --profile <name>` form.
//! - An optional nested [`ApproveSubcommand`] for subcommands (`gc`, `list`,
//!   `serve`).
//!
//! When `subcommand` is `None`, the `run` path is taken and `--id` is required.
//! When `subcommand` is `Some(...)`, the matching subcommand path is taken and
//! `--id` is ignored.
//!
//! This is the CLI user-tty half of the wallet-owned approval spine.

mod common;
pub(crate) use common::{approval_store_dir, approval_store_open_error, reopen_shown_entry};
mod consent_record;
pub mod credential;
mod gc;
mod list;
mod operator;
pub mod revoke;
pub mod run;
pub mod serve;
mod status;

use clap::{Args, Subcommand};

/// Arguments for the `approve` subcommand group.
///
/// Accepts either:
/// - A bare `approve --id <nonce> --profile <name>` invocation (interactive or `--yes`
///   non-interactive), or
/// - A nested `gc`, `list`, or `serve` subcommand.
///
/// The flattened [`run::RunArgs`] supplies `--id` and `--yes` for the
/// bare-form path.  `--id` is required in the bare form; it is silently
/// ignored when a subcommand is present.
#[derive(Debug, Args)]
#[non_exhaustive]
#[command(after_help = "Example:\n  stellar-agent approve --id APPROVAL_ID --profile main")]
pub(crate) struct ApproveArgs {
    /// Optional nested subcommand (`gc`, `list`, or `serve`).
    ///
    /// When `None`, the `approve --id <nonce> --profile <name>` run path is taken and
    /// `--id` from the flattened [`run::RunArgs`] is required.
    #[command(subcommand)]
    subcommand: Option<ApproveSubcommand>,

    /// Flattened run arguments (`--id`, `--profile`, `--yes`).
    ///
    /// Active when `subcommand` is `None`.
    #[command(flatten)]
    run: run::RunArgs,
}

/// Subcommands of `stellar-agent approve`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
enum ApproveSubcommand {
    /// Take back an approval, so that nothing more happens under it.
    ///
    /// Only an approval of a protected profile can be taken back. A used approval can be taken
    /// back while its time window is open; after that the command changes nothing. A transaction
    /// that was already sent is not canceled.
    ///
    /// On standard testnet, reject a waiting approval in `approve serve`, or let it expire.
    Revoke(revoke::RevokeArgs),
    /// Delete expired approvals.
    ///
    /// A used approval stays until its use is on record.
    Gc(gc::GcArgs),

    /// List the approvals that wait for you.
    ///
    /// The answer also names those that you approved and that are not used yet, and under
    /// `resolved` the used and rejected ones. Reads only the local list: no key, no network.
    List(list::ListArgs),

    /// Show one approval without using it.
    Status(status::StatusArgs),

    /// Show the waiting approvals in the browser and answer them there.
    ///
    /// Without `--remote`, only this computer can open the page. Run the command as the same
    /// system user as the MCP server. It prints text lines, and JSON only for an error or, with
    /// `--open-by-operator`, at the end. It runs until you press Ctrl-C. A session on this
    /// local page ends after 15 minutes without use, and after 8 hours at the latest. A
    /// protected profile asks for your passkey.
    ///
    /// `--remote` makes the page reachable from other devices, over TLS and with a passkey. A
    /// session there ends after 30 minutes, also when you use it. The profile needs a
    /// `[remote_approval]` section with `enabled = true`, and a protected profile also needs an
    /// approval address in its signed rules. `--port`, `--no-open`, `--notify`, `--bell` and
    /// `--include-expired` have no effect then.
    Serve(serve::ServeArgs),

    /// Manage passkeys for the remote approval page of a standard testnet profile.
    ///
    /// A protected profile uses the passkeys that its signed rules name instead.
    Operator(operator::OperatorArgs),

    /// Create passkeys that approve on a protected profile.
    Credential(credential::CredentialArgs),
}

/// Runs the `approve` subcommand group.
///
/// Dispatches to [`gc::run`], [`list::run`], or [`serve::run`] when the
/// matching subcommand is present, or to [`run::run`] for the bare
/// `approve --id <nonce> --profile <name>` form.
///
/// Returns `0` on success, `1` on any error.
///
/// # Panics
///
/// Never panics.
pub(crate) async fn dispatch(args: ApproveArgs) -> i32 {
    match args.subcommand {
        Some(ApproveSubcommand::Revoke(args)) => revoke::run(&args),
        Some(ApproveSubcommand::Gc(gc_args)) => gc::run(gc_args).await,
        Some(ApproveSubcommand::List(list_args)) => list::run(list_args).await,
        Some(ApproveSubcommand::Status(args)) => status::run(args).await,
        Some(ApproveSubcommand::Serve(serve_args)) => serve::run(serve_args).await,
        Some(ApproveSubcommand::Operator(operator_args)) => operator::dispatch(operator_args).await,
        Some(ApproveSubcommand::Credential(credential_args)) => {
            credential::dispatch(credential_args).await
        }
        None => run::run(args.run).await,
    }
}

impl ApproveArgs {
    /// The profile name this invocation operates on, as the selected subcommand
    /// resolves it.
    ///
    /// `None` means the subcommand supplied no name, so
    /// [`resolve_profile_name`](crate::common::resolve_profile_name) falls through
    /// to `STELLAR_AGENT_PROFILE` and then `"default"`, the same fall-through the
    /// subcommand itself performs. The startup advisory consumes this so it scans
    /// the audit log of the profile the command uses.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            Some(ApproveSubcommand::Revoke(a)) => a.profile.as_deref(),
            Some(ApproveSubcommand::Gc(a)) => a.profile.as_deref(),
            Some(ApproveSubcommand::List(a)) => a.profile.as_deref(),
            Some(ApproveSubcommand::Status(a)) => a.profile.as_deref(),
            Some(ApproveSubcommand::Serve(a)) => a.profile.as_deref(),
            Some(ApproveSubcommand::Operator(a)) => a.profile_flag(),
            Some(ApproveSubcommand::Credential(a)) => a.profile_flag(),
            None => self.run.profile.as_deref(),
        }
    }
}
