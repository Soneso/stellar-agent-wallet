//! `stellar-agent approve`: the operator's side of the approvals that the wallet waits for.
//!
//! Without a subcommand, `approve --id` decides one approval in [`run`].

mod common;
pub(crate) use common::{
    approval_store_dir, approval_store_open_error, approval_store_path, reopen_shown_entry,
};
mod consent_record;
pub mod credential;
mod gc;
mod list;
mod operator;
pub mod revoke;
pub mod run;
pub mod serve;
pub(crate) mod status;

use clap::{Args, Subcommand};

#[derive(Debug, Args)]
#[non_exhaustive]
#[command(after_help = "Example:\n  stellar-agent approve --id APPROVAL_ID --profile main")]
pub(crate) struct ApproveArgs {
    #[command(subcommand)]
    subcommand: Option<ApproveSubcommand>,

    #[command(flatten)]
    run: run::RunArgs,
}

#[derive(Debug, Subcommand)]
#[non_exhaustive]
enum ApproveSubcommand {
    /// Take back an approval, so that nothing more happens under it.
    ///
    /// Only an approval of a protected profile can be taken back. A used approval can be taken
    /// back while its time window is open; after that the command changes nothing. A transaction
    /// that was already sent is not canceled. Revoking a waiting approval frees a waiting place.
    ///
    /// On standard testnet, reject a waiting approval in `approve serve`, or let it expire.
    Revoke(revoke::RevokeArgs),
    /// Delete expired approvals.
    ///
    /// A used approval stays until its use is on record.
    Gc(gc::GcArgs),

    /// List the approvals that wait for you.
    ///
    /// The answer also names those that you approved and that are not used yet. `resolved`
    /// holds the used, rejected, and revoked ones, and on a protected profile those that can no
    /// longer be sent because you signed the rules again or changed the signer. No network call.
    List(list::ListArgs),

    /// Show one approval without using it.
    ///
    /// While nobody has decided, `state` is `pending`, and `verification.valid` is `false`
    /// with the reason `not_attested`. Changed rules give `policy_resigned`, and a changed
    /// signer gives `enrolled_signer_mismatch`.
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

/// Runs the selected subcommand, or [`run::run`] for the bare `approve --id` form.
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
