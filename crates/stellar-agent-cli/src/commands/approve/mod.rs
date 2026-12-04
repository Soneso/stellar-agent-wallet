//! `stellar-agent approve` subcommand group.
//!
//! Wallet-owned approval spine — CLI half.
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
//! # UX forms
//!
//! ```text
//! stellar-agent approve --id ABCnonce --profile <name>
//! stellar-agent approve --id ABCnonce --profile <name> --yes
//! stellar-agent approve gc
//! stellar-agent approve gc --profile <name>
//! stellar-agent approve gc --profile <name> --include-consumed
//! stellar-agent approve list
//! stellar-agent approve list --profile <name> --output table
//! stellar-agent approve serve
//! stellar-agent approve serve --profile <name> --port 7823
//! ```
//!
//! This is the CLI user-tty half of the wallet-owned approval spine.

mod common;
pub(crate) use common::{approval_store_dir, approval_store_open_error};
mod consent_record;
pub mod credential;
pub mod gc;
pub mod list;
pub mod operator;
pub mod revoke;
pub mod run;
pub mod serve;
pub mod status;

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
pub struct ApproveArgs {
    /// Optional nested subcommand (`gc`, `list`, or `serve`).
    ///
    /// When `None`, the `approve --id <nonce> --profile <name>` run path is taken and
    /// `--id` from the flattened [`run::RunArgs`] is required.
    #[command(subcommand)]
    pub subcommand: Option<ApproveSubcommand>,

    /// Flattened run arguments (`--id`, `--profile`, `--yes`).
    ///
    /// Active when `subcommand` is `None`.
    #[command(flatten)]
    pub run: run::RunArgs,
}

/// Subcommands of `stellar-agent approve`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum ApproveSubcommand {
    /// Revoke an existing durable approval selected by its inbox nonce.
    Revoke(revoke::RevokeArgs),
    /// Garbage-collect expired pending approvals.
    ///
    /// Removes expired entries; consumed tombstones require durable evidence.
    /// With `--include-consumed`, collects proven consumption before expiry.
    /// On success prints a JSON envelope with the count of evicted entries.
    Gc(gc::GcArgs),

    /// Enumerate pending approvals.
    ///
    /// Read-only: opens the store, renders a redacted snapshot, and exits.
    /// Performs no keyring access and no network calls.
    List(list::ListArgs),

    /// Inspect one approval by its public nonce without consuming it.
    Status(status::StatusArgs),

    /// Serve a local web UI for the pending-approval queue.
    ///
    /// Binds a loopback HTTP server so the operator can review and
    /// approve/reject pending approvals in a browser. Runs until Ctrl-C.
    /// Mainnet and protected testnet use passkey consent on paired loopback
    /// listeners in both builds; the page shows the actual chain.
    /// Pass `--remote` to bind the TLS-protected, passkey-authenticated
    /// remote-approval surface instead. A protected profile (mainnet or protected
    /// testnet) requires a signed approval origin for `--remote`.
    Serve(serve::ServeArgs),

    /// Manage operator-approval credentials for the remote-approval surface.
    Operator(operator::OperatorArgs),

    /// Manage the WebAuthn approval credentials of the owner-signed protected
    /// policy.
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
/// # Errors
///
/// Never returns `Err` — errors are captured into the exit code.
///
/// # Panics
///
/// Never panics.
pub async fn dispatch(args: ApproveArgs) -> i32 {
    match args.subcommand {
        Some(ApproveSubcommand::Revoke(args)) => revoke::run(args).await,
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
    /// to `STELLAR_AGENT_PROFILE` and then `"default"` — the same fall-through the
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
