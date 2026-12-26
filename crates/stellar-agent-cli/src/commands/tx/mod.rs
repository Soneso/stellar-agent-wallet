//! `stellar-agent tx` subcommand group: reconciling and clearing recorded
//! submissions.
//!
//! Every value-moving verb records its submission before the transaction is
//! sent, so a submission whose outcome never came back leaves a receipt
//! behind. It also leaves a spending-window reservation when the policy
//! produced window entries for the submission. This group is how those are
//! resolved:
//!
//! - [`status`] asks the chain what became of one transaction and reconciles
//!   the submission; a negative answer keeps its receipt and exposure. This is the way out of `submission.tx_timeout`.
//! - [`receipt`]: close a submission record after reconciling it against the chain.

pub(crate) mod receipt;
pub(crate) mod status;

use clap::{Args, Subcommand};

/// Arguments for the `tx` subcommand group.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct TxArgs {
    /// The tx subcommand to run.
    #[command(subcommand)]
    subcommand: TxSubcommand,
}

/// Subcommands of `stellar-agent tx`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
enum TxSubcommand {
    /// Show what became of a transaction.
    ///
    /// Use it when a payment ended with an unknown outcome. Give the transaction hash, the
    /// `--business-id` of the payment, or both. The wallet looks up a transaction hash on the
    /// chain. For a business ID without a known transaction hash it shows the state that it
    /// stored. The wallet can update its own record with what it finds; it never sends the
    /// transaction again.
    ///
    /// Exit code 0 means that the lookup worked, also when the transaction failed or was not
    /// found: read the result for the outcome.
    Status(status::StatusArgs),

    /// Close the record of a sent transaction.
    Receipt(receipt::ReceiptArgs),
}

/// Runs the `tx` subcommand group.
///
/// Returns an exit code: `0` on success, `1` on any error.
pub(crate) async fn run(args: &TxArgs) -> i32 {
    match &args.subcommand {
        TxSubcommand::Status(a) => status::run(a).await,
        TxSubcommand::Receipt(a) => receipt::run(a).await,
    }
}

impl TxArgs {
    /// The profile name this invocation operates on, as the selected
    /// subcommand resolves it.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            TxSubcommand::Status(a) => a.profile.as_deref(),
            TxSubcommand::Receipt(a) => a.profile_flag(),
        }
    }
}
