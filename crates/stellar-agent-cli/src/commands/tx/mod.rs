//! `stellar-agent tx`: finds out what became of a recorded submission, and closes its record.
//!
//! A value-moving verb records its submission before it sends. When the outcome never comes back, a
//! receipt stays, and a spending-window reservation stays when the policy counted the payment.
//! [`status`] reconciles both with the chain and is the way out of `submission.tx_timeout`.
//! [`receipt`] closes a record that `status` cannot.

pub(crate) mod receipt;
pub(crate) mod status;

use clap::{Args, Subcommand};

#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct TxArgs {
    /// The tx subcommand to run.
    #[command(subcommand)]
    subcommand: TxSubcommand,
}

#[derive(Debug, Subcommand)]
#[non_exhaustive]
enum TxSubcommand {
    /// Show what became of a transaction.
    ///
    /// Use it when a payment ended with an unknown outcome. Give the transaction hash, the
    /// `--business-id` of the payment, or both. The wallet looks up a transaction hash on the
    /// chain. For a business ID without a known transaction hash, or with an open attempt that
    /// has none yet, it shows the state that it stored. The wallet can update its own record with
    /// what it finds; it never sends the transaction again.
    ///
    /// `operation.approval.state` stays `pending` after the owner approved.
    /// `stellar-agent approve status` says whether they did. If the state is `rejected` or
    /// `revoked`, the owner said no. Stop and ask what they want instead.
    /// Another request needs another `--business-id`. When
    /// `operation.approval.state` is `invalidated`, nothing was sent, and the action needs
    /// another `--business-id` to be prepared again.
    ///
    /// Exit code 0 means that the lookup worked, also when the transaction failed or was not
    /// found: read the result for the outcome.
    Status(status::StatusArgs),

    /// Close the record of a sent transaction.
    Receipt(receipt::ReceiptArgs),
}

pub(crate) async fn run(args: &TxArgs) -> i32 {
    match &args.subcommand {
        TxSubcommand::Status(a) => status::run(a).await,
        TxSubcommand::Receipt(a) => receipt::run(a).await,
    }
}

impl TxArgs {
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            TxSubcommand::Status(a) => a.profile.as_deref(),
            TxSubcommand::Receipt(a) => a.profile_flag(),
        }
    }
}
