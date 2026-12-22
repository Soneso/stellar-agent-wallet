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
    /// Reconcile one submitted transaction against the chain.
    ///
    /// Asks the endpoint what became of `<HASH>`. For an ordinary testnet
    /// exposure it records a reported success on the receipt, unless the
    /// receipt of an untimed hold already records another outcome. The
    /// remaining reporting-only rules in this paragraph apply to ordinary
    /// testnet; mainnet and protected testnet targets follow the recovery rule
    /// below. A reported success writes no submitted row. A reported failure
    /// preserves the existing receipt status, and so does a missing transaction
    /// while the endpoint retains the submission's ledger. Beyond that
    /// retention, a missing transaction marks a pending or ambiguous receipt
    /// ambiguous. No reported answer releases the spending-window reservation.
    /// The reservation ends with the outcome unknown once its accounting
    /// horizon has passed, which owes one `submission_accounting_expired` audit
    /// event.
    ///
    /// For a managed mainnet or protected testnet attempt, `recovery` reports the typed recovery
    /// result, retry class, earliest retry time and next action. The
    /// default-off `--retry-recovery` flag starts one new bounded evidence run
    /// for a stopped attempt with current protection and verified enablement; it never resubmits.
    ///
    /// Exits 0 when the lookup completes, whatever the chain reported; exits 1
    /// when the record or the endpoint could not be reached.
    Status(status::StatusArgs),

    /// Operator actions on a recorded submission.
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
