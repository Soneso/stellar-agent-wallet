//! Fee-related CLI subcommands.

mod stats;

use clap::{Args, Subcommand};

/// `stellar-agent fees ...` command group.
#[derive(Debug, Args)]
pub(crate) struct FeesArgs {
    /// Fee subcommand.
    #[command(subcommand)]
    command: FeesSubcommand,
}

/// Fee subcommands.
#[derive(Debug, Subcommand)]
enum FeesSubcommand {
    /// Show recent transaction fees.
    ///
    /// The endpoint is `--rpc-url`, else the one of `--profile`, else the public testnet
    /// endpoint. A protected profile refuses `--rpc-url`. Use the answer to choose `--fee` for a
    /// payment.
    Stats(stats::FeesStatsArgs),
}

/// Dispatches the fee command group.
pub(crate) async fn run(args: &FeesArgs) -> i32 {
    match &args.command {
        FeesSubcommand::Stats(stats_args) => stats::run(stats_args).await,
    }
}

impl FeesArgs {
    /// The profile name this invocation operates on, as the selected subcommand
    /// resolves it.
    ///
    /// `None` means the subcommand supplied no name, so
    /// [`resolve_profile_name`](crate::common::resolve_profile_name) falls through
    /// to `STELLAR_AGENT_PROFILE` and then `"default"`, the same fall-through the
    /// subcommand itself performs. The startup advisory consumes this so it scans
    /// the audit log of the profile the command uses.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.command {
            FeesSubcommand::Stats(a) => a.profile.as_deref(),
        }
    }
}
