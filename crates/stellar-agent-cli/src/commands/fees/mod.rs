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
    /// The endpoint is `--rpc-url`, else the one of the profile that `--profile` or
    /// `STELLAR_AGENT_PROFILE` names, else the public testnet endpoint. A protected profile
    /// refuses `--rpc-url`. Use the answer to choose `--fee` for a payment.
    Stats(stats::FeesStatsArgs),
}

/// Dispatches the fee command group.
pub(crate) async fn run(args: &FeesArgs) -> i32 {
    match &args.command {
        FeesSubcommand::Stats(stats_args) => stats::run(stats_args).await,
    }
}

impl FeesArgs {
    /// The profile name that `--profile` supplies.
    ///
    /// The startup advisory consumes this. `None` means that the option is
    /// absent. [`resolve_profile_name`](crate::common::resolve_profile_name) then
    /// falls through to `STELLAR_AGENT_PROFILE`, as the subcommand does, and
    /// after it to `"default"`. The subcommand does not fall back to `"default"`:
    /// without a name it loads no profile.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.command {
            FeesSubcommand::Stats(a) => a.profile.as_deref(),
        }
    }
}
