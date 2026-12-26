//! `stellar-agent fees`.

mod stats;

use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub(crate) struct FeesArgs {
    #[command(subcommand)]
    command: FeesSubcommand,
}

#[derive(Debug, Subcommand)]
enum FeesSubcommand {
    /// Show recent transaction fees.
    ///
    /// The endpoint is `--rpc-url`, else the one of the profile that `--profile` or
    /// `STELLAR_AGENT_PROFILE` names, else the public testnet endpoint. A protected profile
    /// refuses `--rpc-url`. Use the answer to choose `--fee` for a payment.
    Stats(stats::FeesStatsArgs),
}

pub(crate) async fn run(args: &FeesArgs) -> i32 {
    match &args.command {
        FeesSubcommand::Stats(stats_args) => stats::run(stats_args).await,
    }
}

impl FeesArgs {
    /// The value of `--profile`. When it is absent, `fees stats` and the startup advisory both use
    /// `STELLAR_AGENT_PROFILE`. Without that, `fees stats` uses no profile, but the advisory scans
    /// `"default"`.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.command {
            FeesSubcommand::Stats(a) => a.profile.as_deref(),
        }
    }
}
