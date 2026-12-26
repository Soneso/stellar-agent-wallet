//! Channel-account pool CLI subcommand group.
//!
//! Provides:
//! - `pool init --size N [--profile P]`: build and submit the CAP-33
//!   sponsored-reserve sandwich for N channels.
//! - `pool list [--profile P]`: list channels with their on-chain sequence.
//! - `pool status [--profile P]`: utilisation: free/in-flight/total.
//!
//! JSON output by default. `pool list` and `pool status` also print tables.

mod init;
mod list;
#[cfg(test)]
mod output_tests;
mod status;

use std::io::Write;

use clap::{Args, Subcommand};
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{InternalError, WalletError};
use stellar_agent_pool::PoolError;

use crate::common::render::{
    escape_for_terminal, exit_code_after_output, write_envelope, write_table_error_line,
};

/// `stellar-agent pool ...` command group.
#[derive(Debug, Args)]
pub(crate) struct PoolArgs {
    /// Pool subcommand.
    #[command(subcommand)]
    command: PoolSubcommand,
}

/// Pool subcommands.
#[derive(Debug, Subcommand)]
enum PoolSubcommand {
    /// Initialise the channel-account pool.
    ///
    /// Funds N channel accounts on-chain via a single CAP-33
    /// sponsored-reserve sandwich transaction.
    ///
    /// Channel accounts derive deterministically from the pool master seed
    /// at `m/44'/148'/1'` through `m/44'/148'/N'`.
    ///
    /// Rejects `--size 0` and `--size > 19`: the funder plus N channel
    /// signatures must fit the 20-signature cap on the sandwich envelope
    /// (`ChannelPool::MAX_SIZE`).
    Init(init::PoolInitArgs),

    /// List all channels in the pool with their on-chain sequence numbers.
    ///
    /// Reads the pool configuration from the profile and displays each
    /// channel's BIP-44 index, public key, and the sequence number the
    /// profile's RPC endpoint reports.
    List(list::PoolListArgs),

    /// Display pool utilisation (free / in-flight / total).
    ///
    /// Prints a summary of pool utilisation for the current profile.
    Status(status::PoolStatusArgs),
}

/// Dispatches the pool command group.
///
/// # Exit codes
///
/// - `0` on success.
/// - `1` on any error.
pub(crate) async fn run(args: &PoolArgs) -> i32 {
    match &args.command {
        PoolSubcommand::Init(init_args) => init::run(init_args).await,
        PoolSubcommand::List(list_args) => list::run(list_args).await,
        PoolSubcommand::Status(status_args) => status::run(status_args).await,
    }
}

/// Wraps a pool failure as `internal.unexpected_state` with its text.
fn pool_err_to_wallet_err(error: &PoolError) -> WalletError {
    WalletError::Internal(InternalError::UnexpectedState {
        detail: error.to_string(),
    })
}

/// Writes an error envelope in the selected format and returns exit code 1.
///
/// The table line shows control characters of the message as escapes, unlike
/// [`crate::common::render::print_error`], which removes them.
fn print_error(out: &mut dyn Write, envelope: &Envelope<()>, format: OutputFormat) -> i32 {
    match (format, &envelope.error) {
        (OutputFormat::Table, Some(err)) => exit_code_after_output(
            write_table_error_line(out, &err.code, &escape_for_terminal(&err.message)),
            1,
        ),
        _ => write_envelope(out, envelope, 1),
    }
}

impl PoolArgs {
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
            PoolSubcommand::Init(a) => a.profile.as_deref(),
            PoolSubcommand::List(a) => a.profile.as_deref(),
            PoolSubcommand::Status(a) => a.profile.as_deref(),
        }
    }
}
