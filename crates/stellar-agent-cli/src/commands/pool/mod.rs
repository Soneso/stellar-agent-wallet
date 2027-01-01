//! `stellar-agent pool`: manages the channel accounts of a profile.

mod init;
mod list;
#[cfg(test)]
mod output_tests;
mod status;

use std::io::Write;

use clap::{Args, Subcommand};
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{InternalError, ValidationError, WalletError};
use stellar_agent_pool::PoolError;

use crate::common::render::{
    escape_for_terminal, exit_code_after_output, write_envelope, write_table_error_line,
};

#[derive(Debug, Args)]
pub(crate) struct PoolArgs {
    #[command(subcommand)]
    command: PoolSubcommand,
}

#[derive(Debug, Subcommand)]
enum PoolSubcommand {
    /// Create the extra accounts that send transactions in parallel.
    ///
    /// Works on standard testnet only. The enrolled signer pays for the accounts in one
    /// transaction. When the command is interrupted, run it again with `--resume`.
    Init(init::PoolInitArgs),

    /// List the accounts of the pool with their current sequence numbers.
    List(list::PoolListArgs),

    /// Show how many accounts the pool has.
    ///
    /// This reads the profile and, while a pool creation is pending, its receipt. It cannot see
    /// which accounts another process is using, so all of them count as free.
    Status(status::PoolStatusArgs),
}

/// Runs the selected subcommand and returns the exit code.
pub(crate) async fn run(args: &PoolArgs) -> i32 {
    match &args.command {
        PoolSubcommand::Init(init_args) => init::run(init_args).await,
        PoolSubcommand::List(list_args) => list::run(list_args).await,
        PoolSubcommand::Status(status_args) => status::run(status_args).await,
    }
}

fn pool_err_to_wallet_err(error: &PoolError) -> WalletError {
    match error {
        PoolError::SizeOutOfRange | PoolError::NotInitialised | PoolError::AlreadyInitialised => {
            ValidationError::ConfigInvalid {
                component: "pool",
                reason: error.to_string(),
            }
            .into()
        }
        _ => WalletError::Internal(InternalError::UnexpectedState {
            detail: error.to_string(),
        }),
    }
}

/// Writes an error and returns exit code 1. A table shows control characters as escapes, while
/// [`crate::common::render::print_error`] removes them.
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
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.command {
            PoolSubcommand::Init(a) => a.profile.as_deref(),
            PoolSubcommand::List(a) => a.profile.as_deref(),
            PoolSubcommand::Status(a) => a.profile.as_deref(),
        }
    }
}
