//! `stellar-agent accounts` subcommand group.
//!
//! Parent module for all account-management subcommands. Currently contains:
//!
//! - [`create`]: create a new Stellar account on-chain via sponsored
//!   `CreateAccount` op or via Friendbot (standard testnet only).
//! - [`deploy_c`]: deploy a new OpenZeppelin smart-account (C-account)
//!   contract instance via Soroban `CreateContractV2`.
//!
//! # Dispatch
//!
//! [`AccountsArgs`] is a `clap` [`Args`] struct with a nested [`AccountsSubcommand`]
//! enum. The top-level [`crate::async_main`] function routes `Commands::Accounts(args)`
//! to [`run`], which delegates to the appropriate subcommand handler.

pub mod create;
mod deploy_c;

use clap::{Args, Subcommand};

/// Arguments for the `accounts` subcommand group.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct AccountsArgs {
    /// The accounts subcommand to run.
    #[command(subcommand)]
    subcommand: AccountsSubcommand,
}

/// Subcommands of `stellar-agent accounts`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
enum AccountsSubcommand {
    /// Create a Stellar account and give it its first XLM.
    ///
    /// Choose who pays. With `--sponsor`, an account of yours pays `--starting-balance` and
    /// signs; on standard testnet this needs `--secret-env` or `--sign-with-ledger`. With
    /// `--fund-with-friendbot`, testnet gives free XLM, and the options for signer, fee and
    /// waiting have no effect. Name the new account by its G address, or let the wallet make a
    /// key with `--generate`.
    ///
    /// A protected profile needs `--business-id`, signs with the enrolled signer unless you
    /// choose the Ledger, and refuses `--fund-with-friendbot` and `--generate`.
    Create(Box<create::CreateArgs>),

    /// Deploy a new smart account, an account with rules and several signers.
    ///
    /// Works on standard testnet only. The deployer pays the fees and must hold XLM already.
    /// Choose one first signer: `--initial-signer`, `--signer-webauthn`, `--signer-ed25519` or
    /// `--signer-external`. The last three also need `--accept-no-delegated-fallback` and a
    /// deployed verifier contract.
    ///
    /// With the same deployer and the same salt, the address of the new account is always the
    /// same. `--dry-run` shows it without sending anything. The deployment enters the audit log
    /// only when `--profile` names the profile.
    DeployC(Box<deploy_c::DeployCArgs>),
}

/// Runs the `accounts` subcommand group.
///
/// Dispatches to the appropriate subcommand handler.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Panics
///
/// Never panics.
pub(crate) async fn run(args: &AccountsArgs) -> i32 {
    match &args.subcommand {
        AccountsSubcommand::Create(create_args) => create::run(create_args).await,
        AccountsSubcommand::DeployC(args) => deploy_c::run(args).await,
    }
}

impl AccountsArgs {
    /// The profile name this invocation operates on, as the selected subcommand
    /// resolves it.
    ///
    /// `None` means the subcommand supplied no name, so
    /// [`resolve_profile_name`](crate::common::resolve_profile_name) falls through
    /// to `STELLAR_AGENT_PROFILE` and then `"default"`, the same fall-through the
    /// subcommand itself performs. The startup advisory consumes this so it scans
    /// the audit log of the profile the command uses.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            AccountsSubcommand::Create(a) => a.profile.as_deref(),
            AccountsSubcommand::DeployC(a) => a.profile.as_deref(),
        }
    }
}
