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
    /// Create a new Stellar account on-chain.
    ///
    /// Supports two mutually-exclusive modes:
    ///
    /// **Sponsored mode** (`--sponsor` + signer + `--starting-balance`): submits
    /// a `CreateAccount` op signed by the sponsor account. With mainnet
    /// protections it runs under the checked authorization and refuses
    /// `--generate`.
    ///
    /// **Friendbot mode** (`--fund-with-friendbot`): funds the account via the
    /// Stellar Friendbot HTTP endpoint. Standard testnet only; refused on
    /// mainnet and protected testnet.
    Create(Box<create::CreateArgs>),

    /// Deploy a new OpenZeppelin smart-account (C-account) contract instance.
    ///
    /// Deploys via Soroban `CreateContractV2` using the vendored OZ
    /// `multisig-account-example` WASM. The deployer pays the deployment fee
    /// and signs the transaction's source-account credentials.
    ///
    /// Two mutually-exclusive deployer modes:
    /// - `--deployer-secret-env <VAR>` — deployer S-strkey from environment variable.
    /// - `--sign-with-ledger` — Ledger hardware wallet.
    ///
    /// Deployment refuses mainnet and protected testnet, including `--dry-run`.
    /// On standard testnet, `--dry-run` derives the C-strkey without network access.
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
