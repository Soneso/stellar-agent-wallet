//! `stellar-agent accounts`: generates keys, creates accounts, and deploys smart accounts.

pub mod create;
mod deploy_c;

use clap::{Args, Subcommand};

#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct AccountsArgs {
    #[command(subcommand)]
    subcommand: AccountsSubcommand,
}

#[derive(Debug, Subcommand)]
#[non_exhaustive]
enum AccountsSubcommand {
    /// Make a key offline without opening an account or saving the secret.
    ///
    /// Run this yourself in a private terminal and save the secret immediately.
    /// On success, this command prints plain text instead of JSON.
    GenerateKey,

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
    #[command(after_help = super::smart_account::SMART_ACCOUNT_STATUS)]
    DeployC(Box<deploy_c::DeployCArgs>),
}

/// Returns the exit code: `0` on success, `1` on any error.
pub(crate) async fn run(args: &AccountsArgs) -> i32 {
    match &args.subcommand {
        AccountsSubcommand::GenerateKey => show_new_key(),
        AccountsSubcommand::Create(create_args) => create::run(create_args).await,
        AccountsSubcommand::DeployC(args) => deploy_c::run(args).await,
    }
}

fn show_new_key() -> i32 {
    use crate::common::render::{exit_code_after_output, print_error};
    use std::io::{IsTerminal as _, Write as _};
    use stellar_agent_core::envelope::{Envelope, OutputFormat};
    use zeroize::Zeroizing;

    if !std::io::stdout().is_terminal() {
        print_error(
            &Envelope::err_raw(
                "accounts.generate_key.terminal_required",
                "the secret key is shown only in a terminal; run the command in your own terminal, without a pipe or a file",
            ),
            OutputFormat::DEFAULT,
        );
        return 1;
    }
    let (address, secret) = create::generate_key();
    let parts = [
        "Account address: ",
        address.as_str(),
        "\nSecret key: ",
        secret.as_str(),
        "\n\nSave the secret key in your password manager now. The wallet has not saved it.\n\
         The account does not exist yet: it opens with the first XLM that you send to the address.\n",
    ];
    // Reserve the entire message so growing the buffer cannot leave a copy of the secret.
    let mut text = Zeroizing::new(String::with_capacity(parts.iter().map(|s| s.len()).sum()));
    text.extend(parts);
    let mut out = std::io::stdout().lock();
    exit_code_after_output(out.write_all(text.as_bytes()).and_then(|()| out.flush()), 0)
}

impl AccountsArgs {
    /// Offline key generation must not read the environment profile.
    pub(crate) fn generates_key_offline(&self) -> bool {
        matches!(self.subcommand, AccountsSubcommand::GenerateKey)
    }

    /// The profile name that the selected subcommand was given. `None` leaves the
    /// choice to [`resolve_profile_name`](crate::common::resolve_profile_name).
    ///
    /// The startup advisory uses it to scan the audit log of the same profile.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            AccountsSubcommand::GenerateKey => None,
            AccountsSubcommand::Create(a) => a.profile.as_deref(),
            AccountsSubcommand::DeployC(a) => a.profile.as_deref(),
        }
    }
}
