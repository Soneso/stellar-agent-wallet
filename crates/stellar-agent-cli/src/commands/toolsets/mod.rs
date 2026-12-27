//! `stellar-agent toolsets`: packs, installs, lists, checks, and removes toolsets.

mod install;
mod list;
mod pack;
mod run;
mod uninstall;

use clap::{Args, Subcommand};
use stellar_agent_core::error::WalletError;
use stellar_agent_toolsets_runtime::PinKey;

/// Reads the pin key that authenticates the install records. It never creates one, and `None` means
/// that the keyring has none.
fn read_pin_key() -> Result<Option<PinKey>, WalletError> {
    stellar_agent_network::keyring::init_platform_keyring_store()?;
    Ok(stellar_agent_network::keyring::read_toolset_pin_key()?.map(PinKey::from_bytes))
}

#[derive(Debug, Args)]
pub(crate) struct ToolsetsArgs {
    #[command(subcommand)]
    command: ToolsetsSubcommand,
}

#[derive(Debug, Subcommand)]
enum ToolsetsSubcommand {
    /// Install a toolset from a signed package.
    ///
    /// A toolset gives the agent named actions, limited to what the package declares. The wallet
    /// checks the hash and the signature of the package, and the publisher must be in your trust
    /// file. A toolset that can sign also needs an audit attestation from an auditor you trust,
    /// or `--override-attestation`.
    Install(install::ToolsetInstallArgs),

    /// List the installed toolsets and their actions.
    List(list::ToolsetListArgs),

    /// Pack and sign a toolset and write the archive to the current folder.
    ///
    /// The source folder must have the manifest's name and contain only a regular TOOLSET.md.
    /// Read the TOOLSET.md text shown in the terminal. Your signature covers exactly that text.
    /// At the hidden prompt, use a separate publisher key made with `accounts generate-key`.
    /// Never enter the payment key or the owner key.
    ///
    /// If attestation_required is true, an auditor signs the finished package next. No command
    /// makes this attestation. The auditor uses build_attestation_preimage from
    /// stellar-agent-toolsets-install.
    Pack(pack::ToolsetPackArgs),

    /// Check whether a toolset may use an action.
    ///
    /// Despite its name, this runs nothing: `routed_to` in the answer names the tool that the
    /// agent would call. That tool still applies your rules.
    Run(run::ToolsetRunArgs),

    /// Remove an installed toolset.
    Uninstall(uninstall::ToolsetUninstallArgs),
}

/// Runs the selected subcommand and returns the exit code.
pub(crate) async fn run(args: &ToolsetsArgs) -> i32 {
    match &args.command {
        ToolsetsSubcommand::Install(install_args) => install::run(install_args).await,
        ToolsetsSubcommand::List(list_args) => list::run(list_args).await,
        ToolsetsSubcommand::Pack(pack_args) => pack::run(pack_args).await,
        ToolsetsSubcommand::Run(run_args) => run::run(run_args).await,
        ToolsetsSubcommand::Uninstall(uninstall_args) => uninstall::run(uninstall_args).await,
    }
}

impl ToolsetsArgs {
    /// Packing must not open a wallet profile.
    pub(crate) fn packs_offline(&self) -> bool {
        matches!(self.command, ToolsetsSubcommand::Pack(_))
    }

    /// No toolset command takes a profile. The startup advisory scans the fallback
    /// profile for every toolset command except `pack`, which skips the advisory.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.command {
            ToolsetsSubcommand::Install(_)
            | ToolsetsSubcommand::List(_)
            | ToolsetsSubcommand::Pack(_)
            | ToolsetsSubcommand::Run(_)
            | ToolsetsSubcommand::Uninstall(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only fixture assertions")]

    use serial_test::serial;
    use stellar_agent_core::profile::schema::KeyringEntryRef;

    /// The helper reports an absent key as `None`, a stored key as `Some`,
    /// and an unreadable stored value as the read error, minting nothing.
    #[test]
    #[serial(keyring)]
    #[serial]
    fn read_pin_key_reads_the_fixed_coordinate_without_minting() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let coordinate = KeyringEntryRef::toolset_pin_key();
        let entry = keyring_core::Entry::new(&coordinate.service, &coordinate.account).unwrap();

        assert!(super::read_pin_key().unwrap().is_none());
        assert!(matches!(
            entry.get_password(),
            Err(keyring_core::Error::NoEntry)
        ));

        let stored = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            [0x5a; 32],
        );
        entry.set_password(&stored).unwrap();
        assert!(super::read_pin_key().unwrap().is_some());

        entry.set_password("not a 32-byte secret").unwrap();
        assert!(super::read_pin_key().is_err());
        assert_eq!(entry.get_password().unwrap(), "not a 32-byte secret");
    }
}
