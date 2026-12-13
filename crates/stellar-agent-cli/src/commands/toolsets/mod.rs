//! Toolset management CLI subcommand group.
//!
//! Install / uninstall:
//!
//! - `toolsets install <pkg>@<version> --shasum <hex> [--force] [--allow-downgrade]`
//!   — install a toolset from a local `.tar.gz` file.
//! - `toolsets uninstall <pkg>` — uninstall a toolset.
//!
//! List / run:
//!
//! - `toolsets list` — enumerate installed toolsets + their declared actions (JSON).
//! - `toolsets run <name> <action>` — run the four-part capability enforcement check
//!   and report the resolved trusted tool name.  Note: the binary subcommand is
//!   `toolsets run` (plural `toolsets`), not `toolset run`.
//!
//! JSON output by default.

pub mod install;
pub mod list;
pub mod run;
pub mod uninstall;

use clap::{Args, Subcommand};
use stellar_agent_core::error::WalletError;
use stellar_agent_toolsets_runtime::PinKey;

/// Reads the installation's toolset pin key for `toolsets list` and
/// `toolsets run`.
///
/// Initializes the platform keyring store, then reads the key without
/// minting one. `Ok(None)` means the keyring holds no pin key entry.
///
/// # Errors
///
/// The keyring initialization or read error, which the caller reports.
fn read_pin_key() -> Result<Option<PinKey>, WalletError> {
    stellar_agent_network::keyring::init_platform_keyring_store()?;
    Ok(stellar_agent_network::keyring::read_toolset_pin_key()?.map(PinKey::from_bytes))
}

/// `stellar-agent toolsets ...` command group.
#[derive(Debug, Args)]
pub struct ToolsetsArgs {
    /// Toolset subcommand.
    #[command(subcommand)]
    pub command: ToolsetsSubcommand,
}

/// Toolsets subcommands.
#[derive(Debug, Subcommand)]
pub enum ToolsetsSubcommand {
    /// Install a toolset from a signed `.tar.gz` package.
    ///
    /// The package path, version, shasum, signature, and publisher key must all
    /// be provided.  The publisher key must be present in the configured
    /// trust set.
    Install(install::ToolsetInstallArgs),

    /// List all installed toolsets and their declared actions (JSON output).
    ///
    /// Enumerates installed toolset pin records and their capability-derived
    /// action lists.  This is the canonical scriptable enumeration (not
    /// parsed from `--help` text).  Uninstall removes a toolset from the list
    /// without recompiling the binary.
    List(list::ToolsetListArgs),

    /// Check a toolset action against the capability enforcement gates.
    ///
    /// Resolves the action to a trusted registry tool via the capability→tool
    /// matrix, verifies the toolset's declared capabilities, and applies the
    /// `allowed_tools` intersective narrowing. The routed tool is not
    /// executed; the result names it under `data.routed_to`.
    ///
    /// The enforcement check is ADDITIVE: operator policy + chain gates of the
    /// routed tool also apply.
    Run(run::ToolsetRunArgs),

    /// Uninstall a previously-installed toolset.
    ///
    /// Removes the toolset directory and pin record.  Refuses if the toolset is
    /// not installed.
    Uninstall(uninstall::ToolsetUninstallArgs),
}

/// Dispatches the toolsets command group.
///
/// # Exit codes
///
/// - `0` on success.
/// - `1` on any error.
pub async fn run(args: &ToolsetsArgs) -> i32 {
    match &args.command {
        ToolsetsSubcommand::Install(install_args) => install::run(install_args).await,
        ToolsetsSubcommand::List(list_args) => list::run(list_args).await,
        ToolsetsSubcommand::Run(run_args) => run::run(run_args).await,
        ToolsetsSubcommand::Uninstall(uninstall_args) => uninstall::run(uninstall_args).await,
    }
}

impl ToolsetsArgs {
    /// The profile name this invocation operates on, as the selected subcommand
    /// resolves it.
    ///
    /// `None` means the subcommand supplied no name, so
    /// [`resolve_profile_name`](crate::common::resolve_profile_name) falls through
    /// to `STELLAR_AGENT_PROFILE` and then `"default"` — the same fall-through the
    /// subcommand itself performs. The startup advisory consumes this so it scans
    /// the audit log of the profile the command uses.
    ///
    /// No toolset subcommand selects a profile, so every arm is `None`.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.command {
            ToolsetsSubcommand::Install(_)
            | ToolsetsSubcommand::List(_)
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
