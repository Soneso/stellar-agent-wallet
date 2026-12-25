//! `stellar-agent counterparty` subcommand group.
//!
//! Parent module for all counterparty-resolution CLI subcommands.  Provides:
//!
//! - [`list`]: list cached `stellar.toml` bindings for a profile.
//! - [`refresh`]: force-refresh the cached `stellar.toml` for a home domain.
//! - [`evict`]: delete one cached home-domain binding.
//! - [`warm_up`]: refresh all HOME_DOMAIN policy allowlist entries.
//! - [`rotate_hmac_key`]: rotate the per-profile cache HMAC key.
//!
//! # Dispatch
//!
//! [`CounterpartyArgs`] is a `clap` [`Args`] struct with a nested
//! [`CounterpartySubcommand`] enum.  The top-level [`crate::main`] function
//! routes `Commands::Counterparty(args)` to [`run`], which delegates to the
//! appropriate subcommand handler.
//!
//! # Cache directory
//!
//! Cache files are stored at the OS-conventional path:
//! `~/.local/share/stellar-agent/counterparty/<profile>/` (Linux).  On macOS:
//! `~/Library/Application Support/Soneso.stellar-agent/counterparty/<profile>/`.
//! On Windows: `%LOCALAPPDATA%\Soneso\stellar-agent\data\counterparty\<profile>\`.
//!
//! Provides the CLI surface for counterparty resolution and HOME_DOMAIN
//! binding cache management, backing the counterparty allowlist policy.

mod envelope;
mod evict;
mod list;
mod refresh;
mod rotate_hmac_key;
mod warm_up;

use std::path::Path;

use clap::{Args, Subcommand};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::StellarTomlResolver;
use stellar_agent_network::counterparty::cache::DEFAULT_TTL;

use crate::commands::smart_account::common::ensure_keyring_store;

/// Arguments for the `counterparty` subcommand group.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct CounterpartyArgs {
    /// The counterparty subcommand to run.
    #[command(subcommand)]
    subcommand: CounterpartySubcommand,
}

/// Subcommands of `stellar-agent counterparty`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
enum CounterpartySubcommand {
    /// List live cached `stellar.toml` bindings for a profile.
    ///
    /// Reads the per-profile cache directory, verifies each entry's HMAC,
    /// skips expired entries, and prints a JSON envelope with the list of live
    /// cached home domains and their expiry timestamps.  The command logs a
    /// warning for an entry whose HMAC fails validation and skips it.
    /// `stellar-agent counterparty refresh <domain>` rewrites the affected
    /// entry.  `stellar-agent counterparty warm-up` refreshes only the
    /// `HOME_DOMAIN` entries of the policy allowlist.
    List(list::ListArgs),

    /// Force-refresh the cached `stellar.toml` for a home domain.
    ///
    /// Fetches `https://<home-domain>/.well-known/stellar.toml`, parses it,
    /// HMAC-protects the body with the per-profile cache key, and writes the
    /// result to the local cache.  Existing cache entries for the domain are
    /// replaced atomically.
    ///
    /// On success prints a JSON envelope with the refreshed binding.  On
    /// failure (network error, invalid TOML, keyring unavailable) prints a
    /// typed error envelope.
    Refresh(refresh::RefreshArgs),

    /// Delete a single cached `stellar.toml` binding.
    ///
    /// Removes only the cache file for the requested home domain and leaves
    /// other cached domains untouched.
    Evict(evict::EvictArgs),

    /// Refresh every HOME_DOMAIN entry currently configured in the policy
    /// counterparty allowlist, skipping strkeys and CODE:ISSUER values.
    ///
    /// A HOME_DOMAIN binding is evidence for one hour from its fetch; schedule
    /// warm-up more often than hourly for policies that rely on it. Warm-up
    /// covers only `counterparty_allowlist` criteria that contain HOME_DOMAIN.
    /// A policy that uses `home_domain_resolved` keeps each domain it relies on
    /// live with a scheduled `stellar-agent counterparty refresh <domain>`.
    #[command(name = "warm-up")]
    WarmUp(warm_up::WarmUpArgs),

    /// Rotate the per-profile counterparty cache HMAC key.
    ///
    /// Existing cache files will fail HMAC verification after rotation and
    /// must be refreshed.
    #[command(name = "rotate-hmac-key")]
    RotateHmacKey(rotate_hmac_key::RotateHmacKeyArgs),
}

/// Runs the `counterparty` subcommand group.
///
/// Dispatches to the appropriate subcommand handler.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Panics
///
/// Never panics.
pub(crate) async fn run(args: &CounterpartyArgs) -> i32 {
    match &args.subcommand {
        CounterpartySubcommand::List(a) => list::run(a).await,
        CounterpartySubcommand::Refresh(a) => refresh::run(a).await,
        CounterpartySubcommand::Evict(a) => evict::run(a).await,
        CounterpartySubcommand::WarmUp(a) => warm_up::run(a).await,
        CounterpartySubcommand::RotateHmacKey(a) => rotate_hmac_key::run(a).await,
    }
}

/// Opens the keyring store that holds the cache key, then constructs a
/// [`StellarTomlResolver`] for an existing `cache_dir`.
fn build_resolver(
    profile_name: &str,
    profile: &Profile,
    cache_dir: &Path,
) -> Result<StellarTomlResolver, Envelope<()>> {
    ensure_keyring_store().map_err(|e| Envelope::err(&e))?;
    StellarTomlResolver::new(
        profile_name,
        profile.counterparty_cache_key_id.clone(),
        cache_dir,
        DEFAULT_TTL,
    )
    .map_err(|e| envelope::to_counterparty_envelope(&e))
}

/// Resolves and creates the per-profile cache directory, then constructs a
/// [`StellarTomlResolver`].
///
/// With `harden` set, it also sets the directory's mode to `0o700` on Unix as
/// best effort. This function logs nothing itself: it passes a failed
/// directory creation to `log_create_error` and a failed mode change to
/// `harden`. Each caller supplies those functions, so their `tracing` events
/// keep the caller's module as their target.
fn prepare_resolver(
    profile_name: &str,
    profile: &Profile,
    log_create_error: fn(&std::io::Error),
    harden: Option<fn(&std::io::Error)>,
) -> Result<StellarTomlResolver, Envelope<()>> {
    let cache_dir = list::counterparty_cache_dir(profile_name).map_err(|e| Envelope::err(&e))?;
    if let Err(e) = std::fs::create_dir_all(&cache_dir) {
        log_create_error(&e);
        return Err(Envelope::err_raw(
            "counterparty.io",
            "could not create cache directory".to_owned(),
        ));
    }
    #[cfg(unix)]
    if let Some(log_harden_error) = harden {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(e) = std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700))
        {
            log_harden_error(&e);
        }
    }
    #[cfg(not(unix))]
    let _ = harden;
    build_resolver(profile_name, profile, &cache_dir)
}

impl CounterpartyArgs {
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
            CounterpartySubcommand::List(a) => a.profile.as_deref(),
            CounterpartySubcommand::Refresh(a) => a.profile.as_deref(),
            CounterpartySubcommand::Evict(a) => a.profile.as_deref(),
            CounterpartySubcommand::WarmUp(a) => a.profile.as_deref(),
            CounterpartySubcommand::RotateHmacKey(a) => a.profile.as_deref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct CounterpartyArgsHarness {
        #[command(flatten)]
        args: CounterpartyArgs,
    }

    #[test]
    fn parses_new_counterparty_subcommands() {
        let evict = CounterpartyArgsHarness::parse_from([
            "test",
            "evict",
            "circle.com",
            "--profile",
            "alice",
        ]);
        assert!(matches!(
            evict.args.subcommand,
            CounterpartySubcommand::Evict(_)
        ));

        let warm_up =
            CounterpartyArgsHarness::parse_from(["test", "warm-up", "--profile", "alice"]);
        assert!(matches!(
            warm_up.args.subcommand,
            CounterpartySubcommand::WarmUp(_)
        ));

        let rotate =
            CounterpartyArgsHarness::parse_from(["test", "rotate-hmac-key", "--profile", "alice"]);
        assert!(matches!(
            rotate.args.subcommand,
            CounterpartySubcommand::RotateHmacKey(_)
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, clippy::expect_used, reason = "test-only")]
    async fn prepare_resolver_creates_dir_and_hardens_mode_only_when_requested() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile = Profile::builder_testnet_named("cpty-prep", "s", "a", "n", "a").build();
        stellar_agent_core::profile::loader::save_to_dir(
            "cpty-prep",
            &profile,
            &home.path().join("profiles"),
        )
        .unwrap();

        let cache_dir = home.path().join("counterparty").join("cpty-prep");
        std::fs::create_dir_all(&cache_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // `warm-up` with no policy file completes without network and leaves mode untouched.
        let warm_up_args = warm_up::WarmUpArgs {
            profile: Some("cpty-prep".to_owned()),
        };
        assert_eq!(warm_up::run(&warm_up_args).await, 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "warm-up must not chmod the cache directory");
        }

        // `refresh` passes a `harden` hook and sets `0o700` on Unix before
        // `validate_home_domain` rejects the domain (no network required).
        let refresh_args = refresh::RefreshArgs {
            home_domain: "Not_A_Domain".into(),
            profile: Some("cpty-prep".into()),
        };
        assert_eq!(refresh::run(&refresh_args).await, 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "refresh must harden cache directory to 0o700");
        }

        // A file blocking directory creation fails with `counterparty.io`.
        let blocked = home.path().join("counterparty").join("blocked");
        std::fs::write(&blocked, b"file").unwrap();
        let err = prepare_resolver("blocked", &profile, |_| {}, None)
            .expect_err("file at cache_dir path must fail");
        assert_eq!(err.error.unwrap().code, "counterparty.io");
    }
}
