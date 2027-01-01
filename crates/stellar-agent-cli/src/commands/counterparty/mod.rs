//! `counterparty` subcommands: the cache of `stellar.toml` files that lets a
//! signed policy allow payments by home domain.
//!
//! [`list::counterparty_cache_dir`] resolves the directory of that cache.

mod envelope;
mod evict;
mod list;
mod refresh;
mod rotate_hmac_key;
mod warm_up;

use std::path::Path;

use clap::{Args, Subcommand};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::profile::owner_key::OwnerKeyContext;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::StellarTomlResolver;
use stellar_agent_network::counterparty::cache::{
    DEFAULT_TTL, create_cache_dir, refuse_reserved_cache_key,
};

use crate::commands::smart_account::common::ensure_keyring_store;
use crate::common::help;

pub(in crate::commands) use envelope::to_counterparty_envelope;
pub(in crate::commands) use list::counterparty_cache_dir;

#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct CounterpartyArgs {
    /// The counterparty subcommand to run.
    #[command(subcommand)]
    subcommand: CounterpartySubcommand,
}

#[derive(Debug, Subcommand)]
#[non_exhaustive]
enum CounterpartySubcommand {
    /// List the domains with a valid stored `stellar.toml`.
    ///
    /// Rules can allow payments to a domain. The wallet then uses the addresses in the domain's
    /// `stellar.toml`, which it keeps for one hour. Expired and altered files are not shown.
    List(list::ListArgs),

    /// Fetch the `stellar.toml` of a domain and store it for one hour.
    ///
    /// The wallet reads `https://DOMAIN/.well-known/stellar.toml`. Payments that your rules
    /// allow by domain work only while this file is stored and valid.
    Refresh(refresh::RefreshArgs),

    /// Delete the stored `stellar.toml` of one domain.
    ///
    /// Succeeds also when nothing is stored.
    Evict(evict::EvictArgs),

    /// Fetch the `stellar.toml` of every domain in your rules' recipient list.
    ///
    /// A stored file is valid for one hour, so schedule this more often than hourly. Domains
    /// that the rules name in another place need `counterparty refresh`. When one domain fails,
    /// the others are still stored, and the exit code is 1.
    #[command(name = "warm-up")]
    WarmUp(warm_up::WarmUpArgs),

    #[command(
        name = "rotate-hmac-key",
        about = help::ROTATE_COUNTERPARTY_KEY,
        long_about = help::ROTATE_COUNTERPARTY_KEY_LONG
    )]
    RotateHmacKey(rotate_hmac_key::RotateHmacKeyArgs),
}

/// Runs the selected subcommand and returns its exit code, `0` or `1`.
pub(crate) async fn run(args: &CounterpartyArgs) -> i32 {
    match &args.subcommand {
        CounterpartySubcommand::List(a) => list::run(a).await,
        CounterpartySubcommand::Refresh(a) => refresh::run(a).await,
        CounterpartySubcommand::Evict(a) => evict::run(a).await,
        CounterpartySubcommand::WarmUp(a) => warm_up::run(a).await,
        CounterpartySubcommand::RotateHmacKey(a) => rotate_hmac_key::run(a).await,
    }
}

/// Builds the resolver for `cache_dir`, which the caller has checked or
/// created.
///
/// The keyring store opens first, because the resolver reads the cache key from
/// it. Without that order, each key read fails as an unavailable keyring.
fn build_resolver(
    profile_name: &str,
    profile: &Profile,
    cache_dir: &Path,
) -> Result<StellarTomlResolver, Envelope<()>> {
    ensure_keyring_store().map_err(|e| Envelope::err(&e))?;
    StellarTomlResolver::new(
        profile_name,
        profile.counterparty_cache_key_id.clone(),
        OwnerKeyContext::for_profile(profile_name, profile),
        cache_dir,
        DEFAULT_TTL,
    )
    .map_err(|e| to_counterparty_envelope(&e))
}

/// Creates the cache directory of the profile and builds its resolver.
///
/// A reserved place of the cache key is refused before the directory is created
/// and the keyring opens.
///
/// A failed creation goes to `log_create_error` and refuses. A failed mode
/// change goes to `log_harden_error` and does not, as [`create_cache_dir`]
/// explains. Both are functions of the caller, so that their `tracing` events
/// carry the caller's module as target.
fn prepare_resolver(
    profile_name: &str,
    profile: &Profile,
    log_create_error: fn(&std::io::Error),
    log_harden_error: fn(&std::io::Error),
) -> Result<StellarTomlResolver, Envelope<()>> {
    refuse_reserved_cache_key(&profile.counterparty_cache_key_id)
        .map_err(|e| to_counterparty_envelope(&e))?;
    let cache_dir = counterparty_cache_dir(profile_name).map_err(|e| Envelope::err(&e))?;
    if let Err(e) = create_cache_dir(&cache_dir, log_harden_error) {
        log_create_error(&e);
        return Err(Envelope::err_raw(
            "counterparty.io",
            "could not create cache directory".to_owned(),
        ));
    }
    build_resolver(profile_name, profile, &cache_dir)
}

impl CounterpartyArgs {
    /// Returns the `--profile` value of the selected subcommand.
    ///
    /// On `None`, resolve the name through
    /// [`resolve_profile_name`](crate::common::resolve_profile_name), as the
    /// subcommand does. The startup advisory relies on this to scan the audit
    /// log of the profile that the command uses.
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

    /// A policy file that is there but cannot be read refuses with the kind of
    /// the failure instead of reporting a warm-up without domains.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, reason = "test-only")]
    async fn warm_up_refuses_a_policy_file_it_cannot_read() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile = Profile::builder_testnet_named("cpty-policy", "s", "a", "n", "a").build();
        stellar_agent_core::profile::loader::save_to_dir(
            "cpty-policy",
            &profile,
            &home.path().join("profiles"),
        )
        .unwrap();
        let folder = home.path().join("policies");
        let policy = folder.join("cpty-policy.toml");
        let args = warm_up::WarmUpArgs {
            profile: Some("cpty-policy".to_owned()),
        };
        let refuses = async || {
            let kind = std::fs::read_to_string(&policy).unwrap_err().kind();
            crate::common::render::take_rendered_for_test();
            assert_eq!(warm_up::run(&args).await, 1);
            let envelope = crate::test_rpc::last_rendered();
            assert_eq!(envelope["error"]["code"], "internal.unexpected_state");
            assert_eq!(
                envelope["error"]["message"],
                format!("unexpected internal state: could not read policy file: {kind}")
            );
        };
        std::fs::create_dir_all(&policy).unwrap();
        refuses().await;
        // Behind a folder that is none, the file does not count as existing.
        // Windows reports that path as not found.
        #[cfg(unix)]
        {
            std::fs::remove_dir_all(&folder).unwrap();
            std::fs::write(&folder, b"file").unwrap();
            assert!(!policy.exists());
            refuses().await;
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, clippy::expect_used, reason = "test-only")]
    async fn warm_up_and_refresh_create_the_directory_and_harden_its_mode() {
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
        let open_directory = || {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        #[cfg(unix)]
        let mode = || {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777
        };

        // `warm-up` with no policy file completes without network.
        #[cfg(unix)]
        open_directory();
        let warm_up_args = warm_up::WarmUpArgs {
            profile: Some("cpty-prep".to_owned()),
        };
        assert_eq!(warm_up::run(&warm_up_args).await, 0);
        #[cfg(unix)]
        assert_eq!(mode(), 0o700, "warm-up hardens the cache directory");

        // `refresh` hardens the directory before `validate_home_domain`
        // rejects the domain, so it needs no network either.
        #[cfg(unix)]
        open_directory();
        let refresh_args = refresh::RefreshArgs {
            home_domain: "Not_A_Domain".into(),
            profile: Some("cpty-prep".into()),
        };
        assert_eq!(refresh::run(&refresh_args).await, 1);
        #[cfg(unix)]
        assert_eq!(mode(), 0o700, "refresh hardens the cache directory");

        // A file blocking directory creation fails with `counterparty.io`.
        let blocked = home.path().join("counterparty").join("blocked");
        std::fs::write(&blocked, b"file").unwrap();
        let err = prepare_resolver("blocked", &profile, |_| {}, |_| {})
            .expect_err("file at cache_dir path must fail");
        assert_eq!(err.error.unwrap().code, "counterparty.io");
    }
}
