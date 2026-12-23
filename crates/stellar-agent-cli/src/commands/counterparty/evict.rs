//! `stellar-agent counterparty evict <home-domain> [--profile <name>]`:
//! delete one cached `stellar.toml` binding.
//!
//! This is a targeted incident-response command: it removes the single cache
//! file for a domain without deleting the rest of the per-profile cache.

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_network::counterparty::cache::cache_file_path;
use stellar_agent_network::counterparty::fetch::validate_home_domain;

use crate::commands::counterparty::envelope::to_counterparty_envelope;
use crate::commands::counterparty::list::counterparty_cache_dir;
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::{render, resolve_profile_name};

/// Arguments for `stellar-agent counterparty evict`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(super) struct EvictArgs {
    /// The home domain whose cache file should be removed.
    #[arg(value_name = "HOME_DOMAIN")]
    home_domain: String,

    /// Profile name whose counterparty cache should be updated.
    ///
    /// Defaults to the `STELLAR_AGENT_PROFILE` env var, then `"default"`.
    /// A profile with mainnet protections must be named with this flag.
    #[arg(long = "profile", value_name = "NAME")]
    pub(super) profile: Option<String>,
}

#[derive(Debug, Serialize)]
struct EvictData {
    profile: String,
    home_domain: String,
    evicted: bool,
}

fn evict_envelope(profile: &str, home_domain: &str, evicted: bool) -> Envelope<EvictData> {
    Envelope::ok(EvictData {
        profile: profile.to_owned(),
        home_domain: home_domain.to_owned(),
        evicted,
    })
}

/// Runs `stellar-agent counterparty evict <home-domain> [--profile <name>]`.
///
/// Returns `0` on success, including when the target cache file was already
/// absent; returns `1` for profile, domain, or filesystem errors.
pub(super) async fn run(args: &EvictArgs) -> i32 {
    // `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
    let resolved_profile = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved_profile.name.clone();

    // Reconciled: a profile file whose owner-key coordinate names a
    // different profile is refused rather than used under this name.
    let _profile = match load_profile_reconciled(&resolved_profile) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(error = %e, "profile access refused");
            render::render_json(&profile_access_envelope(&e));
            return 1;
        }
    };

    if let Err(e) = validate_home_domain(&args.home_domain) {
        render::render_json(&to_counterparty_envelope(&e));
        return 1;
    }

    let cache_dir = match counterparty_cache_dir(&profile_name) {
        Ok(d) => d,
        Err(e) => {
            render::render_json(&Envelope::err(&e));
            return 1;
        }
    };
    let cache_path = cache_file_path(&cache_dir, &args.home_domain);
    let evicted = match std::fs::remove_file(&cache_path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            tracing::debug!(error = %e, "counterparty cache evict failed");
            render::render_json(&Envelope::<()>::err_raw(
                "counterparty.io",
                "could not remove counterparty cache file".to_owned(),
            ));
            return 1;
        }
    };

    render::render_json(&evict_envelope(&profile_name, &args.home_domain, evicted));
    0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]

    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct EvictArgsHarness {
        #[command(flatten)]
        args: EvictArgs,
    }

    #[test]
    fn parse_evict_args() {
        let parsed = EvictArgsHarness::parse_from(["test", "circle.com", "--profile", "alice"]);
        assert_eq!(parsed.args.home_domain, "circle.com");
        assert_eq!(parsed.args.profile.as_deref(), Some("alice"));
    }

    /// Evicting one of two similar domains removes only its own cache file.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn evict_preserves_a_similar_domains_entry() {
        use stellar_agent_core::profile::{loader::save_to_dir, schema::Profile};

        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let name = "evict-similar";
        let profile =
            Profile::builder_testnet_named(name, "signer", "account", "nonce", "account").build();
        save_to_dir(name, &profile, &fixture.sandbox.path().join("profiles")).unwrap();
        let cache_dir = counterparty_cache_dir(name).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        for (evicted, kept) in [
            ("my-bank.com", "my.bank.com"),
            ("my.bank.com", "my-bank.com"),
        ] {
            for domain in [evicted, kept] {
                std::fs::write(cache_file_path(&cache_dir, domain), domain).unwrap();
            }

            let code = run(&EvictArgs {
                home_domain: evicted.to_owned(),
                profile: Some(name.to_owned()),
            })
            .await;

            assert_eq!(code, 0);
            assert!(!cache_file_path(&cache_dir, evicted).exists());
            assert_eq!(
                std::fs::read_to_string(cache_file_path(&cache_dir, kept)).unwrap(),
                kept
            );
        }
    }

    #[test]
    fn evict_envelope_shape() {
        let env = evict_envelope("alice", "circle.com", true);
        assert!(env.ok);
        let data = env.data.unwrap();
        assert_eq!(data.profile, "alice");
        assert_eq!(data.home_domain, "circle.com");
        assert!(data.evicted);
    }
}
