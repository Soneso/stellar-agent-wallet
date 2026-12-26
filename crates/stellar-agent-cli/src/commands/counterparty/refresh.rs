//! `counterparty refresh`: fetches the `stellar.toml` of one domain and stores
//! it in the counterparty cache.

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::timefmt::format_rfc3339_utc;
use stellar_agent_network::counterparty::CounterpartyResolver as _;

use crate::commands::counterparty::envelope::to_counterparty_envelope;
use crate::common::help;
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::{render, resolve_profile_name};

#[derive(Debug, Args)]
#[non_exhaustive]
pub(super) struct RefreshArgs {
    #[arg(value_name = "HOME_DOMAIN", help = help::HOME_DOMAIN)]
    pub(super) home_domain: String,

    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    pub(super) profile: Option<String>,
}

#[derive(Debug, Serialize)]
struct RefreshData {
    profile: String,
    home_domain: String,
    fetched_at: String,
    expires_at: String,
    /// Always `true`. A failed refresh prints an error envelope without this
    /// data.
    cached: bool,
}

/// Runs the subcommand.
///
/// Exit code `1` covers a refused profile, an invalid domain, a failed fetch and
/// an invalid `stellar.toml`. It also covers a cache directory, keyring store or
/// cache key that cannot be used, and a cache that another process is writing.
/// An entry that was cached before stays in place then.
pub(super) async fn run(args: &RefreshArgs) -> i32 {
    let resolved_profile = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved_profile.name.clone();

    let profile = match load_profile_reconciled(&resolved_profile) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(error = %e, "profile access refused");
            render::render_json(&profile_access_envelope(&e));
            return 1;
        }
    };

    let resolver = match super::prepare_resolver(
        &profile_name,
        &profile,
        |e| {
            tracing::debug!(
                error = %e,
                "failed to create counterparty cache directory"
            );
        },
        |e| tracing::debug!(error = %e, "failed to restrict the mode of the cache directory"),
    ) {
        Ok(r) => r,
        Err(envelope) => {
            render::render_json(&envelope);
            return 1;
        }
    };

    match resolver.refresh(&args.home_domain).await {
        Ok(binding) => {
            tracing::info!(
                home_domain = %binding.home_domain,
                profile = %profile_name,
                "counterparty cache refreshed; after rotation run refresh for each cached domain"
            );
            render::render_json(&Envelope::ok(RefreshData {
                profile: profile_name.clone(),
                home_domain: binding.home_domain,
                fetched_at: format_rfc3339_utc(binding.fetched_at),
                expires_at: format_rfc3339_utc(binding.expires_at),
                cached: true,
            }));
            0
        }
        Err(e) => {
            tracing::warn!(
                profile = %profile_name,
                error = %e,
                "counterparty refresh failed"
            );
            render::render_json(&to_counterparty_envelope(&e));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn refresh_nonexistent_profile_returns_exit_1() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let args = RefreshArgs {
            home_domain: "example.com".to_owned(),
            profile: Some("__nonexistent_refresh_cpty__".to_owned()),
        };
        let code = run(&args).await;
        assert_eq!(code, 1);
        fixture.assert_refusal(
            Some("validation.profile_not_found"),
            &["the requested profile was not found"],
        );
    }
}
