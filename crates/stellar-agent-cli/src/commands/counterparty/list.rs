//! `counterparty list`: shows the cached `stellar.toml` bindings that are still
//! valid.

use std::path::PathBuf;

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::timefmt::format_rfc3339_utc;
use stellar_agent_network::counterparty::CounterpartyResolver as _;
use stellar_agent_network::counterparty::cache::refuse_reserved_cache_key;

use crate::commands::counterparty::envelope::to_counterparty_envelope;
use crate::common::help;
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::{render, resolve_profile_name};

#[derive(Debug, Args)]
#[non_exhaustive]
pub(super) struct ListArgs {
    // Kept so that scripts that pass the flag still parse.
    /// No effect: the output is always JSON.
    #[arg(long)]
    json: bool,

    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    pub(super) profile: Option<String>,
}

#[derive(Debug, Serialize)]
struct CachedEntryView {
    home_domain: String,
    fetched_at: String,
    expires_at: String,
}

#[derive(Debug, Serialize)]
struct ListData {
    profile: String,
    /// In the order of the directory, which is arbitrary.
    entries: Vec<CachedEntryView>,
}

/// Resolves the counterparty cache directory of a profile through
/// [`stellar_agent_core::profile::schema::default_counterparty_cache_dir`].
///
/// # Errors
///
/// Returns a validation error when `profile_name` is no safe path component or
/// the state directory cannot be determined. Nothing is created.
pub(in crate::commands) fn counterparty_cache_dir(
    profile_name: &str,
) -> Result<PathBuf, WalletError> {
    stellar_agent_core::profile::schema::default_counterparty_cache_dir(profile_name)
        .map_err(|error| WalletError::Validation(error.to_validation_error()))
}

/// Runs the subcommand.
///
/// An empty list does not prove that nothing is cached. The list is also empty
/// when the cache key is missing or the keyring cannot read it. Expired and
/// altered files are left out without an error.
///
/// Exit code `1` covers a refused profile, a keyring store that does not open,
/// and a cache directory that cannot be enumerated. It also covers a cache key
/// that is the owner public key or has a reserved coordinate.
pub(super) async fn run(args: &ListArgs) -> i32 {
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

    let cache_dir = match counterparty_cache_dir(&profile_name) {
        Ok(d) => d,
        Err(e) => {
            render::render_json(&Envelope::err(&e));
            return 1;
        }
    };

    // The listing checks this too, but only after the keyring has opened.
    if let Err(e) = refuse_reserved_cache_key(&profile.counterparty_cache_key_id) {
        render::render_json(&to_counterparty_envelope(&e));
        return 1;
    }

    // Nothing was refreshed yet. This answer needs no keyring, so it stands
    // before the resolver opens the store.
    if matches!(cache_dir.try_exists(), Ok(false)) {
        render::render_json(&Envelope::ok(ListData {
            profile: profile_name.clone(),
            entries: Vec::new(),
        }));
        return 0;
    }

    let resolver = match super::build_resolver(&profile_name, &profile, &cache_dir) {
        Ok(r) => r,
        Err(envelope) => {
            render::render_json(&envelope);
            return 1;
        }
    };

    match resolver.list_cached().await {
        Ok(bindings) => {
            let entries: Vec<CachedEntryView> = bindings
                .into_iter()
                .map(|b| CachedEntryView {
                    home_domain: b.home_domain,
                    fetched_at: format_rfc3339_utc(b.fetched_at),
                    expires_at: format_rfc3339_utc(b.expires_at),
                })
                .collect();
            render::render_json(&Envelope::ok(ListData {
                profile: profile_name.clone(),
                entries,
            }));
            0
        }
        Err(e) => {
            tracing::warn!(
                profile = %profile_name,
                error = %e,
                "counterparty list_cached returned an error"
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
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct ListArgsHarness {
        #[command(flatten)]
        args: ListArgs,
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn list_nonexistent_profile_returns_exit_1() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let args = ListArgs {
            json: false,
            profile: Some("__nonexistent_list_cpty__".to_owned()),
        };
        let code = run(&args).await;
        assert_eq!(code, 1);
        fixture.assert_refusal(
            Some("validation.profile_not_found"),
            &["the requested profile was not found"],
        );
    }

    #[test]
    fn a_name_that_leaves_the_cache_directory_is_a_validation_error() {
        assert_eq!(
            counterparty_cache_dir("../x").unwrap_err().code(),
            "validation.config_invalid"
        );
    }

    #[test]
    fn json_flag_is_accepted_for_explicit_scripting() {
        let parsed = ListArgsHarness::parse_from(["test", "--json", "--profile", "default"]);
        assert!(parsed.args.json);
        assert_eq!(parsed.args.profile.as_deref(), Some("default"));
    }

    /// The refusal event for an absent profile names the failure class and
    /// never the requested profile name.
    #[test]
    #[serial_test::serial]
    fn absent_profile_refusal_log_omits_the_requested_name() {
        use crate::common::refusal_log_fixture::{
            ABSENT_PROFILE_MARKER, assert_refusal_omits_requested_profile,
            capture_absent_profile_refusal,
        };
        let args = ListArgs {
            json: false,
            profile: Some(ABSENT_PROFILE_MARKER.to_owned()),
        };
        let (code, logs) = capture_absent_profile_refusal(|_| run(&args));
        assert_refusal_omits_requested_profile(code, &logs, "profile access refused");
    }
}
