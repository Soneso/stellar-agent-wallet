//! `stellar-agent counterparty list [--profile <name>]`: list live cached
//! `stellar.toml` bindings for the named profile.
//!
//! Instantiates a [`StellarTomlResolver`](stellar_agent_network::StellarTomlResolver) for the profile's cache directory,
//! calls `CounterpartyResolver::list_cached`, and emits a structured JSON
//! envelope. Expired entries are skipped.
//!
//! # Errors
//!
//! Returns exit code `1` when the profile cannot be loaded, the cache
//! directory cannot be determined or enumerated, or the keyring store cannot
//! open (its `auth.*` code). It also returns `1` when the profile names a cache
//! key that belongs to a policy pin, the owner or the installation, and when the
//! cache key is the owner public key. A missing or unreadable key yields a
//! successful empty list.
//!
//! Provides the CLI list surface for the counterparty cache, backing the
//! counterparty allowlist policy.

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

/// Arguments for `stellar-agent counterparty list`.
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

/// A single cached binding entry in the list response.
#[derive(Debug, Serialize)]
struct CachedEntryView {
    /// Strict-ASCII home domain (e.g. `"circle.com"`).
    home_domain: String,
    /// RFC 3339 UTC timestamp when the binding was established.
    fetched_at: String,
    /// RFC 3339 UTC timestamp when the binding expires.
    expires_at: String,
}

/// Success payload for the `counterparty list` envelope.
#[derive(Debug, Serialize)]
struct ListData {
    /// Profile name whose cache was listed.
    profile: String,
    /// Verified cache entries, in arbitrary order.
    entries: Vec<CachedEntryView>,
}

/// Builds the OS-conventional counterparty cache directory for a profile.
///
/// Path: `<canonical_data_root>/counterparty/<profile>` (see
/// [`stellar_agent_core::profile::schema::default_counterparty_cache_dir`]).
///
/// # Errors
///
/// The loader's validation error when `profile_name` is not safe as a path
/// component or the state directory cannot be determined.
pub(in crate::commands) fn counterparty_cache_dir(
    profile_name: &str,
) -> Result<PathBuf, WalletError> {
    stellar_agent_core::profile::schema::default_counterparty_cache_dir(profile_name)
        .map_err(|error| WalletError::Validation(error.to_validation_error()))
}

/// Runs `stellar-agent counterparty list [--profile <name>]`.
///
/// Returns `0` on success (including empty cache), `1` on error.
///
/// # Panics
///
/// Never panics.
pub(super) async fn run(args: &ListArgs) -> i32 {
    // `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
    let resolved_profile = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved_profile.name.clone();

    // ── Step 1: load profile (fails fast on nonexistent profile).
    // Reconciled: a profile file whose owner-key coordinate names a
    // different profile is refused rather than used under this name.
    let profile = match load_profile_reconciled(&resolved_profile) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(error = %e, "profile access refused");
            render::render_json(&profile_access_envelope(&e));
            return 1;
        }
    };

    // ── Step 2: determine the cache directory.
    let cache_dir = match counterparty_cache_dir(&profile_name) {
        Ok(d) => d,
        Err(e) => {
            render::render_json(&Envelope::err(&e));
            return 1;
        }
    };

    // ── Step 3: refuse a reserved key place. The listing below checks it too,
    // but the keyring store opens before that.
    if let Err(e) = refuse_reserved_cache_key(&profile.counterparty_cache_key_id) {
        render::render_json(&to_counterparty_envelope(&e));
        return 1;
    }

    // ── Step 4: if the cache dir does not exist yet, return an empty list
    // rather than an error, because no binding has been refreshed yet. The
    // keyring store stays closed.
    if matches!(cache_dir.try_exists(), Ok(false)) {
        render::render_json(&Envelope::ok(ListData {
            profile: profile_name.clone(),
            entries: Vec::new(),
        }));
        return 0;
    }

    // ── Step 5: construct the resolver.
    let resolver = match super::build_resolver(&profile_name, &profile, &cache_dir) {
        Ok(r) => r,
        Err(envelope) => {
            render::render_json(&envelope);
            return 1;
        }
    };

    // ── Step 6: list cached bindings.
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

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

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
