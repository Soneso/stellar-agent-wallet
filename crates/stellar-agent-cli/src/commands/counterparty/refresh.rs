//! `stellar-agent counterparty refresh <home-domain> [--profile <name>]`:
//! force-refresh the cached `stellar.toml` binding for a home domain.
//!
//! Instantiates a [`StellarTomlResolver`](stellar_agent_network::StellarTomlResolver) for the profile's cache directory,
//! calls `CounterpartyResolver::refresh`, and emits a structured JSON
//! envelope.
//!
//! # Output (JSON envelope)
//!
//! On success:
//!
//! ```json
//! {
//!   "ok": true,
//!   "data": {
//!     "profile": "default",
//!     "home_domain": "circle.com",
//!     "fetched_at": "2026-04-30T12:34:56Z",
//!     "expires_at": "2026-04-30T13:34:56Z",
//!     "cached": true
//!   },
//!   "request_id": "..."
//! }
//! ```
//!
//! On error (e.g. network failure):
//!
//! ```json
//! {
//!   "ok": false,
//!   "error": { "code": "counterparty.fetch_failed", "message": "..." },
//!   "request_id": "..."
//! }
//! ```
//!
//! # Errors
//!
//! Returns exit code `1` when the profile cannot be loaded, the cache
//! directory cannot be created, the network fetch fails, or the TOML is
//! structurally invalid.
//!
//! Provides the CLI refresh surface for the counterparty cache, backing the
//! counterparty allowlist policy.

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::timefmt::format_rfc3339_utc;
use stellar_agent_network::counterparty::CounterpartyResolver as _;

use crate::commands::counterparty::envelope::to_counterparty_envelope;
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::{render, resolve_profile_name};

/// Arguments for `stellar-agent counterparty refresh`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct RefreshArgs {
    /// The home domain to refresh (e.g. `circle.com`).
    ///
    /// Must be lowercase LDH ASCII (letters, digits, hyphens, and dots), 1 to
    /// 255 bytes, with each label 1 to 63 bytes. No leading or trailing dot, and
    /// no label starts or ends with a hyphen. Homoglyph or IDN domains are
    /// rejected to prevent counterparty-binding spoofing.
    #[arg(value_name = "HOME_DOMAIN")]
    pub(crate) home_domain: String,

    /// Profile name whose counterparty cache should be updated.
    ///
    /// Defaults to the `STELLAR_AGENT_PROFILE` env var, then `"default"`.
    /// A mainnet profile must be named with this flag.
    #[arg(long = "profile", value_name = "NAME")]
    pub(crate) profile: Option<String>,
}

/// Success payload for the `counterparty refresh` envelope.
#[derive(Debug, Serialize)]
struct RefreshData {
    /// Profile name whose cache was updated.
    profile: String,
    /// Home domain that was refreshed.
    home_domain: String,
    /// RFC 3339 UTC timestamp when the new binding was established.
    fetched_at: String,
    /// RFC 3339 UTC timestamp when the new binding expires.
    expires_at: String,
    /// Always `true` on success.
    cached: bool,
}

/// Runs `stellar-agent counterparty refresh <home-domain> [--profile <name>]`.
///
/// Returns `0` on success, `1` on error.
///
/// # Panics
///
/// Never panics.
pub async fn run(args: &RefreshArgs) -> i32 {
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

    // ── Step 2: prepare the cache directory and construct the resolver.
    // The hooks log under this module's target, as the base events did.
    let resolver = match super::prepare_resolver(
        &profile_name,
        &profile,
        |e| {
            tracing::debug!(
                error = %e,
                "failed to create counterparty cache directory"
            );
        },
        Some(|e| {
            tracing::debug!(error = %e, "failed to set 0o700 mode on cache directory");
        }),
    ) {
        Ok(r) => r,
        Err(envelope) => {
            render::render_json(&envelope);
            return 1;
        }
    };

    // ── Step 3: force-refresh the binding.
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
