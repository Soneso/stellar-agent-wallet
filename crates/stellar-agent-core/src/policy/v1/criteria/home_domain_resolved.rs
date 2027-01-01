//! Home-domain-resolved policy criterion.
//!
//! ```toml
//! { kind = "home_domain_resolved" }
//! ```
//!
//! A cache entry expires one hour after its fetch by default. `stellar-agent
//! counterparty warm-up` covers only `counterparty_allowlist` criteria, so a
//! policy that uses this criterion needs a scheduled `stellar-agent
//! counterparty refresh <domain>` for each domain.

use crate::policy::v1::EvalContext;
use crate::policy::v1::criteria::Criterion;
use crate::policy::{DenyReason, PolicyError};

/// Requires a live cached `stellar.toml` for the `home_domain` of the
/// destination account.
///
/// This criterion does not prove who the account belongs to. It does not
/// compare the account with the domain's `ACCOUNTS` list, so an account that
/// copies a cached domain passes. An account without a `home_domain` passes
/// too. An account read gives none for an invalid domain
/// (`stellar_agent_network::AccountView::home_domain`): refusing it would stop
/// nobody, because removing the domain passes as well. Proof of identity
/// is the `HOME_DOMAIN` check of
/// [`counterparty_allowlist`](crate::policy::v1::criteria::counterparty_allowlist).
#[derive(Debug, Clone)]
pub struct HomeDomainResolvedCriterion;

impl HomeDomainResolvedCriterion {
    /// Constructs the criterion.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Default for HomeDomainResolvedCriterion {
    fn default() -> Self {
        Self::new()
    }
}

impl Criterion for HomeDomainResolvedCriterion {
    fn kind(&self) -> &'static str {
        "home_domain_resolved"
    }

    /// Returns [`DenyReason::HomeDomainNotResolved`] when the cache has no live
    /// entry for the account's domain.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] when
    /// `ctx.identity_view` is `None`, or when the account has a domain and
    /// `ctx.counterparty_cache` is `None`. A missing view is a fault of the
    /// dispatch site and must not bypass the check.
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        let identity = ctx
            .identity_view
            .ok_or_else(|| PolicyError::CriterionEvaluationFailed {
                detail: format!(
                    "home_domain_resolved criterion configured for tool '{}' but \
                     identity_view was not populated by the dispatch site; \
                     EvalContext::with_identity_view() required",
                    ctx.tool.name
                ),
            })?;

        let Some(home_domain) = identity.home_domain() else {
            return Ok(None);
        };

        let cache =
            ctx.counterparty_cache
                .ok_or_else(|| PolicyError::CriterionEvaluationFailed {
                    detail: format!(
                        "home_domain_resolved criterion configured for tool '{}' \
                     with on-chain home_domain '{}' but counterparty_cache was not \
                     populated by the dispatch site; \
                     EvalContext::with_counterparty_cache() required",
                        ctx.tool.name,
                        // The domain is public on-chain data.
                        home_domain
                    ),
                })?;

        if cache.has_resolved(&home_domain) {
            return Ok(None);
        }

        Ok(Some(DenyReason::HomeDomainNotResolved { home_domain }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only assertions"
    )]

    use std::collections::HashSet;

    use super::*;
    use crate::policy::v1::criteria::test_fixtures::{make_profile, make_tool as make_named_tool};
    use crate::policy::v1::{
        AccountIdentityView, CounterpartyCacheView, EvalContext, PolicyStateStore,
    };
    use crate::policy::{DenyReason, ToolDescriptor};

    fn make_tool() -> ToolDescriptor {
        make_named_tool("stellar_pay")
    }

    // ── In-test mock types ────────────────────────────────────────────────────

    struct MockIdentityView {
        home_domain: Option<String>,
    }

    impl AccountIdentityView for MockIdentityView {
        fn home_domain(&self) -> Option<String> {
            self.home_domain.clone()
        }

        fn account_id(&self) -> &str {
            "GABC123456789012345678901234567890123456789012345678901234"
        }
    }

    struct MockCacheView {
        resolved: HashSet<String>,
    }

    impl MockCacheView {
        fn with_domains(domains: &[&str]) -> Self {
            Self {
                resolved: domains.iter().map(|s| (*s).to_owned()).collect(),
            }
        }
    }

    impl CounterpartyCacheView for MockCacheView {
        fn has_resolved(&self, home_domain: &str) -> bool {
            self.resolved.contains(home_domain)
        }
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    /// Criterion passes when the on-chain home_domain is in the cache.
    #[test]
    #[serial_test::serial]
    fn passes_when_home_domain_resolved_in_cache() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = HomeDomainResolvedCriterion::new();
        let tool = make_tool();
        let profile = make_profile();
        let args = serde_json::Value::Null;
        let store = PolicyStateStore::new();
        let identity = MockIdentityView {
            home_domain: Some("circle.com".to_owned()),
        };
        let cache = MockCacheView::with_domains(&["circle.com"]);

        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_identity_view(&identity)
            .with_counterparty_cache(&cache);

        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "expected pass when home_domain is cached, got: {result:?}"
        );
    }

    /// Criterion denies when the on-chain home_domain is NOT in the cache.
    #[test]
    #[serial_test::serial]
    fn denies_when_home_domain_not_in_cache() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = HomeDomainResolvedCriterion::new();
        let tool = make_tool();
        let profile = make_profile();
        let args = serde_json::Value::Null;
        let store = PolicyStateStore::new();
        let identity = MockIdentityView {
            home_domain: Some("unknown.example".to_owned()),
        };
        let cache = MockCacheView::with_domains(&["circle.com"]);

        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_identity_view(&identity)
            .with_counterparty_cache(&cache);

        let result = criterion.evaluate(&ctx).unwrap();
        match result {
            Some(DenyReason::HomeDomainNotResolved { home_domain }) => {
                assert_eq!(
                    home_domain, "unknown.example",
                    "deny must carry the unresolved home_domain"
                );
            }
            other => panic!("expected HomeDomainNotResolved, got: {other:?}"),
        }
    }

    /// Criterion passes when the account has no home_domain on-chain.
    ///
    /// An account without a home_domain cannot have a stellar.toml binding;
    /// the criterion must pass unconditionally rather than denying.
    #[test]
    #[serial_test::serial]
    fn passes_when_no_home_domain_on_chain() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = HomeDomainResolvedCriterion::new();
        let tool = make_tool();
        let profile = make_profile();
        let args = serde_json::Value::Null;
        let store = PolicyStateStore::new();
        let identity = MockIdentityView { home_domain: None };
        // No cache needed because home_domain is absent.
        let cache = MockCacheView::with_domains(&[]);

        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_identity_view(&identity)
            .with_counterparty_cache(&cache);

        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "expected pass when no home_domain, got: {result:?}"
        );
    }

    /// Criterion returns CriterionEvaluationFailed (fail-closed) when
    /// counterparty_cache is absent but a home_domain is present.
    #[test]
    #[serial_test::serial]
    fn fails_closed_when_cache_absent_with_home_domain() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = HomeDomainResolvedCriterion::new();
        let tool = make_tool();
        let profile = make_profile();
        let args = serde_json::Value::Null;
        let store = PolicyStateStore::new();
        let identity = MockIdentityView {
            home_domain: Some("circle.com".to_owned()),
        };

        // No .with_counterparty_cache() call: ctx.counterparty_cache is None.
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_identity_view(&identity);

        let result = criterion.evaluate(&ctx);
        match result {
            Err(PolicyError::CriterionEvaluationFailed { detail }) => {
                assert!(
                    detail.contains("home_domain_resolved criterion"),
                    "expected criterion detail, got: {detail}"
                );
                assert!(
                    detail.contains("stellar_pay"),
                    "expected tool name in detail, got: {detail}"
                );
            }
            other => panic!("expected CriterionEvaluationFailed, got: {other:?}"),
        }
    }

    /// Criterion returns CriterionEvaluationFailed (fail-closed) when
    /// identity_view is absent.
    #[test]
    #[serial_test::serial]
    fn fails_closed_when_identity_view_absent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = HomeDomainResolvedCriterion::new();
        let tool = make_tool();
        let profile = make_profile();
        let args = serde_json::Value::Null;
        let store = PolicyStateStore::new();
        let cache = MockCacheView::with_domains(&["circle.com"]);

        // No .with_identity_view() call: ctx.identity_view is None.
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_counterparty_cache(&cache);

        let result = criterion.evaluate(&ctx);
        match result {
            Err(PolicyError::CriterionEvaluationFailed { detail }) => {
                assert!(
                    detail.contains("identity_view was not populated"),
                    "expected identity_view detail, got: {detail}"
                );
                assert!(
                    detail.contains("stellar_pay"),
                    "expected tool name in detail, got: {detail}"
                );
            }
            other => panic!("expected CriterionEvaluationFailed, got: {other:?}"),
        }
    }

    /// `Default` impl matches `new()`.
    #[test]
    fn default_impl_matches_new() {
        let c1 = HomeDomainResolvedCriterion::new();
        let c2 = HomeDomainResolvedCriterion;
        assert_eq!(c1.kind(), c2.kind());
    }
}
