//! Rate-limit criterion (calls per rolling window).
//!
//! ```toml
//! { kind = "rate_limit", window = "1m", max_calls = 5 }
//! ```

use crate::policy::v1::EvalContext;
use crate::policy::v1::bundle::{BundleStateOverlay, InnerOpDescriptor};
use crate::policy::v1::criteria::Criterion;
use crate::policy::v1::criteria::descriptor::{BucketDescriptor, BucketKind};
use crate::policy::v1::criteria::per_period_cap::Window;
use crate::policy::v1::criteria::state_store::{StateKey, WindowEntry, WindowLimit};
use crate::policy::{DenyReason, PolicyError};

/// Caps the number of calls within a rolling window, whatever they do.
///
/// The count is not kept per rule or tool. All rate limits of a profile with
/// the same window read one count, and each compares it with its own
/// `max_calls`.
///
/// In a bundle every inner counts as one call, but this criterion does not
/// record a confirmed bundle. A rule for bundles also needs
/// [`super::BundleRateLimitCriterion`], or later calls do not see the bundle's
/// calls.
#[derive(Debug, Clone)]
pub struct RateLimitCriterion {
    /// Rolling window duration.
    window: Window,
    /// Maximum calls per window, the current call included.
    max_calls: u32,
}

impl RateLimitCriterion {
    /// Constructs a limit of `max_calls` within `window`.
    #[must_use]
    pub fn new(window: Window, max_calls: u32) -> Self {
        Self { window, max_calls }
    }

    /// Returns the configured maximum calls per window.
    #[must_use]
    pub fn max_calls(&self) -> u32 {
        self.max_calls
    }

    /// The limit that every recorded entry carries, so the durable reservation
    /// write repeats the comparison of `evaluate`.
    fn window_limit(&self) -> WindowLimit {
        WindowLimit::Count {
            window: self.window.label().to_owned(),
            max_calls: self.max_calls,
        }
    }

    /// The key of the profile's shared call count. The fixed bucket keeps calls
    /// apart from the amounts of an asset.
    fn state_key(&self, profile_name: &str) -> StateKey {
        StateKey::new(profile_name, 1, "rate_limit", self.window.as_secs())
    }
}

impl Criterion for RateLimitCriterion {
    fn windowed(&self) -> bool {
        true
    }

    fn descriptors(&self) -> Vec<BucketDescriptor> {
        vec![BucketDescriptor::calls(
            BucketKind::Calls,
            self.max_calls,
            self.window.label(),
            &self.state_key(""),
        )]
    }

    fn kind(&self) -> &'static str {
        "rate_limit"
    }

    /// Returns [`DenyReason::RateLimitExceeded`] when the recorded calls and
    /// the earlier inners of the bundle already reach `max_calls`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] when the state store
    /// fails, for example on clock skew.
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        let now_ms = ctx.now_ms;
        let state_key = self.state_key(ctx.profile_name);

        let (_, calls_in_window_recorded) = ctx
            .state_store
            .query_window(&state_key, now_ms)
            .map_err(|e| PolicyError::CriterionEvaluationFailed {
                detail: format!("rate_limit: state store error: {e}"),
            })?;

        let bundle_accumulated_calls: i128 = ctx
            .bundle
            .map(|view| view.overlay.get(&state_key))
            .unwrap_or(0);

        let calls_in_window = calls_in_window_recorded
            .saturating_add(u32::try_from(bundle_accumulated_calls.max(0)).unwrap_or(u32::MAX));

        if calls_in_window >= self.max_calls {
            return Ok(Some(DenyReason::RateLimitExceeded {
                window: self.window.label().to_owned(),
                max_calls: self.max_calls,
                calls_in_window,
            }));
        }

        Ok(None)
    }

    /// Counts the inner as one call, whatever its kind.
    fn accumulate_overlay(
        &self,
        ctx: &EvalContext<'_>,
        _inner: &InnerOpDescriptor,
        overlay: &mut BundleStateOverlay,
    ) {
        let state_key = self.state_key(ctx.profile_name);
        overlay.accumulate(state_key, 1);
    }

    /// Records one entry of weight 1 for a single call, also for a call that
    /// moves no value.
    fn record_confirmed(&self, ctx: &EvalContext<'_>) -> Result<Vec<WindowEntry>, PolicyError> {
        let entry = self.size(ctx, ctx.now_ms)?;
        super::append_window_entry(ctx, entry, self.kind())
    }

    fn size(&self, ctx: &EvalContext<'_>, now_ms: u64) -> Result<Option<WindowEntry>, PolicyError> {
        // [`super::BundleRateLimitCriterion`] records the inners of a bundle.
        // Recording them here too would count them twice under a rule with both
        // criteria.
        if ctx.bundle.is_some() {
            return Ok(None);
        }
        let state_key = self.state_key(ctx.profile_name);
        Ok(Some(WindowEntry::new(
            state_key,
            now_ms,
            1,
            self.window_limit(),
        )))
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use serde_json::json;
    use serial_test::serial;

    use super::*;
    use crate::policy::v1::criteria::state_store::PolicyStateStore;
    use crate::policy::v1::criteria::test_fixtures::{
        TEST_NOW_MS, make_base_ctx as make_ctx, make_bundle_ctx, make_profile, make_tool,
    };

    fn now_ms() -> u64 {
        TEST_NOW_MS
    }

    #[test]
    #[serial]
    fn zero_calls_in_window_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1m").unwrap();
        let criterion = RateLimitCriterion::new(w, 5);
        let args = json!({});
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(result.is_none(), "no previous calls should be allowed");
    }

    #[test]
    #[serial]
    fn calls_below_cap_minus_one_allows() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1m").unwrap();
        let criterion = RateLimitCriterion::new(w, 5);
        let key = StateKey::new("alice", 1, "rate_limit", w.as_secs());
        let t = now_ms() - 1_000;
        // 4 calls already recorded → 5th call is within limit (4 < 5).
        for _ in 0..4 {
            store.append(&key, t, 1).unwrap();
        }
        let args = json!({});
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(result.is_none(), "4 calls should be under a 5-call cap");
    }

    #[test]
    #[serial]
    fn calls_at_cap_denies_next_call() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1m").unwrap();
        let criterion = RateLimitCriterion::new(w, 5);
        let key = StateKey::new("alice", 1, "rate_limit", w.as_secs());
        let t = now_ms() - 1_000;
        // 5 calls already recorded → the 6th call would exceed the cap.
        for _ in 0..5 {
            store.append(&key, t, 1).unwrap();
        }
        let args = json!({});
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::RateLimitExceeded { .. })),
            "5 calls already in window should deny the next call"
        );
    }

    #[test]
    #[serial]
    fn expired_entries_are_evicted_before_count() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1m").unwrap();
        let criterion = RateLimitCriterion::new(w, 3);
        let key = StateKey::new("alice", 1, "rate_limit", w.as_secs());

        // Insert 3 old calls outside the window.
        let ancient = now_ms().saturating_sub(120_000); // 2 minutes ago
        for _ in 0..3 {
            store.append(&key, ancient, 1).unwrap();
        }
        // 1 recent call inside the window.
        store.append(&key, now_ms() - 1_000, 1).unwrap();

        let args = json!({});
        let ctx = make_ctx(&tool, &profile, &args, &store);
        // Only 1 recent call; 2 more allowed.
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "ancient entries should be evicted; 1 recent call should be under a 3-call cap"
        );
    }

    #[test]
    #[serial]
    fn clock_skew_over_30s_returns_evaluation_failed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1m").unwrap();
        let criterion = RateLimitCriterion::new(w, 5);
        let key = StateKey::new("alice", 1, "rate_limit", w.as_secs());
        // Insert a future entry with clock skew > 30 seconds.
        store
            .append_pending(
                &key,
                now_ms()
                    + crate::policy::v1::criteria::state_store::CLOCK_SKEW_TOLERANCE_MS
                    + 1_000,
                1,
            )
            .unwrap();
        let args = json!({});
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Err(PolicyError::CriterionEvaluationFailed { .. })),
            "clock skew > 30s should return CriterionEvaluationFailed"
        );
    }

    // ── Overlay tests ─────────────────────────────────────────────────────────

    /// Bundle path with non-zero overlay adds accumulated call count to the
    /// window total.
    #[test]
    #[serial]
    fn evaluate_with_bundle_overlay_accumulated_calls_added_to_window() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::bundle::{BundleStateOverlay, BundleView};

        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1m").unwrap();
        let criterion = RateLimitCriterion::new(w, 5);
        let rate_key = StateKey::new("alice", 1, "rate_limit", w.as_secs());
        let t = now_ms() - 1_000;
        // 3 calls recorded in the state store.
        for _ in 0..3 {
            store.append(&rate_key, t, 1).unwrap();
        }

        // Overlay simulates 2 calls already approved in earlier bundle inners.
        let mut overlay = BundleStateOverlay::default();
        // The overlay uses rate_limit key with i128 count.
        overlay.accumulate(rate_key.clone(), 2);
        let inners: Vec<crate::policy::v1::bundle::InnerOpDescriptor> = vec![];
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };

        // Effective calls = 3 (recorded) + 2 (overlay) = 5 >= 5 cap → deny.
        let args = json!({});
        let ctx = make_bundle_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(
                result,
                Some(DenyReason::RateLimitExceeded {
                    calls_in_window: 5,
                    ..
                })
            ),
            "3 recorded + 2 overlay = 5 >= 5 cap must deny"
        );
    }
}
