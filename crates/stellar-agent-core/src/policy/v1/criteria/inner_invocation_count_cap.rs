//! Cap on the number of inner operations of a bundle.
//!
//! ```toml
//! { kind = "inner_invocation_count_cap", max_count = 50 }
//! ```

use crate::policy::v1::EvalContext;
use crate::policy::v1::criteria::Criterion;
use crate::policy::{DenyReason, PolicyError};

/// The most inner operations any bundle may hold.
///
/// [`crate::policy::v1::PolicyEngineV1::evaluate_bundle`] refuses a larger
/// bundle before it selects a rule, so a higher `max_count` has no effect.
pub const DEFAULT_INNER_INVOCATION_COUNT_CAP: u32 = 50;

/// Denies a bundle with more than `max_count` inner operations. A single call
/// has no bundle and passes.
#[derive(Debug)]
pub struct InnerInvocationCountCapCriterion {
    /// Maximum number of inner operations permitted per bundle.
    pub max_count: u32,
}

impl Criterion for InnerInvocationCountCapCriterion {
    fn kind(&self) -> &'static str {
        "inner_invocation_count_cap"
    }

    /// `true`: the cap applies to the number of inners.
    fn is_bundle_level(&self) -> bool {
        true
    }

    /// Returns [`DenyReason::InnerInvocationCountCapExceeded`] for a larger
    /// bundle.
    ///
    /// # Errors
    ///
    /// Never returns an error.
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        let Some(view) = ctx.bundle else {
            return Ok(None);
        };

        let count = u32::try_from(view.inners.len()).unwrap_or(u32::MAX);
        if count > self.max_count {
            return Ok(Some(DenyReason::InnerInvocationCountCapExceeded {
                max: self.max_count,
                attempted: count,
            }));
        }

        Ok(None)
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
    use crate::policy::v1::bundle::{BundleStateOverlay, BundleView, InnerOpDescriptor};
    use crate::policy::v1::criteria::state_store::PolicyStateStore;
    use crate::policy::v1::criteria::test_fixtures::{
        generic_inner, make_bundle_ctx as make_ctx_with_bundle, make_profile,
        make_tool as make_named_tool,
    };
    use crate::policy::{DenyReason, ToolDescriptor};

    fn make_tool() -> ToolDescriptor {
        make_named_tool("stellar_multicall")
    }

    fn make_inners(count: usize) -> Vec<InnerOpDescriptor> {
        (0..count)
            .map(|_| generic_inner("C-strkey", "transfer"))
            .collect()
    }

    /// count=5 vs cap=50: should pass.
    #[test]
    #[serial_test::serial]
    fn count_under_cap_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = make_inners(5);
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = InnerInvocationCountCapCriterion { max_count: 50 };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(result.is_none(), "5 inners vs cap=50 must pass");
    }

    /// count=51 vs cap=50: should deny.
    #[test]
    #[serial_test::serial]
    fn count_over_cap_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = make_inners(51);
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = InnerInvocationCountCapCriterion { max_count: 50 };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(
                result,
                Some(DenyReason::InnerInvocationCountCapExceeded {
                    max: 50,
                    attempted: 51
                })
            ),
            "51 inners vs cap=50 must deny with InnerInvocationCountCapExceeded"
        );
    }

    /// single-tx path (bundle=None) passes regardless of max_count.
    #[test]
    #[serial_test::serial]
    fn single_tx_path_bundle_none_always_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        // Even with a very low cap, bundle=None must pass.
        let criterion = InnerInvocationCountCapCriterion { max_count: 0 };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, None);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "bundle=None must always pass inner_invocation_count_cap"
        );
    }

    /// Exact cap boundary (count == max_count) must pass.
    #[test]
    #[serial_test::serial]
    fn count_exactly_at_cap_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = make_inners(50);
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = InnerInvocationCountCapCriterion { max_count: 50 };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "count == max_count must be allowed (strict > boundary)"
        );
    }
}
