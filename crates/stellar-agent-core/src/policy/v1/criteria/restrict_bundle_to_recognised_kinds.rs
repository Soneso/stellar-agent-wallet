//! Refusal of bundles with unrecognized inner calls.
//!
//! ```toml
//! { kind = "restrict_bundle_to_recognised_kinds", enabled = true }
//! ```

use crate::policy::v1::EvalContext;
use crate::policy::v1::bundle::InnerOpDescriptor;
use crate::policy::v1::criteria::Criterion;
use crate::policy::{DenyReason, PolicyError};

/// Denies a bundle that holds a [`InnerOpDescriptor::Generic`] inner.
///
/// [`crate::policy::v1::bundle::decompose_bundle_calls`] recognizes only token
/// `transfer` calls. Any other call is `Generic`, and the wallet cannot tell
/// whether it moves tokens. A single call has no bundle and passes.
///
/// A rule with a value-summing bundle cap applies the same refusal without this
/// criterion; see [`crate::policy::v1::PolicyEngineV1::evaluate_bundle`].
#[derive(Debug)]
pub struct RestrictBundleToRecognisedKindsCriterion {
    /// `false` switches this criterion off, but not the refusal that a
    /// value-summing bundle cap applies.
    pub enabled: bool,
}

impl Criterion for RestrictBundleToRecognisedKindsCriterion {
    fn kind(&self) -> &'static str {
        "restrict_bundle_to_recognised_kinds"
    }

    /// `true`: the check covers all inners.
    fn is_bundle_level(&self) -> bool {
        true
    }

    /// Returns [`DenyReason::BundleContainsGenericKind`] with the index of the
    /// first generic inner.
    ///
    /// # Errors
    ///
    /// Never returns an error.
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        if !self.enabled {
            return Ok(None);
        }

        let Some(view) = ctx.bundle else {
            return Ok(None);
        };

        Ok(first_generic_inner_denial(view.inners))
    }
}

/// Returns the denial for the first `Generic` inner, or `None` when every inner
/// is recognized.
pub(in crate::policy::v1) fn first_generic_inner_denial(
    inners: &[InnerOpDescriptor],
) -> Option<DenyReason> {
    inners
        .iter()
        .position(|inner| matches!(inner, InnerOpDescriptor::Generic { .. }))
        .map(|idx| DenyReason::BundleContainsGenericKind {
            inner_index: u32::try_from(idx).unwrap_or(u32::MAX),
        })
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
        generic_inner as make_generic_inner, make_bundle_ctx as make_ctx_with_bundle, make_profile,
        make_tool as make_named_tool,
    };
    use crate::policy::{DenyReason, ToolDescriptor};

    const ADDR_FROM: &str = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN";
    const ADDR_TO: &str = "GAYAB7BRFBAXDVIJQ4YKZM4N67M6XWUGUEFGQ23YVKSVP5KNYQVS3GL";

    fn make_tool() -> ToolDescriptor {
        make_named_tool("stellar_multicall")
    }

    fn generic_inner() -> InnerOpDescriptor {
        make_generic_inner("CSTRKEY", "unknown_fn")
    }

    fn token_transfer() -> InnerOpDescriptor {
        InnerOpDescriptor::TokenTransfer {
            asset: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            from: ADDR_FROM.to_owned(),
            to: ADDR_TO.to_owned(),
            amount: 1_000_000_000,
        }
    }

    /// Enabled with all `TokenTransfer` inners passes.
    #[test]
    #[serial_test::serial]
    fn enabled_all_token_transfer_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = vec![token_transfer(), token_transfer(), token_transfer()];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = RestrictBundleToRecognisedKindsCriterion { enabled: true };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        assert!(
            criterion.evaluate(&ctx).unwrap().is_none(),
            "enabled + all TokenTransfer must pass"
        );
    }

    /// Enabled with a `Generic` inner denies with its `inner_index`.
    #[test]
    #[serial_test::serial]
    fn enabled_with_generic_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = vec![token_transfer(), generic_inner(), token_transfer()];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = RestrictBundleToRecognisedKindsCriterion { enabled: true };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(
                result,
                Some(DenyReason::BundleContainsGenericKind { inner_index: 1 })
            ),
            "Generic at index 1 must produce BundleContainsGenericKind {{ inner_index: 1 }}"
        );
    }

    /// Disabled with `Generic` inners passes.
    #[test]
    #[serial_test::serial]
    fn disabled_with_generic_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = vec![generic_inner(), generic_inner()];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = RestrictBundleToRecognisedKindsCriterion { enabled: false };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        assert!(
            criterion.evaluate(&ctx).unwrap().is_none(),
            "disabled criterion must pass even with Generic inners"
        );
    }

    /// Reports the index of the FIRST Generic inner, not the last.
    #[test]
    #[serial_test::serial]
    fn reports_first_generic_index() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = vec![
            token_transfer(),
            token_transfer(),
            generic_inner(), // index 2
            generic_inner(), // index 3: should NOT be reported
        ];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = RestrictBundleToRecognisedKindsCriterion { enabled: true };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(
                result,
                Some(DenyReason::BundleContainsGenericKind { inner_index: 2 })
            ),
            "must report the first Generic inner (index 2)"
        );
    }
}
