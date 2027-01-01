//! Bundle aggregate amount cap criterion.
//!
//! # TOML shape
//!
//! ```toml
//! # One asset:
//! { kind = "bundle_aggregate_cap", asset = "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN", max_amount = "50000000000" }
//!
//! # All assets together:
//! { kind = "bundle_aggregate_cap", max_amount = "100000000000" }
//! ```
//!
//! `max_amount` is a decimal string because it is an `i128` and a TOML integer
//! holds only the `i64` range.

use crate::policy::v1::EvalContext;
use crate::policy::v1::bundle::InnerOpDescriptor;
use crate::policy::v1::criteria::Criterion;
use crate::policy::{DenyReason, PolicyError};

/// Caps the total amount that the token transfers of one bundle move.
///
/// A single call has no bundle and passes. A [`InnerOpDescriptor::Generic`]
/// inner adds nothing to the sum, although it may move tokens on chain.
/// [`crate::policy::v1::PolicyEngineV1::evaluate_bundle`] therefore refuses a
/// bundle with a generic inner under any rule that carries this cap.
#[derive(Debug)]
pub struct BundleAggregateCapCriterion {
    /// The asset that counts: a native alias, `CODE:GISSUER`, or a contract
    /// address. `None` adds the raw amounts of all assets, whatever their
    /// units.
    pub asset: Option<String>,
    /// Maximum aggregate transfer amount (`i128`; same scale as
    /// [`InnerOpDescriptor::TokenTransfer::amount`]).
    pub max_amount: i128,
}

impl Criterion for BundleAggregateCapCriterion {
    fn kind(&self) -> &'static str {
        "bundle_aggregate_cap"
    }

    /// `true`: the sum needs every inner of the bundle.
    fn is_bundle_level(&self) -> bool {
        true
    }

    /// Returns [`DenyReason::BundleAggregateCapExceeded`] when the matching
    /// transfers sum to more than `max_amount`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] when the sum does not
    /// fit `i128`.
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        let Some(view) = ctx.bundle else {
            return Ok(None);
        };

        let mut sum: Option<i128> = Some(0);
        for descriptor in view.inners {
            if let InnerOpDescriptor::TokenTransfer { asset, amount, .. } = descriptor {
                let matches_asset = self.asset.as_deref().is_none_or(|configured_asset| {
                    crate::policy::v1::asset_equivalence::assets_equivalent(
                        configured_asset,
                        asset,
                        &ctx.profile.network_passphrase,
                    )
                });

                if matches_asset {
                    sum = sum.and_then(|s| s.checked_add(*amount));
                }
            }
        }

        match sum {
            None => Err(PolicyError::CriterionEvaluationFailed {
                detail: "bundle_aggregate_cap: i128 sum overflow".into(),
            }),
            Some(s) if s > self.max_amount => Ok(Some(DenyReason::BundleAggregateCapExceeded {
                asset: self.asset.clone(),
                max: self.max_amount,
                sum: s,
            })),
            _ => Ok(None),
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
    use crate::policy::DenyReason;
    use crate::policy::v1::bundle::{BundleStateOverlay, BundleView, InnerOpDescriptor};
    use crate::policy::v1::criteria::state_store::PolicyStateStore;
    use crate::policy::v1::criteria::test_fixtures::{
        USDC_ASSET, make_bundle_ctx as make_ctx_with_bundle, make_profile,
        make_tool as make_named_tool, token_transfer,
    };

    const EURC_ASSET: &str = "EURC:GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP";

    fn make_tool() -> crate::policy::ToolDescriptor {
        make_named_tool("stellar_multicall")
    }

    /// Bundle with sum under cap passes.
    #[test]
    #[serial_test::serial]
    fn sum_under_cap_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = vec![
            token_transfer(USDC_ASSET, 30_000_000_000),
            token_transfer(USDC_ASSET, 20_000_000_000),
        ];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = BundleAggregateCapCriterion {
            asset: Some(USDC_ASSET.into()),
            max_amount: 100_000_000_000,
        };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        assert!(
            criterion.evaluate(&ctx).unwrap().is_none(),
            "sum=50_000_000_000 vs cap=100_000_000_000 must pass"
        );
    }

    /// Bundle with sum exactly at cap passes (strict > boundary).
    #[test]
    #[serial_test::serial]
    fn sum_exactly_at_cap_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = vec![token_transfer(USDC_ASSET, 100_000_000_000)];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = BundleAggregateCapCriterion {
            asset: Some(USDC_ASSET.into()),
            max_amount: 100_000_000_000,
        };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        assert!(
            criterion.evaluate(&ctx).unwrap().is_none(),
            "sum == max_amount must be allowed"
        );
    }

    /// Bundle with sum over cap denies.
    #[test]
    #[serial_test::serial]
    fn sum_over_cap_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = vec![
            token_transfer(USDC_ASSET, 60_000_000_000),
            token_transfer(USDC_ASSET, 60_000_000_000),
        ];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = BundleAggregateCapCriterion {
            asset: Some(USDC_ASSET.into()),
            max_amount: 100_000_000_000,
        };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::BundleAggregateCapExceeded { sum, .. }) if sum == 120_000_000_000),
            "sum=120_000_000_000 vs cap=100_000_000_000 must deny"
        );
    }

    /// Asset filter: different asset is not counted.
    #[test]
    #[serial_test::serial]
    fn asset_filter_excludes_other_assets() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = vec![
            token_transfer(USDC_ASSET, 200_000_000_000), // way over cap
            token_transfer(EURC_ASSET, 1_000),           // different asset
        ];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        // Cap configured only for EURC.
        let criterion = BundleAggregateCapCriterion {
            asset: Some(EURC_ASSET.into()),
            max_amount: 100_000_000_000,
        };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        assert!(
            criterion.evaluate(&ctx).unwrap().is_none(),
            "USDC inners must not count toward EURC cap"
        );
    }

    /// Cross-asset cap (None) sums all TokenTransfer inners.
    #[test]
    #[serial_test::serial]
    fn cross_asset_cap_sums_all_transfer_inners() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = vec![
            token_transfer(USDC_ASSET, 60_000_000_000),
            token_transfer(EURC_ASSET, 60_000_000_000),
        ];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = BundleAggregateCapCriterion {
            asset: None, // cross-asset
            max_amount: 100_000_000_000,
        };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(
                result,
                Some(DenyReason::BundleAggregateCapExceeded { asset: None, .. })
            ),
            "cross-asset sum=120_000_000_000 must deny"
        );
    }

    /// Single-tx path (bundle=None) passes unconditionally.
    #[test]
    #[serial_test::serial]
    fn single_tx_bundle_none_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let criterion = BundleAggregateCapCriterion {
            asset: None,
            max_amount: 0, // cap=0: refuses positive matching amounts
        };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, None);
        assert!(
            criterion.evaluate(&ctx).unwrap().is_none(),
            "bundle=None must always pass"
        );
    }

    /// Generic inners are not counted toward the cap.
    #[test]
    #[serial_test::serial]
    fn generic_inners_not_counted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = vec![InnerOpDescriptor::Generic {
            target: "CSTRKEY".into(),
            fn_name: "unknown".into(),
        }];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = BundleAggregateCapCriterion {
            asset: None,
            max_amount: 0, // would deny if Generic counted
        };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        assert!(
            criterion.evaluate(&ctx).unwrap().is_none(),
            "Generic inners must not be counted toward aggregate cap"
        );
    }

    /// i128 overflow in sum returns CriterionEvaluationFailed.
    #[test]
    #[serial_test::serial]
    fn i128_overflow_returns_criterion_evaluation_failed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let inners = vec![
            token_transfer(USDC_ASSET, i128::MAX),
            token_transfer(USDC_ASSET, 1),
        ];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let criterion = BundleAggregateCapCriterion {
            asset: Some(USDC_ASSET.into()),
            max_amount: i128::MAX,
        };

        let ctx = make_ctx_with_bundle(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Err(PolicyError::CriterionEvaluationFailed { ref detail }) if detail.contains("overflow")),
            "i128 overflow must return CriterionEvaluationFailed, got {result:?}"
        );
    }
}
