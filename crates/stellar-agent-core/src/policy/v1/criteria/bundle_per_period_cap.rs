//! Per-period amount cap over the inners of a bundle.
//!
//! ```toml
//! { kind = "bundle_per_period_cap", asset = "native", window = "1h", max_stroops = 10_000_000_000 }
//! ```
//!
//! [`Window::parse`] lists the `window` values.

use crate::policy::v1::EvalContext;
use crate::policy::v1::asset_equivalence::assets_equivalent;
use crate::policy::v1::bundle::InnerOpDescriptor;
use crate::policy::v1::criteria::Criterion;
use crate::policy::v1::criteria::descriptor::{BucketDescriptor, BucketKind};
use crate::policy::v1::criteria::per_period_cap::Window;
use crate::policy::v1::criteria::state_store::{StateKey, WindowEntry, WindowLimit};
use crate::policy::v1::loader::ScopeId;
use crate::policy::v1::value::asset_normalise;
use crate::policy::{DenyReason, PolicyError};

/// Caps the amount of one asset that a bundle and the recorded usage of the
/// rolling window move together.
///
/// A single call has no bundle and passes. A `Generic` inner adds nothing to
/// the sum, although it may move tokens on chain.
/// [`crate::policy::v1::PolicyEngineV1::evaluate_bundle`] therefore refuses a
/// bundle with a generic inner under any rule that carries this cap.
#[derive(Debug, Clone)]
pub struct BundlePerPeriodCapCriterion {
    /// A native alias, `"CODE:GISSUER"`, or a contract address.
    asset: String,
    /// Rolling window duration.
    window: Window,
    /// Maximum for the recorded usage plus the bundle, in stroops.
    max_stroops: i128,
}

impl BundlePerPeriodCapCriterion {
    /// Constructs a cap of `max_stroops` for `asset` within `window`.
    #[must_use]
    pub fn new(asset: String, window: Window, max_stroops: i128) -> Self {
        Self {
            asset,
            window,
            max_stroops,
        }
    }

    /// The limit that every recorded entry carries, so the durable reservation
    /// write repeats the comparison of `evaluate`.
    fn window_limit(&self) -> WindowLimit {
        WindowLimit::Amount {
            asset: self.asset.clone(),
            window: self.window.label().to_owned(),
            max_stroops: self.max_stroops,
        }
    }

    fn overflow_refusal(&self) -> DenyReason {
        DenyReason::PerPeriodCapOverflow {
            asset: self.asset.clone(),
            window: self.window.label().to_owned(),
            max_stroops: self.max_stroops,
        }
    }

    /// Returns the configured maximum stroops per window.
    #[must_use]
    pub fn max_stroops(&self) -> i128 {
        self.max_stroops
    }

    /// The key of [`super::PerPeriodCapCriterion`] for the same asset spelling
    /// and window, so single calls and bundles share one usage.
    fn state_key(&self, profile_name: &str) -> StateKey {
        StateKey::new(
            profile_name,
            ScopeId::AllProfiles.specificity(),
            &asset_normalise(&self.asset),
            self.window.as_secs(),
        )
    }
}

impl Criterion for BundlePerPeriodCapCriterion {
    fn windowed(&self) -> bool {
        true
    }

    fn descriptors(&self) -> Vec<BucketDescriptor> {
        vec![BucketDescriptor::accumulating(
            BucketKind::BundlePeriod,
            &self.asset,
            self.max_stroops,
            Some(self.window.label()),
            &self.state_key(""),
        )]
    }

    fn kind(&self) -> &'static str {
        "bundle_per_period_cap"
    }

    /// `true`: the cap applies to the running sum over all inners.
    fn is_bundle_level(&self) -> bool {
        true
    }

    /// Adds the matching transfers to the recorded usage, in order.
    ///
    /// The first inner that exceeds the cap returns
    /// [`DenyReason::BundleDenied`] with its index around
    /// [`DenyReason::PerPeriodCapExceeded`]. Recorded usage that does not fit
    /// `i128` returns `BundleDenied` at index 0 around
    /// [`DenyReason::PerPeriodCapOverflow`], which omits the usage.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] when the state store
    /// fails for another reason, such as clock skew.
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        let Some(view) = ctx.bundle else {
            return Ok(None);
        };

        let now_ms = ctx.now_ms;

        let state_key = self.state_key(ctx.profile_name);

        let period_used_recorded = match ctx.state_store.query_window(&state_key, now_ms) {
            Ok((amount, _)) => amount,
            Err(super::state_store::StateStoreError::SumOverflow) => {
                return Ok(Some(DenyReason::BundleDenied {
                    inner_index: 0,
                    deny_reason: Box::new(self.overflow_refusal()),
                }));
            }
            Err(e) => {
                return Err(PolicyError::CriterionEvaluationFailed {
                    detail: format!("bundle_per_period_cap: state store error: {e}"),
                });
            }
        };

        // The recorded usage plus every earlier matching inner; each earlier
        // check proved that it fits.
        let mut period_used = period_used_recorded;

        for (idx, inner) in view.inners.iter().enumerate() {
            let InnerOpDescriptor::TokenTransfer { asset, amount, .. } = inner else {
                continue;
            };

            if !assets_equivalent(asset, &self.asset, &ctx.profile.network_passphrase) {
                continue;
            }

            let inner_stroops = *amount;

            match period_used
                .checked_add(inner_stroops)
                .filter(|sum| *sum <= self.max_stroops)
            {
                Some(sum) => period_used = sum,
                None => {
                    return Ok(Some(DenyReason::BundleDenied {
                        inner_index: u32::try_from(idx).unwrap_or(u32::MAX),
                        deny_reason: Box::new(DenyReason::PerPeriodCapExceeded {
                            asset: self.asset.clone(),
                            window: self.window.label().to_owned(),
                            max_stroops: self.max_stroops,
                            attempted_stroops: inner_stroops,
                            period_used_stroops: period_used,
                        }),
                    }));
                }
            }
        }

        Ok(None)
    }

    /// Appends one entry for each matching transfer of the bundle. A single
    /// call records nothing.
    fn record_confirmed(&self, ctx: &EvalContext<'_>) -> Result<Vec<WindowEntry>, PolicyError> {
        let Some(view) = ctx.bundle else {
            return Ok(Vec::new());
        };

        let now_ms = ctx.now_ms;
        let state_key = self.state_key(ctx.profile_name);

        let mut recorded = Vec::new();
        for inner in view.inners {
            let InnerOpDescriptor::TokenTransfer { asset, amount, .. } = inner else {
                continue;
            };
            if !assets_equivalent(asset, &self.asset, &ctx.profile.network_passphrase) {
                continue;
            }
            ctx.state_store
                .append(&state_key, now_ms, *amount)
                .map_err(|e| PolicyError::CriterionEvaluationFailed {
                    detail: format!(
                        "bundle_per_period_cap: record_confirmed state store error: {e}"
                    ),
                })?;
            recorded.push(WindowEntry::new(
                state_key.clone(),
                now_ms,
                *amount,
                self.window_limit(),
            ));
        }
        Ok(recorded)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use serial_test::serial;

    use super::*;
    use crate::policy::v1::bundle::{BundleStateOverlay, BundleView, InnerOpDescriptor};
    use crate::policy::v1::criteria::state_store::PolicyStateStore;
    use crate::policy::v1::criteria::test_fixtures::{
        TEST_NOW_MS, USDC_ASSET, make_bundle_ctx, make_profile, make_tool as make_named_tool,
        token_transfer,
    };
    use crate::policy::{DenyReason, ToolDescriptor};
    use crate::profile::schema::Profile;

    fn make_tool() -> ToolDescriptor {
        make_named_tool("wallet_multicall")
    }

    fn token_transfer_native(amount: i128) -> InnerOpDescriptor {
        token_transfer("native", amount)
    }

    fn token_transfer_usdc(amount: i128) -> InnerOpDescriptor {
        token_transfer(USDC_ASSET, amount)
    }

    fn now_ms() -> u64 {
        TEST_NOW_MS
    }

    fn make_ctx_with_bundle<'a>(
        tool: &'a ToolDescriptor,
        profile: &'a Profile,
        store: &'a PolicyStateStore,
        view: Option<&'a BundleView<'a>>,
    ) -> EvalContext<'a> {
        make_bundle_ctx(tool, profile, &serde_json::Value::Null, store, view)
    }

    // ── single-tx path passes unconditionally ────────────────────────────

    /// Single-tx path (bundle=None) passes even with cap=0.
    #[test]
    #[serial]
    fn single_tx_bundle_none_always_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1h").unwrap();
        let c = BundlePerPeriodCapCriterion::new("native".into(), w, 0);
        let ctx = make_ctx_with_bundle(&tool, &profile, &store, None);
        assert!(
            c.evaluate(&ctx).unwrap().is_none(),
            "bundle=None must always pass"
        );
    }

    // ── empty bundle passes ──────────────────────────────────────────────

    /// Empty bundle passes (no inners).
    #[test]
    #[serial]
    fn empty_bundle_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1h").unwrap();
        let c = BundlePerPeriodCapCriterion::new("native".into(), w, 0);
        let inners: Vec<InnerOpDescriptor> = vec![];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let ctx = make_ctx_with_bundle(&tool, &profile, &store, Some(&view));
        assert!(
            c.evaluate(&ctx).unwrap().is_none(),
            "empty bundle must always pass"
        );
    }

    // ── 3 inners under cap passes ───────────────────────────────────────

    /// Three inners of 30 each (90 total) under a 100 cap passes.
    #[test]
    #[serial]
    fn three_inners_under_cap_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1h").unwrap();
        // cap = 100 units
        let c = BundlePerPeriodCapCriterion::new("native".into(), w, 1_000_000_000);
        let inners = vec![
            token_transfer_native(300_000_000), // 30
            token_transfer_native(300_000_000), // 30
            token_transfer_native(300_000_000), // 30 → total 90
        ];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let ctx = make_ctx_with_bundle(&tool, &profile, &store, Some(&view));
        assert!(
            c.evaluate(&ctx).unwrap().is_none(),
            "90 total vs 100 cap must pass"
        );
    }

    // ── 4th inner tips the cap ───────────────────────────────────────────

    /// Four inners of 30 each; 4th inner tips 100 cap at index 3.
    #[test]
    #[serial]
    fn fourth_inner_tips_cap_denied_at_index_3() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1h").unwrap();
        let c = BundlePerPeriodCapCriterion::new("native".into(), w, 1_000_000_000); // 100 XLM
        // 4 inners × 30 XLM = 120 total > 100 cap; inner 3 (0-based) tips it.
        let inners = vec![
            token_transfer_native(300_000_000), // 30 XLM (inner 0)
            token_transfer_native(300_000_000), // 30 XLM (inner 1)
            token_transfer_native(300_000_000), // 30 XLM (inner 2); running=90
            token_transfer_native(300_000_000), // 30 XLM (inner 3); 90+30=120 > 100 -> deny
        ];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let ctx = make_ctx_with_bundle(&tool, &profile, &store, Some(&view));
        let result = c.evaluate(&ctx).unwrap();
        assert!(
            matches!(
                result,
                Some(DenyReason::BundleDenied {
                    inner_index: 3,
                    ref deny_reason,
                }) if matches!(
                    deny_reason.as_ref(),
                    DenyReason::PerPeriodCapExceeded {
                        attempted_stroops: 300_000_000,
                        period_used_stroops: 900_000_000,
                        max_stroops: 1_000_000_000,
                        ..
                    }
                )
            ),
            "inner 3 must be denied; got {result:?}"
        );
    }

    // ── period_used from state store adds to bundle running sum ──────────

    /// Pre-seeded 70 units in state store; 2 inners of 20 each.
    /// Inner 0: 70+20=90 ≤ 100 → pass.
    /// Inner 1: 70+20+20=110 > 100 → deny at index 1.
    #[test]
    #[serial]
    fn period_used_from_state_store_adds_to_bundle_total() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1h").unwrap();
        let c = BundlePerPeriodCapCriterion::new("native".into(), w, 1_000_000_000); // 100

        // Pre-seed 70 units recorded in the last hour.
        let key = StateKey::new("alice", 1, "native", 3_600);
        store.append(&key, now_ms() - 1_000, 700_000_000).unwrap();

        let inners = vec![
            token_transfer_native(200_000_000), // 20; 70+20=90 ≤ 100
            token_transfer_native(200_000_000), // 20; 70+20+20=110 > 100 → deny
        ];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let ctx = make_ctx_with_bundle(&tool, &profile, &store, Some(&view));
        let result = c.evaluate(&ctx).unwrap();
        assert!(
            matches!(
                result,
                Some(DenyReason::BundleDenied {
                    inner_index: 1,
                    ref deny_reason,
                }) if matches!(
                    deny_reason.as_ref(),
                    DenyReason::PerPeriodCapExceeded {
                        period_used_stroops: 900_000_000,
                        attempted_stroops: 200_000_000,
                        ..
                    }
                )
            ),
            "inner 1 must be denied with period_used=90; got {result:?}"
        );
    }

    /// Overflow refuses with the governing cap; exact-cap use succeeds.
    #[test]
    #[serial]
    fn overflowing_sums_refuse_with_the_bundle_period_cap() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let criterion = BundlePerPeriodCapCriterion::new(
            "native".into(),
            Window::parse("1h").unwrap(),
            i128::MAX,
        );
        for (case, recorded, amounts, offending_inner) in [
            ("stored history", vec![i128::MAX, 1], vec![0], Some(0)),
            ("inner sum", vec![], vec![i128::MAX, 1], Some(1)),
            ("recorded plus inner", vec![i128::MAX], vec![1], Some(0)),
            ("exact stored cap", vec![i128::MAX], vec![0], None),
            ("exact inner cap", vec![], vec![i128::MAX], None),
            ("exact combined cap", vec![i128::MAX - 2], vec![1, 1], None),
        ] {
            let store = PolicyStateStore::new();
            let inners: Vec<_> = amounts.into_iter().map(token_transfer_native).collect();
            let overlay = BundleStateOverlay::default();
            let view = BundleView {
                inners: &inners,
                overlay: &overlay,
            };
            let ctx = make_ctx_with_bundle(&tool, &profile, &store, Some(&view));
            let key = StateKey::new(ctx.profile_name, 1, "native", 3_600);
            for amount in recorded {
                store.append(&key, now_ms(), amount).unwrap();
            }
            let expected = offending_inner.map(|inner_index| DenyReason::BundleDenied {
                inner_index,
                deny_reason: Box::new(if case == "stored history" {
                    DenyReason::PerPeriodCapOverflow {
                        asset: "native".into(),
                        window: "1h".into(),
                        max_stroops: i128::MAX,
                    }
                } else {
                    DenyReason::PerPeriodCapExceeded {
                        asset: "native".into(),
                        window: "1h".into(),
                        max_stroops: i128::MAX,
                        attempted_stroops: 1,
                        period_used_stroops: i128::MAX,
                    }
                }),
            });
            let result = criterion.evaluate(&ctx);
            assert_eq!(result.as_ref().ok(), Some(&expected), "{case}: {result:?}");
            if let Some(DenyReason::BundleDenied { deny_reason, .. }) = result.unwrap() {
                assert_eq!(
                    deny_reason.wire_code(),
                    "policy.deny.per_period_cap_exceeded"
                );
            }
        }
    }

    // ── asset mismatch inners are skipped ────────────────────────────────

    /// Criterion configured for native; USDC inners are ignored.
    #[test]
    #[serial]
    fn asset_mismatch_inners_not_counted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1h").unwrap();
        let c = BundlePerPeriodCapCriterion::new("native".into(), w, 1_000_000_000); // 100 native
        // All USDC: over any amount, no native inners.
        let inners = vec![
            token_transfer_usdc(10_000_000_000),
            token_transfer_usdc(10_000_000_000),
        ];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let ctx = make_ctx_with_bundle(&tool, &profile, &store, Some(&view));
        assert!(
            c.evaluate(&ctx).unwrap().is_none(),
            "USDC inners must not count toward native cap"
        );
    }

    // ── generic inners are skipped ──────────────────────────────────────

    /// Generic (non-transfer) inners are not counted.
    #[test]
    #[serial]
    fn generic_inners_not_counted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1h").unwrap();
        let c = BundlePerPeriodCapCriterion::new("native".into(), w, 0); // cap=0 would deny
        let inners = vec![InnerOpDescriptor::Generic {
            target: "CSTRKEY".into(),
            fn_name: "something".into(),
        }];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let ctx = make_ctx_with_bundle(&tool, &profile, &store, Some(&view));
        assert!(
            c.evaluate(&ctx).unwrap().is_none(),
            "Generic inners must not trigger bundle_per_period_cap"
        );
    }

    // ── XLM and native normalise ────────────────────────────────────────

    /// Cap configured as "XLM" matches inners with asset "native".
    #[test]
    #[serial]
    fn xlm_configured_matches_native_inners() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool();
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let w = Window::parse("1h").unwrap();
        let c = BundlePerPeriodCapCriterion::new("XLM".into(), w, 1_000_000_000); // 100
        let inners = vec![
            token_transfer_native(600_000_000), // 60
            token_transfer_native(600_000_000), // 60 → total 120 > 100
        ];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let ctx = make_ctx_with_bundle(&tool, &profile, &store, Some(&view));
        let result = c.evaluate(&ctx).unwrap();
        assert!(
            matches!(
                result,
                Some(DenyReason::BundleDenied { inner_index: 1, .. })
            ),
            "XLM and native must normalise to the same asset; got {result:?}"
        );
    }
}
