//! Per-transaction approval threshold in stroops for one asset.
//!
//! ```toml
//! { kind = "approval_above", asset = "native", max_stroops = 500_0000000 }
//! ```
//!
//! The loader accepts this criterion only on `allow` rules, with a positive
//! threshold below every `per_tx_cap` on the same asset in that rule.

use crate::policy::v1::EvalContext;
use crate::policy::v1::criteria::Criterion;
use crate::policy::v1::criteria::per_tx_cap::{AssetDebitSum, checked_asset_debit_sum};
use crate::policy::v1::loader::DEFAULT_APPROVAL_TTL_SECONDS;
use crate::policy::{ApprovalRequest, Decision, DenyReason, PolicyError};

/// Requests approval when a call debits more of one asset than the threshold.
///
/// An amount equal to the threshold passes. A debit total that does not fit
/// `i128` also asks for approval, where [`super::PerTxCapCriterion`] denies.
/// Both share the amount extraction and its other refusals.
#[derive(Debug, Clone)]
pub struct ApprovalAboveCriterion {
    pub(in crate::policy::v1) asset: String,
    pub(in crate::policy::v1) max_stroops: i128,
}

impl ApprovalAboveCriterion {
    /// Constructs a threshold of `max_stroops` in the smallest unit of `asset`.
    ///
    /// `asset` is a native alias (`"native"` or `"XLM"`), a `"CODE:Gissuer"`
    /// asset, or a contract address (C-strkey).
    /// [`crate::policy::v1::asset_equivalence::assets_equivalent`] decides the
    /// match. This function does not check that `max_stroops` is positive; the
    /// policy loader does.
    #[must_use]
    pub fn new(asset: String, max_stroops: i128) -> Self {
        Self { asset, max_stroops }
    }
}

impl Criterion for ApprovalAboveCriterion {
    fn kind(&self) -> &'static str {
        "approval_above"
    }

    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        let overflow = DenyReason::ApprovalAboveOverflow {
            asset: self.asset.clone(),
            max_stroops: self.max_stroops,
        };
        let sum = match checked_asset_debit_sum(ctx, &self.asset, self.kind(), &overflow)? {
            AssetDebitSum::NotApplicable => return Ok(None),
            AssetDebitSum::Deny(reason) => return Ok(Some(reason)),
            AssetDebitSum::Amount(sum) => sum,
        };
        Ok(
            (sum > self.max_stroops).then(|| DenyReason::ApprovalAboveExceeded {
                asset: self.asset.clone(),
                max_stroops: self.max_stroops,
                attempted_stroops: sum,
            }),
        )
    }

    fn evaluate_decision(&self, ctx: &EvalContext<'_>) -> Result<Decision, PolicyError> {
        Ok(match self.evaluate(ctx)? {
            None => Decision::Allow,
            Some(DenyReason::ApprovalAboveExceeded {
                asset,
                max_stroops,
                attempted_stroops,
            }) => Decision::RequireApproval(
                ApprovalRequest::new(String::new(), DEFAULT_APPROVAL_TTL_SECONDS).with_reason(
                    format!(
                        "approval_above: {attempted_stroops} stroops of {asset} exceeds threshold {max_stroops} stroops"
                    ),
                ),
            ),
            Some(DenyReason::ApprovalAboveOverflow { asset, max_stroops }) => {
                Decision::RequireApproval(
                    ApprovalRequest::new(String::new(), DEFAULT_APPROVAL_TTL_SECONDS).with_reason(
                        format!(
                            "approval_above: the debit total of {asset} exceeds the representable amount and threshold {max_stroops} stroops"
                        ),
                    ),
                )
            }
            Some(reason) => Decision::Deny(reason),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]

    use super::*;
    use crate::policy::ToolValueKind;
    use crate::policy::v1::criteria::state_store::PolicyStateStore;
    use crate::policy::v1::criteria::test_fixtures::{
        make_derived_ctx, make_profile, make_tool_with_kind,
    };

    #[test]
    #[serial_test::serial]
    fn deny_only_threshold_and_decision_escalation_agree() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = ApprovalAboveCriterion::new("native".into(), 100);
        let tool = make_tool_with_kind("stellar_pay", ToolValueKind::MovesValue);
        let profile = make_profile();
        let store = PolicyStateStore::new();
        for amount in [25, 100, 150] {
            let args = serde_json::json!({"asset": "native", "amount_stroops": amount.to_string()});
            let ctx = make_derived_ctx(&tool, &profile, &args, &store);
            if amount <= 100 {
                assert_eq!(criterion.evaluate(&ctx).unwrap(), None);
                assert_eq!(criterion.evaluate_decision(&ctx).unwrap(), Decision::Allow);
            } else {
                let reason = DenyReason::ApprovalAboveExceeded {
                    asset: "native".into(),
                    max_stroops: 100,
                    attempted_stroops: amount,
                };
                assert_eq!(criterion.evaluate(&ctx).unwrap(), Some(reason.clone()));
                assert_eq!(reason.code(), "approval_above_exceeded");
                assert_eq!(
                    criterion.evaluate_decision(&ctx).unwrap(),
                    Decision::RequireApproval(
                        ApprovalRequest::new(String::new(), DEFAULT_APPROVAL_TTL_SECONDS)
                            .with_reason(
                            "approval_above: 150 stroops of native exceeds threshold 100 stroops"
                                .into()
                        )
                    )
                );
            }
        }
    }
}
