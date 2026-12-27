//! Per-transaction approval threshold in stroops for one asset.
//!
//! ```toml
//! { kind = "approval_above", asset = "native", max_stroops = 500_0000000 }
//! ```
//!
//! The loader accepts this criterion only on `allow` rules, with a positive
//! threshold below every `per_tx_cap` on the same asset in that rule.

use crate::amount::amount_with_code;
use crate::asset_id::{CanonicalAsset, asset_code};
use crate::policy::v1::EvalContext;
use crate::policy::v1::asset_equivalence::pinned_asset;
use crate::policy::v1::criteria::Criterion;
use crate::policy::v1::criteria::per_tx_cap::{AssetDebitSum, checked_asset_debit_sum};
use crate::policy::v1::loader::DEFAULT_APPROVAL_TTL_SECONDS;
use crate::policy::v1::value::asset_normalise;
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
            }) => approval_request(&asset, Some(attempted_stroops), max_stroops),
            Some(DenyReason::ApprovalAboveOverflow { asset, max_stroops }) => {
                approval_request(&asset, None, max_stroops)
            }
            Some(reason) => Decision::Deny(reason),
        })
    }
}

/// Asks for approval of a debit above `max`, the owner's limit for `asset`.
///
/// `total` is `None` when the debits do not fit `i128`. The reason names the
/// asset of the rule, never the one of the request.
fn approval_request(asset: &str, total: Option<i128>, max: i128) -> Decision {
    let asset = asset_normalise(asset);
    let (unit, total, limit) = match pinned_asset(&asset) {
        Ok(CanonicalAsset::Native) => (
            asset_code(&asset).to_owned(),
            total.map(|total| amount_with_code(total, &asset)),
            amount_with_code(max, &asset),
        ),
        Ok(CanonicalAsset::Classic { code, issuer }) => (
            code,
            total.map(|total| amount_with_code(total, &asset)),
            format!("{} (issuer {issuer})", amount_with_code(max, &asset)),
        ),
        // The decimals of a contract are not known here.
        Ok(CanonicalAsset::Contract(_)) | Err(_) => (
            format!("base units of {asset}"),
            total.map(|total| total.to_string()),
            format!("{max} (base units of {asset})"),
        ),
    };
    let reason = total.map_or_else(
        || format!("The total in {unit} is too large to add up. Your approval limit is {limit}."),
        |total| format!("{total} is above your approval limit of {limit}"),
    );
    Decision::RequireApproval(
        ApprovalRequest::new(String::new(), DEFAULT_APPROVAL_TTL_SECONDS).with_reason(reason),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test assertions")]

    use super::*;
    use crate::policy::ToolValueKind;
    use crate::policy::v1::criteria::state_store::PolicyStateStore;
    use crate::policy::v1::criteria::test_fixtures::{
        ADDR_TO, USDC_ASSET, make_base_ctx, make_derived_ctx, make_profile, make_tool_with_kind,
    };
    use crate::policy::v1::value::{ActionKind, ValueClass, ValueEffects, ValueLeg};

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
                                "0.000015 XLM is above your approval limit of 0.00001 XLM".into()
                            )
                    )
                );
            }
        }
    }

    /// Every form of the reason: the units of a classic asset, the base units of
    /// a contract and of a value that does not parse, and a total that does not
    /// fit `i128`.
    #[test]
    #[serial_test::serial]
    fn the_reason_names_the_amount_and_the_owner_limit() {
        const CONTRACT: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        const ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool_with_kind("stellar_pay", ToolValueKind::MovesValue);
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let imitation = format!("XLM:{ISSUER}");
        for (asset, legs, limit, expected) in [
            (
                "native",
                vec![1_500_000_000, 500_000_000],
                1_000_000_000,
                "200 XLM is above your approval limit of 100 XLM".to_owned(),
            ),
            (
                USDC_ASSET,
                vec![2_000_000_000],
                1_000_000_000,
                format!("200 USDC is above your approval limit of 100 USDC (issuer {ISSUER})"),
            ),
            (
                &imitation,
                vec![2_000_000_000],
                1_000_000_000,
                format!("200 XLM is above your approval limit of 100 XLM (issuer {ISSUER})"),
            ),
            (
                CONTRACT,
                vec![2000],
                1000,
                format!("2000 is above your approval limit of 1000 (base units of {CONTRACT})"),
            ),
            (
                "USDC",
                vec![2000],
                1000,
                "2000 is above your approval limit of 1000 (base units of USDC)".to_owned(),
            ),
            (
                "native",
                vec![i128::MAX, 1],
                1_000_000_000,
                "The total in XLM is too large to add up. Your approval limit is 100 XLM."
                    .to_owned(),
            ),
            (
                USDC_ASSET,
                vec![i128::MAX, 1],
                1_000_000_000,
                format!(
                    "The total in USDC is too large to add up. Your approval limit is 100 USDC (issuer {ISSUER})."
                ),
            ),
            (
                CONTRACT,
                vec![i128::MAX, 1],
                1000,
                format!(
                    "The total in base units of {CONTRACT} is too large to add up. Your approval limit is 1000 (base units of {CONTRACT})."
                ),
            ),
        ] {
            let legs = legs
                .into_iter()
                .map(|amount| ValueLeg {
                    kind: ActionKind::Payment,
                    amount: Some(amount),
                    asset: Some(asset.to_owned()),
                    destination: Some(ADDR_TO.to_owned()),
                })
                .collect();
            let ctx = make_base_ctx(&tool, &profile, &args, &store)
                .with_value(ValueClass::Value(ValueEffects::new(legs)));
            let criterion = ApprovalAboveCriterion::new(asset.to_owned(), limit);
            let Decision::RequireApproval(request) = criterion.evaluate_decision(&ctx).unwrap()
            else {
                panic!("{asset} above {limit} must ask for approval");
            };
            assert_eq!(request.reason, Some(expected));
        }
    }
}
