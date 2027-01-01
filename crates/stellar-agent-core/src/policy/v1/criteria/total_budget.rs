//! Non-renewing total budget criterion.
//!
//! ```toml
//! { kind = "total_budget", asset = "native", max_stroops = "200000000" }
//! ```
//!
//! The policy loader accepts this criterion in version 2 documents and on
//! `allow` rules only.

use crate::policy::v1::EvalContext;
use crate::policy::v1::asset_equivalence::total_budget_identity;
use crate::policy::v1::bundle::{BundleStateOverlay, InnerOpDescriptor};
use crate::policy::v1::criteria::Criterion;
use crate::policy::v1::criteria::descriptor::{BucketDescriptor, BucketKind};
use crate::policy::v1::criteria::per_tx_cap::{AssetDebitSum, checked_asset_debit_sum};
use crate::policy::v1::criteria::state_store::{StateKey, WindowEntry, WindowLimit};
use crate::policy::{DenyReason, PolicyError};

/// The scope specificity of every total-budget bucket.
pub const TOTAL_BUDGET_SCOPE_SPECIFICITY: u8 = 1;

/// Refuses a call that would exceed the policy's total allocation of one asset.
///
/// The allocation never renews with time. It belongs to one signed policy body,
/// named by its digest ([`EvalContext::policy_digest`]). A re-signed policy
/// with another body starts at zero, and a new sequence number alone is another
/// body.
#[derive(Debug, Clone)]
pub struct TotalBudgetCriterion {
    asset: String,
    max_stroops: i128,
}

impl TotalBudgetCriterion {
    /// Constructs a total allocation of `max_stroops` in `asset`.
    #[must_use]
    pub fn new(asset: String, max_stroops: i128) -> Self {
        Self { asset, max_stroops }
    }

    /// Returns the configured asset identifier.
    #[must_use]
    pub fn asset(&self) -> &str {
        &self.asset
    }

    /// Returns the total allocation in stroops.
    #[must_use]
    pub fn max_stroops(&self) -> i128 {
        self.max_stroops
    }

    /// The bucket of the asset's allocation on the network of `ctx`. Every
    /// spelling of one asset names the same bucket. Its window is zero because
    /// the bucket never ages out.
    fn state_key(&self, ctx: &EvalContext<'_>) -> StateKey {
        StateKey::new(
            ctx.profile_name,
            TOTAL_BUDGET_SCOPE_SPECIFICITY,
            &format!(
                "total:{}",
                total_budget_identity(&self.asset, &ctx.profile.network_passphrase)
            ),
            0,
        )
    }

    fn window_limit(&self) -> WindowLimit {
        WindowLimit::Total {
            asset: self.asset.clone(),
            max_stroops: self.max_stroops,
        }
    }
}

/// An engine built outside the verified loader has an all-zero digest. It is
/// refused, so no use accrues under an unidentified policy.
fn epoch(ctx: &EvalContext<'_>) -> Result<[u8; 32], PolicyError> {
    if ctx.policy_digest == [0; 32] {
        return Err(PolicyError::CriterionEvaluationFailed {
            detail: "total_budget requires a verified policy digest".to_owned(),
        });
    }
    Ok(ctx.policy_digest)
}

impl Criterion for TotalBudgetCriterion {
    fn kind(&self) -> &'static str {
        "total_budget"
    }

    fn descriptors(&self) -> Vec<BucketDescriptor> {
        vec![BucketDescriptor::accumulating(
            BucketKind::Total,
            &self.asset,
            self.max_stroops,
            None,
            &StateKey::new(
                "",
                TOTAL_BUDGET_SCOPE_SPECIFICITY,
                &format!("total:{}", self.asset),
                0,
            ),
        )]
    }

    fn windowed(&self) -> bool {
        true
    }

    fn records_bundle_inners(&self) -> bool {
        true
    }

    /// Adds the debit in the asset to the use recorded for this policy and to
    /// the earlier inners of a bundle. Equality with `max_stroops` passes; a
    /// larger sum returns [`DenyReason::TotalBudgetExhausted`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] for an all-zero
    /// policy digest, even when the call debits nothing. Also returns it for an
    /// unresolvable debit and for a state-store failure other than an
    /// overflowing amount. Returns [`PolicyError::AccountingInvalid`] for a
    /// negative matching debit.
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        let epoch = epoch(ctx)?;
        let exhausted = || DenyReason::TotalBudgetExhausted {
            asset: self.asset.clone(),
            max_stroops: self.max_stroops,
            remaining_stroops: 0,
        };
        let attempted = match checked_asset_debit_sum(ctx, &self.asset, self.kind(), &exhausted())?
        {
            AssetDebitSum::NotApplicable => return Ok(None),
            // An overflowing attempt still reports the allocation that is left.
            AssetDebitSum::Deny(DenyReason::TotalBudgetExhausted { .. }) => None,
            AssetDebitSum::Deny(reason) => return Ok(Some(reason)),
            AssetDebitSum::Amount(sum) => Some(sum),
        };
        let state_key = self.state_key(ctx);
        let recorded = match ctx.state_store.query_epoch(&state_key, epoch) {
            Ok((amount, _)) => amount,
            Err(super::state_store::StateStoreError::SumOverflow) => return Ok(Some(exhausted())),
            Err(e) => {
                return Err(PolicyError::CriterionEvaluationFailed {
                    detail: format!("total_budget: state store error: {e}"),
                });
            }
        };
        let Some(used) = ctx
            .bundle
            .map(|view| view.overlay.checked_get(&state_key))
            .unwrap_or(Some(0))
            .and_then(|overlay| recorded.checked_add(overlay))
        else {
            return Ok(Some(exhausted()));
        };
        if attempted
            .and_then(|amount| used.checked_add(amount))
            .is_none_or(|sum| sum > self.max_stroops)
        {
            return Ok(Some(DenyReason::TotalBudgetExhausted {
                asset: self.asset.clone(),
                max_stroops: self.max_stroops,
                remaining_stroops: self.max_stroops.saturating_sub(used).max(0),
            }));
        }
        Ok(None)
    }

    /// Adds an inner transfer in the asset to the running total.
    fn accumulate_overlay(
        &self,
        ctx: &EvalContext<'_>,
        inner: &InnerOpDescriptor,
        overlay: &mut BundleStateOverlay,
    ) {
        if let Some(amount) = super::matching_inner_transfer_amount(ctx, inner, &self.asset) {
            overlay.accumulate(self.state_key(ctx), amount);
        }
    }

    /// Records the debit against this policy's digest, dated at `ctx.now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] for an all-zero
    /// policy digest, even when the call debits nothing, and when the state
    /// store fails or the debits overflow. Returns
    /// [`PolicyError::AccountingInvalid`] for a negative matching debit.
    fn record_confirmed(&self, ctx: &EvalContext<'_>) -> Result<Vec<WindowEntry>, PolicyError> {
        let epoch = epoch(ctx)?;
        let now_ms = ctx.now_ms;
        let entry = self.size(ctx, now_ms)?;
        if let Some(entry) = &entry {
            ctx.state_store
                .append_epoch(entry.key(), entry.timestamp_ms(), entry.amount(), epoch)
                .map_err(|error| PolicyError::CriterionEvaluationFailed {
                    detail: format!("total_budget: record_confirmed state store error: {error}"),
                })?;
        }
        Ok(entry.into_iter().collect())
    }

    /// Sizes the debit in the asset as an entry that carries the policy digest.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] for an all-zero
    /// policy digest, even when the call debits nothing, and when the debits
    /// overflow. Returns [`PolicyError::AccountingInvalid`] for a negative
    /// matching debit.
    fn size(&self, ctx: &EvalContext<'_>, now_ms: u64) -> Result<Option<WindowEntry>, PolicyError> {
        let epoch = epoch(ctx)?;
        let Some(sum) = super::size_matching_debit(ctx, &self.asset, self.kind())? else {
            return Ok(None);
        };
        Ok(Some(
            WindowEntry::new(self.state_key(ctx), now_ms, sum, self.window_limit())
                .with_epoch(Some(epoch)),
        ))
    }
}
