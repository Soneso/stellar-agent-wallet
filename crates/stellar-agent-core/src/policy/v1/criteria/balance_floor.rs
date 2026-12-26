//! Observed operating-balance floor criterion.
//!
//! ```toml
//! { kind = "balance_floor", min_stroops = "20000000" }
//! ```
//!
//! ```text
//! after = balance - effective_reservations - (native_debit + fee)
//! if after < min_stroops → DenyReason::AccountFloorRefused
//! ```
//!
//! The caller supplies a live account read as a
//! [`crate::policy::v1::FloorInput`]: the observed account and the native
//! reservations of the profile's open authorizations. The debit and the fee are
//! the ones `minimum_reserve` uses. That criterion adds a margin to the
//! protocol reserve; this floor is absolute.

use crate::policy::v1::EvalContext;
use crate::policy::v1::criteria::Criterion;
use crate::policy::v1::criteria::minimum_reserve::{
    extract_amount_stroops, extract_total_fee_stroops,
};
use crate::policy::v1::value::{ValueGate, classify_value};
use crate::policy::{DenyReason, PolicyError};

/// The oldest account observation the floor admits, in milliseconds.
pub const MAX_OBSERVATION_AGE_MS: u64 = 120_000;

/// Refuses a call that would leave the observed operating balance below a
/// signed floor.
#[derive(Debug, Clone)]
pub struct BalanceFloorCriterion {
    min_stroops: i128,
}

impl BalanceFloorCriterion {
    /// Constructs a floor of `min_stroops` native stroops.
    #[must_use]
    pub fn new(min_stroops: i128) -> Self {
        Self { min_stroops }
    }

    /// Returns the floor in stroops.
    #[must_use]
    pub fn min_stroops(&self) -> i128 {
        self.min_stroops
    }
}

impl Criterion for BalanceFloorCriterion {
    fn kind(&self) -> &'static str {
        "balance_floor"
    }

    /// Checks the observed balance after reservations, the native debit, and
    /// the fee against the floor. Equality passes.
    ///
    /// A provisional evaluation passes without reading the account; the strict
    /// evaluation before signing applies the floor. A strict evaluation returns
    /// [`DenyReason::AccountUnread`] when the view, its observation, its
    /// reservation sum, or its balance is missing, or when the observation is
    /// later than `ctx.now_ms`. It returns [`DenyReason::AccountStale`] when
    /// the observation is older than [`MAX_OBSERVATION_AGE_MS`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] when a native debit
    /// leg carries no resolvable amount. Returns
    /// [`PolicyError::AccountingInvalid`] for a negative or malformed debit or
    /// fee, and [`PolicyError::AccountingOverflow`] when the arithmetic does
    /// not fit.
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        if ctx.provisional {
            return Ok(None);
        }
        let effects = match classify_value(ctx) {
            ValueGate::Deny(reason) => return Ok(Some(reason)),
            ValueGate::NotApplicable => None,
            ValueGate::Effects(effects) => Some(effects),
        };
        let Some(view) = ctx.account_view else {
            return Ok(Some(DenyReason::AccountUnread));
        };
        let Some(observation) = view.observation() else {
            return Ok(Some(DenyReason::AccountUnread));
        };
        let Some(reservations) = view.effective_native_reservations_stroops() else {
            return Ok(Some(DenyReason::AccountUnread));
        };
        let Ok(balance) = view.balance_stroops() else {
            return Ok(Some(DenyReason::AccountUnread));
        };

        let Some(age_ms) = ctx.now_ms.checked_sub(observation.observed_at_ms) else {
            return Ok(Some(DenyReason::AccountUnread));
        };
        if age_ms > MAX_OBSERVATION_AGE_MS {
            return Ok(Some(DenyReason::AccountStale { age_ms }));
        }

        let debit = extract_amount_stroops(ctx, effects)?;
        let fee = i128::from(extract_total_fee_stroops(ctx)?);
        let balance_after_stroops = i128::from(balance)
            .checked_sub(i128::from(reservations))
            .and_then(|after| after.checked_sub(debit.checked_add(fee)?))
            .ok_or(PolicyError::AccountingOverflow)?;
        if balance_after_stroops < self.min_stroops {
            return Ok(Some(DenyReason::AccountFloorRefused {
                min_stroops: self.min_stroops,
                balance_after_stroops,
            }));
        }
        Ok(None)
    }
}
