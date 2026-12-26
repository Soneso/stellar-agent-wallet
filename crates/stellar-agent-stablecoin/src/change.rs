//! The change a `ChangeTrust` limit makes to a trustline.

use thiserror::Error;

/// A trustline limit below zero, which no trustline can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error(
    "limit_stroops must be >= 0 (0 removes the trustline; omit it for the default unlimited \
     i64::MAX)"
)]
pub struct NegativeLimit;

/// Whether a `ChangeTrust` opens or removes a trustline, with its limit.
///
/// The refusals of an asset and the consent to clawback protect the holder of
/// a line that opens. A removal needs neither: the network deletes a line only
/// at a balance of zero, sends nothing to anyone, and does not load the issuer.
///
/// A positive limit, or none, counts as opening, also when the line exists.
///
/// # Examples
///
/// ```
/// use stellar_agent_stablecoin::change::TrustlineChange;
///
/// assert!(TrustlineChange::from_limit(Some(0)).unwrap().removes());
/// assert!(!TrustlineChange::from_limit(None).unwrap().removes());
/// assert!(TrustlineChange::from_limit(Some(-1)).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustlineChange {
    limit_stroops: Option<i64>,
}

impl TrustlineChange {
    /// Reads the change from an explicit limit, or from its absence, which
    /// means the unlimited `i64::MAX`.
    ///
    /// # Errors
    ///
    /// Returns [`NegativeLimit`] for a limit below zero.
    pub fn from_limit(limit_stroops: Option<i64>) -> Result<Self, NegativeLimit> {
        if limit_stroops.is_some_and(|limit| limit < 0) {
            return Err(NegativeLimit);
        }
        Ok(Self { limit_stroops })
    }

    /// The explicit limit; `None` means unlimited.
    #[must_use]
    pub fn limit_stroops(self) -> Option<i64> {
        self.limit_stroops
    }

    /// Whether the change removes the line.
    #[must_use]
    pub fn removes(self) -> bool {
        self.limit_stroops == Some(0)
    }
}
