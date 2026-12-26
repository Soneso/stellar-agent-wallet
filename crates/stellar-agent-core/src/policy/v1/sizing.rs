//! The window entries that a policy engine computed for a call.

use super::criteria::{WindowEntry, WindowLimit};
use crate::policy::{DenyReason, PolicyError};

/// Why a [`CheckedSizing`] holds its entries.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizingBasis {
    /// Decoded value effects or the inner calls of a bundle determine the
    /// entries.
    MeasuredValue,
    /// The call moves no value. Only count limits have entries.
    NoValue,
    /// The value is unknown and the matching rule permits that. Only count
    /// limits have entries.
    Unvalued,
    /// No matching rule holds a limit over a window, so there are no entries.
    NoApplicableLimit,
}

/// Window entries that the policy engine computed for a call.
///
/// Outside this crate, only a policy engine produces the value, so a recorder
/// cannot be given entries that no rule produced.
#[derive(Clone, Debug)]
pub struct CheckedSizing {
    basis: SizingBasis,
    entries: Vec<WindowEntry>,
}

impl CheckedSizing {
    pub(in crate::policy) fn new(
        basis: SizingBasis,
        entries: Vec<WindowEntry>,
    ) -> Result<Self, PolicyError> {
        let valid = match basis {
            SizingBasis::NoApplicableLimit => entries.is_empty(),
            SizingBasis::NoValue | SizingBasis::Unvalued => entries
                .iter()
                .all(|entry| matches!(entry.limit(), WindowLimit::Count { .. })),
            SizingBasis::MeasuredValue => true,
        };
        if !valid {
            return Err(PolicyError::CriterionEvaluationFailed {
                detail: "checked sizing entries do not match their basis".into(),
            });
        }
        Ok(Self { basis, entries })
    }

    /// Returns why the entries are complete.
    #[must_use]
    pub fn basis(&self) -> SizingBasis {
        self.basis
    }

    /// Returns the entries to record.
    #[must_use]
    pub fn entries(&self) -> &[WindowEntry] {
        &self.entries
    }

    /// Constructs checked sizing for a test fixture.
    ///
    /// # Errors
    /// Refuses entries that do not match the sizing basis.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn for_test(basis: SizingBasis, entries: Vec<WindowEntry>) -> Result<Self, PolicyError> {
        Self::new(basis, entries)
    }
}

/// The result of sizing a call.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub enum SizingOutcome {
    /// The entries to record.
    Sized(CheckedSizing),
    /// A criterion refuses the call, so the caller must not admit it.
    Refused(DenyReason),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::v1::criteria::state_store::StateKey;

    #[test]
    fn checked_sizing_refuses_invalid_basis_entries() {
        let entry = WindowEntry::new(
            StateKey::new("test", 1, "native", 60),
            1000,
            5,
            WindowLimit::Amount {
                asset: "native".into(),
                window: "1m".into(),
                max_stroops: 10,
            },
        );
        for basis in [
            SizingBasis::NoApplicableLimit,
            SizingBasis::NoValue,
            SizingBasis::Unvalued,
        ] {
            assert!(matches!(
                CheckedSizing::for_test(basis, vec![entry.clone()]),
                Err(PolicyError::CriterionEvaluationFailed { .. })
            ));
        }
    }
}
