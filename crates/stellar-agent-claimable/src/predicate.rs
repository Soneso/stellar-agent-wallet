//! Evaluates a `ClaimPredicate` at a Unix time and derives its time bounds.
//!
//! # Refused forms
//!
//! [`evaluate`] returns [`ClaimError::PredicateUnsupported`] when it reaches a
//! form that stellar-core never stores in an entry:
//!
//! - `BeforeRelativeTime`. stellar-core converts it to an absolute time when it
//!   creates the entry (CAP-23), so the reference point is unknown here.
//! - `Not` without an inner predicate.
//! - `And` or `Or` with fewer than two sub-predicates.
//! - Nesting deeper than `MAX_PREDICATE_DEPTH`.
//!
//! Like stellar-core, `And` stops at the first unsatisfied sub-predicate and
//! `Or` at the first satisfied one. A refused form behind that point has no effect.

use serde::{Deserialize, Serialize};
use stellar_xdr::ClaimPredicate;

use crate::error::ClaimError;

/// The deepest nesting level that is evaluated; the root is level 0.
///
/// stellar-core stores at most four levels. The bound keeps the recursion
/// short for an entry that a dishonest endpoint invents, because XDR decoding
/// alone allows `stellar_agent_xdr_limits::XDR_DECODE_MAX_DEPTH` levels.
const MAX_PREDICATE_DEPTH: u32 = 64;

/// Whether a predicate holds at the evaluated time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredicateVerdict {
    /// The predicate is satisfied at the evaluated time.
    Satisfied,
    /// The predicate is not satisfied at the evaluated time.
    NotSatisfied,
}

impl PredicateVerdict {
    #[must_use]
    pub(super) fn is_satisfied(self) -> bool {
        matches!(self, Self::Satisfied)
    }
}

/// The time bounds that a predicate is known to require, in Unix seconds.
///
/// `None` means that no bound is known, not that the time is unbounded. A time
/// inside the window can still be unclaimable: an `And` contributes only the
/// bounds of the sub-predicates that have some.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClaimabilityWindow {
    /// The predicate is not satisfied before this time.
    pub valid_from: Option<u64>,
    /// The predicate is not satisfied at or after this time.
    pub valid_until: Option<u64>,
}

/// Evaluates `predicate` at `now`, in Unix seconds.
///
/// # Errors
///
/// Returns [`ClaimError::PredicateUnsupported`] when the evaluation reaches a
/// refused form of the [module documentation](self).
pub fn evaluate(predicate: &ClaimPredicate, now: u64) -> Result<PredicateVerdict, ClaimError> {
    let satisfied = evaluate_depth(predicate, now, 0)?;
    Ok(if satisfied {
        PredicateVerdict::Satisfied
    } else {
        PredicateVerdict::NotSatisfied
    })
}

fn evaluate_depth(predicate: &ClaimPredicate, now: u64, depth: u32) -> Result<bool, ClaimError> {
    if depth > MAX_PREDICATE_DEPTH {
        return Err(ClaimError::PredicateUnsupported {
            detail: format!(
                "predicate nesting exceeds the evaluator's {MAX_PREDICATE_DEPTH}-level bound"
            ),
        });
    }

    match predicate {
        ClaimPredicate::Unconditional => Ok(true),

        ClaimPredicate::And(preds) => {
            if preds.len() < 2 {
                return Err(ClaimError::PredicateUnsupported {
                    detail: format!(
                        "And predicate carries {} sub-predicates; at least 2 are required",
                        preds.len()
                    ),
                });
            }
            for p in preds.iter() {
                if !evaluate_depth(p, now, depth + 1)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }

        ClaimPredicate::Or(preds) => {
            if preds.len() < 2 {
                return Err(ClaimError::PredicateUnsupported {
                    detail: format!(
                        "Or predicate carries {} sub-predicates; at least 2 are required",
                        preds.len()
                    ),
                });
            }
            for p in preds.iter() {
                if evaluate_depth(p, now, depth + 1)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }

        ClaimPredicate::Not(inner) => match inner {
            None => Err(ClaimError::PredicateUnsupported {
                detail: "Not predicate carries no inner predicate".to_owned(),
            }),
            Some(p) => Ok(!evaluate_depth(p, now, depth + 1)?),
        },

        ClaimPredicate::BeforeAbsoluteTime(t) => {
            // `i128` holds both the `u64` and the `i64` without a lossy cast.
            Ok(i128::from(now) < i128::from(*t))
        }

        ClaimPredicate::BeforeRelativeTime(_) => Err(ClaimError::PredicateUnsupported {
            detail: "BeforeRelativeTime predicates are normalized to BeforeAbsoluteTime by \
                      stellar-core at entry-creation time (CAP-23); a stored relative \
                      predicate is out of protocol contract"
                .to_owned(),
        }),
    }
}

/// Derives the time bounds of `predicate`.
///
/// It never refuses: a form without a known bound gives `None`. [`evaluate`]
/// refuses the malformed forms that it reaches. `Or` gives no
/// bound, because the union of two windows is in general not one interval.
/// `And` gives the latest start and the earliest end. The start can lie at or
/// after the end, and then the predicate is never satisfied. A time of zero or
/// less gives no bound.
#[must_use]
pub(super) fn derive_window(predicate: &ClaimPredicate) -> ClaimabilityWindow {
    derive_window_depth(predicate, 0)
}

fn derive_window_depth(predicate: &ClaimPredicate, depth: u32) -> ClaimabilityWindow {
    if depth > MAX_PREDICATE_DEPTH {
        return ClaimabilityWindow::default();
    }

    match predicate {
        ClaimPredicate::BeforeAbsoluteTime(t) => match u64::try_from(*t) {
            Ok(v) if v > 0 => ClaimabilityWindow {
                valid_until: Some(v),
                valid_from: None,
            },
            _ => ClaimabilityWindow::default(),
        },

        ClaimPredicate::Not(Some(inner)) => {
            if let ClaimPredicate::BeforeAbsoluteTime(t) = inner.as_ref()
                && let Ok(v) = u64::try_from(*t)
                && v > 0
            {
                return ClaimabilityWindow {
                    valid_from: Some(v),
                    valid_until: None,
                };
            }
            ClaimabilityWindow::default()
        }

        ClaimPredicate::And(preds) => {
            let mut valid_from: Option<u64> = None;
            let mut valid_until: Option<u64> = None;
            for p in preds.iter() {
                let w = derive_window_depth(p, depth + 1);
                if let Some(f) = w.valid_from {
                    valid_from = Some(valid_from.map_or(f, |cur| cur.max(f)));
                }
                if let Some(u) = w.valid_until {
                    valid_until = Some(valid_until.map_or(u, |cur| cur.min(u)));
                }
            }
            ClaimabilityWindow {
                valid_from,
                valid_until,
            }
        }

        _ => ClaimabilityWindow::default(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]

    use stellar_xdr::VecM;

    use super::*;

    fn before(t: i64) -> ClaimPredicate {
        ClaimPredicate::BeforeAbsoluteTime(t)
    }

    fn not(p: ClaimPredicate) -> ClaimPredicate {
        ClaimPredicate::Not(Some(Box::new(p)))
    }

    fn and2(a: ClaimPredicate, b: ClaimPredicate) -> ClaimPredicate {
        ClaimPredicate::And(VecM::try_from(vec![a, b]).expect("2 fits VecM<_,2>"))
    }

    fn or2(a: ClaimPredicate, b: ClaimPredicate) -> ClaimPredicate {
        ClaimPredicate::Or(VecM::try_from(vec![a, b]).expect("2 fits VecM<_,2>"))
    }

    // ─── Unconditional ─────────────────────────────────────────────────────

    #[test]
    fn unconditional_is_always_satisfied() {
        assert_eq!(
            evaluate(&ClaimPredicate::Unconditional, 0).unwrap(),
            PredicateVerdict::Satisfied
        );
        assert_eq!(
            evaluate(&ClaimPredicate::Unconditional, u64::MAX).unwrap(),
            PredicateVerdict::Satisfied
        );
    }

    // ─── BeforeAbsoluteTime ────────────────────────────────────────────────

    #[test]
    fn before_absolute_time_satisfied_strictly_before() {
        assert_eq!(
            evaluate(&before(1000), 999).unwrap(),
            PredicateVerdict::Satisfied
        );
    }

    #[test]
    fn before_absolute_time_not_satisfied_at_boundary() {
        // "closeTime < absBefore", so equal is NOT satisfied.
        assert_eq!(
            evaluate(&before(1000), 1000).unwrap(),
            PredicateVerdict::NotSatisfied
        );
    }

    #[test]
    fn before_absolute_time_not_satisfied_after() {
        assert_eq!(
            evaluate(&before(1000), 1001).unwrap(),
            PredicateVerdict::NotSatisfied
        );
    }

    #[test]
    fn before_absolute_time_negative_bound_never_satisfied() {
        assert_eq!(
            evaluate(&before(-1), 0).unwrap(),
            PredicateVerdict::NotSatisfied
        );
    }

    // ─── Not ───────────────────────────────────────────────────────────────

    #[test]
    fn not_negates_inner_verdict() {
        // Not(BeforeAbsoluteTime(1000)) satisfied iff now >= 1000.
        let p = not(before(1000));
        assert_eq!(evaluate(&p, 999).unwrap(), PredicateVerdict::NotSatisfied);
        assert_eq!(evaluate(&p, 1000).unwrap(), PredicateVerdict::Satisfied);
        assert_eq!(evaluate(&p, 1001).unwrap(), PredicateVerdict::Satisfied);
    }

    #[test]
    fn not_none_fails_closed() {
        let p = ClaimPredicate::Not(None);
        let err = evaluate(&p, 0).expect_err("Not(None) must be refused");
        assert_eq!(err.code(), "claim.predicate_unsupported");
    }

    // ─── And ───────────────────────────────────────────────────────────────

    #[test]
    fn and_requires_all_satisfied() {
        let p = and2(before(2000), not(before(1000)));
        assert_eq!(
            evaluate(&p, 1500).unwrap(),
            PredicateVerdict::Satisfied,
            "1000 <= 1500 < 2000"
        );
        assert_eq!(evaluate(&p, 500).unwrap(), PredicateVerdict::NotSatisfied);
        assert_eq!(evaluate(&p, 2500).unwrap(), PredicateVerdict::NotSatisfied);
    }

    #[test]
    fn and_short_circuits_on_first_false() {
        // Second branch would be PredicateUnsupported (BeforeRelativeTime);
        // it must never be reached because the first branch is false.
        let p = and2(before(0), ClaimPredicate::BeforeRelativeTime(1));
        assert_eq!(evaluate(&p, 100).unwrap(), PredicateVerdict::NotSatisfied);
    }

    #[test]
    fn and_empty_fails_closed() {
        let p = ClaimPredicate::And(VecM::default());
        let err = evaluate(&p, 0).expect_err("empty And must be refused");
        assert_eq!(err.code(), "claim.predicate_unsupported");
    }

    #[test]
    fn and_single_element_fails_closed() {
        let p = ClaimPredicate::And(VecM::try_from(vec![before(1000)]).unwrap());
        let err = evaluate(&p, 0).expect_err("single-element And must be refused");
        assert_eq!(err.code(), "claim.predicate_unsupported");
    }

    // ─── Or ────────────────────────────────────────────────────────────────

    #[test]
    fn or_satisfied_if_any_branch_satisfied() {
        let p = or2(before(0), before(2000));
        assert_eq!(evaluate(&p, 100).unwrap(), PredicateVerdict::Satisfied);
    }

    #[test]
    fn or_not_satisfied_if_no_branch_satisfied() {
        let p = or2(before(0), before(0));
        assert_eq!(evaluate(&p, 100).unwrap(), PredicateVerdict::NotSatisfied);
    }

    #[test]
    fn or_short_circuits_on_first_true() {
        let p = or2(before(2000), ClaimPredicate::BeforeRelativeTime(1));
        assert_eq!(evaluate(&p, 100).unwrap(), PredicateVerdict::Satisfied);
    }

    #[test]
    fn or_empty_fails_closed() {
        let p = ClaimPredicate::Or(VecM::default());
        let err = evaluate(&p, 0).expect_err("empty Or must be refused");
        assert_eq!(err.code(), "claim.predicate_unsupported");
    }

    // ─── BeforeRelativeTime ────────────────────────────────────────────────

    #[test]
    fn before_relative_time_fails_closed() {
        let p = ClaimPredicate::BeforeRelativeTime(3600);
        let err = evaluate(&p, 0).expect_err("BeforeRelativeTime must be refused");
        assert_eq!(err.code(), "claim.predicate_unsupported");
    }

    // ─── Depth bound ───────────────────────────────────────────────────────

    #[test]
    fn deep_not_chain_fails_closed_beyond_bound() {
        let mut p = ClaimPredicate::Unconditional;
        for _ in 0..(MAX_PREDICATE_DEPTH + 10) {
            p = not(p);
        }
        let err = evaluate(&p, 0).expect_err("excessive nesting must be refused");
        assert_eq!(err.code(), "claim.predicate_unsupported");
    }

    #[test]
    fn not_chain_within_bound_evaluates_normally() {
        let mut p = ClaimPredicate::Unconditional;
        // Wrap in an even number of Not so parity round-trips to Satisfied.
        for _ in 0..10 {
            p = not(p);
        }
        assert_eq!(evaluate(&p, 0).unwrap(), PredicateVerdict::Satisfied);
    }

    // ─── Window derivation ─────────────────────────────────────────────────

    #[test]
    fn window_unconditional_has_no_bounds() {
        let w = derive_window(&ClaimPredicate::Unconditional);
        assert_eq!(w, ClaimabilityWindow::default());
    }

    #[test]
    fn window_before_absolute_time_derives_valid_until() {
        let w = derive_window(&before(5000));
        assert_eq!(w.valid_until, Some(5000));
        assert_eq!(w.valid_from, None);
    }

    #[test]
    fn window_before_absolute_time_non_positive_bound_is_not_derived() {
        let w = derive_window(&before(0));
        assert_eq!(w, ClaimabilityWindow::default());
        let w = derive_window(&before(-100));
        assert_eq!(w, ClaimabilityWindow::default());
    }

    #[test]
    fn window_not_before_absolute_time_derives_valid_from() {
        let w = derive_window(&not(before(3000)));
        assert_eq!(w.valid_from, Some(3000));
        assert_eq!(w.valid_until, None);
    }

    #[test]
    fn window_and_combines_from_and_until() {
        let p = and2(before(2000), not(before(1000)));
        let w = derive_window(&p);
        assert_eq!(w.valid_from, Some(1000));
        assert_eq!(w.valid_until, Some(2000));
    }

    #[test]
    fn window_and_takes_tightest_bounds_across_more_than_two_derivable_children() {
        // valid_from candidates {1000, 1500} -> max = 1500.
        // valid_until candidates {5000, 4000} -> min = 4000.
        let inner_and = and2(not(before(1000)), before(5000));
        let p = and2(inner_and, and2(not(before(1500)), before(4000)));
        let w = derive_window(&p);
        assert_eq!(w.valid_from, Some(1500));
        assert_eq!(w.valid_until, Some(4000));
    }

    #[test]
    fn window_or_is_not_derivable() {
        let p = or2(before(1000), before(5000));
        let w = derive_window(&p);
        assert_eq!(w, ClaimabilityWindow::default());
    }

    #[test]
    fn window_not_of_non_before_absolute_time_is_not_derivable() {
        let p = not(ClaimPredicate::Unconditional);
        let w = derive_window(&p);
        assert_eq!(w, ClaimabilityWindow::default());
    }

    #[test]
    fn window_not_none_is_not_derivable() {
        let p = ClaimPredicate::Not(None);
        let w = derive_window(&p);
        assert_eq!(w, ClaimabilityWindow::default());
    }

    #[test]
    fn window_before_relative_time_is_not_derivable() {
        let w = derive_window(&ClaimPredicate::BeforeRelativeTime(60));
        assert_eq!(w, ClaimabilityWindow::default());
    }

    #[test]
    fn window_deep_nesting_beyond_bound_is_not_derivable() {
        let mut p = before(1000);
        for _ in 0..(MAX_PREDICATE_DEPTH + 10) {
            p = and2(p, ClaimPredicate::Unconditional);
        }
        let w = derive_window(&p);
        assert_eq!(w, ClaimabilityWindow::default());
    }
}
