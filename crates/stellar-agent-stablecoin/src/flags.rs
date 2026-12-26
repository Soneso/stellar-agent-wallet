//! Clawback gate decision for a trustline change.
//!
//! `clawback_gate` is a pure function that maps the change, issuer flag state and
//! wallet-controlled opt-in to a `GateDecision`.  The flag projection itself is
//! `stellar_agent_network::account::AccountFlagsView`, which is produced by
//! `fetch_account` from `AccountEntry.flags` at trustline-creation time.
//!
//! # Fail-closed invariant
//!
//! `flags = None` means the issuer account is absent; the caller refuses
//! every other issuer read error with its own code before calling the gate.
//! An absent issuer yields `Refuse` for a line that opens, because the wallet
//! cannot confirm that the issuer is clawback-safe. No outcome of the issuer
//! read downgrades a trustline to "assumed safe."
//!
//! # Disclosure policy
//!
//! - A removal → `Proceed`. The network deletes the line without the issuer, and
//!   the removal ends the clawback risk.
//! - `auth_clawback_enabled = true` WITHOUT wallet opt-in → `RefuseWithWarning`
//!   (the named clawback warning).
//! - `auth_clawback_enabled = true` WITH wallet opt-in → `Proceed`.
//! - `auth_clawback_enabled = false` → `Proceed` (flag absent).
//! - `auth_revocable = true` → informational disclosure only, does NOT gate.
//!   Gating on revocability would friction-wall the Circle happy path: both
//!   mainnet USDC and EURC issuers are `revocable = true, clawback = false`
//!   as of 2026-06-11.

use stellar_agent_network::account::AccountFlagsView;

use crate::change::TrustlineChange;

// ─────────────────────────────────────────────────────────────────────────────
// Named clawback warning
// ─────────────────────────────────────────────────────────────────────────────

/// Named clawback warning displayed when a trustline would be created with an
/// issuer that has `AUTH_CLAWBACK_ENABLED_FLAG` set.
///
/// Shown in the typed trustline refusal when no wallet opt-in is present.
pub const CLAWBACK_WARNING: &str =
    "issuer-clawback-enabled — this issuer can recover tokens from your trustline";

// ─────────────────────────────────────────────────────────────────────────────
// GateDecision
// ─────────────────────────────────────────────────────────────────────────────

/// The outcome of the clawback gate decision function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    /// Proceed with the trustline change.  No clawback concern.
    Proceed,

    /// Refuse the trustline with the named clawback warning.
    ///
    /// The wallet caller must surface `CLAWBACK_WARNING` to the user.
    /// The gate can be cleared by recording a `TrustlineClawbackOptIn` in the
    /// approval store and re-attempting (`opt_in_present = true`).
    RefuseWithWarning {
        /// The warning text (always [`CLAWBACK_WARNING`]).
        warning: &'static str,
    },

    /// Refuse unconditionally because the issuer account is absent.
    ///
    /// The caller refuses every other issuer read error with its own code
    /// before calling the gate.
    Refuse {
        /// Human-readable reason for the unconditional refusal.
        reason: &'static str,
    },
}

// ─────────────────────────────────────────────────────────────────────────────
// Clawback gate
// ─────────────────────────────────────────────────────────────────────────────

/// Decides whether a trustline change proceeds, based on issuer flags.
///
/// # Parameters
///
/// - `change`: whether the line opens or is removed. A removal always proceeds.
/// - `flags`: the issuer's live flag projection from `AccountView.account_flags`.
///   `None` means the issuer account is absent; the caller refuses every
///   other issuer read error with its own code before calling the gate. An
///   absent issuer yields `Refuse` for a line that opens.
/// - `opt_in_present`: whether a current, verified
///   `ApprovalKind::TrustlineClawbackOptIn` record covers this trustline.
///   The verb handler verifies its attestation in the approval store.
///   The agent cannot supply this bool.
///
/// # Decision table
///
/// | change | flags | opt_in_present | decision |
/// |--------|-------|---------------|----------|
/// | removes | any | any | `Proceed` |
/// | opens | `None` (issuer absent) | any | `Refuse { reason: … }` (fail-closed) |
/// | opens | `auth_clawback_enabled = false` | any | `Proceed` |
/// | opens | `auth_clawback_enabled = true` | `false` | `RefuseWithWarning { CLAWBACK_WARNING }` |
/// | opens | `auth_clawback_enabled = true` | `true` | `Proceed` |
///
/// `auth_revocable` is disclosed via `AccountFlagsView` in the trustline preview
/// but does NOT influence this gate (both Circle issuers are
/// `revocable = true, clawback = false` live).
///
/// # Panics
///
/// Never panics.
///
/// # Examples
///
/// ```
/// use stellar_agent_network::account::AccountFlagsView;
/// use stellar_agent_stablecoin::change::TrustlineChange;
/// use stellar_agent_stablecoin::flags::{GateDecision, CLAWBACK_WARNING, clawback_gate};
///
/// let open = TrustlineChange::from_limit(None).unwrap();
/// let remove = TrustlineChange::from_limit(Some(0)).unwrap();
///
/// // Fetch succeeded; clawback disabled, so proceed unconditionally.
/// let flags = AccountFlagsView::from_raw(0x2); // revocable only
/// assert_eq!(clawback_gate(open, Some(&flags), false), GateDecision::Proceed);
///
/// // Clawback enabled, no opt-in: refuse with warning.
/// let flags_cb = AccountFlagsView::from_raw(0xA); // revocable | clawback
/// assert!(matches!(
///     clawback_gate(open, Some(&flags_cb), false),
///     GateDecision::RefuseWithWarning { .. }
/// ));
///
/// // Clawback enabled, opt-in present: proceed.
/// assert_eq!(clawback_gate(open, Some(&flags_cb), true), GateDecision::Proceed);
///
/// // An absent issuer refuses a line that opens and no removal.
/// assert!(matches!(clawback_gate(open, None, false), GateDecision::Refuse { .. }));
/// assert_eq!(clawback_gate(remove, None, false), GateDecision::Proceed);
/// ```
#[must_use]
pub fn clawback_gate(
    change: TrustlineChange,
    flags: Option<&AccountFlagsView>,
    opt_in_present: bool,
) -> GateDecision {
    if change.removes() {
        return GateDecision::Proceed;
    }
    match flags {
        None => GateDecision::Refuse {
            reason: "issuer account is absent; cannot confirm clawback safety",
        },
        Some(f) => {
            if f.auth_clawback_enabled {
                if opt_in_present {
                    GateDecision::Proceed
                } else {
                    GateDecision::RefuseWithWarning {
                        warning: CLAWBACK_WARNING,
                    }
                }
            } else {
                // Clawback not enabled, so proceed regardless of revocable/required/immutable.
                GateDecision::Proceed
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests: truth table for clawback_gate
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    use super::*;

    fn open() -> TrustlineChange {
        TrustlineChange::from_limit(None).unwrap()
    }

    // Helper: build a flags view from a tuple.
    fn flags(required: bool, revocable: bool, immutable: bool, clawback: bool) -> AccountFlagsView {
        let mut raw: u32 = 0;
        if required {
            raw |= 0x1;
        }
        if revocable {
            raw |= 0x2;
        }
        if immutable {
            raw |= 0x4;
        }
        if clawback {
            raw |= 0x8;
        }
        AccountFlagsView::from_raw(raw)
    }

    // ── AccountFlagsView::from_raw (used by clawback gate) ────────────────────

    #[test]
    fn from_raw_all_zero() {
        let v = AccountFlagsView::from_raw(0);
        assert!(!v.auth_required);
        assert!(!v.auth_revocable);
        assert!(!v.auth_immutable);
        assert!(!v.auth_clawback_enabled);
    }

    #[test]
    fn from_raw_all_set() {
        let v = AccountFlagsView::from_raw(0xF);
        assert!(v.auth_required);
        assert!(v.auth_revocable);
        assert!(v.auth_immutable);
        assert!(v.auth_clawback_enabled);
    }

    #[test]
    fn from_raw_clawback_only() {
        let v = AccountFlagsView::from_raw(0x8);
        assert!(!v.auth_required);
        assert!(!v.auth_revocable);
        assert!(!v.auth_immutable);
        assert!(v.auth_clawback_enabled);
    }

    #[test]
    fn from_raw_revocable_only() {
        let v = AccountFlagsView::from_raw(0x2);
        assert!(!v.auth_required);
        assert!(v.auth_revocable);
        assert!(!v.auth_immutable);
        assert!(!v.auth_clawback_enabled);
    }

    // ── clawback_gate truth table ─────────────────────────────────────────────

    #[test]
    fn gate_absent_issuer_refuses_regardless_of_opt_in_false() {
        // An absent issuer refuses without an opt-in.
        assert_eq!(
            clawback_gate(open(), None, false),
            GateDecision::Refuse {
                reason: "issuer account is absent; cannot confirm clawback safety"
            },
        );
    }

    #[test]
    fn gate_absent_issuer_refuses_regardless_of_opt_in_true() {
        // An absent issuer refuses even with an opt-in.
        assert!(matches!(
            clawback_gate(open(), None, true),
            GateDecision::Refuse { .. }
        ));
    }

    #[test]
    fn gate_no_clawback_no_opt_in_proceed() {
        // clawback = false → Proceed (revocable informational only).
        let f = flags(false, true, false, false); // revocable = true, clawback = false
        assert_eq!(
            clawback_gate(open(), Some(&f), false),
            GateDecision::Proceed
        );
    }

    #[test]
    fn gate_no_clawback_with_opt_in_proceed() {
        let f = flags(false, false, false, false);
        assert_eq!(clawback_gate(open(), Some(&f), true), GateDecision::Proceed);
    }

    #[test]
    fn gate_clawback_enabled_no_opt_in_refuse_with_warning() {
        let f = flags(false, true, false, true);
        let decision = clawback_gate(open(), Some(&f), false);
        assert_eq!(
            decision,
            GateDecision::RefuseWithWarning {
                warning: CLAWBACK_WARNING
            }
        );
    }

    #[test]
    fn gate_clawback_enabled_with_opt_in_proceed() {
        let f = flags(false, true, false, true);
        assert_eq!(clawback_gate(open(), Some(&f), true), GateDecision::Proceed);
    }

    #[test]
    fn gate_revocable_only_proceed_without_opt_in() {
        // Revocable does NOT gate (see module doc).
        let f = flags(false, true, false, false);
        assert_eq!(
            clawback_gate(open(), Some(&f), false),
            GateDecision::Proceed
        );
    }

    #[test]
    fn gate_all_flags_no_opt_in_refuse_with_warning() {
        // All flags set including clawback: RefuseWithWarning without opt-in.
        let f = flags(true, true, true, true);
        assert!(matches!(
            clawback_gate(open(), Some(&f), false),
            GateDecision::RefuseWithWarning { .. }
        ));
    }

    #[test]
    fn gate_all_flags_with_opt_in_proceed() {
        // All flags set, opt-in present: Proceed.
        let f = flags(true, true, true, true);
        assert_eq!(clawback_gate(open(), Some(&f), true), GateDecision::Proceed);
    }

    #[test]
    fn gate_removal_proceeds_without_issuer_or_opt_in() {
        let remove = TrustlineChange::from_limit(Some(0)).unwrap();
        let clawback = flags(false, true, false, true);
        for issuer in [None, Some(&clawback)] {
            assert_eq!(clawback_gate(remove, issuer, false), GateDecision::Proceed);
        }
    }

    #[test]
    fn clawback_warning_constant_has_expected_prefix() {
        assert!(CLAWBACK_WARNING.starts_with("issuer-clawback-enabled"));
    }

    // ── Circle mainnet live-flags simulation ──────────────────────────────────

    #[test]
    fn circle_mainnet_usdc_flags_no_clawback_proceed() {
        // Live mainnet USDC flags (2026-06-11): revocable = true, clawback = false.
        let f = AccountFlagsView::from_raw(0x2); // AUTH_REVOCABLE_FLAG
        assert!(f.auth_revocable);
        assert!(!f.auth_clawback_enabled);
        assert_eq!(
            clawback_gate(open(), Some(&f), false),
            GateDecision::Proceed
        );
    }
}
