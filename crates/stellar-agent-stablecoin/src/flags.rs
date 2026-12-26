//! The clawback gate: whether an issuer's live flags allow a trustline change.

use stellar_agent_network::account::AccountFlagsView;

use crate::change::TrustlineChange;

/// Warning that the issuer of a trustline can take the tokens back.
pub const CLAWBACK_WARNING: &str =
    "issuer-clawback-enabled — this issuer can recover tokens from your trustline";

/// What the clawback gate decided for a trustline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    /// The change removes the line, the clawback flag is off, or an opt-in covers
    /// the line.
    Proceed,

    /// The issuer can claw tokens back, and no opt-in covers the trustline.
    ///
    /// A verified `ApprovalKind::TrustlineClawbackOptIn` record clears the refusal,
    /// so the caller can request one and show the warning.
    RefuseWithWarning {
        /// Always [`CLAWBACK_WARNING`].
        warning: &'static str,
    },

    /// The issuer account is absent. No opt-in clears this refusal.
    Refuse {
        /// Why the trustline is refused.
        reason: &'static str,
    },
}

/// Decides whether a trustline change may proceed under the issuer's live flags.
///
/// | `change` | `flags` | `opt_in_present` | Decision |
/// |---|---|---|---|
/// | removes | any | any | [`GateDecision::Proceed`] |
/// | opens | `None` | any | [`GateDecision::Refuse`] |
/// | opens | clawback off | any | [`GateDecision::Proceed`] |
/// | opens | clawback on | `false` | [`GateDecision::RefuseWithWarning`] |
/// | opens | clawback on | `true` | [`GateDecision::Proceed`] |
///
/// `auth_revocable` does not gate. Both Circle issuers on mainnet had it set on
/// 2026-06-11, so gating on it would refuse the pinned assets.
///
/// # Obligations of the caller
///
/// - Pass `None` for `flags` only when the issuer account is absent. Refuse every
///   other read error before the call, because this refusal names an absent
///   account as its reason.
/// - For a line that opens, set `opt_in_present` only when
///   [`verified_trustline_clawback_opt_in`] accepts its network, code and issuer now,
///   under the protections and policy of the active profile.
///
/// [`verified_trustline_clawback_opt_in`]: stellar_agent_core::approval::PendingApprovalStore::verified_trustline_clawback_opt_in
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
