//! The record of a proposed trustline change, with the decision of the clawback gate.

use serde::{Deserialize, Serialize};
use stellar_agent_network::account::AccountFlagsView;

use crate::change::TrustlineChange;
use crate::flags::{GateDecision, clawback_gate};
use crate::resolve::ResolvedAsset;

/// A proposed `ChangeTrust` operation, for the operator and for JSON output.
///
/// It holds no XDR. The caller builds the envelope separately, so the preview does
/// not prove what is signed.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustlinePreview {
    /// The asset code, in its exact case.
    pub code: String,

    /// The full G-strkey of the issuer.
    ///
    /// Text for people should shorten it to its first and last five characters.
    pub issuer: String,

    /// The explicit limit in stroops. `None` means `i64::MAX`, and `0` removes the
    /// line.
    ///
    /// It is written as a decimal string, because a consumer that reads numbers as
    /// binary64 cannot represent every integer above `2^53`. A number is still read.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "stellar_agent_core::wire_stroops::i64_opt"
    )]
    pub limit_stroops: Option<i64>,

    /// Whether the issuer is the one that the wallet pins for the code.
    pub is_pinned: bool,

    /// The issuer's live flags. `None` when the issuer account is absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_flags: Option<AccountFlagsView>,

    /// The decision of the clawback gate.
    ///
    /// The caller submits the operation only on [`GateDecisionView::Proceed`].
    pub gate_decision: GateDecisionView,
}

/// The serializable form of [`GateDecision`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GateDecisionView {
    /// See [`GateDecision::Proceed`].
    Proceed,
    /// See [`GateDecision::RefuseWithWarning`].
    RefuseWithWarning {
        /// The warning text.
        warning: String,
    },
    /// See [`GateDecision::Refuse`].
    Refuse {
        /// Why the trustline is refused.
        reason: String,
    },
}

impl From<GateDecision> for GateDecisionView {
    fn from(d: GateDecision) -> Self {
        match d {
            GateDecision::Proceed => Self::Proceed,
            GateDecision::RefuseWithWarning { warning } => Self::RefuseWithWarning {
                warning: warning.to_owned(),
            },
            GateDecision::Refuse { reason } => Self::Refuse {
                reason: reason.to_owned(),
            },
        }
    }
}

impl TrustlinePreview {
    /// Builds the preview, with the decision of [`clawback_gate`] in it.
    ///
    /// Take `asset` from [`crate::resolve::resolve_denomination`], called with the
    /// same `change`. It refuses USDT, lookalikes and pin mismatches for a line that
    /// opens, and this function repeats none of these checks. `flags` and
    /// `opt_in_present` carry the obligations of [`clawback_gate`].
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::account::AccountFlagsView;
    /// use stellar_agent_stablecoin::change::TrustlineChange;
    /// use stellar_agent_stablecoin::preview::{GateDecisionView, TrustlinePreview};
    /// use stellar_agent_stablecoin::resolve::ResolvedAsset;
    ///
    /// let asset = ResolvedAsset {
    ///     code: "USDC".to_owned(),
    ///     issuer: "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
    ///     is_pinned: true,
    /// };
    /// let flags = AccountFlagsView::from_raw(0x2); // revocable only
    /// let change = TrustlineChange::from_limit(None).unwrap();
    /// let preview = TrustlinePreview::build(asset, change, Some(&flags), false);
    /// assert_eq!(preview.code, "USDC");
    /// assert!(matches!(preview.gate_decision, GateDecisionView::Proceed));
    /// ```
    #[must_use]
    pub fn build(
        asset: ResolvedAsset,
        change: TrustlineChange,
        flags: Option<&AccountFlagsView>,
        opt_in_present: bool,
    ) -> Self {
        let gate = clawback_gate(change, flags, opt_in_present);
        Self {
            code: asset.code,
            issuer: asset.issuer,
            limit_stroops: change.limit_stroops(),
            is_pinned: asset.is_pinned,
            issuer_flags: flags.cloned(),
            gate_decision: gate.into(),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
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

    fn make_asset(code: &str, issuer: &str, is_pinned: bool) -> ResolvedAsset {
        ResolvedAsset {
            code: code.to_owned(),
            issuer: issuer.to_owned(),
            is_pinned,
        }
    }

    fn change(limit: Option<i64>) -> TrustlineChange {
        TrustlineChange::from_limit(limit).unwrap()
    }

    const TESTNET_USDC_ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

    #[test]
    fn preview_no_clawback_gate_proceed() {
        let asset = make_asset("USDC", TESTNET_USDC_ISSUER, true);
        let flags = AccountFlagsView::from_raw(0x2); // revocable
        let preview = TrustlinePreview::build(asset, change(None), Some(&flags), false);
        assert_eq!(preview.code, "USDC");
        assert_eq!(preview.issuer, TESTNET_USDC_ISSUER);
        assert!(preview.is_pinned);
        assert!(preview.issuer_flags.is_some());
        assert!(matches!(preview.gate_decision, GateDecisionView::Proceed));
        assert!(preview.limit_stroops.is_none());
    }

    #[test]
    fn preview_clawback_no_opt_in_refuse_with_warning() {
        let asset = make_asset("MYTOKEN", TESTNET_USDC_ISSUER, false);
        let flags = AccountFlagsView::from_raw(0x8); // clawback only
        let preview = TrustlinePreview::build(asset, change(None), Some(&flags), false);
        assert!(matches!(
            preview.gate_decision,
            GateDecisionView::RefuseWithWarning { .. }
        ));
    }

    #[test]
    fn preview_clawback_with_opt_in_proceed() {
        let asset = make_asset("MYTOKEN", TESTNET_USDC_ISSUER, false);
        let flags = AccountFlagsView::from_raw(0x8); // clawback only
        let preview = TrustlinePreview::build(asset, change(None), Some(&flags), true);
        assert!(matches!(preview.gate_decision, GateDecisionView::Proceed));
    }

    #[test]
    fn preview_absent_issuer_refuse() {
        let asset = make_asset("USDC", TESTNET_USDC_ISSUER, true);
        let preview = TrustlinePreview::build(asset, change(None), None, false);
        assert!(preview.issuer_flags.is_none());
        assert!(matches!(
            preview.gate_decision,
            GateDecisionView::Refuse { .. }
        ));
    }

    #[test]
    fn preview_with_explicit_limit() {
        let asset = make_asset("USDC", TESTNET_USDC_ISSUER, true);
        let flags = AccountFlagsView::from_raw(0x0);
        let limit = 1_000_000_000i64; // 100 USDC at 7 decimals
        let preview = TrustlinePreview::build(asset, change(Some(limit)), Some(&flags), false);
        assert_eq!(preview.limit_stroops, Some(1_000_000_000));

        let json = serde_json::to_value(&preview).unwrap();
        assert_eq!(
            json["limit_stroops"], "1000000000",
            "limit_stroops must serialize as a decimal string"
        );
    }

    #[test]
    fn preview_limit_stroops_omitted_from_json_when_none() {
        let asset = make_asset("USDC", TESTNET_USDC_ISSUER, true);
        let flags = AccountFlagsView::from_raw(0x0);
        let preview = TrustlinePreview::build(asset, change(None), Some(&flags), false);

        let json = serde_json::to_value(&preview).unwrap();
        assert!(json.get("limit_stroops").is_none());

        // The `with = "...::i64_opt"` custom deserializer suppresses serde's
        // implicit missing-field-means-None for `Option<T>`; `#[serde(default)]`
        // restores it. Without it, deserializing this None-produced,
        // field-omitted JSON would fail with "missing field `limit_stroops`".
        let round_tripped: TrustlinePreview = serde_json::from_value(json)
            .expect("omitted limit_stroops must deserialize back to None, not error");
        assert_eq!(round_tripped.limit_stroops, None);
    }

    #[test]
    fn preview_limit_stroops_round_trips_i64_max() {
        let asset = make_asset("USDC", TESTNET_USDC_ISSUER, true);
        let flags = AccountFlagsView::from_raw(0x0);
        let preview = TrustlinePreview::build(asset, change(Some(i64::MAX)), Some(&flags), false);

        let json = serde_json::to_value(&preview).unwrap();
        assert_eq!(json["limit_stroops"], "9223372036854775807");
        let round_tripped: TrustlinePreview = serde_json::from_value(json).unwrap();
        assert_eq!(round_tripped.limit_stroops, Some(i64::MAX));
    }

    #[test]
    fn gate_decision_view_serde_roundtrip() {
        let cases = vec![
            GateDecisionView::Proceed,
            GateDecisionView::RefuseWithWarning {
                warning: "some warning".to_owned(),
            },
            GateDecisionView::Refuse {
                reason: "issuer account is absent".to_owned(),
            },
        ];
        for case in cases {
            let json = serde_json::to_string(&case).unwrap();
            let back: GateDecisionView = serde_json::from_str(&json).unwrap();
            assert_eq!(case, back, "serde round-trip failed for: {json}");
        }
    }
}
