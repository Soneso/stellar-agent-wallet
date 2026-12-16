//! Shared amount-extraction helper for the pay/create-account tool family.
//!
//! `args` is either the caller-supplied simulate-time `args_value` or the
//! HMAC-bound commit-time `authoritative_args`
//! ([`crate::envelope_decode::decode_authoritative_args`]). For
//! `stellar_pay(_commit)` and `stellar_create_account(_commit)` both shapes
//! always carry the resolved key (`amount_stroops` / `starting_balance_stroops`,
//! a decimal string). The legacy unit-string keys (`amount`, `starting_balance`)
//! are read only as a fallback, for callers whose args predate the resolved
//! key.

use crate::amount::StellarAmount;
use crate::asset_id::{AssetIdError, CanonicalAsset};
/// Reads a stroop amount from a `serde_json::Value`, tolerating both the
/// decimal-string wire encoding and a legacy JSON number (and rejecting a
/// negative value, since every resolved-key consumer here expects a
/// non-negative amount).
use crate::wire_stroops::value_as_stroops_i64;

/// Tool family handled by [`resolve_pay_or_create_account_stroops`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AmountTool {
    /// `stellar_pay` and `stellar_pay_commit`.
    Pay,
    /// `stellar_create_account` and `stellar_create_account_commit`.
    CreateAccount,
}

/// Resolves the debit amount in stroops for `stellar_pay(_commit)` /
/// `stellar_create_account(_commit)` directly from `(tool, args)`.
///
/// This is the [`crate::policy::v1::EvalContext`]-free core the descriptor
/// derivation ([`crate::policy::v1::value::derive_value_class`]) calls before
/// an `EvalContext` exists.
///
/// Tries the resolved key first (`amount_stroops` for pay, or
/// `starting_balance_stroops` for create_account; accepts a decimal string or
/// JSON number). Falls back to the legacy unit-string key (`amount` /
/// `starting_balance`) only when the resolved key is absent. Payment units
/// match the asset; starting balances use `XLM`.
///
/// Returns `None` when both keys are absent or a present key does not parse.
pub(in crate::policy::v1) fn resolve_pay_or_create_account_stroops(
    tool: AmountTool,
    args: &serde_json::Value,
) -> Option<i64> {
    let (resolved_key, legacy_key) = match tool {
        AmountTool::Pay => ("amount_stroops", "amount"),
        AmountTool::CreateAccount => ("starting_balance_stroops", "starting_balance"),
    };

    if let Some(v) = args.get(resolved_key) {
        return value_as_stroops_i64(v);
    }

    if let Some(v) = args.get(legacy_key).and_then(|v| v.as_str()) {
        let asset = match tool {
            AmountTool::Pay => {
                let descriptor = args
                    .get("asset")
                    .and_then(|v| v.as_str())
                    .unwrap_or("native");
                match CanonicalAsset::parse_threshold_key(descriptor) {
                    Ok(asset @ CanonicalAsset::Classic { .. }) => asset,
                    Err(AssetIdError::Native) => CanonicalAsset::Native,
                    Ok(_) | Err(_) => return None,
                }
            }
            AmountTool::CreateAccount => CanonicalAsset::Native,
        };
        return asset
            .parse_amount(v)
            .or_else(|error| StellarAmount::parse_stroops(v).map_err(|_| error))
            .map(|a| a.as_stroops())
            .ok();
    }

    None
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use serde_json::json;

    use super::*;

    #[test]
    fn value_as_stroops_i64_reads_string() {
        assert_eq!(
            value_as_stroops_i64(&json!("9007199254740993")),
            Some(9_007_199_254_740_993)
        );
    }

    #[test]
    fn value_as_stroops_i64_reads_legacy_number() {
        assert_eq!(value_as_stroops_i64(&json!(42)), Some(42));
    }

    #[test]
    fn value_as_stroops_i64_rejects_malformed_string() {
        assert_eq!(value_as_stroops_i64(&json!("not-a-number")), None);
    }

    #[test]
    fn resolved_key_negative_value_is_none() {
        // A negative resolved-key value is malformed (pay and create_account
        // amounts are never negative); the shared reader's `>= 0` guard causes
        // this extractor to return `None` rather than a negative stroop amount.
        let args = json!({ "amount_stroops": "-100000000" });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
            None
        );
    }

    #[test]
    fn pay_resolved_key_present_is_used() {
        let args = json!({ "amount_stroops": "100000000", "amount": "999 XLM" });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
            Some(100_000_000),
            "resolved key must win over the legacy key when both are present"
        );
    }

    #[test]
    fn pay_commit_resolved_key_only_no_legacy_key() {
        // Matches envelope_decode's authoritative_args shape exactly: no
        // "amount" key at all.
        let args = json!({ "source": "G...", "destination": "G...", "amount_stroops": "100000000", "asset": "XLM" });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
            Some(100_000_000)
        );
    }

    #[test]
    fn pay_falls_back_to_legacy_amount_when_resolved_key_absent() {
        let args = json!({ "amount": "10 XLM", "asset": "native" });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
            Some(100_000_000)
        );
    }

    #[test]
    fn payment_fallback_units_follow_asset() {
        let issuer = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let args = json!({ "amount": "100 TST", "asset": format!("TST:{issuer}") });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
            Some(1_000_000_000)
        );
        for unit in ["XLM", "tst"] {
            let args = json!({ "amount": format!("100 {unit}"), "asset": format!("TST:{issuer}") });
            assert_eq!(
                resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
                None
            );
        }
    }

    #[test]
    fn payment_fallback_refuses_contract_asset_before_raw_stroops() {
        let contract = stellar_strkey::Contract([7; 32]).to_string();
        for amount in ["1 XLM", "10000000"] {
            let args = json!({ "amount": amount, "asset": contract.as_str() });
            assert_eq!(
                resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
                None
            );
        }
    }

    #[test]
    fn payment_fallback_refuses_invalid_asset_before_raw_stroops() {
        for amount in ["1 XLM", "10000000"] {
            let args = json!({ "amount": amount, "asset": "invalid" });
            assert_eq!(
                resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
                None
            );
        }
    }

    #[test]
    fn pay_version_crossing_numeric_amount_stroops_still_parses() {
        let args = json!({ "amount_stroops": 100_000_000 });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
            Some(100_000_000)
        );
    }

    #[test]
    fn create_account_resolved_key_only_matches_production_shape() {
        // Matches both simulate-time args_value AND commit-time
        // authoritative_args: only starting_balance_stroops, never
        // "starting_balance".
        let args = json!({ "starting_balance_stroops": "50000000" });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::CreateAccount, &args),
            Some(50_000_000)
        );
    }

    #[test]
    fn create_account_commit_resolved_key_only() {
        let args = json!({ "source": "G...", "destination": "G...", "starting_balance_stroops": "50000000" });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::CreateAccount, &args),
            Some(50_000_000)
        );
    }

    #[test]
    fn create_account_falls_back_to_legacy_starting_balance() {
        let args = json!({ "starting_balance": "5 XLM" });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::CreateAccount, &args),
            Some(50_000_000)
        );
    }

    #[test]
    fn neither_key_present_returns_none() {
        let args = json!({ "asset": "native" });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
            None
        );
    }

    #[test]
    fn malformed_resolved_key_does_not_fall_back_to_the_legacy_key() {
        // A malformed resolved-key value must not silently fall back to the
        // legacy key; it returns `None`.
        let args = json!({ "amount_stroops": "not-a-number", "amount": "10 XLM" });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
            None
        );
    }

    #[test]
    fn malformed_legacy_key_is_none() {
        let args = json!({ "amount": "not-a-number" });
        assert_eq!(
            resolve_pay_or_create_account_stroops(AmountTool::Pay, &args),
            None
        );
    }
}
