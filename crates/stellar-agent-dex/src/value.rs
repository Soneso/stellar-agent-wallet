//! The value that the policy gate judges for a swap.

use stellar_agent_core::policy::v1::{ActionKind, ValueLeg};

/// Returns the value leg of a swap: the most that can leave the wallet, in the
/// input token.
///
/// The destination is the router that the wallet calls. The router is
/// expected to send the tokens to the pair.
///
/// Pass the same amount and resolved path that go into
/// [`crate::abi::TradeArgs`]. The policy then judges the value that is signed.
/// For an empty path the leg has no asset, and the swap itself is refused later.
#[must_use]
pub fn dex_trade_value_leg(
    qty_in: i128,
    canonical_path: &[String],
    router_address: &str,
) -> ValueLeg {
    ValueLeg {
        kind: ActionKind::DexTrade,
        amount: Some(qty_in),
        asset: canonical_path.first().cloned(),
        destination: Some(router_address.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]
    use super::dex_trade_value_leg;
    use stellar_agent_core::policy::v1::ActionKind;

    #[test]
    fn dex_trade_value_leg_carries_send_side_amount_asset_and_router_destination() {
        const ROUTER: &str = "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD";
        let canonical_path = vec![
            "CAQCFVLOBK5GIULPNZRGATJJMIZL5BSP7X5YJVMGCPTUEPFM4AVSRCJU".to_owned(),
            "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD".to_owned(),
        ];
        let qty_in = 9_007_199_254_740_993_i128;

        let leg = dex_trade_value_leg(qty_in, &canonical_path, ROUTER);

        assert_eq!(leg.kind, ActionKind::DexTrade);
        assert!(leg.kind.carries_debit(), "the send side is a debit");
        // Single-decode invariant: the leg amount is exactly `qty_in`, the same
        // integer placed into `TradeArgs.amount_in`.
        assert_eq!(leg.amount, Some(qty_in));
        assert_eq!(leg.asset.as_deref(), Some(canonical_path[0].as_str()));
        assert_eq!(leg.destination.as_deref(), Some(ROUTER));
    }

    #[test]
    fn dex_trade_value_leg_does_not_carry_the_receive_side() {
        const ROUTER: &str = "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD";
        let canonical_path = vec![
            "CAQCFVLOBK5GIULPNZRGATJJMIZL5BSP7X5YJVMGCPTUEPFM4AVSRCJU".to_owned(),
            "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD".to_owned(),
        ];
        let leg = dex_trade_value_leg(1_000_000_i128, &canonical_path, ROUTER);
        assert_ne!(
            leg.asset.as_deref(),
            Some(canonical_path[1].as_str()),
            "the leg must not carry the receive-side (last) path element"
        );
    }

    #[test]
    fn dex_trade_value_leg_empty_path_degrades_asset_to_none_without_panicking() {
        const ROUTER: &str = "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD";
        let leg = dex_trade_value_leg(1_000_000_i128, &[], ROUTER);
        assert_eq!(leg.amount, Some(1_000_000_i128));
        assert_eq!(leg.asset, None);
        assert_eq!(leg.destination.as_deref(), Some(ROUTER));
    }
}
