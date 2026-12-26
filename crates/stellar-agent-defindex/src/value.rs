//! The value that the policy gate judges for a vault call.
//!
//! Pass the same amounts that go into the arguments of the call. The policy then
//! judges the value that is signed.

use stellar_agent_core::policy::v1::{ActionKind, ValueLeg};

/// Returns one value leg per asset of a deposit: the desired amount is the most
/// that can leave the wallet for the vault.
///
/// `asset_addresses` comes from an inspection of the vault. Check the lengths
/// with [`crate::abi::VaultCall::validate_against_asset_count`] first. If they
/// differ, the surplus entries get no leg, so the policy does not see them.
#[must_use]
pub fn vault_deposit_value_legs(
    amounts_desired: &[i128],
    asset_addresses: &[String],
    vault_address: &str,
) -> Vec<ValueLeg> {
    amounts_desired
        .iter()
        .zip(asset_addresses.iter())
        .map(|(amount, asset)| ValueLeg {
            kind: ActionKind::VaultDeposit,
            amount: Some(*amount),
            asset: Some(asset.clone()),
            destination: Some(vault_address.to_owned()),
        })
        .collect()
}

/// Returns the value leg of a withdrawal.
///
/// The amount is the number of vault shares, not an amount of an asset. A
/// withdrawal is no debit ([`ActionKind::carries_debit`]), so the value caps of
/// the policy skip it. It names no asset, because it counts shares.
#[must_use]
pub fn vault_withdraw_value_leg(withdraw_shares: i128, vault_address: &str) -> ValueLeg {
    ValueLeg {
        kind: ActionKind::VaultWithdraw,
        amount: Some(withdraw_shares),
        asset: None,
        destination: Some(vault_address.to_owned()),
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
    use super::{vault_deposit_value_legs, vault_withdraw_value_leg};
    use stellar_agent_core::policy::v1::ActionKind;

    #[test]
    fn vault_deposit_value_legs_one_leg_per_asset_with_matching_amount_and_asset() {
        const VAULT: &str = "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN";
        let asset_a = "CAQCFVLOBK5GIULPNZRGATJJMIZL5BSP7X5YJVMGCPTUEPFM4AVSRCJU".to_owned();
        let asset_b = "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD".to_owned();
        let amounts_desired = vec![250_000_000_i128, 9_007_199_254_740_993_i128];
        let asset_addresses = vec![asset_a.clone(), asset_b.clone()];

        let legs = vault_deposit_value_legs(&amounts_desired, &asset_addresses, VAULT);

        assert_eq!(legs.len(), 2);
        for (leg, (expected_amount, expected_asset)) in legs
            .iter()
            .zip(amounts_desired.iter().zip(asset_addresses.iter()))
        {
            assert_eq!(leg.kind, ActionKind::VaultDeposit);
            assert!(leg.kind.carries_debit(), "a vault deposit is a debit");
            // Single-decode invariant: the leg amount is exactly the
            // `amounts_desired` entry later placed into `VaultDepositArgs`.
            assert_eq!(leg.amount, Some(*expected_amount));
            assert_eq!(leg.asset.as_deref(), Some(expected_asset.as_str()));
            assert_eq!(leg.destination.as_deref(), Some(VAULT));
        }
    }

    #[test]
    fn vault_deposit_value_legs_empty_amounts_yields_no_legs() {
        const VAULT: &str = "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN";
        let legs = vault_deposit_value_legs(&[], &[], VAULT);
        assert!(legs.is_empty());
    }

    #[test]
    fn vault_withdraw_value_leg_carries_shares_as_amount_no_asset_non_debit() {
        const VAULT: &str = "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN";
        let withdraw_shares = 9_007_199_254_740_993_i128;

        let leg = vault_withdraw_value_leg(withdraw_shares, VAULT);

        assert_eq!(leg.kind, ActionKind::VaultWithdraw);
        assert!(
            !leg.kind.carries_debit(),
            "a vault withdrawal returns funds; it is not a spendable-balance debit"
        );
        // Single-decode invariant: the leg amount is exactly `withdraw_shares`,
        // the same integer placed into `VaultWithdrawArgs.withdraw_shares`.
        assert_eq!(leg.amount, Some(withdraw_shares));
        assert_eq!(leg.asset, None);
        assert_eq!(leg.destination.as_deref(), Some(VAULT));
    }
}
