//! Arguments of the vault calls and their checks.

use serde::{Deserialize, Serialize};
use stellar_agent_core::policy::v1::ValueLeg;
use thiserror::Error;

use crate::inspection::VaultInspection;
use crate::preview::VaultOperationPreview;
use crate::value::{vault_deposit_value_legs, vault_withdraw_value_leg};

/// What a deposit and a withdrawal do differently on the path that they share:
/// the CLI, the MCP server, the inspection and the submission.
pub trait VaultCall: std::any::Any + Send + Sync {
    /// Tool name in the policy gate, the audit log and the submission record.
    const TOOL: &'static str;
    /// Verb in the policy gate and the submission record of the CLI.
    const VERB: &'static str;
    /// Name of the operation in results, logs and refusals.
    const ACTION: &'static str;
    /// Whether [`Self::value_legs`] needs the vault's assets, which only an
    /// inspection gives.
    const LEGS_NAME_ASSETS: bool;

    /// `C...` address of the vault.
    fn vault_address(&self) -> &str;

    /// `C...` address of the smart account that calls the vault.
    fn source_address(&self) -> &str;

    /// Whether the user accepts an upgradable vault that they do not manage.
    fn override_upgradable(&self) -> bool;

    /// Checks the arguments without knowledge of the vault.
    ///
    /// # Errors
    ///
    /// [`VaultAbiError`] names the rule that the arguments break.
    fn validate_structure(&self) -> Result<(), VaultAbiError>;

    /// Checks that the call holds one amount for each asset of the vault.
    ///
    /// The count must come from a vault that runs the pinned code.
    ///
    /// # Errors
    ///
    /// [`VaultAbiError`] when a list has another length.
    fn validate_against_asset_count(
        &self,
        expected_asset_count: usize,
    ) -> Result<(), VaultAbiError>;

    /// Returns the value that the policy gate judges. `assets` comes from the
    /// inspection.
    fn value_legs(&self, assets: &[WalletAssetStrategySet]) -> Vec<ValueLeg>;

    /// Returns the preview of the call for the inspected vault.
    fn preview(&self, chain_id: &str, inspection: &VaultInspection) -> VaultOperationPreview;
}

/// Arguments of a deposit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultDepositArgs {
    /// `C...` address of the vault.
    pub vault_address: String,
    /// Amount to deposit of each asset, in base units of that asset and in the
    /// vault's order. No more than this leaves the wallet.
    pub amounts_desired: Vec<i128>,
    /// Least amount of each asset that the vault must take, in the same order.
    ///
    /// The caller must give it. A missing list does not parse, and the wallet fills
    /// in no zero. An explicit zero is accepted and gives no protection.
    pub amounts_min: Vec<i128>,
    /// `C...` address of the smart account that deposits.
    pub from_address: String,
    /// Whether the vault invests the funds at once.
    pub invest: bool,
    /// Accepts an upgradable vault that `from_address` does not manage alone.
    #[serde(default)]
    pub override_upgradable: bool,
}

/// Arguments of a withdrawal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultWithdrawArgs {
    /// `C...` address of the vault.
    pub vault_address: String,
    /// Number of vault shares to redeem.
    pub withdraw_shares: i128,
    /// Least amount of each asset to receive, in base units of that asset and in
    /// the vault's order. The rule of [`VaultDepositArgs::amounts_min`] applies.
    pub min_amounts_out: Vec<i128>,
    /// `C...` address of the smart account that withdraws.
    pub from_address: String,
    /// Accepts an upgradable vault that `from_address` does not manage alone.
    #[serde(default)]
    pub override_upgradable: bool,
}

/// A strategy that invests an asset of the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletStrategy {
    /// Address of the strategy.
    pub address: String,
    /// Whether the strategy runs the pinned Blend code. Only
    /// [`crate::inspection::inspect_vault`] determines it.
    ///
    /// `false` is no proof of other code: the lookup can also have failed, or the
    /// two endpoints disagreed. Do not use it to clear a strategy.
    pub is_blend_strategy: bool,
}

/// An asset of the vault and its strategies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletAssetStrategySet {
    /// Address of the asset's token contract.
    pub address: String,
    /// Strategies that invest the asset.
    pub strategies: Vec<WalletStrategy>,
}

/// Refusal of the arguments of a vault call.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VaultAbiError {
    /// The two lists of a deposit differ in length.
    #[error(
        "deposit: amounts_min length {amounts_min_len} != amounts_desired length {amounts_desired_len} (structural refuse)"
    )]
    DepositLengthMismatch {
        /// Length of `amounts_desired`.
        amounts_desired_len: usize,
        /// Length of `amounts_min`.
        amounts_min_len: usize,
    },

    /// A deposit does not hold one amount for each asset of the vault.
    #[error(
        "deposit: amounts_desired length {amounts_desired_len} or amounts_min length \
         {amounts_min_len} != expected vault asset count {expected_asset_count} (structural refuse)"
    )]
    DepositAmountsLengthMismatch {
        /// Length of `amounts_desired`.
        amounts_desired_len: usize,
        /// Length of `amounts_min`.
        amounts_min_len: usize,
        /// Number of assets of the vault.
        expected_asset_count: usize,
    },

    /// A withdrawal does not hold one minimum for each asset of the vault.
    #[error(
        "withdraw: min_amounts_out length {actual_len} != vault asset count {expected_len} (structural refuse)"
    )]
    WithdrawMinLengthMismatch {
        /// Number of assets of the vault.
        expected_len: usize,
        /// Length of `min_amounts_out`.
        actual_len: usize,
    },

    /// A deposit holds no amount.
    #[error("deposit: amounts_desired must not be empty")]
    DepositAmountsEmpty,

    /// An entry of `amounts_desired` is negative, or all are zero. A zero next to
    /// a positive amount is valid.
    #[error("deposit: amounts_desired must hold a positive amount and no negative one")]
    DepositAmountsNotPositive,

    /// A minimum amount is negative.
    #[error("the minimum amounts must not be negative")]
    NegativeFloor,

    /// The number of shares is not positive.
    #[error("withdraw: withdraw_shares must be positive")]
    WithdrawSharesNotPositive,

    /// A withdrawal holds no minimum.
    #[error("withdraw: min_amounts_out must not be empty")]
    WithdrawMinAmountsEmpty,
}

fn refuse_negative_floor(floors: &[i128]) -> Result<(), VaultAbiError> {
    if floors.iter().any(|floor| *floor < 0) {
        return Err(VaultAbiError::NegativeFloor);
    }
    Ok(())
}

impl VaultCall for VaultDepositArgs {
    const TOOL: &'static str = "stellar_defindex_vault_deposit";
    const VERB: &'static str = "vault_deposit";
    const ACTION: &'static str = "deposit";
    const LEGS_NAME_ASSETS: bool = true;

    fn vault_address(&self) -> &str {
        &self.vault_address
    }

    fn source_address(&self) -> &str {
        &self.from_address
    }

    fn override_upgradable(&self) -> bool {
        self.override_upgradable
    }

    fn value_legs(&self, assets: &[WalletAssetStrategySet]) -> Vec<ValueLeg> {
        let asset_addresses: Vec<String> = assets.iter().map(|a| a.address.clone()).collect();
        vault_deposit_value_legs(&self.amounts_desired, &asset_addresses, &self.vault_address)
    }

    fn preview(&self, chain_id: &str, inspection: &VaultInspection) -> VaultOperationPreview {
        VaultOperationPreview::from_deposit(
            self,
            chain_id,
            inspection.is_upgradable,
            inspection.roles.clone(),
            inspection.assets.clone(),
        )
    }

    fn validate_structure(&self) -> Result<(), VaultAbiError> {
        if self.amounts_desired.is_empty() {
            return Err(VaultAbiError::DepositAmountsEmpty);
        }
        if self.amounts_min.len() != self.amounts_desired.len() {
            return Err(VaultAbiError::DepositLengthMismatch {
                amounts_desired_len: self.amounts_desired.len(),
                amounts_min_len: self.amounts_min.len(),
            });
        }
        if self.amounts_desired.iter().any(|amount| *amount < 0)
            || self.amounts_desired.iter().all(|amount| *amount == 0)
        {
            return Err(VaultAbiError::DepositAmountsNotPositive);
        }
        refuse_negative_floor(&self.amounts_min)
    }

    fn validate_against_asset_count(
        &self,
        expected_asset_count: usize,
    ) -> Result<(), VaultAbiError> {
        let desired_len = self.amounts_desired.len();
        let min_len = self.amounts_min.len();
        if desired_len != expected_asset_count || min_len != expected_asset_count {
            return Err(VaultAbiError::DepositAmountsLengthMismatch {
                amounts_desired_len: desired_len,
                amounts_min_len: min_len,
                expected_asset_count,
            });
        }
        Ok(())
    }
}

impl VaultCall for VaultWithdrawArgs {
    const TOOL: &'static str = "stellar_defindex_vault_withdraw";
    const VERB: &'static str = "vault_withdraw";
    const ACTION: &'static str = "withdraw";
    const LEGS_NAME_ASSETS: bool = false;

    fn vault_address(&self) -> &str {
        &self.vault_address
    }

    fn source_address(&self) -> &str {
        &self.from_address
    }

    fn override_upgradable(&self) -> bool {
        self.override_upgradable
    }

    fn value_legs(&self, _assets: &[WalletAssetStrategySet]) -> Vec<ValueLeg> {
        vec![vault_withdraw_value_leg(
            self.withdraw_shares,
            &self.vault_address,
        )]
    }

    fn preview(&self, chain_id: &str, inspection: &VaultInspection) -> VaultOperationPreview {
        VaultOperationPreview::from_withdraw(
            self,
            chain_id,
            inspection.is_upgradable,
            inspection.roles.clone(),
            inspection.assets.clone(),
        )
    }

    fn validate_structure(&self) -> Result<(), VaultAbiError> {
        if self.withdraw_shares <= 0 {
            return Err(VaultAbiError::WithdrawSharesNotPositive);
        }
        if self.min_amounts_out.is_empty() {
            return Err(VaultAbiError::WithdrawMinAmountsEmpty);
        }
        refuse_negative_floor(&self.min_amounts_out)
    }

    fn validate_against_asset_count(
        &self,
        expected_asset_count: usize,
    ) -> Result<(), VaultAbiError> {
        if self.min_amounts_out.len() != expected_asset_count {
            return Err(VaultAbiError::WithdrawMinLengthMismatch {
                expected_len: expected_asset_count,
                actual_len: self.min_amounts_out.len(),
            });
        }
        Ok(())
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

    use super::*;

    fn test_deposit_args(desired_len: usize, min_len: usize) -> VaultDepositArgs {
        VaultDepositArgs {
            vault_address: "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN".to_owned(),
            amounts_desired: vec![1_000_000; desired_len],
            amounts_min: vec![900_000; min_len],
            from_address: "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD".to_owned(),
            invest: false,
            override_upgradable: false,
        }
    }

    fn test_withdraw_args(shares: i128, min_out_len: usize) -> VaultWithdrawArgs {
        VaultWithdrawArgs {
            vault_address: "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN".to_owned(),
            withdraw_shares: shares,
            min_amounts_out: vec![900_000; min_out_len],
            from_address: "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD".to_owned(),
            override_upgradable: false,
        }
    }

    // ── Deposit structural validation ────────────────────────────────────────

    /// A zero passes beside a positive amount. A negative amount and a deposit of
    /// nothing refuse.
    #[test]
    fn deposit_valid_args_pass() {
        let mut args = test_deposit_args(2, 2);
        for (amounts_desired, valid) in [
            ([1_000_000, 1_000_000], true),
            ([0, 1], true),
            ([1, 0], true),
            ([0, 0], false),
            ([1, -1], false),
        ] {
            args.amounts_desired = amounts_desired.to_vec();
            let refusal = args.validate_structure();
            assert_eq!(refusal.is_ok(), valid, "{amounts_desired:?}: {refusal:?}");
            assert_eq!(
                matches!(refusal, Err(VaultAbiError::DepositAmountsNotPositive)),
                !valid
            );
        }
    }

    #[test]
    fn deposit_empty_amounts_refuses() {
        let args = test_deposit_args(0, 0);
        assert!(
            matches!(
                args.validate_structure(),
                Err(VaultAbiError::DepositAmountsEmpty)
            ),
            "empty amounts_desired must refuse"
        );
    }

    #[test]
    fn deposit_min_length_mismatch_refuses() {
        let args = test_deposit_args(2, 3);
        assert!(
            matches!(
                args.validate_structure(),
                Err(VaultAbiError::DepositLengthMismatch { .. })
            ),
            "min length mismatch must refuse"
        );
    }

    #[test]
    fn deposit_asset_count_mismatch_refuses() {
        // amounts_desired=2, amounts_min=2 but expected=3 → both mismatch.
        let args = test_deposit_args(2, 2);
        assert!(
            matches!(
                args.validate_against_asset_count(3),
                Err(VaultAbiError::DepositAmountsLengthMismatch {
                    amounts_desired_len: 2,
                    amounts_min_len: 2,
                    expected_asset_count: 3
                })
            ),
            "asset count mismatch must refuse"
        );
    }

    #[test]
    fn deposit_asset_count_desired_mismatch_only_refuses() {
        // amounts_desired=1, amounts_min=3, expected=3 → desired differs.
        let args = test_deposit_args(1, 3);
        assert!(
            matches!(
                args.validate_against_asset_count(3),
                Err(VaultAbiError::DepositAmountsLengthMismatch {
                    amounts_desired_len: 1,
                    amounts_min_len: 3,
                    expected_asset_count: 3
                })
            ),
            "amounts_desired length mismatch alone must refuse"
        );
    }

    #[test]
    fn deposit_asset_count_min_mismatch_only_refuses() {
        // amounts_desired=3, amounts_min=1, expected=3 → min differs.
        let args = test_deposit_args(3, 1);
        assert!(
            matches!(
                args.validate_against_asset_count(3),
                Err(VaultAbiError::DepositAmountsLengthMismatch {
                    amounts_desired_len: 3,
                    amounts_min_len: 1,
                    expected_asset_count: 3
                })
            ),
            "amounts_min length mismatch alone must refuse"
        );
    }

    #[test]
    fn deposit_asset_count_both_correct_passes() {
        let args = test_deposit_args(2, 2);
        assert!(
            args.validate_against_asset_count(2).is_ok(),
            "both vectors matching asset count must pass"
        );
    }

    // ── Withdraw structural validation ───────────────────────────────────────

    #[test]
    fn withdraw_valid_args_pass() {
        let args = test_withdraw_args(1_000_000, 2);
        assert!(args.validate_structure().is_ok());
    }

    #[test]
    fn withdraw_zero_shares_refuses() {
        let args = test_withdraw_args(0, 2);
        assert!(
            matches!(
                args.validate_structure(),
                Err(VaultAbiError::WithdrawSharesNotPositive)
            ),
            "zero shares must refuse"
        );
    }

    #[test]
    fn withdraw_negative_shares_refuses() {
        let args = test_withdraw_args(-1, 2);
        assert!(
            matches!(
                args.validate_structure(),
                Err(VaultAbiError::WithdrawSharesNotPositive)
            ),
            "negative shares must refuse"
        );
    }

    #[test]
    fn withdraw_empty_min_out_refuses() {
        let args = test_withdraw_args(1_000_000, 0);
        assert!(
            matches!(
                args.validate_structure(),
                Err(VaultAbiError::WithdrawMinAmountsEmpty)
            ),
            "empty min_amounts_out must refuse"
        );
    }

    #[test]
    fn withdraw_asset_count_mismatch_refuses() {
        let args = test_withdraw_args(1_000_000, 2);
        assert!(
            matches!(
                args.validate_against_asset_count(3),
                Err(VaultAbiError::WithdrawMinLengthMismatch { .. })
            ),
            "asset count mismatch must refuse"
        );
    }

    /// Deposit and withdraw each carry their own tool, verb and action, size
    /// their own value legs, and build their own preview.
    #[test]
    fn each_vault_operation_carries_its_own_identity() {
        use stellar_agent_core::policy::v1::ActionKind;
        let vault = stellar_strkey::Contract([1; 32]).to_string().to_string();
        let asset = stellar_strkey::Contract([2; 32]).to_string().to_string();
        let assets = vec![WalletAssetStrategySet {
            address: asset.clone(),
            strategies: vec![],
        }];
        let inspection = crate::inspection::VaultInspection {
            is_upgradable: false,
            roles: crate::roles::read_vault_roles(&stellar_xdr::ScMap::default()).unwrap(),
            management_mode: crate::roles::VaultManagementMode::NotManager,
            assets: assets.clone(),
        };
        let deposit = VaultDepositArgs {
            vault_address: vault.clone(),
            amounts_desired: vec![7],
            amounts_min: vec![5],
            from_address: asset.clone(),
            invest: false,
            override_upgradable: false,
        };
        let withdraw = VaultWithdrawArgs {
            vault_address: vault.clone(),
            withdraw_shares: 9,
            min_amounts_out: vec![3],
            from_address: asset.clone(),
            override_upgradable: false,
        };
        assert_eq!(
            (
                VaultDepositArgs::TOOL,
                VaultDepositArgs::VERB,
                VaultDepositArgs::ACTION
            ),
            ("stellar_defindex_vault_deposit", "vault_deposit", "deposit")
        );
        assert_eq!(
            (
                VaultWithdrawArgs::TOOL,
                VaultWithdrawArgs::VERB,
                VaultWithdrawArgs::ACTION
            ),
            (
                "stellar_defindex_vault_withdraw",
                "vault_withdraw",
                "withdraw"
            )
        );
        let legs = deposit.value_legs(&assets);
        assert_eq!(legs.len(), 1);
        assert!(matches!(legs[0].kind, ActionKind::VaultDeposit));
        assert_eq!(legs[0].amount, Some(7));
        assert_eq!(legs[0].asset.as_deref(), Some(asset.as_str()));
        assert_eq!(legs[0].destination.as_deref(), Some(vault.as_str()));
        let legs = withdraw.value_legs(&assets);
        assert_eq!(legs.len(), 1);
        assert!(matches!(legs[0].kind, ActionKind::VaultWithdraw));
        assert_eq!(legs[0].amount, Some(9));
        assert_eq!(legs[0].destination.as_deref(), Some(vault.as_str()));
        let preview = deposit.preview("stellar:testnet", &inspection);
        assert!(matches!(
            preview.operation,
            crate::preview::VaultOperation::Deposit
        ));
        assert_eq!(preview.amounts, vec![7]);
        let preview = withdraw.preview("stellar:testnet", &inspection);
        assert!(matches!(
            preview.operation,
            crate::preview::VaultOperation::Withdraw
        ));
        assert_eq!(preview.withdraw_shares, 9);
    }
}
