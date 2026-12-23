//! Wallet-authored DeFindex vault ABI types.
//!
//! # ABI provenance
//!
//! All type names and field orderings are derived from the canonical DeFindex
//! vault interface at
//! `vault/src/interface.rs` (GPL-3.0, interface-bind only).
//!
//! ## `deposit` signature
//!
//! ```text
//! fn deposit(
//!     e: Env,
//!     amounts_desired: Vec<i128>,
//!     amounts_min: Vec<i128>,
//!     from: Address,
//!     invest: bool,
//! ) -> Result<(Vec<i128>, i128, Option<Vec<Option<AssetInvestmentAllocation>>>), ContractError>
//! ```
//!
//! Source: the DeFindex vault `interface.rs` `deposit` declaration.
//!
//! ## `withdraw` signature
//!
//! ```text
//! fn withdraw(
//!     e: Env,
//!     df_amount: i128,       // trait: df_amount; impl: withdraw_shares
//!     min_amounts_out: Vec<i128>,
//!     from: Address,
//! ) -> Result<Vec<i128>, ContractError>
//! ```
//!
//! Source: the DeFindex vault `interface.rs` `withdraw` declaration (trait) and
//! the `lib.rs` implementation (parameter name `withdraw_shares`). The
//! POSITIONAL order is what matters for ScVal arg vector construction, not the
//! parameter name difference between trait and impl.
//!
//! ## `AssetStrategySet` model
//!
//! ```text
//! struct AssetStrategySet { address: Address, strategies: Vec<Strategy> }
//! struct Strategy { address: Address, name: String, paused: bool }
//! ```
//!
//! Source: the DeFindex `common/src/models.rs` model definitions.
//!
//! # `min_out` required field
//!
//! The `min_amounts_out` field on withdraw args (and `amounts_min` on deposit)
//! MUST be provided by the caller. Length MUST equal the number of assets
//! in the vault (PIN-VERIFIED on-chain count). Absence or length mismatch is
//! a structural pre-sign refuse; the wallet NEVER defaults to zero slippage.

use serde::{Deserialize, Serialize};
use stellar_agent_core::policy::v1::ValueLeg;
use thiserror::Error;

use crate::inspection::VaultInspection;
use crate::preview::VaultOperationPreview;
use crate::value::{vault_deposit_value_legs, vault_withdraw_value_leg};

// ─────────────────────────────────────────────────────────────────────────────
// VaultCall
// ─────────────────────────────────────────────────────────────────────────────

/// What a vault deposit and a vault withdrawal do differently on the path they
/// share: the CLI pipeline, the MCP pipeline, the inspection and the submission.
pub trait VaultCall: std::any::Any + Send + Sync {
    /// The tool name the policy gate, the audit context and the submission
    /// record carry.
    const TOOL: &'static str;
    /// The verb the CLI policy gate and submission record carry.
    const VERB: &'static str;
    /// The `action` of the success data, the logs and the refusal texts.
    const ACTION: &'static str;
    /// Whether [`Self::value_legs`] names the vault's assets, which only an
    /// inspection knows.
    const LEGS_NAME_ASSETS: bool;

    /// C-strkey address of the vault contract.
    fn vault_address(&self) -> &str;

    /// C-strkey address of the smart account that calls the vault.
    fn source_address(&self) -> &str;

    /// Whether the caller accepts an upgradable vault it does not manage.
    fn override_upgradable(&self) -> bool;

    /// Validates the structural constraints the arguments satisfy without the
    /// vault's asset count.
    ///
    /// # Errors
    ///
    /// Returns [`VaultAbiError`] when a constraint is violated.
    fn validate_structure(&self) -> Result<(), VaultAbiError>;

    /// Validates the lengths of the amount vectors against the PIN-VERIFIED
    /// on-chain vault asset count.
    ///
    /// # Errors
    ///
    /// Returns [`VaultAbiError`] when a length differs from
    /// `expected_asset_count`.
    fn validate_against_asset_count(
        &self,
        expected_asset_count: usize,
    ) -> Result<(), VaultAbiError>;

    /// The value legs the policy gate sizes, from the arguments the adapter
    /// submits and the inspected `assets`.
    fn value_legs(&self, assets: &[WalletAssetStrategySet]) -> Vec<ValueLeg>;

    /// The preview of the call against the inspected vault.
    fn preview(&self, chain_id: &str, inspection: &VaultInspection) -> VaultOperationPreview;
}

// ─────────────────────────────────────────────────────────────────────────────
// VaultDepositArgs
// ─────────────────────────────────────────────────────────────────────────────

/// Typed arguments for the DeFindex vault `deposit` function.
///
/// Corresponds to `VaultTrait::deposit` in the DeFindex vault `interface.rs`.
///
/// # Field order (positional ScVal encoding)
///
/// The `InvokeContractArgs.args` vector is positional (NOT sorted).
/// Deposit call argument order:
///   1. `amounts_desired: Vec<i128>`
///   2. `amounts_min: Vec<i128>`
///   3. `from: Address`
///   4. `invest: bool`
///
/// The `Env` parameter is implicit and not encoded in the call args.
///
/// # `amounts_min` required
///
/// Length MUST equal the number of assets in the vault.  The wallet refuses
/// to sign if this constraint is violated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultDepositArgs {
    /// C-strkey address of the vault contract.
    pub vault_address: String,
    /// Desired deposit amounts, one per vault asset, in asset-native units.
    /// Index order matches `get_assets()` asset order.
    pub amounts_desired: Vec<i128>,
    /// Minimum accepted deposit amounts (slippage floor), one per vault asset.
    /// REQUIRED; must have same length as `amounts_desired`.
    pub amounts_min: Vec<i128>,
    /// Depositing account address (smart-account C-strkey).
    pub from_address: String,
    /// Whether to immediately invest the deposited funds into strategies.
    pub invest: bool,
    /// Whether to allow proceeding when the vault is marked upgradable:true
    /// (posture override; off by default).
    #[serde(default)]
    pub override_upgradable: bool,
}

// ─────────────────────────────────────────────────────────────────────────────
// VaultWithdrawArgs
// ─────────────────────────────────────────────────────────────────────────────

/// Typed arguments for the DeFindex vault `withdraw` function.
///
/// Corresponds to `VaultTrait::withdraw` in the DeFindex vault `interface.rs`
/// (trait uses `df_amount`; the implementation uses `withdraw_shares`).
///
/// # Field order (positional ScVal encoding)
///
/// The `InvokeContractArgs.args` vector is positional (NOT sorted).
/// Withdraw call argument order:
///   1. `df_amount (withdraw_shares): i128`
///   2. `min_amounts_out: Vec<i128>`
///   3. `from: Address`
///
/// The `Env` parameter is implicit and not encoded in the call args.
///
/// # `min_amounts_out` required
///
/// Length MUST equal the number of assets in the vault.  The wallet refuses
/// to sign if this constraint is violated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultWithdrawArgs {
    /// C-strkey address of the vault contract.
    pub vault_address: String,
    /// Number of vault shares (dfTokens) to burn and redeem.
    /// Named `df_amount` in the trait, `withdraw_shares` in the impl.
    pub withdraw_shares: i128,
    /// Minimum accepted out-amounts, one per vault asset.
    /// REQUIRED; must have same length as the vault's asset count.
    pub min_amounts_out: Vec<i128>,
    /// Withdrawing account address (smart-account C-strkey).
    pub from_address: String,
    /// Whether to allow proceeding when the vault is marked upgradable:true
    /// (posture override; off by default).
    #[serde(default)]
    pub override_upgradable: bool,
}

// ─────────────────────────────────────────────────────────────────────────────
// WalletAssetStrategy / WalletAssetStrategySet
// ─────────────────────────────────────────────────────────────────────────────

/// Wallet-side representation of a single vault strategy entry.
///
/// Mirrors `common::models::Strategy` from the DeFindex `common/src/models.rs`.
/// Used in the typed preview display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletStrategy {
    /// C-strkey address of the strategy contract.
    pub address: String,
    /// Whether this strategy was detected as a Blend strategy via WASM-hash match.
    pub is_blend_strategy: bool,
}

/// Wallet-side representation of a vault asset + strategy set entry.
///
/// Mirrors `common::models::AssetStrategySet` from the DeFindex
/// `common/src/models.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletAssetStrategySet {
    /// C-strkey address of the asset contract (Stellar Asset Contract).
    pub address: String,
    /// Strategies managing this asset.
    pub strategies: Vec<WalletStrategy>,
}

// ─────────────────────────────────────────────────────────────────────────────
// VaultAbiError
// ─────────────────────────────────────────────────────────────────────────────

/// Error returned when validating vault ABI types.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VaultAbiError {
    /// `amounts_min` length does not match `amounts_desired` length on a
    /// pure structural check (before on-chain asset count is known).
    #[error(
        "deposit: amounts_min length {amounts_min_len} != amounts_desired length {amounts_desired_len} (structural refuse)"
    )]
    DepositLengthMismatch {
        /// Length of `amounts_desired`.
        amounts_desired_len: usize,
        /// Length of `amounts_min`.
        amounts_min_len: usize,
    },

    /// `amounts_desired` or `amounts_min` length does not match the
    /// PIN-VERIFIED on-chain vault asset count.
    ///
    /// Both vectors must have exactly one entry per vault asset.
    #[error(
        "deposit: amounts_desired length {amounts_desired_len} or amounts_min length \
         {amounts_min_len} != expected vault asset count {expected_asset_count} (structural refuse)"
    )]
    DepositAmountsLengthMismatch {
        /// Length of `amounts_desired`.
        amounts_desired_len: usize,
        /// Length of `amounts_min`.
        amounts_min_len: usize,
        /// PIN-VERIFIED on-chain vault asset count.
        expected_asset_count: usize,
    },

    /// `min_amounts_out` length does not match expected vault asset count.
    #[error(
        "withdraw: min_amounts_out length {actual_len} != vault asset count {expected_len} (structural refuse)"
    )]
    WithdrawMinLengthMismatch {
        /// Expected length (vault asset count from on-chain).
        expected_len: usize,
        /// Actual length provided by caller.
        actual_len: usize,
    },

    /// `amounts_desired` or `amounts_min` is empty.
    #[error("deposit: amounts_desired must not be empty")]
    DepositAmountsEmpty,

    /// An entry of `amounts_desired` is negative, or all of them are zero. A zero
    /// beside a positive amount is valid; the vault decides about it.
    #[error("deposit: amounts_desired must hold a positive amount and no negative one")]
    DepositAmountsNotPositive,

    /// An entry of `amounts_min` or `min_amounts_out` is negative. A zero floor
    /// is valid and gives no slippage protection.
    #[error("the minimum amounts must not be negative")]
    NegativeFloor,

    /// `withdraw_shares` is zero or negative.
    #[error("withdraw: withdraw_shares must be positive")]
    WithdrawSharesNotPositive,

    /// `min_amounts_out` is empty.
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

    /// One leg per asset, zipping the asset addresses 1:1 against the
    /// `amounts_desired` the adapter submits.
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

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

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
