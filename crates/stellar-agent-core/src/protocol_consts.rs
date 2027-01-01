//! Protocol values, and the local bounds the wallet sets on network fees.

pub use crate::amount::STROOPS_PER_XLM;

/// The base reserve in stroops, 0.5 XLM.
///
/// An account's required reserve is `(ACCOUNT_BASE_RESERVE_ENTRIES + subentries +
/// sponsoring - sponsored) * BASE_RESERVE_STROOPS`
/// ([CAP-0033](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0033.md)).
/// Selling liabilities reduce the spendable XLM further.
///
/// Validators can change the value by a ledger upgrade. The wallet does not read
/// it from the network, so it then counts with the value of its build.
pub const BASE_RESERVE_STROOPS: i64 = 5_000_000;

/// The base reserves of an account without subentries or sponsorship.
pub const ACCOUNT_BASE_RESERVE_ENTRIES: i64 = 2;

/// The subentries that one pool share trustline adds to its account's reserve
/// ([CAP-0038](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0038.md)).
pub const POOL_SHARE_TRUSTLINE_SUBENTRIES: i64 = 2;

/// The most claimants of a claimable balance, from Stellar-transaction.x
/// `CreateClaimableBalanceOp.claimants<10>`.
///
/// Its payer holds one base reserve for each claimant, so this also bounds the
/// base reserves of one claimable balance.
pub const MAX_CLAIMABLE_BALANCE_CLAIMANTS: i64 = 10;

/// The classic fee per operation in stroops when neither the caller nor the
/// profile sets one.
///
/// It is the network's minimum base fee. `require_minimum_fee` in
/// `stellar-agent-network` refuses a lower explicit or profile fee; the fee of an
/// existing envelope is not compared with it. Validators can change the minimum
/// by a ledger upgrade.
pub const DEFAULT_CLASSIC_FEE_STROOPS: u32 = 100;

/// The most operations one transaction holds, from Stellar-transaction.x
/// `Transaction.operations<100>`.
pub const MAX_TRANSACTION_OPERATIONS: u32 = 100;

/// The most signatures on a transaction or fee-bump envelope, from
/// Stellar-transaction.x `DecoratedSignature signatures<20>`.
pub const MAX_TRANSACTION_SIGNATURES: u32 = 20;

/// The highest resource fee in stroops that a simulation may report for a
/// contract call, 1 XLM.
///
/// The endpoint supplies that fee and the wallet signs it. This local bound
/// limits what a dishonest endpoint can make an x402, MPP, smart-account or
/// timelock transaction cost. `simulated_resources` in `stellar-agent-network`
/// enforces it. A classic-asset payment to a contract has its own total cap,
/// [`ContractTransferFeeCap`](crate::sac_payment::ContractTransferFeeCap).
pub const MAX_RESOURCE_FEE_STROOPS: u32 = 10_000_000;

/// The highest resource fee in stroops that a simulation may report for one
/// deployment step, 10 XLM: the upload of code or the creation of a contract.
///
/// A testnet simulation of the first upload of the largest vendored contract,
/// 46,253 bytes, reported 27,069,490 stroops. The deployment functions refuse
/// mainnet, so no mainnet fee sets this bound.
pub const MAX_DEPLOY_RESOURCE_FEE_STROOPS: u32 = 100_000_000;

/// The assumed time between two ledgers in seconds.
///
/// Real intervals differ, so a ledger bound derived from it is an estimate.
/// Each caller picks the rounding: x402 rounds a signature window up, MPP down.
pub const ESTIMATED_LEDGER_CLOSE_SECONDS: u32 = 5;

/// The all-zero account, as transaction source while a sponsored payment is
/// built and simulated.
///
/// A source other than the payer makes the simulation return the payer's
/// authorization as an `Address` entry, which the wallet signs on its own. The
/// facilitator or server replaces the source before it submits.
pub const SPONSORED_PLACEHOLDER_SOURCE: &str =
    "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

#[cfg(test)]
mod tests {
    /// The one test that pins the literal protocol constants; every other test
    /// and command reads the constants.
    #[test]
    fn default_classic_fee_is_the_protocol_minimum() {
        assert_eq!(super::DEFAULT_CLASSIC_FEE_STROOPS, 100);
        assert_eq!(super::MAX_RESOURCE_FEE_STROOPS, 10_000_000);
        assert_eq!(super::MAX_DEPLOY_RESOURCE_FEE_STROOPS, 100_000_000);
        assert_eq!(super::ESTIMATED_LEDGER_CLOSE_SECONDS, 5);
        assert_eq!(
            super::SPONSORED_PLACEHOLDER_SOURCE,
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
        );
    }
}
