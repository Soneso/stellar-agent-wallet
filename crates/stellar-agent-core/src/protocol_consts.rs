//! Canonical Stellar protocol constants shared across workspace crates.
//!
//! Centralizes the shared protocol constants in one place so every tool
//! handler, pre-flight check, and test imports from a single authoritative
//! location.

/// The number of stroops in one XLM (10,000,000).
///
/// Physically defined in [`crate::amount`] alongside the compile-time
/// assertion that ties it to `STELLAR_DECIMALS`; re-exported here so callers
/// can import the shared Stellar protocol constants from one location without
/// depending on the `amount` module path.
pub use crate::amount::STROOPS_PER_XLM;

/// The Stellar protocol base reserve in stroops (0.5 XLM per reserve unit).
///
/// Per [CAP-0033](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0033.md)
/// the base reserve governs the minimum XLM an account must hold for each
/// subentry it owns (signers, trustlines, offers, data entries).  The value
/// is currently fixed at 0.5 XLM = 5_000_000 stroops; the Stellar Foundation
/// can adjust it via a ledger upgrade (Protocol 19+).
///
/// Every Stellar account has an implicit minimum reserve of
/// `(2 + subentry_count) * BASE_RESERVE_STROOPS` stroops that is not spendable.
/// The available native balance for transfers and fees is
/// `balance - (2 + subentry_count) * BASE_RESERVE_STROOPS`.
///
pub const BASE_RESERVE_STROOPS: i64 = 5_000_000;

/// The subentries a liquidity pool share trustline counts toward its
/// account's reserve under
/// [CAP-0038](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0038.md).
pub const POOL_SHARE_TRUSTLINE_SUBENTRIES: i64 = 2;

/// Default classic-operation fee in stroops (100 stroops = 0.00001 XLM).
///
/// The Stellar protocol minimum base fee per operation is 100 stroops per
/// [CAP-0005](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0005.md).
/// Classic single-operation transactions (CreateAccount, Payment) submit with
/// this exact fee at normal network load.
///
/// The type is `u32` because the XDR `Transaction::fee` field is `Uint32`;
/// sub-stroop precision is not representable in the Stellar protocol.
///
pub const DEFAULT_CLASSIC_FEE_STROOPS: u32 = 100;

/// Maximum operations in a classic transaction, from Stellar-transaction.x `Transaction.operations<100>`.
pub const MAX_TRANSACTION_OPERATIONS: u32 = 100;

/// Ceiling, in stroops, on the Soroban resource fee a simulation answer may
/// report for a sponsored payment (1 XLM = 10,000,000 stroops).
///
/// Shared by x402 and MPP sponsored Soroban payments as a local sanity bound
/// on the simulated resource fee.
pub const MAX_RESOURCE_FEE_STROOPS: u32 = 10_000_000;

/// Estimated Stellar ledger close interval in seconds (5 seconds).
///
/// The @x402/stellar reference implementation falls back to 5 seconds when
/// deriving Soroban authorization entry expiration ledgers.
pub const ESTIMATED_LEDGER_CLOSE_SECONDS: u32 = 5;

/// All-zero placeholder G-strkey used as the outer transaction source account
/// when building and simulating sponsored Soroban payments.
///
/// Using a source distinct from the payer forces the payer's transfer
/// authorization to surface as a signable `Address` entry rather than a
/// `SourceAccount` credential; the settling facilitator or server rebuilds the
/// outer transaction with its own source account before submission.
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
        assert_eq!(super::ESTIMATED_LEDGER_CLOSE_SECONDS, 5);
        assert_eq!(
            super::SPONSORED_PLACEHOLDER_SOURCE,
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
        );
    }
}
