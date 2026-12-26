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
/// the minimum XLM of an account grows by this amount for each signer, credit
/// trustline, offer and data entry whose reserve it pays, its own or one it
/// sponsors. The constants below give the entries that take more. The
/// validators can change the value with a ledger upgrade. No ledger read
/// confirms this constant, so after such an upgrade the wallet counts with the
/// value of its build.
///
/// The minimum reserve is
/// `(ACCOUNT_BASE_RESERVE_ENTRIES + subentry_count + num_sponsoring - num_sponsored) * BASE_RESERVE_STROOPS`.
/// Spendable XLM excludes this reserve and selling liabilities.
pub const BASE_RESERVE_STROOPS: i64 = 5_000_000;

/// The entries an account counts toward its own reserve before any subentry.
///
/// The protocol charges the account entry itself two base reserves, so an
/// account without subentries or sponsorship holds at least 1 XLM.
pub const ACCOUNT_BASE_RESERVE_ENTRIES: i64 = 2;

/// The subentries a liquidity pool share trustline counts toward its
/// account's reserve under
/// [CAP-0038](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0038.md).
pub const POOL_SHARE_TRUSTLINE_SUBENTRIES: i64 = 2;

/// Maximum claimants of a claimable balance, from Stellar-transaction.x `CreateClaimableBalanceOp.claimants<10>`.
///
/// The payer of a claimable balance holds one base reserve for each claimant,
/// so this is also the most base reserves one claimable balance takes.
pub const MAX_CLAIMABLE_BALANCE_CLAIMANTS: i64 = 10;

/// Default classic-operation fee in stroops (100 stroops = 0.00001 XLM).
///
/// The Stellar protocol minimum base fee per operation is 100 stroops per
/// [CAP-0005](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0005.md).
/// Classic operations use this fallback when no explicit or profile fee applies.
///
/// The type is `u32` because the XDR `Transaction::fee` field is `Uint32`;
/// sub-stroop precision is not representable in the Stellar protocol.
///
pub const DEFAULT_CLASSIC_FEE_STROOPS: u32 = 100;

/// Maximum operations in a classic transaction, from Stellar-transaction.x `Transaction.operations<100>`.
pub const MAX_TRANSACTION_OPERATIONS: u32 = 100;

/// Maximum signatures on a transaction or fee-bump envelope, from Stellar-transaction.x `DecoratedSignature signatures<20>`.
pub const MAX_TRANSACTION_SIGNATURES: u32 = 20;

/// Ceiling, in stroops, on the Soroban resource fee a simulation answer may
/// report for a contract call (1 XLM = 10,000,000 stroops).
///
/// Applies to x402 and MPP sponsored payments, smart-account calls, and
/// timelock calls as a local bound on the simulated resource fee.
pub const MAX_RESOURCE_FEE_STROOPS: u32 = 10_000_000;

/// Ceiling, in stroops, on the Soroban resource fee a simulation answer may
/// report for one deployment step (10 XLM = 100,000,000 stroops).
///
/// Covers the upload of a contract's code and the creation of a contract from
/// it. The first upload of the largest vendored contract, 46,253 bytes, costs
/// 27,069,490 stroops in a testnet simulation of 2026-12-23. Mainnet charges
/// more for the same code, so the value holds for testnet deployments only.
pub const MAX_DEPLOY_RESOURCE_FEE_STROOPS: u32 = 100_000_000;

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
        assert_eq!(super::MAX_DEPLOY_RESOURCE_FEE_STROOPS, 100_000_000);
        assert_eq!(super::ESTIMATED_LEDGER_CLOSE_SECONDS, 5);
        assert_eq!(
            super::SPONSORED_PLACEHOLDER_SOURCE,
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
        );
    }
}
