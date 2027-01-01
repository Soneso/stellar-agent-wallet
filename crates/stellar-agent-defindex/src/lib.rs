//! DeFindex vaults: deposits and withdrawals through the `vault` adapter.
//!
//! A vault's manager can change it between two reads. The callers therefore
//! inspect it with [`inspection::inspect_vault`] for the policy gate and the
//! preview, and [`adapter::DefindexVaultAdapter`] reads it again before it signs.
//! The adapter refuses deposits and withdrawals on mainnet.
//!
//! The interface comes from the DeFindex vault contract
//! (`apps/contracts/vault/src/interface.rs`). That source is GPL-3.0, and none of
//! it is copied here.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod abi;
pub mod adapter;
pub mod criteria;
pub mod inspection;
pub mod pins;
pub mod preview;
pub mod roles;
mod scval;
pub mod storage;
pub mod value;
