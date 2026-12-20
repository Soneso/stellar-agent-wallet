//! DeFindex vault evaluation criteria.
//!
//! # What this module provides
//!
//! - [`upgradable`]: the `vault_upgradable` criterion, which refuses signing
//!   when the vault is marked upgradable:true.
//!
//! Each sub-module provides a typed evaluation function called by the
//! `stellar-agent-mcp` / `stellar-agent-cli` dispatch sites.

pub mod upgradable;
