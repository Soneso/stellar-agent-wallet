//! CLI subcommand dispatch module.
//!
//! Each subcommand lives in its own submodule. The `Commands` enum is the
//! `clap` top-level subcommand union dispatched from `main.rs`.

pub(super) mod accounts;
pub(super) mod approve;
pub(super) mod audit;
pub(super) mod balances;
pub(super) mod counterparty;
pub(super) mod credentials;
pub(super) mod fees;
pub(super) mod friendbot;
pub(super) mod mcp;
pub(super) mod mpp;
pub(super) mod pay;
pub(crate) mod policy_engine;
pub(super) mod pool;
pub(super) mod profile;
pub(super) mod smart_account;
pub(super) mod toolsets;
// DeFindex vault adapter: vault verb.
pub(super) mod vault;
// Soroswap DEX swap adapter: trade verb.
pub(super) mod trade;
// Shared value-action audit emission for value-moving CLI verbs.
pub(crate) mod submission_record;
pub(crate) mod value_audit;
// Stablecoin substrate: trustline verb.
pub(super) mod trustline;

pub(super) mod tx;
// Claimable-balance substrate: claim verb.
pub(super) mod claim;
