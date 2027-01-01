//! Authorization of writes on a checked chain: mainnet and protected testnet.
//!
//! Proofs such as the endpoint identity, the signed policy and the approval are
//! combined into one [`Authorization`](authorization::Authorization). Signing
//! and submission on a checked chain require one, and nothing outside this
//! crate can construct one. Without the feature `mainnet-write` no mainnet
//! authorization can exist, because its chain marker has no value.
//!
//! [`resolve`] checks the proofs and mints the authorization. The record that
//! makes it single-use lives in the window store, see
//! [`crate::policy_state::ledger`]. The proofs of the core crate are in
//! `stellar_agent_core::protected` and `stellar_agent_core::approval::witness`.

pub mod audit_readiness;
pub mod authority;
pub mod authorization;
pub mod canonical;
pub mod consumed;
pub mod digest;
#[cfg(all(feature = "mainnet-write", any(test, feature = "test-helpers")))]
pub(crate) mod fixtures;
pub(crate) mod holds;
pub mod message;
mod mint;
pub(crate) mod refusal;
pub mod resolve;
#[cfg(test)]
mod resolve_message_tests;
pub mod restriction;
pub mod soroban;
#[cfg(all(feature = "mainnet-write", feature = "test-helpers"))]
#[doc(hidden)]
pub mod test_support;
pub(crate) mod types;

pub use refusal::{
    AccountingRefusal, CheckedAuthorizationError, CheckedPrecondition, TotalEpochRefusal,
};
pub(crate) use types::HoldOwner;
pub(crate) use types::SignerRole;
pub use types::{
    AuditFacts, AuthorizationDomain, AuthorizationId, CheckedConsumer, MessageDomain,
    RecomputedFacts,
};
