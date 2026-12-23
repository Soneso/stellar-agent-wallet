//! Mainnet write authorization: the proofs network produces, the shared
//! digests, and the authorization types that compose the proofs into signing
//! authority.
//!
//! - [`audit_readiness`]: the audit readiness proof and its producer.
//! - [`authority`]: the authority an action proceeds under, an operator
//!   approval or the verified policy's own decision.
//! - [`authorization`]: sealed chain/use authority with shared typed Header
//!   storage, compatible mainnet aliases, and shared binding, expiry, claim and
//!   consumption-expectation checks.
//!   Mainnet authority remains unconstructible without mainnet write support.
//! - [`canonical`]: the match of a rebuilt classic envelope against its
//!   stored canonical intent.
//! - [`consumed`]: the proof an authorized send depends on, that the submission
//!   consumed its checked-chain authorization.
//! - [`digest`]: the content, entries, and bindings digests, and the shared
//!   subjects and labels by the names their consumers use.
//! - [`message`]: the SEP-10 message facts, the message use receipt, and the
//!   check of a challenge against the receipt before the ephemeral key signs.
//! - [`resolve`]: proposed requests retaining checked chain configuration and
//!   same-chain continuation ownership. Shared identity comparisons retain the
//!   transaction's unmuxed source restriction and the operation source's account
//!   key equality. Classic resolution and Soroban intent resolution, use and
//!   release, message resolution, consumption and receipt validation run on both
//!   checked chains.
//!   Accounting, restriction and unused-record invalidation checks share checked chains.
//! - [`restriction`]: the live toolset grant evidence a restricted classic
//!   payment binds to its checked profile, chain and protection requirements.
//! - [`soroban`]: the check of a Soroban authorization preimage against an
//!   intent authorization of either checked chain.
//!
//! The authorization ledger lives in the window-state store,
//! [`crate::policy_state::ledger`]. The proofs core owns are in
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
