//! Proofs, decisions, and checked facts that core owns for authorizing
//! writes on mainnet and on a protected testnet profile.
//!
//! The authorization types that compose these proofs, and the proofs that
//! need the network crate (endpoint identity, enrolled signer, cross-check
//! witness, window reservation, audit readiness), live in
//! `stellar_agent_network::mainnet`. The approval witness lives in
//! [`crate::approval::witness`].

/// The provenance-bearing mainnet policy decision and its producer.
pub mod decision;

/// The verified mainnet enablement of a profile.
pub mod enablement;

/// The fact-digest layout and labels of the mainnet proofs.
pub mod fact;

/// The oracle a protected profile needs for enablement and writes.
pub mod oracle;

/// The checked toolset grant facts and protection scope a restricted payment
/// binds, on mainnet or on a protected testnet profile.
pub mod toolset_grant;

/// The verified signed policy of a mainnet profile and its mainnet section.
pub mod verified_policy;
