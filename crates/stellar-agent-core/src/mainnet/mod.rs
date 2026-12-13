//! Mainnet proof types that live in core: the verified signed policy, the
//! verified enablement record, the fact-digest layout every mainnet proof
//! shares, and the oracle requirement of a mainnet profile.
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

/// The oracle a mainnet profile needs for enablement and writes.
pub mod oracle;

/// The checked toolset grant facts and protection scope a restricted payment
/// binds, on mainnet or on a protected testnet profile.
pub mod toolset_grant;

/// The verified signed policy of a mainnet profile and its mainnet section.
pub mod verified_policy;
