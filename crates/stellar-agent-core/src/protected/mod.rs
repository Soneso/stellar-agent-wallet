//! Proofs, decisions, and checked facts that authorize a write under protected
//! requirements: on mainnet, and on a protected testnet profile.
//!
//! The network crate composes them in `stellar_agent_network::checked`, which
//! also holds the proofs that need the network. The approval witness is in
//! [`crate::approval::witness`].

pub mod decision;

pub mod enablement;

pub mod fact;

pub mod oracle;

pub mod toolset_grant;

pub mod verified_policy;
