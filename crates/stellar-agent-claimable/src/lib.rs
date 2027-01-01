//! Reads, evaluates and previews claimable balances for the claim verb and tools.
//!
//! The envelope is built by
//! [`stellar_agent_network::builder::ClassicOpBuilder::claim_claimable_balance`].
//!
//! # The caller supplies the balance id
//!
//! Stellar RPC cannot list ledger entries by claimant, and this wallet reads
//! only from RPC. The id comes from the sender, an anchor, or the result of
//! the `CreateClaimableBalance` transaction.
//!
//! # A satisfied preview can still fail on the network
//!
//! [`preview::ClaimPreview::build`] evaluates the predicate at the caller's
//! `now`. The network evaluates it at the close time of the ledger that applies
//! the claim, which is a different time. Near a time bound the two can
//! disagree, and the network then rejects the claim. Fetch the entry and build
//! the preview again directly before submission to keep that gap short.
//!
//! # Checks that a claim does not need
//!
//! - A reserve check: the sponsor pays the base reserve of the balance, and
//!   the claim adds no entry to the claiming account.
//! - The SEP-29 memo check: a claim credits the transaction's own source, not
//!   the account of another party.

#![deny(missing_docs)]

pub mod entry;
pub mod error;
pub mod id;
pub mod predicate;
pub mod preview;
