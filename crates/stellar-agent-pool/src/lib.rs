//! Channel-account pool: submits classic transactions from several accounts at
//! the same time.
//!
//! The network orders the transactions of one account by sequence number, so
//! concurrent submissions from one account can collide with `tx_bad_seq`. A lease
//! gives each submission its own channel account and that channel's sequence
//! number.
//!
//! [`init::init_pool`] creates the channel accounts, and [`submit_pooled`]
//! sends one transaction through a leased channel. The channel keys derive at
//! `m/44'/148'/index'` from a master seed in the OS keyring. This crate
//! derives them on demand and stores none of them.
//!
//! Creating channels and submitting through them refuse mainnet. New channel
//! accounts hold no XLM, so fund each one before it sends a transaction.

#![deny(unsafe_code)]
#![deny(missing_docs)]

pub mod allocator;
pub mod derive;
pub mod error;
pub mod init;
pub mod pool;
pub mod submit;

pub use error::PoolError;
pub use pool::{ChannelLease, ChannelPool, TerminalOutcome};
/// Derivation index and address of one channel, as the profile stores them.
pub use stellar_agent_core::profile::schema::PoolChannelRecord as ChannelRecord;
pub use submit::{PoolSubmitResult, submit_pooled};
