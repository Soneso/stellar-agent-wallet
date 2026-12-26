//! Runtime state of the pool: which channels are leased, and their sequence
//! numbers.
//!
//! A channel's number is known after its construction. A success advances a known
//! number by one. Any other end of a lease makes it unknown, because
//! the transaction may or may not have used its number. The next holder of the
//! channel reads the number from the endpoint while it holds the lease.
//! If the earlier transaction is still pending, the endpoint can report the
//! old number. The two transactions can then collide, and the network can refuse one
//! of them.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use stellar_agent_core::profile::schema::PoolChannelRecord;

use crate::error::PoolError;
use PoolChannelRecord as ChannelRecord;

pub(crate) fn validate_pool_size(size: usize) -> Result<(), PoolError> {
    if !(ChannelPool::MIN_SIZE..=ChannelPool::MAX_SIZE).contains(&size) {
        return Err(PoolError::SizeOutOfRange);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelStatus {
    Free,
    InFlight,
}

#[derive(Debug, Clone)]
struct ChannelEntry {
    index: u32,
    public_key: String,
    /// Last sequence number that the ledger used for this account, or `None` when
    /// it must be read from the endpoint.
    sequence_number: Option<i64>,
    status: ChannelStatus,
}

#[derive(Debug)]
struct PoolState {
    channels: Vec<ChannelEntry>,
}

/// Exclusive use of one channel for one transaction.
///
/// End it with [`ChannelPool::release`] or [`crate::allocator::release`], so that
/// a success keeps the sequence number. A dropped lease, also one of a canceled
/// future, frees the channel and makes its number unknown.
#[derive(Debug)]
pub struct ChannelLease {
    pool: ChannelPool,
    index: u32,
    public_key: String,
    sequence_number: Option<i64>,
    /// The number the channel gets when the lease ends. Only a success that
    /// [`ChannelPool::release`] reports sets it.
    next_sequence_number: Option<i64>,
}

impl ChannelLease {
    /// Derivation index of the channel key (`m/44'/148'/index'`).
    #[must_use]
    pub fn index(&self) -> u32 {
        self.index
    }

    /// `G...` address of the channel.
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    /// Sequence number of the channel, or `None` when it is unknown.
    ///
    /// Read an unknown number with [`stellar_agent_network::fetch_account`] while
    /// you hold the lease. Pass the number unchanged to `ClassicOpBuilder::new`.
    /// The builder adds one, so adding one here as well fails with `tx_bad_seq`.
    #[must_use]
    pub fn sequence_number(&self) -> Option<i64> {
        self.sequence_number
    }

    /// Stores the number the endpoint reports, so that a success advances it.
    pub(crate) fn set_sequence_number(&mut self, sequence_number: i64) {
        self.sequence_number = Some(sequence_number);
    }
}

impl Drop for ChannelLease {
    fn drop(&mut self) {
        let mut state = self.pool.state();
        if let Some(channel) = state.channels.iter_mut().find(|c| c.index == self.index) {
            channel.sequence_number = self.next_sequence_number;
            channel.status = ChannelStatus::Free;
        }
    }
}

/// How a submission ended, reported to the pool on release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalOutcome {
    /// The transaction was confirmed. The pool advances a known sequence number
    /// by one, if representable. An unknown number stays unknown.
    Success,

    /// The transaction was refused with `tx_bad_seq`. The channel's sequence
    /// number becomes unknown.
    TxBadSeq,

    /// The submission failed for another reason, or its outcome is unknown.
    ///
    /// The channel's sequence number becomes unknown. A transaction that fails on
    /// the ledger uses its number, and one that never reaches it does not.
    Failed,
}

/// A pool of channel accounts that leases each channel to one caller at a time.
///
/// Clones share the same state. The exclusion holds inside one process, for one
/// pool and its clones. Another process, or a second pool built from the same
/// records, can lease the same channel. When both use the same next sequence
/// number, the network can refuse one of the two transactions.
///
/// The pool holds addresses and sequence numbers, and no key. A channel pays the
/// fees of its transactions, and the pool does not check its balance.
#[derive(Debug, Clone)]
pub struct ChannelPool {
    /// Locked for in-memory work only, never across an `.await`. Audit writes and
    /// requests happen after the lock is released.
    state: Arc<Mutex<PoolState>>,
    pool_size: usize,
}

impl ChannelPool {
    const MIN_SIZE: usize = 1;

    /// The maximum number of channels in a pool.
    ///
    /// The transaction that creates the pool carries one signature per channel
    /// and one of the funder. An envelope holds at most 20 signatures.
    pub const MAX_SIZE: usize = 19;

    /// Builds a pool from channel records and their sequence numbers, in the
    /// same order.
    ///
    /// The caller supplies unique derivation indices, unique addresses and the
    /// current sequence numbers from the ledger. None of this is checked. The end
    /// of a lease finds its channel by index, so a duplicate index frees the wrong
    /// channel. A duplicate address lets two callers use one
    /// account at the same time.
    ///
    /// # Errors
    ///
    /// - [`PoolError::SizeOutOfRange`] when the number of records is not 1
    ///   through [`ChannelPool::MAX_SIZE`].
    /// - [`PoolError::InitFailed`] when the two lists differ in length.
    pub fn from_records(
        channels: Vec<ChannelRecord>,
        sequence_numbers: Vec<i64>,
    ) -> Result<Self, PoolError> {
        let pool_size = channels.len();
        validate_pool_size(pool_size)?;
        if sequence_numbers.len() != pool_size {
            return Err(PoolError::InitFailed {
                detail: format!(
                    "sequence_numbers.len() ({}) does not match channels.len() ({})",
                    sequence_numbers.len(),
                    pool_size,
                ),
            });
        }

        let entries: Vec<ChannelEntry> = channels
            .into_iter()
            .zip(sequence_numbers)
            .map(|(rec, seq)| ChannelEntry {
                index: rec.index,
                public_key: rec.public_key,
                sequence_number: Some(seq),
                status: ChannelStatus::Free,
            })
            .collect();

        Ok(Self {
            state: Arc::new(Mutex::new(PoolState { channels: entries })),
            pool_size,
        })
    }

    /// Uses a poisoned lock as it is: no critical section leaves a channel half
    /// written, and a lease must return its channel during a panic.
    fn state(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Leases a free channel. [`ChannelLease`] states how the lease ends.
    ///
    /// # Errors
    ///
    /// [`PoolError::PoolExhausted`] when no channel is free. The call does not
    /// wait for one.
    pub fn acquire(&self) -> Result<ChannelLease, PoolError> {
        let mut state = self.state();
        let entry = state
            .channels
            .iter_mut()
            .find(|c| c.status == ChannelStatus::Free);

        match entry {
            Some(channel) => {
                channel.status = ChannelStatus::InFlight;
                Ok(ChannelLease {
                    pool: self.clone(),
                    index: channel.index,
                    public_key: channel.public_key.clone(),
                    sequence_number: channel.sequence_number,
                    next_sequence_number: None,
                })
            }
            None => Err(PoolError::PoolExhausted {
                pool_size: self.pool_size,
            }),
        }
    }

    /// Ends a lease and tells the pool how its transaction ended.
    ///
    /// [`TerminalOutcome`] states the effect of `outcome` on the sequence number.
    /// A lease of another pool returns its channel to that pool with an unknown
    /// number and leaves this pool unchanged.
    pub fn release(&self, mut lease: ChannelLease, outcome: TerminalOutcome) {
        if !Arc::ptr_eq(&self.state, &lease.pool.state) {
            tracing::warn!(
                index = lease.index,
                "pool release: the lease belongs to another pool; its channel returns there"
            );
        } else if outcome == TerminalOutcome::Success {
            lease.next_sequence_number = lease.sequence_number.and_then(|n| n.checked_add(1));
        }
        drop(lease);
    }
}
