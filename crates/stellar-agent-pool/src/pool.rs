//! `ChannelPool`, `Channel`, and `ChannelLease`: the pool's runtime state.
//!
//! The pool holds an `Arc<Mutex<PoolState>>` that tracks per-channel runtime
//! state: sequence number and free/in-flight status.  The lock is a
//! synchronous in-memory critical section and is NEVER held across an
//! async `.await` boundary.
//!
//! # Lock discipline
//!
//! All pool operations that need the lock:
//!
//! 1. Take the lock (`std::sync::Mutex`).
//! 2. Mutate in-memory state.
//! 3. Release the lock (drop the guard) **before** any `await`.
//!
//! `acquire()` and the drop of a lease both comply: they swap in-memory
//! values only; no I/O happens while the lock is held.
//!
//! # Sequence numbers
//!
//! A channel's number is known after its construction and after a success,
//! which advances it by one. After every other end of a lease it is unknown:
//! the transaction may or may not have used its number. The next holder of the
//! channel reads the number from the endpoint while it holds the lease.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use stellar_agent_core::profile::schema::PoolChannelRecord;

use crate::error::PoolError;
// Internal alias for readability within this module.
use PoolChannelRecord as ChannelRecord;

/// Validates that `size` is within [`ChannelPool::MIN_SIZE`]..=[`ChannelPool::MAX_SIZE`].
pub(crate) fn validate_pool_size(size: usize) -> Result<(), PoolError> {
    if !(ChannelPool::MIN_SIZE..=ChannelPool::MAX_SIZE).contains(&size) {
        return Err(PoolError::SizeOutOfRange);
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// ChannelStatus
// ─────────────────────────────────────────────────────────────────────────────

/// Runtime status of a single channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelStatus {
    /// The channel is available for allocation.
    Free,
    /// The channel has been allocated to an in-flight submission.
    InFlight,
}

// ─────────────────────────────────────────────────────────────────────────────
// ChannelEntry (internal)
// ─────────────────────────────────────────────────────────────────────────────

/// Internal per-channel runtime state (behind the pool lock).
#[derive(Debug, Clone)]
struct ChannelEntry {
    /// BIP-44 derivation index for this channel (`m/44'/148'/index'`).
    index: u32,
    /// The `G...` Stellar strkey (cached from config; no secret).
    public_key: String,
    /// On-chain sequence number, or `None` when only the endpoint knows it.
    sequence_number: Option<i64>,
    /// Current runtime status.
    status: ChannelStatus,
}

// ─────────────────────────────────────────────────────────────────────────────
// PoolState (behind the Arc<Mutex>)
// ─────────────────────────────────────────────────────────────────────────────

/// Mutable pool state protected by a `std::sync::Mutex`.
///
/// Never accessed without the mutex.  All mutations happen inside a sync lock
/// guard that is dropped before any `await`.
#[derive(Debug)]
struct PoolState {
    /// Per-channel runtime entries, in derivation-index order.
    channels: Vec<ChannelEntry>,
}

// ─────────────────────────────────────────────────────────────────────────────
// ChannelLease
// ─────────────────────────────────────────────────────────────────────────────

/// A handle to an exclusively-acquired pool channel.
///
/// Created by [`ChannelPool::acquire`].  While a `ChannelLease` is alive, the
/// corresponding channel is marked `InFlight` in the pool and cannot be
/// acquired by another caller.
///
/// Dropping the lease frees the channel and makes its sequence number unknown.
/// [`ChannelPool::release`] ends a lease with an outcome, so that a success
/// keeps the number.
#[derive(Debug)]
pub struct ChannelLease {
    /// The pool the channel returns to.
    pool: ChannelPool,
    /// BIP-44 derivation index.
    index: u32,
    /// `G...` public key strkey.
    public_key: String,
    /// The channel's on-chain sequence number, or `None` when it is unknown.
    sequence_number: Option<i64>,
    /// The number the channel gets when the lease ends: `None` unless
    /// [`ChannelPool::release`] reports a success.
    next_sequence_number: Option<i64>,
}

impl ChannelLease {
    /// The BIP-44 account index (`m/44'/148'/index'`) for this channel.
    #[must_use]
    pub fn index(&self) -> u32 {
        self.index
    }

    /// The `G...` Stellar strkey of this channel.
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    /// The on-chain sequence number of this channel, or `None` when it is
    /// unknown.
    ///
    /// The number is unknown after a lease that ended without a success.  Read
    /// it with [`stellar_agent_network::fetch_account`] while holding the lease.
    ///
    /// Pass a known value **AS-IS** to `ClassicOpBuilder::new` as the
    /// `sequence_number` argument.  The builder's internal
    /// `Account::increment_sequence_number` (stellar-baselib `transaction_builder`)
    /// auto-increments to produce an on-chain `tx.seq_num` of
    /// `sequence_number + 1`.
    ///
    /// **Do NOT add 1 at the call site.**  Passing the number plus one would
    /// cause the envelope to carry `current_seq + 2`, which Stellar core rejects
    /// with `tx_bad_seq`.  The regression test
    /// `builder.rs::builder_envelope_seq_num_is_caller_seq_plus_one` locks this
    /// invariant.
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

// ─────────────────────────────────────────────────────────────────────────────
// TerminalOutcome
// ─────────────────────────────────────────────────────────────────────────────

/// The outcome of a pooled submission, reported back to the pool on release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalOutcome {
    /// The transaction was confirmed on-chain.
    ///
    /// The pool advances a known sequence number of the channel by 1.  An
    /// unknown one stays unknown.
    Success,

    /// The transaction was rejected with `tx_bad_seq`.
    ///
    /// The channel's sequence number becomes unknown.
    TxBadSeq,

    /// The transaction failed for a reason other than `tx_bad_seq`.
    ///
    /// The channel's sequence number becomes unknown, because a transaction
    /// that fails on the ledger uses its number and one that never reaches the
    /// ledger does not.
    Failed,
}

// ─────────────────────────────────────────────────────────────────────────────
// ChannelPool
// ─────────────────────────────────────────────────────────────────────────────

/// A channel-account pool with credit-as-capability allocation.
///
/// `ChannelPool` holds N Stellar accounts whose sequence numbers are managed
/// in-pool for concurrent submission.  A channel pays the fees of its
/// transactions, and the pool does not check its balance.  Each channel is
/// SEP-5-derived (`m/44'/148'/<index>'`) from a pool master seed held in the
/// OS keyring; only the public keys and sequence numbers are held in memory.
///
/// # Concurrency guarantee
///
/// `acquire()` returns a `ChannelLease` IMMEDIATELY if a free channel exists,
/// or [`PoolError::PoolExhausted`] IMMEDIATELY if all channels are in-flight.
/// The pool NEVER queues beyond its capacity.
///
/// # Lock discipline
///
/// Internal state is protected by a `std::sync::Mutex`.  The lock is taken
/// only for synchronous in-memory operations; it is NEVER held across an
/// `.await` boundary.
///
/// # Thread-safety
///
/// `ChannelPool` is `Send + Sync` because `Arc<Mutex<PoolState>>` is.
#[derive(Debug, Clone)]
pub struct ChannelPool {
    /// Shared, lock-protected runtime state.
    state: Arc<Mutex<PoolState>>,
    /// Total number of channels in this pool.
    pool_size: usize,
}

impl ChannelPool {
    /// The minimum valid pool size.
    const MIN_SIZE: usize = 1;

    /// The maximum valid pool size.
    ///
    /// Each channel requires 1 signature in the sandwich envelope.  The funder
    /// also produces 1 signature, so the envelope carries N+1 signatures total.
    /// `attach_signature` packs into `VecM<DecoratedSignature, 20>`
    /// (`stellar-agent-network/src/signing/envelope_signing.rs`), therefore
    /// N+1 ≤ 20 → N ≤ 19.
    ///
    /// Note: the 100-op classic-tx limit (N×3 ≤ 100 → N ≤ 33) is the looser
    /// bound; the 20-signature `VecM` cap is the binding constraint.
    pub const MAX_SIZE: usize = 19;

    /// Constructs a `ChannelPool` from a vec of pre-built `ChannelRecord`s
    /// and their sequence numbers.
    ///
    /// This is the post-`pool init` construction path: the init module builds
    /// the channels from derivation + submits the sandwich, then passes the
    /// records + initial sequences here.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::SizeOutOfRange`] if `channels.len()` is outside
    /// `1..=19`.
    ///
    /// # Panics
    ///
    /// Never panics.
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

    /// Locks the pool state.
    ///
    /// A poisoned lock is used as it is: no critical section leaves a channel
    /// half written, and a lease must return its channel during a panic.
    fn state(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Acquires a free channel, returning a [`ChannelLease`].
    ///
    /// The channel is marked `InFlight` while the lease is held.  Report a
    /// success with [`ChannelPool::release`]; a dropped lease frees the channel
    /// with an unknown sequence number.
    ///
    /// Returns [`PoolError::PoolExhausted`] IMMEDIATELY when all channels are
    /// in-flight.  The pool NEVER blocks or queues.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::PoolExhausted`] if no free channel is available.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use stellar_agent_pool::pool::ChannelPool;
    /// # use stellar_agent_pool::ChannelRecord;
    /// # let channels = vec![ChannelRecord::new(1, "GABC...XYZ")];
    /// # let pool = ChannelPool::from_records(channels, vec![100]).unwrap();
    /// let lease = pool.acquire().unwrap();
    /// // ... submit transaction using lease.public_key() and lease.sequence_number() ...
    /// ```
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

    /// Releases a channel lease back to the pool with the outcome of its
    /// transaction.
    ///
    /// [`TerminalOutcome::Success`] advances a known sequence number by 1 and
    /// leaves an unknown one unknown.  Every other outcome makes it unknown, as
    /// dropping the lease does.
    ///
    /// A lease of another pool returns its channel to that pool with an unknown
    /// number and leaves this one unchanged.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use stellar_agent_pool::pool::{ChannelPool, TerminalOutcome};
    /// # use stellar_agent_pool::ChannelRecord;
    /// # let channels = vec![ChannelRecord::new(1, "GABC...XYZ")];
    /// # let pool = ChannelPool::from_records(channels, vec![100]).unwrap();
    /// let lease = pool.acquire().unwrap();
    /// // ... submit transaction ...
    /// pool.release(lease, TerminalOutcome::Success);
    /// ```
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
