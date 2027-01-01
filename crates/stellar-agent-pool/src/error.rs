//! The error type of the channel-account pool.

use thiserror::Error;

/// Errors of the channel-account pool.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PoolError {
    /// Every channel of the pool is leased.
    ///
    /// The pool never waits for a channel. Retry after a lease ends.
    #[error("resource.pool_exhausted: all {pool_size} pool channels are in-flight")]
    PoolExhausted {
        /// Number of channels in the pool.
        pool_size: usize,
    },

    /// The pool could not be set up, for a reason other than a network error.
    ///
    /// Covers a master seed that cannot be read, input lists of different
    /// lengths, and an initialization transaction that cannot be built or
    /// signed. This crate returns it only before anything is sent.
    #[error("pool.init_failed: {detail}")]
    InitFailed {
        /// The cause, without key material.
        detail: String,
    },

    /// The sequence number of a leased channel was unknown and could not be read.
    ///
    /// [`crate::submit_pooled`] returns it before it sends anything. It ends
    /// the lease and leaves the number unknown.
    #[error("pool.sequence_fetch_failed: channel[{channel_index}] {channel_redacted}: {reason}")]
    SequenceFetchFailed {
        /// Derivation index of the channel.
        channel_index: u32,
        /// Address of the channel, first five and last five characters.
        channel_redacted: String,
        /// Text of the network error.
        reason: String,
    },

    /// The pool size is outside 1 through [`crate::ChannelPool::MAX_SIZE`].
    #[error(
        "pool.size_out_of_range: pool size (--size) must be an integer from 1 through 19 so all \
         transaction signatures fit"
    )]
    SizeOutOfRange,

    /// The fee per operation times the operation count exceeds `u32`, the
    /// transaction's fee field.
    #[error(
        "pool.fee_overflow: classic_fee_per_op_stroops multiplied by the operation count must \
         fit in u32; lower classic_fee_per_op_stroops."
    )]
    FeeOverflow {
        /// Operations in the initialization transaction.
        op_count: u32,
    },

    /// The profile has no pool yet.
    ///
    /// For callers that look a pool up in a profile. No function of this crate
    /// returns it.
    #[error(
        "pool.not_initialised: the profile has no pool; create one with \
         `stellar-agent pool init --profile NAME --size N`"
    )]
    NotInitialised,

    /// The profile already has a pool master seed.
    ///
    /// A new seed cannot derive the keys of the existing channels, so their
    /// accounts become unreachable. For callers that create the seed. No
    /// function of this crate returns it.
    #[error(
        "pool.already_initialised: a pool master key already exists for this profile, and \
         nothing was changed; if `stellar-agent pool list --profile NAME` shows a pool, use it. \
         --force replaces the key, and the wallet can no longer reach the old accounts and their balance"
    )]
    AlreadyInitialised,

    /// The channel index is 2^31 or more, outside the hardened range.
    ///
    /// The variant keeps neither the refused index nor the derivation error
    /// that holds it.
    #[error("pool.derive_failed: channel index must be less than 2147483648")]
    DeriveFailed,

    /// A mainnet refusal, or an error while signing or submitting.
    #[error("pool.wallet_error: {0}")]
    Wallet(#[from] stellar_agent_core::WalletError),
}
