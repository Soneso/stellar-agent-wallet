//! Unit tests for uncovered `ChannelPool` methods:
//! `from_records` error paths, `update_sequence`,
//! and the `release` no-op path when a lease index is not found.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in unit tests"
)]

use stellar_agent_pool::pool::{ChannelPool, TerminalOutcome};
use stellar_agent_pool::{ChannelRecord, PoolError};

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures
// ─────────────────────────────────────────────────────────────────────────────

const KEY_A: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
const KEY_B: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

// ─────────────────────────────────────────────────────────────────────────────
// Pool refusal messages
// ─────────────────────────────────────────────────────────────────────────────

/// A refused size stays out of both pool refusals.
#[test]
fn refused_sizes_stay_out_of_the_errors() {
    let channels = vec![ChannelRecord::new(1, KEY_A); 4_242];
    let err = ChannelPool::from_records(channels, vec![]).expect_err("the size must be refused");
    assert_eq!(
        err.to_string(),
        "pool.size_out_of_range: pool size (--size) must be an integer from 1 through 19 so all \
         transaction signatures fit"
    );
    assert!(!format!("{err:?}").contains("4242"), "{err:?}");

    let err = stellar_agent_pool::init::total_init_fee(u32::MAX, 1).unwrap_err();
    assert_eq!(
        err.to_string(),
        "pool.fee_overflow: classic_fee_per_op_stroops multiplied by the operation count must \
         fit in u32; lower classic_fee_per_op_stroops."
    );
    assert!(!format!("{err:?}").contains("4294967295"), "{err:?}");
}

// ─────────────────────────────────────────────────────────────────────────────
// from_records — sequence length mismatch
// ─────────────────────────────────────────────────────────────────────────────

/// `from_records` with too few sequence numbers returns `InitFailed`.
#[test]
fn from_records_seq_len_mismatch_returns_init_failed() {
    let channels = vec![ChannelRecord::new(1, KEY_A), ChannelRecord::new(2, KEY_B)];
    // 2 channels, only 1 sequence number.
    match ChannelPool::from_records(channels, vec![100]) {
        Err(PoolError::InitFailed { .. }) => {}
        other => panic!("expected InitFailed, got: {other:?}"),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// update_sequence
// ─────────────────────────────────────────────────────────────────────────────

/// `update_sequence` updates the cached sequence for the identified channel.
#[test]
fn update_sequence_applies_to_correct_channel() {
    let channels = vec![ChannelRecord::new(1, KEY_A), ChannelRecord::new(2, KEY_B)];
    let pool = ChannelPool::from_records(channels, vec![100, 200]).unwrap();

    pool.update_sequence(1, 999);

    let ch1 = pool.acquire().unwrap();
    let ch2 = pool.acquire().unwrap();
    assert_eq!(ch1.index(), 1);
    assert_eq!(ch2.index(), 2);
    assert_eq!(ch1.sequence_number(), 999, "channel 1 seq must be updated");
    assert_eq!(
        ch2.sequence_number(),
        200,
        "channel 2 seq must be unchanged"
    );
}

/// `update_sequence` with a non-existent index is a no-op (does not panic).
#[test]
fn update_sequence_unknown_index_is_noop() {
    let pool = ChannelPool::from_records(vec![ChannelRecord::new(1, KEY_A)], vec![100]).unwrap();

    // Index 99 does not exist in the pool.
    pool.update_sequence(99, 999);

    let lease = pool.acquire().unwrap();
    assert_eq!(
        lease.sequence_number(),
        100,
        "seq must be unchanged for unknown index"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// release: lease index not found (no-op / tracing warn path)
// ─────────────────────────────────────────────────────────────────────────────

/// `release` with a `ChannelLease` whose index is not in the pool is a no-op.
///
/// This exercises the else-branch in `release` where the channel is not found,
/// which emits a tracing warn and does nothing else.  The pool state must be
/// unchanged.
#[test]
fn release_unknown_lease_index_is_noop() {
    // Build a real pool and acquire a lease to get a valid ChannelLease struct,
    // then drop the first pool and try to release into a different pool that
    // does not contain that channel index.
    let pool_a = ChannelPool::from_records(vec![ChannelRecord::new(1, KEY_A)], vec![100]).unwrap();
    let lease = pool_a.acquire().unwrap();

    // pool_b contains only index 2; releasing index 1 into it is a no-op.
    let pool_b = ChannelPool::from_records(vec![ChannelRecord::new(2, KEY_B)], vec![200]).unwrap();

    let other = pool_b.acquire().expect("pool_b must initially be free");
    pool_b.release(other, TerminalOutcome::Failed, None);

    // Release into the wrong pool — must not panic, must be a no-op.
    pool_b.release(lease, TerminalOutcome::Success, None);

    let other = pool_b.acquire().expect("pool_b must remain free");
    assert_eq!(other.index(), 2);
    assert_eq!(
        other.sequence_number(),
        200,
        "channel 2 seq must be unchanged"
    );
    assert!(matches!(
        pool_a.acquire(),
        Err(PoolError::PoolExhausted { pool_size: 1 })
    ));
}
