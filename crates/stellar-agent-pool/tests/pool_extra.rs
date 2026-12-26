//! Unit tests for uncovered `ChannelPool` methods:
//! `from_records` error paths, and the `release` of another pool's lease.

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
// release: a lease of another pool
// ─────────────────────────────────────────────────────────────────────────────

/// A lease released into another pool returns its channel to its own pool,
/// with an unknown number, and changes nothing in the other one, although both
/// hold a channel of the same index.
#[test]
fn release_of_another_pools_lease_returns_it_to_its_own_pool() {
    let owner = ChannelPool::from_records(vec![ChannelRecord::new(1, KEY_A)], vec![100]).unwrap();
    let other = ChannelPool::from_records(vec![ChannelRecord::new(1, KEY_B)], vec![200]).unwrap();

    other.release(owner.acquire().unwrap(), TerminalOutcome::Success);

    let lease = other.acquire().expect("the other pool's channel is free");
    assert_eq!(lease.sequence_number(), Some(200));
    let lease = owner.acquire().expect("the channel is back in its pool");
    assert_eq!(lease.sequence_number(), None);
}
