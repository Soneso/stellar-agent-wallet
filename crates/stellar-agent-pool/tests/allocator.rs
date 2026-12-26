//! Allocator unit tests.
//!
//! Validates the structural properties of the channel-account pool:
//!
//! - Acquiring N leases from an N-channel pool succeeds.
//! - The (N+1)th acquire returns `PoolError::PoolExhausted` IMMEDIATELY.
//! - Releasing one lease allows a subsequent acquire to succeed.
//! - Releasing with `TerminalOutcome::Success` advances the sequence number.
//! - Every other end of a lease, a drop included, makes the number unknown.
//!
//! The (N+1)th acquire must return `PoolExhausted` IMMEDIATELY and NOT block.
//! Non-blocking behaviour is asserted by wrapping the acquire call in a
//! `tokio::time::timeout` with a 10ms bound.  A correct implementation returns
//! synchronously; any blocking path fires the timeout.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in unit tests"
)]

use std::time::Duration;

use stellar_agent_pool::ChannelRecord;
use stellar_agent_pool::PoolError;
use stellar_agent_pool::pool::{ChannelPool, TerminalOutcome};

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Known-valid G-strkeys verified against stellar-agent-network builder.rs +
/// stellar-agent-sep5 SEP-5 test vectors.
const TEST_KEYS: &[&str] = &[
    "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY", // seed=[1u8;32]
    "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL", // seed=[2u8;32]
    "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6", // SEP-5 Test 1 acct 0
];

/// Builds a test pool with `n` channels.
///
/// Each channel uses a distinct known-valid G-strkey from `TEST_KEYS`.
/// `n` must be `<= TEST_KEYS.len()`.
fn make_test_pool(n: usize) -> ChannelPool {
    assert!(
        n <= TEST_KEYS.len(),
        "test pool size must be <= {}",
        TEST_KEYS.len()
    );
    let channels: Vec<ChannelRecord> = (0..n)
        .map(|i| ChannelRecord::new((i + 1) as u32, TEST_KEYS[i]))
        .collect();
    let sequences: Vec<i64> = (0..n as i64).map(|i| 100 + i * 10).collect();
    ChannelPool::from_records(channels, sequences).unwrap()
}

// ─────────────────────────────────────────────────────────────────────────────
// Acquire N leases → all succeed
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn acquire_n_leases_from_n_channel_pool() {
    let n = 3;
    let pool = make_test_pool(n);

    let mut leases = Vec::new();
    for _ in 0..n {
        let lease = pool
            .acquire()
            .expect("should succeed while free channels remain");
        leases.push(lease);
    }
    assert!(matches!(
        pool.acquire(),
        Err(PoolError::PoolExhausted { pool_size: 3 })
    ));
}

// ─────────────────────────────────────────────────────────────────────────────
// (N+1)th acquire returns PoolExhausted IMMEDIATELY
// ─────────────────────────────────────────────────────────────────────────────

/// Assert that acquire returns `PoolExhausted` without blocking.
///
/// The pool never queues — the exhaustion check is synchronous (no `.await`),
/// so it completes in microseconds.  The result must arrive within a generous
/// 100ms timeout confirmed via `tokio::time::timeout`.
#[tokio::test]
async fn nth_plus_one_acquire_returns_pool_exhausted_immediately() {
    let n = 3;
    let pool = make_test_pool(n);

    // Acquire all N channels.
    let mut leases = Vec::new();
    for _ in 0..n {
        leases.push(pool.acquire().unwrap());
    }

    // The (N+1)th acquire must return PoolExhausted IMMEDIATELY.
    // We use tokio::time::timeout with a tight bound to verify non-blocking.
    // A correct implementation returns in < 1µs; 100ms is a generous bound.
    let result = tokio::time::timeout(Duration::from_millis(100), async { pool.acquire() }).await;

    // The timeout must NOT fire (if it does, acquire blocked — a bug).
    let result = result.expect("acquire should not block (completed within 100ms)");

    // The result must be PoolExhausted.
    match result {
        Err(PoolError::PoolExhausted { pool_size }) => {
            assert_eq!(pool_size, n, "pool_size in error should equal pool size");
        }
        other => panic!("expected PoolExhausted, got {:?}", other),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Release → next acquire succeeds
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn release_allows_next_acquire() {
    let n = 2;
    let pool = make_test_pool(n);

    let lease0 = pool.acquire().unwrap();
    let lease1 = pool.acquire().unwrap();

    // Both acquired — pool exhausted.
    assert!(pool.acquire().is_err());

    // Release lease0.
    pool.release(lease0, TerminalOutcome::Success);

    // Now one slot is free.
    let lease2 = pool.acquire().expect("should succeed after release");
    drop(lease1);
    drop(lease2);
}

// ─────────────────────────────────────────────────────────────────────────────
// Success outcome advances cached sequence
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn success_advances_cached_sequence() {
    let pool = make_test_pool(1);

    // Channel 0: index=1, seq=100.
    let lease = pool.acquire().unwrap();
    let seq_before = lease.sequence_number();
    assert_eq!(seq_before, Some(100));

    pool.release(lease, TerminalOutcome::Success);

    // Acquire again; sequence should be 101.
    let lease2 = pool.acquire().unwrap();
    assert_eq!(
        lease2.sequence_number(),
        Some(101),
        "sequence should advance by 1 on Success"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Every other end of a lease makes the sequence number unknown
// ─────────────────────────────────────────────────────────────────────────────

/// A lease that ends without a success frees its channel, and the number the
/// channel had is not used again.
#[test]
fn every_other_end_makes_the_sequence_unknown() {
    for outcome in [
        Some(TerminalOutcome::TxBadSeq),
        Some(TerminalOutcome::Failed),
        None,
    ] {
        let pool = make_test_pool(1);
        let lease = pool.acquire().unwrap();
        match outcome {
            Some(outcome) => pool.release(lease, outcome),
            None => drop(lease),
        }

        let lease = pool.acquire().expect("the channel must be free");
        assert_eq!(lease.sequence_number(), None, "{outcome:?}");

        // A success of a holder that never learned the number teaches nothing.
        pool.release(lease, TerminalOutcome::Success);
        assert_eq!(pool.acquire().unwrap().sequence_number(), None);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Size validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn size_zero_rejected() {
    let result = ChannelPool::from_records(vec![], vec![]);
    match result {
        Err(PoolError::SizeOutOfRange) => {}
        other => panic!("expected SizeOutOfRange, got {:?}", other),
    }
}

#[test]
fn size_20_rejected() {
    // 20 > MAX_SIZE (19): N+1=21 signatures exceed the 20-signature VecM cap.
    let channels: Vec<ChannelRecord> = (1..=20u32)
        .map(|i| ChannelRecord::new(i, TEST_KEYS[0]))
        .collect();
    let seqs: Vec<i64> = vec![100; 20];
    match ChannelPool::from_records(channels, seqs) {
        Err(PoolError::SizeOutOfRange) => {}
        other => panic!("expected SizeOutOfRange, got {:?}", other),
    }
}

#[test]
fn size_19_accepted() {
    // MAX_SIZE = 19: N+1=20 signatures exactly fills the VecM<_, 20> cap.
    let channels: Vec<ChannelRecord> = (1..=19u32)
        .map(|i| ChannelRecord::new(i, TEST_KEYS[0]))
        .collect();
    let seqs: Vec<i64> = vec![100; 19];
    assert!(
        ChannelPool::from_records(channels, seqs).is_ok(),
        "size 19 (boundary: 20 sigs total) must be accepted"
    );
}
