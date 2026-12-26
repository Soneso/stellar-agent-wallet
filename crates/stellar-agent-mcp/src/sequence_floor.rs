//! Per-account sequence floors, which prompt a build to read the account again
//! when its sequence is older than this process's own confirmed submissions.
//!
//! An RPC node can still report the old sequence shortly after a submission
//! confirms. The [`hook`] lets
//! [`fetch_account_with_sequence_catchup_within`](stellar_agent_network::sequence_floor::fetch_account_with_sequence_catchup_within)
//! wait a bounded time for the node to catch up.
//!
//! The floor saves a refused submission and is no safety check. When the wait
//! ends first, the build uses the reported sequence and the network can
//! refuse the transaction.
//!
//! The payment workflow and the DeFi submissions share one tracker, so either
//! advances the floor the other reads.

use std::collections::{HashMap, VecDeque};

use tokio::sync::Mutex as TokioMutex;

/// Maximum distinct source accounts tracked at once.
///
/// The account inserted first leaves first, however recently it was updated.
/// Builds for an evicted account skip the wait. Its next confirmed submission
/// sets a floor again.
const MAX_TRACKED_ACCOUNTS: usize = 4_096;

/// The highest sequence number a confirmed submission of this process
/// consumed, per source account (G-strkey).
pub(crate) struct SequenceFloorTracker {
    floors: HashMap<String, i64>,
    insertion_order: VecDeque<String>,
}

impl SequenceFloorTracker {
    pub(crate) fn new() -> Self {
        Self {
            floors: HashMap::new(),
            insertion_order: VecDeque::new(),
        }
    }

    /// Raises the account's floor to `consumed_sequence`.
    ///
    /// Confirmations can arrive out of order, so a lower value changes nothing.
    fn record_confirmed(&mut self, account_id: &str, consumed_sequence: i64) {
        if let Some(existing) = self.floors.get_mut(account_id) {
            if consumed_sequence > *existing {
                *existing = consumed_sequence;
            }
            return;
        }
        if self.floors.len() >= MAX_TRACKED_ACCOUNTS
            && let Some(oldest) = self.insertion_order.pop_front()
        {
            self.floors.remove(&oldest);
        }
        self.floors.insert(account_id.to_owned(), consumed_sequence);
        self.insertion_order.push_back(account_id.to_owned());
    }

    fn floor(&self, account_id: &str) -> Option<i64> {
        self.floors.get(account_id).copied()
    }

    /// Returns the number of distinct accounts currently tracked.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.floors.len()
    }
}

/// Holds the tracker lock only for the map access, never across an await.
struct TrackerHook<'a>(&'a TokioMutex<SequenceFloorTracker>);

#[async_trait::async_trait]
impl stellar_agent_network::SequenceFloorHook for TrackerHook<'_> {
    async fn floor(&self, account_id: &str) -> Option<i64> {
        self.0.lock().await.floor(account_id)
    }

    async fn record_confirmed(&self, account_id: &str, consumed_sequence: i64) {
        self.0
            .lock()
            .await
            .record_confirmed(account_id, consumed_sequence);
    }
}

/// The hook a payment or DeFi submission reads and advances `tracker` through.
pub(crate) fn hook(
    tracker: &TokioMutex<SequenceFloorTracker>,
) -> impl stellar_agent_network::SequenceFloorHook + '_ {
    TrackerHook(tracker)
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[test]
    fn new_is_empty() {
        let t = SequenceFloorTracker::new();
        assert_eq!(t.len(), 0);
        assert_eq!(t.floor("GABC"), None);
    }

    #[test]
    fn record_confirmed_sets_floor() {
        let mut t = SequenceFloorTracker::new();
        t.record_confirmed("GABC", 42);
        assert_eq!(t.floor("GABC"), Some(42));
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn record_confirmed_advances_but_never_regresses() {
        let mut t = SequenceFloorTracker::new();
        t.record_confirmed("GABC", 42);
        t.record_confirmed("GABC", 100);
        assert_eq!(
            t.floor("GABC"),
            Some(100),
            "a higher recorded sequence must advance the floor"
        );
        t.record_confirmed("GABC", 50);
        assert_eq!(
            t.floor("GABC"),
            Some(100),
            "a lower recorded sequence (out-of-order confirm) must never regress the floor"
        );
    }

    #[test]
    fn distinct_accounts_tracked_independently() {
        let mut t = SequenceFloorTracker::new();
        t.record_confirmed("GABC", 1);
        t.record_confirmed("GDEF", 2);
        assert_eq!(t.floor("GABC"), Some(1));
        assert_eq!(t.floor("GDEF"), Some(2));
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn eviction_bounds_tracked_account_count() {
        let mut t = SequenceFloorTracker::new();
        for i in 0..(MAX_TRACKED_ACCOUNTS + 10) {
            t.record_confirmed(&format!("G{i}"), i as i64);
        }
        assert_eq!(
            t.len(),
            MAX_TRACKED_ACCOUNTS,
            "tracked account count must never exceed the bound"
        );
        // The earliest-inserted accounts must have been evicted (FIFO).
        assert_eq!(t.floor("G0"), None, "oldest entry must be evicted");
        // The most recently inserted account must still be present.
        let last = MAX_TRACKED_ACCOUNTS + 9;
        assert_eq!(t.floor(&format!("G{last}")), Some(last as i64));
    }

    #[test]
    fn updating_an_existing_account_does_not_grow_tracked_count() {
        let mut t = SequenceFloorTracker::new();
        t.record_confirmed("GABC", 1);
        t.record_confirmed("GABC", 2);
        t.record_confirmed("GABC", 3);
        assert_eq!(t.len(), 1);
        assert_eq!(t.floor("GABC"), Some(3));
    }
}
