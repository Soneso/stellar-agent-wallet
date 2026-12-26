//! The record of consumed nonces.

use std::collections::HashMap;

use crate::error::NonceError;
use crate::mint::NONCE_LEN;

/// How long the window keeps a consumed nonce after its expiry: one day.
///
/// An expired nonce can pass the expiry check again when the clock steps back. A
/// consumed nonce stays refused while the clock is at most this time behind the
/// highest time passed to [`ReplayWindow::evict_expired`], across all steps. A day
/// is meant to cover the clock corrections of a running system, and it bounds the
/// memory to about a day of commits.
pub const CONSUMED_NONCE_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

/// The consumed nonces, each with its expiry.
///
/// The key is the whole nonce, not the salt alone. Two nonces that share a salt
/// but were minted for different requests have different tags and stay apart.
///
/// Keep one window for all nonces of a profile in a process. The
/// [`crate::NonceMint`] values of that profile verify each other's nonces, so a
/// second window would accept a consumed one again.
///
/// Mutation needs `&mut self`; concurrent callers share the window behind a
/// mutex.
pub struct ReplayWindow {
    /// Nonce to expiry, in Unix milliseconds.
    inner: HashMap<[u8; NONCE_LEN], u64>,
}

impl ReplayWindow {
    /// Creates an empty window.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: HashMap::new(),
        }
    }

    /// Returns the number of recorded nonces.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when no nonce is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Refuses a recorded nonce, without recording an absent one.
    pub(crate) fn check_not_replayed(&self, nonce: &[u8; NONCE_LEN]) -> Result<(), NonceError> {
        if self.inner.contains_key(nonce) {
            return Err(NonceError::Replayed);
        }
        Ok(())
    }

    /// Records `nonce` as consumed, or refuses it when it is already recorded.
    ///
    /// Callers verify the tag first. Otherwise anyone could fill the window with
    /// made-up nonces.
    pub(crate) fn record(
        &mut self,
        nonce: [u8; NONCE_LEN],
        expiry_unix_ms: u64,
    ) -> Result<(), NonceError> {
        use std::collections::hash_map::Entry;
        match self.inner.entry(nonce) {
            Entry::Vacant(e) => {
                e.insert(expiry_unix_ms);
                Ok(())
            }
            Entry::Occupied(_) => Err(NonceError::Replayed),
        }
    }

    /// Test-only wrapper for pre-populating the replay window.
    ///
    /// This method is available only for unit tests and the `test-helpers`
    /// feature. Production callers must exercise the replay window through
    /// [`crate::NonceMint::verify`], which records only after HMAC verification.
    ///
    /// # Errors
    ///
    /// Returns [`NonceError::Replayed`] if `nonce` is already present.
    #[cfg(any(test, feature = "test-helpers"))]
    #[doc(hidden)]
    pub fn record_for_test(
        &mut self,
        nonce: [u8; NONCE_LEN],
        expiry_unix_ms: u64,
    ) -> Result<(), NonceError> {
        self.record(nonce, expiry_unix_ms)
    }

    /// Drops every nonce that expired [`CONSUMED_NONCE_RETENTION_MS`] or more before
    /// `now_unix_ms`.
    ///
    /// Call it before each record to bound the memory. A nonce of
    /// [`crate::NonceMint::mint`] expires at most
    /// [`crate::NonceMint::MAX_TTL_MS`] after it was minted.
    ///
    /// A dropped nonce can be recorded again. A caller must therefore refuse a nonce
    /// that expired at `now_unix_ms` before it records one; see
    /// [`crate::NonceMint::verify_hmac_only`].
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_nonce::{CONSUMED_NONCE_RETENTION_MS, ReplayWindow};
    ///
    /// let mut w = ReplayWindow::new();
    /// # #[cfg(feature = "test-helpers")]
    /// # {
    /// w.record_for_test([1u8; 48], 1000).expect("insert");
    /// w.record_for_test([2u8; 48], 5000).expect("insert");
    /// w.evict_expired(2000);
    /// assert_eq!(w.len(), 2);
    /// w.evict_expired(2000 + CONSUMED_NONCE_RETENTION_MS);
    /// assert_eq!(w.len(), 1);
    /// # }
    /// ```
    pub fn evict_expired(&mut self, now_unix_ms: u64) {
        self.inner
            .retain(|_, expiry| expiry.saturating_add(CONSUMED_NONCE_RETENTION_MS) > now_unix_ms);
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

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
        let w = ReplayWindow::new();
        assert!(w.is_empty());
        assert_eq!(w.len(), 0);
    }

    #[test]
    fn default_is_empty() {
        let w = ReplayWindow::default();
        assert!(w.is_empty());
    }

    #[test]
    fn record_first_use_ok() {
        let mut w = ReplayWindow::new();
        w.record([0u8; 48], 9_999_000).unwrap();
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn record_replay_rejected() {
        let mut w = ReplayWindow::new();
        w.record([7u8; 48], 9_999_000).unwrap();
        let err = w.record([7u8; 48], 9_999_000).unwrap_err();
        assert!(matches!(err, NonceError::Replayed));
    }

    #[test]
    fn check_not_replayed_before_record() {
        let mut w = ReplayWindow::new();
        // Not yet recorded; should pass.
        w.check_not_replayed(&[3u8; 48]).unwrap();
        // Record it.
        w.record([3u8; 48], 9_999_000).unwrap();
        // Now check should fail.
        let err = w.check_not_replayed(&[3u8; 48]).unwrap_err();
        assert!(matches!(err, NonceError::Replayed));
    }

    #[test]
    fn evict_expired_removes_old_entries() {
        let mut w = ReplayWindow::new();
        w.record([1u8; 48], 1000).unwrap();
        let mut n2 = [2u8; 48];
        n2[0] = 0xAA;
        w.record(n2, 2000).unwrap();
        let mut n3 = [3u8; 48];
        n3[0] = 0xBB;
        w.record(n3, 5000).unwrap();

        // The day is a number here, so a changed retention fails this test.
        w.evict_expired(2000 + 86_399_999);
        // Expiry 1000 lies more than a day back → evicted; 2000 and 5000 → kept.
        assert_eq!(w.len(), 2);
        w.evict_expired(2000 + 86_400_000);
        // Expiry 2000 lies a day back → evicted; 5000 → kept.
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn evict_expired_keeps_future_entries() {
        let mut w = ReplayWindow::new();
        w.record([9u8; 48], 9_999_999).unwrap();
        w.evict_expired(0);
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn distinct_nonces_are_independent() {
        let mut w = ReplayWindow::new();
        let mut n1 = [0u8; 48];
        let mut n2 = [0u8; 48];
        n1[0] = 1;
        n2[0] = 2;
        w.record(n1, 9_999_000).unwrap();
        w.record(n2, 9_999_000).unwrap();
        assert_eq!(w.len(), 2);
    }

    /// Same salt but different tags must be tracked independently (48-byte key).
    #[test]
    fn same_salt_different_tag_tracked_independently() {
        let mut w = ReplayWindow::new();
        let mut n1 = [0u8; 48];
        let mut n2 = [0u8; 48];
        // Same salt (bytes 0..16), different tag (bytes 16..48).
        n1[16] = 0xAA;
        n2[16] = 0xBB;
        w.record(n1, 9_999_000).unwrap();
        w.record(n2, 9_999_000).unwrap();
        assert_eq!(w.len(), 2);
    }
}
