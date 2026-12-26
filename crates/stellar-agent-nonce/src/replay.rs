//! In-memory replay-window for single-use nonce enforcement.
//!
//! The [`ReplayWindow`] tracks 48-byte nonces (salt + HMAC tag) that have been
//! consumed, and forgets each one a day after its lifetime.  It is in-memory
//! only; a process restart wipes it, which is the fail-closed-on-restart
//! property (combined with the `boot_nonce` HMAC input in
//! [`crate::NonceMint`]).
//!
//! Every byte of the 48-byte key is covered by the HMAC tag: the tag is
//! computed over the salt and the request.  A nonce with a changed byte
//! therefore fails verification before it is recorded in the window, so one
//! minted nonce yields exactly one key the window can accept.
//!
//! # Thread safety
//!
//! `ReplayWindow` is `Send + Sync` (no internal mutability), but its mutating
//! methods take `&mut self`.  Concurrent access from multiple async tasks
//! requires wrapping in `tokio::sync::Mutex<ReplayWindow>` or
//! `parking_lot::Mutex<ReplayWindow>`.
//!
//! # Memory bound
//!
//! Each entry is `48 (full nonce) + 8 (expiry u64) = 56 bytes` plus `HashMap`
//! overhead (~72 bytes per entry on a 64-bit host).  An entry stays for the
//! nonce's lifetime, at most 5 minutes, and [`CONSUMED_NONCE_RETENTION_MS`]
//! after it.  At one commit per second the window therefore holds at most
//! 86 700 entries (~11 MiB).
//!
//! ## Full 48-byte key
//!
//! The HashMap key is the full 48-byte nonce (16-byte salt + 32-byte HMAC tag)
//! rather than the salt alone.  The tag authenticates the salt, so neither half
//! of the key can be changed without failing verification: a holder of a
//! consumed nonce cannot derive a second key that verifies, and two genuine
//! nonces that share a salt but bind different requests still occupy distinct
//! entries because their tags differ.

use std::collections::HashMap;

use crate::error::NonceError;
use crate::mint::NONCE_LEN;

/// How long the window keeps a consumed nonce after its lifetime: one day.
///
/// An expired nonce is valid again on a clock that steps back.  After a step
/// back by up to this time, a consumed nonce is still in the window or still
/// expired.  A day covers the clock corrections of a running system, and it
/// bounds the memory to the commits of about a day.
pub const CONSUMED_NONCE_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

// ─────────────────────────────────────────────────────────────────────────────
// ReplayWindow
// ─────────────────────────────────────────────────────────────────────────────

/// In-memory single-use nonce tracker with time-based eviction.
///
/// Each consumed nonce's full 48-byte value (salt + HMAC tag) is stored with
/// its expiry timestamp.  The internal record path rejects a nonce that already
/// exists (replay detected). [`evict_expired`] removes an entry
/// [`CONSUMED_NONCE_RETENTION_MS`] after its expiry.
///
/// # Fail-closed on process restart
///
/// The HashMap is in-memory only.  After a process restart the window is empty,
/// but pre-restart nonces fail HMAC verification because the `boot_nonce` in
/// [`crate::NonceMint`] changes.  This is the fail-closed-on-restart property.
///
/// [`evict_expired`]: ReplayWindow::evict_expired
pub struct ReplayWindow {
    /// Map from full 48-byte nonce (salt || tag) to expiry unix-milliseconds.
    inner: HashMap<[u8; NONCE_LEN], u64>,
}

impl ReplayWindow {
    /// Creates a new, empty replay window.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_nonce::ReplayWindow;
    ///
    /// let w = ReplayWindow::new();
    /// assert_eq!(w.len(), 0);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: HashMap::new(),
        }
    }

    /// Returns the number of entries currently in the window.
    ///
    /// # Panics
    ///
    /// Never panics.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the window contains no entries.
    ///
    /// # Panics
    ///
    /// Never panics.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Checks that `nonce` is not already in the replay window.
    ///
    /// Does NOT insert the nonce.  Used by [`crate::NonceMint::verify`] to
    /// separate the check (before HMAC) from the record (after HMAC).
    ///
    /// # Errors
    ///
    /// Returns [`NonceError::Replayed`] if `nonce` is already present.
    ///
    /// # Panics
    ///
    /// Never panics.
    pub(crate) fn check_not_replayed(&self, nonce: &[u8; NONCE_LEN]) -> Result<(), NonceError> {
        if self.inner.contains_key(nonce) {
            return Err(NonceError::Replayed);
        }
        Ok(())
    }

    /// Records a consumed nonce in the replay window.
    ///
    /// If `nonce` is already present, returns [`NonceError::Replayed`].
    /// Otherwise, inserts `nonce → expiry_unix_ms`.
    ///
    /// Production code reaches this through [`crate::NonceMint::verify`] and
    /// [`crate::NonceMint::record_verified_nonce`], after the HMAC
    /// verification.  Integration tests that pre-populate the window use the
    /// test-helper wrapper.
    ///
    /// # Errors
    ///
    /// Returns [`NonceError::Replayed`] if `nonce` is already present.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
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

    /// Removes all entries whose expiry is at least
    /// [`CONSUMED_NONCE_RETENTION_MS`] before `now_unix_ms`.
    ///
    /// Call this periodically (e.g. before or after each verify) to bound
    /// memory usage.  It is safe to skip eviction if nonce throughput is low.
    ///
    /// The window accepts an evicted nonce again.  A caller therefore refuses
    /// an expired nonce at `now_unix_ms` or later before it records one; see
    /// [`crate::NonceMint::check_not_expired`].  A clock that then steps back by
    /// up to the retention cannot revive an evicted nonce.
    ///
    /// # Panics
    ///
    /// Never panics.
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
    /// assert_eq!(w.len(), 2);  // [1u8; 48] expired at 1000 and stays for a day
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
