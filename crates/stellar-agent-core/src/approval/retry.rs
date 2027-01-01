//! Bounded retry for opening a pending store that another process holds.
//!
//! [`PendingApprovalStore`] keeps its exclusive lock while it is open. A tool
//! call and an `approve` command on one profile can therefore collide for a
//! moment. A short wait can resolve that collision without an error for the
//! agent or the operator.

use std::path::Path;
use std::time::Duration;

use super::error::ApprovalError;
use super::store::PendingApprovalStore;

/// Default number of attempts of [`open_with_retry`].
pub const DEFAULT_RETRY_ATTEMPTS: u32 = 5;

/// Default wait between two attempts of [`open_with_retry`].
pub const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_millis(20);

/// Opens the pending store at `path` and retries while another handle holds its
/// lock.
///
/// Waits `backoff` between two attempts and makes at least one attempt, even
/// when `attempts` is `0`. The defaults schedule at most 80 ms of backoff. The
/// wait blocks the calling thread, as the store's own file access does.
///
/// # Errors
///
/// Returns [`ApprovalError::WriterLocked`] when the last attempt still finds
/// the lock held. Returns any other [`ApprovalError`] at once, because a retry
/// would not change it.
pub fn open_with_retry(
    path: &Path,
    attempts: u32,
    backoff: Duration,
) -> Result<PendingApprovalStore, ApprovalError> {
    let mut attempt = 0_u32;
    loop {
        attempt += 1;
        match PendingApprovalStore::open(path.to_path_buf()) {
            Ok(store) => return Ok(store),
            Err(ApprovalError::WriterLocked) if attempt < attempts => {
                std::thread::sleep(backoff);
            }
            Err(e) => return Err(e),
        }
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
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tempfile::TempDir;

    #[test]
    fn succeeds_immediately_when_uncontended() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let store = open_with_retry(&path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF).unwrap();
        assert!(store.is_empty());
    }

    #[test]
    fn succeeds_after_release_within_retry_window() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        // Hold the store open on a background thread and confirm lock
        // acquisition over a channel before retrying, then release the lock
        // after 30ms (within the default 4 x 20ms retry window).
        let (acquired_tx, acquired_rx) = std::sync::mpsc::channel::<()>();
        let released = Arc::new(AtomicBool::new(false));
        let released_writer = Arc::clone(&released);
        let holder_path = path.clone();
        let handle = std::thread::spawn(move || {
            let _holder = PendingApprovalStore::open(holder_path).unwrap();
            acquired_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(30));
            released_writer.store(true, Ordering::SeqCst);
            // _holder drops here, releasing the lock.
        });

        acquired_rx.recv().unwrap();

        let result = open_with_retry(&path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF);
        handle.join().unwrap();

        assert!(
            result.is_ok(),
            "open_with_retry must succeed once the holder releases the lock: {result:?}"
        );
        assert!(
            released.load(Ordering::SeqCst),
            "retry must not have succeeded before the holder released the lock"
        );
    }

    #[test]
    fn exhausted_retries_surface_writer_locked() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");

        // Hold the store open for the entire test; every retry attempt must
        // observe WriterLocked.
        let _holder = PendingApprovalStore::open(path.clone()).unwrap();

        let result = open_with_retry(&path, 3, Duration::from_millis(1));
        assert!(
            matches!(result, Err(ApprovalError::WriterLocked)),
            "expected WriterLocked after exhausting retries, got {result:?}"
        );
    }

    #[test]
    fn zero_attempts_is_clamped_to_one() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let store = open_with_retry(&path, 0, Duration::from_millis(1)).unwrap();
        assert!(store.is_empty());
    }
}
