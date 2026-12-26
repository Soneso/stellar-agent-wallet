//! Single-writer OFD-advisory flock substrate for the per-profile counterparty cache.
//!
//! # What this module does
//!
//! Provides `CacheLock`, which holds an advisory exclusive file lock
//! for the duration of a refresh or a key rotation. The lock file lives at
//! `<cache_dir>/.lock`.
//!
//! # Single-writer invariant
//!
//! Refreshes and key rotations sharing a cache directory exclude each other.
//! `CacheLock::acquire` refuses immediately on contention or a nonempty lock file.
//! A refresh propagates that refusal before fetching, and a rotation before
//! writing the key. Listing takes no lock.
//!
//! # Drop discipline
//!
//! Dropping `CacheLock` explicitly releases the advisory lock before
//! closing the file descriptor.

use std::fs::OpenOptions;
use std::path::Path;

use stellar_agent_core::file_lock::HeldFileLock;

use crate::counterparty::CounterpartyError;

// ─────────────────────────────────────────────────────────────────────────────
// CacheLock
// ─────────────────────────────────────────────────────────────────────────────

/// An advisory exclusive lock for counterparty refreshes and key rotations.
///
/// Acquired via `CacheLock::acquire`; explicitly unlocked when the guard drops.
///
/// Visibility: private to `counterparty` in production; `pub` under `test`
/// or the `test-helpers` feature so integration tests can hold the lock
/// manually to simulate race conditions.
pub struct CacheLock {
    /// The guard explicitly releases the lock on drop.
    _file: HeldFileLock,
}

impl std::fmt::Debug for CacheLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheLock").finish_non_exhaustive()
    }
}

impl CacheLock {
    /// Acquires the exclusive OFD lock for the given lock-file path.
    ///
    /// Opens or creates `path`. Unix creation requests mode `0o600`, subject
    /// to the process umask; opening an existing file preserves its permissions.
    /// Acquisition does not wait or retry.
    ///
    /// # Errors
    ///
    /// Returns [`CounterpartyError::WriterLocked`] on contention or unexpected file content.
    /// Returns [`CounterpartyError::Io`] for open, creation, lock or metadata errors.
    /// See the [cache operating instructions](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/cli-reference/stellar-ops.md#stellar-agent-counterparty-refresh-home_domain-flags)
    /// for refusal handling.
    ///
    /// # Panics
    ///
    /// Never panics.
    pub fn acquire(path: &Path) -> Result<Self, CounterpartyError> {
        // Restrict access when creating a Unix lock file.
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt as _;
            OpenOptions::new()
                .create(true)
                .write(true)
                // Do not truncate so the post-lock check still observes any
                // pre-planted content.
                .truncate(false)
                .mode(stellar_agent_core::file_lock::OWNER_READ_WRITE_MODE)
                .open(path)
                .map_err(|e| CounterpartyError::Io { kind: e.kind() })?
        };
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            // Do not truncate so the post-lock check still observes any
            // pre-planted content.
            .truncate(false)
            .open(path)
            .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;

        // Hold the lock while checking content to exclude cooperating writers.
        let file = HeldFileLock::try_lock(file).map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => CounterpartyError::WriterLocked,
            std::fs::TryLockError::Error(io_err) => CounterpartyError::Io {
                kind: io_err.kind(),
            },
        })?;

        // Unexpected content refuses because the advisory lock file should be empty.
        let file_len = file
            .metadata()
            .map_err(|e| CounterpartyError::Io { kind: e.kind() })?
            .len();
        if file_len != 0 {
            tracing::warn!(
                file = %path.file_name().unwrap_or_default().to_string_lossy(),
                file_len,
                "counterparty lock file has unexpected content — possible tampering; \
                 treating as WriterLocked"
            );
            return Err(CounterpartyError::WriterLocked);
        }

        Ok(Self { _file: file })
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
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn dropping_cache_unlocks_with_a_duplicate_descriptor_alive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.lock");
        let guard = CacheLock::acquire(&path).unwrap();
        let duplicate = guard._file.try_clone_file().unwrap();
        assert!(matches!(
            CacheLock::acquire(&path),
            Err(CounterpartyError::WriterLocked)
        ));
        drop(guard);
        let _next = CacheLock::acquire(&path).unwrap();
        drop(duplicate);
        assert!(matches!(
            CacheLock::acquire(&path),
            Err(CounterpartyError::WriterLocked)
        ));
    }

    #[test]
    fn acquire_creates_lock_file() {
        let dir = TempDir::new().expect("tmpdir");
        let lock_path = dir.path().join(".lock");

        let _lock = CacheLock::acquire(&lock_path).expect("first acquire must succeed");
        assert!(lock_path.exists(), "lock file must be created on acquire");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&lock_path)
                .expect("lock metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn second_acquire_returns_writer_locked() {
        let dir = TempDir::new().expect("tmpdir");
        let lock_path = dir.path().join(".lock");

        let _lock1 = CacheLock::acquire(&lock_path).expect("first acquire must succeed");
        let result = CacheLock::acquire(&lock_path);

        assert!(
            matches!(result, Err(CounterpartyError::WriterLocked)),
            "second acquire on the same lock must return WriterLocked, got: {result:?}",
        );
    }

    #[test]
    fn lock_released_on_drop() {
        let dir = TempDir::new().expect("tmpdir");
        let lock_path = dir.path().join(".lock");

        {
            let _lock = CacheLock::acquire(&lock_path).expect("first acquire must succeed");
        }
        // After the first lock drops, a second acquire must succeed.
        let result = CacheLock::acquire(&lock_path);
        assert!(
            result.is_ok(),
            "acquire after drop must succeed, got: {result:?}",
        );
    }

    /// A lock file with pre-planted content (non-zero length)
    /// must be treated as `WriterLocked` rather than proceeding. The warning
    /// names the file without its directory.
    #[test]
    fn non_empty_lock_file_returns_writer_locked() {
        let dir = TempDir::new().expect("tmpdir");
        let lock_path = dir.path().join(".lock");

        // Plant content in the lock file.
        std::fs::write(&lock_path, b"attacker-planted-content").expect("write");

        let mut result = None;
        let logs = stellar_agent_test_support::log_capture::with_captured_logs(|| {
            result = Some(CacheLock::acquire(&lock_path));
        });
        assert!(logs.contains("file=.lock"), "{logs}");
        assert!(!logs.contains(dir.path().to_str().unwrap()), "{logs}");
        let result = result.unwrap();
        assert!(
            matches!(result, Err(CounterpartyError::WriterLocked)),
            "non-empty lock file must return WriterLocked, got: {result:?}"
        );
    }
}
