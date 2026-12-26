//! The lock that lets one refresh or key rotation at a time work on a counterparty cache.

use std::fs::OpenOptions;
use std::path::Path;

use stellar_agent_core::file_lock::HeldFileLock;

use crate::counterparty::CounterpartyError;

/// Excludes other refreshes and key rotations of a cache directory until it is dropped.
///
/// The lock is advisory: it stops only processes that also take it. Listing takes
/// no lock.
pub struct CacheLock {
    _file: HeldFileLock,
}

impl std::fmt::Debug for CacheLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheLock").finish_non_exhaustive()
    }
}

impl CacheLock {
    /// Takes the lock on the file at `path`, creating the file if needed.
    ///
    /// Acquisition does not wait. On Unix a new file is readable and writable by its
    /// owner only; an existing file keeps its permissions.
    ///
    /// # Errors
    ///
    /// - [`CounterpartyError::WriterLocked`] when another refresh or a key rotation holds the
    ///   lock, or the file is not empty. See the [cache operating instructions](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/cli-reference/stellar-ops.md#stellar-agent-counterparty-refresh-home_domain-flags)
    ///   for the way out.
    /// - [`CounterpartyError::Io`] when the file cannot be opened, locked, or inspected.
    pub fn acquire(path: &Path) -> Result<Self, CounterpartyError> {
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt as _;
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .mode(stellar_agent_core::file_lock::OWNER_READ_WRITE_MODE)
                .open(path)
                .map_err(|e| CounterpartyError::Io { kind: e.kind() })?
        };
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)
            .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;

        let file = HeldFileLock::try_lock(file).map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => CounterpartyError::WriterLocked,
            std::fs::TryLockError::Error(io_err) => CounterpartyError::Io {
                kind: io_err.kind(),
            },
        })?;

        // This wallet never writes to the file, so content means that something else did. The
        // open does not truncate, so planted content reaches this check.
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
