//! The advisory file lock over the window state of a profile.
//!
//! The lock protects three keyring values and the store file: the HMAC key, the
//! generation commitment, and the policy pin. All handles that name the same
//! keyring entry share one lock file, `policy-state-<digest>.lock` in the
//! directory of the store file.
//!
//! - [`WindowStoreLock`](crate::policy::state_lock::WindowStoreLock) is
//!   exclusive. A caller that reads, compares, and writes must hold one such
//!   guard across all three steps.
//! - [`WindowStoreReadLock`](crate::policy::state_lock::WindowStoreReadLock) is
//!   shared. It serves a reader that writes nothing, and it excludes every
//!   writer.
//!
//! A guard cannot be upgraded. A reader that must write drops its guard, takes
//! the exclusive one, and reads again, because another writer can run in
//! between. A caller that already holds a guard must not request a conflicting
//! one: its own guard makes that request fail.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use crate::file_lock::HeldFileLock;
use crate::profile::schema::{KeyringEntryRef, keyring_entry_alias};

/// Why the window-state lock was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StateLockError {
    /// Another guard is in the way. A shared request conflicts only with an
    /// exclusive guard.
    #[error("policy window-state store writer is locked by another process")]
    WriterLocked,

    /// The lock file could not be created, opened, or locked.
    #[error("policy window-state store I/O error: {kind:?}")]
    Io {
        /// The kind of the I/O error.
        kind: std::io::ErrorKind,
    },
}

const LOCK_NAME_DOMAIN: &[u8] = b"stellar-agent-policy-state-lock:v1";

/// Returns the lock file of the keyring entry `window_key`, in the directory of
/// `window_path`.
///
/// The digest covers the entry name in lower case, because some keyring stores
/// ignore case. All spellings of one entry therefore share the lock.
///
/// Every handle of an entry must use the same directory, and the directory must
/// not change while one is in use. Handles in different directories do not
/// exclude each other.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use stellar_agent_core::policy::state_lock::window_lock_path;
/// use stellar_agent_core::profile::schema::KeyringEntryRef;
///
/// let key = KeyringEntryRef::new("stellar-agent-policy-window-main", "default");
/// let lock = window_lock_path(Path::new("/state/policy/main.window"), &key);
///
/// assert_eq!(
///     lock,
///     window_lock_path(Path::new("/state/policy/copy.window"), &key),
/// );
/// assert_eq!(lock.parent(), Some(Path::new("/state/policy")));
/// ```
#[must_use]
pub fn window_lock_path(window_path: &Path, window_key: &KeyringEntryRef) -> PathBuf {
    let digest = Sha256::new()
        .chain_update(LOCK_NAME_DOMAIN)
        .chain_update(keyring_entry_alias(window_key).as_bytes())
        .finalize();
    let name = format!("policy-state-{}.lock", crate::hex::encode(&digest));
    window_path
        .parent()
        .map_or_else(|| PathBuf::from(&name), |directory| directory.join(&name))
}

/// An exclusive lock over the window state of one keyring entry. Dropping it
/// releases the lock.
///
/// An operation that requires this guard must check it with [`Self::guards`]. A
/// guard for one entry then never permits a write to another.
pub struct WindowStoreLock {
    _file: HeldFileLock,
    path: PathBuf,
    /// Only a test fixture creates a guard without a key.
    window_key: Option<KeyringEntryRef>,
}

impl std::fmt::Debug for WindowStoreLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowStoreLock").finish_non_exhaustive()
    }
}

/// Number of attempts of a lock acquisition that retries.
pub const LOCK_ATTEMPTS: u32 = 3;

/// Pause between two attempts.
pub const LOCK_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

/// Repeats `attempt` while `is_contention` accepts its error, for at most
/// [`LOCK_ATTEMPTS`] attempts. Another error returns at once, because waiting
/// does not repair it.
pub(crate) fn with_retry<T, E>(
    is_contention: impl Fn(&E) -> bool,
    mut attempt: impl FnMut() -> Result<T, E>,
) -> Result<T, E> {
    let mut made = 0;
    loop {
        made += 1;
        match attempt() {
            Err(error) if is_contention(&error) && made < LOCK_ATTEMPTS => {
                std::thread::sleep(LOCK_RETRY_DELAY);
            }
            result => return result,
        }
    }
}

fn writer_locked(error: &StateLockError) -> bool {
    matches!(error, StateLockError::WriterLocked)
}

impl WindowStoreLock {
    /// Acquires the exclusive OFD lock for the given lock-file path.
    ///
    /// Opens (or creates) the file at `path` with mode `0o600`, then calls
    /// `File::try_lock()`. The lock is acquired before any content check: a
    /// check made before the lock is a time-of-check race.
    ///
    /// A guard acquired this way carries no store coordinate, so the policy
    /// pin operations refuse it. Test fixtures only; production code uses
    /// [`Self::acquire_for`].
    ///
    /// # Errors
    ///
    /// The errors of [`Self::acquire_for`].
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn acquire(path: &Path) -> Result<Self, StateLockError> {
        Self::open_and_lock(path, None, true)
    }

    /// Takes the exclusive lock of `window_key` once, without waiting.
    ///
    /// A missing lock file is created with mode `0o600`. Its directory must
    /// exist. The caller must check the state only after it holds the lock,
    /// because another process can change it before.
    ///
    /// # Errors
    ///
    /// - [`StateLockError::WriterLocked`] when another exclusive or shared
    ///   guard holds the lock.
    /// - [`StateLockError::Io`] when the lock file cannot be created, opened,
    ///   or locked.
    pub fn acquire_for(
        window_path: &Path,
        window_key: &KeyringEntryRef,
    ) -> Result<Self, StateLockError> {
        Self::open_and_lock(
            &window_lock_path(window_path, window_key),
            Some(window_key.clone()),
            true,
        )
    }

    /// Works as [`Self::acquire_for`] and makes up to [`LOCK_ATTEMPTS`]
    /// attempts, [`LOCK_RETRY_DELAY`] apart.
    ///
    /// # Errors
    ///
    /// The first I/O error, or [`StateLockError::WriterLocked`] when the last
    /// attempt still finds the lock held.
    pub fn acquire_for_with_retry(
        window_path: &Path,
        window_key: &KeyringEntryRef,
    ) -> Result<Self, StateLockError> {
        with_retry(writer_locked, || Self::acquire_for(window_path, window_key))
    }

    /// Works as [`Self::acquire_for_with_retry`], but creates nothing and
    /// returns `None` without a lock file.
    ///
    /// It serves a writer that must not start a new store. `None` does not mean
    /// that no pin exists: the keyring can hold one whose lock file was
    /// removed.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::acquire_for_with_retry`], except for a missing
    /// lock file or directory.
    pub fn acquire_existing_for_with_retry(
        window_path: &Path,
        window_key: &KeyringEntryRef,
    ) -> Result<Option<Self>, StateLockError> {
        let path = window_lock_path(window_path, window_key);
        match with_retry(writer_locked, || {
            Self::open_and_lock(&path, Some(window_key.clone()), false)
        }) {
            Ok(lock) => Ok(Some(lock)),
            Err(StateLockError::Io {
                kind: std::io::ErrorKind::NotFound,
            }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn open_and_lock(
        path: &Path,
        window_key: Option<KeyringEntryRef>,
        create: bool,
    ) -> Result<Self, StateLockError> {
        let file = HeldFileLock::try_lock(open_lock_file(path, create)?).map_err(lock_error)?;
        Ok(Self {
            _file: file,
            path: path.to_path_buf(),
            window_key,
        })
    }

    /// Returns the lock file of this guard.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether this guard locks the window state of `window_key` in the
    /// directory of `window_path`.
    #[must_use]
    pub fn guards(&self, window_path: &Path, window_key: &KeyringEntryRef) -> bool {
        self.path == window_lock_path(window_path, window_key)
            && self.window_key.as_ref() == Some(window_key)
    }
}

/// A shared lock over the window state of one keyring entry. Dropping it
/// releases the lock.
///
/// It permits reads only; every write requires a [`WindowStoreLock`].
pub struct WindowStoreReadLock {
    _file: HeldFileLock,
    path: PathBuf,
    window_key: KeyringEntryRef,
}

impl std::fmt::Debug for WindowStoreReadLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowStoreReadLock")
            .finish_non_exhaustive()
    }
}

impl WindowStoreReadLock {
    /// Takes the shared lock with the attempts of
    /// [`WindowStoreLock::acquire_for_with_retry`].
    ///
    /// A missing lock file is created with mode `0o600`. Its directory must
    /// exist.
    ///
    /// # Errors
    ///
    /// The first I/O error, or [`StateLockError::WriterLocked`] when an
    /// exclusive guard still holds the lock at the last attempt.
    pub fn acquire_for_with_retry(
        window_path: &Path,
        window_key: &KeyringEntryRef,
    ) -> Result<Self, StateLockError> {
        let path = window_lock_path(window_path, window_key);
        with_retry(writer_locked, || {
            Self::open_and_lock(&path, window_key, true)
        })
    }

    /// Works as [`Self::acquire_for_with_retry`], but creates nothing and
    /// returns `None` without a lock file. `None` does not mean that no pin
    /// exists.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::acquire_for_with_retry`], except for a missing
    /// lock file or directory.
    pub fn acquire_existing_for_with_retry(
        window_path: &Path,
        window_key: &KeyringEntryRef,
    ) -> Result<Option<Self>, StateLockError> {
        let path = window_lock_path(window_path, window_key);
        match with_retry(writer_locked, || {
            Self::open_and_lock(&path, window_key, false)
        }) {
            Ok(lock) => Ok(Some(lock)),
            Err(StateLockError::Io {
                kind: std::io::ErrorKind::NotFound,
            }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn open_and_lock(
        path: &Path,
        window_key: &KeyringEntryRef,
        create: bool,
    ) -> Result<Self, StateLockError> {
        let file =
            HeldFileLock::try_lock_shared(open_lock_file(path, create)?).map_err(lock_error)?;
        Ok(Self {
            _file: file,
            path: path.to_path_buf(),
            window_key: window_key.clone(),
        })
    }

    /// Whether this guard locks the window state of `window_key` in the
    /// directory of `window_path`.
    #[must_use]
    pub fn guards(&self, window_path: &Path, window_key: &KeyringEntryRef) -> bool {
        self.path == window_lock_path(window_path, window_key) && self.window_key == *window_key
    }
}

fn open_lock_file(path: &Path, create: bool) -> Result<std::fs::File, StateLockError> {
    #[cfg(any(test, feature = "test-helpers"))]
    lock_requests::note(path);
    let mut options = OpenOptions::new();
    options.create(create).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(crate::file_lock::OWNER_READ_WRITE_MODE);
    }
    options
        .open(path)
        .map_err(|e| StateLockError::Io { kind: e.kind() })
}

/// An observer of window-state lock requests, for tests of their callers'
/// lock order. Every shared or exclusive acquisition attempt reports its lock
/// file before it opens it, on any thread.
#[cfg(any(test, feature = "test-helpers"))]
pub mod lock_requests {
    use std::path::Path;
    use std::sync::Mutex;

    type Observer = Box<dyn Fn(&Path) + Send>;

    static OBSERVER: Mutex<Option<Observer>> = Mutex::new(None);

    /// Removes the observer when dropped.
    #[must_use = "the observer is removed when the guard drops"]
    pub struct Observed;

    impl Drop for Observed {
        fn drop(&mut self) {
            if let Ok(mut observer) = OBSERVER.lock() {
                *observer = None;
            }
        }
    }

    /// Runs `observer` with the lock file of every request until the
    /// returned guard drops.
    pub fn observe(observer: impl Fn(&Path) + Send + 'static) -> Observed {
        if let Ok(mut slot) = OBSERVER.lock() {
            *slot = Some(Box::new(observer));
        }
        Observed
    }

    pub(super) fn note(path: &Path) {
        if let Ok(observer) = OBSERVER.lock()
            && let Some(observer) = observer.as_ref()
        {
            observer(path);
        }
    }
}

fn lock_error(error: std::fs::TryLockError) -> StateLockError {
    match error {
        std::fs::TryLockError::WouldBlock => StateLockError::WriterLocked,
        std::fs::TryLockError::Error(io_err) => StateLockError::Io {
            kind: io_err.kind(),
        },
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
    fn dropping_window_store_unlocks_with_a_duplicate_descriptor_alive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.lock");
        let guard = WindowStoreLock::acquire(&path).unwrap();
        let duplicate = guard._file.try_clone_file().unwrap();
        assert!(matches!(
            WindowStoreLock::acquire(&path),
            Err(StateLockError::WriterLocked)
        ));
        drop(guard);
        let _next = WindowStoreLock::acquire(&path).unwrap();
        drop(duplicate);
        assert!(matches!(
            WindowStoreLock::acquire(&path),
            Err(StateLockError::WriterLocked)
        ));
    }

    #[test]
    fn acquire_creates_lock_file() {
        let dir = TempDir::new().unwrap();
        let lock_path = dir.path().join(".window.lock");
        let _lock = WindowStoreLock::acquire(&lock_path).unwrap();
        assert!(lock_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&lock_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn second_acquire_returns_writer_locked() {
        let dir = TempDir::new().unwrap();
        let lock_path = dir.path().join(".window.lock");
        let _lock1 = WindowStoreLock::acquire(&lock_path).unwrap();
        let result = WindowStoreLock::acquire(&lock_path);
        assert!(matches!(result, Err(StateLockError::WriterLocked)));
    }

    #[test]
    fn lock_released_on_drop() {
        let dir = TempDir::new().unwrap();
        let lock_path = dir.path().join(".window.lock");
        {
            let _lock = WindowStoreLock::acquire(&lock_path).unwrap();
        }
        assert!(WindowStoreLock::acquire(&lock_path).is_ok());
    }

    /// The lock file is a digest of the keyring entry: two store paths in one
    /// directory over one entry share it, two entries do not, the spellings
    /// one entry answers share it, and its name is fixed by the entry alone.
    #[test]
    fn the_lock_is_named_by_the_entry() {
        let key = KeyringEntryRef::new("stellar-agent-policy-window-main", "default");
        assert_eq!(
            window_lock_path(Path::new("/a/b/main.window"), &key),
            window_lock_path(Path::new("/a/b/copy.window"), &key),
        );

        let other = KeyringEntryRef::new("stellar-agent-policy-window-other", "default");
        assert_ne!(
            window_lock_path(Path::new("/a/b/main.window"), &key),
            window_lock_path(Path::new("/a/b/main.window"), &other),
        );

        let folded = KeyringEntryRef::new("Stellar-Agent-Policy-Window-MAIN", "Default");
        assert_ne!(key, folded);
        assert_eq!(
            window_lock_path(Path::new("/a/b/main.window"), &key),
            window_lock_path(Path::new("/a/b/main.window"), &folded),
        );
        assert_eq!(
            window_lock_path(Path::new("/a/b/main.window"), &key),
            PathBuf::from(
                "/a/b/policy-state-8244f0262157c5bedebaac761613a388ffbd0630ac029bb3b01ae0bcd420927e.lock"
            )
        );
    }

    /// A path without a parent component resolves in the current directory,
    /// as the store's own temporary file does.
    #[test]
    fn a_path_without_a_parent_resolves_in_the_current_directory() {
        let key = KeyringEntryRef::new("stellar-agent-policy-window-main", "default");
        let bare = window_lock_path(Path::new("main.window"), &key);
        assert_eq!(bare.parent(), Some(Path::new("")));
        assert_eq!(bare, window_lock_path(Path::new("/"), &key));
    }

    /// A guard taken through one spelling of the directory excludes an
    /// acquisition through another, whatever store file each names.
    #[cfg(unix)]
    #[test]
    fn an_aliased_directory_shares_the_lock() {
        let root = TempDir::new().unwrap();
        let dir = root.path().join("dir");
        std::fs::create_dir(&dir).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let key = KeyringEntryRef::new("stellar-agent-policy-window-main", "default");

        let held = WindowStoreLock::acquire_for(&dir.join("x.window"), &key).unwrap();
        assert!(matches!(
            WindowStoreLock::acquire_for(&link.join("y.window"), &key),
            Err(StateLockError::WriterLocked)
        ));
        drop(held);
        assert!(WindowStoreLock::acquire_for(&link.join("y.window"), &key).is_ok());
    }

    /// A store-scoped guard and a bare-path guard of one file exclude each
    /// other, and only the store-scoped guard answers, for its own coordinate
    /// in its own directory, whichever store file there is named.
    #[test]
    fn a_scoped_guard_guards_only_its_lock_file_and_coordinate() {
        let dir = TempDir::new().unwrap();
        let elsewhere = TempDir::new().unwrap();
        let window = dir.path().join("main.window");
        let key = KeyringEntryRef::new("stellar-agent-policy-window-main", "default");
        let other_key = KeyringEntryRef::new("stellar-agent-policy-window-other", "default");
        let scoped = WindowStoreLock::acquire_for(&window, &key).unwrap();
        assert!(matches!(
            WindowStoreLock::acquire(&window_lock_path(&window, &key)),
            Err(StateLockError::WriterLocked)
        ));
        assert!(scoped.guards(&window, &key));
        assert!(scoped.guards(&dir.path().join("other.window"), &key));
        assert!(!scoped.guards(&window, &other_key));
        assert!(!scoped.guards(&elsewhere.path().join("main.window"), &key));
        drop(scoped);
        let bare = WindowStoreLock::acquire(&window_lock_path(&window, &key)).unwrap();
        assert!(!bare.guards(&window, &key));
    }

    /// Read guards of one entry coexist, an exclusive guard waits for every
    /// one of them, and a held exclusive guard refuses a reader.
    #[test]
    fn readers_share_the_lock_and_exclude_a_writer() {
        let dir = TempDir::new().unwrap();
        let window = dir.path().join("main.window");
        let key = KeyringEntryRef::new("stellar-agent-policy-window-main", "default");
        let first = WindowStoreReadLock::acquire_for_with_retry(&window, &key).unwrap();
        let second = WindowStoreReadLock::acquire_existing_for_with_retry(&window, &key)
            .unwrap()
            .unwrap();
        assert!(first.guards(&window, &key));
        assert!(second.guards(&dir.path().join("other.window"), &key));
        assert_eq!(
            WindowStoreLock::acquire_for(&window, &key).err(),
            Some(StateLockError::WriterLocked)
        );
        drop(first);
        assert_eq!(
            WindowStoreLock::acquire_for(&window, &key).err(),
            Some(StateLockError::WriterLocked)
        );
        drop(second);
        let writer = WindowStoreLock::acquire_for(&window, &key).unwrap();
        assert_eq!(
            WindowStoreReadLock::acquire_for_with_retry(&window, &key).err(),
            Some(StateLockError::WriterLocked)
        );
        drop(writer);
        assert!(WindowStoreReadLock::acquire_for_with_retry(&window, &key).is_ok());
    }

    /// The existing-only read acquisition creates nothing and answers `None`
    /// for an absent lock file, in an absent directory or in a present one;
    /// the creating one leaves the file behind.
    #[test]
    fn a_read_guard_creates_the_lock_file_only_when_asked() {
        let dir = TempDir::new().unwrap();
        let window = dir.path().join("absent").join("main.window");
        let key = KeyringEntryRef::new("stellar-agent-policy-window-main", "default");
        assert!(
            WindowStoreReadLock::acquire_existing_for_with_retry(&window, &key)
                .unwrap()
                .is_none()
        );
        assert!(!dir.path().join("absent").exists());
        let present = dir.path().join("main.window");
        assert!(
            WindowStoreReadLock::acquire_existing_for_with_retry(&present, &key)
                .unwrap()
                .is_none()
        );
        assert!(!window_lock_path(&present, &key).exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        drop(WindowStoreReadLock::acquire_for_with_retry(&present, &key).unwrap());
        assert!(window_lock_path(&present, &key).exists());
        let other_key = KeyringEntryRef::new("stellar-agent-policy-window-other", "default");
        let guard = WindowStoreReadLock::acquire_existing_for_with_retry(&present, &key)
            .unwrap()
            .unwrap();
        assert!(!guard.guards(&present, &other_key));
    }
}
