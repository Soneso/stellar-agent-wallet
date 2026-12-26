//! Advisory locks on a toolsets directory and on the installation's pin key.
//!
//! Install and uninstall take the exclusive lock on
//! `<toolsets_root>/.toolsets.lock`. A reader that must see one installation
//! unchanged takes the shared lock.
//!
//! No code reads the lock file's content: on Windows a held lock blocks reads
//! through other handles.
//!
//! The guards hold a [`HeldFileLock`], which unlocks before it closes the file.
//! Closing alone would keep the lock while a child process has a copy of the
//! handle.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use stellar_agent_core::file_lock::HeldFileLock;
use stellar_agent_core::policy::state_lock::{LOCK_ATTEMPTS, LOCK_RETRY_DELAY};

use crate::ToolsetInstallError;
pub use stellar_agent_core::profile::schema::TOOLSET_PIN_KEY_LOCK_FILE_NAME;

/// Name of the lock file inside the toolsets directory.
pub const TOOLSETS_LOCK_FILE_NAME: &str = ".toolsets.lock";

/// Mode of a created lock file: only the owner can read and write it.
#[cfg(unix)]
const LOCK_FILE_MODE: u32 = 0o600;

/// The exclusive lock of one toolsets directory, released when dropped.
///
/// [`crate::install_toolset`] and [`crate::uninstall_toolset`] refuse a lock that
/// was taken on another path.
pub struct ToolsetsLock {
    _file: HeldFileLock,
    root: PathBuf,
}

impl std::fmt::Debug for ToolsetsLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolsetsLock").finish_non_exhaustive()
    }
}

impl ToolsetsLock {
    /// Refuses a lock that was taken on another path.
    ///
    /// The paths are compared by components and not resolved, so two paths to one
    /// directory can differ.
    pub(crate) fn check_root(&self, toolsets_root: &Path) -> Result<(), ToolsetInstallError> {
        if self.root == toolsets_root {
            Ok(())
        } else {
            Err(ToolsetInstallError::ToolsetsRootInvalid {
                detail: "the toolsets lock was taken on another toolsets directory".to_owned(),
            })
        }
    }
}

/// Takes the exclusive lock of `toolsets_root`.
///
/// Creates the directory and the lock file when they are absent. While the lock
/// is held elsewhere, it makes up to [`LOCK_ATTEMPTS`] attempts,
/// [`LOCK_RETRY_DELAY`] apart.
///
/// # Errors
///
/// - [`ToolsetInstallError::Busy`]: another handle still holds the lock, shared
///   or exclusive, at the last attempt.
/// - [`ToolsetInstallError::Io`]: the directory or the lock file cannot be
///   created or opened, or the lock call fails.
pub fn lock_toolsets(toolsets_root: &Path) -> Result<ToolsetsLock, ToolsetInstallError> {
    std::fs::create_dir_all(toolsets_root).map_err(ToolsetInstallError::from_io)?;

    let file = lock_file(
        &toolsets_root.join(TOOLSETS_LOCK_FILE_NAME),
        ToolsetInstallError::Busy,
    )?;
    Ok(ToolsetsLock {
        _file: file,
        root: toolsets_root.to_path_buf(),
    })
}

/// A shared lock of one toolsets directory, released when dropped.
///
/// While it lives, [`lock_toolsets`] fails, so no install or uninstall changes
/// the directory. Several shared locks can exist at once.
pub struct ToolsetsReadLock {
    _file: HeldFileLock,
}

impl std::fmt::Debug for ToolsetsReadLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolsetsReadLock").finish_non_exhaustive()
    }
}

/// Takes the shared lock of an existing `toolsets_root`, in a single attempt.
///
/// Creates the lock file when it is absent. Returns `Ok(None)` when the
/// directory does not exist.
///
/// # Errors
///
/// - [`ToolsetInstallError::Busy`]: the exclusive lock is held.
/// - [`ToolsetInstallError::Io`]: the lock file cannot be opened or locked.
pub fn lock_toolsets_shared(
    toolsets_root: &Path,
) -> Result<Option<ToolsetsReadLock>, ToolsetInstallError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(LOCK_FILE_MODE);
    }
    shared_lock(toolsets_root, &options)
}

/// Takes the shared lock of `toolsets_root` without creating anything.
///
/// Returns `Ok(None)` when the directory or its lock file does not exist. The
/// caller then holds no lock.
///
/// # Errors
///
/// The errors of [`lock_toolsets_shared`].
pub fn lock_existing_toolsets_shared(
    toolsets_root: &Path,
) -> Result<Option<ToolsetsReadLock>, ToolsetInstallError> {
    shared_lock(toolsets_root, OpenOptions::new().read(true))
}

fn shared_lock(
    toolsets_root: &Path,
    options: &OpenOptions,
) -> Result<Option<ToolsetsReadLock>, ToolsetInstallError> {
    let file = match options.open(toolsets_root.join(TOOLSETS_LOCK_FILE_NAME)) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ToolsetInstallError::from_io(e)),
    };
    match HeldFileLock::try_lock_shared(file) {
        Ok(guard) => Ok(Some(ToolsetsReadLock { _file: guard })),
        Err(std::fs::TryLockError::WouldBlock) => Err(ToolsetInstallError::Busy),
        Err(std::fs::TryLockError::Error(e)) => Err(ToolsetInstallError::from_io(e)),
    }
}

/// The exclusive lock on the installation's pin key, released when dropped.
#[derive(Debug)]
pub struct InstallationPinKeyLock {
    _file: HeldFileLock,
}

/// Takes the lock under which an install reads or mints the pin key.
///
/// All toolsets directories of an installation share one pin key. Without this
/// lock, two installs into different directories could each mint one. Take the
/// lock of [`lock_toolsets`] first, so that installs lock in one order.
///
/// # Errors
///
/// - [`ToolsetInstallError::PinKeyBusy`]: the lock is still held at the last of
///   [`LOCK_ATTEMPTS`] attempts.
/// - [`ToolsetInstallError::Io`]: the lock file cannot be opened or locked.
pub fn lock_installation_pin_key(
    lock_path: &Path,
) -> Result<InstallationPinKeyLock, ToolsetInstallError> {
    let file = lock_file(lock_path, ToolsetInstallError::PinKeyBusy)?;
    Ok(InstallationPinKeyLock { _file: file })
}

fn lock_file(path: &Path, busy: ToolsetInstallError) -> Result<HeldFileLock, ToolsetInstallError> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(LOCK_FILE_MODE);
    }
    let mut made = 0;
    loop {
        made += 1;
        let file = options.open(path).map_err(ToolsetInstallError::from_io)?;
        match HeldFileLock::try_lock(file) {
            Ok(guard) => return Ok(guard),
            Err(std::fs::TryLockError::WouldBlock) if made < LOCK_ATTEMPTS => {
                std::thread::sleep(LOCK_RETRY_DELAY);
            }
            Err(std::fs::TryLockError::WouldBlock) => return Err(busy),
            Err(std::fs::TryLockError::Error(e)) => return Err(ToolsetInstallError::from_io(e)),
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

    /// The created lock file is readable and writable by its owner only.
    #[cfg(unix)]
    fn assert_owner_only(path: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn dropping_the_guard_unlocks_while_a_duplicate_descriptor_lives() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let second = file.reopen().unwrap();
        let guard = lock_file(file.path(), ToolsetInstallError::Busy).unwrap();
        let duplicate = guard.try_clone_file().unwrap();
        assert!(matches!(
            second.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(guard);
        let next = HeldFileLock::try_lock(second).unwrap();
        drop(duplicate);
        assert!(matches!(
            HeldFileLock::try_lock(file.reopen().unwrap()),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(next);
    }

    #[test]
    fn a_second_lock_on_the_same_root_waits_and_refuses() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().join("toolsets");
        let held = lock_toolsets(&root).unwrap();
        assert!(
            root.join(TOOLSETS_LOCK_FILE_NAME).is_file(),
            "the first lock must create the lock file"
        );
        #[cfg(unix)]
        assert_owner_only(&root.join(TOOLSETS_LOCK_FILE_NAME));

        let started = std::time::Instant::now();
        let err = lock_toolsets(&root).unwrap_err();
        let waited = started.elapsed();
        assert!(
            matches!(err, ToolsetInstallError::Busy),
            "a second lock while the first is held must refuse with Busy, got: {err:?}"
        );
        let bound = LOCK_RETRY_DELAY * (LOCK_ATTEMPTS - 1);
        assert!(
            waited >= bound,
            "the Busy refusal must come after the retries the held lock forces \
             ({waited:?} < {bound:?})"
        );

        drop(held);
        lock_toolsets(&root).expect("the lock is free once the first guard drops");
    }

    #[test]
    fn shared_locks_coexist_and_exclude_the_exclusive_lock() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().join("toolsets");
        drop(lock_toolsets(&root).unwrap());
        let first = lock_existing_toolsets_shared(&root).unwrap().unwrap();
        let second = lock_toolsets_shared(&root).unwrap().unwrap();
        let err = lock_toolsets(&root).unwrap_err();
        assert!(matches!(err, ToolsetInstallError::Busy), "{err:?}");
        assert!(
            err.to_string().contains("a toolset invocation holds"),
            "the text must name the reader as a possible holder: {err}"
        );
        drop(first);
        let err = lock_toolsets(&root).unwrap_err();
        assert!(matches!(err, ToolsetInstallError::Busy), "{err:?}");
        drop(second);
        let exclusive = lock_toolsets(&root).expect("free once every shared guard drops");
        for shared in [lock_toolsets_shared, lock_existing_toolsets_shared] {
            let err = shared(&root).unwrap_err();
            assert!(matches!(err, ToolsetInstallError::Busy), "{err:?}");
        }
        drop(exclusive);
    }

    #[test]
    fn shared_locks_never_create_the_root() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().join("toolsets");
        assert!(lock_toolsets_shared(&root).unwrap().is_none());
        assert!(lock_existing_toolsets_shared(&root).unwrap().is_none());
        assert!(!root.exists(), "no shared lock creates the root");

        std::fs::create_dir(&root).unwrap();
        assert!(lock_existing_toolsets_shared(&root).unwrap().is_none());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        drop(lock_toolsets_shared(&root).unwrap().unwrap());
        assert!(root.join(TOOLSETS_LOCK_FILE_NAME).is_file());
        #[cfg(unix)]
        assert_owner_only(&root.join(TOOLSETS_LOCK_FILE_NAME));
        assert!(lock_existing_toolsets_shared(&root).unwrap().is_some());
    }

    #[test]
    fn a_lock_on_another_root_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let lock = lock_toolsets(&dir.path().join("a")).unwrap();
        lock.check_root(&dir.path().join("a")).unwrap();
        let err = lock.check_root(&dir.path().join("b")).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ToolsetsRootInvalid { .. }),
            "got: {err:?}"
        );
    }
}
