//! File locks that end when their guard drops, and file identities.
//!
//! On Unix a lock belongs to the open file description, so closing one
//! descriptor ends it only when the last copy of that descriptor closes. A
//! spawned child can hold such a copy. The guard therefore unlocks explicitly
//! when it drops.

use std::fs::{File, Metadata, TryLockError};

/// Tries once to lock an existing file exclusively, without creating it or
/// changing its content.
///
/// Returns `None` when the file is missing; no lock is held then. The open
/// follows a symbolic link, so the caller validates the path first. On Windows
/// the held file can be neither renamed nor deleted, as the lock files of the
/// audit log require.
///
/// # Errors
///
/// Returns [`TryLockError::WouldBlock`] when another handle holds a lock, or
/// the I/O error of the open or the lock.
pub fn try_lock_existing(path: &std::path::Path) -> Result<Option<HeldFileLock>, TryLockError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(TryLockError::Error(error)),
    };
    HeldFileLock::try_lock(file).map(Some)
}

/// Windows `CreateFileW` share mode that lets other handles read the file.
///
/// A handle opened without `FILE_SHARE_DELETE` keeps the file from being
/// renamed or deleted while it is open.
#[cfg(windows)]
pub(crate) const FILE_SHARE_READ: u32 = 1;

/// Windows `CreateFileW` share mode that lets other handles write the file.
#[cfg(windows)]
pub(crate) const FILE_SHARE_WRITE: u32 = 2;

/// Unix mode of a file that only its owner reads and writes (`rw-------`).
pub const OWNER_READ_WRITE_MODE: u32 = 0o600;

/// Identity of an open file, independent of its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileIdentity {
    /// Unix device and inode.
    Unix {
        /// Device number.
        dev: u64,
        /// Inode number.
        ino: u64,
    },
    /// Windows volume serial and file index.
    Windows {
        /// Volume serial number.
        volume_serial: u32,
        /// File index within the volume.
        file_index: u64,
    },
}

impl FileIdentity {
    /// Compares Unix inode numbers across a possible device renumbering.
    pub(crate) fn same_unix_inode(&self, stored: &Self) -> bool {
        match (self, stored) {
            (Self::Unix { ino, .. }, Self::Unix { ino: old, .. }) => ino == old,
            _ => false,
        }
    }

    /// The stored text form, which [`Self::parse`] reads back.
    ///
    /// `unix:<dev>:<ino>` is decimal. `windows:<volume>:<index>` is lowercase
    /// hexadecimal, padded to 8 and 16 digits.
    #[must_use]
    pub fn wire(&self) -> String {
        match self {
            Self::Unix { dev, ino } => format!("unix:{dev}:{ino}"),
            Self::Windows {
                volume_serial,
                file_index,
            } => format!("windows:{volume_serial:08x}:{file_index:016x}"),
        }
    }

    /// Parses the text form [`Self::wire`] writes.
    ///
    /// # Errors
    ///
    /// Returns an invalid-data error for any other spelling, so equal
    /// identities have equal text.
    pub fn parse(value: &str) -> std::io::Result<Self> {
        let invalid =
            || std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid file identity");
        let parts: Vec<_> = value.split(':').collect();
        let identity = match parts.as_slice() {
            ["unix", dev, ino] => Self::Unix {
                dev: dev.parse().map_err(|_| invalid())?,
                ino: ino.parse().map_err(|_| invalid())?,
            },
            ["windows", volume, index] => Self::Windows {
                volume_serial: u32::from_str_radix(volume, 16).map_err(|_| invalid())?,
                file_index: u64::from_str_radix(index, 16).map_err(|_| invalid())?,
            },
            _ => return Err(invalid()),
        };
        if identity.wire() != value {
            return Err(invalid());
        }
        Ok(identity)
    }

    /// Reads the identity from the open handle, never from the path, so a file
    /// replaced at the path is not taken for the open one.
    ///
    /// # Errors
    ///
    /// Returns an error when the platform cannot identify the file.
    pub(crate) fn of_file(file: &File) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = file.metadata()?;
            Ok(Self::Unix {
                dev: metadata.dev(),
                ino: metadata.ino(),
            })
        }
        #[cfg(windows)]
        {
            let (volume_serial, file_index) = stellar_agent_windows_identity::file_identity(file)
                .map_err(std::io::Error::other)?;
            Ok(Self::Windows {
                volume_serial,
                file_index,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = file;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "file identity unavailable",
            ))
        }
    }
}

impl serde::Serialize for FileIdentity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.wire())
    }
}

impl<'de> serde::Deserialize<'de> for FileIdentity {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// A held file lock, exclusive or shared, released on drop.
///
/// On Unix the lock binds only processes that also lock the file; it stops no
/// read or write.
#[must_use]
pub struct HeldFileLock {
    file: File,
}

impl HeldFileLock {
    /// Takes an exclusive lock on `file` without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`TryLockError::WouldBlock`] when another handle holds a lock,
    /// also one of this process, or the underlying I/O error.
    pub fn try_lock(file: File) -> Result<Self, TryLockError> {
        file.try_lock()?;
        Ok(Self { file })
    }

    /// Takes a shared lock on `file` without blocking. Shared locks coexist,
    /// and an exclusive lock excludes them.
    ///
    /// # Errors
    ///
    /// Returns [`TryLockError::WouldBlock`] while an exclusive lock is held,
    /// or the underlying I/O error.
    pub fn try_lock_shared(file: File) -> Result<Self, TryLockError> {
        file.try_lock_shared()?;
        Ok(Self { file })
    }

    /// Reads the metadata of the locked file, not of the file at its path.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error if metadata cannot be read.
    pub fn metadata(&self) -> std::io::Result<Metadata> {
        self.file.metadata()
    }

    /// Syncs the locked file's data and metadata to storage.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error if the sync fails.
    pub fn sync_all(&self) -> std::io::Result<()> {
        self.file.sync_all()
    }

    /// Reads the identity of the locked file, not of the file at its path.
    ///
    /// # Errors
    ///
    /// Returns an error when the platform cannot identify the file.
    pub fn identity(&self) -> std::io::Result<FileIdentity> {
        FileIdentity::of_file(&self.file)
    }

    /// Duplicates the file descriptor for tests of lock lifetime.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error if the descriptor cannot be duplicated.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn try_clone_file(&self) -> std::io::Result<File> {
        self.file.try_clone()
    }
}

impl Drop for HeldFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl std::fmt::Debug for HeldFileLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldFileLock").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only assertions")]

    use super::*;

    #[test]
    fn only_unix_files_can_share_an_inode() {
        let unix = |dev, ino| FileIdentity::Unix { dev, ino };
        let windows = |volume_serial, file_index| FileIdentity::Windows {
            volume_serial,
            file_index,
        };
        for (current, stored, expected) in [
            (unix(1, 2), unix(1, 2), true),
            (unix(1, 2), unix(3, 2), true),
            (unix(1, 2), unix(1, 3), false),
            (windows(1, 2), windows(1, 2), false),
            (windows(1, 2), windows(3, 2), false),
            (windows(1, 2), windows(1, 3), false),
            (unix(1, 2), windows(1, 2), false),
            (windows(1, 2), unix(1, 2), false),
        ] {
            assert_eq!(
                current.same_unix_inode(&stored),
                expected,
                "{current:?} vs {stored:?}"
            );
        }
    }

    #[test]
    fn file_identity_wire_form_round_trips() {
        for (identity, wire) in [
            (FileIdentity::Unix { dev: 12, ino: 34 }, "unix:12:34"),
            (
                FileIdentity::Windows {
                    volume_serial: 0xabc,
                    file_index: 0x1234,
                },
                "windows:00000abc:0000000000001234",
            ),
        ] {
            assert_eq!(identity.wire(), wire);
            assert_eq!(FileIdentity::parse(wire).unwrap(), identity);
        }
        for invalid in [
            "unix:01:2",
            "unix:+1:2",
            "unix:1:2:3",
            "windows:abc:1234",
            "windows:00000ABC:0000000000001234",
            "other:1:2",
        ] {
            assert!(FileIdentity::parse(invalid).is_err());
        }
    }

    #[test]
    fn a_held_lock_excludes_a_second_opener() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let _guard = HeldFileLock::try_lock(file.reopen().unwrap()).unwrap();
        assert!(matches!(
            HeldFileLock::try_lock(file.reopen().unwrap()),
            Err(TryLockError::WouldBlock)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dropping_the_guard_unlocks_while_a_duplicate_descriptor_lives() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let guard = HeldFileLock::try_lock(file.reopen().unwrap()).unwrap();
        let duplicate = guard.try_clone_file().unwrap();
        assert!(matches!(
            HeldFileLock::try_lock(file.reopen().unwrap()),
            Err(TryLockError::WouldBlock)
        ));
        drop(guard);
        let _next = HeldFileLock::try_lock(file.reopen().unwrap()).unwrap();
        drop(duplicate);
        assert!(matches!(
            HeldFileLock::try_lock(file.reopen().unwrap()),
            Err(TryLockError::WouldBlock)
        ));
    }
}
