//! Opens and reads a file only when it is a regular one, without ever waiting.
//!
//! A FIFO, a socket or a device can lie at any path another process writes,
//! and an ordinary open of a FIFO waits until a writer appears. Every open
//! here returns at once and checks the opened handle, so a planted file
//! refuses instead of hanging the caller.

use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::path::Path;

use crate::audit_log::verify::read_bounded;
#[cfg(windows)]
use crate::file_lock::{FILE_SHARE_READ, FILE_SHARE_WRITE};

/// What an open does when the last component of its path is a link.
///
/// Links above the last component are followed in both cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalLink {
    /// Refuses the link: for a path the wallet builds inside a directory it
    /// owns, where a link can only redirect the caller.
    Refuse,
    /// Opens the regular file the link names: for a path the operator gives.
    Follow,
}

/// What [`open_regular_file`] opens a file for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAccess {
    /// Reading only.
    Read,
    /// Reading and writing a file that exists.
    ReadWrite,
    /// Reading and writing a lock file, which is created for its owner alone
    /// when nothing stands at the path. A final link is refused whatever
    /// [`FinalLink`] says: creating through a dangling link would make its
    /// target. On Windows [`HeldFileLock::identity`] needs the read access, and
    /// the handle denies renaming and deleting the file while it is open.
    ///
    /// [`HeldFileLock::identity`]: crate::file_lock::HeldFileLock::identity
    Lock,
    /// The same lock access as [`Self::Lock`], without creating a missing file.
    ExistingLock,
}

/// Why [`open_regular_file`] or [`read_regular_file`] returned no file.
#[derive(Debug, thiserror::Error)]
pub enum RegularFileError {
    /// The path names something other than a regular file, or a link that the
    /// open refuses.
    #[error("the path must name a regular file")]
    NotRegular,
    /// The file cannot be created, opened, examined or read; a missing file is
    /// [`io::ErrorKind::NotFound`].
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl From<RegularFileError> for io::Error {
    fn from(error: RegularFileError) -> Self {
        match error {
            RegularFileError::NotRegular => Self::new(io::ErrorKind::InvalidInput, error),
            RegularFileError::Io(error) => error,
        }
    }
}

/// Opens `path` with `access` only when it is a regular file.
///
/// An existing file keeps its bytes and its mode. Both lock modes open as
/// under [`FinalLink::Refuse`].
///
/// On Unix the open never waits (`O_NONBLOCK`) and under
/// [`FinalLink::Refuse`] refuses a link itself (`O_NOFOLLOW`). Elsewhere the
/// file type is checked before the open, because opening a directory there
/// reports an access error. Under [`FinalLink::Refuse`] Windows opens the
/// reparse point rather than its target (`FILE_FLAG_OPEN_REPARSE_POINT`) and
/// refuses a handle that carries the reparse-point attribute. On every
/// platform the opened handle must then be a regular file.
///
/// # Errors
///
/// - [`RegularFileError::NotRegular`]: `path` names no regular file.
/// - [`RegularFileError::Io`]: the open, a creation, or a metadata read fails.
pub fn open_regular_file(
    path: &Path,
    link: FinalLink,
    access: FileAccess,
) -> Result<File, RegularFileError> {
    let create = access == FileAccess::Lock;
    let lock = matches!(access, FileAccess::Lock | FileAccess::ExistingLock);
    let link = if lock { FinalLink::Refuse } else { link };
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(access != FileAccess::Read)
        .create(create)
        .truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let refuse_link = match link {
            FinalLink::Refuse => libc::O_NOFOLLOW,
            FinalLink::Follow => 0,
        };
        options
            .custom_flags(refuse_link | libc::O_NONBLOCK)
            .mode(crate::file_lock::OWNER_READ_WRITE_MODE);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        if link == FinalLink::Refuse {
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        if lock {
            options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
    }
    #[cfg(not(unix))]
    match path_metadata(path, link) {
        Ok(metadata) if !is_regular(&metadata, link) => return Err(RegularFileError::NotRegular),
        Ok(_) => {}
        // The open creates the missing file.
        Err(e) if create && e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(RegularFileError::Io(e)),
    }

    let file = match options.open(path) {
        Ok(file) => file,
        // A link under `O_NOFOLLOW`, a socket, a directory opened for writing,
        // and a FIFO or directory without permission fail in the open; their
        // type is the cause to report.
        Err(_) if path_metadata(path, link).is_ok_and(|m| !is_regular(&m, link)) => {
            return Err(RegularFileError::NotRegular);
        }
        Err(e) => return Err(RegularFileError::Io(e)),
    };
    if !is_regular(&file.metadata()?, link) {
        return Err(RegularFileError::NotRegular);
    }
    Ok(file)
}

/// Reads the regular file at `path` whole when it holds at most `cap` bytes.
///
/// `Ok(None)` means the file is longer than `cap`; at most `cap + 1` bytes are
/// read to find that out. The open is [`open_regular_file`].
///
/// # Errors
///
/// Those of [`open_regular_file`], and [`RegularFileError::Io`] when a read
/// fails.
pub fn read_regular_file(
    path: &Path,
    link: FinalLink,
    cap: u64,
) -> Result<Option<Vec<u8>>, RegularFileError> {
    Ok(read_bounded(
        open_regular_file(path, link, FileAccess::Read)?,
        cap,
    )?)
}

/// The metadata of what `path` names, a link itself under
/// [`FinalLink::Refuse`].
fn path_metadata(path: &Path, link: FinalLink) -> io::Result<Metadata> {
    match link {
        FinalLink::Refuse => std::fs::symlink_metadata(path),
        FinalLink::Follow => std::fs::metadata(path),
    }
}

/// Whether `metadata` is that of a regular file; under [`FinalLink::Refuse`]
/// no Windows reparse point is one.
fn is_regular(metadata: &Metadata, link: FinalLink) -> bool {
    #[cfg(windows)]
    if link == FinalLink::Refuse {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    #[cfg(not(windows))]
    let _ = link;
    metadata.is_file()
}

#[cfg(all(test, unix))]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test-only; panics acceptable in unit tests"
)]
mod tests {
    use stellar_agent_test_support::fifo::read_planted_fifo;

    use super::*;

    /// An operator's path may be a link. The refusing mode has its tests in
    /// `audit_log::verify`, which opens every file with it.
    #[test]
    fn a_followed_link_opens_only_a_regular_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"bytes").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            open_regular_file(&link, FinalLink::Follow, FileAccess::ExistingLock),
            Err(RegularFileError::NotRegular)
        ));
        let read = |cap| read_regular_file(&link, FinalLink::Follow, cap).unwrap();
        assert_eq!(read(5).as_deref(), Some(&b"bytes"[..]));
        assert!(read(4).is_none(), "one byte past the cap");

        std::fs::remove_file(&target).unwrap();
        assert!(matches!(
            open_regular_file(&link, FinalLink::Follow, FileAccess::Read),
            Err(RegularFileError::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
        std::fs::create_dir(&target).unwrap();
        assert!(matches!(
            open_regular_file(&link, FinalLink::Follow, FileAccess::Read),
            Err(RegularFileError::NotRegular)
        ));
        std::fs::remove_dir(&target).unwrap();
        let result = read_planted_fifo(&target, move || {
            open_regular_file(&link, FinalLink::Follow, FileAccess::Read)
        });
        assert!(
            matches!(result, Err(RegularFileError::NotRegular)),
            "{result:?}"
        );
    }

    /// The open of a socket fails, so its type comes from the path.
    #[test]
    fn a_socket_is_no_regular_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let socket = dir.path().join("s");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        for link in [FinalLink::Refuse, FinalLink::Follow] {
            assert!(matches!(
                open_regular_file(&socket, link, FileAccess::Read),
                Err(RegularFileError::NotRegular)
            ));
        }
    }

    /// A missing lock file is created for its owner alone, and an existing one
    /// keeps its bytes.
    #[test]
    fn a_lock_file_is_created_private_and_never_emptied() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("a.lock");
        assert!(matches!(
            open_regular_file(&path, FinalLink::Refuse, FileAccess::ExistingLock),
            Err(RegularFileError::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
        assert!(!path.try_exists().unwrap());
        let open = || open_regular_file(&path, FinalLink::Refuse, FileAccess::Lock).unwrap();
        let mode = open().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        std::fs::write(&path, b"bytes").unwrap();
        drop(open());
        assert_eq!(std::fs::read(&path).unwrap(), b"bytes");
    }

    /// Creating through a dangling link would make the file it names.
    #[test]
    fn a_lock_file_is_not_created_through_a_followed_link() {
        let dir = tempfile::TempDir::new().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            open_regular_file(&link, FinalLink::Follow, FileAccess::Lock),
            Err(RegularFileError::NotRegular)
        ));
        assert!(!target.exists());
    }
}
