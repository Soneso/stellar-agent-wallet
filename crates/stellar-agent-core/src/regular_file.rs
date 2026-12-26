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

/// What an open does when the last component of its path is a link.
///
/// Links above the last component are followed in both cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalLink {
    /// Refuses the link: for a path the wallet builds inside a directory it
    /// owns, where a link can only redirect the read.
    Refuse,
    /// Opens the regular file the link names: for a path the operator gives.
    Follow,
}

/// Why [`open_regular_file`] or [`read_regular_file`] returned no file.
#[derive(Debug, thiserror::Error)]
pub enum RegularFileError {
    /// The path names something other than a regular file, or a link under
    /// [`FinalLink::Refuse`].
    #[error("the path must name a regular file")]
    NotRegular,
    /// The file cannot be opened, examined or read; a missing file is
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

/// Opens `path` for reading only when it is a regular file.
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
/// - [`RegularFileError::Io`]: the open or a metadata read fails.
pub fn open_regular_file(path: &Path, link: FinalLink) -> Result<File, RegularFileError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let refuse_link = match link {
            FinalLink::Refuse => libc::O_NOFOLLOW,
            FinalLink::Follow => 0,
        };
        options.custom_flags(refuse_link | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    if link == FinalLink::Refuse {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(unix))]
    if !is_regular(&path_metadata(path, link)?, link) {
        return Err(RegularFileError::NotRegular);
    }

    let file = match options.open(path) {
        Ok(file) => file,
        // A link under `O_NOFOLLOW`, a socket, and a FIFO or directory without
        // read permission fail in the open; their type is the cause to report.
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
    Ok(read_bounded(open_regular_file(path, link)?, cap)?)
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
        let read = |cap| read_regular_file(&link, FinalLink::Follow, cap).unwrap();
        assert_eq!(read(5).as_deref(), Some(&b"bytes"[..]));
        assert!(read(4).is_none(), "one byte past the cap");

        std::fs::remove_file(&target).unwrap();
        assert!(matches!(
            open_regular_file(&link, FinalLink::Follow),
            Err(RegularFileError::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
        std::fs::create_dir(&target).unwrap();
        assert!(matches!(
            open_regular_file(&link, FinalLink::Follow),
            Err(RegularFileError::NotRegular)
        ));
        std::fs::remove_dir(&target).unwrap();
        let result =
            read_planted_fifo(&target, move || open_regular_file(&link, FinalLink::Follow));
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
                open_regular_file(&socket, link),
                Err(RegularFileError::NotRegular)
            ));
        }
    }
}
