//! FIFO fixtures for the readers of files another process can plant.
//!
//! An open of a FIFO waits for a writer, so a FIFO at a path the wallet reads
//! must never stall the reader. Creating one runs `mkfifo`.

// A fixture that cannot be planted or released fails the test that uses it.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

/// The time [`run_without_waiting`] gives a call. A call that does not wait
/// returns within milliseconds; the rest is for a loaded test host.
const READ_LIMIT: Duration = Duration::from_secs(5);

/// Creates a FIFO at `path`.
///
/// # Panics
///
/// When `mkfifo` cannot run or fails.
pub fn make_fifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "mkfifo {} failed: {status}",
        path.display()
    );
}

/// Opens the FIFO at `path` for writing without waiting and closes it again,
/// which releases a reader blocked opening or reading it.
///
/// With no reader the nonblocking open fails with `ENXIO`, which is ignored:
/// there is nothing to release. The call never blocks.
///
/// # Panics
///
/// When the open fails for another reason.
pub fn release_fifo(path: &Path) {
    if let Err(e) = try_release_fifo(path) {
        panic!("releasing the FIFO at {} failed: {e}", path.display());
    }
}

/// Does the work of [`release_fifo`] and returns the failure of the open, for
/// a caller that has a failure of its own to report.
fn try_release_fifo(path: &Path) -> io::Result<()> {
    match OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
    {
        Ok(_writer) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Creates a FIFO at `path`, runs `read` on another thread, and returns what
/// it returned.
///
/// # Panics
///
/// When `read` waits for a writer, or panics itself.
pub fn read_planted_fifo<T: Send + 'static>(
    path: &Path,
    read: impl FnOnce() -> T + Send + 'static,
) -> T {
    make_fifo(path);
    run_without_waiting(path, read)
}

/// Runs `call` on another thread and returns what it returned.
///
/// For a test that plants something other than a FIFO at `path`, or plants it
/// only while `call` runs; [`read_planted_fifo`] serves the others.
///
/// # Panics
///
/// When `call` waits for a writer of a FIFO at `path`, or panics itself.
pub fn run_without_waiting<T: Send + 'static>(
    path: &Path,
    call: impl FnOnce() -> T + Send + 'static,
) -> T {
    run_within(READ_LIMIT, path, call)
}

/// Does the work of [`run_without_waiting`] with `limit` as the time for `call`.
fn run_within<T: Send + 'static>(
    limit: Duration,
    path: &Path,
    call: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (done, returned) = channel();
    let caller = std::thread::spawn(move || {
        let _ = done.send(call());
    });
    match returned.recv_timeout(limit) {
        Ok(result) => {
            caller.join().unwrap();
            result
        }
        // The thread dropped its sender without sending: it panicked.
        Err(RecvTimeoutError::Disconnected) => match caller.join() {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(()) => panic!("the call ended without reporting"),
        },
        Err(RecvTimeoutError::Timeout) => {
            let release_failure = try_release_fifo(path)
                .err()
                .map(|e| format!("; releasing it failed: {e}"))
                .unwrap_or_default();
            panic!(
                "the call waited on the FIFO at {}{release_failure}",
                path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::panic_message;

    /// The message of a call that is still running when its limit ends.
    fn time_limit_message(path: &Path) -> String {
        let (release, released) = channel::<()>();
        let message = panic_message(|| {
            run_within(Duration::ZERO, path, move || {
                let _ = released.recv();
            });
        });
        drop(release);
        message
    }

    #[test]
    fn a_failed_release_is_added_to_the_time_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        let waited = format!("the call waited on the FIFO at {}", path.display());

        make_fifo(&path);
        assert_eq!(time_limit_message(&path), waited);

        std::fs::remove_file(&path).unwrap();
        let cause = io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(
            time_limit_message(&path),
            format!("{waited}; releasing it failed: {cause}")
        );
    }
}
