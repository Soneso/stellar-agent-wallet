//! FIFOs at paths that the wallet reads, for tests that a reader never waits.
//!
//! Opening a FIFO to read waits for a writer. A process that can plant one there
//! could therefore stall the wallet.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

/// The time limit of [`run_without_waiting`]. A call that does not wait needs
/// milliseconds; the rest is for a loaded host.
const READ_LIMIT: Duration = Duration::from_secs(5);

/// Creates a FIFO at `path` with the program `mkfifo`.
///
/// # Panics
///
/// Panics when `mkfifo` cannot run or fails.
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

/// Releases a reader that waits at the FIFO at `path`. Without a reader, it does
/// nothing. It never waits.
///
/// # Panics
///
/// Panics when the FIFO cannot be opened for another reason, such as a missing
/// file.
pub fn release_fifo(path: &Path) {
    if let Err(e) = try_release_fifo(path) {
        panic!("releasing the FIFO at {} failed: {e}", path.display());
    }
}

/// [`release_fifo`] for a caller that has a failure of its own to report.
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

/// Creates a FIFO at `path` and returns the result of `read`, as
/// [`run_without_waiting`] does.
///
/// # Panics
///
/// Panics as [`make_fifo`] and [`run_without_waiting`] do.
pub fn read_planted_fifo<T: Send + 'static>(
    path: &Path,
    read: impl FnOnce() -> T + Send + 'static,
) -> T {
    make_fifo(path);
    run_without_waiting(path, read)
}

/// Runs `call` on another thread, returns its result, and fails if it takes
/// longer than five seconds.
///
/// Use it when the test plants the FIFO at `path` itself, for example while
/// `call` runs. [`read_planted_fifo`] serves the other cases.
///
/// # Panics
///
/// Panics when `call` panics, and after five seconds. The message then blames the
/// FIFO, whatever `call` was doing, and adds the error when the FIFO cannot be
/// released. The thread of `call` is not joined in that case.
pub fn run_without_waiting<T: Send + 'static>(
    path: &Path,
    call: impl FnOnce() -> T + Send + 'static,
) -> T {
    run_within(READ_LIMIT, path, call)
}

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
        // The sender dropped without a result, so `call` panicked.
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
