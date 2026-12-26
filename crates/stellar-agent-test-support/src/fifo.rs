//! FIFO fixtures for the readers of files another process can plant.
//!
//! An open of a FIFO waits for a writer, so a FIFO at a path the wallet reads
//! must never stall the reader. Creating one runs `mkfifo`.

// A fixture that cannot be planted or released fails the test that uses it.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs::OpenOptions;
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
    match OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
    {
        Ok(writer) => drop(writer),
        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {}
        Err(e) => panic!("releasing the FIFO at {} failed: {e}", path.display()),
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
    let (done, returned) = channel();
    let caller = std::thread::spawn(move || {
        let _ = done.send(call());
    });
    match returned.recv_timeout(READ_LIMIT) {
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
            release_fifo(path);
            panic!("the call waited on the FIFO at {}", path.display());
        }
    }
}
