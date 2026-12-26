//! The advisory locks of the audit log: the writer, drain and outbox carriers.
//!
//! # Why the log file itself is never locked
//!
//! On Windows, `File::try_lock` maps to `LockFileEx`. That lock blocks reads
//! and writes through every other handle to the file, even in the same process.
//! The lock therefore sits on a sidecar file, so readers can open the log while
//! a writer lives. POSIX advisory locks stop other lock requests only.
//!
//! # Lifetime across rotation
//!
//! The writer sidecar keeps its path when the log is renamed to an archive. A
//! writer takes it once at open and holds it until it drops, across every
//! rotation. No second writer that takes the same sidecar file can therefore
//! open the log while a rotation renames it.
//!
//! # Carrier identity
//!
//! A log opened with an anchor store has three carriers: `<log>.lock`,
//! `<log>.drain.lock` and `<log>.outbox.lock`. An enrollment or a binding stores
//! the file identity of each in the [`CarrierRecord`] of the protected audit
//! state.
//!
//! A lock on a path excludes nobody once that path names another file. A bound
//! acquisition therefore locks the file first, then reads the record and
//! compares the identity of the locked handle with it. Another file at the path
//! refuses instead of admitting a second holder of the role.
//!
//! A writer without an anchor store has no record to compare with. It takes the
//! file it finds at the sidecar path.

use sha2::{Digest as _, Sha256};
use std::path::Path;

use super::outbox::{OutboxLoss, OutboxState};
use super::tip_anchor::{CarrierRecord, TipAnchorStore, TipAnchorStoreError};
use super::verify::open_regular_file_io;
use super::writer::WriterError;
use crate::file_lock::{FileIdentity, HeldFileLock};
use crate::regular_file::FileAccess;

/// The coordination role of a carrier, as the refusals name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    /// The writer role: `<log>.lock`.
    Writer,
    /// The drain role: `<log>.drain.lock`.
    Drain,
    /// The outbox role: `<log>.outbox.lock`.
    Outbox,
}

impl std::fmt::Display for Carrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Writer => "writer",
            Self::Drain => "drain",
            Self::Outbox => "outbox",
        })
    }
}

/// A held carrier whose identity matched the protected record under the lock.
///
/// Every command that changes the [`CarrierRecord`] holds all three carriers.
/// The record is therefore stable while a recorded carrier is held. A carrier
/// file replaced on disk breaks that exclusion, so a holder calls
/// [`check_generation`](Self::check_generation) before it relies on outbox
/// data. The guard names one generation, and its holder uses the outbox state
/// of that generation only.
#[derive(Debug)]
pub(crate) struct BoundCarrierLock {
    lock: AuditWriterLock,
    generation: u64,
}

impl BoundCarrierLock {
    #[must_use]
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    /// Checks that the record still names the generation of this guard.
    ///
    /// A binding can retire the generation between the acquisition and the open
    /// of the outbox file. A holder calls this after it opens that file: a
    /// matching generation then fixes which file the handle holds.
    ///
    /// # Errors
    ///
    /// - [`WriterError::CarriersUnbound`] when the record is gone.
    /// - [`WriterError::CarrierGenerationChanged`] when the record names
    ///   another generation.
    /// - [`WriterError::TipAnchorStore`] when the record cannot be read.
    pub(super) fn check_generation(&self, store: &dyn TipAnchorStore) -> Result<(), WriterError> {
        let record = store
            .load_carrier_record()?
            .ok_or(WriterError::CarriersUnbound)?;
        if record.generation != self.generation {
            return Err(WriterError::CarrierGenerationChanged {
                held: self.generation,
                current: record.generation,
            });
        }
        Ok(())
    }

    pub(super) fn into_lock(self) -> AuditWriterLock {
        self.lock
    }

    /// Wraps `lock` without a check.
    ///
    /// The caller must have stored the identity of `lock` in the record of
    /// `generation` while it held `lock`.
    pub(super) fn enrolled(lock: AuditWriterLock, generation: u64) -> Self {
        Self { lock, generation }
    }
}

/// An exclusive advisory lock on a carrier file, released when the guard drops.
#[derive(Debug)]
pub(super) struct AuditWriterLock {
    file: HeldFileLock,
}

impl AuditWriterLock {
    /// Creates the lock file when it is missing and locks it without waiting. The
    /// file is not compared with the [`CarrierRecord`].
    ///
    /// The file stays when the lock is refused. A file created on Unix gets
    /// mode `0o600`. An existing file keeps its mode and its content.
    ///
    /// A link at the path is refused, and a FIFO never makes the call wait. A
    /// link would let two paths name one lock, or create a file elsewhere.
    ///
    /// On Windows a held carrier cannot be renamed or deleted (see
    /// [`FileAccess::Lock`]).
    ///
    /// # Errors
    ///
    /// - [`WriterError::FileLocked`] when another handle holds the lock, in
    ///   this process or another.
    /// - [`WriterError::Io`] when the file cannot be opened or locked for
    ///   another reason. The kind is `InvalidInput` when the path names
    ///   something other than a regular file.
    pub(super) fn acquire(path: &Path) -> Result<Self, WriterError> {
        let file = open_regular_file_io(path, FileAccess::Lock)?;

        let file = HeldFileLock::try_lock(file).map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => WriterError::FileLocked,
            std::fs::TryLockError::Error(io_err) => WriterError::Io(io_err),
        })?;

        Ok(Self { file })
    }

    /// Reads the file identity from the locked handle, never from the path.
    ///
    /// # Errors
    ///
    /// [`WriterError::CarrierIdentityUnavailable`] when the platform cannot
    /// identify the file. The cause goes to the log at `warn`.
    pub(super) fn identity(&self) -> Result<FileIdentity, WriterError> {
        self.file.identity().map_err(|error| {
            tracing::warn!(%error, "audit carrier identity unavailable");
            WriterError::CarrierIdentityUnavailable
        })
    }

    /// Makes the lock file durable.
    ///
    /// An enrollment and a binding run this before they record the identity, and
    /// then sync the directory. On Unix the record then names no file that a crash
    /// can lose.
    ///
    /// # Errors
    ///
    /// [`WriterError::Io`] when the sync fails.
    pub(super) fn sync_all(&self) -> Result<(), WriterError> {
        Ok(self.file.sync_all()?)
    }

    /// Locks a carrier, then checks its identity under that lock.
    ///
    /// The lock comes before the record is read. While the recorded files stay at
    /// their paths, no binding can then change the record between the check and
    /// the use. An outbox acquisition also runs [`check_retired`].
    ///
    /// # Errors
    ///
    /// - The errors of [`acquire`](Self::acquire) and
    ///   [`check_identity`](Self::check_identity).
    /// - [`WriterError::CarriersUnbound`] when no record exists.
    /// - [`WriterError::RetiredOutboxChanged`] from an outbox acquisition.
    /// - [`WriterError::TipAnchorStore`] when the record or the watched state
    ///   cannot be read.
    pub(super) fn acquire_bound(
        path: &Path,
        carrier: Carrier,
        store: &dyn TipAnchorStore,
    ) -> Result<BoundCarrierLock, WriterError> {
        Self::acquire_checked(path, carrier, store, carrier == Carrier::Outbox)
    }

    /// Locks the outbox carrier for a keyed queue append, without the retired
    /// watch.
    ///
    /// A keyed append stores no commitment of the queue and reads only the state
    /// of its own generation, so it cannot act on a changed retired one. The
    /// drain runs the watch.
    ///
    /// # Errors
    ///
    /// The errors of [`AuditWriterLock::acquire_bound`] except
    /// [`WriterError::RetiredOutboxChanged`].
    pub(super) fn acquire_queue_bound(
        path: &Path,
        store: &dyn TipAnchorStore,
    ) -> Result<BoundCarrierLock, WriterError> {
        Self::acquire_checked(path, Carrier::Outbox, store, false)
    }

    fn acquire_checked(
        path: &Path,
        carrier: Carrier,
        store: &dyn TipAnchorStore,
        watch_retired: bool,
    ) -> Result<BoundCarrierLock, WriterError> {
        let lock = Self::acquire(path)?;
        let record = store
            .load_carrier_record()?
            .ok_or(WriterError::CarriersUnbound)?;
        lock.check_identity(carrier, &record)?;
        if watch_retired {
            check_retired(store, &record)?;
        }
        Ok(BoundCarrierLock {
            lock,
            generation: record.generation,
        })
    }

    /// Compares the identity of the locked handle with the record's identity
    /// for `carrier`.
    ///
    /// # Errors
    ///
    /// [`WriterError::CarrierReplaced`] on a mismatch, and
    /// [`WriterError::CarrierIdentityUnavailable`] when the platform cannot
    /// identify the locked file.
    pub(super) fn check_identity(
        &self,
        carrier: Carrier,
        record: &CarrierRecord,
    ) -> Result<(), WriterError> {
        let expected = match carrier {
            Carrier::Writer => &record.writer,
            Carrier::Drain => &record.drain,
            Carrier::Outbox => &record.outbox_lock,
        };
        if &self.identity()? != expected {
            return Err(WriterError::CarrierReplaced { carrier });
        }
        Ok(())
    }
}

/// A change to the store value of a retired generation since its retirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RetiredChange {
    generation: u64,
    /// The current value in the form the record stores: the v1 commitment,
    /// empty when absent, or the owner-state watch with a row count of zero.
    pub(super) observed: String,
    /// Rows the watched value counted at retirement.
    recorded_rows: u64,
    /// Rows the current v1 commitment counts. Zero for an owner-state watch.
    observed_rows: u64,
}

impl RetiredChange {
    /// The change as a loss of queued rows, for the acknowledgement row.
    pub(super) fn loss(&self) -> OutboxLoss {
        OutboxLoss {
            expected_rows: self.recorded_rows,
            found_rows: self.observed_rows,
        }
    }
}

/// Compares the store value of the retired generation with the value captured
/// at retirement.
///
/// A holder of the old carriers can still commit to the retired generation, and
/// no writer drains those rows. Such a commit changes the value. A deleted or
/// restored value looks the same. An unreserved keyed append changes no store
/// value, so this check does not see it.
///
/// # Errors
///
/// [`WriterError::TipAnchorStore`] when a value cannot be read, or the captured
/// value is malformed.
pub(super) fn retired_changed(
    store: &dyn TipAnchorStore,
    record: &CarrierRecord,
) -> Result<Option<RetiredChange>, WriterError> {
    let Some(retired) = &record.retired else {
        return Ok(None);
    };
    let unusable = || {
        WriterError::TipAnchorStore(TipAnchorStoreError::new("retired outbox state is unusable"))
    };
    if let Some(watch) = retired.state.strip_prefix("owner:") {
        let (hash, count) = watch
            .strip_prefix("sha256:")
            .and_then(|value| value.split_once(':'))
            .ok_or_else(unusable)?;
        let count: u64 = count.parse().map_err(|_| unusable())?;
        if crate::hex::decode_lower_hex32(hash).is_err()
            || retired.state != format_owner_watch(hash, count)
        {
            return Err(unusable());
        }
        let observed = store
            .load_outbox_owner_state(retired.generation)?
            .unwrap_or_default();
        if owner_watch(&observed, count) == retired.state {
            return Ok(None);
        }
        return Ok(Some(RetiredChange {
            generation: retired.generation,
            observed: owner_watch(&observed, 0),
            recorded_rows: count,
            observed_rows: 0,
        }));
    }
    let observed = store.load_outbox_state(retired.generation)?;
    let observed_value = observed
        .as_ref()
        .map(OutboxState::to_keyring_value)
        .unwrap_or_default();
    if observed_value == retired.state {
        return Ok(None);
    }
    let recorded_rows = if retired.state.is_empty() {
        0
    } else {
        OutboxState::parse(&retired.state)
            .map_err(|_| unusable())?
            .pending
    };
    Ok(Some(RetiredChange {
        generation: retired.generation,
        observed: observed_value,
        recorded_rows,
        observed_rows: observed.map_or(0, |state| state.pending),
    }))
}

/// Builds the retirement watch of an owner state: the hash of its raw store
/// value and the rows the binding selected.
pub(super) fn owner_watch(raw: &str, rows: u64) -> String {
    format_owner_watch(&crate::hex::encode(&Sha256::digest(raw.as_bytes())), rows)
}

fn format_owner_watch(hash: &str, rows: u64) -> String {
    format!("owner:sha256:{hash}:{rows}")
}

/// Refuses when the retired generation changed after its retirement.
///
/// # Errors
///
/// [`WriterError::RetiredOutboxChanged`] on a change, and the errors of
/// [`retired_changed`].
pub(super) fn check_retired(
    store: &dyn TipAnchorStore,
    record: &CarrierRecord,
) -> Result<(), WriterError> {
    match retired_changed(store, record)? {
        Some(change) => Err(WriterError::RetiredOutboxChanged {
            generation: change.generation,
        }),
        None => Ok(()),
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

    #[cfg(unix)]
    #[test]
    fn dropping_audit_writer_unlocks_with_a_duplicate_descriptor_alive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.lock");
        let guard = AuditWriterLock::acquire(&path).unwrap();
        let duplicate = guard.file.try_clone_file().unwrap();
        assert!(matches!(
            AuditWriterLock::acquire(&path),
            Err(WriterError::FileLocked)
        ));
        drop(guard);
        let _next = AuditWriterLock::acquire(&path).unwrap();
        drop(duplicate);
        assert!(matches!(
            AuditWriterLock::acquire(&path),
            Err(WriterError::FileLocked)
        ));
    }

    /// A link at a lock file's path is refused, whether its target exists or not:
    /// nothing is created or locked at the target. A FIFO there never waits. A
    /// directory and a socket, whose open fails, are named as the others are. A
    /// regular file keeps the error of its open.
    #[cfg(unix)]
    #[test]
    fn a_lock_file_that_is_not_a_regular_file_refuses() {
        use crate::audit_log::writer::audit_log_unusable_detail;
        use std::os::unix::fs::PermissionsExt as _;
        let refuses = |result: Result<AuditWriterLock, WriterError>| {
            let detail = audit_log_unusable_detail(&result.unwrap_err()).unwrap();
            assert!(
                detail.ends_with(
                    ".lock' is not a regular file; move it away and run the command again"
                ),
                "{detail}"
            );
        };
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("other.lock");
        let link = dir.path().join("audit.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        refuses(AuditWriterLock::acquire(&link));
        assert!(!target.exists());
        let _held = AuditWriterLock::acquire(&target).unwrap();
        refuses(AuditWriterLock::acquire(&link));

        let fifo = dir.path().join("fifo.lock");
        let path = fifo.clone();
        refuses(stellar_agent_test_support::fifo::read_planted_fifo(
            &fifo,
            move || AuditWriterLock::acquire(&path),
        ));

        let folder = dir.path().join("folder.lock");
        std::fs::create_dir(&folder).unwrap();
        refuses(AuditWriterLock::acquire(&folder));
        let socket = dir.path().join("socket.lock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        refuses(AuditWriterLock::acquire(&socket));

        let read_only = dir.path().join("read_only.lock");
        std::fs::write(&read_only, b"").unwrap();
        std::fs::set_permissions(&read_only, std::fs::Permissions::from_mode(0o400)).unwrap();
        // A process with CAP_DAC_OVERRIDE opens the file despite its mode.
        let opens_anyway = std::fs::File::options()
            .write(true)
            .open(&read_only)
            .is_ok();
        let acquired = AuditWriterLock::acquire(&read_only);
        if opens_anyway {
            acquired.unwrap();
        } else {
            assert!(
                matches!(&acquired, Err(WriterError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied),
                "{acquired:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_held_carrier_cannot_be_renamed() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("audit.lock");
        let _held = AuditWriterLock::acquire(&path).unwrap();
        assert!(std::fs::rename(&path, dir.path().join("moved.lock")).is_err());
    }
}
