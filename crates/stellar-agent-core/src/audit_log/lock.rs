//! Sidecar advisory-lock substrate for the audit-log writer.
//!
//! Mirrors `stellar_agent_network::policy_state::lock::WindowStoreLock` and
//! `stellar_agent_network::counterparty::lock::CacheLock`: an exclusive
//! `File::try_lock` held on a small sidecar file next to the resource it
//! protects, rather than on the resource itself.
//!
//! # Why the log file itself is never locked
//!
//! `File::try_lock()` maps to `LockFileEx` on Windows, whose exclusivity is
//! enforced against ALL I/O issued through any OTHER handle to the SAME file,
//! including reads and a second handle opened by the SAME
//! process. POSIX advisory locks (OFD/flock) never restrict I/O through a
//! different descriptor, only other lock requests. Sidecar locking preserves
//! cross-process single-writer exclusivity without locking the data file
//! readers open.
//!
//! # Lifetime across rotation
//!
//! The sidecar lock's path is derived from the active log path's stem (see
//! `lock_sidecar_path`) and never changes when the
//! active file is renamed to a rotated archive. [`AuditWriterLock`] is
//! acquired once in `AuditWriter::open` and held for the writer's entire
//! lifetime, including across every rotation: rotation never releases or
//! re-acquires it. This is what guarantees the archive rename in
//! `AuditWriter::rotate` is safe against a concurrent second writer: no other
//! process can ever hold the writer role while the current one is rotating.
//!
//! # Carrier identity
//!
//! A keyed log has three carriers: the writer sidecar `<log>.lock`, the drain
//! lock `<log>.drain.lock` and the outbox lock `<log>.outbox.lock`. The
//! protected audit state records the file identity of each in a
//! [`CarrierRecord`]. [`AuditWriterLock::acquire_bound`] opens a carrier,
//! locks that handle, and only then reads the record and compares the
//! identity of the locked handle with it. The identity comes from the handle,
//! never from the path, so a lock file renamed or replaced after the record
//! was written refuses with `audit.carrier_replaced` instead of admitting a
//! second holder of the same role.

use sha2::{Digest as _, Sha256};
use std::path::Path;

use super::outbox::{OutboxLoss, OutboxState};
use super::tip_anchor::{CarrierRecord, TipAnchorStore, TipAnchorStoreError};
use super::verify::open_regular_file_io;
use super::writer::WriterError;
use crate::file_lock::{FileIdentity, HeldFileLock};
use crate::regular_file::FileAccess;

/// The protected coordination role of a lock file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    /// The writer role.
    Writer,
    /// The drain role.
    Drain,
    /// The outbox role.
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
/// Cooperating holders of the recorded carriers keep the record stable.
/// Carrier replacement requires generation rechecks before using the data.
/// Enrollment and binding store carrier identities while holding all three
/// carriers. Acknowledgement holds all three while updating only the retired
/// watch. The guard keeps the generation that record named, so the holder
/// reads and writes the outbox commitment of that generation only.
#[derive(Debug)]
pub(crate) struct BoundCarrierLock {
    lock: AuditWriterLock,
    generation: u64,
}

impl BoundCarrierLock {
    /// The outbox generation the record named when the lock was taken.
    #[must_use]
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    /// Checks that the record still names the generation of this guard.
    ///
    /// A binding can retire the generation between the acquisition and the
    /// open of the outbox data file. A holder calls this after it opens the
    /// data file: a matching generation then fixes which file the handle holds.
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

    /// Releases the identity check and keeps the held lock.
    pub(super) fn into_lock(self) -> AuditWriterLock {
        self.lock
    }

    /// A carrier whose identity the caller just recorded under the record of
    /// `generation` while holding `lock`.
    pub(super) fn enrolled(lock: AuditWriterLock, generation: u64) -> Self {
        Self { lock, generation }
    }
}

/// An exclusive advisory lock over an audit carrier's sidecar file:
/// writer, drain, or outbox.
///
/// Acquired via [`AuditWriterLock::acquire`]; explicitly unlocked when the guard drops.
#[derive(Debug)]
pub(super) struct AuditWriterLock {
    /// The locked handle. Its identity is read for the carrier record, and
    /// the guard releases the lock on drop.
    file: HeldFileLock,
}

impl AuditWriterLock {
    /// Acquires the exclusive advisory lock for the given lock-file path.
    ///
    /// Opens (or creates) the file at `path` with mode `0o600`, then calls
    /// `File::try_lock()`. If another holder already owns the lock,
    /// `try_lock` returns `WouldBlock`, mapped to [`WriterError::FileLocked`].
    /// The content of the file is irrelevant and stays as it is.
    ///
    /// A link at the path is never followed and a FIFO never waited for: a link
    /// would let two paths name one lock, or create a file elsewhere.
    ///
    /// The file opens for reading and writing on every platform: Windows reads
    /// the identity through `GetFileInformationByHandle`, which needs a handle
    /// with read access. On Windows a held carrier cannot be renamed or deleted
    /// (see [`FileAccess::Lock`]).
    ///
    /// # Errors
    ///
    /// - [`WriterError::FileLocked`]: another process or task holds the
    ///   exclusive lock.
    /// - [`WriterError::Io`]: the lock file could not be created, opened, or
    ///   locked for a reason other than contention. The kind is `InvalidInput`
    ///   when something other than a regular file stands at the path.
    pub(super) fn acquire(path: &Path) -> Result<Self, WriterError> {
        let file = open_regular_file_io(path, FileAccess::Lock)?;

        // acquire_bound checks the carrier-record identity after taking this lock.
        let file = HeldFileLock::try_lock(file).map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => WriterError::FileLocked,
            std::fs::TryLockError::Error(io_err) => WriterError::Io(io_err),
        })?;

        Ok(Self { file })
    }

    /// Identifies the locked handle.
    ///
    /// # Errors
    ///
    /// [`WriterError::CarrierIdentityUnavailable`] when the platform cannot
    /// identify the file. The underlying error is logged at `warn`.
    pub(super) fn identity(&self) -> Result<FileIdentity, WriterError> {
        self.file.identity().map_err(|error| {
            tracing::warn!(%error, "audit carrier identity unavailable");
            WriterError::CarrierIdentityUnavailable
        })
    }

    /// Syncs the lock file, so its creation is durable before its identity is
    /// recorded.
    ///
    /// # Errors
    ///
    /// [`WriterError::Io`] when the sync fails.
    pub(super) fn sync_all(&self) -> Result<(), WriterError> {
        Ok(self.file.sync_all()?)
    }

    /// Locks a carrier and checks its identity under that lock.
    ///
    /// Opens and try-locks the path first, then loads the record and compares
    /// the identity of the locked handle with the record's identity for
    /// `carrier`. An outbox acquisition also runs the retired watch.
    ///
    /// # Errors
    ///
    /// - [`WriterError::FileLocked`] and [`WriterError::Io`] as
    ///   [`AuditWriterLock::acquire`] returns them.
    /// - [`WriterError::CarriersUnbound`] when no record exists.
    /// - [`WriterError::CarrierReplaced`] when the locked file is not the
    ///   recorded one.
    /// - [`WriterError::CarrierIdentityUnavailable`] when the platform cannot
    ///   identify the locked file.
    /// - [`WriterError::RetiredOutboxChanged`] when an outbox acquisition finds
    ///   the retired generation's watched owner state or legacy commitment changed.
    /// - [`WriterError::TipAnchorStore`] when the record or its watched state cannot
    ///   be read.
    pub(super) fn acquire_bound(
        path: &Path,
        carrier: Carrier,
        store: &dyn TipAnchorStore,
    ) -> Result<BoundCarrierLock, WriterError> {
        Self::acquire_checked(path, carrier, store, carrier == Carrier::Outbox)
    }

    /// Locks the outbox carrier for a keyed queue append and checks its
    /// identity under that lock, without the retired watch.
    ///
    /// A keyed append reads and writes no commitment, so the retired watch
    /// belongs to the drain, which runs it on every acquisition.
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

/// A retired generation whose owner-state watch or legacy v1 commitment
/// differs from the value captured at retirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RetiredChange {
    /// The retired generation.
    generation: u64,
    /// The current v1 keyring commitment (empty when absent), or the
    /// owner-state watch `owner:sha256:<hex>:0`, including for absent owner state.
    pub(super) observed: String,
    /// Rows the watched value counted at retirement.
    recorded_rows: u64,
    /// Current v1 commitment count, or zero for an owner-state watch.
    observed_rows: u64,
}

impl RetiredChange {
    /// The change as a loss of queued rows: the rows counted at retirement
    /// against the rows counted now.
    pub(super) fn loss(&self) -> OutboxLoss {
        OutboxLoss {
            expected_rows: self.recorded_rows,
            found_rows: self.observed_rows,
        }
    }
}

/// Compares the retired generation's owner-state watch or legacy v1 commitment
/// with its value captured at retirement.
///
/// Detects changes to the watched store value. It does not read the retired
/// data file; unreserved keyed queue writes need not change the watched value.
///
/// # Errors
///
/// [`WriterError::TipAnchorStore`] when the watched value cannot be read or
/// its captured representation is invalid.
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

/// Captures the raw retired owner value and the selected row count.
pub(super) fn owner_watch(raw: &str, rows: u64) -> String {
    format_owner_watch(&crate::hex::encode(&Sha256::digest(raw.as_bytes())), rows)
}

fn format_owner_watch(hash: &str, rows: u64) -> String {
    format!("owner:sha256:{hash}:{rows}")
}

/// Refuses when the record's retired generation changed after the binding.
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
