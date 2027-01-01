//! The append side of the hash-chained audit log.
//!
//! [`AuditWriter`] appends rows to one log file, and [`AuditWriterRegistry`]
//! shares one writer per profile within a process.
//!
//! # Order of an append
//!
//! 1. The writer hashes the row onto the last one and, with the audit key, tags
//!    the hash.
//! 2. Before the first row of a file, it syncs the directory on Unix, so that
//!    the name of the file is durable.
//! 3. It appends the whole line and syncs the file data. A crash before the
//!    sync can lose or tear this row only.
//! 4. For the first row of a file, a keyed writer then writes the root sidecar.
//! 5. A writer with an anchor store then moves the tip anchor onto the row.
//!
//! The root tag and the anchor of an appended row therefore follow its sync. The
//! anchor of a refused append is different: it names a row that no file holds,
//! so that the refusal outlives the process.
//!
//! # Single writer
//!
//! A writer holds an exclusive lock on the sidecar `<log>.lock` from its open
//! until it drops, across every rotation. The log file itself is never locked,
//! so readers can open it on every platform while a writer lives. Within a
//! process, callers share one writer through the registry.
//!
//! # One handle on the active file
//!
//! The writer replays and appends through one handle. Its counters and last
//! hash therefore describe the file it appends to, even when the path names
//! another file by then. The path is read separately: the identity check
//! compares it with the handle, and the history check opens every file by path.
//!
//! # Root sidecar
//!
//! A keyed writer writes `<file>.root_hmac` for the first row of each file. The
//! tag covers a row that was synced before, and the sidecar is replaced
//! atomically. On Unix, a crash can therefore leave the sidecar absent, but not
//! torn or ahead of the log.
//!
//! A missing sidecar is written later only for a file that the anchor check
//! proved from byte 0, for an adopted file, and by `audit reanchor`. The first
//! row must start at byte 0 in each case. Any other file keeps no tag, because
//! a tag would vouch for a first row that nothing proved.
//! `profile rotate-audit-key` signs every file again.
//!
//! # Rotation
//!
//! A file at or above [`ROTATION_THRESHOLD_BYTES`] becomes an archive before
//! the next ordinary row. Its last row is a handoff that names the archive, and
//! the first row of the new file chains from that handoff. A handoff whose
//! renames failed stays pending. The next append tries them again under the
//! same name and writes no second handoff. Archive names sort in creation order
//! even when the clock is set back. A completed prune leaves at most
//! [`MAX_ROTATED_FILES`] archives up to the new one.
//!
//! # After a failed write
//!
//! The write of a row or a handoff can fail after bytes reached the file. A
//! writer without an anchor store then replays the file before its next append.
//! A writer with one replays it at its next acquisition, and refuses an append
//! before that when the file grew.
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    AUDIT_RECOVERY_GUIDE,
    binding::BindingHistory,
    carriers,
    chain::{
        EntryTagCheck, EntryTagKey, ZERO_BLOCK_HASH, check_entry_tag, compute_entry_tag,
        decode_hash, derive_entry_tag_key, encode_hash, sign_chain_root,
    },
    entry::AuditEntry,
    lock::{AuditWriterLock, BoundCarrierLock, Carrier, running_boot},
    reader::{IndexedTip, RowSettlement, SettlementIndex},
    rotation::{
        MarkerNamesNoBoundary, PruneMarker, PruneMarkerData, PruneSeed, oldest_retained_seed,
        read_prune_marker,
    },
    schema::{EntryTagsRekeyCause, EventKind, TipAnchorReason},
    tip_anchor::{
        CarrierRecord, KeyedAuditAccess, PriorAnchoring, RetiredOutbox, TipAnchor, TipAnchorStore,
        TipAnchorStoreError,
    },
    verify::{EntryTagWalk, TagRowClass, shows_anchoring},
};
use crate::approval::ApprovalError;
use crate::file_lock::FileIdentity;
use crate::regular_file::FileAccess;
use crate::timefmt::current_iso8601_utc;

pub use super::rotation::{MAX_ROTATED_FILES, ROTATION_THRESHOLD_BYTES};

/// Each parallel test can fail the next creation of its own log after rotation.
#[cfg(test)]
static ROTATION_CREATE_FAILURE_PATHS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Test-only fault seam of the appends: the next `allowed` appends succeed, the
/// `refused` appends after them fail, and every later append succeeds.
#[cfg(any(test, feature = "test-helpers"))]
#[derive(Clone, Copy, Debug, Default)]
struct AppendFault {
    allowed: usize,
    refused: usize,
}

#[cfg(any(test, feature = "test-helpers"))]
impl AppendFault {
    /// Counts one append and returns whether it is refused.
    fn refuses_next(&mut self) -> bool {
        if self.allowed > 0 {
            self.allowed -= 1;
            return false;
        }
        let refuses = self.refused > 0;
        self.refused = self.refused.saturating_sub(1);
        refuses
    }
}

/// Test-only seam: the number of appends the next open of a path allows
/// before every later one fails, so a fault can reach the rows an open appends
/// itself. One entry per path, so tests running in parallel on their own paths
/// never take each other's value.
#[cfg(test)]
static APPENDS_BEFORE_FAULT_AT_OPEN: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(Vec::new());

/// Arms [`APPENDS_BEFORE_FAULT_AT_OPEN`] for the next open of `path`.
#[cfg(test)]
pub(crate) fn arm_appends_before_fault_at_open(path: &Path, allowed: usize) {
    if let Ok(mut armed) = APPENDS_BEFORE_FAULT_AT_OPEN.lock() {
        armed.retain(|(armed_path, _)| armed_path != path);
        armed.push((path.to_path_buf(), allowed));
    }
}

/// Takes the armed [`APPENDS_BEFORE_FAULT_AT_OPEN`] value for `path`.
#[cfg(test)]
fn take_appends_before_fault_at_open(path: &Path) -> Option<usize> {
    let mut armed = APPENDS_BEFORE_FAULT_AT_OPEN.lock().ok()?;
    let index = armed
        .iter()
        .position(|(armed_path, _)| armed_path == path)?;
    Some(armed.swap_remove(index).1)
}

/// Paths whose next open fails its chain-root sidecar repair before writing.
#[cfg(test)]
static ROOT_SIDECAR_FAULT_AT_OPEN: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Removes the fault armed for `path` and returns whether there was one. Other paths stay armed.
#[cfg(test)]
pub(super) fn take_path_fault(faults: &Mutex<Vec<PathBuf>>, path: &Path) -> bool {
    let Ok(mut armed) = faults.lock() else {
        return false;
    };
    let Some(index) = armed.iter().position(|armed_path| armed_path == path) else {
        return false;
    };
    armed.swap_remove(index);
    true
}

/// The path names another file than the one the writer holds.
///
/// The registry compares with this value to evict the cached writer. Checking
/// such a writer again cannot help, because its handle stays on the old file.
/// Any other mismatch leaves the writer cached with its lock. Restored agreement
/// permits the next acquisition unless [`AuditWriter::log_diverged`] is set.
/// `audit reanchor` can open the log only after the process ends.
const LOG_REPLACED_REASON: &str = "the log at the path was replaced underneath the writer";

/// The file is shorter than the writer left it.
///
/// A truncation in place keeps the file identity, so only the length shows it.
/// An append would chain from a row the file no longer holds.
const LOG_TRUNCATED_REASON: &str = "the log is shorter than the writer's last append";

/// The file is longer than the writer left it.
///
/// The writer cannot chain from bytes it did not read. An append could also
/// join its row onto a torn line.
const LOG_GREW_REASON: &str = "the log is longer than the writer's last append";

/// The file ends before the anchored offset, after a rollback or a truncation.
pub(super) const LOG_SHORTER_REASON: &str = "file is shorter than the anchor";

/// The last entry before the anchored offset does not hash to the anchored tip.
pub(super) const LOG_ENTRY_CHANGED_REASON: &str =
    "the entry at the anchored offset is not the anchored entry";

/// A test hook run with the archive's path at a point of a rotation's renames.
#[cfg(test)]
type RotationRenameHook = Box<dyn FnOnce(&Path) + Send + Sync>;

/// The longest row the writer appends, in bytes with the newline: 1 MiB.
///
/// A longer row is refused with [`WriterError::RowTooLarge`] and never cut. The
/// prune reads archives with the same limit, so it can read every row that the
/// writer appends.
pub const MAX_ROW_BYTES: u64 = 1024 * 1024;

/// The replay reaches the anchored tip at the anchored offset with another
/// number of entries.
///
/// The tip and the offset fix only the end of the anchored prefix. Blank lines
/// in place of a removed prefix keep both and change only the count.
pub(super) const LOG_COUNT_REASON: &str =
    "the entries up to the anchored offset are not the anchored count";

/// The anchored entry does not end exactly at the anchored offset.
///
/// The writer puts one newline right after the JSON of a row. The search for the
/// last entry before an offset skips whitespace, so it still finds the entry
/// when bytes around it changed. Such a file does not prove where the anchored
/// prefix ends.
pub(super) const LOG_ENTRY_END_REASON: &str =
    "the anchored entry does not end at the anchored offset";

/// The last row is not the one the writer wrote.
///
/// An overwrite in place that keeps the length passes the identity and the
/// length check. Only the row at the writer's end offset shows it.
const LOG_TIP_REWRITTEN_REASON: &str =
    "the entry at the writer's last append is not the one it wrote";

/// A row past the anchor has no valid entry tag while tags are in force.
///
/// Whoever can write the file can append a row that chains from the tip. Only
/// the audit key makes the tag, so the tag separates such a row from a genuine
/// one. `audit reanchor --acknowledge-unauthenticated-tail` is the recovery.
const LOG_UNAUTHENTICATED_TAIL_REASON: &str =
    "unauthenticated_tail: an entry past the anchored tip carries no valid entry tag";

/// The single writer of one audit log: it appends rows that chain by hash.
///
/// A profile's log is normally opened through [`AuditWriterRegistry`], because a
/// second open in the same process is refused.
///
/// # Examples
///
/// ```no_run
/// use std::path::PathBuf;
/// use stellar_agent_core::audit_log::entry::{AuditEntry, NewToolInvocation};
/// use stellar_agent_core::audit_log::schema::PolicyDecision;
/// use stellar_agent_core::audit_log::writer::AuditWriter;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let mut writer = AuditWriter::open(PathBuf::from("/tmp/audit/test.jsonl"), None)?;
/// let entry = AuditEntry::new_tool_invocation(NewToolInvocation::new(
///     "stellar_pay_commit",
///     "stellar:testnet",
///     vec!["destination".to_owned()],
///     PolicyDecision::Allow,
///     uuid::Uuid::new_v4().to_string(),
/// ));
/// writer.write_entry(entry)?;
/// # Ok(())
/// # }
/// ```
pub struct AuditWriter {
    path: PathBuf,
    carriers: HeldCarriers,
    /// Whether an append drains the outbox first, so that queued rows precede
    /// the writer's own row.
    drains: bool,
    /// Set by an acknowledgement open until
    /// [`AuditWriter::acknowledge_outbox_loss`] succeeds. While it is set, the
    /// open and [`AuditWriter::verify_tip_anchor`] do not drain.
    acknowledge_outbox: bool,
    /// Set by a carrier-binding open. Only such a writer binds carriers. The
    /// open and [`AuditWriter::verify_tip_anchor`] do not drain, because the
    /// binding moves the queue itself.
    carrier_binding: bool,
    /// The one handle on the active file. A rotation replaces it with the
    /// handle on the new file.
    file: File,
    /// The chain hash of the last row, or the hash that the first row of an
    /// empty file must chain from. `Debug` shortens it.
    last_hash: String,
    /// The hash that the first row of the active file chains from.
    segment_start_hash: [u8; 32],
    /// Whether the active file holds no entry. The next append then syncs the
    /// directory before the row, and a keyed writer signs the root after it.
    is_new_file: bool,
    /// The audit key, zeroed on drop. A writer without it writes no tags.
    hmac_key: Option<Zeroizing<[u8; 32]>>,
    /// Derived from `hmac_key`, and present exactly when that key is.
    entry_tag_key: Option<EntryTagKey>,
    /// Whether the log showed that entry tags are in force.
    ///
    /// The evidence is a boundary row in the active file or the `entry_tags`
    /// flag on a handoff. While it is set, a keyed writer refuses a row past
    /// the anchor without a valid tag and sets the flag on its own handoffs. A
    /// boundary row that a replay meets in the tail has the same effect from
    /// that row on.
    entry_tags_in_force: bool,
    /// Entries in the active file. The value is kept without an anchor store
    /// too.
    entry_count: u64,
    /// The byte offset after the newline of the last row.
    end_offset: u64,
    /// The file length at the last replay or append. After a replay it can
    /// exceed `end_offset` by trailing blank lines.
    checked_len: u64,
    /// An anchor value whose write failed.
    ///
    /// It names a durable row, the handoff of the previous file, or a row that
    /// a refused append owed. A failed anchor write does not fail the append of
    /// a durable row. The next append tries to write the value before its own
    /// row, and a later value replaces it. A handoff must be kept here, because
    /// the empty file after a rotation has no row to rebuild the anchor from.
    ///
    /// [`AuditWriter::require_anchor_current`] refuses while the value cannot
    /// be written.
    pending_tip_anchor: Option<TipAnchor>,
    /// Whether the open mode checks the retained history. Repair, key rotation
    /// and an open without a store do not. A carrier binding and an unfinished
    /// acknowledgement check only the chain and the entry tags.
    checked_open: bool,
    /// The store of the tip anchor.
    ///
    /// Without it the writer checks and advances no anchor and does not compare
    /// the path with its handle. Its rows lie past a stored anchor, and the next
    /// acquisition with the store judges them as any other tail.
    tip_anchor: Option<Arc<dyn TipAnchorStore>>,
    /// Whether an earlier keyed use recorded an audit binding. Such a log must
    /// have an anchor once it holds entries. See [`PriorAnchoring::find`].
    binding: BindingHistory,
    /// Test-only fault seam for the write-entry durability invariant.
    #[cfg(test)]
    fail_after_entry_before_sidecar: bool,
    /// Test-only fault seam that skips the anchor write while still appending
    /// and fsyncing the entry, modeling the crash window between the entry's
    /// `sync_data` and the anchor write.
    #[cfg(test)]
    skip_tip_anchor_write: bool,
    /// Test-only fault seam: which further appends are refused.
    #[cfg(any(test, feature = "test-helpers"))]
    append_fault: AppendFault,
    /// Test-only fault seam: fails the path-identity `stat` in
    /// [`Self::refuse_if_replaced`] with this I/O error kind.
    #[cfg(any(test, feature = "test-helpers"))]
    fail_path_identity_check: Option<io::ErrorKind>,
    /// Test-only fault seam for a crash between a drain's appends and the
    /// outbox truncation: the drain appends and returns without truncating.
    #[cfg(test)]
    skip_outbox_truncate: bool,
    /// Test-only seam run by a drain after it reads the outbox and before it
    /// appends, modelling a holder that acts while the drain is stopped.
    #[cfg(test)]
    drain_after_snapshot: Option<Box<dyn FnOnce() + Send>>,
    /// Test-only seam run by a key switch under its outbox batch, before it
    /// re-signs the generation line. A `true` result stops the switch there,
    /// as a crash after the key write would.
    #[cfg(test)]
    before_generation_resign: Option<Box<dyn FnOnce() -> bool + Send>>,
    /// Test-only seam run by a binding after it reads the outbox and before it
    /// stages the next generation.
    #[cfg(test)]
    binding_after_snapshot: Option<Box<dyn FnOnce() + Send>>,
    /// Test-only seam run by a binding once, after it records a retired name
    /// and before it moves the outbox there.
    #[cfg(test)]
    binding_before_retire: Option<Box<dyn FnOnce() + Send>>,
    /// Test-only fault seam: a binding stops with an error right after it
    /// moves the outbox to a retired name.
    #[cfg(test)]
    binding_fail_after_retire: bool,
    /// Test-only fault seam that stops a prune after its durable marker write,
    /// modelling a crash or a failed removal before the archive's deletion.
    #[cfg(any(test, feature = "test-helpers"))]
    skip_prune_removal: bool,
    /// Test-only fault seam: a chain-root sidecar repair fails before it
    /// writes the sidecar.
    #[cfg(test)]
    fail_root_sidecar_repair: bool,
    /// Test-only fault seam: the sync of replayed bytes before their anchor
    /// is stored fails.
    #[cfg(test)]
    fail_replay_sync: bool,
    /// Test-only fault seam: the append's `write_all` completes and its
    /// `sync_data` reports failure, leaving a full line the writer's state does
    /// not account for.
    #[cfg(any(test, feature = "test-helpers"))]
    fail_sync_after_entry_write: bool,
    /// Test-only fault seam: the rotation handoff's `write_all` completes and
    /// its `sync_data` reports failure, leaving the handoff in the file and
    /// unaccounted for in the writer's state.
    #[cfg(test)]
    fail_sync_after_handoff_write: bool,
    /// Test-only fault seam run on the archive path right after a rotation's
    /// rename and before the new active file exists, modelling a file swapped
    /// in under the just-rotated archive's name.
    #[cfg(test)]
    after_rotation_rename: Option<RotationRenameHook>,
    /// Test-only seam run between the rename of the chain-root sidecar and the
    /// rename of the log, so a test can make the second rename fail.
    #[cfg(test)]
    between_rotation_renames: Option<RotationRenameHook>,
    /// Test-only fault seam: the next read of the end offset after a synced
    /// write fails.
    #[cfg(test)]
    fail_end_offset_read: bool,
    /// Test-only fault seam: the number of further rotation attempts whose
    /// renames fail after the handoff is in place.
    #[cfg(test)]
    rotation_renames_to_fail: u32,
    /// Test-only seam: the current time, in archive-name form, that every
    /// later rotation names its archive from.
    #[cfg(test)]
    archive_clock: Option<String>,
    /// The handoff at the end of the active file while its renames are open.
    ///
    /// The next append renames under this name and writes no second handoff, so
    /// no row follows a handoff in its file.
    pending_handoff: Option<PendingHandoff>,
    /// The archive of a rotation that could not create the new active file.
    ///
    /// The writer refuses every later write and keyed acquisition. Only a new
    /// open recovers. The registry keeps a cached writer until the process ends.
    partial_rotation_archive: Option<PartialRotationArchive>,
    /// The reason the file stopped matching what this writer wrote.
    ///
    /// Once set, every acquisition and append of this writer refuses, even when
    /// the file looks right again. The caller was already told that a row
    /// failed, and a later append could chain over a splice. `audit reanchor`
    /// is the recovery.
    log_diverged: Option<&'static str>,
    /// The I/O error of a write or a replay sync that left bytes unproved.
    ///
    /// The file can then be longer than the counters say although nobody else
    /// wrote to it. [`AuditWriter::require_anchor_current`] reports this error
    /// instead of a foreign append. A reconciliation with the anchor store
    /// clears it after a sync and [`AuditWriter::settle_root_sidecar`]. An
    /// append clears it in [`AuditWriter::settle_unsettled_write`],
    /// which a writer with an anchor store reaches only when the file did not
    /// grow.
    unsettled_write: Option<io::ErrorKind>,
    /// Whether the anchor already names a row that a refused append owed.
    ///
    /// One such anchor refuses every file at the path. A second would
    /// describe a chain of rows that never existed. A failed keyring write
    /// leaves the flag unset, so the next refused append tries again.
    owed_row_anchored: bool,
    /// The latest settlement row of each envelope hash that this writer read or
    /// wrote. See [`super::reader::try_value_action_settlement`].
    settlement_index: SettlementIndex,
}

/// The archive of a rotation whose new active file could not be created.
struct PartialRotationArchive {
    archive_name: PathBuf,
    create_error: io::ErrorKind,
}

impl PartialRotationArchive {
    fn refusal(&self) -> WriterError {
        WriterError::PartialRotation {
            archive_name: self.archive_name.clone(),
            create_error: self.create_error,
        }
    }
}

/// Permissions that an outbox-loss acknowledgement removes, counted before its
/// row is written.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokedCounts {
    /// Unexpired approval inbox entries that hold an attestation or a recorded
    /// passkey assertion and are neither consumed nor rejected. Durable approval
    /// records do not change.
    pub approvals: usize,
    /// Toolset grants in the grant store.
    pub grants: usize,
}

/// The result of [`AuditWriter::acknowledge_outbox_loss`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct OutboxLossReport {
    /// Rows the commitment counted, or the queue rows counted under owner
    /// state.
    pub expected_rows: u64,
    /// Complete rows found in the outbox. Under owner state only the rows that
    /// authenticate count.
    pub found_rows: u64,
    /// Rows appended after the acknowledgement: the committed prefix when it is
    /// intact, otherwise none. Under owner state, the authenticated rows that
    /// were not yet delivered.
    pub drained: usize,
    /// Complete lines discarded without an append.
    pub discarded: usize,
    /// The caller's [`RevokedCounts::approvals`].
    pub revoked_approvals: usize,
    /// The caller's [`RevokedCounts::grants`].
    pub revoked_grants: usize,
}

/// The carriers an [`AuditWriter`] holds.
///
/// The fields drop in order: outbox, drain, writer. Another process reads a
/// held drain lock as proof that the holder of the sidecar drains, so the drain
/// lock must not outlive the sidecar.
enum HeldCarriers {
    /// A writer without an anchor store. It takes the sidecar file at the path
    /// and compares it with no record.
    Writer {
        /// The sidecar `<path>.lock`, held only for its lock.
        _writer: AuditWriterLock,
    },
    /// An ordinary writer with an anchor store. Its sidecar and drain lock are
    /// the recorded files.
    ///
    /// The drain lock is taken after the sidecar, so an open that loses the
    /// sidecar never holds it.
    Anchored {
        /// Held only by a key-rotation writer, so no row is queued while the
        /// key changes. An ordinary writer takes the outbox lock per batch.
        outbox: Option<Arc<BoundCarrierLock>>,
        drain: AuditWriterLock,
        writer: AuditWriterLock,
    },
    /// A binding, re-anchor or acknowledgement writer. It takes all three files
    /// at their paths without the record, so it can repair a replaced carrier.
    Recovery {
        /// Shared with every batch the writer reads.
        outbox: Arc<AuditWriterLock>,
        drain: AuditWriterLock,
        writer: AuditWriterLock,
        /// The refusal for a held file that is not the recorded one, or `None`.
        /// A re-anchor reports it instead of draining, because a queue behind a
        /// foreign carrier can have a second holder.
        refusal: Option<String>,
    },
}

/// The identities a binding records, with the outbox carrier its batches use.
struct BindingCarriers {
    outbox: Arc<AuditWriterLock>,
    writer: FileIdentity,
    drain: FileIdentity,
    outbox_lock: FileIdentity,
}

impl BindingCarriers {
    fn record(&self, generation: u64, retired: &RetiredOutbox) -> CarrierRecord {
        CarrierRecord {
            boot: running_boot(),
            generation,
            writer: self.writer.clone(),
            drain: self.drain.clone(),
            outbox_lock: self.outbox_lock.clone(),
            retired: Some(retired.clone()),
        }
    }
}

enum OpenedCarriers {
    /// Carriers that need no enrollment.
    Held { carriers: HeldCarriers, renew: bool },
    /// All three carriers of a log without a record. The open records them when
    /// the log holds no keyed evidence, and refuses otherwise.
    Unenrolled {
        store: Arc<dyn TipAnchorStore>,
        outbox: AuditWriterLock,
        drain: AuditWriterLock,
        writer: AuditWriterLock,
    },
}

fn carrier_busy(error: WriterError) -> WriterError {
    match error {
        WriterError::FileLocked => WriterError::CarriersBusy,
        other => other,
    }
}

/// Returns the identities that passed the check, read from the held handles.
fn check_carriers(
    record: &CarrierRecord,
    writer: &AuditWriterLock,
    drain: &AuditWriterLock,
    outbox: &AuditWriterLock,
) -> Result<[FileIdentity; 3], WriterError> {
    let boot = running_boot();
    Ok([
        writer.check_identity(Carrier::Writer, record, boot)?,
        drain.check_identity(Carrier::Drain, record, boot)?,
        outbox.check_identity(Carrier::Outbox, record, boot)?,
    ])
}

/// End the restart exception before writing. A recovery that found a mismatch
/// must leave the recorded identities for an explicit binding to replace.
fn renew_carriers(
    path: &Path,
    store: &dyn TipAnchorStore,
    carriers: &HeldCarriers,
) -> Result<(), WriterError> {
    let queue;
    let held = match carriers {
        HeldCarriers::Anchored {
            writer,
            drain,
            outbox,
        } => {
            let lock = match outbox {
                Some(held) => held.lock(),
                None => {
                    queue =
                        super::outbox::lock_queue(&super::outbox::outbox_lock_path(path), store)?;
                    queue.lock()
                }
            };
            Some((writer, drain, lock))
        }
        HeldCarriers::Recovery {
            writer,
            drain,
            outbox,
            refusal,
        } => refusal
            .is_none()
            .then_some((writer, drain, outbox.as_ref())),
        HeldCarriers::Writer { .. } => return Ok(()),
    };
    // A competing open may have renewed while we waited for the queue.
    let mut record = store
        .load_carrier_record()?
        .ok_or(WriterError::CarriersUnbound)?;
    if let Some((writer, drain, outbox)) = held {
        [record.writer, record.drain, record.outbox_lock] =
            check_carriers(&record, writer, drain, outbox)?;
    }
    let boot = running_boot();
    if record.needs_renewal(boot) {
        record.boot = boot;
        store.store_carrier_record(&record)?;
    }
    Ok(())
}

/// Takes the carriers for an open with an anchor store.
///
/// - A recovery open takes all three at their paths. It keeps a mismatch with
///   the record as a refusal to report later.
/// - An ordinary open takes the sidecar and the drain lock through the record.
/// - Without a record, an ordinary open takes all three at their paths for the
///   enrollment. It reads the record under the sidecar lock.
///
/// With `retain_outbox`, an ordinary open also takes and keeps the outbox lock.
fn acquire_anchored_carriers(
    path: &Path,
    store: &Arc<dyn TipAnchorStore>,
    recovery: bool,
    retain_outbox: bool,
) -> Result<OpenedCarriers, WriterError> {
    let lock_path = lock_sidecar_path(path);
    let drain_path = super::outbox::drain_lock_path(path);
    let outbox_path = super::outbox::outbox_lock_path(path);
    if recovery {
        let writer = AuditWriterLock::acquire(&lock_path).map_err(carrier_busy)?;
        let drain = AuditWriterLock::acquire(&drain_path).map_err(carrier_busy)?;
        let outbox = AuditWriterLock::acquire(&outbox_path).map_err(carrier_busy)?;
        let record = store.load_carrier_record()?;
        let refusal = match &record {
            Some(record) => check_carriers(record, &writer, &drain, &outbox)
                .err()
                .map(|error| error.to_string()),
            None => Some(WriterError::CarriersUnbound.to_string()),
        };
        return Ok(OpenedCarriers::Held {
            renew: record.is_some_and(|record| record.needs_renewal(running_boot())),
            carriers: HeldCarriers::Recovery {
                outbox: Arc::new(outbox),
                drain,
                writer,
                refusal,
            },
        });
    }
    let writer = AuditWriterLock::acquire(&lock_path)?;
    let Some(record) = store.load_carrier_record()? else {
        return Ok(OpenedCarriers::Unenrolled {
            store: Arc::clone(store),
            drain: AuditWriterLock::acquire(&drain_path).map_err(carrier_busy)?,
            outbox: AuditWriterLock::acquire(&outbox_path).map_err(carrier_busy)?,
            writer,
        });
    };
    writer.check_identity(Carrier::Writer, &record, running_boot())?;
    let drain = super::outbox::acquire_drain_lock(path, store.as_ref())?;
    let outbox = if retain_outbox {
        Some(Arc::new(super::outbox::lock_outbox(
            &outbox_path,
            store.as_ref(),
        )?))
    } else {
        None
    };
    Ok(OpenedCarriers::Held {
        renew: record.needs_renewal(running_boot()),
        carriers: HeldCarriers::Anchored {
            outbox,
            drain,
            writer,
        },
    })
}

/// The outbox generation that the first enrollment records.
const ENROLLED_GENERATION: u64 = 1;

/// Records the carriers of a log at its first open with an anchor store.
///
/// Only a log without keyed evidence qualifies. It has no tip anchor, no
/// commitment or owner state of generation 0 and no outbox file. Neither the
/// active file nor an archive shows an entry tag. No keyed holder can exist for
/// such a log, so recording the held files admits no second holder.
///
/// # Errors
///
/// [`WriterError::CarriersUnbound`] when the log shows keyed evidence. The
/// remedy is `audit bind-carriers`. Nothing is recorded then.
fn enroll_at_open(
    path: &Path,
    store: &dyn TipAnchorStore,
    active_holds_keyed_evidence: bool,
    carriers: [&AuditWriterLock; 3],
) -> Result<(), WriterError> {
    if active_holds_keyed_evidence
        || store.load_raw()?.is_some()
        || store.load_outbox_state(0)?.is_some()
        || store.load_outbox_owner_state(0)?.is_some()
        || carriers::entry_exists(&super::outbox::outbox_path(path))?
        || archived_segment_holds_tagged_entry(path)?
    {
        return Err(WriterError::CarriersUnbound);
    }
    sync_carriers(path, carriers)?;
    store_enrollment(store, carriers)
}

pub(super) fn store_enrollment(
    store: &dyn TipAnchorStore,
    [writer, drain, outbox]: [&AuditWriterLock; 3],
) -> Result<(), WriterError> {
    store.store_carrier_record(&CarrierRecord {
        boot: running_boot(),
        generation: ENROLLED_GENERATION,
        writer: writer.identity()?,
        drain: drain.identity()?,
        outbox_lock: outbox.identity()?,
        retired: None,
    })?;
    Ok(())
}

/// Syncs the three held lock files and, on Unix, their directory.
///
/// The caller runs this before it stores a record that names them. Otherwise a
/// crash could lose a file that the record names.
fn sync_carriers(path: &Path, carriers: [&AuditWriterLock; 3]) -> Result<(), WriterError> {
    for carrier in carriers {
        carrier.sync_all()?;
    }
    super::outbox::sync_parent_dir(path)?;
    Ok(())
}

/// Whether an archive of the log holds a row with an entry tag.
///
/// Each row is parsed, so a field name written with JSON escapes is found too.
/// A row that does not parse or exceeds [`MAX_ROW_BYTES`] counts as tagged,
/// because it cannot prove that the log was never keyed. An archive that is not
/// a regular file refuses.
fn archived_segment_holds_tagged_entry(path: &Path) -> Result<bool, WriterError> {
    #[derive(serde::Deserialize)]
    struct TagProbe {
        #[serde(default)]
        entry_tag: Option<serde::de::IgnoredAny>,
    }
    let chain = super::verify::collect_file_chain(path)?;
    let archives = chain.split_last().map_or(&[][..], |(_, archives)| archives);
    for archive in archives {
        let mut reader =
            BufReader::new(super::verify::open_regular_file(archive, FileAccess::Read)?);
        let mut line = Vec::new();
        loop {
            match read_line_within(&mut reader, MAX_ROW_BYTES, &mut line)? {
                None => return Ok(true),
                Some(0) => break,
                Some(_) => {}
            }
            if is_blank_line(&line) {
                continue;
            }
            let tagged = serde_json::from_slice::<TagProbe>(&line)
                .map_or(true, |probe| probe.entry_tag.is_some());
            if tagged {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// How an open treats the tip anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TipAnchorOpenMode {
    /// Check the anchor, drain, and check the retained history. An absent
    /// anchor is adopted unless [`PriorAnchoring`] shows that one was written
    /// before.
    Check,
    /// Check the anchor and the active file's tags, and leave the outbox for
    /// [`AuditWriter::acknowledge_outbox_loss`].
    Acknowledge,
    /// Check the anchor and leave the outbox for
    /// [`AuditWriter::bind_carriers`].
    BindCarriers,
    /// Check the anchor and leave the roots unchecked, because an interrupted
    /// key rotation can have left some of them under another key.
    RotateKey,
    /// Skip the check, so that a refused file opens for
    /// [`AuditWriter::reanchor_acknowledging`]. The caller must run that before
    /// any other write or drop the writer.
    Repair,
}

/// What a reconciliation of the anchor with the active file found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorOutcome {
    /// The writer has no anchor store, and nothing was checked.
    NotAnchored,
    /// No anchor and no entries. Nothing is stored, because an anchor names an
    /// entry. The first append writes the first one.
    AdoptedEmpty,
    /// No anchor, and the tip of a file with entries was adopted. The caller
    /// must append the `audit_tip_anchored` row.
    AdoptedExisting,
    /// The anchor names the last entry.
    Current,
    /// Entries follow the anchored one, and the anchor moved to the last entry.
    Advanced,
    /// The anchor named the handoff of the newest archive. It moved onto the
    /// file that this rotation created, or stayed when that file has no entry.
    RotationCompleted,
}

impl AnchorOutcome {
    /// Whether the check proved the active file from byte 0.
    ///
    /// The first two outcomes replayed the anchored count of entries up to the
    /// anchored tip and offset. A completed rotation proved that the first
    /// entry chains from the anchored handoff. An adoption had no anchor to
    /// compare with.
    fn proved_the_file(&self) -> bool {
        matches!(
            self,
            Self::Current | Self::Advanced | Self::RotationCompleted
        )
    }
}

/// An [`AnchorOutcome`] with the counts for the entry-tag boundary row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reconciled {
    outcome: AnchorOutcome,
    /// Entries the stored anchor counted, or zero for an adoption.
    anchored_count: u64,
    /// Entries past that anchor, or in the adopted file or the file of a
    /// completed rotation.
    absorbed_count: u64,
}

impl Reconciled {
    fn of(outcome: AnchorOutcome, anchored_count: u64, absorbed_count: u64) -> Self {
        Self {
            outcome,
            anchored_count,
            absorbed_count,
        }
    }
}

/// What the anchor store holds for a log path, as `audit reanchor` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoredTipAnchor {
    /// No value is stored.
    Absent,
    /// A value that parses.
    Usable(TipAnchor),
    /// A value that does not parse. Every ordinary acquisition refuses on it,
    /// and a re-anchor replaces it.
    Unusable {
        /// The field count and length of the value, never the value itself.
        shape: String,
        /// Why it does not parse.
        reason: String,
    },
}

impl StoredTipAnchor {
    /// Classifies a raw value from the store.
    #[must_use]
    pub fn from_raw(raw: Option<&str>) -> Self {
        let Some(raw) = raw else {
            return Self::Absent;
        };
        match TipAnchor::parse(raw.trim()) {
            Ok(anchor) => Self::Usable(anchor),
            Err(e) => Self::Unusable {
                shape: describe_anchor_shape(raw),
                reason: e.to_string(),
            },
        }
    }

    /// The value for an operator report, without a digest:
    /// `<entry count>:<end offset>`, the shape of an unusable value, or `None`
    /// when nothing is stored.
    #[must_use]
    pub fn coordinates(&self) -> Option<String> {
        match self {
            Self::Absent => None,
            Self::Usable(anchor) => Some(anchor.coordinates()),
            Self::Unusable { shape, .. } => Some(format!("unusable ({shape})")),
        }
    }
}

/// Describes a stored value by field count and length.
///
/// The origin of a value that does not parse is unknown, so it is not echoed.
fn describe_anchor_shape(raw: &str) -> String {
    format!(
        "{} colon-separated fields, {} bytes",
        raw.split(':').count(),
        raw.len()
    )
}

/// One condition the operator acknowledges in [`AuditWriter::reanchor`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReanchorAcknowledgement {
    /// The active file ends in rows after the last one with a valid entry tag.
    ///
    /// The rows are kept, and an `audit_entries_quarantined` row directly after
    /// them covers them. Without such rows nothing is written.
    UnauthenticatedTail,
    /// The stored anchor disagrees with the log. The row has reason
    /// `rollback_acknowledged` and names the replaced anchor.
    Rollback,
    /// The audit binding of the profile changed. The row has reason
    /// `binding_changed`.
    BindingChange {
        /// The anchor of the log path that the previous binding named, as
        /// `<entry count>:<end offset>`. `None` when that path had no anchor or
        /// the previous binding was unreadable.
        previous_anchor: Option<String>,
    },
}

/// Why an append refused before it wrote its row.
#[derive(Debug)]
enum AppendRefusal {
    /// The path no longer holds the writer's log. A caller that has the owed row
    /// tries to anchor it, so that the refusal outlives the process.
    LogMoved(WriterError),
    /// Any other refusal. The owed row is not anchored.
    Other(WriterError),
}

/// The result of [`AuditWriter::reanchor`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReanchorReport {
    /// The anchor that was replaced.
    pub previous: StoredTipAnchor,
    /// The anchor now in force. `None` when the file still has no entries.
    pub current: Option<TipAnchor>,
    /// The re-anchor counter of the path after this repair. It only grows.
    pub reanchor_count: u64,
    /// Rows the repair quarantined.
    pub quarantined: u64,
    /// Outbox rows appended after the repair's own rows, or `None` when the
    /// drain refused.
    ///
    /// Zero can also mean a deferred consent batch, which stays queued. After a
    /// refusal the rows are still queued, unless their delivery was recorded
    /// before the failure. The next drain can then append rows a second time.
    pub outbox_drained: Option<usize>,
    /// Why the drain refused, or `None`. See [`audit_log_unusable_detail`].
    ///
    /// The repair stands in either case.
    pub outbox_refusal: Option<String>,
}

impl std::fmt::Debug for AuditWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A full hash does not belong in a debug trace.
        let hash_display = if self.last_hash.starts_with("sha256:") && self.last_hash.len() > 22 {
            let hex = &self.last_hash[7..];
            format!("sha256:{}...{}", &hex[..8], &hex[hex.len() - 8..])
        } else {
            self.last_hash.clone()
        };

        f.debug_struct("AuditWriter")
            .field("path", &self.path)
            .field("last_hash", &hash_display)
            .field("is_new_file", &self.is_new_file)
            .finish_non_exhaustive()
    }
}

/// The facts [`AuditWriter::verified_tip_facts`] established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedTipFacts {
    /// The hash that the first row of the active file chains from.
    pub segment_start_hash: [u8; 32],
    /// Entries in the active file. A rotation starts again from zero.
    pub entry_count: u64,
    /// The hash of the last row, or of an empty file the hash that its first
    /// row must chain from.
    pub tip_hash: [u8; 32],
    /// [`super::tip_anchor::log_path_sha256`] of the active log path.
    pub log_path_sha256: [u8; 32],
    /// Whether the stored anchor names exactly this tip and no anchor write is
    /// owed.
    pub anchor_covers_tip: bool,
    /// Whether entry tags are in force for the log.
    ///
    /// A keyed writer checked the rows after the newest tag boundary.
    /// Quarantined rows are the exception: they are kept without a valid tag.
    pub entry_tags_in_force: bool,
}

impl AuditWriter {
    /// Opens the log at `path`, replays it and holds the writer lock.
    ///
    /// `access` pairs the audit key with the anchor store, because a keyed row
    /// that no anchor covers could be removed unnoticed. With `None` the writer
    /// signs no root, tags no row and checks no anchor. A log that shows keyed
    /// rows refuses such an open.
    ///
    /// With `access` the open also checks the anchor, drains the audit outbox
    /// and verifies the whole retained history.
    ///
    /// # What an open creates
    ///
    /// The open creates missing directories, lock files and the log. A refused
    /// open can leave them, so a wrong path creates a log there. A caller that
    /// must not start a second log checks the audit binding of the profile
    /// first. On Unix, created directories get mode `0700` and created files
    /// `0600`. Existing ones keep their mode.
    ///
    /// # Errors
    ///
    /// - [`WriterError::PathContract`] for a root or empty path, and for a file
    ///   name that is missing or not UTF-8. Nothing is created.
    /// - [`WriterError::FileLocked`] when another handle holds the writer lock,
    ///   in this process or another. The open does not wait for that lock.
    /// - [`WriterError::IntegrityViolation`] for a state that an interrupted
    ///   write or rotation leaves, for more archives than the log may have, and
    ///   for a newest archive that is not a regular file.
    /// - [`WriterError::EntryParse`] and [`WriterError::ChainBrokenAtOpen`] when
    ///   the active file does not replay.
    /// - [`WriterError::RotationBridgeUnusable`] when the newest archive does
    ///   not end on a handoff that names it.
    /// - [`WriterError::KeyedLogNeedsKey`] when an open without a key finds
    ///   keyed rows.
    /// - [`WriterError::CarrierBindingIncomplete`] when a carrier binding has
    ///   not finished.
    /// - [`WriterError::Io`] on any other I/O failure.
    ///
    /// With `access` also:
    ///
    /// - [`WriterError::AuditKeyReplaced`] when the stored key is another one.
    /// - The carrier refusals, for example [`WriterError::CarriersUnbound`] and
    ///   [`WriterError::CarrierReplaced`].
    /// - [`WriterError::FileLocked`] when the drain lock stays held through a
    ///   short wait.
    /// - The anchor refusals [`WriterError::TipAnchorMismatch`],
    ///   [`WriterError::TipAnchorMissing`] and [`WriterError::TipAnchorStore`].
    /// - The errors of [`AuditWriter::drain_outbox`]. The append of an adoption
    ///   row is attempted even then.
    /// - [`WriterError::RetainedHistoryUnverified`] when the retained history
    ///   does not verify. Rows that the open drained are already in the log.
    pub fn open(path: PathBuf, access: Option<KeyedAuditAccess>) -> Result<Self, WriterError> {
        let (hmac_key, tip_anchor, binding) = match access {
            Some(access) => {
                let binding = access.binding_history();
                let (key, store) = access.into_parts();
                (Some(key), Some(store), binding)
            }
            None => (None, None, BindingHistory::NotRecorded),
        };
        Self::open_inner(
            path,
            hmac_key,
            tip_anchor,
            binding,
            TipAnchorOpenMode::Check,
        )
    }

    /// Opens a KEYED writer with no anchor store (a test-only shape that
    /// production callers cannot construct).
    ///
    /// Produces a log with chain-root sidecars and no stored tip anchor,
    /// matching the unanchored keyed-log fixture the adoption path handles.
    /// Feature-gated: never reachable from a shipped binary.
    ///
    /// # Errors
    ///
    /// Everything [`AuditWriter::open`] returns for an unkeyed open.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn open_keyed_unanchored_for_test(
        path: PathBuf,
        hmac_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, WriterError> {
        Self::open_inner(
            path,
            Some(hmac_key),
            None,
            BindingHistory::NotRecorded,
            TipAnchorOpenMode::Check,
        )
    }

    /// Opens the log as [`AuditWriter::open`] does with `access`, with the key
    /// optional.
    ///
    /// A profile without an audit key still anchors its log. A caller with a
    /// key uses [`AuditWriter::open`], where the key and the store are one
    /// value.
    ///
    /// - An absent anchor is adopted. A file with entries then gets an
    ///   `audit_tip_anchored` row. A failure of that append is only logged.
    /// - A file that continues past the anchored entry is accepted when the new
    ///   rows chain on and pass the tag check, and the entry count before them
    ///   is the anchored one. The anchor moves to its last entry.
    /// - A file that does not hold the anchored entry at its place is refused,
    ///   for example after a rollback or a truncation. The exception is a file
    ///   that chains from the anchored handoff of the newest archive. A copy with
    ///   the same content is accepted.
    /// - An absent anchor is refused when [`PriorAnchoring`] shows that one was
    ///   written. `binding` is one such fact: whether the audit binding was
    ///   recorded before this open.
    ///
    /// [`crate::audit_log::tip_anchor`] describes what the anchor does not
    /// protect.
    ///
    /// # Errors
    ///
    /// The errors of [`AuditWriter::open`] with `access`. Without a key the
    /// history check and the key comparison do not run.
    pub fn open_with_tip_anchor(
        path: PathBuf,
        hmac_key: Option<Zeroizing<[u8; 32]>>,
        tip_anchor: Arc<dyn TipAnchorStore>,
        binding: BindingHistory,
    ) -> Result<Self, WriterError> {
        Self::open_inner(
            path,
            hmac_key,
            Some(tip_anchor),
            binding,
            TipAnchorOpenMode::Check,
        )
    }

    /// Opens the log for [`AuditWriter::reanchor`] without the anchor check.
    ///
    /// The open changes no anchor and does not drain. The caller must re-anchor
    /// before any other write or drop the writer, because nothing has proved the
    /// file.
    ///
    /// # Errors
    ///
    /// The errors of [`AuditWriter::open`], without those of the anchor check,
    /// the drain and the history check. A held carrier gives
    /// [`WriterError::CarriersBusy`] instead of [`WriterError::FileLocked`].
    pub fn open_for_reanchor(
        path: PathBuf,
        hmac_key: Option<Zeroizing<[u8; 32]>>,
        tip_anchor: Arc<dyn TipAnchorStore>,
    ) -> Result<Self, WriterError> {
        Self::open_inner(
            path,
            hmac_key,
            Some(tip_anchor),
            BindingHistory::NotRecorded,
            TipAnchorOpenMode::Repair,
        )
    }

    /// Opens the log for [`AuditWriter::acknowledge_outbox_loss`] with the
    /// anchor checked and the drain deferred.
    ///
    /// # Errors
    ///
    /// The errors of [`AuditWriter::open_with_tip_anchor`], without those of
    /// the drain, and:
    ///
    /// - [`WriterError::CarriersBusy`] when a carrier is held, instead of
    ///   [`WriterError::FileLocked`].
    /// - [`WriterError::OutboxLossNotFound`] when the queue is under owner
    ///   state and neither it nor the retired generation shows a loss. Without
    ///   owner state the acknowledgement itself refuses. Neither queue is
    ///   changed.
    pub fn open_for_outbox_acknowledgement(
        path: PathBuf,
        hmac_key: Option<Zeroizing<[u8; 32]>>,
        tip_anchor: Arc<dyn TipAnchorStore>,
        binding: BindingHistory,
    ) -> Result<Self, WriterError> {
        Self::open_inner(
            path,
            hmac_key,
            Some(tip_anchor),
            binding,
            TipAnchorOpenMode::Acknowledge,
        )
    }

    /// Opens the log for [`AuditWriter::bind_carriers`] with the anchor checked
    /// and the drain deferred.
    ///
    /// The operator must have stopped every wallet process. A process that
    /// still holds a replaced carrier is invisible to the three locks taken
    /// here.
    ///
    /// The queue of the current generation is checked before the log is
    /// created. The check is skipped when a staged file of the recorded
    /// generation waits for its installation, because that file is the queue. A
    /// staged file beside an installed queue refuses as in
    /// [`AuditWriter::bind_carriers`].
    ///
    /// # Errors
    ///
    /// The errors of [`AuditWriter::open_with_tip_anchor`], without those of
    /// the drain, and:
    ///
    /// - [`WriterError::CarriersBusy`] when a carrier is held, instead of
    ///   [`WriterError::FileLocked`].
    /// - [`WriterError::OutboxRowsMissing`] when the queue lacks committed
    ///   rows. The log and the queue are unchanged. The directory and the lock
    ///   files can be new.
    pub fn open_for_carrier_binding(
        path: PathBuf,
        access: KeyedAuditAccess,
    ) -> Result<Self, WriterError> {
        let binding = access.binding_history();
        let (key, store) = access.into_parts();
        Self::open_inner(
            path,
            Some(key),
            Some(store),
            binding,
            TipAnchorOpenMode::BindCarriers,
        )
    }

    /// Opens the log for a rotation of the audit key.
    ///
    /// The open checks the anchor, drains the outbox and keeps the outbox lock,
    /// so no row is queued under the key that goes away. It does not verify the
    /// retained history, because an interrupted rotation can have left root and
    /// marker tags under an earlier key.
    ///
    /// The caller therefore has these obligations, in this order:
    ///
    /// 1. It checks the tags with [`super::verify::verify_entry_tags`] under the
    ///    old key, if there is one.
    /// 2. It calls [`Self::require_anchor_current`]. No key authenticates an old
    ///    row past the anchor once the old key is gone.
    /// 3. It calls [`Self::fence_outbox_for_key_change`] and stores the new key.
    /// 4. It calls [`Self::switch_entry_tag_key`] and appends its own rows.
    /// 5. It signs the roots with
    ///    [`resign_chain_root_sidecars`](super::rotation::resign_chain_root_sidecars).
    ///
    /// [`Self::verified_tip_facts`] refuses on this writer.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::open_with_tip_anchor`], except
    /// [`WriterError::RetainedHistoryUnverified`].
    pub fn open_for_key_rotation(
        path: PathBuf,
        hmac_key: Option<Zeroizing<[u8; 32]>>,
        tip_anchor: Arc<dyn TipAnchorStore>,
        binding: BindingHistory,
    ) -> Result<Self, WriterError> {
        Self::open_inner(
            path,
            hmac_key,
            Some(tip_anchor),
            binding,
            TipAnchorOpenMode::RotateKey,
        )
    }

    /// Opens the log as [`AuditWriter::open_for_carrier_binding`] does, for a
    /// profile without an audit key.
    ///
    /// # Errors
    ///
    /// The errors of [`AuditWriter::open_for_carrier_binding`], and
    /// [`WriterError::KeyedLogNeedsKey`] when the log shows keyed rows.
    pub fn open_for_carrier_binding_unkeyed(
        path: PathBuf,
        store: Arc<dyn TipAnchorStore>,
    ) -> Result<Self, WriterError> {
        Self::open_inner(
            path,
            None,
            Some(store),
            BindingHistory::NotRecorded,
            TipAnchorOpenMode::BindCarriers,
        )
    }

    fn open_inner(
        path: PathBuf,
        hmac_key: Option<Zeroizing<[u8; 32]>>,
        tip_anchor: Option<Arc<dyn TipAnchorStore>>,
        binding: BindingHistory,
        anchor_mode: TipAnchorOpenMode,
    ) -> Result<Self, WriterError> {
        let mut writer =
            Self::open_before_history(path, hmac_key, tip_anchor, binding, anchor_mode)?;
        writer.verify_retained_history()?;
        Ok(writer)
    }

    /// Opens without the retained-history check. The caller must run
    /// [`Self::verify_retained_history`] before it hands the writer out.
    fn open_before_history(
        path: PathBuf,
        hmac_key: Option<Zeroizing<[u8; 32]>>,
        tip_anchor: Option<Arc<dyn TipAnchorStore>>,
        binding: BindingHistory,
        anchor_mode: TipAnchorOpenMode,
    ) -> Result<Self, WriterError> {
        let parent = checked_log_parent(&path)?;

        // Other local users must not be able to list the archives.
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent)?;
        }

        // The lock comes before the data file, so nobody can append between the
        // replay and the first write, and a losing opener creates no log.
        let recovery = !matches!(
            anchor_mode,
            TipAnchorOpenMode::Check | TipAnchorOpenMode::RotateKey
        );
        let rotation = anchor_mode == TipAnchorOpenMode::RotateKey;
        let opened = match tip_anchor.as_ref() {
            Some(store) => acquire_anchored_carriers(&path, store, recovery, rotation)?,
            None => OpenedCarriers::Held {
                renew: false,
                carriers: HeldCarriers::Writer {
                    _writer: AuditWriterLock::acquire(&lock_sidecar_path(&path))?,
                },
            },
        };
        // Under the carriers and before any write to the log, the queue or the
        // store. A key rotation stores a key only while it holds the writer
        // carrier, so no other one can replace the key while this writer
        // lives.
        if let (Some(key), Some(store)) = (hmac_key.as_ref(), tip_anchor.as_ref()) {
            refuse_replaced_key(store.as_ref(), key)?;
        }
        // A staged generation belongs to a binding that has not finished. Only
        // a binding may open beside it.
        if anchor_mode != TipAnchorOpenMode::BindCarriers
            && !carriers::staged_files(&path)?.is_empty()
        {
            return Err(WriterError::CarrierBindingIncomplete);
        }
        // The classification can refuse, so it precedes the first write.
        if anchor_mode == TipAnchorOpenMode::Acknowledge
            && let Some(store) = tip_anchor.as_ref()
            && let OpenedCarriers::Held {
                carriers: HeldCarriers::Recovery { outbox, .. },
                ..
            } = &opened
        {
            classify_owner_acknowledgement(&path, store.as_ref(), outbox, hmac_key.as_deref())?;
        }
        // A damaged queue refuses before the log exists, and so does a staged file
        // beside an installed queue. Any other staged file of the recorded
        // generation is the queue that the binding installs.
        if anchor_mode == TipAnchorOpenMode::BindCarriers
            && let OpenedCarriers::Held {
                carriers: HeldCarriers::Recovery { outbox, .. },
                ..
            } = &opened
            && let Some(store) = tip_anchor.as_ref()
        {
            let record = store.load_carrier_record()?;
            if let Some(record) = &record {
                carriers::refuse_stage_beside_installed_queue(&path, record)?;
            }
            let generation = record.map_or(0, |record| record.generation);
            if !carriers::entry_exists(&carriers::generation_path(&path, generation))? {
                let batch = super::outbox::OutboxBatch::read_for_recovery(
                    &path,
                    store.as_ref(),
                    generation,
                    outbox,
                )?;
                batch.binding_selection(store.as_ref(), hmac_key.as_deref())?;
                batch.binding_evidence(&path, store.as_ref(), hmac_key.as_deref(), false)?;
            }
        }

        if let OpenedCarriers::Held {
            carriers,
            renew: true,
        } = &opened
            && let Some(store) = tip_anchor.as_ref()
        {
            renew_carriers(&path, store.as_ref(), carriers)?;
        }
        let drains = tip_anchor.is_some() && anchor_mode != TipAnchorOpenMode::Repair;

        let file = open_append_0600(&path)?;

        // The state is reported and never repaired, because a repair could hide
        // a tampered directory. Only the sidecar of an archive that the prune
        // marker proves deleted is removed.
        let pruned_sidecars = detect_partial_rotation(&path, &file, hmac_key.as_deref())?;
        // An open for a re-anchor leaves them, because the re-anchor can still
        // refuse.
        if anchor_mode != TipAnchorOpenMode::Repair {
            for sidecar in &pruned_sidecars {
                remove_pruned_sidecar(&path, sidecar);
            }
        }

        // The seed comes from the newest archive. A file created by a rotation
        // chains from its handoff and would read as broken from the zero block.
        let seed = initial_chain_seed(&path)?;
        let segment_start_hash = decode_hash(&seed.hash).map_err(WriterError::Hash)?;
        let entry_tag_key = hmac_key.as_deref().map(derive_entry_tag_key);
        let tags = entry_tag_key
            .as_ref()
            .map(|key| ScanTags::with_seed(key, &seed));
        let mut scan = if file.metadata()?.len() == 0 {
            ChainScan::empty(seed.hash.clone(), tags.as_ref())
        } else {
            read_and_verify_entry_chain(&file, 0, &seed.hash, tags.as_ref())?
        };
        let root = scan.first_entry.take();
        let pending_handoff = PendingHandoff::from_scan(&path, &scan)?;
        let entry_tags_in_force = seed.entry_tags || scan.starts_entry_tags;
        if hmac_key.is_none() {
            refuse_keyed_log_without_key(&path, &scan, entry_tags_in_force, tip_anchor.is_some())?;
        }
        // An open with a store leaves an unterminated last line to the anchor
        // check, which decides first whether the file is this log.
        if tip_anchor.is_none() && scan.last_line_unterminated {
            scan.terminate_last_line(&file)?;
            file.sync_data()?;
        }
        let needs_rekey = entry_tags_in_force && scan.needs_rekey;
        #[cfg(test)]
        let append_fault =
            take_appends_before_fault_at_open(&path).map_or_else(AppendFault::default, |allowed| {
                AppendFault {
                    allowed,
                    refused: usize::MAX,
                }
            });
        #[cfg(all(not(test), feature = "test-helpers"))]
        let append_fault = AppendFault::default();
        #[cfg(test)]
        let fail_root_sidecar_repair = take_path_fault(&ROOT_SIDECAR_FAULT_AT_OPEN, &path);

        let carriers = match opened {
            OpenedCarriers::Held { carriers, .. } => carriers,
            OpenedCarriers::Unenrolled {
                store,
                outbox,
                drain,
                writer,
            } => {
                enroll_at_open(
                    &path,
                    store.as_ref(),
                    entry_tags_in_force || scan.holds_tagged_row,
                    [&writer, &drain, &outbox],
                )?;
                // Only a key rotation keeps the outbox lock. Every other writer
                // takes it per batch, through the record.
                let outbox = rotation
                    .then(|| Arc::new(BoundCarrierLock::enrolled(outbox, ENROLLED_GENERATION)));
                HeldCarriers::Anchored {
                    outbox,
                    drain,
                    writer,
                }
            }
        };

        let mut writer = Self {
            path,
            carriers,
            drains,
            acknowledge_outbox: anchor_mode == TipAnchorOpenMode::Acknowledge,
            carrier_binding: anchor_mode == TipAnchorOpenMode::BindCarriers,
            file,
            last_hash: scan.last_hash,
            segment_start_hash,
            is_new_file: scan.entry_count == 0,
            hmac_key,
            entry_tag_key,
            entry_tags_in_force,
            entry_count: scan.entry_count,
            end_offset: scan.end_offset,
            checked_len: scan.checked_len,
            pending_tip_anchor: None,
            log_diverged: None,
            owed_row_anchored: false,
            settlement_index: SettlementIndex::default(),
            unsettled_write: None,
            checked_open: tip_anchor.is_some()
                && !matches!(
                    anchor_mode,
                    TipAnchorOpenMode::Repair | TipAnchorOpenMode::RotateKey
                ),
            tip_anchor,
            binding,
            #[cfg(test)]
            fail_after_entry_before_sidecar: false,
            #[cfg(test)]
            skip_tip_anchor_write: false,
            #[cfg(any(test, feature = "test-helpers"))]
            append_fault,
            #[cfg(any(test, feature = "test-helpers"))]
            fail_path_identity_check: None,
            #[cfg(test)]
            skip_outbox_truncate: false,
            #[cfg(test)]
            drain_after_snapshot: None,
            #[cfg(test)]
            before_generation_resign: None,
            #[cfg(test)]
            binding_after_snapshot: None,
            #[cfg(test)]
            binding_before_retire: None,
            #[cfg(test)]
            binding_fail_after_retire: false,
            #[cfg(any(test, feature = "test-helpers"))]
            skip_prune_removal: false,
            #[cfg(test)]
            fail_root_sidecar_repair,
            #[cfg(test)]
            fail_replay_sync: false,
            #[cfg(any(test, feature = "test-helpers"))]
            fail_sync_after_entry_write: false,
            #[cfg(test)]
            fail_sync_after_handoff_write: false,
            #[cfg(test)]
            after_rotation_rename: None,
            #[cfg(test)]
            between_rotation_renames: None,
            #[cfg(test)]
            fail_end_offset_read: false,
            #[cfg(test)]
            rotation_renames_to_fail: 0,
            #[cfg(test)]
            archive_clock: None,
            pending_handoff,
            partial_rotation_archive: None,
        };

        if writer.tip_anchor.is_some() && anchor_mode != TipAnchorOpenMode::Repair {
            let reconciled = writer.reconcile_tip_anchor()?;
            // The root tag is written before any append can rotate the file. An
            // adoption accepts an unkeyed file as the start of the history.
            if (reconciled.outcome.proved_the_file()
                || reconciled.outcome == AnchorOutcome::AdoptedExisting)
                && let Err(error) = writer.repair_root_sidecar(root.as_ref())
            {
                writer.record_adoption(reconciled.outcome, writer.entry_count);
                return Err(error);
            }
            let anchored_count = writer.entry_count;
            // The drain precedes the writer's own rows. A queued consent row is
            // then in the log before the opener can act on the approval, unless
            // the drain defers the batch.
            writer.drain_then_record_adoption(reconciled.outcome, anchored_count)?;
            writer.start_entry_tags_if_due(reconciled);
            // The anchor proved these rows, so one tagged row may cover those
            // that fail under the current key.
            if needs_rekey && reconciled.outcome.proved_the_file() {
                writer.rekey_at_open();
            }
        }

        Ok(writer)
    }

    /// Appends the `audit_entry_tags_started` row of a keyed writer with an
    /// anchor store, when tags are not yet in force.
    ///
    /// The tag of this row covers every entry before it. A failed append is
    /// logged and leaves tags out of force, and the next acquisition tries
    /// again.
    fn start_entry_tags_if_due(&mut self, reconciled: Reconciled) {
        if self.entry_tags_in_force || self.entry_tag_key.is_none() || self.tip_anchor.is_none() {
            return;
        }
        let row = AuditEntry::new_audit_entry_tags_started(
            reconciled.anchored_count,
            reconciled.absorbed_count,
            uuid::Uuid::new_v4().to_string(),
        );
        match self.append_checked(row) {
            Ok(()) => self.entry_tags_in_force = true,
            Err(e) => tracing::warn!(
                log = %basename_lossy_path(&self.path),
                error = %e,
                "audit entry-tag boundary row could not be appended; the next acquisition \
                 retries it"
            ),
        }
    }

    /// Appends `audit_entry_tags_rekeyed { cause: open_repair }` over rows
    /// whose tags do not verify under the current key.
    ///
    /// The caller must have proved those rows through the anchor. A failed
    /// append is logged, and the next open tries again.
    fn rekey_at_open(&mut self) {
        let row = AuditEntry::new_audit_entry_tags_rekeyed(
            EntryTagsRekeyCause::OpenRepair,
            uuid::Uuid::new_v4().to_string(),
        );
        if let Err(e) = self.append_checked(row) {
            tracing::warn!(
                log = %basename_lossy_path(&self.path),
                error = %e,
                "audit entry tags could not be re-keyed at open; the next open retries"
            );
        }
    }

    /// Writes a missing root sidecar for the replayed first entry `root`.
    ///
    /// A crash after the first row and before its sidecar leaves such a file.
    /// The caller must have accepted `root`: through the anchor check, an
    /// adoption or the operator's re-anchor.
    ///
    /// The entry must start at byte 0, because the writer puts nothing before
    /// it. Otherwise the function logs a warning and writes no tag. An existing
    /// sidecar stays as it is and is checked elsewhere.
    fn repair_root_sidecar(&self, root: Option<&ChainRoot>) -> Result<(), WriterError> {
        let (Some(key), Some(root)) = (&self.hmac_key, root) else {
            return Ok(());
        };
        if root.offset != 0 {
            tracing::warn!(
                log = %basename_lossy_path(&self.path),
                offset = root.offset,
                "audit log chain-root sidecar is missing and the first entry does not \
                 start the file; no tag is written"
            );
            return Ok(());
        }
        match fs::symlink_metadata(hmac_sidecar_path(&self.path)) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(WriterError::Io(e)),
        }
        let tag = sign_root_entry(key, &root.entry)?;
        #[cfg(test)]
        if self.fail_root_sidecar_repair {
            return Err(WriterError::Io(io::Error::other(
                "test fault: chain-root sidecar repair failed",
            )));
        }
        self.write_root_hmac_sidecar(&tag)?;
        tracing::warn!(
            log = %basename_lossy_path(&self.path),
            "audit log chain-root sidecar was missing; written from the verified first entry"
        );
        Ok(())
    }

    /// The hash that the next row chains from: that of the last row, of the
    /// archive's handoff in a file a rotation just created, or
    /// [`ZERO_BLOCK_HASH`] in a new log.
    ///
    /// The value is a snapshot. The drain and the rotation of the next append
    /// can move the tip, so a row that must name it is built in
    /// [`AuditWriter::write_built`].
    #[must_use]
    pub fn last_entry_hash(&self) -> &str {
        &self.last_hash
    }

    /// The byte offset after the last row that this writer replayed or
    /// appended.
    ///
    /// A reader that holds the writer's guard must stop here. Bytes past it are
    /// not verified: blank lines, foreign rows, or a failed write of this
    /// writer.
    #[must_use]
    pub fn end_offset(&self) -> u64 {
        self.end_offset
    }

    #[must_use]
    pub(super) fn segment_start_hash(&self) -> &[u8; 32] {
        &self.segment_start_hash
    }

    pub(super) fn settlement_index(&self) -> &SettlementIndex {
        &self.settlement_index
    }

    pub(super) fn active_file(&self) -> &File {
        &self.file
    }

    /// Returns the hash that the next row chains from, as 32 raw bytes.
    ///
    /// # Use for `SaSignerSetBaselined.prev_chain_tip_hash`
    ///
    /// The `prev_chain_tip_hash` field of `SaSignerSetBaselined` MUST be
    /// sourced from this method inside the same write critical section (while
    /// the `Arc<Mutex<AuditWriter>>` is held), never re-read from disk after
    /// lock release. Build the row in the `build` closure of
    /// [`AuditWriter::write_built`], which drains the outbox and completes any
    /// rotation before the tip is read.
    ///
    /// # Returns
    ///
    /// The decoded [`Self::last_entry_hash`]. A new log therefore gives the
    /// bytes of [`ZERO_BLOCK_HASH`], not 32 zero bytes. Zero bytes are the
    /// fallback for a hash that does not decode.
    #[must_use]
    pub fn current_chain_tip(&self) -> [u8; 32] {
        use super::chain::decode_hash;
        decode_hash(&self.last_hash).unwrap_or([0u8; 32])
    }

    /// Appends `entry` and makes it durable.
    ///
    /// A draining writer appends the queued outbox rows first, unless
    /// [`Self::drain_outbox`] defers a consent batch. A due rotation runs next.
    /// The writer sets `previous_entry_hash` and the entry tag itself and
    /// shortens the argument keys to their limit.
    ///
    /// # When the call fails
    ///
    /// The errors below that say so leave the log without the row. An I/O error
    /// does not prove that: the row can be in the file when only its sync or
    /// its root sidecar failed. A writer with an anchor store then refuses the
    /// next append as a grown file, and from then on. The caller must run
    /// [`Self::verify_tip_anchor`] first, for example through a new registry
    /// acquisition. A writer without an anchor store replays the row itself
    /// before its next append.
    ///
    /// A failed anchor write does not fail the call, because the row is
    /// durable. A caller that acts on the row checks
    /// [`Self::require_anchor_current`] before and after it.
    ///
    /// # Errors
    ///
    /// - [`WriterError::RowTooLarge`] when the serialized row exceeds
    ///   [`MAX_ROW_BYTES`]. The row is not written.
    /// - The errors of [`AuditWriter::drain_outbox`], for a draining writer.
    ///   The row is not written.
    /// - [`WriterError::TipAnchorMismatch`] when the log was replaced, cut,
    ///   extended or rewritten. The row is not written, and this writer refuses
    ///   from then on. The anchor then names a row that this writer owed, if the
    ///   keyring accepts it.
    /// - [`WriterError::PartialRotation`] and
    ///   [`WriterError::RotationBridgeUnusable`] when the due rotation fails.
    ///   The row is not written.
    /// - [`WriterError::IntegrityViolation`], [`WriterError::EntryParse`] and
    ///   [`WriterError::ChainBrokenAtOpen`] when the rest of a failed write does
    ///   not replay, or a retried rotation finds a wrong root sidecar. The row is
    ///   not written.
    /// - [`WriterError::Serialise`] and [`WriterError::Hash`] when the row
    ///   cannot be encoded.
    /// - [`WriterError::Io`] on an I/O failure.
    pub fn write_entry(&mut self, mut entry: AuditEntry) -> Result<(), WriterError> {
        refuse_oversized_row(&mut entry, self.entry_tag_key.is_some())?;
        if self.drains {
            self.drain_outbox()?;
        }
        self.append_checked(entry)
    }

    /// Runs everything that can precede a row, so that the row can follow at
    /// once.
    ///
    /// The drain, the log checks and a due rotation run now. The caller then
    /// checks its authorization and deadlines and writes through the returned
    /// handle, and no slow step lies between the check and the row. The effects
    /// of the drain and the rotation stay when the handle drops unused.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::write_entry`] that precede the row. When the log
    /// moved, the anchor cannot name the caller's row, which does not exist yet.
    pub fn prepare_entry(&mut self) -> Result<PreparedAuditEntry<'_>, WriterError> {
        if self.drains {
            self.drain_outbox()?;
        }
        self.prepare_append().map_err(|refusal| match refusal {
            AppendRefusal::LogMoved(error) | AppendRefusal::Other(error) => error,
        })?;
        Ok(PreparedAuditEntry { writer: self })
    }

    /// Appends the row that `build` makes from the writer's current state.
    ///
    /// When the drain, the checks and a due rotation succeed, `build` runs and the
    /// append follows it directly. The tip that `build` reads is then the
    /// predecessor of its row. A caller that reads the tip before
    /// [`AuditWriter::write_entry`] has no such guarantee.
    ///
    /// When the log moved, the caller's row is not appended. `build` can still
    /// run, once, to anchor the row that it owes. It must therefore have no side
    /// effects.
    ///
    /// # Errors
    ///
    /// The errors of [`AuditWriter::write_entry`]. Here the size of the row is
    /// checked after the drain and the rotation, so those can already have
    /// happened.
    pub fn write_built<F>(&mut self, build: F) -> Result<(), WriterError>
    where
        F: FnOnce(&Self) -> AuditEntry,
    {
        if self.drains {
            self.drain_outbox()?;
        }
        if let Err(refusal) = self.prepare_append() {
            // The owed row is built only to anchor it.
            return Err(match refusal {
                AppendRefusal::LogMoved(e) => {
                    self.anchor_owed_row(build);
                    e
                }
                AppendRefusal::Other(e) => e,
            });
        }
        let entry = build(self);
        self.commit_append(entry)
    }

    /// Fails the path-identity check on this writer with [`WriterError::Io`] of
    /// `kind`, modelling an untraversable parent directory.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn fail_path_identity_check_for_test(&mut self, kind: io::ErrorKind) {
        self.fail_path_identity_check = Some(kind);
    }

    /// Returns `true` when this writer drains the audit outbox.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn drains_outbox(&self) -> bool {
        self.drains
    }

    /// Appends the queued outbox rows to the log and empties the outbox.
    ///
    /// Returns the number of rows appended. Zero can also mean a deferred
    /// consent batch: the consent evidence waits for recovery and the queue
    /// stays as it is.
    ///
    /// # Delivery
    ///
    /// Delivery is at least once. A refusal before the delivery is recorded
    /// leaves the rows queued, so the next drain appends them again under their
    /// `request_id`. Each row keeps the time it was queued.
    ///
    /// A queue with a tagged line or an owner state drains through the owner
    /// protocol of the [`outbox`](super::outbox) module. That protocol does not
    /// detect a removed tail of rows without a reference, for example halt and
    /// resume rows.
    ///
    /// An untagged queue without owner state drains in this order:
    ///
    /// 1. The complete lines must be exactly the committed rows, and every one
    ///    must parse as an operator row. A last line without a newline is
    ///    discarded, because its append never succeeded.
    /// 2. The rows are appended.
    /// 3. The commitment is reset, and only then is the file truncated. A crash
    ///    in between leaves lines without a commitment. The next drain finds
    ///    them at the end of the log and truncates without an append.
    ///
    /// # Errors
    ///
    /// The rows stay queued after each of these:
    ///
    /// - [`WriterError::TipAnchorUnavailable`] without an anchor store.
    /// - [`WriterError::OutboxBusy`] when the outbox lock stays held.
    /// - The carrier refusals, for example [`WriterError::CarrierReplaced`] and
    ///   [`WriterError::RetiredOutboxChanged`]. A recovery writer with other
    ///   than the recorded carriers gets
    ///   [`WriterError::CarrierRecoveryRequired`].
    /// - [`WriterError::OutboxRowsMissing`] when the lines are not the
    ///   committed rows.
    /// - [`WriterError::OutboxUnusable`] when a line does not parse or
    ///   authenticate, and [`WriterError::OutboxRowKindRefused`] when it is not
    ///   an operator row.
    /// - [`WriterError::OutboxEvidenceUnusable`] when the consent evidence does
    ///   not match the owner state, except for the two reasons that defer the
    ///   batch.
    /// - The errors of the append.
    ///
    /// These can follow the append:
    ///
    /// - [`WriterError::TipAnchorStore`] when the commitment or the owner state
    ///   cannot be read or stored.
    /// - [`WriterError::CarrierGenerationChanged`] and
    ///   [`WriterError::CarriersUnbound`] when the record no longer names the
    ///   generation of the batch.
    /// - [`WriterError::Io`] when the outbox cannot be read, truncated or
    ///   replaced.
    #[allow(
        clippy::missing_panics_doc,
        reason = "owner_plan_loaded requires a key before selecting an owner plan"
    )]
    pub fn drain_outbox(&mut self) -> Result<usize, WriterError> {
        let store = self
            .tip_anchor
            .clone()
            .ok_or(WriterError::TipAnchorUnavailable)?;
        self.check_carrier_guards(store.as_ref())?;
        let batch = self.read_outbox(store.as_ref())?;
        let owner = batch.recover_evidence_fence(
            &self.path,
            store.as_ref(),
            self.hmac_key.as_deref(),
            false,
        )?;
        #[cfg(test)]
        if let Some(hook) = self.drain_after_snapshot.take() {
            hook();
        }
        if let Some(mut plan) = batch.owner_plan_loaded(owner, self.hmac_key.as_deref())? {
            if plan.has_consent() {
                #[allow(
                    clippy::expect_used,
                    reason = "owner_plan_loaded already requires a key"
                )]
                let key = self
                    .hmac_key
                    .as_deref()
                    .expect("owner plan has an audit key");
                match batch.prepare_delivery_evidence(&self.path, store.as_ref(), key) {
                    Err(WriterError::OutboxEvidenceUnusable {
                        reason: "owner rollback" | "evidence image without owner",
                    }) => {
                        tracing::warn!(
                            "audit outbox: consent batch waits for authenticated evidence recovery"
                        );
                        return Ok(0);
                    }
                    Err(error) => return Err(error),
                    Ok(true) => {
                        if let Some(current) =
                            batch.owner_plan(store.as_ref(), self.hmac_key.as_deref())?
                        {
                            plan = current;
                        }
                    }
                    Ok(false) => {}
                }
            }
            return self.deliver_owner_plan(batch, plan, store.as_ref(), false);
        }
        if let Some(delivered) = batch.uncommitted_entries(self.hmac_key.as_deref())
            && self.active_file_ends_with(&delivered)?
        {
            batch.clear()?;
            tracing::warn!(
                log = %basename_lossy_path(&self.path),
                rows = delivered.len(),
                "audit outbox held a batch already in the log; truncated without appending"
            );
            return Ok(0);
        }
        let Some(batch) = batch.checked()? else {
            return Ok(0);
        };
        if batch.is_empty() {
            return Ok(0);
        }
        let entries = batch.parse_entries(self.hmac_key.as_deref())?;
        let drained = entries.len();
        for entry in entries {
            self.append_checked(entry)?;
        }
        store
            .store_outbox_state(batch.generation(), &super::outbox::OutboxState::default())
            .map_err(WriterError::TipAnchorStore)?;
        #[cfg(test)]
        if self.skip_outbox_truncate {
            return Ok(drained);
        }
        batch.clear()?;
        if drained > 0 {
            tracing::debug!(
                log = %basename_lossy_path(&self.path),
                drained,
                "audit outbox drained into the log"
            );
        }
        Ok(drained)
    }

    /// Records the held carriers and moves the queued rows to a new outbox
    /// generation.
    ///
    /// The writer must come from [`AuditWriter::open_for_carrier_binding`] or
    /// its unkeyed form. The three lock files are synced first, because the record
    /// of step 4 names them. From the current generation G, which is 0 without a
    /// record, the binding then does this:
    ///
    /// 1. It verifies the rows of G and the consent evidence. A newer
    ///    authenticated evidence image is committed to the owner of G.
    /// 2. It writes the rows to `<log>.outbox.g<G+1>`, syncs the file and
    ///    stores the state of G+1.
    /// 3. It appends an `audit_carriers_bound` row.
    /// 4. It stores the record: G+1, the three held carriers, and the retired G
    ///    with its watched state and file name.
    /// 5. It renames the outbox to the retired name and the staged file into
    ///    its place.
    ///
    /// # After an interruption
    ///
    /// The staged file marks the binding as incomplete, and other opens refuse
    /// until it is gone. A rerun continues the binding:
    ///
    /// - Before step 4 the record names G. The rerun removes the staged files
    ///   and starts again.
    /// - After step 4 the record names G+1. The rerun installs the staged file
    ///   when it matches the rows of G, and otherwise writes it again and
    ///   repeats steps 2 to 5.
    ///
    /// After step 4 a rerun refuses when a queue stands beside the staged file
    /// and the retired file exists or there was no queue to retire. The staged
    /// file would then replace rows that may have been queued since.
    ///
    /// # Errors
    ///
    /// - [`WriterError::Io`] of kind `InvalidInput` on a writer opened another
    ///   way. Nothing is read or written.
    /// - [`WriterError::Io`] of kind `AlreadyExists` for a staged file beside an
    ///   installed queue. The log, the queue and the record are unchanged.
    /// - [`WriterError::CarrierIdentityUnavailable`] when a held carrier cannot
    ///   be identified.
    /// - [`WriterError::RetiredOutboxChanged`] when the generation of an
    ///   earlier binding changed. The operator must acknowledge that loss
    ///   first.
    /// - [`WriterError::OutboxRowsMissing`],
    ///   [`WriterError::OutboxEvidenceUnusable`] and
    ///   [`WriterError::KeyedLogNeedsKey`] when the rows or the evidence do not
    ///   verify. Nothing new is staged or stored, but files of an interrupted
    ///   binding can be removed.
    /// - The errors of the append, [`WriterError::TipAnchorStore`] and
    ///   [`WriterError::Io`]. A rerun continues from there.
    pub fn bind_carriers(&mut self) -> Result<carriers::CarrierBindingReport, WriterError> {
        self.bind_carriers_inner(None)
    }

    /// [`AuditWriter::bind_carriers`] stopped with an error right after step
    /// `step` (1 to 5), for crash tests. Step 1 ends once the rows are
    /// verified, before the stage is written.
    ///
    /// # Errors
    ///
    /// Every error of [`AuditWriter::bind_carriers`], and a simulated
    /// interruption after the selected step.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn bind_carriers_with_fault(
        &mut self,
        step: u8,
    ) -> Result<carriers::CarrierBindingReport, WriterError> {
        self.bind_carriers_inner(Some(step))
    }

    fn bind_carriers_inner(
        &mut self,
        stop_after: Option<u8>,
    ) -> Result<carriers::CarrierBindingReport, WriterError> {
        let held = match &self.carriers {
            HeldCarriers::Recovery {
                outbox,
                drain,
                writer,
                ..
            } if self.carrier_binding => {
                sync_carriers(&self.path, [writer, drain, outbox])?;
                BindingCarriers {
                    outbox: Arc::clone(outbox),
                    writer: writer.identity()?,
                    drain: drain.identity()?,
                    outbox_lock: outbox.identity()?,
                }
            }
            _ => {
                return Err(WriterError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "carriers are bound only through a writer opened for the binding",
                )));
            }
        };
        let store = self
            .tip_anchor
            .clone()
            .ok_or(WriterError::TipAnchorUnavailable)?;
        let current = store.load_carrier_record()?;
        if let Some(record) = &current {
            carriers::refuse_stage_beside_installed_queue(&self.path, record)?;
        }
        let stages = carriers::staged_files(&self.path)?;
        if let Some(record) = &current
            && let Some(retired) = &record.retired
            && stages.contains(&carriers::generation_path(&self.path, record.generation))
        {
            // Step 4 completed. The retired watch is not checked here, because
            // every ordinary acquisition refuses a change until it is
            // acknowledged.
            let staged = carriers::generation_path(&self.path, record.generation);
            let selected =
                self.binding_source(store.as_ref(), retired.generation, Some(retired), &held)?;
            let carried_rows = (fs::read(&staged)? == selected.bytes
                && selected.matches_stored(store.as_ref(), record.generation)?)
            .then_some(selected.rows);
            if let Some(carried_rows) = carried_rows {
                carriers::finish(&self.path, record.generation, retired.file.as_deref())?;
                return Ok(carriers::CarrierBindingReport {
                    generation: record.generation,
                    carried_rows,
                    retired_file: retired.file.clone(),
                });
            }
            // The stage stays while it is written again, so the binding keeps
            // its incomplete mark.
            return self.bind_generation(
                &held,
                store.as_ref(),
                retired.generation,
                record.generation,
                Some(retired.clone()),
                stop_after,
            );
        }
        for stage in &stages {
            fs::remove_file(stage)?;
        }
        super::outbox::sync_parent_dir(&self.path)?;
        let generation = match &current {
            Some(record) => {
                super::lock::check_retired(store.as_ref(), record)?;
                record.generation
            }
            None => 0,
        };
        let next = generation.checked_add(1).ok_or_else(|| {
            WriterError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "the carrier record names the last outbox generation",
            ))
        })?;
        self.bind_generation(&held, store.as_ref(), generation, next, None, stop_after)
    }

    /// Runs the five steps of [`AuditWriter::bind_carriers`].
    ///
    /// `retired` comes from a record that already names `next`. It is kept
    /// unchanged, so the watch still sees a change since that record was
    /// stored. Without it, the binding captures the watched state of `from` and
    /// picks the retired name.
    fn bind_generation(
        &mut self,
        held: &BindingCarriers,
        store: &dyn TipAnchorStore,
        from: u64,
        next: u64,
        retired: Option<RetiredOutbox>,
        stop_after: Option<u8>,
    ) -> Result<carriers::CarrierBindingReport, WriterError> {
        let selected = self.binding_source(store, from, retired.as_ref(), held)?;
        let carried_rows = selected.rows;
        #[cfg(test)]
        if let Some(hook) = self.binding_after_snapshot.take() {
            hook();
        }
        let fresh = retired.is_none();
        let retired = match retired {
            Some(retired) => retired,
            None => RetiredOutbox {
                generation: from,
                state: selected.watch.clone(),
                file: carriers::retired_name(&self.path, from)?,
            },
        };
        let fault = |step| -> Result<(), WriterError> {
            if stop_after == Some(step) {
                return Err(WriterError::Io(io::Error::other(
                    "carrier binding interrupted",
                )));
            }
            Ok(())
        };
        fault(1)?;
        carriers::write_stage(&self.path, next, &selected.bytes)?;
        selected.store(store, next)?;
        fault(2)?;
        self.append_checked(AuditEntry::new_audit_carriers_bound(
            next,
            from,
            carried_rows,
            retired.file.clone(),
        ))?;
        fault(3)?;
        store.store_carrier_record(&held.record(next, &retired))?;
        fault(4)?;
        let retired = if fresh {
            self.retire_recorded(held, store, from, next, retired)?
        } else {
            retired
        };
        carriers::finish(&self.path, next, retired.file.as_deref())?;
        fault(5)?;
        Ok(carriers::CarrierBindingReport {
            generation: next,
            carried_rows,
            retired_file: retired.file,
        })
    }

    /// Reads and verifies the rows that a binding carries over.
    ///
    /// They come from the file at the recorded retired name, if there is one, and
    /// otherwise from the outbox. A rerun can find rows that an interrupted legacy
    /// drain already delivered. It recognizes them as the drain does and carries
    /// nothing over. A newer evidence image is committed first and the rows are
    /// read again, so that the staged owner and the watch include it.
    fn binding_source(
        &self,
        store: &dyn TipAnchorStore,
        from: u64,
        retired: Option<&RetiredOutbox>,
        held: &BindingCarriers,
    ) -> Result<super::outbox::BindingSelection, WriterError> {
        let retired_file = retired
            .and_then(|retired| retired.file.as_deref())
            .map(|name| self.path.with_file_name(name));
        let source = match retired_file {
            Some(file) if file.try_exists()? => file,
            _ => super::outbox::outbox_path(&self.path),
        };
        let batch =
            super::outbox::OutboxBatch::read_file_for_recovery(&source, store, from, &held.outbox)?;
        if retired.is_some()
            && batch.owner_plan(store, self.hmac_key.as_deref())?.is_none()
            && let Some(delivered) = batch.uncommitted_entries(self.hmac_key.as_deref())
            && self.active_file_ends_with(&delivered)?
        {
            // The evidence can refuse, and the queue must stay in place then.
            batch.binding_evidence(&self.path, store, self.hmac_key.as_deref(), false)?;
            // The binding row changes the end of the log, so a later rerun
            // could no longer recognize the delivery.
            batch.clear()?;
            return Ok(super::outbox::BindingSelection::empty_legacy());
        }
        let key = self.hmac_key.as_deref();
        let selected = batch.binding_selection(store, key)?;
        if batch.binding_evidence(&self.path, store, key, true)? {
            return batch.binding_selection(store, key);
        }
        Ok(selected)
    }

    /// Renames the outbox of `from` to the retired name in the stored record.
    ///
    /// The record names the intended file before the rename, so a rerun after a
    /// crash looks there first. When another process took the name, the next free
    /// one is recorded before the next attempt. Until that succeeds, the record
    /// names the file of the other process, and a rerun refuses.
    fn retire_recorded(
        &mut self,
        held: &BindingCarriers,
        store: &dyn TipAnchorStore,
        from: u64,
        next: u64,
        mut retired: RetiredOutbox,
    ) -> Result<RetiredOutbox, WriterError> {
        loop {
            let Some(name) = retired.file.clone() else {
                return Ok(retired);
            };
            #[cfg(test)]
            if let Some(hook) = self.binding_before_retire.take() {
                hook();
            }
            if carriers::retire_to(&self.path, &name)? {
                #[cfg(test)]
                if self.binding_fail_after_retire {
                    return Err(WriterError::Io(io::Error::other(
                        "carrier binding interrupted after the retirement",
                    )));
                }
                return Ok(retired);
            }
            retired.file = carriers::retired_name(&self.path, from)?;
            store.store_carrier_record(&held.record(next, &retired))?;
        }
    }

    /// The carrier checks before a drain and before evidence is returned.
    ///
    /// A recovery writer took its carriers without the record, so it may drain
    /// or return evidence only when they are the recorded files. Its loss check
    /// and its binding read the queue without this check. The retired watch runs
    /// here for it and for a key-rotation writer, which keeps its outbox lock.
    /// An ordinary writer runs the watch when it takes the outbox lock.
    fn check_carrier_guards(&self, store: &dyn TipAnchorStore) -> Result<(), WriterError> {
        let retained = matches!(
            self.carriers,
            HeldCarriers::Anchored {
                outbox: Some(_),
                ..
            }
        );
        if let HeldCarriers::Recovery { refusal, .. } = &self.carriers
            && let Some(refusal) = refusal
        {
            return Err(WriterError::CarrierRecoveryRequired {
                detail: refusal.clone(),
            });
        }
        if (retained || matches!(self.carriers, HeldCarriers::Recovery { .. }))
            && let Some(record) = store.load_carrier_record()?
        {
            super::lock::check_retired(store, &record)?;
        }
        Ok(())
    }

    /// Returns the consent evidence that the active owner commits.
    ///
    /// `None` means that the owner commits none and no evidence file exists. A
    /// newer authenticated image is committed to the owner first, so the call
    /// can write to the store. It reads no log and takes no policy-window lock.
    ///
    /// # Errors
    ///
    /// - [`WriterError::TipAnchorUnavailable`] without an anchor store.
    /// - The carrier refusals of [`Self::drain_outbox`].
    /// - [`WriterError::OutboxEvidenceUnusable`] when the files do not match
    ///   the owner.
    /// - [`WriterError::KeyedLogNeedsKey`] when the owner commits evidence and
    ///   the writer has no audit key.
    /// - [`WriterError::TipAnchorStore`] and [`WriterError::Io`] for the store
    ///   and the files.
    pub fn outbox_evidence(&self) -> Result<Option<super::OutboxEvidence>, WriterError> {
        let store = self
            .tip_anchor
            .clone()
            .ok_or(WriterError::TipAnchorUnavailable)?;
        self.check_carrier_guards(store.as_ref())?;
        let key = self.hmac_key.as_deref();
        if let HeldCarriers::Writer { .. } | HeldCarriers::Anchored { outbox: None, .. } =
            &self.carriers
        {
            return super::outbox::locked_owner_evidence(&self.path, store.as_ref(), key);
        }
        let batch = self.read_outbox(store.as_ref())?;
        let evidence = super::outbox::read_owner_evidence(&self.path, store.as_ref(), &batch, key)?;
        batch.check_generation(store.as_ref())?;
        Ok(evidence)
    }

    /// Creates the consent evidence of this log, or checks the evidence that
    /// exists.
    ///
    /// A queue with rows and without owner state drains first. An owner of the
    /// first format turns its recent digests into pins, and its queue then
    /// drains. Both evidence files are synced before the owner that commits
    /// them is stored, so the owner never names a file that a crash can lose.
    ///
    /// # Errors
    ///
    /// - [`WriterError::KeyedLogNeedsKey`] without the audit key.
    /// - [`WriterError::OutboxEvidenceUnusable`] when evidence files exist
    ///   without an owner, or when the queue cannot be emptied.
    /// - The errors of [`Self::drain_outbox`] and [`Self::outbox_evidence`].
    pub fn initialize_consent_evidence(&mut self) -> Result<(), WriterError> {
        let store = self
            .tip_anchor
            .clone()
            .ok_or(WriterError::TipAnchorUnavailable)?;
        let key = self.hmac_key.clone().ok_or(WriterError::KeyedLogNeedsKey {
            evidence: "consent evidence authenticates only under the audit key",
        })?;
        self.check_carrier_guards(store.as_ref())?;
        for attempt in 0..2 {
            let batch = self.read_outbox(store.as_ref())?;
            match batch.initialize_evidence(&self.path, store.as_ref(), &key, attempt == 1)? {
                super::outbox::EvidenceInit::Done => return Ok(()),
                super::outbox::EvidenceInit::Migrated => {
                    self.drain_outbox()?;
                    return Ok(());
                }
                super::outbox::EvidenceInit::NeedsDrain if attempt == 0 => {
                    self.drain_outbox()?;
                    #[cfg(test)]
                    super::outbox::test_seam::run_initialization_retry(&self.path);
                }
                super::outbox::EvidenceInit::NeedsDrain => {}
                super::outbox::EvidenceInit::Deliver(delivery) => {
                    let (batch, plan) = *delivery;
                    self.deliver_owner_plan(batch, plan, store.as_ref(), false)?;
                    return Ok(());
                }
            }
        }
        Err(WriterError::OutboxEvidenceUnusable {
            reason: "queue not drained",
        })
    }

    /// Reads the outbox under its lock.
    ///
    /// A recovery or key-rotation writer already holds that lock. A second
    /// acquisition would wait for the writer's own lock.
    fn read_outbox(
        &self,
        store: &dyn TipAnchorStore,
    ) -> Result<super::outbox::OutboxBatch, WriterError> {
        match &self.carriers {
            HeldCarriers::Recovery { outbox, .. } => {
                let generation = store
                    .load_carrier_record()?
                    .map_or(0, |record| record.generation);
                super::outbox::OutboxBatch::read_for_recovery(&self.path, store, generation, outbox)
            }
            HeldCarriers::Anchored {
                outbox: Some(held), ..
            } => super::outbox::OutboxBatch::read_retained(&self.path, store, held),
            HeldCarriers::Writer { .. } | HeldCarriers::Anchored { outbox: None, .. } => {
                super::outbox::OutboxBatch::read_locked(&self.path, store)
            }
        }
    }

    /// Appends the rows of `plan` and records their delivery.
    ///
    /// The anchor must cover the rows before the owner state counts them as
    /// delivered. A failure before that state is stored leaves the queue
    /// unchanged, so the next drain appends the same rows again.
    ///
    /// The zero commitment follows the owner state in a drain. In an
    /// acknowledgement it comes first.
    fn deliver_owner_plan(
        &mut self,
        batch: super::outbox::OutboxBatch,
        mut plan: super::outbox::OwnerDelivery,
        store: &dyn TipAnchorStore,
        acknowledgement: bool,
    ) -> Result<usize, WriterError> {
        #[cfg(any(test, feature = "test-helpers"))]
        let stop = |at| super::outbox::test_seam::check_stop(batch.path(), at);
        #[cfg(any(test, feature = "test-helpers"))]
        stop(super::outbox::test_seam::Stop::BeforeAppends)?;
        let owner = plan.owner_value();
        let drained = plan.entries.len();
        #[cfg(any(test, feature = "test-helpers"))]
        let mut appended = 0;
        for entry in std::mem::take(&mut plan.entries) {
            self.append_checked(entry)?;
            #[cfg(any(test, feature = "test-helpers"))]
            {
                appended += 1;
                stop(super::outbox::test_seam::Stop::AfterAppend(appended))?;
            }
        }
        if drained > 0 || acknowledgement {
            self.require_anchor_current()?;
            #[cfg(any(test, feature = "test-helpers"))]
            stop(super::outbox::test_seam::Stop::AnchorChecked)?;
        }
        let zero_legacy = || -> Result<(), WriterError> {
            store.store_outbox_state(batch.generation(), &super::outbox::OutboxState::default())?;
            #[cfg(any(test, feature = "test-helpers"))]
            stop(super::outbox::test_seam::Stop::LegacyZeroed)?;
            Ok(())
        };
        if plan.zero_legacy && acknowledgement {
            zero_legacy()?;
        }
        if let Some(owner) = owner {
            batch.commit_delivery(&self.path, store, self.hmac_key.as_deref(), &plan, &owner)?;
            #[cfg(any(test, feature = "test-helpers"))]
            stop(super::outbox::test_seam::Stop::OwnerStored)?;
        }
        if plan.zero_legacy && !acknowledgement {
            zero_legacy()?;
        }
        if let Some(generation) = plan.publish {
            let key = self
                .hmac_key
                .as_deref()
                .ok_or(WriterError::OutboxUnusable {
                    line: 1,
                    column: 1,
                    reason: "tagged record without an audit key",
                })?;
            batch.publish(key, generation, store)?;
        }
        if drained > 0 {
            tracing::debug!(
                log = %basename_lossy_path(&self.path),
                drained,
                "audit outbox drained into the log"
            );
        }
        Ok(drained)
    }

    /// Returns the loss that the next drain would refuse on, or `None`.
    ///
    /// A loss in the active queue is reported before a changed retired
    /// generation. [`Self::acknowledge_outbox_loss`] makes the same checks before
    /// its row.
    ///
    /// Under owner state the call can commit a newer authenticated evidence
    /// image.
    ///
    /// # Errors
    ///
    /// - [`WriterError::TipAnchorUnavailable`] without an anchor store.
    /// - [`WriterError::OutboxBusy`] when the outbox lock stays held, and the
    ///   carrier refusals, on an ordinary writer.
    /// - [`WriterError::OutboxUnusable`] and
    ///   [`WriterError::OutboxRowKindRefused`] when the rows that an
    ///   acknowledgement would append are not usable.
    /// - [`WriterError::OutboxEvidenceUnusable`] when the evidence does not
    ///   match the owner state.
    /// - [`WriterError::TipAnchorStore`] and [`WriterError::Io`] for the store
    ///   and the files.
    pub fn outbox_loss(&self) -> Result<Option<super::outbox::OutboxLoss>, WriterError> {
        let store = self
            .tip_anchor
            .as_ref()
            .ok_or(WriterError::TipAnchorUnavailable)?;
        let batch = self.read_outbox(store.as_ref())?;
        let retired = match store.load_carrier_record()? {
            Some(record) => super::lock::retired_changed(store.as_ref(), &record)?,
            None => None,
        };
        if let Some(selection) =
            batch.evidence_owner_selection(&self.path, store.as_ref(), self.hmac_key.as_deref())?
        {
            return Ok(selection
                .loss
                .or_else(|| retired.as_ref().map(super::lock::RetiredChange::loss)));
        }
        let Some(loss) = batch
            .loss(self.hmac_key.as_deref())
            .or_else(|| retired.as_ref().map(super::lock::RetiredChange::loss))
        else {
            return Ok(None);
        };
        batch.committed_entries(self.hmac_key.as_deref())?;
        Ok(Some(loss))
    }

    /// Records a loss of queued rows, removes the permissions through `revoke`,
    /// appends the rows that still verify and discards the rest.
    ///
    /// Of an owner queue, only the rows before the first failure verify. Of a
    /// legacy queue, the committed rows verify together or not at all.
    ///
    /// The writer must come from
    /// [`AuditWriter::open_for_outbox_acknowledgement`]. `revoke` must remove the
    /// decided approvals from the inbox and the toolset grants that `revoked`
    /// counts. The caller must keep both stores locked from the count until this
    /// returns, so that the row counts what is removed.
    ///
    /// # Order
    ///
    /// 1. The rows to append are checked. An unusable one refuses before any
    ///    write.
    /// 2. The `audit_outbox_loss_acknowledged` row is appended.
    /// 3. `revoke` runs, so no permission disappears without a row.
    /// 4. The verified rows are appended, the commitment or the owner state is
    ///    updated, and the queue is emptied.
    /// 5. A changed retired watch is reset to the state it observed.
    ///
    /// A failure up to step 3 leaves the loss in place. A rerun then writes
    /// another row and removes the permissions that are left. The rows can count a
    /// permission twice, but omit none. After a failure in step 4 or 5, a rerun can
    /// append rows again under their `request_id`, or find no loss.
    ///
    /// A loss in the retired generation alone leaves an owner queue unchanged.
    /// No carrier identity changes.
    ///
    /// # Errors
    ///
    /// - [`WriterError::Io`] of kind `InvalidInput` on a writer opened another
    ///   way. Nothing is read or written.
    /// - [`WriterError::OutboxLossNotFound`] when no loss exists. No row is
    ///   written.
    /// - The other errors of [`AuditWriter::outbox_loss`]. No row is written.
    /// - [`WriterError::RevocationFailed`] when `revoke` fails. The
    ///   acknowledgement row is written, and the loss is still there.
    /// - The errors of the append and of
    ///   [`AuditWriter::require_anchor_current`].
    /// - [`WriterError::TipAnchorStore`] and [`WriterError::Io`] when the new
    ///   state cannot be stored or the queue cannot be emptied.
    pub fn acknowledge_outbox_loss(
        &mut self,
        reason: &str,
        revoked: RevokedCounts,
        revoke: impl FnOnce() -> Result<(), ApprovalError>,
    ) -> Result<OutboxLossReport, WriterError> {
        if !self.acknowledge_outbox {
            return Err(WriterError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an outbox loss is acknowledged only through a writer opened for the \
                 acknowledgement",
            )));
        }
        let store = self
            .tip_anchor
            .clone()
            .ok_or(WriterError::TipAnchorUnavailable)?;
        let batch = self.read_outbox(store.as_ref())?;
        let record = store.load_carrier_record()?;
        let retired = match &record {
            Some(record) => super::lock::retired_changed(store.as_ref(), record)?,
            None => None,
        };
        let selection =
            batch.evidence_owner_selection(&self.path, store.as_ref(), self.hmac_key.as_deref())?;
        let active_loss = selection.as_ref().map_or_else(
            || batch.loss(self.hmac_key.as_deref()),
            |selection| selection.loss,
        );
        let loss = active_loss
            .or_else(|| retired.as_ref().map(super::lock::RetiredChange::loss))
            .ok_or(WriterError::OutboxLossNotFound)?;
        let entries = if selection.is_some() {
            Vec::new()
        } else {
            batch
                .committed_entries(self.hmac_key.as_deref())?
                .unwrap_or_default()
        };
        let discarded = if selection.is_some() {
            active_loss.map_or(0, |loss| (loss.expected_rows - loss.found_rows) as usize)
        } else {
            batch.complete_lines().saturating_sub(entries.len())
        };
        self.append_checked(AuditEntry::new_audit_outbox_loss_acknowledged(
            loss.expected_rows,
            loss.found_rows,
            reason,
            revoked.approvals,
            revoked.grants,
        ))?;
        #[cfg(any(test, feature = "test-helpers"))]
        super::outbox::test_seam::check_stop(
            batch.path(),
            super::outbox::test_seam::Stop::Acknowledged,
        )?;
        revoke().map_err(WriterError::RevocationFailed)?;
        let drained = if let Some(selection) = selection {
            if active_loss.is_some() {
                self.deliver_owner_plan(batch, selection.plan, store.as_ref(), true)?
            } else {
                0
            }
        } else {
            let drained = entries.len();
            for entry in entries {
                self.append_checked(entry)?;
            }
            store
                .store_outbox_state(batch.generation(), &super::outbox::OutboxState::default())
                .map_err(WriterError::TipAnchorStore)?;
            batch.clear()?;
            drained
        };
        if let (Some(mut record), Some(change)) = (record, retired)
            && let Some(watched) = record.retired.as_mut()
        {
            watched.state = change.observed;
            store.store_carrier_record(&record)?;
        }
        self.acknowledge_outbox = false;
        Ok(OutboxLossReport {
            expected_rows: loss.expected_rows,
            found_rows: loss.found_rows,
            drained,
            discarded,
            revoked_approvals: revoked.approvals,
            revoked_grants: revoked.grants,
        })
    }

    /// Whether the active file ends with `entries`, compared by canonical body.
    ///
    /// The body leaves out the hash of the predecessor and the tag, which a
    /// queued row does not have yet.
    fn active_file_ends_with(&self, entries: &[AuditEntry]) -> Result<bool, WriterError> {
        let mut expected = Vec::with_capacity(entries.len());
        for entry in entries {
            expected.push(
                entry
                    .canonical_json_body()
                    .map_err(WriterError::Serialise)?,
            );
        }
        let mut cursor = &self.file;
        cursor.seek(SeekFrom::Start(0))?;
        let mut reader = BufReader::new(cursor.take(self.end_offset));
        let mut last = std::collections::VecDeque::with_capacity(expected.len());
        let mut raw = Vec::new();
        loop {
            raw.clear();
            if reader.read_until(b'\n', &mut raw)? == 0 {
                break;
            }
            if is_blank_line(&raw) {
                continue;
            }
            let (entry, _) =
                parse_row(&raw).map_err(|detail| WriterError::EntryParse { detail })?;
            if last.len() == expected.len() {
                last.pop_front();
            }
            last.push_back(
                entry
                    .canonical_json_body()
                    .map_err(WriterError::Serialise)?,
            );
        }
        Ok(last.len() == expected.len() && last.iter().eq(expected.iter()))
    }

    /// Appends `entry` without a drain, because the drain appends through it.
    fn append_checked(&mut self, entry: AuditEntry) -> Result<(), WriterError> {
        self.append_with_rotation(entry, true)
    }

    fn append_with_rotation(
        &mut self,
        mut entry: AuditEntry,
        allow_rotation: bool,
    ) -> Result<(), WriterError> {
        refuse_oversized_row(&mut entry, self.entry_tag_key.is_some())?;
        let prepared = if allow_rotation {
            self.prepare_append()
        } else {
            self.prepare_append_checks()
        };
        if let Err(refusal) = prepared {
            return Err(match refusal {
                AppendRefusal::LogMoved(e) => {
                    self.anchor_owed_row(|_| entry);
                    e
                }
                AppendRefusal::Other(e) => e,
            });
        }
        self.commit_append(entry)
    }

    /// Anchors the row that a refused append owed, once per writer.
    fn anchor_owed_row(&mut self, owed: impl FnOnce(&Self) -> AuditEntry) {
        if !self.owed_row_anchored {
            let mut entry = owed(self);
            self.anchor_the_refused_row(&mut entry);
        }
    }

    /// Runs the checks and a due rotation before a row exists.
    ///
    /// After `Ok` the tip is the predecessor of the row that
    /// [`Self::commit_append`] writes next. A failed anchor write is not a
    /// refusal, so rows after an action can still land.
    fn prepare_append(&mut self) -> Result<(), AppendRefusal> {
        self.prepare_append_checks()?;
        // The rotation precedes the row, so its handoff is the row's
        // predecessor. A pending handoff rotates at any size, because no row
        // may follow it in its file.
        if self.pending_handoff.is_some() || self.needs_rotation().map_err(AppendRefusal::Other)? {
            self.rotate().map_err(AppendRefusal::Other)?;
        }
        Ok(())
    }

    /// The checks of [`Self::prepare_append`] without the rotation.
    ///
    /// The quarantine row of a re-anchor uses it alone. That row must land in
    /// the file of the rows it covers.
    fn prepare_append_checks(&mut self) -> Result<(), AppendRefusal> {
        #[cfg(any(test, feature = "test-helpers"))]
        if self.append_fault.refuses_next() {
            return Err(AppendRefusal::Other(WriterError::Io(io::Error::other(
                "test fault: append refused",
            ))));
        }
        if let Some(archive) = &self.partial_rotation_archive {
            return Err(AppendRefusal::Other(archive.refusal()));
        }

        // The caller signs and submits between its acquisition and this append,
        // so the check at the acquisition does not cover a replacement in
        // between. The check precedes the rotation, which would otherwise
        // archive a foreign file.
        //
        // The check cannot cover the time until the write below. The next
        // acquisition finds a replacement that lands there.
        //
        // A caller that has the row tries to anchor it after this refusal. Bytes
        // of a failed write of this writer count as growth too, because only that
        // anchor can record the refused row.
        self.refuse_if_log_moved_on_append()
            .map_err(AppendRefusal::LogMoved)?;
        // Before the rotation, which would otherwise append a second handoff. With
        // an anchor store, a row past the tip means that the log moved.
        self.settle_unsettled_write().map_err(|e| match e {
            WriterError::TipAnchorMismatch { .. } => AppendRefusal::LogMoved(e),
            _ => AppendRefusal::Other(e),
        })?;

        // The owed value names the newest durable row, so one write makes up
        // for every missed one. A failure does not stop the append.
        let _ = self.retry_tip_anchor_if_behind();
        Ok(())
    }

    /// Hashes, tags and writes `entry`, then moves the anchor.
    ///
    /// The caller must have run [`Self::prepare_append`] with nothing appended
    /// since.
    ///
    /// # Errors
    ///
    /// - [`WriterError::RowTooLarge`], [`WriterError::Serialise`] and
    ///   [`WriterError::Hash`]. Nothing is written.
    /// - [`WriterError::Io`]. The row can be in the file.
    fn commit_append(&mut self, mut entry: AuditEntry) -> Result<(), WriterError> {
        entry.truncate_arg_keys_if_needed()?;
        entry.previous_entry_hash = self.last_hash.clone();

        let current_hash = compute_entry_hash_streamed(&entry, &self.last_hash)?;
        entry.entry_tag = self.entry_tag_for(&current_hash)?;

        let json = serde_json::to_vec(&entry).map_err(WriterError::Serialise)?;
        let mut line = json;
        line.push(b'\n');
        let bytes = line.len() as u64;
        if bytes > MAX_ROW_BYTES {
            return Err(WriterError::RowTooLarge {
                bytes,
                cap: MAX_ROW_BYTES,
            });
        }

        // From here a failure can leave the row in the file while the counters
        // do not include it. The error kind is kept until the file is replayed.
        let end_offset = match self.write_durable_row(&line, &entry) {
            Ok(end_offset) => end_offset,
            Err(e) => return Err(self.unsettled(e)),
        };

        // The chain state precedes the anchor write. After a keyring outage the
        // next row must still chain from this one.
        let before = IndexedTip::of(self);
        self.entry_count = self.entry_count.saturating_add(1);
        self.end_offset = end_offset;
        self.checked_len = end_offset;
        self.last_hash = current_hash;
        self.pending_handoff = None;
        self.settlement_index.appended(
            &before,
            IndexedTip::of(self),
            RowSettlement::of(&entry),
            self.end_offset.saturating_sub(bytes),
            bytes,
        );
        let current = TipAnchor::new(self.entry_count, self.last_hash.clone(), self.end_offset);
        self.store_tip_anchor_best_effort(&current);
        Ok(())
    }

    /// Keeps the I/O error kind of `error` until the file is replayed, and
    /// returns `error`.
    fn unsettled(&mut self, error: WriterError) -> WriterError {
        self.unsettled_write = Some(match &error {
            WriterError::Io(io_error) => io_error.kind(),
            _ => io::ErrorKind::Other,
        });
        error
    }
    /// Writes and syncs `line` and returns the offset after it. For the first row
    /// of a file, a keyed writer also signs the root.
    ///
    /// On Unix the directory is synced before that first row. The name of the
    /// file, and the rename of a rotation before it, are then durable. A failed
    /// sync leaves the file without a row, so the next append syncs again.
    ///
    /// The root sidecar follows the sync of the row, so it never covers a row
    /// that is not synced.
    fn write_durable_row(&mut self, line: &[u8], entry: &AuditEntry) -> Result<u64, WriterError> {
        if self.is_new_file {
            super::outbox::sync_parent_dir(&self.path)?;
        }
        self.write_line(line)?;
        #[cfg(any(test, feature = "test-helpers"))]
        if self.fail_sync_after_entry_write {
            return Err(WriterError::Io(io::Error::other(
                "test fault: sync_data failed after a full write",
            )));
        }
        self.file.sync_data()?;

        #[cfg(test)]
        if self.fail_after_entry_before_sidecar {
            return Err(WriterError::Io(io::Error::other(
                "test fault after entry fsync before root_hmac sidecar",
            )));
        }

        if self.is_new_file {
            if let Some(ref key) = self.hmac_key {
                let tag = sign_root_entry(key, entry)?;
                self.write_root_hmac_sidecar(&tag)?;
            }
            self.is_new_file = false;
        }
        self.entry_end_offset()
    }

    /// Writes `line` to the active file and flushes it. A failure can leave
    /// none, part, or all of the line in the file.
    fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
        #[cfg(any(test, feature = "test-helpers"))]
        if let Some(written) = super::outbox::test_seam::take_partial_write(&self.path) {
            self.file.write_all(&line[..written.min(line.len())])?;
            self.file.flush()?;
            return Err(io::Error::other("test fault: partial audit log write"));
        }
        self.file.write_all(line)?;
        self.file.flush()
    }

    fn entry_tag_for(&self, hash: &str) -> Result<Option<String>, WriterError> {
        self.entry_tag_key
            .as_ref()
            .map(|key| compute_entry_tag(key, hash))
            .transpose()
            .map_err(WriterError::Hash)
    }

    /// Enables a test-only fault seam immediately after log-entry fsync and
    /// immediately before the chain-root sidecar write.
    #[cfg(test)]
    pub(crate) fn set_fail_after_entry_before_sidecar(&mut self, enabled: bool) {
        self.fail_after_entry_before_sidecar = enabled;
    }

    /// Enables a test-only fault seam in the crash window between an entry's
    /// `sync_data` and the tip-anchor write: the entry lands durably, the
    /// anchor does not move.
    #[cfg(test)]
    pub(crate) fn set_skip_tip_anchor_write(&mut self, enabled: bool) {
        self.skip_tip_anchor_write = enabled;
    }

    /// For tests only: while `stopped` holds, every prune stops after its
    /// durable marker write and keeps the archive it would delete, as a
    /// failed removal does, so the retained history grows past
    /// [`MAX_ROTATED_FILES`].
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn stop_prune_removal_for_test(&mut self, stopped: bool) {
        self.skip_prune_removal = stopped;
    }

    /// For tests only: the next `allowed` appends succeed, the `refused`
    /// appends after them fail with an I/O error and write nothing, and every
    /// later append succeeds. `usize::MAX` refuses without end, and a
    /// `refused` of 0 disables the fault.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn refuse_appends_for_test(&mut self, allowed: usize, refused: usize) {
        self.append_fault = AppendFault { allowed, refused };
    }

    /// Enables a test-only fault seam for a crash between a drain's appends
    /// and the outbox truncation.
    #[cfg(test)]
    pub(crate) fn set_skip_outbox_truncate(&mut self, enabled: bool) {
        self.skip_outbox_truncate = enabled;
    }

    /// Runs `hook` once in the next drain, after the outbox is read and
    /// before anything is delivered.
    #[cfg(test)]
    pub(crate) fn set_drain_after_snapshot(&mut self, hook: impl FnOnce() + Send + 'static) {
        self.drain_after_snapshot = Some(Box::new(hook));
    }

    /// Enables a test-only fault seam that fails a chain-root sidecar repair
    /// before its write.
    #[cfg(test)]
    pub(crate) fn set_fail_root_sidecar_repair(&mut self, enabled: bool) {
        self.fail_root_sidecar_repair = enabled;
    }

    /// Enables a test-only fault seam that fails the sync of replayed bytes
    /// before their anchor is stored.
    #[cfg(test)]
    pub(crate) fn set_fail_replay_sync(&mut self, enabled: bool) {
        self.fail_replay_sync = enabled;
    }

    /// For tests only: fails an append's `sync_data` after its `write_all`
    /// completed, so the complete row stays behind the error.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn set_fail_sync_after_entry_write(&mut self, enabled: bool) {
        self.fail_sync_after_entry_write = enabled;
    }

    /// Enables a test-only fault seam that fails a rotation handoff's
    /// `sync_data` after its `write_all` completed.
    #[cfg(test)]
    pub(crate) fn set_fail_sync_after_handoff_write(&mut self, enabled: bool) {
        self.fail_sync_after_handoff_write = enabled;
    }

    /// Makes the renames of the next `attempts` rotation attempts fail after
    /// the handoff is in place, as a directory that refuses renames would.
    #[cfg(test)]
    pub(crate) fn set_rotation_renames_to_fail(&mut self, attempts: u32) {
        self.rotation_renames_to_fail = attempts;
    }

    /// Makes every later rotation of this writer name its archive as if the
    /// current time were `now`, a `YYYYMMDDTHHMMSSmmm` timestamp.
    #[cfg(test)]
    pub(crate) fn set_archive_clock_for_test(&mut self, now: &str) {
        self.archive_clock = Some(now.to_owned());
    }

    /// Forces a log rotation without waiting for the size threshold.
    ///
    /// `pub(crate)` and `#[cfg(test)]`: only for unit tests that need to
    /// trigger rotation without writing 10 MiB of filler data.
    ///
    /// Directly invokes the internal `rotate()` logic.
    ///
    /// # Errors
    ///
    /// Returns `WriterError` on I/O or serialisation failure.
    #[cfg(test)]
    pub(crate) fn force_rotate_for_test(&mut self) -> Result<(), WriterError> {
        self.rotate()
    }

    /// Performs only the first half of a rotation: appends the handoff entry to
    /// the outgoing file and advances the anchor onto it, stopping before the
    /// renames.
    ///
    /// `pub(crate)` and `#[cfg(test)]`: lets a test observe the rotation
    /// window, where the path still holds the whole outgoing file and the
    /// rollback guard must still be armed. The writer is left mid-rotation and
    /// must be discarded afterwards.
    #[cfg(test)]
    pub(crate) fn write_rotation_handoff_for_test(&mut self) -> Result<String, WriterError> {
        let stem = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("audit.jsonl");
        let rotated_name = self.next_archive_name(stem)?;
        self.append_rotation_handoff(&rotated_name)
    }

    /// The path of the active log file, as the opener passed it.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether this writer has an anchor store.
    #[must_use]
    pub fn has_tip_anchor(&self) -> bool {
        self.tip_anchor.is_some()
    }

    /// Refuses unless the anchor covers the last row of this writer.
    ///
    /// The call checks for an unsettled write and for a moved log. It then
    /// writes an anchor value that is still owed. It appends no row.
    ///
    /// A caller that must not act without an anchored row calls it before its
    /// pre-action row, and again after that row under the same guard. The
    /// second call finds a failed anchor write of the row or of a drained row
    /// before it. A row about an action that already happened must land in any
    /// case, so plain appends do not call this.
    ///
    /// Without an anchor store the call returns `Ok` and proves nothing.
    ///
    /// # Errors
    ///
    /// - [`WriterError::AppendUnsettled`] when an earlier write or sync of this
    ///   writer failed and its bytes can be in the file.
    ///   [`Self::verify_tip_anchor`] settles it.
    /// - [`WriterError::TipAnchorMismatch`] when the log was replaced or
    ///   changed. This writer then refuses from then on.
    /// - [`WriterError::TipAnchorStore`] when the owed value cannot be written.
    /// - [`WriterError::Io`] when the file cannot be read.
    pub fn require_anchor_current(&mut self) -> Result<(), WriterError> {
        if self.tip_anchor.is_some()
            && self.log_diverged.is_none()
            && let Some(kind) = self.unsettled_write
        {
            return Err(WriterError::AppendUnsettled { kind });
        }
        self.refuse_if_log_moved_on_append()?;
        self.retry_tip_anchor_if_behind()
    }

    /// Checks the file against its anchor, drains the outbox and verifies the
    /// retained history.
    ///
    /// The registry runs this on every hit of a cached keyed writer. A check at
    /// open alone would miss a file that was replaced under a live writer. An
    /// ordinary open runs the same steps.
    ///
    /// The history check runs last. When it refuses, the drained rows are
    /// already in the log.
    ///
    /// # Errors
    ///
    /// - [`WriterError::TipAnchorMismatch`] when the file does not agree with the
    ///   anchor, or a row past the anchor lacks a valid tag.
    /// - [`WriterError::TipAnchorMissing`] when the anchor is gone and the log
    ///   shows that one was written.
    /// - [`WriterError::TipAnchorStore`] when the anchor cannot be read or
    ///   written.
    /// - [`WriterError::PartialRotation`] when a rotation of this writer could
    ///   not create the new file.
    /// - The errors of [`Self::unauthenticated_tail_count`] when the file does not
    ///   replay, and [`WriterError::Io`] when it cannot be synced. No anchor is
    ///   stored for the tail then.
    /// - [`WriterError::IntegrityViolation`] when the root sidecar is missing or
    ///   does not verify after an earlier write or rotation failed.
    /// - The errors of a pending rotation, for example
    ///   [`WriterError::RotationBridgeUnusable`].
    /// - The errors of [`AuditWriter::drain_outbox`], for a draining writer.
    /// - [`WriterError::RetainedHistoryUnverified`] when the retained history
    ///   does not verify.
    pub fn verify_tip_anchor(&mut self) -> Result<(), WriterError> {
        let reconciled = self.reconcile_tip_anchor()?;
        let anchored_count = self.entry_count;
        self.drain_then_record_adoption(reconciled.outcome, anchored_count)?;
        self.start_entry_tags_if_due(reconciled);
        self.verify_retained_history()
    }

    /// Verifies the retained files up to this writer's tip.
    ///
    /// A pending rotation completes first. A key-rotation writer stops there,
    /// and a writer without the key or for a repair does nothing.
    fn verify_retained_history(&mut self) -> Result<(), WriterError> {
        if !self.drains || self.hmac_key.is_none() {
            return Ok(());
        }
        if self.pending_handoff.is_some() {
            self.rotate()?;
        }
        if !self.checked_open {
            return Ok(());
        }
        match self.hmac_key.as_deref() {
            Some(key) if self.carrier_binding || self.acknowledge_outbox => {
                self.verify_retained_chain(key)
            }
            key => {
                // The rows enter the index only when the whole walk verifies.
                self.settlement_index.clear();
                let (ok, rows) =
                    super::verify::verify_log_within_collecting(&self.path, key, self.end_offset)
                        .map_err(WriterError::RetainedHistoryUnverified)?;
                self.settlement_index.publish_verified(
                    &self.path,
                    IndexedTip::of(self),
                    ok.active_tip.as_ref().map(|tip| tip.tip_hash.as_str()),
                    &rows,
                );
                Ok(())
            }
        }
    }

    /// Checks the chain and the entry tags, but no root or marker tag. An
    /// interrupted key rotation can have left those under an earlier key.
    fn verify_retained_chain(&self, key: &[u8; 32]) -> Result<(), WriterError> {
        super::verify::verify_entry_tags(&self.path, key)
            .map(|_| ())
            .map_err(WriterError::RetainedHistoryUnverified)
    }

    /// The anchor store of this writer.
    #[must_use]
    pub fn tip_anchor_store(&self) -> Option<&Arc<dyn TipAnchorStore>> {
        self.tip_anchor.as_ref()
    }

    /// Runs [`AuditWriter::verify_tip_anchor`] and returns the facts of the
    /// tip.
    ///
    /// The facts are taken after the drain. An anchor write that a drained row
    /// left owed is tried once more. [`VerifiedTipFacts::anchor_covers_tip`] is
    /// false when that fails too, or when the store no longer names this tip.
    /// An empty log without an anchor counts as covered, and so does an empty
    /// file after a rotation whose anchor names the handoff.
    ///
    /// # Errors
    ///
    /// - [`WriterError::TipAnchorUnavailable`] for a writer that was opened
    ///   without an anchor store or for a repair, a key rotation, a carrier
    ///   binding or an unfinished acknowledgement.
    /// - The errors of [`AuditWriter::verify_tip_anchor`].
    /// - [`WriterError::TipAnchorStore`] when the anchor cannot be read back.
    /// - [`WriterError::Hash`] when the tip hash does not decode.
    pub fn verified_tip_facts(&mut self) -> Result<VerifiedTipFacts, WriterError> {
        if !self.checked_open {
            return Err(WriterError::TipAnchorUnavailable);
        }
        self.verify_tip_anchor()?;
        self.tip_facts_after_verification()
    }

    /// Collects the facts. The caller must have verified the writer under the
    /// same guard.
    fn tip_facts_after_verification(&mut self) -> Result<VerifiedTipFacts, WriterError> {
        if !self.checked_open || self.carrier_binding || self.acknowledge_outbox {
            return Err(WriterError::TipAnchorUnavailable);
        }
        // A failure here is the lag that the facts report.
        if self.retry_tip_anchor_if_behind().is_err() {
            tracing::debug!(
                log = %basename_lossy_path(&self.path),
                "audit tip anchor still behind after the drain"
            );
        }
        let store = self
            .tip_anchor
            .clone()
            .ok_or(WriterError::TipAnchorUnavailable)?;
        let stored = store.load_anchor().map_err(WriterError::TipAnchorStore)?;
        let anchor_covers_tip = !self.anchor_behind()
            && match stored {
                None => self.entry_count == 0,
                Some(anchor) => {
                    anchor.tip_hash == self.last_hash
                        && (self.entry_count == 0
                            || (anchor.entry_count == self.entry_count
                                && anchor.end_offset == self.end_offset))
                }
            };
        Ok(VerifiedTipFacts {
            segment_start_hash: self.segment_start_hash,
            entry_count: self.entry_count,
            tip_hash: decode_hash(&self.last_hash).map_err(WriterError::Hash)?,
            log_path_sha256: super::tip_anchor::log_path_sha256(&self.path),
            anchor_covers_tip,
            entry_tags_in_force: self.entry_tags_in_force && self.entry_tag_key.is_some(),
        })
    }

    /// Accepts the active file as it stands and moves the anchor to its tip.
    ///
    /// This is [`AuditWriter::reanchor_acknowledging`] with
    /// [`ReanchorAcknowledgement::Rollback`] alone.
    ///
    /// # Errors
    ///
    /// The errors of [`AuditWriter::reanchor_acknowledging`].
    pub fn reanchor(&mut self) -> Result<ReanchorReport, WriterError> {
        self.reanchor_acknowledging(&[ReanchorAcknowledgement::Rollback])
    }

    /// Accepts the active file as it stands and records what the operator
    /// acknowledged.
    ///
    /// The writer comes from [`AuditWriter::open_for_reanchor`], because an
    /// ordinary open refuses the file. The file is replayed first, so a broken
    /// chain is refused and not accepted.
    ///
    /// # Order
    ///
    /// 1. A last row without its newline gets one, and the file is synced.
    /// 2. With entry tags in force, rows without a valid tag at its end get an
    ///    `audit_entries_quarantined` row directly after them.
    /// 3. The anchor moves to the tip, that row included.
    /// 4. A missing root sidecar is written.
    /// 5. The re-anchor counter grows by one.
    /// 6. Each other condition appends an `audit_tip_anchored` row, in the
    ///    given order.
    /// 7. The outbox drains. A refusal here leaves the repair in force and is
    ///    reported in [`ReanchorReport::outbox_refusal`].
    ///
    /// The anchor therefore covers synced bytes only. It covers the rows that
    /// step 2 finds only together with their quarantine row.
    ///
    /// A rerun after a failure starts again at step 1. It can raise the counter
    /// and append the `audit_tip_anchored` rows a second time.
    ///
    /// # Errors
    ///
    /// Nothing is written after these:
    ///
    /// - [`WriterError::TipAnchorUnavailable`] without an anchor store.
    /// - [`WriterError::Io`] of kind `InvalidInput` when `acknowledged` holds
    ///   no condition besides the unauthenticated tail. Every anchor move needs
    ///   a row with its reason.
    /// - The errors of [`Self::unauthenticated_tail_count`] when the file does not
    ///   replay.
    /// - [`WriterError::UnauthenticatedTailNotAcknowledged`] when rows without
    ///   a valid tag end the file and the list does not acknowledge them.
    /// - [`WriterError::UnauthenticatedHandoff`] when the last of them is a
    ///   rotation handoff. No row may follow it in its file.
    ///
    /// These can stop the repair part way:
    ///
    /// - [`WriterError::TipAnchorStore`] for the anchor or the counter.
    /// - The errors of the sync and of the appends.
    pub fn reanchor_acknowledging(
        &mut self,
        acknowledged: &[ReanchorAcknowledgement],
    ) -> Result<ReanchorReport, WriterError> {
        let store = self
            .tip_anchor
            .clone()
            .ok_or(WriterError::TipAnchorUnavailable)?;
        if acknowledged
            .iter()
            .all(|condition| *condition == ReanchorAcknowledgement::UnauthenticatedTail)
        {
            return Err(WriterError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a re-anchor needs at least one acknowledged condition beside the \
                 unauthenticated tail",
            )));
        }
        let previous = self.stored_tip_anchor()?;

        let mut scan = self.replay_active_file()?;
        let quarantined = self.unauthenticated_tail_of(&scan);
        if quarantined > 0 {
            if !acknowledged.contains(&ReanchorAcknowledgement::UnauthenticatedTail) {
                return Err(WriterError::UnauthenticatedTailNotAcknowledged { count: quarantined });
            }
            // The last row is one of the counted ones, so its handoff has no
            // valid tag. The quarantine row cannot follow it.
            if scan.last_handoff.is_some() {
                return Err(WriterError::UnauthenticatedHandoff {
                    line: scan.last_entry_line,
                });
            }
        }
        // The sync also covers a quarantine row that an earlier run wrote and
        // failed to sync, because this run appends no second one.
        scan.terminate_last_line(&self.file)?;
        self.sync_replayed_bytes()?;
        self.adopt_scan_state(&scan)?;
        // The row precedes the anchor, and no rotation separates it from the
        // rows it covers. A failure leaves either the old anchor, which an
        // ordinary open refuses, or an anchor that covers this row. The valid
        // tag of the row ends the tail, so a rerun counts nothing.
        if quarantined > 0 {
            self.append_with_rotation(
                AuditEntry::new_audit_entries_quarantined(
                    quarantined,
                    uuid::Uuid::new_v4().to_string(),
                ),
                false,
            )?;
        }
        // The appends write the anchor at best effort. This write must succeed.
        let repaired_count = self.entry_count;
        if repaired_count > 0 {
            let repaired = TipAnchor::new(repaired_count, self.last_hash.clone(), self.end_offset);
            store
                .store_anchor(&repaired)
                .map_err(WriterError::TipAnchorStore)?;
            if self.pending_tip_anchor.as_ref() == Some(&repaired) {
                self.pending_tip_anchor = None;
            }
        }
        // The operator accepted this file, so its root may be signed.
        self.repair_root_sidecar(scan.first_entry.as_ref())?;
        let reanchor_count = store
            .bump_reanchor_count()
            .map_err(WriterError::TipAnchorStore)?;

        // Each row moves the anchor on. The rows all record the count of the
        // repaired tip, because the refusal was about that.
        for acknowledgement in acknowledged {
            let (reason, previous_anchor) = match acknowledgement {
                ReanchorAcknowledgement::UnauthenticatedTail => continue,
                ReanchorAcknowledgement::Rollback => (
                    TipAnchorReason::RollbackAcknowledged,
                    previous.coordinates(),
                ),
                ReanchorAcknowledgement::BindingChange { previous_anchor } => {
                    (TipAnchorReason::BindingChanged, previous_anchor.clone())
                }
            };
            self.append_checked(AuditEntry::new_audit_tip_anchored(
                reason,
                repaired_count,
                previous_anchor,
                Some(reanchor_count),
                uuid::Uuid::new_v4().to_string(),
            ))?;
        }

        let (outbox_drained, outbox_refusal) = match self.drain_outbox() {
            Ok(drained) => (Some(drained), None),
            Err(e) => {
                let detail = audit_log_unusable_detail(&e).unwrap_or_else(|| e.to_string());
                tracing::warn!(
                    log = %basename_lossy_path(&self.path),
                    error = %e,
                    "audit reanchor: the repair stands, and the audit outbox could not be drained"
                );
                (None, Some(detail))
            }
        };

        // The rows moved the anchor past the repaired tip.
        let current = store.load_anchor().map_err(WriterError::TipAnchorStore)?;
        Ok(ReanchorReport {
            previous,
            current,
            reanchor_count,
            quarantined,
            outbox_drained,
            outbox_refusal,
        })
    }

    /// Counts the rows after the last one with a valid entry tag.
    ///
    /// All rows count when none has a valid tag. The result is zero without the
    /// audit key and for a log without entry tags. A re-anchor refuses a
    /// nonzero count until the operator acknowledges it.
    ///
    /// # Errors
    ///
    /// - [`WriterError::Io`], [`WriterError::EntryParse`],
    ///   [`WriterError::Hash`] or [`WriterError::ChainBrokenAtOpen`] when the file
    ///   does not replay.
    /// - [`WriterError::IntegrityViolation`] or
    ///   [`WriterError::RotationBridgeUnusable`] when the archives cannot be
    ///   listed or the newest one gives no start for the replay.
    pub fn unauthenticated_tail_count(&self) -> Result<u64, WriterError> {
        if self.entry_tag_key.is_none() || !self.entry_tags_in_force {
            return Ok(0);
        }
        let scan = self.replay_active_file()?;
        Ok(self.unauthenticated_tail_of(&scan))
    }

    fn unauthenticated_tail_of(&self, scan: &ChainScan) -> u64 {
        let in_force = self.entry_tags_in_force || scan.starts_entry_tags;
        if self.entry_tag_key.is_none() || !in_force {
            return 0;
        }
        scan.trailing_unauthenticated
    }

    /// Closes the outbox to keyed appends before the audit key changes.
    ///
    /// The call replaces the empty queue with a generation line that no key
    /// verifies. Until [`Self::switch_entry_tag_key`] publishes the line under
    /// the new key, every keyed append refuses. No process is then told that a
    /// row is queued which the next drain could not authenticate.
    ///
    /// The caller runs this after the open and before it stores the new key.
    /// After a crash in between, the next drain signs the line under the key
    /// that the keyring then holds, and the queue opens again.
    ///
    /// Without an audit key nothing is fenced, because no process can hold an
    /// old key.
    ///
    /// # Errors
    ///
    /// The caller must not change the key after any of them:
    ///
    /// - [`WriterError::Io`] of kind `InvalidInput` on a writer that does not
    ///   hold the outbox lock from [`AuditWriter::open_for_key_rotation`].
    ///   Nothing is read.
    /// - [`WriterError::TipAnchorUnavailable`] without an anchor store.
    /// - [`WriterError::OutboxUnusable`] when the queue still holds a row. No
    ///   fence is written.
    /// - [`WriterError::OutboxEvidenceUnusable`] when the consent evidence is
    ///   unusable.
    /// - The carrier refusals, and the errors of the store and the files.
    pub fn fence_outbox_for_key_change(&mut self) -> Result<(), WriterError> {
        if !matches!(
            self.carriers,
            HeldCarriers::Anchored {
                outbox: Some(_),
                ..
            }
        ) {
            return Err(WriterError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "only a key-rotation writer fences the outbox",
            )));
        }
        let store = self
            .tip_anchor
            .clone()
            .ok_or(WriterError::TipAnchorUnavailable)?;
        self.check_carrier_guards(store.as_ref())?;
        let batch = self.read_outbox(store.as_ref())?;
        let Some(key) = self.hmac_key.as_deref() else {
            super::outbox::read_owner_evidence(&self.path, store.as_ref(), &batch, None)?;
            return batch.check_generation(store.as_ref());
        };
        batch.fence_key_change(&self.path, store.as_ref(), key)?;
        self.check_carrier_guards(store.as_ref())?;
        self.read_outbox(store.as_ref())?
            .check_generation(store.as_ref())
    }

    /// Makes this writer sign and tag with the new audit key.
    ///
    /// The caller runs this after it stored `key`. The call then opens the
    /// outbox again under that key. Once entry tags are in force it appends
    /// `audit_entry_tags_rekeyed { cause: rotation }`. The tag of this row
    /// covers every earlier entry under the new key. `request_id` is that of
    /// the rotation.
    ///
    /// A first key leaves a queue without owner state as it is, because no
    /// process holds an older key.
    ///
    /// # Errors
    ///
    /// - [`WriterError::TipAnchorUnavailable`] without an anchor store. Nothing
    ///   changes.
    /// - The errors of the outbox and of the append. The writer already uses
    ///   the new key. The next drain signs a lone generation line, and the next
    ///   keyed open appends a missing rekey row.
    pub fn switch_entry_tag_key(
        &mut self,
        key: Zeroizing<[u8; 32]>,
        request_id: &str,
    ) -> Result<(), WriterError> {
        let Some(store) = self.tip_anchor.clone() else {
            return Err(WriterError::TipAnchorUnavailable);
        };
        let replaces_key = self.hmac_key.is_some();
        self.entry_tag_key = Some(derive_entry_tag_key(&key));
        self.hmac_key = Some(key.clone());
        self.check_carrier_guards(store.as_ref())?;
        let batch = self.read_outbox(store.as_ref())?;
        batch.recover_evidence_fence(&self.path, store.as_ref(), Some(&key), true)?;
        #[cfg(test)]
        if let Some(hook) = self.before_generation_resign.take()
            && hook()
        {
            return Err(WriterError::Io(io::Error::other(
                "test stop before the generation line is re-signed",
            )));
        }
        match batch.key_change_target(store.as_ref())? {
            Some(target) if replaces_key || target.owner_value().is_none() => {
                if let Some(owner) = target.owner_value() {
                    batch.check_generation(store.as_ref())?;
                    store.store_outbox_owner_state(batch.generation(), &owner)?;
                }
                batch.publish(&key, target.generation, store.as_ref())?;
            }
            _ => drop(batch),
        }
        self.check_carrier_guards(store.as_ref())?;
        self.read_outbox(store.as_ref())?
            .check_generation(store.as_ref())?;
        drop(key);
        if !self.entry_tags_in_force {
            return Ok(());
        }
        self.append_checked(AuditEntry::new_audit_entry_tags_rekeyed(
            EntryTagsRekeyCause::Rotation,
            request_id,
        ))
    }

    /// Whether the stored anchor disagrees with the active file.
    ///
    /// The call decides under this writer's lock and writes nothing. An absent
    /// anchor disagrees when [`PriorAnchoring::find`] shows that one was
    /// written, which is the rule of the writer's own refusal. A stored one is
    /// judged by [`super::verify::stored_anchor_disagrees_with_walk`].
    ///
    /// # Errors
    ///
    /// - [`WriterError::TipAnchorUnavailable`] without an anchor store.
    /// - [`WriterError::TipAnchorStore`] when the store cannot be read.
    /// - The errors of [`Self::unauthenticated_tail_count`].
    pub fn stored_anchor_disagrees(&self, binding: BindingHistory) -> Result<bool, WriterError> {
        let stored = self.stored_tip_anchor()?;
        let scan = self.replay_active_file()?;
        if stored == StoredTipAnchor::Absent {
            return Ok(PriorAnchoring::find(
                binding,
                &self.path,
                scan.entry_count,
                scan.holds_anchoring_row,
            )
            .is_some());
        }
        let tip = super::verify::VerifiedTip {
            entry_count: scan.entry_count,
            tip_hash: scan.last_hash,
            end_offset: scan.end_offset,
            holds_anchoring_row: scan.holds_anchoring_row,
        };
        Ok(super::verify::stored_anchor_disagrees_with_walk(
            &self.path,
            &stored,
            Some(&tip),
        )?)
    }

    /// Returns what the store holds, without a comparison with the file.
    ///
    /// A value that does not parse is [`StoredTipAnchor::Unusable`] and not an
    /// error, so that a re-anchor can replace it. [`TipAnchorStore::load_anchor`]
    /// refuses on it.
    fn stored_tip_anchor(&self) -> Result<StoredTipAnchor, WriterError> {
        let store = self
            .tip_anchor
            .as_ref()
            .ok_or(WriterError::TipAnchorUnavailable)?;
        // A failed read is an error of the store and not an unusable value.
        let raw = store.load_raw().map_err(WriterError::TipAnchorStore)?;
        Ok(StoredTipAnchor::from_raw(raw.as_deref()))
    }

    /// The hash that the first row of the active file must chain from.
    ///
    /// Every replay from byte 0 uses it. The zero block fits only the first
    /// file of a chain, so a fixed zero seed would read each later file as
    /// broken.
    fn chain_seed(&self) -> Result<ChainSeed, WriterError> {
        initial_chain_seed(&self.path)
    }

    /// Replays the active file from byte 0 and checks the entry tags with the
    /// key.
    ///
    /// A handoff that carries `entry_tags` counts as earlier anchoring.
    fn replay_active_file(&self) -> Result<ChainScan, WriterError> {
        let seed = self.chain_seed()?;
        let tags = self
            .entry_tag_key
            .as_ref()
            .map(|key| ScanTags::with_seed(key, &seed));
        let mut scan = read_and_verify_entry_chain(&self.file, 0, &seed.hash, tags.as_ref())?;
        scan.holds_anchoring_row |= seed.entry_tags;
        Ok(scan)
    }

    /// Brings the anchor and the active file into agreement, or refuses.
    ///
    /// An unsettled write is cleared only after a sync and
    /// [`Self::settle_root_sidecar`]. Without an anchor store nothing is checked,
    /// and the next append settles it.
    fn reconcile_tip_anchor(&mut self) -> Result<Reconciled, WriterError> {
        let reconciled = self.reconcile_with_store()?;
        if reconciled.outcome == AnchorOutcome::NotAnchored {
            return Ok(reconciled);
        }
        if self.unsettled_write.is_some() {
            self.sync_replayed_bytes()?;
        }
        self.settle_root_sidecar(reconciled.outcome)?;
        self.unsettled_write = None;
        Ok(reconciled)
    }

    /// Syncs the file before an anchor covers bytes that a replay accepted, or a
    /// row chains from them.
    ///
    /// The bytes can come from a write whose sync failed. When this sync fails
    /// too, the caller must store no anchor, and
    /// [`Self::require_anchor_current`] refuses.
    fn sync_replayed_bytes(&mut self) -> Result<(), WriterError> {
        #[cfg(test)]
        if self.fail_replay_sync {
            self.unsettled_write = Some(io::ErrorKind::Other);
            return Err(WriterError::Io(io::Error::other(
                "test fault: sync_data failed before an anchor of replayed bytes",
            )));
        }
        if let Err(e) = self.file.sync_data() {
            self.unsettled_write = Some(e.kind());
            return Err(WriterError::Io(e));
        }
        Ok(())
    }

    /// Writes a missing root sidecar of a keyed file with entries when the anchor
    /// check proved the file.
    ///
    /// While a write is unsettled, the sidecar of such a file must also verify,
    /// because the failed row can be the first of its file.
    ///
    /// Without that proof, as after an adoption, nothing is written and an
    /// existing sidecar is not checked. A missing one refuses while a write is
    /// unsettled, and the next open can repair it.
    ///
    /// A failed rotation can leave the sidecar under the archive name of the
    /// pending handoff, where the retried rotation expects it. One that verifies
    /// there counts, and one that does not refuses.
    fn settle_root_sidecar(&mut self, outcome: AnchorOutcome) -> Result<(), WriterError> {
        let Some(key) = self.hmac_key.clone() else {
            return Ok(());
        };
        if self.entry_count == 0 {
            return Ok(());
        }
        let missing = !carriers::entry_exists(&hmac_sidecar_path(&self.path))?;
        let unsettled = self.unsettled_write.is_some();
        if !missing && !unsettled {
            return Ok(());
        }
        let refusal = |unsettled: bool| {
            if unsettled {
                Err(WriterError::IntegrityViolation(
                    super::verify::VerifyError::HmacSidecarMissing {
                        file: basename_lossy_path(&self.path),
                    },
                ))
            } else {
                Ok(())
            }
        };
        if !outcome.proved_the_file() {
            return refusal(unsettled && missing);
        }
        let scan = self.replay_active_file()?;
        let Some(root) = scan
            .first_entry
            .as_ref()
            .filter(|_| scan.end_offset == self.end_offset && scan.last_hash == self.last_hash)
        else {
            return refusal(unsettled);
        };
        if missing {
            if let Some(pending) = &self.pending_handoff
                && moved_root_sidecar_verifies(
                    &self.path.with_file_name(&pending.archive_name),
                    &key,
                    &root.entry,
                )?
            {
                return Ok(());
            }
            self.repair_root_sidecar(Some(root))?;
        }
        if unsettled {
            let body = root
                .entry
                .canonical_json_body()
                .map_err(WriterError::Serialise)?;
            super::verify::verify_root_sidecar(&self.path, &key, &body)?;
        }
        Ok(())
    }

    /// Compares the file at the path with the stored anchor.
    ///
    /// The length comes from the path and every other read from the held
    /// handle. The identity check before them proves that both are one file.
    fn reconcile_with_store(&mut self) -> Result<Reconciled, WriterError> {
        let Some(store) = self.tip_anchor.clone() else {
            return Ok(Reconciled::of(AnchorOutcome::NotAnchored, 0, 0));
        };
        // The handle is on the archive now. A replacement refusal would send
        // the operator to `audit reanchor`, which cannot repair this state.
        if let Some(archive) = &self.partial_rotation_archive {
            return Err(archive.refusal());
        }
        let mut anchor = store.load_anchor().map_err(WriterError::TipAnchorStore)?;
        self.refuse_if_replaced(anchor.as_ref())?;
        if self.anchor_behind() {
            // The owed value names a durable row, so it can be written before
            // the file is judged. The growth check would refuse the bytes of an
            // unsettled write.
            if self.unsettled_write.is_some() {
                self.retry_tip_anchor_if_behind()?;
            } else {
                self.require_anchor_current()?;
            }
            anchor = store.load_anchor().map_err(WriterError::TipAnchorStore)?;
        }
        let len = fs::metadata(&self.path)?.len();

        let Some(anchor) = anchor else {
            return self.adopt_tip_anchor(store.as_ref(), len);
        };

        // The common case needs no replay and no directory listing.
        let intact = entry_is_intact_at(&self.file, anchor.end_offset, &anchor.tip_hash)?;
        if intact && len == anchor.end_offset {
            if !entry_ends_exactly_at(&self.file, anchor.end_offset, &anchor.tip_hash)? {
                return Err(self.tip_anchor_mismatch(&anchor, len, LOG_ENTRY_END_REASON));
            }
            // The counters come from a replay from byte 0 and from the writer's
            // own appends, so they count the entries before the offset.
            if self.end_offset != anchor.end_offset || self.entry_count != anchor.entry_count {
                return Err(self.tip_anchor_mismatch(&anchor, len, LOG_COUNT_REASON));
            }
            let anchor = if byte_before(&self.file, len)? == b'\n' {
                anchor
            } else {
                self.terminate_anchored_row(store.as_ref(), &anchor)?
            };
            self.end_offset = anchor.end_offset;
            self.checked_len = anchor.end_offset;
            self.is_new_file = false;
            self.last_hash.clone_from(&anchor.tip_hash);
            return Ok(Reconciled::of(
                AnchorOutcome::Current,
                anchor.entry_count,
                0,
            ));
        }

        // A rotation leaves the anchor on the handoff until the new file gets
        // its first row. Only the rotation writes that value. A handoff that
        // someone appends to a copy has another hash.
        //
        // The length comparison must come later, because the count and the
        // offset of such an anchor describe the archive.
        if self.anchor_names_the_rotation_handoff(&anchor)? {
            return self.adopt_rotated_file(store.as_ref(), &anchor, len);
        }

        if len < anchor.end_offset {
            return Err(self.tip_anchor_mismatch(&anchor, len, LOG_SHORTER_REASON));
        }
        if !intact {
            return Err(self.tip_anchor_mismatch(&anchor, len, LOG_ENTRY_CHANGED_REASON));
        }
        if !entry_ends_exactly_at(&self.file, anchor.end_offset, &anchor.tip_hash)? {
            return Err(self.tip_anchor_mismatch(&anchor, len, LOG_ENTRY_END_REASON));
        }

        let tags = self.entry_tag_key.as_ref().map(ScanTags::new);
        let mut tail = read_and_verify_entry_chain(
            &self.file,
            anchor.end_offset,
            &anchor.tip_hash,
            tags.as_ref(),
        )?;
        // Once tags are in force, only a valid tag shows that a row past the
        // anchor comes from a writer with the key. The tail can put tags in
        // force itself, for example through a boundary row whose sync failed.
        if tail
            .unauthenticated_in_force(self.entry_tags_in_force)
            .is_some()
        {
            return Err(self.tip_anchor_mismatch(&anchor, len, LOG_UNAUTHENTICATED_TAIL_REASON));
        }
        // The counters end either at the anchored offset or, after a replay at
        // open, at the end of the tail.
        let prefix_count = if self.end_offset == anchor.end_offset {
            Some(self.entry_count)
        } else if self.end_offset == tail.end_offset {
            self.entry_count.checked_sub(tail.entry_count)
        } else {
            None
        };
        if prefix_count != Some(anchor.entry_count) {
            return Err(self.tip_anchor_mismatch(&anchor, len, LOG_COUNT_REASON));
        }
        // The advanced anchor covers the tail, so the tail is terminated and
        // synced first. A failed sync stores nothing.
        tail.terminate_last_line(&self.file)?;
        self.sync_replayed_bytes()?;
        let advanced = TipAnchor::new(
            anchor.entry_count.saturating_add(tail.entry_count),
            tail.last_hash.clone(),
            tail.end_offset,
        );
        // The tail can end on a handoff whose sync failed after its bytes
        // landed.
        if tail.entry_count > 0 {
            self.pending_handoff = PendingHandoff::from_scan(&self.path, &tail)?;
        }
        self.entry_count = advanced.entry_count;
        self.end_offset = advanced.end_offset;
        self.checked_len = tail.checked_len;
        self.is_new_file = false;
        self.last_hash.clone_from(&advanced.tip_hash);
        self.entry_tags_in_force |= tail.starts_entry_tags;
        store
            .store_anchor(&advanced)
            .map_err(WriterError::TipAnchorStore)?;
        Ok(Reconciled::of(
            AnchorOutcome::Advanced,
            anchor.entry_count,
            tail.entry_count,
        ))
    }

    /// Writes the newline that the anchored last row lacks, and returns the
    /// anchor moved past it.
    ///
    /// Only an anchor stored at the end of an unterminated row names such a tip.
    /// The caller must have proved the row with [`entry_ends_exactly_at`].
    ///
    /// # Errors
    ///
    /// [`WriterError::Io`] and [`WriterError::TipAnchorStore`] when a write
    /// fails. A newline without the moved anchor makes every later open refuse
    /// until `audit reanchor` runs.
    fn terminate_anchored_row(
        &mut self,
        store: &dyn TipAnchorStore,
        anchor: &TipAnchor,
    ) -> Result<TipAnchor, WriterError> {
        self.file.write_all(b"\n")?;
        self.sync_replayed_bytes()?;
        let terminated = TipAnchor::new(
            anchor.entry_count,
            anchor.tip_hash.clone(),
            anchor.end_offset + 1,
        );
        store
            .store_anchor(&terminated)
            .map_err(WriterError::TipAnchorStore)?;
        Ok(terminated)
    }

    /// Whether the anchor names the handoff of the newest archive.
    ///
    /// Only the hash is compared, because the count and the offset describe the
    /// archive. A log without an archive gives the zero block, which is the
    /// hash of no entry.
    fn anchor_names_the_rotation_handoff(&self, anchor: &TipAnchor) -> Result<bool, WriterError> {
        Ok(self.chain_seed()?.hash == anchor.tip_hash)
    }

    /// Moves the anchor onto the file that a completed rotation left at the
    /// path.
    ///
    /// No `audit_tip_anchored` row is written, because the anchor stays on the
    /// chain that it already covered. Every row of the new file lies past the
    /// handoff. Once tags are in force, one without a valid tag refuses, and
    /// the state and the anchor stay unchanged.
    ///
    /// The anchor names nothing in the new file, so this step accepts any
    /// prefix of it that chains from the handoff.
    fn adopt_rotated_file(
        &mut self,
        store: &dyn TipAnchorStore,
        anchor: &TipAnchor,
        len: u64,
    ) -> Result<Reconciled, WriterError> {
        let mut scan = self.replay_active_file()?;
        if scan
            .unauthenticated_in_force(self.entry_tags_in_force)
            .is_some()
        {
            return Err(self.tip_anchor_mismatch(anchor, len, LOG_UNAUTHENTICATED_TAIL_REASON));
        }
        scan.terminate_last_line(&self.file)?;
        if scan.entry_count > 0 {
            self.sync_replayed_bytes()?;
        }
        self.adopt_scan_state(&scan)?;
        if scan.entry_count > 0 {
            let rotated = TipAnchor::new(scan.entry_count, scan.last_hash.clone(), scan.end_offset);
            store
                .store_anchor(&rotated)
                .map_err(WriterError::TipAnchorStore)?;
        }
        // An empty file has no entry to name, so the anchor stays on the
        // handoff.
        Ok(Reconciled::of(
            AnchorOutcome::RotationCompleted,
            anchor.entry_count,
            scan.entry_count,
        ))
    }

    /// Adopts the tip of a file without an anchor.
    ///
    /// The whole file must replay. A log that [`PriorAnchoring::find`] shows
    /// was anchored before is refused: its anchor was deleted, and an adoption
    /// would accept whatever was removed with it. Any other log is adopted, so
    /// a profile can create its audit key after it wrote rows without one.
    fn adopt_tip_anchor(
        &mut self,
        store: &dyn TipAnchorStore,
        len: u64,
    ) -> Result<Reconciled, WriterError> {
        if len == 0 {
            self.refuse_if_anchored_before(0, false, len)?;
            // An anchor names an entry, so the store stays empty.
            self.entry_count = 0;
            self.end_offset = 0;
            self.checked_len = 0;
            return Ok(Reconciled::of(AnchorOutcome::AdoptedEmpty, 0, 0));
        }

        let mut scan = self.replay_active_file()?;
        self.refuse_if_anchored_before(scan.entry_count, scan.holds_anchoring_row, len)?;
        scan.terminate_last_line(&self.file)?;
        if scan.entry_count == 0 {
            // Blank lines alone hold no entry an anchor could name.
            self.adopt_scan_state(&scan)?;
            return Ok(Reconciled::of(AnchorOutcome::AdoptedEmpty, 0, 0));
        }
        self.sync_replayed_bytes()?;
        let adopted = TipAnchor::new(scan.entry_count, scan.last_hash.clone(), scan.end_offset);
        self.adopt_scan_state(&scan)?;
        store
            .store_anchor(&adopted)
            .map_err(WriterError::TipAnchorStore)?;
        Ok(Reconciled::of(
            AnchorOutcome::AdoptedExisting,
            0,
            adopted.entry_count,
        ))
    }

    /// Refuses a missing anchor when the log shows that one was written.
    fn refuse_if_anchored_before(
        &self,
        entry_count: u64,
        holds_anchoring_row: bool,
        len: u64,
    ) -> Result<(), WriterError> {
        match PriorAnchoring::find(self.binding, &self.path, entry_count, holds_anchoring_row) {
            None => Ok(()),
            Some(evidence) => Err(WriterError::TipAnchorMissing {
                evidence,
                entry_count,
                actual_len: len,
            }),
        }
    }

    /// Takes the result of a full replay as the writer's state.
    ///
    /// # Errors
    ///
    /// The errors of [`PendingHandoff::from_scan`]. The state is unchanged
    /// then.
    fn adopt_scan_state(&mut self, scan: &ChainScan) -> Result<(), WriterError> {
        let pending_handoff = PendingHandoff::from_scan(&self.path, scan)?;
        self.entry_count = scan.entry_count;
        self.end_offset = scan.end_offset;
        self.checked_len = scan.checked_len;
        self.is_new_file = scan.entry_count == 0;
        if scan.entry_count > 0 {
            self.last_hash.clone_from(&scan.last_hash);
        }
        self.pending_handoff = pending_handoff;
        self.entry_tags_in_force |= scan.starts_entry_tags;
        Ok(())
    }

    /// Refuses when the path no longer names the file that this writer holds.
    ///
    /// After a rename over the log, the handle stays on the old file and its
    /// tail still matches the anchor. New rows would land in a file that no
    /// path names and be lost. The check therefore compares the identity of the
    /// file at the path with the handle. A missing file counts as replaced.
    ///
    /// The refusal latches the writer. The new file is never adopted here: the
    /// next open checks it against the anchor.
    fn refuse_if_replaced(&mut self, anchor: Option<&TipAnchor>) -> Result<(), WriterError> {
        if let Some(reason) = self.log_diverged {
            return Err(self.diverged_error(anchor, reason));
        }
        let held = same_file::Handle::from_file(self.file.try_clone()?)?;
        let path_handle = {
            #[cfg(any(test, feature = "test-helpers"))]
            {
                self.path_handle_for_identity_check(|| same_file::Handle::from_path(&self.path))
            }
            #[cfg(not(any(test, feature = "test-helpers")))]
            {
                same_file::Handle::from_path(&self.path)
            }
        };
        let replaced = match path_handle {
            Ok(at_path) => at_path != held,
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(e) => return Err(WriterError::Io(e)),
        };
        if !replaced {
            return Ok(());
        }
        Err(self.latch(anchor, LOG_REPLACED_REASON))
    }

    #[cfg(any(test, feature = "test-helpers"))]
    fn path_handle_for_identity_check(
        &self,
        lookup: impl FnOnce() -> io::Result<same_file::Handle>,
    ) -> io::Result<same_file::Handle> {
        if let Some(kind) = self.fail_path_identity_check {
            return Err(io::Error::new(
                kind,
                "test fault: audit path identity check failed",
            ));
        }
        lookup()
    }

    /// Refuses an append when the file is not as this writer left it.
    ///
    /// The check covers another file at the path, a shorter or longer file, and
    /// a changed last row. A row appended to any of them would chain from a tip
    /// that the file does not hold. The compared length includes blank lines
    /// that the replay accepted.
    ///
    /// A refusal latches the writer, also when the file grew only by its own
    /// failed write. A reconciliation could still take those bytes in, but the
    /// refused row would then be missing from a log that every open accepts.
    ///
    /// A writer without an anchor store skips the check. The keyring is not
    /// read here.
    fn refuse_if_log_moved_on_append(&mut self) -> Result<(), WriterError> {
        if self.tip_anchor.is_none() {
            return Ok(());
        }
        self.refuse_if_replaced(None)?;
        let len = fs::metadata(&self.path)?.len();
        if len != self.checked_len {
            let reason = if len < self.checked_len {
                LOG_TRUNCATED_REASON
            } else {
                LOG_GREW_REASON
            };
            return Err(self.latch(None, reason));
        }
        if self.entry_count > 0
            && !entry_is_intact_at(&self.file, self.end_offset, &self.last_hash)?
        {
            return Err(self.latch(None, LOG_TIP_REWRITTEN_REASON));
        }
        Ok(())
    }

    /// Makes the writer refuse from now on with `reason`. See
    /// [`Self::log_diverged`].
    fn latch(&mut self, anchor: Option<&TipAnchor>, reason: &'static str) -> WriterError {
        self.log_diverged = Some(reason);
        self.diverged_error(anchor, reason)
    }

    /// Builds the refusal of a log that is no longer the writer's.
    ///
    /// It names the anchor's coordinates, or the writer's own counters without
    /// an anchor. A missing file reports a length of zero.
    fn diverged_error(&self, anchor: Option<&TipAnchor>, reason: &'static str) -> WriterError {
        let (expected_count, expected_offset) = anchor
            .map_or((self.entry_count, self.end_offset), |anchor| {
                (anchor.entry_count, anchor.end_offset)
            });
        let actual_len = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        self.warn_and_mismatch(expected_count, expected_offset, actual_len, reason)
    }

    fn tip_anchor_mismatch(
        &self,
        anchor: &TipAnchor,
        actual_len: u64,
        reason: &'static str,
    ) -> WriterError {
        self.warn_and_mismatch(anchor.entry_count, anchor.end_offset, actual_len, reason)
    }

    fn warn_and_mismatch(
        &self,
        expected_count: u64,
        expected_offset: u64,
        actual_len: u64,
        reason: &'static str,
    ) -> WriterError {
        tracing::warn!(
            log = %basename_lossy_path(&self.path),
            expected_count,
            expected_offset,
            actual_len,
            reason,
            "audit tip anchor mismatch; refusing"
        );
        WriterError::TipAnchorMismatch {
            expected_count,
            expected_offset,
            actual_len,
            reason,
        }
    }

    /// Writes `anchor`, tries once more on failure, and keeps it owed after
    /// that.
    ///
    /// The caller goes on in any case, because the row is already durable or
    /// was refused. The owed value is lost when the process ends. The next open
    /// then takes the rows past the older anchor in, except when the outage
    /// covered a whole rotation. That log refuses until `audit reanchor` runs.
    /// Between the exit and that open, a rollback to the older anchor removes
    /// the rows past it unnoticed.
    fn store_tip_anchor_best_effort(&mut self, anchor: &TipAnchor) {
        #[cfg(test)]
        if self.skip_tip_anchor_write {
            return;
        }
        let Some(store) = self.tip_anchor.clone() else {
            return;
        };
        match store
            .store_anchor(anchor)
            .or_else(|_| store.store_anchor(anchor))
        {
            Ok(()) => self.pending_tip_anchor = None,
            Err(e) => {
                self.pending_tip_anchor = Some(anchor.clone());
                tracing::warn!(
                    log = %basename_lossy_path(&self.path),
                    error = %e,
                    "audit tip anchor write failed twice; repair is owed"
                );
            }
        }
    }

    /// Anchors the row that a refused append owed, so the refusal outlives the
    /// process.
    ///
    /// The action behind the row can already have happened. A refusal in memory
    /// alone would end with a restart, and a copy of the log at the path would
    /// then be accepted without the row. The anchor names the owed row, which no
    /// file at the path holds. Each open refuses until an operator runs
    /// `audit reanchor --acknowledge-rollback`, whose row records the replaced
    /// anchor.
    ///
    /// The write is best effort. When the keyring rejects it, the refusal ends
    /// with the process. It also does not protect against someone who restores
    /// the keyring storage together with the log.
    fn anchor_the_refused_row(&mut self, entry: &mut AuditEntry) {
        if entry.truncate_arg_keys_if_needed().is_err() {
            return;
        }
        entry.previous_entry_hash.clone_from(&self.last_hash);
        let Ok(hash) = compute_entry_hash_streamed(entry, &self.last_hash) else {
            return;
        };
        let Ok(tag) = self.entry_tag_for(&hash) else {
            return;
        };
        entry.entry_tag = tag;
        let Ok(json) = serde_json::to_vec(entry) else {
            return;
        };
        let owed_end = self
            .end_offset
            .saturating_add(json.len() as u64)
            .saturating_add(1);
        let owed = TipAnchor::new(self.entry_count.saturating_add(1), hash, owed_end);
        self.store_tip_anchor_best_effort(&owed);
        self.owed_row_anchored = !self.anchor_behind();
    }

    /// The offset after the row that was just appended and synced, read from
    /// the file.
    ///
    /// The previous offset plus the row length can be too small, because a
    /// replay accepts blank lines after the last entry. Such an offset would
    /// point into a row, and the next open would report a rollback. The append
    /// mode and the writer lock put the new row at the end of the file.
    fn entry_end_offset(&mut self) -> Result<u64, WriterError> {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_end_offset_read) {
            return Err(WriterError::Io(io::Error::other(
                "test fault: the end offset could not be read",
            )));
        }
        Ok(self.file.metadata()?.len())
    }

    fn anchor_behind(&self) -> bool {
        self.pending_tip_anchor.is_some()
    }

    /// Writes the owed anchor value, if there is one.
    ///
    /// # Errors
    ///
    /// [`WriterError::TipAnchorStore`] when the store rejects it. The value
    /// stays owed.
    fn retry_tip_anchor_if_behind(&mut self) -> Result<(), WriterError> {
        let Some(anchor) = self.pending_tip_anchor.clone() else {
            return Ok(());
        };
        let store = self
            .tip_anchor
            .clone()
            .ok_or(WriterError::TipAnchorUnavailable)?;
        store
            .store_anchor(&anchor)
            .map_err(WriterError::TipAnchorStore)?;
        self.pending_tip_anchor = None;
        Ok(())
    }

    /// Drains the outbox of a draining writer, then records an adoption.
    ///
    /// The adoption row is attempted even when the drain refuses. The anchor is
    /// already in force, so no later acquisition would record it. `entry_count`
    /// is the adopted count from before the drain.
    ///
    /// # Errors
    ///
    /// The errors of [`AuditWriter::drain_outbox`].
    fn drain_then_record_adoption(
        &mut self,
        outcome: AnchorOutcome,
        entry_count: u64,
    ) -> Result<(), WriterError> {
        if self.drains
            && !self.acknowledge_outbox
            && !self.carrier_binding
            && let Err(refusal) = self.drain_outbox()
        {
            self.record_adoption(outcome, entry_count);
            return Err(refusal);
        }
        self.record_adoption(outcome, entry_count);
        Ok(())
    }

    /// Appends the `audit_tip_anchored` row of an adoption.
    ///
    /// A failure is logged only. The anchor already protects the log, and a
    /// refusal would take it offline for a missing note.
    fn record_adoption(&mut self, outcome: AnchorOutcome, entry_count: u64) {
        if outcome != AnchorOutcome::AdoptedExisting {
            return;
        }
        if let Err(e) = self.append_checked(adoption_row(entry_count)) {
            tracing::warn!(
                log = %basename_lossy_path(&self.path),
                error = %e,
                "audit tip anchor adopted but the adoption row could not be appended"
            );
        }
    }

    /// Whether the active file holds a row and reached the rotation threshold.
    ///
    /// Blank lines alone never rotate, because the handoff would then be the
    /// first row of its file, which the root tag covers.
    ///
    /// Returns [`WriterError::Io`] if file metadata cannot be read.
    fn needs_rotation(&self) -> Result<bool, WriterError> {
        if self.entry_count == 0 {
            return Ok(false);
        }
        let meta = self.file.metadata()?;
        #[cfg(any(test, feature = "test-helpers"))]
        let threshold = super::rotation::test_seam::rotation_threshold_for(&self.path)
            .unwrap_or(ROTATION_THRESHOLD_BYTES);
        #[cfg(not(any(test, feature = "test-helpers")))]
        let threshold = ROTATION_THRESHOLD_BYTES;
        Ok(meta.len() >= threshold)
    }

    /// Turns the active file into an archive and starts a new one.
    ///
    /// The order is: handoff row, rename of the root sidecar, rename of the
    /// log, new active file, prune.
    ///
    /// # After a crash or a failure
    ///
    /// - A crash during the handoff write can leave a torn line. A new open
    ///   refuses it.
    /// - A synced handoff stays pending until both renames succeed. The next
    ///   append tries them again under the same name. So does an ordinary keyed
    ///   open while the sidecar is in place. `audit verify` reports the state
    ///   until then.
    /// - A crash between the renames leaves a root sidecar without its archive.
    ///   So does a failed second rename when the sidecar cannot be renamed back.
    ///   A new open refuses that state, so only a writer that is still open can
    ///   retry. Without one, an operator must repair the directory.
    /// - After the renames without a new file, this writer refuses with
    ///   [`WriterError::PartialRotation`]. The next open creates the file and
    ///   chains it from the handoff.
    ///
    /// # Errors
    ///
    /// - [`WriterError::RotationBridgeUnusable`] when no archive name is free or
    ///   the name is taken. No file is renamed.
    /// - [`WriterError::PartialRotation`] when the new file cannot be created.
    /// - [`WriterError::Io`], [`WriterError::Serialise`], [`WriterError::Hash`]
    ///   and [`WriterError::IntegrityViolation`] for the other steps. A failed
    ///   prune is logged only.
    fn rotate(&mut self) -> Result<(), WriterError> {
        let stem = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("audit.jsonl");
        let retried = self.pending_handoff.is_some();
        // A pending handoff already names the archive. A second one would leave
        // the first inside its file.
        let (rotated_name, handoff_hash) = match &self.pending_handoff {
            Some(pending) => (pending.archive_name.clone(), pending.hash.clone()),
            None => {
                let rotated_name = self.next_archive_name(stem)?;
                let handoff_hash = self.append_rotation_handoff(&rotated_name)?;
                (rotated_name, handoff_hash)
            }
        };
        // Decoded before the renames, so a failure renames no file.
        let segment_start_hash = decode_hash(&handoff_hash).map_err(WriterError::Hash)?;
        let rotated_path = self.path.with_file_name(&rotated_name);
        self.archive_active_file(&rotated_path, &rotated_name, retried)?;
        self.finish_rotation(
            &rotated_path,
            &rotated_name,
            handoff_hash,
            segment_start_hash,
        )
    }

    /// Renames the root sidecar, if there is one, and then the active file to the
    /// names of the archive.
    ///
    /// When the second rename fails, the sidecar is renamed back, so the next
    /// attempt finds both files. When that fails too, the sidecar stays under
    /// the name of the archive. A `retried` rotation of a keyed log therefore
    /// verifies a sidecar there when the active path has none.
    ///
    /// # Errors
    ///
    /// - [`WriterError::RotationBridgeUnusable`] when a name is taken.
    /// - [`WriterError::IntegrityViolation`] when the sidecar under the name of
    ///   the archive does not verify.
    /// - [`WriterError::Io`] with the first failure of a rename.
    /// - The errors of the replay.
    fn archive_active_file(
        &mut self,
        rotated_path: &Path,
        rotated_name: &str,
        retried: bool,
    ) -> Result<(), WriterError> {
        let active_hmac_sidecar = hmac_sidecar_path(&self.path);
        let rotated_hmac_sidecar = hmac_sidecar_path(rotated_path);
        refuse_taken_rotation_target(rotated_path, rotated_name)?;
        let moves_sidecar = carriers::entry_exists(&active_hmac_sidecar)?;
        if moves_sidecar {
            refuse_taken_rotation_target(&rotated_hmac_sidecar, rotated_name)?;
        } else if retried
            && let Some(key) = &self.hmac_key
            && let Some(root) = self.replay_active_file()?.first_entry
        {
            // A file with a sidecar under neither name rotates without one.
            moved_root_sidecar_verifies(rotated_path, key, &root.entry)?;
        }

        #[cfg(test)]
        if self.rotation_renames_to_fail > 0 {
            self.rotation_renames_to_fail -= 1;
            return Err(WriterError::Io(io::Error::other(
                "test fault: rotation rename failed",
            )));
        }

        if moves_sidecar {
            fs::rename(&active_hmac_sidecar, &rotated_hmac_sidecar)?;
        }
        #[cfg(test)]
        if let Some(hook) = self.between_rotation_renames.take() {
            hook(rotated_path);
        }
        if let Err(e) = fs::rename(&self.path, rotated_path) {
            if moves_sidecar
                && let Err(way_back) = fs::rename(&rotated_hmac_sidecar, &active_hmac_sidecar)
            {
                tracing::warn!(
                    log = %basename_lossy_path(&self.path),
                    sidecar = %basename_lossy_path(&rotated_hmac_sidecar),
                    error = %way_back,
                    "audit log rotation failed and its chain-root sidecar could not be renamed \
                     back; the next rotation attempt of this process uses it where it is"
                );
            }
            return Err(WriterError::Io(e));
        }
        #[cfg(test)]
        if let Some(hook) = self.after_rotation_rename.take() {
            hook(rotated_path);
        }
        Ok(())
    }

    /// Picks the archive name of the next rotation.
    ///
    /// The name sorts after every archive of the log even when the clock was
    /// set back, because the prune, the open and `audit verify` read the
    /// archives in name order. No archive or sidecar may have the name yet,
    /// since a rename replaces its target.
    ///
    /// # Errors
    ///
    /// - [`WriterError::RotationBridgeUnusable`] when the name is taken, or
    ///   with [`ARCHIVE_NAMES_EXHAUSTED_REASON`] when no later name exists.
    /// - [`WriterError::IntegrityViolation`] when the archives cannot be
    ///   listed.
    /// - [`WriterError::Io`] when a name cannot be checked.
    fn next_archive_name(&self, stem: &str) -> Result<String, WriterError> {
        let chain = super::verify::collect_file_chain(&self.path)?;
        let newest = chain
            .len()
            .checked_sub(2)
            .and_then(|idx| chain.get(idx))
            .map(|archive| basename_lossy_path(archive));
        let newest_suffix = newest
            .as_deref()
            .and_then(|name| name.strip_prefix(stem))
            .and_then(|rest| rest.strip_prefix('.'));
        let Some(suffix) = next_archive_suffix(&self.archive_clock(), newest_suffix) else {
            return Err(WriterError::RotationBridgeUnusable {
                archive_name: newest.unwrap_or_default(),
                reason: ARCHIVE_NAMES_EXHAUSTED_REASON,
            });
        };
        let name = format!("{stem}.{suffix}");
        let archive = self.path.with_file_name(&name);
        refuse_taken_rotation_target(&archive, &name)?;
        refuse_taken_rotation_target(&hmac_sidecar_path(&archive), &name)?;
        Ok(name)
    }

    fn archive_clock(&self) -> String {
        #[cfg(test)]
        if let Some(now) = &self.archive_clock {
            return now.clone();
        }
        compact_timestamp()
    }

    /// Appends the handoff row, moves the anchor onto it and returns its hash.
    ///
    /// Once its bytes can be in the file, no row may chain from the entry
    /// before it. A failed write is therefore kept as unsettled until the
    /// counters include the handoff. A writer without an anchor store settles
    /// the file at its next append. An anchored writer does so in its next
    /// [`Self::verify_tip_anchor`], and an append before that refuses the
    /// longer file and latches the writer.
    fn append_rotation_handoff(&mut self, rotated_name: &str) -> Result<String, WriterError> {
        let mut handoff = AuditEntry::new_rotation_handoff(
            // The archive's own name, which `audit verify` compares with the
            // file.
            rotated_name,
            uuid::Uuid::new_v4().to_string(),
            // The flag tells the next file that tags are in force, also after a
            // prune.
            self.entry_tags_in_force,
        );
        handoff.previous_entry_hash = self.last_hash.clone();
        handoff
            .truncate_arg_keys_if_needed()
            .map_err(WriterError::Serialise)?;
        let handoff_hash = compute_entry_hash_streamed(&handoff, &self.last_hash)?;
        handoff.entry_tag = self.entry_tag_for(&handoff_hash)?;

        let json = serde_json::to_vec(&handoff).map_err(WriterError::Serialise)?;
        let mut line = json;
        line.push(b'\n');
        let end_offset = self
            .write_durable_handoff(&line)
            .map_err(|e| self.unsettled(e))?;
        let before = IndexedTip::of(self);
        self.entry_count = self.entry_count.saturating_add(1);
        self.end_offset = end_offset;
        self.checked_len = end_offset;
        self.last_hash.clone_from(&handoff_hash);
        self.pending_handoff = Some(PendingHandoff {
            archive_name: rotated_name.to_owned(),
            hash: handoff_hash.clone(),
        });
        let len = line.len() as u64;
        self.settlement_index.appended(
            &before,
            IndexedTip::of(self),
            RowSettlement::Other,
            self.end_offset.saturating_sub(len),
            len,
        );

        // The anchor moves before the renames and then stays on the handoff. An
        // anchor for an empty file would be offset 0, a prefix of every file,
        // and would accept any rollback. After a crash that follows the renames,
        // the next open recognizes this value if it was stored.
        self.store_tip_anchor_best_effort(&TipAnchor::new(
            self.entry_count,
            handoff_hash.clone(),
            self.end_offset,
        ));
        Ok(handoff_hash)
    }

    fn write_durable_handoff(&mut self, line: &[u8]) -> Result<u64, WriterError> {
        self.write_line(line)?;
        #[cfg(test)]
        if self.fail_sync_after_handoff_write {
            return Err(WriterError::Io(io::Error::other(
                "test fault: sync_data failed after a full handoff write",
            )));
        }
        self.file.sync_data()?;
        self.entry_end_offset()
    }

    /// Brings the counters up to date after a failed write of a row or a
    /// handoff.
    ///
    /// Without an anchor store, the rows after the writer's last entry are
    /// replayed, synced and taken in. A file that ends on a handoff makes it
    /// pending, so the rotation continues under its name. A torn last line
    /// refuses and stays in the file as evidence.
    ///
    /// With an anchor store, the log check has already refused a longer file. A
    /// row past the last entry then stands in place of blank lines that the
    /// writer saw. It is not the writer's, so the call refuses and latches.
    ///
    /// # Errors
    ///
    /// The counters and the anchor are unchanged after each of these:
    ///
    /// - [`WriterError::TipAnchorMismatch`] with an anchor store, for anything
    ///   but blank lines past the last entry.
    /// - [`WriterError::IntegrityViolation`] without one, for a torn last line.
    /// - The errors of the replay, of [`PendingHandoff::from_scan`] and of the
    ///   sync.
    fn settle_unsettled_write(&mut self) -> Result<(), WriterError> {
        if self.unsettled_write.is_none() {
            return Ok(());
        }
        let unanchored = self.tip_anchor.is_none();
        if unanchored {
            refuse_partial_last_entry(&self.file, &self.path)?;
        }
        let replay =
            read_and_verify_entry_chain(&self.file, self.end_offset, &self.last_hash, None);
        let mut tail = match replay {
            Ok(tail) if unanchored || tail.entry_count == 0 => tail,
            Err(e) if unanchored || matches!(e, WriterError::Io(_)) => return Err(e),
            Ok(_) | Err(_) => return Err(self.latch(None, LOG_GREW_REASON)),
        };
        if tail.entry_count > 0 {
            let pending_handoff = PendingHandoff::from_scan(&self.path, &tail)?;
            tail.terminate_last_line(&self.file)?;
            self.sync_replayed_bytes()?;
            self.entry_count = self.entry_count.saturating_add(tail.entry_count);
            self.end_offset = tail.end_offset;
            self.checked_len = tail.checked_len;
            self.is_new_file = false;
            self.last_hash.clone_from(&tail.last_hash);
            self.pending_handoff = pending_handoff;
        }
        self.unsettled_write = None;
        Ok(())
    }

    /// Creates the new active file after both renames, takes it over and prunes.
    ///
    /// The prune runs last and its errors are logged only, so it can neither
    /// fail the rotation nor leave the active path without a file.
    fn finish_rotation(
        &mut self,
        rotated_path: &Path,
        rotated_name: &str,
        handoff_hash: String,
        segment_start_hash: [u8; 32],
    ) -> Result<(), WriterError> {
        // The prune compares the archive with these values, and not with what
        // the file at its name says about itself.
        let rotated = RotatedArchive {
            path: rotated_path,
            seed: encode_hash(&self.segment_start_hash),
            handoff: handoff_hash.clone(),
        };

        // The new file must not exist yet. A file that appeared after the
        // rename was not written by this writer, so it is refused and never
        // used.
        //
        // The path has no file for a moment. No second holder of the sidecar
        // can use that, and readers wait for the new file while a writer holds
        // the lock.
        let new_file = match create_new_active_file_after_rotation(&self.path) {
            Ok(file) => file,
            Err(e) => {
                let archive = PartialRotationArchive {
                    archive_name: PathBuf::from(rotated_name),
                    create_error: e.kind(),
                };
                let refusal = archive.refusal();
                self.partial_rotation_archive = Some(archive);
                return Err(refusal);
            }
        };

        let before = IndexedTip::of(self);
        self.file = new_file;
        self.segment_start_hash = segment_start_hash;
        self.last_hash = handoff_hash;
        self.pending_handoff = None;
        self.is_new_file = true;
        self.entry_count = 0;
        self.end_offset = 0;
        self.checked_len = 0;
        self.settlement_index
            .rotated(&before, rotated_path, IndexedTip::of(self));

        // The anchor stays on the handoff until the new file gets its first
        // row. See `append_rotation_handoff`.

        if let Err(e) = self.prune_rotated_files(&rotated) {
            tracing::warn!(
                log = %basename_lossy_path(&self.path),
                error = %e,
                "audit log prune stopped; the remaining archives are kept"
            );
        }
        Ok(())
    }

    /// Deletes the oldest archives beyond [`MAX_ROTATED_FILES`].
    ///
    /// A deletion needs proof that the archives form one chain that ends at
    /// `rotated`, the archive of this rotation. The start of the chain comes
    /// from the prune marker, or is the zero seed without one, and never from
    /// the oldest archive itself. A planted, edited or missing archive
    /// therefore stops the prune with every archive kept. See
    /// [`prove_prune_chain`].
    ///
    /// An archive that sorts after `rotated` is not part of the chain. It is
    /// neither counted nor deleted.
    ///
    /// Before each deletion a synced marker names the archive to delete and
    /// the one after it. The history therefore verifies whether or not the
    /// deletion happens. The files are not read again between the proof and the
    /// deletion, so a process that changes the directory at that moment is
    /// outside the guarantee.
    ///
    /// A stop logs a warning with the file and the cause.
    ///
    /// # Errors
    ///
    /// [`WriterError`] when the archives cannot be listed, the marker does not
    /// parse or authenticate, or a new marker cannot be written.
    fn prune_rotated_files(&self, rotated: &RotatedArchive<'_>) -> Result<(), WriterError> {
        let mut siblings = super::verify::collect_file_chain(&self.path)?;
        siblings.pop();
        let Some(newest) = siblings
            .iter()
            .position(|path| path.file_name() == rotated.path.file_name())
        else {
            self.warn_prune_stopped(&PruneStop::new(
                rotated.path.to_path_buf(),
                PruneStopCause::NotListed,
            ));
            return Ok(());
        };
        let chain = &siblings[..=newest];
        let excess = chain.len().saturating_sub(MAX_ROTATED_FILES);
        if excess == 0 {
            return Ok(());
        }

        let mut marker = read_prune_marker(&self.path)?;
        if let (Some(marker), Some(key)) = (&marker, &self.hmac_key)
            && !marker.verify_tag(key)
        {
            return Err(super::verify::VerifyError::HmacMismatch {
                file: basename_lossy_path(&prune_marker_path(&self.path)),
            }
            .into());
        }
        let start_seed =
            match oldest_retained_seed(marker.as_ref(), &basename_lossy_path(&chain[0])) {
                Ok(seed) => seed.to_owned(),
                Err(MarkerNamesNoBoundary) => {
                    self.warn_prune_stopped(&PruneStop::new(
                        chain[0].clone(),
                        PruneStopCause::MarkerBoundary,
                    ));
                    return Ok(());
                }
            };
        let handoffs = match prove_prune_chain(
            &chain[0],
            &chain[1..chain.len() - 1],
            &chain[chain.len() - 1],
            &start_seed,
            rotated,
            self.hmac_key.as_deref(),
        ) {
            Ok(handoffs) => handoffs,
            Err(stop) => {
                self.warn_prune_stopped(&stop);
                return Ok(());
            }
        };

        let deletions = chain.iter().zip(&chain[1..]).zip(handoffs).take(excess);
        for ((archive, successor), hash) in deletions {
            let file = basename_lossy_path(archive);
            let seed = match oldest_retained_seed(marker.as_ref(), &file) {
                Ok(seed) => seed.to_owned(),
                Err(MarkerNamesNoBoundary) => {
                    self.warn_prune_stopped(&PruneStop::new(
                        archive.clone(),
                        PruneStopCause::MarkerBoundary,
                    ));
                    return Ok(());
                }
            };
            // An archive that a previous prune failed to delete is already
            // counted.
            let retry = marker.as_ref().is_some_and(|m| {
                m.data
                    .previous
                    .as_ref()
                    .is_some_and(|previous| previous.file == file)
            });
            let count = marker.as_ref().map_or(0, |m| m.data.pruned_files);
            let mut next = PruneMarker {
                data: PruneMarkerData {
                    version: super::rotation::PRUNE_MARKER_VERSION,
                    oldest: PruneSeed {
                        file: basename_lossy_path(successor),
                        initial_prev_hash: hash,
                    },
                    previous: Some(PruneSeed {
                        file,
                        initial_prev_hash: seed,
                    }),
                    pruned_files: count.saturating_add(u64::from(!retry)),
                },
                tag: None,
            };
            next.write(&self.path, self.hmac_key.as_deref())
                .map_err(io::Error::other)?;
            #[cfg(any(test, feature = "test-helpers"))]
            if self.skip_prune_removal {
                return Ok(());
            }
            if let Err(e) = fs::remove_file(archive) {
                self.warn_prune_stopped(&PruneStop::new(
                    archive.clone(),
                    PruneStopCause::Removal(e),
                ));
                return Ok(());
            }
            remove_pruned_sidecar(&self.path, &hmac_sidecar_path(archive));
            self.settlement_index.pruned(archive);
            marker = Some(next);
        }
        Ok(())
    }

    fn warn_prune_stopped(&self, stop: &PruneStop) {
        tracing::warn!(
            log = %basename_lossy_path(&self.path),
            file = %basename_lossy_path(&stop.file),
            cause = %stop.cause,
            "audit log prune stopped; the remaining archives are kept"
        );
    }

    /// Writes the root sidecar of the active file atomically and syncs it.
    fn write_root_hmac_sidecar(&self, tag: &str) -> Result<(), WriterError> {
        super::rotation::write_sidecar_atomic(&hmac_sidecar_path(&self.path), tag.as_bytes())
            .map_err(|detail| WriterError::Io(io::Error::other(detail)))
    }
}

/// Whether `name` is an archive of the log named `stem`.
///
/// An archive name is `<stem>.` followed by one of these suffixes:
///
/// - `YYYYMMDDTHHMMSS`.
/// - `YYYYMMDDTHHMMSSmmm`, which the writer uses.
/// - `YYYYMMDDTHHMMSSmmm-N`, which the writer uses when the clock does not give
///   a later name. See [`next_archive_suffix`]. It writes six digits, and any
///   number is read.
///
/// The digit counts are exact, so no other file beside the log counts as an
/// archive. A match can be read as history and deleted by a prune.
pub(crate) fn is_rotated_sibling(stem: &str, name: &str) -> bool {
    let prefix = format!("{stem}.");
    let Some(suffix) = name.strip_prefix(&prefix) else {
        return false;
    };
    let (base_suffix, collision_suffix) = match suffix.split_once('-') {
        Some((base, collision)) => {
            if collision.is_empty() || !collision.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            (base, Some(collision))
        }
        None => (suffix, None),
    };
    if collision_suffix.is_some() && base_suffix.len() != 18 {
        return false;
    }
    match base_suffix.len() {
        15 | 18 => {}
        _ => return false,
    }
    // Anyone who can write the directory chooses the name. The checks run on
    // bytes, because a `str` slice inside a multi-byte character would panic.
    let bytes = base_suffix.as_bytes();
    bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b'T'
        && bytes[9..].iter().all(u8::is_ascii_digit)
}

/// The most archives a scan accepts, with the error for one more.
pub(super) type RotatedSiblingCap<E> = (usize, fn(usize, usize) -> E);

/// Collects the archives of `stem` from `entries`, oldest first.
///
/// The name order is the creation order. See [`next_archive_suffix`].
pub(super) fn collect_sorted_rotated_siblings<E>(
    entries: impl IntoIterator<Item = io::Result<PathBuf>>,
    stem: &str,
    on_entry_error: impl Fn(io::Error) -> Result<(), E>,
    cap: Option<RotatedSiblingCap<E>>,
) -> Result<Vec<PathBuf>, E> {
    let mut rotated = Vec::new();
    for entry in entries {
        let path = match entry {
            Ok(path) => path,
            Err(err) => {
                on_entry_error(err)?;
                continue;
            }
        };
        let is_rotated = path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|name| is_rotated_sibling(stem, name));
        if !is_rotated {
            continue;
        }
        rotated.push(path);
        if let Some((limit, over_cap)) = cap
            && rotated.len() > limit
        {
            return Err(over_cap(rotated.len(), limit));
        }
    }
    rotated.sort();
    Ok(rotated)
}

/// Whether `name` is a temporary file of this log, its archives, their root
/// sidecars or its prune marker. A temporary file of another log in the
/// directory does not count.
fn is_lineage_tmp(stem: &str, name: &str) -> bool {
    let Some(target) = name.strip_suffix(".tmp") else {
        return false;
    };
    if target == format!("{stem}.pruned") {
        return true;
    }
    let log_name = target.strip_suffix(".root_hmac").unwrap_or(target);
    log_name == stem || is_rotated_sibling(stem, log_name)
}

/// Fails the next create for a path that a test armed. Other builds do nothing
/// here.
fn check_forced_rotation_create_failure(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    if take_path_fault(&ROTATION_CREATE_FAILURE_PATHS, path) {
        return Err(io::Error::other(
            "test fault: forced rotation create failure",
        ));
    }
    #[cfg(not(test))]
    let _ = path;
    Ok(())
}

fn create_new_active_file_after_rotation(path: &Path) -> io::Result<File> {
    check_forced_rotation_create_failure(path)?;
    open_create_new_0600(path)
}

/// The row that records the adoption of a log with `entry_count` entries.
fn adoption_row(entry_count: u64) -> AuditEntry {
    AuditEntry::new_audit_tip_anchored(
        TipAnchorReason::Adopted,
        entry_count,
        None,
        None,
        uuid::Uuid::new_v4().to_string(),
    )
}

/// The path of the root sidecar of an active file or an archive.
pub(super) fn hmac_sidecar_path(log_path: &Path) -> PathBuf {
    sidecar_path(log_path, ".root_hmac")
}

pub(super) fn prune_marker_path(log_path: &Path) -> PathBuf {
    sidecar_path(log_path, ".pruned")
}

pub(super) const NO_UTF8_FILE_NAME_DETAIL: &str = "audit log path has no UTF-8 file name";

/// Returns the file name of the log, or [`NO_UTF8_FILE_NAME_DETAIL`].
///
/// Handoffs and the prune marker store the name as JSON text, so it must be
/// UTF-8.
pub(super) fn utf8_log_file_name(log_path: &Path) -> Result<&str, &'static str> {
    log_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(NO_UTF8_FILE_NAME_DETAIL)
}

/// Returns the directory of the log at `log_path` after the path checks that
/// every open requires.
///
/// # Errors
///
/// [`WriterError::PathContract`] for a root or empty path, and for a file name
/// that is missing or not UTF-8.
fn checked_log_parent(log_path: &Path) -> Result<&Path, WriterError> {
    let parent = super::outbox::effective_parent(log_path)?;
    utf8_log_file_name(log_path).map_err(|detail| WriterError::PathContract {
        detail: detail.to_owned(),
    })?;
    Ok(parent)
}

/// Returns the path beside `log_path` whose file name has `suffix` appended.
///
/// `audit.jsonl` with `.lock` gives `audit.jsonl.lock`. A name that is not
/// UTF-8 keeps its bytes, so two logs never share a sidecar. A path without a
/// file name gets `suffix` as its name.
pub fn sidecar_path(log_path: &Path, suffix: &str) -> PathBuf {
    let mut sidecar = log_path.to_path_buf();
    let mut name = sidecar
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(suffix);
    sidecar.set_file_name(name);
    sidecar
}

/// The path of the writer sidecar.
///
/// The caller passes the active path. A sidecar derived from an archive name
/// would be another lock.
pub(super) fn lock_sidecar_path(log_path: &Path) -> PathBuf {
    sidecar_path(log_path, ".lock")
}

/// Removes the root sidecar of an archive that the prune deleted.
///
/// A failure is logged only. A later ordinary keyed open tries again when
/// [`is_pruned_sidecar`] accepts the sidecar.
fn remove_pruned_sidecar(log_path: &Path, sidecar: &Path) {
    match fs::remove_file(sidecar) {
        Ok(()) => {}
        // An unkeyed archive has no sidecar.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(
            log = %basename_lossy_path(log_path),
            sidecar = %basename_lossy_path(sidecar),
            error = %e,
            "the chain-root sidecar of a pruned audit archive could not be removed"
        ),
    }
}

/// Whether the writer sidecar of the log is held, in this process or another.
///
/// The readers ask this when the active file is missing. A held lock means that
/// a rotation can be between its rename and the new file. Every error besides
/// contention gives `false`, because the wait must not hide a file that is
/// really gone.
///
/// The probe takes an existing lock for a moment. A writer that opens then
/// can retry after [`WriterError::FileLocked`]. A missing file stays absent.
///
/// The carrier record is not read, because the answer only ends or continues a
/// wait.
fn sidecar_lock_is_held(log_path: &Path) -> bool {
    matches!(
        crate::audit_log::lock::AuditWriterLock::acquire_with_access(
            &lock_sidecar_path(log_path),
            FileAccess::ExistingLock
        ),
        Err(WriterError::FileLocked)
    )
}

/// How often a reader looks again for an active file that a rotation is
/// replacing.
pub(super) const ROTATION_WINDOW_RETRY_ATTEMPTS: u32 = 20;

/// The pause between two looks: 1 ms, so at most 20 ms of requested sleep in
/// total.
///
/// The thread sleeps. An async caller must run the reader and `verify`
/// functions on a blocking thread.
const ROTATION_WINDOW_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(1);

// Test-only observation point fired once per rotation-window retry iteration,
// after the sidecar-lock probe and before the sleep + rescan, receiving the
// 0-based attempt index. It exists so in-crate tests can drive the transient
// active-file window deterministically on the scanning thread, restoring the
// file from inside the retry loop rather than racing an external restorer
// thread against the wall clock. Installed only via
// `install_rotation_window_retry_observer`, which returns an RAII guard that
// clears it on drop; a leaked observer would otherwise fire in an unrelated
// test when libtest runs on a single thread. The whole hook is compiled out of
// every non-test build.
#[cfg(test)]
type RotationWindowRetryObserver = Box<dyn FnMut(u32)>;

#[cfg(test)]
thread_local! {
    static ROTATION_WINDOW_RETRY_OBSERVER: std::cell::RefCell<Option<RotationWindowRetryObserver>> =
        const { std::cell::RefCell::new(None) };
}

/// RAII handle for the thread-local rotation-window retry observer. Clearing
/// the observer on drop is load-bearing, not hygiene: under
/// `cargo test -- --test-threads=1` libtest runs every test on one thread, so
/// an observer left installed past its test would fire in the next one.
#[cfg(test)]
pub(super) struct RotationWindowRetryObserverGuard;

#[cfg(test)]
impl Drop for RotationWindowRetryObserverGuard {
    fn drop(&mut self) {
        ROTATION_WINDOW_RETRY_OBSERVER.with(|cell| *cell.borrow_mut() = None);
    }
}

/// Installs `observer` as the thread-local rotation-window retry observer for
/// the current thread and returns a guard that uninstalls it on drop.
///
/// The observer runs on the scanning thread, once per retry iteration of
/// [`wait_out_transient_rotation_window`], with the 0-based attempt index. The
/// returned guard MUST be bound for the observed scope; dropping it
/// immediately uninstalls the observer before any scan can run.
///
/// One observer per thread-scope: the guard's drop CLEARS the slot rather
/// than restoring a previously installed observer, so installs do not nest.
/// The observer is invoked while the slot's `RefCell` is mutably borrowed, so
/// an observer that re-enters a reader/verify scan (and thereby this wait)
/// panics with a `BorrowMutError` rather than recursing.
#[cfg(test)]
#[must_use = "the observer is uninstalled as soon as the returned guard drops; bind it for the observed scope"]
pub(super) fn install_rotation_window_retry_observer(
    observer: impl FnMut(u32) + 'static,
) -> RotationWindowRetryObserverGuard {
    ROTATION_WINDOW_RETRY_OBSERVER.with(|cell| *cell.borrow_mut() = Some(Box::new(observer)));
    RotationWindowRetryObserverGuard
}

/// Scans again while the active file is missing and a writer holds the lock.
///
/// Without a held lock the function returns at once, because then no rotation
/// is in progress. The last scan is returned in any case, so the wait delays
/// the report of a missing file and never hides it.
pub(super) fn wait_out_transient_rotation_window<T, E>(
    log_path: &Path,
    mut latest: T,
    is_still_absent: impl Fn(&T) -> Result<bool, E>,
    mut rescan: impl FnMut() -> Result<T, E>,
) -> Result<T, E> {
    #[cfg(test)]
    let mut attempt: u32 = 0;
    // The `attempt` counter is a `#[cfg(test)]` companion to the production
    // range loop; it feeds only the test-only observer below, so clippy's
    // manual-counter lint applies to the test build alone.
    #[cfg_attr(test, allow(clippy::explicit_counter_loop))]
    for _ in 0..ROTATION_WINDOW_RETRY_ATTEMPTS {
        if !is_still_absent(&latest)? {
            return Ok(latest);
        }
        if !sidecar_lock_is_held(log_path) {
            break;
        }
        // Test-only deterministic observation point; see
        // `install_rotation_window_retry_observer`. Placed after the lock probe
        // (so an unheld lock never reaches it) and before the sleep + rescan.
        // Compiled out entirely in shipped builds, leaving the loop above
        // byte-identical to production.
        #[cfg(test)]
        {
            ROTATION_WINDOW_RETRY_OBSERVER.with(|cell| {
                if let Some(observer) = cell.borrow_mut().as_mut() {
                    observer(attempt);
                }
            });
            attempt += 1;
        }
        std::thread::sleep(ROTATION_WINDOW_RETRY_DELAY);
        latest = rescan()?;
    }
    Ok(latest)
}

struct Sha256Writer<'a>(&'a mut Sha256);

impl Write for Sha256Writer<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn compute_entry_hash_streamed(
    entry: &AuditEntry,
    previous_entry_hash: &str,
) -> Result<String, WriterError> {
    let prev_bytes = decode_hash(previous_entry_hash).map_err(WriterError::Hash)?;
    let mut hasher = Sha256::new();
    {
        let mut writer = Sha256Writer(&mut hasher);
        entry
            .canonical_json_write(&mut writer)
            .map_err(WriterError::Serialise)?;
    }
    hasher.update(prev_bytes);
    Ok(format!("sha256:{}", crate::hex::encode(&hasher.finalize())))
}

/// Whether a failed rotation left the root sidecar under the name of `archive`.
/// `root` is the first entry of the file that will get that name.
///
/// # Errors
///
/// The errors of [`super::verify::verify_root_sidecar`], except for an absent
/// sidecar, which gives `false`. One that does not verify therefore refuses.
fn moved_root_sidecar_verifies(
    archive: &Path,
    key: &[u8; 32],
    root: &AuditEntry,
) -> Result<bool, WriterError> {
    let body = root.canonical_json_body().map_err(WriterError::Serialise)?;
    match super::verify::verify_root_sidecar(archive, key, &body) {
        Ok(()) => Ok(true),
        Err(super::verify::VerifyError::HmacSidecarMissing { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn sign_root_entry(key: &[u8; 32], entry: &AuditEntry) -> Result<String, WriterError> {
    let body = entry
        .canonical_json_body()
        .map_err(WriterError::Serialise)?;
    sign_chain_root(key, &body)
        .map_err(|e| WriterError::Io(io::Error::other(format!("HMAC sign failed: {e}"))))
}

/// Opens the log for appending and creates it when it is missing.
///
/// The handle can also read, because the writer replays through it. A file
/// created on Unix gets mode `0o600`, and an existing file keeps its mode.
fn open_append_0600(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(path)
    }
}

/// Creates a new file for appending and fails when anything exists at `path`.
///
/// The chain state of an existing file is unknown, so it must never be used. On
/// Unix the file gets mode `0o600`.
fn open_create_new_0600(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        OpenOptions::new()
            .create_new(true)
            .append(true)
            .read(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
            .create_new(true)
            .append(true)
            .read(true)
            .open(path)
    }
}

/// The current UTC time in the form of an archive name, `YYYYMMDDTHHMMSSmmm`.
fn compact_timestamp() -> String {
    current_iso8601_utc()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() && *c != 'Z')
        .collect()
}

/// The length of the suffix `YYYYMMDDTHHMMSS`.
const SECOND_SUFFIX_LEN: usize = 15;

/// The digits of the counter in an archive name.
///
/// The width is fixed, so the text order of the counters is their number order.
const ARCHIVE_COUNTER_WIDTH: usize = 6;

const ARCHIVE_NAMES_EXHAUSTED_REASON: &str =
    "the archive names after the newest archive are exhausted";

/// Returns an archive suffix that sorts after `newest`, or `None` when none is
/// left.
///
/// The name order of the archives is the order in which they are read as a
/// chain. A clock that stands still or was set back must therefore not decide
/// the name alone. The result is `now` when that sorts after `newest`.
/// Otherwise the name continues from `newest`:
///
/// - A suffix in seconds gets three zeros for the milliseconds.
/// - A suffix in milliseconds gets the counter `-000001`.
/// - A counter grows by one in its first six digits. A shorter one is filled
///   with zeros on the right, so `-9` becomes `-900000`.
fn next_archive_suffix(now: &str, newest: Option<&str>) -> Option<String> {
    let Some(newest) = newest else {
        return Some(now.to_owned());
    };
    if now > newest {
        return Some(now.to_owned());
    }
    let (base, counter) = match newest.split_once('-') {
        Some((base, counter)) => (base, Some(counter)),
        None => (newest, None),
    };
    let counter = match counter {
        None if base.len() == SECOND_SUFFIX_LEN => return Some(format!("{base}000")),
        None => 1,
        Some(counter) if counter.len() < ARCHIVE_COUNTER_WIDTH => {
            return Some(format!("{base}-{counter:0<ARCHIVE_COUNTER_WIDTH$}"));
        }
        Some(counter) => counter
            .get(..ARCHIVE_COUNTER_WIDTH)?
            .parse::<u32>()
            .ok()?
            .checked_add(1)?,
    };
    let next = format!("{counter:0ARCHIVE_COUNTER_WIDTH$}");
    (next.len() == ARCHIVE_COUNTER_WIDTH).then(|| format!("{base}-{next}"))
}

/// The result of a replay of the active file or an archive.
struct ChainScan {
    /// The hash of the last entry, or the seed for a range without entries.
    last_hash: String,
    /// Entries in the range.
    entry_count: u64,
    /// The offset after the last entry. Later blank lines are not part of the
    /// verified prefix.
    end_offset: u64,
    /// The offset after everything read, trailing blank lines included.
    checked_len: u64,
    /// Whether the last line, a row or a blank one, lacks its newline. The next
    /// append would join it. See [`Self::terminate_last_line`].
    last_line_unterminated: bool,
    /// Whether a row shows that the log was anchored before. See
    /// [`shows_anchoring`].
    holds_anchoring_row: bool,
    /// Whether a row or the seed handoff puts entry tags in force. The row's
    /// own tag is not considered.
    starts_entry_tags: bool,
    /// Whether any row has an `entry_tag`.
    holds_tagged_row: bool,
    /// The first row without a valid tag, with its zero-based index in the
    /// range. `None` without a key.
    first_unauthenticated: Option<(u64, EntryTagCheck)>,
    /// The first such row from the point where the range or its seed puts tags
    /// in force.
    first_unauthenticated_in_force: Option<(u64, EntryTagCheck)>,
    /// Whether the tag rules of `audit verify` fail for the range. `false`
    /// without a key.
    needs_rekey: bool,
    /// Rows after the last one with a valid tag. Zero without a key.
    trailing_unauthenticated: u64,
    /// The one-based line of the last entry, counted from the start of the
    /// range. Zero without an entry.
    last_entry_line: usize,
    /// The archive name in the last entry, when that is a rotation handoff.
    last_handoff: Option<String>,
    /// The first entry, which is the root when the replay starts at byte 0.
    first_entry: Option<ChainRoot>,
}

/// The key for the tag checks of a replay, with the handoff before the range.
struct ScanTags<'a> {
    key: &'a EntryTagKey,
    /// Set for a replay of the whole file. A flagged handoff puts tags in force
    /// from its first row.
    seed: Option<&'a ChainSeed>,
}

impl<'a> ScanTags<'a> {
    /// For a range inside a file.
    fn new(key: &'a EntryTagKey) -> Self {
        Self { key, seed: None }
    }

    /// For a whole file that chains from `seed`.
    fn with_seed(key: &'a EntryTagKey, seed: &'a ChainSeed) -> Self {
        Self {
            key,
            seed: Some(seed),
        }
    }

    fn seed_starts_entry_tags(&self) -> bool {
        self.seed.is_some_and(|seed| seed.entry_tags)
    }

    /// Starts the tag walk. A flagged seed handoff is checked first, as if it
    /// preceded the range.
    fn walk(&self) -> EntryTagWalk {
        let mut walk = EntryTagWalk::new(Some(self.key.clone()));
        if let Some(seed) = self.seed.filter(|seed| seed.entry_tags) {
            walk.observe_check(
                SEED_HANDOFF_FILE,
                0,
                TagRowClass::Handoff { entry_tags: true },
                check_entry_tag(self.key, &seed.hash, seed.entry_tag.as_deref()),
            );
        }
        walk
    }
}

/// The name for the seed handoff in the tag walk. It lies in an archive, so it
/// differs from [`REPLAYED_FILE`].
const SEED_HANDOFF_FILE: &str = "<seed handoff>";

const REPLAYED_FILE: &str = "<active file>";

/// Refuses a row whose line would exceed [`MAX_ROW_BYTES`], before anything
/// changes.
///
/// The argument keys are shortened first, as the append does. Hashes and tags
/// have a fixed length, so placeholders give the exact size. `keyed` adds the
/// tag of a keyed writer.
pub(super) fn refuse_oversized_row(entry: &mut AuditEntry, keyed: bool) -> Result<(), WriterError> {
    struct ByteCount(u64);
    impl Write for ByteCount {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len() as u64);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    entry.truncate_arg_keys_if_needed()?;
    let previous = std::mem::replace(&mut entry.previous_entry_hash, ZERO_BLOCK_HASH.to_owned());
    let tag = std::mem::replace(
        &mut entry.entry_tag,
        keyed.then(|| ZERO_BLOCK_HASH.to_owned()),
    );
    let mut count = ByteCount(0);
    let measured = serde_json::to_writer(&mut count, &*entry);
    entry.previous_entry_hash = previous;
    entry.entry_tag = tag;
    measured?;
    let bytes = count.0.saturating_add(1);
    if bytes > MAX_ROW_BYTES {
        return Err(WriterError::RowTooLarge {
            bytes,
            cap: MAX_ROW_BYTES,
        });
    }
    Ok(())
}

/// The handoff at the end of the active file, before its rotation completed.
struct PendingHandoff {
    archive_name: String,
    /// The hash of the handoff, which the first row of the next file chains
    /// from.
    hash: String,
}

impl PendingHandoff {
    /// Returns the handoff that ends the replayed file, when it names an
    /// archive of this log.
    ///
    /// Any other name is ignored, because it would become the target of a
    /// rename.
    ///
    /// # Errors
    ///
    /// - [`WriterError::RotationBridgeUnusable`] when a file already has that
    ///   name. The rename would replace it.
    /// - [`WriterError::Io`] when the name cannot be checked.
    fn from_scan(log_path: &Path, scan: &ChainScan) -> Result<Option<Self>, WriterError> {
        let Some(stem) = log_path.file_name().and_then(|name| name.to_str()) else {
            return Ok(None);
        };
        let Some(archive_name) = scan.last_handoff.as_ref() else {
            return Ok(None);
        };
        if !is_rotated_sibling(stem, archive_name) {
            return Ok(None);
        }
        refuse_taken_rotation_target(&log_path.with_file_name(archive_name), archive_name)?;
        Ok(Some(Self {
            archive_name: archive_name.clone(),
            hash: scan.last_hash.clone(),
        }))
    }
}

const ROTATION_TARGET_TAKEN_REASON: &str =
    "a file already exists under the rotation's archive name";

/// Refuses a rename onto a name that is taken, since a rename replaces its
/// target.
///
/// A process that creates the target after this check is outside the guarantee.
fn refuse_taken_rotation_target(target: &Path, archive_name: &str) -> Result<(), WriterError> {
    match fs::symlink_metadata(target) {
        Ok(_) => Err(WriterError::RotationBridgeUnusable {
            archive_name: archive_name.to_owned(),
            reason: ROTATION_TARGET_TAKEN_REASON,
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(WriterError::Io(e)),
    }
}

/// What [`current_tip`] found in the active log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CurrentTip {
    /// The anchor of the last complete row, or `None` when there is none.
    pub anchor: Option<TipAnchor>,
    /// The byte offset of an unfinished last row, or `None` when the log ends on
    /// a complete line. `anchor` does not cover that row, and a re-anchor refuses
    /// a log that ends in one.
    pub unfinished_row: Option<u64>,
}

/// Replays the active log at `log_path` and returns its tip, which is empty for a
/// missing log.
///
/// The call takes no lock, creates no file and needs no audit key, so
/// `audit reanchor` can report the proposed anchor beside a running writer. The
/// entry tags are not checked.
///
/// The replay covers only the bytes that the log had at the open, because a
/// writer can append meanwhile. A last row that those bytes cut off is reported
/// and not replayed. One read cannot tell whether it is torn or still being
/// written. A rotation during the call can make a sound log look missing or
/// broken.
///
/// The offset of the anchor counts the newline that a re-anchor writes after an
/// unterminated last row. A re-anchor that appends a quarantine row stores a
/// later tip.
///
/// # Errors
///
/// - [`WriterError::PathContract`] for a root or empty path, and for a file name
///   that is missing or not UTF-8.
/// - [`WriterError::IntegrityViolation`] when the log or the newest archive
///   exists and cannot be opened as a regular file, or the archives cannot be
///   listed.
/// - [`WriterError::RotationBridgeUnusable`] when the newest archive holds rows
///   and does not end on a handoff that names it.
/// - [`WriterError::Io`], [`WriterError::EntryParse`], [`WriterError::Hash`] and
///   [`WriterError::ChainBrokenAtOpen`] when the log does not replay.
pub fn current_tip(log_path: &Path) -> Result<CurrentTip, WriterError> {
    checked_log_parent(log_path)?;
    // A missing log has no tip, whatever its archives look like.
    let file = match super::verify::open_regular_file(log_path, FileAccess::Read) {
        Ok(file) => file,
        Err(super::verify::VerifyError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(CurrentTip::default());
        }
        Err(e) => return Err(WriterError::IntegrityViolation(e)),
    };
    let len = file.metadata()?.len();
    let unfinished_row = unfinished_row_start(&file, len)?;
    #[cfg(test)]
    super::reader::lookup_hook::run_after_tip_len();
    let seed = initial_chain_seed(log_path)?;
    let mut rows = &file;
    rows.seek(SeekFrom::Start(0))?;
    let complete_rows = rows.take(unfinished_row.unwrap_or(len));
    let scan = scan_entry_reader(complete_rows, 0, &seed.hash, None, None)?;
    // The repair first writes the newline an unterminated last row lacks.
    let end_offset = scan.terminated_end_offset();
    Ok(CurrentTip {
        anchor: (scan.entry_count > 0)
            .then(|| TipAnchor::new(scan.entry_count, scan.last_hash, end_offset)),
        unfinished_row,
    })
}

/// The offset of the last row when the first `len` bytes of `file` cut it off,
/// or `None` when they end on a complete line.
///
/// A last line that is blank or JSON is complete, also without its newline. The
/// open decides the same in [`detect_partial_last_entry`].
fn unfinished_row_start(file: &File, len: u64) -> io::Result<Option<u64>> {
    let last = read_back_to_newline(file, len)?;
    let complete =
        is_blank_line(&last) || serde_json::from_slice::<serde_json::Value>(&last).is_ok();
    Ok((!complete).then(|| len - last.len() as u64))
}

/// The first entry of a replayed range.
struct ChainRoot {
    entry: AuditEntry,
    /// The offset of its first byte, after the blank lines before it.
    offset: u64,
}

impl ChainScan {
    /// Returns the first row without a valid tag that must have one.
    ///
    /// `in_force` is what the writer knew before the replay. Without it, the
    /// range decides from the row that puts tags in force.
    fn unauthenticated_in_force(&self, in_force: bool) -> Option<(u64, EntryTagCheck)> {
        if in_force {
            self.first_unauthenticated
        } else {
            self.first_unauthenticated_in_force
        }
    }

    /// Writes the newline that the last line lacks and moves the offsets past it.
    ///
    /// Without it the next row would join the line. The caller runs this after
    /// its own checks, and before it syncs the file and computes an anchor.
    /// `file` must be the append handle of the scanned file, under its lock.
    fn terminate_last_line(&mut self, file: &File) -> io::Result<()> {
        if self.last_line_unterminated {
            let mut file = file;
            file.write_all(b"\n")?;
            self.end_offset = self.terminated_end_offset();
            self.checked_len += 1;
            self.last_line_unterminated = false;
        }
        Ok(())
    }

    /// The offset after the last entry once the last line has its newline. A
    /// newline that ends a blank line lies past the entry and does not move it.
    fn terminated_end_offset(&self) -> u64 {
        let ends_on_row = self.end_offset == self.checked_len;
        self.end_offset + u64::from(self.last_line_unterminated && ends_on_row)
    }

    /// The result for an empty file. The tag walk still checks the seed
    /// handoff.
    fn empty(seed: String, tags: Option<&ScanTags<'_>>) -> Self {
        let needs_rekey = tags.is_some_and(|tags| {
            let mut walk = tags.walk();
            walk.finish();
            walk.failure().is_some()
        });
        Self {
            last_hash: seed,
            entry_count: 0,
            end_offset: 0,
            checked_len: 0,
            last_line_unterminated: false,
            holds_anchoring_row: false,
            starts_entry_tags: tags.is_some_and(ScanTags::seed_starts_entry_tags),
            holds_tagged_row: false,
            first_unauthenticated: None,
            first_unauthenticated_in_force: None,
            needs_rekey,
            trailing_unauthenticated: 0,
            last_entry_line: 0,
            last_handoff: None,
            first_entry: None,
        }
    }
}

/// Replays `file` from `start_offset` and requires an unbroken chain from
/// `seed_hash`.
///
/// The entry index in [`WriterError::ChainBrokenAtOpen`] counts from the start
/// of the range, not of the file.
fn read_and_verify_entry_chain(
    file: &File,
    start_offset: u64,
    seed_hash: &str,
    tags: Option<&ScanTags<'_>>,
) -> Result<ChainScan, WriterError> {
    scan_entry_chain(file, start_offset, seed_hash, None, tags)
}

/// Replays a range with an optional read limit. See [`scan_entry_reader`].
fn scan_entry_chain(
    file: &File,
    start_offset: u64,
    seed_hash: &str,
    budget: Option<ScanBudget>,
    tags: Option<&ScanTags<'_>>,
) -> Result<ChainScan, WriterError> {
    let mut cursor = file;
    cursor.seek(SeekFrom::Start(start_offset))?;
    scan_entry_reader(cursor, start_offset, seed_hash, budget, tags)
}

/// Replays the entries of `source`, whose first byte lies at `start_offset` of
/// the file.
///
/// With a `budget`, at most one byte more than each limit is read, also from a
/// file that grows meanwhile. The file limit lies below the read buffer, so its
/// read-ahead cannot pass the limit. A longer line or file fails with
/// [`ReadBudgetExceeded`]. With `tags`, every entry tag is checked.
///
/// The lines are read with their newline, so the byte offsets stay exact.
fn scan_entry_reader(
    source: impl Read,
    start_offset: u64,
    seed_hash: &str,
    budget: Option<ScanBudget>,
    tags: Option<&ScanTags<'_>>,
) -> Result<ChainScan, WriterError> {
    let source_limit = budget.map_or(u64::MAX, |budget| budget.file.saturating_add(1));
    let mut reader = BufReader::new(source.take(source_limit));

    let mut expected_previous_hash = seed_hash.to_owned();
    let mut last_hash = seed_hash.to_owned();
    let mut last_handoff = None;
    let mut first_entry = None;
    let mut entry_idx = 0usize;
    let mut consumed = start_offset;
    let mut end_offset = start_offset;
    let mut last_line_unterminated = false;
    let mut holds_anchoring_row = false;
    let mut starts_entry_tags = tags.is_some_and(ScanTags::seed_starts_entry_tags);
    let mut holds_tagged_row = false;
    let mut first_unauthenticated = None;
    let mut first_unauthenticated_in_force = None;
    let mut trailing_unauthenticated = 0u64;
    let mut walk = tags.map(ScanTags::walk);
    let mut line_number = 0usize;
    let mut last_entry_line = 0usize;
    let mut raw = Vec::new();

    loop {
        let read = match budget {
            Some(budget) => {
                let file_left = budget
                    .file
                    .saturating_sub(consumed.saturating_sub(start_offset));
                let Some(read) = read_line_within(&mut reader, budget.line, &mut raw)? else {
                    return Err(budget_exceeded("line", budget.line));
                };
                if read as u64 > file_left {
                    return Err(budget_exceeded("file", budget.file));
                }
                read
            }
            None => {
                raw.clear();
                reader.read_until(b'\n', &mut raw)?
            }
        };
        if read == 0 {
            break;
        }
        let line_start = consumed;
        consumed = consumed.saturating_add(read as u64);
        line_number += 1;

        last_line_unterminated = raw.last() != Some(&b'\n');
        if is_blank_line(&raw) {
            continue;
        }

        entry_idx += 1;
        let (entry, _) = parse_row(&raw).map_err(|detail| WriterError::EntryParse { detail })?;
        if entry.previous_entry_hash != expected_previous_hash {
            return Err(WriterError::ChainBrokenAtOpen { entry_idx });
        }

        let hash = compute_entry_hash_streamed(&entry, &entry.previous_entry_hash)?;
        holds_anchoring_row |= shows_anchoring(&entry);
        starts_entry_tags |= TagRowClass::of(&entry.event_kind).starts_entry_tags();
        holds_tagged_row |= entry.entry_tag.is_some();
        let row_index = entry_idx as u64 - 1;
        if let Some(check) = walk
            .as_mut()
            .and_then(|walk| walk.observe(REPLAYED_FILE, line_number, &entry, &hash))
        {
            if check == EntryTagCheck::Valid {
                trailing_unauthenticated = 0;
            } else {
                trailing_unauthenticated += 1;
                first_unauthenticated.get_or_insert((row_index, check));
                if starts_entry_tags {
                    first_unauthenticated_in_force.get_or_insert((row_index, check));
                }
            }
        }
        last_entry_line = line_number;
        expected_previous_hash.clone_from(&hash);
        last_hash = hash;
        end_offset = consumed;
        if first_entry.is_none() {
            first_entry = Some(ChainRoot {
                entry: entry.clone(),
                offset: line_start,
            });
        }
        last_handoff = match entry.event_kind {
            EventKind::AuditRotationHandoff { next_file_name, .. } => Some(next_file_name),
            _ => None,
        };
    }

    let needs_rekey = walk.is_some_and(|mut walk| {
        walk.finish();
        walk.failure().is_some()
    });
    Ok(ChainScan {
        last_hash,
        entry_count: entry_idx as u64,
        end_offset,
        checked_len: consumed,
        last_line_unterminated,
        holds_anchoring_row,
        starts_entry_tags,
        holds_tagged_row,
        first_unauthenticated,
        first_unauthenticated_in_force,
        needs_rekey,
        trailing_unauthenticated,
        last_entry_line,
        last_handoff,
        first_entry,
    })
}

/// Refuses a key that is not the stored audit key.
///
/// A row under a replaced key would not verify. A store that cannot read the
/// key, for example in a test, skips the check.
///
/// # Errors
///
/// - [`WriterError::AuditKeyReplaced`] when the stored key is another one or is
///   gone.
/// - [`WriterError::TipAnchorStore`] when it cannot be read.
fn refuse_replaced_key(store: &dyn TipAnchorStore, key: &[u8; 32]) -> Result<(), WriterError> {
    if store.reads_audit_key() && !super::outbox::is_stored_key(store, key)? {
        return Err(WriterError::AuditKeyReplaced);
    }
    Ok(())
}

/// Checks a queue under owner state before an acknowledgement open writes
/// anything.
///
/// A queue without owner state passes, and the acknowledgement checks it later.
///
/// # Errors
///
/// - [`WriterError::OutboxLossNotFound`] when neither the queue nor the retired
///   generation shows a loss.
/// - The errors of the store and of the queue.
fn classify_owner_acknowledgement(
    path: &Path,
    store: &dyn TipAnchorStore,
    held: &Arc<AuditWriterLock>,
    key: Option<&[u8; 32]>,
) -> Result<(), WriterError> {
    let record = store.load_carrier_record()?;
    let generation = record.as_ref().map_or(0, |record| record.generation);
    let batch = super::outbox::OutboxBatch::read_for_recovery(path, store, generation, held)?;
    if let Some(selection) = batch.owner_selection(store, super::outbox::SuffixCheck::Keyed(key))? {
        let retired = record
            .as_ref()
            .map(|record| super::lock::retired_changed(store, record))
            .transpose()?
            .flatten();
        if selection.loss.is_none() && retired.is_none() {
            return Err(WriterError::OutboxLossNotFound);
        }
    }
    Ok(())
}

/// Refuses an open without the audit key on a log that a keyed writer used.
///
/// A row without a tag would break the tag rule of such a log. Without an
/// anchor store, a root sidecar or an anchoring row refuses as well, because
/// the new row would escape every check. A log without this evidence accepts
/// unkeyed rows.
///
/// # Errors
///
/// [`WriterError::KeyedLogNeedsKey`] with the evidence.
fn refuse_keyed_log_without_key(
    path: &Path,
    scan: &ChainScan,
    entry_tags_in_force: bool,
    has_store: bool,
) -> Result<(), WriterError> {
    let evidence = if entry_tags_in_force {
        Some("entry tags are in force for the audit log")
    } else if scan.holds_tagged_row {
        Some("the active log file holds an entry that carries an entry tag")
    } else if has_store {
        None
    } else {
        PriorAnchoring::find(
            BindingHistory::NotRecorded,
            path,
            scan.entry_count,
            scan.holds_anchoring_row,
        )
        .map(PriorAnchoring::describe)
    };
    match evidence {
        None => Ok(()),
        Some(evidence) => Err(WriterError::KeyedLogNeedsKey { evidence }),
    }
}

fn budget_exceeded(limit: &'static str, bytes: u64) -> WriterError {
    WriterError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        ReadBudgetExceeded { limit, bytes },
    ))
}

/// Returns what the first row of the active file must chain from.
///
/// That is the zero block without an archive, and otherwise the hash of the last
/// row of the newest archive. The row must be a handoff that names this archive,
/// so a file without one is not used as the start. Only the last line is read
/// here. The history check of an ordinary keyed open verifies the rest.
///
/// A blank archive gives the zero block. The replay of the active file can then
/// report a broken link at the first row.
///
/// # Errors
///
/// - [`WriterError::RotationBridgeUnusable`] when the last row is not such a
///   handoff.
/// - [`WriterError::IntegrityViolation`] when the archives cannot be listed, or
///   the newest one is there and cannot be opened as a regular file.
/// - [`WriterError::Io`] when it cannot be read.
pub(super) fn initial_chain_seed(log_path: &Path) -> Result<ChainSeed, WriterError> {
    let chain = super::verify::collect_file_chain(log_path)?;
    let Some(newest_archive) = chain.len().checked_sub(2).and_then(|idx| chain.get(idx)) else {
        return Ok(ChainSeed::zero());
    };
    Ok(read_archive_handoff_hash(newest_archive)?.unwrap_or_else(ChainSeed::zero))
}

/// What the active file chains from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChainSeed {
    /// The hash of the handoff, or the zero block.
    pub(super) hash: String,
    /// Whether the handoff says that entry tags are in force.
    entry_tags: bool,
    /// The tag of the handoff.
    entry_tag: Option<String>,
}

impl ChainSeed {
    fn zero() -> Self {
        Self {
            hash: ZERO_BLOCK_HASH.to_owned(),
            entry_tags: false,
            entry_tag: None,
        }
    }
}

/// Reads the handoff at the end of an archive, or `None` for an absent or blank
/// one. See [`initial_chain_seed`].
fn read_archive_handoff_hash(archive: &Path) -> Result<Option<ChainSeed>, WriterError> {
    let archive_name = basename_lossy_path(archive);
    let file = match super::verify::open_regular_file(archive, FileAccess::Read) {
        Ok(file) => file,
        Err(super::verify::VerifyError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(WriterError::IntegrityViolation(e)),
    };
    let len = file.metadata()?.len();
    let Some((start, _)) = read_last_line_before(&file, len)? else {
        return Ok(None);
    };
    // The backward read drops the whitespace at the end of the line, which
    // `parse_row` has to see.
    let mut reader = BufReader::new(&file);
    reader.seek(SeekFrom::Start(start))?;
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line)?;
    let (entry, _) = parse_row(&line).map_err(|_| WriterError::RotationBridgeUnusable {
        archive_name: archive_name.clone(),
        reason: "the archive's last line is not a parseable audit entry",
    })?;
    let entry_tags = match &entry.event_kind {
        super::schema::EventKind::AuditRotationHandoff {
            next_file_name,
            entry_tags,
        } if *next_file_name == archive_name => *entry_tags,
        super::schema::EventKind::AuditRotationHandoff { .. } => {
            return Err(WriterError::RotationBridgeUnusable {
                archive_name,
                reason: "the archive's handoff entry names a different archive",
            });
        }
        _ => {
            return Err(WriterError::RotationBridgeUnusable {
                archive_name,
                reason: "the archive does not end with a rotation handoff entry",
            });
        }
    };
    Ok(Some(ChainSeed {
        hash: compute_entry_hash_streamed(&entry, &entry.previous_entry_hash)?,
        entry_tags,
        entry_tag: entry.entry_tag,
    }))
}

/// The longest line the prune reads, in bytes with the newline. No row of the
/// writer is longer.
const PRUNE_LINE_CAP: u64 = MAX_ROW_BYTES;

/// The largest archive the prune reads, in bytes.
///
/// The last ordinary row of a file starts below [`ROTATION_THRESHOLD_BYTES`].
/// The two rows of headroom hold that row, then the handoff and the short
/// quarantine row that a re-anchor can put before it. Foreign bytes can make an
/// archive larger. The prune then stops and deletes nothing.
const PRUNE_FILE_CAP: u64 = ROTATION_THRESHOLD_BYTES + 2 * MAX_ROW_BYTES;

/// The archive of the current rotation, with what the writer knows about it.
struct RotatedArchive<'a> {
    path: &'a Path,
    /// The hash that its first row chains from.
    seed: String,
    /// The hash of the handoff that the writer appended.
    handoff: String,
}

/// The file a prune stopped at, and the cause. Nothing more is deleted after a
/// stop.
#[derive(Debug)]
struct PruneStop {
    file: PathBuf,
    cause: Box<PruneStopCause>,
}

impl PruneStop {
    fn new(file: PathBuf, cause: PruneStopCause) -> Self {
        Self {
            file,
            cause: Box::new(cause),
        }
    }

    /// Names a broken first link of the oldest archive as
    /// [`PruneStopCause::StartBoundary`].
    fn at_start(self) -> Self {
        match *self.cause {
            PruneStopCause::Chain(e @ WriterError::ChainBrokenAtOpen { entry_idx: 1 }) => {
                Self::new(self.file, PruneStopCause::StartBoundary(e))
            }
            cause => Self::new(self.file, cause),
        }
    }
}

/// Why a prune stopped.
#[derive(Debug)]
enum PruneStopCause {
    /// The archive of this rotation is not in the listing.
    NotListed,
    /// The file is not a regular file or cannot be opened.
    Open(super::verify::VerifyError),
    /// The file or a line exceeds the read limits.
    OverBudget(ReadBudgetExceeded),
    /// A read failed.
    Read(io::Error),
    /// A line does not parse or does not chain from the row before it.
    Chain(WriterError),
    /// The last row is not a handoff that names the file.
    NoHandoff,
    /// The root sidecar is missing or does not verify under the writer's key.
    RootTag(super::verify::VerifyError),
    /// The archive of this rotation ends on another handoff than the writer's.
    NotTheRotatedArchive,
    /// The prune marker records no seed for the oldest archive.
    MarkerBoundary,
    /// The deletion failed.
    Removal(io::Error),
    /// The oldest archive does not chain from the recorded start. Archives or
    /// the marker were removed outside the prune.
    StartBoundary(WriterError),
}

impl PruneStopCause {
    fn from_scan_error(e: WriterError) -> Self {
        match e {
            WriterError::Io(io) => {
                let exceeded = io
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<ReadBudgetExceeded>())
                    .copied();
                match exceeded {
                    Some(exceeded) => Self::OverBudget(exceeded),
                    None => Self::Read(io),
                }
            }
            e => Self::Chain(e),
        }
    }
}

impl std::fmt::Display for PruneStopCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotListed => f.write_str("not in the sibling listing"),
            Self::Open(e) => write!(f, "open: {e}"),
            Self::OverBudget(e) => write!(f, "read budget: {e}"),
            Self::Read(e) => write!(f, "read: {e}"),
            Self::Chain(e) => write!(f, "chain: {e}"),
            Self::NoHandoff => f.write_str("no rotation handoff naming the file"),
            Self::RootTag(e) => write!(f, "chain-root tag: {e}"),
            Self::NotTheRotatedArchive => {
                f.write_str("the file does not end on the handoff this writer appended")
            }
            Self::MarkerBoundary => write!(
                f,
                "the prune marker names neither boundary for the oldest archive; see \
                 {AUDIT_RECOVERY_GUIDE}"
            ),
            Self::Removal(e) => write!(f, "removal: {e}"),
            Self::StartBoundary(e) => write!(
                f,
                "chain: the oldest archive does not chain from the authenticated start \
                 of the retained history ({e}); see {AUDIT_RECOVERY_GUIDE}"
            ),
        }
    }
}

/// The read limit that a scan passed.
#[derive(Debug, Clone, Copy)]
struct ReadBudgetExceeded {
    /// `"line"` or `"file"`.
    limit: &'static str,
    /// The limit in bytes.
    bytes: u64,
}

impl std::fmt::Display for ReadBudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the {} exceeds {} bytes", self.limit, self.bytes)
    }
}

impl std::error::Error for ReadBudgetExceeded {}

/// Read limits in bytes for a file that the writer did not open for appending.
#[derive(Clone, Copy)]
struct ScanBudget {
    /// The longest line, newline included.
    line: u64,
    /// The most bytes of one file.
    file: u64,
}

const PRUNE_BUDGET: ScanBudget = ScanBudget {
    line: PRUNE_LINE_CAP,
    file: PRUNE_FILE_CAP,
};

/// Proves that the archives form one chain and returns their handoff hashes in
/// order.
///
/// Every row must chain from the one before it, across the files, and every
/// archive must end on a handoff that names it. The start comes from
/// `start_seed`, and both ends of the newest archive from `rotated`. No archive
/// therefore vouches for its own start.
///
/// With `key`, the first row of every archive also needs a valid root tag. The
/// links alone do not show where the files divide: a file split at an inner
/// handoff still links, but its second part has no root tag. Without a key such
/// a split passes.
fn prove_prune_chain(
    first_older: &Path,
    rest_older: &[PathBuf],
    newest: &Path,
    start_seed: &str,
    rotated: &RotatedArchive<'_>,
    key: Option<&[u8; 32]>,
) -> Result<Vec<String>, PruneStop> {
    let mut handoffs: Vec<String> = Vec::with_capacity(rest_older.len() + 2);
    let mut predecessor =
        scan_archive(first_older, start_seed, key).map_err(PruneStop::at_start)?;
    handoffs.push(predecessor.clone());
    for archive in rest_older {
        let handoff = scan_archive(archive, &predecessor, key)?;
        predecessor.clone_from(&handoff);
        handoffs.push(handoff);
    }
    if predecessor != rotated.seed {
        return Err(PruneStop::new(
            newest.to_path_buf(),
            PruneStopCause::Chain(WriterError::ChainBrokenAtOpen { entry_idx: 1 }),
        ));
    }
    let handoff = scan_archive(newest, &rotated.seed, key)?;
    if handoff != rotated.handoff {
        return Err(PruneStop::new(
            newest.to_path_buf(),
            PruneStopCause::NotTheRotatedArchive,
        ));
    }
    handoffs.push(handoff);
    Ok(handoffs)
}

/// Checks one archive for [`prove_prune_chain`] and returns its handoff hash.
fn scan_archive(archive: &Path, seed: &str, key: Option<&[u8; 32]>) -> Result<String, PruneStop> {
    let stop = |cause| PruneStop::new(archive.to_path_buf(), cause);
    let file = super::verify::open_regular_file(archive, FileAccess::Read)
        .map_err(|e| stop(PruneStopCause::Open(e)))?;
    let len = file
        .metadata()
        .map_err(|e| stop(PruneStopCause::Open(super::verify::VerifyError::Io(e))))?
        .len();
    if len > PRUNE_BUDGET.file {
        return Err(stop(PruneStopCause::OverBudget(ReadBudgetExceeded {
            limit: "file",
            bytes: PRUNE_BUDGET.file,
        })));
    }
    let scan = scan_entry_chain(&file, 0, seed, Some(PRUNE_BUDGET), None)
        .map_err(|e| stop(PruneStopCause::from_scan_error(e)))?;
    if scan.last_handoff.as_deref() != Some(basename_lossy_path(archive).as_str()) {
        return Err(stop(PruneStopCause::NoHandoff));
    }
    if let (Some(key), Some(first_entry)) = (key, &scan.first_entry) {
        let body = first_entry
            .entry
            .canonical_json_body()
            .map_err(|e| stop(PruneStopCause::Chain(WriterError::Serialise(e))))?;
        super::verify::verify_root_sidecar(archive, key, &body)
            .map_err(|e| stop(PruneStopCause::RootTag(e)))?;
    }
    Ok(scan.last_hash)
}

/// The window of a backward scan, in bytes.
const SCAN_CHUNK: u64 = 4096;

/// Reads the next line of `reader` with its newline into `line`, and returns its
/// length. Zero means the end of the input.
///
/// The result is `None` when the line is longer than `cap` bytes. At most
/// `cap + 1` bytes are read to find that out.
pub(super) fn read_line_within(
    reader: &mut impl BufRead,
    cap: u64,
    line: &mut Vec<u8>,
) -> io::Result<Option<usize>> {
    line.clear();
    let read = reader.take(cap.saturating_add(1)).read_until(b'\n', line)?;
    Ok((read as u64 <= cap).then_some(read))
}

/// Whether `line` holds only ASCII whitespace. The replay, the verifier and the
/// reader skip such a line.
pub(super) fn is_blank_line(line: &[u8]) -> bool {
    line.iter().all(u8::is_ascii_whitespace)
}

/// Completes a sentence that starts with "the entry".
const ROW_PADDED_REASON: &str = "has whitespace before or after its JSON text";

/// The JSON text of a row line, or `None` when whitespace opens or closes it.
///
/// The writer puts one `\n` after the JSON and nothing else. A write that
/// stopped early can leave the last line of a file without it.
fn row_json(line: &[u8]) -> Option<&[u8]> {
    let json = line.strip_suffix(b"\n").unwrap_or(line);
    let padded = |byte: Option<&u8>| byte.is_none_or(u8::is_ascii_whitespace);
    (!padded(json.first()) && !padded(json.last())).then_some(json)
}

/// Parses a row line and returns the entry with its time in Unix milliseconds.
///
/// The writer, the verifier and the reader share it, so they accept the same
/// lines.
///
/// # Errors
///
/// What is wrong with the layout, the JSON or the timestamp, without content of
/// the line. The text completes a sentence that starts with "the entry".
pub(super) fn parse_row(line: &[u8]) -> Result<(AuditEntry, u64), String> {
    let json = row_json(line).ok_or_else(|| ROW_PADDED_REASON.to_owned())?;
    let entry: AuditEntry =
        serde_json::from_slice(json).map_err(|e| crate::redact::describe_json_error(&e))?;
    let ts_ms = super::verify::parse_audit_timestamp_ms(&entry.ts)
        .map_err(|detail| format!("has an invalid timestamp: {detail}"))?;
    Ok((entry, ts_ms))
}

/// Reads the last line before `end_offset` that is not blank, with the offset of
/// its first byte. The result is `None` when there is none.
///
/// Whitespace at the end of the line is left out. The scan runs backward and
/// grows until it holds the whole line, because a row can be longer than one
/// window. The line length is not limited.
pub(super) fn read_last_line_before(
    file: &File,
    end_offset: u64,
) -> io::Result<Option<(u64, Vec<u8>)>> {
    let mut cursor = file;
    let file_len = cursor.metadata()?.len();
    let mut scan_end = std::cmp::min(end_offset, file_len);
    let mut buf: Vec<u8> = Vec::new();
    while scan_end > 0 {
        let chunk_size = std::cmp::min(SCAN_CHUNK, scan_end);
        let chunk_start = scan_end - chunk_size;
        cursor.seek(SeekFrom::Start(chunk_start))?;
        let mut chunk = vec![
            0u8;
            usize::try_from(chunk_size)
                .map_err(|_| io::Error::other("audit log chunk size overflow"))?
        ];
        cursor.read_exact(&mut chunk)?;
        chunk.extend_from_slice(&buf);
        buf = chunk;

        while buf.last().is_some_and(u8::is_ascii_whitespace) {
            buf.pop();
        }
        if let Some(idx) = buf.iter().rposition(|&byte| byte == b'\n') {
            let start = chunk_start + idx as u64 + 1;
            return Ok(Some((start, buf.split_off(idx + 1))));
        }
        scan_end = chunk_start;
    }
    Ok((!buf.is_empty()).then_some((0, buf)))
}

/// Whether the last line before `end_offset` that is not blank is the entry with
/// `tip_hash`.
pub(super) fn entry_is_intact_at(file: &File, end_offset: u64, tip_hash: &str) -> io::Result<bool> {
    Ok(read_last_line_before(file, end_offset)?
        .is_some_and(|(_, line)| is_the_entry(&line, tip_hash)))
}

/// Whether the line that ends exactly at `end_offset` is the entry with
/// `tip_hash`, without whitespace around its JSON.
///
/// The byte before `end_offset` must be its newline. At the end of the file the
/// newline may be missing, because an anchor can stand at the end of an
/// unterminated row. The next acquisition writes the newline.
pub(super) fn entry_ends_exactly_at(
    file: &File,
    end_offset: u64,
    tip_hash: &str,
) -> io::Result<bool> {
    let line = read_line_ending_at(file, end_offset)?;
    Ok(line
        .as_deref()
        .and_then(row_json)
        .is_some_and(|json| is_the_entry(json, tip_hash)))
}

fn is_the_entry(line: &[u8], tip_hash: &str) -> bool {
    serde_json::from_slice::<AuditEntry>(line).is_ok_and(|entry| {
        compute_entry_hash_streamed(&entry, &entry.previous_entry_hash)
            .is_ok_and(|hash| hash == tip_hash)
    })
}

/// Reads the byte before `offset`, which must not be zero.
fn byte_before(file: &File, offset: u64) -> io::Result<u8> {
    let mut cursor = file;
    let mut byte = [0u8; 1];
    cursor.seek(SeekFrom::Start(offset - 1))?;
    cursor.read_exact(&mut byte)?;
    Ok(byte[0])
}

/// Reads the line that ends at `end_offset`, without its newline. At the end of
/// the file the newline may be missing.
///
/// The bytes come back unchanged, so the caller sees whitespace around an entry.
/// The line length is not limited. The result is `None` when `end_offset` is
/// zero, past the end of the file, or inside a line.
fn read_line_ending_at(file: &File, end_offset: u64) -> io::Result<Option<Vec<u8>>> {
    let len = file.metadata()?.len();
    if end_offset == 0 || len < end_offset {
        return Ok(None);
    }
    let line_end = if byte_before(file, end_offset)? == b'\n' {
        end_offset - 1
    } else if len == end_offset {
        end_offset
    } else {
        return Ok(None);
    };
    read_back_to_newline(file, line_end).map(Some)
}

/// Reads the bytes before `scan_end` back to the last newline or the start of the
/// file, without a length limit.
fn read_back_to_newline(file: &File, mut scan_end: u64) -> io::Result<Vec<u8>> {
    let mut cursor = file;
    let mut line: Vec<u8> = Vec::new();
    while scan_end > 0 {
        let chunk_size = std::cmp::min(SCAN_CHUNK, scan_end);
        let chunk_start = scan_end - chunk_size;
        cursor.seek(SeekFrom::Start(chunk_start))?;
        let mut chunk = vec![
            0u8;
            usize::try_from(chunk_size)
                .map_err(|_| io::Error::other("audit log chunk size overflow"))?
        ];
        cursor.read_exact(&mut chunk)?;
        let line_start = chunk.iter().rposition(|&byte| byte == b'\n');
        if let Some(idx) = line_start {
            chunk.drain(..=idx);
        }
        chunk.extend_from_slice(&line);
        line = chunk;
        if line_start.is_some() {
            break;
        }
        scan_end = chunk_start;
    }
    Ok(line)
}

// The writer knows the log path but cannot supply the profile name for these commands.
const BIND_CARRIERS: &str = "`stellar-agent audit bind-carriers --profile <NAME>`";
const ACKNOWLEDGE_OUTBOX_LOSS: &str =
    "`stellar-agent audit acknowledge-outbox-loss --profile <NAME>`";

/// The refusals and failures of the audit writer, its registry and the outbox.
#[derive(Debug, thiserror::Error)]
pub enum WriterError {
    /// A recovery writer does not drain, because its carriers are not the
    /// recorded files.
    #[error("{detail}")]
    CarrierRecoveryRequired {
        /// The carrier refusal, led by its own `audit.*` code.
        detail: String,
    },
    /// The locked file of a carrier is not the recorded one. It was renamed,
    /// replaced or restored.
    #[error(
        "audit.carrier_replaced: the audit {carrier} lock file is not the one the keyring records; stop every wallet process and run {BIND_CARRIERS}"
    )]
    CarrierReplaced {
        /// The carrier whose lock file differs.
        carrier: super::lock::Carrier,
    },
    /// A binding started a new outbox generation after this holder took the
    /// outbox lock. A new acquisition uses the current one.
    #[error(
        "audit.carrier_replaced: the audit outbox moved from generation {held} to generation {current} while this holder waited; retry the operation"
    )]
    CarrierGenerationChanged {
        /// The generation of the holder's lock.
        held: u64,
        /// The generation in the carrier record.
        current: u64,
    },
    /// The log has no carrier record. An open records the carriers itself only
    /// for a log without keyed evidence.
    #[error("audit.carriers_unbound: stop every wallet process and run {BIND_CARRIERS}")]
    CarriersUnbound,
    /// The platform reports no identity for a held lock file.
    #[error(
        "audit.carrier_identity_unavailable: the platform cannot identify the held audit lock file"
    )]
    CarrierIdentityUnavailable,
    /// A recovery open or a first enrollment found a carrier held.
    #[error("audit.carriers_busy: stop every wallet process before audit carrier recovery")]
    CarriersBusy,
    /// A carrier binding has not finished. Only `audit bind-carriers` can open
    /// the log, and no row is queued once the record names the new generation.
    #[error(
        "audit.carrier_binding_incomplete: stop every wallet process and rerun {BIND_CARRIERS}"
    )]
    CarrierBindingIncomplete,
    /// The watched state of the retired outbox generation changed after the
    /// binding.
    #[error(
        "audit.outbox_rows_missing: the commitment of retired audit outbox generation {generation} changed after carrier binding; a holder of that generation wrote after it was retired; see {ACKNOWLEDGE_OUTBOX_LOSS}"
    )]
    RetiredOutboxChanged {
        /// The retired generation.
        generation: u64,
    },

    /// The retained history does not verify under the audit key.
    #[error("{}; see {AUDIT_RECOVERY_GUIDE}", history_unverified_condition(.0))]
    RetainedHistoryUnverified(super::verify::VerifyError),

    /// An I/O error. After an append, the row can be in the file.
    #[error("audit log I/O error: {0}")]
    Io(#[from] io::Error),

    /// Another handle holds the sidecar or the drain lock of the log, in this
    /// process or another. It is a writer, or for a moment a check whether one of
    /// the locks is held. Readers are not blocked.
    #[error(
        "audit log file is locked by another process ({})",
        super::AUDIT_WRITER_LOCKED
    )]
    FileLocked,

    /// The log path is a root or empty path, or its file name is missing or not
    /// UTF-8.
    #[error("audit log path contract violated: {detail}")]
    PathContract {
        /// The violated rule.
        detail: String,
    },

    /// A row could not be serialized.
    #[error("audit log serialisation error: {0}")]
    Serialise(#[from] serde_json::Error),

    /// A stored line is not a row as the writer writes it: its layout, its JSON
    /// or its timestamp is wrong.
    #[error("audit log parse error: the entry {detail}")]
    EntryParse {
        /// What is wrong, without content of the line.
        detail: String,
    },

    /// A stored hash string is malformed.
    #[error("audit log hash chain error: {0}")]
    Hash(#[source] super::chain::HashError),

    /// A rotation archived the log and could not create the new active file.
    ///
    /// The writer refuses every later write and keyed acquisition with the same
    /// cause. Only a new open recovers. The registry keeps a cached writer until
    /// the process ends.
    #[error(
        "audit.partial_rotation: the audit log was archived as {}, and its new active file could \
         not be created ({create_error}); {}",
        .archive_name.display(),
        partial_rotation_remedy(*.create_error)
    )]
    PartialRotation {
        /// The file name of the archive.
        archive_name: PathBuf,
        /// The kind of the I/O error of the create.
        create_error: io::ErrorKind,
    },

    /// The chain of the active file or of an archive is broken.
    ///
    /// The message leaves out the stored hash, because whoever writes the log
    /// chooses that text.
    #[error(
        "audit log hash chain broken at open: entry {entry_idx} does not chain from the entry \
         before it"
    )]
    ChainBrokenAtOpen {
        /// The one-based index of the entry, counted from the start of the
        /// replayed range.
        entry_idx: usize,
    },

    /// The profile already has a cached writer for another log path.
    #[error(
        "audit writer registry path mismatch for profile '{profile_name}': \
         the requested path must match cached path {cached_path:?} \
         (audit.registry_path_mismatch)"
    )]
    PathMismatch {
        /// The profile name.
        profile_name: String,
        /// The path of the cached writer.
        cached_path: PathBuf,
    },

    /// The profile already has a cached writer with another audit key, or one
    /// of the two has no key.
    ///
    /// Rows under the wrong key would not verify, so the registry does not hand
    /// that writer out.
    #[error(
        "audit writer registry HMAC key mismatch for profile '{profile_name}': \
         the cached writer was opened with a different HMAC key \
         (audit.registry_hmac_key_mismatch)"
    )]
    HmacKeyMismatch {
        /// The profile name.
        profile_name: String,
    },

    /// The key of a keyed open is not the stored audit key.
    ///
    /// Usually a key rotation ran after the caller loaded its key. The log, the
    /// outbox and the store are unchanged. An open with the stored key
    /// succeeds.
    #[error(
        "audit.key_replaced: the audit key this writer loaded is not the profile's \
         stored audit key; no row was written; open the log again to load the stored key"
    )]
    AuditKeyReplaced,

    /// The files of the log are in a state that the writer must not continue
    /// from.
    ///
    /// An open reports an interrupted write or rotation this way. A later
    /// acquisition or a retried rotation reports a root sidecar that is missing
    /// or does not verify. Nothing is repaired, because a repair could hide a
    /// tampered file. The operator must inspect the audit directory and repair the
    /// log before opening it again.
    #[error("{INTEGRITY_VIOLATION_LEAD}{0}")]
    IntegrityViolation(#[from] super::verify::VerifyError),

    /// The log no longer matches its anchor or the writer that holds it.
    ///
    /// The file was cut, extended, replaced or rewritten, or a row past the
    /// anchor lacks a valid tag. The message contains counts and offsets but no
    /// hash, because an error reaches more readers than the log does.
    ///
    /// The operator first finds out why the file changed and then runs
    /// `stellar-agent audit reanchor --profile <name> --acknowledge-rollback`.
    #[error(
        "audit.tip_anchor_mismatch: {reason}; anchored at {expected_count} entries / \
         {expected_offset} bytes, file is {actual_len} bytes"
    )]
    TipAnchorMismatch {
        /// Entries the anchor names, or the writer's own count without an
        /// anchor.
        expected_count: u64,
        /// The end offset the anchor names, or the writer's own.
        expected_offset: u64,
        /// The length of the file at the path, or zero without one.
        actual_len: u64,
        /// Which check failed, from a fixed set of texts.
        reason: &'static str,
    },

    /// The anchor of the log is gone, although the log shows that one was
    /// written.
    ///
    /// Without this refusal, someone could delete the anchor, cut the log and
    /// have the rest adopted as a new log. The recovery is that of
    /// [`WriterError::TipAnchorMismatch`].
    #[error(
        "audit.tip_anchor_missing: no tip anchor is stored for this log path, although \
         {evidence}; the file holds {entry_count} entries / {actual_len} bytes"
    )]
    TipAnchorMissing {
        /// What shows the earlier anchor.
        evidence: PriorAnchoring,
        /// Entries in the active file.
        entry_count: u64,
        /// The length of the active file in bytes.
        actual_len: u64,
    },

    /// The store of the anchor could not be read or written, or holds an
    /// unusable value.
    ///
    /// The log is then not proved current, so a caller that needs the proof
    /// must refuse.
    #[error("audit.tip_anchor_unavailable: audit log tip anchor unavailable: {0}")]
    TipAnchorStore(#[from] TipAnchorStoreError),

    /// The writer has no anchor store, or was opened in a mode that does not
    /// allow the call.
    #[error("audit log tip anchor repair requested on a writer with no anchor store")]
    TipAnchorUnavailable,

    /// An archive cannot carry the chain, or its name cannot be used.
    ///
    /// Either the newest archive does not end on a handoff that names it, or no
    /// free name for the next archive exists. The writer neither chains from an
    /// unproved row nor replaces a file. The
    /// operator moves a file that is no archive of this log out of the directory.
    #[error("audit.rotation_bridge_unusable: {reason} (archive {archive_name})")]
    RotationBridgeUnusable {
        /// The file name of the archive, or of the archive the rotation would
        /// create.
        archive_name: String,
        /// Which check failed, from a fixed set of texts.
        reason: &'static str,
    },

    /// The outbox lock stayed held for the whole wait.
    /// [`WriterError::FileLocked`] is about the writer sidecar instead.
    #[error(
        "audit.outbox_busy: the audit outbox lock stayed held for {} ms; another \
         process is appending to or draining the outbox",
        super::outbox::outbox_lock_wait().as_millis()
    )]
    OutboxBusy,

    /// A line of the outbox does not parse, does not authenticate or is out of
    /// place, or the queue cannot advance. The outbox is unchanged.
    ///
    /// Anyone who can write the audit directory can plant a line, and this
    /// error reaches agents. It therefore names the position and the class of
    /// the failure, never the content.
    #[error(
        "audit.outbox_unusable: line {line} of the audit outbox is unusable \
         ({reason} at column {column}); the outbox is left unchanged"
    )]
    OutboxUnusable {
        /// The one-based line, or 1 when no single line is at fault.
        line: usize,
        /// The one-based column, or 1 for a failure without a column.
        column: usize,
        /// The class of the failure, from a fixed set of texts.
        reason: &'static str,
    },

    /// The consent evidence files do not match the owner state. No command
    /// repairs this, because only the last trusted owner entry of the keyring can
    /// prove which consents were delivered.
    #[error(
        "audit.outbox_evidence_unusable: the consent evidence files do not match the trusted \
         owner state ({reason}); nothing was changed"
    )]
    OutboxEvidenceUnusable {
        /// The class of the failure, from a fixed set of texts. It never
        /// contains file content.
        reason: &'static str,
    },

    /// The serialized row is longer than [`MAX_ROW_BYTES`] and was not written.
    ///
    /// [`AuditWriter::write_entry`] checks this before anything else changes. A
    /// row from [`AuditWriter::write_built`] exists only after the drain and a
    /// due rotation, so those can have happened.
    #[error(
        "audit.row_too_large: the serialized row is {bytes} bytes, over the {cap}-byte \
         cap; the row was not written"
    )]
    RowTooLarge {
        /// The length of the row in bytes, newline included.
        bytes: u64,
        /// The limit, [`MAX_ROW_BYTES`].
        cap: u64,
    },
    /// The outbox does not hold its committed rows unchanged and in order.
    #[error(
        "audit.outbox_rows_missing: the audit outbox does not hold the {recorded} queued rows the keyring records, unchanged and in order ({found} complete lines found); queued operator rows were removed or changed outside the wallet; see {ACKNOWLEDGE_OUTBOX_LOSS}"
    )]
    OutboxRowsMissing {
        /// Rows the keyring commits, or the expected position of a misplaced
        /// row.
        recorded: u64,
        /// Complete lines found, or the position of a misplaced row. Zero for an
        /// untagged line that must not follow the committed rows.
        found: u64,
    },
    /// The outbox is full. The row was not queued, and the next drain makes
    /// room.
    #[error(
        "audit.outbox_full: the audit outbox holds {queued} queued rows, its {cap}-row cap; \
         nothing was queued; the next drain by the process holding the audit log makes room"
    )]
    OutboxFull {
        /// Rows in the outbox.
        queued: u64,
        /// The limit, [`super::outbox::MAX_OUTBOX_ROWS`].
        cap: u64,
    },
    /// The row would exceed [`MAX_ROW_BYTES`] in the log and was not queued. A
    /// queued row of that size would stop every drain.
    #[error(
        "audit.outbox_row_too_large: the queued row would be {bytes} bytes in the audit log, \
         over the {cap}-byte cap; nothing was queued"
    )]
    OutboxRowTooLarge {
        /// The length of the row in the log in bytes, tag and newline included.
        bytes: u64,
        /// The limit, [`MAX_ROW_BYTES`].
        cap: u64,
    },
    /// The outbox shows no loss to acknowledge.
    #[error(
        "audit.outbox_loss_not_found: no committed outbox loss was found; nothing was acknowledged"
    )]
    OutboxLossNotFound,

    /// The removal of the permissions failed after the row of an outbox-loss
    /// acknowledgement was written.
    ///
    /// The loss is still there, so a rerun of the acknowledgement tries the
    /// removal again.
    #[error("approval revocation failed: {0}")]
    RevocationFailed(#[source] ApprovalError),

    /// A line of the outbox, or a row to append to it, is not an operator row. The
    /// outbox is unchanged.
    ///
    /// `is_operator_row` in `outbox.rs` decides the kinds. A queued row of another
    /// kind would refuse every later drain. For such a row on disk, the operator
    /// acknowledges the loss of the outbox.
    #[error(
        "audit.outbox_unusable: line {line} of the audit outbox can hold only an operator row, \
         and this row is not one; the outbox is left unchanged"
    )]
    OutboxRowKindRefused {
        /// The one-based line that holds the row or would get it.
        line: usize,
    },

    /// An open without the audit key found a log of a keyed or anchored writer.
    ///
    /// A row without a tag would escape the checks of such a log.
    #[error(
        "audit.chain_key_unavailable: {evidence}; only a writer holding the profile's audit key \
         appends to this log"
    )]
    KeyedLogNeedsKey {
        /// What the log shows.
        evidence: &'static str,
    },

    /// A re-anchor found rows without a valid tag at the end of the file, and
    /// the operator did not acknowledge them. Nothing was written. The recovery
    /// is `audit reanchor` with `--acknowledge-unauthenticated-tail`.
    #[error(
        "audit.reanchor_failed: {count} entries past the last authenticated entry carry no \
         valid entry tag; nothing was written"
    )]
    UnauthenticatedTailNotAcknowledged {
        /// Rows after the last one with a valid tag.
        count: u64,
    },

    /// An earlier write or sync of this writer failed, and its bytes can be in
    /// the file.
    ///
    /// The next acquisition through the registry replays the file and accounts
    /// for them.
    #[error(
        "audit.io_error: an append to the audit log failed after its row may have been written \
         ({kind}); fix the cause, then retry: the next acquisition of the audit writer replays \
         the log"
    )]
    AppendUnsettled {
        /// The kind of that I/O error.
        kind: io::ErrorKind,
    },

    /// A re-anchor found a rotation handoff without a valid tag at the end of
    /// the file. No quarantine row may follow it there. Nothing was written.
    #[error(
        "audit.reanchor_failed: the active file ends on a rotation handoff without a valid \
         entry tag at line {line}; remove that line, then rerun `stellar-agent audit reanchor --profile <NAME>`"
    )]
    UnauthenticatedHandoff {
        /// The one-based line of the handoff in the active file.
        line: usize,
    },
}

/// What the message of [`WriterError::IntegrityViolation`] puts before the
/// verifier's own message.
const INTEGRITY_VIOLATION_LEAD: &str = "audit log integrity violation: ";

/// The message of [`WriterError::RetainedHistoryUnverified`] without its link to
/// the recovery page, for a refusal that prints the link itself.
fn history_unverified_condition(cause: &super::verify::VerifyError) -> String {
    format!(
        "audit.history_unverified: the retained audit history does not verify ({})",
        cause.wire_code()
    )
}

/// The recovery that [`WriterError::PartialRotation`] names.
///
/// This writer did not create an existing file. The operator therefore looks at
/// it before a fresh open appends to it.
fn partial_rotation_remedy(create_error: io::ErrorKind) -> &'static str {
    if create_error == io::ErrorKind::AlreadyExists {
        "first inspect the file at the active path, then end this process and start again"
    } else {
        "end this process and start again"
    }
}

/// Describes a condition of the log for an operator. The text starts with an
/// `audit.*` sub-code, except that of [`WriterError::IntegrityViolation`].
///
/// The text leaves out the link to [`AUDIT_RECOVERY_GUIDE`], because
/// [`ValidationError::AuditLogUnusable`] prints it after every detail. The
/// message of the error itself keeps the link for a caller that shows it alone.
///
/// `None` means that the caller must report the error itself. That applies to
/// a held lock, an anchor mismatch, a missing anchor, a writer without an anchor store, and
/// the registry conflicts. [`audit_writer_refusal`] covers them all.
///
/// [`ValidationError::AuditLogUnusable`]: crate::error::ValidationError::AuditLogUnusable
#[must_use]
pub fn audit_log_unusable_detail(e: &WriterError) -> Option<String> {
    use super::verify::{VerifyError, partial_rotation_condition};

    match e {
        WriterError::FileLocked => None,
        WriterError::IntegrityViolation(VerifyError::PartialRotation {
            state,
            recovery_hint,
        }) => Some(format!(
            "{INTEGRITY_VIOLATION_LEAD}{}",
            partial_rotation_condition(state, recovery_hint)
        )),
        WriterError::RetainedHistoryUnverified(cause) => Some(history_unverified_condition(cause)),
        WriterError::RotationBridgeUnusable { .. }
        | WriterError::IntegrityViolation(_)
        | WriterError::CarrierRecoveryRequired { .. }
        | WriterError::CarrierReplaced { .. }
        | WriterError::CarrierGenerationChanged { .. }
        | WriterError::CarriersUnbound
        | WriterError::CarrierIdentityUnavailable
        | WriterError::CarriersBusy
        | WriterError::CarrierBindingIncomplete
        | WriterError::RetiredOutboxChanged { .. }
        | WriterError::OutboxBusy
        | WriterError::OutboxUnusable { .. }
        | WriterError::OutboxEvidenceUnusable { .. }
        | WriterError::RowTooLarge { .. }
        | WriterError::OutboxRowsMissing { .. }
        | WriterError::OutboxFull { .. }
        | WriterError::OutboxRowTooLarge { .. }
        | WriterError::OutboxLossNotFound
        | WriterError::RevocationFailed(_)
        | WriterError::OutboxRowKindRefused { .. }
        | WriterError::KeyedLogNeedsKey { .. }
        | WriterError::AuditKeyReplaced
        | WriterError::UnauthenticatedTailNotAcknowledged { .. }
        | WriterError::UnauthenticatedHandoff { .. }
        | WriterError::PartialRotation { .. }
        | WriterError::AppendUnsettled { .. } => Some(e.to_string()),
        WriterError::ChainBrokenAtOpen { entry_idx } => Some(format!(
            "audit.chain_broken: the log's own hash chain is broken at entry {entry_idx}; \
             the file was modified outside the writer"
        )),
        WriterError::TipAnchorStore(detail) => Some(format!(
            "audit.tip_anchor_unavailable: the tip anchor could not be read or written \
             ({detail}); the keyring must be reachable before a value-moving verb can prove \
             the log has not been rolled back"
        )),
        WriterError::PathContract { detail } => Some(format!("audit.path_contract: {detail}")),
        // The wallet raises this kind itself, with a text that names the file
        // and what to do; see [`super::verify::open_regular_file_io`].
        WriterError::Io(err) if err.kind() == io::ErrorKind::InvalidInput => {
            Some(format!("audit.io_error: {err}"))
        }
        WriterError::Io(err) => Some(format!(
            "audit.io_error: the audit log could not be read or written ({})",
            err.kind()
        )),
        WriterError::Serialise(_) | WriterError::EntryParse { .. } | WriterError::Hash(_) => Some(
            "audit.parse_error: the audit log could not be parsed or hashed; the file was \
             modified outside the writer"
                .to_owned(),
        ),
        WriterError::TipAnchorUnavailable => None,
        WriterError::TipAnchorMismatch { .. }
        | WriterError::TipAnchorMissing { .. }
        | WriterError::PathMismatch { .. }
        | WriterError::HmacKeyMismatch { .. } => None,
    }
}

/// Returns the [`WalletError`] for a caller that refuses because it cannot
/// write a required audit row.
///
/// - A held lock needs no log repair and has its own message.
/// - A mismatched or missing anchor has its own error, because only
///   `audit reanchor` resolves it.
/// - A full outbox, an oversized outbox row and unusable consent evidence have
///   their own codes.
/// - Any other condition with an [`audit_log_unusable_detail`] is
///   [`ValidationError::AuditLogUnusable`].
/// - The rest is [`ValidationError::AuditWriterOpenFailed`].
///
/// [`WalletError`]: crate::error::WalletError
/// [`ValidationError::AuditLogUnusable`]: crate::error::ValidationError::AuditLogUnusable
/// [`ValidationError::AuditWriterOpenFailed`]: crate::error::ValidationError::AuditWriterOpenFailed
#[must_use]
pub fn audit_writer_refusal(profile: &str, e: &WriterError) -> crate::error::WalletError {
    use crate::error::{ValidationError, WalletError};

    if matches!(e, WriterError::FileLocked) {
        return WalletError::Validation(ValidationError::AuditWriterLocked {
            profile: profile.to_owned(),
        });
    }
    if let WriterError::TipAnchorMismatch { reason, .. } = e {
        return WalletError::Validation(ValidationError::AuditTipAnchorMismatch {
            profile: profile.to_owned(),
            reason: (*reason).to_owned(),
        });
    }
    if let WriterError::TipAnchorMissing { evidence, .. } = e {
        return WalletError::Validation(ValidationError::AuditTipAnchorMissing {
            profile: profile.to_owned(),
            evidence: evidence.describe().to_owned(),
        });
    }
    if matches!(e, WriterError::OutboxFull { .. }) {
        return WalletError::Validation(ValidationError::AuditOutboxFull {
            detail: e.to_string(),
        });
    }
    if matches!(e, WriterError::OutboxRowTooLarge { .. }) {
        return WalletError::Validation(ValidationError::AuditOutboxRowTooLarge {
            detail: e.to_string(),
        });
    }
    if matches!(e, WriterError::OutboxEvidenceUnusable { .. }) {
        return WalletError::Validation(ValidationError::AuditOutboxEvidenceUnusable {
            detail: e.to_string(),
        });
    }
    if let Some(detail) = audit_log_unusable_detail(e) {
        return WalletError::Validation(ValidationError::AuditLogUnusable {
            profile: profile.to_owned(),
            detail,
        });
    }
    WalletError::Validation(ValidationError::AuditWriterOpenFailed {
        profile: profile.to_owned(),
    })
}

/// Returns the file name of `path` for messages, so that they do not reveal the
/// directory. A name that is not UTF-8 becomes `<non-utf8>`.
pub(crate) fn basename_lossy_path(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("<non-utf8>")
        .to_owned()
}

/// Refuses a log whose directory shows an interrupted write or rotation.
///
/// The states are checked in this order within one directory entry, and the
/// last one after the listing:
///
/// 1. [`PartialRotationState::OrphanSidecar`]: a root sidecar of an archive
///    that does not exist. A rotation stopped between its two renames, or a
///    prune between its two deletions and the marker does not prove it.
/// 2. [`PartialRotationState::MidRename`]: a temporary file of this log. A
///    sidecar or marker write stopped before its rename.
/// 3. [`PartialRotationState::PartialHandoffWrite`]: the last line of the log
///    is not JSON. An append stopped in the middle.
///
/// A sidecar that [`is_pruned_sidecar`] accepts is no such state. Those sidecars
/// are returned, and the caller tries to remove them unless it opens for a
/// re-anchor.
///
/// The caller must hold the writer lock, because a live writer passes through
/// all three.
///
/// # Errors
///
/// - [`WriterError::IntegrityViolation`] with the state.
/// - [`WriterError::Io`] when the directory cannot be listed or the log cannot
///   be read.
///
/// [`PartialRotationState::OrphanSidecar`]: super::verify::PartialRotationState::OrphanSidecar
/// [`PartialRotationState::MidRename`]: super::verify::PartialRotationState::MidRename
/// [`PartialRotationState::PartialHandoffWrite`]: super::verify::PartialRotationState::PartialHandoffWrite
fn detect_partial_rotation(
    log_path: &Path,
    active_file: &File,
    hmac_key: Option<&[u8; 32]>,
) -> Result<Vec<PathBuf>, WriterError> {
    use super::verify::{PartialRotationState, VerifyError};

    let parent = super::outbox::effective_parent(log_path)?;
    let stem = match log_path.file_name().and_then(|s| s.to_str()) {
        Some(s) => s,
        None => return Ok(Vec::new()),
    };
    let mut pruned_sidecars = Vec::new();

    for dir_entry in fs::read_dir(parent)? {
        let entry_path = log_path.with_file_name(dir_entry?.file_name());
        let entry_name = match entry_path.file_name().and_then(|s| s.to_str()) {
            Some(n) => n.to_owned(),
            None => continue,
        };

        if let Some(log_name) = entry_name.strip_suffix(".root_hmac") {
            // The sidecar of the active file is not an archive's.
            if is_rotated_sibling(stem, log_name) {
                let expected_log = log_path.with_file_name(log_name);
                // A symlink or a directory under the archive name is no
                // archive.
                let expected_log_is_regular_file = fs::symlink_metadata(&expected_log)
                    .map(|m| m.is_file())
                    .unwrap_or(false);
                if !expected_log_is_regular_file
                    && is_pruned_sidecar(log_path, stem, log_name, &entry_path, hmac_key)
                {
                    pruned_sidecars.push(entry_path);
                    continue;
                }
                if !expected_log_is_regular_file {
                    return Err(WriterError::IntegrityViolation(
                        VerifyError::PartialRotation {
                            state: PartialRotationState::OrphanSidecar {
                                sidecar_path: entry_path,
                                expected_log_path: expected_log,
                            },
                            recovery_hint: "if the log file was not moved elsewhere, move the \
                                            sidecar out of the audit folder"
                                .to_owned(),
                        },
                    ));
                }
            }
        }

        if is_lineage_tmp(stem, &entry_name) {
            // The size of a symlink target would be chosen by whoever planted
            // the link.
            let meta = fs::symlink_metadata(&entry_path);
            let is_regular = meta.as_ref().map(|m| m.is_file()).unwrap_or(false);
            let size_bytes = if is_regular {
                meta.map(|m| m.len()).unwrap_or(0)
            } else {
                0
            };
            return Err(WriterError::IntegrityViolation(
                VerifyError::PartialRotation {
                    state: PartialRotationState::MidRename {
                        tmp_path: entry_path,
                        size_bytes,
                    },
                    recovery_hint: "move the tmp file out of the audit folder".to_owned(),
                },
            ));
        }
    }

    // A symlink at the log path is not scanned.
    let log_is_regular_file = fs::symlink_metadata(log_path)
        .map(|m| m.is_file())
        .unwrap_or(false);
    if log_is_regular_file {
        refuse_partial_last_entry(active_file, log_path)?;
    }

    Ok(pruned_sidecars)
}

/// Whether `sidecar` is what an interrupted prune left of the archive
/// `archive_name`.
///
/// The prune writes its marker, deletes the archive and then its sidecar. The
/// marker is therefore the proof. It must verify under `hmac_key`, and the
/// archive must sort before the oldest file that it retains. Anything at the
/// name of the archive, also a link, disproves the deletion. So does a sidecar
/// that is not a regular file, or a marker that cannot be read.
fn is_pruned_sidecar(
    log_path: &Path,
    stem: &str,
    archive_name: &str,
    sidecar: &Path,
    hmac_key: Option<&[u8; 32]>,
) -> bool {
    let Some(key) = hmac_key else {
        return false;
    };
    let archive_absent = fs::symlink_metadata(log_path.with_file_name(archive_name))
        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
    if !archive_absent || !fs::symlink_metadata(sidecar).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(Some(marker)) = read_prune_marker(log_path) else {
        return false;
    };
    let oldest = marker.data.oldest.file.as_str();
    marker.verify_tag(key) && is_rotated_sibling(stem, oldest) && archive_name < oldest
}

/// Refuses a log whose last line is torn.
///
/// # Errors
///
/// [`WriterError::IntegrityViolation`] for a torn line, and [`WriterError::Io`]
/// when the file cannot be read.
fn refuse_partial_last_entry(active_file: &File, log_path: &Path) -> Result<(), WriterError> {
    if let Some(state) = detect_partial_last_entry(active_file, log_path)? {
        return Err(WriterError::IntegrityViolation(
            super::verify::VerifyError::PartialRotation {
                state,
                recovery_hint: "check your payments and copy the audit folder before you cut off \
                                the incomplete entry"
                    .to_owned(),
            },
        ));
    }

    Ok(())
}

/// Reports a last line that is not JSON, or `None`. Blank lines after it are
/// skipped.
///
/// A line that is JSON is complete, also without its newline. The chain scan
/// reports that newline as missing, and [`ChainScan::terminate_last_line`]
/// writes it.
fn detect_partial_last_entry(
    file: &File,
    log_path: &Path,
) -> io::Result<Option<super::verify::PartialRotationState>> {
    let file_size_bytes = file.metadata()?.len();
    let Some((partial_entry_offset, line)) = read_last_line_before(file, file_size_bytes)? else {
        return Ok(None);
    };
    if serde_json::from_slice::<serde_json::Value>(&line).is_ok() {
        return Ok(None);
    }
    Ok(Some(
        super::verify::PartialRotationState::PartialHandoffWrite {
            log_path: log_path.to_path_buf(),
            file_size_bytes,
            partial_entry_offset,
        },
    ))
}

/// The writers this process has open, one per profile name.
///
/// A second open of a log in the same process would be refused, so the callers
/// share one writer. The registry is process-wide, because a registry per
/// thread would open the log twice.
///
/// # One writer per name
///
/// A request gets the cached writer only when its log path and its audit key
/// match. The first open decides both. A name reused for another log or key is
/// refused instead of writing rows to the wrong place.
///
/// The writer is opened outside the registry lock, so a slow open does not
/// block other profiles. Two threads can therefore open the same log at once,
/// and one of them can get [`WriterError::FileLocked`]. A caller that cannot
/// accept that acquires the handle once and shares it.
///
/// # Replaced logs
///
/// When the log was replaced under a cached writer, the entry stays and answers
/// with that refusal while a caller still holds the writer. After that, the
/// next acquisition opens the file at the path.
///
/// # Poisoned locks
///
/// A panic under the registry lock makes every later acquisition fail with
/// [`WriterError::Io`]. A panic under a writer's lock does the same for the
/// keyed acquisitions of that profile. Neither is repaired within the process,
/// so the caller must treat the error as fatal for its audit rows.
pub struct AuditWriterRegistry;

/// A writer that is ready for one row, with its drain, checks and rotation
/// done.
///
/// [`AuditWriter::prepare_entry`] returns it. It borrows the writer, so nothing
/// can come before the row.
pub struct PreparedAuditEntry<'a> {
    writer: &'a mut AuditWriter,
}

impl PreparedAuditEntry<'_> {
    /// Appends the row without a further drain or rotation.
    ///
    /// # Errors
    ///
    /// - [`WriterError::RowTooLarge`], [`WriterError::Serialise`] and
    ///   [`WriterError::Hash`]. The row is not written.
    /// - [`WriterError::Io`]. The row can be in the file. See
    ///   [`AuditWriter::write_entry`].
    ///
    /// A failed anchor write is not an error here.
    pub fn write(self, entry: AuditEntry) -> Result<(), WriterError> {
        self.writer.commit_append(entry)
    }

    /// Appends the row and requires the anchor to cover it.
    ///
    /// Without an anchor store the second part always passes.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::write`] and of
    /// [`AuditWriter::require_anchor_current`]. After an error of the second
    /// kind the row is durable, but the caller must not act on it.
    pub fn write_anchored(self, entry: AuditEntry) -> Result<(), WriterError> {
        self.writer.commit_append(entry)?;
        self.writer.require_anchor_current()
    }
}

/// A cached writer with what a later request must match.
struct RegistryEntry {
    /// The path of the first open, compared as it was passed.
    log_path: PathBuf,
    /// The hash of the audit key, or `None` without a key. The key itself stays
    /// in the writer.
    hmac_key_fingerprint: Option<[u8; 32]>,
    handle: Arc<Mutex<AuditWriter>>,
    /// Set when the log was replaced under this writer.
    ///
    /// The writer keeps the sidecar lock while a caller holds it. A fresh open
    /// would then report a locked log and send the operator to stop this very
    /// process. The entry answers with the replacement until nobody else holds
    /// the writer.
    evicted: Option<EvictedWriter>,
}

impl RegistryEntry {
    fn validate_request(
        &self,
        profile_name: &str,
        log_path: &Path,
        incoming_fingerprint: Option<[u8; 32]>,
    ) -> Result<(), WriterError> {
        if self.log_path != log_path {
            return Err(WriterError::PathMismatch {
                profile_name: profile_name.to_owned(),
                cached_path: self.log_path.clone(),
            });
        }
        if self.hmac_key_fingerprint != incoming_fingerprint {
            return Err(WriterError::HmacKeyMismatch {
                profile_name: profile_name.to_owned(),
            });
        }
        Ok(())
    }
}

/// The anchor coordinates of a replacement refusal, so that the registry can
/// repeat it.
struct EvictedWriter {
    expected_count: u64,
    expected_offset: u64,
}

impl EvictedWriter {
    /// The length is read again, because the file at the path can still change.
    fn refusal(&self, log_path: &Path) -> WriterError {
        WriterError::TipAnchorMismatch {
            expected_count: self.expected_count,
            expected_offset: self.expected_offset,
            actual_len: fs::metadata(log_path).map(|m| m.len()).unwrap_or(0),
            reason: LOG_REPLACED_REASON,
        }
    }
}

static REGISTRY: OnceLock<Mutex<HashMap<String, RegistryEntry>>> = OnceLock::new();

struct RegistryAcquisition {
    handle: Arc<Mutex<AuditWriter>>,
    opened: bool,
    facts: Option<VerifiedTipFacts>,
}

impl AuditWriterRegistry {
    /// Removes one registry entry so tests can observe ownership by a proof alone.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn remove_for_test(profile_name: &str) {
        if let Some(registry) = REGISTRY.get()
            && let Ok(mut registry) = registry.lock()
        {
            registry.remove(profile_name);
        }
    }

    /// Returns the writer of `profile_name` without an audit key and opens it
    /// when needed.
    ///
    /// The writer checks no anchor and tags no row. A log that shows keyed rows
    /// refuses it.
    ///
    /// `profile_name` is only the key of the registry. The caller builds
    /// `log_path`, normally with
    /// [`default_audit_log_path_for`](crate::profile::schema::default_audit_log_path_for).
    ///
    /// # Errors
    ///
    /// - [`WriterError::PathContract`] when the file name is not UTF-8. This is
    ///   checked before the cache.
    /// - [`WriterError::PathMismatch`] when the cached writer has another path.
    /// - [`WriterError::HmacKeyMismatch`] when the cached writer has an audit
    ///   key.
    /// - [`WriterError::Io`] when the registry lock is poisoned.
    /// - The errors of [`AuditWriter::open`] without `access`.
    pub fn get_or_open_unkeyed(
        profile_name: &str,
        log_path: &Path,
    ) -> Result<Arc<Mutex<AuditWriter>>, WriterError> {
        Self::get_or_open_inner(profile_name, log_path, None, false)
            .map(|acquisition| acquisition.handle)
    }

    /// Returns the writer of `profile_name` with its audit key and anchor store
    /// and opens it when needed.
    ///
    /// Every call proves the log, because a rollback can happen while the
    /// writer is cached. A cached writer runs
    /// [`AuditWriter::verify_tip_anchor`], and a new one did the same in its
    /// open. The queued outbox rows are then in the log, unless
    /// [`AuditWriter::drain_outbox`] deferred a consent batch.
    ///
    /// A cached writer whose log was replaced is evicted, since its handle
    /// stays on the old file. The next acquisition after its last holder checks
    /// the file at the path against the anchor. An older copy refuses. The
    /// original file put back is accepted, unless the anchor names an owed row.
    ///
    /// The anchor store of `access` counts only when the call opens the writer. A
    /// cached writer keeps its own, and only the path and the key are compared.
    /// Every call for a profile must therefore use the same store.
    ///
    /// # Errors
    ///
    /// - The errors of [`AuditWriterRegistry::get_or_open_unkeyed`] about the
    ///   path, the cache and the lock. [`WriterError::HmacKeyMismatch`] also
    ///   means that the cached writer has another key or none.
    /// - The errors of [`AuditWriter::open`] with `access`.
    /// - The errors of [`AuditWriter::verify_tip_anchor`].
    pub fn get_or_open_keyed(
        profile_name: &str,
        log_path: &Path,
        access: KeyedAuditAccess,
    ) -> Result<Arc<Mutex<AuditWriter>>, WriterError> {
        Self::acquire_keyed(profile_name, log_path, access, false).map(|(handle, _)| handle)
    }

    /// Returns the writer as [`Self::get_or_open_keyed`] does, with the facts
    /// of its tip.
    ///
    /// The facts are taken under the guard of the verification, so no other row
    /// can come between.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::get_or_open_keyed`] and
    /// [`AuditWriter::verified_tip_facts`].
    pub fn keyed_tip_facts(
        profile_name: &str,
        log_path: &Path,
        access: KeyedAuditAccess,
    ) -> Result<(Arc<Mutex<AuditWriter>>, VerifiedTipFacts), WriterError> {
        let (handle, facts) = Self::acquire_keyed(profile_name, log_path, access, true)?;
        Ok((handle, facts.ok_or(WriterError::TipAnchorUnavailable)?))
    }

    /// Drains the outbox of every cached keyed writer and returns how many
    /// passed their check.
    ///
    /// The MCP server calls this when it exits. Rows that other processes
    /// queued while it held the writer then reach the log. Otherwise they stay
    /// queued until the next keyed command, which can be long after a halt.
    ///
    /// No writer is opened. A writer without a key does not drain, and an
    /// evicted one no longer holds the file at its path, so both are skipped.
    ///
    /// Each writer runs [`AuditWriter::verify_tip_anchor`]. Its lock is awaited
    /// for [`EXIT_DRAIN_LOCK_WAIT`] at most, but the check itself has no time
    /// limit. Every failure is logged, and the other writers still run. Rows
    /// that were not drained stay queued. A failed history check can come after
    /// the rows are in the log.
    ///
    /// A poisoned registry lock gives zero and a warning.
    #[must_use]
    pub fn drain_cached_outboxes() -> usize {
        REGISTRY.get().map_or(0, drain_cached_outboxes_in)
    }

    fn acquire_keyed(
        profile_name: &str,
        log_path: &Path,
        access: KeyedAuditAccess,
        collect_facts: bool,
    ) -> Result<(Arc<Mutex<AuditWriter>>, Option<VerifiedTipFacts>), WriterError> {
        let binding = access.binding_history();
        let RegistryAcquisition {
            handle,
            opened,
            facts,
        } = Self::get_or_open_inner(profile_name, log_path, Some(access), collect_facts)?;
        if opened {
            return Ok((handle, facts));
        }
        match reconcile_cached_tip_anchor(&handle, binding, collect_facts) {
            Ok(facts) => Ok((handle, facts)),
            Err(e) => {
                if let WriterError::TipAnchorMismatch {
                    expected_count,
                    expected_offset,
                    reason,
                    ..
                } = &e
                    && *reason == LOG_REPLACED_REASON
                {
                    Self::evict(
                        profile_name,
                        EvictedWriter {
                            expected_count: *expected_count,
                            expected_offset: *expected_offset,
                        },
                    );
                }
                Err(e)
            }
        }
    }

    /// Marks the cached writer as evicted. See [`RegistryEntry::evicted`].
    ///
    /// Nothing happens with a poisoned registry, because the acquisition is
    /// refused in any case.
    fn evict(profile_name: &str, evicted: EvictedWriter) {
        let Some(registry) = REGISTRY.get() else {
            return;
        };
        let Ok(mut map) = registry.lock() else {
            return;
        };
        if let Some(entry) = map.get_mut(profile_name) {
            entry.evicted = Some(evicted);
        }
    }

    /// Returns the cached writer or opens one.
    ///
    /// When `opened` is `true`, the open already proved the log and the caller
    /// need not do it again.
    fn get_or_open_inner(
        profile_name: &str,
        log_path: &Path,
        access: Option<KeyedAuditAccess>,
        collect_facts: bool,
    ) -> Result<RegistryAcquisition, WriterError> {
        utf8_log_file_name(log_path).map_err(|detail| WriterError::PathContract {
            detail: detail.to_owned(),
        })?;
        let incoming_fingerprint = access.as_ref().map(KeyedAuditAccess::key_fingerprint);

        let registry = REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
        {
            let mut map = registry.lock().map_err(|_| {
                WriterError::Io(io::Error::other(
                    "audit writer registry mutex poisoned; cannot open writer",
                ))
            })?;

            let mut drop_tombstone = false;
            if let Some(entry) = map.get(profile_name) {
                entry.validate_request(profile_name, log_path, incoming_fingerprint)?;
                match entry.evicted.as_ref() {
                    // The evicted writer still holds the sidecar, so an open
                    // would report a locked log instead of the replaced one.
                    Some(evicted) if Arc::strong_count(&entry.handle) > 1 => {
                        let refusal = evicted.refusal(log_path);
                        drop(map);
                        return Err(refusal);
                    }
                    // Nobody else holds the evicted writer. Dropping it
                    // releases the sidecar for the open below.
                    Some(_) => drop_tombstone = true,
                    None => {
                        let handle = Arc::clone(&entry.handle);
                        drop(map);
                        return Ok(RegistryAcquisition {
                            handle,
                            opened: false,
                            facts: None,
                        });
                    }
                }
            }
            if drop_tombstone {
                map.remove(profile_name);
            }
        }

        let handle = Arc::new(Mutex::new(AuditWriter::open(
            log_path.to_path_buf(),
            access,
        )?));
        let facts = {
            let mut writer = lock_for_verification(&handle)?;
            if collect_facts {
                Some(writer.tip_facts_after_verification()?)
            } else {
                None
            }
        };

        // Another thread can have inserted a writer meanwhile.
        let mut map = registry.lock().map_err(|_| {
            WriterError::Io(io::Error::other(
                "audit writer registry mutex poisoned; cannot open writer",
            ))
        })?;

        if let Some(entry) = map.get(profile_name) {
            entry.validate_request(profile_name, log_path, incoming_fingerprint)?;
            // An evicted entry is replaced: this open got the sidecar, so the
            // evicted writer is gone. Any other entry wins, and this writer is
            // dropped.
            if entry.evicted.is_none() {
                let winner = Arc::clone(&entry.handle);
                drop(map);
                drop(handle);
                return Ok(RegistryAcquisition {
                    handle: winner,
                    opened: false,
                    facts: None,
                });
            }
        }

        map.insert(
            profile_name.to_owned(),
            RegistryEntry {
                log_path: log_path.to_path_buf(),
                hmac_key_fingerprint: incoming_fingerprint,
                handle: Arc::clone(&handle),
                evicted: None,
            },
        );
        Ok(RegistryAcquisition {
            handle,
            opened: true,
            facts,
        })
    }
}

/// How long the exit drain waits for the lock of each cached writer: 2 seconds.
///
/// The check and the drain have no limit once the lock is held.
pub const EXIT_DRAIN_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The pause between two attempts on a held lock during the exit drain.
const EXIT_DRAIN_LOCK_STEP: std::time::Duration = std::time::Duration::from_millis(10);

/// Runs [`AuditWriterRegistry::drain_cached_outboxes`] on `registry`.
///
/// The registry lock is released before any writer lock is awaited, so a busy
/// writer does not block acquisitions.
fn drain_cached_outboxes_in(registry: &Mutex<HashMap<String, RegistryEntry>>) -> usize {
    let cached: Vec<(String, Arc<Mutex<AuditWriter>>)> = {
        let Ok(map) = registry.lock() else {
            tracing::warn!(
                "audit writer registry mutex poisoned; no cached audit outbox was drained"
            );
            return 0;
        };
        map.iter()
            .filter(|(_, entry)| entry.hmac_key_fingerprint.is_some() && entry.evicted.is_none())
            .map(|(name, entry)| (name.clone(), Arc::clone(&entry.handle)))
            .collect()
    };
    let mut drained = 0;
    for (profile_name, handle) in cached {
        let checked = match lock_for_exit_drain(&handle, EXIT_DRAIN_LOCK_WAIT) {
            Ok(Some(mut writer)) => writer.verify_tip_anchor(),
            Ok(None) => {
                tracing::warn!(
                    profile = %profile_name,
                    wait_ms = EXIT_DRAIN_LOCK_WAIT.as_millis(),
                    "the cached audit writer stayed locked for the exit drain's wait; \
                     its queued rows stay queued for the next draining writer"
                );
                continue;
            }
            Err(e) => Err(e),
        };
        match checked {
            Ok(()) => {
                drained += 1;
                tracing::debug!(
                    profile = %profile_name,
                    "the cached audit writer passed its shutdown check and drained its outbox"
                );
            }
            Err(e) => tracing::warn!(
                profile = %profile_name,
                error = %e,
                "the cached audit writer's shutdown check failed; \
                 rows it did not drain stay queued for the next draining writer"
            ),
        }
    }
    drained
}

/// Proves a cached writer before the registry hands it out.
///
/// One guard covers the check, the drain and the facts, so no other holder can
/// append in between. A poisoned lock is an error, because the state of such a
/// writer proves nothing about its log.
fn reconcile_cached_tip_anchor(
    handle: &Arc<Mutex<AuditWriter>>,
    binding: BindingHistory,
    collect_facts: bool,
) -> Result<Option<VerifiedTipFacts>, WriterError> {
    let mut writer = lock_for_verification(handle)?;
    // A recorded binding stays known, even when a later request does not carry
    // it.
    if binding == BindingHistory::Recorded {
        writer.binding = BindingHistory::Recorded;
    }
    writer.verify_tip_anchor()?;
    if collect_facts {
        writer.tip_facts_after_verification().map(Some)
    } else {
        Ok(None)
    }
}

fn lock_for_verification(
    handle: &Arc<Mutex<AuditWriter>>,
) -> Result<std::sync::MutexGuard<'_, AuditWriter>, WriterError> {
    handle.lock().map_err(|_| poisoned_writer_error())
}

/// Takes the lock of a writer, or returns `None` when it stays held for `wait`.
fn lock_for_exit_drain(
    handle: &Arc<Mutex<AuditWriter>>,
    wait: std::time::Duration,
) -> Result<Option<std::sync::MutexGuard<'_, AuditWriter>>, WriterError> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        match handle.try_lock() {
            Ok(guard) => return Ok(Some(guard)),
            Err(std::sync::TryLockError::Poisoned(_)) => return Err(poisoned_writer_error()),
            Err(std::sync::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    return Ok(None);
                }
                std::thread::sleep(EXIT_DRAIN_LOCK_STEP);
            }
        }
    }
}

fn poisoned_writer_error() -> WriterError {
    WriterError::Io(io::Error::other(
        "audit writer mutex poisoned; cannot reconcile the tip anchor",
    ))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]
    use super::*;
    use crate::audit_log::entry::NewToolInvocation;
    use crate::audit_log::schema::PolicyDecision;
    use crate::audit_log::test_helpers::rotated_archives_newest_first;
    use crate::audit_log::test_helpers::testnet_rule_account;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    /// A row of the running process, which no operator queues.
    pub(super) fn make_entry() -> AuditEntry {
        AuditEntry::new_tool_invocation(NewToolInvocation::new(
            "stellar_pay_commit",
            "stellar:testnet",
            vec!["destination".to_owned(), "amount".to_owned()],
            PolicyDecision::Allow,
            uuid::Uuid::new_v4().to_string(),
        ))
    }

    fn serialised_entry_line(previous_hash: &str) -> (Vec<u8>, String) {
        let mut entry = make_entry();
        entry.previous_entry_hash = previous_hash.to_owned();
        let hash = compute_entry_hash_streamed(&entry, previous_hash).unwrap();
        let mut line = serde_json::to_vec(&entry).unwrap();
        line.push(b'\n');
        (line, hash)
    }

    fn open_no_key(path: PathBuf) -> AuditWriter {
        AuditWriter::open(path, None).unwrap()
    }

    const PRUNE_TEST_KEY: [u8; 32] = [0x63; 32];

    #[test]
    fn generation_and_owner_diagnostics_are_exact() {
        use crate::audit_log::outbox::{OutboxOwnerState, test_seam};
        for (error, expected) in super::carrier_tests::owner_diagnostic_failures() {
            assert_eq!(error.to_string(), expected);
            assert!(!format!("{error:?}").contains("private-marker"));
        }
        let key = [0x42; 32];
        let header = test_seam::generation_line(&key, 7);
        let line = header.strip_suffix(b"\n").unwrap();
        for (error, number, reason) in [
            (
                test_seam::queue_generation(&[line, line], Some(&key)).unwrap_err(),
                2,
                "generation line out of place",
            ),
            (
                test_seam::queue_generation(&[b"{\"k\":\"gen\",\"private-marker\":0}"], None)
                    .unwrap_err(),
                1,
                "tagged record that does not parse",
            ),
            (
                test_seam::queue_generation(&[line], None).unwrap_err(),
                1,
                "tagged record without an audit key",
            ),
            (
                test_seam::queue_generation(&[line], Some(&[0; 32])).unwrap_err(),
                1,
                "tagged record whose tag does not verify",
            ),
            (
                test_seam::next_generation(u64::MAX).unwrap_err(),
                1,
                "queue generation overflows",
            ),
        ] {
            assert!(
                matches!(error, WriterError::OutboxUnusable { line, column: 1, reason: actual } if line == number && actual == reason)
            );
            let expected = format!(
                "audit.outbox_unusable: line {number} of the audit outbox is unusable ({reason} at column 1); the outbox is left unchanged"
            );
            assert_eq!(error.to_string(), expected);
            assert_eq!(
                audit_log_unusable_detail(&error).as_deref(),
                Some(expected.as_str())
            );
            assert!(!format!("{error:?}").contains("private-marker"));
        }
        let error =
            WriterError::TipAnchorStore(OutboxOwnerState::parse("private-marker").unwrap_err());
        assert_eq!(
            error.to_string(),
            "audit.tip_anchor_unavailable: audit log tip anchor unavailable: audit tip anchor store: outbox owner state is unusable"
        );
        assert_eq!(
            audit_log_unusable_detail(&error).unwrap(),
            "audit.tip_anchor_unavailable: the tip anchor could not be read or written (audit tip anchor store: outbox owner state is unusable); the keyring must be reachable before a value-moving verb can prove the log has not been rolled back"
        );
        assert!(!format!("{error:?}").contains("private-marker"));
    }

    /// Hashes an archive's final entry, which must be a handoff naming it.
    fn archive_handoff_hash(archive: &Path) -> Result<String, WriterError> {
        read_archive_handoff_hash(archive)?
            .map(|seed| seed.hash)
            .ok_or_else(|| WriterError::RotationBridgeUnusable {
                archive_name: basename_lossy_path(archive),
                reason: "the archive has no readable last entry",
            })
    }

    fn rotate_pruning_fixture(writer: &mut AuditWriter) {
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&writer.path, 1);
        writer.write_entry(make_entry()).unwrap();
    }

    fn pruning_fixture(path: &Path, keyed: bool, rotations: usize) -> AuditWriter {
        let mut writer = if keyed {
            AuditWriter::open_keyed_unanchored_for_test(
                path.to_path_buf(),
                Zeroizing::new(PRUNE_TEST_KEY),
            )
            .unwrap()
        } else {
            open_no_key(path.to_path_buf())
        };
        writer.write_entry(make_entry()).unwrap();
        for _ in 0..rotations {
            rotate_pruning_fixture(&mut writer);
        }
        writer
    }

    #[test]
    fn verify_passes_after_twelve_rotations() {
        use super::super::verify::{VerifyWarning, collect_file_chain, verify_log};
        assert_eq!(MAX_ROTATED_FILES, 10);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let _writer = pruning_fixture(&path, true, MAX_ROTATED_FILES + 2);
        let chain = collect_file_chain(&path).unwrap();
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        assert_eq!(ok.files_walked, MAX_ROTATED_FILES + 1);
        assert_eq!(
            ok.warnings,
            vec![VerifyWarning::PrunedPrefix {
                first_file: basename_lossy_path(&chain[0]),
                pruned_files: 2,
            }]
        );
        assert_eq!(
            serde_json::to_value(&ok.warnings[0]).unwrap()["kind"],
            "pruned_prefix"
        );
        assert!(!is_rotated_sibling("audit.jsonl", "audit.jsonl.pruned"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(prune_marker_path(&path))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn verify_detects_an_interior_edit_after_pruning() {
        use super::super::verify::{VerifyError, collect_file_chain, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let _writer = pruning_fixture(&path, true, 12);
        let archive = collect_file_chain(&path).unwrap()[4].clone();
        let content = fs::read_to_string(&archive).unwrap();
        let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
        let mut entry: AuditEntry = serde_json::from_str(&lines[1]).unwrap();
        entry.request_id = "edited-interior-row".to_owned();
        lines[1] = serde_json::to_string(&entry).unwrap();
        fs::write(&archive, format!("{}\n", lines.join("\n"))).unwrap();
        assert!(matches!(verify_log(&path, Some(&PRUNE_TEST_KEY)),
            Err(VerifyError::ChainBroken { file, line: 3, .. })
                if file == basename_lossy_path(&archive)));
    }

    #[test]
    fn verify_refuses_an_archive_deleted_beyond_the_marker() {
        use super::super::verify::{VerifyError, collect_file_chain, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, 12);
        let chain = collect_file_chain(&path).unwrap();
        fs::remove_file(&chain[0]).unwrap();
        let marker = fs::read(prune_marker_path(&path)).unwrap();
        assert!(matches!(verify_log(&path, Some(&PRUNE_TEST_KEY)),
            Err(VerifyError::ChainBroken { file, line: 1, .. })
                if file == basename_lossy_path(&chain[1])));
        rotate_pruning_fixture(&mut writer);
        rotate_pruning_fixture(&mut writer);
        assert_eq!(
            fs::read(prune_marker_path(&path)).unwrap(),
            marker,
            "pruning cannot adopt a boundary beyond the authenticated marker"
        );
        assert!(matches!(verify_log(&path, Some(&PRUNE_TEST_KEY)),
            Err(VerifyError::ChainBroken { file, line: 1, .. })
                if file == basename_lossy_path(&chain[1])));
    }

    #[test]
    fn verify_refuses_a_forged_marker() {
        use super::super::verify::{VerifyError, collect_file_chain, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let _writer = pruning_fixture(&path, true, 12);
        let chain = collect_file_chain(&path).unwrap();
        let seed = archive_handoff_hash(&chain[0]).unwrap();
        fs::remove_file(&chain[0]).unwrap();
        let marker_path = prune_marker_path(&path);
        let mut marker = read_prune_marker(&path).unwrap().unwrap();
        marker.data.oldest = PruneSeed {
            file: basename_lossy_path(&chain[1]),
            initial_prev_hash: seed,
        };
        for tag in [None, Some(ZERO_BLOCK_HASH.to_owned())] {
            marker.tag = tag;
            fs::write(&marker_path, serde_json::to_vec(&marker).unwrap()).unwrap();
            assert!(matches!(verify_log(&path, Some(&PRUNE_TEST_KEY)),
                Err(VerifyError::HmacMismatch { file }) if file == "audit.jsonl.pruned"));
        }
    }

    #[test]
    fn a_crash_between_marker_and_removal_still_verifies() {
        use super::super::verify::{VerifyWarning, collect_file_chain, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, MAX_ROTATED_FILES);
        let oldest = collect_file_chain(&path).unwrap()[0].clone();
        writer.skip_prune_removal = true;
        rotate_pruning_fixture(&mut writer);
        assert!(oldest.exists(), "the deletion waits for the durable marker");
        assert!(hmac_sidecar_path(&oldest).exists());
        let marker = read_prune_marker(&path).unwrap().unwrap();
        assert_eq!(
            marker.data.previous.as_ref().unwrap().file,
            basename_lossy_path(&oldest)
        );
        assert_eq!(marker.data.pruned_files, 1);
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        assert_eq!(ok.files_walked, MAX_ROTATED_FILES + 2);
        assert!(
            ok.warnings.is_empty(),
            "the complete prefix is still present"
        );
        writer.skip_prune_removal = false;
        let chain = collect_file_chain(&path).unwrap();
        writer
            .prune_rotated_files(&rotated_archive_from_file(&chain[chain.len() - 2]))
            .unwrap();
        assert!(!oldest.exists());
        assert!(!hmac_sidecar_path(&oldest).exists());
        assert_eq!(
            read_prune_marker(&path).unwrap().unwrap().data.pruned_files,
            1,
            "retrying the recorded deletion counts it once"
        );
        assert_eq!(
            verify_log(&path, Some(&PRUNE_TEST_KEY))
                .unwrap()
                .files_walked,
            MAX_ROTATED_FILES + 1
        );
        rotate_pruning_fixture(&mut writer);
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        assert_eq!(ok.files_walked, MAX_ROTATED_FILES + 1);
        assert!(matches!(
            &ok.warnings[..],
            [VerifyWarning::PrunedPrefix {
                pruned_files: 2,
                ..
            }]
        ));
    }

    #[test]
    fn a_crash_at_a_later_prune_verifies_from_the_previous_seed() {
        use super::super::verify::{VerifyWarning, collect_file_chain, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, MAX_ROTATED_FILES + 1);
        assert_eq!(
            read_prune_marker(&path).unwrap().unwrap().data.pruned_files,
            1,
            "the first prune has run"
        );
        let unremoved = collect_file_chain(&path).unwrap()[0].clone();
        writer.skip_prune_removal = true;
        rotate_pruning_fixture(&mut writer);
        assert!(
            unremoved.exists(),
            "the deletion waits for the durable marker"
        );
        let marker = read_prune_marker(&path).unwrap().unwrap();
        let previous = marker.data.previous.as_ref().unwrap();
        assert_eq!(previous.file, basename_lossy_path(&unremoved));
        assert_ne!(
            previous.initial_prev_hash, ZERO_BLOCK_HASH,
            "the unremoved file chains from the handoff of an archive already pruned"
        );
        assert_eq!(marker.data.pruned_files, 2);
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        // Retained archives, the unremoved one included, plus the active file.
        assert_eq!(ok.files_walked, MAX_ROTATED_FILES + 2);
        assert_eq!(
            ok.warnings,
            vec![VerifyWarning::PrunedPrefix {
                first_file: basename_lossy_path(&unremoved),
                pruned_files: 2,
            }]
        );

        writer.skip_prune_removal = false;
        rotate_pruning_fixture(&mut writer);
        assert!(!unremoved.exists());
        let chain = collect_file_chain(&path).unwrap();
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        assert_eq!(ok.files_walked, MAX_ROTATED_FILES + 1);
        assert_eq!(
            ok.warnings,
            vec![VerifyWarning::PrunedPrefix {
                first_file: basename_lossy_path(&chain[0]),
                pruned_files: 3,
            }]
        );
    }

    /// A keyed writer with an anchor store, rotated as [`pruning_fixture`]
    /// rotates, so the tip-anchor checks run on every append.
    fn anchored_pruning_fixture(
        path: &Path,
        rotations: usize,
    ) -> (AuditWriter, Arc<InMemoryTipAnchorStore>) {
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let access = KeyedAuditAccess::new(
            Zeroizing::new(PRUNE_TEST_KEY),
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
        );
        let mut writer = AuditWriter::open(path.to_path_buf(), Some(access)).unwrap();
        writer.write_entry(make_entry()).unwrap();
        for _ in 0..rotations {
            rotate_pruning_fixture(&mut writer);
        }
        (writer, store)
    }

    fn cached_history_fixture(
        path: &Path,
        name: &str,
        rotations: usize,
    ) -> (Arc<Mutex<AuditWriter>>, Arc<InMemoryTipAnchorStore>) {
        let (writer, store) = anchored_pruning_fixture(path, rotations);
        drop(writer);
        let handle = AuditWriterRegistry::get_or_open_keyed(
            name,
            path,
            keyed_access(PRUNE_TEST_KEY, &store),
        )
        .unwrap();
        (handle, store)
    }

    fn remove_oldest_archive(path: &Path) {
        let archives = super::super::test_helpers::rotated_archives_newest_first(path);
        let oldest = archives.last().unwrap();
        fs::remove_file(oldest).unwrap();
        fs::remove_file(hmac_sidecar_path(oldest)).unwrap();
    }

    #[test]
    fn a_cached_writer_refuses_after_the_oldest_archive_is_deleted() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let name = "history-cached-deletion";
        let (_writer, store) = cached_history_fixture(&path, name, 3);
        remove_oldest_archive(&path);
        assert!(matches!(
            AuditWriterRegistry::get_or_open_keyed(
                name,
                &path,
                keyed_access(PRUNE_TEST_KEY, &store)
            ),
            Err(WriterError::RetainedHistoryUnverified(_))
        ));
    }

    #[test]
    fn drain_cached_outboxes_in_drains_a_queued_row_from_a_keyed_entry() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let name = "drain-cached-outboxes-keyed";
        let (handle, store) = cached_history_fixture(&path, name, 0);
        let registry = Mutex::new(HashMap::from([(
            name.to_owned(),
            keyed_registry_entry(&path, &handle),
        )]));
        let outbox = super::super::outbox::AuditOutbox::for_log(&path, store.clone());
        outbox
            .append(&AuditEntry::new_profile_halted(
                name,
                "2026-10-31T12:00:00Z",
                Some("shutdown"),
                "drain-cached-outboxes",
            ))
            .unwrap();
        assert_eq!(
            super::super::outbox::inspect_outbox(&path).unwrap().pending,
            1
        );

        assert_eq!(drain_cached_outboxes_in(&registry), 1);
        assert_eq!(
            super::super::outbox::inspect_outbox(&path).unwrap().pending,
            0,
            "the queued row reached the log"
        );
        let content = fs::read_to_string(&path).unwrap();
        assert!(
            content.lines().any(|line| {
                let value: serde_json::Value = serde_json::from_str(line).unwrap();
                value["kind"] == "profile_halted"
            }),
            "the halt row is in the log: {content}"
        );

        drop(registry);
        drop(handle);
        AuditWriterRegistry::remove_for_test(name);
    }

    #[test]
    fn drain_cached_outboxes_in_skips_unkeyed_and_evicted_entries() {
        let dir = TempDir::new().unwrap();
        let unkeyed_path = dir.path().join("unkeyed.jsonl");
        let evicted_path = dir.path().join("evicted.jsonl");
        let unkeyed_name = "drain-cached-outboxes-unkeyed";
        let evicted_name = "drain-cached-outboxes-evicted";
        let (unkeyed_handle, unkeyed_store) =
            cached_history_fixture(&unkeyed_path, unkeyed_name, 0);
        let (evicted_handle, evicted_store) =
            cached_history_fixture(&evicted_path, evicted_name, 0);
        let registry = Mutex::new(HashMap::from([
            (
                unkeyed_name.to_owned(),
                RegistryEntry {
                    log_path: unkeyed_path.clone(),
                    hmac_key_fingerprint: None,
                    handle: Arc::clone(&unkeyed_handle),
                    evicted: None,
                },
            ),
            (
                evicted_name.to_owned(),
                RegistryEntry {
                    log_path: evicted_path.clone(),
                    hmac_key_fingerprint: Some([0x22; 32]),
                    handle: Arc::clone(&evicted_handle),
                    evicted: Some(EvictedWriter {
                        expected_count: 1,
                        expected_offset: 0,
                    }),
                },
            ),
        ]));
        for (path, name, store) in [
            (&unkeyed_path, unkeyed_name, unkeyed_store),
            (&evicted_path, evicted_name, evicted_store),
        ] {
            super::super::outbox::AuditOutbox::for_log(path, store)
                .append(&AuditEntry::new_profile_halted(
                    name,
                    "2026-10-31T12:00:00Z",
                    Some("shutdown"),
                    "drain-cached-outboxes",
                ))
                .unwrap();
            assert_eq!(
                super::super::outbox::inspect_outbox(path).unwrap().pending,
                1
            );
        }

        assert_eq!(drain_cached_outboxes_in(&registry), 0);
        for path in [&unkeyed_path, &evicted_path] {
            assert_eq!(
                super::super::outbox::inspect_outbox(path).unwrap().pending,
                1
            );
        }

        drop(registry);
        drop(unkeyed_handle);
        drop(evicted_handle);
        AuditWriterRegistry::remove_for_test(unkeyed_name);
        AuditWriterRegistry::remove_for_test(evicted_name);
    }

    #[test]
    fn drain_cached_outboxes_in_leaves_the_outbox_unchanged_when_the_check_refuses() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let name = "drain-cached-outboxes-refused";
        let (handle, store) = cached_history_fixture(&path, name, 0);
        let registry = Mutex::new(HashMap::from([(
            name.to_owned(),
            keyed_registry_entry(&path, &handle),
        )]));
        super::super::outbox::AuditOutbox::for_log(&path, store.clone())
            .append(&AuditEntry::new_profile_halted(
                name,
                "2026-10-31T12:00:00Z",
                Some("shutdown"),
                "drain-cached-outboxes",
            ))
            .unwrap();
        assert_eq!(
            super::super::outbox::inspect_outbox(&path).unwrap().pending,
            1
        );
        assert!(store.peek().unwrap().entry_count > 0);
        truncate_to_entries(&path, 0);
        let bytes_before = fs::read(&path).unwrap();

        let checked = drain_cached_outboxes_in(&registry);
        assert_eq!(
            super::super::outbox::inspect_outbox(&path).unwrap().pending,
            1
        );
        assert_eq!(fs::read(&path).unwrap(), bytes_before);
        assert_eq!(checked, 0);
        assert!(
            matches!(
                handle.lock().unwrap().verify_tip_anchor(),
                Err(WriterError::TipAnchorMismatch { .. })
            ),
            "the refusal is the tip-anchor mismatch"
        );

        drop(registry);
        drop(handle);
        AuditWriterRegistry::remove_for_test(name);
    }

    /// A registry entry for a keyed, cached writer, as the exit drain selects.
    fn keyed_registry_entry(path: &Path, handle: &Arc<Mutex<AuditWriter>>) -> RegistryEntry {
        RegistryEntry {
            log_path: path.to_path_buf(),
            hmac_key_fingerprint: Some([0x11; 32]),
            handle: Arc::clone(handle),
            evicted: None,
        }
    }

    /// Queues one `profile_halted` row for `name` in the outbox beside `path`.
    fn queue_exit_drain_row(path: &Path, name: &str, store: &Arc<InMemoryTipAnchorStore>) {
        super::super::outbox::AuditOutbox::for_log(path, store.clone())
            .append(&AuditEntry::new_profile_halted(
                name,
                "2026-10-31T12:00:00Z",
                Some("exit drain"),
                "exit-drain-lock-bound",
            ))
            .unwrap();
    }

    fn pending_rows(path: &Path) -> usize {
        super::super::outbox::inspect_outbox(path).unwrap().pending
    }

    /// Runs `f` with a subscriber that captures every event on this thread and
    /// returns the captured text with `f`'s result.
    fn capture_logs<T>(f: impl FnOnce() -> T) -> (T, String) {
        let capture = stellar_agent_test_support::CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(capture.clone())
            .finish();
        let result = tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            f()
        });
        (result, capture.captured_str())
    }

    /// Another thread holds a cached writer's mutex for longer than the exit
    /// drain's bound. The drain returns within the bound plus a margin, warns
    /// with the profile, and leaves the queued bytes and the commitment as
    /// they were. Once the holder releases, a later drain delivers the row.
    #[test]
    fn exit_drain_does_not_wait_indefinitely_for_a_held_writer() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let name = "exit-drain-held-writer";
        let (handle, store) = cached_history_fixture(&path, name, 0);
        let registry = Mutex::new(HashMap::from([(
            name.to_owned(),
            keyed_registry_entry(&path, &handle),
        )]));
        queue_exit_drain_row(&path, name, &store);
        assert_eq!(pending_rows(&path), 1);
        let queued_bytes = fs::read(super::super::outbox::outbox_path(&path)).unwrap();
        let commitments = || {
            (0..4)
                .map(|generation| store.load_outbox_state(generation).unwrap())
                .collect::<Vec<_>>()
        };
        let commitment = commitments();
        assert!(
            commitment.iter().any(Option::is_some),
            "the queued row has a commitment"
        );

        // The holder releases on request, or on its own well past the bound so
        // a drain that blocks on the mutex returns late instead of hanging.
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = {
            let handle = Arc::clone(&handle);
            std::thread::spawn(move || {
                let guard = handle.lock().unwrap();
                held_tx.send(()).unwrap();
                let _ = release_rx.recv_timeout(EXIT_DRAIN_LOCK_WAIT * 6);
                drop(guard);
            })
        };
        held_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the holder takes the writer mutex");

        let started = std::time::Instant::now();
        let (drained, logs) = capture_logs(|| drain_cached_outboxes_in(&registry));
        let elapsed = started.elapsed();
        let holder_still_holds = !holder.is_finished();

        assert_eq!(drained, 0, "the held writer is not counted as drained");
        assert!(
            elapsed >= EXIT_DRAIN_LOCK_WAIT,
            "the drain waits the bound for the held mutex: {elapsed:?}"
        );
        assert!(
            elapsed < EXIT_DRAIN_LOCK_WAIT * 3,
            "the drain returns within the bound plus a margin: {elapsed:?}"
        );
        assert!(
            holder_still_holds,
            "the holder kept the mutex for the drain"
        );
        assert!(
            logs.contains("WARN")
                && logs.contains("stayed locked for the exit drain's wait")
                && logs.contains(name),
            "the drain warns with the profile: {logs}"
        );
        assert_eq!(pending_rows(&path), 1, "the row stays queued");
        assert_eq!(
            fs::read(super::super::outbox::outbox_path(&path)).unwrap(),
            queued_bytes,
            "the queued bytes are unchanged"
        );
        assert_eq!(commitments(), commitment, "the commitment is unchanged");

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        assert_eq!(drain_cached_outboxes_in(&registry), 1);
        assert_eq!(pending_rows(&path), 0, "a later drain delivers the row");

        drop(registry);
        drop(handle);
        AuditWriterRegistry::remove_for_test(name);
    }

    /// A poisoned writer mutex keeps its error, and the drain still checks and
    /// drains the other cached writer. The registry is rebuilt until the
    /// poisoned entry is the first the drain visits.
    #[test]
    fn exit_drain_keeps_poison_errors_and_checks_other_writers() {
        let dir = TempDir::new().unwrap();
        let poisoned_path = dir.path().join("poisoned.jsonl");
        let healthy_path = dir.path().join("healthy.jsonl");
        let poisoned_name = "exit-drain-poisoned-writer";
        let healthy_name = "exit-drain-healthy-writer";
        let (poisoned, poisoned_store) = cached_history_fixture(&poisoned_path, poisoned_name, 0);
        let (healthy, healthy_store) = cached_history_fixture(&healthy_path, healthy_name, 0);
        queue_exit_drain_row(&poisoned_path, poisoned_name, &poisoned_store);
        queue_exit_drain_row(&healthy_path, healthy_name, &healthy_store);

        let unwound = {
            let poisoned = Arc::clone(&poisoned);
            std::thread::spawn(move || {
                let _guard = poisoned.lock().unwrap();
                std::panic::resume_unwind(Box::new("poison the writer mutex"));
            })
            .join()
        };
        assert!(unwound.is_err(), "the holder unwinds");
        assert!(poisoned.is_poisoned(), "the writer mutex is poisoned");

        let registry = (0..256)
            .map(|_| {
                HashMap::from([
                    (
                        poisoned_name.to_owned(),
                        keyed_registry_entry(&poisoned_path, &poisoned),
                    ),
                    (
                        healthy_name.to_owned(),
                        keyed_registry_entry(&healthy_path, &healthy),
                    ),
                ])
            })
            .find(|map| map.keys().next().map(String::as_str) == Some(poisoned_name))
            .map(Mutex::new)
            .expect("a registry whose first entry is the poisoned writer");

        let (drained, logs) = capture_logs(|| drain_cached_outboxes_in(&registry));
        assert_eq!(drained, 1, "the healthy writer drains: {logs}");
        assert_eq!(pending_rows(&healthy_path), 0, "the healthy writer drained");
        assert_eq!(
            pending_rows(&poisoned_path),
            1,
            "the poisoned writer's row stays queued"
        );
        assert!(
            logs.lines().any(|line| line.contains("WARN")
                && line.contains(poisoned_name)
                && line.contains("audit writer mutex poisoned; cannot reconcile the tip anchor")
                && line.contains("shutdown check failed")),
            "the poisoned writer reports its existing error: {logs}"
        );

        drop(registry);
        drop(poisoned);
        drop(healthy);
        AuditWriterRegistry::remove_for_test(poisoned_name);
        AuditWriterRegistry::remove_for_test(healthy_name);
    }

    /// A keyed acquisition outside the exit drain keeps the blocking lock: it
    /// waits past the exit drain's bound and succeeds after the holder
    /// releases.
    #[test]
    fn ordinary_writer_acquisition_waits_for_the_guard_release() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let name = "exit-drain-ordinary-acquisition";
        let (handle, store) = cached_history_fixture(&path, name, 0);

        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (acquiring_tx, acquiring_rx) = std::sync::mpsc::channel::<()>();
        let (released_tx, released_rx) = std::sync::mpsc::channel();
        let holder = {
            let handle = Arc::clone(&handle);
            std::thread::spawn(move || {
                let guard = handle.lock().unwrap();
                held_tx.send(()).unwrap();
                acquiring_rx
                    .recv_timeout(std::time::Duration::from_secs(30))
                    .unwrap();
                // The hold outlasts the exit drain's bound; it proves no stage.
                std::thread::sleep(EXIT_DRAIN_LOCK_WAIT + std::time::Duration::from_millis(500));
                released_tx.send(std::time::Instant::now()).unwrap();
                drop(guard);
            })
        };
        held_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the holder takes the writer mutex");

        acquiring_tx.send(()).unwrap();
        let started = std::time::Instant::now();
        let acquired = AuditWriterRegistry::get_or_open_keyed(
            name,
            &path,
            keyed_access(PRUNE_TEST_KEY, &store),
        );
        let returned_at = std::time::Instant::now();
        let released_at = released_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the holder reports its release");
        holder.join().unwrap();

        let acquired = acquired.expect("the ordinary acquisition succeeds after the release");
        assert!(
            Arc::ptr_eq(&acquired, &handle),
            "the cached writer is returned"
        );
        assert!(
            returned_at >= released_at,
            "the acquisition returns after the observed release"
        );
        assert!(
            returned_at.duration_since(started) > EXIT_DRAIN_LOCK_WAIT,
            "the acquisition waits past the exit drain's bound: {:?}",
            returned_at.duration_since(started)
        );

        drop(acquired);
        drop(handle);
        AuditWriterRegistry::remove_for_test(name);
    }

    #[test]
    fn a_keyed_open_refuses_a_history_missing_its_oldest_archive() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (writer, store) = anchored_pruning_fixture(&path, 3);
        drop(writer);
        remove_oldest_archive(&path);
        assert!(matches!(
            AuditWriter::open(path, Some(keyed_access(PRUNE_TEST_KEY, &store))),
            Err(WriterError::RetainedHistoryUnverified(_))
        ));
    }

    #[test]
    fn an_edited_middle_archive_refuses_the_next_keyed_acquisition() {
        use super::super::schema::{ValueActionKind, ValueLegRecord};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let name = "history-edited-middle";
        let (writer, store) = cached_history_fixture(&path, name, 1);
        {
            let mut writer = writer.lock().unwrap();
            writer
                .write_entry(AuditEntry::new_value_action_pending(
                    "stellar_pay",
                    Some("stellar:testnet".to_owned()),
                    vec![ValueLegRecord {
                        action: ValueActionKind::Payment,
                        amount: Some(10),
                        asset: Some("native".to_owned()),
                        destination_redacted: None,
                        destination_sha256: None,
                    }],
                    "aaaaaaaa...aaaaaaaa",
                    "GAAAA...AAAWHF",
                    1,
                    PolicyDecision::Allow,
                    None,
                    None,
                    None,
                    "history-payment",
                    None,
                ))
                .unwrap();
            rotate_pruning_fixture(&mut writer);
            rotate_pruning_fixture(&mut writer);
        }
        let archives = super::super::test_helpers::rotated_archives_newest_first(&path);
        assert_eq!(archives.len(), 3);
        let contents = fs::read_to_string(&archives[1]).unwrap();
        assert!(contents.contains("\"amount\":\"10\""));
        fs::write(
            &archives[1],
            contents.replace("\"amount\":\"10\"", "\"amount\":\"20\""),
        )
        .unwrap();
        assert!(matches!(
            AuditWriterRegistry::get_or_open_keyed(
                name,
                &path,
                keyed_access(PRUNE_TEST_KEY, &store)
            ),
            Err(WriterError::RetainedHistoryUnverified(_))
        ));
    }

    #[test]
    fn keyed_acquisition_refuses_each_archive_discontinuity() {
        for damage in [
            "middle removed",
            "tail truncated",
            "replaced",
            "order swapped",
        ] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let name = format!("history-discontinuity-{damage}");
            let (_writer, store) = cached_history_fixture(&path, &name, 3);
            let archives = rotated_archives_newest_first(&path);
            let middle = &archives[1];
            match damage {
                "middle removed" => {
                    fs::remove_file(middle).unwrap();
                    fs::remove_file(hmac_sidecar_path(middle)).unwrap();
                }
                "tail truncated" => {
                    let text = fs::read_to_string(middle).unwrap();
                    let end = text.trim_end().rfind('\n').unwrap() + 1;
                    fs::write(middle, &text[..end]).unwrap();
                }
                "replaced" => {
                    fs::copy(&archives[2], middle).unwrap();
                    fs::copy(hmac_sidecar_path(&archives[2]), hmac_sidecar_path(middle)).unwrap();
                }
                "order swapped" => {
                    for (a, b) in [
                        (middle.clone(), archives[2].clone()),
                        (hmac_sidecar_path(middle), hmac_sidecar_path(&archives[2])),
                    ] {
                        let bytes = fs::read(&a).unwrap();
                        fs::copy(&b, &a).unwrap();
                        fs::write(&b, bytes).unwrap();
                    }
                }
                _ => unreachable!(),
            }
            assert!(
                matches!(
                    AuditWriterRegistry::get_or_open_keyed(
                        &name,
                        &path,
                        keyed_access(PRUNE_TEST_KEY, &store)
                    ),
                    Err(WriterError::RetainedHistoryUnverified(_))
                ),
                "{damage}"
            );
        }
    }

    #[test]
    fn retained_history_error_withholds_a_tampered_row_value() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let name = "history-error-redaction";
        let (_writer, store) = cached_history_fixture(&path, name, 3);
        let archive = rotated_archives_newest_first(&path).remove(1);
        let text = fs::read_to_string(&archive).unwrap();
        let mut rows: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        rows[0]["kind"] = serde_json::json!("rejected-row-sentinel");
        let text = rows
            .iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>();
        fs::write(&archive, text).unwrap();
        let error = AuditWriterRegistry::get_or_open_keyed(
            name,
            &path,
            keyed_access(PRUNE_TEST_KEY, &store),
        )
        .unwrap_err();
        assert!(matches!(
            &error,
            WriterError::RetainedHistoryUnverified(super::super::verify::VerifyError::ParseError {
                line: 1,
                ..
            })
        ));
        assert!(error.to_string().contains("audit.parse_error"));
        assert!(!error.to_string().contains("rejected-row-sentinel"));
    }

    #[test]
    fn ordinary_reopen_and_acquisition_complete_the_pending_handoff() {
        for reopen in [false, true] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let name = format!("history-pending-{reopen}");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let (pending_name, bytes) = if reopen {
                let mut writer = open_keyed_anchored(&path, &store);
                writer.set_rotation_renames_to_fail(1);
                assert!(matches!(
                    writer.force_rotate_for_test(),
                    Err(WriterError::Io(_))
                ));
                (last_handoff_name(&path), fs::read(&path).unwrap())
            } else {
                let handle = AuditWriterRegistry::get_or_open_keyed(
                    &name,
                    &path,
                    keyed_access(PRUNE_TEST_KEY, &store),
                )
                .unwrap();
                let mut writer = handle.lock().unwrap();
                writer.set_rotation_renames_to_fail(1);
                assert!(matches!(
                    writer.force_rotate_for_test(),
                    Err(WriterError::Io(_))
                ));
                (last_handoff_name(&path), fs::read(&path).unwrap())
            };
            let handle = AuditWriterRegistry::get_or_open_keyed(
                &name,
                &path,
                keyed_access(PRUNE_TEST_KEY, &store),
            )
            .unwrap();
            let archive = path.with_file_name(pending_name);
            assert_eq!(fs::read(&archive).unwrap(), bytes);
            assert_eq!(handoff_count(&archive), 1);
            assert!(handle.lock().unwrap().pending_handoff.is_none());
            super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        }
    }

    #[test]
    fn a_key_rotation_open_completes_the_pending_handoff() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.set_rotation_renames_to_fail(1);
        assert!(matches!(
            writer.force_rotate_for_test(),
            Err(WriterError::Io(_))
        ));
        let archive = path.with_file_name(last_handoff_name(&path));
        let pending_bytes = fs::read(&path).unwrap();
        drop(writer);

        let writer = AuditWriter::open_for_key_rotation(
            path.clone(),
            Some(Zeroizing::new(PRUNE_TEST_KEY)),
            store.clone(),
            BindingHistory::NotRecorded,
        )
        .unwrap();
        super::super::verify::verify_entry_tags(&path, &PRUNE_TEST_KEY).unwrap();
        assert_eq!(fs::read(&archive).unwrap(), pending_bytes);
        assert_eq!(handoff_count(&archive), 1);
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        assert!(writer.pending_handoff.is_none());
        drop(writer);
        drop(open_keyed_anchored(&path, &store));
        super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
    }

    #[test]
    fn carrier_binding_then_key_rotation_recovers_prior_key_roots() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (writer, old_store) = anchored_pruning_fixture(&path, 3);
        drop(writer);
        let store = Arc::new(InMemoryTipAnchorStore::new());
        store.set(old_store.peek());
        assert!(matches!(
            AuditWriter::open_for_key_rotation(
                path.clone(),
                Some(Zeroizing::new(OTHER_TEST_KEY)),
                store.clone(),
                BindingHistory::NotRecorded,
            ),
            Err(WriterError::CarriersUnbound)
        ));
        assert_recovery_chain_is_checked(&path, || {
            AuditWriter::open_for_carrier_binding(
                path.clone(),
                keyed_access(OTHER_TEST_KEY, &store),
            )
        });
        let mut binding = AuditWriter::open_for_carrier_binding(
            path.clone(),
            keyed_access(OTHER_TEST_KEY, &store),
        )
        .unwrap();
        binding.bind_carriers().unwrap();
        drop(binding);
        finish_prior_key_recovery(&path, &store);
    }

    #[test]
    fn outbox_acknowledgement_then_key_rotation_recovers_prior_key_roots() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (writer, store) = anchored_pruning_fixture(&path, 3);
        drop(writer);
        let outbox = super::super::outbox::AuditOutbox::for_log(&path, store.clone());
        outbox.append(&consent_row("missing-consent")).unwrap();
        fs::write(outbox.path(), []).unwrap();
        assert!(matches!(
            AuditWriter::open_for_key_rotation(
                path.clone(),
                Some(Zeroizing::new(OTHER_TEST_KEY)),
                store.clone(),
                BindingHistory::NotRecorded,
            ),
            Err(WriterError::OutboxRowsMissing { .. })
        ));
        assert_recovery_chain_is_checked(&path, || {
            AuditWriter::open_for_outbox_acknowledgement(
                path.clone(),
                Some(Zeroizing::new(OTHER_TEST_KEY)),
                store.clone(),
                BindingHistory::NotRecorded,
            )
        });
        let mut acknowledgement = AuditWriter::open_for_outbox_acknowledgement(
            path.clone(),
            Some(Zeroizing::new(OTHER_TEST_KEY)),
            store.clone(),
            BindingHistory::NotRecorded,
        )
        .unwrap();
        acknowledgement
            .acknowledge_outbox_loss("queue inspection", RevokedCounts::default(), || Ok(()))
            .unwrap();
        drop(acknowledgement);
        finish_prior_key_recovery(&path, &store);
    }

    fn assert_recovery_chain_is_checked(
        path: &Path,
        open: impl FnOnce() -> Result<AuditWriter, WriterError>,
    ) {
        let archives = rotated_archives_newest_first(path);
        let oldest = archives.last().unwrap();
        let bytes = fs::read(oldest).unwrap();
        fs::write(oldest, b"invalid archive\n").unwrap();
        assert!(matches!(
            open(),
            Err(WriterError::RetainedHistoryUnverified(_))
        ));
        fs::write(oldest, bytes).unwrap();
    }

    fn finish_prior_key_recovery(path: &Path, store: &Arc<InMemoryTipAnchorStore>) {
        let mut rotation = AuditWriter::open_for_key_rotation(
            path.to_path_buf(),
            Some(Zeroizing::new(OTHER_TEST_KEY)),
            store.clone(),
            BindingHistory::NotRecorded,
        )
        .unwrap();
        rotation.verify_tip_anchor().unwrap();
        assert!(matches!(
            rotation.verified_tip_facts(),
            Err(WriterError::TipAnchorUnavailable)
        ));
        super::super::verify::verify_entry_tags(path, &OTHER_TEST_KEY).unwrap();
        crate::audit_log::resign_chain_root_sidecars(path, &OTHER_TEST_KEY).unwrap();
        drop(rotation);
        drop(
            AuditWriter::open(
                path.to_path_buf(),
                Some(keyed_access(OTHER_TEST_KEY, store)),
            )
            .unwrap(),
        );
    }

    #[test]
    fn registry_tip_facts_cover_fresh_and_cached_acquisitions() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let name = "history-registry-facts";
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let (handle, fresh) =
            AuditWriterRegistry::keyed_tip_facts(name, &path, keyed_access(PRUNE_TEST_KEY, &store))
                .unwrap();
        assert!(fresh.anchor_covers_tip && fresh.entry_tags_in_force);
        {
            let mut writer = handle.lock().unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.set_rotation_renames_to_fail(1);
            writer.force_rotate_for_test().unwrap_err();
        }
        let (_, cached) =
            AuditWriterRegistry::keyed_tip_facts(name, &path, keyed_access(PRUNE_TEST_KEY, &store))
                .unwrap();
        assert!(cached.anchor_covers_tip && cached.entry_tags_in_force);
        assert_eq!(cached.entry_count, 0);
        assert_ne!(fresh.segment_start_hash, cached.segment_start_hash);
        {
            let mut writer = handle.lock().unwrap();
            for _ in 0..2 {
                writer.write_entry(make_entry()).unwrap();
                writer.force_rotate_for_test().unwrap();
            }
        }
        remove_oldest_archive(&path);
        assert!(
            AuditWriterRegistry::keyed_tip_facts(name, &path, keyed_access(PRUNE_TEST_KEY, &store))
                .is_err()
        );
    }

    /// Both hash computations give a pin row or deletion of v0.2.0-alpha.2,
    /// which has no account digest, the hash that release gave it: the row
    /// after it names that hash.
    #[test]
    fn rows_without_an_account_digest_keep_their_hash() {
        let rows: Vec<AuditEntry> =
            include_str!("../../tests/fixtures/audit_log_v0_2_0_alpha2_pins/audit.jsonl")
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
        assert_eq!(rows.len(), 5);
        for pair in rows.windows(2) {
            let (row, next) = (&pair[0], &pair[1]);
            assert_eq!(
                compute_entry_hash_streamed(row, &row.previous_entry_hash).unwrap(),
                next.previous_entry_hash,
                "{}",
                row.request_id
            );
            assert_eq!(
                super::super::chain::compute_entry_hash(
                    &row.canonical_json_body().unwrap(),
                    &row.previous_entry_hash
                )
                .unwrap(),
                next.previous_entry_hash,
                "{}",
                row.request_id
            );
        }
    }

    #[test]
    fn a_forged_prune_marker_refuses_the_keyed_acquisition() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let name = "history-forged-marker";
        let (writer, store) = cached_history_fixture(&path, name, 12);
        let mut marker = read_prune_marker(&path).unwrap().unwrap();
        marker.tag = Some(ZERO_BLOCK_HASH.to_owned());
        fs::write(
            prune_marker_path(&path),
            serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            AuditWriterRegistry::get_or_open_keyed(name, &path, keyed_access(PRUNE_TEST_KEY, &store)),
            Err(WriterError::RetainedHistoryUnverified(
                super::super::verify::VerifyError::HmacMismatch { file }
            )) if file == "audit.jsonl.pruned"
        ));
        let reader = super::super::reader::AuditReader::new(writer, Some(PRUNE_TEST_KEY));
        assert!(
            matches!(reader.find_installed_context_rule_ids(&testnet_rule_account("account")),
            Err(super::super::verify::VerifyError::HmacMismatch { file })
                if file == "audit.jsonl.pruned")
        );
    }

    #[test]
    fn an_unkeyed_archive_refuses_keyed_use() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        drop(pruning_fixture(&path, false, 3));
        let store = Arc::new(InMemoryTipAnchorStore::new());
        assert!(matches!(
            AuditWriter::open(path.clone(), Some(keyed_access(PRUNE_TEST_KEY, &store))),
            Err(WriterError::RetainedHistoryUnverified(
                super::super::verify::VerifyError::HmacSidecarMissing { .. }
            ))
        ));
        let mut recovery = AuditWriter::open_for_key_rotation(
            path.clone(),
            Some(Zeroizing::new(PRUNE_TEST_KEY)),
            store.clone(),
            BindingHistory::NotRecorded,
        )
        .unwrap();
        assert!(matches!(
            recovery.verified_tip_facts(),
            Err(WriterError::TipAnchorUnavailable)
        ));
        super::super::verify::verify_entry_tags(&path, &PRUNE_TEST_KEY).unwrap();
        crate::audit_log::resign_chain_root_sidecars(&path, &PRUNE_TEST_KEY).unwrap();
        drop(recovery);
        AuditWriter::open(path, Some(keyed_access(PRUNE_TEST_KEY, &store))).unwrap();
    }

    #[test]
    fn reanchor_opens_a_history_missing_its_oldest_archive() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (writer, store) = anchored_pruning_fixture(&path, 3);
        drop(writer);
        remove_oldest_archive(&path);
        AuditWriter::open_for_reanchor(path, Some(Zeroizing::new(PRUNE_TEST_KEY)), store).unwrap();
    }

    #[test]
    fn an_authenticated_prune_passes_open_acquisition_and_readers() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let name = "history-authenticated-prune";
        let (writer, store) = cached_history_fixture(&path, name, 12);
        let marker = read_prune_marker(&path).unwrap().unwrap();
        assert!(marker.verify_tag(&PRUNE_TEST_KEY));
        assert_eq!(marker.data.pruned_files, 2);
        let acquired = AuditWriterRegistry::get_or_open_keyed(
            name,
            &path,
            keyed_access(PRUNE_TEST_KEY, &store),
        )
        .unwrap();
        assert!(Arc::ptr_eq(&writer, &acquired));
        for key in [None, Some(PRUNE_TEST_KEY)] {
            let reader = super::super::reader::AuditReader::new(Arc::clone(&writer), key);
            assert!(
                reader
                    .find_installed_context_rule_ids(&testnet_rule_account("account"))
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(
            super::super::reader::scan_all_context_rule_pin_records_unanchored(&path)
                .unwrap()
                .is_empty()
        );
    }

    /// Rotates once more and asserts that the prune failed without touching
    /// the rotation: the new active file exists, the next append lands and the
    /// anchor names it, no archive is removed, and the marker bytes are
    /// unchanged.
    fn assert_prune_failure_keeps_the_rotation(
        writer: &mut AuditWriter,
        store: &Arc<InMemoryTipAnchorStore>,
        marker: Option<&[u8]>,
    ) {
        use super::super::verify::collect_file_chain;
        let path = writer.path.clone();
        let mut archives = collect_file_chain(&path).unwrap();
        archives.pop();
        rotate_pruning_fixture(writer);
        assert!(path.exists(), "the rotation created the new active file");
        writer.write_entry(make_entry()).unwrap();
        writer.require_anchor_current().unwrap();
        assert_eq!(
            stored_value(store),
            TipAnchor::new(
                writer.entry_count,
                writer.last_hash.clone(),
                writer.end_offset
            )
            .to_keyring_value(),
            "the anchor names the append after the failed prune"
        );
        let mut after = collect_file_chain(&path).unwrap();
        after.pop();
        assert_eq!(after.len(), archives.len() + 1, "no archive was removed");
        assert!(archives.iter().all(|archive| after.contains(archive)));
        let on_disk = fs::read(prune_marker_path(&path)).ok();
        assert_eq!(on_disk.as_deref(), marker, "the marker is unchanged");
    }

    #[test]
    fn a_garbled_prune_marker_never_fails_the_rotation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (mut writer, store) = anchored_pruning_fixture(&path, 11);
        fs::write(prune_marker_path(&path), b"not JSON").unwrap();
        assert_prune_failure_keeps_the_rotation(&mut writer, &store, Some(b"not JSON".as_slice()));
    }

    #[test]
    fn a_forged_prune_marker_never_fails_the_rotation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (mut writer, store) = anchored_pruning_fixture(&path, 11);
        let mut marker = read_prune_marker(&path).unwrap().unwrap();
        marker.tag = Some(ZERO_BLOCK_HASH.to_owned());
        let forged = serde_json::to_vec(&marker).unwrap();
        fs::write(prune_marker_path(&path), &forged).unwrap();
        assert_prune_failure_keeps_the_rotation(&mut writer, &store, Some(forged.as_slice()));
    }

    #[test]
    fn a_failed_prune_marker_write_never_fails_the_rotation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (mut writer, store) = anchored_pruning_fixture(&path, 11);
        let marker = fs::read(prune_marker_path(&path)).unwrap();
        // A directory at the temp path makes the atomic marker write fail.
        fs::create_dir(dir.path().join("audit.jsonl.pruned.tmp")).unwrap();
        assert_prune_failure_keeps_the_rotation(&mut writer, &store, Some(marker.as_slice()));
    }

    /// The real archives, oldest first, without the active file.
    fn real_archives(path: &Path) -> Vec<PathBuf> {
        let mut archives = super::super::verify::collect_file_chain(path).unwrap();
        archives.pop();
        archives
    }

    /// Sibling names that sort right after `archive` and before any archive a
    /// later millisecond creates.
    fn sibling_names_after(archive: &Path, count: usize) -> Vec<PathBuf> {
        let name = basename_lossy_path(archive);
        let base = name.split_once('-').map_or(name.as_str(), |(base, _)| base);
        (1..=count)
            .map(|n| archive.with_file_name(format!("{base}-9999999{n}")))
            .inspect(|file| {
                assert!(is_rotated_sibling(
                    "audit.jsonl",
                    &basename_lossy_path(file)
                ));
            })
            .collect()
    }

    /// Plants three sibling-named files right after `archive`, each holding one
    /// rotation handoff naming itself and chained from the previous one, the
    /// first from `archive`'s handoff. Every planted file is internally
    /// consistent and the run bridges from `archive`. Returns the planted files
    /// and the last planted handoff hash.
    fn plant_handoff_run_after(archive: &Path) -> (Vec<PathBuf>, String) {
        let planted = sibling_names_after(archive, 3);
        let mut previous = archive_handoff_hash(archive).unwrap();
        for file in &planted {
            let mut handoff =
                AuditEntry::new_rotation_handoff(basename_lossy_path(file), "planted", false);
            handoff.previous_entry_hash = previous.clone();
            previous = compute_entry_hash_streamed(&handoff, &previous).unwrap();
            let mut line = serde_json::to_vec(&handoff).unwrap();
            line.push(b'\n');
            fs::write(file, line).unwrap();
            assert_eq!(archive_handoff_hash(file).unwrap(), previous);
        }
        (planted, previous)
    }

    /// Lets the clock pass the newest archive's millisecond, so the next
    /// archive is named from the clock rather than from a counter after the
    /// names [`sibling_names_after`] produced.
    fn wait_for_a_later_archive_name() {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    /// Replaces `file`'s first entry's `previous_entry_hash` in place. Hashes
    /// share one length, so the file keeps its length.
    fn edit_first_previous_hash(file: &Path, previous: &str) {
        let content = fs::read_to_string(file).unwrap();
        let first = content.lines().next().unwrap();
        let entry: AuditEntry = serde_json::from_str(first).unwrap();
        let edited = content.replacen(&entry.previous_entry_hash, previous, 1);
        assert_eq!(edited.len(), content.len());
        assert_ne!(edited, content);
        fs::write(file, edited).unwrap();
    }

    /// Asserts that every real archive survived, nothing planted was removed,
    /// and the prune wrote no marker.
    fn assert_nothing_pruned(path: &Path, real: &[PathBuf], planted: &[PathBuf]) {
        assert!(
            real.iter().all(|archive| archive.exists()),
            "no real archive was removed"
        );
        assert!(
            planted
                .iter()
                .all(|file| fs::symlink_metadata(file).is_ok())
        );
        assert!(!prune_marker_path(path).exists(), "no marker was written");
    }

    /// The key a pruning fixture runs under, for a verify of its log.
    fn fixture_key(keyed: bool) -> Option<&'static [u8; 32]> {
        keyed.then_some(&PRUNE_TEST_KEY)
    }

    /// Planted runs are refused by the link proof alone, so each such case
    /// runs unkeyed, where the links are the whole proof, and keyed.
    #[test]
    fn planted_siblings_never_raise_the_prune_excess() {
        for keyed in [false, true] {
            planted_siblings_never_raise_the_prune_excess_case(keyed);
        }
    }

    fn planted_siblings_never_raise_the_prune_excess_case(keyed: bool) {
        use super::super::verify::{collect_file_chain, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, keyed, 10);
        let real = real_archives(&path);
        let (planted, _) = plant_handoff_run_after(&real[real.len() - 1]);
        wait_for_a_later_archive_name();
        rotate_pruning_fixture(&mut writer);
        assert_nothing_pruned(&path, &real, &planted);
        let chain = collect_file_chain(&path).unwrap();
        assert_eq!(
            &chain[real.len()..real.len() + planted.len()],
            &planted[..],
            "the planted files sort between the real archives"
        );
        for file in &planted {
            fs::remove_file(file).unwrap();
        }
        let ok = verify_log(&path, fixture_key(keyed)).unwrap();
        assert_eq!(ok.hmac_verified, keyed);
        assert_eq!(ok.files_walked, real.len() + 2);
        assert!(ok.warnings.is_empty(), "no prefix was pruned");
    }

    /// An archive edited to bridge a planted run, the run itself consistent and
    /// chained from the real predecessor, stops the prune at the edited file.
    #[test]
    fn an_edited_archive_never_bridges_a_planted_run() {
        for keyed in [false, true] {
            an_edited_archive_never_bridges_a_planted_run_case(keyed);
        }
    }

    fn an_edited_archive_never_bridges_a_planted_run_case(keyed: bool) {
        use super::super::verify::{collect_file_chain, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, keyed, 9);
        wait_for_a_later_archive_name();
        rotate_pruning_fixture(&mut writer);
        let real = real_archives(&path);
        assert_eq!(real.len(), 10);
        let (planted, last_planted) = plant_handoff_run_after(&real[8]);
        let edited = &real[9];
        let original = fs::read(edited).unwrap();
        edit_first_previous_hash(edited, &last_planted);
        wait_for_a_later_archive_name();
        rotate_pruning_fixture(&mut writer);
        assert_nothing_pruned(&path, &real, &planted);
        let chain = collect_file_chain(&path).unwrap();
        assert_eq!(
            &chain[9..12],
            &planted[..],
            "the planted run sorts before the edit"
        );

        fs::write(edited, original).unwrap();
        for file in &planted {
            fs::remove_file(file).unwrap();
        }
        let ok = verify_log(&path, fixture_key(keyed)).unwrap();
        assert_eq!(ok.hmac_verified, keyed);
        assert_eq!(ok.files_walked, real.len() + 2);
        assert!(ok.warnings.is_empty(), "no prefix was pruned");
    }

    /// The active file edited before the rotating append to bridge a planted
    /// run never lets the prune count that run.
    #[test]
    fn an_edited_active_file_never_bridges_a_planted_run() {
        for keyed in [false, true] {
            an_edited_active_file_never_bridges_a_planted_run_case(keyed);
        }
    }

    fn an_edited_active_file_never_bridges_a_planted_run_case(keyed: bool) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, keyed, 10);
        let real = real_archives(&path);
        let (planted, last_planted) = plant_handoff_run_after(&real[real.len() - 1]);
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();
        edit_first_previous_hash(&path, &last_planted);
        wait_for_a_later_archive_name();
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        writer.write_entry(make_entry()).unwrap();
        assert_nothing_pruned(&path, &real, &planted);
    }

    /// A file swapped in under the just-rotated archive's name, internally
    /// consistent and chained from a planted run, is not the archive this
    /// writer rotated: the prune proves that archive from memory.
    #[test]
    fn a_file_swapped_in_after_the_rename_is_not_the_rotated_archive() {
        for keyed in [false, true] {
            a_file_swapped_in_after_the_rename_is_not_the_rotated_archive_case(keyed);
        }
    }

    fn a_file_swapped_in_after_the_rename_is_not_the_rotated_archive_case(keyed: bool) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, keyed, 10);
        let real = real_archives(&path);
        let (planted, last_planted) = plant_handoff_run_after(&real[real.len() - 1]);
        wait_for_a_later_archive_name();
        writer.after_rotation_rename = Some(Box::new(move |archive: &Path| {
            let mut row = make_entry();
            row.previous_entry_hash = last_planted.clone();
            let row_hash = compute_entry_hash_streamed(&row, &last_planted).unwrap();
            let mut handoff =
                AuditEntry::new_rotation_handoff(basename_lossy_path(archive), "swapped", false);
            handoff.previous_entry_hash = row_hash.clone();
            let mut bytes = serde_json::to_vec(&row).unwrap();
            bytes.push(b'\n');
            bytes.extend(serde_json::to_vec(&handoff).unwrap());
            bytes.push(b'\n');
            fs::write(archive, bytes).unwrap();
        }));
        rotate_pruning_fixture(&mut writer);
        assert_nothing_pruned(&path, &real, &planted);
    }

    /// Plants `make` at a sibling name between the newest archive and the next,
    /// rotates on a thread, and asserts that the rotation returns within a few
    /// seconds and prunes nothing.
    fn assert_a_planted_sibling_stalls_the_prune(make: impl FnOnce(&Path, &Path)) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, 10);
        let real = real_archives(&path);
        let planted = sibling_names_after(&real[real.len() - 1], 1);
        make(&planted[0], &real[real.len() - 1]);
        wait_for_a_later_archive_name();
        let (done, rotated) = std::sync::mpsc::channel();
        let rotation = std::thread::spawn(move || {
            rotate_pruning_fixture(&mut writer);
            let _ = done.send(());
            writer
        });
        match rotated.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(()) => drop(rotation.join().unwrap()),
            // The thread dropped its sender without sending: it panicked.
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => match rotation.join() {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(_) => panic!("the rotation thread ended without reporting"),
            },
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // Releases a rotation blocked on a FIFO; never blocks itself.
                #[cfg(unix)]
                stellar_agent_test_support::fifo::release_fifo(&planted[0]);
                panic!("the rotation did not return while pruning a planted sibling");
            }
        }
        assert_nothing_pruned(&path, &real, &planted);
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_sibling_never_blocks_the_rotation() {
        assert_a_planted_sibling_stalls_the_prune(|fifo, _| {
            stellar_agent_test_support::fifo::make_fifo(fifo);
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_sibling_stalls_the_prune() {
        assert_a_planted_sibling_stalls_the_prune(|link, archive| {
            std::os::unix::fs::symlink(archive, link).unwrap();
        });
    }

    #[test]
    fn a_directory_sibling_stalls_the_prune() {
        assert_a_planted_sibling_stalls_the_prune(|directory, _| {
            fs::create_dir(directory).unwrap();
        });
    }

    /// The just-rotated archive's boundaries as its file states them, for a
    /// prune run outside a rotation over an honest log.
    fn rotated_archive_from_file(archive: &Path) -> RotatedArchive<'_> {
        let content = fs::read_to_string(archive).unwrap();
        let first: AuditEntry = serde_json::from_str(content.lines().next().unwrap()).unwrap();
        RotatedArchive {
            path: archive,
            seed: first.previous_entry_hash,
            handoff: archive_handoff_hash(archive).unwrap(),
        }
    }

    #[test]
    fn an_oversized_sibling_stops_the_prune_at_the_read_budget() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, 10);
        let real = real_archives(&path);
        let planted = sibling_names_after(&real[real.len() - 1], 1);
        // One line past the line cap, sparse and without a newline.
        fs::File::create(&planted[0])
            .unwrap()
            .set_len(PRUNE_LINE_CAP + 1)
            .unwrap();
        wait_for_a_later_archive_name();
        rotate_pruning_fixture(&mut writer);
        assert_nothing_pruned(&path, &real, &planted);

        let mut chain = real_archives(&path);
        let rotated = chain.pop().unwrap();
        chain.push(rotated.clone());
        let boundaries = rotated_archive_from_file(&rotated);
        let stop = prove_prune_chain(
            &chain[0],
            &chain[1..chain.len() - 1],
            &chain[chain.len() - 1],
            ZERO_BLOCK_HASH,
            &boundaries,
            Some(&PRUNE_TEST_KEY),
        )
        .unwrap_err();
        assert_eq!(stop.file, planted[0]);
        assert!(
            matches!(
                *stop.cause,
                PruneStopCause::OverBudget(ReadBudgetExceeded { limit: "line", .. })
            ),
            "{:?}",
            stop.cause
        );

        // A file past the file cap stops before any byte of it is read.
        fs::File::options()
            .write(true)
            .open(&planted[0])
            .unwrap()
            .set_len(PRUNE_FILE_CAP + 1)
            .unwrap();
        let stop = prove_prune_chain(
            &chain[0],
            &chain[1..chain.len() - 1],
            &chain[chain.len() - 1],
            ZERO_BLOCK_HASH,
            &boundaries,
            Some(&PRUNE_TEST_KEY),
        )
        .unwrap_err();
        assert!(
            matches!(
                *stop.cause,
                PruneStopCause::OverBudget(ReadBudgetExceeded { limit: "file", .. })
            ),
            "{:?}",
            stop.cause
        );
    }

    /// A line under the line budget but past what remains of the file budget
    /// stops at the file budget: the read is bounded by both.
    #[test]
    fn a_budgeted_scan_stops_at_the_remaining_file_budget() {
        let dir = TempDir::new().unwrap();
        let long_line = dir.path().join("long-line");
        fs::write(&long_line, vec![b'x'; 2000]).unwrap();
        let file = File::open(&long_line).unwrap();
        let budget = ScanBudget {
            line: 1500,
            file: 1000,
        };
        let Err(err) = scan_entry_chain(&file, 0, ZERO_BLOCK_HASH, Some(budget), None) else {
            panic!("the scan must stop at a budget");
        };
        let cause = PruneStopCause::from_scan_error(err);
        assert!(
            matches!(
                cause,
                PruneStopCause::OverBudget(ReadBudgetExceeded {
                    limit: "file",
                    bytes: 1000
                })
            ),
            "{cause:?}"
        );
    }

    /// A copy of the archive the last prune deleted, planted back under its own
    /// name, sorts oldest and is the one deleted; the real archives the honest
    /// prune keeps all survive.
    #[test]
    fn a_planted_copy_of_a_pruned_archive_is_deleted_first() {
        use super::super::verify::{VerifyWarning, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, 10);
        let real = real_archives(&path);
        let pruned_bytes = fs::read(&real[0]).unwrap();
        let pruned_tag = fs::read(hmac_sidecar_path(&real[0])).unwrap();
        rotate_pruning_fixture(&mut writer);
        assert!(
            !real[0].exists(),
            "the first prune removes the oldest archive"
        );
        // The copy comes back with its own valid chain-root tag.
        fs::write(&real[0], &pruned_bytes).unwrap();
        fs::write(hmac_sidecar_path(&real[0]), &pruned_tag).unwrap();
        rotate_pruning_fixture(&mut writer);
        let kept = real_archives(&path);
        assert!(!real[0].exists(), "the planted copy is deleted");
        assert!(!real[1].exists(), "the honest prune removes its archive");
        assert_eq!(kept.len(), 10);
        assert_eq!(
            &kept[..8],
            &real[2..],
            "every archive the honest prune keeps survives"
        );
        assert_eq!(
            read_prune_marker(&path).unwrap().unwrap().data.pruned_files,
            2,
            "the copy retries the recorded deletion"
        );
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        assert_eq!(ok.files_walked, 11);
        assert_eq!(
            ok.warnings,
            vec![VerifyWarning::PrunedPrefix {
                first_file: basename_lossy_path(&real[2]),
                pruned_files: 2,
            }]
        );
    }

    /// Siblings planted under names that sort after every archive come before
    /// the next archive, which is named after them. The prune stops at the
    /// first of them with every archive kept; once they are removed, the next
    /// prune proves the chain and the log verifies.
    #[test]
    fn siblings_planted_after_the_newest_archive_stop_the_prune_until_removed() {
        use super::super::verify::{VerifyWarning, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, 10);
        let real = real_archives(&path);
        let planted: Vec<PathBuf> = (1..=3)
            .map(|n| path.with_file_name(format!("audit.jsonl.20991231T23595999{n}")))
            .collect();
        for file in &planted {
            fs::write(file, b"{\"planted\":true}\n").unwrap();
        }
        rotate_pruning_fixture(&mut writer);
        let rotated = real_archives(&path).pop().unwrap();
        assert_eq!(
            basename_lossy_path(&rotated),
            "audit.jsonl.20991231T235959993-000001",
            "the new archive sorts after the planted siblings"
        );
        assert_nothing_pruned(&path, &real, &planted);

        for file in &planted {
            fs::remove_file(file).unwrap();
        }
        rotate_pruning_fixture(&mut writer);
        assert!(!real[0].exists() && !real[1].exists(), "the prune resumed");
        assert!(real[2..].iter().all(|archive| archive.exists()));
        assert!(rotated.exists());
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        assert_eq!(ok.files_walked, 11);
        assert_eq!(
            ok.warnings,
            vec![VerifyWarning::PrunedPrefix {
                first_file: basename_lossy_path(&real[2]),
                pruned_files: 2,
            }]
        );
    }

    #[test]
    fn a_prune_stops_on_an_unusable_handoff() {
        use super::super::verify::{VerifyError, collect_file_chain, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, 10);
        let oldest = collect_file_chain(&path).unwrap()[0].clone();
        let content = fs::read_to_string(&oldest).unwrap();
        let mut lines: Vec<&str> = content.lines().collect();
        lines.pop();
        let edited = format!("{}\n", lines.join("\n"));
        fs::write(&oldest, &edited).unwrap();
        rotate_pruning_fixture(&mut writer);
        assert_eq!(fs::read_to_string(&oldest).unwrap(), edited);
        assert!(hmac_sidecar_path(&oldest).exists());
        assert!(!prune_marker_path(&path).exists());
        assert_eq!(collect_file_chain(&path).unwrap().len(), 12);
        assert!(matches!(
            verify_log(&path, Some(&PRUNE_TEST_KEY)),
            Err(VerifyError::ChainBroken { .. } | VerifyError::RotationGap { .. })
        ));
    }

    #[test]
    fn resign_covers_the_prune_marker() {
        use super::super::rotation::resign_chain_root_sidecars;
        use super::super::verify::{VerifyError, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let writer = pruning_fixture(&path, true, 12);
        drop(writer);
        let new_key = [0x64; 32];
        assert_eq!(resign_chain_root_sidecars(&path, &new_key).unwrap(), 12);
        assert!(verify_log(&path, Some(&new_key)).unwrap().hmac_verified);
        assert!(matches!(verify_log(&path, Some(&PRUNE_TEST_KEY)),
            Err(VerifyError::HmacMismatch { file }) if file == "audit.jsonl.pruned"));
    }

    #[test]
    fn an_unkeyed_writer_writes_an_untagged_marker() {
        use super::super::verify::{VerifyWarning, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let _writer = pruning_fixture(&path, false, 12);
        let marker = read_prune_marker(&path).unwrap().unwrap();
        assert_eq!(marker.data.version, 1);
        assert!(marker.tag.is_none());
        let ok = verify_log(&path, None).unwrap();
        assert!(!ok.hmac_verified);
        assert_eq!(ok.files_walked, 11);
        assert!(matches!(
            &ok.warnings[..],
            [VerifyWarning::PrunedPrefix {
                pruned_files: 2,
                ..
            }]
        ));
    }

    #[test]
    fn verify_refuses_a_malformed_prune_marker() {
        use super::super::verify::{VerifyError, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let _writer = pruning_fixture(&path, true, 12);
        let mut marker = read_prune_marker(&path).unwrap().unwrap();
        marker.data.version = 2;
        for bytes in [
            b"not JSON".to_vec(),
            vec![0xff],
            serde_json::to_vec(&marker).unwrap(),
        ] {
            fs::write(prune_marker_path(&path), bytes).unwrap();
            assert!(matches!(verify_log(&path, Some(&PRUNE_TEST_KEY)),
                Err(VerifyError::ParseError { detail, .. }) if detail.contains("audit.jsonl.pruned")));
        }
    }

    /// An archive holding a rotation handoff before its last entry links
    /// across that handoff. Split there into a prefix under the handoff's name
    /// with the archive's own tag and a suffix under the archive's name, the
    /// sequence still links, but the suffix starts on an entry no keyed writer
    /// signed, so a keyed prune counts neither part and deletes nothing.
    ///
    /// The writer completes a pending handoff's rotation before any further
    /// row, so it never writes such an archive; the fixture builds one by
    /// dropping the pending handoff and appending past it.
    #[test]
    fn an_archive_split_at_an_interior_handoff_never_raises_the_prune_excess() {
        use super::super::verify::{collect_file_chain, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, 4);
        wait_for_a_later_archive_name();
        writer.write_rotation_handoff_for_test().unwrap();
        let content = fs::read_to_string(&path).unwrap();
        let last: AuditEntry = serde_json::from_str(content.lines().last().unwrap()).unwrap();
        let EventKind::AuditRotationHandoff {
            next_file_name: interior_name,
            ..
        } = last.event_kind
        else {
            panic!("the interrupted rotation ends on its handoff");
        };
        writer.pending_handoff = None;
        for _ in 0..6 {
            wait_for_a_later_archive_name();
            rotate_pruning_fixture(&mut writer);
        }
        let real = real_archives(&path);
        assert_eq!(real.len(), 10);
        let split = real[4].clone();
        let original = fs::read_to_string(&split).unwrap();
        let lines: Vec<&str> = original.lines().collect();
        let at = lines
            .iter()
            .position(|line| line.contains(interior_name.as_str()))
            .unwrap();
        assert!(
            at + 1 < lines.len(),
            "the handoff is interior to the archive"
        );
        let prefix = split.with_file_name(&interior_name);
        fs::write(&prefix, format!("{}\n", lines[..=at].join("\n"))).unwrap();
        fs::copy(hmac_sidecar_path(&split), hmac_sidecar_path(&prefix)).unwrap();
        fs::write(&split, format!("{}\n", lines[at + 1..].join("\n"))).unwrap();
        let chain = collect_file_chain(&path).unwrap();
        assert_eq!(chain[4], prefix, "the prefix sorts right before the suffix");
        assert_eq!(chain[5], split);

        wait_for_a_later_archive_name();
        rotate_pruning_fixture(&mut writer);
        assert_nothing_pruned(&path, &real, std::slice::from_ref(&prefix));

        fs::write(&split, &original).unwrap();
        fs::remove_file(&prefix).unwrap();
        fs::remove_file(hmac_sidecar_path(&prefix)).unwrap();
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        assert_eq!(ok.files_walked, real.len() + 2);
        assert!(ok.warnings.is_empty(), "no prefix was pruned");
    }

    #[test]
    fn an_archive_without_its_root_tag_stalls_a_keyed_prune() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, MAX_ROTATED_FILES);
        let real = real_archives(&path);
        fs::remove_file(hmac_sidecar_path(&real[3])).unwrap();
        rotate_pruning_fixture(&mut writer);
        assert_nothing_pruned(&path, &real, &[]);

        let mut chain = real_archives(&path);
        let rotated = chain.pop().unwrap();
        chain.push(rotated.clone());
        let boundaries = rotated_archive_from_file(&rotated);
        let stop = prove_prune_chain(
            &chain[0],
            &chain[1..chain.len() - 1],
            &chain[chain.len() - 1],
            ZERO_BLOCK_HASH,
            &boundaries,
            Some(&PRUNE_TEST_KEY),
        )
        .unwrap_err();
        assert_eq!(stop.file, real[3]);
        assert!(
            matches!(
                &*stop.cause,
                PruneStopCause::RootTag(super::super::verify::VerifyError::HmacSidecarMissing { file })
                    if *file == basename_lossy_path(&real[3])
            ),
            "{:?}",
            stop.cause
        );
    }

    /// Opens a keyed writer with an anchor store on `path`.
    fn open_keyed_anchored(path: &Path, store: &Arc<InMemoryTipAnchorStore>) -> AuditWriter {
        crate::audit_log::test_helpers::enroll_carriers(path, store.as_ref()).unwrap();
        let access = KeyedAuditAccess::new(
            Zeroizing::new(PRUNE_TEST_KEY),
            Arc::clone(store) as Arc<dyn TipAnchorStore>,
        );
        AuditWriter::open(path.to_path_buf(), Some(access)).unwrap()
    }

    /// Leaves a fresh keyed log whose durable first entry has no chain-root
    /// tag: the first keyed open writes its boundary row as the file's first
    /// entry, and the tag beside it is removed, the state a crash between the
    /// entry's fsync and the sidecar write leaves.
    fn first_entry_without_its_root_tag(path: &Path, store: &Arc<InMemoryTipAnchorStore>) {
        drop(open_keyed_anchored(path, store));
        fs::remove_file(hmac_sidecar_path(path)).unwrap();
        assert!(!fs::read(path).unwrap().is_empty());
    }

    #[test]
    fn a_keyed_open_writes_a_missing_root_tag_before_any_rotation() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        // The first entry of the file a rotation created lands without its tag;
        // the anchor still names the archive's handoff.
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        writer.force_rotate_for_test().unwrap();
        writer.set_fail_after_entry_before_sidecar(true);
        writer.write_entry(make_entry()).unwrap_err();
        drop(writer);
        assert!(!hmac_sidecar_path(&path).exists());

        let mut writer = open_keyed_anchored(&path, &store);
        assert!(
            hmac_sidecar_path(&path).exists(),
            "the open wrote the missing tag"
        );
        assert!(
            verify_log(&path, Some(&PRUNE_TEST_KEY))
                .unwrap()
                .hmac_verified
        );

        rotate_pruning_fixture(&mut writer);
        let archives = real_archives(&path);
        assert_eq!(archives.len(), 2);
        assert!(hmac_sidecar_path(&archives[1]).exists());
        assert!(
            verify_log(&path, Some(&PRUNE_TEST_KEY))
                .unwrap()
                .hmac_verified
        );
    }

    /// Adoption accepts an unkeyed active file and signs its root at open.
    /// Entry tags count as prior anchoring and prevent adoption.
    #[test]
    fn an_adopted_file_gets_its_root_tag_at_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        open_no_key(path.clone()).write_entry(make_entry()).unwrap();
        assert!(
            store.peek().is_none(),
            "the unkeyed append anchored nothing"
        );
        drop(AuditWriter::open(path.clone(), Some(keyed_access(PRUNE_TEST_KEY, &store))).unwrap());
        assert!(store.peek().is_some(), "the open adopted the file");
        assert!(hmac_sidecar_path(&path).exists());
        super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
    }

    /// The active file holds handoffs P and Q, the anchor on Q. The writer
    /// completes a pending handoff's rotation before it writes anything else,
    /// so the fixture appends Q past P through the seam that writes a bare
    /// handoff. The prefix through P moves to an archive under P's name with
    /// the active file's tag, blank lines of equal length replace it, and the
    /// active tag is removed: the tip and its offset still match.
    /// The open proves the count from byte 0, refuses, and mints no tag.
    #[test]
    fn a_padded_split_of_the_active_file_refuses_and_gets_no_root_tag() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (mut writer, store) = anchored_pruning_fixture(&path, 10);
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();
        wait_for_a_later_archive_name();
        writer.write_rotation_handoff_for_test().unwrap();
        wait_for_a_later_archive_name();
        writer.write_rotation_handoff_for_test().unwrap();
        drop(writer);
        let real = real_archives(&path);
        assert_eq!(real.len(), 10);

        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        let handoffs: Vec<(usize, String)> = lines
            .iter()
            .enumerate()
            .filter_map(|(at, line)| {
                match serde_json::from_str::<AuditEntry>(line).unwrap().event_kind {
                    EventKind::AuditRotationHandoff { next_file_name, .. } => {
                        Some((at, next_file_name))
                    }
                    _ => None,
                }
            })
            .collect();
        assert_eq!(handoffs.len(), 2);
        let (at_p, p_name) = &handoffs[0];
        let prefix = format!("{}\n", lines[..=*at_p].join("\n"));
        let planted = path.with_file_name(p_name);
        fs::write(&planted, &prefix).unwrap();
        fs::copy(hmac_sidecar_path(&path), hmac_sidecar_path(&planted)).unwrap();
        let padded = format!(
            "{}{}\n",
            "\n".repeat(prefix.len()),
            lines[at_p + 1..].join("\n")
        );
        assert_eq!(padded.len(), content.len());
        fs::write(&path, padded).unwrap();
        fs::remove_file(hmac_sidecar_path(&path)).unwrap();

        let access = KeyedAuditAccess::new(
            Zeroizing::new(PRUNE_TEST_KEY),
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
        );
        let err = AuditWriter::open(path.clone(), Some(access)).unwrap_err();
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_COUNT_REASON
            ),
            "{err:?}"
        );
        assert!(!hmac_sidecar_path(&path).exists(), "no tag was minted");
        assert_nothing_pruned(&path, &real, std::slice::from_ref(&planted));
    }

    /// A blank line before an otherwise intact anchored first entry is a byte
    /// no honest writer writes, so the open mints no tag for that entry.
    #[test]
    fn a_leading_blank_line_leaves_a_missing_root_tag_unwritten() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (line, hash) = serialised_entry_line(ZERO_BLOCK_HASH);
        let mut content = b"\n".to_vec();
        content.extend_from_slice(&line);
        fs::write(&path, &content).unwrap();
        let store = Arc::new(InMemoryTipAnchorStore::new());
        store
            .store_anchor(&TipAnchor::new(1, hash, content.len() as u64))
            .unwrap();

        crate::audit_log::test_helpers::enroll_carriers(&path, store.as_ref()).unwrap();
        assert!(matches!(
            AuditWriter::open(path.clone(), Some(keyed_access(PRUNE_TEST_KEY, &store))),
            Err(WriterError::RetainedHistoryUnverified(
                super::super::verify::VerifyError::HmacSidecarMissing { .. }
            ))
        ));
        assert_eq!(
            store.peek().unwrap().entry_count,
            2,
            "the anchor check accepted the file and the boundary row followed it"
        );
        assert!(!hmac_sidecar_path(&path).exists(), "no tag was minted");
    }

    /// Counts the handoffs in `file`.
    fn handoff_count(file: &Path) -> usize {
        fs::read_to_string(file)
            .unwrap()
            .lines()
            .filter(|line| {
                matches!(
                    serde_json::from_str::<AuditEntry>(line).unwrap().event_kind,
                    EventKind::AuditRotationHandoff { .. }
                )
            })
            .count()
    }

    /// Three rotation attempts whose renames fail, the third at acquisition,
    /// leave one handoff; the ordinary reopen that then succeeds
    /// archives the file under that handoff's name within the prune's budget,
    /// and the prunes prove it as the newest archive and as an older one.
    #[test]
    fn a_failed_rotation_rename_is_retried_under_its_one_handoff() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (mut writer, store) = anchored_pruning_fixture(&path, 10);
        let real = real_archives(&path);
        writer.write_entry(make_entry()).unwrap();
        wait_for_a_later_archive_name();
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        writer.set_rotation_renames_to_fail(2);
        writer.write_entry(make_entry()).unwrap_err();
        writer.write_entry(make_entry()).unwrap_err();
        assert_eq!(handoff_count(&path), 1);
        writer.set_rotation_renames_to_fail(1);
        assert!(matches!(
            writer.verify_tip_anchor(),
            Err(WriterError::Io(_))
        ));
        assert_eq!(handoff_count(&path), 1, "every attempt reused the handoff");
        let content = fs::read_to_string(&path).unwrap();
        let last: AuditEntry = serde_json::from_str(content.lines().last().unwrap()).unwrap();
        let EventKind::AuditRotationHandoff {
            next_file_name: pending_name,
            ..
        } = last.event_kind
        else {
            panic!("the file ends on its handoff");
        };

        drop(writer);
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        let archive = path.with_file_name(&pending_name);
        assert!(archive.exists(), "the archive carries the pending name");
        assert_eq!(handoff_count(&archive), 1);
        assert!(fs::metadata(&archive).unwrap().len() <= PRUNE_FILE_CAP);
        assert!(!real[0].exists(), "the prune proved the new archive");

        wait_for_a_later_archive_name();
        writer.write_entry(make_entry()).unwrap();
        assert!(
            !real[1].exists(),
            "the next prune proved it as an older one"
        );
        assert!(archive.exists());
        drop(writer);
        assert!(
            verify_log(&path, Some(&PRUNE_TEST_KEY))
                .unwrap()
                .hmac_verified
        );
    }

    /// What [`directory_snapshot`] records of one file.
    #[derive(Debug, PartialEq, Eq)]
    enum SnapshotFile {
        /// The file's bytes.
        Bytes(Vec<u8>),
        /// The length of a lock file the live writer holds.
        HeldLock(u64),
    }

    /// Every file in the directory of the log at `log` with its bytes, in name
    /// order, except the lock sidecar and the drain lock the live writer
    /// holds, which are recorded by their length.
    ///
    /// Windows refuses reads of a file locked with `LockFileEx` through any
    /// other handle, so the held locks are compared by name and length.
    fn directory_snapshot(log: &Path) -> Vec<(String, SnapshotFile)> {
        let held_locks = [
            lock_sidecar_path(log),
            super::super::outbox::drain_lock_path(log),
        ];
        let mut files: Vec<(String, SnapshotFile)> = fs::read_dir(log.parent().unwrap())
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let path = entry.path();
                let state = if held_locks.contains(&path) {
                    SnapshotFile::HeldLock(entry.metadata().unwrap().len())
                } else {
                    SnapshotFile::Bytes(fs::read(&path).unwrap())
                };
                (entry.file_name().to_string_lossy().into_owned(), state)
            })
            .collect();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        files
    }

    /// With the active file at the rotation threshold and the retention cap
    /// reached, an oversized row refuses before the rotation, its handoff, the
    /// anchor move, or the prune.
    #[test]
    fn a_row_over_the_cap_at_the_rotation_threshold_changes_nothing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (mut writer, store) = anchored_pruning_fixture(&path, 10);
        writer.write_entry(make_entry()).unwrap();
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        let before = directory_snapshot(&path);
        let anchor = stored_value(&store);

        let row = row_of_len(&writer, MAX_ROW_BYTES + 1);
        let err = writer.write_entry(row).unwrap_err();
        assert!(matches!(err, WriterError::RowTooLarge { .. }), "{err:?}");
        assert_eq!(stored_value(&store), anchor, "the anchor is unchanged");
        assert_eq!(
            directory_snapshot(&path),
            before,
            "no file in the audit directory changed"
        );
    }

    /// Serves an endless line of `x` and counts the bytes read from it.
    struct EndlessLine {
        served: u64,
    }

    impl io::Read for EndlessLine {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            buf.fill(b'x');
            self.served += buf.len() as u64;
            Ok(buf.len())
        }
    }

    /// The file budget bounds the reads below the buffer: a source that never
    /// ends is read for at most the budget and one byte, where a buffer above
    /// the limit would read a whole buffer.
    #[test]
    fn a_budgeted_scan_reads_at_most_one_byte_past_the_file_budget() {
        let mut source = EndlessLine { served: 0 };
        let budget = ScanBudget {
            line: MAX_ROW_BYTES,
            file: 1000,
        };
        let result = scan_entry_reader(&mut source, 0, ZERO_BLOCK_HASH, Some(budget), None);
        assert_eq!(source.served, 1001, "bytes read from the source");
        let Err(err) = result else {
            panic!("the scan must stop at a budget");
        };
        assert!(matches!(
            PruneStopCause::from_scan_error(err),
            PruneStopCause::OverBudget(ReadBudgetExceeded { limit: "file", .. })
        ));
    }

    /// Asserts that the prune proof of `path`'s archives, which no marker
    /// covers, stops at `oldest` because it does not chain from the zero seed.
    fn assert_start_boundary_stall(path: &Path, keyed: bool, oldest: &Path) {
        let chain = real_archives(path);
        assert_eq!(chain[0], oldest);
        let boundaries = rotated_archive_from_file(chain.last().unwrap());
        let stop = prove_prune_chain(
            &chain[0],
            &chain[1..chain.len() - 1],
            &chain[chain.len() - 1],
            ZERO_BLOCK_HASH,
            &boundaries,
            fixture_key(keyed),
        )
        .unwrap_err();
        assert_eq!(stop.file, oldest);
        assert!(
            matches!(
                &*stop.cause,
                PruneStopCause::StartBoundary(WriterError::ChainBrokenAtOpen { entry_idx: 1, .. })
            ),
            "{:?}",
            stop.cause
        );
    }

    /// The two stops that leave no proven start of the history, and the refusal
    /// of such a history, send the operator to the recovery page.
    #[test]
    fn a_history_without_a_proven_start_names_the_recovery_page() {
        assert_eq!(
            PruneStopCause::MarkerBoundary.to_string(),
            format!(
                "the prune marker names neither boundary for the oldest archive; see \
                 {AUDIT_RECOVERY_GUIDE}"
            )
        );
        assert_eq!(
            PruneStopCause::StartBoundary(WriterError::ChainBrokenAtOpen { entry_idx: 1 })
                .to_string(),
            format!(
                "chain: the oldest archive does not chain from the authenticated start of the \
                 retained history (audit log hash chain broken at open: entry 1 does not chain from \
                 the entry before it); see {AUDIT_RECOVERY_GUIDE}"
            )
        );
        assert_eq!(
            WriterError::RetainedHistoryUnverified(super::super::verify::VerifyError::LogNotFound)
                .to_string(),
            format!(
                "audit.history_unverified: the retained audit history does not verify \
                 (audit.log_not_found); see {AUDIT_RECOVERY_GUIDE}"
            )
        );
    }

    /// The refusal around a detail prints the recovery page, so a detail that
    /// names a recovery step must not print it too.
    #[test]
    fn an_unusable_log_refusal_names_the_recovery_page_once() {
        assert!(audit_log_unusable_detail(&WriterError::FileLocked).is_none());
        // Without bytes, the planted entry is a directory.
        let refused_open = |name: &str, bytes: Option<&[u8]>| {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join(name);
            match bytes {
                Some(bytes) => fs::write(path, bytes).unwrap(),
                None => fs::create_dir(path).unwrap(),
            }
            AuditWriter::open(dir.path().join("audit.jsonl"), None).unwrap_err()
        };
        let cases = [
            (
                refused_open("audit.jsonl.20260101T000000000.root_hmac", Some(b"tag\n")),
                "move the sidecar out of the audit folder",
            ),
            (
                refused_open("audit.jsonl.tmp", Some(b"partial")),
                "move the tmp file out of the audit folder",
            ),
            (
                refused_open("audit.jsonl", Some(b"{\"torn")),
                "check your payments and copy the audit folder before you cut off the incomplete entry",
            ),
            (
                refused_open("audit.jsonl.20260101T000000000", None),
                "choose a regular file and retry",
            ),
            (
                refused_open("audit.jsonl.lock", None),
                "move it away and run the command again",
            ),
            (
                WriterError::RetainedHistoryUnverified(
                    super::super::verify::VerifyError::LogNotFound,
                ),
                "the retained audit history does not verify (audit.log_not_found)",
            ),
            (
                WriterError::PartialRotation {
                    archive_name: "audit.jsonl.20260101T000000000".into(),
                    create_error: io::ErrorKind::AlreadyExists,
                },
                "first inspect the file at the active path",
            ),
            (
                WriterError::CarrierReplaced {
                    carrier: Carrier::Writer,
                },
                "run `stellar-agent audit bind-carriers --profile <NAME>`",
            ),
            (
                WriterError::CarrierGenerationChanged {
                    held: 1,
                    current: 2,
                },
                "retry the operation",
            ),
            (
                WriterError::CarriersUnbound,
                "run `stellar-agent audit bind-carriers --profile <NAME>`",
            ),
            (WriterError::CarriersBusy, "stop every wallet process"),
            (
                WriterError::CarrierBindingIncomplete,
                "rerun `stellar-agent audit bind-carriers --profile <NAME>`",
            ),
            (
                WriterError::CarrierRecoveryRequired {
                    detail: WriterError::CarrierBindingIncomplete.to_string(),
                },
                "rerun `stellar-agent audit bind-carriers --profile <NAME>`",
            ),
            (
                WriterError::RetiredOutboxChanged { generation: 1 },
                "see `stellar-agent audit acknowledge-outbox-loss --profile <NAME>`",
            ),
            (
                WriterError::OutboxRowsMissing {
                    recorded: 2,
                    found: 1,
                },
                "see `stellar-agent audit acknowledge-outbox-loss --profile <NAME>`",
            ),
            (WriterError::AuditKeyReplaced, "open the log again"),
            (
                WriterError::AppendUnsettled {
                    kind: io::ErrorKind::StorageFull,
                },
                "fix the cause, then retry",
            ),
            (
                WriterError::UnauthenticatedHandoff { line: 3 },
                "remove that line, then rerun `stellar-agent audit reanchor --profile <NAME>`",
            ),
        ];
        for (error, step) in &cases {
            let refusal = audit_writer_refusal("fixture", error);
            assert!(
                matches!(
                    refusal,
                    crate::error::WalletError::Validation(
                        crate::error::ValidationError::AuditLogUnusable { .. }
                    )
                ),
                "{error:?}: {refusal:?}"
            );
            let message = refusal.to_string();
            assert!(message.contains(step), "{message}");
            assert_eq!(
                message.matches(AUDIT_RECOVERY_GUIDE).count(),
                1,
                "{message}"
            );
        }
    }

    /// A log that was never pruned starts at the zero seed. Its oldest archive
    /// deleted outside the prune leaves the next one starting on a handoff no
    /// marker records, so the prune stalls with every archive kept and
    /// verification fails.
    #[test]
    fn a_log_missing_its_oldest_archive_stalls_the_prune() {
        for keyed in [false, true] {
            a_log_missing_its_oldest_archive_stalls_the_prune_case(keyed);
        }
    }

    fn a_log_missing_its_oldest_archive_stalls_the_prune_case(keyed: bool) {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, keyed, 10);
        let real = real_archives(&path);
        fs::remove_file(&real[0]).unwrap();
        if keyed {
            fs::remove_file(hmac_sidecar_path(&real[0])).unwrap();
        }
        rotate_pruning_fixture(&mut writer);
        rotate_pruning_fixture(&mut writer);
        assert_eq!(real_archives(&path).len(), 11, "the prune kept the excess");
        assert_nothing_pruned(&path, &real[1..], &[]);
        assert_start_boundary_stall(&path, keyed, &real[1]);
        assert!(verify_log(&path, fixture_key(keyed)).is_err());
    }

    /// After a prune, the marker is what authenticates the start of the
    /// retained history. With the marker deleted the oldest archive does not
    /// chain from the zero seed, so the next prune stalls with every archive
    /// kept and verification fails.
    #[test]
    fn a_log_missing_its_prune_marker_stalls_the_prune() {
        for keyed in [false, true] {
            a_log_missing_its_prune_marker_stalls_the_prune_case(keyed);
        }
    }

    fn a_log_missing_its_prune_marker_stalls_the_prune_case(keyed: bool) {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, keyed, 11);
        let real = real_archives(&path);
        assert_eq!(real.len(), 10, "one honest prune ran");
        fs::remove_file(prune_marker_path(&path)).unwrap();
        rotate_pruning_fixture(&mut writer);
        assert_eq!(real_archives(&path).len(), 11, "the prune kept the excess");
        assert_nothing_pruned(&path, &real, &[]);
        assert_start_boundary_stall(&path, keyed, &real[0]);
        assert!(verify_log(&path, fixture_key(keyed)).is_err());
    }

    /// A space inside the anchored entry's JSON keeps its hash and moves its end
    /// one byte past the anchored offset, which then lies before its newline.
    /// With a chained entry appended and the root tag removed, the open refuses
    /// and mints no tag.
    #[test]
    fn an_anchored_entry_ending_past_its_offset_refuses_and_gets_no_root_tag() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();
        drop(writer);
        let anchor = store.peek().unwrap();
        let mut content = fs::read(&path).unwrap();
        assert_eq!(content.len() as u64, anchor.end_offset);
        let row = content[..content.len() - 1]
            .iter()
            .rposition(|&byte| byte == b'\n')
            .unwrap()
            + 1;
        content.insert(row + 1, b' ');
        let (line, _) = serialised_entry_line(&anchor.tip_hash);
        content.extend_from_slice(&line);
        fs::write(&path, &content).unwrap();
        fs::remove_file(hmac_sidecar_path(&path)).unwrap();

        let access = KeyedAuditAccess::new(
            Zeroizing::new(PRUNE_TEST_KEY),
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
        );
        let Err(err) = AuditWriter::open(path.clone(), Some(access)) else {
            panic!("the open accepted an anchored entry that ends past the anchored offset");
        };
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_ENTRY_END_REASON
            ),
            "{err:?}"
        );
        assert!(!hmac_sidecar_path(&path).exists(), "no tag was minted");
        assert_eq!(store.peek(), Some(anchor), "the anchor is unchanged");
    }

    /// The archive name the last entry of `file`, a rotation handoff, names.
    fn last_handoff_name(file: &Path) -> String {
        let content = fs::read_to_string(file).unwrap();
        let last: AuditEntry = serde_json::from_str(content.lines().last().unwrap()).unwrap();
        let EventKind::AuditRotationHandoff { next_file_name, .. } = last.event_kind else {
            panic!("the file ends on a rotation handoff");
        };
        next_file_name
    }

    /// A rotation handoff whose fsync failed after its bytes landed is the
    /// file's last entry. The next acquisition reconciles the file and completes
    /// the rotation under that handoff before verifying the retained history.
    /// The archive ends on its one handoff.
    #[test]
    fn a_handoff_whose_fsync_failed_is_completed_under_its_one_handoff() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        writer.set_fail_sync_after_handoff_write(true);
        writer.write_entry(make_entry()).unwrap_err();
        writer.set_fail_sync_after_handoff_write(false);
        assert_eq!(handoff_count(&path), 1, "the handoff's bytes landed");
        let pending_name = last_handoff_name(&path);
        assert!(real_archives(&path).is_empty());

        writer.verify_tip_anchor().unwrap();
        writer.write_entry(make_entry()).unwrap();
        let archives = real_archives(&path);
        assert_eq!(archives, vec![path.with_file_name(&pending_name)]);
        assert_eq!(
            handoff_count(&archives[0]),
            1,
            "the archive holds one handoff"
        );
        archive_handoff_hash(&archives[0]).unwrap();
        assert_eq!(handoff_count(&path), 0);
        verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
    }

    /// The append of an anchored writer after a handoff whose fsync failed refuses
    /// the grown file and anchors the row it owed. It appends no second handoff,
    /// and every later open refuses until `audit reanchor`, which completes the
    /// rotation under the one handoff.
    #[test]
    fn an_anchored_append_after_an_unsynced_handoff_refuses() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        writer.set_fail_sync_after_handoff_write(true);
        writer.write_entry(make_entry()).unwrap_err();
        writer.set_fail_sync_after_handoff_write(false);
        let pending_name = last_handoff_name(&path);
        let left = fs::read(&path).unwrap();

        let err = writer.write_entry(make_entry()).unwrap_err();
        assert!(
            matches!(err, WriterError::TipAnchorMismatch { reason, .. }
                if reason == LOG_GREW_REASON),
            "{err:?}"
        );
        drop(writer);
        assert_eq!(fs::read(&path).unwrap(), left, "nothing was written");
        let access = keyed_access(PRUNE_TEST_KEY, &store);
        let err = AuditWriter::open(path.clone(), Some(access)).unwrap_err();
        assert!(
            matches!(err, WriterError::TipAnchorMismatch { .. }),
            "{err:?}"
        );

        open_repair_keyed(&path, &store).reanchor().unwrap();
        drop(open_keyed_anchored(&path, &store));
        let archives = real_archives(&path);
        assert_eq!(archives, vec![path.with_file_name(&pending_name)]);
        assert_eq!(handoff_count(&archives[0]), 1);
        verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
    }

    /// A handoff that failed before its first byte leaves the file's length as
    /// it was. Bytes written over the blank lines at the file's end keep that
    /// length too. Whether or not they replay, the append refuses them as growth
    /// and anchors the row it owed. The writer keeps refusing once the blank lines
    /// are back, and so does the next open, with the blank lines and with the
    /// foreign bytes.
    #[test]
    fn bytes_over_blank_lines_after_a_failed_handoff_are_not_adopted() {
        type ForeignBytes = fn(&str) -> Vec<u8>;
        let cases: [(&str, ForeignBytes); 5] = [
            ("chained row", |tip| serialised_entry_line(tip).0),
            ("row with another predecessor", |_| {
                serialised_entry_line(ZERO_BLOCK_HASH).0
            }),
            ("torn row", |tip| {
                let mut row = serialised_entry_line(tip).0;
                row.truncate(row.len() / 2);
                row
            }),
            ("no entry", |_| b"no entry\n".to_vec()),
            ("no UTF-8", |_| b"\xff\xfe\n".to_vec()),
        ];
        for (case, foreign) in cases {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
            drop(writer);
            let anchor = store.peek().unwrap();
            let foreign = foreign(&anchor.tip_hash);
            let mut content = fs::read(&path).unwrap();
            let start = content.len();
            content.resize(start + foreign.len(), b'\n');
            fs::write(&path, &content).unwrap();

            let mut writer = open_keyed_anchored(&path, &store);
            let threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
            super::super::outbox::test_seam::arm_partial_write(&path, 0);
            writer.write_entry(make_entry()).unwrap_err();
            drop(threshold);
            assert_eq!(
                fs::read(&path).unwrap(),
                content,
                "{case}: the handoff wrote nothing"
            );
            let blank = content.clone();
            content[start..].copy_from_slice(&foreign);
            fs::write(&path, &content).unwrap();

            let err = writer.write_entry(make_entry()).unwrap_err();
            assert!(
                matches!(&err, WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_GREW_REASON),
                "{case}: {err:?}"
            );
            assert_eq!(
                fs::read(&path).unwrap(),
                content,
                "{case}: nothing was written"
            );
            let owed = store.peek().unwrap();
            assert_eq!(owed.entry_count, anchor.entry_count + 1, "{case}");
            fs::write(&path, &blank).unwrap();
            let err = writer.verify_tip_anchor().unwrap_err();
            assert!(
                matches!(&err, WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_GREW_REASON),
                "{case}: the refusal outlasts the restored blank lines: {err:?}"
            );
            drop(writer);
            let access = keyed_access(PRUNE_TEST_KEY, &store);
            let err = AuditWriter::open(path.clone(), Some(access)).unwrap_err();
            assert!(
                matches!(err, WriterError::TipAnchorMismatch { .. }),
                "{case}: {err:?}"
            );
            fs::write(&path, &content).unwrap();
            let access = keyed_access(PRUNE_TEST_KEY, &store);
            AuditWriter::open(path.clone(), Some(access)).unwrap_err();
            assert_eq!(store.peek(), Some(owed), "{case}");
        }
    }

    /// An anchored row whose previous hash is no hash cannot be hashed, so it is
    /// not the anchored entry: the acquisition reports the changed log, as the
    /// verifier does, and not a failed hash.
    #[test]
    fn an_anchored_row_that_cannot_be_hashed_is_a_changed_entry() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains(ZERO_BLOCK_HASH));
        fs::write(
            &path,
            content.replace(ZERO_BLOCK_HASH, &"x".repeat(ZERO_BLOCK_HASH.len())),
        )
        .unwrap();

        let err = writer.verify_tip_anchor().unwrap_err();
        assert!(
            matches!(&err, WriterError::TipAnchorMismatch { reason, .. }
                if *reason == LOG_ENTRY_CHANGED_REASON),
            "{err:?}"
        );
    }

    /// A small unanchored file that ends on a rotation handoff is adopted by a
    /// key-rotation recovery open. The adoption row follows the handoff,
    /// so the open completes the rotation under the handoff's name first and
    /// the row starts the new file; the next rotation archives that file with
    /// its own one handoff.
    #[test]
    fn an_adopted_file_ending_on_a_handoff_completes_its_rotation_first() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut unkeyed = open_no_key(path.clone());
        unkeyed.write_entry(make_entry()).unwrap();
        let handoff = unkeyed.write_rotation_handoff_for_test().unwrap();
        drop(unkeyed);
        let pending_name = last_handoff_name(&path);

        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = AuditWriter::open_for_key_rotation(
            path.clone(),
            Some(Zeroizing::new(PRUNE_TEST_KEY)),
            store,
            BindingHistory::NotRecorded,
        )
        .unwrap();
        crate::audit_log::resign_chain_root_sidecars(&path, &PRUNE_TEST_KEY).unwrap();
        let archives = real_archives(&path);
        assert_eq!(archives, vec![path.with_file_name(&pending_name)]);
        assert_eq!(archive_handoff_hash(&archives[0]).unwrap(), handoff);
        assert_eq!(handoff_count(&archives[0]), 1);
        let content = fs::read_to_string(&path).unwrap();
        let first: AuditEntry = serde_json::from_str(content.lines().next().unwrap()).unwrap();
        assert_eq!(
            first.previous_entry_hash, handoff,
            "the adoption row starts the new file"
        );
        assert!(matches!(
            first.event_kind,
            EventKind::AuditTipAnchored { .. }
        ));

        wait_for_a_later_archive_name();
        writer.force_rotate_for_test().unwrap();
        let archives = real_archives(&path);
        assert_eq!(archives.len(), 2);
        for archive in &archives {
            assert_eq!(handoff_count(archive), 1);
            archive_handoff_hash(archive).unwrap();
        }
    }

    /// A correctly chained handoff naming an existing older archive, appended
    /// to a threshold-sized active file, would rename the active file over
    /// that archive. The reopen refuses and the archive stays as it was.
    #[test]
    fn a_pending_handoff_naming_an_existing_archive_refuses_at_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let writer = pruning_fixture(&path, true, 3);
        let tip = writer.last_hash.clone();
        drop(writer);
        let real = real_archives(&path);
        let target = real[0].clone();
        let target_bytes = fs::read(&target).unwrap();
        let target_tag = fs::read(hmac_sidecar_path(&target)).unwrap();

        let mut handoff =
            AuditEntry::new_rotation_handoff(basename_lossy_path(&target), "planted", false);
        handoff.previous_entry_hash = tip;
        let mut line = serde_json::to_vec(&handoff).unwrap();
        line.push(b'\n');
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&line)
            .unwrap();
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);

        let Err(err) = AuditWriter::open_keyed_unanchored_for_test(
            path.clone(),
            Zeroizing::new(PRUNE_TEST_KEY),
        ) else {
            panic!("the open accepted a pending rename over an existing archive");
        };
        assert!(
            matches!(
                &err,
                WriterError::RotationBridgeUnusable { archive_name, reason }
                    if *archive_name == basename_lossy_path(&target)
                        && *reason == ROTATION_TARGET_TAKEN_REASON
            ),
            "{err:?}"
        );
        assert_eq!(fs::read(&target).unwrap(), target_bytes);
        assert_eq!(fs::read(hmac_sidecar_path(&target)).unwrap(), target_tag);
    }

    /// A file planted under a pending handoff's archive name after a failed
    /// rename is never replaced: the retried rotation refuses, and the planted
    /// file and the active file keep their bytes.
    #[test]
    fn a_rotation_rename_never_replaces_an_existing_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, 2);
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        writer.set_rotation_renames_to_fail(1);
        writer.write_entry(make_entry()).unwrap_err();
        let pending = path.with_file_name(last_handoff_name(&path));
        fs::write(&pending, b"planted").unwrap();
        let active = fs::read(&path).unwrap();

        let err = writer.write_entry(make_entry()).unwrap_err();
        assert!(
            matches!(
                &err,
                WriterError::RotationBridgeUnusable { reason, .. }
                    if *reason == ROTATION_TARGET_TAKEN_REASON
            ),
            "{err:?}"
        );
        assert_eq!(fs::read(&pending).unwrap(), b"planted");
        assert_eq!(fs::read(&path).unwrap(), active);
    }

    /// An unkeyed writer whose rotation handoff failed its fsync after the
    /// bytes landed rebuilds its state from the file on the next append: the
    /// archive holds that one handoff, and the new file chains from it.
    #[test]
    fn an_unkeyed_handoff_whose_fsync_failed_is_completed_under_its_one_handoff() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = open_no_key(path.clone());
        writer.write_entry(make_entry()).unwrap();
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        writer.set_fail_sync_after_handoff_write(true);
        writer.write_entry(make_entry()).unwrap_err();
        writer.set_fail_sync_after_handoff_write(false);
        assert_eq!(handoff_count(&path), 1, "the handoff's bytes landed");
        let pending_name = last_handoff_name(&path);
        assert!(real_archives(&path).is_empty());

        writer.write_entry(make_entry()).unwrap();
        let archives = real_archives(&path);
        assert_eq!(archives, vec![path.with_file_name(&pending_name)]);
        assert_eq!(
            handoff_count(&archives[0]),
            1,
            "the archive holds one handoff"
        );
        let handoff = archive_handoff_hash(&archives[0]).unwrap();
        let content = fs::read_to_string(&path).unwrap();
        let first: AuditEntry = serde_json::from_str(content.lines().next().unwrap()).unwrap();
        assert_eq!(
            first.previous_entry_hash, handoff,
            "the new file chains from the handoff"
        );
        assert_eq!(handoff_count(&path), 0);
        let ok = verify_log(&path, None).unwrap();
        assert_eq!(ok.files_walked, 2);
    }

    /// A restart under a clock set back before the newest archive still names
    /// the next archive after it: the archive is the chain's last, keyed
    /// verification passes, and a later prune proves the chain and removes the
    /// oldest archive.
    #[test]
    fn an_archive_named_under_a_clock_set_back_sorts_after_the_newest() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        drop(pruning_fixture(&path, true, 9));
        let before = real_archives(&path);
        let mut writer = AuditWriter::open_keyed_unanchored_for_test(
            path.clone(),
            Zeroizing::new(PRUNE_TEST_KEY),
        )
        .unwrap();
        writer.set_archive_clock_for_test("20000101T000000000");
        assert!(basename_lossy_path(&before[8]).as_str() > "audit.jsonl.20000101T000000000");

        rotate_pruning_fixture(&mut writer);
        let after = real_archives(&path);
        assert_eq!(after.len(), 10);
        assert_eq!(&after[..9], &before[..], "the new archive sorts last");
        assert_eq!(handoff_count(&after[9]), 1);
        archive_handoff_hash(&after[9]).unwrap();
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        assert_eq!(ok.files_walked, 11);

        rotate_pruning_fixture(&mut writer);
        let pruned = real_archives(&path);
        assert!(!before[0].exists(), "the prune proved the chain");
        assert_eq!(pruned.len(), 10);
        assert_eq!(&pruned[..9], &after[1..]);
        assert!(prune_marker_path(&path).exists());
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        assert_eq!(ok.files_walked, 11);
    }

    /// Twelve rotations inside one timestamp name their archives in creation
    /// order, past the point where the counter gains a digit, and the log
    /// verifies after the prunes they cause.
    #[test]
    fn rotations_inside_one_timestamp_name_archives_in_creation_order() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = AuditWriter::open_keyed_unanchored_for_test(
            path.clone(),
            Zeroizing::new(PRUNE_TEST_KEY),
        )
        .unwrap();
        writer.set_archive_clock_for_test("20260101T120000500");
        writer.write_entry(make_entry()).unwrap();
        let mut created = Vec::new();
        for _ in 0..12 {
            rotate_pruning_fixture(&mut writer);
            created.push(real_archives(&path).pop().unwrap());
        }
        let mut sorted = created.clone();
        sorted.sort();
        assert_eq!(sorted, created, "names sort in creation order");
        assert_eq!(
            basename_lossy_path(&created[11]),
            "audit.jsonl.20260101T120000500-000011"
        );
        assert_eq!(real_archives(&path), created[2..]);
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        assert_eq!(ok.files_walked, 11);
    }

    /// A zero-rooted keyed log beside a valid marker under the same key that
    /// names other boundaries has no recorded start for its oldest archive.
    /// Verification fails naming the marker boundary and that archive, the
    /// prune stops with every archive kept, and with the marker moved aside
    /// both pass from the zero seed.
    #[test]
    fn a_marker_naming_other_boundaries_stops_verify_and_the_prune_alike() {
        use super::super::verify::{MARKER_NAMES_NO_BOUNDARY_REASON, VerifyError, verify_log};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, 10);
        let real = real_archives(&path);
        verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        let mut stale = PruneMarker {
            data: PruneMarkerData {
                version: super::super::rotation::PRUNE_MARKER_VERSION,
                oldest: PruneSeed {
                    file: "audit.jsonl.20000101T000000000".to_owned(),
                    initial_prev_hash: archive_handoff_hash(&real[0]).unwrap(),
                },
                previous: Some(PruneSeed {
                    file: "audit.jsonl.19991231T235959999".to_owned(),
                    initial_prev_hash: ZERO_BLOCK_HASH.to_owned(),
                }),
                pruned_files: 1,
            },
            tag: None,
        };
        stale.write(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        let marker = read_prune_marker(&path).unwrap().unwrap();
        assert!(marker.verify_tag(&PRUNE_TEST_KEY), "the marker is valid");
        let marker_bytes = fs::read(prune_marker_path(&path)).unwrap();

        let err = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap_err();
        assert!(
            matches!(
                &err,
                VerifyError::ChainBroken { line: 1, file, reason }
                    if *file == basename_lossy_path(&real[0])
                        && *reason == MARKER_NAMES_NO_BOUNDARY_REASON
            ),
            "{err:?}"
        );
        assert_eq!(
            oldest_retained_seed(Some(&marker), &basename_lossy_path(&real[0])),
            Err(MarkerNamesNoBoundary),
            "the prune reads the same start"
        );
        rotate_pruning_fixture(&mut writer);
        assert_eq!(real_archives(&path).len(), 11, "the prune kept the excess");
        assert!(real.iter().all(|archive| archive.exists()));
        assert_eq!(fs::read(prune_marker_path(&path)).unwrap(), marker_bytes);

        let aside = dir.path().join("stale.pruned");
        fs::rename(prune_marker_path(&path), &aside).unwrap();
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
        assert!(
            ok.warnings.is_empty(),
            "the log verifies from the zero seed"
        );
        rotate_pruning_fixture(&mut writer);
        assert!(!real[0].exists() && !real[1].exists(), "the prune resumed");
        assert_eq!(real_archives(&path).len(), 10);
        let ok = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.hmac_verified);
    }

    /// Writes `content` to a fresh file in `dir` and opens it for reading.
    fn file_holding(dir: &TempDir, content: &[u8]) -> File {
        let path = dir.path().join("lines");
        fs::write(&path, content).unwrap();
        File::open(&path).unwrap()
    }

    /// `line` after a two-byte first line, with its newline, and the offset
    /// just past that newline.
    fn after_a_short_line(line: &[u8]) -> (Vec<u8>, u64) {
        let mut content = b"a\n".to_vec();
        content.extend_from_slice(line);
        content.push(b'\n');
        let end = content.len() as u64;
        (content, end)
    }

    /// Lines whose start or end meets a 4 KiB read window, or that span two
    /// windows, are read whole.
    #[test]
    fn the_boundary_reader_reads_lines_across_its_read_windows() {
        let dir = TempDir::new().unwrap();
        for len in [4095, 4096, 4097, 8192] {
            let line = vec![b'x'; len];
            let (content, end) = after_a_short_line(&line);
            let file = file_holding(&dir, &content);
            assert_eq!(
                read_line_ending_at(&file, end).unwrap(),
                Some(line),
                "a line of {len} bytes"
            );
        }

        let mut content = vec![b'x'; 4095];
        content.extend_from_slice(b"\nnext\n");
        let file = file_holding(&dir, &content);
        assert_eq!(
            read_line_ending_at(&file, 4096).unwrap(),
            Some(vec![b'x'; 4095]),
            "the file's first line, ending at the window edge"
        );
    }

    /// A line longer than [`MAX_ROW_BYTES`] is read whole, as the replay reads
    /// it.
    #[test]
    fn the_boundary_reader_reads_past_the_row_cap() {
        let dir = TempDir::new().unwrap();
        let line = vec![b'x'; usize::try_from(MAX_ROW_BYTES).unwrap() + 1];
        let (content, end) = after_a_short_line(&line);
        let file = file_holding(&dir, &content);
        assert_eq!(read_line_ending_at(&file, end).unwrap(), Some(line));
    }

    /// The end of the file ends a line without its newline.
    #[test]
    fn the_boundary_reader_reads_an_unterminated_last_line() {
        let dir = TempDir::new().unwrap();
        let file = file_holding(&dir, b"first\nsecond");
        assert_eq!(
            read_line_ending_at(&file, 12).unwrap(),
            Some(b"second".to_vec())
        );
    }

    /// An offset inside a line, an offset of zero, and an offset past the end
    /// of the file name no line.
    #[test]
    fn the_boundary_reader_needs_a_newline_right_before_the_offset() {
        let dir = TempDir::new().unwrap();
        let content = b"first\nsecond\n";
        let file = file_holding(&dir, content);
        let len = content.len() as u64;
        assert_eq!(
            read_line_ending_at(&file, len).unwrap(),
            Some(b"second".to_vec())
        );
        assert_eq!(
            read_line_ending_at(&file, 6).unwrap(),
            Some(b"first".to_vec())
        );
        for offset in [len - 1, 5, 7, 0, len + 1] {
            assert_eq!(
                read_line_ending_at(&file, offset).unwrap(),
                None,
                "offset {offset}"
            );
        }
    }

    /// Whitespace that opens or closes a line comes back with it, so the
    /// caller can refuse a line the writer would not have written.
    #[test]
    fn the_boundary_reader_keeps_whitespace_around_the_line() {
        let dir = TempDir::new().unwrap();
        let (content, end) = after_a_short_line(b" \t{}\r");
        let file = file_holding(&dir, &content);
        assert_eq!(
            read_line_ending_at(&file, end).unwrap(),
            Some(b" \t{}\r".to_vec())
        );
    }

    #[test]
    fn a_reanchor_writes_a_missing_root_tag_and_its_open_does_not() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        first_entry_without_its_root_tag(&path, &store);

        let mut writer = AuditWriter::open_for_reanchor(
            path.clone(),
            Some(Zeroizing::new(PRUNE_TEST_KEY)),
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
        )
        .unwrap();
        assert!(
            !hmac_sidecar_path(&path).exists(),
            "opening for a re-anchor changes nothing"
        );
        writer.reanchor().unwrap();
        assert!(hmac_sidecar_path(&path).exists(), "the re-anchor wrote it");
        drop(writer);
        assert!(
            verify_log(&path, Some(&PRUNE_TEST_KEY))
                .unwrap()
                .hmac_verified
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_root_sidecar_never_redirects_the_tag_write() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let elsewhere = dir.path().join("elsewhere");
        fs::write(&elsewhere, b"untouched").unwrap();
        std::os::unix::fs::symlink(&elsewhere, hmac_sidecar_path(&path)).unwrap();
        // Unanchored: an anchored open reads any sidecar entry as evidence of a
        // prior anchor and refuses before the first append.
        let mut writer = AuditWriter::open_keyed_unanchored_for_test(
            path.clone(),
            Zeroizing::new(PRUNE_TEST_KEY),
        )
        .unwrap();
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(fs::read(&elsewhere).unwrap(), b"untouched");
        assert!(
            fs::symlink_metadata(hmac_sidecar_path(&path))
                .unwrap()
                .is_file()
        );
        assert!(
            verify_log(&path, Some(&PRUNE_TEST_KEY))
                .unwrap()
                .hmac_verified
        );
    }

    /// Builds a row whose serialized line, newline included, is `len` bytes
    /// once `writer` appends it, its entry tag included when `writer` holds
    /// the audit key.
    fn row_of_len(writer: &AuditWriter, len: u64) -> AuditEntry {
        let mut entry = make_entry();
        // No argument keys and the oversize flag already set: the append's
        // truncation pass then leaves the row as it is.
        entry.arg_keys.clear();
        entry.truncated = true;
        entry.chain_id = Some(String::new());
        entry.previous_entry_hash = writer.last_entry_hash().to_owned();
        // Every tag has the length of an entry hash.
        entry.entry_tag = writer
            .entry_tag_key
            .is_some()
            .then(|| ZERO_BLOCK_HASH.to_owned());
        let base = serde_json::to_vec(&entry).unwrap().len() as u64 + 1;
        let pad = usize::try_from(len - base).unwrap();
        entry.chain_id = Some("x".repeat(pad));
        assert_eq!(serde_json::to_vec(&entry).unwrap().len() as u64 + 1, len);
        entry.entry_tag = None;
        entry
    }

    #[test]
    fn a_row_over_the_cap_refuses_and_writes_nothing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        let bytes = fs::read(&path).unwrap();
        let anchor = stored_value(&store);
        let tip = writer.last_entry_hash().to_owned();

        let row = row_of_len(&writer, MAX_ROW_BYTES + 1);
        let err = writer.write_entry(row).unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::RowTooLarge { bytes, cap: MAX_ROW_BYTES } if bytes == MAX_ROW_BYTES + 1
            ),
            "{err:?}"
        );
        assert_eq!(fs::read(&path).unwrap(), bytes, "the file is unchanged");
        assert_eq!(stored_value(&store), anchor, "the anchor is unchanged");
        assert_eq!(writer.last_entry_hash(), tip);

        writer.write_entry(make_entry()).unwrap();
        writer.require_anchor_current().unwrap();
    }

    /// A row at the cap appends, and the archive it ends up in stays within
    /// the prune's read budget.
    #[test]
    fn a_row_at_the_cap_appends_and_its_archive_prunes() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, true, 0);
        let row = row_of_len(&writer, MAX_ROW_BYTES);
        let before = fs::metadata(&path).unwrap().len();
        writer.write_entry(row).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), before + MAX_ROW_BYTES);
        for _ in 0..10 {
            rotate_pruning_fixture(&mut writer);
        }
        let oldest = real_archives(&path)[0].clone();
        rotate_pruning_fixture(&mut writer);
        assert!(!oldest.exists(), "the archive holding the row was pruned");
        assert_eq!(real_archives(&path).len(), MAX_ROTATED_FILES);
        assert!(
            verify_log(&path, Some(&PRUNE_TEST_KEY))
                .unwrap()
                .hmac_verified
        );
    }

    /// A valid marker padded past the read cap is refused as malformed without
    /// being parsed, which stops the prune. Read whole, the padded marker would
    /// parse and the prune would proceed.
    #[test]
    fn an_oversized_prune_marker_stops_the_prune() {
        use super::super::verify::SIDECAR_READ_CAP;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (mut writer, store) = anchored_pruning_fixture(&path, 11);
        let mut padded = fs::read(prune_marker_path(&path)).unwrap();
        padded.resize(usize::try_from(SIDECAR_READ_CAP).unwrap() + 1, b' ');
        assert!(serde_json::from_slice::<PruneMarker>(&padded).is_ok());
        fs::write(prune_marker_path(&path), &padded).unwrap();
        assert_prune_failure_keeps_the_rotation(&mut writer, &store, Some(padded.as_slice()));
        assert!(matches!(
            read_prune_marker(&path),
            Err(super::super::verify::VerifyError::ParseError { detail, .. })
                if detail.contains("exceeds")
        ));
    }

    #[test]
    fn open_creates_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let writer = open_no_key(path.clone());
        assert!(path.exists());
        drop(writer);
    }

    #[test]
    fn write_entry_produces_valid_json_line() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let mut writer = open_no_key(path.clone());
        let entry = make_entry();
        writer.write_entry(entry).unwrap();
        drop(writer);

        let contents = fs::read_to_string(&path).unwrap();
        let trimmed = contents.trim();
        assert!(!trimmed.is_empty());
        let _v: serde_json::Value = serde_json::from_str(trimmed).unwrap();
    }

    #[test]
    fn write_multiple_entries_all_parseable() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let mut writer = open_no_key(path.clone());

        for _ in 0..5 {
            let entry = make_entry();
            writer.write_entry(entry).unwrap();
        }
        drop(writer);

        let contents = fs::read_to_string(&path).unwrap();
        let count = contents.lines().filter(|l| !l.trim().is_empty()).count();
        assert_eq!(count, 5);
    }

    #[test]
    fn last_hash_advances_on_write() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let mut writer = open_no_key(path);

        let h0 = writer.last_entry_hash().to_owned();
        let entry = make_entry();
        writer.write_entry(entry).unwrap();
        let h1 = writer.last_entry_hash().to_owned();
        assert_ne!(h0, h1);
    }

    #[test]
    fn reopen_recovers_chain() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");

        let mut writer = open_no_key(path.clone());
        let entry = make_entry();
        writer.write_entry(entry).unwrap();
        let hash_after_first = writer.last_entry_hash().to_owned();
        drop(writer);

        let writer2 = open_no_key(path);
        assert_eq!(writer2.last_entry_hash(), hash_after_first);
    }

    /// Re-opening a non-empty audit log and then writing a further entry must
    /// succeed cleanly.
    ///
    /// `AuditWriter::open` exercises the partial-rotation last-entry scan and
    /// the chain-recovery read only when the file already has entries. The
    /// exclusive writer lock lives on the `.lock` sidecar rather than on the
    /// data file, so opening and appending to the non-empty log file works on
    /// every platform.
    #[test]
    fn reopen_nonempty_log_then_write_succeeds() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        {
            let mut writer = open_no_key(path.clone());
            writer.write_entry(make_entry()).unwrap();
        } // Lock released, handle closed.

        // Re-open against the now non-empty file: exercises the
        // partial-rotation last-entry scan and the chain-recovery read.
        let mut writer = open_no_key(path.clone());
        writer.write_entry(make_entry()).unwrap();
        drop(writer);

        let contents = fs::read_to_string(&path).unwrap();
        assert_eq!(
            contents.lines().filter(|l| !l.trim().is_empty()).count(),
            2,
            "both entries (pre- and post-reopen) must be present"
        );
    }

    #[test]
    fn open_rejects_broken_in_file_chain() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");

        let mut writer = open_no_key(path.clone());
        for _ in 0..3 {
            let entry = make_entry();
            writer.write_entry(entry).unwrap();
        }
        drop(writer);

        let contents = fs::read_to_string(&path).unwrap();
        let mut entries: Vec<serde_json::Value> = contents
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let original_previous = entries[1]["previous_entry_hash"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut tampered_previous = original_previous.clone().into_bytes();
        tampered_previous[0] = if tampered_previous[0] == b'0' {
            b'1'
        } else {
            b'0'
        };
        entries[1]["previous_entry_hash"] =
            serde_json::Value::String(String::from_utf8(tampered_previous).unwrap());

        let mut tampered_contents = entries
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .join("\n");
        tampered_contents.push('\n');
        fs::write(&path, tampered_contents).unwrap();

        let err = AuditWriter::open(path, None).expect_err("open must reject broken in-file chain");
        match err {
            WriterError::ChainBrokenAtOpen { entry_idx } => assert_eq!(entry_idx, 2),
            other => assert!(
                matches!(other, WriterError::ChainBrokenAtOpen { .. }),
                "expected ChainBrokenAtOpen"
            ),
        }
    }

    #[test]
    fn hmac_root_sidecar_created() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let key = Zeroizing::new([0x42u8; 32]);
        let mut writer = AuditWriter::open_keyed_unanchored_for_test(path.clone(), key).unwrap();
        let entry = make_entry();
        writer.write_entry(entry).unwrap();
        drop(writer);

        let sidecar = hmac_sidecar_path(&path);
        assert!(sidecar.exists(), "root_hmac sidecar must exist");
        let contents = fs::read_to_string(&sidecar).unwrap();
        assert!(
            contents.trim().starts_with("sha256:"),
            "sidecar must contain sha256 tag: {contents}"
        );
    }

    #[test]
    fn crash_after_entry_fsync_before_sidecar_leaves_no_ahead_root() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let key = [0x42u8; 32];
        let mut writer =
            AuditWriter::open_keyed_unanchored_for_test(path.clone(), Zeroizing::new(key)).unwrap();
        writer.set_fail_after_entry_before_sidecar(true);
        let entry = make_entry();

        let error = writer
            .write_entry(entry)
            .expect_err("fault injection must fail");
        assert!(
            matches!(error, WriterError::Io(ref io_error) if io_error.kind() == io::ErrorKind::Other),
            "fault injection must return an I/O error after entry fsync"
        );
        drop(writer);

        let contents = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = contents
            .lines()
            .filter(|line| !line.trim().is_empty())
            .collect();
        assert_eq!(
            lines.len(),
            1,
            "entry must be fsynced before the crash seam"
        );

        let sidecar = hmac_sidecar_path(&path);
        assert!(
            !sidecar.exists(),
            "sidecar must be absent at the after-entry-before-sidecar crash seam"
        );

        let reopened =
            AuditWriter::open_keyed_unanchored_for_test(path, Zeroizing::new(key)).unwrap();
        assert!(
            !reopened.is_new_file,
            "reopen must recover the fsynced entry rather than starting a new file"
        );
        assert_ne!(reopened.last_entry_hash(), ZERO_BLOCK_HASH);
    }

    // ── sidecar lock: mechanism + cross-process exclusion ────────────────────

    /// The sidecar lock file exists at `<path>.lock` (never at `path` itself)
    /// once a writer is open, and a raw second acquire against that exact
    /// sidecar path (bypassing `AuditWriter` entirely) is excluded while the
    /// writer is alive and succeeds once it drops. This exercises the
    /// exclusion mechanism directly rather than only through `AuditWriter`,
    /// simulating two independent processes racing for the same sidecar file.
    #[test]
    fn sidecar_lock_file_excludes_second_raw_acquire_and_releases_on_drop() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");

        let writer = open_no_key(path.clone());

        let lock_path = lock_sidecar_path(&path);
        assert!(
            lock_path.exists(),
            "sidecar lock file must exist: {lock_path:?}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&lock_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(crate::file_lock::OWNER_READ_WRITE_MODE, 0o600);
        assert_ne!(
            lock_path, path,
            "the log file itself must never be the lock path"
        );

        let second = crate::audit_log::lock::AuditWriterLock::acquire(&lock_path);
        assert!(
            matches!(second, Err(WriterError::FileLocked)),
            "a second raw acquire of the same sidecar path must be excluded, got: {second:?}"
        );

        drop(writer);

        let third = crate::audit_log::lock::AuditWriterLock::acquire(&lock_path);
        let third = third.expect("acquire after the writer drops must succeed");
        assert!(!format!("{third:?}").contains("audit.jsonl.lock"));
    }

    // ── wait_out_transient_rotation_window: closure semantics ─────────────────

    /// A present file (`is_still_absent` reports false on the first check)
    /// returns immediately without probing the lock or rescanning.
    #[test]
    fn wait_out_rotation_window_returns_immediately_when_not_absent() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");

        let mut rescan_calls = 0u32;
        let out: Result<u32, std::convert::Infallible> = wait_out_transient_rotation_window(
            &path,
            7u32,
            |_latest: &u32| Ok(false),
            || {
                rescan_calls += 1;
                Ok(7u32)
            },
        );

        assert_eq!(out.unwrap(), 7);
        assert_eq!(
            rescan_calls, 0,
            "a present file must not trigger any rescan"
        );
    }

    /// An unheld sidecar lock (no live writer) means the absence is not a live
    /// rotation, so the loop gives up on its first iteration: it returns the
    /// latest scan unchanged and never rescans. This is the give-up posture the
    /// `sidecar_lock_is_held` break enforces.
    #[test]
    fn wait_out_rotation_window_gives_up_immediately_when_lock_unheld() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");

        let mut rescan_calls = 0u32;
        let out: Result<u32, std::convert::Infallible> = wait_out_transient_rotation_window(
            &path,
            1u32,
            |_latest: &u32| Ok(true),
            || {
                rescan_calls += 1;
                Ok(2u32)
            },
        );

        assert!(!lock_sidecar_path(&path).exists());
        assert_eq!(out.unwrap(), 1, "the latest scan is returned unchanged");
        assert_eq!(
            rescan_calls, 0,
            "an unheld lock must not trigger any rescan"
        );
    }

    /// A rescan error propagates through the primitive's `?`. The sidecar lock
    /// is held so the loop reaches the rescan call rather than giving up first.
    #[test]
    fn wait_out_rotation_window_propagates_rescan_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");

        let _held =
            crate::audit_log::lock::AuditWriterLock::acquire(&lock_sidecar_path(&path)).unwrap();

        let out: Result<u32, &'static str> = wait_out_transient_rotation_window(
            &path,
            0u32,
            |_latest: &u32| Ok(true),
            || Err("rescan failed"),
        );

        assert_eq!(out, Err("rescan failed"));
    }

    /// When the file reappears before the retry bound is exhausted, the loop
    /// returns the reappeared scan at that iteration and does not run the full
    /// bound. The sidecar lock is held so each iteration proceeds to a rescan.
    #[test]
    fn wait_out_rotation_window_stops_when_scan_reappears_before_bound() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");

        let _held =
            crate::audit_log::lock::AuditWriterLock::acquire(&lock_sidecar_path(&path)).unwrap();

        let mut rescan_calls = 0u32;
        let out: Result<u32, std::convert::Infallible> = wait_out_transient_rotation_window(
            &path,
            0u32,
            |latest: &u32| Ok(*latest == 0),
            || {
                rescan_calls += 1;
                Ok(if rescan_calls >= 3 { 1u32 } else { 0u32 })
            },
        );

        assert_eq!(out.unwrap(), 1, "the reappeared scan result is returned");
        assert_eq!(
            rescan_calls, 3,
            "must stop at the reappearing rescan, not exhaust the bound"
        );
    }

    // ── hmac_sidecar_renamed_on_rotation ────────────────────────────────────

    #[test]
    fn hmac_sidecar_renamed_on_rotation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");

        let key = Zeroizing::new([0x11u8; 32]);
        let mut writer = AuditWriter::open_keyed_unanchored_for_test(path.clone(), key).unwrap();

        // Write the first entry, creating the root_hmac sidecar.
        let entry = make_entry();
        writer.write_entry(entry).unwrap();

        // Read the original sidecar tag before rotation.
        let active_sidecar = hmac_sidecar_path(&path);
        assert!(
            active_sidecar.exists(),
            "active sidecar must exist before rotation"
        );
        let original_tag = fs::read_to_string(&active_sidecar).unwrap();
        assert!(
            original_tag.trim().starts_with("sha256:"),
            "sidecar tag format: {original_tag}"
        );

        // Pad the active file to ROTATION_THRESHOLD_BYTES so the next write rotates.
        let large_content = vec![0u8; ROTATION_THRESHOLD_BYTES as usize];
        fs::write(&path, &large_content).unwrap();

        // Write one more entry to trigger rotation.
        let entry2 = make_entry();
        writer.write_entry(entry2).unwrap();

        // After rotation:
        // 1. A rotated file `audit.jsonl.<ts>` exists.
        // 2. Its sidecar `audit.jsonl.<ts>.root_hmac` exists with the original tag.
        let rotated_files = rotated_archives_newest_first(&path);
        assert_eq!(
            rotated_files.len(),
            1,
            "exactly one rotated file expected: {rotated_files:?}"
        );

        let rotated_path = &rotated_files[0];
        let rotated_sidecar = hmac_sidecar_path(rotated_path);
        assert!(
            rotated_sidecar.exists(),
            "rotated sidecar must exist at {rotated_sidecar:?}"
        );
        let rotated_tag = fs::read_to_string(&rotated_sidecar).unwrap();
        assert_eq!(
            original_tag.trim(),
            rotated_tag.trim(),
            "rotated sidecar must contain original chain-root tag"
        );
    }

    // ── is_rotated_sibling unit tests ────────────────────────────────────────

    /// `is_rotated_sibling` accepts second-precision, millisecond-precision, and
    /// numeric millisecond-collision archive names, and rejects sidecars,
    /// unrelated prefixes, and malformed timestamps.
    #[test]
    fn is_rotated_sibling_matches_expected_archive_names() {
        const CASES: &[(&str, &str, bool)] = &[
            ("second_precision", "audit.jsonl.20260428T123456", true),
            ("ms_precision", "audit.jsonl.20260428T123456789", true),
            (
                "ms_collision_suffix",
                "audit.jsonl.20260428T123456789-1",
                true,
            ),
            (
                "second_precision_collision_suffix",
                "audit.jsonl.20260428T123456-1",
                false,
            ),
            (
                "nonnumeric_collision_suffix",
                "audit.jsonl.20260428T123456789-a",
                false,
            ),
            ("too_few_suffix_digits", "audit.jsonl.20260428T1", false),
            (
                "too_many_suffix_digits",
                "audit.jsonl.20260428T12345678901234",
                false,
            ),
            ("root_hmac_sidecar", "audit.jsonl.root_hmac", false),
            ("unrelated_prefix", "other.jsonl.20260428T123456", false),
            ("active_file", "audit.jsonl", false),
            ("no_extension", "audit", false),
            ("short_suffix", "audit.jsonl.2026042", false),
            ("no_t_separator", "audit.jsonl.20260428", false),
            ("seven_digit_time", "audit.jsonl.20260428T1234567", false),
        ];

        for &(case, candidate, expected) in CASES {
            assert_eq!(
                is_rotated_sibling("audit.jsonl", candidate),
                expected,
                "case {case}: candidate {candidate:?}"
            );
        }
    }

    /// The next archive suffix sorts strictly after the newest archive's and
    /// is a rotated-sibling suffix, whether the clock moved past the newest
    /// archive, stood still, or was set back, and whatever counter the newest
    /// archive carries.
    #[test]
    fn the_next_archive_suffix_sorts_after_the_newest() {
        let now = "20260101T120000500";
        let cases = [
            (None, Some(now)),
            (Some("20260101T120000499"), Some(now)),
            (Some("20260101T115959"), Some(now)),
            (Some(now), Some("20260101T120000500-000001")),
            (
                Some("20260101T130000000"),
                Some("20260101T130000000-000001"),
            ),
            (
                Some("20260101T130000000-000009"),
                Some("20260101T130000000-000010"),
            ),
            (Some("20260101T130000"), Some("20260101T130000000")),
            (
                Some("20260101T130000000-9"),
                Some("20260101T130000000-900000"),
            ),
            (
                Some("20260101T130000000-10"),
                Some("20260101T130000000-100000"),
            ),
            (
                Some("20260101T130000000-1234567"),
                Some("20260101T130000000-123457"),
            ),
            (Some("20260101T130000000-999999"), None),
            (Some("20260101T130000000-99999993"), None),
        ];
        for (newest, expected) in cases {
            let next = next_archive_suffix(now, newest);
            assert_eq!(next.as_deref(), expected, "after {newest:?}");
            let Some(next) = next else { continue };
            if let Some(newest) = newest {
                assert!(next.as_str() > newest, "{next} sorts after {newest}");
            }
            assert!(is_rotated_sibling(
                "audit.jsonl",
                &format!("audit.jsonl.{next}")
            ));
        }
    }

    /// Successive suffixes inside one millisecond sort in the order they were
    /// taken, past the point where a counter gains a digit.
    #[test]
    fn same_millisecond_archive_suffixes_sort_in_creation_order() {
        let now = "20260101T120000500";
        let mut newest: Option<String> = None;
        let mut taken = Vec::new();
        for _ in 0..12 {
            let next = next_archive_suffix(now, newest.as_deref()).unwrap();
            taken.push(next.clone());
            newest = Some(next);
        }
        let mut sorted = taken.clone();
        sorted.sort();
        assert_eq!(sorted, taken);
        assert_eq!(taken[11], "20260101T120000500-000011");
    }

    #[test]
    fn is_rotated_sibling_rejects_lock_sidecar() {
        assert!(!is_rotated_sibling("audit.jsonl", "audit.jsonl.lock"));
    }

    /// A 15-byte and an 18-byte suffix whose byte 8 falls inside a two-byte
    /// character. Byte length passes the first check, so these names reach
    /// the digit and `T` tests.
    const MULTIBYTE_AT_BYTE_8_NAMES: [&str; 2] = [
        "audit.jsonl.1234567\u{e9}123456",
        "audit.jsonl.1234567\u{e9}123456789",
    ];

    #[test]
    fn is_rotated_sibling_rejects_a_multibyte_character_at_byte_8_without_panicking() {
        for name in MULTIBYTE_AT_BYTE_8_NAMES {
            let suffix = name.strip_prefix("audit.jsonl.").unwrap();
            assert!(matches!(suffix.len(), 15 | 18), "{name}");
            assert!(!suffix.is_char_boundary(8), "{name}");
            assert!(!is_rotated_sibling("audit.jsonl", name), "{name}");
        }
        assert!(!is_rotated_sibling(
            "audit.jsonl",
            "audit.jsonl.1234567\u{e9}123456789-1"
        ));
    }

    #[test]
    fn pruning_skips_a_multibyte_name_in_the_audit_directory() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let writer = open_no_key(path.clone());
        for name in MULTIBYTE_AT_BYTE_8_NAMES {
            fs::write(dir.path().join(name), b"not an archive\n").unwrap();
        }
        writer
            .prune_rotated_files(&RotatedArchive {
                path: &dir.path().join("audit.jsonl.20260101T000000000"),
                seed: ZERO_BLOCK_HASH.to_owned(),
                handoff: ZERO_BLOCK_HASH.to_owned(),
            })
            .unwrap();
        for name in MULTIBYTE_AT_BYTE_8_NAMES {
            assert!(dir.path().join(name).exists(), "{name} must be left alone");
        }
    }

    // ── post-rotation single-writer enforcement ───────────────────────────────

    /// After rotation completes, a second `AuditWriter::open` on the same
    /// active path must still return `FileLocked`.
    ///
    /// Validates that the writer keeps holding the `.lock` sidecar across
    /// rotation so only one writer can own the active path at any time.
    #[test]
    fn post_rotation_active_path_is_locked() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");

        // Open writer 1.
        let mut writer1 = open_no_key(path.clone());

        // Force rotation by padding the file size above the threshold.
        let large_content = vec![0u8; ROTATION_THRESHOLD_BYTES as usize];
        fs::write(&path, &large_content).unwrap();

        // Trigger rotation.
        let entry = make_entry();
        writer1.write_entry(entry).unwrap();

        // After rotation, writer1 still holds the sidecar lock for `path`,
        // so a second open attempt must return FileLocked.
        let result = AuditWriter::open(path.clone(), None);
        assert!(
            matches!(result, Err(WriterError::FileLocked)),
            "active path must remain locked after rotation; got: {result:?}"
        );

        // Writer1 is still functional; write one more entry.
        let entry2 = make_entry();
        writer1.write_entry(entry2).unwrap();
    }

    /// The sidecar lock is held from `open` through every write and a
    /// rotation until the writer drops; a second open refuses at each step
    /// and succeeds after the drop.
    #[test]
    fn the_writer_lock_spans_the_whole_writer_lifetime() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let second = || AuditWriter::open(path.clone(), None).map(drop);
        let mut writer = open_no_key(path.clone());
        assert!(
            matches!(second(), Err(WriterError::FileLocked)),
            "after open"
        );
        writer.write_entry(make_entry()).unwrap();
        assert!(
            matches!(second(), Err(WriterError::FileLocked)),
            "after a write"
        );
        let threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        writer.write_entry(make_entry()).unwrap();
        drop(threshold);
        assert!(
            !rotated_archives_newest_first(&path).is_empty(),
            "the write rotated the log"
        );
        assert!(
            matches!(second(), Err(WriterError::FileLocked)),
            "after rotation"
        );
        drop(writer);
        let reopened = second();
        assert!(reopened.is_ok(), "the drop releases the lock: {reopened:?}");
    }

    /// A second session that opens the log while a rotation has renamed the
    /// active file and not yet created the next one refuses `FileLocked`,
    /// and the rotating writer creates the next active file.
    #[test]
    fn a_second_session_inside_a_rotation_refuses() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = open_no_key(path.clone());
        let observed: Arc<Mutex<Option<(bool, bool)>>> = Arc::new(Mutex::new(None));
        let seen = observed.clone();
        let active = path.clone();
        writer.after_rotation_rename = Some(Box::new(move |_archive: &Path| {
            let absent = !active.exists();
            let refused = matches!(
                AuditWriter::open(active.clone(), None),
                Err(WriterError::FileLocked)
            );
            *seen.lock().unwrap() = Some((absent, refused));
        }));
        writer.write_entry(make_entry()).unwrap();
        let threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        writer.write_entry(make_entry()).unwrap();
        drop(threshold);
        assert_eq!(
            *observed.lock().unwrap(),
            Some((true, true)),
            "the second session ran between the rename and the new file and refused"
        );
        writer.write_entry(make_entry()).unwrap();
        drop(writer);
        assert!(
            verify_log(&path, None).is_ok(),
            "the rotated chain verifies"
        );
    }

    /// Readers take no writer lock: a verification reads the log while a
    /// writer holds the lock, and a writer opens after a verification.
    #[test]
    fn readers_take_no_writer_lock() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = open_no_key(path.clone());
        writer.write_entry(make_entry()).unwrap();
        let held = verify_log(&path, None);
        assert!(
            held.is_ok(),
            "a verification under a held writer lock: {held:?}"
        );
        drop(writer);
        verify_log(&path, None).unwrap();
        let _lock = super::super::lock::AuditWriterLock::acquire(&lock_sidecar_path(&path))
            .expect("a verification holds no lock after it returns");
    }

    /// A root path has no parent, so `AuditWriter::open` refuses it with
    /// `PathContract` before any I/O attempt.
    ///
    /// `PathBuf::from("/").parent()` returns `None` on POSIX and Windows.
    #[test]
    fn open_root_path_returns_path_contract() {
        let result = AuditWriter::open(PathBuf::from("/"), None);
        assert!(
            matches!(
                result,
                Err(WriterError::PathContract { ref detail })
                    if detail == "audit log path must not be a root or empty path"
            ),
            "root path must return PathContract with the root-path detail, got: {result:?}"
        );
    }

    /// `open_create_new_0600` fails with `AlreadyExists` when the target path
    /// already exists, backing rotation's refusal to overwrite a pre-existing
    /// active file.
    #[test]
    fn pre_created_active_path_fails_on_rotation() {
        let dir = TempDir::new().unwrap();
        // Create a pre-existing file to simulate the "stale active path" scenario.
        let stale = dir.path().join("stale.jsonl");
        fs::write(&stale, b"stale\n").unwrap();

        // open_create_new_0600 must return AlreadyExists, not silently succeed.
        let result = open_create_new_0600(&stale);
        assert!(
            result.is_err(),
            "open_create_new_0600 must fail when file already exists"
        );
        let err = result.unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::AlreadyExists,
            "expected AlreadyExists, got: {err:?}"
        );
    }

    #[test]
    fn rotation_create_failure_returns_partial_rotation_and_poisons_writer() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = open_no_key(path.clone());
        writer.write_entry(make_entry()).unwrap();

        // Force rotation by padding the file to exceed the threshold. The log
        // file carries no lock, so a plain second-handle write is fine on
        // every platform; the garbage content is archived away untouched by
        // the rotation this test triggers below.
        let large_content = vec![0u8; ROTATION_THRESHOLD_BYTES as usize];
        fs::write(&path, &large_content).unwrap();

        ROTATION_CREATE_FAILURE_PATHS
            .lock()
            .unwrap()
            .push(path.clone());
        let err = writer
            .write_entry(make_entry())
            .expect_err("forced post-rename create failure must be surfaced");
        assert_partial_rotation(&err, io::ErrorKind::Other);
        let detail = err.to_string();
        assert!(
            detail.ends_with("; end this process and start again"),
            "{detail}"
        );
        let WriterError::PartialRotation { archive_name, .. } = err else {
            panic!("expected PartialRotation");
        };

        let second_err = writer
            .write_entry(make_entry())
            .expect_err("poisoned writer must refuse future writes");
        assert_eq!(second_err.to_string(), detail, "the cause is kept");

        let archive_path = dir.path().join(&archive_name);
        let contents = fs::read_to_string(&archive_path).unwrap();
        let handoff_count = contents
            .lines()
            .filter(|line| line.contains(r#""kind":"audit_rotation_handoff""#))
            .count();
        assert_eq!(
            handoff_count, 1,
            "poisoned writer must not append a second handoff to {archive_path:?}"
        );
    }

    /// Asserts a failed creation of the new active file: its kind, and that the
    /// operator's detail is the whole message.
    fn assert_partial_rotation(err: &WriterError, kind: io::ErrorKind) {
        assert!(
            matches!(err, WriterError::PartialRotation { create_error, .. } if *create_error == kind),
            "expected PartialRotation with {kind:?}, got {err:?}"
        );
        let message = err.to_string();
        assert!(
            message.starts_with("audit.partial_rotation: ") && message.contains(&kind.to_string()),
            "{message}"
        );
        assert_eq!(audit_log_unusable_detail(err), Some(message));
    }

    /// A file that appears at the active path inside the rotation is not the
    /// writer's, so the refusal sends the operator to look at it first.
    #[test]
    fn a_file_at_the_active_path_after_a_rotation_is_named_for_inspection() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = open_no_key(path.clone());
        writer.write_entry(make_entry()).unwrap();
        let active = path.clone();
        writer.after_rotation_rename = Some(Box::new(move |_archive: &Path| {
            fs::write(active, b"foreign").unwrap();
        }));
        let err = writer.force_rotate_for_test().unwrap_err();
        assert_partial_rotation(&err, io::ErrorKind::AlreadyExists);
        assert!(
            err.to_string().ends_with(
                "; first inspect the file at the active path, then end this process and start \
                 again"
            ),
            "{err}"
        );
        assert_eq!(fs::read(&path).unwrap(), b"foreign");
    }

    // ── AuditWriterRegistry tests ─────────────────────────────────────────────
    //
    // The registry is backed by a process-global `OnceLock<Mutex<HashMap<…>>>`.
    // Each test uses a unique profile name (UUIDs) so distinct tests in the
    // same binary cannot interfere through the shared map.

    /// Same profile name returns the same `Arc` pointer (singleton invariant).
    #[test]
    fn registry_same_profile_returns_same_arc() {
        let dir = TempDir::new().unwrap();
        let profile = format!("reg-same-{}", uuid::Uuid::new_v4().simple());
        let log_path = dir.path().join(format!("{profile}.jsonl"));
        let a = AuditWriterRegistry::get_or_open_unkeyed(&profile, &log_path).unwrap();
        let b = AuditWriterRegistry::get_or_open_unkeyed(&profile, &log_path).unwrap();
        assert!(
            Arc::ptr_eq(&a, &b),
            "same profile must return the same Arc pointer"
        );
    }

    /// Different profile names return different `Arc` pointers.
    #[test]
    fn registry_different_profiles_return_different_arcs() {
        let dir = TempDir::new().unwrap();
        let p1 = format!("reg-diff-1-{}", uuid::Uuid::new_v4().simple());
        let p2 = format!("reg-diff-2-{}", uuid::Uuid::new_v4().simple());
        let path1 = dir.path().join(format!("{p1}.jsonl"));
        let path2 = dir.path().join(format!("{p2}.jsonl"));
        let a = AuditWriterRegistry::get_or_open_unkeyed(&p1, &path1).unwrap();
        let b = AuditWriterRegistry::get_or_open_unkeyed(&p2, &path2).unwrap();
        assert!(
            !Arc::ptr_eq(&a, &b),
            "different profiles must return different Arc pointers"
        );
    }

    /// Concurrent callers racing on a cold profile entry either receive
    /// `FileLocked` or the winner's `Arc`, and every successful caller
    /// receives the same `Arc` pointer.
    ///
    /// Eight threads race on an unopened profile name with no pre-race warmup
    /// so they exercise the cache-miss and double-checked insert path.
    #[test]
    fn registry_concurrent_cache_miss_race_all_return_same_arc() {
        use std::{sync::Barrier, thread};
        let dir = TempDir::new().unwrap();
        // Use a profile name not previously opened in this test binary.
        let profile = format!("reg-conc-miss-{}", uuid::Uuid::new_v4().simple());
        let log_path = dir.path().join(format!("{profile}.jsonl"));

        // No warmup: all threads race on a cold cache entry.
        // Because the sidecar file lock prevents two threads from
        // simultaneously holding the open writer, losing threads receive
        // FileLocked from AuditWriter::open, or receive the winner's Arc from
        // the double-checked insert. Any successful opener must return the
        // same Arc.
        const THREADS: usize = 8;
        let barrier = Arc::new(Barrier::new(THREADS));
        // Collect raw Arc pointers (usize) from successful openers to avoid a
        // clippy::type_complexity violation on the result accumulator type.
        let ptrs: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::with_capacity(THREADS)));

        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                let ptrs = Arc::clone(&ptrs);
                let profile = profile.clone();
                let log_path = log_path.clone();
                thread::spawn(move || {
                    barrier.wait();
                    if let Ok(arc) = AuditWriterRegistry::get_or_open_unkeyed(&profile, &log_path) {
                        // Safety: the pointer value is only compared, never dereferenced.
                        ptrs.lock().unwrap().push(Arc::as_ptr(&arc) as usize);
                    }
                    // FileLocked losers contribute nothing to `ptrs`.
                })
            })
            .collect();

        for h in handles {
            h.join().expect("thread must not panic");
        }

        let collected = ptrs.lock().unwrap().clone();
        assert!(
            !collected.is_empty(),
            "at least one thread must succeed in opening the registry entry"
        );
        // All successful callers must return the same Arc pointer.
        let first_ptr = collected[0];
        for ptr in &collected[1..] {
            assert_eq!(
                *ptr, first_ptr,
                "all successful concurrent openers must return the same Arc"
            );
        }
    }

    /// Concurrent callers for the same profile all receive the same `Arc`
    /// from the cache-hit path (warmup before the race).
    ///
    /// Eight threads simultaneously call `get_or_open` for a profile that was
    /// opened once before the barrier.  Every returned pointer must equal the
    /// pre-barrier handle pointer (cache-hit path only).
    #[test]
    fn registry_concurrent_cache_hit_all_return_same_arc() {
        use std::{sync::Barrier, thread};
        let dir = TempDir::new().unwrap();
        let profile = format!("reg-conc-hit-{}", uuid::Uuid::new_v4().simple());
        let log_path = dir.path().join(format!("{profile}.jsonl"));

        // Warm up: open once before the threads start so the cache is populated.
        let first = AuditWriterRegistry::get_or_open_unkeyed(&profile, &log_path).unwrap();
        let first_ptr = Arc::as_ptr(&first);

        const THREADS: usize = 8;
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                let profile = profile.clone();
                let log_path = log_path.clone();
                thread::spawn(move || {
                    barrier.wait();
                    AuditWriterRegistry::get_or_open_unkeyed(&profile, &log_path).unwrap()
                })
            })
            .collect();

        for handle in handles {
            let arc = handle.join().expect("thread must not panic");
            assert_eq!(
                Arc::as_ptr(&arc),
                first_ptr,
                "concurrent cache-hit call must return the same Arc as the initial open"
            );
        }
    }

    /// A second process attempting to open the same log file receives
    /// `FileLocked`.
    ///
    /// Simulated in-process by holding a raw `AuditWriter::open` handle on the
    /// log file path before calling `get_or_open` for the same profile (using a
    /// distinct profile name that is not yet in the registry cache, so the
    /// registry attempts `AuditWriter::open` and hits the advisory lock).
    #[test]
    fn registry_file_locked_by_external_process_returns_error() {
        let dir = TempDir::new().unwrap();
        let profile = format!("reg-lock-{}", uuid::Uuid::new_v4().simple());
        let log_path = dir.path().join(format!("{profile}.jsonl"));

        // Hold the lock via a direct AuditWriter::open (simulates another process).
        let _direct_writer = AuditWriter::open(log_path.clone(), None).unwrap();

        // The registry must surface FileLocked.
        let result = AuditWriterRegistry::get_or_open_unkeyed(&profile, &log_path);
        assert!(
            matches!(result, Err(WriterError::FileLocked)),
            "registry must propagate FileLocked when file is held by another opener, got: {result:?}"
        );
    }

    /// The chain scan reports the category and position of a stored line that
    /// fails its schema, and the opened writer's error keeps no parse source.
    #[test]
    fn unparsable_stored_line_reports_category_and_position_only() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        fs::write(
            &path,
            format!(
                "{}\n",
                crate::audit_log::test_helpers::line_refused_by_the_schema("credmarker7")
            ),
        )
        .unwrap();
        let file = File::open(&path).unwrap();
        let error = scan_entry_chain(&file, 0, ZERO_BLOCK_HASH, None, None)
            .err()
            .unwrap();
        assert!(matches!(error, WriterError::EntryParse { .. }), "{error:?}");
        stellar_agent_test_support::rejected_value::assert_no_marker(&error, "credmarker7");
        assert!(
            error.to_string().starts_with(
                "audit log parse error: the entry has a missing field or a field of the wrong \
                 type or value (line 1, column "
            ),
            "{error}"
        );
    }

    /// The path a second caller supplied is refused without being repeated.
    #[test]
    fn registry_path_mismatch_holds_only_the_cached_path() {
        let dir = TempDir::new().unwrap();
        let profile = format!("reg-pathmm-{}", uuid::Uuid::new_v4().simple());
        let path1 = dir.path().join(format!("{profile}.jsonl"));
        let refused = dir.path().join("credmarker7.jsonl");
        let _a = AuditWriterRegistry::get_or_open_unkeyed(&profile, &path1).unwrap();
        let error = AuditWriterRegistry::get_or_open_unkeyed(&profile, &refused)
            .err()
            .unwrap();
        assert!(
            matches!(error, WriterError::PathMismatch { .. }),
            "{error:?}"
        );
        stellar_agent_test_support::rejected_value::assert_no_marker(&error, "credmarker7");
    }

    /// A second `get_or_open` call for the same profile with a different HMAC
    /// key returns `WriterError::HmacKeyMismatch`.
    #[test]
    fn registry_hmac_key_mismatch_returns_error() {
        let dir = TempDir::new().unwrap();
        let profile = format!("reg-keymmatch-{}", uuid::Uuid::new_v4().simple());
        let log_path = dir.path().join(format!("{profile}.jsonl"));

        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];

        // First open with key_a.
        let _a = AuditWriterRegistry::get_or_open_keyed(
            &profile,
            &log_path,
            keyed_access(key_a, &Arc::new(InMemoryTipAnchorStore::new())),
        )
        .unwrap();

        // Second open with key_b must return HmacKeyMismatch.
        let result = AuditWriterRegistry::get_or_open_keyed(
            &profile,
            &log_path,
            keyed_access(key_b, &Arc::new(InMemoryTipAnchorStore::new())),
        );
        assert!(
            matches!(result, Err(WriterError::HmacKeyMismatch { .. })),
            "registry must return HmacKeyMismatch when a different HMAC key is supplied, got: {result:?}"
        );
    }

    /// A second `get_or_open` call for the same profile supplying `None` where
    /// the first open supplied `Some(key)` returns `HmacKeyMismatch`.
    #[test]
    fn registry_hmac_key_mismatch_some_vs_none_returns_error() {
        let dir = TempDir::new().unwrap();
        let profile = format!("reg-keymmatch2-{}", uuid::Uuid::new_v4().simple());
        let log_path = dir.path().join(format!("{profile}.jsonl"));

        let key = [0xAAu8; 32];

        // First open with a key.
        let _a = AuditWriterRegistry::get_or_open_keyed(
            &profile,
            &log_path,
            keyed_access(key, &Arc::new(InMemoryTipAnchorStore::new())),
        )
        .unwrap();

        // Second open with no key must return HmacKeyMismatch.
        let result = AuditWriterRegistry::get_or_open_unkeyed(&profile, &log_path);
        assert!(
            matches!(result, Err(WriterError::HmacKeyMismatch { .. })),
            "registry must return HmacKeyMismatch when None supplied after Some(key), got: {result:?}"
        );
    }

    // ── Partial-rotation detection tests ─────────────────────────────────────
    //
    // Each test simulates one specific intermediate-state on disk and asserts
    // that `AuditWriter::open` returns `WriterError::IntegrityViolation` wrapping
    // the correct `VerifyError::PartialRotation` variant.

    /// Orphan sidecar: a `.root_hmac` sidecar for a rotated archive exists but
    /// the corresponding rotated log file is absent.
    ///
    /// Simulates crash after step 2 (sidecar rename) but before step 3 (log
    /// rename) in `rotate()`.
    #[test]
    fn detect_partial_rotation_orphan_sidecar_detected() {
        use crate::audit_log::verify::{PartialRotationState, VerifyError};

        let dir = TempDir::new().unwrap();
        let stem = "audit.jsonl";
        let path = dir.path().join(stem);

        // Precreate an empty active log file so chain recovery has a clean file.
        fs::write(&path, b"").unwrap();

        // Plant an orphan sidecar: `audit.jsonl.20260101T000000000.root_hmac`
        // without the matching rotated log `audit.jsonl.20260101T000000000`.
        let ts = "20260101T000000000";
        let orphan_sidecar = dir.path().join(format!("{stem}.{ts}.root_hmac"));
        fs::write(&orphan_sidecar, b"hmac-tag\n").unwrap();

        // The corresponding log file is deliberately absent.
        let error = AuditWriter::open(path.clone(), None).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "audit log integrity violation: audit.partial_rotation: orphan sidecar: \
                 audit.jsonl.20260101T000000000.root_hmac exists without matching log file \
                 audit.jsonl.20260101T000000000; if the log file was not moved elsewhere, move the \
                 sidecar out of the audit folder; see {AUDIT_RECOVERY_GUIDE}"
            )
        );
        match error {
            WriterError::IntegrityViolation(VerifyError::PartialRotation {
                state:
                    PartialRotationState::OrphanSidecar {
                        sidecar_path,
                        expected_log_path,
                    },
                ..
            }) => {
                assert_eq!(
                    sidecar_path, orphan_sidecar,
                    "sidecar_path must be the planted orphan sidecar"
                );
                assert_eq!(
                    expected_log_path,
                    dir.path().join(format!("{stem}.{ts}")),
                    "expected_log_path must be the missing rotated log"
                );
            }
            other => panic!(
                "expected WriterError::IntegrityViolation(VerifyError::PartialRotation \
                 {{ OrphanSidecar }}) but got: {other:?}"
            ),
        }
    }

    fn assert_lineage_tmp_refused(stem: &str, tmp_name: &str) {
        assert_lineage_tmp_refused_with_active(stem, tmp_name, false);
    }

    /// Returns the message of the refusal.
    fn assert_lineage_tmp_refused_with_active(
        stem: &str,
        tmp_name: &str,
        create_active: bool,
    ) -> String {
        use crate::audit_log::verify::{PartialRotationState, VerifyError};

        let dir = TempDir::new().unwrap();
        let path = dir.path().join(stem);
        if create_active {
            fs::write(&path, b"").unwrap();
        }
        let tmp_path = dir.path().join(tmp_name);
        fs::write(&tmp_path, b"partial data").unwrap();
        let error = AuditWriter::open(path, None).unwrap_err();
        let message = error.to_string();
        match error {
            WriterError::IntegrityViolation(VerifyError::PartialRotation {
                state:
                    PartialRotationState::MidRename {
                        tmp_path: found,
                        size_bytes,
                    },
                recovery_hint,
            }) => {
                assert_eq!(found, tmp_path);
                assert_eq!(size_bytes, 12);
                assert_eq!(recovery_hint, "move the tmp file out of the audit folder");
            }
            other => panic!("{tmp_name} must refuse {stem} with MidRename, got {other:?}"),
        }
        message
    }

    fn assert_unrelated_tmp_allows_append(stem: &str, tmp_name: &str) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(stem);
        let tmp_path = dir.path().join(tmp_name);
        fs::write(&tmp_path, b"other writer's temporary bytes").unwrap();
        {
            let opened = AuditWriter::open(path.clone(), None);
            assert!(opened.is_ok(), "{tmp_name} must allow {stem}: {opened:?}");
            let mut writer = opened.unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        assert_eq!(
            super::super::verify::verify_log(&path, None)
                .unwrap()
                .entries_verified,
            1
        );
        assert_eq!(
            fs::read(tmp_path).unwrap(),
            b"other writer's temporary bytes"
        );
    }

    #[test]
    fn lineage_tmp_other_log_sidecar_allows_append() {
        assert_unrelated_tmp_allows_append("audit.jsonl", "other.jsonl.root_hmac.tmp");
    }

    #[test]
    fn lineage_tmp_own_sidecar_refused() {
        assert_lineage_tmp_refused("audit.jsonl", "audit.jsonl.root_hmac.tmp");
    }

    #[test]
    fn lineage_tmp_pruning_marker_refused() {
        assert_lineage_tmp_refused("audit.jsonl", "audit.jsonl.pruned.tmp");
    }

    #[test]
    fn lineage_tmp_archives_refused() {
        for suffix in [
            "20260101T000000",
            "20260101T000000123",
            "20260101T000000123-000001",
        ] {
            assert_lineage_tmp_refused("audit.jsonl", &format!("audit.jsonl.{suffix}.tmp"));
        }
    }

    #[test]
    fn lineage_tmp_archive_sidecars_refused() {
        for suffix in [
            "20260101T000000",
            "20260101T000000123",
            "20260101T000000123-000001",
        ] {
            assert_lineage_tmp_refused(
                "audit.jsonl",
                &format!("audit.jsonl.{suffix}.root_hmac.tmp"),
            );
        }
    }

    #[test]
    fn lineage_tmp_extended_profile_names_are_independent() {
        // Letters, digits, hyphens, and underscores survive profile filename normalization.
        for extended in [
            "audit-extra.jsonl",
            "audit_extra.jsonl",
            "audit2.jsonl",
            "audit.jsonl-extra",
            "audit.jsonl2",
        ] {
            let tmp_name = format!("{extended}.root_hmac.tmp");
            assert_unrelated_tmp_allows_append("audit.jsonl", &tmp_name);
            assert_lineage_tmp_refused(extended, &tmp_name);
            assert_unrelated_tmp_allows_append(extended, "audit.jsonl.root_hmac.tmp");
        }
    }

    #[test]
    fn lineage_tmp_unrecognized_names_allow_append() {
        for name in [
            "unrelated.tmp",
            "other.jsonl.tmp",
            "other.jsonl.pruned.tmp",
            "other.jsonl.20260101T000000123.tmp",
            "other.jsonl.20260101T000000123.root_hmac.tmp",
            "audit.jsonl.extra.tmp",
            "audit.jsonl.lock.tmp",
            "audit.jsonl.pruned.extra.tmp",
            "audit.jsonl.pruned.root_hmac.tmp",
            "audit.jsonl.root_hmac.root_hmac.tmp",
            "audit.jsonl.root_hmac.tmp.tmp",
            "audit.jsonl.20260101T0000001234.tmp",
            "audit.jsonl.20260101T000000123-.root_hmac.tmp",
            "audit.jsonl.20260101T000000123-abc.tmp",
            "audit.jsonl.20260101T000000123.pruned.tmp",
        ] {
            assert_unrelated_tmp_allows_append("audit.jsonl", name);
        }
    }

    /// Mid-rename: the active log's own `.tmp` file is detected when a clean
    /// active log file already exists.
    ///
    /// Simulates a write-to-tmp pattern that was interrupted before the final
    /// rename.
    #[test]
    fn detect_partial_rotation_mid_rename_tmp_file_detected() {
        assert_eq!(
            assert_lineage_tmp_refused_with_active("audit.jsonl", "audit.jsonl.tmp", true),
            format!(
                "audit log integrity violation: audit.partial_rotation: mid-rename tmp file: \
                 audit.jsonl.tmp (size 12 bytes); move the tmp file out of the audit folder; see \
                 {AUDIT_RECOVERY_GUIDE}"
            )
        );
    }

    /// Partial handoff write: the active log file has a truncated (non-JSON)
    /// last line.
    ///
    /// Simulates a write that was interrupted after writing a partial JSON byte
    /// sequence (e.g. the process was killed mid-`write_all`).
    #[test]
    fn detect_partial_rotation_partial_handoff_write_detected() {
        use crate::audit_log::verify::{PartialRotationState, VerifyError};

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");

        // A complete JSON line, then an incomplete one. Fixed bytes keep the size and the
        // offset in the message fixed, and the check reads the last line only.
        fs::write(&path, b"{}\n{\"truncated_entry\":true, incomplete...").unwrap();

        let error = AuditWriter::open(path.clone(), None).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "audit log integrity violation: audit.partial_rotation: partial handoff write: last \
                 entry in audit.jsonl is unparseable (file size 41 bytes, partial entry starts at \
                 byte 3); check your payments and copy the audit folder before you cut off the \
                 incomplete entry; see {AUDIT_RECOVERY_GUIDE}"
            )
        );
        match error {
            WriterError::IntegrityViolation(VerifyError::PartialRotation {
                state:
                    PartialRotationState::PartialHandoffWrite {
                        log_path: detected_path,
                        ..
                    },
                ..
            }) => {
                assert_eq!(
                    detected_path, path,
                    "detected log_path must match the opened path"
                );
            }
            other => panic!(
                "expected WriterError::IntegrityViolation(VerifyError::PartialRotation \
                 {{ PartialHandoffWrite }}) but got: {other:?}"
            ),
        }
    }

    /// Large-entry happy path: a log whose last complete entry serialises to more
    /// than 4096 bytes must open without error (no false-positive
    /// `PartialHandoffWrite`).
    ///
    /// Validates the backward-scan-by-chunks algorithm in
    /// `detect_partial_last_entry`: a fixed 4 KiB tail window would fail to
    /// locate a preceding newline when the final complete entry spans the window
    /// boundary, misclassifying the entry's front-partial as a truncated last
    /// line.
    #[test]
    fn detect_partial_rotation_large_entry_no_false_positive() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");

        // Write a valid complete entry, then append a second entry whose JSON
        // is larger than 4096 bytes.  We bypass `write_entry`'s arg_keys
        // truncation by directly constructing and serialising the oversized
        // line, mimicking a log with different limits or a very long `tool_name` / `network_id`.
        {
            let mut writer = AuditWriter::open(path.clone(), None).unwrap();
            writer.write_entry(make_entry()).unwrap();
            drop(writer);
        }

        // Build a valid-JSON line > 6000 bytes so it definitely crosses the
        // 4096-byte scan chunk boundary.
        {
            use crate::audit_log::{entry::NewToolInvocation, schema::PolicyDecision};

            // 64 arg_keys each ~100 bytes long produces a line >> 4 KiB.
            let large_arg_keys: Vec<String> = (0..64)
                .map(|i| format!("arg_key_{i:02}_{}", "x".repeat(90)))
                .collect();

            let invocation = NewToolInvocation::new(
                "stellar_pay_commit",
                "stellar:testnet",
                large_arg_keys,
                PolicyDecision::Allow,
                uuid::Uuid::new_v4().to_string(),
            );
            let mut entry = AuditEntry::new_tool_invocation(invocation);
            entry.previous_entry_hash = ZERO_BLOCK_HASH.to_owned();

            let mut json = serde_json::to_vec(&entry).unwrap();
            json.push(b'\n');
            assert!(
                json.len() > 4096,
                "test requires serialised entry > 4096 bytes, got {} bytes",
                json.len()
            );

            let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(&json).unwrap();
            f.sync_data().unwrap();
        }

        // A complete JSON line spanning > 4 KiB is not a partial write, so the
        // backward chunk scan must identify it as parseable. Chain verification
        // at open would fail because the synthetic entry's `previous_entry_hash`
        // does not match the preceding entry's hash, so call
        // `detect_partial_last_entry` directly to isolate the scan logic.
        let scan_file = fs::File::open(&path).unwrap();
        let result = detect_partial_last_entry(&scan_file, &path);
        assert!(
            matches!(result, Ok(None)),
            "large complete JSON entry must not trigger PartialHandoffWrite; got: {result:?}"
        );
    }

    /// Debug output truncated hash must match `sha256:XXXXXXXX...XXXXXXXX`
    #[test]
    fn debug_output_truncates_last_hash() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let mut writer = open_no_key(path);
        let entry = make_entry();
        writer.write_entry(entry).unwrap();

        let debug_str = format!("{writer:?}");
        // Verify the truncated form: `sha256:XXXXXXXX...XXXXXXXX` where
        // - prefix is exactly `sha256:` followed by 8 hex chars
        // - then `...`
        // - then 8 hex chars at the tail
        let truncated_pattern_present = {
            // Find `sha256:` inside last_hash field.
            if let Some(hash_start) = debug_str.find("sha256:") {
                let rest = &debug_str[hash_start..];
                // Must have sha256: + 8 hex + ... + 8 hex
                if rest.len() >= 7 + 8 + 3 + 8 {
                    let hex_head = &rest[7..15]; // 8 chars after "sha256:"
                    let ellipsis = &rest[15..18]; // "..."
                    let hex_tail = &rest[18..26]; // 8 chars after "..."
                    hex_head.bytes().all(|b| b.is_ascii_hexdigit())
                        && ellipsis == "..."
                        && hex_tail.bytes().all(|b| b.is_ascii_hexdigit())
                } else {
                    false
                }
            } else {
                false
            }
        };
        assert!(
            truncated_pattern_present,
            "debug output must contain `sha256:XXXXXXXX...XXXXXXXX` pattern: {debug_str}"
        );
    }

    // ── Tip anchor ───────────────────────────────────────────────────────────

    use crate::audit_log::tip_anchor::InMemoryTipAnchorStore;

    /// Opens an anchored writer over a shared in-memory store.
    fn open_anchored(
        path: &Path,
        store: &Arc<InMemoryTipAnchorStore>,
    ) -> Result<AuditWriter, WriterError> {
        crate::audit_log::test_helpers::enroll_carriers(path, store.as_ref()).unwrap();
        AuditWriter::open_with_tip_anchor(
            path.to_path_buf(),
            None,
            Arc::clone(store) as Arc<dyn TipAnchorStore>,
            crate::audit_log::BindingHistory::NotRecorded,
        )
    }

    /// Reads back the anchor as the string the keyring would hold, so the
    /// assertions pin the stored VALUE rather than an in-memory struct the
    /// writer could have left stale.
    fn stored_value(store: &Arc<InMemoryTipAnchorStore>) -> String {
        store
            .peek()
            .expect("an anchor must be stored")
            .to_keyring_value()
    }

    /// The anchor that describes `path` exactly as it stands on disk.
    ///
    /// Computed independently of the writer's own replay (it counts lines and
    /// hashes the last one) so it is an oracle rather than a restatement of
    /// the code under test, and it holds for a rotation-created file whose
    /// chain seeds from the handoff hash rather than the zero block.
    fn tip_of(path: &Path) -> TipAnchor {
        let content = fs::read(path).unwrap();
        let mut entry_count = 0u64;
        let mut end_offset = 0u64;
        let mut last_line: Option<Vec<u8>> = None;
        let mut consumed = 0u64;
        for raw in content.split_inclusive(|&b| b == b'\n') {
            consumed += raw.len() as u64;
            if raw.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            entry_count += 1;
            end_offset = consumed;
            last_line = Some(raw.to_vec());
        }
        match last_line {
            None => panic!("tip_of called on a file with no entries"),
            Some(line) => {
                let entry: AuditEntry = serde_json::from_slice(&line).unwrap();
                let hash = compute_entry_hash_streamed(&entry, &entry.previous_entry_hash).unwrap();
                TipAnchor::new(entry_count, hash, end_offset)
            }
        }
    }

    /// Counts `audit_tip_anchored` rows carrying `reason` in the log at `path`.
    fn count_tip_anchored_rows(path: &Path, reason: &str) -> usize {
        let content = fs::read_to_string(path).unwrap();
        content
            .lines()
            .filter(|line| !line.trim().is_empty())
            .filter(|line| {
                let value: serde_json::Value = serde_json::from_str(line).unwrap();
                value["kind"] == "audit_tip_anchored" && value["reason"] == reason
            })
            .count()
    }

    #[test]
    fn append_advances_the_anchor_to_the_new_tip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let mut writer = open_anchored(&path, &store).unwrap();
        assert!(
            store.peek().is_none(),
            "an empty log is left unanchored: there is no entry to name"
        );

        for expected_count in 1..=3u64 {
            writer.write_entry(make_entry()).unwrap();
            let anchor = store.peek().unwrap();
            assert_eq!(
                anchor.entry_count, expected_count,
                "the anchor must count every appended entry"
            );
            assert_eq!(
                stored_value(&store),
                tip_of(&path).to_keyring_value(),
                "the stored anchor value must name the file's current tip"
            );
        }
        drop(writer);

        assert_eq!(
            stored_value(&store),
            tip_of(&path).to_keyring_value(),
            "the anchor survives the writer"
        );
    }

    #[test]
    fn reopen_absorbs_appends_made_without_the_anchor() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        let anchored_after_first = store.peek().unwrap();

        // An unanchored writer appends two entries; the anchor does not move.
        {
            let mut writer = open_no_key(path.clone());
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        assert_eq!(
            store.peek().unwrap(),
            anchored_after_first,
            "an unanchored writer must not move the anchor"
        );

        // The next anchored open absorbs them and re-anchors on the new tip.
        let writer = open_anchored(&path, &store).unwrap();
        drop(writer);
        assert_eq!(
            stored_value(&store),
            tip_of(&path).to_keyring_value(),
            "reopening must re-anchor on the tip the unkeyed appends left"
        );
        assert_eq!(store.peek().unwrap().entry_count, 3);
        assert_eq!(
            count_tip_anchored_rows(&path, "adopted"),
            0,
            "absorbing appends ahead of the anchor is not an adoption"
        );
    }

    #[test]
    fn crash_between_entry_fsync_and_anchor_write_self_heals_on_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let anchor_before = {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            let anchor_before = store.peek().unwrap();

            // The crash window: the entry is appended and fsynced, the anchor
            // write never happens.
            writer.set_skip_tip_anchor_write(true);
            writer.write_entry(make_entry()).unwrap();
            anchor_before
        };
        assert_eq!(
            store.peek().unwrap(),
            anchor_before,
            "the failpoint must leave the anchor one entry behind the file"
        );
        assert_eq!(tip_of(&path).entry_count, 2, "the entry is on disk");

        let writer = open_anchored(&path, &store).unwrap();
        drop(writer);
        assert_eq!(
            stored_value(&store),
            tip_of(&path).to_keyring_value(),
            "reopening must advance the anchor onto the fsynced entry"
        );
    }

    #[test]
    fn truncating_one_entry_refuses_with_a_tip_anchor_mismatch() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let truncate_to = {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
            let after_two = store.peek().unwrap();
            writer.write_entry(make_entry()).unwrap();
            after_two.end_offset
        };
        let anchored = store.peek().unwrap();
        assert_eq!(anchored.entry_count, 3);

        // Drop the last entry, leaving a log whose chain and root signature are
        // both still intact: exactly what the anchor exists to catch.
        let content = fs::read(&path).unwrap();
        fs::write(&path, &content[..truncate_to as usize]).unwrap();
        assert!(
            verify_log_is_clean(&path),
            "the truncated log must still pass the chain walk"
        );

        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::TipAnchorMismatch {
                    expected_count: 3,
                    actual_len,
                    ..
                } if actual_len == truncate_to
            ),
            "expected a tip-anchor mismatch naming the anchored count, got {err:?}"
        );
        assert_eq!(
            store.peek().unwrap(),
            anchored,
            "a refusal must not move the anchor"
        );
    }

    #[test]
    fn restoring_an_older_copy_refuses() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let older_copy = {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
            let snapshot = fs::read(&path).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
            snapshot
        };

        fs::write(&path, &older_copy).unwrap();
        assert!(
            verify_log_is_clean(&path),
            "the restored copy must still pass the chain walk"
        );

        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::TipAnchorMismatch {
                    expected_count: 4,
                    ..
                }
            ),
            "expected a tip-anchor mismatch against the four-entry anchor, got {err:?}"
        );
    }

    #[test]
    fn rotation_anchors_the_new_file_then_its_first_entry() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.force_rotate_for_test().unwrap();

        let archive_handoff = tip_of(&rotated_archives_newest_first(&path).remove(0));
        assert_eq!(
            store.peek().unwrap(),
            archive_handoff,
            "rotation leaves the anchor on the outgoing file's handoff, never on \
             an empty-file value that would classify every file as ahead"
        );

        writer.write_entry(make_entry()).unwrap();
        let anchor = store.peek().unwrap();
        assert_eq!(
            anchor.entry_count, 1,
            "the anchor names the NEW file's first entry, not the archive's tip"
        );
        assert_eq!(stored_value(&store), tip_of(&path).to_keyring_value());
        drop(writer);

        // Reopening the rotation-created active file must not read as a
        // rollback: its chain seed is the handoff hash, not the zero block.
        let writer = open_anchored(&path, &store).unwrap();
        drop(writer);
        assert_eq!(stored_value(&store), tip_of(&path).to_keyring_value());
    }

    #[test]
    fn reopening_an_empty_rotation_created_file_is_not_a_rollback() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.force_rotate_for_test().unwrap();
        }
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);

        let mut writer =
            open_anchored(&path, &store).expect("an empty post-rotation file must open cleanly");
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(store.peek().unwrap().entry_count, 1);
    }

    #[test]
    fn a_log_with_no_anchor_is_adopted_and_records_the_adoption() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");

        // A log written with no anchor at all: the unanchored starting state.
        {
            let mut writer = open_no_key(path.clone());
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        let tip_before_adoption = tip_of(&path);

        let store = Arc::new(InMemoryTipAnchorStore::new());
        let writer = open_anchored(&path, &store).expect("adoption needs no operator action");
        drop(writer);

        assert_eq!(
            count_tip_anchored_rows(&path, "adopted"),
            1,
            "adoption must leave exactly one adopted row in the log"
        );
        let anchor = store.peek().unwrap();
        assert_eq!(
            anchor.entry_count,
            tip_before_adoption.entry_count + 1,
            "the adoption row itself advances the anchor"
        );
        assert_eq!(stored_value(&store), tip_of(&path).to_keyring_value());
    }

    /// The adoption is in force in the keyring once reconciliation returns,
    /// and the next open finds the anchor current. An open whose drain then
    /// refuses still appends the adoption row, exactly once.
    #[test]
    fn an_open_whose_drain_refuses_still_records_the_adoption() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        {
            let mut writer = open_no_key(path.clone());
            writer.write_entry(make_entry()).unwrap();
        }
        let outbox = super::super::outbox::outbox_path(&path);
        fs::write(&outbox, b"not an audit entry\n").unwrap();

        let store = Arc::new(InMemoryTipAnchorStore::new());
        let err = open_anchored(&path, &store).unwrap_err();
        // An uncommitted line refuses the drain.
        assert!(
            matches!(
                err,
                WriterError::OutboxRowsMissing {
                    recorded: 0,
                    found: 1
                }
            ),
            "{err:?}"
        );
        assert_eq!(
            count_tip_anchored_rows(&path, "adopted"),
            1,
            "the refused drain leaves the adoption row"
        );
        assert_eq!(
            stored_value(&store),
            tip_of(&path).to_keyring_value(),
            "the adoption row advanced the anchor"
        );

        fs::remove_file(&outbox).unwrap();
        drop(open_anchored(&path, &store).expect("the outbox was moved aside"));
        assert_eq!(
            count_tip_anchored_rows(&path, "adopted"),
            1,
            "the adoption is recorded once"
        );
    }

    #[test]
    fn an_open_whose_root_repair_fails_still_records_the_adoption() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        {
            let mut writer = open_no_key(path.clone());
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        let store = Arc::new(InMemoryTipAnchorStore::new());
        ROOT_SIDECAR_FAULT_AT_OPEN
            .lock()
            .unwrap()
            .push(path.clone());
        let error = AuditWriter::open(path.clone(), Some(keyed_access(PRUNE_TEST_KEY, &store)))
            .unwrap_err();
        assert!(matches!(&error, WriterError::Io(error)
            if error.to_string() == "test fault: chain-root sidecar repair failed"));
        assert!(!hmac_sidecar_path(&path).exists());
        assert_eq!(count_tip_anchored_rows(&path, "adopted"), 1);
        assert_eq!(store.peek().unwrap().entry_count, 3);
        assert_eq!(stored_value(&store), tip_of(&path).to_keyring_value());

        drop(open_keyed_anchored(&path, &store));
        assert!(hmac_sidecar_path(&path).exists());
        assert_eq!(count_tip_anchored_rows(&path, "adopted"), 1);
        super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
    }

    /// The cache-hit twin: while a keyed writer is cached, the anchor and the
    /// chain-root sidecar both disappear, and the opener records no binding.
    /// The keyed writer's rows carry entry tags, which show the log was
    /// anchored, so the next acquisition refuses rather than adopting it, and
    /// writes nothing.
    #[test]
    fn a_cache_hit_whose_anchor_vanished_refuses_a_tagged_log() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let key = Zeroizing::new([0x5a_u8; 32]);
        let access =
            || KeyedAuditAccess::new(key.clone(), Arc::clone(&store) as Arc<dyn TipAnchorStore>);
        let profile = "cache-hit-anchor-vanished-tagged-log";

        let handle = AuditWriterRegistry::get_or_open_keyed(profile, &path, access()).unwrap();
        handle.lock().unwrap().write_entry(make_entry()).unwrap();
        store.set(None);
        fs::remove_file(hmac_sidecar_path(&path)).unwrap();
        let before = fs::read(&path).unwrap();

        let err = AuditWriterRegistry::get_or_open_keyed(profile, &path, access()).unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::TipAnchorMissing {
                    evidence: PriorAnchoring::AnchoringRow,
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(fs::read(&path).unwrap(), before, "nothing is appended");
        assert_eq!(count_tip_anchored_rows(&path, "adopted"), 0);
        assert!(store.peek().is_none(), "nothing is adopted");
    }

    #[test]
    fn an_anchored_open_refuses_a_broken_chain_instead_of_adopting_it() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");

        {
            let mut writer = open_no_key(path.clone());
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        // Break the second entry's link to the first.
        let content = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
        lines[1] = lines[1].replace(
            "\"previous_entry_hash\":\"sha256:",
            "\"previous_entry_hash\":\"sha256:0",
        );
        let corrupted = format!("{}\n", lines.join("\n"));
        fs::write(&path, corrupted).unwrap();

        let store = Arc::new(InMemoryTipAnchorStore::new());
        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(err, WriterError::ChainBrokenAtOpen { .. }),
            "a broken chain must be refused, not adopted: {err:?}"
        );
        assert!(
            store.peek().is_none(),
            "a refused adoption must not write an anchor"
        );
    }

    #[test]
    fn a_replaced_file_is_refused_on_the_next_acquisition_of_a_live_writer() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let snapshot = fs::read(&path).unwrap();
        writer.write_entry(make_entry()).unwrap();

        writer
            .verify_tip_anchor()
            .expect("an untouched file passes the per-acquisition check");

        // Replace the file underneath the live writer with an older copy.
        fs::write(&path, &snapshot).unwrap();

        let err = writer.verify_tip_anchor().unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::TipAnchorMismatch {
                    expected_count: 3,
                    ..
                }
            ),
            "the per-acquisition check must catch a file replaced underneath a \
             live writer: {err:?}"
        );
    }

    #[test]
    fn reanchor_recovers_a_refused_log_and_records_the_repair() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let snapshot = {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
            let snapshot = fs::read(&path).unwrap();
            writer.write_entry(make_entry()).unwrap();
            snapshot
        };
        let superseded = store.peek().unwrap();
        fs::write(&path, &snapshot).unwrap();
        assert!(
            open_anchored(&path, &store).is_err(),
            "the rolled-back log must refuse before the repair"
        );
        assert_eq!(store.reanchor_count().unwrap(), None);

        let report = {
            let mut writer = AuditWriter::open_for_reanchor(
                path.clone(),
                None,
                Arc::clone(&store) as Arc<dyn TipAnchorStore>,
            )
            .expect("repair opens a log an ordinary open refuses");
            writer.reanchor().expect("repair must succeed")
        };

        assert_eq!(report.previous, StoredTipAnchor::Usable(superseded.clone()));
        assert_eq!(report.reanchor_count, 1);
        assert_eq!(report.outbox_drained, Some(0), "an empty outbox drains");
        assert_eq!(report.outbox_refusal, None);
        assert_eq!(store.reanchor_count().unwrap(), Some(1));
        assert_eq!(
            count_tip_anchored_rows(&path, "rollback_acknowledged"),
            1,
            "the repair must leave a permanent record in the log"
        );
        assert_eq!(
            stored_value(&store),
            tip_of(&path).to_keyring_value(),
            "the repair row itself advances the anchor"
        );

        open_anchored(&path, &store).expect("the repaired log must open cleanly");
    }

    /// A drain that refuses part way after the repair reports no count: the
    /// rows it appended stay queued and are appended again by the next drain,
    /// so no number of drained rows is true.
    #[test]
    fn a_drain_refused_part_way_after_a_repair_reports_no_drained_count() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let snapshot = {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            let snapshot = fs::read(&path).unwrap();
            writer.write_entry(make_entry()).unwrap();
            snapshot
        };
        fs::write(&path, &snapshot).unwrap();
        let outbox = super::super::outbox::AuditOutbox::for_log(&path, store.clone());
        for request_id in ["queued-1", "queued-2", "queued-3"] {
            outbox.append(&consent_row(request_id)).unwrap();
        }
        let queued = fs::read(outbox.path()).unwrap();

        let mut writer = AuditWriter::open_for_reanchor(
            path.clone(),
            None,
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
        )
        .unwrap();
        // The repair row and the first queued row land; the second refuses.
        writer.refuse_appends_for_test(2, usize::MAX);
        let report = writer.reanchor().expect("the repair stands");
        drop(writer);

        assert_eq!(report.outbox_drained, None);
        let refusal = report.outbox_refusal.expect("the drain refused");
        assert!(refusal.starts_with("audit.io_error"), "{refusal}");
        assert_eq!(
            fs::read(outbox.path()).unwrap(),
            queued,
            "every row stays queued"
        );
        let log = fs::read_to_string(&path).unwrap();
        assert!(
            log.contains(r#""request_id":"queued-1""#),
            "the partial drain"
        );
        assert!(!log.contains(r#""request_id":"queued-2""#));
    }

    #[test]
    fn reanchor_refuses_a_log_whose_chain_is_broken() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        let content = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
        lines[1] = lines[1].replace(
            "\"previous_entry_hash\":\"sha256:",
            "\"previous_entry_hash\":\"sha256:0",
        );
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

        // Repair skips the ANCHOR check, never the chain replay: a log whose own
        // linkage is broken has no tip worth anchoring, so it is refused before
        // the repair path is reachable at all.
        let err = AuditWriter::open_for_reanchor(
            path.clone(),
            None,
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
        )
        .unwrap_err();
        assert!(
            matches!(err, WriterError::ChainBrokenAtOpen { .. }),
            "repair must not bless a log whose own chain is broken: {err:?}"
        );
        assert_eq!(
            store.reanchor_count().unwrap(),
            None,
            "a refused repair must not touch the counter"
        );
    }

    /// Keeps the first `entries` lines of the log at `path` and drops the rest,
    /// as an attacker who removes the newest rows would.
    fn truncate_to_entries(path: &Path, entries: usize) {
        let content = fs::read_to_string(path).unwrap();
        let kept: String = content.split_inclusive('\n').take(entries).collect();
        fs::write(path, kept).unwrap();
    }

    /// Opens a keyed writer the way production does, through
    /// [`KeyedAuditAccess`], with the binding history the opener established.
    fn open_keyed_with_binding(
        path: &Path,
        store: &Arc<InMemoryTipAnchorStore>,
        binding: BindingHistory,
    ) -> Result<AuditWriter, WriterError> {
        crate::audit_log::test_helpers::enroll_carriers(path, store.as_ref()).unwrap();
        let access = KeyedAuditAccess::new(
            Zeroizing::new([0x2c_u8; 32]),
            Arc::clone(store) as Arc<dyn TipAnchorStore>,
        )
        .with_binding_history(binding);
        AuditWriter::open(path.to_path_buf(), Some(access))
    }

    /// Asserts a refusal names `evidence` and that it left the store and the
    /// file exactly as they were: no adoption row and no anchor.
    fn assert_missing_anchor_refused(
        result: Result<AuditWriter, WriterError>,
        evidence: PriorAnchoring,
        path: &Path,
        store: &Arc<InMemoryTipAnchorStore>,
        bytes_before: &[u8],
    ) {
        let err = result.expect_err("an absent anchor with evidence must be refused");
        match &err {
            WriterError::TipAnchorMissing {
                evidence: found,
                actual_len,
                ..
            } => {
                assert_eq!(*found, evidence, "{err}");
                assert_eq!(*actual_len, bytes_before.len() as u64, "{err}");
            }
            other => panic!("expected TipAnchorMissing, got {other:?}"),
        }
        assert!(
            err.to_string().starts_with("audit.tip_anchor_missing: "),
            "{err}"
        );
        assert!(store.peek().is_none(), "a refusal must not write an anchor");
        assert_eq!(
            fs::read(path).unwrap(),
            bytes_before,
            "a refusal must not append an adoption row"
        );
    }

    /// The anchor is deleted and the log truncated, and the profile's audit
    /// binding is recorded: a keyed use reached this log before, so the anchor
    /// it left is gone. Nothing else points to it here (the rows were written
    /// by an unkeyed anchored writer from an empty file, so there is neither a
    /// sidecar nor an adoption row), and the binding alone refuses the open.
    #[test]
    fn a_recorded_binding_refuses_to_adopt_a_truncated_log_whose_anchor_was_deleted() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        {
            let mut writer = open_anchored(&path, &store).unwrap();
            for _ in 0..3 {
                writer.write_entry(make_entry()).unwrap();
            }
        }
        assert_eq!(store.peek().unwrap().entry_count, 3);
        store.set(None);
        truncate_to_entries(&path, 1);
        assert!(!hmac_sidecar_path(&path).exists());
        assert_eq!(count_tip_anchored_rows(&path, "adopted"), 0);
        let bytes_before = fs::read(&path).unwrap();

        assert_missing_anchor_refused(
            open_keyed_with_binding(&path, &store, BindingHistory::Recorded),
            PriorAnchoring::BindingRecorded,
            &path,
            &store,
            &bytes_before,
        );
    }

    /// Only the chain-root sidecar shows a keyed writer wrote this file: no
    /// binding is recorded and the file holds no adoption row. The truncated
    /// file is refused, and so is the file truncated to nothing.
    #[test]
    fn a_chain_root_sidecar_refuses_to_adopt_a_truncated_log_whose_anchor_was_deleted() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        {
            let mut writer = AuditWriter::open_keyed_unanchored_for_test(
                path.clone(),
                Zeroizing::new([0x2c_u8; 32]),
            )
            .unwrap();
            for _ in 0..3 {
                writer.write_entry(make_entry()).unwrap();
            }
        }
        assert!(hmac_sidecar_path(&path).exists());
        let store = Arc::new(InMemoryTipAnchorStore::new());

        truncate_to_entries(&path, 1);
        let bytes_before = fs::read(&path).unwrap();
        assert_missing_anchor_refused(
            open_keyed_with_binding(&path, &store, BindingHistory::NotRecorded),
            PriorAnchoring::ChainRootSidecar,
            &path,
            &store,
            &bytes_before,
        );

        truncate_to_entries(&path, 0);
        assert_missing_anchor_refused(
            open_keyed_with_binding(&path, &store, BindingHistory::NotRecorded),
            PriorAnchoring::ChainRootSidecar,
            &path,
            &store,
            &[],
        );
    }

    /// Only an earlier adoption row shows the log was anchored: no binding is
    /// recorded and an unkeyed writer left no sidecar. The anchor is deleted
    /// and the rows after the adoption row are removed; the open is refused.
    #[test]
    fn an_earlier_adoption_row_refuses_to_adopt_a_truncated_log_whose_anchor_was_deleted() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        open_no_key(path.clone()).write_entry(make_entry()).unwrap();
        let store = Arc::new(InMemoryTipAnchorStore::new());
        {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        assert_eq!(count_tip_anchored_rows(&path, "adopted"), 1);
        store.set(None);
        truncate_to_entries(&path, 2);
        assert!(!hmac_sidecar_path(&path).exists());
        assert_eq!(
            count_tip_anchored_rows(&path, "adopted"),
            1,
            "the kept prefix ends on the adoption row"
        );
        let bytes_before = fs::read(&path).unwrap();

        assert_missing_anchor_refused(
            open_keyed_with_binding(&path, &store, BindingHistory::NotRecorded),
            PriorAnchoring::AnchoringRow,
            &path,
            &store,
            &bytes_before,
        );
    }

    fn assert_anchoring_row_alone_refuses_adoption(reason: TipAnchorReason) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        {
            let mut writer = open_no_key(path.clone());
            writer
                .write_entry(AuditEntry::new_audit_tip_anchored(
                    reason,
                    0,
                    None,
                    Some(1),
                    uuid::Uuid::new_v4().to_string(),
                ))
                .unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        truncate_to_entries(&path, 1);
        assert!(!hmac_sidecar_path(&path).exists());
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let bytes = fs::read(&path).unwrap();
        assert_missing_anchor_refused(
            open_keyed_with_binding(&path, &store, BindingHistory::NotRecorded),
            PriorAnchoring::AnchoringRow,
            &path,
            &store,
            &bytes,
        );
    }

    #[test]
    fn a_rollback_acknowledged_row_alone_refuses_adoption() {
        assert_anchoring_row_alone_refuses_adoption(TipAnchorReason::RollbackAcknowledged);
    }

    #[test]
    fn a_binding_changed_row_alone_refuses_adoption() {
        assert_anchoring_row_alone_refuses_adoption(TipAnchorReason::BindingChanged);
    }

    /// The cache-hit twin of the sidecar refusal: the anchor disappears from
    /// the keyring while a keyed writer is cached. The next acquisition refuses
    /// instead of adopting the log as it stands.
    #[test]
    fn a_cache_hit_refuses_a_deleted_anchor_the_sidecar_shows_was_written() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let key = Zeroizing::new([0x5b_u8; 32]);
        let access =
            || KeyedAuditAccess::new(key.clone(), Arc::clone(&store) as Arc<dyn TipAnchorStore>);
        let profile = "cache-hit-anchor-deleted";

        let handle = AuditWriterRegistry::get_or_open_keyed(profile, &path, access()).unwrap();
        handle.lock().unwrap().write_entry(make_entry()).unwrap();
        drop(handle);
        store.set(None);
        let len_before = fs::metadata(&path).unwrap().len();

        let err = AuditWriterRegistry::get_or_open_keyed(profile, &path, access()).unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::TipAnchorMissing {
                    evidence: PriorAnchoring::ChainRootSidecar,
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(store.peek().is_none(), "a refusal must not write an anchor");
        assert_eq!(fs::metadata(&path).unwrap().len(), len_before);
    }

    #[test]
    fn a_cache_hit_preserves_incoming_recorded_binding_as_the_only_evidence() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let access = |binding| {
            KeyedAuditAccess::new(
                Zeroizing::new([0x5b_u8; 32]),
                Arc::clone(&store) as Arc<dyn TipAnchorStore>,
            )
            .with_binding_history(binding)
        };
        let profile = "cache-hit-new-binding-evidence";
        let handle = AuditWriterRegistry::get_or_open_keyed(
            profile,
            &path,
            access(BindingHistory::NotRecorded),
        )
        .unwrap();
        for _ in 0..3 {
            handle.lock().unwrap().write_entry(make_entry()).unwrap();
        }
        store.set(None);
        fs::remove_file(hmac_sidecar_path(&path)).unwrap();
        truncate_to_entries(&path, 1);
        assert_eq!(count_tip_anchored_rows(&path, "adopted"), 0);
        let bytes = fs::read(&path).unwrap();

        for binding in [BindingHistory::Recorded, BindingHistory::NotRecorded] {
            let err = AuditWriterRegistry::get_or_open_keyed(profile, &path, access(binding))
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    WriterError::TipAnchorMissing {
                        evidence: PriorAnchoring::BindingRecorded,
                        ..
                    }
                ),
                "{err:?}"
            );
            assert!(store.peek().is_none());
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert!(!hmac_sidecar_path(&path).exists());
        }
    }

    /// Regression guard: a log written only by unkeyed writers, with no
    /// recorded binding, no sidecar and no adoption row, is the quickstart
    /// state. The first keyed open records adoption and signs the active root.
    #[test]
    fn a_quickstart_log_adopts_on_its_first_key() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        {
            let mut writer = open_no_key(path.clone());
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        let store = Arc::new(InMemoryTipAnchorStore::new());
        assert_eq!(
            PriorAnchoring::find(BindingHistory::NotRecorded, &path, 2, false),
            None,
            "a quickstart log carries no evidence of an earlier anchor"
        );

        drop(open_keyed_with_binding(&path, &store, BindingHistory::NotRecorded).unwrap());
        assert!(hmac_sidecar_path(&path).exists());
        assert_eq!(count_tip_anchored_rows(&path, "adopted"), 1);
        assert_eq!(stored_value(&store), tip_of(&path).to_keyring_value());
    }

    #[test]
    fn adoption_accepts_a_log_with_no_chain_root_sidecar() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");

        // A log written entirely by unkeyed writers has no `.root_hmac`
        // sidecar. Adoption anchors the file and signs that root.
        {
            let mut writer = open_no_key(path.clone());
            writer.write_entry(make_entry()).unwrap();
        }
        assert!(!hmac_sidecar_path(&path).exists());

        let store = Arc::new(InMemoryTipAnchorStore::new());
        crate::audit_log::test_helpers::enroll_carriers(&path, store.as_ref()).unwrap();
        let writer = AuditWriter::open_with_tip_anchor(
            path.clone(),
            Some(Zeroizing::new([3u8; 32])),
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
            crate::audit_log::BindingHistory::NotRecorded,
        )
        .unwrap();
        assert!(hmac_sidecar_path(&path).exists());
        drop(writer);
        super::super::verify::verify_log(&path, Some(&[3u8; 32])).unwrap();
        assert_eq!(count_tip_anchored_rows(&path, "adopted"), 1);
    }

    #[test]
    fn repair_replaces_a_stored_anchor_that_cannot_be_parsed() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }

        // An unparseable zero-count anchor value that `load_anchor` refuses.
        // Ordinary opens fail closed, while the repair verb clears and replaces it.
        store.set_raw("0:0000000000000000000000000000000000000000000000000000000000000000:0");

        // An ordinary open still refuses: the guard must not read a corrupted
        // value as "nothing anchored".
        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(err, WriterError::TipAnchorStore(_)),
            "an unparseable anchor must fail an ordinary open: {err:?}"
        );

        let mut writer = AuditWriter::open_for_reanchor(
            path.clone(),
            None,
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
        )
        .expect("repair opens regardless of the anchor's state");

        // The repair reports it as present-but-unusable, by shape, without
        // echoing the value.
        let stored = writer.stored_tip_anchor().expect("repair can read it");
        let StoredTipAnchor::Unusable { shape, reason } = &stored else {
            panic!("expected an unusable stored anchor, got {stored:?}");
        };
        assert!(shape.contains("3 colon-separated fields"), "shape: {shape}");
        assert!(!reason.is_empty());
        assert!(
            stored
                .coordinates()
                .is_some_and(|c| c.starts_with("unusable (")),
            "the report names it as unusable: {:?}",
            stored.coordinates()
        );

        let report = writer.reanchor().expect("repair must replace it");
        assert_eq!(report.previous, stored);
        assert_eq!(report.reanchor_count, 1);
        drop(writer);

        // And the log opens cleanly afterwards.
        open_anchored(&path, &store).expect("the repaired log must open cleanly");
        assert_eq!(stored_value(&store), tip_of(&path).to_keyring_value());
    }

    #[test]
    fn an_unreadable_anchor_fails_closed() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }

        store.set_failing(true);
        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(err, WriterError::TipAnchorStore(_)),
            "an anchor that cannot be read must refuse, not adopt: {err:?}"
        );
    }

    #[test]
    fn a_writer_with_no_anchor_store_neither_checks_nor_writes() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        let anchored = store.peek().unwrap();

        // Truncate to nothing, then open unanchored: the unkeyed paths keep
        // their existing behaviour and are not gated on the anchor.
        fs::write(&path, b"").unwrap();
        let mut writer = open_no_key(path.clone());
        assert!(!writer.has_tip_anchor());
        writer
            .verify_tip_anchor()
            .expect("a writer with no anchor store checks nothing");
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(
            store.peek().unwrap(),
            anchored,
            "an unanchored writer must not move the anchor"
        );
    }

    #[test]
    fn reopening_a_rotation_created_active_file_resumes_the_chain() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");

        {
            let mut writer = open_no_key(path.clone());
            writer.write_entry(make_entry()).unwrap();
            writer.force_rotate_for_test().unwrap();
            writer.write_entry(make_entry()).unwrap();
        }

        // The active file's first entry chains off the archive's handoff entry,
        // not the zero block. Reopening must seed from that bridge.
        let mut writer = open_no_key(path.clone());
        writer.write_entry(make_entry()).unwrap();
        drop(writer);

        crate::audit_log::verify::verify_log(&path, None)
            .expect("the whole chain must verify across the reopen");
    }

    #[test]
    fn writing_into_an_empty_rotation_created_file_after_a_restart_bridges() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");

        {
            let mut writer = open_no_key(path.clone());
            writer.write_entry(make_entry()).unwrap();
            writer.force_rotate_for_test().unwrap();
        }
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);

        // A restart between the rotation and the first append must still write
        // an entry that chains off the handoff.
        let mut writer = open_no_key(path.clone());
        writer.write_entry(make_entry()).unwrap();
        drop(writer);

        crate::audit_log::verify::verify_log(&path, None)
            .expect("the first entry after a restart must bridge to the archive");
    }

    // ── Tip anchor across a rotation ─────────────────────────────────────────
    //
    // A file a rotation created chains its first entry off the outgoing file's
    // handoff entry, not off the zero block. Every replay the anchor performs
    // (full-file and tail alike) has to seed from that bridge. These four pin
    // the branches that a log which has rotated at least once actually reaches;
    // the anchor-current tests above never leave the first file of a chain.

    /// Builds an unanchored rotated log: entries, one rotation, more entries,
    /// and no anchor. Returns nothing in the store.
    fn rotated_log_without_anchor(path: &Path) {
        let mut writer = open_no_key(path.to_path_buf());
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.force_rotate_for_test().unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();
    }

    #[test]
    fn adoption_succeeds_on_a_rotation_created_active_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        rotated_log_without_anchor(&path);
        let tip_before = tip_of(&path);
        assert_eq!(
            tip_before.entry_count, 2,
            "the active file is post-rotation"
        );

        let store = Arc::new(InMemoryTipAnchorStore::new());
        let writer = open_anchored(&path, &store)
            .expect("the upgrade path must adopt a log that has rotated");
        drop(writer);

        assert_eq!(
            count_tip_anchored_rows(&path, "adopted"),
            1,
            "adoption must record itself even on a rotated log"
        );
        assert_eq!(
            stored_value(&store),
            tip_of(&path).to_keyring_value(),
            "the anchor must name the post-rotation file's tip"
        );
        assert_eq!(
            store.peek().unwrap().entry_count,
            tip_before.entry_count + 1
        );
    }

    #[test]
    fn crash_after_the_first_post_rotation_append_self_heals_on_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.force_rotate_for_test().unwrap();
            // The rotation left the anchor on the archive's handoff. The first
            // append into the new file lands in the crash window: entry fsynced,
            // anchor not written, so the anchor still names the PREVIOUS
            // generation while the file holds one entry.
            writer.set_skip_tip_anchor_write(true);
            writer.write_entry(make_entry()).unwrap();
        }
        assert_eq!(
            store.peek().unwrap(),
            tip_of(&rotated_archives_newest_first(&path).remove(0)),
            "the failpoint must leave the anchor on the archive's handoff"
        );
        assert_eq!(tip_of(&path).entry_count, 1, "the entry is on disk");

        let writer = open_anchored(&path, &store)
            .expect("a post-rotation file must open, not read as a rollback");
        drop(writer);
        assert_eq!(
            stored_value(&store),
            tip_of(&path).to_keyring_value(),
            "reopening must advance the anchor onto the fsynced entry"
        );
        assert_eq!(
            count_tip_anchored_rows(&path, "adopted"),
            0,
            "absorbing an append ahead of the anchor is not an adoption"
        );
    }

    #[test]
    fn repair_works_on_a_rotation_created_active_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let snapshot = {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.force_rotate_for_test().unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
            let snapshot = fs::read(&path).unwrap();
            writer.write_entry(make_entry()).unwrap();
            snapshot
        };
        fs::write(&path, &snapshot).unwrap();
        assert!(
            open_anchored(&path, &store).is_err(),
            "the rolled-back post-rotation log must refuse before the repair"
        );

        let mut writer = AuditWriter::open_for_reanchor(
            path.clone(),
            None,
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
        )
        .expect("repair must open a rotated log");
        let proposed =
            current_tip(&path).expect("the repair verb reports the tip before the acknowledgement");
        assert_eq!(
            proposed
                .anchor
                .expect("a post-rotation file with entries has a tip")
                .entry_count,
            2
        );
        let report = writer
            .reanchor()
            .expect("repair must succeed on a rotated log");
        assert_eq!(report.reanchor_count, 1);
        drop(writer);

        assert_eq!(count_tip_anchored_rows(&path, "rollback_acknowledged"), 1);
        open_anchored(&path, &store).expect("the repaired rotated log must open cleanly");
    }

    #[test]
    fn a_truncation_is_a_tip_anchor_mismatch_and_a_broken_chain_is_a_chain_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();
        drop(writer);
        let anchored = store.peek().unwrap();
        assert_eq!(anchored.entry_count, 2);

        // Roll the file back to empty. The anchor names two entries at a
        // non-zero offset, so this is a truncation, and the operator must get
        // the code whose repair applies rather than a chain-break code that
        // would send them to the wrong section.
        //
        // Scope: this pins the code the two conditions produce, nothing about
        // the rotation window. The rotation-window claims are pinned by
        // `a_rollback_during_the_rotation_window_is_refused` and its siblings.
        fs::write(&path, b"").unwrap();
        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::TipAnchorMismatch {
                    expected_count: 2,
                    actual_len: 0,
                    ..
                }
            ),
            "a rollback must report the tip-anchor code, not a chain break: {err:?}"
        );

        // The mirror case: the file is replaced by one whose own linkage is
        // broken, which is a chain error rather than a rollback.
        store.set(None);
        let mut foreign = Vec::new();
        {
            let other = dir.path().join("other.jsonl");
            let mut w = open_no_key(other.clone());
            w.write_entry(make_entry()).unwrap();
            drop(w);
            let content = fs::read(&other).unwrap();
            // Break the first entry's link so the file cannot chain from any
            // seed this path could produce.
            let text = String::from_utf8(content).unwrap();
            foreign.extend_from_slice(
                text.replace(
                    "\"previous_entry_hash\":\"sha256:",
                    "\"previous_entry_hash\":\"sha256:0",
                )
                .as_bytes(),
            );
        }
        fs::write(&path, &foreign).unwrap();
        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(err, WriterError::ChainBrokenAtOpen { .. }),
            "a file whose own linkage is broken is a chain break, not a rollback: {err:?}"
        );
    }

    #[test]
    fn rotation_bridge_refuses_an_archive_that_is_not_a_handoff() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        rotated_log_without_anchor(&path);

        // Replace the archive's trailing handoff with an ordinary entry: the
        // shape a planted sibling would have.
        let archive = rotated_archives_newest_first(&path)
            .into_iter()
            .next()
            .expect("one archive exists");
        let content = fs::read_to_string(&archive).unwrap();
        let kept: Vec<&str> = content
            .lines()
            .filter(|l| !l.contains("audit_rotation_handoff"))
            .collect();
        fs::write(&archive, format!("{}\n", kept.join("\n"))).unwrap();

        let err = AuditWriter::open(path.clone(), None).unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::RotationBridgeUnusable {
                    reason: "the archive does not end with a rotation handoff entry",
                    ..
                }
            ),
            "an archive that cannot supply the bridge must refuse: {err:?}"
        );
    }

    // ── The rotation window ──────────────────────────────────────────────────
    //
    // The empty-file anchor is offset 0, a prefix of every file, so while it
    // stands every file classifies as ahead-of-anchor and a rollback is
    // absorbed rather than refused. Rotation therefore never leaves it standing
    // while the path holds entries: the anchor is advanced onto the outgoing
    // file's handoff before the renames and handed to the new file only after
    // them. These pin both halves of that window.

    #[test]
    fn a_rollback_during_the_rotation_window_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let one_entry = fs::read(&path).unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();

        // The instant before the renames: the handoff is appended and the
        // anchor names it. The rollback guard has to be armed here, not
        // suspended, because the path still holds the whole outgoing file.
        writer.write_rotation_handoff_for_test().unwrap();
        let during_rotation = store.peek().unwrap();
        assert_eq!(
            during_rotation.entry_count, 4,
            "the anchor must name the outgoing file's tip during the rotation, \
             not the empty-file value: {during_rotation:?}"
        );
        drop(writer);

        fs::write(&path, &one_entry).unwrap();
        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::TipAnchorMismatch {
                    expected_count: 4,
                    ..
                }
            ),
            "a rollback inside the rotation window must be refused, not absorbed: {err:?}"
        );
    }

    #[test]
    fn a_rotation_whose_new_file_anchor_write_was_lost_opens_and_re_anchors() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.force_rotate_for_test().unwrap();
        }

        // Simulate the post-rename anchor write being lost: put the anchor back
        // to the value the rotation left just before the renames, which names
        // the archive's handoff entry.
        let stranded = tip_of(&rotated_archives_newest_first(&path).remove(0));
        assert_eq!(
            stranded.entry_count, 3,
            "the stranded anchor names the archive's handoff: {stranded:?}"
        );
        let stranded_check = stranded.clone();
        store.set(Some(stranded));
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            0,
            "the new file is empty"
        );

        // Shorter than the anchor, but provably a completed rotation: the
        // anchored tip IS the newest archive's handoff.
        let writer =
            open_anchored(&path, &store).expect("a completed rotation must not read as a rollback");
        drop(writer);
        assert_eq!(
            store.peek().unwrap(),
            stranded_check,
            "an empty post-rotation file stays on the archive's handoff: there is \
             no entry of its own to anchor yet"
        );
        assert_eq!(
            count_tip_anchored_rows(&path, "adopted"),
            0,
            "a rotation handover is not an adoption"
        );

        // The first append moves the anchor onto this file's own first entry.
        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(store.peek().unwrap().entry_count, 1);
        assert_eq!(stored_value(&store), tip_of(&path).to_keyring_value());
    }

    #[test]
    fn a_rollback_onto_a_foreign_shorter_file_is_still_refused_after_a_rotation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let one_entry = {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            let one_entry = fs::read(&path).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.force_rotate_for_test().unwrap();
            one_entry
        };
        // The anchor names the archive's handoff, so the rotation-completed rule
        // is live, but the path holds a rolled-back prefix of the OLD file, not
        // the file the rotation created. The rule re-derives the anchor from the
        // file, and the file's first entry does not chain from the archive's
        // handoff, so the replay refuses.
        store.set(Some(tip_of(
            &rotated_archives_newest_first(&path).remove(0),
        )));
        fs::write(&path, &one_entry).unwrap();
        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(err, WriterError::ChainBrokenAtOpen { .. }),
            "a rolled-back prefix of the pre-rotation file must not be blessed \
             by the rotation-completed rule: {err:?}"
        );
    }
    #[test]
    fn restoring_the_pre_rotation_directory_state_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let pre_rotation = {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
            let pre_rotation = fs::read(&path).unwrap();
            // Rotate and stop. Nothing has appended to the new file, which is
            // the moment an anchor meaning "this file is empty" would leave the
            // guard disarmed: offset 0 is a prefix of every file.
            writer.force_rotate_for_test().unwrap();
            pre_rotation
        };
        let archive = rotated_archives_newest_first(&path).remove(0);

        // Roll the whole directory back to before the rotation: the archive is
        // gone and the path holds the file as it was. Every entry in it is
        // genuine and its chain verifies, which is exactly why the chain walk
        // cannot catch this.
        fs::remove_file(&archive).unwrap();
        fs::write(&path, &pre_rotation).unwrap();
        assert!(
            verify_log_is_clean(&path),
            "the restored state chains cleanly"
        );

        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(err, WriterError::TipAnchorMismatch { .. }),
            "a directory-level rollback to before the rotation must be refused: {err:?}"
        );
    }

    #[test]
    fn restoring_an_older_archive_and_active_pair_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        // Rotate twice. The snapshot is the directory as it stood right after
        // the FIRST rotation: one archive and an empty active file.
        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.force_rotate_for_test().unwrap();
        let first_archive = rotated_archives_newest_first(&path).remove(0);
        let first_archive_bytes = fs::read(&first_archive).unwrap();
        let empty_active = fs::read(&path).unwrap();

        writer.write_entry(make_entry()).unwrap();
        writer.force_rotate_for_test().unwrap();
        drop(writer);
        let second_archive = rotated_archives_newest_first(&path).remove(0);
        assert_ne!(first_archive, second_archive, "two archives exist");

        // Restore the pair to its earlier state. Both files are internally
        // consistent and bridge to each other; only the anchor knows the pair is
        // stale.
        fs::remove_file(&second_archive).unwrap();
        fs::write(&first_archive, &first_archive_bytes).unwrap();
        fs::write(&path, &empty_active).unwrap();
        assert!(
            verify_log_is_clean(&path),
            "the restored pair chains cleanly"
        );

        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(err, WriterError::TipAnchorMismatch { .. }),
            "restoring an older archive-and-active pair must be refused: {err:?}"
        );
    }

    #[test]
    fn trailing_blank_lines_do_not_make_an_untouched_log_read_as_rolled_back() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        {
            let mut writer = open_anchored(&path, &store).unwrap();
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }

        // Bytes every reader in this subsystem tolerates but no writer here
        // produces: the replay, `verify_log` and the partial-entry scan all skip
        // blank lines. The anchor has to tolerate them identically, or an
        // untouched log reports a rollback the operator would have to
        // acknowledge.
        {
            use std::io::Write as _;
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(b"\n\n").unwrap();
            f.sync_data().unwrap();
        }

        let mut writer =
            open_anchored(&path, &store).expect("trailing blank lines are not a rollback");
        writer
            .verify_tip_anchor()
            .expect("nor do they fail the per-acquisition check");

        // The next append lands after the blanks, and the anchor names where it
        // actually ends rather than where arithmetic on the writer's own bytes
        // would have put it.
        writer.write_entry(make_entry()).unwrap();
        let anchored = store.peek().unwrap();
        assert_eq!(anchored.entry_count, 3);
        assert_eq!(
            anchored.end_offset,
            fs::metadata(&path).unwrap().len(),
            "the anchored offset must be the real end of the appended entry"
        );
        drop(writer);

        open_anchored(&path, &store).expect("and the reopen agrees");
        assert!(verify_log_is_clean(&path));
    }

    fn keyed_anchor_writer(path: &Path, store: &Arc<InMemoryTipAnchorStore>) -> AuditWriter {
        AuditWriter::open(
            path.to_path_buf(),
            Some(KeyedAuditAccess::new(
                Zeroizing::new([0x5a; 32]),
                Arc::clone(store) as Arc<dyn TipAnchorStore>,
            )),
        )
        .unwrap()
    }

    #[test]
    fn one_failed_anchor_write_is_retried_immediately() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        store.fail_next_writes(1);
        writer.write_entry(make_entry()).unwrap();
        assert!(!writer.anchor_behind());
        assert_eq!(store.peek(), Some(tip_of(&path)));
    }

    #[test]
    fn a_persistent_anchor_failure_keeps_the_durable_chain_state() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        store.set_failing(true);
        writer.write_entry(make_entry()).unwrap();
        assert!(writer.anchor_behind());
        let durable = tip_of(&path);
        assert_eq!(writer.entry_count, durable.entry_count);
        assert_eq!(writer.end_offset, durable.end_offset);
        assert_eq!(writer.last_hash, durable.tip_hash);
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(
            tip_of(&path).entry_count,
            3,
            "plain appends still land after the boundary row"
        );
        assert!(verify_log_is_clean(&path));
    }

    #[test]
    fn require_anchor_current_refuses_without_writing_a_row() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        store.set_failing(true);
        writer.write_entry(make_entry()).unwrap();
        let bytes = fs::read(&path).unwrap();
        let count = writer.entry_count;
        let error = writer.require_anchor_current().unwrap_err();
        assert!(matches!(error, WriterError::TipAnchorStore(_)));
        assert!(error.to_string().contains("audit.tip_anchor_unavailable"));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(writer.entry_count, count);
        store.set_failing(false);
        writer.require_anchor_current().unwrap();
        assert!(!writer.anchor_behind());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(store.peek(), Some(tip_of(&path)));
    }

    #[test]
    fn write_anchored_refuses_an_owed_anchor() {
        for strict in [false, true] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = keyed_anchor_writer(&path, &store);
            let prepared = writer.prepare_entry().unwrap();
            store.fail_next_writes(3);
            let result = if strict {
                prepared.write_anchored(make_entry())
            } else {
                prepared.write(make_entry())
            };
            if strict {
                assert!(
                    matches!(result, Err(WriterError::TipAnchorStore(_))),
                    "{result:?}"
                );
            } else {
                assert!(result.is_ok(), "{result:?}");
            }
            assert!(writer.anchor_behind());
        }
        let dir = TempDir::new().unwrap();
        let mut writer = AuditWriter::open(dir.path().join("unanchored.jsonl"), None).unwrap();
        assert!(
            writer
                .prepare_entry()
                .unwrap()
                .write_anchored(make_entry())
                .is_ok()
        );
    }

    #[test]
    fn a_failed_anchor_write_is_retried_on_the_next_append() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        let at_open = store.writes().len();
        store.set_failing(true);
        writer.write_entry(make_entry()).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(writer.require_anchor_current().is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        let repair = tip_of(&path);
        store.set_failing(false);
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(store.writes()[at_open..], [repair, tip_of(&path)]);
        assert!(!writer.anchor_behind());
    }

    #[test]
    fn an_empty_post_rotation_file_repairs_the_failed_handoff() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        store.set_failing(true);
        writer.force_rotate_for_test().unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        assert!(writer.require_anchor_current().is_err());
        let archive = rotated_archives_newest_first(&path).remove(0);
        let handoff = tip_of(&archive);
        let writes = store.writes().len();
        store.set_failing(false);
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(store.writes()[writes], handoff);
        assert_eq!(store.peek(), Some(tip_of(&path)));
        writer.verify_tip_anchor().unwrap();
    }

    #[test]
    fn a_cached_empty_post_rotation_file_repairs_the_handoff() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        store.fail_next_writes(2);
        writer.force_rotate_for_test().unwrap();
        assert!(writer.anchor_behind());
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        writer.verify_tip_anchor().unwrap();
        assert!(!writer.anchor_behind());
        let archive = rotated_archives_newest_first(&path).remove(0);
        assert_eq!(store.peek(), Some(tip_of(&archive)));
    }

    #[test]
    fn a_cached_one_entry_file_repairs_before_reconciling_the_handoff() {
        use crate::audit_log::rotation::test_seam::set_rotation_threshold;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let profile = format!("handoff-{}", uuid::Uuid::new_v4());
        let acquire = || {
            AuditWriterRegistry::get_or_open_keyed(
                &profile,
                &path,
                KeyedAuditAccess::new(
                    Zeroizing::new([0x5a; 32]),
                    Arc::clone(&store) as Arc<dyn TipAnchorStore>,
                ),
            )
        };
        let writer = acquire().unwrap();
        writer.lock().unwrap().write_entry(make_entry()).unwrap();
        let threshold = set_rotation_threshold(&path, 1);
        store.fail_next_writes(4);
        writer.lock().unwrap().write_entry(make_entry()).unwrap();
        drop(threshold);
        assert_eq!(tip_of(&path).entry_count, 1);
        store.fail_next_writes(1);
        assert!(matches!(acquire(), Err(WriterError::TipAnchorStore(_))));
        acquire().unwrap();
        assert!(!writer.lock().unwrap().anchor_behind());
        assert_eq!(store.peek(), Some(tip_of(&path)));
    }

    /// A store whose anchor write panics while `armed`, and whose typed anchor
    /// read fails while `typed_load_fails`; its raw read keeps working.
    #[derive(Debug, Default)]
    struct InterruptedStore {
        inner: InMemoryTipAnchorStore,
        armed: std::sync::atomic::AtomicBool,
        typed_load_fails: std::sync::atomic::AtomicBool,
    }

    impl TipAnchorStore for InterruptedStore {
        fn reads_audit_key(&self) -> bool {
            false
        }
        fn load_carrier_record(&self) -> Result<Option<CarrierRecord>, TipAnchorStoreError> {
            self.inner.load_carrier_record()
        }
        fn store_carrier_record(&self, record: &CarrierRecord) -> Result<(), TipAnchorStoreError> {
            self.inner.store_carrier_record(record)
        }
        fn load_outbox_state(
            &self,
            generation: u64,
        ) -> Result<Option<super::super::outbox::OutboxState>, TipAnchorStoreError> {
            self.inner.load_outbox_state(generation)
        }
        fn store_outbox_state(
            &self,
            generation: u64,
            state: &super::super::outbox::OutboxState,
        ) -> Result<(), TipAnchorStoreError> {
            self.inner.store_outbox_state(generation, state)
        }
        fn load_anchor(&self) -> Result<Option<TipAnchor>, TipAnchorStoreError> {
            if self
                .typed_load_fails
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(TipAnchorStoreError::new("test fault: typed anchor read"));
            }
            self.inner.load_anchor()
        }
        fn load_raw(&self) -> Result<Option<String>, TipAnchorStoreError> {
            self.inner.load_raw()
        }
        fn reanchor_count(&self) -> Result<Option<u64>, TipAnchorStoreError> {
            self.inner.reanchor_count()
        }
        fn store_anchor(&self, anchor: &TipAnchor) -> Result<(), TipAnchorStoreError> {
            assert!(
                !self.armed.load(std::sync::atomic::Ordering::SeqCst),
                "interrupt anchor write"
            );
            self.inner.store_anchor(anchor)
        }
        fn bump_reanchor_count(&self) -> Result<u64, TipAnchorStoreError> {
            self.inner.bump_reanchor_count()
        }
    }

    /// The re-anchor report reads the stored value once: a usable value stays
    /// usable whatever the typed read says, and a value that cannot be read is
    /// a keyring failure rather than an unusable anchor.
    #[test]
    fn the_stored_anchor_is_reported_from_one_raw_read() {
        use std::sync::atomic::Ordering;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InterruptedStore::default());
        let access = KeyedAuditAccess::new(Zeroizing::new(PRUNE_TEST_KEY), store.clone());
        let mut writer = AuditWriter::open(path.clone(), Some(access)).unwrap();
        writer.write_entry(make_entry()).unwrap();
        store.typed_load_fails.store(true, Ordering::SeqCst);
        assert_eq!(
            writer.stored_tip_anchor().unwrap(),
            StoredTipAnchor::Usable(tip_of(&path))
        );
        store.inner.set_failing(true);
        assert!(matches!(
            writer.stored_tip_anchor(),
            Err(WriterError::TipAnchorStore(_))
        ));
    }

    #[test]
    fn chain_state_commits_before_the_anchor_store_is_called() {
        use std::sync::atomic::Ordering;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InterruptedStore {
            armed: false.into(),
            ..InterruptedStore::default()
        });
        let mut writer = AuditWriter::open(
            path.clone(),
            Some(KeyedAuditAccess::new(
                Zeroizing::new([0x5a; 32]),
                store.clone(),
            )),
        )
        .unwrap();
        store.armed.store(true, Ordering::SeqCst);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                writer.write_entry(make_entry()).unwrap();
            }))
            .is_err()
        );
        let durable = tip_of(&path);
        assert_eq!(writer.entry_count, durable.entry_count);
        assert_eq!(writer.end_offset, durable.end_offset);
        assert_eq!(writer.last_hash, durable.tip_hash);
    }

    /// A log replaced by RENAME under a live keyed writer is refused, the
    /// registry drops the writer, and nothing lands in the file the rename
    /// unlinked.
    ///
    /// The writer holds one handle for its whole lifetime, and a rename leaves
    /// that handle on the previous inode, whose tail is exactly the anchored
    /// one, so every content check passes. Rows would then be appended to a file
    /// no path names, lost when the process exits, while the log an operator
    /// reads stayed behind the anchor with nothing refused. The replacement here
    /// carries the SAME bytes as the file it displaces, so file identity is the
    /// only thing that can tell the two apart.
    #[test]
    fn a_rename_over_the_log_under_a_live_writer_is_refused_and_evicts_the_writer() {
        let dir = TempDir::new().unwrap();
        let profile = format!("reg-rename-{}", uuid::Uuid::new_v4().simple());
        let path = dir.path().join(format!("{profile}.jsonl"));
        let store: Arc<dyn TipAnchorStore> = Arc::new(InMemoryTipAnchorStore::new());
        let key = Zeroizing::new([0x5a_u8; 32]);
        let acquire = || {
            AuditWriterRegistry::get_or_open_keyed(
                &profile,
                &path,
                KeyedAuditAccess::new(key.clone(), Arc::clone(&store)),
            )
        };

        let held = acquire().unwrap();
        held.lock().unwrap().write_entry(make_entry()).unwrap();
        let after_one_entry = fs::read(&path).unwrap();
        held.lock().unwrap().write_entry(make_entry()).unwrap();
        let anchored_bytes = fs::read(&path).unwrap();
        acquire().expect("an untouched log must still acquire");

        // A second handle on the file the rename is about to unlink, so the
        // inode stays observable after it has no name.
        let unlinked_inode = File::open(&path).unwrap();
        let replacement = dir.path().join("replacement.jsonl");
        fs::write(&replacement, &anchored_bytes).unwrap();
        fs::rename(&replacement, &path).unwrap();

        let err = acquire().expect_err("a log replaced under a live writer must refuse");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_REPLACED_REASON
            ),
            "expected the replaced-underneath-the-writer refusal, got {err:?}"
        );
        assert_eq!(
            unlinked_inode.metadata().unwrap().len(),
            anchored_bytes.len() as u64,
            "no row may be appended to the inode the rename unlinked"
        );
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            anchored_bytes.len() as u64,
            "no row may be appended to the file now at the path"
        );

        // The refusal evicted the cached writer, so the next acquisition opens
        // the file at the path and checks THAT file against the anchor. The
        // evicted writer still holds the sidecar lock until every caller has
        // dropped it.
        drop(held);

        fs::write(&path, &after_one_entry).unwrap();
        let err = acquire().expect_err("an older copy at the path must refuse");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. }
                    if *reason == "file is shorter than the anchor"
            ),
            "the reopened path must be checked against the anchor on its own \
             terms, got {err:?}"
        );

        fs::write(&path, &anchored_bytes).unwrap();
        acquire().expect("the anchored file put back at the path must acquire");
    }

    /// Unlinking the log reads as a replacement, not as an empty log the writer
    /// may carry on appending to.
    ///
    /// Unix only, because it is the unlink itself that is under test: a delete
    /// there removes the name at once while the writer's handle keeps the file
    /// alive. The same branch (nothing at the path) is covered on every
    /// platform by the rename-away pins.
    #[cfg(unix)]
    #[test]
    fn a_deleted_log_under_a_live_writer_is_refused() {
        let dir = TempDir::new().unwrap();
        let profile = format!("reg-unlink-{}", uuid::Uuid::new_v4().simple());
        let path = dir.path().join(format!("{profile}.jsonl"));
        let store: Arc<dyn TipAnchorStore> = Arc::new(InMemoryTipAnchorStore::new());
        let key = Zeroizing::new([0x5b_u8; 32]);
        let acquire = || {
            AuditWriterRegistry::get_or_open_keyed(
                &profile,
                &path,
                KeyedAuditAccess::new(key.clone(), Arc::clone(&store)),
            )
        };

        let held = acquire().unwrap();
        held.lock().unwrap().write_entry(make_entry()).unwrap();
        fs::remove_file(&path).unwrap();

        let err = acquire().expect_err("a removed log must refuse");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_REPLACED_REASON
            ),
            "expected the replaced-underneath-the-writer refusal, got {err:?}"
        );
        drop(held);
    }

    /// The production half of this file, with line endings normalized.
    ///
    /// `include_str!` yields the bytes as checked out, and a Windows checkout
    /// is CRLF, so every scan below matches against `\n`-only text and stops
    /// at the test module marker rather than reading its own assertions.
    fn production_source() -> String {
        let source = include_str!("writer.rs").replace("\r\n", "\n");
        source
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .expect("the production half precedes the test module")
            .to_owned()
    }

    /// A keyed writer cannot be opened without an anchor store.
    ///
    /// The registry's keyed entry point takes [`KeyedAuditAccess`], which cannot
    /// be built without both halves, so the guarantee is structural rather than
    /// a convention. This pins that no second keyed entry point grows back: a
    /// registry function that accepts a bare key would let a caller open a keyed
    /// writer whose rows the anchor never covers, which is exactly the class of
    /// rows an attacker wants to remove.
    #[test]
    fn the_registry_has_no_keyed_entry_point_that_takes_a_bare_key() {
        let production = production_source();
        assert!(
            production.contains("pub fn get_or_open_keyed"),
            "the scan must see the production half of this file"
        );

        let keyed_entry_points = production.matches("pub fn get_or_open").count();
        assert_eq!(
            keyed_entry_points, 2,
            "the registry exposes exactly two entry points, `get_or_open_unkeyed` \\
             and `get_or_open_keyed`; a third would need its own argument for the \\
             anchor store and is how a bare-key open grows back"
        );
        assert!(
            !production.contains(
                "hmac_key: Option<Zeroizing<[u8; 32]>>,\n    ) -> Result<Arc<Mutex<AuditWriter>>"
            ),
            "no public registry entry point may take a bare optional key"
        );
    }

    /// An append refuses when the log at the path stopped being the file the
    /// writer holds, and the writer refuses everything afterwards.
    ///
    /// A caller acquires the writer, signs, submits, and only then appends, so
    /// the check at acquisition covers none of that span. Without a check on the
    /// append itself, the row proving a committed action lands in a file no path
    /// names and is gone when the process exits. The latch is what makes the
    /// refusal stick: the same file put back at the path afterwards must not
    /// quietly re-enable a writer whose caller has already been told the append
    /// failed.
    #[test]
    fn an_append_after_the_log_is_replaced_refuses_and_latches_the_writer() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let anchored_len = fs::metadata(&path).unwrap().len();

        // Move the log out from under the writer. The handle still names this
        // file; the path names nothing.
        let moved = dir.path().join("moved.jsonl");
        fs::rename(&path, &moved).unwrap();

        let err = writer
            .write_entry(make_entry())
            .expect_err("an append onto a path the writer no longer holds must refuse");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_REPLACED_REASON
            ),
            "expected the replaced-underneath-the-writer refusal, got {err:?}"
        );
        assert_eq!(
            fs::metadata(&moved).unwrap().len(),
            anchored_len,
            "the refused append must write nothing"
        );

        // The refusal is durable: the anchor now names the row the wallet owed,
        // so the file at the path is short of it by exactly that row.
        let owed = store.peek().expect("the refused row must be anchored");
        assert_eq!(
            owed.entry_count, 2,
            "the anchor must name the row that was refused, not the one on disk"
        );
        assert!(
            owed.end_offset > anchored_len,
            "the anchored offset must lie past the end of the file on disk"
        );

        // The very same file back at the path does not revive the writer: its
        // caller was already told the append failed, and a row written now would
        // sit after a gap nothing accounts for.
        fs::rename(&moved, &path).unwrap();
        let err = writer
            .write_entry(make_entry())
            .expect_err("a latched writer must refuse every later append");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_REPLACED_REASON
            ),
            "expected the latched refusal, got {err:?}"
        );
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            anchored_len,
            "a latched writer must write nothing either"
        );
        drop(writer);

        // A fresh writer on the same file refuses too: the refusal outlives the
        // process that made it.
        let err = open_anchored(&path, &store)
            .expect_err("the file the anchor is ahead of must not open cleanly");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. }
                    if *reason == "file is shorter than the anchor"
            ),
            "expected a rollback refusal against the owed anchor, got {err:?}"
        );

        // Only the operator-acknowledged repair clears it, and its report names
        // one more anchored entry than the file holds.
        let mut repair = AuditWriter::open_for_reanchor(
            path.clone(),
            None,
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
        )
        .unwrap();
        let report = repair.reanchor().expect("the repair verb must recover it");
        assert_eq!(
            report.previous.coordinates(),
            Some(owed.coordinates()),
            "the repair must record the anchor that named the missing row"
        );
        assert_eq!(report.reanchor_count, 1);
    }

    /// `write_built` on a log moved under the writer refuses, builds the row it
    /// owed once, and anchors that row once.
    #[test]
    fn write_built_after_the_log_is_replaced_anchors_the_owed_row_once() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let anchored_len = fs::metadata(&path).unwrap().len();
        fs::rename(&path, dir.path().join("moved.jsonl")).unwrap();

        let builds = std::cell::Cell::new(0_u32);
        let err = writer
            .write_built(|_| {
                builds.set(builds.get() + 1);
                make_entry()
            })
            .expect_err("an append onto a path the writer no longer holds must refuse");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_REPLACED_REASON
            ),
            "{err:?}"
        );
        assert_eq!(builds.get(), 1, "the owed row is built once");
        let owed = store.peek().expect("the refused row must be anchored");
        assert_eq!(owed.entry_count, 2, "the anchor names the refused row");
        assert!(owed.end_offset > anchored_len);

        let later_builds = std::cell::Cell::new(0_u32);
        writer
            .write_built(|_| {
                later_builds.set(later_builds.get() + 1);
                make_entry()
            })
            .expect_err("a latched writer refuses");
        assert_eq!(later_builds.get(), 0, "a latched writer builds no row");
        assert_eq!(store.peek(), Some(owed), "the owed row is anchored once");
    }

    /// An unanchored writer is not gated on the file's identity.
    ///
    /// The identity check exists to protect the anchor, and an unkeyed writer
    /// has neither. Gating it too would make the startup advisory and the
    /// zero-config path fail on states they are explicitly allowed to write
    /// through.
    #[test]
    fn an_unanchored_writer_appends_through_a_replacement() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");

        let mut writer = open_no_key(path.clone());
        writer.write_entry(make_entry()).unwrap();
        let moved = dir.path().join("moved.jsonl");
        fs::rename(&path, &moved).unwrap();

        writer
            .write_entry(make_entry())
            .expect("an unanchored writer has no anchor to protect");
    }

    /// The writer's own rotation is not a replacement.
    ///
    /// Rotation renames the active file away and creates a new one at the same
    /// path, which is exactly the shape the identity check refuses, so the
    /// check has to run before the rotation decision and never inside the
    /// rotation itself, and the handle has to be on the new file before anything
    /// checks again.
    #[test]
    fn a_rotation_under_a_live_anchored_writer_is_not_a_replacement() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.force_rotate_for_test().unwrap();

        writer
            .write_entry(make_entry())
            .expect("the file a rotation created is the file at the path");
        writer
            .verify_tip_anchor()
            .expect("and the acquisition check agrees");
        assert_eq!(stored_value(&store), tip_of(&path).to_keyring_value());
    }

    /// A rotation that failed after the rename reports the partial rotation, not
    /// a replacement.
    ///
    /// Both leave the handle on a file the path no longer names, and they need
    /// different things looked at: a partial rotation is a directory state an
    /// operator repairs by hand, and `audit reanchor` refuses it anyway.
    #[test]
    fn a_failed_rotation_reports_the_partial_rotation_not_a_replacement() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();

        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        ROTATION_CREATE_FAILURE_PATHS
            .lock()
            .unwrap()
            .push(path.clone());
        let err = writer
            .write_entry(make_entry())
            .expect_err("the forced post-rename create failure must be surfaced");
        assert_partial_rotation(&err, io::ErrorKind::Other);
        let detail = err.to_string();

        let err = writer
            .verify_tip_anchor()
            .expect_err("the acquisition check must refuse too");
        assert_eq!(
            err.to_string(),
            detail,
            "a half-finished rotation is not a replacement"
        );
    }

    /// While an evicted writer is still referenced, the registry answers the
    /// replacement rather than the sidecar lock the evicted writer still holds,
    /// and the holder's own next append refuses.
    ///
    /// Removing the entry outright would make the next acquisition open the path
    /// and collide with a lock this very process holds, which reports
    /// `audit.writer_locked` and tells the operator to stop a server that is the
    /// one asking: the wrong instruction at the moment a log has been replaced.
    #[test]
    fn an_evicted_writer_still_referenced_answers_the_replacement_not_the_lock() {
        let dir = TempDir::new().unwrap();
        let profile = format!("reg-tombstone-{}", uuid::Uuid::new_v4().simple());
        let path = dir.path().join(format!("{profile}.jsonl"));
        let store: Arc<dyn TipAnchorStore> = Arc::new(InMemoryTipAnchorStore::new());
        let key = Zeroizing::new([0x5c_u8; 32]);
        let acquire = || {
            AuditWriterRegistry::get_or_open_keyed(
                &profile,
                &path,
                KeyedAuditAccess::new(key.clone(), Arc::clone(&store)),
            )
        };

        let held = acquire().unwrap();
        held.lock().unwrap().write_entry(make_entry()).unwrap();
        let anchored_bytes = fs::read(&path).unwrap();

        let replacement = dir.path().join("replacement.jsonl");
        fs::write(&replacement, &anchored_bytes).unwrap();
        fs::rename(&replacement, &path).unwrap();

        let err = acquire().expect_err("the replacement must refuse and evict");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_REPLACED_REASON
            ),
            "expected the replaced-underneath-the-writer refusal, got {err:?}"
        );

        // `held` is still alive, so the evicted writer's sidecar lock is too.
        let err = acquire().expect_err("a later acquisition must still refuse");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_REPLACED_REASON
            ),
            "the tombstone must answer the replacement, not the lock, got {err:?}"
        );

        let err = held
            .lock()
            .unwrap()
            .write_entry(make_entry())
            .expect_err("the holder's own append must refuse");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_REPLACED_REASON
            ),
            "an evicted writer must be latched for its holder too, got {err:?}"
        );
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            anchored_bytes.len() as u64,
            "nothing may be appended at the path"
        );

        // Once nothing references the evicted writer the path is opened again,
        // and refused, because the refused append anchored the row the wallet
        // owed and no file at this path holds it.
        drop(held);
        let err = acquire().expect_err("the owed row must outlive the evicted writer");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. }
                    if *reason == "file is shorter than the anchor"
            ),
            "expected a rollback refusal against the owed anchor, got {err:?}"
        );
    }

    /// An in-place truncation landing between an acquisition and its append is
    /// refused, durably, rather than appended onto.
    ///
    /// The file keeps its identity, so only its length says what happened. The
    /// row would otherwise be written at the shortened end, chained off a tip the
    /// file no longer holds, and the anchor would advance over the splice.
    #[test]
    fn an_append_after_the_log_is_truncated_in_place_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let two_rows = fs::metadata(&path).unwrap().len();

        // Same inode, fewer bytes.
        let one_row = fs::read(&path).unwrap();
        let first_line_end = one_row.iter().position(|&b| b == b'\n').unwrap() + 1;
        fs::write(&path, &one_row[..first_line_end]).unwrap();

        let err = writer
            .write_entry(make_entry())
            .expect_err("an append onto a truncated log must refuse");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. }
                    if *reason == LOG_TRUNCATED_REASON
            ),
            "expected the truncated-under-the-writer refusal, got {err:?}"
        );
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            first_line_end as u64,
            "the refused append must write nothing"
        );

        let owed = store.peek().expect("the refused row must be anchored");
        assert_eq!(owed.entry_count, 3, "the anchor must name the refused row");
        assert!(
            owed.end_offset > two_rows,
            "the anchored offset must lie past where the untruncated file ended"
        );
        drop(writer);
        assert!(
            open_anchored(&path, &store).is_err(),
            "the refusal must outlive the writer that made it"
        );
    }

    fn assert_append_after_foreign_bytes_refuses(bytes: &[u8]) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let original = fs::read(&path).unwrap();
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
        let grown = fs::read(&path).unwrap();
        assert_eq!(grown.len(), original.len() + bytes.len());
        for _ in 0..2 {
            let err = writer.write_entry(make_entry()).unwrap_err();
            assert!(matches!(err, WriterError::TipAnchorMismatch { reason, .. }
                if reason == LOG_GREW_REASON));
            assert_eq!(writer.log_diverged, Some(LOG_GREW_REASON));
            assert_eq!(
                fs::read(&path).unwrap(),
                grown,
                "the refused row writes no bytes"
            );
        }
    }

    #[test]
    fn an_append_after_foreign_growth_refuses() {
        let (line, _) = serialised_entry_line(ZERO_BLOCK_HASH);
        assert_append_after_foreign_bytes_refuses(&line);
    }

    #[test]
    fn an_append_after_a_foreign_torn_prefix_refuses() {
        assert_append_after_foreign_bytes_refuses(b"{\"foreign\":");
    }

    /// A full `write_all` whose `sync_data` fails leaves a line the writer's
    /// state does not account for; the next append refuses on the growth. The row
    /// it owed is in no file, so the anchor names it and the next open refuses.
    #[test]
    fn an_append_after_a_failed_sync_refuses() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let before = fs::read(&path).unwrap();
        writer.set_fail_sync_after_entry_write(true);
        assert!(writer.write_entry(make_entry()).is_err());
        writer.set_fail_sync_after_entry_write(false);
        let written = fs::read(&path).unwrap();
        assert!(written.len() > before.len() && written.ends_with(b"\n"));
        let err = writer.write_entry(make_entry()).unwrap_err();
        assert!(matches!(err, WriterError::TipAnchorMismatch { reason, .. }
            if reason == LOG_GREW_REASON));
        assert_eq!(writer.log_diverged, Some(LOG_GREW_REASON));
        assert_eq!(
            fs::read(&path).unwrap(),
            written,
            "the refused row writes no bytes"
        );
        drop(writer);
        let err = open_anchored(&path, &store).unwrap_err();
        assert!(
            matches!(err, WriterError::TipAnchorMismatch { .. }),
            "{err:?}"
        );
    }

    /// An in-place overwrite that keeps the file's length is refused too.
    ///
    /// Identity and length both still agree; the entry at the writer's own end
    /// offset is the only thing left that can tell the file apart from the one it
    /// wrote.
    #[test]
    fn an_append_after_the_log_is_overwritten_at_the_same_length_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let original = fs::read(&path).unwrap();

        // A different chain of the same byte length at the same inode: the
        // writer's own bytes with one byte of a quoted field name changed.
        let mut forged = original.clone();
        let idx = forged
            .windows(2)
            .position(|w| w == b"\"r")
            .expect("the row carries a quoted field to alter");
        forged[idx + 1] = b'R';
        assert_eq!(forged.len(), original.len());
        fs::write(&path, &forged).unwrap();

        let err = writer
            .write_entry(make_entry())
            .expect_err("an append onto an overwritten log must refuse");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. }
                    if *reason == LOG_TIP_REWRITTEN_REASON
            ),
            "expected the rewritten-tip refusal, got {err:?}"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            forged,
            "the refused append must write nothing"
        );
        assert_eq!(
            store
                .peek()
                .expect("the refused row must be anchored")
                .entry_count,
            2,
            "the anchor must name the refused row"
        );
    }

    /// Returns `true` when `signature` takes an anchor store the caller cannot
    /// omit.
    ///
    /// An optional store is not an exemption: a keyed writer constructed with
    /// `None` writes rows no anchor covers, which is the whole condition this
    /// scan exists to prevent. The check looks for an `Option<` within the
    /// parameter that names the store, so `Option<Arc<dyn TipAnchorStore>>`
    /// and `Option<&dyn TipAnchorStore>` both read as optional.
    fn takes_a_required_anchor_store(signature: &str) -> bool {
        let mut required = false;
        for (idx, _) in signature.match_indices("TipAnchorStore") {
            let window_start = signature[..idx]
                .rfind([',', '('])
                .map_or(0, |offset| offset + 1);
            if signature[window_start..idx].contains("Option<") {
                continue;
            }
            required = true;
        }
        required
    }

    /// Every `pub`, `pub(crate)`, or `pub(super)` `fn open*` declaration in
    /// `source` that takes a chain-root key without an anchor handle, excluding
    /// declarations behind `#[cfg(any(test, feature = "test-helpers"))]` and
    /// private helpers not reachable outside this module.
    fn keyed_constructors_without_an_anchor(source: &str) -> Vec<String> {
        let mut offenders = Vec::new();
        for (idx, _) in source.match_indices("fn open") {
            let line_start = source[..idx].rfind('\n').map_or(0, |nl| nl + 1);
            // Only a declaration at the head of its line, so call sites and
            // prose mentioning `fn open` are not scanned. A declaration with no
            // visibility keyword is the shared private implementation every
            // public entry point funnels through; it cannot be reached by a
            // caller holding `AuditWriter`, which is the reach this scan is
            // about.
            let prefix: Vec<&str> = source[line_start..idx].split_whitespace().collect();
            let visible = prefix
                .iter()
                .any(|word| matches!(*word, "pub" | "pub(crate)" | "pub(super)"));
            let well_formed = prefix.iter().all(|word| {
                matches!(
                    *word,
                    "pub" | "pub(crate)" | "pub(super)" | "const" | "async" | "unsafe"
                )
            });
            if !visible || !well_formed {
                continue;
            }
            let end = source[idx..]
                .find('{')
                .map_or(source.len(), |offset| idx + offset);
            let signature = &source[idx..end];
            if !signature.contains("Zeroizing<[u8; 32]>")
                || signature.contains("KeyedAuditAccess")
                || takes_a_required_anchor_store(signature)
            {
                continue;
            }
            if source[..line_start]
                .trim_end()
                .ends_with("#[cfg(any(test, feature = \"test-helpers\"))]")
            {
                continue;
            }
            offenders.push(format!(
                "line {}: {}",
                source[..idx].lines().count(),
                signature.replace('\n', " ")
            ));
        }
        offenders
    }

    /// No writer CONSTRUCTOR takes a chain-root key without an anchor store.
    ///
    /// Closing the registry's entry points alone leaves the hole open one level
    /// down: a caller that reaches `AuditWriter` directly could still open a
    /// keyed writer whose rows the anchor never covers, which is exactly the
    /// class of rows an attacker wants to remove. [`KeyedAuditAccess`] pairs the
    /// key and the store inseparably, and the anchored constructors take the
    /// store as a required argument. The one exemption is the test seam, which
    /// carries a `cfg` gate that keeps it out of every shipped binary.
    ///
    /// The scan is exercised against a synthetic offender first, so a predicate
    /// that stopped recognising the shape fails here rather than passing
    /// vacuously over a production half that grew one.
    #[test]
    fn no_writer_constructor_takes_a_key_without_an_anchor_handle() {
        let public_offender = "    pub fn open(\n        path: PathBuf,\n        \
             hmac_key: Option<Zeroizing<[u8; 32]>>,\n    ) -> Result<Self, WriterError> {";
        assert_eq!(
            keyed_constructors_without_an_anchor(public_offender).len(),
            1,
            "the scan must flag a public constructor taking a bare key"
        );
        let crate_visible_offender = "    pub(crate) fn open_keyed(\n        path: PathBuf,\n        \
             hmac_key: Zeroizing<[u8; 32]>,\n    ) -> Result<Self, WriterError> {";
        assert_eq!(
            keyed_constructors_without_an_anchor(crate_visible_offender).len(),
            1,
            "visibility must not exempt a constructor from the scan"
        );
        let optional_store_offender = "    pub fn open_keyed(\n        path: PathBuf,\n        \
             hmac_key: Zeroizing<[u8; 32]>,\n        anchor: Option<Arc<dyn TipAnchorStore>>,\n\
                 ) -> Result<Self, WriterError> {";
        assert_eq!(
            keyed_constructors_without_an_anchor(optional_store_offender).len(),
            1,
            "an anchor store the caller may omit is not an exemption: a keyed writer \
             constructed with None writes rows no anchor covers"
        );
        let private_helper = "    fn open_inner(\n        path: PathBuf,\n        \
             hmac_key: Option<Zeroizing<[u8; 32]>>,\n        anchor: Option<Arc<dyn TipAnchorStore>>,\n\
                 ) -> Result<Self, WriterError> {";
        assert!(
            keyed_constructors_without_an_anchor(private_helper).is_empty(),
            "the shared private implementation every public entry point funnels through is \
             not reachable by a caller holding AuditWriter"
        );
        let required_store = "    pub fn open_keyed(\n        path: PathBuf,\n        \
             hmac_key: Zeroizing<[u8; 32]>,\n        anchor: &dyn TipAnchorStore,\n\
                 ) -> Result<Self, WriterError> {";
        assert!(
            keyed_constructors_without_an_anchor(required_store).is_empty(),
            "a required anchor store is the exemption the scan is written around"
        );

        let gated = format!("    #[cfg(any(test, feature = \"test-helpers\"))]\n{public_offender}");
        assert!(
            keyed_constructors_without_an_anchor(&gated).is_empty(),
            "a cfg-gated test seam is the one exemption"
        );

        let production = production_source();
        assert!(
            production.contains("pub fn open("),
            "the scan must see the production half of this file"
        );
        let offenders = keyed_constructors_without_an_anchor(&production);
        assert!(
            offenders.is_empty(),
            "a keyed writer must not be constructible without an anchor \
             handle:\n{}",
            offenders.join("\n")
        );
    }

    /// No replay site may hardcode the zero block as its seed.
    ///
    /// The zero block is correct only for the first file of a chain. Every
    /// replay goes through `AuditWriter::chain_seed` / `initial_chain_seed`,
    /// which is the one place that decides between the zero block and the
    /// cross-file bridge; a call that names `ZERO_BLOCK_HASH` directly is the
    /// defect this pins, and it is invisible to any test that never rotates.
    #[test]
    fn no_replay_site_hardcodes_the_zero_block_seed() {
        let production = production_source();
        assert!(
            production.contains("fn initial_chain_seed"),
            "the scan must see the production half of this file"
        );

        let mut offenders = Vec::new();
        for (idx, _) in production.match_indices("read_and_verify_entry_chain(") {
            let call = &production[idx..];
            let end = call.find(")?").unwrap_or(call.len().min(240));
            let call = &call[..end];
            if call.contains("ZERO_BLOCK_HASH") {
                let line = production[..idx].lines().count();
                offenders.push(format!("line {line}: {}", call.replace('\n', " ")));
            }
        }
        assert!(
            offenders.is_empty(),
            "replay sites must seed through chain_seed()/initial_chain_seed, \
             never the zero block directly:\n{}",
            offenders.join("\n")
        );
    }

    /// Runs the verifier's chain walk and reports whether it passes.
    fn verify_log_is_clean(path: &Path) -> bool {
        crate::audit_log::verify::verify_log(path, None).is_ok()
    }

    /// A log replaced underneath the writer AND grown past the rotation
    /// threshold refuses, and archives nothing.
    ///
    /// The identity check runs before the rotation decision, which is the one
    /// moment the handle and the path are legitimately allowed to diverge.
    /// Reversing the two would rename a file the writer never verified into an
    /// archive and start a fresh chain on top of it, turning a substituted log
    /// into a rotation the chain walk accepts.
    #[test]
    fn a_replaced_log_over_the_rotation_threshold_refuses_and_archives_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());

        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let anchored_bytes = fs::read(&path).unwrap();

        // A replacement that is both a different file and over the threshold.
        let replacement = dir.path().join("replacement.jsonl");
        let mut padded = anchored_bytes.clone();
        padded.resize(
            usize::try_from(crate::audit_log::rotation::ROTATION_THRESHOLD_BYTES).unwrap() + 1,
            b'\n',
        );
        fs::write(&replacement, &padded).unwrap();
        fs::rename(&replacement, &path).unwrap();

        let err = writer
            .write_entry(make_entry())
            .expect_err("a replaced log must refuse before anything is archived");
        assert!(
            matches!(
                &err,
                WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_REPLACED_REASON
            ),
            "the refusal must name the replacement, not the size: {err:?}"
        );

        let archives = rotated_archives_newest_first(&path);
        assert!(
            archives.is_empty(),
            "a refused append must archive nothing: {archives:?}"
        );
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            padded.len() as u64,
            "the file at the path is untouched by the refusal"
        );
    }

    // ── verified tip facts ──────────────────────────────────────────────

    fn tip_hash_bytes(anchor: &TipAnchor) -> [u8; 32] {
        decode_hash(&anchor.tip_hash).unwrap()
    }

    #[test]
    fn the_facts_of_a_current_anchor_name_the_tip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();
        let facts = writer.verified_tip_facts().unwrap();
        let tip = tip_of(&path);
        assert_eq!(
            facts,
            VerifiedTipFacts {
                segment_start_hash: decode_hash(ZERO_BLOCK_HASH).unwrap(),
                // The boundary row the open appended, then the two rows.
                entry_count: 3,
                tip_hash: tip_hash_bytes(&tip),
                log_path_sha256: super::super::tip_anchor::log_path_sha256(&path),
                anchor_covers_tip: true,
                entry_tags_in_force: true,
            }
        );
    }

    /// A writer without the audit key leaves an empty log empty, and its
    /// facts cover that log at count zero.
    #[test]
    fn an_empty_genesis_is_covered_at_count_zero() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_anchored(&path, &store).unwrap();
        let facts = writer.verified_tip_facts().unwrap();
        assert_eq!(facts.entry_count, 0);
        assert!(facts.anchor_covers_tip);
        assert_eq!(facts.tip_hash, decode_hash(&writer.last_hash).unwrap());
    }

    #[test]
    fn an_empty_rotation_file_is_covered_by_its_handoff() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_anchored(&path, &store).unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.force_rotate_for_test().unwrap();
        let handoff = tip_of(&rotated_archives_newest_first(&path).remove(0));
        let facts = writer.verified_tip_facts().unwrap();
        assert_eq!(facts.entry_count, 0, "a rotation resets the count");
        assert!(facts.anchor_covers_tip);
        assert_eq!(facts.tip_hash, tip_hash_bytes(&handoff));
    }

    #[test]
    fn an_owed_anchor_write_is_repaired_before_the_facts() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        store.fail_next_writes(2);
        writer.write_entry(make_entry()).unwrap();
        assert!(writer.anchor_behind());
        let facts = writer.verified_tip_facts().unwrap();
        assert!(facts.anchor_covers_tip);
        assert_eq!(facts.entry_count, 2, "the boundary row, then the row");
        assert_eq!(store.peek(), Some(tip_of(&path)));
    }

    #[test]
    fn a_persistent_anchor_write_failure_refuses_the_facts() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        store.fail_next_writes(usize::MAX);
        writer.write_entry(make_entry()).unwrap();
        assert!(matches!(
            writer.verified_tip_facts(),
            Err(WriterError::TipAnchorStore(_))
        ));
        store.fail_next_writes(0);
        let facts = writer.verified_tip_facts().unwrap();
        assert!(facts.anchor_covers_tip);
        assert_eq!(facts.entry_count, 3, "the boundary row, then the two rows");
    }

    #[test]
    fn a_drained_row_whose_anchor_write_failed_is_retried_before_the_facts() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        super::super::outbox::AuditOutbox::for_log(&path, store.clone())
            .append(&consent_row("queued"))
            .unwrap();
        // The drained append and its immediate retry both fail; the write the
        // facts owe the anchor succeeds.
        store.fail_next_writes(2);
        let facts = writer.verified_tip_facts().unwrap();
        assert!(facts.anchor_covers_tip);
        assert_eq!(
            facts.entry_count, 3,
            "the boundary, the row, the drained row"
        );
        assert_eq!(store.peek(), Some(tip_of(&path)));
    }

    #[test]
    fn a_drain_whose_anchor_stays_behind_is_reported_as_a_lag() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        super::super::outbox::AuditOutbox::for_log(&path, store.clone())
            .append(&consent_row("queued"))
            .unwrap();
        store.fail_next_writes(usize::MAX);
        let facts = writer.verified_tip_facts().unwrap();
        assert!(
            !facts.anchor_covers_tip,
            "the durable anchor names the row before the drained one"
        );
        assert_eq!(facts.entry_count, 3);
        store.fail_next_writes(0);
        assert!(writer.verified_tip_facts().unwrap().anchor_covers_tip);
    }

    #[test]
    fn an_unreadable_anchor_refuses_the_facts() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        store.set_failing(true);
        assert!(writer.verified_tip_facts().is_err());
        store.set_failing(false);
        assert!(writer.verified_tip_facts().unwrap().anchor_covers_tip);
    }

    #[test]
    fn the_count_is_taken_after_the_outbox_drains() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        let outbox = super::super::outbox::AuditOutbox::for_log(&path, store.clone());
        for request_id in ["queued-1", "queued-2"] {
            outbox.append(&consent_row(request_id)).unwrap();
        }
        let facts = writer.verified_tip_facts().unwrap();
        assert_eq!(
            facts.entry_count, 4,
            "the boundary, the row, two drained rows"
        );
        assert!(facts.anchor_covers_tip);
        assert_eq!(facts.tip_hash, tip_hash_bytes(&tip_of(&path)));
        assert_eq!(fs::metadata(outbox.path()).unwrap().len(), 0);
    }

    #[test]
    fn a_writer_without_a_checked_anchor_has_no_facts() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("test.jsonl");
        let mut unanchored = open_no_key(path.clone());
        assert!(matches!(
            unanchored.verified_tip_facts(),
            Err(WriterError::TipAnchorUnavailable)
        ));
        drop(unanchored);
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut repair = AuditWriter::open_for_reanchor(
            path.clone(),
            None,
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
        )
        .unwrap();
        assert!(matches!(
            repair.verified_tip_facts(),
            Err(WriterError::TipAnchorUnavailable)
        ));
        drop(repair);
        drop(open_keyed_anchored(&path, &store));

        let mut rotation = AuditWriter::open_for_key_rotation(
            path.clone(),
            Some(Zeroizing::new(PRUNE_TEST_KEY)),
            store.clone(),
            BindingHistory::NotRecorded,
        )
        .unwrap();
        assert!(matches!(
            rotation.verified_tip_facts(),
            Err(WriterError::TipAnchorUnavailable)
        ));
        drop(rotation);

        let mut binding = AuditWriter::open_for_carrier_binding(
            path.clone(),
            keyed_access(PRUNE_TEST_KEY, &store),
        )
        .unwrap();
        assert!(matches!(
            binding.verified_tip_facts(),
            Err(WriterError::TipAnchorUnavailable)
        ));
        drop(binding);

        let mut acknowledgement = AuditWriter::open_for_outbox_acknowledgement(
            path,
            Some(Zeroizing::new(PRUNE_TEST_KEY)),
            store,
            BindingHistory::NotRecorded,
        )
        .unwrap();
        assert!(matches!(
            acknowledgement.verified_tip_facts(),
            Err(WriterError::TipAnchorUnavailable)
        ));
    }

    #[test]
    fn the_writer_carries_its_anchor_store() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let writer = keyed_anchor_writer(&path, &store);
        let anchor = Arc::clone(&store) as Arc<dyn TipAnchorStore>;
        assert!(Arc::ptr_eq(writer.tip_anchor_store().unwrap(), &anchor));
    }

    #[test]
    fn rotation_changes_the_verified_segment_and_reopen_preserves_it() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = keyed_anchor_writer(&path, &store);
        let genesis = writer.verified_tip_facts().unwrap();
        writer.write_entry(make_entry()).unwrap();
        let before = writer.verified_tip_facts().unwrap();
        assert_eq!(genesis.segment_start_hash, before.segment_start_hash);
        writer.force_rotate_for_test().unwrap();
        let rotated = writer.verified_tip_facts().unwrap();
        assert_ne!(rotated.segment_start_hash, before.segment_start_hash);
        assert_eq!(rotated.segment_start_hash, rotated.tip_hash);
        assert_eq!(rotated.entry_count, 0);
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(
            writer.verified_tip_facts().unwrap().segment_start_hash,
            rotated.segment_start_hash
        );
        drop(writer);
        let mut reopened = keyed_anchor_writer(&path, &store);
        assert_eq!(
            reopened.verified_tip_facts().unwrap().segment_start_hash,
            rotated.segment_start_hash
        );
    }

    // ── entry tags ──────────────────────────────────────────────────────

    /// A second audit key, for rows tagged under a key the log was not
    /// written under.
    const OTHER_TEST_KEY: [u8; 32] = [0x71; 32];

    /// Every entry of `file` with its chain hash, oldest first.
    fn hashed_rows(file: &Path) -> Vec<(AuditEntry, String)> {
        fs::read_to_string(file)
            .unwrap()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let entry: AuditEntry = serde_json::from_str(line).unwrap();
                let hash = compute_entry_hash_streamed(&entry, &entry.previous_entry_hash).unwrap();
                (entry, hash)
            })
            .collect()
    }

    /// The tag check of every entry of `file` under `key`.
    fn tag_checks(file: &Path, key: &[u8; 32]) -> Vec<EntryTagCheck> {
        let key = derive_entry_tag_key(key);
        hashed_rows(file)
            .iter()
            .map(|(entry, hash)| check_entry_tag(&key, hash, entry.entry_tag.as_deref()))
            .collect()
    }

    /// The `kind` wire tag of every entry of `file`, oldest first.
    fn kinds(file: &Path) -> Vec<String> {
        fs::read_to_string(file)
            .unwrap()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let value: serde_json::Value = serde_json::from_str(line).unwrap();
                value["kind"].as_str().unwrap().to_owned()
            })
            .collect()
    }

    /// Appends an untagged forged row chained from the tip of `path`.
    fn forge_untagged(path: &Path) -> String {
        crate::audit_log::test_helpers::append_forged_entry(path, make_entry(), |_| None)
    }

    fn keyed_access(key: [u8; 32], store: &Arc<InMemoryTipAnchorStore>) -> KeyedAuditAccess {
        KeyedAuditAccess::new(
            Zeroizing::new(key),
            Arc::clone(store) as Arc<dyn TipAnchorStore>,
        )
    }

    /// Keyed writers tag every row they write, the rotation handoff included,
    /// and a handoff written with tags in force carries `entry_tags`. An
    /// unkeyed writer's handoff carries neither field.
    #[test]
    fn every_keyed_row_and_handoff_is_tagged() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.force_rotate_for_test().unwrap();
        writer.write_entry(make_entry()).unwrap();
        drop(writer);

        let archive = rotated_archives_newest_first(&path).remove(0);
        for file in [&archive, &path] {
            let checks = tag_checks(file, &PRUNE_TEST_KEY);
            assert!(!checks.is_empty());
            assert!(
                checks.iter().all(|check| *check == EntryTagCheck::Valid),
                "{checks:?}"
            );
        }
        let (handoff, _) = hashed_rows(&archive).pop().unwrap();
        assert!(matches!(
            handoff.event_kind,
            EventKind::AuditRotationHandoff {
                entry_tags: true,
                ..
            }
        ));

        let unkeyed = dir.path().join("unkeyed.jsonl");
        let mut writer = open_anchored(&unkeyed, &Arc::new(InMemoryTipAnchorStore::new())).unwrap();
        writer.write_entry(make_entry()).unwrap();
        writer.force_rotate_for_test().unwrap();
        drop(writer);
        let archive = rotated_archives_newest_first(&unkeyed).remove(0);
        let content = fs::read_to_string(&archive).unwrap();
        let handoff: serde_json::Value =
            serde_json::from_str(content.lines().last().unwrap()).unwrap();
        assert_eq!(handoff["kind"], "audit_rotation_handoff");
        assert!(handoff.get("entry_tags").is_none(), "{handoff}");
        assert!(handoff.get("entry_tag").is_none(), "{handoff}");
    }

    /// The anchor of the row a refused append owed ends where the tagged row
    /// would have ended.
    #[test]
    fn the_owed_row_anchor_offset_includes_the_tag() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        let end = writer.end_offset;
        let row = row_of_len(&writer, 1000);
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"\n")
            .unwrap();
        let err = writer.write_entry(row).unwrap_err();
        assert!(
            matches!(&err, WriterError::TipAnchorMismatch { reason, .. } if *reason == LOG_GREW_REASON),
            "{err:?}"
        );
        assert_eq!(store.peek().unwrap().end_offset, end + 1000);
    }

    /// The size measure carries the tag: a row under the cap without its tag
    /// and over it with one refuses before the rotation it was due for, and
    /// changes nothing. A writer without the key appends the same row.
    #[test]
    fn a_row_at_the_cap_with_its_tag_refuses() {
        let dir = TempDir::new().unwrap();
        let unkeyed_dir = TempDir::new().unwrap();
        let unkeyed = unkeyed_dir.path().join("unkeyed.jsonl");
        let mut plain = open_no_key(unkeyed.clone());
        plain.write_entry(make_entry()).unwrap();
        let row = row_of_len(&plain, MAX_ROW_BYTES - 10);

        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        let before = directory_snapshot(&path);
        let anchor = stored_value(&store);
        let err = writer.write_entry(row.clone()).unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::RowTooLarge { bytes, cap: MAX_ROW_BYTES }
                    if bytes == MAX_ROW_BYTES - 10 + 86
            ),
            "{err:?}"
        );
        assert_eq!(directory_snapshot(&path), before, "nothing changed");
        assert_eq!(stored_value(&store), anchor);

        let unkeyed_before = fs::metadata(&unkeyed).unwrap().len();
        plain.write_entry(row).unwrap();
        assert_eq!(
            fs::metadata(&unkeyed).unwrap().len(),
            unkeyed_before + MAX_ROW_BYTES - 10
        );
    }

    /// The first keyed open of a log anchored at three entries, with two
    /// appended past the anchor, appends the boundary row with those counts,
    /// tagged. A second open appends none, and `audit verify` reports the
    /// absorbed rows.
    #[test]
    fn the_first_keyed_open_appends_the_boundary_with_counts() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        {
            let mut writer = open_anchored(&path, &store).unwrap();
            for _ in 0..3 {
                writer.write_entry(make_entry()).unwrap();
            }
        }
        assert_eq!(store.peek().unwrap().entry_count, 3);
        {
            let mut writer = open_no_key(path.clone());
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }

        drop(open_keyed_anchored(&path, &store));
        let rows = hashed_rows(&path);
        assert_eq!(rows.len(), 6);
        let (boundary, hash) = rows.last().unwrap();
        assert!(
            matches!(
                boundary.event_kind,
                EventKind::AuditEntryTagsStarted {
                    anchored_count: 3,
                    absorbed_count: 2
                }
            ),
            "{:?}",
            boundary.event_kind
        );
        assert_eq!(boundary.tool, "audit.entry_tags_started");
        assert_eq!(
            check_entry_tag(
                &derive_entry_tag_key(&PRUNE_TEST_KEY),
                hash,
                boundary.entry_tag.as_deref()
            ),
            EntryTagCheck::Valid
        );

        let bytes = fs::read(&path).unwrap();
        drop(open_keyed_anchored(&path, &store));
        assert_eq!(fs::read(&path).unwrap(), bytes, "no second boundary row");

        let ok = super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.entry_tags_verified);
        assert!(
            ok.warnings
                .contains(&super::super::verify::VerifyWarning::EntryTagsAbsorbed {
                    file: "audit.jsonl".to_owned(),
                    line: 6,
                    anchored_count: 3,
                    absorbed_count: 2,
                })
        );
    }

    /// Once tags are in force, a chained row without a tag past the anchored
    /// tip refuses both the open and a registry cache hit, and the anchor
    /// stays where it was.
    #[test]
    fn a_keyed_reopen_refuses_a_forged_tail_and_keeps_the_anchor() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        {
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
        }
        forge_untagged(&path);
        let anchor = store.peek();
        let err = AuditWriter::open(path.clone(), Some(keyed_access(PRUNE_TEST_KEY, &store)))
            .unwrap_err();
        assert!(
            matches!(&err, WriterError::TipAnchorMismatch { reason, .. }
                if reason.starts_with("unauthenticated_tail")),
            "{err:?}"
        );
        assert_eq!(store.peek(), anchor, "the anchor is unchanged");

        let cached = dir.path().join("cached.jsonl");
        let cached_store = Arc::new(InMemoryTipAnchorStore::new());
        let profile = "entry-tags-cache-hit-forged-tail";
        let handle = AuditWriterRegistry::get_or_open_keyed(
            profile,
            &cached,
            keyed_access(PRUNE_TEST_KEY, &cached_store),
        )
        .unwrap();
        handle.lock().unwrap().write_entry(make_entry()).unwrap();
        forge_untagged(&cached);
        let anchor = cached_store.peek();
        let err = AuditWriterRegistry::get_or_open_keyed(
            profile,
            &cached,
            keyed_access(PRUNE_TEST_KEY, &cached_store),
        )
        .unwrap_err();
        assert!(
            matches!(&err, WriterError::TipAnchorMismatch { reason, .. }
                if reason.starts_with("unauthenticated_tail")),
            "{err:?}"
        );
        assert_eq!(cached_store.peek(), anchor, "the anchor is unchanged");
        AuditWriterRegistry::remove_for_test(profile);
    }

    /// The row right after the boundary refuses the open, untagged or tagged
    /// under another key.
    #[test]
    fn an_untagged_row_after_the_boundary_refuses() {
        for tagged_under_other_key in [false, true] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            drop(open_keyed_anchored(&path, &store));
            assert_eq!(kinds(&path), ["audit_entry_tags_started"]);
            crate::audit_log::test_helpers::append_forged_entry(&path, make_entry(), |hash| {
                tagged_under_other_key
                    .then(|| crate::audit_log::test_helpers::entry_tag_under(&OTHER_TEST_KEY, hash))
            });
            let err = AuditWriter::open(path.clone(), Some(keyed_access(PRUNE_TEST_KEY, &store)))
                .unwrap_err();
            assert!(
                matches!(&err, WriterError::TipAnchorMismatch { reason, .. }
                    if *reason == LOG_UNAUTHENTICATED_TAIL_REASON),
                "{tagged_under_other_key}: {err:?}"
            );
        }
    }

    /// An earlier row's body and tag, chained again onto the tip, refuse: the
    /// tag covers the row's chain hash, which names its predecessor.
    #[test]
    fn a_genuine_tagged_row_replayed_at_the_tip_refuses() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        {
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        let (genuine, _) = hashed_rows(&path).remove(1);
        let tag = genuine.entry_tag.clone();
        assert!(tag.is_some());
        crate::audit_log::test_helpers::append_forged_entry(&path, genuine, |_| tag);
        let err = AuditWriter::open(path.clone(), Some(keyed_access(PRUNE_TEST_KEY, &store)))
            .unwrap_err();
        assert!(
            matches!(&err, WriterError::TipAnchorMismatch { reason, .. }
                if *reason == LOG_UNAUTHENTICATED_TAIL_REASON),
            "{err:?}"
        );
    }

    /// A row a keyed writer appended in the crash window before its anchor
    /// write carries its tag, so the next open absorbs it and anchors it.
    #[test]
    fn a_tagged_row_in_the_crash_window_is_absorbed() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        {
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
            writer.set_skip_tip_anchor_write(true);
            writer.write_entry(make_entry()).unwrap();
        }
        assert_ne!(store.peek(), Some(tip_of(&path)));
        drop(open_keyed_anchored(&path, &store));
        assert_eq!(store.peek(), Some(tip_of(&path)));
    }

    /// The evidence refusal keeps its own code and names only its reason.
    #[test]
    fn evidence_unusable_maps_to_its_code() {
        for reason in ["owner rollback", "evidence image without owner", "head"] {
            let error = WriterError::OutboxEvidenceUnusable { reason };
            let refusal = audit_writer_refusal("fixture", &error);
            assert_eq!(refusal.code(), "audit.outbox_evidence_unusable");
            assert_eq!(
                refusal.to_string(),
                format!(
                    "audit.outbox_evidence_unusable: the consent evidence files do not match the \
                     trusted owner state ({reason}); nothing was changed"
                )
            );
        }
    }

    /// An open without the key refuses a log with a chain-root sidecar, an
    /// `audit_tip_anchored` row, or the boundary row, and a zero-config log
    /// keeps its unkeyed appends.
    #[test]
    fn an_unkeyed_open_refuses_a_keyed_log() {
        let refuses = |path: &Path| {
            let err = AuditWriter::open(path.to_path_buf(), None).unwrap_err();
            assert!(
                matches!(err, WriterError::KeyedLogNeedsKey { .. }),
                "{err:?}"
            );
            assert!(
                err.to_string().starts_with("audit.chain_key_unavailable:"),
                "{err}"
            );
            let refusal = audit_writer_refusal("fixture", &err);
            assert_eq!(refusal.code(), "audit.chain_key_unavailable");
        };
        let dir = TempDir::new().unwrap();

        let with_sidecar = dir.path().join("sidecar").join("audit.jsonl");
        open_no_key(with_sidecar.clone())
            .write_entry(make_entry())
            .unwrap();
        fs::write(hmac_sidecar_path(&with_sidecar), b"sha256:00").unwrap();
        refuses(&with_sidecar);

        let anchored = dir.path().join("anchored").join("audit.jsonl");
        open_no_key(anchored.clone())
            .write_entry(make_entry())
            .unwrap();
        drop(open_anchored(&anchored, &Arc::new(InMemoryTipAnchorStore::new())).unwrap());
        assert_eq!(count_tip_anchored_rows(&anchored, "adopted"), 1);
        refuses(&anchored);

        let tagged = dir.path().join("tagged").join("audit.jsonl");
        drop(open_keyed_anchored(
            &tagged,
            &Arc::new(InMemoryTipAnchorStore::new()),
        ));
        refuses(&tagged);

        let zero_config = dir.path().join("plain").join("audit.jsonl");
        open_no_key(zero_config.clone())
            .write_entry(make_entry())
            .unwrap();
        let mut reopened = open_no_key(zero_config.clone());
        reopened.write_entry(make_entry()).unwrap();
        assert_eq!(tip_of(&zero_config).entry_count, 2);
    }

    /// An anchored open without the key refuses a log under entry tags and
    /// opens a log no keyed writer reached.
    #[test]
    fn a_keyless_anchored_open_refuses_a_tagged_log() {
        let dir = TempDir::new().unwrap();
        let tagged = dir.path().join("tagged").join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        drop(open_keyed_anchored(&tagged, &store));
        let err = open_anchored(&tagged, &store).unwrap_err();
        assert!(
            matches!(err, WriterError::KeyedLogNeedsKey { .. }),
            "{err:?}"
        );

        let legacy = dir.path().join("legacy").join("audit.jsonl");
        open_no_key(legacy.clone())
            .write_entry(make_entry())
            .unwrap();
        let mut writer = open_anchored(&legacy, &Arc::new(InMemoryTipAnchorStore::new())).unwrap();
        writer.write_entry(make_entry()).unwrap();
    }

    fn open_repair_keyed(path: &Path, store: &Arc<InMemoryTipAnchorStore>) -> AuditWriter {
        AuditWriter::open_for_reanchor(
            path.to_path_buf(),
            Some(Zeroizing::new(PRUNE_TEST_KEY)),
            Arc::clone(store) as Arc<dyn TipAnchorStore>,
        )
        .unwrap()
    }

    /// A re-anchor refuses an unauthenticated tail it was not asked to keep,
    /// with nothing written, and with the acknowledgement quarantines it: the
    /// quarantine row follows the tail directly, then the anchoring row.
    #[test]
    fn reanchor_quarantines_an_unauthenticated_tail() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        {
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
        }
        forge_untagged(&path);
        forge_untagged(&path);
        let bytes = fs::read(&path).unwrap();

        let mut writer = open_repair_keyed(&path, &store);
        assert_eq!(writer.unauthenticated_tail_count().unwrap(), 2);
        let err = writer
            .reanchor_acknowledging(&[ReanchorAcknowledgement::Rollback])
            .unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::UnauthenticatedTailNotAcknowledged { count: 2 }
            ),
            "{err:?}"
        );
        assert_eq!(fs::read(&path).unwrap(), bytes, "nothing was written");

        let report = writer
            .reanchor_acknowledging(&[
                ReanchorAcknowledgement::UnauthenticatedTail,
                ReanchorAcknowledgement::Rollback,
            ])
            .unwrap();
        assert_eq!(report.quarantined, 2);
        drop(writer);
        let rows = hashed_rows(&path);
        assert_eq!(rows.len(), 6);
        assert!(matches!(
            rows[4].0.event_kind,
            EventKind::AuditEntriesQuarantined {
                quarantined_count: 2
            }
        ));
        assert!(matches!(
            rows[5].0.event_kind,
            EventKind::AuditTipAnchored {
                reason: TipAnchorReason::RollbackAcknowledged,
                ..
            }
        ));

        let ok = super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.entry_tags_verified);
        assert!(
            ok.warnings
                .contains(&super::super::verify::VerifyWarning::EntriesQuarantined {
                    file: "audit.jsonl".to_owned(),
                    line: 5,
                    quarantined_count: 2,
                })
        );

        let bytes = fs::read(&path).unwrap();
        let mut writer = open_keyed_anchored(&path, &store);
        assert_eq!(fs::read(&path).unwrap(), bytes, "the open wrote nothing");
        assert_eq!(
            writer.reconcile_tip_anchor().unwrap().outcome,
            AnchorOutcome::Current
        );
    }

    /// The quarantine row lands in the file of the rows it covers even when
    /// that file is past the rotation threshold.
    #[test]
    fn a_quarantine_row_is_written_without_a_rotation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        {
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
        }
        forge_untagged(&path);
        forge_untagged(&path);
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        let mut writer = open_repair_keyed(&path, &store);
        writer
            .reanchor_acknowledging(&[
                ReanchorAcknowledgement::UnauthenticatedTail,
                ReanchorAcknowledgement::Rollback,
            ])
            .unwrap();
        drop(writer);
        let archive = rotated_archives_newest_first(&path).remove(0);
        assert_eq!(
            kinds(&archive),
            [
                "audit_entry_tags_started",
                "tool_invocation",
                "tool_invocation",
                "tool_invocation",
                "audit_entries_quarantined",
                "audit_rotation_handoff",
            ]
        );
        let ok = super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.entry_tags_verified);
    }

    /// A tail that ends on a rotation handoff without a valid tag cannot take
    /// a quarantine row after it in its file: the re-anchor names the line and
    /// writes nothing.
    #[test]
    fn a_tail_ending_on_a_forged_handoff_refuses_quarantine() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        {
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
        }
        forge_untagged(&path);
        crate::audit_log::test_helpers::append_forged_entry(
            &path,
            AuditEntry::new_rotation_handoff("audit.jsonl.20260101T000000000", "planted", true),
            |_| None,
        );
        let bytes = fs::read(&path).unwrap();
        let mut writer = open_repair_keyed(&path, &store);
        let err = writer
            .reanchor_acknowledging(&[
                ReanchorAcknowledgement::UnauthenticatedTail,
                ReanchorAcknowledgement::Rollback,
            ])
            .unwrap_err();
        assert!(
            matches!(err, WriterError::UnauthenticatedHandoff { line: 4 }),
            "{err:?}"
        );
        assert!(err.to_string().contains("line 4"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), bytes, "nothing was written");
    }

    /// An anchored file holds entries and roots signed under key A.
    /// An open under key B repairs entry tags and refuses until roots use B.
    #[test]
    fn an_interrupted_rotation_is_repaired_at_the_next_keyed_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        {
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
            writer.write_entry(make_entry()).unwrap();
        }
        assert!(matches!(
            AuditWriter::open(path.clone(), Some(keyed_access(OTHER_TEST_KEY, &store))),
            Err(WriterError::RetainedHistoryUnverified(
                super::super::verify::VerifyError::HmacMismatch { .. }
            ))
        ));
        crate::audit_log::resign_chain_root_sidecars(&path, &OTHER_TEST_KEY).unwrap();
        drop(AuditWriter::open(path.clone(), Some(keyed_access(OTHER_TEST_KEY, &store))).unwrap());
        let rows = hashed_rows(&path);
        let (rekey, hash) = rows.last().unwrap();
        assert!(matches!(
            rekey.event_kind,
            EventKind::AuditEntryTagsRekeyed {
                cause: EntryTagsRekeyCause::OpenRepair
            }
        ));
        assert_eq!(
            check_entry_tag(
                &derive_entry_tag_key(&OTHER_TEST_KEY),
                hash,
                rekey.entry_tag.as_deref()
            ),
            EntryTagCheck::Valid
        );
        let ok = super::super::verify::verify_log(&path, Some(&OTHER_TEST_KEY)).unwrap();
        assert!(ok.entry_tags_verified);
        assert!(ok.warnings.contains(
            &super::super::verify::VerifyWarning::EntryTagsRekeyedAtOpen {
                file: "audit.jsonl".to_owned(),
                line: 4,
            }
        ));
        let bytes = fs::read(&path).unwrap();
        drop(AuditWriter::open(path.clone(), Some(keyed_access(OTHER_TEST_KEY, &store))).unwrap());
        assert_eq!(fs::read(&path).unwrap(), bytes, "one repair is enough");
    }

    /// After the prune removes the boundary's archive, the flagged handoffs
    /// keep tags in force: keyed verify passes with no boundary to report,
    /// and an untagged row then fails it.
    #[test]
    fn a_pruned_boundary_keeps_the_tag_rule() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (writer, _store) = anchored_pruning_fixture(&path, MAX_ROTATED_FILES + 2);
        drop(writer);
        assert!(prune_marker_path(&path).exists(), "the prune ran");
        let ok = super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(ok.entry_tags_verified);
        assert_eq!(ok.entry_tags_boundary, None, "the boundary row was pruned");

        forge_untagged(&path);
        let err = super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap_err();
        assert!(
            matches!(
                err,
                super::super::verify::VerifyError::EntryTagInvalid {
                    reason: "missing",
                    ..
                }
            ),
            "{err:?}"
        );
    }

    /// The facts report entry tags out of force while the boundary row cannot
    /// be appended, and in force once it is.
    #[test]
    fn verified_tip_facts_report_entry_tags_in_force() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        arm_appends_before_fault_at_open(&path, 0);
        let mut writer = open_keyed_anchored(&path, &store);
        assert!(!writer.entry_tags_in_force);
        assert!(!writer.verified_tip_facts().unwrap().entry_tags_in_force);
        writer.refuse_appends_for_test(0, 0);
        let facts = writer.verified_tip_facts().unwrap();
        assert!(facts.entry_tags_in_force);
        assert_eq!(kinds(&path), ["audit_entry_tags_started"]);
    }

    /// A crash between a drain's commitment reset and its truncation leaves
    /// the delivered rows in the outbox; the reopened writer truncates it and
    /// appends them only once.
    #[test]
    fn an_interrupted_drain_is_not_appended_twice() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        {
            let mut writer = open_keyed_anchored(&path, &store);
            let outbox = super::super::outbox::AuditOutbox::for_log(&path, store.clone());
            outbox.append(&consent_row("queued-1")).unwrap();
            outbox.append(&consent_row("queued-2")).unwrap();
            writer.set_skip_outbox_truncate(true);
            assert_eq!(writer.drain_outbox().unwrap(), 2);
        }
        let outbox = super::super::outbox::outbox_path(&path);
        assert!(fs::metadata(&outbox).unwrap().len() > 0);
        drop(open_keyed_anchored(&path, &store));
        let consent_rows: Vec<String> = hashed_rows(&path)
            .into_iter()
            .filter(|(entry, _)| matches!(entry.event_kind, EventKind::ApprovalAttested { .. }))
            .map(|(entry, _)| entry.request_id)
            .collect();
        assert_eq!(consent_rows, ["queued-1", "queued-2"]);
        assert_eq!(fs::metadata(&outbox).unwrap().len(), 0);
    }

    /// An acknowledgement over one committed line and one line past the
    /// commitment appends the committed line and discards the other.
    #[test]
    fn acknowledging_a_loss_discards_lines_past_the_commitment() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        drop(open_anchored(&path, &store).unwrap());
        super::super::outbox::AuditOutbox::for_log(&path, store.clone())
            .append(&consent_row("committed"))
            .unwrap();
        let mut planted = serde_json::to_vec(&consent_row("planted")).unwrap();
        planted.push(b'\n');
        OpenOptions::new()
            .append(true)
            .open(super::super::outbox::outbox_path(&path))
            .unwrap()
            .write_all(&planted)
            .unwrap();

        let mut writer = AuditWriter::open_for_outbox_acknowledgement(
            path.clone(),
            None,
            Arc::clone(&store) as Arc<dyn TipAnchorStore>,
            crate::audit_log::BindingHistory::NotRecorded,
        )
        .unwrap();
        let report = writer
            .acknowledge_outbox_loss("inspection", RevokedCounts::default(), || Ok(()))
            .unwrap();
        assert_eq!((report.drained, report.discarded), (1, 1));
        assert_eq!((report.expected_rows, report.found_rows), (1, 2));
        let rows = hashed_rows(&path);
        assert_eq!(
            rows.iter()
                .map(|(entry, _)| entry.request_id.as_str())
                .filter(|id| *id == "committed" || *id == "planted")
                .collect::<Vec<_>>(),
            ["committed"]
        );
        assert_eq!(
            fs::metadata(super::super::outbox::outbox_path(&path))
                .unwrap()
                .len(),
            0
        );
    }

    /// Asserts that `writer`, after the reconciliation that settled its log,
    /// passes the strict check, that keyed verify passes over the log, and
    /// that a following append succeeds, verifies, and is read by a reader
    /// scan.
    fn assert_settled_and_usable(mut writer: AuditWriter, path: &Path) {
        use super::super::verify::verify_log;

        writer.require_anchor_current().unwrap();
        let verified = verify_log(path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(verified.entry_tags_verified, "{verified:?}");
        writer
            .write_entry(AuditEntry::new_channel_pool_initialised(
                "GFUND...FUNDR",
                2,
                "txhash...tail",
                1,
                "pool-after-settling",
            ))
            .unwrap();
        writer.require_anchor_current().unwrap();
        let verified = verify_log(path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(verified.entry_tags_verified, "{verified:?}");
        let reader = super::super::reader::AuditReader::new(
            Arc::new(Mutex::new(writer)),
            Some(PRUNE_TEST_KEY),
        );
        assert!(
            reader
                .pool_initialization_exists("pool-after-settling")
                .unwrap()
        );
    }

    /// The re-anchor acknowledgements a quarantining re-anchor passes.
    const QUARANTINING: [ReanchorAcknowledgement; 2] = [
        ReanchorAcknowledgement::UnauthenticatedTail,
        ReanchorAcknowledgement::Rollback,
    ];

    /// The number of quarantine rows in `path`.
    fn quarantine_rows(path: &Path) -> usize {
        kinds(path)
            .iter()
            .filter(|kind| *kind == "audit_entries_quarantined")
            .count()
    }

    /// A quarantine row whose fsync failed is synced before any anchor
    /// covers it: a rerun that finds the row and appends nothing refuses with
    /// the I/O cause and leaves the anchor as it is while that sync fails,
    /// and anchors the row once it succeeds.
    #[test]
    fn a_reanchor_rerun_syncs_the_quarantine_row_before_anchoring_it() {
        use super::super::verify::verify_log;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        open_keyed_anchored(&path, &store)
            .write_entry(make_entry())
            .unwrap();
        forge_untagged(&path);
        let mut repair = open_repair_keyed(&path, &store);
        repair.set_fail_sync_after_entry_write(true);
        repair.reanchor_acknowledging(&QUARANTINING).unwrap_err();
        drop(repair);
        assert_eq!(
            quarantine_rows(&path),
            1,
            "the row's bytes reached the file"
        );
        let anchor = store.peek();

        let mut repair = open_repair_keyed(&path, &store);
        repair.set_fail_replay_sync(true);
        let err = repair.reanchor_acknowledging(&QUARANTINING).unwrap_err();
        assert!(matches!(err, WriterError::Io(_)), "{err:?}");
        drop(repair);
        assert_eq!(store.peek(), anchor, "no anchor covers the unsynced row");
        assert_eq!(quarantine_rows(&path), 1, "no second quarantine row");

        open_repair_keyed(&path, &store)
            .reanchor_acknowledging(&QUARANTINING)
            .unwrap();
        assert_eq!(quarantine_rows(&path), 1);
        assert_eq!(store.peek(), Some(tip_of(&path)));
        let verified = verify_log(&path, Some(&PRUNE_TEST_KEY)).unwrap();
        assert!(verified.entry_tags_verified, "{verified:?}");
    }

    /// A cached reacquisition over a row whose fsync failed syncs it before
    /// the advanced anchor covers it: while that sync fails it refuses with
    /// the I/O cause, adopts nothing, and the strict check keeps reporting
    /// the unsettled append; once it succeeds the anchor covers the row.
    #[test]
    fn an_advanced_reacquisition_syncs_the_tail_before_anchoring_it() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        let anchor = store.peek();
        writer.set_fail_sync_after_entry_write(true);
        writer.write_entry(make_entry()).unwrap_err();
        writer.set_fail_sync_after_entry_write(false);
        let counters = (writer.entry_count, writer.end_offset);

        writer.set_fail_replay_sync(true);
        let err = writer.verify_tip_anchor().unwrap_err();
        assert!(matches!(err, WriterError::Io(_)), "{err:?}");
        assert_eq!(store.peek(), anchor, "no anchor covers the unsynced row");
        assert_eq!((writer.entry_count, writer.end_offset), counters);
        let err = writer.require_anchor_current().unwrap_err();
        assert!(
            matches!(err, WriterError::AppendUnsettled { .. }),
            "{err:?}"
        );

        writer.set_fail_replay_sync(false);
        writer.verify_tip_anchor().unwrap();
        assert_eq!(store.peek(), Some(tip_of(&path)));
        assert_settled_and_usable(writer, &path);
    }

    /// The same holds when the anchor names a rotation's handoff and the row
    /// whose fsync failed is the new file's first: the adoption of the new
    /// file syncs it first, and once it succeeds it also writes the missing
    /// chain-root sidecar over the proved root.
    #[test]
    fn a_rotation_adoption_syncs_the_new_file_before_anchoring_it() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        writer.force_rotate_for_test().unwrap();
        let anchor = store.peek();
        writer.set_fail_sync_after_entry_write(true);
        writer.write_entry(make_entry()).unwrap_err();
        writer.set_fail_sync_after_entry_write(false);
        assert!(!hmac_sidecar_path(&path).exists());

        writer.set_fail_replay_sync(true);
        let err = writer.verify_tip_anchor().unwrap_err();
        assert!(matches!(err, WriterError::Io(_)), "{err:?}");
        assert_eq!(store.peek(), anchor, "the anchor still names the handoff");
        assert_eq!(writer.entry_count, 0);

        writer.set_fail_replay_sync(false);
        writer.verify_tip_anchor().unwrap();
        assert_eq!(store.peek(), Some(tip_of(&path)));
        assert!(hmac_sidecar_path(&path).exists());
        assert_settled_and_usable(writer, &path);
    }

    /// Opens a keyed, anchored writer on `path` whose boundary append at open
    /// is refused before it writes, then appends one tagged row: the log is
    /// anchored and keyed, and the writer has not put tags in force.
    fn keyed_writer_without_its_boundary(
        path: &Path,
        store: &Arc<InMemoryTipAnchorStore>,
    ) -> AuditWriter {
        arm_appends_before_fault_at_open(path, 0);
        let mut writer = open_keyed_anchored(path, store);
        writer.refuse_appends_for_test(0, 0);
        writer.write_entry(make_entry()).unwrap();
        assert!(!writer.entry_tags_in_force);
        writer
    }

    /// A boundary row whose bytes reach the file before its fsync fails puts
    /// tags in force in the file, whatever the writer recorded: a cached
    /// reacquisition refuses an untagged row appended after it with the
    /// anchor and the counters unchanged, and adopts the boundary alone
    /// without writing a second one.
    #[test]
    fn a_partial_boundary_append_keeps_tags_in_force_at_reacquisition() {
        for forged in [true, false] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = keyed_writer_without_its_boundary(&path, &store);
            writer.set_fail_sync_after_entry_write(true);
            writer.verify_tip_anchor().unwrap();
            writer.set_fail_sync_after_entry_write(false);
            assert_eq!(
                kinds(&path),
                ["tool_invocation", "audit_entry_tags_started"]
            );
            assert!(!writer.entry_tags_in_force);
            let anchor = store.peek();
            let counters = (writer.entry_count, writer.end_offset);
            if forged {
                forge_untagged(&path);
                let err = writer.verify_tip_anchor().unwrap_err();
                assert!(
                    matches!(&err, WriterError::TipAnchorMismatch { reason, .. }
                        if reason.starts_with("unauthenticated_tail")),
                    "{err:?}"
                );
                assert_eq!(store.peek(), anchor, "the anchor is unchanged");
                assert_eq!((writer.entry_count, writer.end_offset), counters);
            } else {
                writer.verify_tip_anchor().unwrap();
                assert!(writer.entry_tags_in_force);
                assert_eq!(
                    kinds(&path),
                    ["tool_invocation", "audit_entry_tags_started"],
                    "no second boundary row"
                );
                assert_eq!(store.peek().unwrap().entry_count, 2);
                assert_settled_and_usable(writer, &path);
            }
        }
    }

    /// The same holds when the anchor names a rotation's handoff: a boundary
    /// row that starts the new file and whose chain-root sidecar fails puts
    /// tags in force for every later row of that file.
    #[test]
    fn a_partial_boundary_append_in_a_rotated_file_keeps_tags_in_force() {
        for forged in [true, false] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = keyed_writer_without_its_boundary(&path, &store);
            writer.force_rotate_for_test().unwrap();
            writer.set_fail_after_entry_before_sidecar(true);
            writer.verify_tip_anchor().unwrap();
            writer.set_fail_after_entry_before_sidecar(false);
            assert_eq!(kinds(&path), ["audit_entry_tags_started"]);
            assert!(!writer.entry_tags_in_force);
            let anchor = store.peek();
            if forged {
                forge_untagged(&path);
                let err = writer.verify_tip_anchor().unwrap_err();
                assert!(
                    matches!(&err, WriterError::TipAnchorMismatch { reason, .. }
                        if reason.starts_with("unauthenticated_tail")),
                    "{err:?}"
                );
                assert_eq!(store.peek(), anchor, "the anchor is unchanged");
                assert_eq!(writer.entry_count, 0);
            } else {
                writer.verify_tip_anchor().unwrap();
                assert!(writer.entry_tags_in_force);
                assert_eq!(
                    kinds(&path),
                    ["audit_entry_tags_started"],
                    "no second boundary row"
                );
                assert_eq!(store.peek().unwrap().entry_count, 1);
                assert_settled_and_usable(writer, &path);
            }
        }
    }

    // ── Failed appends, unterminated rows, and interrupted rotations ─────────

    /// Without an anchor store, the append after one whose fsync failed replays
    /// the file first, so its row chains from the row that already landed.
    #[test]
    fn an_unkeyed_append_after_a_failed_sync_keeps_both_rows() {
        use super::super::verify::verify_log;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = open_no_key(path.clone());
        writer.write_entry(make_entry()).unwrap();
        writer.set_fail_sync_after_entry_write(true);
        writer.write_entry(make_entry()).unwrap_err();
        writer.set_fail_sync_after_entry_write(false);
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(hashed_rows(&path).len(), 3);
        assert_eq!(verify_log(&path, None).unwrap().entries_verified, 3);
    }

    /// A failed append that left part of its row refuses the next append with
    /// the refusal an open gives, and nothing is written after the torn bytes.
    #[test]
    fn an_unkeyed_append_after_half_a_row_refuses() {
        use super::super::verify::{PartialRotationState, VerifyError};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = open_no_key(path.clone());
        writer.write_entry(make_entry()).unwrap();
        super::super::outbox::test_seam::arm_partial_write(&path, 20);
        writer.write_entry(make_entry()).unwrap_err();
        let torn = fs::read(&path).unwrap();
        assert!(!torn.ends_with(b"\n"));
        for _ in 0..2 {
            let err = writer.write_entry(make_entry()).unwrap_err();
            assert!(
                matches!(
                    err,
                    WriterError::IntegrityViolation(VerifyError::PartialRotation {
                        state: PartialRotationState::PartialHandoffWrite { .. },
                        ..
                    })
                ),
                "{err:?}"
            );
            assert_eq!(fs::read(&path).unwrap(), torn, "the file is unchanged");
        }
    }

    /// Cuts the newline off the last row of `path`, which stays complete.
    fn cut_last_newline(path: &Path) {
        let mut content = fs::read(path).unwrap();
        assert_eq!(content.pop(), Some(b'\n'));
        fs::write(path, content).unwrap();
    }

    /// Asserts that `writer` appends after a row it terminated: the file holds
    /// `rows` rows and the new one, the anchor names it, and the log verifies.
    fn assert_appends_after_a_terminated_row(
        mut writer: AuditWriter,
        path: &Path,
        store: Option<&Arc<InMemoryTipAnchorStore>>,
        key: Option<&[u8; 32]>,
        rows: usize,
    ) {
        assert!(fs::read(path).unwrap().ends_with(b"\n"));
        assert_eq!(hashed_rows(path).len(), rows);
        if let Some(store) = store {
            assert_eq!(store.peek(), Some(tip_of(path)));
        }
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(hashed_rows(path).len(), rows + 1);
        if let Some(store) = store {
            assert_eq!(store.peek(), Some(tip_of(path)));
        }
        super::super::verify::verify_log(path, key).unwrap();
    }

    #[test]
    fn an_unkeyed_open_terminates_the_last_row() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        open_no_key(path.clone()).write_entry(make_entry()).unwrap();
        cut_last_newline(&path);
        let writer = open_no_key(path.clone());
        assert_appends_after_a_terminated_row(writer, &path, None, None, 1);
    }

    #[test]
    fn a_settled_write_terminates_the_last_row() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = open_no_key(path.clone());
        writer.write_entry(make_entry()).unwrap();
        writer.set_fail_sync_after_entry_write(true);
        writer.write_entry(make_entry()).unwrap_err();
        writer.set_fail_sync_after_entry_write(false);
        cut_last_newline(&path);
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(hashed_rows(&path).len(), 3);
        super::super::verify::verify_log(&path, None).unwrap();
    }

    /// The row past the anchor is terminated before the anchor covers it, in the
    /// anchored file and in a file a rotation started.
    #[test]
    fn a_keyed_open_terminates_a_row_past_the_anchor() {
        for rotated in [false, true] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
            if rotated {
                writer.force_rotate_for_test().unwrap();
            }
            writer.set_skip_tip_anchor_write(true);
            writer.write_entry(make_entry()).unwrap();
            drop(writer);
            assert_ne!(store.peek(), Some(tip_of(&path)), "the anchor is behind");
            let rows = hashed_rows(&path).len();
            cut_last_newline(&path);
            let writer = open_keyed_anchored(&path, &store);
            assert_appends_after_a_terminated_row(
                writer,
                &path,
                Some(&store),
                Some(&PRUNE_TEST_KEY),
                rows,
            );
        }
    }

    #[test]
    fn an_adoption_terminates_the_last_row() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        open_no_key(path.clone()).write_entry(make_entry()).unwrap();
        cut_last_newline(&path);
        let writer = open_anchored(&path, &store).unwrap();
        assert_eq!(count_tip_anchored_rows(&path, "adopted"), 1);
        assert_appends_after_a_terminated_row(writer, &path, Some(&store), None, 2);
    }

    /// The report of a missing log reads no archive and creates nothing, and a
    /// path that breaks the contract or names no regular file refuses.
    #[test]
    fn the_current_tip_of_a_missing_or_irregular_log() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("missing").join("audit.jsonl");
        assert_eq!(current_tip(&missing).unwrap(), CurrentTip::default());
        assert!(!missing.parent().unwrap().exists());

        // An archive that gives no usable seed refuses only a present log.
        let path = dir.path().join("audit.jsonl");
        fs::write(dir.path().join("audit.jsonl.20260101T000000"), "{}\n").unwrap();
        assert_eq!(current_tip(&path).unwrap(), CurrentTip::default());
        fs::write(&path, b"").unwrap();
        assert!(matches!(
            current_tip(&path),
            Err(WriterError::RotationBridgeUnusable { .. })
        ));

        assert!(matches!(
            current_tip(Path::new("/")),
            Err(WriterError::PathContract { .. })
        ));
        let refused = |result: Result<CurrentTip, WriterError>| {
            assert!(
                matches!(
                    result,
                    Err(WriterError::IntegrityViolation(
                        super::super::verify::VerifyError::NonRegularFileLogPath
                    ))
                ),
                "{result:?}"
            );
        };
        let directory = dir.path().join("directory");
        fs::create_dir(&directory).unwrap();
        refused(current_tip(&directory));
        #[cfg(unix)]
        {
            let fifo = dir.path().join("fifo");
            let opened = fifo.clone();
            refused(stellar_agent_test_support::fifo::read_planted_fifo(
                &fifo,
                move || current_tip(&opened),
            ));
        }
    }

    /// The report covers the log as long as it was when it was opened. A row
    /// that length cuts off is named and not counted, whether its writer
    /// finishes it or not; a complete row counts with the newline it still
    /// lacks, and a blank rest is no row. A terminated line that is no row
    /// refuses.
    #[test]
    fn the_current_tip_covers_the_length_the_log_had_when_it_was_opened() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = open_no_key(path.clone());
        for _ in 0..4 {
            writer.write_entry(make_entry()).unwrap();
        }
        drop(writer);
        let full = fs::read(&path).unwrap();
        truncate_to_entries(&path, 2);
        let two_rows = tip_of(&path);
        let two_len = usize::try_from(two_rows.end_offset).unwrap();

        let inside_third_row = two_len + 20;
        let tip = |unfinished_row| CurrentTip {
            anchor: Some(two_rows.clone()),
            unfinished_row,
        };
        let cut_off = tip(Some(two_rows.end_offset));

        for (label, opened_len, expected) in [
            ("rows only", two_len, tip(None)),
            ("half a row", inside_third_row, cut_off.clone()),
            ("a row without its newline", two_len - 1, tip(None)),
        ] {
            fs::write(&path, &full[..opened_len]).unwrap();
            let (grown, bytes) = (path.clone(), full.clone());
            super::super::reader::lookup_hook::set_after_tip_len(move || {
                fs::write(&grown, &bytes).unwrap();
            });
            assert_eq!(current_tip(&path).unwrap(), expected, "{label}");
            assert_eq!(fs::read(&path).unwrap(), full, "{label}: the log grew");
        }

        fs::write(&path, &full[..inside_third_row]).unwrap();
        assert_eq!(current_tip(&path).unwrap(), cut_off);

        let mut blank_rest = full[..two_len].to_vec();
        blank_rest.extend_from_slice(b"  ");
        fs::write(&path, blank_rest).unwrap();
        assert_eq!(current_tip(&path).unwrap(), tip(None));

        let mut foreign = full[..two_len].to_vec();
        foreign.extend_from_slice(b"no row\n");
        fs::write(&path, foreign).unwrap();
        assert!(matches!(
            current_tip(&path),
            Err(WriterError::EntryParse { .. })
        ));
    }

    /// The repair terminates the row and reports the anchor it then writes; the
    /// reporting form names that same anchor and leaves the file unchanged.
    #[test]
    fn a_reanchor_terminates_the_last_row_and_its_report_writes_nothing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_anchored(&path, &store).unwrap();
        for _ in 0..3 {
            writer.write_entry(make_entry()).unwrap();
        }
        drop(writer);
        truncate_to_entries(&path, 2);
        let terminated = tip_of(&path);
        cut_last_newline(&path);
        let cut = fs::read(&path).unwrap();
        let anchor = store.peek();
        let open_repair = || {
            AuditWriter::open_for_reanchor(
                path.clone(),
                None,
                Arc::clone(&store) as Arc<dyn TipAnchorStore>,
            )
            .unwrap()
        };
        assert_eq!(current_tip(&path).unwrap().anchor, Some(terminated));
        assert_eq!(fs::read(&path).unwrap(), cut, "the report writes nothing");
        assert_eq!(store.peek(), anchor);

        let mut repair = open_repair();
        repair.reanchor().unwrap();
        assert_appends_after_a_terminated_row(repair, &path, Some(&store), None, 3);
    }

    /// An anchor stored at the end of an unterminated row moves one byte with
    /// the newline. A second open finds nothing left to do.
    #[test]
    fn an_anchor_at_an_unterminated_row_moves_past_its_newline() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        drop(writer);
        let intact = fs::read(&path).unwrap();
        cut_last_newline(&path);
        let tip = store.peek().unwrap();
        store.set(Some(TipAnchor::new(
            tip.entry_count,
            tip.tip_hash,
            tip.end_offset - 1,
        )));
        drop(open_keyed_anchored(&path, &store));
        assert_eq!(fs::read(&path).unwrap(), intact);
        let writer = open_keyed_anchored(&path, &store);
        assert_appends_after_a_terminated_row(
            writer,
            &path,
            Some(&store),
            Some(&PRUNE_TEST_KEY),
            2,
        );
    }

    /// Neither a row cut below its anchor nor a carriage return in place of the
    /// anchored newline is a row that only lacks its newline.
    #[test]
    fn an_edited_end_of_the_anchored_row_refuses() {
        for (replacement, expected) in
            [(None, LOG_SHORTER_REASON), (Some(b'\r'), ROW_PADDED_REASON)]
        {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
            drop(writer);
            cut_last_newline(&path);
            let mut edited = fs::read(&path).unwrap();
            edited.extend(replacement);
            fs::write(&path, &edited).unwrap();
            let anchor = store.peek();
            let err = AuditWriter::open(path.clone(), Some(keyed_access(PRUNE_TEST_KEY, &store)))
                .unwrap_err();
            assert!(err.to_string().contains(expected), "{err:?}");
            assert_eq!(fs::read(&path).unwrap(), edited, "the file is unchanged");
            assert_eq!(store.peek(), anchor);
        }
    }

    /// Makes the next rotation of `writer` fail its log rename after the
    /// sidecar moved, and the sidecar's way back when `way_back_fails`.
    /// Returns the archive's path. The obstacles are gone again.
    fn fail_the_log_rename(writer: &mut AuditWriter, way_back_fails: bool) -> PathBuf {
        let active_sidecar = hmac_sidecar_path(&writer.path);
        let obstacle = active_sidecar.clone();
        writer.between_rotation_renames = Some(Box::new(move |archive: &Path| {
            fs::create_dir(archive).unwrap();
            if way_back_fails {
                fs::create_dir(obstacle).unwrap();
            }
        }));
        let err = writer.write_entry(make_entry()).unwrap_err();
        assert!(matches!(err, WriterError::Io(_)), "{err:?}");
        let archive = writer.path.with_file_name(last_handoff_name(&writer.path));
        fs::remove_dir(&archive).unwrap();
        if way_back_fails {
            fs::remove_dir(&active_sidecar).unwrap();
        }
        assert_eq!(active_sidecar.exists(), !way_back_fails);
        assert_eq!(hmac_sidecar_path(&archive).exists(), way_back_fails);
        archive
    }

    /// A log rename that fails after the sidecar's leaves the pair together
    /// again, or, when the way back fails too, a sidecar the retry verifies
    /// under the archive's name. The next acquisition and append, or the next
    /// append alone, complete the rotation under its one handoff.
    #[test]
    fn a_failed_log_rename_is_completed_with_its_sidecar() {
        use super::super::verify::verify_log;
        for (way_back_fails, acquires) in
            [(false, true), (false, false), (true, true), (true, false)]
        {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
            let threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
            let archive = fail_the_log_rename(&mut writer, way_back_fails);
            drop(threshold);
            if acquires {
                writer.verify_tip_anchor().unwrap();
            }
            writer.write_entry(make_entry()).unwrap();
            assert_eq!(real_archives(&path), std::slice::from_ref(&archive));
            assert_eq!(handoff_count(&archive), 1);
            assert_eq!(handoff_count(&path), 0);
            assert!(
                verify_log(&path, Some(&PRUNE_TEST_KEY))
                    .unwrap()
                    .hmac_verified
            );
        }
    }

    /// A sidecar changed under the archive's name refuses the acquisition and
    /// the append, and no new sidecar covers for it.
    #[test]
    fn a_changed_sidecar_under_the_archive_name_refuses_the_retry() {
        use super::super::verify::VerifyError;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.write_entry(make_entry()).unwrap();
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        let archive = fail_the_log_rename(&mut writer, true);
        let sidecar = hmac_sidecar_path(&archive);
        fs::write(&sidecar, format!("{ZERO_BLOCK_HASH}\n")).unwrap();
        for err in [
            writer.verify_tip_anchor().unwrap_err(),
            writer.write_entry(make_entry()).unwrap_err(),
        ] {
            assert!(
                matches!(
                    err,
                    WriterError::IntegrityViolation(VerifyError::HmacMismatch { .. })
                ),
                "{err:?}"
            );
        }
        assert!(!archive.exists());
        assert!(!hmac_sidecar_path(&path).exists(), "no sidecar was written");
    }

    /// A keyed, anchored log whose last prune deleted an archive and left the
    /// archive's sidecar behind. Returns the store, the deleted archive, and
    /// the oldest one that remains.
    fn log_with_a_pruned_sidecar(path: &Path) -> (Arc<InMemoryTipAnchorStore>, PathBuf, PathBuf) {
        let (mut writer, store) = anchored_pruning_fixture(path, MAX_ROTATED_FILES);
        let pruned = real_archives(path)[0].clone();
        let tag = fs::read(hmac_sidecar_path(&pruned)).unwrap();
        rotate_pruning_fixture(&mut writer);
        drop(writer);
        assert!(!pruned.exists() && !hmac_sidecar_path(&pruned).exists());
        fs::write(hmac_sidecar_path(&pruned), tag).unwrap();
        let oldest = real_archives(path)[0].clone();
        (store, pruned, oldest)
    }

    /// The opening that only reports accepts the leftover and leaves it; the
    /// keyed open removes it.
    #[test]
    fn a_keyed_open_removes_the_sidecar_an_interrupted_prune_left() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (store, pruned, _) = log_with_a_pruned_sidecar(&path);
        let sidecar = hmac_sidecar_path(&pruned);
        drop(open_repair_keyed(&path, &store));
        assert!(sidecar.exists(), "a report changes nothing");
        let mut writer = open_keyed_anchored(&path, &store);
        assert!(!sidecar.exists());
        writer.write_entry(make_entry()).unwrap();
        assert!(
            super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY))
                .unwrap()
                .hmac_verified
        );
    }

    /// A sidecar that cannot be removed is logged, and its caller goes on.
    #[test]
    fn a_pruned_sidecar_that_cannot_be_removed_is_logged() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let sidecar = dir.path().join("audit.jsonl.20260101T000000000.root_hmac");
        let ((), logs) = capture_logs(|| remove_pruned_sidecar(&path, &sidecar));
        assert!(logs.is_empty(), "an absent sidecar is no failure: {logs}");
        fs::create_dir(&sidecar).unwrap();
        let ((), logs) = capture_logs(|| remove_pruned_sidecar(&path, &sidecar));
        assert!(
            logs.contains("WARN") && logs.contains("could not be removed"),
            "{logs}"
        );
    }

    /// Asserts that `open` refuses `sidecar` as an orphan and leaves it.
    fn assert_orphan_sidecar_refused(open: Result<AuditWriter, WriterError>, sidecar: &Path) {
        use super::super::verify::{PartialRotationState, VerifyError};
        let err = open.unwrap_err();
        assert!(
            matches!(
                &err,
                WriterError::IntegrityViolation(VerifyError::PartialRotation {
                    state: PartialRotationState::OrphanSidecar { sidecar_path, .. },
                    ..
                }) if sidecar_path == sidecar
            ),
            "{err:?}"
        );
        assert!(sidecar.exists());
    }

    /// Only a sidecar the authenticated marker covers is a leftover of a prune.
    #[test]
    fn a_sidecar_no_prune_proves_still_refuses() {
        let keyed_open = |path: &Path, store| {
            AuditWriter::open(
                path.to_path_buf(),
                Some(keyed_access(PRUNE_TEST_KEY, store)),
            )
        };

        // An open without the key cannot authenticate the marker.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let (store, pruned, oldest) = log_with_a_pruned_sidecar(&path);
        let sidecar = hmac_sidecar_path(&pruned);
        assert_orphan_sidecar_refused(AuditWriter::open(path.clone(), None), &sidecar);

        // A marker signed under another key, and one that does not parse.
        let marker_path = prune_marker_path(&path);
        let genuine = fs::read(&marker_path).unwrap();
        let mut marker = read_prune_marker(&path).unwrap().unwrap();
        marker.write(&path, Some(&[0x11; 32])).unwrap();
        assert_orphan_sidecar_refused(keyed_open(&path, &store), &sidecar);
        fs::write(&marker_path, b"not JSON").unwrap();
        assert_orphan_sidecar_refused(keyed_open(&path, &store), &sidecar);
        fs::write(&marker_path, &genuine).unwrap();

        // Something stands at the archive's name.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("nowhere", &pruned).unwrap();
            assert_orphan_sidecar_refused(keyed_open(&path, &store), &sidecar);
            fs::remove_file(&pruned).unwrap();
        }

        // The oldest archive the marker retains was deleted by someone else.
        fs::remove_file(&sidecar).unwrap();
        fs::remove_file(&oldest).unwrap();
        assert_orphan_sidecar_refused(keyed_open(&path, &store), &hmac_sidecar_path(&oldest));
    }

    /// A stored previous hash is whatever text the file holds, so neither the
    /// open's error nor the prune's warning repeats it.
    #[test]
    fn a_stored_previous_hash_never_reaches_a_message() {
        use stellar_agent_test_support::rejected_value::{
            assert_no_marker, assert_no_marker_in_text,
        };
        let planted = format!("credmarker7{}", "0".repeat(ZERO_BLOCK_HASH.len() - 11));
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        open_no_key(path.clone()).write_entry(make_entry()).unwrap();
        edit_first_previous_hash(&path, &planted);
        let err = AuditWriter::open(path, None).unwrap_err();
        assert!(matches!(
            err,
            WriterError::ChainBrokenAtOpen { entry_idx: 1 }
        ));
        assert_no_marker(&err, "credmarker7");

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = pruning_fixture(&path, false, MAX_ROTATED_FILES);
        edit_first_previous_hash(&real_archives(&path)[3], &planted);
        let ((), logs) = capture_logs(|| rotate_pruning_fixture(&mut writer));
        assert!(
            logs.contains("audit log prune stopped")
                && logs.contains("entry 1 does not chain from the entry before it"),
            "{logs}"
        );
        assert_no_marker_in_text(&logs, "credmarker7");
    }

    /// Pads the JSON of the first line of `file` with spaces after its brace, so
    /// that the line has `len` bytes, its newline included.
    fn pad_first_line(file: &Path, len: u64) {
        let content = fs::read_to_string(file).unwrap();
        let (first, rest) = content.split_once('\n').unwrap();
        let fields = first.strip_prefix('{').unwrap().trim_start();
        let padding = usize::try_from(len).unwrap() - fields.len() - "{\n".len();
        fs::write(file, format!("{{{}{fields}\n{rest}", " ".repeat(padding))).unwrap();
    }

    /// The enrollment probe and the replay both read a row at the cap and stop
    /// at a longer one: the probe counts it as tagged, so the enrollment
    /// refuses, and the replay stops at its line budget.
    #[test]
    fn a_line_one_byte_over_the_cap_stops_each_reader() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        rotated_log_without_anchor(&path);
        let archive = real_archives(&path)[0].clone();
        let replay = || {
            let budget = ScanBudget {
                line: MAX_ROW_BYTES,
                file: PRUNE_FILE_CAP,
            };
            let file = File::open(&archive).unwrap();
            scan_entry_chain(&file, 0, ZERO_BLOCK_HASH, Some(budget), None)
        };
        pad_first_line(&archive, MAX_ROW_BYTES);
        assert!(!archived_segment_holds_tagged_entry(&path).unwrap());
        assert!(replay().is_ok());

        pad_first_line(&archive, MAX_ROW_BYTES + 1);
        assert!(archived_segment_holds_tagged_entry(&path).unwrap());
        let Err(err) = replay() else {
            panic!("the replay must stop at the line budget");
        };
        assert!(matches!(
            PruneStopCause::from_scan_error(err),
            PruneStopCause::OverBudget(ReadBudgetExceeded { limit: "line", .. })
        ));
        let store = Arc::new(InMemoryTipAnchorStore::new());
        assert!(matches!(
            AuditWriter::open(path, Some(keyed_access(PRUNE_TEST_KEY, &store))),
            Err(WriterError::CarriersUnbound)
        ));
    }

    /// A link without a target at the queue's name is a queue file that stands
    /// there, so the first keyed open enrolls no carriers beside it.
    #[cfg(unix)]
    #[test]
    fn a_queue_link_without_a_target_refuses_the_enrollment() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let queue = super::super::outbox::outbox_path(&path);
        std::os::unix::fs::symlink("nowhere", queue).unwrap();
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let access = keyed_access(PRUNE_TEST_KEY, &store);
        let err = AuditWriter::open(path, Some(access)).unwrap_err();
        assert!(matches!(err, WriterError::CarriersUnbound), "{err:?}");
        assert!(store.load_carrier_record().unwrap().is_none());
    }

    /// The first keyed open reads every archive for entry tags. A FIFO at an
    /// archive's name refuses it instead of blocking it.
    #[cfg(unix)]
    #[test]
    fn a_fifo_archive_refuses_the_enrollment_without_waiting() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        drop(pruning_fixture(&path, false, 2));
        let fifo = real_archives(&path)[0].clone();
        fs::remove_file(&fifo).unwrap();
        let result = stellar_agent_test_support::fifo::read_planted_fifo(&fifo, move || {
            let store = Arc::new(InMemoryTipAnchorStore::new());
            AuditWriter::open(path, Some(keyed_access(PRUNE_TEST_KEY, &store))).map(drop)
        });
        let err = result.unwrap_err();
        assert!(matches!(err, WriterError::IntegrityViolation(_)), "{err:?}");
    }

    #[test]
    fn a_directory_that_cannot_be_listed_fails_the_open_checks() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        fs::write(&path, b"").unwrap();
        let file = File::open(&path).unwrap();
        let missing = dir.path().join("missing").join("audit.jsonl");
        let err = detect_partial_rotation(&missing, &file, None).unwrap_err();
        assert!(
            matches!(&err, WriterError::Io(e) if e.kind() == io::ErrorKind::NotFound),
            "{err:?}"
        );
    }

    /// The directory is synced before a new file holds a row, so a failed sync
    /// leaves the file empty, and a writer that opens it later syncs again
    /// before it writes the first row.
    #[cfg(unix)]
    #[test]
    fn a_first_row_waits_for_its_directory_sync() {
        use super::super::outbox::test_seam::{
            SyncStep, arm_sync_failure, record_syncs, take_syncs,
        };
        for writer in ["unkeyed", "anchored", "keyed"] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let open = || match writer {
                "unkeyed" => open_no_key(path.clone()),
                "anchored" => open_anchored(&path, &store).unwrap(),
                _ => open_keyed_anchored(&path, &store),
            };
            // A keyed open appends the row that starts entry tags.
            arm_sync_failure(&path, SyncStep::Directory);
            let mut first = open();
            for _ in 0..2 {
                arm_sync_failure(&path, SyncStep::Directory);
                let err = first.write_entry(make_entry()).unwrap_err();
                assert!(matches!(err, WriterError::Io(_)), "{writer}: {err:?}");
                assert_eq!(fs::read(&path).unwrap(), b"", "{writer}");
            }
            drop(first);

            record_syncs(&path);
            let mut second = open();
            second.write_entry(make_entry()).unwrap();
            assert_eq!(take_syncs(&path), [SyncStep::Directory], "{writer}");
            let key = (writer == "keyed").then_some(&PRUNE_TEST_KEY);
            super::super::verify::verify_log(&path, key).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_unkeyed_first_row_syncs_the_directory_after_a_creation_and_a_rotation() {
        use super::super::outbox::test_seam::{SyncStep, record_syncs, take_syncs};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = open_no_key(path.clone());
        let mut syncs_of_an_append = || {
            record_syncs(&path);
            writer.write_entry(make_entry()).unwrap();
            take_syncs(&path)
        };
        assert_eq!(syncs_of_an_append(), [SyncStep::Directory]);
        assert_eq!(syncs_of_an_append(), []);
        let threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        assert_eq!(syncs_of_an_append(), [SyncStep::Directory]);
        drop(threshold);
        assert_eq!(real_archives(&path).len(), 1);
        assert_eq!(syncs_of_an_append(), []);
    }

    /// A file of blank lines holds no entry, so nothing anchors it and its next
    /// row is its first, which signs the chain root. A last blank line without a
    /// newline gets one, so that the row starts its own line.
    #[test]
    fn a_file_of_blank_lines_opens_as_an_empty_log() {
        for (blank, terminated) in [("\n", "\n"), (" \n", " \n"), ("\r\n ", "\r\n \n")] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            fs::write(&path, blank).unwrap();
            let store = Arc::new(InMemoryTipAnchorStore::new());
            drop(open_anchored(&path, &store).unwrap());
            assert_eq!(store.peek(), None);
            assert_eq!(fs::read_to_string(&path).unwrap(), terminated);

            let store = Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
            drop(writer);
            assert_eq!(
                kinds(&path),
                ["audit_entry_tags_started", "tool_invocation"]
            );
            assert_eq!(store.peek(), Some(tip_of(&path)));
            drop(open_keyed_anchored(&path, &store));
            assert!(
                super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY))
                    .unwrap()
                    .hmac_verified
            );
        }
    }

    /// A blank line at the end of a log lies past its last row. The anchor stays
    /// on the row, and the next row starts its own line.
    #[test]
    fn a_blank_line_after_the_last_row_stays_outside_the_anchor() {
        for keyed in [false, true] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let open = || {
                if keyed {
                    open_keyed_anchored(&path, &store)
                } else {
                    open_no_key(path.clone())
                }
            };
            open().write_entry(make_entry()).unwrap();
            let anchor = store.peek();
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(b" ").unwrap();

            let mut writer = open();
            assert_eq!(store.peek(), anchor, "keyed: {keyed}");
            assert_eq!(writer.end_offset, tip_of(&path).end_offset);
            writer.write_entry(make_entry()).unwrap();
            drop(writer);
            let key = keyed.then_some(&PRUNE_TEST_KEY);
            super::super::verify::verify_log(&path, key).unwrap();
            drop(open());
        }
    }

    /// Blank lines above the rotation threshold start no rotation: the first row
    /// goes into their file and signs the chain root, and the archive of the next
    /// rotation has its sidecar.
    #[test]
    fn a_file_of_blank_lines_does_not_rotate() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        fs::write(&path, b"\n\n").unwrap();
        let _threshold = super::super::rotation::test_seam::set_rotation_threshold(&path, 1);
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        assert!(real_archives(&path).is_empty());
        assert_eq!(kinds(&path), ["audit_entry_tags_started"]);

        writer.write_entry(make_entry()).unwrap();
        assert_eq!(real_archives(&path).len(), 1);
        assert!(
            super::super::verify::verify_log(&path, Some(&PRUNE_TEST_KEY))
                .unwrap()
                .hmac_verified
        );
    }

    /// A newest archive that is absent, or that holds no row, seeds the active
    /// file with the zero block. One that cannot be opened refuses with its
    /// cause, and no row is written that chains from a guess. A handoff line that
    /// `audit verify` refuses is refused here too, also without an anchor.
    #[test]
    fn a_newest_archive_without_a_readable_handoff_refuses() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        rotated_log_without_anchor(&path);
        let archive = real_archives(&path)[0].clone();
        let text = fs::read_to_string(&archive).unwrap();
        let handoff = text.lines().last().unwrap();
        let rows = text.strip_suffix(&format!("{handoff}\n")).unwrap();
        let ts = serde_json::from_str::<AuditEntry>(handoff).unwrap().ts;
        fs::write(&archive, format!("{text} \n")).unwrap();
        drop(AuditWriter::open(path.clone(), None).unwrap());
        for line in [
            format!(" {handoff}\n"),
            format!("{handoff}\r\n"),
            format!("{}\n", handoff.replace(&ts, "yesterday")),
        ] {
            fs::write(&archive, format!("{rows}{line}")).unwrap();
            let err = AuditWriter::open(path.clone(), None).unwrap_err();
            assert!(
                matches!(
                    err,
                    WriterError::RotationBridgeUnusable {
                        reason: "the archive's last line is not a parseable audit entry",
                        ..
                    }
                ),
                "{line:?}: {err:?}"
            );
        }

        fs::remove_file(&archive).unwrap();
        assert_eq!(read_archive_handoff_hash(&archive).unwrap(), None);
        fs::write(&archive, b"\n").unwrap();
        assert_eq!(read_archive_handoff_hash(&archive).unwrap(), None);
        fs::remove_file(&archive).unwrap();
        fs::create_dir(&archive).unwrap();
        fs::write(&path, b"").unwrap();

        let err = AuditWriter::open(path.clone(), None).unwrap_err();
        assert!(
            matches!(
                err,
                WriterError::IntegrityViolation(
                    super::super::verify::VerifyError::NonRegularFileLogPath
                )
            ),
            "{err:?}"
        );
        assert_eq!(fs::read(&path).unwrap(), b"");
    }

    /// A link without a target at the active sidecar's name stands there: the
    /// rotation moves it with the log, and the archive does not pass for one
    /// that never had a sidecar.
    #[cfg(unix)]
    #[test]
    fn a_rotation_moves_a_sidecar_link_without_a_target() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        let sidecar = hmac_sidecar_path(&path);
        fs::remove_file(&sidecar).unwrap();
        std::os::unix::fs::symlink("nowhere", &sidecar).unwrap();

        writer.force_rotate_for_test().unwrap();
        let moved = hmac_sidecar_path(&real_archives(&path)[0]);
        assert_eq!(fs::read_link(moved).unwrap(), Path::new("nowhere"));
        assert!(fs::symlink_metadata(&sidecar).is_err());
    }

    /// The counters move only once the end offset of the durable row is known,
    /// for a row and for a rotation handoff.
    #[test]
    fn a_failed_end_offset_read_leaves_the_counters() {
        for handoff in [false, true] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = open_keyed_anchored(&path, &store);
            writer.write_entry(make_entry()).unwrap();
            let state = |writer: &AuditWriter| {
                (
                    writer.entry_count,
                    writer.end_offset,
                    writer.last_hash.clone(),
                )
            };
            let before = state(&writer);
            writer.fail_end_offset_read = true;
            let failed = if handoff {
                writer.force_rotate_for_test()
            } else {
                writer.write_entry(make_entry())
            };
            assert!(matches!(failed, Err(WriterError::Io(_))), "{failed:?}");
            assert_eq!(state(&writer), before);
            assert_eq!(hashed_rows(&path).len(), 3, "the bytes landed");
            if !handoff {
                assert!(matches!(
                    writer.require_anchor_current(),
                    Err(WriterError::AppendUnsettled { .. })
                ));
            }

            writer.verify_tip_anchor().unwrap();
            assert_eq!(real_archives(&path).len(), usize::from(handoff));
            assert_settled_and_usable(writer, &path);
        }
    }

    /// After an append whose row reached the file and whose fsync failed, the
    /// strict check reports that append's I/O failure rather than foreign
    /// growth, latches nothing, and passes once a reconciliation replayed the
    /// file.
    #[test]
    fn the_strict_check_reports_an_unsettled_append() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.set_fail_sync_after_entry_write(true);
        writer.write_entry(make_entry()).unwrap_err();
        writer.set_fail_sync_after_entry_write(false);
        let err = writer.require_anchor_current().unwrap_err();
        assert!(
            matches!(err, WriterError::AppendUnsettled { .. }),
            "{err:?}"
        );
        assert!(err.to_string().starts_with("audit.io_error:"), "{err}");
        assert_eq!(writer.log_diverged, None);
        writer.verify_tip_anchor().unwrap();
        writer.require_anchor_current().unwrap();
        writer.write_entry(make_entry()).unwrap();
        assert_eq!(
            kinds(&path),
            [
                "audit_entry_tags_started",
                "tool_invocation",
                "tool_invocation"
            ]
        );
    }

    /// After an append whose fsync failed, the next append refuses the grown file
    /// and latches. The strict check then names that divergence and no longer the
    /// failed write, which no reconciliation can settle any more.
    #[test]
    fn the_strict_check_reports_a_latched_divergence_before_an_unsettled_append() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        writer.set_fail_sync_after_entry_write(true);
        writer.write_entry(make_entry()).unwrap_err();
        writer.set_fail_sync_after_entry_write(false);
        writer.write_entry(make_entry()).unwrap_err();
        assert!(writer.unsettled_write.is_some());
        let err = writer.require_anchor_current().unwrap_err();
        assert!(
            matches!(err, WriterError::TipAnchorMismatch { reason, .. }
                if reason == LOG_GREW_REASON),
            "{err:?}"
        );
    }

    fn consent_row(request_id: &str) -> AuditEntry {
        AuditEntry::new_approval_attested(
            "PaymentSimulated",
            "stellar_pay_commit",
            None,
            "ABCDEFGHIJKLMNOPQRSTUV",
            "cli",
            request_id,
        )
    }

    fn keyed_queue(
        path: &Path,
        store: &Arc<InMemoryTipAnchorStore>,
        key: [u8; 32],
    ) -> super::super::outbox::AuditOutbox {
        super::super::outbox::AuditOutbox::for_log_keyed(path, store.clone(), Zeroizing::new(key))
    }

    /// The request ids of every row in the archives and the active file.
    fn request_ids_across_files(path: &Path) -> Vec<String> {
        let mut files = rotated_archives_newest_first(path);
        files.reverse();
        files.push(path.to_path_buf());
        files
            .iter()
            .flat_map(|file| {
                fs::read_to_string(file)
                    .unwrap()
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .map(|line| serde_json::from_str::<AuditEntry>(line).unwrap().request_id)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// A batch whose delivery rotated the log is recognized through the
    /// owner state after a stop, without reading any archive.
    #[test]
    fn rotation_split_batch_recovers_through_the_item() {
        use super::super::outbox::{outbox_path, test_seam};
        use super::super::rotation::test_seam::set_rotation_threshold;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let mut writer = open_keyed_anchored(&path, &store);
        let outbox = keyed_queue(&path, &store, PRUNE_TEST_KEY);
        let ids = ["one", "two", "three"];
        for id in ids {
            outbox.append(&consent_row(id)).unwrap();
        }
        let threshold = set_rotation_threshold(&path, 1);
        test_seam::arm_stop(&outbox_path(&path), test_seam::Stop::OwnerStored);
        assert!(matches!(writer.drain_outbox(), Err(WriterError::Io(_))));
        drop(threshold);
        assert!(rotated_archives_newest_first(&path).len() >= ids.len());
        let active = fs::read_to_string(&path).unwrap();
        assert!(
            !active.contains("\"one\""),
            "the batch is split across files"
        );
        drop(writer);
        let mut writer = open_keyed_anchored(&path, &store);
        assert_eq!(writer.drain_outbox().unwrap(), 0);
        let delivered = request_ids_across_files(&path);
        for id in ids {
            assert_eq!(
                delivered.iter().filter(|seen| *seen == id).count(),
                1,
                "{id}"
            );
        }
        assert_eq!(
            fs::read(outbox_path(&path)).unwrap(),
            test_seam::generation_line(&PRUNE_TEST_KEY, 1)
        );
    }

    fn outbox_lock_is_held(path: &Path) -> bool {
        matches!(
            AuditWriterLock::acquire(&super::super::outbox::outbox_lock_path(path)),
            Err(WriterError::FileLocked)
        )
    }

    /// A key rotation runs the production steps: it fences the queue, the
    /// key is persisted, and the switch re-signs the lone line under the new
    /// key. It holds the outbox lock from its open through that re-signing.
    /// A crash after the key write and before the re-signing leaves the
    /// fence. An append under the old key then refuses, and so does an open
    /// under the old key. The next drain under the stored key re-signs the
    /// line.
    #[test]
    fn key_rotation_resigns_the_generation_line_and_recovers() {
        use super::super::outbox::{outbox_path, test_seam};
        let generation_line = |key: &[u8; 32], g| test_seam::generation_line(key, g);
        let stale_tag = |error: &WriterError| {
            matches!(
                error,
                WriterError::OutboxUnusable {
                    line: 1,
                    column: 1,
                    reason: "tagged record whose tag does not verify"
                }
            )
        };
        let rotate = |path: &Path, store: &Arc<InMemoryTipAnchorStore>| {
            AuditWriter::open_for_key_rotation(
                path.to_path_buf(),
                Some(Zeroizing::new(PRUNE_TEST_KEY)),
                store.clone(),
                BindingHistory::NotRecorded,
            )
            .unwrap()
        };
        let cut_over = || {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let store = Arc::new(InMemoryTipAnchorStore::new());
            // The keyring holds the key every writer below opens with.
            store.set_reload(Ok(Some(PRUNE_TEST_KEY)));
            let mut writer = open_keyed_anchored(&path, &store);
            keyed_queue(&path, &store, PRUNE_TEST_KEY)
                .append(&consent_row("cutover"))
                .unwrap();
            assert_eq!(writer.drain_outbox().unwrap(), 1);
            assert_eq!(
                fs::read(outbox_path(&path)).unwrap(),
                generation_line(&PRUNE_TEST_KEY, 1)
            );
            drop(writer);
            (dir, path, store)
        };
        // The rotation's steps up to the switch: the open, the anchor check
        // under the old key, the fence, and the key write.
        let fence_and_persist = |path: &Path, store: &Arc<InMemoryTipAnchorStore>| {
            let mut rotation = rotate(path, store);
            assert!(
                outbox_lock_is_held(path),
                "the open retains the outbox lock"
            );
            rotation.require_anchor_current().unwrap();
            assert!(outbox_lock_is_held(path), "the anchor check keeps it");
            rotation.fence_outbox_for_key_change().unwrap();
            assert_eq!(
                fs::read(outbox_path(path)).unwrap(),
                test_seam::fence_line(1)
            );
            assert!(outbox_lock_is_held(path), "the fence keeps it");
            store.set_reload(Ok(Some(OTHER_TEST_KEY)));
            rotation
        };

        let (_dir, path, store) = cut_over();
        let mut rotation = fence_and_persist(&path, &store);
        let probe = path.clone();
        let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = Arc::clone(&held);
        rotation.before_generation_resign = Some(Box::new(move || {
            seen.store(
                outbox_lock_is_held(&probe),
                std::sync::atomic::Ordering::SeqCst,
            );
            false
        }));
        rotation
            .switch_entry_tag_key(Zeroizing::new(OTHER_TEST_KEY), "rotation")
            .unwrap();
        assert!(held.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            fs::read(outbox_path(&path)).unwrap(),
            generation_line(&OTHER_TEST_KEY, 1)
        );
        rotation.verify_tip_anchor().unwrap();
        assert!(outbox_lock_is_held(&path), "the drain keeps it");
        crate::audit_log::resign_chain_root_sidecars(&path, &OTHER_TEST_KEY).unwrap();
        drop(rotation);
        assert!(!outbox_lock_is_held(&path));
        let mut writer =
            AuditWriter::open(path.clone(), Some(keyed_access(OTHER_TEST_KEY, &store))).unwrap();
        keyed_queue(&path, &store, OTHER_TEST_KEY)
            .append(&consent_row("after"))
            .unwrap();
        assert_eq!(writer.drain_outbox().unwrap(), 1);
        assert_eq!(
            fs::read(outbox_path(&path)).unwrap(),
            generation_line(&OTHER_TEST_KEY, 2)
        );
        drop(writer);

        // A crash after the key write and before the re-signing leaves the
        // fence in place.
        let (_dir, path, store) = cut_over();
        let mut rotation = fence_and_persist(&path, &store);
        rotation.before_generation_resign = Some(Box::new(|| true));
        assert!(matches!(
            rotation.switch_entry_tag_key(Zeroizing::new(OTHER_TEST_KEY), "rotation"),
            Err(WriterError::Io(_))
        ));
        drop(rotation);
        crate::audit_log::resign_chain_root_sidecars(&path, &OTHER_TEST_KEY).unwrap();
        let fence = fs::read(outbox_path(&path)).unwrap();
        assert_eq!(fence, test_seam::fence_line(1));
        let owner = store.load_outbox_owner_state(1).unwrap();
        let log = fs::read(&path).unwrap();

        // An append under the old key in that window refuses, and so does
        // one under the stored key: no key verifies the fence.
        for key in [PRUNE_TEST_KEY, OTHER_TEST_KEY] {
            let error = keyed_queue(&path, &store, key)
                .append(&consent_row("old-key"))
                .unwrap_err();
            assert!(stale_tag(&error), "{error:?}");
            assert!(error.to_string().starts_with("audit.outbox_unusable"));
            assert_eq!(fs::read(outbox_path(&path)).unwrap(), fence);
        }

        // An open under the old key refuses before any write.
        let stale = AuditWriter::open(path.clone(), Some(keyed_access(PRUNE_TEST_KEY, &store)));
        assert!(
            matches!(stale, Err(WriterError::AuditKeyReplaced)),
            "{:?}",
            stale.err()
        );
        assert_eq!(fs::read(outbox_path(&path)).unwrap(), fence);
        assert_eq!(fs::read(&path).unwrap(), log);
        assert_eq!(store.load_outbox_owner_state(1).unwrap(), owner);

        // The next open under the stored key re-signs the lone fence line.
        drop(AuditWriter::open(path.clone(), Some(keyed_access(OTHER_TEST_KEY, &store))).unwrap());
        assert_eq!(
            fs::read(outbox_path(&path)).unwrap(),
            generation_line(&OTHER_TEST_KEY, 1),
            "the drain re-signs the lone line of the owned generation"
        );
        assert_eq!(store.load_outbox_owner_state(1).unwrap(), owner);
        assert_eq!(
            request_ids_across_files(&path)
                .iter()
                .filter(|id| *id == "old-key")
                .count(),
            0
        );

        // A row a file writer queues under the old key behind the fence
        // refuses the stored key's drain and stays queued.
        let (_dir, path, store) = cut_over();
        let mut rotation = fence_and_persist(&path, &store);
        rotation.before_generation_resign = Some(Box::new(|| true));
        assert!(matches!(
            rotation.switch_entry_tag_key(Zeroizing::new(OTHER_TEST_KEY), "rotation"),
            Err(WriterError::Io(_))
        ));
        drop(rotation);
        crate::audit_log::resign_chain_root_sidecars(&path, &OTHER_TEST_KEY).unwrap();
        let mut planted = test_seam::fence_line(1);
        let mut row =
            test_seam::tagged_row(&PRUNE_TEST_KEY, 1, 1, 0, &consent_row("old-key")).unwrap();
        row.push(b'\n');
        planted.extend_from_slice(&row);
        fs::write(outbox_path(&path), &planted).unwrap();
        let error = AuditWriter::open(path.clone(), Some(keyed_access(OTHER_TEST_KEY, &store)))
            .unwrap_err();
        assert!(stale_tag(&error), "{error:?}");
        assert!(error.to_string().starts_with("audit.outbox_unusable"));
        assert_eq!(fs::read(outbox_path(&path)).unwrap(), planted);
    }

    /// A key rotation still enrolls a fresh log and keeps its outbox lock,
    /// and waits for an outbox lock another holder releases within the wait.
    #[test]
    fn rotation_keeps_enrollment_and_outbox_wait_behavior() {
        use super::super::outbox::{outbox_lock_path, test_seam};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let store = Arc::new(InMemoryTipAnchorStore::new());
        let rotation = AuditWriter::open_for_key_rotation(
            path.clone(),
            Some(Zeroizing::new(PRUNE_TEST_KEY)),
            store.clone(),
            BindingHistory::NotRecorded,
        )
        .unwrap();
        let record = store.load_carrier_record().unwrap().unwrap();
        assert_eq!((record.generation, record.retired), (1, None));
        assert!(
            outbox_lock_is_held(&path),
            "the enrolling rotation retains the outbox lock"
        );
        drop(rotation);
        assert!(!outbox_lock_is_held(&path));

        // The first contended attempt reports through the channel; the holder
        // then releases, and the waiting open takes the lock. An open that
        // never waits sends nothing, and the bounded receive fails the test.
        let lock_path = outbox_lock_path(&path);
        let (contended, waiting) = std::sync::mpsc::channel();
        test_seam::on_contended(&lock_path, move || {
            contended.send(()).unwrap();
        });
        let holder = AuditWriterLock::acquire(&lock_path).unwrap();
        let rotation = std::thread::scope(|scope| {
            let opened = scope.spawn(|| {
                AuditWriter::open_for_key_rotation(
                    path.clone(),
                    Some(Zeroizing::new(PRUNE_TEST_KEY)),
                    store.clone(),
                    BindingHistory::NotRecorded,
                )
            });
            let signalled = waiting.recv_timeout(std::time::Duration::from_secs(10));
            drop(holder);
            let opened = opened.join().unwrap();
            assert!(signalled.is_ok(), "the open waits for the held lock");
            opened
        })
        .unwrap();
        assert!(
            outbox_lock_is_held(&path),
            "the waiting rotation took the outbox lock"
        );
        drop(rotation);
    }

    /// How the writer keeps the settlement index of
    /// [`super::super::reader::try_value_action_settlement`] across appends,
    /// rotations, prunes, acquisitions and listing changes.
    mod settlement_index {
        use super::*;
        use crate::audit_log::reader::row_file_visits::{LOOKUP_WALK, VERIFY_WALK, observe};
        use crate::audit_log::reader::{ValueActionSettlement, try_value_action_settlement};
        use crate::audit_log::test_helpers::assert_index_matches_walk;

        const FRESH: &str = "ff";

        fn owed_row(envelope_hash: &str) -> AuditEntry {
            AuditEntry::new_value_action_pending(
                "stellar_pay",
                Some("stellar:testnet".to_owned()),
                vec![],
                "6ba7aaac...69060003",
                "GAOTC...PZ6X4",
                7,
                PolicyDecision::Allow,
                Some(envelope_hash.to_owned()),
                Some(format!("nonce-{envelope_hash}")),
                None,
                format!("req-{envelope_hash}"),
                None,
            )
        }

        fn settled_row(envelope_hash: &str) -> AuditEntry {
            AuditEntry::new_value_action_failed(
                "stellar_pay",
                Some("stellar:testnet".to_owned()),
                vec![],
                "6ba7aaac...69060003",
                "submission.failed",
                PolicyDecision::Allow,
                Some(envelope_hash.to_owned()),
                None,
                None,
                format!("req-settled-{envelope_hash}"),
            )
        }

        fn is_owed(answer: &ValueActionSettlement) -> bool {
            matches!(answer, ValueActionSettlement::Owed(_))
        }

        /// The lookups of `hashes` read no row file through a walk.
        fn assert_no_lookup_walk(writer: &AuditWriter, hashes: &[&str]) {
            for hash in hashes {
                let (answer, visits) = observe(|| try_value_action_settlement(writer, hash));
                answer.unwrap();
                assert!(
                    visits.iter().all(|visit| visit.source != LOOKUP_WALK),
                    "hash {hash}: {visits:?}"
                );
            }
        }

        fn owed(writer: &AuditWriter, hash: &str) -> bool {
            is_owed(&try_value_action_settlement(writer, hash).unwrap())
        }

        /// Rewrites the first occurrence of `from` in `file` with `to`, of
        /// equal length.
        fn edit_in_place(file: &Path, from: &str, to: &str) {
            assert_eq!(from.len(), to.len());
            let contents = fs::read_to_string(file).unwrap();
            assert!(contents.contains(from), "{from} in {}", file.display());
            fs::write(file, contents.replacen(from, to, 1)).unwrap();
        }

        /// Flips the first hexadecimal digit after `marker` in `file`.
        fn flip_hex_after(file: &Path, marker: &str) {
            let mut contents = fs::read_to_string(file).unwrap();
            let at = contents.find(marker).unwrap() + marker.len();
            let digit = &contents[at..=at];
            let flipped = if digit == "0" { "1" } else { "0" };
            contents.replace_range(at..=at, flipped);
            fs::write(file, contents).unwrap();
        }

        #[test]
        fn committed_appends_update_lookup_without_changing_audit_bytes() {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let (mut writer, store) = anchored_pruning_fixture(&path, 1);
            let all = ["e1", "e2", "e3", "e4", FRESH];

            writer.write_entry(owed_row("e1")).unwrap();
            assert!(owed(&writer, "e1"));
            writer.write_built(|_| settled_row("e1")).unwrap();
            assert_eq!(
                try_value_action_settlement(&writer, "e1").unwrap(),
                ValueActionSettlement::Settled
            );
            super::super::super::outbox::AuditOutbox::for_log(
                &path,
                Arc::clone(&store) as Arc<dyn TipAnchorStore>,
            )
            .append(&AuditEntry::new_profile_halted(
                "settlement-index",
                "2026-10-31T12:00:00Z",
                Some("drain"),
                "req-drain",
            ))
            .unwrap();
            writer.write_entry(owed_row("e2")).unwrap();
            assert!(kinds(&path).contains(&"profile_halted".to_owned()));
            assert!(owed(&writer, "e2"));
            assert_no_lookup_walk(&writer, &all);
            assert_index_matches_walk(&writer, &all);

            // A lookup changes no audit byte.
            let bytes = fs::read(&path).unwrap();
            assert_index_matches_walk(&writer, &all);
            assert_eq!(fs::read(&path).unwrap(), bytes);

            // A row written but not synced is past the tip: it neither enters
            // the index nor moves the tip the index ends at.
            let tip = writer.end_offset();
            writer.set_fail_sync_after_entry_write(true);
            writer.write_entry(owed_row("e3")).unwrap_err();
            writer.set_fail_sync_after_entry_write(false);
            assert_eq!(writer.end_offset(), tip);
            assert!(fs::read(&path).unwrap().len() as u64 > tip);
            assert_eq!(
                try_value_action_settlement(&writer, "e3").unwrap(),
                ValueActionSettlement::OwedWithoutLegs
            );
            assert_no_lookup_walk(&writer, &all);
            assert_index_matches_walk(&writer, &all);

            // Reconciliation replays the row into the verified log, and the
            // index follows.
            writer.verify_tip_anchor().unwrap();
            assert!(writer.end_offset() > tip);
            assert!(owed(&writer, "e3"));
            assert_index_matches_walk(&writer, &all);

            // A refused append writes nothing and changes no answer.
            let bytes = fs::read(&path).unwrap();
            writer.refuse_appends_for_test(0, usize::MAX);
            writer.write_entry(owed_row("e4")).unwrap_err();
            writer.refuse_appends_for_test(0, 0);
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert_eq!(
                try_value_action_settlement(&writer, "e4").unwrap(),
                ValueActionSettlement::OwedWithoutLegs
            );
            assert_no_lookup_walk(&writer, &all);
            assert_index_matches_walk(&writer, &all);
        }

        #[test]
        fn lookup_rotation_restart_and_pruning_preserve_retained_answers() {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let (mut writer, store) = anchored_pruning_fixture(&path, 0);
            let all = ["r1", "r2", "r3", "r4", FRESH];
            writer.write_entry(owed_row("r1")).unwrap();
            writer.write_entry(owed_row("r2")).unwrap();
            writer.write_entry(settled_row("r2")).unwrap();
            rotate_pruning_fixture(&mut writer);
            writer.write_entry(owed_row("r3")).unwrap();
            for _ in 1..MAX_ROTATED_FILES {
                rotate_pruning_fixture(&mut writer);
                assert!(owed(&writer, "r1"), "a retained obligation survives");
                assert!(owed(&writer, "r3"));
                assert_no_lookup_walk(&writer, &all);
                assert_index_matches_walk(&writer, &all);
            }
            assert_eq!(
                rotated_archives_newest_first(&path).len(),
                MAX_ROTATED_FILES
            );

            // The next rotation prunes the archive holding r1 and r2, and the
            // index drops their rows with no walk.
            rotate_pruning_fixture(&mut writer);
            assert_eq!(
                rotated_archives_newest_first(&path).len(),
                MAX_ROTATED_FILES
            );
            assert_no_lookup_walk(&writer, &["r2", "r1", "r3", FRESH]);
            for hash in ["r2", "r1"] {
                assert_eq!(
                    try_value_action_settlement(&writer, hash).unwrap(),
                    ValueActionSettlement::OwedWithoutLegs,
                    "{hash} left with its archive"
                );
            }
            assert!(owed(&writer, "r3"));
            assert_no_lookup_walk(&writer, &all);
            assert_index_matches_walk(&writer, &all);

            // A restart rebuilds the same answers from the verification walk.
            drop(writer);
            let mut writer =
                AuditWriter::open(path.clone(), Some(keyed_access(PRUNE_TEST_KEY, &store)))
                    .unwrap();
            assert!(owed(&writer, "r3"));
            assert_no_lookup_walk(&writer, &all);
            assert_index_matches_walk(&writer, &all);

            // A prune that stops keeps the excess archive, and its obligation.
            writer.write_entry(owed_row("r4")).unwrap();
            writer.skip_prune_removal = true;
            rotate_pruning_fixture(&mut writer);
            writer.skip_prune_removal = false;
            assert_eq!(
                rotated_archives_newest_first(&path).len(),
                MAX_ROTATED_FILES + 1
            );
            assert!(owed(&writer, "r3"), "the excess archive keeps r3");
            assert!(owed(&writer, "r4"));
            assert_no_lookup_walk(&writer, &all);
            assert_index_matches_walk(&writer, &all);
            drop(writer);
            let writer =
                AuditWriter::open(path.clone(), Some(keyed_access(PRUNE_TEST_KEY, &store)))
                    .unwrap();
            assert!(owed(&writer, "r3"));
            assert_no_lookup_walk(&writer, &all);
            assert_index_matches_walk(&writer, &all);
        }

        /// A cached keyed writer whose middle archive holds an owed row and
        /// whose active file holds another.
        fn tamper_fixture(
            path: &Path,
            name: &str,
            rotations: usize,
        ) -> (Arc<Mutex<AuditWriter>>, Arc<InMemoryTipAnchorStore>) {
            let (handle, store) = cached_history_fixture(path, name, rotations);
            {
                let mut writer = handle.lock().unwrap();
                writer.write_entry(owed_row("t1")).unwrap();
                rotate_pruning_fixture(&mut writer);
                rotate_pruning_fixture(&mut writer);
                writer.write_entry(owed_row("t2")).unwrap();
                assert!(owed(&writer, "t1") && owed(&writer, "t2"));
            }
            (handle, store)
        }

        #[test]
        fn every_keyed_acquisition_rechecks_tampered_history() {
            type Damage = (&'static str, usize, fn(&Path));
            let damages: [Damage; 5] = [
                ("chain", 1, |path| {
                    let archives = rotated_archives_newest_first(path);
                    edit_in_place(
                        &archives[1],
                        "\"tool\":\"stellar_pay\"",
                        "\"tool\":\"stellar_paY\"",
                    );
                }),
                ("bridge", 1, |path| {
                    let archives = rotated_archives_newest_first(path);
                    let contents = fs::read_to_string(&archives[0]).unwrap();
                    let handoff = contents.lines().last().unwrap();
                    let marker = "\"request_id\":\"";
                    let at = contents.rfind(handoff).unwrap() + handoff.find(marker).unwrap();
                    let mut edited = contents.clone();
                    let digit = at + marker.len();
                    let flipped = if &contents[digit..=digit] == "0" {
                        "1"
                    } else {
                        "0"
                    };
                    edited.replace_range(digit..=digit, flipped);
                    fs::write(&archives[0], edited).unwrap();
                }),
                ("root tag", 1, |path| {
                    let archives = rotated_archives_newest_first(path);
                    let sidecar = hmac_sidecar_path(&archives[1]);
                    let tag = fs::read_to_string(&sidecar).unwrap();
                    let flipped = if tag.starts_with('0') { "1" } else { "0" };
                    fs::write(&sidecar, format!("{flipped}{}", &tag[1..])).unwrap();
                }),
                ("entry tag", 1, |path| {
                    let archives = rotated_archives_newest_first(path);
                    flip_hex_after(&archives[1], "\"entry_tag\":\"");
                }),
                ("prune marker", MAX_ROTATED_FILES + 2, |path| {
                    let mut marker = read_prune_marker(path).unwrap().unwrap();
                    marker.tag = Some(ZERO_BLOCK_HASH.to_owned());
                    fs::write(
                        prune_marker_path(path),
                        serde_json::to_vec(&marker).unwrap(),
                    )
                    .unwrap();
                }),
            ];
            for (damage, rotations, apply) in damages {
                for cached in [false, true] {
                    let dir = TempDir::new().unwrap();
                    let path = dir.path().join("audit.jsonl");
                    let name = format!("settlement-tamper-{damage}-{cached}");
                    let (handle, store) = tamper_fixture(&path, &name, rotations);
                    if cached {
                        apply(&path);
                        let (acquired, visits) = observe(|| {
                            AuditWriterRegistry::get_or_open_keyed(
                                &name,
                                &path,
                                keyed_access(PRUNE_TEST_KEY, &store),
                            )
                        });
                        assert!(
                            matches!(acquired, Err(WriterError::RetainedHistoryUnverified(_))),
                            "{damage}, cached: {acquired:?}"
                        );
                        // The marker check refuses before any file is read.
                        assert_eq!(
                            visits.iter().any(|visit| visit.source == VERIFY_WALK),
                            damage != "prune marker",
                            "{damage}: {visits:?}"
                        );
                        // The held writer keeps no answer the failed walk would
                        // have refreshed.
                        let writer = handle.lock().unwrap();
                        assert_index_matches_walk(&writer, &["t1", "t2", FRESH]);
                    } else {
                        drop(handle);
                        AuditWriterRegistry::remove_for_test(&name);
                        apply(&path);
                        let opened = AuditWriter::open(
                            path.clone(),
                            Some(keyed_access(PRUNE_TEST_KEY, &store)),
                        );
                        // The open's own replay of the newest archive's
                        // handoff refuses a broken bridge before the walk.
                        assert!(
                            matches!(
                                opened,
                                Err(WriterError::RetainedHistoryUnverified(_)
                                    | WriterError::ChainBrokenAtOpen { .. })
                            ),
                            "{damage}, fresh: {:?}",
                            opened.err()
                        );
                    }
                    AuditWriterRegistry::remove_for_test(&name);
                }
            }
        }

        #[test]
        fn failed_index_refresh_never_publishes_partial_answers() {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let name = "settlement-failed-refresh";
            let (handle, store) = tamper_fixture(&path, name, 1);
            {
                let writer = handle.lock().unwrap();
                let (answer, visits) = observe(|| try_value_action_settlement(&writer, FRESH));
                assert_eq!(answer.unwrap(), ValueActionSettlement::OwedWithoutLegs);
                assert!(visits.is_empty(), "the cached index is complete");
            }
            // The newest archive breaks, so the verification walk has read
            // every older file's rows before it refuses.
            let archives = rotated_archives_newest_first(&path);
            edit_in_place(
                &archives[0],
                "\"tool\":\"stellar_pay_commit\"",
                "\"tool\":\"stellar_pay_commiT\"",
            );
            let (acquired, visits) = observe(|| {
                AuditWriterRegistry::get_or_open_keyed(
                    name,
                    &path,
                    keyed_access(PRUNE_TEST_KEY, &store),
                )
            });
            assert!(matches!(
                acquired,
                Err(WriterError::RetainedHistoryUnverified(_))
            ));
            let verified = visits
                .iter()
                .filter(|visit| visit.source == VERIFY_WALK)
                .count();
            assert_eq!(verified, archives.len(), "every archive was read");
            assert!(visits.iter().any(|visit| visit.rows > 0));

            let writer = handle.lock().unwrap();
            // The active file still answers t2; every lookup that reaches the
            // broken archive refuses, as the walk does.
            assert!(owed(&writer, "t2"));
            for hash in ["t1", FRESH] {
                assert!(
                    try_value_action_settlement(&writer, hash).is_err(),
                    "{hash} reaches the broken archive"
                );
            }
            assert_index_matches_walk(&writer, &["t1", "t2", FRESH]);
            drop(writer);
            drop(handle);
            AuditWriterRegistry::remove_for_test(name);
        }

        #[test]
        fn changed_archive_listing_rebuilds_or_refuses_before_append() {
            let all = ["l1", "l2", FRESH];
            let fixture = |dir: &TempDir| {
                let path = dir.path().join("audit.jsonl");
                let (mut writer, store) = anchored_pruning_fixture(&path, 0);
                writer.write_entry(owed_row("l1")).unwrap();
                for _ in 0..MAX_ROTATED_FILES {
                    rotate_pruning_fixture(&mut writer);
                }
                writer.write_entry(owed_row("l2")).unwrap();
                assert!(owed(&writer, "l1") && owed(&writer, "l2"));
                assert_no_lookup_walk(&writer, &all);
                (path, writer, store)
            };

            // An archive-shaped directory refuses every lookup that reaches it.
            let dir = TempDir::new().unwrap();
            let (path, writer, _store) = fixture(&dir);
            let bytes = fs::read(&path).unwrap();
            let mut planted = path.clone().into_os_string();
            planted.push(".20260428T123456");
            fs::create_dir(&planted).unwrap();
            assert!(owed(&writer, "l2"), "the active file answers first");
            assert!(owed(&writer, "l1"), "a newer archive answers first");
            assert!(try_value_action_settlement(&writer, FRESH).is_err());
            assert_index_matches_walk(&writer, &all);
            assert_eq!(fs::read(&path).unwrap(), bytes);
            drop(writer);

            // A removed middle archive breaks the bridge.
            let dir = TempDir::new().unwrap();
            let (path, writer, _store) = fixture(&dir);
            let bytes = fs::read(&path).unwrap();
            let archives = rotated_archives_newest_first(&path);
            fs::remove_file(&archives[4]).unwrap();
            assert!(owed(&writer, "l2"));
            assert!(try_value_action_settlement(&writer, FRESH).is_err());
            assert_index_matches_walk(&writer, &all);
            assert_eq!(fs::read(&path).unwrap(), bytes);
            drop(writer);

            // A valid changed history, a prune finished outside the writer
            // after its marker was written, refreshes the answers.
            let dir = TempDir::new().unwrap();
            let (path, mut writer, _store) = fixture(&dir);
            writer.skip_prune_removal = true;
            rotate_pruning_fixture(&mut writer);
            writer.skip_prune_removal = false;
            assert!(owed(&writer, "l1"), "the marked archive is still listed");
            let oldest = rotated_archives_newest_first(&path).pop().unwrap();
            fs::remove_file(&oldest).unwrap();
            fs::remove_file(hmac_sidecar_path(&oldest)).unwrap();
            assert_eq!(
                try_value_action_settlement(&writer, "l1").unwrap(),
                ValueActionSettlement::OwedWithoutLegs
            );
            assert!(owed(&writer, "l2"));
            assert_eq!(
                try_value_action_settlement(&writer, FRESH).unwrap(),
                ValueActionSettlement::OwedWithoutLegs
            );
            assert_index_matches_walk(&writer, &all);
            assert_no_lookup_walk(&writer, &all);
        }

        #[test]
        fn detect_partial_last_entry_skips_trailing_newlines_across_windows() {
            use crate::audit_log::verify::{PartialRotationState, VerifyError};
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("audit.jsonl");
            let mut content = Vec::with_capacity(4097);
            content.push(b'{');
            content.resize(4097, b'\n');
            fs::write(&path, content).unwrap();

            let err = AuditWriter::open(path, None).unwrap_err();
            assert!(
                matches!(
                    err,
                    WriterError::IntegrityViolation(VerifyError::PartialRotation {
                        state: PartialRotationState::PartialHandoffWrite { .. },
                        ..
                    })
                ),
                "expected PartialHandoffWrite, got {err:?}"
            );
        }

        #[cfg(unix)]
        #[test]
        fn sidecar_path_preserves_distinct_non_utf8_log_names() {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt as _;
            let a = Path::new("/tmp/audit").join(OsStr::from_bytes(b"log_a_\xff.jsonl"));
            let b = Path::new("/tmp/audit").join(OsStr::from_bytes(b"log_b_\xfe.jsonl"));
            assert_ne!(
                sidecar_path(&a, ".lock"),
                sidecar_path(&b, ".lock"),
                "distinct non-UTF-8 logs must not collide on the same sidecar path"
            );
        }

        #[cfg(unix)]
        #[test]
        fn open_refuses_non_utf8_filename_without_creating_files() {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt as _;

            let dir = TempDir::new().unwrap();
            let bad_name = OsString::from_vec(vec![b'a', 0xFF, b'.', b'j', b's', b'o', b'n']);
            let path = dir.path().join(PathBuf::from(bad_name));

            let err = AuditWriter::open(path, None).unwrap_err();
            assert!(
                matches!(
                    err,
                    WriterError::PathContract { ref detail }
                        if detail == "audit log path has no UTF-8 file name"
                ),
                "expected PathContract for non-UTF-8 filename, got {err:?}"
            );
            assert_eq!(
                fs::read_dir(dir.path()).unwrap().count(),
                0,
                "refused open must leave the directory untouched"
            );
        }

        #[cfg(windows)]
        #[test]
        fn open_refuses_non_utf16_filename_without_creating_files() {
            use std::ffi::OsString;
            use std::os::windows::ffi::OsStringExt as _;

            let dir = TempDir::new().unwrap();
            let bad_name = OsString::from_wide(&[
                0x0061, // 'a'
                0xD800, // unpaired surrogate
                0x002E, // '.'
                0x006A, // 'j'
                0x0073, // 's'
                0x006F, // 'o'
                0x006E, // 'n'
            ]);
            let path = dir.path().join(PathBuf::from(bad_name));

            let err = AuditWriter::open(path, None).unwrap_err();
            assert!(
                matches!(
                    err,
                    WriterError::PathContract { ref detail }
                        if detail == "audit log path has no UTF-8 file name"
                ),
                "expected PathContract for non-UTF-16 filename, got {err:?}"
            );
            assert_eq!(
                fs::read_dir(dir.path()).unwrap().count(),
                0,
                "refused open must leave the directory untouched"
            );
        }

        #[test]
        fn open_refuses_path_ending_in_parent_dir_without_creating_files() {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("sub").join("..");
            assert!(path.parent().is_some());
            assert!(path.file_name().is_none());

            let err = AuditWriter::open(path, None).unwrap_err();
            assert!(
                matches!(
                    err,
                    WriterError::PathContract { ref detail }
                        if detail == "audit log path has no UTF-8 file name"
                ),
                "expected PathContract for path ending in .., got {err:?}"
            );
            assert_eq!(
                fs::read_dir(dir.path()).unwrap().count(),
                0,
                "refused open must not create parent directories or sidecars"
            );
        }

        #[cfg(unix)]
        #[test]
        fn registry_refuses_non_utf8_filename_even_when_profile_is_cached() {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt as _;

            let dir = TempDir::new().unwrap();
            let valid_path = dir.path().join("valid.jsonl");
            let profile = format!("registry-non-utf8-{}", uuid::Uuid::new_v4());

            let handle = AuditWriterRegistry::get_or_open_unkeyed(&profile, &valid_path).unwrap();
            let bad_name = OsString::from_vec(vec![b'a', 0xFF, b'.', b'j', b's', b'o', b'n']);
            let bad_path = dir.path().join(PathBuf::from(bad_name));

            let err = AuditWriterRegistry::get_or_open_unkeyed(&profile, &bad_path).unwrap_err();
            drop(handle);
            AuditWriterRegistry::remove_for_test(&profile);

            assert!(
                matches!(
                    err,
                    WriterError::PathContract { ref detail }
                        if detail == "audit log path has no UTF-8 file name"
                ),
                "expected PathContract for non-UTF-8 filename on cached profile, got {err:?}"
            );
        }

        #[cfg(windows)]
        #[test]
        fn registry_refuses_non_utf16_filename_even_when_profile_is_cached() {
            use std::ffi::OsString;
            use std::os::windows::ffi::OsStringExt as _;

            let dir = TempDir::new().unwrap();
            let valid_path = dir.path().join("valid.jsonl");
            let profile = format!("registry-non-utf16-{}", uuid::Uuid::new_v4());

            let handle = AuditWriterRegistry::get_or_open_unkeyed(&profile, &valid_path).unwrap();
            let bad_name = OsString::from_wide(&[
                0x0061, // 'a'
                0xD800, // unpaired surrogate
                0x002E, // '.'
                0x006A, // 'j'
                0x0073, // 's'
                0x006F, // 'o'
                0x006E, // 'n'
            ]);
            let bad_path = dir.path().join(PathBuf::from(bad_name));

            let err = AuditWriterRegistry::get_or_open_unkeyed(&profile, &bad_path).unwrap_err();
            drop(handle);
            AuditWriterRegistry::remove_for_test(&profile);

            assert!(
                matches!(
                    err,
                    WriterError::PathContract { ref detail }
                        if detail == "audit log path has no UTF-8 file name"
                ),
                "expected PathContract for non-UTF-16 filename on cached profile, got {err:?}"
            );
        }
    }
}

#[cfg(test)]
#[path = "carrier_tests.rs"]
mod carrier_tests;
