//! Leases and releases channels with an audit row.
//!
//! Both functions skip the row when the writer is `None`. A failed audit write is
//! logged at `warn` and does not change the result. A lease that is dropped
//! instead of released writes no `ChannelReleased` row.

use std::sync::{Arc, Mutex};

use stellar_agent_core::audit_log::entry::AuditEntry;
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::observability::redact_strkey_first5_last5;

use crate::error::PoolError;
use crate::pool::{ChannelLease, ChannelPool, TerminalOutcome};

/// Leases a free channel and records a `ChannelAcquired` audit row.
///
/// `request_id` is the ID of the submission that uses the channel, so that its
/// audit rows can be matched. [`ChannelLease`] states how the lease ends.
///
/// # Errors
///
/// [`PoolError::PoolExhausted`] when no channel is free. The call does not wait.
pub fn acquire(
    pool: &ChannelPool,
    audit_writer: Option<&Arc<Mutex<AuditWriter>>>,
    request_id: &str,
) -> Result<ChannelLease, PoolError> {
    let lease = pool.acquire()?;

    if let Some(writer) = audit_writer {
        let entry = AuditEntry::new_channel_acquired(
            redact_strkey_first5_last5(lease.public_key()),
            lease.index(),
            request_id,
        );
        emit_audit(writer, entry);
    }

    Ok(lease)
}

/// Returns a lease to the pool and records a `ChannelReleased` audit row.
///
/// Pass the `request_id` that [`acquire`] got. [`TerminalOutcome`] states the
/// effect of `outcome` on the channel, which is free before the row is written.
pub fn release(
    pool: &ChannelPool,
    lease: ChannelLease,
    outcome: TerminalOutcome,
    audit_writer: Option<&Arc<Mutex<AuditWriter>>>,
    request_id: &str,
) {
    let index = lease.index();
    let public_key = lease.public_key().to_owned();

    pool.release(lease, outcome);

    if let Some(writer) = audit_writer {
        let entry = AuditEntry::new_channel_released(
            redact_strkey_first5_last5(&public_key),
            index,
            terminal_outcome_str(outcome),
            request_id,
        );
        emit_audit(writer, entry);
    }
}

/// Logs a failed write instead of returning it, because the channel has already
/// changed state when the row is written. The function is synchronous, so the
/// writer lock is never held across an `.await`.
fn emit_audit(writer: &Arc<Mutex<AuditWriter>>, entry: AuditEntry) {
    match writer.lock() {
        Ok(mut w) => {
            if let Err(e) = w.write_entry(entry) {
                tracing::warn!(
                    error = %e,
                    "allocator: failed to write audit entry (non-fatal)"
                );
            }
        }
        Err(_) => {
            tracing::warn!("allocator: audit writer mutex poisoned (non-fatal)");
        }
    }
}

/// The values are part of the audit log format.
fn terminal_outcome_str(outcome: TerminalOutcome) -> &'static str {
    match outcome {
        TerminalOutcome::Success => "success",
        TerminalOutcome::TxBadSeq => "tx_bad_seq",
        TerminalOutcome::Failed => "failed",
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "unit tests"
    )]

    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use stellar_agent_core::audit_log::schema::EventKind;
    use stellar_agent_core::audit_log::writer::AuditWriter;

    use super::*;
    use crate::ChannelRecord;
    use crate::pool::{ChannelPool, TerminalOutcome};

    fn open_writer() -> (tempfile::TempDir, Arc<Mutex<AuditWriter>>) {
        let dir = tempfile::tempdir().unwrap();
        let path: PathBuf = dir.path().join("audit.jsonl");
        let writer = AuditWriter::open(path, None).unwrap();
        (dir, Arc::new(Mutex::new(writer)))
    }

    fn make_pool() -> ChannelPool {
        let ch = ChannelRecord::new(
            1,
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
        );
        ChannelPool::from_records(vec![ch], vec![100]).unwrap()
    }

    /// `acquire` emits exactly one `ChannelAcquired` row with a redacted channel.
    #[test]
    fn acquire_emits_channel_acquired() {
        let pool = make_pool();
        let (_dir, writer) = open_writer();

        let lease = acquire(&pool, Some(&writer), "req-test-acq").unwrap();
        assert_eq!(lease.index(), 1);

        // Verify the audit entry was written.
        let w = writer.lock().unwrap();
        let path = w.path().to_path_buf();
        drop(w);

        let content = std::fs::read_to_string(&path).unwrap();
        let entry: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        // AuditEntry.event_kind uses #[serde(flatten)] and EventKind uses
        // #[serde(tag = "kind", rename_all = "snake_case")], so the discriminant
        // and variant fields appear at the top level of the JSON object.
        assert_eq!(entry["kind"], "channel_acquired");
        assert_eq!(entry["index"], 1);
        // channel_redacted must be first-5-last-5 (not full strkey)
        let ch_red = entry["channel_redacted"].as_str().unwrap();
        assert!(
            ch_red.len() < 56,
            "channel_redacted should be shorter than full strkey"
        );
        assert!(ch_red.contains("..."), "channel_redacted must be redacted");
    }

    /// `release` emits exactly one `ChannelReleased` row with the correct outcome.
    #[test]
    fn release_emits_channel_released_with_outcome() {
        let pool = make_pool();
        let (_dir, writer) = open_writer();

        // Acquire first (no writer for acquire in this test).
        let lease = pool.acquire().unwrap();

        // Release with Success outcome, with audit writer.
        release(
            &pool,
            lease,
            TerminalOutcome::Success,
            Some(&writer),
            "req-test-rel",
        );

        let w = writer.lock().unwrap();
        let path = w.path().to_path_buf();
        drop(w);

        let content = std::fs::read_to_string(&path).unwrap();
        let entry: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        // AuditEntry.event_kind uses #[serde(flatten)] and EventKind uses
        // #[serde(tag = "kind", rename_all = "snake_case")], so the discriminant
        // and variant fields appear at the top level of the JSON object.
        assert_eq!(entry["kind"], "channel_released");
        assert_eq!(entry["outcome"], "success");
        assert_eq!(entry["index"], 1);
        let ch_red = entry["channel_redacted"].as_str().unwrap();
        assert!(
            ch_red.len() < 56,
            "channel_redacted should be shorter than full strkey"
        );
    }

    /// `acquire` without a writer does not panic or write anything.
    #[test]
    fn acquire_without_writer_is_noop() {
        let pool = make_pool();
        let lease = acquire(&pool, None, "req-no-writer").unwrap();
        assert_eq!(lease.index(), 1);
    }

    /// `terminal_outcome_str` maps all variants to the documented strings.
    #[test]
    fn terminal_outcome_str_values() {
        assert_eq!(terminal_outcome_str(TerminalOutcome::Success), "success");
        assert_eq!(
            terminal_outcome_str(TerminalOutcome::TxBadSeq),
            "tx_bad_seq"
        );
        assert_eq!(terminal_outcome_str(TerminalOutcome::Failed), "failed");
    }

    /// Verify `EventKind::ChannelAcquired` and `ChannelReleased` are constructed
    /// by the entry constructors (schema round-trip).
    #[test]
    fn entry_constructors_schema_round_trip() {
        let acq = AuditEntry::new_channel_acquired("GAAAA...BBBBB", 3, "req-rt");
        assert!(
            matches!(acq.event_kind, EventKind::ChannelAcquired { index: 3, .. }),
            "unexpected event_kind"
        );

        let rel = AuditEntry::new_channel_released("GAAAA...BBBBB", 3, "success", "req-rt");
        assert!(
            matches!(rel.event_kind, EventKind::ChannelReleased { index: 3, .. }),
            "unexpected event_kind"
        );
    }
}
