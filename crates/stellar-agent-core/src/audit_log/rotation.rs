//! Retention policy, prune marker and root re-signing of the audit log.
//!
//! [`AuditWriter`](super::writer::AuditWriter) alone decides when to rotate and
//! what to prune.
//!
//! # Cross-file bridge
//!
//! The last entry of an archive is an `AuditRotationHandoff`. Its
//! `next_file_name` holds the name of the archive itself, not of the file that
//! follows. `audit verify` compares it with the real name, so an archive put
//! under another name is detected. The first entry of the next file names the
//! chain hash of the handoff as its predecessor.

/// The size in bytes at which the active file is due for rotation: 10 MiB.
///
/// The writer compares the size before it appends a row, so a file can end past
/// the threshold.
pub const ROTATION_THRESHOLD_BYTES: u64 = 10 * 1024 * 1024;

/// The number of archives a rotation keeps.
///
/// A prune that stops keeps the excess archives, so more can be present. Open
/// and verify refuse with `audit.too_many_rotated_files` past 21 archives.
pub const MAX_ROTATED_FILES: usize = 10;

use std::fs::{self, OpenOptions};
use std::io::{BufReader, Write as _};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::carriers::entry_exists;
use super::chain::{ZERO_BLOCK_HASH, sign_chain_root, verify_chain_root};
use super::entry::AuditEntry;
use super::verify::{
    SIDECAR_READ_CAP, VerifyError, collect_file_chain, open_regular_file, read_small_regular_file,
};
use super::writer::{
    MAX_ROW_BYTES, hmac_sidecar_path, is_blank_line, parse_row, prune_marker_path,
    read_line_within, utf8_log_file_name,
};
use crate::redact::describe_json_error;
use crate::regular_file::FileAccess;

/// Schema version of the `<log>.pruned` marker. Readers refuse any other.
pub(super) const PRUNE_MARKER_VERSION: u32 = 1;

/// A file name and the hash that the first entry of that file chains from.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct PruneSeed {
    pub(super) file: String,
    pub(super) initial_prev_hash: String,
}

/// The signed part of the prune marker.
///
/// The field order is the signed byte layout: a reordered field invalidates
/// every stored tag. `previous` names the archive whose removal the marker
/// covers, so a crash before that removal leaves a history that still verifies.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct PruneMarkerData {
    pub(super) version: u32,
    pub(super) oldest: PruneSeed,
    pub(super) previous: Option<PruneSeed>,
    pub(super) pruned_files: u64,
}

/// The `<log>.pruned` marker: where the retained history starts.
///
/// `tag` is null when an unkeyed writer wrote the marker.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct PruneMarker {
    #[serde(flatten)]
    pub(super) data: PruneMarkerData,
    pub(super) tag: Option<String>,
}

/// The marker records no seed for the oldest retained file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MarkerNamesNoBoundary;

/// Returns the hash that the oldest retained file must chain from.
///
/// The prune, `audit verify` and the reader all take the start of the history
/// from here, so they agree on it. `oldest` is a file name without a directory.
/// Without a marker the file must start from the zero seed, so a lost marker
/// makes a pruned history refuse.
///
/// # Errors
///
/// [`MarkerNamesNoBoundary`] when the marker names `oldest` as neither
/// boundary. The marker then describes another history, so the caller must not
/// choose a start: archives or the marker were changed outside the prune.
pub(super) fn oldest_retained_seed<'marker>(
    marker: Option<&'marker PruneMarker>,
    oldest: &str,
) -> Result<&'marker str, MarkerNamesNoBoundary> {
    match marker {
        None => Ok(ZERO_BLOCK_HASH),
        Some(marker) => marker.seed_for(oldest).ok_or(MarkerNamesNoBoundary),
    }
}

impl PruneMarker {
    fn seed_for(&self, file: &str) -> Option<&str> {
        std::iter::once(&self.data.oldest)
            .chain(self.data.previous.as_ref())
            .find(|seed| seed.file == file)
            .map(|seed| seed.initial_prev_hash.as_str())
    }

    /// The bytes the tag covers.
    ///
    /// The audit key also signs chain roots. The label keeps the two apart,
    /// because the canonical body of an entry starts with `{`.
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"stellar-agent-audit-prune:v1".to_vec();
        #[allow(
            clippy::expect_used,
            reason = "PruneMarkerData holds only integers, strings, and structs with derived Serialize"
        )]
        serde_json::to_writer(&mut bytes, &self.data)
            .expect("PruneMarkerData serialization to Vec<u8> is infallible");
        bytes
    }

    /// Whether the marker carries a tag that verifies under `key`.
    ///
    /// A null tag never does. A marker written by an unkeyed writer therefore
    /// stops a keyed prune until `profile rotate-audit-key` signs it.
    pub(super) fn verify_tag(&self, key: &[u8; 32]) -> bool {
        let Some(tag) = &self.tag else {
            return false;
        };
        let bytes = self.signing_bytes();
        verify_chain_root(key, &bytes, tag).is_ok()
    }

    /// Signs the marker, or clears its tag without a key, and replaces the
    /// file.
    ///
    /// The prune removes an archive only after this returned `Ok` for the marker
    /// that covers the removal. See [`write_sidecar_atomic`] for the durability.
    pub(super) fn write(&mut self, log_path: &Path, key: Option<&[u8; 32]>) -> Result<(), String> {
        self.tag = key
            .map(|key| {
                let bytes = self.signing_bytes();
                sign_chain_root(key, &bytes).map_err(|e| e.to_string())
            })
            .transpose()?;
        #[allow(
            clippy::expect_used,
            reason = "PruneMarker holds only integers, strings, and structs with derived Serialize"
        )]
        let bytes =
            serde_json::to_vec(self).expect("PruneMarker serialization to Vec<u8> is infallible");
        write_sidecar_atomic(&prune_marker_path(log_path), &bytes)
    }
}

/// Reads the `<log>.pruned` marker, or `None` when the file does not exist.
///
/// The tag is not checked here. A caller with the key must call
/// [`PruneMarker::verify_tag`] before it trusts the recorded boundaries.
///
/// # Errors
///
/// [`VerifyError::ParseError`] naming the marker file when it is longer than
/// [`SIDECAR_READ_CAP`], does not parse or has another version. Any other
/// [`VerifyError`] when it cannot be read as a regular file.
pub(super) fn read_prune_marker(log_path: &Path) -> Result<Option<PruneMarker>, VerifyError> {
    let path = prune_marker_path(log_path);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let malformed = |detail: String| VerifyError::ParseError {
        line: 1,
        detail: format!("{name}: {detail}"),
    };
    let bytes = match read_small_regular_file(&path, SIDECAR_READ_CAP) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Err(malformed(format!(
                "the marker exceeds {SIDECAR_READ_CAP} bytes"
            )));
        }
        Err(VerifyError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let marker: PruneMarker = serde_json::from_slice(&bytes)
        .map_err(|e| malformed(format!("the marker {}", describe_json_error(&e))))?;
    if marker.data.version != PRUNE_MARKER_VERSION {
        return Err(malformed("unsupported prune marker version".to_owned()));
    }
    Ok(Some(marker))
}

/// The error of [`resign_chain_root_sidecars`].
///
/// The files before the failed one already carry the new tag. Once the cause is
/// fixed, a repeated call with the same key completes the rest.
#[derive(Debug)]
pub enum SidecarResignError {
    /// The log path has no UTF-8 file name, or its files cannot be listed.
    Discovery(String),
    /// One file could not be read, signed or written.
    File {
        /// Name of the log file or of the prune marker.
        file: String,
        /// The cause.
        detail: String,
    },
}

impl std::fmt::Display for SidecarResignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Discovery(detail) => {
                write!(f, "audit sidecar re-sign: file discovery failed: {detail}")
            }
            Self::File { file, detail } => write!(
                f,
                "audit sidecar re-sign failed for '{file}': {detail}; \
                 re-run rotate-audit-key to converge"
            ),
        }
    }
}

impl std::error::Error for SidecarResignError {}

/// Signs the root of every log file and the prune marker again with `new_key`.
///
/// Returns the number of files signed, the marker included. Each `.root_hmac`
/// sidecar and the marker are replaced atomically. No log file is changed, so
/// entry tags under the old key stay.
///
/// # Caller obligations
///
/// `new_key` must already be stored in the keyring. A crash after signing with
/// a key that was never stored would leave roots that no key verifies. In the
/// required order, a crash can leave roots under two keys. Keyed acquisitions
/// then refuse with `audit.history_unverified` until `profile rotate-audit-key`
/// runs again. A temporary file that the crash left refuses every open until an
/// operator removes it.
///
/// The caller must hold the writer, and that writer must already use `new_key`.
/// A file that another writer starts meanwhile would otherwise get a root under
/// the old key.
///
/// The caller must run this after the last append of the key change. One of
/// those rows can start a new file, and this pass then signs its root too.
///
/// The function signs what it finds and does not verify it. When an old key
/// exists, the caller must first check the chain and the entry tags under it. A
/// changed first entry would otherwise get a valid tag. The anchor must also
/// cover the last row before the key changes. No key authenticates an old row
/// past the anchor afterward.
///
/// # Errors
///
/// - [`SidecarResignError::Discovery`] when `log_path` has no UTF-8 file name
///   or its files cannot be listed. Nothing is signed.
/// - [`SidecarResignError::File`] at the first file that fails.
pub fn resign_chain_root_sidecars(
    log_path: &Path,
    new_key: &[u8; 32],
) -> Result<usize, SidecarResignError> {
    utf8_log_file_name(log_path)
        .map_err(|detail| SidecarResignError::Discovery(detail.to_owned()))?;
    let chain =
        collect_file_chain(log_path).map_err(|e| SidecarResignError::Discovery(e.to_string()))?;
    let mut resigned = 0usize;
    for file in chain {
        let file_name = file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        // A dangling link exists here, so it refuses below rather than passing
        // for an absent file.
        let exists = entry_exists(&file).map_err(|e| SidecarResignError::File {
            file: file_name.clone(),
            detail: format!("metadata: {e}"),
        })?;
        if !exists {
            continue;
        }
        let first_entry = read_first_entry(&file).map_err(|detail| SidecarResignError::File {
            file: file_name.clone(),
            detail,
        })?;
        let body = first_entry
            .canonical_json_body()
            .map_err(|e| SidecarResignError::File {
                file: file_name.clone(),
                detail: format!("canonical body: {e}"),
            })?;
        let tag = sign_chain_root(new_key, &body).map_err(|e| SidecarResignError::File {
            file: file_name.clone(),
            detail: format!("HMAC sign: {e}"),
        })?;
        write_sidecar_atomic(&hmac_sidecar_path(&file), tag.as_bytes()).map_err(|detail| {
            SidecarResignError::File {
                file: file_name.clone(),
                detail,
            }
        })?;
        resigned += 1;
    }
    let marker_name = prune_marker_path(log_path)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    if let Some(mut marker) = read_prune_marker(log_path).map_err(|e| SidecarResignError::File {
        file: marker_name.clone(),
        detail: e.to_string(),
    })? {
        marker
            .write(log_path, Some(new_key))
            .map_err(|detail| SidecarResignError::File {
                file: marker_name,
                detail,
            })?;
        resigned += 1;
    }
    Ok(resigned)
}

/// Reads the first entry of a log file, after any blank lines.
///
/// The blank lines and the entry together must fit in [`MAX_ROW_BYTES`], so a
/// planted file cannot make the re-sign read without a limit.
fn read_first_entry(file: &Path) -> Result<AuditEntry, String> {
    let mut reader = BufReader::new(
        open_regular_file(file, FileAccess::Read).map_err(|e| format!("open: {e}"))?,
    );
    let mut line = Vec::new();
    let mut left = MAX_ROW_BYTES;
    loop {
        let read = read_line_within(&mut reader, left, &mut line)
            .map_err(|e| format!("read: {e}"))?
            .ok_or_else(|| {
                format!("the first entry does not end within the first {MAX_ROW_BYTES} bytes")
            })?;
        if read == 0 {
            return Err("log file holds no entry".to_owned());
        }
        if !is_blank_line(&line) {
            break;
        }
        left -= read as u64;
    }
    parse_row(&line)
        .map(|(entry, _)| entry)
        .map_err(|detail| format!("parse first entry: the entry {detail}"))
}

/// Replaces a sidecar atomically and syncs it. On Unix the directory is synced
/// too, which makes the rename durable.
///
/// No symlink redirects the write. A stale entry at the temp path is unlinked,
/// and the temp file is then created exclusively. The rename replaces a symlink
/// at the sidecar path. On Unix the file gets mode `0o600`.
///
/// # Errors
///
/// A description of the failed step. Until the rename the old sidecar is
/// unchanged. A failed directory sync leaves the new one in place, but a crash
/// can still lose it.
pub(super) fn write_sidecar_atomic(sidecar: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut tmp = sidecar.to_path_buf();
    let name = tmp
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "sidecar path has no file name".to_owned())?
        .to_owned();
    tmp.set_file_name(format!("{name}.tmp"));
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("remove stale temp sidecar: {e}")),
    }
    {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt as _;
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| format!("open temp sidecar: {e}"))?
        };
        #[cfg(not(unix))]
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("open temp sidecar: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("write temp sidecar: {e}"))?;
        f.write_all(b"\n")
            .map_err(|e| format!("write temp sidecar newline: {e}"))?;
        f.sync_data()
            .map_err(|e| format!("sync temp sidecar: {e}"))?;
    }
    fs::rename(&tmp, sidecar).map_err(|e| format!("rename temp sidecar: {e}"))?;
    // Without this sync a crash can undo the rename. The prune removes an
    // archive next, and only the new marker explains its absence.
    super::outbox::sync_parent_dir(sidecar).map_err(|e| format!("sync sidecar directory: {e}"))?;
    Ok(())
}

/// Test-only seam that lowers the rotation threshold for one log path, so a
/// test reaches a rotation without writing 10 MiB.
///
/// Keyed by the active log path, so tests running in parallel threads never
/// see one another's threshold.
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_seam {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static THRESHOLDS: Mutex<Vec<(PathBuf, u64)>> = Mutex::new(Vec::new());

    /// Restores the default threshold for its log when dropped, also when the
    /// test holding it panics.
    #[derive(Debug)]
    #[must_use = "the threshold is restored when the guard is dropped"]
    pub struct RotationThresholdGuard {
        log_path: PathBuf,
    }

    impl Drop for RotationThresholdGuard {
        fn drop(&mut self) {
            if let Ok(mut thresholds) = THRESHOLDS.lock() {
                thresholds.retain(|(path, _)| path != &self.log_path);
            }
        }
    }

    /// Makes the writer of the log at `log_path` rotate once the active file
    /// reaches `bytes`, in place of
    /// [`ROTATION_THRESHOLD_BYTES`](super::ROTATION_THRESHOLD_BYTES), until
    /// the returned guard is dropped.
    pub fn set_rotation_threshold(log_path: &Path, bytes: u64) -> RotationThresholdGuard {
        if let Ok(mut thresholds) = THRESHOLDS.lock() {
            thresholds.retain(|(path, _)| path != log_path);
            thresholds.push((log_path.to_path_buf(), bytes));
        }
        RotationThresholdGuard {
            log_path: log_path.to_path_buf(),
        }
    }

    pub(crate) fn rotation_threshold_for(log_path: &Path) -> Option<u64> {
        let thresholds = THRESHOLDS.lock().ok()?;
        thresholds
            .iter()
            .find(|(path, _)| path == log_path)
            .map(|(_, bytes)| *bytes)
    }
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

    use std::fs;

    use tempfile::TempDir;
    use zeroize::Zeroizing;

    use super::*;
    use crate::audit_log::entry::{AuditEntry, NewToolInvocation};
    use crate::audit_log::schema::PolicyDecision;
    use crate::audit_log::verify::verify_log;
    use crate::audit_log::writer::AuditWriter;

    fn sample_entry(tool: &str) -> AuditEntry {
        AuditEntry::new_tool_invocation(NewToolInvocation::new(
            tool.to_owned(),
            "stellar:testnet",
            vec![],
            PolicyDecision::Allow,
            uuid::Uuid::new_v4().to_string(),
        ))
    }

    /// Builds a 2-file audit log (one `AuditRotationHandoff` boundary) whose
    /// per-file chain-root sidecars are signed by `key`. Each file's first entry
    /// is a real entry so the re-sign can read it. Returns the active log path.
    fn build_two_file_log(dir: &std::path::Path, key: [u8; 32]) -> std::path::PathBuf {
        let path = dir.join("audit.jsonl");
        let mut writer =
            AuditWriter::open_keyed_unanchored_for_test(path.clone(), Zeroizing::new(key)).unwrap();
        writer.write_entry(sample_entry("first")).unwrap();
        writer.force_rotate_for_test().unwrap();
        writer.write_entry(sample_entry("second")).unwrap();
        writer.write_entry(sample_entry("new_row")).unwrap();
        drop(writer);
        path
    }

    /// The prune marker and the first entry of a file report the category and
    /// position of a parse failure, never the refused value.
    #[test]
    fn unparsable_rotation_files_report_category_and_position_only() {
        use stellar_agent_test_support::rejected_value::{
            assert_no_marker, assert_no_marker_in_text,
        };
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("audit.jsonl");
        fs::write(
            prune_marker_path(&log),
            br#"{"data":{"version":"credmarker7"}}"#,
        )
        .unwrap();
        let error = read_prune_marker(&log).unwrap_err();
        assert_no_marker(&error, "credmarker7");
        assert!(
            error
                .to_string()
                .contains("the marker has a missing field or a field of the wrong type or value"),
            "{error}"
        );

        let file = dir.path().join("first.jsonl");
        fs::write(
            &file,
            crate::audit_log::test_helpers::line_refused_by_the_schema("credmarker7"),
        )
        .unwrap();
        let reason = read_first_entry(&file).unwrap_err();
        assert_no_marker_in_text(&reason, "credmarker7");
        assert!(
            reason.starts_with(
                "parse first entry: the entry has a missing field or a field of the wrong type \
                 or value (line 1, column "
            ),
            "{reason}"
        );
    }

    #[test]
    fn resign_then_verify_with_new_key_is_green_including_new_row() {
        let dir = TempDir::new().unwrap();
        let (key1, key2) = ([0x11u8; 32], [0x22u8; 32]);
        let path = build_two_file_log(dir.path(), key1);

        // The original key verifies green before rotation (so the old-key
        // failure asserted elsewhere is a real regression, not vacuous).
        assert!(
            verify_log(&path, Some(&key1)).unwrap().hmac_verified,
            "the freshly built log must verify with the original key"
        );

        let resigned = resign_chain_root_sidecars(&path, &key2).unwrap();
        assert_eq!(resigned, 2, "both files' sidecars must be re-signed");

        let ok = verify_log(&path, Some(&key2)).unwrap();
        assert!(ok.hmac_verified, "verify with the new key must be green");
        // Four entries: "first", the rotation handoff, "second", "new_row".
        assert_eq!(
            ok.entries_verified, 4,
            "all entries including the handoff and the new row verify"
        );
    }

    #[test]
    fn resign_makes_old_key_verify_fail() {
        let dir = TempDir::new().unwrap();
        let (key1, key2) = ([0x11u8; 32], [0x22u8; 32]);
        let path = build_two_file_log(dir.path(), key1);
        resign_chain_root_sidecars(&path, &key2).unwrap();

        // The old key is destroyed by design; verifying with it must now fail
        // on the re-signed sidecar (asserting the new-key walk is the contract).
        let result = verify_log(&path, Some(&key1));
        assert!(
            result.is_err(),
            "old-key verify must fail after re-sign: {result:?}"
        );
    }

    #[test]
    fn resign_partial_failure_reports_file_and_reruns_to_green() {
        let dir = TempDir::new().unwrap();
        let (key1, key2) = ([0x11u8; 32], [0x22u8; 32]);
        let path = build_two_file_log(dir.path(), key1);

        // Corrupt the active file's first line so re-sign fails when it reaches
        // the active (last) file (file 2 of 2) after the archive (file 1) has
        // already been re-signed.
        let original = fs::read(&path).unwrap();
        let mut corrupted = b"not-json\n".to_vec();
        corrupted.extend_from_slice(&original);
        fs::write(&path, &corrupted).unwrap();

        let err = resign_chain_root_sidecars(&path, &key2).unwrap_err();
        match &err {
            SidecarResignError::File { file, .. } => assert!(
                file.contains("audit.jsonl"),
                "error must name the active file: {file}"
            ),
            other => panic!("expected a File error naming the active file, got {other:?}"),
        }

        // Recover: restore the active file and re-run. The primitive converges,
        // so the archive re-signs to the identical (deterministic) tag and the
        // active file now succeeds.
        fs::write(&path, &original).unwrap();
        let resigned = resign_chain_root_sidecars(&path, &key2).unwrap();
        assert_eq!(resigned, 2, "re-run must re-sign both files");
        assert!(
            verify_log(&path, Some(&key2)).unwrap().hmac_verified,
            "re-run converges to a green new-key verification"
        );
    }

    /// A link at an archive's name is never followed, also when it points at
    /// nothing: the re-sign refuses and keeps the archive's sidecar.
    #[cfg(unix)]
    #[test]
    fn resign_refuses_a_link_as_archive() {
        for dangling in [false, true] {
            let dir = TempDir::new().unwrap();
            let path = build_two_file_log(dir.path(), [0x11; 32]);
            let archive = collect_file_chain(&path).unwrap()[0].clone();
            let target = dir.path().join("elsewhere");
            fs::rename(&archive, &target).unwrap();
            std::os::unix::fs::symlink(&target, &archive).unwrap();
            if dangling {
                fs::remove_file(&target).unwrap();
            }
            let sidecar = fs::read(hmac_sidecar_path(&archive)).unwrap();
            let err = resign_chain_root_sidecars(&path, &[0x22; 32]).unwrap_err();
            let name = archive.file_name().unwrap().to_str().unwrap();
            assert!(
                matches!(&err, SidecarResignError::File { file, detail }
                    if file == name && detail.starts_with("open: ")),
                "{err:?}"
            );
            assert_eq!(fs::read(hmac_sidecar_path(&archive)).unwrap(), sidecar);
        }
    }

    /// The re-sign finds the first entry past blank lines, as verification does.
    #[test]
    fn resign_skips_blank_lines_before_the_first_entry() {
        let dir = TempDir::new().unwrap();
        let path = build_two_file_log(dir.path(), [0x11; 32]);
        let mut content = b"\n  \r\n".to_vec();
        content.extend_from_slice(&fs::read(&path).unwrap());
        fs::write(&path, content).unwrap();
        assert_eq!(resign_chain_root_sidecars(&path, &[0x22; 32]).unwrap(), 2);
        assert!(verify_log(&path, Some(&[0x22; 32])).unwrap().hmac_verified);
    }

    /// The blank lines and the first entry are read within one row's bytes.
    #[test]
    fn the_first_entry_is_read_within_the_row_cap() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("first.jsonl");
        let row = serde_json::to_string(&sample_entry("first")).unwrap();
        let fields = row.strip_prefix('{').unwrap();
        let cap = usize::try_from(MAX_ROW_BYTES).unwrap();
        for blank in ["", "\n"] {
            let padding = cap - blank.len() - row.len() - 1;
            fs::write(&file, format!("{blank}{{{}{fields}\n", " ".repeat(padding))).unwrap();
            read_first_entry(&file).unwrap();
            fs::write(
                &file,
                format!("{blank}{{{}{fields}\n", " ".repeat(padding + 1)),
            )
            .unwrap();
            assert_eq!(
                read_first_entry(&file).unwrap_err(),
                format!("the first entry does not end within the first {MAX_ROW_BYTES} bytes")
            );
        }
        fs::write(&file, b"\n\n").unwrap();
        assert_eq!(
            read_first_entry(&file).unwrap_err(),
            "log file holds no entry"
        );
    }

    /// Verifies the rotation-filename lex-sort-equals-chronological-sort invariant
    /// relied on by `collect_files_newest_first`.
    ///
    /// The test sorts seven literal `<YYYYMMDDTHHMMSSmmm>` suffixes, listed in
    /// chronological order across a millisecond, second, hour, day, month and
    /// year step, and asserts that lexicographic order equals that order.
    ///
    /// The `<YYYYMMDDTHHMMSSmmm>` suffix format produced by `writer::compact_timestamp`
    /// uses zero-padded fields, making lex == chrono for the same-day / same-year case.
    /// This test verifies the invariant with cross-second and cross-day boundaries.
    #[test]
    fn rotation_suffix_lex_sort_matches_chronological() {
        // Monotonically-increasing compact timestamp strings sampled from
        // known chronological order (not derived from SystemTime to avoid
        // a dependency on wall-clock semantics in this unit test).
        let suffixes = [
            "20260101T000000000",
            "20260101T000000001",
            "20260101T000001000",
            "20260101T010000000",
            "20260102T000000000",
            "20260201T000000000",
            "20270101T000000000",
        ];

        // The suffix list is already in chronological order. Sorting
        // lexicographically must yield the same order.
        let mut sorted = suffixes.to_vec();
        sorted.sort();

        assert_eq!(
            sorted, suffixes,
            "lexicographic sort of rotation suffixes must equal chronological order; \
             collect_files_newest_first relies on this invariant"
        );

        // Also verify that reversing the sorted list gives newest-first order
        // (the scan order used by the reader).
        let mut reversed = sorted.clone();
        reversed.reverse();
        assert_eq!(
            reversed[0],
            suffixes[suffixes.len() - 1],
            "first element after reverse must be the newest (last chronological) suffix"
        );
        assert_eq!(
            reversed[reversed.len() - 1],
            suffixes[0],
            "last element after reverse must be the oldest (first chronological) suffix"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_temp_file_never_redirects_the_marker_write() {
        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let target = outside.path().join("victim");
        fs::write(&target, b"outside the log directory").unwrap();
        let path = dir.path().join("audit.jsonl");
        let marker_path = prune_marker_path(&path);
        std::os::unix::fs::symlink(&target, dir.path().join("audit.jsonl.pruned.tmp")).unwrap();
        let mut marker = PruneMarker {
            data: PruneMarkerData {
                version: PRUNE_MARKER_VERSION,
                oldest: PruneSeed {
                    file: "audit.jsonl.20260101T000000000".to_owned(),
                    initial_prev_hash: super::super::chain::ZERO_BLOCK_HASH.to_owned(),
                },
                previous: None,
                pruned_files: 1,
            },
            tag: None,
        };
        marker.write(&path, None).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"outside the log directory");
        assert!(
            !fs::symlink_metadata(&marker_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            read_prune_marker(&path).unwrap().unwrap().data.pruned_files,
            1
        );
    }
}
